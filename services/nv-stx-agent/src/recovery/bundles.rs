//! `POST /v1/recovery/bundles` on `agent.recovery.local` (SEAM-17 §3.19 Import bundle row: "`staged_artifact_digest`
//! from §3.14.2 ... Verifies signed release/configuration/recovery bundle; stages only"; WP-D1-18 slice 5, task 3).
//!
//! The bytes reach the card by the ordinary §3.14.2 upload (or `nv-stxctl plugins import-dir`), which needs no quorum,
//! TiKV or CP-023; this route adds no second upload path. A bundle is SEAM-23 OD-CON-08 (a)'s: one `profile` and the
//! artifacts it pins, whose pins are its manifest `dependencies[]` (SEAM-19 #1613); any other staged kind is a bundle of
//! one. [`super::socket`] verifies the recovery session and reads the JSON body; [`import`] then:
//!
//! 1. runs the standing check of `GET /v1/recovery` ([`super::login::standing_session`]); no packages store is 503
//!    `ERR_DEPENDENCY_UNAVAILABLE`, never a success; a body that is not the strict [`RecoveryBundleImport`] is 400;
//! 2. re-verifies, read-only, under the node's policy now: the bundle digest must be served (else the concealed 404);
//!    then the bundle and, for a `profile`, each pin in manifest order gets a [`BundleVerdict`] ([`verdict`]); a signed
//!    record with no trust policy in force is 503 `ERR_DEPENDENCY_UNAVAILABLE`;
//! 3. writes the verdict's J1 audit record through the journal (the audit reserve), first: SEAM-18's
//!    `ext.package.verified` when importable, else `ext.package.rejected` with the first failing verdict's code; action
//!    87, origin_flags bit 1 (recovery-role), the recovery principal and its session as the actor, the bundle's staged
//!    package (its upload ID) as the target. A journal that cannot persist it refuses the request with
//!    `MGT_LOCAL_PERSIST_FAILED` and no verdict is answered; a failed write is `ERR_OUTCOME_UNKNOWN` with the request
//!    to reconcile by (WP-D1-18 task 5);
//! 4. answers 200 [`RecoveryBundleImported`], `importable: false` included.
//!
//! Stages only: nothing is installed, activated, staged or removed, and no state record is written. No provider
//! callback, broker, TiKV or CP-023 call. Naturally repeatable: no Idempotency-Key, and each call writes its own record.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::local::StoreError;
use nv_stx_auth::session::VerifiedSession;
use nv_stx_config::staged_artifact::{SignatureCode, StagedArtifactRecord};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_mgmt_api::recovery::{
    BundleMember, BundleVerdict, RecoveryBundleImport, RecoveryBundleImported,
};
use nv_stx_package::TrustPolicy;
use nv_stx_package::manifest::Dependency;
use nv_stx_telemetry::audit::kinds::{EXT_PACKAGE_REJECTED, EXT_PACKAGE_VERIFIED};
use nv_stx_telemetry::audit::proto::{
    self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, RequestId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::login::{ORIGIN_RECOVERY_ROLE, Reply, now_ms, standing_session};
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{ClaimHost, Refusal, request_reconcile};
use crate::mgmt::package::PackageHost;

/// SEAM-17's MGT audit_code of `recovery.bundles.create` (the registry row's `audit_code`).
pub(crate) const ACTION_RECOVERY_BUNDLES: u32 = 87;
/// The audit target's `resource_kind`: the bundle's staged package, named by its upload ID (as its removal names it).
const RESOURCE_KIND: &str = "staged_package";

/// Whether the trust policy in force still admits `rec`: the digest is not revoked and, for a signed record, some
/// recorded signer is a key its publisher holds in `trust` for the record's kind, unrevoked. A development record
/// (signature not required) is judged by its eligibility alone. `Err` when a signed record meets no policy.
fn trusted(rec: &StagedArtifactRecord, trust: Option<&TrustPolicy>) -> Result<bool, ErrorCode> {
    let digest = ArtifactDigest(rec.artifact);
    if trust.is_some_and(|t| t.freshness.revoked_digests.contains(&digest)) {
        return Ok(false);
    }
    if rec.signature_status != SignatureCode::Verified {
        return Ok(true);
    }
    // SEAM-19 INV-DEP-11: production admission needs the expected publisher signature; with no policy there is no answer
    let Some(t) = trust else {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    Ok(rec.signers.iter().any(|s| {
        !t.freshness.revoked_keys.contains(&s.key_id)
            && t.publishers.iter().any(|p| {
                p.publisher_id == s.publisher_id
                    && p.allowed_kinds.contains(&rec.kind)
                    && p.keys.iter().any(|k| k.key_id == s.key_id)
            })
    }))
}

/// The verdict on `digest`, staged as `rec` (with its eligibility now), as the bundle itself (`pin` `None`) or as
/// the pin `pin`: the first check that fails, in [`BundleVerdict`]'s order, else `Staged`.
fn judged(
    p: &PackageHost,
    trust: Option<&TrustPolicy>,
    rec: &StagedArtifactRecord,
    eligible_now: bool,
    pin: Option<&Dependency>,
) -> Result<BundleVerdict, ErrorCode> {
    let digest = ArtifactDigest(rec.artifact);
    // SEAM-19 INV-DEP-14: a development-verified artifact is usable only in its development epoch
    if !eligible_now {
        return Ok(BundleVerdict::DevOnlyIneligible);
    }
    if !trusted(rec, trust)? {
        return Ok(BundleVerdict::Untrusted);
    }
    // SEAM-19 INV-DEP-13: a corrupt artifact is never usable; the kept manifest must still hash to the digest
    if p.kept_dependencies(&digest).is_none() {
        return Ok(BundleVerdict::ManifestUnreadable);
    }
    if pin.is_some_and(|d| d.artifact_kind != rec.kind || d.name != rec.name) {
        return Ok(BundleVerdict::PinMismatch);
    }
    Ok(BundleVerdict::Staged)
}

/// The member a staged record reports, with its verdict.
fn member(rec: &StagedArtifactRecord, verdict: BundleVerdict) -> BundleMember {
    BundleMember {
        artifact_digest: ArtifactDigest(rec.artifact),
        kind: rec.kind,
        name: rec.name.clone(),
        version: rec.version.clone(),
        verdict,
    }
}

/// The verdict on pin `d` of a profile; `None` when its digest text is not an artifact digest (the profile's kept
/// manifest is then unreadable as a bundle).
fn pin_verdict(
    p: &PackageHost,
    trust: Option<&TrustPolicy>,
    d: &Dependency,
) -> Option<Result<BundleMember, ErrorCode>> {
    let digest: ArtifactDigest = d.artifact_digest.parse().ok()?;
    Some(match p.served_record(&digest) {
        None => Ok(BundleMember {
            artifact_digest: digest,
            kind: d.artifact_kind,
            name: d.name.clone(),
            version: String::new(),
            verdict: BundleVerdict::NotStaged,
        }),
        Some((rec, eligible_now)) => {
            judged(p, trust, &rec, eligible_now, Some(d)).map(|v| member(&rec, v))
        }
    })
}

/// What the re-verification of a served bundle found.
pub(crate) struct Verdict {
    /// The bundle's staged record (its upload ID names the audit target).
    pub(crate) record: StagedArtifactRecord,
    pub(crate) bundle: BundleMember,
    pub(crate) members: Vec<BundleMember>,
}

impl Verdict {
    /// The first verdict that is not `Staged` (the bundle's, then the members' in order).
    pub(crate) fn first_failure(&self) -> Option<BundleVerdict> {
        std::iter::once(&self.bundle)
            .chain(&self.members)
            .map(|m| m.verdict)
            .find(|v| *v != BundleVerdict::Staged)
    }
}

/// Step 2 (module doc): the bundle `digest` re-verified under the node's policy now. `Err` is the refusal: the
/// concealed 404 for a digest nothing serves, 503 for a signed record with no trust policy in force.
pub(crate) fn verdict(p: &PackageHost, digest: &ArtifactDigest) -> Result<Verdict, ErrorCode> {
    let Some((rec, eligible_now)) = p.served_record(digest) else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    let (_, trust) = p.effective_trust();
    let trust = trust.as_ref();
    let mut own = judged(p, trust, &rec, eligible_now, None)?;
    let mut members = Vec::new();
    if own == BundleVerdict::Staged && rec.kind == ArtifactKind::Profile {
        // the profile's pins: read only once the profile itself passed, so an unverified manifest pins nothing
        for d in p.kept_dependencies(digest).unwrap_or_default() {
            match pin_verdict(p, trust, &d) {
                Some(m) => members.push(m?),
                None => {
                    own = BundleVerdict::ManifestUnreadable;
                    members.clear();
                    break;
                }
            }
        }
    }
    Ok(Verdict {
        bundle: member(&rec, own),
        record: rec,
        members,
    })
}

/// The import's audit event for `v` by recovery session `session_id` of `principal` on `node` at `occurred_unix_ns`,
/// answering `rq`: `ext.package.verified` when importable, else `ext.package.rejected` with the first failing code.
#[allow(clippy::too_many_arguments)]
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    session_id: [u8; 16],
    upload_id: [u8; 16],
    failure: Option<BundleVerdict>,
    rq: &RequestId,
) -> proto::AuditEvent {
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (kind_code, outcome) = match failure.and_then(BundleVerdict::error_code) {
        None => (
            EXT_PACKAGE_VERIFIED,
            Outcome::Succeeded(proto::Succeeded {}),
        ),
        Some(code) => (
            EXT_PACKAGE_REJECTED,
            Outcome::Failed(proto::Failed {
                error_code: crate::mgmt::package_audit::error_code(code.name().unwrap_or(""))
                    .into(),
            }),
        ),
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        // the recovery principal with its session, as the recovery login's mgt.session.created names it
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: "local".into(),
                session_id: session_id.to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: upload_id.to_vec(),
        }),
        action: ACTION_RECOVERY_BUNDLES,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        // SEAM-20 INV-ERR-13: the request this record answers, so an unknown outcome reconciles by request ID
        request_id: rq.as_bytes().to_vec(),
        // origin_flags bit 1, recovery-role (SEAM-18 §3.5)
        origin_flags: ORIGIN_RECOVERY_ROLE,
        ..Default::default()
    }
}

/// Writes the import's audit record through the journal (one durable append).
fn write_audit(
    host: &ClaimHost,
    v: &VerifiedSession,
    found: &Verdict,
    rq: &RequestId,
) -> Result<(), StoreError> {
    let at = host.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| StoreError::Unavailable)?;
    let ev = event(
        *id.as_bytes(),
        *host.node.as_bytes(),
        at,
        *v.principal_id.as_bytes(),
        *v.session_id.as_bytes(),
        *found.record.upload_id.as_bytes(),
        found.first_failure(),
        rq,
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).map_err(|_| StoreError::Unavailable)?;
    host.store.append_audit_bytes(&bytes)
}

/// The strict request body; `None` for anything else.
fn parse(body: &[u8]) -> Option<RecoveryBundleImport> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

/// `POST /v1/recovery/bundles` for the verified recovery session `v` with `body`, answering `rq`.
pub(crate) fn import(host: &ClaimHost, v: &VerifiedSession, body: &[u8], rq: &RequestId) -> Reply {
    if let Err(r) = standing_session(host, v) {
        return r;
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Reply::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let Some(req) = parse(body) else {
        return Reply::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    let found = match verdict(p, &req.staged_artifact_digest) {
        Ok(f) => f,
        Err(code) => return Reply::Refused(Refusal::problem(code)),
    };
    let Ok(checked_at) = host.wall(now_ms(host)) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    // SEAM-17 INV-MGT-07: the verdict is answered only once its audit record is durable; a journal that cannot
    // persist it refuses the request (WP-D1-18 task 5)
    if let Err(e) = write_audit(host, v, &found, rq) {
        tracing::warn!(
            f.session_id = %v.session_id.to_text(),
            error = ?e,
            "recovery bundles: the audit record was not written; no verdict answered"
        );
        return Reply::Refused(if e == StoreError::OutcomeUnknown {
            // SEAM-20 INV-ERR-13: the record may be durable, so the outcome is unknown, never "nothing written"
            Refusal::outcome_unknown(request_reconcile(rq))
        } else {
            Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED)
        });
    }
    let failure = found.first_failure();
    tracing::info!(
        f.session_id = %v.session_id.to_text(),
        f.artifact_digest = %req.staged_artifact_digest,
        members = found.members.len(),
        importable = failure.is_none(),
        "recovery bundles: verified and audited; nothing installed"
    );
    let importable = RecoveryBundleImported::all_staged(&found.bundle, &found.members);
    let out = RecoveryBundleImported {
        node_id: host.node.to_text(),
        checked_at,
        bundle: found.bundle,
        members: found.members,
        importable,
    };
    serde_json::to_vec(&out).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(200, b),
    )
}
