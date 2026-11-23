//! `DELETE /v1/system/plugin-packages/staged/{artifact_digest}` (`system.plugin_packages.staged.delete`, S2.2 task
//! 5c; nv-stx3's SEAM-17/18 rulings, nv-stx6's SEAM-16 rulings, nv-stx's SEAM-20 classification): removes a staged
//! artifact no installation references and reclaims its staged tree (SEAM-16 §3.7.1 `Staged -> [*]`; DIST §4 L119).
//!
//! - **Who.** An unrestricted `node.admin` session on `agent.mgmt` ([`route`]; any staged artifact), or the console
//!   channel's delegate of a binding that delegates the group the artifact's upload chose by kind (`console::dispatch`;
//!   `core_upgrade` for a `core` artifact, `installations` for every other kind; nv-stx6's 5c-2 ruling), and only an
//!   artifact its own delegate uploaded: the `0x8030` record's `owner`.
//! - **Order.** `Idempotency-Key` from the head; the body, if any, is read and ignored (the row's body is none); the
//!   digest (`sha256:` and 64 lowercase hex; anything else is the concealed 404). Then, under one hold of the store and
//!   the host journal, in the store's lock order (the installation create holds the same two, so no install lands
//!   between the reference check and the removal's batch):
//!   1. a key this principal already used on this route: the same digest replays the 204 (`Idempotent-Replayed`),
//!      another is `ERR_IDEMPOTENCY_KEY_REUSED`. The key is journalled in the removal record, so a replay after a
//!      restart is still a replay;
//!   2. ownership before the lookup (SEAM-17 INV-MGT-09): an artifact that is not served, or (for the delegate) not its
//!      own, is the concealed 404. Unknown, malformed and foreign digests answer byte for byte alike;
//!   3. the references (SEAM-16 owner ruling): an installation whose latest `0x8032` record is in any state but
//!      `removed` that pins the digest (`revoked` and `failed` count), an upload of the digest still `open` or
//!      `completing`, a provider process running from its release (5c-1 "mapped": a hosted provider's supervisor
//!      session up whose admitted release is the digest, even after its installation is gone), or, for a `core`
//!      artifact, the running core or a core upgrade not settled that names it, or, for a `native-dependency`, a
//!      service upgrade that names it and has not failed (S2.2 task 7b, `super::service_upgrades::pins`), is
//!      `409` `EXT_PACKAGE_REFERENCED` with nothing journalled and the tree kept. The problem's `installations` param
//!      lists at most [`MAX_NAMED`] referencing installation IDs, and for the delegate only those its own binding
//!      created (no other binding's data);
//!   4. one batch: the `0x8030` record, payload version 2, state `removed`, with the remover and the key; and the
//!      `ext.package.staged_removed` audit record (action 75). The 204 is answered only after its `fdatasync`
//!      (SEAM-17 INV-MGT-07). Then the tree is renamed aside (under the store's lock) and removed, with its kept
//!      manifest.
//! - **Restart.** A digest whose last `0x8030` record is `removed` is not served and its tree is removed at start
//!   (`fold_staged`, `load_staged`), so a crash between the batch and the tree's removal reclaims it. A re-upload of
//!   the same artifact journals a fresh `staged` record and is served again.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::session::VerifiedSession;
use nv_stx_config::installation_record::InstallationState;
use nv_stx_config::staged_artifact::{
    self as staged_rec, Removal, StagedArtifactRecord, StagedState,
};
use nv_stx_config::upgrade_record as uprec;
use nv_stx_errors::map::problem::ParamValue;
use nv_stx_errors::{ErrorCode, err, ext};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::package::{STAGED_PATH, UploadState};
use nv_stx_mgmt_api::upgrade::Loaded;
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome as AuditOutcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode, kinds};
use nv_stx_types::id::{AuditEventId, InstallationId, PrincipalId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use tokio::io::AsyncRead;

use super::{PackageHost, hex, idempotency_key};
use crate::journal::store::{AUDIT_RECORD, PersistPhase};
use crate::mgmt::installations::{created_by, indexed_records_and_unknown};
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{ClaimHost, MAX_BODY_BYTES, Refusal};
use crate::mgmt::operations::Entry;
use crate::mgmt::session::{Answer, Head, read_body};

/// SEAM-17's MGT audit_code of `system.plugin_packages.staged.delete` (the registry row's `audit_code`).
pub(crate) const ACTION_STAGED_DELETE: u32 = 75;
/// The audit target's `resource_kind`: the staged package, named by its upload ID.
const RESOURCE_KIND: &str = "staged_package";
/// The most installation IDs a refusal names (SEAM-20 nv-stx condition 2: capped).
pub(crate) const MAX_NAMED: usize = 8;
/// The most directory entries the size walk visits; a tree beyond it is reported at the bytes counted so far.
const MAX_WALK: usize = 1 << 20;

/// Who asks for the removal, once authorized.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caller {
    /// The session's principal, or the binding's console delegate.
    pub(crate) principal: PrincipalId,
    /// The local route's `node.admin`: any staged artifact. Never the delegate.
    pub(crate) admin: bool,
    /// Where the request came from (the audit details' `origin`).
    pub(crate) origin: proto::ExtRemovalOrigin,
    /// The audit details' `initiator_id`: the principal locally, the binding ID over the channel.
    pub(crate) initiator: [u8; 16],
}

/// The `{artifact_digest}` segment, when `method` and `target` are the removal (`DELETE` on one staged artifact).
pub(crate) fn is_route(method: &str, target: &str) -> bool {
    method == "DELETE" && segment(target).is_some()
}

fn segment(target: &str) -> Option<&str> {
    target
        .strip_prefix(STAGED_PATH)?
        .strip_prefix('/')
        .filter(|d| !d.is_empty() && !d.contains(['/', '?']))
}

/// The route on `agent.mgmt`: an unrestricted `node.admin` session (SEAM-14 INV-AUZ-13), then [`serve`].
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let caller = Caller {
        principal: session.principal_id,
        admin: true,
        origin: proto::ExtRemovalOrigin::Local,
        initiator: *session.principal_id.as_bytes(),
    };
    serve(s, head, caller, p).await
}

/// The removal for `caller`, once authorized (module doc): the local route and the console channel share it.
pub(crate) async fn serve<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    caller: Caller,
    p: &Arc<PackageHost>,
) -> Answer {
    let Some(text) = segment(&head.target).map(str::to_owned) else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    // SEAM-17 INV-MGT-10: the key is read from the head, before the body
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    // the row's body is none: one sent is read (so the connection stays framed) and ignored, as the upload abort does
    if let Err(r) = read_body(s, &head, MAX_BODY_BYTES).await {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-09: a malformed digest is the same concealed 404 as an unknown one
    let Ok(digest) = ArtifactDigest::from_str(&text) else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    if digest.to_string() != text {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    }
    p.remove_staged(&caller, &key, &digest)
}

/// What the store step decided.
enum Removed {
    New,
    Replay,
    Referenced(Vec<InstallationId>),
}

impl PackageHost {
    /// The store step of the removal (module doc, steps 1-4), under the store's lock and the journal's.
    pub(crate) fn remove_staged(&self, c: &Caller, key: &str, digest: &ArtifactDigest) -> Answer {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let Ok(mut j) = self.journal.lock() else {
            return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
        };
        let decided = (|| -> Result<(Removed, Option<StagedArtifactRecord>), ErrorCode> {
            // S6-R18b: an unreadable store is never appended to
            if inner.ops.unreadable() {
                return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
            let frames = j.frames();
            // 1. SEAM-20 §3.17: the key is this principal's on this route; a replay never removes again
            if let Some(first) = removal_by(frames, c.principal, key) {
                if first == digest.0 {
                    return Ok((Removed::Replay, None));
                }
                return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
            }
            // 2. SEAM-17 INV-MGT-09: ownership before the lookup; absent and foreign answer alike
            let Some(rec) = inner
                .staged
                .get(&digest.0)
                .filter(|r| c.admin || r.owner == c.principal)
            else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            // 3. SEAM-16 §3.7.1 (owner ruling): never freed while referenced
            let pinned = pinning(frames, &digest.0)?;
            if !pinned.is_empty() {
                // the SEAM-20 owner's condition 2: no other binding's installation is named to the delegate
                let named = pinned
                    .into_iter()
                    .filter(|id| c.admin || created_by(frames, c.principal, id))
                    .take(MAX_NAMED)
                    .collect();
                return Ok((Removed::Referenced(named), None));
            }
            let uploading = inner.sessions.values().any(|u| {
                matches!(u.state, UploadState::Open | UploadState::Completing)
                    && u.reservation.expected_digest == *digest
            });
            // nv-stx6's SEAM-16 ruling 5c-1: a provider running from the release maps it, installation row or not
            let mapped = self.release_running(&digest.0);
            // S2.2 task 7b: a native-dependency service upgrade that has not failed keeps its artifact, whose staged
            // manifest a dependent's ActivateGeneration reads to bind it
            let upgrading = rec.kind == ArtifactKind::NativeDependency
                && super::service_upgrades::pins(frames, &digest.0);
            // CP-012 PR 3c: the storage release the role's activation names keeps its kept manifest, which a storage
            // launch reads its pinned native dependencies from (a lost one refuses the launch)
            let storage = storage_in_use(frames, &digest.0);
            if uploading
                || mapped
                || upgrading
                || storage
                || (rec.kind == ArtifactKind::Core && self.core_in_use(frames, &digest.0))
            {
                return Ok((Removed::Referenced(Vec::new()), None));
            }
            // 4. one batch: the removed record and its audit record
            let removed = StagedArtifactRecord {
                staged_state: StagedState::Removed,
                removal: Some(Removal {
                    by: c.principal,
                    key: key.to_owned(),
                }),
                ..rec.clone()
            };
            let payload = staged_rec::encode(&removed).map_err(|e| {
                tracing::warn!(error = %e, "package staging: no 0x8030 removed record");
                err::ERR_INTERNAL
            })?;
            let node = j.node_id().ok_or(err::ERR_INTERNAL)?;
            let size = tree_bytes(&self.staged.join(digest.to_string()));
            let audit = audit_entry(c, &removed, node, size, self.wall_now_ms())?;
            let batch: Vec<Entry> = vec![
                (staged_rec::RECORD_TYPE, removed.payload_version(), payload),
                audit,
            ];
            // SEAM-17 INV-MGT-07: the 204 is answered only after this batch's fdatasync
            // SEAM-19 INV-DEP-09: the record and its audit record land together
            j.append_batch(&batch).map_err(|e| {
                tracing::warn!(error = %e, "package staging: the removal batch was not journalled");
                e.code(PersistPhase::Append)
            })?;
            Ok((Removed::New, Some(removed)))
        })();
        drop(j);
        let aside = match decided {
            Err(code) => return Answer::Refused(Refusal::problem(code)),
            Ok((Removed::Replay, _)) => return Answer::Replayed(204, Vec::new()),
            Ok((Removed::Referenced(ids), _)) => {
                let list = ids
                    .iter()
                    .map(|id| ParamValue::Text(id.to_text()))
                    .collect();
                let params = BTreeMap::from([("installations".to_owned(), ParamValue::List(list))]);
                return Answer::RefusedWith(ext::EXT_PACKAGE_REFERENCED, params);
            }
            Ok((Removed::New, removed)) => {
                inner.staged.remove(&digest.0);
                tracing::info!(
                    f.artifact = %digest,
                    f.upload_id = %removed.as_ref().map(|r| r.upload_id.to_text()).unwrap_or_default(),
                    f.origin = ?c.origin,
                    "staged artifact removed"
                );
                // the tree leaves its name under the store's lock, so a later staging of the same artifact never
                // meets it; its bytes are removed after
                let tree = self.staged.join(digest.to_string());
                let aside = self.staged.join(format!(".tmp-removed-{}", hex(&digest.0)));
                let _ = fs::remove_dir_all(&aside);
                if fs::rename(&tree, &aside).is_err() {
                    tracing::warn!(f.artifact = %digest, "package staging: the removed tree could not be renamed; removed in place");
                    let _ = fs::remove_dir_all(&tree);
                }
                super::staged_manifest::remove(&self.staged, digest);
                aside
            }
        };
        drop(guard);
        let _ = fs::remove_dir_all(&aside);
        if let Ok(d) = fs::File::open(&self.staged) {
            let _ = d.sync_all();
        }
        Answer::NoContent
    }

    /// Whether the `core` artifact `digest` is in use: the running core; the installed core, the one the journal says
    /// the last `completed` or `superseded_by_loaded` record left running, which the next plan names as its
    /// `from_digest` and a self-revert reinstalls (q134, even when the running core cannot be measured); or the `from`
    /// or `to` of a core upgrade whose latest `0x8041` record is not settled (`StateCode::is_settled`), so `from`'s kept
    /// artifact stays until its upgrade settles. The bootstrap core (all-zero `from_digest`) was never staged, so there
    /// is nothing here to keep for it.
    fn core_in_use(&self, frames: &[Frame], digest: &[u8; 32]) -> bool {
        if matches!(self.upgrade_sources.loaded(), Loaded::Known(d) if d == *digest) {
            return true;
        }
        let mut latest: BTreeMap<[u8; 16], uprec::CoreUpgradeRecord> = BTreeMap::new();
        let mut installed = None;
        for f in frames
            .iter()
            .filter(|f| f.record_type == uprec::RECORD_TYPE)
        {
            match uprec::decode(&f.payload, f.payload_version) {
                Ok(r) => {
                    installed = crate::upgrade::start::installed_by(&r).or(installed);
                    latest.insert(*r.upgrade_id.as_bytes(), r);
                }
                // fail closed: an upgrade that cannot be read may name it
                Err(_) => return true,
            }
        }
        // q134 (XO 22 Nov): settled by the product, no operator step; what a self-settle may reinstall is kept
        installed == Some(*digest)
            || latest.values().any(|r| {
                (r.to_digest == *digest || r.from_digest == *digest) && !r.state.is_settled()
            })
    }
}

/// The digest the removal record keyed by (`principal`, `key`) removed, if any: every `0x8030` record of payload
/// version 2 in the journal (one that does not decode is skipped; the fold already refuses to serve it).
fn removal_by(frames: &[Frame], principal: PrincipalId, key: &str) -> Option<[u8; 32]> {
    frames
        .iter()
        .filter(|f| {
            f.record_type == staged_rec::RECORD_TYPE
                && f.payload_version == staged_rec::PAYLOAD_VERSION_REMOVED
        })
        .filter_map(|f| staged_rec::decode(&f.payload, f.payload_version).ok())
        .find(|r| {
            r.removal
                .as_ref()
                .is_some_and(|m| m.by == principal && m.key == key)
        })
        .map(|r| r.artifact)
}

/// The installations whose latest `0x8032` record pins `digest` in any state but `removed`, in first-record order,
/// including one whose records name a provider this core does not host (a newer core's installation: its release is
/// never reclaimed from under it). `Err` when a record does not decode (fail closed: a reference cannot be ruled out).
fn pinning(frames: &[Frame], digest: &[u8; 32]) -> Result<Vec<InstallationId>, ErrorCode> {
    let (known, unknown) = indexed_records_and_unknown(frames)?;
    // SEAM-19 INV-DEP-62: a record this core does not host still pins its release, in journal order with the others
    let mut all: Vec<(usize, InstallationId, InstallationState, [u8; 32])> = known
        .into_iter()
        .map(|(i, r)| (i, r.installation_id, r.state, r.artifact))
        .chain(
            unknown
                .into_iter()
                .map(|(i, u)| (i, u.installation_id, u.state, u.artifact)),
        )
        .collect();
    all.sort_by_key(|(i, ..)| *i);
    let mut order: Vec<InstallationId> = Vec::new();
    let mut latest: BTreeMap<[u8; 16], (InstallationState, [u8; 32])> = BTreeMap::new();
    for (_, id, state, artifact) in all {
        if latest.insert(*id.as_bytes(), (state, artifact)).is_none() {
            order.push(id);
        }
    }
    Ok(order
        .into_iter()
        .filter(|id| {
            latest
                .get(id.as_bytes())
                .is_some_and(|(state, a)| *state != InstallationState::Removed && a == digest)
        })
        .collect())
}

/// The bytes of the regular files under `root`, walked without following links, at most [`MAX_WALK`] entries.
fn tree_bytes(root: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen = seen.saturating_add(1);
            if seen > MAX_WALK {
                return total;
            }
            let Ok(m) = fs::symlink_metadata(e.path()) else {
                continue;
            };
            if m.is_dir() {
                stack.push(e.path());
            } else if m.is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

/// The `0x0100` record of the removal's `ext.package.staged_removed` event (SEAM-18, node stream, A1, J1) under a
/// fresh event ID: the staged package (its upload ID) is the target; the details carry the digest, the reclaimed
/// bytes, the origin and initiator, the manifest's name and version and the first signer's key ID (no path).
fn audit_entry(
    c: &Caller,
    rec: &StagedArtifactRecord,
    node: [u8; 16],
    size_bytes: u64,
    now_unix_ms: u64,
) -> Result<Entry, ErrorCode> {
    let at = crate::mgmt::claim_audit::unix_ns(now_unix_ms).ok_or(err::ERR_INTERNAL)?;
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let details = proto::ExtPackageStagedRemoved {
        artifact_digest: rec.artifact.to_vec(),
        size_bytes,
        origin: c.origin as i32,
        initiator_id: c.initiator.to_vec(),
        package_name: rec.name.clone(),
        package_version: rec.version.clone(),
        publisher_key_id: rec
            .signers
            .first()
            .map(|s| s.key_id.clone())
            .unwrap_or_default(),
    };
    let ev = AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: id.as_bytes().to_vec(),
        kind_code: kinds::EXT_PACKAGE_STAGED_REMOVED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns: at,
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
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: c.principal.as_bytes().to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: rec.upload_id.as_bytes().to_vec(),
        }),
        action: ACTION_STAGED_DELETE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(AuditOutcome::Succeeded(proto::Succeeded {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::ExtPackageStagedRemoved(details)),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        ..Default::default()
    };
    let bytes = encode(&ev).map_err(|e| {
        tracing::warn!(error = ?e, "package staging: no audit record for the removal");
        err::ERR_INTERNAL
    })?;
    let version = u16::try_from(SCHEMA_VERSION).map_err(|_| err::ERR_INTERNAL)?;
    Ok((AUDIT_RECORD, version, bytes))
}

/// CP-012 PR 3c (review HIGH): whether `digest` is the storage release the role's last `RoleActivation` record or its
/// last `active` one names (the release a storage launch runs, or is being activated to). A fold that refuses the
/// frames answers `true` (fail closed: the release may be in use).
fn storage_in_use(frames: &[Frame], digest: &[u8; 32]) -> bool {
    use nv_stx_config::role_activation;
    let folds = role_activation::fold(frames.iter().map(|f| role_activation::Frame {
        seq: f.seq,
        record_type: f.record_type,
        payload_version: f.payload_version,
        payload: &f.payload,
    }));
    let Ok(folds) = folds else { return true };
    folds
        .get(&nv_stx_types::topology::ServiceRole::Storage.code())
        .is_some_and(|f| {
            f.last.record.artifact.0 == *digest
                || f.last_active
                    .as_ref()
                    .is_some_and(|a| a.record.artifact.0 == *digest)
        })
}
