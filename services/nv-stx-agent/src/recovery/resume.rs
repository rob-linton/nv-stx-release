//! `POST /v1/recovery/resume` on `agent.recovery.local` (SEAM-17 §3.19 Resume row: "Re-evaluates readiness; ordinary
//! APIs resume when their authorities are present"; WP-D1-18 slice 3). [`super::socket`] verifies the recovery session
//! and frames the bodiless `POST`; [`resume`] then:
//!
//! 1. runs the standing check `GET /v1/recovery` and the evidence run ([`super::login::standing_session`]);
//! 2. writes the J1 `mgt.recovery.resumed` record through the journal, first: action 83, origin recovery,
//!    `origin_flags` bit 1, the recovery principal and its session as the actor, the node as the target, and in the
//!    details whether a reconcile is requested and the session key's `key_id`. A journal that cannot persist it (the
//!    audit reserve full, read-only) refuses the request with `MGT_LOCAL_PERSIST_FAILED` and nothing is requested; a
//!    failed write is `ERR_OUTCOME_UNKNOWN` with the request to reconcile by, and nothing is requested either;
//! 3. asks the provider ticker to recompute the run set from the journal
//!    ([`crate::mgmt::package::PackageHost::request_provider_reconcile`], non-blocking); without a packages store or a
//!    provider set nothing is asked and the answer says so;
//! 4. answers 200 with [`RecoveryResumed`]: the providers section the evidence reports and the `GET /v1/readiness`
//!    body.
//!
//! No provider callback, broker or TiKV call. No token, nonce or key byte in the body or the record. Naturally
//! repeatable: no Idempotency-Key, and each call writes its own record.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::local::StoreError;
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{err, mgt};
use nv_stx_mgmt_api::recovery::RecoveryResumed;
use nv_stx_telemetry::audit::proto::{
    self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, RequestId};

use super::login::{ORIGIN_RECOVERY_ROLE, Reply, now_ms, standing_session};
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{ClaimHost, Refusal, request_reconcile};

/// SEAM-17's MGT audit_code of `recovery.resume` (the registry row's `audit_code`).
pub(crate) const ACTION_RECOVERY_RESUME: u32 = 83;
/// The route's operation name (`details.common.operation_name`).
const OPERATION: &str = "recovery.resume";

/// The `mgt.recovery.resumed` event of recovery session `session_id` of `principal` on `node` at `occurred_unix_ns`,
/// answering `rq`: the session key named by its `key_id` text only, never key bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    session_id: [u8; 16],
    key_id: &str,
    reconcile_requested: bool,
    rq: &RequestId,
) -> proto::AuditEvent {
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::MGT_RECOVERY_RESUMED,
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
            resource_kind: "node".into(),
            resource_id: vec![],
        }),
        action: ACTION_RECOVERY_RESUME,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        // SEAM-20 INV-ERR-13: the request this record answers, so an unknown outcome reconciles by request ID
        request_id: rq.as_bytes().to_vec(),
        // origin_flags bit 1, recovery-role (SEAM-18 §3.5)
        origin_flags: ORIGIN_RECOVERY_ROLE,
        details: Some(proto::AuditDetails {
            details: Some(Details::MgtRecoveryResumed(proto::MgtRecoveryResumed {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::Recovery as i32,
                    operation_name: OPERATION.into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                reconcile_requested,
                key_id: key_id.to_owned(),
            })),
        }),
        ..Default::default()
    }
}

/// Writes the session's `mgt.recovery.resumed` record through the journal (one durable append).
fn write_resumed(
    host: &ClaimHost,
    v: &VerifiedSession,
    key_id: &str,
    reconcile_requested: bool,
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
        key_id,
        reconcile_requested,
        rq,
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).map_err(|_| StoreError::Unavailable)?;
    host.store.append_audit_bytes(&bytes)
}

/// `POST /v1/recovery/resume` for the verified recovery session `v`, answering `rq`.
pub(crate) fn resume(host: &ClaimHost, v: &VerifiedSession, rq: &RequestId) -> Reply {
    let (_, session) = match standing_session(host, v) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Ok(resumed_at) = host.wall(now_ms(host)) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    // the provider set is attached once at start and never removed, so this is what the request below will do
    let reconcile_requested = host.packages.as_ref().is_some_and(|p| p.has_provider_set());
    // SEAM-17 INV-MGT-07: the record is durable before anything is asked; a journal that cannot persist it refuses
    // the request and nothing is asked (WP-D1-18 task 5)
    if let Err(e) = write_resumed(host, v, &session.key_id, reconcile_requested, rq) {
        tracing::warn!(
            f.session_id = %v.session_id.to_text(),
            error = ?e,
            "recovery resume: the audit record was not written; nothing was asked"
        );
        return Reply::Refused(if e == StoreError::OutcomeUnknown {
            // SEAM-20 INV-ERR-13: the record may be durable, so the outcome is unknown, never "nothing written"
            Refusal::outcome_unknown(request_reconcile(rq))
        } else {
            Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED)
        });
    }
    if reconcile_requested && let Some(p) = host.packages.as_ref() {
        // non-blocking: the provider set's ticker recomputes the run set from the journal at its next tick
        p.request_provider_reconcile();
    }
    tracing::info!(
        f.session_id = %v.session_id.to_text(),
        reconcile_requested,
        "recovery resume: audited; readiness re-evaluated"
    );
    // the record and the reconcile are done: an unreadable installed count must not turn this into a refusal
    let Some(readiness) = crate::mgmt::session::resume_readiness_body(host) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let body = RecoveryResumed {
        node_id: host.node.to_text(),
        resumed_at,
        reconcile_requested,
        providers: super::evidence::providers(host),
        readiness,
    };
    serde_json::to_vec(&body).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(200, b),
    )
}
