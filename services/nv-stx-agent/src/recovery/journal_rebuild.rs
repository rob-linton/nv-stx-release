//! `POST /v1/recovery/journal/rebuild` on `agent.recovery.local` (SEAM-17 §3.19 Journal rebuild row: "From the last
//! valid snapshot and readable frames; never resets identity or floors"; WP-D1-18 S2.18). A restart of nv-stx-agent is
//! the documented first remedy for a read-only host journal (its open runs this recovery); this route is the in-place
//! alternative, for a recovery session that exists while the journal is read-only after an I/O error.
//!
//! [`super::socket`] verifies the recovery session and reads the JSON body; [`rebuild`] then:
//!
//! 1. runs the standing check of `GET /v1/recovery` ([`super::login::standing_session`]); a body that is not the strict
//!    [`RecoveryJournalRebuild`] is 400;
//! 2. under the journal's lock, held throughout ([`super::policy::RecoveryHost::rebuild_journal`]), runs Phase A
//!    ([`crate::journal::store::Store::rebuild_plan`]): nothing written;
//! 3. `apply: false` answers the plan (`not_needed`, `rebuildable` or `not_rebuildable` with its reason), unaudited (a
//!    read, like the evidence);
//! 4. `apply: true` on a writable journal answers `not_needed` (nothing done, nothing audited); a plan that refuses is
//!    503 `MGT_LOCAL_PERSIST_FAILED` (`TEL_AUDIT_RESERVE_FULL` at the audit share's `recovery-floor`), nothing done;
//!    otherwise [`crate::journal::store::Store::rebuild`] cuts, verifies, reopens and writes this route's J1
//!    `mgt.recovery.journal_rebuilt` record (action 88, origin recovery, `origin_flags` bit 1, the recovery principal and
//!    session as actor, the node as target) as the first append on the reopened journal (SEAM-19 owner rulings Q2
//!    (a)-(f)). Every failure leaves the journal read-only with nothing appended, and answers 503
//!    `MGT_LOCAL_PERSIST_FAILED`, or `ERR_OUTCOME_UNKNOWN` with the request to reconcile by when the record's own write
//!    failed;
//! 5. after a rebuild, the two journal owners that latch on an unknown outcome (the bootstrap store and the identity
//!    floors) refold as their open does, on the frames the rebuild proved acknowledged: what a restart would do.
//!
//! No provider callback, broker, TiKV or CP-023 call. Never identity, floors or recovery policy rewritten; a journal
//! damaged at open is refused (owner ruling Q1: a later slice). No key bytes, token, nonce or file path in the answer or
//! the record. Naturally repeatable: no Idempotency-Key; a second apply finds the journal writable.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, err, mgt, tel};
use nv_stx_mgmt_api::recovery::{
    JOURNAL_REBUILD_REMEDY, JournalRebuildDropped, JournalRebuildOutcome, JournalRebuildPreserved,
    JournalRebuildReason, JournalRebuildState, RecoveryJournalRebuild,
    RecoveryJournalRebuildReport,
};
use nv_stx_telemetry::audit::DecodedAuditEvent;
use nv_stx_telemetry::audit::proto::{
    self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, RequestId};

use super::login::{ORIGIN_RECOVERY_ROLE, Reply, now_ms, standing_session};
use crate::journal::store::rebuild::rule_name;
use crate::journal::store::{PersistError, RebuildError, RebuildPlan, RebuildRefusal, Rebuilt};
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{ClaimHost, Refusal, request_reconcile};

/// SEAM-17's MGT audit_code of `recovery.journal.rebuild` (the registry row's `audit_code`).
pub(crate) const ACTION_RECOVERY_JOURNAL_REBUILD: u32 = 88;
/// The route's operation name (`details.common.operation_name`).
const OPERATION: &str = "recovery.journal.rebuild";

/// What [`super::policy::RecoveryHost::rebuild_journal`] did under the journal's lock.
pub(crate) enum JournalRebuild {
    /// Phase A only: a dry run, or an apply the plan refuses.
    Planned(RebuildPlan),
    /// Rebuilt, its audit record written.
    Rebuilt(Rebuilt),
    /// An apply that failed after the plan allowed it; the journal is read-only.
    Failed(RebuildPlan, RebuildError),
}

/// The `mgt.recovery.journal_rebuilt` event of recovery session `session_id` of `principal` on `node` at
/// `occurred_unix_ns`, answering `rq`: what was cut, and the session key named by its `key_id` text only.
#[allow(clippy::too_many_arguments)]
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    session_id: [u8; 16],
    key_id: &str,
    (truncated_bytes, unacknowledged_frames): (u64, u64),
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
        kind_code: nv_stx_telemetry::audit::kinds::MGT_RECOVERY_JOURNAL_REBUILT,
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
        action: ACTION_RECOVERY_JOURNAL_REBUILD,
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
            details: Some(Details::MgtRecoveryJournalRebuilt(
                proto::MgtRecoveryJournalRebuilt {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::Recovery as i32,
                        operation_name: OPERATION.into(),
                        route_registry_version: 1,
                        accepted_async: false,
                    }),
                    truncated_bytes,
                    unacknowledged_frames,
                    key_id: key_id.to_owned(),
                },
            )),
        }),
        ..Default::default()
    }
}

/// The wire reason of a plan's refusal.
fn reason_of(r: RebuildRefusal) -> JournalRebuildReason {
    match r {
        RebuildRefusal::JournalWritable => JournalRebuildReason::JournalWritable,
        RebuildRefusal::Damaged => JournalRebuildReason::Damaged,
        RebuildRefusal::UnacknowledgedFramesDurable => {
            JournalRebuildReason::UnacknowledgedFramesDurable
        }
        RebuildRefusal::CompactionPending => JournalRebuildReason::CompactionPending,
        RebuildRefusal::AuditFloor => JournalRebuildReason::AuditFloor,
        RebuildRefusal::Unreadable => JournalRebuildReason::Unreadable,
    }
}

/// The code an apply the plan refuses is answered with: the audit floor's own, else the persistence code.
fn refusal_code(r: RebuildRefusal) -> ErrorCode {
    match r {
        // SEAM-18 INV-TEL-02: one code for a full audit reserve (OD-TEL-17)
        RebuildRefusal::AuditFloor => tel::TEL_AUDIT_RESERVE_FULL,
        _ => mgt::MGT_LOCAL_PERSIST_FAILED,
    }
}

/// The parts of a report a request decides.
struct Found<'a> {
    applied: bool,
    outcome: JournalRebuildOutcome,
    reason: Option<RebuildRefusal>,
    plan: &'a RebuildPlan,
    /// After a rebuild: its audit record's seq (the journal is writable and holds one more frame).
    audit_seq: Option<u64>,
}

/// The 200 for `f`.
fn report(host: &ClaimHost, policy_generation: u64, f: &Found<'_>) -> Reply {
    let Ok(checked_at) = host.wall(now_ms(host)) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let p = f.plan;
    let journal = match f.audit_seq {
        Some(seq) => JournalRebuildState {
            writable: true,
            read_only_reason: None,
            open_rule: p.open_rule.map(|r| rule_name(r).to_owned()),
            snapshot_seq: p.snapshot_seq.to_string(),
            last_seq: seq.to_string(),
            records: p.records.saturating_add(1).to_string(),
        },
        None => JournalRebuildState {
            writable: p.read_only.is_none(),
            read_only_reason: p.read_only.as_ref().map(|r| r.wire_name().to_owned()),
            open_rule: p.open_rule.map(|r| rule_name(r).to_owned()),
            snapshot_seq: p.snapshot_seq.to_string(),
            last_seq: p.last_seq.to_string(),
            records: p.records.to_string(),
        },
    };
    let body = RecoveryJournalRebuildReport {
        node_id: host.node.to_text(),
        checked_at,
        applied: f.applied,
        outcome: f.outcome,
        reason: f.reason.map(reason_of),
        journal,
        dropped: JournalRebuildDropped {
            truncated_bytes: p.truncated_bytes.to_string(),
            unacknowledged_frames: p.unacknowledged_frames.to_string(),
            temporary_files: p.temporary_files.to_string(),
        },
        preserved: JournalRebuildPreserved {
            node_id: host.node.to_text(),
            floors_seq: p.floors_seq.map(|s| s.to_string()),
            recovery_policy_generation: Some(policy_generation.to_string()),
        },
        remedy: JOURNAL_REBUILD_REMEDY.to_owned(),
    };
    serde_json::to_vec(&body).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(200, b),
    )
}

/// The strict request body; `None` for anything else.
fn parse(body: &[u8]) -> Option<RecoveryJournalRebuild> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

/// The two journal owners that latch on an unknown outcome refold as their open does (module doc, step 5).
fn refold_owners(host: &ClaimHost) {
    if let Err(e) = host.store.refold_after_rebuild() {
        tracing::warn!(error = ?e, "recovery journal rebuild: the bootstrap store did not refold");
    }
    if let Some(dev) = host.devmode.as_ref()
        && let Err(e) = dev.refold_floors_after_rebuild()
    {
        tracing::warn!(error = %e, "recovery journal rebuild: the identity floors did not refold");
    }
}

/// `POST /v1/recovery/journal/rebuild` for the verified recovery session `v` with `body`, answering `rq`.
pub(crate) fn rebuild(host: &ClaimHost, v: &VerifiedSession, body: &[u8], rq: &RequestId) -> Reply {
    let (policy, session) = match standing_session(host, v) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(req) = parse(body) else {
        return Reply::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    let at = host.store.now_unix_ns();
    let make = |plan: &RebuildPlan| -> Option<DecodedAuditEvent> {
        let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new())).ok()?;
        let ev = event(
            *id.as_bytes(),
            *host.node.as_bytes(),
            at?,
            *v.principal_id.as_bytes(),
            *v.session_id.as_bytes(),
            &session.key_id,
            (plan.truncated_bytes, plan.unacknowledged_frames),
            rq,
        );
        let bytes = nv_stx_telemetry::audit::encode(&ev).ok()?;
        nv_stx_telemetry::audit::decode(&bytes).ok()
    };
    // SEAM-17 INV-MGT-34: a journal that cannot rebuild is an error, never a silent success
    let Some(done) = host.recovery.rebuild_journal(req.apply, make) else {
        return Reply::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let generation = policy.policy_generation;
    match done {
        JournalRebuild::Planned(plan) => {
            let found = |outcome, reason| Found {
                applied: false,
                outcome,
                reason,
                plan: &plan,
                audit_seq: None,
            };
            match (req.apply, plan.refusal) {
                (_, Some(RebuildRefusal::JournalWritable)) => report(
                    host,
                    generation,
                    &found(
                        JournalRebuildOutcome::NotNeeded,
                        Some(RebuildRefusal::JournalWritable),
                    ),
                ),
                (false, None) => report(
                    host,
                    generation,
                    &found(JournalRebuildOutcome::Rebuildable, None),
                ),
                (false, Some(r)) => report(
                    host,
                    generation,
                    &found(JournalRebuildOutcome::NotRebuildable, Some(r)),
                ),
                (true, r) => {
                    tracing::warn!(
                        f.session_id = %v.session_id.to_text(),
                        reason = ?r,
                        "recovery journal rebuild: refused by the plan; nothing cut, nothing appended"
                    );
                    Reply::Refused(Refusal::problem(
                        r.map_or(mgt::MGT_LOCAL_PERSIST_FAILED, refusal_code),
                    ))
                }
            }
        }
        JournalRebuild::Rebuilt(r) => {
            refold_owners(host);
            tracing::info!(
                f.session_id = %v.session_id.to_text(),
                f.truncated_bytes = r.plan.truncated_bytes,
                f.audit_seq = r.audit_seq,
                "recovery journal rebuild: rebuilt in place and audited"
            );
            report(
                host,
                generation,
                &Found {
                    applied: true,
                    outcome: JournalRebuildOutcome::Rebuilt,
                    reason: None,
                    plan: &r.plan,
                    audit_seq: Some(r.audit_seq),
                },
            )
        }
        JournalRebuild::Failed(plan, e) => {
            tracing::warn!(
                f.session_id = %v.session_id.to_text(),
                f.truncated_bytes = plan.truncated_bytes,
                error = %e,
                "recovery journal rebuild: not rebuilt; the journal stays read-only"
            );
            Reply::Refused(match e {
                // SEAM-20 INV-ERR-13: the record's write failed, so it may be durable: unknown, never "nothing written"
                RebuildError::Audit(PersistError::Io(_)) => {
                    Refusal::outcome_unknown(request_reconcile(rq))
                }
                RebuildError::Audit(PersistError::AuditReserveFull) => {
                    Refusal::problem(tel::TEL_AUDIT_RESERVE_FULL)
                }
                RebuildError::Refused(r) => Refusal::problem(refusal_code(r)),
                _ => Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED),
            })
        }
    }
}
