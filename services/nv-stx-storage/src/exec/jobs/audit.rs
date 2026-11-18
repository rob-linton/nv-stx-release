//! S3.7 task 4a (WP-D2-07): the `ext.job.finished` audit event (SEAM-18 kind 0x00080014, nv-stx3's allocation of 18
//! November 2026, conditions 1-6; action 131) that the job step ending a hook delivery job writes, on the namespace's
//! T1 stream (outbox partition 0, `audit.required`), in that step's own transaction. The step moves the job from a
//! state it read as non-terminal by compare-and-set, so a job end has exactly one event: a re-run of the step finds
//! the job ended and writes nothing. Under an outbox grant the `FeedDelivery` gate admits exactly this write
//! (SEAM-03 INV-MD-02, nv-stx5; SEAM-14 S6.25 (F), nv-stx7). The actor is the system service `storage`, never a
//! principal; the details carry IDs, generations, counts and closed code names only, no object key, user metadata or
//! payload (CT-TEL-12).
//!
//! (S3.7 follow-up; nv-stx3's SEAM-18 ruling R45 of 18 November 2026) The `ext.job.replayed` event (kind 0x00080016,
//! action 135) of a dead-letter replay (SEAM-16 §3.18.1 `dead_letter --> queued`) has the same envelope and the same
//! path: written in the replay's own transaction, which moves the job from the dead-letter it read by compare-and-set,
//! so a committed replay has exactly one event and a refused or raced one has none. Its `replays` is the count after
//! the replay, so a job's trail reads `finished(r)`, `replayed(r + 1)`, `finished(r + 1)`. The replay runs under the
//! feed's maintenance scope (the timed revive), never under an outbox grant.

use nv_stx_errors::{NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{MetadataScope, OutboxEventDraft};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::job::{Job, JobState};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{AuditEventKind, BucketId, NodeId, OutboxEventKind};

use super::super::entropy::OsEntropy;

/// The `ext.job.finished` event's `action` (nv-stx3's allocation of 18 November 2026: no management route drives it).
pub(crate) const ACTION: u32 = 131;

/// The `ext.job.replayed` event's `action` (nv-stx3's ruling R45 of 18 November 2026: no management route drives it).
pub(crate) const REPLAYED_ACTION: u32 = 135;

/// The system actor and the live source's service.
const SERVICE: &str = "storage";

/// (S3.7 task 4a) The storage node a job-ending step's event names as its live source: the page context's issuer, or
/// the outbox grant's minter (both this storage instance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuditNode(pub(crate) NodeId);

/// A job state that ends the job (SEAM-16 §3.18.1).
pub(super) const fn terminal(s: JobState) -> bool {
    matches!(
        s,
        JobState::Succeeded | JobState::DeadLetter | JobState::Cancelled
    )
}

fn internal(what: &'static str) -> NvStxError {
    tracing::error!(reason = what, "ext.job: a job audit event was not built");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// The outbox draft of `b`'s `ext.job.finished` event: `b` is the job as the step leaves it (terminal), `bucket` its
/// event's bucket (the target), `now_ms` the step's clock.
///
/// # Errors
/// `ERR_INTERNAL` for a scope without a namespace, a non-terminal job, an ID draw that failed, or an event the SEAM-18
/// codec refuses (a wiring fault): the step then writes nothing and is retried.
pub(super) fn draft(
    scope: &MetadataScope,
    bucket: BucketId,
    node: AuditNode,
    b: &Job,
    now_ms: u64,
) -> Result<OutboxEventDraft, NvStxError> {
    use nv_stx_telemetry::audit::kinds::EXT_JOB_FINISHED;
    use nv_stx_telemetry::audit::proto::{self, ExtJobOutcome};
    let (outcome, outcome_code) = match b.job_state() {
        Some(JobState::Succeeded) => (ExtJobOutcome::Succeeded, String::new()),
        // (the SEAM-18 ruling's condition 2) the recorded SEAM-20 code name, never free text
        Some(JobState::DeadLetter) => (ExtJobOutcome::DeadLetter, b.outcome.clone()),
        Some(JobState::Cancelled) => (ExtJobOutcome::Cancelled, String::new()),
        _ => return Err(internal("the job did not end")),
    };
    // (the SEAM-18 ruling's condition 1) IDs, generations, counts and code names only
    let details = Details::ExtJobFinished(proto::ExtJobFinished {
        job_id: b.job_id.clone(),
        hook: b.hook.clone(),
        outcome: outcome as i32,
        outcome_code,
        lease_fence: b.fence,
        attempts: b.attempts,
        replays: b.replays,
        binding_id: b.binding_id.clone(),
        binding_generation: b.binding_generation,
        input_commit_id: b.input_commit_id.clone(),
        output_generation: b.output_generation.clone(),
    });
    event(
        scope,
        bucket,
        node,
        now_ms,
        (EXT_JOB_FINISHED, ACTION),
        details,
    )
}

/// (S3.7, ruling R45) The outbox draft of `b`'s `ext.job.replayed` event: `b` is the job as the replay leaves it
/// (queued, `replays` already counting this replay, its fence and last outcome kept), `bucket` the target, `now_ms` the
/// replay's clock.
///
/// # Errors
/// `ERR_INTERNAL` for a job that is not queued or counts no replay, a scope without a namespace, an ID draw that
/// failed, or an event the SEAM-18 codec refuses (a wiring fault): the replay then writes nothing.
pub(super) fn replayed_draft(
    scope: &MetadataScope,
    bucket: BucketId,
    node: AuditNode,
    b: &Job,
    now_ms: u64,
) -> Result<OutboxEventDraft, NvStxError> {
    use nv_stx_telemetry::audit::kinds::EXT_JOB_REPLAYED;
    use nv_stx_telemetry::audit::proto;
    if b.job_state() != Some(JobState::Queued) || b.replays == 0 {
        return Err(internal("the job was not replayed"));
    }
    // (ruling R45) the job, its replays after the replay, the kept fence and the last outcome as a code name; no
    // payload, no object key
    let details = Details::ExtJobReplayed(proto::ExtJobReplayed {
        job_id: b.job_id.clone(),
        hook: b.hook.clone(),
        replays: b.replays,
        lease_fence: b.fence,
        last_outcome_code: b.outcome.clone(),
        binding_id: b.binding_id.clone(),
        binding_generation: b.binding_generation,
    });
    event(
        scope,
        bucket,
        node,
        now_ms,
        (EXT_JOB_REPLAYED, REPLAYED_ACTION),
        details,
    )
}

/// The T1 envelope both job events share: the namespace's stream and partition 0, the live source `node`, the system
/// actor `storage`, the bucket as the target, `kind` and its `action`, the outcome succeeded, and `details`; encoded by
/// the SEAM-18 codec into an `audit.required` outbox draft.
fn event(
    scope: &MetadataScope,
    bucket: BucketId,
    node: AuditNode,
    now_ms: u64,
    (kind, action): (u32, u32),
    details: Details,
) -> Result<OutboxEventDraft, NvStxError> {
    use nv_stx_telemetry::audit::proto::{
        self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
        audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
    };
    let (Some(tenant), Some(namespace)) = (scope.tenant_id(), scope.namespace_id()) else {
        return Err(internal("the step's scope names no namespace"));
    };
    let audit_id = ids::mint::<Storage, AuditEventKind>(&mut OsEntropy::new())
        .map_err(|_| internal("no audit event ID"))?;
    let outbox_id = ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new())
        .map_err(|_| internal("no outbox event ID"))?;
    let now_ns = i64::try_from(now_ms.saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    let scope_t = TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: tenant.as_bytes().to_vec(),
        namespace_id: namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    let ev = AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: audit_id.as_bytes().to_vec(),
        kind_code: kind,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope_t.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: 0u16.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: now_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.0.as_bytes().to_vec(),
                service: SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        // (the SEAM-14 ruling's condition 2, nv-stx7) the system service, never a principal, live context or grant alike
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: SERVICE.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope_t),
            resource_kind: "bucket".into(),
            resource_id: bucket.as_bytes().to_vec(),
        }),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    };
    let data = nv_stx_telemetry::audit::encode(&ev).map_err(|e| {
        tracing::error!(
            kind_code = kind,
            err.reason = e.reason(),
            "ext.job: a job audit event refused by its codec"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    Ok(OutboxEventDraft {
        event_id: outbox_id,
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: now_ns,
        commit_id: None,
        policy_generation: scope.policy_generation().get(),
        trace_id: None,
        data,
    })
}

/// A fixed audit source for tests that end jobs.
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a constant non-zero test ID")]
pub(crate) fn test_audit_node() -> AuditNode {
    AuditNode(NodeId::from_bytes([0x6E; 16]).unwrap())
}
