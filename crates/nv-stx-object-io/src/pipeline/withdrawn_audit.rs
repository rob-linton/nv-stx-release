//! The T1 audit record of a one-sync withdrawal (S6.23 D2-2; SEAM-05 E11, SEAM-18 §3.7 T1): one SEAM-18
//! `io.object.withdrawn` event (0x00020002) per given-up answered PUT a committed DELETE withdraws (its `Abandoned`
//! marker, S6.23 D2-1), written as an `audit.required` outbox event of the DELETE's own transaction, so the withdrawal
//! and its audit record commit together or not at all.
//!
//! - Stream: `Namespace(<tenant, namespace>)`, T1, partition = the object's outbox partition (the DELETE's
//!   `gc.handoff` partition, [`gc_handoff::partition`]).
//! - Source: live, `storage` on the context issuer's node; actor: the DELETE's principal; target: the bucket; action:
//!   the DELETE's operation code; request and trace ID: the DELETE's request ID.
//! - Details: the withdrawn PUT's commit ID and internal generation, and the DELETE's commit ID (`withdrawn_by`).
//! - The two IDs are kernel-minted by the caller ([`Withdrawal`]): object-io mints nothing.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::IO_OBJECT_WITHDRAWN;
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};

use super::delete::{DeleteRequest, Withdrawal};
use super::gc_handoff;

/// The source's `service`, storage's `svc`.
const SOURCE_SERVICE: &str = "storage";

/// The `io.object.withdrawn` event of `w`, withdrawn by the DELETE `req`, in outbox `partition`, unencoded.
pub(crate) fn event(req: &DeleteRequest<'_>, w: &Withdrawal, partition: u16) -> AuditEvent {
    let ctx = req.ctx;
    let ns = ctx.scope();
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: ns.tenant.as_bytes().to_vec(),
        namespace_id: ns.namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    let request = ctx.request_id().as_bytes().to_vec();
    AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: w.audit_event_id.as_bytes().to_vec(),
        kind_code: IO_OBJECT_WITHDRAWN,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: partition.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: req.now_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: ctx.issuer().node.as_bytes().to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: ctx.principal().principal.as_bytes().to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "bucket".into(),
            resource_id: req.bucket.as_bytes().to_vec(),
        }),
        action: u32::from(ctx.operation().0),
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: request.clone(),
        trace_id: request,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::IoObjectWithdrawn(proto::IoObjectWithdrawn {
                commit_id: w.commit.as_bytes().to_vec(),
                internal_generation: w.generation.as_bytes().to_vec(),
                withdrawn_by: req.commit_id.as_bytes().to_vec(),
            })),
        }),
        ..Default::default()
    }
}

/// The `audit.required` outbox draft carrying the encoded `io.object.withdrawn` event of `w`.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault: every field comes from the admitted
/// DELETE and the given-up commit, or a `Withdrawal` naming the DELETE's own commit), so nothing is withdrawn without
/// its audit record.
pub(crate) fn draft(
    req: &DeleteRequest<'_>,
    w: &Withdrawal,
) -> Result<OutboxEventDraft, NvStxError> {
    let partition = gc_handoff::partition(req.bucket, req.key);
    let data = encode(&event(req, w, partition)).map_err(|e| {
        tracing::error!(
            request_id = %req.ctx.request_id(),
            err.reason = e.reason(),
            "io.delete: the io.object.withdrawn audit event was refused by its codec; nothing is withdrawn"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    Ok(OutboxEventDraft {
        event_id: w.outbox_event_id,
        class: EventClass::AuditRequired,
        partition,
        time_ns: req.now_ns,
        commit_id: Some(req.commit_id),
        policy_generation: req.ctx.policy_generation().get(),
        trace_id: Some(*req.ctx.request_id().as_bytes()),
        data,
    })
}
