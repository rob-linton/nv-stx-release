//! The T1 audit record of a one-sync withdrawal (S6.23 D2-2; SEAM-05 E11, SEAM-18 §3.7 T1): one SEAM-18
//! `io.object.withdrawn` event (0x00020004) per given-up answered PUT a DELETE withdraws (its `Abandoned` marker, S6.23
//! D2-1 and D2-3), written as an `audit.required` outbox event of the transaction that writes the marker, so the
//! withdrawal and its audit record commit together or not at all.
//!
//! - Stream: `Namespace(<tenant, namespace>)`, T1, partition = the object's outbox partition (the DELETE's
//!   `gc.handoff` partition, [`gc_handoff::partition`]).
//! - Source: live, `storage` on the context issuer's node; actor: the DELETE's principal; target: the bucket; action:
//!   the DELETE's operation code; request and trace ID: the DELETE's request ID. All of them come from the DELETE's
//!   kernel-minted context, never from the records.
//! - Details: the withdrawn PUT's commit ID and internal generation, and `withdrawn_by`: the DELETE's own commit ID on
//!   `delete_current`'s path, absent for a blind withdraw-only DELETE (D2-3 shape A), which publishes nothing and has no
//!   commit of its own; the request ID then ties the record to that DELETE (the SEAM-18 owner's rule, 10 November 2026).
//! - S6.23 M6b-2 (option R-a, the SEAM-18 owner's rule of 16 November 2026): a returning released node's start withdraws
//!   its own pending acks ([`WithdrawActor::Reconcile`]). Its records never read as a user DELETE: the actor is the
//!   node's system principal (a SEAM-18 `SystemActor`), the action the MGT code its caller passes (112
//!   `membership.reconcile`), no request or trace ID (the borrowed context gives scope only, as the replay's
//!   quarantine record), and `withdrawn_by` absent. Absent `withdrawn_by` with that action means the node's reconcile.
//! - The two IDs are kernel-minted by the caller ([`WithdrawalIds`](super::delete::WithdrawalIds)): object-io mints
//!   nothing.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::OutboxEventDraft;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::IO_OBJECT_WITHDRAWN;
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId};
use nv_stx_types::name::ObjectKey;

use super::delete::Pending;
use super::gc_handoff;

/// The source's `service`, storage's `svc`.
const SOURCE_SERVICE: &str = "storage";

/// Who withdraws, as its `io.object.withdrawn` records name it (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawActor {
    /// A DELETE: its context's principal, operation code and request ID.
    Delete,
    /// S6.23 M6b-2: a returning released node's start reconcile: the system actor `service` (the node's own system
    /// principal), the MGT `action` code, no request or trace ID.
    Reconcile {
        /// The SEAM-18 `SystemActor.service`.
        service: &'static str,
        /// The SEAM-17 action code (112 `membership.reconcile`).
        action: u32,
    },
}

/// The DELETE (or, S6.23 M6b-2, the node's reconcile) that withdraws, as its records name it.
pub(crate) struct Withdrawer<'a> {
    /// The DELETE's kernel-minted context: scope, principal, operation, request ID, issuer.
    pub(crate) ctx: &'a RequestContext,
    /// The bucket.
    pub(crate) bucket: BucketId,
    /// The key.
    pub(crate) key: &'a ObjectKey,
    /// When the DELETE runs (advisory).
    pub(crate) now_ns: i64,
    /// The commit the carrying transaction commits under (its own marker): each outbox row's `commit_id`.
    pub(crate) txn_commit: CommitId,
    /// S6.23 M6b-2: the actor of its records.
    pub(crate) actor: WithdrawActor,
    /// `withdrawn_by`: the DELETE's own commit, or `None` for a blind withdraw-only DELETE (D2-3).
    pub(crate) withdrawn_by: Option<CommitId>,
}

/// The `io.object.withdrawn` event of `p`, withdrawn by `by`, in outbox `partition`, unencoded.
pub(crate) fn event(by: &Withdrawer<'_>, p: &Pending, partition: u16) -> AuditEvent {
    let ctx = by.ctx;
    let ns = ctx.scope();
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: ns.tenant.as_bytes().to_vec(),
        namespace_id: ns.namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    // S6.23 M6b-2: a reconcile is never a user DELETE: the node's system principal and its MGT action, no request
    let (actor, action, request) = match by.actor {
        WithdrawActor::Delete => (
            ActorForm::Principal(proto::PrincipalActor {
                principal_id: ctx.principal().principal.as_bytes().to_vec(),
                ..Default::default()
            }),
            u32::from(ctx.operation().0),
            ctx.request_id().as_bytes().to_vec(),
        ),
        WithdrawActor::Reconcile { service, action } => (
            ActorForm::System(proto::SystemActor {
                service: service.into(),
            }),
            action,
            Vec::new(),
        ),
    };
    AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: p.ids.audit_event_id.as_bytes().to_vec(),
        kind_code: IO_OBJECT_WITHDRAWN,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: partition.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: by.now_ns,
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
        actor: Some(proto::Actor { actor: Some(actor) }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "bucket".into(),
            resource_id: by.bucket.as_bytes().to_vec(),
        }),
        action,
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
                commit_id: p.commit.as_bytes().to_vec(),
                internal_generation: p.generation.as_bytes().to_vec(),
                // absent (empty) exactly for a blind withdraw-only DELETE (D2-3)
                withdrawn_by: by
                    .withdrawn_by
                    .map(|c| c.as_bytes().to_vec())
                    .unwrap_or_default(),
            })),
        }),
        ..Default::default()
    }
}

/// The `audit.required` outbox draft carrying the encoded `io.object.withdrawn` event of `p`.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault: every field comes from the admitted
/// DELETE and the given-up commit, or a `withdrawn_by` naming the withdrawn commit itself), so nothing is withdrawn
/// without its audit record.
pub(crate) fn draft(by: &Withdrawer<'_>, p: &Pending) -> Result<OutboxEventDraft, NvStxError> {
    let partition = gc_handoff::partition(by.bucket, by.key);
    let data = encode(&event(by, p, partition)).map_err(|e| {
        tracing::error!(
            request_id = %by.ctx.request_id(),
            err.reason = e.reason(),
            "io.delete: the io.object.withdrawn audit event was refused by its codec; nothing is withdrawn"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    Ok(OutboxEventDraft {
        event_id: p.ids.outbox_event_id,
        class: EventClass::AuditRequired,
        partition,
        time_ns: by.now_ns,
        commit_id: Some(by.txn_commit),
        policy_generation: by.ctx.policy_generation().get(),
        trace_id: match by.actor {
            WithdrawActor::Delete => Some(*by.ctx.request_id().as_bytes()),
            WithdrawActor::Reconcile { .. } => None,
        },
        data,
    })
}
