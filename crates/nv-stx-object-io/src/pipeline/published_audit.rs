//! The T1 audit record of a publication, a PUT's or (S6.25) a CompleteMultipartUpload's (WP-D0-11 (S1.11) (e) slice 1;
//! SEAM-05 E11, SEAM-18 §3.7 T1; the SEAM-18 owner's ruling of 11 November 2026: a Complete publishes a version, so
//! it writes the same kind, one record per committed version, never per part): one SEAM-18
//! `io.object.published` event (0x00020001), written as the `audit.required` outbox event of the publication's own
//! transaction (SEAM-03 §3.12 `emit`), so the version and its audit record commit together or not at all.
//!
//! - Stream: `Namespace(<tenant, namespace>)`, T1, partition = the outbox partition (2 bytes big-endian), the same
//!   number as the event's [`OutboxPosition`](nv_stx_metadata::authority::OutboxPosition).
//! - Source: live, `storage` on the context issuer's node; actor: the request's principal; target: the bucket; action:
//!   the publishing operation (a PUT's request operation; a Complete's is always CompleteMultipartUpload, also under a
//!   crash replay's recovery context, which names PutObject); request and trace ID: the request ID (the lb roots the trace there, INV-TEL-45).
//! - Details: commit ID, internal generation, public version ID (`null`: the pilot publishes unversioned) and the
//!   version's sequence number.
//! - The two IDs are kernel-minted by the caller (SEAM-02 0x00A3 and 0x0022): object-io mints nothing.

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::{
    OutboxEventDraft, outbox_partition_from_digest, stripe_hash_input,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::IO_OBJECT_PUBLISHED;
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};

use nv_stx_types::context::{OperationCode, RequestContext};
use nv_stx_types::id::{AuditEventId, BucketId, CommitId, InternalGenerationId, OutboxEventId};
use nv_stx_types::name::ObjectKey;

use super::publication::{PublishRequest, sha256};

/// The source's `service`, storage's `svc`.
const SOURCE_SERVICE: &str = "storage";
/// The public version ID of an unversioned publication (S3's `null`).
const NULL_VERSION: &str = "null";

/// The one committed version a T1 `io.object.published` record names, and the record's kernel-minted IDs.
pub(crate) struct Published<'a> {
    pub(crate) ctx: &'a RequestContext,
    pub(crate) bucket: BucketId,
    pub(crate) key: &'a ObjectKey,
    pub(crate) generation: InternalGenerationId,
    pub(crate) commit_id: CommitId,
    /// The `io.object.published` event's ID (SEAM-02 0x00A3).
    pub(crate) audit_event_id: AuditEventId,
    /// The `audit.required` outbox event's ID (SEAM-02 0x0022).
    pub(crate) outbox_event_id: OutboxEventId,
    /// When the publication commits (informational, never a decision).
    pub(crate) at_ns: i64,
    /// The record's `action`: the operation that published the version. A PUT's is its context's; a Complete's is
    /// always CompleteMultipartUpload, also when a crash replay publishes it under the kernel's recovery context (whose
    /// operation is PutObject).
    pub(crate) action: OperationCode,
}

impl<'a> Published<'a> {
    /// The record of a PUT publication `req`.
    pub(crate) fn of_put(req: &'a PublishRequest<'a>) -> Self {
        Self {
            ctx: req.ctx,
            bucket: req.put.bucket,
            key: &req.put.key,
            generation: req.put.generation,
            commit_id: req.commit_id,
            audit_event_id: req.audit_event_id,
            outbox_event_id: req.outbox_event_id,
            at_ns: req.committed_at_ns,
            action: req.ctx.operation(),
        }
    }
}

/// The outbox partition of the PUT's object: SHA-256(bucket_id ‖ esc(key)) mod P (SEAM-03 §3.12).
pub(crate) fn partition_of(req: &PublishRequest<'_>) -> u16 {
    object_partition(req.put.bucket, &req.put.key)
}

/// The outbox partition of `key` in `bucket`: SHA-256(bucket_id ‖ esc(key)) mod P (SEAM-03 §3.12).
pub(crate) fn object_partition(bucket: BucketId, key: &ObjectKey) -> u16 {
    let digest = sha256(&stripe_hash_input(bucket.as_bytes(), key.as_bytes()));
    let mut d = [0u8; 32];
    for (o, i) in d.iter_mut().zip(digest.iter()) {
        *o = *i;
    }
    outbox_partition_from_digest(&d)
}

/// The `io.object.published` event of `p` at version `version_seq`, in outbox `partition`, unencoded.
pub(crate) fn event_of(p: &Published<'_>, partition: u16, version_seq: u64) -> AuditEvent {
    let ctx = p.ctx;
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
        event_id: p.audit_event_id.as_bytes().to_vec(),
        kind_code: IO_OBJECT_PUBLISHED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: partition.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: p.at_ns,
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
            resource_id: p.bucket.as_bytes().to_vec(),
        }),
        action: u32::from(p.action.0),
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: request.clone(),
        trace_id: request,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(AuditDetails {
            details: Some(Details::IoObjectPublished(proto::IoObjectPublished {
                commit_id: p.commit_id.as_bytes().to_vec(),
                internal_generation: p.generation.as_bytes().to_vec(),
                public_version_id: NULL_VERSION.into(),
                version_seq,
            })),
        }),
        ..Default::default()
    }
}

/// The `audit.required` outbox draft carrying the encoded `io.object.published` event of `req` at `version_seq`.
///
/// # Errors
/// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault: every field comes from the admitted
/// request), so nothing is published without its audit record.
pub(crate) fn draft(
    req: &PublishRequest<'_>,
    version_seq: u64,
) -> Result<OutboxEventDraft, NvStxError> {
    draft_of(&Published::of_put(req), version_seq)
}

/// The `audit.required` outbox draft carrying the encoded `io.object.published` event of `p` at `version_seq`, in the
/// object's partition.
///
/// # Errors
/// As [`draft`].
pub(crate) fn draft_of(
    p: &Published<'_>,
    version_seq: u64,
) -> Result<OutboxEventDraft, NvStxError> {
    let partition = object_partition(p.bucket, p.key);
    let data = encode(&event_of(p, partition, version_seq)).map_err(|e| {
        tracing::error!(
            request_id = %p.ctx.request_id(),
            err.reason = e.reason(),
            "io.publish: the io.object.published audit event was refused by its codec; nothing is published"
        );
        NvStxError::builder(err::ERR_INTERNAL).build()
    })?;
    Ok(OutboxEventDraft {
        event_id: p.outbox_event_id,
        class: EventClass::AuditRequired,
        partition,
        time_ns: p.at_ns,
        commit_id: Some(p.commit_id),
        policy_generation: p.ctx.policy_generation().get(),
        trace_id: Some(*p.ctx.request_id().as_bytes()),
        data,
    })
}
