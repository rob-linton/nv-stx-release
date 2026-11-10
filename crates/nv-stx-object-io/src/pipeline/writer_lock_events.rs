//! S4.6 writer locks, slice 3 step 2: what a lock transaction writes besides the record (SEAM-06 §3.18, §3.19; nv-stx5's
//! SEAM-03 OK and nv-stx3's SEAM-18 ruling of 9 November 2026).
//!
//! Every writer-lock state or ownership change (acquire, orphaning, reconcile, release, break) writes, in the lock's
//! own CP-019 transaction and one `emit_all` (one partition, one head read):
//! - a `lock.changed` outbox event (SEAM-03 §3.6.6) whose `data` is the [`LockChangeEvent`] v1 payload;
//! - an `audit.required` outbox event whose `data` is the SEAM-18 T1 `lk.writer_lock.*` record of that change, built
//!   as `published_audit`'s: actor the caller's principal (the breaker, for a break), target the bucket, action the
//!   request's operation code, outcome succeeded. Only `lk.writer_lock.broken` has details (the XO's ruling: an
//!   administrative override names its reason and the counter it named, SEAM-18 `LkWriterLockBroken`); a break is
//!   never recorded as `released`.
//!
//! A use-site orphaning (§3.11) and the reconcile or break it serves are one record write, but two changes: each gets
//! its pair, the orphaning's first. A heartbeat that only advances `heartbeat_seq` writes neither; a refused or
//! replayed operation writes nothing. Nothing here carries the key's bytes, a lock token, `lock_token_fp` or a hash of
//! either (INV-LK-40).
//!
//! `lk.writer_lock.acquire_denied` (A1, a refusal) has no lock transaction to ride in: [`audit_acquire_denied`] writes
//! it in a transaction of its own after the refused one (best effort in this slice; storage keeps the denial as the
//! answer whatever this returns).
//!
//! Partition: SHA-256(bucket_id ‖ esc(key)) mod P (SEAM-03 §3.12), the object's own, so a lock's events and its key's
//! publications share one ordered partition.

use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_locks::writer::{WriterLockRecord, WriterLockState};
use nv_stx_locks::{LockChangeEvent, LockIdentity, LockTransition};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, OutboxEventDraft, ScopePurpose,
    TxnOptions, outbox_partition_from_digest, stripe_hash_input,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_telemetry::audit::encode;
use nv_stx_telemetry::audit::kinds::{
    LK_WRITER_LOCK_ACQUIRE_DENIED, LK_WRITER_LOCK_ACQUIRED, LK_WRITER_LOCK_BROKEN,
    LK_WRITER_LOCK_ORPHANED, LK_WRITER_LOCK_RECONCILED, LK_WRITER_LOCK_RELEASED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditDetails, AuditEvent, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, OutboxEventId};

use super::publication::sha256;
use super::writer_lock::LockRequest;

const ORIGIN: &str = "nv-stx-object-io/pipeline.writer_lock_events";
/// The source's `service`, storage's `svc`.
const SOURCE_SERVICE: &str = "storage";

/// The most changes one lock transaction makes: a use-site orphaning and the reconcile or break it serves.
pub const MAX_CHANGES: usize = 2;

/// The kernel-minted IDs one lock operation's events take, drawn by the caller (SEAM-02 0x0022 and 0x00A3); object-io
/// mints nothing. Change `i` uses `lock_changed[i]`, `audit_outbox[i]` and `audit[i]`; the acquire denial uses index 0.
#[derive(Clone, Copy, Debug)]
pub struct LockEventIds {
    /// The `lock.changed` outbox events.
    pub lock_changed: [OutboxEventId; MAX_CHANGES],
    /// The `audit.required` outbox events.
    pub audit_outbox: [OutboxEventId; MAX_CHANGES],
    /// The SEAM-18 audit events they carry.
    pub audit: [AuditEventId; MAX_CHANGES],
}

/// One change a lock transaction made: the transition, the record before it (`None`: no record) and after it.
#[derive(Debug)]
pub(crate) struct Change<'r> {
    pub transition: LockTransition,
    pub before: Option<&'r WriterLockRecord>,
    pub after: &'r WriterLockRecord,
}

fn refuse(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// The outbox partition of the lock's key (module documentation).
pub(crate) fn partition_of(req: &LockRequest<'_>) -> u16 {
    let digest = sha256(&stripe_hash_input(
        req.bucket.as_bytes(),
        req.key.as_bytes(),
    ));
    let mut d = [0u8; 32];
    for (o, i) in d.iter_mut().zip(digest.iter()) {
        *o = *i;
    }
    outbox_partition_from_digest(&d)
}

/// The SEAM-18 kind of a change.
fn kind_of(t: LockTransition) -> Result<u32, NvStxError> {
    Ok(match t {
        LockTransition::Acquired => LK_WRITER_LOCK_ACQUIRED,
        LockTransition::Orphaned => LK_WRITER_LOCK_ORPHANED,
        LockTransition::Reconciled => LK_WRITER_LOCK_RECONCILED,
        LockTransition::Released => LK_WRITER_LOCK_RELEASED,
        LockTransition::Broken => LK_WRITER_LOCK_BROKEN,
        // not written by this release: no SEAM-18 row yet
        LockTransition::Transferred | LockTransition::RecoveryBlocked => {
            return Err(refuse(err::ERR_INTERNAL));
        }
    })
}

/// The T1 `lk.writer_lock.*` record of `kind` for `req`, unencoded (module documentation).
pub(crate) fn audit_event(
    req: &LockRequest<'_>,
    kind: u32,
    event_id: AuditEventId,
    partition: u16,
    outcome: Outcome,
    details: Option<Details>,
) -> AuditEvent {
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
        event_id: event_id.as_bytes().to_vec(),
        kind_code: kind,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: partition.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns: req.occurred_at_ns,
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
                principal_id: req.caller.as_bytes().to_vec(),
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
            outcome: Some(outcome),
        }),
        request_id: request.clone(),
        trace_id: request,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: details.map(|d| AuditDetails { details: Some(d) }),
        ..Default::default()
    }
}

fn draft(
    req: &LockRequest<'_>,
    event_id: OutboxEventId,
    class: EventClass,
    partition: u16,
    data: Vec<u8>,
) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id,
        class,
        partition,
        time_ns: req.occurred_at_ns,
        commit_id: Some(req.commit_id),
        policy_generation: req.ctx.policy_generation().get(),
        trace_id: Some(*req.ctx.request_id().as_bytes()),
        data,
    }
}

fn audit_draft(
    req: &LockRequest<'_>,
    kind: u32,
    i: usize,
    partition: u16,
    outcome: Outcome,
    details: Option<Details>,
) -> Result<OutboxEventDraft, NvStxError> {
    let (Some(outbox_id), Some(audit_id)) = (
        req.events.audit_outbox.get(i).copied(),
        req.events.audit.get(i).copied(),
    ) else {
        return Err(refuse(err::ERR_INTERNAL));
    };
    let data = encode(&audit_event(
        req, kind, audit_id, partition, outcome, details,
    ))
    .map_err(|e| {
        tracing::error!(
            request_id = %req.ctx.request_id(),
            err.reason = e.reason(),
            "io.writer_lock: an lk.writer_lock audit event was refused by its codec; nothing is written"
        );
        refuse(err::ERR_INTERNAL)
    })?;
    Ok(draft(
        req,
        outbox_id,
        EventClass::AuditRequired,
        partition,
        data,
    ))
}

/// The `lock.changed` and `audit.required` drafts of `changes`, in order (each change's `lock.changed` first).
///
/// # Errors
/// `ERR_INTERNAL` for more than [`MAX_CHANGES`] changes, a transition this release does not write, or a payload its
/// codec refuses (a wiring fault: every field comes from the admitted request and the records read), so no change
/// commits without its events.
pub(crate) fn drafts(
    req: &LockRequest<'_>,
    changes: &[Change<'_>],
    reason: &str,
) -> Result<Vec<OutboxEventDraft>, NvStxError> {
    let partition = partition_of(req);
    let ns = req.ctx.scope();
    let identity_digest = LockIdentity {
        tenant: ns.tenant,
        namespace: ns.namespace,
        bucket: req.bucket,
        key: req.key.clone(),
    }
    .digest();
    let mut out = Vec::with_capacity(2 * changes.len());
    for (i, c) in changes.iter().enumerate() {
        let Some(changed_id) = req.events.lock_changed.get(i).copied() else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let body = LockChangeEvent {
            transition: c.transition,
            identity_digest,
            bucket: req.bucket,
            lock_kind: c.after.kind,
            old_state: c.before.map(|b| b.state),
            new_state: c.after.state,
            fencing_counter_old: c.before.map(|b| b.fencing_counter),
            fencing_counter_new: c.after.fencing_counter,
            owner_principal: c.after.owner_principal,
            owner_session: c.after.owner_session,
            actor: req.caller,
            namespace_epoch: req.ctx.fencing().namespace_epoch,
            // only the break carries its request's reason
            reason: if c.transition == LockTransition::Broken {
                reason.to_owned()
            } else {
                String::new()
            },
        };
        let Some(data) = body.encode() else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        out.push(draft(
            req,
            changed_id,
            EventClass::LockChanged,
            partition,
            data,
        ));
        // the XO's ruling: an administrative break records its own kind with its reason and the counter it named (the
        // record's before the break, which break_lock required to equal the request's); every other change has none
        let details = match (c.transition, c.before) {
            (LockTransition::Broken, Some(b)) => {
                Some(Details::LkWriterLockBroken(proto::LkWriterLockBroken {
                    reason: reason.to_owned(),
                    expected_fencing_counter: b.fencing_counter.get(),
                }))
            }
            (LockTransition::Broken, None) => return Err(refuse(err::ERR_INTERNAL)),
            _ => None,
        };
        out.push(audit_draft(
            req,
            kind_of(c.transition)?,
            i,
            partition,
            Outcome::Succeeded(proto::Succeeded {}),
            details,
        )?);
    }
    Ok(out)
}

/// The changes a transition from `before` to `after` made (SEAM-06 §3.7 rows), with `orphaned` the use-site orphaning
/// that preceded it in the same transaction, if any. A write that moves no state, counter, owner or session (a
/// heartbeat that only advances `heartbeat_seq`) is no change.
pub(crate) fn changes<'r>(
    final_transition: LockTransition,
    before: Option<&'r WriterLockRecord>,
    orphaned: Option<&'r WriterLockRecord>,
    after: &'r WriterLockRecord,
) -> Vec<Change<'r>> {
    let mut out = Vec::with_capacity(MAX_CHANGES);
    let mut from = before;
    if let Some(o) = orphaned
        && before.is_some_and(|b| b.state == WriterLockState::Active)
    {
        out.push(Change {
            transition: LockTransition::Orphaned,
            before,
            after: o,
        });
        from = Some(o);
    }
    out.push(Change {
        transition: final_transition,
        before: from,
        after,
    });
    out
}

/// `lk.writer_lock.acquire_denied` for an acquire refused with `denied` (module documentation): one `audit.required`
/// event in a transaction of its own, after the refused one, which wrote nothing; it commits with the standalone marker
/// of the request's own commit identity, which the refused transaction never wrote.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for a bucket that is not the context's; `ERR_INTERNAL` for an audit event its codec
/// refuses; the store's errors. The caller answers the denial whatever this returns.
pub async fn audit_acquire_denied<Md: MetadataAuthority>(
    md: &Md,
    req: &LockRequest<'_>,
    denied: ErrorCode,
) -> Result<(), NvStxError> {
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    let Some(reason) = denied.name() else {
        return Err(refuse(err::ERR_INTERNAL));
    };
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let marker = MarkerPut::standalone(PublicationMarker {
        commit_id: req.commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: req.bucket.as_bytes().to_vec(),
        key: req.key.as_bytes().to_vec(),
        generation: req.marker_generation.as_bytes().to_vec(),
        expires_after_ns: 0,
    })?;
    let ev = audit_draft(
        req,
        LK_WRITER_LOCK_ACQUIRE_DENIED,
        0,
        partition_of(req),
        Outcome::Denied(proto::Denied {
            reason: reason.into(),
        }),
        None,
    )?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
        .await?;
    if let Err(e) = txn.emit(ev).await {
        let _ = txn.rollback().await;
        return Err(e);
    }
    txn.commit(Some(marker)).await.map(|_| ())
}
