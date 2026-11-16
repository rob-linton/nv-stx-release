//! S4.20 slice 1: the LB adapter's one write, `AppendMeterCheckpoint` (SEAM-03 §3.16, INV-MD-61, CT-MD-56; SEAM-25
//! §3.9-§3.10, INV-BIL-30, INV-BIL-31), as one CP-019 transaction (SEAM-03 owner's rulings Q1, Q2 and Q5).
//!
//! - **Scope.** Only the self-marked `LbAdapter` scope of the request's namespace that names the request's producer
//!   (`MetadataScope::for_lb_meter_append`, the sealed door of `nv-stx-metadata/mint-lb-meter`). The store's gate
//!   admits under it only outbox partition 0 (event inserts and the head's compare-and-set), that producer's
//!   Idempotency `0x0B` rows (get, insert-if-absent) and the NsPolicy stripe-0 get (`nv_stx_metadata::scope_gate`).
//! - **Parts first.** Each part is decoded with SEAM-25's evidence decoder before anything is read. It must be a
//!   `CounterCheckpoint` whose producer, kind, index, boot epoch and seq equal the request's, and whose `part`/`parts`
//!   are its position and the request's part count. Anything else is `BIL_EVIDENCE_REJECTED`, nothing read or written.
//! - **One transaction.** The producer's `0x0B` record of the checkpoint is read, keyed by the full 32-byte SHA-256
//!   of `"nvstx.meter-ckpt.v1" ‖ boot_epoch ‖ seq` ([`checkpoint_digest`]). Present with the same binding digest
//!   ([`binding_digest`], over the whole request), the answer is `Duplicate` with the stored first commit order and
//!   nothing is written. Present with another digest, `BIL_EVIDENCE_REJECTED` and nothing is written: a sealed
//!   checkpoint is resent byte-identical (INV-BIL-31), so a changed body under the same `(producer, boot_epoch, seq)`
//!   is never a duplicate. Absent: NsPolicy stripe 0 gives the events' policy generation, one `metering.evidence`
//!   event per part is emitted on partition 0 (consecutive commit orders), the `0x0B` record naming the first part's
//!   order is inserted if absent, and the commit is self-marked (the scope's CommitId, no marker row). All of it
//!   commits together or not at all; two first appends of one checkpoint race on the `0x0B` insert (`MD_CONFLICT`).
//! - **Retention.** These `0x0B` rows grow one per checkpoint and nothing trims them yet (MINOR-LOG row of 16 November
//!   2026): a bound is owed before any product enable.

use aws_lc_rs::digest;
use nv_stx_billing::evidence::{self, Body};
use nv_stx_errors::{NvStxError, bil, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft,
    PolicyStripeKey, ScopePurpose, StripeScope, TxnOptions,
};
use nv_stx_metadata::lb_adapter::{AppendMeterCheckpoint, AppendMeterCheckpointResult};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::idempotency::{
    IdempotencyRecord, METER_CHECKPOINT_OPERATION, meter_idem_key_of,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::id::OutboxEventId;

/// The domain of a checkpoint's key digest (SEAM-03 owner's ruling Q1).
pub const CHECKPOINT_KEY_DOMAIN: &[u8] = b"nvstx.meter-ckpt.v1";
/// The domain of a checkpoint request's binding digest.
pub const CHECKPOINT_BINDING_DOMAIN: &[u8] = b"nvstx.meter-ckpt.binding.v1";

/// The 0x0B key fingerprint of a checkpoint: SHA-256 of `"nvstx.meter-ckpt.v1" ‖ boot_epoch (u64 BE) ‖ seq (u64 BE)`.
/// The producer is the key's actor, so it is not hashed again.
#[must_use]
pub fn checkpoint_digest(boot_epoch: u64, seq: u64) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(CHECKPOINT_KEY_DOMAIN);
    ctx.update(&boot_epoch.to_be_bytes());
    ctx.update(&seq.to_be_bytes());
    let mut out = [0; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// The binding digest of the whole request: SHA-256 of the domain, namespace, producer, kind, index (u16 BE), boot
/// epoch and seq (u64 BE), the part count (u32 BE) and each part as its length (u32 BE) and bytes. Length framing
/// keeps two different part lists from hashing alike.
#[must_use]
pub fn binding_digest(req: &AppendMeterCheckpoint) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(CHECKPOINT_BINDING_DOMAIN);
    ctx.update(req.namespace.as_bytes());
    ctx.update(req.producer_id.as_bytes());
    ctx.update(&[req.producer_kind]);
    ctx.update(&req.producer_index.to_be_bytes());
    ctx.update(&req.boot_epoch.to_be_bytes());
    ctx.update(&req.seq.to_be_bytes());
    // the shape bounds (≤ 52 parts of ≤ 16 KiB) keep both lengths inside u32
    ctx.update(
        &u32::try_from(req.parts.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for p in &req.parts {
        ctx.update(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_be_bytes());
        ctx.update(p);
    }
    let mut out = [0; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn rejected() -> MdError {
    NvStxError::builder(bil::BIL_EVIDENCE_REJECTED).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// SEAM-25 INV-BIL-30 (owner ruling Q5): every part is a counter checkpoint of this request's producer, kind, index,
/// epoch and seq, at its own position of this request's part count.
///
/// # Errors
/// `BIL_EVIDENCE_REJECTED` for a part that does not decode as SEAM-25 evidence, is not a `CounterCheckpoint`, or
/// whose header differs from the request's.
pub fn check_parts(req: &AppendMeterCheckpoint) -> Result<(), MdError> {
    let n = u32::try_from(req.parts.len()).map_err(|_| rejected())?;
    for (i, p) in req.parts.iter().enumerate() {
        let e = evidence::decode(p).map_err(|_| rejected())?;
        let Some(Body::Counter(c)) = e.body else {
            return Err(rejected());
        };
        let at = u32::try_from(i).map_err(|_| rejected())?;
        if c.producer_id.as_slice() != req.producer_id.as_bytes()
            || c.producer_kind != u32::from(req.producer_kind)
            || c.producer_index != u32::from(req.producer_index)
            || c.boot_epoch != req.boot_epoch
            || c.seq != req.seq
            || c.part != at
            || c.parts != n
        {
            return Err(rejected());
        }
    }
    Ok(())
}

/// Appends `req` as one `metering.evidence` event per part on outbox partition 0, with its `0x0B` record, or answers
/// the first commit order of an earlier append of the same checkpoint (module docs). `events` holds one kernel-minted
/// OutboxEventId per part; `now_unix_ms` stamps the events (advisory) and the record.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not a self-marked `LbAdapter` scope of `req.namespace` naming
///   `req.producer_id`, before anything is read.
/// - `ERR_MALFORMED_MESSAGE`: no part, or a shape `check_shape` refuses, before anything is read.
/// - `ERR_INTERNAL`: `events` is not one ID per part, or `now_unix_ms` is not positive (a wiring fault).
/// - `BIL_EVIDENCE_REJECTED`: a kind other than LbRelay, a part [`check_parts`] refuses, or the checkpoint's record
///   holds another binding digest; nothing is written.
/// - `MD_VALUE_MALFORMED`: NsPolicy stripe 0 is absent or at generation 0, or the stored record names no outcome.
/// - `MD_CONFLICT` (a concurrent first append), `MD_AMBIGUOUS_COMMIT` with the scope's CommitId, or the store's
///   failure class.
pub async fn append_meter_checkpoint<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    req: &AppendMeterCheckpoint,
    events: &[OutboxEventId],
    now_unix_ms: i64,
) -> Result<AppendMeterCheckpointResult, MdError> {
    // SEAM-03 INV-MD-61: only the adapter's own narrow scope, bound to this namespace and this producer, writes
    if scope.purpose() != ScopePurpose::LbAdapter
        || scope.self_marked_commit().is_none()
        || scope.meter_producer() != Some(&req.producer_id)
        || scope.namespace_id() != Some(req.namespace)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    match req.check_shape() {
        Ok(()) => {}
        Err(r) if r.is_evidence_rejection() => return Err(rejected()),
        Err(_) => return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build()),
    }
    // §3.16 does not forbid an empty part list in the shape (CT-MD-65 keeps it), but an append of nothing would claim
    // the seq with no evidence: refused here, before any read
    if req.parts.is_empty() {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    if events.len() != req.parts.len() || now_unix_ms <= 0 {
        tracing::error!(
            parts = req.parts.len(),
            events = events.len(),
            "md.lb_adapter: meter append given the wrong event IDs or no time"
        );
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    // SEAM-25 INV-BIL-30: the embedded headers are the request's, before the store is touched
    check_parts(req)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, scope, req, events, now_unix_ms).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(r @ AppendMeterCheckpointResult::Committed { .. }) => txn.commit(None).await.map(|_| r),
        // a duplicate wrote nothing: the transaction is let go
        Ok(r) => {
            let _ = txn.rollback().await;
            Ok(r)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    req: &AppendMeterCheckpoint,
    events: &[OutboxEventId],
    now_unix_ms: i64,
) -> Result<AppendMeterCheckpointResult, MdError> {
    let fingerprint = checkpoint_digest(req.boot_epoch, req.seq);
    let binding = binding_digest(req);
    let key = IdempotencyRecordKey {
        actor_id: *req.producer_id.as_bytes(),
        idem_key: meter_idem_key_of(&fingerprint),
    };
    // CT-MD-56 (SEAM-03) and INV-BIL-31 (SEAM-25): a resend answers the first append's order; a changed body is refused
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != binding {
            return Err(rejected());
        }
        if r.operation != METER_CHECKPOINT_OPERATION || r.audit_partition != 0 {
            return Err(malformed("meter idempotency record names no outcome"));
        }
        return Ok(AppendMeterCheckpointResult::Duplicate {
            commit_order: r.audit_commit_order,
        });
    }
    // SEAM-03 INV-MD-16 OD-MD-36: an event's policy generation is NsPolicy stripe 0's; a structural key, so absent is
    // malformed state, never a default
    let policy_generation = txn
        .get::<PolicyStripe>(&PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        })
        .await?
        .map(|s| s.record.policy_generation)
        .filter(|g| *g > 0)
        .ok_or_else(|| malformed("namespace policy stripe 0 is absent or at generation 0"))?;
    let commit = *scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let time_ns = now_unix_ms.saturating_mul(1_000_000);
    // SEAM-25 INV-BIL-29: the payload is the producer's sealed part as sent; CP-019 builds only metering.evidence
    let drafts = req
        .parts
        .iter()
        .zip(events)
        .map(|(part, event_id)| OutboxEventDraft {
            event_id: *event_id,
            class: EventClass::MeteringEvidence,
            partition: 0,
            time_ns,
            commit_id: Some(commit),
            policy_generation,
            trace_id: None,
            data: part.clone(),
        })
        .collect();
    let at = txn.emit_all(drafts).await?;
    let first = at
        .first()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let first_event = events
        .first()
        .ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())?;
    // SEAM-20 INV-ERR-24: the checkpoint's record, in the same transaction; insert-if-absent, so a concurrent first
    // append of the same checkpoint conflicts instead of overwriting
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: req.producer_id.as_bytes().to_vec(),
            key_fingerprint: fingerprint.to_vec(),
            binding_digest: binding.to_vec(),
            operation: METER_CHECKPOINT_OPERATION.to_owned(),
            status: 200,
            etag_revision: None,
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: first_event.as_bytes().to_vec(),
            audit_partition: u32::from(first.partition),
            audit_commit_order: first.commit_order,
            committed_unix_ms: now_unix_ms,
            resource_id: Vec::new(),
        },
        None,
    )?;
    Ok(AppendMeterCheckpointResult::Committed {
        commit_order: first.commit_order,
    })
}

#[cfg(test)]
#[path = "meter_append_tests.rs"]
mod tests;
