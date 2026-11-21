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
//! - **Retention (S4.21 task 5; XO M2 on #2861, SEAM-03 co-owner nv-stx's conditions (a)-(f) of 17 November 2026).**
//!   At most one `0x0B` row is kept per `(producer, boot_epoch, namespace)`. When an append of seq N > 1 commits (never
//!   on a `Duplicate`, never for seq 1), the same transaction point-reads the producer's row of `(boot_epoch, N − 1)`,
//!   keyed as the insert is (the scope's verified producer as the actor, [`checkpoint_digest`] of the request's boot
//!   epoch and N − 1), and deletes it if present. Absent is a no-op. A stored row that does not decode as an
//!   `IdempotencyRecord` of that producer under `METER_CHECKPOINT_OPERATION` is `MD_SCOPE_VIOLATION` and the whole
//!   transaction, N's events and row included, does not commit. No request field names the deleted key: only seq and
//!   boot epoch feed the derivation, and the actor is the scope's. The store's gate admits the delete only in this shape
//!   (`nv_stx_metadata::scope_gate::ScopeGate::delete`).
//!   - **Premise (SEAM-25 producer order, rule 1; the lb appender, #2732, is not on main).** A billing producer sends a
//!     `(producer, boot_epoch, namespace)`'s checkpoints in seq order and sends N + 1 only after N's append was answered
//!     `Committed` or `Duplicate`; a restart starts a new boot epoch and never resends the old one's checkpoints. So
//!     once N + 1 arrives, N − 1 is never resent, and a resend of N still finds N's row (`Duplicate`). Rule 1 is pinned
//!     by an appender test on #2732, and its SEAM-25 text goes to the daily docs PR.
//!   - **Stale by one (XO ruling (A), 17 November 2026).** A request the broker accepts late (its deadline starts at
//!     acceptance) can still arrive after its own resend committed and the next seq deleted its row. So an append of
//!     M whose own row is absent first point-reads the producer's row of `(boot_epoch, M + 1)` under the same guard;
//!     present, the answer is `Duplicate` and nothing is written. M's own first commit order went with its row, so
//!     that `Duplicate` carries M + 1's (non-zero, after M's on partition 0); the producer only acknowledges on it.
//!     If rule 1 were broken (M + 1 sent before M was answered), this would answer a never-committed M `Duplicate`.
//!   - **Stale by two or more.** A request accepted after M + 2 committed finds neither row and is counted again, not
//!     answered `Duplicate`: until the intake's `seq ≤ last_applied_seq` drop exists (SEAM-25 §3.11, not built), it
//!     would append a second evidence event unseen, and its re-inserted row is never deleted (MINOR-LOG, 17 November
//!     2026). After M + 1 commits, a changed-body resend of M is `Duplicate`, not `BIL_EVIDENCE_REJECTED`: M's binding
//!     digest went with its row.
//!   - **Residual.** One row per `(producer, boot_epoch, namespace)` stays when a producer process ends: it grows with
//!     lb restarts, not traffic, until the intake runner trims by its cursor.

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
    // SEAM-03 INV-MD-61: the rows' actor is the scope's producer, the acceptance rule's verified identity
    // (`append_meter_checkpoint` already refused a request naming another), never the request's field alone
    let actor = *scope
        .meter_producer()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?
        .as_bytes();
    let key = IdempotencyRecordKey {
        actor_id: actor,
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
    // SEAM-03 INV-MD-61: (S4.21 task 5, XO ruling (A)) the stale-by-one guard: a late append of M after M + 1
    // committed (and deleted M's row) finds M + 1's own row and is a duplicate, never a second count of M
    if let Some(next) = req.seq.checked_add(1)
        && let Some((_, r)) = guarded_meter_row(txn, actor, req.boot_epoch, next).await?
    {
        if r.audit_partition != 0 {
            return Err(malformed("meter idempotency record names no outcome"));
        }
        // M's own first commit order went with its row; M + 1's (non-zero, after M's on partition 0) stands in
        return Ok(AppendMeterCheckpointResult::Duplicate {
            commit_order: r.audit_commit_order,
        });
    }
    // the retention bound's guarded read, before anything is written: a refusal leaves nothing staged; seq 1 has no
    // predecessor (and seq 0 is never a checkpoint)
    let prior = match req.seq.checked_sub(1).filter(|p| *p > 0) {
        Some(prev) => guarded_meter_row(txn, actor, req.boot_epoch, prev)
            .await?
            .map(|(k, _)| k),
        None => None,
    };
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
            actor_id: actor.to_vec(),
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
            answer: Vec::new(),
        },
        None,
    )?;
    // SEAM-03 INV-MD-61: (S4.21 task 5) the retention bound: N − 1's own row goes in N's commit, a point delete of the
    // derived key the guarded read found (the gate admits it only beside this insert)
    if let Some(k) = prior {
        txn.delete::<IdempotencyRecord>(&k)?;
    }
    Ok(AppendMeterCheckpointResult::Committed {
        commit_order: first.commit_order,
    })
}

/// The guarded read of a neighbour checkpoint's row (module docs "Retention"): `actor`'s `0x0B` row of
/// `(boot_epoch, seq)` in the scope's own namespace, with its key, when it is present and is `actor`'s meter checkpoint
/// row; `None` when absent. Used for N − 1 (the retention bound's delete) and N + 1 (the stale-by-one guard).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a stored row that does not decode as an `IdempotencyRecord` (the store's value or owner
/// check refused it) or whose actor is not `actor` or whose operation is not `METER_CHECKPOINT_OPERATION`; the store's
/// failure class otherwise.
async fn guarded_meter_row<T: GuardedTxn>(
    txn: &mut T,
    actor: [u8; 16],
    boot_epoch: u64,
    seq: u64,
) -> Result<Option<(IdempotencyRecordKey, IdempotencyRecord)>, MdError> {
    // SEAM-03 INV-MD-61: the key is derived here from the scope's producer, the request's boot epoch and a seq beside
    // the request's; no request field names a key, and the scope builds it under its own namespace
    let key = IdempotencyRecordKey {
        actor_id: actor,
        idem_key: meter_idem_key_of(&checkpoint_digest(boot_epoch, seq)),
    };
    let stored = match txn.get::<IdempotencyRecord>(&key).await {
        Ok(s) => s,
        // a row the decoder refuses (another body under the derived key, or another owner) is not this producer's
        Err(e) if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH => {
            tracing::warn!(
                seq,
                code = %e.code(),
                "md.lb_adapter: meter retention refused an undecodable neighbour checkpoint row"
            );
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Err(e) => return Err(e),
    };
    let Some(row) = stored else {
        return Ok(None);
    };
    if row.record.actor_id.as_slice() != actor || row.record.operation != METER_CHECKPOINT_OPERATION
    {
        tracing::warn!(
            seq,
            "md.lb_adapter: meter retention refused a neighbour row of another actor or operation"
        );
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    Ok(Some((key, row.record)))
}

#[cfg(test)]
#[path = "meter_append_tests.rs"]
mod tests;
