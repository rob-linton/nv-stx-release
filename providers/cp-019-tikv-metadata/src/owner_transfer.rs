//! S4.19 PR-B: what a bucket ownership transfer does with the bucket's usage, inside the transfer's one namespace
//! transaction ([`crate::bucket_ownership`]), between its target check and its writes.
//!
//! The XO's rulings of 18 November 2026 decide the model: there is NO owner counter. An owner's level is the sum of its
//! buckets' counter levels, summed when it is read (`/usage` owners[], [`crate::scope_usage`]) or checked (here). So
//! the owner change itself moves the level: once the BucketRecord names Y, the bucket's level is in Y's sum and no
//! longer in X's, and nothing else is written for X or Y. X's sum loses exactly the bucket's level and can never go
//! below zero (it is a sum of non-negative bucket levels).
//!
//! - **The bucket's level** (only when metering is on or the target has a finite allowance; otherwise nothing here is
//!   read and the transfer is T3's owner-only move): every UsageCounterShard `0x61` row present under the bucket's
//!   prefix is found by one bounded range read (never an assumed shard count), and that set plus the fixed metered set
//!   `0..METERED_SHARDS` is then read LOCKED by key (absent ones too), and summed from those locked values. The locks
//!   order every counting commit of this bucket that locked a shard first before this transfer, so its delta is in the
//!   level read here (a range read at the start timestamp alone would miss one that committed after it). Nothing is
//!   written to the shards (no fence): a write would not order a later counting commit either (a lost pessimistic lock
//!   is retaken at a fresh timestamp without restarting that transaction, CP-019 `authority.rs` `MemberFence`), and
//!   writes on the counter keys are what the metering-on A/B is short of.
//! - **Coverage** (XO Q3): with metering on, a bucket whose shard 0 does not say `coverage` SINCE_CREATE has no counted
//!   history: `ERR_FEATURE_PLANNED`, nothing written (a fenced recount job is owed).
//! - **Capacity** (XO Q2 (a), nv-stx8's conditions (5) and (6)): when the target has a FINITE owner allowance, its level
//!   (the sum of its other buckets' levels in this namespace, committed + reserved) plus the bucket's level must fit:
//!   else `ADM_TRANSFER_TARGET_CAPACITY` (409). The bucket and every one of the target's buckets must be counted, or
//!   the headroom is not provable and the transfer is `ERR_FEATURE_PLANNED` (a partial sum never passes a finite
//!   allowance). No allowance, no check. Nothing on main writes a finite owner allowance yet (WP-D3-19 task 3's
//!   grants), so storage passes none and only tests set one.
//! - **Evidence** (nv-stx3's SEAM-25 conditions 1-3): with metering on, one `metering.evidence` event carrying
//!   [`AttributionTransfer`] goes into outbox partition 0 in the same transaction as the owner change and its T1 audit
//!   row (`emit_all`: one partition head read, consecutive orders). Its bucket and owners come from the record this
//!   transaction read and wrote, never from the request; `levels` is `storage.logical_retained`, the committed side of
//!   the bucket's `logical_total_bytes` counter summed over every shard read above (ADM `0x0004` is the composite
//!   `0x0001 + 0x0002 + 0x0003`; its committed side is `0x0001 + 0x0002`, the staged `0x0003` being its reserved side,
//!   SEAM-25 §3.13). The payload passes `nv_stx_billing::evidence::check` (by `encode`) before it is put; a refusal
//!   refuses the transfer.
// SEAM-21 INV-ADM-15: the target's capacity, the level move and the attribution change in the owner change's one
// namespace transaction (CT-ADM-14 unit halves: s419_prb_* in bucket_ownership_tests.rs). Owed: the §3.10 drain of open
// reservations, and ordering a counting commit that locks its shard AFTER this transfer (it keeps the owner of its
// snapshot, publication.rs MeteredBucket)

use nv_stx_admission::DimensionCode;
use nv_stx_billing::evidence::{
    self as bil, AttributionTransfer, Body, LevelDelta, MeteringEvidence,
};
use nv_stx_errors::{NvStxError, adm, err, md};
use nv_stx_metadata::authority::{
    MAX_SCAN_READ, MdError, OutboxEventDraft, ScopedRange, UsageCounterShardKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::MAX_OUTBOX_DATA_LEN;
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::quota::{
    COVERAGE_SINCE_CREATE, MAX_SHARDS, METERED_SHARDS, UsageCounterShard, sum_shards,
};
use nv_stx_types::id::{BucketId, CommitId, OutboxEventId};

use crate::bucket_admin::{BucketAdminTxn, integrity};
use crate::scope_usage::{USAGE_BUCKETS_MAX, level_of};

/// SEAM-06 `TimeQuality` code 2, Unqualified: storage holds no `TrustedTime`, as the kernel's lifecycle capture stamps
/// it (`nv_stx_kernel::resources::metering::TIME_QUALITY_UNQUALIFIED`).
const TIME_QUALITY_UNQUALIFIED: u32 = 2;

/// The metering side of a transfer, when this host's metering switch is on: the kernel-minted IDs and stamps of its
/// `metering.evidence` event. `None` in [`crate::bucket_ownership::TransferRequest::metering`]: metering is off, and
/// no evidence is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeteredTransfer {
    /// The event's `OutboxEventId` (`0x0022`, the storage kernel's).
    pub event_id: OutboxEventId,
    /// `AttributionTransfer.transfer_operation`: the identity of the management action, 16 bytes.
    pub transfer_operation: [u8; 16],
    /// The event's trace ID (the request's).
    pub trace_id: Option<[u8; 16]>,
    /// Advisory event time (ordering uses the commit order).
    pub time_ns: i64,
}

/// The bucket's level as this transaction read it locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MovedLevel {
    /// Σ committed of every shard read: `storage.logical_retained`.
    pub(crate) committed: u64,
    /// Σ reserved: the staged side.
    pub(crate) reserved: u64,
}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

fn planned(why: &'static str) -> MdError {
    tracing::info!(
        reason = why,
        "bucket ownership transfer refused: the usage it would move is not counted"
    );
    code(err::ERR_FEATURE_PLANNED)
}

/// `bucket`'s `logical_total_bytes` level, read LOCKED (module docs): `Ok((level, counted))`. Shards that sum below
/// zero, or exceed [`MAX_SHARDS`], are uncounted (logged), never 0; a store failure is the store's error.
async fn locked_level<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
) -> Result<(MovedLevel, bool), MdError> {
    let dimension = DimensionCode::LOGICAL_TOTAL_BYTES.0;
    // SEAM-21 INV-ADM-03: (nv-stx8 condition (2)) every shard present under the bucket's prefix, never an assumed count
    let present = txn
        .scan(
            &ScopedRange::<UsageCounterShard>::bucket_shards(&bucket),
            MAX_SHARDS + 1,
        )
        .await?;
    if present.len() > usize::try_from(MAX_SHARDS).unwrap_or(usize::MAX) {
        tracing::error!(
            "bucket ownership transfer: the bucket holds more usage shards than the bound; uncounted"
        );
        return Ok((
            MovedLevel {
                committed: 0,
                reserved: 0,
            },
            false,
        ));
    }
    let mut shards: Vec<u16> = (0..METERED_SHARDS).collect();
    for (k, _) in &present {
        if k.dimension == dimension && !shards.contains(&k.shard) {
            shards.push(k.shard);
        }
    }
    let keys: Vec<UsageCounterShardKey> = shards
        .iter()
        .map(|&shard| UsageCounterShardKey {
            bucket,
            dimension,
            shard,
        })
        .collect();
    // SEAM-21 INV-ADM-03: the level is summed from the locked values (absent keys locked too), so a counting commit
    // that locked a shard first is in it and one that comes later waits on this transaction
    let read = txn.get_many::<UsageCounterShard>(&keys, true).await?;
    let counted_zero = read
        .first()
        .and_then(Option::as_ref)
        .is_some_and(|z| z.record.coverage == COVERAGE_SINCE_CREATE);
    match sum_shards(read.iter().flatten().map(|v| &v.record)) {
        Ok(s) => Ok((
            MovedLevel {
                committed: s.committed,
                reserved: s.reserved,
            },
            counted_zero,
        )),
        // SEAM-21 INV-ADM-03: (nv-stx8 condition (3)) a sum below zero is corruption: never moved, never clamped here
        Err(_) => {
            tracing::error!(
                bucket = ?bucket,
                "bucket ownership transfer: the bucket's usage shards sum below zero; uncounted"
            );
            Ok((
                MovedLevel {
                    committed: 0,
                    reserved: 0,
                },
                false,
            ))
        }
    }
}

/// `owner`'s level in this namespace, the bucket being transferred left out: the sum of its other live and deleting
/// buckets' levels (committed + reserved), and whether every one of them is counted. One snapshot range read of the
/// namespace's bucket records, bounded as `/usage` is.
async fn owner_level<T: BucketAdminTxn>(
    txn: &mut T,
    owner: &[u8],
    moving: BucketId,
) -> Result<(u64, bool), MdError> {
    let range = ScopedRange::<BucketRecord>::family();
    let rows = txn.scan(&range, MAX_SCAN_READ).await?;
    // SEAM-20 INV-ERR-01: a namespace over the bound is an explicit refusal, never a short sum
    if let Some((last, _)) = rows.last()
        && rows.len() >= USAGE_BUCKETS_MAX
        && !txn
            .scan(&ScopedRange::<BucketRecord>::family().after(*last), 1)
            .await?
            .is_empty()
    {
        return Err(code(md::MD_BOUND_EXCEEDED));
    }
    let overflow = || integrity("the new owner's usage overflows");
    let mut total: u64 = 0;
    let mut counted = true;
    for (key, record) in &rows {
        if key.bucket == moving
            || record.record.state == BucketState::Tombstoned as i32
            || record.record.owner_principal.as_slice() != owner
        {
            continue;
        }
        match level_of(txn, &key.bucket).await? {
            Some(l) => {
                counted &= l.counted;
                total = total
                    .checked_add(l.committed)
                    .and_then(|t| t.checked_add(l.reserved))
                    .ok_or_else(overflow)?;
            }
            None => counted = false,
        }
    }
    Ok((total, counted))
}

/// The usage checks of a transfer of `bucket` to `target` (module docs), before anything is written: the bucket's
/// locked level when metering is on or `target_allowance` is finite, else `None` (nothing read).
///
/// # Errors
/// `ERR_FEATURE_PLANNED`: metering is on and the bucket is not counted since its creation, or a finite allowance meets
/// an uncounted bucket of the transfer or of the target; `ADM_TRANSFER_TARGET_CAPACITY`: the target's level plus the
/// bucket's exceeds its allowance; `MD_BOUND_EXCEEDED`, `MD_VALUE_MALFORMED` or the store's failure class.
pub(crate) async fn check_move<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
    target: &[u8],
    metered: bool,
    target_allowance: Option<u64>,
) -> Result<Option<MovedLevel>, MdError> {
    if !metered && target_allowance.is_none() {
        return Ok(None);
    }
    let (level, counted) = locked_level(txn, bucket).await?;
    // SEAM-25 INV-BIL-22: (XO Q3) a metered bucket with no counted history has no level to move
    if metered && !counted {
        return Err(planned(
            "metering is on and the bucket has no counted history",
        ));
    }
    if let Some(allowance) = target_allowance {
        // SEAM-21 INV-ADM-15: (nv-stx8 condition (6)) headroom against a finite allowance is never judged on a partial sum
        if !counted {
            return Err(planned("the bucket's level is partial"));
        }
        let (held, all_counted) = owner_level(txn, target, bucket).await?;
        if !all_counted {
            return Err(planned("the new owner's level is partial"));
        }
        let need = held
            .checked_add(level.committed)
            .and_then(|n| n.checked_add(level.reserved));
        if need.is_none_or(|n| n > allowance) {
            tracing::info!(
                "bucket ownership transfer refused: the new owner's allowance has no room for the bucket's usage"
            );
            return Err(code(adm::ADM_TRANSFER_TARGET_CAPACITY));
        }
    }
    Ok(Some(level))
}

/// The `metering.evidence` draft of this transaction's move of the bucket `read` names, from the owner `read` names to
/// the owner `written` names (the record as this transaction read it and as it writes it), at `effective_ms`, in
/// partition 0 at `policy_generation`.
///
/// # Errors
/// `ERR_INTERNAL` when the payload breaks a SEAM-25 rule (`bil::check`, run by `encode`) or the outbox bound: the
/// transfer is refused, fail closed.
pub(crate) fn evidence_draft(
    m: &MeteredTransfer,
    read: &BucketRecord,
    written: &BucketRecord,
    level: MovedLevel,
    effective_ms: i64,
    commit: CommitId,
    policy_generation: u64,
) -> Result<OutboxEventDraft, MdError> {
    let fail = |why: &'static str| {
        tracing::error!(
            check = why,
            "bucket ownership transfer: the attribution evidence was refused; nothing commits"
        );
        code(err::ERR_INTERNAL)
    };
    let retained = nv_stx_billing::meter::by_id("storage.logical_retained")
        .ok_or_else(|| fail("no storage.logical_retained meter"))?;
    let evidence = MeteringEvidence {
        schema_version: bil::SCHEMA_VERSION,
        // SEAM-25 INV-BIL-22: (nv-stx3 condition 1) bucket and owners from the rows this transaction read and wrote,
        // never from the request
        body: Some(Body::Transfer(AttributionTransfer {
            bucket_id: read.bucket_id.clone(),
            from_owner: read.owner_principal.clone(),
            to_owner: written.owner_principal.clone(),
            effective_ms,
            time_quality: TIME_QUALITY_UNQUALIFIED,
            // SEAM-25 INV-BIL-23 OD-BIL-16: F8, storage.staged (ADM 0x0003) is omitted while no counter maintains it
            // on its own; storage.versions has no ADM counter and is absent (§3.21)
            levels: vec![LevelDelta {
                meter_ordinal: u32::from(retained.ordinal.0),
                delta: i64::try_from(level.committed).map_err(|_| fail("level over i64"))?,
            }],
            transfer_operation: m.transfer_operation.to_vec(),
        })),
    };
    // SEAM-25 INV-BIL-29: (nv-stx3 condition 1) checked before the put; a refusal refuses the transfer
    let data = bil::encode(&evidence).map_err(|e| fail(e.code()))?;
    if data.len() > MAX_OUTBOX_DATA_LEN {
        return Err(fail("over the outbox bound"));
    }
    Ok(OutboxEventDraft {
        event_id: m.event_id,
        class: EventClass::MeteringEvidence,
        partition: 0,
        time_ns: m.time_ns,
        commit_id: Some(commit),
        policy_generation,
        trace_id: m.trace_id,
        data,
    })
}
