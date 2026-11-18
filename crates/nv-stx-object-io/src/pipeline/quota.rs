//! SEAM-21 slice 2: `logical_total_bytes` per bucket, the I/O half (SEAM-05 W1 reserve, G10/E8 convert, release,
//! frees). The arithmetic is nv-stx-admission's `escrow`; the decision W1 carries to E8 is the kernel's
//! `resources::admission::QuotaCommit`; the records are SEAM-03's QuotaReservation `0x60` and UsageCounterShard `0x61`.
//!
//! Owner rulings (the SEAM-21 owner, 10 November 2026), as this module applies them:
//! - R1: only a bucket whose limits document (BucketConfigDocument `0x0A`/`0x0100`) holds a finite
//!   `logical_total_bytes` (`0x0004`) `Max(n)` is counted. Any other bucket reserves nothing and its commit writes
//!   nothing, so an unlimited bucket's PUT costs one point read of the document at W1 and nothing at commit.
//!   // SEAM-21 OD-ADM-03: deviation from OD-ADM-03 (a) ("UWP is counted"): an unlimited bucket's usage is counted
//!   only when `/usage` and reconciliation arrive; bytes stored before a limit is set are not counted (gap F5).
//! - R2: one shard per limited bucket (`S = 1`, shard 0), no allowance and no rebalance. The ceiling is read at W1 in
//!   the reserving transaction and carried in the `QuotaCommit`: E8 never re-reads the document, so a limit set
//!   between a PUT's W1 and its E8 does not count that PUT.
//! - R3: [`reserve`] is one CP-019 namespace transaction: the document, the shard read for update and (unversioned
//!   bucket) the head's current length `L_old`; `Δ = L - L_old` (versioned: `L`); growth past the ceiling is
//!   `ADM_QUOTA_EXCEEDED` before anything is accepted; otherwise the shard's `reserved` grows by `Δ` and a
//!   QuotaReservation anchored on the PUT's `CommitId` is written. `Δ <= 0` writes nothing (OD-ADM-06).
//! - R4: [`convert_in`] runs inside the publication transaction (E8): G10 (the reservation present, CP-019's
//!   `Guard::QuotaReservation`), then `committed += d`, `reserved -= r`, the record deleted; a `d` above `r` is
//!   rechecked against the carried ceiling. A growth that no longer fits is `ADM_QUOTA_EXCEEDED`, where SEAM-05 §6
//!   names the held `IO_QUOTA` (same kind, retry and S3 rendering; a code PR cannot register a held IO row).
//! - R5: [`release`] after a refused or aborted PUT, in one transaction: the PUT's marker written `Abandoned` by
//!   compare-and-swap on absence (the fence evidence, SEAM-05 G13), `reserved -= amount`, the record deleted. A
//!   `Committed` marker or an absent record is a no-op.
//! - R7: [`free_in`] (a DELETE) and [`charge_in`] (a multipart Complete, W1 and E8 in its one transaction).
//! - F7 (S3.4): a reservation carries an expiry in TSO milliseconds, the reserving transaction's own time plus the
//!   PUT's remaining deadline plus [`RESERVATION_GRACE_MS`]. A PUT cannot publish past its deadline (a publication
//!   transaction past it never begins), so a live PUT keeps its reservation for its whole life with no renewal.
//!   [`sweep_expired`] (storage's reclaimer pass) releases expired ones, the record locked (`get_for_update`): it and
//!   the holder's G10 (also a locked read) serialize, so either the PUT commits first and the record is gone, or the
//!   sweep lands first and the PUT is refused `ADM_RESERVATION_FENCED`, nothing published. No byte is counted twice
//!   or freed while in use.
//!
//! S4.19 PR-A (XO rulings of 18 November 2026; SEAM-21 owner nv-stx8's conditions of 18 November 2026): while
//! storage's `[billing] metering_enabled` is on, an UNLIMITED bucket is counted too, at W6 only, in the same
//! transaction as today's bucket write: a PUT publication and a multipart Complete ([`count_in`],
//! [`charge_metered_in`]) and a DELETE ([`free_metered_in`]). It counts on shard
//! `u16::from_be_bytes(commit_id[0..2]) % 8` ([`METERED_SHARDS`]), so concurrent writes of one bucket do not meet on one
//! key; one shard may go negative (a delete on another shard than its PUT), the bucket's sum never does: every
//! decrement (a DELETE, or an unversioned overwrite by a smaller object) reads all the bucket's shards locked and frees
//! at most their sum ([`decrement_unlimited`]), while growth stays on one shard. A bucket whose `logical_total_bytes` is explicitly `Disabled` stays uncounted. With the
//! switch off, none of this runs: the PUT, DELETE and Complete paths read and write exactly what they did before.
//! A LIMITED bucket counts exactly as before (R1-R7, shard 0 only); shards 1..7 never hold usage while it is limited,
//! because the transaction that makes it limited folds them into shard 0 and seals them (CP-019 `bucket_limits`), and a
//! metered write that meets a sealed shard (or a limited bucket) counts on shard 0 instead.

use nv_stx_admission::escrow::{self, EscrowRefusal, ShardCounts};
use nv_stx_admission::{DimensionCode, LimitValue};
use nv_stx_errors::{NvStxError, adm, err, md};
use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
use nv_stx_metadata::authority::{
    BucketLimitsKey, BucketRecordKey, Guard, GuardedTxn, MAX_SCAN_READ, MarkerPut,
    MetadataAuthority, MetadataScope, ObjectHeadKey, PublicationMarkerKey, QuotaReservationKey,
    ScopePurpose, ScopedRange, TxnOptions, UsageCounterShardKey, Versioned, commit_placed,
};
use nv_stx_metadata::records::bucket_limits::BucketLimitsDocument;
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{
    EntryKind, MarkerOutcome, ObjectHead, PublicationMarker,
};
use nv_stx_metadata::records::quota::{
    COVERAGE_SINCE_CREATE, COVERAGE_UNKNOWN, METERED_SHARDS, QuotaReservation,
    RESERVATION_KIND_PUT_OBJECT, RESERVATION_STATE_RESERVED, ReservationEntry, SCOPE_KIND_BUCKET,
    UsageCounterShard,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, ReservationId};

use super::engine::PutRequest;
use super::publication::{PUBLISH_CONFLICT_RETRIES, backoff, deadline_exceeded};

const ORIGIN: &str = "nv-stx-object-io/pipeline.quota";
/// The one counted dimension (owner ruling R1).
const DIMENSION: u16 = DimensionCode::LOGICAL_TOTAL_BYTES.0;
/// The one shard (owner ruling R2, `S = 1`).
const SHARD: u16 = 0;
/// F7: how long past its PUT's deadline a reservation is kept: covers the commit transaction in flight at the deadline
/// and the difference between the node's monotonic clock (the deadline) and the TSO (the expiry). 15 minutes, the
/// streaming PUT's own wire budget (`MAX_WIRE_BUDGET`).
pub const RESERVATION_GRACE_MS: u64 = 15 * 60 * 1_000;
/// F7: reservation pages one [`sweep_expired`] reads (each [`MAX_SCAN_READ`] rows, its own read transaction).
const SWEEP_PAGES: usize = 4;

/// The TSO's physical milliseconds (its logical counter is the low 18 bits).
#[must_use]
pub const fn tso_ms(ts: u64) -> u64 {
    ts >> 18
}

/// F7: whether `r` has expired at TSO milliseconds `now_ms`. A record with no expiry (written before expiries) has.
#[must_use]
pub fn expired(r: &QuotaReservation, now_ms: u64) -> bool {
    r.expires_tso_ms == 0 || r.expires_tso_ms <= now_ms
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

fn exceeded() -> NvStxError {
    refuse(adm::ADM_QUOTA_EXCEEDED)
}

fn escrow_error(e: EscrowRefusal) -> NvStxError {
    match e {
        EscrowRefusal::Exceeded => exceeded(),
        EscrowRefusal::Inconsistent => {
            tracing::error!("quota: a bucket shard holds less reserved than its reservation names");
            refuse(err::ERR_INTERNAL)
        }
    }
}

/// The shard key of `bucket`.
#[must_use]
pub fn shard_key(bucket: BucketId) -> UsageCounterShardKey {
    UsageCounterShardKey {
        bucket,
        dimension: DIMENSION,
        shard: SHARD,
    }
}

/// The keys a publication carrying `q` locks ahead (just before its outbox head, SEAM-03 OD-MD-06): the shard and,
/// for a durable reservation, its record.
#[must_use]
pub fn ahead_keys(
    bucket: BucketId,
    q: &QuotaCommit,
) -> (UsageCounterShardKey, Option<QuotaReservationKey>) {
    let r = match q.mode {
        QuotaMode::Reserved {
            reservation: Some(reservation),
            ..
        } => Some(QuotaReservationKey {
            bucket,
            reservation,
        }),
        _ => None,
    };
    (shard_key(bucket), r)
}

fn counts(v: Option<&Versioned<UsageCounterShard>>) -> ShardCounts {
    v.map_or_else(ShardCounts::default, |s| ShardCounts {
        // (S4.19 PR-A) a v2 shard 0 may hold a negative value (a metered decrement of an unlimited bucket landed on
        // it; only the sum over its shards is never negative): read here as 0. The fold that makes a bucket limited
        // writes shard 0 = Σ >= 0, so a limited bucket's shard 0 is exact; a metering-off free on an unlimited
        // bucket that still has metered shards may clamp here (MED-2, open)
        committed: u64::try_from(s.record.committed).unwrap_or(0),
        reserved: s.record.reserved,
    })
}

fn shard_body(
    bucket: BucketId,
    c: ShardCounts,
    coverage: u32,
) -> Result<UsageCounterShard, NvStxError> {
    Ok(UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        shard: u32::from(SHARD),
        allowance: 0,
        committed: i64::try_from(c.committed).map_err(|_| refuse(err::ERR_INTERNAL))?,
        reserved: c.reserved,
        fence: 0,
        constraint_generation: 0,
        updated_tso_ms: 0,
        coverage,
        sealed: false,
    })
}

/// Writes `c` over the shard read as `read` (its revision, or expected absent), so a concurrent change conflicts.
/// (S4.19 PR-A) Shard 0's `coverage` is kept as read (0 for a bucket created while metering was off).
fn write_shard<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    read: Option<&Versioned<UsageCounterShard>>,
    c: ShardCounts,
) -> Result<(), NvStxError> {
    let coverage = read.map_or(COVERAGE_UNKNOWN, |s| s.record.coverage);
    txn.put_if_revision(
        &shard_key(bucket),
        &shard_body(bucket, c, coverage)?,
        read.map(|s| s.revision),
    )
}

/// (S4.19 PR-A) A bucket's `logical_total_bytes` term as its limits document holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    /// A finite ceiling: counted by the limited path (R1-R7), shard 0 only.
    Max(u64),
    /// Explicitly `Disabled`: never counted by the metered path (SEAM-21 owner nv-stx8's condition (a)).
    Disabled,
    /// No document, no entry, or `UnlimitedWithinParent`: counted while metering is on.
    Unlimited,
}

/// The `logical_total_bytes` term of `bucket`'s limits document, read in `txn` (one point read).
async fn limit_in<T: GuardedTxn>(txn: &mut T, bucket: BucketId) -> Result<Limit, NvStxError> {
    let Some(doc) = txn
        .get::<BucketLimitsDocument>(&BucketLimitsKey { bucket })
        .await?
    else {
        return Ok(Limit::Unlimited);
    };
    let Some(e) = doc
        .record
        .entries
        .iter()
        .find(|e| e.dimension == u32::from(DIMENSION))
    else {
        return Ok(Limit::Unlimited);
    };
    match LimitValue::decode(&e.ceiling) {
        Ok(LimitValue::Max(n)) => Ok(Limit::Max(n)),
        Ok(LimitValue::Disabled) => Ok(Limit::Disabled),
        Ok(_) => Ok(Limit::Unlimited),
        // SEAM-21 INV-ADM-16: a ceiling that does not decode is refused, never read as unlimited
        Err(_) => Err(refuse(md::MD_VALUE_MALFORMED)),
    }
}

/// (S4.19 PR-A) The shard a metered write of commit `commit` counts on: SEAM-21 §3.7.2's shard choice,
/// `u16::from_be_bytes(id[0..2]) % S` with `S` = [`METERED_SHARDS`].
#[must_use]
pub fn metered_shard(commit: CommitId) -> u16 {
    let b = commit.as_bytes();
    u16::from_be_bytes([b[0], b[1]]) % METERED_SHARDS
}

/// (S4.19 PR-A) The shard key a metered write of `commit` in `bucket` counts on ([`metered_shard`]): a publication
/// with metering on and no W1 decision locks it ahead, just before its outbox head.
#[must_use]
pub fn metered_key(bucket: BucketId, commit: CommitId) -> UsageCounterShardKey {
    UsageCounterShardKey {
        bucket,
        dimension: DIMENSION,
        shard: metered_shard(commit),
    }
}

fn metered_body(
    bucket: BucketId,
    shard: u16,
    committed: i64,
    read: Option<&Versioned<UsageCounterShard>>,
) -> UsageCounterShard {
    let mut s = read.map_or_else(
        || UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket.as_bytes().to_vec(),
            dimension: u32::from(DIMENSION),
            shard: u32::from(shard),
            ..UsageCounterShard::default()
        },
        |v| v.record.clone(),
    );
    s.committed = committed;
    s
}

/// The limited path's conversion of `d` on shard 0 with no ceiling check (a limited bucket's write that W1 did not
/// reserve: a limit set since this PUT's W1, or a sealed shard met), as R6's in-process admission converts.
async fn count_on_shard_zero<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    d: i128,
) -> Result<(), NvStxError> {
    let shard = txn
        .get_for_update::<UsageCounterShard>(&shard_key(bucket))
        .await?;
    let next = escrow::commit_local(counts(shard.as_ref()), d);
    write_shard(txn, bucket, shard.as_ref(), next)
}

/// What [`decrement_unlimited`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decrement {
    /// The decrement was applied on the metered shards.
    Applied,
    /// A shard is sealed: the bucket became limited after this transaction's snapshot, so the limited path (shard 0)
    /// takes the change; nothing was written.
    Sealed,
}

/// (S4.19 PR-A, H1) A metered DECREMENT of `amount` bytes on an unlimited bucket: a DELETE's free, or an unversioned
/// overwrite by a smaller object. Every shard `0..`[`METERED_SHARDS`] (the fixed set) is read for update BY KEY,
/// absent ones included, so two decrements on two shards (present or not) serialize on the locks instead of both
/// passing the sum check on one snapshot. The commit's shard gives up `min(amount, Σ)`, so Σ committed never goes below
/// zero. When less than `amount` is freed (bytes that were never counted: a bucket created while metering was off, or
/// a metering-off interval), or Σ read below zero (a legacy or corrupt counter, treated as 0 and brought back to 0),
/// shard 0's coverage is dropped (the bucket reads uncounted, never silently exact) and one event names the bucket, the
/// sum read, the decrement and the shard: a warning when the bucket was counted (coverage SINCE_CREATE), a debug line
/// when it was already uncounted. Coverage only ever drops here. Never a refusal.
async fn decrement_unlimited<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    amount: u64,
) -> Result<Decrement, NvStxError> {
    let keys: Vec<UsageCounterShardKey> = (0..METERED_SHARDS)
        .map(|shard| UsageCounterShardKey {
            bucket,
            dimension: DIMENSION,
            shard,
        })
        .collect();
    // SEAM-21 INV-ADM-03: every shard the sum depends on is read locked (by key, absent ones too) and the shards
    // written below are written at those revisions, so no concurrent decrement passes the same sum check
    let read = txn.get_many::<UsageCounterShard>(&keys, true).await?;
    if read.iter().flatten().any(|s| s.record.sealed) {
        return Ok(Decrement::Sealed);
    }
    // at most METERED_SHARDS i64 values: the i128 sum cannot overflow
    let sum: i128 = read
        .iter()
        .flatten()
        .map(|s| i128::from(s.record.committed))
        .sum();
    let wanted = i128::from(amount);
    let floor = sum.max(0);
    let freed = floor.min(wanted);
    let clamped = sum < 0 || freed < wanted;
    let key = metered_key(bucket, commit);
    let own = read.get(usize::from(key.shard)).and_then(Option::as_ref);
    let held = own.map_or(0, |s| i128::from(s.record.committed));
    // the new sum is floor - freed: the commit's shard moves by the difference from the sum read
    let next =
        i64::try_from(held + (floor - freed - sum)).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let mut body = metered_body(bucket, key.shard, next, own);
    if clamped {
        let counted = i64::try_from(sum).unwrap_or(i64::MIN);
        // SEAM-21 INV-ADM-03: (nv-stx8 amended (3) (b)) one event per clamp or repair: WARN when it ends a bucket's
        // exact count (coverage SINCE_CREATE as read), DEBUG on a bucket already uncounted
        if read
            .first()
            .and_then(Option::as_ref)
            .is_some_and(|z| z.record.coverage == COVERAGE_SINCE_CREATE)
        {
            tracing::warn!(
                origin = ORIGIN,
                bucket = ?bucket,
                counted,
                decrement = amount,
                shard = key.shard,
                "quota: a metered decrement exceeds a counted bucket's usage; the sum stops at zero and the bucket \
                 is marked uncounted"
            );
        } else {
            tracing::debug!(
                origin = ORIGIN,
                bucket = ?bucket,
                counted,
                decrement = amount,
                shard = key.shard,
                "quota: a metered decrement exceeds an uncounted bucket's usage; the sum stops at zero"
            );
        }
        if key.shard == SHARD {
            body.coverage = COVERAGE_UNKNOWN;
        } else if let Some(z) = read
            .first()
            .and_then(Option::as_ref)
            .filter(|z| z.record.coverage != COVERAGE_UNKNOWN)
        {
            let mut cleared = z.record.clone();
            cleared.coverage = COVERAGE_UNKNOWN;
            txn.put_if_revision(&shard_key(bucket), &cleared, Some(z.revision))?;
        }
    }
    let changed = match own {
        Some(s) => s.record != body,
        None => next != 0,
    };
    if changed {
        txn.put_if_revision(&key, &body, own.map(|s| s.revision))?;
    }
    Ok(Decrement::Applied)
}

/// (S4.19 PR-A) Counts the net change `d` of a metered write on an unlimited bucket. Growth counts on its commit's
/// shard alone; a decrease (an unversioned overwrite by a smaller object) is [`decrement_unlimited`]'s, so the sum never
/// goes below zero. A sealed shard (the bucket became limited after this transaction's snapshot) sends it to shard 0.
async fn count_unlimited<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    d: i128,
) -> Result<(), NvStxError> {
    if d == 0 {
        return Ok(());
    }
    if d < 0 {
        let amount = u64::try_from(d.unsigned_abs()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        return match decrement_unlimited(txn, bucket, commit, amount).await? {
            Decrement::Applied => Ok(()),
            Decrement::Sealed => count_on_shard_zero(txn, bucket, d).await,
        };
    }
    let key = metered_key(bucket, commit);
    // SEAM-21 INV-ADM-03: the shard this count depends on is read locked and written at that revision
    let shard = txn.get_for_update::<UsageCounterShard>(&key).await?;
    if shard.as_ref().is_some_and(|s| s.record.sealed) {
        // SEAM-21 INV-ADM-03: a sealed shard holds nothing while the bucket is limited: shard 0 counts it
        return count_on_shard_zero(txn, bucket, d).await;
    }
    let held = shard.as_ref().map_or(0, |s| i128::from(s.record.committed));
    let next = i64::try_from(held.saturating_add(d)).map_err(|_| refuse(err::ERR_INTERNAL))?;
    txn.put_if_revision(
        &key,
        &metered_body(bucket, key.shard, next, shard.as_ref()),
        shard.as_ref().map(|s| s.revision),
    )
}

/// (S4.19 PR-A) E8 of a publication with metering on and no W1 decision (an unlimited bucket at W1): the net change
/// `d` counted on `bucket`'s metered shard of `commit`, inside the publication transaction. A limit set since W1 counts
/// on shard 0 (R2's PUT is not lost); an explicitly `Disabled` bucket writes nothing. Called only with metering on.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored ceiling that does not decode; `ERR_INTERNAL` for a shard that would overflow;
/// the store's failure class.
pub async fn count_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    d: i128,
) -> Result<(), NvStxError> {
    match limit_in(txn, bucket).await? {
        Limit::Disabled => Ok(()),
        Limit::Max(_) => count_on_shard_zero(txn, bucket, d).await,
        Limit::Unlimited => count_unlimited(txn, bucket, commit, d).await,
    }
}

/// (S4.19 PR-A) A DELETE with metering on: a limited (or `Disabled`) bucket frees as [`free_in`] does; an unlimited
/// one frees `len` through [`decrement_unlimited`]: every shard read locked by key, the bucket's sum never below zero,
/// a free larger than the sum (bytes never counted) freeing only the sum and dropping shard 0's coverage. A DELETE is
/// never refused for the bucket's counters, whatever they hold.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored ceiling that does not decode; `ERR_INTERNAL` for a shard that would overflow;
/// the store's failure class.
pub async fn free_metered_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    len: u64,
) -> Result<(), NvStxError> {
    if limit_in(txn, bucket).await? != Limit::Unlimited {
        return free_in(txn, bucket, len).await;
    }
    if len == 0 {
        return Ok(());
    }
    match decrement_unlimited(txn, bucket, commit, len).await? {
        Decrement::Applied => Ok(()),
        Decrement::Sealed => free_in(txn, bucket, len).await,
    }
}

/// The finite `logical_total_bytes` ceiling of `bucket`'s limits document, read in `txn`; `None` for a bucket with no
/// document, no entry, or a `Disabled` / `UnlimitedWithinParent` ceiling (R1: not counted).
///
/// # Errors
/// The read's; `MD_VALUE_MALFORMED` for a stored ceiling that does not decode (SEAM-21 INV-ADM-16: never a default).
pub async fn ceiling_in<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
) -> Result<Option<u64>, NvStxError> {
    dimension_ceiling_in(txn, bucket, DimensionCode(DIMENSION)).await
}

/// The finite ceiling of `dimension` in `bucket`'s limits document, read in `txn`, as [`ceiling_in`] reads
/// `logical_total_bytes`'s: `None` for no document, no entry, or a ceiling that is not a `Max`.
///
/// # Errors
/// The read's; `MD_VALUE_MALFORMED` for a stored ceiling that does not decode (SEAM-21 INV-ADM-16: never a default).
pub async fn dimension_ceiling_in<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    dimension: DimensionCode,
) -> Result<Option<u64>, NvStxError> {
    let Some(doc) = txn
        .get::<BucketLimitsDocument>(&BucketLimitsKey { bucket })
        .await?
    else {
        return Ok(None);
    };
    let Some(e) = doc
        .record
        .entries
        .iter()
        .find(|e| e.dimension == u32::from(dimension.0))
    else {
        return Ok(None);
    };
    match LimitValue::decode(&e.ceiling) {
        Ok(LimitValue::Max(n)) => Ok(Some(n)),
        Ok(_) => Ok(None),
        // SEAM-21 INV-ADM-16: a ceiling that does not decode is refused, never read as unlimited
        Err(_) => Err(refuse(md::MD_VALUE_MALFORMED)),
    }
}

/// The current version's logical length as `head` records it (0 with no current object).
fn current_length(head: Option<&Versioned<ObjectHead>>) -> u64 {
    head.filter(|h| h.record.current_kind == EntryKind::Object as i32)
        .and_then(|h| h.record.summary.as_ref())
        .map_or(0, |s| s.logical_length)
}

/// The net change of publishing `len` bytes at `key` over `head`: an unversioned bucket replaces the current version,
/// any other replaces nothing (SEAM-21 §3.6; a suspended bucket is counted as versioned: over-counts, never under).
#[must_use]
pub fn net_delta(len: u64, unversioned: bool, head: Option<&Versioned<ObjectHead>>) -> i128 {
    escrow::net_delta(len, unversioned.then(|| current_length(head)))
}

/// What one W1 reservation names.
#[derive(Clone, Copy, Debug)]
pub struct ReserveRequest<'a> {
    /// The kernel-minted context of the PUT.
    pub ctx: &'a RequestContext,
    /// The admitted PUT: bucket, key and declared length.
    pub put: &'a PutRequest,
    /// The PUT's `CommitId`: the reservation's anchor.
    pub anchor: CommitId,
    /// The reservation's ID, minted by the caller (object-io mints nothing, SEAM-02 INV-DM-32).
    pub reservation: ReservationId,
    /// The reserving transaction's own `CommitId` (its standalone marker, INV-MD-60), minted by the caller.
    pub commit_id: CommitId,
    /// Bytes this process admitted in process for the bucket and not yet published (the one-sync holds, R6).
    pub pending: u64,
    /// The PUT may be admitted in process (a one-sync candidate, R6): when it fits beside `pending` no record is
    /// written and the answer is [`QuotaMode::AdmittedLocal`]; otherwise it takes the durable reservation.
    pub local: bool,
}

/// One W1 attempt: `Ok((decision, wrote))`.
async fn reserve_stage<T: GuardedTxn>(
    txn: &mut T,
    req: &ReserveRequest<'_>,
) -> Result<(Option<QuotaCommit>, bool), NvStxError> {
    let bucket = req.put.bucket;
    let Some(ceiling) = ceiling_in(txn, bucket).await? else {
        // R1: an unlimited bucket reserves nothing
        return Ok((None, false));
    };
    // SEAM-21 INV-ADM-03: the shard this reservation depends on is read for update and written below
    let shard = txn
        .get_for_update::<UsageCounterShard>(&shard_key(bucket))
        .await?;
    let unversioned = txn
        .get::<BucketRecord>(&BucketRecordKey { bucket })
        .await?
        .is_some_and(|b| b.record.versioning == Versioning::Unversioned as i32);
    let head = if unversioned {
        txn.get::<ObjectHead>(&ObjectHeadKey {
            bucket,
            key: req.put.key.clone(),
        })
        .await?
    } else {
        None
    };
    let delta = net_delta(req.put.len, unversioned, head.as_ref());
    let c = counts(shard.as_ref());
    if req.local && escrow::fits(c, req.pending, delta, ceiling) {
        return Ok((
            Some(QuotaCommit {
                ceiling,
                mode: QuotaMode::AdmittedLocal,
            }),
            false,
        ));
    }
    // SEAM-21 INV-ADM-01: the check and the debit are one transaction; growth past the ceiling refuses before Accepted
    let (next, amount) = escrow::reserve(c, req.pending, delta, ceiling).map_err(escrow_error)?;
    if amount == 0 {
        // OD-ADM-06: a net change at or below zero is admitted with no reservation, and rechecked at commit
        return Ok((
            Some(QuotaCommit {
                ceiling,
                mode: QuotaMode::Reserved {
                    reservation: None,
                    amount: 0,
                },
            }),
            false,
        ));
    }
    write_shard(txn, bucket, shard.as_ref(), next)?;
    // F7: the reservation outlives the PUT's deadline by the grace, never less (a missing deadline counts as none left)
    let created = tso_ms(txn.start_ts());
    let left = req
        .ctx
        .deadline()
        .remaining(std::time::Instant::now())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let record = QuotaReservation {
        reservation_id: req.reservation.as_bytes().to_vec(),
        kind: RESERVATION_KIND_PUT_OBJECT,
        anchor: req.anchor.as_bytes().to_vec(),
        entries: vec![ReservationEntry {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket.as_bytes().to_vec(),
            dimension: u32::from(DIMENSION),
            shard: u32::from(SHARD),
            amount,
        }],
        state: RESERVATION_STATE_RESERVED,
        created_tso_ms: created,
        expires_tso_ms: created
            .saturating_add(left)
            .saturating_add(RESERVATION_GRACE_MS),
    };
    txn.put_if_revision(
        &QuotaReservationKey {
            bucket,
            reservation: req.reservation,
        },
        &record,
        None,
    )?;
    Ok((
        Some(QuotaCommit {
            ceiling,
            mode: QuotaMode::Reserved {
                reservation: Some(req.reservation),
                amount,
            },
        }),
        true,
    ))
}

/// A standalone marker for a quota transaction that publishes no object (INV-MD-60), as a bucket-admin commit's.
fn standalone(bucket: BucketId, commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: Vec::new(),
        generation: bucket.as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

fn scope_of(ctx: &RequestContext, bucket: BucketId) -> Result<MetadataScope, NvStxError> {
    // SEAM-05 INV-IO-14: a quota transaction never leaves the context's bucket, so never its namespace
    match ctx.bucket() {
        Some(b) if b.bucket == bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)
}

/// Waits before conflict retry `n`, outside any transaction (SEAM-05 INV-IO-05), within the request's deadline.
async fn pause(ctx: &RequestContext, n: u32) -> Result<(), NvStxError> {
    let d = backoff(n)?;
    match ctx.deadline().remaining(std::time::Instant::now()) {
        Some(left) if left > d => {
            tokio::time::sleep(d).await;
            Ok(())
        }
        _ => Err(deadline_exceeded()),
    }
}

/// W1 (R3, R6): the PUT's quota decision for its bucket, written in one CP-019 transaction when it reserves. `None`:
/// the bucket is not limited (R1). A conflict is retried (re-evaluating everything) at most
/// [`PUBLISH_CONFLICT_RETRIES`] times.
///
/// # Errors
/// - `ADM_QUOTA_EXCEEDED`: the PUT's growth does not fit beside committed, reserved and pending usage (nothing
///   written).
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket.
/// - `MD_VALUE_MALFORMED` for a stored ceiling that does not decode; the store's failure class; an ambiguous commit
///   as the store reports it (the PUT is refused; its reservation, if it landed, is released by [`sweep_expired`]
///   once it expires: F7).
pub async fn reserve<Md: MetadataAuthority>(
    md: &Md,
    req: &ReserveRequest<'_>,
) -> Result<Option<QuotaCommit>, NvStxError> {
    let scope = scope_of(req.ctx, req.put.bucket)?;
    let mut n = 0;
    loop {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
            .await?;
        let out = match reserve_stage(&mut txn, req).await {
            Ok((q, true)) => commit_placed(
                txn,
                MarkerPut::standalone,
                standalone(req.put.bucket, req.commit_id),
            )
            .await
            .map(|_| q),
            Ok((q, false)) => {
                let _ = txn.rollback().await;
                Ok(q)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        };
        match out {
            Err(e) if e.code() == md::MD_CONFLICT && n < PUBLISH_CONFLICT_RETRIES => {
                n += 1;
                pause(req.ctx, n).await?;
            }
            other => return other,
        }
    }
}

/// What a [`release`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    /// The reservation was returned to the shard and its record deleted.
    Released,
    /// The PUT committed (E8 converted the reservation): nothing to release.
    Committed,
    /// No record: released earlier, or never written. Nothing to do (idempotent).
    Gone,
}

/// What one release names.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseRequest<'a> {
    /// The kernel-minted context of the PUT.
    pub ctx: &'a RequestContext,
    /// The PUT: its bucket, key and generation name its marker.
    pub put: &'a PutRequest,
    /// The PUT's `CommitId` (the reservation's anchor and the marker's).
    pub anchor: CommitId,
    /// The reservation.
    pub reservation: ReservationId,
    /// A fresh `CommitId` for the release's own standalone marker when the PUT's marker is already `Abandoned`.
    pub commit_id: CommitId,
}

async fn release_stage<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    req: &ReleaseRequest<'_>,
) -> Result<Released, NvStxError> {
    let bucket = req.put.bucket;
    let mut txn = md
        .begin(scope, TxnOptions::publication(req.ctx.deadline()))
        .await?;
    let staged: Result<Option<(bool, Option<u64>)>, NvStxError> = async {
        let marker = txn
            .get::<PublicationMarker>(&PublicationMarkerKey::Object {
                bucket,
                key: req.put.key.clone(),
                commit: req.anchor,
            })
            .await?;
        if marker
            .as_ref()
            .is_some_and(|m| m.record.outcome == MarkerOutcome::Committed as i32)
        {
            return Ok(None);
        }
        let key = QuotaReservationKey {
            bucket,
            reservation: req.reservation,
        };
        let Some(record) = txn.get_for_update::<QuotaReservation>(&key).await? else {
            return Ok(Some((marker.is_some(), None)));
        };
        if record.record.anchor.as_slice() != req.anchor.as_bytes() {
            // SEAM-05 INV-IO-44: one reservation names one candidate; another anchor is corruption, never released
            return Err(refuse(nv_stx_errors::io::IO_INTEGRITY_FAILURE));
        }
        let amount = record.record.entries.iter().map(|e| e.amount).sum::<u64>();
        let shard = txn
            .get_for_update::<UsageCounterShard>(&shard_key(bucket))
            .await?;
        let next = escrow::release(counts(shard.as_ref()), amount);
        write_shard(&mut txn, bucket, shard.as_ref(), next)?;
        txn.delete::<QuotaReservation>(&key)?;
        Ok(Some((marker.is_some(), Some(amount))))
    }
    .await;
    match staged {
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(Released::Committed)
        }
        Ok(Some((_, None))) => {
            let _ = txn.rollback().await;
            Ok(Released::Gone)
        }
        // the PUT's marker is already Abandoned (a reconcile fenced it): this commit carries its own marker
        Ok(Some((true, Some(_)))) => {
            let body = standalone(bucket, req.commit_id);
            commit_placed(txn, MarkerPut::standalone, body).await?;
            Ok(Released::Released)
        }
        // SEAM-21 INV-ADM-09: (§3.7.4, SEAM-05 G13) the release is the holder's fence, the candidate's Abandoned
        // marker written by compare-and-swap on absence (CP-019 queues every marker expected absent), so a commit that
        // lands first makes this a conflict, never a second outcome
        Ok(Some((false, Some(_)))) => {
            let abandon = MarkerPut::object_of(
                bucket,
                req.put.key.clone(),
                req.anchor,
                PublicationMarker {
                    commit_id: Vec::new(),
                    outcome: MarkerOutcome::Abandoned as i32,
                    bucket_id: Vec::new(),
                    key: Vec::new(),
                    generation: req.put.generation.as_bytes().to_vec(),
                    expires_after_ns: 0,
                },
            );
            txn.commit(Some(abandon)).await?;
            Ok(Released::Released)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// R5: releases a refused or aborted PUT's reservation (module doc). Never for an unresolved `IO_COMMIT_AMBIGUOUS`:
/// its holder is not fenced, so the caller keeps the reservation.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for a context of another bucket; `IO_INTEGRITY_FAILURE` for a record anchored on another
/// commit; the store's failure class (a conflict retried as [`reserve`]'s). A failed release leaves the reservation
/// counted (over-counts, never under; F7).
pub async fn release<Md: MetadataAuthority>(
    md: &Md,
    req: &ReleaseRequest<'_>,
) -> Result<Released, NvStxError> {
    let scope = scope_of(req.ctx, req.put.bucket)?;
    let mut n = 0;
    loop {
        match release_stage(md, &scope, req).await {
            Err(e) if e.code() == md::MD_CONFLICT && n < PUBLISH_CONFLICT_RETRIES => {
                n += 1;
                pause(req.ctx, n).await?;
            }
            other => return other,
        }
    }
}

/// What one [`sweep_expired`] pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Reservations read.
    pub scanned: usize,
    /// Expired reservations released (their bytes returned to the shard, the record deleted).
    pub released: usize,
    /// Bytes returned.
    pub bytes: u64,
}

/// F7: releases one expired reservation at `key` in its own transaction, rechecked under the lock; `None` when it is
/// gone (its PUT committed or released it) or not expired at this transaction's time.
async fn release_expired<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    key: QuotaReservationKey,
    commit_id: CommitId,
) -> Result<Option<u64>, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged: Result<Option<u64>, NvStxError> = async {
        let now = tso_ms(txn.start_ts());
        // SEAM-21 INV-ADM-06: (SEAM-05 G10) read locked, as the holder's guard reads it: a commit and this release
        // serialize on the record
        let Some(record) = txn.get_for_update::<QuotaReservation>(&key).await? else {
            return Ok(None);
        };
        if !expired(&record.record, now) {
            return Ok(None);
        }
        let amount = record.record.entries.iter().map(|e| e.amount).sum::<u64>();
        let shard = txn
            .get_for_update::<UsageCounterShard>(&shard_key(key.bucket))
            .await?;
        let next = escrow::release(counts(shard.as_ref()), amount);
        write_shard(&mut txn, key.bucket, shard.as_ref(), next)?;
        txn.delete::<QuotaReservation>(&key)?;
        Ok(Some(amount))
    }
    .await;
    match staged {
        Ok(Some(amount)) => {
            commit_placed(
                txn,
                MarkerPut::standalone,
                standalone(key.bucket, commit_id),
            )
            .await?;
            Ok(Some(amount))
        }
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(None)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// F7 (S3.4): releases every expired QuotaReservation of `scope`'s namespace, up to [`SWEEP_PAGES`] pages a pass, each
/// in its own transaction ([`release_expired`]); `mint` names each release's standalone marker (object-io mints
/// nothing, SEAM-02 INV-DM-32). A reservation that conflicts or fails is left for the next pass (logged); the time is
/// the TSO's, never a host clock.
///
/// # Errors
/// The page read's failure (the store's class, `ERR_FEATURE_DISABLED` for a store with no range read); `mint`'s.
pub async fn sweep_expired<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Swept, NvStxError> {
    let mut out = Swept::default();
    let mut after: Option<QuotaReservationKey> = None;
    let lead = u8::try_from(SCOPE_KIND_BUCKET).map_err(|_| refuse(err::ERR_INTERNAL))?;
    for _ in 0..SWEEP_PAGES {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let range = ScopedRange::<QuotaReservation>::lead_byte(lead);
        let range = match after {
            Some(k) => range.after(k),
            None => range,
        };
        let page = txn.scan(&range, MAX_SCAN_READ).await;
        let now = tso_ms(txn.start_ts());
        let _ = txn.rollback().await;
        let page = page?;
        out.scanned += page.len();
        after = page.last().map(|(k, _)| *k);
        for (key, _) in page.iter().filter(|(_, v)| expired(&v.record, now)) {
            match release_expired(md, scope, *key, mint()?).await {
                Ok(Some(bytes)) => {
                    out.released += 1;
                    out.bytes += bytes;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(code = %e.code(), "quota: an expired reservation was not released; the next pass retries");
                }
            }
        }
        if u32::try_from(page.len()).is_ok_and(|n| n < MAX_SCAN_READ) {
            break;
        }
    }
    if out.released > 0 {
        tracing::info!(
            released = out.released,
            bytes = out.bytes,
            "quota: expired reservations released"
        );
    }
    Ok(out)
}

/// R6 replay: the decision a replayed in-process admission publishes with. Its W1 reserved nothing durable (its bytes
/// were counted in the crashed process only), so a limited bucket's replay commits as `AdmittedLocal` (never refused:
/// the PUT was answered); an unlimited bucket's commits nothing (`None`). Read-only; the transaction is rolled back.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for a context of another bucket; `MD_VALUE_MALFORMED` for a stored ceiling that does not
/// decode; the store's failure class.
pub async fn admitted_local<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: BucketId,
) -> Result<Option<QuotaCommit>, NvStxError> {
    let scope = scope_of(ctx, bucket)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let ceiling = ceiling_in(&mut txn, bucket).await;
    let _ = txn.rollback().await;
    Ok(ceiling?.map(|ceiling| QuotaCommit {
        ceiling,
        mode: QuotaMode::AdmittedLocal,
    }))
}

/// S3.4 T5 (SEAM-21 INV-ADM-48): `bucket`'s finite `plugin_jobs` ceiling, read now; `None` for an unlimited bucket.
/// Read-only; the transaction is rolled back. The caller fails closed on an error (never reads it as unlimited).
///
/// # Errors
/// As [`admitted_local`]'s.
pub async fn plugin_jobs_ceiling<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: BucketId,
) -> Result<Option<u64>, NvStxError> {
    let scope = scope_of(ctx, bucket)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let ceiling = dimension_ceiling_in(&mut txn, bucket, DimensionCode::PLUGIN_JOBS).await;
    let _ = txn.rollback().await;
    ceiling
}

/// SEAM-21 INV-ADM-02 (XO ruling, 11 November 2026: a derived output escaping a limited bucket's limits is a quota
/// bypass): a derived output's bucket-limits decision (SEAM-16 `PublishDerivedOutput`), a PUT's W1 without a durable
/// reservation. `None` for an unlimited bucket. On a limited one, the ceiling read now, carried as a reservation of
/// nothing, so E8 ([`convert_in`], in the publication transaction) counts the output's net growth against the bucket
/// and refuses it with `ADM_QUOTA_EXCEEDED`, nothing written, when it does not fit beside committed and reserved usage.
/// Read-only; the transaction is rolled back.
///
/// # Errors
/// As [`admitted_local`]'s; the caller fails closed on any of them (never publishes uncounted).
pub async fn derived<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: BucketId,
) -> Result<Option<QuotaCommit>, NvStxError> {
    Ok(admitted_local(md, ctx, bucket).await?.map(|q| QuotaCommit {
        ceiling: q.ceiling,
        mode: QuotaMode::Reserved {
            reservation: None,
            amount: 0,
        },
    }))
}

/// E8 (R4) inside the publication transaction `txn`, before the version rows are built: G10 for a durable
/// reservation, then the shard converted by the net change `d` and the reservation deleted.
///
/// # Errors
/// `ADM_RESERVATION_FENCED` (G10: the reservation was released); `ADM_QUOTA_EXCEEDED` when the growth over what was
/// reserved no longer fits the carried ceiling; `ERR_INTERNAL` for a shard holding less than the reservation; the
/// store's failure class.
pub async fn convert_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    q: &QuotaCommit,
    d: i128,
) -> Result<(), NvStxError> {
    let (key, reservation) = ahead_keys(bucket, q);
    if let Some(r) = reservation {
        // SEAM-21 INV-ADM-06: (SEAM-05 G10) the reservation this PUT made is still held
        txn.guard(Guard::QuotaReservation { key: r }).await?;
    }
    let shard = txn.get_for_update::<UsageCounterShard>(&key).await?;
    let c = counts(shard.as_ref());
    let next = match q.mode {
        QuotaMode::Reserved { amount, .. } => {
            escrow::commit_reserved(c, d, amount, q.ceiling).map_err(escrow_error)?
        }
        QuotaMode::AdmittedLocal => escrow::commit_local(c, d),
    };
    write_shard(txn, bucket, shard.as_ref(), next)?;
    if let Some(r) = reservation {
        txn.delete::<QuotaReservation>(&r)?;
    }
    Ok(())
}

/// R7 DELETE: `len` counted bytes leave `bucket`, in the DELETE's own transaction, only when the bucket has a shard
/// (it was counted once; an unlimited bucket has none and writes nothing).
///
/// # Errors
/// The store's failure class.
pub async fn free_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    len: u64,
) -> Result<(), NvStxError> {
    let key = shard_key(bucket);
    let Some(shard) = txn.get_for_update::<UsageCounterShard>(&key).await? else {
        return Ok(());
    };
    let next = escrow::free(counts(Some(&shard)), len);
    write_shard(txn, bucket, Some(&shard), next)
}

/// R7 multipart Complete: W1 and E8 in the Complete's one transaction (no UploadPart reservation, F8). On a limited
/// bucket the net change `delta` must fit beside committed and reserved usage, else `ADM_QUOTA_EXCEEDED` and nothing
/// commits; it never bypasses the limit.
///
/// # Errors
/// `ADM_QUOTA_EXCEEDED`; [`ceiling_in`]'s; the store's failure class.
pub async fn charge_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    delta: i128,
) -> Result<(), NvStxError> {
    let Some(ceiling) = ceiling_in(txn, bucket).await? else {
        return Ok(());
    };
    charge_limited(txn, bucket, delta, ceiling).await
}

/// [`charge_in`]'s limited half: W1 and E8 of `delta` against `ceiling` on shard 0.
async fn charge_limited<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    delta: i128,
    ceiling: u64,
) -> Result<(), NvStxError> {
    let key = shard_key(bucket);
    let shard = txn.get_for_update::<UsageCounterShard>(&key).await?;
    let c = counts(shard.as_ref());
    let (reserved, amount) = escrow::reserve(c, 0, delta, ceiling).map_err(escrow_error)?;
    let next = escrow::commit_reserved(reserved, delta, amount, ceiling).map_err(escrow_error)?;
    write_shard(txn, bucket, shard.as_ref(), next)
}

/// (S4.19 PR-A) [`charge_in`] with metering on: a limited bucket is charged exactly as [`charge_in`] charges it (the
/// same one read of its limits document); an unlimited one counts `delta` on the Complete's metered shard of `commit`;
/// an explicitly `Disabled` one writes nothing. Called only with metering on.
///
/// # Errors
/// As [`charge_in`]'s and [`count_in`]'s.
pub async fn charge_metered_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    delta: i128,
) -> Result<(), NvStxError> {
    match limit_in(txn, bucket).await? {
        Limit::Max(ceiling) => charge_limited(txn, bucket, delta, ceiling).await,
        Limit::Disabled => Ok(()),
        Limit::Unlimited => count_unlimited(txn, bucket, commit, delta).await,
    }
}

#[cfg(test)]
#[path = "quota_tests.rs"]
pub(crate) mod tests;
