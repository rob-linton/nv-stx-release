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
//! at most their sum ([`decrement_unlimited`]; (M32) unless its fast path below applies), while growth stays on one
//! shard. A bucket whose `logical_total_bytes` is explicitly `Disabled` stays uncounted. With the
//! switch off, none of this runs: the PUT, DELETE and Complete paths read and write exactly what they did before.
//! A LIMITED bucket counts exactly as before (R1-R7, shard 0 only); shards 1..7 never hold usage while it is limited,
//! because the transaction that makes it limited folds them into shard 0 and seals them (CP-019 `bucket_limits`), and a
//! metered write that meets a sealed shard (or a limited bucket) counts on shard 0 instead.
//!
//! S4.19 metering-on follow-up (XO GO, SEAM-21 owner nv-stx8's conditions C1-C5 of 19 November 2026). Measured on the
//! abs419 bed: a metered unlimited bucket's growth read-modify-wrote one of its 8 shard keys inside the publication's
//! two-phase commit, so one bucket's metered PUT rate was capped near 8 / T_txn (MD_CONFLICT on family `0x61`). Now:
//! - **Growth** (a positive net change of an unlimited bucket with metering on: a PUT publication, a multipart
//!   Complete) writes ONE insert-if-absent UsageDelta `0x64` row keyed by its own `CommitId` ([`count_unlimited`]) and
//!   reads or writes no `0x61` row; the publication locks no shard ahead. Two commits never write one key.
//! - **Decrements** (a DELETE, an unversioned overwrite by a smaller object, a negative-net Complete;
//!   [`decrement_metered`]). (M32, SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)) Measured on the
//!   abdel bed (cell M32): c32 metered DELETEs of one bucket all locked the same 8 shard keys and 15% of keys ran out of
//!   their conflict retries. Now a decrement is first tried as ONE insert-if-absent UsageDelta row of `-amount` keyed by
//!   its own `CommitId` ([`decrement_fast`]): no `0x61` row is read locked or written, so two decrements never share a
//!   key. It is taken only when, at the transaction's snapshot and unlocked, no shard is sealed, shard 0 proves exact
//!   coverage (SINCE_CREATE), and (i) the 8 shards alone sum to at least `amount`, or (iii) (a DELETE only) the
//!   removed version's own PUT row is present with a delta of at least `amount`, or (ii) the shards plus a COMPLETE
//!   read of the bucket's deltas do (owner condition 8: a partial or early-stopped read never passes). In that regime
//!   the bucket's sum is at least every live object's bytes, so concurrent decrements of distinct objects cannot take it
//!   below zero. Anything else takes the slow path, [`decrement_unlimited`]: every shard read locked by key, the clamp's
//!   sum the shards plus EVERY delta page up to the bound read after them LOCKED by key (`usage_deltas::locked_sum`; a
//!   fold that landed meanwhile has deleted the rows it moved into shard 0, so nothing is counted twice), freeing at
//!   most that sum (nothing at all when the read is incomplete) and dropping coverage when it frees less (the bucket
//!   reads uncounted, never silently exact). A limited or `Disabled` bucket's decrement never writes a delta.
//! - **The limited path** (R1-R7) counts shard 0 plus the bucket's unfolded deltas, read the same way ([`ShardZero`]):
//!   its ceiling check sees them, and shard 0 is written as the new total less those deltas, which stay where they are.
//! - **The fold** ([`fold_deltas`], storage's reclaimer pass): per bucket, ONE transaction moves its deltas into shard 0
//!   (`committed += Σ`, every folded row deleted), so a reader sees either the rows or the folded shard, never both,
//!   and a fold that fails before its commit changes nothing. A conflict waits for the next pass, off the PUT path. Any
//!   node folds any bucket; a limited bucket's late deltas fold into shard 0 too.
//! - **C2 bound.** A PUT that passed W1 while its bucket was unlimited and was still in flight when the bucket's limit
//!   committed lands its delta after the transaction that made the bucket limited (and folded its deltas). Readers
//!   count it, so nothing is lost, but the limited bucket can exceed its new ceiling by at most the sum of those
//!   in-flight PUTs' sizes: per bucket at most the in-flight publication count times the largest object. This is the
//!   window the sealed-shard path already had ([`count_on_shard_zero`], no ceiling check).
//! - **C4 backlog bound.** One fold pass drains at most [`FOLD_PAGES_PER_PASS`] × `FOLD_PAGE` (1,024 × 128 = 131,072)
//!   rows per namespace, within its maintenance scope's deadline; at the reclaimer's 60 s tick that is at most about
//!   2,180 rows/s. A reader reads at most `usage_deltas::DELTA_READ_PAGES` × `DELTA_PAGE` (4,096) unfolded rows of one
//!   bucket: `/usage` reports a bucket with more as uncounted, a metered decrement takes the slow path, and a
//!   sum-dependent writer takes the rows it read. (M32) With signed rows a partial sum is not a bound of the whole:
//!   `/usage` reports a COMPLETE sum below zero as uncounted too, with a WARN, never as a negative or exact number.

use nv_stx_admission::escrow::{self, EscrowRefusal, ShardCounts};
use nv_stx_admission::{DimensionCode, LimitValue};
use nv_stx_errors::{NvStxError, adm, err, md};
use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
use nv_stx_metadata::authority::{
    BucketLimitsKey, BucketRecordKey, Guard, GuardedTxn, MAX_SCAN_READ, MarkerPut,
    MetadataAuthority, MetadataScope, ObjectHeadKey, PublicationMarkerKey, QuotaReservationKey,
    ScopePurpose, ScopedRange, TxnOptions, UsageCounterShardKey, UsageDeltaKey, Versioned,
    commit_placed,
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
use nv_stx_metadata::records::usage_delta::UsageDelta;
use nv_stx_metadata::usage_deltas::{self, FOLD_PAGE};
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
    UsageCounterShardKey::bucket(bucket, DIMENSION, SHARD)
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
        } => Some(QuotaReservationKey::bucket(bucket, reservation)),
        _ => None,
    };
    (shard_key(bucket), r)
}

fn shard_body(bucket: BucketId, committed: i64, reserved: u64, coverage: u32) -> UsageCounterShard {
    UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        shard: u32::from(SHARD),
        allowance: 0,
        committed,
        reserved,
        fence: 0,
        constraint_generation: 0,
        updated_tso_ms: 0,
        coverage,
        sealed: false,
    }
}

/// Writes shard 0 as `committed` and `reserved` over the shard read as `read` (its revision, or expected absent), so a
/// concurrent change conflicts. (S4.19 PR-A) Shard 0's `coverage` is kept as read (0 for a bucket created while
/// metering was off).
fn write_shard<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    read: Option<&Versioned<UsageCounterShard>>,
    committed: i64,
    reserved: u64,
) -> Result<(), NvStxError> {
    let coverage = read.map_or(COVERAGE_UNKNOWN, |s| s.record.coverage);
    txn.put_if_revision(
        &shard_key(bucket),
        &shard_body(bucket, committed, reserved, coverage),
        read.map(|s| s.revision),
    )
}

/// Releases `amount` reserved bytes on shard 0 as read (`committed` is kept exactly as stored, a negative value too:
/// a release never moves committed usage).
fn write_released<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    read: Option<&Versioned<UsageCounterShard>>,
    amount: u64,
) -> Result<(), NvStxError> {
    let held = ShardCounts {
        committed: 0,
        reserved: read.map_or(0, |s| s.record.reserved),
    };
    let next = escrow::release(held, amount);
    write_shard(
        txn,
        bucket,
        read,
        read.map_or(0, |s| s.record.committed),
        next.reserved,
    )
}

/// A limited bucket's shard 0 read for update, with the bucket's unfolded UsageDelta `0x64` rows read locked after it
/// (C1): the limited path's counters. The deltas are late growth (a PUT whose W1 saw the bucket unlimited, C2) not yet
/// folded; they are counted with shard 0 and never written into it here (the fold moves them).
struct ShardZero {
    read: Option<Versioned<UsageCounterShard>>,
    /// Σ of the bucket's unfolded deltas read, signed ((M32) a metered decrement that committed after a limit was set
    /// is a negative row here, counted like any other).
    deltas: i128,
}

impl ShardZero {
    /// Shard 0 of `bucket` read for update, then its deltas.
    async fn read_in<T: GuardedTxn + Send>(
        txn: &mut T,
        bucket: BucketId,
    ) -> Result<Self, NvStxError> {
        // SEAM-21 INV-ADM-03: the shard this decision depends on is read for update and written below
        let read = txn
            .get_for_update::<UsageCounterShard>(&shard_key(bucket))
            .await?;
        Self::with_deltas(txn, bucket, read).await
    }

    /// `read` (shard 0, already read for update) with `bucket`'s deltas, read locked after it.
    async fn with_deltas<T: GuardedTxn + Send>(
        txn: &mut T,
        bucket: BucketId,
        read: Option<Versioned<UsageCounterShard>>,
    ) -> Result<Self, NvStxError> {
        // SEAM-21 INV-ADM-03: (C1) the deltas this decision depends on are read locked after shard 0, so a fold that
        // moved them into shard 0 meanwhile is counted once
        let d = usage_deltas::locked_sum(txn, &bucket, DIMENSION, None).await?;
        // SEAM-21 INV-ADM-03: (pilot review HIGH) a backlog longer than one locked read is a partial sum: the ceiling
        // is never checked on it (it would admit past the cap by the unread rows). The limited path refuses, retryable
        // (`503 SlowDown`), until the background fold has drained the bucket's deltas into shard 0
        if !d.complete {
            tracing::warn!(
                bucket = ?bucket,
                deltas_read = d.sum,
                "quota: a limited bucket's unfolded usage deltas exceed one read; refused until the fold drains them"
            );
            return Err(refuse(adm::ADM_RATE_LIMITED));
        }
        Ok(Self {
            read,
            deltas: d.sum,
        })
    }

    /// The limited path's counters: shard 0 plus the deltas (the sum never read below 0; (S4.19 PR-A) shard 0 alone
    /// may be negative once a decrement landed on it) and shard 0's reservations.
    fn counts(&self) -> ShardCounts {
        let held = self
            .read
            .as_ref()
            .map_or(0, |s| i128::from(s.record.committed));
        let committed = held.saturating_add(self.deltas).max(0);
        ShardCounts {
            committed: u64::try_from(committed).unwrap_or(u64::MAX),
            reserved: self.read.as_ref().map_or(0, |s| s.record.reserved),
        }
    }

    /// Writes `next` (counters as [`Self::counts`] gives them) back: the deltas stay where they are, so shard 0 takes
    /// `next.committed` less them.
    fn write<T: GuardedTxn>(
        &self,
        txn: &mut T,
        bucket: BucketId,
        next: ShardCounts,
    ) -> Result<(), NvStxError> {
        let committed = i128::from(next.committed).saturating_sub(self.deltas);
        let committed = i64::try_from(committed).map_err(|_| refuse(err::ERR_INTERNAL))?;
        write_shard(txn, bucket, self.read.as_ref(), committed, next.reserved)
    }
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

/// (S4.19 PR-A) The shard key a metered decrement of `commit` in `bucket` lands on ([`metered_shard`]); growth writes
/// a UsageDelta row instead ([`delta_key`]), so no publication locks a shard ahead for it.
#[must_use]
pub fn metered_key(bucket: BucketId, commit: CommitId) -> UsageCounterShardKey {
    UsageCounterShardKey::bucket(bucket, DIMENSION, metered_shard(commit))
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
    let zero = ShardZero::read_in(txn, bucket).await?;
    let next = escrow::commit_local(zero.counts(), d);
    zero.write(txn, bucket, next)
}

/// What [`decrement_unlimited`] (or (M32) [`decrement_fast`]) found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decrement {
    /// The decrement was applied: on the metered shards, or (M32) as the commit's own negative UsageDelta row.
    Applied,
    /// A shard is sealed: the bucket became limited after this transaction's snapshot, so the limited path (shard 0)
    /// takes the change; nothing was written.
    Sealed,
}

/// (S4.19 PR-A, H1) A metered DECREMENT of `amount` bytes on an unlimited bucket: a DELETE's free, or an unversioned
/// overwrite by a smaller object. Every shard `0..`[`METERED_SHARDS`] (the fixed set) is read for update BY KEY,
/// absent ones included, so two decrements on two shards (present or not) serialize on the locks instead of both
/// passing the sum check on one snapshot. Σ is the shards plus the bucket's unfolded UsageDelta `0x64` rows (read
/// locked after the shards, C1; (M32) EVERY page up to the bound, never stopped early: rows are signed, so a partial sum
/// is no bound of Σ). The commit's shard gives up `min(amount, Σ)`, so Σ committed never goes below zero; the deltas are
/// never written here (the fold moves them). (M32) A delta read that hit its bound (incomplete) frees NOTHING: Σ is
/// unknown, so the bucket over-counts by `amount`, never under. When less than `amount` is freed (bytes that were never
/// counted: a bucket created while metering was off, or a metering-off interval; or an incomplete read), or Σ read below
/// zero (a legacy or corrupt counter, treated as 0 and brought back to 0), shard 0's coverage is dropped (the bucket
/// reads uncounted, never silently exact) and one event names the bucket, the sum read, the decrement and the shard: a
/// warning when the bucket was counted (coverage SINCE_CREATE), a debug line when it was already uncounted. Coverage only
/// ever drops here. Never a refusal.
async fn decrement_unlimited<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    amount: u64,
) -> Result<Decrement, NvStxError> {
    let keys: Vec<UsageCounterShardKey> = (0..METERED_SHARDS)
        .map(|shard| UsageCounterShardKey::bucket(bucket, DIMENSION, shard))
        .collect();
    // SEAM-21 INV-ADM-03: every shard the sum depends on is read locked (by key, absent ones too) and the shards
    // written below are written at those revisions, so no concurrent decrement passes the same sum check
    let read = txn.get_many::<UsageCounterShard>(&keys, true).await?;
    if read.iter().flatten().any(|s| s.record.sealed) {
        return Ok(Decrement::Sealed);
    }
    // at most METERED_SHARDS i64 values: the i128 sum cannot overflow
    let shards: i128 = read
        .iter()
        .flatten()
        .map(|s| i128::from(s.record.committed))
        .sum();
    let wanted = i128::from(amount);
    // SEAM-21 INV-ADM-03: (C1) the clamp's sum is the shards plus the bucket's unfolded deltas, read after the shards'
    // locks and locked by key (a fold that landed meanwhile moved them into shard 0: counted once). (M32, SEAM-21 owner
    // ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)) every page up to the bound, with no early stop: a signed
    // partial sum could cover the decrement while the whole does not (an over-free). A delta committed after this
    // transaction's snapshot is not seen: the decrement then under-frees, within the coverage-drop rule below, never over
    let deltas = usage_deltas::locked_sum(txn, &bucket, DIMENSION, None).await?;
    let sum = shards.saturating_add(deltas.sum);
    let floor = sum.max(0);
    // SEAM-21 INV-ADM-03: (M32) an incomplete read proves nothing about Σ: free nothing (an over-count, never under)
    let freed = if deltas.complete {
        floor.min(wanted)
    } else {
        0
    };
    let clamped = !deltas.complete || sum < 0 || freed < wanted;
    let key = metered_key(bucket, commit);
    let own = read.get(usize::from(key.shard)).and_then(Option::as_ref);
    let held = own.map_or(0, |s| i128::from(s.record.committed));
    // the new sum is floor - freed: the commit's shard moves by the difference from the sum read (an incomplete read
    // moves nothing: its sum is partial, so neither a free nor a repair is computed from it)
    let shift = if deltas.complete {
        floor - freed - sum
    } else {
        0
    };
    let next = i64::try_from(held + shift).map_err(|_| refuse(err::ERR_INTERNAL))?;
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
            if deltas.complete {
                tracing::warn!(
                    origin = ORIGIN,
                    bucket = ?bucket,
                    counted,
                    complete = true,
                    decrement = amount,
                    shard = key.shard,
                    "quota: a metered decrement exceeds a counted bucket's usage; the sum stops at zero and the \
                     bucket is marked uncounted"
                );
            } else {
                // SEAM-21 INV-ADM-03: (M32) an incomplete read frees nothing: the bucket over-counts, so it is
                // reported uncounted, never exact
                tracing::warn!(
                    origin = ORIGIN,
                    bucket = ?bucket,
                    counted,
                    complete = false,
                    decrement = amount,
                    shard = key.shard,
                    "quota: a metered decrement met more unfolded usage deltas than one read takes; nothing is \
                     freed and the bucket is marked uncounted"
                );
            }
        } else {
            tracing::debug!(
                origin = ORIGIN,
                bucket = ?bucket,
                counted,
                complete = deltas.complete,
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

/// The UsageDelta `0x64` key a metered growth of `commit` in `bucket` writes (one row per commit).
#[must_use]
pub fn delta_key(bucket: BucketId, commit: CommitId) -> UsageDeltaKey {
    UsageDeltaKey {
        bucket,
        dimension: DIMENSION,
        commit,
    }
}

/// Writes `bucket`'s UsageDelta `0x64` row of `commit` holding `delta` (non-zero, never `i64::MIN`), insert-if-absent.
fn write_delta<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    delta: i64,
) -> Result<(), NvStxError> {
    let row = UsageDelta {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket.as_bytes().to_vec(),
        dimension: u32::from(DIMENSION),
        commit_id: commit.as_bytes().to_vec(),
        delta,
    };
    txn.put_if_revision(&delta_key(bucket, commit), &row, None)
}

/// (M32, SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta)) The fast path of a metered DECREMENT of
/// `amount` (> 0) bytes on a bucket whose limits document read Unlimited in this transaction: ONE insert-if-absent
/// UsageDelta `0x64` row of `-amount` keyed by the commit's own `CommitId`, with no `0x61` row read locked or written,
/// so two decrements of one bucket never meet on a key. Every read here is unlocked, at the transaction's snapshot:
/// - the 8 metered shards (one batch): any sealed is [`Decrement::Sealed`] (the bucket became limited; the caller
///   takes the limited path, as [`decrement_unlimited`] answers);
/// - shard 0 must prove exact coverage (SINCE_CREATE): outside that regime a free of bytes never counted is possible
///   and only the slow path's locked clamp keeps the sum at or above zero;
/// - then, in order, the first that holds passes:
///   (i) the shards alone sum to at least `amount` (no delta read);
///   (iii) DELETE only (`published`: the removed version's own `CommitId`, `None` for an overwrite or bytes that are
///   not a CommitId): that version's PUT row `delta_key(bucket, published)`, one point read, is present with a delta of
///   at least `amount` (its growth is unfolded and still counted, so the bucket's sum covers its removal);
///   (ii) a COMPLETE read of the bucket's deltas, within the bound, whose signed sum with the shards reaches `amount`
///   (owner condition 8: a partial read is no bound once rows are signed).
///
/// `None`: nothing was written and the slow path ([`decrement_unlimited`]) decides, also for an `amount` past
/// `i64::MAX` (a row never holds it, nor `i64::MIN`).
async fn decrement_fast<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    published: Option<CommitId>,
    amount: u64,
) -> Result<Option<Decrement>, NvStxError> {
    // SEAM-21 INV-ADM-03: (M32) a decrement a row cannot hold (past i64::MAX; -i64::MAX is the floor) is never written
    let Ok(delta) = i64::try_from(amount).map(|a| -a) else {
        return Ok(None);
    };
    let keys: Vec<UsageCounterShardKey> = (0..METERED_SHARDS)
        .map(|shard| UsageCounterShardKey::bucket(bucket, DIMENSION, shard))
        .collect();
    // SEAM-21 INV-ADM-03: (M32) unlocked snapshot read: the decision writes no shard, so it locks none (the c32 fix)
    let read = txn.get_many::<UsageCounterShard>(&keys, false).await?;
    if read.iter().flatten().any(|s| s.record.sealed) {
        return Ok(Some(Decrement::Sealed));
    }
    let exact = read
        .first()
        .and_then(Option::as_ref)
        .is_some_and(|z| z.record.coverage == COVERAGE_SINCE_CREATE);
    if !exact {
        return Ok(None);
    }
    // at most METERED_SHARDS i64 values: the i128 sum cannot overflow
    let shards: i128 = read
        .iter()
        .flatten()
        .map(|s| i128::from(s.record.committed))
        .sum();
    let wanted = i128::from(amount);
    // (i) the shards alone
    let covered = shards >= wanted || {
        // (iii) the removed version's own unfolded PUT row
        // SEAM-21 INV-ADM-03: (M32 rule (iii)) sound: the row is this version's own add, and a version is freed once
        // (two DELETEs of it conflict on its head); a delta row is never rewritten, only deleted by a fold in the same
        // transaction as its shard-0 add, so present here means its bytes are still in Σ, and absent means moved to shard 0
        let own = match published {
            // one point read of exactly this bucket's (the resolved scope's) row of that commit, unlocked at the
            // transaction's snapshot; absent, a row that does not decode, or any read failure falls through, never refused
            Some(p) => matches!(
                txn.get::<UsageDelta>(&delta_key(bucket, p)).await,
                Ok(Some(v)) if i128::from(v.record.delta) >= wanted
            ),
            None => false,
        };
        own || {
            // (ii) a complete read
            let deltas = usage_deltas::snapshot_sum(txn, &bucket, DIMENSION).await?;
            // SEAM-21 INV-ADM-03: (M32, owner condition 8) only a complete signed sum may cover the decrement
            deltas.complete && shards.saturating_add(deltas.sum) >= wanted
        }
    };
    if !covered {
        return Ok(None);
    }
    // SEAM-21 INV-ADM-03: (M32) the decrement is its own row, insert-if-absent: two DELETEs never share a key
    write_delta(txn, bucket, commit, delta)?;
    Ok(Some(Decrement::Applied))
}

/// (M32) A metered decrement of `amount` (> 0) bytes on a bucket whose limits document read Unlimited in this
/// transaction: [`decrement_fast`] when its pre-check passes (`published`: a DELETE's removed version's `CommitId`,
/// rule (iii); `None` otherwise), else [`decrement_unlimited`] (the slow path).
async fn decrement_metered<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    published: Option<CommitId>,
    amount: u64,
) -> Result<Decrement, NvStxError> {
    if let Some(d) = decrement_fast(txn, bucket, commit, published, amount).await? {
        return Ok(d);
    }
    decrement_unlimited(txn, bucket, commit, amount).await
}

/// (S4.19 PR-A; metering-on follow-up) Counts the net change `d` of a metered write on an unlimited bucket. Growth is
/// ONE UsageDelta `0x64` row keyed by the commit's own `CommitId`, written insert-if-absent: no shard is read or
/// written, so no two commits meet on a key (a commit that lands after the transaction that made the bucket limited
/// is the C2 window: counted by every reader, folded into shard 0 later). A decrease (an unversioned overwrite by a
/// smaller object, a negative-net Complete) is [`decrement_metered`]'s: (M32) a negative row of its commit when the
/// fast path's pre-check passes, else [`decrement_unlimited`]'s locked clamp, so the sum never goes below zero. A sealed
/// shard met by a decrease (the bucket became limited after this transaction's snapshot) sends it to shard 0.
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
        // an overwrite has no rule (iii): the version it replaces may have been counted by a net change below its length
        return match decrement_metered(txn, bucket, commit, None, amount).await? {
            Decrement::Applied => Ok(()),
            Decrement::Sealed => count_on_shard_zero(txn, bucket, d).await,
        };
    }
    let delta = i64::try_from(d).map_err(|_| refuse(err::ERR_INTERNAL))?;
    // SEAM-21 INV-ADM-03: (C1) growth is its own row, insert-if-absent: it depends on no counter, so it reads and locks
    // none, and every reader sums it with the shards in one transaction
    write_delta(txn, bucket, commit, delta)
}

/// (S4.19 PR-A) E8 of a publication with metering on and no W1 decision (an unlimited bucket at W1): the net change
/// `d` counted for `bucket` inside the publication transaction ([`count_unlimited`]: growth as the commit's own
/// UsageDelta row). A limit seen set since W1 counts on shard 0 (R2's PUT is not lost); an explicitly `Disabled` bucket
/// writes nothing. Called only with metering on.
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

/// (S4.19 PR-A) A DELETE with metering on: a limited (or `Disabled`) bucket frees as [`free_in`] does and never writes
/// a delta; an unlimited one frees `len` through [`decrement_metered`]: (M32) one negative UsageDelta row of the
/// DELETE's own commit when the fast path's unlocked pre-check passes, else [`decrement_unlimited`]: every shard read
/// locked by key, the bucket's sum never below zero, a free larger than the sum (bytes never counted) freeing only the
/// sum and dropping shard 0's coverage. A DELETE is never refused for the bucket's counters, whatever they hold.
/// `published` is the removed version's own `CommitId` (`None` when its stored bytes are not one): the fast path's rule
/// (iii) reads that version's PUT row.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored ceiling that does not decode; `ERR_INTERNAL` for a shard that would overflow;
/// the store's failure class.
pub async fn free_metered_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    commit: CommitId,
    published: Option<CommitId>,
    len: u64,
) -> Result<(), NvStxError> {
    if limit_in(txn, bucket).await? != Limit::Unlimited {
        return free_in(txn, bucket, len).await;
    }
    if len == 0 {
        return Ok(());
    }
    match decrement_metered(txn, bucket, commit, published, len).await? {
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
    // SEAM-21 INV-ADM-03: the shard this reservation depends on is read for update and written below, with the bucket's
    // unfolded deltas (C1: a limited bucket's late growth counts against its ceiling)
    let zero = ShardZero::read_in(txn, bucket).await?;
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
    let c = zero.counts();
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
    zero.write(txn, bucket, next)?;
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
        &QuotaReservationKey::bucket(bucket, req.reservation),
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
        let key = QuotaReservationKey::bucket(bucket, req.reservation);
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
        write_released(&mut txn, bucket, shard.as_ref(), amount)?;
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
    // (S4.19 T3) the sweep ranges bucket-scope reservations only (lead byte 0x04), so every key names a bucket; any
    // other scope is refused before a transaction (fail closed: never released against a bucket shard)
    let Some(bucket) = key.bucket_id() else {
        return Err(refuse(err::ERR_INTERNAL));
    };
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
            .get_for_update::<UsageCounterShard>(&shard_key(bucket))
            .await?;
        write_released(&mut txn, bucket, shard.as_ref(), amount)?;
        txn.delete::<QuotaReservation>(&key)?;
        Ok(Some(amount))
    }
    .await;
    match staged {
        Ok(Some(amount)) => {
            commit_placed(txn, MarkerPut::standalone, standalone(bucket, commit_id)).await?;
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
    let (_, reservation) = ahead_keys(bucket, q);
    if let Some(r) = reservation {
        // SEAM-21 INV-ADM-06: (SEAM-05 G10) the reservation this PUT made is still held
        txn.guard(Guard::QuotaReservation { key: r }).await?;
    }
    // the shard locked ahead (ahead_keys), with the bucket's unfolded deltas (C1)
    let zero = ShardZero::read_in(txn, bucket).await?;
    let c = zero.counts();
    let next = match q.mode {
        QuotaMode::Reserved { amount, .. } => {
            escrow::commit_reserved(c, d, amount, q.ceiling).map_err(escrow_error)?
        }
        QuotaMode::AdmittedLocal => escrow::commit_local(c, d),
    };
    zero.write(txn, bucket, next)?;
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
    // the bucket's unfolded deltas are read only once it has a shard: a bucket never counted reads nothing more (C1)
    let zero = ShardZero::with_deltas(txn, bucket, Some(shard)).await?;
    let next = escrow::free(zero.counts(), len);
    zero.write(txn, bucket, next)
}

/// q193 (b): the usage step of a group DELETE transaction, once for all its members. Each entry of `frees` is one
/// member's removed version: (the member's own CommitId, the removed version's own CommitId as stored, its length). The
/// members' bytes leave `bucket` as each member's own DELETE frees them ([`free_in`] with metering off,
/// [`free_metered_in`] with it on), with shard 0 read for update once: a limited bucket (or, with metering off, any
/// bucket with a shard) frees the members' summed length in ONE [`free_in`] (`escrow::free` floors at zero, so one free
/// of the sum ends where the members' frees in turn end). With metering on an unlimited bucket decrements each
/// member's length as its own DELETE would ([`decrement_metered`]: each its own UsageDelta row); a member whose
/// decrement meets a sealed shard frees on shard 0, and two such members write shard 0 twice, which the store refuses at
/// commit (a group's members never share a key), so the caller then deletes each member on its own.
///
/// # Errors
/// As [`free_in`]'s and [`free_metered_in`]'s.
pub(crate) async fn free_group_in<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    metered: bool,
    frees: &[(CommitId, Option<CommitId>, u64)],
) -> Result<(), NvStxError> {
    if frees.is_empty() {
        return Ok(());
    }
    // SEAM-21 INV-ADM-03: the shard this step depends on is read for update once and written once (`free_in`)
    let sum = frees.iter().fold(0u64, |s, f| s.saturating_add(f.2));
    if !metered || limit_in(txn, bucket).await? != Limit::Unlimited {
        return free_in(txn, bucket, sum).await;
    }
    for &(commit, published, len) in frees {
        if len == 0 {
            continue;
        }
        if let Decrement::Sealed = decrement_metered(txn, bucket, commit, published, len).await? {
            free_in(txn, bucket, len).await?;
        }
    }
    Ok(())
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
    let zero = ShardZero::read_in(txn, bucket).await?;
    let (reserved, amount) =
        escrow::reserve(zero.counts(), 0, delta, ceiling).map_err(escrow_error)?;
    let next = escrow::commit_reserved(reserved, delta, amount, ceiling).map_err(escrow_error)?;
    zero.write(txn, bucket, next)
}

/// (S4.19 PR-A) [`charge_in`] with metering on: a limited bucket is charged exactly as [`charge_in`] charges it (the
/// same one read of its limits document); an unlimited one counts `delta` as [`count_unlimited`] does (growth: the
/// Complete's own UsageDelta row of `commit`); an explicitly `Disabled` one writes nothing. Called only with metering on.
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

/// C4: delta pages (each at most `FOLD_PAGE` rows, every bucket's group its own transaction) one [`fold_deltas`] pass
/// folds, within its scope's deadline: at most 1,024 × 128 = 131,072 rows per namespace per pass.
pub const FOLD_PAGES_PER_PASS: usize = 1_024;
/// A fold pass stops once less than this is left of its scope's deadline (the rest wait for the next pass).
const FOLD_DEADLINE_MARGIN: std::time::Duration = std::time::Duration::from_secs(2);

/// What one [`fold_deltas`] pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FoldPass {
    /// Delta rows read.
    pub scanned: usize,
    /// Rows folded into their bucket's shard 0 (deleted).
    pub folded: usize,
    /// Σ of the bytes those rows held, signed ((M32) metered decrements are negative rows).
    pub bytes: i128,
    /// Fold transactions that failed (a conflict with a writer, a store error): their rows wait for the next pass.
    pub failed: usize,
}

/// One bucket's group of one page, folded in its own transaction committed with a standalone marker of `commit_id`;
/// nothing is committed when no row was still present.
async fn fold_group<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    bucket: BucketId,
    dimension: u16,
    keys: &[UsageDeltaKey],
    commit_id: CommitId,
) -> Result<usage_deltas::Folded, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match usage_deltas::fold_in(&mut txn, bucket, dimension, keys).await {
        Ok(f) if f.rows > 0 => {
            // SEAM-21 INV-ADM-03: (C3) shard 0 += Σ and every folded row deleted commit together or not at all, so a
            // reader sees the rows or the folded shard, never both, and a fold that dies before here changes nothing
            commit_placed(txn, MarkerPut::standalone, standalone(bucket, commit_id)).await?;
            Ok(f)
        }
        other => {
            let _ = txn.rollback().await;
            other
        }
    }
}

/// C3 (storage's reclaimer pass, beside [`sweep_expired`]): folds `scope`'s namespace's UsageDelta `0x64` rows into
/// their buckets' shard 0, at most [`FOLD_PAGES_PER_PASS`] pages of `FOLD_PAGE` rows and within `scope`'s deadline.
/// Each page is read in its own read-only transaction; each bucket's (and dimension's) rows in it are folded in ONE
/// transaction of their own (`usage_deltas::fold_in`). Any node folds any bucket, a limited bucket's late deltas too
/// (C2). A group that conflicts or fails is left for the next pass (logged, counted); `mint` names each fold's
/// standalone marker (object-io mints nothing, SEAM-02 INV-DM-32). Never on a PUT's path.
///
/// # Errors
/// The page read's failure (the store's class, `ERR_FEATURE_DISABLED` for a store with no range read); `mint`'s.
pub async fn fold_deltas<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<FoldPass, NvStxError> {
    let mut out = FoldPass::default();
    let mut after: Option<UsageDeltaKey> = None;
    for _ in 0..FOLD_PAGES_PER_PASS {
        if scope
            .deadline()
            .remaining(std::time::Instant::now())
            .is_none_or(|left| left < FOLD_DEADLINE_MARGIN)
        {
            break;
        }
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let range = ScopedRange::<UsageDelta>::family();
        let range = match after {
            Some(k) => range.after(k),
            None => range,
        };
        let page = txn.scan(&range, FOLD_PAGE).await;
        let _ = txn.rollback().await;
        let page = page?;
        out.scanned += page.len();
        after = page.last().map(|(k, _)| *k);
        // the rows come in key order, so one bucket's (and dimension's) rows are contiguous
        let mut groups: Vec<(BucketId, u16, Vec<UsageDeltaKey>)> = Vec::new();
        for (k, _) in &page {
            match groups.last_mut() {
                Some((b, d, keys)) if *b == k.bucket && *d == k.dimension => keys.push(*k),
                _ => groups.push((k.bucket, k.dimension, vec![*k])),
            }
        }
        for (bucket, dimension, keys) in &groups {
            match fold_group(md, scope, *bucket, *dimension, keys, mint()?).await {
                Ok(f) => {
                    out.folded += f.rows;
                    out.bytes = out.bytes.saturating_add(f.bytes);
                }
                Err(e) => {
                    out.failed += 1;
                    tracing::warn!(code = %e.code(), bucket = ?bucket, "quota: a bucket's usage deltas were not folded; the next pass retries");
                }
            }
        }
        if u32::try_from(page.len()).is_ok_and(|n| n < FOLD_PAGE) {
            break;
        }
    }
    if out.folded > 0 {
        tracing::info!(
            folded = out.folded,
            bytes = out.bytes,
            failed = out.failed,
            "quota: usage deltas folded into shard 0"
        );
    }
    Ok(out)
}

#[cfg(test)]
#[path = "quota_tests.rs"]
pub(crate) mod tests;
