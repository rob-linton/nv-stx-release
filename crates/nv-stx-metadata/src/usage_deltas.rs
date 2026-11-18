//! S4.19 metering-on follow-up (XO GO and SEAM-21 owner nv-stx8's conditions C1-C5 of 19 November 2026): the reads and
//! the fold of a bucket's UsageDelta `0x64` rows over any [`GuardedTxn`], shared by object-io (the metered paths and
//! storage's background fold) and CP-019 (`/usage`, the limits write's fold, DeleteBucket).
//!
//! A bucket's usage of one dimension is Σ UsageCounterShard `0x61` `committed` + Σ UsageDelta `delta`, both read in ONE
//! transaction (C1):
//! - A read-only reader reads both at the transaction's snapshot ([`snapshot_sum`]).
//! - A writer whose write depends on the sum (a decrement's clamp, the limited path's check and write) reads the shards
//!   locked first, then the deltas locked by key ([`locked_sum`]): a fold that committed before those locks has deleted
//!   the rows it folded (they read absent) and its shard 0 carries them, so nothing is counted twice; a fold cannot
//!   commit while the locks are held. A delta inserted after the transaction's snapshot is not seen: the sum is then
//!   low (a decrement under-frees, within SEAM-21 INV-ADM-03's coverage-drop rule), never high.
//! - The fold ([`fold_in`]) moves rows into shard 0 in one transaction: shard 0 read locked (created when absent),
//!   `committed += Σ`, every folded row deleted. A reader sees either the rows or the folded shard, never both, and a
//!   fold that fails before its commit changes nothing (crash-safe).
//!
//! Bounds (C4, constants, never tunables): a reader reads at most [`DELTA_READ_PAGES`] pages of [`DELTA_PAGE`] rows per
//! bucket; one fold transaction folds at most [`FOLD_PAGE`] rows, inside SEAM-03 §3.8's 256 mutations with the other
//! writes of the transaction it shares (a limits write, a DeleteBucket).

use nv_stx_errors::{NvStxError, md};
use nv_stx_types::id::BucketId;

use crate::authority::{
    GuardedTxn, MAX_SCAN_READ, MdError, ScopedRange, UsageCounterShardKey, UsageDeltaKey,
};
use crate::records::quota::{SCOPE_KIND_BUCKET, UsageCounterShard};
use crate::records::usage_delta::UsageDelta;

/// Rows one delta read page holds: [`MAX_SCAN_READ`].
pub const DELTA_PAGE: u32 = MAX_SCAN_READ;
/// Pages one reader reads for one bucket (C4): at most 16 × 256 = 4,096 rows. A bucket with more unfolded rows is read
/// short ([`DeltaSum::complete`] false): a usage report shows it uncounted, a sum-dependent writer takes the rows read.
pub const DELTA_READ_PAGES: usize = 16;
/// Rows one fold transaction folds: 128, so the fold's writes (the rows' deletes and shard 0) stay inside SEAM-03 §3.8's
/// 256 mutations beside the writes of the transaction it may share.
pub const FOLD_PAGE: u32 = 128;

/// One bucket's deltas of one dimension as a read found them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeltaSum {
    /// Σ `delta` of the rows read (each > 0).
    pub sum: u64,
    /// Rows read (present rows of the dimension).
    pub rows: usize,
    /// Every row of the bucket's range was read (no page bound hit, no early stop).
    pub complete: bool,
}

/// What one [`fold_in`] moved into shard 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Folded {
    /// Delta rows folded (deleted).
    pub rows: usize,
    /// Bytes they held, now on shard 0.
    pub bytes: u64,
}

fn overflow() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

fn add(sum: u64, d: i64) -> Result<u64, MdError> {
    // a stored delta is > 0 (the body's rule): u64 from it never fails for a row that decoded
    sum.checked_add(u64::try_from(d).map_err(|_| overflow())?)
        .ok_or_else(overflow)
}

/// Σ of `bucket`'s `dimension` deltas at `txn`'s snapshot (unlocked): for a transaction that writes nothing, whose
/// shard reads are at the same snapshot (C1).
///
/// # Errors
/// The scan's (the store's class, `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for a row that does not decode);
/// `MD_VALUE_MALFORMED` for a sum past `u64`.
pub async fn snapshot_sum<T: GuardedTxn>(
    txn: &mut T,
    bucket: &BucketId,
    dimension: u16,
) -> Result<DeltaSum, MdError> {
    let mut out = DeltaSum::default();
    let mut after: Option<UsageDeltaKey> = None;
    for _ in 0..DELTA_READ_PAGES {
        let range = ScopedRange::<UsageDelta>::bucket_deltas(bucket);
        let range = match after {
            Some(k) => range.after(k),
            None => range,
        };
        let page = txn.scan(&range, DELTA_PAGE).await?;
        for (_, v) in page.iter().filter(|(k, _)| k.dimension == dimension) {
            out.sum = add(out.sum, v.record.delta)?;
            out.rows = out.rows.saturating_add(1);
        }
        after = page.last().map(|(k, _)| *k);
        if u32::try_from(page.len()).is_ok_and(|n| n < DELTA_PAGE) {
            out.complete = true;
            return Ok(out);
        }
    }
    Ok(out)
}

/// One page of `bucket`'s `dimension` deltas after `after`, found at the snapshot and then read LOCKED by key: the rows
/// still present (a row a fold deleted since the snapshot reads absent and is left out), the last key scanned, and
/// whether the range ended in this page.
///
/// # Errors
/// As [`snapshot_sum`]; the locking read's failure class (`MD_CONFLICT` on a held row).
pub async fn locked_page<T: GuardedTxn>(
    txn: &mut T,
    bucket: &BucketId,
    dimension: u16,
    after: Option<UsageDeltaKey>,
    limit: u32,
) -> Result<(Vec<(UsageDeltaKey, i64)>, Option<UsageDeltaKey>, bool), MdError> {
    let range = ScopedRange::<UsageDelta>::bucket_deltas(bucket);
    let range = match after {
        Some(k) => range.after(k),
        None => range,
    };
    let page = txn.scan(&range, limit).await?;
    let last = page.last().map(|(k, _)| *k);
    let ended = u32::try_from(page.len()).is_ok_and(|n| n < limit);
    let keys: Vec<UsageDeltaKey> = page
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| k.dimension == dimension)
        .collect();
    if keys.is_empty() {
        return Ok((Vec::new(), last, ended));
    }
    // SEAM-21 INV-ADM-03: (C1) each row the sum depends on is read locked, so a fold that landed since the snapshot
    // reads absent here while its shard 0 (read locked before) carries it: never counted twice
    let read = txn.get_many::<UsageDelta>(&keys, true).await?;
    let rows = keys
        .into_iter()
        .zip(read)
        .filter_map(|(k, v)| v.map(|v| (k, v.record.delta)))
        .collect();
    Ok((rows, last, ended))
}

/// Σ of `bucket`'s `dimension` deltas read LOCKED ([`locked_page`]), for a writer that read the bucket's shards locked
/// first. With `enough`, the read stops after the page whose rows bring the sum to it (none at all for `Some(0)`), so a
/// decrement locks no more pages than it needs; at most [`DELTA_READ_PAGES`] pages.
///
/// # Errors
/// As [`locked_page`]; `MD_VALUE_MALFORMED` for a sum past `u64`.
pub async fn locked_sum<T: GuardedTxn>(
    txn: &mut T,
    bucket: &BucketId,
    dimension: u16,
    enough: Option<u64>,
) -> Result<DeltaSum, MdError> {
    let mut out = DeltaSum::default();
    let mut after = None;
    for _ in 0..DELTA_READ_PAGES {
        if enough.is_some_and(|e| out.sum >= e) {
            return Ok(out);
        }
        let (rows, last, ended) = locked_page(txn, bucket, dimension, after, DELTA_PAGE).await?;
        for (_, d) in &rows {
            out.sum = add(out.sum, *d)?;
            out.rows = out.rows.saturating_add(1);
        }
        if ended {
            out.complete = true;
            return Ok(out);
        }
        after = last;
    }
    Ok(out)
}

/// Folds the deltas `keys` (all of `bucket` and `dimension`) into `bucket`'s shard 0 in `txn`: shard 0 read locked
/// (created when absent, `coverage` unknown), each row read locked by key, `committed += Σ` of the rows still present,
/// and every one of them deleted. A row already gone (another fold) is skipped. Nothing is written when no row is
/// present. The caller commits (one transaction: a reader sees the rows or the folded shard, never both).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key of another bucket or dimension, or a shard that would overflow; the store's failure
/// class (`MD_CONFLICT` on a held row: the next pass retries).
pub async fn fold_in<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    dimension: u16,
    keys: &[UsageDeltaKey],
) -> Result<Folded, MdError> {
    if keys
        .iter()
        .any(|k| k.bucket != bucket || k.dimension != dimension)
    {
        return Err(overflow());
    }
    if keys.is_empty() {
        return Ok(Folded::default());
    }
    let zero_key = UsageCounterShardKey {
        bucket,
        dimension,
        shard: 0,
    };
    // SEAM-21 INV-ADM-03: shard 0 first, then the rows, the order every sum-dependent writer locks in
    let zero = txn.get_for_update::<UsageCounterShard>(&zero_key).await?;
    let read = txn.get_many::<UsageDelta>(keys, true).await?;
    let mut out = Folded::default();
    for (k, v) in keys.iter().zip(read) {
        let Some(v) = v else { continue };
        out.bytes = add(out.bytes, v.record.delta)?;
        out.rows = out.rows.saturating_add(1);
        txn.delete::<UsageDelta>(k)?;
    }
    if out.rows == 0 {
        return Ok(out);
    }
    let mut body = zero.as_ref().map_or_else(
        || UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket.as_bytes().to_vec(),
            dimension: u32::from(dimension),
            shard: 0,
            ..UsageCounterShard::default()
        },
        |z| z.record.clone(),
    );
    body.committed = body
        .committed
        .checked_add(i64::try_from(out.bytes).map_err(|_| overflow())?)
        .ok_or_else(overflow)?;
    txn.put_if_revision(&zero_key, &body, zero.as_ref().map(|z| z.revision))?;
    Ok(out)
}

/// One page (at most [`FOLD_PAGE`] rows) of `bucket`'s `dimension` deltas folded into its shard 0 in `txn`
/// ([`fold_in`]); the rest, if any, are left to storage's background fold. For a transaction that already locks the
/// bucket for another reason (DeleteBucket).
///
/// # Errors
/// As [`fold_in`] and the page's scan.
pub async fn fold_bucket_in<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    dimension: u16,
) -> Result<Folded, MdError> {
    let page = txn
        .scan(
            &ScopedRange::<UsageDelta>::bucket_deltas(&bucket),
            FOLD_PAGE,
        )
        .await?;
    let keys: Vec<UsageDeltaKey> = page
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| k.dimension == dimension)
        .collect();
    fold_in(txn, bucket, dimension, &keys).await
}
