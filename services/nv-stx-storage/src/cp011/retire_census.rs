//! S4.3 PR-C slice C1 (SEAM-03 owner nv-stx5's ruling R-S43C1 of 16 November 2026; the XO's split of the same day):
//! the key-version retirement census of one exact `KeyRef` v, storage's half of `RetireKey` (`RetireKeyBody.census`).
//! Storage reports facts only; the KMS decides whether they are late enough after v stopped issuing.
//!
//! - **One snapshot.** The census opens ONE read snapshot under the kernel-minted `RetireCensus` scope
//!   ([`MetadataScope::for_retire_census`]), which admits only gets and scans of the namespace's RecordDirectory
//!   `0x22`, StagingLease `0x24` and SupersedingEnvelope `0x26` rows. `snapshot_commit_ts` is that snapshot's read
//!   timestamp; `census_at_ms` is the lower bound of the qualified trusted time the caller read right before.
//! - **Rows by range.** Both RecordDirectory ranges are paged to the end: plain `ns ‖ 0x22 ‖ *`, then grouped
//!   `ns ‖ 0xE7 ‖ *` (whose other grouped families count toward the bound and are not returned). A row counts in every
//!   protection state (staged, protected, retiring, retired), because the census reads no version row: a noncurrent or
//!   withdrawn version's records count like the current one's.
//! - **What counts.** A record counts when its directory `key_ref` is exactly v, unless its newest SupersedingEnvelope
//!   `0x26` row names v's key (authority, domain, key ID) at a later version (R-S43C1). It also counts when that newest
//!   row is exactly v: a record created under an earlier version and rewrapped to v has its current envelope under v
//!   (`RewrapCensus.outstanding`: the newest `0x26` row, else the in-record envelope). A row with no `key_ref`, or of
//!   another key lineage, does not count. A `key_ref` that is not a valid `KeyRef` fails the census; it is never skipped.
//! - **Complete or nothing.** At most [`CENSUS_MAX_ROWS`] raw rows are read; a census that reaches the bound with any
//!   range unread is `ERR_LIMIT_EXCEEDED`, and a store, cursor or deadline failure is the snapshot's error. Neither
//!   returns a census.
//! - **Pins.** The census is refused (`ERR_FAILED_PREREQUISITE`) while a snapshot lease, backup pin or reclaim floor of
//!   the namespace is older than the census snapshot (SEAM-03 §3.14-§3.15), read through [`CensusPins`]. The product's
//!   [`SnapshotPins`] asks the census snapshot itself (`census_pin_blocks`, R-S43C1-d), which reads the leases in that
//!   same snapshot inside CP-019 and answers only whether one blocks.
//! - **Staging.** StagingLease `0x24` rows carry no creation time, so any open row reports
//!   `oldest_open_staging_ms = 1` (an unknown age, which the KMS treats as older than any stop); none reports 0.
//!   Multi-node one-sync (M9 part 3) needs a TiKV-visible marker of an acknowledged, unpublished write, which is a real
//!   `0x24` writer; until then this clause sees only what is in TiKV.
//! - **Pending one-sync writes (S4.3 C2).** The census is refused (`ERR_FAILED_PREREQUISITE`) while this node's
//!   acknowledged, unpublished one-sync writes may hold a record under v, read after the snapshot opened through
//!   [`PendingPublications`]; an unknown key (after a restart, before the start's replay settled it) counts as v.
//! - **Fail closed.** [`retire_census`] refused every census until [`PUBLICATION_GUARD_IN_PLACE`] (slice C2) was true.
//!
//! Read only: the census holds a snapshot source and no transaction. It logs counts only.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the management route that runs the census is S4.3 PR-C's follow-up"
    )
)]

use nv_stx_errors::{ErrorCode, NvStxError, err, lk, md};
use nv_stx_kms_client::pool::{KeyRef, RewrapCensus};
use nv_stx_locks::QualifiedNow;
use nv_stx_metadata::authority::{
    CensusPart, MAX_SCAN_READ, MetadataScope, ReadSnapshot, ScopedRange,
};
use nv_stx_metadata::records::record_directory::{RecordDirectoryEntry, SupersedingEnvelope};
use nv_stx_object_io::pipeline::get::SnapshotSource;
use nv_stx_types::context::RetireCensusGrant;
use nv_stx_types::id::RecordId;

/// The most raw RecordDirectory rows one census reads, both ranges together (a grouped range's other families
/// included). A larger namespace cannot complete a census, so its key versions cannot retire, until a `key_ref` index
/// (a format change) exists.
pub(crate) const CENSUS_MAX_ROWS: u64 = 1_000_000;

// R-S43C1-e: the KMS waits out the same snapshot hold that CP-019's census pin check grants a live broker's lease, so
// the two constants are one number
const _: () = assert!(
    nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD.as_millis()
        == nv_stx_kms_client::retire::RETIRE_SNAPSHOT_HOLD_MS as u128
);

/// nv-stx5's ruling R-S43C1-b, as R-S43C1-c (nv-stx5 and nv-stx7) finalised it: before any key version may retire, a
/// publication guard must refuse, inside the publication transaction, a record sealed under a DEK lease whose local
/// deadline + G has passed, on the single-request publications (PUT, a CopyObject destination, UploadPart and so
/// UploadPartCopy; CompleteMultipartUpload is not guarded), with its commit bounded by D; and the census must be
/// refused while the node's pending one-sync set holds an acknowledged, unpublished record under the version. S4.3
/// slice C2 put both in place: object-io `pipeline::lease_guard` (storage passing `retire::PUBLISH_GRACE_MS` and
/// `retire::PUBLICATION_COMMIT_MAX_MS`, `exec::put::lease_guard`) and [`PendingPublications`] here. A complete census
/// now passes this stage; while false, [`retire_census`] refused every census ("publication guard not in place").
pub(crate) const PUBLICATION_GUARD_IN_PLACE: bool = true;

/// The static origin of every census refusal (operator audience only).
const ORIGIN: &str = "nv-stx-storage/cp011.retire_census";

fn refused(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// Whether an MVCC pin of the census's namespace (a snapshot lease, a backup pin or the reclaim floor, SEAM-03
/// §3.14-§3.15) protects a timestamp below the census snapshot's.
pub(crate) trait CensusPins: Sync {
    /// Whether a pin of `snap`'s namespace (its scope's) blocks a census taken at `snap`'s read timestamp, read in that
    /// same snapshot.
    ///
    /// # Errors
    /// Any failure to read them; the census is then refused, never taken as "no pin".
    fn blocks<Sn: ReadSnapshot>(
        &self,
        snap: &mut Sn,
    ) -> impl Future<Output = Result<bool, NvStxError>> + Send;
}

/// The product's [`CensusPins`] (nv-stx5's ruling R-S43C1-d): the census snapshot's own
/// [`ReadSnapshot::census_pin_blocks`]. CP-019 reads the deployment-domain ProtectedTimestampLease `0x05` rows in the
/// census snapshot and answers only the bool; no backup pin or reclaim floor exists yet. A snapshot that cannot read
/// its pins refuses (`ERR_FEATURE_DISABLED`), never "no pin".
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SnapshotPins;

impl CensusPins for SnapshotPins {
    async fn blocks<Sn: ReadSnapshot>(&self, snap: &mut Sn) -> Result<bool, NvStxError> {
        snap.census_pin_blocks().await.inspect_err(|e| {
            tracing::warn!(code = %e.code(), "storage: retirement census: the pin read failed; refused");
        })
    }
}

/// `RetireKey`'s census of `v`: [`census_counts`] (the pending one-sync blocker included), then the guard stage, which
/// refuses "publication guard not in place" (`ERR_FEATURE_DISABLED`) only while [`PUBLICATION_GUARD_IN_PLACE`] is
/// false (since slice C2 it is true, so a complete census is returned).
///
/// # Errors
/// [`census_counts`]' refusals; `ERR_FEATURE_DISABLED` for every complete census while the guard is not in place.
pub(crate) async fn retire_census<S: SnapshotSource, P: CensusPins, Q: PendingPublications>(
    snaps: &S,
    grant: RetireCensusGrant,
    now: &QualifiedNow,
    pins: &P,
    pending: &Q,
    v: &KeyRef,
) -> Result<RewrapCensus, NvStxError> {
    let census = census_counts(snaps, grant, now, pins, pending, v).await?;
    // R-S43C1-b: no version retires before the publication guard and the pending one-sync blocker exist (slice C2)
    if !PUBLICATION_GUARD_IN_PLACE {
        tracing::warn!(
            outstanding = census.outstanding,
            "storage: retirement census: publication guard not in place"
        );
        return Err(refused(err::ERR_FEATURE_DISABLED));
    }
    Ok(census)
}

/// The census of the exact key `v` in `grant`'s namespace (module docs): one snapshot under the grant's `RetireCensus`
/// scope, both RecordDirectory ranges to the end within [`CENSUS_MAX_ROWS`], each counted row's newest `0x26` row in
/// the same snapshot, the namespace's pins against the snapshot, and its open StagingLease rows. `now` is the qualified
/// trusted time the caller read right before; its lower bound is `census_at_ms`.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: `v` is a key of another namespace than the grant's.
/// - `LK_TIME_UNQUALIFIED`: `now`'s lower bound is not a positive Unix ms.
/// - `ERR_LIMIT_EXCEEDED`: the bound was reached with a range unread (incomplete).
/// - `MD_VALUE_MALFORMED`: a directory or `0x26` `key_ref` that is not a valid `KeyRef`.
/// - `ERR_FAILED_PREREQUISITE`: a pin of the namespace is older than the snapshot; the pin read's error.
/// - The snapshot's: its open, a page, a cursor, its deadline (`MD_DEADLINE`) or a malformed row.
pub(crate) async fn census_counts<S: SnapshotSource, P: CensusPins, Q: PendingPublications>(
    snaps: &S,
    grant: RetireCensusGrant,
    now: &QualifiedNow,
    pins: &P,
    pending: &Q,
    v: &KeyRef,
) -> Result<RewrapCensus, NvStxError> {
    census_within(snaps, grant, now, pins, pending, v, CENSUS_MAX_ROWS).await
}

/// [`census_counts`] under a row bound of `max_rows` (tests run it with a small one).
pub(super) async fn census_within<S: SnapshotSource, P: CensusPins, Q: PendingPublications>(
    snaps: &S,
    grant: RetireCensusGrant,
    now: &QualifiedNow,
    pins: &P,
    pending: &Q,
    v: &KeyRef,
    max_rows: u64,
) -> Result<RewrapCensus, NvStxError> {
    let namespace = grant.scope();
    // a census answers for its own namespace's keys only
    if *v.domain().scope() != namespace {
        tracing::warn!(
            "storage: retirement census: the key is not of the grant's namespace; refused"
        );
        return Err(refused(md::MD_SCOPE_VIOLATION));
    }
    // SEAM-06 INV-LK-35: the census time is the qualified lower bound, never a host clock
    let Some(census_at_ms) = u64::try_from(now.lower().as_millis())
        .ok()
        .filter(|ms| *ms > 0)
    else {
        tracing::warn!("storage: retirement census: no positive qualified time; refused");
        return Err(refused(lk::LK_TIME_UNQUALIFIED));
    };
    // R-S43C1-e: the same reading's upper bound, from which the KMS waits out the snapshot hold (the snapshot opens
    // right after; that latency is inside `retire::TSO_TRUSTED_SKEW_MS`)
    let census_until_ms = u64::try_from(now.upper().as_millis())
        .unwrap_or(0)
        .max(census_at_ms);
    let scope = MetadataScope::for_retire_census(grant);
    let mut snap = snaps.open_snapshot(&scope).await?;
    let snapshot_commit_ts = snap.read_ts().store_version();
    if snapshot_commit_ts == 0 {
        return Err(refused(err::ERR_INTERNAL));
    }
    let want = v.to_bytes();
    let (mut scanned, mut counted, mut matched) = (0u64, 0u64, 0u64);
    for part in [CensusPart::Plain, CensusPart::Grouped] {
        let mut after = None;
        loop {
            let left = max_rows.saturating_sub(scanned);
            if left == 0 {
                // incomplete: the bound is reached with this range not read to its end
                tracing::warn!(
                    scanned,
                    max_rows,
                    "storage: retirement census: row bound reached; incomplete, refused"
                );
                return Err(refused(err::ERR_LIMIT_EXCEEDED));
            }
            let limit = u32::try_from(left.min(u64::from(MAX_SCAN_READ))).unwrap_or(MAX_SCAN_READ);
            let page = snap
                .scan_directory_census(part, after.take(), limit)
                .await
                .inspect_err(|e| {
                    tracing::warn!(code = %e.code(), scanned, "storage: retirement census: a page failed; incomplete, refused");
                })?;
            scanned = scanned.saturating_add(u64::from(page.scanned));
            for (record, row) in &page.rows {
                match under_v(&mut snap, record, &row.record, v, &want).await? {
                    Under::No => {}
                    Under::Lineage => matched += 1,
                    Under::Yes => {
                        matched += 1;
                        counted += 1;
                    }
                }
            }
            match page.next {
                Some(c) => after = Some(c),
                None => break,
            }
        }
    }
    // No census while an older reader of the namespace may still see rows below the snapshot (SEAM-03 §3.14-§3.15)
    if pins.blocks(&mut snap).await? {
        tracing::warn!(
            "storage: retirement census: a pin of the namespace is older than the census snapshot; refused"
        );
        return Err(refused(err::ERR_FAILED_PREREQUISITE));
    }
    // R-S43C1-b: read after the snapshot opened, so an answered write that commits after the snapshot is still pending
    // here; one that may be under v (or whose key is unknown) refuses the census
    if pending.pending_under(v) {
        tracing::warn!(
            "storage: retirement census: an acknowledged, unpublished one-sync write may be under the key; refused"
        );
        return Err(refused(err::ERR_FAILED_PREREQUISITE));
    }
    // StagingLease rows carry no creation time: any open one is of unknown age (1, older than any stop)
    let staging = snap.scan_staging_leases(None, 1).await?;
    let oldest_open_staging_ms = u64::from(!staging.rows.is_empty());
    tracing::info!(
        scanned,
        lineage_rows = matched,
        outstanding = counted,
        staging_open = !staging.rows.is_empty(),
        "storage: retirement census complete"
    );
    Ok(RewrapCensus {
        outstanding: counted,
        snapshot_commit_ts,
        census_at_ms,
        oldest_open_staging_ms,
        census_until_ms,
    })
}

/// Whether one directory row's record has its current envelope under `v`.
enum Under {
    /// Another key lineage, or no key.
    No,
    /// v's lineage, its current envelope under another version.
    Lineage,
    /// Its current envelope is under v.
    Yes,
}

/// The same key as `v` up to its version: authority, domain and key ID.
fn same_lineage(a: &KeyRef, v: &KeyRef) -> bool {
    a.authority() == v.authority() && a.domain() == v.domain() && a.key_id() == v.key_id()
}

fn key_ref_of(bytes: &[u8]) -> Result<KeyRef, NvStxError> {
    KeyRef::from_bytes(bytes).map_err(|_| {
        tracing::warn!("storage: retirement census: a key_ref is not a KeyRef; refused");
        refused(md::MD_VALUE_MALFORMED)
    })
}

/// The census rule for one row (module docs): its `key_ref` and, for a row of v's lineage, its newest `0x26` row read
/// in the census snapshot.
async fn under_v<Sn: ReadSnapshot>(
    snap: &mut Sn,
    record: &RecordId,
    entry: &RecordDirectoryEntry,
    v: &KeyRef,
    want: &[u8],
) -> Result<Under, NvStxError> {
    if entry.key_ref.is_empty() {
        return unknown_key(snap, record, entry, v, want).await;
    }
    let created = key_ref_of(&entry.key_ref)?;
    // a record has one key lineage: a rewrap moves it to another version of its own key ID only
    if created.key_id() != v.key_id() {
        return Ok(Under::No);
    }
    let newest = snap
        .scan::<SupersedingEnvelope>(&ScopedRange::of_record(record), 1)
        .await?;
    let created_under_v = entry.key_ref.as_slice() == want;
    let Some((_, row)) = newest.into_iter().next() else {
        return Ok(if created_under_v {
            Under::Yes
        } else {
            Under::Lineage
        });
    };
    let current = key_ref_of(&row.record.key_ref)?;
    let rewrapped_to_v = row.record.key_ref.as_slice() == want;
    // R-S43C1: a newer version of v's own key supersedes the creation envelope
    let superseded = same_lineage(&current, v) && current.version().get() > v.version().get();
    Ok(if rewrapped_to_v || (created_under_v && !superseded) {
        Under::Yes
    } else {
        Under::Lineage
    })
}

/// Whether a row's representation is sealed (an encryption code other than `none`). A row with no representation is
/// treated as sealed: the census never assumes plaintext it cannot see.
fn sealed(entry: &RecordDirectoryEntry) -> bool {
    entry
        .representation
        .as_ref()
        .and_then(|r| r.encryption.as_ref())
        .is_none_or(|t| t.code != u32::from(nv_stx_format::record::ENCRYPTION_NONE))
}

/// A row with no `key_ref` (C1 review M1): a record sealed before S4.3 PR-B filled it, or a crash-recovered one-sync
/// PUT, whose key is not recovered (object-io `put.rs`). A plain record holds no key. A sealed one is under v unless its
/// newest `0x26` row names its current key: rewrapped to v counts, and a later version of v's key or another key does
/// not. With no `0x26` row its key is unknown, so it counts (it could be v), never assumed elsewhere.
async fn unknown_key<Sn: ReadSnapshot>(
    snap: &mut Sn,
    record: &RecordId,
    entry: &RecordDirectoryEntry,
    v: &KeyRef,
    want: &[u8],
) -> Result<Under, NvStxError> {
    if !sealed(entry) {
        return Ok(Under::No);
    }
    let newest = snap
        .scan::<SupersedingEnvelope>(&ScopedRange::of_record(record), 1)
        .await?;
    let Some((_, row)) = newest.into_iter().next() else {
        tracing::info!("storage: retirement census: a sealed record names no key; counted");
        return Ok(Under::Yes);
    };
    let current = key_ref_of(&row.record.key_ref)?;
    Ok(if row.record.key_ref.as_slice() == want {
        Under::Yes
    } else if same_lineage(&current, v) {
        Under::Lineage
    } else {
        Under::No
    })
}

/// S4.3 C2 (SEAM-03 ruling R-S43C1-b): this node's acknowledged, unpublished one-sync writes, as the census reads
/// them (read only). The product's is the exec host's `BenchAck`.
pub(crate) trait PendingPublications: Sync {
    /// Whether any of them may hold a record sealed under `v`: a record whose DEK lease is `v`'s, or a sealed record of
    /// `v`'s namespace whose key is unknown (after a restart, before the start's replay settled it). Unknown is
    /// "under v", never "not under v".
    fn pending_under(&self, v: &KeyRef) -> bool;
}

impl PendingPublications for crate::exec::bench_ack::BenchAck {
    fn pending_under(&self, v: &KeyRef) -> bool {
        self.pending_sealed_under(&v.to_bytes(), v.domain().scope())
    }
}

#[cfg(test)]
mod tests;
