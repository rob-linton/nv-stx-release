//! WP-D0-13 task 6, basic CP-017: the records of a version an unversioned overwrite or a DELETE took out of the head
//! are reclaimed, whole segments only (SEAM-04 §3.18, INV-PF-21; XO ruling (B) of 6 November 2026: no record is ever
//! rewritten in place, MVP §5 L373), under the kernel's reachability recheck (SEAM-05 §3.24-§3.26, INV-IO-23,
//! INV-IO-33). Nothing here runs inside a publication: storage hands the superseded version to CP-017 after the commit,
//! and these steps run later, each in its own CP-019 transaction.
//!
//! - [`retire`] (marking, SEAM-05 §3.24 "Live → Retiring"): rechecks that the version is unreachable (the bucket is
//!   unversioned, the head names another generation, and a DELETE's version row is gone), reads its manifest (root page,
//!   and the part roots of an assembly), and flips each of its RecordDirectory `0x22` rows from `Protected` to
//!   `Retiring` with `retiring_since_ts`.
//! - [`plan_sweep`] (SEAM-05 §3.26 MT1-MT4): scans the allocation's segments and proposes each segment whose every
//!   record is dead: its row `Retiring` for at least the reclamation delay, admitted by the reclaim floor. A record with
//!   any other row, or with no row (an orphan: PR-2's path, with its live-upload lease check), keeps its segment.
//! - [`apply_sweep`] (MT5-MT7): for one proposal, locks every row of the segment in one transaction, rechecks each is
//!   still `Retiring` past the delay, and only then, with the rows locked, asks CP-014 to unlink the segment (CP-014
//!   ends any lane still writing it and refuses unless the segment holds exactly the named records).
//!
//! Residuals (WP-D0-13 task 6 PR-1): a crash between a commit and its marking leaves the old version `Protected`
//! (a later full mark, DEV-3); a segment holding one live record keeps its dead neighbours until compaction (SEAM-04
//! §3.18 [ARCH], DEV-3 full CP-017); an overwritten version's ObjectVersion, order, release and ManifestPage rows, and
//! the `Retiring` RecordDirectory rows of an unlinked segment, stay (metadata only; nothing reads them for an object).
use aws_lc_rs::digest::SHA256;
use nv_stx_encoded_store::store::{EncodedStore, ScannedSegment, StoreScope};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::manifest::{AuthTagPolicy, Entries, verify_part, verify_root};
use nv_stx_metadata::authority::{
    BucketRecordKey, GuardedTxn, ManifestPageKey, MetadataAuthority, MetadataScope, ObjectHeadKey,
    ObjectVersionKey, RecordDirectoryKey, TxnOptions,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{
    ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion, PublicationMarker,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, ProtectionState, RecordDirectoryEntry,
};
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, ManifestId, RecordId};
use nv_stx_types::name::ObjectKey;

const ORIGIN: &str = "io.reclaim";

/// Row writes per reclamation transaction, below SEAM-03 §3.23's 256 mutations with room for the marker.
pub const ROWS_PER_TXN: usize = 200;

/// A version an overwrite or a DELETE took out of the head, as storage hands it to CP-017 after the commit.
#[derive(Clone, Debug, PartialEq)]
pub struct Superseded {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
    /// A DELETE's: the removed version's root, read in the DELETE's transaction (its version row is gone). `None` for
    /// an overwrite, whose version row stays and names its root.
    pub root: Option<ManifestRootRef>,
}

/// One segment [`plan_sweep`] proposes: every record in it was found dead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadSegment {
    pub segment: nv_stx_encoded_store::store::SegmentRef,
    pub records: Vec<RecordId>,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// SEAM-24 §3.12 (INV-BAK-05): the namespace's backup reclaim floor. No backup policy exists in DEV-0, so there is no
/// floor and every row is admitted; the hook is where the policy's floor will come from.
fn reclaim_floor(_scope: &MetadataScope) -> Option<u64> {
    None
}

/// A `Retiring` row whose retirement is at least `delay_ms` old at `now_ms` and at or below the reclaim floor.
fn dead(row: &RecordDirectoryEntry, floor: Option<u64>, now_ms: u64, delay_ms: u64) -> bool {
    if row.protection_state != ProtectionState::Retiring as i32 {
        return false;
    }
    let Some(since) = row.retiring_since_ts else {
        return false;
    };
    // SEAM-24 INV-BAK-05: a row is reclaimed only once its retirement is at or below the reclaim floor
    since.checked_add(delay_ms).is_some_and(|due| due <= now_ms) && floor.is_none_or(|f| since <= f)
}

fn marker(s: &Superseded, commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: s.bucket.as_bytes().to_vec(),
        key: s.key.as_bytes().to_vec(),
        generation: s.generation.as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

/// The reachability recheck (SEAM-05 INV-IO-33), in `txn`: the version of `s` is no longer reachable, and its root.
/// `None` when it is still reachable (or cannot be shown unreachable): the caller retires nothing.
async fn unreachable_root<T: GuardedTxn>(
    txn: &mut T,
    s: &Superseded,
) -> Result<Option<ManifestRootRef>, NvStxError> {
    // an unversioned bucket only: a superseded version of a versioned bucket stays readable by its versionId
    match txn
        .get::<BucketRecord>(&BucketRecordKey { bucket: s.bucket })
        .await?
    {
        Some(b) if b.record.versioning == Versioning::Unversioned as i32 => {}
        _ => return Ok(None),
    }
    let head = txn
        .get::<ObjectHead>(&ObjectHeadKey {
            bucket: s.bucket,
            key: s.key.clone(),
        })
        .await?;
    if head.is_some_and(|h| h.record.current == s.generation.as_bytes().as_slice()) {
        return Ok(None);
    }
    let version = txn
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket: s.bucket,
            key: s.key.clone(),
            generation: s.generation,
        })
        .await?;
    Ok(match (&s.root, version) {
        // an overwrite: the version row stays, not current, and names its root
        (None, Some(v)) => v.record.manifest_root,
        // a DELETE: the version row is gone, and the root came from the DELETE's own read
        (Some(r), None) => Some(r.clone()),
        _ => None,
    })
}

/// Every record the manifest of `root` names: its root page's leaves, or each part root's leaves of an assembly. Each
/// page is checked against its digest before it is interpreted (SEAM-04 INV-PF-33). `None` for a form this basic
/// reclamation does not walk (interior pages, another page format): nothing is retired.
async fn manifest_records<T: GuardedTxn>(
    txn: &mut T,
    root: &ManifestRootRef,
) -> Result<Option<Vec<RecordId>>, NvStxError> {
    if root.page_format_version != 1 {
        return Ok(None);
    }
    let bad = || refuse(err::ERR_INTERNAL);
    let manifest_bytes: [u8; 16] = root.manifest_id.as_slice().try_into().map_err(|_| bad())?;
    let manifest = ManifestId::from_bytes(manifest_bytes).map_err(|_| bad())?;
    let digest: [u8; 32] = root.root_digest.as_slice().try_into().map_err(|_| bad())?;
    let Some(page) = txn
        .get::<ManifestPageBody>(&ManifestPageKey { manifest, page: 0 })
        .await?
    else {
        return Ok(None);
    };
    let page = verify_root(
        page.record.as_bytes(),
        &digest,
        AuthTagPolicy::Absent,
        &sha256,
    )
    .map_err(|_| bad())?;
    let mut out = Vec::new();
    match (&page.entries, page.assembly) {
        (Entries::Leaf(leaves), false) => {
            for l in leaves {
                out.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
            }
        }
        (Entries::Part(parts), true) => {
            for (index, part) in parts.iter().enumerate() {
                let pm = ManifestId::from_bytes(part.part_manifest_id).map_err(|_| bad())?;
                let Some(bytes) = txn
                    .get::<ManifestPageBody>(&ManifestPageKey {
                        manifest: pm,
                        page: 0,
                    })
                    .await?
                else {
                    return Ok(None);
                };
                let part_page = verify_part(
                    &page,
                    index,
                    bytes.record.as_bytes(),
                    AuthTagPolicy::Absent,
                    &sha256,
                )
                .map_err(|_| bad())?;
                let Entries::Leaf(leaves) = &part_page.entries else {
                    return Ok(None);
                };
                for l in leaves {
                    out.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
                }
            }
        }
        _ => return Ok(None),
    }
    out.sort_unstable();
    out.dedup();
    Ok(Some(out))
}

/// Marks the records of the superseded version `s` `Retiring` at `now_ms` (module doc), in batches of
/// [`ROWS_PER_TXN`], each its own transaction that rechecks reachability first and commits under a fresh `CommitId`
/// from `mint`. Returns the rows flipped. A version still reachable, or one whose manifest this basic reclamation does
/// not walk, retires nothing. Only `Protected` rows flip; any other state is left as it is.
///
/// # Errors
/// Store errors, and a commit that is undetermined (the next sweep finds the rows as they were left: a flip is
/// idempotent). A damaged manifest page is `ERR_INTERNAL`.
pub async fn retire<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    s: &Superseded,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<usize, NvStxError> {
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = match unreachable_root(&mut txn, s).await {
            Ok(Some(root)) => manifest_records(&mut txn, &root).await,
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        let _ = txn.rollback().await;
        match found? {
            Some(r) => r,
            None => return Ok(0),
        }
    };
    let mut flipped = 0usize;
    for batch in records.chunks(ROWS_PER_TXN) {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        // SEAM-05 INV-IO-33: reachability is rechecked in the transaction that retires, never only at planning
        match unreachable_root(&mut txn, s).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                let _ = txn.rollback().await;
                return Ok(flipped);
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        }
        let mut n = 0usize;
        for r in batch {
            let key = RecordDirectoryKey { record: *r };
            let row = match txn.get_for_update::<RecordDirectoryEntry>(&key).await {
                Ok(row) => row,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            let Some(row) = row else { continue };
            if row.record.protection_state != ProtectionState::Protected as i32 {
                continue;
            }
            let retiring = RecordDirectoryEntry {
                protection_state: ProtectionState::Retiring as i32,
                retiring_since_ts: Some(now_ms),
                ..row.record
            };
            if let Err(e) = txn.put_if_revision(&key, &retiring, Some(row.revision)) {
                let _ = txn.rollback().await;
                return Err(e);
            }
            n += 1;
        }
        if n == 0 {
            let _ = txn.rollback().await;
            continue;
        }
        let id = match mint() {
            Ok(id) => id,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        txn.commit(Some(marker(s, id))).await?;
        flipped += n;
    }
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: a superseded version's records are retiring"
        );
    }
    Ok(flipped)
}

/// Proposes every clean segment of `read`'s allocation whose every record is dead at `now_ms` (module doc). Reads only
/// (one transaction, rolled back); it stops reading a segment at its first record that is not dead.
///
/// # Errors
/// The store's scan errors; metadata store errors.
pub async fn plan_sweep<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    now_ms: u64,
    delay_ms: u64,
) -> Result<Vec<DeadSegment>, NvStxError> {
    let segments: Vec<ScannedSegment> = store.scan_segments(read).await?;
    let floor = reclaim_floor(scope);
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut out = Vec::new();
    let scanned = segments.len();
    for seg in segments {
        if !seg.clean || seg.records.is_empty() {
            tracing::warn!(
                clean = seg.clean,
                records = seg.records.len(),
                origin = ORIGIN,
                "io.reclaim: a scanned segment is not a candidate"
            );
            continue;
        }
        let mut all_dead = true;
        for r in &seg.records {
            let row = match txn
                .get::<RecordDirectoryEntry>(&RecordDirectoryKey {
                    record: r.record_id,
                })
                .await
            {
                Ok(row) => row,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            if !row
                .as_ref()
                .is_some_and(|row| dead(&row.record, floor, now_ms, delay_ms))
            {
                // normal for a segment holding a live record (the pin residual): debug, never a WARN per tick
                tracing::debug!(
                    present = row.is_some(),
                    state = row.as_ref().map(|r| r.record.protection_state),
                    retiring_since = row.as_ref().and_then(|r| r.record.retiring_since_ts),
                    now_ms,
                    delay_ms,
                    origin = ORIGIN,
                    "io.reclaim: a segment keeps a record that is not dead"
                );
                all_dead = false;
                break;
            }
        }
        if all_dead {
            out.push(DeadSegment {
                segment: seg.segment,
                records: seg.records.iter().map(|r| r.record_id).collect(),
            });
        }
    }
    let _ = txn.rollback().await;
    tracing::debug!(
        scanned,
        proposed = out.len(),
        origin = ORIGIN,
        "io.reclaim: sweep planned"
    );
    Ok(out)
}

/// Reclaims one proposed segment (module doc). Returns whether it was unlinked. A row no longer `Retiring` past the
/// delay (it went back to `Protected`, or a newer retirement) keeps the segment, and so does CP-014's refusal (a
/// record written after the scan): both return `false`, unlinking nothing. No metadata row is written: the rows of an
/// unlinked segment stay `Retiring` (garbage nothing reads for an object; their removal is a residual).
///
/// # Errors
/// Metadata store errors, before any unlink.
pub async fn apply_sweep<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    reclaim: &StoreScope,
    dead_segment: &DeadSegment,
    now_ms: u64,
    delay_ms: u64,
) -> Result<bool, NvStxError> {
    let floor = reclaim_floor(scope);
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    for r in &dead_segment.records {
        // SEAM-05 INV-IO-33: every row is locked and rechecked in the transaction that stays open while the segment
        // goes, so none can return to Protected between the check and the unlink
        let row = match txn
            .get_for_update::<RecordDirectoryEntry>(&RecordDirectoryKey { record: *r })
            .await
        {
            Ok(row) => row,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        if !row.is_some_and(|row| dead(&row.record, floor, now_ms, delay_ms)) {
            tracing::warn!(
                origin = ORIGIN,
                "io.reclaim: a proposed segment's record is no longer dead"
            );
            let _ = txn.rollback().await;
            return Ok(false);
        }
    }
    let unlinked = store
        .reclaim_dead_segment(reclaim, dead_segment.segment, &dead_segment.records)
        .await;
    let _ = txn.rollback().await;
    match unlinked {
        Ok(()) => {
            tracing::info!(
                records = dead_segment.records.len(),
                origin = ORIGIN,
                "io.reclaim: a dead segment was unlinked"
            );
            Ok(true)
        }
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                origin = ORIGIN,
                "io.reclaim: the store kept a proposed segment"
            );
            Ok(false)
        }
    }
}

#[cfg(test)]
#[path = "reclaim_tests.rs"]
mod tests;
