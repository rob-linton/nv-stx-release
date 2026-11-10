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
//!   record is dead: its row `Retiring` for at least the reclamation delay, admitted by the reclaim floor, or (PR-2,
//!   with [`Orphans`]) no row at all, on a staging lease no live request holds ([`LiveLeases`]), first seen absent at
//!   least the grace ago ([`OrphanClock`], in memory). A record with any other row keeps its segment.
//! - [`apply_sweep`] (MT5-MT7): for one proposal, locks every row of the segment in one transaction, rechecks each is
//!   still `Retiring` past the delay, and only then, with the rows locked, asks CP-014 to unlink the segment (CP-014
//!   ends any lane still writing it and refuses unless the segment holds exactly the named records).
//!
//! Residuals (WP-D0-13 task 6 PR-1): a crash between a commit and its marking leaves the old version `Protected`
//! (a later full mark, DEV-3); a segment holding one live record keeps its dead neighbours until compaction (SEAM-04
//! §3.18 [ARCH], DEV-3 full CP-017); an overwritten version's ObjectVersion, order, release and ManifestPage rows, and
//! the `Retiring` RecordDirectory rows of an unlinked segment, stay (metadata only; nothing reads them for an object).
//! PR-2: an orphan is a record a PUT or UploadPart wrote and never committed (cancelled, failed, or its process
//! crashed). Residuals: an aborted multipart upload's committed parts keep `Protected` rows and are not reclaimed; a
//! commit left ambiguous at its request's end that applies later than the grace would find its records gone (TiKV
//! resolves a commit within its lock TTL, far below the 1 hour default grace).
use super::gc_handoff::Handoff;
use super::manifest_walk::{Descent, Next};
use aws_lc_rs::digest::SHA256;
use nv_stx_encoded_store::store::{EncodedStore, ScannedSegment, StoreScope};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, ManifestPageV1, decode_manifest_page, verify_part, verify_root,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, GuardedTxn, MAX_MUTATIONS, MAX_OUTBOX_READ, ManifestPageKey, MarkerPut,
    MetadataAuthority, MetadataScope, MultipartPartKey, MultipartUploadKey, ObjectHeadKey,
    ObjectTagsKey, ObjectVersionKey, ObjectVersionOrderKey, OutboxConsumerKey, RecordDirectoryKey,
    RecordOwnerKey, TxnOptions, VersionReleaseRowKey, Versioned, commit_placed,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::multipart::{MultipartPart, MultipartUpload, UploadState};
use nv_stx_metadata::records::object_tags::ObjectTags;
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent};
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{
    ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion, ObjectVersionOrder,
    PublicationMarker, VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, ProtectionState, RecordDirectoryEntry, RecordOwner,
};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, ManifestId, RecordId, StagingLeaseId, UploadId,
};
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
    /// Each record's staging lease, in the order of `records` (an orphan's is rechecked at the unlink).
    pub leases: Vec<StagingLeaseId>,
}

/// (PR-2) The staging leases of the PUTs and UploadParts this process is serving. A request holds its lease from
/// before its first record is written until it returns (committed, so its rows exist, or failed); storage is the pool's
/// one writer (SEAM-04 INV-PF-36), so a lease not held here belongs to no live upload. In memory: no request outlives a
/// restart, so an empty set after one is exact.
#[derive(Debug, Default)]
pub struct LiveLeases {
    held: Mutex<HashMap<[u8; 16], usize>>,
}

/// A [`LiveLeases`] hold; dropping it releases the lease.
#[derive(Debug)]
pub struct LeaseHold<'a> {
    leases: &'a LiveLeases,
    lease: [u8; 16],
}

impl LiveLeases {
    /// Holds `lease` until the returned guard drops.
    pub fn hold(&self, lease: StagingLeaseId) -> LeaseHold<'_> {
        let lease = *lease.as_bytes();
        if let Ok(mut held) = self.held.lock() {
            let n = held.entry(lease).or_insert(0);
            *n = n.saturating_add(1);
        }
        LeaseHold {
            leases: self,
            lease,
        }
    }

    /// Whether a request holds `lease`. A poisoned set answers `true`: fail closed, nothing is reclaimed as an orphan.
    pub fn is_live(&self, lease: StagingLeaseId) -> bool {
        self.held
            .lock()
            .map_or(true, |held| held.contains_key(lease.as_bytes()))
    }
}

impl Drop for LeaseHold<'_> {
    fn drop(&mut self) {
        if let Ok(mut held) = self.leases.held.lock()
            && let Some(n) = held.get_mut(&self.lease)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.lease);
            }
        }
    }
}

/// (PR-2; the XO's safety condition 2) When each row-less record was first seen absent, in this process's memory only.
/// A record's first sighting is always the sweep's own `now`, never a persisted or earlier time, so a restart starts every
/// grace again. Only records seen absent in the latest pass are kept.
#[derive(Debug, Default)]
pub struct OrphanClock {
    first_absent: Mutex<HashMap<[u8; 16], u64>>,
}

impl OrphanClock {
    /// The time `record` was first seen absent, recording `now_ms` on its first sighting. `None` on a poisoned clock.
    fn observe(&self, record: RecordId, now_ms: u64) -> Option<u64> {
        let mut m = self.first_absent.lock().ok()?;
        Some(*m.entry(*record.as_bytes()).or_insert(now_ms))
    }

    /// The recorded first sighting of `record`, without recording one.
    fn first(&self, record: RecordId) -> Option<u64> {
        self.first_absent
            .lock()
            .ok()?
            .get(record.as_bytes())
            .copied()
    }

    fn keep_only(&self, seen: &HashSet<[u8; 16]>) {
        if let Ok(mut m) = self.first_absent.lock() {
            m.retain(|r, _| seen.contains(r));
        }
    }
}

/// (PR-2) What the sweep needs to take a record that has no RecordDirectory row (an orphan: a PUT or UploadPart that
/// wrote records and never committed, cancelled or crashed). It is taken only when no live request holds its lease and
/// it has been seen absent for at least `grace_ms`; otherwise it keeps its segment.
#[derive(Clone, Copy, Debug)]
pub struct Orphans<'a> {
    pub live: &'a LiveLeases,
    pub clock: &'a OrphanClock,
    pub grace_ms: u64,
}

impl Orphans<'_> {
    /// SEAM-05 INV-IO-23 (the XO's safety condition 1): a row-less record on a live request's lease is never an orphan.
    fn taken(&self, lease: StagingLeaseId, since: Option<u64>, now_ms: u64) -> bool {
        !self.live.is_live(lease)
            && since.is_some_and(|s| {
                s.checked_add(self.grace_ms)
                    .is_some_and(|due| due <= now_ms)
            })
    }
}

/// The object whose group holds a manifest's pages and directory entries (D37 key layout K2): a version's own object,
/// or a multipart part's upload object.
#[derive(Clone, Copy, Debug)]
struct Obj<'a> {
    bucket: BucketId,
    key: &'a ObjectKey,
}

impl Obj<'_> {
    fn page(self, manifest: ManifestId, page: u32) -> ManifestPageKey {
        ManifestPageKey {
            bucket: self.bucket,
            key: self.key.clone(),
            manifest,
            page,
        }
    }

    fn directory(self, record: RecordId) -> RecordDirectoryKey {
        RecordDirectoryKey {
            bucket: self.bucket,
            key: self.key.clone(),
            record,
        }
    }
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// A scanned record's directory entry, found through its RecordOwner `0x2B` intent (D37 key layout K-2): the intent
/// names the object group the grouped `0x22` entry sits in. No intent: no entry was ever written for the record (every
/// transaction that writes an entry writes its intent with it, and nothing deletes an intent while an entry exists),
/// so `None`, the orphan path. With `lock`, both reads are `get_for_update` (SEAM-05 INV-IO-33).
async fn owned_entry<T: GuardedTxn>(
    txn: &mut T,
    record: RecordId,
    lock: bool,
) -> Result<Option<Versioned<RecordDirectoryEntry>>, NvStxError> {
    let owner = RecordOwnerKey { record };
    let intent = if lock {
        txn.get_for_update::<RecordOwner>(&owner).await?
    } else {
        txn.get::<RecordOwner>(&owner).await?
    };
    let Some(intent) = intent else {
        return Ok(None);
    };
    // the body check held both to their forms at decode; a failure here is a broken invariant, never an orphan
    let bucket = <[u8; 16]>::try_from(intent.record.bucket_id.as_slice())
        .ok()
        .and_then(|b| BucketId::from_bytes(b).ok())
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let key =
        ObjectKey::from_wire_bytes(&intent.record.key).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let entry = Obj { bucket, key: &key }.directory(record);
    Ok(if lock {
        txn.get_for_update::<RecordDirectoryEntry>(&entry).await?
    } else {
        txn.get::<RecordDirectoryEntry>(&entry).await?
    })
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

/// The first half of the reachability recheck (SEAM-05 INV-IO-33), in `txn`: the bucket of `s` is unversioned (a
/// superseded version of a versioned bucket stays readable by its versionId) and its head names another generation.
async fn out_of_head<T: GuardedTxn>(txn: &mut T, s: &Superseded) -> Result<bool, NvStxError> {
    match txn
        .get::<BucketRecord>(&BucketRecordKey { bucket: s.bucket })
        .await?
    {
        Some(b) if b.record.versioning == Versioning::Unversioned as i32 => {}
        _ => return Ok(false),
    }
    let head = txn
        .get::<ObjectHead>(&ObjectHeadKey {
            bucket: s.bucket,
            key: s.key.clone(),
        })
        .await?;
    Ok(!head.is_some_and(|h| h.record.current == s.generation.as_bytes().as_slice()))
}

/// B4 (M1): an overwritten version stored inline has no record to retire; its bytes live in its ObjectVersion row,
/// so that row (with its order and release rows) is what holds the space. In `txn`: `None` when the version of `s`
/// is gone or not inline (the record path applies), `Some(false)` when it is still reachable, `Some(true)` when the
/// three rows were deleted, as a DELETE deletes them (`delete.rs`). The version is read for update, so a concurrent
/// change to it conflicts this transaction instead of racing it.
async fn drop_inline_in<T: GuardedTxn>(
    txn: &mut T,
    s: &Superseded,
) -> Result<Option<bool>, NvStxError> {
    let key = ObjectVersionKey {
        bucket: s.bucket,
        key: s.key.clone(),
        generation: s.generation,
    };
    // no version row: a DELETE already removed it (and its inline bytes); a record version's root travels in `s`
    let Some(v) = txn.get_for_update::<ObjectVersion>(&key).await? else {
        return Ok(None);
    };
    if v.record.manifest_root.is_some() || v.record.inline_payload.is_empty() {
        return Ok(None);
    }
    // SEAM-05 INV-IO-33: the same recheck as a record retirement, in the transaction that deletes
    if !out_of_head(txn, s).await? {
        return Ok(Some(false));
    }
    txn.delete::<ObjectVersion>(&key)?;
    txn.delete::<ObjectVersionOrder>(&ObjectVersionOrderKey {
        bucket: s.bucket,
        key: s.key.clone(),
        version_seq: v.record.version_seq,
    })?;
    txn.delete::<VersionReleaseRow>(&VersionReleaseRowKey {
        bucket: s.bucket,
        key: s.key.clone(),
        generation: s.generation,
    })?;
    // S4.6: the reclaimed version's ObjectTags 0x15 row goes with it, never left behind
    txn.delete::<ObjectTags>(&ObjectTagsKey {
        bucket: s.bucket,
        key: s.key.clone(),
        generation: s.generation,
    })?;
    Ok(Some(true))
}

/// [`drop_inline_in`] in its own transaction, committed under a fresh `CommitId` from `mint`: `None` when the version
/// is not inline, else the rows deleted (0 or 3).
async fn drop_inline<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    s: &Superseded,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match drop_inline_in(&mut txn, s).await {
        Ok(Some(true)) => {}
        Ok(other) => {
            let _ = txn.rollback().await;
            return Ok(other.map(|_| 0));
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    }
    let id = match mint() {
        Ok(id) => id,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    // D37 K1: the retire of a superseded version is grouped under its object
    commit_placed(txn, MarkerPut::object, marker(s, id)).await?;
    Ok(Some(3))
}

/// The reachability recheck (SEAM-05 INV-IO-33), in `txn`: the version of `s` is no longer reachable, and its root.
/// `None` when it is still reachable (or cannot be shown unreachable): the caller retires nothing.
async fn unreachable_root<T: GuardedTxn>(
    txn: &mut T,
    s: &Superseded,
) -> Result<Option<ManifestRootRef>, NvStxError> {
    if !out_of_head(txn, s).await? {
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
        // design v2 H1: a Complete's version (linked to its upload, field 23) owns no record: its parts belong to the
        // upload, which a later acked Complete of it may still publish over them; only the upload-level gate reclaims
        (None, Some(v)) if v.record.upload_link().is_some() => None,
        // an overwrite: the version row stays, not current, and names its root
        (None, Some(v)) => v.record.manifest_root,
        // a DELETE: the version row is gone, and the root came from the DELETE's own read
        (Some(r), None) => Some(r.clone()),
        _ => None,
    })
}

/// Every record the manifest of `root` names, from every page of it: a multi-page manifest (an interior root,
/// `page_count` > 1) is walked depth-first by the descent GET uses ([`Descent`], SEAM-04 §3.13), unfiltered. Each
/// level-0 page gives its leaves, or each part root's leaves for an ASSEMBLY page. Every page is checked against its
/// parent's digest before it is interpreted (SEAM-04 INV-PF-33). `None` for a form this basic reclamation does not
/// walk (another page format, a part whose own root is not a leaf page) or a page that is no longer there: nothing is
/// retired. A page that fails its checks, or a root that disagrees with `page_count`, is `ERR_INTERNAL`.
async fn manifest_records<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    root: &ManifestRootRef,
) -> Result<Option<Vec<RecordId>>, NvStxError> {
    if root.page_format_version != 1 {
        return Ok(None);
    }
    let bad = || refuse(err::ERR_INTERNAL);
    let manifest_bytes: [u8; 16] = root.manifest_id.as_slice().try_into().map_err(|_| bad())?;
    let manifest = ManifestId::from_bytes(manifest_bytes).map_err(|_| bad())?;
    let digest: [u8; 32] = root.root_digest.as_slice().try_into().map_err(|_| bad())?;
    let Some(page) = txn.get::<ManifestPageBody>(&obj.page(manifest, 0)).await? else {
        return Ok(None);
    };
    let page = verify_root(
        page.record.as_bytes(),
        &digest,
        AuthTagPolicy::Absent,
        &sha256,
    )
    .map_err(|_| bad())?;
    // SEAM-04 INV-PF-33: the same bounded descent as GET; every child page is checked by `verify_child` first
    let mut walk = Descent::new(page, root.page_count, None).map_err(|_| bad())?;
    let mut out = Vec::new();
    loop {
        if let Some(level0) = walk.take_level0()
            && !level0_records(txn, obj, &level0, &mut out).await?
        {
            return Ok(None);
        }
        match walk.next().map_err(|_| bad())? {
            Next::Done => break,
            Next::Fetch(child) => {
                let Some(bytes) = txn
                    .get::<ManifestPageBody>(&obj.page(manifest, child))
                    .await?
                else {
                    return Ok(None);
                };
                walk.child(bytes.record.as_bytes(), AuthTagPolicy::Absent, &sha256)
                    .map_err(|_| bad())?;
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(Some(out))
}

/// Appends the records of one level-0 page: its leaves, or for an ASSEMBLY page each part root's leaves (each part
/// root checked by `verify_part` against its entry). `false` when a part's root is missing or is not a leaf page.
async fn level0_records<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    page: &ManifestPageV1,
    out: &mut Vec<RecordId>,
) -> Result<bool, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    match (&page.entries, page.assembly) {
        (Entries::Leaf(leaves), false) => {
            for l in leaves {
                out.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
            }
        }
        (Entries::Part(parts), true) => {
            for (index, part) in parts.iter().enumerate() {
                let pm = ManifestId::from_bytes(part.part_manifest_id).map_err(|_| bad())?;
                let Some(bytes) = txn.get::<ManifestPageBody>(&obj.page(pm, 0)).await? else {
                    return Ok(false);
                };
                let part_page = verify_part(
                    page,
                    index,
                    bytes.record.as_bytes(),
                    AuthTagPolicy::Absent,
                    &sha256,
                )
                .map_err(|_| bad())?;
                let Entries::Leaf(leaves) = &part_page.entries else {
                    return Ok(false);
                };
                for l in leaves {
                    out.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
                }
            }
        }
        _ => return Err(bad()),
    }
    Ok(true)
}

/// Marks the records of the superseded version `s` `Retiring` at `now_ms` (module doc), in batches of
/// [`ROWS_PER_TXN`], each its own transaction that rechecks reachability first and commits under a fresh `CommitId`
/// from `mint`. Returns the rows flipped. A version still reachable, or one whose manifest this basic reclamation does
/// not walk, retires nothing. Only `Protected` rows flip; any other state is left as it is. An unreachable inline
/// version (B4) has no records: its version, order and release rows are deleted in one transaction instead, and the
/// count returned is those rows (see `drop_inline_in`).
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
    if let Some(dropped) = drop_inline(md, scope, s, &mut mint).await? {
        if dropped > 0 {
            tracing::info!(
                rows = dropped,
                origin = ORIGIN,
                "io.reclaim: a superseded inline version's rows are deleted"
            );
        }
        return Ok(dropped);
    }
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = match unreachable_root(&mut txn, s).await {
            Ok(Some(root)) => {
                let obj = Obj {
                    bucket: s.bucket,
                    key: &s.key,
                };
                manifest_records(&mut txn, obj, &root).await
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        let _ = txn.rollback().await;
        match found? {
            Some(r) => r,
            None => return Ok(0),
        }
    };
    let flipped = flip(md, scope, &records, now_ms, &mut mint, Recheck::Version(s)).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: a superseded version's records are retiring"
        );
    }
    Ok(flipped)
}

/// What the transaction that flips a batch rechecks first (SEAM-05 INV-IO-33), and what its marker names.
#[derive(Clone, Copy)]
enum Recheck<'a> {
    /// The superseded version is still unreachable.
    Version(&'a Superseded),
    /// The upload is still `Aborted` (terminal: no Complete can reference its parts).
    Upload(&'a AbortedUpload),
    /// (PR-2) No version of the chunked PUT's generation exists, read locked, so a version commit of that generation
    /// conflicts with the flip instead of publishing over `Retiring` rows.
    Staged(&'a StagedChunks),
}

impl<'a> Recheck<'a> {
    /// The object whose group holds the batch's directory entries (D37 K2).
    fn obj(self) -> Obj<'a> {
        match self {
            Self::Version(s) => Obj {
                bucket: s.bucket,
                key: &s.key,
            },
            Self::Upload(u) => Obj {
                bucket: u.bucket,
                key: &u.key,
            },
            Self::Staged(c) => Obj {
                bucket: c.bucket,
                key: &c.key,
            },
        }
    }

    async fn holds<T: GuardedTxn>(self, txn: &mut T) -> Result<bool, NvStxError> {
        match self {
            Self::Version(s) => Ok(unreachable_root(txn, s).await?.is_some()),
            Self::Upload(u) => aborted(txn, u).await,
            Self::Staged(c) => Ok(txn
                .get_for_update::<ObjectVersion>(&ObjectVersionKey {
                    bucket: c.bucket,
                    key: c.key.clone(),
                    generation: c.generation,
                })
                .await?
                .is_none()),
        }
    }

    fn marker(self, commit_id: CommitId) -> PublicationMarker {
        match self {
            Self::Version(s) => marker(s, commit_id),
            Self::Upload(u) => PublicationMarker {
                commit_id: commit_id.as_bytes().to_vec(),
                outcome: MarkerOutcome::Committed as i32,
                bucket_id: u.bucket.as_bytes().to_vec(),
                key: u.key.as_bytes().to_vec(),
                generation: u.generation.as_bytes().to_vec(),
                expires_after_ns: 0,
            },
            Self::Staged(c) => PublicationMarker {
                commit_id: commit_id.as_bytes().to_vec(),
                outcome: MarkerOutcome::Committed as i32,
                bucket_id: c.bucket.as_bytes().to_vec(),
                key: c.key.as_bytes().to_vec(),
                generation: c.generation.as_bytes().to_vec(),
                expires_after_ns: 0,
            },
        }
    }
}

/// Flips every `Protected` row of `records` to `Retiring` at `now_ms`, in batches of [`ROWS_PER_TXN`], each its own
/// transaction that runs `check` first and commits under a fresh `CommitId` from `mint`. Stops when `check` fails.
async fn flip<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    records: &[RecordId],
    now_ms: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
    check: Recheck<'_>,
) -> Result<usize, NvStxError> {
    let mut flipped = 0usize;
    for batch in records.chunks(ROWS_PER_TXN) {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        // SEAM-05 INV-IO-33: reachability is rechecked in the transaction that retires, never only at planning
        match check.holds(&mut txn).await {
            Ok(true) => {}
            Ok(false) => {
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
            let key = check.obj().directory(*r);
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
        // D37 K1: a retire settles its object (version, upload or staged chunks): the marker is in that object's group
        commit_placed(txn, MarkerPut::object, check.marker(id)).await?;
        flipped += n;
    }
    Ok(flipped)
}

/// The version just before `version_seq` at `bucket`/`key`, from the version-order index (one read, rolled back).
/// An overwrite whose commit answer was lost and then reconciled as committed never read the head it replaced; this is
/// that head, for [`retire`] (whose recheck keeps a version still reachable). `None` for the first version or a row
/// that is gone.
///
/// # Errors
/// Store errors; a malformed generation is `ERR_INTERNAL`.
pub async fn previous_version<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    key: &ObjectKey,
    version_seq: u64,
) -> Result<Option<InternalGenerationId>, NvStxError> {
    let Some(previous) = version_seq.checked_sub(1).filter(|s| *s > 0) else {
        return Ok(None);
    };
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let row = txn
        .get::<ObjectVersionOrder>(&ObjectVersionOrderKey {
            bucket,
            key: key.clone(),
            version_seq: previous,
        })
        .await;
    let _ = txn.rollback().await;
    let Some(row) = row? else {
        return Ok(None);
    };
    let g: [u8; 16] = row
        .record
        .generation
        .as_slice()
        .try_into()
        .map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(Some(
        InternalGenerationId::from_bytes(g).map_err(|_| refuse(err::ERR_INTERNAL))?,
    ))
}

/// The manifest root of the version at `bucket`/`key`/`generation` (one read, rolled back). A key DELETE reads it
/// before its transaction, so a DELETE whose answer is lost and then reconciled as committed still hands the removed
/// version's root to [`retire`]. A generation's version row never changes, so the root read here is the one the
/// DELETE removes. `None` when there is no such version.
///
/// # Errors
/// Store errors.
pub async fn version_root<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
) -> Result<Option<ManifestRootRef>, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let version = txn
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation,
        })
        .await;
    let _ = txn.rollback().await;
    Ok(version?.and_then(|v| v.record.manifest_root))
}

/// An aborted multipart upload whose committed parts CP-017 retires (WP-D0-13 task 6, the abort handoff).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbortedUpload {
    /// The upload's bucket.
    pub bucket: BucketId,
    /// The upload's object key.
    pub key: ObjectKey,
    /// The upload.
    pub upload: UploadId,
    /// The Abort's own generation (`UploadTarget.generation`); the retirement's markers name it.
    pub generation: InternalGenerationId,
}

/// The highest S3 part number (SEAM-02 `PartNumber`).
const MAX_PART: u16 = 10_000;
/// Part numbers read per transaction when an aborted upload's parts are found.
pub const PARTS_PER_TXN: u16 = 500;

/// The upload of `u` is `Aborted` under its key (terminal: no Complete can reference its parts).
async fn aborted<T: GuardedTxn>(txn: &mut T, u: &AbortedUpload) -> Result<bool, NvStxError> {
    let upload = txn
        .get::<MultipartUpload>(&MultipartUploadKey {
            bucket: u.bucket,
            upload: u.upload,
        })
        .await?;
    Ok(upload.is_some_and(|r| {
        r.record.key == u.key.as_bytes() && r.record.state == UploadState::Aborted as i32
    }))
}

/// The records of one committed part: its staged manifest's page 0, decoded and checked as Complete checks it (a root
/// leaf page of this manifest and this namespace; SEAM-04 INV-PF-33). A page that is not is `ERR_INTERNAL`.
async fn part_records<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    obj: Obj<'_>,
    part: &MultipartPart,
) -> Result<Vec<RecordId>, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    let id: [u8; 16] = part
        .staged_manifest_id
        .as_slice()
        .try_into()
        .map_err(|_| bad())?;
    let manifest = ManifestId::from_bytes(id).map_err(|_| bad())?;
    staged_page_records(txn, scope, obj, manifest).await
}

/// The records of a staged manifest's page 0 (a committed part, or a chunk a chunked PUT staged), checked as Complete
/// checks a part: a root leaf page of this manifest and this namespace (SEAM-04 INV-PF-33). No page: none. A page
/// that is not is `ERR_INTERNAL`.
async fn staged_page_records<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    obj: Obj<'_>,
    manifest: ManifestId,
) -> Result<Vec<RecordId>, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    let id = *manifest.as_bytes();
    let Some(page) = txn.get::<ManifestPageBody>(&obj.page(manifest, 0)).await? else {
        return Ok(Vec::new());
    };
    let decoded =
        decode_manifest_page(page.record.as_bytes(), AuthTagPolicy::Absent).map_err(|_| bad())?;
    let own = (
        scope.tenant_id().map(|t| *t.as_bytes()),
        scope.namespace_id().map(|n| *n.as_bytes()),
    );
    if !decoded.root
        || decoded.assembly
        || decoded.manifest_id != id
        || own != (Some(decoded.tenant_id), Some(decoded.namespace_id))
    {
        return Err(bad());
    }
    let Entries::Leaf(leaves) = &decoded.entries else {
        return Err(bad());
    };
    leaves
        .iter()
        .map(|l| RecordId::from_bytes(l.record_id).map_err(|_| bad()))
        .collect()
}

/// Marks the records of every committed part of the aborted upload `u` `Retiring` at `now_ms` (the abort handoff;
/// SEAM-05 INV-IO-23: cleanup through CP-017's rechecked path, never a hook). The parts are found by reading part
/// numbers 1..=10,000 under the upload ([`PARTS_PER_TXN`] per read transaction), each read and each flip batch only
/// while the upload is still `Aborted`. Returns the rows flipped; an upload that is not `Aborted` retires nothing.
///
/// # Errors
/// Store errors, an undetermined commit (a flip is idempotent), and a damaged part manifest page (`ERR_INTERNAL`).
pub async fn retire_aborted_upload<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<usize, NvStxError> {
    let mut records = Vec::new();
    let mut first = 1u16;
    while first <= MAX_PART {
        let last = first.saturating_add(PARTS_PER_TXN - 1).min(MAX_PART);
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            if !aborted(&mut txn, u).await? {
                return Ok(None);
            }
            let mut out = Vec::new();
            for part in first..=last {
                let key = MultipartPartKey {
                    bucket: u.bucket,
                    upload: u.upload,
                    part,
                };
                if let Some(p) = txn.get::<MultipartPart>(&key).await? {
                    out.extend(
                        part_records(&mut txn, scope, Recheck::Upload(u).obj(), &p.record).await?,
                    );
                }
            }
            Ok::<_, NvStxError>(Some(out))
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Some(r) => records.extend(r),
            None => return Ok(0),
        }
        first = last.saturating_add(1);
    }
    records.sort_unstable();
    records.dedup();
    let flipped = flip(md, scope, &records, now_ms, &mut mint, Recheck::Upload(u)).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: an aborted upload's part records are retiring"
        );
    }
    Ok(flipped)
}

/// Proposes every clean segment of `read`'s allocation whose every record is dead at `now_ms` (module doc): its row
/// `Retiring` past the delay, or, with `orphans`, no row at all and taken as an orphan. Reads only (one transaction,
/// rolled back). Without `orphans` it stops reading a segment at its first record that is not dead; with them it reads
/// every record, so each orphan's clock starts on its first pass.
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
    orphans: Option<Orphans<'_>>,
) -> Result<Vec<DeadSegment>, NvStxError> {
    let segments: Vec<ScannedSegment> = store.scan_segments(read).await?;
    let floor = reclaim_floor(scope);
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut out = Vec::new();
    let mut absent = HashSet::new();
    let scanned = segments.len();
    for seg in segments {
        if !seg.clean {
            tracing::warn!(
                records = seg.records.len(),
                origin = ORIGIN,
                "io.reclaim: a scanned segment is not clean; it is never reclaimed"
            );
            continue;
        }
        if seg.records.is_empty() {
            continue;
        }
        let mut all_dead = true;
        for r in &seg.records {
            // D37 K2: the grouped entry is found through the record's intent row
            let row = match owned_entry(&mut txn, r.record_id, false).await {
                Ok(row) => row,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            let is_dead = match (&row, orphans) {
                (Some(row), _) => dead(&row.record, floor, now_ms, delay_ms),
                (None, Some(o)) => {
                    absent.insert(*r.record_id.as_bytes());
                    let since = o.clock.observe(r.record_id, now_ms);
                    o.taken(r.staging_lease, since, now_ms)
                }
                (None, None) => false,
            };
            if !is_dead {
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
                // a record with a row that is not dead pins the segment whatever the rest are: stop reading it (review
                // MED: reading on would put every row of a busy namespace in one 30 s plan); only an orphan not yet due
                // reads on, so its row-less neighbours' clocks start on this pass too
                if orphans.is_none() || row.is_some() {
                    break;
                }
            }
        }
        if all_dead {
            out.push(DeadSegment {
                segment: seg.segment,
                records: seg.records.iter().map(|r| r.record_id).collect(),
                leases: seg.records.iter().map(|r| r.staging_lease).collect(),
            });
        }
    }
    let _ = txn.rollback().await;
    if let Some(o) = orphans {
        // a record seen present (it committed) or gone (unlinked) leaves the clock; the rest keep their first sighting
        o.clock.keep_only(&absent);
    }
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
/// unlinked segment stay `Retiring`, and their RecordOwner `0x2B` intents stay (D37 K2), garbage nothing reads for an
/// object (their removal is a residual: a delete here would need a commit identity and marker per segment).
///
/// # Errors
/// Metadata store errors, before any unlink.
#[allow(clippy::too_many_arguments)] // plan_sweep's inputs plus the proposal and the RECLAIM scope, each required
pub async fn apply_sweep<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    reclaim: &StoreScope,
    dead_segment: &DeadSegment,
    now_ms: u64,
    delay_ms: u64,
    orphans: Option<Orphans<'_>>,
) -> Result<bool, NvStxError> {
    let floor = reclaim_floor(scope);
    if dead_segment.leases.len() != dead_segment.records.len() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    for (r, lease) in dead_segment.records.iter().zip(&dead_segment.leases) {
        // SEAM-05 INV-IO-33: every row is locked and rechecked in the transaction that stays open while the segment
        // goes, so none can return to Protected between the check and the unlink. An orphan's absent row is locked
        // too, and it is rechecked against the live leases and its first sighting (the XO's safety conditions 1-3)
        // D37 K2: the intent row and the grouped entry it names are both locked
        let row = match owned_entry(&mut txn, *r, true).await {
            Ok(row) => row,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let still_dead = match (row, orphans) {
            (Some(row), _) => dead(&row.record, floor, now_ms, delay_ms),
            (None, Some(o)) => o.taken(*lease, o.clock.first(*r), now_ms),
            (None, None) => false,
        };
        if !still_dead {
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

/// (PR-2) The chunks a chunked PUT staged under `lease`, as its [`Handoff::StagedChunks`] names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedChunks {
    pub bucket: BucketId,
    pub key: ObjectKey,
    /// The PUT's generation: its version, if it ever committed, is `(bucket, key, generation)`.
    pub generation: InternalGenerationId,
    /// The PUT's staging lease, held in [`LiveLeases`] while the PUT runs.
    pub lease: StagingLeaseId,
    pub chunks: Vec<ManifestId>,
}

/// (PR-2) Marks the records of the chunks `c` names `Retiring` at `now_ms` when the chunked PUT that staged them never
/// published: no request of this process holds its lease (it returned, failed or died with a restart), and no version
/// of its generation exists, rechecked locked in each flip transaction (a version committing meanwhile conflicts).
/// `None` while the lease is live (the PUT may still publish: the caller waits); otherwise the rows flipped. A PUT that
/// published retires nothing here: its version references the chunks, and an overwrite or DELETE hands that version
/// over in its own event.
///
/// # Errors
/// Store errors, an undetermined commit (a flip is idempotent), and a damaged chunk page (`ERR_INTERNAL`).
pub async fn retire_staged_chunks<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    c: &StagedChunks,
    live: &LiveLeases,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    if live.is_live(c.lease) {
        return Ok(None);
    }
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            if !Recheck::Staged(c).holds(&mut txn).await? {
                return Ok(None);
            }
            let mut out = Vec::new();
            for m in &c.chunks {
                out.extend(
                    staged_page_records(&mut txn, scope, Recheck::Staged(c).obj(), *m).await?,
                );
            }
            Ok::<_, NvStxError>(Some(out))
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Some(mut r) => {
                r.sort_unstable();
                r.dedup();
                r
            }
            None => return Ok(Some(0)),
        }
    };
    let flipped = flip(md, scope, &records, now_ms, &mut mint, Recheck::Staged(c)).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: an unpublished chunked PUT's staged records are retiring"
        );
    }
    Ok(Some(flipped))
}

/// (PR-2) The consumer ID of CP-017's persisted outbox cursor rows (OutboxConsumer `0x72`, one per partition).
pub const RECLAIM_CONSUMER: &str = "cp017.reclaim";
/// The key part of the publication marker a cursor advance commits under (SEAM-20 INV-ERR-13).
const CURSOR_MARKER_KEY: &[u8] = b"cp017-cursor";

/// What one [`consume_handoffs`] did in its partition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Consumed {
    /// The events the cursor moved past (every class; only `gc.handoff` is acted on).
    pub events: usize,
    /// The rows the handoffs retired.
    pub retired_rows: usize,
    /// The cursor stopped at a handoff that is not due yet (a chunked PUT still holding its lease) or that failed.
    pub stopped: bool,
}

/// (PR-2) CP-017's durable consumer of `partition` (WP-D0-13 task 6; the XO's ruling of 7 November 2026): reads the
/// `gc.handoff` events after its persisted cursor (at most `MAX_OUTBOX_READ` read, SEAM-03 `outbox_class_after`: the
/// broker answers only that class and how far it read, so every other class is passed unseen), acts on each in order
/// through the rechecked retire paths ([`retire`], [`retire_aborted_upload`], [`retire_staged_chunks`]), and stops
/// at the first handoff that is not due or fails. The cursor then advances past what was done, in its own
/// transaction at the revision it was read at (a concurrent consumer's advance wins and this one's work, idempotent,
/// is simply repeated by nobody). A crash between a retire and the advance repeats the retire, which finds the rows
/// already `Retiring`. Every retire rechecks the object's current state, so nothing here depends on the order of one
/// object's events across partitions (a change of the partition count moves an object's later events to another
/// partition). `marker_bucket` is a bucket of the namespace, named by the advance's publication marker.
///
/// # Errors
/// Store errors reading the cursor or the events, or advancing the cursor; a retire's error only stops the run.
pub async fn consume_handoffs<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    partition: u16,
    marker_bucket: BucketId,
    live: &LiveLeases,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Consumed, NvStxError> {
    let ck = OutboxConsumerKey {
        consumer_id: RECLAIM_CONSUMER.into(),
        partition,
    };
    let (cursor, page) = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let read = async {
            let cursor = txn.get::<OutboxConsumer>(&ck).await?;
            let acked = cursor.as_ref().map_or(0, |c| c.record.acked_order);
            // SEAM-03 INV-MD-31: the broker answers only gc.handoff and how far it read; other classes are passed
            let page = txn
                .outbox_class_after(partition, acked, MAX_OUTBOX_READ, EventClass::GcHandoff)
                .await?;
            Ok::<_, NvStxError>((cursor, page))
        }
        .await;
        let _ = txn.rollback().await;
        read?
    };
    let acked = cursor.as_ref().map_or(0, |c| c.record.acked_order);
    let mut done = Consumed::default();
    // the orders are gap-free (INV-MD-31): the read covered everything up to `through`, and a stop at a handoff
    // consumes everything before it, other classes included
    let mut reached = page.through;
    for (k, ev) in &page.events {
        let Some(h) = Handoff::decode(&ev.data) else {
            // CP-019 checked the envelope; a payload this build cannot read is left behind, never guessed at
            tracing::warn!(
                partition,
                order = k.commit_order,
                origin = ORIGIN,
                "io.reclaim: a gc.handoff payload does not decode; skipped"
            );
            continue;
        };
        let r = match h {
            Handoff::Superseded {
                bucket,
                key,
                generation,
            } => {
                let s = Superseded {
                    bucket,
                    key,
                    generation,
                    root: None,
                };
                retire(md, scope, &s, now_ms, &mut mint).await.map(Some)
            }
            Handoff::Deleted {
                bucket,
                key,
                generation,
                root,
            } => {
                let s = Superseded {
                    bucket,
                    key,
                    generation,
                    root: Some(root),
                };
                retire(md, scope, &s, now_ms, &mut mint).await.map(Some)
            }
            Handoff::Aborted {
                bucket,
                key,
                upload,
                generation,
            } => {
                let u = AbortedUpload {
                    bucket,
                    key,
                    upload,
                    generation,
                };
                retire_aborted_upload(md, scope, &u, now_ms, &mut mint)
                    .await
                    .map(Some)
            }
            // q87 MP2 (design v2 H1): the removed version owned no record; its parts are its upload's, and only the
            // upload-level gate (MP2c) reclaims them
            Handoff::CompletionRemoved { .. } => Ok(Some(0)),
            Handoff::StagedChunks {
                bucket,
                key,
                generation,
                lease,
                chunks,
            } => {
                let c = StagedChunks {
                    bucket,
                    key,
                    generation,
                    lease,
                    chunks,
                };
                retire_staged_chunks(md, scope, &c, live, now_ms, &mut mint).await
            }
        };
        match r {
            Ok(Some(n)) => done.retired_rows += n,
            Ok(None) => {
                done.stopped = true;
                reached = k.commit_order.saturating_sub(1);
                break;
            }
            Err(e) => {
                tracing::warn!(partition, order = k.commit_order, code = %e.code(), origin = ORIGIN,
                        "io.reclaim: a handoff was not retired; the cursor waits before it");
                done.stopped = true;
                reached = k.commit_order.saturating_sub(1);
                break;
            }
        }
    }
    done.events = usize::try_from(reached.saturating_sub(acked)).unwrap_or(usize::MAX);
    if reached == acked {
        return Ok(done);
    }
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let advance = async {
        let now = txn.get_for_update::<OutboxConsumer>(&ck).await?;
        if now.as_ref().map(|c| c.revision) != cursor.as_ref().map(|c| c.revision) {
            return Ok(false);
        }
        let fence = cursor.as_ref().map_or(1, |c| c.record.consumer_fence);
        txn.put_if_revision(
            &ck,
            &OutboxConsumer {
                consumer_id: RECLAIM_CONSUMER.into(),
                // Outbox retention (SEAM-03 §3.12): a gc.handoff trimmed before this consumer acted on it would leak its
                // records for good, so the trim waits for this cursor
                mandatory: true,
                class_filter: vec![EventClass::GcHandoff.as_str().into()],
                max_evidence_version: 0,
                acked_order: reached,
                // outbox byte budget: the partition's running byte count through the last event passed. The class-filtered
                // read carries only gc.handoff events, so when the cursor stops on an event of another class the count is
                // unknown (`None`, allowed by the record) until the next gc.handoff passes
                bytes_acked: page
                    .events
                    .iter()
                    .find(|(k, _)| k.commit_order == reached)
                    .and_then(|(_, e)| e.bytes_through),
                consumer_fence: fence,
                updated_ns: i64::try_from(now_ms)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000_000),
            },
            cursor.as_ref().map(|c| c.revision),
        )?;
        Ok::<_, NvStxError>(true)
    }
    .await;
    match advance {
        Ok(true) => {}
        Ok(false) => {
            let _ = txn.rollback().await;
            return Ok(Consumed { events: 0, ..done });
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    }
    let marker = PublicationMarker {
        commit_id: mint()?.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: marker_bucket.as_bytes().to_vec(),
        key: CURSOR_MARKER_KEY.to_vec(),
        generation: mint()?.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    // D37 K1: the cursor advance publishes no object; its marker stays at `0x16 commit_id`
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    Ok(done)
}

/// The outbox retention window (SEAM-03 §3.12): an event is kept at least this long after its `time_ns`.
pub const OUTBOX_RETENTION_NS: i64 = 24 * 3_600 * 1_000_000_000;

/// The most events one [`trim_outbox`] deletes: with its standalone marker, the write set stays within
/// `MAX_MUTATIONS` (CP-019 refuses a 257th mutation with `MD_BOUND_EXCEEDED`).
pub const TRIM_BATCH: u32 = MAX_MUTATIONS as u32 - 1;

/// The marker key of a retention trim's commit (no object is published).
const TRIM_MARKER_KEY: &[u8] = b"outbox-trim";

/// What one [`trim_outbox`] did in its partition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trimmed {
    /// The events deleted.
    pub trimmed: usize,
    /// The first mandatory consumer whose cursor stopped the trim at an event already past the window, if any: it lags
    /// by more than the window.
    pub held_by: Option<String>,
}

/// Outbox retention (SEAM-03 §3.12): deletes the front of `partition`'s outbox, oldest first, while each event is acknowledged
/// by every consumer in `mandatory` (its `acked_order` is at or past the event) and its `time_ns` is at least
/// [`OUTBOX_RETENTION_NS`] before `now_ns`. It stops at the first event that fails either test, so retained events
/// stay gap-free and a trimmed prefix is all an optional consumer can meet (`MD_FEED_GAP`). A mandatory consumer with
/// no cursor row holds the trim at order 0. At most [`TRIM_BATCH`] events per call, in one transaction committed
/// under a standalone marker naming `marker_bucket`. The cursors are read at the transaction's snapshot; a cursor
/// only moves forward, so a stale read only trims less. `now_ns` is the caller's commit clock, never a wall clock.
///
/// # Errors
/// Store errors reading the cursors or the events, or committing the deletes.
pub async fn trim_outbox<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    partition: u16,
    mandatory: &[&str],
    marker_bucket: BucketId,
    now_ns: i64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Trimmed, NvStxError> {
    let cutoff = now_ns.saturating_sub(OUTBOX_RETENTION_NS);
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let plan = async {
        let mut cursors = Vec::with_capacity(mandatory.len());
        for id in mandatory {
            let ck = OutboxConsumerKey {
                consumer_id: (*id).into(),
                partition,
            };
            let acked = txn
                .get::<OutboxConsumer>(&ck)
                .await?
                .map_or(0, |c| c.record.acked_order);
            cursors.push((*id, acked));
        }
        let acked_by_all = cursors.iter().map(|(_, a)| *a).min().unwrap_or(0);
        let front = txn.outbox_from(partition, 1, TRIM_BATCH).await?;
        let mut done = Trimmed::default();
        for (k, ev) in &front {
            if ev.time_ns > cutoff {
                break;
            }
            if k.commit_order > acked_by_all {
                done.held_by = cursors
                    .iter()
                    .find(|(_, a)| *a < k.commit_order)
                    .map(|(id, _)| (*id).to_owned());
                break;
            }
            txn.delete::<OutboxEvent>(k)?;
            done.trimmed += 1;
        }
        Ok::<_, NvStxError>(done)
    }
    .await;
    let done = match plan {
        Ok(d) if d.trimmed > 0 => d,
        Ok(d) => {
            let _ = txn.rollback().await;
            return Ok(d);
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let marker = PublicationMarker {
        commit_id: mint()?.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: marker_bucket.as_bytes().to_vec(),
        key: TRIM_MARKER_KEY.to_vec(),
        generation: mint()?.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    Ok(done)
}

#[cfg(test)]
#[path = "reclaim_tests.rs"]
mod tests;
