//! WP-D0-13 task 6, basic CP-017: the records of a version an unversioned overwrite or a DELETE took out of the head
//! are reclaimed, whole segments only (SEAM-04 §3.18, INV-PF-21; XO ruling (B) of 6 November 2026: no record is ever
//! rewritten in place, MVP §5 L373), under the kernel's reachability recheck (SEAM-05 §3.24-§3.26, INV-IO-23,
//! INV-IO-33). Nothing here runs inside a publication: storage hands the superseded version to CP-017 after the commit,
//! and these steps run later, each in its own CP-019 transaction.
//!
//! - [`retire`] (marking, SEAM-05 §3.24 "Live → Retiring"): rechecks that the version is unreachable (the bucket is
//!   unversioned, the head names another generation, and a DELETE's version row is gone), reads its manifest (root page,
//!   and the part roots of an assembly), and flips each of its RecordDirectory `0x22` rows from `Protected` to
//!   `Retiring` with `retiring_since_ts`. S4.12 M3 (cargo feature `ec-provisional`): the parity records of an
//!   erasure-coded version's stripe, which no manifest names, are flipped with it (`stripe_parity`). S4.12 B1 (plan
//!   review M-2): so are a coded multipart part's, part by part, wherever its records retire (a version's ASSEMBLY, the
//!   upload gate after an Abort or a Complete, a replaced part), and once every member of a stripe is retired its
//!   StripeDescriptor `0x25` row is deleted (`drop_descriptors`).
//! - [`plan_sweep`] (SEAM-05 §3.26 MT1-MT4): scans the allocation's segments and proposes each segment whose every
//!   record is dead: its row `Retiring` for at least the reclamation delay, admitted by the reclaim floor, or (PR-2,
//!   with [`Orphans`]) no row at all, on a staging lease no live request holds ([`LiveLeases`]), first seen absent at
//!   least the grace ago ([`OrphanClock`], in memory). A record with any other row keeps its segment.
//! - [`apply_sweep`] (MT5-MT7): for one proposal, locks every row of the segment in one transaction, rechecks each is
//!   still `Retiring` past the delay, and only then, with the rows locked, asks CP-014 to unlink the segment (CP-014
//!   ends any lane still writing it and refuses unless the segment holds exactly the named records).
//! - S4.3 slice 2 (WP-D3-03 task 2, SEAM-04 §3.18): [`plan_pass`] also proposes a mostly-dead segment (more records dead
//!   than live, every live one relocatable, within byte and row bounds), and [`apply_compaction`] copies its live
//!   records out and switches their rows in one transaction. The source's copies are then *moved* (their rows name the
//!   copy), and the sweep reclaims the source once each has been seen moved for the grace. Residuals: a segment whose
//!   first live record is not relocatable (an erasure-coded member, or more than one placement) is not compacted; nor
//!   is one under a placement that refuses writes (the relocate scope needs the allocation's write verdict).
//! - S4.4 slice 1 (WP-D3-04 task 3): [`plan_pass`] only finds compaction candidates (up to
//!   [`COMPACT_CANDIDATES_PER_PASS`]); CP-017's planner (`nv_stx_cp_017_gc::compaction`, run by storage's reclaimer)
//!   chooses which are compacted and when. While a reclaim floor exists nothing is compacted and no moved copy is
//!   taken (SEAM-24 INV-BAK-05: neither carries a retirement time to compare with the floor).
//!
//! Residuals (WP-D0-13 task 6 PR-1): a crash between a commit and its marking leaves the old version `Protected`
//! (a later full mark, DEV-3); a segment holding one live record keeps its dead neighbours until compaction (SEAM-04
//! §3.18 [ARCH], DEV-3 full CP-017); an overwritten version's ObjectVersion, order, release and ManifestPage rows, and
//! the `Retiring` RecordDirectory rows of an unlinked segment, stay (metadata only; nothing reads them for an object).
//! S4.12 B1: a reclaimed stripe's StripeDescriptor `0x25` row does not stay (it stayed under M3). S4.12b B2: a coded
//! part over one page commits each stripe's parity rows and descriptor with the leaf page of its last data record, so
//! its unreferenced staged leaves (kind 7/9 handoffs) retire that parity with their data and drop those descriptors, as
//! a replaced part does; a committed one is walked from its Interior root wherever its records retire (Abort, a
//! replacement, its completion's version). S4.12b A2: a chunked PUT's stripes may span
//! its chunk groups, so a version's stripes are owned against all its records; an unpublished chunked PUT's staged
//! stripes (kind 4/6 handoffs) retire their parity with their data, and their `0x25` rows stay, as under M3.
//! PR-2: an orphan is a record a PUT or UploadPart wrote and never committed (cancelled, failed, or its process
//! crashed). Residuals: an aborted multipart upload's committed parts keep `Protected` rows and are not reclaimed; a
//! commit left ambiguous at its request's end that applies later than the grace would find its records gone (TiKV
//! resolves a commit within its lock TTL, far below the 1 hour default grace).
use super::gc_handoff::Handoff;
use super::manifest_walk::{Descent, Next};
use super::quota::tso_ms;
use aws_lc_rs::digest::SHA256;
use nv_stx_encoded_store::store::{
    EncodedStore, RelocateRecord, RelocationPlan, ScannedSegment, SegmentRef, StoreOps, StoreScope,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::{decode_locator, encode_locator};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, ManifestPageV1, decode_manifest_page, verify_part, verify_root,
};
use nv_stx_metadata::authority::{
    BACKUP_KIND_STATE, BucketRecordKey, GuardedTxn, MAX_MUTATIONS, MAX_OUTBOX_READ, MAX_SCAN_READ,
    ManifestPageKey, MarkerPut, MetadataAuthority, MetadataScope, MultipartPartKey,
    MultipartUploadKey, ObjectHeadKey, ObjectTagsKey, ObjectVersionKey, ObjectVersionOrderKey,
    OutboxConsumerKey, PublicationMarkerKey, RecordDirectoryKey, RecordOwnerKey, RecordPinKey,
    ScopePurpose, ScopedRange, TxnOptions, VersionReleaseRowKey, Versioned, commit_placed,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::backup_state::{BackupState, KIND_FULL};
use nv_stx_metadata::records::multipart::{
    HELD_ATTEMPT_REPLACED, HELD_ATTEMPT_STAGED_PAGES, HeldAttempt, MAX_HELD_ATTEMPTS,
    MultipartPart, MultipartUpload, UploadState,
};
use nv_stx_metadata::records::object_tags::ObjectTags;
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent, event_type};
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{
    ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion, ObjectVersionOrder,
    PublicVersionKind, PublicationMarker, VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, PinKind, ProtectionState, RecordDirectoryEntry, RecordOwner,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, ManifestId, RecordId, StagingLeaseId, UploadId,
};
use nv_stx_types::name::ObjectKey;

const ORIGIN: &str = "io.reclaim";

/// Row writes per reclamation transaction, below SEAM-03 §3.23's 256 mutations with room for the marker.
pub const ROWS_PER_TXN: usize = 200;

/// (S4.18 T4-3f-2a) How long an open restore's record lease stays live after its driver's last renewal
/// ([`LiveLeases::renew_restore`]): the staging lease's 300 s in SEAM-05's lifetimes table (OD-IO-15).
// SEAM-05 INV-IO-23 OD-IO-15: an open restore is a live request only while its driver renews it, never forever
pub const RESTORE_LEASE_TTL: core::time::Duration = core::time::Duration::from_secs(300);

/// Debug target of the per-step timing lines (XO, 11 Nov 2026: run 15d's reclaimer retired ~55 versions/s; which
/// step holds a handoff is measured before any batching). Numbers only (SEAM-18): no key, name or ID.
const STEP: &str = "io.reclaim.step";

fn us_since(t: std::time::Instant) -> u64 {
    u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
}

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
///
/// q79 C8a (nv-stx's SEAM-05 ruling of 13 November 2026, (iii)): it also counts, per upload, the one-sync Completes this
/// process answered and has not yet published (or given up). Their pinned ASSEMBLY lives only in the carrier record until
/// the publication writes the completion, so a part manifest such a Complete names is not yet visible in metadata; kind
/// 7 and kind 8 wait while one is pending (bounded: the publication ends, or the Complete is quarantined and held).
///
/// q79 C8d (nv-stx's SEAM-05 ruling of 13 November 2026): and, where storage can run more than one storage node, the
/// hook ([`RemoteWindows`]) through which every upload-level retire asks whether another node may hold an answered,
/// unpublished one-sync write of the bucket (a Complete whose pinned ASSEMBLY no metadata names yet).
///
/// S4.32 S6r part 2 (M1, XO MAJOR of 23 November 2026): and the records this node's C4 peer target holds staged for
/// another node ([`StagePins`]): the sweep never takes a pinned record's copy, as an orphan or as a moved copy.
#[derive(Debug, Default)]
pub struct LiveLeases {
    held: Mutex<HashMap<[u8; 16], usize>>,
    /// (S4.18 T4-3f-2a) An open restore's record lease -> when its driver last renewed it ([`Self::renew_restore`]).
    restores: Mutex<HashMap<[u8; 16], std::time::Instant>>,
    completes: std::sync::Arc<Mutex<HashMap<[u8; 16], usize>>>,
    remote: std::sync::OnceLock<std::sync::Arc<dyn RemoteWindows>>,
    pins: StagePins,
}

/// S4.32 S6r part 2 (M1, XO MAJOR of 23 November 2026): the records a C4 peer stage on this node holds for its
/// coordinator, from before the stage writes them until the coordinator abandons the stage or the pin's time ends
/// (a backstop far above any unit deadline). A re-protect stage writes a copy of a record whose row already exists and
/// does not name it yet: to the sweep that copy is *moved* (and an earlier abandoned attempt's sighting of the same
/// record and segment can make it due at once), so without the pin it could be unlinked between the stage and the
/// coordinator's CAS, and the row would then name a copy that is gone. The sweep checks the pin under the row lock, in
/// the plan and again in the apply, before any unlink (`apply_sweep`); the coordinator's commit-time probe (C4
/// `StageStatus`, answered `Durable` only while the pin holds) runs under its own lock of the same row.
///
/// In memory only, like the staging leases: after a restart no pin exists, and no stage either (a coordinator's probe
/// then finds none and commits nothing). A clone is a handle to the same set.
#[derive(Clone, Debug, Default)]
pub struct StagePins {
    inner: std::sync::Arc<Mutex<PinSet>>,
}

#[derive(Debug, Default)]
struct PinSet {
    next: u64,
    /// Each pinned record's pins: (pin, held until).
    by_record: HashMap<[u8; 16], Vec<(u64, std::time::Instant)>>,
}

/// One stage's pin over its records ([`StagePins::pin`]); dropping it releases them.
#[derive(Debug)]
pub struct RecordPin {
    pins: StagePins,
    id: u64,
    records: Vec<[u8; 16]>,
    until: std::time::Instant,
}

impl StagePins {
    /// Pins `records` for `ttl` from now, until the returned pin drops or the time ends.
    pub fn pin(&self, records: &[RecordId], ttl: std::time::Duration) -> RecordPin {
        let until = std::time::Instant::now() + ttl;
        let records: Vec<[u8; 16]> = records.iter().map(|r| *r.as_bytes()).collect();
        let mut set = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = set.next;
        set.next = set.next.wrapping_add(1);
        for r in &records {
            set.by_record.entry(*r).or_default().push((id, until));
        }
        RecordPin {
            pins: self.clone(),
            id,
            records,
            until,
        }
    }

    /// Whether a pin whose time has not ended holds `record`. A poisoned set answers `true`: fail closed, nothing is
    /// reclaimed.
    #[must_use]
    pub fn is_pinned(&self, record: RecordId) -> bool {
        let now = std::time::Instant::now();
        self.inner.lock().map_or(true, |set| {
            set.by_record
                .get(record.as_bytes())
                .is_some_and(|v| v.iter().any(|(_, until)| *until > now))
        })
    }

    /// The records pinned now (tests).
    #[must_use]
    pub fn pinned(&self) -> usize {
        let now = std::time::Instant::now();
        self.inner.lock().map_or(0, |set| {
            set.by_record
                .values()
                .filter(|v| v.iter().any(|(_, until)| *until > now))
                .count()
        })
    }
}

impl RecordPin {
    /// Whether this pin's time has not ended.
    #[must_use]
    pub fn holds(&self) -> bool {
        std::time::Instant::now() < self.until
    }

    /// What is left of this pin's time (zero once it ended).
    #[must_use]
    pub fn left(&self) -> std::time::Duration {
        self.until
            .saturating_duration_since(std::time::Instant::now())
    }

    /// Holds the pin for `ttl` from now instead (the coordinator's probe: what is left of its commit, then a margin).
    pub fn hold_for(&mut self, ttl: std::time::Duration) {
        let until = std::time::Instant::now() + ttl;
        self.until = until;
        let mut set = self
            .pins
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for r in &self.records {
            if let Some(v) = set.by_record.get_mut(r) {
                for p in v.iter_mut().filter(|p| p.0 == self.id) {
                    p.1 = until;
                }
            }
        }
    }
}

impl Drop for RecordPin {
    fn drop(&mut self) {
        let mut set = self
            .pins
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for r in &self.records {
            if let Some(v) = set.by_record.get_mut(r) {
                v.retain(|p| p.0 != self.id);
                if v.is_empty() {
                    set.by_record.remove(r);
                }
            }
        }
    }
}

/// q79 C8d: another storage node's answered, unpublished one-sync writes, as its q90 NodeWindow row lists their buckets.
/// Storage installs one wherever it can run more than one storage node; it reads the rows at call time (a node joining
/// later is seen), and answers `true` (wait) whenever it cannot prove otherwise: rows unreadable, a scope it cannot
/// name, or another node's row listing the bucket and not settled past the call's own fresh snapshot.
pub trait RemoteWindows: Send + Sync + core::fmt::Debug {
    /// Whether another node may hold an answered, unpublished one-sync write of `bucket` in `ns` (fail closed).
    fn pending<'a>(
        &'a self,
        ns: nv_stx_types::NamespaceScope,
        bucket: BucketId,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = bool> + Send + 'a>>;
}

/// q79 C8d: upload-level retires (kinds 3, 5, 7 and 8, and the upload gate) that waited on another node's window: a
/// stuck or down peer shows here. Process-wide.
pub static REMOTE_WINDOW_WAITS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// q79 C8a: a pending one-sync Complete of an upload, held from before its answer until its publication ends (published,
/// given up or failed); dropping it releases it. Owned, so it travels with the background job.
#[derive(Debug)]
pub struct CompleteHold {
    completes: std::sync::Arc<Mutex<HashMap<[u8; 16], usize>>>,
    upload: [u8; 16],
}

impl Drop for CompleteHold {
    fn drop(&mut self) {
        if let Ok(mut m) = self.completes.lock()
            && let Some(n) = m.get_mut(&self.upload)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.upload);
            }
        }
    }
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

    /// (S4.18 T4-3f-2a; nv-stx's Q-S05-1 ruling (a)) The restore driver renews its record lease (RestoreRecord field
    /// 32) at each step, as a PUT's executor renews its staging lease: the reclaimer honours an open restore's lease only
    /// within [`RESTORE_LEASE_TTL`] of the last renewal ([`Self::restore_alive`]), so a restore whose driver went away
    /// never pins its records forever. In memory, like the held set: after a restart only a renewal makes it live again.
    pub fn renew_restore(&self, lease: StagingLeaseId) {
        self.renew_restore_at(lease, std::time::Instant::now());
    }

    /// [`Self::renew_restore`] as of `at` (a test's clock). Renewals older than the TTL are dropped here.
    pub fn renew_restore_at(&self, lease: StagingLeaseId, at: std::time::Instant) {
        if let Ok(mut m) = self.restores.lock() {
            let now = std::time::Instant::now();
            m.retain(|_, t| now.saturating_duration_since(*t) < RESTORE_LEASE_TTL);
            m.insert(*lease.as_bytes(), at);
        }
    }

    /// Whether `lease` was renewed within [`RESTORE_LEASE_TTL`] ([`Self::renew_restore`]). A poisoned map answers
    /// `true`: fail closed, nothing is reclaimed as an orphan.
    pub fn restore_alive(&self, lease: StagingLeaseId) -> bool {
        self.restores.lock().map_or(true, |m| {
            m.get(lease.as_bytes()).is_some_and(|t| {
                std::time::Instant::now().saturating_duration_since(*t) < RESTORE_LEASE_TTL
            })
        })
    }

    /// (S4.32 S6r M1) The handle through which this node's C4 peer target pins the records it stages ([`StagePins`]).
    #[must_use]
    pub fn stage_pins(&self) -> StagePins {
        self.pins.clone()
    }

    /// (S4.32 S6r M1) Whether a peer stage on this node pins `record` ([`StagePins::is_pinned`]).
    #[must_use]
    pub fn is_pinned(&self, record: RecordId) -> bool {
        self.pins.is_pinned(record)
    }

    /// q79 C8d: installs the cross-node hook (once; a second is ignored and answered `false`).
    pub fn set_remote(&self, remote: std::sync::Arc<dyn RemoteWindows>) -> bool {
        self.remote.set(remote).is_ok()
    }

    /// q79 C10: whether the cross-node hook is installed ([`Self::set_remote`]): a multi-node one-sync Complete is
    /// admitted only where it is (nv-stx's C8d condition 3).
    #[must_use]
    pub fn has_remote(&self) -> bool {
        self.remote.get().is_some()
    }

    /// q79 C8d: whether an upload-level retire of `bucket` must wait for another node's window: `false` with no hook
    /// (none installed: storage installs it on every start, a bed's and a product's, before its reclaimer runs), else
    /// the hook's answer, and `true`
    /// for a scope that names no tenant or namespace (fail closed). Each wait is counted ([`REMOTE_WINDOW_WAITS`]).
    pub async fn remote_pending(&self, scope: &MetadataScope, bucket: BucketId) -> bool {
        let Some(remote) = self.remote.get() else {
            return false;
        };
        let pending = match (scope.tenant_id(), scope.namespace_id()) {
            (Some(tenant), Some(namespace)) => {
                remote
                    .pending(nv_stx_types::NamespaceScope { tenant, namespace }, bucket)
                    .await
            }
            _ => true,
        };
        if pending {
            let n = REMOTE_WINDOW_WAITS
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
                .saturating_add(1);
            if n == 1 || n.is_multiple_of(100) {
                tracing::warn!(
                    waits = n,
                    origin = ORIGIN,
                    "io.reclaim: an upload-level retire waits on another storage node's window (an answered, \
                     unpublished one-sync write of its bucket there)"
                );
            }
        }
        pending
    }

    /// q79 C8a: holds `upload` as having an answered, unpublished one-sync Complete until the returned hold drops.
    pub fn hold_complete(&self, upload: UploadId) -> CompleteHold {
        let upload = *upload.as_bytes();
        if let Ok(mut m) = self.completes.lock() {
            let n = m.entry(upload).or_insert(0);
            *n = n.saturating_add(1);
        }
        CompleteHold {
            completes: std::sync::Arc::clone(&self.completes),
            upload,
        }
    }

    /// q79 C8a: whether this process holds an answered, unpublished one-sync Complete of `upload`. A poisoned set
    /// answers `true`: fail closed, the part reclaim waits.
    pub fn completes_pending(&self, upload: UploadId) -> bool {
        self.completes
            .lock()
            .map_or(true, |m| m.contains_key(upload.as_bytes()))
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

/// A record's copy in one segment: (record ID, segment ID).
type MovedAt = ([u8; 16], [u8; 16]);

/// (PR-2; the XO's safety condition 2) When each row-less record was first seen absent, in this process's memory only.
/// A record's first sighting is always the sweep's own `now`, never a persisted or earlier time, so a restart starts every
/// grace again. Each sighting is tagged with the allocation whose pass made it: one clock serves every pool of a
/// namespace, and a pass keeps, of its own allocation's sightings, only those it saw again (another allocation's are
/// kept for that allocation's pass).
#[derive(Debug, Default)]
pub struct OrphanClock {
    first_absent: Mutex<HashMap<[u8; 16], Sighting>>,
    /// S4.3 slice 2: when each (record, segment) was first seen moved: the record's row names a copy elsewhere (a
    /// compaction switched it), so the bytes in this segment are a stale copy. Keyed by the segment too, so a copy left
    /// by a failed switch and the source of a later successful one never share a sighting.
    first_moved: Mutex<HashMap<MovedAt, Sighting>>,
    /// (S4.18 T4-3f-2b) The monotonic origin of a [`Self::monotonic`] clock: its sightings and grace are milliseconds
    /// since it, never the pass's wall `now_ms`. `None` (the default): the pass's `now_ms`.
    mono: Option<std::time::Instant>,
}

/// A first sighting: when, and the allocation whose pass made it.
type Sighting = (u64, [u8; 16]);

impl OrphanClock {
    /// (S4.18 T4-3f-2b; nv-stx's condition C5) A clock whose sightings and grace run on the monotonic clock from now,
    /// never on the pass's wall time: a wall-clock step can neither bring an orphan due early nor hold it forever.
    // SEAM-05 INV-IO-23: an orphan's grace is timed by the reclaimer's monotonic clock (storage's clocks)
    #[must_use]
    pub fn monotonic() -> Self {
        Self {
            mono: Some(std::time::Instant::now()),
            ..Self::default()
        }
    }

    /// The clock's reading for a pass at `now_ms`: milliseconds since its monotonic origin, or `now_ms` without one.
    fn at(&self, now_ms: u64) -> u64 {
        self.mono.map_or(now_ms, |o| {
            u64::try_from(o.elapsed().as_millis()).unwrap_or(u64::MAX)
        })
    }

    /// The time `record`'s copy in `segment` was first seen moved, recording `now_ms` on its first sighting. `None` on
    /// a poisoned clock.
    fn observe_moved(
        &self,
        record: RecordId,
        segment: [u8; 16],
        now_ms: u64,
        allocation: [u8; 16],
    ) -> Option<u64> {
        let at = self.at(now_ms);
        let mut m = self.first_moved.lock().ok()?;
        Some(
            m.entry((*record.as_bytes(), segment))
                .or_insert((at, allocation))
                .0,
        )
    }

    /// The recorded first moved sighting of `record` in `segment`, without recording one.
    fn first_moved(&self, record: RecordId, segment: [u8; 16]) -> Option<u64> {
        self.first_moved
            .lock()
            .ok()?
            .get(&(*record.as_bytes(), segment))
            .map(|s| s.0)
    }

    /// Keeps, of `allocation`'s moved sightings, only those `seen` again this pass; another allocation's are kept for
    /// its own pass (one clock serves every pool of a namespace: pruning them restarted every other pool's grace on each
    /// pass, so a moved copy there never came due). A sighting whose segment is gone is pruned by its own allocation's
    /// next pass, so the clock holds only what its pools still hold.
    fn keep_moved(&self, seen: &HashSet<MovedAt>, allocation: [u8; 16]) {
        if let Ok(mut m) = self.first_moved.lock() {
            m.retain(|k, s| s.1 != allocation || seen.contains(k));
        }
    }

    /// The time `record` was first seen absent, recording `now_ms` on its first sighting. `None` on a poisoned clock.
    fn observe(&self, record: RecordId, now_ms: u64, allocation: [u8; 16]) -> Option<u64> {
        let at = self.at(now_ms);
        let mut m = self.first_absent.lock().ok()?;
        Some(m.entry(*record.as_bytes()).or_insert((at, allocation)).0)
    }

    /// The recorded first sighting of `record`, without recording one.
    fn first(&self, record: RecordId) -> Option<u64> {
        self.first_absent
            .lock()
            .ok()?
            .get(record.as_bytes())
            .map(|s| s.0)
    }

    /// Keeps, of `allocation`'s absent sightings, only those `seen` absent again this pass; another allocation's are
    /// kept for its own pass (one clock serves every pool of a namespace: pruning them restarted every other pool's grace
    /// on each pass, so an orphan there was never reclaimed). A record that committed or was unlinked leaves the clock on
    /// its own allocation's next pass.
    fn keep_only(&self, seen: &HashSet<[u8; 16]>, allocation: [u8; 16]) {
        if let Ok(mut m) = self.first_absent.lock() {
            m.retain(|r, s| s.1 != allocation || seen.contains(r));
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
    /// SEAM-05 INV-IO-23 (the XO's safety condition 1): a row-less record on a live request's lease is never an orphan;
    /// (S4.32 S6r M1) nor one a peer stage on this node pins.
    fn taken(
        &self,
        record: RecordId,
        lease: StagingLeaseId,
        since: Option<u64>,
        now_ms: u64,
    ) -> bool {
        !self.live.is_live(lease) && !self.live.is_pinned(record) && self.due(since, now_ms)
    }

    /// (S4.32 S6r M1) A moved copy sighted at `since` is taken once due, unless a peer stage on this node pins its
    /// record (a re-protect copy its coordinator has not committed or abandoned yet).
    fn moved_taken(&self, record: RecordId, since: Option<u64>, now_ms: u64) -> bool {
        !self.live.is_pinned(record) && self.due(since, now_ms)
    }

    /// A sighting at least `grace_ms` old at `now_ms` (on the clock's own reading: [`OrphanClock::monotonic`]).
    fn due(&self, since: Option<u64>, now_ms: u64) -> bool {
        let now = self.clock.at(now_ms);
        since.is_some_and(|s| s.checked_add(self.grace_ms).is_some_and(|due| due <= now))
    }
}

/// S4.3 slice 2: the row names its record somewhere other than `segment` of `allocation` (a compaction switched it to a
/// copy), so the bytes in `segment` are a stale copy no read reaches through this row. Every placement must decode and
/// none may name the segment; a row with no placement, or one that does not decode, is never moved.
fn moved(row: &RecordDirectoryEntry, allocation: [u8; 16], segment: SegmentRef) -> bool {
    !row.placements.is_empty()
        && row.placements.iter().all(|p| {
            decode_locator(&p.locator).is_ok_and(|l| {
                l.allocation_id != allocation
                    || l.segment_id != segment.segment_id
                    || l.segment_generation != segment.segment_generation
            })
        })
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

/// S4.12b R1d-2 (SEAM-03 ruling, nv-stx5, 16 November 2026, rule 3): a row a version still holds, `Protected` or
/// `UnderProtected` (a lost member awaiting repair): retired exactly alike, so a DELETE never leaves an UnderProtected row
/// behind, and a stripe with one is still live.
fn held(state: i32) -> bool {
    state == ProtectionState::Protected as i32 || state == ProtectionState::UnderProtected as i32
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// S4.12b M3 (SEAM-14 owner nv-stx7's ruling M1, 16 November 2026): a scrub context's scope
/// ([`ScopePurpose::ParityScrub`]) never retires, sweeps, compacts or trims, whatever its caller decided.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scrub scope.
pub fn refuse_scrub(scope: &MetadataScope) -> Result<(), NvStxError> {
    // SEAM-03 INV-MD-02: the scrub scope is read-only but for a repair's placement switch
    if scope.purpose() == ScopePurpose::ParityScrub {
        return Err(refuse(nv_stx_errors::md::MD_SCOPE_VIOLATION));
    }
    Ok(())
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
    Ok(owned_entry_keyed(txn, record, lock).await?.map(|(_, e)| e))
}

/// [`owned_entry`] with the grouped entry's key (S4.3 slice 2 writes the entry back under it; S4.12b R1a's repair too).
pub(super) async fn owned_entry_keyed<T: GuardedTxn>(
    txn: &mut T,
    record: RecordId,
    lock: bool,
) -> Result<Option<(RecordDirectoryKey, Versioned<RecordDirectoryEntry>)>, NvStxError> {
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
    let row = if lock {
        txn.get_for_update::<RecordDirectoryEntry>(&entry).await?
    } else {
        txn.get::<RecordDirectoryEntry>(&entry).await?
    };
    Ok(row.map(|r| (entry, r)))
}

/// S1.19 B5-11 (SEAM-04 §3.19 step 3, XO ruling option (a) of 16 November 2026): `true` when the RecordDirectory entry
/// of `record` (the torn record's unverified ID) has a placement in `segment` of `allocation` at or past `cut`, the
/// offset the start scan found torn. Such a tail is corruption, never an incomplete write: the caller alarms and keeps
/// the bytes. Any row counts, live or retired (fail safe: a kept tail costs space, a cut one loses an answered record).
///
/// # Errors
/// The metadata read's.
pub async fn torn_tail_referenced<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    record: RecordId,
    allocation: [u8; 16],
    segment: [u8; 16],
    cut: u64,
) -> Result<bool, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let found = owned_entry_keyed(&mut txn, record, false).await;
    let _ = txn.rollback().await;
    Ok(found?.is_some_and(|(_, row)| {
        row.record
            .placements
            .iter()
            .any(|p| match decode_locator(&p.locator) {
                Ok(l) => {
                    l.allocation_id == allocation && l.segment_id == segment && l.offset >= cut
                }
                // a locator that does not decode cannot be ruled out: referenced
                Err(_) => true,
            })
    }))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// SEAM-24 §3.12 (S4.18): how far below a backup barrier's PD time the reclaim floor sits. A retirement is stamped with
/// this node's wall clock (`retiring_since_ts`, [`flip`]) and a barrier `T` is a PD TSO, two clock domains, so the
/// floor is `tso_ms(T) − margin`, never `+`: a record retired up to this long before `T` by a clock that runs behind
/// PD's is still kept. 5 minutes, the cluster's default maximum clock skew (`DEFAULT_MAX_CLOCK_SKEW_S`). The cost of a
/// wide margin is small: only records retired in the margin before `T` wait for the ticket to close. The stamp is not
/// minted from the TSO instead: the retiring transaction's start TSO precedes its commit, so it is not an upper bound
/// on when the record became unreachable to a reader at `T`, and the reclamation delay compares the stamp with this
/// node's clock.
pub const RECLAIM_FLOOR_SKEW_MARGIN_MS: u64 = 5 * 60 * 1_000;

/// Where a pass takes its reclaim floor from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FloorSource {
    /// The product: [`read_reclaim_floor`] in the pass's own transaction.
    Read,
    /// A floor the caller states (the tests).
    #[cfg_attr(not(test), allow(dead_code))] // stated by the tests only
    Given(Option<u64>),
}

/// SEAM-24 §3.12 (S4.18): the namespace's backup reclaim floor, read in `txn`, the pass's own transaction, so a plan and
/// its apply each read their own and never carry one across (SEAM-05 INV-IO-33).
///
/// The rows that pin (the SEAM-05 owner's rule F4, 17 November 2026), over every BackupState `0xB0` kind `0x03` row of
/// the namespace (one per policy):
/// - its open ticket, Full or Incremental, at the ticket's barrier `T`;
/// - its accepted barrier only while an incremental chain can read from it: an open ticket that is not Full builds on
///   its `prev` and pins `prev`'s barrier too. v1 stores Full tickets only (the body refuses another kind), so there is
///   no incremental chain and an accepted barrier does not pin: the next Full takes its own snapshot.
///
/// The floor is the least `tso_ms(T) − RECLAIM_FLOOR_SKEW_MARGIN_MS` over the pins; `None` with no pin (no BackupState
/// row, or none with an open ticket).
///
/// # Errors
/// The read's (a failed or timed-out scan, a row that does not decode); and, while a ticket pins, `ERR_INTERNAL` when
/// this node's clock `now_ms` is behind the transaction's TSO by more than the margin, so its retirement stamps cannot
/// be compared with `T`. Either way the caller reclaims nothing this pass, never treating the error as no floor.
// SEAM-24 INV-BAK-05: the rows that pin are every open ticket and an accepted barrier only under an incremental chain
async fn read_reclaim_floor<T: GuardedTxn>(
    txn: &mut T,
    now_ms: u64,
) -> Result<Option<u64>, NvStxError> {
    let pin_at = |ts: u64| tso_ms(ts).saturating_sub(RECLAIM_FLOOR_SKEW_MARGIN_MS);
    let mut floor: Option<u64> = None;
    let mut range = ScopedRange::<BackupState>::lead_byte(BACKUP_KIND_STATE);
    loop {
        let page = txn.scan(&range, MAX_SCAN_READ).await?;
        let full = page.len() >= usize::try_from(MAX_SCAN_READ).unwrap_or(usize::MAX);
        let last = page.last().map(|(k, _)| *k);
        for (_, row) in page {
            let Some(open) = row.record.open else {
                continue;
            };
            // a ticket with no barrier (the body refuses one) pins everything: 0
            let mut pins = vec![open.barrier.as_ref().map_or(0, |b| b.barrier_ts)];
            if open.kind != KIND_FULL {
                pins.push(
                    open.prev
                        .as_ref()
                        .and_then(|p| p.barrier.as_ref())
                        .map_or(0, |b| b.barrier_ts),
                );
            }
            for ts in pins {
                let at = pin_at(ts);
                floor = Some(floor.map_or(at, |f| f.min(at)));
            }
        }
        match last {
            Some(k) if full => {
                range = ScopedRange::<BackupState>::lead_byte(BACKUP_KIND_STATE).after(k);
            }
            _ => break,
        }
    }
    let pd_ms = tso_ms(txn.start_ts());
    if floor.is_some() && now_ms.saturating_add(RECLAIM_FLOOR_SKEW_MARGIN_MS) < pd_ms {
        tracing::warn!(
            now_ms,
            pd_ms,
            margin_ms = RECLAIM_FLOOR_SKEW_MARGIN_MS,
            origin = ORIGIN,
            "io.reclaim: this node's clock is behind the TSO by more than the reclaim floor's margin; nothing is reclaimed"
        );
        return Err(refuse(err::ERR_INTERNAL));
    }
    Ok(floor)
}

/// The pass's floor from `source`, in `txn`. A ParityScrub scope applies nothing (`refuse_scrub`) and its gate admits
/// no `0xB0` read, so it reads none and takes the least floor, `Some(0)`, which also stops compaction and moved copies.
async fn pass_floor<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    source: FloorSource,
    now_ms: u64,
) -> Result<Option<u64>, NvStxError> {
    match source {
        FloorSource::Given(f) => Ok(f),
        FloorSource::Read if scope.purpose() == ScopePurpose::ParityScrub => Ok(Some(0)),
        FloorSource::Read => read_reclaim_floor(txn, now_ms).await.inspect_err(|e| {
            // SEAM-24 INV-BAK-05: a floor that cannot be read is never no floor: this pass reclaims nothing
            tracing::warn!(
                code = %e.code(),
                origin = ORIGIN,
                "io.reclaim: the backup reclaim floor could not be read; nothing is reclaimed this pass"
            );
        }),
    }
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

/// The first half of the reachability recheck (SEAM-05 INV-IO-33), in `txn`, on the bucket's state now:
/// - unversioned: the head names another generation;
/// - Suspended (S4.6 slice 2): the head names it neither as current nor as its null version, and the version is a
///   `null` one (a Suspended publication or `null` marker replaced it); a Versioned version stays noncurrent;
/// - Enabled, or any other state: never (every version stays readable by its versionId).
async fn out_of_head<T: GuardedTxn>(txn: &mut T, s: &Superseded) -> Result<bool, NvStxError> {
    let suspended = match txn
        .get::<BucketRecord>(&BucketRecordKey { bucket: s.bucket })
        .await?
    {
        Some(b) if b.record.versioning == Versioning::Unversioned as i32 => false,
        Some(b) if b.record.versioning == Versioning::Suspended as i32 => true,
        _ => return Ok(false),
    };
    let head = txn
        .get::<ObjectHead>(&ObjectHeadKey {
            bucket: s.bucket,
            key: s.key.clone(),
        })
        .await?;
    let g = s.generation.as_bytes().as_slice();
    if !suspended {
        return Ok(!head.is_some_and(|h| h.record.current == g));
    }
    if head.is_some_and(|h| h.record.current == g || h.record.null_version == g) {
        return Ok(false);
    }
    let version = txn
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket: s.bucket,
            key: s.key.clone(),
            generation: s.generation,
        })
        .await?;
    Ok(version.is_some_and(|v| v.record.public_version == PublicVersionKind::Null as i32))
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
    // SEAM-05 INV-IO-33: (S4.6 Object Lock slice 1, SEAM-03 R5 condition 3, INV-MD-44/45; nv-stx's SEAM-05 shape) a
    // version whose row, read for update here, still carries lock state (field 64) is never retired by CP-017, which
    // has no provider to read it: still reachable, and the handoff is consumed. The destructive gates keep a held
    // version from being displaced; this is their backstop
    if !v.record.provider_attachment.is_empty() {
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
    // S3.5 slice 2: and so does a superseded derived version's lineage row (a supersede itself removes neither: the
    // version and its row leave together here)
    super::delete::delete_lineage_in(txn, s.bucket, &s.key, s.generation, &v.record)?;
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
        // SEAM-05 INV-IO-33: (S4.6 Object Lock slice 1, R5 condition 3, INV-MD-44/45) a version whose row still carries
        // lock state (field 64) is never retired here: still reachable, nothing retired (the gates' backstop)
        (_, Some(v)) if !v.record.provider_attachment.is_empty() => None,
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

/// The records of one manifest by the write that staged them (S4.12 B1): a whole PUT's leaves are one group, and each
/// part of an ASSEMBLY is its own (a part is coded or copied on its own, so a stripe never spans two groups).
#[derive(Debug, Default)]
struct RecordGroups {
    /// The leaves of the manifest's own leaf pages (a whole PUT).
    whole: Vec<RecordId>,
    /// Each part's records, in ASSEMBLY order.
    parts: Vec<Vec<RecordId>>,
}

impl RecordGroups {
    /// Every non-empty group, the whole PUT's first.
    fn groups(&self) -> impl Iterator<Item = &[RecordId]> {
        core::iter::once(self.whole.as_slice())
            .chain(self.parts.iter().map(Vec::as_slice))
            .filter(|g| !g.is_empty())
    }

    /// Every record of every group, sorted and deduplicated.
    fn all(self) -> Vec<RecordId> {
        let mut out = self.whole;
        out.extend(self.parts.into_iter().flatten());
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Every record the manifest of `root` names, from every page of it: a multi-page manifest (an interior root,
/// `page_count` > 1) is walked depth-first by the descent GET uses ([`Descent`], SEAM-04 §3.13), unfiltered. Each
/// level-0 page gives its leaves, or each part root's leaves for an ASSEMBLY page. Every page is checked against its
/// parent's digest before it is interpreted (SEAM-04 INV-PF-33). `None` for a form this basic reclamation does not
/// walk (another page format, a part whose own root is not a leaf page) or a page that is no longer there: nothing is
/// retired. A page that fails its checks, or a root that disagrees with `page_count`, is `ERR_INTERNAL`. S4.12 B1: the
/// records come back in their [`RecordGroups`].
async fn manifest_groups<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    root: &ManifestRootRef,
) -> Result<Option<RecordGroups>, NvStxError> {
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
    let mut out = RecordGroups::default();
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
    Ok(Some(out))
}

/// Appends the records of one level-0 page: its leaves to the whole PUT's group, or for an ASSEMBLY page each part
/// root's leaves as that part's group (each part root checked by `verify_part` against its entry). `false` when a
/// part's root is missing or is not a leaf page.
async fn level0_records<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    page: &ManifestPageV1,
    out: &mut RecordGroups,
) -> Result<bool, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    match (&page.entries, page.assembly) {
        (Entries::Leaf(leaves), false) => {
            for l in leaves {
                out.whole
                    .push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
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
                // q79 C7: a part over 16 records is walked from its Interior root to its leaf pages
                let mut records = Vec::new();
                if !part_leaf_records(txn, obj, pm, part_page, &mut records).await? {
                    return Ok(false);
                }
                out.parts.push(records);
            }
        }
        _ => return Err(bad()),
    }
    Ok(true)
}

/// q79 C7: part roots whose leaf pages could not be read or checked (a missing page, or one its root entry's digest
/// does not name): nothing of the part was retired, and the handoff stays for a later pass (nv-stx's ruling Q2/Q3).
pub static PART_LEAVES_UNREADABLE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// q79 C7 (nv-stx's SEAM-05 ruling, 13 November 2026, Q3: walk the root, never carry the list): appends the records of
/// the part manifest `manifest` whose root page `root` was already checked (against its ASSEMBLY entry, or as its
/// staged root): a root leaf page's own leaves, or, for an Interior root at level 1 (one level only), every leaf page's,
/// each checked by `verify_child` against the root's entry before it is read. `false` when a leaf page is missing or
/// fails its check: nothing is appended (the caller retires nothing of the part), and it is counted
/// ([`PART_LEAVES_UNREADABLE`]). Any other root form is `ERR_INTERNAL`.
async fn part_leaf_records<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    manifest: ManifestId,
    root: ManifestPageV1,
    out: &mut Vec<RecordId>,
) -> Result<bool, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    let leaves = match &root.entries {
        Entries::Leaf(leaves) if !root.assembly => {
            for l in leaves {
                out.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
            }
            return Ok(true);
        }
        Entries::Interior(es) if root.page_level == 1 && !root.assembly => es.len(),
        _ => return Err(bad()),
    };
    let unreadable = |page: u32| {
        PART_LEAVES_UNREADABLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        tracing::warn!(
            origin = ORIGIN,
            manifest = ?manifest.as_bytes(),
            page,
            "io.reclaim: a part's leaf page is missing or not the one its root names; nothing of the part retired"
        );
        Ok(false)
    };
    let pages = u32::try_from(leaves)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(bad)?;
    let mut walk = Descent::new(root, pages, None).map_err(|_| bad())?;
    let mut found = Vec::new();
    loop {
        if let Some(level0) = walk.take_level0() {
            let Entries::Leaf(leaves) = &level0.entries else {
                return Err(bad());
            };
            for l in leaves {
                found.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
            }
        }
        match walk.next().map_err(|_| bad())? {
            Next::Done => break,
            Next::Fetch(child) => {
                let Some(bytes) = txn
                    .get::<ManifestPageBody>(&obj.page(manifest, child))
                    .await?
                else {
                    return unreadable(child);
                };
                if walk
                    .child(bytes.record.as_bytes(), AuthTagPolicy::Absent, &sha256)
                    .is_err()
                {
                    return unreadable(child);
                }
            }
        }
    }
    out.extend(found);
    Ok(true)
}

/// The records [`retire`] flips for the version of `root`: its manifest's ([`manifest_groups`]) and, S4.12 M3 (cargo
/// feature `ec-provisional`), the parity members of its stripes (`stripe_parity`), which no manifest names, with the
/// stripes found ([`StripeRows`]). S4.12 B1: each part of a multipart object is its own group, so an object whose parts
/// mix copies and coded parts frees every coded part's parity. `None` as [`manifest_groups`].
async fn version_records<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    root: &ManifestRootRef,
) -> Result<Option<(Vec<RecordId>, StripeRows)>, NvStxError> {
    let Some(groups) = manifest_groups(txn, obj, root).await? else {
        return Ok(None);
    };
    // S4.12b A2: a chunked PUT's version is an ASSEMBLY over its chunks, one group each, and a stripe of a `k` that does
    // not divide 16 spans two chunks; the version owns every stripe whose data members are all its records, so each
    // group's stripes are owned against the version's records, not the group's alone
    let owners: Vec<RecordId> = groups.groups().flatten().copied().collect();
    let mut stripes = StripeRows::default();
    for g in groups.groups() {
        stripes.extend(part_stripes(txn, obj, g, &owners).await?);
    }
    Ok(Some((stripes.with_parity(groups.all()), stripes)))
}

/// `records` (sorted), with, under the cargo feature `ec-provisional`, the parity members of the stripes they complete
/// ([`part_stripes`]), sorted and deduplicated: S4.12b A2 (review M-2), an unpublished chunked PUT's staged records
/// ([`retire_staged_chunks`], [`retire_answered_chunks`]). A chunked PUT's stripe commits its descriptor and parity rows
/// in the chunk of its last data record, after every earlier chunk, so a stripe with a descriptor has all its data
/// members staged and its parity retires with them; a stripe whose closing chunk never committed has no descriptor (its
/// parity has no row: an orphan for the sweep).
async fn with_parity<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    records: Vec<RecordId>,
) -> Result<Vec<RecordId>, NvStxError> {
    let stripes = part_stripes(txn, obj, &records, &records).await?;
    Ok(stripes.with_parity(records))
}

/// S4.12 B1: the stripes a retirement found among the records it flips (cargo feature `ec-provisional`; always empty
/// without it): the parity records each owned stripe adds, and each such stripe with every member (data `0..k`, then
/// parity), whose StripeDescriptor `0x25` row [`drop_descriptors`] deletes once every member is retired.
#[derive(Debug, Default)]
struct StripeRows {
    parity: Vec<RecordId>,
    stripes: Vec<(nv_stx_types::id::EcGroupId, Vec<RecordId>)>,
}

impl StripeRows {
    fn extend(&mut self, other: StripeRows) {
        self.parity.extend(other.parity);
        for s in other.stripes {
            if !self.stripes.iter().any(|(id, _)| *id == s.0) {
                self.stripes.push(s);
            }
        }
    }

    /// `records` with the parity records added, sorted and deduplicated.
    fn with_parity(&self, mut records: Vec<RecordId>) -> Vec<RecordId> {
        records.extend(self.parity.iter().copied());
        records.sort_unstable();
        records.dedup();
        records
    }
}

/// S4.12 B1: [`StripeRows`] of one group of records (a whole PUT's, or one part's manifest: a version's group, or an
/// aborted, replaced or unreferenced part); empty without `ec-provisional`. `owners` are the records a stripe's data
/// members must all be among for its parity to be added: the group's own, or (S4.12b A2) the whole version's, whose
/// chunk groups a stripe may span.
#[cfg_attr(not(feature = "ec-provisional"), allow(clippy::unused_async))]
async fn part_stripes<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    records: &[RecordId],
    owners: &[RecordId],
) -> Result<StripeRows, NvStxError> {
    #[cfg(feature = "ec-provisional")]
    {
        stripe_parity(txn, obj, records, owners).await
    }
    #[cfg(not(feature = "ec-provisional"))]
    {
        let _ = (txn, obj, records, owners);
        Ok(StripeRows::default())
    }
}

/// S4.12 M3: why a stripe a version's record names keeps its parity (logged at warn; never an error, nothing flipped).
#[cfg(feature = "ec-provisional")]
fn parity_kept(stripe: &[u8], why: &'static str) {
    tracing::warn!(
        stripe = ?stripe,
        why,
        origin = ORIGIN,
        "io.reclaim: an erasure-coded version's stripe does not check out; its parity records are kept"
    );
}

/// S4.12 M3 (cargo feature `ec-provisional`): the parity members of the stripes one group's `records` belong to (a
/// whole PUT's manifest records, or, S4.12 B1, one multipart part's). An erasure-coded PUT or part publishes its parity
/// as ordinary records with their own RecordDirectory `0x22` entries and RecordOwner `0x2B` intents in the object's
/// group, named by no manifest (`publication_ec`); without this, their entries stay `Protected` and the sweep never frees
/// them. A stripe is one whole PUT or one whole part, so the group's first record's entry decides: no stripe there,
/// nothing more (one row read for a plain or copied group). Otherwise every record's entry is read, and each distinct
/// stripe's StripeDescriptor `0x25` row is decoded (as the GET does, `get_ec`); its parity (members `k..k + m`) is added
/// only when the descriptor names that stripe and every data member (`0..k`) is one of `owners` (the group's own
/// records, or S4.12b A2 the whole version's: a chunked PUT's stripe may span two chunk groups). Anything else is
/// warned and its parity left as it is, except a stripe whose descriptor is gone and none of whose records here is
/// still `Protected`: [`drop_descriptors`] already finished it (a retirement run again).
#[cfg(feature = "ec-provisional")]
async fn stripe_parity<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    records: &[RecordId],
    owners: &[RecordId],
) -> Result<StripeRows, NvStxError> {
    use nv_stx_format::stripe::decode_stripe_descriptor_authenticated;
    use nv_stx_metadata::authority::StripeDescriptorKey;
    use nv_stx_metadata::records::record_directory::StripeDescriptorBody;
    use nv_stx_types::id::EcGroupId;

    let mut out = StripeRows::default();
    let Some(first) = records.first() else {
        return Ok(out);
    };
    // the stripe an entry names, and whether the entry is still Protected
    let named = |row: Option<Versioned<RecordDirectoryEntry>>| {
        row.and_then(|r| {
            let protected = held(r.record.protection_state);
            r.record.stripe.map(|s| (s.stripe_id, protected))
        })
    };
    let Some(stripe) = named(
        txn.get::<RecordDirectoryEntry>(&obj.directory(*first))
            .await?,
    ) else {
        return Ok(out);
    };
    let mut stripes = vec![stripe];
    for r in records.iter().skip(1) {
        if let Some((s, protected)) =
            named(txn.get::<RecordDirectoryEntry>(&obj.directory(*r)).await?)
        {
            match stripes.iter_mut().find(|(t, _)| *t == s) {
                Some((_, p)) => *p |= protected,
                None => stripes.push((s, protected)),
            }
        }
    }
    let ours: HashSet<[u8; 16]> = owners.iter().map(|r| *r.as_bytes()).collect();
    for (raw, protected) in &stripes {
        let Some(id) = <[u8; 16]>::try_from(raw.as_slice())
            .ok()
            .and_then(|b| EcGroupId::from_bytes(b).ok())
        else {
            parity_kept(raw, "stripe_id is not an EcGroupId");
            continue;
        };
        let Some(body) = txn
            .get::<StripeDescriptorBody>(&StripeDescriptorKey { stripe: id })
            .await?
        else {
            if *protected {
                parity_kept(raw, "no StripeDescriptor row");
            } else {
                tracing::debug!(
                    stripe = ?raw,
                    origin = ORIGIN,
                    "io.reclaim: a retired stripe's descriptor is already dropped"
                );
            }
            continue;
        };
        // S4.12b C2b-2: a sealed stripe's descriptor is v2 (tagged). Reclamation reads it as it reads a raw stripe's v1:
        // from the metadata row this namespace's own publication wrote, freeing parity only when every data member is
        // one of this group's records (below); the tag guards the read path, which hands out bytes
        let Ok((d, _tag)) = decode_stripe_descriptor_authenticated(body.record.as_bytes()) else {
            parity_kept(raw, "the descriptor does not decode");
            continue;
        };
        if d.stripe_id != *id.as_bytes() {
            parity_kept(raw, "the descriptor names another stripe");
            continue;
        }
        let k = usize::from(d.k);
        let (Some(data), Some(members)) = (d.members.get(..k), d.members.get(k..)) else {
            parity_kept(raw, "the descriptor has fewer than k members");
            continue;
        };
        // SEAM-05 INV-IO-33: a parity record is retired only with the version or part that provably owns its stripe:
        // every data member is one of this group's records
        if !data.iter().all(|m| ours.contains(&m.record_id)) {
            parity_kept(raw, "a data member is not one of the version's records");
            continue;
        }
        let Ok(all) = data
            .iter()
            .chain(members)
            .map(|m| RecordId::from_bytes(m.record_id))
            .collect::<Result<Vec<_>, _>>()
        else {
            parity_kept(raw, "a member is not a RecordId");
            continue;
        };
        out.parity.extend(all.iter().skip(k).copied());
        out.stripes.push((id, all));
    }
    Ok(out)
}

/// Stripes whose StripeDescriptor `0x25` row one [`drop_descriptors`] transaction deletes, at most.
#[cfg(feature = "ec-provisional")]
const STRIPES_PER_TXN: usize = 32;

/// S4.12 B1 (plan review M-2): deletes the StripeDescriptor `0x25` row of each of `stripes` (from [`StripeRows`]) once
/// every member's RecordDirectory row is retired: in batches of [`STRIPES_PER_TXN`], each its own transaction that runs
/// `check` first (the retirement's own reachability recheck, SEAM-05 INV-IO-33), then reads every member's row locked
/// and deletes the descriptor only when none is still `Protected` (an absent row counts as retired). A stripe with a
/// member still `Protected` keeps its descriptor, so its parity stays findable and every remaining member rebuildable.
/// Run only after the retirement's flips, so a crash between them leaves the descriptor for the next pass, which finds
/// the parity through it again. Returns the rows deleted.
///
/// The SEAM-05 owner's conditions (nv-stx, on #2501): (1) the row drops only with the version that owns the stripe:
/// `check` is the same recheck the flips ran, and [`out_of_head`] never holds in a versioning-Enabled bucket, nor for a
/// Suspended bucket's non-null version, so a versioned overwrite (its old version noncurrent and readable) reaches no
/// delete here; an upload's parts are retired only when no live completion references them ([`referenced_parts`]: in
/// a versioned bucket while the completion's version row exists). (2) No reader resolves this row at the current
/// timestamp: the GET reads it once, at planning, in its own snapshot (`get_ec::read_stripe`), so a GET pinned before
/// this delete commits still rebuilds. (3) A crash between the flips and this delete is swept by the handoff's replay:
/// [`consume_handoffs`] advances its cursor only past a handoff whose retire returned, and RecordDirectory rows are
/// never deleted, so the replayed retire finds the stripe through them again (`stripe_parity`) and deletes the row.
#[cfg(feature = "ec-provisional")]
async fn drop_descriptors<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    stripes: &[(nv_stx_types::id::EcGroupId, Vec<RecordId>)],
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
    check: Recheck<'_>,
) -> Result<usize, NvStxError> {
    use nv_stx_metadata::authority::StripeDescriptorKey;
    use nv_stx_metadata::records::record_directory::StripeDescriptorBody;

    let mut dropped = 0usize;
    for batch in stripes.chunks(STRIPES_PER_TXN) {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let step = async {
            if !check.holds(&mut txn).await? {
                return Ok(None);
            }
            let mut n = 0usize;
            'stripe: for (id, members) in batch {
                for r in members {
                    let row = txn
                        .get_for_update::<RecordDirectoryEntry>(&check.obj().directory(*r))
                        .await?;
                    if row.is_some_and(|row| held(row.record.protection_state)) {
                        continue 'stripe;
                    }
                }
                let key = StripeDescriptorKey { stripe: *id };
                if txn
                    .get_for_update::<StripeDescriptorBody>(&key)
                    .await?
                    .is_none()
                {
                    continue;
                }
                txn.delete::<StripeDescriptorBody>(&key)?;
                n += 1;
            }
            Ok::<_, NvStxError>(Some(n))
        }
        .await;
        let n = match step {
            Ok(Some(n)) if n > 0 => n,
            Ok(Some(_)) => {
                let _ = txn.rollback().await;
                continue;
            }
            Ok(None) => {
                let _ = txn.rollback().await;
                return Ok(dropped);
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let id = match mint() {
            Ok(id) => id,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        commit_placed(txn, MarkerPut::object, check.marker(id)).await?;
        dropped += n;
    }
    if dropped > 0 {
        tracing::info!(
            rows = dropped,
            origin = ORIGIN,
            "io.reclaim: retired stripes' descriptors are dropped"
        );
    }
    Ok(dropped)
}

/// [`drop_descriptors`] when `ec-provisional` is on; nothing otherwise (no stripe is ever found without it).
async fn drop_stripes<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    stripes: &StripeRows,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
    check: Recheck<'_>,
) -> Result<usize, NvStxError> {
    if stripes.stripes.is_empty() {
        return Ok(0);
    }
    #[cfg(feature = "ec-provisional")]
    {
        drop_descriptors(md, scope, &stripes.stripes, mint, check).await
    }
    #[cfg(not(feature = "ec-provisional"))]
    {
        let _ = (md, scope, mint, check);
        Ok(0)
    }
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
    refuse_scrub(scope)?;
    let t0 = std::time::Instant::now();
    if let Some(dropped) = drop_inline(md, scope, s, &mut mint).await? {
        tracing::debug!(target: STEP, step = "retire-inline", inline_us = us_since(t0), rows = dropped, "io.reclaim: step");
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
                version_records(&mut txn, obj, &root).await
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
    let (records, stripes) = records;
    // the inline check's transaction plus the read transaction (reachability, manifest pages)
    let read_us = us_since(t0);
    let t1 = std::time::Instant::now();
    let flipped = flip(md, scope, &records, now_ms, &mut mint, Recheck::Version(s)).await?;
    // S4.12 B1 (review M-2): the retired stripes' descriptors, after their members' flips
    drop_stripes(md, scope, &stripes, &mut mint, Recheck::Version(s)).await?;
    tracing::debug!(
        target: STEP,
        step = "retire",
        read_us,
        flip_us = us_since(t1),
        flip_txns = records.len().div_ceil(ROWS_PER_TXN),
        records = records.len(),
        rows = flipped,
        "io.reclaim: step"
    );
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
    /// q87 MP2c: the upload still passes its gate's check (`Reclaimed`, or `Completed` as planned).
    Upload(&'a AbortedUpload, UploadCheck<'a>),
    /// (PR-2) No version of the chunked PUT's generation exists, read locked, so a version commit of that generation
    /// conflicts with the flip instead of publishing over `Retiring` rows.
    Staged(&'a StagedChunks),
    /// (q79 C3b, lane nv-stx's ruling, condition 3) The answered chunked PUT's own marker reads `Abandoned` and no
    /// version of its generation exists, both read locked in the flip's own transaction: a marker that is absent or
    /// `Committed`, or a version, retires nothing.
    Answered(&'a StagedChunks, CommitId),
    /// q79 C7: no part row of the upload names the part's manifest, or the upload is aborted, reclaimed or gone; the
    /// upload and the part row read locked, so a part commit naming the manifest conflicts with the flip.
    PartPages(&'a PartStagedPages),
    /// q79 C8a: as `PartPages`, for the manifest a re-upload's part row replaced.
    PartReplaced(&'a PartReplaced),
    /// q79 C8b (lane nv-stx's SEAM-05 ruling, 13 November 2026): an answered part's own marker is terminal (Abandoned,
    /// or Committed for this part's object), read locked, and nothing names its manifest ([`part_names_manifest`]'s
    /// predicate: Free, so neither Named nor Held), in the flip's own transaction.
    AnsweredPart(&'a PartStagedPages, CommitId),
}

impl<'a> Recheck<'a> {
    /// The object whose group holds the batch's directory entries (D37 K2).
    fn obj(self) -> Obj<'a> {
        match self {
            Self::Version(s) => Obj {
                bucket: s.bucket,
                key: &s.key,
            },
            Self::Upload(u, _) => Obj {
                bucket: u.bucket,
                key: &u.key,
            },
            Self::Staged(c) | Self::Answered(c, _) => Obj {
                bucket: c.bucket,
                key: &c.key,
            },
            Self::PartPages(p) | Self::AnsweredPart(p, _) => Obj {
                bucket: p.bucket,
                key: &p.key,
            },
            Self::PartReplaced(p) => Obj {
                bucket: p.bucket,
                key: &p.key,
            },
        }
    }

    async fn holds<T: GuardedTxn>(self, txn: &mut T) -> Result<bool, NvStxError> {
        match self {
            Self::Version(s) => Ok(unreachable_root(txn, s).await?.is_some()),
            Self::Upload(u, check) => Ok(upload_of(txn, u, true)
                .await?
                .is_some_and(|r| check.holds_for(&r.record))),
            Self::Staged(c) => no_version(txn, c).await,
            Self::Answered(c, commit) => {
                let marker = txn
                    .get_for_update::<PublicationMarker>(&PublicationMarkerKey::Object {
                        bucket: c.bucket,
                        key: c.key.clone(),
                        commit,
                    })
                    .await?;
                if !marker.is_some_and(|m| m.record.outcome == MarkerOutcome::Abandoned as i32) {
                    return Ok(false);
                }
                no_version(txn, c).await
            }
            Self::PartPages(p) => Ok(part_names_manifest(txn, p.at()).await? == PartRef::Free),
            Self::PartReplaced(p) => Ok(part_names_manifest(txn, p.at()).await? == PartRef::Free),
            Self::AnsweredPart(p, commit) => Ok(answered_part_settled(txn, p, commit).await?
                && part_names_manifest(txn, p.at()).await? == PartRef::Free),
        }
    }

    fn marker(self, commit_id: CommitId) -> PublicationMarker {
        match self {
            Self::Version(s) => marker(s, commit_id),
            Self::Upload(u, _) => upload_marker(u, commit_id),
            Self::Staged(c) | Self::Answered(c, _) => PublicationMarker {
                commit_id: commit_id.as_bytes().to_vec(),
                outcome: MarkerOutcome::Committed as i32,
                bucket_id: c.bucket.as_bytes().to_vec(),
                key: c.key.as_bytes().to_vec(),
                generation: c.generation.as_bytes().to_vec(),
                expires_after_ns: 0,
            },
            Self::PartPages(p) | Self::AnsweredPart(p, _) => PublicationMarker {
                commit_id: commit_id.as_bytes().to_vec(),
                outcome: MarkerOutcome::Committed as i32,
                bucket_id: p.bucket.as_bytes().to_vec(),
                key: p.key.as_bytes().to_vec(),
                generation: p.generation.as_bytes().to_vec(),
                expires_after_ns: 0,
            },
            Self::PartReplaced(p) => PublicationMarker {
                commit_id: commit_id.as_bytes().to_vec(),
                outcome: MarkerOutcome::Committed as i32,
                bucket_id: p.bucket.as_bytes().to_vec(),
                key: p.key.as_bytes().to_vec(),
                generation: p.generation.as_bytes().to_vec(),
                expires_after_ns: 0,
            },
        }
    }
}

/// No version of the chunked PUT's generation exists, read locked (a version commit of that generation conflicts).
async fn no_version<T: GuardedTxn>(txn: &mut T, c: &StagedChunks) -> Result<bool, NvStxError> {
    Ok(txn
        .get_for_update::<ObjectVersion>(&ObjectVersionKey {
            bucket: c.bucket,
            key: c.key.clone(),
            generation: c.generation,
        })
        .await?
        .is_none())
}

/// The row writes one flip transaction may queue: SEAM-03 §3.23's 256 mutations less the marker.
const FLIP_WRITE_BUDGET: usize = MAX_MUTATIONS as usize - 1;

/// The most row writes one record's flip queues: its entry and (S4.9 slice 1) the release of its version pin.
const FLIP_WRITES_PER_RECORD: usize = 2;

/// What [`flip_one`] queued for one record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FlipOne {
    /// Row writes queued (the entry, a released pin row).
    writes: usize,
    /// Whether the entry was queued `Retiring`.
    retiring: bool,
}

/// One record of a flip, in `txn` (which ran `check` first): its RecordDirectory `0x22` entry read locked, under the
/// object's own group or (S4.9 slice 1, a record a dedup PUT reused) the owner's in the same bucket, found through the
/// record's RecordOwner `0x2B` row. A held row is turned `Retiring` only when no RecordPin `0x23` row remains (a
/// version's retire first releases its own version pin); a row still pinned is kept, written back only when this
/// retire released a pin. An absent or unheld row is left as it is.
///
/// With `pins` false (the bucket selects no deduplication, [`bucket_may_pin`]) this is the flip before slice 1: the
/// entry under the object's own group, read locked, and its `Retiring` write; no RecordOwner or RecordPin read.
async fn flip_one<T: GuardedTxn>(
    txn: &mut T,
    check: Recheck<'_>,
    record: RecordId,
    now_ms: u64,
    pins: bool,
) -> Result<FlipOne, NvStxError> {
    let obj = check.obj();
    let own = obj.directory(record);
    let (key, row) = match txn.get_for_update::<RecordDirectoryEntry>(&own).await? {
        Some(row) => (own, row),
        // SEAM-05 INV-IO-14: only a dedup PUT reuses a record, so a non-dedup bucket's entry is under its own object
        None if !pins => return Ok(FlipOne::default()),
        None => {
            // S4.9 slice 1: a reused record has no entry under the reuser's object; its owner row names the group that
            // holds it. SEAM-05 INV-IO-14: only an owner in this object's own bucket (and the scope's namespace) is
            // followed (slice 1 reuses within one bucket); any other is left as an absent row is
            let Some(owner) = txn.get::<RecordOwner>(&RecordOwnerKey { record }).await? else {
                return Ok(FlipOne::default());
            };
            let key = nv_stx_metadata::record_pins::record_entry_key(&owner.record, record)?;
            if key.bucket != obj.bucket || key.key == *obj.key {
                return Ok(FlipOne::default());
            }
            let Some(row) = txn.get_for_update::<RecordDirectoryEntry>(&key).await? else {
                return Ok(FlipOne::default());
            };
            (key, row)
        }
    };
    if !held(row.record.protection_state) {
        return Ok(FlipOne::default());
    }
    let mut entry = row.record;
    if !pins {
        // SEAM-05 INV-IO-33: nothing pins a record of a bucket created without deduplication (only a dedup PUT pins,
        // in its own bucket, and a bucket keeps its creation-time selection), so the entry lock is the whole recheck
        let retiring = RecordDirectoryEntry {
            protection_state: ProtectionState::Retiring as i32,
            retiring_since_ts: Some(now_ms),
            ..entry
        };
        txn.put_if_revision(&key, &retiring, Some(row.revision))?;
        return Ok(FlipOne {
            writes: 1,
            retiring: true,
        });
    }
    // SEAM-05 INV-IO-33: the pins are rechecked in the transaction that retires, under the entry lock just taken: the
    // bounded RecordPin read is the proof that nothing holds the record, and `pin_count_hint` only fast-paths "keep"
    // (SEAM-03 L808/L819). A failed pin read fails the retire, so the record is kept, never retired
    let (released, pinned) = match check {
        Recheck::Version(s) => {
            let mine = RecordPinKey {
                record,
                kind: PinKind::Version,
                holder: *s.generation.as_bytes(),
            };
            let u = nv_stx_metadata::record_pins::unpin_record(txn, &mut entry, &mine).await?;
            (u.released, u.pinned)
        }
        _ => (
            false,
            entry.pin_count_hint > 0
                || nv_stx_metadata::record_pins::others_pinned(txn, record, &[]).await?,
        ),
    };
    let release = usize::from(released);
    if pinned {
        if !released {
            return Ok(FlipOne::default());
        }
        // SEAM-05 INV-IO-34: the release writes the entry a concurrent pin writes, so exactly one of them commits
        txn.put_if_revision(&key, &entry, Some(row.revision))?;
        return Ok(FlipOne {
            writes: release + 1,
            retiring: false,
        });
    }
    let retiring = RecordDirectoryEntry {
        protection_state: ProtectionState::Retiring as i32,
        retiring_since_ts: Some(now_ms),
        ..entry
    };
    txn.put_if_revision(&key, &retiring, Some(row.revision))?;
    Ok(FlipOne {
        writes: release + 1,
        retiring: true,
    })
}

/// Flips every held row of `records` that no pin holds to `Retiring` at `now_ms` ([`flip_one`]), at most
/// [`ROWS_PER_TXN`] records (and [`FLIP_WRITE_BUDGET`] row writes) per transaction, each of which runs `check` first and
/// commits under a fresh `CommitId` from `mint`; a record named twice is flipped once. A transaction that only
/// released pins commits too. Stops when `check` fails. Returns the rows turned `Retiring`. Whether the records may be
/// pinned is read once, in the first transaction ([`bucket_may_pin`]): a non-dedup bucket's flip reads no pin.
async fn flip<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    records: &[RecordId],
    now_ms: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
    check: Recheck<'_>,
) -> Result<usize, NvStxError> {
    let mut seen = HashSet::with_capacity(records.len());
    let records: Vec<RecordId> = records
        .iter()
        .copied()
        .filter(|r| seen.insert(*r))
        .collect();
    let mut flipped = 0usize;
    let mut next = 0usize;
    let mut may_pin: Option<bool> = None;
    while next < records.len() {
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
        let pins = match may_pin {
            Some(p) => p,
            None => {
                let p = bucket_may_pin(&mut txn, check.obj().bucket).await;
                may_pin = Some(p);
                p
            }
        };
        let per_record = if pins { FLIP_WRITES_PER_RECORD } else { 1 };
        let (mut n, mut writes, mut taken) = (0usize, 0usize, 0usize);
        while let Some(&r) = records.get(next) {
            if taken == ROWS_PER_TXN || writes + per_record > FLIP_WRITE_BUDGET {
                break;
            }
            next += 1;
            taken += 1;
            match flip_one(&mut txn, check, r, now_ms, pins).await {
                Ok(one) => {
                    writes += one.writes;
                    n += usize::from(one.retiring);
                }
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            }
        }
        if writes == 0 {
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

/// (S4.9 slice 1) Whether `bucket`'s records may hold RecordPin `0x23` rows, from one plain read of its BucketRecord
/// `0x03` in `txn`: false only for a record whose `BucketContext` selects no deduplication. Only a dedup PUT pins, in
/// its own bucket, and a bucket keeps the selection it was created with, so one read serves a whole flip. Fail-safe:
/// an absent record, one that does not read or decode, or any other selection is true (the flip reads the pins).
async fn bucket_may_pin<T: GuardedTxn>(txn: &mut T, bucket: BucketId) -> bool {
    match txn.get::<BucketRecord>(&BucketRecordKey { bucket }).await {
        Ok(Some(b)) => match b.record.bucket_context() {
            Ok(c) => !matches!(c.deduplication, nv_stx_types::profile::Selection::None),
            Err(e) => {
                tracing::warn!(
                    origin = ORIGIN,
                    code = e.code(),
                    "io.reclaim: a bucket context that does not decode; the retire reads the record pins"
                );
                true
            }
        },
        Ok(None) => true,
        Err(e) => {
            tracing::warn!(
                origin = ORIGIN,
                code = %e.code(),
                "io.reclaim: the bucket record read failed; the retire reads the record pins"
            );
            true
        }
    }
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
    // q79 C7: a part over 16 records is walked from its Interior root to its leaf pages; a leaf that does not read
    // back retires nothing of it (the item stays for a later pass)
    let mut out = Vec::new();
    if !part_leaf_records(txn, obj, manifest, decoded, &mut out).await? {
        return Err(bad());
    }
    Ok(out)
}

/// q87 MP2c (design v2 §3.5): what the transaction that flips a batch of an upload's part records rechecks first.
#[derive(Clone, Copy)]
pub(crate) enum UploadCheck<'a> {
    /// The upload is `Reclaimed` (final: a late Complete meeting it commits an `Abandoned` marker, never a version).
    Reclaimed,
    /// The upload is still `Completed` with this `completed_ts`, holds nothing, and records exactly these completions
    /// (by generation, in order): the referenced set the batch was planned against is still the upload's.
    Completed {
        completed_ts: u64,
        generations: &'a [Vec<u8>],
    },
}

impl UploadCheck<'_> {
    fn holds_for(self, r: &MultipartUpload) -> bool {
        match self {
            Self::Reclaimed => r.state == UploadState::Reclaimed as i32,
            Self::Completed {
                completed_ts,
                generations,
            } => {
                r.state == UploadState::Completed as i32
                    && r.completed_ts == completed_ts
                    && r.holds.is_empty()
                    && r.completions.len() == generations.len()
                    && r.completions
                        .iter()
                        .zip(generations)
                        .all(|(c, g)| c.generation == *g)
            }
        }
    }
}

/// The upload of `u` under its key (another key's upload under the same ID is not this one), read for update with
/// `lock`.
async fn upload_of<T: GuardedTxn>(
    txn: &mut T,
    u: &AbortedUpload,
    lock: bool,
) -> Result<Option<Versioned<MultipartUpload>>, NvStxError> {
    let k = MultipartUploadKey {
        bucket: u.bucket,
        upload: u.upload,
    };
    let row = if lock {
        txn.get_for_update::<MultipartUpload>(&k).await?
    } else {
        txn.get::<MultipartUpload>(&k).await?
    };
    Ok(row.filter(|r| r.record.key == u.key.as_bytes()))
}

/// The publication marker a gate transaction on `u` commits under (in the upload object's group, D37 K1).
fn upload_marker(u: &AbortedUpload, commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: u.bucket.as_bytes().to_vec(),
        key: u.key.as_bytes().to_vec(),
        generation: u.generation.as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

/// Commits `txn` when `step` wrote and answered `true`, under a fresh marker of `u`; rolls back otherwise.
async fn commit_upload_step<T: GuardedTxn>(
    txn: T,
    u: &AbortedUpload,
    step: Result<bool, NvStxError>,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<bool, NvStxError> {
    match step {
        Ok(true) => {}
        Ok(false) => {
            let _ = txn.rollback().await;
            return Ok(false);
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
    commit_placed(txn, MarkerPut::object, upload_marker(u, id)).await?;
    Ok(true)
}

/// q87 MP2 question 2 (the XO's ruling): stamps the upload of `u`, still in `state` (`Aborted` or `Completed`) and not
/// yet stamped, with `abort_ts` or `completed_ts`. The stamp is the start TSO of this transaction, which began after
/// the gate's read that saw `state`, so it is later than the commit of the transition into `state`: an upper bound of
/// that commit TSO, which is all the gate needs. `false` when the upload changed (the gate re-reads).
async fn stamp<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    state: UploadState,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<bool, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let ts = txn.start_ts();
    let step = async {
        if ts == 0 {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let Some(row) = upload_of(&mut txn, u, true).await? else {
            return Ok(false);
        };
        let mut r = row.record;
        if r.state != state as i32 {
            return Ok(false);
        }
        let slot = match state {
            UploadState::Aborted => &mut r.abort_ts,
            UploadState::Completed => &mut r.completed_ts,
            _ => return Ok(false),
        };
        if *slot != 0 {
            return Ok(false);
        }
        *slot = ts;
        txn.put_if_revision(
            &MultipartUploadKey {
                bucket: u.bucket,
                upload: u.upload,
            },
            &r,
            Some(row.revision),
        )?;
        Ok(true)
    }
    .await;
    commit_upload_step(txn, u, step, mint).await
}

/// Design v2 §3.5 step 3: the CAS `Aborted → Reclaimed` of the upload of `u`, in its own transaction that re-reads it:
/// still `Aborted` with `abort_ts`, not overridden, and holding nothing. `false` when it is not (the gate re-reads).
async fn to_reclaimed<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    abort_ts: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<bool, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let step = async {
        let Some(row) = upload_of(&mut txn, u, true).await? else {
            return Ok(false);
        };
        let r = &row.record;
        if r.state != UploadState::Aborted as i32 || r.abort_ts != abort_ts || !r.holds.is_empty() {
            return Ok(false);
        }
        let reclaimed = MultipartUpload {
            state: UploadState::Reclaimed as i32,
            ..r.clone()
        };
        txn.put_if_revision(
            &MultipartUploadKey {
                bucket: u.bucket,
                upload: u.upload,
            },
            &reclaimed,
            Some(row.revision),
        )?;
        Ok(true)
    }
    .await;
    commit_upload_step(txn, u, step, mint).await
}

/// The part manifests an ASSEMBLY manifest of `root` lists, from every level-0 page (walked as [`manifest_groups`]
/// walks, each page checked against its parent first, SEAM-04 INV-PF-33). `None` for a form that is not an ASSEMBLY
/// of this page format, or a page no longer there.
async fn assembly_parts<T: GuardedTxn>(
    txn: &mut T,
    obj: Obj<'_>,
    root: &ManifestRootRef,
) -> Result<Option<Vec<[u8; 16]>>, NvStxError> {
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
    let mut walk = Descent::new(page, root.page_count, None).map_err(|_| bad())?;
    let mut out = Vec::new();
    loop {
        if let Some(level0) = walk.take_level0() {
            let (Entries::Part(parts), true) = (&level0.entries, level0.assembly) else {
                return Ok(None);
            };
            out.extend(parts.iter().map(|p| p.part_manifest_id));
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
    Ok(Some(out))
}

/// Design v2 §3.5 (H2) with the MP2a review's liveness: the part manifests the live completions of the `Completed`
/// upload `r` of `u` reference. A completion is live in an unversioned bucket while it is the key's head (an
/// overwritten version's row stays there, unreachable, as [`unreachable_root`] reads it), and in any other bucket while
/// its version row exists (a noncurrent version still reads its parts). `None` when a live completion's ASSEMBLY cannot
/// be read: the gate reclaims nothing.
async fn referenced_parts<T: GuardedTxn>(
    txn: &mut T,
    u: &AbortedUpload,
    r: &MultipartUpload,
) -> Result<Option<BTreeSet<[u8; 16]>>, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    let Some(b) = txn
        .get::<BucketRecord>(&BucketRecordKey { bucket: u.bucket })
        .await?
    else {
        return Ok(None);
    };
    let unversioned = b.record.versioning == Versioning::Unversioned as i32;
    let head = if unversioned {
        txn.get::<ObjectHead>(&ObjectHeadKey {
            bucket: u.bucket,
            key: u.key.clone(),
        })
        .await?
        .map(|h| h.record.current)
    } else {
        None
    };
    let obj = Obj {
        bucket: u.bucket,
        key: &u.key,
    };
    let mut keep = BTreeSet::new();
    for c in &r.completions {
        if unversioned && head.as_deref() != Some(c.generation.as_slice()) {
            continue;
        }
        let g: [u8; 16] = c.generation.as_slice().try_into().map_err(|_| bad())?;
        let generation = InternalGenerationId::from_bytes(g).map_err(|_| bad())?;
        let Some(v) = txn
            .get::<ObjectVersion>(&ObjectVersionKey {
                bucket: u.bucket,
                key: u.key.clone(),
                generation,
            })
            .await?
        else {
            continue;
        };
        let Some(root) = v.record.manifest_root else {
            return Ok(None);
        };
        let Some(parts) = assembly_parts(txn, obj, &root).await? else {
            return Ok(None);
        };
        keep.extend(parts);
    }
    Ok(Some(keep))
}

/// Marks `Retiring` at `now_ms` the records of every committed part of the upload of `u` whose staged manifest is not
/// in `keep`. The parts are found by reading part numbers 1..=10,000 ([`PARTS_PER_TXN`] per read transaction), each
/// read and each flip batch only while `check` holds. Returns the rows flipped.
async fn retire_upload_parts<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    check: UploadCheck<'_>,
    keep: &BTreeSet<[u8; 16]>,
    now_ms: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<usize, NvStxError> {
    let obj = Obj {
        bucket: u.bucket,
        key: &u.key,
    };
    let mut records = Vec::new();
    let mut stripes = StripeRows::default();
    let mut first = 1u16;
    while first <= MAX_PART {
        let last = first.saturating_add(PARTS_PER_TXN - 1).min(MAX_PART);
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            if !upload_of(&mut txn, u, false)
                .await?
                .is_some_and(|r| check.holds_for(&r.record))
            {
                return Ok(None);
            }
            let mut out = Vec::new();
            let mut found = StripeRows::default();
            for part in first..=last {
                let key = MultipartPartKey {
                    bucket: u.bucket,
                    upload: u.upload,
                    part,
                };
                let Some(p) = txn.get::<MultipartPart>(&key).await? else {
                    continue;
                };
                if <[u8; 16]>::try_from(p.record.staged_manifest_id.as_slice())
                    .is_ok_and(|m| keep.contains(&m))
                {
                    continue;
                }
                let part_records = part_records(&mut txn, scope, obj, &p.record).await?;
                // S4.12 B1 (review M-2): a coded part's parity, which its manifest does not name, retires with it
                found.extend(part_stripes(&mut txn, obj, &part_records, &part_records).await?);
                out.extend(part_records);
            }
            Ok::<_, NvStxError>(Some((out, found)))
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Some((r, s)) => {
                records.extend(r);
                stripes.extend(s);
            }
            None => return Ok(0),
        }
        first = last.saturating_add(1);
    }
    let records = stripes.with_parity(records);
    let flipped = flip(md, scope, &records, now_ms, mint, Recheck::Upload(u, check)).await?;
    // S4.12 B1 (review M-2): the retired parts' stripe descriptors, after their members' flips
    drop_stripes(md, scope, &stripes, mint, Recheck::Upload(u, check)).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            f.upload_id = %u.upload.to_text(),
            "io.reclaim: a closed upload's unreferenced part records are retiring"
        );
    }
    Ok(flipped)
}

/// q87 MP2c: the upload a superseded version of `s` is linked to (ObjectVersion field 23, set by every Complete since
/// MP2a), as the gate's handle; `None` for an unlinked or absent version. One read, rolled back.
async fn linked_upload<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    s: &Superseded,
) -> Result<Option<AbortedUpload>, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let v = txn
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket: s.bucket,
            key: s.key.clone(),
            generation: s.generation,
        })
        .await;
    let _ = txn.rollback().await;
    let Some(link) = v?.and_then(|v| v.record.upload_link()) else {
        return Ok(None);
    };
    let upload = UploadId::from_bytes(link).map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(Some(AbortedUpload {
        bucket: s.bucket,
        key: s.key.clone(),
        upload,
        generation: s.generation,
    }))
}

/// Gate passes: a stamp or a CAS that loses to a concurrent change re-reads the upload, at most this many times.
const GATE_PASSES: usize = 4;

/// q87 MP2c, CP-017's upload-level reclaim gate (design v2 §3.5; S6.21/S6.22 q87; SEAM-05 INV-IO-23: cleanup through
/// CP-017's rechecked path). `lwm` is the low-water mark below which every write is published or withdrawn: the local
/// window's on one node (MP2), the cluster LWM (MP3). Returns `None` while not due (the outbox cursor waits), else the
/// part rows flipped `Retiring` at `now_ms`.
/// - `Aborted`: the first pass stamps `abort_ts` ([`stamp`]); once `lwm` passes it, and with no hold, a CAS
///   `Aborted → Reclaimed` (a Complete that overrode the Abort meanwhile makes it fail), then every part retires in
///   batches, each rechecking `Reclaimed`. A `Reclaimed` upload (a crash after the CAS) resumes the batches.
/// - `Completed`: the first pass stamps `completed_ts`; once `lwm` passes it, and with no hold, every part no live
///   completion references retires ([`referenced_parts`]), each batch rechecking the upload as planned. Run again
///   whenever one of its completions stops being live (MP2a: a Complete's version is retired without its parts).
/// - A hold (a given-up acked Complete, design v2 H3), in any state, reclaims nothing until it drops. q79 C8c: each
///   hold drops once its marker is terminal ([`drop_terminal_holds`]); with none left, the part attempts recorded while
///   held retire first ([`retire_held_attempts`]), at most [`GATE_ATTEMPTS`] per pass.
/// - A `Completed` upload with no recorded completion (completed before MP2), or a live completion whose ASSEMBLY
///   cannot be read reclaims nothing. q79 C8d: `None` (not due)
///   while another storage node's window lists the bucket ([`LiveLeases::remote_pending`]). `Initiated`, `Expired` or an
///   absent upload: nothing.
///
/// # Errors
/// Store errors, an undetermined commit (every step is idempotent), and a damaged part or ASSEMBLY page
/// (`ERR_INTERNAL`).
pub async fn reclaim_upload<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    live: &LiveLeases,
    lwm: u64,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    refuse_scrub(scope)?;
    // q79 C8d (nv-stx's ruling (c)): another node may hold an answered, unpublished Complete of the upload, whose pinned
    // parts no metadata names yet: wait (`None`) before any locked read, so the gate's snapshot follows the barrier
    if live.remote_pending(scope, u.bucket).await {
        return Ok(None);
    }
    for _ in 0..GATE_PASSES {
        let row = {
            let mut txn = md
                .begin(scope, TxnOptions::publication(scope.deadline()))
                .await?;
            let row = upload_of(&mut txn, u, false).await;
            let _ = txn.rollback().await;
            row?
        };
        let Some(row) = row else {
            return Ok(Some(0));
        };
        let r = row.record;
        let state = r.upload_state().map_err(|_| refuse(err::ERR_INTERNAL))?;
        if !r.holds.is_empty() {
            // design v2 H3: a given-up acked Complete may reference any part, in any upload state. q79 C8c: a hold
            // drops only once its marker is terminal (the S6.23 DELETE withdrawal writes Abandoned and wakes this gate)
            if drop_terminal_holds(md, scope, u, &mut mint).await? {
                continue;
            }
            tracing::info!(
                origin = ORIGIN,
                f.upload_id = %u.upload.to_text(),
                "io.reclaim: a held upload's parts are kept"
            );
            return Ok(Some(0));
        }
        if !r.held_attempts.is_empty() {
            // q79 C8c: the attempts recorded while held, retired directly before the upload's own parts
            match retire_held_attempts(md, scope, u, &r.held_attempts, live, now_ms, &mut mint)
                .await?
            {
                Attempts::Done => continue,
                Attempts::Wait => return Ok(None),
                Attempts::HeldAgain => return Ok(Some(0)),
            }
        }
        let ts = match state {
            UploadState::Reclaimed => {
                let check = UploadCheck::Reclaimed;
                return retire_upload_parts(
                    md,
                    scope,
                    u,
                    check,
                    &BTreeSet::new(),
                    now_ms,
                    &mut mint,
                )
                .await
                .map(Some);
            }
            UploadState::Aborted => r.abort_ts,
            UploadState::Completed if !r.completions.is_empty() => r.completed_ts,
            _ => return Ok(Some(0)),
        };
        if ts == 0 {
            stamp(md, scope, u, state, &mut mint).await?;
            continue;
        }
        // design v2 §3.5: every write ordered before the stamp is published, withdrawn or held once `lwm` passes it
        if lwm <= ts {
            return Ok(None);
        }
        if state == UploadState::Aborted {
            if !to_reclaimed(md, scope, u, ts, &mut mint).await? {
                continue;
            }
            let check = UploadCheck::Reclaimed;
            return retire_upload_parts(md, scope, u, check, &BTreeSet::new(), now_ms, &mut mint)
                .await
                .map(Some);
        }
        let keep = {
            let mut txn = md
                .begin(scope, TxnOptions::publication(scope.deadline()))
                .await?;
            let keep = referenced_parts(&mut txn, u, &r).await;
            let _ = txn.rollback().await;
            keep?
        };
        let Some(keep) = keep else {
            tracing::warn!(
                origin = ORIGIN,
                f.upload_id = %u.upload.to_text(),
                "io.reclaim: a live completion's ASSEMBLY cannot be read; the upload's parts are kept"
            );
            return Ok(Some(0));
        };
        let generations: Vec<Vec<u8>> =
            r.completions.iter().map(|c| c.generation.clone()).collect();
        let check = UploadCheck::Completed {
            completed_ts: ts,
            generations: &generations,
        };
        return retire_upload_parts(md, scope, u, check, &keep, now_ms, &mut mint)
            .await
            .map(Some);
    }
    Ok(None)
}

/// S4.3 slice 2 (WP-D3-03 task 2, CP-017 compaction, SEAM-04 §3.18): a clean segment [`plan_pass`] found mostly dead.
/// More of its records are dead than live, and every live one is relocatable: a `Protected` row with one placement in
/// this segment and no stripe. [`apply_compaction`] copies the live ones out and switches their rows; the sweep then
/// reclaims the source once its copies there have been seen moved for the delay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactSegment {
    pub segment: SegmentRef,
    /// The live records, each with the locator its row names, in file order.
    pub live: Vec<RelocateRecord>,
    /// The segment's dead records at planning.
    pub dead: usize,
    /// S4.4 slice 1: the live records' span bytes (what a compaction copies), the CP-017 planner's cost.
    pub live_bytes: u64,
}

/// What [`plan_pass`] proposes: segments to unlink, and (with compaction on) segments to compact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepPlan {
    pub dead: Vec<DeadSegment>,
    pub compact: Vec<CompactSegment>,
    /// S4.12b R1e: the stripes this pass's scrub sample names (at most [`scrub_per_pass`] records looked up).
    pub scrub: Vec<ScrubTarget>,
    /// S4.12b R1e (XO M1): where the allocation's next pass starts its scrub sample ([`scrub_window`]).
    pub scrub_next: usize,
}

/// S4.12b R1e (XO MAJOR M1, 16 November 2026): one pass's scrub sample of an allocation's scanned `records` (file
/// order): [`scrub_per_pass`] of them from the cursor `from`, wrapping, and the cursor the next pass starts from.
/// Consecutive passes take consecutive windows, so every record is sampled within `records / scrub_per_pass` passes
/// (rounded up) while the allocation's records stay as they are.
#[must_use]
pub fn scrub_window(records: &[RecordId], from: usize) -> (Vec<RecordId>, usize) {
    let n = records.len();
    if n == 0 {
        return (Vec::new(), 0);
    }
    let start = from % n;
    let take = scrub_per_pass(n);
    let out = records
        .iter()
        .cycle()
        .skip(start)
        .take(take)
        .copied()
        .collect();
    (out, (start + take) % n)
}

/// S4.12b R1e (XO MAJOR, 16 November 2026): one erasure-coded stripe a pass saw a member of, for the host's parity
/// scrub (object-io `get::scrub_stripe`): the object its members' directory entries are grouped under, and the stripe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubTarget {
    pub bucket: nv_stx_types::id::BucketId,
    pub key: nv_stx_types::name::ObjectKey,
    pub stripe: nv_stx_types::id::EcGroupId,
}

/// S4.12b R1e: the fewest scanned records one pass looks up for its scrub sample ([`scrub_window`]); an allocation
/// of fewer is sampled whole every pass.
pub const SCRUB_RECORDS_PER_PASS: usize = 8;

/// WP-D3-04 (XO ruling of 16 November 2026, "24 h / 32"): the most records one pass samples per allocation. It stands
/// in for a scrub read budget (about 35 MB/s per allocation at 64 MiB records) until SEAM-04's scan carries record
/// lengths for a byte budget. An allocation past `SCRUB_RECORDS_MAX_PER_PASS × SCRUB_SWEEP_TARGET_S /
/// SCRUB_PASS_INTERVAL_S` records (46,080) sweeps more slowly than the target, and [`plan_pass`] warns once a sweep.
pub const SCRUB_RECORDS_MAX_PER_PASS: usize = 32;

/// WP-D3-04 (XO ruling of 16 November 2026): the period a whole sweep of an allocation's records aims to end within.
pub const SCRUB_SWEEP_TARGET_S: u64 = 86_400;

/// WP-D3-04: the interval between passes the rate is sized for: nv-stx-storage's `RECLAIM_TICK` (60 s; a storage
/// test holds the two equal). A bed that shortens its tick sweeps faster, never slower.
pub const SCRUB_PASS_INTERVAL_S: u64 = 60;

/// WP-D3-04 (capacity-based scrub rate, plan note #2793): how many of an allocation's `n` scanned records one pass
/// samples: enough for a whole sweep within [`SCRUB_SWEEP_TARGET_S`], `ceil(n × SCRUB_PASS_INTERVAL_S /
/// SCRUB_SWEEP_TARGET_S)`, at least [`SCRUB_RECORDS_PER_PASS`] and at most [`SCRUB_RECORDS_MAX_PER_PASS`], and never
/// more than `n`.
#[must_use]
pub fn scrub_per_pass(n: usize) -> usize {
    let wanted = (n as u64)
        .saturating_mul(SCRUB_PASS_INTERVAL_S)
        .div_ceil(SCRUB_SWEEP_TARGET_S);
    let wanted = usize::try_from(wanted).unwrap_or(usize::MAX);
    wanted
        .clamp(SCRUB_RECORDS_PER_PASS, SCRUB_RECORDS_MAX_PER_PASS)
        .min(n)
}

/// WP-D3-04: the seconds one whole sweep of `n` scanned records takes at [`scrub_per_pass`] a pass, one pass every
/// [`SCRUB_PASS_INTERVAL_S`] (the pass's own run time not counted, so a lower bound).
#[must_use]
pub fn scrub_sweep_s(n: usize) -> u64 {
    let per = scrub_per_pass(n);
    if per == 0 {
        return 0;
    }
    (n as u64)
        .div_ceil(per as u64)
        .saturating_mul(SCRUB_PASS_INTERVAL_S)
}

/// S4.3 slice 2: the most live records one compaction moves (their rows are switched in one transaction).
pub const COMPACT_MAX_LIVE: usize = ROWS_PER_TXN;
/// S4.3 slice 2: the most live bytes one compaction moves. Relocation holds every payload at once and appends them in
/// one batch (slice 1 review M1, L2), so a plan is bounded by bytes as well as records.
pub const COMPACT_MAX_BYTES: u64 = 64 << 20;
/// The most segments one pass proposes for compaction per allocation (S4.3 slice 2: 4; S4.4 slice 1: 16, so the CP-017
/// planner ranks among more than the first few in scan order; the read budget [`COMPACT_READS_PER_PASS`] is unchanged).
pub const COMPACT_CANDIDATES_PER_PASS: usize = 16;
/// S4.3 slice 2: the most live rows one pass reads past the point where the sweep alone would stop reading a segment.
pub const COMPACT_READS_PER_PASS: usize = 4096;
/// S4.3 slice 2: the store ops the reclaimer needs to compact: RECLAIM to unlink, and RELOCATE with READ and WRITE to
/// copy live records into the same allocation.
pub const COMPACTION_OPS: StoreOps = StoreOps::RECLAIM
    .union(StoreOps::RELOCATE)
    .union(StoreOps::READ)
    .union(StoreOps::WRITE);

/// S4.12b M3 (nv-stx7's ruling M1): the store ops a member or copy repair needs (`rewrite_record`): RELOCATE with READ
/// and WRITE, never RECLAIM. A scrub context's relocation scope carries these only, so its pool refuses every unlink.
pub const REPAIR_OPS: StoreOps = StoreOps::RELOCATE
    .union(StoreOps::READ)
    .union(StoreOps::WRITE);

/// A live record's relocation entry: a `Protected` row with exactly one placement, in `segment` of `allocation`, and no
/// stripe (an erasure-coded member's stripe descriptor names it; it is never moved here). `None` otherwise.
fn relocatable(
    row: &RecordDirectoryEntry,
    record: RecordId,
    allocation: [u8; 16],
    segment: SegmentRef,
) -> Option<RelocateRecord> {
    if row.protection_state != ProtectionState::Protected as i32
        || row.stripe.is_some()
        || row.placements.len() != 1
    {
        return None;
    }
    let locator = decode_locator(&row.placements.first()?.locator).ok()?;
    if locator.allocation_id != allocation
        || locator.segment_id != segment.segment_id
        || locator.segment_generation != segment.segment_generation
    {
        return None;
    }
    let domain = <[u8; 16]>::try_from(row.security_domain.as_slice()).ok()?;
    Some(RelocateRecord {
        record_id: record,
        security_domain: nv_stx_types::id::SecurityDomainId::from_bytes(domain).ok()?,
        locator,
    })
}

/// Proposes every clean segment of `read`'s allocation whose every record is dead at `now_ms` (module doc): its row
/// `Retiring` past the delay, or, with `orphans`, no row at all and taken as an orphan, or (S4.3 slice 2, with `orphans`)
/// its row moved to a copy elsewhere, seen so for the grace. Reads only (one transaction, rolled back). Without `orphans`
/// it stops reading a segment at its first record that is not dead; with them it reads every record, so each orphan's
/// clock starts on its first pass.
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
    Ok(
        plan_pass(md, store, scope, read, now_ms, delay_ms, orphans, false)
            .await?
            .dead,
    )
}

/// [`plan_sweep`], and with `compact` (S4.3 slice 2) the mostly-dead segments ([`CompactSegment`]): at most
/// [`COMPACT_CANDIDATES_PER_PASS`], each within [`COMPACT_MAX_LIVE`] and [`COMPACT_MAX_BYTES`], reading at most
/// [`COMPACT_READS_PER_PASS`] live rows past where the sweep alone stops. Which of them are compacted, and when, is
/// the CP-017 planner's choice (S4.4 slice 1); none is proposed while a reclaim floor exists.
///
/// # Errors
/// The store's scan errors; metadata store errors.
#[allow(clippy::too_many_arguments)] // plan_sweep's inputs plus the compaction switch
pub async fn plan_pass<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    now_ms: u64,
    delay_ms: u64,
    orphans: Option<Orphans<'_>>,
    compact: bool,
) -> Result<SweepPlan, NvStxError> {
    plan_pass_from(
        md, store, scope, read, now_ms, delay_ms, orphans, compact, 0,
    )
    .await
}

/// [`plan_pass`] with the allocation's scrub cursor `scrub_from` (S4.12b R1e, XO M1: the host keeps one per
/// allocation and passes back [`SweepPlan::scrub_next`]).
///
/// # Errors
/// As [`plan_pass`].
#[allow(clippy::too_many_arguments)] // plan_pass's inputs plus the scrub cursor
pub async fn plan_pass_from<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    now_ms: u64,
    delay_ms: u64,
    orphans: Option<Orphans<'_>>,
    compact: bool,
    scrub_from: usize,
) -> Result<SweepPlan, NvStxError> {
    plan_pass_floored(
        md,
        store,
        scope,
        read,
        now_ms,
        delay_ms,
        orphans,
        compact,
        FloorSource::Read,
        scrub_from,
    )
    .await
}

/// [`plan_pass`] under the reclaim floor from `source` (tests state one; the product reads [`read_reclaim_floor`] in
/// the plan's transaction).
#[allow(clippy::too_many_arguments)] // plan_pass's inputs plus the floor and the scrub cursor
pub(crate) async fn plan_pass_floored<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    now_ms: u64,
    delay_ms: u64,
    orphans: Option<Orphans<'_>>,
    compact: bool,
    source: FloorSource,
    scrub_from: usize,
) -> Result<SweepPlan, NvStxError> {
    // S6.28 P3 measurement (XO GO of 13 November 2026): the scan's cost per pass, logged below
    let scan_started = std::time::Instant::now();
    let segments: Vec<ScannedSegment> = store.scan_segments(read).await?;
    let scan_ms = scan_started.elapsed().as_millis();
    let records_scanned: usize = segments.iter().map(|s| s.records.len()).sum();
    let allocation = *read.allocation.as_bytes();
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-24 INV-BAK-05: the plan reads the floor in its own transaction; a failed read plans nothing (fail closed)
    let floor = match pass_floor(&mut txn, scope, source, now_ms).await {
        Ok(f) => f,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    // SEAM-24 INV-BAK-05: a moved copy and a compaction source carry no retirement time to compare with the floor, so
    // while a floor exists (an unfinished checkpoint may read the old locator) nothing is compacted and no moved copy
    // is taken (S4.4 slice 1; SEAM-05 INV-IO-41)
    let compact = compact && floor.is_none();
    let mut out = Vec::new();
    let mut compacts = Vec::new();
    let mut budget = COMPACT_READS_PER_PASS;
    let mut absent = HashSet::new();
    let mut seen_moved = HashSet::new();
    let scanned = segments.len();
    // S4.12b R1e (XO M1): the scrub sample, the window of scrub_per_pass records at the allocation's cursor,
    // looked up for the stripe their entries name
    let mut scrub: Vec<ScrubTarget> = Vec::new();
    let all: Vec<RecordId> = segments
        .iter()
        .flat_map(|s| s.records.iter().map(|r| r.record_id))
        .collect();
    let (sample, scrub_next) = scrub_window(&all, scrub_from);
    // WP-D3-04 (XO ruling "24 h / 32"): once a sweep (the pass whose window reaches the allocation's last record), a
    // WARN when the capped rate cannot end the sweep within its target: the signal to revisit the cap
    let sweep_s = scrub_sweep_s(all.len());
    if !all.is_empty()
        && scrub_from % all.len() + sample.len() >= all.len()
        && sweep_s > SCRUB_SWEEP_TARGET_S
    {
        tracing::warn!(
            records = all.len(),
            per_pass = sample.len(),
            sweep_s,
            target_s = SCRUB_SWEEP_TARGET_S,
            origin = ORIGIN,
            "io.reclaim: the scrub sweep runs past its target"
        );
    }
    {
        for record in sample {
            let found = match owned_entry_keyed(&mut txn, record, false).await {
                Ok(f) => f,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            let Some((key, row)) = found else {
                continue;
            };
            let stripe = row
                .record
                .stripe
                .as_ref()
                .and_then(|s| <[u8; 16]>::try_from(s.stripe_id.as_slice()).ok())
                .and_then(|b| nv_stx_types::id::EcGroupId::from_bytes(b).ok());
            if let Some(stripe) = stripe
                && !scrub.iter().any(|t| t.stripe == stripe)
            {
                scrub.push(ScrubTarget {
                    bucket: key.bucket,
                    key: key.key,
                    stripe,
                });
            }
        }
    }
    for seg in segments {
        if !seg.clean {
            // per pass, never a mark: every tick rescans every segment (cp-014 `scan_blocking` keeps no state), so a
            // segment scanned while a write was landing is reclaimed on a later, clean pass (cp-014 store_io
            // `a_segment_scanned_mid_write_is_clean_on_a_later_scan_and_is_then_reclaimed`)
            tracing::warn!(
                records = seg.records.len(),
                origin = ORIGIN,
                "io.reclaim: a scanned segment is not clean on this pass; it is not reclaimed until a clean scan"
            );
            continue;
        }
        if seg.records.is_empty() {
            continue;
        }
        let mut all_dead = true;
        // S4.3 slice 2: (live records, dead count, live bytes) while every record read is dead or relocatable
        let mut cand = (compact && compacts.len() < COMPACT_CANDIDATES_PER_PASS)
            .then(|| (Vec::<RelocateRecord>::new(), 0usize, 0u64));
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
                (Some(row), o) => {
                    dead(&row.record, floor, now_ms, delay_ms)
                        // S4.3 slice 2: a copy whose row a compaction switched away is dead once seen moved for the
                        // grace, which also outlasts a GET that read the old locator before the switch
                        || o.is_some_and(|o| {
                            floor.is_none() && moved(&row.record, allocation, seg.segment) && {
                                let at = (*r.record_id.as_bytes(), seg.segment.segment_id);
                                seen_moved.insert(at);
                                // S4.32 S6r M1: sighted even while pinned; never taken while pinned
                                o.moved_taken(
                                    r.record_id,
                                    o.clock
                                        .observe_moved(r.record_id, at.1, now_ms, allocation),
                                    now_ms,
                                )
                            }
                        })
                }
                // SEAM-05 INV-IO-23: (S4.18 T4-3f-2b, nv-stx's condition C5) a row-less record on a held lease (a live
                // request's, or an open restore's) accumulates no sighting: it is left out of `absent`, so its earlier
                // sighting is dropped below, and its grace starts at the first pass that sees the lease lapsed
                (None, Some(o)) if o.live.is_live(r.staging_lease) => false,
                (None, Some(o)) => {
                    absent.insert(*r.record_id.as_bytes());
                    let since = o.clock.observe(r.record_id, now_ms, allocation);
                    o.taken(r.record_id, r.staging_lease, since, now_ms)
                }
                (None, None) => false,
            };
            if is_dead {
                if let Some(c) = cand.as_mut() {
                    c.1 += 1;
                }
                continue;
            }
            // S4.3 slice 2: a relocatable live record keeps the segment a compaction candidate within the bounds, and
            // only while it can still be mostly dead (fewer than half its records live)
            let fits = cand.as_ref().and_then(|c| {
                row.as_ref()
                    .and_then(|row| relocatable(&row.record, r.record_id, allocation, seg.segment))
                    .filter(|rr| {
                        budget > 0
                            && c.0.len() < COMPACT_MAX_LIVE
                            && c.2
                                .checked_add(u64::from(rr.locator.span_len))
                                .is_some_and(|b| b <= COMPACT_MAX_BYTES)
                            && (c.0.len() + 1).saturating_mul(2) < seg.records.len()
                    })
            });
            match (fits, cand.as_mut()) {
                (Some(rr), Some(c)) => {
                    budget -= 1;
                    all_dead = false;
                    c.2 += u64::from(rr.locator.span_len);
                    c.0.push(rr);
                    continue;
                }
                _ => cand = None,
            }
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
                // a record with a row that is not dead pins the segment whatever the rest are: stop reading it (review
                // MED: reading on would put every row of a busy namespace in one 30 s plan); only an orphan not yet due
                // reads on, so its row-less neighbours' clocks start on this pass too. S4.3 slice 2 (XO-promoted review
                // M1): so does a moved copy not yet due, so every copy in a compacted source is sighted on the same
                // pass and the source frees after one grace, not one grace per copy
                let moved_wait = orphans.is_some()
                    && floor.is_none()
                    && row
                        .as_ref()
                        .is_some_and(|row| moved(&row.record, allocation, seg.segment));
                if orphans.is_none() || (row.is_some() && !moved_wait) {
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
        } else if let Some((live, dead_n, live_bytes)) = cand
            && !live.is_empty()
            && dead_n > live.len()
        {
            compacts.push(CompactSegment {
                segment: seg.segment,
                live,
                dead: dead_n,
                live_bytes,
            });
        }
    }
    let _ = txn.rollback().await;
    if let Some(o) = orphans {
        // a record seen present (it committed) or gone (unlinked) leaves the clock; the rest keep their first sighting
        o.clock.keep_only(&absent, allocation);
        o.clock.keep_moved(&seen_moved, allocation);
    }
    // S6.28 P3: INFO, so a bench reads every pass's scan size and time (one line per allocation per pass)
    tracing::info!(
        scanned,
        records_scanned,
        scan_ms,
        proposed = out.len(),
        compact = compacts.len(),
        origin = ORIGIN,
        "io.reclaim: sweep planned"
    );
    Ok(SweepPlan {
        dead: out,
        compact: compacts,
        scrub,
        scrub_next,
    })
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
    refuse_scrub(scope)?;
    apply_sweep_floored(
        md,
        store,
        scope,
        reclaim,
        dead_segment,
        now_ms,
        delay_ms,
        orphans,
        FloorSource::Read,
    )
    .await
}

/// [`apply_sweep`] under the reclaim floor from `source` (tests state one; the product re-reads
/// [`read_reclaim_floor`] in the apply's own transaction, never the plan's floor).
#[allow(clippy::too_many_arguments)] // apply_sweep's inputs plus the floor
pub(crate) async fn apply_sweep_floored<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    reclaim: &StoreScope,
    dead_segment: &DeadSegment,
    now_ms: u64,
    delay_ms: u64,
    orphans: Option<Orphans<'_>>,
    source: FloorSource,
) -> Result<bool, NvStxError> {
    if dead_segment.leases.len() != dead_segment.records.len() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-05 INV-IO-33: the floor is re-read here, before any unlink, so a backup ticket opened since the plan wins;
    // SEAM-24 INV-BAK-05: a failed read unlinks nothing
    let floor = match pass_floor(&mut txn, scope, source, now_ms).await {
        Ok(f) => f,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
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
            (Some(row), o) => {
                dead(&row.record, floor, now_ms, delay_ms)
                    // S4.3 slice 2: a moved copy, rechecked moved under the lock against its recorded sighting
                    // SEAM-24 INV-BAK-05: and never while a reclaim floor exists (S4.4 slice 1, as in the plan)
                    || o.is_some_and(|o| {
                        floor.is_none()
                            && moved(
                            &row.record,
                            *reclaim.allocation.as_bytes(),
                            dead_segment.segment,
                        ) && o.moved_taken(
                            *r,
                            o.clock
                                .first_moved(*r, dead_segment.segment.segment_id),
                            now_ms,
                        )
                    })
            }
            // S4.32 S6r M1: a pinned record is rechecked here too, under the lock and before any unlink
            (None, Some(o)) => o.taken(*r, *lease, o.clock.first(*r), now_ms),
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
                "io.reclaim: a dead segment was reclaimed (unlinked, or kept on the store's free list for reuse)"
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

/// S4.3 slice 2 (WP-D3-03 task 2, SEAM-04 §3.18): compacts one proposed segment. CP-014 copies its live records,
/// verified, into the allocation's compaction lane (slice 1's [`EncodedStore::relocate`]; receipts only after the
/// copy's `fdatasync`); then ONE transaction locks every live row, rechecks it still names exactly the source locator
/// (`Protected`, one placement, no stripe), and switches each row's placement to its copy. Returns the rows switched.
///
/// The source is not unlinked here: its copies are now moved, and [`apply_sweep`] reclaims the segment once every one
/// has been seen moved for the grace (so a GET that read an old locator before the switch finishes first) and its dead
/// records are still dead. A refused copy or a row that changed switches nothing (0): copies already written are then
/// moved from their own segment's view and are reclaimed the same way.
///
/// # Errors
/// Metadata store errors; a commit identity `mint` refuses.
pub async fn apply_compaction<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    relocate: &StoreScope,
    c: &CompactSegment,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<usize, NvStxError> {
    refuse_scrub(scope)?;
    if c.live.is_empty() || c.live.len() > COMPACT_MAX_LIVE {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let plan = RelocationPlan {
        source: c.segment,
        records: c.live.clone(),
        media: MediaClass::Nvme,
    };
    let copies = match store.relocate(relocate, &plan).await {
        Ok(copies) => copies,
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                origin = ORIGIN,
                "io.reclaim: the store did not relocate a compaction's records"
            );
            return Ok(0);
        }
    };
    // the store answers one receipt per planned record, in plan order (slice 1); anything else switches nothing
    if copies.len() != c.live.len()
        || copies
            .iter()
            .zip(&c.live)
            .any(|(copy, live)| copy.record_id != live.record_id || copy.from != live.locator)
    {
        tracing::warn!(
            origin = ORIGIN,
            "io.reclaim: a relocation's receipts do not match its plan; no row is switched"
        );
        return Ok(0);
    }
    let n = switch_copies(md, scope, *relocate.allocation.as_bytes(), c, &copies, mint).await?;
    if n > 0 {
        tracing::info!(
            records = c.live.len(),
            dead = c.dead,
            origin = ORIGIN,
            "io.reclaim: a mostly-dead segment's live records were relocated and their rows switched"
        );
    }
    Ok(n)
}

/// S4.3 slice 2, shared by S4.4 task 5b: switches every row of `c.live` from its source copy in `allocation` to its
/// durable `copies` (one per live record, in order, each receipt issued after its copy's `fdatasync`) in ONE
/// transaction: each row is locked and rechecked to still name exactly the planned source locator (`Protected`, one
/// placement, no stripe, same domain), else nothing is switched (0). The source copies stay where they are: the sweep
/// reclaims them once seen moved for the grace.
async fn switch_copies<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    allocation: [u8; 16],
    c: &CompactSegment,
    copies: &[nv_stx_encoded_store::store::RelocatedRecord],
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<usize, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut marker_bucket = None;
    for (live, copy) in c.live.iter().zip(copies) {
        let switched = async {
            // SEAM-05 INV-IO-33: each row is locked and rechecked in the transaction that switches it
            let Some((key, row)) = owned_entry_keyed(&mut txn, live.record_id, true).await? else {
                return Ok::<_, NvStxError>(false);
            };
            let Some(still) = relocatable(&row.record, live.record_id, allocation, c.segment)
            else {
                return Ok(false);
            };
            if still.locator != live.locator || still.security_domain != live.security_domain {
                return Ok(false);
            }
            let locator =
                encode_locator(&copy.copy.locator).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let mut placements = row.record.placements.clone();
            let Some(p) = placements.first_mut() else {
                return Ok(false);
            };
            // SEAM-04 INV-PF-19: the copy keeps the record's identity, representation and lengths; only where it
            // lives (and the receipt's physical facts) change
            p.node_id = copy.copy.node.as_bytes().to_vec();
            p.pool_id = copy.copy.locator.pool_id.to_vec();
            p.locator = locator.to_vec();
            p.allocation_generation = copy.copy.allocation_generation;
            p.flush_profile = u32::from(copy.copy.flush_profile.code());
            p.qualification = u32::from(copy.copy.qualification.code());
            p.writer_epoch = copy.copy.writer_epoch;
            let switched = RecordDirectoryEntry {
                placements,
                ..row.record
            };
            txn.put_if_revision(&key, &switched, Some(row.revision))?;
            marker_bucket.get_or_insert(key.bucket);
            Ok(true)
        }
        .await;
        match switched {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(
                    origin = ORIGIN,
                    "io.reclaim: a compaction's row changed since the plan; no row is switched"
                );
                let _ = txn.rollback().await;
                return Ok(0);
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        }
    }
    let Some(bucket) = marker_bucket else {
        let _ = txn.rollback().await;
        return Ok(0);
    };
    let id = match mint() {
        Ok(id) => id,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let marker = PublicationMarker {
        commit_id: id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: Vec::new(),
        generation: id.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    // D37 K1: a compaction publishes no object (its rows span objects); its marker stays at `0x16 commit_id`
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    Ok(c.live.len())
}

/// S4.4 task 5b (WP-D3-04 task 5, rebalance; SEAM-04 §3.18): the first clean segment of `read`'s allocation, not
/// `held`, whose every record is a relocatable live row ([`relocatable`]: `Protected`, one placement there, no stripe),
/// within [`COMPACT_MAX_LIVE`] and [`COMPACT_MAX_BYTES`]: what [`apply_migration`] moves to another pool whole. `None`
/// when there is none within [`COMPACT_READS_PER_PASS`] rows, or while a reclaim floor exists (SEAM-24 INV-BAK-05, as
/// for compaction). Reads only (one transaction, rolled back).
///
/// # Errors
/// The store's scan errors; metadata store errors.
pub async fn plan_migration<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    held: impl Fn(&[u8; 16]) -> bool,
    now_ms: u64,
) -> Result<Option<CompactSegment>, NvStxError> {
    refuse_scrub(scope)?;
    let segments: Vec<ScannedSegment> = store.scan_segments(read).await?;
    let allocation = *read.allocation.as_bytes();
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-24 INV-BAK-05: no migration is proposed while a reclaim floor exists (S4.18: read in this transaction; an
    // unreadable floor proposes none)
    match pass_floor(&mut txn, scope, FloorSource::Read, now_ms).await {
        Ok(None) => {}
        Ok(Some(_)) => {
            let _ = txn.rollback().await;
            return Ok(None);
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    }
    let mut budget = COMPACT_READS_PER_PASS;
    let mut found = None;
    'segments: for seg in &segments {
        if !seg.clean
            || seg.records.is_empty()
            || seg.records.len() > COMPACT_MAX_LIVE
            || held(&seg.segment.segment_id)
        {
            continue;
        }
        let (mut live, mut bytes) = (Vec::with_capacity(seg.records.len()), 0u64);
        for r in &seg.records {
            if budget == 0 {
                break 'segments;
            }
            budget -= 1;
            let row = match owned_entry(&mut txn, r.record_id, false).await {
                Ok(row) => row,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            // a record that is dead, moved, row-less, striped or shared keeps the segment where it is
            let Some(rr) =
                row.and_then(|row| relocatable(&row.record, r.record_id, allocation, seg.segment))
            else {
                continue 'segments;
            };
            let Some(b) = bytes
                .checked_add(u64::from(rr.locator.span_len))
                .filter(|&b| b <= COMPACT_MAX_BYTES)
            else {
                continue 'segments;
            };
            bytes = b;
            live.push(rr);
        }
        found = Some(CompactSegment {
            segment: seg.segment,
            live,
            dead: 0,
            live_bytes: bytes,
        });
        break;
    }
    let _ = txn.rollback().await;
    Ok(found)
}

/// S4.4 task 5b (WP-D3-04 task 5, rebalance; SEAM-04 §3.18, INV-PF-19): moves the live records of `c` (from
/// [`plan_migration`]) out of `read`'s allocation into `write`'s, the same namespace's allocation on another pool. Every
/// source is read and verified under `read` before the first write; the copies are written under `write` (its
/// compaction lane) with the same record ID, kind, domain, representation, logical length, staging lease and
/// non-physical TLVs (the record AAD names no physical field, SEAM-04 §3.11, so the ciphertext opens there), and each
/// receipt follows its copy's `fdatasync` (INV-PF-11). Only then are the rows switched, rechecked under lock
/// ([`switch_copies`]). The source copies are never touched here: the sweep reclaims them once seen moved for the grace,
/// so there is no moment with no durable copy. A refused read or write, or a row that changed, switches nothing (0);
/// copies already written are then moved from their own allocation's view and reclaimed the same way.
///
/// # Errors
/// Metadata store errors; a commit identity `mint` refuses; `ERR_INTERNAL` for a plan outside the bounds or a `write`
/// scope on the source allocation.
#[allow(clippy::too_many_arguments)] // the migration's inputs plus the pass clock its floor read needs
pub async fn apply_migration<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    write: &StoreScope,
    c: &CompactSegment,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
    now_ms: u64,
) -> Result<usize, NvStxError> {
    use nv_stx_encoded_store::store::{
        ReadRequest, RecordWrite, RelocatedRecord, Representation, WriteBatch, WriteIo,
    };
    use nv_stx_format::segment::LaneClass;
    refuse_scrub(scope)?;
    if c.live.is_empty() || c.live.len() > COMPACT_MAX_LIVE || read.allocation == write.allocation {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-24 INV-BAK-05: an unfinished checkpoint may read the old locator, so nothing moves while a floor exists
    // (S4.18: the floor read in a transaction of the apply's own, never the plan's; an unreadable floor moves nothing)
    let mut ftxn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let floor = pass_floor(&mut ftxn, scope, FloorSource::Read, now_ms).await;
    let _ = ftxn.rollback().await;
    if floor?.is_some() {
        return Ok(0);
    }
    // SEAM-04 INV-PF-09: (§3.18) every source span read and verified before the first write
    let mut sources = Vec::with_capacity(c.live.len());
    for live in &c.live {
        let Ok(len) = usize::try_from(live.locator.span_len) else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let mut buf = vec![0u8; len];
        let req = ReadRequest {
            record_id: live.record_id,
            security_domain: live.security_domain,
            locator: live.locator,
            range: None,
        };
        let (header, verified) = match store.read_record(read, req, &mut buf).await {
            Ok(rec) => (rec.header, rec.verified.len),
            Err(e) => {
                tracing::info!(
                    code = %e.code(),
                    origin = ORIGIN,
                    "io.reclaim: a migration's source did not read; nothing is moved"
                );
                return Ok(0);
            }
        };
        let (Ok(verified), Ok(lease)) = (
            usize::try_from(verified),
            StagingLeaseId::from_bytes(header.staging_lease_id),
        ) else {
            return Ok(0);
        };
        if header.record_id != *live.record_id.as_bytes() || verified > buf.len() {
            tracing::warn!(
                origin = ORIGIN,
                "io.reclaim: a migration's source read another record; nothing is moved"
            );
            return Ok(0);
        }
        buf.truncate(verified);
        sources.push((header, lease, buf));
    }
    let writes: Vec<RecordWrite<'_>> = c
        .live
        .iter()
        .zip(&sources)
        .map(|(live, (h, lease, payload))| RecordWrite {
            record_id: live.record_id,
            kind: h.kind,
            security_domain: live.security_domain,
            representation: Representation::of(h),
            logical_length: h.logical_length,
            payload,
            tlvs: &h.tlvs,
            staging_lease: *lease,
        })
        .collect();
    let batch = WriteBatch {
        lane: LaneClass::CompactionOutput,
        media: MediaClass::Nvme,
        records: &writes,
        stream: None,
        // an internal writer: the pool's own setting (S6.29 WriteIo)
        io: WriteIo::Pool,
    };
    let receipts = match store.write_records(write, batch).await {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                origin = ORIGIN,
                "io.reclaim: the destination pool did not take a migration; nothing is moved"
            );
            return Ok(0);
        }
    };
    // one receipt per record, in order, each naming its record in the destination allocation; anything else switches
    // nothing
    if receipts.len() != c.live.len()
        || receipts.iter().zip(&c.live).any(|(r, live)| {
            r.record_id != live.record_id || r.locator.allocation_id != *write.allocation.as_bytes()
        })
    {
        tracing::warn!(
            origin = ORIGIN,
            "io.reclaim: a migration's receipts do not match its plan; no row is switched"
        );
        return Ok(0);
    }
    let copies: Vec<RelocatedRecord> = c
        .live
        .iter()
        .zip(receipts)
        .map(|(live, copy)| RelocatedRecord {
            record_id: live.record_id,
            from: live.locator,
            copy,
        })
        .collect();
    let n = switch_copies(md, scope, *read.allocation.as_bytes(), c, &copies, mint).await?;
    if n > 0 {
        tracing::info!(
            records = n,
            bytes = c.live_bytes,
            origin = ORIGIN,
            "io.reclaim: a segment's live records were migrated to another pool and their rows switched (S4.4 rebalance)"
        );
    }
    Ok(n)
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
    refuse_scrub(scope)?;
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
            out.sort_unstable();
            out.dedup();
            // S4.12b A2: the staged stripes' parity, which no chunk page names, retires with their data
            let out = with_parity(&mut txn, Recheck::Staged(c).obj(), out).await?;
            Ok::<_, NvStxError>(Some(out))
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Some(r) => r,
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

/// q79 C7: the leaf pages a multipart part over 16 records staged under `lease`, as its [`Handoff::PartStagedPages`]
/// names them: pages 1..=`leaves` of `manifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartStagedPages {
    pub bucket: BucketId,
    pub key: ObjectKey,
    /// The part's staged generation (its leaves' markers and owners name it).
    pub generation: InternalGenerationId,
    pub upload: UploadId,
    pub part_number: u16,
    pub manifest: ManifestId,
    pub lease: StagingLeaseId,
    pub leaves: u16,
}

/// q79 C7 (nv-stx's SEAM-05 ruling, 13 November 2026, Q2 as mapped to one part manifest): whether the part's leaves
/// are still referenced, read locked: the upload (under this key) is `Initiated` or `Completed` and its part row at
/// `part_number` names `manifest`. A part row cannot change once the upload leaves `Initiated` (a re-upload is refused
/// then, and an ordered part over 16 records is refused), so a `Completed` upload's Complete listed exactly the
/// manifest its part row names; an aborted, reclaimed or absent upload references nothing, unless it holds a given-up
/// ordered Complete (q87 design v2 H3; review M2, nv-stx's ruling of 13 November 2026): that Complete's outcome is not
/// settled and may reference any of its parts, so a held upload is live in every state.
async fn part_names_manifest<T: GuardedTxn>(
    txn: &mut T,
    p: PartAt<'_>,
) -> Result<PartRef, NvStxError> {
    let upload = txn
        .get_for_update::<MultipartUpload>(&MultipartUploadKey {
            bucket: p.bucket,
            upload: p.upload,
        })
        .await?;
    let Some(u) = upload.filter(|u| u.record.key == p.key.as_bytes()) else {
        return Ok(PartRef::Free);
    };
    // q79 C8a (nv-stx's ruling, the completions guard): a published Complete pins its parts in its ASSEMBLY, never by
    // re-reading the part rows (an ordered Complete publishes the root it pinned before its answer), so a manifest a
    // live completion's ASSEMBLY names is referenced in any upload state; one that cannot be read is too (fail closed)
    if !u.record.completions.is_empty() {
        let au = AbortedUpload {
            bucket: p.bucket,
            key: p.key.clone(),
            upload: p.upload,
            generation: p.generation,
        };
        match referenced_parts(txn, &au, &u.record).await? {
            Some(keep) if !keep.contains(p.manifest.as_bytes()) => {}
            _ => return Ok(PartRef::Named),
        }
    }
    let held = !u.record.holds.is_empty();
    let live = held
        || u.record.state == UploadState::Initiated as i32
        || u.record.state == UploadState::Completed as i32;
    if !live {
        return Ok(PartRef::Free);
    }
    let row = txn
        .get_for_update::<MultipartPart>(&MultipartPartKey {
            bucket: p.bucket,
            upload: p.upload,
            part: p.part_number,
        })
        .await?;
    Ok(
        match row.is_some_and(|r| r.record.staged_manifest_id == p.manifest.as_bytes()) {
            true => PartRef::Named,
            false if held => PartRef::Held,
            false => PartRef::Free,
        },
    )
}

/// q79 C7/C8a: the part a handoff names, for [`part_names_manifest`].
#[derive(Clone, Copy)]
struct PartAt<'a> {
    bucket: BucketId,
    key: &'a ObjectKey,
    generation: InternalGenerationId,
    upload: UploadId,
    part_number: u16,
    manifest: ManifestId,
}

impl PartStagedPages {
    fn at(&self) -> PartAt<'_> {
        PartAt {
            bucket: self.bucket,
            key: &self.key,
            generation: self.generation,
            upload: self.upload,
            part_number: self.part_number,
            manifest: self.manifest,
        }
    }
}

/// q79 C8a (review M1): the manifest a re-upload's part row replaced, as its [`Handoff::PartReplaced`] names it, with
/// the SHA-256 of its root (page 0) read in the replacing transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartReplaced {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
    pub upload: UploadId,
    pub part_number: u16,
    pub manifest: ManifestId,
    pub root_digest: [u8; 32],
}

impl PartReplaced {
    fn at(&self) -> PartAt<'_> {
        PartAt {
            bucket: self.bucket,
            key: &self.key,
            generation: self.generation,
            upload: self.upload,
            part_number: self.part_number,
            manifest: self.manifest,
        }
    }
}

/// q79 C8a (review M1; nv-stx's ruling of 13 November 2026, conditions 2 and 3): marks every record of the manifest a
/// re-upload replaced `Retiring` at `now_ms` once no part row of the upload names it, rechecked locked in each flip
/// transaction. The walk starts at the root (page 0), checked against the digest the handoff carries and as this
/// manifest's own root in this namespace: a Leaf root gives its records, a level-1 Interior root its leaf pages' (C7);
/// anything else, or an unreadable or mismatching root or leaf, retires nothing, is warned and counted
/// ([`PART_LEAVES_UNREADABLE`]) and is `ERR_INTERNAL` (the cursor waits before it, as kind 7's integrity path). `None`
/// while this process holds an answered, unpublished one-sync Complete of the upload ([`LiveLeases::completes_pending`]).
/// A manifest a live completion's ASSEMBLY names is Named in any upload state (the completions guard). `Some(0)`
/// while a part row still names the manifest (a replay or an idempotent re-commit) and for a held upload (ruling (c):
/// consumed, left in place, counted in [`PART_PAGES_HELD`]); otherwise the rows flipped.
///
/// # Errors
/// Store errors, an undetermined commit (a flip is idempotent), and a damaged root or leaf (`ERR_INTERNAL`).
pub async fn retire_replaced_part<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    p: &PartReplaced,
    live: &LiveLeases,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    refuse_scrub(scope)?;
    match replaced_part_step(md, scope, p, live, now_ms, &mut mint).await? {
        Step::Wait => Ok(None),
        Step::Named => Ok(Some(0)),
        Step::Flipped(n) => Ok(Some(n)),
        Step::Held => {
            // q79 C8c: recorded on the held upload's own row before the handoff is consumed
            let a = HeldAttempt {
                kind: HELD_ATTEMPT_REPLACED,
                part_number: u32::from(p.part_number),
                manifest_id: p.manifest.as_bytes().to_vec(),
                generation: p.generation.as_bytes().to_vec(),
                staging_lease: Vec::new(),
                leaves: 0,
                root_sha256: p.root_digest.to_vec(),
            };
            record_held_attempt(md, scope, p.at(), a, &mut mint).await
        }
    }
}

/// q79 C8a/C8c: [`retire_replaced_part`]'s decision and flips, shared with the upload gate's held attempts
/// ([`retire_held_attempts`]), which handles [`Step::Held`] itself.
async fn replaced_part_step<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    p: &PartReplaced,
    live: &LiveLeases,
    now_ms: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Step, NvStxError> {
    // q79 C8a (iii): an answered one-sync Complete of the upload this process has not yet published may name the
    // manifest; its completion is not in metadata yet, so wait (bounded: it publishes, or is quarantined and held)
    // q79 C8d: and another node's (its window lists the bucket), before the locked recheck
    if live.completes_pending(p.upload) || live.remote_pending(scope, p.bucket).await {
        return Ok(Step::Wait);
    }
    let mut stripes = StripeRows::default();
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            match part_names_manifest(&mut txn, p.at()).await? {
                PartRef::Named => Ok(Kept::Named),
                PartRef::Held => Ok(Kept::Held),
                PartRef::Free => {
                    let records = replaced_records(&mut txn, scope, p).await?;
                    // S4.12 B1 (review M-2): a replaced coded part's parity, which its manifest does not name
                    stripes =
                        part_stripes(&mut txn, Recheck::PartReplaced(p).obj(), &records, &records)
                            .await?;
                    Ok::<_, NvStxError>(Kept::Free(records))
                }
            }
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Kept::Free(r) => stripes.with_parity(r),
            Kept::Named => return Ok(Step::Named),
            Kept::Held => return Ok(Step::Held),
        }
    };
    let flipped = flip(md, scope, &records, now_ms, mint, Recheck::PartReplaced(p)).await?;
    // S4.12 B1 (review M-2): the replaced part's stripe descriptor, after its members' flips
    drop_stripes(md, scope, &stripes, mint, Recheck::PartReplaced(p)).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: a replaced multipart part's records are retiring"
        );
    }
    Ok(Step::Flipped(flipped))
}

/// q79 C8a: the records of the replaced manifest `p` names, walked from its digest-checked root (see
/// [`retire_replaced_part`]); `ERR_INTERNAL` (warned and counted) for anything that is not a whole part manifest.
async fn replaced_records<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    p: &PartReplaced,
) -> Result<Vec<RecordId>, NvStxError> {
    let obj = Recheck::PartReplaced(p).obj();
    let unreadable = |why: &'static str| {
        PART_LEAVES_UNREADABLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        tracing::warn!(
            origin = ORIGIN,
            upload = ?p.upload.as_bytes(),
            part_number = p.part_number,
            manifest = ?p.manifest.as_bytes(),
            why,
            "io.reclaim: a replaced part's manifest is not whole; nothing retired"
        );
        refuse(err::ERR_INTERNAL)
    };
    let Some(root) = txn
        .get::<ManifestPageBody>(&obj.page(p.manifest, 0))
        .await?
    else {
        return Err(unreadable("no root page"));
    };
    if sha256(root.record.as_bytes()) != p.root_digest {
        return Err(unreadable("root digest"));
    }
    let Ok(d) = decode_manifest_page(root.record.as_bytes(), AuthTagPolicy::Absent) else {
        return Err(unreadable("root does not decode"));
    };
    let own = (
        scope.tenant_id().map(|t| *t.as_bytes()),
        scope.namespace_id().map(|n| *n.as_bytes()),
    );
    if !d.root
        || d.assembly
        || d.page_number != 0
        || d.manifest_id != *p.manifest.as_bytes()
        || own != (Some(d.tenant_id), Some(d.namespace_id))
    {
        return Err(unreadable("not this part's root"));
    }
    let mut out = Vec::new();
    match part_leaf_records(txn, obj, p.manifest, d, &mut out).await {
        Ok(true) => Ok(out),
        Ok(false) => Err(refuse(err::ERR_INTERNAL)),
        Err(_) => Err(unreadable("not a leaf or level-1 Interior root")),
    }
}

/// q79 C8c (nv-stx's SEAM-05 ruling of 13 November 2026, riders 1 and 2): records attempt `a` of the held upload `at`
/// names on the upload's own row, in one locked transaction, so the gate can re-hand it off when the last hold drops
/// (attribution by construction: only this upload's own handoffs ever add to its list). `Some(0)` (the handoff is
/// consumed, nothing retired) once recorded, already listed (unique by kind, part number and manifest), or past
/// [`MAX_HELD_ATTEMPTS`] (left in place, unrecorded: warned and counted, a bounded leak, never a retire); `None` (not
/// consumed, rechecked on a later pass) when the upload is gone, another key's or no longer held. A failed write is
/// the error, and the handoff is never consumed without its record. Every recorded or left attempt is counted
/// ([`PART_PAGES_HELD`]).
async fn record_held_attempt<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    at: PartAt<'_>,
    a: HeldAttempt,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    let u = AbortedUpload {
        bucket: at.bucket,
        key: at.key.clone(),
        upload: at.upload,
        generation: at.generation,
    };
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut outcome = Some(0);
    let step = async {
        let Some(row) = upload_of(&mut txn, &u, true).await? else {
            outcome = None;
            return Ok(false);
        };
        let r = &row.record;
        if r.holds.is_empty() {
            outcome = None;
            return Ok(false);
        }
        PART_PAGES_HELD.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let listed = r
            .held_attempts
            .iter()
            .any(|b| (b.kind, b.part_number, &b.manifest_id) == (a.kind, a.part_number, &a.manifest_id));
        if listed {
            return Ok(false);
        }
        if r.held_attempts.len() >= MAX_HELD_ATTEMPTS {
            HELD_ATTEMPTS_UNRECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            tracing::warn!(
                origin = ORIGIN,
                upload = ?at.upload.as_bytes(),
                part_number = at.part_number,
                manifest = ?at.manifest.as_bytes(),
                "io.reclaim: a held upload already records the most part attempts; this one is left in place, \
                 unrecorded"
            );
            return Ok(false);
        }
        let mut held = r.clone();
        held.held_attempts.push(a);
        txn.put_if_revision(
            &MultipartUploadKey {
                bucket: u.bucket,
                upload: u.upload,
            },
            &held,
            Some(row.revision),
        )?;
        tracing::info!(
            origin = ORIGIN,
            upload = ?at.upload.as_bytes(),
            part_number = at.part_number,
            "io.reclaim: a held upload's part attempt is recorded for its gate; the handoff is consumed"
        );
        Ok(true)
    }
    .await;
    commit_upload_step(txn, &u, step, mint).await?;
    Ok(outcome)
}

/// q79 C8c: held part attempts left in place unrecorded, their upload's list full ([`MAX_HELD_ATTEMPTS`]). Process-wide.
pub static HELD_ATTEMPTS_UNRECORDED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// q79 C8c: holds kept because their commit's marker is `Committed` but the upload records no live completion of that
/// commit at the marker's generation, more than one hold is `Committed`, or the marker's outcome is unknown: an
/// integrity fault (nv-stx's SEAM-05 ruling (a)), nothing retired, no repair. Process-wide.
pub static HOLDS_COMMITTED_UNRECORDED: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// q79 C8c (nv-stx's ruling, the bounded gate pass): at most this many held part attempts one gate pass retires; past
/// it the gate answers not due (`None`), and the cursor runs it again.
pub(crate) const GATE_ATTEMPTS: usize = 8;

/// q79 C8c (nv-stx's SEAM-05 ruling (a)-(c) of 13 November 2026): drops, in one locked transaction of the upload, each
/// hold whose given-up Complete's PublicationMarker is terminal, read locked in the same transaction: `Abandoned` (the
/// S6.23 DELETE withdrawal), or `Committed` when the upload already records that commit as a live completion at the
/// marker's generation. An absent marker keeps its hold (never on time, never on absence); `Committed` without that
/// completion, a second `Committed` hold or an unknown outcome keeps every hold, is an error and is counted
/// ([`HOLDS_COMMITTED_UNRECORDED`]). `true` when it dropped any (the gate re-reads the upload).
async fn drop_terminal_holds<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<bool, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let step = async {
        let Some(row) = upload_of(&mut txn, u, true).await? else {
            return Ok(false);
        };
        let r = &row.record;
        let mut keep = Vec::with_capacity(r.holds.len());
        let (mut committed, mut fault) = (0usize, false);
        for h in &r.holds {
            let commit = <[u8; 16]>::try_from(h.commit_id.as_slice())
                .ok()
                .and_then(|b| CommitId::from_bytes(b).ok())
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let marker = txn
                .get_for_update::<PublicationMarker>(&PublicationMarkerKey::Object {
                    bucket: u.bucket,
                    key: u.key.clone(),
                    commit,
                })
                .await?
                .map(|m| m.record);
            match marker {
                // (c): an absent marker keeps the hold
                None => keep.push(h.clone()),
                Some(m) if m.outcome == MarkerOutcome::Abandoned as i32 => {}
                Some(m) if m.outcome == MarkerOutcome::Committed as i32 => {
                    committed += 1;
                    let recorded = m.bucket_id.as_slice() == u.bucket.as_bytes()
                        && m.key.as_slice() == u.key.as_bytes()
                        && r.completions
                            .iter()
                            .any(|c| c.commit_id == h.commit_id && c.generation == m.generation);
                    if !recorded {
                        fault = true;
                        keep.push(h.clone());
                    }
                }
                Some(_) => {
                    fault = true;
                    keep.push(h.clone());
                }
            }
        }
        if committed > 1 {
            fault = true;
        }
        if fault {
            HOLDS_COMMITTED_UNRECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            tracing::error!(
                origin = ORIGIN,
                f.upload_id = %u.upload.to_text(),
                holds = r.holds.len(),
                committed,
                "io.reclaim: a held upload's given-up Complete is Committed without its completion recorded; \
                 every hold is kept and nothing retires"
            );
            return Ok(false);
        }
        if keep.len() == r.holds.len() {
            return Ok(false);
        }
        let mut next = r.clone();
        next.holds = keep;
        txn.put_if_revision(
            &MultipartUploadKey {
                bucket: u.bucket,
                upload: u.upload,
            },
            &next,
            Some(row.revision),
        )?;
        tracing::info!(
            origin = ORIGIN,
            f.upload_id = %u.upload.to_text(),
            dropped = r.holds.len() - next.holds.len(),
            kept = next.holds.len(),
            "io.reclaim: a held upload's settled holds are dropped"
        );
        Ok(true)
    }
    .await;
    commit_upload_step(txn, u, step, mint).await
}

/// q79 C8c: what the gate's pass over a cleared upload's held attempts did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempts {
    /// Every listed attempt is retired or named, and removed from the list.
    Done,
    /// An attempt is not due, or the pass reached [`GATE_ATTEMPTS`]: the gate answers not due.
    Wait,
    /// The upload is held again: every remaining attempt stays listed, and the gate's wake is answered.
    HeldAgain,
}

/// q79 C8c (nv-stx's direct-retire rules of 13 November 2026): with every hold dropped, retires the part attempts the
/// upload recorded while held ([`record_held_attempt`]), each through its own part-level step and its locked recheck:
/// (1) retired or named: removed from the list in its own transaction after the retire; (2) not due: kept, and the pass
/// stops ([`Attempts::Wait`]); (3) held again: kept with every remaining one, and the pass stops
/// ([`Attempts::HeldAgain`]). At most [`GATE_ATTEMPTS`] per pass. Only the upload's own list is read, so nothing another
/// upload staged under the key is touched (attribution by construction).
///
/// # Errors
/// Store errors, a listed attempt that does not decode, and a part step's damaged root or leaf (`ERR_INTERNAL`).
#[allow(clippy::too_many_arguments, reason = "the gate's inputs, one each")]
async fn retire_held_attempts<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    listed: &[HeldAttempt],
    live: &LiveLeases,
    now_ms: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Attempts, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    let id16 = |b: &[u8]| <[u8; 16]>::try_from(b).map_err(|_| bad());
    for a in listed.iter().take(GATE_ATTEMPTS) {
        let part_number = u16::try_from(a.part_number).map_err(|_| bad())?;
        let manifest = ManifestId::from_bytes(id16(&a.manifest_id)?).map_err(|_| bad())?;
        let generation =
            InternalGenerationId::from_bytes(id16(&a.generation)?).map_err(|_| bad())?;
        let step = match a.kind {
            HELD_ATTEMPT_STAGED_PAGES => {
                let p = PartStagedPages {
                    bucket: u.bucket,
                    key: u.key.clone(),
                    generation,
                    upload: u.upload,
                    part_number,
                    manifest,
                    lease: StagingLeaseId::from_bytes(id16(&a.staging_lease)?)
                        .map_err(|_| bad())?,
                    leaves: u16::try_from(a.leaves).map_err(|_| bad())?,
                };
                part_pages_step(md, scope, &p, live, now_ms, mint).await?
            }
            HELD_ATTEMPT_REPLACED => {
                let p = PartReplaced {
                    bucket: u.bucket,
                    key: u.key.clone(),
                    generation,
                    upload: u.upload,
                    part_number,
                    manifest,
                    root_digest: <[u8; 32]>::try_from(a.root_sha256.as_slice())
                        .map_err(|_| bad())?,
                };
                replaced_part_step(md, scope, &p, live, now_ms, mint).await?
            }
            _ => return Err(bad()),
        };
        match step {
            Step::Wait => return Ok(Attempts::Wait),
            Step::Held => return Ok(Attempts::HeldAgain),
            Step::Named | Step::Flipped(_) => unlist_held_attempt(md, scope, u, a, mint).await?,
        }
    }
    Ok(match listed.len() > GATE_ATTEMPTS {
        true => Attempts::Wait,
        false => Attempts::Done,
    })
}

/// q79 C8c: removes attempt `a` (by kind, part number and manifest) from the upload's list, in one locked transaction.
async fn unlist_held_attempt<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    u: &AbortedUpload,
    a: &HeldAttempt,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<(), NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let step = async {
        let Some(row) = upload_of(&mut txn, u, true).await? else {
            return Ok(false);
        };
        let same = |b: &HeldAttempt| {
            (b.kind, b.part_number, &b.manifest_id) == (a.kind, a.part_number, &a.manifest_id)
        };
        if !row.record.held_attempts.iter().any(same) {
            return Ok(false);
        }
        let mut next = row.record.clone();
        next.held_attempts.retain(|b| !same(b));
        txn.put_if_revision(
            &MultipartUploadKey {
                bucket: u.bucket,
                upload: u.upload,
            },
            &next,
            Some(row.revision),
        )?;
        Ok(true)
    }
    .await;
    commit_upload_step(txn, u, step, mint).await.map(|_| ())
}

/// q79 C7: what one locked read of [`retire_part_pages`] decided.
enum Kept {
    Free(Vec<RecordId>),
    Named,
    Held,
}

/// q79 C7: what [`part_names_manifest`] found for a part's staged leaf pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PartRef {
    /// No live upload's part row names the manifest: the leaves are unreferenced staging.
    Free,
    /// A live (or held) upload's part row names it: the upload-level gate decides it, walking its root.
    Named,
    /// No part row names it, but the upload holds a given-up ordered Complete that may: nothing retires. The handoff
    /// is consumed (a hold clears only when its marker turns terminal, so waiting would stop the cursor meanwhile:
    /// nv-stx's ruling (c) of 13 November 2026), warned and counted ([`PART_PAGES_HELD`]); the leaves stay `Protected` and their pages stay
    /// under the key and manifest, and q79 C8c records the attempt on the upload row ([`record_held_attempt`]) so the
    /// gate retires it once the last hold drops ([`retire_held_attempts`]). A bounded leak, never data loss.
    Held,
}

/// q79 C7 (review M2, ruling (c)): kind 7 handoffs consumed without retiring because their upload holds a given-up
/// ordered Complete (their leaves are left in place). Process-wide.
pub static PART_PAGES_HELD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// q79 C7: the records of the leaf pages `p` names that are present (a part whose staging stopped part-way staged
/// fewer), each checked as its own: a level-0 non-root leaf page of this manifest, of that page number and this
/// namespace. A page that is not is `ERR_INTERNAL`.
async fn part_page_records<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    p: &PartStagedPages,
) -> Result<Vec<RecordId>, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    let obj = Recheck::PartPages(p).obj();
    let own = (
        scope.tenant_id().map(|t| *t.as_bytes()),
        scope.namespace_id().map(|n| *n.as_bytes()),
    );
    let mut out = Vec::new();
    for n in 1..=u32::from(p.leaves) {
        let Some(page) = txn
            .get::<ManifestPageBody>(&obj.page(p.manifest, n))
            .await?
        else {
            continue;
        };
        let d = decode_manifest_page(page.record.as_bytes(), AuthTagPolicy::Absent)
            .map_err(|_| bad())?;
        if d.root
            || d.assembly
            || d.page_level != 0
            || d.page_number != n
            || d.manifest_id != *p.manifest.as_bytes()
            || own != (Some(d.tenant_id), Some(d.namespace_id))
        {
            return Err(bad());
        }
        let Entries::Leaf(leaves) = &d.entries else {
            return Err(bad());
        };
        for l in leaves {
            out.push(RecordId::from_bytes(l.record_id).map_err(|_| bad())?);
        }
    }
    Ok(out)
}

/// q79 C7 (nv-stx's condition (ii) as a consumer check): a part row names `p.manifest`, so its root (page 0) must list
/// exactly pages 1..=`leaves`, each with the SHA-256 of the page stored. Anything else is an integrity mismatch:
/// nothing is retired, it is warned and counted ([`PART_LEAVES_UNREADABLE`]), and the handoff stays for a later pass.
async fn referenced_part_is_whole<T: GuardedTxn>(
    txn: &mut T,
    p: &PartStagedPages,
) -> Result<bool, NvStxError> {
    let obj = Recheck::PartPages(p).obj();
    let mismatch = |why: &'static str| {
        PART_LEAVES_UNREADABLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        tracing::warn!(
            origin = ORIGIN,
            upload = ?p.upload.as_bytes(),
            part_number = p.part_number,
            why,
            "io.reclaim: a part row names staged leaf pages its root does not match; nothing retired"
        );
        Ok(false)
    };
    let Some(root) = txn
        .get::<ManifestPageBody>(&obj.page(p.manifest, 0))
        .await?
    else {
        return mismatch("no root page");
    };
    let Ok(root) = decode_manifest_page(root.record.as_bytes(), AuthTagPolicy::Absent) else {
        return mismatch("root does not decode");
    };
    let Entries::Interior(es) = &root.entries else {
        return mismatch("root is not an Interior page");
    };
    if es.len() != usize::from(p.leaves) {
        return mismatch("leaf count");
    }
    for (i, e) in es.iter().enumerate() {
        let n = u32::try_from(i).ok().and_then(|i| i.checked_add(1));
        let Some(page) = txn
            .get::<ManifestPageBody>(&obj.page(p.manifest, e.child_page_number))
            .await?
        else {
            return mismatch("leaf page missing");
        };
        if Some(e.child_page_number) != n || sha256(page.record.as_bytes()) != e.child_sha256 {
            return mismatch("leaf page digest");
        }
    }
    Ok(true)
}

/// q79 C7 (nv-stx's SEAM-05 ruling Q2): marks the records of the leaf pages a multipart part over 16 records staged
/// `Retiring` at `now_ms` once they are unreferenced staging: no request of this process holds the part's lease, and
/// (rechecked locked in each flip transaction) no part row of a live upload names its manifest. `None` while the lease
/// is live (the part may still commit: the caller waits); `Some(0)` for a part whose row names the manifest (the
/// upload-level gate decides it, walking its root, and keeps a held upload's parts) and for one whose upload holds a
/// given-up ordered Complete (review M2: that Complete may reference it; left in place, counted); otherwise the rows
/// flipped.
///
/// # Errors
/// Store errors, an undetermined commit (a flip is idempotent), a damaged leaf page, and a part row naming leaves its
/// root does not match (`ERR_INTERNAL`: counted, nothing retired, the cursor waits before it).
pub async fn retire_part_pages<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    p: &PartStagedPages,
    live: &LiveLeases,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    refuse_scrub(scope)?;
    match part_pages_step(md, scope, p, live, now_ms, &mut mint).await? {
        Step::Wait => Ok(None),
        Step::Named => Ok(Some(0)),
        Step::Flipped(n) => Ok(Some(n)),
        Step::Held => {
            // q79 C8c: recorded on the held upload's own row before the handoff is consumed
            let a = HeldAttempt {
                kind: HELD_ATTEMPT_STAGED_PAGES,
                part_number: u32::from(p.part_number),
                manifest_id: p.manifest.as_bytes().to_vec(),
                generation: p.generation.as_bytes().to_vec(),
                staging_lease: p.lease.as_bytes().to_vec(),
                leaves: u32::from(p.leaves),
                root_sha256: Vec::new(),
            };
            record_held_attempt(md, scope, p.at(), a, &mut mint).await
        }
    }
}

/// q79 C7/C8c: [`retire_part_pages`]'s decision and flips, shared with the upload gate's held attempts
/// ([`retire_held_attempts`]), which handles [`Step::Held`] itself.
async fn part_pages_step<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    p: &PartStagedPages,
    live: &LiveLeases,
    now_ms: u64,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Step, NvStxError> {
    // q79 C8d: before the locked recheck, whose snapshot is then taken after the barrier
    if live.is_live(p.lease)
        || live.completes_pending(p.upload)
        || live.remote_pending(scope, p.bucket).await
    {
        return Ok(Step::Wait);
    }
    let mut stripes = StripeRows::default();
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            match part_names_manifest(&mut txn, p.at()).await? {
                PartRef::Named if referenced_part_is_whole(&mut txn, p).await? => Ok(Kept::Named),
                PartRef::Named => Err(refuse(err::ERR_INTERNAL)),
                PartRef::Held => Ok(Kept::Held),
                PartRef::Free => {
                    let records = part_page_records(&mut txn, scope, p).await?;
                    // S4.12b B2: a coded part's staged leaves committed the parity rows and descriptors of the stripes
                    // closing in them (`multipart::stage_part_leaves`); that parity, which no leaf page names, retires
                    // with the leaves' data. A stripe whose closing leaf never committed has no descriptor, and its
                    // parity no row (an orphan for the sweep)
                    stripes =
                        part_stripes(&mut txn, Recheck::PartPages(p).obj(), &records, &records)
                            .await?;
                    Ok::<_, NvStxError>(Kept::Free(records))
                }
            }
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Kept::Free(r) => stripes.with_parity(r),
            Kept::Named => return Ok(Step::Named),
            Kept::Held => return Ok(Step::Held),
        }
    };
    let flipped = flip(md, scope, &records, now_ms, mint, Recheck::PartPages(p)).await?;
    // S4.12b B2: the staged stripes' descriptors, after their members' flips (as a replaced part's)
    drop_stripes(md, scope, &stripes, mint, Recheck::PartPages(p)).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: an unreferenced multipart part's staged leaf records are retiring"
        );
    }
    Ok(Step::Flipped(flipped))
}

/// q79 C8b: whether the answered part `commit`'s own marker is terminal, read locked: `Abandoned` (withdrawn), or
/// `Committed` for this part's bucket, key and generation (an ordered part commit, whose `Stored` fate writes its part
/// row in that same transaction, so a Committed part with no row naming its manifest was superseded or orphaned).
/// Absent is `false`.
async fn answered_part_settled<T: GuardedTxn>(
    txn: &mut T,
    p: &PartStagedPages,
    commit: CommitId,
) -> Result<bool, NvStxError> {
    let m = txn
        .get_for_update::<PublicationMarker>(&PublicationMarkerKey::Object {
            bucket: p.bucket,
            key: p.key.clone(),
            commit,
        })
        .await?;
    Ok(m.is_some_and(|m| {
        m.record.outcome == MarkerOutcome::Abandoned as i32
            || (m.record.outcome == MarkerOutcome::Committed as i32
                && m.record.bucket_id.as_slice() == p.bucket.as_bytes()
                && m.record.key.as_slice() == p.key.as_bytes()
                && m.record.generation.as_slice() == p.generation.as_bytes())
    }))
}

/// q79 C8b: kind 9 handoffs consumed as a skip, their answered part's marker not yet terminal (the writer of that
/// marker emits its own kind 9). Process-wide.
pub static ANSWERED_PART_SKIPS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// q79 C8b (lane nv-stx's SEAM-05 ruling of 13 November 2026): marks the records of the leaf pages an ANSWERED part
/// `commit` staged `Retiring` at `now_ms` once its own marker is terminal and nothing names its manifest, both read
/// locked in each flip transaction ([`Recheck::AnsweredPart`]). Never waits on the lease (a replay may commit an answered
/// part after its lease is gone) and never stops the cursor on an unsettled part: a marker not yet terminal is consumed
/// as a skip ([`ANSWERED_PART_SKIPS`]), and every writer of that marker emits its own kind 9. `None` only while a
/// one-sync Complete of the upload is pending here or on another node (C8a (iii), C8d). Named: `Some(0)`; Held: recorded
/// on the upload row for its gate ([`record_held_attempt`]); otherwise the rows flipped.
///
/// # Errors
/// Store errors, an undetermined commit (a flip is idempotent), and a damaged leaf page (`ERR_INTERNAL`).
pub async fn retire_answered_part_pages<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    p: &PartStagedPages,
    commit: CommitId,
    live: &LiveLeases,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Option<usize>, NvStxError> {
    refuse_scrub(scope)?;
    if live.completes_pending(p.upload) || live.remote_pending(scope, p.bucket).await {
        return Ok(None);
    }
    let mut stripes = StripeRows::default();
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            if !answered_part_settled(&mut txn, p, commit).await? {
                return Ok(None);
            }
            match part_names_manifest(&mut txn, p.at()).await? {
                PartRef::Named => Ok(Some(Kept::Named)),
                PartRef::Held => Ok(Some(Kept::Held)),
                PartRef::Free => {
                    let records = part_page_records(&mut txn, scope, p).await?;
                    // S4.12b B2: the staged stripes' parity, which no leaf page names (as `part_pages_step`)
                    stripes = part_stripes(
                        &mut txn,
                        Recheck::AnsweredPart(p, commit).obj(),
                        &records,
                        &records,
                    )
                    .await?;
                    Ok::<_, NvStxError>(Some(Kept::Free(records)))
                }
            }
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            None => {
                ANSWERED_PART_SKIPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                tracing::debug!(
                    commit_id = %commit.to_text(),
                    origin = ORIGIN,
                    "io.reclaim: an answered part is not settled; its leaves stay (handoff skipped)"
                );
                return Ok(Some(0));
            }
            Some(Kept::Named) => return Ok(Some(0)),
            Some(Kept::Held) => {
                // q79 C8c: settled but held, so recorded for the upload gate (its kind 7 step: the marker is terminal)
                let a = HeldAttempt {
                    kind: HELD_ATTEMPT_STAGED_PAGES,
                    part_number: u32::from(p.part_number),
                    manifest_id: p.manifest.as_bytes().to_vec(),
                    generation: p.generation.as_bytes().to_vec(),
                    staging_lease: p.lease.as_bytes().to_vec(),
                    leaves: u32::from(p.leaves),
                    root_sha256: Vec::new(),
                };
                return record_held_attempt(md, scope, p.at(), a, &mut mint).await;
            }
            Some(Kept::Free(r)) => stripes.with_parity(r),
        }
    };
    let flipped = flip(
        md,
        scope,
        &records,
        now_ms,
        &mut mint,
        Recheck::AnsweredPart(p, commit),
    )
    .await?;
    // S4.12b B2: the staged stripes' descriptors, after their members' flips
    drop_stripes(
        md,
        scope,
        &stripes,
        &mut mint,
        Recheck::AnsweredPart(p, commit),
    )
    .await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: a settled answered part's unreferenced staged leaf records are retiring"
        );
    }
    Ok(Some(flipped))
}

/// q79 C8c: what one part-level retire step decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Not due: a live lease, a pending one-sync Complete here or on another node.
    Wait,
    /// A part row (or a live completion's ASSEMBLY) names the manifest: the upload-level gate decides it.
    Named,
    /// No part row names it and the upload holds a given-up ordered Complete: nothing retires.
    Held,
    /// The rows flipped `Retiring`.
    Flipped(usize),
}

/// (q79 C3b) The kind-6 handoffs [`retire_answered_chunks`] skipped (the PUT's marker not `Abandoned`, or a version
/// exists): each consumed, its chunks left to the version or to the withdrawal's own handoff (lane nv-stx's ruling,
/// condition 4).
pub static ANSWERED_SKIPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// (q79 C3b, lane nv-stx's SEAM-05 ruling of 13 November 2026) Marks the records of the chunks `c` names `Retiring` at
/// `now_ms` when the ANSWERED chunked PUT `commit` that staged them was withdrawn: its own marker reads `Abandoned` and
/// no version of its generation exists, both read locked in each flip transaction ([`Recheck::Answered`]). Never waits
/// on the lease (a replay may publish an answered PUT after its lease is gone) and never blocks the cursor: otherwise
/// the handoff is consumed as a skip ([`ANSWERED_SKIPS`], a debug line with the commit), and the writer of a later
/// `Abandoned` marker emits its own handoff. A second handoff over chunks already retired flips nothing (idempotent).
///
/// # Errors
/// Store errors, an undetermined commit (a flip is idempotent), and a damaged chunk page (`ERR_INTERNAL`).
pub async fn retire_answered_chunks<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    c: &StagedChunks,
    commit: CommitId,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<usize, NvStxError> {
    refuse_scrub(scope)?;
    let check = Recheck::Answered(c, commit);
    let records = {
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let found = async {
            if !check.holds(&mut txn).await? {
                return Ok(None);
            }
            let mut out = Vec::new();
            for m in &c.chunks {
                out.extend(staged_page_records(&mut txn, scope, check.obj(), *m).await?);
            }
            out.sort_unstable();
            out.dedup();
            // S4.12b A2: the staged stripes' parity, which no chunk page names, retires with their data
            let out = with_parity(&mut txn, check.obj(), out).await?;
            Ok::<_, NvStxError>(Some(out))
        }
        .await;
        let _ = txn.rollback().await;
        match found? {
            Some(r) => r,
            None => {
                ANSWERED_SKIPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::debug!(
                    commit_id = %commit.to_text(),
                    origin = ORIGIN,
                    "io.reclaim: an answered chunked PUT is not withdrawn; its chunks stay (handoff skipped)"
                );
                return Ok(0);
            }
        }
    };
    let flipped = flip(md, scope, &records, now_ms, &mut mint, check).await?;
    if flipped > 0 {
        tracing::info!(
            rows = flipped,
            origin = ORIGIN,
            "io.reclaim: a withdrawn answered chunked PUT's staged records are retiring"
        );
    }
    Ok(flipped)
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
/// through the rechecked retire paths ([`retire`], [`reclaim_upload`] under `lwm`, [`retire_staged_chunks`]), and stops
/// at the first handoff that is not due or fails. The cursor then advances past what was done, in its own
/// transaction at the revision it was read at (a concurrent consumer's advance wins and this one's work, idempotent,
/// is simply repeated by nobody). A crash between a retire and the advance repeats the retire, which finds the rows
/// already `Retiring`. Every retire rechecks the object's current state, so nothing here depends on the order of one
/// object's events across partitions (a change of the partition count moves an object's later events to another
/// partition). `marker_bucket` is a bucket of the namespace, named by the advance's publication marker.
///
/// # Errors
/// Store errors reading the cursor or the events, or advancing the cursor; a retire's error only stops the run.
#[allow(
    clippy::too_many_arguments,
    reason = "q87 MP2c adds the low-water mark beside the clocks"
)]
pub async fn consume_handoffs<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    partition: u16,
    marker_bucket: BucketId,
    live: &LiveLeases,
    lwm: u64,
    now_ms: u64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Consumed, NvStxError> {
    refuse_scrub(scope)?;
    let ck = OutboxConsumerKey {
        consumer_id: RECLAIM_CONSUMER.into(),
        partition,
    };
    let t_read = std::time::Instant::now();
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
    let read_us = us_since(t_read);
    let t_handoffs = std::time::Instant::now();
    let (mut handoffs, mut slowest_us) = (0usize, 0u64);
    for (k, ev) in &page.events {
        let t_one = std::time::Instant::now();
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
                // q87 MP2c: a Complete's version (linked, field 23) retires nothing itself; its upload's gate runs
                match retire(md, scope, &s, now_ms, &mut mint).await {
                    Ok(n) => match linked_upload(md, scope, &s).await {
                        Ok(Some(u)) => reclaim_upload(md, scope, &u, live, lwm, now_ms, &mut mint)
                            .await
                            .map(|r| r.map(|m| m + n)),
                        Ok(None) => Ok(Some(n)),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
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
                // q87 MP2c: through the upload gate, never at once (design v2 §3.5)
                reclaim_upload(md, scope, &u, live, lwm, now_ms, &mut mint).await
            }
            // q87 MP2 (design v2 H1): the removed version owned no record; its parts are its upload's, and the
            // upload-level gate (MP2c) reclaims what no live completion references
            Handoff::CompletionRemoved {
                bucket,
                key,
                generation,
                upload,
            } => {
                let u = AbortedUpload {
                    bucket,
                    key,
                    upload,
                    generation,
                };
                reclaim_upload(md, scope, &u, live, lwm, now_ms, &mut mint).await
            }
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
            // q79 C7: a part over 16 records' staged leaf pages
            Handoff::PartStagedPages {
                bucket,
                key,
                generation,
                upload,
                part_number,
                manifest,
                lease,
                leaves,
            } => {
                let p = PartStagedPages {
                    bucket,
                    key,
                    generation,
                    upload,
                    part_number,
                    manifest,
                    lease,
                    leaves,
                };
                retire_part_pages(md, scope, &p, live, now_ms, &mut mint).await
            }
            // q79 C3b: never `None` (never stops the cursor): retired under the Abandoned marker, or skipped
            Handoff::AnsweredStagedChunks {
                bucket,
                key,
                generation,
                lease,
                chunks,
                commit,
            } => {
                let c = StagedChunks {
                    bucket,
                    key,
                    generation,
                    lease,
                    chunks,
                };
                retire_answered_chunks(md, scope, &c, commit, now_ms, &mut mint)
                    .await
                    .map(Some)
            }
            // q79 C8b: an answered part's staged leaf pages, retired only once its own marker is terminal
            Handoff::AnsweredPartStagedPages {
                bucket,
                key,
                generation,
                upload,
                part_number,
                manifest,
                lease,
                leaves,
                commit,
            } => {
                let p = PartStagedPages {
                    bucket,
                    key,
                    generation,
                    upload,
                    part_number,
                    manifest,
                    lease,
                    leaves,
                };
                retire_answered_part_pages(md, scope, &p, commit, live, now_ms, &mut mint).await
            }
            // q79 C8a: the manifest a part re-upload replaced
            Handoff::PartReplaced {
                bucket,
                key,
                generation,
                upload,
                part_number,
                manifest,
                root_digest,
            } => {
                let p = PartReplaced {
                    bucket,
                    key,
                    generation,
                    upload,
                    part_number,
                    manifest,
                    root_digest,
                };
                retire_replaced_part(md, scope, &p, live, now_ms, &mut mint).await
            }
        };
        handoffs += 1;
        slowest_us = slowest_us.max(us_since(t_one));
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
    let handoffs_us = us_since(t_handoffs);
    let t_advance = std::time::Instant::now();
    let page_step = |advance_us: u64| {
        tracing::debug!(
            target: STEP,
            step = "page",
            partition,
            events = done.events,
            handoffs,
            rows = done.retired_rows,
            read_us,
            handoffs_us,
            slowest_us,
            advance_us,
            "io.reclaim: step"
        );
    };
    if reached == acked {
        page_step(0);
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
    page_step(us_since(t_advance));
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
/// no cursor row holds the trim at order 0. A consumer in `class_held` (WP-D3-02 task 2: `cp023.metering`) holds only
/// the events of its one class (§3.12: an event waits for the mandatory consumers whose class filter includes it): the
/// trim stops at the first event of that class past its cursor (no row: cursor 0), and passes the other classes. At
/// most [`TRIM_BATCH`] events per call, in one transaction committed under a standalone marker naming `marker_bucket`.
/// The cursors are read at the transaction's snapshot; a cursor only moves forward, so a stale read only trims less.
/// `now_ns` is the caller's commit clock, never a wall clock.
///
/// # Errors
/// Store errors reading the cursors or the events, or committing the deletes.
#[allow(
    clippy::too_many_arguments,
    reason = "the trim's inputs: store, scope, partition, both consumer sets, marker bucket, clock and minter"
)]
pub async fn trim_outbox<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    partition: u16,
    mandatory: &[&str],
    class_held: &[(&str, EventClass)],
    marker_bucket: BucketId,
    now_ns: i64,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Trimmed, NvStxError> {
    refuse_scrub(scope)?;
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
        let mut class_cursors = Vec::with_capacity(class_held.len());
        for (id, class) in class_held {
            let ck = OutboxConsumerKey {
                consumer_id: (*id).into(),
                partition,
            };
            let acked = txn
                .get::<OutboxConsumer>(&ck)
                .await?
                .map_or(0, |c| c.record.acked_order);
            class_cursors.push((*id, event_type(*class), acked));
        }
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
            // SEAM-25 INV-BIL-03: an event of a class-held consumer's class waits for that consumer's cursor
            if let Some((id, _, _)) = class_cursors
                .iter()
                .find(|(_, t, a)| *t == ev.r#type && *a < k.commit_order)
            {
                done.held_by = Some((*id).to_owned());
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
