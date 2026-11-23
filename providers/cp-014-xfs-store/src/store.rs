//! D36 WP-D0-15 S4b-1: CP-014's `EncodedStore`, the SEAM-04 0.10 §3.21a write/read subset, over S4a's lanes.
//!
//! Write path (§3.15):
//! - The scope is checked before any I/O: WRITE granted, `writer_epoch` present, no reserved op bit. The allocation's
//!   `ALLOC.desc` must be active and name this pool and the scope's tenant, namespace and generation (INV-PF-09). A
//!   new segment's generation must not exceed the descriptor's reserved bound (§3.6).
//! - The records are grouped by lane: one per (allocation, security domain, lane class, PROFILE_CONTEXT). A segment
//!   holds one namespace and one security domain (INV-PF-06, -07).
//! - Each group is one `Lane::append`, so one `fdatasync`, and every receipt follows it (INV-PF-11).
//! - A segment's owner comes from the scope; the lane refuses a record whose owner differs.
//! - A full segment (`PF_NO_CAPACITY` before any write) is replaced by a fresh one and the group retried once.
//! - A lane that failed I/O is poisoned and dropped, so the next call opens a fresh segment (INV-PF-12).
//! - When one group fails after an earlier group synced, the call fails as a whole. The earlier records are durable
//!   but unacknowledged, and are left to staging cleanup (SEAM-05).
//!
//! Read path (§3.17): the scope must grant READ. The segment is opened against the scope's owner and the request's
//! security domain, and only verified blocks are returned.
//!
//! Stubbed, labelled:
//! - `segment_generation` comes from `XfsStoreConfig::first_segment_generation`, counting up; the allocation's
//!   reserved block arrives with S8 adoption.
//! - Pool adoption: the store takes an already-verified pool-root descriptor. Since SEAM-04 0.13 that descriptor
//!   comes from `lifecycle::XfsLifecycle::open`, after the §3.4 checks and `LOCK`; adopt itself is still OD-PF-06.
//!
//! Deferred (§3.21a): the OD-PF-05 worker pool. These futures do blocking file I/O on the polling thread.

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_encoded_store::receipt::{DurabilityReceipt, RECEIPT_VERSION};
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, GatherBatch, MAX_RELOCATE_RECORDS, PfError, ReadRequest,
    RelocatedRecord, RelocationPlan, Representation, RewriteRecord, ScannedRecord, ScannedSegment,
    SegmentRef, StoreOps, StoreScope, StoredRange, WriteBatch, WriteIo,
};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::{AllocationState, FlushProfile, MediaClass, Qualification};
use nv_stx_format::record::{RecordHeaderV1, ReprField, ReprRegistry, TLV_PROFILE_CONTEXT, Tlv};
use nv_stx_format::segment::{LaneClass, SegmentHeaderV1};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{NodeId, RecordId, StagingLeaseId};
use nv_stx_types::repr;
use rustix::fs::{Mode, OFlags, openat2};
use rustix::io::Errno;

use crate::data_io::{DataIo, DataIoStats, PoolIo, ReadMode};
use crate::lane::{
    GatherRecord, Lane, LaneReceipt, ReadScratch, RecordWrite, SegmentOwner, SegmentReader,
    allocation_dir, open_dir, read_allocation_descriptor, reclaim_segment, resolve, scan_segment,
    segment_path,
};

/// One lane group's records in the form the batch came in (S6.27: a payload in parts stays in parts).
enum LaneWrites<'a> {
    Flat(Vec<RecordWrite<'a>>),
    Gathered(Vec<GatherRecord<'a>>),
}

impl LaneWrites<'_> {
    fn write(
        &mut self,
        lane: &mut Lane,
        reg: &dyn ReprRegistry,
        out: &mut Vec<LaneReceipt>,
    ) -> Result<u64, NvStxError> {
        match self {
            Self::Flat(w) => lane.write(w, reg, out),
            Self::Gathered(w) => lane.write_gathered(w, reg, out),
        }
    }
}
use crate::zero_ahead::WriteLoad;

/// Fresh segment IDs from the kernel's OS CSPRNG (INV-PF-34). Never content-derived.
pub trait SegmentIdSource: Send + Sync {
    /// One fresh, non-zero segment ID. A failing entropy source is an error (its own SEAM-02 code), never a panic
    /// and never zeros; the store draws before it takes a segment generation, so a failure burns none.
    fn segment_id(&self) -> Result<[u8; 16], PfError>;
}

/// The product representation registry of the raw baseline: compression `none` v1, encryption `none` v1 and
/// chunking `raw-framing` v1, and nothing else. That is what the v1 GET serves and the bed seed writes; a transform
/// code arrives with its provider.
#[derive(Clone, Copy, Debug, Default)]
pub struct BaselineRepr;

impl ReprRegistry for BaselineRepr {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        // SEAM-04 INV-PF-02: the codes are SEAM-02's registry constants, never a PF-local copy
        version == 1
            && code
                == match field {
                    ReprField::Compression => repr::COMPRESSION_NONE,
                    ReprField::Encryption => repr::ENCRYPTION_NONE,
                    ReprField::Chunking => repr::CHUNKING_RAW_FRAMING,
                }
    }
}

/// What one store instance writes with: the node, the pool's descriptor values (§3.5) and the provider's identity.
#[derive(Clone, Debug)]
pub struct XfsStoreConfig {
    pub node: NodeId,
    pub pool_id: [u8; 16],
    pub flush_profile: FlushProfile,
    pub qualification: Qualification,
    /// §3.21a `PackageDigest`: the digest of the artifact containing CP-014.
    pub provider_digest: ArtifactDigest,
    pub record_alignment: u32,
    pub check_block_size: u32,
    pub target_size_bytes: u64,
    /// Stubbed until S8 adoption reads the allocation's reserved block.
    pub first_segment_generation: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct LaneKey {
    allocation: [u8; 16],
    security_domain: [u8; 16],
    lane_class: u16,
    /// The PROFILE_CONTEXT value without `policy_generation` ([`lane_profile`]).
    profile: Vec<u8>,
    /// (0.14) `Some` for a stream lane: the stream's own segments (§3.7 "Stream lanes").
    stream: Option<[u8; 16]>,
    /// D36 lane fan-out: which of the key's [`XfsStore::with_small_record_lanes`] lanes (a small-record batch) or
    /// [`XfsStore::with_large_record_lanes`] lanes (a batch with a record over [`FANOUT_MAX_PAYLOAD`]); always 0 for a
    /// stream lane, and with one lane of the batch's class (the default).
    slot: u8,
}

/// D36 lane fan-out: the largest payload a batch may carry and still be spread over a key's lanes. Its span stays well
/// inside zero-ahead's [`crate::zero_ahead::ZERO_AHEAD_MAX_SPAN`]; a small batch (at most
/// [`crate::zero_ahead::SMALL_BATCH_BYTES`]) always writes on pre-zeroed space (an appending lane gains nothing from
/// fan-out: each appending `fdatasync` commits the journal), a larger one only while the pool's writes run one at a
/// time ([`crate::zero_ahead::wants_zeros`]).
pub const FANOUT_MAX_PAYLOAD: usize = 1 << 20;

/// The most lanes per key [`XfsStore::with_small_record_lanes`] takes.
pub const MAX_SMALL_RECORD_LANES: u8 = 8;

/// The most lanes per key [`XfsStore::with_large_record_lanes`] takes.
pub const MAX_LARGE_RECORD_LANES: u8 = 8;

/// D36 (XO ruling, 7 Nov 2026; booking #46: +7 % obj/s and −33 % p99 over 2 lanes at 64 KiB PUT c32 on EC2 gp3): the
/// lanes per key a pool opened by [`crate::lifecycle::XfsLifecycle`] fans small-record batches over, unless configured.
/// `XfsStore::new` alone keeps 1. Re-measured 10 Nov 2026 (x86 bench, ext4 on EBS, 64 KiB one-sync PUT c32): 1 lane
/// 2,041 obj/s, 4 lanes 3,309 (p99 24 ms), 8 lanes 3,236 (p99 56 ms), 16 lanes 3,255 (p99 90 ms): 4 stays.
pub const DEFAULT_SMALL_RECORD_LANES: u8 = 4;

/// The lane count a pool opened by [`crate::lifecycle::XfsLifecycle`] takes when none is configured, from the pool's
/// `POOL.desc` `media_class` (§3.10; discovery's class for the device):
/// - NVMe and SSD: [`DEFAULT_SMALL_RECORD_LANES`], the measured default (parallel device queues).
/// - HDD and eMMC: 1 lane, group commit as the only batching. A design choice, not a measurement (no bed has these
///   media): parallel appends on a single-queue device turn sequential writes into seeks.
///
/// Every lane keeps SEAM-04 INV-PF-11: a receipt only after its own lane's covering `fdatasync`.
#[must_use]
pub fn default_small_record_lanes(media: MediaClass) -> u8 {
    match media {
        MediaClass::Nvme | MediaClass::Ssd => DEFAULT_SMALL_RECORD_LANES,
        MediaClass::Hdd | MediaClass::Emmc => 1,
    }
}

/// (0.14) A segment this store opened for a stream: the only segments `release_stream` may reclaim.
#[derive(Clone, Copy, PartialEq, Eq)]
struct StreamSegment {
    allocation: [u8; 16],
    security_domain: [u8; 16],
    segment_id: [u8; 16],
    generation: u64,
}

/// CP-014's node-local `EncodedStore` (§3.21a) over one verified pool root.
pub struct XfsStore {
    /// Shared with the segment readers of the `direct` read mode, which open their `O_DIRECT` descriptor beneath it.
    root: Arc<OwnedFd>,
    cfg: XfsStoreConfig,
    ids: Arc<dyn SegmentIdSource>,
    reg: Arc<dyn ReprRegistry + Send + Sync>,
    next_generation: AtomicU64,
    lanes: Mutex<HashMap<LaneKey, Arc<Mutex<Lane>>>>,
    /// (0.14) Per stream (its staging lease), every segment opened for it, until `release_stream`.
    streams: Mutex<HashMap<[u8; 16], Vec<StreamSegment>>>,
    /// D36 lane fan-out: lanes per key for small-record batches (1: no fan-out).
    small_record_lanes: u8,
    /// Storage's `[metadata] large_record_lanes`: lanes per key for large-record batches (1: none, this type's
    /// default; storage's default is 4).
    large_record_lanes: u8,
    /// Round-robin over those lanes, one turn counter per key (its slot-0 form) and class (`[small, large]`), so the
    /// two classes never shift each other's turn: a store-wide counter would let keys that alternate pin each key to
    /// one slot.
    next_slot: Mutex<HashMap<LaneKey, [u8; 2]>>,
    /// Segment recycling ([`crate::recycle`]): a dead segment goes to its allocation's free list and a new segment
    /// takes a free file of its allocation and security domain. Off for [`XfsStore::new`]; [`crate::lifecycle`] turns
    /// it on.
    recycle_segments: bool,
    /// Zero-ahead's view of this pool's write load: every lane reads it, every lane write and its sync enters it
    /// ([`crate::zero_ahead::wants_zeros`]: a batch over `SMALL_BATCH_BYTES` zeros ahead only while writes run one at
    /// a time, so a bandwidth-bound device never writes each byte twice).
    load: Arc<WriteLoad>,
    /// S6.29: the pool's data-file I/O ([`XfsStore::with_data_io`]; buffered, no write advice, by default).
    io: Arc<PoolIo>,
    /// Option (A), S6.20 E5: `(allocation, segment)` of every lane this store closed (rolled over, dropped after a
    /// failure, or a released stream's), in close order, until [`XfsStore::take_retired`]. Nothing appends to them
    /// again, so once every PUT answered before their close has settled they can join the replay floor.
    #[cfg(feature = "object-meta")]
    retired: Mutex<Vec<([u8; 16], [u8; 16])>>,
    /// Option (A), S6.20 E5: one replay-floor write at a time (read, merge, replace).
    #[cfg(feature = "object-meta")]
    floor_lock: Mutex<()>,
    /// S6.26 (XO, 23 Nov 2026): how many threads the start's crash-replay scan reads unsettled segments on
    /// ([`XfsStore::with_replay_scan_workers`]).
    #[cfg(feature = "object-meta")]
    replay_scan_workers: usize,
    /// OD-PF-16: closed lanes waiting for [`XfsStore::seal_lanes_blocking`] (sealed off the PUT path), each with its
    /// `(allocation, segment)` so a reclaim can withdraw one without its lane lock. A lane leaves the queue only once
    /// sealed (its seal ran under its lane lock) or withdrawn by a reclaim, so a segment is never freed while it seals.
    to_seal: Mutex<Vec<SealQueued>>,
}

/// OD-PF-16: the sealer thread of [`XfsStore::spawn_sealer`]; dropping it stops the thread and waits for it (a seal in
/// flight finishes first).
pub struct Sealer {
    stop: Option<std::sync::mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Sealer {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// OD-PF-16: one closed lane queued for its seal, named by `(allocation, segment)`.
struct SealQueued {
    allocation: [u8; 16],
    segment: [u8; 16],
    lane: Arc<Mutex<Lane>>,
}

/// OD-PF-16 (SEAM-04 §3.7, recommended default): a lane that took no record for this long is sealed.
pub const SEAL_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
/// How often the sealer thread ([`XfsStore::spawn_sealer`]) looks for rolled and idle lanes.
pub const SEAL_SWEEP: std::time::Duration = std::time::Duration::from_secs(5);

fn mismatch() -> NvStxError {
    NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build()
}

/// The process's open descriptors (`/proc/self/fd`, less the one this count holds); `None` when even that open fails.
fn open_fds() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|d| d.count().saturating_sub(1))
}

/// The error line of a call that failed at the fd limit again after [`XfsStore::fd_relief`] (any other error: none).
fn fd_still(during: &'static str, e: &PfError) {
    if crate::lane::is_fd_limit(e) {
        tracing::error!(
            during,
            fds = ?open_fds(),
            "cp-014: still at the fd limit after closing every idle lane; the call fails as an internal error (raise the unit's LimitNOFILE; storage logs the limit at start)"
        );
    }
}

fn poisoned_lock() -> NvStxError {
    // a panic while a lane or the lane map was held; the store fails closed rather than reuse unknown state
    NvStxError::builder(pf::PF_IO).build()
}

/// The PROFILE_CONTEXT a record must carry (§3.9).
fn profile_of(tlvs: &[Tlv]) -> Result<&Tlv, PfError> {
    tlvs.iter()
        .find(|t| t.typ == TLV_PROFILE_CONTEXT)
        .ok_or_else(|| NvStxError::builder(pf::PF_FORMAT_UNSUPPORTED).build())
}

/// The part of a PROFILE_CONTEXT value that picks a lane: everything except `policy_generation` (§3.9 bytes 32..40),
/// which changes on every ACL, role or binding change. Keying on it opened a new lane per generation and left the
/// superseded lane's fd and unsealed segment open until restart. Each record still carries its own full value.
fn lane_profile(profile: &Tlv) -> Vec<u8> {
    let mut v = profile.value.clone();
    if let Some(generation) = v.get_mut(32..40) {
        generation.fill(0);
    }
    v
}

/// Option (A), S6.20 E5: where a replay scan stopped in one segment.
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanStop {
    pub segment_id: [u8; 16],
    pub offset: u64,
    pub code: nv_stx_errors::ErrorCode,
}

/// Option (A), S6.20 E5: what [`XfsStore::scan_object_meta_bounded`] found.
#[cfg(feature = "object-meta")]
#[derive(Clone, Debug)]
pub struct ObjectMetaScan {
    /// Every complete OBJECT_META carrier of the segments read, each with its rebuilt receipt, segment by segment in
    /// file order.
    pub metas: Vec<(nv_stx_format::object_meta::ObjectMetaV1, DurabilityReceipt)>,
    /// The segments read in full with nothing damaged, quarantined or unverified in them: settled once the replay of
    /// `metas` ends. Any other segment is never settled, so every start reports it again (never a silent absence).
    pub scanned: Vec<[u8; 16]>,
    /// The segments the floor listed, not read.
    pub skipped: usize,
    /// The silent tears treated as absent: the file ends inside the span (a header block's at offset 0).
    pub torn: Vec<ScanStop>,
    /// Non-zero tails no verified prefix explains, with nothing whole after them
    /// ([`crate::lane::ReplayEnd::TailUnverified`]): reported, never published, never cut.
    pub tail_unverified: Vec<ScanStop>,
    /// Records whose whole span is on disk and does not verify, and gaps before a resync hit: skipped, never
    /// published, while the valid chain records after them are listed ([`crate::lane::scan_segment_for_replay`]).
    pub damaged: Vec<ScanRegion>,
    /// Records reached only by resync after a damaged prefix (and every record after them in their segment): never
    /// listed in `metas`.
    pub quarantined: Vec<ScanRegion>,
    /// The floor the scan ran with: only [`crate::replay_floor::FloorState::Loaded`] skipped anything.
    pub floor: crate::replay_floor::FloorState,
    /// S6.26: the threads the segment reads ran on (at most the segments read).
    pub scan_workers: usize,
    /// S6.26: the bytes the walks read through, over every segment read, and the most of one segment (with the scan's
    /// time, these tell a latency-bound start from a bandwidth-bound one).
    pub bytes_read: u64,
    pub max_segment_bytes: u64,
}

/// Option (A), S6.20 E5: a byte range of one segment a replay scan reports (damaged or quarantined).
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanRegion {
    pub segment_id: [u8; 16],
    pub offset: u64,
    pub len: u64,
    /// From a CRC-verified prefix only.
    pub record_id: Option<[u8; 16]>,
}

/// S6.26 (XO, 23 Nov 2026): the most threads the crash-replay scan reads segments on. The B1 crash start scanned its 8
/// open lanes' segments one after another (scan_ms 33,295), one pread per record.
#[cfg(feature = "object-meta")]
pub const MAX_REPLAY_SCAN_WORKERS: usize = 8;

#[cfg(feature = "object-meta")]
fn default_replay_scan_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_REPLAY_SCAN_WORKERS)
}

/// One segment the crash-replay scan reads: its ID and the offsets the caller quarantined in it.
#[cfg(feature = "object-meta")]
type ScanTask = ([u8; 16], Vec<u64>);

/// S6.26: reads every `todo` segment through [`crate::lane::scan_segment_for_replay_quarantining`] on up to `workers`
/// threads (the calling thread one of them) and returns the results in `todo`'s order, so the caller's fold sees what
/// a one-thread scan sees. The work is read-only: a later segment read after an earlier one failed is dropped unread
/// by the fold. A helper thread that cannot be spawned (a unit's TasksMax, or `may_spawn` false) never fails the start:
/// it only leaves more work to the others, down to the calling thread alone. Returns the results and the threads that
/// ran.
#[cfg(feature = "object-meta")]
fn scan_segments_in_order(
    root: std::os::fd::BorrowedFd<'_>,
    alloc: &[u8; 16],
    reg: &(dyn ReprRegistry + Send + Sync),
    todo: &[ScanTask],
    workers: usize,
    may_spawn: &dyn Fn() -> bool,
) -> (
    Vec<Result<crate::lane::ReplaySegmentScan, NvStxError>>,
    usize,
) {
    use crate::lane::scan_segment_for_replay_quarantining;
    let one =
        |(id, here): &ScanTask| scan_segment_for_replay_quarantining(root, alloc, id, reg, here);
    let workers = workers.min(todo.len());
    if workers <= 1 {
        return (
            todo.iter().map(one).collect(),
            usize::from(!todo.is_empty()),
        );
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || {
        let mut got = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(t) = todo.get(i) else {
                return got;
            };
            got.push((i, one(t)));
        }
    };
    let (mut all, ran) = std::thread::scope(|s| {
        let helpers: Vec<_> = (1..workers)
            .filter(|_| may_spawn())
            .filter_map(|_| {
                std::thread::Builder::new()
                    .name("nvstx-replay-scan".into())
                    .spawn_scoped(s, work)
                    .ok()
            })
            .collect();
        let ran = helpers.len().saturating_add(1);
        let mut all = work();
        for h in helpers {
            match h.join() {
                Ok(got) => all.extend(got),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        (all, ran)
    });
    // each index below todo.len() was taken by exactly one thread, and every thread ran until none was left
    all.sort_unstable_by_key(|(i, _)| *i);
    (all.into_iter().map(|(_, r)| r).collect(), ran)
}

/// Option (A), S6.20 E5: a failed replay scan; `stop` names the segment and offset of a record this reader cannot
/// accept (SEAM-04 §3.19 step 3's report), `None` for any other failure.
#[cfg(feature = "object-meta")]
#[derive(Debug)]
pub struct ReplayScanError {
    pub error: PfError,
    pub stop: Option<ScanStop>,
}

impl XfsStore {
    /// A store over `root`, a pool-root descriptor already verified by the §3.4 pre-write checks.
    pub fn new(
        root: OwnedFd,
        cfg: XfsStoreConfig,
        ids: Arc<dyn SegmentIdSource>,
        reg: Arc<dyn ReprRegistry + Send + Sync>,
    ) -> Self {
        let next_generation = AtomicU64::new(cfg.first_segment_generation);
        let io = Arc::new(PoolIo::new(DataIo::default(), cfg.pool_id));
        Self {
            root: Arc::new(root),
            cfg,
            ids,
            reg,
            next_generation,
            lanes: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            small_record_lanes: 1,
            large_record_lanes: 1,
            recycle_segments: false,
            next_slot: Mutex::new(HashMap::new()),
            load: Arc::new(WriteLoad::default()),
            io,
            #[cfg(feature = "object-meta")]
            retired: Mutex::new(Vec::new()),
            #[cfg(feature = "object-meta")]
            floor_lock: Mutex::new(()),
            #[cfg(feature = "object-meta")]
            replay_scan_workers: default_replay_scan_workers(),
            to_seal: Mutex::new(Vec::new()),
        }
    }

    /// S6.26 (XO, 23 Nov 2026): the crash-replay scan reads up to `n` unsettled segments at a time, each on its own
    /// thread. The result is folded in segment order, so it equals a one-thread scan's (the default is the host's
    /// parallelism, at most [`MAX_REPLAY_SCAN_WORKERS`]). `n` is clamped to 1..=[`MAX_REPLAY_SCAN_WORKERS`].
    #[cfg(feature = "object-meta")]
    #[must_use]
    pub fn with_replay_scan_workers(mut self, n: usize) -> Self {
        self.replay_scan_workers = n.clamp(1, MAX_REPLAY_SCAN_WORKERS);
        self
    }

    /// D36 lane fan-out: spreads each key's small-record batches (every payload at most [`FANOUT_MAX_PAYLOAD`], no
    /// stream) over `n` lanes in turn, each its own segment with its own zero-ahead and `fdatasync`. The default, 1,
    /// keeps one lane per key; `n` is clamped to 1..=[`MAX_SMALL_RECORD_LANES`]. Large-record batches take
    /// [`XfsStore::with_large_record_lanes`]'s lanes (the key's first lane by default) and stream batches always their
    /// stream's own lane.
    #[must_use]
    pub fn with_small_record_lanes(mut self, n: u8) -> Self {
        self.small_record_lanes = n.clamp(1, MAX_SMALL_RECORD_LANES);
        self
    }

    /// Storage's `[metadata] large_record_lanes` (default 4, d2-p6ab A/B): spreads each key's large-record batches (a
    /// record over [`FANOUT_MAX_PAYLOAD`], no stream) over `n` lanes in turn, with a turn counter of their own (the
    /// small-record turn never moves it). Each lane is its own segment with its own lock, zero-ahead and `fdatasync`,
    /// and one batch stays one append and one sync on one lane, so SEAM-04 INV-PF-11 holds per lane as for the
    /// small-record fan-out. The default, 1, keeps every large batch on the key's first lane; `n` is clamped to
    /// 1..=[`MAX_LARGE_RECORD_LANES`]. Stream batches always use their stream's own lane.
    #[must_use]
    pub fn with_large_record_lanes(mut self, n: u8) -> Self {
        self.large_record_lanes = n.clamp(1, MAX_LARGE_RECORD_LANES);
        self
    }

    /// S6.29: the pool's data-file I/O ([`crate::data_io`]): its read mode, the threshold from which a read takes it,
    /// whether a synced batch is advised `DONTNEED`, and (S6.27 c)) whether large records are written `O_DIRECT`. The
    /// default is today's buffered I/O.
    #[must_use]
    pub fn with_data_io(mut self, io: DataIo) -> Self {
        self.io = Arc::new(PoolIo::new(io, self.cfg.pool_id));
        self
    }

    /// The pool's data-file I/O ([`XfsStore::with_data_io`]).
    #[must_use]
    pub fn data_io(&self) -> DataIo {
        self.io.cfg
    }

    /// What the pool's data I/O did (tests and evidence).
    #[must_use]
    pub fn data_io_stats(&self) -> DataIoStats {
        self.io.stats()
    }

    /// Test hook (S6.29): the pool's next `O_DIRECT` open is refused as a filesystem without direct I/O refuses it
    /// (`EINVAL`), so the latch and its buffered fallback are tested on any filesystem. Production never calls it.
    #[doc(hidden)]
    pub fn refuse_direct_io_for_tests(&self) {
        self.io.inject_refusal();
    }

    /// Test hook (S6.27 c)): the pool's next `O_DIRECT` record write is refused as a filesystem without direct writes
    /// refuses it (`EINVAL`), so the write latch and its buffered completion are tested on any filesystem. Production
    /// never calls it.
    #[doc(hidden)]
    pub fn refuse_direct_writes_for_tests(&self) {
        self.io.inject_write_refusal();
    }

    /// Segment recycling on or off ([`crate::recycle`]; off by default for [`XfsStore::new`]).
    #[must_use]
    pub fn with_segment_recycling(mut self, on: bool) -> Self {
        self.recycle_segments = on;
        self
    }

    /// The most free files one allocation and security domain keeps: two per lane of the wider fan-out (small or
    /// large records; a surplus dead segment is unlinked).
    fn free_list_bound(&self) -> usize {
        usize::from(self.small_record_lanes.max(self.large_record_lanes)).saturating_mul(2)
    }

    pub fn config(&self) -> &XfsStoreConfig {
        &self.cfg
    }

    /// The small-record lanes per key this store fans over ([`XfsStore::with_small_record_lanes`]).
    #[must_use]
    pub fn small_record_lanes(&self) -> u8 {
        self.small_record_lanes
    }

    /// The large-record lanes per key this store fans over ([`XfsStore::with_large_record_lanes`]).
    #[must_use]
    pub fn large_record_lanes(&self) -> u8 {
        self.large_record_lanes
    }

    fn owner(&self, scope: &StoreScope, security_domain: [u8; 16]) -> SegmentOwner {
        SegmentOwner {
            pool_id: self.cfg.pool_id,
            allocation_id: *scope.allocation.as_bytes(),
            tenant_id: *scope.tenant.as_bytes(),
            namespace_id: *scope.namespace.as_bytes(),
            security_domain_id: security_domain,
            allocation_generation: scope.allocation_generation,
        }
    }

    /// SEAM-04 INV-PF-09 on the write side: the scope's allocation exists, is active, and its `ALLOC.desc` names this
    /// pool and the scope's tenant, namespace and allocation generation. Returns the descriptor's reserved
    /// segment-generation bound.
    fn check_allocation(&self, scope: &StoreScope) -> Result<u64, PfError> {
        let a = read_allocation_descriptor(self.root.as_fd(), scope.allocation.as_bytes())?;
        if a.allocation_id != *scope.allocation.as_bytes()
            || a.pool_id != self.cfg.pool_id
            || a.tenant_id != *scope.tenant.as_bytes()
            || a.namespace_id != *scope.namespace.as_bytes()
            || a.allocation_generation != scope.allocation_generation
            || a.state != AllocationState::Active
        {
            return Err(mismatch());
        }
        Ok(a.segment_generation_reserved_to)
    }

    fn new_lane(
        &self,
        owner: &SegmentOwner,
        lane: LaneClass,
        media: MediaClass,
        writer_epoch: u64,
        profile: &Tlv,
        reserved_to: u64,
    ) -> Result<Lane, PfError> {
        // `pf.lane.create_emfile` (failpoints builds): this lane's creation fails before any I/O as its segment open
        // does at the process's fd limit
        #[cfg(feature = "failpoints")]
        if crate::failpoints::hit(
            &self.cfg.pool_id,
            crate::failpoints::Failpoint::LaneCreateEmfile,
        ) {
            return Err(crate::lane::open_err(Errno::MFILE));
        }
        // SEAM-04 INV-PF-34: the ID is drawn first, so a failing source returns before any I/O and burns no generation
        let segment_id = self.ids.segment_id()?;
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        // SEAM-04 INV-PF-09: a segment generation never exceeds the allocation's reserved block (§3.6)
        if generation > reserved_to {
            return Err(NvStxError::builder(pf::PF_NO_CAPACITY).build());
        }
        let header = SegmentHeaderV1 {
            required_features: 0,
            optional_features: 0,
            record_alignment: self.cfg.record_alignment,
            check_block_size: self.cfg.check_block_size,
            segment_id,
            pool_id: owner.pool_id,
            allocation_id: owner.allocation_id,
            tenant_id: owner.tenant_id,
            namespace_id: owner.namespace_id,
            security_domain_id: owner.security_domain_id,
            segment_generation: generation,
            allocation_generation: owner.allocation_generation,
            target_size_bytes: self.cfg.target_size_bytes,
            media_class: media,
            lane_class: lane,
            created_by_node_id: *self.cfg.node.as_bytes(),
            writer_epoch,
            tlvs: vec![profile.clone()],
        };
        let recycled = if self.recycle_segments {
            Lane::create_recycled(self.root.as_fd(), header.clone())?
        } else {
            None
        };
        let mut lane = match recycled {
            Some(l) => l,
            None => Lane::create(self.root.as_fd(), header)?,
        };
        lane.set_write_load(Arc::clone(&self.load));
        // S6.27 c): the pool's `data_write_direct` (off: the lane writes buffered as before)
        lane.with_io(Arc::clone(&self.io), Arc::clone(&self.root));
        // S6.28 P1 DIAGNOSTIC: the pool's zero-ahead switch (on by default; off only for the card A/B)
        if !self.io.cfg.zero_ahead {
            lane.disable_zero_ahead();
        }
        Ok(lane)
    }

    /// Waits until no lane's zero-ahead has a step wanted or in flight (tests and evidence: a pool's size is stable
    /// only once the zeroers are idle).
    pub fn quiesce_zero_ahead(&self) {
        let lanes: Vec<Arc<Mutex<Lane>>> = self
            .lanes
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        for l in lanes {
            if let Ok(l) = l.lock() {
                l.quiesce_zero();
            }
        }
    }

    /// The lane for `key`, created on first use.
    fn lane_for(
        &self,
        key: &LaneKey,
        make: impl FnOnce() -> Result<Lane, PfError>,
    ) -> Result<Arc<Mutex<Lane>>, PfError> {
        let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
        if let Some(l) = map.get(key) {
            return Ok(Arc::clone(l));
        }
        let l = Arc::new(Mutex::new(make()?));
        map.insert(key.clone(), Arc::clone(&l));
        Ok(l)
    }

    /// Removes `lane` from `key`'s place if it is still there (a failed sync's writers each call this; the first
    /// removes it, and a lane another writer opened since is kept).
    fn drop_lane(&self, key: &LaneKey, lane: &Arc<Mutex<Lane>>) -> Result<(), PfError> {
        self.replace_lane(key, lane, || Ok(None))
    }

    /// Replaces `refused` at `key` with `lane()` (or removes it for `None`) if it is still there.
    fn replace_lane(
        &self,
        key: &LaneKey,
        refused: &Arc<Mutex<Lane>>,
        lane: impl FnOnce() -> Result<Option<Lane>, PfError>,
    ) -> Result<(), PfError> {
        let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
        // only the lane that refused is replaced: another writer that already replaced it leaves the new lane in place
        // (this writer retries on it), so concurrent writers on a full segment open one successor, never a chain
        if !map.get(key).is_some_and(|cur| Arc::ptr_eq(cur, refused)) {
            return Ok(());
        }
        let (evicted, rolled) = match lane()? {
            Some(l) => (map.insert(key.clone(), Arc::new(Mutex::new(l))), true),
            None => (map.remove(key), false),
        };
        // WP-D0-13 task 6 (SEAM-04 INV-PF-14): a lane leaving the map is closed under it (map -> lane, the order
        // `reclaim_dead_blocking` takes; the caller has dropped its lane lock), so a writer still holding its Arc cannot
        // append to a segment the reclaim no longer sees as current and may unlink; it rolls to the map's lane instead
        if let Some(old) = evicted {
            let mut named = None;
            if let Ok(mut l) = old.lock() {
                l.close();
                // option (A), E5: recorded only once closed (under its lock, after any write in flight on it)
                #[cfg(feature = "object-meta")]
                self.retire(&l);
                named = Some((l.header().allocation_id, l.header().segment_id));
            }
            // OD-PF-16: a lane rolled over at its target size is sealed later, off this writer's PUT path (a lane
            // dropped after a failure is poisoned and never sealed here)
            if rolled && let Some((allocation, segment)) = named {
                self.queue_seal(allocation, segment, old);
            }
        }
        Ok(())
    }

    /// OD-PF-16: queues a closed lane for [`XfsStore::seal_lanes_blocking`].
    fn queue_seal(&self, allocation: [u8; 16], segment: [u8; 16], lane: Arc<Mutex<Lane>>) {
        if let Ok(mut q) = self.to_seal.lock() {
            q.push(SealQueued {
                allocation,
                segment,
                lane,
            });
        }
    }

    /// OD-PF-16: withdraws `(allocation, segment)` from the seal queue before a reclaim reads it, and waits out a seal
    /// in flight on it (that seal holds the lane lock), so the reclaim never frees a file the sealer still writes.
    fn withdraw_seal(&self, allocation: &[u8; 16], segment: &[u8; 16]) -> Result<(), PfError> {
        let withdrawn: Vec<SealQueued> = {
            let mut q = self.to_seal.lock().map_err(|_| poisoned_lock())?;
            let (out, keep) = std::mem::take(&mut *q)
                .into_iter()
                .partition(|s| s.allocation == *allocation && s.segment == *segment);
            *q = keep;
            out
        };
        for s in withdrawn {
            drop(s.lane.lock().map_err(|_| poisoned_lock())?);
        }
        Ok(())
    }

    /// OD-PF-16 (SEAM-04 §3.7): seals every lane that rolled over since the last call, and every lane that took no
    /// record for `idle` (taken out of the lane map first and closed under it, as a rolled lane is, so a writer that
    /// still holds it rolls to a fresh segment). Each seal runs under its lane's lock only, never the map's. Returns the
    /// number of segments sealed. A seal that fails is logged and its segment left open on disk for recovery (§3.19).
    ///
    /// # Errors
    /// `PF_IO` for a lock poisoned by a panic.
    pub fn seal_lanes_blocking(&self, idle: std::time::Duration) -> Result<usize, PfError> {
        {
            let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
            // a lane busy with a write is not idle: try_lock skips it
            let idle_keys: Vec<LaneKey> = map
                .iter()
                .filter(|(_, l)| l.try_lock().is_ok_and(|l| l.idle_for() >= idle))
                .map(|(k, _)| k.clone())
                .collect();
            for k in idle_keys {
                if let Some(old) = map.remove(&k) {
                    let mut named = None;
                    if let Ok(mut l) = old.lock() {
                        l.close();
                        #[cfg(feature = "object-meta")]
                        self.retire(&l);
                        named = Some((l.header().allocation_id, l.header().segment_id));
                    }
                    if let Some((allocation, segment)) = named {
                        self.queue_seal(allocation, segment, old);
                    }
                }
            }
        }
        let todo: Vec<Arc<Mutex<Lane>>> = self
            .to_seal
            .lock()
            .map_err(|_| poisoned_lock())?
            .iter()
            .map(|s| Arc::clone(&s.lane))
            .collect();
        let mut sealed = 0usize;
        for lane in todo {
            let mut l = lane.lock().map_err(|_| poisoned_lock())?;
            // under the lane lock: a reclaim that withdrew it meanwhile has it, and it is not sealed here
            let queued = self
                .to_seal
                .lock()
                .map_err(|_| poisoned_lock())?
                .iter()
                .any(|s| Arc::ptr_eq(&s.lane, &lane));
            if !queued {
                continue;
            }
            // SEAM-04 INV-PF-34: the seal index record's ID is a fresh CSPRNG Id128, like a segment's
            match self
                .ids
                .segment_id()
                .and_then(|id| l.seal(self.reg.as_ref(), id))
            {
                Ok(_) => sealed = sealed.saturating_add(1),
                Err(e) => tracing::warn!(
                    code = e.code().name(),
                    "cp-014: a segment seal failed; the segment stays open for recovery"
                ),
            }
            self.to_seal
                .lock()
                .map_err(|_| poisoned_lock())?
                .retain(|s| !Arc::ptr_eq(&s.lane, &lane));
        }
        Ok(sealed)
    }

    /// OD-PF-16: a thread that runs [`XfsStore::seal_lanes_blocking`] every `every` with idle bound `idle`, until the
    /// returned [`Sealer`] is dropped (which stops and joins it) or the store is.
    ///
    /// # Errors
    /// `PF_IO` when the thread cannot be spawned.
    pub fn spawn_sealer(
        store: &Arc<Self>,
        every: std::time::Duration,
        idle: std::time::Duration,
    ) -> Result<Sealer, PfError> {
        let weak = Arc::downgrade(store);
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::Builder::new()
            .name("nvstx-cp014-sealer".into())
            .spawn(move || {
                // the wait ends early when the Sealer is dropped (its sender goes away)
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    stopped.recv_timeout(every)
                {
                    let Some(store) = weak.upgrade() else {
                        return;
                    };
                    if let Err(e) = store.seal_lanes_blocking(idle) {
                        tracing::warn!(code = e.code().name(), "cp-014: the sealer stopped");
                        return;
                    }
                }
            })
            .map_err(|_| NvStxError::builder(pf::PF_IO).build())?;
        Ok(Sealer {
            stop: Some(stop),
            handle: Some(handle),
        })
    }

    /// Option (A), S6.20 E5: records a closed lane's segment for the replay floor ([`Self::take_retired`]). A lock
    /// poisoned by a panic records nothing: that segment is only scanned again at the next start.
    #[cfg(feature = "object-meta")]
    fn retire(&self, closed: &Lane) {
        let h = closed.header();
        if let Ok(mut r) = self.retired.lock() {
            r.push((h.allocation_id, h.segment_id));
        }
    }

    /// Option (A), S6.20 E5: every `(allocation, segment)` closed since the last call, in close order. No lane of this
    /// store appends to any of them again; the caller lists one in the replay floor only after every PUT answered
    /// before this call has settled.
    #[cfg(feature = "object-meta")]
    pub fn take_retired(&self) -> Vec<([u8; 16], [u8; 16])> {
        self.retired
            .lock()
            .map(|mut r| std::mem::take(&mut *r))
            .unwrap_or_default()
    }

    /// The §3.21a write path, synchronously (the future of [`EncodedStore::write_records`] runs this).
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` before any I/O for a scope that does not grant WRITE, lacks `writer_epoch` or names
    /// a reserved op; `PF_FORMAT_UNSUPPORTED` for a record without PROFILE_CONTEXT; the lane's codec, capacity and
    /// I/O errors.
    pub fn write_blocking(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.write_blocking_any(scope, batch, None)
    }

    /// S6.27 (the PUT copy-cut): [`Self::write_blocking`] for records whose payload is in parts, synchronously (the
    /// future of [`EncodedStore::write_records_gathered`] runs this). The same checks, lanes, receipts and bytes as
    /// `write_blocking` of the joined payloads; each record is written from its parts ([`Lane::write_gathered`]).
    ///
    /// # Errors
    /// As [`Self::write_blocking`].
    pub fn write_gathered_blocking(
        &self,
        scope: &StoreScope,
        batch: GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        // the records' own fields; their bytes stay in `parts`
        let metas: Vec<nv_stx_encoded_store::store::RecordWrite<'_>> =
            batch.records.iter().map(|r| r.with_payload(&[])).collect();
        let parts: Vec<&[&[u8]]> = batch.records.iter().map(|r| r.parts).collect();
        self.write_blocking_any(
            scope,
            WriteBatch {
                lane: batch.lane,
                media: batch.media,
                records: &metas,
                stream: batch.stream,
                io: batch.io,
            },
            Some(&parts),
        )
    }

    /// The write path over `batch`; with `gathered`, record `i`'s payload is `gathered[i]` (its `payload` is unused).
    fn write_blocking_any(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
        gathered: Option<&[&[&[u8]]]>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        if gathered.is_some_and(|g| g.len() != batch.records.len()) {
            return Err(mismatch());
        }
        // S6.29 q121 (XO): a hinted batch is one PUT's records (one staging lease), so its hint is that PUT's and never
        // another's; internal writers send `Pool`
        debug_assert!(
            batch.io == WriteIo::Pool
                || batch.records.iter().all(
                    |r| batch.records.first().map(|f| f.staging_lease) == Some(r.staging_lease)
                ),
            "a hinted write batch holds one PUT's records"
        );
        let payload_len = |i: usize| match gathered {
            Some(g) => g
                .get(i)
                .and_then(|p| p.iter().try_fold(0usize, |n, x| n.checked_add(x.len()))),
            None => batch.records.get(i).map(|r| r.payload.len()),
        };
        // SEAM-04 INV-PF-09: the scope grants WRITE and names the writer's epoch before any byte is written
        scope.ops.check(StoreOps::WRITE)?;
        let writer_epoch = scope.writer_epoch.ok_or_else(mismatch)?;
        // the allocation descriptor's open, before any group is written: retried once at the fd limit
        let reserved_to = self.fd_retry("write", || self.check_allocation(scope))?;
        // group record indices by lane, in first-seen order; every record is checked before any I/O
        let stream = batch.stream.map(|s| *s.as_bytes());
        let mut groups: Vec<(LaneKey, Vec<usize>)> = Vec::new();
        for (i, r) in batch.records.iter().enumerate() {
            // SEAM-04 INV-PF-51: a stream lane holds only its own stream's records, so reclaiming its segments touches
            // no other writer's
            if stream.is_some_and(|s| s != *r.staging_lease.as_bytes()) {
                return Err(mismatch());
            }
            let key = LaneKey {
                allocation: *scope.allocation.as_bytes(),
                security_domain: *r.security_domain.as_bytes(),
                lane_class: batch.lane.code(),
                profile: lane_profile(profile_of(r.tlvs)?),
                stream,
                slot: 0,
            };
            match groups.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => v.push(i),
                None => groups.push((key, vec![i])),
            }
        }
        // D36 lane fan-out: a small-record group takes the next of its key's small-record lanes, and (storage's
        // `large_record_lanes`) a large-record group the next of its large-record lanes; its records stay
        // together, so one group is still one append and one sync on one lane (SEAM-04 INV-PF-11 per lane)
        if (self.small_record_lanes > 1 || self.large_record_lanes > 1) && stream.is_none() {
            let mut turns = self.next_slot.lock().map_err(|_| poisoned_lock())?;
            for (key, idx) in &mut groups {
                let small = idx
                    .iter()
                    .all(|&i| payload_len(i).is_some_and(|n| n <= FANOUT_MAX_PAYLOAD));
                let lanes = if small {
                    self.small_record_lanes
                } else {
                    self.large_record_lanes
                };
                if lanes > 1 {
                    // the key's own turn for this class: its next slot, wrapping at the class's lane count (one entry
                    // per key ever written, as bounded as the lane map's keys)
                    let [small_turn, large_turn] = match turns.get_mut(key) {
                        Some(t) => t,
                        None => turns.entry(key.clone()).or_insert([0; 2]),
                    };
                    let turn = if small { small_turn } else { large_turn };
                    key.slot = *turn;
                    *turn = turn.checked_add(1).filter(|t| *t < lanes).unwrap_or(0);
                }
            }
        }
        let mut out: Vec<(usize, DurabilityReceipt)> = Vec::with_capacity(batch.records.len());
        let mut lane_out: Vec<LaneReceipt> = Vec::new();
        for (key, idx) in &groups {
            let owner = self.owner(scope, key.security_domain);
            let first = idx
                .first()
                .and_then(|&i| batch.records.get(i))
                .ok_or_else(mismatch)?;
            let profile = profile_of(first.tlvs)?;
            let make = || {
                let lane = self.new_lane(
                    &owner,
                    batch.lane,
                    batch.media,
                    writer_epoch,
                    profile,
                    reserved_to,
                )?;
                if let Some(s) = key.stream {
                    // zero-ahead: a stream lane holds one chunked object; its segment gets no zero tail
                    lane.disable_zero_ahead();
                    let h = lane.header();
                    self.streams
                        .lock()
                        .map_err(|_| poisoned_lock())?
                        .entry(s)
                        .or_default()
                        .push(StreamSegment {
                            allocation: h.allocation_id,
                            security_domain: h.security_domain_id,
                            segment_id: h.segment_id,
                            generation: h.segment_generation,
                        });
                }
                Ok(lane)
            };
            let mut writes = match gathered {
                None => {
                    let mut w: Vec<RecordWrite<'_>> = Vec::with_capacity(idx.len());
                    for &i in idx {
                        let r = batch.records.get(i).ok_or_else(mismatch)?;
                        w.push(RecordWrite {
                            header: header_for(scope, r)?,
                            payload: r.payload,
                        });
                    }
                    LaneWrites::Flat(w)
                }
                Some(g) => {
                    let mut w: Vec<GatherRecord<'_>> = Vec::with_capacity(idx.len());
                    for &i in idx {
                        let r = batch.records.get(i).ok_or_else(mismatch)?;
                        w.push(GatherRecord {
                            header: header_for(scope, r)?,
                            parts: g.get(i).copied().ok_or_else(mismatch)?,
                        });
                    }
                    LaneWrites::Gathered(w)
                }
            };
            let mut attempt = 0u8;
            // #3177 review M1: the fd-limit retry is this group's own. Every fd this write path opens (the lane's
            // segment, its dup and zeroer, the O_DIRECT descriptor) is opened before the group's first byte, so a group
            // that meets the limit has written nothing: the idle lanes are sealed and this group alone runs once more.
            // The groups before it are durable and keep their receipts, never written twice.
            let mut relieved = false;
            // zero-ahead's load: this group's write is in flight from its lane write through its sync
            let _busy = self.load.enter();
            // the records are written under the lane's lock; their sync is waited for after it is released, so the
            // writers that append meanwhile share the next `fdatasync` (§3.15 step 5 group commit)
            let (lane, sync, end) = loop {
                let lane = match self.lane_for(key, make) {
                    Ok(l) => l,
                    Err(e) if !relieved && crate::lane::is_fd_limit(&e) => {
                        relieved = true;
                        self.fd_relief("write", &e);
                        continue;
                    }
                    Err(e) => {
                        fd_still("write", &e);
                        return Err(e);
                    }
                };
                let mut l = lane.lock().map_err(|_| poisoned_lock())?;
                // S6.29 q121: this batch's hint, set under the lane's lock for this one write (the lane takes it), so
                // a batch's records are never written under another batch's hint (SEAM-04 owner's condition 2)
                l.set_write_io(batch.io);
                match writes.write(&mut l, self.reg.as_ref(), &mut lane_out) {
                    Ok(end) => {
                        let sync = l.sync();
                        drop(l);
                        break (lane, sync, end);
                    }
                    // a full segment refuses before any write: open the next one and retry once
                    Err(e) if e.code() == pf::PF_NO_CAPACITY && attempt == 0 => {
                        attempt = 1;
                        drop(l);
                        match self.replace_lane(key, &lane, || make().map(Some)) {
                            Ok(()) => {}
                            // the successor's open at the fd limit: relieved once; the next turn's `lane_for` opens it.
                            // The roll-over is granted again: a full lane the relief could not seal (another writer held
                            // it) refuses again and rolls over, never reaching the client as PF_NO_CAPACITY
                            Err(e) if !relieved && crate::lane::is_fd_limit(&e) => {
                                relieved = true;
                                attempt = 0;
                                self.fd_relief("write", &e);
                            }
                            Err(e) => {
                                fd_still("write", &e);
                                return Err(e);
                            }
                        }
                    }
                    // the O_DIRECT open at the fd limit, before any byte of this group: relieved once and retried
                    Err(e) if !relieved && crate::lane::is_fd_limit(&e) => {
                        relieved = true;
                        drop(l);
                        self.fd_relief("write", &e);
                    }
                    Err(e) => {
                        // SEAM-04 INV-PF-12: a lane that failed I/O is poisoned; drop it so the next call opens a
                        // fresh segment and never appends after the failure
                        if e.code() == pf::PF_IO || e.code() == pf::PF_FLUSH_FAILED {
                            drop(l);
                            self.replace_lane(key, &lane, || Ok(None))?;
                        }
                        fd_still("write", &e);
                        return Err(e);
                    }
                }
            };
            match sync.wait_durable(end) {
                // SEAM-04 INV-PF-11: the receipts exist only once an fdatasync covering every record has returned
                Ok(seq) => {
                    crate::lane::durable(&mut lane_out, seq);
                    // S6.29 `data_write_dontneed`: this writer's own span, after its covering sync returned OK and
                    // before its receipts; advisory, so an error is only counted. S6.27 c): it is meant for the
                    // buffered spans; a span written O_DIRECT leaves no page in the cache, so the advice does nothing
                    // there
                    if self.io.cfg.write_dontneed
                        && let Some(first) = lane_out.first()
                    {
                        self.io
                            .advise_written(sync.advise_dontneed(first.locator.offset, end));
                    }
                }
                Err(e) => {
                    // SEAM-04 INV-PF-12: the failed sync poisoned the lane; drop it (unless a writer already replaced
                    // it) so the next call opens a fresh segment
                    self.drop_lane(key, &lane)?;
                    return Err(e);
                }
            }
            for (&i, lr) in idx.iter().zip(lane_out.drain(..)) {
                let r = batch.records.get(i).ok_or_else(mismatch)?;
                out.push((i, self.receipt(scope, r, &lr, writer_epoch)?));
            }
        }
        out.sort_by_key(|(i, _)| *i);
        Ok(out.into_iter().map(|(_, r)| r).collect())
    }

    fn receipt(
        &self,
        scope: &StoreScope,
        r: &nv_stx_encoded_store::store::RecordWrite<'_>,
        lr: &LaneReceipt,
        writer_epoch: u64,
    ) -> Result<DurabilityReceipt, PfError> {
        // SEAM-04 INV-PF-11: built only from the lane's receipt, which exists only after its fdatasync succeeded
        if lr.record_id != *r.record_id.as_bytes() {
            return Err(mismatch());
        }
        Ok(DurabilityReceipt {
            receipt_version: RECEIPT_VERSION,
            record_id: r.record_id,
            tenant: scope.tenant,
            namespace: scope.namespace,
            security_domain: r.security_domain,
            node: self.cfg.node,
            locator: lr.locator,
            allocation_generation: scope.allocation_generation,
            logical_length: lr.logical_length,
            stored_length: lr.stored_length,
            prefix_crc32c: lr.prefix_crc32c,
            payload_crc32c: lr.payload_crc32c,
            representation: r.representation,
            flush_profile: self.cfg.flush_profile,
            qualification: self.cfg.qualification,
            sync_seq: lr.sync_seq,
            writer_epoch,
            staging_lease_id: r.staging_lease,
            provider_digest: self.cfg.provider_digest,
            scope_capability: scope.capability,
        })
    }

    /// The §3.21a read path, synchronously (the future of [`EncodedStore::read_record`] runs this).
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ, a locator of another pool or allocation, or a segment or
    /// record of another owner or domain; `PF_LENGTH_OVERFLOW` for a range past the payload, a short buffer, or (a
    /// range read, SEAM-04 0.12) a covering window longer than `MAX_READ_WINDOW` or `buf`; `PF_CHECKSUM_MISMATCH` (no
    /// byte of a failing block is returned); `PF_IO`.
    pub fn read_blocking<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        let reader = self.open_for_read(scope, &req)?;
        let mut scratch = ReadScratch::default();
        let rid = *req.record_id.as_bytes();
        let range = match req.range {
            Some(r) => {
                // S6.27 read depth: the drive reads ahead of this window start before it is read (advice only; the
                // bytes returned are still the window's own read and checks)
                if self.io.prefetches(u64::from(req.locator.span_len)) {
                    self.io
                        .prefetch_window(reader.fd(), req.locator.offset, r.start, r.len);
                }
                // SEAM-04 INV-PF-50: a range read returns its covering block window, read straight into `buf`, and the
                // window's CRCs from the record's table (0.12 §3.17 step 4)
                let info = reader.read_window(
                    &req.locator,
                    &rid,
                    r.start,
                    r.len,
                    buf,
                    self.reg.as_ref(),
                    &mut scratch,
                )?;
                let header = scratch.header().ok_or_else(mismatch)?.clone();
                let n = usize::try_from(info.window.len)
                    .map_err(|_| NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build())?;
                let (payload, _) = buf.split_at_mut(n);
                return Ok(EncodedRecord {
                    header,
                    payload,
                    verified: info.window,
                    blocks: Some(info.blocks),
                });
            }
            None => {
                // learn the stored length from a verified empty read of the prefix
                reader.read_range(
                    &req.locator,
                    &rid,
                    0,
                    &mut [],
                    self.reg.as_ref(),
                    &mut scratch,
                )?;
                let stored = scratch.header().ok_or_else(mismatch)?.stored_length;
                StoredRange {
                    start: 0,
                    len: stored,
                }
            }
        };
        let len = usize::try_from(range.len)
            .map_err(|_| NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build())?;
        if buf.len() < len {
            return Err(NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build());
        }
        let (payload, _) = buf.split_at_mut(len);
        reader.read_range(
            &req.locator,
            &rid,
            range.start,
            payload,
            self.reg.as_ref(),
            &mut scratch,
        )?;
        let header = scratch.header().ok_or_else(mismatch)?.clone();
        range.end_within(header.stored_length)?;
        // a whole read: checked by the trailer and payload_crc32c, with no block table (0.12)
        Ok(EncodedRecord {
            header,
            payload,
            verified: range,
            blocks: None,
        })
    }

    /// q79 slice 4 (option (A) crash replay): one record of the scope read whole, verified as [`Self::read_blocking`]
    /// verifies it, with its receipt rebuilt from the verified record and its segment's header exactly as the write
    /// issued it, except `sync_seq` (a lane counter, never on disk: 0), as [`Self::scan_object_meta_blocking`] rebuilds a
    /// carrier's. The replay of an OBJECT_META v5 carrier publishes the earlier records it lists with these receipts.
    /// Returns the receipt and the payload's length in `buf`.
    ///
    /// # Errors
    /// As [`Self::read_blocking`]; `PF_OWNERSHIP_MISMATCH` also when the verified record names another record or domain.
    #[cfg(feature = "object-meta")]
    pub fn read_with_receipt_blocking(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &mut [u8],
    ) -> Result<(DurabilityReceipt, usize), PfError> {
        self.read_receipt_tlv(scope, req, buf, None)
            .map(|(r, n, _)| (r, n))
    }

    /// q79 C5 (OBJECT_META v6 crash replay): [`Self::read_with_receipt_blocking`] of a chain's link record, also
    /// returning the verified header's `CHUNK_LINK` TLV value (`None` when the record carries none). The replay decodes
    /// and checks it (`nv_stx_format::object_meta::ChunkLink`); nothing here interprets it.
    ///
    /// # Errors
    /// As [`Self::read_with_receipt_blocking`].
    #[cfg(feature = "object-meta")]
    pub fn read_link_blocking(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &mut [u8],
    ) -> Result<(DurabilityReceipt, usize, Option<Vec<u8>>), PfError> {
        self.read_receipt_tlv(
            scope,
            req,
            buf,
            Some(nv_stx_format::object_meta::TLV_CHUNK_LINK),
        )
    }

    /// S6.21 3f(i) (a dedup carrier's crash replay): [`Self::read_with_receipt_blocking`], also returning the value of
    /// the verified header's TLV of type `tlv` (`None` when the record carries none). The value is from the prefix the
    /// record's `prefix_crc32c` verified (SEAM-04 §3.8: the CRC covers the whole TLV area); nothing here interprets it.
    ///
    /// # Errors
    /// As [`Self::read_with_receipt_blocking`].
    #[cfg(feature = "object-meta")]
    pub fn read_with_tlv_blocking(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &mut [u8],
        tlv: u16,
    ) -> Result<(DurabilityReceipt, usize, Option<Vec<u8>>), PfError> {
        self.read_receipt_tlv(scope, req, buf, Some(tlv))
    }

    /// The body of [`Self::read_with_receipt_blocking`], with the value of the verified header's TLV of type `tlv`.
    #[cfg(feature = "object-meta")]
    fn read_receipt_tlv(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &mut [u8],
        tlv: Option<u16>,
    ) -> Result<(DurabilityReceipt, usize, Option<Vec<u8>>), PfError> {
        // the writer epoch is the segment header's (checked against the scope's owner when the segment is opened)
        let writer_epoch = self.open_for_read(scope, &req)?.header().writer_epoch;
        let (record_id, security_domain, locator) =
            (req.record_id, req.security_domain, req.locator);
        let rec = self.read_blocking(scope, req, buf)?;
        let h = &rec.header;
        // SEAM-04 INV-PF-09: the verified record is the one the locator was asked for, in the scope's domain
        if h.record_id != *record_id.as_bytes() || h.security_domain != *security_domain.as_bytes()
        {
            return Err(mismatch());
        }
        let staging_lease_id =
            StagingLeaseId::from_bytes(h.staging_lease_id).map_err(|_| mismatch())?;
        // SEAM-04 INV-PF-11: the record verified whole; these are the values its receipt carried
        let receipt = DurabilityReceipt {
            receipt_version: RECEIPT_VERSION,
            record_id,
            tenant: scope.tenant,
            namespace: scope.namespace,
            security_domain,
            node: self.cfg.node,
            locator,
            allocation_generation: scope.allocation_generation,
            logical_length: h.logical_length,
            stored_length: h.stored_length,
            prefix_crc32c: locator.prefix_crc,
            // the whole stored payload's CRC-32C, which the whole read just checked against the record's trailer
            payload_crc32c: nv_stx_format::crc32c::crc32c(rec.payload),
            representation: nv_stx_encoded_store::store::Representation::of(h),
            flush_profile: self.cfg.flush_profile,
            qualification: self.cfg.qualification,
            sync_seq: 0,
            writer_epoch,
            staging_lease_id,
            provider_digest: self.cfg.provider_digest,
            scope_capability: scope.capability,
        };
        let value = tlv.and_then(|t| h.tlvs.iter().find(|x| x.typ == t).map(|x| x.value.clone()));
        Ok((receipt, rec.payload.len(), value))
    }

    /// Operator order (Rob, 19 November 2026: "artificially throttling because of a file handle limit is crazy"): the
    /// fd limit is handled here and never reaches a client as a throttle. This store's only cached descriptors are its
    /// lanes' (three each: the segment, the sync `dup` and the zeroer's own open; a read holds one, or two in the
    /// `direct` read mode, only for the call). When `f` fails at the fd limit ([`crate::lane::is_fd_limit`]), every
    /// idle lane is sealed and closed ([`Self::seal_lanes_blocking`] with no idle floor) and `f` runs once more; a
    /// second failure there is logged at error with the process's fd count and returned as the plain internal error it
    /// is (no drive is failed, no backoff hint). `f` takes no lane or map lock the release needs (every caller runs it
    /// before taking one).
    fn fd_retry<T>(
        &self,
        during: &'static str,
        mut f: impl FnMut() -> Result<T, PfError>,
    ) -> Result<T, PfError> {
        let e = match f() {
            Err(e) if crate::lane::is_fd_limit(&e) => e,
            r => return r,
        };
        self.fd_relief(during, &e);
        f().inspect_err(|e| fd_still(during, e))
    }

    /// [`Self::fd_retry`]'s relief after `e`, a failure at the fd limit: every idle lane is sealed and closed. The
    /// caller holds no lane or map lock.
    fn fd_relief(&self, during: &'static str, e: &PfError) {
        let before = open_fds();
        let sealed = self.seal_lanes_blocking(std::time::Duration::ZERO);
        tracing::warn!(
            during,
            error = %e,
            fds_before = ?before,
            fds_after = ?open_fds(),
            sealed = ?sealed.as_ref().ok(),
            "cp-014: the process is at its fd limit; its idle lanes are sealed and closed and the call runs once more"
        );
    }

    /// The segment reader for `req`, after the checks every read makes before it opens a segment.
    fn open_for_read(
        &self,
        scope: &StoreScope,
        req: &ReadRequest,
    ) -> Result<SegmentReader, PfError> {
        // SEAM-04 INV-PF-09: the scope grants READ, and the locator names this pool and the scope's allocation
        scope.ops.check(StoreOps::READ)?;
        if req.locator.pool_id != self.cfg.pool_id
            || req.locator.allocation_id != *scope.allocation.as_bytes()
        {
            return Err(mismatch());
        }
        let owner = self.owner(scope, *req.security_domain.as_bytes());
        // the open retried once after idle lanes are closed when it met the fd limit (`fd_retry`)
        let reader = self.fd_retry("read", || {
            // `pf.read.open_emfile` (failpoints builds): this read's segment open fails as it does at the process's
            // fd limit, through the reader's own errno mapping; only an `EncodedStore` read spends a hit
            #[cfg(feature = "failpoints")]
            if crate::failpoints::hit(
                &req.locator.segment_id,
                crate::failpoints::Failpoint::ReadOpenEmfile,
            ) {
                return Err(crate::lane::open_err(Errno::MFILE));
            }
            SegmentReader::open(self.root.as_fd(), &req.locator.segment_id, &owner)
        })?;
        // q121 `data_read_advice`, S6.18 L2 `data_random_below_bytes`: the file advice, once per reader at open, by the
        // record's span on disk (a large object's record keeps the pool's advice even when read in windows)
        let span = u64::from(req.locator.span_len);
        self.io.advise_reader(reader.fd(), span);
        // S6.29: a buffered pool keeps the plain reader (no second descriptor, ever)
        Ok(if self.io.cfg.read_mode == ReadMode::Buffered {
            reader
        } else {
            reader.with_io(Arc::clone(&self.io), Arc::clone(&self.root))
        })
    }

    /// `EncodedStore::read_record_for_seal`, synchronously: a range read is [`XfsStore::read_blocking`]; a whole read
    /// goes straight into `buf` and, for a record of at most `MAX_VERIFIED_BLOCKS` blocks, makes no data pass and
    /// returns every block's table CRC for the caller's sealed verifier (SEAM-04 §3.17, the sealed whole read).
    ///
    /// # Errors
    /// As [`XfsStore::read_blocking`].
    pub fn read_for_seal_blocking<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        if req.range.is_some() {
            return self.read_blocking(scope, req, buf);
        }
        let reader = self.open_for_read(scope, &req)?;
        let mut scratch = ReadScratch::default();
        let (stored, blocks) = reader.read_whole_for_seal(
            &req.locator,
            req.record_id.as_bytes(),
            buf,
            self.reg.as_ref(),
            &mut scratch,
        )?;
        let header = scratch.header().ok_or_else(mismatch)?.clone();
        let len = usize::try_from(stored)
            .map_err(|_| NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build())?;
        let (payload, _) = buf.split_at_mut(len);
        Ok(EncodedRecord {
            header,
            payload,
            verified: StoredRange {
                start: 0,
                len: stored,
            },
            blocks,
        })
    }
}

/// The header the lane writes for `r`: tenant, namespace and allocation from the scope (never from the record), the
/// applied representation, the physical fields left for the lane to fill.
fn header_for(
    scope: &StoreScope,
    r: &nv_stx_encoded_store::store::RecordWrite<'_>,
) -> Result<RecordHeaderV1, PfError> {
    let rep: Representation = r.representation;
    // SEAM-04 INV-PF-25: the required bits follow the applied codes, so a flag and its code never disagree; a raw record
    // carries neither bit (INV-PF-05), exactly as before
    let mut required_features = 0;
    if rep.encryption.code != repr::ENCRYPTION_NONE {
        required_features |= nv_stx_format::record::REQ_ENCRYPTED;
    }
    if rep.compression.code != repr::COMPRESSION_NONE {
        required_features |= nv_stx_format::record::REQ_COMPRESSED;
    }
    // SEAM-04 INV-PF-25: q79 C10, a chained body's record carries REQ_CHAINED, derived from its own TLVs (the
    // codec refuses any disagreement), so a reader that does not know it refuses the record rather than misread it
    #[cfg(feature = "object-meta")]
    let chained = nv_stx_format::object_meta::chained_tlvs(r.tlvs);
    #[cfg(not(feature = "object-meta"))]
    let chained = false;
    if chained {
        required_features |= nv_stx_format::record::REQ_CHAINED;
    }
    // SEAM-04 INV-PF-25: S4.12b C0, a kind-3 parity record carries REQ_EC_FRAGMENT, derived from its kind (the codec
    // refuses any disagreement, and refuses kind 3 itself without `ec-provisional`). Only object-io's sealed-EC writer,
    // gated by the namespace's StorageFormatVersion 2, asks for one
    if r.kind == nv_stx_format::record::RecordKind::EcFragment {
        required_features |= nv_stx_format::record::REQ_EC_FRAGMENT;
    }
    Ok(RecordHeaderV1 {
        required_features,
        optional_features: 0,
        kind: r.kind,
        representation_version: rep.representation_version,
        chunking_code: rep.chunking.code,
        chunking_version: rep.chunking.version,
        checksum_code: rep.checksum_code,
        compression_code: rep.compression.code,
        compression_version: rep.compression.version,
        encryption_code: rep.encryption.code,
        encryption_version: rep.encryption.version,
        tenant: *scope.tenant.as_bytes(),
        namespace: *scope.namespace.as_bytes(),
        security_domain: *r.security_domain.as_bytes(),
        record_id: *r.record_id.as_bytes(),
        allocation_id: *scope.allocation.as_bytes(),
        allocation_generation: scope.allocation_generation,
        segment_generation: 0,
        logical_length: r.logical_length,
        stored_length: 0,
        check_block_size: 0,
        record_sequence: 0,
        staging_lease_id: *r.staging_lease.as_bytes(),
        tlvs: r.tlvs.to_vec(),
    })
}

impl XfsStore {
    /// (0.14) The §3.18 "Abandoned stream segments" release, synchronously (the future of
    /// [`EncodedStore::release_stream`] runs this).
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` before any unlink for a scope without the op (WRITE to keep, RECLAIM to reclaim), an
    /// allocation that does not match its `ALLOC.desc`, or a named segment this store did not open for `stream` in the
    /// scope's allocation; then each unlink's own errors ([`crate::lane::reclaim_segment`]).
    pub fn release_blocking(
        &self,
        scope: &StoreScope,
        stream: StagingLeaseId,
        reclaim: &[SegmentRef],
    ) -> Result<(), PfError> {
        // SEAM-04 INV-PF-21: a destructive call needs the kernel's RECLAIM scope; keeping needs only WRITE
        let needed = if reclaim.is_empty() {
            StoreOps::WRITE
        } else {
            StoreOps::RECLAIM
        };
        scope.ops.check(needed)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        let s = *stream.as_bytes();
        // never held with the lane map: `write_blocking` takes `streams` inside the map's lock
        let opened: Vec<StreamSegment> = self
            .streams
            .lock()
            .map_err(|_| poisoned_lock())?
            .get(&s)
            .map(|v| {
                v.iter()
                    .filter(|x| x.allocation == alloc)
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        // SEAM-04 INV-PF-21: every named segment is one this store opened for this stream, at that exact generation;
        // all are checked before the first unlink
        let mut targets: Vec<StreamSegment> = Vec::with_capacity(reclaim.len());
        for r in reclaim {
            let t = opened
                .iter()
                .find(|x| x.segment_id == r.segment_id && x.generation == r.segment_generation)
                .ok_or_else(mismatch)?;
            if !targets.contains(t) {
                targets.push(*t);
            }
        }
        // the stream's lanes end here, kept or not: nothing appends to a stream after its release
        {
            let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
            #[cfg(feature = "object-meta")]
            let ended: Vec<Arc<Mutex<Lane>>> = map
                .iter()
                .filter(|(k, _)| k.allocation == alloc && k.stream == Some(s))
                .map(|(_, l)| Arc::clone(l))
                .collect();
            map.retain(|k, _| !(k.allocation == alloc && k.stream == Some(s)));
            // option (A), E5: each ended stream lane is closed under the map (map -> lane, as `replace_lane`) and
            // recorded for the replay floor
            #[cfg(feature = "object-meta")]
            for l in ended {
                if let Ok(mut l) = l.lock() {
                    l.close();
                    self.retire(&l);
                }
            }
        }
        {
            let mut streams = self.streams.lock().map_err(|_| poisoned_lock())?;
            if let Some(v) = streams.get_mut(&s) {
                v.retain(|x| x.allocation != alloc);
                if v.is_empty() {
                    streams.remove(&s);
                }
            }
        }
        for t in targets {
            let owner = self.owner(scope, t.security_domain);
            reclaim_segment(self.root.as_fd(), &t.segment_id, &owner, t.generation)?;
        }
        Ok(())
    }
}

/// An opaque hex ID of exactly `2 * N` lowercase hex digits (the §3.4 path form); any other name is `None`.
fn parse_hex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != N.checked_mul(2)? {
        return None;
    }
    let digit = |c: &u8| {
        if c.is_ascii_uppercase() {
            return None;
        }
        char::from(*c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut digits = s.iter().map(digit);
    let mut out = [0u8; N];
    for o in &mut out {
        let (hi, lo) = (digits.next()??, digits.next()??);
        *o = hi.checked_mul(16)? | lo;
    }
    Some(out)
}

/// The entry names of a directory, without `.` and `..`.
fn dir_names(fd: &OwnedFd) -> Result<Vec<Vec<u8>>, PfError> {
    let io = |_| NvStxError::builder(pf::PF_IO).build();
    // `read_from` opens `.` for its own descriptor: at the fd limit the store's internal fd-limit error (`fd_err`)
    let mut dir = rustix::fs::Dir::read_from(fd).map_err(crate::lane::fd_err)?;
    let mut out = Vec::new();
    while let Some(e) = dir.read() {
        let name = e.map_err(io)?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            out.push(name);
        }
    }
    Ok(out)
}

impl XfsStore {
    /// (WP-D0-13 task 6) [`EncodedStore::scan_segments`], synchronously.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ or an allocation that does not match its `ALLOC.desc`; `PF_IO`.
    /// A segment that cannot be opened or decoded is skipped (it is never reclaimed) and logged.
    pub fn scan_blocking(&self, scope: &StoreScope) -> Result<Vec<ScannedSegment>, PfError> {
        // SEAM-04 INV-PF-09: the scope grants READ and names the allocation its descriptor names
        scope.ops.check(StoreOps::READ)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        // an allocation that never wrote a segment has no `s/` (refused as absent: nothing to scan)
        let Ok(s) = open_dir(self.root.as_fd(), &format!("{}/s", allocation_dir(&alloc))) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for ss in dir_names(&s)? {
            let Some([b]) = parse_hex::<1>(&ss) else {
                continue;
            };
            let sub = open_dir(s.as_fd(), &format!("{b:02x}"))?;
            for name in dir_names(&sub)? {
                let Some(id) = name.strip_suffix(b".seg").and_then(parse_hex::<16>) else {
                    continue;
                };
                if id[0] != b {
                    continue;
                }
                // a segment that cannot be read is not reported, so it is never reclaimed
                let Ok(scan) = scan_segment(self.root.as_fd(), &alloc, &id, self.reg.as_ref())
                else {
                    continue;
                };
                // SEAM-04 INV-PF-09: a segment of another tenant or namespace is never reported to this scope
                if scan.header.tenant_id != *scope.tenant.as_bytes()
                    || scan.header.namespace_id != *scope.namespace.as_bytes()
                {
                    continue;
                }
                let records: Vec<ScannedRecord> = scan
                    .records
                    .iter()
                    .map_while(|r| {
                        Some(ScannedRecord {
                            record_id: RecordId::from_bytes(r.record_id).ok()?,
                            staging_lease: StagingLeaseId::from_bytes(r.staging_lease_id).ok()?,
                        })
                    })
                    .collect();
                out.push(ScannedSegment {
                    segment: SegmentRef {
                        segment_id: id,
                        segment_generation: scan.header.segment_generation,
                    },
                    clean: scan.clean && records.len() == scan.records.len(),
                    records,
                });
            }
        }
        Ok(out)
    }

    /// The segment IDs under the allocation's `s/<ss>/` directories, by the §3.4 path form (any other name is not a
    /// segment); none when the allocation never wrote one (no `s/`).
    ///
    /// # Errors
    /// `PF_IO`; `PF_OWNERSHIP_MISMATCH` for a fan-out entry that is not a plain directory beneath the root.
    #[cfg(feature = "object-meta")]
    fn segment_ids(&self, alloc: &[u8; 16]) -> Result<Vec<[u8; 16]>, PfError> {
        let Ok(s) = open_dir(self.root.as_fd(), &format!("{}/s", allocation_dir(alloc))) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for ss in dir_names(&s)? {
            let Some([b]) = parse_hex::<1>(&ss) else {
                continue;
            };
            let sub = open_dir(s.as_fd(), &format!("{b:02x}"))?;
            for name in dir_names(&sub)? {
                let Some(id) = name.strip_suffix(b".seg").and_then(parse_hex::<16>) else {
                    continue;
                };
                if id[0] == b {
                    out.push(id);
                }
            }
        }
        Ok(out)
    }

    /// S4.4 slice 2 (scrub): every segment of the scope's allocation with its file length, for the scrub planner. A
    /// segment that cannot be opened beneath the root is left out.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ or an allocation that does not match its `ALLOC.desc`; `PF_IO`.
    #[cfg(feature = "object-meta")]
    pub fn segment_lengths_blocking(
        &self,
        scope: &StoreScope,
    ) -> Result<Vec<([u8; 16], u64)>, PfError> {
        // SEAM-04 INV-PF-09: the scope grants READ and names the allocation its descriptor names
        scope.ops.check(StoreOps::READ)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        let mut out = Vec::new();
        for id in self.segment_ids(&alloc)? {
            let Ok(fd) = rustix::fs::openat2(
                self.root.as_fd(),
                crate::lane::segment_path(&alloc, &id).as_str(),
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
                crate::lane::resolve(),
            ) else {
                continue;
            };
            if let Ok(st) = rustix::fs::fstat(&fd) {
                out.push((id, u64::try_from(st.st_size).unwrap_or(0)));
            }
        }
        Ok(out)
    }

    /// S4.4 slice 2 (WP-D3-04 task 1, CT-PF-19): verifies sealed segment `segment` of the scope's allocation whole
    /// ([`crate::lane::verify_segment`]): every record and the seal. An open segment is reported unsealed, unread.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ, an allocation that does not match its `ALLOC.desc`, or a
    /// missing segment or one of another owner; `PF_IO` for a failed open. A media or format finding inside the
    /// segment is a `corrupt` entry, never an error.
    #[cfg(feature = "object-meta")]
    pub fn verify_segment_blocking(
        &self,
        scope: &StoreScope,
        segment: &[u8; 16],
    ) -> Result<crate::lane::SegmentVerify, PfError> {
        // SEAM-04 INV-PF-09: the scope grants READ and names the allocation its descriptor names
        scope.ops.check(StoreOps::READ)?;
        self.check_allocation(scope)?;
        crate::lane::verify_segment(
            self.root.as_fd(),
            scope.allocation.as_bytes(),
            segment,
            (scope.tenant.as_bytes(), scope.namespace.as_bytes()),
            self.reg.as_ref(),
        )
    }

    /// Option (A) (cargo feature `object-meta`; small-put-parity.md option (A) = F2): every committed object of the
    /// scope's allocation, read from the blocks alone, in full (no replay floor): [`Self::scan_object_meta_bounded`]
    /// with every segment read.
    ///
    /// # Errors
    /// As [`Self::scan_object_meta_bounded`] (the stop report dropped).
    #[cfg(feature = "object-meta")]
    pub fn scan_object_meta_blocking(
        &self,
        scope: &StoreScope,
    ) -> Result<Vec<(nv_stx_format::object_meta::ObjectMetaV1, DurabilityReceipt)>, PfError> {
        self.scan_object_meta(scope, false, &std::collections::BTreeSet::new())
            .map(|s| s.metas)
            .map_err(|e| e.error)
    }

    /// Option (A), S6.20 E5: the start's crash-replay scan of the scope's allocation, bounded by the replay floor.
    ///
    /// - The floor ([`crate::replay_floor::read_floor`]) names the settled segments: closed for appends and every
    ///   OBJECT_META carrier in them published, superseded or never answered. They are not read. Every other segment is
    ///   read on the SEAM-04 §3.19 recovery view ([`crate::lane::scan_segment_for_replay`]). Fail-safe: a missing,
    ///   unreadable, undecodable (an unknown version included) or other-generation floor reads every segment
    ///   ([`ObjectMetaScan::floor`] says which, for the caller's WARN); the floor can only remove segments from the
    ///   scan, never a record from a segment it reads.
    /// - Each OBJECT_META comes with the receipt of the record that carries it (the whole object in the 1-sync form),
    ///   rebuilt from the record's verified prefix and trailer exactly as the write issued it, except `sync_seq` (a
    ///   lane counter, never on disk: 0). What a crash replay publishes into the index
    ///   (`small-put-parity-replay.md` §5).
    /// - Silent only where the file ends inside a record's span (a torn header block included) or the tail is all
    ///   zero: that record is absent and the scan goes on (reported in [`ObjectMetaScan::torn`]). Nothing acknowledged
    ///   is behind one: a lane's acknowledged records are a synced prefix of its segment, whole on disk.
    /// - Anything else that does not verify is reported, never published, never cut: a record whose whole span is on
    ///   disk ([`ObjectMetaScan::damaged`], the segment's last record included, the valid carriers after it listed);
    ///   records reached only by resync past a damaged prefix ([`ObjectMetaScan::quarantined`]); non-zero tail bytes
    ///   no verified prefix explains ([`ObjectMetaScan::tail_unverified`]). [`crate::lane::scan_segment_for_replay`]
    ///   states the rule, its residual and its exit. Each keeps the segment out of `scanned` (off the floor), so it is
    ///   reported at every start until an operator acts or the segment is reclaimed.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ or an allocation that does not match its `ALLOC.desc`; a
    /// segment that cannot be opened or read (`PF_IO`; a recovery that skipped it would lose its commits); and, with the
    /// segment and offset in [`ReplayScanError::stop`], a record that cannot be accepted although its framing verified
    /// (`PF_FORMAT_UNSUPPORTED` and kin, a CRC-valid record or header of another owner, a malformed OBJECT_META): SEAM-04
    /// §3.19 step 3's stop with a report. Nothing is cut or rewritten.
    #[cfg(feature = "object-meta")]
    pub fn scan_object_meta_bounded(
        &self,
        scope: &StoreScope,
    ) -> Result<ObjectMetaScan, ReplayScanError> {
        self.scan_object_meta(scope, true, &std::collections::BTreeSet::new())
    }

    /// [`Self::scan_object_meta_bounded`], except that a stop the caller names in `quarantine` (a
    /// [`ReplayScanError::stop`]'s `(segment_id, offset)` its replay refused on consecutive attempts) does not stop the
    /// scan: it is reported in [`ObjectMetaScan::quarantined`] and the scan goes on.
    /// - A record of the trusted chain this reader cannot accept, its span known from its CRC-verified prefix: only
    ///   that span is quarantined and the chain goes on, so every acknowledged carrier after it is still listed (XO
    ///   HIGH on 78bda90b7). Its span unknown (a length out of bounds): the scan resyncs past it and quarantines what
    ///   resync finds, as for a prefix that does not verify ([`crate::lane::scan_segment_for_replay_quarantining`]).
    /// - A segment header this reader cannot accept (offset 0): the whole segment is quarantined (`len` 0: to its end;
    ///   no record of it is trusted).
    /// - A carrier whose OBJECT_META or IDs do not decode: only its span is quarantined, and the scan goes on in its
    ///   segment.
    ///
    /// Nothing is cut or rewritten, and the segment stays out of `scanned` (off the floor), so every start reports it
    /// again: never a silent absence (SEAM-04 §3.19 step 3).
    ///
    /// # Errors
    /// As [`Self::scan_object_meta_bounded`], for every stop not named in `quarantine`.
    #[cfg(feature = "object-meta")]
    pub fn scan_object_meta_bounded_quarantining(
        &self,
        scope: &StoreScope,
        quarantine: &std::collections::BTreeSet<([u8; 16], u64)>,
    ) -> Result<ObjectMetaScan, ReplayScanError> {
        self.scan_object_meta(scope, true, quarantine)
    }

    #[cfg(feature = "object-meta")]
    fn scan_object_meta(
        &self,
        scope: &StoreScope,
        use_floor: bool,
        quarantine: &std::collections::BTreeSet<([u8; 16], u64)>,
    ) -> Result<ObjectMetaScan, ReplayScanError> {
        use crate::lane::ReplayEnd;
        use crate::replay_floor::{FloorState, read_floor};
        use nv_stx_format::object_meta::ObjectMetaV1;
        use nv_stx_types::id::SecurityDomainId;
        let plain = |error: PfError| ReplayScanError { error, stop: None };
        // SEAM-04 INV-PF-09: the scope grants READ and names the allocation its descriptor names
        scope.ops.check(StoreOps::READ).map_err(plain)?;
        self.check_allocation(scope).map_err(plain)?;
        let alloc = *scope.allocation.as_bytes();
        let floor = if use_floor {
            read_floor(self.root.as_fd(), &alloc, scope.allocation_generation)
        } else {
            FloorState::Absent
        };
        let mut out = ObjectMetaScan {
            metas: Vec::new(),
            scanned: Vec::new(),
            skipped: 0,
            torn: Vec::new(),
            tail_unverified: Vec::new(),
            damaged: Vec::new(),
            quarantined: Vec::new(),
            floor,
            scan_workers: 0,
            bytes_read: 0,
            max_segment_bytes: 0,
        };
        let mut todo: Vec<ScanTask> = Vec::new();
        for id in self.segment_ids(&alloc).map_err(plain)? {
            // E5: a settled segment is not read again (fail-safe: only a valid floor of this allocation skips)
            if out.floor.loaded().is_some_and(|f| f.lists(&id)) {
                out.skipped = out.skipped.saturating_add(1);
                continue;
            }
            let here: Vec<u64> = quarantine
                .iter()
                .filter(|(s, _)| *s == id)
                .map(|(_, o)| *o)
                .collect();
            todo.push((id, here));
        }
        // S6.26: every unlisted segment is still read in full; only the reads overlap. The fold below takes them in
        // segment order and stops at the first failure, as the one-thread scan did
        let (scans, workers) = scan_segments_in_order(
            self.root.as_fd(),
            &alloc,
            self.reg.as_ref(),
            &todo,
            self.replay_scan_workers,
            &|| true,
        );
        out.scan_workers = workers;
        for ((id, _), scan) in todo.iter().zip(scans) {
            let id = *id;
            let scan = scan.map_err(plain)?;
            out.bytes_read = out.bytes_read.saturating_add(scan.bytes);
            out.max_segment_bytes = out.max_segment_bytes.max(scan.bytes);
            // a stop the caller quarantined: reported, never settled, never cut (SEAM-04 §3.19 step 3)
            let mut held = false;
            match scan.end {
                // a recycled segment's end of log is its clean end (nv-stx R1: nothing past it was acknowledged)
                ReplayEnd::Clean | ReplayEnd::RecycledEnd { .. } => {}
                // SEAM-04 INV-PF-13: an incomplete write is absent, never listed and never a failed start
                ReplayEnd::Torn { offset, code } => out.torn.push(ScanStop {
                    segment_id: id,
                    offset,
                    code,
                }),
                ReplayEnd::TailUnverified { offset, code } => out.tail_unverified.push(ScanStop {
                    segment_id: id,
                    offset,
                    code,
                }),
                ReplayEnd::Unsupported { offset, .. } if quarantine.contains(&(id, offset)) => {
                    out.quarantined.push(ScanRegion {
                        segment_id: id,
                        offset,
                        len: 0,
                        record_id: None,
                    });
                    held = true;
                }
                ReplayEnd::Unsupported { offset, code } => {
                    return Err(ReplayScanError {
                        error: NvStxError::builder(code).build(),
                        stop: Some(ScanStop {
                            segment_id: id,
                            offset,
                            code,
                        }),
                    });
                }
            }
            let Some(header) = scan.header else {
                // a torn header block: created, never durable, so it holds nothing to replay (settled); a quarantined
                // header holds unknown records, so it is never settled
                if !held {
                    out.scanned.push(id);
                }
                continue;
            };
            // SEAM-04 INV-PF-09: a segment of another tenant or namespace is never read for this scope (nor settled)
            if header.tenant_id != *scope.tenant.as_bytes()
                || header.namespace_id != *scope.namespace.as_bytes()
            {
                continue;
            }
            for r in &scan.carriers {
                let malformed = || ReplayScanError {
                    error: NvStxError::builder(pf::PF_FORMAT_UNSUPPORTED).build(),
                    stop: Some(ScanStop {
                        segment_id: id,
                        offset: r.locator.offset,
                        code: pf::PF_FORMAT_UNSUPPORTED,
                    }),
                };
                let c = r.carrier;
                let (Ok(record_id), Ok(security_domain), Ok(staging_lease_id), Ok(meta)) = (
                    RecordId::from_bytes(r.record_id),
                    SecurityDomainId::from_bytes(header.security_domain_id),
                    StagingLeaseId::from_bytes(r.staging_lease_id),
                    ObjectMetaV1::decode(&r.object_meta),
                ) else {
                    if quarantine.contains(&(id, r.locator.offset)) {
                        out.quarantined.push(ScanRegion {
                            segment_id: id,
                            offset: r.locator.offset,
                            len: u64::from(r.locator.span_len),
                            record_id: Some(r.record_id),
                        });
                        held = true;
                        continue;
                    }
                    return Err(malformed());
                };
                // SEAM-04 INV-PF-11: the record verified complete; these are the values its receipt carried
                let receipt = DurabilityReceipt {
                    receipt_version: RECEIPT_VERSION,
                    record_id,
                    tenant: scope.tenant,
                    namespace: scope.namespace,
                    security_domain,
                    node: self.cfg.node,
                    locator: r.locator,
                    allocation_generation: scope.allocation_generation,
                    logical_length: c.logical_length,
                    stored_length: c.stored_length,
                    prefix_crc32c: r.locator.prefix_crc,
                    payload_crc32c: c.payload_crc32c,
                    representation: c.representation,
                    flush_profile: self.cfg.flush_profile,
                    qualification: self.cfg.qualification,
                    sync_seq: 0,
                    writer_epoch: header.writer_epoch,
                    staging_lease_id,
                    provider_digest: self.cfg.provider_digest,
                    scope_capability: scope.capability,
                };
                out.metas.push((meta, receipt));
            }
            let region = |r: &crate::lane::ReplayRegion| ScanRegion {
                segment_id: id,
                offset: r.offset,
                len: r.len,
                record_id: r.record_id,
            };
            // never silent: a segment with damage, quarantined records or an unverified tail is reported, and stays
            // unsettled (never on the floor) so every start reports it again until an operator acts or it is reclaimed
            // S1.19 B5-11 (pilot review M1): a torn tail stays off the floor until the storage kernel seals it, so a
            // restart before that pass finds it again (a sealed segment's next scan ends clean and settles)
            let unsettled = held
                || !scan.damaged.is_empty()
                || !scan.quarantined.is_empty()
                || matches!(
                    scan.end,
                    ReplayEnd::TailUnverified { .. } | ReplayEnd::Torn { .. }
                );
            out.damaged.extend(scan.damaged.iter().map(region));
            out.quarantined.extend(scan.quarantined.iter().map(region));
            if !unsettled {
                out.scanned.push(id);
            }
        }
        Ok(out)
    }

    /// Option (A), S6.20 E5: adds `settled` to the scope's replay floor and raises its commit-time bound to
    /// `max_committed_at_ns`, by [`crate::replay_floor::write_floor`]'s atomic replace. The caller vouches that every
    /// segment in `settled` is closed for appends and that every OBJECT_META carrier in it is settled: after the
    /// start's replay, the segments that replay read ([`ObjectMetaScan::scanned`]); while serving, the segments
    /// [`Self::take_retired`] answered once every PUT answered before that call has settled. `max_committed_at_ns` must
    /// be at least the newest commit time of any OBJECT_META in them (the commit clock's latest).
    ///
    /// The new floor keeps the old one's segments (when it is a valid floor of this allocation at this generation;
    /// otherwise it starts empty), adds `settled`, and drops every segment no longer on disk and every segment a lane
    /// of this store still writes (never listed, whatever the caller says). Nothing to add and no higher bound: no
    /// write. Returns whether it wrote.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ, an allocation that does not match its `ALLOC.desc`, or a
    /// missing `t/`; `PF_IO`, `PF_FLUSH_FAILED`; `PF_LENGTH_OVERFLOW` past the floor's entry bound. A failure leaves the
    /// old floor (or the new one) in place: the next start only scans more.
    #[cfg(feature = "object-meta")]
    pub fn advance_replay_floor(
        &self,
        scope: &StoreScope,
        settled: &[[u8; 16]],
        max_committed_at_ns: i64,
    ) -> Result<bool, PfError> {
        use crate::replay_floor::{FloorState, read_floor, write_floor};
        use nv_stx_format::replay_floor::ReplayFloorV1;
        // SEAM-04 INV-PF-09: the floor names segments of the scope's own allocation only, under the scan's guard
        scope.ops.check(StoreOps::READ)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        let _one = self.floor_lock.lock().map_err(|_| poisoned_lock())?;
        let old = match read_floor(self.root.as_fd(), &alloc, scope.allocation_generation) {
            FloorState::Loaded(f) => Some(f),
            _ => None,
        };
        let mut present = self.segment_ids(&alloc)?;
        present.sort_unstable();
        // a segment some lane of this store still writes is never settled
        let open: Vec<[u8; 16]> = self
            .lanes
            .lock()
            .map_err(|_| poisoned_lock())?
            .values()
            .filter_map(|l| l.lock().ok().map(|l| l.header().segment_id))
            .collect();
        let mut segments: Vec<[u8; 16]> = old
            .as_ref()
            .map(|f| f.segments.clone())
            .unwrap_or_default()
            .into_iter()
            .chain(settled.iter().copied())
            .filter(|s| present.binary_search(s).is_ok() && !open.contains(s))
            .collect();
        segments.sort_unstable();
        segments.dedup();
        let max = old.as_ref().map_or(max_committed_at_ns, |f| {
            f.max_committed_at_ns.max(max_committed_at_ns)
        });
        if let Some(f) = &old
            && f.segments == segments
            && f.max_committed_at_ns == max
        {
            return Ok(false);
        }
        let floor = ReplayFloorV1 {
            allocation_id: alloc,
            allocation_generation: scope.allocation_generation,
            floor_seq: old.as_ref().map_or(1, |f| f.floor_seq.saturating_add(1)),
            max_committed_at_ns: max,
            segments,
        };
        write_floor(self.root.as_fd(), &floor)?;
        Ok(true)
    }

    /// (WP-D0-13 task 6) [`EncodedStore::reclaim_dead_segment`], synchronously.
    ///
    /// The lane race: every lane writing `segment` is ended while the lane map's lock is held (no writer reaches it
    /// again) and under that lane's own lock (an append holds it from its first write to its `fdatasync`, so one in
    /// flight has finished, and a writer holding the lane from before waits, then refuses `PF_NO_CAPACITY` before any
    /// I/O and retries on a fresh segment). Only then is the segment re-read, so the re-read sees every record it will
    /// ever hold.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH`, unlinking nothing, for a scope without RECLAIM, an allocation that does not match its
    /// `ALLOC.desc`, an unclean re-read, another on-disk generation or another tenant or namespace, or records other
    /// than exactly `dead`; then [`reclaim_segment`]'s errors.
    pub fn reclaim_dead_blocking(
        &self,
        scope: &StoreScope,
        segment: SegmentRef,
        dead: &[RecordId],
    ) -> Result<(), PfError> {
        // SEAM-04 INV-PF-21: a destructive call needs the kernel's RECLAIM scope
        scope.ops.check(StoreOps::RECLAIM)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        {
            let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
            let mut ended = Vec::new();
            for (k, l) in map.iter() {
                if k.allocation != alloc {
                    continue;
                }
                let mut lane = l.lock().map_err(|_| poisoned_lock())?;
                if lane.header().segment_id == segment.segment_id {
                    lane.close();
                    ended.push(k.clone());
                }
            }
            for k in ended {
                map.remove(&k);
            }
        }
        // OD-PF-16: never read or free a segment the sealer may still write
        self.withdraw_seal(&alloc, &segment.segment_id)?;
        {
            let mut streams = self.streams.lock().map_err(|_| poisoned_lock())?;
            for v in streams.values_mut() {
                v.retain(|x| !(x.allocation == alloc && x.segment_id == segment.segment_id));
            }
            streams.retain(|_, v| !v.is_empty());
        }
        let scan = scan_segment(
            self.root.as_fd(),
            &alloc,
            &segment.segment_id,
            self.reg.as_ref(),
        )?;
        let mut want: Vec<[u8; 16]> = dead.iter().map(|r| *r.as_bytes()).collect();
        want.sort_unstable();
        want.dedup();
        let mut have: Vec<[u8; 16]> = scan.records.iter().map(|r| r.record_id).collect();
        have.sort_unstable();
        // SEAM-04 INV-PF-21: the segment is unlinked only as the kernel named it: this generation, read whole, and
        // holding exactly the records found dead; a record written after the caller's scan keeps it
        if !scan.clean
            || scan.header.segment_generation != segment.segment_generation
            || scan.header.tenant_id != *scope.tenant.as_bytes()
            || scan.header.namespace_id != *scope.namespace.as_bytes()
            || have.is_empty()
            || have != want
        {
            return Err(mismatch());
        }
        let owner = self.owner(scope, scan.header.security_domain_id);
        // segment recycling: kept on the free list instead of unlinked when the list has room. nv-stx R2: it gets here
        // only past every check an unlink needs (the kernel's pins decided `dead`: no StagingLease, unreconciled
        // marker or unpublished one-sync carrier holds a record of it), so freeing it loses exactly what an unlink
        // would; its records are never read again (a new life binds a fresh segment ID, and replay floors name IDs)
        if self.recycle_segments
            && crate::recycle::free_segment(
                self.root.as_fd(),
                &segment.segment_id,
                &owner,
                segment.segment_generation,
                self.free_list_bound(),
            )?
        {
            return Ok(());
        }
        reclaim_segment(
            self.root.as_fd(),
            &segment.segment_id,
            &owner,
            segment.segment_generation,
        )
    }

    /// The owner of segment `segment_id` of `scope`'s allocation as its on-disk header names it, checked against the
    /// scope (INV-PF-09), refusing a segment a lane of this process writes (recovery acts only on a log a crash left).
    fn recovery_owner(
        &self,
        scope: &StoreScope,
        segment_id: &[u8; 16],
    ) -> Result<SegmentOwner, PfError> {
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        {
            let map = self.lanes.lock().map_err(|_| poisoned_lock())?;
            for (k, l) in map.iter() {
                if k.allocation == alloc
                    && l.lock().map_err(|_| poisoned_lock())?.header().segment_id == *segment_id
                {
                    return Err(mismatch());
                }
            }
        }
        let scan = scan_segment(self.root.as_fd(), &alloc, segment_id, self.reg.as_ref())?;
        if scan.header.tenant_id != *scope.tenant.as_bytes()
            || scan.header.namespace_id != *scope.namespace.as_bytes()
        {
            return Err(mismatch());
        }
        Ok(self.owner(scope, scan.header.security_domain_id))
    }

    /// S1.19 B5-11 (SEAM-04 §3.19 "Torn tail as absent"): the unverified `record_id` of the torn record at `offset` of
    /// segment `segment_id` (the start scan's [`ScanStop`]), the key of the storage kernel's RecordDirectory check
    /// before it truncates; `None` when the bytes hold none ([`crate::lane::torn_record_id_at`]).
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without READ, an allocation that does not match its `ALLOC.desc`, a segment of
    /// another tenant or namespace or one a lane of this process writes; the segment open's errors.
    pub fn torn_record_id(
        &self,
        scope: &StoreScope,
        segment_id: &[u8; 16],
        offset: u64,
    ) -> Result<Option<RecordId>, PfError> {
        scope.ops.check(StoreOps::READ)?;
        let owner = self.recovery_owner(scope, segment_id)?;
        let id = crate::lane::torn_record_id_at(self.root.as_fd(), segment_id, &owner, offset)?;
        Ok(id.and_then(|b| RecordId::from_bytes(b).ok()))
    }

    /// S1.19 B5-11 (SEAM-04 §3.19 step 3, CT-PF-12): truncates segment `segment_id`, open and torn at `cut` (the start
    /// scan's [`ScanStop`]), to its last complete record and seals it there ([`crate::lane::seal_torn_segment`]). The
    /// seal index record's ID is a fresh CSPRNG `Id128` (INV-PF-34). The storage kernel calls it only for a torn offset
    /// no live RecordDirectory entry references.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a scope without RECLAIM (the truncation is destructive, INV-PF-21), an allocation that
    /// does not match its `ALLOC.desc`, a segment of another tenant or namespace or one a lane of this process writes;
    /// then [`crate::lane::seal_torn_segment`]'s errors.
    pub fn seal_torn_tail(
        &self,
        scope: &StoreScope,
        segment_id: &[u8; 16],
        cut: u64,
    ) -> Result<crate::lane::TornSeal, PfError> {
        // SEAM-04 INV-PF-21: a destructive call needs the kernel's RECLAIM scope
        scope.ops.check(StoreOps::RECLAIM)?;
        let owner = self.recovery_owner(scope, segment_id)?;
        let id = self.ids.segment_id()?;
        crate::lane::seal_torn_segment(
            self.root.as_fd(),
            segment_id,
            &owner,
            cut,
            self.reg.as_ref(),
            id,
        )
    }

    /// (S4.3, WP-D3-03 task 2) [`EncodedStore::relocate`], synchronously.
    ///
    /// Before any write: the scope must grant RELOCATE (and READ and WRITE, which the read and write paths check), the
    /// plan must hold 1..=`MAX_RELOCATE_RECORDS` distinct records whose locators all name the source at its planned
    /// generation, the source must not be a segment an unreleased stream owns, and its on-disk header must still carry
    /// that generation and the scope's tenant and namespace. Every lane still writing the source is ended first (as in
    /// [`Self::reclaim_dead_blocking`]), so no copy lands in the segment it leaves. Each record is then read whole and
    /// verified (prefix CRC, block table, trailer, owner and domain) and written to a `CompactionOutput` lane of the
    /// scope's allocation with the source's record ID, kind, domain, representation, logical length, staging lease and
    /// TLVs (the lane sets SEGMENT_BINDING itself, a physical field). The receipts come from the write path, after its
    /// `fdatasync`.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH`, writing nothing, for a scope without RELOCATE, an empty, oversized or duplicated plan, a
    /// locator naming another segment or generation, a stream's segment, or a source header of another generation or
    /// owner; the read path's errors for a record that does not verify (nothing is written then either: every source
    /// is read before the first write); the write path's errors.
    pub fn relocate_blocking(
        &self,
        scope: &StoreScope,
        plan: &RelocationPlan,
    ) -> Result<Vec<RelocatedRecord>, PfError> {
        // SEAM-04 INV-PF-19: relocation runs only under the kernel's RELOCATE scope, inside its own allocation
        scope.ops.check(StoreOps::RELOCATE)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        let src = plan.source;
        let mut ids: Vec<[u8; 16]> = plan
            .records
            .iter()
            .map(|r| *r.record_id.as_bytes())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        // SEAM-04 INV-PF-21: the kernel names exact segments and generations; a record of another one is refused
        if plan.records.is_empty()
            || plan.records.len() > MAX_RELOCATE_RECORDS
            || ids.len() != plan.records.len()
            || plan.records.iter().any(|r| {
                r.locator.segment_id != src.segment_id
                    || r.locator.segment_generation != src.segment_generation
                    || r.locator.allocation_id != alloc
            })
        {
            return Err(mismatch());
        }
        {
            let streams = self.streams.lock().map_err(|_| poisoned_lock())?;
            // an unreleased stream's segment is the writer's until its release; it is never relocated
            if streams
                .values()
                .flatten()
                .any(|x| x.allocation == alloc && x.segment_id == src.segment_id)
            {
                return Err(mismatch());
            }
        }
        {
            let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
            let mut ended = Vec::new();
            for (k, l) in map.iter() {
                if k.allocation != alloc {
                    continue;
                }
                let mut lane = l.lock().map_err(|_| poisoned_lock())?;
                if lane.header().segment_id == src.segment_id {
                    lane.close();
                    ended.push(k.clone());
                }
            }
            for k in ended {
                map.remove(&k);
            }
        }
        let scan = scan_segment(
            self.root.as_fd(),
            &alloc,
            &src.segment_id,
            self.reg.as_ref(),
        )?;
        if scan.header.segment_generation != src.segment_generation
            || scan.header.tenant_id != *scope.tenant.as_bytes()
            || scan.header.namespace_id != *scope.namespace.as_bytes()
        {
            return Err(mismatch());
        }
        // every source verified before the first write (§3.18: verify the source span before writing)
        let overflow = || NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build();
        let mut read = Vec::with_capacity(plan.records.len());
        for r in &plan.records {
            let mut buf = vec![0u8; usize::try_from(r.locator.span_len).map_err(|_| overflow())?];
            let rec = self.read_blocking(
                scope,
                ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )?;
            let (header, len) = (rec.header, rec.verified.len);
            buf.truncate(usize::try_from(len).map_err(|_| overflow())?);
            // a verified header never carries a zero ID (INV-PF-34); refused all the same, never defaulted
            let lease =
                StagingLeaseId::from_bytes(header.staging_lease_id).map_err(|_| mismatch())?;
            read.push((header, lease, buf));
        }
        let writes: Vec<nv_stx_encoded_store::store::RecordWrite<'_>> = plan
            .records
            .iter()
            .zip(&read)
            .map(
                |(r, (h, lease, payload))| nv_stx_encoded_store::store::RecordWrite {
                    record_id: r.record_id,
                    kind: h.kind,
                    security_domain: r.security_domain,
                    representation: Representation::of(h),
                    logical_length: h.logical_length,
                    payload,
                    tlvs: &h.tlvs,
                    staging_lease: *lease,
                },
            )
            .collect();
        let receipts = self.write_blocking(
            scope,
            WriteBatch {
                lane: LaneClass::CompactionOutput,
                media: plan.media,
                records: &writes,
                stream: None,
                // an internal writer: the pool's own setting (S6.29 WriteIo)
                io: WriteIo::Pool,
            },
        )?;
        Ok(plan
            .records
            .iter()
            .zip(receipts)
            .map(|(r, copy)| RelocatedRecord {
                record_id: r.record_id,
                from: r.locator,
                copy,
            })
            .collect())
    }

    /// `EncodedStore::rewrite_record`, synchronously (S4.12b R1-S; SEAM-04 owner ruling of 16 November 2026): a
    /// repair's relocation of one record whose copy at `rec.replaces` is lost, from bytes the caller rebuilt.
    ///
    /// # Errors
    /// The scope's refusals as for [`XfsStore::relocate_blocking`]; `PF_OWNERSHIP_MISMATCH` for a locator outside this
    /// pool and allocation or in an unreleased stream's segment; `PF_CHECKSUM_MISMATCH` when the payload's CRC is not
    /// `expected_payload_crc32c`; `PF_OWNERSHIP_MISMATCH` when the replaced copy's header still verifies and its kind,
    /// representation, logical length, staging lease or TLVs differ from `rec`'s (INV-PF-20; owner ruling M2);
    /// `PF_REPAIR_NOT_NEEDED` when the replaced copy still reads and verifies; the read's
    /// own error when it fails for a reason other than loss; then the write's errors. Nothing is written on any
    /// refusal before the write.
    pub fn rewrite_record_blocking(
        &self,
        scope: &StoreScope,
        rec: RewriteRecord<'_>,
    ) -> Result<RelocatedRecord, PfError> {
        // SEAM-04 INV-PF-09: a repair writes under the kernel's RELOCATE scope with READ and WRITE, in its own allocation
        scope.ops.check(StoreOps::RELOCATE)?;
        scope.ops.check(StoreOps::READ)?;
        scope.ops.check(StoreOps::WRITE)?;
        self.check_allocation(scope)?;
        let alloc = *scope.allocation.as_bytes();
        let from = rec.replaces;
        if from.pool_id != self.cfg.pool_id || from.allocation_id != alloc {
            return Err(mismatch());
        }
        // SEAM-04 INV-PF-20: the same record ID means the same bytes, so a rebuilt payload must match the caller's CRC
        if nv_stx_format::crc32c::crc32c(rec.payload) != rec.expected_payload_crc32c {
            return Err(NvStxError::builder(pf::PF_CHECKSUM_MISMATCH).build());
        }
        {
            let streams = self.streams.lock().map_err(|_| poisoned_lock())?;
            // an unreleased stream's segment is the writer's until its release; it is never repaired from here
            if streams
                .values()
                .flatten()
                .any(|x| x.allocation == alloc && x.segment_id == from.segment_id)
            {
                return Err(mismatch());
            }
        }
        // nothing to repair unless the replaced copy is lost: a missing segment file (the allocation directory was
        // just verified), an I/O error or a failed checksum; any other refusal is not loss and is returned as it is
        let present = match openat2(
            self.root.as_fd(),
            segment_path(&alloc, &from.segment_id).as_str(),
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            resolve(),
        ) {
            Ok(_) => true,
            Err(Errno::NOENT) => false,
            // at the fd limit the store's internal fd-limit error: no drive latches and nothing is rewritten (`fd_err`;
            // the repair is retried by a later pass)
            Err(e) => return Err(crate::lane::fd_err(e)),
        };
        if present {
            let lost = |e: &PfError| {
                e.code() == pf::PF_CHECKSUM_MISMATCH
                    || e.code() == pf::PF_TORN_RECORD
                    || e.code() == pf::PF_IO
            };
            let req = ReadRequest {
                record_id: rec.record_id,
                security_domain: rec.security_domain,
                locator: from,
                range: None,
            };
            // the prefix alone first: when the stored header still verifies (only the payload is damaged), the rebuilt
            // record must carry exactly its non-physical fields (owner ruling M2, 16 November 2026)
            let prefix = self.open_for_read(scope, &req).and_then(|reader| {
                let mut scratch = ReadScratch::default();
                reader.read_range(
                    &from,
                    rec.record_id.as_bytes(),
                    0,
                    &mut [],
                    self.reg.as_ref(),
                    &mut scratch,
                )?;
                scratch.header().cloned().ok_or_else(mismatch)
            });
            match prefix {
                // SEAM-04 INV-PF-20: the same ID keeps its kind, representation, length, lease and TLVs. SEAM-04
                // INV-PF-18 (S4.12b R1c, XO MAJOR of 16 November 2026): SEGMENT_BINDING is physical (the segment's own
                // ID, set by the store, never in the AAD), so it is left out on both sides; every other TLV still
                // compares byte for byte, in order
                Ok(h) => {
                    let logical = |t: &&Tlv| t.typ != nv_stx_format::record::TLV_SEGMENT_BINDING;
                    if h.kind != rec.kind
                        || Representation::of(&h) != rec.representation
                        || h.logical_length != rec.logical_length
                        || h.staging_lease_id != *rec.staging_lease.as_bytes()
                        || !h
                            .tlvs
                            .iter()
                            .filter(logical)
                            .eq(rec.tlvs.iter().filter(logical))
                    {
                        return Err(mismatch());
                    }
                }
                Err(e) if lost(&e) => {}
                Err(e) => return Err(e),
            }
            let overflow = || NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build();
            let mut buf = vec![0u8; usize::try_from(from.span_len).map_err(|_| overflow())?];
            match self.read_blocking(scope, req, &mut buf) {
                Ok(_) => return Err(NvStxError::builder(pf::PF_REPAIR_NOT_NEEDED).build()),
                Err(e) if lost(&e) => {}
                Err(e) => return Err(e),
            }
        }
        {
            // the copy never lands in the lost copy's segment: end any lane still writing it (as relocate does)
            let mut map = self.lanes.lock().map_err(|_| poisoned_lock())?;
            let mut ended = Vec::new();
            for (k, l) in map.iter() {
                if k.allocation != alloc {
                    continue;
                }
                let mut lane = l.lock().map_err(|_| poisoned_lock())?;
                if lane.header().segment_id == from.segment_id {
                    lane.close();
                    ended.push(k.clone());
                }
            }
            for k in ended {
                map.remove(&k);
            }
        }
        let writes = [nv_stx_encoded_store::store::RecordWrite {
            record_id: rec.record_id,
            kind: rec.kind,
            security_domain: rec.security_domain,
            representation: rec.representation,
            logical_length: rec.logical_length,
            payload: rec.payload,
            tlvs: rec.tlvs,
            staging_lease: rec.staging_lease,
        }];
        // SEAM-04 INV-PF-11: a fresh compaction-output copy, answered after its fdatasync (written from buffers, INV-PF-08)
        let mut receipts = self.write_blocking(
            scope,
            WriteBatch {
                lane: LaneClass::CompactionOutput,
                media: rec.media,
                records: &writes,
                stream: None,
                io: WriteIo::Pool,
            },
        )?;
        let copy = receipts.pop().ok_or_else(mismatch)?;
        Ok(RelocatedRecord {
            record_id: rec.record_id,
            from,
            copy,
        })
    }
}

impl EncodedStore for XfsStore {
    async fn scan_segments(&self, scope: &StoreScope) -> Result<Vec<ScannedSegment>, PfError> {
        self.scan_blocking(scope)
    }

    async fn reclaim_dead_segment(
        &self,
        scope: &StoreScope,
        segment: SegmentRef,
        dead: &[RecordId],
    ) -> Result<(), PfError> {
        self.reclaim_dead_blocking(scope, segment, dead)
    }

    async fn relocate(
        &self,
        scope: &StoreScope,
        plan: &RelocationPlan,
    ) -> Result<Vec<RelocatedRecord>, PfError> {
        self.relocate_blocking(scope, plan)
    }

    async fn rewrite_record(
        &self,
        scope: &StoreScope,
        rec: RewriteRecord<'_>,
    ) -> Result<RelocatedRecord, PfError> {
        self.rewrite_record_blocking(scope, rec)
    }

    async fn release_stream(
        &self,
        scope: &StoreScope,
        stream: StagingLeaseId,
        reclaim: &[SegmentRef],
    ) -> Result<(), PfError> {
        self.release_blocking(scope, stream, reclaim)
    }

    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        // an fd-limit failure is a lane's or a segment's open, before any byte of its group: that group alone runs once
        // more after idle lanes are closed (`write_blocking_any`), never the whole batch (#3177 review M1)
        self.write_blocking(scope, batch)
    }

    // S6.27: the parts as they are, never joined (the trait's default would copy them into one buffer)
    async fn write_records_gathered(
        &self,
        scope: &StoreScope,
        batch: GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.write_gathered_blocking(scope, batch)
    }

    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.read_blocking(scope, req, buf)
    }

    async fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.read_for_seal_blocking(scope, req, buf)
    }
}

#[cfg(all(test, feature = "object-meta"))]
#[allow(clippy::unwrap_used)]
mod replay_scan_tests {
    use super::{BaselineRepr, ScanTask, scan_segments_in_order};
    use std::os::fd::AsFd;

    /// S6.26 (nv-stx's condition (c)): helper threads that cannot be spawned (a unit's TasksMax) never fail the start.
    /// DENY: with every spawn refused, the calling thread alone answers every segment. ALLOW: with spawns allowed,
    /// min(workers, segments) threads run and the answers are the same. None of the segments exists here, so each
    /// answer is the open error, one per task in order (the integration tests prove the order over real segments).
    #[test]
    fn a_refused_spawn_scans_every_segment_on_the_calling_thread() {
        let dir = std::env::temp_dir().join(format!("cp014-replay-scan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::File::open(&dir).unwrap();
        let todo: Vec<ScanTask> = (1u8..=6).map(|i| ([i; 16], Vec::new())).collect();
        let (refuse, allow) = (|| false, || true);
        let alloc = [0xAB; 16];
        let (refused, ran) =
            scan_segments_in_order(root.as_fd(), &alloc, &BaselineRepr, &todo, 8, &refuse);
        assert_eq!(ran, 1, "every spawn refused: the calling thread alone");
        assert_eq!(refused.len(), todo.len(), "every segment answered");
        assert!(refused.iter().all(Result::is_err), "no segment exists here");
        let (spawned, ran) =
            scan_segments_in_order(root.as_fd(), &alloc, &BaselineRepr, &todo, 8, &allow);
        assert_eq!(ran, todo.len(), "min(workers, segments) threads");
        assert_eq!(format!("{refused:?}"), format!("{spawned:?}"));
        let (none, ran) =
            scan_segments_in_order(root.as_fd(), &alloc, &BaselineRepr, &[], 8, &allow);
        assert!(none.is_empty() && ran == 0, "nothing to read, no thread");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
