//! D9 E2b: CP-014's `PoolLifecycle::open` (SEAM-04 §3.21a, 0.13) and the attachment check that runs before it.
//!
//! `open` binds one registered pool on this node, in this order, and nothing before step 8 writes:
//! 1. `mount_ref` is opened `O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`. It is a configuration reference, never an
//!    identity (INV-PF-10).
//! 2. The fd's `statx` mount ID selects the mountinfo entry. That entry's unescaped mount point must equal `mount_ref`,
//!    and its device must equal the fd's `st_dev`. A missing, stacked or moved mount refuses.
//! 3. `fstatfs` gives the filesystem type.
//! 4. `nv-stx` is opened beneath the mount fd with `openat2` (`RESOLVE_BENEATH|NO_XDEV|NO_SYMLINKS|NO_MAGICLINKS`). The
//!    store keeps this pool-root fd. Its own mount ID must equal the mount's, which a missing mount would break.
//!    An absent `nv-stx` is "descriptor absent": storage never creates it (Q8).
//! 5. The fs UUID is udev's record for the entry's device. If it is absent, the open refuses; the UUID is never guessed
//!    and never read from `POOL.desc`.
//! 6. `POOL.desc` is read beneath the pool-root fd.
//! 7. `verify_pool_identity` runs the §3.4 checks.
//!    7b. An observed `unknown` attachment admits no production pool (INV-PF-42, fail-closed).
//! 8. The first write: `LOCK` is opened (or created) beneath the pool root, `O_CLOEXEC`, mode 0600. It must be a
//!    regular file, and it is then `flock`ed exclusive and non-blocking (INV-PF-36). The `LOCK` fd lives as long as the
//!    returned `OpenPool`.
//! 9. `XfsStore` is built over the pool root with the verified descriptor's values.
//!
//! Every refusal is `PF_POOL_UNAVAILABLE`, carrying `IdentityMismatch` as its never-rendered source, or `PF_IO`.
//! Every fd that `open` creates carries `O_CLOEXEC`: storage spawns plugin workers, and an inherited `LOCK` fd would keep
//! the `flock` alive after storage exits.
//!
//! v1 does this blocking I/O on the polling thread, like the other §3.21a futures.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use nv_stx_encoded_store::pool::{
    Attachment, AttachmentClass, PoolLifecycle, PoolRegistration, Qualification, StorageDiscovery,
};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, PfError, ReadRequest, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::record::ReprRegistry;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::NodeId;
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags, StatxFlags, flock, fstat, major,
    minor, openat2, statx,
};

use crate::data_io::DataIo;
use crate::discovery::{HostRoots, MountEntry, read_mountinfo};
use crate::pool_identity::{IdentityMismatch, ObservedPool, refuse, verify_pool_identity};
use crate::probe::{POOL_ROOT, read_descriptor_at, udev_fs_uuid};
use crate::store::{SegmentIdSource, XfsStore, XfsStoreConfig};

/// The pool's lock file beneath `nv-stx/` (§3.4).
pub const LOCK: &str = "LOCK";

const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpenIoError {
    Statx,
    Statfs,
    Fstat,
    LockOpen,
    Flock,
    Dup,
}

impl std::fmt::Display for OpenIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for OpenIoError {}

fn io_err(e: OpenIoError) -> NvStxError {
    NvStxError::builder(pf::PF_IO).source(e).build()
}

/// The two kernel facts `open` reads from an fd. The real reader is the only one outside this crate's tests, which
/// replace it because a build host's tmp directory is rarely XFS.
pub(crate) trait MountFacts: Send + Sync {
    /// `fstatfs(fd).f_type`.
    fn statfs_type(&self, fd: BorrowedFd<'_>) -> Result<u64, NvStxError>;
    /// `statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID).stx_mnt_id` (the ID mountinfo carries, not `STATX_MNT_ID_UNIQUE`).
    fn mount_id(&self, fd: BorrowedFd<'_>) -> Result<u64, NvStxError>;
}

/// The kernel's answers.
pub(crate) struct RealMountFacts;

impl MountFacts for RealMountFacts {
    fn statfs_type(&self, fd: BorrowedFd<'_>) -> Result<u64, NvStxError> {
        let s = rustix::fs::fstatfs(fd).map_err(|_| io_err(OpenIoError::Statfs))?;
        u64::try_from(s.f_type).map_err(|_| io_err(OpenIoError::Statfs))
    }

    fn mount_id(&self, fd: BorrowedFd<'_>) -> Result<u64, NvStxError> {
        let s = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
            .map_err(|_| io_err(OpenIoError::Statx))?;
        // a kernel that did not fill the field must not read as mount 0
        if s.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
            return Err(io_err(OpenIoError::Statx));
        }
        Ok(s.stx_mnt_id)
    }
}

/// What every pool this lifecycle opens is written with, beside its verified descriptor.
#[derive(Clone)]
pub struct XfsLifecycleConfig {
    /// Where mountinfo and the udev database are (`HostRoots::card()` on a node). `sys` is unused by `open`.
    pub host: HostRoots,
    pub ids: Arc<dyn SegmentIdSource>,
    pub repr: Arc<dyn ReprRegistry + Send + Sync>,
    /// §3.21a `PackageDigest`: the digest of the artifact containing CP-014.
    pub provider_digest: ArtifactDigest,
    pub target_size_bytes: u64,
    /// Stubbed until S8 adoption reads the allocation's reserved block (`XfsStoreConfig`).
    pub first_segment_generation: u64,
}

/// CP-014's `PoolLifecycle` (the §3.21a `open` subset).
pub struct XfsLifecycle {
    cfg: XfsLifecycleConfig,
    facts: Box<dyn MountFacts>,
    /// PILOT (bed only): the pool is a plain directory; only [`XfsLifecycle::bed_plain_dir`] (feature `bed-plain-dir`)
    /// sets it, so a build without the feature always runs the full open.
    plain_dir: bool,
    /// D36 lane fan-out: [`XfsStore::with_small_record_lanes`] for every store this lifecycle opens (1: none);
    /// `None` takes the opened pool's media-class default ([`crate::store::default_small_record_lanes`]).
    small_record_lanes: Option<u8>,
    /// [`XfsStore::with_large_record_lanes`] for every store this lifecycle opens; `None` is 1 (no fan-out). Storage
    /// always sets it from its `[metadata] large_record_lanes` key (default 4).
    large_record_lanes: Option<u8>,
    /// S6.29: [`XfsStore::with_data_io`] for every store this lifecycle opens (default: buffered, no write advice).
    data_io: DataIo,
}

impl XfsLifecycle {
    pub fn new(cfg: XfsLifecycleConfig) -> Self {
        Self {
            cfg,
            facts: Box::new(RealMountFacts),
            plain_dir: false,
            small_record_lanes: None,
            large_record_lanes: None,
            data_io: DataIo::default(),
        }
    }

    /// S6.29: every store this lifecycle opens reads and writes its data files with `io` ([`crate::data_io`]).
    #[must_use]
    pub fn with_data_io(mut self, io: DataIo) -> Self {
        self.data_io = io;
        self
    }

    /// D36 lane fan-out: every store this lifecycle opens spreads small-record batches over `n` lanes per key
    /// ([`XfsStore::with_small_record_lanes`]), whatever the pool's media class. Without it each pool takes its
    /// media-class default ([`crate::store::default_small_record_lanes`]).
    #[must_use]
    pub fn with_small_record_lanes(mut self, n: u8) -> Self {
        self.small_record_lanes = Some(n);
        self
    }

    /// Storage's `[metadata] large_record_lanes`: every store this lifecycle opens spreads large-record batches over
    /// `n` lanes per key ([`XfsStore::with_large_record_lanes`]). Without it each store keeps one.
    #[must_use]
    pub fn with_large_record_lanes(mut self, n: u8) -> Self {
        self.large_record_lanes = Some(n);
        self
    }

    /// The large-record lanes per key every store this lifecycle opens is given: the configured count, else 1.
    #[must_use]
    pub fn large_record_lanes(&self) -> u8 {
        self.large_record_lanes.unwrap_or(1)
    }

    /// Test hook: back to the media-class default (the test lifecycle starts at one lane).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_media_default_lanes(mut self) -> Self {
        self.small_record_lanes = None;
        self
    }

    /// PILOT (XO, 6 Nov 2026; the Captain's q15 fallback, no XFS device on the goal-1 bed): a lifecycle whose pools
    /// are plain directories. `open` skips three checks and keeps the rest:
    /// - step 2's mountinfo match (a plain directory is not a mount);
    /// - step 3's XFS type check;
    /// - step 5's udev fs UUID, which is taken from the registration (the bed's `pools[]` row) instead.
    ///
    /// Steps 1 and 4 (no symlinks, `nv-stx` beneath the same mount), `POOL.desc` with every other §3.4 check, the
    /// development-only qualification, `LOCK` and the store are unchanged, and a production descriptor is refused.
    /// Built only with the `bed-plain-dir` feature, which only nv-stx-storage's `bed-config-source` enables.
    #[cfg(feature = "bed-plain-dir")]
    pub fn bed_plain_dir(cfg: XfsLifecycleConfig) -> Self {
        Self {
            plain_dir: true,
            ..Self::new(cfg)
        }
    }

    #[cfg(test)]
    pub(crate) fn with_facts(cfg: XfsLifecycleConfig, facts: Box<dyn MountFacts>) -> Self {
        Self {
            cfg,
            facts,
            plain_dir: false,
            small_record_lanes: Some(1),
            large_record_lanes: None,
            data_io: DataIo::default(),
        }
    }

    fn open_blocking(&self, mount_ref: &Path, reg: &PoolRegistration) -> Result<OpenPool, PfError> {
        use IdentityMismatch as M;
        // the store stamps this node into every segment header, so a zero registration node never reaches a write
        let node = NodeId::from_bytes(reg.node_id).map_err(|_| refuse(M::Node))?;
        // 1. the mount, by its configured path; O_DIRECTORY refuses a symlink that O_NOFOLLOW left as the link itself
        let mount = rustix::fs::open(
            mount_ref,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| refuse(M::MountMismatch))?;
        let plain = self.plain_dir;
        // 2. the mountinfo entry the fd is on, which must be the mount mount_ref names
        let mount_ref_mount_id = self.facts.mount_id(mount.as_fd())?;
        // PILOT (bed_plain_dir): a plain directory is not a mount, so it has no entry of its own
        let entry = if plain {
            None
        } else {
            let entry = entry_for(
                &read_mountinfo(&self.cfg.host.mountinfo)?,
                mount_ref_mount_id,
            )?;
            // SEAM-04 INV-PF-10: a stacked, moved or missing mount refuses; mount_ref is only a reference
            if Path::new(&entry.mount_point) != mount_ref {
                return Err(refuse(M::MountMismatch));
            }
            let st = fstat(&mount).map_err(|_| io_err(OpenIoError::Fstat))?;
            if (major(st.st_dev), minor(st.st_dev)) != entry.dev {
                return Err(refuse(M::MountMismatch));
            }
            Some(entry)
        };
        // 3. the filesystem type; PILOT (bed_plain_dir): a plain directory on any filesystem stands in for XFS
        let statfs_type = if plain {
            crate::pool_identity::XFS_SUPER_MAGIC
        } else {
            self.facts.statfs_type(mount.as_fd())?
        };
        // 4. the pool root, kept for the pool's lifetime
        let pool_root = match openat2(
            &mount,
            POOL_ROOT,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            BENEATH,
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Err(refuse(M::DescriptorAbsent)),
            Err(_) => return Err(refuse(M::PoolRootUnusable)),
        };
        let pool_root_mount_id = self.facts.mount_id(pool_root.as_fd())?;
        // 5. the fs UUID, udev's for the entry's device and never guessed; PILOT (bed_plain_dir): the registration's,
        // so the check below still binds POOL.desc to the bed's pools[] row
        let fs_uuid = match &entry {
            Some(entry) => {
                udev_fs_uuid(entry, &self.cfg.host.udev_data)?
                    .ok_or(refuse(M::FsUuid))?
                    .uuid
            }
            None => reg.fs_uuid,
        };
        // 6.-7. the descriptor beneath the kept pool root, then every §3.4 check
        let image = read_descriptor_at(pool_root.as_fd(), "POOL.desc")?;
        let d = verify_pool_identity(
            reg,
            &ObservedPool {
                statfs_type,
                pool_root_mount_id,
                mount_ref_mount_id,
                fs_uuid,
                descriptor: image.as_deref(),
            },
        )?;
        // SEAM-04 INV-PF-42: an attachment that could not be classified may be host-exported, so it admits no production
        if reg.attachment == Attachment::Unknown && d.qualification == Qualification::Production {
            return Err(refuse(M::HostExportedProduction));
        }
        // PILOT (bed_plain_dir): a plain-directory pool is development-only, whatever its attachment says
        if plain && d.qualification == Qualification::Production {
            return Err(refuse(M::HostExportedProduction));
        }
        // 8. the first write
        let lock = take_lock(pool_root.as_fd())?;
        // kept beside the store's for `OpenPool::create_allocation`
        let alloc_root = pool_root
            .try_clone()
            .map_err(|_| io_err(OpenIoError::Dup))?;
        // 9. the store, with the verified descriptor's values
        let store = XfsStore::new(
            pool_root,
            XfsStoreConfig {
                node,
                pool_id: d.pool_id,
                flush_profile: d.flush_profile,
                qualification: d.qualification,
                provider_digest: self.cfg.provider_digest,
                record_alignment: d.record_alignment,
                check_block_size: d.check_block_size,
                target_size_bytes: self.cfg.target_size_bytes,
                first_segment_generation: self.cfg.first_segment_generation,
            },
            Arc::clone(&self.cfg.ids),
            Arc::clone(&self.cfg.repr),
        )
        .with_small_record_lanes(
            self.small_record_lanes
                .unwrap_or_else(|| crate::store::default_small_record_lanes(d.media_class)),
        )
        .with_large_record_lanes(self.large_record_lanes())
        // segment recycling (XO format approval, 10 Nov 2026): every pool this lifecycle opens reuses dead segments
        .with_segment_recycling(true)
        .with_data_io(self.data_io);
        // OD-PF-16 (SEAM-04 §3.7): rolled lanes and lanes idle for 60 s are sealed off the PUT path
        let store = Arc::new(store);
        let sealer =
            XfsStore::spawn_sealer(&store, crate::store::SEAL_SWEEP, crate::store::SEAL_IDLE)?;
        Ok(OpenPool {
            store,
            _sealer: sealer,
            _lock: lock,
            pool_root: alloc_root,
            descriptor: d,
        })
    }
}

/// The one mountinfo entry with `mount_id`; none (the fd is on a mount the table does not list) refuses.
fn entry_for(mounts: &[MountEntry], mount_id: u64) -> Result<MountEntry, NvStxError> {
    let mut it = mounts.iter().filter(|m| m.mount_id == mount_id);
    match (it.next(), it.next()) {
        (Some(m), None) => Ok(m.clone()),
        _ => Err(refuse(IdentityMismatch::MountMismatch)),
    }
}

/// Opens or creates `LOCK` beneath the pool root and holds it exclusively.
fn take_lock(pool_root: BorrowedFd<'_>) -> Result<OwnedFd, NvStxError> {
    // SEAM-04 INV-PF-36: one owner per pool; the LOCK fd is close-on-exec, so no spawned worker inherits the flock
    // (NOCTTY and NONBLOCK: a node planted as LOCK is never made the controlling terminal and never blocks the open,
    // and the regular-file check below then refuses it)
    let lock = match openat2(
        pool_root,
        LOCK,
        OFlags::RDWR
            | OFlags::CREATE
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | OFlags::NOCTTY
            | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
        BENEATH,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::ISDIR | rustix::io::Errno::LOOP) => {
            return Err(refuse(IdentityMismatch::LockNotRegular));
        }
        Err(_) => return Err(io_err(OpenIoError::LockOpen)),
    };
    let st = fstat(&lock).map_err(|_| io_err(OpenIoError::Fstat))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(refuse(IdentityMismatch::LockNotRegular));
    }
    match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(lock),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(refuse(IdentityMismatch::LockHeld)),
        Err(_) => Err(io_err(OpenIoError::Flock)),
    }
}

impl PoolLifecycle for XfsLifecycle {
    type Pool = OpenPool;

    async fn open(&self, mount_ref: &Path, reg: &PoolRegistration) -> Result<OpenPool, PfError> {
        self.open_blocking(mount_ref, reg)
    }
}

/// An opened pool: the store, its sealer (OD-PF-16), and the `LOCK` fd whose `flock` is released when this is dropped.
/// Fields drop in order: the sealer is stopped and joined before the lock is released.
pub struct OpenPool {
    store: Arc<XfsStore>,
    _sealer: crate::store::Sealer,
    _lock: OwnedFd,
    /// The verified pool root (`O_PATH`), a second descriptor of the store's, for `create_allocation`.
    pool_root: OwnedFd,
    /// The `POOL.desc` the open verified.
    descriptor: nv_stx_format::desc::PoolDescriptorV1,
}

impl OpenPool {
    pub fn store(&self) -> &XfsStore {
        &self.store
    }

    /// The `POOL.desc` this pool was opened with, as verified by the §3.4 checks.
    pub fn descriptor(&self) -> &nv_stx_format::desc::PoolDescriptorV1 {
        &self.descriptor
    }

    /// The `create_allocation` of §3.21 (q192 G5 PR1): creates one allocation on this pool, whose `LOCK` this process
    /// holds. `a/<aa>/<hex>/` is created 0700 (and `a/`, `a/<aa>/` and `t/` when absent; existing ones must be 0700
    /// and the caller's), then `ALLOC.desc` (active, this pool's ID, [`crate::adopt::RESERVED_TO`]) is published by
    /// the §3.5 protocol and read back. An existing allocation directory refuses before any write; an interrupted
    /// call's leftovers are refused on the next and never cleaned. Blocking I/O.
    ///
    /// # Errors
    /// A [`crate::adopt::Refusal`] (`Exists`, `RequestInvalid`, `EncodeFailed`, `WriteFailed`, `ReadBackFailed`, the
    /// ownership kinds); `NvStxError::from` maps it to a registered `PF_*` code.
    pub fn create_allocation(
        &self,
        req: &crate::adopt::AllocationRequest,
    ) -> Result<nv_stx_format::desc::AllocationDescriptorV1, crate::adopt::Refusal> {
        self.create_allocation_traced(req, crate::adopt::card_proc_ids, &mut |_, _| false)
            .0
    }

    pub(crate) fn create_allocation_traced(
        &self,
        req: &crate::adopt::AllocationRequest,
        proc_ids: crate::adopt::ProcView,
        stop: &mut dyn FnMut(usize, &crate::adopt::Op) -> bool,
    ) -> (
        Result<nv_stx_format::desc::AllocationDescriptorV1, crate::adopt::Refusal>,
        Vec<crate::adopt::Op>,
    ) {
        crate::adopt::create_allocation_at(
            self.pool_root.as_fd(),
            &self.descriptor,
            req,
            proc_ids,
            stop,
        )
    }

    #[cfg(test)]
    pub(crate) fn lock_fd(&self) -> BorrowedFd<'_> {
        self._lock.as_fd()
    }
}

impl EncodedStore for OpenPool {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.store.write_records(scope, batch).await
    }

    // S6.27: forwarded, so the open pool writes a payload in parts from its parts (the default would join them)
    async fn write_records_gathered(
        &self,
        scope: &StoreScope,
        batch: nv_stx_encoded_store::store::GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.store.write_records_gathered(scope, batch).await
    }

    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.store.read_record(scope, req, buf).await
    }

    // forwarded: the trait's default would make the open pool's GET reads take the full store pass
    async fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.store.read_record_for_seal(scope, req, buf).await
    }

    async fn release_stream(
        &self,
        scope: &StoreScope,
        stream: nv_stx_types::id::StagingLeaseId,
        reclaim: &[nv_stx_encoded_store::store::SegmentRef],
    ) -> Result<(), PfError> {
        self.store.release_stream(scope, stream, reclaim).await
    }

    // WP-D0-13 task 6: forwarded like the others; the trait's defaults (an empty scan, a refused reclaim) would make
    // the open pool reclaim nothing (found on the bed: every sweep scanned 0 segments)
    async fn scan_segments(
        &self,
        scope: &StoreScope,
    ) -> Result<Vec<nv_stx_encoded_store::store::ScannedSegment>, PfError> {
        self.store.scan_segments(scope).await
    }

    async fn reclaim_dead_segment(
        &self,
        scope: &StoreScope,
        segment: nv_stx_encoded_store::store::SegmentRef,
        dead: &[nv_stx_types::id::RecordId],
    ) -> Result<(), PfError> {
        self.store.reclaim_dead_segment(scope, segment, dead).await
    }

    // S4.3: forwarded, or the trait's default would refuse every relocation on an open pool
    async fn relocate(
        &self,
        scope: &StoreScope,
        plan: &nv_stx_encoded_store::store::RelocationPlan,
    ) -> Result<Vec<nv_stx_encoded_store::store::RelocatedRecord>, PfError> {
        self.store.relocate(scope, plan).await
    }

    // S4.12b R1-S: forwarded, or the trait's default would refuse every repair on an open pool
    async fn rewrite_record(
        &self,
        scope: &StoreScope,
        rec: nv_stx_encoded_store::store::RewriteRecord<'_>,
    ) -> Result<nv_stx_encoded_store::store::RelocatedRecord, PfError> {
        self.store.rewrite_record(scope, rec).await
    }
}

/// Why a configured pool row is not opened (§8a). `as_str` is the name in the refusal log line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentRefusal {
    /// No discovery record has this mount: no mountinfo entry, or no XFS candidate at this mount.
    MountAbsent,
    /// More than one discovery record has this mount.
    MountAmbiguous,
    /// Discovery excluded the device (INV-PF-44).
    Excluded,
    /// The observed attachment class is known and differs from the row's.
    AttachmentDiffers,
}

impl AttachmentRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MountAbsent => "mount-absent",
            Self::MountAmbiguous => "mount-ambiguous",
            Self::Excluded => "excluded",
            Self::AttachmentDiffers => "attachment-differs",
        }
    }
}

/// A row that opens, with a warning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentWarn {
    /// Discovery could not classify the attachment; the pool opens only through the full §3.4 check and step 7b.
    AttachmentUnknown,
}

impl AttachmentWarn {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AttachmentUnknown => "attachment-unknown",
        }
    }
}

/// The §8a class check of one configured row against discovery, before `open`. `records` is one successful
/// `discover_host` pass (a failed pass is the caller's `discovery-failed`, never this function's). The returned
/// `Attachment` is the observed one, which `PoolRegistration.attachment` carries.
pub fn check_attachment(
    row: AttachmentClass,
    mount_ref: &Path,
    records: &[StorageDiscovery],
) -> Result<(Attachment, Option<AttachmentWarn>), AttachmentRefusal> {
    let mut it = records
        .iter()
        .filter(|r| Path::new(&r.mount_ref) == mount_ref);
    let rec = match (it.next(), it.next()) {
        (None, _) => return Err(AttachmentRefusal::MountAbsent),
        (Some(_), Some(_)) => return Err(AttachmentRefusal::MountAmbiguous),
        (Some(r), None) => r,
    };
    // SEAM-04 INV-PF-44: an excluded device (OS disk, another owner) is never opened as a pool
    if rec.excluded.is_some() {
        return Err(AttachmentRefusal::Excluded);
    }
    match rec.attachment.class() {
        AttachmentClass::Unknown => Ok((rec.attachment, Some(AttachmentWarn::AttachmentUnknown))),
        c if c == row => Ok((rec.attachment, None)),
        _ => Err(AttachmentRefusal::AttachmentDiffers),
    }
}

#[cfg(test)]
mod tests;
