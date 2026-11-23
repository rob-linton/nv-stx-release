//! Pool adoption on an already-mounted XFS (SEAM-04 §3.2 adopt row, §3.4-§3.6) and allocation creation on an
//! adopted pool (§3.21 `create_allocation`). q192 G5 PR1 moved this code out of `examples/bed-pool-init`, which now
//! calls it; the bytes written, the order of every operation and every refusal are unchanged.
//!
//! [`adopt`] gathers, decides, then writes `nv-stx/`, the `ALLOC.desc` files and `POOL.desc`:
//! - Every check runs before the first write. The first write is `mkdir nv-stx` (or `LOCK` when an empty `nv-stx/`
//!   already exists).
//! - Each descriptor is published by the §3.5 update protocol: a fresh file in `t/` (`O_EXCL`), a full write,
//!   `fdatasync`, `renameat2(RENAME_NOREPLACE)` to its final name, `fsync` of the destination directory, `fsync` of
//!   `t/`.
//! - `POOL.desc` is written last: until it exists, discovery reports no descriptor and the pre-write identity check
//!   refuses the pool, so an interrupted run never leaves a pool that opens with allocations missing.
//! - Nothing is ever unlinked, truncated or chmod-ed: an interrupted run is refused on the next attempt and the
//!   operator cleans up (§3.5 "the operator decides"; INV-PF-22). Entries beside `nv-stx/` are never touched; only
//!   [`adopt_managed`] lists them, to refuse.
//!
//! [`adopt_managed`] is the management route's entry (q192 G5 PR2): the same gather and writes, stricter before the
//! first write (the mount root holds only `nv-stx/`, an absent `nv-stx/` is creatable), and a matching `POOL.desc` of
//! this node answered as [`Adoption::AlreadyAdopted`] with nothing written.
//!
//! The caller supplies every identity: the cluster, node and pool IDs (the pool ID random, §3.5), the fs UUID it read
//! from the superblock (compared here with udev's `ID_FS_UUID`, so it must not be copied from udev), the device
//! identity, the provisioning policy ID and, per allocation, its random ID and `granted_by_capability`. The pool is
//! development-only with the development flush profile (INV-PF-42): no qualified flush profile exists yet.
//!
//! [`crate::lifecycle::OpenPool::create_allocation`] adds one allocation to a pool this process has open (and so
//! holds `LOCK` for), with the same directory and §3.5 publication steps.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use nv_stx_encoded_store::pool::{Attachment, AttachmentClass, DescriptorPresence, MediaClass};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, ClonePolicy, FlushProfile, IMAGE_LEN,
    PoolDescriptorV1, Qualification, decode_allocation_descriptor, decode_pool_descriptor,
    encode_allocation_descriptor, encode_pool_descriptor,
};
use nv_stx_format::record::DecodeOptions;
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_types::id::{AllocationId, ClusterId, NamespaceId, NodeId, PoolId, TenantId};
use rustix::fs::{
    Access, AtFlags, Dir, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, StatxFlags,
    accessat, flock, fstat, fsync, major, minor, mkdirat, openat2, renameat_with, statx,
};
use rustix::io::Errno;

use crate::discovery::{HostRoots, MountEntry, discover_host, is_candidate, read_mountinfo};
use crate::lane::allocation_dir;
use crate::pool_identity::{ObservedPool, PoolRegistration, XFS_SUPER_MAGIC, verify_pool_identity};
use crate::probe::{POOL_ROOT, udev_fs_uuid};

/// §3.5 defaults for a new pool (`record_alignment`, `check_block_size`; plan §7 Q5).
pub const RECORD_ALIGNMENT: u32 = 4096;
pub const CHECK_BLOCK_SIZE: u32 = 65536;
/// The segment generations reserved up front per allocation: 64 reservation blocks of 1024 (§3.6). One block capped a
/// bed pool at about 1 TiB of 1 GiB segments, less (each cancelled PUT burns segments; nothing reclaims yet), which
/// one T1-37 Tier 1 PUT tier can exceed (XO GO, 6 November 2026). With 64 blocks the drive is the bound.
pub const RESERVED_TO: u64 = 64 * 1024;
/// The temporary-file directory under the pool root (§3.4).
const TMP_DIR: &str = "t";
const LOCK: &str = "LOCK";

/// Why adoption or allocation creation refused. Each kind has a stable name ([`RefusalKind::as_str`]) that bed
/// tooling parses from `bed-pool-init`'s stderr; the tree is unchanged for every kind raised before the first write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalKind {
    UidUnreadable,
    RootRefused,
    UidUnmapped,
    UmaskRefused,
    DiscoveryFailed,
    MountAbsent,
    MountAmbiguous,
    Excluded,
    DescriptorPresent,
    AttachmentDiffers,
    MountUnreadable,
    MountChanged,
    MountIdDiffers,
    NotXfs,
    FsUuidUnobserved,
    FsUuidDiffers,
    PoolRootNotADirectory,
    PoolRootUnreadable,
    PoolRootOwner,
    PoolRootMode,
    PoolRootNotEmpty,
    /// The caller's random source failed, or the IDs it drew are unusable (bed-pool-init's draw).
    RandomFailed,
    /// The request names one allocation ID twice, or an allocation generation of 0.
    RequestInvalid,
    EncodeFailed,
    WriteFailed,
    LockBusy,
    Exists,
    ReadBackFailed,
    /// The test hook ended the run (never raised outside this crate's tests).
    Stopped,
    /// [`adopt_managed`] only: a `POOL.desc` of another cluster, node or filesystem, or one that does not verify.
    DescriptorForeign,
    /// [`adopt_managed`] only: the mount root holds an entry other than `nv-stx/` (hidden entries count).
    MountRootNotEmpty,
    /// [`adopt_managed`] only: `nv-stx/` is absent and the caller cannot create it in the mount root.
    MountRootNotWritable,
    /// [`adopt_managed`] only: a matching `POOL.desc` whose allocation tree holds a missing or unverifiable
    /// `ALLOC.desc` (never repaired).
    AllocationInvalid,
}

impl RefusalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UidUnreadable => "uid-unreadable",
            Self::RootRefused => "root-refused",
            Self::UidUnmapped => "uid-unmapped",
            Self::UmaskRefused => "umask-refused",
            Self::DiscoveryFailed => "discovery-failed",
            Self::MountAbsent => "mount-absent",
            Self::MountAmbiguous => "mount-ambiguous",
            Self::Excluded => "excluded",
            Self::DescriptorPresent => "descriptor-present",
            Self::AttachmentDiffers => "attachment-differs",
            Self::MountUnreadable => "mount-unreadable",
            Self::MountChanged => "mount-changed",
            Self::MountIdDiffers => "mount-id-differs",
            Self::NotXfs => "not-xfs",
            Self::FsUuidUnobserved => "fs-uuid-unobserved",
            Self::FsUuidDiffers => "fs-uuid-differs",
            Self::PoolRootNotADirectory => "pool-root-not-a-directory",
            Self::PoolRootUnreadable => "pool-root-unreadable",
            Self::PoolRootOwner => "pool-root-owner",
            Self::PoolRootMode => "pool-root-mode",
            Self::PoolRootNotEmpty => "pool-root-not-empty",
            Self::RandomFailed => "random-failed",
            Self::RequestInvalid => "request-invalid",
            Self::EncodeFailed => "encode-failed",
            Self::WriteFailed => "write-failed",
            Self::LockBusy => "lock-busy",
            Self::Exists => "exists",
            Self::ReadBackFailed => "read-back-failed",
            Self::Stopped => "stopped",
            Self::DescriptorForeign => "descriptor-foreign",
            Self::MountRootNotEmpty => "mount-root-not-empty",
            Self::MountRootNotWritable => "mount-root-not-writable",
            Self::AllocationInvalid => "allocation-invalid",
        }
    }

    /// The registered SEAM-20 code the management route answers for this refusal (q192 G5 PR2): each check of the
    /// request against the host is a `PF_ADOPT_*` code of kind `validation_failed` (422); a failure of the host or of
    /// this process keeps [`RefusalKind::code`]'s `PF_IO` or `PF_POOL_UNAVAILABLE`.
    pub fn route_code(self) -> nv_stx_errors::ErrorCode {
        match self {
            Self::MountAbsent
            | Self::MountAmbiguous
            | Self::MountChanged
            | Self::MountIdDiffers => pf::PF_ADOPT_MOUNT_REFUSED,
            Self::NotXfs => pf::PF_ADOPT_NOT_XFS,
            Self::FsUuidDiffers => pf::PF_ADOPT_FS_UUID_MISMATCH,
            Self::FsUuidUnobserved => pf::PF_ADOPT_FS_UUID_UNOBSERVED,
            Self::Excluded | Self::AttachmentDiffers => pf::PF_ADOPT_DEVICE_EXCLUDED,
            Self::PoolRootNotADirectory
            | Self::PoolRootOwner
            | Self::PoolRootMode
            | Self::PoolRootNotEmpty => pf::PF_ADOPT_POOL_ROOT_REFUSED,
            Self::MountRootNotEmpty => pf::PF_ADOPT_MOUNT_ROOT_NOT_EMPTY,
            Self::MountRootNotWritable => pf::PF_ADOPT_MOUNT_ROOT_NOT_WRITABLE,
            Self::DescriptorPresent | Self::DescriptorForeign => pf::PF_ADOPT_DESCRIPTOR_FOREIGN,
            Self::AllocationInvalid => pf::PF_ADOPT_ALLOCATION_INVALID,
            other => other.code(),
        }
    }

    /// The registered SEAM-20 code a refusal maps to: an I/O or random-source failure is `PF_IO`, every other refusal
    /// `PF_POOL_UNAVAILABLE` (the codes `PoolLifecycle::open` uses).
    fn code(self) -> nv_stx_errors::ErrorCode {
        match self {
            Self::UidUnreadable
            | Self::DiscoveryFailed
            | Self::MountUnreadable
            | Self::PoolRootUnreadable
            | Self::RandomFailed
            | Self::WriteFailed
            | Self::ReadBackFailed => pf::PF_IO,
            _ => pf::PF_POOL_UNAVAILABLE,
        }
    }
}

/// A refusal: its kind and a detail for the operator (it may name the mount path).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub detail: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.detail)
    }
}

impl std::error::Error for Refusal {}

impl From<Refusal> for NvStxError {
    /// The refusal travels only as the never-rendered source (SEAM-20 INV-ERR-05): its detail may name a path.
    fn from(r: Refusal) -> Self {
        NvStxError::builder(r.kind.code()).source(r).build()
    }
}

pub(crate) fn refuse(kind: RefusalKind, detail: impl Into<String>) -> Refusal {
    Refusal {
        kind,
        detail: detail.into(),
    }
}

/// The process view the ownership rules need: the effective and overflow uids, and the umask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcIds {
    pub(crate) ids: ProcessIds,
    pub(crate) umask: u32,
}

/// A reader of [`ProcIds`]: [`card_proc_ids`] outside this crate's tests.
pub(crate) type ProcView = fn() -> Result<ProcIds, String>;

/// The real view, from the one reader (`nv_stx_net::proc_ids`; bed-pool-init read `/proc/self/status` itself until
/// the code moved into the library).
pub(crate) fn card_proc_ids() -> Result<ProcIds, String> {
    // SEAM-13 INV-ID-58: the uids come from the one reader, and an unreadable or malformed source refuses
    let ids = proc_ids::current().map_err(|e| e.to_string())?;
    let umask = proc_ids::current_umask().map_err(|e| e.to_string())?;
    Ok(ProcIds { ids, umask })
}

/// The real `fstatfs` type.
pub(crate) fn card_statfs_type(fd: BorrowedFd<'_>) -> Option<u64> {
    let s = rustix::fs::fstatfs(fd).ok()?;
    u64::try_from(s.f_type).ok()
}

/// What adoption reads from the host. Outside this crate's tests the statfs and `/proc` readers are always the
/// kernel's (no caller can override an oracle on a real host); only the roots of mountinfo, sysfs and udev are chosen.
pub struct HostView {
    pub(crate) roots: HostRoots,
    pub(crate) statfs_type: fn(BorrowedFd<'_>) -> Option<u64>,
    pub(crate) proc_ids: ProcView,
}

impl HostView {
    /// The card's `/proc`, `/sys` and udev database.
    pub fn card() -> Self {
        Self::new(HostRoots::card())
    }

    /// The kernel's statfs and `/proc` readers over `roots`.
    pub fn new(roots: HostRoots) -> Self {
        HostView {
            roots,
            statfs_type: card_statfs_type,
            proc_ids: card_proc_ids,
        }
    }
}

/// One allocation to create (§3.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocationRequest {
    /// Random, from the OS CSPRNG (INV-PF-34); never derived from content or names.
    pub allocation: AllocationId,
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    /// At least 1.
    pub generation: u64,
    /// The §3.6 audit link to the capability that granted the allocation (non-zero).
    pub granted_by_capability: [u8; 16],
}

/// What to adopt (§3.2 adopt row): one mounted XFS and its first allocations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdoptRequest {
    /// The mount point, a configuration reference (INV-PF-10), never an identity: absolute and normalized.
    pub mount: String,
    pub cluster: ClusterId,
    pub node: NodeId,
    /// Random at adoption (§3.5).
    pub pool: PoolId,
    /// The fs UUID from the superblock (`blkid -p`, `xfs_admin -u`, the helper's read), checked against udev's.
    pub fs_uuid: [u8; 16],
    /// The attachment class the caller expects; a known different observed class refuses, `unknown` warns.
    /// [`adopt_managed`] does not read it: the route names no class, so the observed one is recorded (an excluded
    /// device still refuses).
    pub attachment: AttachmentClass,
    /// §3.5 `device_identity_kind` (0 exactly when `device_identity` is empty; no kind is registered yet).
    pub device_identity_kind: u16,
    pub device_identity: Vec<u8>,
    /// The policy that adopted the pool (§3.5).
    pub provisioning_policy_id: [u8; 16],
    /// Created before `POOL.desc`, in order.
    pub allocations: Vec<AllocationRequest>,
}

/// The outcome of a complete adoption.
#[derive(Clone, Debug)]
pub struct AdoptOutcome {
    /// `POOL.desc` as read back and verified.
    pub pool: PoolDescriptorV1,
    /// Each `ALLOC.desc` as written, in request order.
    pub allocations: Vec<AllocationDescriptorV1>,
    pub media: MediaClass,
    /// The attachment discovery observed.
    pub attachment: Attachment,
    /// `attachment-unknown` (and `plain-dir` for a bed plain-directory pool).
    pub warnings: Vec<&'static str>,
}

/// Adopts the XFS mounted at `req.mount`: every check, then `nv-stx/`, `LOCK`, `t/`, the allocation directories,
/// each `ALLOC.desc` and `POOL.desc` last, then a read-back through the pre-write identity check. `LOCK` is released
/// on return. Blocking I/O.
///
/// # Errors
/// A [`Refusal`]; every kind raised before the first write leaves the tree unchanged.
pub fn adopt(req: &AdoptRequest, host: &HostView) -> Result<AdoptOutcome, Refusal> {
    run(req, host, false, &mut |_, _| false).0
}

/// What [`adopt_managed`] decided.
#[derive(Clone, Debug)]
pub enum Adoption {
    /// A new pool: every check passed, then the descriptors were written and read back.
    Adopted(AdoptOutcome),
    /// The mount already holds this node's pool on this filesystem; nothing was written. Its `POOL.desc` decodes and
    /// verifies, names the request's cluster and node, and its fs UUID equals the request's and udev's for the device
    /// behind the mount root's `st_dev`; `nv-stx/a/` exists and every allocation directory holds an `ALLOC.desc` that
    /// verifies against it. (q192 G5 PR3 part B) It also carries the attachment discovery observed now and the
    /// descriptor's `pool_generation`, so the caller can register the pool (a Pool `0x08` record) as it is.
    AlreadyAdopted {
        pool_id: PoolId,
        fs_uuid: [u8; 16],
        attachment: Attachment,
        pool_generation: u64,
    },
}

/// The management route's adoption (q192 G5 PR2; SEAM-04 §3.2 adopt row): [`adopt`]'s checks and writes, stricter
/// before the first write, and an existing pool of this node answered instead of refused:
/// - the mount root, listed from a duplicate of the gathered root descriptor (never by path), holds nothing but
///   `nv-stx/`; a hidden entry counts;
/// - an absent `nv-stx/` must be creatable by the caller in the mount root (never chmod-ed or chown-ed; the operator
///   pre-creates it, owned by storage, 0700, otherwise);
/// - a `POOL.desc` that matches (see [`Adoption::AlreadyAdopted`]) is the existing pool; any other is refused, and so
///   is a matching one with a missing or unverifiable `ALLOC.desc` (never repaired);
/// - the request names no attachment class (the observed one is recorded) and no allocation;
/// - the pool ID is `draw`n once, only after every check passed and before the first write: an existing pool answers
///   its recorded ID and a refusal draws nothing (nv-stx's SEAM-01/02 ruling of 24 November 2026, condition 2).
///
/// Never the bed's plain-directory path. Blocking I/O; the caller serialises adoptions of one mount.
///
/// # Errors
/// A [`Refusal`]; every kind raised before the first write leaves the tree unchanged, and [`RefusalKind::route_code`]
/// is its registered code. A refusal of `draw` is returned as it is, nothing written.
pub fn adopt_managed(
    req: &ManagedAdoptRequest,
    host: &HostView,
    draw: &mut dyn FnMut() -> Result<PoolId, Refusal>,
) -> Result<Adoption, Refusal> {
    run_managed(req, host, draw, &mut |_, _| false).0
}

/// What the management route adopts: one mounted XFS, with no pool ID (drawn by [`adopt_managed`]'s `draw`), no
/// attachment class and no allocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedAdoptRequest {
    /// The mount point, canonical (the caller resolved it), never an identity.
    pub mount: String,
    pub cluster: ClusterId,
    pub node: NodeId,
    /// The fs UUID the request names, checked against udev's for the device behind the mount root.
    pub fs_uuid: [u8; 16],
    /// §3.5 `device_identity_kind` (0 exactly when `device_identity` is empty).
    pub device_identity_kind: u16,
    pub device_identity: Vec<u8>,
    /// The policy that adopted the pool (§3.5).
    pub provisioning_policy_id: [u8; 16],
}

impl ManagedAdoptRequest {
    fn target(&self) -> Target<'_> {
        Target {
            mount: &self.mount,
            cluster: self.cluster,
            node: self.node,
            fs_uuid: self.fs_uuid,
            attachment: AttachmentClass::Unknown,
        }
    }

    /// The bed-shaped request for the drawn `pool`: no allocation, attachment unknown (unread by the managed gather).
    fn adopt_request(&self, pool: PoolId) -> AdoptRequest {
        AdoptRequest {
            mount: self.mount.clone(),
            cluster: self.cluster,
            node: self.node,
            pool,
            fs_uuid: self.fs_uuid,
            attachment: AttachmentClass::Unknown,
            device_identity_kind: self.device_identity_kind,
            device_identity: self.device_identity.clone(),
            provisioning_policy_id: self.provisioning_policy_id,
            allocations: Vec::new(),
        }
    }
}

/// What [`gather`] reads of a request: never the pool ID or the allocations.
pub(crate) struct Target<'a> {
    mount: &'a str,
    cluster: ClusterId,
    node: NodeId,
    fs_uuid: [u8; 16],
    attachment: AttachmentClass,
}

impl AdoptRequest {
    fn target(&self) -> Target<'_> {
        Target {
            mount: &self.mount,
            cluster: self.cluster,
            node: self.node,
            fs_uuid: self.fs_uuid,
            attachment: self.attachment,
        }
    }
}

/// PILOT (XO, 6 Nov 2026; the Captain's q15 fallback): [`adopt`] on the bed's plain directory, which has no discovery
/// record, mountinfo entry, XFS type or udev fs UUID, so those checks are skipped:
/// - the attachment is observed `unknown` (a warning), and the media class is recorded as the bed host's NVMe root;
/// - the fs UUID is the request's, which the bed's `pools[]` row repeats and `XfsLifecycle::bed_plain_dir`'s open
///   checks;
/// - the fd's own device and mount ID stand in for the mountinfo entry.
///
/// The ownership checks and the pool-root check (absent, or empty, 0700 and the caller's) are unchanged, and the pool
/// is development-only. Built only with the `bed-plain-dir` feature.
///
/// # Errors
/// As [`adopt`].
#[cfg(feature = "bed-plain-dir")]
pub fn adopt_bed_plain_dir(req: &AdoptRequest, host: &HostView) -> Result<AdoptOutcome, Refusal> {
    run(req, host, true, &mut |_, _| false).0
}

/// The descriptor values (plan task 3). Every field has one source: the request, the §3.5/§3.6 constants or
/// discovery's media class.
pub(crate) fn plan(
    req: &AdoptRequest,
    media: MediaClass,
) -> Result<(PoolDescriptorV1, Vec<AllocationDescriptorV1>), Refusal> {
    let mut seen = BTreeSet::new();
    for a in &req.allocations {
        if !seen.insert(*a.allocation.as_bytes()) {
            return Err(refuse(
                RefusalKind::RequestInvalid,
                "the same allocation ID twice",
            ));
        }
    }
    let pool = PoolDescriptorV1 {
        optional_features: 0,
        cluster_id: *req.cluster.as_bytes(),
        node_id: *req.node.as_bytes(),
        pool_id: *req.pool.as_bytes(),
        fs_uuid: req.fs_uuid,
        media_class: media,
        // SEAM-04 INV-PF-42: an adopted pool is development-only with the development flush profile, never production
        qualification: Qualification::DevelopmentOnly,
        record_alignment: RECORD_ALIGNMENT,
        check_block_size: CHECK_BLOCK_SIZE,
        flush_profile: FlushProfile::DevelopmentUnqualified,
        // SEAM-04 INV-PF-08 OD-PF-10: the code ban always holds; the mkfs reflink state is not observed, so 1 is no claim
        clone_policy: ClonePolicy::ReflinkBannedInCode,
        pool_generation: 1,
        device_identity_kind: req.device_identity_kind,
        device_identity: req.device_identity.clone(),
        provisioning_policy_id: req.provisioning_policy_id,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    };
    let allocs = req
        .allocations
        .iter()
        .map(|a| alloc_descriptor(&pool, a))
        .collect::<Result<_, _>>()?;
    Ok((pool, allocs))
}

fn alloc_descriptor(
    pool: &PoolDescriptorV1,
    a: &AllocationRequest,
) -> Result<AllocationDescriptorV1, Refusal> {
    if a.generation == 0 {
        return Err(refuse(
            RefusalKind::RequestInvalid,
            "allocation generation 0",
        ));
    }
    Ok(AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        // SEAM-04 INV-PF-34: allocation IDs are random, never derived from content or names
        allocation_id: *a.allocation.as_bytes(),
        pool_id: pool.pool_id,
        tenant_id: *a.tenant.as_bytes(),
        namespace_id: *a.namespace.as_bytes(),
        allocation_generation: a.generation,
        segment_generation_reserved_to: RESERVED_TO,
        state: AllocationState::Active,
        granted_by_capability: a.granted_by_capability,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
}

fn resolve() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_XDEV
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
}

pub(crate) fn open_dir(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Errno> {
    // SEAM-04 INV-PF-10: every path resolves beneath the verified root, never through a symlink or another mount
    openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    )
}

/// The first entry other than `.` and `..`, if any.
fn first_entry(dir: &OwnedFd) -> Result<Option<String>, Errno> {
    let mut d = Dir::read_from(dir)?;
    while let Some(e) = d.read() {
        let e = e?;
        let name = e.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok(Some(String::from_utf8_lossy(name).into_owned()));
        }
    }
    Ok(None)
}

/// The pre-write rule for an existing `nv-stx/` (plan §7 Q3): owned by the caller and exactly 0700.
pub(crate) fn check_pool_root(owner: u32, mode: u32, euid: u32) -> Result<(), RefusalKind> {
    if owner != euid {
        return Err(RefusalKind::PoolRootOwner);
    }
    if mode & 0o7777 != 0o700 {
        return Err(RefusalKind::PoolRootMode);
    }
    Ok(())
}

/// Ownership can be established: not root, a mapped uid, a umask that keeps the owner bits. Returns the euid.
fn check_ids(view: ProcView) -> Result<u32, Refusal> {
    let ProcIds { ids, umask } = view().map_err(|e| refuse(RefusalKind::UidUnreadable, e))?;
    if ids.euid == 0 {
        return Err(refuse(
            RefusalKind::RootRefused,
            "run as storage's service account, never root",
        ));
    }
    // SEAM-13 INV-ID-58: where the effective uid is the overflow uid, no owner comparison means anything
    if ids.euid == ids.overflow {
        return Err(refuse(
            RefusalKind::UidUnmapped,
            "the effective uid is the overflow uid (unmapped user namespace)",
        ));
    }
    if umask & 0o700 != 0 {
        return Err(refuse(
            RefusalKind::UmaskRefused,
            format!("umask {umask:04o} masks owner bits"),
        ));
    }
    Ok(ids.euid)
}

/// Everything read before the first write.
pub(crate) struct Gathered {
    root: OwnedFd,
    entry: MountEntry,
    /// `Some` when an empty, 0700, caller-owned `nv-stx/` already exists.
    pool_root: Option<OwnedFd>,
    euid: u32,
    media: MediaClass,
    attachment: Attachment,
    statfs_type: u64,
    observed_uuid: [u8; 16],
    warnings: Vec<&'static str>,
}

/// What [`gather`] decided: write a new pool, or answer the existing one ([`adopt_managed`] only).
pub(crate) enum Gate {
    Write(Gathered),
    Existing {
        pool_id: PoolId,
        fs_uuid: [u8; 16],
        attachment: Attachment,
        pool_generation: u64,
    },
}

/// Which entry point gathers: the bed's ([`adopt`], [`adopt_bed_plain_dir`]) or the management route's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Caller {
    Bed { plain: bool },
    Managed,
}

/// Plan task 4: I/O reads, then a decision; nothing is written.
pub(crate) fn gather(req: &Target<'_>, host: &HostView, caller: Caller) -> Result<Gate, Refusal> {
    let managed = caller == Caller::Managed;
    let plain = caller == Caller::Bed { plain: true };
    use RefusalKind as K;
    // (a) ownership can be established: not root, a mapped uid, a umask that keeps the owner bits
    let euid = check_ids(host.proc_ids)?;
    // PILOT (`adopt_bed_plain_dir`): a plain directory has no discovery record, mount, XFS type or udev fs UUID. A
    // build without the bed feature has no plain-directory path at all: every pool must be XFS.
    if plain {
        #[cfg(feature = "bed-plain-dir")]
        return gather_plain(req, euid).map(Gate::Write);
        #[cfg(not(feature = "bed-plain-dir"))]
        return Err(refuse(
            K::NotXfs,
            "a plain directory is a pool only in a bed-plain-dir build",
        ));
    }
    // (b) discovery: one record for the mount, not excluded, no descriptor
    let recs = discover_host(&host.roots, *req.cluster.as_bytes())
        .map_err(|e| refuse(K::DiscoveryFailed, format!("{e}")))?;
    let mine: Vec<_> = recs.iter().filter(|r| r.mount_ref == req.mount).collect();
    let rec = match mine.as_slice() {
        [] => {
            return Err(refuse(
                K::MountAbsent,
                format!("{:?} is not a discovered XFS mount", req.mount),
            ));
        }
        [r] => *r,
        _ => {
            return Err(refuse(
                K::MountAmbiguous,
                format!("{:?} is mounted more than once", req.mount),
            ));
        }
    };
    // SEAM-04 INV-PF-44: an excluded device (root/OS state) is never enrolled
    if rec.excluded.is_some() {
        return Err(refuse(
            K::Excluded,
            format!("{:?} is on an excluded device", req.mount),
        ));
    }
    // SEAM-04 INV-PF-22: an existing descriptor is never overwritten; the route answers this node's own pool instead
    let existing = match rec.descriptor {
        DescriptorPresence::None => None,
        DescriptorPresence::Ours { pool_id, .. } if managed => Some(pool_id),
        DescriptorPresence::Foreign { .. } if managed => {
            return Err(refuse(
                K::DescriptorForeign,
                "a POOL.desc of another cluster",
            ));
        }
        _ => return Err(refuse(K::DescriptorPresent, "a POOL.desc already exists")),
    };
    // (d) the attachment (§8a): a known different class refuses; unknown runs with one warning. The route names no
    // class, so it records the observed one
    let mut warnings = Vec::new();
    match rec.attachment.class() {
        AttachmentClass::Unknown => warnings.push("attachment-unknown"),
        c if !managed && c != req.attachment => {
            return Err(refuse(
                K::AttachmentDiffers,
                format!("observed {:?}, flag {:?}", rec.attachment, req.attachment),
            ));
        }
        _ => {}
    }
    // (e) bind every later check to the fd that is written through (plan §8 M1): one mountinfo entry, then the fd's
    // device, mount ID and filesystem type against it
    let entries = read_mountinfo(&host.roots.mountinfo)
        .map_err(|e| refuse(K::DiscoveryFailed, format!("{e}")))?;
    let same: Vec<&MountEntry> = entries
        .iter()
        .filter(|m| m.mount_point == req.mount)
        .collect();
    let entry = match same.as_slice() {
        [] => return Err(refuse(K::MountAbsent, "the mount left mountinfo")),
        [m] => (*m).clone(),
        _ => {
            return Err(refuse(
                K::MountAmbiguous,
                format!("{:?} is mounted more than once", req.mount),
            ));
        }
    };
    if !is_candidate(&entry) {
        return Err(refuse(
            K::NotXfs,
            "mountinfo: not an xfs mount of its filesystem root",
        ));
    }
    let root = rustix::fs::open(
        Path::new(&req.mount),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| refuse(K::MountUnreadable, format!("{:?}: {e}", req.mount)))?;
    let st = fstat(&root).map_err(|e| refuse(K::MountUnreadable, format!("fstat: {e}")))?;
    // SEAM-04 INV-PF-10: no write until the fs type, the mount identity and the fs UUID are verified
    if (major(st.st_dev), minor(st.st_dev)) != entry.dev {
        return Err(refuse(
            K::MountChanged,
            "the mount root's device differs from mountinfo",
        ));
    }
    let mnt_id = statx(&root, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(K::MountUnreadable, format!("statx: {e}")))?
        .stx_mnt_id;
    if mnt_id != entry.mount_id {
        return Err(refuse(
            K::MountIdDiffers,
            "the mount root's mount ID differs from mountinfo",
        ));
    }
    let statfs_type = (host.statfs_type)(root.as_fd())
        .ok_or_else(|| refuse(K::MountUnreadable, "fstatfs failed"))?;
    // SEAM-04 INV-PF-10: the product path refuses any filesystem that is not XFS
    if statfs_type != XFS_SUPER_MAGIC {
        return Err(refuse(K::NotXfs, format!("statfs type {statfs_type:#x}")));
    }
    // (c) two-source identity: the request's (from the superblock) against udev for this entry
    let observed = udev_fs_uuid(&entry, &host.roots.udev_data)
        .map_err(|e| refuse(K::DiscoveryFailed, format!("{e}")))?
        .ok_or_else(|| {
            refuse(
                K::FsUuidUnobserved,
                "udev has no xfs fs UUID for the mounted device",
            )
        })?;
    if observed.uuid != req.fs_uuid {
        return Err(refuse(
            K::FsUuidDiffers,
            "--fs-uuid differs from udev's ID_FS_UUID",
        ));
    }
    if managed {
        // SEAM-04 INV-PF-22: existing content beside the pool root is never adopted over (SEAM-04 owner ruling 2(c))
        mount_root_holds_only_pool_root(&root)?;
    }
    if let Some(pool_id) = existing {
        let reg = PoolRegistration {
            cluster_id: *req.cluster.as_bytes(),
            node_id: *req.node.as_bytes(),
            pool_id,
            fs_uuid: req.fs_uuid,
            attachment: rec.attachment,
            pool_generation: None,
        };
        let pool = existing_pool(&root, &reg, &entry, statfs_type, observed.uuid, euid)?;
        let pool_id = PoolId::from_bytes(pool.pool_id)
            .map_err(|_| refuse(K::DescriptorForeign, "POOL.desc names pool ID 0"))?;
        return Ok(Gate::Existing {
            pool_id,
            fs_uuid: pool.fs_uuid,
            attachment: rec.attachment,
            pool_generation: pool.pool_generation,
        });
    }
    let pool_root = pool_root_of(&root, req, euid)?;
    if managed && pool_root.is_none() {
        mount_root_writable(&root)?;
    }
    Ok(Gate::Write(Gathered {
        root,
        entry,
        pool_root,
        euid,
        media: rec.media_class,
        attachment: rec.attachment,
        statfs_type,
        observed_uuid: observed.uuid,
        warnings,
    }))
}

/// The managed rule for the mount root: nothing but `nv-stx/` (`.` and `..` aside), read through a fresh open of `.`
/// beneath the gathered root descriptor (`Dir::read_from`), so the listing is of the directory every other check was
/// bound to and starts at its first entry: a `dup` would share the root's file offset (nv-stx5's L5 on #4071).
fn mount_root_holds_only_pool_root(root: &OwnedFd) -> Result<(), Refusal> {
    use RefusalKind as K;
    let unreadable = |e: Errno| refuse(K::MountUnreadable, format!("mount root listing: {e}"));
    let mut d = Dir::read_from(root).map_err(unreadable)?;
    // the loop ends at the first entry that is not `.`, `..` or `nv-stx`, so at most four entries are read
    while let Some(e) = d.read() {
        let e = e.map_err(unreadable)?;
        let name = e.file_name().to_bytes();
        if name == b"." || name == b".." || name == POOL_ROOT.as_bytes() {
            continue;
        }
        return Err(refuse(
            K::MountRootNotEmpty,
            format!(
                "the mount root holds {:?} beside nv-stx/: adoption never erases or adopts over existing content \
                 (SEAM-04 INV-PF-22)",
                String::from_utf8_lossy(name)
            ),
        ));
    }
    Ok(())
}

/// The managed rule for an absent `nv-stx/`: the caller can create it in the mount root (checked for this process's
/// effective ids on the root descriptor). Nothing is ever chmod-ed or chown-ed.
fn mount_root_writable(root: &OwnedFd) -> Result<(), Refusal> {
    match accessat(
        root,
        ".",
        Access::WRITE_OK | Access::EXEC_OK,
        AtFlags::EACCESS,
    ) {
        Ok(()) => Ok(()),
        Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Err(refuse(
            RefusalKind::MountRootNotWritable,
            "storage cannot create nv-stx/ in the mount root: pre-create nv-stx/ owned by the storage account with \
             mode 0700, then adopt again",
        )),
        Err(e) => Err(refuse(
            RefusalKind::MountUnreadable,
            format!("access check: {e}"),
        )),
    }
}

/// The most allocation directories [`existing_pool`] reads.
const MAX_SCANNED_ALLOCATIONS: usize = 16 * 1024;

/// The entry names of `dir` other than `.` and `..`, at most `limit` (one more refuses).
fn dir_names(dir: &OwnedFd, rel: &str, limit: usize) -> Result<Vec<String>, Refusal> {
    use RefusalKind as K;
    let unreadable = |e: Errno| refuse(K::PoolRootUnreadable, format!("{rel}: {e}"));
    // a fresh open of `.` beneath `dir`, never a `dup` sharing its file offset (as the mount-root listing)
    let mut d = Dir::read_from(dir).map_err(unreadable)?;
    let mut out = Vec::new();
    while let Some(e) = d.read() {
        let e = e.map_err(unreadable)?;
        let name = e.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if out.len() >= limit {
            return Err(refuse(
                K::AllocationInvalid,
                format!("{rel} holds more than {limit} entries"),
            ));
        }
        let name = std::str::from_utf8(name).map_err(|_| {
            refuse(
                K::AllocationInvalid,
                format!("{rel} holds a non-UTF-8 name"),
            )
        })?;
        out.push(name.to_owned());
    }
    Ok(out)
}

/// The managed re-adopt check of an existing `POOL.desc` (read-only): `nv-stx/` passes the pool-root rule, its
/// `POOL.desc` decodes and passes the open path's identity check for `reg` (cluster, node, pool, fs UUID against
/// udev's, statfs type and mount IDs), and every allocation directory holds an `ALLOC.desc` that verifies against it.
fn existing_pool(
    root: &OwnedFd,
    reg: &PoolRegistration,
    entry: &MountEntry,
    statfs_type: u64,
    observed_uuid: [u8; 16],
    euid: u32,
) -> Result<PoolDescriptorV1, Refusal> {
    use RefusalKind as K;
    let foreign = |d: String| refuse(K::DescriptorForeign, d);
    let nvstx = existing_dir(Some(root), "", POOL_ROOT, euid)?
        .ok_or_else(|| foreign("nv-stx/ vanished after discovery".into()))?;
    let bytes = crate::probe::read_descriptor_at(nvstx.as_fd(), "POOL.desc")
        .map_err(|e| foreign(format!("POOL.desc cannot be read: {e}")))?
        .ok_or_else(|| foreign("POOL.desc vanished after discovery".into()))?;
    // the bytes decode (CRC and every field rule) before any field is compared
    let desc = decode_pool_descriptor(&bytes, DecodeOptions::default())
        .map_err(|e| foreign(format!("POOL.desc does not verify: {e}")))?;
    if desc.cluster_id != reg.cluster_id
        || desc.node_id != reg.node_id
        || desc.fs_uuid != reg.fs_uuid
        || desc.pool_id != reg.pool_id
    {
        return Err(foreign(
            "POOL.desc names another cluster, node, pool or filesystem".into(),
        ));
    }
    let pool_root_mount_id = statx(&nvstx, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(K::PoolRootUnreadable, format!("statx nv-stx: {e}")))?
        .stx_mnt_id;
    let obs = ObservedPool {
        statfs_type,
        pool_root_mount_id,
        mount_ref_mount_id: entry.mount_id,
        fs_uuid: observed_uuid,
        descriptor: Some(&bytes),
    };
    // SEAM-04 INV-PF-10: the existing pool passes the same pre-write identity check the open path runs
    let pool = verify_pool_identity(reg, &obs).map_err(|e| foreign(format!("POOL.desc: {e}")))?;
    let bad = |d: String| refuse(K::AllocationInvalid, d);
    let a_rel = join(POOL_ROOT, "a");
    let a = existing_dir(Some(&nvstx), POOL_ROOT, "a", euid)?
        .ok_or_else(|| bad(format!("{a_rel}/ is missing")))?;
    let mut scanned = 0usize;
    for aa in dir_names(&a, &a_rel, MAX_SCANNED_ALLOCATIONS)? {
        let aa_rel = join(&a_rel, &aa);
        let aa_fd = existing_dir(Some(&a), &a_rel, &aa, euid)?
            .ok_or_else(|| bad(format!("{aa_rel} vanished")))?;
        let left = MAX_SCANNED_ALLOCATIONS.saturating_sub(scanned);
        for hex in dir_names(&aa_fd, &aa_rel, left)? {
            scanned = scanned.saturating_add(1);
            let rel = join(&aa_rel, &hex);
            let dir = existing_dir(Some(&aa_fd), &aa_rel, &hex, euid)?
                .ok_or_else(|| bad(format!("{rel} vanished")))?;
            // SEAM-04 INV-PF-22: a missing or damaged ALLOC.desc refuses; it is never repaired
            let image = crate::probe::read_descriptor_at(dir.as_fd(), "ALLOC.desc")
                .map_err(|e| bad(format!("{rel}/ALLOC.desc cannot be read: {e}")))?
                .ok_or_else(|| bad(format!("{rel}/ALLOC.desc is missing")))?;
            let al = decode_allocation_descriptor(&image, DecodeOptions::default())
                .map_err(|e| bad(format!("{rel}/ALLOC.desc does not verify: {e}")))?;
            al.check_pool(&pool)
                .map_err(|e| bad(format!("{rel}/ALLOC.desc: {e}")))?;
            if join(POOL_ROOT, &allocation_dir(&al.allocation_id)) != rel {
                return Err(bad(format!("{rel}/ALLOC.desc names another allocation")));
            }
        }
    }
    Ok(pool)
}

/// PILOT: the plain-directory gather of [`adopt_bed_plain_dir`]; only that feature-gated entry reaches it.
#[cfg(feature = "bed-plain-dir")]
fn gather_plain(req: &Target<'_>, euid: u32) -> Result<Gathered, Refusal> {
    use RefusalKind as K;
    let root = rustix::fs::open(
        Path::new(&req.mount),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| refuse(K::MountUnreadable, format!("{:?}: {e}", req.mount)))?;
    let st = fstat(&root).map_err(|e| refuse(K::MountUnreadable, format!("fstat: {e}")))?;
    let mount_id = statx(&root, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(K::MountUnreadable, format!("statx: {e}")))?
        .stx_mnt_id;
    let entry = MountEntry {
        mount_id,
        dev: (major(st.st_dev), minor(st.st_dev)),
        root: "/".to_string(),
        mount_point: req.mount.to_owned(),
        fstype: "plain-dir".to_string(),
        source: "plain-dir".to_string(),
    };
    let pool_root = pool_root_of(&root, req, euid)?;
    Ok(Gathered {
        root,
        entry,
        pool_root,
        euid,
        media: MediaClass::Nvme,
        attachment: Attachment::Unknown,
        statfs_type: XFS_SUPER_MAGIC,
        observed_uuid: req.fs_uuid,
        warnings: vec!["attachment-unknown", "plain-dir"],
    })
}

/// (f) the pool root: absent, or empty, 0700 and the caller's.
fn pool_root_of(root: &OwnedFd, req: &Target<'_>, euid: u32) -> Result<Option<OwnedFd>, Refusal> {
    use RefusalKind as K;
    let pool_root = match open_dir(root.as_fd(), POOL_ROOT) {
        Ok(fd) => {
            let s = fstat(&fd).map_err(|e| refuse(K::PoolRootUnreadable, format!("{e}")))?;
            check_pool_root(s.st_uid, s.st_mode, euid).map_err(|k| {
                refuse(
                    k,
                    format!(
                        "nv-stx/ is owner {} mode {:04o}",
                        s.st_uid,
                        s.st_mode & 0o7777
                    ),
                )
            })?;
            if let Some(name) =
                first_entry(&fd).map_err(|e| refuse(K::PoolRootUnreadable, format!("{e}")))?
            {
                return Err(refuse(
                    K::PoolRootNotEmpty,
                    format!(
                        "{:?}/nv-stx holds {name:?}: inspect it and remove {:?}/nv-stx by hand; this tool never \
                         cleans (SEAM-04 §3.5, INV-PF-22)",
                        req.mount, req.mount
                    ),
                ));
            }
            Some(fd)
        }
        Err(Errno::NOENT) => None,
        Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => {
            return Err(refuse(
                K::PoolRootNotADirectory,
                "nv-stx is not a plain directory on this mount",
            ));
        }
        Err(e) => return Err(refuse(K::PoolRootUnreadable, format!("{e}"))),
    };
    Ok(pool_root)
}

/// One write-side operation, by path relative to the mount root, in the order performed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Op {
    Mkdir(String),
    Fsync(String),
    Create(String),
    Flock(String),
    Write(String),
    Fdatasync(String),
    Rename(String, String),
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// The write side: every operation is recorded, and the test hook may end the run after any of them.
pub(crate) struct Exec<'h> {
    trace: Vec<Op>,
    stop: &'h mut dyn FnMut(usize, &Op) -> bool,
    /// The uid every created entry must be owned by: the effective uid, once established.
    owner_uid: u32,
}

impl<'h> Exec<'h> {
    pub(crate) fn new(stop: &'h mut dyn FnMut(usize, &Op) -> bool) -> Self {
        Exec {
            trace: Vec::new(),
            stop,
            owner_uid: 0,
        }
    }

    /// Records a completed operation; the test hook may end the run after it.
    fn done(&mut self, op: Op) -> Result<(), Refusal> {
        let i = self.trace.len();
        let stop = (self.stop)(i, &op);
        self.trace.push(op);
        if stop {
            return Err(refuse(
                RefusalKind::Stopped,
                format!("stopped after operation {i}"),
            ));
        }
        Ok(())
    }

    fn io(rel: &str, what: &str, e: Errno) -> Refusal {
        refuse(RefusalKind::WriteFailed, format!("{what} {rel}: {e}"))
    }

    fn fsync(&mut self, fd: &OwnedFd, rel: &str) -> Result<(), Refusal> {
        // SEAM-04 INV-PF-11: a new directory entry is durable (its directory fsynced) before the next step relies on it
        fsync(fd).map_err(|e| Self::io(rel, "fsync", e))?;
        self.done(Op::Fsync(rel.to_string()))
    }

    /// The modes row of SEAM-04 §3.4: dirs 0700, files 0600, owned by the caller; checked on the fd after creation.
    fn check_mode(&self, fd: &OwnedFd, want: u32, rel: &str) -> Result<(), Refusal> {
        let s = fstat(fd).map_err(|e| Self::io(rel, "fstat", e))?;
        if s.st_mode & 0o7777 != want || s.st_uid != self.owner_uid {
            return Err(refuse(
                RefusalKind::WriteFailed,
                format!(
                    "{rel} has mode {:04o} owner {} after creation",
                    s.st_mode & 0o7777,
                    s.st_uid
                ),
            ));
        }
        Ok(())
    }

    /// `mkdirat` (0700), `fsync` of the parent, then open and check the new directory. An existing entry refuses
    /// (plan §8 L5).
    fn mkdir(&mut self, parent: &OwnedFd, prel: &str, name: &str) -> Result<OwnedFd, Refusal> {
        let rel = join(prel, name);
        // SEAM-04 INV-PF-22: mkdir never reuses an existing entry; one that appeared is refused, never touched
        match mkdirat(parent, name, Mode::RWXU) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                return Err(refuse(
                    RefusalKind::Exists,
                    format!("{rel} appeared during the run"),
                ));
            }
            Err(e) => return Err(Self::io(&rel, "mkdir", e)),
        }
        self.done(Op::Mkdir(rel.clone()))?;
        self.fsync(parent, prel)?;
        let fd = open_dir(parent.as_fd(), name).map_err(|e| Self::io(&rel, "open", e))?;
        self.check_mode(&fd, 0o700, &rel)?;
        Ok(fd)
    }

    fn create(
        &mut self,
        dir: &OwnedFd,
        drel: &str,
        name: &str,
        flags: OFlags,
    ) -> Result<OwnedFd, Refusal> {
        let rel = join(drel, name);
        // SEAM-04 INV-PF-10: created beneath the verified root (openat2 BENEATH|NO_XDEV|NO_SYMLINKS), O_EXCL
        let fd = openat2(
            dir,
            name,
            flags | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
            resolve(),
        )
        .map_err(|e| match e {
            Errno::EXIST => refuse(RefusalKind::Exists, format!("{rel} already exists")),
            e => Self::io(&rel, "create", e),
        })?;
        self.done(Op::Create(rel.clone()))?;
        self.check_mode(&fd, 0o600, &rel)?;
        Ok(fd)
    }

    /// The §3.5 update protocol for one descriptor image.
    fn publish(
        &mut self,
        t: &OwnedFd,
        dest: &OwnedFd,
        drel: &str,
        tmp: &str,
        name: &str,
        image: &[u8],
    ) -> Result<(), Refusal> {
        let trel = join(&join(POOL_ROOT, TMP_DIR), tmp);
        let tdir = join(POOL_ROOT, TMP_DIR);
        // SEAM-04 INV-PF-22: the image goes to a fresh file in t/ (O_EXCL), never into an existing file
        let fd = self.create(t, &tdir, tmp, OFlags::WRONLY)?;
        let mut f = std::fs::File::from(fd);
        f.write_all(image)
            .map_err(|e| refuse(RefusalKind::WriteFailed, format!("write {trel}: {e}")))?;
        self.done(Op::Write(trel.clone()))?;
        // SEAM-04 INV-PF-11: the image is durable before the rename publishes it
        f.sync_data()
            .map_err(|e| refuse(RefusalKind::WriteFailed, format!("fdatasync {trel}: {e}")))?;
        self.done(Op::Fdatasync(trel.clone()))?;
        let drel_name = join(drel, name);
        // SEAM-04 INV-PF-22: RENAME_NOREPLACE never replaces an existing descriptor or any other file
        renameat_with(t, tmp, dest, name, RenameFlags::NOREPLACE).map_err(|e| match e {
            Errno::EXIST => refuse(
                RefusalKind::Exists,
                format!("{drel_name} already exists; nothing was replaced"),
            ),
            e => Self::io(&drel_name, "rename", e),
        })?;
        self.done(Op::Rename(trel, drel_name))?;
        // SEAM-04 INV-PF-11: the destination directory, then t/, are fsynced so the rename itself is durable
        self.fsync(dest, drel)?;
        self.fsync(t, &tdir)
    }
}

pub(crate) fn read_image(dir: &OwnedFd, rel: &str) -> Result<Vec<u8>, Refusal> {
    let bad = |e: String| refuse(RefusalKind::ReadBackFailed, format!("{rel}: {e}"));
    // SEAM-04 INV-PF-10: the read-back resolves beneath the pool root, never through a symlink or another mount
    let fd = openat2(
        dir,
        rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    )
    .map_err(|e| bad(e.to_string()))?;
    let mut buf = Vec::with_capacity(IMAGE_LEN);
    std::fs::File::from(fd)
        .take(
            u64::try_from(IMAGE_LEN)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut buf)
        .map_err(|e| bad(e.to_string()))?;
    Ok(buf)
}

/// Gathers, plans and writes. Returns the operation trace in every case (the tests read it).
pub(crate) fn run(
    req: &AdoptRequest,
    host: &HostView,
    plain: bool,
    stop: &mut dyn FnMut(usize, &Op) -> bool,
) -> (Result<AdoptOutcome, Refusal>, Vec<Op>) {
    let mut ex = Exec::new(stop);
    let r = match gather(&req.target(), host, Caller::Bed { plain }) {
        Ok(Gate::Write(g)) => write_pool(req, g, &mut ex),
        // the bed's gather never answers an existing pool; it refuses any descriptor
        Ok(Gate::Existing { .. }) => Err(refuse(
            RefusalKind::DescriptorPresent,
            "a POOL.desc already exists",
        )),
        Err(e) => Err(e),
    };
    (r, ex.trace)
}

/// [`adopt_managed`] with the test hook. Returns the operation trace in every case.
pub(crate) fn run_managed(
    req: &ManagedAdoptRequest,
    host: &HostView,
    draw: &mut dyn FnMut() -> Result<PoolId, Refusal>,
    stop: &mut dyn FnMut(usize, &Op) -> bool,
) -> (Result<Adoption, Refusal>, Vec<Op>) {
    let mut ex = Exec::new(stop);
    let r = match gather(&req.target(), host, Caller::Managed) {
        // nothing is drawn or written for an existing pool: its recorded ID answers
        Ok(Gate::Existing {
            pool_id,
            fs_uuid,
            attachment,
            pool_generation,
        }) => Ok(Adoption::AlreadyAdopted {
            pool_id,
            fs_uuid,
            attachment,
            pool_generation,
        }),
        // SEAM-04 INV-PF-34: the pool ID is drawn once, only after every check passed, before the first write
        Ok(Gate::Write(g)) => match draw() {
            Ok(pool) => write_pool(&req.adopt_request(pool), g, &mut ex).map(Adoption::Adopted),
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    (r, ex.trace)
}

/// Plans and writes the pool `g` gathered for `req`.
fn write_pool(req: &AdoptRequest, g: Gathered, ex: &mut Exec<'_>) -> Result<AdoptOutcome, Refusal> {
    use RefusalKind as K;
    ex.owner_uid = g.euid;
    let (pool, allocs) = plan(req, g.media)?;
    // every image is encoded and every allocation checked against the pool before the first write
    let enc = |e: nv_stx_format::FormatError| refuse(K::EncodeFailed, format!("{e}"));
    let pool_image = encode_pool_descriptor(&pool).map_err(enc)?;
    let mut alloc_images = Vec::with_capacity(allocs.len());
    for a in &allocs {
        a.check_pool(&pool).map_err(enc)?;
        alloc_images.push(encode_allocation_descriptor(a).map_err(enc)?);
    }
    // 1. the pool root
    let nvstx = match g.pool_root {
        Some(fd) => fd,
        None => ex.mkdir(&g.root, "", POOL_ROOT)?,
    };
    // 2. LOCK, held until the end
    let lock = ex.create(&nvstx, POOL_ROOT, LOCK, OFlags::RDWR)?;
    // SEAM-04 INV-PF-36: one owner; storage cannot open the pool while it is written
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|e| refuse(K::LockBusy, format!("LOCK: {e}")))?;
    ex.done(Op::Flock(join(POOL_ROOT, LOCK)))?;
    // 3. t/, a/, a/<aa>/, a/<aa>/<hex>/
    let t = ex.mkdir(&nvstx, POOL_ROOT, TMP_DIR)?;
    let a_rel = join(POOL_ROOT, "a");
    let a = ex.mkdir(&nvstx, POOL_ROOT, "a")?;
    let mut aa_dirs: Vec<(String, OwnedFd)> = Vec::new();
    let mut alloc_dirs = Vec::with_capacity(allocs.len());
    for al in &allocs {
        let (aa, hex) = alloc_parts(&al.allocation_id);
        let aa_rel = join(&a_rel, &aa);
        // a/<aa>/ is reused only when this run created it (two allocations sharing a first byte)
        let idx = match aa_dirs.iter().position(|(n, _)| *n == aa) {
            Some(i) => i,
            None => {
                let fd = ex.mkdir(&a, &a_rel, &aa)?;
                aa_dirs.push((aa.clone(), fd));
                aa_dirs.len().saturating_sub(1)
            }
        };
        let (_, aa_fd) = aa_dirs
            .get(idx)
            .ok_or_else(|| refuse(K::WriteFailed, "allocation directory index"))?;
        let aa_fd = aa_fd
            .try_clone()
            .map_err(|e| refuse(K::WriteFailed, format!("{e}")))?;
        let dir = ex.mkdir(&aa_fd, &aa_rel, &hex)?;
        alloc_dirs.push((join(&aa_rel, &hex), dir));
    }
    // 4. each ALLOC.desc by the §3.5 protocol
    for (((rel, dir), al), image) in alloc_dirs.iter().zip(&allocs).zip(&alloc_images) {
        let tmp = alloc_tmp(&al.allocation_id);
        ex.publish(&t, dir, rel, &tmp, "ALLOC.desc", image)?;
    }
    // 5. POOL.desc last: the commit point
    // SEAM-04 INV-PF-35: POOL.desc, with cluster, node, pool, media class and format version, is published last
    ex.publish(&t, &nvstx, POOL_ROOT, "pool.tmp", "POOL.desc", &pool_image)?;
    // 6. read-back through the pre-write identity check and the allocation codec
    let read = read_image(&nvstx, "POOL.desc")?;
    let pool_root_mount_id = statx(&nvstx, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(K::ReadBackFailed, format!("statx nv-stx: {e}")))?
        .stx_mnt_id;
    let reg = PoolRegistration {
        cluster_id: *req.cluster.as_bytes(),
        node_id: *req.node.as_bytes(),
        pool_id: *req.pool.as_bytes(),
        fs_uuid: req.fs_uuid,
        attachment: g.attachment,
        pool_generation: None,
    };
    let obs = ObservedPool {
        statfs_type: g.statfs_type,
        pool_root_mount_id,
        mount_ref_mount_id: g.entry.mount_id,
        fs_uuid: g.observed_uuid,
        descriptor: Some(&read),
    };
    // SEAM-04 INV-PF-10: the written POOL.desc passes the same pre-write identity check the open path runs
    let back = verify_pool_identity(&reg, &obs)
        .map_err(|e| refuse(K::ReadBackFailed, format!("POOL.desc: {e}")))?;
    if read != pool_image {
        return Err(refuse(
            K::ReadBackFailed,
            "POOL.desc bytes differ from the image written",
        ));
    }
    for (al, image) in allocs.iter().zip(&alloc_images) {
        read_back_alloc(&nvstx, al, image, &back)?;
    }
    // a decode of the pool image written must also succeed on its own (the store's open path decodes it)
    decode_pool_descriptor(&read, DecodeOptions::default())
        .map_err(|e| refuse(K::ReadBackFailed, format!("POOL.desc: {e}")))?;
    // 7. release LOCK
    drop(lock);
    Ok(AdoptOutcome {
        pool: back,
        allocations: allocs,
        media: g.media,
        attachment: g.attachment,
        warnings: g.warnings,
    })
}

/// `allocation_dir`'s `<aa>` and `<hex>` components.
fn alloc_parts(id: &[u8; 16]) -> (String, String) {
    let path = allocation_dir(id);
    let mut parts = path.split('/').skip(1);
    (
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
    )
}

fn alloc_tmp(id: &[u8; 16]) -> String {
    format!("alloc-{}.tmp", hex16(id))
}

/// The written `ALLOC.desc` decodes, belongs to the pool and is byte-equal to the image written.
fn read_back_alloc(
    nvstx: &OwnedFd,
    al: &AllocationDescriptorV1,
    image: &[u8],
    pool: &PoolDescriptorV1,
) -> Result<(), Refusal> {
    let rel = format!("{}/ALLOC.desc", allocation_dir(&al.allocation_id));
    let bytes = read_image(nvstx, &rel)?;
    let d = decode_allocation_descriptor(&bytes, DecodeOptions::default())
        .map_err(|e| refuse(RefusalKind::ReadBackFailed, format!("{rel}: {e}")))?;
    d.check_pool(pool)
        .map_err(|e| refuse(RefusalKind::ReadBackFailed, format!("{rel}: {e}")))?;
    if bytes != image {
        return Err(refuse(
            RefusalKind::ReadBackFailed,
            format!("{rel} bytes differ from the image written"),
        ));
    }
    Ok(())
}

/// Lowercase hex of 16 bytes.
pub fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Read-only: `name` beneath `parent` as an existing directory that must be 0700 and the caller's (`Some`), or absent
/// (`None`, also when `parent` itself is absent). Anything else refuses.
fn existing_dir(
    parent: Option<&OwnedFd>,
    prel: &str,
    name: &str,
    euid: u32,
) -> Result<Option<OwnedFd>, Refusal> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    let rel = join(prel, name);
    match open_dir(parent.as_fd(), name) {
        Ok(fd) => {
            let s = fstat(&fd)
                .map_err(|e| refuse(RefusalKind::PoolRootUnreadable, format!("{rel}: {e}")))?;
            check_pool_root(s.st_uid, s.st_mode, euid).map_err(|k| {
                refuse(
                    k,
                    format!(
                        "{rel} is owner {} mode {:04o}",
                        s.st_uid,
                        s.st_mode & 0o7777
                    ),
                )
            })?;
            Ok(Some(fd))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => Err(refuse(
            RefusalKind::PoolRootNotADirectory,
            format!("{rel} is not a plain directory on this pool"),
        )),
        Err(e) => Err(refuse(
            RefusalKind::PoolRootUnreadable,
            format!("{rel}: {e}"),
        )),
    }
}

/// Read-only: refuses when `name` exists beneath `dir` (any type, a symlink included).
fn absent(dir: Option<&OwnedFd>, rel: &str, name: &str) -> Result<(), Refusal> {
    let Some(dir) = dir else {
        return Ok(());
    };
    match statx(dir, name, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE) {
        Err(Errno::NOENT) => Ok(()),
        Ok(_) => Err(refuse(
            RefusalKind::Exists,
            format!("{} already exists", join(rel, name)),
        )),
        Err(e) => Err(refuse(
            RefusalKind::PoolRootUnreadable,
            format!("{}: {e}", join(rel, name)),
        )),
    }
}

/// §3.21 `create_allocation` on an open pool: `pool_root` is the verified pool root (an `O_PATH` fd is enough), `pool`
/// its verified descriptor, and the caller holds the pool's `LOCK`. Creates `a/<aa>/<hex>/` (`a/` and `a/<aa>/`
/// when absent, `t/` too) and publishes `ALLOC.desc` by the §3.5 protocol, then reads it back.
pub(crate) fn create_allocation_at(
    pool_root: BorrowedFd<'_>,
    pool: &PoolDescriptorV1,
    req: &AllocationRequest,
    view: ProcView,
    stop: &mut dyn FnMut(usize, &Op) -> bool,
) -> (Result<AllocationDescriptorV1, Refusal>, Vec<Op>) {
    let mut ex = Exec::new(stop);
    let r = create_allocation_inner(pool_root, pool, req, view, &mut ex);
    (r, ex.trace)
}

fn create_allocation_inner(
    pool_root: BorrowedFd<'_>,
    pool: &PoolDescriptorV1,
    req: &AllocationRequest,
    view: ProcView,
    ex: &mut Exec<'_>,
) -> Result<AllocationDescriptorV1, Refusal> {
    use RefusalKind as K;
    ex.owner_uid = check_ids(view)?;
    // every check and the encoding run before the first write
    let al = alloc_descriptor(pool, req)?;
    let enc = |e: nv_stx_format::FormatError| refuse(K::EncodeFailed, format!("{e}"));
    al.check_pool(pool).map_err(enc)?;
    let image = encode_allocation_descriptor(&al).map_err(enc)?;
    // SEAM-04 INV-PF-10: the pool root is re-opened beneath itself as a directory, so fsync works on an O_PATH root
    let nvstx = open_dir(pool_root, ".")
        .map_err(|e| refuse(K::PoolRootUnreadable, format!("nv-stx: {e}")))?;
    let (aa, hex) = alloc_parts(&al.allocation_id);
    let a_rel = join(POOL_ROOT, "a");
    let aa_rel = join(&a_rel, &aa);
    let t_rel = join(POOL_ROOT, TMP_DIR);
    let tmp = alloc_tmp(&al.allocation_id);
    // read-only checks: t/, a/ and a/<aa>/ are absent or 0700 and the caller's; the allocation directory and the
    // temporary file are absent
    let t = existing_dir(Some(&nvstx), POOL_ROOT, TMP_DIR, ex.owner_uid)?;
    let a = existing_dir(Some(&nvstx), POOL_ROOT, "a", ex.owner_uid)?;
    let aa_fd = existing_dir(a.as_ref(), &a_rel, &aa, ex.owner_uid)?;
    // SEAM-04 INV-PF-22: an existing allocation or leftover is never touched; it refuses before any write
    absent(aa_fd.as_ref(), &aa_rel, &hex)?;
    absent(t.as_ref(), &t_rel, &tmp)?;
    // the writes: the missing directories, the allocation directory, then ALLOC.desc by the §3.5 protocol
    let t = match t {
        Some(fd) => fd,
        None => ex.mkdir(&nvstx, POOL_ROOT, TMP_DIR)?,
    };
    let a = match a {
        Some(fd) => fd,
        None => ex.mkdir(&nvstx, POOL_ROOT, "a")?,
    };
    let aa_fd = match aa_fd {
        Some(fd) => fd,
        None => ex.mkdir(&a, &a_rel, &aa)?,
    };
    let dir = ex.mkdir(&aa_fd, &aa_rel, &hex)?;
    let rel = join(&aa_rel, &hex);
    ex.publish(&t, &dir, &rel, &tmp, "ALLOC.desc", &image)?;
    read_back_alloc(&nvstx, &al, &image, pool)?;
    Ok(al)
}

#[cfg(test)]
pub(crate) mod tests;
