//! Gather, decide, then write the bed's `nv-stx/`, `ALLOC.desc` files and `POOL.desc` (SEAM-04 §3.4-§3.6).
//!
//! Every check runs before the first write. The first write is `mkdir nv-stx` (or `LOCK` when an empty `nv-stx/`
//! already exists). Each descriptor is published by the §3.5 update protocol: a fresh file in `t/` (`O_EXCL`), a full
//! write, `fdatasync`, `renameat2(RENAME_NOREPLACE)` to its final name, `fsync` of the destination directory, `fsync`
//! of `t/`. `POOL.desc` is written last: until it exists, discovery reports no descriptor and the pre-write identity
//! check refuses the pool, so an interrupted run never leaves a pool that opens with allocations missing. Nothing is
//! ever unlinked, truncated or chmod-ed: an interrupted run is refused on the next attempt and the operator cleans up
//! (§3.5 "the operator decides"; INV-PF-22).

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use nv_stx_cp_014_xfs_store::discovery::{
    HostRoots, MountEntry, discover_host, is_candidate, read_mountinfo,
};
use nv_stx_cp_014_xfs_store::lane::allocation_dir;
use nv_stx_cp_014_xfs_store::pool_identity::{
    ObservedPool, PoolRegistration, XFS_SUPER_MAGIC, verify_pool_identity,
};
use nv_stx_cp_014_xfs_store::probe::{POOL_ROOT, udev_fs_uuid};
use nv_stx_encoded_store::pool::{Attachment, AttachmentClass, DescriptorPresence, MediaClass};
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, ClonePolicy, FlushProfile, IMAGE_LEN,
    PoolDescriptorV1, Qualification, decode_allocation_descriptor, decode_pool_descriptor,
    encode_allocation_descriptor, encode_pool_descriptor,
};
use nv_stx_format::record::DecodeOptions;
use nv_stx_types::id::AllocationId;
use rustix::fs::{
    AtFlags, Dir, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, StatxFlags, flock,
    fstat, fsync, major, minor, mkdirat, openat2, renameat_with, statx,
};
use rustix::io::Errno;

use crate::args::{AllocSpec, Args};

/// §3.5 defaults for a new pool (`record_alignment`, `check_block_size`; plan §7 Q5).
pub(crate) const RECORD_ALIGNMENT: u32 = 4096;
pub(crate) const CHECK_BLOCK_SIZE: u32 = 65536;
/// The segment generations reserved up front: 64 reservation blocks of 1024 (§3.6). One block capped a bed pool at
/// about 1 TiB of 1 GiB segments, less (each cancelled PUT burns segments; nothing reclaims yet), which one T1-37 Tier 1
/// PUT tier can exceed (XO GO, 6 November 2026). With 64 blocks the drive is the bound. Bed tooling only (INV-WS-50):
/// no product path reserves generations this way.
pub(crate) const RESERVED_TO: u64 = 64 * 1024;
/// The temporary-file directory under the pool root (§3.4).
const TMP_DIR: &str = "t";
const LOCK: &str = "LOCK";
const MAX_STATUS: u64 = 64 * 1024;

/// Why the run refused. Each kind is named on stderr; the tree is unchanged for every kind raised before the first
/// write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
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
    RandomFailed,
    EncodeFailed,
    WriteFailed,
    LockBusy,
    Exists,
    ReadBackFailed,
    Stopped,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::UidUnreadable => "uid-unreadable",
            Kind::RootRefused => "root-refused",
            Kind::UidUnmapped => "uid-unmapped",
            Kind::UmaskRefused => "umask-refused",
            Kind::DiscoveryFailed => "discovery-failed",
            Kind::MountAbsent => "mount-absent",
            Kind::MountAmbiguous => "mount-ambiguous",
            Kind::Excluded => "excluded",
            Kind::DescriptorPresent => "descriptor-present",
            Kind::AttachmentDiffers => "attachment-differs",
            Kind::MountUnreadable => "mount-unreadable",
            Kind::MountChanged => "mount-changed",
            Kind::MountIdDiffers => "mount-id-differs",
            Kind::NotXfs => "not-xfs",
            Kind::FsUuidUnobserved => "fs-uuid-unobserved",
            Kind::FsUuidDiffers => "fs-uuid-differs",
            Kind::PoolRootNotADirectory => "pool-root-not-a-directory",
            Kind::PoolRootUnreadable => "pool-root-unreadable",
            Kind::PoolRootOwner => "pool-root-owner",
            Kind::PoolRootMode => "pool-root-mode",
            Kind::PoolRootNotEmpty => "pool-root-not-empty",
            Kind::RandomFailed => "random-failed",
            Kind::EncodeFailed => "encode-failed",
            Kind::WriteFailed => "write-failed",
            Kind::LockBusy => "lock-busy",
            Kind::Exists => "exists",
            Kind::ReadBackFailed => "read-back-failed",
            Kind::Stopped => "stopped",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Refusal {
    pub(crate) kind: Kind,
    pub(crate) detail: String,
}

fn refuse(kind: Kind, detail: impl Into<String>) -> Refusal {
    Refusal {
        kind,
        detail: detail.into(),
    }
}

/// The process identity the ownership rules need, from `/proc` (no rustix `process` feature; the CP-019
/// `process_uids` rule, `bed_source.rs:553`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcIds {
    pub(crate) euid: u32,
    pub(crate) overflow: u32,
    pub(crate) umask: u32,
}

/// The effective uid (field 2 of `Uid:`) and the umask (`Umask:`, octal) from `/proc/self/status` text.
pub(crate) fn parse_status(text: &str) -> Option<(u32, u32)> {
    let field = |key: &str| text.lines().find_map(|l| l.strip_prefix(key));
    let euid = field("Uid:")?.split_whitespace().nth(1)?.parse().ok()?;
    let umask = u32::from_str_radix(field("Umask:")?.trim(), 8).ok()?;
    Some((euid, umask))
}

fn read_small(path: &str) -> Result<String, String> {
    let mut s = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_STATUS).read_to_string(&mut s))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(s)
}

/// The real `/proc` read.
pub(crate) fn card_proc_ids() -> Result<ProcIds, String> {
    let (euid, umask) = parse_status(&read_small("/proc/self/status")?)
        .ok_or("/proc/self/status: no Uid: or Umask: line")?;
    let overflow = read_small("/proc/sys/kernel/overflowuid")?
        .trim()
        .parse()
        .map_err(|_| "/proc/sys/kernel/overflowuid: not a number".to_string())?;
    Ok(ProcIds {
        euid,
        overflow,
        umask,
    })
}

/// The real `fstatfs` type.
pub(crate) fn card_statfs_type(fd: BorrowedFd<'_>) -> Option<u64> {
    let s = rustix::fs::fstatfs(fd).ok()?;
    u64::try_from(s.f_type).ok()
}

/// What the tool reads from the host. `card()` is the only value `main` uses; the other fields exist for the tests'
/// fake hosts (no flag can override an oracle on a real host).
pub(crate) struct HostView {
    pub(crate) roots: HostRoots,
    pub(crate) statfs_type: fn(BorrowedFd<'_>) -> Option<u64>,
    pub(crate) proc_ids: fn() -> Result<ProcIds, String>,
}

impl HostView {
    pub(crate) fn card() -> Self {
        HostView {
            roots: HostRoots::card(),
            statfs_type: card_statfs_type,
            proc_ids: card_proc_ids,
        }
    }
}

/// The three bed-drawn identity kinds (plan §7a): one provisioning-policy stand-in, and per allocation its ID and a
/// `granted_by_capability` stand-in that names no capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DrawnIds {
    pub(crate) provisioning_policy: [u8; 16],
    /// `(allocation_id, granted_by_capability)` per requested allocation, in order.
    pub(crate) allocations: Vec<([u8; 16], [u8; 16])>,
}

/// At most this many draws per ID. A healthy source returns all zeros with probability 2^-128 per draw, so reaching
/// the cap means the source is broken, and that refuses.
pub(crate) const MAX_DRAWS: usize = 8;

/// 16 random bytes, drawn again while all zero (SEAM-02 INV-DM-24: an all-zero ID is invalid), at most `MAX_DRAWS`
/// times.
pub(crate) fn draw16(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> Result<[u8; 16], Refusal> {
    for _ in 0..MAX_DRAWS {
        let mut b = [0u8; 16];
        fill(&mut b).map_err(|()| refuse(Kind::RandomFailed, "the OS random source failed"))?;
        if b != [0u8; 16] {
            return Ok(b);
        }
    }
    Err(refuse(
        Kind::RandomFailed,
        "the OS random source returned only zeros",
    ))
}

/// Draws every ID before any write (plan §7a condition 2: OS random bytes only, never derived from a name, the time
/// or a counter). A duplicate among them refuses.
pub(crate) fn draw(
    n: usize,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> Result<DrawnIds, Refusal> {
    let provisioning_policy = draw16(fill)?;
    let mut allocations = Vec::with_capacity(n);
    for _ in 0..n {
        allocations.push((draw16(fill)?, draw16(fill)?));
    }
    let mut seen = BTreeSet::from([provisioning_policy]);
    for (a, c) in &allocations {
        if !seen.insert(*a) || !seen.insert(*c) {
            return Err(refuse(Kind::RandomFailed, "two drawn IDs are equal"));
        }
    }
    Ok(DrawnIds {
        provisioning_policy,
        allocations,
    })
}

/// The descriptor values (plan task 3). Every field has one source: the flags, the §3.5/§3.6 constants, discovery's
/// media class, or the drawn IDs.
pub(crate) fn plan(
    args: &Args,
    media: MediaClass,
    ids: &DrawnIds,
) -> Result<(PoolDescriptorV1, Vec<AllocationDescriptorV1>), Refusal> {
    if ids.allocations.len() != args.allocations.len() {
        return Err(refuse(
            Kind::RandomFailed,
            "drawn IDs do not match the allocations",
        ));
    }
    let pool = PoolDescriptorV1 {
        optional_features: 0,
        cluster_id: *args.cluster.as_bytes(),
        node_id: *args.node.as_bytes(),
        pool_id: *args.pool.as_bytes(),
        fs_uuid: args.fs_uuid,
        media_class: media,
        // SEAM-04 INV-PF-42: a bed pool is development-only with the development flush profile, never production
        qualification: Qualification::DevelopmentOnly,
        record_alignment: RECORD_ALIGNMENT,
        check_block_size: CHECK_BLOCK_SIZE,
        flush_profile: FlushProfile::DevelopmentUnqualified,
        // SEAM-04 INV-PF-08 OD-PF-10: the code ban always holds; the mkfs reflink state is not observed, so 1 is no claim
        clone_policy: ClonePolicy::ReflinkBannedInCode,
        pool_generation: 1,
        // no device identity kind is registered (§3.10); none is invented (plan §7 Q4)
        device_identity_kind: 0,
        device_identity: Vec::new(),
        provisioning_policy_id: ids.provisioning_policy,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    };
    let allocs = args
        .allocations
        .iter()
        .zip(&ids.allocations)
        .map(|(a, (id, cap))| alloc_descriptor(&pool, a, *id, *cap))
        .collect();
    Ok((pool, allocs))
}

fn alloc_descriptor(
    pool: &PoolDescriptorV1,
    a: &AllocSpec,
    id: [u8; 16],
    cap: [u8; 16],
) -> AllocationDescriptorV1 {
    AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        // SEAM-04 INV-PF-34: allocation IDs are random, never derived from content or names
        allocation_id: id,
        pool_id: pool.pool_id,
        tenant_id: *a.tenant.as_bytes(),
        namespace_id: *a.namespace.as_bytes(),
        allocation_generation: a.generation,
        segment_generation_reserved_to: RESERVED_TO,
        state: AllocationState::Active,
        // a bed stand-in for the §3.6 audit link: no capability stands behind it and nothing reads it as authority
        granted_by_capability: cap,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    }
}

fn resolve() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_XDEV
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
}

fn open_dir(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Errno> {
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
pub(crate) fn check_pool_root(owner: u32, mode: u32, euid: u32) -> Result<(), Kind> {
    if owner != euid {
        return Err(Kind::PoolRootOwner);
    }
    if mode & 0o7777 != 0o700 {
        return Err(Kind::PoolRootMode);
    }
    Ok(())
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

/// Plan task 4: I/O reads, then a decision; nothing is written.
pub(crate) fn gather(args: &Args, host: &HostView) -> Result<Gathered, Refusal> {
    // (a) ownership can be established: not root, a mapped uid, a umask that keeps the owner bits
    let ids = (host.proc_ids)().map_err(|e| refuse(Kind::UidUnreadable, e))?;
    if ids.euid == 0 {
        return Err(refuse(
            Kind::RootRefused,
            "run as storage's service account, never root",
        ));
    }
    if ids.euid == ids.overflow {
        return Err(refuse(
            Kind::UidUnmapped,
            "the effective uid is the overflow uid (unmapped user namespace)",
        ));
    }
    if ids.umask & 0o700 != 0 {
        return Err(refuse(
            Kind::UmaskRefused,
            format!("umask {:04o} masks owner bits", ids.umask),
        ));
    }
    // PILOT (`--plain-dir yes`): a plain directory has no discovery record, mount, XFS type or udev fs UUID
    if args.plain_dir {
        return gather_plain(args, ids.euid);
    }
    // (b) discovery: one record for the mount, not excluded, no descriptor
    let recs = discover_host(&host.roots, *args.cluster.as_bytes())
        .map_err(|e| refuse(Kind::DiscoveryFailed, format!("{e}")))?;
    let mine: Vec<_> = recs.iter().filter(|r| r.mount_ref == args.mount).collect();
    let rec = match mine.as_slice() {
        [] => {
            return Err(refuse(
                Kind::MountAbsent,
                format!("{:?} is not a discovered XFS mount", args.mount),
            ));
        }
        [r] => *r,
        _ => {
            return Err(refuse(
                Kind::MountAmbiguous,
                format!("{:?} is mounted more than once", args.mount),
            ));
        }
    };
    // SEAM-04 INV-PF-44: an excluded device (root/OS state) is never enrolled
    if rec.excluded.is_some() {
        return Err(refuse(
            Kind::Excluded,
            format!("{:?} is on an excluded device", args.mount),
        ));
    }
    // SEAM-04 INV-PF-22: an existing descriptor is never overwritten
    if rec.descriptor != DescriptorPresence::None {
        return Err(refuse(
            Kind::DescriptorPresent,
            "a POOL.desc already exists",
        ));
    }
    // (d) the attachment (§8a): a known different class refuses; unknown runs with one warning
    let mut warnings = Vec::new();
    match rec.attachment.class() {
        AttachmentClass::Unknown => warnings.push("attachment-unknown"),
        c if c != args.attachment => {
            return Err(refuse(
                Kind::AttachmentDiffers,
                format!("observed {:?}, flag {:?}", rec.attachment, args.attachment),
            ));
        }
        _ => {}
    }
    // (e) bind every later check to the fd that is written through (plan §8 M1): one mountinfo entry, then the fd's
    // device, mount ID and filesystem type against it
    let entries = read_mountinfo(&host.roots.mountinfo)
        .map_err(|e| refuse(Kind::DiscoveryFailed, format!("{e}")))?;
    let same: Vec<&MountEntry> = entries
        .iter()
        .filter(|m| m.mount_point == args.mount)
        .collect();
    let entry = match same.as_slice() {
        [] => return Err(refuse(Kind::MountAbsent, "the mount left mountinfo")),
        [m] => (*m).clone(),
        _ => {
            return Err(refuse(
                Kind::MountAmbiguous,
                format!("{:?} is mounted more than once", args.mount),
            ));
        }
    };
    if !is_candidate(&entry) {
        return Err(refuse(
            Kind::NotXfs,
            "mountinfo: not an xfs mount of its filesystem root",
        ));
    }
    let root = rustix::fs::open(
        Path::new(&args.mount),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| refuse(Kind::MountUnreadable, format!("{:?}: {e}", args.mount)))?;
    let st = fstat(&root).map_err(|e| refuse(Kind::MountUnreadable, format!("fstat: {e}")))?;
    // SEAM-04 INV-PF-10: no write until the fs type, the mount identity and the fs UUID are verified
    if (major(st.st_dev), minor(st.st_dev)) != entry.dev {
        return Err(refuse(
            Kind::MountChanged,
            "the mount root's device differs from mountinfo",
        ));
    }
    let mnt_id = statx(&root, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(Kind::MountUnreadable, format!("statx: {e}")))?
        .stx_mnt_id;
    if mnt_id != entry.mount_id {
        return Err(refuse(
            Kind::MountIdDiffers,
            "the mount root's mount ID differs from mountinfo",
        ));
    }
    let statfs_type = (host.statfs_type)(root.as_fd())
        .ok_or_else(|| refuse(Kind::MountUnreadable, "fstatfs failed"))?;
    if statfs_type != XFS_SUPER_MAGIC {
        return Err(refuse(
            Kind::NotXfs,
            format!("statfs type {statfs_type:#x}"),
        ));
    }
    // (c) two-source identity: the flag (from the superblock, via the bed file) against udev for this entry
    let observed = udev_fs_uuid(&entry, &host.roots.udev_data)
        .map_err(|e| refuse(Kind::DiscoveryFailed, format!("{e}")))?
        .ok_or_else(|| {
            refuse(
                Kind::FsUuidUnobserved,
                "udev has no xfs fs UUID for the mounted device",
            )
        })?;
    if observed.uuid != args.fs_uuid {
        return Err(refuse(
            Kind::FsUuidDiffers,
            "--fs-uuid differs from udev's ID_FS_UUID",
        ));
    }
    let pool_root = pool_root_of(&root, args, ids.euid)?;
    Ok(Gathered {
        root,
        entry,
        pool_root,
        euid: ids.euid,
        media: rec.media_class,
        attachment: rec.attachment,
        statfs_type,
        observed_uuid: observed.uuid,
        warnings,
    })
}

/// PILOT (`--plain-dir yes`, XO 6 Nov 2026; the Captain's q15 fallback): the bed's plain-directory pool. It has no
/// discovery record, mountinfo entry, XFS type or udev fs UUID, so those checks are skipped:
/// - the attachment is observed `unknown` (a warning), and the media class is recorded as the bed host's NVMe root;
/// - the fs UUID is the flag's, which the bed's `pools[]` row repeats and `bed_plain_dir`'s open checks;
/// - the fd's own device and mount ID stand in for the mountinfo entry.
///
/// The ownership checks before it and the pool-root check (absent, or empty, 0700 and the caller's) are unchanged, and
/// the pool is development-only (the parser accepts no other qualification).
fn gather_plain(args: &Args, euid: u32) -> Result<Gathered, Refusal> {
    let root = rustix::fs::open(
        Path::new(&args.mount),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| refuse(Kind::MountUnreadable, format!("{:?}: {e}", args.mount)))?;
    let st = fstat(&root).map_err(|e| refuse(Kind::MountUnreadable, format!("fstat: {e}")))?;
    let mount_id = statx(&root, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(Kind::MountUnreadable, format!("statx: {e}")))?
        .stx_mnt_id;
    let entry = MountEntry {
        mount_id,
        dev: (major(st.st_dev), minor(st.st_dev)),
        root: "/".to_string(),
        mount_point: args.mount.clone(),
        fstype: "plain-dir".to_string(),
        source: "plain-dir".to_string(),
    };
    let pool_root = pool_root_of(&root, args, euid)?;
    Ok(Gathered {
        root,
        entry,
        pool_root,
        euid,
        media: MediaClass::Nvme,
        attachment: Attachment::Unknown,
        statfs_type: XFS_SUPER_MAGIC,
        observed_uuid: args.fs_uuid,
        warnings: vec!["attachment-unknown", "plain-dir"],
    })
}

/// (f) the pool root: absent, or empty, 0700 and the caller's.
fn pool_root_of(root: &OwnedFd, args: &Args, euid: u32) -> Result<Option<OwnedFd>, Refusal> {
    let pool_root = match open_dir(root.as_fd(), POOL_ROOT) {
        Ok(fd) => {
            let s = fstat(&fd).map_err(|e| refuse(Kind::PoolRootUnreadable, format!("{e}")))?;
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
                first_entry(&fd).map_err(|e| refuse(Kind::PoolRootUnreadable, format!("{e}")))?
            {
                return Err(refuse(
                    Kind::PoolRootNotEmpty,
                    format!(
                        "{:?}/nv-stx holds {name:?}: inspect it and remove {:?}/nv-stx by hand; this tool never \
                         cleans (SEAM-04 §3.5, INV-PF-22)",
                        args.mount, args.mount
                    ),
                ));
            }
            Some(fd)
        }
        Err(Errno::NOENT) => None,
        Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => {
            return Err(refuse(
                Kind::PoolRootNotADirectory,
                "nv-stx is not a plain directory on this mount",
            ));
        }
        Err(e) => return Err(refuse(Kind::PoolRootUnreadable, format!("{e}"))),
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

struct Exec<'h> {
    trace: Vec<Op>,
    stop: &'h mut dyn FnMut(usize, &Op) -> bool,
    euid: u32,
}

impl Exec<'_> {
    /// Records a completed operation; the test hook may end the run after it.
    fn done(&mut self, op: Op) -> Result<(), Refusal> {
        let i = self.trace.len();
        let stop = (self.stop)(i, &op);
        self.trace.push(op);
        if stop {
            return Err(refuse(
                Kind::Stopped,
                format!("stopped after operation {i}"),
            ));
        }
        Ok(())
    }

    fn io(rel: &str, what: &str, e: Errno) -> Refusal {
        refuse(Kind::WriteFailed, format!("{what} {rel}: {e}"))
    }

    fn fsync(&mut self, fd: &OwnedFd, rel: &str) -> Result<(), Refusal> {
        fsync(fd).map_err(|e| Self::io(rel, "fsync", e))?;
        self.done(Op::Fsync(rel.to_string()))
    }

    /// The modes row of SEAM-04 §3.4: dirs 0700, files 0600, owned by the caller; checked on the fd after creation.
    fn check_mode(&self, fd: &OwnedFd, want: u32, rel: &str) -> Result<(), Refusal> {
        let s = fstat(fd).map_err(|e| Self::io(rel, "fstat", e))?;
        if s.st_mode & 0o7777 != want || s.st_uid != self.euid {
            return Err(refuse(
                Kind::WriteFailed,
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
        match mkdirat(parent, name, Mode::RWXU) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                return Err(refuse(
                    Kind::Exists,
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
        let fd = openat2(
            dir,
            name,
            flags | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
            resolve(),
        )
        .map_err(|e| match e {
            Errno::EXIST => refuse(Kind::Exists, format!("{rel} already exists")),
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
        let fd = self.create(t, &tdir, tmp, OFlags::WRONLY)?;
        let mut f = std::fs::File::from(fd);
        f.write_all(image)
            .map_err(|e| refuse(Kind::WriteFailed, format!("write {trel}: {e}")))?;
        self.done(Op::Write(trel.clone()))?;
        // SEAM-04 INV-PF-11: the image is durable before the rename publishes it
        f.sync_data()
            .map_err(|e| refuse(Kind::WriteFailed, format!("fdatasync {trel}: {e}")))?;
        self.done(Op::Fdatasync(trel.clone()))?;
        let drel_name = join(drel, name);
        // SEAM-04 INV-PF-22: RENAME_NOREPLACE never replaces an existing descriptor or any other file
        renameat_with(t, tmp, dest, name, RenameFlags::NOREPLACE).map_err(|e| match e {
            Errno::EXIST => refuse(
                Kind::Exists,
                format!("{drel_name} already exists; nothing was replaced"),
            ),
            e => Self::io(&drel_name, "rename", e),
        })?;
        self.done(Op::Rename(trel, drel_name))?;
        self.fsync(dest, drel)?;
        self.fsync(t, &tdir)
    }
}

fn read_image(dir: &OwnedFd, rel: &str) -> Result<Vec<u8>, Refusal> {
    let bad = |e: String| refuse(Kind::ReadBackFailed, format!("{rel}: {e}"));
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

/// The outcome of a complete run.
#[derive(Clone, Debug)]
pub(crate) struct Report {
    pub(crate) media: MediaClass,
    pub(crate) attachment: Attachment,
    pub(crate) warnings: Vec<&'static str>,
}

/// Gathers, plans and writes. Returns the operation trace in every case (the tests read it).
pub(crate) fn run(
    args: &Args,
    host: &HostView,
    ids: &DrawnIds,
    stop: &mut dyn FnMut(usize, &Op) -> bool,
) -> (Result<Report, Refusal>, Vec<Op>) {
    let mut ex = Exec {
        trace: Vec::new(),
        stop,
        euid: 0,
    };
    let r = run_inner(args, host, ids, &mut ex);
    (r, ex.trace)
}

fn run_inner(
    args: &Args,
    host: &HostView,
    ids: &DrawnIds,
    ex: &mut Exec<'_>,
) -> Result<Report, Refusal> {
    let g = gather(args, host)?;
    ex.euid = g.euid;
    let (pool, allocs) = plan(args, g.media, ids)?;
    // every image is encoded and every allocation checked against the pool before the first write
    let enc = |e: nv_stx_format::FormatError| refuse(Kind::EncodeFailed, format!("{e}"));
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
    // 2. LOCK, held until the end (SEAM-04 INV-PF-36: one owner; storage cannot open the pool mid-write)
    let lock = ex.create(&nvstx, POOL_ROOT, LOCK, OFlags::RDWR)?;
    flock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|e| refuse(Kind::LockBusy, format!("LOCK: {e}")))?;
    ex.done(Op::Flock(join(POOL_ROOT, LOCK)))?;
    // 3. t/, a/, a/<aa>/, a/<aa>/<hex>/
    let t = ex.mkdir(&nvstx, POOL_ROOT, TMP_DIR)?;
    let a_rel = join(POOL_ROOT, "a");
    let a = ex.mkdir(&nvstx, POOL_ROOT, "a")?;
    let mut aa_dirs: Vec<(String, OwnedFd)> = Vec::new();
    let mut alloc_dirs = Vec::with_capacity(allocs.len());
    for al in &allocs {
        let path = allocation_dir(&al.allocation_id);
        let mut parts = path.split('/').skip(1);
        let (aa, hex) = (
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        );
        let aa_rel = join(&a_rel, aa);
        // a/<aa>/ is reused only when this run created it (two allocations sharing a first byte)
        let idx = match aa_dirs.iter().position(|(n, _)| n == aa) {
            Some(i) => i,
            None => {
                let fd = ex.mkdir(&a, &a_rel, aa)?;
                aa_dirs.push((aa.to_string(), fd));
                aa_dirs.len().saturating_sub(1)
            }
        };
        let (_, aa_fd) = aa_dirs
            .get(idx)
            .ok_or_else(|| refuse(Kind::WriteFailed, "allocation directory index"))?;
        let aa_fd = aa_fd
            .try_clone()
            .map_err(|e| refuse(Kind::WriteFailed, format!("{e}")))?;
        let dir = ex.mkdir(&aa_fd, &aa_rel, hex)?;
        alloc_dirs.push((join(&aa_rel, hex), dir));
    }
    // 4. each ALLOC.desc by the §3.5 protocol
    for (((rel, dir), al), image) in alloc_dirs.iter().zip(&allocs).zip(&alloc_images) {
        let tmp = format!("alloc-{}.tmp", hex16(&al.allocation_id));
        ex.publish(&t, dir, rel, &tmp, "ALLOC.desc", image)?;
    }
    // 5. POOL.desc last: the commit point
    ex.publish(&t, &nvstx, POOL_ROOT, "pool.tmp", "POOL.desc", &pool_image)?;
    // 6. read-back through the pre-write identity check and the allocation codec
    let read = read_image(&nvstx, "POOL.desc")?;
    let pool_root_mount_id = statx(&nvstx, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|e| refuse(Kind::ReadBackFailed, format!("statx nv-stx: {e}")))?
        .stx_mnt_id;
    let reg = PoolRegistration {
        cluster_id: *args.cluster.as_bytes(),
        node_id: *args.node.as_bytes(),
        pool_id: *args.pool.as_bytes(),
        fs_uuid: args.fs_uuid,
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
    let back = verify_pool_identity(&reg, &obs)
        .map_err(|e| refuse(Kind::ReadBackFailed, format!("POOL.desc: {e}")))?;
    if read != pool_image {
        return Err(refuse(
            Kind::ReadBackFailed,
            "POOL.desc bytes differ from the image written",
        ));
    }
    for (al, image) in allocs.iter().zip(&alloc_images) {
        let rel = format!("{}/ALLOC.desc", allocation_dir(&al.allocation_id));
        let bytes = read_image(&nvstx, &rel)?;
        let d = decode_allocation_descriptor(&bytes, DecodeOptions::default())
            .map_err(|e| refuse(Kind::ReadBackFailed, format!("{rel}: {e}")))?;
        d.check_pool(&back)
            .map_err(|e| refuse(Kind::ReadBackFailed, format!("{rel}: {e}")))?;
        if &bytes != image {
            return Err(refuse(
                Kind::ReadBackFailed,
                format!("{rel} bytes differ from the image written"),
            ));
        }
    }
    // a decode of the pool image the tool wrote must also succeed on its own (the store's open path decodes it)
    decode_pool_descriptor(&read, DecodeOptions::default())
        .map_err(|e| refuse(Kind::ReadBackFailed, format!("POOL.desc: {e}")))?;
    // 7. release LOCK
    drop(lock);
    Ok(Report {
        media: g.media,
        attachment: g.attachment,
        warnings: g.warnings,
    })
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The one-line JSON report: IDs only, the mount escaped, and the bed labels (plan §7a condition 3).
pub(crate) fn report_json(args: &Args, ids: &DrawnIds, rep: &Report) -> String {
    let allocations: Vec<serde_json::Value> = args
        .allocations
        .iter()
        .zip(&ids.allocations)
        .map(|(a, (id, cap))| {
            serde_json::json!({
                "tenant": a.tenant.to_string(),
                "namespace": a.namespace.to_string(),
                "generation": a.generation,
                "allocation": AllocationId::from_bytes(*id).map(|x| x.to_string()).unwrap_or_default(),
                "granted_by_capability": hex16(cap),
            })
        })
        .collect();
    serde_json::json!({
        "mount": args.mount,
        "cluster": args.cluster.to_string(),
        "node": args.node.to_string(),
        "pool": args.pool.to_string(),
        "fs_uuid": hex16(&args.fs_uuid),
        "media_class": format!("{:?}", rep.media),
        "attachment_observed": format!("{:?}", rep.attachment),
        "warnings": rep.warnings,
        "provisioning_policy_id": hex16(&ids.provisioning_policy),
        "allocations": allocations,
        "ids_drawn_by": "bed-pool-init (bed stand-in; not the SEAM-02 issuers; granted_by_capability and \
provisioning_policy_id name no capability or policy)",
        "label": "bed-only development-only",
    })
    .to_string()
}

#[cfg(test)]
#[path = "init_tests.rs"]
mod tests;
