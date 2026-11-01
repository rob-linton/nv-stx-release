//! Discovery's per-candidate probe (SEAM-04 §3.2 steps 2 and 4): the fs UUID from the superblock, sizes, the
//! `nv-stx/POOL.desc` presence and whether non-nv-stx entries exist at the mount root.
//!
//! The probe is read-only (INV-PF-22: discovery never changes a device). Every step works from one descriptor of the
//! mount root, after that descriptor's device number was checked against the mountinfo entry, so a remount between
//! steps cannot mix two filesystems (INV-PF-10). `POOL.desc` is opened with `openat2` beneath that root, refusing
//! symlinks and mount crossings (§3.4). The superblock is read only from a block device whose `st_rdev` is the mounted
//! device. It is opened read-only and without `O_EXCL`, so the probe never contends with the mounted filesystem.
//! Reading it needs read access to the device node; who grants that to nv-stx-storage is not settled in SEAM-19, and
//! without it the probe fails closed (`PF_IO`).

use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nv_stx_encoded_store::pool::DescriptorPresence;
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::decode_pool_descriptor;
use nv_stx_format::record::DecodeOptions;
use rustix::fs::{
    Dir, FileType, Mode, OFlags, ResolveFlags, fstat, fstatvfs, major, minor, openat2,
};

use crate::discovery::{CandidateProbe, MountEntry, xfs_fs_uuid};

/// The pool root directory name under a mount (§3.4).
pub const POOL_ROOT: &str = "nv-stx";
/// Upper bound on mount-root entries examined for `occupied`.
pub const MAX_ROOT_ENTRIES: usize = 4096;
/// A `POOL.desc` image is exactly 4096 bytes (§3.5); one more byte is read to detect an oversized file.
const DESC_LEN: usize = 4096;
/// Bytes of the device read for the superblock (one sector).
const SECTOR: usize = 512;

/// Why a candidate could not be probed. Travels only as the never-rendered source of a `PF_IO` error (SEAM-20
/// INV-ERR-05).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeError {
    /// The mount point could not be opened as a directory.
    MountUnreadable,
    /// The opened mount root is not on the device mountinfo named: the mount changed since it was read.
    MountChanged,
    /// `statvfs` failed.
    StatvfsFailed,
    /// The root listing failed, or held more than `MAX_ROOT_ENTRIES` entries.
    RootUnreadable,
    /// `nv-stx/POOL.desc` exists but could not be opened beneath the root (a symlink, a mount crossing, an I/O
    /// error) or is larger than one image.
    DescriptorUnreadable,
    /// The mount's source is not an absolute `/dev/` path.
    SourceNotADevice,
    /// The source could not be opened or read.
    DeviceUnreadable,
    /// The source is not a block device, or not the mounted one.
    DeviceMismatch,
    /// The device's first sector is not an XFS superblock.
    NotXfs,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProbeError {}

fn io_err(e: ProbeError) -> NvStxError {
    NvStxError::builder(pf::PF_IO).source(e).build()
}

/// The descriptor presence of a candidate (§3.2 step 4): no file is `None`; a descriptor of this cluster is `Ours`,
/// of another cluster `Foreign`. A file that does not decode keeps its own `PF_*` error: a damaged descriptor is never
/// reported as absent.
pub fn descriptor_presence(
    bytes: Option<&[u8]>,
    cluster: [u8; 16],
) -> Result<DescriptorPresence, NvStxError> {
    let Some(b) = bytes else {
        return Ok(DescriptorPresence::None);
    };
    let d = decode_pool_descriptor(b, DecodeOptions::default())?;
    Ok(if d.cluster_id == cluster {
        DescriptorPresence::Ours {
            pool_id: d.pool_id,
            generation: d.pool_generation,
        }
    } else {
        DescriptorPresence::Foreign {
            cluster_id: d.cluster_id,
        }
    })
}

/// Whether the mount root holds anything besides the pool root (`StorageDiscovery::occupied`); `.` and `..` are not
/// entries.
pub fn is_occupied<'a>(names: impl IntoIterator<Item = &'a OsStr>) -> bool {
    names
        .into_iter()
        .any(|n| n != OsStr::new(POOL_ROOT) && n != OsStr::new(".") && n != OsStr::new(".."))
}

/// Total and available bytes from `statvfs` fields, without overflow.
pub fn sizes(blocks: u64, bavail: u64, frsize: u64) -> Result<(u64, u64), NvStxError> {
    let overflow = || NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build();
    Ok((
        blocks.checked_mul(frsize).ok_or_else(overflow)?,
        bavail.checked_mul(frsize).ok_or_else(overflow)?,
    ))
}

fn root_occupied(root: &std::os::fd::OwnedFd) -> Result<bool, NvStxError> {
    let mut dir = Dir::read_from(root).map_err(|_| io_err(ProbeError::RootUnreadable))?;
    let mut seen = 0usize;
    while let Some(e) = dir.read() {
        let e = e.map_err(|_| io_err(ProbeError::RootUnreadable))?;
        seen = seen.saturating_add(1);
        if seen > MAX_ROOT_ENTRIES.saturating_add(2) {
            return Err(io_err(ProbeError::RootUnreadable));
        }
        if is_occupied([OsStr::from_bytes(e.file_name().to_bytes())]) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_descriptor(root: &std::os::fd::OwnedFd) -> Result<Option<Vec<u8>>, NvStxError> {
    let path = format!("{POOL_ROOT}/POOL.desc");
    // SEAM-04 INV-PF-10: the descriptor is resolved beneath the verified root, never through a symlink or another mount
    let fd = match openat2(
        root,
        path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_XDEV
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(io_err(ProbeError::DescriptorUnreadable)),
    };
    let mut buf = Vec::with_capacity(DESC_LEN);
    std::fs::File::from(fd)
        .take(u64::try_from(DESC_LEN.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|_| io_err(ProbeError::DescriptorUnreadable))?;
    if buf.len() > DESC_LEN {
        return Err(io_err(ProbeError::DescriptorUnreadable));
    }
    Ok(Some(buf))
}

/// The fs UUID from the superblock of the mounted device (§3.2 step 2). The source must be an absolute `/dev/` path
/// naming the block device that is mounted (`st_rdev` equal to the mountinfo device).
pub fn fs_uuid_of(m: &MountEntry) -> Result<[u8; 16], NvStxError> {
    if !m.source.starts_with("/dev/") {
        return Err(io_err(ProbeError::SourceNotADevice));
    }
    // SEAM-04 INV-PF-22: discovery only reads; the device is opened read-only (File::open), never for write
    let f = std::fs::File::open(Path::new(&m.source))
        .map_err(|_| io_err(ProbeError::DeviceUnreadable))?;
    let st = fstat(&f).map_err(|_| io_err(ProbeError::DeviceUnreadable))?;
    // SEAM-04 INV-PF-10: only the block device that is actually mounted is read; never a file or another device
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice
        || (major(st.st_rdev), minor(st.st_rdev)) != m.dev
    {
        return Err(io_err(ProbeError::DeviceMismatch));
    }
    let mut sector = Vec::with_capacity(SECTOR);
    f.take(u64::try_from(SECTOR).unwrap_or(u64::MAX))
        .read_to_end(&mut sector)
        .map_err(|_| io_err(ProbeError::DeviceUnreadable))?;
    xfs_fs_uuid(&sector).map_err(|_| io_err(ProbeError::NotXfs))
}

/// What `probe_mount` reads from the mounted filesystem itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountProbe {
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub descriptor: DescriptorPresence,
    pub occupied: bool,
}

/// Probes one XFS candidate (§3.2 steps 2 and 4), read-only: `probe_mount` plus the superblock fs UUID.
pub fn probe_candidate(m: &MountEntry, cluster: [u8; 16]) -> Result<CandidateProbe, NvStxError> {
    let p = probe_mount(m, cluster)?;
    Ok(CandidateProbe {
        mount_id: m.mount_id,
        fs_uuid: fs_uuid_of(m)?,
        size_bytes: p.size_bytes,
        free_bytes: p.free_bytes,
        descriptor: p.descriptor,
        occupied: p.occupied,
    })
}

/// Sizes, occupancy and descriptor presence of the mount, all from a single root descriptor checked against `m.dev`.
pub fn probe_mount(m: &MountEntry, cluster: [u8; 16]) -> Result<MountProbe, NvStxError> {
    let root = rustix::fs::open(
        Path::new(&m.mount_point),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| io_err(ProbeError::MountUnreadable))?;
    let st = fstat(&root).map_err(|_| io_err(ProbeError::MountUnreadable))?;
    // SEAM-04 INV-PF-10: the probe reads only the filesystem mountinfo named; a missing or moved mount is refused
    if (major(st.st_dev), minor(st.st_dev)) != m.dev {
        return Err(io_err(ProbeError::MountChanged));
    }
    let vfs = fstatvfs(&root).map_err(|_| io_err(ProbeError::StatvfsFailed))?;
    let (size_bytes, free_bytes) = sizes(vfs.f_blocks, vfs.f_bavail, vfs.f_frsize)?;
    let occupied = root_occupied(&root)?;
    let descriptor = descriptor_presence(read_descriptor(&root)?.as_deref(), cluster)?;
    Ok(MountProbe {
        size_bytes,
        free_bytes,
        descriptor,
        occupied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn occupancy_ignores_only_the_pool_root_and_dot_entries() {
        let os = |s: &'static str| OsStr::new(s);
        assert!(!is_occupied([os("."), os(".."), os("nv-stx")]));
        assert!(!is_occupied(std::iter::empty::<&OsStr>()));
        assert!(is_occupied([os("nv-stx"), os(".nvmeof-write-test")]));
        assert!(is_occupied([os("lost+found")]));
        assert!(is_occupied([os("nv-stx2")]));
    }

    #[test]
    fn sizes_are_checked() {
        assert_eq!(sizes(10, 4, 4096).ok(), Some((40_960, 16_384)));
        let e = sizes(u64::MAX, 1, 2).err().map(|e| e.code().name());
        assert_eq!(e, Some(Some("PF_LENGTH_OVERFLOW")));
    }
}
