//! Discovery's per-candidate probe (SEAM-04 §3.2 steps 2 and 4, 0.6): the fs UUID as udev reports it, sizes, the
//! `nv-stx/POOL.desc` presence and whether non-nv-stx entries exist at the mount root.
//!
//! The probe is read-only (INV-PF-22: discovery never changes a device) and opens no block-device node: the fs UUID
//! comes from udev's record for the mounted device number and is absent when udev has none (OD-PF-22). The
//! authoritative superblock read belongs to the helper's provision, adopt and MountPool verbs. Every mount-side step
//! works from one descriptor of the mount root, after that descriptor's device number was checked against the
//! mountinfo entry, so a remount between steps cannot mix two filesystems (INV-PF-10). `POOL.desc` is opened with
//! `openat2` beneath that root, refusing symlinks and mount crossings (§3.4).

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nv_stx_encoded_store::pool::{DescriptorPresence, ReportedUuid, UuidSource};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::decode_pool_descriptor;
use nv_stx_format::record::DecodeOptions;
use rustix::fs::{Dir, Mode, OFlags, ResolveFlags, fstat, fstatvfs, major, minor, openat2};

use crate::discovery::{CandidateProbe, MountEntry};

/// The pool root directory name under a mount (§3.4).
pub const POOL_ROOT: &str = "nv-stx";
/// Upper bound on mount-root entries examined for `occupied`.
pub const MAX_ROOT_ENTRIES: usize = 4096;
/// A `POOL.desc` image is exactly 4096 bytes (§3.5); one more byte is read to detect an oversized file.
const DESC_LEN: usize = 4096;
/// The udev database directory on a card.
pub const UDEV_DATA: &str = "/run/udev/data";
/// Upper bound on one udev record, in bytes.
pub const MAX_UDEV_RECORD: usize = 64 * 1024;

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
    /// The udev record for the mounted device exists but could not be read, or exceeds `MAX_UDEV_RECORD`.
    UdevRecordUnreadable,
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
    read_descriptor_at(root.as_fd(), &format!("{POOL_ROOT}/POOL.desc"))
}

/// Reads one descriptor image at `path` beneath `dir`: `None` when it is absent, `PF_IO` when it cannot be opened
/// beneath `dir` (a symlink, a mount crossing, an I/O error) or is larger than one image. `PoolLifecycle::open` reads
/// `POOL.desc` with it beneath the pool-root fd it keeps.
pub(crate) fn read_descriptor_at(
    dir: std::os::fd::BorrowedFd<'_>,
    path: &str,
) -> Result<Option<Vec<u8>>, NvStxError> {
    // SEAM-04 INV-PF-10: the descriptor is resolved beneath the verified root, never through a symlink or another mount
    let fd = match openat2(
        dir,
        path,
        // NONBLOCK|NOCTTY: a FIFO or a device planted as the descriptor never blocks or becomes a controlling tty
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK,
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
    // SEAM-04 INV-PF-10: the descriptor is a regular file; anything else is unreadable, never read
    match fstat(&fd) {
        Ok(st)
            if rustix::fs::FileType::from_raw_mode(st.st_mode)
                == rustix::fs::FileType::RegularFile => {}
        _ => return Err(io_err(ProbeError::DescriptorUnreadable)),
    }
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

/// Parses a canonical UUID string (`8-4-4-4-12` hex digits). Anything else is `None`.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = s.split('-').collect();
    let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    if lens != [8, 4, 4, 4, 12] {
        return None;
    }
    let hex: Vec<u8> = groups.concat().into_bytes();
    // from_str_radix alone would accept a '+' sign; only hex digits are a UUID
    if !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 16];
    for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The fs UUID of the mounted device as udev's probe recorded it (§3.2 step 2, 0.6; OD-PF-22): `ID_FS_UUID` from the
/// record `udev_data/b<maj>:<min>` of the mountinfo device, only when the same record says `ID_FS_TYPE=xfs`. No record,
/// a missing key, another filesystem type or a malformed value is `None` (absent, never guessed). A record that exists
/// but cannot be read is `PF_IO`.
pub fn udev_fs_uuid(m: &MountEntry, udev_data: &Path) -> Result<Option<ReportedUuid>, NvStxError> {
    // SEAM-04 INV-PF-22 OD-PF-22: discovery opens no block-device node; the UUID is udev's, keyed by the mounted device
    let path = udev_data.join(format!("b{}:{}", m.dev.0, m.dev.1));
    let f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(io_err(ProbeError::UdevRecordUnreadable)),
    };
    let mut buf = Vec::new();
    f.take(u64::try_from(MAX_UDEV_RECORD.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|_| io_err(ProbeError::UdevRecordUnreadable))?;
    if buf.len() > MAX_UDEV_RECORD {
        return Err(io_err(ProbeError::UdevRecordUnreadable));
    }
    let text = String::from_utf8_lossy(&buf);
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix("E:")?.strip_prefix(key)?.strip_prefix('='))
    };
    if value("ID_FS_TYPE") != Some("xfs") {
        return Ok(None);
    }
    Ok(value("ID_FS_UUID")
        .and_then(parse_uuid)
        .map(|uuid| ReportedUuid {
            uuid,
            source: UuidSource::Udev,
        }))
}

/// What `probe_mount` reads from the mounted filesystem itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountProbe {
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub descriptor: DescriptorPresence,
    pub occupied: bool,
}

/// Probes one XFS candidate (§3.2 steps 2 and 4), read-only: `probe_mount` plus the udev fs UUID (`udev_data` is
/// `UDEV_DATA` on a card).
pub fn probe_candidate(
    m: &MountEntry,
    cluster: [u8; 16],
    udev_data: &Path,
) -> Result<CandidateProbe, NvStxError> {
    let p = probe_mount(m, cluster)?;
    Ok(CandidateProbe {
        mount_id: m.mount_id,
        fs_uuid: udev_fs_uuid(m, udev_data)?,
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
