//! Read-only pool discovery (SEAM-04 §3.2, 0.5).
//!
//! The functions here take facts gathered from `/proc/self/mountinfo`, sysfs and each candidate's superblock, and turn
//! them into `StorageDiscovery` records. They write nothing and act on nothing (CT-PF-30). The classification rules are
//! the §3.2 step 3 table and the Never-candidates table. `sysfs::read_disks` and `read_mountinfo` gather the block
//! device and mount facts; the per-candidate probe (fs UUID, sizes, descriptor) is still to come.

pub mod sysfs;

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use nv_stx_encoded_store::pool::{
    Attachment, DescriptorPresence, DeviceIdentity, Exclusion, FabricTransport, MediaClass,
    ReportedUuid, StorageDiscovery,
};
use nv_stx_errors::{NvStxError, pf};

/// Upper bound on mountinfo lines accepted (a card has a few dozen).
pub const MAX_MOUNTINFO_LINES: usize = 65_536;
/// Upper bound on one mountinfo line, in bytes.
pub const MAX_MOUNTINFO_LINE: usize = 4096;

/// Mount points whose backing disk is the root/OS-state device (§3.2 Never-candidates table, 0.4).
pub const OS_MOUNT_POINTS: [&str; 5] = ["/", "/boot", "/boot/efi", "/var", "/var/lib/nv-stx"];

/// Bytes of the XFS superblock that `xfs_fs_uuid` needs: magic at 0..4, `sb_uuid` at 32..48.
pub const XFS_SB_MIN: usize = 48;
const XFS_SB_MAGIC: [u8; 4] = *b"XFSB";

/// A device number `major:minor`.
pub type DevNo = (u32, u32);

/// One line of `/proc/self/mountinfo` (the fields discovery uses).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub dev: DevNo,
    /// Field 4: the directory of the filesystem that forms the root of this mount (`/` unless a bind mount).
    pub root: String,
    pub mount_point: String,
    pub fstype: String,
    pub source: String,
}

/// One whole disk, as sysfs describes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockDeviceFacts {
    /// Kernel name, for example `nvme1n1`.
    pub name: String,
    pub dev: DevNo,
    /// Device numbers of the disk's partitions.
    pub partitions: Vec<DevNo>,
    /// The NVMe controller's `transport` attribute as read (a trailing newline may remain); `None` for a non-NVMe disk.
    pub nvme_transport: Option<String>,
    /// The NVMe controller's (or multipath subsystem's) `model` attribute, trimmed; `None` for a non-NVMe disk or
    /// when sysfs has none.
    pub nvme_model: Option<String>,
    pub identity: DeviceIdentity,
    pub media_class: MediaClass,
}

/// What the read-only probe of one candidate mount found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateProbe {
    pub mount_id: u64,
    /// From udev, or `None` when udev has no usable record (§3.2 step 2, 0.6; OD-PF-22).
    pub fs_uuid: Option<ReportedUuid>,
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub descriptor: DescriptorPresence,
    pub occupied: bool,
}

/// Everything discovery needs, gathered read-only.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostFacts {
    pub mounts: Vec<MountEntry>,
    pub disks: Vec<BlockDeviceFacts>,
    pub probes: Vec<CandidateProbe>,
    /// Device numbers of software block devices (loop, ram, zram; `sysfs::read_software_devices`): a candidate mount
    /// on one is skipped, never reported and never a failure.
    pub software: Vec<DevNo>,
}

/// Why discovery could not produce a trustworthy result. Travels only as the never-rendered source of a `PF_IO`
/// error (SEAM-20 INV-ERR-05).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    /// A mountinfo line broke the format; carries the 1-based line number.
    MountinfoMalformed(usize),
    MountinfoTooLarge,
    /// A mount at an OS mount point is backed by a block device no listed disk owns (for example device-mapper), so
    /// the OS disk cannot be excluded with certainty.
    OsDeviceUnresolved,
    /// An XFS candidate's device is not a listed disk or partition, so it has no device identity.
    CandidateDeviceUnresolved,
    /// No probe result was supplied for an XFS candidate.
    CandidateProbeMissing,
    /// `/proc/self/mountinfo` (or the given path) could not be read.
    MountinfoUnreadable,
    /// A sysfs directory, link or required attribute could not be read.
    SysfsUnreadable,
    /// A sysfs attribute was larger than `sysfs::MAX_ATTR` bytes.
    SysfsAttributeTooLarge,
    /// More than `sysfs::MAX_ENTRIES` entries in a sysfs class directory.
    SysfsTooManyEntries,
    /// A required sysfs attribute (`dev`) did not parse.
    SysfsMalformed,
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DiscoveryError {}

pub(crate) fn io_err(e: DiscoveryError) -> NvStxError {
    NvStxError::builder(pf::PF_IO).source(e).build()
}

/// Decodes mountinfo's octal escapes (`\040` space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape(field: &str) -> Option<String> {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            let digits = b.get(i.checked_add(1)?..i.checked_add(4)?)?;
            let mut v: u32 = 0;
            for &d in digits {
                if !(b'0'..=b'7').contains(&d) {
                    return None;
                }
                v = v
                    .checked_mul(8)?
                    .checked_add(u32::from(d.checked_sub(b'0')?))?;
            }
            out.push(u8::try_from(v).ok()?);
            i = i.checked_add(4)?;
        } else {
            out.push(c);
            i = i.checked_add(1)?;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_dev(s: &str) -> Option<DevNo> {
    let (ma, mi) = s.split_once(':')?;
    Some((ma.parse().ok()?, mi.parse().ok()?))
}

fn parse_line(line: &str) -> Option<MountEntry> {
    let fields: Vec<&str> = line.split(' ').collect();
    let sep = fields.iter().position(|f| *f == "-")?;
    // fields 1-6 come before the optional fields; the separator is never one of them
    if sep < 6 {
        return None;
    }
    let tail = fields.get(sep.checked_add(1)?..)?;
    let (fstype, source) = match tail {
        [fstype, source, _super_options, ..] => (*fstype, *source),
        _ => return None,
    };
    if fstype.is_empty() {
        return None;
    }
    Some(MountEntry {
        mount_id: fields.first()?.parse().ok()?,
        dev: parse_dev(fields.get(2)?)?,
        root: unescape(fields.get(3)?)?,
        mount_point: unescape(fields.get(4)?)?,
        fstype: unescape(fstype)?,
        source: unescape(source)?,
    })
}

/// Parses `/proc/self/mountinfo`. Any malformed line fails the whole parse (`PF_IO`): a partial mount table could hide
/// the OS disk.
pub fn parse_mountinfo(text: &str) -> Result<Vec<MountEntry>, NvStxError> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i >= MAX_MOUNTINFO_LINES || line.len() > MAX_MOUNTINFO_LINE {
            return Err(io_err(DiscoveryError::MountinfoTooLarge));
        }
        if line.is_empty() {
            continue;
        }
        let n = i.saturating_add(1);
        out.push(parse_line(line).ok_or(io_err(DiscoveryError::MountinfoMalformed(n)))?);
    }
    Ok(out)
}

/// Reads and parses a mountinfo file (normally `/proc/self/mountinfo`), reading at most what `parse_mountinfo` could
/// accept plus one byte, so an oversized table is refused without being buffered whole.
pub fn read_mountinfo(path: &Path) -> Result<Vec<MountEntry>, NvStxError> {
    let cap = MAX_MOUNTINFO_LINES
        .saturating_mul(MAX_MOUNTINFO_LINE.saturating_add(1))
        .saturating_add(1);
    let f = std::fs::File::open(path).map_err(|_| io_err(DiscoveryError::MountinfoUnreadable))?;
    let mut text = String::new();
    f.take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_string(&mut text)
        .map_err(|_| io_err(DiscoveryError::MountinfoUnreadable))?;
    if text.len() >= cap {
        return Err(io_err(DiscoveryError::MountinfoTooLarge));
    }
    parse_mountinfo(&text)
}

/// The NVMe model string of an Amazon EBS volume, as sysfs reports it (trailing padding trimmed). Read on the x86
/// bed host b1 (an EC2 instance) on 7 November 2026: transport `pcie`, model `Amazon Elastic Block Store`.
pub const EBS_MODEL: &str = "Amazon Elastic Block Store";
/// Every NVMe device an EC2 instance presents (EBS and instance store) has a model beginning with this.
pub const AMAZON_MODEL_PREFIX: &str = "Amazon ";

/// True when the disk is an Amazon EBS volume: network block storage behind an NVMe PCIe front end.
pub fn is_network_block_device(disk: &BlockDeviceFacts) -> bool {
    disk.nvme_model.as_deref() == Some(EBS_MODEL)
}

/// Classifies a disk's attachment from its NVMe controller `transport` attribute (§3.2 step 3 table, 0.4).
pub fn classify_attachment(disk: &BlockDeviceFacts) -> Attachment {
    // SEAM-04 INV-PF-42 OD-PF-23: an EC2 NVMe device (EBS or instance store) reads `pcie` but is never on a
    // DPU-reachable hierarchy, so it is never DPU-owned; the generic-host `host-pcie` class is D35 item 2
    if disk
        .nvme_model
        .as_deref()
        .is_some_and(|m| m.starts_with(AMAZON_MODEL_PREFIX))
    {
        return Attachment::Unknown;
    }
    let Some(raw) = disk.nvme_transport.as_deref() else {
        // a non-NVMe device stays unknown until the HBA probe is qualified in M0
        return Attachment::Unknown;
    };
    let value = raw.strip_suffix('\n').unwrap_or(raw);
    // SEAM-04 INV-PF-42: only an exact `pcie` is DPU-attached; every fabric is host-exported and any other value is
    // unknown, so no unrecognised string can reach production
    let host = |transport| Attachment::HostExported { transport };
    match value {
        "pcie" => Attachment::DpuPcie,
        "rdma" => host(FabricTransport::Rdma),
        "tcp" => host(FabricTransport::Tcp),
        "fc" => host(FabricTransport::Fc),
        "loop" => host(FabricTransport::Loop),
        _ => Attachment::Unknown,
    }
}

fn disk_of(disks: &[BlockDeviceFacts], dev: DevNo) -> Option<&BlockDeviceFacts> {
    disks
        .iter()
        .find(|d| d.dev == dev || d.partitions.contains(&dev))
}

/// The names of the disks behind the OS mount points (§3.2 Never-candidates table, 0.4). A virtual filesystem
/// (device major 0 and a source that is not a `/dev/` path, such as `tmpfs` or `overlay`) has no disk. Any other OS
/// mount whose device no listed disk owns fails discovery rather than leaving the OS disk unexcluded. That includes
/// btrfs, which reports an anonymous major-0 device while its source names the real block device.
pub fn os_disks(
    mounts: &[MountEntry],
    disks: &[BlockDeviceFacts],
) -> Result<BTreeSet<String>, NvStxError> {
    let mut out = BTreeSet::new();
    for m in mounts
        .iter()
        .filter(|m| OS_MOUNT_POINTS.contains(&m.mount_point.as_str()))
    {
        if m.dev.0 == 0 && !m.source.starts_with("/dev/") {
            continue;
        }
        // SEAM-04 INV-PF-44: the whole disk behind a root/OS-state mount is excluded; failing closed if it is unknown
        let d = disk_of(disks, m.dev).ok_or(io_err(DiscoveryError::OsDeviceUnresolved))?;
        out.insert(d.name.clone());
    }
    Ok(out)
}

/// The one candidate rule (§3.2, 0.4): an `xfs` mount whose mountinfo root is `/`. `discover` and `discover_host` both
/// use it, so the probe loop and the record builder can never disagree.
pub fn is_candidate(m: &MountEntry) -> bool {
    m.fstype == "xfs" && m.root == "/"
}

/// The candidate mounts that are probed and reported: `is_candidate`, less any mount on a software block device
/// (`software`, from `sysfs::read_software_devices`). Per SEAM-04 §3.2 a loop, ram or zram device is not a candidate,
/// so a mounted loop image is passed over and never fails the pass. `discover` and `discover_host` both use it.
pub fn candidates<'a>(
    mounts: &'a [MountEntry],
    software: &'a [DevNo],
) -> impl Iterator<Item = &'a MountEntry> {
    mounts
        .iter()
        .filter(move |m| is_candidate(m) && !software.contains(&m.dev))
}

/// Where a host's discovery facts live.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostRoots {
    pub mountinfo: PathBuf,
    pub sys: PathBuf,
    pub udev_data: PathBuf,
}

impl HostRoots {
    /// The paths on a card: `/proc/self/mountinfo`, `/sys` and the udev database.
    pub fn card() -> Self {
        HostRoots {
            mountinfo: PathBuf::from("/proc/self/mountinfo"),
            sys: PathBuf::from("/sys"),
            udev_data: PathBuf::from(crate::probe::UDEV_DATA),
        }
    }
}

/// Discovery on a host, end to end (SEAM-04 §3.2 steps 1-5): the mount table, the block devices from sysfs, a
/// read-only probe of every candidate (fs UUID from udev, sizes, `POOL.desc` presence, occupancy), then the records.
/// Any failure fails the whole call; nothing is written or acted on (CT-PF-30).
pub fn discover_host(
    roots: &HostRoots,
    cluster: [u8; 16],
) -> Result<Vec<StorageDiscovery>, NvStxError> {
    // SEAM-04 INV-PF-22: discovery only reads; every step below lists, resolves or reads, never writes
    let mounts = read_mountinfo(&roots.mountinfo)?;
    let disks = sysfs::read_disks(&roots.sys)?;
    let software = sysfs::read_software_devices(&roots.sys)?;
    let mut probes = Vec::new();
    for m in candidates(&mounts, &software) {
        probes.push(crate::probe::probe_candidate(m, cluster, &roots.udev_data)?);
    }
    discover(&HostFacts {
        mounts,
        disks,
        probes,
        software,
    })
}

/// Builds the discovery records: one per candidate mount (`candidates`, §3.2, 0.4).
pub fn discover(facts: &HostFacts) -> Result<Vec<StorageDiscovery>, NvStxError> {
    let os = os_disks(&facts.mounts, &facts.disks)?;
    let mut out = Vec::new();
    for m in candidates(&facts.mounts, &facts.software) {
        let disk = disk_of(&facts.disks, m.dev)
            .ok_or(io_err(DiscoveryError::CandidateDeviceUnresolved))?;
        let probe = facts
            .probes
            .iter()
            .find(|p| p.mount_id == m.mount_id)
            .ok_or(io_err(DiscoveryError::CandidateProbeMissing))?;
        let attachment = classify_attachment(disk);
        out.push(StorageDiscovery {
            mount_ref: m.mount_point.clone(),
            fs_uuid: probe.fs_uuid,
            device: disk.identity.clone(),
            attachment,
            size_bytes: probe.size_bytes,
            free_bytes: probe.free_bytes,
            media_class: disk.media_class,
            descriptor: probe.descriptor,
            occupied: probe.occupied,
            qualification: attachment.discovery_qualification(),
            excluded: if os.contains(&disk.name) {
                Some(Exclusion::RootOrOsState)
            } else if is_network_block_device(disk) {
                // SEAM-04 INV-PF-42 OD-PF-23: EBS is network block storage; it is never a candidate for a pool
                Some(Exclusion::NetworkBlockDevice)
            } else {
                None
            },
        });
    }
    Ok(out)
}

/// Why `xfs_fs_uuid` refused a superblock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuperblockError {
    /// Fewer than `XFS_SB_MIN` bytes.
    Short,
    /// Magic is not `XFSB`.
    NotXfs,
}

/// Reads the filesystem UUID (`sb_uuid`, bytes 32..48) from the start of an XFS superblock (§3.2 step 2). The offsets
/// were checked against `blkid -p` and `xfs_admin -u` on a `mkfs.xfs` image (fixture README).
pub fn xfs_fs_uuid(sector0: &[u8]) -> Result<[u8; 16], SuperblockError> {
    let head = sector0.get(..XFS_SB_MIN).ok_or(SuperblockError::Short)?;
    if head.get(..4) != Some(&XFS_SB_MAGIC[..]) {
        return Err(SuperblockError::NotXfs);
    }
    head.get(32..48)
        .and_then(|u| <[u8; 16]>::try_from(u).ok())
        .ok_or(SuperblockError::Short)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_roots_are_the_card_paths() {
        let r = HostRoots::card();
        assert_eq!(r.mountinfo, Path::new("/proc/self/mountinfo"));
        assert_eq!(r.sys, Path::new("/sys"));
        assert_eq!(r.udev_data, Path::new("/run/udev/data"));
    }

    #[test]
    fn candidate_rule() {
        let m = |fstype: &str, root: &str| MountEntry {
            mount_id: 1,
            dev: (8, 1),
            root: root.into(),
            mount_point: "/x".into(),
            fstype: fstype.into(),
            source: "/dev/x".into(),
        };
        assert!(is_candidate(&m("xfs", "/")));
        assert!(!is_candidate(&m("xfs", "/sub")));
        assert!(!is_candidate(&m("ext4", "/")));
    }

    #[test]
    fn ec2_nvme_models_are_never_dpu_pcie() {
        let d = |model: Option<&str>| BlockDeviceFacts {
            name: "nvme1n1".into(),
            dev: (259, 1),
            partitions: Vec::new(),
            nvme_transport: Some("pcie\n".into()),
            nvme_model: model.map(Into::into),
            identity: DeviceIdentity {
                kind: nv_stx_encoded_store::pool::DeviceIdKind::None,
                id: Vec::new(),
                serial: String::new(),
            },
            media_class: MediaClass::Nvme,
        };
        let ebs = d(Some(EBS_MODEL));
        assert_eq!(classify_attachment(&ebs), Attachment::Unknown);
        assert!(is_network_block_device(&ebs));
        let store = d(Some("Amazon EC2 NVMe Instance Storage"));
        assert_eq!(classify_attachment(&store), Attachment::Unknown);
        assert!(!is_network_block_device(&store));
        for local in [None, Some("SAMSUNG MZQL2960HCJR-00A07")] {
            assert_eq!(classify_attachment(&d(local)), Attachment::DpuPcie);
            assert!(!is_network_block_device(&d(local)));
        }
    }
}
