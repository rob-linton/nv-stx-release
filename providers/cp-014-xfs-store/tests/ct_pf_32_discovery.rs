//! CT-PF-32 unit half and CT-DEP-47 unit half (SEAM-04 0.4 §3.2; SEAM-19 CT-DEP-47): attachment classification,
//! discovery qualification, the root/OS-state exclusion and the XFS superblock UUID read, off card.
//!
//! The fsp01 facts below come from `evidence/runs/m0-fsp01-probe-20261101-s1/probe-record.v0.json`:
//! - `nvme0n1`: KIOXIA BG4, a 12-character upper-case serial; p1 `/boot/efi`, p2 `/` ext4;
//! - `nvme1n1`: model "Linux" (NVMe-oF target), a 20-hex-digit serial; XFS at `/mnt/kingston1tb`, reached over
//!   NVMe-oF/RDMA;
//! - `mmcblk0`: unused.
//!
//! The serials are synthetic stand-ins of the same length and character classes since 5 November 2026 (XO order:
//! hardware serials are kept out of the tree; the record's own values are now redacted).
//!
//! The mountinfo lines and device numbers are constructed from those facts, not captured verbatim, and the
//! `transport` value `rdma` is the expected sysfs value. Reading fsp01's `/sys/class/nvme/nvme*/transport` is the
//! real-card half.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use nv_stx_cp_014_xfs_store::discovery::{
    BlockDeviceFacts, CandidateProbe, DiscoveryError, HostFacts, SuperblockError,
    classify_attachment, discover, os_disks, parse_mountinfo, xfs_fs_uuid,
};
use nv_stx_encoded_store::pool::{
    Attachment, DescriptorPresence, DeviceIdKind, DeviceIdentity, Exclusion, FabricTransport,
    MediaClass, Qualification, ReportedUuid, StorageDiscovery, UuidSource,
};
use nv_stx_errors::{NvStxError, pf};

const FSP01_MOUNTINFO: &str = "\
25 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,nodioread_nolock,nodelalloc
26 25 259:1 / /boot/efi rw,relatime shared:2 - vfat /dev/nvme0n1p1 rw,fmask=0077
27 25 0:24 / /proc rw,nosuid,nodev,noexec shared:3 - proc proc rw
101 25 259:3 / /mnt/kingston1tb rw,relatime shared:50 - xfs /dev/nvme1n1 rw,attr2,inode64,logbufs=8,logbsize=32k,noquota
";

/// The fs UUID that `blkid` and `xfs_admin` reported for the superblock fixture (fixtures/xfs-sb/README.md).
const FIXTURE_UUID: [u8; 16] = [
    0x3f, 0x1c, 0x2d, 0x4e, 0x5a, 0x6b, 0x4c, 0x7d, 0x8e, 0x9f, 0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5,
];

fn ident(serial: &str) -> DeviceIdentity {
    DeviceIdentity {
        kind: DeviceIdKind::None,
        id: Vec::new(),
        serial: serial.into(),
    }
}

fn disk(
    name: &str,
    dev: (u32, u32),
    parts: &[(u32, u32)],
    transport: Option<&str>,
) -> BlockDeviceFacts {
    BlockDeviceFacts {
        name: name.into(),
        dev,
        partitions: parts.to_vec(),
        nvme_transport: transport.map(Into::into),
        nvme_model: None,
        identity: ident(name),
        media_class: if name.starts_with("mmc") {
            MediaClass::Emmc
        } else {
            MediaClass::Nvme
        },
    }
}

fn probe(mount_id: u64) -> CandidateProbe {
    CandidateProbe {
        mount_id,
        fs_uuid: Some(ReportedUuid {
            uuid: FIXTURE_UUID,
            source: UuidSource::Udev,
        }),
        size_bytes: 1_000_000_000_000,
        free_bytes: 900_000_000_000,
        descriptor: DescriptorPresence::None,
        occupied: true,
    }
}

fn fsp01() -> HostFacts {
    let mut nvme0 = disk("nvme0n1", (259, 0), &[(259, 1), (259, 2)], Some("pcie\n"));
    nvme0.identity = ident("FAKE0BOOT001");
    let mut nvme1 = disk("nvme1n1", (259, 3), &[], Some("rdma\n"));
    nvme1.identity = ident("da7ad15c000000000001");
    HostFacts {
        mounts: parse_mountinfo(FSP01_MOUNTINFO).unwrap(),
        disks: vec![nvme0, nvme1, disk("mmcblk0", (179, 0), &[], None)],
        probes: vec![probe(101)],
        software: Vec::new(),
    }
}

fn source<E: std::error::Error + Copy + 'static>(e: &NvStxError) -> E {
    *std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<E>())
        .expect("typed source")
}

fn by_mount<'a>(rs: &'a [StorageDiscovery], m: &str) -> &'a StorageDiscovery {
    rs.iter().find(|r| r.mount_ref == m).unwrap()
}

/// CT-PF-32 (unit): fsp01's NVMe-oF data disk is host-exported over RDMA and development-only; the boot disk is not
/// an XFS candidate; the eMMC has no mount and is not reported.
#[test]
fn ct_pf_32_unit_fsp01_host_exported_is_development_only() {
    let rs = discover(&fsp01()).unwrap();
    assert_eq!(rs.len(), 1, "{rs:?}");
    let r = &rs[0];
    assert_eq!(r.mount_ref, "/mnt/kingston1tb");
    assert_eq!(r.device.serial, "da7ad15c000000000001");
    assert_eq!(
        r.attachment,
        Attachment::HostExported {
            transport: FabricTransport::Rdma
        }
    );
    assert_eq!(r.qualification, Qualification::DevelopmentOnly);
    assert_eq!(r.attachment.class().code(), 3);
    assert_eq!((r.excluded, r.enrollable()), (None, true));
    assert_eq!(
        r.fs_uuid,
        Some(ReportedUuid {
            uuid: FIXTURE_UUID,
            source: UuidSource::Udev
        })
    );
}

/// CT-DEP-47 (unit): the host-exported attachment is not DPU-owned, so SEAM-26 `qualification_eligible` is false
/// for it; a DPU PCIe attachment is DPU-owned yet still `unqualified` at discovery.
#[test]
fn ct_dep_47_unit_host_exported_not_qualification_eligible() {
    let r = discover(&fsp01()).unwrap().remove(0);
    assert!(!r.attachment.is_dpu_owned());
    let mut h = fsp01();
    h.disks[1].nvme_transport = Some("pcie\n".into());
    let p = discover(&h).unwrap().remove(0);
    assert_eq!(p.attachment, Attachment::DpuPcie);
    assert!(p.attachment.is_dpu_owned());
    assert_eq!(p.qualification, Qualification::Unqualified);
}

/// The §3.2 step 3 table (0.4), copied here as the independent source: (transport, attachment, qualification).
fn table() -> Vec<(Option<&'static str>, Attachment, Qualification)> {
    let he = |t| Attachment::HostExported { transport: t };
    let dev = Qualification::DevelopmentOnly;
    let unq = Qualification::Unqualified;
    vec![
        (Some("pcie"), Attachment::DpuPcie, unq),
        (Some("pcie\n"), Attachment::DpuPcie, unq),
        (Some("rdma\n"), he(FabricTransport::Rdma), dev),
        (Some("tcp\n"), he(FabricTransport::Tcp), dev),
        (Some("fc\n"), he(FabricTransport::Fc), dev),
        (Some("loop\n"), he(FabricTransport::Loop), dev),
        (Some("PCIE\n"), Attachment::Unknown, unq),
        (Some("pcie \n"), Attachment::Unknown, unq),
        (Some(" pcie"), Attachment::Unknown, unq),
        (Some("pcie\n\n"), Attachment::Unknown, unq),
        (Some(""), Attachment::Unknown, unq),
        (Some("nvme"), Attachment::Unknown, unq),
        (None, Attachment::Unknown, unq),
    ]
}

/// Runs the table against a classifier and returns the cases it got wrong.
fn misses(classify: &dyn Fn(&BlockDeviceFacts) -> Attachment) -> Vec<String> {
    table()
        .into_iter()
        .filter_map(|(t, want, q)| {
            let got = classify(&disk("nvmeXn1", (259, 9), &[], t));
            (got != want || got.discovery_qualification() != q).then(|| format!("{t:?}: {got:?}"))
        })
        .collect()
}

/// CT-PF-32 (unit): every row of the transport table, and no row yields production.
#[test]
fn ct_pf_32_unit_transport_table() {
    assert!(
        misses(&classify_attachment).is_empty(),
        "{:?}",
        misses(&classify_attachment)
    );
    for (t, _, _) in table() {
        let a = classify_attachment(&disk("n", (1, 1), &[], t));
        assert_ne!(
            a.discovery_qualification(),
            Qualification::Production,
            "{t:?}"
        );
    }
}

/// Falsification (F16): the table must catch a classifier that treats every NVMe as PCIe, and one that matches
/// loosely (trim plus lower case), so the cases above can fail.
#[test]
fn ct_pf_32_unit_falsification_broken_classifiers_are_caught() {
    let every_nvme_is_pcie = |d: &BlockDeviceFacts| {
        if d.nvme_transport.is_some() {
            Attachment::DpuPcie
        } else {
            Attachment::Unknown
        }
    };
    let loose = |d: &BlockDeviceFacts| {
        let mut d = d.clone();
        d.nvme_transport = d.nvme_transport.map(|t| t.trim().to_lowercase());
        classify_attachment(&d)
    };
    let a = misses(&every_nvme_is_pcie);
    let b = misses(&loose);
    assert!(a.iter().any(|m| m.contains("rdma")), "{a:?}");
    assert!(b.iter().any(|m| m.contains("PCIE")), "{b:?}");
    // and the broken classifier changes the fsp01 verdict itself
    let h = fsp01();
    assert_eq!(every_nvme_is_pcie(&h.disks[1]), Attachment::DpuPcie);
}

/// INV-PF-44: an XFS partition on the boot disk is reported excluded (`RootOrOsState`) and not enrollable, while
/// the data disk next to it stays a candidate; a bind mount of a subdirectory is never a candidate.
#[test]
fn ct_pf_32_unit_root_disk_xfs_partition_excluded() {
    let mut h = fsp01();
    h.disks[0].partitions.push((259, 4));
    h.mounts.extend(
        parse_mountinfo(
            "102 25 259:4 / /data rw - xfs /dev/nvme0n1p3 rw\n\
             103 25 259:3 /sub /bind rw - xfs /dev/nvme1n1 rw\n",
        )
        .unwrap(),
    );
    h.probes.push(probe(102));
    let rs = discover(&h).unwrap();
    assert_eq!(rs.len(), 2, "the bind mount is not a candidate: {rs:?}");
    let boot = by_mount(&rs, "/data");
    assert_eq!(boot.excluded, Some(Exclusion::RootOrOsState));
    assert!(!boot.enrollable());
    // the boot disk is PCIe: DPU-attached, still never enrollable because it holds the OS
    assert_eq!(boot.attachment, Attachment::DpuPcie);
    let data = by_mount(&rs, "/mnt/kingston1tb");
    assert_eq!((data.excluded, data.enrollable()), (None, true));
    assert_eq!(
        os_disks(&h.mounts, &h.disks)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["nvme0n1".to_string()]
    );
}

/// Every OS mount point marks its disk: `/boot/efi` alone (root elsewhere) still excludes the disk it sits on.
#[test]
fn ct_pf_32_unit_each_os_mount_point_marks_its_disk() {
    for mp in ["/", "/boot", "/boot/efi", "/var", "/var/lib/nv-stx"] {
        let line = format!("5 1 8:1 / {mp} rw - ext4 /dev/sda1 rw\n");
        let mounts = parse_mountinfo(&line).unwrap();
        let disks = vec![disk("sda", (8, 0), &[(8, 1)], None)];
        assert_eq!(
            os_disks(&mounts, &disks).unwrap().len(),
            1,
            "{mp} must mark sda"
        );
    }
    let mounts = parse_mountinfo("5 1 8:1 / /srv/data rw - xfs /dev/sda1 rw\n").unwrap();
    assert!(
        os_disks(&mounts, &[disk("sda", (8, 0), &[(8, 1)], None)])
            .unwrap()
            .is_empty()
    );
}

/// Fail closed: an OS mount on a device no disk owns (device-mapper here) fails discovery instead of leaving the OS
/// disk unexcluded; an XFS candidate without a disk or without a probe fails it too. The fsp01 test is the paired
/// positive.
#[test]
fn ct_pf_32_unit_unresolved_devices_fail_closed() {
    let mut h = fsp01();
    h.mounts[0].dev = (253, 0);
    let e = discover(&h).unwrap_err();
    assert_eq!(e.code().name(), Some("PF_IO"));
    assert_eq!(
        source::<DiscoveryError>(&e),
        DiscoveryError::OsDeviceUnresolved
    );

    let mut h = fsp01();
    h.mounts[3].dev = (253, 1);
    let e = discover(&h).unwrap_err();
    assert_eq!(
        source::<DiscoveryError>(&e),
        DiscoveryError::CandidateDeviceUnresolved
    );

    let mut h = fsp01();
    h.probes.clear();
    let e = discover(&h).unwrap_err();
    assert_eq!(
        source::<DiscoveryError>(&e),
        DiscoveryError::CandidateProbeMissing
    );

    // btrfs reports an anonymous major-0 device while its source is the real disk: fail closed, never skip it
    let mut h = fsp01();
    h.mounts[0].dev = (0, 31);
    h.mounts[0].fstype = "btrfs".into();
    let e = discover(&h).unwrap_err();
    assert_eq!(
        source::<DiscoveryError>(&e),
        DiscoveryError::OsDeviceUnresolved
    );
    // paired positive: a genuinely virtual OS mount (tmpfs on /var) is skipped and the result is unchanged
    let mut h = fsp01();
    h.mounts
        .extend(parse_mountinfo("40 25 0:40 / /var rw - tmpfs tmpfs rw\n").unwrap());
    assert_eq!(discover(&h).unwrap(), discover(&fsp01()).unwrap());
}

/// mountinfo parsing: octal escapes decode, optional fields are skipped, and malformed lines fail the whole parse
/// with their line number.
#[test]
fn ct_pf_32_unit_mountinfo_escapes_and_bounds() {
    let m = parse_mountinfo(
        "7 1 259:3 / /mnt/with\\040space\\134x rw shared:1 master:2 - xfs /dev/nvme1n1 rw\n",
    )
    .unwrap();
    assert_eq!(m[0].mount_point, "/mnt/with space\\x");
    assert_eq!(
        (m[0].mount_id, m[0].dev, m[0].fstype.as_str()),
        (7, (259, 3), "xfs")
    );
    assert!(parse_mountinfo("").unwrap().is_empty());

    for (text, line) in [
        (
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 8:2 / /x rw xfs /dev/sda2 rw\n",
            2,
        ),
        ("1 1 8:1 / /bad\\08 rw - ext4 /dev/sda1 rw\n", 1),
        ("1 1 8:1 / /bad\\4 rw - ext4 /dev/sda1 rw\n", 1),
        ("1 1 8 / / rw - ext4 /dev/sda1 rw\n", 1),
        ("x 1 8:1 / / rw - ext4 /dev/sda1 rw\n", 1),
        ("1 1 8:1 / / rw - ext4\n", 1),
        ("1 1 8:1 / - ext4 /dev/sda1 rw\n", 1),
    ] {
        let e = parse_mountinfo(text).unwrap_err();
        assert_eq!(e.code().name(), Some("PF_IO"));
        assert_eq!(
            source::<DiscoveryError>(&e),
            DiscoveryError::MountinfoMalformed(line),
            "{text}"
        );
    }
    let long = format!("1 1 8:1 / /{} rw - xfs /dev/sda1 rw\n", "a".repeat(5000));
    assert_eq!(
        source::<DiscoveryError>(&parse_mountinfo(&long).unwrap_err()),
        DiscoveryError::MountinfoTooLarge
    );
    // the refusal renders no mount path or reason: its text equals a bare PF_IO (SEAM-20 INV-ERR-05)
    let e = parse_mountinfo("1 1 8:1 / /secret-path rw xfs\n").unwrap_err();
    assert_eq!(
        e.to_string(),
        NvStxError::builder(pf::PF_IO).build().to_string()
    );
}

/// Harness: loads the superblock fixture and checks its length and CRC32C (fixtures/xfs-sb/README.md) before use;
/// a mismatch is a broken fixture, not a product result.
fn sector0() -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/xfs-sb/pool-3f1c2d4e.sector0.hex");
    let text = std::fs::read_to_string(&p).expect("superblock fixture present");
    let hex: String = text.split_whitespace().collect();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    assert_eq!(bytes.len(), 512, "harness: fixture length");
    assert_eq!(
        nv_stx_format::crc32c::crc32c(&bytes),
        0xf174_bd57,
        "harness: fixture CRC32C"
    );
    bytes
}

/// §3.2 step 2: the fs UUID read from a real `mkfs.xfs` superblock equals what `blkid` and `xfs_admin` reported; a
/// zeroed sector, a flipped magic and a short read are refused.
#[test]
fn ct_pf_32_unit_xfs_superblock_uuid() {
    let s = sector0();
    assert_eq!(xfs_fs_uuid(&s).unwrap(), FIXTURE_UUID);
    assert_eq!(xfs_fs_uuid(&s[..48]).unwrap(), FIXTURE_UUID);
    assert_eq!(xfs_fs_uuid(&[0u8; 512]), Err(SuperblockError::NotXfs));
    let mut m = s.clone();
    m[0] ^= 0x01;
    assert_eq!(xfs_fs_uuid(&m), Err(SuperblockError::NotXfs));
    assert_eq!(xfs_fs_uuid(&s[..47]), Err(SuperblockError::Short));
}
