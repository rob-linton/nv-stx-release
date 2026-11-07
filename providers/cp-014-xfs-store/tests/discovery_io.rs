//! CT-PF-32 unit half, I/O side (SEAM-04 0.5 §3.2): `read_mountinfo` and `sysfs::read_disks` feeding `discover`.
//!
//! Oracles:
//! - The mountinfo is fsp01's own, captured verbatim in card window 5. The test reads it from the committed
//!   `evidence/runs/wp-m0-03-window-5-20261101/w51-sysfs-nvme.txt` (#145), checked by sha256.
//! - The sysfs trees are built in a temporary directory, mirroring the layout that same capture shows:
//!   - `nvme0n1` sits under its PCIe controller `nvme0` (transport `pcie`);
//!   - `nvme1n1` is a multipath head under `nvme-subsystem/nvme-subsys1`, behind the fabrics controller `nvme1`
//!     (transport `rdma`).
//!   - The `subsysnqn` values and the controller's own location are this test's choice: the capture shows neither.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use nv_stx_cp_014_xfs_store::discovery::sysfs::{MAX_ATTR, read_disks};
use nv_stx_cp_014_xfs_store::discovery::{
    BlockDeviceFacts, CandidateProbe, DiscoveryError, HostFacts, MountEntry, discover, os_disks,
    parse_mountinfo, read_mountinfo,
};
use nv_stx_encoded_store::pool::{
    Attachment, DescriptorPresence, DeviceIdKind, FabricTransport, MediaClass, Qualification,
};
use nv_stx_errors::NvStxError;

const W51: &str = "evidence/runs/wp-m0-03-window-5-20261101/w51-sysfs-nvme.txt";
const W51_SHA256: &str = "67e95c0e636c2913334edbe5a33af14e30558046a75b6f0ff2b49338ebc25d0b";

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sha256_hex(b: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Harness: the committed window-5 capture, unchanged; its mountinfo lines are those whose third field is `maj:min`.
fn w51_mountinfo() -> String {
    let bytes = fs::read(repo().join(W51)).expect("harness: window-5 capture present");
    assert_eq!(
        sha256_hex(&bytes),
        W51_SHA256,
        "harness: window-5 capture changed"
    );
    String::from_utf8(bytes)
        .unwrap()
        .lines()
        .filter(|l| {
            l.split(' ').nth(2).is_some_and(|f| {
                f.split_once(':').is_some_and(|(a, b)| {
                    !a.is_empty()
                        && !b.is_empty()
                        && a.bytes().all(|c| c.is_ascii_digit())
                        && b.bytes().all(|c| c.is_ascii_digit())
                })
            })
        })
        .map(|l| format!("{l}\n"))
        .collect()
}

/// A fresh, empty directory for one test; removed (permissions restored first) when dropped.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("nvstx-cp014-{}-{name}", std::process::id()));
        if d.exists() {
            restore_perms(&d);
            fs::remove_dir_all(&d).unwrap();
        }
        fs::create_dir_all(&d).unwrap();
        Tree(fs::canonicalize(d).unwrap())
    }
    fn file(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    fn link(&self, rel: &str, target_rel: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::create_dir_all(self.0.join(target_rel)).unwrap();
        symlink(self.0.join(target_rel), p).unwrap();
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        restore_perms(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn restore_perms(d: &Path) {
    for e in walk(d) {
        let m = if e.is_dir() { 0o755 } else { 0o644 };
        let _ = fs::set_permissions(&e, fs::Permissions::from_mode(m));
    }
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = vec![d.to_path_buf()];
    if let Ok(rd) = fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_symlink() {
                continue;
            }
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

const PCI: &str = "devices/pci0000:00/0000:00:00.0/0000:06:00.0/nvme/nvme0";
const SUBSYS: &str = "devices/virtual/nvme-subsystem/nvme-subsys1";
const FABRIC: &str = "devices/virtual/nvme-fabrics/ctl/nvme1";

/// The fsp01 layout of window 5: boot NVMe on PCIe with p1 (`/boot/efi`) and p2 (`/`), the multipath NVMe-oF data
/// disk, the unused eMMC and one loop device.
fn fsp01(name: &str) -> Tree {
    let t = Tree::new(name);
    t.file(&format!("{PCI}/transport"), "pcie\n");
    t.file(&format!("{PCI}/serial"), "FAKE0BOOT001        \n");
    t.file(
        &format!("{PCI}/subsysnqn"),
        "nqn.2014.08.org.nvmexpress:boot\n",
    );
    t.file(&format!("{PCI}/nvme0n1/dev"), "259:0\n");
    t.file(
        &format!("{PCI}/nvme0n1/nguid"),
        "01020304-0506-0708-090a-0b0c0d0e0f10\n",
    );
    for (p, d) in [("nvme0n1p1", "259:1"), ("nvme0n1p2", "259:2")] {
        t.file(&format!("{PCI}/nvme0n1/{p}/partition"), "1\n");
        t.file(&format!("{PCI}/nvme0n1/{p}/dev"), &format!("{d}\n"));
        t.link(&format!("class/block/{p}"), &format!("{PCI}/nvme0n1/{p}"));
    }
    t.link("class/block/nvme0n1", &format!("{PCI}/nvme0n1"));
    t.link("class/nvme/nvme0", PCI);

    t.file(
        &format!("{SUBSYS}/subsysnqn"),
        "nqn.2026-10.fsp01:kingston\n",
    );
    t.file(&format!("{SUBSYS}/serial"), "da7ad15c000000000001\n");
    t.file(&format!("{SUBSYS}/nvme1n1/dev"), "259:4\n");
    t.link("class/block/nvme1n1", &format!("{SUBSYS}/nvme1n1"));
    t.file(&format!("{FABRIC}/transport"), "rdma\n");
    t.file(
        &format!("{FABRIC}/subsysnqn"),
        "nqn.2026-10.fsp01:kingston\n",
    );
    t.link("class/nvme/nvme1", FABRIC);

    t.file(
        "devices/platform/mmc0/mmc0:0001/block/mmcblk0/dev",
        "179:0\n",
    );
    t.link(
        "class/block/mmcblk0",
        "devices/platform/mmc0/mmc0:0001/block/mmcblk0",
    );
    // real loop devices carry queue/rotational, so only the virtual/block rule keeps this one out
    t.file("devices/virtual/block/loop0/dev", "7:0\n");
    t.file("devices/virtual/block/loop0/queue/rotational", "0\n");
    t.link("class/block/loop0", "devices/virtual/block/loop0");
    t
}

fn disk<'a>(ds: &'a [BlockDeviceFacts], n: &str) -> &'a BlockDeviceFacts {
    ds.iter().find(|d| d.name == n).expect(n)
}

fn reason(e: &NvStxError) -> DiscoveryError {
    assert_eq!(e.code().name(), Some("PF_IO"));
    *std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<DiscoveryError>())
        .expect("typed source")
}

fn by_mount<'a>(ms: &'a [MountEntry], p: &str) -> &'a MountEntry {
    ms.iter().find(|m| m.mount_point == p).expect(p)
}

/// fsp01's real mount table parses completely, with the root, EFI and data-disk entries as captured.
#[test]
fn ct_pf_32_unit_fsp01_verbatim_mountinfo_parses() {
    let text = w51_mountinfo();
    let ms = parse_mountinfo(&text).unwrap();
    assert_eq!(ms.len(), 29);
    let root = by_mount(&ms, "/");
    assert_eq!(
        (root.dev, root.fstype.as_str(), root.source.as_str()),
        ((259, 2), "ext4", "/dev/nvme0n1p2")
    );
    assert_eq!(by_mount(&ms, "/boot/efi").dev, (259, 1));
    let data = by_mount(&ms, "/mnt/kingston1tb");
    assert_eq!(
        (
            data.mount_id,
            data.dev,
            data.fstype.as_str(),
            data.root.as_str()
        ),
        (325, (259, 4), "xfs", "/")
    );
    // the same through the file reader
    let t = Tree::new("mountinfo");
    t.file("mountinfo", &text);
    assert_eq!(read_mountinfo(&t.0.join("mountinfo")).unwrap(), ms);
    assert_eq!(
        reason(&read_mountinfo(&t.0.join("absent")).unwrap_err()),
        DiscoveryError::MountinfoUnreadable
    );
}

/// The window-5 card, end to end: one candidate, the NVMe-oF data disk, host-exported over RDMA and development-only;
/// the boot NVMe is the OS disk; the loop device is not a disk.
#[test]
fn ct_pf_32_unit_fsp01_sysfs_and_mountinfo_end_to_end() {
    let t = fsp01("e2e");
    let disks = read_disks(&t.0).unwrap();
    let names: Vec<_> = disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["mmcblk0", "nvme0n1", "nvme1n1"], "loop0 is skipped");

    let boot = disk(&disks, "nvme0n1");
    assert_eq!(boot.dev, (259, 0));
    assert_eq!(boot.partitions, vec![(259, 1), (259, 2)]);
    assert_eq!(boot.nvme_transport.as_deref(), Some("pcie\n"));
    assert_eq!(boot.identity.kind, DeviceIdKind::Nguid);
    assert_eq!(boot.identity.id, (1u8..=16).collect::<Vec<_>>());
    assert_eq!(boot.identity.serial, "FAKE0BOOT001");

    let data = disk(&disks, "nvme1n1");
    assert_eq!(
        (data.dev, data.nvme_transport.as_deref()),
        ((259, 4), Some("rdma\n"))
    );
    assert_eq!(
        (data.identity.kind, data.identity.serial.as_str()),
        (DeviceIdKind::None, "da7ad15c000000000001")
    );
    assert_eq!(
        (
            disk(&disks, "mmcblk0").media_class,
            disk(&disks, "mmcblk0").nvme_transport.clone()
        ),
        (MediaClass::Emmc, None)
    );

    let mounts = parse_mountinfo(&w51_mountinfo()).unwrap();
    assert_eq!(
        os_disks(&mounts, &disks)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        ["nvme0n1"]
    );
    let probe = CandidateProbe {
        mount_id: 325,
        // fsp01's udev record is not read yet (OD-PF-22): absent must stay absent through discover()
        fs_uuid: None,
        size_bytes: 1,
        free_bytes: 1,
        descriptor: DescriptorPresence::None,
        occupied: true,
    };
    let rs = discover(&HostFacts {
        mounts,
        disks,
        probes: vec![probe],
        software: Vec::new(),
    })
    .unwrap();
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].mount_ref, "/mnt/kingston1tb");
    assert_eq!(
        rs[0].fs_uuid, None,
        "absent UUID is reported absent, never guessed"
    );
    assert_eq!(
        rs[0].attachment,
        Attachment::HostExported {
            transport: FabricTransport::Rdma
        }
    );
    assert_eq!(rs[0].qualification, Qualification::DevelopmentOnly);
    assert_eq!((rs[0].excluded, rs[0].enrollable()), (None, true));
}

fn data_transport(t: &Tree) -> Option<String> {
    disk(&read_disks(&t.0).unwrap(), "nvme1n1")
        .nvme_transport
        .clone()
}

/// The multipath rule: every controller sharing the subsystem NQN counts, and any non-`pcie` path wins.
#[test]
fn ct_pf_32_unit_multipath_rule() {
    // a PCIe path does not make the device DPU-owned while another path is host-exported, whichever sorts first:
    // here the first controller (nvme1) is PCIe and the second (nvme2) RDMA, so a "first controller wins" reader fails
    let t = fsp01("mp-mixed");
    t.file(&format!("{FABRIC}/transport"), "pcie\n");
    t.file("devices/x/nvme2/transport", "rdma\n");
    t.file("devices/x/nvme2/subsysnqn", "nqn.2026-10.fsp01:kingston\n");
    t.link("class/nvme/nvme2", "devices/x/nvme2");
    assert_eq!(data_transport(&t).as_deref(), Some("rdma\n"));

    // all paths PCIe: pcie
    let t = fsp01("mp-allpcie");
    t.file(&format!("{FABRIC}/transport"), "pcie\n");
    assert_eq!(data_transport(&t).as_deref(), Some("pcie\n"));

    // no controller with the subsystem's NQN: unknown
    let t = fsp01("mp-nqn");
    t.file(&format!("{FABRIC}/subsysnqn"), "nqn.other\n");
    assert_eq!(data_transport(&t), None);

    // subsystem NQN unreadable: unknown
    let t = fsp01("mp-nosubnqn");
    fs::remove_file(t.0.join(SUBSYS).join("subsysnqn")).unwrap();
    assert_eq!(data_transport(&t), None);
}

/// Fail closed on stacked or software root devices; paired with the plain fsp01 tree resolving its OS disk.
#[test]
fn ct_pf_32_unit_stacked_root_fails_closed() {
    let root_on = |t: &Tree, dev: &str| {
        let disks = read_disks(&t.0).unwrap();
        let ms = parse_mountinfo(&format!("74 1 {dev} / / rw - ext4 /dev/x rw\n")).unwrap();
        os_disks(&ms, &disks).map(|s| s.into_iter().collect::<Vec<_>>())
    };
    let t = fsp01("stacked");
    assert_eq!(root_on(&t, "259:2").unwrap(), ["nvme0n1"]);

    // device-mapper root: a software block device, never a disk
    t.file("devices/virtual/block/dm-0/dev", "253:0\n");
    t.file("devices/virtual/block/dm-0/queue/rotational", "0\n");
    t.link("class/block/dm-0", "devices/virtual/block/dm-0");
    assert_eq!(
        reason(&root_on(&t, "253:0").unwrap_err()),
        DiscoveryError::OsDeviceUnresolved
    );

    // a stacked device outside virtual/block (non-empty slaves/), with a media class it would otherwise get
    t.file("devices/platform/stk/block/stk0/dev", "252:0\n");
    t.file("devices/platform/stk/block/stk0/queue/rotational", "0\n");
    t.link(
        "devices/platform/stk/block/stk0/slaves/nvme0n1p2",
        &format!("{PCI}/nvme0n1/nvme0n1p2"),
    );
    t.link("class/block/stk0", "devices/platform/stk/block/stk0");
    assert!(read_disks(&t.0).unwrap().iter().all(|d| d.name != "stk0"));
    assert_eq!(
        reason(&root_on(&t, "252:0").unwrap_err()),
        DiscoveryError::OsDeviceUnresolved
    );
}

/// Media class from `rotational` (a disk without it is left out); serials trimmed; a missing `dev` skips the entry.
#[test]
fn ct_pf_32_unit_media_identity_and_hidden_entries() {
    let t = fsp01("media");
    t.file("devices/pci/sda/dev", "8:0\n");
    t.file("devices/pci/sda/queue/rotational", "1\n");
    t.link("class/block/sda", "devices/pci/sda");
    t.file("devices/pci/sdb/dev", "8:16\n");
    t.file("devices/pci/sdb/queue/rotational", "0\n");
    t.link("class/block/sdb", "devices/pci/sdb");
    t.file("devices/pci/sdc/dev", "8:32\n");
    t.link("class/block/sdc", "devices/pci/sdc");
    // a hidden per-path namespace without `dev`
    t.link("class/block/nvme1c1n1", &format!("{FABRIC}/nvme1c1n1"));
    let ds = read_disks(&t.0).unwrap();
    assert_eq!(disk(&ds, "sda").media_class, MediaClass::Hdd);
    assert_eq!(disk(&ds, "sdb").media_class, MediaClass::Ssd);
    assert!(ds.iter().all(|d| d.name != "sdc" && d.name != "nvme1c1n1"));
    assert_eq!(disk(&ds, "sda").nvme_transport, None);

    // an all-zero NGUID is no identity
    t.file(
        &format!("{PCI}/nvme0n1/nguid"),
        "00000000-0000-0000-0000-000000000000\n",
    );
    assert_eq!(
        disk(&read_disks(&t.0).unwrap(), "nvme0n1").identity.kind,
        DeviceIdKind::None
    );
}

/// Bounds and refusals: an oversized attribute, a malformed `dev`, a missing `class/block`; the reader only needs
/// read access.
#[test]
fn ct_pf_32_unit_sysfs_bounds_and_read_only() {
    let t = fsp01("bounds");
    t.file(&format!("{PCI}/serial"), &"x".repeat(MAX_ATTR + 1));
    assert_eq!(
        reason(&read_disks(&t.0).unwrap_err()),
        DiscoveryError::SysfsAttributeTooLarge
    );

    let t = fsp01("malformed");
    t.file(&format!("{SUBSYS}/nvme1n1/dev"), "259-4\n");
    assert_eq!(
        reason(&read_disks(&t.0).unwrap_err()),
        DiscoveryError::SysfsMalformed
    );

    let t = Tree::new("empty");
    assert_eq!(
        reason(&read_disks(&t.0).unwrap_err()),
        DiscoveryError::SysfsUnreadable
    );

    // read-only tree: same result as writable, so the reader needs no write access (as root the mode does not bind,
    // and the assertion holds trivially)
    let t = fsp01("readonly");
    let want = read_disks(&t.0).unwrap();
    for e in walk(&t.0) {
        let m = if e.is_dir() { 0o555 } else { 0o444 };
        fs::set_permissions(&e, fs::Permissions::from_mode(m)).unwrap();
    }
    assert_eq!(read_disks(&t.0).unwrap(), want);
}
