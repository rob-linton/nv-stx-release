//! CT-PF-32 unit half, end to end (SEAM-04 0.6 §3.2 steps 1-5): `discover_host` from a fake host's mountinfo, sysfs
//! tree and udev database. The layout mirrors fsp01's (card window 5): the boot NVMe on PCIe holds `/`, and the data
//! disk is a multipath NVMe-oF/RDMA namespace. The data disk takes the real device number of a temporary directory
//! that stands in for its mount, so the probe's mount-identity check runs against a real `fstat`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use nv_stx_cp_014_xfs_store::discovery::sysfs::read_disks;
use nv_stx_cp_014_xfs_store::discovery::{HostRoots, discover_host, read_mountinfo};
use nv_stx_cp_014_xfs_store::probe::ProbeError;
use nv_stx_encoded_store::pool::{
    Attachment, DescriptorPresence, FabricTransport, Qualification, ReportedUuid, UuidSource,
};
use nv_stx_errors::NvStxError;

const UUID: &str = "835795b2-a3af-48a4-a664-ee111e32d498";
const UUID_BYTES: [u8; 16] = [
    0x83, 0x57, 0x95, 0xb2, 0xa3, 0xaf, 0x48, 0xa4, 0xa6, 0x64, 0xee, 0x11, 0x1e, 0x32, 0xd4, 0x98,
];
const PCI: &str = "devices/pci0000:00/0000:06:00.0/nvme/nvme0";
const SUBSYS: &str = "devices/virtual/nvme-subsystem/nvme-subsys1";
const FABRIC: &str = "devices/virtual/nvme-fabrics/ctl/nvme1";

/// A fresh directory tree for one test; removed when dropped.
struct Host {
    root: PathBuf,
    mnt: PathBuf,
    dev: (u32, u32),
}

impl Host {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("nvstx-cp014-host-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("mnt")).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let mnt = root.join("mnt");
        let d = fs::metadata(&mnt).unwrap().dev();
        let h = Host {
            dev: (rustix::fs::major(d), rustix::fs::minor(d)),
            root,
            mnt,
        };
        h.sysfs();
        h
    }

    fn file(&self, rel: &str, body: &str) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn link(&self, rel: &str, target: &str) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::create_dir_all(self.root.join(target)).unwrap();
        symlink(self.root.join(target), p).unwrap();
    }

    /// The window-5 sysfs layout, with the data disk on the mount directory's device number.
    fn sysfs(&self) {
        self.file(&format!("sys/{PCI}/transport"), "pcie\n");
        self.file(&format!("sys/{PCI}/nvme0n1/dev"), "259:0\n");
        self.file(&format!("sys/{PCI}/nvme0n1/nvme0n1p2/partition"), "2\n");
        self.file(&format!("sys/{PCI}/nvme0n1/nvme0n1p2/dev"), "259:2\n");
        self.link("sys/class/block/nvme0n1", &format!("sys/{PCI}/nvme0n1"));
        self.link(
            "sys/class/block/nvme0n1p2",
            &format!("sys/{PCI}/nvme0n1/nvme0n1p2"),
        );
        self.link("sys/class/nvme/nvme0", &format!("sys/{PCI}"));
        self.file(&format!("sys/{SUBSYS}/subsysnqn"), "nqn.kingston\n");
        self.file(
            &format!("sys/{SUBSYS}/nvme1n1/dev"),
            &format!("{}:{}\n", self.dev.0, self.dev.1),
        );
        self.link("sys/class/block/nvme1n1", &format!("sys/{SUBSYS}/nvme1n1"));
        self.file(&format!("sys/{FABRIC}/transport"), "rdma\n");
        self.file(&format!("sys/{FABRIC}/subsysnqn"), "nqn.kingston\n");
        self.link("sys/class/nvme/nvme1", &format!("sys/{FABRIC}"));
        fs::create_dir_all(self.root.join("udev")).unwrap();
    }

    fn mountinfo(&self, extra: &str) {
        let (ma, mi) = self.dev;
        let text = format!(
            "74 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
             325 74 {ma}:{mi} / {} rw,relatime shared:613 - xfs /dev/nvme1n1 rw,attr2,inode64\n{extra}",
            self.mnt.display()
        );
        self.file("mountinfo", &text);
    }

    fn udev(&self) {
        self.file(
            &format!("udev/b{}:{}", self.dev.0, self.dev.1),
            &format!("E:ID_FS_TYPE=xfs\nE:ID_FS_UUID={UUID}\n"),
        );
    }

    fn roots(&self) -> HostRoots {
        HostRoots {
            mountinfo: self.root.join("mountinfo"),
            sys: self.root.join("sys"),
            udev_data: self.root.join("udev"),
        }
    }

    /// Harness: the fake host resolves (the data disk is listed, the mount table parses) before it is trusted.
    fn healthy(&self) {
        let disks = read_disks(&self.root.join("sys")).expect("harness: sysfs tree reads");
        assert!(
            disks
                .iter()
                .any(|d| d.name == "nvme1n1" && d.dev == self.dev),
            "harness: data disk resolves"
        );
        read_mountinfo(&self.root.join("mountinfo")).expect("harness: mountinfo parses");
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn probe_reason(e: &NvStxError) -> ProbeError {
    assert_eq!(e.code().name(), Some("PF_IO"));
    *std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<ProbeError>())
        .expect("typed source")
}

/// One call from the host's files to the record: the NVMe-oF data disk, host-exported over RDMA, development-only,
/// with udev's UUID; then the same with the udev record gone (absent, never guessed).
#[test]
fn ct_pf_32_unit_discover_host_end_to_end() {
    let h = Host::new("e2e");
    h.mountinfo("");
    h.udev();
    h.healthy();
    let rs = discover_host(&h.roots(), [7; 16]).unwrap();
    assert_eq!(rs.len(), 1, "{rs:?}");
    let r = &rs[0];
    assert_eq!(Path::new(&r.mount_ref), h.mnt);
    assert_eq!(
        r.attachment,
        Attachment::HostExported {
            transport: FabricTransport::Rdma
        }
    );
    assert_eq!(r.qualification, Qualification::DevelopmentOnly);
    assert_eq!(
        r.fs_uuid,
        Some(ReportedUuid {
            uuid: UUID_BYTES,
            source: UuidSource::Udev
        })
    );
    assert_eq!(
        (r.descriptor, r.occupied, r.excluded),
        (DescriptorPresence::None, false, None)
    );

    fs::remove_file(h.root.join(format!("udev/b{}:{}", h.dev.0, h.dev.1))).unwrap();
    let rs = discover_host(&h.roots(), [7; 16]).unwrap();
    assert_eq!(rs[0].fs_uuid, None);
}

/// Only candidates are probed and reported: an ext4 mount and a bind mount (root `/sub`) of paths that do not exist
/// are neither probed (which would fail) nor reported; a candidate whose mount moved fails the whole call.
#[test]
fn ct_pf_32_unit_discover_host_candidates_and_fail_closed() {
    let h = Host::new("cand");
    let (ma, mi) = h.dev;
    let missing = h.root.join("missing");
    h.mountinfo(&format!(
        "326 74 {ma}:{mi} / {m} rw - ext4 /dev/nvme1n1 rw\n327 74 {ma}:{mi} /sub {m}2 rw - xfs /dev/nvme1n1 rw\n",
        m = missing.display()
    ));
    h.udev();
    h.healthy();
    let rs = discover_host(&h.roots(), [7; 16]).unwrap();
    assert_eq!(rs.len(), 1, "only the real candidate: {rs:?}");
    assert_eq!(Path::new(&rs[0].mount_ref), h.mnt);

    // a candidate whose recorded device is not the directory's: the probe's MountChanged is not swallowed
    h.mountinfo(&format!(
        "328 74 259:9 / {} rw - xfs /dev/nvme9n1 rw\n",
        h.mnt.display()
    ));
    let e = discover_host(&h.roots(), [7; 16]).unwrap_err();
    assert_eq!(probe_reason(&e), ProbeError::MountChanged);
}
