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

use nv_stx_cp_014_xfs_store::discovery::sysfs::{read_disks, read_software_devices};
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

/// How the data disk (on the mount directory's device number) is attached.
enum Data {
    /// fsp01's: a multipath NVMe-oF/RDMA namespace.
    Fabric,
    /// A plain namespace under a PCIe controller with this `model` attribute (as sysfs reads it, padding included).
    Pcie(&'static str),
}

/// The controller of a plain PCIe data disk; the layout is b1's EBS volume as read on 7 November 2026
/// (`/sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0/nvme0n1`), on another slot.
const DATA_PCI: &str = "devices/pci0000:00/0000:00:1f.0/nvme/nvme2";

impl Host {
    fn new(name: &str) -> Self {
        Self::with(name, Data::Fabric)
    }

    fn with(name: &str, data: Data) -> Self {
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
        h.sysfs(&data);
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
    fn sysfs(&self, data: &Data) {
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
        let dev = format!("{}:{}\n", self.dev.0, self.dev.1);
        match data {
            Data::Fabric => {
                self.file(&format!("sys/{SUBSYS}/subsysnqn"), "nqn.kingston\n");
                self.file(&format!("sys/{SUBSYS}/nvme1n1/dev"), &dev);
                self.link("sys/class/block/nvme1n1", &format!("sys/{SUBSYS}/nvme1n1"));
                self.file(&format!("sys/{FABRIC}/transport"), "rdma\n");
                self.file(&format!("sys/{FABRIC}/subsysnqn"), "nqn.kingston\n");
                self.link("sys/class/nvme/nvme1", &format!("sys/{FABRIC}"));
            }
            Data::Pcie(model) => {
                self.file(&format!("sys/{DATA_PCI}/transport"), "pcie\n");
                self.file(&format!("sys/{DATA_PCI}/model"), model);
                self.file(&format!("sys/{DATA_PCI}/nvme1n1/dev"), &dev);
                self.link(
                    "sys/class/block/nvme1n1",
                    &format!("sys/{DATA_PCI}/nvme1n1"),
                );
                self.link("sys/class/nvme/nvme2", &format!("sys/{DATA_PCI}"));
            }
        }
        fs::create_dir_all(self.root.join("udev")).unwrap();
    }

    /// A loop device as the kernel lists it: under `devices/virtual/block`, with `queue/rotational` and an empty
    /// `slaves/` (fsp01 and b1 both list `loop0`..`loop7` there).
    fn loop_device(&self, n: u32) {
        let d = format!("sys/devices/virtual/block/loop{n}");
        self.file(&format!("{d}/dev"), &format!("7:{n}\n"));
        self.file(&format!("{d}/queue/rotational"), "0\n");
        fs::create_dir_all(self.root.join(format!("{d}/slaves"))).unwrap();
        self.link(&format!("sys/class/block/loop{n}"), &d);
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

/// A mounted loop image is not a candidate (SEAM-04 §3.2): the pass still discovers the real data disk. The loop
/// mount's path does not exist, so probing it would fail the call; it is neither probed nor reported. Paired: an XFS
/// mount on a stacked device (device-mapper over the boot disk) in the same directory still fails the pass closed.
#[test]
fn ct_pf_32_unit_loop_mount_is_skipped_and_the_real_disk_is_discovered() {
    let h = Host::new("loop");
    h.loop_device(0);
    h.loop_device(1);
    let gone = h.root.join("loop-image-mnt");
    h.mountinfo(&format!(
        "401 74 7:0 / {} rw,relatime - xfs /dev/loop0 rw,attr2,inode64\n",
        gone.display()
    ));
    h.udev();
    h.healthy();
    assert_eq!(
        read_software_devices(&h.root.join("sys")).unwrap(),
        [(7, 0), (7, 1)],
        "harness: both loop devices are listed as software devices"
    );
    let rs = discover_host(&h.roots(), [7; 16]).unwrap();
    assert_eq!(rs.len(), 1, "only the real disk: {rs:?}");
    assert_eq!(Path::new(&rs[0].mount_ref), h.mnt);
    assert_eq!(
        rs[0].attachment,
        Attachment::HostExported {
            transport: FabricTransport::Rdma
        }
    );

    // device-mapper is under devices/virtual/block too, but stacked: never a software device, so still unresolved
    let dm = "sys/devices/virtual/block/dm-0";
    h.file(&format!("{dm}/dev"), "253:0\n");
    h.file(&format!("{dm}/queue/rotational"), "0\n");
    h.link(
        &format!("{dm}/slaves/nvme0n1p2"),
        &format!("sys/{PCI}/nvme0n1/nvme0n1p2"),
    );
    h.link("sys/class/block/dm-0", dm);
    assert!(
        !read_software_devices(&h.root.join("sys"))
            .unwrap()
            .contains(&(253, 0))
    );
    h.mountinfo(&format!(
        "402 74 253:0 / {} rw - xfs /dev/mapper/vg-data rw\n",
        h.mnt.display()
    ));
    assert!(discover_host(&h.roots(), [7; 16]).is_err());
}

// below the fixture constants, whose lines the CP-014 redaction allowlist pins (test_redact.py)
use nv_stx_cp_014_xfs_store::lifecycle::{AttachmentWarn, check_attachment};
use nv_stx_encoded_store::pool::AttachmentClass;

/// An EC2 NVMe data disk in b1's sysfs shape (a plain namespace under a PCIe controller, transport `pcie`, the model
/// padded with spaces) is `unknown`, never `dpu-pcie`, and is not excluded: the §8a check opens it with the
/// attachment-unknown warning, whatever class the pool row declares, so EC2 beds still adopt their pools.
fn ec2_disk_adopts(name: &str, model: &'static str) {
    let h = Host::with(name, Data::Pcie(model));
    h.mountinfo("");
    h.udev();
    h.healthy();
    let rs = discover_host(&h.roots(), [7; 16]).unwrap();
    assert_eq!(rs.len(), 1, "{rs:?}");
    assert_eq!(rs[0].attachment, Attachment::Unknown);
    assert_eq!(rs[0].qualification, Qualification::Unqualified);
    assert_eq!(rs[0].excluded, None);
    for row in [AttachmentClass::DpuPcie, AttachmentClass::Unknown] {
        assert_eq!(
            check_attachment(row, &h.mnt, &rs),
            Ok((Attachment::Unknown, Some(AttachmentWarn::AttachmentUnknown))),
            "row {row:?}"
        );
    }
}

#[test]
fn ct_pf_32_unit_ebs_nvme_is_unknown_and_adopts() {
    ec2_disk_adopts("ebs", "Amazon Elastic Block Store              \n");
}

#[test]
fn ct_pf_32_unit_instance_store_nvme_is_unknown_and_adopts() {
    ec2_disk_adopts("istore", "Amazon EC2 NVMe Instance Storage        \n");
}

/// The paired positive: a true PCIe NVMe (a non-Amazon model, same layout) keeps `dpu-pcie` and opens without a
/// warning.
#[test]
fn ct_pf_32_unit_true_pcie_nvme_keeps_dpu_pcie() {
    let h = Host::with(
        "dpu",
        Data::Pcie("Example PCIe NVMe SSD                   \n"),
    );
    h.mountinfo("");
    h.udev();
    h.healthy();
    let rs = discover_host(&h.roots(), [7; 16]).unwrap();
    assert_eq!(rs.len(), 1, "{rs:?}");
    assert_eq!(rs[0].attachment, Attachment::DpuPcie);
    assert_eq!(rs[0].qualification, Qualification::Unqualified);
    assert_eq!(rs[0].excluded, None);
    assert_eq!(
        check_attachment(AttachmentClass::DpuPcie, &h.mnt, &rs),
        Ok((Attachment::DpuPcie, None))
    );
}
