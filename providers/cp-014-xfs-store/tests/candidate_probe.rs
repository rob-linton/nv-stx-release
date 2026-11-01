//! CT-PF-32 unit half, probe side (SEAM-04 §3.2 steps 2 and 4; §3.4 confined resolution). A temporary directory stands
//! in for a mounted candidate. Its real device number is the "mountinfo" device, so `probe_mount` runs its real
//! syscalls (`open`, `fstat`, `fstatvfs`, directory read, `openat2`) against it. The superblock read needs a real block
//! device: only its refusals run here; the decode itself is covered by #135's fixture test, and the success path is
//! the card half.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use nv_stx_cp_014_xfs_store::discovery::MountEntry;
use nv_stx_cp_014_xfs_store::probe::{ProbeError, fs_uuid_of, probe_candidate, probe_mount};
use nv_stx_encoded_store::pool::DescriptorPresence;
use nv_stx_errors::NvStxError;
use nv_stx_format::desc::{PoolDescriptorV1, decode_pool_descriptor, encode_pool_descriptor};
use nv_stx_format::record::DecodeOptions;

/// A fresh, empty directory for one test; removed when dropped.
struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Self {
        let d =
            std::env::temp_dir().join(format!("nvstx-cp014-probe-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let d = fs::canonicalize(d).unwrap();
        assert!(d.is_dir(), "harness: probe directory exists");
        Tmp(d)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mount_of(dir: &Path) -> MountEntry {
    let dev = fs::metadata(dir).unwrap().dev();
    MountEntry {
        mount_id: 325,
        dev: (rustix::fs::major(dev), rustix::fs::minor(dev)),
        root: "/".into(),
        mount_point: dir.to_str().unwrap().into(),
        fstype: "xfs".into(),
        source: "/dev/nvme1n1".into(),
    }
}

/// The golden `POOL.desc` (development pool, flush profile 1), decoded first as the harness check.
fn golden() -> PoolDescriptorV1 {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf/pool-desc/v1/dev-pool.hex");
    let bytes: Vec<u8> = fs::read_to_string(&p)
        .expect("harness: golden POOL.desc present")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split('#').next().unwrap().split_whitespace())
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect();
    decode_pool_descriptor(&bytes, DecodeOptions::default()).expect("harness: golden decodes")
}

fn reason(e: &NvStxError) -> ProbeError {
    assert_eq!(e.code().name(), Some("PF_IO"));
    *std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<ProbeError>())
        .expect("typed source")
}

/// An empty mount: not occupied, no descriptor, real sizes. The fsp01 shape (window 5: only `.nvmeof-write-test` at
/// the root) is occupied; a root holding only the pool root is not.
#[test]
fn ct_pf_32_unit_probe_sizes_and_occupancy() {
    let t = Tmp::new("occ");
    let p = probe_mount(&mount_of(&t.0), [7; 16]).unwrap();
    assert!(!p.occupied);
    assert_eq!(p.descriptor, DescriptorPresence::None);
    assert!(p.size_bytes > 0 && p.free_bytes <= p.size_bytes, "{p:?}");

    fs::create_dir(t.0.join("nv-stx")).unwrap();
    assert!(!probe_mount(&mount_of(&t.0), [7; 16]).unwrap().occupied);

    fs::write(t.0.join(".nvmeof-write-test"), b"x").unwrap();
    assert!(probe_mount(&mount_of(&t.0), [7; 16]).unwrap().occupied);
}

/// `nv-stx/POOL.desc` is `Ours` under its own cluster and `Foreign` under another; a damaged one keeps its own error.
#[test]
fn ct_pf_32_unit_probe_descriptor_presence() {
    let d = golden();
    let t = Tmp::new("desc");
    fs::create_dir(t.0.join("nv-stx")).unwrap();
    let img = encode_pool_descriptor(&d).unwrap();
    fs::write(t.0.join("nv-stx/POOL.desc"), &img).unwrap();
    let m = mount_of(&t.0);
    assert_eq!(
        probe_mount(&m, d.cluster_id).unwrap().descriptor,
        DescriptorPresence::Ours {
            pool_id: d.pool_id,
            generation: d.pool_generation
        }
    );
    let mut other = d.cluster_id;
    other[0] ^= 1;
    assert_eq!(
        probe_mount(&m, other).unwrap().descriptor,
        DescriptorPresence::Foreign {
            cluster_id: d.cluster_id
        }
    );

    let mut bad = img.clone();
    bad[100] ^= 0xFF;
    fs::write(t.0.join("nv-stx/POOL.desc"), &bad).unwrap();
    let e = probe_mount(&m, d.cluster_id).unwrap_err();
    assert_eq!(e.code().name(), Some("PF_CHECKSUM_MISMATCH"));

    let mut long = img;
    long.push(0);
    fs::write(t.0.join("nv-stx/POOL.desc"), &long).unwrap();
    assert_eq!(
        reason(&probe_mount(&m, d.cluster_id).unwrap_err()),
        ProbeError::DescriptorUnreadable
    );
}

/// INV-PF-10 / §3.4: the descriptor is never read through a symlink, whether the pool root or the file itself is the
/// link; the same descriptor in a real directory is read (paired positive above and here).
#[test]
fn ct_pf_32_unit_probe_refuses_symlinked_descriptor() {
    let d = golden();
    let img = encode_pool_descriptor(&d).unwrap();
    let t = Tmp::new("link");
    fs::create_dir(t.0.join("elsewhere")).unwrap();
    fs::write(t.0.join("elsewhere/POOL.desc"), &img).unwrap();
    // relative targets, so the links stay beneath the root: RESOLVE_BENEATH alone would allow them, and only
    // RESOLVE_NO_SYMLINKS (directory) and O_NOFOLLOW (final component) refuse them
    symlink("elsewhere", t.0.join("nv-stx")).unwrap();
    let m = mount_of(&t.0);
    assert_eq!(
        reason(&probe_mount(&m, d.cluster_id).unwrap_err()),
        ProbeError::DescriptorUnreadable
    );
    // an absolute link out of the root is refused too
    let t2 = Tmp::new("abslink");
    fs::create_dir(t2.0.join("elsewhere")).unwrap();
    fs::write(t2.0.join("elsewhere/POOL.desc"), &img).unwrap();
    symlink(t2.0.join("elsewhere"), t2.0.join("nv-stx")).unwrap();
    assert_eq!(
        reason(&probe_mount(&mount_of(&t2.0), d.cluster_id).unwrap_err()),
        ProbeError::DescriptorUnreadable
    );

    let t = Tmp::new("filelink");
    fs::create_dir(t.0.join("nv-stx")).unwrap();
    fs::write(t.0.join("real.desc"), &img).unwrap();
    symlink("../real.desc", t.0.join("nv-stx/POOL.desc")).unwrap();
    assert_eq!(
        reason(&probe_mount(&mount_of(&t.0), d.cluster_id).unwrap_err()),
        ProbeError::DescriptorUnreadable
    );

    // paired positive: the same bytes in a real pool root are read
    let t = Tmp::new("real");
    fs::create_dir(t.0.join("nv-stx")).unwrap();
    fs::write(t.0.join("nv-stx/POOL.desc"), &img).unwrap();
    assert!(matches!(
        probe_mount(&mount_of(&t.0), d.cluster_id)
            .unwrap()
            .descriptor,
        DescriptorPresence::Ours { .. }
    ));
}

/// INV-PF-10: a mount point that is not on the mountinfo device is refused, as is a missing one.
#[test]
fn ct_pf_32_unit_probe_refuses_a_changed_mount() {
    let t = Tmp::new("moved");
    let mut m = mount_of(&t.0);
    assert!(probe_mount(&m, [0; 16]).is_ok(), "paired positive");
    m.dev.1 = m.dev.1.wrapping_add(1);
    assert_eq!(
        reason(&probe_mount(&m, [0; 16]).unwrap_err()),
        ProbeError::MountChanged
    );
    let mut gone = mount_of(&t.0);
    gone.mount_point = t.0.join("absent").to_str().unwrap().into();
    assert_eq!(
        reason(&probe_mount(&gone, [0; 16]).unwrap_err()),
        ProbeError::MountUnreadable
    );
}

/// The superblock is read only from the mounted block device: a source outside `/dev/` and a regular file holding a
/// genuine XFS superblock are both refused, so the probe never takes a file's bytes for the device's.
#[test]
fn ct_pf_32_unit_probe_superblock_source_refusals() {
    let t = Tmp::new("dev");
    let mut m = mount_of(&t.0);
    m.source = "nvme1n1".into();
    assert_eq!(
        reason(&fs_uuid_of(&m).unwrap_err()),
        ProbeError::SourceNotADevice
    );

    // a regular file under a /dev/-shaped path is not reachable without root, so use the real /dev/null: a character
    // device, not the mounted block device
    m.source = "/dev/null".into();
    assert_eq!(
        reason(&fs_uuid_of(&m).unwrap_err()),
        ProbeError::DeviceMismatch
    );

    m.source = "/dev/nv-stx-no-such-device".into();
    assert_eq!(
        reason(&fs_uuid_of(&m).unwrap_err()),
        ProbeError::DeviceUnreadable
    );

    // probe_candidate composes both halves and so fails closed here
    m.source = "/dev/null".into();
    assert_eq!(
        reason(&probe_candidate(&m, [0; 16]).unwrap_err()),
        ProbeError::DeviceMismatch
    );
}
