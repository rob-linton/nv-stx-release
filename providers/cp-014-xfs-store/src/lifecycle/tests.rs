//! CT-PF-52 (SEAM-04 0.13): the `PoolLifecycle::open` subset on the build host's filesystem.
//!
//! Each case uses real files, `openat2`, `flock` and `XfsStore` in a temporary directory, with a fake mountinfo file, a
//! fake udev record and the `MountFacts` double. The tree matches what `examples/bed-pool-init` writes: the
//! nv-stx-format encoders, `allocation_dir`, `nv-stx/` 0700. Every DENY asserts `PF_POOL_UNAVAILABLE` and the
//! refusal's reason, and also asserts that the pool root's listing (names, modes and bytes) is unchanged: no `LOCK`, so
//! zero writes (INV-PF-10, both halves).
//! - The real-card halves stay CT-PF-09 and CT-PF-10.
//! - The real-XFS PRESERVE is the bed run, which this file does not claim.
//! - `real_mount_facts_match_the_kernel` checks the real reader against independent sources.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    // the oracle test reports which filesystem the builder's tmp directory is on
    clippy::print_stderr
)]

use std::collections::BTreeMap;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use nv_stx_encoded_store::pool::FabricTransport;
use nv_stx_encoded_store::store::{
    ReadRequest, RecordWrite, Representation, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, MediaClass, PoolDescriptorV1, decode_pool_descriptor,
    encode_allocation_descriptor, encode_pool_descriptor,
};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, DecodeOptions, RecordKind, TLV_CRITICAL, TLV_IN_AAD,
    TLV_PROFILE_CONTEXT, Tlv,
};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::id::{
    AllocationId, NamespaceId, RecordId, ScopedCapabilityId, SecurityDomainId, StagingLeaseId,
    TenantId,
};
use nv_stx_types::repr::{self, ReprTag};

use super::*;
use crate::lane::allocation_dir;
use crate::pool_identity::XFS_SUPER_MAGIC;
use crate::store::BaselineRepr;

const FS_UUID: [u8; 16] = [
    0x3f, 0x1c, 0x2d, 0x4e, 0x5a, 0x6b, 0x4c, 0x7d, 0x8e, 0x9f, 0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5,
];
const FS_UUID_TEXT: &str = "3f1c2d4e-5a6b-4c7d-8e9f-a0b1c2d3e4f5";
const MNT_ID: u64 = 4242;
const ALLOC: [u8; 16] = [0xA1; 16];
const TENANT: [u8; 16] = [0xA2; 16];
const NAMESPACE: [u8; 16] = [0xA3; 16];
const DOMAIN: [u8; 16] = [0xA4; 16];
const CAPABILITY: [u8; 16] = [0xA5; 16];
const EXT4_SUPER_MAGIC: u64 = 0xEF53;

static N: AtomicU64 = AtomicU64::new(0);

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn reason(e: &NvStxError) -> IdentityMismatch {
    assert_eq!(e.code().name(), Some("PF_POOL_UNAVAILABLE"), "{e:?}");
    *std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<IdentityMismatch>())
        .expect("typed source")
}

/// The golden development pool (`pool-desc/v1/dev-pool.hex`) with the udev record's fs UUID.
fn golden_pool() -> PoolDescriptorV1 {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf/pool-desc/v1/dev-pool.hex");
    let text = std::fs::read_to_string(&p).expect("harness: golden POOL.desc fixture present");
    let bytes: Vec<u8> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split('#').next().unwrap().split_whitespace())
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect();
    let mut d = decode_pool_descriptor(&bytes, DecodeOptions::default()).expect("golden decodes");
    d.fs_uuid = FS_UUID;
    d
}

/// The `MountFacts` double: the mount fd (by inode) reports `mount_id`; any other fd (the pool root) `root_id`.
struct Fake {
    statfs: u64,
    mount_ino: u64,
    mount_id: u64,
    root_id: u64,
}

impl MountFacts for Fake {
    fn statfs_type(&self, _fd: BorrowedFd<'_>) -> Result<u64, NvStxError> {
        Ok(self.statfs)
    }

    fn mount_id(&self, fd: BorrowedFd<'_>) -> Result<u64, NvStxError> {
        let ino = fstat(fd).unwrap().st_ino;
        Ok(if ino == self.mount_ino {
            self.mount_id
        } else {
            self.root_id
        })
    }
}

struct Seq(AtomicU64);

impl SegmentIdSource for Seq {
    fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
        let mut b = [0x5D; 16];
        b[8..].copy_from_slice(&(self.0.fetch_add(1, Ordering::Relaxed) + 1).to_le_bytes());
        Ok(b)
    }
}

/// A development bed in a temporary directory: `mnt/` with the pool tree, and `host/` with mountinfo and udev.
struct Bed {
    dir: PathBuf,
    mnt: PathBuf,
    host: HostRoots,
    desc: PoolDescriptorV1,
    dev: (u32, u32),
}

impl Bed {
    fn new(name: &str) -> Self {
        Self::with(name, &golden_pool())
    }

    fn with(name: &str, desc: &PoolDescriptorV1) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "cp014-lc-{}-{}-{name}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        // harness health, before: a fresh root
        assert!(!dir.exists(), "harness: {} already exists", dir.display());
        let mnt = dir.join("mnt");
        let pool = mnt.join(POOL_ROOT);
        std::fs::create_dir_all(&mnt).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&pool)
            .unwrap();
        std::fs::write(
            pool.join("POOL.desc"),
            encode_pool_descriptor(desc).unwrap(),
        )
        .unwrap();
        let adir = pool.join(allocation_dir(&ALLOC));
        std::fs::create_dir_all(&adir).unwrap();
        let alloc = AllocationDescriptorV1 {
            optional_features: 0,
            xfs_project_id: 0,
            allocation_id: ALLOC,
            pool_id: desc.pool_id,
            tenant_id: TENANT,
            namespace_id: NAMESPACE,
            allocation_generation: 1,
            segment_generation_reserved_to: 1024,
            state: AllocationState::Active,
            granted_by_capability: CAPABILITY,
            descriptor_seq: 1,
            tlvs: Vec::new(),
        };
        std::fs::write(
            adir.join("ALLOC.desc"),
            encode_allocation_descriptor(&alloc).unwrap(),
        )
        .unwrap();
        let st = std::fs::metadata(&mnt).unwrap();
        let dev = (major(st.dev()), minor(st.dev()));
        let host_dir = dir.join("host");
        std::fs::create_dir_all(host_dir.join("udev")).unwrap();
        let bed = Bed {
            host: HostRoots {
                mountinfo: host_dir.join("mountinfo"),
                sys: host_dir.join("sys"),
                udev_data: host_dir.join("udev"),
            },
            dir,
            mnt,
            desc: desc.clone(),
            dev,
        };
        bed.mountinfo(&[(MNT_ID, &bed.mnt.to_string_lossy())]);
        bed.udev(Some(FS_UUID_TEXT), "xfs");
        bed
    }

    fn pool(&self) -> PathBuf {
        self.mnt.join(POOL_ROOT)
    }

    /// Writes mountinfo: one xfs entry per `(id, mount point)`, all on the bed's device.
    fn mountinfo(&self, entries: &[(u64, &str)]) {
        let (ma, mi) = self.dev;
        let text: String = entries
            .iter()
            .map(|(id, mp)| {
                format!("{id} 1 {ma}:{mi} / {mp} rw,relatime shared:1 - xfs /dev/fake rw\n")
            })
            .collect();
        std::fs::write(&self.host.mountinfo, text).unwrap();
    }

    fn udev(&self, uuid: Option<&str>, fstype: &str) {
        let (ma, mi) = self.dev;
        let mut text = format!("E:ID_FS_TYPE={fstype}\n");
        if let Some(u) = uuid {
            text.push_str(&format!("E:ID_FS_UUID={u}\n"));
        }
        std::fs::write(self.host.udev_data.join(format!("b{ma}:{mi}")), text).unwrap();
    }

    fn reg(&self) -> PoolRegistration {
        PoolRegistration {
            cluster_id: self.desc.cluster_id,
            node_id: self.desc.node_id,
            pool_id: self.desc.pool_id,
            fs_uuid: FS_UUID,
            attachment: Attachment::HostExported {
                transport: FabricTransport::Rdma,
            },
            pool_generation: None,
        }
    }

    fn fake(&self) -> Fake {
        Fake {
            statfs: XFS_SUPER_MAGIC,
            mount_ino: std::fs::metadata(&self.mnt).unwrap().ino(),
            mount_id: MNT_ID,
            root_id: MNT_ID,
        }
    }

    fn lifecycle(&self, f: Fake) -> XfsLifecycle {
        XfsLifecycle::with_facts(
            XfsLifecycleConfig {
                host: self.host.clone(),
                ids: Arc::new(Seq(AtomicU64::new(0))),
                repr: Arc::new(BaselineRepr),
                provider_digest: ArtifactDigest([0xAD; 32]),
                target_size_bytes: 1 << 30,
                first_segment_generation: 1,
            },
            Box::new(f),
        )
    }

    fn open_with(&self, f: Fake, reg: &PoolRegistration) -> Result<OpenPool, NvStxError> {
        block_on(self.lifecycle(f).open(&self.mnt, reg))
    }

    /// Every entry under `mnt/`: relative path → (mode, file bytes).
    fn snapshot(&self) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
        fn walk(base: &Path, p: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
            for e in std::fs::read_dir(p).unwrap() {
                let e = e.unwrap();
                let path = e.path();
                let md = std::fs::symlink_metadata(&path).unwrap();
                let bytes = if md.is_file() {
                    std::fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                out.insert(
                    path.strip_prefix(base).unwrap().to_path_buf(),
                    (md.permissions().mode(), bytes),
                );
                if md.is_dir() {
                    walk(base, &path, out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.mnt, &self.mnt, &mut out);
        out
    }

    /// A DENY: the open refuses for `want`, and nothing under `mnt/` changed (no `LOCK`: zero writes).
    fn denied(&self, f: Fake, reg: &PoolRegistration, want: IdentityMismatch) {
        let before = self.snapshot();
        let e = self.open_with(f, reg).err().expect("the open must refuse");
        assert_eq!(reason(&e), want, "{e:?}");
        assert_eq!(self.snapshot(), before, "a refused open wrote nothing");
        assert!(!self.pool().join(LOCK).exists());
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn scope(ops: StoreOps) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes(CAPABILITY).unwrap(),
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NAMESPACE).unwrap(),
        allocation: AllocationId::from_bytes(ALLOC).unwrap(),
        allocation_generation: 1,
        ops,
        writer_epoch: Some(3),
    }
}

fn profile_context() -> Tlv {
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(&[0xC7; 16]);
    v[16..24].copy_from_slice(&1u64.to_le_bytes());
    v[24..26].copy_from_slice(&1u16.to_le_bytes());
    Tlv {
        typ: TLV_PROFILE_CONTEXT,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: v,
    }
}

fn raw_rep() -> Representation {
    let tag = |code| ReprTag { code, version: 1 };
    Representation {
        representation_version: 1,
        chunking: tag(repr::CHUNKING_RAW_FRAMING),
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression: tag(repr::COMPRESSION_NONE),
        encryption: tag(repr::ENCRYPTION_NONE),
    }
}

#[test]
fn ct_pf_52_a_verified_pool_opens_locks_and_reads_back() {
    let bed = Bed::new("a");
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let tlvs = [profile_context()];
    let receipt = {
        let pool = bed.open_with(bed.fake(), &bed.reg()).unwrap();
        // LOCK exists, 0600, a regular file
        let md = std::fs::symlink_metadata(bed.pool().join(LOCK)).unwrap();
        assert!(md.is_file());
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        // the store carries the verified descriptor's values
        let c = pool.store().config();
        assert_eq!(
            (
                c.pool_id,
                c.qualification,
                c.record_alignment,
                c.check_block_size
            ),
            (
                bed.desc.pool_id,
                bed.desc.qualification,
                bed.desc.record_alignment,
                bed.desc.check_block_size
            )
        );
        assert_eq!(*c.node.as_bytes(), bed.desc.node_id);
        let rec = RecordWrite {
            record_id: RecordId::from_bytes([0xB1; 16]).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(DOMAIN).unwrap(),
            representation: raw_rep(),
            logical_length: payload.len() as u64,
            payload: &payload,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes([0xB2; 16]).unwrap(),
        };
        let w = WriteBatch {
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records: &[rec],
            stream: None,
            io: nv_stx_encoded_store::store::WriteIo::Pool,
        };
        block_on(pool.write_records(&scope(StoreOps::WRITE), w))
            .unwrap()
            .remove(0)
    };
    // the first OpenPool is dropped: its flock is released, and a fresh open reads the record back byte for byte
    let pool = bed.open_with(bed.fake(), &bed.reg()).unwrap();
    let mut buf = vec![0u8; receipt.stored_length as usize];
    let req = ReadRequest {
        record_id: receipt.record_id,
        security_domain: receipt.security_domain,
        locator: receipt.locator,
        range: None,
    };
    let got = block_on(pool.read_record(&scope(StoreOps::READ), req, &mut buf)).unwrap();
    assert_eq!(got.payload, &payload[..]);
    // WP-D0-13 task 6: the open pool reaches the store's scan and reclaim, not the trait's empty defaults (the bed's
    // sweep scanned 0 segments while OpenPool did not forward them)
    let scanned = block_on(pool.scan_segments(&scope(StoreOps::READ))).unwrap();
    assert_eq!(scanned.len(), 1, "the written segment is scanned");
    assert_eq!(scanned[0].records.len(), 1);
    assert_eq!(scanned[0].records[0].record_id, receipt.record_id);
    block_on(pool.reclaim_dead_segment(
        &scope(StoreOps::RECLAIM),
        scanned[0].segment,
        &[receipt.record_id],
    ))
    .unwrap();
    assert!(
        block_on(pool.scan_segments(&scope(StoreOps::READ)))
            .unwrap()
            .is_empty(),
        "the dead segment is gone"
    );
}

/// Lane-count default per media class (XO, 10 Nov 2026): with no configured count, the opened store's lanes follow
/// the verified `POOL.desc` `media_class`: NVMe and SSD take `DEFAULT_SMALL_RECORD_LANES`, HDD and eMMC one lane. An
/// explicit count overrides the default on every class. The NVMe/SSD value is pinned at the measured 4 (x86 bench run
/// 12, 10 Nov 2026, ext4 on EBS: 1 lane 2,041 obj/s, 4 lanes 3,309, 8 lanes 3,236 with p99 2.3x, 16 lanes 3,255).
#[test]
fn the_lane_count_default_follows_the_pools_media_class_and_a_configured_count_wins() {
    for (i, (media, want)) in [
        (MediaClass::Nvme, 4),
        (MediaClass::Ssd, 4),
        (MediaClass::Hdd, 1),
        (MediaClass::Emmc, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let mut desc = golden_pool();
        desc.media_class = media;
        let bed = Bed::with(&format!("media-{i}"), &desc);
        let lc = bed.lifecycle(bed.fake()).with_media_default_lanes();
        let pool = block_on(lc.open(&bed.mnt, &bed.reg())).unwrap();
        assert_eq!(pool.store().small_record_lanes(), want, "{media:?}");
        drop(pool);
        // a configured count wins over the class default
        let lc = bed.lifecycle(bed.fake()).with_small_record_lanes(3);
        let pool = block_on(lc.open(&bed.mnt, &bed.reg())).unwrap();
        assert_eq!(pool.store().small_record_lanes(), 3, "{media:?} configured");
    }
}

/// Storage's `[metadata] large_record_lanes`: a lifecycle with no large-record count opens every store at one
/// large-record lane (whatever the media class), and a configured count, storage's default 4 among them, reaches the
/// store it opens.
#[test]
fn the_large_record_lane_count_is_one_unless_configured_and_a_configured_count_reaches_the_store() {
    let bed = Bed::new("large-lanes");
    let lc = bed.lifecycle(bed.fake()).with_media_default_lanes();
    assert_eq!(lc.large_record_lanes(), 1, "default");
    let pool = block_on(lc.open(&bed.mnt, &bed.reg())).unwrap();
    assert_eq!(pool.store().large_record_lanes(), 1, "default");
    drop(pool);
    for n in [2u8, 4] {
        let lc = bed.lifecycle(bed.fake()).with_large_record_lanes(n);
        assert_eq!(lc.large_record_lanes(), n, "configured");
        let pool = block_on(lc.open(&bed.mnt, &bed.reg())).unwrap();
        assert_eq!(pool.store().large_record_lanes(), n, "configured");
    }
}

#[test]
fn ct_pf_52_each_identity_mismatch_is_refused_with_zero_writes() {
    use IdentityMismatch as M;
    let bed = Bed::new("deny");
    let good = bed.reg();
    // positive control first, on the same bed: the open succeeds (and its LOCK is removed again for the DENYs)
    drop(bed.open_with(bed.fake(), &good).unwrap());
    std::fs::remove_file(bed.pool().join(LOCK)).unwrap();
    // NotXfs
    bed.denied(
        Fake {
            statfs: EXT4_SUPER_MAGIC,
            ..bed.fake()
        },
        &good,
        M::NotXfs,
    );
    // no mountinfo entry has the fd's mount ID
    bed.denied(
        Fake {
            mount_id: MNT_ID + 1,
            root_id: MNT_ID + 1,
            ..bed.fake()
        },
        &good,
        M::MountMismatch,
    );
    // the entry with the fd's mount ID has another mount point (a stacked or moved mount, §7 M3)
    bed.mountinfo(&[(MNT_ID, "/elsewhere")]);
    bed.denied(bed.fake(), &good, M::MountMismatch);
    bed.mountinfo(&[(MNT_ID, &bed.mnt.to_string_lossy())]);
    // the entry names mount_ref but another device than the fd's st_dev (udev is looked up by that device)
    let (ma, mi) = bed.dev;
    std::fs::write(
        &bed.host.mountinfo,
        format!(
            "{MNT_ID} 1 {ma}:{} / {} rw,relatime shared:1 - xfs /dev/fake rw\n",
            mi.wrapping_add(1),
            bed.mnt.to_string_lossy()
        ),
    )
    .unwrap();
    bed.denied(bed.fake(), &good, M::MountMismatch);
    bed.mountinfo(&[(MNT_ID, &bed.mnt.to_string_lossy())]);
    // the pool root is on another mount than mount_ref (a missing mount leaves nv-stx on the parent)
    bed.denied(
        Fake {
            root_id: MNT_ID + 7,
            ..bed.fake()
        },
        &good,
        M::MountMismatch,
    );
    // udev UUID absent, then a non-xfs udev record, then a different UUID
    bed.udev(None, "xfs");
    bed.denied(bed.fake(), &good, M::FsUuid);
    bed.udev(Some(FS_UUID_TEXT), "ext4");
    bed.denied(bed.fake(), &good, M::FsUuid);
    // another listed synthetic value (test_redact.py CP014_SYNTHETIC), not the descriptor's
    bed.udev(Some("01020304-0506-0708-090a-0b0c0d0e0f10"), "xfs");
    bed.denied(bed.fake(), &good, M::FsUuid);
    bed.udev(Some(FS_UUID_TEXT), "xfs");
    // registration mismatches: cluster, node, pool, and a zero node (refused before any I/O)
    for (f, want) in [
        (
            (|r: &mut PoolRegistration| r.cluster_id[0] ^= 1) as fn(&mut PoolRegistration),
            M::Cluster,
        ),
        (|r| r.node_id[0] ^= 1, M::Node),
        (|r| r.pool_id[0] ^= 1, M::Pool),
        (|r| r.node_id = [0; 16], M::Node),
        (|r| r.fs_uuid[0] ^= 1, M::FsUuid),
    ] {
        let mut r = good;
        f(&mut r);
        bed.denied(bed.fake(), &r, want);
    }
    // the descriptor's own fs UUID differs from the registration's (and udev's)
    let mut other = bed.desc.clone();
    other.fs_uuid[0] ^= 1;
    let b2 = Bed::with("desc-uuid", &other);
    b2.denied(b2.fake(), &b2.reg(), M::DescriptorFsUuid);
    // descriptor invalid, then absent
    std::fs::write(bed.pool().join("POOL.desc"), b"not a descriptor").unwrap();
    bed.denied(bed.fake(), &good, M::DescriptorInvalid);
    std::fs::remove_file(bed.pool().join("POOL.desc")).unwrap();
    bed.denied(bed.fake(), &good, M::DescriptorAbsent);
    // no nv-stx at all is "descriptor absent" too, and open never creates it (Q8)
    let b3 = Bed::new("no-root");
    std::fs::remove_dir_all(b3.pool()).unwrap();
    b3.denied(b3.fake(), &b3.reg(), M::DescriptorAbsent);
    assert!(!b3.pool().exists(), "open never creates nv-stx/");
}

/// INV-PF-42: production is refused for a host-exported registration and, fail-closed, for an observed `unknown`
/// attachment (task 3 step 7b); a development-only pool with `unknown` opens, and a DPU-owned production pool opens.
#[test]
fn ct_pf_52_production_needs_a_known_dpu_attachment() {
    let mut prod = golden_pool();
    prod.qualification = Qualification::Production;
    let bed = Bed::with("prod", &prod);
    let with = |a| PoolRegistration {
        attachment: a,
        ..bed.reg()
    };
    bed.denied(
        bed.fake(),
        &with(Attachment::HostExported {
            transport: FabricTransport::Tcp,
        }),
        IdentityMismatch::HostExportedProduction,
    );
    bed.denied(
        bed.fake(),
        &with(Attachment::Unknown),
        IdentityMismatch::HostExportedProduction,
    );
    // PRESERVE: a DPU-owned production pool opens
    drop(
        bed.open_with(bed.fake(), &with(Attachment::DpuPcie))
            .unwrap(),
    );
    // PRESERVE: unknown with a development-only descriptor opens
    let dev = Bed::new("unknown-dev");
    let r = PoolRegistration {
        attachment: Attachment::Unknown,
        ..dev.reg()
    };
    drop(dev.open_with(dev.fake(), &r).unwrap());
}

/// q192 G5: a registration from a Pool 0x08 record carries `POOL.desc`'s generation. DENY: a record naming another
/// generation is not opened (no `LOCK`, nothing written). ALLOW: the record at the descriptor's generation opens.
#[test]
fn q192_a_record_generation_that_is_not_pool_desc_s_is_not_opened() {
    let desc = golden_pool();
    let bed = Bed::with("record-gen", &desc);
    let record = |g| PoolRegistration {
        pool_generation: Some(g),
        ..bed.reg()
    };
    bed.denied(
        bed.fake(),
        &record(desc.pool_generation.wrapping_add(1)),
        IdentityMismatch::PoolGeneration,
    );
    drop(
        bed.open_with(bed.fake(), &record(desc.pool_generation))
            .unwrap(),
    );
}

/// MVP §24 L1778 ("EBS never holds a data pool") for production pools (XO ruling, 7 Nov 2026): a disk discovery reads
/// as EBS (b1's sysfs facts: transport `pcie`, model `Amazon Elastic Block Store`) is classified `unknown`, and that
/// class refuses a production descriptor; a development-only pool on the same class opens (beds, perf PUT cells).
#[test]
fn ct_pf_52_an_ebs_class_disk_holds_development_pools_only() {
    let ebs = crate::discovery::BlockDeviceFacts {
        name: "nvme1n1".into(),
        dev: (259, 1),
        partitions: Vec::new(),
        nvme_transport: Some("pcie\n".into()),
        nvme_model: Some("Amazon Elastic Block Store".into()),
        identity: nv_stx_encoded_store::pool::DeviceIdentity {
            kind: nv_stx_encoded_store::pool::DeviceIdKind::None,
            id: Vec::new(),
            serial: String::new(),
        },
        media_class: nv_stx_encoded_store::pool::MediaClass::Nvme,
    };
    let observed = crate::discovery::classify_attachment(&ebs);
    assert_eq!(observed, Attachment::Unknown);
    let mut prod = golden_pool();
    prod.qualification = Qualification::Production;
    let bed = Bed::with("ebs-prod", &prod);
    bed.denied(
        bed.fake(),
        &PoolRegistration {
            attachment: observed,
            ..bed.reg()
        },
        IdentityMismatch::HostExportedProduction,
    );
    assert!(!bed.pool().join(LOCK).exists());
    // PRESERVE: a development-only pool on the same class opens
    let dev = Bed::new("ebs-dev");
    let r = PoolRegistration {
        attachment: observed,
        ..dev.reg()
    };
    drop(dev.open_with(dev.fake(), &r).unwrap());
}

#[test]
fn ct_pf_52_symlinks_and_a_lock_that_is_not_a_file_are_refused() {
    // nv-stx a relative symlink to a sibling holding a valid pool: refused, the sibling untouched
    let bed = Bed::new("sym-root");
    std::fs::rename(bed.pool(), bed.mnt.join("real")).unwrap();
    symlink("real", bed.pool()).unwrap();
    bed.denied(bed.fake(), &bed.reg(), IdentityMismatch::PoolRootUnusable);
    assert!(!bed.mnt.join("real").join(LOCK).exists());
    // POOL.desc a relative symlink: PF_IO, and no LOCK
    let bed = Bed::new("sym-desc");
    std::fs::rename(bed.pool().join("POOL.desc"), bed.pool().join("P")).unwrap();
    symlink("P", bed.pool().join("POOL.desc")).unwrap();
    let before = bed.snapshot();
    let e = bed.open_with(bed.fake(), &bed.reg()).err().unwrap();
    assert_eq!(e.code().name(), Some("PF_IO"));
    assert_eq!(bed.snapshot(), before);
    // POOL.desc a FIFO with no writer, or a directory: PF_IO at once (never a blocked read), and no LOCK. The open runs
    // on a thread with a bound, so a regression fails here instead of hanging the suite.
    for kind in ["fifo", "dir"] {
        let bed = Bed::new(&format!("desc-{kind}"));
        let desc = bed.pool().join("POOL.desc");
        std::fs::remove_file(&desc).unwrap();
        match kind {
            "fifo" => rustix::fs::mknodat(
                rustix::fs::CWD,
                &desc,
                FileType::Fifo,
                Mode::RUSR | Mode::WUSR,
                0,
            )
            .unwrap(),
            _ => std::fs::create_dir(&desc).unwrap(),
        }
        let before = bed.snapshot();
        let (tx, rx) = std::sync::mpsc::channel();
        let (fake, reg) = (bed.fake(), bed.reg());
        let lc = bed.lifecycle(fake);
        let mnt = bed.mnt.clone();
        std::thread::spawn(move || {
            let _ = tx.send(block_on(lc.open(&mnt, &reg)).err().map(|e| e.code().name()));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("POOL.desc {kind}: open blocked"));
        assert_eq!(got, Some(Some("PF_IO")), "{kind}");
        assert_eq!(bed.snapshot(), before, "{kind}");
    }
    // --mount itself a symlink to the real mount: refused (O_NOFOLLOW|O_DIRECTORY)
    let bed = Bed::new("sym-mount");
    let link = bed.dir.join("link");
    symlink(&bed.mnt, &link).unwrap();
    let e = block_on(bed.lifecycle(bed.fake()).open(&link, &bed.reg()))
        .err()
        .unwrap();
    assert_eq!(reason(&e), IdentityMismatch::MountMismatch);
    assert!(!bed.pool().join(LOCK).exists());
    // LOCK a directory, a FIFO, a symlink: refused, never replaced
    for kind in ["dir", "fifo", "symlink"] {
        let bed = Bed::new(kind);
        let lock = bed.pool().join(LOCK);
        match kind {
            "dir" => std::fs::create_dir(&lock).unwrap(),
            "fifo" => rustix::fs::mknodat(
                rustix::fs::CWD,
                &lock,
                FileType::Fifo,
                Mode::RUSR | Mode::WUSR,
                0,
            )
            .unwrap(),
            _ => symlink("POOL.desc", &lock).unwrap(),
        }
        let before = bed.snapshot();
        let e = bed.open_with(bed.fake(), &bed.reg()).err().unwrap();
        assert_eq!(reason(&e), IdentityMismatch::LockNotRegular, "{kind}");
        assert_eq!(bed.snapshot(), before, "{kind}");
    }
}

/// §7 M2: the LOCK fd is close-on-exec, so a spawned worker never inherits the pool's flock.
#[test]
fn ct_pf_52_the_lock_fd_is_cloexec() {
    let bed = Bed::new("cloexec");
    let pool = bed.open_with(bed.fake(), &bed.reg()).unwrap();
    let flags = rustix::io::fcntl_getfd(pool.lock_fd()).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
}

/// INV-PF-36 on the build host (§7 L8: not CT-PF-10, which is real-card): a second open while the first `OpenPool`
/// lives is refused; after the drop, the reopen succeeds.
#[test]
fn ct_pf_52_a_second_open_cannot_take_the_lock() {
    let bed = Bed::new("lock");
    let first = bed.open_with(bed.fake(), &bed.reg()).unwrap();
    let e = bed.open_with(bed.fake(), &bed.reg()).err().unwrap();
    assert_eq!(reason(&e), IdentityMismatch::LockHeld);
    drop(first);
    drop(bed.open_with(bed.fake(), &bed.reg()).unwrap());
}

fn record(mount: &str, attachment: Attachment, excluded: bool) -> StorageDiscovery {
    use nv_stx_encoded_store::pool::{DescriptorPresence, DeviceIdKind, DeviceIdentity, Exclusion};
    StorageDiscovery {
        mount_ref: mount.to_owned(),
        fs_uuid: None,
        device: DeviceIdentity {
            kind: DeviceIdKind::None,
            id: Vec::new(),
            serial: String::new(),
        },
        attachment,
        size_bytes: 1,
        free_bytes: 1,
        media_class: MediaClass::Nvme,
        descriptor: DescriptorPresence::None,
        occupied: false,
        qualification: attachment.discovery_qualification(),
        excluded: excluded.then_some(Exclusion::OtherOwner),
    }
}

/// §8a: the class check of a configured row against one discovery pass.
#[test]
fn check_attachment_both_halves() {
    let rdma = Attachment::HostExported {
        transport: FabricTransport::Rdma,
    };
    let m = Path::new("/mnt/kingston1tb");
    let other = record("/mnt/other", Attachment::DpuPcie, false);
    // PRESERVE: a matching class opens with no warning, and returns the observed attachment
    assert_eq!(
        check_attachment(
            AttachmentClass::HostExported,
            m,
            &[other.clone(), record("/mnt/kingston1tb", rdma, false)]
        ),
        Ok((rdma, None))
    );
    // PRESERVE: observed unknown opens with the warning (the open's step 7b still guards production)
    assert_eq!(
        check_attachment(
            AttachmentClass::DpuPcie,
            m,
            &[record("/mnt/kingston1tb", Attachment::Unknown, false)]
        ),
        Ok((Attachment::Unknown, Some(AttachmentWarn::AttachmentUnknown)))
    );
    // DENY: differs, absent (no record, or only another mount's), ambiguous, excluded
    let r = |recs: &[StorageDiscovery]| check_attachment(AttachmentClass::DpuPcie, m, recs);
    assert_eq!(
        r(&[record("/mnt/kingston1tb", rdma, false)]),
        Err(AttachmentRefusal::AttachmentDiffers)
    );
    assert_eq!(r(&[]), Err(AttachmentRefusal::MountAbsent));
    assert_eq!(r(&[other]), Err(AttachmentRefusal::MountAbsent));
    let dpu = record("/mnt/kingston1tb", Attachment::DpuPcie, false);
    assert_eq!(
        r(&[dpu.clone(), dpu.clone()]),
        Err(AttachmentRefusal::MountAmbiguous)
    );
    assert_eq!(
        r(&[record("/mnt/kingston1tb", Attachment::DpuPcie, true)]),
        Err(AttachmentRefusal::Excluded)
    );
    assert_eq!(r(&[dpu]), Ok((Attachment::DpuPcie, None)));
    assert_eq!(
        AttachmentRefusal::AttachmentDiffers.as_str(),
        "attachment-differs"
    );
    assert_eq!(
        AttachmentWarn::AttachmentUnknown.as_str(),
        "attachment-unknown"
    );
}

/// The independent oracle for the real `MountFacts`: on the builder's temporary directory, the `fstatfs` type equals
/// `stat -f -c %t` (another program), and the `statx` mount ID selects the mountinfo entry whose mount point is the
/// longest prefix of the directory's canonical path (the kernel's own table, read separately). The real lifecycle then
/// refuses that directory as not a mount point, and at its true mount point gets past the mount checks. A missing
/// `stat` binary is NO DATA, never a pass.
#[test]
fn real_mount_facts_match_the_kernel() {
    let dir = std::env::temp_dir().join(format!("cp014-lc-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let canon = std::fs::canonicalize(&dir).unwrap();
    let fd = rustix::fs::open(
        &canon,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let real = RealMountFacts;
    let out = std::process::Command::new("stat")
        .args(["-f", "-c", "%t"])
        .arg(&canon)
        .output()
        .unwrap_or_else(|e| panic!("NO DATA (harness): no stat binary: {e}"));
    assert!(out.status.success(), "NO DATA (harness): stat -f failed");
    let want = u64::from_str_radix(String::from_utf8_lossy(&out.stdout).trim(), 16).unwrap();
    let got = real.statfs_type(fd.as_fd()).unwrap();
    assert_eq!(got, want, "fstatfs vs stat -f");
    eprintln!(
        "real statfs type {got:#x}: {}",
        if got == XFS_SUPER_MAGIC {
            "XFS"
        } else {
            "not XFS"
        }
    );
    let mounts = read_mountinfo(Path::new("/proc/self/mountinfo")).unwrap();
    let best = mounts
        .iter()
        .filter(|m| canon.starts_with(&m.mount_point))
        .max_by_key(|m| m.mount_point.len())
        .unwrap();
    let id = real.mount_id(fd.as_fd()).unwrap();
    // overmounts on the same point share a path: the kernel's ID must be one of the entries at that longest point
    assert!(
        mounts
            .iter()
            .any(|m| m.mount_id == id && m.mount_point == best.mount_point),
        "statx mount ID {id} is not an entry at {}",
        best.mount_point
    );
    let lc = XfsLifecycle::new(XfsLifecycleConfig {
        host: HostRoots::card(),
        ids: Arc::new(Seq(AtomicU64::new(0))),
        repr: Arc::new(BaselineRepr),
        provider_digest: ArtifactDigest([0xAD; 32]),
        target_size_bytes: 1 << 30,
        first_segment_generation: 1,
    });
    let reg = PoolRegistration {
        cluster_id: [1; 16],
        node_id: [2; 16],
        pool_id: [3; 16],
        fs_uuid: FS_UUID,
        attachment: Attachment::DpuPcie,
        pool_generation: None,
    };
    // the directory is not a mount point: refused at the mount check
    if canon != Path::new(&best.mount_point) {
        let e = block_on(lc.open(&canon, &reg)).err().unwrap();
        assert_eq!(reason(&e), IdentityMismatch::MountMismatch);
    }
    // at the real mount point the mount checks pass and the open stops at the first absent fact: no nv-stx/, or no
    // udev record for a tmpfs. Either way nothing is written.
    let mp = PathBuf::from(&best.mount_point);
    if mp.join(POOL_ROOT).exists() {
        panic!(
            "NO DATA (harness): {} already holds an nv-stx/",
            mp.display()
        );
    }
    let e = block_on(lc.open(&mp, &reg)).err().unwrap();
    assert!(
        matches!(
            reason(&e),
            IdentityMismatch::DescriptorAbsent | IdentityMismatch::FsUuid
        ),
        "{e:?}"
    );
    assert!(!mp.join(POOL_ROOT).exists());
    let _ = std::fs::remove_dir(&dir);
}

/// The lifecycle config over the real host roots (mountinfo, udev), as nv-stx-storage builds it.
fn card_config() -> XfsLifecycleConfig {
    XfsLifecycleConfig {
        host: HostRoots::card(),
        ids: Arc::new(Seq(AtomicU64::new(0))),
        repr: Arc::new(BaselineRepr),
        provider_digest: ArtifactDigest([0xAD; 32]),
        target_size_bytes: 1 << 30,
        first_segment_generation: 1,
    }
}

/// PILOT bed plain-directory pool, DENY half: the full open, with the real kernel facts and mountinfo, refuses a pool
/// tree in a plain directory (not a mount) and writes nothing. This is every build's lifecycle (`XfsLifecycle::new`).
#[test]
fn pilot_the_full_open_refuses_a_plain_directory_pool() {
    let bed = Bed::new("plain-deny");
    let lc = XfsLifecycle::new(card_config());
    let before = bed.snapshot();
    let e = block_on(lc.open(&bed.mnt, &bed.reg()))
        .err()
        .expect("a plain directory is not a pool to the full open");
    assert_eq!(reason(&e), IdentityMismatch::MountMismatch, "{e:?}");
    assert_eq!(bed.snapshot(), before, "a refused open wrote nothing");
    assert!(!bed.pool().join(LOCK).exists());
}

/// PILOT bed plain-directory pool, ALLOW half: `bed_plain_dir` opens the same plain-directory pool with the real kernel
/// facts (no XFS, no mount, no udev record), takes its `LOCK`, and still checks `POOL.desc` against the registration
/// (a wrong fs UUID refuses) and refuses a production descriptor.
#[cfg(feature = "bed-plain-dir")]
#[test]
fn pilot_bed_plain_dir_opens_a_plain_directory_pool() {
    let bed = Bed::new("plain-allow");
    let lc = XfsLifecycle::bed_plain_dir(card_config());
    // the registration's fs UUID must still match POOL.desc's
    let mut wrong = bed.reg();
    wrong.fs_uuid = [0x11; 16];
    let e = block_on(lc.open(&bed.mnt, &wrong)).err().expect("fs UUID");
    assert_eq!(reason(&e), IdentityMismatch::DescriptorFsUuid, "{e:?}");
    assert!(!bed.pool().join(LOCK).exists());
    let pool = block_on(lc.open(&bed.mnt, &bed.reg())).expect("the plain-directory pool opens");
    let md = std::fs::symlink_metadata(bed.pool().join(LOCK)).unwrap();
    assert!(md.is_file());
    drop(pool);
    // a production descriptor never opens on a plain directory, even with the DPU attachment that admits it on XFS
    let mut prod = golden_pool();
    prod.qualification = Qualification::Production;
    let pbed = Bed::with("plain-prod", &prod);
    let dpu = PoolRegistration {
        attachment: Attachment::DpuPcie,
        ..pbed.reg()
    };
    let e = block_on(lc.open(&pbed.mnt, &dpu))
        .err()
        .expect("production");
    assert_eq!(
        reason(&e),
        IdentityMismatch::HostExportedProduction,
        "{e:?}"
    );
    assert!(!pbed.pool().join(LOCK).exists());
}

// q192 G5 PR1: `OpenPool::create_allocation` (SEAM-04 §3.21) on a pool this process opened, both halves.

/// An allocation request with first ID byte `aa` (the golden pool's own allocation is `0xA1…`).
fn new_alloc(aa: u8, second: u8) -> crate::adopt::AllocationRequest {
    let mut id = [0x6B; 16];
    id[0] = aa;
    id[1] = second;
    crate::adopt::AllocationRequest {
        allocation: AllocationId::from_bytes(id).unwrap(),
        tenant: TenantId::from_bytes([0xD2; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0xD3; 16]).unwrap(),
        generation: 4,
        granted_by_capability: [0xD5; 16],
    }
}

/// The bed's `a/` as adoption writes it (0700): the harness's `create_dir_all` left it at the umask's mode.
fn a_dir_0700(bed: &Bed) {
    std::fs::set_permissions(bed.pool().join("a"), std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn alloc_scope(a: &crate::adopt::AllocationRequest, generation: u64) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes(CAPABILITY).unwrap(),
        tenant: a.tenant,
        namespace: a.namespace,
        allocation: a.allocation,
        allocation_generation: generation,
        ops: StoreOps::WRITE.union(StoreOps::READ),
        writer_epoch: Some(3),
    }
}

/// PRESERVE: on an open pool, `create_allocation` writes `a/<aa>/<hex>/ALLOC.desc` (and `t/`, `a/<aa>/`) 0700/0600
/// by the §3.5 protocol; the store then writes and reads a record under the new allocation's scope, and a scope one
/// generation ahead is refused. A second allocation with the same first byte reuses `a/<aa>/`.
#[test]
fn create_allocation_adds_an_allocation_the_open_pool_writes_to() {
    crate::adopt::tests::require_mapped();
    let bed = Bed::new("ca-ok");
    a_dir_0700(&bed);
    let pool = bed.open_with(bed.fake(), &bed.reg()).unwrap();
    assert_eq!(pool.descriptor().pool_id, bed.desc.pool_id);
    let req = new_alloc(0xB1, 0x01);
    let (r, trace) =
        pool.create_allocation_traced(&req, crate::adopt::card_proc_ids, &mut |_, _| false);
    let d = r.unwrap();
    let hex = crate::adopt::hex16(req.allocation.as_bytes());
    use crate::adopt::Op;
    // t/ and a/b1/ were absent; a/ existed
    assert_eq!(
        &trace[..6],
        &[
            Op::Mkdir("nv-stx/t".into()),
            Op::Fsync("nv-stx".into()),
            Op::Mkdir("nv-stx/a/b1".into()),
            Op::Fsync("nv-stx/a".into()),
            Op::Mkdir(format!("nv-stx/a/b1/{hex}")),
            Op::Fsync("nv-stx/a/b1".into()),
        ]
    );
    crate::adopt::tests::check_protocol_of(&trace, 1, false).unwrap();
    assert_eq!(trace.len(), 12);
    // the descriptor, against an oracle from the request and the pool (not from alloc_descriptor)
    let path = bed
        .pool()
        .join(allocation_dir(req.allocation.as_bytes()))
        .join("ALLOC.desc");
    let on_disk = nv_stx_format::desc::decode_allocation_descriptor(
        &std::fs::read(&path).unwrap(),
        DecodeOptions::default(),
    )
    .unwrap();
    assert_eq!(on_disk, d);
    assert_eq!(
        (
            d.allocation_id,
            d.pool_id,
            d.tenant_id,
            d.namespace_id,
            d.allocation_generation
        ),
        (
            *req.allocation.as_bytes(),
            bed.desc.pool_id,
            [0xD2; 16],
            [0xD3; 16],
            4
        )
    );
    assert_eq!(d.state, AllocationState::Active);
    assert_eq!(d.granted_by_capability, [0xD5; 16]);
    assert_eq!(d.segment_generation_reserved_to, 65_536);
    for p in [
        bed.pool().join("t"),
        bed.pool().join("a/b1"),
        path.parent().unwrap().to_path_buf(),
    ] {
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o700, "{}", p.display());
    }
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    // the open pool's store writes and reads under the new allocation's scope; a generation ahead is refused
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
    let tlvs = [profile_context()];
    let rec = [RecordWrite {
        record_id: RecordId::from_bytes([0xE1; 16]).unwrap(),
        kind: RecordKind::DataChunk,
        security_domain: SecurityDomainId::from_bytes(DOMAIN).unwrap(),
        representation: raw_rep(),
        logical_length: payload.len() as u64,
        payload: &payload,
        tlvs: &tlvs,
        staging_lease: StagingLeaseId::from_bytes([0xE2; 16]).unwrap(),
    }];
    let batch = || WriteBatch {
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records: &rec,
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
    };
    let receipt = block_on(pool.write_records(&alloc_scope(&req, 4), batch()))
        .unwrap()
        .remove(0);
    let mut buf = vec![0u8; receipt.stored_length as usize];
    let got = block_on(pool.read_record(
        &alloc_scope(&req, 4),
        ReadRequest {
            record_id: receipt.record_id,
            security_domain: receipt.security_domain,
            locator: receipt.locator,
            range: None,
        },
        &mut buf,
    ))
    .unwrap();
    assert_eq!(got.payload, &payload[..]);
    let e = block_on(pool.write_records(&alloc_scope(&req, 5), batch())).unwrap_err();
    assert_eq!(e.code().name(), Some("PF_OWNERSHIP_MISMATCH"));
    // a second allocation sharing the first byte: a/b1/ is reused, not created again
    let (r2, t2) = pool.create_allocation_traced(
        &new_alloc(0xB1, 0x02),
        crate::adopt::card_proc_ids,
        &mut |_, _| false,
    );
    r2.unwrap();
    assert!(
        matches!(&t2[0], Op::Mkdir(p) if p.starts_with("nv-stx/a/b1/")),
        "{t2:?}"
    );
    crate::adopt::tests::check_protocol_of(&t2, 1, false).unwrap();
    assert_eq!(t2.len(), 8);
}

/// DENY: every refusal leaves the pool tree unchanged and performs no write-side operation: an existing allocation
/// (this call's and the golden pool's own), a leftover temporary file, an `a/` that is not 0700, generation 0, a zero
/// `granted_by_capability`, and the four ownership cases.
#[test]
fn create_allocation_refusals_write_nothing() {
    use crate::adopt::RefusalKind as K;
    crate::adopt::tests::require_mapped();
    let bed = Bed::new("ca-deny");
    let pool = bed.open_with(bed.fake(), &bed.reg()).unwrap();
    let deny = |req: &crate::adopt::AllocationRequest, ids: crate::adopt::ProcView, want: K| {
        let before = bed.snapshot();
        let (r, t) = pool.create_allocation_traced(req, ids, &mut |_, _| false);
        let e = r.expect_err("refused");
        assert_eq!(e.kind, want, "{e:?}");
        assert!(t.is_empty(), "{want:?}: wrote {t:?}");
        assert_eq!(bed.snapshot(), before, "{want:?} changed the tree");
        // the public entry maps to a registered code, the refusal its typed source
        let ne = NvStxError::from(e);
        assert!(
            matches!(ne.code().name(), Some("PF_POOL_UNAVAILABLE" | "PF_IO")),
            "{ne:?}"
        );
    };
    // a/ is at the harness's 0755: refused before t/ or anything else is created
    deny(
        &new_alloc(0xB1, 1),
        crate::adopt::card_proc_ids,
        K::PoolRootMode,
    );
    a_dir_0700(&bed);
    let mut golden_own = new_alloc(0xA1, 0xA1);
    golden_own.allocation = AllocationId::from_bytes(ALLOC).unwrap();
    std::fs::set_permissions(
        bed.pool().join("a/a1"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    deny(&golden_own, crate::adopt::card_proc_ids, K::Exists);
    let mut gen0 = new_alloc(0xB1, 1);
    gen0.generation = 0;
    deny(&gen0, crate::adopt::card_proc_ids, K::RequestInvalid);
    let mut nocap = new_alloc(0xB1, 1);
    nocap.granted_by_capability = [0; 16];
    deny(&nocap, crate::adopt::card_proc_ids, K::EncodeFailed);
    for (ids, want) in crate::adopt::tests::OWNERSHIP_CASES {
        deny(&new_alloc(0xB1, 1), ids, want);
    }
    // the same allocation twice: the second refuses untouched
    pool.create_allocation(&new_alloc(0xB1, 1)).unwrap();
    deny(&new_alloc(0xB1, 1), crate::adopt::card_proc_ids, K::Exists);
    // a leftover temporary file of an interrupted call is never replaced or cleaned
    let left = new_alloc(0xB2, 1);
    std::fs::write(
        bed.pool().join("t").join(format!(
            "alloc-{}.tmp",
            crate::adopt::hex16(left.allocation.as_bytes())
        )),
        b"leftover",
    )
    .unwrap();
    deny(&left, crate::adopt::card_proc_ids, K::Exists);
}
