//! Both-halves tests of pool adoption (moved with the code from `examples/bed-pool-init/init_tests.rs`, q192 G5 PR1;
//! plan §3). A fake host stands in for the card, after `tests/discover_host.rs`: a temporary mount directory, a fake
//! sysfs whose NVMe-oF/RDMA data disk takes the real device number of that directory, a fake mountinfo carrying that
//! real device number and the real `statx` mount ID, and a udev record. So `probe_mount`'s `fstat` check and the
//! mount-ID check run for real; only the statfs type (the tmp directory is rarely XFS) and, in the uid cases, the
//! `/proc` view are injected. No XFS filesystem is needed: the XFS gate is tested through the injected statfs type
//! (d5) and the real reader against an independent `statfs` (d5-real).
//!
//! Harness rules: each PRESERVE half needs a mapped, non-root euid and a umask that keeps the owner bits, confirmed
//! from `/proc/self/uid_map` (a source the code does not read); otherwise it panics NO DATA, never a pass. Every DENY
//! asserts the refusal kind, no write-side operation, and a byte-identical tree (modes, owners, SHA-256 of each file).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use super::*;
use RefusalKind as Kind;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::discovery::sysfs::read_disks;
use crate::store::{SegmentIdSource, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::pool::FabricTransport;
use nv_stx_encoded_store::store::{
    ReadRequest, RecordWrite, Representation, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, ENCRYPTION_NONE, RecordKind, ReprField,
    ReprRegistry, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv,
};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{RecordId, ScopedCapabilityId, SecurityDomainId, StagingLeaseId};
use nv_stx_types::repr::ReprTag;

// A listed synthetic value (test_redact.py CP014_SYNTHETIC), never a real fs UUID.
const UUID: &str = "01020304-0506-0708-090a-0b0c0d0e0f10";
const UUID_BYTES: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
];
const PCI: &str = "devices/pci0000:00/0000:06:00.0/nvme/nvme0";
const SUBSYS: &str = "devices/virtual/nvme-subsystem/nvme-subsys1";
const FABRIC: &str = "devices/virtual/nvme-fabrics/ctl/nvme1";
const CLUSTER: [u8; 16] = [0x11; 16];
const NODE: [u8; 16] = [0x12; 16];
const POOL: [u8; 16] = [0x13; 16];
const POLICY: [u8; 16] = [0xA0; 16];
const EXT4_SUPER_MAGIC: u64 = 0xEF53;

static N: AtomicU64 = AtomicU64::new(0);

/// The bed's drawn IDs for a test: one policy, and per allocation its ID and `granted_by_capability`.
struct DrawnIds {
    provisioning_policy: [u8; 16],
    allocations: Vec<([u8; 16], [u8; 16])>,
}

/// A fake host for one test; removed when dropped.
struct Bed {
    root: PathBuf,
    mnt: PathBuf,
    dev: (u32, u32),
    mnt_id: u64,
}

impl Bed {
    fn new(name: &str) -> Self {
        Self::with_transport(name, "rdma")
    }

    fn with_transport(name: &str, transport: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "nvstx-bedpool-{}-{}-{name}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("mnt")).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let mnt = root.join("mnt");
        let d = fs::metadata(&mnt).unwrap().dev();
        let fd = rustix::fs::open(
            &mnt,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mnt_id = statx(&fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
            .unwrap()
            .stx_mnt_id;
        let b = Bed {
            dev: (major(d), minor(d)),
            root,
            mnt,
            mnt_id,
        };
        b.sysfs(transport);
        b.mountinfo(&(b.os_line((259, 2)) + &b.mount_line(b.mnt_id, &b.mnt)));
        b.udev(&format!("E:ID_FS_TYPE=xfs\nE:ID_FS_UUID={UUID}\n"));
        b.healthy();
        b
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

    /// fsp01's window-5 layout: the boot NVMe on PCIe, the data disk a multipath NVMe-oF namespace on the mount's
    /// real device number, its fabric controller's transport given.
    fn sysfs(&self, transport: &str) {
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
        self.file(
            &format!("sys/{FABRIC}/transport"),
            &format!("{transport}\n"),
        );
        self.file(&format!("sys/{FABRIC}/subsysnqn"), "nqn.kingston\n");
        self.link("sys/class/nvme/nvme1", &format!("sys/{FABRIC}"));
        fs::create_dir_all(self.root.join("udev")).unwrap();
    }

    fn os_line(&self, dev: (u32, u32)) -> String {
        format!(
            "74 1 {}:{} / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n",
            dev.0, dev.1
        )
    }

    fn mount_line(&self, id: u64, point: &Path) -> String {
        let (ma, mi) = self.dev;
        format!(
            "{id} 74 {ma}:{mi} / {} rw,relatime shared:613 - xfs /dev/nvme1n1 rw,attr2,inode64\n",
            point.display()
        )
    }

    fn mountinfo(&self, text: &str) {
        self.file("mountinfo", text);
    }

    fn udev(&self, body: &str) {
        self.file(&format!("udev/b{}:{}", self.dev.0, self.dev.1), body);
    }

    fn roots(&self) -> HostRoots {
        HostRoots {
            mountinfo: self.root.join("mountinfo"),
            sys: self.root.join("sys"),
            udev_data: self.root.join("udev"),
        }
    }

    fn host(&self) -> HostView {
        HostView {
            roots: self.roots(),
            statfs_type: xfs,
            proc_ids: card_proc_ids,
        }
    }

    /// The request for `n` allocations: `spec(i)` with `ids(n)`'s IDs (what bed-pool-init builds from its flags).
    fn args(&self, n: usize) -> AdoptRequest {
        let ids = ids(n);
        AdoptRequest {
            mount: self.mnt.to_str().unwrap().to_string(),
            cluster: ClusterId::from_bytes(CLUSTER).unwrap(),
            node: NodeId::from_bytes(NODE).unwrap(),
            pool: PoolId::from_bytes(POOL).unwrap(),
            fs_uuid: UUID_BYTES,
            attachment: AttachmentClass::HostExported,
            device_identity_kind: 0,
            device_identity: Vec::new(),
            provisioning_policy_id: ids.provisioning_policy,
            allocations: (0..n).map(|i| spec(i, &ids)).collect(),
        }
    }

    fn pool(&self) -> PathBuf {
        self.mnt.join(POOL_ROOT)
    }

    /// Harness: the fake host resolves before it is trusted, and the tmp device does not collide with the fake OS disk.
    fn healthy(&self) {
        assert!(
            ![(259, 0), (259, 2)].contains(&self.dev),
            "harness: the tmp device {:?} collides with the fake OS disk",
            self.dev
        );
        let disks = read_disks(&self.root.join("sys")).expect("harness: sysfs tree reads");
        assert!(
            disks
                .iter()
                .any(|d| d.name == "nvme1n1" && d.dev == self.dev),
            "harness: data disk resolves"
        );
        read_mountinfo(&self.root.join("mountinfo")).expect("harness: mountinfo parses");
    }

    /// Every entry under the mount, with mode, owner and content hash (symlinks are not followed).
    fn snapshot(&self) -> Vec<String> {
        fn walk(base: &Path, p: &Path, out: &mut Vec<String>) {
            let mut ents: Vec<PathBuf> = fs::read_dir(p)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            ents.sort();
            for e in ents {
                let m = fs::symlink_metadata(&e).unwrap();
                let rel = e.strip_prefix(base).unwrap().display().to_string();
                let what = if m.file_type().is_symlink() {
                    format!("link->{}", fs::read_link(&e).unwrap().display())
                } else if m.is_dir() {
                    "dir".to_string()
                } else {
                    sha256_hex(&fs::read(&e).unwrap())
                };
                out.push(format!("{rel} {:o} {} {what}", m.mode() & 0o7777, m.uid()));
                if m.is_dir() && !m.file_type().is_symlink() {
                    walk(base, &e, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.mnt, &self.mnt, &mut out);
        out
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn sha256_hex(b: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn xfs(_: BorrowedFd<'_>) -> Option<u64> {
    Some(XFS_SUPER_MAGIC)
}

fn ext4(_: BorrowedFd<'_>) -> Option<u64> {
    Some(EXT4_SUPER_MAGIC)
}

/// Allocation `i`: tenant `0x20 + i`, namespace `0x30 + i`, generation `1 + i`, with `ids`' IDs.
fn spec(i: usize, ids: &DrawnIds) -> AllocationRequest {
    let k = u8::try_from(i).unwrap();
    let (id, cap) = ids.allocations[i];
    AllocationRequest {
        allocation: AllocationId::from_bytes(id).unwrap(),
        tenant: TenantId::from_bytes([0x20 + k; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x30 + k; 16]).unwrap(),
        generation: 1 + u64::from(k),
        granted_by_capability: cap,
    }
}

/// Fixed, distinct test IDs. Every allocation ID starts with 0x10, so they share one `a/<aa>/` directory.
fn ids(n: usize) -> DrawnIds {
    DrawnIds {
        provisioning_policy: POLICY,
        allocations: (0..n)
            .map(|i| {
                let i = u8::try_from(i).unwrap();
                let mut a = [0x5A; 16];
                a[0] = 0x10;
                a[1] = 0x40 + i;
                (a, [0xC0 + i; 16])
            })
            .collect(),
    }
}

/// Panics with the NO DATA marker: the harness, not the product, failed (SEAM-01 §3.20; as CP-019's
/// `tests/tikv_authority.rs` `no_data`). A test that cannot reach its assertions fails loudly, never passes empty.
fn no_data(why: impl std::fmt::Display) -> ! {
    panic!("NO DATA (harness): {why}")
}

/// The PRESERVE harness gate: NO DATA (a panic, never a pass) unless this process can own what it creates.
pub(crate) fn require_mapped() {
    let map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    match card_proc_ids() {
        Ok(p)
            if p.ids.euid != 0
                && p.ids.euid != p.ids.overflow
                && p.umask & 0o700 == 0
                && !map.trim().is_empty() => {}
        other => no_data(format!(
            "this PRESERVE half needs a mapped non-root euid: {other:?}, uid_map {map:?}"
        )),
    }
}

fn good_run(bed: &Bed, args: &AdoptRequest) -> (AdoptOutcome, Vec<Op>) {
    let (r, t) = run(args, &bed.host(), false, &mut |_, _| false);
    (r.unwrap(), t)
}

/// Runs a case that must refuse before any write: no operation, and the tree byte-identical.
fn denied(bed: &Bed, args: &AdoptRequest, host: &HostView) -> Kind {
    let before = bed.snapshot();
    let (r, t) = run(args, host, false, &mut |_, _| false);
    let k = r.expect_err("the case was accepted").kind;
    assert!(t.is_empty(), "{k:?}: wrote {t:?}");
    assert_eq!(bed.snapshot(), before, "{k:?} changed the tree");
    k
}

/// The §3.5 publication order per descriptor, POOL.desc last (plan §3 row 8). `pool_last` is false for a
/// `create_allocation` trace, which publishes one `ALLOC.desc` and no `POOL.desc`.
pub(crate) fn check_protocol_of(
    trace: &[Op],
    n_publications: usize,
    pool_last: bool,
) -> Result<(), String> {
    let renames: Vec<usize> = trace
        .iter()
        .enumerate()
        .filter(|(_, o)| matches!(o, Op::Rename(..)))
        .map(|(i, _)| i)
        .collect();
    if renames.len() != n_publications {
        return Err(format!("{} renames", renames.len()));
    }
    for &i in &renames {
        let Op::Rename(tmp, dest) = &trace[i] else {
            return Err("not a rename".into());
        };
        let dir = dest.rsplit_once('/').map(|x| x.0).unwrap_or("");
        let want = [
            Op::Create(tmp.clone()),
            Op::Write(tmp.clone()),
            Op::Fdatasync(tmp.clone()),
            trace[i].clone(),
            Op::Fsync(dir.to_string()),
            Op::Fsync("nv-stx/t".to_string()),
        ];
        if i < 3 || trace.get(i - 3..i + 3) != Some(&want[..]) {
            return Err(format!(
                "{dest}: {:?}",
                trace.get(i.saturating_sub(3)..(i + 3).min(trace.len()))
            ));
        }
    }
    if !pool_last {
        return Ok(());
    }
    match renames.last().map(|&i| &trace[i]) {
        Some(Op::Rename(_, d)) if d == "nv-stx/POOL.desc" => Ok(()),
        other => Err(format!("last publication is {other:?}")),
    }
}

fn check_protocol(trace: &[Op], n_allocs: usize) -> Result<(), String> {
    check_protocol_of(trace, n_allocs + 1, true)
}

/// After an interrupted run: every file at a final name decodes, POOL.desc exists only with every ALLOC.desc, and any
/// other bytes are under `t/`.
fn check_partial(bed: &Bed, n: usize) {
    fn files(base: &Path, p: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap().path();
            if fs::symlink_metadata(&e).unwrap().is_dir() {
                files(base, &e, out);
            } else {
                out.push(e.strip_prefix(base).unwrap().display().to_string());
            }
        }
    }
    let pool = bed.pool();
    if !pool.exists() {
        return;
    }
    let mut all = Vec::new();
    files(&pool, &pool, &mut all);
    let (mut allocs, mut has_pool) = (0, false);
    for rel in all {
        let bytes = fs::read(pool.join(&rel)).unwrap();
        if rel == "LOCK" {
            continue;
        } else if rel == "POOL.desc" {
            decode_pool_descriptor(&bytes, DecodeOptions::default()).unwrap();
            has_pool = true;
        } else if rel.starts_with("a/") && rel.ends_with("/ALLOC.desc") {
            decode_allocation_descriptor(&bytes, DecodeOptions::default()).unwrap();
            allocs += 1;
        } else {
            assert!(rel.starts_with("t/"), "stray file {rel}");
        }
    }
    if has_pool {
        assert_eq!(allocs, n, "POOL.desc published before every ALLOC.desc");
    }
}

struct RawCodes;

impl ReprRegistry for RawCodes {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        version == 1
            && match field {
                ReprField::Compression => code == COMPRESSION_NONE,
                ReprField::Encryption => code == ENCRYPTION_NONE,
                ReprField::Chunking => code == 0x0301,
            }
    }
}

struct Seq(AtomicU64);

impl SegmentIdSource for Seq {
    fn segment_id(&self) -> Result<[u8; 16], nv_stx_errors::NvStxError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        let mut b = [0x5E; 16];
        b[8..].copy_from_slice(&n.to_le_bytes());
        Ok(b)
    }
}

fn profile_tlv() -> Tlv {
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
        chunking: tag(0x0301),
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression: tag(COMPRESSION_NONE),
        encryption: tag(ENCRYPTION_NONE),
    }
}

fn scope(a: &AllocationRequest, generation: u64) -> StoreScope {
    StoreScope {
        // a test scope constant, never the bed's granted_by_capability (nothing reads that as authority)
        capability: ScopedCapabilityId::from_bytes([0x7C; 16]).unwrap(),
        tenant: a.tenant,
        namespace: a.namespace,
        allocation: a.allocation,
        allocation_generation: generation,
        ops: StoreOps::WRITE.union(StoreOps::READ),
        writer_epoch: Some(7),
    }
}

/// E2b's open path minus `open`: an `XfsStore` over the written `nv-stx/`, configured from the decoded `POOL.desc`,
/// writes and reads back one record under each allocation's scope; a scope one generation ahead is refused.
fn store_round_trip(bed: &Bed, d: &PoolDescriptorV1, args: &AdoptRequest) {
    let root = OwnedFd::from(fs::File::open(bed.pool()).unwrap());
    let st = XfsStore::new(
        root,
        XfsStoreConfig {
            node: NodeId::from_bytes(d.node_id).unwrap(),
            pool_id: d.pool_id,
            flush_profile: d.flush_profile,
            qualification: d.qualification,
            provider_digest: ArtifactDigest([0x5D; 32]),
            record_alignment: d.record_alignment,
            check_block_size: d.check_block_size,
            target_size_bytes: 1 << 30,
            first_segment_generation: 1,
        },
        Arc::new(Seq(AtomicU64::new(0))),
        Arc::new(RawCodes),
    );
    let tlvs = [profile_tlv()];
    for (i, a) in args.allocations.iter().enumerate() {
        let payload: Vec<u8> = (0..9000u32).map(|x| (x % 251) as u8 ^ i as u8).collect();
        let recs = [RecordWrite {
            record_id: RecordId::from_bytes([0x70 + i as u8; 16]).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes([0x71; 16]).unwrap(),
            representation: raw_rep(),
            logical_length: payload.len() as u64,
            payload: &payload,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes([0x72; 16]).unwrap(),
        }];
        let batch = || WriteBatch {
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records: &recs,
            stream: None,
            io: nv_stx_encoded_store::store::WriteIo::Pool,
        };
        let sc = scope(a, a.generation);
        let receipts = st.write_blocking(&sc, batch()).unwrap();
        let r = &receipts[0];
        let mut buf = vec![0u8; r.stored_length as usize];
        let req = ReadRequest {
            record_id: r.record_id,
            security_domain: r.security_domain,
            locator: r.locator,
            range: None,
        };
        let rec = st.read_blocking(&sc, req, &mut buf).unwrap();
        assert_eq!(&rec.payload[..], &payload[..], "allocation {i} round trip");
        let ahead = scope(a, a.generation + 1);
        let e = st.write_blocking(&ahead, batch()).unwrap_err();
        assert_eq!(e.code().name(), Some("PF_OWNERSHIP_MISMATCH"));
    }
}

#[test]
fn p7_a_good_run_writes_the_oracle_pool_and_the_store_uses_it() {
    require_mapped();
    let bed = Bed::new("good");
    let args = bed.args(2);
    let ids = ids(2);
    let (rep, trace) = good_run(&bed, &args);
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    check_protocol(&trace, 2).unwrap();
    // POOL.desc against an oracle written from the flags and the §3.5 / SEAM-04 L1770 constants (not from plan())
    let img = fs::read(bed.pool().join("POOL.desc")).unwrap();
    let d = decode_pool_descriptor(&img, DecodeOptions::default()).unwrap();
    assert_eq!(d.optional_features, 0);
    assert_eq!(
        (d.cluster_id, d.node_id, d.pool_id, d.fs_uuid),
        (CLUSTER, NODE, POOL, UUID_BYTES)
    );
    assert_eq!(d.media_class, MediaClass::Nvme);
    assert_eq!(d.qualification, Qualification::DevelopmentOnly);
    assert_eq!((d.record_alignment, d.check_block_size), (4096, 65536));
    assert_eq!(d.flush_profile, FlushProfile::DevelopmentUnqualified);
    assert_eq!(d.clone_policy, ClonePolicy::ReflinkBannedInCode);
    assert_eq!((d.pool_generation, d.descriptor_seq), (1, 1));
    assert_eq!((d.device_identity_kind, d.device_identity.len()), (0, 0));
    assert_eq!(d.provisioning_policy_id, POLICY);
    assert!(d.tlvs.is_empty());
    // the outcome reports what was written
    assert_eq!(rep.pool, d);
    assert_eq!(rep.allocations.len(), 2);
    // the pre-write identity check, from observations the test takes itself; the paired negative changes the node
    let nv = OwnedFd::from(fs::File::open(bed.pool()).unwrap());
    let reg = PoolRegistration {
        cluster_id: CLUSTER,
        node_id: NODE,
        pool_id: POOL,
        fs_uuid: UUID_BYTES,
        attachment: Attachment::HostExported {
            transport: FabricTransport::Rdma,
        },
        pool_generation: None,
    };
    let obs = ObservedPool {
        statfs_type: XFS_SUPER_MAGIC,
        pool_root_mount_id: statx(&nv, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
            .unwrap()
            .stx_mnt_id,
        mount_ref_mount_id: bed.mnt_id,
        fs_uuid: UUID_BYTES,
        descriptor: Some(&img),
    };
    verify_pool_identity(&reg, &obs).unwrap();
    let other_node = PoolRegistration {
        node_id: [0x99; 16],
        ..reg
    };
    assert!(
        verify_pool_identity(&other_node, &obs).is_err(),
        "a different node is refused"
    );
    // each ALLOC.desc at allocation_dir(id)
    for (i, (id, cap)) in ids.allocations.iter().enumerate() {
        let bytes = fs::read(bed.pool().join(allocation_dir(id)).join("ALLOC.desc")).unwrap();
        let a = decode_allocation_descriptor(&bytes, DecodeOptions::default()).unwrap();
        let k = u8::try_from(i).unwrap();
        assert_eq!((a.optional_features, a.xfs_project_id), (0, 0));
        assert_eq!((a.allocation_id, a.pool_id), (*id, POOL));
        assert_eq!(
            (a.tenant_id, a.namespace_id),
            ([0x20 + k; 16], [0x30 + k; 16])
        );
        assert_eq!(a.allocation_generation, 1 + u64::from(k));
        assert_eq!(a.segment_generation_reserved_to, 65_536);
        assert_eq!(a.state, AllocationState::Active);
        assert_eq!(a.granted_by_capability, *cap);
        assert_eq!(a.descriptor_seq, 1);
        assert!(a.tlvs.is_empty());
        a.check_pool(&d).unwrap();
        assert_eq!(rep.allocations[i], a);
    }
    // modes 0700/0600, all the caller's; LOCK present
    let me = fs::metadata(&bed.root).unwrap().uid();
    let mut stack = vec![bed.pool()];
    while let Some(p) = stack.pop() {
        let m = fs::symlink_metadata(&p).unwrap();
        assert_eq!(m.uid(), me, "{}", p.display());
        if m.is_dir() {
            assert_eq!(m.mode() & 0o7777, 0o700, "{}", p.display());
            stack.extend(fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
        } else {
            assert_eq!(m.mode() & 0o7777, 0o600, "{}", p.display());
        }
    }
    assert!(bed.pool().join("LOCK").is_file());
    store_round_trip(&bed, &d, &args);
}

/// The golden: `POOL.desc` and both `ALLOC.desc` images that `examples/bed-pool-init` wrote before the move (main
/// eff00881b3, its `init::run` on this file's fake host with `args(2)`/`ids(2)`, captured from the builder run's
/// files as hex), as the non-zero byte runs of each 4096-byte image plus the whole image's SHA-256. A different byte
/// anywhere fails one of the two.
#[test]
fn g1_the_descriptors_are_byte_equal_to_the_pre_move_example_golden() {
    type Golden = (&'static str, &'static [(usize, &'static str)], &'static str);
    const GOLDEN: [Golden; 3] = [
        (
            "POOL.desc",
            &[
                (0, "4e56535458504f4c01000001"),
                (
                    24,
                    "1111111111111111111111111111111112121212121212121212121212121212\
                     131313131313131313131313131313130102030405060708090a0b0c0d0e0f10\
                     0100020000100000000001006300020001",
                ),
                (176, "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a001"),
                (4092, "23594a60"),
            ],
            "095d5fbb9b774f0eb46db671bf89e1615c09a72a77220fd86bd7850294633e3e",
        ),
        (
            "alloc0",
            &[
                (0, "4e56535458414c430100a0"),
                (
                    24,
                    "10405a5a5a5a5a5a5a5a5a5a5a5a5a5a13131313131313131313131313131313\
                     2020202020202020202020202020202030303030303030303030303030303030\
                     01",
                ),
                (
                    98,
                    "0100000000000100000000000000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c001",
                ),
                (4092, "fa649082"),
            ],
            "917435f3d88de0e7c3b6bcb7ac730ede254aca7fa131916be7ae8752ec5c98b1",
        ),
        (
            "alloc1",
            &[
                (0, "4e56535458414c430100a0"),
                (
                    24,
                    "10415a5a5a5a5a5a5a5a5a5a5a5a5a5a13131313131313131313131313131313\
                     2121212121212121212121212121212131313131313131313131313131313131\
                     02",
                ),
                (
                    98,
                    "0100000000000100000000000000c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c101",
                ),
                (4092, "4255ebc6"),
            ],
            "95027a8f217636fdd53559f84d27bfbc9cd05fc19e293430490328879531a37c",
        ),
    ];
    require_mapped();
    let bed = Bed::new("golden");
    let ids = ids(2);
    good_run(&bed, &bed.args(2));
    let files = [
        bed.pool().join("POOL.desc"),
        bed.pool()
            .join(allocation_dir(&ids.allocations[0].0))
            .join("ALLOC.desc"),
        bed.pool()
            .join(allocation_dir(&ids.allocations[1].0))
            .join("ALLOC.desc"),
    ];
    for ((name, runs, sha), path) in GOLDEN.iter().zip(&files) {
        let mut want = vec![0u8; 4096];
        for (off, hex) in *runs {
            let hex: String = hex.split_whitespace().collect();
            for (k, pair) in hex.as_bytes().chunks(2).enumerate() {
                want[off + k] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
        }
        // the golden itself is consistent: its runs rebuild the captured image's SHA-256
        assert_eq!(
            sha256_hex(&want),
            *sha,
            "{name}: golden runs vs golden digest"
        );
        let got = fs::read(path).unwrap();
        assert_eq!(got.len(), 4096, "{name}");
        assert_eq!(
            sha256_hex(&got),
            *sha,
            "{name}: written bytes differ from the golden"
        );
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn p1_an_absent_or_empty_pool_root_is_accepted() {
    require_mapped();
    let bed = Bed::new("p1-absent");
    good_run(&bed, &bed.args(1));
    assert_eq!(fs::metadata(bed.pool()).unwrap().mode() & 0o7777, 0o700);
    let bed = Bed::new("p1-empty");
    fs::create_dir(bed.pool()).unwrap();
    fs::set_permissions(bed.pool(), fs::Permissions::from_mode(0o700)).unwrap();
    let (_, trace) = good_run(&bed, &bed.args(1));
    assert_eq!(
        trace[0],
        Op::Create("nv-stx/LOCK".into()),
        "an existing nv-stx/ is not created again"
    );
}

#[test]
fn d1_a_pool_root_that_is_not_empty_or_not_ours_is_refused_untouched() {
    require_mapped();
    let mkroot = |bed: &Bed, mode: u32| {
        fs::create_dir(bed.pool()).unwrap();
        fs::set_permissions(bed.pool(), fs::Permissions::from_mode(mode)).unwrap();
    };
    let bed = Bed::new("d1-file");
    mkroot(&bed, 0o700);
    fs::write(bed.pool().join("x"), b"x").unwrap();
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::PoolRootNotEmpty
    );
    let bed = Bed::new("d1-t");
    mkroot(&bed, 0o700);
    fs::create_dir(bed.pool().join("t")).unwrap();
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::PoolRootNotEmpty
    );
    let bed = Bed::new("d1-desc");
    mkroot(&bed, 0o700);
    let (pool, _) = plan(&bed.args(1), MediaClass::Nvme).unwrap();
    fs::write(
        bed.pool().join("POOL.desc"),
        encode_pool_descriptor(&pool).unwrap(),
    )
    .unwrap();
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::DescriptorPresent
    );
    let bed = Bed::new("d1-mode");
    mkroot(&bed, 0o755);
    assert_eq!(denied(&bed, &bed.args(1), &bed.host()), Kind::PoolRootMode);
    // another owner cannot be made without privilege: the rule itself, both halves
    assert_eq!(
        check_pool_root(1001, 0o40700, 1000),
        Err(Kind::PoolRootOwner)
    );
    assert_eq!(
        check_pool_root(1000, 0o40750, 1000),
        Err(Kind::PoolRootMode)
    );
    assert_eq!(
        check_pool_root(1000, 0o41700, 1000),
        Err(Kind::PoolRootMode)
    );
    assert_eq!(check_pool_root(1000, 0o40700, 1000), Ok(()));
}

#[test]
fn d2_the_fs_uuid_must_equal_udevs() {
    let bed = Bed::new("d2-differs");
    let mut args = bed.args(1);
    args.fs_uuid[15] ^= 1;
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::FsUuidDiffers);
    let bed = Bed::new("d2-absent");
    fs::remove_file(bed.root.join(format!("udev/b{}:{}", bed.dev.0, bed.dev.1))).unwrap();
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::FsUuidUnobserved
    );
    let bed = Bed::new("d2-ext4");
    bed.udev(&format!("E:ID_FS_TYPE=ext4\nE:ID_FS_UUID={UUID}\n"));
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::FsUuidUnobserved
    );
    // the paired positive is p7 (equal UUIDs)
}

#[test]
fn d3_symlinks_are_never_followed() {
    let bed = Bed::new("d3-mount-link");
    let link = bed.root.join("link");
    symlink(&bed.mnt, &link).unwrap();
    let mut args = bed.args(1);
    args.mount = link.to_str().unwrap().into();
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::MountAbsent);
    // mountinfo itself names the symlink: probe_mount's NOFOLLOW open fails inside discovery (plan §8 L2)
    bed.mountinfo(&(bed.os_line((259, 2)) + &bed.mount_line(bed.mnt_id, &link)));
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::DiscoveryFailed);
    // nv-stx is a symlink to a sibling directory: refused, and the sibling is untouched (the snapshot covers it)
    let bed = Bed::new("d3-root-link");
    let sib = bed.mnt.join("sib");
    fs::create_dir(&sib).unwrap();
    fs::set_permissions(&sib, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&sib, bed.pool()).unwrap();
    let k = denied(&bed, &bed.args(1), &bed.host());
    assert!(
        matches!(k, Kind::DiscoveryFailed | Kind::PoolRootNotADirectory),
        "{k:?}"
    );
    assert!(
        fs::read_dir(&sib).unwrap().next().is_none(),
        "nothing written through the link"
    );
}

#[test]
fn d4_discovery_decides_mount_attachment_and_exclusion() {
    let bed = Bed::new("d4-plain");
    let plain = bed.root.join("plain");
    fs::create_dir(&plain).unwrap();
    let mut args = bed.args(1);
    args.mount = plain.to_str().unwrap().into();
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::MountAbsent);
    assert!(!plain.join(POOL_ROOT).exists());
    let bed = Bed::new("d4-attachment");
    let mut args = bed.args(1);
    args.attachment = AttachmentClass::DpuPcie;
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::AttachmentDiffers);
    let bed = Bed::new("d4-malformed");
    bed.mountinfo("garbage\n");
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::DiscoveryFailed
    );
    let bed = Bed::new("d4-os-disk");
    bed.mountinfo(&(bed.os_line(bed.dev) + &bed.mount_line(bed.mnt_id, &bed.mnt)));
    assert_eq!(denied(&bed, &bed.args(1), &bed.host()), Kind::Excluded);
    // an overmount: two entries for one mount point (plan §8 M1)
    let bed = Bed::new("d4-overmount");
    bed.mountinfo(
        &(bed.os_line((259, 2))
            + &bed.mount_line(bed.mnt_id, &bed.mnt)
            + &bed.mount_line(bed.mnt_id + 1, &bed.mnt)),
    );
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::MountAmbiguous
    );
}

#[test]
fn p4_an_unknown_attachment_runs_with_one_warning() {
    require_mapped();
    let bed = Bed::with_transport("p4-unknown", "xyz");
    let (rep, _) = good_run(&bed, &bed.args(1));
    assert_eq!(rep.warnings, vec!["attachment-unknown"]);
    assert_eq!(rep.attachment, Attachment::Unknown);
    assert!(bed.pool().join("POOL.desc").is_file());
}

#[test]
fn d5_the_fd_must_be_xfs_on_the_named_mount() {
    let bed = Bed::new("d5-ext4");
    let host = HostView {
        statfs_type: ext4,
        ..bed.host()
    };
    assert_eq!(denied(&bed, &bed.args(1), &host), Kind::NotXfs);
    // the public entry point refuses the same host the same way (the product build has no plain-directory path)
    let before = bed.snapshot();
    assert_eq!(adopt(&bed.args(1), &host).unwrap_err().kind, Kind::NotXfs);
    assert_eq!(bed.snapshot(), before);
    let bed = Bed::new("d5-mnt-id");
    bed.mountinfo(&(bed.os_line((259, 2)) + &bed.mount_line(bed.mnt_id + 7, &bed.mnt)));
    assert_eq!(
        denied(&bed, &bed.args(1), &bed.host()),
        Kind::MountIdDiffers
    );
    // the real fstatfs reader agrees with an independent statfs of the same directory
    let bed = Bed::new("d5-real");
    let fd = rustix::fs::open(
        &bed.mnt,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let real = card_statfs_type(fd.as_fd()).unwrap();
    assert_eq!(
        Some(real),
        u64::try_from(rustix::fs::statfs(&bed.mnt).unwrap().f_type).ok()
    );
    if real == XFS_SUPER_MAGIC {
        no_data("the tmp directory is XFS, so the real-fstatfs DENY cannot fire here");
    }
    let host = HostView {
        statfs_type: card_statfs_type,
        ..bed.host()
    };
    assert_eq!(denied(&bed, &bed.args(1), &host), Kind::NotXfs);
}

#[test]
fn d6_an_interruption_at_every_step_leaves_no_half_pool_and_a_rerun_decides() {
    require_mapped();
    let n_ops = {
        let bed = Bed::new("d6-count");
        good_run(&bed, &bed.args(2)).1.len()
    };
    assert!(n_ops > 30, "{n_ops} operations");
    for k in 0..n_ops {
        let bed = Bed::new(&format!("d6-stop{k}"));
        let (r, t) = run(&bed.args(2), &bed.host(), false, &mut |i, _| i == k);
        assert_eq!(r.unwrap_err().kind, Kind::Stopped, "step {k}");
        assert_eq!(t.len(), k + 1);
        check_partial(&bed, 2);
        let pool = bed.pool();
        let accept = !pool.exists() || fs::read_dir(&pool).unwrap().next().is_none();
        let before = bed.snapshot();
        let (r2, t2) = run(&bed.args(2), &bed.host(), false, &mut |_, _| false);
        if accept {
            r2.unwrap_or_else(|e| {
                panic!("step {k}: an absent or empty nv-stx/ is accepted: {e:?}")
            });
        } else {
            let e = r2.expect_err("a re-run over leftovers is refused");
            assert!(
                matches!(e.kind, Kind::PoolRootNotEmpty | Kind::DescriptorPresent),
                "step {k}: {e:?}"
            );
            assert!(t2.is_empty());
            assert_eq!(
                bed.snapshot(),
                before,
                "step {k}: the refused re-run changed the tree"
            );
        }
    }
}

#[test]
fn d6_a_file_planted_at_a_destination_is_never_replaced() {
    require_mapped();
    let bed = Bed::new("d6-plant");
    let ids = ids(1);
    let dest = bed
        .pool()
        .join(allocation_dir(&ids.allocations[0].0))
        .join("ALLOC.desc");
    let planted = dest.clone();
    let (r, _) = run(&bed.args(1), &bed.host(), false, &mut |_, op| {
        if matches!(op, Op::Fdatasync(p) if p.contains("alloc-")) {
            fs::write(&planted, b"planted").unwrap();
        }
        false
    });
    assert_eq!(r.unwrap_err().kind, Kind::Exists);
    assert_eq!(fs::read(&dest).unwrap(), b"planted");
    assert!(!bed.pool().join("POOL.desc").exists());
}

#[test]
fn d8_the_protocol_checker_refuses_every_missing_or_reordered_barrier() {
    require_mapped();
    let bed = Bed::new("d8");
    let (_, trace) = good_run(&bed, &bed.args(2));
    check_protocol(&trace, 2).unwrap();
    let drop_first = |pred: &dyn Fn(&Op) -> bool| {
        let mut t = trace.clone();
        t.remove(t.iter().position(pred).unwrap());
        t
    };
    for (what, t) in [
        ("fdatasync", drop_first(&|o| matches!(o, Op::Fdatasync(_)))),
        (
            "fsync(dest)",
            drop_first(
                &|o| matches!(o, Op::Fsync(p) if p.starts_with("nv-stx/a/") && p.len() > 15),
            ),
        ),
        (
            "fsync(t)",
            drop_first(&|o| matches!(o, Op::Fsync(p) if p == "nv-stx/t")),
        ),
    ] {
        assert!(check_protocol(&t, 2).is_err(), "missing {what} passed");
    }
    let mut swapped = trace.clone();
    let w = swapped
        .iter()
        .position(|o| matches!(o, Op::Write(_)))
        .unwrap();
    swapped.swap(w, w + 1);
    assert!(
        check_protocol(&swapped, 2).is_err(),
        "fdatasync before write passed"
    );
    // POOL.desc's block moved ahead of the first ALLOC.desc's
    let mut pool_first = trace.clone();
    let renames: Vec<usize> = trace
        .iter()
        .enumerate()
        .filter(|(_, o)| matches!(o, Op::Rename(..)))
        .map(|(i, _)| i)
        .collect();
    let (a0, p) = (renames[0] - 3, renames[2] - 3);
    for k in 0..6 {
        pool_first.swap(a0 + k, p + k);
    }
    assert!(
        check_protocol(&pool_first, 2).is_err(),
        "POOL.desc first passed"
    );
}

#[test]
fn p9_lock_is_held_during_the_run_and_released_after() {
    require_mapped();
    let bed = Bed::new("p9");
    let lock = bed.pool().join("LOCK");
    let mut during = None;
    let (r, _) = run(&bed.args(1), &bed.host(), false, &mut |_, op| {
        if during.is_none() && matches!(op, Op::Rename(..)) {
            let f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock)
                .unwrap();
            during = Some(flock(&f, FlockOperation::NonBlockingLockExclusive));
        }
        false
    });
    r.unwrap();
    assert_eq!(during, Some(Err(Errno::WOULDBLOCK)), "LOCK is held mid-run");
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    flock(&f, FlockOperation::NonBlockingLockExclusive).unwrap();
}

fn root_ids() -> Result<ProcIds, String> {
    Ok(ProcIds {
        ids: ProcessIds {
            euid: 0,
            overflow: 65534,
        },
        umask: 0o022,
    })
}

fn unmapped_ids() -> Result<ProcIds, String> {
    Ok(ProcIds {
        ids: ProcessIds {
            euid: 65534,
            overflow: 65534,
        },
        umask: 0o022,
    })
}

fn unreadable_ids() -> Result<ProcIds, String> {
    Err("/proc/self/status: unreadable".into())
}

fn owner_masking_umask() -> Result<ProcIds, String> {
    card_proc_ids().map(|p| ProcIds { umask: 0o277, ..p })
}

/// The four ownership refusals and the fake `/proc` views that raise them (also used by the create-allocation DENY).
pub(crate) const OWNERSHIP_CASES: [(ProcView, RefusalKind); 4] = [
    (root_ids, RefusalKind::RootRefused),
    (unmapped_ids, RefusalKind::UidUnmapped),
    (unreadable_ids, RefusalKind::UidUnreadable),
    (owner_masking_umask, RefusalKind::UmaskRefused),
];

#[test]
fn d9a_ownership_must_be_establishable_before_any_write() {
    for (f, want) in OWNERSHIP_CASES {
        let bed = Bed::new("d9a");
        let host = HostView {
            proc_ids: f,
            ..bed.host()
        };
        assert_eq!(denied(&bed, &bed.args(1), &host), want);
    }
}

#[test]
fn p9a_the_effective_uid_and_umask_are_read_from_proc() {
    // The text parse moved with the read into the one reader, `nv_stx_net::proc_ids` (CT-WS-64): its CT-ID-68 table
    // holds "field 2 is the effective uid", and `umask_is_read_from_the_one_status_reader_and_fails_closed` the
    // `Umask:` line, both halves. Here: the real view against independent sources.
    require_mapped();
    // the owner of a file this process just created, and the mode the kernel gave a file created 0666
    let bed = Bed::new("p9a");
    let me = fs::metadata(&bed.root).unwrap().uid();
    let view = card_proc_ids().unwrap();
    assert_eq!(view.ids.euid, me);
    let f = bed.root.join("umask-oracle");
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&f)
            .unwrap();
    }
    assert_eq!(
        fs::metadata(&f).unwrap().mode() & 0o777,
        0o666 & !view.umask
    );
}

#[test]
fn d3_the_tools_own_resolver_refuses_a_symlink_at_any_component() {
    // CP-014 discovery refuses a symlinked nv-stx/ before adoption's own open runs (d3 above), so its resolver is
    // tested directly: a symlink as the last component and as an inner component are both refused, and the same
    // paths through real directories open
    let bed = Bed::new("d3-resolver");
    let root = rustix::fs::open(
        &bed.mnt,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    fs::create_dir_all(bed.mnt.join("real/inner")).unwrap();
    // a relative target that stays beneath the root: only RESOLVE_NO_SYMLINKS refuses it as an inner component
    // (RESOLVE_BENEATH alone would already refuse an absolute target)
    symlink("real", bed.mnt.join("link")).unwrap();
    assert!(open_dir(root.as_fd(), "real").is_ok());
    assert!(open_dir(root.as_fd(), "real/inner").is_ok());
    assert!(
        open_dir(root.as_fd(), "link").is_err(),
        "a symlink as the last component"
    );
    assert!(
        open_dir(root.as_fd(), "link/inner").is_err(),
        "a symlink as an inner component"
    );
    assert!(read_image(&root, "link/inner/x").is_err());
}

/// New with the library (q192 G5 PR1): a request bed-pool-init's parser never builds is refused before any write
/// (DENY); the paired PRESERVE is p7, whose IDs are distinct and generations at least 1.
#[test]
fn d11_a_request_with_a_repeated_allocation_id_or_generation_0_is_refused_untouched() {
    let bed = Bed::new("d11-dup");
    let mut args = bed.args(2);
    args.allocations[1].allocation = args.allocations[0].allocation;
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::RequestInvalid);
    let bed = Bed::new("d11-gen0");
    let mut args = bed.args(1);
    args.allocations[0].generation = 0;
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::RequestInvalid);
    let bed = Bed::new("d11-device");
    let mut args = bed.args(1);
    // a device identity without a kind breaks the §3.5 field rule: refused at encoding, before any write
    args.device_identity = vec![1, 2, 3];
    assert_eq!(denied(&bed, &args, &bed.host()), Kind::EncodeFailed);
}

/// Every refusal maps to one of the two registered codes the open path uses, with the refusal as the typed source.
#[test]
fn e1_a_refusal_maps_to_a_registered_pf_code_with_its_source() {
    for (k, want) in [
        (Kind::NotXfs, "PF_POOL_UNAVAILABLE"),
        (Kind::Exists, "PF_POOL_UNAVAILABLE"),
        (Kind::LockBusy, "PF_POOL_UNAVAILABLE"),
        (Kind::RequestInvalid, "PF_POOL_UNAVAILABLE"),
        (Kind::WriteFailed, "PF_IO"),
        (Kind::ReadBackFailed, "PF_IO"),
        (Kind::RandomFailed, "PF_IO"),
    ] {
        let e = NvStxError::from(refuse(k, "detail"));
        assert_eq!(e.code().name(), Some(want), "{k:?}");
        let src = std::error::Error::source(&e)
            .and_then(|s| s.downcast_ref::<Refusal>())
            .expect("typed source");
        assert_eq!(src.kind, k);
    }
}

/// The product build (no `bed-plain-dir`) has no plain-directory path: even the crate-internal plain run refuses
/// before any write, so only an XFS that passes every check is adopted (DENY; the paired PRESERVE is p7).
#[cfg(not(feature = "bed-plain-dir"))]
#[test]
fn d12_a_build_without_the_bed_feature_has_no_plain_directory_path() {
    let bed = Bed::new("d12");
    bed.mountinfo("");
    let host = HostView {
        statfs_type: ext4,
        ..bed.host()
    };
    let before = bed.snapshot();
    let (r, t) = run(&bed.args(1), &host, true, &mut |_, _| false);
    assert_eq!(r.unwrap_err().kind, Kind::NotXfs);
    assert!(t.is_empty(), "wrote {t:?}");
    assert_eq!(bed.snapshot(), before);
}

/// PILOT (`adopt_bed_plain_dir`, a bed-plain-dir build): on an ext4 host whose mountinfo does not list the directory
/// as a mount, the bed's plain directory gets the pool, in the §3.5 order; the same host through `adopt` refuses
/// before any write (d5's rule).
#[cfg(feature = "bed-plain-dir")]
#[test]
fn pilot_plain_dir_writes_the_pool_without_xfs_or_a_mount() {
    require_mapped();
    let bed = Bed::new("plain-dir");
    bed.mountinfo("");
    let host = HostView {
        roots: bed.roots(),
        statfs_type: ext4,
        proc_ids: card_proc_ids,
    };
    let args = bed.args(1);
    let refused = denied(&bed, &args, &host);
    assert!(
        matches!(
            refused,
            Kind::DiscoveryFailed | Kind::MountAbsent | Kind::NotXfs
        ),
        "{refused:?}"
    );
    let (r, t) = run(&args, &host, true, &mut |_, _| false);
    r.expect("the plain-directory pool is written");
    assert!(bed.pool().join("POOL.desc").is_file());
    check_protocol(&t, 1).unwrap();
    // the public feature-gated entry refuses a second run over the written pool root (DescriptorPresent is
    // discovery's; the plain path sees a non-empty nv-stx/)
    assert_eq!(
        adopt_bed_plain_dir(&args, &host).unwrap_err().kind,
        Kind::PoolRootNotEmpty
    );
}

// ---- adopt_managed: the management route's entry (q192 G5 PR2; SEAM-04 owner rulings of 24 November 2026) ----

/// Runs the managed entry with a draw that answers `POOL` and counts its calls: (result, trace, draws).
fn run_counted(
    args: &ManagedAdoptRequest,
    host: &HostView,
) -> (Result<Adoption, Refusal>, Vec<Op>, usize) {
    let mut draws = 0usize;
    let (r, t) = run_managed(
        args,
        host,
        &mut || {
            draws += 1;
            Ok(PoolId::from_bytes(POOL).unwrap())
        },
        &mut |_, _| false,
    );
    (r, t, draws)
}

/// Runs a managed case that must refuse before any write: no draw, no operation, and the tree byte-identical.
fn denied_managed(bed: &Bed, args: &ManagedAdoptRequest) -> Kind {
    let before = bed.snapshot();
    let (r, t, draws) = run_counted(args, &bed.host());
    let k = r.expect_err("the case was accepted").kind;
    assert!(t.is_empty(), "{k:?}: wrote {t:?}");
    assert_eq!(draws, 0, "{k:?}: drew a pool ID for a refused adoption");
    assert_eq!(bed.snapshot(), before, "{k:?} changed the tree");
    k
}

/// The route's request: no pool ID, attachment class or allocation; the bed's identity.
fn managed_args(bed: &Bed) -> ManagedAdoptRequest {
    let a = bed.args(0);
    ManagedAdoptRequest {
        mount: a.mount,
        cluster: a.cluster,
        node: a.node,
        fs_uuid: a.fs_uuid,
        device_identity_kind: a.device_identity_kind,
        device_identity: a.device_identity,
        provisioning_policy_id: a.provisioning_policy_id,
    }
}

fn set_mode(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

/// ALLOW: a fresh empty XFS mount root gets the pool (POOL.desc last, the §3.5 order), whatever attachment class the
/// request names; the pool reopens through the open path's identity check.
#[test]
fn m1_a_fresh_empty_mount_is_adopted() {
    require_mapped();
    let bed = Bed::new("m1");
    let args = managed_args(&bed);
    let (r, trace, draws) = run_counted(&args, &bed.host());
    let Adoption::Adopted(out) = r.expect("adopted") else {
        panic!("a fresh mount answered an existing pool");
    };
    assert_eq!(draws, 1, "one pool ID per adoption");
    check_protocol(&trace, 0).unwrap();
    assert_eq!(out.pool.pool_id, POOL);
    assert_eq!(out.pool.fs_uuid, UUID_BYTES);
    assert_eq!(fs::metadata(bed.pool()).unwrap().mode() & 0o7777, 0o700);
    assert!(bed.pool().join("POOL.desc").is_file());
    assert!(bed.pool().join("a").is_dir());
}

/// ALLOW (ruling 3): an operator-created empty `nv-stx/`, 0700 and storage's, is adopted even though the mount root
/// is not writable; nothing above `nv-stx/` is created. DENY pair: the same unwritable root without `nv-stx/` (m5).
#[test]
fn m2_a_pre_created_pool_root_is_adopted_on_an_unwritable_mount_root() {
    require_mapped();
    let bed = Bed::new("m2");
    fs::create_dir(bed.pool()).unwrap();
    set_mode(&bed.pool(), 0o700);
    set_mode(&bed.mnt, 0o555);
    let (r, trace, _) = run_counted(&managed_args(&bed), &bed.host());
    set_mode(&bed.mnt, 0o755);
    assert!(matches!(r.expect("adopted"), Adoption::Adopted(_)));
    assert_eq!(
        trace[0],
        Op::Create("nv-stx/LOCK".into()),
        "nv-stx/ is not created again"
    );
}

/// DENY (nv-stx5's L5 on #4071): the mount-root listing starts at the first entry whatever the gathered root
/// descriptor's file offset: a root fd already read to its end still sees the entry beside `nv-stx/` and refuses (a
/// `dup` of it would share that offset and list nothing). ALLOW (PRESERVE): a root holding only `nv-stx/` passes.
#[test]
fn l5_the_mount_root_listing_ignores_the_root_descriptors_offset() {
    let d = std::env::temp_dir().join(format!("nvstx-adopt-l5-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join(POOL_ROOT)).unwrap();
    fs::write(d.join("other"), b"").unwrap();
    let root = rustix::fs::open(
        &d,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    // read the root's own open file description to its end, moving its offset past every entry
    let mut seen = 0usize;
    let mut spent = Dir::new(root.try_clone().unwrap()).unwrap();
    while let Some(e) = spent.read() {
        e.unwrap();
        seen += 1;
    }
    assert_eq!(seen, 4, ". .. nv-stx other");
    let r = mount_root_holds_only_pool_root(&root).unwrap_err();
    assert_eq!(r.kind, Kind::MountRootNotEmpty);
    fs::remove_file(d.join("other")).unwrap();
    mount_root_holds_only_pool_root(&root).unwrap();
    let _ = fs::remove_dir_all(&d);
}

/// ALLOW (ruling 3): a re-adopt of this node's pool answers `AlreadyAdopted` with its pool ID and fs UUID, writes
/// nothing, and leaves the tree byte-equal, with and without allocations.
#[test]
fn m3_a_matching_pool_is_already_adopted_and_nothing_is_written() {
    require_mapped();
    for (name, n) in [("m3-empty", 0), ("m3-allocs", 2)] {
        let bed = Bed::new(name);
        // the pool: a managed adoption, or the bed's with allocations (the same bytes and order)
        let written = if n == 0 {
            match run_counted(&managed_args(&bed), &bed.host()).0.unwrap() {
                Adoption::Adopted(out) => out,
                Adoption::AlreadyAdopted { .. } => panic!("{name}: a fresh mount was adopted"),
            }
        } else {
            good_run(&bed, &bed.args(n)).0
        };
        let before = bed.snapshot();
        let (r, trace, draws) = run_counted(&managed_args(&bed), &bed.host());
        match r.expect("answered") {
            Adoption::AlreadyAdopted {
                pool_id,
                fs_uuid,
                attachment,
                pool_generation,
            } => {
                assert_eq!(*pool_id.as_bytes(), POOL, "{name}");
                assert_eq!(fs_uuid, UUID_BYTES, "{name}");
                // q192 G5 PR3 part B: the identity a Pool 0x08 record names, as the first adoption wrote and observed it
                assert_eq!(
                    pool_generation, written.pool.pool_generation,
                    "{name}: the descriptor's generation"
                );
                assert_eq!(attachment, written.attachment, "{name}: the observed class");
                assert_eq!(
                    attachment.class(),
                    AttachmentClass::HostExported,
                    "{name}: an rdma bed"
                );
            }
            Adoption::Adopted(_) => panic!("{name}: adopted over an existing pool"),
        }
        assert_eq!(draws, 0, "{name}: drew a pool ID for an existing pool");
        assert!(trace.is_empty(), "{name}: wrote {trace:?}");
        assert_eq!(bed.snapshot(), before, "{name}: the tree changed");
        // the public entry answers the same, and never calls its draw
        let mut never =
            || -> Result<PoolId, Refusal> { panic!("{name}: drew for an existing pool") };
        assert!(matches!(
            adopt_managed(&managed_args(&bed), &bed.host(), &mut never).unwrap(),
            Adoption::AlreadyAdopted { .. }
        ));
    }
}

/// ALLOW (nv-stx's SEAM-01/02 ruling of 24 November 2026, condition 2): the pool ID is drawn once per adoption, after
/// every check, and persisted before the answer; a re-adopt answers the RECORDED ID (not a second draw's) and draws
/// nothing. DENY pair: a refused draw writes nothing.
#[test]
fn m13_the_pool_id_is_drawn_once_and_the_recorded_one_answers_after() {
    require_mapped();
    let bed = Bed::new("m13");
    let first = PoolId::from_bytes([0x5a; 16]).unwrap();
    let mut n = 0usize;
    let r = adopt_managed(&managed_args(&bed), &bed.host(), &mut || {
        n += 1;
        Ok(first)
    })
    .unwrap();
    assert_eq!(n, 1);
    let Adoption::Adopted(out) = r else {
        panic!("a fresh mount answered an existing pool")
    };
    assert_eq!(out.pool.pool_id, *first.as_bytes());
    // a second call whose draw would answer another ID gets the recorded one, with no draw
    let other = PoolId::from_bytes([0x6b; 16]).unwrap();
    let mut m = 0usize;
    let again = adopt_managed(&managed_args(&bed), &bed.host(), &mut || {
        m += 1;
        Ok(other)
    })
    .unwrap();
    assert_eq!(m, 0, "a re-adopt drew a pool ID");
    assert!(matches!(again, Adoption::AlreadyAdopted { pool_id, .. } if pool_id == first));
    // DENY: a refused draw (the mint failed) writes nothing
    let bed = Bed::new("m13-draw-refused");
    let before = bed.snapshot();
    let (r, t) = run_managed(
        &managed_args(&bed),
        &bed.host(),
        &mut || Err(refuse(Kind::RandomFailed, "no entropy")),
        &mut |_, _| false,
    );
    assert_eq!(r.unwrap_err().kind, Kind::RandomFailed);
    assert!(t.is_empty(), "wrote {t:?}");
    assert_eq!(bed.snapshot(), before);
}

/// DENY (ruling 2): any entry beside `nv-stx/` in the mount root refuses, a hidden one included, with or without a
/// pool; nothing is written.
#[test]
fn m4_an_entry_beside_the_pool_root_is_refused() {
    require_mapped();
    for (name, entry) in [("m4-stray", "stray"), ("m4-dot", ".foo")] {
        let bed = Bed::new(name);
        fs::write(bed.mnt.join(entry), b"x").unwrap();
        assert_eq!(
            denied_managed(&bed, &managed_args(&bed)),
            Kind::MountRootNotEmpty,
            "{name}"
        );
    }
    let bed = Bed::new("m4-dir-beside-pool");
    good_run(&bed, &bed.args(1));
    fs::create_dir(bed.mnt.join(".snapshots")).unwrap();
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::MountRootNotEmpty
    );
}

/// DENY (rulings 2, 3): a mount root storage cannot write, with no `nv-stx/`, refuses with the registered code whose
/// detail names the operator step; nothing is written or chmod-ed.
#[test]
fn m5_an_unwritable_mount_root_without_a_pool_root_is_refused() {
    require_mapped();
    let bed = Bed::new("m5");
    set_mode(&bed.mnt, 0o555);
    let before = bed.snapshot();
    let (r, t, draws) = run_counted(&managed_args(&bed), &bed.host());
    assert_eq!(draws, 0);
    let mode = fs::metadata(&bed.mnt).unwrap().mode() & 0o7777;
    set_mode(&bed.mnt, 0o755);
    let e = r.expect_err("adopted on an unwritable root");
    assert_eq!(e.kind, Kind::MountRootNotWritable);
    assert!(e.detail.contains("pre-create nv-stx/"), "{}", e.detail);
    assert_eq!(
        e.kind.route_code(),
        nv_stx_errors::pf::PF_ADOPT_MOUNT_ROOT_NOT_WRITABLE
    );
    assert!(t.is_empty(), "wrote {t:?}");
    assert_eq!(mode, 0o555, "the mount root was chmod-ed");
    assert_eq!(bed.snapshot(), before);
}

/// DENY: `nv-stx/` that is not storage's 0700 directory, or holds anything without a `POOL.desc`, refuses (never
/// adopted over); the owner rule is the shared `check_pool_root` (another owner needs privilege to create).
#[test]
fn m6_a_pool_root_that_is_not_ours_or_not_empty_is_refused() {
    require_mapped();
    let bed = Bed::new("m6-mode");
    fs::create_dir(bed.pool()).unwrap();
    set_mode(&bed.pool(), 0o755);
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::PoolRootMode
    );
    let bed = Bed::new("m6-leftover");
    fs::create_dir(bed.pool()).unwrap();
    set_mode(&bed.pool(), 0o700);
    fs::create_dir(bed.pool().join("t")).unwrap();
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::PoolRootNotEmpty
    );
    assert_eq!(
        check_pool_root(1001, 0o40700, 1000),
        Err(Kind::PoolRootOwner)
    );
    for k in [
        Kind::PoolRootMode,
        Kind::PoolRootOwner,
        Kind::PoolRootNotEmpty,
    ] {
        assert_eq!(
            k.route_code(),
            nv_stx_errors::pf::PF_ADOPT_POOL_ROOT_REFUSED
        );
    }
}

/// DENY (ruling 1): a POOL.desc whose identity does not match is refused with nothing written: its fs UUID differs
/// from the request's and udev's, it names another node, or another cluster.
#[test]
fn m7_a_pool_desc_of_another_identity_is_refused() {
    require_mapped();
    let bed = Bed::new("m7-uuid");
    good_run(&bed, &bed.args(1));
    // udev and the request now agree on another UUID; the descriptor keeps the first
    let other = "01020304-0506-0708-090a-0b0c0d0e0f11";
    bed.udev(&format!("E:ID_FS_TYPE=xfs\nE:ID_FS_UUID={other}\n"));
    let mut args = managed_args(&bed);
    args.fs_uuid[15] = 0x11;
    assert_eq!(denied_managed(&bed, &args), Kind::DescriptorForeign);
    let bed = Bed::new("m7-node");
    good_run(&bed, &bed.args(1));
    let mut args = managed_args(&bed);
    args.node = NodeId::from_bytes([0x77; 16]).unwrap();
    assert_eq!(denied_managed(&bed, &args), Kind::DescriptorForeign);
    let bed = Bed::new("m7-cluster");
    good_run(&bed, &bed.args(1));
    let mut args = managed_args(&bed);
    args.cluster = ClusterId::from_bytes([0x78; 16]).unwrap();
    assert_eq!(denied_managed(&bed, &args), Kind::DescriptorForeign);
    assert_eq!(
        Kind::DescriptorForeign.route_code(),
        nv_stx_errors::pf::PF_ADOPT_DESCRIPTOR_FOREIGN
    );
}

/// DENY (ruling 1): a matching POOL.desc with a missing or damaged ALLOC.desc, or no `a/`, is a refusal, never a
/// repair: nothing is written.
#[test]
fn m8_a_missing_or_corrupt_alloc_desc_is_refused_never_repaired() {
    require_mapped();
    let ids = ids(1);
    let alloc_rel = allocation_dir(&ids.allocations[0].0);
    let bed = Bed::new("m8-missing");
    good_run(&bed, &bed.args(1));
    fs::remove_file(bed.pool().join(&alloc_rel).join("ALLOC.desc")).unwrap();
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::AllocationInvalid
    );
    let bed = Bed::new("m8-corrupt");
    good_run(&bed, &bed.args(1));
    let p = bed.pool().join(&alloc_rel).join("ALLOC.desc");
    let mut b = fs::read(&p).unwrap();
    b[100] ^= 0xFF;
    fs::write(&p, b).unwrap();
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::AllocationInvalid
    );
    let bed = Bed::new("m8-no-a");
    good_run(&bed, &bed.args(0));
    fs::remove_dir(bed.pool().join("a")).unwrap();
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::AllocationInvalid
    );
    assert_eq!(
        Kind::AllocationInvalid.route_code(),
        nv_stx_errors::pf::PF_ADOPT_ALLOCATION_INVALID
    );
}

/// DENY: a POOL.desc that does not decode fails discovery itself (a damaged descriptor is never reported absent):
/// refused with nothing written, as a host failure (PF_IO), not a 422.
#[test]
fn m9_a_corrupt_pool_desc_is_refused() {
    require_mapped();
    let bed = Bed::new("m9");
    good_run(&bed, &bed.args(1));
    let p = bed.pool().join("POOL.desc");
    let mut b = fs::read(&p).unwrap();
    b[40] ^= 0xFF;
    fs::write(&p, b).unwrap();
    let k = denied_managed(&bed, &managed_args(&bed));
    assert_eq!(k, Kind::DiscoveryFailed);
    assert_eq!(k.route_code(), nv_stx_errors::pf::PF_IO);
}

/// DENY (nv-stx5's condition on the deferred GETFSUUID leg): the udev record read is the one of the device behind the
/// root fd's `st_dev`. A mountinfo entry naming another device, whose udev record carries the request's UUID, is
/// refused before any write: the fd's device is compared with mountinfo's (gather, `MountChanged`; discovery's
/// probe refuses it first) before `udev_fs_uuid` is read.
#[test]
fn m10_a_mountinfo_device_other_than_the_fds_is_never_trusted() {
    let bed = Bed::new("m10");
    let fake = (7u32, 99u32);
    assert_ne!(fake, bed.dev, "harness: the fake device is the real one");
    bed.mountinfo(
        &(bed.os_line((259, 2))
            + &format!(
                "{} 74 {}:{} / {} rw,relatime shared:613 - xfs /dev/nvme1n1 rw,attr2,inode64\n",
                bed.mnt_id,
                fake.0,
                fake.1,
                bed.mnt.display()
            )),
    );
    bed.file(
        &format!("udev/b{}:{}", fake.0, fake.1),
        &format!("E:ID_FS_TYPE=xfs\nE:ID_FS_UUID={UUID}\n"),
    );
    for k in [
        denied_managed(&bed, &managed_args(&bed)),
        denied(&bed, &bed.args(1), &bed.host()),
    ] {
        assert!(
            matches!(
                k,
                Kind::DiscoveryFailed | Kind::MountChanged | Kind::MountAbsent | Kind::Excluded
            ),
            "{k:?}"
        );
    }
}

/// DENY: the bed's refusals keep their kinds through the managed entry, and each maps to its registered 422 code.
#[test]
fn m11_the_shared_checks_refuse_with_registered_route_codes() {
    use nv_stx_errors::pf;
    let bed = Bed::new("m11-uuid");
    let mut args = managed_args(&bed);
    args.fs_uuid[15] ^= 1;
    assert_eq!(denied_managed(&bed, &args), Kind::FsUuidDiffers);
    let bed = Bed::new("m11-no-uuid");
    fs::remove_file(bed.root.join(format!("udev/b{}:{}", bed.dev.0, bed.dev.1))).unwrap();
    assert_eq!(
        denied_managed(&bed, &managed_args(&bed)),
        Kind::FsUuidUnobserved
    );
    let bed = Bed::new("m11-os-disk");
    bed.mountinfo(&(bed.os_line(bed.dev) + &bed.mount_line(bed.mnt_id, &bed.mnt)));
    assert_eq!(denied_managed(&bed, &managed_args(&bed)), Kind::Excluded);
    let bed = Bed::new("m11-plain");
    let plain = bed.root.join("plain");
    fs::create_dir(&plain).unwrap();
    let mut args = managed_args(&bed);
    args.mount = plain.to_str().unwrap().into();
    assert_eq!(denied_managed(&bed, &args), Kind::MountAbsent);
    for (k, code) in [
        (Kind::MountAbsent, pf::PF_ADOPT_MOUNT_REFUSED),
        (Kind::MountAmbiguous, pf::PF_ADOPT_MOUNT_REFUSED),
        (Kind::MountChanged, pf::PF_ADOPT_MOUNT_REFUSED),
        (Kind::MountIdDiffers, pf::PF_ADOPT_MOUNT_REFUSED),
        (Kind::NotXfs, pf::PF_ADOPT_NOT_XFS),
        (Kind::FsUuidDiffers, pf::PF_ADOPT_FS_UUID_MISMATCH),
        (Kind::FsUuidUnobserved, pf::PF_ADOPT_FS_UUID_UNOBSERVED),
        (Kind::Excluded, pf::PF_ADOPT_DEVICE_EXCLUDED),
        (Kind::MountRootNotEmpty, pf::PF_ADOPT_MOUNT_ROOT_NOT_EMPTY),
        (Kind::WriteFailed, pf::PF_IO),
        (Kind::LockBusy, pf::PF_POOL_UNAVAILABLE),
    ] {
        assert_eq!(k.route_code(), code, "{k:?}");
    }
    // every PF_ADOPT_* code is a 422 (validation_failed) with effect none
    for code in [
        pf::PF_ADOPT_MOUNT_REFUSED,
        pf::PF_ADOPT_NOT_XFS,
        pf::PF_ADOPT_FS_UUID_MISMATCH,
        pf::PF_ADOPT_FS_UUID_UNOBSERVED,
        pf::PF_ADOPT_DEVICE_EXCLUDED,
        pf::PF_ADOPT_POOL_ROOT_REFUSED,
        pf::PF_ADOPT_MOUNT_ROOT_NOT_EMPTY,
        pf::PF_ADOPT_MOUNT_ROOT_NOT_WRITABLE,
        pf::PF_ADOPT_DESCRIPTOR_FOREIGN,
        pf::PF_ADOPT_ALLOCATION_INVALID,
    ] {
        assert_eq!(
            nv_stx_errors::registry::lookup(code).map(|e| e.kind()),
            Some(nv_stx_errors::ErrorKind::ValidationFailed),
            "{code}"
        );
    }
}

/// DENY: the managed entry has no NotXfs bypass: a non-XFS statfs type refuses before any write.
#[test]
fn m12_a_non_xfs_mount_is_refused() {
    let bed = Bed::new("m12");
    let host = HostView {
        statfs_type: ext4,
        ..bed.host()
    };
    let before = bed.snapshot();
    let (r, t, draws) = run_counted(&managed_args(&bed), &host);
    assert_eq!(r.unwrap_err().kind, Kind::NotXfs);
    assert!(t.is_empty());
    assert_eq!(draws, 0);
    assert_eq!(bed.snapshot(), before);
}
