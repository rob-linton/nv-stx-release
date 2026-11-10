//! Shared fixtures for the CP-014 lane tests (D36 WP-D0-15 S4a): a fresh temporary pool root with one allocation
//! directory, codec-valid segment and record headers, and a test-only representation registry.
//!
//! Harness health: every pool root is created fresh under Cargo's per-crate test temp dir (real disk, not tmpfs),
//! checked empty and writable before use, and removed after. A root that cannot be created panics with its path, which
//! is a harness failure and never a pass.
#![allow(dead_code)]

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_cp_014_xfs_store::lane::{SegmentOwner, allocation_dir};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, ENCRYPTION_NONE, RecordHeaderV1, RecordKind,
    ReprField, ReprRegistry, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv,
};
use nv_stx_format::segment::{LaneClass, SegmentHeaderV1};

pub(crate) const CHUNKING_RAW: u16 = 0x0301;
pub(crate) const CHECK_BLOCK: u32 = 4096;
pub(crate) const ALIGN: u32 = 4096;

/// The raw baseline codes only. Test tooling, never a PF-local production copy of SEAM-02's registry (INV-PF-02).
pub(crate) struct RawCodes;

impl ReprRegistry for RawCodes {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        version == 1
            && match field {
                ReprField::Compression => code == COMPRESSION_NONE,
                ReprField::Encryption => code == ENCRYPTION_NONE,
                ReprField::Chunking => code == CHUNKING_RAW,
            }
    }
}

pub(crate) const OWNER: SegmentOwner = SegmentOwner {
    pool_id: [0xC1; 16],
    allocation_id: [0xC2; 16],
    tenant_id: [0xC3; 16],
    namespace_id: [0xC4; 16],
    security_domain_id: [0xC5; 16],
    allocation_generation: 1,
};
pub(crate) const PROFILE: [u8; 16] = [0xC7; 16];
pub(crate) const NODE: [u8; 16] = [0xC6; 16];
pub(crate) const STAGING: [u8; 16] = [0xC8; 16];

pub(crate) fn profile_context() -> Tlv {
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(&PROFILE);
    v[16..24].copy_from_slice(&1u64.to_le_bytes());
    v[24..26].copy_from_slice(&1u16.to_le_bytes());
    Tlv {
        typ: TLV_PROFILE_CONTEXT,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: v,
    }
}

pub(crate) fn segment_header(
    o: &SegmentOwner,
    segment_id: [u8; 16],
    target: u64,
) -> SegmentHeaderV1 {
    SegmentHeaderV1 {
        required_features: 0,
        optional_features: 0,
        record_alignment: ALIGN,
        check_block_size: CHECK_BLOCK,
        segment_id,
        pool_id: o.pool_id,
        allocation_id: o.allocation_id,
        tenant_id: o.tenant_id,
        namespace_id: o.namespace_id,
        security_domain_id: o.security_domain_id,
        segment_generation: 1,
        allocation_generation: o.allocation_generation,
        target_size_bytes: target,
        media_class: MediaClass::Nvme,
        lane_class: LaneClass::LargeSequential,
        created_by_node_id: NODE,
        writer_epoch: 1,
        tlvs: vec![profile_context()],
    }
}

/// A raw data-chunk header of `o`'s namespace. The lane fills the physical fields.
pub(crate) fn record_header(o: &SegmentOwner, record_id: [u8; 16], logical: u64) -> RecordHeaderV1 {
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: CHUNKING_RAW,
        chunking_version: 1,
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression_code: COMPRESSION_NONE,
        compression_version: 1,
        encryption_code: ENCRYPTION_NONE,
        encryption_version: 1,
        tenant: o.tenant_id,
        namespace: o.namespace_id,
        security_domain: o.security_domain_id,
        record_id,
        allocation_id: o.allocation_id,
        allocation_generation: o.allocation_generation,
        segment_generation: 0,
        logical_length: logical,
        stored_length: 0,
        check_block_size: 0,
        record_sequence: 0,
        staging_lease_id: STAGING,
        tlvs: vec![profile_context()],
    }
}

/// Test IDs: distinct and non-zero. Production record and segment IDs are CSPRNG values (INV-PF-34); these only need
/// to be unique within a test.
pub(crate) fn test_id(tag: u8, n: u64) -> [u8; 16] {
    let mut id = [tag; 16];
    id[8..].copy_from_slice(&n.wrapping_add(1).to_le_bytes());
    id
}

pub(crate) fn pattern(seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            ((i as u64)
                .wrapping_mul(31)
                .wrapping_add(seed.wrapping_mul(7))
                % 251) as u8
        })
        .collect()
}

/// A fresh pool root with `owner`'s allocation directory; removed on drop.
pub(crate) struct Pool {
    pub(crate) path: PathBuf,
    pub(crate) root: OwnedFd,
}

static N: AtomicU64 = AtomicU64::new(0);

impl Pool {
    pub(crate) fn new(owner: &SegmentOwner) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "cp014-lane-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        // harness health, before: a fresh, empty, writable root
        assert!(!path.exists(), "harness: {} already exists", path.display());
        std::fs::create_dir_all(path.join(allocation_dir(&owner.allocation_id)))
            .unwrap_or_else(|e| panic!("harness: cannot create {}: {e}", path.display()));
        let root = OwnedFd::from(
            std::fs::File::open(&path)
                .unwrap_or_else(|e| panic!("harness: cannot open {}: {e}", path.display())),
        );
        Self { path, root }
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.root.as_fd()
    }

    pub(crate) fn file(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // harness health, after: the root can be removed (nothing escaped it, nothing holds it busy)
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn is_empty_dir(p: &Path) -> bool {
    std::fs::read_dir(p)
        .map(|mut d| d.next().is_none())
        .unwrap_or(false)
}
