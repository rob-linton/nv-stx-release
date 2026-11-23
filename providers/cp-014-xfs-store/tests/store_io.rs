//! D36 WP-D0-15 S4b-1: CP-014's `EncodedStore` (SEAM-04 0.10 §3.21a) on a real filesystem.
//!
//! - T1: a two-record batch is written through `write_records` and read back through `read_record`, both whole and
//!   as a sub-range. Each receipt echoes the record, the scope, the pool's flush profile and qualification, the
//!   provider digest and a post-sync `sync_seq`. Its CRCs equal an independent CRC32C of the bytes.
//! - T2: the scope, both halves.
//!   - DENY: each case is refused before any segment is created (the `.seg` count is unchanged), and the store stays
//!     usable:
//!     - writes: the wrong tenant, namespace, allocation or allocation generation against `ALLOC.desc`; a
//!       non-active allocation; READ-only ops; a missing `writer_epoch`; a reserved op bit;
//!     - reads, whole and as a range (SEAM-04 0.12): a READ under another namespace's scope, naming the wrong
//!       security domain, or a scope without READ.
//!   - PRESERVE: the matching scope writes and reads the real bytes, whole and as a range.
//! - T3: records of two security domains in one batch land in two segments (INV-PF-07).
//! - CT-PF-51 (SEAM-04 0.12, INV-PF-50): a range read returns its covering block window and the window's table CRCs,
//!   against the test's own `crc32c_table` oracle over the bytes it wrote; flipped bytes inside and outside the window;
//!   windows longer than `MAX_READ_WINDOW` or the buffer refused before any block is verified.
//!
//! Development evidence on the build host's filesystem: no durability qualification is claimed (flush profile 99,
//! `DevelopmentOnly`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use common::*;
use nv_stx_cp_014_xfs_store::lane::{SegmentOwner, allocation_dir, segment_path};
use nv_stx_cp_014_xfs_store::store::{
    BaselineRepr, SEAL_IDLE, SegmentIdSource, XfsStore, XfsStoreConfig,
};
use nv_stx_encoded_store::store::{
    EncodedStore, MAX_READ_WINDOW, MAX_VERIFIED_BLOCKS, ReadRequest, RecordWrite, RelocateRecord,
    RelocationPlan, Representation, RewriteRecord, SegmentRef, StoreOps, StoreScope, StoredRange,
    WriteBatch,
};
use nv_stx_errors::{ErrorCode, NvStxError, pf};
use nv_stx_format::crc32c::crc32c_table;
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, FlushProfile, MediaClass, Qualification,
    encode_allocation_descriptor,
};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, DecodeOptions, ENCRYPTION_NONE, RecordKind,
    ReprField, ReprRegistry, Tlv, decode_record_prefix,
};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::DomainError;
use nv_stx_types::id::{
    AllocationId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId,
    StagingLeaseId, TenantId,
};
use nv_stx_types::repr;
use nv_stx_types::repr::ReprTag;
use std::os::fd::AsFd;

const DIGEST: [u8; 32] = [0xAD; 32];
const CAPABILITY: [u8; 16] = [0xCA; 16];

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn code(e: &NvStxError) -> ErrorCode {
    e.code()
}

/// Segment IDs `test_id(0x5B, n)`. Every store counts from its own start, so two stores starting at 0 seal the same IDs
/// (the direct/buffered comparisons rely on it). A test that arms a failpoint keyed by its segment starts its store in
/// [`FAILPOINT_IDS`] instead (see [`sealed_three_at`]).
struct Counter(AtomicU64);
impl SegmentIdSource for Counter {
    fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
        Ok(test_id(0x5B, self.0.fetch_add(1, Ordering::Relaxed)))
    }
}

fn alloc_desc(o: &SegmentOwner, state: AllocationState) -> AllocationDescriptorV1 {
    AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: o.allocation_id,
        pool_id: o.pool_id,
        tenant_id: o.tenant_id,
        namespace_id: o.namespace_id,
        allocation_generation: o.allocation_generation,
        segment_generation_reserved_to: 1024,
        state,
        granted_by_capability: CAPABILITY,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    }
}

/// A pool with `OWNER`'s allocation directory and its `ALLOC.desc` in `state`.
fn pool_with(state: AllocationState) -> Pool {
    let pool = Pool::new(&OWNER);
    let image = encode_allocation_descriptor(&alloc_desc(&OWNER, state)).unwrap();
    std::fs::write(
        pool.file(&format!(
            "{}/ALLOC.desc",
            allocation_dir(&OWNER.allocation_id)
        )),
        image,
    )
    .unwrap();
    pool
}

fn store(pool: &Pool) -> XfsStore {
    store_with(
        pool,
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(RawCodes),
    )
}

fn store_with(
    pool: &Pool,
    ids: Arc<dyn SegmentIdSource>,
    reg: Arc<dyn ReprRegistry + Send + Sync>,
) -> XfsStore {
    XfsStore::new(
        pool.root.try_clone().unwrap(),
        XfsStoreConfig {
            node: NodeId::from_bytes(NODE).unwrap(),
            pool_id: OWNER.pool_id,
            flush_profile: FlushProfile::DevelopmentUnqualified,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest(DIGEST),
            record_alignment: ALIGN,
            check_block_size: CHECK_BLOCK,
            target_size_bytes: 1 << 30,
            first_segment_generation: 1,
        },
        ids,
        reg,
    )
}

fn scope(o: &SegmentOwner, ops: StoreOps) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes(CAPABILITY).unwrap(),
        tenant: TenantId::from_bytes(o.tenant_id).unwrap(),
        namespace: NamespaceId::from_bytes(o.namespace_id).unwrap(),
        allocation: AllocationId::from_bytes(o.allocation_id).unwrap(),
        allocation_generation: o.allocation_generation,
        ops,
        writer_epoch: Some(7),
    }
}

fn rw() -> StoreOps {
    StoreOps::WRITE.union(StoreOps::READ)
}

fn raw_rep() -> Representation {
    Representation {
        representation_version: 1,
        chunking: ReprTag {
            code: CHUNKING_RAW,
            version: 1,
        },
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression: ReprTag {
            code: COMPRESSION_NONE,
            version: 1,
        },
        encryption: ReprTag {
            code: ENCRYPTION_NONE,
            version: 1,
        },
    }
}

fn record<'a>(id: u64, domain: [u8; 16], payload: &'a [u8], tlvs: &'a [Tlv]) -> RecordWrite<'a> {
    RecordWrite {
        record_id: RecordId::from_bytes(test_id(0xA7, id)).unwrap(),
        kind: RecordKind::DataChunk,
        security_domain: SecurityDomainId::from_bytes(domain).unwrap(),
        representation: raw_rep(),
        logical_length: payload.len() as u64,
        payload,
        tlvs,
        staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
    }
}

fn batch<'a>(records: &'a [RecordWrite<'a>]) -> WriteBatch<'a> {
    WriteBatch {
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records,
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
    }
}

fn segments(pool: &Pool) -> usize {
    let s = pool.file(&format!("{}/s", allocation_dir(&OWNER.allocation_id)));
    let Ok(dirs) = std::fs::read_dir(&s) else {
        return 0;
    };
    dirs.map(|d| {
        std::fs::read_dir(d.unwrap().path())
            .unwrap()
            .filter(|f| {
                f.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|x| x == "seg")
            })
            .count()
    })
    .sum()
}

/// The bytes of every `.seg` file of `OWNER`'s allocation, from the filesystem (the oracle of CT-PF-53).
fn pool_bytes(pool: &Pool) -> u64 {
    let s = pool.file(&format!("{}/s", allocation_dir(&OWNER.allocation_id)));
    let Ok(dirs) = std::fs::read_dir(&s) else {
        return 0;
    };
    dirs.flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .map(|p| std::fs::metadata(p).unwrap().len())
        .sum()
}

fn stream() -> StagingLeaseId {
    StagingLeaseId::from_bytes(STAGING).unwrap()
}

fn stream_batch<'a>(records: &'a [RecordWrite<'a>]) -> WriteBatch<'a> {
    WriteBatch {
        stream: Some(stream()),
        ..batch(records)
    }
}

fn read_all(
    st: &XfsStore,
    sc: &StoreScope,
    r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
) -> Vec<u8> {
    let mut buf = vec![0u8; r.stored_length as usize];
    let req = ReadRequest {
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
        range: None,
    };
    let rec = block_on(st.read_record(sc, req, &mut buf)).unwrap();
    assert_eq!(rec.header.record_id, *r.record_id.as_bytes());
    assert_eq!(rec.verified.len, r.stored_length);
    // Rule (SEAM-04 §3.17 step 4, 0.12): a whole read carries no block table; its check is the trailer and
    // payload_crc32c
    assert!(rec.blocks.is_none(), "a whole read returns no blocks");
    rec.payload.to_vec()
}

/// The independent oracle of CT-PF-51: the byte-table reference CRC32C (`crc32c_table`, not the `crc-fast` product
/// path) of each check block of the bytes the test wrote. Never bytes re-read from disk, never the store's table.
fn table_crcs(payload: &[u8]) -> Vec<u32> {
    payload
        .chunks(CHECK_BLOCK as usize)
        .map(|b| crc32c_table(0, b))
        .collect()
}

/// The covering window of `[s, s + n)` in a `stored`-byte record, computed by the test from the §3.17 formula.
fn window_of(s: u64, n: u64, stored: u64) -> (u64, u64) {
    let cbs = u64::from(CHECK_BLOCK);
    (s / cbs * cbs, ((s + n).div_ceil(cbs) * cbs).min(stored))
}

fn range_req(
    r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
    start: u64,
    len: u64,
) -> ReadRequest {
    ReadRequest {
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
        range: Some(StoredRange { start, len }),
    }
}

/// The record's prefix length on disk, decoded by the format crate from the segment file.
fn prefix_len_on_disk(pool: &Pool, r: &nv_stx_encoded_store::receipt::DurabilityReceipt) -> u64 {
    let path = pool.file(&segment_path(&OWNER.allocation_id, &r.locator.segment_id));
    let mut f = std::fs::File::open(path).unwrap();
    let mut b = vec![0u8; 32 * 1024];
    f.seek(SeekFrom::Start(r.locator.offset)).unwrap();
    let n = f.read(&mut b).unwrap();
    decode_record_prefix(&b[..n], &RawCodes, DecodeOptions::default())
        .unwrap()
        .prefix_len as u64
}

/// Flips one stored payload byte of `r` on disk, at payload offset `at`.
fn flip_payload(pool: &Pool, r: &nv_stx_encoded_store::receipt::DurabilityReceipt, at: u64) {
    let off = r.locator.offset + prefix_len_on_disk(pool, r) + at;
    let path = pool.file(&segment_path(&OWNER.allocation_id, &r.locator.segment_id));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut b = [0u8; 1];
    f.seek(SeekFrom::Start(off)).unwrap();
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0x40;
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&b).unwrap();
}

#[test]
fn t1_write_and_read_through_the_encoded_store() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let (p0, p1) = (pattern(1, 9000), pattern(2, 70_000));
    let recs = [
        record(0, OWNER.security_domain_id, &p0, &tlvs),
        record(1, OWNER.security_domain_id, &p1, &tlvs),
    ];
    let receipts = block_on(st.write_records(&sc, batch(&recs))).unwrap();
    assert_eq!(receipts.len(), 2);
    for (r, (w, p)) in receipts.iter().zip(recs.iter().zip([&p0, &p1])) {
        assert_eq!(r.receipt_version, 1);
        assert_eq!(r.record_id, w.record_id);
        assert_eq!(r.tenant, sc.tenant);
        assert_eq!(r.namespace, sc.namespace);
        assert_eq!(r.security_domain, w.security_domain);
        assert_eq!(r.node, NodeId::from_bytes(NODE).unwrap());
        assert_eq!(r.allocation_generation, OWNER.allocation_generation);
        assert_eq!(r.logical_length, p.len() as u64);
        assert_eq!(r.stored_length, p.len() as u64);
        // the oracle is the format crate's CRC32C of the caller's bytes, independent of the lane
        assert_eq!(r.payload_crc32c, nv_stx_format::crc32c::crc32c(p));
        assert_eq!(r.representation, raw_rep());
        assert_eq!(r.flush_profile, FlushProfile::DevelopmentUnqualified);
        assert_eq!(r.qualification, Qualification::DevelopmentOnly);
        assert_eq!(
            r.sync_seq, 1,
            "one fdatasync covered the batch, and the receipt follows it"
        );
        assert_eq!(r.writer_epoch, 7);
        assert_eq!(r.staging_lease_id, w.staging_lease);
        assert_eq!(r.provider_digest, ArtifactDigest(DIGEST));
        assert_eq!(r.scope_capability, sc.capability);
        assert_eq!(r.locator.pool_id, OWNER.pool_id);
        assert_eq!(r.locator.allocation_id, OWNER.allocation_id);
        assert_eq!(&read_all(&st, &sc, r), p);
    }
    // a second batch syncs again: its receipt carries the next sync_seq
    let again = block_on(st.write_records(&sc, batch(&recs[..1]))).unwrap();
    assert_eq!(again[0].sync_seq, 2);
    // a sub-range read returns its covering block window (SEAM-04 0.12 §3.17 step 4, a stated contract change from
    // 0.10's exact range): [100, 5100) at 4 KiB blocks is the window [0, 8192), and the requested bytes sit at 100
    let r = &receipts[1];
    let mut buf = vec![0u8; 8192];
    let req = ReadRequest {
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
        range: Some(StoredRange {
            start: 100,
            len: 5000,
        }),
    };
    let rec = block_on(st.read_record(&sc, req, &mut buf)).unwrap();
    assert_eq!(rec.payload, &p1[..8192]);
    assert_eq!(
        rec.verified,
        StoredRange {
            start: 0,
            len: 8192
        }
    );
    assert_eq!(&rec.payload[100..5100], &p1[100..5100]);
    let blocks = rec.blocks.expect("a range read carries its blocks");
    assert_eq!(blocks.first_block(), 0);
    assert_eq!(blocks.crcs(), &table_crcs(&p1)[..2]);
    assert_eq!(segments(&pool), 1);
}

#[test]
fn t2_the_scope_both_halves() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let tlvs = [profile_context()];
    let p = pattern(3, 4097);
    let recs = [record(10, OWNER.security_domain_id, &p, &tlvs)];

    let other = |f: fn(&mut SegmentOwner)| {
        let mut o = OWNER;
        f(&mut o);
        o
    };
    let mut denied: Vec<(&str, StoreScope)> = vec![
        ("tenant", scope(&other(|o| o.tenant_id = [0xD1; 16]), rw())),
        (
            "namespace",
            scope(&other(|o| o.namespace_id = [0xD2; 16]), rw()),
        ),
        (
            "allocation",
            scope(&other(|o| o.allocation_id = [0xD3; 16]), rw()),
        ),
        (
            "generation",
            scope(&other(|o| o.allocation_generation = 2), rw()),
        ),
        ("read-only ops", scope(&OWNER, StoreOps::READ)),
        // bit 16 is reserved (bit 4 is RECLAIM since SEAM-04 0.14, bit 8 RELOCATE since S4.3)
        (
            "reserved op bit",
            scope(&OWNER, StoreOps::from_bits(0b1_0011)),
        ),
    ];
    let mut no_epoch = scope(&OWNER, rw());
    no_epoch.writer_epoch = None;
    denied.push(("no writer_epoch", no_epoch));
    for (what, sc) in &denied {
        let e = block_on(st.write_records(sc, batch(&recs))).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH, "{what}");
        assert_eq!(segments(&pool), 0, "{what}: nothing written");
    }

    // PRESERVE: the matching scope writes, and the store is still usable after every refusal
    let sc = scope(&OWNER, rw());
    let r = block_on(st.write_records(&sc, batch(&recs)))
        .unwrap()
        .remove(0);
    assert_eq!(read_all(&st, &sc, &r), p);

    // DENY reads, whole and (SEAM-04 0.12) as a range, whose read_window path returns a covering window: another
    // namespace's scope; the wrong security domain; a scope without READ
    let mut buf = vec![0u8; p.len()];
    let req = |domain: [u8; 16], range: Option<StoredRange>| ReadRequest {
        record_id: r.record_id,
        security_domain: SecurityDomainId::from_bytes(domain).unwrap(),
        locator: r.locator,
        range,
    };
    let sub = StoredRange {
        start: 100,
        len: 10,
    };
    for range in [None, Some(sub)] {
        for (what, s, d) in [
            (
                "namespace",
                scope(&other(|o| o.namespace_id = [0xD2; 16]), rw()),
                OWNER.security_domain_id,
            ),
            ("domain", scope(&OWNER, rw()), [0xD5; 16]),
            (
                "write-only ops",
                scope(&OWNER, StoreOps::WRITE),
                OWNER.security_domain_id,
            ),
        ] {
            let e = block_on(st.read_record(&s, req(d, range), &mut buf)).unwrap_err();
            assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH, "read {what} {range:?}");
        }
    }
    // PRESERVE: the matching scope reads the same range: its covering window holds exactly the requested bytes
    let rec =
        block_on(st.read_record(&sc, req(OWNER.security_domain_id, Some(sub)), &mut buf)).unwrap();
    assert!(rec.blocks.is_some(), "a range read carries its blocks");
    let at = (sub.start - rec.verified.start) as usize;
    assert_eq!(&rec.payload[at..at + 10], &p[100..110]);

    // DENY: a draining allocation takes no writes
    let draining = pool_with(AllocationState::Draining);
    let st2 = store(&draining);
    let e = block_on(st2.write_records(&scope(&OWNER, rw()), batch(&recs))).unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert_eq!(segments(&draining), 0);
}

#[test]
fn t3_two_security_domains_two_segments() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let (p0, p1) = (pattern(4, 5000), pattern(5, 6000));
    let d2 = [0xE2; 16];
    let recs = [
        record(20, OWNER.security_domain_id, &p0, &tlvs),
        record(21, d2, &p1, &tlvs),
    ];
    let rs = block_on(st.write_records(&sc, batch(&recs))).unwrap();
    assert_ne!(rs[0].locator.segment_id, rs[1].locator.segment_id);
    assert_eq!(segments(&pool), 2);
    assert_eq!(
        rs[1].security_domain,
        SecurityDomainId::from_bytes(d2).unwrap()
    );
    assert_eq!(read_all(&st, &sc, &rs[0]), p0);
    assert_eq!(read_all(&st, &sc, &rs[1]), p1);
}

/// A PROFILE_CONTEXT with `policy_generation` (§3.9 bytes 32..40) and `profile_version` set.
fn profile_at(version: u64, policy: u64) -> Tlv {
    let mut t = profile_context();
    t.value[16..24].copy_from_slice(&version.to_le_bytes());
    t.value[32..40].copy_from_slice(&policy.to_le_bytes());
    t
}

/// The record's stored PROFILE_CONTEXT `policy_generation`, decoded from the segment file.
fn policy_on_disk(pool: &Pool, r: &nv_stx_encoded_store::receipt::DurabilityReceipt) -> u64 {
    let path = pool.file(&segment_path(&OWNER.allocation_id, &r.locator.segment_id));
    let mut f = std::fs::File::open(path).unwrap();
    let mut b = vec![0u8; 32 * 1024];
    f.seek(SeekFrom::Start(r.locator.offset)).unwrap();
    let n = f.read(&mut b).unwrap();
    let d = decode_record_prefix(&b[..n], &RawCodes, DecodeOptions::default()).unwrap();
    let pc = &d.header.tlvs[0].value;
    u64::from_le_bytes(pc[32..40].try_into().unwrap())
}

/// Two PUTs at policy generations 4 and 9 share one lane: one segment file (so one open fd), both records in it, each
/// carrying its own generation. PRESERVE: another `profile_version` still opens its own lane.
#[test]
fn a_policy_generation_change_keeps_the_lane() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let (p4, p9, pv) = (pattern(6, 5000), pattern(7, 6000), pattern(8, 7000));
    let (t4, t9) = ([profile_at(1, 4)], [profile_at(1, 9)]);
    let r4 = block_on(st.write_records(
        &sc,
        batch(&[record(30, OWNER.security_domain_id, &p4, &t4)]),
    ))
    .unwrap();
    let r9 = block_on(st.write_records(
        &sc,
        batch(&[record(31, OWNER.security_domain_id, &p9, &t9)]),
    ))
    .unwrap();
    assert_eq!(r4[0].locator.segment_id, r9[0].locator.segment_id);
    assert_eq!(segments(&pool), 1, "a generation bump opens no new segment");
    assert_eq!(read_all(&st, &sc, &r4[0]), p4);
    assert_eq!(read_all(&st, &sc, &r9[0]), p9);
    assert_eq!(
        (policy_on_disk(&pool, &r4[0]), policy_on_disk(&pool, &r9[0])),
        (4, 9)
    );

    let tv = [profile_at(2, 9)];
    let rv = block_on(st.write_records(
        &sc,
        batch(&[record(32, OWNER.security_domain_id, &pv, &tv)]),
    ))
    .unwrap();
    assert_ne!(rv[0].locator.segment_id, r9[0].locator.segment_id);
    assert_eq!(segments(&pool), 2);
    assert_eq!(read_all(&st, &sc, &rv[0]), pv);
}

/// CT-PF-51 (INV-PF-50): a range read returns exactly its covering block window, as payload and as `verified`, and the
/// window's CRCs from the record's table; nothing past the window is written into the caller's buffer. A flipped byte
/// in a covering block is `PF_CHECKSUM_MISMATCH` with no bytes; a flipped byte outside the window still reads.
#[test]
fn ct_pf_51_a_range_read_returns_its_covering_window_and_its_table_crcs() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    // 17 whole 4 KiB blocks and a short last block of 368 bytes
    let p = pattern(6, 70_000);
    let oracle = table_crcs(&p);
    let r = block_on(st.write_records(
        &sc,
        batch(&[record(30, OWNER.security_domain_id, &p, &tlvs)]),
    ))
    .unwrap()
    .remove(0);
    let stored = p.len() as u64;
    // aligned, unaligned, spanning a block edge, one byte, the short last block, and a whole-payload range
    for (s, n) in [
        (0u64, 1u64),
        (100, 5000),
        (4095, 2),
        (8192, 4096),
        (69_990, 10),
        (65_000, 5000),
        (0, 70_000),
    ] {
        let (ws, we) = window_of(s, n, stored);
        let mut buf = vec![0xEEu8; p.len() + 4096];
        let rec = block_on(st.read_record(&sc, range_req(&r, s, n), &mut buf)).unwrap();
        let blocks = rec.blocks.expect("a range read carries its blocks");
        assert_eq!(rec.payload, &p[ws as usize..we as usize], "[{s}, +{n})");
        assert_eq!(
            rec.verified,
            StoredRange {
                start: ws,
                len: we - ws
            },
            "[{s}, +{n})"
        );
        let first = (ws / u64::from(CHECK_BLOCK)) as usize;
        let count = (we - ws).div_ceil(u64::from(CHECK_BLOCK)) as usize;
        assert_eq!(blocks.check_block_size(), CHECK_BLOCK);
        assert_eq!(blocks.first_block(), first as u64);
        assert_eq!(blocks.count() as usize, count);
        assert_eq!(blocks.crcs(), &oracle[first..first + count], "[{s}, +{n})");
        let n_window = (we - ws) as usize;
        assert!(
            buf[n_window..].iter().all(|b| *b == 0xEE),
            "nothing past the window was written: [{s}, +{n})"
        );
    }
    // DENY: a flipped byte in block 2 fails every range whose window covers block 2, with no bytes
    flip_payload(&pool, &r, 2 * 4096 + 5);
    for (s, n) in [(8192u64 + 10, 100u64), (4095, 4098), (8191, 2)] {
        let mut buf = vec![0u8; 3 * 4096];
        let e = block_on(st.read_record(&sc, range_req(&r, s, n), &mut buf)).unwrap_err();
        assert_eq!(e.code(), pf::PF_CHECKSUM_MISMATCH, "[{s}, +{n})");
    }
    // PRESERVE: ranges whose windows miss block 2 still read their exact bytes
    for (s, n) in [(0u64, 8192u64), (12_288, 4096), (69_990, 10)] {
        let (ws, we) = window_of(s, n, stored);
        let mut buf = vec![0u8; 8192];
        let rec = block_on(st.read_record(&sc, range_req(&r, s, n), &mut buf)).unwrap();
        assert_eq!(rec.payload, &p[ws as usize..we as usize], "[{s}, +{n})");
    }
}

/// CT-PF-51 (INV-PF-50): a covering window longer than `MAX_READ_WINDOW`, or than the caller's buffer, is
/// `PF_LENGTH_OVERFLOW`, decided before the window is read: with a flipped byte inside the refused window the answer is
/// still the length refusal, never the checksum error a read would give. PRESERVE: the same record read as a window of
/// exactly 1 MiB beside the flip, with an exact buffer, and whole (`blocks: None`; 513 blocks, above
/// `MAX_VERIFIED_BLOCKS`, so whole reads are never bounded by it).
#[test]
fn ct_pf_51_a_window_longer_than_the_bound_or_the_buffer_is_refused() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let mib = MAX_READ_WINDOW;
    let p = pattern(7, (2 * mib + 100) as usize);
    let r = block_on(st.write_records(
        &sc,
        batch(&[record(31, OWNER.security_domain_id, &p, &tlvs)]),
    ))
    .unwrap()
    .remove(0);
    let mut big = vec![0u8; p.len()];
    // PRESERVE first, on intact bytes: the whole record, with no blocks
    assert_eq!(read_all(&st, &sc, &r), p);
    flip_payload(&pool, &r, 10);
    // DENY: a request of mib + 1 bytes, and an unaligned request of exactly mib bytes whose window is mib + 4 KiB
    for (s, n) in [(0u64, mib + 1), (1, mib)] {
        let e = block_on(st.read_record(&sc, range_req(&r, s, n), &mut big)).unwrap_err();
        assert_eq!(e.code(), pf::PF_LENGTH_OVERFLOW, "[{s}, +{n})");
    }
    // DENY: a buffer that holds the request but not its window ([100, 110) needs the 4 KiB block)
    let mut short = vec![0u8; 10];
    let e = block_on(st.read_record(&sc, range_req(&r, 4096 + 100, 10), &mut short)).unwrap_err();
    assert_eq!(e.code(), pf::PF_LENGTH_OVERFLOW);
    // PRESERVE: a 1 MiB window that misses the flipped block 0 reads, with 256 table CRCs
    let mut exact = vec![0u8; mib as usize];
    let rec = block_on(st.read_record(&sc, range_req(&r, 4096, mib), &mut exact)).unwrap();
    assert_eq!(rec.payload, &p[4096..4096 + mib as usize]);
    let blocks = rec.blocks.unwrap();
    assert_eq!(blocks.count() as usize, MAX_VERIFIED_BLOCKS);
    assert_eq!(blocks.crcs(), &table_crcs(&p)[1..257]);
    // PRESERVE: the window-sized buffer for the short case
    let mut block = vec![0u8; 4096];
    let rec = block_on(st.read_record(&sc, range_req(&r, 4096 + 100, 10), &mut block)).unwrap();
    assert_eq!(&rec.payload[100..110], &p[4196..4206]);
}

fn whole_req(r: &nv_stx_encoded_store::receipt::DurabilityReceipt) -> ReadRequest {
    ReadRequest {
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
        range: None,
    }
}

/// The sealed whole read (SEAM-04 §3.17, `read_record_for_seal`): a whole read straight into the caller's buffer
/// that makes no data pass and returns every block's table CRC from block 0, against the test's own `crc32c_table`
/// oracle over the bytes it wrote.
/// - PRESERVE: an 18-block record (short last block) and a one-block record read whole with their exact bytes and
///   CRCs, nothing past the payload written; a range read through it is exactly `read_record`; a record of more than
///   `MAX_VERIFIED_BLOCKS` blocks takes the full store pass and returns no blocks.
/// - DENY, localized: a flipped byte in the first, a middle and the short last block comes back with the table CRCs,
///   and exactly the flipped block's bytes disagree with its CRC (what the caller's sealed verifier refuses and names);
///   the default `read_record` refuses each flip itself (`PF_CHECKSUM_MISMATCH`: the default keeps its data pass), and
///   so does the long record's sealed read. A buffer shorter than the payload and a scope without READ are refused.
#[test]
fn the_sealed_whole_read_makes_no_data_pass_and_returns_every_table_crc() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let p = pattern(8, 70_000);
    let small = pattern(9, 1000);
    let long = pattern(10, (2 * MAX_READ_WINDOW + 100) as usize);
    let rs = block_on(st.write_records(
        &sc,
        batch(&[
            record(40, OWNER.security_domain_id, &p, &tlvs),
            record(41, OWNER.security_domain_id, &small, &tlvs),
            record(42, OWNER.security_domain_id, &long, &tlvs),
        ]),
    ))
    .unwrap();
    for (r, bytes) in [(&rs[0], &p[..]), (&rs[1], &small[..])] {
        let mut buf = vec![0xEEu8; bytes.len() + 4096];
        let rec = block_on(st.read_record_for_seal(&sc, whole_req(r), &mut buf)).unwrap();
        assert_eq!(rec.payload, bytes);
        assert_eq!(
            rec.verified,
            StoredRange {
                start: 0,
                len: bytes.len() as u64
            }
        );
        let b = rec.blocks.expect("a sealed whole read returns its table");
        assert_eq!(b.first_block(), 0);
        assert_eq!(b.check_block_size(), CHECK_BLOCK);
        assert_eq!(b.crcs(), &table_crcs(bytes)[..]);
        assert!(
            buf[bytes.len()..].iter().all(|b| *b == 0xEE),
            "nothing past the payload was written"
        );
    }
    // a range read through it is exactly read_record
    let mut buf = vec![0u8; 8192];
    let rec = block_on(st.read_record_for_seal(&sc, range_req(&rs[0], 100, 10), &mut buf)).unwrap();
    assert_eq!(
        rec.verified,
        StoredRange {
            start: 0,
            len: 4096
        }
    );
    assert_eq!(rec.blocks.unwrap().crcs(), &table_crcs(&p)[..1]);
    // a table longer than MAX_VERIFIED_BLOCKS: the store makes its own pass and returns no blocks
    let mut big = vec![0u8; long.len()];
    let rec = block_on(st.read_record_for_seal(&sc, whole_req(&rs[2]), &mut big)).unwrap();
    assert_eq!(rec.payload, &long[..]);
    assert!(rec.blocks.is_none());
    // DENY, localized: first, middle and short last block
    for at in [5u64, 9 * 4096 + 17, 69_999] {
        flip_payload(&pool, &rs[0], at);
        let mut buf = vec![0u8; p.len()];
        let rec = block_on(st.read_record_for_seal(&sc, whole_req(&rs[0]), &mut buf)).unwrap();
        let b = rec.blocks.unwrap();
        let bad: Vec<usize> = rec
            .payload
            .chunks(CHECK_BLOCK as usize)
            .zip(b.crcs())
            .enumerate()
            .filter(|(_, (c, w))| crc32c_table(0, c) != **w)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            bad,
            vec![(at / u64::from(CHECK_BLOCK)) as usize],
            "flip at {at}"
        );
        // the default whole read keeps its data pass
        let e = block_on(st.read_record(&sc, whole_req(&rs[0]), &mut buf)).unwrap_err();
        assert_eq!(e.code(), pf::PF_CHECKSUM_MISMATCH, "flip at {at}");
        // undo the flip (the same bit again)
        flip_payload(&pool, &rs[0], at);
    }
    assert_eq!(read_all(&st, &sc, &rs[0]), p);
    flip_payload(&pool, &rs[2], 10);
    let e = block_on(st.read_record_for_seal(&sc, whole_req(&rs[2]), &mut big)).unwrap_err();
    assert_eq!(e.code(), pf::PF_CHECKSUM_MISMATCH);
    let mut short = vec![0u8; p.len() - 1];
    let e = block_on(st.read_record_for_seal(&sc, whole_req(&rs[0]), &mut short)).unwrap_err();
    assert_eq!(e.code(), pf::PF_LENGTH_OVERFLOW);
    let mut buf = vec![0u8; p.len()];
    let e = block_on(st.read_record_for_seal(
        &scope(&OWNER, StoreOps::WRITE),
        whole_req(&rs[0]),
        &mut buf,
    ))
    .unwrap_err();
    assert_ne!(e.code(), pf::PF_CHECKSUM_MISMATCH);
    assert!(block_on(st.read_record_for_seal(&sc, whole_req(&rs[0]), &mut buf)).is_ok());
}

/// Fails its first `n` draws with the entropy source's own SEAM-02 error, then counts like `Counter`.
struct FailFirst(AtomicU64, u64);
impl SegmentIdSource for FailFirst {
    fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
        let i = self.0.fetch_add(1, Ordering::Relaxed);
        if i < self.1 {
            return Err(DomainError::InvalidId.into());
        }
        Ok(test_id(0x5C, i))
    }
}

/// CT-PF-53 (SEAM-04 0.14, INV-PF-51, INV-PF-21): stream lanes and `release_stream`. A stream's records, written in
/// three calls as a PUT writes them, land in one segment of their own, apart from another writer's record on the
/// shared lane. The oracle is the filesystem: `.seg` file count and bytes.
/// - DENY (nothing is unlinked, every case): a stream batch holding a record of another lease; a release under a
///   WRITE-only scope; a named segment at another generation; the shared lane's segment; a lease never written as a
///   stream; after the release, the same segments again.
/// - PRESERVE: the stream's RECLAIM release unlinks exactly its segment, the pool's bytes and segment count return to
///   the baseline, and the other writer's record still reads back byte for byte.
#[test]
fn ct_pf_53_an_abandoned_streams_segments_are_reclaimed_exactly() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let rc = scope(&OWNER, StoreOps::RECLAIM);
    let tlvs = [profile_context()];
    let other_lease = StagingLeaseId::from_bytes([0xD1; 16]).unwrap();
    let other = pattern(9, 5000);
    let mut o = record(100, OWNER.security_domain_id, &other, &tlvs);
    o.staging_lease = other_lease;
    let kept = block_on(st.write_records(&sc, batch(&[o]))).unwrap();
    // zero-ahead (D36): the kept lane's file grows with zeros until its zeroer is idle
    st.quiesce_zero_ahead();
    let (base_bytes, base_segs) = (pool_bytes(&pool), segments(&pool));
    assert_eq!(base_segs, 1);

    let ps: Vec<Vec<u8>> = (0..3).map(|i| pattern(20 + i, 70_000)).collect();
    let mut receipts = Vec::new();
    for (i, p) in ps.iter().enumerate() {
        let r = [record(i as u64, OWNER.security_domain_id, p, &tlvs)];
        receipts.extend(block_on(st.write_records(&sc, stream_batch(&r))).unwrap());
    }
    assert_eq!(
        segments(&pool),
        2,
        "the stream's three records share one segment of their own"
    );
    assert!(
        receipts
            .iter()
            .all(|r| r.locator.segment_id != kept[0].locator.segment_id)
    );
    assert!(pool_bytes(&pool) > base_bytes + 3 * 70_000);
    let named = [SegmentRef::of(&receipts[0])];
    assert!(receipts.iter().all(|r| SegmentRef::of(r) == named[0]));

    // DENY: a stream lane takes only its own lease's records, before any I/O
    let mut foreign = record(50, OWNER.security_domain_id, &other, &tlvs);
    foreign.staging_lease = other_lease;
    let e = block_on(st.write_records(&sc, stream_batch(&[foreign]))).unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    // DENY: reclaiming needs RECLAIM; exact generations; only the stream's own segments; only a stream's
    let refused = |scope: &StoreScope, s: StagingLeaseId, segs: &[SegmentRef]| {
        let e = block_on(st.release_stream(scope, s, segs)).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
        assert_eq!(segments(&pool), 2, "nothing unlinked");
    };
    refused(&sc, stream(), &named);
    refused(
        &rc,
        stream(),
        &[SegmentRef {
            segment_generation: named[0].segment_generation + 1,
            ..named[0]
        }],
    );
    refused(&rc, stream(), &[SegmentRef::of(&kept[0])]);
    refused(&rc, other_lease, &named);

    // PRESERVE: exactly the stream's segment goes, and the pool is back to its baseline
    block_on(st.release_stream(&rc, stream(), &named)).unwrap();
    st.quiesce_zero_ahead();
    assert_eq!(segments(&pool), base_segs);
    assert_eq!(pool_bytes(&pool), base_bytes);
    assert_eq!(read_all(&st, &sc, &kept[0]), other);
    // DENY: released is final; the same names are no longer the stream's
    let e = block_on(st.release_stream(&rc, stream(), &named)).unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
}

/// CT-PF-53, the keep half: a release with nothing to reclaim (WRITE) ends the stream's lane and keeps its segment,
/// whose records still read back; the stream's next write opens a new segment.
#[test]
fn ct_pf_53_a_kept_stream_keeps_its_segment_and_reads_back() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let p = pattern(31, 70_000);
    let r = [record(0, OWNER.security_domain_id, &p, &tlvs)];
    let receipts = block_on(st.write_records(&sc, stream_batch(&r))).unwrap();
    block_on(st.release_stream(&sc, stream(), &[])).unwrap();
    assert_eq!(segments(&pool), 1);
    assert_eq!(read_all(&st, &sc, &receipts[0]), p);
    let r2 = [record(1, OWNER.security_domain_id, &p, &tlvs)];
    let again = block_on(st.write_records(&sc, stream_batch(&r2))).unwrap();
    assert_ne!(again[0].locator.segment_id, receipts[0].locator.segment_id);
    assert_eq!(segments(&pool), 2);
}

/// The allocated 512-byte blocks of every `.seg` file of `OWNER`'s allocation (`st_blocks`), from the filesystem.
fn pool_blocks(pool: &Pool) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let s = pool.file(&format!("{}/s", allocation_dir(&OWNER.allocation_id)));
    let Ok(dirs) = std::fs::read_dir(&s) else {
        return 0;
    };
    dirs.flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .map(|p| std::fs::metadata(p).unwrap().blocks())
        .sum()
}

fn rid(id: u64) -> RecordId {
    RecordId::from_bytes(test_id(0xA7, id)).unwrap()
}

/// WP-D0-13 task 6 (basic CP-017, whole-dead-segment reclaim; SEAM-04 §3.18, INV-PF-21). Two small records share one
/// segment on the shared lane.
/// - The scan lists the segment at its generation with both records, read whole.
/// - DENY, nothing unlinked: a WRITE-only scope; another generation; a dead set that leaves out a record the segment
///   still holds (a live record keeps its segment, and still reads back).
/// - PRESERVE: the dead set naming every record unlinks the segment, and the pool's files, bytes and allocated blocks
///   return to zero (the filesystem is the oracle); the next write opens a fresh segment and succeeds.
#[test]
fn a_segment_whose_every_record_is_dead_is_reclaimed_and_its_bytes_return() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let rc = scope(&OWNER, StoreOps::RECLAIM);
    let tlvs = [profile_context()];
    let (a, b) = (pattern(41, 70_000), pattern(42, 9_000));
    let w = [
        record(1, OWNER.security_domain_id, &a, &tlvs),
        record(2, OWNER.security_domain_id, &b, &tlvs),
    ];
    let receipts = block_on(st.write_records(&sc, batch(&w))).unwrap();
    assert_eq!(segments(&pool), 1);
    assert!(pool_blocks(&pool) > 0);
    let seg = SegmentRef::of(&receipts[0]);

    let scanned = block_on(st.scan_segments(&scope(&OWNER, StoreOps::READ))).unwrap();
    assert_eq!(scanned.len(), 1);
    assert_eq!(scanned[0].segment, seg);
    assert!(scanned[0].clean);
    let ids: Vec<RecordId> = scanned[0].records.iter().map(|r| r.record_id).collect();
    assert_eq!(ids, vec![rid(1), rid(2)]);
    assert!(
        scanned[0]
            .records
            .iter()
            .all(|r| r.staging_lease == stream())
    );

    let refused = |scope: &StoreScope, s: SegmentRef, dead: &[RecordId]| {
        let e = block_on(st.reclaim_dead_segment(scope, s, dead)).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
        assert_eq!(segments(&pool), 1, "nothing unlinked");
    };
    refused(&sc, seg, &[rid(1), rid(2)]);
    refused(
        &rc,
        SegmentRef {
            segment_generation: seg.segment_generation + 1,
            ..seg
        },
        &[rid(1), rid(2)],
    );
    // a live record keeps its segment (the segment holds record 2, which the caller did not find dead)
    refused(&rc, seg, &[rid(1)]);
    assert_eq!(read_all(&st, &sc, &receipts[1]), b);

    block_on(st.reclaim_dead_segment(&rc, seg, &[rid(2), rid(1)])).unwrap();
    assert_eq!(segments(&pool), 0);
    assert_eq!(pool_bytes(&pool), 0);
    assert_eq!(pool_blocks(&pool), 0);
    let again = [record(3, OWNER.security_domain_id, &b, &tlvs)];
    let r3 = block_on(st.write_records(&sc, batch(&again))).unwrap();
    assert_ne!(r3[0].locator.segment_id, seg.segment_id);
    assert_eq!(read_all(&st, &sc, &r3[0]), b);
}

/// The reclaim scan's "not clean" is per pass, never a permanent mark (XO question of 11 Nov 2026, from run 15c's
/// "a scanned segment is not clean; it is never reclaimed" warnings on main). A segment scanned while a group-commit
/// write is still landing (record 2's bytes not yet on disk, record 3's already written past them) is reported not
/// clean on that pass and lists only the records before the gap; once the write lands, the next scan reports it clean
/// with every record, and the dead set naming them all unlinks it (no persistent state: `scan_blocking` re-reads
/// every segment on every call, and the reclaimer rescans on every tick).
#[test]
fn a_segment_scanned_mid_write_is_clean_on_a_later_scan_and_is_then_reclaimed() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let rc = scope(&OWNER, StoreOps::RECLAIM);
    let rd = scope(&OWNER, StoreOps::READ);
    let tlvs = [profile_context()];
    let (a, b, c) = (pattern(51, 5_000), pattern(52, 9_000), pattern(53, 7_000));
    let w = [
        record(1, OWNER.security_domain_id, &a, &tlvs),
        record(2, OWNER.security_domain_id, &b, &tlvs),
        record(3, OWNER.security_domain_id, &c, &tlvs),
    ];
    let receipts = block_on(st.write_records(&sc, batch(&w))).unwrap();
    assert_eq!(segments(&pool), 1);
    let seg = SegmentRef::of(&receipts[0]);
    let (r2, r3) = (&receipts[1], &receipts[2]);
    assert_eq!(r2.locator.segment_id, r3.locator.segment_id);
    assert!(r2.locator.offset < r3.locator.offset);

    // record 2 still in flight: its span is zeros on disk while record 3 lies beyond it
    let path = pool.file(&segment_path(&OWNER.allocation_id, &r2.locator.segment_id));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let span = usize::try_from(r3.locator.offset - r2.locator.offset).unwrap();
    let mut landed = vec![0u8; span];
    f.seek(SeekFrom::Start(r2.locator.offset)).unwrap();
    f.read_exact(&mut landed).unwrap();
    f.seek(SeekFrom::Start(r2.locator.offset)).unwrap();
    f.write_all(&vec![0u8; span]).unwrap();
    let mid = block_on(st.scan_segments(&rd)).unwrap();
    assert_eq!(mid.len(), 1);
    assert!(
        !mid[0].clean,
        "a write still landing leaves this pass not clean"
    );
    let ids: Vec<RecordId> = mid[0].records.iter().map(|r| r.record_id).collect();
    assert_eq!(ids, vec![rid(1)]);

    // the write lands: the next pass is clean with every record, and the segment is reclaimed
    f.seek(SeekFrom::Start(r2.locator.offset)).unwrap();
    f.write_all(&landed).unwrap();
    drop(f);
    let later = block_on(st.scan_segments(&rd)).unwrap();
    assert_eq!(later.len(), 1);
    assert!(later[0].clean, "the same segment is clean on the next scan");
    let ids: Vec<RecordId> = later[0].records.iter().map(|r| r.record_id).collect();
    assert_eq!(ids, vec![rid(1), rid(2), rid(3)]);
    block_on(st.reclaim_dead_segment(&rc, seg, &[rid(1), rid(2), rid(3)])).unwrap();
    assert_eq!(segments(&pool), 0);
}

/// WP-D0-13 task 6, the lane race: a record appended to the segment after the caller's scan (the lane was still
/// writing it) is seen by the store's re-read, after it ended the lane, so the segment is kept and that record still
/// reads back; the ended lane takes no further record, and the next write goes to a fresh segment and succeeds.
#[test]
fn a_record_written_after_the_scan_keeps_the_segment() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let rc = scope(&OWNER, StoreOps::RECLAIM);
    let tlvs = [profile_context()];
    let a = pattern(51, 20_000);
    let r1 = block_on(st.write_records(
        &sc,
        batch(&[record(1, OWNER.security_domain_id, &a, &tlvs)]),
    ))
    .unwrap();
    let seg = SegmentRef::of(&r1[0]);
    let scanned = block_on(st.scan_segments(&sc)).unwrap();
    assert_eq!(scanned[0].records.len(), 1);
    // the lane still writes this segment: a second record lands in it after the scan
    let r2 = block_on(st.write_records(
        &sc,
        batch(&[record(2, OWNER.security_domain_id, &a, &tlvs)]),
    ))
    .unwrap();
    assert_eq!(SegmentRef::of(&r2[0]), seg);

    let e = block_on(st.reclaim_dead_segment(&rc, seg, &[rid(1)])).unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert_eq!(segments(&pool), 1);
    assert_eq!(read_all(&st, &sc, &r1[0]), a);
    assert_eq!(read_all(&st, &sc, &r2[0]), a);
    // the lane was ended by the attempt: the next record opens a fresh segment, and the old one holds two records
    let r3 = block_on(st.write_records(
        &sc,
        batch(&[record(3, OWNER.security_domain_id, &a, &tlvs)]),
    ))
    .unwrap();
    assert_ne!(SegmentRef::of(&r3[0]).segment_id, seg.segment_id);
    let after = block_on(st.scan_segments(&sc)).unwrap();
    let old = after.iter().find(|s| s.segment == seg).unwrap();
    assert_eq!(old.records.len(), 2);
}

/// E2b task 5: a failing segment-ID source refuses the write with its own code before any file is created and burns
/// no segment generation; the next write takes `first_segment_generation`.
#[test]
fn a_failing_segment_id_source_refuses_the_write_before_any_file() {
    let pool = pool_with(AllocationState::Active);
    let st = store_with(
        &pool,
        Arc::new(FailFirst(AtomicU64::new(0), 2)),
        Arc::new(BaselineRepr),
    );
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let p = pattern(3, 5000);
    // DENY, twice: the SEAM-02 code passes through unchanged, and no segment exists
    for _ in 0..2 {
        let e = block_on(st.write_records(
            &sc,
            batch(&[record(41, OWNER.security_domain_id, &p, &tlvs)]),
        ))
        .unwrap_err();
        assert_eq!(e.code().name(), Some("DM_INVALID_ID"));
        assert_eq!(segments(&pool), 0);
    }
    // PRESERVE: the source recovers, the write lands in generation 1 (none burned) and reads back
    let r = block_on(st.write_records(
        &sc,
        batch(&[record(41, OWNER.security_domain_id, &p, &tlvs)]),
    ))
    .unwrap()
    .remove(0);
    assert_eq!(r.locator.segment_generation, 1);
    assert_eq!(segments(&pool), 1);
    assert_eq!(read_all(&st, &sc, &r), p);
}

/// E2b task 4: `BaselineRepr` accepts exactly the raw baseline (none/none/raw-framing, version 1), from SEAM-02's
/// registry constants; every transform code, other version and cross-family code is refused.
#[test]
fn baseline_repr_accepts_exactly_the_raw_baseline() {
    use ReprField::{Chunking, Compression, Encryption};
    let b = BaselineRepr;
    // PRESERVE
    for (f, c) in [
        (Compression, repr::COMPRESSION_NONE),
        (Encryption, repr::ENCRYPTION_NONE),
        (Chunking, repr::CHUNKING_RAW_FRAMING),
    ] {
        assert!(b.accepts(f, c, 1), "{f:?} {c:#06x}");
        // DENY: any other version of the same code
        for v in [0, 2, 3, u16::MAX] {
            assert!(!b.accepts(f, c, v), "{f:?} {c:#06x} v{v}");
        }
    }
    // DENY: every transform code at every lz4 version, and the baseline codes in the wrong family
    for v in [repr::LZ4_BLOCK, repr::LZ4_FRAME, repr::LZ4_FRAME_CHECKSUMS] {
        assert!(
            !b.accepts(Compression, repr::COMPRESSION_LZ4, v),
            "lz4 v{v}"
        );
    }
    for c in [
        repr::ENCRYPTION_AES_256_GCM,
        repr::ENCRYPTION_AES_256_GCM_SEG_V1,
    ] {
        assert!(!b.accepts(Encryption, c, 1), "{c:#06x}");
    }
    assert!(!b.accepts(Chunking, repr::CHUNKING_FIXED_SIZE, 1));
    assert!(!b.accepts(Compression, repr::ENCRYPTION_NONE, 1));
    assert!(!b.accepts(Encryption, repr::CHUNKING_RAW_FRAMING, 1));
    assert!(!b.accepts(Chunking, repr::COMPRESSION_NONE, 1));
    assert!(!b.accepts(Compression, 0, 1));
    // PRESERVE through the store: a raw record written and read back under BaselineRepr
    let pool = pool_with(AllocationState::Active);
    let st = store_with(
        &pool,
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(BaselineRepr),
    );
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let p = pattern(5, 9000);
    let r = block_on(st.write_records(
        &sc,
        batch(&[record(42, OWNER.security_domain_id, &p, &tlvs)]),
    ))
    .unwrap()
    .remove(0);
    assert_eq!(read_all(&st, &sc, &r), p);
}

/// A registry that also reads the SEAM-02 `aes-256-gcm` record suite (as nv-stx-storage's `provider-cp-011` build does).
struct RawAndGcm;

impl ReprRegistry for RawAndGcm {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        RawCodes.accepts(field, code, version)
            || (field == ReprField::Encryption
                && code == repr::ENCRYPTION_AES_256_GCM
                && version == 1)
    }
}

/// SEAM-04 INV-PF-25 (§3.10 flag/content agreement), WP-M0-20 4c slice 2b: a record written with an encryption code
/// carries the required ENCRYPTED bit the store derives from that code, with its three key TLVs, and reads back with
/// them; a raw record carries no required bit (PRESERVE). DENY: the same encrypted record under a reader that does not
/// know the suite (the raw baseline) is refused with no record written, never written as raw. (The lane's segment is
/// opened before the batch is encoded, so the refusal leaves at most that segment's header block: no record byte.)
#[test]
fn an_encrypted_code_sets_the_required_encrypted_bit_and_a_raw_baseline_refuses_it() {
    use nv_stx_format::record::{
        REQ_ENCRYPTED, TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK,
    };
    let key_tlvs = [
        profile_context(),
        Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: vec![0x11; 40],
        },
        Tlv {
            typ: TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            value: [vec![0x22; 28], vec![0; 4]].concat(),
        },
        Tlv {
            typ: TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: vec![0x33; 72],
        },
    ];
    let mut gcm = raw_rep();
    gcm.encryption = ReprTag {
        code: repr::ENCRYPTION_AES_256_GCM,
        version: 1,
    };
    let p = pattern(9, 5000);
    let sc = scope(&OWNER, rw());
    let read_header = |st: &XfsStore, r: &nv_stx_encoded_store::receipt::DurabilityReceipt| {
        let mut buf = vec![0u8; r.stored_length as usize];
        let req = ReadRequest {
            record_id: r.record_id,
            security_domain: r.security_domain,
            locator: r.locator,
            range: None,
        };
        let rec = block_on(st.read_record(&sc, req, &mut buf)).unwrap();
        assert_eq!(rec.payload, &p[..]);
        rec.header
    };
    // ALLOW: the suite's reader writes and reads it, flag and code in agreement, the key TLVs in order
    let pool = pool_with(AllocationState::Active);
    let st = store_with(
        &pool,
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(RawAndGcm),
    );
    let mut w = record(50, OWNER.security_domain_id, &p, &key_tlvs);
    w.representation = gcm;
    let r = block_on(st.write_records(&sc, batch(&[w])))
        .unwrap()
        .remove(0);
    assert_eq!(r.representation, gcm);
    let h = read_header(&st, &r);
    assert_eq!(h.required_features, REQ_ENCRYPTED);
    assert_eq!(h.encryption_code, repr::ENCRYPTION_AES_256_GCM);
    assert_eq!(h.tlvs, key_tlvs.to_vec());
    // PRESERVE: a raw record on the same store carries no required bit
    let raw_tlvs = [profile_context()];
    let raw = block_on(st.write_records(
        &sc,
        batch(&[record(51, OWNER.security_domain_id, &p, &raw_tlvs)]),
    ))
    .unwrap()
    .remove(0);
    assert_eq!(read_header(&st, &raw).required_features, 0);
    // DENY: the raw baseline refuses the encrypted record before any segment, never stores it as raw
    let pool = pool_with(AllocationState::Active);
    let st = store_with(
        &pool,
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(BaselineRepr),
    );
    let mut w = record(52, OWNER.security_domain_id, &p, &key_tlvs);
    w.representation = gcm;
    let e = block_on(st.write_records(&sc, batch(&[w]))).unwrap_err();
    assert_eq!(code(&e), pf::PF_FORMAT_UNSUPPORTED);
    // no record byte: every segment the refused batch left holds at most its header block
    let header_blocks = segments(&pool) as u64 * nv_stx_format::segment::first_record_offset(ALIGN);
    assert!(
        segments(&pool) <= 1 && pool_bytes(&pool) <= header_blocks,
        "{} segments, {} bytes",
        segments(&pool),
        pool_bytes(&pool)
    );
}

/// D36 lane fan-out (`with_small_record_lanes(2)`):
/// - Small-record batches alternate over the key's two lanes, each its own segment, and every record reads back.
/// - One batch's records stay in one lane (one append, one sync).
/// - PRESERVE: a batch with a record over `FANOUT_MAX_PAYLOAD` always takes the key's first lane, and a stream batch
///   its stream's own lane; the default store (1 lane) keeps every small batch on one segment.
#[test]
fn lane_fanout_spreads_small_batches_over_the_keys_lanes_and_keeps_large_and_stream_batches_on_one()
{
    use nv_stx_cp_014_xfs_store::store::FANOUT_MAX_PAYLOAD;
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool).with_small_record_lanes(2);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let d = OWNER.security_domain_id;
    let small: Vec<Vec<u8>> = (0..4).map(|i| pattern(60 + i, 64 << 10)).collect();
    let rs: Vec<_> = small
        .iter()
        .zip(500u64..)
        .map(|(p, id)| {
            block_on(st.write_records(&sc, batch(&[record(id, d, p, &tlvs)])))
                .unwrap()
                .remove(0)
        })
        .collect();
    let seg = |i: usize| rs[i].locator.segment_id;
    assert_ne!(
        seg(0),
        seg(1),
        "consecutive small batches take different lanes"
    );
    assert_eq!(seg(0), seg(2), "and alternate");
    assert_eq!(seg(1), seg(3));
    assert_eq!(segments(&pool), 2);
    for (r, p) in rs.iter().zip(&small) {
        assert_eq!(&read_all(&st, &sc, r), p);
    }

    // one batch of two small records: one lane
    let (a, b) = (pattern(70, 4096), pattern(71, 8192));
    let two = block_on(st.write_records(
        &sc,
        batch(&[record(510, d, &a, &tlvs), record(511, d, &b, &tlvs)]),
    ))
    .unwrap();
    assert_eq!(two[0].locator.segment_id, two[1].locator.segment_id);

    // PRESERVE: large batches stay on the key's first lane, whatever the turn
    let big = pattern(72, FANOUT_MAX_PAYLOAD + 1);
    let large: Vec<_> = (520u64..523)
        .map(|id| {
            block_on(st.write_records(&sc, batch(&[record(id, d, &big, &tlvs)])))
                .unwrap()
                .remove(0)
        })
        .collect();
    assert!(
        large
            .iter()
            .all(|r| r.locator.segment_id == large[0].locator.segment_id),
        "every large batch on one lane"
    );
    assert_eq!(read_all(&st, &sc, &large[2]), big);
    assert_eq!(segments(&pool), 2, "large batches open no third lane");

    // PRESERVE: a stream's small batches stay on its own lane
    let s: Vec<_> = (530u64..533)
        .map(|id| {
            block_on(st.write_records(&sc, stream_batch(&[record(id, d, &small[0], &tlvs)])))
                .unwrap()
                .remove(0)
        })
        .collect();
    assert!(
        s.iter()
            .all(|r| r.locator.segment_id == s[0].locator.segment_id)
    );
    assert_eq!(segments(&pool), 3, "one stream lane");

    // PRESERVE: the default store keeps one lane per key
    let pool1 = pool_with(AllocationState::Active);
    let st1 = store(&pool1);
    let one: Vec<_> = small
        .iter()
        .zip(540u64..)
        .map(|(p, id)| {
            block_on(st1.write_records(&sc, batch(&[record(id, d, p, &tlvs)])))
                .unwrap()
                .remove(0)
        })
        .collect();
    assert!(
        one.iter()
            .all(|r| r.locator.segment_id == one[0].locator.segment_id)
    );
    assert_eq!(segments(&pool1), 1);
}

/// D36 lane fan-out, review L1: each key takes its own turn. Two keys (two security domains) whose small batches
/// strictly alternate still spread over both of their lanes; a store-wide counter pinned each to one slot.
#[test]
fn lane_fanout_turns_are_per_key_so_alternating_keys_each_use_every_lane() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool).with_small_record_lanes(2);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let (d1, d2) = (OWNER.security_domain_id, [0xE5; 16]);
    let p = pattern(80, 16 << 10);
    let mut segs: [Vec<[u8; 16]>; 2] = [Vec::new(), Vec::new()];
    for (n, id) in (600u64..608).enumerate() {
        let d = if n % 2 == 0 { d1 } else { d2 };
        let r = block_on(st.write_records(&sc, batch(&[record(id, d, &p, &tlvs)])))
            .unwrap()
            .remove(0);
        assert_eq!(read_all(&st, &sc, &r), p);
        segs[n % 2].push(r.locator.segment_id);
    }
    for (k, s) in segs.iter().enumerate() {
        assert_ne!(
            s[0], s[1],
            "key {k}: consecutive batches take different lanes"
        );
        assert_eq!((s[0], s[1]), (s[2], s[3]), "key {k}: and alternate");
    }
    assert_eq!(segments(&pool), 4, "two lanes per key");
}

/// D36 lane fan-out at the default a pool opened by `XfsLifecycle` gets (4, XO ruling): nine small batches of one key
/// take four distinct lanes in turn and wrap back to the first (batch i and i + 4 share a segment), open exactly
/// four segments, and every record reads back.
#[test]
fn lane_fanout_at_the_default_four_lanes_turns_over_all_four_and_wraps() {
    use nv_stx_cp_014_xfs_store::store::DEFAULT_SMALL_RECORD_LANES;
    assert_eq!(DEFAULT_SMALL_RECORD_LANES, 4);
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool).with_small_record_lanes(DEFAULT_SMALL_RECORD_LANES);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let d = OWNER.security_domain_id;
    let ps: Vec<Vec<u8>> = (0..9).map(|i| pattern(90 + i, 16 << 10)).collect();
    let rs: Vec<_> = ps
        .iter()
        .zip(700u64..)
        .map(|(p, id)| {
            block_on(st.write_records(&sc, batch(&[record(id, d, p, &tlvs)])))
                .unwrap()
                .remove(0)
        })
        .collect();
    let seg = |i: usize| rs[i].locator.segment_id;
    let first: std::collections::HashSet<_> = (0..4).map(seg).collect();
    assert_eq!(first.len(), 4, "the first four batches take four lanes");
    for i in 0..5 {
        assert_eq!(seg(i), seg(i + 4), "batch {i} and {} share a lane", i + 4);
    }
    assert_eq!(segments(&pool), 4, "four lanes, no fifth");
    for (r, p) in rs.iter().zip(&ps) {
        assert_eq!(&read_all(&st, &sc, r), p);
    }
}

/// Storage's `large_record_lanes`, PRESERVE: the default store (one large-record lane), and a store that fans out
/// only small records, keep every large-record batch of one key on one lane (one segment), as before the knob.
#[test]
fn large_record_lanes_default_keeps_every_large_batch_of_a_key_on_one_lane() {
    use nv_stx_cp_014_xfs_store::store::FANOUT_MAX_PAYLOAD;
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let d = OWNER.security_domain_id;
    let big: Vec<Vec<u8>> = (0..4)
        .map(|i| pattern(1900 + i, FANOUT_MAX_PAYLOAD + 1))
        .collect();
    for small_lanes in [1, 4] {
        let pool = pool_with(AllocationState::Active);
        let st = store(&pool).with_small_record_lanes(small_lanes);
        assert_eq!(st.large_record_lanes(), 1, "the default is one lane");
        let rs: Vec<_> = big
            .iter()
            .zip(1900u64..)
            .map(|(p, id)| {
                block_on(st.write_records(&sc, batch(&[record(id, d, p, &tlvs)])))
                    .unwrap()
                    .remove(0)
            })
            .collect();
        assert!(
            rs.iter()
                .all(|r| r.locator.segment_id == rs[0].locator.segment_id),
            "small lanes {small_lanes}: every large batch on one lane"
        );
        assert_eq!(segments(&pool), 1, "small lanes {small_lanes}");
        for (r, p) in rs.iter().zip(&big) {
            assert_eq!(&read_all(&st, &sc, r), p);
        }
    }
}

/// Storage's `large_record_lanes` at N = 2 and N = 4 (with two small-record lanes):
/// - Consecutive large-record batches of one key take N distinct lanes in turn (distinct segment IDs) and wrap (batch
///   i and i + N share a segment), interleaved small batches notwithstanding: the two classes keep their own turns.
/// - PRESERVE: the interleaved small-record batches still alternate over their two lanes, unshifted by the large ones
///   (slot k of either class is the key's lane k, so N lanes in all).
/// - One batch with a small and a large record is one group: both records on one lane (one append, one sync).
/// - PRESERVE: a stream's large batches stay on the stream's own lane, a segment of its own.
/// - Every record reads back.
#[test]
fn large_record_lanes_spread_large_batches_over_n_lanes_without_moving_small_or_stream_batches() {
    use nv_stx_cp_014_xfs_store::store::FANOUT_MAX_PAYLOAD;
    for n in [2usize, 4] {
        let pool = pool_with(AllocationState::Active);
        let st = store(&pool)
            .with_small_record_lanes(2)
            .with_large_record_lanes(n as u8);
        assert_eq!(usize::from(st.large_record_lanes()), n);
        let sc = scope(&OWNER, rw());
        let tlvs = [profile_context()];
        let d = OWNER.security_domain_id;
        let big: Vec<Vec<u8>> = (0..2 * n as u64)
            .map(|i| pattern(1920 + i, FANOUT_MAX_PAYLOAD + 1 + i as usize))
            .collect();
        let small: Vec<Vec<u8>> = (0..2 * n as u64)
            .map(|i| pattern(1940 + i, 16 << 10))
            .collect();
        let (mut large_rs, mut small_rs) = (Vec::new(), Vec::new());
        for (i, (b, s)) in big.iter().zip(&small).enumerate() {
            let id = 2000 + 2 * i as u64;
            large_rs.push(
                block_on(st.write_records(&sc, batch(&[record(id, d, b, &tlvs)])))
                    .unwrap()
                    .remove(0),
            );
            small_rs.push(
                block_on(st.write_records(&sc, batch(&[record(id + 1, d, s, &tlvs)])))
                    .unwrap()
                    .remove(0),
            );
        }
        let lseg = |i: usize| large_rs[i].locator.segment_id;
        let sseg = |i: usize| small_rs[i].locator.segment_id;
        let distinct: std::collections::HashSet<_> = (0..n).map(lseg).collect();
        assert_eq!(
            distinct.len(),
            n,
            "N = {n}: the first N large batches take N lanes"
        );
        for i in 0..n {
            assert_eq!(
                lseg(i),
                lseg(i + n),
                "N = {n}: large batch {i} and {} share a lane",
                i + n
            );
        }
        assert_ne!(sseg(0), sseg(1), "N = {n}: small batches still alternate");
        for i in 0..2 * n - 2 {
            assert_eq!(
                sseg(i),
                sseg(i + 2),
                "N = {n}: small batch {i} and {}",
                i + 2
            );
        }
        assert_eq!(segments(&pool), n, "N = {n}: N lanes for the key, no more");

        // one mixed batch: one group, one lane
        let (a, b) = (pattern(1960, 4096), pattern(1961, FANOUT_MAX_PAYLOAD + 1));
        let two = block_on(st.write_records(
            &sc,
            batch(&[record(2100, d, &a, &tlvs), record(2101, d, &b, &tlvs)]),
        ))
        .unwrap();
        assert_eq!(two[0].locator.segment_id, two[1].locator.segment_id);
        assert_eq!(read_all(&st, &sc, &two[0]), a);
        assert_eq!(read_all(&st, &sc, &two[1]), b);

        // PRESERVE: a stream's large batches stay on the stream's own lane
        let s: Vec<_> = (2200u64..2203)
            .map(|id| {
                block_on(st.write_records(&sc, stream_batch(&[record(id, d, &big[0], &tlvs)])))
                    .unwrap()
                    .remove(0)
            })
            .collect();
        assert!(
            s.iter()
                .all(|r| r.locator.segment_id == s[0].locator.segment_id),
            "N = {n}: every stream batch on the stream's lane"
        );
        assert!(!distinct.contains(&s[0].locator.segment_id));
        assert_eq!(segments(&pool), n + 1, "N = {n}: one stream lane");

        for (r, p) in large_rs.iter().zip(&big) {
            assert_eq!(&read_all(&st, &sc, r), p);
        }
        for (r, p) in small_rs.iter().zip(&small) {
            assert_eq!(&read_all(&st, &sc, r), p);
        }
        assert_eq!(read_all(&st, &sc, &s[2]), big[0]);
    }
}

/// Storage's `large_record_lanes`: the count is clamped to 1..=`MAX_LARGE_RECORD_LANES`, as the small-record one.
#[test]
fn large_record_lanes_are_clamped_to_one_through_the_maximum() {
    use nv_stx_cp_014_xfs_store::store::MAX_LARGE_RECORD_LANES;
    assert_eq!(MAX_LARGE_RECORD_LANES, 8);
    let pool = pool_with(AllocationState::Active);
    assert_eq!(
        store(&pool).with_large_record_lanes(0).large_record_lanes(),
        1
    );
    assert_eq!(
        store(&pool).with_large_record_lanes(8).large_record_lanes(),
        8
    );
    assert_eq!(
        store(&pool).with_large_record_lanes(9).large_record_lanes(),
        8
    );
}

/// Zero-ahead's load gate through the store (the store enters its write load around each lane write and its sync):
/// 1 MiB records written one at a time zero ahead only once `SINGLE_FLIGHT_STREAK` writes in a row ran alone (c1
/// keeps its sync gain); the ones before leave the segment ending at their record (bytes written once). The oracle
/// is the filesystem: the segment file's length against the last record's span end. Every record reads back.
#[test]
fn a_larger_records_lane_zeros_ahead_only_once_the_stores_writes_run_one_at_a_time() {
    use nv_stx_cp_014_xfs_store::zero_ahead::SINGLE_FLIGHT_STREAK;
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let d = OWNER.security_domain_id;
    let ps: Vec<Vec<u8>> = (0..SINGLE_FLIGHT_STREAK)
        .map(|i| pattern(110 + u64::from(i), 1 << 20))
        .collect();
    let mut rs = Vec::new();
    for (i, (p, id)) in ps.iter().zip(800u64..).enumerate() {
        let r = block_on(st.write_records(&sc, batch(&[record(id, d, p, &tlvs)])))
            .unwrap()
            .remove(0);
        st.quiesce_zero_ahead();
        let end = r.locator.offset + u64::from(r.locator.span_len);
        if i + 1 < SINGLE_FLIGHT_STREAK as usize {
            assert_eq!(pool_bytes(&pool), end, "write {i}: no zeros yet");
        } else {
            assert!(
                pool_bytes(&pool) > end,
                "write {i}: single-flight, zeros ahead"
            );
        }
        rs.push(r);
    }
    assert_eq!(segments(&pool), 1);
    for (r, p) in rs.iter().zip(&ps) {
        assert_eq!(&read_all(&st, &sc, r), p);
    }
}

/// The critical OBJECT_META TLV (type 0x0008), `value` as given.
fn object_meta_tlv(value: Vec<u8>) -> Tlv {
    Tlv {
        typ: 0x0008,
        flags: nv_stx_format::record::TLV_CRITICAL | nv_stx_format::record::TLV_IN_AAD,
        value,
    }
}

/// Option (A), DENY half: a build without `object-meta` refuses a record carrying the OBJECT_META TLV before any byte
/// is written, as an unknown critical TLV (INV-PF-04), so no writer or reader outside the data path takes one.
#[cfg(not(feature = "object-meta"))]
#[test]
fn without_the_bench_feature_an_object_meta_record_is_refused_before_any_write() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context(), object_meta_tlv(vec![1; 200])];
    let recs = [record(0, OWNER.security_domain_id, &[], &tlvs)];
    let e = block_on(st.write_records(&sc, batch(&recs))).unwrap_err();
    assert_eq!(code(&e), pf::PF_FORMAT_UNSUPPORTED);
    // the lane's segment may exist (created before the batch is encoded), but no record reached it
    let scanned = st.scan_blocking(&sc).unwrap();
    assert!(
        scanned.iter().all(|s| s.records.is_empty()),
        "no record was written: {scanned:?}"
    );
    // PRESERVE pair: the same record without the TLV is written
    let plain = [profile_context()];
    let ok = [record(1, OWNER.security_domain_id, &[], &plain)];
    assert_eq!(
        block_on(st.write_records(&sc, batch(&ok))).unwrap().len(),
        1
    );
}

/// BENCH ARM (option (A)): the blocks alone list the committed object. A data record, then its OBJECT_META record
/// (empty payload, the commit mark), both durable; a fresh store over the same pool (as after a crash) scans the
/// allocation and returns exactly that object's metadata, naming the data record by its ID and locator. The paired
/// negative: a data record with no OBJECT_META record (a PUT whose verdict never passed) lists nothing.
#[cfg(feature = "object-meta")]
#[test]
fn the_blocks_list_each_committed_object_and_nothing_uncommitted() {
    use nv_stx_format::object_meta::{MetaRecordRef, ObjectMetaV1};
    let pool = pool_with(AllocationState::Active);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let data = pattern(3, 65_536);
    {
        let st = store(&pool);
        let first = block_on(st.write_records(
            &sc,
            batch(&[record(0, OWNER.security_domain_id, &data, &tlvs)]),
        ))
        .unwrap();
        assert!(st.scan_object_meta_blocking(&sc).unwrap().is_empty());
        let meta = ObjectMetaV1 {
            bucket: [0x11; 16],
            generation: [0x12; 16],
            commit_id: [0x13; 16],
            manifest_id: [0x14; 16],
            policy_generation: 3,
            placement_generation: 1,
            committed_at_ns: 1_794_000_000_000_000_000,
            logical_length: 65_536,
            sha256: Some([0x15; 32]),
            etag: b"\"etag\"".to_vec(),
            key: b"obj-1".to_vec(),
            content_type: b"text/plain".to_vec(),
            principal: vec![0x16; 59],
            user_metadata: vec![(b"k".to_vec(), b"v".to_vec())],
            // a v1 value has no tag section
            tags: Vec::new(),
            records: vec![MetaRecordRef {
                record_id: *first[0].record_id.as_bytes(),
                locator: first[0].locator,
            }],
            carrier_is_object: false,
            // a v1 value (no audit fields): still listed after E3
            audit: None,
            part: None,
            complete: None,
            earlier: Vec::new(),
            chain: None,
            condition: None,
            dedup_key_version: None,
        };
        // the codec writes v9 only (q143 = B), so the v1 bytes a pre-E3 writer left on pools are built by hand from the
        // layout table (as the CHUNK_LINK v1 precedent): v9's v1-shaped fixed part with `version` 1, then its variable
        // parts, without v2's audit IDs, `tag_count` (0) and v9's `sections` byte (whole SHA only)
        let v1 = {
            use nv_stx_format::object_meta::{FIXED, FIXED_V1, MetaAudit};
            let v9 = ObjectMetaV1 {
                audit: Some(MetaAudit {
                    request_id: [0x17; 16],
                    audit_event_id: [0x18; 16],
                }),
                ..meta.clone()
            }
            .encode()
            .unwrap();
            assert_eq!(v9[8..10], 9u16.to_le_bytes());
            assert_eq!(
                v9[FIXED - 2..=FIXED],
                [0, 0, 0b10],
                "no tags, whole SHA only"
            );
            let mut v = v9[..FIXED_V1].to_vec();
            v[8..10].copy_from_slice(&1u16.to_le_bytes());
            v.extend_from_slice(&v9[FIXED + 1..]);
            assert_eq!(ObjectMetaV1::decode(&v).unwrap(), meta, "a v1 value");
            v
        };
        let mtlvs = [profile_context(), object_meta_tlv(v1)];
        let commit = block_on(st.write_records(
            &sc,
            batch(&[record(1, OWNER.security_domain_id, &[], &mtlvs)]),
        ))
        .unwrap();
        // in this one-lane store the commit record shares the data's segment (storage's small-record fan-out may not)
        assert_eq!(commit[0].locator.segment_id, first[0].locator.segment_id);
        // a second data record with no commit record: never listed
        block_on(st.write_records(
            &sc,
            batch(&[record(2, OWNER.security_domain_id, &data, &tlvs)]),
        ))
        .unwrap();
        // the 1-sync form: one data record carrying its own OBJECT_META (the carrier is the object), as E3 writes it
        // (v2: with the T1 event's request and event IDs, and since E3a the PUT's tag set, read back from the blocks)
        let one = ObjectMetaV1 {
            key: b"obj-2".to_vec(),
            generation: [0x22; 16],
            tags: vec![
                (b"env".to_vec(), b"prod".to_vec()),
                (b"team".to_vec(), Vec::new()),
            ],
            records: Vec::new(),
            carrier_is_object: true,
            audit: Some(nv_stx_format::object_meta::MetaAudit {
                request_id: [0x23; 16],
                audit_event_id: [0x24; 16],
            }),
            ..meta.clone()
        };
        let otlvs = [profile_context(), object_meta_tlv(one.encode().unwrap())];
        let carried = block_on(st.write_records(
            &sc,
            batch(&[record(3, OWNER.security_domain_id, &data, &otlvs)]),
        ))
        .unwrap();
        drop(st);
        let reopened = store(&pool);
        let found = reopened.scan_object_meta_blocking(&sc).unwrap();
        // each meta comes with its carrier's receipt, rebuilt from the blocks: the write's own receipt in every field
        // but the lane's sync counter (replay's 1-sync publication input)
        let rebuilt = |r: &nv_stx_encoded_store::receipt::DurabilityReceipt| {
            nv_stx_encoded_store::receipt::DurabilityReceipt {
                sync_seq: 0,
                ..r.clone()
            }
        };
        assert_eq!(
            found,
            vec![
                (meta.clone(), rebuilt(&commit[0])),
                (one, rebuilt(&carried[0]))
            ]
        );
        // DENY: the 1-sync carrier's trailer broken (an incomplete write, never answered): its mark is not listed
        drop(reopened);
        let r = &carried[0];
        let in_payload = u64::from(r.locator.span_len)
            - nv_stx_format::record::TRAILER_LEN as u64
            - prefix_len_on_disk(&pool, r);
        flip_payload(&pool, r, in_payload);
        let after = store(&pool).scan_object_meta_blocking(&sc).unwrap();
        assert_eq!(after, vec![(meta, rebuilt(&commit[0]))]);
    }
}

/// Segment recycling (XO format approval, 10 Nov 2026; plan segment-recycling with nv-stx7 C1-C4 and nv-stx R1-R2): a
/// dead segment's file goes to its allocation's free list and the next segment of the same allocation and security
/// domain takes it, with the RECYCLED bit and every record bound to the new segment ID. The filesystem and the format
/// crate's decoders are the oracles; nothing here reads through the code under test to judge it.
mod recycling {
    use super::*;
    use nv_stx_cp_014_xfs_store::recycle::free_dir;
    use nv_stx_format::crc32c::crc32c;
    use nv_stx_format::record::{
        RecordHeaderV1, TLV_CRITICAL, TLV_SEGMENT_BINDING, block_crcs, encode_record_prefix,
        encode_trailer, n_blocks, span_len,
    };
    use nv_stx_format::segment::{SEG_REQ_RECYCLED, SegmentHeaderV1, decode_segment_header};

    const D2: [u8; 16] = [0xD2; 16];

    fn recycling(pool: &Pool) -> XfsStore {
        store(pool).with_segment_recycling(true)
    }

    /// The segment header on disk, decoded by the format crate.
    fn header_of(pool: &Pool, seg: &[u8; 16]) -> SegmentHeaderV1 {
        let b = std::fs::read(pool.file(&segment_path(&OWNER.allocation_id, seg))).unwrap();
        decode_segment_header(&b[..4096], DecodeOptions::default()).unwrap()
    }

    fn seg_len(pool: &Pool, seg: &[u8; 16]) -> u64 {
        std::fs::metadata(pool.file(&segment_path(&OWNER.allocation_id, seg)))
            .unwrap()
            .len()
    }

    /// The `.seg` files of `domain`'s free list, from the filesystem.
    fn free_files(pool: &Pool, domain: &[u8; 16]) -> Vec<std::path::PathBuf> {
        let Ok(d) = std::fs::read_dir(pool.file(&free_dir(&OWNER.allocation_id, domain))) else {
            return Vec::new();
        };
        d.map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "seg"))
            .collect()
    }

    fn write(
        st: &XfsStore,
        id: u64,
        domain: [u8; 16],
        payload: &[u8],
        tlvs: &[Tlv],
    ) -> nv_stx_encoded_store::receipt::DurabilityReceipt {
        let sc = scope(&OWNER, rw());
        block_on(st.write_records(&sc, batch(&[record(id, domain, payload, tlvs)])))
            .unwrap()
            .remove(0)
    }

    /// Reclaims `seg` with `dead` as its dead set, under a RECLAIM scope.
    fn reclaim(st: &XfsStore, seg: SegmentRef, dead: &[u64]) -> Result<(), NvStxError> {
        let rc = scope(&OWNER, StoreOps::RECLAIM);
        let dead: Vec<RecordId> = dead.iter().map(|i| rid(*i)).collect();
        block_on(st.reclaim_dead_segment(&rc, seg, &dead))
    }

    fn read_err(
        st: &XfsStore,
        r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
        locator: nv_stx_format::locator::RecordLocatorV1,
    ) -> ErrorCode {
        let mut buf = vec![0u8; r.stored_length as usize];
        let req = ReadRequest {
            record_id: r.record_id,
            security_domain: r.security_domain,
            locator,
            range: None,
        };
        let e = block_on(st.read_record(&scope(&OWNER, rw()), req, &mut buf)).unwrap_err();
        assert!(buf.iter().all(|b| *b == 0), "no payload byte released");
        code(&e)
    }

    /// Option (A): a one-sync carrier's OBJECT_META naming `key`.
    #[cfg(feature = "object-meta")]
    fn carrier(key: &[u8]) -> Tlv {
        let meta = nv_stx_format::object_meta::ObjectMetaV1 {
            bucket: [0x11; 16],
            generation: [0x12; 16],
            commit_id: [0x13; 16],
            manifest_id: [0x14; 16],
            policy_generation: 3,
            placement_generation: 1,
            committed_at_ns: 1_794_000_000_000_000_000,
            logical_length: 1,
            sha256: Some([0x15; 32]),
            etag: b"\"etag\"".to_vec(),
            key: key.to_vec(),
            content_type: b"text/plain".to_vec(),
            principal: vec![0x16; 59],
            user_metadata: Vec::new(),
            tags: Vec::new(),
            records: Vec::new(),
            carrier_is_object: true,
            // the codec writes v9 only (q143 = B), which carries the audit fields
            audit: Some(nv_stx_format::object_meta::MetaAudit {
                request_id: [0x17; 16],
                audit_event_id: [0x18; 16],
            }),
            part: None,
            complete: None,
            earlier: Vec::new(),
            chain: None,
            condition: None,
            dedup_key_version: None,
        };
        object_meta_tlv(meta.encode().unwrap())
    }

    /// The record TLVs: PROFILE_CONTEXT, plus (one-sync builds) an OBJECT_META carrier naming `key`.
    fn tlvs(key: &[u8]) -> Vec<Tlv> {
        #[allow(unused_mut)]
        let mut v = vec![profile_context()];
        #[cfg(feature = "object-meta")]
        v.push(carrier(key));
        #[cfg(not(feature = "object-meta"))]
        let _ = key;
        v
    }

    /// The keys the start's crash replay would publish (one-sync builds), from the blocks alone.
    #[cfg(feature = "object-meta")]
    fn replayed(pool: &Pool) -> Vec<Vec<u8>> {
        let scan = store(pool)
            .scan_object_meta_bounded(&scope(&OWNER, StoreOps::READ))
            .unwrap();
        assert!(scan.damaged.is_empty() && scan.quarantined.is_empty());
        assert!(scan.tail_unverified.is_empty());
        scan.metas.into_iter().map(|(m, _)| m.key).collect()
    }

    /// ALLOW + INV-PF-18 DENY. Three 64 KiB records, all dead, reclaimed: the file moves to the free list (not
    /// unlinked). One short record later takes it as a new segment with the RECYCLED bit, a fresh ID and generation,
    /// the old length kept (no zero pass over it).
    /// - ALLOW: the new record reads back byte for byte; its prefix on disk carries SEGMENT_BINDING = the new ID.
    /// - DENY: every old receipt's read is refused with no payload byte (its segment ID names no file); an old
    ///   locator re-aimed at the recycled file (new ID and generation, the old offset and prefix CRC, where the old
    ///   prefix still lies) is refused too.
    /// - The scan lists only the new record, clean; crash replay (one-sync builds) publishes only the new carrier,
    ///   none of the old life's.
    #[test]
    fn a_recycled_segment_reads_back_only_its_new_life() {
        let pool = pool_with(AllocationState::Active);
        let st = recycling(&pool);
        let sc = scope(&OWNER, rw());
        let d = OWNER.security_domain_id;
        let olds: Vec<Vec<u8>> = (0..3).map(|i| pattern(60 + i, 65_536)).collect();
        let old: Vec<_> = olds
            .iter()
            .enumerate()
            .map(|(i, p)| {
                write(
                    &st,
                    i as u64 + 1,
                    d,
                    p,
                    &tlvs(format!("old-{i}").as_bytes()),
                )
            })
            .collect();
        let a = SegmentRef::of(&old[0]);
        assert!(old.iter().all(|r| SegmentRef::of(r) == a));
        let old_len = seg_len(&pool, &a.segment_id);
        reclaim(&st, a, &[1, 2, 3]).unwrap();
        assert_eq!(segments(&pool), 0, "the dead segment left s/");
        assert_eq!(free_files(&pool, &d).len(), 1, "and is on the free list");

        let new_payload = pattern(70, 9_000);
        let n = write(&st, 4, d, &new_payload, &tlvs(b"new"));
        let b = SegmentRef::of(&n);
        assert_ne!(b.segment_id, a.segment_id);
        assert!(b.segment_generation > a.segment_generation);
        assert!(free_files(&pool, &d).is_empty(), "the free file was taken");
        let hb = header_of(&pool, &b.segment_id);
        assert_eq!(hb.required_features, SEG_REQ_RECYCLED);
        assert!(
            seg_len(&pool, &b.segment_id) >= old_len,
            "the old extents are kept"
        );
        // ALLOW
        assert_eq!(read_all(&st, &sc, &n), new_payload);
        let prefix = {
            let f = std::fs::read(pool.file(&segment_path(&OWNER.allocation_id, &b.segment_id)))
                .unwrap();
            decode_record_prefix(
                &f[n.locator.offset as usize..],
                &RawCodes,
                DecodeOptions::default(),
            )
            .unwrap()
        };
        let binding: Vec<&Tlv> = prefix
            .header
            .tlvs
            .iter()
            .filter(|t| t.typ == TLV_SEGMENT_BINDING)
            .collect();
        assert_eq!(binding.len(), 1);
        assert_eq!(binding[0].value, b.segment_id.to_vec());
        assert_eq!(binding[0].flags, TLV_CRITICAL);
        // DENY: the old receipts
        for r in &old {
            assert_eq!(read_err(&st, r, r.locator), pf::PF_OWNERSHIP_MISMATCH);
        }
        // DENY: an old locator re-aimed at the recycled file, over the old record's intact prefix
        let r = &old[1];
        assert!(r.locator.offset > n.locator.offset + u64::from(n.locator.span_len));
        let aimed = nv_stx_format::locator::RecordLocatorV1 {
            segment_id: b.segment_id,
            segment_generation: b.segment_generation,
            ..r.locator
        };
        assert_eq!(read_err(&st, r, aimed), pf::PF_OWNERSHIP_MISMATCH);
        // the scan lists only the new life, clean
        let scanned = block_on(st.scan_segments(&scope(&OWNER, StoreOps::READ))).unwrap();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].segment, b);
        assert!(scanned[0].clean);
        let ids: Vec<RecordId> = scanned[0].records.iter().map(|r| r.record_id).collect();
        assert_eq!(ids, vec![rid(4)]);
        #[cfg(feature = "object-meta")]
        assert_eq!(replayed(&pool), vec![b"new".to_vec()]);
    }

    /// SEAM-04 CT-PF-24, INV-PF-18 (a new owner of reclaimed space can never read stale bytes), across namespaces on
    /// one pool. Namespace A (`OWNER`) writes three 64 KiB records of 0xA5 and reclaims them, so its file goes to A's
    /// free list. The test plants that file in the free list of namespace B (another allocation, namespace and
    /// security domain of the same pool and tenant), the list B's first segment takes from, so B's write runs the
    /// reuse path over A's file. `recycle::take` reads the file's own header, finds A's namespace and allocation and
    /// unlinks it (nv-stx7 C1); B gets a fresh segment.
    /// - ALLOW: B's 9,000 B and 70,000 B records of 0x5B read back whole and as every 1-byte range, each the byte's
    ///   own covering window of B's bytes; B's scan lists exactly B's two records.
    /// - DENY: the planted file is gone, B's free list is empty and B's segment is not RECYCLED; B's segment file holds
    ///   no run of 16 or more 0xA5 bytes and only zeros past its last span; a read past B's payload is
    ///   `PF_LENGTH_OVERFLOW` with the buffer untouched; each of A's locators is `PF_OWNERSHIP_MISMATCH` with no byte
    ///   delivered, under A's scope, under B's, and re-aimed at B's segment (also over B's live first record).
    ///
    /// Development-only evidence on a host tmpdir filesystem: the CT-PF-24 row names the real card, so an fsp01 run is
    /// still owed.
    #[test]
    fn ct_pf_24_a_reclaimed_namespace_leaves_no_byte_for_another_on_the_same_pool() {
        use nv_stx_format::locator::RecordLocatorV1;
        const B: SegmentOwner = SegmentOwner {
            pool_id: OWNER.pool_id,
            allocation_id: [0xB2; 16],
            tenant_id: OWNER.tenant_id,
            namespace_id: [0xB4; 16],
            security_domain_id: [0xB6; 16],
            allocation_generation: 1,
        };
        let a5_run = |f: &[u8]| f.split(|x| *x != 0xA5).map(<[u8]>::len).max().unwrap_or(0);
        let pool = pool_with(AllocationState::Active);
        std::fs::create_dir_all(pool.file(&allocation_dir(&B.allocation_id))).unwrap();
        std::fs::write(
            pool.file(&format!("{}/ALLOC.desc", allocation_dir(&B.allocation_id))),
            encode_allocation_descriptor(&alloc_desc(&B, AllocationState::Active)).unwrap(),
        )
        .unwrap();
        let st = recycling(&pool);
        let sa = scope(&OWNER, rw());
        let sb = scope(&B, rw());
        let (da, db) = (OWNER.security_domain_id, B.security_domain_id);

        // A: three dead 64 KiB records of 0xA5, reclaimed onto A's free list
        let stale = vec![0xA5u8; 65_536];
        let old: Vec<_> = (1..=3u64)
            .map(|i| write(&st, i, da, &stale, &tlvs(format!("a-{i}").as_bytes())))
            .collect();
        let a = SegmentRef::of(&old[0]);
        assert!(old.iter().all(|r| SegmentRef::of(r) == a));
        reclaim(&st, a, &[1, 2, 3]).unwrap();
        let freed = free_files(&pool, &da);
        assert_eq!(freed.len(), 1, "A's file is on A's free list");

        // plant it in B's free list: B's first segment runs the reuse path over A's file
        let b_free = pool.file(&free_dir(&B.allocation_id, &db));
        std::fs::create_dir_all(&b_free).unwrap();
        let planted = b_free.join(freed[0].file_name().unwrap());
        std::fs::rename(&freed[0], &planted).unwrap();
        // non-vacuous: the planted file is A's by its own header, and still holds A's bytes
        let f = std::fs::read(&planted).unwrap();
        let ha = decode_segment_header(&f[..4096], DecodeOptions::default()).unwrap();
        assert_eq!(
            (ha.namespace_id, ha.allocation_id),
            (OWNER.namespace_id, OWNER.allocation_id)
        );
        assert!(
            a5_run(&f) >= stale.len(),
            "harness: A's bytes are in the file"
        );

        // B writes
        let pb = [vec![0x5Bu8; 9_000], vec![0x5Bu8; 70_000]];
        let bs: Vec<_> = pb
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let t = tlvs(format!("b-{i}").as_bytes());
                let recs = [record(11 + i as u64, db, p, &t)];
                block_on(st.write_records(&sb, batch(&recs)))
                    .unwrap()
                    .remove(0)
            })
            .collect();
        let b = SegmentRef::of(&bs[0]);
        assert!(bs.iter().all(|r| SegmentRef::of(r) == b));
        assert_ne!(b.segment_id, a.segment_id);
        // SEAM-04 INV-PF-18: the foreign free file was unlinked, never taken
        assert!(
            !planted.exists(),
            "A's file was unlinked from B's free list"
        );
        assert!(is_empty_dir(&b_free), "B's free list is empty");
        assert!(free_files(&pool, &da).is_empty());
        assert_eq!(segments(&pool), 0, "A has no segment left");
        let s_dir = pool.file(&format!("{}/s", allocation_dir(&B.allocation_id)));
        let b_files: usize = std::fs::read_dir(&s_dir)
            .unwrap()
            .map(|d| std::fs::read_dir(d.unwrap().path()).unwrap().count())
            .sum();
        assert_eq!(b_files, 1, "B has exactly its one segment file");
        let f = std::fs::read(pool.file(&segment_path(&B.allocation_id, &b.segment_id))).unwrap();
        let hb = decode_segment_header(&f[..4096], DecodeOptions::default()).unwrap();
        assert!(!hb.is_recycled());
        assert_eq!(hb.required_features & SEG_REQ_RECYCLED, 0);
        assert_eq!(
            (hb.namespace_id, hb.allocation_id, hb.security_domain_id),
            (B.namespace_id, B.allocation_id, db)
        );
        // the raw file: no run of A's bytes, and zeros past B's last span
        assert!(
            a5_run(&f) < 16,
            "a run of {} 0xA5 bytes in B's segment",
            a5_run(&f)
        );
        let end = bs
            .iter()
            .map(|r| r.locator.offset + u64::from(r.locator.span_len))
            .max()
            .unwrap();
        assert!(f.len() as u64 >= end);
        assert!(
            f[end as usize..].iter().all(|x| *x == 0),
            "zeros past the last span"
        );

        // ALLOW: every read B issues returns B's bytes
        let mut win = vec![0u8; CHECK_BLOCK as usize];
        for (r, p) in bs.iter().zip(&pb) {
            assert_eq!(read_all(&st, &sb, r), *p);
            let stored = r.stored_length;
            assert_eq!(stored, p.len() as u64);
            for i in 0..stored {
                let rec = block_on(st.read_record(&sb, range_req(r, i, 1), &mut win)).unwrap();
                let (ws, we) = window_of(i, 1, stored);
                assert_eq!(
                    rec.verified,
                    StoredRange {
                        start: ws,
                        len: we - ws
                    }
                );
                assert_eq!(rec.payload, &p[ws as usize..we as usize], "byte {i}");
            }
            // DENY: past the end, nothing delivered
            for (s, n) in [(stored, 1), (stored - 1, 2)] {
                let mut out = vec![0u8; 2 * CHECK_BLOCK as usize];
                let e = block_on(st.read_record(&sb, range_req(r, s, n), &mut out)).unwrap_err();
                assert_eq!(code(&e), pf::PF_LENGTH_OVERFLOW, "[{s}, +{n})");
                assert!(
                    out.iter().all(|x| *x == 0),
                    "[{s}, +{n}): no byte delivered"
                );
            }
        }
        let scanned = block_on(st.scan_segments(&scope(&B, StoreOps::READ))).unwrap();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].segment, b);
        assert!(scanned[0].clean);
        let ids: Vec<RecordId> = scanned[0].records.iter().map(|r| r.record_id).collect();
        assert_eq!(ids, vec![rid(11), rid(12)]);
        assert!(
            block_on(st.scan_segments(&scope(&OWNER, StoreOps::READ)))
                .unwrap()
                .is_empty()
        );

        // DENY: A's locators, whole and as a 1-byte range, with no byte delivered
        let refused = |sc: &StoreScope,
                       r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
                       domain: [u8; 16],
                       locator: RecordLocatorV1,
                       case: &str| {
            for range in [None, Some(StoredRange { start: 0, len: 1 })] {
                let mut buf = vec![0u8; r.stored_length as usize];
                let req = ReadRequest {
                    record_id: r.record_id,
                    security_domain: SecurityDomainId::from_bytes(domain).unwrap(),
                    locator,
                    range,
                };
                let e = block_on(st.read_record(sc, req, &mut buf)).unwrap_err();
                assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH, "{case}, {range:?}");
                assert!(buf.iter().all(|x| *x == 0), "{case}: no byte delivered");
            }
        };
        for r in &old {
            refused(&sa, r, da, r.locator, "A's scope");
            refused(&sb, r, da, r.locator, "B's scope");
            refused(&sb, r, db, r.locator, "B's scope and domain");
            let aimed = RecordLocatorV1 {
                allocation_id: B.allocation_id,
                segment_id: b.segment_id,
                segment_generation: b.segment_generation,
                ..r.locator
            };
            refused(&sb, r, da, aimed, "re-aimed at B's segment");
        }
        // re-aimed over B's live first record, B's domain and prefix CRC: only the record identity differs
        assert_eq!(old[0].locator.offset, bs[0].locator.offset, "harness");
        let over = RecordLocatorV1 {
            span_len: old[0].locator.span_len,
            ..bs[0].locator
        };
        refused(&sb, &old[0], db, over, "over B's first record");
    }

    /// nv-stx7 C2, byte-exact. The old life's payload holds a well-formed record (magic, the predicted next segment
    /// generation, this allocation's tenant, namespace, domain and allocation IDs, a valid prefix CRC, payload and
    /// trailer; on one-sync builds an OBJECT_META carrier) placed exactly where the new life's chain ends. Case (a):
    /// no SEGMENT_BINDING. Case (b): a binding of another segment ID. Without the binding rule the forgery would be
    /// owned (checked against a plain header of the same generation). After the recycle the scan, the reads and crash
    /// replay list nothing from it, and nothing of it is published.
    #[test]
    fn a_forged_record_in_an_old_payload_never_parses_as_the_new_life() {
        for wrong_binding in [false, true] {
            let pool = pool_with(AllocationState::Active);
            let st = recycling(&pool);
            let d = OWNER.security_domain_id;
            // the prefix the store writes for the old record (its length fixes where the payload starts)
            let old_payload_len = 65_536usize;
            let like = |generation: u64, len: usize, tlvs: Vec<Tlv>| RecordHeaderV1 {
                segment_generation: generation,
                stored_length: len as u64,
                check_block_size: CHECK_BLOCK,
                record_sequence: 1,
                tlvs,
                ..record_header(&OWNER, test_id(0xF0, 1), len as u64)
            };
            let old_prefix_len = encode_record_prefix(
                &like(1, old_payload_len, tlvs(b"old")),
                &block_crcs(&vec![0; old_payload_len], CHECK_BLOCK).unwrap(),
                &RawCodes,
            )
            .unwrap()
            .0
            .len();
            // the forgery: the next generation (2), every ID right, CRCs right
            let fp = pattern(9, 1_000);
            let mut ftlvs = tlvs(b"forged");
            if wrong_binding {
                ftlvs.push(Tlv {
                    typ: TLV_SEGMENT_BINDING,
                    flags: TLV_CRITICAL,
                    value: test_id(0x5B, 99).to_vec(),
                });
            }
            let fh = like(2, fp.len(), ftlvs);
            let crcs = block_crcs(&fp, CHECK_BLOCK).unwrap();
            let (fprefix, fcrc) = encode_record_prefix(&fh, &crcs, &RawCodes).unwrap();
            let fspan = span_len(fprefix.len() as u64, fp.len() as u64, ALIGN).unwrap() as usize;
            let trailer = encode_trailer(
                &fh,
                fcrc,
                crc32c(&fp),
                n_blocks(fp.len() as u64, CHECK_BLOCK).unwrap(),
            );
            let mut forged = fprefix.clone();
            forged.extend_from_slice(&fp);
            forged.resize(fspan - trailer.len(), 0);
            forged.extend_from_slice(&trailer);
            // non-vacuous: the forgery decodes, and a plain segment of generation 2 would own case (a)
            let fd = decode_record_prefix(&forged, &RawCodes, DecodeOptions::default()).unwrap();
            // the new life: one record of span 4096 at 4096, so its chain ends at 8192
            let at = 8192 - 4096 - old_prefix_len;
            let mut old_payload = pattern(8, old_payload_len);
            old_payload[at..at + forged.len()].copy_from_slice(&forged);
            let o = write(&st, 1, d, &old_payload, &tlvs(b"old"));
            assert_eq!(
                prefix_len_on_disk(&pool, &o) as usize,
                old_prefix_len,
                "harness"
            );
            reclaim(&st, SegmentRef::of(&o), &[1]).unwrap();
            let n = write(&st, 2, d, &pattern(10, 100), &tlvs(b"new"));
            assert_eq!(
                (n.locator.offset, n.locator.span_len),
                (4096, 4096),
                "harness: the new chain ends at 8192"
            );
            let hb = header_of(&pool, &n.locator.segment_id);
            assert!(hb.is_recycled());
            assert_eq!(
                fd.header.segment_generation, hb.segment_generation,
                "the predicted generation"
            );
            let plain = SegmentHeaderV1 {
                required_features: 0,
                ..hb.clone()
            };
            assert_eq!(plain.owns_record(&fd.header), !wrong_binding);
            assert!(!hb.owns_record(&fd.header));
            // the forgery's bytes are on disk at 8192, whole
            let f = std::fs::read(
                pool.file(&segment_path(&OWNER.allocation_id, &n.locator.segment_id)),
            )
            .unwrap();
            assert_eq!(&f[8192..8192 + forged.len()], &forged[..]);
            // DENY: the scan lists only the new record; a read aimed at the forgery is refused
            let scanned = block_on(st.scan_segments(&scope(&OWNER, StoreOps::READ))).unwrap();
            let ids: Vec<RecordId> = scanned[0].records.iter().map(|r| r.record_id).collect();
            assert_eq!(ids, vec![rid(2)], "wrong binding: {wrong_binding}");
            assert!(scanned[0].clean);
            let aimed = nv_stx_format::locator::RecordLocatorV1 {
                offset: 8192,
                span_len: fspan as u32,
                prefix_crc: fcrc,
                ..n.locator
            };
            let mut as_forged = n.clone();
            as_forged.record_id = RecordId::from_bytes(test_id(0xF0, 1)).unwrap();
            as_forged.stored_length = fp.len() as u64;
            assert_eq!(read_err(&st, &as_forged, aimed), pf::PF_OWNERSHIP_MISMATCH);
            #[cfg(feature = "object-meta")]
            assert_eq!(
                replayed(&pool),
                vec![b"new".to_vec()],
                "nothing forged is published"
            );
        }
    }

    /// nv-stx7 C1 and C3: the take checks the free file's own header, never its path. A free file in the right
    /// directory whose header names another allocation, another security domain, or another allocation generation
    /// (a bump) is unlinked, never reused: the next segment is a fresh one (no RECYCLED bit). PRESERVE: an untouched
    /// free file is taken.
    #[test]
    fn a_free_file_whose_header_names_another_scope_is_unlinked_not_reused() {
        type Edit = fn(&mut SegmentHeaderV1);
        let cases: [(&str, Edit); 4] = [
            ("another allocation", |h| h.allocation_id = [0xE1; 16]),
            ("another domain", |h| h.security_domain_id = D2),
            ("another allocation generation", |h| {
                h.allocation_generation = 2
            }),
            ("unchanged (PRESERVE)", |_| {}),
        ];
        for (why, edit) in cases {
            let pool = pool_with(AllocationState::Active);
            let st = recycling(&pool);
            let d = OWNER.security_domain_id;
            let o = write(&st, 1, d, &pattern(1, 20_000), &tlvs(b"o"));
            reclaim(&st, SegmentRef::of(&o), &[1]).unwrap();
            let free = free_files(&pool, &d);
            assert_eq!(free.len(), 1);
            let mut img = std::fs::read(&free[0]).unwrap();
            let mut h = decode_segment_header(&img[..4096], DecodeOptions::default()).unwrap();
            edit(&mut h);
            img[..4096]
                .copy_from_slice(&nv_stx_format::segment::encode_segment_header(&h).unwrap());
            std::fs::write(&free[0], &img).unwrap();
            let n = write(&st, 2, d, &pattern(2, 9_000), &tlvs(b"n"));
            let recycled = header_of(&pool, &n.locator.segment_id).is_recycled();
            assert_eq!(recycled, why.starts_with("unchanged"), "{why}");
            assert!(free_files(&pool, &d).is_empty(), "{why}: unlinked or taken");
            assert_eq!(read_all(&st, &scope(&OWNER, rw()), &n), pattern(2, 9_000));
        }
    }

    /// Scope DENY (INV-PF-07): a free file of security domain d1 is never chosen for a segment of domain d2, which
    /// gets a fresh file; the d1 file waits, and the next d1 segment takes it.
    #[test]
    fn a_free_file_of_one_security_domain_is_never_taken_for_another() {
        let pool = pool_with(AllocationState::Active);
        let st = recycling(&pool);
        let d1 = OWNER.security_domain_id;
        let o = write(&st, 1, d1, &pattern(1, 20_000), &tlvs(b"o"));
        reclaim(&st, SegmentRef::of(&o), &[1]).unwrap();
        assert_eq!(free_files(&pool, &d1).len(), 1);
        let x = write(&st, 2, D2, &pattern(2, 9_000), &tlvs(b"x"));
        assert!(!header_of(&pool, &x.locator.segment_id).is_recycled());
        assert_eq!(
            free_files(&pool, &d1).len(),
            1,
            "d1's file not taken for d2"
        );
        let y = write(&st, 3, d1, &pattern(3, 9_000), &tlvs(b"y"));
        assert!(header_of(&pool, &y.locator.segment_id).is_recycled());
        assert!(free_files(&pool, &d1).is_empty());
    }

    /// Crash (plan item 5, nv-stx R1). In a recycled file: an acknowledged record, then a record torn at the crash
    /// (its prefix CRC broken), then the old life's bytes. After a restart (a fresh store over the pool) the log ends
    /// at the torn record: the acknowledged one is listed and reads back, the scan is clean, and crash replay neither
    /// fails the start nor reports damage.
    #[test]
    fn a_torn_new_record_ends_the_recycled_log_and_keeps_every_acknowledged_one() {
        let pool = pool_with(AllocationState::Active);
        let d = OWNER.security_domain_id;
        let ack = pattern(81, 9_000);
        let n1 = {
            let st = recycling(&pool);
            let olds: Vec<_> = (0..3)
                .map(|i| write(&st, i + 1, d, &pattern(70 + i, 65_536), &tlvs(b"old")))
                .collect();
            reclaim(&st, SegmentRef::of(&olds[0]), &[1, 2, 3]).unwrap();
            let n1 = write(&st, 4, d, &ack, &tlvs(b"n1"));
            let n2 = write(&st, 5, d, &pattern(82, 9_000), &tlvs(b"n2"));
            assert!(header_of(&pool, &n1.locator.segment_id).is_recycled());
            // the crash tears n2: a byte of its CRC-covered fixed header
            let path = pool.file(&segment_path(&OWNER.allocation_id, &n2.locator.segment_id));
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap();
            let mut b = [0u8; 1];
            f.seek(SeekFrom::Start(n2.locator.offset + 100)).unwrap();
            f.read_exact(&mut b).unwrap();
            b[0] ^= 0x5A;
            f.seek(SeekFrom::Start(n2.locator.offset + 100)).unwrap();
            f.write_all(&b).unwrap();
            n1
        };
        let st = recycling(&pool);
        let scanned = block_on(st.scan_segments(&scope(&OWNER, StoreOps::READ))).unwrap();
        assert_eq!(scanned.len(), 1);
        assert!(scanned[0].clean);
        let ids: Vec<RecordId> = scanned[0].records.iter().map(|r| r.record_id).collect();
        assert_eq!(ids, vec![rid(4)]);
        assert_eq!(read_all(&st, &scope(&OWNER, rw()), &n1), ack);
        #[cfg(feature = "object-meta")]
        assert_eq!(replayed(&pool), vec![b"n1".to_vec()]);
    }

    /// nv-stx R2 DENY: a segment holding a record the caller did not find dead (a pin keeps it live) is neither
    /// unlinked nor freed, and that record still reads back; PRESERVE: once every record is dead it is freed.
    #[test]
    fn a_segment_holding_a_live_record_is_neither_unlinked_nor_freed() {
        let pool = pool_with(AllocationState::Active);
        let st = recycling(&pool);
        let d = OWNER.security_domain_id;
        let live = pattern(91, 9_000);
        let r1 = write(&st, 1, d, &pattern(90, 9_000), &tlvs(b"a"));
        let r2 = write(&st, 2, d, &live, &tlvs(b"b"));
        let seg = SegmentRef::of(&r1);
        let e = reclaim(&st, seg, &[1]).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
        assert_eq!(segments(&pool), 1);
        assert!(free_files(&pool, &d).is_empty());
        assert_eq!(read_all(&st, &scope(&OWNER, rw()), &r2), live);
        // nv-stx (b): on one-sync builds the live record is an acknowledged one-sync carrier not yet published (the
        // kernel's LiveLeases hold it, so it is never in the dead set: object-io
        // `an_orphan_on_a_live_uploads_lease_is_never_reclaimed`); its segment stays in s/ and crash replay still
        // lists it
        #[cfg(feature = "object-meta")]
        assert!(replayed(&pool).contains(&b"b".to_vec()));
        reclaim(&st, seg, &[1, 2]).unwrap();
        assert_eq!(free_files(&pool, &d).len(), 1);
    }

    /// nv-stx (a): a replay floor still listing the recycled file's OLD segment ID skips nothing of the new life. The
    /// new life has a fresh ID, so crash replay scans it and lists its one-sync carrier; the old ID names no file.
    #[cfg(feature = "object-meta")]
    #[test]
    fn a_floor_listing_the_old_segment_id_still_replays_the_new_life() {
        use nv_stx_cp_014_xfs_store::replay_floor::write_floor;
        use nv_stx_format::replay_floor::ReplayFloorV1;
        let pool = pool_with(AllocationState::Active);
        std::fs::create_dir_all(pool.file("t")).unwrap();
        let st = recycling(&pool);
        let d = OWNER.security_domain_id;
        let o = write(&st, 1, d, &pattern(1, 20_000), &tlvs(b"old"));
        let a = SegmentRef::of(&o);
        reclaim(&st, a, &[1]).unwrap();
        write_floor(
            pool.fd(),
            &ReplayFloorV1 {
                allocation_id: OWNER.allocation_id,
                allocation_generation: OWNER.allocation_generation,
                floor_seq: 1,
                max_committed_at_ns: 0,
                segments: vec![a.segment_id],
            },
        )
        .unwrap();
        let n = write(&st, 2, d, &pattern(2, 9_000), &tlvs(b"new"));
        assert!(header_of(&pool, &n.locator.segment_id).is_recycled());
        let scan = store(&pool)
            .scan_object_meta_bounded(&scope(&OWNER, StoreOps::READ))
            .unwrap();
        assert!(
            scan.floor.loaded().is_some_and(|f| f.lists(&a.segment_id)),
            "the floor names the old ID"
        );
        assert_eq!(scan.skipped, 0);
        assert!(scan.scanned.contains(&n.locator.segment_id));
        let keys: Vec<Vec<u8>> = scan.metas.into_iter().map(|(m, _)| m.key).collect();
        assert_eq!(keys, vec![b"new".to_vec()]);
    }

    /// XO ruling on #1900 (the review's M1): in a recycled segment, a CRC-valid record BOUND to this segment that this
    /// build cannot decode (a later writer's critical TLV, as after a rollback) is this life's record, never the end
    /// of the log. The reclaim scan is not clean, so reclaim frees nothing past it (the segment stays in s/, off the
    /// free list); crash replay stops with a report at its offset instead of ending silently. The acknowledged record
    /// before it still reads back.
    #[test]
    fn a_bound_record_this_build_cannot_decode_keeps_the_recycled_log_open() {
        use nv_stx_format::record::TLV_DEDUP_FINGERPRINT;
        let pool = pool_with(AllocationState::Active);
        let st = recycling(&pool);
        let d = OWNER.security_domain_id;
        let o = write(&st, 1, d, &pattern(1, 65_536), &tlvs(b"old"));
        reclaim(&st, SegmentRef::of(&o), &[1]).unwrap();
        let ack = pattern(2, 9_000);
        let n1 = write(&st, 2, d, &ack, &tlvs(b"n1"));
        let b = SegmentRef::of(&n1);
        assert!(header_of(&pool, &b.segment_id).is_recycled());
        // the later writer's record: bound to B, B's generation, one TLV this build does not know (critical)
        let fp = pattern(3, 1_000);
        let marker = vec![0xA5; 8];
        let mut t = vec![profile_context()];
        t.push(Tlv {
            typ: TLV_SEGMENT_BINDING,
            flags: TLV_CRITICAL,
            value: b.segment_id.to_vec(),
        });
        t.push(Tlv {
            typ: TLV_DEDUP_FINGERPRINT,
            flags: 0,
            value: marker.clone(),
        });
        let h = RecordHeaderV1 {
            segment_generation: b.segment_generation,
            stored_length: fp.len() as u64,
            check_block_size: CHECK_BLOCK,
            record_sequence: 2,
            tlvs: t,
            ..record_header(&OWNER, test_id(0xA7, 9), fp.len() as u64)
        };
        let (mut prefix, _) =
            encode_record_prefix(&h, &block_crcs(&fp, CHECK_BLOCK).unwrap(), &RawCodes).unwrap();
        // rename the known non-critical TLV into an unknown critical one (type 0x00F0), then re-close the prefix CRC
        let at = prefix
            .windows(16)
            .position(|w| w[..2] == TLV_DEDUP_FINGERPRINT.to_le_bytes() && w[8..] == marker[..])
            .unwrap();
        prefix[at..at + 2].copy_from_slice(&0x00F0u16.to_le_bytes());
        prefix[at + 2..at + 4].copy_from_slice(&TLV_CRITICAL.to_le_bytes());
        prefix[184..188].fill(0);
        let crc = crc32c(&prefix);
        prefix[184..188].copy_from_slice(&crc.to_le_bytes());
        let e = decode_record_prefix(&prefix, &RawCodes, DecodeOptions::default()).unwrap_err();
        assert_eq!(
            e.code(),
            "PF_FORMAT_UNSUPPORTED",
            "harness: CRC-valid, undecodable here"
        );
        let span = span_len(prefix.len() as u64, fp.len() as u64, ALIGN).unwrap() as usize;
        let trailer = encode_trailer(
            &h,
            crc,
            crc32c(&fp),
            n_blocks(fp.len() as u64, CHECK_BLOCK).unwrap(),
        );
        let mut rec = prefix;
        rec.extend_from_slice(&fp);
        rec.resize(span - trailer.len(), 0);
        rec.extend_from_slice(&trailer);
        let x = n1.locator.offset + u64::from(n1.locator.span_len);
        {
            let path = pool.file(&segment_path(&OWNER.allocation_id, &b.segment_id));
            let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.seek(SeekFrom::Start(x)).unwrap();
            f.write_all(&rec).unwrap();
        }
        // DENY: not clean, and reclaim of the acknowledged set frees nothing
        let scanned = block_on(st.scan_segments(&scope(&OWNER, StoreOps::READ))).unwrap();
        assert_eq!(scanned.len(), 1);
        assert!(
            !scanned[0].clean,
            "a bound undecodable record keeps the log open"
        );
        let e = reclaim(&st, b, &[2]).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
        assert_eq!(segments(&pool), 1);
        assert!(free_files(&pool, &d).is_empty());
        assert_eq!(read_all(&st, &scope(&OWNER, rw()), &n1), ack);
        // crash replay stops with a report at that record, never silently past it
        #[cfg(feature = "object-meta")]
        {
            let e = store(&pool)
                .scan_object_meta_bounded(&scope(&OWNER, StoreOps::READ))
                .unwrap_err();
            let stop = e.stop.unwrap();
            assert_eq!((stop.segment_id, stop.offset), (b.segment_id, x));
        }
    }

    /// The default store (recycling off) still unlinks a dead segment: the free list is the lifecycle's choice.
    #[test]
    fn without_recycling_a_dead_segment_is_unlinked() {
        let pool = pool_with(AllocationState::Active);
        let st = store(&pool);
        let d = OWNER.security_domain_id;
        let r = write(&st, 1, d, &pattern(1, 9_000), &tlvs(b"a"));
        reclaim(&st, SegmentRef::of(&r), &[1]).unwrap();
        assert_eq!(segments(&pool), 0);
        assert!(free_files(&pool, &d).is_empty());
        let n = write(&st, 2, d, &pattern(2, 9_000), &tlvs(b"b"));
        assert!(!header_of(&pool, &n.locator.segment_id).is_recycled());
    }

    /// S4.12b R1c (XO MAJOR, 16 November 2026; SEAM-04 INV-PF-18, INV-PF-20). One record stored as two copies, each in a
    /// RECYCLED segment of its own pool, so each prefix carries its own segment's SEGMENT_BINDING. Copy 1 loses one
    /// payload byte (its prefix still verifies). The repair rewrites it from copy 2's header as read, whose TLVs differ
    /// from copy 1's only in SEGMENT_BINDING (physical: per segment, set by the store, never in the AAD).
    /// - DENY: copy 2's TLVs with any other tag's value changed are still `PF_OWNERSHIP_MISMATCH`; nothing written.
    /// - ALLOW: rewritten under the same ID; it reads back exact, and its prefix carries its own segment's binding (or
    ///   none), never copy 2's.
    #[test]
    fn a_repair_from_a_copy_in_another_recycled_segment_ignores_only_segment_binding() {
        fn rewrite<'a>(
            r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
            payload: &'a [u8],
            tlvs: &'a [Tlv],
        ) -> RewriteRecord<'a> {
            RewriteRecord {
                record_id: r.record_id,
                kind: RecordKind::DataChunk,
                security_domain: r.security_domain,
                representation: raw_rep(),
                logical_length: payload.len() as u64,
                payload,
                tlvs,
                staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
                replaces: r.locator,
                expected_payload_crc32c: crc32c_table(0, payload),
                media: MediaClass::Nvme,
            }
        }
        let binding_of = |h: &RecordHeaderV1| {
            h.tlvs
                .iter()
                .find(|x| x.typ == TLV_SEGMENT_BINDING)
                .map(|x| x.value.clone())
        };
        let d = OWNER.security_domain_id;
        let payload = pattern(81, 30_000);
        let t = tlvs(b"copied");
        // each pool: `rounds` dead segments reclaimed onto the free list in turn, then the record (ID 9) written into
        // that file (the test's segment IDs count up, so different rounds give the two copies different IDs)
        let in_recycled = |pool: &Pool, rounds: u64| {
            let st = recycling(pool);
            for i in 0..rounds {
                let f = write(&st, i + 1, d, &pattern(80, 65_536), &t);
                reclaim(&st, SegmentRef::of(&f), &[i + 1]).unwrap();
            }
            let r = write(&st, 9, d, &payload, &t);
            assert!(
                header_of(pool, &r.locator.segment_id).is_recycled(),
                "harness: the copy is in a recycled segment"
            );
            (st, r)
        };
        let (p1, p2) = (
            pool_with(AllocationState::Active),
            pool_with(AllocationState::Active),
        );
        let (st1, lost) = in_recycled(&p1, 1);
        let (st2, good) = in_recycled(&p2, 2);
        assert_ne!(lost.locator.segment_id, good.locator.segment_id);
        let sc = scope(&OWNER, rw());
        let header = |st: &XfsStore, r: &nv_stx_encoded_store::receipt::DurabilityReceipt| {
            let mut buf = vec![0u8; r.stored_length as usize];
            let req = ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            };
            block_on(st.read_record(&sc, req, &mut buf)).unwrap().header
        };
        // copy 2's header as the repair reads it: the PUT's TLVs plus its own segment's binding
        let src = header(&st2, &good);
        assert_eq!(binding_of(&src), Some(good.locator.segment_id.to_vec()));
        assert_eq!(
            binding_of(&header(&st1, &lost)),
            Some(lost.locator.segment_id.to_vec())
        );
        flip_payload(&p1, &lost, 11);
        let mv = scope(&OWNER, rw().union(StoreOps::RELOCATE));
        let n = segments(&p1);

        // DENY: another tag than SEGMENT_BINDING differs (one PROFILE_CONTEXT byte): still an ownership mismatch
        let mut other = src.tlvs.clone();
        let x = other
            .iter_mut()
            .find(|x| x.typ != TLV_SEGMENT_BINDING && !x.value.is_empty())
            .expect("harness: a non-binding TLV");
        x.value[0] ^= 1;
        let e = block_on(st1.rewrite_record(&mv, rewrite(&lost, &payload, &other))).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
        assert_eq!(segments(&p1), n, "DENY: nothing written");

        // ALLOW: only the binding differs
        let fixed = block_on(st1.rewrite_record(&mv, rewrite(&lost, &payload, &src.tlvs)))
            .unwrap_or_else(|e| panic!("ALLOW refused: {:?}", code(&e)));
        assert_eq!(fixed.copy.record_id, lost.record_id);
        assert_ne!(fixed.copy.locator.segment_id, lost.locator.segment_id);
        assert_eq!(read_all(&st1, &sc, &fixed.copy), payload);
        let b = binding_of(&header(&st1, &fixed.copy));
        assert_ne!(
            b,
            Some(good.locator.segment_id.to_vec()),
            "never the source's binding"
        );
        assert!(
            b.is_none() || b == Some(fixed.copy.locator.segment_id.to_vec()),
            "its own segment's binding or none: {b:?}"
        );
    }
}

/// S6.29 (XO-approved design): the data-file read modes and write `DONTNEED` (`nv_stx_cp_014_xfs_store::data_io`).
/// Each store takes a 4096-byte threshold so `dontneed` and `direct` really run on these small records. The oracle of
/// every read is the bytes the test wrote; the store's stats only show which path ran.
mod data_io_modes {
    use super::*;
    use nv_stx_cp_014_xfs_store::data_io::{DataIo, ReadAdvice, ReadMode};

    const MIN: u64 = 4096;
    const MARK: u8 = 0xEE;

    fn io(read_mode: ReadMode, write_dontneed: bool) -> DataIo {
        DataIo {
            read_mode,
            write_dontneed,
            direct_min_bytes: MIN,
            write_direct: false,
            zero_ahead: true,
            read_advice: ReadAdvice::None,
            random_below_bytes: 0,
            read_prefetch_bytes: 0,
        }
    }

    /// S6.18 L2 `data_random_below_bytes`: with the gate at 1 MiB and the pool's advice `sequential`, the reader of a
    /// 3000-byte record is advised `RANDOM` and the reader of a record over 1 MiB keeps `SEQUENTIAL`, in `buffered`
    /// and `dontneed`; every read stays byte-exact. The oracle is the record each read named (its size is the test's).
    #[test]
    fn s618_small_records_are_read_random_and_large_ones_keep_the_pool_advice() {
        for mode in [ReadMode::Buffered, ReadMode::DontNeed] {
            let pool = pool_with(AllocationState::Active);
            let st = store_io(
                &pool,
                ALIGN,
                DataIo {
                    read_advice: ReadAdvice::Sequential,
                    random_below_bytes: 1 << 20,
                    ..io(mode, false)
                },
            );
            let sc = scope(&OWNER, rw());
            let d = OWNER.security_domain_id;
            let small = pattern(1, 3000);
            let big = pattern(2, (1 << 20) + 77);
            let rs = block_on(st.write_records(
                &sc,
                batch(&[
                    record(1, d, &small, &[profile_context()]),
                    record(2, d, &big, &[profile_context()]),
                ]),
            ))
            .unwrap();
            assert_eq!(read_all(&st, &sc, &rs[0]), small, "{mode:?}");
            let s = st.data_io_stats();
            let got = (s.random_readers, s.sequential_readers);
            assert_eq!(got, (1, 0), "{mode:?}: {s:?}");
            assert_eq!(read_all(&st, &sc, &rs[1]), big, "{mode:?}");
            // a ranged read of the large record is still the large record's reader
            check_range(&st, &sc, &rs[1], &big, 12_345, 100_000);
            let s = st.data_io_stats();
            let got = (s.random_readers, s.sequential_readers);
            assert_eq!(got, (1, 2), "{mode:?}: {s:?}");
            assert_eq!(s.fadvise_errors, 0, "{mode:?}: {s:?}");
        }
    }

    /// S6.27 read depth `data_read_prefetch_bytes`: every window read of a record longer than one window prefetches
    /// ahead of itself in `buffered` and `dontneed`, never in `direct`, never for a one-window record, never with the
    /// key at 0 or under `random` advice; every read stays byte-exact (prefetch is advice, the bytes are the read's).
    /// The oracle of each count is the number of window reads of the large record the test made.
    #[test]
    fn s627_window_reads_of_a_large_record_prefetch_ahead_and_stay_byte_exact() {
        for mode in ReadMode::ALL {
            for (prefetch, advice) in [
                (4u64 << 20, ReadAdvice::None),
                (0, ReadAdvice::None),
                (4 << 20, ReadAdvice::Random),
            ] {
                let pool = pool_with(AllocationState::Active);
                let st = store_io(
                    &pool,
                    ALIGN,
                    DataIo {
                        read_prefetch_bytes: prefetch,
                        read_advice: advice,
                        ..io(mode, false)
                    },
                );
                let sc = scope(&OWNER, rw());
                let d = OWNER.security_domain_id;
                let small = pattern(1, 3000);
                let big = pattern(2, (3 << 20) + 77);
                let rs = block_on(st.write_records(
                    &sc,
                    batch(&[
                        record(1, d, &small, &[profile_context()]),
                        record(2, d, &big, &[profile_context()]),
                    ]),
                ))
                .unwrap();
                let at = format!("{mode:?} prefetch {prefetch} {advice:?}");
                check_range(&st, &sc, &rs[0], &small, 0, 3000);
                // the large record's four windows in order, as a GET reads them, then one from its middle
                for w in 0..4u64 {
                    let n = (1u64 << 20).min(big.len() as u64 - (w << 20));
                    check_range(&st, &sc, &rs[1], &big, w << 20, n);
                }
                check_range(&st, &sc, &rs[1], &big, 12_345, 100_000);
                let s = st.data_io_stats();
                let on = prefetch > 0 && mode != ReadMode::Direct && advice != ReadAdvice::Random;
                assert_eq!(s.prefetches, if on { 5 } else { 0 }, "{at}: {s:?}");
                assert_eq!(s.fadvise_errors, 0, "{at}: {s:?}");
            }
        }
        assert_eq!(
            DataIo::default().read_prefetch_bytes,
            if cfg!(target_arch = "x86_64") {
                4 << 20
            } else {
                0
            }
        );
    }

    /// q121 `data_read_advice`: `sequential` (and S6.18 L2's `random`) advises each segment reader once at open in
    /// `buffered` and `dontneed` (whole, ranged and sealed reads alike), never in `direct`; `none` never advises. Every
    /// read stays byte-exact. The oracle of each count is the number of reads the test made (one reader per read).
    #[test]
    fn q121_sequential_advice_advises_every_page_cache_reader_once_and_none_never() {
        for advice in ReadAdvice::ALL {
            for mode in ReadMode::ALL {
                let pool = pool_with(AllocationState::Active);
                let st = store_io(
                    &pool,
                    ALIGN,
                    DataIo {
                        read_advice: advice,
                        ..io(mode, false)
                    },
                );
                let sc = scope(&OWNER, rw());
                let d = OWNER.security_domain_id;
                let small = pattern(1, 3000);
                let big = pattern(2, (1 << 20) + 77);
                let rs = block_on(st.write_records(
                    &sc,
                    batch(&[
                        record(1, d, &small, &[profile_context()]),
                        record(2, d, &big, &[profile_context()]),
                    ]),
                ))
                .unwrap();
                assert_eq!(read_all(&st, &sc, &rs[0]), small, "{advice:?} {mode:?}");
                assert_eq!(read_all(&st, &sc, &rs[1]), big, "{advice:?} {mode:?}");
                check_range(&st, &sc, &rs[1], &big, 12_345, 100_000);
                sealed(&st, &sc, &rs[1], &big);
                let s = st.data_io_stats();
                let page_cache = matches!(mode, ReadMode::Buffered | ReadMode::DontNeed);
                let want = |a| if advice == a && page_cache { 4 } else { 0 };
                assert_eq!(
                    s.sequential_readers,
                    want(ReadAdvice::Sequential),
                    "{advice:?} {mode:?}: {s:?}"
                );
                assert_eq!(
                    s.random_readers,
                    want(ReadAdvice::Random),
                    "{advice:?} {mode:?}: {s:?}"
                );
                assert_eq!(s.fadvise_errors, 0, "{advice:?} {mode:?}: {s:?}");
            }
        }
    }

    fn store_io(pool: &Pool, record_alignment: u32, data_io: DataIo) -> XfsStore {
        XfsStore::new(
            pool.root.try_clone().unwrap(),
            XfsStoreConfig {
                node: NodeId::from_bytes(NODE).unwrap(),
                pool_id: OWNER.pool_id,
                flush_profile: FlushProfile::DevelopmentUnqualified,
                qualification: Qualification::DevelopmentOnly,
                provider_digest: ArtifactDigest(DIGEST),
                record_alignment,
                check_block_size: CHECK_BLOCK,
                target_size_bytes: 1 << 30,
                first_segment_generation: 1,
            },
            Arc::new(Counter(AtomicU64::new(0))),
            Arc::new(RawCodes),
        )
        .with_data_io(data_io)
    }

    /// S6.28 P1 DIAGNOSTIC switch: with `zero_ahead` on (the default) a 64 KiB record's lane writes zeros past it; with
    /// it off the segment ends at the record (no zero bytes). The oracle is the filesystem: the segment file's length
    /// against the record's span end. Both records read back.
    #[test]
    fn s628_the_zero_ahead_switch_off_leaves_no_zeros_past_a_small_record() {
        for on in [true, false] {
            let pool = pool_with(AllocationState::Active);
            let st = store_io(
                &pool,
                4096,
                DataIo {
                    zero_ahead: on,
                    ..io(ReadMode::Buffered, false)
                },
            );
            let sc = scope(&OWNER, rw());
            let p = pattern(7, 64 << 10);
            let r = block_on(st.write_records(
                &sc,
                batch(&[record(
                    1,
                    OWNER.security_domain_id,
                    &p,
                    &[profile_context()],
                )]),
            ))
            .unwrap()
            .remove(0);
            st.quiesce_zero_ahead();
            let end = r.locator.offset + u64::from(r.locator.span_len);
            if on {
                assert!(pool_bytes(&pool) > end, "on: zeros ahead of the record");
            } else {
                assert_eq!(
                    pool_bytes(&pool),
                    end,
                    "off: the segment ends at the record"
                );
            }
            assert_eq!(read_all(&st, &sc, &r), p);
        }
    }

    /// A range read of `[s, s + n)`: the covering window (the relay slots' `read_window` path) equals the written
    /// bytes, and nothing past the window is written. Returns the caller's whole buffer.
    fn check_range(
        st: &XfsStore,
        sc: &StoreScope,
        r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
        p: &[u8],
        s: u64,
        n: u64,
    ) -> Vec<u8> {
        let (ws, we) = window_of(s, n, p.len() as u64);
        let mut buf = vec![0u8; (we - ws) as usize + 8192];
        let rec = block_on(st.read_record(sc, range_req(r, s, n), &mut buf)).unwrap();
        assert!(rec.blocks.is_some(), "[{s}, +{n}) is a window read");
        assert_eq!(rec.payload, &p[ws as usize..we as usize], "[{s}, +{n})");
        assert!(
            buf[(we - ws) as usize..].iter().all(|b| *b == 0),
            "[{s}, +{n})"
        );
        buf
    }

    fn sealed(
        st: &XfsStore,
        sc: &StoreScope,
        r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
        p: &[u8],
    ) {
        let mut buf = vec![0u8; p.len() + 4096];
        let rec = block_on(st.read_record_for_seal(sc, whole_req(r), &mut buf)).unwrap();
        assert_eq!(rec.payload, p);
    }

    /// Byte-exact GETs in all three modes: whole and ranged, an unaligned start, an unaligned tail at the end of a
    /// segment file (a stream segment holds no zero tail), reads below the threshold (they stay buffered: no counter
    /// moves), a multi-chunk whole read over 1 MiB, and the sealed whole read. In `buffered` and `dontneed` no direct
    /// descriptor is ever opened; in `direct` each reader opens one, lazily, on its first read over the threshold.
    #[test]
    fn every_read_mode_reads_byte_exact_and_only_direct_opens_a_direct_descriptor() {
        for mode in ReadMode::ALL {
            let pool = pool_with(AllocationState::Active);
            let st = store_io(&pool, ALIGN, io(mode, false));
            let sc = scope(&OWNER, rw());
            let tlvs = [profile_context()];
            let d = OWNER.security_domain_id;
            let small = pattern(1, 3000);
            let mid = pattern(2, 10_001);
            let big = pattern(3, (3 << 20) + 123);
            let rs = block_on(st.write_records(
                &sc,
                batch(&[
                    record(1, d, &small, &tlvs),
                    record(2, d, &mid, &tlvs),
                    record(3, d, &big, &tlvs),
                ]),
            ))
            .unwrap();
            let last = pattern(4, 9_999);
            let tail = block_on(st.write_records(&sc, stream_batch(&[record(4, d, &last, &tlvs)])))
                .unwrap()
                .remove(0);
            // harness: the stream record's span ends the segment file, so its tail read reaches the file's end
            let seg = pool.file(&segment_path(
                &OWNER.allocation_id,
                &tail.locator.segment_id,
            ));
            assert_eq!(
                std::fs::metadata(seg).unwrap().len(),
                tail.locator.offset + u64::from(tail.locator.span_len),
                "harness: the stream segment ends at its record"
            );

            // below the threshold: a 3000-byte whole read and a 1809-byte window ([9000, 10001) -> [8192, 10001))
            assert_eq!(read_all(&st, &sc, &rs[0]), small, "{mode:?}");
            check_range(&st, &sc, &rs[1], &mid, 9000, 1001);
            let below = st.data_io_stats();
            assert_eq!(
                (below.direct_opens, below.direct_reads, below.dontneed_reads),
                (0, 0, 0),
                "{mode:?}: below the threshold every mode reads buffered"
            );

            // over the threshold: 9 payload reads
            assert_eq!(read_all(&st, &sc, &rs[1]), mid, "{mode:?}");
            check_range(&st, &sc, &rs[1], &mid, 1, 5000);
            check_range(&st, &sc, &rs[1], &mid, 4097, 5904);
            assert_eq!(read_all(&st, &sc, &rs[2]), big, "{mode:?}");
            check_range(&st, &sc, &rs[2], &big, 12_345, 1_000_000);
            check_range(&st, &sc, &tail, &last, 1, 9_998);
            assert_eq!(read_all(&st, &sc, &tail), last, "{mode:?}");
            sealed(&st, &sc, &rs[1], &mid);
            sealed(&st, &sc, &rs[2], &big);

            let s = st.data_io_stats();
            assert_eq!(s.fadvise_errors, 0, "{mode:?}: {s:?}");
            match mode {
                ReadMode::Buffered => {
                    assert_eq!(
                        (s.direct_opens, s.direct_reads, s.dontneed_reads),
                        (0, 0, 0)
                    )
                }
                ReadMode::DontNeed => {
                    assert_eq!(
                        (s.direct_opens, s.direct_reads, s.dontneed_reads),
                        (0, 0, 9)
                    )
                }
                ReadMode::Direct => {
                    // one reader per GET, one lazily opened direct descriptor each
                    assert_eq!(
                        (s.direct_opens, s.direct_reads, s.dontneed_reads),
                        (9, 9, 0)
                    );
                    assert!(!s.direct_refused, "{s:?}");
                    assert_eq!(s.dio_align, 4096, "{s:?}");
                }
            }
        }
    }

    /// Tenancy (XO): with a 512-byte record alignment the middle record's aligned 4 KiB superset holds both
    /// neighbours' bytes (checked from the segment file). After direct reads of the middle record, whole, as windows
    /// (the relay slots' `read_window` path) and sealed, the caller's whole buffer, its unused capacity past the
    /// payload included, holds no neighbour byte, and the payload is the record's.
    #[test]
    fn a_direct_read_releases_only_its_own_bytes_never_a_neighbours() {
        let pool = pool_with(AllocationState::Active);
        let st = store_io(&pool, 512, io(ReadMode::Direct, false));
        let sc = scope(&OWNER, rw());
        let tlvs = [profile_context()];
        let d = OWNER.security_domain_id;
        let (n1, n2) = (vec![MARK; 3000], vec![MARK; 3000]);
        let mid: Vec<u8> = pattern(9, 10_000).iter().map(|b| b % 200).collect();
        assert!(!mid.contains(&MARK));
        let rs = block_on(st.write_records(
            &sc,
            batch(&[
                record(1, d, &n1, &tlvs),
                record(2, d, &mid, &tlvs),
                record(3, d, &n2, &tlvs),
            ]),
        ))
        .unwrap();
        let m = &rs[1];
        // harness, from the segment file: the superset of the middle payload holds marker bytes on both sides
        let start = m.locator.offset + prefix_len_on_disk(&pool, m);
        let (lo, hi) = (
            start & !4095,
            (start + mid.len() as u64).next_multiple_of(4096),
        );
        let file =
            std::fs::read(pool.file(&segment_path(&OWNER.allocation_id, &m.locator.segment_id)))
                .unwrap();
        assert!(
            file[lo as usize..start as usize].contains(&MARK),
            "harness: no neighbour bytes before"
        );
        let end = (start + mid.len() as u64) as usize;
        assert!(
            file[end..hi as usize].contains(&MARK),
            "harness: no neighbour bytes after"
        );

        let before = st.data_io_stats().direct_reads;
        let mut buf = vec![0u8; 64 << 10];
        let rec = block_on(st.read_record(&sc, whole_req(m), &mut buf)).unwrap();
        assert_eq!(rec.payload, &mid[..]);
        assert!(
            !buf.contains(&MARK),
            "a whole read released a neighbour's byte"
        );
        for (s, n) in [(0u64, 10_000u64), (1, 9_000), (100, 4000), (4097, 5903)] {
            let buf = check_range(&st, &sc, m, &mid, s, n);
            assert!(
                !buf.contains(&MARK),
                "window [{s}, +{n}) released a neighbour's byte"
            );
        }
        let mut buf = vec![0u8; 64 << 10];
        let rec = block_on(st.read_record_for_seal(&sc, whole_req(m), &mut buf)).unwrap();
        assert_eq!(rec.payload, &mid[..]);
        assert!(
            !buf.contains(&MARK),
            "a sealed read released a neighbour's byte"
        );
        let s = st.data_io_stats();
        assert_eq!(s.direct_reads, before + 6, "every read ran direct: {s:?}");
        // PRESERVE: the neighbours read back as their own bytes
        assert_eq!(read_all(&st, &sc, &rs[0]), n1);
        assert_eq!(read_all(&st, &sc, &rs[2]), n2);
    }

    /// Verify before release is unchanged in `direct` mode: a flipped stored byte fails every read whose window covers
    /// it (`PF_CHECKSUM_MISMATCH`), after the direct read itself succeeded; a window that misses it still reads.
    #[test]
    fn a_crc_mismatch_is_refused_in_direct_mode() {
        let pool = pool_with(AllocationState::Active);
        let st = store_io(&pool, ALIGN, io(ReadMode::Direct, false));
        let sc = scope(&OWNER, rw());
        let tlvs = [profile_context()];
        let p = pattern(5, 20_000);
        let r = block_on(st.write_records(
            &sc,
            batch(&[record(1, OWNER.security_domain_id, &p, &tlvs)]),
        ))
        .unwrap()
        .remove(0);
        flip_payload(&pool, &r, 5000);
        let mut buf = vec![0u8; 32 << 10];
        let e = block_on(st.read_record(&sc, whole_req(&r), &mut buf)).unwrap_err();
        assert_eq!(e.code(), pf::PF_CHECKSUM_MISMATCH);
        for (s, n) in [(4096u64, 4096u64), (0, 20_000), (4999, 2)] {
            let mut buf = vec![0u8; 32 << 10];
            let e = block_on(st.read_record(&sc, range_req(&r, s, n), &mut buf)).unwrap_err();
            assert_eq!(e.code(), pf::PF_CHECKSUM_MISMATCH, "[{s}, +{n})");
        }
        assert_eq!(
            st.data_io_stats().direct_reads,
            4,
            "the refused reads ran direct"
        );
        check_range(&st, &sc, &r, &p, 8192, 8192);
    }

    /// Fallback: a filesystem that refuses `O_DIRECT` (injected) latches the pool to buffered reads for its life; the
    /// read that met the refusal and every later one are byte-exact, never an error, and no direct descriptor stays.
    #[test]
    fn a_refused_direct_open_latches_the_pool_to_byte_exact_buffered_reads() {
        let pool = pool_with(AllocationState::Active);
        let st = store_io(&pool, ALIGN, io(ReadMode::Direct, false));
        let sc = scope(&OWNER, rw());
        let tlvs = [profile_context()];
        let d = OWNER.security_domain_id;
        let (mid, big) = (pattern(6, 10_001), pattern(7, (1 << 20) + 4097));
        let rs = block_on(st.write_records(
            &sc,
            batch(&[record(1, d, &mid, &tlvs), record(2, d, &big, &tlvs)]),
        ))
        .unwrap();
        st.refuse_direct_io_for_tests();
        assert_eq!(read_all(&st, &sc, &rs[0]), mid);
        let s = st.data_io_stats();
        assert!(s.direct_refused, "{s:?}");
        assert_eq!((s.direct_opens, s.direct_reads), (0, 0));
        // latched: later reads never try O_DIRECT again
        assert_eq!(read_all(&st, &sc, &rs[1]), big);
        check_range(&st, &sc, &rs[1], &big, 3, (1 << 20) - 8);
        sealed(&st, &sc, &rs[0], &mid);
        let s = st.data_io_stats();
        assert!(s.direct_refused);
        assert_eq!((s.direct_opens, s.direct_reads), (0, 0), "{s:?}");
    }

    /// `data_write_dontneed`: each batch is advised after its covering `fdatasync` returned OK, and its receipts still
    /// come only from that sync (a post-sync `sync_seq`); the records read back byte-exact. Off, nothing is advised.
    #[test]
    fn write_dontneed_advises_each_synced_batch_and_keeps_its_receipts() {
        for on in [true, false] {
            let pool = pool_with(AllocationState::Active);
            let st = store_io(&pool, ALIGN, io(ReadMode::Buffered, on));
            let sc = scope(&OWNER, rw());
            let tlvs = [profile_context()];
            let d = OWNER.security_domain_id;
            let (a, b, c) = (pattern(1, 9000), pattern(2, 70_000), pattern(3, 5));
            let first = block_on(st.write_records(
                &sc,
                batch(&[record(1, d, &a, &tlvs), record(2, d, &b, &tlvs)]),
            ))
            .unwrap();
            let second =
                block_on(st.write_records(&sc, batch(&[record(3, d, &c, &tlvs)]))).unwrap();
            for r in first.iter().chain(&second) {
                assert!(r.sync_seq >= 1, "a receipt only after its sync");
            }
            assert!(second[0].sync_seq > first[0].sync_seq);
            assert_eq!(read_all(&st, &sc, &first[0]), a);
            assert_eq!(read_all(&st, &sc, &first[1]), b);
            assert_eq!(read_all(&st, &sc, &second[0]), c);
            let s = st.data_io_stats();
            assert_eq!(s.write_dontneed_batches, if on { 2 } else { 0 }, "{s:?}");
            assert_eq!(s.fadvise_errors, 0, "{s:?}");
        }
    }

    /// S6.27 c): `data_write_direct`. The oracle is the filesystem's bytes of the same batch written buffered into a
    /// second pool with the same segment IDs, never the store's own view.
    mod direct_writes {
        use super::*;
        use nv_stx_cp_014_xfs_store::data_io::DataIoStats;
        use nv_stx_encoded_store::receipt::DurabilityReceipt;
        use nv_stx_encoded_store::store::WriteIo;

        /// The direct-write threshold of these tests.
        const DIRECT_MIN: u64 = 65_536;

        fn wio(write_direct: bool) -> DataIo {
            DataIo {
                read_mode: ReadMode::Buffered,
                write_dontneed: false,
                direct_min_bytes: DIRECT_MIN,
                write_direct,
                zero_ahead: true,
                read_advice: ReadAdvice::None,
                random_below_bytes: 0,
                read_prefetch_bytes: 0,
            }
        }

        /// Segment `seg`'s file from its start to `end`.
        fn file_to(pool: &Pool, seg: &[u8; 16], end: u64) -> Vec<u8> {
            let f = std::fs::read(pool.file(&segment_path(&OWNER.allocation_id, seg))).unwrap();
            f[..end as usize].to_vec()
        }

        /// The store wrote at least one record `O_DIRECT` and was never refused: a target dir that refuses `O_DIRECT`
        /// writes is a harness failure, never a pass.
        fn ran_direct(s: &DataIoStats) {
            assert!(
                !s.direct_write_refused && s.direct_writes > 0,
                "harness: no O_DIRECT write ran on the build's target dir: {s:?}"
            );
        }

        /// Writes `batches` into a fresh pool at `align` with `data_write_direct` = `on`; its store, scope, receipts.
        fn written(
            pool: &Pool,
            align: u32,
            on: bool,
            refuse_first: bool,
            batches: &[&[&[u8]]],
        ) -> (XfsStore, StoreScope, Vec<DurabilityReceipt>) {
            let st = store_io(pool, align, wio(on));
            if refuse_first {
                st.refuse_direct_writes_for_tests();
            }
            let sc = scope(&OWNER, rw());
            let tlvs = [profile_context()];
            let d = OWNER.security_domain_id;
            let mut out = Vec::new();
            let mut id = 0u64;
            for b in batches {
                let recs: Vec<_> = b
                    .iter()
                    .map(|p| {
                        id += 1;
                        record(id, d, p, &tlvs)
                    })
                    .collect();
                out.extend(block_on(st.write_records(&sc, batch(&recs))).unwrap());
            }
            (st, sc, out)
        }

        /// Both pools hold the same bytes: the same receipts, the segment files equal from their start to the last
        /// span's end (header, every span, padding and trailers), every record reading back and its CRC the joined
        /// payload's.
        fn same_on_disk(
            direct: (&Pool, &XfsStore, &StoreScope, &[DurabilityReceipt]),
            buffered: (&Pool, &[DurabilityReceipt]),
            payloads: &[&[u8]],
        ) {
            let (dp, dst, dsc, dr) = direct;
            let (bp, br) = buffered;
            assert_eq!(dr, br, "the same receipts");
            let seg = dr[0].locator.segment_id;
            assert!(
                dr.iter().all(|r| r.locator.segment_id == seg),
                "harness: one segment"
            );
            let end = dr
                .iter()
                .map(|r| r.locator.offset + u64::from(r.locator.span_len))
                .max()
                .unwrap();
            assert_eq!(
                file_to(dp, &seg, end),
                file_to(bp, &seg, end),
                "the segment files, byte for byte"
            );
            for (r, p) in dr.iter().zip(payloads) {
                assert_eq!(span_on_disk(dp, r), span_on_disk(bp, r));
                assert_eq!(&read_all(dst, dsc, r), p, "read back");
                assert_eq!(
                    r.payload_crc32c,
                    crc32c_table(0, p),
                    "the joined payload's CRC"
                );
            }
        }

        /// (a), (b): the same batches written with `data_write_direct` on and off put the same bytes on disk. At a
        /// 4096-byte record alignment (the bed pools' own, bed-pool-init) every record starts on a page and its span
        /// is a page multiple, so each record over the threshold went `O_DIRECT` (counted), and those below it stayed
        /// buffered. At a 512-byte alignment a large record placed after a small one starts inside a page: it is
        /// written buffered at its own offset (counted as unaligned), never moved or re-padded.
        #[test]
        fn s627c_direct_and_buffered_writes_put_the_same_bytes_on_disk() {
            let small = pattern(1, 3000);
            let big = pattern(2, 300_001);
            let huge = pattern(3, (3 << 20) + 5);
            let at_threshold = pattern(4, DIRECT_MIN as usize);
            let below = pattern(5, DIRECT_MIN as usize - 1);
            let batches: [&[&[u8]]; 2] = [&[&small, &big, &below], &[&huge, &at_threshold]];
            let payloads: [&[u8]; 5] = [&small, &big, &below, &huge, &at_threshold];

            let (dp, bp) = (
                pool_with(AllocationState::Active),
                pool_with(AllocationState::Active),
            );
            let (dst, dsc, dr) = written(&dp, 4096, true, false, &batches);
            let (bst, _, br) = written(&bp, 4096, false, false, &batches);
            same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &payloads);
            for r in &dr {
                assert_eq!(
                    r.locator.offset % 4096,
                    0,
                    "4096 alignment: every record starts on a page"
                );
                assert_eq!(r.locator.span_len % 4096, 0, "and spans whole pages");
            }
            let s = dst.data_io_stats();
            ran_direct(&s);
            assert_eq!(
                s.direct_writes, 3,
                "big, huge and the one at the threshold: {s:?}"
            );
            assert_eq!(s.direct_write_unaligned, 0, "{s:?}");
            assert_eq!(
                s.direct_write_opens, 1,
                "one lazy descriptor for the segment: {s:?}"
            );
            let off = bst.data_io_stats();
            assert_eq!(
                (off.direct_writes, off.direct_write_opens),
                (0, 0),
                "the key off writes nothing direct: {off:?}"
            );

            // 512-byte alignment: the small record's span ends inside a page, so `big` starts unaligned
            let (dp, bp) = (
                pool_with(AllocationState::Active),
                pool_with(AllocationState::Active),
            );
            let unaligned: [&[&[u8]]; 1] = [&[&small, &big]];
            let (dst, dsc, dr) = written(&dp, 512, true, false, &unaligned);
            let (_, _, br) = written(&bp, 512, false, false, &unaligned);
            assert_ne!(
                dr[1].locator.offset % 4096,
                0,
                "harness: the large record starts inside a page"
            );
            same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &[&small, &big]);
            let s = dst.data_io_stats();
            assert_eq!(
                (
                    s.direct_writes,
                    s.direct_write_unaligned,
                    s.direct_write_opens
                ),
                (0, 1, 0),
                "the unaligned large record went buffered and opened nothing: {s:?}"
            );
        }

        /// S6.27 C1 instrument: each record a lane writes is counted once, by the way it went (direct, or buffered
        /// below the threshold, with direct off, unaligned, or for another reason such as a latched pool), with its
        /// stored bytes on that side and its stored length in the size histogram. The oracle is the payload lengths
        /// this test chose, with one exactly on a bucket bound (`DIRECT_MIN` = 64 KiB) and one a byte below it.
        #[test]
        fn s627_c1_each_written_record_is_counted_by_its_way_and_its_size() {
            let small = pattern(21, 3000);
            let big = pattern(22, 300_001);
            let huge = pattern(23, (3 << 20) + 5);
            let at_threshold = pattern(24, DIRECT_MIN as usize);
            let below = pattern(25, DIRECT_MIN as usize - 1);
            let batches: [&[&[u8]]; 2] = [&[&small, &big, &below], &[&huge, &at_threshold]];
            let len = |p: &[&Vec<u8>]| p.iter().map(|b| b.len() as u64).sum::<u64>();
            let all = len(&[&small, &big, &below, &huge, &at_threshold]);
            // one record per bucket below 4 MiB: 3000, 65_535, 65_536, 300_001, 3 MiB + 5
            let hist = [1, 1, 1, 1, 1, 0, 0, 0];

            let (dp, bp) = (
                pool_with(AllocationState::Active),
                pool_with(AllocationState::Active),
            );
            let (dst, _, _) = written(&dp, 4096, true, false, &batches);
            let s = dst.data_io_stats();
            ran_direct(&s);
            assert_eq!(
                (
                    s.direct_writes,
                    s.buffered_below_min,
                    s.buffered_direct_off,
                    s.buffered_other,
                    s.direct_write_unaligned
                ),
                (3, 2, 0, 0, 0),
                "direct on: the two below 64 KiB went buffered for that reason: {s:?}"
            );
            assert_eq!(
                (s.direct_write_bytes, s.buffered_write_bytes),
                (len(&[&big, &huge, &at_threshold]), len(&[&small, &below])),
                "{s:?}"
            );
            assert_eq!(s.write_size_hist, hist, "{s:?}");

            let (bst, _, _) = written(&bp, 4096, false, false, &batches);
            let s = bst.data_io_stats();
            assert_eq!(
                (
                    s.buffered_direct_off,
                    s.buffered_below_min,
                    s.buffered_other
                ),
                (5, 0, 0),
                "direct off: every record is counted as off, whatever its size: {s:?}"
            );
            assert_eq!(
                (s.direct_write_bytes, s.buffered_write_bytes),
                (0, all),
                "{s:?}"
            );
            assert_eq!(s.write_size_hist, hist, "{s:?}");

            // a refused direct write latches the pool: that record and every later large one are "other"
            let rp = pool_with(AllocationState::Active);
            let (rst, _, _) = written(&rp, 4096, true, true, &batches);
            let s = rst.data_io_stats();
            assert!(s.direct_write_refused, "{s:?}");
            assert_eq!(
                (s.direct_writes, s.buffered_below_min, s.buffered_other),
                (0, 2, 3),
                "{s:?}"
            );
            assert_eq!(s.buffered_write_bytes, all, "{s:?}");

            // 512-byte alignment: the large record after the small one is unaligned, counted there and not as other
            let up = pool_with(AllocationState::Active);
            let unaligned: [&[&[u8]]; 1] = [&[&small, &big]];
            let (ust, _, _) = written(&up, 512, true, false, &unaligned);
            let s = ust.data_io_stats();
            assert_eq!(
                (
                    s.direct_write_unaligned,
                    s.buffered_below_min,
                    s.buffered_other,
                    s.buffered_write_bytes
                ),
                (1, 1, 0, len(&[&small, &big])),
                "{s:?}"
            );
        }

        /// (c): a direct write the filesystem refuses (injected `EINVAL`) latches the pool to buffered writes with one
        /// WARN; the record that met the refusal is written buffered over the same span, and so is every later large
        /// record. The bytes on disk are the buffered pool's.
        #[test]
        fn s627c_a_refused_direct_write_latches_the_pool_and_writes_that_record_buffered() {
            let (a, b, c) = (
                pattern(6, 200_000),
                pattern(7, 70_000),
                pattern(8, (1 << 20) + 3),
            );
            let batches: [&[&[u8]]; 2] = [&[&a, &b], &[&c]];
            let (dp, bp) = (
                pool_with(AllocationState::Active),
                pool_with(AllocationState::Active),
            );
            let (dst, dsc, dr) = written(&dp, 4096, true, true, &batches);
            let (_, _, br) = written(&bp, 4096, false, false, &batches);
            same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &[&a, &b, &c]);
            let s = dst.data_io_stats();
            assert!(s.direct_write_refused, "{s:?}");
            assert_eq!(s.direct_write_refusal_warns, 1, "one WARN: {s:?}");
            assert_eq!(
                s.direct_writes, 0,
                "latched before the first direct write: {s:?}"
            );
            assert_eq!(
                s.direct_write_opens, 1,
                "the descriptor opened; its write was refused: {s:?}"
            );
            assert!(
                !s.direct_refused,
                "the read side keeps its own latch: {s:?}"
            );
        }

        /// (d), the coherence rule: a large record written `O_DIRECT` and small records written buffered right before
        /// and after it, in one batch and in the next. The direct span starts and ends on a page, so its neighbours
        /// start where it ends, on the next page; buffered reads after the direct write return all of them
        /// byte-exact, and so do direct reads.
        #[test]
        fn s627c_buffered_neighbours_of_a_direct_record_read_back_byte_exact() {
            let (before, big, after, next) = (
                pattern(9, 1000),
                pattern(10, 500_000),
                pattern(11, 100),
                pattern(12, 5000),
            );
            let batches: [&[&[u8]]; 2] = [&[&before, &big, &after], &[&next]];
            let pool = pool_with(AllocationState::Active);
            let (st, sc, rs) = written(&pool, 4096, true, false, &batches);
            ran_direct(&st.data_io_stats());
            assert_eq!(st.data_io_stats().direct_writes, 1);
            let (b, d, a) = (&rs[0], &rs[1], &rs[2]);
            let d_end = d.locator.offset + u64::from(d.locator.span_len);
            assert_eq!(
                d.locator.offset % 4096,
                0,
                "the direct span starts on a page"
            );
            assert_eq!(d_end % 4096, 0, "and ends on one");
            assert_eq!(
                b.locator.offset + u64::from(b.locator.span_len),
                d.locator.offset
            );
            assert_eq!(
                a.locator.offset, d_end,
                "the next record starts on the next page"
            );
            for (r, p) in rs.iter().zip([&before, &big, &after, &next]) {
                assert_eq!(
                    &read_all(&st, &sc, r),
                    p,
                    "buffered read after the direct write"
                );
            }
            // the bytes from the filesystem itself (a plain buffered read of the file)
            let file = std::fs::read(
                pool.file(&segment_path(&OWNER.allocation_id, &d.locator.segment_id)),
            )
            .unwrap();
            for r in &rs {
                let span = &file[r.locator.offset as usize..][..r.locator.span_len as usize];
                assert_eq!(span, span_on_disk(&pool, r).as_slice());
            }
            // and through a direct reader
            let rd = store_io(&pool, 4096, io(ReadMode::Direct, false));
            for (r, p) in rs.iter().zip([&before, &big, &after, &next]) {
                assert_eq!(&read_all(&rd, &sc, r), p, "direct read");
            }
        }

        /// S6.29 q121: [`written`] with a write hint per batch.
        fn hinted(
            pool: &Pool,
            align: u32,
            on: bool,
            refuse_first: bool,
            batches: &[(WriteIo, &[&[u8]])],
        ) -> (XfsStore, StoreScope, Vec<DurabilityReceipt>) {
            let st = store_io(pool, align, wio(on));
            if refuse_first {
                st.refuse_direct_writes_for_tests();
            }
            let sc = scope(&OWNER, rw());
            let tlvs = [profile_context()];
            let d = OWNER.security_domain_id;
            let mut out = Vec::new();
            let mut id = 0u64;
            for (hint, b) in batches {
                let recs: Vec<_> = b
                    .iter()
                    .map(|p| {
                        id += 1;
                        record(id, d, p, &tlvs)
                    })
                    .collect();
                let wb = WriteBatch {
                    io: *hint,
                    ..batch(&recs)
                };
                out.extend(block_on(st.write_records(&sc, wb)).unwrap());
            }
            (st, sc, out)
        }

        /// S6.29 q121, the PUT size gate's per-batch hint (SEAM-04 owner's conditions 1 and 2). ALLOW: on a pool whose
        /// `data_write_direct` is off, a `Direct` batch writes its large records `O_DIRECT`; on a pool whose key is on,
        /// a `Buffered` batch writes them buffered; `Pool` follows the key. Batches of different hints alternate on
        /// one lane and each is written under its own hint only: the direct count is exactly the large records of
        /// the batches that resolve to direct. The bytes on disk are the buffered pool's every time: the hint changes
        /// how the bytes reach the file, never which bytes or where.
        #[test]
        fn s629_a_batch_hint_overrides_the_pool_key_for_its_own_records_only() {
            let (a, b, c, e) = (
                pattern(13, 200_000),
                pattern(14, (1 << 20) + 7),
                pattern(15, 90_000),
                pattern(16, 300_000),
            );
            let payloads: [&[u8]; 5] = [&a, &b, &c, &e, &a];
            let reference: [(WriteIo, &[&[u8]]); 4] = [
                (WriteIo::Pool, &[&a, &b]),
                (WriteIo::Pool, &[&c]),
                (WriteIo::Pool, &[&e]),
                (WriteIo::Pool, &[&a]),
            ];
            // (key, the hints of the four batches, the records that must go direct)
            let cases: [(bool, [WriteIo; 4], u64); 2] = [
                (
                    false,
                    [
                        WriteIo::Direct,
                        WriteIo::Pool,
                        WriteIo::Direct,
                        WriteIo::Buffered,
                    ],
                    3,
                ),
                (
                    true,
                    [
                        WriteIo::Buffered,
                        WriteIo::Pool,
                        WriteIo::Buffered,
                        WriteIo::Direct,
                    ],
                    2,
                ),
            ];
            for (on, hints, direct) in cases {
                let mut batches = reference;
                for (bt, h) in batches.iter_mut().zip(hints) {
                    bt.0 = h;
                }
                let (dp, bp) = (
                    pool_with(AllocationState::Active),
                    pool_with(AllocationState::Active),
                );
                let (dst, dsc, dr) = hinted(&dp, 4096, on, false, &batches);
                let (_, _, br) = hinted(&bp, 4096, false, false, &reference);
                same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &payloads);
                let s = dst.data_io_stats();
                ran_direct(&s);
                assert_eq!(
                    (s.direct_writes, s.direct_write_unaligned),
                    (direct, 0),
                    "key {on}, hints {hints:?}: each batch under its own hint only: {s:?}"
                );
            }
        }

        /// S6.29 q121, DENY (SEAM-04 owner's condition 4): a `Direct` hint never forces `O_DIRECT` onto a record the
        /// pool would not write that way. A record below `data_direct_min_bytes`, and a large record whose span starts
        /// inside a page (512-byte alignment, after a small record), are written buffered at their own offsets (the
        /// unaligned one counted), with the key off and on; the bytes are the buffered pool's.
        #[test]
        fn s629_a_direct_hint_writes_a_small_or_unaligned_record_buffered() {
            let (small, below, big) = (
                pattern(17, 3000),
                pattern(18, DIRECT_MIN as usize - 1),
                pattern(19, 300_001),
            );
            for on in [false, true] {
                // below the threshold, at a 4096-byte alignment
                let (dp, bp) = (
                    pool_with(AllocationState::Active),
                    pool_with(AllocationState::Active),
                );
                let batches: [(WriteIo, &[&[u8]]); 1] = [(WriteIo::Direct, &[&small, &below])];
                let reference: [(WriteIo, &[&[u8]]); 1] = [(WriteIo::Pool, &[&small, &below])];
                let (dst, dsc, dr) = hinted(&dp, 4096, on, false, &batches);
                let (_, _, br) = hinted(&bp, 4096, false, false, &reference);
                same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &[&small, &below]);
                let s = dst.data_io_stats();
                assert_eq!(
                    (
                        s.direct_writes,
                        s.direct_write_unaligned,
                        s.direct_write_opens
                    ),
                    (0, 0, 0),
                    "key {on}: below the threshold stays buffered: {s:?}"
                );
                // a large record starting inside a page, at a 512-byte alignment
                let (dp, bp) = (
                    pool_with(AllocationState::Active),
                    pool_with(AllocationState::Active),
                );
                let batches: [(WriteIo, &[&[u8]]); 1] = [(WriteIo::Direct, &[&small, &big])];
                let reference: [(WriteIo, &[&[u8]]); 1] = [(WriteIo::Pool, &[&small, &big])];
                let (dst, dsc, dr) = hinted(&dp, 512, on, false, &batches);
                let (_, _, br) = hinted(&bp, 512, false, false, &reference);
                assert_ne!(
                    dr[1].locator.offset % 4096,
                    0,
                    "harness: the large record starts inside a page"
                );
                same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &[&small, &big]);
                let s = dst.data_io_stats();
                assert_eq!(
                    (
                        s.direct_writes,
                        s.direct_write_unaligned,
                        s.direct_write_opens
                    ),
                    (0, 1, 0),
                    "key {on}: the unaligned record went buffered and opened nothing: {s:?}"
                );
            }
        }

        /// S6.29 q121 (SEAM-04 owner's condition 1): `Direct` batches on a pool latched to buffered writes are written
        /// buffered under the pool's one WARN; none fails and none retries `O_DIRECT`. The key is off, so only the
        /// hint led to the refused direct write.
        #[test]
        fn s629_a_direct_hint_on_a_latched_pool_writes_buffered_and_never_fails() {
            let (a, c) = (pattern(20, 200_000), pattern(21, (1 << 20) + 3));
            let batches: [(WriteIo, &[&[u8]]); 3] = [
                (WriteIo::Direct, &[&a]),
                (WriteIo::Direct, &[&c]),
                (WriteIo::Direct, &[&a]),
            ];
            let reference: [(WriteIo, &[&[u8]]); 3] = [
                (WriteIo::Pool, &[&a]),
                (WriteIo::Pool, &[&c]),
                (WriteIo::Pool, &[&a]),
            ];
            let (dp, bp) = (
                pool_with(AllocationState::Active),
                pool_with(AllocationState::Active),
            );
            let (dst, dsc, dr) = hinted(&dp, 4096, false, true, &batches);
            let (_, _, br) = hinted(&bp, 4096, false, false, &reference);
            same_on_disk((&dp, &dst, &dsc, &dr), (&bp, &br), &[&a, &c, &a]);
            let s = dst.data_io_stats();
            assert!(s.direct_write_refused, "{s:?}");
            assert_eq!(s.direct_write_refusal_warns, 1, "one WARN: {s:?}");
            assert_eq!(
                (s.direct_writes, s.direct_write_opens),
                (0, 1),
                "latched at the first direct write, never retried: {s:?}"
            );
        }
    }
}

/// The bytes of `r`'s whole span (prefix, payload, padding, trailer) in its segment file, read from the filesystem.
fn span_on_disk(pool: &Pool, r: &nv_stx_encoded_store::receipt::DurabilityReceipt) -> Vec<u8> {
    let path = pool.file(&segment_path(&OWNER.allocation_id, &r.locator.segment_id));
    let mut f = std::fs::File::open(path).unwrap();
    let mut b = vec![0u8; r.locator.span_len as usize];
    f.seek(SeekFrom::Start(r.locator.offset)).unwrap();
    f.read_exact(&mut b).unwrap();
    b
}

/// S6.27 (the PUT copy-cut, item b): a record written from its parts (`write_records_gathered`: one `pwritev` over
/// prefix, the parts as they are, padding and trailer) is the record written from the joined payload. Two fresh pools
/// with the same segment IDs take the same batch, one through `write_records` (joined), one through
/// `write_records_gathered` (parts cut off check-block boundaries, a one-byte part, an empty part, a record of one
/// part, and a record of more parts than one `pwritev` call takes); the receipts are equal, every span is equal byte for byte in the segment files, and the gathered records read
/// back as the joined bytes. The oracle is the filesystem's bytes of the joined write, not the store's own view.
#[test]
fn s627_a_gathered_record_is_the_joined_record_on_disk() {
    use nv_stx_encoded_store::store::{GatherBatch, GatherWrite};
    let tlvs = [profile_context()];
    let (p0, p1, p2) = (pattern(5, 200_003), pattern(6, 61_440), pattern(7, 9000));
    let parts0: Vec<&[u8]> = vec![
        &p0[..61_441],
        &p0[61_441..61_442],
        &p0[61_442..61_442],
        &p0[61_442..130_001],
        &p0[130_001..],
    ];
    let parts1: Vec<&[u8]> = vec![&p1[..]];
    let parts2: Vec<&[u8]> = vec![&p2[..1], &p2[1..4097], &p2[4097..]];
    // more parts than one pwritev call takes (GATHER_IOV = 128): the gather loop resumes across calls
    let p3 = pattern(8, 300 * 1000 + 7);
    let parts3: Vec<&[u8]> = p3.chunks(1000).collect();
    assert!(parts3.len() > 128);
    let flat_pool = pool_with(AllocationState::Active);
    let gather_pool = pool_with(AllocationState::Active);
    let (flat_st, gather_st) = (store(&flat_pool), store(&gather_pool));
    let sc = scope(&OWNER, rw());
    let recs = [
        record(0, OWNER.security_domain_id, &p0, &tlvs),
        record(1, OWNER.security_domain_id, &p1, &tlvs),
        record(2, OWNER.security_domain_id, &p2, &tlvs),
        record(3, OWNER.security_domain_id, &p3, &tlvs),
    ];
    let flat = block_on(flat_st.write_records(&sc, batch(&recs))).unwrap();
    let gathered: Vec<GatherWrite<'_>> = recs
        .iter()
        .zip([&parts0, &parts1, &parts2, &parts3])
        .map(|(r, parts)| GatherWrite {
            record_id: r.record_id,
            kind: r.kind,
            security_domain: r.security_domain,
            representation: r.representation,
            logical_length: r.logical_length,
            parts: parts.as_slice(),
            tlvs: r.tlvs,
            staging_lease: r.staging_lease,
        })
        .collect();
    let got = block_on(gather_st.write_records_gathered(
        &sc,
        GatherBatch {
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records: &gathered,
            stream: None,
            io: nv_stx_encoded_store::store::WriteIo::Pool,
        },
    ))
    .unwrap();
    assert_eq!(got, flat, "the same receipts");
    assert_eq!(got.len(), 4);
    for ((f, g), p) in flat.iter().zip(&got).zip([&p0, &p1, &p2, &p3]) {
        assert_eq!(
            span_on_disk(&gather_pool, g),
            span_on_disk(&flat_pool, f),
            "the same span bytes on disk"
        );
        assert_eq!(
            &read_all(&gather_st, &sc, g),
            p,
            "read back as the joined bytes"
        );
        assert_eq!(
            g.payload_crc32c,
            crc32c_table(0, p),
            "the CRC of the joined bytes"
        );
    }
    assert_eq!(segments(&gather_pool), 1);
}

/// S4.3 (WP-D3-03 task 2; SEAM-04 §3.18 relocation, INV-PF-19, INV-PF-21, INV-PF-08). Three records share one segment.
/// - DENY, nothing written (the pool's segment files are the oracle): a scope without RELOCATE; an empty plan; a
///   duplicated record; a locator naming another generation; another allocation's scope.
/// - ALLOW: records 1 and 2 relocated under RELOCATE|READ|WRITE answer, in plan order, a receipt each for a copy in a
///   NEW segment with the same record ID, domain, representation, logical length and non-physical TLVs, whose bytes
///   read back equal the source's; the source is untouched and still reads.
/// - DENY: a source record that does not verify (one payload byte flipped on disk) is refused before any write.
#[test]
fn relocation_copies_verified_records_into_a_new_segment_keeping_their_identity() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let mv = scope(&OWNER, rw().union(StoreOps::RELOCATE));
    let tlvs = [profile_context()];
    let (a, b, c) = (pattern(51, 70_000), pattern(52, 9_000), pattern(53, 20_000));
    let w = [
        record(1, OWNER.security_domain_id, &a, &tlvs),
        record(2, OWNER.security_domain_id, &b, &tlvs),
        record(3, OWNER.security_domain_id, &c, &tlvs),
    ];
    let receipts = block_on(st.write_records(&sc, batch(&w))).unwrap();
    assert_eq!(segments(&pool), 1);
    let source = SegmentRef::of(&receipts[0]);
    let entry = |r: &nv_stx_encoded_store::receipt::DurabilityReceipt| RelocateRecord {
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
    };
    let plan = |records: Vec<RelocateRecord>| RelocationPlan {
        source,
        records,
        media: MediaClass::Nvme,
    };

    let refused = |scope: &StoreScope, p: &RelocationPlan| {
        let e = block_on(st.relocate(scope, p)).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
        assert_eq!(segments(&pool), 1, "nothing written");
    };
    let both = plan(vec![entry(&receipts[0]), entry(&receipts[1])]);
    refused(&sc, &both);
    refused(&mv, &plan(Vec::new()));
    refused(&mv, &plan(vec![entry(&receipts[0]), entry(&receipts[0])]));
    let mut stale = entry(&receipts[1]);
    stale.locator.segment_generation += 1;
    refused(&mv, &plan(vec![entry(&receipts[0]), stale]));
    let mut other = mv.clone();
    other.allocation = AllocationId::from_bytes([0x5E; 16]).unwrap();
    refused(&other, &both);

    let moved = block_on(st.relocate(&mv, &both)).unwrap();
    assert_eq!(segments(&pool), 2, "the copies are in a new segment");
    assert_eq!(moved.len(), 2);
    for (m, (src, body)) in moved.iter().zip([(&receipts[0], &a), (&receipts[1], &b)]) {
        assert_eq!(m.record_id, src.record_id);
        assert_eq!(m.from, src.locator);
        assert_eq!(m.copy.record_id, src.record_id);
        assert_ne!(m.copy.locator.segment_id, source.segment_id);
        assert_eq!(m.copy.security_domain, src.security_domain);
        assert_eq!(m.copy.representation, src.representation);
        assert_eq!(m.copy.logical_length, src.logical_length);
        assert_eq!(m.copy.payload_crc32c, src.payload_crc32c);
        assert_eq!(&read_all(&st, &sc, &m.copy), body);
        // the source is untouched until the kernel reclaims it
        assert_eq!(&read_all(&st, &sc, src), body);
        let header = |r: &nv_stx_encoded_store::receipt::DurabilityReceipt| {
            let mut buf = vec![0u8; r.stored_length as usize];
            let req = ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            };
            block_on(st.read_record(&sc, req, &mut buf)).unwrap().header
        };
        let (old, new) = (header(src), header(&m.copy));
        assert_eq!(
            (old.kind, old.staging_lease_id, old.tlvs.clone()),
            (new.kind, new.staging_lease_id, new.tlvs.clone()),
            "only physical fields change"
        );
    }

    flip_payload(&pool, &receipts[2], 7);
    let e = block_on(st.relocate(&mv, &plan(vec![entry(&receipts[2])]))).unwrap_err();
    assert_eq!(code(&e), pf::PF_CHECKSUM_MISMATCH);
    assert_eq!(
        segments(&pool),
        2,
        "a source that does not verify is never copied"
    );
}

/// OD-PF-16: a store whose segments hold `target` bytes.
fn store_target(pool: &Pool, target: u64) -> XfsStore {
    XfsStore::new(
        pool.root.try_clone().unwrap(),
        XfsStoreConfig {
            node: NodeId::from_bytes(NODE).unwrap(),
            pool_id: OWNER.pool_id,
            flush_profile: FlushProfile::DevelopmentUnqualified,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest(DIGEST),
            record_alignment: ALIGN,
            check_block_size: CHECK_BLOCK,
            target_size_bytes: target,
            first_segment_generation: 1,
        },
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(RawCodes),
    )
}

/// OD-PF-16: the record IDs a sealed segment's seal names, decoded from the file with the format crate alone (the
/// oracle is independent of the lane that wrote the seal): the seal block ends the file, the seal index record sits
/// where it says and is a verified kind-5 record, and `verify_seal` accepts header, block and index together.
fn sealed_records(pool: &Pool, segment: &[u8; 16]) -> Vec<[u8; 16]> {
    use nv_stx_format::record::{TRAILER_LEN, verify_payload, verify_trailer};
    use nv_stx_format::segment::{
        decode_seal_block, decode_seal_index, decode_segment_header, verify_seal,
    };
    let bytes = std::fs::read(pool.file(&segment_path(&OWNER.allocation_id, segment))).unwrap();
    let len = bytes.len();
    let h = decode_segment_header(&bytes[..4096], DecodeOptions::default()).unwrap();
    let b = decode_seal_block(&bytes[len - 4096..]).expect("the file ends with a seal block");
    let at = b.seal_index_offset as usize;
    let rec = &bytes[at..at + b.seal_index_span as usize];
    let d = decode_record_prefix(rec, &RawCodes, DecodeOptions::default()).unwrap();
    assert_eq!(d.header.kind, RecordKind::SegmentSealIndex);
    let t: &[u8; TRAILER_LEN] = rec[rec.len() - TRAILER_LEN..].try_into().unwrap();
    let tr = verify_trailer(&d.header, d.prefix_crc, t).unwrap();
    let payload = &rec[d.prefix_len..d.prefix_len + d.header.stored_length as usize];
    verify_payload(&d, &tr, payload).unwrap();
    let sha = |x: &[u8]| -> [u8; 32] {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, x)
            .as_ref()
            .try_into()
            .unwrap()
    };
    let ix = decode_seal_index(payload, &sha).unwrap();
    verify_seal(&h, &b, &ix, len as u64).unwrap();
    ix.entries.iter().map(|e| e.record_id).collect()
}

/// S4.3 (1), OD-PF-16 (SEAM-04 §3.7): a lane that fills seals and the store keeps accepting writes. ALLOW: the third
/// record does not fit the first segment, so it lands on a second one; the sealer seals the full one (not the open
/// one), whose seal names exactly its two records and ends the file; both still read back, the reclaim scan reads it
/// clean with the same records, and later writes keep landing.
#[test]
fn s43_a_full_lane_seals_and_writes_go_on() {
    let pool = pool_with(AllocationState::Active);
    // a 16 KiB record spans 20 KiB at a 4 KiB alignment: the header block and two records fill 45,056 bytes
    let st = store_target(&pool, 4096 + 2 * 20_480);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let ps: Vec<Vec<u8>> = (0..4).map(|i| pattern(40 + i, 16_384)).collect();
    let mut rs = Vec::new();
    for (i, p) in ps.iter().take(3).enumerate() {
        let recs = [record(400 + i as u64, OWNER.security_domain_id, p, &tlvs)];
        rs.push(
            block_on(st.write_records(&sc, batch(&recs)))
                .unwrap()
                .remove(0),
        );
    }
    let full = rs[0].locator.segment_id;
    assert_eq!(rs[1].locator.segment_id, full);
    assert_ne!(
        rs[2].locator.segment_id, full,
        "the third record rolled over"
    );
    assert_eq!(
        st.seal_lanes_blocking(SEAL_IDLE).unwrap(),
        1,
        "only the rolled lane"
    );
    assert_eq!(
        sealed_records(&pool, &full),
        vec![*rs[0].record_id.as_bytes(), *rs[1].record_id.as_bytes()]
    );
    for (r, p) in rs.iter().zip(&ps) {
        assert_eq!(&read_all(&st, &sc, r), p);
    }
    let scan = nv_stx_cp_014_xfs_store::lane::scan_segment(
        pool.fd(),
        &OWNER.allocation_id,
        &full,
        &RawCodes,
    )
    .unwrap();
    assert!(scan.clean, "a sealed segment ends cleanly at its seal");
    assert_eq!(scan.records.len(), 2);
    // the store keeps accepting writes
    let recs = [record(403, OWNER.security_domain_id, &ps[3], &tlvs)];
    let r = block_on(st.write_records(&sc, batch(&recs)))
        .unwrap()
        .remove(0);
    assert_eq!(r.locator.segment_id, rs[2].locator.segment_id);
    assert_eq!(&read_all(&st, &sc, &r), &ps[3]);
    assert_eq!(
        st.seal_lanes_blocking(SEAL_IDLE).unwrap(),
        0,
        "nothing else to seal"
    );
}

/// OD-PF-16: an idle lane is sealed and the next write opens a fresh segment. ALLOW: with an idle bound of zero the
/// open lane is sealed (its record still reads back) and the next write lands on a new segment. DENY: a CRC-valid seal
/// block naming another segment is not accepted, so the reclaim scan is not clean and never frees it.
#[test]
fn s43_an_idle_lane_seals_and_a_damaged_seal_is_never_clean() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let (p0, p1) = (pattern(50, 9000), pattern(51, 9000));
    let r0 = block_on(st.write_records(
        &sc,
        batch(&[record(500, OWNER.security_domain_id, &p0, &tlvs)]),
    ))
    .unwrap()
    .remove(0);
    assert_eq!(
        st.seal_lanes_blocking(std::time::Duration::ZERO).unwrap(),
        1
    );
    let seg = r0.locator.segment_id;
    assert_eq!(sealed_records(&pool, &seg), vec![*r0.record_id.as_bytes()]);
    assert_eq!(&read_all(&st, &sc, &r0), &p0);
    let r1 = block_on(st.write_records(
        &sc,
        batch(&[record(501, OWNER.security_domain_id, &p1, &tlvs)]),
    ))
    .unwrap()
    .remove(0);
    assert_ne!(
        r1.locator.segment_id, seg,
        "a sealed segment takes no record"
    );
    assert_eq!(&read_all(&st, &sc, &r1), &p1);
    // DENY: a CRC-valid seal block naming another segment (written so by a sealing writer: unsupported, §3.7)
    let path = pool.file(&segment_path(&OWNER.allocation_id, &seg));
    let bytes = std::fs::read(&path).unwrap();
    let mut b = nv_stx_format::segment::decode_seal_block(&bytes[bytes.len() - 4096..]).unwrap();
    b.segment_id = [0xEE; 16];
    let image = nv_stx_format::segment::encode_seal_block(&b).unwrap();
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.seek(SeekFrom::Start(bytes.len() as u64 - 4096)).unwrap();
    f.write_all(&image).unwrap();
    drop(f);
    let scan = nv_stx_cp_014_xfs_store::lane::scan_segment(
        pool.fd(),
        &OWNER.allocation_id,
        &seg,
        &RawCodes,
    )
    .unwrap();
    assert!(
        !scan.clean,
        "a damaged seal is unsupported, never a clean end"
    );
    assert!(matches!(
        nv_stx_cp_014_xfs_store::lane::sealed_tail(
            std::fs::File::open(&path).unwrap().as_fd(),
            &scan.header,
            bytes.len() as u64,
            &RawCodes
        )
        .unwrap(),
        nv_stx_cp_014_xfs_store::lane::SealedTail::Unsupported(_)
    ));
}

/// S4.12b C0 (SEAM-04 §3.12; the SEAM-04 owner's format-advance ruling, 15 November 2026): every CP-014 path that
/// decodes a record reads a kind-3 parity record with its `EC_FRAGMENT` and `EC_ESCROW` beside a kind-1 one.
#[cfg(feature = "ec-provisional")]
mod s412b_c0_kind3 {
    use super::*;
    use nv_stx_format::ec_fragment::{EcFragment, EscrowEntry, encode_escrow};
    use nv_stx_format::record::{
        TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_EC_ESCROW, TLV_EC_FRAGMENT, TLV_IN_AAD, TLV_KEY_CONTEXT,
        TLV_PROFILE_CONTEXT, TLV_WRAPPED_DEK,
    };
    use nv_stx_format::stripe::{
        CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
    };

    const FRAG: usize = 16_384;

    /// A parity record's TLVs: its PROFILE_CONTEXT, fragment 4 of a 4+2 stripe, and the escrow of four sealed members.
    fn parity_tlvs(index: u8) -> Vec<Tlv> {
        let t = |typ, flags, value| Tlv { typ, flags, value };
        let members: Vec<EscrowEntry> = (1..=4u8)
            .map(|tag| {
                // §3.9 shapes: PROFILE_CONTEXT trust_class 1, reserved zero; AEAD_PARAMS reserved zero
                let mut pc = vec![tag; 40];
                pc[24..32].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
                let mut aead = vec![tag; 32];
                aead[28..].fill(0);
                EscrowEntry {
                    record_id: [tag; 16],
                    encryption_code: 0x0202,
                    encryption_version: 1,
                    tlvs: vec![
                        t(TLV_PROFILE_CONTEXT, TLV_CRITICAL | TLV_IN_AAD, pc),
                        t(TLV_KEY_CONTEXT, TLV_CRITICAL | TLV_IN_AAD, vec![tag; 40]),
                        t(TLV_AEAD_PARAMS, TLV_CRITICAL, aead),
                        t(TLV_WRAPPED_DEK, TLV_CRITICAL, vec![tag; 76]),
                    ],
                }
            })
            .collect();
        let frag = EcFragment {
            stripe_id: [0x5A; 16],
            coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            coding_matrix_version: CODING_MATRIX_VERSION_1,
            k: 4,
            m: 2,
            fragment_index: index,
            stripe_data_length: (4 * FRAG - 100) as u64,
            fragment_length: FRAG as u64,
            stripe_generation: 1,
            topology_generation: 1,
        };
        vec![
            profile_context(),
            t(TLV_EC_FRAGMENT, TLV_CRITICAL, frag.encode().unwrap()),
            t(
                TLV_EC_ESCROW,
                TLV_CRITICAL,
                encode_escrow(&members).unwrap(),
            ),
        ]
    }

    fn header_of(
        st: &XfsStore,
        sc: &StoreScope,
        r: &nv_stx_encoded_store::receipt::DurabilityReceipt,
    ) -> nv_stx_format::record::RecordHeaderV1 {
        let mut buf = vec![0u8; r.stored_length as usize];
        let req = ReadRequest {
            record_id: r.record_id,
            security_domain: r.security_domain,
            locator: r.locator,
            range: None,
        };
        block_on(st.read_record(sc, req, &mut buf)).unwrap().header
    }

    /// ALLOW, in one segment holding a data record and a parity record (the oracle for seal and scan is the format
    /// crate reading the file, `sealed_records`): the parity reads back as kind 3 with its TLVs byte for byte; the
    /// reclaim scan reads both the sealed segment and the open one clean; crash replay reads them with no damage; the
    /// seal index names it and `verify_seal` accepts the seal; relocation copies it to a new segment as kind 3 with its
    /// escrow unchanged (physical fields only, INV-PF-19).
    #[test]
    fn a_kind_3_parity_record_is_written_read_scanned_sealed_and_relocated() {
        let pool = pool_with(AllocationState::Active);
        // a 16 KiB record spans 20 KiB at a 4 KiB alignment: the header block and two records fill the segment
        let st = store_target(&pool, 4096 + 2 * 20_480);
        let sc = scope(&OWNER, rw());
        let pc = [profile_context()];
        let (data, p4, p5) = (pattern(61, FRAG), pattern(62, FRAG), pattern(63, FRAG));
        let (t4, t5) = (parity_tlvs(4), parity_tlvs(5));
        fn parity(w: RecordWrite<'_>) -> RecordWrite<'_> {
            RecordWrite {
                kind: RecordKind::EcFragment,
                ..w
            }
        }
        let mut rs = Vec::new();
        for w in [
            record(610, OWNER.security_domain_id, &data, &pc),
            parity(record(611, OWNER.security_domain_id, &p4, &t4)),
            parity(record(612, OWNER.security_domain_id, &p5, &t5)),
        ] {
            rs.push(
                block_on(st.write_records(&sc, batch(&[w])))
                    .unwrap()
                    .remove(0),
            );
        }
        let full = rs[0].locator.segment_id;
        assert_eq!(rs[1].locator.segment_id, full);
        let open = rs[2].locator.segment_id;
        assert_ne!(open, full, "the second parity record rolled over");

        // read back: kind 3, every TLV byte for byte, the payload
        let h = header_of(&st, &sc, &rs[1]);
        assert_eq!(h.kind, RecordKind::EcFragment);
        assert_eq!(h.required_features, nv_stx_format::record::REQ_EC_FRAGMENT);
        assert_eq!(h.tlvs, t4);
        assert_eq!(read_all(&st, &sc, &rs[1]), p4);
        assert_eq!(read_all(&st, &sc, &rs[0]), data);

        // the open segment: the reclaim scan and crash replay read the parity record
        let scan_of = |seg: &[u8; 16]| {
            nv_stx_cp_014_xfs_store::lane::scan_segment(
                pool.fd(),
                &OWNER.allocation_id,
                seg,
                &RawCodes,
            )
            .unwrap()
        };
        let s = scan_of(&open);
        assert!(s.clean);
        assert_eq!(s.records.len(), 1);
        #[cfg(feature = "object-meta")]
        for (seg, n) in [(&full, 2), (&open, 1)] {
            let r = nv_stx_cp_014_xfs_store::lane::scan_segment_for_replay(
                pool.fd(),
                &OWNER.allocation_id,
                seg,
                &RawCodes,
            )
            .unwrap();
            assert_eq!(r.records, n);
            assert!(r.damaged.is_empty() && r.quarantined.is_empty());
        }

        // seal: the index names the data and the parity record, and verify_seal accepts it
        assert_eq!(st.seal_lanes_blocking(SEAL_IDLE).unwrap(), 1);
        assert_eq!(
            sealed_records(&pool, &full),
            vec![*rs[0].record_id.as_bytes(), *rs[1].record_id.as_bytes()]
        );
        let s = scan_of(&full);
        assert!(
            s.clean,
            "a sealed segment with a kind-3 record ends cleanly"
        );
        assert_eq!(s.records.len(), 2);

        // relocation: a new segment, kind 3, the escrow carried verbatim
        let mv = scope(&OWNER, rw().union(StoreOps::RELOCATE));
        let plan = RelocationPlan {
            source: SegmentRef::of(&rs[1]),
            records: vec![RelocateRecord {
                record_id: rs[1].record_id,
                security_domain: rs[1].security_domain,
                locator: rs[1].locator,
            }],
            media: MediaClass::Nvme,
        };
        let moved = block_on(st.relocate(&mv, &plan)).unwrap();
        assert_eq!(moved.len(), 1);
        assert_ne!(moved[0].copy.locator.segment_id, full);
        let copied = header_of(&st, &sc, &moved[0].copy);
        assert_eq!(
            (copied.kind, copied.tlvs),
            (RecordKind::EcFragment, t4.to_vec())
        );
        assert_eq!(read_all(&st, &sc, &moved[0].copy), p4);
    }
}

/// CT-PF-19 (S4.4 slice 2, WP-D3-04 task 1): three records in one sealed segment, then one byte flipped inside check
/// block 1 of record 2. Oracles: the test's own flip offsets and record IDs, and the range and whole reads.
/// - PRESERVE: the clean sealed segment verifies whole (3 records, seal ok, nothing corrupt); a range read outside
///   the flipped block still returns the written bytes; an open segment is reported unsealed with nothing read past
///   its header.
/// - DENY: the scrub reports exactly record 2 (its ID, offset and `PF_CHECKSUM_MISMATCH`) and verifies the other two;
///   a range read inside the block and the whole read fail; a flipped seal index byte gives `seal_ok` false; a scope
///   without READ and a scope of another namespace are refused.
#[cfg(feature = "object-meta")]
#[test]
fn ct_pf_19_scrub_reports_exactly_the_corrupt_record_of_a_sealed_segment() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let ps: Vec<Vec<u8>> = (0..3).map(|i| pattern(90 + i, 3 * 4096 + 100)).collect();
    let recs: Vec<RecordWrite<'_>> = (0..3)
        .map(|i| record(900 + i as u64, OWNER.security_domain_id, &ps[i], &tlvs))
        .collect();
    let rs = block_on(st.write_records(&sc, batch(&recs))).unwrap();
    let seg = rs[0].locator.segment_id;
    assert!(rs.iter().all(|r| r.locator.segment_id == seg));
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert!(
        !v.sealed && v.corrupt.is_empty() && v.records_ok == 0,
        "open: {v:?}"
    );
    assert_eq!(v.bytes_read, 4096, "an open segment: its header only");
    assert_eq!(
        st.seal_lanes_blocking(std::time::Duration::ZERO).unwrap(),
        1
    );
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert!(v.sealed && v.seal_ok, "{v:?}");
    assert_eq!((v.records_ok, v.corrupt.len()), (3, 0), "clean: {v:?}");
    let seg_len = std::fs::metadata(pool.file(&segment_path(&OWNER.allocation_id, &seg)))
        .unwrap()
        .len();
    assert!(v.bytes_read <= seg_len && v.bytes_read > 3 * 3 * 4096);

    flip_payload(&pool, &rs[1], 4096 + 5);
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!(
        v.corrupt,
        vec![nv_stx_cp_014_xfs_store::lane::CorruptRecord {
            record_id: Some(*rs[1].record_id.as_bytes()),
            offset: rs[1].locator.offset,
            code: pf::PF_CHECKSUM_MISMATCH,
        }]
    );
    assert_eq!(v.records_ok, 2);
    assert!(v.seal_ok);
    let mut buf = vec![0u8; ps[1].len()];
    let rec = block_on(st.read_record(&sc, range_req(&rs[1], 0, 100), &mut buf)).unwrap();
    assert_eq!(&rec.payload[..100], &ps[1][..100], "outside the block");
    let rec = block_on(st.read_record(&sc, range_req(&rs[1], 2 * 4096, 100), &mut buf)).unwrap();
    assert_eq!(&rec.payload[..100], &ps[1][2 * 4096..2 * 4096 + 100]);
    for req in [range_req(&rs[1], 4096, 10), whole_req(&rs[1])] {
        let e = block_on(st.read_record(&sc, req, &mut buf)).unwrap_err();
        assert_eq!(e.code(), pf::PF_CHECKSUM_MISMATCH, "inside the block");
    }
    flip_payload(&pool, &rs[1], 4096 + 5);

    // a flipped byte of the seal index record's payload
    let path = pool.file(&segment_path(&OWNER.allocation_id, &seg));
    let mut bytes = std::fs::read(&path).unwrap();
    let len = bytes.len();
    let b = nv_stx_format::segment::decode_seal_block(&bytes[len - 4096..]).unwrap();
    let at = b.seal_index_offset as usize;
    let d = decode_record_prefix(&bytes[at..], &RawCodes, DecodeOptions::default()).unwrap();
    bytes[at + d.prefix_len + 3] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert!(v.sealed && !v.seal_ok, "{v:?}");
    assert_eq!(v.records_ok, 3);
    assert_eq!(v.corrupt.len(), 1);
    assert_eq!(v.corrupt[0].record_id, None);

    for bad in [
        scope(&OWNER, StoreOps::WRITE),
        StoreScope {
            namespace: NamespaceId::from_bytes([0x3E; 16]).unwrap(),
            ..scope(&OWNER, rw())
        },
    ] {
        assert!(st.verify_segment_blocking(&bad, &seg).is_err());
    }
}

/// The segment-ID range of a store whose test arms a failpoint keyed by its segment: no other store in this binary
/// counts from here. The failpoint registry is process-global and keyed by that ID, so with the default start (0)
/// `s44_scrub_reports_eio_...`'s armed `pf.scrub.read_eio` fired in the concurrent
/// `s44_scrub_reports_a_bad_segment_header_...`, which sealed the same ID (arm-main-red, 19 Nov s44_scrub failpoint
/// collision).
#[cfg(all(feature = "object-meta", feature = "failpoints"))]
const FAILPOINT_IDS: u64 = 0xF417 << 32;

/// S4.4 slice 3: three records (3 blocks + 100 B each) in one segment of `pool`, sealed.
#[cfg(feature = "object-meta")]
fn sealed_three(
    pool: &Pool,
) -> (
    XfsStore,
    StoreScope,
    Vec<nv_stx_encoded_store::receipt::DurabilityReceipt>,
) {
    sealed_three_at(pool, 0)
}

/// [`sealed_three`] over a store whose segment IDs count from `first`.
#[cfg(feature = "object-meta")]
fn sealed_three_at(
    pool: &Pool,
    first: u64,
) -> (
    XfsStore,
    StoreScope,
    Vec<nv_stx_encoded_store::receipt::DurabilityReceipt>,
) {
    let st = store_with(
        pool,
        Arc::new(Counter(AtomicU64::new(first))),
        Arc::new(RawCodes),
    );
    let sc = scope(&OWNER, rw());
    let tlvs = [profile_context()];
    let ps: Vec<Vec<u8>> = (0..3).map(|i| pattern(70 + i, 3 * 4096 + 100)).collect();
    let recs: Vec<RecordWrite<'_>> = (0..3)
        .map(|i| record(700 + i as u64, OWNER.security_domain_id, &ps[i], &tlvs))
        .collect();
    let rs = block_on(st.write_records(&sc, batch(&recs))).unwrap();
    assert!(
        rs.iter()
            .all(|r| r.locator.segment_id == rs[0].locator.segment_id)
    );
    assert_eq!(
        st.seal_lanes_blocking(std::time::Duration::ZERO).unwrap(),
        1
    );
    (st, sc, rs)
}

/// S4.4 slice 3 (M1): a format finding inside the segment is a corrupt entry, never an `Err`; "not there" stays an
/// `Err`. Oracles: the test's own flip offset and the header image's CRC rule (checked before any field).
/// - DENY: one flipped segment-header byte gives exactly one entry: no record ID, offset 0, `PF_CHECKSUM_MISMATCH`.
/// - PRESERVE: the clean segment verifies whole; a missing segment file is still `Err(PF_OWNERSHIP_MISMATCH)`.
#[cfg(feature = "object-meta")]
#[test]
fn s44_scrub_reports_a_bad_segment_header_and_errs_on_a_missing_file() {
    let pool = pool_with(AllocationState::Active);
    let (st, sc, rs) = sealed_three(&pool);
    let seg = rs[0].locator.segment_id;
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!((v.records_ok, v.corrupt.len(), v.changed), (3, 0, false));
    let path = pool.file(&segment_path(&OWNER.allocation_id, &seg));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[200] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!(
        v.corrupt,
        vec![nv_stx_cp_014_xfs_store::lane::CorruptRecord {
            record_id: None,
            offset: 0,
            code: pf::PF_CHECKSUM_MISMATCH,
        }]
    );
    assert_eq!((v.records_ok, v.changed), (0, false));
    std::fs::remove_file(&path).unwrap();
    let e = st.verify_segment_blocking(&sc, &seg).unwrap_err();
    assert_eq!(e.code(), pf::PF_OWNERSHIP_MISMATCH);
}

/// S4.4 slice 3 (XO, q134): a segment whose header never became durable (a crash between `Lane::create`'s create and
/// its header `fdatasync`) is reported as nothing, as replay settles it as absent.
/// - ALLOW: a 100-byte file, and a 4 KiB all-zero (torn) header followed by 8 KiB of zeros: 0 entries, not `changed`.
/// - PRESERVE: the same torn header followed by one non-zero byte (records were written after it) is still reported.
#[cfg(feature = "object-meta")]
#[test]
fn s44_scrub_reports_nothing_for_a_segment_whose_header_never_became_durable() {
    let pool = pool_with(AllocationState::Active);
    let (st, sc, rs) = sealed_three(&pool);
    // a sibling of the sealed segment (same first byte, so the same `s/<ss>/` directory)
    let mut seg = rs[0].locator.segment_id;
    seg[15] ^= 0xff;
    let path = pool.file(&segment_path(&OWNER.allocation_id, &seg));
    for bytes in [vec![0x11u8; 100], vec![0u8; 4096 + 8192]] {
        std::fs::write(&path, &bytes).unwrap();
        let v = st.verify_segment_blocking(&sc, &seg).unwrap();
        assert_eq!(
            (v.corrupt.len(), v.changed),
            (0, false),
            "len {}",
            bytes.len()
        );
    }
    let mut bytes = vec![0u8; 4096 + 8192];
    bytes[4096 + 100] = 1;
    std::fs::write(&path, &bytes).unwrap();
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!(v.corrupt.len(), 1, "PRESERVE: {v:?}");
    assert_eq!(v.corrupt[0].offset, 0);
}

/// S4.4 slice 3, `failpoints` builds.
/// - M1: `pf.scrub.read_eio` armed for the segment with 2 hits fails record 2's payload read: exactly one entry, record
///   2's ID and offset, `PF_IO`; record 1 verified and the walk stopped there.
/// - M2: record 3 has a flipped payload byte. CONTROL: it is reported. Then, after the walk and before the re-check,
///   one header byte is flipped in place (same inode): `changed`, nothing reported; that bad header is then reported
///   on the next pass; and a new file (new inode, header restored) is renamed over the name: `changed` again.
#[cfg(all(feature = "object-meta", feature = "failpoints"))]
#[test]
fn s44_scrub_reports_eio_and_nothing_for_a_file_replaced_under_the_walk() {
    use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
    let pool = pool_with(AllocationState::Active);
    // its own segment IDs: the armed failpoint and recheck hooks are keyed by the segment (FAILPOINT_IDS)
    let (st, sc, rs) = sealed_three_at(&pool, FAILPOINT_IDS);
    let seg = rs[0].locator.segment_id;
    failpoints::arm(seg, Failpoint::ScrubReadEio, 2);
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!(failpoints::remaining(seg, Failpoint::ScrubReadEio), 0);
    assert_eq!(
        v.corrupt,
        vec![nv_stx_cp_014_xfs_store::lane::CorruptRecord {
            record_id: Some(*rs[1].record_id.as_bytes()),
            offset: rs[1].locator.offset,
            code: pf::PF_IO,
        }]
    );
    assert_eq!((v.records_ok, v.changed), (1, false));

    flip_payload(&pool, &rs[2], 5);
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!(v.corrupt.len(), 1, "CONTROL: {v:?}");
    assert_eq!(v.corrupt[0].record_id, Some(*rs[2].record_id.as_bytes()));
    let path = pool.file(&segment_path(&OWNER.allocation_id, &seg));
    // one header byte flipped, in place (same inode) or through a new file renamed over the name (a new inode)
    let flip_header = |p: std::path::PathBuf, new_inode: bool| {
        move || {
            let mut bytes = std::fs::read(&p).unwrap();
            bytes[200] ^= 0x01;
            let to = if new_inode {
                p.with_extension("new")
            } else {
                p.clone()
            };
            std::fs::write(&to, &bytes).unwrap();
            std::fs::rename(&to, &p).unwrap();
        }
    };
    failpoints::before_scrub_recheck(seg, flip_header(path.clone(), false));
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert!(v.changed && v.corrupt.is_empty(), "same inode: {v:?}");
    // the header now fails on the same inode with the same bytes: reported
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert_eq!((v.corrupt.len(), v.corrupt[0].offset), (1, 0), "{v:?}");
    failpoints::before_scrub_recheck(seg, flip_header(path, true));
    let v = st.verify_segment_blocking(&sc, &seg).unwrap();
    assert!(v.changed && v.corrupt.is_empty(), "new inode: {v:?}");
}

/// S4.12b R1-S (SEAM-04 owner ruling of 16 November 2026; §3.18, INV-PF-09, INV-PF-11, INV-PF-20). `rewrite_record`
/// writes a repair's rebuilt copy of one record under the same ID, only when the replaced copy is lost. The pool's
/// segment files are the oracle for "nothing written".
/// - DENY: a healthy copy is `PF_REPAIR_NOT_NEEDED`; a scope without RELOCATE, or a locator of another allocation, is
///   `PF_OWNERSHIP_MISMATCH`; a payload whose CRC is not the expected one is `PF_CHECKSUM_MISMATCH`; with the prefix
///   intact and only the payload flipped, another representation, kind or TLV set is `PF_OWNERSHIP_MISMATCH` (owner
///   ruling M2). Nothing written.
/// - ALLOW: one payload byte flipped on disk, or the whole segment file removed: the record is rewritten with the same
///   ID, kind, staging lease and TLVs into a new segment, and reads back as the rebuilt bytes.
#[test]
fn rewrite_record_repairs_only_a_lost_copy_keeping_its_identity() {
    let pool = pool_with(AllocationState::Active);
    let st = store(&pool);
    let sc = scope(&OWNER, rw());
    let mv = scope(&OWNER, rw().union(StoreOps::RELOCATE));
    let tlvs = [profile_context()];
    let (a, b) = (pattern(61, 70_000), pattern(62, 9_000));
    let w = [
        record(1, OWNER.security_domain_id, &a, &tlvs),
        record(2, OWNER.security_domain_id, &b, &tlvs),
    ];
    let receipts = block_on(st.write_records(&sc, batch(&w))).unwrap();
    assert_eq!(segments(&pool), 1);
    fn rewrite<'a>(
        r: &RecordWrite<'a>,
        from: &nv_stx_encoded_store::receipt::DurabilityReceipt,
    ) -> RewriteRecord<'a> {
        RewriteRecord {
            record_id: r.record_id,
            kind: r.kind,
            security_domain: r.security_domain,
            representation: r.representation,
            logical_length: r.logical_length,
            payload: r.payload,
            tlvs: r.tlvs,
            staging_lease: r.staging_lease,
            replaces: from.locator,
            expected_payload_crc32c: crc32c_table(0, r.payload),
            media: MediaClass::Nvme,
        }
    }
    let header = |r: &nv_stx_encoded_store::receipt::DurabilityReceipt| {
        let mut buf = vec![0u8; r.stored_length as usize];
        let req = ReadRequest {
            record_id: r.record_id,
            security_domain: r.security_domain,
            locator: r.locator,
            range: None,
        };
        block_on(st.read_record(&sc, req, &mut buf)).unwrap().header
    };
    let before = header(&receipts[0]);

    let refused = |scope: &StoreScope, rec: RewriteRecord<'_>, want| {
        let e = block_on(st.rewrite_record(scope, rec)).unwrap_err();
        assert_eq!(code(&e), want);
        assert_eq!(segments(&pool), 1, "nothing written");
    };
    // healthy: nothing to repair
    refused(&mv, rewrite(&w[0], &receipts[0]), pf::PF_REPAIR_NOT_NEEDED);
    flip_payload(&pool, &receipts[0], 11);
    refused(&sc, rewrite(&w[0], &receipts[0]), pf::PF_OWNERSHIP_MISMATCH);
    let mut elsewhere = rewrite(&w[0], &receipts[0]);
    elsewhere.replaces.allocation_id = [0x5E; 16];
    refused(&mv, elsewhere, pf::PF_OWNERSHIP_MISMATCH);
    let mut wrong = rewrite(&w[0], &receipts[0]);
    wrong.expected_payload_crc32c ^= 1;
    refused(&mv, wrong, pf::PF_CHECKSUM_MISMATCH);
    // the prefix still verifies (only the payload is flipped): another representation, kind or TLV set is refused
    let mut other_repr = rewrite(&w[0], &receipts[0]);
    other_repr.representation.representation_version += 1;
    refused(&mv, other_repr, pf::PF_OWNERSHIP_MISMATCH);
    let mut other_kind = rewrite(&w[0], &receipts[0]);
    other_kind.kind = RecordKind::EcFragment;
    refused(&mv, other_kind, pf::PF_OWNERSHIP_MISMATCH);
    let mut other_tlvs = rewrite(&w[0], &receipts[0]);
    other_tlvs.tlvs = &[];
    refused(&mv, other_tlvs, pf::PF_OWNERSHIP_MISMATCH);
    // the record that still verifies is never rewritten, even beside a corrupt one
    refused(&mv, rewrite(&w[1], &receipts[1]), pf::PF_REPAIR_NOT_NEEDED);

    // a flipped byte: rewritten under the same ID into a new segment
    let fixed = block_on(st.rewrite_record(&mv, rewrite(&w[0], &receipts[0]))).unwrap();
    assert_eq!(segments(&pool), 2, "the copy is in a new segment");
    assert_eq!(fixed.record_id, receipts[0].record_id);
    assert_eq!(fixed.from, receipts[0].locator);
    assert_eq!(fixed.copy.record_id, receipts[0].record_id);
    assert_ne!(
        fixed.copy.locator.segment_id,
        receipts[0].locator.segment_id
    );
    assert_eq!(fixed.copy.representation, receipts[0].representation);
    assert_eq!(fixed.copy.logical_length, receipts[0].logical_length);
    assert_eq!(fixed.copy.payload_crc32c, receipts[0].payload_crc32c);
    assert_eq!(read_all(&st, &sc, &fixed.copy), a);
    let after = header(&fixed.copy);
    assert_eq!(
        (before.kind, before.staging_lease_id, before.tlvs.clone()),
        (after.kind, after.staging_lease_id, after.tlvs.clone()),
        "only physical fields change"
    );
    // the repaired copy is healthy now: a second repair is refused
    let again = block_on(st.rewrite_record(&mv, rewrite(&w[0], &fixed.copy))).unwrap_err();
    assert_eq!(code(&again), pf::PF_REPAIR_NOT_NEEDED);

    // a removed segment: the record in it is rewritten too
    std::fs::remove_file(pool.file(&segment_path(
        &OWNER.allocation_id,
        &receipts[1].locator.segment_id,
    )))
    .unwrap();
    assert_eq!(segments(&pool), 1);
    let lost = block_on(st.rewrite_record(&mv, rewrite(&w[1], &receipts[1]))).unwrap();
    assert_eq!(lost.copy.record_id, receipts[1].record_id);
    assert_ne!(lost.copy.locator.segment_id, receipts[1].locator.segment_id);
    assert_eq!(read_all(&st, &sc, &lost.copy), b);
}

/// Test isolation (arm-main-red, 19 Nov s44_scrub failpoint collision): two stores in this binary never seal the same
/// segment ID, so a failpoint armed for one test's segment cannot fire in another test running at the same time.
/// - DENY: a `pf.scrub.read_eio` hit armed for store A's segment leaves store B's clean segment whole (3, 0, false) and
///   is still there for A. Before the fix both stores sealed `test_id(0x5B, 1)` and B's verify spent A's hit:
///   (0, 1, false) with `PF_IO`, and A's armed hit was gone.
#[cfg(all(feature = "object-meta", feature = "failpoints"))]
#[test]
fn s44_a_failpoint_armed_for_one_tests_segment_never_fires_in_another() {
    use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
    // A: a failpoint test's store (its own slot in FAILPOINT_IDS, apart from s44_scrub_reports_eio_...'s); B: a default
    // store, as every other test in this binary uses
    let pool_a = pool_with(AllocationState::Active);
    let (_st_a, _sc_a, rs_a) = sealed_three_at(&pool_a, FAILPOINT_IDS + (1 << 16));
    let pool_b = pool_with(AllocationState::Active);
    let (st_b, sc_b, rs_b) = sealed_three(&pool_b);
    let (seg_a, seg_b) = (rs_a[0].locator.segment_id, rs_b[0].locator.segment_id);
    assert_ne!(seg_a, seg_b);
    failpoints::arm(seg_a, Failpoint::ScrubReadEio, 1);
    let v = st_b.verify_segment_blocking(&sc_b, &seg_b).unwrap();
    assert_eq!((v.records_ok, v.corrupt.len(), v.changed), (3, 0, false));
    assert_eq!(failpoints::remaining(seg_a, Failpoint::ScrubReadEio), 1);
    failpoints::disarm(seg_a);
}
