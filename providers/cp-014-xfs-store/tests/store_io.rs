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
use nv_stx_cp_014_xfs_store::store::{BaselineRepr, SegmentIdSource, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::store::{
    EncodedStore, MAX_READ_WINDOW, MAX_VERIFIED_BLOCKS, ReadRequest, RecordWrite, Representation,
    SegmentRef, StoreOps, StoreScope, StoredRange, WriteBatch,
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
        // bit 8 is reserved (bit 4 is RECLAIM since SEAM-04 0.14)
        (
            "reserved op bit",
            scope(&OWNER, StoreOps::from_bits(0b1011)),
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
            sha256: [0x15; 32],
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
        };
        let mtlvs = [profile_context(), object_meta_tlv(meta.encode().unwrap())];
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
