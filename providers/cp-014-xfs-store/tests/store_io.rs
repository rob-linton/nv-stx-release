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
//!     - reads: a READ under another namespace's scope, or naming the wrong security domain.
//!   - PRESERVE: the matching scope writes and reads the real bytes.
//! - T3: records of two security domains in one batch land in two segments (INV-PF-07).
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
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use common::*;
use nv_stx_cp_014_xfs_store::lane::{SegmentOwner, allocation_dir};
use nv_stx_cp_014_xfs_store::store::{SegmentIdSource, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::store::{
    EncodedStore, ReadRequest, RecordWrite, Representation, StoreOps, StoreScope, StoredRange,
    WriteBatch,
};
use nv_stx_errors::{ErrorCode, NvStxError, pf};
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, FlushProfile, MediaClass, Qualification,
    encode_allocation_descriptor,
};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, ENCRYPTION_NONE, RecordKind, Tlv,
};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId,
    StagingLeaseId, TenantId,
};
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
    fn segment_id(&self) -> [u8; 16] {
        test_id(0x5B, self.0.fetch_add(1, Ordering::Relaxed))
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
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(RawCodes),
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
    rec.payload.to_vec()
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
    // a sub-range read returns exactly those bytes
    let r = &receipts[1];
    let mut buf = vec![0u8; 5000];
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
    assert_eq!(rec.payload, &p1[100..5100]);
    assert_eq!(
        rec.verified,
        StoredRange {
            start: 100,
            len: 5000
        }
    );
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
        ("reserved op bit", scope(&OWNER, StoreOps::from_bits(0b111))),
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

    // DENY reads: another namespace's scope; the wrong security domain; a scope without READ
    let mut buf = vec![0u8; p.len()];
    let req = |domain: [u8; 16]| ReadRequest {
        record_id: r.record_id,
        security_domain: SecurityDomainId::from_bytes(domain).unwrap(),
        locator: r.locator,
        range: None,
    };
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
        let e = block_on(st.read_record(&s, req(d), &mut buf)).unwrap_err();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH, "read {what}");
    }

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
