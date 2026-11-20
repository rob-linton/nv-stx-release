//! D36 WP-D0-15 task 6: CP-014's fault points (`failpoints` builds only) drive the §3.15 durability rules on a real
//! filesystem, through the lane and through the `EncodedStore`.
//!
//! - `pf.lane.fdatasync`: two PUTs written into one group, both waiting; the group's one sync fails, both get
//!   `PF_FLUSH_FAILED`, the synced length does not move, the point fires once (no retried sync), and the lane writes
//!   nothing more. A lane of another pool is untouched.
//! - `pf.lane.torn_tail`: the batch's last record is left half written with no trailer. A scan of the segment from
//!   the filesystem, with the format crate's own decoders as the oracle, finds the earlier records complete and the
//!   torn one never verifying; no receipt names it, and the lane refuses more writes.
//! - Through the store: a PUT whose sync fails gets no receipt and drops its lane, and the next PUT opens a fresh
//!   segment and reads back.
//!
//! Each test arms its own pool ID, so the tests of this binary never see each other's points. Development evidence on
//! the build host's filesystem: no durability qualification is claimed.
#![cfg(feature = "failpoints")]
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
use nv_stx_cp_014_xfs_store::failpoints::{self, Failpoint};
use nv_stx_cp_014_xfs_store::lane::{
    Lane, LaneReceipt, RecordWrite, SegmentOwner, allocation_dir, segment_path,
};
use nv_stx_cp_014_xfs_store::store::{SegmentIdSource, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::store::{
    EncodedStore, ReadRequest, Representation, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::FormatError;
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, FlushProfile, MediaClass, Qualification,
    encode_allocation_descriptor,
};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, DecodeOptions, ENCRYPTION_NONE, RecordKind,
    TRAILER_LEN, decode_record_prefix, span_len, verify_payload, verify_trailer,
};
use nv_stx_format::segment::{LaneClass, first_record_offset};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId,
    StagingLeaseId, TenantId,
};
use nv_stx_types::repr::ReprTag;

/// `OWNER` on a pool of its own, so this test's armed points touch no other test.
const fn owner(tag: u8) -> SegmentOwner {
    SegmentOwner {
        pool_id: [tag; 16],
        ..OWNER
    }
}

/// Writes one record into the lane (no sync) and returns its span end.
fn write_one(lane: &mut Lane, o: &SegmentOwner, id: u64, p: &[u8]) -> u64 {
    let mut b = [RecordWrite {
        header: record_header(o, test_id(0xB0, id), p.len() as u64),
        payload: p,
    }];
    let mut out = Vec::new();
    lane.write(&mut b, &RawCodes, &mut out).unwrap()
}

#[test]
fn fdatasync_point_fails_every_put_of_the_group() {
    let o = owner(0xD1);
    let pool = Pool::new(&o);
    let mut lane = Lane::create(pool.fd(), segment_header(&o, test_id(0x5D, 1), 1 << 30)).unwrap();
    let before = lane.synced_len();
    let (p0, p1) = (pattern(1, 9000), pattern(2, 70_000));
    // two PUTs are written before any sync: one group
    let e0 = write_one(&mut lane, &o, 0, &p0);
    let e1 = write_one(&mut lane, &o, 1, &p1);
    failpoints::arm(o.pool_id, Failpoint::Fdatasync, 1);
    // PRESERVE pair: another pool's lane syncs while this pool's point is armed
    let other = owner(0xD2);
    let pool2 = Pool::new(&other);
    let mut lane2 = Lane::create(
        pool2.fd(),
        segment_header(&other, test_id(0x5D, 2), 1 << 30),
    )
    .unwrap();
    let e2 = write_one(&mut lane2, &other, 2, &p0);
    assert_eq!(lane2.sync().wait_durable(e2).unwrap(), 1);
    assert_eq!(failpoints::remaining(o.pool_id, Failpoint::Fdatasync), 1);
    // DENY: both writers of the group wait at once, and the group's one sync fails for both
    let sync = lane.sync();
    let waiters: Vec<_> = [e0, e1]
        .into_iter()
        .map(|end| {
            let s = Arc::clone(&sync);
            std::thread::spawn(move || s.wait_durable(end))
        })
        .collect();
    for w in waiters {
        let e = w
            .join()
            .unwrap()
            .expect_err("a failed group sync issues no receipt");
        assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
    }
    // the point fired once: the failed sync was never retried for the second writer
    assert_eq!(failpoints::remaining(o.pool_id, Failpoint::Fdatasync), 0);
    assert_eq!(
        lane.synced_len(),
        before,
        "nothing is durable past the failure"
    );
    // a later waiter on the same lane is refused, and the lane writes nothing more (INV-PF-12)
    assert_eq!(
        sync.wait_durable(e0).unwrap_err().code(),
        pf::PF_FLUSH_FAILED
    );
    let mut b = [RecordWrite {
        header: record_header(&o, test_id(0xB0, 3), p0.len() as u64),
        payload: &p0,
    }];
    let mut out = Vec::new();
    assert_eq!(
        lane.write(&mut b, &RawCodes, &mut out).unwrap_err().code(),
        pf::PF_FLUSH_FAILED
    );
    assert!(out.is_empty());
    failpoints::disarm(o.pool_id);
}

/// One record found by scanning the segment file from the filesystem.
#[derive(Debug, PartialEq)]
enum Scanned {
    /// Prefix, payload and trailer verify.
    Complete([u8; 16]),
    /// The prefix verifies but the record does not: its trailer or payload is missing or wrong.
    Torn([u8; 16]),
}

/// Scans the segment's records from the first record offset with `nv-stx-format`'s decoders: the independent oracle
/// for what a recovery scan would find.
fn scan(bytes: &[u8]) -> Vec<Scanned> {
    let mut at = first_record_offset(ALIGN) as usize;
    let mut found = Vec::new();
    while at < bytes.len() {
        let Ok(d) = decode_record_prefix(&bytes[at..], &RawCodes, DecodeOptions::default()) else {
            break;
        };
        let id = d.header.record_id;
        let stored = d.header.stored_length as usize;
        let pay = at + d.prefix_len;
        // a span is [prefix, payload, zero padding, trailer]: the trailer ends the span
        let span = span_len(d.prefix_len as u64, stored as u64, ALIGN).unwrap() as usize;
        let tr = at + span - TRAILER_LEN;
        let ok = bytes.get(tr..tr + TRAILER_LEN).is_some_and(|t| {
            let t: &[u8; TRAILER_LEN] = t.try_into().unwrap();
            verify_trailer(&d.header, d.prefix_crc, t)
                .and_then(|t| verify_payload(&d, &t, &bytes[pay..pay + stored]))
                .is_ok()
        });
        if !ok {
            // the trailer region reads as torn framing to the format crate
            let mut t = [0u8; TRAILER_LEN];
            if let Some(b) = bytes.get(tr..) {
                let n = b.len().min(TRAILER_LEN);
                t[..n].copy_from_slice(&b[..n]);
            }
            assert!(
                matches!(
                    verify_trailer(&d.header, d.prefix_crc, &t),
                    Err(FormatError::Torn(_))
                ),
                "the torn record's trailer must read as torn"
            );
            found.push(Scanned::Torn(id));
            break;
        }
        found.push(Scanned::Complete(id));
        at += span;
    }
    found
}

#[test]
fn torn_tail_point_leaves_a_record_that_never_verifies() {
    let o = owner(0xD3);
    let pool = Pool::new(&o);
    let seg = test_id(0x5D, 3);
    let mut lane = Lane::create(pool.fd(), segment_header(&o, seg, 1 << 30)).unwrap();
    let (pa, pb, pc) = (pattern(4, 5000), pattern(5, 9000), pattern(6, 70_000));
    // PRESERVE: record A is durable before the fault
    let mut a = [RecordWrite {
        header: record_header(&o, test_id(0xB1, 0), pa.len() as u64),
        payload: &pa,
    }];
    let mut ra: Vec<LaneReceipt> = Vec::new();
    lane.append(&mut a, &RawCodes, &mut ra).unwrap();
    assert_eq!(ra.len(), 1);
    // DENY: the batch [B, C] is written with C torn: no receipt, a poisoned lane
    failpoints::arm(o.pool_id, Failpoint::TornTail, 1);
    let mut bc = [
        RecordWrite {
            header: record_header(&o, test_id(0xB1, 1), pb.len() as u64),
            payload: &pb,
        },
        RecordWrite {
            header: record_header(&o, test_id(0xB1, 2), pc.len() as u64),
            payload: &pc,
        },
    ];
    let mut out = Vec::new();
    let e = lane.append(&mut bc, &RawCodes, &mut out).unwrap_err();
    assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
    assert!(out.is_empty(), "no receipt for a batch whose write failed");
    assert_eq!(failpoints::remaining(o.pool_id, Failpoint::TornTail), 0);
    let mut d = [RecordWrite {
        header: record_header(&o, test_id(0xB1, 3), pa.len() as u64),
        payload: &pa,
    }];
    assert_eq!(
        lane.append(&mut d, &RawCodes, &mut out).unwrap_err().code(),
        pf::PF_FLUSH_FAILED
    );
    drop(lane);
    // the oracle: the segment as the filesystem holds it, scanned by the format crate's decoders
    let bytes = std::fs::read(pool.file(&segment_path(&o.allocation_id, &seg))).unwrap();
    assert_eq!(
        scan(&bytes),
        vec![
            Scanned::Complete(test_id(0xB1, 0)),
            Scanned::Complete(test_id(0xB1, 1)),
            Scanned::Torn(test_id(0xB1, 2)),
        ]
    );
    // PRESERVE: the point is spent, so a fresh lane on the same pool writes and syncs
    let mut fresh = Lane::create(pool.fd(), segment_header(&o, test_id(0x5D, 4), 1 << 30)).unwrap();
    let mut f = [RecordWrite {
        header: record_header(&o, test_id(0xB1, 4), pc.len() as u64),
        payload: &pc,
    }];
    let mut rf = Vec::new();
    fresh.append(&mut f, &RawCodes, &mut rf).unwrap();
    assert_eq!(rf.len(), 1);
    failpoints::disarm(o.pool_id);
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct Counter(AtomicU64);
impl SegmentIdSource for Counter {
    fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
        Ok(test_id(0x5E, self.0.fetch_add(1, Ordering::Relaxed)))
    }
}

const CAPABILITY: [u8; 16] = [0xCA; 16];

fn segments(pool: &Pool, o: &SegmentOwner) -> usize {
    let s = pool.file(&format!("{}/s", allocation_dir(&o.allocation_id)));
    let Ok(dirs) = std::fs::read_dir(&s) else {
        return 0;
    };
    dirs.flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
        .filter(|f| {
            f.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "seg")
        })
        .count()
}

#[test]
fn a_put_whose_sync_fails_drops_its_lane_and_the_next_put_opens_a_fresh_segment() {
    let o = owner(0xD4);
    let pool = Pool::new(&o);
    let desc = AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: o.allocation_id,
        pool_id: o.pool_id,
        tenant_id: o.tenant_id,
        namespace_id: o.namespace_id,
        allocation_generation: o.allocation_generation,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: CAPABILITY,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    };
    std::fs::write(
        pool.file(&format!("{}/ALLOC.desc", allocation_dir(&o.allocation_id))),
        encode_allocation_descriptor(&desc).unwrap(),
    )
    .unwrap();
    let st = XfsStore::new(
        pool.root.try_clone().unwrap(),
        XfsStoreConfig {
            node: NodeId::from_bytes(NODE).unwrap(),
            pool_id: o.pool_id,
            flush_profile: FlushProfile::DevelopmentUnqualified,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest([0xAD; 32]),
            record_alignment: ALIGN,
            check_block_size: CHECK_BLOCK,
            target_size_bytes: 1 << 30,
            first_segment_generation: 1,
        },
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(RawCodes),
    );
    let sc = StoreScope {
        capability: ScopedCapabilityId::from_bytes(CAPABILITY).unwrap(),
        tenant: TenantId::from_bytes(o.tenant_id).unwrap(),
        namespace: NamespaceId::from_bytes(o.namespace_id).unwrap(),
        allocation: AllocationId::from_bytes(o.allocation_id).unwrap(),
        allocation_generation: o.allocation_generation,
        ops: StoreOps::WRITE.union(StoreOps::READ),
        writer_epoch: Some(7),
    };
    let rep = Representation {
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
    };
    let tlvs = [profile_context()];
    let put = |id: u64, p: &[u8]| {
        let recs = [nv_stx_encoded_store::store::RecordWrite {
            record_id: RecordId::from_bytes(test_id(0xB2, id)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(o.security_domain_id).unwrap(),
            representation: rep,
            logical_length: p.len() as u64,
            payload: p,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
        }];
        block_on(st.write_records(
            &sc,
            WriteBatch {
                lane: LaneClass::LargeSequential,
                media: MediaClass::Nvme,
                records: &recs,
                stream: None,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        ))
    };
    let (pa, pb) = (pattern(7, 1 << 20), pattern(8, 1 << 20));
    // DENY: the PUT's sync fails: no receipt
    failpoints::arm(o.pool_id, Failpoint::Fdatasync, 1);
    let e = put(0, &pa).expect_err("a PUT whose sync failed has no receipt");
    assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
    assert_eq!(segments(&pool, &o), 1);
    // PRESERVE: the next PUT opens a fresh segment (the failed lane was dropped, never resumed) and reads back
    let r = put(1, &pb).unwrap();
    assert_eq!(segments(&pool, &o), 2);
    assert_eq!(r[0].sync_seq, 1, "the fresh lane's first sync");
    let mut buf = vec![0u8; pb.len()];
    let back = block_on(st.read_record(
        &sc,
        ReadRequest {
            record_id: r[0].record_id,
            security_domain: r[0].security_domain,
            locator: r[0].locator,
            range: None,
        },
        &mut buf,
    ))
    .unwrap();
    assert_eq!(back.payload, &pb[..]);
    failpoints::disarm(o.pool_id);
}

/// The store and its WRITE+READ scope over a fresh pool of `o` (an active allocation), as the test above builds them.
fn store_on(pool: &Pool, o: &SegmentOwner) -> (XfsStore, StoreScope) {
    let desc = AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: o.allocation_id,
        pool_id: o.pool_id,
        tenant_id: o.tenant_id,
        namespace_id: o.namespace_id,
        allocation_generation: o.allocation_generation,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: CAPABILITY,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    };
    std::fs::write(
        pool.file(&format!("{}/ALLOC.desc", allocation_dir(&o.allocation_id))),
        encode_allocation_descriptor(&desc).unwrap(),
    )
    .unwrap();
    let st = XfsStore::new(
        pool.root.try_clone().unwrap(),
        XfsStoreConfig {
            node: NodeId::from_bytes(NODE).unwrap(),
            pool_id: o.pool_id,
            flush_profile: FlushProfile::DevelopmentUnqualified,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest([0xAD; 32]),
            record_alignment: ALIGN,
            check_block_size: CHECK_BLOCK,
            target_size_bytes: 1 << 30,
            first_segment_generation: 1,
        },
        Arc::new(Counter(AtomicU64::new(0))),
        Arc::new(RawCodes),
    );
    let sc = StoreScope {
        capability: ScopedCapabilityId::from_bytes(CAPABILITY).unwrap(),
        tenant: TenantId::from_bytes(o.tenant_id).unwrap(),
        namespace: NamespaceId::from_bytes(o.namespace_id).unwrap(),
        allocation: AllocationId::from_bytes(o.allocation_id).unwrap(),
        allocation_generation: o.allocation_generation,
        ops: StoreOps::WRITE.union(StoreOps::READ),
        writer_epoch: Some(7),
    };
    (st, sc)
}

/// Lane fan-out keeps SEAM-04 INV-PF-11 on every lane (XO, 10 Nov 2026): with four lanes per key, four 64 KiB PUTs
/// take four lanes in turn.
/// - DENY: every lane's sync fails (the point armed for four hits): every PUT is refused with `PF_FLUSH_FAILED` and
///   no receipt, and each failure is its own lane's (the point fires exactly four times, no sync retried).
/// - ALLOW: the next four PUTs take four fresh lanes (the failed ones dropped, never resumed); each receipt is issued
///   after its own lane's first covering sync (`sync_seq` 1) on its own segment, and every record reads back.
#[test]
fn every_fanned_out_lane_issues_a_receipt_only_after_its_own_covering_sync() {
    let o = owner(0xD5);
    let pool = Pool::new(&o);
    let (st, sc) = store_on(&pool, &o);
    let st = st.with_small_record_lanes(4);
    let rep = Representation {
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
    };
    let tlvs = [profile_context()];
    let put = |id: u64, p: &[u8]| {
        let recs = [nv_stx_encoded_store::store::RecordWrite {
            record_id: RecordId::from_bytes(test_id(0xB3, id)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(o.security_domain_id).unwrap(),
            representation: rep,
            logical_length: p.len() as u64,
            payload: p,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
        }];
        block_on(st.write_records(
            &sc,
            WriteBatch {
                lane: LaneClass::SmallActiveIngest,
                media: MediaClass::Nvme,
                records: &recs,
                stream: None,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        ))
    };
    let ps: Vec<Vec<u8>> = (0..8).map(|i| pattern(20 + i, 64 << 10)).collect();
    // DENY: every lane's sync fails, so no lane issues a receipt
    failpoints::arm(o.pool_id, Failpoint::Fdatasync, 4);
    for (i, p) in ps.iter().take(4).enumerate() {
        let e = put(i as u64, p).expect_err("a PUT whose lane's sync failed has no receipt");
        assert_eq!(e.code(), pf::PF_FLUSH_FAILED, "PUT {i}");
    }
    assert_eq!(
        failpoints::remaining(o.pool_id, Failpoint::Fdatasync),
        0,
        "one failed sync per lane, none retried"
    );
    assert_eq!(segments(&pool, &o), 4, "the four PUTs took four lanes");
    // ALLOW: four fresh lanes, each receipt after its own lane's first covering sync
    let rs: Vec<_> = ps
        .iter()
        .enumerate()
        .skip(4)
        .map(|(i, p)| put(i as u64, p).unwrap().remove(0))
        .collect();
    let segs: std::collections::HashSet<_> = rs.iter().map(|r| r.locator.segment_id).collect();
    assert_eq!(segs.len(), 4, "four lanes, four segments");
    assert_eq!(
        segments(&pool, &o),
        8,
        "the failed lanes were dropped, never resumed"
    );
    for (r, p) in rs.iter().zip(ps.iter().skip(4)) {
        assert_eq!(r.sync_seq, 1, "its own lane's first sync covers it");
        let mut buf = vec![0u8; p.len()];
        let back = block_on(st.read_record(
            &sc,
            ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            },
            &mut buf,
        ))
        .unwrap();
        assert_eq!(back.payload, &p[..]);
    }
    failpoints::disarm(o.pool_id);
}

/// Storage's `large_record_lanes` keeps SEAM-04 INV-PF-11 on every large-record lane: with two large-record lanes
/// per key, large PUTs (each over `FANOUT_MAX_PAYLOAD`) take the two lanes in turn.
/// - DENY: both lanes' syncs fail (the point armed for two hits): both PUTs are refused with `PF_FLUSH_FAILED` and no
///   receipt, each failure its own lane's (the point fires exactly twice, no sync retried), two segments.
/// - ALLOW: the next four PUTs take two fresh lanes in turn (the failed ones dropped, never resumed). Each receipt is
///   issued after its own lane's covering sync: the first two at `sync_seq` 1 on two distinct segments, the next two at
///   `sync_seq` 2 on the same two segments in the same order. Every record reads back.
#[test]
fn every_large_record_lane_issues_a_receipt_only_after_its_own_covering_sync() {
    use nv_stx_cp_014_xfs_store::store::FANOUT_MAX_PAYLOAD;
    // its own pool ID: failpoints are armed per pool, and the tests run in parallel
    let o = owner(0xD7);
    let pool = Pool::new(&o);
    let (st, sc) = store_on(&pool, &o);
    let st = st.with_large_record_lanes(2);
    let rep = Representation {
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
    };
    let tlvs = [profile_context()];
    let put = |id: u64, p: &[u8]| {
        let recs = [nv_stx_encoded_store::store::RecordWrite {
            record_id: RecordId::from_bytes(test_id(0xB4, id)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(o.security_domain_id).unwrap(),
            representation: rep,
            logical_length: p.len() as u64,
            payload: p,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
        }];
        block_on(st.write_records(
            &sc,
            WriteBatch {
                lane: LaneClass::LargeSequential,
                media: MediaClass::Nvme,
                records: &recs,
                stream: None,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        ))
    };
    let ps: Vec<Vec<u8>> = (0..6)
        .map(|i| pattern(40 + i, FANOUT_MAX_PAYLOAD + 1))
        .collect();
    // DENY: both lanes' syncs fail, so neither lane issues a receipt
    failpoints::arm(o.pool_id, Failpoint::Fdatasync, 2);
    for (i, p) in ps.iter().take(2).enumerate() {
        let e = put(i as u64, p).expect_err("a PUT whose lane's sync failed has no receipt");
        assert_eq!(e.code(), pf::PF_FLUSH_FAILED, "PUT {i}");
    }
    assert_eq!(
        failpoints::remaining(o.pool_id, Failpoint::Fdatasync),
        0,
        "one failed sync per lane, none retried"
    );
    assert_eq!(segments(&pool, &o), 2, "the two PUTs took two lanes");
    // ALLOW: two fresh lanes in turn, each receipt after its own lane's covering sync
    let rs: Vec<_> = ps
        .iter()
        .enumerate()
        .skip(2)
        .map(|(i, p)| put(i as u64, p).unwrap().remove(0))
        .collect();
    assert_ne!(rs[0].locator.segment_id, rs[1].locator.segment_id);
    assert_eq!(rs[0].locator.segment_id, rs[2].locator.segment_id);
    assert_eq!(rs[1].locator.segment_id, rs[3].locator.segment_id);
    let seqs: Vec<u64> = rs.iter().map(|r| r.sync_seq).collect();
    assert_eq!(seqs, vec![1, 1, 2, 2], "each lane's own syncs, in order");
    assert_eq!(
        segments(&pool, &o),
        4,
        "the failed lanes were dropped, never resumed"
    );
    for (r, p) in rs.iter().zip(ps.iter().skip(2)) {
        let mut buf = vec![0u8; p.len()];
        let back = block_on(st.read_record(
            &sc,
            ReadRequest {
                record_id: r.record_id,
                security_domain: r.security_domain,
                locator: r.locator,
                range: None,
            },
            &mut buf,
        ))
        .unwrap();
        assert_eq!(back.payload, &p[..]);
    }
    failpoints::disarm(o.pool_id);
}

/// S6.29 q121, the PUT size gate (XO's condition): a `WriteIo::Direct` batch keeps SEAM-04 INV-PF-11. `O_DIRECT`
/// changes how the bytes reach the file, never when a receipt is issued. The pool's `data_write_direct` is off, so
/// only the hint sends the record direct.
/// - DENY: the batch's record is written `O_DIRECT` (counted) and its covering sync fails: the PUT is refused
///   `PF_FLUSH_FAILED` with no receipt; the direct write alone never earns one.
/// - ALLOW: the next `Direct` PUT is written `O_DIRECT` on a fresh lane, its receipt follows that lane's first covering
///   sync, and it reads back.
#[test]
fn a_direct_hinted_batch_issues_no_receipt_before_its_covering_sync() {
    use nv_stx_cp_014_xfs_store::data_io::{DataIo, ReadAdvice, ReadMode};
    use nv_stx_encoded_store::store::WriteIo;
    let o = owner(0xD6);
    let pool = Pool::new(&o);
    let (st, sc) = store_on(&pool, &o);
    let st = st.with_data_io(DataIo {
        read_mode: ReadMode::Buffered,
        write_dontneed: false,
        direct_min_bytes: 65_536,
        write_direct: false,
        // no background zeroing: the only syncs are the ones this test counts
        zero_ahead: false,
        // q121: no reader advice; this test counts syncs, not reads
        read_advice: ReadAdvice::None,
        random_below_bytes: 0,
        read_prefetch_bytes: 0,
    });
    let rep = Representation {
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
    };
    let tlvs = [profile_context()];
    let put = |id: u64, p: &[u8]| {
        let recs = [nv_stx_encoded_store::store::RecordWrite {
            record_id: RecordId::from_bytes(test_id(0xB4, id)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(o.security_domain_id).unwrap(),
            representation: rep,
            logical_length: p.len() as u64,
            payload: p,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
        }];
        block_on(st.write_records(
            &sc,
            WriteBatch {
                lane: LaneClass::LargeSequential,
                media: MediaClass::Nvme,
                records: &recs,
                stream: None,
                io: WriteIo::Direct,
            },
        ))
    };
    let (pa, pb) = (pattern(9, 1 << 20), pattern(10, 1 << 20));
    // DENY: written O_DIRECT, its sync fails: no receipt
    failpoints::arm(o.pool_id, Failpoint::Fdatasync, 1);
    let e = put(0, &pa).expect_err("a Direct batch whose sync failed has no receipt");
    assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
    let s = st.data_io_stats();
    assert!(
        !s.direct_write_refused && s.direct_writes == 1,
        "harness: the record went O_DIRECT before its failed sync: {s:?}"
    );
    // ALLOW: the next Direct PUT, on a fresh lane, after that lane's first covering sync
    let r = put(1, &pb).unwrap();
    assert_eq!(st.data_io_stats().direct_writes, 2);
    assert_eq!(segments(&pool, &o), 2, "the failed lane was dropped");
    assert_eq!(r[0].sync_seq, 1, "the fresh lane's first sync covers it");
    let mut buf = vec![0u8; pb.len()];
    let back = block_on(st.read_record(
        &sc,
        ReadRequest {
            record_id: r[0].record_id,
            security_domain: r[0].security_domain,
            locator: r[0].locator,
            range: None,
        },
        &mut buf,
    ))
    .unwrap();
    assert_eq!(back.payload, &pb[..]);
    failpoints::disarm(o.pool_id);
}

/// A second security domain: a batch holding records of both domains is two lane groups.
const DOMAIN_B: [u8; 16] = [0x5B; 16];

/// One write batch of `records` (id, domain, payload) through `st` under `sc`.
fn write_batch(
    st: &XfsStore,
    sc: &StoreScope,
    records: &[(u64, [u8; 16], &[u8])],
) -> Result<Vec<nv_stx_encoded_store::receipt::DurabilityReceipt>, NvStxError> {
    let rep = Representation {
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
    };
    let tlvs = [profile_context()];
    let recs: Vec<_> = records
        .iter()
        .map(|(id, domain, p)| nv_stx_encoded_store::store::RecordWrite {
            record_id: RecordId::from_bytes(test_id(0xB6, *id)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(*domain).unwrap(),
            representation: rep,
            logical_length: p.len() as u64,
            payload: p,
            tlvs: &tlvs,
            staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
        })
        .collect();
    block_on(st.write_records(
        sc,
        WriteBatch {
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records: &recs,
            stream: None,
            io: nv_stx_encoded_store::store::WriteIo::Pool,
        },
    ))
}

/// #3177 review M1: the write path's fd-limit retry is the failing lane group's own, never the whole batch's (a group
/// already durable is never written twice). Domain A's lane exists (one PUT); then a batch of two groups, A then B,
/// whose B lane creation meets the fd limit (`pf.lane.create_emfile`). The oracle is the segment files on disk: the
/// old whole-batch retry, after the relief sealed A's idle lane, wrote A's group again on a second A segment.
/// - ALLOW (1 hit): the batch succeeds; A's group is written once, on A's first segment, and B's on a fresh lane after
///   the relief: two segment files in all. Every record reads back.
/// - DENY (2 hits, B fails again after the relief): the batch fails as the fd-limit internal error (`ERR_INTERNAL`,
///   never a throttle), the point fired exactly twice, and A's group was still written once: no second A segment and no
///   B segment.
#[test]
fn an_fd_limit_lane_creation_retries_its_own_group_and_never_rewrites_an_earlier_one() {
    for (tag, hits) in [(0xD8u8, 1u32), (0xD9, 2)] {
        let o = owner(tag);
        let pool = Pool::new(&o);
        let (st, sc) = store_on(&pool, &o);
        let a = o.security_domain_id;
        let (p0, p1, p2) = (pattern(40, 4096), pattern(41, 8192), pattern(42, 8192));
        write_batch(&st, &sc, &[(0, a, &p0)]).unwrap();
        assert_eq!(segments(&pool, &o), 1, "A's lane");
        failpoints::arm(o.pool_id, Failpoint::LaneCreateEmfile, hits);
        let got = write_batch(&st, &sc, &[(1, a, &p1), (2, DOMAIN_B, &p2)]);
        assert_eq!(
            failpoints::remaining(o.pool_id, Failpoint::LaneCreateEmfile),
            0,
            "{hits}: every armed creation fired"
        );
        if hits == 1 {
            let rs = got.expect("ALLOW: the batch succeeds after one relief");
            assert_eq!(segments(&pool, &o), 2, "A's group written once; B's lane");
            assert_ne!(rs[0].locator.segment_id, rs[1].locator.segment_id);
            for (r, p) in rs.iter().zip([&p1, &p2]) {
                let mut buf = vec![0u8; p.len()];
                let back = block_on(st.read_record(
                    &sc,
                    ReadRequest {
                        record_id: r.record_id,
                        security_domain: r.security_domain,
                        locator: r.locator,
                        range: None,
                    },
                    &mut buf,
                ))
                .unwrap();
                assert_eq!(back.payload, &p[..]);
            }
        } else {
            let e = got.expect_err("DENY: still at the fd limit after the relief");
            assert_eq!(e.code(), nv_stx_errors::err::ERR_INTERNAL);
            assert_eq!(segments(&pool, &o), 1, "A's group written once, no B lane");
        }
        failpoints::disarm(o.pool_id);
    }
}
