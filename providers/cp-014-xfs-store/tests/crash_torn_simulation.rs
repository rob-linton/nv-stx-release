//! Option (A), MASTER_PLAN S6.20 item E5: a CRASH / TORN-WRITE SIMULATION of the start's crash-replay scan
//! (`XfsStore::scan_object_meta_bounded`) and its replay floor, on the build host's filesystem.
//!
//! This is NOT power-loss evidence. Nothing here cuts power: real power pulls are release-gate evidence on disposable
//! hardware behind a switched PDU (MASTER_PLAN; SEAM-04 §9.1). The test models what a crash can leave of the writes
//! after the last `fdatasync` that returned: any prefix of them (truncation), pages that never reached the medium (still
//! the zero-ahead's zeros), garbage in them, and out-of-order writeback (a later record whole, an earlier one not). It
//! never touches a byte at or below the end of the last acknowledged record (an `fdatasync` that returned made those
//! durable), which is the one property real hardware must supply and this test cannot prove.
//!
//! - `a_seeded_crash_loop_finds_every_acknowledged_carrier_exactly_once`: hundreds of seeded cut points. Every
//!   acknowledged carrier of the unsettled segment is found exactly once, nothing torn is reported as a record, the scan
//!   never fails, and the floor skips only the settled segment; a corrupt, unknown-version or missing floor scans in
//!   full (fail-safe).
//! - `an_unsupported_record_stops_the_scan_with_its_report_and_a_torn_one_does_not`: SEAM-04's rule, both halves.
//! - `a_torn_header_block_is_absent_and_a_foreign_header_stops_the_scan`.
//! - `the_floor_lists_only_closed_segments_that_exist`: rollover retirement, open lanes and vanished segments never
//!   listed, the commit-time bound only rises, and a missing `t/` writes nothing (fail-safe).
//!
//! Development evidence on the build host's filesystem: no durability qualification is claimed (flush profile 99,
//! `DevelopmentOnly`).
#![cfg(feature = "object-meta")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use common::*;
use nv_stx_cp_014_xfs_store::lane::{SegmentOwner, allocation_dir, segment_path};
use nv_stx_cp_014_xfs_store::replay_floor::FloorState;
use nv_stx_cp_014_xfs_store::store::{ObjectMetaScan, SegmentIdSource, XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedStore, RecordWrite, Representation, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::crc32c::crc32c_table;
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, FlushProfile, MediaClass, Qualification,
    encode_allocation_descriptor,
};
use nv_stx_format::object_meta::ObjectMetaV1;
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, DecodeOptions, ENCRYPTION_NONE, RecordKind,
    TLV_CRITICAL, TLV_IN_AAD, Tlv, decode_record_prefix,
};
use nv_stx_format::replay_floor::{FLOOR_FILE, ReplayFloorV1};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, NamespaceId, NodeId, RecordId, ScopedCapabilityId, SecurityDomainId,
    StagingLeaseId, TenantId,
};
use nv_stx_types::repr::ReprTag;

const CAPABILITY: [u8; 16] = [0xCA; 16];
const BASE_NS: i64 = 1_794_000_000_000_000_000;
/// The segment target: 1 MiB keeps the zero-ahead tail (capped at the target) small, so each of the seeded loop's
/// restores and scans touches about a megabyte.
const TARGET: u64 = 1 << 20;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// Segment IDs `test_id(tag, n)`: each store instance takes its own tag, so a restarted store never draws an ID an
/// earlier one used (production IDs are CSPRNG values, INV-PF-34).
struct Ids(u8, AtomicU64);
impl SegmentIdSource for Ids {
    fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
        Ok(test_id(self.0, self.1.fetch_add(1, Ordering::Relaxed)))
    }
}

/// splitmix64: the deterministic generator of the seeded loop (no crate, no OS entropy).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in `[lo, hi]`.
    fn within(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
}

/// A pool with `OWNER`'s active `ALLOC.desc` and the §3.4 `t/` directory (descriptor writes).
fn pool() -> Pool {
    let pool = Pool::new(&OWNER);
    let image = encode_allocation_descriptor(&AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: OWNER.allocation_id,
        pool_id: OWNER.pool_id,
        tenant_id: OWNER.tenant_id,
        namespace_id: OWNER.namespace_id,
        allocation_generation: OWNER.allocation_generation,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: CAPABILITY,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
    .unwrap();
    std::fs::write(
        pool.file(&format!(
            "{}/ALLOC.desc",
            allocation_dir(&OWNER.allocation_id)
        )),
        image,
    )
    .unwrap();
    std::fs::create_dir(pool.file("t")).unwrap();
    pool
}

fn store(pool: &Pool, tag: u8, target: u64) -> XfsStore {
    XfsStore::new(
        pool.root.try_clone().unwrap(),
        XfsStoreConfig {
            node: NodeId::from_bytes(NODE).unwrap(),
            pool_id: OWNER.pool_id,
            flush_profile: FlushProfile::DevelopmentUnqualified,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest([0xAD; 32]),
            record_alignment: ALIGN,
            check_block_size: CHECK_BLOCK,
            target_size_bytes: target,
            first_segment_generation: 1,
        },
        Arc::new(Ids(tag, AtomicU64::new(0))),
        Arc::new(RawCodes),
    )
}

fn scope(o: &SegmentOwner) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes(CAPABILITY).unwrap(),
        tenant: TenantId::from_bytes(o.tenant_id).unwrap(),
        namespace: NamespaceId::from_bytes(o.namespace_id).unwrap(),
        allocation: AllocationId::from_bytes(o.allocation_id).unwrap(),
        allocation_generation: o.allocation_generation,
        ops: StoreOps::WRITE.union(StoreOps::READ),
        writer_epoch: Some(7),
    }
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

/// The 1-sync OBJECT_META of PUT `n`: the carrier is the whole object.
fn meta(n: u64, len: usize) -> ObjectMetaV1 {
    ObjectMetaV1 {
        bucket: [0x11; 16],
        generation: test_id(0x47, n),
        commit_id: test_id(0x43, n),
        manifest_id: test_id(0x4D, n),
        policy_generation: 1,
        placement_generation: 1,
        committed_at_ns: BASE_NS + n as i64,
        logical_length: len as u64,
        sha256: [0x15; 32],
        etag: b"\"e\"".to_vec(),
        key: format!("key-{n}").into_bytes(),
        content_type: b"application/octet-stream".to_vec(),
        principal: vec![0x16; 59],
        user_metadata: Vec::new(),
        records: Vec::new(),
        carrier_is_object: true,
    }
}

/// One PUT: one record, durable when this returns (its `fdatasync` returned: acknowledged). `carrier: false` writes a
/// plain data record (no OBJECT_META).
fn put(
    st: &XfsStore,
    n: u64,
    len: usize,
    carrier: bool,
) -> (DurabilityReceipt, Option<ObjectMetaV1>) {
    let payload = pattern(n, len);
    let m = carrier.then(|| meta(n, len));
    let mut tlvs = vec![profile_context()];
    if let Some(m) = &m {
        tlvs.push(Tlv {
            typ: nv_stx_format::object_meta::TLV_OBJECT_META,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: m.encode().unwrap(),
        });
    }
    let rec = [RecordWrite {
        record_id: RecordId::from_bytes(test_id(0xA7, n)).unwrap(),
        kind: RecordKind::DataChunk,
        security_domain: SecurityDomainId::from_bytes(OWNER.security_domain_id).unwrap(),
        representation: raw_rep(),
        logical_length: len as u64,
        payload: &payload,
        tlvs: &tlvs,
        staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
    }];
    let batch = WriteBatch {
        lane: LaneClass::SmallActiveIngest,
        media: MediaClass::Nvme,
        records: &rec,
        stream: None,
    };
    let r = block_on(st.write_records(&scope(&OWNER), batch)).unwrap();
    (r.into_iter().next().unwrap(), m)
}

fn seg_file(pool: &Pool, segment: &[u8; 16]) -> PathBuf {
    pool.file(&segment_path(&OWNER.allocation_id, segment))
}

fn floor_file(pool: &Pool) -> PathBuf {
    pool.file(&format!(
        "{}/{FLOOR_FILE}",
        allocation_dir(&OWNER.allocation_id)
    ))
}

fn span_end(r: &DurabilityReceipt) -> u64 {
    r.locator.offset + u64::from(r.locator.span_len)
}

/// The receipt the scan rebuilds: the write's own, but for the lane counter (never on disk).
fn rebuilt(r: &DurabilityReceipt) -> DurabilityReceipt {
    DurabilityReceipt {
        sync_seq: 0,
        ..r.clone()
    }
}

/// A finished scan by a fresh store (as after a restart), which must not fail.
fn restart_scan(pool: &Pool, tag: u8) -> ObjectMetaScan {
    store(pool, tag, TARGET)
        .scan_object_meta_bounded(&scope(&OWNER))
        .unwrap_or_else(|e| panic!("the start failed: {e:?}"))
}

/// The byte ranges of `r`'s record in the segment image `seg`: prefix and payload, then the trailer (the oracle of
/// "nothing torn is reported", decoded from the bytes as written).
fn record_bytes(seg: &[u8], r: &DurabilityReceipt) -> [(usize, usize); 2] {
    let off = r.locator.offset as usize;
    let end = span_end(r) as usize;
    let p = decode_record_prefix(&seg[off..end], &RawCodes, DecodeOptions::default())
        .unwrap()
        .prefix_len;
    let trailer = nv_stx_format::record::TRAILER_LEN;
    [
        (off, off + p + r.stored_length as usize),
        (end - trailer, end),
    ]
}

struct Written {
    receipt: DurabilityReceipt,
    meta: Option<ObjectMetaV1>,
}

#[test]
fn a_seeded_crash_loop_finds_every_acknowledged_carrier_exactly_once() {
    let pool = pool();
    let sc = scope(&OWNER);
    // run 1: six acknowledged PUTs, then a start whose replay settles them all (the floor lists their segment)
    let settled: Vec<Written> = {
        let st = store(&pool, 0x51, TARGET);
        let v: Vec<Written> = (0..6)
            .map(|n| {
                let (receipt, meta) = put(&st, n, 1000 + 3000 * n as usize, true);
                Written { receipt, meta }
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let s1 = settled[0].receipt.locator.segment_id;
    {
        let st = store(&pool, 0x52, TARGET);
        let scan = st.scan_object_meta_bounded(&sc).unwrap();
        assert_eq!(scan.floor, FloorState::Absent);
        assert_eq!(scan.metas.len(), 6);
        assert_eq!(scan.scanned, vec![s1]);
        assert!(
            st.advance_replay_floor(&sc, &scan.scanned, BASE_NS + 5)
                .unwrap()
        );
    }
    // run 2: eight acknowledged PUTs in a new segment, then the PUTs a crash catches in flight: their writes are in the
    // file and the test treats their sync as never returned (they are what the damage below may hit)
    let (acked, unacked, s2) = {
        let st = store(&pool, 0x53, TARGET);
        let acked: Vec<Written> = (100..108)
            .map(|n| {
                let (receipt, meta) = put(&st, n, 1 + 2500 * (n as usize - 99), true);
                Written { receipt, meta }
            })
            .collect();
        let unacked: Vec<Written> = [
            (200, 5000, true),
            (201, 7000, false),
            (202, 9000, true),
            (203, 300, true),
        ]
        .into_iter()
        .map(|(n, len, carrier)| {
            let (receipt, meta) = put(&st, n, len, carrier);
            Written { receipt, meta }
        })
        .collect();
        st.quiesce_zero_ahead();
        let s2 = acked[0].receipt.locator.segment_id;
        assert_ne!(s2, s1, "a restarted store opens a new segment");
        assert!(
            acked
                .iter()
                .chain(&unacked)
                .all(|w| w.receipt.locator.segment_id == s2)
        );
        (acked, unacked, s2)
    };
    let path = seg_file(&pool, &s2);
    let orig = std::fs::read(&path).unwrap();
    let orig_len = orig.len() as u64;
    let floor_orig = std::fs::read(floor_file(&pool)).unwrap();
    // the synced prefix ends at the last acknowledged record: the damage never reaches below it
    let lo = span_end(&acked.last().unwrap().receipt);
    let records_end = span_end(&unacked.last().unwrap().receipt);
    let hi = orig_len.min(records_end + 65_536);
    assert!(orig_len >= records_end && lo < records_end);
    let restore = || {
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(lo).unwrap();
        f.set_len(orig_len).unwrap();
        f.write_all_at(&orig[lo as usize..hi as usize], lo).unwrap();
        std::fs::write(floor_file(&pool), &floor_orig).unwrap();
    };
    let mut rng = Rng(0x00E5_C0DE_0000_0001);
    let mut torn_seen = 0usize;
    let mut unacked_found = 0usize;
    const ITERATIONS: u64 = 400;
    for i in 0..ITERATIONS {
        restore();
        // harness health: the restore really put the original bytes back
        assert_eq!(
            std::fs::read(&path).unwrap(),
            orig,
            "iteration {i}: restore"
        );
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mode = rng.within(0, 4);
        match mode {
            // a prefix of the in-flight writes reached the medium: truncated anywhere from the synced end to EOF
            0 => f.set_len(rng.within(lo, orig_len)).unwrap(),
            // garbage in an in-flight range
            1 => {
                let a = rng.within(lo, hi - 1);
                let b = rng.within(a + 1, hi.min(a + 8192));
                let junk: Vec<u8> = (a..b).map(|_| rng.next() as u8).collect();
                f.write_all_at(&junk, a).unwrap();
            }
            // pages that never reached the medium: still zeros (the zero-ahead's)
            2 => {
                let a = rng.within(lo, hi - 1).div_ceil(4096) * 4096;
                let n = 4096 * rng.within(1, 3);
                if a < hi {
                    f.write_all_at(&vec![0u8; n.min(hi - a) as usize], a)
                        .unwrap();
                }
            }
            // out-of-order writeback: one in-flight record (not the last) damaged, the later ones whole
            3 => {
                let u = &unacked[rng.within(0, unacked.len() as u64 - 2) as usize].receipt;
                let a = rng.within(u.locator.offset, span_end(u) - 1);
                let b = rng.within(a + 1, span_end(u));
                let junk: Vec<u8> = (a..b).map(|_| rng.next() as u8).collect();
                f.write_all_at(&junk, a).unwrap();
            }
            // both: garbage before a cut
            _ => {
                let cut = rng.within(lo, hi);
                if cut > lo {
                    let a = rng.within(lo, cut - 1);
                    let junk: Vec<u8> = (a..cut).map(|_| rng.next() as u8).collect();
                    f.write_all_at(&junk, a).unwrap();
                }
                f.set_len(cut).unwrap();
            }
        }
        drop(f);
        // every few iterations the floor itself is damaged, of an unknown version, or gone: a full scan
        let floor_case = match i % 13 {
            3 => {
                let mut b = floor_orig.clone();
                let at = rng.within(0, b.len() as u64 - 1) as usize;
                b[at] ^= 1 << rng.within(0, 7);
                std::fs::write(floor_file(&pool), b).unwrap();
                "corrupt"
            }
            7 => {
                let mut b = floor_orig.clone();
                b[8] = 2;
                let n = b.len() - 4;
                let crc = crc32c_table(0, &b[..n]);
                b[n..].copy_from_slice(&crc.to_le_bytes());
                std::fs::write(floor_file(&pool), b).unwrap();
                "unknown version"
            }
            11 => {
                std::fs::remove_file(floor_file(&pool)).unwrap();
                "missing"
            }
            _ => "valid",
        };
        let scan = restart_scan(&pool, 0x60 + (i % 32) as u8);
        let mut found: BTreeMap<[u8; 16], usize> = BTreeMap::new();
        for (m, _) in &scan.metas {
            *found.entry(m.generation).or_default() += 1;
        }
        // nothing is reported twice
        assert!(
            found.values().all(|c| *c == 1),
            "iteration {i}: a carrier listed twice"
        );
        if floor_case == "valid" {
            assert!(matches!(scan.floor, FloorState::Loaded(_)), "iteration {i}");
            assert_eq!(
                scan.skipped, 1,
                "iteration {i}: the settled segment is skipped"
            );
            assert_eq!(scan.scanned, vec![s2]);
            // the settled segment's metas are not re-read (they were published before the floor listed them)
            for w in &settled {
                assert!(!found.contains_key(&w.meta.as_ref().unwrap().generation));
            }
        } else {
            // fail-safe: an unusable or missing floor reads every segment, the settled one included
            assert!(
                scan.floor.loaded().is_none(),
                "iteration {i} ({floor_case})"
            );
            if floor_case == "unknown version" {
                assert_eq!(
                    scan.floor,
                    FloorState::Invalid {
                        code: pf::PF_FORMAT_UNSUPPORTED
                    }
                );
            }
            if floor_case == "missing" {
                assert_eq!(scan.floor, FloorState::Absent);
            }
            assert_eq!(scan.skipped, 0, "iteration {i} ({floor_case})");
            for w in &settled {
                assert_eq!(found.get(&w.meta.as_ref().unwrap().generation), Some(&1));
            }
        }
        // every acknowledged carrier of the unsettled segment is found exactly once, with its own receipt
        for w in &acked {
            let m = w.meta.as_ref().unwrap();
            assert_eq!(
                found.get(&m.generation),
                Some(&1),
                "iteration {i} mode {mode}: an acknowledged PUT was lost"
            );
            assert!(scan.metas.contains(&(m.clone(), rebuilt(&w.receipt))));
        }
        // no torn record is reported: an in-flight carrier is listed only when its record bytes (prefix, payload,
        // trailer; the alignment padding is no record byte) are on disk exactly as written
        let now = std::fs::read(&path).unwrap();
        for w in &unacked {
            let Some(m) = &w.meta else { continue };
            if found.contains_key(&m.generation) {
                for (a, b) in record_bytes(&orig, &w.receipt) {
                    assert!(
                        now.len() >= b && now[a..b] == orig[a..b],
                        "iteration {i} mode {mode}: a torn record was reported"
                    );
                }
                assert!(scan.metas.contains(&(m.clone(), rebuilt(&w.receipt))));
                unacked_found += 1;
            }
        }
        // only carriers this test wrote are ever reported
        let known =
            settled.len() + acked.len() + unacked.iter().filter(|w| w.meta.is_some()).count();
        assert!(scan.metas.len() <= known);
        torn_seen += scan.torn.len();
    }
    // harness health: the loop really produced torn tails, and also left some in-flight records whole
    assert!(
        torn_seen > ITERATIONS as usize / 4,
        "only {torn_seen} torn tails in {ITERATIONS} cuts"
    );
    assert!(unacked_found > 0, "no in-flight record ever survived whole");
}

/// The prefix length of the record of `r` on disk, decoded by the format crate.
fn prefix_len(pool: &Pool, r: &DurabilityReceipt) -> usize {
    let mut f = std::fs::File::open(seg_file(pool, &r.locator.segment_id)).unwrap();
    let mut b = vec![0u8; 32 * 1024];
    f.seek(SeekFrom::Start(r.locator.offset)).unwrap();
    let n = f.read(&mut b).unwrap();
    decode_record_prefix(&b[..n], &RawCodes, DecodeOptions::default())
        .unwrap()
        .prefix_len
}

/// Sets the record's reserved u16 at 158 and, with `reseal`, recomputes its prefix CRC (bytes 184..188 taken as
/// zero, the byte-table oracle): a CRC-valid record that breaks a field rule (a newer or corrupt writer's), or without
/// it the same edit as a torn prefix.
fn break_reserved(pool: &Pool, r: &DurabilityReceipt, reseal: bool) {
    let n = prefix_len(pool, r);
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(seg_file(pool, &r.locator.segment_id))
        .unwrap();
    let mut p = vec![0u8; n];
    f.read_exact_at(&mut p, r.locator.offset).unwrap();
    p[158] = 1;
    if reseal {
        p[184..188].fill(0);
        let crc = crc32c_table(0, &p);
        p[184..188].copy_from_slice(&crc.to_le_bytes());
    }
    f.seek(SeekFrom::Start(r.locator.offset)).unwrap();
    f.write_all(&p).unwrap();
}

#[test]
fn an_unsupported_record_stops_the_scan_with_its_report_and_a_torn_one_does_not() {
    let pool = pool();
    let sc = scope(&OWNER);
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0x71, TARGET);
        let v = (0..3)
            .map(|n| {
                let (r, m) = put(&st, n, 6000, true);
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let path = seg_file(&pool, &w[0].0.locator.segment_id);
    let orig = std::fs::read(&path).unwrap();
    // PRESERVE: the untouched segment lists all three
    assert_eq!(restart_scan(&pool, 0x72).metas.len(), 3);
    // DENY: a CRC-valid record the reader cannot accept stops the start, reporting its segment and offset
    break_reserved(&pool, &w[1].0, true);
    let e = store(&pool, 0x73, TARGET)
        .scan_object_meta_bounded(&sc)
        .unwrap_err();
    assert_eq!(e.error.code(), pf::PF_FORMAT_UNSUPPORTED);
    let stop = e.stop.expect("a report");
    assert_eq!(
        (stop.segment_id, stop.offset, stop.code),
        (
            w[1].0.locator.segment_id,
            w[1].0.locator.offset,
            pf::PF_FORMAT_UNSUPPORTED
        )
    );
    // the scan cut nothing
    assert_eq!(std::fs::read(&path).unwrap().len(), orig.len());
    // the full (floor-less) scan stops the same way
    assert_eq!(
        store(&pool, 0x74, TARGET)
            .scan_object_meta_blocking(&sc)
            .unwrap_err()
            .code(),
        pf::PF_FORMAT_UNSUPPORTED
    );
    // a torn tail: the same edit to the last record without the CRC is an incomplete write, absent, and the start
    // goes on with the records before it
    std::fs::write(&path, &orig).unwrap();
    break_reserved(&pool, &w[2].0, false);
    let scan = restart_scan(&pool, 0x75);
    assert_eq!(
        scan.metas,
        vec![
            (w[0].1.clone(), rebuilt(&w[0].0)),
            (w[1].1.clone(), rebuilt(&w[1].0))
        ]
    );
    assert_eq!(scan.torn.len(), 1);
    assert_eq!(
        (scan.torn[0].offset, scan.torn[0].code),
        (w[2].0.locator.offset, pf::PF_CHECKSUM_MISMATCH)
    );
    // a payload byte of the last carrier flipped, prefix and trailer whole (out-of-order writeback): absent too
    let mut after = orig.clone();
    after[record_bytes(&orig, &w[2].0)[0].1 - 100] ^= 0x40;
    std::fs::write(&path, &after).unwrap();
    let scan = restart_scan(&pool, 0x76);
    assert_eq!(scan.metas.len(), 2);
    assert_eq!(scan.torn.len(), 1);
    assert_eq!(scan.torn[0].offset, w[2].0.locator.offset);
}

#[test]
fn a_torn_header_block_is_absent_and_a_foreign_header_stops_the_scan() {
    let pool = pool();
    let sc = scope(&OWNER);
    let (r, m) = {
        let st = store(&pool, 0x81, TARGET);
        let (r, m) = put(&st, 1, 5000, true);
        st.quiesce_zero_ahead();
        (r, m.unwrap())
    };
    // segments created by a crashed Lane::create: their header never became durable (short, then all zeros)
    let torn_short = test_id(0x82, 0);
    let torn_zero = test_id(0x82, 1);
    for (id, len) in [(torn_short, 100usize), (torn_zero, 4096)] {
        let p = seg_file(&pool, &id);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, vec![0u8; len]).unwrap();
    }
    let scan = restart_scan(&pool, 0x83);
    assert_eq!(scan.metas, vec![(m, rebuilt(&r))]);
    let mut torn: Vec<[u8; 16]> = scan.torn.iter().map(|t| t.segment_id).collect();
    torn.sort_unstable();
    assert_eq!(torn, vec![torn_short, torn_zero]);
    assert!(scan.torn.iter().all(|t| t.offset == 0));
    // they hold nothing to replay: settled with the real one
    assert_eq!(scan.scanned.len(), 3);
    // DENY: a CRC-valid header that names another segment (a file copied under another name) stops the start
    let foreign = test_id(0x82, 2);
    let p = seg_file(&pool, &foreign);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::copy(seg_file(&pool, &r.locator.segment_id), &p).unwrap();
    let e = store(&pool, 0x84, TARGET)
        .scan_object_meta_bounded(&sc)
        .unwrap_err();
    let stop = e.stop.unwrap();
    assert_eq!(
        (stop.segment_id, stop.offset, stop.code),
        (foreign, 0, pf::PF_OWNERSHIP_MISMATCH)
    );
}

#[test]
fn the_floor_lists_only_closed_segments_that_exist() {
    let pool = pool();
    let sc = scope(&OWNER);
    // a 64 KiB target: 20,000-byte PUTs fill a segment within four, so the lane rolls over once
    let st = store(&pool, 0x91, 65_536);
    let first: Vec<DurabilityReceipt> = (0..4).map(|n| put(&st, n, 20_000, true).0).collect();
    let s_a = first[0].locator.segment_id;
    let s_b = first[3].locator.segment_id;
    assert_ne!(s_a, s_b, "the lane rolled over");
    assert!(
        first
            .iter()
            .all(|r| r.locator.segment_id == s_a || r.locator.segment_id == s_b)
    );
    let in_b: Vec<DurabilityReceipt> = first
        .iter()
        .filter(|r| r.locator.segment_id == s_b)
        .map(rebuilt)
        .collect();
    // the closed segment is retired, the open one is not
    assert_eq!(st.take_retired(), vec![(OWNER.allocation_id, s_a)]);
    assert!(st.take_retired().is_empty());
    // the caller names the closed one, the open one and one not on disk: only the closed one is listed
    let gone = test_id(0x92, 0);
    assert!(
        st.advance_replay_floor(&sc, &[s_a, s_b, gone], BASE_NS + 9)
            .unwrap()
    );
    let f = ReplayFloorV1::decode(&std::fs::read(floor_file(&pool)).unwrap()).unwrap();
    assert_eq!(f.segments, vec![s_a]);
    assert_eq!((f.floor_seq, f.max_committed_at_ns), (1, BASE_NS + 9));
    assert_eq!(f.allocation_id, OWNER.allocation_id);
    // nothing new and no higher bound: no write; a lower bound never lowers it
    assert!(!st.advance_replay_floor(&sc, &[s_a], BASE_NS + 9).unwrap());
    assert!(!st.advance_replay_floor(&sc, &[], BASE_NS).unwrap());
    assert!(st.advance_replay_floor(&sc, &[], BASE_NS + 10).unwrap());
    let f = ReplayFloorV1::decode(&std::fs::read(floor_file(&pool)).unwrap()).unwrap();
    assert_eq!(
        (f.segments.clone(), f.floor_seq, f.max_committed_at_ns),
        (vec![s_a], 2, BASE_NS + 10)
    );
    st.quiesce_zero_ahead();
    drop(st);
    // after a restart the closed segment is skipped and the open one read: its PUT is found
    let scan = restart_scan(&pool, 0x93);
    assert_eq!(scan.skipped, 1);
    assert_eq!(scan.scanned, vec![s_b]);
    assert_eq!(
        scan.metas
            .iter()
            .map(|(_, r)| r.clone())
            .collect::<Vec<_>>(),
        in_b
    );
    // a listed segment that was reclaimed since is dropped at the next write
    std::fs::remove_file(seg_file(&pool, &s_a)).unwrap();
    let st = store(&pool, 0x94, TARGET);
    assert!(st.advance_replay_floor(&sc, &[s_b], BASE_NS).unwrap());
    let f = ReplayFloorV1::decode(&std::fs::read(floor_file(&pool)).unwrap()).unwrap();
    assert_eq!(
        (f.segments, f.max_committed_at_ns),
        (vec![s_b], BASE_NS + 10)
    );
    // fail-safe: without `t/` nothing is written and the old floor stays
    let before = std::fs::read(floor_file(&pool)).unwrap();
    std::fs::remove_dir(pool.file("t")).unwrap();
    assert!(st.advance_replay_floor(&sc, &[s_b], BASE_NS + 99).is_err());
    assert_eq!(std::fs::read(floor_file(&pool)).unwrap(), before);
    // a floor of another allocation generation is ignored, never trusted
    let other = ReplayFloorV1 {
        allocation_generation: OWNER.allocation_generation + 1,
        ..ReplayFloorV1::decode(&before).unwrap()
    };
    std::fs::write(floor_file(&pool), other.encode().unwrap()).unwrap();
    let scan = restart_scan(&pool, 0x95);
    assert_eq!(
        scan.floor,
        FloorState::OtherGeneration {
            allocation_generation: OWNER.allocation_generation + 1
        }
    );
    assert_eq!(scan.skipped, 0);
}
