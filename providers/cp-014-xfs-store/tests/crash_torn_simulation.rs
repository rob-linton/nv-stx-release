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
//! - `damage_inside_an_acknowledged_record_skips_only_that_record_and_reports_it`: a media flip in an acknowledged
//!   carrier's payload or trailer is damage, not a tail: every later carrier is replayed exactly once.
//! - `a_damaged_prefix_quarantines_every_record_the_resync_reaches`: the resync path and its stated cost.
//! - `a_record_forged_inside_a_payload_is_never_published`: a client payload shaped like a record (CRC32C is no MAC)
//!   is never parsed on the trusted chain, and once a resync reaches it, it is quarantined, never published.
//! - `the_tail_is_silent_only_when_the_file_ends_inside_a_span_or_is_all_zero`: a flip in the segment's LAST
//!   acknowledged carrier is damage, non-zero bytes after the last good record are an unverified tail, and only a
//!   cut inside a span or an all-zero tail is silent.
//! - `garbage_over_the_fields_checked_before_the_crc_is_no_record_and_never_stops_the_start`: the codec's pre-CRC
//!   unsupported answers count only when the prefix CRC verifies.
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
use nv_stx_cp_014_xfs_store::lane::{SegmentOwner, TornSeal, allocation_dir, segment_path};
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
        sha256: Some([0x15; 32]),
        etag: b"\"e\"".to_vec(),
        key: format!("key-{n}").into_bytes(),
        content_type: b"application/octet-stream".to_vec(),
        principal: vec![0x16; 59],
        user_metadata: Vec::new(),
        tags: Vec::new(),
        records: Vec::new(),
        // the codec writes v9 only (q143 = B), which carries the audit fields
        audit: Some(nv_stx_format::object_meta::MetaAudit {
            request_id: test_id(0x52, n),
            audit_event_id: test_id(0x45, n),
        }),
        part: None,
        complete: None,
        earlier: Vec::new(),
        chain: None,
        condition: None,
        dedup_key_version: None,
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
    put_with(st, n, &pattern(n, len), carrier.then(|| meta(n, len)))
}

/// One PUT of record `test_id(0xA7, n)` with the given payload (the object's bytes) and OBJECT_META, if any.
fn put_with(
    st: &XfsStore,
    n: u64,
    payload: &[u8],
    m: Option<ObjectMetaV1>,
) -> (DurabilityReceipt, Option<ObjectMetaV1>) {
    let len = payload.len();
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
        payload,
        tlvs: &tlvs,
        staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
    }];
    let batch = WriteBatch {
        lane: LaneClass::SmallActiveIngest,
        media: MediaClass::Nvme,
        records: &rec,
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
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
    let mut damage_seen = 0usize;
    let mut quarantine_seen = 0usize;
    let mut tail_unverified_seen = 0usize;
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
        // the byte range modes 1-3 rewrote, and mode 3's record
        let mut changed: Option<(u64, u64)> = None;
        let mut u_idx: Option<usize> = None;
        match mode {
            // a prefix of the in-flight writes reached the medium: truncated anywhere from the synced end to 64 KiB past
            // the last record (most cuts inside the in-flight records, where a tear can fall in a prefix or a span)
            0 => f.set_len(rng.within(lo, hi)).unwrap(),
            // garbage in an in-flight range
            1 => {
                let a = rng.within(lo, hi - 1);
                let b = rng.within(a + 1, hi.min(a + 8192));
                let junk: Vec<u8> = (a..b).map(|_| rng.next() as u8).collect();
                f.write_all_at(&junk, a).unwrap();
                changed = Some((a, b));
            }
            // pages that never reached the medium: still zeros (the zero-ahead's)
            2 => {
                let a = rng.within(lo, hi - 1).div_ceil(4096) * 4096;
                let n = 4096 * rng.within(1, 3);
                if a < hi {
                    f.write_all_at(&vec![0u8; n.min(hi - a) as usize], a)
                        .unwrap();
                    changed = Some((a, a + n.min(hi - a)));
                }
            }
            // out-of-order writeback: one in-flight record (not the last) damaged, the later ones whole
            3 => {
                let k = rng.within(0, unacked.len() as u64 - 2) as usize;
                u_idx = Some(k);
                let u = &unacked[k].receipt;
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
            // a segment with damage, quarantined records or an unverified tail is never settled (every start reports it
            // again); B5-11 (pilot review M1): nor is a torn one until the storage kernel seals it
            let reported = !scan.damaged.is_empty()
                || !scan.quarantined.is_empty()
                || !scan.tail_unverified.is_empty()
                || !scan.torn.is_empty();
            assert_eq!(
                scan.scanned,
                if reported { vec![] } else { vec![s2] },
                "iteration {i}"
            );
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
        // damage, quarantine and unverified tails (XO HIGHs), against an oracle decoded from the bytes as written:
        // `intact` = every byte the scan verifies is on disk as written (prefix and trailer; the payload too for a
        // carrier, the only payload the scan reads), `prefix_ok` = the prefix is
        let at = |(a, b): (usize, usize)| now.len() >= b && now[a..b] == orig[a..b];
        let intact = |w: &Written| {
            let [body, trailer] = record_bytes(&orig, &w.receipt);
            let prefix = (body.0, body.1 - w.receipt.stored_length as usize);
            at(trailer)
                && if w.meta.is_some() {
                    at(body)
                } else {
                    at(prefix)
                }
        };
        let prefix_ok = |w: &Written| {
            let [body, _] = record_bytes(&orig, &w.receipt);
            at((body.0, body.1 - w.receipt.stored_length as usize))
        };
        let zero_from = |x: usize| now.get(x..).is_none_or(|t| t.iter().all(|b| *b == 0));
        let whole_span = |w: &Written| now.len() as u64 >= span_end(&w.receipt);
        // only in the unsettled segment and only past the synced prefix: no acknowledged record is ever reported here
        for d in scan.damaged.iter().chain(&scan.quarantined) {
            assert_eq!(d.segment_id, s2, "iteration {i} mode {mode}");
            assert!(
                d.offset >= lo,
                "iteration {i} mode {mode}: an acked record damaged"
            );
        }
        // damage with a record ID is exactly a record whose prefix is whole and whose whole span is on disk but does
        // not verify; damage without one is the gap before a resync hit
        for d in &scan.damaged {
            if d.record_id.is_some() {
                let w = unacked
                    .iter()
                    .find(|w| w.receipt.locator.offset == d.offset)
                    .unwrap_or_else(|| panic!("iteration {i} mode {mode}: damaged {d:?}"));
                assert_eq!(d.record_id, Some(*w.receipt.record_id.as_bytes()));
                assert!(
                    prefix_ok(w) && whole_span(w) && !intact(w),
                    "iteration {i} mode {mode}: {d:?}"
                );
            } else {
                assert!(
                    scan.quarantined
                        .iter()
                        .any(|q| q.offset == d.offset + d.len),
                    "iteration {i} mode {mode}: a resync gap with no hit after it"
                );
            }
        }
        // an unverified tail: one per segment at most, in s2 past the synced prefix, over bytes that are not all zero
        assert!(scan.tail_unverified.len() <= 1, "iteration {i} mode {mode}");
        for t in &scan.tail_unverified {
            assert!(
                t.segment_id == s2 && t.offset >= lo,
                "iteration {i} mode {mode}"
            );
            assert!(
                !zero_from(t.offset as usize),
                "iteration {i} mode {mode}: {t:?}"
            );
            tail_unverified_seen += 1;
        }
        let quiet = scan.damaged.is_empty()
            && scan.quarantined.is_empty()
            && scan.tail_unverified.is_empty();
        // never silent about what could be acknowledged: silence only where the file ends inside the first record
        // that does not verify, or every byte from it (or from the end of the records) is zero
        let first_bad = unacked.iter().find(|w| !intact(w));
        if quiet {
            let silent_ok = match first_bad {
                None => zero_from(records_end as usize),
                Some(b) => !whole_span(b) || zero_from(b.receipt.locator.offset as usize),
            };
            assert!(silent_ok, "iteration {i} mode {mode}: a silent loss");
        }
        // no whole chain record is lost: an intact carrier is listed when every record before it has a whole prefix
        // and its whole span on disk (the chain steps over each by its verified length)
        for (k, w) in unacked.iter().enumerate() {
            if !unacked[..k].iter().all(|u| prefix_ok(u) && whole_span(u)) {
                break;
            }
            if let (Some(m), true) = (&w.meta, intact(w)) {
                assert_eq!(
                    found.get(&m.generation),
                    Some(&1),
                    "iteration {i} mode {mode}: a whole chain carrier was not listed"
                );
            }
        }
        // per mode: truncation is quiet; zero pages that touch no verified byte are quiet; garbage confined to the
        // zero-ahead tail is one unverified tail at the end of the records; an in-flight record damaged with the later
        // ones whole is reported from its own offset
        match (mode, changed, u_idx) {
            (0, _, _) => assert!(quiet, "iteration {i}: truncation reported {scan:?}"),
            (2, Some(_), _) if first_bad.is_none() => {
                assert!(quiet, "iteration {i}: zero pages reported")
            }
            (1, Some((a, _)), _) if a >= records_end && !zero_from(records_end as usize) => {
                assert!(scan.damaged.is_empty() && scan.quarantined.is_empty());
                assert_eq!(
                    scan.tail_unverified
                        .iter()
                        .map(|t| t.offset)
                        .collect::<Vec<_>>(),
                    vec![records_end],
                    "iteration {i}"
                );
            }
            (3, _, Some(k)) if !intact(&unacked[k]) => {
                assert_eq!(
                    scan.damaged.first().map(|d| d.offset),
                    Some(unacked[k].receipt.locator.offset),
                    "iteration {i}"
                );
                assert!(scan.tail_unverified.is_empty(), "iteration {i}");
            }
            _ => {}
        }
        if !scan.damaged.is_empty() {
            damage_seen += 1;
        }
        // the resync never invents a record: each quarantined one is an in-flight record this test wrote, whole, and
        // none is ever published
        for q in &scan.quarantined {
            let w = unacked
                .iter()
                .find(|w| w.receipt.locator.offset == q.offset)
                .unwrap_or_else(|| panic!("iteration {i} mode {mode}: quarantined {q:?}"));
            assert!(intact(w), "iteration {i} mode {mode}");
            assert_eq!(q.record_id, Some(*w.receipt.record_id.as_bytes()));
            assert!(
                scan.metas
                    .iter()
                    .all(|(_, r)| r.locator.offset != q.offset || r.locator.segment_id != s2),
                "iteration {i} mode {mode}: a quarantined record was listed"
            );
            quarantine_seen += 1;
        }
        torn_seen += scan.torn.len();
    }
    // harness health: every outcome ran (silent tears, damage, resync quarantine, unverified tails), the loop really
    // damaged the in-flight tail in a large share of its cuts, and it left some in-flight records whole
    assert!(torn_seen > 0, "the loop never produced a silent tear");
    assert!(damage_seen > 0, "the loop never produced damage");
    assert!(quarantine_seen > 0, "the loop never reached a resync");
    assert!(
        tail_unverified_seen > 0,
        "the loop never left an unverified tail"
    );
    let tails = torn_seen + tail_unverified_seen + damage_seen;
    assert!(
        tails > ITERATIONS as usize / 4,
        "only {tails} torn, unverified or damaged tails in {ITERATIONS} cuts"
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

/// XO follow-up to the promotion's review M3, and its HIGH on 78bda90b7: a stop the caller quarantined (refused on
/// consecutive start attempts) no longer stops the scan. ALLOW (good, poison, good): the poison record's span, known
/// from its CRC-verified prefix, is the only thing quarantined, and both good carriers around it are listed; the
/// segment stays off the floor and nothing is cut. DENY: a quarantine entry naming another offset changes nothing, and
/// the stop still stops the scan.
#[test]
fn a_quarantined_stop_is_reported_and_the_scan_goes_on() {
    let pool = pool();
    let sc = scope(&OWNER);
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0x91, TARGET);
        let v = (0..3)
            .map(|n| {
                let (r, m) = put(&st, n, 6000, true);
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let seg = w[1].0.locator.segment_id;
    let path = seg_file(&pool, &seg);
    break_reserved(&pool, &w[1].0, true);
    let broken = std::fs::read(&path).unwrap();
    // DENY: another offset of the same segment quarantines nothing
    let other = std::collections::BTreeSet::from([(seg, w[0].0.locator.offset)]);
    let e = store(&pool, 0x92, TARGET)
        .scan_object_meta_bounded_quarantining(&sc, &other)
        .unwrap_err();
    assert_eq!(
        e.stop.map(|s| (s.segment_id, s.offset)),
        Some((seg, w[1].0.locator.offset))
    );
    // ALLOW: the stop's own (segment, offset) quarantines it and the scan answers
    let q = std::collections::BTreeSet::from([(seg, w[1].0.locator.offset)]);
    let scan = store(&pool, 0x93, TARGET)
        .scan_object_meta_bounded_quarantining(&sc, &q)
        .unwrap();
    assert_eq!(
        scan.metas
            .iter()
            .map(|(m, _)| m.clone())
            .collect::<Vec<_>>(),
        vec![w[0].1.clone(), w[2].1.clone()],
        "both good carriers, before and after the poison"
    );
    assert_eq!(
        scan.quarantined
            .iter()
            .map(|q| (q.segment_id, q.offset, q.len, q.record_id))
            .collect::<Vec<_>>(),
        vec![(
            seg,
            w[1].0.locator.offset,
            u64::from(w[1].0.locator.span_len),
            None
        )],
        "the poison's own span only"
    );
    assert!(scan.damaged.is_empty());
    assert!(!scan.scanned.contains(&seg), "never settled");
    assert_eq!(std::fs::read(&path).unwrap(), broken, "nothing cut");
}

/// The other half of the XO HIGH on 78bda90b7: a record whose prefix CRC does not verify (its length untrusted) in
/// the middle keeps E5's resync behaviour, whether or not the caller names it: the gap is damage, the record resync
/// finds after it is quarantined (never listed), and only the carrier before it is listed.
#[test]
fn a_crc_broken_middle_record_keeps_the_resync_rule_under_quarantine() {
    let pool = pool();
    let sc = scope(&OWNER);
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0x94, TARGET);
        let v = (0..3)
            .map(|n| {
                let (r, m) = put(&st, n, 6000, true);
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let seg = w[1].0.locator.segment_id;
    break_reserved(&pool, &w[1].0, false);
    for (tag, q) in [
        (0x95u8, std::collections::BTreeSet::new()),
        (
            0x96u8,
            std::collections::BTreeSet::from([(seg, w[1].0.locator.offset)]),
        ),
    ] {
        let scan = store(&pool, tag, TARGET)
            .scan_object_meta_bounded_quarantining(&sc, &q)
            .unwrap();
        assert_eq!(
            scan.metas
                .iter()
                .map(|(m, _)| m.clone())
                .collect::<Vec<_>>(),
            vec![w[0].1.clone()]
        );
        assert_eq!(
            scan.damaged
                .iter()
                .map(|d| (d.offset, d.record_id))
                .collect::<Vec<_>>(),
            vec![(w[1].0.locator.offset, None)]
        );
        assert_eq!(
            scan.quarantined
                .iter()
                .map(|q| (q.offset, q.record_id))
                .collect::<Vec<_>>(),
            vec![(w[2].0.locator.offset, Some(*w[2].0.record_id.as_bytes()))]
        );
        assert!(!scan.scanned.contains(&seg));
    }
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
    // the same edit to the last record without the CRC: a prefix that does not verify, its bytes on disk and nothing
    // whole after it. A torn write and a damaged acknowledged prefix look alike, so it is not silent (XO HIGH #3): the
    // start goes on with the records before it and reports the tail as unverified, never published
    std::fs::write(&path, &orig).unwrap();
    break_reserved(&pool, &w[2].0, false);
    let seg = w[0].0.locator.segment_id;
    let first_two = vec![
        (w[0].1.clone(), rebuilt(&w[0].0)),
        (w[1].1.clone(), rebuilt(&w[1].0)),
    ];
    let scan = restart_scan(&pool, 0x75);
    assert_eq!(scan.metas, first_two);
    assert_eq!(
        scan.tail_unverified
            .iter()
            .map(|t| (t.segment_id, t.offset, t.code))
            .collect::<Vec<_>>(),
        vec![(seg, w[2].0.locator.offset, pf::PF_CHECKSUM_MISMATCH)]
    );
    assert!(scan.torn.is_empty() && scan.damaged.is_empty() && scan.quarantined.is_empty());
    assert!(scan.scanned.is_empty(), "an unverified tail never settles");
}

/// S6.21 3e, the SEAM-05 owner's condition 4 (downgrade): a reader refuses a carrier whose condition section it
/// cannot read; it never replays it as an unconditional PUT. ALLOW: a conditional carrier (sections bit 4,
/// expect-absent) round-trips through the store, and the start's scan returns it with its condition. DENY: the same
/// carrier with a sections bit this reader does not define (bit 6 since S6.21 3f(i) defined bit 5; it is to this reader
/// what bit 4 is to a pre-3e one, whose mask 0x0F the format crate pins in
/// `s621_3e_bit_4_is_outside_the_pre_3e_sections_mask`), its prefix CRC resealed, stops the start
/// `PF_FORMAT_UNSUPPORTED` with its report, and the scan cuts nothing.
#[test]
fn s621_3e_a_carrier_whose_condition_its_reader_cannot_read_stops_the_start() {
    use nv_stx_format::object_meta::{FIXED, MetaCondition};
    // the v9 sections byte's condition bit (bit 4)
    const SECTION_CONDITION: u8 = 1 << 4;
    let pool = pool();
    let sc = scope(&OWNER);
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0xB1, TARGET);
        let v = (0..3)
            .map(|n| {
                let mut m = meta(n, 6000);
                if n == 1 {
                    m.condition = Some(MetaCondition::ExpectAbsent);
                }
                let (r, m) = put_with(&st, n, &pattern(n, 6000), Some(m));
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    // ALLOW: all three, the middle one with its condition
    let scan = restart_scan(&pool, 0xB2);
    assert_eq!(
        scan.metas
            .iter()
            .map(|(m, _)| m.clone())
            .collect::<Vec<_>>(),
        w.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>()
    );
    assert_eq!(scan.metas[1].0.condition, Some(MetaCondition::ExpectAbsent));
    // DENY: an undefined sections bit in the conditional carrier, CRC-valid
    let r = &w[1].0;
    let path = seg_file(&pool, &r.locator.segment_id);
    let len_before = std::fs::read(&path).unwrap().len();
    let n = prefix_len(&pool, r);
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut p = vec![0u8; n];
    f.read_exact_at(&mut p, r.locator.offset).unwrap();
    let value = w[1].1.encode().unwrap();
    let at = p
        .windows(value.len())
        .position(|x| x == value.as_slice())
        .expect("the value sits in the prefix's TLV area")
        + FIXED;
    assert_eq!(
        p[at] & SECTION_CONDITION,
        SECTION_CONDITION,
        "its sections byte"
    );
    // bit 6: undefined (bit 5 is S6.21 3f(i)'s dedup section)
    p[at] |= 0x40;
    p[184..188].fill(0);
    let crc = crc32c_table(0, &p);
    p[184..188].copy_from_slice(&crc.to_le_bytes());
    f.write_all_at(&p, r.locator.offset).unwrap();
    // the trailer repeats the prefix CRC (§3.8): written as a writer that knew the bit would have (its own CRC too), so
    // the record is complete and verified, and only the OBJECT_META field rule can refuse it
    let trailer_at = span_end(r) - nv_stx_format::record::TRAILER_LEN as u64;
    let mut t = [0u8; nv_stx_format::record::TRAILER_LEN];
    f.read_exact_at(&mut t, trailer_at).unwrap();
    t[32..36].copy_from_slice(&crc.to_le_bytes());
    let own = crc32c_table(0, &t[..44]);
    t[44..48].copy_from_slice(&own.to_le_bytes());
    f.write_all_at(&t, trailer_at).unwrap();
    let e = store(&pool, 0xB3, TARGET)
        .scan_object_meta_bounded(&sc)
        .unwrap_err();
    assert_eq!(e.error.code(), pf::PF_FORMAT_UNSUPPORTED);
    let stop = e.stop.expect("a report");
    assert_eq!(
        (stop.segment_id, stop.offset, stop.code),
        (
            r.locator.segment_id,
            r.locator.offset,
            pf::PF_FORMAT_UNSUPPORTED
        )
    );
    assert_eq!(
        std::fs::read(&path).unwrap().len(),
        len_before,
        "the scan cut nothing"
    );
    assert_eq!(
        store(&pool, 0xB4, TARGET)
            .scan_object_meta_blocking(&sc)
            .unwrap_err()
            .code(),
        pf::PF_FORMAT_UNSUPPORTED
    );
}

/// S6.21 3f(i), the SEAM-05 owner's condition 2 (fingerprint integrity) at the store. Three one-sync carriers; the
/// middle one is a dedup bucket's: PROFILE_CONTEXT, a non-critical `DEDUP_FINGERPRINT` (CP-009's 34-byte value) and an
/// OBJECT_META with the dedup section (key version 5).
/// - ALLOW: the start's scan returns all three, the middle with its key version, and `read_with_tlv_blocking` returns
///   its fingerprint value byte for byte from the verified header (with the record's own receipt).
/// - DENY: one byte of that fingerprint value flipped on disk (no CRC resealed, as any corruption leaves it): the
///   record's prefix no longer verifies (`prefix_crc32c` covers the TLV area, SEAM-04 §3.8), so the scan never lists the
///   carrier (nothing to replay or index) and never settles its segment, and the TLV read refuses it.
#[cfg(feature = "object-meta")]
#[test]
fn s621_3f_a_dedup_carriers_fingerprint_is_read_verified_and_a_flipped_one_is_never_replayed() {
    use nv_stx_encoded_store::store::ReadRequest;
    use nv_stx_format::record::TLV_DEDUP_FINGERPRINT;
    let mut fp = vec![0x01, 0x06];
    fp.extend((0u8..32).map(|i| i ^ 0x5C));
    let pool = pool();
    let sc = scope(&OWNER);
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0xC1, TARGET);
        let v = (0..3)
            .map(|n| {
                let mut m = meta(n, 6000);
                let mut tlvs = vec![profile_context()];
                if n == 1 {
                    m.dedup_key_version = Some(5);
                    tlvs.push(Tlv {
                        typ: TLV_DEDUP_FINGERPRINT,
                        flags: 0,
                        value: fp.clone(),
                    });
                }
                tlvs.push(Tlv {
                    typ: nv_stx_format::object_meta::TLV_OBJECT_META,
                    flags: TLV_CRITICAL | TLV_IN_AAD,
                    value: m.encode().unwrap(),
                });
                let payload = pattern(n, 6000);
                let rec = [RecordWrite {
                    record_id: RecordId::from_bytes(test_id(0xA7, n)).unwrap(),
                    kind: RecordKind::DataChunk,
                    security_domain: SecurityDomainId::from_bytes(OWNER.security_domain_id)
                        .unwrap(),
                    representation: raw_rep(),
                    logical_length: payload.len() as u64,
                    payload: &payload,
                    tlvs: &tlvs,
                    staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
                }];
                let batch = WriteBatch {
                    lane: LaneClass::SmallActiveIngest,
                    media: MediaClass::Nvme,
                    records: &rec,
                    stream: None,
                    io: nv_stx_encoded_store::store::WriteIo::Pool,
                };
                let r = block_on(st.write_records(&sc, batch)).unwrap().remove(0);
                (r, m)
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    // ALLOW: the scan lists all three, the middle with its dedup key version
    let scan = restart_scan(&pool, 0xC2);
    assert_eq!(
        scan.metas
            .iter()
            .map(|(m, _)| m.clone())
            .collect::<Vec<_>>(),
        w.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>()
    );
    assert_eq!(scan.metas[1].0.dedup_key_version, Some(5));
    let r = &w[1].0;
    let req = || ReadRequest {
        record_id: r.record_id,
        security_domain: r.security_domain,
        locator: r.locator,
        range: None,
    };
    let st = store(&pool, 0xC3, TARGET);
    let mut buf = vec![0u8; r.stored_length as usize];
    let (got, n, value) = st
        .read_with_tlv_blocking(&sc, req(), &mut buf, TLV_DEDUP_FINGERPRINT)
        .unwrap();
    assert_eq!(value.as_deref(), Some(fp.as_slice()), "the verified value");
    assert_eq!(
        (got.record_id, got.locator, n),
        (r.record_id, r.locator, 6000)
    );
    assert_eq!(buf, pattern(1, 6000));
    // PRESERVE: a carrier without the TLV answers none
    let r0 = &w[0].0;
    let mut b0 = vec![0u8; r0.stored_length as usize];
    let req0 = ReadRequest {
        record_id: r0.record_id,
        security_domain: r0.security_domain,
        locator: r0.locator,
        range: None,
    };
    let (_, _, none) = st
        .read_with_tlv_blocking(&sc, req0, &mut b0, TLV_DEDUP_FINGERPRINT)
        .unwrap();
    assert_eq!(none, None);
    drop(st);
    // DENY: one byte of the fingerprint value flipped on disk
    let path = seg_file(&pool, &r.locator.segment_id);
    let len_before = std::fs::read(&path).unwrap().len();
    let plen = prefix_len(&pool, r);
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut p = vec![0u8; plen];
    f.read_exact_at(&mut p, r.locator.offset).unwrap();
    let at = p
        .windows(fp.len())
        .position(|x| x == fp.as_slice())
        .expect("the fingerprint value sits in the prefix's TLV area")
        + 7;
    p[at] ^= 0x10;
    f.write_all_at(&p[at..at + 1], r.locator.offset + at as u64)
        .unwrap();
    drop(f);
    let scan = store(&pool, 0xC4, TARGET).scan_object_meta_bounded(&sc);
    let scan = match scan {
        Ok(s) => s,
        // a stop with its report is never a replay either
        Err(e) => {
            assert!(e.stop.is_some(), "a report: {:?}", e.error.code());
            return;
        }
    };
    assert!(
        !scan
            .metas
            .iter()
            .any(|(m, _)| m.commit_id == w[1].1.commit_id),
        "a flipped fingerprint's carrier is never listed for replay"
    );
    assert!(
        !scan.scanned.contains(&r.locator.segment_id),
        "its segment never settles"
    );
    let mut buf = vec![0u8; r.stored_length as usize];
    assert!(
        store(&pool, 0xC5, TARGET)
            .read_with_tlv_blocking(&sc, req(), &mut buf, TLV_DEDUP_FINGERPRINT)
            .is_err(),
        "the TLV read refuses the record"
    );
    assert_eq!(
        std::fs::read(&path).unwrap().len(),
        len_before,
        "nothing cut"
    );
}

#[test]
fn the_tail_is_silent_only_when_the_file_ends_inside_a_span_or_is_all_zero() {
    let pool = pool();
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0xD1, TARGET);
        let v = (0..3)
            .map(|n| {
                let (r, m) = put(&st, n, 6000, true);
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let seg = w[0].0.locator.segment_id;
    let path = seg_file(&pool, &seg);
    let orig = std::fs::read(&path).unwrap();
    let all: Vec<_> = w.iter().map(|(r, m)| (m.clone(), rebuilt(r))).collect();
    let first_two = all[..2].to_vec();
    let last = &w[2].0;
    let quiet = |s: &ObjectMetaScan| {
        s.damaged.is_empty() && s.quarantined.is_empty() && s.tail_unverified.is_empty()
    };
    // DENY (XO HIGH #3): one payload byte of the FINAL acknowledged carrier flipped, its whole span on disk and
    // nothing after it on the chain. Not a silent tear: damage with its record ID, never published, never settled
    let mut img = orig.clone();
    img[record_bytes(&orig, last)[0].1 - 100] ^= 0x40;
    std::fs::write(&path, &img).unwrap();
    let scan = restart_scan(&pool, 0xD2);
    assert_eq!(scan.metas, first_two);
    assert_eq!(
        scan.damaged
            .iter()
            .map(|d| (d.segment_id, d.offset, d.len, d.record_id))
            .collect::<Vec<_>>(),
        vec![(
            seg,
            last.locator.offset,
            u64::from(last.locator.span_len),
            Some(*last.record_id.as_bytes())
        )]
    );
    assert!(scan.torn.is_empty() && scan.tail_unverified.is_empty() && scan.quarantined.is_empty());
    assert!(scan.scanned.is_empty());
    // the same for a flipped trailer byte
    let mut img = orig.clone();
    img[span_end(last) as usize - 20] ^= 0x40;
    std::fs::write(&path, &img).unwrap();
    let scan = restart_scan(&pool, 0xD3);
    assert_eq!(scan.metas, first_two);
    assert_eq!(scan.damaged.len(), 1);
    assert_eq!(scan.damaged[0].record_id, Some(*last.record_id.as_bytes()));
    // DENY: non-zero bytes after the last good record that form no prefix (and no record whole after them): counted
    // as tail_unverified at the end of the chain, nothing published from them, nothing cut
    let mut img = orig.clone();
    let junk_at = span_end(last) as usize + 700;
    img[junk_at..junk_at + 64].fill(0xA5);
    std::fs::write(&path, &img).unwrap();
    let scan = restart_scan(&pool, 0xD4);
    assert_eq!(scan.metas, all);
    assert_eq!(
        scan.tail_unverified
            .iter()
            .map(|t| (t.segment_id, t.offset))
            .collect::<Vec<_>>(),
        vec![(seg, span_end(last))]
    );
    assert!(scan.damaged.is_empty() && scan.quarantined.is_empty() && scan.scanned.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), img, "nothing cut");
    // PRESERVE: the file ends inside the last record's span (after its prefix, inside its prefix, inside its magic):
    // a silent tear, nothing reported, the segment settles
    // the absolute end of the last record's prefix, decoded from the bytes as written
    let p = record_bytes(&orig, last)[0].1 - last.stored_length as usize;
    for cut in [
        span_end(last) as usize - 1,
        p + 10,
        p - 30,
        last.locator.offset as usize + 5,
    ] {
        std::fs::write(&path, &orig[..cut]).unwrap();
        let scan = restart_scan(&pool, 0xD5);
        assert_eq!(scan.metas, first_two, "cut at {cut}");
        assert!(quiet(&scan), "cut at {cut}: {scan:?}");
        assert_eq!(
            scan.torn
                .iter()
                .map(|t| (t.segment_id, t.offset))
                .collect::<Vec<_>>(),
            vec![(seg, last.locator.offset)],
            "cut at {cut}"
        );
        // B5-11 (pilot review M1): a torn segment is not settled until the storage kernel seals it
        assert!(scan.scanned.is_empty(), "cut at {cut}");
    }
    // PRESERVE: an all-zero tail (the last record's pages never reached the medium): silent, the end of the log
    let mut img = orig.clone();
    img[last.locator.offset as usize..].fill(0);
    std::fs::write(&path, &img).unwrap();
    let scan = restart_scan(&pool, 0xD6);
    assert_eq!(scan.metas, first_two);
    assert!(quiet(&scan) && scan.torn.is_empty());
    assert_eq!(scan.scanned, vec![seg]);
}

/// Flips one bit at absolute offset `at` of segment `segment`.
fn flip(pool: &Pool, segment: &[u8; 16], at: u64) {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(seg_file(pool, segment))
        .unwrap();
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, at).unwrap();
    b[0] ^= 0x10;
    f.write_all_at(&b, at).unwrap();
}

/// Five acknowledged carriers in one segment (store tag `tag`), synced and quiesced.
fn five_acked(pool: &Pool, tag: u8) -> Vec<(DurabilityReceipt, ObjectMetaV1)> {
    let st = store(pool, tag, TARGET);
    let v = (0..5)
        .map(|n| {
            let (r, m) = put(&st, n, 7000 + 1000 * n as usize, true);
            (r, m.unwrap())
        })
        .collect();
    st.quiesce_zero_ahead();
    v
}

#[test]
fn garbage_over_the_fields_checked_before_the_crc_is_no_record_and_never_stops_the_start() {
    // the codec answers unsupported for header_format_version (bytes 8..10) and fixed_header_len (10..12) before its
    // prefix CRC; SEAM-04 §3.8 lets only the span-locating length evidence precede the CRC, so crash garbage there is a
    // prefix that does not verify, never a refused start (XO, q79)
    let pool = pool();
    let sc = scope(&OWNER);
    let w = five_acked(&pool, 0xE1);
    let seg = w[0].0.locator.segment_id;
    let path = seg_file(&pool, &seg);
    let orig = std::fs::read(&path).unwrap();
    let all: Vec<_> = w.iter().map(|(r, m)| (m.clone(), rebuilt(r))).collect();
    let garble = |r: &DurabilityReceipt| {
        let mut img = orig.clone();
        let o = r.locator.offset as usize;
        img[o + 8..o + 12].copy_from_slice(&[0xFF; 4]);
        std::fs::write(&path, &img).unwrap();
    };
    // DENY: on the last record (its whole span on disk, nothing after it): an unverified tail, the scan returns Ok
    garble(&w[4].0);
    let scan = store(&pool, 0xE2, TARGET)
        .scan_object_meta_bounded(&sc)
        .unwrap_or_else(|e| panic!("garbage over bytes 8..12 stopped the start: {e:?}"));
    assert_eq!(scan.metas, all[..4].to_vec());
    assert_eq!(
        scan.tail_unverified
            .iter()
            .map(|t| (t.segment_id, t.offset, t.code))
            .collect::<Vec<_>>(),
        vec![(seg, w[4].0.locator.offset, pf::PF_CHECKSUM_MISMATCH)]
    );
    assert!(scan.damaged.is_empty() && scan.quarantined.is_empty() && scan.torn.is_empty());
    assert!(scan.scanned.is_empty());
    // the same garbage mid-chain: resync, the gap is damage with no record ID, the later records are quarantined
    garble(&w[1].0);
    let scan = restart_scan(&pool, 0xE3);
    assert_eq!(scan.metas, all[..1].to_vec());
    assert_eq!(
        scan.damaged
            .iter()
            .map(|d| (d.offset, d.len, d.record_id))
            .collect::<Vec<_>>(),
        vec![(
            w[1].0.locator.offset,
            w[2].0.locator.offset - w[1].0.locator.offset,
            None
        )]
    );
    assert_eq!(
        scan.quarantined
            .iter()
            .map(|q| (q.offset, q.record_id))
            .collect::<Vec<_>>(),
        w[2..]
            .iter()
            .map(|(r, _)| (r.locator.offset, Some(*r.record_id.as_bytes())))
            .collect::<Vec<_>>()
    );
    assert!(scan.tail_unverified.is_empty());
    // PRESERVE: a CRC-valid record whose header_format_version is one this reader does not know (a newer writer's,
    // resealed with its CRC) still stops the start with its report: the pre-check tells it from garbage by the CRC
    let r = &w[1].0;
    let o = r.locator.offset as usize;
    let p = record_bytes(&orig, r)[0].1 - r.stored_length as usize;
    let mut img = orig.clone();
    img[o + 8..o + 10].copy_from_slice(&2u16.to_le_bytes());
    img[o + 184..o + 188].fill(0);
    let crc = crc32c_table(0, &img[o..p]);
    img[o + 184..o + 188].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(&path, &img).unwrap();
    let e = store(&pool, 0xE4, TARGET)
        .scan_object_meta_bounded(&sc)
        .unwrap_err();
    let stop = e.stop.expect("a report");
    assert_eq!(
        (stop.segment_id, stop.offset, stop.code),
        (seg, r.locator.offset, pf::PF_FORMAT_UNSUPPORTED)
    );
    assert_eq!(e.error.code(), pf::PF_FORMAT_UNSUPPORTED);
    assert_eq!(std::fs::read(&path).unwrap(), img, "nothing cut");
}

#[test]
fn damage_inside_an_acknowledged_record_skips_only_that_record_and_reports_it() {
    // DENY (XO HIGH #1): a media flip in the payload (or trailer) of an acknowledged carrier with acknowledged carriers
    // after it is not a tail tear: only that record is skipped, every later one is replayed exactly once, and the damage
    // is reported with its segment, offset, length and record ID
    for (what, tag) in [("payload", 0xA1u8), ("trailer", 0xA2u8)] {
        let pool = pool();
        let w = five_acked(&pool, tag);
        let seg = w[0].0.locator.segment_id;
        let orig = std::fs::read(seg_file(&pool, &seg)).unwrap();
        let [(_, payload_end), (trailer_at, _)] = record_bytes(&orig, &w[1].0);
        let at = if what == "payload" {
            payload_end - 100
        } else {
            trailer_at + 20
        };
        flip(&pool, &seg, at as u64);
        for start in 0..2u8 {
            // every start reports it again (the segment is never settled)
            let scan = restart_scan(&pool, tag + 0x10 + start);
            let want: Vec<_> = [0, 2, 3, 4]
                .iter()
                .map(|&k| (w[k].1.clone(), rebuilt(&w[k].0)))
                .collect();
            assert_eq!(scan.metas, want, "{what}: the later acknowledged carriers");
            assert_eq!(scan.damaged.len(), 1, "{what}");
            let d = scan.damaged[0];
            assert_eq!(
                (d.segment_id, d.offset, d.len, d.record_id),
                (
                    seg,
                    w[1].0.locator.offset,
                    u64::from(w[1].0.locator.span_len),
                    Some(*w[1].0.record_id.as_bytes())
                ),
                "{what}"
            );
            assert!(
                scan.quarantined.is_empty() && scan.torn.is_empty(),
                "{what}"
            );
            assert!(
                scan.scanned.is_empty(),
                "{what}: a damaged segment is never settled"
            );
        }
        // the scan changed nothing on disk
        let mut want = orig.clone();
        want[at] ^= 0x10;
        assert_eq!(std::fs::read(seg_file(&pool, &seg)).unwrap(), want);
    }
}

#[test]
fn a_damaged_prefix_quarantines_every_record_the_resync_reaches() {
    // XO HIGH #1 (resync path) and #2: a flip inside the PREFIX of an acknowledged carrier leaves its span unknown. The
    // resync finds the next whole record, but nothing proves a record reached that way ours, so it and every record
    // after it are quarantined: reported, never published. The records before the damage are replayed. This is the
    // stated cost: acknowledged records after a damaged prefix are reported, not replayed.
    let pool = pool();
    let w = five_acked(&pool, 0xB1);
    let seg = w[0].0.locator.segment_id;
    flip(&pool, &seg, w[1].0.locator.offset + 100);
    let scan = restart_scan(&pool, 0xB2);
    assert_eq!(scan.metas, vec![(w[0].1.clone(), rebuilt(&w[0].0))]);
    assert_eq!(scan.damaged.len(), 1);
    let d = scan.damaged[0];
    assert_eq!(
        (d.segment_id, d.offset, d.len, d.record_id),
        (
            seg,
            w[1].0.locator.offset,
            w[2].0.locator.offset - w[1].0.locator.offset,
            None
        ),
        "the gap to the resync point, with no record ID (its prefix did not verify)"
    );
    let q: Vec<_> = scan
        .quarantined
        .iter()
        .map(|q| (q.segment_id, q.offset, q.len, q.record_id))
        .collect();
    let want: Vec<_> = w[2..]
        .iter()
        .map(|(r, _)| {
            (
                seg,
                r.locator.offset,
                u64::from(r.locator.span_len),
                Some(*r.record_id.as_bytes()),
            )
        })
        .collect();
    assert_eq!(q, want);
    assert!(scan.torn.is_empty() && scan.scanned.is_empty());
}

/// The bytes of a well-formed forged record: a real carrier (valid magic, prefix CRC, payload and trailer) naming
/// another bucket, written by a store of the same owner, generation and segment ID as the victim's (`tag`, the same
/// ID sequence) after records shaped like the victim's first two, in a pool of its own. Returns the forged record's
/// bytes and the absolute offset where the victim's record 1 payload begins.
fn forged_record(tag: u8, victim_len: usize) -> (Vec<u8>, u64, [u8; 16]) {
    let pool = pool();
    let st = store(&pool, tag, TARGET);
    let (r0, _) = put(&st, 0, victim_len, true);
    let (r1, _) = put(&st, 1, victim_len, true);
    let forged_meta = ObjectMetaV1 {
        bucket: [0xEE; 16],
        key: b"forged".to_vec(),
        ..meta(900, 3000)
    };
    let (rf, _) = put_with(&st, 900, &pattern(900, 3000), Some(forged_meta));
    st.quiesce_zero_ahead();
    assert_eq!(r0.locator.segment_id, rf.locator.segment_id);
    let seg = std::fs::read(seg_file(&pool, &rf.locator.segment_id)).unwrap();
    let bytes = seg[rf.locator.offset as usize..span_end(&rf) as usize].to_vec();
    let payload_at = record_bytes(&seg, &r1)[0].1 as u64 - r1.stored_length;
    (bytes, payload_at, *rf.record_id.as_bytes())
}

#[test]
fn a_record_forged_inside_a_payload_is_never_published() {
    const TAG: u8 = 0xC1;
    const LEN: usize = 40_000;
    let (forged, payload_at, forged_id) = forged_record(TAG, LEN);
    // the client's object: the forged record at the first record-alignment boundary inside it
    let align = u64::from(ALIGN);
    let at = payload_at.div_ceil(align) * align;
    let pos = (at - payload_at) as usize;
    assert!(
        pos + forged.len() <= LEN,
        "the forged record fits the payload"
    );
    let mut object = vec![0x5Au8; LEN];
    object[pos..pos + forged.len()].copy_from_slice(&forged);
    let pool = pool();
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, TAG, TARGET);
        let v = (0..4u64)
            .map(|n| {
                let payload = if n == 1 {
                    object.clone()
                } else {
                    pattern(n, LEN)
                };
                let (r, m) = put_with(&st, n, &payload, Some(meta(n, LEN)));
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let seg = w[0].0.locator.segment_id;
    assert_eq!(
        record_bytes(&std::fs::read(seg_file(&pool, &seg)).unwrap(), &w[1].0)[0].1 as u64
            - w[1].0.stored_length,
        payload_at,
        "harness: the victim's payload sits where the forger measured it"
    );
    let all: Vec<_> = w.iter().map(|(r, m)| (m.clone(), rebuilt(r))).collect();
    // PRESERVE: a clean segment whose payload embeds the forged bytes: the trusted chain never parses a payload byte
    // as a record, so only the real carriers are listed and nothing is quarantined or damaged
    let scan = restart_scan(&pool, TAG + 1);
    assert_eq!(scan.metas, all);
    assert!(scan.damaged.is_empty() && scan.quarantined.is_empty() && scan.torn.is_empty());
    assert_eq!(scan.scanned, vec![seg]);
    // PRESERVE: a payload-only flip in the carrier holding the forged bytes skips only it (span known from its verified
    // prefix): every later carrier is replayed exactly once and the forged record is never parsed
    let first_payload_byte = payload_at;
    flip(&pool, &seg, first_payload_byte);
    let scan = restart_scan(&pool, TAG + 2);
    assert_eq!(
        scan.metas,
        vec![all[0].clone(), all[2].clone(), all[3].clone()]
    );
    assert_eq!(scan.damaged.len(), 1);
    assert_eq!(
        (scan.damaged[0].offset, scan.damaged[0].record_id),
        (w[1].0.locator.offset, Some(*w[1].0.record_id.as_bytes()))
    );
    assert!(scan.quarantined.is_empty());
    flip(&pool, &seg, first_payload_byte);
    // DENY (XO HIGH #2): the same carrier's PREFIX damaged. The resync lands on the forged record (CRC32C is no MAC: it
    // verifies whole), which names another bucket. It is quarantined and never published, and so is everything after it
    flip(&pool, &seg, w[1].0.locator.offset + 100);
    let scan = restart_scan(&pool, TAG + 3);
    assert!(
        scan.metas.iter().all(|(m, _)| m.bucket != [0xEE; 16]),
        "a forged record was published"
    );
    assert_eq!(scan.metas, vec![all[0].clone()]);
    assert_eq!(scan.damaged[0].offset, w[1].0.locator.offset);
    assert_eq!(scan.damaged[0].record_id, None);
    let fq = scan
        .quarantined
        .first()
        .expect("the forged record is reported");
    assert_eq!(
        (fq.segment_id, fq.offset, fq.len, fq.record_id),
        (seg, at, forged.len() as u64, Some(forged_id)),
        "quarantined: reached by resync, not provable"
    );
    // the real carriers after it are quarantined too (the stated cost), never listed
    for (r, _) in &w[2..] {
        assert!(
            scan.quarantined
                .iter()
                .any(|q| q.offset == r.locator.offset
                    && q.record_id == Some(*r.record_id.as_bytes()))
        );
    }
    assert!(scan.scanned.is_empty());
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

/// Storage's `large_record_lanes` (N = 2), crash and restart: six acknowledged large 1-sync carriers (each over
/// `FANOUT_MAX_PAYLOAD`) alternate over the key's two large-record lanes. The store is then dropped with both segments
/// open, unsealed and never closed (what a killed process leaves; only the zero-ahead is let settle so the image is
/// stable). A fresh store's start scan finds every acknowledged carrier exactly once, with the receipt the write
/// returned, on both lanes, reports nothing torn, damaged, quarantined or unverified, and reads every record back
/// byte for byte: nothing acknowledged is lost.
#[test]
fn acked_large_records_over_two_lanes_all_survive_a_crash_and_read_back_after_restart() {
    use nv_stx_cp_014_xfs_store::store::FANOUT_MAX_PAYLOAD;
    let pool = pool();
    let sc = scope(&OWNER);
    let st = store(&pool, 0xF1, 64 << 20).with_large_record_lanes(2);
    let acked: Vec<(DurabilityReceipt, ObjectMetaV1, usize)> = (0..6u64)
        .map(|n| {
            let len = FANOUT_MAX_PAYLOAD + 1 + 512 * n as usize;
            let (r, m) = put(&st, n, len, true);
            (r, m.unwrap(), len)
        })
        .collect();
    let seg = |i: usize| acked[i].0.locator.segment_id;
    assert_ne!(seg(0), seg(1), "two lanes");
    for i in 0..4 {
        assert_eq!(seg(i), seg(i + 2), "alternating over the two lanes");
    }
    // the crash: no seal, no close, both segments left open
    st.quiesce_zero_ahead();
    drop(st);
    let scan = restart_scan(&pool, 0xF2);
    assert!(
        scan.torn.is_empty()
            && scan.damaged.is_empty()
            && scan.quarantined.is_empty()
            && scan.tail_unverified.is_empty(),
        "a clean crash image: {:?} {:?} {:?} {:?}",
        scan.torn,
        scan.damaged,
        scan.quarantined,
        scan.tail_unverified
    );
    let mut found: Vec<_> = scan.metas.clone();
    found.sort_by_key(|(m, _)| m.commit_id);
    let mut want: Vec<_> = acked
        .iter()
        .map(|(r, m, _)| (m.clone(), rebuilt(r)))
        .collect();
    want.sort_by_key(|(m, _)| m.commit_id);
    assert_eq!(found, want, "every acknowledged carrier exactly once");
    let mut scanned = scan.scanned.clone();
    scanned.sort_unstable();
    let mut both = vec![seg(0), seg(1)];
    both.sort_unstable();
    assert_eq!(scanned, both, "both lanes' segments scanned in full");
    // and every record reads back through a fresh store
    let st = store(&pool, 0xF3, 64 << 20);
    for (n, (r, _, len)) in acked.iter().enumerate() {
        let mut buf = vec![0u8; *len];
        let back = st
            .read_blocking(
                &sc,
                nv_stx_encoded_store::store::ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            &back.payload[..],
            &pattern(n as u64, *len)[..],
            "record {n}"
        );
    }
}

/// S1.19 B5-11 (XO order, 16 November 2026; CT-PF-12, SEAM-04 §3.19): "recovery truncates to the last complete record
/// and seals". Three acknowledged records, then a fourth whose write the crash cut inside its header bytes (the bed's
/// `pf_tail.py truncate --class header`). After the start (a fresh store's crash-replay scan, as storage's start runs
/// it), the segment must end with a seal block whose `seal_index_offset` is the cut record's start, and the three
/// acknowledged records must still read back. The oracle is `pf_tail.py sealed`'s: the file's last 4 KiB decode as a
/// seal block.
#[test]
fn ct_pf_12_b5_11_a_tail_cut_inside_its_header_is_truncated_and_sealed_at_the_cut_record_by_the_start()
 {
    let pool = pool();
    let (acked, cut) = {
        let st = store(&pool, 0x91, TARGET);
        let acked: Vec<DurabilityReceipt> =
            (0..3).map(|n| put(&st, 900 + n, 6000, true).0).collect();
        let (cut, _) = put(&st, 903, 6000, true);
        st.quiesce_zero_ahead();
        (acked, cut)
    };
    let seg = cut.locator.segment_id;
    assert!(acked.iter().all(|r| r.locator.segment_id == seg));
    let path = seg_file(&pool, &seg);
    // the cut: 16 bytes into the last record's header (the crash never synced the rest)
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_len(cut.locator.offset + 16).unwrap();
    drop(f);
    let scan = restart_scan(&pool, 0x92);
    assert_eq!(
        scan.metas.len(),
        3,
        "the three acknowledged carriers are replayed"
    );
    // the acknowledged records read back first, so a red seal check below still shows whether anything acked was lost
    let st = store(&pool, 0x93, TARGET);
    for (i, r) in acked.iter().enumerate() {
        let mut buf = vec![0u8; 6000];
        let back = st
            .read_blocking(
                &scope(&OWNER),
                nv_stx_encoded_store::store::ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            &back.payload[..],
            &pattern(900 + i as u64, 6000)[..],
            "record {i}"
        );
    }
    // the start scan names the tear: the cut record's start (the storage kernel's recovery input)
    let torn = scan
        .torn
        .iter()
        .find(|t| t.segment_id == seg)
        .expect("the start scan reports the torn tail");
    assert_eq!(torn.offset, cut.locator.offset);
    // pilot review M1: a torn tail is not settled, so a restart before the kernel's seal finds it again
    assert!(
        !scan.scanned.contains(&seg),
        "the torn segment stays off the replay floor"
    );
    // the cut is inside the header, before its record_id: no directory key survives
    assert_eq!(
        st.torn_record_id(&scope(&OWNER), &seg, torn.offset)
            .unwrap(),
        None
    );
    let before = std::fs::read(&path).unwrap();
    let mut rc = scope(&OWNER);
    rc.ops = StoreOps::RECLAIM;
    // DENY: the truncation is destructive: a scope without RECLAIM writes nothing
    assert!(
        st.seal_torn_tail(&scope(&OWNER), &seg, torn.offset)
            .is_err()
    );
    // DENY: a cut that is not where the log of complete records ends writes nothing
    assert!(st.seal_torn_tail(&rc, &seg, torn.offset - 512).is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "nothing written by a refusal"
    );
    // §3.19 step 3: truncated to the last complete record and sealed there
    let sealed = st.seal_torn_tail(&rc, &seg, torn.offset).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let size = bytes.len();
    assert_eq!(sealed, TornSeal::Sealed(size as u64));
    assert!(
        size >= 8192 && size.is_multiple_of(4096),
        "the cut segment is not sealed, {size} bytes long; cut record at {}",
        cut.locator.offset
    );
    let block = nv_stx_format::segment::decode_seal_block(&bytes[size - 4096..])
        .unwrap_or_else(|e| panic!("the cut segment does not end with a seal block: {e:?}"));
    assert_eq!(
        block.seal_index_offset, cut.locator.offset,
        "sealed at the cut record's start"
    );
    // the seal verifies as any sealer's (verify_seal through the reader), a second call changes nothing, and the
    // acknowledged records still read back from the sealed segment
    let file = std::fs::File::open(&path).unwrap();
    let h = nv_stx_format::segment::decode_segment_header(&bytes[..4096], DecodeOptions::default())
        .unwrap();
    assert_eq!(
        nv_stx_cp_014_xfs_store::lane::sealed_tail(
            std::os::fd::AsFd::as_fd(&file),
            &h,
            size as u64,
            &RawCodes
        )
        .unwrap(),
        nv_stx_cp_014_xfs_store::lane::SealedTail::Sealed(cut.locator.offset)
    );
    assert_eq!(
        st.seal_torn_tail(&rc, &seg, torn.offset).unwrap(),
        TornSeal::AlreadySealed
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let st = store(&pool, 0x94, TARGET);
    for (i, r) in acked.iter().enumerate() {
        let mut buf = vec![0u8; 6000];
        let back = st
            .read_blocking(
                &scope(&OWNER),
                nv_stx_encoded_store::store::ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            &back.payload[..],
            &pattern(900 + i as u64, 6000)[..],
            "sealed: record {i}"
        );
    }
    // once sealed, the next start's scan ends clean and settles the segment
    let after = restart_scan(&pool, 0x95);
    assert!(after.torn.iter().all(|t| t.segment_id != seg));
    assert!(
        after.scanned.contains(&seg),
        "the sealed segment is settled"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// S6.26 (XO, 23 Nov 2026): the crash-replay scan reads the unsettled segments in parallel. The s626m B1 crash start
// scanned its 8 open lanes' segments (4 small-record, 4 large-record) one after another: 63,230 records, scan_ms 33,295.
// A REAL kill -9: the test binary runs itself again as a writer child over 4 + 4 lanes, and the parent SIGKILLs it
// while it writes. That is a process crash, not a power cut: the page cache survives it (see the module header).
// ---------------------------------------------------------------------------------------------------------------------

const KILL9_POOL: &str = "NVSTX_KILL9_POOL";
const KILL9_SMALL_LEN: &str = "NVSTX_KILL9_SMALL_LEN";
const KILL9_BATCH: &str = "NVSTX_KILL9_BATCH";
const KILL9_LARGE_EVERY: &str = "NVSTX_KILL9_LARGE_EVERY";
/// The child's segment target: no lane rolls over, so every segment is an open lane's when the kill lands (B1's case).
const KILL9_TARGET: u64 = 1 << 30;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// One batch of PUTs `first..first + lens.len()` on `lane`, each a carrier record, durable when this returns
/// (acknowledged).
fn put_batch(st: &XfsStore, lane: LaneClass, first: u64, lens: &[usize]) {
    let payloads: Vec<Vec<u8>> = lens
        .iter()
        .enumerate()
        .map(|(i, len)| pattern(first + i as u64, *len))
        .collect();
    let tlvs: Vec<Vec<Tlv>> = lens
        .iter()
        .enumerate()
        .map(|(i, len)| {
            vec![
                profile_context(),
                Tlv {
                    typ: nv_stx_format::object_meta::TLV_OBJECT_META,
                    flags: TLV_CRITICAL | TLV_IN_AAD,
                    value: meta(first + i as u64, *len).encode().unwrap(),
                },
            ]
        })
        .collect();
    let recs: Vec<RecordWrite<'_>> = lens
        .iter()
        .enumerate()
        .map(|(i, len)| RecordWrite {
            record_id: RecordId::from_bytes(test_id(0xA7, first + i as u64)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes(OWNER.security_domain_id).unwrap(),
            representation: raw_rep(),
            logical_length: *len as u64,
            payload: &payloads[i],
            tlvs: &tlvs[i],
            staging_lease: StagingLeaseId::from_bytes(STAGING).unwrap(),
        })
        .collect();
    let batch = WriteBatch {
        lane,
        media: MediaClass::Nvme,
        records: &recs,
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
    };
    block_on(st.write_records(&scope(&OWNER), batch)).unwrap();
}

/// The kill -9 child (run only by [`kill9_round`], which names it with `--exact --ignored` and sets
/// [`KILL9_POOL`]; without it this returns at once). It writes batches over 4 small-record and 4 large-record lanes
/// until it is killed, printing `ACK <first> <count> <len>` after each batch's `fdatasync` returned.
#[test]
#[ignore = "the kill -9 child of kill9_round; does nothing when run on its own"]
fn kill9_child_writer() {
    use nv_stx_cp_014_xfs_store::store::FANOUT_MAX_PAYLOAD;
    use std::io::Write as _;
    let Ok(path) = std::env::var(KILL9_POOL) else {
        return;
    };
    let path = PathBuf::from(path);
    let pool = std::mem::ManuallyDrop::new(Pool {
        root: std::os::fd::OwnedFd::from(std::fs::File::open(&path).unwrap()),
        path,
    });
    let small = env_usize(KILL9_SMALL_LEN, 4096);
    let batch = env_usize(KILL9_BATCH, 16);
    let large_every = env_usize(KILL9_LARGE_EVERY, 8).max(1);
    let large = FANOUT_MAX_PAYLOAD + 4096;
    let st = store(&pool, 0xD1, KILL9_TARGET)
        .with_small_record_lanes(4)
        .with_large_record_lanes(4);
    let mut out = std::io::stdout().lock();
    let mut n = 0u64;
    let mut round = 0u64;
    // until the parent's SIGKILL; a large record takes its own lane class, so the 4 large-record lanes are distinct
    // from the 4 small-record ones (the same class would share their lane keys slot by slot)
    loop {
        let (lane, lens) = if round % large_every as u64 == large_every as u64 - 1 {
            (LaneClass::LargeSequential, vec![large])
        } else {
            (LaneClass::SmallActiveIngest, vec![small; batch])
        };
        put_batch(&st, lane, n, &lens);
        writeln!(out, "ACK {n} {} {}", lens.len(), lens[0]).unwrap();
        out.flush().unwrap();
        n += lens.len() as u64;
        round += 1;
    }
}

/// The child, SIGKILLed if the parent panics before it kills it.
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Evicts the pool's file pages (clean after a sync), so the next scan reads from the device, as after a node crash.
fn drop_pool_cache(dir: &std::path::Path) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if e.file_type().unwrap().is_dir() {
            drop_pool_cache(&p);
        } else if e.file_type().unwrap().is_file() {
            let f = std::fs::File::open(&p).unwrap();
            f.sync_data().unwrap();
            let _ = rustix::fs::fadvise(&f, 0, None, rustix::fs::Advice::DontNeed);
        }
    }
}

/// A finished scan by a fresh store on `workers` threads, from a cold page cache; with its wall time.
fn timed_scan(pool: &Pool, tag: u8, workers: usize) -> (ObjectMetaScan, std::time::Duration) {
    drop_pool_cache(&pool.path);
    let st = store(pool, tag, KILL9_TARGET).with_replay_scan_workers(workers);
    let t = std::time::Instant::now();
    let scan = st
        .scan_object_meta_bounded(&scope(&OWNER))
        .unwrap_or_else(|e| panic!("the start failed: {e:?}"));
    (scan, t.elapsed())
}

/// One kill -9 round: the child writes until at least `target` records are acknowledged, the parent SIGKILLs it, and
/// a fresh store scans the crashed pool on one thread and on eight.
///
/// - The two scans are equal (the parallel fold is the serial scan).
/// - ALLOW: every acknowledged record is listed exactly once and reads back byte for byte.
/// - DENY: nothing is listed that the child did not write whole: no record twice, none past the batch in flight at
///   the kill, and every listed one reads back as the bytes its OBJECT_META names (nothing torn or partial
///   resurrects). A kill leaves no damage below the synced prefix.
///
/// It prints one `S6.26 REPLAY SCAN` line to the test output: the timing evidence the XO asked for (test harness
/// output, not product logging).
#[allow(clippy::print_stdout)]
fn kill9_round(target: usize, small_len: usize, batch: usize, large_every: usize) {
    use std::io::BufRead as _;
    use std::os::unix::process::ExitStatusExt as _;
    let pool = pool();
    let sc = scope(&OWNER);
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "kill9_child_writer",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(KILL9_POOL, &pool.path)
            .env(KILL9_SMALL_LEN, small_len.to_string())
            .env(KILL9_BATCH, batch.to_string())
            .env(KILL9_LARGE_EVERY, large_every.to_string())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // n -> length, for every record the child reported acknowledged
    let mut acked: BTreeMap<u64, usize> = BTreeMap::new();
    let mut large_acked = 0usize;
    let take = |line: &str, acked: &mut BTreeMap<u64, usize>, large_acked: &mut usize| {
        // one `writeln!` + flush per line, under PIPE_BUF: a line is whole or absent
        let Some(rest) = line.trim_end().strip_prefix("ACK ") else {
            return;
        };
        let f: Vec<u64> = rest.split(' ').map(|x| x.parse().unwrap()).collect();
        let (first, count, len) = (f[0], f[1], f[2] as usize);
        for n in first..first + count {
            acked.insert(n, len);
        }
        if count == 1 {
            *large_acked += 1;
        }
    };
    let mut out = std::io::BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    while out.read_line(&mut line).unwrap() > 0 {
        take(&line, &mut acked, &mut large_acked);
        line.clear();
        if acked.len() >= target && large_acked >= 4 {
            break;
        }
    }
    // the kill lands while the child writes its next batches
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    assert_eq!(
        status.signal(),
        Some(9),
        "the child died of SIGKILL: {status:?}"
    );
    // every batch acknowledged before the kill, including those whose line the loop above had not read yet
    while out.read_line(&mut line).unwrap() > 0 {
        take(&line, &mut acked, &mut large_acked);
        line.clear();
    }
    // at most one batch was in flight past the last acknowledged one
    let in_flight_end = acked.keys().next_back().unwrap() + 1 + batch.max(1) as u64;

    let (serial, serial_t) = timed_scan(&pool, 0xD2, 1);
    let (parallel, parallel_t) = timed_scan(&pool, 0xD3, 8);
    assert_same_scan(&serial, &parallel, "the parallel scan is the serial scan");
    let scan = parallel;
    assert!(
        scan.damaged.is_empty() && scan.quarantined.is_empty(),
        "a kill leaves no damage: {:?} {:?}",
        scan.damaged,
        scan.quarantined
    );
    let mut segments: Vec<[u8; 16]> = scan
        .scanned
        .iter()
        .copied()
        .chain(scan.torn.iter().map(|s| s.segment_id))
        .chain(scan.tail_unverified.iter().map(|s| s.segment_id))
        .collect();
    segments.sort_unstable();
    segments.dedup();
    assert_eq!(
        segments.len(),
        8,
        "4 small + 4 large open lanes, each one segment"
    );

    let reader = store(&pool, 0xD4, KILL9_TARGET);
    let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
    let mut bytes = 0u64;
    for (m, r) in &scan.metas {
        let n: u64 = std::str::from_utf8(&m.key)
            .unwrap()
            .strip_prefix("key-")
            .unwrap()
            .parse()
            .unwrap();
        assert!(n < in_flight_end, "record {n} was never written");
        *seen.entry(n).or_default() += 1;
        let len = m.logical_length as usize;
        let mut buf = vec![0u8; len];
        let back = reader
            .read_blocking(
                &sc,
                nv_stx_encoded_store::store::ReadRequest {
                    record_id: r.record_id,
                    security_domain: r.security_domain,
                    locator: r.locator,
                    range: None,
                },
                &mut buf,
            )
            .unwrap_or_else(|e| panic!("record {n} is listed and does not read back: {e:?}"));
        assert_eq!(
            &back.payload[..],
            &pattern(n, len)[..],
            "record {n} reads back whole"
        );
        bytes += len as u64;
    }
    assert!(seen.values().all(|c| *c == 1), "no record is listed twice");
    for (n, len) in &acked {
        assert!(seen.contains_key(n), "acknowledged record {n} is listed");
        let listed = scan
            .metas
            .iter()
            .find(|(m, _)| m.key == format!("key-{n}").into_bytes())
            .unwrap();
        assert_eq!(
            listed.0.logical_length as usize, *len,
            "record {n}'s length"
        );
    }
    println!(
        "S6.26 REPLAY SCAN (kill -9, cold page cache): segments={} records={} acked={} payload_bytes={} \
         bytes_read={} max_segment_bytes={} serial_ms={} parallel_ms={} workers={} torn={} tail_unverified={}",
        segments.len(),
        scan.metas.len(),
        acked.len(),
        bytes,
        scan.bytes_read,
        scan.max_segment_bytes,
        serial_t.as_millis(),
        parallel_t.as_millis(),
        scan.scan_workers,
        scan.torn.len(),
        scan.tail_unverified.len()
    );
}

/// `a` and `b` as the same scan (the thread count aside, which is what differs on purpose).
fn assert_same_scan(a: &ObjectMetaScan, b: &ObjectMetaScan, what: &str) {
    let (mut a, mut b) = (a.clone(), b.clone());
    a.scan_workers = 0;
    b.scan_workers = 0;
    assert_eq!(format!("{a:?}"), format!("{b:?}"), "{what}");
}

/// S6.26 (nv-stx's condition (d)): over one allocation of four open segments holding damage (a flipped payload
/// byte), a torn tail (the file ends inside the last record), and two CRC-valid unsupported records (in the third and
/// fourth segments), the scan on eight threads answers exactly as the scan on one: the same first stop when neither is
/// quarantined, and the same scan once both are.
#[test]
fn the_parallel_scan_answers_as_the_serial_one_over_damage_tears_quarantine_and_a_stop() {
    let pool = pool();
    let sc = scope(&OWNER);
    let w: Vec<(DurabilityReceipt, ObjectMetaV1)> = {
        let st = store(&pool, 0xE1, 64 << 20).with_small_record_lanes(4);
        let v = (0..12u64)
            .map(|n| {
                let (r, m) = put(&st, n, 6000 + 100 * n as usize, true);
                (r, m.unwrap())
            })
            .collect();
        st.quiesce_zero_ahead();
        v
    };
    let seg = |n: usize| w[n].0.locator.segment_id;
    let mut four: Vec<[u8; 16]> = (0..4).map(seg).collect();
    four.sort_unstable();
    four.dedup();
    assert_eq!(four.len(), 4, "four lanes, four segments");
    for n in 0..8 {
        assert_eq!(seg(n), seg(n + 4), "round robin over the four lanes");
    }
    // damage in the first lane's middle record: a payload byte
    flip(
        &pool,
        &seg(4),
        w[4].0.locator.offset + prefix_len(&pool, &w[4].0) as u64 + 10,
    );
    // a tear in the second lane: the file ends inside its last record
    std::fs::OpenOptions::new()
        .write(true)
        .open(seg_file(&pool, &seg(9)))
        .unwrap()
        .set_len(w[9].0.locator.offset + 100)
        .unwrap();
    // two stops: CRC-valid records that break a field rule, in the third and fourth lanes
    break_reserved(&pool, &w[6].0, true);
    break_reserved(&pool, &w[7].0, true);
    let none = std::collections::BTreeSet::new();
    let scan_on = |tag: u8, workers: usize, q: &std::collections::BTreeSet<([u8; 16], u64)>| {
        store(&pool, tag, 64 << 20)
            .with_replay_scan_workers(workers)
            .scan_object_meta_bounded_quarantining(&sc, q)
    };
    // the same first stop (in segment order), whichever thread read it
    let e1 = scan_on(0xE2, 1, &none).unwrap_err();
    let e8 = scan_on(0xE3, 8, &none).unwrap_err();
    assert_eq!(format!("{e1:?}"), format!("{e8:?}"), "the same first stop");
    let stop = e1.stop.map(|s| (s.segment_id, s.offset)).unwrap();
    assert!(
        stop == (seg(6), w[6].0.locator.offset) || stop == (seg(7), w[7].0.locator.offset),
        "the stop is one of the two"
    );
    // both quarantined: the same scan, with every kind of report in it
    let q = std::collections::BTreeSet::from([
        (seg(6), w[6].0.locator.offset),
        (seg(7), w[7].0.locator.offset),
    ]);
    let s1 = scan_on(0xE4, 1, &q).unwrap();
    let s8 = scan_on(0xE5, 8, &q).unwrap();
    assert_same_scan(&s1, &s8, "the parallel scan is the serial scan");
    assert_eq!(
        (s1.scan_workers, s8.scan_workers),
        (1, 4),
        "one thread, then one per segment"
    );
    assert!(
        !s8.damaged.is_empty(),
        "the flip is reported: {:?}",
        s8.damaged
    );
    assert_eq!(
        s8.torn.iter().map(|t| t.segment_id).collect::<Vec<_>>(),
        vec![seg(9)],
        "the tear is reported"
    );
    assert_eq!(s8.quarantined.len(), 2, "both stops quarantined");
    assert!(s8.bytes_read > 0 && s8.max_segment_bytes <= s8.bytes_read);
}

#[test]
fn a_kill9_mid_write_keeps_every_acked_record_and_resurrects_nothing() {
    kill9_round(2_000, 4096, 16, 8);
}

/// The B1-sized round (8 open segments, about 63k records), timed: run once with `--ignored` for the evidence line.
#[test]
#[ignore = "B1-sized (about 63k records over 8 open segments); run with --ignored for the timing evidence"]
fn b1_sized_kill9_round_timed() {
    kill9_round(63_000, 16_384, 64, 64);
}
