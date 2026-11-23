//! S4.18 T4-3f-2a items 5 and 7 over the in-memory double, every read and write through the real `ScopeGate` (the
//! SEAM-24 owner's rulings Q-S24-2 and Q-S03-1 with nv-stx2's SEAM-03 conditions (a)-(c); nv-stx8's SEAM-21 I7
//! condition). CT-BAK-20, CT-BAK-28.
//!
//! - item 5 ALLOW: a snapshot `0x22` row is staged filled (placements exactly as filled, coverage none,
//!   the value header and every other field verbatim), from a floor-3 source row (no field 16) and a floor-4 one (field
//!   16 set) alike; the live read of the record misses and the staged read hits (nv-stx2 (a)).
//! - item 5 DENY, nothing written and the cursor unchanged: a `0x22` row without a fill, a fill naming no row, the plain
//!   `stage_batch` with a `0x22` row (a typed error, nv-stx2 (c)); a fill under another restore's fence or a stale one.
//!   A replay with other fills is a replay: nothing written.
//! - item 7 ALLOW: a non-inline object (its manifest page and two filled records) verifies with Σ `stored_length` ==
//!   field 31, and the V7 true-up lands. DENY: Σ ≠ field 31 is `Failed`, never `Verified`, and the start's
//!   reservation row is released in the same transaction.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::restore_stage::{RecordFill, check_staged_value, stage_batch_with_records};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, LEAF_RECORD_KIND_DATA, LeafEntry, ManifestPageV1, encode_manifest_page,
};
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::records::publication::{ManifestRootRef, decode_body};
use nv_stx_metadata::records::record_directory::{
    CoverageLevel, LOCATOR_LEN, MANIFEST_PAGE_SCHEMA_ID, Placement, ProtectionCoverage,
    ProtectionState, RECORD_DIRECTORY_SCHEMA_ID, RecordDirectoryEntry, RecordRepresentation,
    ReprTag,
};
use nv_stx_types::id::RecordId;

const BIG: &[u8] = b"big";
const MID: [u8; 16] = [0x3D; 16];
const RID1: [u8; 16] = [0x52; 16];
const RID2: [u8; 16] = [0x53; 16];
const G9: [u8; 16] = [0x69; 16];

/// A namespace value of the record `key` names, owned by namespace [`A`], with `body` (no body rule checked here).
fn ns_value(key: &[u8], schema_id: u16, body: &[u8]) -> Vec<u8> {
    let (kh, _) = nv_stx_metadata::families::validate_key(key).unwrap();
    let header = nv_stx_metadata::value::ValueHeader {
        domain: DomainClass::Namespace,
        family: kh.record_family,
        protection: nv_stx_metadata::value::ValueProtection::None,
        schema_id,
        schema_version: 1,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [A; 16],
        record_revision: 5,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    nv_stx_metadata::value::encode_value(&kh, &header, body).unwrap()
}

/// The snapshot row of the full key `key` (physical family, the rest of the key) with `value`.
fn framed(key: &[u8], value: Vec<u8>) -> SourceRow {
    let (h, r) = nv_stx_metadata::key::read_header(key).unwrap();
    (h.family, r.remaining().to_vec(), value)
}

fn record_key(rid: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::object_group(&[1; 16], &[A; 16], &BKT, BIG, 0x22).unwrap();
    k.id(&rid).unwrap();
    k.finish().unwrap()
}

fn placement(node: u8) -> Placement {
    Placement {
        node_id: vec![node; 16],
        pool_id: vec![0x50; 16],
        locator: vec![0x4C; LOCATOR_LEN],
        placement_generation: 1,
        allocation_generation: 3,
        flush_profile: 1,
        qualification: 1,
        writer_epoch: 2,
    }
}

/// The source row of record `rid` (`stored` bytes) as it lived at the source: `covered` = a floor-4 row with field 16.
fn source_record(rid: [u8; 16], stored: u64, covered: bool) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: rid.to_vec(),
        security_domain: vec![0x5D; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: stored,
        stored_length: stored,
        placements: vec![placement(0x4E), placement(0x4F)],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 2,
        protection_receipt_generation: 9,
        payload_crc32c: 0x1EDC_6F41,
        coverage: covered.then_some(ProtectionCoverage {
            below_policy: false,
            distinct_servers: 2,
            tolerated_servers: 1,
            level: CoverageLevel::Server as i32,
        }),
        ..RecordDirectoryEntry::default()
    }
}

/// The snapshot row a backup carries for `rid` (its body without placements, R-e6).
fn record_row(rid: [u8; 16], stored: u64, covered: bool) -> SourceRow {
    let key = record_key(rid);
    let body = source_record(rid, stored, covered).snapshot_body();
    framed(&key, ns_value(&key, RECORD_DIRECTORY_SCHEMA_ID, &body))
}

fn fill(rid: [u8; 16], node: u8) -> RecordFill {
    RecordFill {
        record_id: rid,
        placements: vec![placement(node)],
    }
}

/// The record rows and fills of `records` (`(rid, stored)`), sorted in key order.
pub(super) fn record_batch(records: &[([u8; 16], u64)]) -> (Vec<SourceRow>, Vec<RecordFill>) {
    let mut rows: Vec<SourceRow> = records
        .iter()
        .map(|(rid, stored)| record_row(*rid, *stored, false))
        .collect();
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let fills = records.iter().map(|(rid, _)| fill(*rid, 0x61)).collect();
    (rows, fills)
}

fn stage_records(
    mem: &Mem,
    fence: &StageFence,
    index: u32,
    batch: &[u8],
    fills: &[RecordFill],
) -> Result<crate::restore_stage::StageWritten, MdError> {
    block_on(stage_batch_with_records(
        mem,
        &sscope(A, R),
        fence,
        index,
        batch,
        fills,
    ))
}

/// The staged row of `row`, decoded under its `0x31` key.
fn staged_record(
    mem: &Mem,
    row: &SourceRow,
) -> (nv_stx_metadata::value::Value, RecordDirectoryEntry) {
    let key = staged_at(row.0, &row.1);
    let bytes = mem
        .snapshot()
        .get(&key)
        .cloned()
        .expect("the record row is staged");
    let v = check_staged_value(&key, &bytes).unwrap();
    let e = decode_body::<RecordDirectoryEntry>(&v.body).unwrap();
    (v, e)
}

#[test]
fn ct_bak_20_t43f2_allow_fill_staged_verbatim_coverage_none_floor3_and_floor4() {
    let (mem, s) = staging_restore();
    // floor 3: a source row without field 16; floor 4: one with it (a protocol-4 source)
    let mut rows = vec![
        record_row(RID1, 4096, false),
        record_row(RID2, 8192, true),
        frames_row(),
    ];
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let batch = frames_of(&rows);
    let live = live_rows(&mem);
    let w = stage_records(
        &mem,
        &fence(R, 1),
        0,
        &batch,
        &[fill(RID2, 0x62), fill(RID1, 0x61)],
    )
    .unwrap();
    assert_eq!((w.cursor.batches, w.cursor.rows, w.replayed), (1, 3, false));
    // SEAM-24 INV-BAK-29: the batch digest is the snapshot bytes', fills or not
    assert_eq!(w.cursor.last_digest, batch_digest(&batch));
    for (rid, stored, covered, node) in [(RID1, 4096, false, 0x61), (RID2, 8192, true, 0x62)] {
        let row = record_row(rid, stored, covered);
        let (v, e) = staged_record(&mem, &row);
        // the value header verbatim (ruling Q1): the source's 0x30 header, owner stamp and revision
        let source = check_staged_value(&staged_at(row.0, &row.1), &row.2).unwrap();
        assert_eq!(v.header, source.header);
        // SEAM-03 INV-MD-38: (Q-S24-2, nv-stx2 (b)) coverage none at every floor; placements exactly the fill's
        let want = RecordDirectoryEntry {
            placements: vec![placement(node)],
            coverage: None,
            stripe: None,
            ..source_record(rid, stored, covered)
        };
        assert_eq!(e, want);
    }
    // nv-stx2 (a): only under 0x31; the namespace's own live read of the record misses, no 0x30 row was written
    let live_scope = crate::bucket_admin::tests::scope(A, 6, None);
    for rid in [RID1, RID2] {
        let got = mem.get::<RecordDirectoryEntry>(
            &live_scope,
            &RecordDirectoryKey {
                bucket: BucketId::from_bytes(BKT).unwrap(),
                key: ObjectKey::from_wire_bytes(BIG).unwrap(),
                record: RecordId::from_bytes(rid).unwrap(),
            },
        );
        assert!(got.is_none());
    }
    let mut after = live_rows(&mem);
    after.remove(&RestoreRecordKey { restore: rd(R) }.encode(&s).unwrap());
    let mut before = live;
    before.remove(&RestoreRecordKey { restore: rd(R) }.encode(&s).unwrap());
    assert_eq!(after, before);
}

/// item 4 `reserve_record` (nv-stx2's Q-S03-2 (a)): ALLOW point gets of exactly the named RecordIds under `0x30 0x22`
/// in the scope's own namespace (a live row answers `Some`, an absent one `None`, one read each, nothing written);
/// DENY a scope that is not this restore's staging scope, and more keys than one batch holds.
#[test]
fn ct_bak_20_t43f2_live_records_point_gets_only_the_named_records() {
    let (mem, s) = staging_restore();
    let live = RecordDirectoryEntry {
        placements: vec![placement(0x61)],
        coverage: None,
        stripe: None,
        ..source_record(RID1, 4096, false)
    };
    let key = record_key(RID1);
    mem.insert_value(
        key.clone(),
        ns_value(
            &key,
            RECORD_DIRECTORY_SCHEMA_ID,
            &nv_stx_metadata::records::publication::encode_body(&live).unwrap(),
        ),
    );
    let k = |rid: [u8; 16]| RecordDirectoryKey {
        bucket: BucketId::from_bytes(BKT).unwrap(),
        key: ObjectKey::from_wire_bytes(BIG).unwrap(),
        record: RecordId::from_bytes(rid).unwrap(),
    };
    let (before, reads) = (mem.snapshot(), mem.reads());
    let got = block_on(crate::restore_stage::live_records(
        &mem,
        &sscope(A, R),
        &[k(RID1), k(RID2)],
    ))
    .unwrap();
    assert_eq!(got, vec![Some(live), None]);
    assert_eq!(mem.reads() - reads, 2, "one point get per named RecordId");
    assert_eq!(mem.snapshot(), before);
    // SEAM-03 INV-MD-02: DENY: a RestoreAdmin scope; more than one batch's RecordIds
    let e = block_on(crate::restore_stage::live_records(&mem, &s, &[k(RID1)])).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let many = vec![k(RID1); nv_stx_backup::restore_stage::MAX_BATCH_ROWS + 1];
    let e = block_on(crate::restore_stage::live_records(
        &mem,
        &sscope(A, R),
        &many,
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_BOUND_EXCEEDED);
}

/// One plain policy row beside the records.
fn frames_row() -> SourceRow {
    let (t, v) = source_row(A, A, 0);
    (BackupPolicy::FAMILY, t, v)
}

#[test]
fn ct_bak_20_t43f2_deny_fill_mismatch_and_plain_stage_batch_with_a_record() {
    let (mem, s) = staging_restore();
    let rows = vec![record_row(RID1, 4096, false), record_row(RID2, 4096, false)];
    let batch = frames_of(&rows);
    let before = mem.snapshot();
    let cursor = record_of(&mem, &s, R).unwrap().staged_batches;
    let cases: Vec<(&str, Vec<RecordFill>)> = vec![
        ("a 0x22 row without a fill", vec![fill(RID1, 0x61)]),
        (
            "a fill naming no row",
            vec![fill(RID1, 0x61), fill(RID2, 0x61), fill([0x54; 16], 0x61)],
        ),
        (
            "two fills of one row",
            vec![fill(RID1, 0x61), fill(RID1, 0x62), fill(RID2, 0x61)],
        ),
        (
            "a fill with no placement",
            vec![
                fill(RID1, 0x61),
                RecordFill {
                    record_id: RID2,
                    placements: vec![],
                },
            ],
        ),
    ];
    for (what, fills) in cases {
        let e = stage_records(&mem, &fence(R, 1), 0, &batch, &fills).unwrap_err();
        assert!(
            [bak::BAK_REPOSITORY_INTEGRITY, md::MD_VALUE_MALFORMED].contains(&e.code()),
            "{what}: {}",
            e.code()
        );
        assert_eq!(mem.snapshot(), before, "{what}");
    }
    // nv-stx2 (c): the plain stage_batch refuses a batch holding a 0x22 row with a typed error, never a panic
    let e = staged(&mem, A, R, 1, 0, &batch).unwrap_err();
    assert_eq!(e.code(), bak::BAK_REPOSITORY_INTEGRITY);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(record_of(&mem, &s, R).unwrap().staged_batches, cursor);
}

#[test]
fn ct_bak_20_t43f2_replay_with_other_fills_writes_nothing() {
    let (mem, _) = staging_restore();
    let (rows, fills) = record_batch(&[(RID1, 4096)]);
    let batch = frames_of(&rows);
    stage_records(&mem, &fence(R, 1), 0, &batch, &fills).unwrap();
    let before = mem.snapshot();
    // the same batch re-sent with re-written copies (other placements): a replay, nothing written
    let w = stage_records(&mem, &fence(R, 1), 0, &batch, &[fill(RID1, 0x77)]).unwrap();
    assert!(w.replayed);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        staged_record(&mem, &rows[0]).1.placements,
        vec![placement(0x61)]
    );
}

#[test]
fn ct_bak_20_t43f2_deny_fill_under_another_restores_or_a_stale_fence() {
    let (mem, _) = staging_restore();
    let (rows, fills) = record_batch(&[(RID1, 4096)]);
    let batch = frames_of(&rows);
    let before = mem.snapshot();
    // another restore's fence on this restore's scope
    let e = stage_records(&mem, &fence(0xD2, 1), 0, &batch, &fills).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    // a stale generation
    let e = stage_records(&mem, &fence(R, 2), 0, &batch, &fills).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
}

/// The SEAM-04 root leaf page of object [`BIG`]'s manifest naming `records` in order.
fn page_bytes(records: &[([u8; 16], u64)]) -> Vec<u8> {
    let mut entries = Vec::new();
    let mut at = 0u64;
    for (rid, len) in records {
        entries.push(LeafEntry {
            logical_offset: at,
            logical_length: *len,
            record_id: *rid,
            record_logical_offset: 0,
            record_logical_length: *len,
            record_kind: LEAF_RECORD_KIND_DATA,
        });
        at += len;
    }
    encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: false,
            manifest_id: MID,
            page_number: 0,
            logical_start: 0,
            logical_end: at,
            object_logical_length: at,
            tenant_id: [1; 16],
            namespace_id: [A; 16],
            entries: Entries::Leaf(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap()
}

/// Object [`BIG`]'s non-inline version (G9) and its manifest page, top level.
fn big_rows(records: &[([u8; 16], u64)]) -> Vec<SourceRow> {
    let page = page_bytes(records);
    let total: u64 = records.iter().map(|r| r.1).sum();
    let mut body = version_body(G9, 1, Kind::Object, 1);
    body.inline_payload = Vec::new();
    body.logical_length = total;
    body.manifest_root = Some(ManifestRootRef {
        manifest_id: MID.to_vec(),
        page_count: 1,
        root_digest: aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &page)
            .as_ref()
            .to_vec(),
        page_format_version: 1,
    });
    let version = row_of(
        A,
        0x11,
        |k| {
            k.id(&BKT).unwrap().esc(BIG).id(&G9).unwrap();
        },
        &body,
    );
    let page_key = {
        let mut k = KeyBuf::namespace(&[1; 16], &[A; 16], 0x20).unwrap();
        k.id(&MID).unwrap().u32(0);
        k.finish().unwrap()
    };
    vec![
        version,
        framed(
            &page_key,
            ns_value(&page_key, MANIFEST_PAGE_SCHEMA_ID, &page),
        ),
    ]
}

const RECORDS: [([u8; 16], u64); 2] = [(RID1, 40), (RID2, 24)];

/// Restore [`R`] with a grant of 1,000 and field 31 = `estimate`, staged: the namespace rows plus object [`BIG`]
/// (batch 0), then [`RECORDS`] filled (batch 1), completed.
fn staged_with_records(estimate: u64) -> (Mem, MetadataScope) {
    let (mem, s) = granted_staging(1_000, 0, estimate);
    let mut rows = namespace_rows();
    rows.extend(big_rows(&RECORDS));
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let (records, fills) = record_batch(&RECORDS);
    let b0 = frames_of(&rows);
    let b1 = frames_of(&records);
    staged(&mem, A, R, 1, 0, &b0).unwrap();
    stage_records(&mem, &fence(R, 1), 1, &b1, &fills).unwrap();
    let chain = next_chain(
        &next_chain(&CHAIN_ZERO, &batch_digest(&b0)),
        &batch_digest(&b1),
    );
    let report = CompleteReport {
        batches: 2,
        rows: u64::try_from(rows.len() + records.len()).unwrap(),
        chain,
    };
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    (mem, s)
}

#[test]
fn ct_bak_28_t43f2_allow_non_inline_object_verifies_and_true_up_lands() {
    let (mem, s) = staged_with_records(64);
    assert_eq!(counter(&mem, &s), (0, 64));
    let seen = Seen::default();
    let w = verify_quota(&mem, &seen).unwrap();
    assert_eq!(
        (w.written.state, w.refused),
        (RestoreRecordState::Verified, None)
    );
    // the levels: the namespace's 8 inline bytes and the object's 64; the D3 true-up reserves exactly that
    let r = record_of(&mem, &s, R).unwrap();
    let sum: u64 = r
        .restored_levels
        .iter()
        .map(|l| l.logical_total_bytes)
        .sum();
    assert_eq!(sum, 8 + 64);
    assert_eq!(counter(&mem, &s), (0, sum));
    assert_eq!(reservations(&mem), 1);
}

#[test]
fn ct_bak_28_t43f2_deny_stored_sum_other_than_field_31_fails_and_releases() {
    for estimate in [65, 63] {
        let (mem, s) = staged_with_records(estimate);
        assert_eq!(reservations(&mem), 1);
        let seen = Seen::default();
        let w = verify_quota(&mem, &seen).unwrap();
        // SEAM-21 INV-ADM-01: (nv-stx8, I7) Failed, never Verified, the reservation released in the same transaction
        assert_eq!(
            (w.written.state, w.refused),
            (RestoreRecordState::Failed, Some(StageCode::Integrity)),
            "{estimate}"
        );
        assert!(seen.verified.lock().unwrap().is_empty());
        let r = record_of(&mem, &s, R).unwrap();
        assert_eq!(r.failure_code, "BAK_REPOSITORY_INTEGRITY");
        assert!(r.restored_levels.is_empty());
        assert_eq!(reservations(&mem), 0, "{estimate}");
        assert_eq!(counter(&mem, &s), (0, 0), "{estimate}");
    }
}

#[test]
fn ct_bak_28_t43f2_deny_page_naming_an_unstaged_record_fails() {
    let (mem, _) = granted_staging(1_000, 0, 40);
    let mut rows = namespace_rows();
    rows.extend(big_rows(&RECORDS));
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    // only RID1 staged: the page names RID2 too (I6)
    let (records, fills) = record_batch(&RECORDS[..1]);
    let (b0, b1) = (frames_of(&rows), frames_of(&records));
    staged(&mem, A, R, 1, 0, &b0).unwrap();
    stage_records(&mem, &fence(R, 1), 1, &b1, &fills).unwrap();
    let report = CompleteReport {
        batches: 2,
        rows: u64::try_from(rows.len() + 1).unwrap(),
        chain: next_chain(
            &next_chain(&CHAIN_ZERO, &batch_digest(&b0)),
            &batch_digest(&b1),
        ),
    };
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    let w = verify_quota(&mem, &Seen::default()).unwrap();
    assert_eq!(
        (w.written.state, w.refused),
        (RestoreRecordState::Failed, Some(StageCode::Integrity))
    );
    assert_eq!(reservations(&mem), 0);
}
