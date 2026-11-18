//! S4.3 PR-C slice C1 (nv-stx5's SEAM-03 ruling R-S43C1 of 16 November 2026): `ScopedSnapshot`'s retirement census
//! reads over the same in-memory MVCC store as CT-MD-66's unit half (not a broker, not evidence; the real-TiKV half is
//! owed with the census's `tikv-pd-fit` scenario). Every value is laid with `encode_value` and read back through
//! CP-019's own `decode_record` / `decode_header`, so the owner check and R9 are the product code's.
//! - ALLOW: both RecordDirectory ranges page across a page boundary; the grouped range's other families are counted and
//!   skipped; StagingLease rows page with their headers; a census snapshot reads its own families by key and range.
//! - DENY: a row stamped for another namespace fails its page closed; a resume cursor outside its range (another part,
//!   the staging range, another namespace) is refused before any read; a non-census scope cannot run a census, a grant
//!   scope of another purpose cannot open a snapshot, and a census snapshot reads no other family.

use super::*;
use nv_stx_metadata::authority::{CensusPart, ScopePurpose};
use nv_stx_metadata::key::ScopeHeader;
use nv_stx_metadata::records::record_directory::SupersedingEnvelope;
use nv_stx_types::id::StagingLeaseId;

const T: u8 = 1;
const NS_A: u8 = 2;
const NS_B: u8 = 3;

/// A test `RetireCensus` scope of tenant `T`, namespace `n` (no kernel minted it).
fn census(n: u8) -> MetadataScope {
    MetadataScope::for_test_retire_census(
        TenantId::from_bytes([T; 16]).unwrap(),
        NamespaceId::from_bytes([n; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

/// The namespace header of `n` followed by `family`.
fn header(n: u8, family: u8) -> Vec<u8> {
    let mut k = ScopeHeader::namespace(&[T; 16], &[n; 16])
        .unwrap()
        .as_bytes()
        .to_vec();
    k.push(family);
    k
}

/// The plain `ns ‖ 0x22 ‖ record_id` key of `record` in namespace `n`.
fn plain_key(n: u8, record: u8) -> Vec<u8> {
    let mut k = header(n, 0x22);
    k.extend_from_slice(&[record; 16]);
    k
}

/// A plain 0x22 row of `record` in namespace `n`, stamped as `n`'s.
fn plain_row(n: u8, record: u8) -> (Vec<u8>, Vec<u8>) {
    let k = plain_key(n, record);
    let v = value(&scope(T, n), &k, &directory_entry(record));
    (k, v)
}

/// The grouped 0x22 key of `record` under object `key` (bucket `BUCKET`).
fn grouped_key(key: &[u8], record: u8) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: bucket(),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        record: RecordId::from_bytes([record; 16]).unwrap(),
    }
}

/// A StagingLease 0x24 row of `staging` at namespace `n`'s key, revision `rev`, its value the bytes namespace
/// `owner_n`'s writer lays for the same staging ID (so `owner_n != n` plants a foreign stamp). The family has no body
/// schema, so the body is opaque bytes and only the header is laid.
fn staging_row(n: u8, owner_n: u8, staging: u8, rev: u64) -> (Vec<u8>, Vec<u8>) {
    let key_of = |m: u8| {
        let mut k = header(m, 0x24);
        k.extend_from_slice(&[staging; 16]);
        k
    };
    let k = key_of(n);
    let (kh, _) = validate_key(&key_of(owner_n)).unwrap();
    let h = ValueHeader {
        domain: nv_stx_metadata::key::DomainClass::Namespace,
        family: 0x24,
        protection: ValueProtection::None,
        schema_id: 0x0324,
        schema_version: 1,
        flags: 0,
        owner_tenant: [T; 16],
        owner_namespace: [owner_n; 16],
        record_revision: rev,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, b"opaque staging body").unwrap();
    // the value reads back through CP-019's own header decode under the key it was laid for
    crate::authority::decode_header(&key_of(owner_n), &v).unwrap();
    (k, v)
}

fn records_of(page: &nv_stx_metadata::authority::CensusPage) -> Vec<u8> {
    page.rows
        .iter()
        .map(|(id, v)| {
            // the record ID from the key and the decoded entry's agree
            assert_eq!(v.record.record_id, id.as_bytes().to_vec());
            id.as_bytes()[0]
        })
        .collect()
}

/// ALLOW: namespace A holds one published object (its version, root page, two directory entries and release row, all
/// in the object's group), a second object's lone directory entry, and three plain entries. The grouped census reads
/// six raw rows in two pages of at most four and returns the three 0x22 rows, counting the other three; the plain
/// census returns its three rows over two pages, the last page empty after an exactly-full one. Paired DENY in the
/// same store: namespace B's plain and grouped entries are never in A's census.
#[test]
fn s43c1_census_pages_both_ranges_across_a_page_boundary() {
    let src = Source::default();
    let (a, b) = (scope(T, NS_A), scope(T, NS_B));
    let mut rows = publication(&a, generation(0x41), 1, b"root page", None);
    rows.push(row(
        &a,
        &grouped_key(b"photos/b.jpg", 0x63),
        &directory_entry(0x63),
    ));
    rows.extend([
        plain_row(NS_A, 0x71),
        plain_row(NS_A, 0x72),
        plain_row(NS_A, 0x73),
    ]);
    rows.push(plain_row(NS_B, 0x74));
    rows.push(row(
        &b,
        &grouped_key(b"photos/a.jpg", 0x65),
        &directory_entry(0x65),
    ));
    src.0.commit(rows);
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();

    // grouped: 0x11 version, 0x20 page, 0x22 x2, 0x81 release of a.jpg, then 0x22 of b.jpg
    let p1 = block_on(snap.scan_directory_census(CensusPart::Grouped, None, 4)).unwrap();
    assert_eq!((records_of(&p1), p1.scanned), (vec![0x61, 0x62], 4));
    let next = p1.next.clone().expect("a full page names where to resume");
    let p2 = block_on(snap.scan_directory_census(CensusPart::Grouped, Some(next), 4)).unwrap();
    assert_eq!((records_of(&p2), p2.scanned), (vec![0x63], 2));
    assert!(p2.next.is_none(), "a short page ends the range");

    // plain: two pages of two
    let q1 = block_on(snap.scan_directory_census(CensusPart::Plain, None, 2)).unwrap();
    assert_eq!((records_of(&q1), q1.scanned), (vec![0x71, 0x72], 2));
    let q2 = block_on(snap.scan_directory_census(CensusPart::Plain, q1.next, 2)).unwrap();
    assert_eq!((records_of(&q2), q2.scanned), (vec![0x73], 1));
    assert!(q2.next.is_none());
    // an exactly-full page resumes into an empty one, never past the range
    let r1 = block_on(snap.scan_directory_census(CensusPart::Plain, None, 3)).unwrap();
    assert_eq!(records_of(&r1), vec![0x71, 0x72, 0x73]);
    let r2 = block_on(snap.scan_directory_census(CensusPart::Plain, r1.next, 3)).unwrap();
    assert_eq!((r2.rows.len(), r2.scanned, r2.next.is_none()), (0, 0, true));

    // PRESERVE (paired control): B's own census reads B's rows
    let mut snap_b = block_on(open(&src, &census(NS_B), None)).unwrap();
    let pb = block_on(snap_b.scan_directory_census(CensusPart::Plain, None, 8)).unwrap();
    assert_eq!(records_of(&pb), vec![0x74]);
    let gb = block_on(snap_b.scan_directory_census(CensusPart::Grouped, None, 8)).unwrap();
    assert_eq!((records_of(&gb), gb.scanned), (vec![0x65], 1));
}

/// DENY: a value stamped for namespace B planted at A's plain 0x22 key, at A's grouped 0x22 key and at A's 0x24 key
/// fails A's census page with MD_OWNERSHIP_MISMATCH, never a short page with the row skipped. PRESERVE: the page that
/// stops before the planted plain row still answers.
#[test]
fn s43c1_a_foreign_stamped_row_fails_the_census_page_closed() {
    let src = Source::default();
    let (a, b) = (scope(T, NS_A), scope(T, NS_B));
    // B's writer's bytes for record 0x72, planted at A's plain key
    let b_value = value(&b, &plain_key(NS_B, 0x72), &directory_entry(0x72));
    src.0.commit(vec![
        plain_row(NS_A, 0x71),
        (plain_key(NS_A, 0x72), b_value),
    ]);
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    let ok = block_on(snap.scan_directory_census(CensusPart::Plain, None, 1)).unwrap();
    assert_eq!(records_of(&ok), vec![0x71]);
    assert_eq!(
        code(&block_on(snap.scan_directory_census(CensusPart::Plain, ok.next, 1)).unwrap_err()),
        md::MD_OWNERSHIP_MISMATCH
    );
    assert_eq!(
        code(&block_on(snap.scan_directory_census(CensusPart::Plain, None, 8)).unwrap_err()),
        md::MD_OWNERSHIP_MISMATCH
    );

    // the grouped form: B's bytes of a grouped entry planted at A's grouped key, beside A's own entry
    let k = grouped_key(b"photos/a.jpg", 0x62);
    let (_, b_grouped) = row(&b, &k, &directory_entry(0x62));
    src.0.commit(vec![
        row(
            &a,
            &grouped_key(b"photos/a.jpg", 0x61),
            &directory_entry(0x61),
        ),
        (k.encode(&a).unwrap(), b_grouped),
    ]);
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    assert_eq!(
        code(&block_on(snap.scan_directory_census(CensusPart::Grouped, None, 8)).unwrap_err()),
        md::MD_OWNERSHIP_MISMATCH
    );

    // the staging range: a 0x24 row stamped for B at A's key
    src.0.commit(vec![
        staging_row(NS_A, NS_A, 0x51, 1),
        staging_row(NS_A, NS_B, 0x52, 1),
    ]);
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    assert_eq!(
        code(&block_on(snap.scan_staging_leases(None, 8)).unwrap_err()),
        md::MD_OWNERSHIP_MISMATCH
    );
}

/// DENY: a cursor from A's grouped census is refused (MD_KEY_MALFORMED, no store read) as a plain cursor, as a staging
/// cursor and on namespace B's census snapshot. PRESERVE: the same cursor resumes A's grouped census.
#[test]
fn s43c1_a_resume_cursor_outside_its_range_is_refused() {
    let src = Source::default();
    let (a, b) = (scope(T, NS_A), scope(T, NS_B));
    src.0.commit(vec![
        row(
            &a,
            &grouped_key(b"photos/a.jpg", 0x61),
            &directory_entry(0x61),
        ),
        row(
            &a,
            &grouped_key(b"photos/a.jpg", 0x62),
            &directory_entry(0x62),
        ),
        row(
            &b,
            &grouped_key(b"photos/a.jpg", 0x63),
            &directory_entry(0x63),
        ),
    ]);
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    let first = block_on(snap.scan_directory_census(CensusPart::Grouped, None, 1)).unwrap();
    let cursor = first.next.expect("a full page");
    let reads = src.0.reads.load(Ordering::SeqCst);
    let refused = |r: Result<(), MdError>, what: &str| {
        assert_eq!(code(&r.expect_err(what)), md::MD_KEY_MALFORMED, "{what}");
    };
    refused(
        block_on(snap.scan_directory_census(CensusPart::Plain, Some(cursor.clone()), 1))
            .map(|_| ()),
        "another part",
    );
    refused(
        block_on(snap.scan_staging_leases(Some(cursor.clone()), 1)).map(|_| ()),
        "the staging range",
    );
    let mut snap_b = block_on(open(&src, &census(NS_B), None)).unwrap();
    refused(
        block_on(snap_b.scan_directory_census(CensusPart::Grouped, Some(cursor.clone()), 1))
            .map(|_| ()),
        "another namespace",
    );
    assert_eq!(
        src.0.reads.load(Ordering::SeqCst),
        reads,
        "refused before the store"
    );
    let second =
        block_on(snap.scan_directory_census(CensusPart::Grouped, Some(cursor), 1)).unwrap();
    assert_eq!(records_of(&second), vec![0x62]);
}

/// ALLOW: two StagingLease rows page one at a time with their keys and headers (revision, schema); no creation or
/// commit time exists to expose. A census snapshot point-reads a 0x22 entry and range-reads 0x26 rows.
#[test]
fn s43c1_staging_lease_rows_page_with_their_headers() {
    let src = Source::default();
    src.0.commit(vec![
        staging_row(NS_A, NS_A, 0x51, 3),
        staging_row(NS_A, NS_A, 0x52, 7),
        staging_row(NS_B, NS_B, 0x53, 1),
        row(&scope(T, NS_A), &dir_key(0x61), &directory_entry(0x61)),
    ]);
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    let p1 = block_on(snap.scan_staging_leases(None, 1)).unwrap();
    assert_eq!(p1.rows.len(), 1);
    assert_eq!(
        p1.rows[0].staging,
        StagingLeaseId::from_bytes([0x51; 16]).unwrap()
    );
    assert_eq!(
        (
            p1.rows[0].revision,
            p1.rows[0].schema_id,
            p1.rows[0].schema_version
        ),
        (3, 0x0324, 1)
    );
    let p2 = block_on(snap.scan_staging_leases(p1.next, 1)).unwrap();
    assert_eq!(
        (p2.rows[0].staging, p2.rows[0].revision),
        (StagingLeaseId::from_bytes([0x52; 16]).unwrap(), 7)
    );
    let p3 = block_on(snap.scan_staging_leases(p2.next, 1)).unwrap();
    assert!(
        p3.rows.is_empty() && p3.next.is_none(),
        "B's row is not A's"
    );
    // the census snapshot's own typed reads
    assert!(
        block_on(snap.get::<RecordDirectoryEntry>(&dir_key(0x61)))
            .unwrap()
            .is_some()
    );
    let record = RecordId::from_bytes([0x61; 16]).unwrap();
    let range = ScopedRange::<SupersedingEnvelope>::of_record(&record);
    assert!(block_on(snap.scan(&range, 4)).unwrap().is_empty());
}

/// DENY: an ObjectIo snapshot runs no census (MD_SCOPE_VIOLATION, no store read); a grant scope of another purpose
/// opens no snapshot; a census snapshot reads no head (by key or through resolve). PRESERVE: the ObjectIo snapshot
/// still reads the head.
#[test]
fn s43c1_only_a_retire_census_scope_runs_a_census() {
    let src = Source::default();
    let a = scope(T, NS_A);
    src.0
        .commit(publication(&a, generation(0x41), 1, b"p", None));
    let mut io = block_on(open(&src, &a, None)).unwrap();
    let reads = src.0.reads.load(Ordering::SeqCst);
    for part in [CensusPart::Plain, CensusPart::Grouped] {
        assert_eq!(
            code(&block_on(io.scan_directory_census(part, None, 8)).unwrap_err()),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(
        code(&block_on(io.scan_staging_leases(None, 8)).unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(src.0.reads.load(Ordering::SeqCst), reads, "no store read");
    let hk = ObjectHeadKey {
        bucket: bucket(),
        key: okey(),
    };
    assert!(block_on(io.get::<ObjectHead>(&hk)).unwrap().is_some());

    let snapshots = src.0.snapshots.load(Ordering::SeqCst);
    for p in [
        ScopePurpose::OutboxScan,
        ScopePurpose::MeteringReconcile,
        ScopePurpose::GcPlanning,
    ] {
        let s = MetadataScope::for_grant_test(
            TenantId::from_bytes([T; 16]).unwrap(),
            NamespaceId::from_bytes([NS_A; 16]).unwrap(),
            p,
            None,
            Deadline::after(Instant::now(), Duration::from_secs(5)),
        );
        assert_eq!(
            code(&block_on(open(&src, &s, None)).err().unwrap()),
            md::MD_SCOPE_VIOLATION,
            "{p:?}"
        );
    }
    assert_eq!(
        src.0.snapshots.load(Ordering::SeqCst),
        snapshots,
        "no raw snapshot"
    );

    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    assert_eq!(
        code(&block_on(snap.get::<ObjectHead>(&hk)).unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(&block_on(snap.resolve(&current())).unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
}
