//! S4.3 PR-C slice C1 (nv-stx5's SEAM-03 ruling R-S43C1 of 16 November 2026): `ScopedSnapshot`'s retirement census
//! reads over the same in-memory MVCC store as CT-MD-66's unit half (not a broker, not evidence; the real-TiKV half is
//! owed with the census's `tikv-pd-fit` scenario). Every value is laid with `encode_value` and read back through
//! CP-019's own `decode_record` / `decode_header`, so the owner check and R9 are the product code's.
//! - ALLOW: both RecordDirectory ranges page across a page boundary; the grouped range's other families are counted and
//!   skipped; StagingLease rows page with their headers; a census snapshot reads its own families by key and range.
//! - DENY: a row stamped for another namespace fails its page closed; a resume cursor outside its range (another part,
//!   the staging range, another namespace) is refused before any read; a non-census scope cannot run a census, a grant
//!   scope of another purpose cannot open a snapshot, and a census snapshot reads no other family.
//! - (S4.3 C2, R-S43C1-d) The census pin check: DENY for an older lease of the namespace, of its tenant or of the
//!   deployment, a corrupt row, an unknown scope, kind or state, a non-census scope and a census at or below the
//!   SafePoint; ALLOW for another namespace's, a Released and a not-older lease.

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

// ------------------------------------------------------------------------------------------------------------------
// (S4.3 C2; nv-stx5's ruling R-S43C1-d) `census_pin_blocks`: the GC coordinator's ProtectedTimestampLease `0x05` read
// in the census snapshot, each row laid with CP-019's own `dg::encode_record` and read back through `dg::decode_lease`.

use crate::gc_safepoint::{LeaseRowsError, MAX_LEASES, decode_lease_rows, lease_blocks_census};
use nv_stx_metadata::records::deployment_gc::{
    self as dg, GcCallOutcome, InstanceRef, LeaseKind, LeaseState, OwnerScopeKind,
    ProtectedTimestampLease, SafePoint,
};

/// The timestamp every pin test's census snapshot reads at: rows commit at 1, then empty commits advance the store.
const CENSUS_TS: u64 = 10;
/// A tenant other than `T`.
const T_OTHER: u8 = 9;

/// A lease `id` owned by `owner` (`tenant`, `ns` as its owner stamp), in `state`, protecting `protected_ts`: a broker
/// instance lease for a Deployment owner, else a snapshot inventory lease.
fn pin(
    id: u8,
    owner: OwnerScopeKind,
    tenant: Option<u8>,
    ns: Option<u8>,
    state: LeaseState,
    protected_ts: u64,
) -> ProtectedTimestampLease {
    let kind = if owner == OwnerScopeKind::Deployment {
        LeaseKind::BrokerInstance
    } else {
        LeaseKind::SnapshotInventory
    };
    ProtectedTimestampLease {
        lease_id: vec![id; 16],
        owner_scope: owner as i32,
        owner_tenant: tenant.map(|t| vec![t; 16]).unwrap_or_default(),
        owner_namespace: ns.map(|n| vec![n; 16]).unwrap_or_default(),
        kind: kind as i32,
        protected_ts,
        registered_ts: protected_ts,
        expires_at_tso_ms: 1_000,
        max_until_tso_ms: if kind == LeaseKind::BrokerInstance {
            0
        } else {
            1_000
        },
        holder_instance: Some(InstanceRef {
            instance_id: vec![0x49; 16],
            generation: 1,
        }),
        holder_epoch: 1,
        state: state as i32,
        job_id: Vec::new(),
    }
}

/// A namespace lease of `(T, ns)`.
fn ns_pin(id: u8, ns: u8, state: LeaseState, protected_ts: u64) -> ProtectedTimestampLease {
    pin(
        id,
        OwnerScopeKind::Namespace,
        Some(T),
        Some(ns),
        state,
        protected_ts,
    )
}

/// The stored `0x05` row of `l`.
fn pin_row(l: &ProtectedTimestampLease) -> (Vec<u8>, Vec<u8>) {
    let k = dg::lease_key(&<[u8; 16]>::try_from(l.lease_id.as_slice()).unwrap()).unwrap();
    let v = dg::encode_record(&k, l, 1).unwrap();
    (k, v)
}

/// A store holding `rows` (committed at 1), advanced to [`CENSUS_TS`], and namespace A's census snapshot over it.
fn pin_census(rows: Vec<(Vec<u8>, Vec<u8>)>) -> (Source, ScopedSnapshot<Raw>) {
    let src = Source::default();
    src.0.commit(rows);
    while src.0.commit(Vec::new()) < CENSUS_TS {}
    let snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    assert_eq!(snap.read_ts().store_version(), CENSUS_TS);
    (src, snap)
}

/// The census of namespace A over `pins`: only a bool comes back.
fn blocks(pins: &[ProtectedTimestampLease]) -> bool {
    let (_, mut snap) = pin_census(pins.iter().map(pin_row).collect());
    block_on(snap.census_pin_blocks()).unwrap()
}

/// DENY: a lease of the census's own namespace protecting a timestamp below the census blocks it, Active, Expired or
/// Fenced (only Released ends it).
#[test]
fn s43c2_pin_namespace_lease_older_than_the_census_blocks() {
    for state in [LeaseState::Active, LeaseState::Expired, LeaseState::Fenced] {
        assert!(
            blocks(&[ns_pin(1, NS_A, state, CENSUS_TS - 1)]),
            "{state:?}"
        );
    }
    // the owner stamp's namespace decides, whatever tenant it names
    assert!(blocks(&[pin(
        1,
        OwnerScopeKind::Namespace,
        Some(T_OTHER),
        Some(NS_A),
        LeaseState::Active,
        1,
    )]));
}

/// DENY: a Deployment-scope lease covers every namespace: a fenced or expired broker instance lease older than the
/// census blocks (R-S43C1-e: only a live broker's own lease gets the hold window, `s43c2_pin_broker_lease_*`).
#[test]
fn s43c2_pin_deployment_lease_blocks() {
    for state in [LeaseState::Fenced, LeaseState::Expired] {
        assert!(
            blocks(&[pin(
                2,
                OwnerScopeKind::Deployment,
                None,
                None,
                state,
                CENSUS_TS - 1,
            )]),
            "{state:?}"
        );
    }
}

/// R-S43C1-e at realistic TSO values (PD milliseconds `<< 18`): a live broker's own lease (Active, not past its
/// expiry) blocks only when it protects below `census_ts - MAX_SNAPSHOT_HOLD`.
/// - ALLOW: protecting 1 s or exactly the hold before the census does not block.
/// - DENY: protecting 1 ms more than the hold before the census blocks.
/// - DENY: the same lease Fenced, Expired, or Active but past its `expires_at_tso_ms`, blocks at any age.
/// - DENY: a SnapshotInventory lease of the namespace 1 s old still blocks (the window is the broker's only).
#[test]
fn s43c2_pin_broker_lease_blocks_only_past_the_snapshot_hold() {
    use crate::gc_safepoint::{lease_blocks_census, ts_at_ms};
    let now_ms: u64 = 1_800_000_000_000;
    let census_ts = ts_at_ms(now_ms) | 7;
    let hold_ms = u64::try_from(nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD.as_millis()).unwrap();
    let (t, n) = ([T; 16], [NS_A; 16]);
    let at = |l: &ProtectedTimestampLease| lease_blocks_census(l, &t, &n, census_ts);
    let broker = |state: LeaseState, protected_ms: u64, expires_ms: u64| {
        let ts = ts_at_ms(protected_ms);
        let mut l = pin(3, OwnerScopeKind::Deployment, None, None, state, ts);
        l.expires_at_tso_ms = expires_ms;
        l
    };
    let live = now_ms + 60_000;
    assert!(!at(&broker(LeaseState::Active, now_ms - 1_000, live)));
    assert!(!at(&broker(LeaseState::Active, now_ms - hold_ms, live)));
    assert!(at(&broker(LeaseState::Active, now_ms - hold_ms - 1, live)));
    for state in [LeaseState::Fenced, LeaseState::Expired] {
        assert!(at(&broker(state, now_ms - 1_000, live)), "{state:?}");
    }
    assert!(at(&broker(LeaseState::Active, now_ms - 1_000, now_ms - 1)));
    let inventory = ns_pin(4, NS_A, LeaseState::Active, ts_at_ms(now_ms - 1_000));
    assert!(at(&inventory));
}

/// DENY: a tenant-scope (Administrative) lease of the namespace's tenant blocks, as does one of the whole
/// administrative domain (no tenant). PRESERVE: another tenant's does not.
#[test]
fn s43c2_pin_tenant_lease_of_the_namespaces_tenant_blocks() {
    let admin = |tenant| {
        pin(
            3,
            OwnerScopeKind::Administrative,
            tenant,
            None,
            LeaseState::Active,
            CENSUS_TS - 1,
        )
    };
    assert!(blocks(&[admin(Some(T))]));
    assert!(blocks(&[admin(None)]));
    assert!(!blocks(&[admin(Some(T_OTHER))]));
}

/// DENY: a lease row that fails its strict decode (here a flipped byte the CRC catches) refuses the census with
/// MD_VALUE_MALFORMED, even beside rows that would not block; it is never skipped. The coordinator's shared decode
/// refuses the same row, and a lease range past the deployment bound, the same way.
#[test]
fn s43c2_pin_corrupt_row_refuses() {
    let (k, mut v) = pin_row(&ns_pin(4, NS_B, LeaseState::Active, 1));
    let mid = v.len() / 2;
    v[mid] ^= 0xFF;
    let fine = pin_row(&ns_pin(5, NS_A, LeaseState::Released, 1));
    let (_, mut snap) = pin_census(vec![fine, (k.clone(), v.clone())]);
    assert_eq!(
        code(&block_on(snap.census_pin_blocks()).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert!(matches!(
        decode_lease_rows([(k, v)]),
        Err(LeaseRowsError::Malformed(e)) if e.code() == md::MD_VALUE_MALFORMED
    ));
    let overfull = (0..=MAX_LEASES).map(|_| (Vec::new(), Vec::new()));
    assert!(matches!(
        decode_lease_rows(overfull),
        Err(LeaseRowsError::TooMany)
    ));
}

/// DENY: a lease whose owner scope, kind or state is not a listed one blocks, whatever its timestamp, its owner or its
/// state. (A stored row with such a code fails the strict decode first and refuses the census: see the corrupt-row
/// test; this is the classification behind it.)
#[test]
fn s43c2_pin_unknown_scope_kind_or_state_blocks() {
    // would not block as listed: another namespace, protecting a timestamp after the census, Released
    let base = ns_pin(6, NS_B, LeaseState::Released, CENSUS_TS + 5);
    assert!(!lease_blocks_census(
        &base,
        &[T; 16],
        &[NS_A; 16],
        CENSUS_TS
    ));
    for scope in [0, 5, 99] {
        let l = ProtectedTimestampLease {
            owner_scope: scope,
            ..base.clone()
        };
        assert!(
            lease_blocks_census(&l, &[T; 16], &[NS_A; 16], CENSUS_TS),
            "scope {scope}"
        );
    }
    for kind in [0, 9, 99] {
        let l = ProtectedTimestampLease {
            kind,
            ..base.clone()
        };
        assert!(
            lease_blocks_census(&l, &[T; 16], &[NS_A; 16], CENSUS_TS),
            "kind {kind}"
        );
    }
    for state in [0, 5, 99] {
        let l = ProtectedTimestampLease {
            state,
            ..base.clone()
        };
        assert!(
            lease_blocks_census(&l, &[T; 16], &[NS_A; 16], CENSUS_TS),
            "state {state}"
        );
    }
}

/// ALLOW: another namespace's lease, a Released lease of the namespace, and a lease protecting the census timestamp or
/// a later one do not block, alone or together, nor does no lease at all; a lease committed after the census snapshot
/// is not in it. The answer is a bool only (no row, ID or timestamp).
#[test]
fn s43c2_pin_other_namespace_released_and_newer_leases_do_not_block() {
    let other = ns_pin(7, NS_B, LeaseState::Active, 1);
    let released = ns_pin(8, NS_A, LeaseState::Released, 1);
    let at = ns_pin(9, NS_A, LeaseState::Active, CENSUS_TS);
    let after = ns_pin(10, NS_A, LeaseState::Active, CENSUS_TS + 1);
    for l in [&other, &released, &at, &after] {
        assert!(!blocks(std::slice::from_ref(l)), "{l:?}");
    }
    assert!(!blocks(&[other, released, at, after]));
    assert!(!blocks(&[]));

    // the census snapshot's own timestamp: a lease committed after it is not seen
    let (src, mut snap) = pin_census(Vec::new());
    src.0
        .commit(vec![pin_row(&ns_pin(11, NS_A, LeaseState::Active, 1))]);
    assert!(!block_on(snap.census_pin_blocks()).unwrap());
    let mut later = block_on(open(&src, &census(NS_A), None)).unwrap();
    assert!(
        block_on(later.census_pin_blocks()).unwrap(),
        "a later census sees it"
    );
}

/// DENY: a snapshot of any scope other than RetireCensus cannot run the pin check (MD_SCOPE_VIOLATION, no store read).
/// PRESERVE: the census scope's snapshot over the same store can.
#[test]
fn s43c2_pin_check_only_under_a_retire_census_scope() {
    let (src, _) = pin_census(vec![pin_row(&ns_pin(12, NS_A, LeaseState::Active, 1))]);
    let mut io = block_on(open(&src, &scope(T, NS_A), None)).unwrap();
    let reads = src.0.reads.load(Ordering::SeqCst);
    assert_eq!(
        code(&block_on(io.census_pin_blocks()).unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(src.0.reads.load(Ordering::SeqCst), reads, "no store read");
    let mut snap = block_on(open(&src, &census(NS_A), None)).unwrap();
    assert!(block_on(snap.census_pin_blocks()).unwrap());
}

/// DENY: a census snapshot at or below the SafePoint it sees is refused (MD_SNAPSHOT_TOO_OLD), never answered.
/// PRESERVE: a SafePoint below the census timestamp lets the check run.
#[test]
fn s43c2_pin_check_refuses_at_or_below_the_safe_point() {
    let sp = |ts| {
        let k = dg::safe_point_key().unwrap();
        let body = SafePoint {
            safe_point_ts: ts,
            coordinator_epoch: 1,
            advanced_at_ns: 1,
            last_gc_call_outcome: GcCallOutcome::Ok as i32,
        };
        let v = dg::encode_record(&k, &body, 1).unwrap();
        (k, v)
    };
    for ts in [CENSUS_TS, CENSUS_TS + 1] {
        let (_, mut snap) = pin_census(vec![sp(ts)]);
        assert_eq!(
            code(&block_on(snap.census_pin_blocks()).unwrap_err()),
            md::MD_SNAPSHOT_TOO_OLD,
            "{ts}"
        );
    }
    let (_, mut snap) = pin_census(vec![sp(CENSUS_TS - 1)]);
    assert!(!block_on(snap.census_pin_blocks()).unwrap());
}
