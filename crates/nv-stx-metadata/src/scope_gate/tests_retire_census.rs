//! S4.3 PR-C slice C1 (nv-stx5's SEAM-03 ruling R-S43C1 of 16 November 2026): the `RetireCensus` scope (purpose 37;
//! 33 is NamespaceAuditSeal's, XO 17 November 2026).
//! Its table written out by hand (family codes as literals), then one deny and one allow per rule: read only; its own
//! namespace's RecordDirectory 0x22, StagingLease 0x24 and SupersedingEnvelope 0x26 only; no marker, no unchecked
//! operation; the one restricted purpose a read snapshot opens under, whose snapshot reads the same table.

use super::*;
use crate::authority::{
    CensusPart, RecordDirectoryKey, ScopedRange, SupersedingEnvelopeKey, directory_census_range,
    snapshot_key, snapshot_range, snapshot_scope, staging_lease_range,
};
use crate::records::record_directory::{RecordDirectoryEntry, SupersedingEnvelope};
use nv_stx_types::id::RecordId;

/// The purpose's whole table: 0x22, 0x24 and 0x26 point get and range read (namespace domain). Nothing else in any
/// domain.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Namespace, 0x22, Get),
    (DomainClass::Namespace, 0x22, Scan),
    (DomainClass::Namespace, 0x24, Get),
    (DomainClass::Namespace, 0x24, Scan),
    (DomainClass::Namespace, 0x26, Get),
    (DomainClass::Namespace, 0x26, Scan),
    // (S4.3 slices (a)+(b)) the RecordOwner 0x2B point get a key-rewrap step reads; never its range or a write
    (DomainClass::Namespace, 0x2B, Get),
];

fn census(n: u8) -> MetadataScope {
    MetadataScope::for_test_retire_census(tenant(), ns(n), deadline())
}
fn record() -> RecordId {
    RecordId::from_bytes([0x5E; 16]).unwrap()
}
fn dir_key(s: &MetadataScope) -> Vec<u8> {
    dir().encode(s).unwrap()
}
fn dir() -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: record(),
    }
}
fn envelope() -> SupersedingEnvelopeKey {
    SupersedingEnvelopeKey {
        record: record(),
        key_id: [0x4B; 16],
        key_version: 2,
    }
}
fn head() -> ObjectHeadKey {
    ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
}

#[test]
fn s43c1_the_retire_census_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::RetireCensus));
    assert_eq!(ScopePurpose::RetireCensus as u8, 37);
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::RetireCensus, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// ALLOW: a point get of its own grouped 0x22 entry and of a 0x26 row, and range reads of 0x22, 0x24 and 0x26, in one
/// transaction's gate. DENY: a write and a delete of each, another family's read, another namespace's 0x22 key, a
/// marker and the unchecked operations.
#[test]
fn s43c1_reads_pass_and_every_write_is_refused() {
    let s = census(2);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<RecordDirectoryEntry>(&dir_key(&s)).unwrap();
    g.get::<SupersedingEnvelope>(&envelope().encode(&s).unwrap())
        .unwrap();
    g.scan_of::<RecordDirectoryEntry>().unwrap();
    g.scan_of::<SupersedingEnvelope>().unwrap();
    g.scan(0x24).unwrap();
    let entry = RecordDirectoryEntry::default();
    scope_violation(g.put(&dir_key(&s), &entry, Some(None)), "0x22 insert");
    scope_violation(g.put(&dir_key(&s), &entry, None), "0x22 overwrite");
    scope_violation(
        g.delete::<RecordDirectoryEntry>(&dir_key(&s)),
        "0x22 delete",
    );
    scope_violation(
        g.delete::<SupersedingEnvelope>(&envelope().encode(&s).unwrap()),
        "0x26 delete",
    );
    scope_violation(
        g.get::<ObjectHead>(&head().encode(&s).unwrap()),
        "0x10 head",
    );
    scope_violation(g.scan(0x10), "0x10 range read");
    scope_violation(
        g.get::<RecordDirectoryEntry>(&dir_key(&census(3))),
        "another namespace's 0x22",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.marker(&object_marker()), "object marker");
    // the scope-level calls a gate cannot follow (resolve) stay refused; CP-019's read_snapshot admits the census
    // scope by name, and `snapshot_scope` below is the snapshot's own check
    scope_violation(refuse_grant_scope(&s), "resolve");
}

/// ALLOW: a read snapshot opens under ObjectIo (unchanged), RetireCensus and (S4.32 S6r, P2) ProtectionCensus. DENY:
/// every other purpose there is.
#[test]
fn s43c1_a_snapshot_opens_under_object_io_and_the_censuses_only() {
    let now = Instant::now();
    let mut opened = 0usize;
    for p in EVERY_PURPOSE {
        let r = snapshot_scope(&scope(p, 2), None, now);
        if matches!(
            p,
            ScopePurpose::ObjectIo | ScopePurpose::RetireCensus | ScopePurpose::ProtectionCensus
        ) {
            assert_eq!(r.unwrap().purpose(), p);
            opened += 1;
        } else {
            scope_violation(r.map(|_| ()), &format!("{p:?} snapshot"));
        }
    }
    assert_eq!(opened, 3);
}

/// ALLOW: a census snapshot's key and range builders take 0x22 (grouped key) and 0x26; ObjectIo still takes the head
/// (PRESERVE). DENY: a census snapshot's head key and head range, before any read.
#[test]
fn s43c1_a_census_snapshot_reads_only_its_families() {
    let now = Instant::now();
    let s = snapshot_scope(&census(2), None, now).unwrap();
    assert_eq!(
        snapshot_key::<RecordDirectoryEntry>(&s, &dir(), now).unwrap(),
        dir_key(&s)
    );
    snapshot_key::<SupersedingEnvelope>(&s, &envelope(), now).unwrap();
    snapshot_range::<SupersedingEnvelope>(&s, &ScopedRange::of_record(&record()), 8, now).unwrap();
    scope_violation(
        snapshot_key::<ObjectHead>(&s, &head(), now).map(|_| ()),
        "census head key",
    );
    scope_violation(
        snapshot_range::<ObjectHead>(&s, &ScopedRange::family(), 8, now).map(|_| ()),
        "census head range",
    );
    let io = snapshot_scope(&scope(ScopePurpose::ObjectIo, 2), None, now).unwrap();
    snapshot_key::<ObjectHead>(&io, &head(), now).unwrap();
    snapshot_range::<ObjectHead>(&io, &ScopedRange::family(), 8, now).unwrap();
}

/// S4.3 slices (a)+(b) (the SEAM-03 owner's widening of RetireCensus; no purpose 49). ALLOW: a census snapshot's point
/// get of its own namespace's RecordOwner 0x2B row (a key-rewrap step reads a selected record's object and
/// generation). DENY: a 0x2B range read, any 0x2B write or delete in a census transaction's gate, and another
/// namespace's 0x2B key.
#[test]
fn s43_a_census_snapshot_point_gets_record_owner_only() {
    use crate::authority::RecordOwnerKey;
    use crate::records::record_directory::RecordOwner;
    let now = Instant::now();
    let s = snapshot_scope(&census(2), None, now).unwrap();
    let owner = RecordOwnerKey { record: record() };
    snapshot_key::<RecordOwner>(&s, &owner, now).unwrap();
    scope_violation(
        snapshot_range::<RecordOwner>(&s, &ScopedRange::family(), 8, now).map(|_| ()),
        "census 0x2B range",
    );
    let c = census(2);
    let mut g = ScopeGate::new(&c).unwrap();
    let own = owner.encode(&c).unwrap();
    g.get::<RecordOwner>(&own).unwrap();
    scope_violation(g.scan_of::<RecordOwner>(), "0x2B range read");
    scope_violation(
        g.put(&own, &RecordOwner::default(), Some(None)),
        "0x2B insert",
    );
    scope_violation(g.delete::<RecordOwner>(&own), "0x2B delete");
    scope_violation(
        g.get::<RecordOwner>(&owner.encode(&census(3)).unwrap()),
        "another namespace's 0x2B",
    );
}

/// ALLOW: the census ranges under RetireCensus lie inside the scope's own 0x22, 0xE7 and 0x24 headers. DENY: the same
/// ranges under ObjectIo (the census is RetireCensus's alone), and a limit of 0 or above 256.
#[test]
fn s43c1_census_ranges_are_retire_census_only_and_bounded() {
    let now = Instant::now();
    let s = census(2);
    let header = |family: u8| {
        let mut h = crate::key::ScopeHeader::namespace(tenant().as_bytes(), ns(2).as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec();
        h.push(family);
        h
    };
    let plain = directory_census_range(&s, CensusPart::Plain, None, 256, now).unwrap();
    assert_eq!(plain.start, header(0x22));
    assert_eq!(plain.end, header(0x23));
    let grouped = directory_census_range(&s, CensusPart::Grouped, None, 1, now).unwrap();
    assert_eq!(grouped.start, header(0xE7));
    assert_eq!(grouped.end, header(0xE8));
    let staging = staging_lease_range(&s, None, 1, now).unwrap();
    assert_eq!(staging.start, header(0x24));
    let io = scope(ScopePurpose::ObjectIo, 2);
    scope_violation(
        directory_census_range(&io, CensusPart::Plain, None, 1, now).map(|_| ()),
        "ObjectIo census",
    );
    scope_violation(
        staging_lease_range(&io, None, 1, now).map(|_| ()),
        "ObjectIo staging census",
    );
    for limit in [0, 257] {
        let e = directory_census_range(&s, CensusPart::Plain, None, limit, now).unwrap_err();
        assert_eq!(e.code(), md::MD_KEY_MALFORMED, "limit {limit}");
    }
}
