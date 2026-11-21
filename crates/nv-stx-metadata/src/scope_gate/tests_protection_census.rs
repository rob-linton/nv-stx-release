//! S4.32 S6r (the lost-rows census; SEAM-03 owner nv-stx-6e's yes of 22 November 2026, purpose 57, P1-P5): the
//! `ProtectionCensus` scope. Its table written out by hand, then one deny and one allow per rule: read only; its own
//! namespace's RecordDirectory 0x22 only (P1); a read snapshot opens under it, but only the directory census ranges
//! take it, never the StagingLease range (P2); no marker, no unchecked operation.

use super::*;
use crate::authority::{
    CensusPart, RecordDirectoryKey, RecordOwnerKey, ScopedRange, SupersedingEnvelopeKey,
    directory_census_range, snapshot_key, snapshot_range, snapshot_scope, staging_lease_range,
};
use crate::records::record_directory::{RecordDirectoryEntry, RecordOwner, SupersedingEnvelope};
use nv_stx_types::id::RecordId;

/// The purpose's whole table (P1, P8): 0x22 point get and range read, 0x25 point get, namespace domain. Nothing else
/// in any domain.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Namespace, 0x22, Get),
    (DomainClass::Namespace, 0x22, Scan),
    (DomainClass::Namespace, 0x25, Get),
];

fn census(n: u8) -> MetadataScope {
    MetadataScope::for_test_protection_census(tenant(), ns(n), deadline())
}
fn record() -> RecordId {
    RecordId::from_bytes([0x5E; 16]).unwrap()
}
fn dir() -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: record(),
    }
}
fn dir_key(s: &MetadataScope) -> Vec<u8> {
    dir().encode(s).unwrap()
}
fn envelope() -> SupersedingEnvelopeKey {
    SupersedingEnvelopeKey {
        record: record(),
        key_id: [0x4B; 16],
        key_version: 2,
    }
}

#[test]
fn s432_s6r_the_protection_census_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::ProtectionCensus));
    assert_eq!(ScopePurpose::ProtectionCensus as u8, 57);
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::ProtectionCensus, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// P1. ALLOW: a point get of its own grouped 0x22 entry and a 0x22 range read. DENY: a 0x24 range read, a 0x26 get,
/// a 0x2B get, a put and a delete of 0x22, another namespace's 0x22 key, a marker and the unchecked operations.
#[test]
fn s432_s6r_reads_0x22_only_and_every_write_is_refused() {
    let s = census(2);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<RecordDirectoryEntry>(&dir_key(&s)).unwrap();
    g.scan_of::<RecordDirectoryEntry>().unwrap();
    scope_violation(g.scan(0x24), "0x24 range read");
    scope_violation(
        g.get::<SupersedingEnvelope>(&envelope().encode(&s).unwrap()),
        "0x26 get",
    );
    scope_violation(
        g.get::<RecordOwner>(&RecordOwnerKey { record: record() }.encode(&s).unwrap()),
        "0x2B get",
    );
    let entry = RecordDirectoryEntry::default();
    scope_violation(g.put(&dir_key(&s), &entry, Some(None)), "0x22 insert");
    scope_violation(g.put(&dir_key(&s), &entry, None), "0x22 overwrite");
    scope_violation(
        g.delete::<RecordDirectoryEntry>(&dir_key(&s)),
        "0x22 delete",
    );
    scope_violation(
        g.get::<RecordDirectoryEntry>(&dir_key(&census(3))),
        "another namespace's 0x22",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.marker(&object_marker()), "object marker");
    scope_violation(refuse_grant_scope(&s), "resolve");
}

/// P2. ALLOW: a census snapshot's 0x22 key and the directory census ranges (plain and grouped) inside the scope's own
/// headers. DENY: the StagingLease range (RetireCensus's alone), a 0x26 key and 0x2B range in the snapshot.
#[test]
fn s432_s6r_the_snapshot_takes_the_directory_census_only() {
    let now = Instant::now();
    let s = snapshot_scope(&census(2), None, now).unwrap();
    assert_eq!(s.purpose(), ScopePurpose::ProtectionCensus);
    assert_eq!(
        snapshot_key::<RecordDirectoryEntry>(&s, &dir(), now).unwrap(),
        dir_key(&s)
    );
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
    scope_violation(
        staging_lease_range(&s, None, 1, now).map(|_| ()),
        "ProtectionCensus staging census",
    );
    scope_violation(
        snapshot_key::<SupersedingEnvelope>(&s, &envelope(), now).map(|_| ()),
        "census 0x26 key",
    );
    scope_violation(
        snapshot_range::<RecordOwner>(&s, &ScopedRange::family(), 8, now).map(|_| ()),
        "census 0x2B range",
    );
    // PRESERVE: RetireCensus keeps its StagingLease range
    let retire = MetadataScope::for_test_retire_census(tenant(), ns(2), deadline());
    staging_lease_range(&retire, None, 1, now).unwrap();
}

/// P8. ALLOW: a point get of its own namespace's StripeDescriptor 0x25 row, in the gate and in the snapshot. DENY: a
/// 0x25 range read, a 0x25 put and delete, and another namespace's 0x25 key.
#[cfg(feature = "ec-provisional")]
#[test]
fn s432_s6r_a_stripe_descriptor_is_a_point_get_only() {
    use crate::authority::StripeDescriptorKey;
    use crate::records::record_directory::StripeDescriptorBody;
    let key = StripeDescriptorKey {
        stripe: nv_stx_types::id::EcGroupId::from_bytes([0x57; 16]).unwrap(),
    };
    let s = census(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = key.encode(&s).unwrap();
    g.get::<StripeDescriptorBody>(&own).unwrap();
    scope_violation(g.scan_of::<StripeDescriptorBody>(), "0x25 range read");
    let body = StripeDescriptorBody::new(b"NVSTXSTR".to_vec()).unwrap();
    scope_violation(g.put(&own, &body, Some(None)), "0x25 insert");
    scope_violation(g.delete::<StripeDescriptorBody>(&own), "0x25 delete");
    scope_violation(
        g.get::<StripeDescriptorBody>(&key.encode(&census(3)).unwrap()),
        "another namespace's 0x25",
    );
    let now = Instant::now();
    let snap = snapshot_scope(&census(2), None, now).unwrap();
    assert_eq!(
        snapshot_key::<StripeDescriptorBody>(&snap, &key, now).unwrap(),
        own
    );
    scope_violation(
        snapshot_range::<StripeDescriptorBody>(&snap, &ScopedRange::family(), 8, now).map(|_| ()),
        "census 0x25 range",
    );
}

/// P4. The two census purposes stay apart: a ProtectionCensus scope is never a RetireCensus one, so it gets none of
/// RetireCensus's extra families, and a RetireCensus scope is never a ProtectionCensus one.
#[test]
fn s432_s6r_the_two_census_scopes_never_stand_in_for_each_other() {
    let p = census(2);
    let r = MetadataScope::for_test_retire_census(tenant(), ns(2), deadline());
    assert_eq!(p.purpose(), ScopePurpose::ProtectionCensus);
    assert_eq!(r.purpose(), ScopePurpose::RetireCensus);
    assert_ne!(p.purpose(), r.purpose());
    // DENY: what only RetireCensus reads
    for (family, op) in [(0x24, Scan), (0x26, Get), (0x2B, Get)] {
        assert!(family_admitted(
            ScopePurpose::RetireCensus,
            DomainClass::Namespace,
            family,
            op
        ));
        assert!(!family_admitted(
            ScopePurpose::ProtectionCensus,
            DomainClass::Namespace,
            family,
            op
        ));
    }
}
