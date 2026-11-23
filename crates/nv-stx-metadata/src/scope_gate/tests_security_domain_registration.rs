//! S4.10b2-1 (SEAM-03 owner nv-stx's ruling of 22 November 2026, conditions 6 and 7): the
//! `SecurityDomainRegistrationAdmin` scope (purpose 59). Its table written out by hand (family codes as literals), then
//! one deny and one allow per rule: its own namespace's SecurityDomainRegistration `0xC3` by exact key, point get and
//! insert-if-absent only (no overwrite, range read or delete, no other namespace's, no prefix); outbox partition 0 only
//! after this transaction's `0xC3` insert; no marker; no other purpose writes `0xC3`; and only a grant of its own
//! operation builds the scope.

use super::*;
use crate::authority::{
    NamespaceSecurityProfileKey, OutboxEventKey, OutboxPartitionHeadKey,
    SecurityDomainRegistrationKey,
};
use crate::records::namespace_security_profile::NamespaceSecurityProfile;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::security_domain_registration::SecurityDomainRegistration;
use nv_stx_types::id::{CommitId, OutboxEventId, PrincipalId, SecurityDomainId};

/// The purpose's whole table: in the namespace domain 0xC3 get and write (narrowed by the gate), the outbox event
/// insert and the partition head get and compare-and-set; (S4.10b2-1b) its actor's 0x0B get and insert. Nothing
/// administrative, no scan, no delete.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Namespace, 0x0B, Get),
    (DomainClass::Namespace, 0x0B, Put),
    (DomainClass::Namespace, 0x70, Put),
    (DomainClass::Namespace, 0x71, Get),
    (DomainClass::Namespace, 0x71, Put),
    (DomainClass::Namespace, 0xC3, Get),
    (DomainClass::Namespace, 0xC3, Put),
];

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn sdr_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_security_domain_registration(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    )
}
fn sdr_key(s: &MetadataScope, b: u8) -> Vec<u8> {
    SecurityDomainRegistrationKey {
        security_domain: SecurityDomainId::from_bytes([b; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn event_key(s: &MetadataScope, p: u16) -> Vec<u8> {
    OutboxEventKey {
        partition: p,
        commit_order: 1,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn row() -> SecurityDomainRegistration {
    SecurityDomainRegistration::default()
}

#[test]
fn s410b2_the_security_domain_registration_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::SecurityDomainRegistrationAdmin));
    assert_eq!(ScopePurpose::SecurityDomainRegistrationAdmin as u8, 59);
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(
                        ScopePurpose::SecurityDomainRegistrationAdmin,
                        domain,
                        family,
                        op
                    ),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// ALLOW: a point get and an insert-if-absent of its own namespace's 0xC3 key. DENY: a non-insert put (a plain put and a
/// compare-and-set), a range read, a delete, another namespace's 0xC3 key (read or written), a prefix (a key with no
/// security domain) and a widened key, and the 0xC0 profile.
#[test]
fn s410b2_purpose_59_inserts_its_own_namespaces_registration_only() {
    let s = sdr_scope(2);
    assert_eq!(s.purpose(), ScopePurpose::SecurityDomainRegistrationAdmin);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = sdr_key(&s, 0x0C);
    g.get::<SecurityDomainRegistration>(&own).unwrap();
    g.put(&own, &row(), Some(None)).unwrap();
    scope_violation(g.put(&own, &row(), None), "a 0xC3 plain put");
    scope_violation(g.put(&own, &row(), Some(Some(1))), "a 0xC3 compare-and-set");
    scope_violation(
        g.scan_of::<SecurityDomainRegistration>(),
        "a 0xC3 range read",
    );
    scope_violation(
        g.delete::<SecurityDomainRegistration>(&own),
        "a 0xC3 delete",
    );
    // DENY (nv-stx's condition 6): another namespace's key, read or written
    let foreign = sdr_key(&sdr_scope(3), 0x0C);
    scope_violation(
        g.get::<SecurityDomainRegistration>(&foreign),
        "another namespace's 0xC3 get",
    );
    scope_violation(
        g.put(&foreign, &row(), Some(None)),
        "another namespace's 0xC3 insert",
    );
    // DENY: a prefix and a widened key
    let prefix = &own[..own.len() - 16];
    scope_violation(g.get::<SecurityDomainRegistration>(prefix), "a 0xC3 prefix");
    let mut widened = own.clone();
    widened.push(0);
    scope_violation(g.put(&widened, &row(), Some(None)), "a widened 0xC3 key");
    // DENY: another family of its own namespace
    let c0 = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<NamespaceSecurityProfile>(&c0), "a 0xC0 get");
    scope_violation(g.unchecked(), "an unchecked operation");
}

/// DENY: an outbox event or head move before any 0xC3 insert in the transaction (the outbox is widened for the
/// record's own audit row only). ALLOW: after the insert, the partition 0 event insert and the head compare-and-set.
/// DENY after the insert: another partition, an event overwrite, a head plain put, and every marker.
#[test]
fn s410b2_the_audit_append_is_admitted_only_beside_the_0xc3_insert() {
    let s = sdr_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    let h = OutboxPartitionHead::default();
    // DENY: no 0xC3 insert yet
    scope_violation(
        g.put(&event_key(&s, 0), &OutboxEvent::default(), Some(None)),
        "an audit event without the 0xC3 insert",
    );
    scope_violation(
        g.put(&head, &h, Some(Some(1))),
        "a head move without the 0xC3 insert",
    );
    // a refused 0xC3 write does not open the outbox either
    scope_violation(g.put(&sdr_key(&s, 0x0C), &row(), None), "a 0xC3 plain put");
    scope_violation(
        g.put(&event_key(&s, 0), &OutboxEvent::default(), Some(None)),
        "an audit event after a refused 0xC3 write",
    );
    // ALLOW: the insert, then its audit row
    g.get::<OutboxPartitionHead>(&head).unwrap();
    g.put(&sdr_key(&s, 0x0C), &row(), Some(None)).unwrap();
    g.put(&event_key(&s, 0), &OutboxEvent::default(), Some(None))
        .unwrap();
    g.put(&head, &h, Some(Some(1))).unwrap();
    // DENY: another partition, an event overwrite, a head plain put, a marker
    scope_violation(
        g.put(&event_key(&s, 1), &OutboxEvent::default(), Some(None)),
        "partition 1",
    );
    scope_violation(
        g.put(&event_key(&s, 0), &OutboxEvent::default(), None),
        "an event plain put",
    );
    scope_violation(g.put(&head, &h, None), "a head plain put");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.marker(&object_marker()), "object marker");
}

/// (S4.10b2-1b, the route's SEAM-20 replay) ALLOW: a point get of the scope's own actor's 0x0B row at any time, and its
/// insert after this transaction's 0xC3 insert. DENY: another actor's 0x0B row (read or written), the insert before the
/// 0xC3 insert, a plain put or compare-and-set of it, a range read and a delete.
#[test]
fn s410b2_1b_the_idempotency_record_is_the_actors_own_and_beside_the_insert() {
    use crate::authority::IdempotencyRecordKey;
    use crate::records::idempotency::IdempotencyRecord;
    let s = sdr_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let idem = |actor: [u8; 16]| {
        IdempotencyRecordKey {
            actor_id: actor,
            idem_key: "register-key-0001".into(),
        }
        .encode(&s)
        .unwrap()
    };
    let own = idem(*actor().as_bytes());
    let other = idem([0x5B; 16]);
    g.get::<IdempotencyRecord>(&own).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&other),
        "another actor's 0x0B get",
    );
    // DENY: before the 0xC3 insert
    scope_violation(
        g.put(&own, &IdempotencyRecord::default(), Some(None)),
        "a 0x0B insert without the 0xC3 insert",
    );
    g.put(&sdr_key(&s, 0x0C), &row(), Some(None)).unwrap();
    // ALLOW: the actor's own insert beside the 0xC3 insert
    g.put(&own, &IdempotencyRecord::default(), Some(None))
        .unwrap();
    scope_violation(
        g.put(&other, &IdempotencyRecord::default(), Some(None)),
        "another actor's 0x0B insert",
    );
    scope_violation(
        g.put(&own, &IdempotencyRecord::default(), None),
        "a 0x0B plain put",
    );
    scope_violation(
        g.put(&own, &IdempotencyRecord::default(), Some(Some(1))),
        "a 0x0B compare-and-set",
    );
    scope_violation(g.scan_of::<IdempotencyRecord>(), "a 0x0B range read");
    scope_violation(g.delete::<IdempotencyRecord>(&own), "a 0x0B delete");
}

/// (S4.10b2-1b; nv-stx's SEAM-03 ruling of 22 November 2026 (b)) DENY: under the route's pre-KMS check scope (purpose
/// 59, no CommitId) every write is refused: the 0xC3 insert, the actor's own 0x0B insert, the outbox event and head,
/// a delete and a marker. ALLOW: its point gets of the 0xC3 row and of the actor's own 0x0B row; and the record scope
/// (self-marked) inserts the same rows.
#[test]
fn s410b2_1b_the_check_scope_reads_and_never_writes() {
    use crate::authority::IdempotencyRecordKey;
    use crate::records::idempotency::IdempotencyRecord;
    let s = MetadataScope::for_test_security_domain_registration_check(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    );
    assert_eq!(s.purpose(), ScopePurpose::SecurityDomainRegistrationAdmin);
    assert!(s.self_marked_commit().is_none());
    let idem = IdempotencyRecordKey {
        actor_id: *actor().as_bytes(),
        idem_key: "register-key-0001".into(),
    }
    .encode(&s)
    .unwrap();
    let own = sdr_key(&s, 0x0C);
    let mut g = ScopeGate::new(&s).unwrap();
    // ALLOW: the two point gets
    g.get::<SecurityDomainRegistration>(&own).unwrap();
    g.get::<IdempotencyRecord>(&idem).unwrap();
    // DENY: every write, the 0xC3 insert first
    scope_violation(g.put(&own, &row(), Some(None)), "a 0xC3 insert");
    scope_violation(
        g.put(&idem, &IdempotencyRecord::default(), Some(None)),
        "a 0x0B insert",
    );
    scope_violation(
        g.put(&event_key(&s, 0), &OutboxEvent::default(), Some(None)),
        "an outbox event",
    );
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(
        g.put(&head, &OutboxPartitionHead::default(), Some(Some(1))),
        "an outbox head move",
    );
    scope_violation(
        g.delete::<SecurityDomainRegistration>(&own),
        "a 0xC3 delete",
    );
    // ALLOW: the record scope writes the same rows (insert, its 0x0B beside it)
    let r = sdr_scope(2);
    let mut w = ScopeGate::new(&r).unwrap();
    w.put(&sdr_key(&r, 0x0C), &row(), Some(None)).unwrap();
    w.put(&idem, &IdempotencyRecord::default(), Some(None))
        .unwrap();
}

/// (nv-stx's condition 6) DENY: no other purpose writes, deletes or range-reads a 0xC3 row: the namespace profile and
/// bucket integrity admins (restricted), and the unrestricted object-io and bucket-admin scopes. PRESERVE: an
/// unrestricted purpose keeps its point get, and its own families stay open. (S4.10b2-2) The namespace profile admin's
/// one exception is its exact-key point get (`s410b22_the_profile_update_reads_its_own_0xc3_by_exact_key_only`); every
/// other restricted purpose here still has none.
#[test]
fn s410b2_no_other_purpose_puts_a_0xc3_row() {
    for purpose in [
        ScopePurpose::NamespaceProfileAdmin,
        ScopePurpose::BucketIntegrityAdmin,
        ScopePurpose::KeyRewrapAdmin,
        ScopePurpose::ObjectIo,
        ScopePurpose::BucketAdmin,
    ] {
        let s = MetadataScope::for_grant_test(tenant(), ns(2), purpose, None, deadline());
        let mut g = ScopeGate::new(&s).unwrap();
        let k = sdr_key(&s, 0x0C);
        scope_violation(
            g.put(&k, &row(), Some(None)),
            "another purpose's 0xC3 insert",
        );
        scope_violation(g.put(&k, &row(), None), "another purpose's 0xC3 put");
        scope_violation(
            g.delete::<SecurityDomainRegistration>(&k),
            "another purpose's 0xC3 delete",
        );
        scope_violation(
            g.scan_of::<SecurityDomainRegistration>(),
            "another purpose's 0xC3 range read",
        );
        let get = g.get::<SecurityDomainRegistration>(&k);
        if restricts(purpose) && purpose != ScopePurpose::NamespaceProfileAdmin {
            scope_violation(get, "a restricted purpose's 0xC3 get");
        } else {
            get.unwrap();
        }
    }
    // PRESERVE: an object-io scope still writes its own families
    let s =
        MetadataScope::for_grant_test(tenant(), ns(2), ScopePurpose::ObjectIo, None, deadline());
    let mut g = ScopeGate::new(&s).unwrap();
    g.put(&event_key(&s, 0), &OutboxEvent::default(), None)
        .unwrap();
}

/// (S4.10b2-2) The namespace profile update binds a selected default to its registration. ALLOW: the
/// `NamespaceProfileAdmin` scope's exact-key point get of its own namespace's 0xC3 row (locked or not). DENY: its
/// insert, plain put and compare-and-set of 0xC3, a 0xC3 delete and range read, another namespace's 0xC3 key, a prefix
/// and a widened key. PRESERVE: its own 0xC0 point get.
#[test]
fn s410b22_the_profile_update_reads_its_own_0xc3_by_exact_key_only() {
    let s = MetadataScope::for_test_namespace_profile_as(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        actor(),
    );
    assert_eq!(s.purpose(), ScopePurpose::NamespaceProfileAdmin);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = sdr_key(&s, 0x0C);
    // ALLOW
    g.get::<SecurityDomainRegistration>(&own).unwrap();
    // DENY: every write, a delete and a range read of 0xC3
    scope_violation(g.put(&own, &row(), Some(None)), "a profile 0xC3 insert");
    scope_violation(g.put(&own, &row(), None), "a profile 0xC3 plain put");
    scope_violation(
        g.put(&own, &row(), Some(Some(1))),
        "a profile 0xC3 compare-and-set",
    );
    scope_violation(
        g.delete::<SecurityDomainRegistration>(&own),
        "a profile 0xC3 delete",
    );
    scope_violation(
        g.scan_of::<SecurityDomainRegistration>(),
        "a profile 0xC3 range read",
    );
    // DENY: another namespace's key, a prefix and a widened key
    let foreign = sdr_key(&sdr_scope(3), 0x0C);
    scope_violation(
        g.get::<SecurityDomainRegistration>(&foreign),
        "another namespace's 0xC3 get",
    );
    let prefix = &own[..own.len() - 16];
    scope_violation(
        g.get::<SecurityDomainRegistration>(prefix),
        "a 0xC3 prefix get",
    );
    let mut widened = own.clone();
    widened.push(0);
    scope_violation(
        g.get::<SecurityDomainRegistration>(&widened),
        "a widened 0xC3 get",
    );
    // PRESERVE: the profile's own row
    let c0 = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    g.get::<NamespaceSecurityProfile>(&c0).unwrap();
}
