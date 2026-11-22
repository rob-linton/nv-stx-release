//! S4.20 P1b-2a (SEAM-03 owner nv-stx5's R1 of 19 November 2026; SEAM-01 owner nv-stx's condition (d)): the
//! `OutboxConsumerRegister` scope (purpose 49). Its table written out by hand, then the one write it admits (ALLOW: the
//! insert-if-absent of a fresh row of its own consumer) beside every write it refuses (DENY: a plain put, an overwrite,
//! a cursor advance, another consumer's row, a value naming another consumer, any other family); no marker, no
//! unchecked operation.

use super::*;
use crate::records::outbox::OutboxPartitionHead;

fn register(n: u8) -> MetadataScope {
    scope(ScopePurpose::OutboxConsumerRegister, n)
}

/// The purpose's whole table: the namespace's OutboxConsumer `0x72` by point get and put (narrowed by
/// `ScopeGate::put`). Nothing else in any domain.
#[test]
fn p1b2a_the_register_table_is_written_out() {
    let domains = [
        DomainClass::Namespace,
        DomainClass::NamespaceStaging,
        DomainClass::Infrastructure,
        DomainClass::Administrative,
        DomainClass::Deployment,
    ];
    let mut allowed = 0usize;
    for d in domains {
        for f in 0..=255u8 {
            for op in [Get, Scan, Put, Delete] {
                let want = d == DomainClass::Namespace && f == 0x72 && matches!(op, Get | Put);
                let got = family_admitted(ScopePurpose::OutboxConsumerRegister, d, f, op);
                assert_eq!(got, want, "{d:?} 0x{f:02X} {op:?}");
                allowed += usize::from(got);
            }
        }
    }
    assert_eq!(allowed, 2);
    assert!(restricts(ScopePurpose::OutboxConsumerRegister));
    assert_eq!(ScopePurpose::OutboxConsumerRegister as u8, 49);
}

/// ALLOW: the registration itself, a point get of its own consumer's row and the insert-if-absent of a fresh row naming
/// it at `acked_order` 0. DENY: a plain put, an overwrite at a revision, a cursor advance (a fresh value with
/// `acked_order` > 0, as insert or by compare-and-set), another consumer's row (read or written), a value naming another
/// consumer under its own key, a partition head; no marker, no unchecked operation, no grant-scope call.
#[test]
fn p1b2a_a_registration_inserts_its_own_fresh_rows_only() {
    let s = register(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = cursor_key(OWN, 7).encode(&s).unwrap();
    let other = cursor_key(OTHER, 7).encode(&s).unwrap();
    // ALLOW
    g.get::<OutboxConsumer>(&own).unwrap();
    g.read::<OutboxConsumer>(&own, None);
    g.put(&own, &cursor(OWN, 0), Some(None)).unwrap();
    // DENY: the write kinds
    scope_violation(g.put(&own, &cursor(OWN, 0), None), "a plain put");
    scope_violation(g.put(&own, &cursor(OWN, 0), Some(Some(1))), "an overwrite");
    scope_violation(
        g.put(&own, &cursor(OWN, 5), Some(Some(1))),
        "a cursor advance by compare-and-set",
    );
    scope_violation(
        g.put(&own, &cursor(OWN, 5), Some(None)),
        "a fresh row past order 0",
    );
    // DENY: another consumer
    scope_violation(
        g.get::<OutboxConsumer>(&other),
        "another consumer's row read",
    );
    scope_violation(
        g.put(&other, &cursor(OTHER, 0), Some(None)),
        "another consumer's row",
    );
    scope_violation(
        g.put(&own, &cursor(OTHER, 0), Some(None)),
        "a value naming another consumer",
    );
    // DENY: every other family and operation
    let head = crate::authority::OutboxPartitionHeadKey { partition: 7 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<OutboxPartitionHead>(&head), "a partition head read");
    scope_violation(g.delete::<OutboxConsumer>(&own), "a delete");
    scope_violation(g.scan(0x72), "a range read");
    scope_violation(g.marker(&standalone()), "a marker");
    scope_violation(g.unchecked(), "unchecked");
    scope_violation(refuse_grant_scope(&s), "resolve");
}

/// DENY: the constructor refuses an invalid consumer. ALLOW: a valid one, self-marked by its CommitId and naming it.
#[test]
fn p1b2a_the_register_scope_names_its_consumer_and_is_self_marked() {
    let ns2 = nv_stx_types::NamespaceScope {
        tenant: tenant(),
        namespace: ns(2),
    };
    let c = CommitId::from_bytes([0x49; 16]).unwrap();
    for consumer in ["", "has space", &"x".repeat(65)] {
        scope_violation(
            MetadataScope::for_test_outbox_consumer_register(ns2, c, consumer, deadline())
                .map(|_| ()),
            "constructor",
        );
    }
    let s = register(2);
    assert_eq!(s.purpose(), ScopePurpose::OutboxConsumerRegister);
    assert_eq!(s.delivery_consumer(), Some(OWN));
    assert_eq!(s.self_marked_commit(), Some(&c));
}
