//! S4.18 T5-1b (SEAM-03 owner nv-stx's OK, C1-C3; SEAM-14 owner nv-stx7's C3): the export-read scope
//! ([`OP_EXPORT_READ`], 0x7F05) is read-only by enforcement. It opens only under `ObjectIo` and only as one namespace's
//! data scope (C1, C3), only a read-only transaction opens under it (C2, at open), and every mutation through its gate
//! is `MD_SCOPE_VIOLATION`, even inside a read-only transaction (C2, op-level). Each DENY is paired with a PRESERVE on
//! the same fixture under another operation.

use super::*;
use crate::authority::{
    IdempotencyRecordKey, OP_EXPORT_READ, ObjectHeadKey, OutboxEventKey, TxnMode, TxnOptions,
};
use crate::records::idempotency::IdempotencyRecord;
use crate::records::outbox::OutboxEvent;
use crate::records::publication::ObjectHead;
use nv_stx_types::context::OperationCode;
use nv_stx_types::id::{BucketId, OutboxEventId};
use nv_stx_types::name::ObjectKey;

fn export_scope(purpose: ScopePurpose) -> MetadataScope {
    MetadataScope::for_test_operation(purpose, Some(OP_EXPORT_READ), tenant(), ns(2), deadline())
}

/// The same shape under SEAM-07 `PutObject` (20), the PRESERVE fixture.
fn put_object_scope() -> MetadataScope {
    MetadataScope::for_test_operation(
        ScopePurpose::ObjectIo,
        Some(OperationCode(20)),
        tenant(),
        ns(2),
        deadline(),
    )
}

fn read_only() -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: deadline(),
    }
}

fn head(s: &MetadataScope) -> Vec<u8> {
    ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(s)
    .unwrap()
}

/// nv-stx's C1 (and the C4 literal): OP_EXPORT_READ is 0x7F05. ALLOW: under ObjectIo it opens and reads (a point get, a
/// head range read). DENY: OP_EXPORT_READ under every other purpose, GcPlanning (the maintenance scope's) among them.
#[test]
fn s418_t51b_export_read_opens_only_the_object_io_purpose() {
    // independent oracle: the pilot allocation written as a literal
    assert_eq!(OP_EXPORT_READ, OperationCode(0x7F05));
    let s = export_scope(ScopePurpose::ObjectIo);
    let g =
        ScopeGate::new(&s).unwrap_or_else(|e| panic!("ALLOW: ObjectIo with OP_EXPORT_READ: {e:?}"));
    g.get::<ObjectHead>(&head(&s)).unwrap();
    g.scan(crate::authority::FAMILY_OBJECT_HEAD).unwrap();
    assert!(
        crate::authority::snapshot_scope(&s, None, std::time::Instant::now()).is_ok(),
        "ALLOW: the GET engine's read snapshot opens under it"
    );
    let mut refused = 0usize;
    for p in EVERY_PURPOSE
        .into_iter()
        .filter(|p| *p != ScopePurpose::ObjectIo)
    {
        let e = ScopeGate::new(&export_scope(p))
            .err()
            .unwrap_or_else(|| panic!("DENY: {p:?} with OP_EXPORT_READ opened"));
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{p:?}");
        refused += 1;
    }
    // harness: every other purpose was tried, GcPlanning (what `for_maintenance` gives it) included
    assert_eq!(refused, EVERY_PURPOSE.len() - 1);
    assert!(EVERY_PURPOSE.contains(&ScopePurpose::GcPlanning));
}

/// nv-stx's C2, at open. ALLOW: a read-only transaction (optimistic, no mutation, no write bytes) under the export-read
/// scope. DENY: a publication (pessimistic) transaction, and an optimistic one declaring a mutation or write bytes.
/// PRESERVE: the same three open under PutObject.
#[test]
fn s418_t51b_export_read_opens_only_a_read_only_transaction() {
    let g = ScopeGate::new(&export_scope(ScopePurpose::ObjectIo)).unwrap();
    g.admit_txn(&read_only()).unwrap();
    let writes = [
        TxnOptions::publication(deadline()),
        TxnOptions {
            max_mutations: 1,
            ..read_only()
        },
        TxnOptions {
            max_write_bytes: 1,
            ..read_only()
        },
        TxnOptions {
            mode: TxnMode::Pessimistic,
            ..read_only()
        },
    ];
    for (i, o) in writes.iter().enumerate() {
        scope_violation(g.admit_txn(o), &format!("write transaction {i}"));
    }
    let preserve = ScopeGate::new(&put_object_scope()).unwrap();
    for o in writes.iter().chain([read_only()].iter()) {
        preserve.admit_txn(o).unwrap();
    }
}

/// nv-stx's C2, op-level (and nv-stx7's C3): through an export-read gate (inside a transaction that opened read-only),
/// a plain put, an insert-if-absent and a compare-and-set of a head, a delete, an outbox event append, an idempotency
/// write, a standalone and an object marker, and an unchecked (lock-ahead, guard) call are all refused. PRESERVE: the
/// same calls under PutObject.
#[test]
fn s418_t51b_export_read_refuses_every_mutation_through_its_gate() {
    let s = export_scope(ScopePurpose::ObjectIo);
    let mut g = ScopeGate::new(&s).unwrap();
    g.admit_txn(&read_only()).unwrap();
    let h = head(&s);
    scope_violation(g.put(&h, &ObjectHead::default(), None), "a plain put");
    scope_violation(
        g.put(&h, &ObjectHead::default(), Some(None)),
        "an insert-if-absent",
    );
    scope_violation(
        g.put(&h, &ObjectHead::default(), Some(Some(1))),
        "a compare-and-set",
    );
    scope_violation(g.delete::<ObjectHead>(&h), "a delete");
    let event = OutboxEventKey {
        partition: 0,
        commit_order: 1,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&event, &OutboxEvent::default(), Some(None)),
        "an outbox append",
    );
    let idem = IdempotencyRecordKey {
        actor_id: [0x5A; 16],
        idem_key: "a1a1a1a1a1a1a1a1".into(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&idem, &IdempotencyRecord::default(), Some(None)),
        "an idempotency write",
    );
    scope_violation(g.marker(&standalone()), "a standalone marker");
    scope_violation(g.marker(&object_marker()), "an object marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    // PRESERVE: the reads stay admitted, and another operation's gate admits the writes
    g.get::<ObjectHead>(&h).unwrap();
    let p = put_object_scope();
    let mut w = ScopeGate::new(&p).unwrap();
    let ph = head(&p);
    w.put(&ph, &ObjectHead::default(), None).unwrap();
    w.put(&ph, &ObjectHead::default(), Some(None)).unwrap();
    w.put(&ph, &ObjectHead::default(), Some(Some(1))).unwrap();
    w.delete::<ObjectHead>(&ph).unwrap();
    w.marker(&standalone()).unwrap();
    w.marker(&object_marker()).unwrap();
    w.unchecked().unwrap();
}

/// nv-stx's C3: an export-read scope opens only as one namespace's data scope. DENY: an administrative scope (system,
/// or a tenant's), and a namespace-domain scope missing its tenant or its namespace. PRESERVE: the namespace shape.
#[test]
fn s418_t51b_export_read_of_an_admin_or_namespace_free_shape_opens_nothing() {
    use crate::key::DomainClass;
    let base = || export_scope(ScopePurpose::ObjectIo);
    let shapes = [
        (DomainClass::Administrative, None, None, "the system scope"),
        (
            DomainClass::Administrative,
            Some(tenant()),
            None,
            "a tenant's admin scope",
        ),
        (
            DomainClass::Administrative,
            Some(tenant()),
            Some(ns(2)),
            "an admin domain naming a namespace",
        ),
        (DomainClass::Namespace, Some(tenant()), None, "no namespace"),
        (DomainClass::Namespace, None, Some(ns(2)), "no tenant"),
        (DomainClass::Infrastructure, None, None, "infrastructure"),
    ];
    for (domain, t, n, what) in shapes {
        let e = ScopeGate::new(&base().with_test_shape(domain, t, n))
            .err()
            .unwrap_or_else(|| panic!("DENY: {what} opened"));
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{what}");
    }
    // PRESERVE
    assert!(
        ScopeGate::new(&base().with_test_shape(
            DomainClass::Namespace,
            Some(tenant()),
            Some(ns(2))
        ))
        .is_ok()
    );
}
