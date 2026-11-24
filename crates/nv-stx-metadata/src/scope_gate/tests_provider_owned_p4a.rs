//! S4.20 P4a: the ROUTE commit scope (purpose 47 naming an actor) and the BillingDocument `0x1E` family, P3's storage
//! MED (storage reads the stored rows inside the commit) and nv-stx5's owner-read LOWs on #4059 (L1: the T1 event is
//! held to the head's next order; L2: the audit rows under another namespace's or tenant's header are refused). One
//! deny and one allow per rule.

use super::provider_owned_p3::{head, read_head};
use super::*;
use crate::key::{KeyBuf, KeyRange, strinc};
use crate::records::idempotency::IdempotencyRecord;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::provider_owned::ProviderOwnedBody;

type Invoice = ProviderOwnedBody<0x1C, 0x1908>;
type Document = ProviderOwnedBody<0x1E, 0x190A>;
type Counter = ProviderOwnedBody<0x1F, 0x1909>;

/// The ROUTE table's written families (storage's `families_of(cp-023, Route)`).
const ROUTE: &[u8] = &[0x1C, 0x1E, 0x1F];
const ACTOR: [u8; 16] = [0xA1; 16];

fn own_tenant() -> [u8; 16] {
    *tenant().as_bytes()
}

fn scope_of(t: [u8; 16], n: u8) -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: TenantId::from_bytes(t).unwrap(),
        namespace: ns(n),
    }
}

fn route_at(t: [u8; 16], n: u8) -> MetadataScope {
    MetadataScope::for_test_provider_owned_route_records(
        scope_of(t, n),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        ROUTE,
        deadline(),
        nv_stx_types::id::PrincipalId::from_bytes(ACTOR).unwrap(),
    )
    .unwrap()
}

fn route() -> MetadataScope {
    route_at(own_tenant(), 2)
}

fn tick() -> MetadataScope {
    MetadataScope::for_test_provider_owned_records(
        scope_of(own_tenant(), 2),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        ROUTE,
        deadline(),
    )
    .unwrap()
}

/// (S4.20 P4b1) A document key per invoice: `doc_kind ‖ invoice_id ‖ doc_id` (the invoice 0x95).
pub(super) fn doc_row(scope: AdminScope, kind: u8, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1E).unwrap();
    k.u8(kind).id(&[0x95; 16]).unwrap().id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

fn invoice_row(scope: AdminScope, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1C).unwrap();
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

fn counter_row(prefix: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
    k.u8(1).esc(prefix);
    k.finish().unwrap()
}

fn head_row(s: &MetadataScope) -> Vec<u8> {
    crate::authority::OutboxPartitionHeadKey { partition: 0 }
        .encode(s)
        .unwrap()
}

fn event_at(s: &MetadataScope, order: u64) -> Vec<u8> {
    crate::authority::OutboxEventKey {
        partition: 0,
        commit_order: order,
        event: nv_stx_types::id::OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

fn audit_at(order: u64) -> OutboxEvent {
    OutboxEvent {
        id: vec![9; 16],
        r#type: crate::records::outbox::event_type(EventClass::AuditRequired),
        commit_order: order,
        policy_generation: 1,
        ..Default::default()
    }
}

fn idem_row(s: &MetadataScope) -> Vec<u8> {
    crate::authority::IdempotencyRecordKey {
        actor_id: ACTOR,
        idem_key: "0011223344556677".into(),
    }
    .encode(s)
    .unwrap()
}

/// ALLOW: a ROUTE commit inserts its own tenant's credit note (doc_kind 2) and payment record (doc_kind 3), and
/// point-reads its own invoice, document and counter rows (the stored rows storage judges a transition from).
#[test]
fn s420p4a_a_route_inserts_credit_notes_and_payments_and_reads_its_rows() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    let own = AdminScope::Tenant(own_tenant());
    g.put(&doc_row(own, 2, 0x97), &Document::new(vec![]), Some(None))
        .unwrap();
    g.put(&doc_row(own, 3, 0x98), &Document::new(vec![]), Some(None))
        .unwrap();
    g.get::<Invoice>(&invoice_row(own, 0x95)).unwrap();
    g.get::<Document>(&doc_row(own, 3, 0x98)).unwrap();
    g.get::<Counter>(&counter_row(b"INV-CN")).unwrap();
}

/// DENY: a 0x1E compare-and-set (a Replace) or plain put; a doc_kind other than 2 or 3; another tenant's document or
/// one under the system header; a range read; another tenant's invoice read; and the tick's scope (no actor) neither
/// inserts a document nor point-reads any administrative row.
#[test]
fn s420p4a_documents_are_a_routes_inserts_only() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    let own = AdminScope::Tenant(own_tenant());
    scope_violation(
        g.put(
            &doc_row(own, 2, 0x97),
            &Document::new(vec![]),
            Some(Some(1)),
        ),
        "a 0x1E Replace",
    );
    scope_violation(
        g.put(&doc_row(own, 2, 0x97), &Document::new(vec![]), None),
        "a 0x1E plain put",
    );
    // (S4.20 P4b2) kinds 1 (an adjustment) and 4 (a reconciliation) are a route's inserts now
    // (`s420p4b2_adjustments_and_reconciliations_are_a_routes_inserts`); every kind outside 1..=4 stays refused
    for kind in [0u8, 5, 0xFF] {
        scope_violation(
            g.put(
                &doc_row(own, kind, 0x97),
                &Document::new(vec![]),
                Some(None),
            ),
            "a doc_kind outside 1..=4",
        );
    }
    scope_violation(
        g.put(
            &doc_row(AdminScope::Tenant([0x99; 16]), 2, 0x97),
            &Document::new(vec![]),
            Some(None),
        ),
        "another tenant's document",
    );
    scope_violation(
        g.put(
            &doc_row(AdminScope::System, 2, 0x97),
            &Document::new(vec![]),
            Some(None),
        ),
        "a document under the system header",
    );
    scope_violation(g.delete::<Document>(&doc_row(own, 2, 0x97)), "a delete");
    scope_violation(
        g.get::<Invoice>(&invoice_row(AdminScope::Tenant([0x99; 16]), 0x95)),
        "another tenant's invoice read",
    );
    let fam = KeyBuf::administrative(own, 0x1E)
        .unwrap()
        .as_bytes()
        .to_vec();
    scope_violation(
        g.scan_range::<Document>(&KeyRange {
            start: fam.clone(),
            end: strinc(&fam).unwrap(),
        }),
        "a range read under purpose 47",
    );
    let t = tick();
    let mut tg = ScopeGate::new(&t).unwrap();
    scope_violation(
        tg.put(&doc_row(own, 2, 0x97), &Document::new(vec![]), Some(None)),
        "a tick inserting a document",
    );
    scope_violation(
        tg.get::<Invoice>(&invoice_row(own, 0x95)),
        "a tick reading an invoice",
    );
    scope_violation(
        tg.get::<Counter>(&counter_row(b"INV")),
        "a tick reading a counter",
    );
}

/// L1 ALLOW: one event at the order the head read gives next and the head moved by one at the revision read.
#[test]
fn s420p4a_l1_one_event_at_the_heads_next_order() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    read_head(&mut g, &head_row(&s), 7, 3);
    g.put(&event_at(&s, 7), &audit_at(7), Some(None)).unwrap();
    g.put(&head_row(&s), &head(8), Some(Some(3))).unwrap();
    g.at_commit().unwrap();
    // a replay or probe writes neither, and commits
    let g = ScopeGate::new(&s).unwrap();
    g.at_commit().unwrap();
}

/// L1 DENY: an event before the head is read, at another order (key or body), a second event, a head moved by two, at
/// another revision or twice; and a commit with the event and no head move, or the head move and no event.
#[test]
fn s420p4a_l1_the_event_and_the_head_move_are_held_together() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(&event_at(&s, 7), &audit_at(7), Some(None)),
        "an event with no head read",
    );
    read_head(&mut g, &head_row(&s), 7, 3);
    scope_violation(
        g.put(&event_at(&s, 8), &audit_at(8), Some(None)),
        "an event past the head's next order",
    );
    scope_violation(
        g.put(&event_at(&s, 7), &audit_at(6), Some(None)),
        "a body naming another order",
    );
    scope_violation(
        g.put(&head_row(&s), &head(9), Some(Some(3))),
        "a head moved by two",
    );
    scope_violation(
        g.put(&head_row(&s), &head(8), Some(Some(2))),
        "a head moved at another revision",
    );
    g.put(&event_at(&s, 7), &audit_at(7), Some(None)).unwrap();
    scope_violation(
        g.put(&event_at(&s, 7), &audit_at(7), Some(None)),
        "a second event",
    );
    scope_violation(g.at_commit(), "an event with no head move");
    g.put(&head_row(&s), &head(8), Some(Some(3))).unwrap();
    scope_violation(
        g.put(&head_row(&s), &head(8), Some(Some(3))),
        "a second head move",
    );
    g.at_commit().unwrap();
    // the head moved, no event
    let mut g = ScopeGate::new(&s).unwrap();
    read_head(&mut g, &head_row(&s), 7, 3);
    g.put(&head_row(&s), &head(8), Some(Some(3))).unwrap();
    scope_violation(g.at_commit(), "a head move with no event");
}

/// L2 DENY: a 0x0B record, an event or a head key built under another namespace's header, or another tenant's, is
/// refused by the ROUTE scope (written or read); ALLOW: the same keys under its own header are admitted.
#[test]
fn s420p4a_l2_audit_rows_under_another_header_are_refused() {
    let s = route();
    for other in [route_at(own_tenant(), 3), route_at([0x99; 16], 2)] {
        let mut g = ScopeGate::new(&s).unwrap();
        read_head(&mut g, &head_row(&s), 1, 4);
        scope_violation(
            g.put(&idem_row(&other), &IdempotencyRecord::default(), Some(None)),
            "a 0x0B record under another header",
        );
        scope_violation(
            g.get::<IdempotencyRecord>(&idem_row(&other)),
            "a 0x0B read under another header",
        );
        scope_violation(
            g.put(&event_at(&other, 1), &audit_at(1), Some(None)),
            "an event under another header",
        );
        scope_violation(
            g.put(&head_row(&other), &head(2), Some(Some(4))),
            "a head under another header",
        );
        // its own keys still pass
        g.put(&idem_row(&s), &IdempotencyRecord::default(), Some(None))
            .unwrap();
        g.put(&event_at(&s, 1), &audit_at(1), Some(None)).unwrap();
        g.put(&head_row(&s), &head(2), Some(Some(4))).unwrap();
        g.at_commit().unwrap();
    }
    // the head read of another namespace is not the base of this scope's move
    let g = ScopeGate::new(&s).unwrap();
    let foreign = head_row(&route_at(own_tenant(), 3));
    assert!(g.get::<OutboxPartitionHead>(&foreign).is_err());
}

type Correction = ProviderOwnedBody<0x1B, 0x1907>;

/// (S4.20 P4b2) A route scope whose table row also writes UsageCorrection 0x1B (storage's `families_of(cp-023,
/// Route)` now).
fn route_with_corrections() -> MetadataScope {
    MetadataScope::for_test_provider_owned_route_records(
        scope_of(own_tenant(), 2),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        &[0x1B, 0x1C, 0x1D, 0x1E, 0x1F],
        deadline(),
        nv_stx_types::id::PrincipalId::from_bytes(ACTOR).unwrap(),
    )
    .unwrap()
}

fn correction_row(scope: AdminScope, n: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1B).unwrap();
    k.id(ns(n).as_bytes()).unwrap().u64(3_600_000);
    k.id(&[0x9C; 16]).unwrap();
    k.finish().unwrap()
}

/// (S4.20 P4b2) ALLOW: a ROUTE commit inserts its own tenant's adjustment (doc_kind 1) and reconciliation (doc_kind 4),
/// and a UsageCorrection 0x1B of its own namespace (a reconciliation accept's; storage's `route_audit` ties which).
/// DENY: either kind as a Replace; a 0x1B of another namespace; a 0x1B from a route scope whose table row does not list
/// it. (S4.20 P5a) A 0x1B compare-and-set or Replace is denied by
/// `s420p5a_a_usage_correction_is_inserted_only_and_a_tick_reads_its_sequence`, not here.
#[test]
fn s420p4b2_adjustments_and_reconciliations_are_a_routes_inserts() {
    let s = route_with_corrections();
    let mut g = ScopeGate::new(&s).unwrap();
    let own = AdminScope::Tenant(own_tenant());
    g.put(&doc_row(own, 1, 0x96), &Document::new(vec![]), Some(None))
        .unwrap();
    g.put(&doc_row(own, 4, 0x9A), &Document::new(vec![]), Some(None))
        .unwrap();
    g.put(
        &correction_row(own, 2),
        &Correction::new(vec![]),
        Some(None),
    )
    .unwrap();
    for kind in [1u8, 4] {
        scope_violation(
            g.put(
                &doc_row(own, kind, 0x96),
                &Document::new(vec![]),
                Some(Some(1)),
            ),
            "an adjustment or reconciliation Replace",
        );
    }
    scope_violation(
        g.put(
            &correction_row(own, 3),
            &Correction::new(vec![]),
            Some(None),
        ),
        "a correction of another namespace",
    );
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(
            &correction_row(own, 2),
            &Correction::new(vec![]),
            Some(None),
        ),
        "a correction outside the scope's table row",
    );
}

/// (S4.20 P5a c3) A tick scope of storage's `families_of(cp-023, Tick)` with BillingDocument 0x1E (intake-made
/// reconciliations).
fn tick_with_documents() -> MetadataScope {
    MetadataScope::for_test_provider_owned_records(
        scope_of(own_tenant(), 2),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        &[0x14, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1E, 0x1F],
        deadline(),
    )
    .unwrap()
}

/// A reconciliation's key: `kind ‖ namespace_id ‖ doc_id` (doc_kind 4 names its namespace in the second ID).
fn rec_row(scope: AdminScope, kind: u8, n: u8, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1E).unwrap();
    k.u8(kind)
        .id(ns(n).as_bytes())
        .unwrap()
        .id(&[id; 16])
        .unwrap();
    k.finish().unwrap()
}

/// (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4); SEAM-25 INV-BIL-10/12) ALLOW: a tick scope inserts (if
/// absent) an intake-made reconciliation, doc_kind 4 keyed by its own namespace. DENY: a tick's doc_kind 1, 2 or 3
/// insert (keyed by its own namespace or by an invoice), a Replace (compare-and-set at a revision) or plain put of a
/// doc_kind 4, a doc_kind 4 keyed by another namespace, another tenant's or the system header, and a delete; and a tick
/// scope whose table row lacks 0x1E inserts none.
#[test]
fn s420p5a_c3_a_tick_inserts_only_its_namespaces_reconciliation() {
    let own = AdminScope::Tenant(own_tenant());
    let s = tick_with_documents();
    let mut g = ScopeGate::new(&s).unwrap();
    g.put(
        &rec_row(own, 4, 2, 0x9A),
        &Document::new(vec![]),
        Some(None),
    )
    .unwrap();
    for kind in [1u8, 2, 3] {
        scope_violation(
            g.put(
                &rec_row(own, kind, 2, 0x9B),
                &Document::new(vec![]),
                Some(None),
            ),
            "a tick's doc_kind 1, 2 or 3 under its namespace",
        );
        scope_violation(
            g.put(
                &doc_row(own, kind, 0x9B),
                &Document::new(vec![]),
                Some(None),
            ),
            "a tick's doc_kind 1, 2 or 3 against an invoice",
        );
    }
    scope_violation(
        g.put(
            &rec_row(own, 4, 2, 0x9A),
            &Document::new(vec![]),
            Some(Some(1)),
        ),
        "a tick's doc_kind 4 Replace",
    );
    scope_violation(
        g.put(&rec_row(own, 4, 2, 0x9C), &Document::new(vec![]), None),
        "a tick's doc_kind 4 plain put",
    );
    scope_violation(
        g.put(
            &rec_row(own, 4, 3, 0x9D),
            &Document::new(vec![]),
            Some(None),
        ),
        "a tick's doc_kind 4 of another namespace",
    );
    scope_violation(
        g.put(
            &rec_row(AdminScope::Tenant([0x99; 16]), 4, 2, 0x9D),
            &Document::new(vec![]),
            Some(None),
        ),
        "a tick's doc_kind 4 of another tenant",
    );
    scope_violation(
        g.put(
            &rec_row(AdminScope::System, 4, 2, 0x9D),
            &Document::new(vec![]),
            Some(None),
        ),
        "a tick's doc_kind 4 under the system header",
    );
    scope_violation(
        g.delete::<Document>(&rec_row(own, 4, 2, 0x9A)),
        "a tick's delete",
    );
    // the table row bounds it: a tick scope without 0x1E inserts no document at all
    let s = tick_with_sequence();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(
            &rec_row(own, 4, 2, 0x9E),
            &Document::new(vec![]),
            Some(None),
        ),
        "a tick scope whose table row lacks 0x1E",
    );
}

type Carry = ProviderOwnedBody<0x18, 0x1906>;
type Status = ProviderOwnedBody<0x17, 0x1905>;

/// (S4.20 P5a) A tick scope (no actor) of storage's `families_of(cp-023, Tick)` now: the intake and closer families,
/// UsageCorrection 0x1B and BillingSystem 0x1F (the correction sequence and its index).
fn tick_with_sequence() -> MetadataScope {
    MetadataScope::for_test_provider_owned_records(
        scope_of(own_tenant(), 2),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        &[0x14, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1F],
        deadline(),
    )
    .unwrap()
}

/// The namespace `n`'s correction sequence counter: 0x1F kind 1 `tenant ‖ "INV-UC" ‖ namespace`.
fn sequence_row(t: [u8; 16], n: u8) -> Vec<u8> {
    counter_row(&[&t[..], b"INV-UC", ns(n).as_bytes()].concat())
}

fn carry_row(n: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own_tenant()), 0x18).unwrap();
    k.id(ns(n).as_bytes())
        .unwrap()
        .id_or_zero(Some(&[0xB1; 16]))
        .unwrap()
        .id_or_zero(None)
        .unwrap()
        .u16(1);
    k.finish().unwrap()
}

/// (S4.20 P5a; nv-stx5's MED on #4107, SEAM-25 INV-BIL-32) DENY: a UsageCorrection 0x1B compare-and-set (a Replace at a
/// revision) from a ROUTE scope, and from a tick scope; a tick commit's point read of another BillingSystem row (an
/// invoice counter, the credit-note counter, another namespace's or tenant's sequence counter), of another namespace's
/// LevelCarry, or of an IntervalStatus 0x17. ALLOW: the 0x1B insert from both; a tick commit's point read of its own
/// namespace's correction sequence counter and of its own LevelCarry 0x18 (storage judges the sequence move and the
/// carry fold from them in the same transaction).
#[test]
fn s420p5a_a_usage_correction_is_inserted_only_and_a_tick_reads_its_sequence() {
    let own = AdminScope::Tenant(own_tenant());
    let s = route_with_corrections();
    let mut g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.put(
            &correction_row(own, 2),
            &Correction::new(vec![]),
            Some(Some(1)),
        ),
        "a route's 0x1B compare-and-set",
    );
    g.put(
        &correction_row(own, 2),
        &Correction::new(vec![]),
        Some(None),
    )
    .unwrap();
    let t = tick_with_sequence();
    let mut tg = ScopeGate::new(&t).unwrap();
    scope_violation(
        tg.put(
            &correction_row(own, 2),
            &Correction::new(vec![]),
            Some(Some(4)),
        ),
        "a tick's 0x1B compare-and-set",
    );
    tg.put(
        &correction_row(own, 2),
        &Correction::new(vec![]),
        Some(None),
    )
    .unwrap();
    // the tick's reads inside its commit
    tg.get::<Counter>(&sequence_row(own_tenant(), 2)).unwrap();
    tg.get::<Carry>(&carry_row(2)).unwrap();
    for (key, what) in [
        (counter_row(b"INV"), "an invoice counter"),
        (
            counter_row(&[&own_tenant()[..], b"INV-CN"].concat()),
            "the credit-note counter",
        ),
        (
            sequence_row(own_tenant(), 3),
            "another namespace's sequence",
        ),
        (sequence_row([0x99; 16], 2), "another tenant's sequence"),
    ] {
        scope_violation(tg.get::<Counter>(&key), what);
    }
    scope_violation(tg.get::<Carry>(&carry_row(3)), "another namespace's carry");
    let mut k = KeyBuf::administrative(own, 0x17).unwrap();
    k.id(ns(2).as_bytes()).unwrap().u64(3_600_000);
    scope_violation(
        tg.get::<Status>(&k.finish().unwrap()),
        "a tick reading an interval status",
    );
}
