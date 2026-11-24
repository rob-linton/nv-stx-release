//! S4.20 P3 prerequisite (XO ruling of 23 November 2026; SEAM-03 co-owner read: nv-stx5): the provider-owned scopes
//! (purposes 47 and 50) reach the tenant-scope Invoice `0x1C` (tuple `invoice_id`, no namespace) under the scope's own
//! tenant header, and the system-scope BillingSystem `0x1F` (tuple `kind ‖ key`) under the system header `01 20 00`,
//! when the scope's table lists them; the namespace-scoped families keep their namespace rule. One deny and one allow
//! per rule.

use super::*;
use crate::authority::{OwnedKeyScope, owned_key_scope};
use crate::key::{KeyBuf, KeyRange, strinc};
use crate::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};

type Invoice = ProviderOwnedBody<0x1C, 0x1908>;
type Counter = ProviderOwnedBody<0x1F, 0x1909>;

const P3: &[u8] = &[0x1C, 0x1F];

fn own_tenant() -> [u8; 16] {
    *tenant().as_bytes()
}

fn invoice_row(scope: AdminScope, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1C).unwrap();
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

fn counter_row(scope: AdminScope, prefix: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1F).unwrap();
    k.u8(1).esc(prefix);
    k.finish().unwrap()
}

fn ns_scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: tenant(),
        namespace: ns(2),
    }
}

fn records(families: &[u8]) -> MetadataScope {
    MetadataScope::for_test_provider_owned_records(
        ns_scope(),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        families,
        deadline(),
    )
    .unwrap()
}

fn read(families: &[u8]) -> MetadataScope {
    MetadataScope::for_test_provider_owned_read(ns_scope(), families, deadline()).unwrap()
}

/// The registry scopes each family: the namespace-scoped intake families by their `namespace_id`, Invoice by its tenant,
/// BillingSystem by the system; an unregistered tag by nothing. The system list is SEAM-25's own file (an independent
/// oracle: `schemas/records/bil/families.v1.toml`'s `scope = "system"` rows).
#[test]
fn p3_the_registry_scopes_each_family() {
    assert!(matches!(
        owned_key_scope(0x14),
        Some(OwnedKeyScope::Namespace(_))
    ));
    assert!(matches!(
        owned_key_scope(0x1B),
        Some(OwnedKeyScope::Namespace(_))
    ));
    assert_eq!(owned_key_scope(0x1C), Some(OwnedKeyScope::Tenant));
    assert_eq!(owned_key_scope(0x1F), Some(OwnedKeyScope::System));
    // (S4.20 P4a) 0x1E BillingDocument is registered now (a tenant-scope family); (S4.20 P4b1) so is 0x1D
    // InvoiceInputPage, and 0x13 stays reserved
    assert_eq!(owned_key_scope(0x1E), Some(OwnedKeyScope::Tenant));
    assert_eq!(owned_key_scope(0x1D), Some(OwnedKeyScope::Tenant));
    assert_eq!(owned_key_scope(0x13), None, "a reserved tag");
    let bil = include_str!("../../../../schemas/records/bil/families.v1.toml");
    let system: Vec<u8> = bil
        .lines()
        .filter(|l| l.contains("scope = \"system\""))
        .map(|l| {
            let at = l.find("tag = 0x").unwrap() + "tag = 0x".len();
            u8::from_str_radix(&l[at..at + 2], 16).unwrap()
        })
        .collect();
    assert_eq!(system, crate::authority::ADMIN_SYSTEM_FAMILIES);
}

/// ALLOW: an insert and a compare-and-set of its own tenant's invoice, and (S4.20 P5a c6: an invoice counter is a
/// ROUTE write) of the system counter from a ROUTE scope. DENY: another tenant's invoice, an invoice under the system
/// header, a counter under a tenant header, (nv-stx5's M1 on #4138) the invoice counter from a tick scope (no actor),
/// a plain put, a delete, a point get under the write purpose, and either family when the scope's table does not list
/// it.
#[test]
fn p3_invoice_and_counter_rows_are_written_as_their_family_is_scoped() {
    let s = records(P3);
    let mut g = ScopeGate::new(&s).unwrap();
    let ix = invoice_row(AdminScope::Tenant(own_tenant()), 0x95);
    let ctr = counter_row(AdminScope::System, b"INV");
    g.put(&ix, &Invoice::new(vec![]), Some(None)).unwrap();
    g.put(&ix, &Invoice::new(vec![]), Some(Some(4))).unwrap();
    let r = route_records([0xA1; 16]);
    let mut rg = ScopeGate::new(&r).unwrap();
    rg.put(&ctr, &Counter::new(vec![]), Some(None)).unwrap();
    rg.put(&ctr, &Counter::new(vec![]), Some(Some(9))).unwrap();
    scope_violation(
        g.put(&ctr, &Counter::new(vec![]), Some(None)),
        "an invoice counter insert from a tick",
    );
    scope_violation(
        g.put(&ctr, &Counter::new(vec![]), Some(Some(9))),
        "an invoice counter compare-and-set from a tick",
    );
    scope_violation(
        g.put(
            &invoice_row(AdminScope::Tenant([0x99; 16]), 0x95),
            &Invoice::new(vec![]),
            Some(None),
        ),
        "another tenant's invoice",
    );
    scope_violation(
        g.put(
            &invoice_row(AdminScope::System, 0x95),
            &Invoice::new(vec![]),
            Some(None),
        ),
        "an invoice under the system header",
    );
    scope_violation(
        g.put(
            &counter_row(AdminScope::Tenant(own_tenant()), b"INV"),
            &Counter::new(vec![]),
            Some(None),
        ),
        "a counter under a tenant header",
    );
    scope_violation(g.put(&ix, &Invoice::new(vec![]), None), "a plain put");
    scope_violation(g.delete::<Invoice>(&ix), "a delete of an invoice");
    scope_violation(g.get::<Invoice>(&ix), "a point get under purpose 47");
    // the tick's table (the intake families) lists neither
    let tick = records(&[0x14, 0x15, 0x16, 0x1A]);
    let mut t = ScopeGate::new(&tick).unwrap();
    scope_violation(
        t.put(&ix, &Invoice::new(vec![]), Some(None)),
        "an invoice outside the table",
    );
    scope_violation(
        t.put(&ctr, &Counter::new(vec![]), Some(None)),
        "a counter outside the table",
    );
}

/// The key type builds the same rows: ALLOW its own tenant's invoice and the system counter; DENY another tenant's
/// invoice, the swapped headers, and a family the table does not list.
#[test]
fn p3_the_key_type_builds_only_its_scoped_rows() {
    let s = records(P3);
    let ix = invoice_row(AdminScope::Tenant(own_tenant()), 0x95);
    let ctr = counter_row(AdminScope::System, b"INV");
    assert_eq!(
        ProviderOwnedKey::<0x1C>::new(ix.clone())
            .encode(&s)
            .unwrap(),
        ix
    );
    assert_eq!(
        ProviderOwnedKey::<0x1F>::new(ctr.clone())
            .encode(&s)
            .unwrap(),
        ctr
    );
    for (k, what) in [
        (
            invoice_row(AdminScope::Tenant([0x99; 16]), 0x95),
            "another tenant",
        ),
        (
            invoice_row(AdminScope::System, 0x95),
            "an invoice under the system header",
        ),
    ] {
        scope_violation(
            ProviderOwnedKey::<0x1C>::new(k).encode(&s).map(|_| ()),
            what,
        );
    }
    scope_violation(
        ProviderOwnedKey::<0x1F>::new(counter_row(AdminScope::Tenant(own_tenant()), b"INV"))
            .encode(&s)
            .map(|_| ()),
        "a counter under a tenant header",
    );
    scope_violation(
        ProviderOwnedKey::<0x1C>::new(ix)
            .encode(&records(&[0x1F]))
            .map(|_| ()),
        "an invoice outside the table",
    );
}

/// ALLOW: a point get of its own invoice and of the counter, a range read of its own tenant's invoices. DENY: another
/// tenant's invoice, a range under another tenant's header or leaving the family, any range of the counter, a write.
#[test]
fn p3_invoice_and_counter_rows_are_read_as_their_family_is_scoped() {
    let s = read(P3);
    let mut g = ScopeGate::new(&s).unwrap();
    let ix = invoice_row(AdminScope::Tenant(own_tenant()), 0x95);
    let ctr = counter_row(AdminScope::System, b"INV");
    g.get::<Invoice>(&ix).unwrap();
    g.get::<Counter>(&ctr).unwrap();
    scope_violation(
        g.get::<Invoice>(&invoice_row(AdminScope::Tenant([0x99; 16]), 0x95)),
        "another tenant's invoice",
    );
    let fam = KeyBuf::administrative(AdminScope::Tenant(own_tenant()), 0x1C)
        .unwrap()
        .as_bytes()
        .to_vec();
    let all = KeyRange {
        start: fam.clone(),
        end: strinc(&fam).unwrap(),
    };
    g.scan_range::<Invoice>(&all).unwrap();
    let foreign = KeyBuf::administrative(AdminScope::Tenant([0x99; 16]), 0x1C)
        .unwrap()
        .as_bytes()
        .to_vec();
    scope_violation(
        g.scan_range::<Invoice>(&KeyRange {
            start: foreign.clone(),
            end: strinc(&foreign).unwrap(),
        }),
        "another tenant's invoices",
    );
    let mut wider = fam.clone();
    wider.pop();
    scope_violation(
        g.scan_range::<Invoice>(&KeyRange {
            start: fam,
            end: strinc(&wider).unwrap(),
        }),
        "a range leaving the family",
    );
    let sys = KeyBuf::administrative(AdminScope::System, 0x1F)
        .unwrap()
        .as_bytes()
        .to_vec();
    scope_violation(
        g.scan_range::<Counter>(&KeyRange {
            start: sys.clone(),
            end: strinc(&sys).unwrap(),
        }),
        "a range of the counter",
    );
    scope_violation(
        g.put(&ix, &Invoice::new(vec![]), Some(None)),
        "a write under purpose 50",
    );
}

/// (S4.20 P3) The ROUTE commit scope: purpose 47 naming the dispatch's actor.
fn route_records(actor: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_provider_owned_route_records(
        ns_scope(),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        P3,
        deadline(),
        nv_stx_types::id::PrincipalId::from_bytes(actor).unwrap(),
    )
    .unwrap()
}

fn idem_row(s: &MetadataScope, actor: [u8; 16]) -> Vec<u8> {
    crate::authority::IdempotencyRecordKey {
        actor_id: actor,
        idem_key: "0011223344556677".into(),
    }
    .encode(s)
    .unwrap()
}

fn event_row(s: &MetadataScope, partition: u16) -> Vec<u8> {
    crate::authority::OutboxEventKey {
        partition,
        commit_order: 1,
        event: nv_stx_types::id::OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

fn audit_event() -> crate::records::outbox::OutboxEvent {
    // a well-formed event (the gate reads its type from its encoded body)
    crate::records::outbox::OutboxEvent {
        id: vec![9; 16],
        r#type: crate::records::outbox::event_type(EventClass::AuditRequired),
        commit_order: 1,
        policy_generation: 1,
        ..Default::default()
    }
}

/// (S4.20 P3) ALLOW: a ROUTE commit reads and inserts its own actor's 0x0B record, inserts its T1 `audit.required`
/// event on partition 0 and moves partition 0's head by compare-and-set, beside its invoice insert.
#[test]
fn s420p3_a_route_commit_writes_its_own_idempotency_record_and_audit_row() {
    use crate::records::idempotency::IdempotencyRecord;
    use crate::records::outbox::OutboxPartitionHead;
    let actor = [0xA1; 16];
    let s = route_records(actor);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<IdempotencyRecord>(&idem_row(&s, actor)).unwrap();
    g.put(
        &invoice_row(AdminScope::Tenant(own_tenant()), 0x95),
        &Invoice::new(vec![]),
        Some(None),
    )
    .unwrap();
    g.put(
        &idem_row(&s, actor),
        &IdempotencyRecord::default(),
        Some(None),
    )
    .unwrap();
    // (S4.20 P4a, nv-stx5's L1 on #4059) as `emit` does it: partition 0's head read, the event at the order it gives
    // next, the head moved by exactly one at the revision read
    let ph = crate::authority::OutboxPartitionHeadKey { partition: 0 }
        .encode(&s)
        .unwrap();
    read_head(&mut g, &ph, 1, 4);
    g.put(&event_row(&s, 0), &audit_event(), Some(None))
        .unwrap();
    g.put(&ph, &head(2), Some(Some(4))).unwrap();
    g.at_commit().unwrap();
    // an absent head (read as order 1) is moved by insert-if-absent
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<OutboxPartitionHead>(&ph).unwrap();
    g.read::<OutboxPartitionHead>(&ph, None);
    g.put(&ph, &head(2), Some(None)).unwrap();
    g.put(&event_row(&s, 0), &audit_event(), Some(None))
        .unwrap();
    g.at_commit().unwrap();
}

/// A partition head whose next event takes `next_order` (it names an event past order 1).
pub(super) fn head(next_order: u64) -> crate::records::outbox::OutboxPartitionHead {
    crate::records::outbox::OutboxPartitionHead {
        next_order,
        last_event_id: if next_order > 1 {
            vec![9; 16]
        } else {
            Vec::new()
        },
        bytes_emitted: Some(64),
    }
}

/// Partition 0's head `ph` as `emit` reads it: gated, then read as `head(next_order)` at `revision`.
pub(super) fn read_head(g: &mut ScopeGate, ph: &[u8], next_order: u64, revision: u64) {
    use crate::records::outbox::OutboxPartitionHead;
    g.get::<OutboxPartitionHead>(ph).unwrap();
    g.read(
        ph,
        Some(&Versioned {
            record: head(next_order),
            revision,
        }),
    );
}

/// (S4.20 P3) DENY: another actor's 0x0B (read or write), a 0x0B overwrite or compare-and-set, an event of another class
/// or partition, a head of another partition or a plain head put; and the tick scope (no actor) writes none of them.
#[test]
fn s420p3_route_audit_rows_are_the_actors_own_and_a_tick_writes_none() {
    use crate::records::idempotency::IdempotencyRecord;
    use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
    let actor = [0xA1; 16];
    let s = route_records(actor);
    let mut g = ScopeGate::new(&s).unwrap();
    let other = [0xA2; 16];
    scope_violation(
        g.get::<IdempotencyRecord>(&idem_row(&s, other)),
        "another actor's record read",
    );
    scope_violation(
        g.put(
            &idem_row(&s, other),
            &IdempotencyRecord::default(),
            Some(None),
        ),
        "another actor's record written",
    );
    scope_violation(
        g.put(
            &idem_row(&s, actor),
            &IdempotencyRecord::default(),
            Some(Some(1)),
        ),
        "a 0x0B compare-and-set",
    );
    scope_violation(
        g.put(&idem_row(&s, actor), &IdempotencyRecord::default(), None),
        "a 0x0B plain put",
    );
    // (S4.20 P4a) the head read first, so each event below is refused for itself, not for a missing head read
    let ph = crate::authority::OutboxPartitionHeadKey { partition: 0 }
        .encode(&s)
        .unwrap();
    read_head(&mut g, &ph, 1, 4);
    scope_violation(
        g.put(&event_row(&s, 0), &OutboxEvent::default(), Some(None)),
        "an event of no audit class",
    );
    // well-formed but of another class: refused for its class, not its shape
    let job = OutboxEvent {
        r#type: crate::records::outbox::event_type(EventClass::JobRequested),
        ..audit_event()
    };
    scope_violation(
        g.put(&event_row(&s, 0), &job, Some(None)),
        "a job.requested event",
    );
    scope_violation(
        g.put(&event_row(&s, 3), &audit_event(), Some(None)),
        "an event on another partition",
    );
    let ph3 = crate::authority::OutboxPartitionHeadKey { partition: 3 }
        .encode(&s)
        .unwrap();
    scope_violation(
        g.put(&ph3, &OutboxPartitionHead::default(), Some(Some(1))),
        "another partition's head",
    );
    let ph0 = crate::authority::OutboxPartitionHeadKey { partition: 0 }
        .encode(&s)
        .unwrap();
    scope_violation(
        g.put(&ph0, &OutboxPartitionHead::default(), None),
        "a plain head put",
    );
    // the tick's scope (no actor): none of them, its cursor and head reads unchanged
    let t = records(P3);
    let mut tg = ScopeGate::new(&t).unwrap();
    scope_violation(
        tg.get::<IdempotencyRecord>(&idem_row(&t, actor)),
        "a tick reading 0x0B",
    );
    scope_violation(
        tg.put(
            &idem_row(&t, actor),
            &IdempotencyRecord::default(),
            Some(None),
        ),
        "a tick writing 0x0B",
    );
    scope_violation(
        tg.put(&event_row(&t, 0), &audit_event(), Some(None)),
        "a tick writing an event",
    );
    scope_violation(
        tg.put(&ph0, &OutboxPartitionHead::default(), Some(Some(1))),
        "a tick moving a head",
    );
    tg.get::<OutboxPartitionHead>(&ph3).unwrap();
}
