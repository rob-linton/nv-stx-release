//! S4.20 P1b-1 (nv-stx5's SEAM-03 ruling B1-B5 of 18 November 2026): the `ProviderOwnedRecords` scope (purpose 47).
//! Its table written out by hand, then one deny and one allow per rule: its table's administrative families written
//! only, by insert-if-absent or compare-and-set (B2); under its own tenant and naming its own namespace (B3); never read
//! (B5); its own consumer's cursor moved forward only from the value read, beside a point get of the partition head
//! (A2); no marker, no unchecked operation.

use super::*;
use crate::key::KeyBuf;
use crate::records::outbox::OutboxPartitionHead;
use crate::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};

const FAMILIES: &[u8] = &[0x14, 0x15, 0x16, 0x1A];

type Cursor = ProviderOwnedBody<0x14, 0x1901>;
type Batch = ProviderOwnedBody<0x15, 0x1902>;
/// A family the scope's table does not list (administrative 0x17, still reserved, would not even parse; 0x07 does).
type Installation = ProviderOwnedBody<0x07, 0x0399>;

fn owned(n: u8) -> MetadataScope {
    scope(ScopePurpose::ProviderOwnedRecords, n)
}

/// An IntakeCursor `0x14` key under `tenant`'s header naming namespace `n`.
fn cursor_row(tenant: [u8; 16], n: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), 0x14).unwrap();
    k.id(ns(n).as_bytes()).unwrap().u8(1).esc(&[0, 0]);
    k.finish().unwrap()
}

fn own_tenant() -> [u8; 16] {
    *tenant().as_bytes()
}

fn body() -> Cursor {
    Cursor::new(vec![0x08, 0x01])
}

/// The purpose's whole table: any administrative family by put (narrowed by `ScopeGate::put`), and the namespace's
/// 0x72 get and put and 0x71 get; (S4.20 P3) a route commit's audit rows: 0x71 put (its head moved by compare-and-set),
/// 0x0B get and put (its actor's idempotency record) and 0x70 put (its T1 event). Nothing else in any domain.
/// (S4.20 P4a) Any administrative family also by point get, narrowed by `ScopeGate::get` to a ROUTE scope's own rows
/// (a tick's is refused: `tests_provider_owned_p4a.rs`).
#[test]
fn p1b1_the_table_is_written_out() {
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
                let want = match d {
                    DomainClass::Administrative => matches!(op, Put | Get),
                    DomainClass::Namespace => {
                        matches!(
                            (f, op),
                            (0x72, Get | Put) | (0x71, Get | Put) | (0x0B, Get | Put) | (0x70, Put)
                        )
                    }
                    _ => false,
                };
                let got = family_admitted(ScopePurpose::ProviderOwnedRecords, d, f, op);
                assert_eq!(got, want, "{d:?} 0x{f:02X} {op:?}");
                allowed += usize::from(got);
            }
        }
    }
    assert_eq!(allowed, 2 * 256 + 7);
    assert!(restricts(ScopePurpose::ProviderOwnedRecords));
}

/// ALLOW: an insert-if-absent and a compare-and-set of its own family's row, its tenant, its namespace. DENY: a plain
/// put (B2), a point get and a delete (B5), a family outside its table, another tenant's header, another namespace's
/// row (B3), a key of another family than the record's.
#[test]
fn p1b1_its_rows_are_inserted_or_compared_never_put_or_read() {
    let s = owned(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let k = cursor_row(own_tenant(), 2);
    g.put(&k, &body(), Some(None)).unwrap();
    g.put(&k, &body(), Some(Some(3))).unwrap();
    scope_violation(g.put(&k, &body(), None), "a plain put");
    scope_violation(g.get::<Cursor>(&k), "a point get of its own row");
    scope_violation(g.delete::<Cursor>(&k), "a delete");
    scope_violation(g.scan_of::<Cursor>(), "a range read");
    // a family outside the table, its key well formed under the scope's own tenant
    let mut i = KeyBuf::administrative(AdminScope::Tenant(own_tenant()), 0x07).unwrap();
    i.id(&[0x5A; 16]).unwrap();
    let i = i.finish().unwrap();
    scope_violation(
        g.put(&i, &Installation::new(vec![]), Some(None)),
        "a family outside the table",
    );
    scope_violation(
        g.put(&cursor_row([0x99; 16], 2), &body(), Some(None)),
        "another tenant's header",
    );
    scope_violation(
        g.put(&cursor_row(own_tenant(), 3), &body(), Some(None)),
        "another namespace's row",
    );
    scope_violation(
        g.put(&k, &Batch::new(vec![]), Some(None)),
        "a 0x14 key under a 0x15 record",
    );
}

/// The key type builds exactly the scope's own rows. ALLOW: its own row. DENY: another purpose's scope, a family the
/// scope's table does not list, another tenant, another namespace, bytes that do not parse.
#[test]
fn p1b1_the_key_type_builds_only_its_own_rows() {
    let s = owned(2);
    let own = cursor_row(own_tenant(), 2);
    assert_eq!(
        ProviderOwnedKey::<0x14>::new(own.clone())
            .encode(&s)
            .unwrap(),
        own
    );
    let other = scope(ScopePurpose::LimitsAdmin, 2);
    scope_violation(
        ProviderOwnedKey::<0x14>::new(own.clone())
            .encode(&other)
            .map(|_| ()),
        "another purpose",
    );
    let narrow = MetadataScope::for_test_provider_owned_records(
        nv_stx_types::NamespaceScope {
            tenant: tenant(),
            namespace: ns(2),
        },
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        &[0x15],
        deadline(),
    )
    .unwrap();
    scope_violation(
        ProviderOwnedKey::<0x14>::new(own.clone())
            .encode(&narrow)
            .map(|_| ()),
        "a family outside the table",
    );
    for k in [cursor_row([0x99; 16], 2), cursor_row(own_tenant(), 3)] {
        scope_violation(
            ProviderOwnedKey::<0x14>::new(k).encode(&s).map(|_| ()),
            "another tenant or namespace",
        );
    }
    assert!(
        ProviderOwnedKey::<0x14>::new(vec![1, 2, 3])
            .encode(&s)
            .is_err()
    );
    // the constructor refuses an invalid consumer and an empty table
    let ns2 = nv_stx_types::NamespaceScope {
        tenant: tenant(),
        namespace: ns(2),
    };
    let c = CommitId::from_bytes([0x47; 16]).unwrap();
    for (consumer, fams) in [("", FAMILIES), (OWN, &[][..])] {
        scope_violation(
            MetadataScope::for_test_provider_owned_records(ns2, c, consumer, fams, deadline())
                .map(|_| ()),
            "constructor",
        );
    }
}

/// A2: ALLOW: its own consumer's cursor read, then moved forward by compare-and-set at the revision read; the partition
/// head read. DENY: another consumer's cursor, a cursor write without its read, an equal or lower order, a plain put,
/// a head write; no marker and no unchecked operation.
#[test]
fn p1b1_its_own_cursor_moves_forward_only() {
    let s = owned(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let own = cursor_key(OWN, 0).encode(&s).unwrap();
    let other = cursor_key("cp023.other", 0).encode(&s).unwrap();
    scope_violation(g.get::<OutboxConsumer>(&other), "another consumer's cursor");
    scope_violation(
        g.put(&own, &cursor(OWN, 5), Some(Some(4))),
        "a cursor write before its read",
    );
    g.get::<OutboxConsumer>(&own).unwrap();
    g.read::<OutboxConsumer>(
        &own,
        Some(&Versioned {
            record: cursor(OWN, 5),
            revision: 4,
        }),
    );
    scope_violation(
        g.put(&own, &cursor(OWN, 5), Some(Some(4))),
        "an equal order",
    );
    scope_violation(g.put(&own, &cursor(OWN, 4), Some(Some(4))), "a lower order");
    scope_violation(g.put(&own, &cursor(OWN, 6), None), "a plain put");
    scope_violation(
        g.put(&own, &cursor(OWN, 6), Some(Some(3))),
        "another revision",
    );
    g.put(&own, &cursor(OWN, 6), Some(Some(4))).unwrap();
    let head = crate::authority::OutboxPartitionHeadKey { partition: 0 }
        .encode(&s)
        .unwrap();
    g.get::<OutboxPartitionHead>(&head).unwrap();
    scope_violation(
        g.put(
            &head,
            &OutboxPartitionHead {
                next_order: 9,
                last_event_id: vec![1; 16],
                bytes_emitted: None,
            },
            Some(Some(1)),
        ),
        "a head write",
    );
    scope_violation(g.unchecked(), "unchecked");
    scope_violation(refuse_grant_scope(&s), "resolve");
}

/// A System allow's facts, as the kernel sets them from a decision.
fn allow_facts() -> crate::authority::IngressWriteFacts {
    crate::authority::IngressWriteFacts {
        principal: nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        principal_state_generation: 3,
        binding: nv_stx_types::id::RoleBindingId::from_bytes([0xBA; 16]).unwrap(),
        binding_revision: 2,
    }
}

/// (#3148, one `PurposeFacts`) DENY: no scope of another purpose answers families, not even one that carries facts of
/// its own in the same slot (the ingress write's and the tenant-user create's System allow).
// SEAM-03 INV-MD-02: the families are read only through the purpose-checked accessor
#[test]
fn s420_purpose_facts_other_purposes_answer_no_families() {
    let allow = allow_facts();
    let ingress = MetadataScope::for_test_ingress_groups_write(
        allow,
        CommitId::from_bytes([0xC9; 16]).unwrap(),
        deadline(),
    );
    assert_eq!(
        ingress.ingress_write(),
        Some(&allow),
        "the ingress write's own facts"
    );
    assert!(ingress.owned_families().is_empty(), "IngressGroupsWrite");
    let user = MetadataScope::for_test_tenant_user_create(
        nv_stx_types::NamespaceScope {
            tenant: tenant(),
            namespace: ns(1),
        },
        allow,
        nv_stx_types::id::PrincipalId::from_bytes([0x62; 16]).unwrap(),
        CommitId::from_bytes([0xC3; 16]).unwrap(),
        deadline(),
    );
    assert_eq!(
        user.tenant_user_allow(),
        Some(&allow),
        "the tenant-user create's own facts"
    );
    assert!(
        user.owned_families().is_empty(),
        "the tenant-user PrincipalAdmin"
    );
    for p in [
        ScopePurpose::ObjectIo,
        ScopePurpose::PrincipalAdmin,
        ScopePurpose::IngressGroups,
        ScopePurpose::OutboxConsumerRegister,
        ScopePurpose::LimitsAdmin,
        ScopePurpose::LbAdapter,
    ] {
        assert!(scope(p, 1).owned_families().is_empty(), "{p:?}");
    }
}

/// (#3148, one `PurposeFacts`) DENY: a provider's scope, write or read, answers no System allow through either accessor.
#[test]
fn s420_purpose_facts_provider_scopes_answer_no_ingress_or_user_allow() {
    for p in [
        ScopePurpose::ProviderOwnedRecords,
        ScopePurpose::ProviderOwnedRead,
    ] {
        let s = scope(p, 1);
        assert_eq!(s.ingress_write(), None, "{p:?} ingress_write");
        assert_eq!(s.tenant_user_allow(), None, "{p:?} tenant_user_allow");
    }
}

/// (#3148, one `PurposeFacts`) ALLOW: both provider purposes still answer their table row's families, and two scopes
/// whose families differ are not the same authority.
#[test]
fn s420_purpose_facts_provider_scopes_answer_their_families() {
    assert_eq!(owned(1).owned_families(), FAMILIES);
    assert_eq!(
        scope(ScopePurpose::ProviderOwnedRead, 1).owned_families(),
        &[0x14, 0x16]
    );
    assert!(owned(1).same_authority(&owned(1)));
    let narrow = MetadataScope::for_test_provider_owned_records(
        nv_stx_types::NamespaceScope {
            tenant: tenant(),
            namespace: ns(1),
        },
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        &[0x15],
        deadline(),
    )
    .unwrap();
    assert!(!owned(1).same_authority(&narrow), "other families");
}
