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
    assert_eq!(owned_key_scope(0x1E), None, "a reserved tag");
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

/// ALLOW: an insert and a compare-and-set of its own tenant's invoice and of the system counter. DENY: another
/// tenant's invoice, an invoice under the system header, a counter under a tenant header, a plain put, a delete, a
/// point get under the write purpose, and either family when the scope's table does not list it.
#[test]
fn p3_invoice_and_counter_rows_are_written_as_their_family_is_scoped() {
    let s = records(P3);
    let mut g = ScopeGate::new(&s).unwrap();
    let ix = invoice_row(AdminScope::Tenant(own_tenant()), 0x95);
    let ctr = counter_row(AdminScope::System, b"INV");
    g.put(&ix, &Invoice::new(vec![]), Some(None)).unwrap();
    g.put(&ix, &Invoice::new(vec![]), Some(Some(4))).unwrap();
    g.put(&ctr, &Counter::new(vec![]), Some(None)).unwrap();
    g.put(&ctr, &Counter::new(vec![]), Some(Some(9))).unwrap();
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
