//! S4.20 P4b1: the ROUTE commit scope (purpose 47 naming an actor) and the InvoiceInputPage `0x1D` family (written
//! once at finalization: insert-if-absent only, a ROUTE's only), and the per-invoice BillingDocument `0x1E` key
//! `doc_kind ‖ invoice_id ‖ doc_id` (the registry validates the whole key). One deny and one allow per rule.

use super::provider_owned_p4a::doc_row;
use super::*;
use crate::key::KeyBuf;
use crate::records::provider_owned::ProviderOwnedBody;

type Page = ProviderOwnedBody<0x1D, 0x190B>;
type Document = ProviderOwnedBody<0x1E, 0x190A>;

/// The ROUTE table's written families (storage's `families_of(cp-023, Route)`, S4.20 P4b1).
const ROUTE: &[u8] = &[0x1C, 0x1D, 0x1E, 0x1F];
const ACTOR: [u8; 16] = [0xA1; 16];

fn own_tenant() -> [u8; 16] {
    *tenant().as_bytes()
}

fn scope_at(t: [u8; 16]) -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: TenantId::from_bytes(t).unwrap(),
        namespace: ns(2),
    }
}

fn route() -> MetadataScope {
    MetadataScope::for_test_provider_owned_route_records(
        scope_at(own_tenant()),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        ROUTE,
        deadline(),
        nv_stx_types::id::PrincipalId::from_bytes(ACTOR).unwrap(),
    )
    .unwrap()
}

fn tick() -> MetadataScope {
    MetadataScope::for_test_provider_owned_records(
        scope_at(own_tenant()),
        CommitId::from_bytes([0x47; 16]).unwrap(),
        OWN,
        ROUTE,
        deadline(),
    )
    .unwrap()
}

fn page_row(scope: AdminScope, invoice: u8, page: u32) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1D).unwrap();
    k.id(&[invoice; 16]).unwrap().u32(page);
    k.finish().unwrap()
}

/// ALLOW: a ROUTE commit inserts its own tenant's input pages (any page number; storage holds the contiguity) and its
/// per-invoice documents; it point-reads a page.
#[test]
fn s420p4b1_a_route_inserts_its_input_pages() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    let own = AdminScope::Tenant(own_tenant());
    for p in 0..3 {
        g.put(&page_row(own, 0x95, p), &Page::new(vec![]), Some(None))
            .unwrap();
    }
    g.put(&doc_row(own, 2, 0x97), &Document::new(vec![]), Some(None))
        .unwrap();
    g.get::<Page>(&page_row(own, 0x95, 0)).unwrap();
}

/// DENY: an input page replaced or plainly put, deleted, of another tenant or under the system header; a tick's scope
/// inserting one; a page key of the wrong shape; the old 17-byte BillingDocument key (no invoice) fails the registry.
#[test]
fn s420p4b1_input_pages_are_a_routes_inserts_only() {
    let s = route();
    let mut g = ScopeGate::new(&s).unwrap();
    let own = AdminScope::Tenant(own_tenant());
    scope_violation(
        g.put(&page_row(own, 0x95, 0), &Page::new(vec![]), Some(Some(1))),
        "a 0x1D Replace",
    );
    scope_violation(
        g.put(&page_row(own, 0x95, 0), &Page::new(vec![]), None),
        "a 0x1D plain put",
    );
    scope_violation(g.delete::<Page>(&page_row(own, 0x95, 0)), "a 0x1D delete");
    scope_violation(
        g.put(
            &page_row(AdminScope::Tenant([0x99; 16]), 0x95, 0),
            &Page::new(vec![]),
            Some(None),
        ),
        "another tenant's input page",
    );
    scope_violation(
        g.put(
            &page_row(AdminScope::System, 0x95, 0),
            &Page::new(vec![]),
            Some(None),
        ),
        "an input page under the system header",
    );
    let mut short = KeyBuf::administrative(own, 0x1D).unwrap();
    short.id(&[0x95; 16]).unwrap().u16(1);
    scope_violation(
        g.put(&short.finish().unwrap(), &Page::new(vec![]), Some(None)),
        "a page key of the wrong shape",
    );
    let mut old = KeyBuf::administrative(own, 0x1E).unwrap();
    old.u8(2).id(&[0x97; 16]).unwrap();
    scope_violation(
        g.put(&old.finish().unwrap(), &Document::new(vec![]), Some(None)),
        "a 0x1E key without its invoice",
    );
    let t = tick();
    let mut tg = ScopeGate::new(&t).unwrap();
    scope_violation(
        tg.put(&page_row(own, 0x95, 0), &Page::new(vec![]), Some(None)),
        "a tick inserting an input page",
    );
}
