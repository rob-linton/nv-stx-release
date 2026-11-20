//! S4.19 task 1 slice 4: storage's namespace reads at their checks, their catalog precondition and their view. ALLOW:
//! both are on CP-023's allowlist (never the host's or another provider's), a well-formed request is admitted for the
//! chain's tenant (and the get's namespace), the dispatch's principal and its generation; with a verified catalog the
//! get proceeds to its grant; the view is exactly `namespace_id` and `tenant_id`, the list `{"namespaces": [...]}` in
//! the order CP-019 gave, no ETag. DENY: every other request shape is malformed before any grant; no catalog is
//! `ERR_DEPENDENCY_UNAVAILABLE` (503), never a 200 and never the concealed 404; a get answered with another namespace
//! than the one asked is `ERR_INTERNAL`, never served.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
use nv_stx_mgmt_api::dispatch::{PathParam, ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};

use super::super::tests::{PRINCIPAL, PSG, RID, profile_request};
use super::*;

const TENANT: [u8; 16] = [0x61; 16];
/// The namespace of `profile_request`'s chain.
const NS: [u8; 16] = [0x81; 16];

fn tenant() -> TenantId {
    TenantId::from_bytes(TENANT).unwrap()
}
fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}

/// A namespace read as CP-023 forwards it: `[tenant]` for the list, `[tenant, namespace]` for the get, fields 4 and 14,
/// nothing else.
fn namespace_read(op: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = op.into();
    if op == OP_TENANT_NAMESPACES_LIST {
        r.target_chain.truncate(1);
    }
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.path_params = Vec::new();
    r
}

fn input(get: bool) -> NamespaceReadInput {
    NamespaceReadInput {
        tenant: tenant(),
        namespace: get.then(|| NamespaceId::from_bytes(NS).unwrap()),
        actor: PrincipalId::from_bytes(PRINCIPAL).unwrap(),
        principal_state_generation: PSG,
    }
}

/// A source with an answer for every tenant (a loaded catalog's shape; only CP-019 and the metadata crate parse one).
struct Answering;

impl TenantNamespaceSource for Answering {
    fn tenant_namespaces(&self, _: &TenantId) -> Option<Vec<NamespaceId>> {
        Some(vec![ns(0x81)])
    }
}

/// ALLOW: both reads are admitted for CP-023 only, and a well-formed request names the chain's tenant (and the get's
/// namespace), the dispatch's principal and its generation.
#[test]
fn s419_t1d_namespace_reads_are_admitted_for_cp_023_only() {
    for (op, get) in [
        (OP_NAMESPACES_GET, true),
        (OP_TENANT_NAMESPACES_LIST, false),
    ] {
        assert!(super::super::allowed(
            &Origin::Provider {
                code: HOST_METHOD_METADATA_DISPATCH,
                provider: "cp-023".into(),
                release_digest: [0xc2; 32],
            },
            op
        ));
        assert!(!super::super::allowed(&Origin::Host, op));
        assert!(!super::super::allowed(
            &Origin::Provider {
                code: HOST_METHOD_METADATA_DISPATCH,
                provider: "cp-005".into(),
                release_digest: [0xc2; 32],
            },
            op
        ));
        assert_eq!(read_input(&namespace_read(op), get).unwrap(), input(get));
    }
}

/// DENY: the get with the list's chain, the list with the get's chain, a chain of another kind, a path parameter, a
/// query, a body, an If-Match, no field 4 and field 14 of 0 are all malformed, before any grant.
#[test]
fn s419_t1d_a_namespace_read_of_another_shape_is_malformed() {
    type Mutation = fn(&mut DispatchRequest);
    for (op, get) in [
        (OP_NAMESPACES_GET, true),
        (OP_TENANT_NAMESPACES_LIST, false),
    ] {
        let deny: [(&str, Mutation); 8] = [
            ("the other route's chain", |r| {
                if r.target_chain.len() == 2 {
                    r.target_chain.truncate(1);
                } else {
                    r.target_chain.push(ScopeRef {
                        kind: ScopeKind::Namespace as i32,
                        id: NS.to_vec(),
                    });
                }
            }),
            ("a chain of another kind", |r| {
                r.target_chain[0].kind = ScopeKind::Namespace as i32;
            }),
            ("a path parameter", |r| {
                r.path_params = vec![PathParam {
                    name: "namespace_id".into(),
                    value: NamespaceId::from_bytes(NS).unwrap().to_text(),
                }];
            }),
            ("a query", |r| {
                r.query = vec![PathParam {
                    name: "limit".into(),
                    value: "1".into(),
                }];
            }),
            ("a body", |r| r.body = b"{}".to_vec()),
            ("an If-Match", |r| r.if_match = Some(1)),
            ("no field 4", |r| r.principal = None),
            ("field 14 of 0", |r| r.principal_state_generation = 0),
        ];
        for (what, mutate) in deny {
            let mut r = namespace_read(op);
            mutate(&mut r);
            assert_eq!(
                read_input(&r, get).unwrap_err(),
                err::ERR_MALFORMED_MESSAGE,
                "{op}: {what}"
            );
        }
    }
}

/// nv-stx5's (e), nv-stx7's condition 4. DENY: without a verified catalog (none configured, or one that failed its
/// signature check and so was never loaded: `ProductStandIns::None`) the get is `ERR_DEPENDENCY_UNAVAILABLE`, a 503
/// problem, never a 200 and never the concealed 404 a missing namespace gets. ALLOW: a source that answers passes the
/// precondition.
#[test]
fn s419_t1d_no_catalog_is_503_never_a_200_or_a_404() {
    let code = catalog_present(&ProductStandIns::None, &tenant()).unwrap_err();
    assert_eq!(code, err::ERR_DEPENDENCY_UNAVAILABLE);
    let r = problem(code, &RID);
    assert_eq!(r.status, 503);
    assert_ne!(r.status, 200);
    assert_ne!(r.body, problem(err::ERR_CONCEALED_NOT_FOUND, &RID).body);
    assert!(catalog_present(&Answering, &tenant()).is_ok());
}

/// nv-stx7's condition 4 (view): the get's view is exactly `namespace_id` and `tenant_id` in their text forms, no ETag;
/// the list is `{"namespaces": [...]}` in CP-019's order (its byte order), every item those two fields only.
#[test]
fn s419_t1d_the_namespace_view_is_exactly_two_fields() {
    let g = answer(&RID, &input(true), &[ns(0x81)]);
    assert_eq!((g.status, g.etag_revision), (200, None));
    assert!(g.audit_ref.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "namespace_id": ns(0x81).to_text(),
            "tenant_id": tenant().to_text(),
        })
    );
    assert_eq!(v.as_object().unwrap().len(), 2);
    let l = answer(&RID, &input(false), &[ns(0x02), ns(0x11), ns(0x30)]);
    assert_eq!((l.status, l.etag_revision), (200, None));
    let v: serde_json::Value = serde_json::from_slice(&l.body).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 1, "no count, no continuation");
    let items = v["namespaces"].as_array().unwrap();
    let ids: Vec<&str> = items
        .iter()
        .map(|i| i["namespace_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [ns(0x02).to_text(), ns(0x11).to_text(), ns(0x30).to_text()]
    );
    for i in items {
        assert_eq!(i.as_object().unwrap().len(), 2);
        assert_eq!(i["tenant_id"], tenant().to_text());
    }
    // ALLOW: a tenant with no namespace in the catalog lists an empty array (the catalog answered; never on a refusal)
    let empty = answer(&RID, &input(false), &[]);
    assert_eq!(empty.body, br#"{"namespaces":[]}"#.to_vec());
}

/// DENY: a get answered with another namespace than the one asked, or with none or two, is `ERR_INTERNAL`, never
/// served.
#[test]
fn s419_t1d_a_get_answered_with_another_namespace_is_500() {
    for rows in [vec![ns(0x82)], vec![], vec![ns(0x81), ns(0x82)]] {
        let r = answer(&RID, &input(true), &rows);
        assert_eq!(r.status, 500, "{rows:?}");
        assert_eq!(r.body, problem(err::ERR_INTERNAL, &RID).body);
    }
}
