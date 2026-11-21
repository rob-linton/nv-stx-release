//! S4.19 task 1 slice 5: storage's system tenant reads at their checks and their view (the reads themselves are
//! CP-019's, tested over the gated store in `system_tenants_tests.rs`; the decision is the agent's evaluate, tested in
//! `scc_session::evaluate_system_tests`). ALLOW: both are on CP-023's allowlist (never the host's or another
//! provider's); the get names its canonical tenant ID, the list nothing; the view is the tenant-scope five fields, the
//! get's ETag the state generation, the list `{"tenants": [...]}` in the order read. DENY: every other request shape is
//! malformed before any grant; no verified cluster is unavailable; another cluster's System scope is the system deny; a
//! tenant ID that does not parse canonically is the plain `AUZ_NOT_FOUND` (as a tenant with no record); a record
//! outside the view's rules or of another tenant than the one asked is `ERR_INTERNAL`, never skipped.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED};
use nv_stx_mgmt_api::dispatch::{PathParam, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};

use super::super::tests::profile_request;
use super::*;

const CLUSTER: [u8; 16] = [0x09; 16];
const TA: [u8; 16] = [0x61; 16];
const TB: [u8; 16] = [0x62; 16];

fn cluster() -> ClusterId {
    ClusterId::from_bytes(CLUSTER).unwrap()
}
fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}

/// A system tenant read as CP-023 forwards it: `[System(cluster)]`, the get's `tenant_id`, nothing else.
fn system_read(op: &str, tenant: Option<String>) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = op.into();
    r.target_chain = vec![ScopeRef {
        kind: ScopeKind::System as i32,
        id: CLUSTER.to_vec(),
    }];
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.query = Vec::new();
    r.path_params = tenant
        .map(|value| {
            vec![PathParam {
                name: PARAM_TENANT_ID.into(),
                value,
            }]
        })
        .unwrap_or_default();
    r
}

fn record(t: [u8; 16], name: &str, state: u32) -> TenantRecord {
    TenantRecord {
        tenant_id: t.to_vec(),
        root_principal: [0x5a; 16].to_vec(),
        state,
        state_generation: 4,
        name: name.into(),
    }
}

/// ALLOW: both reads are admitted for CP-023 only. DENY: the host and another provider.
#[test]
fn s419_t1e_system_tenant_reads_are_admitted_for_cp_023_only() {
    for op in [OP_SYSTEM_TENANTS_GET, OP_SYSTEM_TENANTS_LIST] {
        let provider = |p: &str| Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: p.into(),
            release_digest: [0xc2; 32],
        };
        assert!(super::super::allowed(&provider("cp-023"), op), "{op}");
        assert!(!super::super::allowed(&Origin::Host, op), "{op}");
        assert!(!super::super::allowed(&provider("cp-005"), op), "{op}");
    }
}

/// ALLOW: the get names its canonical tenant ID, the list asks for every tenant.
#[test]
fn s419_t1e_a_well_formed_system_read_names_what_it_asks() {
    let get = system_read(OP_SYSTEM_TENANTS_GET, Some(tid(TA).to_text()));
    assert_eq!(target(&get, Some(cluster())), Ok(Asked::One(tid(TA))));
    let list = system_read(OP_SYSTEM_TENANTS_LIST, None);
    assert_eq!(target(&list, Some(cluster())), Ok(Asked::All));
}

/// DENY: a chain other than `[System]`, a tenant chain, a get without or with another parameter, a list with one, a
/// query, a body and an If-Match are malformed; no verified cluster is `ERR_DEPENDENCY_UNAVAILABLE`; another cluster's
/// System scope is `AUZ_DENIED`; a tenant ID that does not parse, or not canonically, is the plain `AUZ_NOT_FOUND`.
#[test]
fn s419_t1e_a_system_read_of_another_shape_is_refused_before_any_grant() {
    let get = || system_read(OP_SYSTEM_TENANTS_GET, Some(tid(TA).to_text()));
    let list = || system_read(OP_SYSTEM_TENANTS_LIST, None);
    let mut malformed = Vec::new();
    let mut r = get();
    r.target_chain.push(r.target_chain[0].clone());
    malformed.push(r);
    let mut r = get();
    r.target_chain = Vec::new();
    malformed.push(r);
    let mut r = get();
    r.target_chain[0].kind = ScopeKind::Tenant as i32;
    malformed.push(r);
    let mut r = get();
    r.path_params = Vec::new();
    malformed.push(r);
    let mut r = get();
    r.path_params[0].name = "namespace_id".into();
    malformed.push(r);
    let mut r = list();
    r.path_params = get().path_params;
    malformed.push(r);
    let mut r = list();
    r.query = vec![PathParam {
        name: "limit".into(),
        value: "1".into(),
    }];
    malformed.push(r);
    let mut r = get();
    r.body = b"{}".to_vec();
    malformed.push(r);
    let mut r = get();
    r.if_match = Some(1);
    malformed.push(r);
    for r in &malformed {
        assert_eq!(
            target(r, Some(cluster())),
            Err(err::ERR_MALFORMED_MESSAGE),
            "{r:?}"
        );
    }
    assert_eq!(target(&get(), None), Err(err::ERR_DEPENDENCY_UNAVAILABLE));
    let other = ClusterId::from_bytes([0x0A; 16]).unwrap();
    assert_eq!(target(&get(), Some(other)), Err(auz::AUZ_DENIED));
    assert_eq!(target(&list(), Some(other)), Err(auz::AUZ_DENIED));
    let upper = tid(TA).to_text().to_uppercase();
    for bad in ["", "tn_", "not-an-id", upper.as_str()] {
        assert_eq!(
            target(
                &system_read(OP_SYSTEM_TENANTS_GET, Some(bad.into())),
                Some(cluster())
            ),
            Err(auz::AUZ_NOT_FOUND),
            "{bad}"
        );
    }
}

/// ALLOW: the get renders the five-field view with its state generation as the ETag revision; the list renders every
/// record in the order read, with no ETag. DENY: a record of another tenant than the one asked, an unknown state code, a
/// generation of 0 and a list row with an unparseable ID are `ERR_INTERNAL`; the get never renders a list.
#[test]
fn s419_t1e_the_system_view_is_the_tenant_view() {
    let (body, etag) =
        render(Asked::One(tid(TA)), &[record(TA, "acme", TENANT_SUSPENDED)]).unwrap();
    assert_eq!(etag, Some(4));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["tenant_id"], tid(TA).to_text());
    assert_eq!(v["name"], "acme");
    assert_eq!(v["state"], "suspended");
    assert_eq!(v["state_generation"], "4");
    assert_eq!(v.as_object().unwrap().len(), 5);
    let (body, etag) = render(
        Asked::All,
        &[
            record(TB, "acme", TENANT_ACTIVE),
            record(TA, "beta", TENANT_ACTIVE),
        ],
    )
    .unwrap();
    assert_eq!(etag, None);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let names: Vec<&str> = v["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["acme", "beta"]);
    assert_eq!(v.as_object().unwrap().len(), 1, "no count, no continuation");
    assert_eq!(
        render(Asked::All, &[]).unwrap().0,
        br#"{"tenants":[]}"#.to_vec()
    );
    // DENY
    assert_eq!(
        render(Asked::One(tid(TB)), &[record(TA, "acme", TENANT_ACTIVE)]),
        Err(err::ERR_INTERNAL)
    );
    assert_eq!(
        render(Asked::One(tid(TA)), &[record(TA, "acme", 9)]),
        Err(err::ERR_INTERNAL)
    );
    let mut zero = record(TA, "acme", TENANT_ACTIVE);
    zero.state_generation = 0;
    assert_eq!(render(Asked::All, &[zero]), Err(err::ERR_INTERNAL));
    let mut bad_id = record(TA, "acme", TENANT_ACTIVE);
    bad_id.tenant_id = vec![0; 16];
    assert_eq!(render(Asked::All, &[bad_id]), Err(err::ERR_INTERNAL));
    assert_eq!(
        render(
            Asked::One(tid(TA)),
            &[
                record(TA, "acme", TENANT_ACTIVE),
                record(TA, "acme", TENANT_ACTIVE)
            ]
        ),
        Err(err::ERR_INTERNAL)
    );
}
