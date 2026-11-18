//! S4.19 task 1 slice 3: storage's tenant user reads at their checks and their view. ALLOW: both are on CP-023's
//! allowlist (never the host's or another provider's), a well-formed request is admitted for the chain's tenant, the
//! dispatch's principal at its generation and (on the get) the path's canonical principal ID, and the view is exactly
//! three fields with the kind's and state's names. DENY: every other request shape is malformed before any grant; a
//! kind or state code outside the record's, an unparseable ID, a principal homed in another tenant or the system home
//! and (on the get) a principal other than the one asked have no view (`ERR_INTERNAL`, 500), never a mapped or skipped
//! value; the view never carries the state generation, a credential, a login name or the home tenant.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_mgmt_api::dispatch::PathParam;
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};

use super::super::tests::{PRINCIPAL, PSG, RID, profile_request};
use super::*;

const TENANT: [u8; 16] = [0x61; 16];
const USER: [u8; 16] = [0x5C; 16];

fn user() -> PrincipalId {
    PrincipalId::from_bytes(USER).unwrap()
}
fn tenant() -> TenantId {
    TenantId::from_bytes(TENANT).unwrap()
}

/// A user read as CP-023 forwards it: `[tenant]`, fields 4 and 14, and the get's canonical `principal_id`.
fn user_read(op: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = op.into();
    r.target_chain.truncate(1);
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.path_params = if op == OP_TENANT_USERS_GET {
        vec![PathParam {
            name: "principal_id".into(),
            value: user().to_text(),
        }]
    } else {
        Vec::new()
    };
    r
}

fn stored() -> PrincipalRecord {
    PrincipalRecord {
        principal_id: USER.to_vec(),
        kind: 2,
        home_tenant_id: TENANT.to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 9,
    }
}

/// ALLOW: both reads are admitted for CP-023 only, and a well-formed request names the chain's tenant, the dispatch's
/// principal, its generation and the get's principal (none on the list).
#[test]
fn s419_t1c_user_reads_are_admitted_for_cp_023_only() {
    for op in [OP_TENANT_USERS_GET, OP_TENANT_USERS_LIST] {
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
        let i = read_input(&user_read(op)).unwrap();
        assert_eq!(i.tenant, tenant());
        assert_eq!(i.actor.as_bytes(), &PRINCIPAL);
        assert_eq!(i.principal_state_generation, PSG);
        assert_eq!(i.principal, (op == OP_TENANT_USERS_GET).then(user), "{op}");
    }
}

/// DENY: a chain other than `[tenant]`, a query, a body, an If-Match, no field 4, field 14 of 0, a get with no, another
/// or a non-canonical principal parameter, and a list with a parameter are malformed, before any grant.
#[test]
fn s419_t1c_a_user_read_of_another_shape_is_malformed() {
    let get = || user_read(OP_TENANT_USERS_GET);
    let param = |name: &str, value: String| PathParam {
        name: name.into(),
        value,
    };
    let mut cases: Vec<DispatchRequest> = Vec::new();
    let mut r = get();
    r.target_chain = profile_request().target_chain;
    cases.push(r);
    let mut r = get();
    r.target_chain.clear();
    cases.push(r);
    let mut r = get();
    r.query = vec![param("page_size", "1".into())];
    cases.push(r);
    let mut r = get();
    r.body = b"{}".to_vec();
    cases.push(r);
    let mut r = get();
    r.if_match = Some(1);
    cases.push(r);
    let mut r = get();
    r.principal = None;
    cases.push(r);
    let mut r = get();
    r.principal_state_generation = 0;
    cases.push(r);
    let mut r = get();
    r.path_params.clear();
    cases.push(r);
    let mut r = get();
    r.path_params = vec![param("tenant_id", tenant().to_text())];
    cases.push(r);
    let mut r = get();
    r.path_params = vec![param("principal_id", user().to_text().to_uppercase())];
    cases.push(r);
    let mut r = get();
    r.path_params = vec![param("principal_id", "pr_x".into())];
    cases.push(r);
    let mut r = user_read(OP_TENANT_USERS_LIST);
    r.path_params = vec![param("principal_id", user().to_text())];
    cases.push(r);
    for (i, r) in cases.iter().enumerate() {
        assert_eq!(
            read_input(r).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE,
            "case {i}"
        );
    }
}

/// ALLOW (C4; nv-stx7's yes): the view is exactly principal_id (text form), kind and state, each code by its name; no
/// state generation, home tenant or anything else of the record, on the get and on a list row alike.
#[test]
fn s419_t1c_the_user_view_is_exactly_three_fields() {
    let v = view_of(&stored(), tenant(), Some(user())).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "principal_id": user().to_text(),
            "kind": "service_account",
            "state": "active",
        })
    );
    assert_eq!(v.as_object().unwrap().len(), 3);
    let text = v.to_string();
    assert!(!text.contains("generation") && !text.contains(&tenant().to_text()));
    assert_eq!(view_of(&stored(), tenant(), None).unwrap(), v, "a list row");
    for (code, name) in [
        (1, "local_user"),
        (2, "service_account"),
        (3, "mapped_external"),
        (4, "service_identity"),
        (5, "node_maintenance"),
        (6, "extension_job"),
    ] {
        let p = PrincipalRecord {
            kind: code,
            ..stored()
        };
        assert_eq!(view_of(&p, tenant(), None).unwrap()["kind"], name);
    }
    for (code, name) in [
        (PRINCIPAL_ACTIVE, "active"),
        (PRINCIPAL_SUSPENDED, "suspended"),
        (PRINCIPAL_DELETED, "deleted"),
    ] {
        let p = PrincipalRecord {
            state: code,
            ..stored()
        };
        assert_eq!(view_of(&p, tenant(), None).unwrap()["state"], name);
    }
}

/// DENY: an unknown kind (0, 7, 99) or state (0, 4, 99) code, an ID that is not one, a principal of another tenant or
/// of the system home, and on the get a principal other than the one asked have no view: the read answers
/// `ERR_INTERNAL` (500), never a mapped value.
#[test]
fn s419_t1c_an_unknown_kind_or_state_code_is_500_never_mapped() {
    let mut bad: Vec<PrincipalRecord> = Vec::new();
    for kind in [0, 7, 99] {
        bad.push(PrincipalRecord { kind, ..stored() });
    }
    for state in [0, 4, 99] {
        bad.push(PrincipalRecord { state, ..stored() });
    }
    bad.push(PrincipalRecord {
        principal_id: vec![0x5c; 15],
        ..stored()
    });
    bad.push(PrincipalRecord {
        home_tenant_id: vec![0x62; 16],
        ..stored()
    });
    bad.push(PrincipalRecord {
        home_tenant_id: Vec::new(),
        ..stored()
    });
    for p in &bad {
        assert!(view_of(p, tenant(), None).is_none(), "{p:?}");
        assert!(view_of(p, tenant(), Some(user())).is_none(), "{p:?}");
    }
    let other = PrincipalId::from_bytes([0x5D; 16]).unwrap();
    assert!(view_of(&stored(), tenant(), Some(other)).is_none());
    // the answer the handler gives a record with no view
    assert_eq!(problem(err::ERR_INTERNAL, &RID).status, 500);
}
