//! S4.19 task 1: storage's tenant reads at their checks and their view. ALLOW: both are on CP-023's allowlist (never
//! the host's), a well-formed request is admitted for the chain's tenant and the dispatch's principal at its
//! generation, and the view is exactly five fields with the state's name. DENY: every other request shape is malformed
//! before any grant; a state code outside the record's three, a generation of 0, an unparseable ID and a record of
//! another tenant than the one asked have no view (`ERR_INTERNAL`, 500), never a mapped or skipped value.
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

/// A tenant read as CP-023 forwards it: `[tenant]`, fields 4 and 14, nothing else.
fn tenant_read(op: &str) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = op.into();
    r.target_chain.truncate(1);
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.path_params = Vec::new();
    r
}

fn stored() -> TenantRecord {
    TenantRecord {
        tenant_id: TENANT.to_vec(),
        root_principal: PRINCIPAL.to_vec(),
        state: TENANT_ACTIVE,
        state_generation: 4,
        name: "acme".into(),
    }
}

fn asked() -> TenantId {
    TenantId::from_bytes(TENANT).unwrap()
}

/// ALLOW: both reads are admitted for CP-023 only, and a well-formed request names the chain's tenant, the dispatch's
/// principal and its generation.
#[test]
fn s419_t1_tenant_reads_are_admitted_for_cp_023_only() {
    for op in [OP_TENANTS_GET, OP_TENANTS_LIST] {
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
        let i = read_input(&tenant_read(op)).unwrap();
        assert_eq!(i.tenant, asked());
        assert_eq!(i.actor.as_bytes(), &PRINCIPAL);
        assert_eq!(i.principal_state_generation, PSG);
    }
}

/// DENY: a chain other than `[tenant]`, a path parameter, a query, a body, an If-Match, no field 4 and field 14 of 0
/// are malformed, before any grant.
#[test]
fn s419_t1_a_tenant_read_of_another_shape_is_malformed() {
    let base = || tenant_read(OP_TENANTS_GET);
    let param = PathParam {
        name: "tenant_id".into(),
        value: asked().to_text(),
    };
    let cases: Vec<DispatchRequest> = vec![
        {
            let mut r = base();
            r.target_chain = profile_request().target_chain;
            r
        },
        {
            let mut r = base();
            r.target_chain.clear();
            r
        },
        {
            let mut r = base();
            r.path_params = vec![param.clone()];
            r
        },
        {
            let mut r = base();
            r.query = vec![param.clone()];
            r
        },
        {
            let mut r = base();
            r.body = b"{}".to_vec();
            r
        },
        {
            let mut r = base();
            r.if_match = Some(1);
            r
        },
        {
            let mut r = base();
            r.principal = None;
            r
        },
        {
            let mut r = base();
            r.principal_state_generation = 0;
            r
        },
    ];
    for (i, r) in cases.iter().enumerate() {
        assert_eq!(
            read_input(r).unwrap_err(),
            err::ERR_MALFORMED_MESSAGE,
            "case {i}"
        );
    }
}

/// ALLOW (nv-stx5's C3, nv-stx7's condition 7): the view is exactly tenant_id, name, state, root_principal and
/// state_generation (a decimal string), the IDs in their text forms and each state code by its name; no other field
/// of the record, and nothing that is not the view's.
#[test]
fn s419_t1_the_tenant_view_is_exactly_five_fields() {
    let v = view_of(&stored(), asked()).unwrap();
    let want = serde_json::json!({
        "tenant_id": asked().to_text(),
        "name": "acme",
        "state": "active",
        "root_principal": PrincipalId::from_bytes(PRINCIPAL).unwrap().to_text(),
        "state_generation": "4",
    });
    assert_eq!(v, want);
    assert_eq!(v.as_object().unwrap().len(), 5);
    for (code, name) in [
        (TENANT_ACTIVE, "active"),
        (TENANT_SUSPENDED, "suspended"),
        (TENANT_DELETED, "deleted"),
    ] {
        let t = TenantRecord {
            state: code,
            ..stored()
        };
        assert_eq!(view_of(&t, asked()).unwrap()["state"], name);
    }
    let big = TenantRecord {
        state_generation: u64::MAX,
        ..stored()
    };
    assert_eq!(
        view_of(&big, asked()).unwrap()["state_generation"],
        u64::MAX.to_string()
    );
}

/// DENY: an unknown state code (0, 4, 99), a generation of 0, an ID that is not one, and a record of another tenant
/// than the one asked have no view: the read answers `ERR_INTERNAL` (500), never a mapped state.
#[test]
fn s419_t1_an_unknown_state_code_is_500_never_mapped() {
    for bad in [
        TenantRecord {
            state: 0,
            ..stored()
        },
        TenantRecord {
            state: 4,
            ..stored()
        },
        TenantRecord {
            state: 99,
            ..stored()
        },
        TenantRecord {
            state_generation: 0,
            ..stored()
        },
        TenantRecord {
            root_principal: vec![0x5a; 15],
            ..stored()
        },
        TenantRecord {
            tenant_id: vec![0x62; 16],
            ..stored()
        },
    ] {
        assert!(view_of(&bad, asked()).is_none(), "{bad:?}");
    }
    // the answer the handler gives a record with no view
    assert_eq!(problem(err::ERR_INTERNAL, &RID).status, 500);
}
