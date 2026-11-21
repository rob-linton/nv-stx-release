//! S4.19 task 1: CP-023's tenant get and list. ALLOW: the home tenant's caller is forwarded once, as the inner read,
//! and CP-019's 200 and ETag are answered as they are. DENY: another tenant's caller on the get gets exactly the answer
//! an unknown tenant gets (status and body; SEAM-03 owner nv-stx5's C2, before any read), and the plain `AUZ_DENIED` on
//! the list; a system principal gets the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14 owner
//! nv-stx7's condition 5); a path parameter, a body or an If-Match is malformed and a query is 422. Nothing refused is
//! forwarded.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use super::*;
use nv_stx_mgmt_api::dispatch::{self, ScopeKind};

const TENANT: [u8; 16] = [0x61; 16];
const OTHER: [u8; 16] = [0x62; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

/// The read `op` by a caller homed in `home` (`None`: a system principal) on `tenant`'s chain.
fn request(op: &str, home: Option<[u8; 16]>, tenant: [u8; 16]) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x41; 16],
        operation: op.into(),
        target_chain: vec![dispatch::ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: tenant.to_vec(),
        }],
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: home.map(|h| h.to_vec()).unwrap_or_default(),
            credential_id: vec![0x6c; 16],
            credential_generation: 1,
            authority: Some(cluster()),
        }),
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

struct Fwd {
    sent: RefCell<Vec<DispatchRequest>>,
    answer: DispatchResponse,
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.sent.borrow_mut().push(inner.clone());
        Forwarded::Answered(self.answer.clone())
    }
}

fn answering(answer: DispatchResponse) -> Fwd {
    Fwd {
        sent: RefCell::new(vec![]),
        answer,
    }
}

fn ok(body: &str, etag: Option<u64>) -> Fwd {
    answering(DispatchResponse {
        status: 200,
        body: body.as_bytes().to_vec(),
        etag_revision: etag,
        audit_ref: Vec::new(),
    })
}

/// CP-019's answer to the home root asking for a tenant with no record: the concealed not-found as storage renders it
/// (`dispatch::problem_response`, the one renderer).
fn missing() -> Fwd {
    answering(dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &[0x41; 16]).unwrap())
}

fn shown(r: &DispatchResponse) -> (u32, Vec<u8>) {
    (r.status, r.body.clone())
}

/// ALLOW (tenancy): the home tenant's caller is forwarded once for the get and for the list (the inner operation, the
/// chain, fields 4 and 14 as sent, no field 3, no path parameter), and CP-019's 200 and ETag pass through as they are.
#[test]
fn s419_t1_the_home_callers_tenant_read_is_forwarded_and_its_200_passes_through() {
    for (op, inner, etag) in [
        (GET_OPERATION, INNER_GET, Some(4)),
        (LIST_OPERATION, INNER_LIST, None),
    ] {
        let fwd = ok(r#"{"tenant_id":"x"}"#, etag);
        let req = request(op, Some(TENANT), TENANT);
        let r = read(&req, &fwd);
        assert_eq!((r.status, r.etag_revision), (200, etag), "{op}");
        assert_eq!(r.body, fwd.answer.body);
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, inner);
        assert_eq!(sent[0].target_chain, req.target_chain);
        assert_eq!(sent[0].principal, req.principal);
        assert_eq!(sent[0].principal_state_generation, 7);
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
        assert!(sent[0].body.is_empty() && sent[0].path_params.is_empty());
    }
}

/// DENY (tenancy; nv-stx7's conditions 1, 5 and 6; nv-stx5's C2): B's get on A's tenant answers exactly, status and
/// body, what the home caller gets for a tenant with no record, and B's list the plain deny; a system principal gets
/// the system deny on both, never a 404. Nothing is forwarded.
#[test]
fn s419_t1_another_tenants_caller_is_concealed_and_a_system_caller_denied() {
    let want = shown(&read(
        &request(GET_OPERATION, Some(TENANT), TENANT),
        &missing(),
    ));
    assert_eq!(want.0, 404);
    let deny = shown(&refuse(auz::AUZ_DENIED, &[0x41; 16]));
    assert_eq!(deny.0, 403);
    for (req, expect) in [
        (request(GET_OPERATION, Some(OTHER), TENANT), &want),
        (request(LIST_OPERATION, Some(OTHER), TENANT), &deny),
        (request(GET_OPERATION, None, TENANT), &deny),
        (request(LIST_OPERATION, None, TENANT), &deny),
    ] {
        let fwd = ok(r#"{"tenants":[]}"#, None);
        let r = read(&req, &fwd);
        assert_eq!(&shown(&r), expect, "{}", req.operation);
        assert_ne!(r.status, 200);
        assert!(fwd.sent.borrow().is_empty(), "nothing forwarded");
    }
}

/// DENY: a path parameter, a body, an If-Match, a chain that is not `[tenant]` and field 14 of 0 are malformed (400);
/// any query is 422. Nothing is forwarded.
#[test]
fn s419_t1_a_tenant_read_of_another_shape_forwards_nothing() {
    let base = || request(GET_OPERATION, Some(TENANT), TENANT);
    let mut cases = Vec::new();
    let mut r = base();
    r.path_params = vec![dispatch::PathParam {
        name: "tenant_id".into(),
        value: "tn_x".into(),
    }];
    cases.push((r, 400));
    let mut r = base();
    r.body = b"{}".to_vec();
    cases.push((r, 400));
    let mut r = base();
    r.if_match = Some(1);
    cases.push((r, 400));
    let mut r = base();
    r.target_chain.clear();
    cases.push((r, 400));
    let mut r = base();
    r.principal_state_generation = 0;
    cases.push((r, 400));
    let mut r = request(LIST_OPERATION, Some(TENANT), TENANT);
    r.query = vec![dispatch::PathParam {
        name: "page_size".into(),
        value: "1".into(),
    }];
    cases.push((r, 422));
    for (i, (req, status)) in cases.iter().enumerate() {
        let fwd = ok("{}", Some(1));
        assert_eq!(read(req, &fwd).status, *status, "case {i}");
        assert!(fwd.sent.borrow().is_empty(), "case {i}");
    }
}

/// (S4.19 T1 slice 5) The read `op` by a caller homed in `home` (`None`: a system principal) on the `[System(cluster)]`
/// chain, the get naming `tenant`.
fn system_request(op: &str, home: Option<[u8; 16]>, tenant: Option<&str>) -> DispatchRequest {
    let mut r = request(op, home, TENANT);
    r.target_chain = vec![dispatch::ScopeRef {
        kind: ScopeKind::System as i32,
        id: CLUSTER.to_vec(),
    }];
    r.path_params = tenant
        .map(|t| {
            vec![dispatch::PathParam {
                name: PARAM_TENANT_ID.into(),
                value: t.into(),
            }]
        })
        .unwrap_or_default();
    r
}

/// ALLOW (S4.19 T1 slice 5; SEAM-14 §3.22): a system caller's get and list on the `[System]` chain are forwarded once
/// as the inner system reads (the chain, fields 4 and 14 and the get's `tenant_id` as sent, no field 3), and CP-019's
/// answers pass through as they are: the 200 with its ETag, and the plain 404 of a missing tenant (never concealed).
#[test]
fn s419_t1e_a_system_callers_tenant_read_is_forwarded_as_the_system_read() {
    for (op, inner, tenant, etag) in [
        (GET_OPERATION, INNER_SYSTEM_GET, Some("tn_any"), Some(4)),
        (LIST_OPERATION, INNER_SYSTEM_LIST, None, None),
    ] {
        let fwd = ok(r#"{"tenants":[]}"#, etag);
        let req = system_request(op, None, tenant);
        let r = read(&req, &fwd);
        assert_eq!((r.status, r.etag_revision), (200, etag), "{op}");
        assert_eq!(r.body, fwd.answer.body);
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, inner);
        assert_eq!(sent[0].target_chain, req.target_chain);
        assert_eq!(sent[0].principal, req.principal);
        assert_eq!(sent[0].path_params, req.path_params);
        assert_eq!(sent[0].principal_state_generation, 7);
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
    }
    let plain = answering(dispatch::problem_response(auz::AUZ_NOT_FOUND, &[0x41; 16]).unwrap());
    let r = read(
        &system_request(GET_OPERATION, None, Some("tn_gone")),
        &plain,
    );
    assert_eq!(r.status, 404);
    assert_eq!(r.body, plain.answer.body);
}

/// DENY (S4.19 T1 slice 5): on the `[System]` chain a tenant principal (the tenant root included) is the system deny;
/// a get without `tenant_id` or with another parameter, a list with one, a body, an If-Match, field 14 of 0 and a chain
/// naming another cluster than the session's authority are malformed; a query is 422. Nothing is forwarded. The tenant
/// path is unchanged (a system principal on a `[tenant]` chain is still the system deny, tested above).
#[test]
fn s419_t1e_a_system_read_of_another_caller_or_shape_forwards_nothing() {
    let deny = shown(&refuse(auz::AUZ_DENIED, &[0x41; 16]));
    let mut cases: Vec<(DispatchRequest, u32)> = vec![
        (
            system_request(GET_OPERATION, Some(TENANT), Some("tn_x")),
            403,
        ),
        (system_request(LIST_OPERATION, Some(TENANT), None), 403),
        (system_request(GET_OPERATION, None, None), 400),
        (system_request(LIST_OPERATION, None, Some("tn_x")), 400),
    ];
    let mut r = system_request(GET_OPERATION, None, Some("tn_x"));
    r.path_params[0].name = "namespace_id".into();
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, None);
    r.body = b"{}".to_vec();
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, None);
    r.if_match = Some(1);
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, None);
    r.principal_state_generation = 0;
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, None);
    r.target_chain[0].id = vec![0x0d; 16];
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, None);
    r.query = vec![dispatch::PathParam {
        name: "page_size".into(),
        value: "1".into(),
    }];
    cases.push((r, 422));
    for (i, (req, status)) in cases.iter().enumerate() {
        let fwd = ok("{}", Some(1));
        let r = read(req, &fwd);
        assert_eq!(r.status, *status, "case {i}");
        if *status == 403 {
            assert_eq!(shown(&r), deny, "case {i}");
        }
        assert!(fwd.sent.borrow().is_empty(), "case {i}");
    }
}
