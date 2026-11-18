//! S4.19 task 1 slice 3: CP-023's tenant user get and list. ALLOW: the home tenant's caller is forwarded once, as the
//! inner read with the get's canonical ID, and CP-019's 200 passes through as it is. DENY: another tenant's caller on
//! the get and on the list gets exactly the answer a missing tenant gets (status and body; SEAM-03 owner nv-stx5's C2,
//! before any read); a system principal gets the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14 owner
//! nv-stx7's condition 5); a malformed principal ID is the concealed not-found; a body, an If-Match, a wrong chain or
//! parameter is malformed and a query is 422. Nothing refused is forwarded.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use super::*;
use nv_stx_mgmt_api::dispatch::ScopeKind;
use nv_stx_types::id::PrincipalId;

const TENANT: [u8; 16] = [0x61; 16];
const OTHER: [u8; 16] = [0x62; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn user_text() -> String {
    PrincipalId::from_bytes([0x5c; 16]).unwrap().to_text()
}

/// The read `op` by a caller homed in `home` (`None`: a system principal) on `tenant`'s chain, the get naming the user.
fn request(op: &str, home: Option<[u8; 16]>, tenant: [u8; 16]) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x41; 16],
        operation: op.into(),
        target_chain: vec![dispatch::ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: tenant.to_vec(),
        }],
        path_params: if op == GET_OPERATION {
            vec![dispatch::PathParam {
                name: PARAM_PRINCIPAL_ID.into(),
                value: user_text(),
            }]
        } else {
            Vec::new()
        },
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

fn ok(body: &str) -> Fwd {
    answering(DispatchResponse {
        status: 200,
        body: body.as_bytes().to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

/// CP-019's answer to the home root for a principal its tenant does not have: the concealed not-found as storage
/// renders it (`dispatch::problem_response`, the one renderer).
fn missing() -> Fwd {
    answering(dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &[0x41; 16]).unwrap())
}

fn shown(r: &DispatchResponse) -> (u32, Vec<u8>) {
    (r.status, r.body.clone())
}

/// ALLOW (tenancy): the home tenant's caller is forwarded once for the get and for the list (the inner operation, the
/// chain, fields 4 and 14 as sent, no field 3, the get's canonical `principal_id` and no list parameter), and CP-019's
/// 200 passes through as it is.
#[test]
fn s419_t1c_the_home_callers_user_read_is_forwarded_and_its_200_passes_through() {
    for (op, inner) in [(GET_OPERATION, INNER_GET), (LIST_OPERATION, INNER_LIST)] {
        let fwd = ok(r#"{"users":[],"truncated":false}"#);
        let req = request(op, Some(TENANT), TENANT);
        let r = read(&req, &fwd);
        assert_eq!((r.status, r.etag_revision), (200, None), "{op}");
        assert_eq!(r.body, fwd.answer.body);
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, inner);
        assert_eq!(sent[0].target_chain, req.target_chain);
        assert_eq!(sent[0].principal, req.principal);
        assert_eq!(sent[0].principal_state_generation, 7);
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
        assert!(sent[0].body.is_empty());
        assert_eq!(sent[0].path_params, req.path_params, "{op}");
    }
}

/// DENY (tenancy; nv-stx7's conditions 1 and 5; nv-stx5's C2): B's get and list on A's tenant answer exactly, status
/// and body, what the home caller gets for a missing user; a system principal gets the system deny on both, never a
/// 404; a malformed or non-canonical principal ID is that same concealed not-found. Nothing is forwarded.
#[test]
fn s419_t1c_another_tenants_caller_is_concealed_and_a_system_caller_denied() {
    let want = shown(&read(
        &request(GET_OPERATION, Some(TENANT), TENANT),
        &missing(),
    ));
    assert_eq!(want.0, 404);
    let deny = shown(&refuse(auz::AUZ_DENIED, &[0x41; 16]));
    assert_eq!(deny.0, 403);
    let mut malformed = request(GET_OPERATION, Some(TENANT), TENANT);
    malformed.path_params[0].value = "pr_not-an-id".into();
    let mut upper = request(GET_OPERATION, Some(TENANT), TENANT);
    upper.path_params[0].value = user_text().to_uppercase();
    for (req, expect) in [
        (request(GET_OPERATION, Some(OTHER), TENANT), &want),
        (request(LIST_OPERATION, Some(OTHER), TENANT), &want),
        (request(GET_OPERATION, None, TENANT), &deny),
        (request(LIST_OPERATION, None, TENANT), &deny),
        (malformed, &want),
        (upper, &want),
    ] {
        let fwd = ok(r#"{"users":[],"truncated":false}"#);
        let r = read(&req, &fwd);
        assert_eq!(&shown(&r), expect, "{}", req.operation);
        assert_ne!(r.status, 200);
        assert!(fwd.sent.borrow().is_empty(), "nothing forwarded");
    }
}

/// DENY: a body, an If-Match, a chain that is not `[tenant]`, field 14 of 0, a get with no or another parameter and a
/// list with one are malformed (400); any query is 422. Nothing is forwarded.
#[test]
fn s419_t1c_a_user_read_of_another_shape_forwards_nothing() {
    let get = || request(GET_OPERATION, Some(TENANT), TENANT);
    let mut cases = Vec::new();
    let mut r = get();
    r.body = b"{}".to_vec();
    cases.push((r, 400));
    let mut r = get();
    r.if_match = Some(1);
    cases.push((r, 400));
    let mut r = get();
    r.target_chain.clear();
    cases.push((r, 400));
    let mut r = get();
    r.principal_state_generation = 0;
    cases.push((r, 400));
    let mut r = get();
    r.path_params.clear();
    cases.push((r, 400));
    let mut r = get();
    r.path_params[0].name = "tenant_id".into();
    cases.push((r, 400));
    let mut r = request(LIST_OPERATION, Some(TENANT), TENANT);
    r.path_params = get().path_params;
    cases.push((r, 400));
    let mut r = request(LIST_OPERATION, Some(TENANT), TENANT);
    r.query = vec![dispatch::PathParam {
        name: "page_size".into(),
        value: "1".into(),
    }];
    cases.push((r, 422));
    for (i, (req, status)) in cases.iter().enumerate() {
        let fwd = ok("{}");
        assert_eq!(read(req, &fwd).status, *status, "case {i}");
        assert!(fwd.sent.borrow().is_empty(), "case {i}");
    }
}
