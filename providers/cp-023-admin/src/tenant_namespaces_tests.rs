//! S4.19 task 1 slice 4: CP-023's namespace list and get. ALLOW: the home tenant's caller is forwarded once, as the
//! inner read, and CP-019's 200 is answered as it is. DENY: another tenant's caller on the list and on the get gets
//! exactly, status and body, the answer a missing tenant or namespace gets (SEAM-03 owner nv-stx5's (a), before any
//! read); a system principal gets the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14 owner
//! nv-stx7's condition 5); a path parameter, a body, an If-Match or a chain of the other route's shape is malformed
//! and a query is 422; a forward that is not answered is 503, never an empty 200. Nothing refused is forwarded.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use super::*;
use nv_stx_mgmt_api::dispatch;

const TENANT: [u8; 16] = [0x61; 16];
const OTHER: [u8; 16] = [0x62; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn sref(kind: ScopeKind, id: [u8; 16]) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: id.to_vec(),
    }
}

/// The read `op` by a caller homed in `home` (`None`: a system principal) on `tenant`'s chain (with the namespace for
/// the get).
fn request(op: &str, home: Option<[u8; 16]>, tenant: [u8; 16]) -> DispatchRequest {
    let mut target_chain = vec![sref(ScopeKind::Tenant, tenant)];
    if op == GET_OPERATION {
        target_chain.push(sref(ScopeKind::Namespace, NS));
    }
    DispatchRequest {
        request_id: vec![0x41; 16],
        operation: op.into(),
        target_chain,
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
    answer: Option<DispatchResponse>,
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.sent.borrow_mut().push(inner.clone());
        match &self.answer {
            Some(a) => Forwarded::Answered(a.clone()),
            None => Forwarded::Unknown,
        }
    }
}

fn answering(answer: DispatchResponse) -> Fwd {
    Fwd {
        sent: RefCell::new(vec![]),
        answer: Some(answer),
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

/// Storage's answer to the home root asking for a namespace its tenant does not own: the concealed not-found as
/// storage renders it (`dispatch::problem_response`, the one renderer).
fn missing() -> Fwd {
    answering(dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &[0x41; 16]).unwrap())
}

fn shown(r: &DispatchResponse) -> (u32, Vec<u8>, Option<u64>, Vec<u8>) {
    (
        r.status,
        r.body.clone(),
        r.etag_revision,
        r.audit_ref.clone(),
    )
}

/// ALLOW (tenancy): the home tenant's caller is forwarded once for the list and for the get (the inner operation, the
/// chain, fields 4 and 14 as sent, no field 3, no path parameter), and CP-019's 200 passes through as it is.
#[test]
fn s419_t1d_the_home_callers_namespace_read_is_forwarded_and_its_200_passes_through() {
    for (op, inner) in [(LIST_OPERATION, INNER_LIST), (GET_OPERATION, INNER_GET)] {
        let fwd = ok(r#"{"namespaces":[]}"#);
        let req = request(op, Some(TENANT), TENANT);
        let r = read(&req, &fwd);
        assert_eq!((r.status, r.etag_revision), (200, None), "{op}");
        assert_eq!(r.body, fwd.answer.as_ref().unwrap().body);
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

/// DENY (tenancy; nv-stx7's conditions 1 and 5; nv-stx5's (a)): B's list and get on A's tenant answer exactly (status,
/// body, ETag and audit reference) what the home caller gets for a namespace its tenant does not own; a system
/// principal gets the system deny on both, never a 404. Nothing is forwarded.
#[test]
fn s419_t1d_another_tenants_caller_is_exactly_missing_and_a_system_caller_denied() {
    let want = shown(&read(
        &request(GET_OPERATION, Some(TENANT), TENANT),
        &missing(),
    ));
    assert_eq!(want.0, 404);
    let deny = shown(&refuse(auz::AUZ_DENIED, &[0x41; 16]));
    assert_eq!(deny.0, 403);
    for (req, expect) in [
        (request(GET_OPERATION, Some(OTHER), TENANT), &want),
        (request(LIST_OPERATION, Some(OTHER), TENANT), &want),
        (request(GET_OPERATION, None, TENANT), &deny),
        (request(LIST_OPERATION, None, TENANT), &deny),
    ] {
        let fwd = ok(r#"{"namespaces":[]}"#);
        let r = read(&req, &fwd);
        assert_eq!(&shown(&r), expect, "{}", req.operation);
        assert_ne!(r.status, 200);
        assert!(fwd.sent.borrow().is_empty(), "nothing forwarded");
    }
}

/// DENY: a path parameter, a body, an If-Match, a get with the list's chain, a list with the get's chain, a namespace
/// entry of another kind and field 14 of 0 are malformed (400); any query is 422; an unanswered forward is 503, never
/// an empty 200. Nothing refused is forwarded.
#[test]
fn s419_t1d_a_namespace_read_of_another_shape_forwards_nothing() {
    let get = || request(GET_OPERATION, Some(TENANT), TENANT);
    let list = || request(LIST_OPERATION, Some(TENANT), TENANT);
    let mut cases = Vec::new();
    let mut r = get();
    r.path_params = vec![dispatch::PathParam {
        name: "namespace_id".into(),
        value: "ns_x".into(),
    }];
    cases.push((r, 400));
    let mut r = list();
    r.body = b"{}".to_vec();
    cases.push((r, 400));
    let mut r = get();
    r.if_match = Some(1);
    cases.push((r, 400));
    let mut r = get();
    r.target_chain.truncate(1);
    cases.push((r, 400));
    let mut r = list();
    r.target_chain.push(sref(ScopeKind::Namespace, NS));
    cases.push((r, 400));
    let mut r = get();
    r.target_chain[1].kind = ScopeKind::Bucket as i32;
    cases.push((r, 400));
    let mut r = list();
    r.principal_state_generation = 0;
    cases.push((r, 400));
    let mut r = list();
    r.query = vec![dispatch::PathParam {
        name: "page_size".into(),
        value: "1".into(),
    }];
    cases.push((r, 422));
    for (i, (req, status)) in cases.iter().enumerate() {
        let fwd = ok(r#"{"namespaces":[]}"#);
        let r = read(req, &fwd);
        assert_eq!(r.status, *status, "case {i}");
        assert!(fwd.sent.borrow().is_empty(), "case {i}: nothing forwarded");
    }
    for op in [LIST_OPERATION, GET_OPERATION] {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: None,
        };
        let r = read(&request(op, Some(TENANT), TENANT), &fwd);
        assert_eq!(r.status, 503, "{op}");
    }
}

/// The agent's and storage's names are CP-023's: the registry's operations and storage's inner operations.
#[test]
fn s419_t1d_the_operation_names_are_the_registrys() {
    for (op, path) in [
        (LIST_OPERATION, "/v1/tenants/{tenant_id}/namespaces"),
        (GET_OPERATION, "/v1/namespaces/{namespace_id}"),
    ] {
        let row = nv_stx_mgmt_api::route::ROUTES
            .iter()
            .find(|r| r.operation.0 == op)
            .expect("a registry row");
        assert_eq!(row.path_template, path);
    }
    assert_eq!(INNER_LIST, "metadata.tenant_namespaces.list");
    assert_eq!(INNER_GET, "metadata.namespaces.get");
}

/// (S4.19 T1 slice 6) The read `op` by a caller homed in `home` (`None`: a system principal) on the
/// `[System(cluster)]` chain, naming `param` (the list's `tenant_id` or the get's `namespace_id`) as `value`.
fn system_request(
    op: &str,
    home: Option<[u8; 16]>,
    param: Option<(&str, &str)>,
) -> DispatchRequest {
    let mut r = request(op, home, TENANT);
    r.target_chain = vec![sref(ScopeKind::System, CLUSTER)];
    r.path_params = param
        .map(|(name, value)| {
            vec![dispatch::PathParam {
                name: name.into(),
                value: value.into(),
            }]
        })
        .unwrap_or_default();
    r
}

/// ALLOW (S4.19 T1 slice 6; SEAM-14 §3.22): a system caller's list (with `tenant_id`) and get (with `namespace_id`) on
/// the `[System]` chain are forwarded once as the inner system reads (the chain, fields 4 and 14 and the path
/// parameter as sent, no field 3), and CP-019's answers pass through as they are: the 200, the plain 404 of a missing
/// namespace (never concealed), the list's `MD_BOUND_EXCEEDED` and the 503 of no catalog.
#[test]
fn s419_t1f_a_system_callers_namespace_read_is_forwarded_as_the_system_read() {
    for (op, inner, param) in [
        (
            LIST_OPERATION,
            INNER_SYSTEM_LIST,
            (PARAM_TENANT_ID, "tn_any"),
        ),
        (
            GET_OPERATION,
            INNER_SYSTEM_GET,
            (PARAM_NAMESPACE_ID, "ns_any"),
        ),
    ] {
        let fwd = ok(r#"{"namespaces":[]}"#);
        let req = system_request(op, None, Some(param));
        let r = read(&req, &fwd);
        assert_eq!((r.status, r.etag_revision), (200, None), "{op}");
        assert_eq!(r.body, fwd.answer.as_ref().unwrap().body);
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, inner);
        assert_eq!(sent[0].target_chain, req.target_chain);
        assert_eq!(sent[0].principal, req.principal);
        assert_eq!(sent[0].path_params, req.path_params);
        assert_eq!(sent[0].principal_state_generation, 7);
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
        for code in [
            auz::AUZ_NOT_FOUND,
            nv_stx_errors::md::MD_BOUND_EXCEEDED,
            err::ERR_DEPENDENCY_UNAVAILABLE,
        ] {
            let refused = answering(dispatch::problem_response(code, &[0x41; 16]).unwrap());
            let r = read(&req, &refused);
            assert_eq!(
                shown(&r),
                shown(refused.answer.as_ref().unwrap()),
                "{op} {code}"
            );
        }
    }
}

/// DENY (S4.19 T1 slice 6): on the `[System]` chain a tenant principal (the tenant root included) is the system deny;
/// a list without `tenant_id` or with `namespace_id`, a get without `namespace_id` or with `tenant_id`, two
/// parameters, a body, an If-Match, field 14 of 0 and a chain naming another cluster than the session's authority are
/// malformed; a query is 422. Nothing is forwarded. PRESERVE: the tenant path is unchanged (a system principal on a
/// tenant chain is still the system deny, a tenant caller of another tenant the concealed 404: tested above).
#[test]
fn s419_t1f_a_system_namespace_read_of_another_caller_or_shape_forwards_nothing() {
    let deny = shown(&refuse(auz::AUZ_DENIED, &[0x41; 16]));
    let list_p = Some((PARAM_TENANT_ID, "tn_x"));
    let get_p = Some((PARAM_NAMESPACE_ID, "ns_x"));
    let mut cases: Vec<(DispatchRequest, u32)> = vec![
        (system_request(LIST_OPERATION, Some(TENANT), list_p), 403),
        (system_request(GET_OPERATION, Some(TENANT), get_p), 403),
        (system_request(LIST_OPERATION, None, None), 400),
        (system_request(GET_OPERATION, None, None), 400),
        (system_request(LIST_OPERATION, None, get_p), 400),
        (system_request(GET_OPERATION, None, list_p), 400),
    ];
    let mut r = system_request(GET_OPERATION, None, get_p);
    r.path_params.push(dispatch::PathParam {
        name: PARAM_TENANT_ID.into(),
        value: "tn_x".into(),
    });
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, list_p);
    r.body = b"{}".to_vec();
    cases.push((r, 400));
    let mut r = system_request(GET_OPERATION, None, get_p);
    r.if_match = Some(1);
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, list_p);
    r.principal_state_generation = 0;
    cases.push((r, 400));
    let mut r = system_request(GET_OPERATION, None, get_p);
    r.target_chain[0].id = vec![0x0d; 16];
    cases.push((r, 400));
    let mut r = system_request(LIST_OPERATION, None, list_p);
    r.query = vec![dispatch::PathParam {
        name: "page_size".into(),
        value: "1".into(),
    }];
    cases.push((r, 422));
    for (i, (req, status)) in cases.iter().enumerate() {
        let fwd = ok(r#"{"namespaces":[]}"#);
        let r = read(req, &fwd);
        assert_eq!(r.status, *status, "case {i}");
        if *status == 403 {
            assert_eq!(shown(&r), deny, "case {i}");
        }
        assert!(fwd.sent.borrow().is_empty(), "case {i}: nothing forwarded");
    }
    assert_eq!(INNER_SYSTEM_LIST, "metadata.system_tenant_namespaces.list");
    assert_eq!(INNER_SYSTEM_GET, "metadata.system_namespaces.get");
}
