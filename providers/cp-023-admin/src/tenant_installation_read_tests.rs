//! S3.6 task 1: CP-023's installation get and list. ALLOW: the home tenant's caller is forwarded once, as the inner
//! read with the canonical ID, and CP-019's 200 is answered as it is. DENY (SEAM-14 owner nv-stx7's condition 1): a
//! caller of another tenant and a system principal, for the get and for the list, get exactly the answer an unknown
//! installation gets (status and body), with nothing forwarded; a malformed installation ID is that same answer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use super::*;

const TENANT: [u8; 16] = [0x61; 16];
const OTHER: [u8; 16] = [0x62; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const INSTALL: [u8; 16] = [0x42; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn install_text() -> String {
    nv_stx_types::id::InstallationId::from_bytes(INSTALL)
        .unwrap()
        .to_text()
}

/// The read `op` by a caller homed in `home` (`None`: a system principal) on `tenant`'s route; the get names `id`.
fn request(
    op: &str,
    home: Option<[u8; 16]>,
    tenant: [u8; 16],
    id: Option<&str>,
) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x41; 16],
        operation: op.into(),
        target_chain: vec![dispatch::ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: tenant.to_vec(),
        }],
        path_params: id
            .map(|v| dispatch::PathParam {
                name: PARAM_INSTALLATION_ID.into(),
                value: v.into(),
            })
            .into_iter()
            .collect(),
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

fn get(home: Option<[u8; 16]>, tenant: [u8; 16]) -> DispatchRequest {
    request(GET_OPERATION, home, tenant, Some(&install_text()))
}

fn list(home: Option<[u8; 16]>, tenant: [u8; 16]) -> DispatchRequest {
    request(LIST_OPERATION, home, tenant, None)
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

/// CP-019's answer to the home root asking for an installation it does not hold: the concealed not-found as storage
/// renders it (`dispatch::problem_response`, the one renderer).
fn missing() -> Fwd {
    answering(dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &[0x41; 16]).unwrap())
}

fn shown(r: &DispatchResponse) -> (u32, Vec<u8>) {
    (r.status, r.body.clone())
}

/// ALLOW (tenancy): the home tenant's caller is forwarded once for the get (the inner get, the ID canonical, fields 4
/// and 14 as sent, no field 3) and for the list (no path parameter), and CP-019's 200 and ETag pass through as they are.
#[test]
fn s36_the_home_callers_read_is_forwarded_and_its_200_passes_through() {
    let fwd = ok(r#"{"installation_id":"x","generation":"1"}"#, Some(1));
    let r = read(&get(Some(TENANT), TENANT), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(1)));
    assert_eq!(r.body, fwd.answer.body);
    let sent = fwd.sent.borrow();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].operation, INNER_GET);
    assert_eq!(sent[0].path_params.len(), 1);
    assert_eq!(sent[0].path_params[0].name, PARAM_INSTALLATION_ID);
    assert_eq!(sent[0].path_params[0].value, install_text());
    assert_eq!(sent[0].principal, get(Some(TENANT), TENANT).principal);
    assert_eq!(sent[0].principal_state_generation, 7);
    assert!(sent[0].authority.is_none() && sent[0].if_match.is_none() && sent[0].body.is_empty());
    let fwd = ok(r#"{"installations":[]}"#, None);
    let r = read(&list(Some(TENANT), TENANT), &fwd);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, br#"{"installations":[]}"#);
    let sent = fwd.sent.borrow();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].operation, INNER_LIST);
    assert!(sent[0].path_params.is_empty());
}

/// DENY (tenancy; nv-stx7's conditions 1 and 4): another tenant's caller (B on A's path) and a system principal, on
/// the get and on the list, get the concealed not-found with nothing forwarded, and that answer equals, status and
/// body, what the home caller gets for an installation that does not exist; never a 200 with an empty list.
#[test]
fn s36_another_tenants_or_a_system_caller_is_concealed_like_a_missing_id() {
    let want = shown(&read(&get(Some(TENANT), TENANT), &missing()));
    assert_eq!(want.0, 404);
    for home in [Some(OTHER), None] {
        for req in [get(home, TENANT), list(home, TENANT)] {
            let fwd = ok(r#"{"installations":[]}"#, None);
            let r = read(&req, &fwd);
            assert_eq!(shown(&r), want, "{home:?} {}", req.operation);
            assert!(fwd.sent.borrow().is_empty(), "nothing forwarded");
        }
    }
}

/// DENY (nv-stx6's tenancy condition): a malformed installation ID (not an ID, another kind's text, the right ID in
/// upper case) is the same concealed answer, nothing forwarded; any query is 422; a list with a path parameter is
/// malformed.
#[test]
fn s36_a_malformed_installation_id_is_the_same_concealed_answer() {
    let want = shown(&read(&get(Some(TENANT), TENANT), &missing()));
    let tenant_text = nv_stx_types::id::TenantId::from_bytes(INSTALL)
        .unwrap()
        .to_text();
    for bad in [
        "in_zzzz".to_owned(),
        tenant_text,
        install_text().to_uppercase(),
    ] {
        let fwd = ok("{}", Some(1));
        let r = read(
            &request(GET_OPERATION, Some(TENANT), TENANT, Some(&bad)),
            &fwd,
        );
        assert_eq!(shown(&r), want, "{bad}");
        assert!(fwd.sent.borrow().is_empty());
    }
    let fwd = ok("{}", None);
    let mut q = list(Some(TENANT), TENANT);
    q.query = vec![dispatch::PathParam {
        name: "page_size".into(),
        value: "1".into(),
    }];
    assert_eq!(read(&q, &fwd).status, 422);
    let p = request(LIST_OPERATION, Some(TENANT), TENANT, Some(&install_text()));
    assert_eq!(read(&p, &fwd).status, 400);
    assert!(fwd.sent.borrow().is_empty());
}
