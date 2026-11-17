//! S4.18 B5: CP-005's `namespaces.backup_policies.get` over a fake agent forward.
//! ALLOW: the owner's get answers 200 with exactly `policy_id`, `dest_id`, `repository_id` and `destination` {`kind`,
//! `bucket`, `prefix`}, after exactly one `metadata.backup_policy.get` carrying the open dispatch's caller.
//! DENY: storage's concealed 404 passes through unchanged; a forward that did not complete is dependency unavailable;
//! storage answering an extra member (a credential, an endpoint) or an ID out of form is refused, never passed through;
//! another tenant's principal and a `policy_id` that is no `BackupPolicyId` are concealed before anything is sent; host
//! defects are malformed before anything is sent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_errors::ErrorCode;
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const PSG: u64 = 7;
const POLICY: [u8; 16] = [0xb1; 16];
const REPO: [u8; 16] = [0xb2; 16];
const DEST: &str = "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5";

fn authority(kind: dispatch::AuthorityKind) -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: kind as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: [u8; 16], kind: dispatch::AuthorityKind) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(authority(kind)),
    }
}

fn policy_text() -> String {
    BackupPolicyId::from_bytes(POLICY).unwrap().to_text()
}

fn repo_text() -> String {
    RepositoryId::from_bytes(REPO).unwrap().to_text()
}

/// The get's dispatch as the agent sends it: fields 3, 4, 14 and 6, no body, no field 9.
fn request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: TENANT.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            },
        ],
        path_params: vec![dispatch::PathParam {
            name: "policy_id".into(),
            value: policy_text(),
        }],
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(authority(dispatch::AuthorityKind::Cluster)),
        principal: Some(principal(TENANT, dispatch::AuthorityKind::Cluster)),
        principal_state_generation: PSG,
        ..DispatchRequest::default()
    }
}

fn ok(body: String) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: body.into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// Storage's answer as `policy_get.rs` builds it.
fn stored() -> DispatchResponse {
    ok(format!(
        r#"{{"dest_id":"{DEST}","repository_id":"{}","destination":{{"kind":"development_loopback","bucket":"bak","prefix":"site-a"}}}}"#,
        repo_text()
    ))
}

fn problem(code: ErrorCode) -> DispatchResponse {
    dispatch::problem_response(code, &RID).unwrap()
}

/// The agent and storage as CP-005 sees them: the policy read answers `answer`; every forward is recorded.
struct Fake {
    answer: Forwarded,
    gets: RefCell<Vec<DispatchRequest>>,
    reads: RefCell<usize>,
}

impl Fake {
    fn new(answer: Forwarded) -> Self {
        Self {
            answer,
            gets: RefCell::new(Vec::new()),
            reads: RefCell::new(0),
        }
    }
    fn sent(&self) -> usize {
        self.gets.borrow().len() + *self.reads.borrow()
    }
}

impl MetadataForward for Fake {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.gets.borrow_mut().push(inner.clone());
        match &self.answer {
            Forwarded::Answered(r) => Forwarded::Answered(r.clone()),
            Forwarded::NotSent => Forwarded::NotSent,
            Forwarded::Unknown => Forwarded::Unknown,
        }
    }
    fn repository_get(&self, _inner: &DispatchRequest) -> Forwarded {
        *self.reads.borrow_mut() += 1;
        Forwarded::NotSent
    }
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn detail(r: &DispatchResponse) -> String {
    json(r)["detail_code"].as_str().unwrap_or("").to_owned()
}

fn keys(v: &serde_json::Value) -> Vec<&str> {
    let mut k: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    k.sort_unstable();
    k
}

/// ALLOW: the owner's get answers 200 with exactly the public members (spelled out here, never read back from the
/// handler), the path's policy ID and storage's values; nothing is written (no ETag, no audit reference). Exactly one
/// `metadata.backup_policy.get` was sent, naming only the path's policy, with the open dispatch's request ID, chain,
/// deadline and fields 4 and 14, and no field 3 or 9; no repository read.
#[test]
fn allow_the_owner_gets_exactly_the_public_fields() {
    let fake = Fake::new(Forwarded::Answered(stored()));
    let req = request();
    let r = get(&req, &fake);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, None);
    assert!(r.audit_ref.is_empty());
    let v = json(&r);
    assert_eq!(
        keys(&v),
        ["dest_id", "destination", "policy_id", "repository_id"]
    );
    assert_eq!(keys(&v["destination"]), ["bucket", "kind", "prefix"]);
    assert_eq!(v["policy_id"], policy_text().as_str());
    assert_eq!(v["dest_id"], DEST);
    assert_eq!(v["repository_id"], repo_text().as_str());
    assert_eq!(v["destination"]["kind"], "development_loopback");
    assert_eq!(v["destination"]["bucket"], "bak");
    assert_eq!(v["destination"]["prefix"], "site-a");
    let gets = fake.gets.borrow();
    let [inner] = gets.as_slice() else {
        panic!("{} forwards", gets.len())
    };
    assert_eq!(inner.operation, dispatch::OPERATION_BACKUP_POLICY_GET);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&inner.body).unwrap(),
        serde_json::json!({ "policy_id": policy_text() })
    );
    assert_eq!(inner.request_id, req.request_id);
    assert_eq!(inner.target_chain, req.target_chain);
    assert_eq!(inner.deadline_unix_ms, req.deadline_unix_ms);
    assert_eq!(inner.principal, req.principal);
    assert_eq!(inner.principal_state_generation, PSG);
    assert_eq!(inner.authority, None);
    assert_eq!(inner.idempotency, None);
    assert_eq!(*fake.reads.borrow(), 0);
}

/// DENY, concealed: storage's 404 (a missing policy, another namespace's or a non-owner's, one answer) passes through
/// byte for byte; so does any other storage refusal. Another tenant's principal and a `policy_id` that is no
/// `BackupPolicyId` get the same concealed bytes before anything is sent.
#[test]
fn deny_storages_refusals_pass_through_and_foreign_callers_are_concealed() {
    let concealed = problem(err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(concealed.status, 404);
    let fake = Fake::new(Forwarded::Answered(concealed.clone()));
    assert_eq!(get(&request(), &fake), concealed);
    assert_eq!(fake.gets.borrow().len(), 1);
    let quorum = problem(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE);
    let fake = Fake::new(Forwarded::Answered(quorum.clone()));
    assert_eq!(get(&request(), &fake), quorum);
    let mut foreign = request();
    foreign.principal = Some(principal([0x62; 16], dispatch::AuthorityKind::Cluster));
    let fake = Fake::new(Forwarded::Answered(stored()));
    assert_eq!(get(&foreign, &fake), concealed);
    assert_eq!(fake.sent(), 0);
    let mut bad_id = request();
    bad_id.path_params[0].value = "bp_NOPE".into();
    let fake = Fake::new(Forwarded::Answered(stored()));
    assert_eq!(get(&bad_id, &fake), concealed);
    assert_eq!(fake.sent(), 0);
}

/// DENY: a policy read that was not sent, or whose answer never came, is `ERR_DEPENDENCY_UNAVAILABLE` (503), never a
/// not-found or an empty answer.
#[test]
fn deny_a_read_that_did_not_complete_is_dependency_unavailable() {
    for f in [Forwarded::NotSent, Forwarded::Unknown] {
        let why = format!("{f:?}");
        let fake = Fake::new(f);
        let a = get(&request(), &fake);
        assert_eq!(
            (a.status, detail(&a).as_str()),
            (503, "ERR_DEPENDENCY_UNAVAILABLE"),
            "{why}"
        );
        assert_eq!(fake.gets.borrow().len(), 1, "{why}");
    }
}

/// DENY (SEAM-24 INV-BAK-10): storage answering a member beyond the public ones (a `credential` at the top or an
/// `endpoint` in the destination), a missing member, or an ID out of form is `ERR_INTERNAL`; the extra member's name
/// and value appear nowhere in the answer.
#[test]
fn deny_an_unexpected_storage_member_is_refused_never_passed_through() {
    let repo = repo_text();
    let base = format!(
        r#""dest_id":"{DEST}","repository_id":"{repo}","destination":{{"kind":"development_loopback","bucket":"bak","prefix":"site-a""#
    );
    for (why, body) in [
        (
            "credential",
            format!(
                r#"{{{base}}},"credential":{{"scope":1,"ref_id":"5ec7e75ec7e75ec7e75ec7e75ec7e75e","version":2}}}}"#
            ),
        ),
        (
            "endpoint",
            format!(
                r#"{{"dest_id":"{DEST}","repository_id":"{repo}","destination":{{"kind":"development_loopback","bucket":"bak","prefix":"site-a","endpoint":"https://5ec7e7.example"}}}}"#
            ),
        ),
        (
            "missing destination",
            format!(r#"{{"dest_id":"{DEST}","repository_id":"{repo}"}}"#),
        ),
        (
            "dest_id out of form",
            format!(
                r#"{{"dest_id":"D5","repository_id":"{repo}","destination":{{"kind":"development_loopback","bucket":"bak","prefix":"site-a"}}}}"#
            ),
        ),
        (
            "repository_id out of form",
            format!(
                r#"{{"dest_id":"{DEST}","repository_id":"{}","destination":{{"kind":"development_loopback","bucket":"bak","prefix":"site-a"}}}}"#,
                policy_text()
            ),
        ),
    ] {
        let fake = Fake::new(Forwarded::Answered(ok(body)));
        let a = get(&request(), &fake);
        assert_eq!(
            (a.status, detail(&a).as_str()),
            (500, "ERR_INTERNAL"),
            "{why}"
        );
        let text = String::from_utf8(a.body).unwrap();
        for never in ["credential", "5ec7e7", "endpoint", "ref_id"] {
            assert!(!text.contains(never), "{why}: {never} in {text}");
        }
    }
}

/// DENY before anything is sent (host defects, `ERR_MALFORMED_MESSAGE`): a dispatch claiming node authority, no field
/// 14, no `policy_id`, a chain that is not `[tenant, namespace]`.
#[test]
fn deny_host_defects_before_anything_is_sent() {
    let mut node = request();
    node.authority = Some(authority(dispatch::AuthorityKind::Node));
    node.principal = Some(principal(TENANT, dispatch::AuthorityKind::Node));
    let mut no_generation = request();
    no_generation.principal_state_generation = 0;
    let mut no_policy = request();
    no_policy.path_params.clear();
    let mut chain = request();
    chain.target_chain.truncate(1);
    for (why, r) in [
        ("node authority", node),
        ("field 14", no_generation),
        ("policy_id", no_policy),
        ("chain", chain),
    ] {
        let fake = Fake::new(Forwarded::Answered(stored()));
        let a = get(&r, &fake);
        assert_eq!(detail(&a), "ERR_MALFORMED_MESSAGE", "{why}");
        assert_eq!(fake.sent(), 0, "{why}");
    }
}

/// The session routes the get operation to this handler (`route`), and the verify still to its own.
#[test]
fn the_route_serves_the_get_operation() {
    let fake = Fake::new(Forwarded::Answered(stored()));
    let out = crate::route::route(
        0,
        dispatch::METHOD_ROUTE,
        &prost::Message::encode_to_vec(&request()),
        &fake,
    )
    .unwrap();
    let r = dispatch::decode_response(&out).unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(json(&r)["policy_id"], policy_text().as_str());
    assert_eq!(fake.gets.borrow().len(), 1);
}
