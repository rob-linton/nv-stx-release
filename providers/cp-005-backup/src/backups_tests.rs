//! S4.18 T2-1d-3b: CP-005's `namespaces.backups.create` and `.get` over a stand-in agent forward.
//! - ALLOW: the owner's create forwards one `metadata.backup.open` naming the policy, with the open dispatch's caller
//!   fields, and passes storage's 202 through with its audit reference; the get forwards one `metadata.backup.get`
//!   naming the checkpoint and passes the 200 through.
//! - DENY: a caller of another tenant gets the concealed 404 and nothing is forwarded (create and get); a body with an
//!   unknown member, a policy or checkpoint text of another kind, a missing key: refused, nothing forwarded. A 202
//!   without this namespace's T1 audit reference, or naming no checkpoint, is outcome unknown, never a 202.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const POLICY: [u8; 16] = [0xb1; 16];
const CK: [u8; 16] = [0xc1; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: [u8; 16]) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster()),
    }
}

fn chain() -> Vec<ScopeRef> {
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: NS.to_vec(),
        },
    ]
}

fn policy_text() -> String {
    BackupPolicyId::from_bytes(POLICY).unwrap().to_text()
}

fn ck_text() -> String {
    CheckpointId::from_bytes(CK).unwrap().to_text()
}

/// The create's dispatch as the agent sends it.
fn create_request(body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION_CREATE.into(),
        target_chain: chain(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(cluster()),
        principal: Some(principal(TENANT)),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

/// The get's dispatch as the agent sends it: field 6 names the checkpoint, no field 9.
fn get_request(checkpoint: &str) -> DispatchRequest {
    DispatchRequest {
        operation: OPERATION_GET.into(),
        body: Vec::new(),
        idempotency: None,
        path_params: vec![dispatch::PathParam {
            name: "checkpoint_id".into(),
            value: checkpoint.into(),
        }],
        ..create_request("")
    }
}

/// An encoded T1 `AuditRef` in namespace `(tenant, ns)`.
fn t1(tenant: [u8; 16], ns: [u8; 16]) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Namespace as i32,
                node_id: Vec::new(),
                tenant_id: tenant.to_vec(),
                namespace_id: ns.to_vec(),
            }),
            stream_kind: StreamKind::T1 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Outbox(OutboxPosition {
            partition: 0,
            commit_order: 9,
        })),
    })
}

fn opened_body() -> Vec<u8> {
    format!(
        r#"{{"checkpoint_id":"{}","seq":"1","kind":"full","barrier_ts":"77","state":"open"}}"#,
        ck_text()
    )
    .into_bytes()
}

/// A stand-in storage behind the agent: the inner requests it saw and its one answer.
/// A scripted answer of the agent's relay.
type Answer = Box<dyn Fn() -> Forwarded>;

struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: Answer,
}

impl Fwd {
    fn new(answer: impl Fn() -> Forwarded + 'static) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer: Box::new(answer),
        }
    }
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        (self.answer)()
    }
}

fn answered(status: u32, body: Vec<u8>, audit_ref: Vec<u8>) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status,
        body,
        etag_revision: None,
        audit_ref,
    })
}

fn code_of(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"]
        .as_str()
        .or_else(|| p["code"].as_str())
        .unwrap()
        .to_owned()
}

fn create_body() -> String {
    format!(r#"{{"policy_id":"{}"}}"#, policy_text())
}

/// ALLOW (owner): one `metadata.backup.open` naming the policy, with the open dispatch's request ID, chain and fields
/// 4, 9 and 14, no field 3; storage's 202 passes through with its audit reference.
#[test]
fn allow_the_create_forwards_the_open_and_passes_the_202_through() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    let req = create_request(&create_body());
    let r = create(&req, &f);
    assert_eq!(r.status, 202);
    assert_eq!(r.body, opened_body());
    assert_eq!(r.audit_ref, t1(TENANT, NS));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(inner.operation, dispatch::OPERATION_BACKUP_OPEN);
    assert_eq!(
        (&inner.request_id, &inner.target_chain, &inner.principal),
        (&req.request_id, &req.target_chain, &req.principal)
    );
    assert_eq!(inner.idempotency, req.idempotency);
    assert_eq!(inner.principal_state_generation, 7);
    assert!(inner.authority.is_none());
    let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
    assert_eq!(b, serde_json::json!({ "policy_id": policy_text() }));
}

/// DENY (tenancy): a principal of another tenant gets the concealed 404 on both routes, and nothing is forwarded.
#[test]
fn deny_a_foreign_tenant_is_concealed_and_nothing_is_forwarded() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    let mut c = create_request(&create_body());
    c.principal = Some(principal([0x62; 16]));
    let r = create(&c, &f);
    assert_eq!(r.status, 404);
    let mut g = get_request(&ck_text());
    g.principal = Some(principal([0x62; 16]));
    assert_eq!(get(&g, &f).status, 404);
    assert!(f.seen.borrow().is_empty());
}

/// DENY: storage's own refusals pass through unchanged (a non-owner's concealed 404, R6's planned namespace, a busy
/// policy), each with nothing opened here.
#[test]
fn deny_storages_refusals_pass_through() {
    for code in [
        err::ERR_CONCEALED_NOT_FOUND,
        err::ERR_FEATURE_PLANNED,
        err::ERR_REVISION_CONFLICT,
    ] {
        let f =
            Fwd::new(move || Forwarded::Answered(dispatch::problem_response(code, &RID).unwrap()));
        let r = create(&create_request(&create_body()), &f);
        let want = dispatch::problem_response(code, &RID).unwrap();
        assert_eq!((r.status, r.body), (want.status, want.body), "{code}");
    }
}

/// DENY: an unknown member, a policy text of another kind, a missing key or a malformed chain; nothing forwarded.
#[test]
fn deny_a_malformed_create_forwards_nothing() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    let extra = format!(r#"{{"policy_id":"{}","force_full":true}}"#, policy_text());
    assert_eq!(
        code_of(&create(&create_request(&extra), &f)),
        "MGT_FIELD_INVALID"
    );
    let other_kind = format!(r#"{{"policy_id":"{}"}}"#, ck_text());
    assert_eq!(create(&create_request(&other_kind), &f).status, 404);
    let mut keyless = create_request(&create_body());
    keyless.idempotency = None;
    assert_eq!(code_of(&create(&keyless, &f)), "ERR_MALFORMED_MESSAGE");
    let mut short = create_request(&create_body());
    short.target_chain.pop();
    assert_eq!(code_of(&create(&short, &f)), "ERR_MALFORMED_MESSAGE");
    assert!(f.seen.borrow().is_empty());
}

/// DENY (INV-MGT-12): a 202 without this namespace's T1 audit reference, or naming no checkpoint, is outcome unknown;
/// a forward with no answer is outcome unknown; one never sent is dependency unavailable.
#[test]
fn deny_a_202_without_its_audit_or_checkpoint_is_outcome_unknown() {
    let cases: [(Answer, &str); 4] = [
        (
            Box::new(|| answered(202, opened_body(), t1(TENANT, [0x82; 16]))),
            "ERR_OUTCOME_UNKNOWN",
        ),
        (
            Box::new(|| answered(202, br#"{"state":"open"}"#.to_vec(), t1(TENANT, NS))),
            "ERR_OUTCOME_UNKNOWN",
        ),
        (Box::new(|| Forwarded::Unknown), "ERR_OUTCOME_UNKNOWN"),
        (
            Box::new(|| Forwarded::NotSent),
            "ERR_DEPENDENCY_UNAVAILABLE",
        ),
    ];
    for (answer, want) in cases {
        let f = Fwd {
            seen: RefCell::new(Vec::new()),
            answer,
        };
        let r = create(&create_request(&create_body()), &f);
        assert_ne!(r.status, 202);
        assert_eq!(code_of(&r), want);
    }
}

/// ALLOW: the get forwards one `metadata.backup.get` naming the checkpoint, no field 9, and passes the 200 through.
/// DENY: a checkpoint text of another kind is the concealed 404 with nothing forwarded; a lost answer is a retryable
/// dependency failure, never a state.
#[test]
fn the_get_forwards_the_checkpoint_read() {
    let body = br#"{"state":"accepted"}"#.to_vec();
    let b2 = body.clone();
    let f = Fwd::new(move || answered(200, b2.clone(), Vec::new()));
    let r = get(&get_request(&ck_text()), &f);
    assert_eq!((r.status, r.body), (200, body));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(inner.operation, dispatch::OPERATION_BACKUP_GET);
    assert!(inner.idempotency.is_none());
    let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
    assert_eq!(b, serde_json::json!({ "checkpoint_id": ck_text() }));
    drop(seen);
    let none = Fwd::new(|| Forwarded::Unknown);
    assert_eq!(get(&get_request(&policy_text()), &none).status, 404);
    assert!(none.seen.borrow().is_empty());
    assert_eq!(
        code_of(&get(&get_request(&ck_text()), &none)),
        "ERR_DEPENDENCY_UNAVAILABLE"
    );
}

// S4.18 T5-2: the imports routes over the same stand-in forward and fixtures
#[path = "imports_tests.rs"]
mod imports;
