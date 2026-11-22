//! S4.18 T5-1: CP-005's `namespaces.backups.export` and `.exports.get` over a stand-in agent forward.
//! - ALLOW: the owner's export forwards one `metadata.backup.export` naming the checkpoint, with the open dispatch's
//!   caller fields, and passes storage's 202 through with its audit reference; the get forwards one
//!   `metadata.backup.export_get` naming the checkpoint and the export and passes the 200 through.
//! - DENY: a caller of another tenant gets the concealed 404 and nothing is forwarded (export and get); a path ID of
//!   another kind is the concealed 404, a missing one or a body is malformed, nothing forwarded; storage's concealed
//!   refusal passes through; a 202 without this namespace's T1 audit reference, or naming no export, is outcome
//!   unknown, never a 202.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const CK: [u8; 16] = [0xc1; 16];
const XP: [u8; 16] = [0x84; 16];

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

fn ck_text() -> String {
    CheckpointId::from_bytes(CK).unwrap().to_text()
}

fn xp_text() -> String {
    ExportId::from_bytes(XP).unwrap().to_text()
}

fn param(name: &str, value: &str) -> dispatch::PathParam {
    dispatch::PathParam {
        name: name.into(),
        value: value.into(),
    }
}

/// The export's dispatch as the agent sends it: field 6 names the checkpoint, no body.
fn export_request(checkpoint: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION_EXPORT.into(),
        target_chain: chain(),
        body: Vec::new(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(cluster()),
        principal: Some(principal(TENANT)),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 7,
        path_params: vec![param("checkpoint_id", checkpoint)],
        ..DispatchRequest::default()
    }
}

/// The get's dispatch: field 6 names the checkpoint and the export, no field 9.
fn get_request(checkpoint: &str, export: &str) -> DispatchRequest {
    DispatchRequest {
        operation: OPERATION_GET.into(),
        idempotency: None,
        path_params: vec![
            param("checkpoint_id", checkpoint),
            param("export_id", export),
        ],
        ..export_request(checkpoint)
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
        r#"{{"export_id":"{}","checkpoint_id":"{}","state":"open","snapshot_ts":"77"}}"#,
        xp_text(),
        ck_text()
    )
    .into_bytes()
}

/// A scripted answer of the agent's relay.
type Answer = Box<dyn Fn() -> Forwarded>;

/// A stand-in storage behind the agent: the inner requests it saw and its one answer.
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

fn concealed() -> Forwarded {
    Forwarded::Answered(
        dispatch::problem_response(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap(),
    )
}

/// ALLOW (owner): one `metadata.backup.export` naming the checkpoint, with the open dispatch's request ID, chain and
/// fields 4, 9 and 14, no field 3; storage's 202 passes through with its audit reference.
#[test]
fn allow_the_export_forwards_the_open_and_passes_the_202_through() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    let r = export(&export_request(&ck_text()), &f);
    assert_eq!(r.status, 202);
    assert_eq!(r.body, opened_body());
    assert_eq!(r.audit_ref, t1(TENANT, NS));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{} forwards", seen.len())
    };
    assert_eq!(inner.operation, dispatch::OPERATION_BACKUP_EXPORT);
    assert_eq!(inner.request_id, RID.to_vec());
    assert_eq!(inner.target_chain, chain());
    assert_eq!(inner.principal, Some(principal(TENANT)));
    assert!(inner.authority.is_none());
    assert_eq!(
        inner
            .idempotency
            .as_ref()
            .map(|i| i.key_fingerprint.clone()),
        Some(FP.to_vec())
    );
    assert_eq!(inner.principal_state_generation, 7);
    let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
    assert_eq!(b, serde_json::json!({ "checkpoint_id": ck_text() }));
}

/// DENY: a caller homed in another tenant is the concealed 404 (rendered as a plain `not_found`, no detail code) and
/// nothing is forwarded, for both routes.
#[test]
fn deny_a_foreign_tenant_is_concealed_and_nothing_is_forwarded() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    let mut e = export_request(&ck_text());
    e.principal = Some(principal([0x62; 16]));
    let r = export(&e, &f);
    assert_eq!(r.status, 404);
    assert_eq!(code_of(&r), "not_found");
    let mut g = get_request(&ck_text(), &xp_text());
    g.principal = Some(principal([0x62; 16]));
    assert_eq!(get(&g, &f).status, 404);
    assert!(f.seen.borrow().is_empty());
}

/// DENY: storage's concealed refusal (a non-owner, a foreign or unknown checkpoint) passes through as the 404, the
/// same answer for both routes.
#[test]
fn deny_storages_concealed_refusal_passes_through() {
    let f = Fwd::new(concealed);
    let r = export(&export_request(&ck_text()), &f);
    assert_eq!((r.status, code_of(&r).as_str()), (404, "not_found"));
    let r = get(&get_request(&ck_text(), &xp_text()), &f);
    assert_eq!((r.status, code_of(&r).as_str()), (404, "not_found"));
    assert_eq!(f.seen.borrow().len(), 2);
}

/// DENY: a path ID of another kind is concealed, a missing one or a body is malformed, a missing key is malformed;
/// nothing is forwarded.
#[test]
fn deny_a_malformed_export_or_get_forwards_nothing() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    // a checkpoint text of another kind (an export ID)
    assert_eq!(export(&export_request(&xp_text()), &f).status, 404);
    let mut no_param = export_request(&ck_text());
    no_param.path_params.clear();
    assert_eq!(code_of(&export(&no_param, &f)), "ERR_MALFORMED_MESSAGE");
    let mut body = export_request(&ck_text());
    body.body = br#"{"x":1}"#.to_vec();
    assert_eq!(code_of(&export(&body, &f)), "ERR_MALFORMED_MESSAGE");
    let mut no_key = export_request(&ck_text());
    no_key.idempotency = None;
    assert_eq!(code_of(&export(&no_key, &f)), "ERR_MALFORMED_MESSAGE");
    // the get: an export text of another kind, a checkpoint text of another kind, a missing export
    assert_eq!(get(&get_request(&ck_text(), &ck_text()), &f).status, 404);
    assert_eq!(get(&get_request(&xp_text(), &xp_text()), &f).status, 404);
    let mut g = get_request(&ck_text(), &xp_text());
    g.path_params.truncate(1);
    assert_eq!(code_of(&get(&g, &f)), "ERR_MALFORMED_MESSAGE");
    assert!(f.seen.borrow().is_empty());
}

/// DENY: a 202 without this namespace's T1 audit reference, or naming no export, and a forward with no answer, are
/// outcome unknown; a forward never sent is a dependency failure; never a 202.
#[test]
fn deny_a_202_without_its_audit_or_export_is_outcome_unknown() {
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
        let r = export(&export_request(&ck_text()), &f);
        assert_ne!(r.status, 202);
        assert_eq!(code_of(&r), want);
    }
}

/// ALLOW: the get forwards one `metadata.backup.export_get` naming the checkpoint and the export, no field 9, and
/// passes the 200 through; a lost answer is a retryable dependency failure, never a state.
#[test]
fn allow_the_get_forwards_the_export_read() {
    let body = br#"{"state":"completed"}"#.to_vec();
    let b2 = body.clone();
    let f = Fwd::new(move || answered(200, b2.clone(), Vec::new()));
    let r = get(&get_request(&ck_text(), &xp_text()), &f);
    assert_eq!((r.status, r.body), (200, body));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(inner.operation, dispatch::OPERATION_BACKUP_EXPORT_GET);
    assert!(inner.idempotency.is_none());
    let b: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
    assert_eq!(
        b,
        serde_json::json!({ "checkpoint_id": ck_text(), "export_id": xp_text() })
    );
    drop(seen);
    let none = Fwd::new(|| Forwarded::Unknown);
    assert_eq!(
        code_of(&get(&get_request(&ck_text(), &xp_text()), &none)),
        "ERR_DEPENDENCY_UNAVAILABLE"
    );
}

/// The route table sends both operations here (and the backups' own still to theirs).
#[test]
fn the_route_table_serves_both_export_operations() {
    let f = Fwd::new(|| answered(202, opened_body(), t1(TENANT, NS)));
    let body = prost::Message::encode_to_vec(&export_request(&ck_text()));
    let out = crate::route::route(0, dispatch::METHOD_ROUTE, &body, &f).unwrap();
    assert_eq!(dispatch::decode_response(&out).unwrap().status, 202);
    let g = Fwd::new(|| answered(200, b"{}".to_vec(), Vec::new()));
    let body = prost::Message::encode_to_vec(&get_request(&ck_text(), &xp_text()));
    let out = crate::route::route(0, dispatch::METHOD_ROUTE, &body, &g).unwrap();
    assert_eq!(dispatch::decode_response(&out).unwrap().status, 200);
    assert_eq!(
        g.seen.borrow()[0].operation,
        dispatch::OPERATION_BACKUP_EXPORT_GET
    );
}
