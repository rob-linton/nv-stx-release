//! S3.6 slice 4: CP-023's tenant user credential revoke. Security-relevant: each refusal beside its allowed case.
//!
//! - ALLOW: a system-home caller's revoke forwards exactly the inner revoke (the namespace's 16 bytes, the user's, then
//!   the credential's; the same chain and fields 4, 9 and 14; no path parameter) and passes storage's 200 through.
//! - DENY, nothing forwarded: a tenant-home caller, the tenant's root included; another chain; missing, renamed,
//!   reordered, repeated or malformed `user_id` / `credential_id`; a body field beside `namespace_id` (400, never
//!   ignored), a malformed namespace ID or a body that is not JSON.
//! - DENY: a 200 without the namespace's T1 audit reference, with another namespace's, or outside the route's shape,
//!   and an ambiguous commit, are outcome unknown, never a success; storage's refusals pass through (its System deny of
//!   an infrastructure administrator, a namespace administrator or the unbound system root included).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_mgmt_api::dispatch::{PathParam, ScopeRef};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const TENANT: [u8; 16] = [0x7a; 16];
const NS: [u8; 16] = [0x3c; 16];
const USER: [u8; 16] = [0x62; 16];
const CREDENTIAL: [u8; 16] = [0x72; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn params() -> Vec<PathParam> {
    vec![
        PathParam {
            name: PARAM_USER_ID.into(),
            value: PrincipalId::from_bytes(USER).unwrap().to_text(),
        },
        PathParam {
            name: PARAM_CREDENTIAL_ID.into(),
            value: CredentialId::from_bytes(CREDENTIAL).unwrap().to_text(),
        },
    ]
}

/// The dispatch the agent sends for a caller homed at `home` (empty: the system home).
fn request(home: &[u8], body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        }],
        path_params: params(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: home.to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(cluster()),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

/// A T1 audit reference of `namespace` in `TENANT`.
fn t1(namespace: [u8; 16]) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Namespace as i32,
                node_id: Vec::new(),
                tenant_id: TENANT.to_vec(),
                namespace_id: namespace.to_vec(),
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

/// Storage's 200 body.
fn revoked() -> Vec<u8> {
    serde_json::json!({
        "credential_id": CredentialId::from_bytes(CREDENTIAL).unwrap().to_text(),
        "access_key_id": "NXABCDEFGHIJKLMNOP27",
        "state": "revoked",
    })
    .to_string()
    .into_bytes()
}

/// A stand-in for storage: records the inner requests and answers `answer`.
struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: DispatchResponse,
}
impl Fwd {
    fn new(status: u32, body: Vec<u8>, audit: Vec<u8>) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer: DispatchResponse {
                status,
                body,
                etag_revision: None,
                audit_ref: audit,
            },
        }
    }
}
impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        Forwarded::Answered(self.answer.clone())
    }
}

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

fn body(extra: &str) -> String {
    let n = NamespaceId::from_bytes(NS).unwrap().to_text();
    format!(r#"{{"namespace_id":"{n}"{extra}}}"#)
}

#[test]
fn s36r_allow_a_system_caller_forwards_the_one_revoke_and_passes_the_200_through() {
    let f = Fwd::new(200, revoked(), t1(NS));
    let r = revoke(&request(&[], &body("")), &f);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, revoked(), "the body passes through unchanged");
    assert_eq!(r.audit_ref, t1(NS));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    assert_eq!(inner.operation, INNER);
    assert_eq!(
        inner.body,
        [NS, USER, CREDENTIAL].concat(),
        "namespace, user, then credential"
    );
    assert_eq!(inner.target_chain, request(&[], "").target_chain);
    assert!(inner.path_params.is_empty(), "the IDs travel in the body");
    assert_eq!(
        (&inner.request_id, &inner.principal, &inner.idempotency),
        (
            &RID.to_vec(),
            &request(&[], "").principal,
            &request(&[], "").idempotency
        )
    );
    assert_eq!(
        (inner.deadline_unix_ms, inner.principal_state_generation),
        (1_800_000_002_000, 7)
    );
    assert!(inner.authority.is_none(), "field 3 is the agent's");
}

#[test]
fn s36r_deny_a_body_field_beside_namespace_id_is_400_and_forwards_nothing() {
    for b in [
        body(r#","state":"revoked""#),
        body(r#","credential_id":"x""#),
        body(r#","user_id":"x""#),
        r#"{"namespace_id":null}"#.to_owned(),
        "{}".to_owned(),
        "not json".to_owned(),
        String::new(),
    ] {
        let f = Fwd::new(200, revoked(), t1(NS));
        let r = revoke(&request(&[], &b), &f);
        assert_eq!(r.status, 400, "{b}");
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{b}");
        assert!(f.seen.borrow().is_empty(), "{b}");
    }
    let tenant = nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap();
    for b in [
        format!(r#"{{"namespace_id":"{tenant}"}}"#),
        r#"{"namespace_id":"ns_x"}"#.to_owned(),
    ] {
        let f = Fwd::new(200, revoked(), t1(NS));
        let r = revoke(&request(&[], &b), &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{b}");
        assert!(f.seen.borrow().is_empty(), "{b}");
    }
}

/// DENY: a tenant-home caller (this tenant's, its root included, or another's) by the pre-check; another chain or a
/// malformed target, nothing forwarded. Storage's System deny (an infrastructure administrator, a namespace
/// administrator, the system-home root without a binding: system-home callers CP-023 forwards) passes through.
#[test]
fn s36r_deny_a_tenant_home_caller_another_chain_or_target_forwards_nothing() {
    let ok = body("");
    for home in [TENANT, [0x7b; 16]] {
        let f = Fwd::new(200, revoked(), t1(NS));
        let r = revoke(&request(&home, &ok), &f);
        assert_eq!(detail_code(&r), "AUZ_DENIED");
        assert!(f.seen.borrow().is_empty());
    }
    type Mutation = fn(&mut DispatchRequest);
    let cases: [Mutation; 11] = [
        |r| r.target_chain[0].kind = ScopeKind::System as i32,
        |r| r.target_chain[0].id = vec![0; 16],
        |r| {
            r.target_chain.push(ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            });
        },
        |r| r.idempotency = None,
        |r| r.path_params.clear(),
        |r| {
            r.path_params.pop();
        },
        |r| r.path_params.reverse(),
        |r| r.path_params[1].name = "access_key_id".into(),
        |r| {
            let again = r.path_params[1].clone();
            r.path_params.push(again);
        },
        |r| r.path_params[1].value = "cr_x".into(),
        |r| r.path_params[1].value = PrincipalId::from_bytes(USER).unwrap().to_text(),
    ];
    for (i, m) in cases.into_iter().enumerate() {
        let f = Fwd::new(200, revoked(), t1(NS));
        let mut req = request(&[], &ok);
        m(&mut req);
        assert_eq!(
            detail_code(&revoke(&req, &f)),
            "ERR_MALFORMED_MESSAGE",
            "case {i}"
        );
        assert!(f.seen.borrow().is_empty(), "case {i}");
    }
    // storage's System deny of a system-home caller without the grant passes through unchanged
    let denied = dispatch::problem_response(auz::AUZ_DENIED, &RID).expect("renders");
    let f = Fwd {
        seen: RefCell::new(Vec::new()),
        answer: denied.clone(),
    };
    assert_eq!(revoke(&request(&[], &ok), &f), denied);
}

#[test]
fn s36r_deny_a_200_without_this_namespaces_t1_reference_or_off_shape_is_outcome_unknown() {
    let ok = body("");
    let mut active = serde_json::from_slice::<serde_json::Value>(&revoked()).unwrap();
    active["state"] = "active".into();
    let mut with_secret = serde_json::from_slice::<serde_json::Value>(&revoked()).unwrap();
    with_secret["secret"] = serde_json::Value::Null;
    let mut no_state = serde_json::from_slice::<serde_json::Value>(&revoked()).unwrap();
    no_state.as_object_mut().unwrap().remove("state");
    let cases: [(Vec<u8>, Vec<u8>); 7] = [
        (revoked(), Vec::new()),
        (revoked(), t1([0x3d; 16])),
        (active.to_string().into_bytes(), t1(NS)),
        (with_secret.to_string().into_bytes(), t1(NS)),
        (no_state.to_string().into_bytes(), t1(NS)),
        (b"{}".to_vec(), t1(NS)),
        (Vec::new(), t1(NS)),
    ];
    for (b, audit) in cases {
        let f = Fwd::new(200, b, audit);
        let r = revoke(&request(&[], &ok), &f);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    let ambiguous = dispatch::problem_response_reconciled(
        nv_stx_errors::md::MD_AMBIGUOUS_COMMIT,
        &RID,
        Some(nv_stx_errors::map::problem::ProblemReconcile {
            kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
            id: "ci_01h00000000000000000000077".to_owned(),
        }),
    )
    .expect("renders");
    let f = Fwd {
        seen: RefCell::new(Vec::new()),
        answer: ambiguous,
    };
    assert_eq!(
        detail_code(&revoke(&request(&[], &ok), &f)),
        "ERR_OUTCOME_UNKNOWN"
    );
    for code in [
        err::ERR_CONCEALED_NOT_FOUND,
        err::ERR_IDEMPOTENCY_KEY_REUSED,
    ] {
        let refused = dispatch::problem_response(code, &RID).expect("renders");
        let f = Fwd {
            seen: RefCell::new(Vec::new()),
            answer: refused.clone(),
        };
        assert_eq!(revoke(&request(&[], &ok), &f), refused);
    }
}
