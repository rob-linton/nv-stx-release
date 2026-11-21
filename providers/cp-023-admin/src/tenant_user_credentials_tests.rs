//! S3.6 slice 3: CP-023's tenant user credential add. Security-relevant: each refusal beside its allowed case.
//!
//! - ALLOW: a system-home caller's add forwards exactly the inner add (the namespace's 16 bytes, then the user's; the
//!   same chain and fields 4, 9 and 14; no path parameter) and passes storage's 201 through, its secret once; a
//!   replay's `null` secret with `already_delivered` passes through too.
//! - DENY, nothing forwarded: a tenant-home caller, the tenant's root included; another chain; a missing, renamed,
//!   repeated or malformed `user_id`; a body field beside `namespace_id` (nv-stx7's ruling Q1: 400, never ignored), a
//!   malformed namespace ID or a body that is not JSON.
//! - DENY: a 201 without the namespace's T1 audit reference, or with another namespace's, or outside the route's shape,
//!   and an ambiguous commit, are outcome unknown, never a success; storage's refusal passes through.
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
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn user_param(value: String) -> PathParam {
    PathParam {
        name: PARAM_USER_ID.into(),
        value,
    }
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
        path_params: vec![user_param(PrincipalId::from_bytes(USER).unwrap().to_text())],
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

/// Storage's 201 body: a fresh answer with its secret, or a replay's.
fn added(replay: bool) -> Vec<u8> {
    let mut v = serde_json::json!({
        "credential_id": CredentialId::from_bytes([0x72; 16]).unwrap().to_text(),
        "access_key_id": "NXABCDEFGHIJKLMNOP27",
        "secret": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
    });
    if replay {
        v["secret"] = serde_json::Value::Null;
        v["secret_status"] = "already_delivered".into();
    }
    v.to_string().into_bytes()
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
fn s36c_allow_a_system_caller_forwards_the_one_add_and_passes_the_201_through() {
    for replay in [false, true] {
        let f = Fwd::new(201, added(replay), t1(NS));
        let r = create(&request(&[], &body("")), &f);
        assert_eq!(r.status, 201, "replay {replay}");
        assert_eq!(r.body, added(replay), "the body passes through unchanged");
        assert_eq!(r.audit_ref, t1(NS));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["secret"].is_null(), replay);
        assert_eq!(
            v.get("secret_status").and_then(serde_json::Value::as_str),
            replay.then_some("already_delivered")
        );
        let seen = f.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("one forward")
        };
        assert_eq!(inner.operation, INNER);
        assert_eq!(inner.body, [NS, USER].concat(), "namespace, then user");
        assert_eq!(inner.target_chain, request(&[], "").target_chain);
        assert!(inner.path_params.is_empty(), "the user travels in the body");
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
}

#[test]
fn s36c_deny_a_body_field_beside_namespace_id_is_400_and_forwards_nothing() {
    // nv-stx7's Q1: any field beside `namespace_id`, a missing one or a body that is not that object is 400
    for b in [
        body(r#","display_name":"x""#),
        body(r#","initial_s3_credential":true"#),
        body(r#","expires_at":"2027-01-01T00:00:00Z""#),
        body(r#","user_id":"x""#),
        r#"{"namespace_id":null}"#.to_owned(),
        "{}".to_owned(),
        "not json".to_owned(),
        String::new(),
    ] {
        let f = Fwd::new(201, added(false), t1(NS));
        let r = create(&request(&[], &b), &f);
        assert_eq!(r.status, 400, "{b}");
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{b}");
        assert!(f.seen.borrow().is_empty(), "{b}");
    }
    // a namespace ID not in its text form is the field's, as the users create answers it
    let tenant = nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap();
    for b in [
        format!(r#"{{"namespace_id":"{tenant}"}}"#),
        r#"{"namespace_id":"ns_x"}"#.to_owned(),
    ] {
        let f = Fwd::new(201, added(false), t1(NS));
        let r = create(&request(&[], &b), &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{b}");
        assert!(f.seen.borrow().is_empty(), "{b}");
    }
}

#[test]
fn s36c_deny_a_tenant_home_caller_another_chain_or_user_forwards_nothing() {
    let ok = body("");
    // a tenant-home caller: this tenant's (its root included) or another's
    for home in [TENANT, [0x7b; 16]] {
        let f = Fwd::new(201, added(false), t1(NS));
        let r = create(&request(&home, &ok), &f);
        assert_eq!(detail_code(&r), "AUZ_DENIED");
        assert!(f.seen.borrow().is_empty());
    }
    // another chain, a missing field 9, or a user that is not the one canonical `user_id`
    type Mutation = fn(&mut DispatchRequest);
    let cases: [Mutation; 9] = [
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
        |r| r.path_params[0].name = "principal_id".into(),
        |r| {
            let again = r.path_params[0].clone();
            r.path_params.push(again);
        },
        |r| r.path_params[0].value = "pr_x".into(),
        |r| r.path_params[0].value = NamespaceId::from_bytes(NS).unwrap().to_text(),
    ];
    for (i, m) in cases.into_iter().enumerate() {
        let f = Fwd::new(201, added(false), t1(NS));
        let mut req = request(&[], &ok);
        m(&mut req);
        assert_eq!(
            detail_code(&create(&req, &f)),
            "ERR_MALFORMED_MESSAGE",
            "case {i}"
        );
        assert!(f.seen.borrow().is_empty(), "case {i}");
    }
}

#[test]
fn s36c_deny_a_201_without_this_namespaces_t1_reference_or_off_shape_is_outcome_unknown() {
    let ok = body("");
    let mut fresh_with_status = serde_json::from_slice::<serde_json::Value>(&added(false)).unwrap();
    fresh_with_status["secret_status"] = "already_delivered".into();
    let mut with_user = serde_json::from_slice::<serde_json::Value>(&added(false)).unwrap();
    with_user["user_id"] = PrincipalId::from_bytes(USER).unwrap().to_text().into();
    let mut short_secret = serde_json::from_slice::<serde_json::Value>(&added(false)).unwrap();
    short_secret["secret"] = "QUFB".into();
    let cases: [(Vec<u8>, Vec<u8>); 7] = [
        (added(false), Vec::new()),
        (added(false), t1([0x3d; 16])),
        (fresh_with_status.to_string().into_bytes(), t1(NS)),
        (with_user.to_string().into_bytes(), t1(NS)),
        (short_secret.to_string().into_bytes(), t1(NS)),
        (b"{}".to_vec(), t1(NS)),
        (Vec::new(), t1(NS)),
    ];
    for (b, audit) in cases {
        let f = Fwd::new(201, b, audit);
        let r = create(&request(&[], &ok), &f);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
        assert!(
            !String::from_utf8_lossy(&r.body).contains("QUFBQU"),
            "the secret never reaches a problem"
        );
    }
    // an ambiguous commit is outcome unknown, reconciled by the key fingerprint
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
        detail_code(&create(&request(&[], &ok), &f)),
        "ERR_OUTCOME_UNKNOWN"
    );
    // storage's refusals pass through: a concealed user or namespace, a reused key, a sealer not held
    for code in [
        err::ERR_CONCEALED_NOT_FOUND,
        err::ERR_IDEMPOTENCY_KEY_REUSED,
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
    ] {
        let refused = dispatch::problem_response(code, &RID).expect("renders");
        let f = Fwd {
            seen: RefCell::new(Vec::new()),
            answer: refused.clone(),
        };
        assert_eq!(create(&request(&[], &ok), &f), refused);
    }
}
