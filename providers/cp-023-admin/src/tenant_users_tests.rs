//! S3.6 slice 2: CP-023's tenant user create. Security-relevant: each refusal beside its allowed case.
//!
//! - ALLOW: a system-home caller's create forwards exactly the inner create (the namespace's 16 bytes, the same chain
//!   and fields 4, 9 and 14) and passes storage's 201 through, its secret once; a replay's `null` secret with
//!   `already_delivered` passes through too.
//! - DENY, nothing forwarded: `initial_s3_credential` absent, `false` or `"true"` (400); a tenant-home caller, the
//!   tenant's root included; another chain; an unknown field or a malformed namespace ID.
//! - DENY: a 201 without the namespace's T1 audit reference, or with another namespace's, or outside the route's shape,
//!   and an ambiguous commit, are outcome unknown, never a success; storage's refusal passes through.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_mgmt_api::dispatch::ScopeRef;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const TENANT: [u8; 16] = [0x7a; 16];
const NS: [u8; 16] = [0x3c; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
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
fn created(replay: bool) -> Vec<u8> {
    let mut v = serde_json::json!({
        "user_id": PrincipalId::from_bytes([0x62; 16]).unwrap().to_text(),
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

fn body(flag: &str) -> String {
    let n = NamespaceId::from_bytes(NS).unwrap().to_text();
    format!(r#"{{"namespace_id":"{n}"{flag}}}"#)
}

#[test]
fn s36u_allow_a_system_caller_forwards_the_one_create_and_passes_the_201_through() {
    for replay in [false, true] {
        let f = Fwd::new(201, created(replay), t1(NS));
        let r = create(&request(&[], &body(r#","initial_s3_credential":true"#)), &f);
        assert_eq!(r.status, 201, "replay {replay}");
        assert_eq!(r.body, created(replay), "the body passes through unchanged");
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
        assert_eq!(inner.body, NS.to_vec());
        assert_eq!(inner.target_chain, request(&[], "").target_chain);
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
fn s36u_deny_initial_s3_credential_not_true_is_400_and_forwards_nothing() {
    for flag in [
        "",
        r#","initial_s3_credential":false"#,
        r#","initial_s3_credential":"true""#,
        r#","initial_s3_credential":1"#,
        r#","initial_s3_credential":null"#,
    ] {
        let f = Fwd::new(201, created(false), t1(NS));
        let r = create(&request(&[], &body(flag)), &f);
        assert_eq!(r.status, 400, "{flag}");
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{flag}");
        assert!(f.seen.borrow().is_empty(), "{flag}");
    }
}

#[test]
fn s36u_deny_a_tenant_home_caller_another_chain_or_a_body_outside_the_shape_forwards_nothing() {
    let ok = body(r#","initial_s3_credential":true"#);
    // a tenant-home caller: this tenant's (its root included) or another's
    for home in [TENANT, [0x7b; 16]] {
        let f = Fwd::new(201, created(false), t1(NS));
        let r = create(&request(&home, &ok), &f);
        assert_eq!(detail_code(&r), "AUZ_DENIED");
        assert!(f.seen.borrow().is_empty());
    }
    // another chain
    type Mutation = fn(&mut DispatchRequest);
    let chains: [Mutation; 4] = [
        |r| r.target_chain[0].kind = ScopeKind::System as i32,
        |r| r.target_chain[0].id = vec![0; 16],
        |r| {
            r.target_chain.push(ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            });
        },
        |r| r.idempotency = None,
    ];
    for m in chains {
        let f = Fwd::new(201, created(false), t1(NS));
        let mut req = request(&[], &ok);
        m(&mut req);
        assert_eq!(detail_code(&create(&req, &f)), "ERR_MALFORMED_MESSAGE");
        assert!(f.seen.borrow().is_empty());
    }
    // an unknown field, a malformed or absent namespace ID, not JSON
    let tenant = nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap();
    for b in [
        body(r#","initial_s3_credential":true,"display_name":"x""#),
        format!(r#"{{"namespace_id":"{tenant}","initial_s3_credential":true}}"#),
        r#"{"namespace_id":"ns_x","initial_s3_credential":true}"#.to_owned(),
        r#"{"initial_s3_credential":true}"#.to_owned(),
        "not json".to_owned(),
    ] {
        let f = Fwd::new(201, created(false), t1(NS));
        let r = create(&request(&[], &b), &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{b}");
        assert!(f.seen.borrow().is_empty(), "{b}");
    }
}

#[test]
fn s36u_deny_a_201_without_this_namespaces_t1_reference_or_off_shape_is_outcome_unknown() {
    let ok = body(r#","initial_s3_credential":true"#);
    let mut off_shape = serde_json::from_slice::<serde_json::Value>(&created(false)).unwrap();
    off_shape["secret_status"] = "already_delivered".into();
    let cases: [(Vec<u8>, Vec<u8>); 5] = [
        (created(false), Vec::new()),
        (created(false), t1([0x3d; 16])),
        (off_shape.to_string().into_bytes(), t1(NS)),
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
    // storage's refusal (a concealed namespace) passes through
    let concealed =
        dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).expect("renders");
    let f = Fwd {
        seen: RefCell::new(Vec::new()),
        answer: concealed.clone(),
    };
    assert_eq!(create(&request(&[], &ok), &f), concealed);
    // (pilot review M1) storage's 409 for the same key naming another namespace passes through as SEAM-20 renders it
    let reused =
        dispatch::problem_response(err::ERR_IDEMPOTENCY_KEY_REUSED, &RID).expect("renders");
    assert_eq!(reused.status, 409);
    let f = Fwd {
        seen: RefCell::new(Vec::new()),
        answer: reused.clone(),
    };
    assert_eq!(create(&request(&[], &ok), &f), reused);
}
