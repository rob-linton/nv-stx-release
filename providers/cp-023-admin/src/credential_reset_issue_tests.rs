//! S4.10 P2 (b): CP-023's credential reset issue. Security-relevant: each refusal beside its allowed case.
//!
//! - ALLOW: a system-home caller's issue forwards exactly the inner issue (the user's 16 bytes, the lifetime, the login
//!   name; the same chain and fields 4, 9 and 14; no path parameter) and passes storage's 201 through, its token once;
//!   a replay's `null` token with `already_delivered` passes through too.
//! - DENY, nothing forwarded: a tenant-home caller (the tenant's root included); a missing or malformed `user_id`; a
//!   body field beside `login_name` and `ttl`, a body that is not JSON (400); an empty or over-long login name and a
//!   lifetime of 0 or over 24 h (422).
//! - DENY: a 201 without the System T2 audit reference, or outside the route's shape, is outcome unknown; an answer
//!   naming the token in a refusal is never produced here (storage's refusal passes through unchanged).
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
const USER: [u8; 16] = [0x62; 16];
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
        path_params: vec![PathParam {
            name: PARAM_USER_ID.into(),
            value: PrincipalId::from_bytes(USER).unwrap().to_text(),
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

/// The System stream's T2 audit reference at head seq 3.
fn t2() -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::System as i32,
                ..TelemetryScope::default()
            }),
            stream_kind: StreamKind::T2 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Head(HeadPosition { seq: 3 })),
    })
}

/// A token of the route's shape: the prefix, 64 locator and 43 secret characters.
fn token() -> String {
    format!("nvx1p_{}", "A".repeat(107))
}

/// Storage's 201 body: a fresh answer with its token, or a replay's.
fn issued(replay: bool) -> Vec<u8> {
    let mut v = serde_json::json!({
        "credential_id": CredentialId::from_bytes([0x72; 16]).unwrap().to_text(),
        "token": token(),
        "expires_at_ms": 1_800_003_600_000u64,
    });
    if replay {
        v = serde_json::json!({
            "credential_id": CredentialId::from_bytes([0x72; 16]).unwrap().to_text(),
            "token": null,
            "token_status": "already_delivered",
        });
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

#[test]
fn p2b_allow_a_system_caller_forwards_the_inner_issue_and_answers_201_once() {
    assert_eq!(token().len(), TOKEN_TEXT_LEN);
    for (body, ttl, login) in [
        (
            r#"{"login_name":"acme.root","ttl":600}"#,
            600u32,
            "acme.root",
        ),
        ("{}", DEFAULT_TTL_SECONDS, ""),
    ] {
        let f = Fwd::new(201, issued(false), t2());
        let r = create(&request(&[], body), &f);
        assert_eq!(r.status, 201);
        assert_eq!(r.body, issued(false));
        let seen = f.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("{}", seen.len())
        };
        assert_eq!(inner.operation, INNER);
        assert!(inner.path_params.is_empty());
        let mut want = USER.to_vec();
        want.extend_from_slice(&ttl.to_be_bytes());
        want.extend_from_slice(login.as_bytes());
        assert_eq!(inner.body, want);
        let outer = request(&[], body);
        assert_eq!(
            (&inner.target_chain, &inner.principal, &inner.idempotency),
            (&outer.target_chain, &outer.principal, &outer.idempotency)
        );
    }
    let f = Fwd::new(201, issued(true), t2());
    assert_eq!(create(&request(&[], "{}"), &f).status, 201);
}

#[test]
fn p2b_deny_a_tenant_home_caller_or_a_body_outside_the_shape_forwards_nothing() {
    let f = Fwd::new(201, issued(false), t2());
    // SEAM-14 INV-AUZ-17: a tenant-home caller, the tenant's root included
    let r = create(&request(&TENANT, "{}"), &f);
    assert_eq!((r.status, detail_code(&r).as_str()), (403, "AUZ_DENIED"));
    for (body, status, code) in [
        (
            r#"{"login_name":"a","extra":1}"#,
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        ("not json", 400, "ERR_MALFORMED_MESSAGE"),
        (r#"{"login_name":""}"#, 422, "MGT_FIELD_INVALID"),
        (
            &format!(r#"{{"login_name":"{}"}}"#, "a".repeat(65)),
            422,
            "MGT_FIELD_INVALID",
        ),
        (r#"{"ttl":0}"#, 422, "MGT_FIELD_INVALID"),
        (r#"{"ttl":86401}"#, 422, "MGT_FIELD_INVALID"),
    ] {
        let r = create(&request(&[], body), &f);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (status, code),
            "{body}"
        );
    }
    let mut no_user = request(&[], "{}");
    no_user.path_params.clear();
    let mut bad_user = request(&[], "{}");
    bad_user.path_params[0].value = "pr_not-a-user".into();
    for rq in [no_user, bad_user] {
        assert_eq!(create(&rq, &f).status, 400);
    }
    assert!(f.seen.borrow().is_empty(), "nothing forwarded");
}

#[test]
fn p2b_deny_a_201_without_the_system_t2_reference_or_off_shape_is_outcome_unknown() {
    let short = br#"{"credential_id":"cr_01h00000000000000000000000","token":"nvx1p_short","expires_at_ms":1}"#;
    for f in [
        Fwd::new(201, issued(false), Vec::new()),
        Fwd::new(201, short.to_vec(), t2()),
        Fwd::new(201, br#"{"token":null}"#.to_vec(), t2()),
    ] {
        let r = create(&request(&[], "{}"), &f);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
        // SEAM-14 INV-AUZ-42: the token storage answered is never in the problem body
        assert!(!String::from_utf8_lossy(&r.body).contains("nvx1p_"));
    }
    // storage's own refusal passes through unchanged
    let refused = dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap();
    let f = Fwd::new(refused.status, refused.body.clone(), Vec::new());
    assert_eq!(create(&request(&[], "{}"), &f).body, refused.body);
}
