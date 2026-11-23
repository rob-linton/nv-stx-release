//! S4.3 slices (a)+(b): CP-023's key rewrap step. DENY, nothing forwarded: another tenant's principal and a system
//! principal (the production pre-check); a body with an unknown field, a `to_version` of 0, a body over the bound and a
//! malformed or missing `key_id`. DENY: a 200 without this namespace's T1 audit reference, or whose body answers
//! another key, is outcome unknown, never a success. ALLOW: the forwarded inner request carries exactly the fields the
//! contract names (the 24-byte body checked byte for byte), and a 200 with its T1 reference passes through unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_mgmt_api::dispatch::{PathParam, ScopeKind, ScopeRef};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const OTHER_TENANT: [u8; 16] = [0x62; 16];
const NS: [u8; 16] = [0x81; 16];
const KEY: [u8; 16] = [0x4b; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn key_text() -> String {
    KeyId::from_bytes(KEY).unwrap().to_text()
}

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: vec![0x0c; 16],
    }
}

/// The agent's dispatch of a step for `key` with `body`, by a local user homed in `home` (empty: a system principal).
fn request_as(home: &[u8], key: &str, body: &str) -> DispatchRequest {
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
        path_params: vec![PathParam {
            name: PARAM_KEY_ID.into(),
            value: key.into(),
        }],
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: if home.is_empty() {
                dispatch::PrincipalKind::ServiceAccount
            } else {
                dispatch::PrincipalKind::LocalUser
            } as i32,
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
        if_match: None,
        development_epoch: 0,
        principal_state_generation: 7,
        query: Vec::new(),
        kms_admin: None,
        lent_ids: Vec::new(),
    }
}

fn request(body: &str) -> DispatchRequest {
    request_as(&TENANT, &key_text(), body)
}

/// A T1 audit reference of this namespace.
fn t1() -> Vec<u8> {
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
                namespace_id: NS.to_vec(),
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

/// CP-019's rendered answer for `key`.
fn answer_json(key: &str) -> Vec<u8> {
    format!(
        r#"{{"key_id":"{key}","to_version":3,"rewrapped":5,"refused":{{"KEY_VERSION_DISABLED":1}},"outstanding":2,"complete":false}}"#
    )
    .into_bytes()
}

/// A stand-in CP-019: records the inner requests and answers `status`, `body` and `audit`.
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
    fn ok() -> Self {
        Self::new(200, answer_json(&key_text()), t1())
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
fn s43_rewrap_deny_another_tenants_or_a_system_principal_forwards_nothing() {
    for (who, home) in [
        ("another tenant's", OTHER_TENANT.to_vec()),
        ("a system", Vec::new()),
    ] {
        let f = Fwd::ok();
        let r = rewrap(&request_as(&home, &key_text(), r#"{"to_version":3}"#), &f);
        assert_eq!(detail_code(&r), "AUZ_DENIED", "{who} principal");
        assert!(f.seen.borrow().is_empty(), "{who}: nothing forwarded");
    }
    // PRESERVE: the same request by a principal of the namespace's tenant is forwarded
    let f = Fwd::ok();
    let r = rewrap(&request(r#"{"to_version":3}"#), &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(f.seen.borrow().len(), 1);
}

#[test]
fn s43_rewrap_deny_a_body_or_key_id_outside_the_shape_forwards_nothing() {
    let oversize = format!(r#"{{"to_version":3{}}}"#, " ".repeat(MAX_BODY_BYTES));
    let k = key_text();
    for (key, body) in [
        (k.as_str(), r#"{"to_version":3,"from_version":2}"#),
        (k.as_str(), r#"{"to_version":0}"#),
        (k.as_str(), r#"{"to_version":-1}"#),
        (k.as_str(), r#"{"to_version":"3"}"#),
        (k.as_str(), r#"{"to_version":18446744073709551616}"#),
        (k.as_str(), r#"{}"#),
        (k.as_str(), ""),
        (k.as_str(), oversize.as_str()),
        ("ky_nope", r#"{"to_version":3}"#),
        ("ns_01h00000000000000000000035", r#"{"to_version":3}"#),
        ("KY_00000000000000000000000001", r#"{"to_version":3}"#),
    ] {
        let f = Fwd::ok();
        let r = rewrap(&request_as(&TENANT, key, body), &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{key} {body}");
        assert!(
            f.seen.borrow().is_empty(),
            "{key} {body}: nothing forwarded"
        );
    }
    // no key_id parameter, or another parameter's name
    for params in [
        Vec::new(),
        vec![PathParam {
            name: "policy_id".into(),
            value: key_text(),
        }],
    ] {
        let f = Fwd::ok();
        let mut req = request(r#"{"to_version":3}"#);
        req.path_params = params;
        let r = rewrap(&req, &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID");
        assert!(f.seen.borrow().is_empty());
    }
}

#[test]
fn s43_rewrap_deny_a_malformed_dispatch_forwards_nothing() {
    let mut no_key = request(r#"{"to_version":3}"#);
    no_key.idempotency = None;
    let mut one_scope = request(r#"{"to_version":3}"#);
    one_scope.target_chain.pop();
    let mut no_generation = request(r#"{"to_version":3}"#);
    no_generation.principal_state_generation = 0;
    for req in [no_key, one_scope, no_generation] {
        let f = Fwd::ok();
        let r = rewrap(&req, &f);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
        assert!(f.seen.borrow().is_empty());
    }
}

#[test]
fn s43_rewrap_allow_the_inner_request_carries_exactly_the_key_and_version() {
    let f = Fwd::ok();
    let outer = request(r#"{"to_version":258}"#);
    let r = rewrap(&outer, &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    let mut want_body = KEY.to_vec();
    want_body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0x01, 0x02]);
    assert_eq!(inner.body.len(), INNER_BODY_BYTES);
    assert_eq!(inner.body, want_body);
    assert_eq!(
        *inner,
        DispatchRequest {
            request_id: RID.to_vec(),
            operation: INNER_OPERATION.to_owned(),
            target_chain: outer.target_chain.clone(),
            path_params: Vec::new(),
            body: want_body,
            deadline_unix_ms: outer.deadline_unix_ms,
            authority: None,
            principal: outer.principal.clone(),
            idempotency: outer.idempotency.clone(),
            if_match: None,
            development_epoch: 0,
            principal_state_generation: 7,
            query: Vec::new(),
            kms_admin: None,
            lent_ids: Vec::new(),
        }
    );
}

#[test]
fn s43_rewrap_allow_a_200_with_its_t1_ref_passes_through() {
    let f = Fwd::ok();
    let r = rewrap(&request(r#"{"to_version":3}"#), &f);
    assert_eq!(
        r,
        DispatchResponse {
            status: 200,
            body: answer_json(&key_text()),
            etag_revision: None,
            audit_ref: t1(),
        }
    );
}

#[test]
fn s43_rewrap_deny_a_200_without_the_t1_ref_or_for_another_key_is_outcome_unknown() {
    let other = KeyId::from_bytes([0x4c; 16]).unwrap().to_text();
    for (why, f) in [
        (
            "no audit reference",
            Fwd::new(200, answer_json(&key_text()), Vec::new()),
        ),
        (
            "another key's answer",
            Fwd::new(200, answer_json(&other), t1()),
        ),
        ("no answer object", Fwd::new(200, b"{}".to_vec(), t1())),
    ] {
        let r = rewrap(&request(r#"{"to_version":3}"#), &f);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN", "{why}");
        assert_eq!(f.seen.borrow().len(), 1, "{why}");
    }
}

/// An ambiguous commit and an unanswered forward are outcome unknown; a forward never sent is dependency unavailable;
/// CP-019's other problems pass through.
#[test]
fn s43_rewrap_unsent_unanswered_and_refused_forwards() {
    struct Fixed(fn() -> Forwarded);
    impl MetadataForward for Fixed {
        fn forward(&self, _: &DispatchRequest) -> Forwarded {
            (self.0)()
        }
    }
    let req = request(r#"{"to_version":3}"#);
    let r = rewrap(&req, &Fixed(|| Forwarded::NotSent));
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    let r = rewrap(&req, &Fixed(|| Forwarded::Unknown));
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    let concealed =
        dispatch::problem_response(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap();
    let f = Fwd::new(concealed.status, concealed.body.clone(), Vec::new());
    assert_eq!(rewrap(&req, &f), concealed);
}
