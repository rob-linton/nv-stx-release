//! S3.6 slice 1a: CP-023's tenant create. ALLOW: a system-home caller's create forwards exactly the inner create (the
//! name only) and answers 201 with `{tenant_id, name, root_principal_id}`; a replay's answer names no root. DENY, nothing
//! forwarded: a tenant-home caller (a tenant's root included); another chain; an unknown field, a client-chosen ID, a
//! name outside the SEAM-02 rule. DENY: a 201 without the System T2 audit reference, or naming another name, is outcome
//! unknown, never a success; CP-019's refusal (a taken name's 409 among them) passes through.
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
const TENANT: [u8; 16] = [0x61; 16];
const ROOT: [u8; 16] = [0x62; 16];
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
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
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

/// CP-019's answer body: the new tenant `name` with `root` (empty: a replay).
fn record(name: &str, root: &[u8]) -> Vec<u8> {
    prost::Message::encode_to_vec(&TenantRecord {
        tenant_id: TENANT.to_vec(),
        root_principal: root.to_vec(),
        state: 1,
        state_generation: 1,
        name: name.into(),
    })
}

/// A stand-in CP-019: records the inner requests and answers `answer`.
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
                etag_revision: Some(1),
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
fn s36_allow_a_system_caller_forwards_the_name_only_and_answers_201() {
    let f = Fwd::new(201, record("acme", &ROOT), t2());
    let r = create(&request(&[], r#"{"name":"acme"}"#), &f);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        v["tenant_id"],
        TenantId::from_bytes(TENANT).unwrap().to_string()
    );
    assert_eq!(v["name"], "acme");
    assert_eq!(
        v["root_principal_id"],
        PrincipalId::from_bytes(ROOT).unwrap().to_string()
    );
    assert!(v["tenant_id"].as_str().unwrap().starts_with("tn_"));
    assert!(v["root_principal_id"].as_str().unwrap().starts_with("pr_"));
    assert_eq!(r.audit_ref, t2());
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    assert_eq!(inner.operation, INNER);
    assert_eq!(inner.target_chain, request(&[], "").target_chain);
    assert_eq!((inner.if_match, inner.authority.is_none()), (None, true));
    let b: TenantRecord = prost::Message::decode(inner.body.as_slice()).unwrap();
    assert_eq!(
        b,
        TenantRecord {
            name: "acme".into(),
            ..TenantRecord::default()
        }
    );
    // a replay's answer: the tenant and its name, no root
    let f = Fwd::new(201, record("acme", &[]), t2());
    let r = create(&request(&[], r#"{"name":"acme"}"#), &f);
    assert_eq!(r.status, 201);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v.get("root_principal_id").is_none());
}

#[test]
fn s36_deny_a_tenant_home_caller_or_a_body_outside_the_shape_forwards_nothing() {
    for (home, body, want) in [
        (TENANT.to_vec(), r#"{"name":"acme"}"#, "AUZ_DENIED"),
        (Vec::new(), r#"{"name":"Acme"}"#, "MGT_FIELD_INVALID"),
        (Vec::new(), r#"{"name":""}"#, "MGT_FIELD_INVALID"),
        (Vec::new(), r#"{"name":"xn--acme"}"#, "MGT_FIELD_INVALID"),
        (Vec::new(), r#"{"name":"1234"}"#, "MGT_FIELD_INVALID"),
        (Vec::new(), r#"{}"#, "MGT_FIELD_INVALID"),
        (
            Vec::new(),
            r#"{"name":"acme","tenant_id":"tn_00000000000000000000000001"}"#,
            "MGT_FIELD_INVALID",
        ),
        (
            Vec::new(),
            r#"{"name":"acme","root_principal_id":"pr_00000000000000000000000001"}"#,
            "MGT_FIELD_INVALID",
        ),
    ] {
        let f = Fwd::new(201, record("acme", &ROOT), t2());
        let r = create(&request(&home, body), &f);
        assert_eq!(detail_code(&r), want, "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}");
    }
    // another chain is malformed, nothing forwarded
    let f = Fwd::new(201, record("acme", &ROOT), t2());
    let mut r = request(&[], r#"{"name":"acme"}"#);
    r.target_chain[0].kind = ScopeKind::Tenant as i32;
    assert_eq!(detail_code(&create(&r, &f)), "ERR_MALFORMED_MESSAGE");
    assert!(f.seen.borrow().is_empty());
}

#[test]
fn s36_deny_a_201_without_the_system_t2_reference_is_outcome_unknown() {
    for (body, audit) in [
        (record("acme", &ROOT), Vec::new()),
        (record("other", &ROOT), t2()),
        (Vec::new(), t2()),
    ] {
        let r = create(
            &request(&[], r#"{"name":"acme"}"#),
            &Fwd::new(201, body, audit),
        );
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    // CP-019's refusals pass through: a taken name is 409, a denied caller 403
    for (code, name, status) in [
        (
            nv_stx_errors::md::MD_TENANT_NAME_TAKEN,
            "MD_TENANT_NAME_TAKEN",
            409,
        ),
        (nv_stx_errors::auz::AUZ_DENIED, "AUZ_DENIED", 403),
    ] {
        let mut f = Fwd::new(409, Vec::new(), Vec::new());
        f.answer = dispatch::problem_response(code, &RID).unwrap();
        let r = create(&request(&[], r#"{"name":"acme"}"#), &f);
        assert_eq!(r.status, status);
        assert_eq!(detail_code(&r), name);
    }
}
