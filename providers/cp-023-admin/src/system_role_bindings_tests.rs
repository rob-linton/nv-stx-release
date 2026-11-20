//! S4.2-C: CP-023's System super-admin grant. ALLOW: a system-home caller's grant forwards exactly the inner create
//! (subject, `system.super-admin`, System scope, the expiry when given) and answers 201 with the public view. DENY,
//! nothing forwarded: a tenant-home caller (the tenant's root included); another chain; a role other than
//! `system.super-admin`, an unknown field, a malformed ID or expiry. DENY: a 201 without the System T2 audit reference,
//! or an ambiguous commit, is outcome unknown, never a success; CP-019's refusal passes through.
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
const SUBJECT: [u8; 16] = [0x5b; 16];
const BINDING: [u8; 16] = [0xb1; 16];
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

/// A stand-in CP-019: records the inner requests and answers `answer`.
struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: DispatchResponse,
}
impl Fwd {
    fn new(status: u32, audit: Vec<u8>) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer: DispatchResponse {
                status,
                body: BINDING.to_vec(),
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

fn grant_json(extra: &str) -> String {
    let p = PrincipalId::from_bytes(SUBJECT).unwrap();
    format!(r#"{{"principal_id":"{p}","role":"system.super-admin"{extra}}}"#)
}

#[test]
fn s42c_allow_a_system_caller_forwards_the_one_binding_and_answers_201() {
    let f = Fwd::new(201, t2());
    let r = create(
        &request(
            &[],
            &grant_json(r#","not_after":"2030-01-01T00:00:00.000Z""#),
        ),
        &f,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        v["role_binding_id"],
        RoleBindingId::from_bytes(BINDING).unwrap().to_string()
    );
    assert_eq!(
        (v["state"].as_str(), v["revision"].as_str()),
        (Some("active"), Some("1"))
    );
    assert_eq!(r.audit_ref, t2());
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    assert_eq!(inner.operation, INNER);
    assert_eq!(inner.target_chain, request(&[], "").target_chain);
    assert_eq!((inner.if_match, inner.authority.is_none()), (None, true));
    let b: RoleBinding = prost::Message::decode(inner.body.as_slice()).unwrap();
    assert_eq!(
        b,
        RoleBinding {
            subject: Some(Subject::PrincipalId(SUBJECT.to_vec())),
            role_id: ROLE_SYSTEM_SUPER_ADMIN.to_vec(),
            scope: Some(BindingScope {
                kind: BindingScopeKind::System as i32,
                ..BindingScope::default()
            }),
            not_after_ns: Some(1_893_456_000_000 * 1_000_000),
            ..RoleBinding::default()
        }
    );
    // without an expiry: none is sent
    let f = Fwd::new(201, t2());
    assert_eq!(create(&request(&[], &grant_json("")), &f).status, 201);
    let b: RoleBinding = prost::Message::decode(f.seen.borrow()[0].body.as_slice()).unwrap();
    assert_eq!(b.not_after_ns, None);
}

/// S5.8 slice 3 ALLOW: the route forwards `system.infrastructure-admin` as that role's ID, the System scope and nothing
/// else; DENY (paired in the shape test below): a system role outside the two grantable ones forwards nothing.
#[test]
fn s58_allow_the_infrastructure_admin_role_is_forwarded_with_its_own_id() {
    let p = PrincipalId::from_bytes(SUBJECT).unwrap();
    let f = Fwd::new(201, t2());
    let body = format!(r#"{{"principal_id":"{p}","role":"system.infrastructure-admin"}}"#);
    assert_eq!(create(&request(&[], &body), &f).status, 201);
    let seen = f.seen.borrow();
    let b: RoleBinding = prost::Message::decode(seen[0].body.as_slice()).unwrap();
    assert_eq!(b.role_id, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN.to_vec());
    assert_eq!(b.scope.unwrap().kind, BindingScopeKind::System as i32);
    drop(seen);
    for role in ["system.kms-admin", "system.root", "tenant.admin"] {
        let f = Fwd::new(201, t2());
        let body = format!(r#"{{"principal_id":"{p}","role":"{role}"}}"#);
        assert_eq!(
            detail_code(&create(&request(&[], &body), &f)),
            "MGT_FIELD_INVALID"
        );
        assert!(f.seen.borrow().is_empty());
    }
}

#[test]
fn s42c_deny_a_tenant_home_caller_or_a_body_outside_the_shape_forwards_nothing() {
    let p = PrincipalId::from_bytes(SUBJECT).unwrap();
    for (home, body, want) in [
        (vec![0x61; 16], grant_json(""), "AUZ_DENIED"),
        (
            Vec::new(),
            format!(r#"{{"principal_id":"{p}","role":"namespace.admin"}}"#),
            "MGT_FIELD_INVALID",
        ),
        (
            Vec::new(),
            grant_json(r#","delegable":true"#),
            "MGT_FIELD_INVALID",
        ),
        (
            Vec::new(),
            grant_json(r#","scope":"tenant""#),
            "MGT_FIELD_INVALID",
        ),
        (
            Vec::new(),
            grant_json(r#","not_after":"2030-01-01T00:00:00Z""#),
            "MGT_FIELD_INVALID",
        ),
        (
            Vec::new(),
            r#"{"principal_id":"pr_nope","role":"system.super-admin"}"#.to_owned(),
            "MGT_FIELD_INVALID",
        ),
    ] {
        let f = Fwd::new(201, t2());
        let r = create(&request(&home, &body), &f);
        assert_eq!(detail_code(&r), want, "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}");
    }
    // another chain is malformed, nothing forwarded
    let f = Fwd::new(201, t2());
    let mut r = request(&[], &grant_json(""));
    r.target_chain[0].kind = ScopeKind::Tenant as i32;
    assert_eq!(detail_code(&create(&r, &f)), "ERR_MALFORMED_MESSAGE");
    assert!(f.seen.borrow().is_empty());
}

#[test]
fn s42c_deny_a_201_without_the_system_t2_reference_is_outcome_unknown() {
    // no reference, or a tenant's T2 reference
    let tenant_t2 = {
        use nv_stx_telemetry::audit::proto::{
            AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
            audit_ref::Position,
        };
        prost::Message::encode_to_vec(&AuditRef {
            stream: Some(AuditStreamRef {
                scope: Some(TelemetryScope {
                    kind: Tel::Tenant as i32,
                    tenant_id: vec![0x61; 16],
                    ..TelemetryScope::default()
                }),
                stream_kind: StreamKind::T2 as i32,
                partition: vec![0, 0],
            }),
            event_id: vec![0xae; 16],
            position: Some(Position::Head(HeadPosition { seq: 3 })),
        })
    };
    for audit in [Vec::new(), tenant_t2] {
        let r = create(&request(&[], &grant_json("")), &Fwd::new(201, audit));
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    // CP-019's refusal passes through
    let mut f = Fwd::new(409, Vec::new());
    f.answer = dispatch::problem_response(nv_stx_errors::auz::AUZ_POLICY_CHANGED, &RID).unwrap();
    let r = create(&request(&[], &grant_json("")), &f);
    assert_eq!(detail_code(&r), "AUZ_POLICY_CHANGED");
}
