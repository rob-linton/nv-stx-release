//! S4.7 slice 5: CP-023's role-binding create and revoke. ALLOW: a valid create forwards exactly the inner create
//! (subject and built-in role only) and answers 201 with the public view; a revoke forwards the binding ID and answers
//! 200; a revoke of a revoked binding (no audit, nothing written) answers 200. DENY, nothing forwarded: the
//! authorization pre-check's refusal; a role outside the built-in namespace roles, an unknown field, a malformed ID.
//! DENY: a write answered without this namespace's T1 audit reference is outcome unknown, never a success.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_errors::ErrorCode;
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_types::principal::PrincipalContext;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const SUBJECT: [u8; 16] = [0x5b; 16];
const BINDING: [u8; 16] = [0xb1; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: vec![0x0c; 16],
    }
}

fn request(operation: &str, body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: operation.into(),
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
        path_params: Vec::new(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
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
        kms_admin: None,
        lent_ids: Vec::new(),
        query: Vec::new(),
    }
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

struct Authz(Result<(), ErrorCode>);
impl ProfileAuthorizer for Authz {
    fn may_update(&self, _: &PrincipalContext, t: &ProfileTarget) -> Result<(), ErrorCode> {
        assert_eq!((t.tenant, t.namespace), (TENANT, NS));
        self.0
    }
}

/// A stand-in CP-019: records the inner requests and answers `status`, the binding, `revision` and `audit`.
struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: DispatchResponse,
}
impl Fwd {
    fn new(status: u32, revision: u64, audit: Vec<u8>) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer: DispatchResponse {
                status,
                body: BINDING.to_vec(),
                etag_revision: Some(revision),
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

fn view(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn create_json(role: &str) -> String {
    let p = PrincipalId::from_bytes(SUBJECT).unwrap();
    format!(r#"{{"principal_id":"{p}","role":"{role}"}}"#)
}

#[test]
fn s47_5_allow_a_create_forwards_the_subject_and_role_and_answers_201() {
    let f = Fwd::new(201, 1, t1());
    let r = create(
        &request(CREATE_OPERATION, &create_json("namespace.key-admin")),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let v = view(&r);
    assert_eq!(
        v["role_binding_id"],
        RoleBindingId::from_bytes(BINDING).unwrap().to_string()
    );
    assert_eq!(
        (v["state"].as_str(), v["revision"].as_str()),
        (Some("active"), Some("1"))
    );
    assert_eq!(r.audit_ref, t1());
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    assert_eq!(inner.operation, INNER_CREATE);
    assert_eq!(
        (inner.request_id.as_slice(), inner.if_match),
        (RID.as_slice(), None)
    );
    let b: NamespaceRoleBinding = prost::Message::decode(inner.body.as_slice()).unwrap();
    assert_eq!(
        b,
        NamespaceRoleBinding {
            subject: Some(Subject::PrincipalId(SUBJECT.to_vec())),
            role_id: ROLE_NAMESPACE_KEY_ADMIN.to_vec(),
            ..NamespaceRoleBinding::default()
        }
    );
}

#[test]
fn s47_5_deny_refused_authorization_or_a_body_outside_the_shape_forwards_nothing() {
    let p = PrincipalId::from_bytes(SUBJECT).unwrap();
    for (authz, body, want) in [
        (
            Err(nv_stx_errors::auz::AUZ_DENIED),
            create_json("namespace.admin"),
            "AUZ_DENIED",
        ),
        (Ok(()), create_json("namespace.owner"), "MGT_FIELD_INVALID"),
        (
            Ok(()),
            format!(r#"{{"principal_id":"{p}","role":"namespace.admin","delegable":true}}"#),
            "MGT_FIELD_INVALID",
        ),
        (
            Ok(()),
            r#"{"principal_id":"pr_nope","role":"namespace.admin"}"#.to_owned(),
            "MGT_FIELD_INVALID",
        ),
    ] {
        let f = Fwd::new(201, 1, t1());
        let r = create(&request(CREATE_OPERATION, &body), &Authz(authz), &f);
        assert_eq!(detail_code(&r), want, "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}: nothing forwarded");
    }
}

#[test]
fn s47_5_allow_a_revoke_and_a_revoke_of_a_revoked_binding() {
    let b = RoleBindingId::from_bytes(BINDING).unwrap();
    let body = format!(r#"{{"role_binding_id":"{b}"}}"#);
    // a write: Revoked at revision 2, with its audit row
    let f = Fwd::new(200, 2, t1());
    let r = revoke(&request(REVOKE_OPERATION, &body), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200);
    assert_eq!(
        (view(&r)["state"].as_str(), view(&r)["revision"].as_str()),
        (Some("revoked"), Some("2"))
    );
    let inner = f.seen.borrow()[0].clone();
    assert_eq!(inner.operation, INNER_REVOKE);
    let sent: NamespaceRoleBinding = prost::Message::decode(inner.body.as_slice()).unwrap();
    assert_eq!(sent.binding_id, BINDING.to_vec());
    assert!(sent.subject.is_none() && sent.role_id.is_empty());
    // already revoked: nothing written, no audit reference, still 200 revoked
    let f = Fwd::new(200, 2, Vec::new());
    let r = revoke(&request(REVOKE_OPERATION, &body), &Authz(Ok(())), &f);
    assert_eq!(
        (r.status, view(&r)["state"].as_str()),
        (200, Some("revoked"))
    );
}

#[test]
fn s47_5_deny_a_create_without_its_audit_reference_is_outcome_unknown() {
    let f = Fwd::new(201, 1, Vec::new());
    let r = create(
        &request(CREATE_OPERATION, &create_json("namespace.admin")),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
}

/// The answer of one request through CP-023's real route ([`crate::provider::route`]: its production
/// [`crate::security_profile::TenantHomePrecheck`], no stand-in authorizer).
fn routed(req: &DispatchRequest, f: &Fwd) -> DispatchResponse {
    let raw = crate::provider::route(
        0,
        dispatch::METHOD_ROUTE,
        &prost::Message::encode_to_vec(req),
        f,
    )
    .unwrap();
    prost::Message::decode(raw.as_slice()).unwrap()
}

/// S2.19 slice 11 (XO ruling (a)): the cross-tenant case through CP-023's own dispatch. DENY, nothing forwarded: a
/// principal of another tenant (however valid its cluster session) naming this tenant's namespace, on the create
/// (`namespace.admin`) and on the revoke, is the concealed `AUZ_DENIED`; and so is a system principal. ALLOW: the
/// namespace's own tenant's principal grants and revokes `namespace.admin`, each forwarded once to CP-019 (which
/// decides the tenant root in its transaction).
#[test]
fn s219_slice11_deny_another_tenants_grant_and_revoke_allow_the_own_tenants() {
    let b = RoleBindingId::from_bytes(BINDING).unwrap();
    let revoke_json = format!(r#"{{"role_binding_id":"{b}"}}"#);
    let cases = [
        (
            CREATE_OPERATION,
            create_json("namespace.admin"),
            201,
            "active",
        ),
        (REVOKE_OPERATION, revoke_json, 200, "revoked"),
    ];
    for (op, body, status, state) in &cases {
        for (why, home, kind) in [
            (
                "another tenant's",
                vec![0x62; 16],
                dispatch::PrincipalKind::LocalUser,
            ),
            (
                "a system",
                Vec::new(),
                dispatch::PrincipalKind::ServiceAccount,
            ),
        ] {
            let mut req = request(op, body);
            let p = req.principal.as_mut().unwrap();
            p.home_tenant_id = home;
            p.kind = kind as i32;
            let f = Fwd::new(*status, 1, t1());
            let r = routed(&req, &f);
            assert_eq!(
                (r.status, detail_code(&r).as_str()),
                (403, "AUZ_DENIED"),
                "{op}: {why} principal"
            );
            assert!(
                f.seen.borrow().is_empty(),
                "{op}: {why} principal: nothing forwarded"
            );
        }
        // ALLOW: the namespace's own tenant's principal reaches CP-019 once
        let f = Fwd::new(*status, 1, t1());
        let r = routed(&request(op, body), &f);
        assert_eq!(
            r.status,
            *status,
            "{op}: {}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(view(&r)["state"].as_str(), Some(*state), "{op}");
        let seen = f.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("{op}: one forward")
        };
        assert_eq!(
            inner.operation,
            if *op == CREATE_OPERATION {
                INNER_CREATE
            } else {
                INNER_REVOKE
            }
        );
        if *op == CREATE_OPERATION {
            let sent: NamespaceRoleBinding = prost::Message::decode(inner.body.as_slice()).unwrap();
            assert_eq!(sent.role_id, ROLE_NAMESPACE_ADMIN.to_vec());
        }
    }
}
