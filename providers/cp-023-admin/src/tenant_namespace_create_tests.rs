//! S3.6 slice 1b: CP-023's tenant namespace create. ALLOW: a system-home caller's create forwards exactly the inner
//! create (the name only, on the path's tenant chain) and answers 201 with `{namespace_id, tenant_id, name}`. DENY,
//! nothing forwarded: a tenant-home caller (its own tenant or another); another chain; a body naming a tenant (equal to
//! the path's or not), a client-chosen ID, an unknown field, a name outside the SEAM-02 rule. DENY: a 201 without the
//! System T2 audit reference, naming another tenant or no valid namespace, is outcome unknown, never a success;
//! CP-019's refusals (an unknown tenant's concealed 404, a taken name's 409) pass through.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_metadata::records::namespace_create::NAMESPACE_OWNERSHIP_ACTIVE;
use nv_stx_mgmt_api::dispatch::ScopeRef;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const TENANT: [u8; 16] = [0x61; 16];
const OTHER_TENANT: [u8; 16] = [0x63; 16];
const NAMESPACE: [u8; 16] = [0x52; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

/// The canonical text of the tenant `bytes`.
fn tenant_text(bytes: [u8; 16]) -> String {
    TenantId::from_bytes(bytes).unwrap().to_string()
}

/// The dispatch the agent sends on the path's tenant `TENANT` for a caller homed at `home` (empty: the system home).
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

/// CP-019's answer body: the new namespace `namespace` owned by `tenant`.
fn ownership(namespace: &[u8], tenant: &[u8]) -> Vec<u8> {
    prost::Message::encode_to_vec(&NamespaceOwnership {
        namespace_id: namespace.to_vec(),
        tenant_id: tenant.to_vec(),
        created_unix_ms: 1_800_000_000_000,
        state: NAMESPACE_OWNERSHIP_ACTIVE,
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
    /// CP-019's 201 for the namespace `NAMESPACE` of `TENANT`, with the T2 reference.
    fn created() -> Self {
        Self::new(201, ownership(&NAMESPACE, &TENANT), t2())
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
fn s36b_allow_a_system_caller_forwards_the_name_only_and_answers_201() {
    let f = Fwd::created();
    let r = create(&request(&[], r#"{"name":"photos"}"#), &f);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "namespace_id": NamespaceId::from_bytes(NAMESPACE).unwrap().to_string(),
            "tenant_id": tenant_text(TENANT),
            "name": "photos",
        })
    );
    assert!(v["namespace_id"].as_str().unwrap().starts_with("ns_"));
    assert!(v["tenant_id"].as_str().unwrap().starts_with("tn_"));
    assert_eq!((r.etag_revision, r.audit_ref), (Some(1), t2()));
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    assert_eq!(inner.operation, INNER);
    // the path's tenant, as the agent built the chain; fields 4, 9 and 14 copied
    assert_eq!(inner.target_chain, request(&[], "").target_chain);
    let outer = request(&[], "");
    assert_eq!(
        (
            &inner.principal,
            &inner.idempotency,
            inner.principal_state_generation,
            inner.deadline_unix_ms,
            &inner.request_id
        ),
        (
            &outer.principal,
            &outer.idempotency,
            outer.principal_state_generation,
            outer.deadline_unix_ms,
            &outer.request_id
        )
    );
    assert_eq!((inner.if_match, inner.authority.is_none()), (None, true));
    let b: NamespaceCreateRequest = prost::Message::decode(inner.body.as_slice()).unwrap();
    assert_eq!(
        b,
        NamespaceCreateRequest {
            name: "photos".into()
        }
    );
}

#[test]
fn s36b_deny_a_tenant_home_caller_forwards_nothing() {
    // SEAM-14 INV-AUZ-17: a tenant-home principal, homed in the path's tenant or another, is refused by the pre-check
    for home in [TENANT, OTHER_TENANT] {
        let f = Fwd::created();
        let r = create(&request(&home, r#"{"name":"photos"}"#), &f);
        assert_eq!(detail_code(&r), "AUZ_DENIED");
        assert_eq!(r.status, 403);
        assert!(f.seen.borrow().is_empty());
    }
}

#[test]
fn s36b_deny_a_body_naming_a_tenant_or_outside_the_shape_forwards_nothing() {
    let same = tenant_text(TENANT);
    let other = tenant_text(OTHER_TENANT);
    let ns = NamespaceId::from_bytes(NAMESPACE).unwrap().to_string();
    let bodies = [
        // SEAM-14 INV-AUZ-15: the tenant comes from the path only, whether the body's equals it or not
        format!(r#"{{"name":"photos","tenant_id":"{same}"}}"#),
        format!(r#"{{"name":"photos","tenant_id":"{other}"}}"#),
        format!(r#"{{"name":"photos","tenant":"{same}"}}"#),
        format!(r#"{{"name":"photos","tenant":"{other}"}}"#),
        // SEAM-02 INV-DM-03: no client-chosen namespace ID
        format!(r#"{{"name":"photos","namespace_id":"{ns}"}}"#),
        r#"{"name":"photos","extra":1}"#.to_owned(),
        r#"{}"#.to_owned(),
        r#"[]"#.to_owned(),
        r#"not json"#.to_owned(),
        r#"{"name":7}"#.to_owned(),
    ];
    for body in &bodies {
        let f = Fwd::created();
        let r = create(&request(&[], body), &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}");
    }
}

#[test]
fn s36b_deny_a_bad_name_forwards_nothing() {
    // SEAM-02 INV-DM-04: the TenantName rule, never folded
    for body in [
        r#"{"name":"Photos"}"#,
        r#"{"name":""}"#,
        r#"{"name":"-photos"}"#,
        r#"{"name":"photos-"}"#,
        r#"{"name":"pho_tos"}"#,
        r#"{"name":"pho.tos"}"#,
        r#"{"name":"xn--photos"}"#,
        r#"{"name":"1234"}"#,
    ] {
        let f = Fwd::created();
        let r = create(&request(&[], body), &f);
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}");
    }
    // PRESERVE: a 63-byte name at the rule's edge is forwarded
    let edge = "a".repeat(63);
    let f = Fwd::created();
    let r = create(&request(&[], &format!(r#"{{"name":"{edge}"}}"#)), &f);
    assert_eq!(f.seen.borrow().len(), 1);
    assert_eq!(r.status, 201);
}

#[test]
fn s36b_deny_another_chain_or_missing_caller_fields_is_malformed_with_nothing_forwarded() {
    let mut bad = Vec::new();
    // the System chain (the tenant create's), a namespace chain, two scopes, none, a zero or short tenant
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.target_chain[0].kind = ScopeKind::System as i32;
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.target_chain[0].kind = ScopeKind::Namespace as i32;
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.target_chain.push(ScopeRef {
        kind: ScopeKind::Namespace as i32,
        id: NAMESPACE.to_vec(),
    });
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.target_chain.clear();
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.target_chain[0].id = vec![0; 16];
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.target_chain[0].id = vec![0x61; 15];
    bad.push(r);
    // the agent's fields: no authority, no principal, no key, no state generation
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.authority = None;
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.principal = None;
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.idempotency = None;
    bad.push(r);
    let mut r = request(&[], r#"{"name":"photos"}"#);
    r.principal_state_generation = 0;
    bad.push(r);
    for (i, r) in bad.iter().enumerate() {
        let f = Fwd::created();
        assert_eq!(detail_code(&create(r, &f)), "ERR_MALFORMED_MESSAGE", "{i}");
        assert!(f.seen.borrow().is_empty(), "{i}");
    }
}

#[test]
fn s36b_deny_a_201_without_the_system_t2_reference_or_off_the_tenant_is_outcome_unknown() {
    for (body, audit) in [
        // no T2 reference
        (ownership(&NAMESPACE, &TENANT), Vec::new()),
        // another tenant's namespace
        (ownership(&NAMESPACE, &OTHER_TENANT), t2()),
        // no valid namespace
        (ownership(&[0; 16], &TENANT), t2()),
        (ownership(&NAMESPACE[..15], &TENANT), t2()),
        // no body at all
        (Vec::new(), t2()),
    ] {
        let r = create(
            &request(&[], r#"{"name":"photos"}"#),
            &Fwd::new(201, body, audit),
        );
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    // a 201 with no revision is outcome unknown too
    let mut f = Fwd::created();
    f.answer.etag_revision = None;
    let r = create(&request(&[], r#"{"name":"photos"}"#), &f);
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    // an unanswered forward is outcome unknown; one never sent is the dependency's 503
    struct Lost(Forwarded);
    impl MetadataForward for Lost {
        fn forward(&self, _: &DispatchRequest) -> Forwarded {
            match self.0 {
                Forwarded::NotSent => Forwarded::NotSent,
                _ => Forwarded::Unknown,
            }
        }
    }
    let r = create(
        &request(&[], r#"{"name":"photos"}"#),
        &Lost(Forwarded::Unknown),
    );
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    let r = create(
        &request(&[], r#"{"name":"photos"}"#),
        &Lost(Forwarded::NotSent),
    );
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
}

#[test]
fn s36b_cp019s_refusals_pass_through() {
    // an unknown tenant is CP-019's concealed not-found; a name the tenant holds its 409; a denied caller its 403
    for (code, name, status) in [
        (err::ERR_CONCEALED_NOT_FOUND, None, 404),
        (
            nv_stx_errors::md::MD_NAMESPACE_NAME_TAKEN,
            Some("MD_NAMESPACE_NAME_TAKEN"),
            409,
        ),
        (auz::AUZ_DENIED, Some("AUZ_DENIED"), 403),
    ] {
        let mut f = Fwd::new(409, Vec::new(), Vec::new());
        f.answer = dispatch::problem_response(code, &RID).unwrap();
        let want = f.answer.clone();
        let r = create(&request(&[], r#"{"name":"photos"}"#), &f);
        assert_eq!(r.status, status);
        assert_eq!(r, want, "passed through as CP-019 answered");
        if let Some(name) = name {
            assert_eq!(detail_code(&r), name);
        }
    }
}
