//! S3.9 slice 5: CP-023's job request. ALLOW: a valid request forwards exactly the inner create with the body
//! unchanged and answers 201 with the queued view. DENY, nothing forwarded: the tenant pre-check's refusal is the
//! concealed not-found (never a 403); an empty key, a key over 1,024 bytes (never truncated), a missing or
//! non-canonical version_id, an unknown field. DENY: a 201 without this namespace's T1 audit reference, or without a
//! job ID, is outcome unknown, never a success; storage's refusals pass through unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_types::principal::PrincipalContext;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const BUCKET: [u8; 16] = [0x3b; 16];
const JOB: [u8; 16] = [0x7a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
/// A canonical versioned `versionId`: `1` plus 26 digits.
const VERSION: &str = "101h00000000000000000000039";

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: vec![0x0c; 16],
    }
}

fn request(body: &str) -> DispatchRequest {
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

/// A stand-in storage: records the inner requests and answers `answer`.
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

fn body_of(key: &str, version: &str) -> String {
    let b = BucketId::from_bytes(BUCKET).unwrap();
    serde_json::json!({"bucket_id": b.to_string(), "key": key, "version_id": version}).to_string()
}

#[test]
fn s39_5_allow_a_request_forwards_the_body_unchanged_and_answers_201_queued() {
    for version in [VERSION, "null"] {
        let body = body_of("photos/a.jpg", version);
        let f = Fwd::new(201, JOB.to_vec(), t1());
        let r = create(&request(&body), &Authz(Ok(())), &f);
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["job_id"], JobId::from_bytes(JOB).unwrap().to_string());
        assert_eq!(
            (v["state"].as_str(), v["hook"].as_str()),
            (Some("queued"), Some("job.requested"))
        );
        assert_eq!(
            v["bucket_id"],
            BucketId::from_bytes(BUCKET).unwrap().to_string()
        );
        assert_eq!(v["version_id"], version);
        assert!(v.get("key").is_none(), "the object key is never echoed");
        assert_eq!(r.audit_ref, t1());
        let seen = f.seen.borrow();
        let [inner] = seen.as_slice() else {
            panic!("one forward")
        };
        assert_eq!(inner.operation, INNER);
        assert_eq!(inner.body, body.as_bytes());
        assert_eq!(inner.idempotency, request(&body).idempotency);
        assert_eq!(
            (inner.request_id.as_slice(), inner.if_match),
            (RID.as_slice(), None)
        );
    }
}

#[test]
fn s39_5_deny_a_foreign_tenant_is_the_concealed_not_found_and_forwards_nothing() {
    let f = Fwd::new(201, JOB.to_vec(), t1());
    let r = create(
        &request(&body_of("a", VERSION)),
        &Authz(Err(nv_stx_errors::auz::AUZ_DENIED)),
        &f,
    );
    // the concealed not-found names no detail code: nothing tells it from a missing namespace
    assert_eq!(
        r,
        dispatch::problem_response(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap()
    );
    assert_eq!((r.status, detail_code(&r)), (404, String::new()));
    assert!(f.seen.borrow().is_empty());
}

#[test]
fn s39_5_deny_a_body_outside_the_shape_forwards_nothing() {
    let b = BucketId::from_bytes(BUCKET).unwrap();
    let long = "k".repeat(1025);
    for body in [
        body_of("", VERSION),
        body_of(&long, VERSION),
        body_of("a", "latest"),
        body_of("a", "NULL"),
        body_of("a", ""),
        format!(r#"{{"bucket_id":"{b}","key":"a"}}"#),
        format!(r#"{{"bucket_id":"{b}","key":"a","version_id":"null","priority":1}}"#),
        r#"{"bucket_id":"bk_nope","key":"a","version_id":"null"}"#.to_owned(),
    ] {
        let f = Fwd::new(201, JOB.to_vec(), t1());
        let r = create(&request(&body), &Authz(Ok(())), &f);
        assert_eq!(
            (r.status, detail_code(&r)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{body}"
        );
        assert!(f.seen.borrow().is_empty(), "{body}: nothing forwarded");
    }
    // exactly 1,024 bytes is a key
    let f = Fwd::new(201, JOB.to_vec(), t1());
    let r = create(
        &request(&body_of(&"k".repeat(1024), VERSION)),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(r.status, 201);
}

#[test]
fn s39_5_deny_a_201_without_its_audit_reference_or_job_is_outcome_unknown() {
    for (body, audit) in [(JOB.to_vec(), Vec::new()), (vec![1, 2, 3], t1())] {
        let f = Fwd::new(201, body, audit);
        let r = create(&request(&body_of("a", VERSION)), &Authz(Ok(())), &f);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    // storage's own refusal (the concealed not-found) passes through unchanged
    let refusal =
        dispatch::problem_response(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap();
    let f = Fwd {
        seen: RefCell::new(Vec::new()),
        answer: refusal.clone(),
    };
    let r = create(&request(&body_of("a", VERSION)), &Authz(Ok(())), &f);
    assert_eq!(r, refusal);
}
