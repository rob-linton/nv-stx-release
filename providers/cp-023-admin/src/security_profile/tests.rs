#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_errors::ErrorCode;
use nv_stx_metadata::records::namespace_security_profile::decode_encryption_default;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];

fn chain() -> Vec<ScopeRef> {
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: NS.to_vec(),
        },
    ]
}

fn request(body: &str, if_match: Option<u64>) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: "namespaces.security_profile.update".into(),
        target_chain: chain(),
        if_match,
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
    }
}

/// A client's Idempotency-Key and its fingerprint as the agent hands it over (CP-023 never sees the key).
const KEY: &str = "ik-test-key-0001-abcdef";
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn update_k(
    req: &DispatchRequest,
    authz: &dyn ProfileAuthorizer,
    fwd: &dyn MetadataForward,
) -> DispatchResponse {
    update(req, &FP, authz, fwd)
}

const NONE: &str = r#"{"encryption_default":{"kind":"none"}}"#;

/// Allows or refuses every target with one answer.
struct Authz(Result<(), ErrorCode>);
impl ProfileAuthorizer for Authz {
    fn may_update(&self, _: &ProfileTarget) -> Result<(), ErrorCode> {
        self.0
    }
}

/// A stand-in CP-019 behind the agent: the profile's highest version, the inner requests it saw, and how it answers
/// (`None`: like CP-019, append v+1 when `If-Match` equals the highest version, else `ERR_REVISION_CONFLICT`).
struct Fwd {
    highest: RefCell<u64>,
    seen: RefCell<Vec<DispatchRequest>>,
    outcome: RefCell<Option<Forwarded>>,
}

impl Fwd {
    fn new(highest: u64) -> Self {
        Self {
            highest: RefCell::new(highest),
            seen: RefCell::new(Vec::new()),
            outcome: RefCell::new(None),
        }
    }
    fn failing(highest: u64, f: Forwarded) -> Self {
        let s = Self::new(highest);
        *s.outcome.borrow_mut() = Some(f);
        s
    }
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        if let Some(f) = self.outcome.borrow_mut().take() {
            return f;
        }
        let mut h = self.highest.borrow_mut();
        if inner.if_match != Some(*h) {
            return Forwarded::Answered(
                dispatch::problem_response(nv_stx_errors::err::ERR_REVISION_CONFLICT, &RID)
                    .unwrap(),
            );
        }
        *h += 1;
        Forwarded::Answered(DispatchResponse {
            status: 200,
            body: format!("{{\"profile_version\":\"{h}\"}}").into_bytes(),
            etag_revision: Some(*h),
        })
    }
}

#[track_caller]
fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_else(|e| {
        panic!(
            "status {} etag {:?} body {:?}: {e}",
            r.status,
            r.etag_revision,
            String::from_utf8_lossy(&r.body)
        )
    });
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

/// ALLOW: a key admin sets explicit none at If-Match 1. CP-019 receives exactly the inner request: the same request ID,
/// chain, If-Match and deadline, its one operation, and SEAM-03's own encoding of an explicit none (the codec CP-019
/// decodes with accepts it). The answer is the public view with revision 2 and its ETag.
#[test]
fn allow_a_key_admin_sets_explicit_none_and_gets_the_new_revision() {
    let f = Fwd::new(1);
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, Some(2));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["revision"], "2");
    assert_eq!(v["encryption_default"]["kind"], "none");
    assert_eq!(
        v["namespace_id"],
        nv_stx_types::id::NamespaceId::from_bytes(NS)
            .unwrap()
            .to_string()
    );
    assert_eq!(v.as_object().unwrap().len(), 3);
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{seen:?}")
    };
    assert_eq!(inner.operation, INNER_OPERATION);
    assert_eq!(inner.request_id, RID.to_vec());
    assert_eq!(inner.target_chain, chain());
    assert_eq!(inner.if_match, Some(1));
    assert_eq!(inner.deadline_unix_ms, 1_800_000_002_000);
    let d = decode_encryption_default(&inner.body).unwrap();
    assert_eq!(d.kind, ENCRYPTION_KIND_NONE);
}

/// DENY: each refusal before the forward sends nothing to CP-019, so nothing is committed. A caller who is not a key
/// admin of the namespace (AUZ_DENIED, 403), even with a valid body; a concealed refusal; a selected default
/// (ERR_FEATURE_PLANNED, 501, never a write until (ii-b)); no If-Match (428); a malformed chain; and every malformed
/// body (unknown field, unknown kind, missing default, not JSON).
#[test]
fn deny_refusals_forward_nothing() {
    let cases: Vec<(DispatchRequest, Authz, ErrorCode, u32)> = vec![
        (
            request(NONE, Some(1)),
            Authz(Err(nv_stx_errors::auz::AUZ_DENIED)),
            nv_stx_errors::auz::AUZ_DENIED,
            403,
        ),
        (
            request(NONE, Some(1)),
            Authz(Err(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND)),
            nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND,
            404,
        ),
        (
            request(r#"{"encryption_default":{"kind":"selected"}}"#, Some(1)),
            Authz(Ok(())),
            nv_stx_errors::err::ERR_FEATURE_PLANNED,
            501,
        ),
        (
            request(NONE, None),
            Authz(Ok(())),
            nv_stx_errors::err::ERR_PRECONDITION_REQUIRED,
            428,
        ),
        (
            request(r#"{"encryption_default":{"kind":"none"},"x":1}"#, Some(1)),
            Authz(Ok(())),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            request(
                r#"{"encryption_default":{"kind":"none","suite":1}}"#,
                Some(1),
            ),
            Authz(Ok(())),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            request(r#"{"encryption_default":{"kind":"aes"}}"#, Some(1)),
            Authz(Ok(())),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            request("{}", Some(1)),
            Authz(Ok(())),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            422,
        ),
        (
            request("none", Some(1)),
            Authz(Ok(())),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            422,
        ),
    ];
    for (req, authz, code, status) in cases {
        let f = Fwd::new(1);
        let r = update_k(&req, &authz, &f);
        assert_eq!(r.status, status, "{code}");
        if code != nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND {
            assert_eq!(detail_code(&r), code.to_string(), "{code}");
        }
        assert!(f.seen.borrow().is_empty(), "{code}: forwarded");
        assert_eq!(*f.highest.borrow(), 1, "{code}: committed");
    }
    // the chain: one scope, the wrong kinds, a zero ID
    for bad in [
        chain()[..1].to_vec(),
        vec![chain()[1].clone(), chain()[0].clone()],
        vec![
            chain()[0].clone(),
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: vec![0; 16],
            },
        ],
    ] {
        let mut req = request(NONE, Some(1));
        req.target_chain = bad;
        let f = Fwd::new(1);
        let r = update_k(&req, &Authz(Ok(())), &f);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
        assert!(f.seen.borrow().is_empty());
    }
    // PRESERVE on the same fixtures
    let f = Fwd::new(1);
    assert_eq!(
        update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f).status,
        200
    );
}

/// DENY: authorization comes first: a refused caller learns nothing about the body or If-Match (a malformed body and
/// no If-Match still answer 403).
#[test]
fn deny_authorization_is_judged_before_the_request() {
    let f = Fwd::new(1);
    let r = update_k(
        &request("not json", None),
        &Authz(Err(nv_stx_errors::auz::AUZ_DENIED)),
        &f,
    );
    assert_eq!(r.status, 403);
    assert!(f.seen.borrow().is_empty());
}

/// Two writers with the same If-Match: exactly one gets the new revision, the other a revision conflict (CP-019's
/// answer passed through); a stale If-Match likewise.
#[test]
fn two_writers_at_one_if_match_commit_once() {
    let f = Fwd::new(1);
    let a = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    let b = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(a.status, 200);
    assert_eq!(detail_code(&b), "ERR_REVISION_CONFLICT");
    assert_eq!(*f.highest.borrow(), 2);
}

/// A failed forward commits nothing and says so (ERR_DEPENDENCY_UNAVAILABLE, retryable); a retry with the same
/// If-Match then commits once. A forward with no answer is ERR_OUTCOME_UNKNOWN, never a success or a plain failure.
/// A CP-019 200 that names no revision is never answered as a success.
#[test]
fn a_failed_forward_commits_nothing_and_an_unanswered_one_is_unknown() {
    let f = Fwd::failing(1, Forwarded::NotSent);
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 503, "not sent");
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    assert_eq!(*f.highest.borrow(), 1);
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200);
    assert_eq!(*f.highest.borrow(), 2);

    let f = Fwd::failing(1, Forwarded::Unknown);
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 500, "unknown");
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(p["effect"], "unknown");
    assert_eq!(p["reconcile"]["kind"], "idempotency");
    assert_eq!(p["reconcile"]["id"], "a1b2c3d401020304");
    // the Idempotency-Key itself never appears in the document, only its fingerprint (SEAM-20 §3.16)
    assert!(!String::from_utf8_lossy(&r.body).contains(KEY));

    let f = Fwd::failing(
        1,
        Forwarded::Answered(DispatchResponse {
            status: 200,
            body: b"{}".to_vec(),
            etag_revision: None,
        }),
    );
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_ne!(r.status, 200);
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
}
