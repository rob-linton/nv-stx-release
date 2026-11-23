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
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

/// The caller as the agent fills field 4: a tenant user of this cluster.
fn principal() -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: TENANT.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 3,
        authority: Some(cluster()),
    }
}

/// An encoded SEAM-18 `AuditRef` of tier `kind` in namespace `(tenant, ns)`, at outbox position (5, 9).
fn audit_ref(
    kind: nv_stx_telemetry::audit::proto::StreamKind,
    tenant: [u8; 16],
    ns: [u8; 16],
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Namespace as i32,
                node_id: Vec::new(),
                tenant_id: tenant.to_vec(),
                namespace_id: ns.to_vec(),
            }),
            stream_kind: kind as i32,
            partition: vec![0, 5],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Outbox(OutboxPosition {
            partition: 5,
            commit_order: 9,
        })),
    })
}

fn t1() -> Vec<u8> {
    audit_ref(nv_stx_telemetry::audit::proto::StreamKind::T1, TENANT, NS)
}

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
        authority: Some(cluster()),
        principal: Some(principal()),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        development_epoch: 0,
        principal_state_generation: PSG,
        path_params: Vec::new(),
        kms_admin: None,
        lent_ids: Vec::new(),
        query: Vec::new(),
    }
}

/// The principal state generation the agent verified the session at (field 14).
const PSG: u64 = 7;

/// A client's Idempotency-Key and its fingerprint as the agent hands it over (CP-023 never sees the key).
const KEY: &str = "ik-test-key-0001-abcdef";
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn update_k(
    req: &DispatchRequest,
    authz: &dyn ProfileAuthorizer,
    fwd: &dyn MetadataForward,
) -> DispatchResponse {
    update(req, authz, fwd)
}

const NONE: &str = r#"{"encryption_default":{"kind":"none"}}"#;

/// Allows or refuses every target with one answer, and requires the principal the agent filled in.
struct Authz(Result<(), ErrorCode>);
impl ProfileAuthorizer for Authz {
    fn may_update(&self, p: &PrincipalContext, t: &ProfileTarget) -> Result<(), ErrorCode> {
        assert_eq!(
            p,
            &principal().to_domain().unwrap(),
            "the dispatch's field 4 is the principal judged"
        );
        assert_eq!((t.tenant, t.namespace), (TENANT, NS));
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
            audit_ref: t1(),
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
    // CP-019's audit reference, passed through unchanged (INV-MGT-12)
    assert_eq!(r.audit_ref, t1());
    let seen = f.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{seen:?}")
    };
    assert_eq!(inner.operation, INNER_OPERATION);
    assert_eq!(inner.request_id, RID.to_vec());
    assert_eq!(inner.target_chain, chain());
    assert_eq!(inner.if_match, Some(1));
    assert_eq!(inner.deadline_unix_ms, 1_800_000_002_000);
    // the provider adds no authority (field 3 unset); 4, 9 and 14 are the open dispatch's, unchanged, so their
    // encodings are the bytes the agent compares with its own record of that dispatch (SEAM-16 §3.19.5 inner hop)
    let outer = request(NONE, Some(1));
    assert_eq!(inner.authority, None);
    assert_eq!(
        (
            &inner.principal,
            &inner.idempotency,
            inner.principal_state_generation
        ),
        (&outer.principal, &outer.idempotency, PSG)
    );
    let inner_enc = prost::Message::encode_to_vec(inner);
    let fields = dispatch::inner_hop_fields(&inner_enc).unwrap();
    let outer_enc = prost::Message::encode_to_vec(&outer);
    let want = dispatch::inner_hop_fields(&outer_enc).unwrap();
    assert_eq!(
        (
            fields.principal,
            fields.idempotency,
            fields.principal_state_generation
        ),
        (
            want.principal,
            want.idempotency,
            want.principal_state_generation
        )
    );
    assert!(fields.authority.is_empty());
    let d = decode_encryption_default(&inner.body).unwrap();
    assert_eq!(d.kind, ENCRYPTION_KIND_NONE);
}

/// DENY: each refusal before the forward sends nothing to CP-019, so nothing is committed. A caller who is not a key
/// admin of the namespace (AUZ_DENIED, 403), even with a valid body; a concealed refusal; a selected default without
/// its selection (MGT_FIELD_INVALID, 422; before S4.10b ERR_FEATURE_PLANNED); no If-Match (428); a malformed chain; and
/// every malformed body (unknown field, unknown kind, missing default, not JSON).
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
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            422,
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
            audit_ref: Vec::new(),
        }),
    );
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_ne!(r.status, 200);
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
}

/// DENY (INV-MGT-12; nv-stx's and nv-stx3's rulings of 13 November 2026): a CP-019 200 is a success only with the T1
/// audit reference of this namespace. No reference, a T2 or J1 one, another namespace's or tenant's, or bytes that are
/// not an `AuditRef` each answer ERR_OUTCOME_UNKNOWN (it committed; the caller reconciles by the key fingerprint),
/// never the 2xx. PRESERVE: this namespace's T1 reference is a 200 carrying it.
#[test]
fn deny_a_committed_200_without_this_namespaces_t1_audit_is_unknown() {
    use nv_stx_telemetry::audit::proto::StreamKind;
    let cases: [(&str, Vec<u8>); 6] = [
        ("missing", Vec::new()),
        ("tier T2", audit_ref(StreamKind::T2, TENANT, NS)),
        ("tier J1", audit_ref(StreamKind::J1, TENANT, NS)),
        (
            "another namespace",
            audit_ref(StreamKind::T1, TENANT, [0x82; 16]),
        ),
        ("another tenant", audit_ref(StreamKind::T1, [0x62; 16], NS)),
        ("not an AuditRef", vec![0xff; 12]),
    ];
    for (why, aref) in cases {
        let f = Fwd::failing(
            1,
            Forwarded::Answered(DispatchResponse {
                status: 200,
                body: b"{}".to_vec(),
                etag_revision: Some(2),
                audit_ref: aref,
            }),
        );
        let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
        assert_eq!(r.status, 500, "{why}");
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN", "{why}");
        let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(p["reconcile"]["id"], "a1b2c3d401020304", "{why}");
        assert!(
            r.audit_ref.is_empty(),
            "{why}: no reference rides on a non-success"
        );
    }
    let f = Fwd::failing(
        1,
        Forwarded::Answered(DispatchResponse {
            status: 200,
            body: b"{}".to_vec(),
            etag_revision: Some(2),
            audit_ref: t1(),
        }),
    );
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200);
    assert_eq!(r.audit_ref, t1());
}

/// One change to a well-formed request.
type Edit = Box<dyn Fn(&mut DispatchRequest)>;

/// DENY: fields 3, 4 and 9 are the agent's; a dispatch without them, or with node authority, a principal of another
/// cluster, or a malformed binding, is a host defect: refused as malformed before authorization, nothing forwarded.
#[test]
fn deny_a_dispatch_without_the_agents_caller_fields_forwards_nothing() {
    let node = dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Node as i32,
        id: CLUSTER.to_vec(),
    };
    let mut other = principal();
    other.authority = Some(dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: vec![0x0d; 16],
    });
    let edits: [(&str, Edit); 7] = [
        // (ruling D) field 14 absent: CP-019's owner check would have no generation to compare
        (
            "no principal state generation",
            Box::new(|r| r.principal_state_generation = 0),
        ),
        ("no authority", Box::new(|r| r.authority = None)),
        (
            "node authority",
            Box::new(move |r| {
                r.authority = Some(node.clone());
                r.principal.as_mut().unwrap().authority = Some(node.clone());
            }),
        ),
        ("no principal", Box::new(|r| r.principal = None)),
        (
            "principal of another cluster",
            Box::new(move |r| r.principal = Some(other.clone())),
        ),
        ("no idempotency", Box::new(|r| r.idempotency = None)),
        (
            "7-byte fingerprint",
            Box::new(|r| r.idempotency.as_mut().unwrap().key_fingerprint = FP[..7].to_vec()),
        ),
    ];
    for (why, edit) in edits {
        let mut req = request(NONE, Some(1));
        edit(&mut req);
        let f = Fwd::new(1);
        // an allow-all authorizer that would panic on a wrong principal: never asked
        let r = update_k(&req, &Authz(Ok(())), &f);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{why}");
        assert!(f.seen.borrow().is_empty(), "{why}");
    }
}

/// nv-stx5's rider (g) at CP-023: CP-019's concurrent loser (two first requests under one key, the second losing the
/// idempotency record's insert) answers `MD_CONFLICT`; CP-023 passes it through unchanged, so the client gets the
/// registry's retryable answer (`overloaded`, retry class `backoff`): never a 2xx, never `ERR_IDEMPOTENCY_KEY_REUSED`.
#[test]
fn kms2e_ii_a2_a_concurrent_losers_md_conflict_reaches_the_client_retryable() {
    let lost = dispatch::problem_response(nv_stx_errors::md::MD_CONFLICT, &RID).unwrap();
    let f = Fwd::failing(1, Forwarded::Answered(lost.clone()));
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r, lost);
    assert!(!(200..300).contains(&r.status), "{}", r.status);
    assert_eq!(detail_code(&r), "MD_CONFLICT");
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(p["retry"]["class"], "backoff");
    assert_eq!(p["code"], "overloaded");
    // the forward happened once; nothing was retried behind the client's back
    assert_eq!(f.seen.borrow().len(), 1);
}

/// DENY (#2250 review M1; SEAM-20 INV-ERR-13): CP-019's `MD_AMBIGUOUS_COMMIT`, rendered as storage renders it (effect
/// unknown, `reconcile` kind `commit` with the commit identity, operator audience only), never reaches the route's
/// caller as it is: CP-023 answers `ERR_OUTCOME_UNKNOWN` reconciled by the Idempotency-Key fingerprint, exactly the
/// answer of an unanswered forward, with no commit kind, no commit identity and not the key itself in the document.
/// PRESERVE: a refusal whose effect is known (a stale If-Match's `ERR_REVISION_CONFLICT`) still passes through byte
/// for byte.
#[test]
fn deny_an_ambiguous_commit_is_rewritten_to_outcome_unknown_by_the_key_fingerprint() {
    const COMMIT_ID: &str = "ci_01h00000000000000000000077";
    let ambiguous = dispatch::problem_response_reconciled(
        nv_stx_errors::md::MD_AMBIGUOUS_COMMIT,
        &RID,
        Some(nv_stx_errors::map::problem::ProblemReconcile {
            kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
            id: COMMIT_ID.to_owned(),
        }),
    )
    .unwrap();
    let a: serde_json::Value = serde_json::from_slice(&ambiguous.body).unwrap();
    assert_eq!(
        (a["detail_code"].as_str(), a["reconcile"]["kind"].as_str()),
        (Some("MD_AMBIGUOUS_COMMIT"), Some("commit")),
        "the fixture is CP-019's operator-only rendering"
    );
    let f = Fwd::failing(1, Forwarded::Answered(ambiguous));
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(p["effect"], "unknown");
    assert_eq!(p["reconcile"]["kind"], "idempotency");
    assert_eq!(p["reconcile"]["id"], "a1b2c3d401020304");
    let text = String::from_utf8_lossy(&r.body);
    assert!(!text.contains(COMMIT_ID), "{text}");
    assert!(!text.contains("commit\""), "{text}");
    assert!(!text.contains(KEY), "{text}");
    // the same answer an unanswered forward gets
    let u = update_k(
        &request(NONE, Some(1)),
        &Authz(Ok(())),
        &Fwd::failing(1, Forwarded::Unknown),
    );
    assert_eq!((r.status, r.body), (u.status, u.body));
    assert_eq!(f.seen.borrow().len(), 1);

    let stale =
        dispatch::problem_response(nv_stx_errors::err::ERR_REVISION_CONFLICT, &RID).unwrap();
    let f = Fwd::failing(1, Forwarded::Answered(stale.clone()));
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r, stale);
}

/// KMS 2e (ii-a2) ruling C, CP-023's half: the production pre-check. DENY, nothing forwarded and the one concealed
/// `AUZ_DENIED` CP-019's owner check also answers: a system principal, and a principal of another tenant (however
/// valid its session). ALLOW: a principal of the target's own tenant goes on to the forward, where CP-019 decides.
#[test]
fn kms2e_ii_a2_the_precheck_refuses_system_and_other_tenant_principals() {
    let other_tenant = {
        let mut p = principal();
        p.home_tenant_id = vec![0x62; 16];
        p
    };
    let system = {
        let mut p = principal();
        p.home_tenant_id = vec![];
        p.kind = dispatch::PrincipalKind::ServiceAccount as i32;
        p
    };
    for (why, p) in [("another tenant's", other_tenant), ("a system", system)] {
        let mut req = request(NONE, Some(1));
        req.principal = Some(p);
        let f = Fwd::new(1);
        let r = update(&req, &TenantHomePrecheck, &f);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (403, "AUZ_DENIED"),
            "{why} principal"
        );
        assert!(
            f.seen.borrow().is_empty(),
            "{why} principal: nothing forwarded"
        );
    }
    // ALLOW: the target tenant's principal reaches CP-019
    let f = Fwd::new(1);
    let r = update(&request(NONE, Some(1)), &TenantHomePrecheck, &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(f.seen.borrow().len(), 1);
}

/// S4.8 task 3: a body naming `compression_default` with provider `p` and codec version `v`.
fn compression_body(p: &nv_stx_types::ProviderRef, codec: &str, v: u16) -> String {
    format!(
        r#"{{"encryption_default":{{"kind":"none"}},"compression_default":{{"kind":"selected","provider":{{"package":"{}","release":"{}","release_digest":"{}"}},"codec":"{codec}","codec_version":{v}}}}}"#,
        p.package, p.release, p.release_digest
    )
}

/// The forwarded body the independent encoder lays for the built-in compression default
/// (`tools/fixture-ref/md_nsp_body.py`).
fn update_compression_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-compression-builtin.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// S4.8 task 3 slice B ALLOW (owner ruling R1): the built-in CP-010 reference named in the body is accepted and CP-019
/// receives exactly the bytes the independent encoder lays (encryption none plus the built-in selection); the answer
/// echoes the compression kind. An explicit none is forwarded as kind 1; a body naming no compression is forwarded as
/// the encryption default's own encoding, unchanged from before the field.
#[test]
fn s48_allow_the_builtin_compression_default_is_forwarded_exactly() {
    let builtin = nv_stx_types::profile::BUILTIN_CP010_PROVIDER;
    let f = Fwd::new(1);
    let r = update_k(
        &request(&compression_body(&builtin, "lz4", 3), Some(1)),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["compression_default"]["kind"], "selected");
    assert_eq!(v["encryption_default"]["kind"], "none");
    assert_eq!(f.seen.borrow()[0].body, update_compression_fixture());
    // explicit none
    let f = Fwd::new(1);
    let none = r#"{"encryption_default":{"kind":"none"},"compression_default":{"kind":"none"}}"#;
    let r = update_k(&request(none, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["compression_default"]["kind"], "none");
    let d = nv_stx_metadata::records::namespace_security_profile::decode_defaults_update(
        &f.seen.borrow()[0].body,
    )
    .unwrap();
    assert_eq!(d.compression.unwrap().kind, COMPRESSION_KIND_NONE);
    // not named: the pre-field encoding, and no compression member in the answer
    let f = Fwd::new(1);
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert!(r.status == 200 && f.seen.borrow()[0].body == [0x08, 0x01]);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v.get("compression_default").is_none());
}

/// S4.8 task 3 slice B DENY (owner rulings R1, SEAM-20): nothing is forwarded, so nothing is stored, for an unknown
/// provider release (`EXT_PROVIDER_MISSING`), the built-in release with another codec version (`ERR_UNSUPPORTED`),
/// and every malformed compression shape (`MGT_FIELD_INVALID`): an unknown kind or codec, a version lz4 does not
/// define, a none with selection members, a selected default missing one, IDs not in their text form, an unknown
/// member.
#[test]
fn s48_deny_an_unknown_or_malformed_compression_default_forwards_nothing() {
    let builtin = nv_stx_types::profile::BUILTIN_CP010_PROVIDER;
    let mut other = builtin;
    other.release = nv_stx_types::id::ReleaseId::from_bytes([0x41; 16]).unwrap();
    let mut other_digest = builtin;
    other_digest.release_digest = nv_stx_types::ArtifactDigest([0xD7; 32]);
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let cases: Vec<(String, ErrorCode)> = vec![
        (
            compression_body(&other, "lz4", 3),
            nv_stx_errors::ext::EXT_PROVIDER_MISSING,
        ),
        (
            compression_body(&other_digest, "lz4", 3),
            nv_stx_errors::ext::EXT_PROVIDER_MISSING,
        ),
        (
            compression_body(&builtin, "lz4", 1),
            nv_stx_errors::err::ERR_UNSUPPORTED,
        ),
        (compression_body(&builtin, "lz4", 4), invalid),
        (compression_body(&builtin, "zstd", 1), invalid),
        (
            compression_body(&builtin, "lz4", 3).replace(r#""kind":"selected""#, r#""kind":"on""#),
            invalid,
        ),
        (
            compression_body(&builtin, "lz4", 3)
                .replace(r#""kind":"selected""#, r#""kind":"none""#),
            invalid,
        ),
        (
            compression_body(&builtin, "lz4", 3).replace(r#","codec_version":3"#, ""),
            invalid,
        ),
        (
            compression_body(&builtin, "lz4", 3).replace("pk_", "PK_"),
            invalid,
        ),
        (
            compression_body(&builtin, "lz4", 3)
                .replace(r#""codec":"lz4""#, r#""codec":"lz4","x":1"#),
            invalid,
        ),
    ];
    for (body, code) in cases {
        let f = Fwd::new(1);
        let r = update_k(&request(&body, Some(1)), &Authz(Ok(())), &f);
        assert_ne!(r.status, 200, "{body}");
        assert_eq!(detail_code(&r), code.to_string(), "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}: forwarded");
    }
}

/// S4.8 task 3 (review M1, XO 19 Nov): the management API publishes the one accepted `compression_default` value, the
/// built-in CP-010 ref and codec, and both OpenAPI files name exactly what the PATCH accepts. The published body is
/// then accepted and forwarded (a client copying the documented values can call the feature).
#[test]
fn s48_the_openapi_publishes_the_built_in_cp010_ref_the_patch_accepts() {
    let builtin = nv_stx_types::profile::BUILTIN_CP010_PROVIDER;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let docs = [
        (
            "schemas/openapi/components.v1.json",
            "/components/schemas/NamespaceSecurityProfileUpdate/properties/compression_default/properties",
        ),
        (
            "schemas/openapi/nv-stx-management.v1.openapi.json",
            "/components/schemas/NamespaceSecurityProfileUpdate/properties/compression_default/properties",
        ),
    ];
    for (file, pointer) in docs {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let c = doc
            .pointer(pointer)
            .unwrap_or_else(|| panic!("{file}: {pointer}"));
        let one = |p: &str| {
            let e = c
                .pointer(p)
                .and_then(serde_json::Value::as_array)
                .unwrap_or_else(|| panic!("{file}: {p} enum"));
            assert_eq!(e.len(), 1, "{file}: {p} names one value");
            e[0].clone()
        };
        assert_eq!(
            one("/provider/properties/package/enum"),
            builtin.package.to_string(),
            "{file}"
        );
        assert_eq!(
            one("/provider/properties/release/enum"),
            builtin.release.to_string(),
            "{file}"
        );
        assert_eq!(
            one("/provider/properties/release_digest/enum"),
            builtin.release_digest.to_string(),
            "{file}"
        );
        assert_eq!(one("/codec/enum"), "lz4", "{file}");
        assert_eq!(
            one("/codec_version/enum"),
            nv_stx_types::profile::BUILTIN_CP010_CODEC.version,
            "{file}"
        );
    }
    // the documented literal body is accepted and forwarded
    let body = r#"{"encryption_default":{"kind":"none"},"compression_default":{"kind":"selected","provider":{"package":"pk_0j2xefwjqg1604ns0nhnnwjtf8","release":"rl_1z6w4e62p0t19bxw23merrnk47","release_digest":"sha256:7cd3a79e7da2adf14926672954b0ab3c2d859addd77540d991cae217d4538f64"},"codec":"lz4","codec_version":3}}"#;
    let f = Fwd::new(1);
    let r = update_k(&request(body, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(f.seen.borrow().len(), 1, "forwarded once");
}

/// S4.9 slice 1: a body naming `dedup_default` with provider `p` and chunking version `v`.
fn dedup_body(p: &nv_stx_types::ProviderRef, chunking: &str, v: u16) -> String {
    format!(
        r#"{{"encryption_default":{{"kind":"none"}},"dedup_default":{{"kind":"selected","provider":{{"package":"{}","release":"{}","release_digest":"{}"}},"chunking":"{chunking}","chunking_version":{v}}}}}"#,
        p.package, p.release, p.release_digest
    )
}

/// The forwarded body the independent encoder lays for the built-in dedup default (`tools/fixture-ref/md_nsp_body.py`).
fn update_dedup_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-dedup-builtin.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// S4.9 slice 1 ALLOW (owner ruling of nv-stx3, SEAM-17): the built-in CP-009 reference named in the body is accepted
/// and CP-019 receives exactly the bytes the independent encoder lays (encryption none plus the built-in dedup, no
/// compression member: kept); the answer echoes the dedup kind and names no compression. An explicit none is
/// forwarded as kind 1 and echoed; a body naming no dedup keeps the pre-field encoding and echoes no dedup member.
#[test]
fn s49_allow_set_dedup_default_is_forwarded_and_echoed() {
    let builtin = nv_stx_types::profile::BUILTIN_CP009_PROVIDER;
    let f = Fwd::new(1);
    let r = update_k(
        &request(&dedup_body(&builtin, "fixed-size", 1), Some(1)),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["dedup_default"]["kind"], "selected");
    assert_eq!(v["encryption_default"]["kind"], "none");
    assert!(v.get("compression_default").is_none());
    assert_eq!(f.seen.borrow().len(), 1, "forwarded once");
    assert_eq!(f.seen.borrow()[0].body, update_dedup_fixture());
    // explicit none
    let f = Fwd::new(1);
    let none = r#"{"encryption_default":{"kind":"none"},"dedup_default":{"kind":"none"}}"#;
    let r = update_k(&request(none, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["dedup_default"]["kind"], "none");
    let d = nv_stx_metadata::records::namespace_security_profile::decode_defaults_update(
        &f.seen.borrow()[0].body,
    )
    .unwrap();
    assert_eq!(d.dedup.unwrap().kind, DEDUP_KIND_NONE);
    assert!(d.compression.is_none());
    // not named: the pre-field encoding, and no dedup member in the answer
    let f = Fwd::new(1);
    let r = update_k(&request(NONE, Some(1)), &Authz(Ok(())), &f);
    assert!(r.status == 200 && f.seen.borrow()[0].body == [0x08, 0x01]);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v.get("dedup_default").is_none());
}

/// S4.9 slice 1 DENY: nothing is forwarded, so nothing is stored, for a foreign provider release (the built-in CP-010
/// named as a dedup provider, another release, another digest: `EXT_PROVIDER_MISSING`), the built-in release with a
/// chunking version it does not apply (`ERR_UNSUPPORTED`), and every malformed dedup shape (`MGT_FIELD_INVALID`): an
/// unknown kind or chunking, a none with selection members, a selected default missing one, IDs not in their text
/// form, an unknown member.
#[test]
fn s49_deny_a_foreign_provider_or_malformed_dedup_default_forwards_nothing() {
    let builtin = nv_stx_types::profile::BUILTIN_CP009_PROVIDER;
    let mut other = builtin;
    other.release = nv_stx_types::id::ReleaseId::from_bytes([0x41; 16]).unwrap();
    let mut other_digest = builtin;
    other_digest.release_digest = nv_stx_types::ArtifactDigest([0xD7; 32]);
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let missing = nv_stx_errors::ext::EXT_PROVIDER_MISSING;
    let cases: Vec<(String, ErrorCode)> = vec![
        (
            dedup_body(
                &nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
                "fixed-size",
                1,
            ),
            missing,
        ),
        (dedup_body(&other, "fixed-size", 1), missing),
        (dedup_body(&other_digest, "fixed-size", 1), missing),
        (
            dedup_body(&builtin, "fixed-size", 2),
            nv_stx_errors::err::ERR_UNSUPPORTED,
        ),
        (dedup_body(&builtin, "raw-framing", 1), invalid),
        (dedup_body(&builtin, "content-defined", 1), invalid),
        (
            dedup_body(&builtin, "fixed-size", 1).replace(r#""kind":"selected""#, r#""kind":"on""#),
            invalid,
        ),
        (
            dedup_body(&builtin, "fixed-size", 1)
                .replace(r#""kind":"selected""#, r#""kind":"none""#),
            invalid,
        ),
        (
            dedup_body(&builtin, "fixed-size", 1).replace(r#","chunking_version":1"#, ""),
            invalid,
        ),
        (
            dedup_body(&builtin, "fixed-size", 1).replace("pk_", "PK_"),
            invalid,
        ),
        (
            dedup_body(&builtin, "fixed-size", 1).replace(
                r#""chunking":"fixed-size""#,
                r#""chunking":"fixed-size","x":1"#,
            ),
            invalid,
        ),
        (
            r#"{"encryption_default":{"kind":"none"},"dedup_default":"on"}"#.to_owned(),
            invalid,
        ),
    ];
    for (body, code) in cases {
        let f = Fwd::new(1);
        let r = update_k(&request(&body, Some(1)), &Authz(Ok(())), &f);
        assert_ne!(r.status, 200, "{body}");
        assert_eq!(detail_code(&r), code.to_string(), "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}: forwarded");
    }
}

/// S4.9 slice 1: the management API publishes the one accepted `dedup_default` value, the built-in CP-009 ref and
/// fixed-size v1, in both OpenAPI files; the documented literal body is accepted and forwarded.
#[test]
fn s49_the_openapi_publishes_the_built_in_cp009_ref_the_patch_accepts() {
    let builtin = nv_stx_types::profile::BUILTIN_CP009_PROVIDER;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pointer =
        "/components/schemas/NamespaceSecurityProfileUpdate/properties/dedup_default/properties";
    for file in [
        "schemas/openapi/components.v1.json",
        "schemas/openapi/nv-stx-management.v1.openapi.json",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let c = doc
            .pointer(pointer)
            .unwrap_or_else(|| panic!("{file}: {pointer}"));
        let one = |p: &str| {
            let e = c
                .pointer(p)
                .and_then(serde_json::Value::as_array)
                .unwrap_or_else(|| panic!("{file}: {p} enum"));
            assert_eq!(e.len(), 1, "{file}: {p} names one value");
            e[0].clone()
        };
        assert_eq!(
            one("/provider/properties/package/enum"),
            builtin.package.to_string(),
            "{file}"
        );
        assert_eq!(
            one("/provider/properties/release/enum"),
            builtin.release.to_string(),
            "{file}"
        );
        assert_eq!(
            one("/provider/properties/release_digest/enum"),
            builtin.release_digest.to_string(),
            "{file}"
        );
        assert_eq!(one("/chunking/enum"), "fixed-size", "{file}");
        assert_eq!(
            one("/chunking_version/enum"),
            nv_stx_types::profile::BUILTIN_CP009_CHUNKING.version,
            "{file}"
        );
        // the view echoes the kind
        let view = doc
            .pointer("/components/schemas/NamespaceSecurityProfileView/properties/dedup_default")
            .unwrap_or_else(|| panic!("{file}: view dedup_default"));
        assert!(view.is_object(), "{file}");
    }
    let body = r#"{"encryption_default":{"kind":"none"},"dedup_default":{"kind":"selected","provider":{"package":"pk_0qpkjd0hmnyvqv2yzpa3pckpvb","release":"rl_5rehcqq71sz7sw5qtxsg30e9wr","release_digest":"sha256:a29ab28c0eb0aea8e49735a8e07f263ab9a68f1d3278a107094bd305c16d8352"},"chunking":"fixed-size","chunking_version":1}}"#;
    let f = Fwd::new(1);
    let r = update_k(&request(body, Some(1)), &Authz(Ok(())), &f);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(f.seen.borrow().len(), 1, "forwarded once");
}

/// S4.10b: the key authority and security domain the encryption tests name (the fixture's `0x62..` and `0x0C..`).
const KA: &str = "ka_32c9h64rk2c9h64rk2c9h64rk2";
const SD: &str = "sd_0c1g60r30c1g60r30c1g60r30c";

/// S4.10b: a body selecting an encryption default with provider `p`, suite `suite` version `v` and domain `sd`.
fn encryption_body(p: &nv_stx_types::ProviderRef, suite: &str, v: u16, sd: &str) -> String {
    format!(
        r#"{{"encryption_default":{{"kind":"selected","provider":{{"package":"{}","release":"{}","release_digest":"{}"}},"suite":"{suite}","suite_version":{v},"key_authority":{{"authority":"{KA}","custody":{{"id":"kms-custody-dedicated-dpu","version":1}},"transport":{{"id":"hybrid-kms-tls","version":1}}}},"security_domain_id":"{sd}"}}}}"#,
        p.package, p.release, p.release_digest
    )
}

/// The forwarded body the independent encoder lays for the built-in CP-011 default (`tools/fixture-ref/md_nsp_body.py`).
fn update_encryption_fixture() -> Vec<u8> {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1/update-encryption-builtin-cp011.hex",
    );
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// S4.10b ALLOW: a key admin selects the built-in CP-011 release with AES-256-GCM v1 and a security domain; CP-019
/// receives exactly the bytes the independent encoder lays (the encryption default's own encoding: no settings, their
/// digest, the key authority and the domain), which CP-019's codec accepts; the answer echoes the selected kind.
#[test]
fn s410b_allow_the_builtin_cp011_encryption_default_is_forwarded_exactly() {
    let builtin = nv_stx_types::profile::BUILTIN_CP011_PROVIDER;
    let f = Fwd::new(1);
    let r = update_k(
        &request(&encryption_body(&builtin, "aes-256-gcm", 1, SD), Some(1)),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, Some(2));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["encryption_default"]["kind"], "selected");
    assert!(v.get("compression_default").is_none());
    let seen = f.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, update_encryption_fixture());
    let d = decode_encryption_default(&seen[0].body).unwrap();
    assert_eq!(d.kind, ENCRYPTION_KIND_SELECTED);
    // the domain new buckets join is the body's, never a stand-in
    assert_eq!(
        d.security_domain_id,
        SD.parse::<nv_stx_types::id::SecurityDomainId>()
            .unwrap()
            .as_bytes()
            .to_vec()
    );
}

/// S4.10b DENY: nothing is forwarded, so nothing is stored, for a caller without the namespace's rights (403, even
/// with a valid selected body), an unlinked provider release or digest (`EXT_PROVIDER_MISSING`), another suite or
/// suite version (`ERR_UNSUPPORTED`), a missing or zero security domain and every malformed shape
/// (`MGT_FIELD_INVALID`), and a body selecting encryption and compression together (`ERR_UNSUPPORTED`).
#[test]
fn s410b_deny_an_unlinked_provider_another_suite_or_no_domain_forwards_nothing() {
    let builtin = nv_stx_types::profile::BUILTIN_CP011_PROVIDER;
    let ok = encryption_body(&builtin, "aes-256-gcm", 1, SD);
    // PRESERVE: a caller the authorizer refuses is refused before the body is read
    let f = Fwd::new(1);
    let r = update_k(
        &request(&ok, Some(1)),
        &Authz(Err(nv_stx_errors::auz::AUZ_DENIED)),
        &f,
    );
    assert_eq!(r.status, 403);
    assert!(f.seen.borrow().is_empty());
    let cp010 = nv_stx_types::profile::BUILTIN_CP010_PROVIDER;
    let mut other = builtin;
    other.release = nv_stx_types::id::ReleaseId::from_bytes([0x41; 16]).unwrap();
    let mut other_digest = builtin;
    other_digest.release_digest = nv_stx_types::ArtifactDigest([0xD7; 32]);
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let missing = nv_stx_errors::ext::EXT_PROVIDER_MISSING;
    let unsupported = nv_stx_errors::err::ERR_UNSUPPORTED;
    // the selected body with the built-in compression default added as a sibling member
    let both = format!(
        "{},{}}}",
        ok.strip_suffix('}').unwrap(),
        r#""compression_default":{"kind":"selected","provider":{"package":"pk_0j2xefwjqg1604ns0nhnnwjtf8","release":"rl_1z6w4e62p0t19bxw23merrnk47","release_digest":"sha256:7cd3a79e7da2adf14926672954b0ab3c2d859addd77540d991cae217d4538f64"},"codec":"lz4","codec_version":3}"#
    );
    let zero_sd = format!("sd_{}", "0".repeat(26));
    let cases: Vec<(String, ErrorCode)> = vec![
        (encryption_body(&other, "aes-256-gcm", 1, SD), missing),
        (
            encryption_body(&other_digest, "aes-256-gcm", 1, SD),
            missing,
        ),
        (encryption_body(&cp010, "aes-256-gcm", 1, SD), missing),
        (encryption_body(&builtin, "aes-256-gcm", 2, SD), unsupported),
        (
            encryption_body(&builtin, "aes-256-gcm-seg-v1", 1, SD),
            unsupported,
        ),
        (encryption_body(&builtin, "chacha20", 1, SD), unsupported),
        (
            encryption_body(&builtin, "aes-256-gcm", 1, &zero_sd),
            invalid,
        ),
        (
            encryption_body(&builtin, "aes-256-gcm", 1, "SD_0C1G60R30C1G60R30C1G60R30C"),
            invalid,
        ),
        (
            ok.replace(&format!(r#","security_domain_id":"{SD}""#), ""),
            invalid,
        ),
        (
            ok.replace(r#""kind":"selected""#, r#""kind":"none""#),
            invalid,
        ),
        (ok.replace(r#","suite_version":1"#, ""), invalid),
        (ok.replace(KA, "ka_0"), invalid),
        (ok.replace("hybrid-kms-tls", "Hybrid"), invalid),
        (ok.replace("pk_", "PK_"), invalid),
        (
            ok.replace(r#""suite":"aes-256-gcm""#, r#""suite":"aes-256-gcm","x":1"#),
            invalid,
        ),
        (
            ok.replace(
                r#""security_domain_id""#,
                r#""settings":"a0","security_domain_id""#,
            ),
            invalid,
        ),
        (both, unsupported),
    ];
    for (body, code) in cases {
        let f = Fwd::new(1);
        let r = update_k(&request(&body, Some(1)), &Authz(Ok(())), &f);
        assert_ne!(r.status, 200, "{body}");
        assert_eq!(detail_code(&r), code.to_string(), "{body}");
        assert!(f.seen.borrow().is_empty(), "{body}: forwarded");
        assert_eq!(*f.highest.borrow(), 1, "{body}: committed");
    }
}

/// S4.10b: the management API publishes the one accepted selected encryption default (the built-in CP-011 ref,
/// aes-256-gcm v1), in both OpenAPI files, and the published values are accepted and forwarded.
#[test]
fn s410b_the_openapi_publishes_the_built_in_cp011_ref_the_patch_accepts() {
    let builtin = nv_stx_types::profile::BUILTIN_CP011_PROVIDER;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pointer = "/components/schemas/NamespaceSecurityProfileUpdate/properties/encryption_default/properties";
    for file in [
        "schemas/openapi/components.v1.json",
        "schemas/openapi/nv-stx-management.v1.openapi.json",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let c = doc
            .pointer(pointer)
            .unwrap_or_else(|| panic!("{file}: {pointer}"));
        let one = |p: &str| {
            let e = c
                .pointer(p)
                .and_then(serde_json::Value::as_array)
                .unwrap_or_else(|| panic!("{file}: {p} enum"));
            assert_eq!(e.len(), 1, "{file}: {p} names one value");
            e[0].clone()
        };
        let package = one("/provider/properties/package/enum");
        let release = one("/provider/properties/release/enum");
        let digest = one("/provider/properties/release_digest/enum");
        assert_eq!(package, builtin.package.to_string(), "{file}");
        assert_eq!(release, builtin.release.to_string(), "{file}");
        assert_eq!(digest, builtin.release_digest.to_string(), "{file}");
        assert_eq!(one("/suite/enum"), "aes-256-gcm", "{file}");
        assert_eq!(one("/suite_version/enum"), 1, "{file}");
        // the documented values are accepted and forwarded
        let body = format!(
            r#"{{"encryption_default":{{"kind":"selected","provider":{{"package":{package},"release":{release},"release_digest":{digest}}},"suite":"aes-256-gcm","suite_version":1,"key_authority":{{"authority":"{KA}","custody":{{"id":"kms-custody-dedicated-dpu","version":1}},"transport":{{"id":"hybrid-kms-tls","version":1}}}},"security_domain_id":"{SD}"}}}}"#
        );
        let f = Fwd::new(1);
        let r = update_k(&request(&body, Some(1)), &Authz(Ok(())), &f);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(f.seen.borrow().len(), 1, "forwarded once");
    }
}

/// S4.10b2-2: the selected body without its optional `key_authority` (CP-019 fills it from the registration).
fn encryption_body_unbound(sd: &str) -> String {
    let p = nv_stx_types::profile::BUILTIN_CP011_PROVIDER;
    format!(
        r#"{{"encryption_default":{{"kind":"selected","provider":{{"package":"{}","release":"{}","release_digest":"{}"}},"suite":"aes-256-gcm","suite_version":1,"security_domain_id":"{sd}"}}}}"#,
        p.package, p.release, p.release_digest
    )
}

/// S4.10b2-2 ALLOW: a selected body without `key_authority` is forwarded once, as the fixture's default with no key
/// authority (field 7 absent, every other field byte for byte), which CP-019's codec accepts; the settings and their
/// digest are CP-023's own (the empty settings and `BUILTIN_CP011_SETTINGS_DIGEST`), never the body's. DENY, nothing
/// forwarded: a present key authority that is malformed (each part), and (nv-stx's Q4 (d)) a body naming settings or a
/// settings digest, with or without a key authority.
#[test]
fn s410b22_an_absent_key_authority_is_forwarded_and_a_malformed_one_refused() {
    let f = Fwd::new(1);
    let r = update_k(
        &request(&encryption_body_unbound(SD), Some(1)),
        &Authz(Ok(())),
        &f,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let seen = f.seen.borrow();
    assert_eq!(seen.len(), 1, "forwarded once");
    let d = decode_encryption_default(&seen[0].body).unwrap();
    assert_eq!(d.key_authority, None);
    let mut want = decode_encryption_default(&update_encryption_fixture()).unwrap();
    want.key_authority = None;
    assert_eq!(d, want);
    assert!(d.settings.is_empty());
    assert_eq!(
        d.settings_digest,
        nv_stx_types::profile::BUILTIN_CP011_SETTINGS_DIGEST.to_vec()
    );
    drop(seen);
    let builtin = nv_stx_types::profile::BUILTIN_CP011_PROVIDER;
    let bound = encryption_body(&builtin, "aes-256-gcm", 1, SD);
    let unbound = encryption_body_unbound(SD);
    let with_settings_digest = |b: &str| {
        b.replace(
            r#""security_domain_id""#,
            &format!(
                r#""settings_digest":"{}","security_domain_id""#,
                "5e".repeat(32)
            ),
        )
    };
    let with_settings = |b: &str| {
        b.replace(
            r#""security_domain_id""#,
            r#""settings":"","security_domain_id""#,
        )
    };
    let cases = [
        bound.replace(KA, "ka_0"),
        bound.replace(KA, &format!("ka_{}", "0".repeat(26))),
        bound.replace("hybrid-kms-tls", "Hybrid"),
        bound.replace(r#","transport":{"id":"hybrid-kms-tls","version":1}"#, ""),
        bound.replace(r#""key_authority":{"#, r#""key_authority":{"x":1,"#),
        with_settings_digest(&bound),
        with_settings_digest(&unbound),
        with_settings(&bound),
        with_settings(&unbound),
    ];
    for body in cases {
        let f = Fwd::new(1);
        let r = update_k(&request(&body, Some(1)), &Authz(Ok(())), &f);
        assert_eq!(
            detail_code(&r),
            nv_stx_errors::mgt::MGT_FIELD_INVALID.to_string(),
            "{body}"
        );
        assert!(f.seen.borrow().is_empty(), "{body}: forwarded");
        assert_eq!(*f.highest.borrow(), 1, "{body}: committed");
    }
}
