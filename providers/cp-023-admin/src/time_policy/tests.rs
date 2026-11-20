//! SEAM-06 §3.15.5: CP-023's `GET`/`PATCH S/time-policy` over a stand-in CP-019 behind the agent. Security-relevant
//! (who moves the trusted-time policy, and that nothing is acknowledged without its record): each refusal beside its
//! allowed case.
//!
//! - ALLOW: a system principal's GET answers the policy's JSON with its generation as ETag; a well-formed PATCH forwards
//!   `metadata.time_policy.put` with the policy as its 0x0603 body, field 5 as sent, fields 4, 9 and 14, and CP-019's
//!   200 at the next generation with the infrastructure stream's T2 reference answers the stored policy's JSON.
//! - DENY before anything is sent: a tenant principal (`AUZ_DENIED`), no If-Match (`ERR_PRECONDITION_REQUIRED`), a
//!   query, a body that is not the shape (unknown, missing or ill-typed field, a `generation`, an unknown kind) or breaks
//!   a record rule (`MGT_FIELD_INVALID`, never a value in the detail).
//! - Never a 2xx without its record: a moved generation with no reference, a 200 at an unexpected generation, a forward
//!   with no answer are `ERR_OUTCOME_UNKNOWN`; CP-019's 412 and 422 pass through.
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
const FP: [u8; 8] = [0xf1; 8];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: &[u8]) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![0x5a; 16],
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster()),
    }
}

fn request(operation: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: operation.into(),
        authority: Some(cluster()),
        principal: Some(principal(&[])),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        deadline_unix_ms: 1_800_000_002_000,
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

fn body_json() -> serde_json::Value {
    serde_json::json!({
        "sources": [
            {"id": "cf", "kind": "nts", "endpoint_ref": "time.cloudflare.com:4460",
             "trust_anchor_ref": "file:/etc/ssl/certs/ca-certificates.crt"},
            {"id": "nn", "kind": "nts", "endpoint_ref": "nts.netnod.se:4460",
             "trust_anchor_ref": "file:/etc/ssl/certs/ca-certificates.crt"}
        ],
        "min_agreeing_sources": 2,
        "max_uncertainty_ms": 2000,
        "drift_bound_ppm": 100,
        "sample_interval_ms": 32000,
        "evidence_max_age_ms": 300000,
        "max_forward_step_ms": 60000,
        "rollback_tolerance_ms": 2000,
        "max_peer_disagreement_ms": 5000,
        "block_view_max_age_ms": 5000,
        "hardening": "baseline"
    })
}

fn patch(expected: Option<u64>, body: &serde_json::Value) -> DispatchRequest {
    let mut r = request(OP_UPDATE);
    r.if_match = expected;
    r.idempotency = Some(dispatch::IdempotencyBinding {
        key_fingerprint: FP.to_vec(),
        binding_digest: vec![0xd1; 32],
        actor_key_digest: vec![0xa7; 32],
    });
    r.body = body.to_string().into_bytes();
    r
}

/// The policy the body describes, at `generation`.
fn stored(generation: u64) -> TimePolicy {
    let mut p: TimePolicy = nv_stx_metadata::records::publication::decode_body(
        &parse_body(body_json().to_string().as_bytes()).unwrap(),
    )
    .unwrap();
    p.generation = generation;
    p
}

fn ok(generation: u64, audit_ref: Vec<u8>) -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status: 200,
        body: nv_stx_metadata::records::publication::encode_body(&stored(generation)).unwrap(),
        etag_revision: Some(generation),
        audit_ref,
    })
}

/// The infrastructure stream's T2 head reference.
fn infra_t2() -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, HeadPosition, ScopeKind as TelScope, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: TelScope::System as i32,
                ..Default::default()
            }),
            stream_kind: StreamKind::T2 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Head(HeadPosition { seq: 3 })),
    })
}

struct Fwd {
    answer: RefCell<Option<Forwarded>>,
    seen: RefCell<Vec<DispatchRequest>>,
}
impl Fwd {
    fn answering(f: Forwarded) -> Self {
        Self {
            answer: RefCell::new(Some(f)),
            seen: RefCell::new(Vec::new()),
        }
    }
    fn none() -> Self {
        Self {
            answer: RefCell::new(None),
            seen: RefCell::new(Vec::new()),
        }
    }
}
impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        self.answer
            .borrow_mut()
            .take()
            .expect("one forward per test")
    }
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

/// ALLOW: GET answers the policy's JSON (kinds and hardening as names, the generation a decimal string) with its
/// generation as the ETag revision; the inner read carries the dispatch's request ID, chain, fields 4 and 14, nothing
/// else. DENY: a tenant principal and a query, nothing forwarded; no policy is CP-019's concealed not-found, passed
/// through.
#[test]
fn ttp_get_answers_the_policy_json_and_its_generation() {
    let fwd = Fwd::answering(ok(3, Vec::new()));
    let r = route(&request(OP_GET), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(3)));
    let j = json(&r);
    assert_eq!(j["generation"], "3");
    assert_eq!(j["sources"][0]["kind"], "nts");
    assert_eq!(j["hardening"], "baseline");
    assert_eq!(j["min_agreeing_sources"], 2);
    let seen = fwd.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, INNER_GET);
    assert!(seen[0].authority.is_none() && seen[0].body.is_empty() && seen[0].if_match.is_none());
    let mut tenant = request(OP_GET);
    tenant.principal = Some(principal(&[0x61; 16]));
    let f = Fwd::none();
    assert_eq!(route(&tenant, &f), refuse(auz::AUZ_DENIED, &RID));
    let mut q = request(OP_GET);
    q.query = vec![PathParam {
        name: "x".into(),
        value: "1".into(),
    }];
    assert_eq!(route(&q, &f), refuse(mgt::MGT_FIELD_INVALID, &RID));
    assert!(f.seen.borrow().is_empty(), "nothing forwarded");
    let nf = Fwd::answering(Forwarded::Answered(refuse(
        err::ERR_CONCEALED_NOT_FOUND,
        &RID,
    )));
    assert_eq!(
        route(&request(OP_GET), &nf),
        refuse(err::ERR_CONCEALED_NOT_FOUND, &RID)
    );
}

/// ALLOW: a well-formed PATCH at If-Match 2 forwards the policy as its canonical 0x0603 body (generation placeholder
/// 1), field 5 = 2, fields 4, 9 and 14; CP-019's 200 at generation 3 with the T2 reference answers the stored policy's
/// JSON, its ETag 3, the reference passed through. An unchanged body (200 at generation 2, no reference) is answered as
/// stored.
#[test]
fn ttp_patch_forwards_the_policy_and_answers_the_new_generation_with_its_record() {
    let fwd = Fwd::answering(ok(3, infra_t2()));
    let r = route(&patch(Some(2), &body_json()), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(3)));
    assert_eq!(json(&r)["generation"], "3");
    assert_eq!(r.audit_ref, infra_t2());
    let seen = fwd.seen.borrow();
    let inner = &seen[0];
    assert_eq!(inner.operation, INNER_PUT);
    assert_eq!(inner.if_match, Some(2));
    assert_eq!(inner.principal_state_generation, 7);
    assert!(inner.idempotency.is_some() && inner.authority.is_none());
    let sent: TimePolicy = nv_stx_metadata::records::publication::decode_body(&inner.body).unwrap();
    assert_eq!(sent, stored(1));
    let same = Fwd::answering(ok(2, Vec::new()));
    let r = route(&patch(Some(2), &body_json()), &same);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert!(r.audit_ref.is_empty());
}

/// DENY, nothing forwarded: no If-Match (428's code), a tenant principal, no field 9, and every body that is not the
/// shape or breaks a record rule (`MGT_FIELD_INVALID`; the detail names the part, never a value).
#[test]
fn ttp_patch_refuses_before_anything_is_sent() {
    let f = Fwd::none();
    assert_eq!(
        route(&patch(None, &body_json()), &f),
        refuse(err::ERR_PRECONDITION_REQUIRED, &RID)
    );
    let mut tenant = patch(Some(0), &body_json());
    tenant.principal = Some(principal(&[0x61; 16]));
    assert_eq!(route(&tenant, &f), refuse(auz::AUZ_DENIED, &RID));
    let mut no_key = patch(Some(0), &body_json());
    no_key.idempotency = None;
    assert_eq!(route(&no_key, &f), refuse(err::ERR_MALFORMED_MESSAGE, &RID));
    type Edit = fn(&mut serde_json::Value);
    let bad: [(&str, Edit); 7] = [
        ("unknown field", |b| b["chrony"] = serde_json::json!(true)),
        ("a generation", |b| b["generation"] = serde_json::json!("9")),
        ("missing field", |b| {
            b.as_object_mut().unwrap().remove("drift_bound_ppm");
        }),
        ("ill-typed", |b| {
            b["max_uncertainty_ms"] = serde_json::json!("2000")
        }),
        ("unknown kind", |b| {
            b["sources"][0]["kind"] = serde_json::json!("ptp")
        }),
        ("unknown hardening", |b| {
            b["hardening"] = serde_json::json!("lax")
        }),
        ("a record rule", |b| {
            b["min_agreeing_sources"] = serde_json::json!(5)
        }),
    ];
    for (why, edit) in bad {
        let mut b = body_json();
        edit(&mut b);
        let r = route(&patch(Some(0), &b), &f);
        assert_eq!(r.status, 422, "{why}");
        assert_eq!(json(&r)["detail_code"], "MGT_FIELD_INVALID", "{why}");
        let text = String::from_utf8_lossy(&r.body).into_owned();
        for leak in ["cloudflare", "netnod", "ptp", "lax"] {
            assert!(!text.contains(leak), "{why}: {leak}");
        }
    }
    assert!(f.seen.borrow().is_empty(), "nothing forwarded");
}

/// Never a 2xx without its record: a 200 at the next generation with no reference, a 200 at a generation neither the
/// expected nor the next, and a forward with no answer are `ERR_OUTCOME_UNKNOWN`; CP-019's 412 (a stale If-Match) passes
/// through; nothing sent is `ERR_DEPENDENCY_UNAVAILABLE`.
#[test]
fn ttp_patch_never_acknowledges_a_change_without_its_record() {
    let unknown_answer = unknown(&RID, &FP);
    for answer in [ok(3, Vec::new()), ok(5, infra_t2()), Forwarded::Unknown] {
        let f = Fwd::answering(answer);
        assert_eq!(route(&patch(Some(2), &body_json()), &f), unknown_answer);
    }
    let stale = dispatch::problem_response_detailed(
        err::ERR_REVISION_CONFLICT,
        &RID,
        "current generation 4",
    )
    .unwrap();
    let f = Fwd::answering(Forwarded::Answered(stale.clone()));
    let r = route(&patch(Some(2), &body_json()), &f);
    assert_eq!(r, stale);
    assert_eq!(r.status, 412);
    let f = Fwd::answering(Forwarded::NotSent);
    assert_eq!(
        route(&patch(Some(2), &body_json()), &f),
        refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &RID)
    );
}
