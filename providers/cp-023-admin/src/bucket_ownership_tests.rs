//! S4.19 T3: CP-023's bucket ownership handler over a stand-in CP-019 behind the agent.
//!
//! - ALLOW: a principal of the chain's tenant transfers; the inner request carries fields 4, 6, 9 and 14, the revision
//!   and the body unchanged, no field 3 and no role, and its 200 passes only with this namespace's T1 `AuditRef`.
//! - DENY (tenancy, each with nothing forwarded): a principal of another tenant and a system principal get the
//!   concealed not-found (the missing-bucket answer); no `If-Match` (428), `"r0"` (412), no field 6, 9 or 14.
//! - Outcome: a 200 with no T1 row (or another namespace's) and CP-019's ambiguous commit are `ERR_OUTCOME_UNKNOWN`;
//!   a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`; CP-019's refusals pass through unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_errors::{auz, md};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const PSG: u64 = 7;
const BODY: &str = r#"{"new_owner_principal_id":"pr_01h0000000000000000000005b"}"#;

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: &[u8]) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster()),
    }
}

fn sref(kind: ScopeKind, id: [u8; 16]) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: id.to_vec(),
    }
}

fn bucket_text() -> String {
    nv_stx_types::id::BucketId::from_bytes([0x3b; 16])
        .unwrap()
        .to_text()
}

fn request(if_match: Option<u64>) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION.into(),
        target_chain: vec![
            sref(ScopeKind::Tenant, TENANT),
            sref(ScopeKind::Namespace, NS),
        ],
        path_params: vec![dispatch::PathParam {
            name: "bucket_id".into(),
            value: bucket_text(),
        }],
        if_match,
        body: BODY.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(principal(&TENANT)),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: PSG,
        kms_admin: None,
        lent_ids: Vec::new(),
        query: Vec::new(),
        development_epoch: 0,
    }
}

/// An encoded SEAM-18 T1 `AuditRef` in namespace `(tenant, ns)`.
fn t1(tenant: [u8; 16], ns: [u8; 16]) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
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

/// Storage's 200 at policy generation `g`.
fn ok(g: u64, audit_ref: Vec<u8>) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: format!(
            r#"{{"bucket_id":"{}","owner_principal_id":"pr_01h0000000000000000000005b","etag":"\"r{g}\""}}"#,
            bucket_text()
        )
        .into_bytes(),
        etag_revision: Some(g),
        audit_ref,
    }
}

/// A stand-in CP-019 behind the agent: the inner requests it saw, and one answer.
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
    fn sent(&self) -> usize {
        self.seen.borrow().len()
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

fn detail_code(r: &DispatchResponse) -> String {
    serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// ALLOW: the inner request is the dispatch's own, renamed, with field 6, the revision unshifted and the body
/// unchanged; storage's 200 with this namespace's T1 row is the answer as is.
#[test]
fn s419_t3_allow_a_transfer_carries_the_callers_fields_and_the_bucket() {
    let fwd = Fwd::answering(Forwarded::Answered(ok(2, t1(TENANT, NS))));
    let req = request(Some(1));
    let r = route(&req, &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert_eq!(r.audit_ref, t1(TENANT, NS));
    let seen = fwd.seen.borrow();
    let inner = &seen[0];
    assert_eq!(inner.operation, INNER_OPERATION);
    assert_eq!(inner.if_match, Some(1));
    assert_eq!(inner.path_params, req.path_params);
    assert_eq!(inner.body, BODY.as_bytes());
    assert_eq!(
        (
            &inner.principal,
            &inner.idempotency,
            inner.principal_state_generation
        ),
        (&req.principal, &req.idempotency, PSG)
    );
    assert!(inner.authority.is_none(), "the provider adds no authority");
    assert_eq!(
        (&inner.request_id, &inner.target_chain),
        (&req.request_id, &req.target_chain)
    );
}

/// SEAM-14 condition 2 (tenancy deny/allow): a principal of another tenant, or the system, gets exactly the
/// missing-bucket answer (the concealed not-found) with nothing sent; the tenant's own principal is forwarded (above).
#[test]
fn s419_t3_deny_another_tenants_caller_with_the_missing_bucket_answer() {
    // the answer storage gives for a bucket that does not exist (CP-019's ERR_CONCEALED_NOT_FOUND), byte for byte
    let missing = dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap();
    assert_eq!(missing.status, 404);
    for home in [&[0x62; 16][..], &[][..]] {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = request(Some(1));
        req.principal = Some(principal(home));
        let r = route(&req, &fwd);
        assert_eq!(r, missing, "{home:?}");
        assert_eq!(fwd.sent(), 0);
    }
}

/// DENY before anything is sent: no `If-Match` (428), `"r0"` (412), no field 6 or another one, no field 9 or 14.
#[test]
fn s419_t3_deny_a_request_without_its_preconditions_before_anything_is_sent() {
    type Mutation = fn(&mut DispatchRequest);
    let cases: [(&str, Mutation, &str); 6] = [
        (
            "no If-Match",
            |r| r.if_match = None,
            "ERR_PRECONDITION_REQUIRED",
        ),
        ("r0", |r| r.if_match = Some(0), "ERR_REVISION_CONFLICT"),
        (
            "no field 6",
            |r| r.path_params.clear(),
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "another field 6",
            |r| r.path_params[0].name = "policy_id".into(),
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no field 9",
            |r| r.idempotency = None,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "no field 14",
            |r| r.principal_state_generation = 0,
            "ERR_MALFORMED_MESSAGE",
        ),
    ];
    for (why, f, want) in cases {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = request(Some(1));
        f(&mut req);
        let r = route(&req, &fwd);
        assert_eq!(detail_code(&r), want, "{why}");
        assert_eq!(fwd.sent(), 0, "{why}");
    }
}

/// Outcome: a 200 with no T1 row, another namespace's or no revision, CP-019's ambiguous commit and a forward with no
/// answer are `ERR_OUTCOME_UNKNOWN`; one never sent is `ERR_DEPENDENCY_UNAVAILABLE`; refusals pass through.
#[test]
fn s419_t3_an_unproven_200_is_unknown_and_refusals_pass_through() {
    let mut no_rev = ok(2, t1(TENANT, NS));
    no_rev.etag_revision = None;
    for (why, f) in [
        ("no T1 row", Forwarded::Answered(ok(2, Vec::new()))),
        (
            "another namespace's row",
            Forwarded::Answered(ok(2, t1(TENANT, [0x82; 16]))),
        ),
        ("no revision", Forwarded::Answered(no_rev)),
        (
            "ambiguous commit",
            Forwarded::Answered(
                dispatch::problem_response_reconciled(
                    md::MD_AMBIGUOUS_COMMIT,
                    &RID,
                    Some(nv_stx_errors::map::problem::ProblemReconcile {
                        kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                        id: "ci_01h00000000000000000000077".to_owned(),
                    }),
                )
                .unwrap(),
            ),
        ),
        ("no answer", Forwarded::Unknown),
    ] {
        let r = route(&request(Some(1)), &Fwd::answering(f));
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN", "{why}");
    }
    let r = route(&request(Some(1)), &Fwd::answering(Forwarded::NotSent));
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    for code in [
        auz::AUZ_DENIED,
        auz::AUZ_NOT_FOUND,
        err::ERR_REVISION_CONFLICT,
        err::ERR_FEATURE_PLANNED,
    ] {
        let refusal = dispatch::problem_response(code, &RID).unwrap();
        let r = route(
            &request(Some(1)),
            &Fwd::answering(Forwarded::Answered(refusal.clone())),
        );
        assert_eq!(r, refusal, "{code}");
    }
}
