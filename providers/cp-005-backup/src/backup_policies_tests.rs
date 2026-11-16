#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const PSG: u64 = 7;
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const POLICY: [u8; 16] = [0xb1; 16];
const REPO: [u8; 16] = [0xb2; 16];

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

fn principal(home: [u8; 16]) -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: PRINCIPAL.to_vec(),
        kind: dispatch::PrincipalKind::LocalUser as i32,
        home_tenant_id: home.to_vec(),
        credential_id: vec![0x6c; 16],
        credential_generation: 1,
        authority: Some(cluster()),
    }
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

const LOOPBACK: &str =
    r#"{"destination":{"kind":"development_loopback","bucket":"bak","prefix":"site-a"}}"#;

/// The route's dispatch as the agent sends it, on a node in development (epoch 3).
fn request(body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OPERATION.into(),
        target_chain: chain(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        authority: Some(cluster()),
        principal: Some(principal(TENANT)),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        development_epoch: 3,
        principal_state_generation: PSG,
        ..DispatchRequest::default()
    }
}

/// An encoded T1 `AuditRef` in namespace `(tenant, ns)`.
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

fn created_body() -> Vec<u8> {
    format!(
        r#"{{"policy_id":"{}","repository_id":"{}"}}"#,
        BackupPolicyId::from_bytes(POLICY).unwrap().to_text(),
        RepositoryId::from_bytes(REPO).unwrap().to_text()
    )
    .into_bytes()
}

/// A stand-in storage behind the agent: the inner requests it saw and its one answer.
struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: fn() -> Forwarded,
}

impl Fwd {
    fn new(answer: fn() -> Forwarded) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer,
        }
    }
}

impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        (self.answer)()
    }
}

fn stored() -> Forwarded {
    Forwarded::Answered(DispatchResponse {
        status: 201,
        body: created_body(),
        etag_revision: Some(1),
        audit_ref: t1(TENANT, NS),
    })
}

fn code_of(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"]
        .as_str()
        .or_else(|| p["code"].as_str())
        .unwrap()
        .to_owned()
}

/// ALLOW: a development loopback on a node in development is forwarded once as `metadata.backup_policy.create` with
/// the open dispatch's ID, chain, deadline and fields 4, 9 and 14 unchanged, no field 3 or 13, the intervals defaulted
/// to SEAM-24 §3.5.1's (3600 s, 86,400 s) and written explicitly; storage's 201 becomes the public view with explicit
/// no encryption, revision 1 and storage's audit reference unchanged.
#[test]
fn s418_b4_step7_a_loopback_in_development_is_forwarded_and_answered() {
    let fwd = Fwd::new(stored);
    let req = request(LOOPBACK);
    let r = create(&req, &fwd);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, Some(1));
    assert_eq!(r.audit_ref, t1(TENANT, NS));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        v["policy_id"],
        BackupPolicyId::from_bytes(POLICY).unwrap().to_text()
    );
    assert_eq!(
        v["repository_id"],
        RepositoryId::from_bytes(REPO).unwrap().to_text()
    );
    assert_eq!(v["destination"]["kind"], "development_loopback");
    assert_eq!(v["destination"]["bucket"], "bak");
    assert_eq!(v["destination"]["prefix"], "site-a");
    assert_eq!(v["interval_s"], 3600);
    assert_eq!(v["verify_every_s"], 86_400);
    assert_eq!(v["backup_encryption"]["kind"], "none");
    assert_eq!(v["revision"], "1");
    let seen = fwd.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(inner.operation, INNER_OPERATION);
    assert_eq!(inner.request_id, req.request_id);
    assert_eq!(inner.target_chain, req.target_chain);
    assert_eq!(inner.principal, req.principal);
    assert_eq!(inner.idempotency, req.idempotency);
    assert_eq!(inner.principal_state_generation, PSG);
    assert_eq!(inner.deadline_unix_ms, req.deadline_unix_ms);
    assert!(inner.authority.is_none(), "the provider adds no authority");
    assert_eq!(
        inner.development_epoch, 0,
        "storage judges development itself"
    );
    assert_eq!(inner.if_match, None);
    let body: serde_json::Value = serde_json::from_slice(&inner.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "destination": {"kind": "development_loopback", "bucket": "bak", "prefix": "site-a"},
            "interval_s": 3600,
            "verify_every_s": 86_400,
        })
    );
}

/// ALLOW: explicit intervals at their bounds are forwarded as given.
#[test]
fn s418_b4_step7_explicit_intervals_at_the_bounds_are_kept() {
    let fwd = Fwd::new(stored);
    let body = r#"{"destination":{"kind":"development_loopback","bucket":"bak","prefix":""},"interval_s":604800,"verify_every_s":1}"#;
    assert_eq!(create(&request(body), &fwd).status, 201);
    let inner: serde_json::Value = serde_json::from_slice(&fwd.seen.borrow()[0].body).unwrap();
    assert_eq!(inner["interval_s"], 604_800);
    assert_eq!(inner["verify_every_s"], 1);
}

/// DENY, nothing forwarded (the open question's answer): a development loopback when field 13 says the node is not
/// in development; a kind other than `development_loopback` (on any node).
#[test]
fn s418_b4_step7_not_qualified_destinations_forward_nothing() {
    let mut prod = request(LOOPBACK);
    prod.development_epoch = 0;
    let s3 = request(r#"{"destination":{"kind":"s3","bucket":"bak","prefix":""}}"#);
    for (why, req) in [("production node", prod), ("another kind", s3)] {
        let fwd = Fwd::new(stored);
        let r = create(&req, &fwd);
        assert_eq!(code_of(&r), "BAK_DESTINATION_NOT_QUALIFIED", "{why}");
        assert!(fwd.seen.borrow().is_empty(), "{why}");
    }
}

/// DENY, nothing forwarded: an unknown field (top level or in the destination), a missing destination, a short or
/// long interval, a zero verify interval are `MGT_FIELD_INVALID`.
#[test]
fn s418_b4_step7_malformed_bodies_forward_nothing() {
    for body in [
        r#"{"destination":{"kind":"development_loopback","bucket":"b","prefix":""},"extra":1}"#,
        r#"{"destination":{"kind":"development_loopback","bucket":"b","prefix":"","credential":"x"}}"#,
        r#"{"interval_s":3600}"#,
        r#"{"destination":{"kind":"development_loopback","bucket":"b","prefix":""},"interval_s":299}"#,
        r#"{"destination":{"kind":"development_loopback","bucket":"b","prefix":""},"interval_s":604801}"#,
        r#"{"destination":{"kind":"development_loopback","bucket":"b","prefix":""},"verify_every_s":0}"#,
        "not json",
    ] {
        let fwd = Fwd::new(stored);
        let r = create(&request(body), &fwd);
        assert_eq!(code_of(&r), "MGT_FIELD_INVALID", "{body}");
        assert!(fwd.seen.borrow().is_empty(), "{body}");
    }
}

/// DENY, nothing forwarded: a principal of another tenant is `AUZ_DENIED` (the pre-check); a dispatch without the
/// agent's fields 3, 4, 9 or 14, or with another chain, is malformed.
#[test]
fn s418_b4_step7_caller_refusals_forward_nothing() {
    let mut foreign = request(LOOPBACK);
    foreign.principal = Some(principal([0x62; 16]));
    let fwd = Fwd::new(stored);
    assert_eq!(code_of(&create(&foreign, &fwd)), "AUZ_DENIED");
    let strip: [fn(&mut DispatchRequest); 5] = [
        |r| r.authority = None,
        |r| r.principal = None,
        |r| r.idempotency = None,
        |r| r.principal_state_generation = 0,
        |r| {
            r.target_chain.pop();
        },
    ];
    for (i, f) in strip.iter().enumerate() {
        let mut r = request(LOOPBACK);
        f(&mut r);
        assert_eq!(
            code_of(&create(&r, &fwd)),
            "ERR_MALFORMED_MESSAGE",
            "case {i}"
        );
    }
    assert!(fwd.seen.borrow().is_empty());
}

/// The answer rules. A forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`; one with no answer, a 201 without this
/// namespace's T1 audit reference (none, or another namespace's), a 201 naming no IDs, and storage's
/// `MD_AMBIGUOUS_COMMIT` are `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; storage's other refusals pass
/// through as they are.
#[test]
fn s418_b4_step7_storage_answers_are_never_a_false_success() {
    let not_sent = || Forwarded::NotSent;
    let r = create(&request(LOOPBACK), &Fwd::new(not_sent));
    assert_eq!(code_of(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    let fp_hex: String = FP.iter().map(|b| format!("{b:02x}")).collect();
    let unknowns: [fn() -> Forwarded; 5] = [
        || Forwarded::Unknown,
        || {
            Forwarded::Answered(DispatchResponse {
                status: 201,
                body: created_body(),
                etag_revision: Some(1),
                audit_ref: Vec::new(),
            })
        },
        || {
            Forwarded::Answered(DispatchResponse {
                status: 201,
                body: created_body(),
                etag_revision: Some(1),
                audit_ref: t1(TENANT, [0x82; 16]),
            })
        },
        || {
            Forwarded::Answered(DispatchResponse {
                status: 201,
                body: br#"{"policy_id":"x"}"#.to_vec(),
                etag_revision: Some(1),
                audit_ref: t1(TENANT, NS),
            })
        },
        || {
            // as storage renders it: reconciled by the CommitId (operator audience), never shown as it is
            Forwarded::Answered(
                dispatch::problem_response_reconciled(
                    nv_stx_errors::md::MD_AMBIGUOUS_COMMIT,
                    &RID,
                    Some(nv_stx_errors::map::problem::ProblemReconcile {
                        kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                        id: "cm_0000000000000000000000000".into(),
                    }),
                )
                .unwrap(),
            )
        },
    ];
    for (i, a) in unknowns.into_iter().enumerate() {
        let r = create(&request(LOOPBACK), &Fwd::new(a));
        assert_eq!(code_of(&r), "ERR_OUTCOME_UNKNOWN", "case {i}");
        let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(p["reconcile"]["id"], fp_hex.as_str(), "case {i}");
    }
    let concealed = || {
        Forwarded::Answered(dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap())
    };
    let passed = create(&request(LOOPBACK), &Fwd::new(concealed));
    assert_eq!(
        passed,
        dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap()
    );
}
