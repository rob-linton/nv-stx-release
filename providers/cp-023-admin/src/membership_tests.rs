//! S6.23 M9-2: CP-023's membership handlers over a stand-in CP-019 behind the agent (the inner requests it saw and how
//! it answers). Security-relevant (authz): each DENY is paired with the ALLOW of the same fixture.
//!
//! - ALLOW: a system principal at the dispatch's cluster reads the view and declares a node; the declare's inner
//!   request carries fields 4, 9 and 14, the `If-Match` (0 for `"r0"`) and the body unchanged, no field 3, and its 200
//!   passes only with the infrastructure stream's T2 `AuditRef`.
//! - DENY (each with nothing forwarded): a tenant principal, a chain other than the authority's own cluster, and a
//!   declare with no `If-Match`, no field 9 or no field 14.
//! - Outcome: a 200 with no infrastructure row (or a namespace T1 row), CP-019's ambiguous commit and a forward with no
//!   answer are `ERR_OUTCOME_UNKNOWN`, reconciled by the key fingerprint; CP-019's refusals pass through.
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
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const PSG: u64 = 7;
const BODY: &str = r#"{"node_id":"nd_01h00000000000000000000035"}"#;

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: CLUSTER.to_vec(),
    }
}

/// Field 4 as the agent fills it: a user homed in `home` (empty: the system home).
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

fn request(operation: &str, if_match: Option<u64>) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: operation.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }],
        if_match,
        body: if operation != OP_GET {
            BODY.as_bytes().to_vec()
        } else {
            Vec::new()
        },
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(principal(&[])),
        idempotency: (operation != OP_GET).then(|| dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: PSG,
        development_epoch: 0,
        path_params: Vec::new(),
        query: Vec::new(),
        kms_admin: None,
        lent_ids: Vec::new(),
    }
}

/// An encoded SEAM-18 `AuditRef` on the infrastructure stream (system scope, T2, partition 0) at `seq`.
fn infra(seq: u64) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::System as i32,
                node_id: Vec::new(),
                tenant_id: Vec::new(),
                namespace_id: Vec::new(),
            }),
            stream_kind: StreamKind::T2 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Head(HeadPosition { seq })),
    })
}

/// A namespace T1 `AuditRef` (the wrong stream for this route).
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
                tenant_id: vec![0x61; 16],
                namespace_id: vec![0x81; 16],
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

/// CP-019's 200 at revision `r`, as storage renders a declare.
fn ok(r: u64, audit_ref: Vec<u8>) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: format!(
            r#"{{"node_id":"nd_01h00000000000000000000035","state":"declared_api","etag":"\"r{r}\""}}"#
        )
        .into_bytes(),
        etag_revision: Some(r),
        audit_ref,
    }
}

/// A stand-in CP-019 behind the agent: the inner requests it saw, and one answer for each.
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

/// ALLOW: a system principal's declare with `"r0"` (If-Match 0) reaches CP-019 as `metadata.cluster_membership.declare`
/// with the caller's fields unchanged, and CP-019's 200 with the infrastructure row passes through as is (revision 1,
/// "r1"). The GET reaches `metadata.cluster_membership.get` with no field 9 and passes its view through.
#[test]
fn s623_m9_2_a_system_principal_declares_and_reads_through_cp019() {
    let fwd = Fwd::answering(Forwarded::Answered(ok(1, infra(5))));
    let req = request(OP_DECLARE, Some(0));
    let r = route(&req, &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(1)));
    assert_eq!(r.audit_ref, infra(5));
    let seen = fwd.seen.borrow();
    let inner = &seen[0];
    assert_eq!(inner.operation, INNER_DECLARE);
    assert_eq!(inner.if_match, Some(0), "\"r0\": no record");
    assert_eq!(inner.body, BODY.as_bytes());
    assert_eq!(
        (
            &inner.principal,
            &inner.idempotency,
            inner.principal_state_generation,
            &inner.target_chain,
            &inner.request_id
        ),
        (
            &req.principal,
            &req.idempotency,
            PSG,
            &req.target_chain,
            &req.request_id
        )
    );
    assert!(inner.authority.is_none(), "the provider adds no authority");
    let view = DispatchResponse {
        status: 200,
        body: br#"{"cluster_epoch":"0","protocol_floor":0,"members":[],"etag":"\"r0\""}"#.to_vec(),
        etag_revision: Some(0),
        audit_ref: Vec::new(),
    };
    let fwd = Fwd::answering(Forwarded::Answered(view.clone()));
    let r = route(&request(OP_GET, None), &fwd);
    assert_eq!(r, view);
    assert_eq!(fwd.seen.borrow()[0].operation, INNER_GET);
    assert!(fwd.seen.borrow()[0].idempotency.is_none());
}

/// R17/R18 DENY (authz): a tenant principal is `AUZ_DENIED` before anything is sent, for the declare and for the read;
/// a chain other than exactly `[Cluster(the authority's cluster)]` (a tenant scope, another cluster, two scopes) is
/// refused as a host defect, nothing sent. PRESERVE: the system principal on the same fixture is forwarded (above).
#[test]
fn s623_m9_2_a_tenant_principal_or_another_target_is_refused_before_anything_is_sent() {
    for op in [OP_DECLARE, OP_GET] {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = request(op, Some(0));
        req.principal = Some(principal(&[0x61; 16]));
        assert_eq!(detail_code(&route(&req, &fwd)), "AUZ_DENIED", "{op}");
        assert_eq!(fwd.sent(), 0, "{op}: nothing forwarded");
        for chain in [
            vec![ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: vec![0x61; 16],
            }],
            vec![ScopeRef {
                kind: ScopeKind::Cluster as i32,
                id: vec![0x0d; 16],
            }],
            vec![
                ScopeRef {
                    kind: ScopeKind::Cluster as i32,
                    id: CLUSTER.to_vec(),
                };
                2
            ],
        ] {
            let fwd = Fwd::answering(Forwarded::NotSent);
            let mut req = request(op, Some(0));
            req.target_chain = chain;
            assert_eq!(
                detail_code(&route(&req, &fwd)),
                "ERR_MALFORMED_MESSAGE",
                "{op}"
            );
            assert_eq!(fwd.sent(), 0);
        }
    }
}

/// The declare's own inputs, DENY: no `If-Match` is 428, no field 9 or a field 14 of 0 is malformed; nothing sent.
#[test]
fn s623_m9_2_a_declare_needs_its_tag_key_and_generation() {
    let fwd = Fwd::answering(Forwarded::NotSent);
    let r = route(&request(OP_DECLARE, None), &fwd);
    assert_eq!(
        (r.status, detail_code(&r)),
        (428, "ERR_PRECONDITION_REQUIRED".into())
    );
    let mut no_key = request(OP_DECLARE, Some(0));
    no_key.idempotency = None;
    let mut no_generation = request(OP_DECLARE, Some(0));
    no_generation.principal_state_generation = 0;
    for req in [no_key, no_generation] {
        assert_eq!(detail_code(&route(&req, &fwd)), "ERR_MALFORMED_MESSAGE");
    }
    assert_eq!(fwd.sent(), 0);
}

/// SEAM-17 INV-MGT-12: a 200 without the infrastructure row, or with a namespace T1 row, is `ERR_OUTCOME_UNKNOWN`
/// reconciled by the key fingerprint, as are CP-019's ambiguous commit and a forward with no answer; a forward never
/// sent is `ERR_DEPENDENCY_UNAVAILABLE`; CP-019's refusal (412) passes through unchanged.
#[test]
fn s623_m9_2_a_declare_without_its_infrastructure_row_is_outcome_unknown() {
    for answer in [
        Forwarded::Answered(ok(1, Vec::new())),
        Forwarded::Answered(ok(1, t1())),
        Forwarded::Answered(ok(1, infra(0))),
        Forwarded::Answered(
            dispatch::problem_response_reconciled(
                nv_stx_errors::md::MD_AMBIGUOUS_COMMIT,
                &RID,
                Some(nv_stx_errors::map::problem::ProblemReconcile {
                    kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                    id: "ci_01h00000000000000000000077".to_owned(),
                }),
            )
            .unwrap(),
        ),
        Forwarded::Unknown,
    ] {
        let fwd = Fwd::answering(answer);
        let r = route(&request(OP_DECLARE, Some(0)), &fwd);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
        let p = serde_json::from_slice::<serde_json::Value>(&r.body).unwrap();
        assert_eq!(p["reconcile"]["kind"], "idempotency");
        assert_eq!(p["reconcile"]["id"], "a1b2c3d401020304");
    }
    let fwd = Fwd::answering(Forwarded::NotSent);
    assert_eq!(
        detail_code(&route(&request(OP_DECLARE, Some(0)), &fwd)),
        "ERR_DEPENDENCY_UNAVAILABLE"
    );
    let stale = dispatch::problem_response(err::ERR_REVISION_CONFLICT, &RID).unwrap();
    let fwd = Fwd::answering(Forwarded::Answered(stale.clone()));
    assert_eq!(route(&request(OP_DECLARE, Some(0)), &fwd), stale);
}

/// S6.23 M9-2b (R28) ALLOW: a system principal's drain and remove reach CP-019 as `metadata.cluster_membership.drain`
/// and `.remove` with the caller's fields unchanged, and CP-019's 200 with the infrastructure row passes through. DENY
/// (nothing forwarded): a tenant principal, no `If-Match`, no field 9. Outcome: a 2xx without the infrastructure row is
/// `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; CP-019's 409 passes through unchanged.
#[test]
fn s623_m9_2b_drain_and_remove_forward_to_cp019_under_the_declare_rules() {
    assert!(serves(OP_DRAIN) && serves(OP_REMOVE));
    for (op, inner_op) in [(OP_DRAIN, INNER_DRAIN), (OP_REMOVE, INNER_REMOVE)] {
        let fwd = Fwd::answering(Forwarded::Answered(ok(8, infra(5))));
        let req = request(op, Some(7));
        let r = route(&req, &fwd);
        assert_eq!((r.status, r.etag_revision), (200, Some(8)), "{op}");
        let inner = fwd.seen.borrow()[0].clone();
        assert_eq!(inner.operation, inner_op);
        assert_eq!(
            (
                inner.if_match,
                &inner.idempotency,
                inner.principal_state_generation
            ),
            (Some(7), &req.idempotency, PSG)
        );

        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut tenant = request(op, Some(7));
        tenant.principal = Some(principal(&[0x61; 16]));
        assert_eq!(detail_code(&route(&tenant, &fwd)), "AUZ_DENIED", "{op}");
        let r = route(&request(op, None), &fwd);
        assert_eq!(r.status, 428, "{op}");
        let mut no_key = request(op, Some(7));
        no_key.idempotency = None;
        assert_eq!(
            detail_code(&route(&no_key, &fwd)),
            "ERR_MALFORMED_MESSAGE",
            "{op}"
        );
        assert_eq!(fwd.sent(), 0, "{op}: nothing forwarded");

        let fwd = Fwd::answering(Forwarded::Answered(ok(8, Vec::new())));
        let r = route(&request(op, Some(7)), &fwd);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN", "{op}");
        let illegal = dispatch::problem_response_detailed(
            nv_stx_errors::dm::DM_ILLEGAL_TRANSITION,
            &RID,
            "the last Active member",
        )
        .unwrap();
        let fwd = Fwd::answering(Forwarded::Answered(illegal.clone()));
        assert_eq!(route(&request(op, Some(7)), &fwd), illegal, "{op}");
    }
}
