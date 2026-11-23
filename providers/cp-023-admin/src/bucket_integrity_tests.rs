//! q143 PR 3: CP-023's bucket-integrity handlers over a stand-in CP-019 behind the agent (the inner requests it saw and
//! how it answers).
//!
//! - ALLOW: a principal of the target's tenant reads the setting and sets it; the inner request carries fields 4, 9 and
//!   14, the `If-Match` revision as it is, and SEAM-03's `BucketRecord` form of the bucket and flag (no field 3, no
//!   field 6, no role); the view's revision and ETag are the bucket policy generation; a write's 200 passes only with
//!   this namespace's T1 `AuditRef`.
//! - DENY (authz and tenancy, each with nothing forwarded): a principal of another tenant, a system principal, the
//!   pre-check's refusal; a write without `If-Match` (428), with an unknown body member or a non-boolean (422 shape),
//!   without field 9; a request whose field 6 is not exactly one `bucket_id`.
//! - Outcome: a 200 with no T1 row (or another namespace's) and CP-019's ambiguous commit are `ERR_OUTCOME_UNKNOWN`; a
//!   forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`; CP-019's `ERR_REVISION_CONFLICT` (412) passes through.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_mgmt_api::dispatch::{PathParam, ScopeKind, ScopeRef};

use super::*;
use crate::security_profile::TenantHomePrecheck;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const BUCKET: [u8; 16] = [0x30; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const PSG: u64 = 7;

fn cluster() -> dispatch::AuthorityScope {
    dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: vec![0x0c; 16],
    }
}

/// Field 4 as the agent fills it: a user homed in `home` (empty: the system home).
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

fn bucket_text() -> String {
    BucketId::from_bytes(BUCKET).unwrap().to_string()
}

fn request(operation: &str, if_match: Option<u64>, body: &str) -> DispatchRequest {
    let write = operation == OP_UPDATE;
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
        path_params: vec![PathParam {
            name: "bucket_id".into(),
            value: bucket_text(),
        }],
        if_match,
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(principal(&TENANT)),
        idempotency: write.then(|| dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: PSG,
        query: Vec::new(),
        development_epoch: 0,
        kms_admin: None,
        lent_ids: Vec::new(),
    }
}

fn put(flag: &str) -> DispatchRequest {
    request(
        OP_UPDATE,
        Some(4),
        &format!(r#"{{"require_whole_sha256":{flag}}}"#),
    )
}

/// An encoded SEAM-18 T1 `AuditRef` in namespace `(TENANT, ns)`.
fn t1(ns: [u8; 16]) -> Vec<u8> {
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

/// CP-019's 200: the bucket and flag in the record form, the generation as the revision.
fn ok(flag: bool, generation: u64, audit: Vec<u8>) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: prost::Message::encode_to_vec(&BucketRecord {
            bucket_id: BUCKET.to_vec(),
            require_whole_sha256: flag,
            ..BucketRecord::default()
        }),
        etag_revision: Some(generation),
        audit_ref: audit,
    }
}

/// A stand-in CP-019 behind the agent: records the inner requests and answers `answer`.
struct Fwd {
    seen: RefCell<Vec<DispatchRequest>>,
    answer: fn() -> Forwarded,
}
impl Fwd {
    fn answering(answer: fn() -> Forwarded) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            answer,
        }
    }
    fn sent(&self) -> usize {
        self.seen.borrow().len()
    }
}
impl MetadataForward for Fwd {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        self.seen.borrow_mut().push(inner.clone());
        (self.answer)()
    }
}

struct Refuse;
impl ProfileAuthorizer for Refuse {
    fn may_update(&self, _: &PrincipalContext, _: &ProfileTarget) -> Result<(), ErrorCode> {
        Err(nv_stx_errors::auz::AUZ_DENIED)
    }
}

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

fn inner_record(r: &DispatchRequest) -> BucketRecord {
    prost::Message::decode(r.body.as_slice()).unwrap()
}

/// ALLOW: the tenant's principal sets the flag. The inner request is CP-019's update with the caller's fields 4, 9 and
/// 14, the If-Match revision unchanged, no field 3 or 6, and the bucket and flag as SEAM-03's record form; the answer is
/// the view with revision and ETag the generation, and the T1 reference passed on.
#[test]
fn q143_allow_a_set_forwards_the_bucket_and_flag_and_answers_the_view() {
    let fwd = Fwd::answering(|| Forwarded::Answered(ok(true, 5, t1(NS))));
    let r = route(&put("true"), &TenantHomePrecheck, &fwd);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.etag_revision, Some(5));
    assert_eq!(r.audit_ref, t1(NS));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "namespace_id": NamespaceId::from_bytes(NS).unwrap().to_string(),
            "bucket_id": bucket_text(),
            "require_whole_sha256": true,
            "revision": "5",
        })
    );
    let seen = fwd.seen.borrow();
    let [inner] = seen.as_slice() else {
        panic!("one forward")
    };
    assert_eq!(inner.operation, INNER_UPDATE);
    assert_eq!(inner.if_match, Some(4));
    assert_eq!(inner.principal_state_generation, PSG);
    assert!(inner.idempotency.is_some() && inner.principal.is_some());
    assert!(inner.authority.is_none() && inner.path_params.is_empty());
    assert_eq!(
        inner_record(inner),
        BucketRecord {
            bucket_id: BUCKET.to_vec(),
            require_whole_sha256: true,
            ..BucketRecord::default()
        }
    );
    drop(seen);
    // a clear forwards the bare bucket ID (field 12 absent)
    let fwd = Fwd::answering(|| Forwarded::Answered(ok(false, 6, t1(NS))));
    let r = route(&put("false"), &TenantHomePrecheck, &fwd);
    assert_eq!(r.status, 200);
    assert!(!inner_record(&fwd.seen.borrow()[0]).require_whole_sha256);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["require_whole_sha256"], false);
}

/// ALLOW: the tenant's principal reads the setting: the inner read carries no If-Match and no idempotency binding, the
/// view's revision and ETag are the generation. DENY (tenancy, nothing forwarded): a principal of another tenant and a
/// system principal.
#[test]
fn q143_the_read_reaches_cp019_for_the_buckets_own_tenant_only() {
    let fwd = Fwd::answering(|| Forwarded::Answered(ok(true, 3, Vec::new())));
    let r = route(&request(OP_GET, None, ""), &TenantHomePrecheck, &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(3)));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        (v["require_whole_sha256"].as_bool(), v["revision"].as_str()),
        (Some(true), Some("3"))
    );
    let seen = fwd.seen.borrow();
    assert_eq!(seen[0].operation, INNER_GET);
    assert_eq!(
        (seen[0].if_match, seen[0].idempotency.as_ref()),
        (None, None)
    );
    assert!(!inner_record(&seen[0]).require_whole_sha256);
    drop(seen);
    for home in [&[0x62; 16][..], &[]] {
        for op in [OP_GET, OP_UPDATE] {
            let fwd = Fwd::answering(|| Forwarded::NotSent);
            let mut req = if op == OP_GET {
                request(OP_GET, None, "")
            } else {
                put("true")
            };
            req.principal = Some(principal(home));
            assert_eq!(
                detail_code(&route(&req, &TenantHomePrecheck, &fwd)),
                "AUZ_DENIED",
                "{op} {home:?}"
            );
            assert_eq!(fwd.sent(), 0);
        }
    }
}

/// DENY, nothing forwarded: the pre-check's refusal; no If-Match (428); an unknown member, a non-boolean, a missing
/// member (the shape refusal); no field 9; field 6 empty, renamed or not a BucketId.
#[test]
fn q143_deny_a_write_outside_its_shape_forwards_nothing() {
    let fwd = Fwd::answering(|| Forwarded::NotSent);
    assert_eq!(
        detail_code(&route(&put("true"), &Refuse, &fwd)),
        "AUZ_DENIED"
    );
    assert_eq!(
        detail_code(&route(
            &request(OP_UPDATE, None, r#"{"require_whole_sha256":true}"#),
            &TenantHomePrecheck,
            &fwd
        )),
        "ERR_PRECONDITION_REQUIRED"
    );
    for body in [
        r#"{"require_whole_sha256":true,"mode":"strict"}"#,
        r#"{"require_whole_sha256":"true"}"#,
        r#"{"require_whole_sha256":1}"#,
        r#"{}"#,
        "",
    ] {
        assert_eq!(
            detail_code(&route(
                &request(OP_UPDATE, Some(4), body),
                &TenantHomePrecheck,
                &fwd
            )),
            "MGT_FIELD_INVALID",
            "{body}"
        );
    }
    let mut no_key = put("true");
    no_key.idempotency = None;
    assert_eq!(
        detail_code(&route(&no_key, &TenantHomePrecheck, &fwd)),
        "ERR_MALFORMED_MESSAGE"
    );
    type Mutation = fn(&mut DispatchRequest);
    let params: [Mutation; 3] = [
        |r| r.path_params.clear(),
        |r| r.path_params[0].name = "policy_id".into(),
        |r| r.path_params[0].value = "bk_nope".into(),
    ];
    for f in params {
        for mut req in [put("true"), request(OP_GET, None, "")] {
            f(&mut req);
            assert_eq!(
                detail_code(&route(&req, &TenantHomePrecheck, &fwd)),
                "ERR_MALFORMED_MESSAGE"
            );
        }
    }
    assert_eq!(fwd.sent(), 0);
}

/// Outcome: a 200 with no T1 reference, or another namespace's, and CP-019's ambiguous commit are outcome unknown
/// (never a success); a forward never sent is unavailability; CP-019's stale-revision refusal passes through.
#[test]
fn q143_a_write_without_its_t1_row_is_outcome_unknown_and_refusals_pass_through() {
    for answer in [
        (|| Forwarded::Answered(ok(true, 5, Vec::new()))) as fn() -> Forwarded,
        || Forwarded::Answered(ok(true, 5, t1([0x82; 16]))),
        || {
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
            )
        },
        || Forwarded::Unknown,
    ] {
        let r = route(&put("true"), &TenantHomePrecheck, &Fwd::answering(answer));
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    let r = route(
        &put("true"),
        &TenantHomePrecheck,
        &Fwd::answering(|| Forwarded::NotSent),
    );
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    let r = route(
        &put("true"),
        &TenantHomePrecheck,
        &Fwd::answering(|| {
            Forwarded::Answered(
                dispatch::problem_response(err::ERR_REVISION_CONFLICT, &RID).unwrap(),
            )
        }),
    );
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (412, "ERR_REVISION_CONFLICT")
    );
}

/// The provider's dispatch table sends both operations here: a routed `DISPATCH` of the write reaches the stand-in
/// CP-019.
#[test]
fn q143_the_providers_route_table_serves_the_integrity_operations() {
    assert!(serves(OP_GET) && serves(OP_UPDATE));
    assert!(!serves("namespaces.limits.update"));
    let fwd = Fwd::answering(|| Forwarded::Answered(ok(true, 2, t1(NS))));
    let body = prost::Message::encode_to_vec(&put("true"));
    let out = crate::provider::route(0, dispatch::METHOD_ROUTE, &body, &fwd).unwrap();
    let r = dispatch::decode_response(&out).unwrap();
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert_eq!(fwd.sent(), 1);
}
