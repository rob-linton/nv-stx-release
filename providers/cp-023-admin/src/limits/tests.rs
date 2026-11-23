//! WP-D3-19 task 2: CP-023's `/limits` handlers over a stand-in CP-019 behind the agent (the inner requests it saw and
//! how it answers).
//!
//! - ALLOW: a principal of the target's tenant reads either view and changes a namespace's limits. Each answer's
//!   revision is the generation + 1, in its ETag and body. A change's inner request carries fields 4, 9 and 14 and
//!   the body unchanged, no field 3 and no role, and its 200 passes only with this namespace's T1 `AuditRef`.
//! - DENY (authz, each with nothing forwarded): a principal of another tenant, a system principal (on the namespace
//!   routes and the tenant read), and a change with no `If-Match`, `If-Match: "r0"`, no field 9 or no field 14.
//! - (S4.2-B) The tenant PATCH is a system principal's (a super administrator, decided by CP-019): forwarded with its
//!   fields; a tenant-home principal (the tenant root included) is `AUZ_DENIED` with nothing forwarded; its 200 needs
//!   this tenant's T2 head `AuditRef`.
//! - Outcome: a 200 with no T1 row (or another namespace's) and CP-019's ambiguous commit are `ERR_OUTCOME_UNKNOWN`,
//!   reconciled by the key fingerprint. A forward that was never sent is `ERR_DEPENDENCY_UNAVAILABLE`. CP-019's
//!   refusals (`ADM_PARENT_LIMIT`, `ERR_REVISION_CONFLICT`) pass through unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_errors::{adm, md};

use super::*;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
const PSG: u64 = 7;
const PATCH: &str = r#"{"set":[{"dimension":"logical_total_bytes","ceiling":{"mode":"max","value":"1000"},"guaranteed":"0","burst":{"mode":"none"}}],"unset":[]}"#;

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

fn sref(kind: ScopeKind, id: [u8; 16]) -> ScopeRef {
    ScopeRef {
        kind: kind as i32,
        id: id.to_vec(),
    }
}

fn request(operation: &str, namespace: bool, if_match: Option<u64>) -> DispatchRequest {
    let mut target_chain = vec![sref(ScopeKind::Tenant, TENANT)];
    if namespace {
        target_chain.push(sref(ScopeKind::Namespace, NS));
    }
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: operation.into(),
        target_chain,
        path_params: Vec::new(),
        if_match,
        body: PATCH.as_bytes().to_vec(),
        deadline_unix_ms: 1_800_000_002_000,
        authority: Some(cluster()),
        principal: Some(principal(&TENANT)),
        idempotency: Some(dispatch::IdempotencyBinding {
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

/// CP-019's 200 at generation `g`, as storage renders it.
fn ok(g: u64, audit_ref: Vec<u8>) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: format!(
            r#"{{"configured_generation":"{g}","enforced_generation":"0","apply_state":"pending","etag":"\"lim-{g}\""}}"#
        )
        .into_bytes(),
        etag_revision: Some(g),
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

fn problem(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}
fn detail_code(r: &DispatchResponse) -> String {
    problem(r)["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn allow_a_namespace_change_carries_the_callers_fields_and_answers_revision_plus_one() {
    let fwd = Fwd::answering(Forwarded::Answered(ok(1, t1(TENANT, NS))));
    let req = request(OP_NAMESPACE_UPDATE, true, Some(1));
    let r = route(&req, &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    let body = problem(&r);
    assert_eq!(body["etag"], "\"r2\"");
    assert_eq!(body["apply_state"], "pending");
    assert_eq!(r.audit_ref, t1(TENANT, NS));
    let seen = fwd.seen.borrow();
    let inner = &seen[0];
    assert_eq!(inner.operation, INNER_NAMESPACE_UPDATE);
    // "r1" names a scope with no document: generation 0
    assert_eq!(inner.if_match, Some(0));
    assert_eq!(
        inner.body,
        PATCH.as_bytes(),
        "the body as sent; no role byte"
    );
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

/// SEAM-14 INV-AUZ-62 (authz deny/allow): only a principal of the target's own tenant reaches CP-019; another
/// tenant's or a system principal is `AUZ_DENIED` before anything is sent, for a change and for either read.
#[test]
fn deny_a_principal_of_another_tenant_or_the_system_before_anything_is_sent() {
    for (op, namespace) in [
        (OP_NAMESPACE_UPDATE, true),
        (OP_NAMESPACE_GET, true),
        (OP_TENANT_GET, false),
    ] {
        for home in [&[0x62; 16][..], &[]] {
            let fwd = Fwd::answering(Forwarded::NotSent);
            let mut req = request(op, namespace, Some(1));
            req.principal = Some(principal(home));
            let r = route(&req, &fwd);
            assert_eq!(detail_code(&r), "AUZ_DENIED", "{op} {home:?}");
            assert_eq!(fwd.sent(), 0, "{op}: nothing forwarded");
        }
        // PRESERVE: the tenant's own principal is forwarded
        let fwd = Fwd::answering(Forwarded::Answered(ok(3, t1(TENANT, NS))));
        assert_eq!(route(&request(op, namespace, Some(4)), &fwd).status, 200);
        assert_eq!(fwd.sent(), 1);
    }
}

/// An encoded SEAM-18 T2 head `AuditRef` in `tenant`'s administrative stream.
fn t2(tenant: [u8; 16]) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, AuditStreamRef, HeadPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
        audit_ref::Position,
    };
    prost::Message::encode_to_vec(&AuditRef {
        stream: Some(AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: Tel::Tenant as i32,
                node_id: Vec::new(),
                tenant_id: tenant.to_vec(),
                namespace_id: Vec::new(),
            }),
            stream_kind: StreamKind::T2 as i32,
            partition: vec![0, 0],
        }),
        event_id: vec![0xae; 16],
        position: Some(Position::Head(HeadPosition { seq: 4 })),
    })
}

/// A tenant change from a system-home principal (the super administrator's request).
fn tenant_update_request(if_match: Option<u64>) -> DispatchRequest {
    let mut r = request(OP_TENANT_UPDATE, false, if_match);
    r.principal = Some(principal(&[]));
    r
}

/// (S4.2-B; this replaces the slice (b) test that pinned the planned 501, the intended behaviour change) ALLOW: a
/// system-home principal's tenant PATCH is FORWARDED to CP-019 as `metadata.tenant_limits.update` with fields 4, 9 and
/// 14, the body and If-Match - 1 unchanged and no role; its 200 passes with this tenant's T2 head AuditRef, the ETag
/// `"r<g + 1>"`. DENY, nothing forwarded: a tenant-home principal (the tenant root of this tenant, and another
/// tenant's), no If-Match, `"r0"`, no field 9, no field 14, a `[tenant, namespace]` chain. Outcome: a 200 with no T2
/// AuditRef, a T1 one, or another tenant's is `ERR_OUTCOME_UNKNOWN`; CP-019's `AUZ_DENIED` passes through.
#[test]
fn s42b_a_tenant_change_is_forwarded_for_a_system_principal_only() {
    let fwd = Fwd::answering(Forwarded::Answered(ok(1, t2(TENANT))));
    let r = route(&tenant_update_request(Some(1)), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert_eq!(problem(&r)["etag"], "\"r2\"");
    {
        let seen = fwd.seen.borrow();
        assert_eq!(seen.len(), 1);
        let inner = &seen[0];
        assert_eq!(inner.operation, "metadata.tenant_limits.update");
        assert_eq!(inner.if_match, Some(0));
        assert_eq!(inner.target_chain, vec![sref(ScopeKind::Tenant, TENANT)]);
        assert_eq!(inner.principal, Some(principal(&[])));
        assert_eq!(inner.principal_state_generation, PSG);
        assert_eq!(inner.body, PATCH.as_bytes());
        assert!(inner.authority.is_none());
        assert!(inner.idempotency.is_some());
    }
    // DENY: a tenant-home principal (this tenant's root, another tenant's) never reaches CP-019
    for home in [&TENANT[..], &[0x62; 16][..]] {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = tenant_update_request(Some(1));
        req.principal = Some(principal(home));
        let r = route(&req, &fwd);
        assert_eq!(detail_code(&r), "AUZ_DENIED", "{home:?}");
        assert_eq!(fwd.sent(), 0);
    }
    type Mutation = fn(&mut DispatchRequest);
    let refused: [(&str, Mutation, &str); 5] = [
        (
            "no If-Match",
            |r| r.if_match = None,
            "ERR_PRECONDITION_REQUIRED",
        ),
        ("r0", |r| r.if_match = Some(0), "ERR_REVISION_CONFLICT"),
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
        (
            "namespace chain",
            |r| r.target_chain.push(sref(ScopeKind::Namespace, NS)),
            "ERR_MALFORMED_MESSAGE",
        ),
    ];
    for (why, f, want) in refused {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = tenant_update_request(Some(1));
        f(&mut req);
        assert_eq!(detail_code(&route(&req, &fwd)), want, "{why}");
        assert_eq!(fwd.sent(), 0, "{why}");
    }
    // Outcome: CP-019's 200 must carry this tenant's T2 event
    for audit in [Vec::new(), t1(TENANT, NS), t2([0x62; 16])] {
        let fwd = Fwd::answering(Forwarded::Answered(ok(1, audit)));
        assert_eq!(
            detail_code(&route(&tenant_update_request(Some(1)), &fwd)),
            "ERR_OUTCOME_UNKNOWN"
        );
    }
    // CP-019's refusal (a principal that is no super administrator) passes through
    let denied = dispatch::problem_response(auz::AUZ_DENIED, &RID).unwrap();
    let fwd = Fwd::answering(Forwarded::Answered(denied.clone()));
    assert_eq!(route(&tenant_update_request(Some(1)), &fwd), denied);
}

/// The tenant's GET answers (a tenant principal's read; the PATCH is the system principal's).
#[test]
fn allow_the_tenant_read() {
    let fwd = Fwd::answering(Forwarded::Answered(ok(0, Vec::new())));
    let r = route(&request(OP_TENANT_GET, false, None), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(1)));
    assert_eq!(problem(&r)["etag"], "\"r1\"");
    let seen = fwd.seen.borrow();
    assert_eq!(
        (seen[0].operation.as_str(), seen[0].if_match),
        (INNER_TENANT_GET, None)
    );
    // the namespace read asks for the namespace's view
    let fwd = Fwd::answering(Forwarded::Answered(ok(4, Vec::new())));
    assert_eq!(
        route(&request(OP_NAMESPACE_GET, true, None), &fwd).etag_revision,
        Some(5)
    );
    assert_eq!(fwd.seen.borrow()[0].operation, INNER_NAMESPACE_GET);
}

#[test]
fn deny_a_change_without_its_precondition_key_or_session_generation() {
    type Mutation = fn(&mut DispatchRequest);
    let cases: [(&str, Mutation, &str); 5] = [
        (
            "no If-Match",
            |r| r.if_match = None,
            "ERR_PRECONDITION_REQUIRED",
        ),
        ("r0", |r| r.if_match = Some(0), "ERR_REVISION_CONFLICT"),
        ("no key", |r| r.idempotency = None, "ERR_MALFORMED_MESSAGE"),
        (
            "no generation",
            |r| r.principal_state_generation = 0,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            "tenant-only chain",
            |r| r.target_chain.truncate(1),
            "ERR_MALFORMED_MESSAGE",
        ),
    ];
    for (why, f, code) in cases {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = request(OP_NAMESPACE_UPDATE, true, Some(1));
        f(&mut req);
        assert_eq!(detail_code(&route(&req, &fwd)), code, "{why}");
        assert_eq!(fwd.sent(), 0, "{why}: nothing forwarded");
    }
}

/// SEAM-17 INV-MGT-12 / SEAM-20 INV-ERR-13: no 2xx without this namespace's T1 row; an unknown effect is reconciled
/// by the caller's key fingerprint; CP-019's refusals pass through.
#[test]
fn a_change_answers_outcome_unknown_without_its_t1_row_and_passes_refusals_through() {
    for audit in [Vec::new(), t1(TENANT, [0x82; 16])] {
        let fwd = Fwd::answering(Forwarded::Answered(ok(1, audit)));
        let r = route(&request(OP_NAMESPACE_UPDATE, true, Some(1)), &fwd);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
        let p = problem(&r);
        assert_eq!(p["reconcile"]["kind"], "idempotency");
        assert_eq!(p["reconcile"]["id"], "a1b2c3d401020304");
    }
    for answer in [
        Forwarded::Unknown,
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
    ] {
        let fwd = Fwd::answering(answer);
        let r = route(&request(OP_NAMESPACE_UPDATE, true, Some(1)), &fwd);
        assert_eq!(detail_code(&r), "ERR_OUTCOME_UNKNOWN");
    }
    let fwd = Fwd::answering(Forwarded::NotSent);
    let r = route(&request(OP_NAMESPACE_UPDATE, true, Some(1)), &fwd);
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
    for code in [adm::ADM_PARENT_LIMIT, err::ERR_REVISION_CONFLICT] {
        let refusal = dispatch::problem_response(code, &RID).unwrap();
        let fwd = Fwd::answering(Forwarded::Answered(refusal.clone()));
        assert_eq!(
            route(&request(OP_NAMESPACE_UPDATE, true, Some(1)), &fwd),
            refusal
        );
    }
}

/// The provider's dispatch table sends the four operations here: a routed `DISPATCH` of the namespace change reaches
/// the stand-in CP-019.
#[test]
fn the_providers_route_table_serves_the_limits_operations() {
    for op in [
        OP_TENANT_GET,
        OP_TENANT_UPDATE,
        OP_NAMESPACE_GET,
        OP_NAMESPACE_UPDATE,
        OP_NAMESPACE_USAGE_GET,
        OP_TENANT_USAGE_GET,
    ] {
        assert!(serves(op), "{op}");
    }
    assert!(!serves("namespaces.security_profile.update"));
    let fwd = Fwd::answering(Forwarded::Answered(ok(1, t1(TENANT, NS))));
    let body = prost::Message::encode_to_vec(&request(OP_NAMESPACE_UPDATE, true, Some(1)));
    let out = crate::provider::route(0, dispatch::METHOD_ROUTE, &body, &fwd).unwrap();
    let r = dispatch::decode_response(&out).unwrap();
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert_eq!(fwd.sent(), 1);
}

/// S4.19 slice (c). ALLOW: the namespace's own tenant's principal reads its usage; the inner request is CP-019's
/// usage read with the caller's fields and no If-Match, and CP-019's 200 passes through unchanged (no ETag). DENY
/// (tenancy, nothing forwarded): a principal of another tenant and a system principal. A forward never sent is
/// `ERR_DEPENDENCY_UNAVAILABLE`.
#[test]
fn s419c_the_usage_read_reaches_cp019_for_the_namespaces_own_tenant_only() {
    let body = br#"{"scope":"namespace","dimensions":[]}"#.to_vec();
    let answer = DispatchResponse {
        status: 200,
        body: body.clone(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    let fwd = Fwd::answering(Forwarded::Answered(answer));
    let r = route(&request(OP_NAMESPACE_USAGE_GET, true, None), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, None));
    assert_eq!(r.body, body);
    let seen = fwd.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, "metadata.namespace_usage.get");
    assert_eq!(seen[0].if_match, None);
    assert_eq!(seen[0].principal_state_generation, PSG);
    assert_eq!(seen[0].target_chain.len(), 2);
    drop(seen);
    for home in [&[0x62; 16][..], &[]] {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = request(OP_NAMESPACE_USAGE_GET, true, None);
        req.principal = Some(principal(home));
        assert_eq!(detail_code(&route(&req, &fwd)), "AUZ_DENIED", "{home:?}");
        assert_eq!(fwd.sent(), 0);
    }
    let fwd = Fwd::answering(Forwarded::NotSent);
    let r = route(&request(OP_NAMESPACE_USAGE_GET, true, None), &fwd);
    assert_eq!(detail_code(&r), "ERR_DEPENDENCY_UNAVAILABLE");
}

/// S4.19 slice (c), tenant `/usage`. ALLOW: the tenant's own principal's read reaches CP-019's tenant usage read with
/// the `[tenant]` chain and no If-Match, its 200 passed through. DENY (tenancy, nothing forwarded): a principal of
/// another tenant and a system principal.
#[test]
fn s419c_the_tenant_usage_read_reaches_cp019_for_its_own_tenant_only() {
    let answer = DispatchResponse {
        status: 200,
        body: br#"{"scope":"tenant","dimensions":[]}"#.to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    let fwd = Fwd::answering(Forwarded::Answered(answer));
    let r = route(&request(OP_TENANT_USAGE_GET, false, None), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, None));
    let seen = fwd.seen.borrow();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, "metadata.tenant_usage.get");
    assert_eq!(seen[0].target_chain.len(), 1);
    assert_eq!(seen[0].if_match, None);
    drop(seen);
    for home in [&[0x62; 16][..], &[]] {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = request(OP_TENANT_USAGE_GET, false, None);
        req.principal = Some(principal(home));
        assert_eq!(detail_code(&route(&req, &fwd)), "AUZ_DENIED", "{home:?}");
        assert_eq!(fwd.sent(), 0);
    }
}

/// (S4.19 T3 user grant) A user limits request: `[tenant]`, the `user_id` path parameter (field 6) as the agent fills it.
fn user_request(operation: &str, if_match: Option<u64>) -> DispatchRequest {
    let mut r = request(operation, false, if_match);
    r.path_params = vec![dispatch::PathParam {
        name: "user_id".into(),
        value: "pr_00000000000000000000000077".into(),
    }];
    r.body = format!(
        r#"{{"namespaces":[{{"namespace_id":"ns_00000000000000000000000081","limits":{PATCH}}}]}}"#
    )
    .into_bytes();
    r
}

/// (S4.19 T3 user grant) ALLOW: a principal of the target's own tenant's user PATCH is FORWARDED as
/// `metadata.user_limits.update` with fields 4, 6 (the `user_id`), 9 and 14, the body and If-Match - 1, no field 3 and
/// no role; its 200 passes with this tenant's T2 head AuditRef, the ETag `"r<g + 1>"`; the GET is forwarded as
/// `metadata.user_limits.get` and passed through. DENY, nothing forwarded: a principal of another tenant and a system
/// principal (AUZ_DENIED), no If-Match, `"r0"`, no field 9 or 14. Outcome: a 200 with no T2 AuditRef or another
/// tenant's is `ERR_OUTCOME_UNKNOWN`; CP-019's concealed not-found passes through unchanged.
#[test]
fn s419_t3_a_user_grant_change_reaches_cp019_for_its_own_tenant_only() {
    assert!(serves(OP_TENANT_USER_GET) && serves(OP_TENANT_USER_UPDATE));
    let fwd = Fwd::answering(Forwarded::Answered(ok(1, t2(TENANT))));
    let r = route(&user_request(OP_TENANT_USER_UPDATE, Some(1)), &fwd);
    assert_eq!((r.status, r.etag_revision), (200, Some(2)));
    assert_eq!(problem(&r)["etag"], "\"r2\"");
    {
        let seen = fwd.seen.borrow();
        let inner = &seen[0];
        assert_eq!(inner.operation, "metadata.user_limits.update");
        assert_eq!(inner.if_match, Some(0));
        assert_eq!(inner.path_params.len(), 1);
        assert_eq!(inner.path_params[0].name, "user_id");
        assert_eq!(inner.target_chain, vec![sref(ScopeKind::Tenant, TENANT)]);
        assert_eq!(inner.principal, Some(principal(&TENANT)));
        assert!(inner.authority.is_none());
    }
    for home in [&[0x62; 16][..], &[][..]] {
        for op in [OP_TENANT_USER_UPDATE, OP_TENANT_USER_GET] {
            let fwd = Fwd::answering(Forwarded::NotSent);
            let mut req = user_request(op, Some(1));
            req.principal = Some(principal(home));
            assert_eq!(
                detail_code(&route(&req, &fwd)),
                "AUZ_DENIED",
                "{op} {home:?}"
            );
            assert_eq!(fwd.sent(), 0);
        }
    }
    type Mutation = fn(&mut DispatchRequest);
    let refused: [(&str, Mutation, &str); 4] = [
        (
            "no If-Match",
            |r| r.if_match = None,
            "ERR_PRECONDITION_REQUIRED",
        ),
        ("r0", |r| r.if_match = Some(0), "ERR_REVISION_CONFLICT"),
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
    for (why, f, want) in refused {
        let fwd = Fwd::answering(Forwarded::NotSent);
        let mut req = user_request(OP_TENANT_USER_UPDATE, Some(1));
        f(&mut req);
        assert_eq!(detail_code(&route(&req, &fwd)), want, "{why}");
        assert_eq!(fwd.sent(), 0, "{why}");
    }
    for audit in [Vec::new(), t1(TENANT, NS), t2([0x62; 16])] {
        let fwd = Fwd::answering(Forwarded::Answered(ok(1, audit)));
        assert_eq!(
            detail_code(&route(&user_request(OP_TENANT_USER_UPDATE, Some(1)), &fwd)),
            "ERR_OUTCOME_UNKNOWN"
        );
    }
    let concealed = dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &RID).unwrap();
    let fwd = Fwd::answering(Forwarded::Answered(concealed.clone()));
    assert_eq!(
        route(&user_request(OP_TENANT_USER_UPDATE, Some(1)), &fwd),
        concealed
    );
    // the GET: forwarded with the user, CP-019's view passed through unchanged
    let view = DispatchResponse {
        status: 200,
        body: br#"{"tenant_id":"t","user_id":"u","namespaces":[]}"#.to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    let fwd = Fwd::answering(Forwarded::Answered(view.clone()));
    assert_eq!(route(&user_request(OP_TENANT_USER_GET, None), &fwd), view);
    let seen = fwd.seen.borrow();
    assert_eq!(seen[0].operation, "metadata.user_limits.get");
    assert_eq!(seen[0].path_params.len(), 1);
}
