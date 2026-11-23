//! KMS 2e (ii-a2) pieces 4 and 5 at the agent's dispatch core: the outer `DISPATCH`'s fields from the verified session
//! (with the fixed field-15 vector), the route's refusals before anything is sent, the inner-hop check (the
//! coordinator's ruling (2), nv-stx7's ruling D) and the byte-for-byte relay, and the answer's audit-reference rule.
//! The real-session path (CP-023's own serve_session and handler, a real SCC socket) is in `session/tests/cluster.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Mutex;
use std::time::Duration;

use nv_stx_auth::session::{Assurance, Restriction};
use nv_stx_extension_api::provider_channel::host::DispatchIds;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, TenantId};
use nv_stx_types::principal::PrincipalKind;

use super::*;

const CLUSTER: [u8; 16] = [0x0C; 16];
const TENANT: [u8; 16] = [0x61; 16];
const PRINCIPAL: [u8; 16] = [0x5A; 16];
const SESSION: [u8; 16] = [0x51; 16];
const DIGEST: [u8; 32] = [0xD7; 32];
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRV";
const PATH: &str = "/v1/namespaces/ns_01h00000000000000000000035/security-profile";
const BODY: &[u8] = br#"{"encryption_default":{"kind":"none"}}"#;
/// The principal state generation the session was verified at.
const PSG: u64 = 3;

fn session() -> VerifiedClusterSession {
    let c = ClusterId::from_bytes(CLUSTER).unwrap();
    VerifiedClusterSession {
        session_id: CredentialId::from_bytes(SESSION).unwrap(),
        principal_id: PrincipalId::from_bytes(PRINCIPAL).unwrap(),
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap()),
        audience: Audience::ClusterMgmt(c),
        assurance: Assurance::new(2, 3).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(PSG).unwrap(),
        access_expires_at_ms: 2,
        restriction: Restriction::None,
        auth_time_ms: 1,
        absolute_expires_at_ms: 3,
    }
}

fn row() -> &'static RouteSpec {
    nv_stx_mgmt_api::route::resolve("PATCH", PATH).unwrap().0
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x41; 16]).unwrap()
}

/// The re-resolve of a route that never asks for one (only a System row's `STALE` does).
fn no_reresolve() -> Result<VerifiedClusterSession, ErrorCode> {
    panic!("a tenant or namespace row never re-resolves the session")
}

/// The route's request with `if_match` and `key` (both the single header value), body [`BODY`].
fn input<'a>(
    params: &'a [(&'static str, &'a str)],
    if_match: Result<Option<&'a str>, ()>,
    key: Result<Option<&'a str>, ()>,
    body: &'a [u8],
) -> RouteInput<'a> {
    RouteInput {
        row: row(),
        path: PATH,
        params,
        if_match,
        idempotency_key: key,
        body,
        query: None,
    }
}

fn params() -> Vec<(&'static str, &'static str)> {
    nv_stx_mgmt_api::route::resolve("PATCH", PATH).unwrap().1
}

fn outer() -> DispatchRequest {
    let p = params();
    outer_request(
        &session(),
        &input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), BODY),
        &rid(),
        0,
    )
    .unwrap()
}

/// ALLOW: the outer `DISPATCH` carries the verified session's caller and nothing from the request but its target,
/// body, `If-Match` and key: field 3 cluster authority; field 4 the principal with the `0x04` row's kind and home and
/// the session as its credential at the constant generation 1; field 9 the SEAM-20 fingerprint and digest and the
/// field-15 `actor_key_digest` (the fixed vector); field 14 the session's generation; the chain `[home tenant,
/// namespace]`; the no-wall-clock deadline.
#[test]
fn kms2e_ii_a2_the_outer_dispatch_carries_the_sessions_caller() {
    let r = outer();
    assert_eq!(r.operation, "namespaces.security_profile.update");
    assert_eq!(r.request_id, [0x41; 16].to_vec());
    let a = r.authority.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(
        a,
        AuthorityScope::Cluster(ClusterId::from_bytes(CLUSTER).unwrap())
    );
    let p = r.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.principal, PrincipalId::from_bytes(PRINCIPAL).unwrap());
    assert_eq!(p.kind, PrincipalKind::LocalUser);
    assert_eq!(
        p.home,
        PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap())
    );
    assert_eq!(p.credential.id, CredentialId::from_bytes(SESSION).unwrap());
    assert_eq!(p.credential.generation.get(), 1);
    assert_eq!(p.authority, a);
    assert_eq!(r.principal_state_generation, PSG);
    assert_eq!(r.if_match, Some(1));
    assert_eq!(r.body, BODY.to_vec());
    assert_eq!(r.deadline_unix_ms, DEADLINE_NO_WALL_CLOCK);
    assert_eq!(r.target_chain.len(), 2);
    assert_eq!(r.target_chain[0].id, TENANT.to_vec());
    assert_eq!(r.target_chain[0].kind, ScopeKind::Tenant as i32);
    assert_eq!(r.target_chain[1].kind, ScopeKind::Namespace as i32);
    let b = r.idempotency.as_ref().unwrap();
    // The SEAM-20 §3.16 fingerprint, SHA-256("nv-stx/idem-key/v1" 0x00 key)[..8], computed outside Rust
    assert_eq!(b.key_fingerprint, hex("a8f2d7a51e1f9180"));
    assert_eq!(b.binding_digest.len(), 32);
    assert!(dispatch::check_request(&r).is_ok());
}

/// The fixed field-15 vector (SEAM-18 `idempotency_digest`, the agent's `actor_key_digest`): SHA-256 of the 16 principal
/// ID bytes then the key as received, computed outside Rust (Python hashlib); exactly 32 bytes. The dispatch carries it.
#[test]
fn kms2e_ii_a2_actor_key_digest_is_the_fixed_field_15_vector() {
    let want = hex("91aeb265b9a1b9f59fce6e03dcd4a48e654fc537d8e7a062ed1b133a9e059ff8");
    assert_eq!(actor_key_digest(&PRINCIPAL, KEY).to_vec(), want);
    let r = outer();
    let d = r.idempotency.unwrap().actor_key_digest;
    assert_eq!(d.len(), 32);
    assert_eq!(d, want);
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The handler's stand-in: answers `answer`, after sending each of `nested` as a nested request through the relay
/// (recording what the relay answered).
struct Handler {
    nested: Vec<Vec<u8>>,
    answer: Result<DispatchResponse, fn() -> RouteFailure>,
    relayed: Mutex<Vec<NestedAnswer>>,
    calls: Mutex<usize>,
    /// The role of each dispatch.
    roles: Mutex<Vec<ProviderRole>>,
    /// The host method each nested request names (S4.18 B3a: `0x0102` for the repository read tests).
    method: u16,
}

impl RouteHandler for Handler {
    fn dispatch(
        &self,
        role: ProviderRole,
        _request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        *self.calls.lock().unwrap() += 1;
        self.roles.lock().unwrap().push(role);
        for body in &self.nested {
            let ids = DispatchIds::new(
                nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
                [0; 32],
            )
            .unwrap();
            let n = NestedRequest {
                family: 0,
                method: self.method,
                body,
                deadline: Duration::from_secs(5),
                ids,
            };
            let a = relay(&DIGEST, n);
            self.relayed.lock().unwrap().push(a);
        }
        match &self.answer {
            Ok(r) => Ok(r.clone()),
            Err(f) => Err(f()),
        }
    }
}

/// One recorded forward: the role, the request ID, the bytes and the origin.
type Forward = (HandlerRole, [u8; 16], Vec<u8>, ProviderOrigin);

/// Storage's stand-in: records each forward and answers `answer`.
struct Storage {
    forwards: Mutex<Vec<Forward>>,
    answer: Result<DispatchResponse, SccFailure>,
}

impl StorageScc for Storage {
    fn dispatch(
        &self,
        _handler: HandlerRole,
        _request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        panic!("the profile route never dispatches under the host's origin")
    }
    fn forward(
        &self,
        handler: HandlerRole,
        id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        self.forwards
            .lock()
            .unwrap()
            .push((handler, *id, encoded.to_vec(), origin));
        self.answer.clone()
    }
}

fn stored() -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: b"{}".to_vec(),
        etag_revision: Some(2),
        audit_ref: vec![0xA5; 40],
    }
}

/// CP-023's inner request as it builds it: fields 4, 9 and 14 and the request ID copied from the outer one, field 3
/// unset.
fn inner_of(outer: &DispatchRequest) -> DispatchRequest {
    DispatchRequest {
        request_id: outer.request_id.clone(),
        operation: "metadata.namespace_security_profile.update".into(),
        target_chain: outer.target_chain.clone(),
        principal: outer.principal.clone(),
        if_match: outer.if_match,
        idempotency: outer.idempotency.clone(),
        body: vec![0x08, 0x01],
        deadline_unix_ms: outer.deadline_unix_ms,
        principal_state_generation: outer.principal_state_generation,
        ..DispatchRequest::default()
    }
}

fn run_with(
    nested: Vec<Vec<u8>>,
    storage: Result<DispatchResponse, SccFailure>,
) -> (Result<Routed, Refused>, Arc<Handler>, Arc<Storage>) {
    let h = Arc::new(Handler {
        nested,
        answer: Ok(stored()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: storage,
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    let p = params();
    let r = d.run(
        &session(),
        no_reresolve,
        &input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), BODY),
        &rid(),
    );
    (r, h, s)
}

/// The coordinator's ruling (2), nv-stx7's ruling D. ALLOW: a nested request whose fields 4, 9 and 14 equal the open
/// dispatch's is relayed byte for byte to storage's Metadata role under origin `(0x0101, "cp-023", the session's
/// release digest)`, and storage's answer is the `RESPONSE`.
#[test]
fn kms2e_ii_a2_an_equal_inner_hop_is_relayed_byte_for_byte() {
    let inner = inner_of(&outer()).encode_to_vec();
    let (r, h, s) = run_with(vec![inner.clone()], Ok(stored()));
    assert_eq!(r.unwrap(), Routed::Ok(200, b"{}".to_vec(), Some(2)));
    let f = s.forwards.lock().unwrap();
    let [(role, id, bytes, origin)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    assert_eq!(*role, HandlerRole::Metadata);
    assert_eq!(*id, [0x41; 16]);
    assert_eq!(bytes, &inner, "forwarded byte for byte");
    assert_eq!(origin.provider_code, 0x0101);
    assert_eq!(origin.provider, "cp-023");
    assert_eq!(origin.release_digest, DIGEST.to_vec());
    let relayed = h.relayed.lock().unwrap();
    assert!(matches!(&relayed[0], NestedAnswer::Respond(Ok(b)) if *b == stored().encode_to_vec()));
}

/// DENY, each a protocol violation with nothing forwarded: field 4 of another principal, field 9 of another key, field 4
/// absent, field 9 absent, field 14 of another generation, field 14 absent while the agent set it, a field 3 the
/// provider added, another request ID, and bytes that do not decode.
#[test]
fn kms2e_ii_a2_a_differing_inner_hop_is_a_violation_and_nothing_is_forwarded() {
    let o = outer();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut other_p = inner_of(&o);
    other_p.principal.as_mut().unwrap().principal_id = vec![0x5B; 16];
    cases.push(("field 4 of another principal", other_p.encode_to_vec()));
    let mut other_k = inner_of(&o);
    other_k.idempotency.as_mut().unwrap().key_fingerprint = vec![0xEE; 8];
    cases.push(("field 9 of another key", other_k.encode_to_vec()));
    let mut no_p = inner_of(&o);
    no_p.principal = None;
    cases.push(("field 4 absent", no_p.encode_to_vec()));
    let mut no_k = inner_of(&o);
    no_k.idempotency = None;
    cases.push(("field 9 absent", no_k.encode_to_vec()));
    let mut other_g = inner_of(&o);
    other_g.principal_state_generation = PSG + 1;
    cases.push(("field 14 of another generation", other_g.encode_to_vec()));
    let mut no_g = inner_of(&o);
    no_g.principal_state_generation = 0;
    cases.push(("field 14 absent", no_g.encode_to_vec()));
    let mut with_a = inner_of(&o);
    with_a.authority = o.authority.clone();
    cases.push(("field 3 added", with_a.encode_to_vec()));
    let mut other_id = inner_of(&o);
    other_id.request_id = vec![0x42; 16];
    cases.push(("another request ID", other_id.encode_to_vec()));
    cases.push(("not a dispatch", vec![0xFF, 0xFF, 0xFF]));
    for (why, bytes) in cases {
        let (_, h, s) = run_with(vec![bytes], Ok(stored()));
        assert!(
            matches!(h.relayed.lock().unwrap()[0], NestedAnswer::Violation(_)),
            "{why}"
        );
        assert!(
            s.forwards.lock().unwrap().is_empty(),
            "{why}: nothing forwarded"
        );
    }
}

/// S4.20 P1b-3b (SEAM-03 owner nv-stx5's C5, P1b-3a's open item). DENY, each a protocol violation with nothing
/// forwarded: a routed nested `metadata.dispatch` naming another tenant's chain, the route's tenant with another
/// namespace, the namespace dropped, and no chain at all. ALLOW: the open dispatch's own chain, byte for byte, is
/// relayed.
#[test]
fn s420_p1b3b_a_routed_metadata_dispatch_carries_the_open_dispatchs_chain() {
    let o = outer();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut other_tenant = inner_of(&o);
    other_tenant.target_chain[0].id = vec![0x62; 16];
    cases.push(("another tenant's chain", other_tenant.encode_to_vec()));
    let mut other_ns = inner_of(&o);
    other_ns.target_chain[1].id = vec![0x63; 16];
    cases.push(("another namespace", other_ns.encode_to_vec()));
    let mut dropped = inner_of(&o);
    dropped.target_chain.pop();
    cases.push(("the namespace dropped", dropped.encode_to_vec()));
    let mut none = inner_of(&o);
    none.target_chain.clear();
    cases.push(("no chain", none.encode_to_vec()));
    for (why, bytes) in cases {
        let (_, h, s) = run_with(vec![bytes], Ok(stored()));
        assert!(
            matches!(h.relayed.lock().unwrap()[0], NestedAnswer::Violation(_)),
            "{why}"
        );
        assert!(
            s.forwards.lock().unwrap().is_empty(),
            "{why}: nothing forwarded"
        );
    }
    let same = inner_of(&o);
    assert_eq!(same.target_chain, o.target_chain);
    let (r, _, s) = run_with(vec![same.encode_to_vec()], Ok(stored()));
    assert_eq!(r.unwrap(), Routed::Ok(200, b"{}".to_vec(), Some(2)));
    assert_eq!(s.forwards.lock().unwrap().len(), 1, "the same chain passes");
}

/// A relay that reached no storage answers `ERR_DEPENDENCY_UNAVAILABLE` (the queue full, or nothing sent); one whose
/// outcome is unknown answers `ERR_OUTCOME_UNKNOWN`.
#[test]
fn kms2e_ii_a2_a_failed_relay_names_whether_anything_was_sent() {
    let inner = inner_of(&outer()).encode_to_vec();
    for (failure, status) in [
        (SccFailure::Busy, "ERR_DEPENDENCY_UNAVAILABLE"),
        (SccFailure::NotSent, "ERR_DEPENDENCY_UNAVAILABLE"),
        (SccFailure::Unknown, "ERR_OUTCOME_UNKNOWN"),
    ] {
        let (_, h, _) = run_with(vec![inner.clone()], Err(failure));
        assert!(
            matches!(h.relayed.lock().unwrap()[0], NestedAnswer::Respond(Err(s)) if s == status),
            "{failure:?}"
        );
    }
}

/// SEAM-17 INV-MGT-12: a 2xx without an audit reference is not a success: outcome unknown, reconciled by the key
/// fingerprint. A dispatch that never left is 503 `EXT_PROVIDER_UNAVAILABLE`; one whose effect is unknown is the
/// reconciled outcome-unknown; the handler's problem passes through as it is.
#[test]
fn kms2e_ii_a2_the_answer_needs_its_audit_reference() {
    let fp: [u8; 8] = hex("a8f2d7a51e1f9180").try_into().unwrap();
    let mk = |answer: Result<DispatchResponse, fn() -> RouteFailure>| {
        let d = ClusterDispatch::new(
            Arc::new(Handler {
                nested: Vec::new(),
                answer,
                relayed: Mutex::new(Vec::new()),
                calls: Mutex::new(0),
                roles: Mutex::new(Vec::new()),
                method: dispatch::METHOD_METADATA_DISPATCH,
            }),
            Arc::new(Storage {
                forwards: Mutex::new(Vec::new()),
                answer: Ok(stored()),
            }),
        );
        let p = params();
        d.run(
            &session(),
            no_reresolve,
            &input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), BODY),
            &rid(),
        )
    };
    let mut no_ref = stored();
    no_ref.audit_ref.clear();
    assert_eq!(mk(Ok(no_ref)), Err(Refused::Unknown(fp)));
    assert_eq!(
        mk(Err(|| RouteFailure::NotSent)),
        Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
    );
    assert_eq!(mk(Err(|| RouteFailure::Unknown)), Err(Refused::Unknown(fp)));
    let problem = DispatchResponse {
        status: 412,
        body: b"{\"detail_code\":\"ERR_REVISION_CONFLICT\"}".to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    assert_eq!(
        mk(Ok(problem.clone())),
        Ok(Routed::Problem(412, problem.body))
    );
}

/// DENY before anything is sent: a system principal (no tenant to act in), no key, several keys, a key SEAM-20
/// refuses, no `If-Match` (428), several or a malformed entity tag (412), a body over the row's bound (413).
#[test]
fn kms2e_ii_a2_the_routes_own_refusals_send_nothing() {
    let p = params();
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    let ok_in = input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), BODY);
    assert_eq!(
        outer_request(&system, &ok_in, &rid(), 0).unwrap_err(),
        Refused::Code(auz::AUZ_DENIED)
    );
    let big = vec![b' '; 4097];
    let cases: Vec<(&str, RouteInput<'_>, Refused)> = vec![
        (
            "no key",
            input(&p, Ok(Some("\"r1\"")), Ok(None), BODY),
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            "several keys",
            input(&p, Ok(Some("\"r1\"")), Err(()), BODY),
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_INVALID),
        ),
        (
            "an invalid key",
            input(&p, Ok(Some("\"r1\"")), Ok(Some("no spaces allowed")), BODY),
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_INVALID),
        ),
        (
            "no If-Match",
            input(&p, Ok(None), Ok(Some(KEY)), BODY),
            Refused::Code(err::ERR_PRECONDITION_REQUIRED),
        ),
        (
            "several If-Match",
            input(&p, Err(()), Ok(Some(KEY)), BODY),
            Refused::Code(err::ERR_REVISION_CONFLICT),
        ),
        (
            "a weak or foreign tag",
            input(&p, Ok(Some("W/\"r1\"")), Ok(Some(KEY)), BODY),
            Refused::Code(err::ERR_REVISION_CONFLICT),
        ),
        (
            "a body over the bound",
            input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), &big),
            Refused::Status(err::ERR_LIMIT_EXCEEDED, 413),
        ),
    ];
    for (why, i, want) in cases {
        assert_eq!(
            outer_request(&session(), &i, &rid(), 0).unwrap_err(),
            want,
            "{why}"
        );
    }
}

/// The create route at `path` (POST): its row, params and a request with `if_match`, a key and a JSON body.
fn create_outer(
    s: &VerifiedClusterSession,
    path: &'static str,
    if_match: Option<&'static str>,
) -> Result<DispatchRequest, Refused> {
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    assert_eq!(row.revision, RevisionRule::Create, "{path}");
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(if_match),
            idempotency_key: Ok(Some(KEY)),
            body: b"{}",
            query: None,
        },
        &rid(),
        0,
    )
}

/// A tenant ID that matches the registry's pattern but not a valid ID (bad check/encoding is left to `parse_text`).
const MALFORMED_TENANT: &str = "/v1/tenants/tn_zzzzzzzzzzzzzzzzzzzzzzzzzz/plugin-installations";

/// S2.7 task 3 slice 1, ALLOW (tenancy): the tenant route's chain is `[the caller's home tenant]`, the bucket route's
/// `[home tenant, namespace, bucket]`, each with no If-Match and the key's binding.
#[test]
fn s27_create_routes_target_the_callers_own_tenant() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_text();
    let path: &'static str =
        Box::leak(format!("/v1/tenants/{t}/plugin-installations").into_boxed_str());
    let o = create_outer(&session(), path, None).unwrap();
    assert_eq!(o.operation, "tenants.plugin_installations.create");
    assert_eq!(o.target_chain.len(), 1);
    assert_eq!(o.target_chain[0].kind, ScopeKind::Tenant as i32);
    assert_eq!(o.target_chain[0].id, TENANT.to_vec());
    assert!(o.if_match.is_none() && o.idempotency.is_some());
    let b = create_outer(
        &session(),
        "/v1/namespaces/ns_01h00000000000000000000035/buckets/bk_01h00000000000000000000035/plugin-bindings",
        None,
    )
    .unwrap();
    assert_eq!(b.operation, "namespaces.buckets.plugin_bindings.create");
    let kinds: Vec<i32> = b.target_chain.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            ScopeKind::Tenant as i32,
            ScopeKind::Namespace as i32,
            ScopeKind::Bucket as i32
        ]
    );
    assert_eq!(b.target_chain[0].id, TENANT.to_vec());
}

/// S2.7 task 3 slice 1, DENY (tenancy): another tenant's ID (well formed) and a malformed one are the concealed
/// not-found; a system principal on either create route is the concealed not-found too (nv-stx7's ruling), while a
/// non-create route keeps `AUZ_DENIED`; an If-Match on a create is 412. Nothing is built, so nothing is sent.
#[test]
fn s27_create_routes_conceal_other_tenants_and_system_principals() {
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    let other = TenantId::from_bytes([0x62; 16]).unwrap().to_text();
    let other: &'static str =
        Box::leak(format!("/v1/tenants/{other}/plugin-installations").into_boxed_str());
    assert_eq!(
        create_outer(&session(), other, None).unwrap_err(),
        concealed
    );
    assert_eq!(
        create_outer(&session(), MALFORMED_TENANT, None).unwrap_err(),
        concealed
    );
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    let t = TenantId::from_bytes(TENANT).unwrap().to_text();
    let own: &'static str =
        Box::leak(format!("/v1/tenants/{t}/plugin-installations").into_boxed_str());
    assert_eq!(create_outer(&system, own, None).unwrap_err(), concealed);
    let bucket = "/v1/namespaces/ns_01h00000000000000000000035/buckets/bk_01h00000000000000000000035/plugin-bindings";
    assert_eq!(create_outer(&system, bucket, None).unwrap_err(), concealed);
    assert_eq!(
        create_outer(&session(), own, Some("\"r1\"")).unwrap_err(),
        Refused::Code(err::ERR_REVISION_CONFLICT)
    );
}

/// S3.6 task 1: the GET at `path` (its row, params, no If-Match, no key, no body) as `s` sends it.
fn read_outer(s: &VerifiedClusterSession, path: &str) -> Result<DispatchRequest, Refused> {
    let (row, p) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(None),
            idempotency_key: Ok(None),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    )
}

fn installations_path(tenant: &str, id: Option<&str>) -> String {
    match id {
        Some(i) => format!("/v1/tenants/{tenant}/plugin-installations/{i}"),
        None => format!("/v1/tenants/{tenant}/plugin-installations"),
    }
}

/// S3.6 task 1, ALLOW (tenancy): the home tenant's get and list target `[the caller's home tenant]`, the get's ID
/// riding as field 6 in its canonical text, with no If-Match and no idempotency binding (read rows).
#[test]
fn s36_installation_reads_target_the_callers_own_tenant() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_text();
    let i = nv_stx_types::id::InstallationId::from_bytes([0x42; 16])
        .unwrap()
        .to_text();
    let g = read_outer(&session(), &installations_path(&t, Some(&i))).unwrap();
    assert_eq!(g.operation, "tenants.plugin_installations.get");
    assert_eq!(g.target_chain.len(), 1);
    assert_eq!(g.target_chain[0].kind, ScopeKind::Tenant as i32);
    assert_eq!(g.target_chain[0].id, TENANT.to_vec());
    assert_eq!(g.path_params.len(), 1);
    assert_eq!(
        (
            g.path_params[0].name.as_str(),
            g.path_params[0].value.as_str()
        ),
        ("installation_id", i.as_str())
    );
    assert!(g.if_match.is_none() && g.idempotency.is_none());
    let l = read_outer(&session(), &installations_path(&t, None)).unwrap();
    assert_eq!(l.operation, "tenants.plugin_installations.list");
    assert_eq!(l.target_chain[0].id, TENANT.to_vec());
    assert!(l.path_params.is_empty() && l.idempotency.is_none());
}

/// S3.6 task 1, DENY (tenancy; SEAM-14 owner nv-stx7's conditions 1 and 4): B's list and get on A's path answer
/// exactly what a tenant ID that names no tenant answers (and a malformed one): the concealed not-found, never a 200
/// with an empty list; a system principal gets the same; a malformed installation ID on the caller's own path is that
/// same answer too. Nothing is built, so nothing is sent.
#[test]
fn s36_installation_reads_conceal_other_tenants_like_a_missing_one() {
    let i = nv_stx_types::id::InstallationId::from_bytes([0x42; 16])
        .unwrap()
        .to_text();
    let missing_tenant = TenantId::from_bytes([0x7E; 16]).unwrap().to_text();
    for id in [None, Some(i.as_str())] {
        let missing = read_outer(&session(), &installations_path(&missing_tenant, id)).unwrap_err();
        assert_eq!(missing, Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
        let a = TenantId::from_bytes([0x62; 16]).unwrap().to_text();
        assert_eq!(
            read_outer(&session(), &installations_path(&a, id)).unwrap_err(),
            missing,
            "B on A's path, {id:?}"
        );
        assert_eq!(
            read_outer(
                &session(),
                &installations_path("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz", id)
            )
            .unwrap_err(),
            missing,
            "a malformed tenant ID, {id:?}"
        );
        let own = TenantId::from_bytes(TENANT).unwrap().to_text();
        assert_eq!(
            read_outer(&system_session(), &installations_path(&own, id)).unwrap_err(),
            missing,
            "a system principal, {id:?}"
        );
    }
    // an installation ID that matches the registry's pattern but is no valid ID (as MALFORMED_TENANT for the tenant)
    let own = TenantId::from_bytes(TENANT).unwrap().to_text();
    assert_eq!(
        read_outer(
            &session(),
            &installations_path(&own, Some("in_zzzzzzzzzzzzzzzzzzzzzzzzzz"))
        )
        .unwrap_err(),
        Refused::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
}

/// S4.19 task 1, ALLOW (tenancy; SEAM-03 owner nv-stx5's C2): the tenant get on the caller's own tenant and the list
/// target `[the caller's home tenant]` from the session, the tenant never a path parameter, with no If-Match and no
/// idempotency binding (read rows).
#[test]
fn s419_t1_tenant_reads_target_the_callers_own_tenant() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_text();
    let g = read_outer(&session(), &format!("/v1/tenants/{t}")).unwrap();
    let l = read_outer(&session(), "/v1/tenants").unwrap();
    for (r, op) in [(&g, "tenants.get"), (&l, "tenants.list")] {
        assert_eq!(r.operation, op);
        assert_eq!(r.target_chain.len(), 1, "{op}");
        assert_eq!(r.target_chain[0].kind, ScopeKind::Tenant as i32);
        assert_eq!(r.target_chain[0].id, TENANT.to_vec());
        assert!(r.path_params.is_empty(), "{op}");
        assert!(r.if_match.is_none() && r.idempotency.is_none() && r.body.is_empty());
        assert_eq!(r.principal_state_generation, PSG);
    }
}

/// S4.19 task 1, DENY (tenancy; nv-stx7's conditions 1 and 5; nv-stx5's C2): B's get on A's tenant ID answers exactly
/// what a tenant ID that names no tenant answers, and so does a malformed one: the concealed not-found, before anything
/// is built or sent. A system principal reaching the tenant target directly is the system deny, never that 404 (its
/// own path asks storage's evaluate first, `cluster_dispatch_system_tests`).
#[test]
fn s419_t1_b_on_as_tenant_is_exactly_a_missing_tenant() {
    let missing_tenant = TenantId::from_bytes([0x7E; 16]).unwrap().to_text();
    let missing = read_outer(&session(), &format!("/v1/tenants/{missing_tenant}")).unwrap_err();
    assert_eq!(missing, Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
    let a = TenantId::from_bytes([0x62; 16]).unwrap().to_text();
    assert_eq!(
        read_outer(&session(), &format!("/v1/tenants/{a}")).unwrap_err(),
        missing,
        "B on A's path"
    );
    assert_eq!(
        read_outer(&session(), "/v1/tenants/tn_zzzzzzzzzzzzzzzzzzzzzzzzzz").unwrap_err(),
        missing,
        "a malformed tenant ID"
    );
    let own = TenantId::from_bytes(TENANT).unwrap().to_text();
    for path in [format!("/v1/tenants/{own}"), "/v1/tenants".to_owned()] {
        assert_eq!(
            read_outer(&system_session(), &path).unwrap_err(),
            Refused::Code(auz::AUZ_DENIED),
            "{path}"
        );
    }
}

/// S4.19 task 1 slice 2: the bucket get's path for `ns` and `bucket`, and the list's (`None`).
fn buckets_path(ns: &str, bucket: Option<&str>) -> String {
    bucket.map_or_else(
        || format!("/v1/namespaces/{ns}/buckets"),
        |b| format!("/v1/namespaces/{ns}/buckets/{b}"),
    )
}

/// S4.19 task 1 slice 2, ALLOW (tenancy; SEAM-03 owner nv-stx5's C2): the bucket get and list on the caller's own
/// namespace target `[the caller's home tenant, namespace]` (and the get's bucket), the tenant from the session and the
/// IDs from the path, never a path parameter, with no If-Match and no idempotency binding (read rows).
#[test]
fn s419_t1b_bucket_reads_target_the_callers_home_tenant_and_the_paths_ids() {
    let ns = NamespaceId::from_bytes([0x81; 16]).unwrap();
    let bk = BucketId::from_bytes([0x30; 16]).unwrap();
    let g = read_outer(
        &session(),
        &buckets_path(&ns.to_text(), Some(&bk.to_text())),
    )
    .unwrap();
    let l = read_outer(&session(), &buckets_path(&ns.to_text(), None)).unwrap();
    for (r, op, len) in [
        (&g, "namespaces.buckets.get", 3),
        (&l, "namespaces.buckets.list", 2),
    ] {
        assert_eq!(r.operation, op);
        assert_eq!(r.target_chain.len(), len, "{op}");
        assert_eq!(r.target_chain[0].kind, ScopeKind::Tenant as i32);
        assert_eq!(r.target_chain[0].id, TENANT.to_vec());
        assert_eq!(r.target_chain[1].kind, ScopeKind::Namespace as i32);
        assert_eq!(r.target_chain[1].id, [0x81; 16].to_vec());
        assert!(r.path_params.is_empty(), "{op}");
        assert!(r.if_match.is_none() && r.idempotency.is_none() && r.body.is_empty());
        assert_eq!(r.principal_state_generation, PSG);
    }
    assert_eq!(g.target_chain[2].kind, ScopeKind::Bucket as i32);
    assert_eq!(g.target_chain[2].id, [0x30; 16].to_vec());
}

/// S4.19 task 1 slice 2, DENY (tenancy; nv-stx7's conditions 1 and 5 one level down; nv-stx5's C2): B's get and list
/// on A's namespace are, field for field, B's get and list on a namespace ID that names no namespace: the chain carries
/// B's own home tenant, never A's, so storage's kernel grant refuses both alike with the concealed not-found; nothing in
/// the request says whose the namespace is. A malformed namespace ID and a malformed bucket ID (C5: a bucket ID that is
/// not an ID, never a name) are the concealed not-found before anything is built. A system principal reaching the
/// tenant target directly is the system deny, never that 404.
#[test]
fn s419_t1b_b_on_as_namespace_is_exactly_a_missing_namespace() {
    let a_ns = NamespaceId::from_bytes([0x82; 16]).unwrap().to_text();
    let missing_ns = NamespaceId::from_bytes([0x7E; 16]).unwrap().to_text();
    let bk = BucketId::from_bytes([0x30; 16]).unwrap().to_text();
    for bucket in [Some(bk.as_str()), None] {
        let on_a = read_outer(&session(), &buckets_path(&a_ns, bucket)).unwrap();
        let mut on_missing = read_outer(&session(), &buckets_path(&missing_ns, bucket)).unwrap();
        // the caller's own home tenant, never the namespace's owner
        assert_eq!(on_a.target_chain[0].id, TENANT.to_vec());
        // the two differ in the namespace ID's bytes alone
        on_missing.target_chain[1].id = vec![0x82; 16];
        assert_eq!(on_a, on_missing, "{bucket:?}");
    }
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    for path in [
        buckets_path("ns_zzzzzzzzzzzzzzzzzzzzzzzzzz", Some(&bk)),
        buckets_path("ns_zzzzzzzzzzzzzzzzzzzzzzzzzz", None),
        buckets_path("not-an-id", None),
        buckets_path(&a_ns, Some("bk_zzzzzzzzzzzzzzzzzzzzzzzzzz")),
        buckets_path(&a_ns, Some("photos")),
        buckets_path(
            &a_ns,
            Some(&TenantId::from_bytes([0x30; 16]).unwrap().to_text()),
        ),
    ] {
        assert_eq!(
            read_outer(&session(), &path).unwrap_err(),
            concealed,
            "{path}"
        );
    }
    for path in [buckets_path(&a_ns, Some(&bk)), buckets_path(&a_ns, None)] {
        assert_eq!(
            read_outer(&system_session(), &path).unwrap_err(),
            Refused::Code(auz::AUZ_DENIED),
            "{path}"
        );
    }
}

/// S4.19 task 1 slice 3: the user get's path for `tenant` and `user`, and the list's (`None`).
fn users_path(tenant: &str, user: Option<&str>) -> String {
    user.map_or_else(
        || format!("/v1/tenants/{tenant}/users"),
        |u| format!("/v1/tenants/{tenant}/users/{u}"),
    )
}

/// S4.19 task 1 slice 3, ALLOW (tenancy; SEAM-03 owner nv-stx5's C2): the user get and list on the caller's own tenant
/// target `[the caller's home tenant]`, the tenant from the session; the get's canonical PrincipalId `user_id` rides as its one
/// path parameter, the list has none; no If-Match and no idempotency binding (read rows).
#[test]
fn s419_t1c_user_reads_target_the_callers_home_tenant_and_the_paths_principal() {
    let own = TenantId::from_bytes(TENANT).unwrap().to_text();
    let user = nv_stx_types::id::PrincipalId::from_bytes([0x5C; 16]).unwrap();
    let g = read_outer(&session(), &users_path(&own, Some(&user.to_text()))).unwrap();
    let l = read_outer(&session(), &users_path(&own, None)).unwrap();
    for (r, op) in [(&g, "tenants.users.get"), (&l, "tenants.users.list")] {
        assert_eq!(r.operation, op);
        assert_eq!(r.target_chain.len(), 1, "{op}");
        assert_eq!(r.target_chain[0].kind, ScopeKind::Tenant as i32);
        assert_eq!(r.target_chain[0].id, TENANT.to_vec());
        assert!(r.if_match.is_none() && r.idempotency.is_none() && r.body.is_empty());
        assert_eq!(r.principal_state_generation, PSG);
    }
    assert_eq!(g.path_params.len(), 1);
    assert_eq!(g.path_params[0].name, "user_id");
    assert_eq!(g.path_params[0].value, user.to_text());
    assert!(l.path_params.is_empty());
}

/// S4.19 task 1 slice 3, DENY (tenancy; nv-stx7's conditions 1 and 5): B's user get and list on A's tenant are exactly
/// what a tenant ID that names no tenant answers, and so are a malformed tenant ID and a malformed or non-canonical
/// principal ID (an ID of another kind, a name, upper case): the concealed not-found, before anything is built or sent.
/// A system principal reaching the tenant target directly is the system deny, never that 404 (its own path asks
/// storage's evaluate first, `cluster_dispatch_system_tests`).
#[test]
fn s419_t1c_b_on_as_users_is_exactly_a_missing_tenant() {
    let user = nv_stx_types::id::PrincipalId::from_bytes([0x5C; 16])
        .unwrap()
        .to_text();
    let missing_tenant = TenantId::from_bytes([0x7E; 16]).unwrap().to_text();
    let a = TenantId::from_bytes([0x62; 16]).unwrap().to_text();
    let own = TenantId::from_bytes(TENANT).unwrap().to_text();
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    for u in [Some(user.as_str()), None] {
        let missing = read_outer(&session(), &users_path(&missing_tenant, u)).unwrap_err();
        assert_eq!(missing, concealed, "{u:?}");
        assert_eq!(
            read_outer(&session(), &users_path(&a, u)).unwrap_err(),
            missing,
            "B on A's path {u:?}"
        );
        assert_eq!(
            read_outer(&session(), &users_path("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz", u)).unwrap_err(),
            missing,
            "a malformed tenant ID {u:?}"
        );
    }
    for bad in [
        "pr_zzzzzzzzzzzzzzzzzzzzzzzzzz".to_owned(),
        "alice".to_owned(),
        user.to_uppercase(),
        TenantId::from_bytes([0x5C; 16]).unwrap().to_text(),
    ] {
        assert_eq!(
            read_outer(&session(), &users_path(&own, Some(&bad))).unwrap_err(),
            concealed,
            "{bad}"
        );
    }
    for path in [users_path(&own, Some(&user)), users_path(&own, None)] {
        assert_eq!(
            read_outer(&system_session(), &path).unwrap_err(),
            Refused::Code(auz::AUZ_DENIED),
            "{path}"
        );
    }
}

/// The plugin binding item path of the slice 3 routes.
const BINDING_ITEM: &str = "/v1/namespaces/ns_01h00000000000000000000035/buckets/bk_01h00000000000000000000035/plugin-bindings";

/// The enable or disable route (`verb`) of binding `binding` (its text): its row, params and a request with
/// `if_match`, a key and `body`.
fn change_outer(
    s: &VerifiedClusterSession,
    binding: &str,
    verb: &str,
    if_match: Option<&'static str>,
    body: &'static [u8],
) -> Result<DispatchRequest, Refused> {
    let path: &'static str = Box::leak(format!("{BINDING_ITEM}/{binding}/{verb}").into_boxed_str());
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    assert_eq!(row.revision, RevisionRule::None, "{path}");
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(if_match),
            idempotency_key: Ok(Some(KEY)),
            body,
            query: None,
        },
        &rid(),
        0,
    )
}

/// S2.7 task 3 slice 3, ALLOW (tenancy; nv-stx3's SEAM-17 ruling of 16 November 2026): the enable and disable routes'
/// chain is exactly `[home tenant, namespace, bucket]`, the authorization resource chain, and the binding travels only
/// as field 6 `plugin_binding_id` in its canonical text, with the key's binding and no If-Match (the rows take none: a
/// tag sent anyway is not carried).
#[test]
fn s27c_binding_change_routes_target_the_callers_own_binding() {
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap();
    for (verb, body, op) in [
        (
            "enable",
            &b""[..],
            "namespaces.buckets.plugin_bindings.enable",
        ),
        (
            "disable",
            &br#"{"teardown":"drain"}"#[..],
            "namespaces.buckets.plugin_bindings.disable",
        ),
    ] {
        let o = change_outer(&session(), &bd.to_text(), verb, Some("\"r1\""), body).unwrap();
        assert_eq!(o.operation, op);
        let kinds: Vec<i32> = o.target_chain.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                ScopeKind::Tenant as i32,
                ScopeKind::Namespace as i32,
                ScopeKind::Bucket as i32,
            ]
        );
        assert_eq!(o.target_chain[0].id, TENANT.to_vec());
        // no chain entry carries the binding's bytes: it is a sub-resource of the bucket, never a scope
        assert!(o.target_chain.iter().all(|s| s.id != [0xBD; 16].to_vec()));
        assert_eq!(
            o.path_params,
            [dispatch::PathParam {
                name: "plugin_binding_id".into(),
                value: bd.to_text(),
            }]
        );
        assert_eq!(
            o.path_param("plugin_binding_id"),
            Some(bd.to_text().as_str())
        );
        // field 7 is declared, and the enable and disable routes send none
        assert!(o.query.is_empty());
        assert!(o.if_match.is_none() && o.idempotency.is_some());
        assert_eq!(o.body, body.to_vec());
        assert!(dispatch::check_request(&o).is_ok(), "{verb}");
    }
    // every other cluster route carries no field 6
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", BINDING_ITEM).unwrap();
    let create = outer_request(
        &session(),
        &RouteInput {
            row,
            path: BINDING_ITEM,
            params: &p,
            if_match: Ok(None),
            idempotency_key: Ok(Some(KEY)),
            body: b"{}",
            query: None,
        },
        &rid(),
        0,
    )
    .unwrap();
    assert!(create.path_params.is_empty());
}

/// S2.7 task 3 slice 3, DENY (tenancy): a malformed binding ID and another kind's ID (a console binding's `cb_`) are the
/// concealed not-found before anything is dispatched (the agent re-parses the path's text to the typed ID; no route
/// pattern is trusted for it), and a system principal on either route is the concealed not-found too (as on create),
/// never a hint that the binding exists. Nothing is built, so nothing is sent.
#[test]
fn s27c_binding_change_routes_conceal_malformed_ids_and_system_principals() {
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap().to_text();
    let cb = bd.replacen("bd_", "cb_", 1);
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    for verb in ["enable", "disable"] {
        for bad in ["bd_zzzzzzzzzzzzzzzzzzzzzzzzzz", cb.as_str()] {
            assert_eq!(
                change_outer(&session(), bad, verb, None, b"").unwrap_err(),
                concealed,
                "{verb} {bad}"
            );
        }
        assert_eq!(
            change_outer(&system, &bd, verb, None, b"").unwrap_err(),
            concealed,
            "{verb}"
        );
    }
    // through the whole route: the malformed ID never reaches the handler or storage
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(stored()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(stored()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    for bad in ["bd_zzzzzzzzzzzzzzzzzzzzzzzzzz", cb.as_str(), "bd_0"] {
        let path: &'static str = Box::leak(format!("{BINDING_ITEM}/{bad}/enable").into_boxed_str());
        let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
        let r = d.run(
            &session(),
            no_reresolve,
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(Some(KEY)),
                body: b"",
                query: None,
            },
            &rid(),
        );
        assert_eq!(r.unwrap_err(), concealed, "{bad}");
    }
    assert_eq!(*h.calls.lock().unwrap(), 0);
    assert!(s.forwards.lock().unwrap().is_empty());
}

/// The config route of binding `binding` (its text) with `method` (`GET` or `PATCH`): its row, params and a request
/// with `if_match`, `key` and `body`.
fn config_outer(
    s: &VerifiedClusterSession,
    method: &str,
    binding: &str,
    if_match: Result<Option<&'static str>, ()>,
    key: Option<&'static str>,
    body: &'static [u8],
) -> Result<DispatchRequest, Refused> {
    let path: &'static str = Box::leak(format!("{BINDING_ITEM}/{binding}/config").into_boxed_str());
    let (row, p) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match,
            idempotency_key: Ok(key),
            body,
            query: None,
        },
        &rid(),
        0,
    )
}

/// The slice 4 PATCH body the agent forwards unread.
const CONFIG_PATCH: &[u8] = br#"{"schema_digest":"sha256:5bf3bef28ad41bb7fb5a3bf2f6709eb5ad659bd780ef6ca2fe0d67586be76140","changes":[{"op":"set","path":"/mode","value":"enforce"}]}"#;

/// S2.7 task 3 slice 4, ALLOW (tenancy; ruling R27): the config GET and PATCH chain is exactly `[home tenant,
/// namespace, bucket]` with the binding only as field 6. The GET (a T0 read) carries no If-Match, no idempotency
/// binding and no body; the PATCH carries the tag's revision (`"r3"` → 3), the key's binding and its body unread.
#[test]
fn s27g_config_routes_target_the_callers_own_binding() {
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap();
    let get = config_outer(&session(), "GET", &bd.to_text(), Ok(None), None, b"").unwrap();
    let patch = config_outer(
        &session(),
        "PATCH",
        &bd.to_text(),
        Ok(Some("\"r3\"")),
        Some(KEY),
        CONFIG_PATCH,
    )
    .unwrap();
    for (o, op) in [
        (&get, "namespaces.buckets.plugin_bindings.config.get"),
        (&patch, "namespaces.buckets.plugin_bindings.config.update"),
    ] {
        assert_eq!(o.operation, op);
        let kinds: Vec<i32> = o.target_chain.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                ScopeKind::Tenant as i32,
                ScopeKind::Namespace as i32,
                ScopeKind::Bucket as i32,
            ]
        );
        assert_eq!(o.target_chain[0].id, TENANT.to_vec());
        assert!(o.target_chain.iter().all(|s| s.id != [0xBD; 16].to_vec()));
        assert_eq!(
            o.path_params,
            [dispatch::PathParam {
                name: "plugin_binding_id".into(),
                value: bd.to_text(),
            }]
        );
        assert!(o.query.is_empty());
        assert!(dispatch::check_request(o).is_ok(), "{op}");
    }
    assert!(get.if_match.is_none() && get.idempotency.is_none() && get.body.is_empty());
    assert_eq!(patch.if_match, Some(3));
    assert!(patch.idempotency.is_some());
    assert_eq!(patch.body, CONFIG_PATCH.to_vec());
}

/// S2.7 task 3 slice 4, DENY (ruling R27 item 2): a PATCH with no If-Match is 428 `ERR_PRECONDITION_REQUIRED`, several
/// or a weak tag `ERR_REVISION_CONFLICT`, no key `ERR_IDEMPOTENCY_KEY_REQUIRED`; on both routes a malformed or
/// another kind's binding ID and a system principal are the concealed not-found. Nothing is built, so nothing is sent.
#[test]
fn s27g_config_routes_refuse_a_missing_if_match_and_conceal_bad_ids() {
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap().to_text();
    let patch = |s: &VerifiedClusterSession, b: &str, m, k| {
        config_outer(s, "PATCH", b, m, k, CONFIG_PATCH).unwrap_err()
    };
    assert_eq!(
        patch(&session(), &bd, Ok(None), Some(KEY)),
        Refused::Code(err::ERR_PRECONDITION_REQUIRED)
    );
    for m in [Err(()), Ok(Some("W/\"r3\""))] {
        assert_eq!(
            patch(&session(), &bd, m, Some(KEY)),
            Refused::Code(err::ERR_REVISION_CONFLICT),
            "{m:?}"
        );
    }
    assert_eq!(
        patch(&session(), &bd, Ok(Some("\"r3\"")), None),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    let cb = bd.replacen("bd_", "cb_", 1);
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    for bad in ["bd_zzzzzzzzzzzzzzzzzzzzzzzzzz", cb.as_str()] {
        assert_eq!(
            config_outer(&session(), "GET", bad, Ok(None), None, b"").unwrap_err(),
            concealed,
            "{bad}"
        );
        assert_eq!(
            patch(&session(), bad, Ok(Some("\"r3\"")), Some(KEY)),
            concealed,
            "{bad}"
        );
    }
    assert_eq!(
        config_outer(&system, "GET", &bd, Ok(None), None, b"").unwrap_err(),
        concealed
    );
    assert_eq!(
        patch(&system, &bd, Ok(Some("\"r3\"")), Some(KEY)),
        concealed
    );
}

/// (S2.9 G3) The config options query of binding `binding` (its text) for `field`: its row, params and a request with
/// `if_match`, `key` and `body`.
fn options_outer(
    s: &VerifiedClusterSession,
    binding: &str,
    field: &str,
    if_match: Option<&'static str>,
    key: Option<&'static str>,
    body: &'static [u8],
) -> Result<DispatchRequest, Refused> {
    let path: &'static str = Box::leak(
        format!("{BINDING_ITEM}/{binding}/config-options/{field}/queries").into_boxed_str(),
    );
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    assert_eq!(
        row.operation.0,
        "namespaces.buckets.plugin_bindings.config_options.query"
    );
    assert_eq!(
        (row.revision, row.idempotency),
        (RevisionRule::None, IdempotencyRule::NotApplicable)
    );
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(if_match),
            idempotency_key: Ok(key),
            body,
            query: None,
        },
        &rid(),
        0,
    )
}

/// S2.9 G3, ALLOW (tenancy): the config options query targets exactly `[home tenant, namespace, bucket]`, with the
/// binding (canonical text) then the field as field 6, the body unread, and no idempotency binding or If-Match: a read
/// is never keyed (a stray Idempotency-Key or If-Match header is not carried).
#[test]
fn s29_g3_the_options_route_targets_the_callers_own_binding() {
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap();
    let body = br#"{"search":"obs","page_size":20}"#;
    let o = options_outer(
        &session(),
        &bd.to_text(),
        "mode",
        Some("\"r3\""),
        Some(KEY),
        body,
    )
    .unwrap();
    assert_eq!(
        o.operation,
        "namespaces.buckets.plugin_bindings.config_options.query"
    );
    let kinds: Vec<i32> = o.target_chain.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            ScopeKind::Tenant as i32,
            ScopeKind::Namespace as i32,
            ScopeKind::Bucket as i32,
        ]
    );
    assert_eq!(o.target_chain[0].id, TENANT.to_vec());
    assert!(o.target_chain.iter().all(|s| s.id != [0xBD; 16].to_vec()));
    assert_eq!(
        o.path_params,
        [
            dispatch::PathParam {
                name: "plugin_binding_id".into(),
                value: bd.to_text(),
            },
            dispatch::PathParam {
                name: "field_id".into(),
                value: "mode".into(),
            },
        ]
    );
    assert!(o.idempotency.is_none() && o.if_match.is_none());
    assert_eq!(o.body, body.to_vec());
    assert!(dispatch::check_request(&o).is_ok());
}

/// S2.9 G3, DENY (tenancy): a malformed or another kind's binding ID and a system principal are the concealed
/// not-found; nothing is built, so nothing is sent.
#[test]
fn s29_g3_the_options_route_conceals_bad_ids_and_other_principals() {
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap().to_text();
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    let cb = bd.replacen("bd_", "cb_", 1);
    for bad in ["bd_zzzzzzzzzzzzzzzzzzzzzzzzzz", cb.as_str()] {
        assert_eq!(
            options_outer(&session(), bad, "mode", None, None, b"{}").unwrap_err(),
            concealed,
            "{bad}"
        );
    }
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    assert_eq!(
        options_outer(&system, &bd, "mode", None, None, b"{}").unwrap_err(),
        concealed
    );
}

/// The read route of binding `binding` (its text): a request with `if_match` and `key` as the headers gave them.
fn binding_read_outer(
    s: &VerifiedClusterSession,
    binding: &str,
    if_match: Option<&'static str>,
    key: Option<&'static str>,
) -> Result<DispatchRequest, Refused> {
    let path: &'static str = Box::leak(format!("{BINDING_ITEM}/{binding}").into_boxed_str());
    let (row, p) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    assert_eq!(row.operation.0, "namespaces.buckets.plugin_bindings.get");
    assert_eq!(
        (row.revision, row.idempotency),
        (RevisionRule::None, IdempotencyRule::NotApplicable)
    );
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(if_match),
            idempotency_key: Ok(key),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    )
}

/// S2.7 binding read, ALLOW (tenancy): `GET …/plugin-bindings/{plugin_binding_id}` targets exactly `[home tenant,
/// namespace, bucket]`, the binding only as field 6 `plugin_binding_id` in its canonical text, with no idempotency
/// binding, If-Match or body: a read is never keyed (a stray Idempotency-Key or If-Match header is not carried), and
/// it carries the session's principal and its state generation for CP-019's owner check.
#[test]
fn s27g_the_binding_read_route_targets_the_callers_own_binding() {
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap();
    let o = binding_read_outer(&session(), &bd.to_text(), None, None).unwrap();
    assert_eq!(o.operation, "namespaces.buckets.plugin_bindings.get");
    let kinds: Vec<i32> = o.target_chain.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            ScopeKind::Tenant as i32,
            ScopeKind::Namespace as i32,
            ScopeKind::Bucket as i32,
        ]
    );
    assert_eq!(o.target_chain[0].id, TENANT.to_vec());
    assert!(o.target_chain.iter().all(|s| s.id != [0xBD; 16].to_vec()));
    assert_eq!(
        o.path_params,
        [dispatch::PathParam {
            name: "plugin_binding_id".into(),
            value: bd.to_text(),
        }]
    );
    assert!(o.idempotency.is_none() && o.if_match.is_none() && o.body.is_empty());
    assert!(o.principal.is_some() && o.principal_state_generation != 0);
    assert!(dispatch::check_request(&o).is_ok());
    let stray = binding_read_outer(&session(), &bd.to_text(), Some("\"r1\""), Some(KEY)).unwrap();
    assert_eq!(stray, o);
}

/// S2.7 binding read, DENY (tenancy): a malformed binding ID and another kind's ID are the concealed not-found before
/// anything is dispatched, and a system principal is the concealed not-found too (never a hint that the binding
/// exists); through the whole route nothing reaches the handler or storage.
#[test]
fn s27g_the_binding_read_route_conceals_malformed_ids_and_system_principals() {
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    let bd = BindingId::from_bytes([0xBD; 16]).unwrap().to_text();
    let cb = bd.replacen("bd_", "cb_", 1);
    for bad in ["bd_zzzzzzzzzzzzzzzzzzzzzzzzzz", cb.as_str()] {
        assert_eq!(
            binding_read_outer(&session(), bad, None, None).unwrap_err(),
            concealed,
            "{bad}"
        );
    }
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    assert_eq!(
        binding_read_outer(&system, &bd, None, None).unwrap_err(),
        concealed
    );
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(stored()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(stored()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    for (who, bad) in [
        (session(), "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
        (session(), cb.as_str()),
        (session(), "bd_0"),
        (system, bd.as_str()),
    ] {
        let path: &'static str = Box::leak(format!("{BINDING_ITEM}/{bad}").into_boxed_str());
        let (row, p) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
        let r = d.run(
            &who,
            no_reresolve,
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(None),
                body: b"",
                query: None,
            },
            &rid(),
        );
        assert_eq!(r.unwrap_err(), concealed, "{bad}");
    }
    assert_eq!(*h.calls.lock().unwrap(), 0);
    assert!(s.forwards.lock().unwrap().is_empty());
}

/// The enable or disable route (`verb`) of tenant `tenant`'s installation `install` (both texts), with `if_match`, a
/// key and no body.
fn installation_outer(
    s: &VerifiedClusterSession,
    tenant: &str,
    install: &str,
    verb: &str,
    if_match: Option<&'static str>,
) -> Result<DispatchRequest, Refused> {
    let path: &'static str = Box::leak(
        format!("/v1/tenants/{tenant}/plugin-installations/{install}/{verb}").into_boxed_str(),
    );
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    assert_eq!(row.revision, RevisionRule::None, "{path}");
    outer_request(
        s,
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(if_match),
            idempotency_key: Ok(Some(KEY)),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    )
}

/// S2.7 task 3 lend, ALLOW (tenancy): the installation enable and disable routes' chain is exactly `[home tenant]`, and
/// the installation travels only as field 6 `installation_id` in its canonical text, with the key's binding and no
/// If-Match (the rows take none: a tag sent is not carried).
#[test]
fn s27ti_installation_change_routes_target_the_callers_own_installation() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_text();
    let i = InstallationId::from_bytes([0x42; 16]).unwrap().to_text();
    for (verb, op) in [
        ("enable", "tenants.plugin_installations.enable"),
        ("disable", "tenants.plugin_installations.disable"),
    ] {
        let o = installation_outer(&session(), &t, &i, verb, Some("\"r1\"")).unwrap();
        assert_eq!(o.operation, op);
        assert_eq!(o.target_chain.len(), 1);
        assert_eq!(o.target_chain[0].kind, ScopeKind::Tenant as i32);
        assert_eq!(o.target_chain[0].id, TENANT.to_vec());
        assert_eq!(
            o.path_params,
            [dispatch::PathParam {
                name: "installation_id".into(),
                value: i.clone(),
            }]
        );
        assert!(o.query.is_empty() && o.body.is_empty());
        assert!(o.if_match.is_none() && o.idempotency.is_some());
        assert!(dispatch::check_request(&o).is_ok(), "{verb}");
    }
}

/// S2.7 task 3 lend, DENY (tenancy): another tenant's ID (well formed or not), a malformed installation ID and another
/// kind's ID (a binding's `bd_`), and a system principal on either route are each the concealed not-found before
/// anything is dispatched (never `AUZ_DENIED`, never a hint that the installation exists); through the whole route,
/// nothing reaches the handler or storage.
#[test]
fn s27ti_installation_change_routes_conceal_other_tenants_bad_ids_and_system_principals() {
    let concealed = Refused::Code(err::ERR_CONCEALED_NOT_FOUND);
    let t = TenantId::from_bytes(TENANT).unwrap().to_text();
    let other = TenantId::from_bytes([0x62; 16]).unwrap().to_text();
    let i = InstallationId::from_bytes([0x42; 16]).unwrap().to_text();
    let bd = i.replacen("in_", "bd_", 1);
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    for verb in ["enable", "disable"] {
        for (tenant, install) in [
            (other.as_str(), i.as_str()),
            ("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz", i.as_str()),
            (t.as_str(), "in_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
            (t.as_str(), bd.as_str()),
        ] {
            assert_eq!(
                installation_outer(&session(), tenant, install, verb, None).unwrap_err(),
                concealed,
                "{verb} {tenant} {install}"
            );
        }
        assert_eq!(
            installation_outer(&system, &t, &i, verb, None).unwrap_err(),
            concealed,
            "{verb}"
        );
    }
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(stored()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(stored()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    for path in [
        format!("/v1/tenants/{other}/plugin-installations/{i}/enable"),
        format!("/v1/tenants/{t}/plugin-installations/in_zzzzzzzzzzzzzzzzzzzzzzzzzz/disable"),
    ] {
        let path: &'static str = Box::leak(path.into_boxed_str());
        let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
        let r = d.run(
            &session(),
            no_reresolve,
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(Some(KEY)),
                body: b"",
                query: None,
            },
            &rid(),
        );
        assert_eq!(r.unwrap_err(), concealed, "{path}");
    }
    assert_eq!(*h.calls.lock().unwrap(), 0);
    assert!(s.forwards.lock().unwrap().is_empty());
}

/// S4.18 B4: a row with no revision precondition (the backup-policy create) reads no If-Match. ALLOW: without the
/// header it is dispatched with `if_match` absent; a stray header is neither forwarded nor bound, so the same request
/// with and without it has one binding digest. DENY: it still needs its Idempotency-Key.
#[test]
fn s418_b4_a_create_row_needs_no_if_match_but_still_a_key() {
    const CREATE: &str = "/v1/namespaces/ns_01h00000000000000000000035/backup-policies";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", CREATE).unwrap();
    assert_eq!(row.revision, RevisionRule::None);
    let body: &[u8] = br#"{"destination":{"kind":"development_loopback","bucket":"bak","prefix":""},"interval_s":300,"verify_every_s":1}"#;
    let make = |if_match, key| RouteInput {
        row,
        path: CREATE,
        params: &p,
        if_match,
        idempotency_key: key,
        body,
        query: None,
    };
    let bare = outer_request(&session(), &make(Ok(None), Ok(Some(KEY))), &rid(), 0).unwrap();
    assert_eq!(bare.operation, "namespaces.backup_policies.create");
    assert_eq!(bare.if_match, None);
    let stray = outer_request(
        &session(),
        &make(Ok(Some("\"r7\"")), Ok(Some(KEY))),
        &rid(),
        0,
    )
    .unwrap();
    assert_eq!(stray.if_match, None);
    assert_eq!(stray.idempotency, bare.idempotency);
    assert_eq!(
        outer_request(&session(), &make(Ok(None), Ok(None)), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
}

/// S4.18 B4 step 7 (the plan's development-mode answer): field 13 is what the agent's own mode source says, never the
/// request. ALLOW: a node in development (epoch 7) dispatches `development_epoch = 7`. DENY (stays production): a node
/// in production dispatches 0, and a body naming a `development_epoch` changes nothing.
#[test]
fn s418_b4_field_13_is_the_agents_own_development_epoch() {
    const CREATE: &str = "/v1/namespaces/ns_01h00000000000000000000035/backup-policies";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", CREATE).unwrap();
    let body: &[u8] = br#"{"destination":{"kind":"development_loopback","bucket":"bak","prefix":""},"development_epoch":"9"}"#;
    let input = RouteInput {
        row,
        path: CREATE,
        params: &p,
        if_match: Ok(None),
        idempotency_key: Ok(Some(KEY)),
        body,
        query: None,
    };
    let dev = outer_request(&session(), &input, &rid(), 7).unwrap();
    assert_eq!(dev.development_epoch, 7);
    let prod = outer_request(&session(), &input, &rid(), 0).unwrap();
    assert_eq!(prod.development_epoch, 0);
    // the wire carries it as field 13 (tag byte 0x68 and the varint 7: two bytes); 0 is omitted, so a production
    // dispatch is byte-identical to one from before the field existed
    let enc = prost::Message::encode_to_vec(&dev);
    let prod_enc = prost::Message::encode_to_vec(&prod);
    assert_eq!(enc.len(), prod_enc.len() + 2);
    assert_eq!(
        <DispatchRequest as prost::Message>::decode(enc.as_slice())
            .unwrap()
            .development_epoch,
        7
    );
}

/// S4.18 B4: the row's role picks the provider. ALLOW: a `backup` row is dispatched with role `backup` and its nested
/// request is relayed under origin `(0x0101, "cp-005", the session's digest)`; a `product_admin` row keeps `cp-023`.
/// DENY: a row of a role no hosted provider serves here (`metadata`, `rack_telemetry`) is `ERR_FEATURE_PLANNED`
/// before the handler is called or anything is relayed.
#[test]
fn s418_b4_the_rows_role_picks_the_provider_and_the_relay_origin() {
    let with_role = |role: ProviderRole| -> &'static RouteSpec {
        Box::leak(Box::new(RouteSpec {
            class: RouteClass::ProductDispatch { role },
            ..*row()
        }))
    };
    let run_role = |role: ProviderRole| {
        let inner = inner_of(&outer()).encode_to_vec();
        let h = Arc::new(Handler {
            nested: vec![inner],
            answer: Ok(stored()),
            relayed: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            roles: Mutex::new(Vec::new()),
            method: dispatch::METHOD_METADATA_DISPATCH,
        });
        let s = Arc::new(Storage {
            forwards: Mutex::new(Vec::new()),
            answer: Ok(stored()),
        });
        let d = ClusterDispatch::new(
            Arc::clone(&h) as Arc<dyn RouteHandler>,
            Arc::clone(&s) as Arc<dyn StorageScc>,
        );
        let p = params();
        let mut i = input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), BODY);
        i.row = with_role(role);
        (d.run(&session(), no_reresolve, &i, &rid()), h, s)
    };
    for (role, instance) in [
        (ProviderRole::Backup, "cp-005"),
        (ProviderRole::ProductAdmin, "cp-023"),
        // S4.21 (main): the racks route landed, so its role names CP-020
        (ProviderRole::RackTelemetry, "cp-020"),
    ] {
        let (r, h, s) = run_role(role);
        assert!(r.is_ok(), "{role:?}: {r:?}");
        assert_eq!(*h.roles.lock().unwrap(), vec![role]);
        let f = s.forwards.lock().unwrap();
        let [(_, _, _, origin)] = f.as_slice() else {
            panic!("{}", f.len())
        };
        assert_eq!(origin.provider, instance, "{role:?}");
        assert_eq!(origin.provider_code, 0x0101);
    }
    {
        let role = ProviderRole::Metadata;
        let (r, h, s) = run_role(role);
        assert_eq!(r, Err(Refused::Code(err::ERR_FEATURE_PLANNED)), "{role:?}");
        assert_eq!(*h.calls.lock().unwrap(), 0);
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

/// A row like the test's, of class `ProductDispatch(role)` and operation `op`.
fn row_as(role: ProviderRole, op: &'static str) -> &'static RouteSpec {
    Box::leak(Box::new(RouteSpec {
        class: RouteClass::ProductDispatch { role },
        operation: nv_stx_mgmt_api::route::OperationName(op),
        ..*row()
    }))
}

/// CP-005's nested `repository.get` for `outer`: the open dispatch's caller fields and chain, op
/// `backup.repository.get`, and `body`.
fn repository_get_of(outer: &DispatchRequest, body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: outer.request_id.clone(),
        operation: dispatch::OPERATION_REPOSITORY_GET.into(),
        target_chain: outer.target_chain.clone(),
        principal: outer.principal.clone(),
        idempotency: outer.idempotency.clone(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: outer.deadline_unix_ms,
        principal_state_generation: outer.principal_state_generation,
        ..DispatchRequest::default()
    }
}

fn get_body(key: &str) -> String {
    let repo = nv_stx_types::id::RepositoryId::from_bytes([0xB2; 16])
        .unwrap()
        .to_text();
    format!(
        r#"{{"dest_id":"{}","repository_id":"{repo}","key":"{key}"}}"#,
        "d5".repeat(16)
    )
}

/// Runs one dispatch of `row` whose handler sends `nested` as host method `method`; storage answers `answer`.
fn run_nested(
    row: &'static RouteSpec,
    method: u16,
    nested: Vec<u8>,
    answer: DispatchResponse,
) -> (Result<Routed, Refused>, Arc<Handler>, Arc<Storage>) {
    let h = Arc::new(Handler {
        nested: vec![nested],
        answer: Ok(stored()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(answer),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    with_input(row, |i| (d.run(&session(), no_reresolve, i, &rid()), h, s))
}

/// The outer dispatch of `row` as `run` builds it.
fn outer_for(row: &'static RouteSpec) -> DispatchRequest {
    with_input(row, |i| outer_request(&session(), i, &rid(), 0).unwrap())
}

/// The verify route's path for the policy `[0xB1; 16]` in the test's namespace.
fn verify_path() -> &'static str {
    let p = nv_stx_types::id::BackupPolicyId::from_bytes([0xB1; 16])
        .unwrap()
        .to_text();
    Box::leak(
        format!("/v1/namespaces/ns_01h00000000000000000000035/backup-policies/{p}/verify")
            .into_boxed_str(),
    )
}

/// The registry's verify row (S4.18 B3a, the interim route ruled 15 November 2026).
fn verify_row() -> &'static RouteSpec {
    nv_stx_mgmt_api::route::resolve("POST", verify_path())
        .unwrap()
        .0
}

/// The policy get's path for the policy `[0xB1; 16]` in the test's namespace (S4.18 B5).
fn get_path() -> &'static str {
    verify_path().strip_suffix("/verify").unwrap()
}

/// The registry's policy get row (S4.18 B5).
fn get_row() -> &'static RouteSpec {
    nv_stx_mgmt_api::route::resolve("GET", get_path())
        .unwrap()
        .0
}

/// A verify body: `seq` 1 and a stand-in anchor.
const VERIFY_BODY: &[u8] = br#"{"seq":"1","trust_anchor":"AA=="}"#;

/// Runs `f` on the request of `row` as a client sends it: the verify row with its two path parameters, no
/// Idempotency-Key and no If-Match; any other row as the security-profile request.
fn with_input<T>(row: &'static RouteSpec, f: impl FnOnce(&RouteInput<'_>) -> T) -> T {
    if row.operation.0 == dispatch::OPERATION_BACKUP_POLICY_VERIFY {
        let path = verify_path();
        let p = nv_stx_mgmt_api::route::resolve("POST", path).unwrap().1;
        f(&RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(None),
            idempotency_key: Ok(None),
            body: VERIFY_BODY,
            query: None,
        })
    } else if row.operation.0 == dispatch::OPERATION_BACKUP_POLICY_GET_ROUTE {
        // S4.18 B5: the policy get, a GET with its two path parameters and no body
        let path = get_path();
        let p = nv_stx_mgmt_api::route::resolve("GET", path).unwrap().1;
        f(&RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(None),
            idempotency_key: Ok(None),
            body: b"",
            query: None,
        })
    } else {
        let p = params();
        let mut i = input(&p, Ok(Some("\"r1\"")), Ok(Some(KEY)), BODY);
        i.row = row;
        f(&i)
    }
}

/// S4.18 B3a (plan item 2; nv-stx's verify-ids ruling, condition 3): `0x0102` is listed only on CP-005's session (role
/// `backup`) inside a `namespaces.backup_policies.verify` dispatch, the registry row's own operation, beside `0x0101`
/// for the policy read. DENY: the verify operation on another role, the retired draft name `namespaces.backups.verify`,
/// and every other backup operation list `0x0101` only.
#[test]
fn s418_b3a_repository_get_is_listed_only_inside_cp005s_verify() {
    use nv_stx_mgmt_api::dispatch::{METHOD_METADATA_DISPATCH, METHOD_REPOSITORY_GET};
    let verify = verify_row();
    assert_eq!(
        host_methods_for(ProviderRole::Backup, verify.operation.0),
        &[METHOD_METADATA_DISPATCH, METHOD_REPOSITORY_GET]
    );
    for (role, op) in [
        (
            ProviderRole::ProductAdmin,
            "namespaces.backup_policies.verify",
        ),
        (ProviderRole::Backup, "namespaces.backups.verify"),
        (ProviderRole::Backup, "namespaces.backup_policies.create"),
        (
            ProviderRole::ProductAdmin,
            "namespaces.security_profile.update",
        ),
    ] {
        assert_eq!(
            host_methods_for(role, op),
            &[METHOD_METADATA_DISPATCH],
            "{role:?} {op}"
        );
    }
}

/// S4.18 B3a (plan item 6 "0x0102 under a non-verify DISPATCH"; "target_chain changed"). ALLOW: inside CP-005's
/// verify, a read carrying the open dispatch's caller and chain is relayed under origin `(0x0102, "cp-005", digest)`.
/// DENY (protocol violation, nothing relayed): the same read under the backup-policy create, and inside the verify a
/// read whose chain names another namespace, the chain reordered, or another operation.
#[test]
fn s418_b3a_repository_get_relays_only_the_open_verifys_own_target() {
    let verify = verify_row();
    let outer = outer_for(verify);
    let good = repository_get_of(&outer, &get_body("ckpt/0000000000000001.mf"));
    let (r, h, s) = run_nested(
        verify,
        dispatch::METHOD_REPOSITORY_GET,
        good.encode_to_vec(),
        stored(),
    );
    assert!(r.is_ok(), "{r:?}");
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Ok(_))]
    ));
    let f = s.forwards.lock().unwrap();
    let [(role, _, bytes, origin)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    assert_eq!(*role, HandlerRole::Metadata);
    assert_eq!(bytes, &good.encode_to_vec());
    assert_eq!(origin.provider_code, 0x0102);
    assert_eq!(origin.provider, "cp-005");
    drop(f);
    // under the create, never relayed
    let create = row_as(ProviderRole::Backup, "namespaces.backup_policies.create");
    let under_create = repository_get_of(&outer_for(create), &get_body("repository"));
    let (_, h, s) = run_nested(
        create,
        dispatch::METHOD_REPOSITORY_GET,
        under_create.encode_to_vec(),
        stored(),
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
    // inside the verify: another namespace, the chain reordered, another operation
    let mut other_ns = good.clone();
    other_ns.target_chain[1].id = vec![0x99; 16];
    let mut reordered = good.clone();
    reordered.target_chain.reverse();
    let mut other_op = good.clone();
    other_op.operation = "metadata.backup_policy.create".into();
    for (why, bad) in [
        ("another namespace", other_ns),
        ("reordered chain", reordered),
        ("another operation", other_op),
    ] {
        let (_, h, s) = run_nested(
            verify,
            dispatch::METHOD_REPOSITORY_GET,
            bad.encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{why}"
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{why}");
    }
}

/// SEAM-16 INV-EXT-14 (S4.20 P4a, nv-stx6's SEAM-16 L2 on #4059) DENY: only the agent lends: inside the open verify a
/// nested `repository.get` otherwise identical to the relayed one but carrying field 16 (`lent_ids`) is a protocol
/// violation, nothing forwarded. ALLOW: the same read without it is relayed under `(0x0102, "cp-005")` with no route
/// operation in the origin.
#[test]
fn s420p4a_repository_get_carrying_lent_ids_is_a_violation() {
    let verify = verify_row();
    let outer = outer_for(verify);
    let good = repository_get_of(&outer, &get_body("ckpt/0000000000000001.mf"));
    let mut carrying = good.clone();
    carrying.lent_ids = vec![dispatch::LentIds {
        kind: 0x0097,
        ids: vec![vec![0x5C; 16]],
    }];
    let (_, h, s) = run_nested(
        verify,
        dispatch::METHOD_REPOSITORY_GET,
        carrying.encode_to_vec(),
        stored(),
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
    let (r, h, s) = run_nested(
        verify,
        dispatch::METHOD_REPOSITORY_GET,
        good.encode_to_vec(),
        stored(),
    );
    assert!(r.is_ok(), "{r:?}");
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Ok(_))]
    ));
    let f = s.forwards.lock().unwrap();
    let [(_, _, bytes, origin)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    assert_eq!(bytes, &good.encode_to_vec());
    assert_eq!(origin.provider_code, 0x0102);
    assert!(origin.route_operation.is_empty());
}

/// S4.18 B3a (plan item 6 "a bad key (agent)", "an over-bound reply"). DENY, nothing sent, `ERR_MALFORMED_MESSAGE`:
/// keys outside §3.10.1's shape (empty, absolute, `..`, `.`, `//`, a trailing `/`, a backslash, a space, over 512
/// bytes), a `dest_id` that is not 32 lowercase hex, a repository that is not a `RepositoryId`, an unknown field.
/// DENY: storage's answer over the 256 KiB reply bound is `ERR_LIMIT_EXCEEDED`, never truncated. ALLOW: 512 bytes.
#[test]
fn s418_b3a_repository_get_refuses_bad_reads_before_the_scc() {
    let verify = verify_row();
    let outer = outer_for(verify);
    let long = "a".repeat(513);
    let mut bodies: Vec<String> = [
        "",
        "/repository",
        "../x",
        "ckpt/./x",
        "a//b",
        "ckpt/",
        "a\\b",
        "a b",
        long.as_str(),
    ]
    .iter()
    .map(|k| get_body(k))
    .collect();
    bodies.push(get_body("repository").replace(&"d5".repeat(16), &"D5".repeat(16)));
    bodies.push(get_body("repository").replace("br_", "bp_"));
    bodies.push(get_body("repository").replace("\"key\"", "\"extra\":1,\"key\""));
    for body in bodies {
        let (_, h, s) = run_nested(
            verify,
            dispatch::METHOD_REPOSITORY_GET,
            repository_get_of(&outer, &body).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Respond(Err("ERR_MALFORMED_MESSAGE"))]
            ),
            "{body}"
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{body}");
    }
    assert!(repository_key_ok(&"a".repeat(512)));
    let over = DispatchResponse {
        status: 200,
        body: vec![0; dispatch::REPOSITORY_GET_MAX_REPLY_BYTES + 1],
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    let (_, h, _) = run_nested(
        verify,
        dispatch::METHOD_REPOSITORY_GET,
        repository_get_of(&outer, &get_body("repository")).encode_to_vec(),
        over,
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Err("ERR_LIMIT_EXCEEDED"))]
    ));
}

/// S4.18 B3a (the verify route ruled 15 November 2026, conditions 2 and 3). ALLOW: the verify row's dispatch carries
/// the caller (fields 3, 4, 14) and the chain, `policy_id` as field 6, and no idempotency binding and no If-Match
/// (non-mutating), even when the client sent both headers; a 2xx with no audit reference is the answer (nothing was
/// committed). DENY: a `policy_id` that is not a BackupPolicyId is the concealed not-found before anything is sent; an
/// unanswered verify is `ERR_DEPENDENCY_UNAVAILABLE`, as main's unanswered read (it wrote nothing: nothing to
/// reconcile, never `ERR_OUTCOME_UNKNOWN`); a nested
/// read that adds an idempotency binding the open verify does not carry is a violation, nothing relayed.
#[test]
fn s418_b3a_the_verify_dispatch_is_non_mutating_and_carries_the_policy() {
    let verify = verify_row();
    let o = outer_for(verify);
    assert_eq!(o.operation, "namespaces.backup_policies.verify");
    assert_eq!(o.idempotency, None);
    assert_eq!(o.if_match, None);
    assert_eq!(o.target_chain.len(), 2);
    assert_eq!(o.principal_state_generation, PSG);
    let policy = nv_stx_types::id::BackupPolicyId::from_bytes([0xB1; 16])
        .unwrap()
        .to_text();
    assert_eq!(o.path_param("policy_id"), Some(policy.as_str()));
    assert_eq!(o.path_params.len(), 1);
    assert!(dispatch::check_request(&o).is_ok());
    // headers the row does not read are neither bound nor forwarded
    let path = verify_path();
    let p = nv_stx_mgmt_api::route::resolve("POST", path).unwrap().1;
    let with_headers = RouteInput {
        row: verify,
        path,
        params: &p,
        if_match: Ok(Some("\"r1\"")),
        idempotency_key: Ok(Some(KEY)),
        body: VERIFY_BODY,
        query: None,
    };
    assert_eq!(
        outer_request(&session(), &with_headers, &rid(), 0).unwrap(),
        o
    );
    // a policy_id text that names no BackupPolicyId: concealed, nothing built
    let bad_path = "/v1/namespaces/ns_01h00000000000000000000035/backup-policies/bp_NOPE/verify";
    let bad_p = nv_stx_mgmt_api::route::resolve("POST", bad_path).unwrap().1;
    let bad = RouteInput {
        row: verify,
        path: bad_path,
        params: &bad_p,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: VERIFY_BODY,
        query: None,
    };
    assert_eq!(
        outer_request(&session(), &bad, &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
    // the answer: a 2xx without an audit reference passes; an unanswered dispatch is unavailability
    let run_answer = |answer: Result<DispatchResponse, fn() -> RouteFailure>| {
        let d = ClusterDispatch::new(
            Arc::new(Handler {
                nested: Vec::new(),
                answer,
                relayed: Mutex::new(Vec::new()),
                calls: Mutex::new(0),
                roles: Mutex::new(Vec::new()),
                method: dispatch::METHOD_REPOSITORY_GET,
            }),
            Arc::new(Storage {
                forwards: Mutex::new(Vec::new()),
                answer: Ok(stored()),
            }),
        );
        with_input(verify, |i| d.run(&session(), no_reresolve, i, &rid()))
    };
    let result = DispatchResponse {
        status: 200,
        body: br#"{"verified":true}"#.to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    assert_eq!(
        run_answer(Ok(result)),
        Ok(Routed::Ok(200, br#"{"verified":true}"#.to_vec(), None))
    );
    assert_eq!(
        run_answer(Err(|| RouteFailure::Unknown)),
        Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE))
    );
    // a nested read adding a binding the open verify does not carry
    let mut added = repository_get_of(&o, &get_body("repository"));
    added.idempotency = Some(dispatch::IdempotencyBinding {
        key_fingerprint: vec![1; 8],
        binding_digest: vec![2; 32],
        actor_key_digest: vec![3; 32],
    });
    let (_, h, s) = run_nested(
        verify,
        dispatch::METHOD_REPOSITORY_GET,
        added.encode_to_vec(),
        stored(),
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
}

/// S4.18 B3a (nv-stx7's R6, SEAM-14 §3.8 check 6): a restricted session's restriction never admits a product dispatch.
/// DENY: a `HostMaintenance` session on the verify row is `AUZ_DENIED` and the handler is never called. ALLOW: the same
/// request from the unrestricted session reaches it.
#[test]
fn s418_b3a_a_restricted_session_dispatches_nothing() {
    let verify = verify_row();
    let mk = || {
        let h = Arc::new(Handler {
            nested: Vec::new(),
            answer: Ok(stored()),
            relayed: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            roles: Mutex::new(Vec::new()),
            method: dispatch::METHOD_REPOSITORY_GET,
        });
        let d = ClusterDispatch::new(
            Arc::clone(&h) as Arc<dyn RouteHandler>,
            Arc::new(Storage {
                forwards: Mutex::new(Vec::new()),
                answer: Ok(stored()),
            }),
        );
        (d, h)
    };
    let mut restricted = session();
    restricted.restriction = Restriction::HostMaintenance;
    let (d, h) = mk();
    assert_eq!(
        with_input(verify, |i| d.run(&restricted, no_reresolve, i, &rid())),
        Err(Refused::Code(auz::AUZ_DENIED))
    );
    assert_eq!(*h.calls.lock().unwrap(), 0);
    let (d, h) = mk();
    assert!(with_input(verify, |i| d.run(&session(), no_reresolve, i, &rid())).is_ok());
    assert_eq!(*h.calls.lock().unwrap(), 1);
}

/// CP-005's nested `metadata.dispatch` of `op` for `outer`: the open dispatch's caller fields and chain.
fn metadata_of(outer: &DispatchRequest, op: &str) -> DispatchRequest {
    let policy = nv_stx_types::id::BackupPolicyId::from_bytes([0xB1; 16])
        .unwrap()
        .to_text();
    DispatchRequest {
        operation: op.into(),
        body: format!(r#"{{"policy_id":"{policy}"}}"#).into_bytes(),
        ..repository_get_of(outer, "")
    }
}

/// S4.18 B3a (nv-stx's CP-005 verify-ids ruling, condition 3). ALLOW: inside CP-005's verify a nested `0x0101`
/// `metadata.backup_policy.get` with the open dispatch's caller is relayed byte for byte under origin
/// `(0x0101, "cp-005", digest)`. DENY (violation, nothing relayed): any other `0x0101` operation inside the verify
/// (the policy create, the profile update, an unknown one), and the policy get outside a verify (under the create).
#[test]
fn s418_b3a_inside_verify_the_only_metadata_operation_is_the_policy_get() {
    let verify = verify_row();
    let outer = outer_for(verify);
    let get = metadata_of(&outer, dispatch::OPERATION_BACKUP_POLICY_GET);
    let (r, h, s) = run_nested(
        verify,
        dispatch::METHOD_METADATA_DISPATCH,
        get.encode_to_vec(),
        stored(),
    );
    assert!(r.is_ok(), "{r:?}");
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Ok(_))]
    ));
    let f = s.forwards.lock().unwrap();
    let [(role, _, bytes, origin)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    assert_eq!(*role, HandlerRole::Metadata);
    assert_eq!(bytes, &get.encode_to_vec());
    assert_eq!(origin.provider_code, 0x0101);
    assert_eq!(origin.provider, "cp-005");
    drop(f);
    for op in [
        "metadata.backup_policy.create",
        "metadata.namespace_security_profile.update",
        "metadata.backup_policy.list",
    ] {
        let (_, h, s) = run_nested(
            verify,
            dispatch::METHOD_METADATA_DISPATCH,
            metadata_of(&outer, op).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{op}"
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{op}");
    }
    // the policy get outside a verify
    let create = row_as(ProviderRole::Backup, "namespaces.backup_policies.create");
    let under_create = metadata_of(&outer_for(create), dispatch::OPERATION_BACKUP_POLICY_GET);
    let (_, h, s) = run_nested(
        create,
        dispatch::METHOD_METADATA_DISPATCH,
        under_create.encode_to_vec(),
        stored(),
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
}

/// S4.18 B5 (XO-approved 16 November 2026). The policy get row goes to CP-005 (role `backup`) as a read: no field 9,
/// field 6 the path's `policy_id`, only `0x0101` listed. ALLOW: under that dispatch a nested `metadata.backup_policy.get`
/// with the open dispatch's caller is relayed byte for byte under origin `(0x0101, "cp-005", digest)`, and the verify
/// keeps it too. DENY (violation, nothing relayed): every other `0x0101` operation under the get dispatch, a
/// `repository.get` under it (`0x0102` stays verify-only), and the policy read under the create dispatch or a
/// non-backup dispatch (the profile update).
#[test]
fn s418_b5_the_policy_get_is_relayed_inside_verify_or_get_only() {
    use nv_stx_mgmt_api::dispatch::{METHOD_METADATA_DISPATCH, METHOD_REPOSITORY_GET};
    let get = get_row();
    assert_eq!(get.operation.0, dispatch::OPERATION_BACKUP_POLICY_GET_ROUTE);
    assert_eq!(
        host_methods_for(ProviderRole::Backup, get.operation.0),
        &[METHOD_METADATA_DISPATCH]
    );
    // the scope is exactly CP-005's verify and get
    assert!(policy_read_open(ProviderRole::Backup, get.operation.0));
    assert!(policy_read_open(
        ProviderRole::Backup,
        dispatch::OPERATION_BACKUP_POLICY_VERIFY
    ));
    for (role, op) in [
        (
            ProviderRole::ProductAdmin,
            dispatch::OPERATION_BACKUP_POLICY_GET_ROUTE,
        ),
        (
            ProviderRole::ProductAdmin,
            dispatch::OPERATION_BACKUP_POLICY_VERIFY,
        ),
        (ProviderRole::Backup, "namespaces.backup_policies.create"),
        (ProviderRole::Backup, "namespaces.backup_policies.list"),
    ] {
        assert!(!policy_read_open(role, op), "{role:?} {op}");
    }
    // the outer dispatch: a read carrying the policy, no key
    let outer = outer_for(get);
    assert_eq!(outer.operation, dispatch::OPERATION_BACKUP_POLICY_GET_ROUTE);
    assert_eq!(outer.idempotency, None);
    assert_eq!(outer.if_match, None);
    assert!(outer.body.is_empty());
    assert_eq!(
        outer.path_param("policy_id"),
        Some(
            nv_stx_types::id::BackupPolicyId::from_bytes([0xB1; 16])
                .unwrap()
                .to_text()
                .as_str()
        )
    );
    // ALLOW: the one policy read under the get dispatch
    let read = metadata_of(&outer, dispatch::OPERATION_BACKUP_POLICY_GET);
    let (r, h, s) = run_nested(
        get,
        METHOD_METADATA_DISPATCH,
        read.encode_to_vec(),
        stored(),
    );
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(h.roles.lock().unwrap().as_slice(), &[ProviderRole::Backup]);
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Ok(_))]
    ));
    let f = s.forwards.lock().unwrap();
    let [(role, _, bytes, origin)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    assert_eq!(*role, HandlerRole::Metadata);
    assert_eq!(bytes, &read.encode_to_vec());
    assert_eq!(origin.provider_code, 0x0101);
    assert_eq!(origin.provider, "cp-005");
    drop(f);
    // DENY: another 0x0101 operation under the get dispatch
    for op in [
        "metadata.backup_policy.create",
        "metadata.namespace_security_profile.update",
        "metadata.backup_policy.list",
    ] {
        let (_, h, s) = run_nested(
            get,
            METHOD_METADATA_DISPATCH,
            metadata_of(&outer, op).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{op}"
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{op}");
    }
    // DENY: repository.get under the get dispatch
    let (_, h, s) = run_nested(
        get,
        METHOD_REPOSITORY_GET,
        repository_get_of(&outer, &get_body("repository")).encode_to_vec(),
        stored(),
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
    // DENY: the policy read under the create dispatch and under a non-backup dispatch
    let create = row_as(ProviderRole::Backup, "namespaces.backup_policies.create");
    for (why, open) in [("create", create), ("profile update", row())] {
        let read = metadata_of(&outer_for(open), dispatch::OPERATION_BACKUP_POLICY_GET);
        let (_, h, s) = run_nested(
            open,
            METHOD_METADATA_DISPATCH,
            read.encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{why}"
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{why}");
    }
}

/// XO MAJOR on #2803's merge (17 November 2026): the relay's role check for a bound inner operation is explicit, not
/// implied by the registry. REGISTRY: every row of a bound outer operation dispatches to CP-005 (role `backup`). DENY:
/// each bound pair on every other role is refused, and the B5 policy get row served on `product_admin` relays no
/// nested `metadata.backup_policy.get` (violation, nothing forwarded). ALLOW: each bound pair on `backup`, and the real
/// policy get row relays it.
#[test]
fn s418_t21d_a_bound_inner_operation_is_relayed_only_on_the_backup_role() {
    use nv_stx_mgmt_api::dispatch::METHOD_METADATA_DISPATCH;
    for (outer, inner) in dispatch::BOUND_INNER_OPERATIONS {
        let rows: Vec<&RouteSpec> = nv_stx_mgmt_api::ROUTES
            .iter()
            .filter(|r| r.operation.0 == *outer)
            .collect();
        assert!(!rows.is_empty(), "{outer}: no registry row");
        for r in rows {
            assert!(
                matches!(
                    r.class,
                    RouteClass::ProductDispatch {
                        role: ProviderRole::Backup
                    }
                ),
                "{outer}: {:?}",
                r.class
            );
        }
        for role in ProviderRole::ALL {
            assert_eq!(
                nested_metadata_op_ok(role, outer, inner),
                role == ProviderRole::Backup,
                "{role:?} {outer} {inner}"
            );
        }
    }
    let get = get_row();
    // DENY: the policy get row, unchanged but for its role
    let other: &'static RouteSpec = Box::leak(Box::new(RouteSpec {
        class: RouteClass::ProductDispatch {
            role: ProviderRole::ProductAdmin,
        },
        ..*get
    }));
    let read = metadata_of(&outer_for(other), dispatch::OPERATION_BACKUP_POLICY_GET);
    let (_, h, s) = run_nested(
        other,
        METHOD_METADATA_DISPATCH,
        read.encode_to_vec(),
        stored(),
    );
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
    // ALLOW: the real row, CP-005's
    let read = metadata_of(&outer_for(get), dispatch::OPERATION_BACKUP_POLICY_GET);
    let (r, h, s) = run_nested(
        get,
        METHOD_METADATA_DISPATCH,
        read.encode_to_vec(),
        stored(),
    );
    assert!(r.is_ok(), "{r:?}");
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Ok(_))]
    ));
    assert_eq!(s.forwards.lock().unwrap().len(), 1);
}

/// S4.18 T2-1d-3b (the verify binding, condition 3, extended to the backup routes). ALLOW: inside the backup create
/// the one `metadata.backup.open`, inside the backup get the one `metadata.backup.get`, each relayed under origin
/// `(0x0101, "cp-005", digest)`. DENY (violation, nothing relayed): the other route's inner operation, the policy get
/// inside either, and either inner operation inside the policy create.
#[test]
fn s418_t21d3b_an_inner_backup_operation_is_relayed_only_inside_its_own_route() {
    let create = row_as(ProviderRole::Backup, dispatch::OPERATION_BACKUPS_CREATE);
    let get = row_as(ProviderRole::Backup, dispatch::OPERATION_BACKUPS_GET);
    let policy_create = row_as(ProviderRole::Backup, "namespaces.backup_policies.create");
    for (row, op) in [
        (create, dispatch::OPERATION_BACKUP_OPEN),
        (get, dispatch::OPERATION_BACKUP_GET),
    ] {
        let nested = metadata_of(&outer_for(row), op);
        let (r, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            nested.encode_to_vec(),
            stored(),
        );
        assert!(r.is_ok(), "{op}: {r:?}");
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Respond(Ok(_))]
            ),
            "{op}"
        );
        let f = s.forwards.lock().unwrap();
        let [(_, _, bytes, origin)] = f.as_slice() else {
            panic!("{op}: {}", f.len())
        };
        assert_eq!(bytes, &nested.encode_to_vec(), "{op}");
        assert_eq!(
            (origin.provider_code, origin.provider.as_str()),
            (0x0101, "cp-005")
        );
    }
    for (row, op) in [
        (create, dispatch::OPERATION_BACKUP_GET),
        (create, dispatch::OPERATION_BACKUP_POLICY_GET),
        (get, dispatch::OPERATION_BACKUP_OPEN),
        (get, dispatch::OPERATION_BACKUP_POLICY_GET),
        (policy_create, dispatch::OPERATION_BACKUP_OPEN),
        (policy_create, dispatch::OPERATION_BACKUP_GET),
    ] {
        let (_, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            metadata_of(&outer_for(row), op).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{} / {op}",
            row.operation.0
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{op}");
    }
}

/// S4.18 T2-1d-3b. ALLOW: the backup create's 202 is answered with `Location` = the request path + `/` + the opened
/// checkpoint's ID. DENY: a 202 naming no checkpoint is outcome unknown (the key fingerprint), never a 202 without
/// its `Location`; the GET's checkpoint text that is no `CheckpointId` is the concealed not-found before any dispatch.
#[test]
fn s418_t21d3b_the_backup_202_names_the_checkpoint_in_location() {
    let path = "/v1/namespaces/ns_01h00000000000000000000035/backups";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let ck = nv_stx_types::id::CheckpointId::from_bytes([0xC1; 16])
        .unwrap()
        .to_text();
    let run = |body: String| {
        let h = Arc::new(Handler {
            nested: Vec::new(),
            answer: Ok(DispatchResponse {
                status: 202,
                body: body.into_bytes(),
                etag_revision: None,
                audit_ref: vec![0xA5; 40],
            }),
            relayed: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            roles: Mutex::new(Vec::new()),
            method: dispatch::METHOD_METADATA_DISPATCH,
        });
        let s = Arc::new(Storage {
            forwards: Mutex::new(Vec::new()),
            answer: Ok(stored()),
        });
        let d = ClusterDispatch::new(h as Arc<dyn RouteHandler>, s as Arc<dyn StorageScc>);
        d.run(
            &session(),
            no_reresolve,
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(Some(KEY)),
                body: br#"{"policy_id":"bp_01h00000000000000000000036"}"#,
                query: None,
            },
            &rid(),
        )
    };
    let body = format!(
        r#"{{"checkpoint_id":"{ck}","seq":"1","kind":"full","barrier_ts":"7","state":"open"}}"#
    );
    match run(body.clone()) {
        Ok(Routed::Located(202, b, location)) => {
            assert_eq!(b, body.into_bytes());
            assert_eq!(location, format!("{path}/{ck}"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        run(r#"{"state":"open"}"#.into()),
        Err(Refused::Unknown(_))
    ));
    let bad = "/v1/namespaces/ns_01h00000000000000000000035/backups/ck_x";
    let (g, gp) = nv_stx_mgmt_api::route::resolve("GET", bad).unwrap();
    let refused = outer_request(
        &session(),
        &RouteInput {
            row: g,
            path: bad,
            params: &gp,
            if_match: Ok(None),
            idempotency_key: Ok(None),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    );
    assert_eq!(
        refused.err(),
        Some(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))
    );
}

/// S4.18 T4-1c (the verify binding, condition 3, extended to the restore routes). ALLOW: inside each restore route its
/// own inner operation only, relayed under origin `(0x0101, "cp-005", digest)`. DENY (violation, nothing relayed):
/// another restore route's inner operation, the backup open inside the restore create, and each restore inner
/// operation inside the backup create.
#[test]
fn s418_t41_a_restore_inner_operation_is_relayed_only_inside_its_own_route() {
    let create = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_CREATE);
    let get = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_GET);
    let abort = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_ABORT);
    let backups = row_as(ProviderRole::Backup, dispatch::OPERATION_BACKUPS_CREATE);
    for (row, op) in [
        (create, dispatch::OPERATION_RESTORE_CREATE),
        (get, dispatch::OPERATION_RESTORE_GET),
        (abort, dispatch::OPERATION_RESTORE_ABORT),
    ] {
        let nested = metadata_of(&outer_for(row), op);
        let (r, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            nested.encode_to_vec(),
            stored(),
        );
        assert!(r.is_ok(), "{op}: {r:?}");
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Respond(Ok(_))]
            ),
            "{op}"
        );
        let f = s.forwards.lock().unwrap();
        let [(_, _, bytes, origin)] = f.as_slice() else {
            panic!("{op}: {}", f.len())
        };
        assert_eq!(bytes, &nested.encode_to_vec(), "{op}");
        assert_eq!(
            (origin.provider_code, origin.provider.as_str()),
            (0x0101, "cp-005")
        );
    }
    for (row, op) in [
        (create, dispatch::OPERATION_RESTORE_ABORT),
        (create, dispatch::OPERATION_RESTORE_GET),
        (create, dispatch::OPERATION_BACKUP_OPEN),
        (get, dispatch::OPERATION_RESTORE_CREATE),
        (abort, dispatch::OPERATION_RESTORE_CREATE),
        (abort, dispatch::OPERATION_RESTORE_GET),
        (backups, dispatch::OPERATION_RESTORE_CREATE),
        (backups, dispatch::OPERATION_RESTORE_ABORT),
    ] {
        let (_, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            metadata_of(&outer_for(row), op).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{} / {op}",
            row.operation.0
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{op}");
    }
}

/// S4.18 T4-2 (the restore binding, extended to validate and start). ALLOW: inside the validate the one
/// `metadata.restore.validate`, inside the start the one `metadata.restore.start`, each relayed byte for byte under
/// origin `(0x0101, "cp-005", digest)`. DENY (violation, nothing relayed): the other's inner operation, the abort's,
/// the create's and the get's inside either, and either inner operation inside the abort, the create and the backup
/// create.
#[test]
fn s418_t42_a_restore_validate_or_start_is_relayed_only_inside_its_own_route() {
    let validate = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_VALIDATE);
    let start = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_START);
    let abort = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_ABORT);
    let create = row_as(ProviderRole::Backup, dispatch::OPERATION_RESTORES_CREATE);
    let backups = row_as(ProviderRole::Backup, dispatch::OPERATION_BACKUPS_CREATE);
    for (row, op) in [
        (validate, dispatch::OPERATION_RESTORE_VALIDATE),
        (start, dispatch::OPERATION_RESTORE_START),
    ] {
        let nested = metadata_of(&outer_for(row), op);
        let (r, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            nested.encode_to_vec(),
            stored(),
        );
        assert!(r.is_ok(), "{op}: {r:?}");
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Respond(Ok(_))]
            ),
            "{op}"
        );
        let f = s.forwards.lock().unwrap();
        let [(_, _, bytes, origin)] = f.as_slice() else {
            panic!("{op}: {}", f.len())
        };
        assert_eq!(bytes, &nested.encode_to_vec(), "{op}");
        assert_eq!(
            (origin.provider_code, origin.provider.as_str()),
            (0x0101, "cp-005")
        );
    }
    for (row, op) in [
        (validate, dispatch::OPERATION_RESTORE_START),
        (validate, dispatch::OPERATION_RESTORE_ABORT),
        (validate, dispatch::OPERATION_RESTORE_CREATE),
        (validate, dispatch::OPERATION_RESTORE_GET),
        (start, dispatch::OPERATION_RESTORE_VALIDATE),
        (start, dispatch::OPERATION_RESTORE_ABORT),
        (start, dispatch::OPERATION_RESTORE_GET),
        (abort, dispatch::OPERATION_RESTORE_VALIDATE),
        (abort, dispatch::OPERATION_RESTORE_START),
        (create, dispatch::OPERATION_RESTORE_VALIDATE),
        (create, dispatch::OPERATION_RESTORE_START),
        (backups, dispatch::OPERATION_RESTORE_VALIDATE),
        (backups, dispatch::OPERATION_RESTORE_START),
    ] {
        let (_, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            metadata_of(&outer_for(row), op).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{} / {op}",
            row.operation.0
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{op}");
    }
}

/// S4.18 T5-1 (the backup routes' binding, extended to the export routes). ALLOW: inside the export the one
/// `metadata.backup.export`, inside the export get the one `metadata.backup.export_get`, each relayed byte for byte
/// under origin `(0x0101, "cp-005", digest)`. DENY (violation, nothing relayed): the other export route's inner
/// operation, the backup open and get inside either, and either export inner operation inside the backup create.
#[test]
fn s418_t51_an_inner_export_operation_is_relayed_only_inside_its_own_route() {
    let export = row_as(ProviderRole::Backup, dispatch::OPERATION_BACKUPS_EXPORT);
    let get = row_as(
        ProviderRole::Backup,
        dispatch::OPERATION_BACKUPS_EXPORTS_GET,
    );
    let create = row_as(ProviderRole::Backup, dispatch::OPERATION_BACKUPS_CREATE);
    for (row, op) in [
        (export, dispatch::OPERATION_BACKUP_EXPORT),
        (get, dispatch::OPERATION_BACKUP_EXPORT_GET),
    ] {
        let nested = metadata_of(&outer_for(row), op);
        let (r, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            nested.encode_to_vec(),
            stored(),
        );
        assert!(r.is_ok(), "{op}: {r:?}");
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Respond(Ok(_))]
            ),
            "{op}"
        );
        let f = s.forwards.lock().unwrap();
        let [(_, _, bytes, origin)] = f.as_slice() else {
            panic!("{op}: {}", f.len())
        };
        assert_eq!(bytes, &nested.encode_to_vec(), "{op}");
        assert_eq!(
            (origin.provider_code, origin.provider.as_str()),
            (0x0101, "cp-005")
        );
    }
    for (row, op) in [
        (export, dispatch::OPERATION_BACKUP_EXPORT_GET),
        (export, dispatch::OPERATION_BACKUP_OPEN),
        (export, dispatch::OPERATION_BACKUP_GET),
        (get, dispatch::OPERATION_BACKUP_EXPORT),
        (get, dispatch::OPERATION_BACKUP_OPEN),
        (get, dispatch::OPERATION_BACKUP_GET),
        (create, dispatch::OPERATION_BACKUP_EXPORT),
        (create, dispatch::OPERATION_BACKUP_EXPORT_GET),
    ] {
        let (_, h, s) = run_nested(
            row,
            dispatch::METHOD_METADATA_DISPATCH,
            metadata_of(&outer_for(row), op).encode_to_vec(),
            stored(),
        );
        assert!(
            matches!(
                h.relayed.lock().unwrap().as_slice(),
                [NestedAnswer::Violation(_)]
            ),
            "{} / {op}",
            row.operation.0
        );
        assert!(s.forwards.lock().unwrap().is_empty(), "{op}");
    }
}

/// S4.18 T4-1c. ALLOW: the restore create's 202 is answered with `Location` = the request path + `/` + the planned
/// restore's ID; the get and abort carry `{restore_id}` as field 6. DENY: a 202 naming no restore is outcome unknown
/// (the key fingerprint), never a 202 without its `Location`; a body over the row's 1024 bytes is 413 before any
/// dispatch; a `{restore_id}` text that is no `RestoreId` is the concealed not-found before any dispatch.
#[test]
fn s418_t41_the_restore_202_names_the_restore_in_location() {
    let path = "/v1/namespaces/ns_01h00000000000000000000035/restores";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let rd = nv_stx_types::id::RestoreId::from_bytes([0xD1; 16])
        .unwrap()
        .to_text();
    let run = |answer: String, body: &[u8]| {
        let h = Arc::new(Handler {
            nested: Vec::new(),
            answer: Ok(DispatchResponse {
                status: 202,
                body: answer.into_bytes(),
                etag_revision: None,
                audit_ref: vec![0xA5; 40],
            }),
            relayed: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            roles: Mutex::new(Vec::new()),
            method: dispatch::METHOD_METADATA_DISPATCH,
        });
        let s = Arc::new(Storage {
            forwards: Mutex::new(Vec::new()),
            answer: Ok(stored()),
        });
        let d = ClusterDispatch::new(
            Arc::clone(&h) as Arc<dyn RouteHandler>,
            s as Arc<dyn StorageScc>,
        );
        let r = d.run(
            &session(),
            no_reresolve,
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(Some(KEY)),
                body,
                query: None,
            },
            &rid(),
        );
        (r, *h.calls.lock().unwrap())
    };
    let body = br#"{"policy_id":"bp_01h00000000000000000000036"}"#;
    let answer = format!(r#"{{"restore_id":"{rd}","state":"planned"}}"#);
    match run(answer.clone(), body) {
        (Ok(Routed::Located(202, b, location)), 1) => {
            assert_eq!(b, answer.into_bytes());
            assert_eq!(location, format!("{path}/{rd}"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        run(r#"{"state":"planned"}"#.into(), body).0,
        Err(Refused::Unknown(_))
    ));
    // nv-stx3's condition (a): over the row's bound is refused before anything is dispatched
    let big = vec![b' '; dispatch::RESTORE_CREATE_MAX_BODY_BYTES + 1];
    let (r, calls) = run(String::new(), &big);
    assert_eq!(r.err(), Some(Refused::Status(err::ERR_LIMIT_EXCEEDED, 413)));
    assert_eq!(calls, 0);
    for (method, tail) in [("GET", ""), ("POST", "/abort")] {
        let good = format!("{path}/{rd}{tail}");
        let (g, gp) = nv_stx_mgmt_api::route::resolve(method, &good).unwrap();
        let o = outer_request(
            &session(),
            &RouteInput {
                row: g,
                path: &good,
                params: &gp,
                if_match: Ok(None),
                idempotency_key: Ok((method == "POST").then_some(KEY)),
                body: b"",
                query: None,
            },
            &rid(),
            0,
        )
        .unwrap();
        assert_eq!(o.path_param("restore_id"), Some(rd.as_str()), "{method}");
        let bad = format!("{path}/rd_x{tail}");
        let (g, gp) = nv_stx_mgmt_api::route::resolve(method, &bad).unwrap();
        let refused = outer_request(
            &session(),
            &RouteInput {
                row: g,
                path: &bad,
                params: &gp,
                if_match: Ok(None),
                idempotency_key: Ok((method == "POST").then_some(KEY)),
                body: b"",
                query: None,
            },
            &rid(),
            0,
        );
        assert_eq!(
            refused.err(),
            Some(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
            "{method}"
        );
    }
}

/// The test namespace's checkpoint `[0xC1; 16]` and export `[0xE1; 16]`, as text.
fn export_ids() -> (String, String) {
    let ck = nv_stx_types::id::CheckpointId::from_bytes([0xC1; 16])
        .unwrap()
        .to_text();
    let xp = nv_stx_types::id::ExportId::from_bytes([0xE1; 16])
        .unwrap()
        .to_text();
    (ck, xp)
}

/// Runs one export-route request `method path` as `who` (no body; `key` as its Idempotency-Key) against a CP-005
/// stand-in answering `answer` after relaying `nested` (built from the request's own outer dispatch when given).
fn run_export_route(
    who: &VerifiedClusterSession,
    method: &str,
    path: &'static str,
    key: Option<&'static str>,
    nested: Option<&str>,
    answer: DispatchResponse,
) -> (Result<Routed, Refused>, Arc<Handler>, Arc<Storage>) {
    let (row, p) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &p,
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: b"",
        query: None,
    };
    let nested = nested
        .and_then(|op| {
            outer_request(who, &input, &rid(), 0)
                .ok()
                .map(|o| metadata_of(&o, op))
        })
        .map(|n| vec![n.encode_to_vec()])
        .unwrap_or_default();
    let h = Arc::new(Handler {
        nested,
        answer: Ok(answer),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(stored()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(who, no_reresolve, &input, &rid()), h, s)
}

/// S4.18 T5-1. ALLOW: the export's 202 is answered with `Location` = the request path with `/export` replaced by
/// `/exports/{export_id}`, the opened export's URL, and the body as it is. DENY: a 202 naming no export is outcome
/// unknown (the key fingerprint), never a 202 without its `Location`.
#[test]
fn s418_t51_the_export_202_names_the_export_in_location() {
    let (ck, xp) = export_ids();
    let base = format!("/v1/namespaces/ns_01h00000000000000000000035/backups/{ck}");
    let path: &'static str = Box::leak(format!("{base}/export").into_boxed_str());
    let opened = |body: String| DispatchResponse {
        status: 202,
        body: body.into_bytes(),
        etag_revision: None,
        audit_ref: vec![0xA5; 40],
    };
    let body = format!(
        r#"{{"export_id":"{xp}","checkpoint_id":"{ck}","snapshot_ts":"7","state":"open"}}"#
    );
    let (r, h, _) = run_export_route(
        &session(),
        "POST",
        path,
        Some(KEY),
        None,
        opened(body.clone()),
    );
    match r {
        Ok(Routed::Located(202, b, location)) => {
            assert_eq!(b, body.into_bytes());
            assert_eq!(location, format!("{base}/exports/{xp}"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(*h.roles.lock().unwrap(), [ProviderRole::Backup]);
    let (r, _, _) = run_export_route(
        &session(),
        "POST",
        path,
        Some(KEY),
        None,
        opened(format!(r#"{{"checkpoint_id":"{ck}","state":"open"}}"#)),
    );
    assert!(matches!(r, Err(Refused::Unknown(_))), "{r:?}");
}

/// S4.18 T5-1 export get, ALLOW: the owner's GET of its own export is dispatched to CP-005 (role `backup`) with the
/// chain [the session's tenant, the path's namespace] and the checkpoint and export as path parameters, in that order;
/// no key, no `If-Match`, no body; the nested `metadata.backup.export_get` is relayed to storage once and the 200 view
/// is answered as it is.
#[test]
fn s418_t51_the_export_get_relays_the_owners_own_export_on_the_backup_role() {
    let (ck, xp) = export_ids();
    let path: &'static str = Box::leak(
        format!("/v1/namespaces/ns_01h00000000000000000000035/backups/{ck}/exports/{xp}")
            .into_boxed_str(),
    );
    let (row, p) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    assert_eq!(row.operation.0, dispatch::OPERATION_BACKUPS_EXPORTS_GET);
    let o = outer_request(
        &session(),
        &RouteInput {
            row,
            path,
            params: &p,
            if_match: Ok(None),
            idempotency_key: Ok(None),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    )
    .unwrap();
    let kinds: Vec<i32> = o.target_chain.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [ScopeKind::Tenant as i32, ScopeKind::Namespace as i32]
    );
    assert_eq!(o.target_chain[0].id, TENANT.to_vec());
    assert_eq!(
        o.path_params,
        [
            dispatch::PathParam {
                name: "checkpoint_id".into(),
                value: ck.clone(),
            },
            dispatch::PathParam {
                name: "export_id".into(),
                value: xp.clone(),
            },
        ]
    );
    assert!(o.idempotency.is_none() && o.if_match.is_none() && o.body.is_empty());
    assert!(dispatch::check_request(&o).is_ok());
    let view = format!(
        r#"{{"export_id":"{xp}","checkpoint_id":"{ck}","snapshot_ts":"7","export_root":"bak/nvstx-exp/v1/{xp}/","state":"open"}}"#
    );
    let answer = DispatchResponse {
        status: 200,
        body: view.clone().into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    let (r, h, s) = run_export_route(
        &session(),
        "GET",
        path,
        None,
        Some(dispatch::OPERATION_BACKUP_EXPORT_GET),
        answer,
    );
    match r {
        Ok(Routed::Ok(200, b, _)) => assert_eq!(b, view.into_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(*h.roles.lock().unwrap(), [ProviderRole::Backup]);
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Respond(Ok(_))]
    ));
    assert_eq!(s.forwards.lock().unwrap().len(), 1);
}

/// S4.18 T5-1 export get, DENY (tenancy and role): another tenant's namespace is never named from the path (the chain
/// is the session's own tenant, so the handler's owner check conceals it); a system principal is refused as on the
/// backup get, and a checkpoint or export text that is no `CheckpointId`/`ExportId` is the concealed not-found, each
/// before anything reaches CP-005 or storage; and the same row served on another role relays no nested
/// `metadata.backup.export_get` (violation, nothing forwarded).
#[test]
fn s418_t51_the_export_get_refuses_another_tenant_and_another_role() {
    let (ck, xp) = export_ids();
    let at = |ns: &str, ck: &str, xp: &str| -> &'static str {
        Box::leak(format!("/v1/namespaces/{ns}/backups/{ck}/exports/{xp}").into_boxed_str())
    };
    let foreign_ns = "ns_01h000000000000000000000zz";
    let path = at(foreign_ns, &ck, &xp);
    let o = with_get(path, |i| outer_request(&session(), i, &rid(), 0)).unwrap();
    assert_eq!(o.target_chain[0].id, TENANT.to_vec());
    assert!(
        o.target_chain
            .iter()
            .all(|s| s.kind != ScopeKind::Bucket as i32)
    );
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    let backup_get = format!("/v1/namespaces/ns_01h00000000000000000000035/backups/{ck}");
    let backup_get: &'static str = Box::leak(backup_get.into_boxed_str());
    let backup_refusal =
        with_get(backup_get, |i| outer_request(&system, i, &rid(), 0)).unwrap_err();
    let ns = "ns_01h00000000000000000000035";
    let xp_as_ck = xp.replacen("xp_", "ck_", 1);
    for (who, path, want) in [
        (&system, at(ns, &ck, &xp), backup_refusal),
        (
            &session(),
            at(ns, "ck_zzzzzzzzzzzzzzzzzzzzzzzzzz", &xp),
            Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
        ),
        (
            &session(),
            at(ns, &ck, "xp_0"),
            Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
        ),
        (
            &session(),
            at(ns, &ck, &xp_as_ck),
            Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
        ),
    ] {
        let (r, h, s) = run_export_route(who, "GET", path, None, None, stored());
        assert_eq!(r.unwrap_err(), want, "{path}");
        assert_eq!(*h.calls.lock().unwrap(), 0, "{path}");
        assert!(s.forwards.lock().unwrap().is_empty(), "{path}");
    }
    // the export get row, unchanged but for its role
    let real = nv_stx_mgmt_api::route::resolve("GET", at(ns, &ck, &xp))
        .unwrap()
        .0;
    let other: &'static RouteSpec = Box::leak(Box::new(RouteSpec {
        class: RouteClass::ProductDispatch {
            role: ProviderRole::ProductAdmin,
        },
        ..*real
    }));
    let path = at(ns, &ck, &xp);
    let (_, h, s) = with_get(path, |i| {
        let i = RouteInput { row: other, ..*i };
        let nested = metadata_of(
            &outer_request(&session(), &i, &rid(), 0).unwrap(),
            dispatch::OPERATION_BACKUP_EXPORT_GET,
        );
        let h = Arc::new(Handler {
            nested: vec![nested.encode_to_vec()],
            answer: Ok(stored()),
            relayed: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            roles: Mutex::new(Vec::new()),
            method: dispatch::METHOD_METADATA_DISPATCH,
        });
        let s = Arc::new(Storage {
            forwards: Mutex::new(Vec::new()),
            answer: Ok(stored()),
        });
        let d = ClusterDispatch::new(
            Arc::clone(&h) as Arc<dyn RouteHandler>,
            Arc::clone(&s) as Arc<dyn StorageScc>,
        );
        (d.run(&session(), no_reresolve, &i, &rid()), h, s)
    });
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty());
}

/// Runs `f` on the GET of `path` as a client sends it: no key, no `If-Match`, no body.
fn with_get<T>(path: &'static str, f: impl FnOnce(&RouteInput<'_>) -> T) -> T {
    let (row, p) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    f(&RouteInput {
        row,
        path,
        params: &p,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: None,
    })
}

/// S4.7 slice 5: the `If-Match` rule is the row's. ALLOW: the role-binding create row (`revision: none`) dispatches
/// with no `If-Match`, field 8 unset, and a tag the client sent anyway is not carried. DENY: the profile row still
/// refuses a missing one (428), and several tags are refused on either row (412).
#[test]
fn s47_5_a_row_without_a_revision_rule_dispatches_without_if_match() {
    let path = "/v1/namespaces/ns_01h00000000000000000000035/role-bindings";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    assert_eq!(row.operation.0, "namespaces.role_bindings.create");
    let body = br#"{"principal_id":"pr_01h00000000000000000000036","role":"namespace.admin"}"#;
    let at = |if_match| RouteInput {
        row,
        path,
        params: &p,
        if_match,
        idempotency_key: Ok(Some(KEY)),
        body,
        query: None,
    };
    for sent in [None, Some("\"r9\"")] {
        let o = outer_request(&session(), &at(Ok(sent)), &rid(), 0).unwrap();
        assert_eq!(o.if_match, None, "{sent:?}");
        assert_eq!(o.operation, "namespaces.role_bindings.create");
        assert_eq!(o.target_chain.len(), 2);
    }
    // the binding digest does not depend on a tag the row ignores
    let a = outer_request(&session(), &at(Ok(None)), &rid(), 0).unwrap();
    let b = outer_request(&session(), &at(Ok(Some("\"r9\""))), &rid(), 0).unwrap();
    assert_eq!(a.idempotency, b.idempotency);
    assert_eq!(
        outer_request(&session(), &at(Err(())), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_REVISION_CONFLICT)
    );
    let pp = params();
    assert_eq!(
        outer_request(
            &session(),
            &input(&pp, Ok(None), Ok(Some(KEY)), BODY),
            &rid(),
            0
        )
        .unwrap_err(),
        Refused::Code(err::ERR_PRECONDITION_REQUIRED)
    );
}

/// S3.9 slice 5: `POST /v1/namespaces/{namespace_id}/jobs` is a cluster ProductAdmin row. ALLOW: it dispatches
/// `namespaces.jobs.create` with the body unchanged, the idempotency binding and the chain `[session's tenant,
/// namespace]` (the tenant is never the caller's to name). DENY: without an Idempotency-Key it is refused before any
/// dispatch, and a system principal (no tenant) is refused.
#[test]
fn s39_5_the_job_request_row_dispatches_with_its_key_under_the_sessions_tenant() {
    let path = "/v1/namespaces/ns_01h00000000000000000000035/jobs";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    assert_eq!(row.operation.0, "namespaces.jobs.create");
    assert!(matches!(
        row.class,
        RouteClass::ProductDispatch {
            role: nv_stx_mgmt_api::discovery::ProviderRole::ProductAdmin
        }
    ));
    let body = br#"{"bucket_id":"bk_01h00000000000000000000037","key":"a/b","version_id":"null"}"#;
    let at = |key| RouteInput {
        row,
        path,
        params: &p,
        if_match: Ok(None),
        idempotency_key: key,
        body,
        query: None,
    };
    let o = outer_request(&session(), &at(Ok(Some(KEY))), &rid(), 0).unwrap();
    assert_eq!(o.operation, "namespaces.jobs.create");
    assert_eq!(o.body, body.to_vec());
    assert_eq!(o.if_match, None);
    assert!(o.idempotency.is_some());
    assert_eq!(o.target_chain.len(), 2);
    assert_eq!(
        o.target_chain.first().map(|s| s.id.clone()),
        Some(TENANT.to_vec())
    );
    assert_eq!(
        outer_request(&session(), &at(Ok(None)), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    let mut system = session();
    system.principal_home = PrincipalHome::System;
    assert_eq!(
        outer_request(&system, &at(Ok(Some(KEY))), &rid(), 0).unwrap_err(),
        Refused::Code(auz::AUZ_DENIED)
    );
}

/// WP-D3-19 task 2: the `/limits` route of `method` at `path`, with `if_match` and `key` as sent.
fn limits_run(
    method: &str,
    path: &str,
    if_match: Option<&str>,
    key: Option<&str>,
    answer: DispatchResponse,
    nested: bool,
) -> (Result<Routed, Refused>, Arc<Handler>, Arc<Storage>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(if_match),
        idempotency_key: Ok(key),
        body: b"",
        query: None,
    };
    // CP-023's inner read: fields 4, 9 (none for a read) and 14 and the request ID of the open dispatch
    let inner = outer_request(&session(), &input, &rid(), 0).map(|o| {
        let mut i = inner_of(&o);
        i.operation = "metadata.tenant_limits.get".into();
        i.encode_to_vec()
    });
    let h = Arc::new(Handler {
        nested: match (&inner, nested) {
            (Ok(i), true) => vec![i.clone()],
            _ => Vec::new(),
        },
        answer: Ok(answer.clone()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(answer),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(&session(), no_reresolve, &input, &rid()), h, s)
}

/// A read's 200 as CP-023 answers it: no audit reference, revision 1.
fn view() -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: br#"{"etag":"\"r1\""}"#.to_vec(),
        etag_revision: Some(1),
        audit_ref: Vec::new(),
    }
}

/// WP-D3-19 task 2, owner nv-stx8's conditions (b) and (e), tenancy deny/allow. ALLOW: `GET /v1/tenants/{tenant_id}/limits`
/// for the session's home tenant builds the chain `[tenant]` with no If-Match and no field 9 (the registry row reads
/// neither, whatever was sent), its nested read without field 9 is relayed, and its 200 with no audit reference passes
/// through with its revision. DENY: another tenant's, an unparseable and a missing-prefix tenant are each `AUZ_DENIED`
/// with nothing dispatched.
#[test]
fn s419b_a_tenant_read_acts_on_the_home_tenant_only_and_passes_its_200_through() {
    let home = format!(
        "/v1/tenants/{}/limits",
        TenantId::from_bytes(TENANT).unwrap()
    );
    let (r, h, s) = limits_run("GET", &home, Some("\"r9\""), Some(KEY), view(), true);
    assert_eq!(
        r.unwrap(),
        Routed::Ok(200, br#"{"etag":"\"r1\""}"#.to_vec(), Some(1))
    );
    assert_eq!(*h.calls.lock().unwrap(), 1);
    assert_eq!(
        s.forwards.lock().unwrap().len(),
        1,
        "the nested read is relayed"
    );
    let row = nv_stx_mgmt_api::route::resolve("GET", &home).unwrap();
    let o = outer_request(
        &session(),
        &RouteInput {
            row: row.0,
            path: &home,
            params: &row.1,
            if_match: Ok(Some("\"r9\"")),
            idempotency_key: Ok(Some(KEY)),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    )
    .unwrap();
    assert_eq!(o.target_chain.len(), 1);
    assert_eq!(
        (o.target_chain[0].kind, o.target_chain[0].id.as_slice()),
        (ScopeKind::Tenant as i32, TENANT.as_slice())
    );
    assert_eq!((o.if_match, o.idempotency.is_none()), (None, true));
    let foreign = format!(
        "/v1/tenants/{}/limits",
        TenantId::from_bytes([0x62; 16]).unwrap()
    );
    for path in [foreign.as_str(), "/v1/tenants/tn_not-a-tenant/limits"] {
        let (r, h, s) = limits_run("GET", path, None, None, view(), true);
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED), "{path}");
        assert_eq!(*h.calls.lock().unwrap(), 0, "{path}: nothing dispatched");
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

/// Conditions (a) and (c): the namespace read needs neither header and no audit reference; the namespace change still
/// needs If-Match (428) and its key, and its 2xx without an audit reference is still `ERR_OUTCOME_UNKNOWN`. A read
/// whose answer never came is `ERR_DEPENDENCY_UNAVAILABLE` (nothing to reconcile).
#[test]
fn s419b_the_registry_decides_the_headers_and_the_audit_reference() {
    const NS_LIMITS: &str = "/v1/namespaces/ns_01h00000000000000000000035/limits";
    let (r, _, _) = limits_run("GET", NS_LIMITS, None, None, view(), false);
    assert_eq!(
        r.unwrap(),
        Routed::Ok(200, br#"{"etag":"\"r1\""}"#.to_vec(), Some(1))
    );
    let (r, h, _) = limits_run("PATCH", NS_LIMITS, None, Some(KEY), view(), false);
    assert_eq!(
        r.unwrap_err(),
        Refused::Code(err::ERR_PRECONDITION_REQUIRED)
    );
    assert_eq!(*h.calls.lock().unwrap(), 0);
    let (r, _, _) = limits_run("PATCH", NS_LIMITS, Some("\"r1\""), None, view(), false);
    assert_eq!(
        r.unwrap_err(),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    let (r, _, _) = limits_run("PATCH", NS_LIMITS, Some("\"r1\""), Some(KEY), view(), false);
    assert!(
        matches!(r.unwrap_err(), Refused::Unknown(_)),
        "an audited 2xx without its audit reference"
    );
    // a read whose dispatch left with no answer
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", NS_LIMITS).unwrap();
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Err(|| RouteFailure::Unknown),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(view()),
    });
    let d = ClusterDispatch::new(h as Arc<dyn RouteHandler>, s as Arc<dyn StorageScc>);
    let input = RouteInput {
        row,
        path: NS_LIMITS,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: None,
    };
    assert_eq!(
        d.run(&session(), no_reresolve, &input, &rid()).unwrap_err(),
        Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE)
    );
}

/// The XO's method-based ruling (15 November 2026), relay halves. DENY: an audited mutation (`PATCH` of a namespace's
/// `/limits`, audit_code 101, idempotency required) sent without its key is `ERR_IDEMPOTENCY_KEY_REQUIRED`, nothing
/// dispatched. ALLOW: S4.21's audited racks GET (audit_code 102, idempotency not_applicable) is relayed as a read with
/// no key: no field 9, and its 200 without an `audit_ref` passes through.
#[test]
fn s419b_an_audited_get_is_relayed_as_a_read_and_an_audited_mutation_needs_its_key() {
    const NS_LIMITS: &str = "/v1/namespaces/ns_01h00000000000000000000035/limits";
    let (r, h, _) = limits_run("PATCH", NS_LIMITS, Some("\"r1\""), None, view(), false);
    assert_eq!(
        r.unwrap_err(),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    assert_eq!(*h.calls.lock().unwrap(), 0, "nothing dispatched");
    const RACKS: &str = "/v1/namespaces/ns_01h00000000000000000000035/observability/racks/snapshot";
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", RACKS).unwrap();
    assert_eq!(
        (row.audit_code, row.idempotency),
        (
            Some(102),
            nv_stx_mgmt_api::route::IdempotencyRule::NotApplicable
        )
    );
    let input = RouteInput {
        row,
        path: RACKS,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: None,
    };
    let o = outer_request(&session(), &input, &rid(), 0).unwrap();
    assert!(o.idempotency.is_none(), "a read carries no field 9");
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(view()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(view()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        s as Arc<dyn StorageScc>,
    );
    assert_eq!(
        d.run(&session(), no_reresolve, &input, &rid()).unwrap(),
        Routed::Ok(200, br#"{"etag":"\"r1\""}"#.to_vec(), Some(1))
    );
    assert_eq!(*h.calls.lock().unwrap(), 1);
}

/// q143 PR 3: the bucket-integrity rows. ALLOW: a PUT dispatch carries the namespace chain, `bucket_id` as field 6 (its
/// canonical text), the If-Match revision and field 9; the GET carries the same target and neither. DENY, nothing
/// built: a PUT without If-Match (428) or without a key, and a `bucket_id` that is no BucketId (the concealed
/// not-found, as a policy of another namespace).
#[test]
fn q143_the_bucket_integrity_rows_carry_the_bucket_as_field_6() {
    let b = nv_stx_types::id::BucketId::from_bytes([0x30; 16])
        .unwrap()
        .to_text();
    let path: &'static str = Box::leak(
        format!("/v1/namespaces/ns_01h00000000000000000000035/buckets/{b}/integrity")
            .into_boxed_str(),
    );
    let (put_row, p) = nv_stx_mgmt_api::route::resolve("PUT", path).unwrap();
    assert_eq!(put_row.operation.0, "namespaces.buckets.integrity.update");
    assert_eq!(put_row.audit_code, Some(125));
    let body = br#"{"require_whole_sha256":true}"#;
    let put = |if_match, key| RouteInput {
        row: put_row,
        path,
        params: &p,
        if_match,
        idempotency_key: key,
        body,
        query: None,
    };
    let o = outer_request(
        &session(),
        &put(Ok(Some("\"r4\"")), Ok(Some(KEY))),
        &rid(),
        0,
    )
    .unwrap();
    assert_eq!(o.operation, "namespaces.buckets.integrity.update");
    assert_eq!(o.target_chain.len(), 2);
    assert_eq!(o.path_param("bucket_id"), Some(b.as_str()));
    assert_eq!(o.path_params.len(), 1);
    assert_eq!(o.if_match, Some(4));
    assert!(o.idempotency.is_some());
    assert_eq!(o.principal_state_generation, PSG);
    assert!(dispatch::check_request(&o).is_ok());
    assert_eq!(
        outer_request(&session(), &put(Ok(None), Ok(Some(KEY))), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_PRECONDITION_REQUIRED)
    );
    assert_eq!(
        outer_request(&session(), &put(Ok(Some("\"r4\"")), Ok(None)), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    let (get_row, gp) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    assert_eq!(get_row.operation.0, "namespaces.buckets.integrity.get");
    let g = outer_request(
        &session(),
        &RouteInput {
            row: get_row,
            path,
            params: &gp,
            if_match: Ok(Some("\"r4\"")),
            idempotency_key: Ok(Some(KEY)),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    )
    .unwrap();
    assert_eq!((g.if_match, g.idempotency.as_ref()), (None, None));
    assert_eq!(g.path_param("bucket_id"), Some(b.as_str()));
    // a bucket_id text that names no BucketId: concealed, nothing built
    let bad: &'static str =
        "/v1/namespaces/ns_01h00000000000000000000035/buckets/bk_NOPE/integrity";
    let (r, bp) = nv_stx_mgmt_api::route::resolve("PUT", bad).unwrap();
    let i = RouteInput {
        row: r,
        path: bad,
        params: &bp,
        if_match: Ok(Some("\"r4\"")),
        idempotency_key: Ok(Some(KEY)),
        body,
        query: None,
    };
    assert_eq!(
        outer_request(&session(), &i, &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
}

/// S6.23 M9-2: the system membership routes.
const MEMBERSHIP: &str = "/v1/system/membership";

fn membership_member() -> String {
    format!(
        "/v1/system/membership/members/{}",
        nv_stx_types::id::NodeId::from_bytes([0x4E; 16]).unwrap()
    )
}

fn system_session() -> VerifiedClusterSession {
    let mut s = session();
    s.principal_home = PrincipalHome::System;
    s
}

/// The membership route `method path` as `session` sends it with `if_match`, `key` and `body`, CP-023 answering
/// `answer` with no nested request.
fn membership_run(
    session: &VerifiedClusterSession,
    method: &str,
    path: &str,
    if_match: Option<&str>,
    body: &[u8],
    answer: DispatchResponse,
) -> (Result<Routed, Refused>, Arc<Handler>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(if_match),
        idempotency_key: Ok(Some(KEY)),
        body,
        query: None,
    };
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(answer),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(stored()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, no_reresolve, &input, &rid()), h)
}

fn membership_outer(
    session: &VerifiedClusterSession,
    method: &str,
    path: &str,
    if_match: Option<&str>,
    body: &[u8],
) -> Result<DispatchRequest, Refused> {
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    outer_request(
        session,
        &RouteInput {
            row,
            path,
            params: &params,
            if_match: Ok(if_match),
            idempotency_key: Ok(Some(KEY)),
            body,
            query: None,
        },
        &rid(),
        0,
    )
}

/// R17 ALLOW: a system principal's membership GET and declare are dispatched with the chain `[Cluster(the session's
/// cluster)]` and the system actor scope; `"r0"` is If-Match 0 on these rows only; the declare's body is the node the
/// path names, never the client's; the declare is a keyed mutation. DENY: a declare body other than `{}`, no If-Match
/// (428), and `"r0"` on a tenant row (it is no revision there).
#[test]
fn s623_m9_2_a_system_principal_targets_its_own_cluster() {
    let sys = system_session();
    let get = membership_outer(&sys, "GET", MEMBERSHIP, None, b"").unwrap();
    assert_eq!(get.operation, "system.membership.get");
    assert_eq!(get.target_chain.len(), 1);
    assert_eq!(
        (get.target_chain[0].kind, get.target_chain[0].id.as_slice()),
        (ScopeKind::Cluster as i32, CLUSTER.as_slice())
    );
    assert!(get.body.is_empty() && get.if_match.is_none() && get.idempotency.is_none());
    assert_eq!(
        get.principal.as_ref().unwrap().to_domain().unwrap().home,
        PrincipalHome::System
    );
    assert!(dispatch::check_request(&get).is_ok());

    let path = membership_member();
    let d = membership_outer(&sys, "PUT", &path, Some("\"r0\""), b"{}").unwrap();
    assert_eq!(d.operation, "system.membership.members.declare");
    assert_eq!(d.if_match, Some(0));
    assert_eq!(d.target_chain, get.target_chain);
    let body: serde_json::Value = serde_json::from_slice(&d.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({ "node_id": path.rsplit('/').next().unwrap() })
    );
    assert!(d.idempotency.is_some());
    assert_eq!(d.principal_state_generation, PSG);
    assert!(dispatch::check_request(&d).is_ok());
    let d3 = membership_outer(&sys, "PUT", &path, Some("\"r3\""), b" { } ").unwrap();
    assert_eq!((d3.if_match, d3.body), (Some(3), d.body.clone()));

    for body in [&br#"{"node_id":"nd_x"}"#[..], b"", b"[]", b"null"] {
        assert_eq!(
            membership_outer(&sys, "PUT", &path, Some("\"r0\""), body).unwrap_err(),
            Refused::Code(err::ERR_MALFORMED_MESSAGE),
            "{body:?}"
        );
    }
    assert_eq!(
        membership_outer(&sys, "PUT", &path, None, b"{}").unwrap_err(),
        Refused::Code(err::ERR_PRECONDITION_REQUIRED)
    );
    assert_eq!(
        membership_outer(
            &sys,
            "PUT",
            "/v1/system/membership/members/nd_not-a-node",
            Some("\"r0\""),
            b"{}"
        )
        .unwrap_err(),
        Refused::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
    let p = params();
    assert_eq!(
        outer_request(
            &session(),
            &input(&p, Ok(Some("\"r0\"")), Ok(Some(KEY)), BODY),
            &rid(),
            0
        )
        .unwrap_err(),
        Refused::Code(err::ERR_REVISION_CONFLICT),
        "\"r0\" is a revision on the membership rows only"
    );
}

/// R17/R18 DENY: a tenant principal on either membership route is `AUZ_DENIED` with nothing dispatched. PIN (R17):
/// the system-principal refusal opens for the membership rows only: a system principal on a namespace row and on a
/// tenant row is still `AUZ_DENIED` with nothing dispatched. ALLOW: the system principal's GET is dispatched once.
#[test]
fn s623_m9_2_only_the_membership_rows_take_a_system_principal() {
    let path = membership_member();
    for (method, p, tag) in [
        ("GET", MEMBERSHIP, None),
        ("PUT", path.as_str(), Some("\"r0\"")),
    ] {
        let (r, h) = membership_run(&session(), method, p, tag, b"{}", stored());
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED), "{p}");
        assert_eq!(*h.calls.lock().unwrap(), 0, "{p}: nothing dispatched");
    }
    let sys = system_session();
    let tenant_limits = format!(
        "/v1/tenants/{}/limits",
        TenantId::from_bytes(TENANT).unwrap()
    );
    for (method, p, tag) in [
        ("PATCH", PATH, Some("\"r1\"")),
        (
            "GET",
            "/v1/namespaces/ns_01h00000000000000000000035/limits",
            None,
        ),
        ("GET", tenant_limits.as_str(), None),
    ] {
        let (r, h) = membership_run(&sys, method, p, tag, BODY, stored());
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED), "{p}");
        assert_eq!(*h.calls.lock().unwrap(), 0, "{p}: nothing dispatched");
    }
    let (r, h) = membership_run(&sys, "GET", MEMBERSHIP, None, b"", view());
    assert_eq!(
        r.unwrap(),
        Routed::Ok(200, br#"{"etag":"\"r1\""}"#.to_vec(), Some(1))
    );
    assert_eq!(*h.calls.lock().unwrap(), 1);
}

/// A declare's 2xx without its audit reference is an unknown outcome reconciled by the key; with one it is relayed.
#[test]
fn s623_m9_2_a_declare_answer_without_its_audit_reference_is_unknown() {
    let path = membership_member();
    let sys = system_session();
    let mut no_ref = stored();
    no_ref.audit_ref.clear();
    let (r, _) = membership_run(&sys, "PUT", &path, Some("\"r0\""), b"{}", no_ref);
    assert!(matches!(r.unwrap_err(), Refused::Unknown(_)));
    let (r, h) = membership_run(&sys, "PUT", &path, Some("\"r0\""), b"{}", stored());
    assert_eq!(r.unwrap(), Routed::Ok(200, b"{}".to_vec(), Some(2)));
    assert_eq!(*h.calls.lock().unwrap(), 1);
}

/// S6.23 M9-2b (R28) ALLOW: a system principal's drain (`POST …/drain`, body `{}`) and remove (`DELETE`, body ignored,
/// never parsed) are dispatched with the chain `[Cluster(the session's cluster)]`, the system actor, the stored tag and
/// a key, the dispatch body naming the path's node; the drain's key binding differs from a declare's under the same
/// key (operation and target are bound). DENY: a drain body other than `{}` is 422 `MGT_FIELD_INVALID`; `"r0"` on a
/// drain or remove is 412 (no record to move), no If-Match 428, no key `ERR_IDEMPOTENCY_KEY_REQUIRED`, each with
/// nothing built.
#[test]
fn s623_m9_2b_a_system_principal_drains_and_removes_its_clusters_node() {
    let sys = system_session();
    let member = membership_member();
    let drain_path = format!("{member}/drain");
    let node = member.rsplit('/').next().unwrap();
    let declare = membership_outer(&sys, "PUT", &member, Some("\"r0\""), b"{}").unwrap();
    for (method, path, body, op) in [
        (
            "POST",
            drain_path.as_str(),
            &b"{}"[..],
            "system.membership.members.drain",
        ),
        (
            "DELETE",
            member.as_str(),
            &b"not json"[..],
            "system.membership.members.remove",
        ),
    ] {
        let d = membership_outer(&sys, method, path, Some("\"r7\""), body).unwrap();
        assert_eq!(d.operation, op);
        assert_eq!(d.if_match, Some(7));
        assert_eq!(d.target_chain, declare.target_chain);
        let sent: serde_json::Value = serde_json::from_slice(&d.body).unwrap();
        assert_eq!(sent, serde_json::json!({ "node_id": node }));
        let (mine, theirs) = (
            d.idempotency.as_ref().unwrap(),
            declare.idempotency.as_ref().unwrap(),
        );
        assert_eq!(mine.key_fingerprint, theirs.key_fingerprint);
        assert_ne!(
            mine.binding_digest, theirs.binding_digest,
            "{op}: another binding"
        );
        assert!(dispatch::check_request(&d).is_ok(), "{op}");
        for tag in ["\"r0\"", "\"rx\""] {
            assert_eq!(
                membership_outer(&sys, method, path, Some(tag), body).unwrap_err(),
                Refused::Code(err::ERR_REVISION_CONFLICT),
                "{op} {tag}"
            );
        }
        assert_eq!(
            membership_outer(&sys, method, path, None, body).unwrap_err(),
            Refused::Code(err::ERR_PRECONDITION_REQUIRED),
            "{op}"
        );
        let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
        let no_key = outer_request(
            &sys,
            &RouteInput {
                row,
                path,
                params: &params,
                if_match: Ok(Some("\"r7\"")),
                idempotency_key: Ok(None),
                body,
                query: None,
            },
            &rid(),
            0,
        );
        assert_eq!(
            no_key.unwrap_err(),
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
            "{op}"
        );
    }
    for body in [&br#"{"force":true}"#[..], b"", b"[]", b"null"] {
        assert_eq!(
            membership_outer(&sys, "POST", &drain_path, Some("\"r7\""), body).unwrap_err(),
            Refused::Code(nv_stx_errors::mgt::MGT_FIELD_INVALID),
            "{body:?}"
        );
    }
}

/// S6.23 M9-2b (R17/R18 DENY, security): a tenant principal's drain or remove is `AUZ_DENIED` with nothing dispatched.
/// ALLOW: the system principal's drain with its stored tag is dispatched once, its 200 relayed; one without its audit
/// reference is an unknown outcome reconciled by the key.
#[test]
fn s623_m9_2b_only_a_system_principal_drains_or_removes() {
    let member = membership_member();
    let drain_path = format!("{member}/drain");
    for (method, p) in [("POST", drain_path.as_str()), ("DELETE", member.as_str())] {
        let (r, h) = membership_run(&session(), method, p, Some("\"r7\""), b"{}", stored());
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED), "{method}");
        assert_eq!(*h.calls.lock().unwrap(), 0, "{method}: nothing dispatched");
    }
    let sys = system_session();
    let (r, h) = membership_run(&sys, "POST", &drain_path, Some("\"r7\""), b"{}", stored());
    assert_eq!(r.unwrap(), Routed::Ok(200, b"{}".to_vec(), Some(2)));
    assert_eq!(*h.calls.lock().unwrap(), 1);
    let mut no_ref = stored();
    no_ref.audit_ref.clear();
    let (r, _) = membership_run(&sys, "DELETE", &member, Some("\"r7\""), b"", no_ref);
    assert!(matches!(r.unwrap_err(), Refused::Unknown(_)));
}

// ---- S4.20 P1b-3c1: GET /v1/tenants/{tenant_id}/billing/usage?namespace_id=…

/// The billing usage read's namespace.
const USAGE_NS: &str = "ns_01h00000000000000000000035";

/// `GET /v1/tenants/{tenant}/billing/usage` with `query`, run through the dispatch by `session`; the handler sends one
/// nested `records.read` (on `chain`, or the outer's when `None`) and answers `answer`.
fn usage_run(
    session: &VerifiedClusterSession,
    tenant: [u8; 16],
    query: &str,
    chain: Option<Vec<ScopeRef>>,
    answer: DispatchResponse,
) -> (Result<Routed, Refused>, Arc<Handler>, Arc<Storage>) {
    let path = format!(
        "/v1/tenants/{}/billing/usage",
        TenantId::from_bytes(tenant).unwrap()
    );
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    assert_eq!(row.operation.0, OP_TENANT_BILLING_USAGE_GET);
    let input = RouteInput {
        row,
        path: &path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: Some(query),
    };
    let inner = outer_request(session, &input, &rid(), 0).map(|o| {
        let mut i = inner_of(&o);
        i.operation = "records.read".into();
        if let Some(c) = chain {
            i.target_chain = c;
        }
        i.encode_to_vec()
    });
    let h = Arc::new(Handler {
        nested: inner.iter().cloned().collect(),
        answer: Ok(answer.clone()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(answer),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, no_reresolve, &input, &rid()), h, s)
}

/// CP-023's usage view as it answers it: no revision, no audit reference.
fn usage_view() -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: br#"{"provisional":true}"#.to_vec(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// ALLOW (SEAM-17 co-owner condition 7; SEAM-03 owner nv-stx5's C5): the home tenant's billing usage read builds the
/// chain exactly `[home tenant, the query's namespace]`, forwards the other query words as field 7 in request order
/// (never `namespace_id`), reads no If-Match and no key, relays CP-023's nested `records.read` on that chain to storage
/// and passes its 200 through.
#[test]
fn s420c1_allow_the_billing_usage_chain_is_the_home_tenant_and_the_query_namespace() {
    let q = format!("from=1&namespace_id={USAGE_NS}&to=2&limit=1");
    let (r, h, s) = usage_run(&session(), TENANT, &q, None, usage_view());
    assert_eq!(
        r.unwrap(),
        Routed::Ok(200, br#"{"provisional":true}"#.to_vec(), None)
    );
    assert_eq!(*h.calls.lock().unwrap(), 1);
    assert_eq!(
        s.forwards.lock().unwrap().len(),
        1,
        "the nested read is relayed"
    );
    let path = format!(
        "/v1/tenants/{}/billing/usage",
        TenantId::from_bytes(TENANT).unwrap()
    );
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    let o = outer_request(
        &session(),
        &RouteInput {
            row,
            path: &path,
            params: &params,
            if_match: Ok(Some("\"r9\"")),
            idempotency_key: Ok(Some(KEY)),
            body: b"",
            query: Some(&q),
        },
        &rid(),
        0,
    )
    .unwrap();
    let ns = NamespaceId::parse_text(USAGE_NS).unwrap();
    let chain: Vec<(i32, &[u8])> = o
        .target_chain
        .iter()
        .map(|s| (s.kind, s.id.as_slice()))
        .collect();
    assert_eq!(
        chain,
        [
            (ScopeKind::Tenant as i32, TENANT.as_slice()),
            (ScopeKind::Namespace as i32, ns.as_bytes().as_slice())
        ]
    );
    let words: Vec<(&str, &str)> = o
        .query
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(words, [("from", "1"), ("to", "2"), ("limit", "1")]);
    assert!(o.path_params.is_empty());
    assert_eq!((o.if_match, o.idempotency.is_none()), (None, true));
}

/// DENY (tenancy): another tenant's ID and a system principal are `AUZ_DENIED` with nothing dispatched; a missing or
/// repeated `namespace_id`, or a word that is not `name=value`, is `MGT_FIELD_INVALID` naming the query; an unparseable
/// namespace is the concealed not-found; and CP-023's nested read on any chain but the route's (another tenant's
/// namespace) is a protocol violation, never relayed.
#[test]
fn s420c1_deny_another_tenant_a_bad_namespace_word_and_a_nested_read_off_the_chain() {
    let ok_q = format!("namespace_id={USAGE_NS}&from=1&to=2");
    let (r, h, s) = usage_run(&session(), [0x62; 16], &ok_q, None, usage_view());
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(*h.calls.lock().unwrap(), 0, "nothing dispatched");
    assert!(s.forwards.lock().unwrap().is_empty());
    let (r, h, _) = usage_run(&system_session(), TENANT, &ok_q, None, usage_view());
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(*h.calls.lock().unwrap(), 0);
    let field = Refused::Field(dispatch::ParamsField::Query.path());
    let twice = format!("namespace_id={USAGE_NS}&namespace_id={USAGE_NS}&from=1&to=2");
    for q in ["from=1&to=2", twice.as_str(), "namespace_id", ""] {
        let (r, h, _) = usage_run(&session(), TENANT, q, None, usage_view());
        assert_eq!(r.unwrap_err(), field, "{q}");
        assert_eq!(*h.calls.lock().unwrap(), 0, "{q}: nothing dispatched");
    }
    let (r, h, _) = usage_run(
        &session(),
        TENANT,
        "namespace_id=ns_not-a-namespace&from=1&to=2",
        None,
        usage_view(),
    );
    assert_eq!(r.unwrap_err(), Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(*h.calls.lock().unwrap(), 0);
    // the handler names another tenant's namespace: the relay refuses it before storage
    let other = vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: [0x62; 16].to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: NamespaceId::parse_text(USAGE_NS)
                .unwrap()
                .as_bytes()
                .to_vec(),
        },
    ];
    let (_, h, s) = usage_run(&session(), TENANT, &ok_q, Some(other), usage_view());
    assert!(matches!(
        h.relayed.lock().unwrap().as_slice(),
        [NestedAnswer::Violation(_)]
    ));
    assert!(s.forwards.lock().unwrap().is_empty(), "nothing relayed");
}

/// S4.19 T3: the bucket ownership row's outer dispatch. ALLOW: the chain is the namespace's `[tenant, namespace]` with
/// the session's home tenant, `bucket_id` rides as field 6 in its canonical text, If-Match `"r1"` is revision 1 and the
/// key is bound. DENY, nothing built: a `bucket_id` that names no BucketId is the concealed not-found; a missing key is
/// `ERR_IDEMPOTENCY_KEY_REQUIRED`.
#[test]
fn s419_t3_the_ownership_dispatch_carries_the_bucket_as_field_6() {
    let bucket = nv_stx_types::id::BucketId::from_bytes([0x3B; 16])
        .unwrap()
        .to_text();
    let path: &'static str = Box::leak(
        format!("/v1/namespaces/ns_01h00000000000000000000035/buckets/{bucket}/ownership")
            .into_boxed_str(),
    );
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let p: &'static [(&'static str, &'static str)] = Box::leak(p.into_boxed_slice());
    assert_eq!(row.operation.0, "namespaces.buckets.ownership.transfer");
    let body = br#"{"new_owner_principal_id":"pr_01h0000000000000000000005b"}"#;
    let input = |key: Option<&'static str>,
                 path: &'static str,
                 p: &'static [(&'static str, &'static str)]| RouteInput {
        row,
        path,
        params: p,
        if_match: Ok(Some("\"r1\"")),
        idempotency_key: Ok(key),
        body,
        query: None,
    };
    let o = outer_request(&session(), &input(Some(KEY), path, p), &rid(), 0).unwrap();
    assert_eq!(o.target_chain.len(), 2);
    assert_eq!(o.target_chain[0].id, TENANT.to_vec());
    assert_eq!(o.path_param("bucket_id"), Some(bucket.as_str()));
    assert_eq!(o.path_params.len(), 1);
    assert_eq!(o.if_match, Some(1));
    assert!(o.idempotency.is_some());
    assert_eq!(o.body, body.to_vec());
    assert!(dispatch::check_request(&o).is_ok());
    assert_eq!(
        outer_request(&session(), &input(None, path, p), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    let bad_path = "/v1/namespaces/ns_01h00000000000000000000035/buckets/bk_NOPE/ownership";
    let bad_p: &'static [(&'static str, &'static str)] = Box::leak(
        nv_stx_mgmt_api::route::resolve("POST", bad_path)
            .unwrap()
            .1
            .into_boxed_slice(),
    );
    assert_eq!(
        outer_request(&session(), &input(Some(KEY), bad_path, bad_p), &rid(), 0).unwrap_err(),
        Refused::Code(err::ERR_CONCEALED_NOT_FOUND)
    );
}

/// (S4.19 T3 user grant; nv-stx7's ruling 2) ALLOW: `PATCH /v1/tenants/{tenant_id}/users/{user_id}/limits` for the
/// session's home tenant builds the chain `[tenant]` and carries the user as field 6 (`user_id`, canonical text), with
/// If-Match and field 9. DENY, nothing dispatched: another tenant's path, an unparseable tenant and an unparseable user
/// are each the ONE concealed not-found; its rendered body is byte for byte the problem document CP-019's concealed
/// not-found (an unknown or inactive user) arrives as through the dispatch (`dispatch::problem_response`).
#[test]
fn s419_t3_a_user_route_acts_on_the_home_tenant_and_conceals_every_other_target_alike() {
    let user = PrincipalId::from_bytes([0x77; 16]).unwrap();
    let home = format!(
        "/v1/tenants/{}/users/{user}/limits",
        TenantId::from_bytes(TENANT).unwrap()
    );
    let (row, params) = nv_stx_mgmt_api::route::resolve("PATCH", &home).unwrap();
    assert_eq!(row.operation.0, "tenants.users.limits.update");
    assert_eq!(row.audit_code.map(u32::from), Some(126));
    let o = outer_request(
        &session(),
        &RouteInput {
            row,
            path: &home,
            params: &params,
            if_match: Ok(Some("\"r1\"")),
            idempotency_key: Ok(Some(KEY)),
            body: b"{}",
            query: None,
        },
        &rid(),
        0,
    )
    .unwrap();
    assert_eq!(
        (o.target_chain.len(), o.target_chain[0].id.as_slice()),
        (1, TENANT.as_slice())
    );
    assert_eq!(o.path_params.len(), 1);
    assert_eq!(
        (
            o.path_params[0].name.as_str(),
            o.path_params[0].value.clone()
        ),
        ("user_id", user.to_text())
    );
    assert!(o.idempotency.is_some());
    let foreign = format!(
        "/v1/tenants/{}/users/{user}/limits",
        TenantId::from_bytes([0x62; 16]).unwrap()
    );
    let bad_tenant = format!("/v1/tenants/tn_not-a-tenant/users/{user}/limits");
    let bad_user = format!(
        "/v1/tenants/{}/users/pr_not-a-user/limits",
        TenantId::from_bytes(TENANT).unwrap()
    );
    for path in [&foreign, &bad_tenant, &bad_user] {
        for method in ["GET", "PATCH"] {
            let (r, h, s) = limits_run(method, path, Some("\"r1\""), Some(KEY), view(), false);
            assert_eq!(
                r.unwrap_err(),
                Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
                "{method} {path}"
            );
            assert_eq!(*h.calls.lock().unwrap(), 0, "{path}: nothing dispatched");
            assert!(s.forwards.lock().unwrap().is_empty());
        }
    }
    let (status, agent) = crate::mgmt::local::problem_body(
        err::ERR_CONCEALED_NOT_FOUND,
        None,
        None,
        &rid().to_text(),
        None,
    )
    .unwrap();
    let cp019 = dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, rid().as_bytes()).unwrap();
    assert_eq!(
        (status, agent),
        (u16::try_from(cp019.status).unwrap(), cp019.body),
        "the agent's concealed 404 is CP-019's, byte for byte"
    );
}

/// S4.19 task 1 slice 4: the namespace list's path for `tenant`.
fn namespaces_path(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/namespaces")
}

/// S4.19 task 1 slice 4: the GET `path` as `session` sends it (no If-Match, no key, no body), CP-023 answering `answer`
/// with no nested request.
fn read_run(
    session: &VerifiedClusterSession,
    path: &str,
    answer: DispatchResponse,
) -> (Result<Routed, Refused>, Arc<Handler>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: None,
    };
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(answer),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
        roles: Mutex::new(Vec::new()),
        method: dispatch::METHOD_METADATA_DISPATCH,
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(stored()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, no_reresolve, &input, &rid()), h)
}

/// The HTTP response bytes, status line, headers and body, the session layer writes for a routed answer
/// (`session::respond_once`: a handler's problem is written as it is with `application/problem+json`; a refusal is
/// rendered by `local::problem_body` for the request's ID with the same content type).
fn http_bytes(r: Result<Routed, Refused>) -> Vec<u8> {
    use crate::mgmt::local::{problem_body, reason, response};
    match r {
        Ok(Routed::Problem(st, body)) => {
            response(st, reason(st), "application/problem+json", &body)
        }
        Err(Refused::Code(code)) => {
            let (st, b) = problem_body(code, None, None, &rid().to_text(), None).unwrap();
            response(st, reason(st), "application/problem+json", &b)
        }
        other => panic!("not a problem: {other:?}"),
    }
}

/// S4.19 task 1 slice 4, ALLOW (tenancy; SEAM-03 owner nv-stx5's (a)): the namespace list targets `[the caller's home
/// tenant]`, the tenant from the session; the get targets `[the caller's home tenant, the path's namespace]`; neither
/// carries a path parameter, an If-Match or an idempotency binding (read rows).
#[test]
fn s419_t1d_namespace_reads_target_the_callers_home_tenant() {
    let own = TenantId::from_bytes(TENANT).unwrap().to_text();
    let n = nv_stx_types::id::NamespaceId::from_bytes([0x81; 16]).unwrap();
    let l = read_outer(&session(), &namespaces_path(&own)).unwrap();
    let g = read_outer(&session(), &format!("/v1/namespaces/{}", n.to_text())).unwrap();
    assert_eq!(l.operation, "tenants.namespaces.list");
    assert_eq!(g.operation, "namespaces.get");
    assert_eq!(l.target_chain.len(), 1);
    assert_eq!(g.target_chain.len(), 2);
    for r in [&l, &g] {
        assert_eq!(r.target_chain[0].kind, ScopeKind::Tenant as i32);
        assert_eq!(r.target_chain[0].id, TENANT.to_vec());
        assert!(r.path_params.is_empty());
        assert!(r.if_match.is_none() && r.idempotency.is_none() && r.body.is_empty());
        assert_eq!(r.principal_state_generation, PSG);
    }
    assert_eq!(g.target_chain[1].kind, ScopeKind::Namespace as i32);
    assert_eq!(g.target_chain[1].id, [0x81; 16].to_vec());
}

/// S4.19 task 1 slice 4, DENY (SEAM-14 owner nv-stx7's condition 1: byte-identical concealment). Every refused
/// namespace read answers the very HTTP response, status line, headers and body, that a genuinely missing namespace
/// gets: on the get, a malformed or non-canonical namespace ID (refused here) and every case storage refuses (another
/// tenant's caller, a non-root, a stale session, an unknown namespace, another tenant's namespace: storage's one
/// concealed problem, passed through); on the list, B on A's path, a tenant ID that names no tenant and a malformed one.
/// The reason is only in tracing. A system principal reaching the tenant target directly is the system deny, never
/// that 404.
#[test]
fn s419_t1d_every_refused_namespace_read_is_byte_identical_to_a_missing_namespace() {
    let storage_missing =
        dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &[0x41; 16]).unwrap();
    let ns_text = nv_stx_types::id::NamespaceId::from_bytes([0x7E; 16])
        .unwrap()
        .to_text();
    // the reference: the root asking for a namespace no catalog lists, as storage answers it through CP-023
    let (missing, h) = read_run(
        &session(),
        &format!("/v1/namespaces/{ns_text}"),
        storage_missing.clone(),
    );
    assert_eq!(
        *h.calls.lock().unwrap(),
        1,
        "the missing namespace is storage's answer"
    );
    let want = http_bytes(missing);
    assert!(
        want.starts_with(b"HTTP/1.1 404 "),
        "{}",
        String::from_utf8_lossy(&want)
    );
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    // the get: IDs refused here before anything is sent
    for bad in [
        "ns_zzzzzzzzzzzzzzzzzzzzzzzzzz".to_owned(),
        "alice".to_owned(),
        ns_text.to_uppercase(),
        TenantId::from_bytes([0x7E; 16]).unwrap().to_text(),
    ] {
        let (r, h) = read_run(&session(), &format!("/v1/namespaces/{bad}"), stored());
        assert_eq!(*h.calls.lock().unwrap(), 0, "{bad}: nothing sent");
        cases.push((format!("get {bad}"), http_bytes(r)));
    }
    // the get: storage's refusals (foreign caller, non-root, stale, another tenant's namespace) are its one problem
    let foreign = nv_stx_types::id::NamespaceId::from_bytes([0x82; 16])
        .unwrap()
        .to_text();
    let (r, _) = read_run(
        &session(),
        &format!("/v1/namespaces/{foreign}"),
        storage_missing,
    );
    cases.push(("get another tenant's namespace".into(), http_bytes(r)));
    // the list: B on A's path, a tenant that does not exist, a malformed tenant ID
    let a = TenantId::from_bytes([0x62; 16]).unwrap().to_text();
    let nobody = TenantId::from_bytes([0x7F; 16]).unwrap().to_text();
    for t in [a, nobody, "tn_zzzzzzzzzzzzzzzzzzzzzzzzzz".to_owned()] {
        let (r, h) = read_run(&session(), &namespaces_path(&t), stored());
        assert_eq!(*h.calls.lock().unwrap(), 0, "{t}: nothing sent");
        cases.push((format!("list {t}"), http_bytes(r)));
    }
    for (what, got) in cases {
        assert_eq!(got, want, "{what}: {}", String::from_utf8_lossy(&got));
    }
    let own = TenantId::from_bytes(TENANT).unwrap().to_text();
    for path in [namespaces_path(&own), format!("/v1/namespaces/{ns_text}")] {
        assert_eq!(
            read_outer(&system_session(), &path).unwrap_err(),
            Refused::Code(auz::AUZ_DENIED),
            "{path}"
        );
    }
}

/// S4.18 T5-2. ALLOW: the import create's 202 is answered with `Location` = the request path + `/` + the admitted
/// import's ID. DENY: a 202 naming no import is outcome unknown (the key fingerprint), never a 202 without its
/// `Location`; the GET's import text that is no `ImportId` is the concealed not-found before any dispatch.
#[test]
fn s418_t52_the_import_202_names_the_import_in_location() {
    let path = "/v1/namespaces/ns_01h00000000000000000000035/imports";
    let (row, p) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let im = nv_stx_types::id::ImportId::from_bytes([0x1A; 16])
        .unwrap()
        .to_text();
    let xp = nv_stx_types::id::ExportId::from_bytes([0xE7; 16])
        .unwrap()
        .to_text();
    let request = format!(
        r#"{{"source":{{"dest_id":"{}","export_id":"{xp}"}},"source_anchor_spki":"MFkwEwYHKoZIzj0CAQ==","bucket_mapping":[{{"source":"photos","destination":"photos-copy"}}]}}"#,
        "0d".repeat(16)
    );
    let run = |body: String| {
        let h = Arc::new(Handler {
            nested: Vec::new(),
            answer: Ok(DispatchResponse {
                status: 202,
                body: body.into_bytes(),
                etag_revision: None,
                audit_ref: vec![0xA5; 40],
            }),
            relayed: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            roles: Mutex::new(Vec::new()),
            method: dispatch::METHOD_METADATA_DISPATCH,
        });
        let s = Arc::new(Storage {
            forwards: Mutex::new(Vec::new()),
            answer: Ok(stored()),
        });
        let d = ClusterDispatch::new(h as Arc<dyn RouteHandler>, s as Arc<dyn StorageScc>);
        d.run(
            &session(),
            no_reresolve,
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(Some(KEY)),
                body: request.as_bytes(),
                query: None,
            },
            &rid(),
        )
    };
    let body = format!(
        r#"{{"import_id":"{im}","export_id":"{xp}","state":"admitted","objects_published":"0","objects_total":"3"}}"#
    );
    match run(body.clone()) {
        Ok(Routed::Located(202, b, location)) => {
            assert_eq!(b, body.into_bytes());
            assert_eq!(location, format!("{path}/{im}"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        run(r#"{"state":"admitted"}"#.into()),
        Err(Refused::Unknown(_))
    ));
    let bad = "/v1/namespaces/ns_01h00000000000000000000035/imports/im_x";
    let (g, gp) = nv_stx_mgmt_api::route::resolve("GET", bad).unwrap();
    let refused = outer_request(
        &session(),
        &RouteInput {
            row: g,
            path: bad,
            params: &gp,
            if_match: Ok(None),
            idempotency_key: Ok(None),
            body: b"",
            query: None,
        },
        &rid(),
        0,
    );
    assert_eq!(
        refused.err(),
        Some(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))
    );
}
