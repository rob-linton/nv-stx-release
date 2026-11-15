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
}

impl RouteHandler for Handler {
    fn dispatch(
        &self,
        _request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        *self.calls.lock().unwrap() += 1;
        for body in &self.nested {
            let ids = DispatchIds::new(
                nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
                [0; 32],
            )
            .unwrap();
            let n = NestedRequest {
                family: 0,
                method: dispatch::METHOD_METADATA_DISPATCH,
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
            }),
            Arc::new(Storage {
                forwards: Mutex::new(Vec::new()),
                answer: Ok(stored()),
            }),
        );
        let p = params();
        d.run(
            &session(),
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
        outer_request(&system, &ok_in, &rid()).unwrap_err(),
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
            outer_request(&session(), &i, &rid()).unwrap_err(),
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
        },
        &rid(),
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
        },
        &rid(),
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
            [dispatch::Param {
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
        },
        &rid(),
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
            &RouteInput {
                row,
                path,
                params: &p,
                if_match: Ok(None),
                idempotency_key: Ok(Some(KEY)),
                body: b"",
            },
            &rid(),
        );
        assert_eq!(r.unwrap_err(), concealed, "{bad}");
    }
    assert_eq!(*h.calls.lock().unwrap(), 0);
    assert!(s.forwards.lock().unwrap().is_empty());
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
    };
    for sent in [None, Some("\"r9\"")] {
        let o = outer_request(&session(), &at(Ok(sent)), &rid()).unwrap();
        assert_eq!(o.if_match, None, "{sent:?}");
        assert_eq!(o.operation, "namespaces.role_bindings.create");
        assert_eq!(o.target_chain.len(), 2);
    }
    // the binding digest does not depend on a tag the row ignores
    let a = outer_request(&session(), &at(Ok(None)), &rid()).unwrap();
    let b = outer_request(&session(), &at(Ok(Some("\"r9\""))), &rid()).unwrap();
    assert_eq!(a.idempotency, b.idempotency);
    assert_eq!(
        outer_request(&session(), &at(Err(())), &rid()).unwrap_err(),
        Refused::Code(err::ERR_REVISION_CONFLICT)
    );
    let pp = params();
    assert_eq!(
        outer_request(
            &session(),
            &input(&pp, Ok(None), Ok(Some(KEY)), BODY),
            &rid()
        )
        .unwrap_err(),
        Refused::Code(err::ERR_PRECONDITION_REQUIRED)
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
    };
    // CP-023's inner read: fields 4, 9 (none for a read) and 14 and the request ID of the open dispatch
    let inner = outer_request(&session(), &input, &rid()).map(|o| {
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
    });
    let s = Arc::new(Storage {
        forwards: Mutex::new(Vec::new()),
        answer: Ok(answer),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(&session(), &input, &rid()), h, s)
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
        },
        &rid(),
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
    };
    assert_eq!(
        d.run(&session(), &input, &rid()).unwrap_err(),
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
    };
    let o = outer_request(&session(), &input, &rid()).unwrap();
    assert!(o.idempotency.is_none(), "a read carries no field 9");
    let h = Arc::new(Handler {
        nested: Vec::new(),
        answer: Ok(view()),
        relayed: Mutex::new(Vec::new()),
        calls: Mutex::new(0),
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
        d.run(&session(), &input, &rid()).unwrap(),
        Routed::Ok(200, br#"{"etag":"\"r1\""}"#.to_vec(), Some(1))
    );
    assert_eq!(*h.calls.lock().unwrap(), 1);
}
