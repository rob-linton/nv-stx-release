//! S4.19 T1 slice 5 (SEAM-14 §3.22, nv-stx7's yes; SEAM-18 nv-stx3 as owner) at the agent's dispatch core, through the
//! REAL route: the agent's `ClusterDispatch` over the real CP-023 handler (`nv_stx_cp_023_admin::provider::route`), whose
//! nested `metadata.dispatch` goes back through the agent's inner-hop relay to storage's stand-in, which answers the
//! decision (`internal.auz.evaluate`, scripted) and the CP-019 read (a small tenant table). Each case also reads the
//! audit sink: one `auz.system_read.allowed` per allowed read, one `.denied` per denied read, none for a tenant caller.
//!
//! Which bindings storage's evaluate allows (an Active System-scope `system.super-admin` or `system.read-only` binding
//! only; a revoked, expired, not-yet-active or other-role binding `CONCEALED`) is proved at storage
//! (`scc_session::evaluate_system_tests`) and in `nv-stx-auth` (`rbac_system_tests`); here a binding ID in the `ALLOW`
//! stands for either role.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::cell::RefCell;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_auth::authz_evaluate::{
    AnyRequest, SystemAnswer, SystemEvaluateRequest, decode_any_request, encode_system_result,
};
use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{Assurance, Restriction};
use nv_stx_cp_023_admin::security_profile::{Forwarded, MetadataForward};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_extension_api::provider_channel::host::{DispatchIds, NestedAnswer, NestedRequest};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::{HandlerRole, ProviderOrigin};
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, NodeId, PrincipalId, RequestId, TenantId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use prost::Message as _;

use super::super::super::cluster_session::{SccFailure, StorageScc};
use super::super::super::system_read_audit::{
    ACTION_TENANTS_GET, ACTION_TENANTS_LIST, Denial, ReadOutcome, SystemRead, SystemReadAudit,
};
use super::super::{ClusterDispatch, Refused, RouteFailure, RouteHandler, RouteInput, Routed};

const CLUSTER: [u8; 16] = [0x0C; 16];
const PRINCIPAL: [u8; 16] = [0x5A; 16];
const SESSION: [u8; 16] = [0x51; 16];
const DIGEST: [u8; 32] = [0xD7; 32];
const PSG: u64 = 3;
/// A `system.super-admin` binding and a `system.read-only` binding (storage's `ALLOW` names the granting one).
const SUPER_ADMIN: [u8; 16] = [0xB1; 16];
const READ_ONLY: [u8; 16] = [0xB2; 16];
/// The stored tenants, in name order: ("alpha", A) and ("bravo", B). The system caller belongs to neither.
const TENANT_A: [u8; 16] = [0x62; 16];
const TENANT_B: [u8; 16] = [0x61; 16];
const TENANTS: [(&str, [u8; 16]); 2] = [("alpha", TENANT_A), ("bravo", TENANT_B)];

fn system_session() -> VerifiedClusterSession {
    VerifiedClusterSession {
        session_id: CredentialId::from_bytes(SESSION).unwrap(),
        principal_id: PrincipalId::from_bytes(PRINCIPAL).unwrap(),
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::System,
        audience: Audience::ClusterMgmt(ClusterId::from_bytes(CLUSTER).unwrap()),
        assurance: Assurance::new(2, 3).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(PSG).unwrap(),
        access_expires_at_ms: 2,
        restriction: Restriction::None,
        auth_time_ms: 1,
        absolute_expires_at_ms: 3,
    }
}

/// A tenant caller of `tenant` (a tenant root, administrator or user alike: the agent reads only the home).
fn tenant_session(tenant: [u8; 16]) -> VerifiedClusterSession {
    let mut s = system_session();
    s.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(tenant).unwrap());
    s
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x41; 16]).unwrap()
}

fn text(t: [u8; 16]) -> String {
    TenantId::from_bytes(t).unwrap().to_text()
}

fn path_of(tenant: Option<&str>) -> String {
    tenant.map_or_else(|| "/v1/tenants".to_owned(), |t| format!("/v1/tenants/{t}"))
}

fn allow(binding: [u8; 16]) -> SystemAnswer {
    SystemAnswer::Allow {
        snapshot_ts: 7,
        facts_digest: [0xFD; 32],
        binding: Some(binding),
    }
}

/// The problem document the session layer renders for a refused code.
fn rendered(code: ErrorCode) -> (u16, Vec<u8>) {
    crate::mgmt::local::problem_body(code, None, None, &rid().to_text(), None).unwrap()
}

/// The agent's relay of one open dispatch, as the route handler gets it.
type Relay<'f> = dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer + 'f;

/// CP-023's `MetadataForward` over the agent's relay, as its `HostForward` does over the `nvpv/1` session: the inner
/// request out as host method 0x0101, CP-019's encoded answer back.
struct RelayForward<'r, 'f> {
    relay: RefCell<&'r mut Relay<'f>>,
    violations: RefCell<Vec<&'static str>>,
}

impl MetadataForward for RelayForward<'_, '_> {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        let body = inner.encode_to_vec();
        let ids = DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
            [0; 32],
        )
        .unwrap();
        let answer = (self.relay.borrow_mut())(
            &DIGEST,
            NestedRequest {
                family: 0,
                method: dispatch::METHOD_METADATA_DISPATCH,
                body: &body,
                deadline: Duration::from_secs(5),
                ids,
            },
        );
        match answer {
            NestedAnswer::Respond(Ok(b)) => {
                dispatch::decode_response(&b).map_or(Forwarded::Unknown, Forwarded::Answered)
            }
            NestedAnswer::Respond(Err(_)) => Forwarded::NotSent,
            NestedAnswer::Violation(v) => {
                self.violations.borrow_mut().push(v);
                Forwarded::Unknown
            }
        }
    }
}

/// The real CP-023 handler behind the agent's route, recording each outer request it was sent.
#[derive(Default)]
struct RealCp023 {
    seen: Mutex<Vec<DispatchRequest>>,
    violations: Mutex<Vec<&'static str>>,
}

impl RouteHandler for RealCp023 {
    fn dispatch(
        &self,
        _role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        let forward = RelayForward {
            relay: RefCell::new(relay),
            violations: RefCell::new(Vec::new()),
        };
        let answer = nv_stx_cp_023_admin::provider::route(
            0,
            dispatch::METHOD_ROUTE,
            &request.encode_to_vec(),
            &forward,
        )
        .expect("CP-023 serves the tenant reads");
        self.violations
            .lock()
            .unwrap()
            .extend(forward.violations.into_inner());
        Ok(dispatch::decode_response(&answer).unwrap())
    }
}

/// How storage's CP-019 stand-in answers the list.
#[derive(Clone, Copy)]
enum ListAnswer {
    /// The stored tenants, in name order.
    Rows,
    /// The cap's refusal (more than 256 rows).
    BoundExceeded,
}

/// Storage's stand-in: the System evaluate answers `script` in turn (echoing the request); each relayed forward is
/// decoded as storage decodes it and answered from [`TENANTS`] (the system reads any tenant, a tenant read only the
/// chain's own).
struct Storage {
    script: Vec<SystemAnswer>,
    list: ListAnswer,
    asked: Mutex<Vec<SystemEvaluateRequest>>,
    forwards: Mutex<Vec<(HandlerRole, DispatchRequest, ProviderOrigin)>>,
}

impl Storage {
    fn new(script: Vec<SystemAnswer>, list: ListAnswer) -> Self {
        Self {
            script,
            list,
            asked: Mutex::new(Vec::new()),
            forwards: Mutex::new(Vec::new()),
        }
    }
    fn asks(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
    fn forwarded(&self) -> Vec<DispatchRequest> {
        self.forwards
            .lock()
            .unwrap()
            .iter()
            .map(|(_, r, _)| r.clone())
            .collect()
    }
}

fn view(name: &str, t: [u8; 16]) -> serde_json::Value {
    serde_json::json!({ "tenant_id": text(t), "name": name })
}

fn ok(body: &serde_json::Value) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: body.to_string().into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

impl StorageScc for Storage {
    fn dispatch(
        &self,
        handler: HandlerRole,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        assert_eq!(handler, HandlerRole::Authorization);
        assert_eq!(request.operation, "internal.auz.evaluate");
        let AnyRequest::System(rq) = decode_any_request(&request.body).unwrap() else {
            panic!("a system tenant read asks over the System target only")
        };
        let mut asked = self.asked.lock().unwrap();
        let answer = self.script[asked.len()];
        asked.push(rq.clone());
        Ok(DispatchResponse {
            status: 200,
            body: encode_system_result(&rq, answer),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
    fn forward(
        &self,
        handler: HandlerRole,
        id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        let r = dispatch::decode_request(encoded).expect("storage decodes the inner request");
        self.forwards
            .lock()
            .unwrap()
            .push((handler, r.clone(), origin));
        let chain_tenant = || -> [u8; 16] { r.target_chain[0].id.as_slice().try_into().unwrap() };
        let problem = |code| dispatch::problem_response(code, id).unwrap();
        Ok(match r.operation.as_str() {
            "metadata.system_tenants.list" => match self.list {
                ListAnswer::Rows => ok(&serde_json::json!({
                    "tenants": TENANTS.iter().map(|(n, t)| view(n, *t)).collect::<Vec<_>>()
                })),
                ListAnswer::BoundExceeded => problem(md::MD_BOUND_EXCEEDED),
            },
            "metadata.system_tenants.get" => {
                let asked = &r.path_params[0].value;
                TENANTS
                    .iter()
                    .find(|(_, t)| text(*t) == *asked)
                    .map_or_else(|| problem(auz::AUZ_NOT_FOUND), |(n, t)| ok(&view(n, *t)))
            }
            "metadata.tenants.get" | "metadata.tenants.list" => {
                let t = chain_tenant();
                let (n, _) = TENANTS.iter().find(|(_, x)| *x == t).unwrap();
                if r.operation.ends_with("get") {
                    ok(&view(n, t))
                } else {
                    ok(&serde_json::json!({ "tenants": [view(n, t)] }))
                }
            }
            other => panic!("storage was asked {other}"),
        })
    }
}

/// The records the sink was given; `fail` makes every write fail (nothing durable).
#[derive(Default)]
struct Sink {
    records: Mutex<Vec<SystemRead>>,
    fail: bool,
}

impl Sink {
    fn audit(self: &Arc<Self>) -> SystemReadAudit {
        let me = Arc::clone(self);
        Arc::new(move |r: &SystemRead| {
            me.records.lock().unwrap().push(*r);
            if me.fail { Err(()) } else { Ok(()) }
        })
    }
    fn taken(&self) -> Vec<SystemRead> {
        self.records.lock().unwrap().clone()
    }
}

struct Run {
    result: Result<Routed, Refused>,
    cp023: Arc<RealCp023>,
    storage: Arc<Storage>,
    sink: Arc<Sink>,
}

/// One request of `session` for `path` (with `query`), storage answering `script`.
fn run_with(
    session: &VerifiedClusterSession,
    path: &str,
    query: Option<&str>,
    script: Vec<SystemAnswer>,
    list: ListAnswer,
    sink: Sink,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
) -> Run {
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query,
    };
    let cp023 = Arc::new(RealCp023::default());
    let storage = Arc::new(Storage::new(script, list));
    let sink = Arc::new(sink);
    let d = ClusterDispatch::new(
        Arc::clone(&cp023) as Arc<dyn RouteHandler>,
        Arc::clone(&storage) as Arc<dyn StorageScc>,
    )
    .with_system_read_audit(sink.audit());
    let result = d.run(session, reresolve, &input, &rid());
    assert!(
        cp023.violations.lock().unwrap().is_empty(),
        "the inner hop relayed every nested request"
    );
    Run {
        result,
        cp023,
        storage,
        sink,
    }
}

fn run(session: &VerifiedClusterSession, path: &str, script: Vec<SystemAnswer>) -> Run {
    run_with(
        session,
        path,
        None,
        script,
        ListAnswer::Rows,
        Sink::default(),
        never,
    )
}

fn never() -> Result<VerifiedClusterSession, ErrorCode> {
    panic!("no STALE was answered: nothing re-resolves")
}

fn body_json(r: &Result<Routed, Refused>) -> serde_json::Value {
    let Ok(Routed::Ok(200, body, _)) = r else {
        panic!("not a 200: {r:?}")
    };
    serde_json::from_slice(body).unwrap()
}

fn record(action: u32, outcome: ReadOutcome) -> SystemRead {
    SystemRead {
        principal: PRINCIPAL,
        session: SESSION,
        action,
        request_id: *rid().as_bytes(),
        outcome,
    }
}

/// ALLOW: a `system.super-admin` and a `system.read-only` caller each list every tenant, in the stored name order, as
/// the same views, and get any tenant (neither is the caller's own). Storage is asked once for the row's own action on
/// `[System(cluster)]` before anything is read; CP-023 gets the `[System(cluster)]` chain (the get with its canonical
/// `tenant_id`) and forwards `metadata.system_tenants.*` with the same principal and field 14. Exactly one allowed
/// record per read, naming the granting binding and the get's tenant or the list's count.
#[test]
fn s419_t1e_allow_super_admin_and_read_only_list_every_tenant_and_get_any() {
    for binding in [SUPER_ADMIN, READ_ONLY] {
        let r = run(&system_session(), &path_of(None), vec![allow(binding)]);
        let listed = body_json(&r.result);
        let names: Vec<&str> = listed["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["alpha", "bravo"], "every tenant, in name order");
        assert_eq!(r.storage.asks(), 1);
        let asked = r.storage.asked.lock().unwrap()[0].clone();
        assert_eq!(asked.action.as_str(), "mgmt:tenants.list");
        assert_eq!(*asked.cluster.as_bytes(), CLUSTER);
        let seen = r.cp023.seen.lock().unwrap()[0].clone();
        assert_eq!(seen.operation, "tenants.list");
        assert_eq!(seen.target_chain.len(), 1);
        assert_eq!(seen.target_chain[0].kind, ScopeKind::System as i32);
        assert_eq!(seen.target_chain[0].id, CLUSTER.to_vec());
        assert!(seen.path_params.is_empty() && seen.idempotency.is_none());
        let fwd = r.storage.forwarded();
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].operation, "metadata.system_tenants.list");
        assert_eq!(fwd[0].target_chain, seen.target_chain);
        assert_eq!(fwd[0].principal, seen.principal);
        assert_eq!(fwd[0].principal_state_generation, PSG);
        assert_eq!(
            r.sink.taken(),
            [record(
                ACTION_TENANTS_LIST,
                ReadOutcome::Allowed {
                    binding,
                    tenant: None,
                    returned: Some(2),
                    namespace: None,
                }
            )]
        );

        for (name, t) in TENANTS {
            let r = run(
                &system_session(),
                &path_of(Some(&text(t))),
                vec![allow(binding)],
            );
            assert_eq!(body_json(&r.result), view(name, t), "the list's own view");
            assert_eq!(
                r.storage.asked.lock().unwrap()[0].action.as_str(),
                "mgmt:tenants.get"
            );
            let fwd = r.storage.forwarded();
            assert_eq!(fwd[0].operation, "metadata.system_tenants.get");
            assert_eq!(fwd[0].path_params.len(), 1);
            assert_eq!(fwd[0].path_params[0].name, "tenant_id");
            assert_eq!(fwd[0].path_params[0].value, text(t));
            assert_eq!(
                r.sink.taken(),
                [record(
                    ACTION_TENANTS_GET,
                    ReadOutcome::Allowed {
                        binding,
                        tenant: Some(t),
                        returned: None,
                        namespace: None,
                    }
                )]
            );
        }
    }
}

/// ALLOW then the read's own answer: a system caller's get of a tenant ID that names no tenant is the PLAIN 404
/// `AUZ_NOT_FOUND` (never the concealed not-found), and so is a malformed ID (nothing read or sent for it); the list's
/// cap refusal `MD_BOUND_EXCEEDED` passes through as it is. None of these serves a tenant, so none writes an allowed
/// record.
#[test]
fn s419_t1e_a_system_callers_missing_tenant_is_the_plain_404_and_a_refusal_is_not_recorded() {
    let missing = text([0x7E; 16]);
    let r = run(
        &system_session(),
        &path_of(Some(&missing)),
        vec![allow(SUPER_ADMIN)],
    );
    let Ok(Routed::Problem(404, body)) = &r.result else {
        panic!("{:?}", r.result)
    };
    let id = *rid().as_bytes();
    let plain = |code| dispatch::problem_response(code, &id).unwrap().body;
    assert_eq!(
        *body,
        plain(auz::AUZ_NOT_FOUND),
        "CP-019's plain 404, as it is"
    );
    assert_ne!(*body, plain(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(r.storage.forwarded().len(), 1, "CP-019 read it");
    assert!(r.sink.taken().is_empty());

    let r = run(
        &system_session(),
        &path_of(Some("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz")),
        vec![allow(SUPER_ADMIN)],
    );
    assert_eq!(r.result.unwrap_err(), Refused::Code(auz::AUZ_NOT_FOUND));
    assert_eq!(rendered(auz::AUZ_NOT_FOUND).0, 404);
    assert_ne!(
        rendered(auz::AUZ_NOT_FOUND),
        rendered(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert_eq!(r.storage.asks(), 1, "decided before the ID is read");
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert!(r.sink.taken().is_empty());

    let r = run_with(
        &system_session(),
        &path_of(None),
        None,
        vec![allow(READ_ONLY)],
        ListAnswer::BoundExceeded,
        Sink::default(),
        never,
    );
    let Ok(Routed::Problem(_, body)) = &r.result else {
        panic!("{:?}", r.result)
    };
    assert_eq!(
        *body,
        plain(md::MD_BOUND_EXCEEDED),
        "the cap's refusal, as it is"
    );
    assert!(r.sink.taken().is_empty());
}

/// DENY: storage's `CONCEALED` (no binding; a revoked, expired or not-yet-active one; another system role's) is the
/// system deny, 403 `AUZ_DENIED` byte for byte, on the get (of a real, a missing or a malformed ID alike: none is read)
/// and the list; never a 404 or a 501. Nothing reaches CP-023 or CP-019; one denied record with the real reason.
#[test]
fn s419_t1e_deny_no_grant_is_the_system_deny_and_is_recorded() {
    for (path, action) in [
        (path_of(Some(&text(TENANT_A))), ACTION_TENANTS_GET),
        (path_of(Some(&text([0x7E; 16]))), ACTION_TENANTS_GET),
        (
            path_of(Some("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz")),
            ACTION_TENANTS_GET,
        ),
        (path_of(None), ACTION_TENANTS_LIST),
    ] {
        let r = run(&system_session(), &path, vec![SystemAnswer::Concealed]);
        assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)), "{path}");
        let shown = rendered(auz::AUZ_DENIED);
        assert_eq!(shown.0, 403);
        assert_ne!(shown, rendered(err::ERR_CONCEALED_NOT_FOUND));
        assert_ne!(shown, rendered(err::ERR_FEATURE_PLANNED));
        assert_eq!(r.storage.asks(), 1);
        assert!(r.cp023.seen.lock().unwrap().is_empty(), "{path}");
        assert!(r.storage.forwarded().is_empty());
        assert_eq!(
            r.sink.taken(),
            [record(action, ReadOutcome::Denied(Denial::NoGrant))],
            "{path}"
        );
    }
}

/// DENY: the stale session. A second `STALE` after the one re-resolve is the system deny `AUZ_DENIED` (recorded
/// `StaleSession`), after exactly two asks, nothing sent; a re-resolved session that is no longer a system caller is
/// the same deny (recorded `NoGrant`). PRESERVE: one `STALE` then `ALLOW` serves the list under the re-resolved
/// generation, with its one allowed record.
#[test]
fn s419_t1e_deny_a_stale_session_and_preserve_one_re_resolve() {
    let moved = || {
        let mut s = system_session();
        s.principal_state_generation = PrincipalStateGeneration::new(PSG + 1).unwrap();
        Ok(s)
    };
    let stale = |script, reresolve| {
        run_with(
            &system_session(),
            &path_of(None),
            None,
            script,
            ListAnswer::Rows,
            Sink::default(),
            reresolve,
        )
    };
    let r = stale(vec![SystemAnswer::Stale, SystemAnswer::Stale], moved);
    assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)));
    assert_eq!(r.storage.asks(), 2);
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert_eq!(
        r.sink.taken(),
        [record(
            ACTION_TENANTS_LIST,
            ReadOutcome::Denied(Denial::StaleSession)
        )]
    );

    let r = run_with(
        &system_session(),
        &path_of(None),
        None,
        vec![SystemAnswer::Stale],
        ListAnswer::Rows,
        Sink::default(),
        || Ok(tenant_session(TENANT_A)),
    );
    assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)));
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert_eq!(
        r.sink.taken(),
        [record(
            ACTION_TENANTS_LIST,
            ReadOutcome::Denied(Denial::NoGrant)
        )]
    );

    let r = stale(vec![SystemAnswer::Stale, allow(SUPER_ADMIN)], moved);
    assert_eq!(body_json(&r.result)["tenants"].as_array().unwrap().len(), 2);
    assert_eq!(r.storage.forwarded()[0].principal_state_generation, PSG + 1);
    assert_eq!(r.sink.taken().len(), 1);
}

/// DENY: a restricted session and a node-only caller (a session of another audience than the cluster's) are the system
/// deny 403 before storage is asked, each recorded with its reason; nothing is sent.
#[test]
fn s419_t1e_deny_a_restricted_session_and_a_node_only_caller() {
    let mut restricted = system_session();
    restricted.restriction = Restriction::HostMaintenance;
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0D; 16]).unwrap());
    for (session, why) in [
        (restricted, Denial::RestrictedSession),
        (node, Denial::OtherAudience),
    ] {
        for (path, action) in [
            (path_of(Some(&text(TENANT_A))), ACTION_TENANTS_GET),
            (path_of(None), ACTION_TENANTS_LIST),
        ] {
            let r = run(&session, &path, vec![allow(SUPER_ADMIN)]);
            assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)), "{why:?}");
            assert_eq!(r.storage.asks(), 0);
            assert!(r.cp023.seen.lock().unwrap().is_empty());
            assert_eq!(r.sink.taken(), [record(action, ReadOutcome::Denied(why))]);
        }
    }
}

/// DENY (fail closed): an allowed read whose record is not durable is refused 503 `ERR_DEPENDENCY_UNAVAILABLE` and no
/// tenant is served; the sink was given exactly the allowed record. A denied read whose record fails is still the
/// 403. A dispatch built without the journal (the default sink) refuses every allowed read the same way.
#[test]
fn s419_t1e_an_allowed_read_whose_record_fails_serves_nothing() {
    for path in [path_of(Some(&text(TENANT_B))), path_of(None)] {
        let failing = Sink {
            fail: true,
            ..Sink::default()
        };
        let r = run_with(
            &system_session(),
            &path,
            None,
            vec![allow(SUPER_ADMIN)],
            ListAnswer::Rows,
            failing,
            never,
        );
        assert_eq!(
            r.result,
            Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE)),
            "{path}"
        );
        assert_eq!(rendered(err::ERR_DEPENDENCY_UNAVAILABLE).0, 503);
        let taken = r.sink.taken();
        assert_eq!(taken.len(), 1);
        assert!(matches!(taken[0].outcome, ReadOutcome::Allowed { .. }));
    }
    let r = run_with(
        &system_session(),
        &path_of(None),
        None,
        vec![SystemAnswer::Concealed],
        ListAnswer::Rows,
        Sink {
            fail: true,
            ..Sink::default()
        },
        never,
    );
    assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)));

    let cp023 = Arc::new(RealCp023::default());
    let storage = Arc::new(Storage::new(vec![allow(SUPER_ADMIN)], ListAnswer::Rows));
    let d = ClusterDispatch::new(
        Arc::clone(&cp023) as Arc<dyn RouteHandler>,
        Arc::clone(&storage) as Arc<dyn StorageScc>,
    );
    let path = path_of(None);
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    let input = RouteInput {
        row,
        path: &path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: None,
    };
    assert_eq!(
        d.run(&system_session(), never, &input, &rid()),
        Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE))
    );
}

/// PRESERVE (tenancy): tenant callers are unchanged and never recorded. A tenant caller (root, administrator or user)
/// gets its own tenant and lists exactly its own, on the `[tenant]` chain, with no System evaluate; its get of another
/// tenant is the concealed not-found with nothing sent. No `auz.system_read.*` record for any of them.
#[test]
fn s419_t1e_tenant_callers_are_unchanged_and_never_recorded() {
    let caller = tenant_session(TENANT_A);
    let r = run(&caller, &path_of(Some(&text(TENANT_A))), vec![]);
    assert_eq!(body_json(&r.result), view("alpha", TENANT_A));
    assert_eq!(r.storage.forwarded()[0].operation, "metadata.tenants.get");
    assert_eq!(
        r.storage.forwarded()[0].target_chain[0].kind,
        ScopeKind::Tenant as i32
    );
    assert_eq!(r.storage.asks(), 0);
    assert!(r.sink.taken().is_empty());

    let r = run(&caller, &path_of(None), vec![]);
    let listed = body_json(&r.result);
    assert_eq!(listed["tenants"].as_array().unwrap().len(), 1);
    assert_eq!(listed["tenants"][0], view("alpha", TENANT_A));
    assert_eq!(r.storage.forwarded()[0].operation, "metadata.tenants.list");
    assert_eq!(r.storage.asks(), 0);
    assert!(r.sink.taken().is_empty());

    let r = run(&caller, &path_of(Some(&text(TENANT_B))), vec![]);
    assert_eq!(
        r.result,
        Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
        "another tenant is a missing one"
    );
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert!(r.storage.forwarded().is_empty());
    assert!(r.sink.taken().is_empty());
}

/// DENY: the routes take no query; a system caller's query is `MGT_FIELD_INVALID` before storage is asked, nothing
/// sent and nothing recorded (no decision was made).
#[test]
fn s419_t1e_a_query_is_refused_before_the_decision() {
    let r = run_with(
        &system_session(),
        &path_of(None),
        Some("limit=5"),
        vec![allow(SUPER_ADMIN)],
        ListAnswer::Rows,
        Sink::default(),
        never,
    );
    assert!(matches!(r.result, Err(Refused::Field(_))), "{:?}", r.result);
    assert_eq!(r.storage.asks(), 0);
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert!(r.sink.taken().is_empty());
}
