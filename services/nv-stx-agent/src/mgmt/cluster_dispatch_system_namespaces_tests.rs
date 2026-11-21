//! S4.19 T1 slice 6 (SEAM-14 §3.22, nv-stx7's yes, conditions 5-10; SEAM-03 nv-stx5's yes, conditions 1-4; SEAM-18
//! nv-stx3 as owner) at the agent's dispatch core, through the REAL route: the agent's `ClusterDispatch` over the real
//! CP-023 handler (`nv_stx_cp_023_admin::provider::route`), whose nested `metadata.dispatch` goes back through the
//! agent's inner-hop relay to storage's stand-in, which answers the decision (`internal.auz.evaluate`, scripted) and the
//! CP-019 reads (a small tenant and catalog table). Each case also reads the audit sink: one `auz.system_read.allowed`
//! per allowed read, one `.denied` per denied read, none for a tenant caller.
//!
//! Which bindings storage's evaluate allows (an Active System-scope `system.super-admin` or `system.read-only` binding
//! only; a revoked, expired, not-yet-active or other-role binding `CONCEALED`) is proved at storage
//! (`scc_session::evaluate_system_tests`) and in `nv-stx-auth` (`rbac_system_tests`); here a binding ID in the `ALLOW`
//! stands for either role. What CP-019 reads (one exact TenantRecord get, rolled back) is proved over the gated store
//! (`system_namespaces_tests.rs`, storage's `scc_metadata::system_namespaces::tests`).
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
use nv_stx_types::id::{
    ClusterId, CredentialId, NamespaceId, NodeId, PrincipalId, RequestId, TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use prost::Message as _;

use super::super::super::cluster_session::{SccFailure, StorageScc};
use super::super::super::system_read_audit::{
    ACTION_NAMESPACES_GET, ACTION_TENANTS_NAMESPACES_LIST, Denial, ReadOutcome, SystemRead,
    SystemReadAudit,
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
/// The stored tenants (TenantRecord `0x01` exists). The system caller belongs to neither and holds no binding in
/// either.
const TENANT_A: [u8; 16] = [0x62; 16];
const TENANT_B: [u8; 16] = [0x61; 16];
const TENANTS: [[u8; 16]; 2] = [TENANT_A, TENANT_B];
/// A tenant the catalog names but no TenantRecord exists for.
const GHOST: [u8; 16] = [0x7E; 16];
/// The catalog's namespaces with their owner tenants (A's out of byte order on purpose).
const NS_A2: [u8; 16] = [0x83; 16];
const NS_A1: [u8; 16] = [0x81; 16];
const NS_B: [u8; 16] = [0x82; 16];
const NS_GHOST: [u8; 16] = [0x99; 16];
const CATALOG: [([u8; 16], [u8; 16]); 4] = [
    (NS_A2, TENANT_A),
    (NS_B, TENANT_B),
    (NS_A1, TENANT_A),
    (NS_GHOST, GHOST),
];
/// A namespace no catalog row names.
const NS_UNKNOWN: [u8; 16] = [0x55; 16];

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

/// A tenant caller of `tenant` (its root, an owner of every namespace of the tenant: the agent reads only the home).
fn tenant_session(tenant: [u8; 16]) -> VerifiedClusterSession {
    let mut s = system_session();
    s.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(tenant).unwrap());
    s
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x41; 16]).unwrap()
}

fn ttext(t: [u8; 16]) -> String {
    TenantId::from_bytes(t).unwrap().to_text()
}

fn ntext(n: [u8; 16]) -> String {
    NamespaceId::from_bytes(n).unwrap().to_text()
}

fn list_path(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/namespaces")
}

fn get_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}")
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

/// The problem body a handler answers for `code` (storage's renderer).
fn plain(code: ErrorCode) -> Vec<u8> {
    dispatch::problem_response(code, rid().as_bytes())
        .unwrap()
        .body
}

/// The agent's relay of one open dispatch, as the route handler gets it.
type Relay<'f> = dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer + 'f;

/// CP-023's `MetadataForward` over the agent's relay, as its `HostForward` does over the `nvpv/1` session.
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
        .expect("CP-023 serves the namespace reads");
        self.violations
            .lock()
            .unwrap()
            .extend(forward.violations.into_inner());
        Ok(dispatch::decode_response(&answer).unwrap())
    }
}

/// How storage's CP-019 stand-in answers.
#[derive(Clone, Copy)]
enum Answer {
    /// From [`TENANTS`] and [`CATALOG`].
    Rows,
    /// The list's cap refusal (more than 256 namespaces).
    BoundExceeded,
    /// No verified catalog.
    NoCatalog,
}

/// Storage's stand-in: the System evaluate answers `script` in turn (echoing the request); each relayed forward is
/// decoded as storage decodes it and answered from [`TENANTS`] and [`CATALOG`] (the system reads any tenant's, the
/// tenant reads only the chain's own; another tenant's namespace and an unknown one are the same concealed not-found).
struct Storage {
    script: Vec<SystemAnswer>,
    answer: Answer,
    asked: Mutex<Vec<SystemEvaluateRequest>>,
    forwards: Mutex<Vec<(HandlerRole, DispatchRequest, ProviderOrigin)>>,
}

impl Storage {
    fn new(script: Vec<SystemAnswer>, answer: Answer) -> Self {
        Self {
            script,
            answer,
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

/// The tenant admin's `NamespaceView`: exactly these two fields.
fn view(n: [u8; 16], t: [u8; 16]) -> serde_json::Value {
    serde_json::json!({ "namespace_id": ntext(n), "tenant_id": ttext(t) })
}

/// `t`'s namespaces as the list answers them, in `NamespaceId` byte order.
fn listed(t: [u8; 16]) -> serde_json::Value {
    let mut ns: Vec<[u8; 16]> = CATALOG
        .iter()
        .filter(|(_, o)| *o == t)
        .map(|(n, _)| *n)
        .collect();
    ns.sort_unstable();
    serde_json::json!({ "namespaces": ns.iter().map(|n| view(*n, t)).collect::<Vec<_>>() })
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
            panic!("a system namespace read asks over the System target only")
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
        let problem = |code| dispatch::problem_response(code, id).unwrap();
        let chain = |i: usize| -> [u8; 16] { r.target_chain[i].id.as_slice().try_into().unwrap() };
        let owner_of = |n: [u8; 16]| CATALOG.iter().find(|(x, _)| *x == n).map(|(_, t)| *t);
        let asked = || r.path_params[0].value.clone();
        Ok(match (r.operation.as_str(), self.answer) {
            ("metadata.system_tenant_namespaces.list", Answer::BoundExceeded) => {
                problem(md::MD_BOUND_EXCEEDED)
            }
            (
                "metadata.system_tenant_namespaces.list" | "metadata.system_namespaces.get",
                Answer::NoCatalog,
            ) => problem(err::ERR_DEPENDENCY_UNAVAILABLE),
            ("metadata.system_tenant_namespaces.list", _) => TENANTS
                .iter()
                .find(|t| ttext(**t) == asked())
                .map_or_else(|| problem(auz::AUZ_NOT_FOUND), |t| ok(&listed(*t))),
            ("metadata.system_namespaces.get", _) => CATALOG
                .iter()
                .find(|(n, _)| ntext(*n) == asked())
                .filter(|(_, t)| TENANTS.contains(t))
                .map_or_else(|| problem(auz::AUZ_NOT_FOUND), |(n, t)| ok(&view(*n, *t))),
            ("metadata.tenant_namespaces.list", _) => ok(&listed(chain(0))),
            ("metadata.namespaces.get", _) => {
                let (t, n) = (chain(0), chain(1));
                if owner_of(n) == Some(t) {
                    ok(&view(n, t))
                } else {
                    problem(err::ERR_CONCEALED_NOT_FOUND)
                }
            }
            (other, _) => panic!("storage was asked {other}"),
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

/// One `method` request of `session` for `path` (with `query`), storage answering `script` and `answer`.
#[allow(clippy::too_many_arguments)]
fn run_with(
    session: &VerifiedClusterSession,
    method: &str,
    path: &str,
    query: Option<&str>,
    script: Vec<SystemAnswer>,
    answer: Answer,
    sink: Sink,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
) -> Run {
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let write = method != "GET";
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(write.then_some("\"r4\"")),
        idempotency_key: Ok(write.then_some("ik_0123456789ABCDEFGHJKMNPQRV")),
        body: if write {
            br#"{"set":[],"unset":["logical_total_bytes"]}"#
        } else {
            b""
        },
        query,
    };
    let cp023 = Arc::new(RealCp023::default());
    let storage = Arc::new(Storage::new(script, answer));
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
        "GET",
        path,
        None,
        script,
        Answer::Rows,
        Sink::default(),
        never,
    )
}

fn never() -> Result<VerifiedClusterSession, ErrorCode> {
    panic!("no STALE was answered: nothing re-resolves")
}

fn body_of(r: &Result<Routed, Refused>) -> Vec<u8> {
    let Ok(Routed::Ok(200, body, None)) = r else {
        panic!("not a 200 without an ETag: {r:?}")
    };
    body.clone()
}

fn body_json(r: &Result<Routed, Refused>) -> serde_json::Value {
    serde_json::from_slice(&body_of(r)).unwrap()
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

/// ALLOW (conditions 5, 6 and 9; a system ALLOW on a tenant the caller has no binding in): a `system.super-admin` and
/// a `system.read-only` caller each list tenant A's namespaces, exactly the tenant admin's views in `NamespaceId` byte
/// order with nothing of B, and get B's namespace in its owner tenant. Storage is asked once for the row's own action on
/// `[System(cluster)]` before anything is read; CP-023 gets the `[System(cluster)]` chain with the path's canonical
/// `tenant_id` / `namespace_id` and forwards `metadata.system_tenant_namespaces.list` / `metadata.system_namespaces.get`
/// with the same principal and field 14. Exactly one allowed record per read: action 129 with the tenant and count,
/// action 130 with the owner tenant (from the 200's view) and the namespace.
#[test]
fn s419_t1f_allow_super_admin_and_read_only_read_any_tenants_namespaces() {
    for binding in [SUPER_ADMIN, READ_ONLY] {
        let r = run(
            &system_session(),
            &list_path(&ttext(TENANT_A)),
            vec![allow(binding)],
        );
        assert_eq!(body_json(&r.result), listed(TENANT_A));
        assert_eq!(
            body_json(&r.result)["namespaces"],
            serde_json::json!([view(NS_A1, TENANT_A), view(NS_A2, TENANT_A)]),
            "byte order, the two fields only"
        );
        assert_eq!(r.storage.asks(), 1);
        let asked = r.storage.asked.lock().unwrap()[0].clone();
        assert_eq!(asked.action.as_str(), "mgmt:tenants.namespaces.list");
        assert_eq!(*asked.cluster.as_bytes(), CLUSTER);
        let seen = r.cp023.seen.lock().unwrap()[0].clone();
        assert_eq!(seen.operation, "tenants.namespaces.list");
        assert_eq!(seen.target_chain.len(), 1);
        assert_eq!(seen.target_chain[0].kind, ScopeKind::System as i32);
        assert_eq!(seen.target_chain[0].id, CLUSTER.to_vec());
        assert_eq!(seen.path_params.len(), 1);
        assert_eq!(seen.path_params[0].name, "tenant_id");
        assert_eq!(seen.path_params[0].value, ttext(TENANT_A));
        assert!(seen.idempotency.is_none());
        let fwd = r.storage.forwarded();
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].operation, "metadata.system_tenant_namespaces.list");
        assert_eq!(fwd[0].target_chain, seen.target_chain);
        assert_eq!(fwd[0].principal, seen.principal);
        assert_eq!(fwd[0].path_params, seen.path_params);
        assert_eq!(fwd[0].principal_state_generation, PSG);
        assert_eq!(
            r.sink.taken(),
            [record(
                ACTION_TENANTS_NAMESPACES_LIST,
                ReadOutcome::Allowed {
                    binding,
                    tenant: Some(TENANT_A),
                    returned: Some(2),
                    namespace: None,
                }
            )]
        );

        let r = run(
            &system_session(),
            &get_path(&ntext(NS_B)),
            vec![allow(binding)],
        );
        assert_eq!(body_json(&r.result), view(NS_B, TENANT_B));
        assert_eq!(
            r.storage.asked.lock().unwrap()[0].action.as_str(),
            "mgmt:namespaces.get"
        );
        let fwd = r.storage.forwarded();
        assert_eq!(fwd[0].operation, "metadata.system_namespaces.get");
        assert_eq!(fwd[0].target_chain[0].kind, ScopeKind::System as i32);
        assert_eq!(fwd[0].path_params.len(), 1);
        assert_eq!(fwd[0].path_params[0].name, "namespace_id");
        assert_eq!(fwd[0].path_params[0].value, ntext(NS_B));
        assert_eq!(
            r.sink.taken(),
            [record(
                ACTION_NAMESPACES_GET,
                ReadOutcome::Allowed {
                    binding,
                    tenant: Some(TENANT_B),
                    returned: None,
                    namespace: Some(NS_B),
                }
            )]
        );
    }
}

/// ALLOW (condition 6, same projection): the system caller's list and get bodies are byte-identical to the tenant
/// admin's own list and get of the same tenant and namespace.
#[test]
fn s419_t1f_the_system_answer_is_the_tenant_admins_view_byte_for_byte() {
    let own = |path: &str| body_of(&run(&tenant_session(TENANT_A), path, vec![]).result);
    let sys = |path: &str| body_of(&run(&system_session(), path, vec![allow(READ_ONLY)]).result);
    for path in [list_path(&ttext(TENANT_A)), get_path(&ntext(NS_A2))] {
        assert_eq!(sys(&path), own(&path), "{path}");
    }
}

/// DENY (conditions 2 and 7): after the ALLOW, a namespace whose owner tenant has no record, a namespace the catalog
/// does not name and the list of a tenant with no record are CP-019's PLAIN 404 `AUZ_NOT_FOUND` as they are (never the
/// concealed not-found, never a namespace of a tenant that does not exist); a malformed tenant or namespace ID is the
/// same plain 404 with nothing sent. None serves a namespace, so none writes an allowed record.
#[test]
fn s419_t1f_a_system_callers_missing_namespace_or_tenant_is_the_plain_404() {
    for path in [
        get_path(&ntext(NS_GHOST)),
        get_path(&ntext(NS_UNKNOWN)),
        list_path(&ttext(GHOST)),
    ] {
        let r = run(&system_session(), &path, vec![allow(SUPER_ADMIN)]);
        let Ok(Routed::Problem(404, body)) = &r.result else {
            panic!("{path}: {:?}", r.result)
        };
        assert_eq!(*body, plain(auz::AUZ_NOT_FOUND), "{path}");
        assert_ne!(*body, plain(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(r.storage.forwarded().len(), 1, "{path}: CP-019 read it");
        assert!(r.sink.taken().is_empty(), "{path}");
    }
    for path in [
        get_path("ns_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
        get_path(&ttext(TENANT_A)),
        list_path("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
    ] {
        let r = run(&system_session(), &path, vec![allow(SUPER_ADMIN)]);
        assert_eq!(r.result, Err(Refused::Code(auz::AUZ_NOT_FOUND)), "{path}");
        assert_ne!(
            rendered(auz::AUZ_NOT_FOUND),
            rendered(err::ERR_CONCEALED_NOT_FOUND)
        );
        assert_eq!(r.storage.asks(), 1, "{path}: decided before the ID is read");
        assert!(r.cp023.seen.lock().unwrap().is_empty(), "{path}");
        assert!(r.sink.taken().is_empty(), "{path}");
    }
}

/// DENY (condition 4): CP-019's refusals pass through as they are and are not recorded: the list's cap
/// `MD_BOUND_EXCEEDED` and, on both routes, no catalog 503 `ERR_DEPENDENCY_UNAVAILABLE`, never an empty 200.
#[test]
fn s419_t1f_the_cap_and_no_catalog_pass_through_unrecorded() {
    for (path, answer, code) in [
        (
            list_path(&ttext(TENANT_A)),
            Answer::BoundExceeded,
            md::MD_BOUND_EXCEEDED,
        ),
        (
            list_path(&ttext(TENANT_A)),
            Answer::NoCatalog,
            err::ERR_DEPENDENCY_UNAVAILABLE,
        ),
        (
            get_path(&ntext(NS_A1)),
            Answer::NoCatalog,
            err::ERR_DEPENDENCY_UNAVAILABLE,
        ),
    ] {
        let r = run_with(
            &system_session(),
            "GET",
            &path,
            None,
            vec![allow(READ_ONLY)],
            answer,
            Sink::default(),
            never,
        );
        let Ok(Routed::Problem(status, body)) = &r.result else {
            panic!("{path}: {:?}", r.result)
        };
        assert_ne!(*status, 200);
        assert_eq!(*body, plain(code), "{path}");
        assert!(r.sink.taken().is_empty(), "{path}");
    }
}

/// DENY (conditions 3 and 8): storage's `CONCEALED` (no binding; a revoked, expired or not-yet-active one; another
/// system role's) is the system deny, 403 `AUZ_DENIED` byte for byte, on the list and the get (of a real, a missing or
/// a malformed ID alike: none is read); never a 404 or a 501. Nothing reaches CP-023 or CP-019; one denied record with
/// the real reason and the route's action.
#[test]
fn s419_t1f_deny_no_grant_is_the_system_deny_and_is_recorded() {
    for (path, action) in [
        (list_path(&ttext(TENANT_A)), ACTION_TENANTS_NAMESPACES_LIST),
        (list_path(&ttext(GHOST)), ACTION_TENANTS_NAMESPACES_LIST),
        (
            list_path("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
            ACTION_TENANTS_NAMESPACES_LIST,
        ),
        (get_path(&ntext(NS_B)), ACTION_NAMESPACES_GET),
        (get_path(&ntext(NS_UNKNOWN)), ACTION_NAMESPACES_GET),
        (
            get_path("ns_zzzzzzzzzzzzzzzzzzzzzzzzzz"),
            ACTION_NAMESPACES_GET,
        ),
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

/// DENY (condition 8, the stale session): a second `STALE` after the one re-resolve is the system deny (recorded
/// `StaleSession`), after exactly two asks, nothing sent; a re-resolved session that is no longer a system caller is
/// the same deny (recorded `NoGrant`). PRESERVE: one `STALE` then `ALLOW` serves the get under the re-resolved
/// generation, with its one allowed record.
#[test]
fn s419_t1f_deny_a_stale_session_and_preserve_one_re_resolve() {
    let moved = || {
        let mut s = system_session();
        s.principal_state_generation = PrincipalStateGeneration::new(PSG + 1).unwrap();
        Ok(s)
    };
    let path = get_path(&ntext(NS_A1));
    let stale = |script, reresolve| {
        run_with(
            &system_session(),
            "GET",
            &path,
            None,
            script,
            Answer::Rows,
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
            ACTION_NAMESPACES_GET,
            ReadOutcome::Denied(Denial::StaleSession)
        )]
    );

    let r = run_with(
        &system_session(),
        "GET",
        &list_path(&ttext(TENANT_A)),
        None,
        vec![SystemAnswer::Stale],
        Answer::Rows,
        Sink::default(),
        || Ok(tenant_session(TENANT_A)),
    );
    assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)));
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert_eq!(
        r.sink.taken(),
        [record(
            ACTION_TENANTS_NAMESPACES_LIST,
            ReadOutcome::Denied(Denial::NoGrant)
        )]
    );

    let r = stale(vec![SystemAnswer::Stale, allow(SUPER_ADMIN)], moved);
    assert_eq!(body_json(&r.result), view(NS_A1, TENANT_A));
    assert_eq!(r.storage.forwarded()[0].principal_state_generation, PSG + 1);
    assert_eq!(r.sink.taken().len(), 1);
}

/// DENY (condition 8): a restricted session and a node-only caller (a session of another audience than the
/// cluster's) are the system deny 403 before storage is asked, each recorded with its reason; nothing is sent.
#[test]
fn s419_t1f_deny_a_restricted_session_and_a_node_only_caller() {
    let mut restricted = system_session();
    restricted.restriction = Restriction::HostMaintenance;
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0D; 16]).unwrap());
    for (session, why) in [
        (restricted, Denial::RestrictedSession),
        (node, Denial::OtherAudience),
    ] {
        for (path, action) in [
            (list_path(&ttext(TENANT_A)), ACTION_TENANTS_NAMESPACES_LIST),
            (get_path(&ntext(NS_A1)), ACTION_NAMESPACES_GET),
        ] {
            let r = run(&session, &path, vec![allow(SUPER_ADMIN)]);
            assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)), "{why:?}");
            assert_eq!(r.storage.asks(), 0);
            assert!(r.cp023.seen.lock().unwrap().is_empty());
            assert_eq!(r.sink.taken(), [record(action, ReadOutcome::Denied(why))]);
        }
    }
}

/// DENY (condition 7): `system.read-only` holds reads only. No PATCH or DELETE `/v1/namespaces/{namespace_id}` is
/// served on this base; the nearest served write over a namespace, `PATCH /v1/namespaces/{namespace_id}/limits`, is the
/// system deny 403 for the same caller, with storage asked nothing, nothing dispatched and no read record (its own
/// evaluate is never reached with a read-only binding; the closed set holds no write: `rbac_system_tests`).
#[test]
fn s419_t1f_deny_a_system_read_only_caller_on_a_namespace_write() {
    let path = format!("/v1/namespaces/{}/limits", ntext(NS_B));
    let r = run_with(
        &system_session(),
        "PATCH",
        &path,
        None,
        vec![allow(READ_ONLY)],
        Answer::Rows,
        Sink::default(),
        never,
    );
    assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)));
    assert_eq!(rendered(auz::AUZ_DENIED).0, 403);
    assert_eq!(r.storage.asks(), 0);
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert!(r.storage.forwarded().is_empty());
    assert!(r.sink.taken().is_empty());
}

/// DENY (condition 9, fail closed): an allowed read whose record is not durable is refused 503
/// `ERR_DEPENDENCY_UNAVAILABLE` and no namespace is served; the sink was given exactly the allowed record. A denied
/// read whose record fails is still the 403. A dispatch built without the journal refuses every allowed read the same
/// way.
#[test]
fn s419_t1f_an_allowed_read_whose_record_fails_serves_nothing() {
    for path in [list_path(&ttext(TENANT_B)), get_path(&ntext(NS_B))] {
        let r = run_with(
            &system_session(),
            "GET",
            &path,
            None,
            vec![allow(SUPER_ADMIN)],
            Answer::Rows,
            Sink {
                fail: true,
                ..Sink::default()
            },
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
        "GET",
        &get_path(&ntext(NS_B)),
        None,
        vec![SystemAnswer::Concealed],
        Answer::Rows,
        Sink {
            fail: true,
            ..Sink::default()
        },
        never,
    );
    assert_eq!(r.result, Err(Refused::Code(auz::AUZ_DENIED)));

    let cp023 = Arc::new(RealCp023::default());
    let storage = Arc::new(Storage::new(vec![allow(SUPER_ADMIN)], Answer::Rows));
    let d = ClusterDispatch::new(
        Arc::clone(&cp023) as Arc<dyn RouteHandler>,
        Arc::clone(&storage) as Arc<dyn StorageScc>,
    );
    let path = get_path(&ntext(NS_B));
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

/// PRESERVE (condition 3, tenancy): a tenant-home caller, even the owner, keeps slice 4's tenant path and is never
/// recorded. Tenant A's root lists its own namespaces on `[A]` and gets its own namespace on `[A, namespace]`, with no
/// System evaluate. DENY: its get of B's namespace is the concealed not-found, byte-identical to its get of a
/// namespace that does not exist, and its list of B is the concealed not-found with nothing sent. No
/// `auz.system_read.*` record for any of them.
#[test]
fn s419_t1f_tenant_callers_keep_the_tenant_path_and_are_never_recorded() {
    let caller = tenant_session(TENANT_A);
    let r = run(&caller, &list_path(&ttext(TENANT_A)), vec![]);
    assert_eq!(body_json(&r.result), listed(TENANT_A));
    let fwd = r.storage.forwarded();
    assert_eq!(fwd[0].operation, "metadata.tenant_namespaces.list");
    assert_eq!(fwd[0].target_chain.len(), 1);
    assert_eq!(fwd[0].target_chain[0].kind, ScopeKind::Tenant as i32);
    assert!(fwd[0].path_params.is_empty());
    assert_eq!(r.storage.asks(), 0);
    assert!(r.sink.taken().is_empty());

    let r = run(&caller, &get_path(&ntext(NS_A1)), vec![]);
    assert_eq!(body_json(&r.result), view(NS_A1, TENANT_A));
    let fwd = r.storage.forwarded();
    assert_eq!(fwd[0].operation, "metadata.namespaces.get");
    assert_eq!(fwd[0].target_chain.len(), 2);
    assert_eq!(fwd[0].target_chain[0].id, TENANT_A.to_vec());
    assert_eq!(r.storage.asks(), 0);
    assert!(r.sink.taken().is_empty());

    let foreign = run(&caller, &get_path(&ntext(NS_B)), vec![]);
    let missing = run(&caller, &get_path(&ntext(NS_UNKNOWN)), vec![]);
    let Ok(Routed::Problem(404, body)) = &foreign.result else {
        panic!("{:?}", foreign.result)
    };
    assert_eq!(*body, plain(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(
        foreign.result, missing.result,
        "another tenant's is a missing one"
    );
    for r in [&foreign, &missing] {
        assert_eq!(r.storage.asks(), 0);
        assert!(r.sink.taken().is_empty());
    }

    let r = run(&caller, &list_path(&ttext(TENANT_B)), vec![]);
    assert_eq!(r.result, Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)));
    assert!(r.cp023.seen.lock().unwrap().is_empty());
    assert!(r.storage.forwarded().is_empty());
    assert_eq!(r.storage.asks(), 0);
    assert!(r.sink.taken().is_empty());
}

/// DENY (condition 10): the routes take no query; a system caller's query is `MGT_FIELD_INVALID` before storage is
/// asked, nothing sent and nothing recorded (no decision was made).
#[test]
fn s419_t1f_a_query_is_refused_before_the_decision() {
    for path in [list_path(&ttext(TENANT_A)), get_path(&ntext(NS_A1))] {
        let r = run_with(
            &system_session(),
            "GET",
            &path,
            Some("limit=5"),
            vec![allow(SUPER_ADMIN)],
            Answer::Rows,
            Sink::default(),
            never,
        );
        assert!(matches!(r.result, Err(Refused::Field(_))), "{:?}", r.result);
        assert_eq!(r.storage.asks(), 0);
        assert!(r.cp023.seen.lock().unwrap().is_empty());
        assert!(r.sink.taken().is_empty());
    }
}
