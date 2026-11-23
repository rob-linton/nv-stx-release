//! S5.8 slice 1 part H at the agent's dispatch core: the `[System(cluster)]` chain of the two ingress-group rows
//! (nv-stx3's SEAM-17 rulings, nv-stx7's SEAM-14 part I ruling and addition (b)). Each DENY sends nothing to CP-023;
//! the ones refused before authorization ask storage nothing either. The ALLOW carries the System chain, field 6 and
//! field 7 to CP-023, and the evaluate carried neither.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_auth::authz_evaluate::{
    AnyRequest, SystemAnswer, SystemEvaluateRequest, Unavailable, decode_any_request,
    encode_system_result,
};
use nv_stx_auth::catalogue::{ACTION_SYSTEM_INGRESS_GROUPS_READ, ACTION_TENANT_LIMITS_UPDATE};
use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{Assurance, Restriction};
use nv_stx_errors::{ErrorCode, auz, err, md, mgt};
use nv_stx_extension_api::provider_channel::host::{DispatchIds, NestedAnswer, NestedRequest};
use nv_stx_mgmt_api::dispatch::{
    self, DispatchRequest, DispatchResponse, PathParam, ScopeKind, decode_request,
};
use nv_stx_mgmt_api::scc::{HandlerRole, ProviderOrigin};
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, NodeId, PrincipalId, RequestId, TenantId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use prost::Message as _;

use super::super::super::cluster_session::{SccFailure, StorageScc};
use super::super::{ClusterDispatch, Refused, RouteFailure, RouteHandler, RouteInput, Routed};
use super::{OP_FRONTEND_CONFIG, OP_GET, PARAM_INGRESS_GROUP_ID, QUERY_FRONTEND};

const CLUSTER: [u8; 16] = [0x0C; 16];
const PRINCIPAL: [u8; 16] = [0x5A; 16];
const SESSION: [u8; 16] = [0x51; 16];
const DIGEST: [u8; 32] = [0xD7; 32];
const IG: &str = "ig_01h00000000000000000000035";
/// The principal state generation the session was verified at.
const PSG: u64 = 3;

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

fn rid() -> RequestId {
    RequestId::from_bytes([0x41; 16]).unwrap()
}

fn get_path() -> String {
    format!("/v1/system/ingress-groups/{IG}")
}

fn fc_path() -> String {
    format!("/v1/system/ingress-groups/{IG}/frontend-config")
}

fn input<'a>(
    path: &'a str,
    params: &'a [(&'static str, &'a str)],
    query: Option<&'a str>,
) -> RouteInput<'a> {
    let (row, _) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    RouteInput {
        row,
        path,
        params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query,
    }
}

/// CP-023's stand-in: records each request, relays one nested `metadata.ingress_group.get` built from it as CP-023
/// builds it (fields 4, 9 and 14 and the request ID copied, field 3 unset), then answers the group's 200.
#[derive(Default)]
struct Cp023 {
    seen: Mutex<Vec<DispatchRequest>>,
    relayed: Mutex<Vec<NestedAnswer>>,
}

fn group_view() -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: br#"{"revision":"1"}"#.to_vec(),
        etag_revision: Some(1),
        audit_ref: Vec::new(),
    }
}

impl RouteHandler for Cp023 {
    fn dispatch(
        &self,
        _role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        let inner = DispatchRequest {
            request_id: request.request_id.clone(),
            operation: "metadata.ingress_group.get".into(),
            target_chain: request.target_chain.clone(),
            path_params: request.path_params.clone(),
            principal: request.principal.clone(),
            idempotency: request.idempotency.clone(),
            deadline_unix_ms: request.deadline_unix_ms,
            principal_state_generation: request.principal_state_generation,
            ..DispatchRequest::default()
        }
        .encode_to_vec();
        let ids = DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
            [0; 32],
        )
        .unwrap();
        let a = relay(
            &DIGEST,
            NestedRequest {
                family: 0,
                method: dispatch::METHOD_METADATA_DISPATCH,
                body: &inner,
                deadline: Duration::from_secs(5),
                ids,
            },
        );
        self.relayed.lock().unwrap().push(a);
        Ok(group_view())
    }
}

/// Storage's stand-in: answers its n-th System evaluate with `script[n]` (echoing the request), records each evaluate
/// dispatch with its decoded request, and records each relayed forward (answering the stored row).
struct Storage {
    script: Vec<SystemAnswer>,
    asked: Mutex<Vec<(DispatchRequest, SystemEvaluateRequest)>>,
    forwards: Mutex<Vec<(HandlerRole, Vec<u8>, ProviderOrigin)>>,
}

impl Storage {
    fn new(script: Vec<SystemAnswer>) -> Self {
        Self {
            script,
            asked: Mutex::new(Vec::new()),
            forwards: Mutex::new(Vec::new()),
        }
    }
    fn asks(&self) -> usize {
        self.asked.lock().unwrap().len()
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
            panic!("a System row asks over the System target only")
        };
        let mut asked = self.asked.lock().unwrap();
        let answer = self.script[asked.len()];
        asked.push((request.clone(), rq.clone()));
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
        _id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        self.forwards
            .lock()
            .unwrap()
            .push((handler, encoded.to_vec(), origin));
        Ok(DispatchResponse {
            status: 200,
            body: vec![0x08, 0x01],
            etag_revision: Some(1),
            audit_ref: Vec::new(),
        })
    }
}

fn allow() -> SystemAnswer {
    SystemAnswer::Allow {
        snapshot_ts: 7,
        facts_digest: [0xFD; 32],
        binding: Some([0xB1; 16]),
    }
}

/// One run of `input` for `session` against storage answering `script`; `reresolve` after a `STALE`.
fn run(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
    script: Vec<SystemAnswer>,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
) -> (Result<Routed, Refused>, Arc<Cp023>, Arc<Storage>) {
    let h = Arc::new(Cp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, reresolve, input, &rid()), h, s)
}

fn never() -> Result<VerifiedClusterSession, ErrorCode> {
    panic!("no STALE was answered: nothing re-resolves")
}

/// The problem document the session layer renders for a refused code (its `Refusal::problem`), for request `rid`.
fn rendered(code: ErrorCode) -> (u16, Vec<u8>) {
    crate::mgmt::local::problem_body(code, None, None, &rid().to_text(), None).unwrap()
}

/// The agent's names are CP-023's and the registry's: the same operations, parameter and query names.
#[test]
fn s58_h_the_system_rows_names_are_cp023s_and_the_registrys() {
    use nv_stx_cp_023_admin::ingress_groups as cp023;
    assert_eq!(OP_GET, cp023::OP_GET);
    assert_eq!(OP_FRONTEND_CONFIG, cp023::OP_FRONTEND_CONFIG);
    assert_eq!(PARAM_INGRESS_GROUP_ID, cp023::PARAM_INGRESS_GROUP_ID);
    assert_eq!(QUERY_FRONTEND, cp023::QUERY_FRONTEND);
    let (gpath, fpath) = (get_path(), fc_path());
    let (g, gp) = nv_stx_mgmt_api::route::resolve("GET", &gpath).unwrap();
    let (f, fp) = nv_stx_mgmt_api::route::resolve("GET", &fpath).unwrap();
    assert_eq!((g.operation.0, f.operation.0), (OP_GET, OP_FRONTEND_CONFIG));
    assert_eq!(gp, vec![(PARAM_INGRESS_GROUP_ID, IG)]);
    assert_eq!(fp, vec![(PARAM_INGRESS_GROUP_ID, IG)]);
    assert!(super::is_system_row(g) && super::is_system_row(f));
    let tenant_row =
        nv_stx_mgmt_api::route::resolve("GET", "/v1/tenants/tn_01h00000000000000000000035/limits")
            .unwrap()
            .0;
    assert!(!super::is_system_row(tenant_row));
}

/// ALLOW: a bound system principal (storage's System ALLOW) gets CP-023's 200 and its ETag revision. The dispatch
/// carries the chain `[System(cluster)]` (kind 4, the session's cluster), field 6 exactly `ingress_group_id`, field 7
/// exactly `frontend`, field 3 the cluster authority, field 4 the principal, field 14 the session's generation, no
/// field 9, no body; the nested read is relayed under the inner-hop check. The evaluate asked
/// `mgmt:system.ingress_groups.read` over `[System(cluster)]` for the session's principal and generation, and its
/// dispatch carried no path parameter and no query.
#[test]
fn s58_h_allow_a_bound_system_principal_dispatches_the_system_chain_with_fields_6_and_7() {
    let path = fc_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let i = input(&path, &params, Some("frontend=fe-public"));
    let (r, h, s) = run(&system_session(), &i, vec![allow()], never);
    assert_eq!(
        r.unwrap(),
        Routed::Ok(200, br#"{"revision":"1"}"#.to_vec(), Some(1))
    );
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, OP_FRONTEND_CONFIG);
    assert_eq!(o.target_chain.len(), 1);
    assert_eq!(o.target_chain[0].kind, ScopeKind::System as i32);
    assert_eq!(o.target_chain[0].kind, 4);
    assert_eq!(o.target_chain[0].id, CLUSTER.to_vec());
    assert_eq!(
        o.path_params,
        vec![PathParam {
            name: "ingress_group_id".into(),
            value: IG.into()
        }]
    );
    assert_eq!(
        o.query,
        vec![PathParam {
            name: "frontend".into(),
            value: "fe-public".into()
        }]
    );
    let a = o.authority.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(
        a,
        nv_stx_types::principal::AuthorityScope::Cluster(ClusterId::from_bytes(CLUSTER).unwrap())
    );
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.principal, PrincipalId::from_bytes(PRINCIPAL).unwrap());
    assert_eq!(p.home, PrincipalHome::System);
    assert_eq!(p.authority, a);
    assert_eq!(o.principal_state_generation, PSG);
    assert!(o.idempotency.is_none() && o.if_match.is_none() && o.body.is_empty());
    assert!(dispatch::check_request(o).is_ok());
    // the dispatch's bytes decode to the same request (the wire carries fields 6 and 7)
    assert_eq!(&decode_request(&o.encode_to_vec()).unwrap(), o);
    // the nested read was relayed to storage's Metadata role under CP-023's origin
    let f = s.forwards.lock().unwrap();
    let [(role, _, origin)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    assert_eq!(*role, HandlerRole::Metadata);
    assert_eq!(origin.provider, "cp-023");
    assert!(matches!(
        h.relayed.lock().unwrap()[0],
        NestedAnswer::Respond(Ok(_))
    ));
    // the evaluate
    let asked = s.asked.lock().unwrap();
    let [(ed, rq)] = asked.as_slice() else {
        panic!("{}", asked.len())
    };
    assert!(
        ed.path_params.is_empty() && ed.query.is_empty(),
        "the evaluate carries neither field 6 nor field 7"
    );
    assert!(ed.target_chain.is_empty() && ed.principal.is_none());
    assert_eq!(rq.action.as_str(), ACTION_SYSTEM_INGRESS_GROUPS_READ);
    assert_eq!(rq.action.as_str(), "mgmt:system.ingress_groups.read");
    assert_eq!(rq.cluster, ClusterId::from_bytes(CLUSTER).unwrap());
    assert_eq!(rq.principal, PrincipalId::from_bytes(PRINCIPAL).unwrap());
    assert_eq!(rq.principal_state_generation.get(), PSG);
}

/// ALLOW: the group's GET with no query dispatches the System chain with field 6 and an empty field 7.
#[test]
fn s58_h_allow_the_groups_get_dispatches_with_no_query() {
    let path = get_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    for q in [None, Some("")] {
        let i = input(&path, &params, q);
        let (r, h, _) = run(&system_session(), &i, vec![allow()], never);
        assert!(matches!(r, Ok(Routed::Ok(200, _, Some(1)))), "{q:?}");
        let seen = h.seen.lock().unwrap();
        assert_eq!(seen[0].operation, OP_GET);
        assert_eq!(seen[0].path_params.len(), 1);
        assert!(seen[0].query.is_empty());
    }
}

/// DENY: a tenant-home principal on either System row is `AUZ_DENIED`, with nothing sent to storage or CP-023.
#[test]
fn s58_h_deny_a_tenant_principal_with_nothing_sent() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let (gp, fp) = (get_path(), fc_path());
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    for i in [
        input(&gp, &params, None),
        input(&fp, &params, Some("frontend=fe-public")),
    ] {
        let (r, h, s) = run(&tenant, &i, vec![allow()], never);
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
        assert_eq!(s.asks(), 0, "storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty(), "CP-023 sent nothing");
    }
}

/// DENY: an unbound system principal (storage's `CONCEALED`) is 403 `AUZ_DENIED`, nothing dispatched to CP-023. The
/// CONCEALED 403 is the tenant-principal DENIED 403 byte for byte: the same refusal, the same rendered status and
/// problem body (nv-stx7's addition (b)).
#[test]
fn s58_h_deny_an_unbound_system_principal_is_the_denied_403_byte_for_byte() {
    let path = fc_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let i = input(&path, &params, Some("frontend=fe-public"));
    let (concealed, h, s) = run(&system_session(), &i, vec![SystemAnswer::Concealed], never);
    let concealed = concealed.unwrap_err();
    assert_eq!(concealed, Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty(), "nothing dispatched");
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let (denied, _, _) = run(&tenant, &i, vec![allow()], never);
    let denied = denied.unwrap_err();
    assert_eq!(concealed, denied, "one refusal for both causes");
    let (Refused::Code(c), Refused::Code(d)) = (&concealed, &denied) else {
        panic!("{concealed:?} {denied:?}")
    };
    let (cs, cb) = rendered(*c);
    let (ds, db) = rendered(*d);
    assert_eq!(cs, 403);
    assert_eq!(ds, 403);
    assert_eq!(
        cb, db,
        "the CONCEALED 403 body is the DENIED 403 body, byte for byte"
    );
}

/// DENY: a session of another audience than the cluster's (a node-authority session) is misdirected, 421
/// `MGT_AUTHORITY_MISMATCH`, with nothing sent.
#[test]
fn s58_h_deny_a_node_session_is_misdirected_421() {
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0D; 16]).unwrap());
    let path = get_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let (r, h, s) = run(&node, &input(&path, &params, None), vec![allow()], never);
    let r = r.unwrap_err();
    assert_eq!(r, Refused::Code(mgt::MGT_AUTHORITY_MISMATCH));
    assert_eq!(rendered(mgt::MGT_AUTHORITY_MISMATCH).0, 421);
    assert_eq!(s.asks(), 0);
    assert!(h.seen.lock().unwrap().is_empty());
}

/// DENY: an `ingress_group_id` that does not parse as an `ig_` ID, or does not round-trip to the text sent, is the
/// concealed not-found with nothing sent.
#[test]
fn s58_h_deny_a_bad_ingress_group_id_is_the_concealed_404() {
    let path = get_path();
    for bad in [
        "ig_",
        "nope",
        "ns_01h00000000000000000000035",
        "IG_01H00000000000000000000035",
        "ig_01H00000000000000000000035",
        "ig_01h0000000000000000000003",
        "ig_01h000000000000000000000355",
        "ig_01h0000000000000000000003u",
    ] {
        let params = [(PARAM_INGRESS_GROUP_ID, bad)];
        let (r, h, s) = run(
            &system_session(),
            &input(&path, &params, None),
            vec![allow()],
            never,
        );
        assert_eq!(
            r.unwrap_err(),
            Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
            "{bad}"
        );
        assert_eq!(s.asks(), 0, "{bad}");
        assert!(h.seen.lock().unwrap().is_empty(), "{bad}");
    }
    assert_eq!(rendered(err::ERR_CONCEALED_NOT_FOUND).0, 404);
}

/// DENY: a System row matched with any other path parameter (another name, or one more) is 501
/// `ERR_FEATURE_PLANNED`, with nothing sent.
#[test]
fn s58_h_deny_another_path_param_is_planned_501() {
    let path = get_path();
    let cases: [&[(&'static str, &str)]; 3] = [
        &[("namespace_id", "ns_01h00000000000000000000035")],
        &[(PARAM_INGRESS_GROUP_ID, IG), ("member_id", "x")],
        &[],
    ];
    for params in cases {
        let (r, h, s) = run(
            &system_session(),
            &input(&path, params, None),
            vec![allow()],
            never,
        );
        assert_eq!(
            r.unwrap_err(),
            Refused::Code(err::ERR_FEATURE_PLANNED),
            "{params:?}"
        );
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// DENY: a query that breaks the row's query schema is `MGT_FIELD_INVALID` naming `query` (never the value), with
/// nothing sent: no `frontend`, an empty, upper-case, too long or percent-encoded one, two of them, another
/// parameter beside it, a segment without `=`, and any query on the group's GET.
#[test]
fn s58_h_deny_an_invalid_frontend_query_is_field_invalid_with_nothing_sent() {
    let fp = fc_path();
    let gp = get_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let long = format!("frontend=a{}", "b".repeat(32));
    let mut cases: Vec<(String, Option<String>)> = [
        None,
        Some(""),
        Some("frontend="),
        Some("frontend=FE"),
        Some("frontend=1fe"),
        Some("frontend=fe%2Dx"),
        Some("frontend=fe&frontend=fe"),
        Some("frontend=fe&x=1"),
        Some("frontend"),
        Some("front=fe"),
    ]
    .into_iter()
    .map(|q| (fp.clone(), q.map(str::to_owned)))
    .collect();
    cases.push((fp.clone(), Some(long)));
    cases.push((gp.clone(), Some("frontend=fe".into())));
    cases.push((gp.clone(), Some("x".into())));
    for (path, q) in &cases {
        let (r, h, s) = run(
            &system_session(),
            &input(path, &params, q.as_deref()),
            vec![allow()],
            never,
        );
        assert_eq!(
            r.unwrap_err(),
            Refused::Field(dispatch::ParamsField::Query.path()),
            "{path} {q:?}"
        );
        assert_eq!(s.asks(), 0, "{q:?}");
        assert!(h.seen.lock().unwrap().is_empty(), "{q:?}");
    }
    assert_eq!(dispatch::ParamsField::Query.path(), "query");
    // never more than the field's bound is collected
    let many = ["a=1"; 64].join("&");
    let (r, _, _) = run(
        &system_session(),
        &input(&fp, &params, Some(&many)),
        vec![allow()],
        never,
    );
    assert_eq!(r.unwrap_err(), Refused::Field("query"));
}

/// STALE: one re-resolve and one more ask; the ALLOW's field 14 is the re-resolved generation. A second STALE is 409
/// `AUZ_POLICY_CHANGED` after exactly two asks (nv-stx7's owner ruling of 18 November 2026; it was the 401
/// `AUZ_TOKEN_INVALID` before); a re-resolve that refuses is the 401 of its code; a re-resolved session
/// of another caller is `AUZ_DENIED`. Nothing reaches CP-023 unless allowed.
#[test]
fn s58_h_stale_re_resolves_once_and_asks_once_more() {
    let path = get_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let i = input(&path, &params, None);
    let moved = || {
        let mut s = system_session();
        s.principal_state_generation = PrincipalStateGeneration::new(PSG + 1).unwrap();
        Ok(s)
    };
    let (r, h, s) = run(
        &system_session(),
        &i,
        vec![SystemAnswer::Stale, allow()],
        moved,
    );
    assert!(r.is_ok());
    assert_eq!(s.asks(), 2);
    assert_eq!(
        h.seen.lock().unwrap()[0].principal_state_generation,
        PSG + 1
    );
    let asked = s.asked.lock().unwrap();
    assert_ne!(
        asked[0].0.request_id, asked[1].0.request_id,
        "each attempt has its own ID"
    );
    assert_eq!(asked[1].1.principal_state_generation.get(), PSG + 1);
    drop(asked);
    let (r, h, s) = run(
        &system_session(),
        &i,
        vec![SystemAnswer::Stale, SystemAnswer::Stale],
        moved,
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_POLICY_CHANGED));
    assert_eq!(s.asks(), 2);
    assert!(h.seen.lock().unwrap().is_empty());
    let (r, h, s) = run(&system_session(), &i, vec![SystemAnswer::Stale], || {
        Err(auz::AUZ_SESSION_REVOKED)
    });
    assert_eq!(
        r.unwrap_err(),
        Refused::Unauthenticated(auz::AUZ_SESSION_REVOKED)
    );
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty());
    let (r, h, _) = run(&system_session(), &i, vec![SystemAnswer::Stale], || {
        let mut t = system_session();
        t.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
        Ok(t)
    });
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert!(h.seen.lock().unwrap().is_empty());
}

/// UNAVAILABLE: quorum loss keeps `MD_QUORUM_UNAVAILABLE`, anything else is `AUZ_DEPENDENCY_UNAVAILABLE` (both 503);
/// nothing reaches CP-023.
#[test]
fn s58_h_unavailable_is_its_503_and_nothing_is_dispatched() {
    let path = get_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let i = input(&path, &params, None);
    for (u, code) in [
        (Unavailable::Quorum, md::MD_QUORUM_UNAVAILABLE),
        (Unavailable::Dependency, auz::AUZ_DEPENDENCY_UNAVAILABLE),
    ] {
        let (r, h, _) = run(
            &system_session(),
            &i,
            vec![SystemAnswer::Unavailable(u)],
            never,
        );
        assert_eq!(r.unwrap_err(), Refused::Code(code));
        assert_eq!(rendered(code).0, 503);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// PRESERVE: a tenant row still refuses a system principal before anything is sent (unchanged by part H), and a
/// System row is never routed through the tenant path.
#[test]
fn s58_h_tenant_rows_keep_their_system_principal_deny() {
    let path = "/v1/tenants/tn_01h00000000000000000000035/limits";
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(None),
        body: b"",
        query: None,
    };
    let (r, h, s) = run(&system_session(), &i, vec![allow()], never);
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 0);
    assert!(h.seen.lock().unwrap().is_empty());
}

// ---- S4.2-B: the tenant limits change, a system principal's tenant row ----

const TENANT: [u8; 16] = [0x61; 16];
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRV";
const LIMITS_BODY: &[u8] = br#"{"set":[],"unset":["logical_total_bytes"]}"#;
/// CP-019's 200 at generation 3, its T2 `AuditRef` (any non-empty bytes here: CP-023 checks the reference itself).
const T2_REF: &[u8] = &[0x0a, 0x01, 0x02];

fn tenant_path(tenant: [u8; 16]) -> String {
    format!(
        "/v1/tenants/{}/limits",
        TenantId::from_bytes(tenant).unwrap()
    )
}

/// CP-023's stand-in for the tenant limits change: records each dispatch, relays one nested
/// `metadata.tenant_limits.update` carrying the open dispatch's fields 4, 9 and 14 and its request ID (as CP-023 builds
/// it), then answers CP-019's 200 with a T2 reference.
#[derive(Default)]
struct TenantCp023 {
    seen: Mutex<Vec<DispatchRequest>>,
    relayed: Mutex<Vec<NestedAnswer>>,
}

impl RouteHandler for TenantCp023 {
    fn dispatch(
        &self,
        _role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        let inner = DispatchRequest {
            request_id: request.request_id.clone(),
            operation: "metadata.tenant_limits.update".into(),
            target_chain: request.target_chain.clone(),
            principal: request.principal.clone(),
            idempotency: request.idempotency.clone(),
            if_match: request.if_match.map(|r| r.saturating_sub(1)),
            body: request.body.clone(),
            deadline_unix_ms: request.deadline_unix_ms,
            principal_state_generation: request.principal_state_generation,
            ..DispatchRequest::default()
        }
        .encode_to_vec();
        let ids = DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
            [0; 32],
        )
        .unwrap();
        let a = relay(
            &DIGEST,
            NestedRequest {
                family: 0,
                method: dispatch::METHOD_METADATA_DISPATCH,
                body: &inner,
                deadline: Duration::from_secs(5),
                ids,
            },
        );
        self.relayed.lock().unwrap().push(a);
        Ok(DispatchResponse {
            status: 200,
            body: br#"{"etag":"\"r4\""}"#.to_vec(),
            etag_revision: Some(4),
            audit_ref: T2_REF.to_vec(),
        })
    }
}

/// One `method` on `path` with `if_match` and `key` for `session` against storage answering `script`.
fn tenant_run(
    session: &VerifiedClusterSession,
    method: &str,
    path: &str,
    if_match: Option<&str>,
    key: Option<&str>,
    script: Vec<SystemAnswer>,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
) -> (Result<Routed, Refused>, Arc<TenantCp023>, Arc<Storage>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(if_match),
        idempotency_key: Ok(key),
        body: LIMITS_BODY,
        query: None,
    };
    let h = Arc::new(TenantCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, reresolve, &i, &rid()), h, s)
}

/// Field 9's binding digest for `actor_scope` (SEAM-20 §3.16), as the agent computes it for `path` and `"r4"`.
fn binding_digest(path: &str, actor_scope: nv_stx_errors::idempotency::ActorScope) -> Vec<u8> {
    let input = nv_stx_errors::idempotency::BindingTuple {
        authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
        authority_id: CLUSTER,
        actor_scope,
        actor: PRINCIPAL,
        operation_id: super::OP_TENANT_LIMITS_UPDATE,
        target: path,
        if_match: Some(b"\"r4\"".as_slice()),
        schema_digest: None,
        body_digest: crate::mgmt::idempotency::body_digest(LIMITS_BODY),
    }
    .digest_input()
    .unwrap();
    nv_stx_package::sha256(&input).to_vec()
}

/// The agent's name is CP-023's and the registry's; the row is a tenant row, not a System row.
#[test]
fn s42b_the_tenant_limits_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_TENANT_LIMITS_UPDATE,
        nv_stx_cp_023_admin::limits::OP_TENANT_UPDATE
    );
    let path = tenant_path(TENANT);
    let (row, params) = nv_stx_mgmt_api::route::resolve("PATCH", &path).unwrap();
    assert!(super::is_system_tenant_row(row) && !super::is_system_row(row));
    assert_eq!(params.len(), 1);
    let (get, _) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    assert!(!super::is_system_tenant_row(get));
}

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator (storage's System ALLOW for `mgmt:tenants.limits.update`) changes the
/// path's tenant's limits: the chain `[Tenant(path)]`, If-Match "r4" as 4, field 4 the system-home principal, field 9
/// bound to the SYSTEM actor scope (never a tenant's), field 14 the session's generation, the body as sent; the nested
/// change is relayed and the 200 with its audit reference passes with its revision. The evaluate asked exactly that
/// action over `[System(cluster)]`.
#[test]
fn s42b_allow_a_super_administrator_changes_the_paths_tenants_limits() {
    let path = tenant_path(TENANT);
    let (r, h, s) = tenant_run(
        &system_session(),
        "PATCH",
        &path,
        Some("\"r4\""),
        Some(KEY),
        vec![allow()],
        never,
    );
    assert_eq!(
        r.unwrap(),
        Routed::Ok(200, br#"{"etag":"\"r4\""}"#.to_vec(), Some(4))
    );
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_TENANT_LIMITS_UPDATE);
    assert_eq!(o.target_chain.len(), 1);
    assert_eq!(
        (o.target_chain[0].kind, o.target_chain[0].id.as_slice()),
        (ScopeKind::Tenant as i32, TENANT.as_slice())
    );
    assert_eq!(o.if_match, Some(4));
    assert_eq!(o.body, LIMITS_BODY);
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(
        (p.principal, p.home),
        (
            PrincipalId::from_bytes(PRINCIPAL).unwrap(),
            PrincipalHome::System
        )
    );
    assert_eq!(o.principal_state_generation, PSG);
    let b = o.idempotency.as_ref().unwrap();
    assert_eq!(
        b.binding_digest,
        binding_digest(&path, nv_stx_errors::idempotency::ActorScope::System)
    );
    assert_ne!(
        b.binding_digest,
        binding_digest(
            &path,
            nv_stx_errors::idempotency::ActorScope::Tenant(TENANT)
        )
    );
    // field 9.3, the T2 event's field 15 (nv-stx3's ruling H): SHA-256 over (actor, key), never the key itself
    let mut actor_key = PRINCIPAL.to_vec();
    actor_key.extend_from_slice(KEY.as_bytes());
    assert_eq!(
        b.actor_key_digest,
        nv_stx_package::sha256(&actor_key).to_vec()
    );
    assert_eq!(b.actor_key_digest.len(), 32);
    assert!(
        !b.actor_key_digest
            .windows(KEY.len())
            .any(|w| w == KEY.as_bytes())
    );
    assert!(dispatch::check_request(o).is_ok());
    assert_eq!(
        s.forwards.lock().unwrap().len(),
        1,
        "the nested change is relayed"
    );
    assert!(matches!(
        h.relayed.lock().unwrap()[0],
        NestedAnswer::Respond(Ok(_))
    ));
    let asked = s.asked.lock().unwrap();
    let [(_, rq)] = asked.as_slice() else {
        panic!("{}", asked.len())
    };
    assert_eq!(rq.action.as_str(), "mgmt:tenants.limits.update");
    assert_eq!(rq.action.as_str(), ACTION_TENANT_LIMITS_UPDATE);
    assert_eq!(rq.cluster, ClusterId::from_bytes(CLUSTER).unwrap());
    assert_eq!(rq.principal, PrincipalId::from_bytes(PRINCIPAL).unwrap());
    assert_eq!(rq.principal_state_generation.get(), PSG);
}

/// ALLOW after a `STALE`: the re-resolved session's generation is field 14.
#[test]
fn s42b_allow_after_a_stale_carries_the_re_resolved_generation() {
    let path = tenant_path(TENANT);
    let again = || {
        let mut s = system_session();
        s.principal_state_generation = PrincipalStateGeneration::new(PSG + 1).unwrap();
        Ok(s)
    };
    let (r, h, s) = tenant_run(
        &system_session(),
        "PATCH",
        &path,
        Some("\"r4\""),
        Some(KEY),
        vec![SystemAnswer::Stale, allow()],
        again,
    );
    assert!(matches!(r, Ok(Routed::Ok(200, _, Some(4)))));
    assert_eq!(s.asks(), 2);
    assert_eq!(
        h.seen.lock().unwrap()[0].principal_state_generation,
        PSG + 1
    );
}

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY, nothing dispatched to CP-023: a tenant-home principal (the tenant's root
/// included) before storage is asked; a system principal storage CONCEALs (no super-admin binding), the same 403; one
/// whose evaluate is unavailable; one twice STALE; an unparseable tenant, no If-Match and no key before storage is asked.
#[test]
fn s42b_deny_a_tenant_principal_an_unbound_system_principal_and_a_malformed_change() {
    let path = tenant_path(TENANT);
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap());
    let (r, h, s) = tenant_run(
        &tenant,
        "PATCH",
        &path,
        Some("\"r4\""),
        Some(KEY),
        vec![allow()],
        never,
    );
    let denied = r.unwrap_err();
    assert_eq!(denied, Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 0, "storage asked nothing");
    assert!(h.seen.lock().unwrap().is_empty());
    // CONCEALED: the same refusal as the tenant principal's
    let (r, h, s) = tenant_run(
        &system_session(),
        "PATCH",
        &path,
        Some("\"r4\""),
        Some(KEY),
        vec![SystemAnswer::Concealed],
        never,
    );
    assert_eq!(r.unwrap_err(), denied);
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty());
    // UNAVAILABLE: the 503 of its code; quorum loss keeps its own
    for (u, code) in [
        (Unavailable::Dependency, auz::AUZ_DEPENDENCY_UNAVAILABLE),
        (Unavailable::Quorum, md::MD_QUORUM_UNAVAILABLE),
    ] {
        let (r, h, _) = tenant_run(
            &system_session(),
            "PATCH",
            &path,
            Some("\"r4\""),
            Some(KEY),
            vec![SystemAnswer::Unavailable(u)],
            never,
        );
        assert_eq!(r.unwrap_err(), Refused::Code(code));
        assert!(h.seen.lock().unwrap().is_empty());
    }
    // STALE twice: the principal moved under the change, 409 AUZ_POLICY_CHANGED (nv-stx7's ruling F), never the 401
    let (r, h, _) = tenant_run(
        &system_session(),
        "PATCH",
        &path,
        Some("\"r4\""),
        Some(KEY),
        vec![SystemAnswer::Stale, SystemAnswer::Stale],
        || Ok(system_session()),
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_POLICY_CHANGED));
    assert!(h.seen.lock().unwrap().is_empty());
    // the change's own refusals come before storage is asked
    type Case<'a> = (&'a str, Option<&'a str>, Option<&'a str>, Refused);
    let cases: [Case<'_>; 3] = [
        (
            "/v1/tenants/tn_not-a-tenant/limits",
            Some("\"r4\""),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
        (
            path.as_str(),
            None,
            Some(KEY),
            Refused::Code(err::ERR_PRECONDITION_REQUIRED),
        ),
        (
            path.as_str(),
            Some("\"r4\""),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
    ];
    for (p, if_match, key, want) in cases {
        let (r, h, s) = tenant_run(
            &system_session(),
            "PATCH",
            p,
            if_match,
            key,
            vec![allow()],
            never,
        );
        assert_eq!(r.unwrap_err(), want, "{p} {if_match:?} {key:?}");
        assert_eq!(s.asks(), 0, "{p}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// PRESERVE: the system principal's exception is this one row: on the tenant's GET, and on a namespace's change, a
/// system principal is still `AUZ_DENIED` with storage asked nothing and nothing dispatched.
#[test]
fn s42b_deny_a_system_principal_on_every_other_tenant_or_namespace_row() {
    let path = tenant_path(TENANT);
    let ns = "/v1/namespaces/ns_01h00000000000000000000035/limits";
    for (method, p) in [("GET", path.as_str()), ("PATCH", ns)] {
        let (r, h, s) = tenant_run(
            &system_session(),
            method,
            p,
            Some("\"r4\""),
            Some(KEY),
            vec![allow()],
            never,
        );
        assert_eq!(
            r.unwrap_err(),
            Refused::Code(auz::AUZ_DENIED),
            "{method} {p}"
        );
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1: the tenant get's path for `tenant` and the list's (`None`).
fn tenants_path(tenant: Option<&str>) -> String {
    tenant.map_or_else(|| "/v1/tenants".to_owned(), |t| format!("/v1/tenants/{t}"))
}

// (S4.19 T1 slice 5) An authorized system principal's tenant get and list are served since SEAM-14 §3.22 (no longer
// `ERR_FEATURE_PLANNED`): `cluster_dispatch_system_tenants_tests` proves them through the real CP-023 route.

/// S4.19 task 1, DENY (nv-stx7's condition 5): a system principal WITHOUT the action (storage answers `CONCEALED`: no
/// Active `system.super-admin` or `system.read-only` binding, S4.19 T1 slice 5) gets the system deny, the `AUZ_DENIED`
/// 403 problem byte for byte, on both routes; never a 404. Nothing is sent to CP-023.
#[test]
fn s419_t1_an_unauthorized_system_principal_gets_the_system_deny() {
    let real = TenantId::from_bytes([0x61; 16]).unwrap().to_text();
    for tenant in [Some(real.as_str()), None] {
        let path = tenants_path(tenant);
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&system_session(), &i, vec![SystemAnswer::Concealed], never);
        let refused = r.unwrap_err();
        assert_eq!(refused, Refused::Code(auz::AUZ_DENIED), "{path}");
        let shown = rendered(auz::AUZ_DENIED);
        assert_eq!(shown.0, 403);
        assert_ne!(shown, rendered(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(s.asks(), 1);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1, ALLOW (tenancy): a tenant caller's list asks storage no System evaluate and dispatches to CP-023 the
/// list of exactly `[its own home tenant]`, the one tenant it is admitted to, with no path parameter, no key and no
/// If-Match; CP-023's answer comes back.
#[test]
fn s419_t1_a_tenant_callers_list_is_its_own_home_tenant_only() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let path = tenants_path(None);
    let i = input(&path, &[], None);
    let (r, h, s) = run(&tenant, &i, vec![], never);
    assert!(matches!(r.unwrap(), Routed::Ok(200, _, _)));
    assert_eq!(s.asks(), 0, "no System evaluate for a tenant caller");
    let seen = h.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, "tenants.list");
    assert_eq!(seen[0].target_chain.len(), 1);
    assert_eq!(seen[0].target_chain[0].kind, ScopeKind::Tenant as i32);
    assert_eq!(seen[0].target_chain[0].id, [0x61; 16].to_vec());
    assert!(seen[0].path_params.is_empty() && seen[0].idempotency.is_none());
    assert!(seen[0].if_match.is_none());
}

/// S4.19 task 1 slice 2: the bucket get's path for `ns` and `bucket`, and the list's (`None`).
fn buckets_path(ns: &str, bucket: Option<&str>) -> String {
    bucket.map_or_else(
        || format!("/v1/namespaces/{ns}/buckets"),
        |b| format!("/v1/namespaces/{ns}/buckets/{b}"),
    )
}

/// S4.19 task 1 slice 2, DENY (SEAM-14 owner nv-stx7's condition 5 one level down): a system principal that HOLDS the
/// action (storage's System evaluate answers `ALLOW`, stubbed here: no System role holds it today) gets
/// `ERR_FEATURE_PLANNED` (501) on the bucket get and list, after exactly one evaluate for the row's own action, and
/// never the concealed not-found: for a namespace that names none and for malformed namespace and bucket IDs alike, the
/// path's IDs are never read. Nothing is sent to CP-023.
#[test]
fn s419_t1b_an_authorized_system_principal_gets_planned_never_a_404_on_bucket_reads() {
    let ns = nv_stx_types::id::NamespaceId::from_bytes([0x81; 16])
        .unwrap()
        .to_text();
    let unknown = nv_stx_types::id::NamespaceId::from_bytes([0x7E; 16])
        .unwrap()
        .to_text();
    let bk = nv_stx_types::id::BucketId::from_bytes([0x30; 16])
        .unwrap()
        .to_text();
    for (path, action) in [
        (buckets_path(&ns, Some(&bk)), "mgmt:namespaces.buckets.get"),
        (
            buckets_path(&unknown, Some(&bk)),
            "mgmt:namespaces.buckets.get",
        ),
        (
            buckets_path(&ns, Some("bk_zzzzzzzzzzzzzzzzzzzzzzzzzz")),
            "mgmt:namespaces.buckets.get",
        ),
        (buckets_path(&ns, None), "mgmt:namespaces.buckets.list"),
        (buckets_path(&unknown, None), "mgmt:namespaces.buckets.list"),
        (
            buckets_path("ns_zzzzzzzzzzzzzzzzzzzzzzzzzz", None),
            "mgmt:namespaces.buckets.list",
        ),
    ] {
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&system_session(), &i, vec![allow()], never);
        let refused = r.unwrap_err();
        assert_eq!(refused, Refused::Code(err::ERR_FEATURE_PLANNED), "{path}");
        assert_ne!(refused, Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(rendered(err::ERR_FEATURE_PLANNED).0, 501);
        assert_eq!(s.asks(), 1, "{path}");
        assert_eq!(s.asked.lock().unwrap()[0].1.action.as_str(), action);
        assert!(h.seen.lock().unwrap().is_empty(), "nothing sent to CP-023");
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1 slice 2, DENY (nv-stx7's condition 5): a system principal WITHOUT the action (storage answers
/// `CONCEALED`, as it does for every system principal today) gets the system deny, the `AUZ_DENIED` 403 problem byte for
/// byte, on the bucket get and list; never a 404. Nothing is sent to CP-023.
#[test]
fn s419_t1b_an_unauthorized_system_principal_gets_the_system_deny_on_bucket_reads() {
    let ns = nv_stx_types::id::NamespaceId::from_bytes([0x81; 16])
        .unwrap()
        .to_text();
    let bk = nv_stx_types::id::BucketId::from_bytes([0x30; 16])
        .unwrap()
        .to_text();
    for path in [buckets_path(&ns, Some(&bk)), buckets_path(&ns, None)] {
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&system_session(), &i, vec![SystemAnswer::Concealed], never);
        let refused = r.unwrap_err();
        assert_eq!(refused, Refused::Code(auz::AUZ_DENIED), "{path}");
        let shown = rendered(auz::AUZ_DENIED);
        assert_eq!(shown.0, 403);
        assert_ne!(shown, rendered(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(s.asks(), 1);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1 slice 2, ALLOW (tenancy): a tenant caller's bucket list asks storage no System evaluate and dispatches
/// to CP-023 the list of `[its own home tenant, the path's namespace]`; CP-023's answer comes back.
#[test]
fn s419_t1b_a_tenant_callers_bucket_list_is_dispatched_for_its_home_tenant() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let ns = nv_stx_types::id::NamespaceId::from_bytes([0x81; 16])
        .unwrap()
        .to_text();
    let path = buckets_path(&ns, None);
    let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    let i = input(&path, &params, None);
    let (r, h, s) = run(&tenant, &i, vec![], never);
    assert!(matches!(r.unwrap(), Routed::Ok(200, _, _)));
    assert_eq!(s.asks(), 0, "no System evaluate for a tenant caller");
    let seen = h.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, "namespaces.buckets.list");
    assert_eq!(seen[0].target_chain.len(), 2);
    assert_eq!(seen[0].target_chain[0].id, [0x61; 16].to_vec());
    assert_eq!(seen[0].target_chain[1].kind, ScopeKind::Namespace as i32);
    assert_eq!(seen[0].target_chain[1].id, [0x81; 16].to_vec());
    assert!(seen[0].path_params.is_empty() && seen[0].idempotency.is_none());
}

/// S4.19 task 1 slice 3: the user get's path for `tenant` and `user`, and the list's (`None`).
fn users_path(tenant: &str, user: Option<&str>) -> String {
    user.map_or_else(
        || format!("/v1/tenants/{tenant}/users"),
        |u| format!("/v1/tenants/{tenant}/users/{u}"),
    )
}

/// S4.19 task 1 slice 3, DENY (SEAM-14 owner nv-stx7's condition 5): a system principal that HOLDS the action (storage's
/// System evaluate answers `ALLOW`, stubbed here: no System role holds it today) gets `ERR_FEATURE_PLANNED` (501) on the
/// user get and list, after exactly one evaluate for the row's own action, and never the concealed not-found: for a
/// tenant that names none and for malformed tenant and principal IDs alike, the path's IDs are never read. Nothing is
/// sent to CP-023.
#[test]
fn s419_t1c_an_authorized_system_principal_gets_planned_never_a_404_on_user_reads() {
    let t = TenantId::from_bytes([0x61; 16]).unwrap().to_text();
    let unknown = TenantId::from_bytes([0x7E; 16]).unwrap().to_text();
    let u = nv_stx_types::id::PrincipalId::from_bytes([0x5C; 16])
        .unwrap()
        .to_text();
    for (path, action) in [
        (users_path(&t, Some(&u)), "mgmt:tenants.users.get"),
        (users_path(&unknown, Some(&u)), "mgmt:tenants.users.get"),
        (
            users_path(&t, Some("pr_zzzzzzzzzzzzzzzzzzzzzzzzzz")),
            "mgmt:tenants.users.get",
        ),
        (users_path(&t, None), "mgmt:tenants.users.list"),
        (users_path(&unknown, None), "mgmt:tenants.users.list"),
        (
            users_path("tn_zzzzzzzzzzzzzzzzzzzzzzzzzz", None),
            "mgmt:tenants.users.list",
        ),
    ] {
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&system_session(), &i, vec![allow()], never);
        let refused = r.unwrap_err();
        assert_eq!(refused, Refused::Code(err::ERR_FEATURE_PLANNED), "{path}");
        assert_ne!(refused, Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(rendered(err::ERR_FEATURE_PLANNED).0, 501);
        assert_eq!(s.asks(), 1, "{path}");
        assert_eq!(s.asked.lock().unwrap()[0].1.action.as_str(), action);
        assert!(h.seen.lock().unwrap().is_empty(), "nothing sent to CP-023");
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1 slice 3, DENY (nv-stx7's condition 5): a system principal WITHOUT the action (storage answers
/// `CONCEALED`, as it does for every system principal today) gets the system deny, the `AUZ_DENIED` 403 problem, on the
/// user get and list; never a 404. Nothing is sent to CP-023.
#[test]
fn s419_t1c_an_unauthorized_system_principal_gets_the_system_deny_on_user_reads() {
    let t = TenantId::from_bytes([0x61; 16]).unwrap().to_text();
    let u = nv_stx_types::id::PrincipalId::from_bytes([0x5C; 16])
        .unwrap()
        .to_text();
    for path in [users_path(&t, Some(&u)), users_path(&t, None)] {
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&system_session(), &i, vec![SystemAnswer::Concealed], never);
        let refused = r.unwrap_err();
        assert_eq!(refused, Refused::Code(auz::AUZ_DENIED), "{path}");
        let shown = rendered(auz::AUZ_DENIED);
        assert_eq!(shown.0, 403);
        assert_ne!(shown, rendered(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(s.asks(), 1);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1 slice 3, ALLOW (tenancy): a tenant caller's user list asks storage no System evaluate and dispatches
/// to CP-023 the list of `[its own home tenant]`; CP-023's answer comes back.
#[test]
fn s419_t1c_a_tenant_callers_user_list_is_dispatched_for_its_home_tenant() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let t = TenantId::from_bytes([0x61; 16]).unwrap().to_text();
    let path = users_path(&t, None);
    let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    let i = input(&path, &params, None);
    let (r, h, s) = run(&tenant, &i, vec![], never);
    assert!(matches!(r.unwrap(), Routed::Ok(200, _, _)));
    assert_eq!(s.asks(), 0, "no System evaluate for a tenant caller");
    let seen = h.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operation, "tenants.users.list");
    assert_eq!(seen[0].target_chain.len(), 1);
    assert_eq!(seen[0].target_chain[0].id, [0x61; 16].to_vec());
    assert!(seen[0].path_params.is_empty() && seen[0].idempotency.is_none());
}

/// S4.19 task 1 slice 4: the namespace list's path for `tenant` and the get's for `namespace`.
fn namespace_paths(tenant: &str, namespace: &str) -> [(String, &'static str); 2] {
    [
        (
            format!("/v1/tenants/{tenant}/namespaces"),
            "mgmt:tenants.namespaces.list",
        ),
        (format!("/v1/namespaces/{namespace}"), "mgmt:namespaces.get"),
    ]
}

// (S4.19 T1 slice 6) An authorized system principal's namespace list and get are served since SEAM-14 §3.22 (no longer
// `ERR_FEATURE_PLANNED`): `cluster_dispatch_system_namespaces_tests` proves them through the real CP-023 route.

/// S4.19 task 1 slice 4, DENY (nv-stx7's condition 5): a system principal WITHOUT the action (storage answers
/// `CONCEALED`: no Active `system.super-admin` or `system.read-only` binding, S4.19 T1 slice 6) gets the system deny, the
/// `AUZ_DENIED` 403 problem, on the namespace list and get; never a 404. Nothing is sent to CP-023.
#[test]
fn s419_t1d_an_unauthorized_system_principal_gets_the_system_deny_on_namespace_reads() {
    let t = TenantId::from_bytes([0x61; 16]).unwrap().to_text();
    let n = nv_stx_types::id::NamespaceId::from_bytes([0x81; 16])
        .unwrap()
        .to_text();
    for (path, _) in namespace_paths(&t, &n) {
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&system_session(), &i, vec![SystemAnswer::Concealed], never);
        let refused = r.unwrap_err();
        assert_eq!(refused, Refused::Code(auz::AUZ_DENIED), "{path}");
        let shown = rendered(auz::AUZ_DENIED);
        assert_eq!(shown.0, 403);
        assert_ne!(shown, rendered(err::ERR_CONCEALED_NOT_FOUND));
        assert_eq!(s.asks(), 1);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

/// S4.19 task 1 slice 4, ALLOW (tenancy): a tenant caller's namespace list and get ask storage no System evaluate and
/// dispatch to CP-023 the list of `[its own home tenant]` and the get of `[its own home tenant, the path's namespace]`;
/// CP-023's answer comes back.
#[test]
fn s419_t1d_a_tenant_callers_namespace_reads_are_dispatched_for_its_home_tenant() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let t = TenantId::from_bytes([0x61; 16]).unwrap().to_text();
    let n = nv_stx_types::id::NamespaceId::from_bytes([0x81; 16])
        .unwrap()
        .to_text();
    for ((path, _), (op, len)) in namespace_paths(&t, &n)
        .into_iter()
        .zip([("tenants.namespaces.list", 1), ("namespaces.get", 2)])
    {
        let (_, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
        let i = input(&path, &params, None);
        let (r, h, s) = run(&tenant, &i, vec![], never);
        assert!(matches!(r.unwrap(), Routed::Ok(200, _, _)), "{path}");
        assert_eq!(s.asks(), 0, "no System evaluate for a tenant caller");
        let seen = h.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].operation, op);
        assert_eq!(seen[0].target_chain.len(), len);
        assert_eq!(seen[0].target_chain[0].id, [0x61; 16].to_vec());
        assert!(seen[0].path_params.is_empty() && seen[0].idempotency.is_none());
    }
}

/// nv-stx7's SEAM-14 owner ruling of 18 November 2026: a double generation bump on an ingress-group GET (STALE, the
/// re-resolve validates the token again, STALE again) is 409 `AUZ_POLICY_CHANGED`, a generation race, never the
/// token's 401: the rendered problem is 409 and the refusal is not the session layer's `Unauthenticated` (no
/// `WWW-Authenticate`). The token stays usable: the next request with the same session is served.
#[test]
fn s42c_a_double_generation_bump_on_an_ingress_group_get_is_409_and_the_token_stays_usable() {
    let path = get_path();
    let params = [(PARAM_INGRESS_GROUP_ID, IG)];
    let i = input(&path, &params, None);
    let bumped = || {
        let mut s = system_session();
        s.principal_state_generation = PrincipalStateGeneration::new(PSG + 1).unwrap();
        Ok(s)
    };
    let (r, h, s) = run(
        &system_session(),
        &i,
        vec![SystemAnswer::Stale, SystemAnswer::Stale],
        bumped,
    );
    let refused = r.unwrap_err();
    assert_eq!(refused, Refused::Code(auz::AUZ_POLICY_CHANGED));
    assert!(!matches!(refused, Refused::Unauthenticated(_)));
    assert_eq!(rendered(auz::AUZ_POLICY_CHANGED).0, 409);
    assert_eq!(s.asks(), 2);
    assert!(h.seen.lock().unwrap().is_empty(), "nothing dispatched");
    // the same token (the same verified session), the next request: served
    let (r, h, s) = run(&system_session(), &i, vec![allow()], never);
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    assert_eq!(s.asks(), 1);
    assert_eq!(h.seen.lock().unwrap().len(), 1);
}

// ---- S4.2-C: the System super-admin grant, a system principal's System row decided by CP-019 ----

const GRANT_BODY: &[u8] =
    br#"{"principal_id":"pr_01h00000000000000000000035","role":"system.super-admin"}"#;

/// CP-023's stand-in for the grant: records each dispatch, relays one nested `metadata.system_role_binding.create`
/// carrying the open dispatch's fields 4, 9 and 14 and its request ID, then answers CP-019's 201 with a T2 reference.
#[derive(Default)]
struct GrantCp023 {
    seen: Mutex<Vec<DispatchRequest>>,
    relayed: Mutex<Vec<NestedAnswer>>,
}

impl RouteHandler for GrantCp023 {
    fn dispatch(
        &self,
        _role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        // (S3.6 slice 1a) the tenant create's inner operation, as CP-023's `tenants` builds it
        // (S3.6 slice 1b) and the tenant namespace create's, as CP-023's `tenant_namespaces` builds it
        let operation = match request.operation.as_str() {
            super::OP_TENANTS_CREATE => "metadata.tenant.create",
            super::OP_TENANTS_NAMESPACES_CREATE => "metadata.tenant.namespace.create",
            _ => "metadata.system_role_binding.create",
        };
        let inner = DispatchRequest {
            request_id: request.request_id.clone(),
            operation: operation.into(),
            target_chain: request.target_chain.clone(),
            principal: request.principal.clone(),
            idempotency: request.idempotency.clone(),
            body: vec![0x12, 0x00],
            deadline_unix_ms: request.deadline_unix_ms,
            principal_state_generation: request.principal_state_generation,
            ..DispatchRequest::default()
        }
        .encode_to_vec();
        let ids = DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
            [0; 32],
        )
        .unwrap();
        let a = relay(
            &DIGEST,
            NestedRequest {
                family: 0,
                method: dispatch::METHOD_METADATA_DISPATCH,
                body: &inner,
                deadline: Duration::from_secs(5),
                ids,
            },
        );
        self.relayed.lock().unwrap().push(a);
        Ok(DispatchResponse {
            status: 201,
            body: br#"{"state":"active"}"#.to_vec(),
            etag_revision: Some(1),
            audit_ref: T2_REF.to_vec(),
        })
    }
}

/// One `POST /v1/system/role-bindings` with `key` for `session`; storage answers `script` if it is ever asked.
fn grant_run(
    session: &VerifiedClusterSession,
    key: Option<&str>,
    script: Vec<SystemAnswer>,
) -> (Result<Routed, Refused>, Arc<GrantCp023>, Arc<Storage>) {
    let path = "/v1/system/role-bindings";
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: GRANT_BODY,
        query: None,
    };
    let h = Arc::new(GrantCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's name is CP-023's and the registry's: `POST /v1/system/role-bindings`, cluster authority, CP-023's row,
/// key required; it is neither the ingress-group rows nor the tenant limits row.
#[test]
fn s42c_the_system_grant_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_SYSTEM_ROLE_BINDINGS_CREATE,
        nv_stx_cp_023_admin::system_role_bindings::OPERATION
    );
    let (row, params) =
        nv_stx_mgmt_api::route::resolve("POST", "/v1/system/role-bindings").unwrap();
    assert!(params.is_empty());
    assert!(super::is_system_grant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_tenant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
}

/// ALLOW: a system principal's grant is dispatched to CP-023 with the chain `[System(the session's cluster)]`, field 4
/// the system-home principal, field 9 bound to the SYSTEM actor scope, field 14 the session's generation, no If-Match,
/// the body as sent; storage is asked no evaluate (CP-019 decides in its own transaction); the nested create is relayed
/// and the 201 with its audit reference passes.
#[test]
fn s42c_allow_a_system_principals_grant_is_dispatched_on_the_system_chain() {
    let (r, h, s) = grant_run(&system_session(), Some(KEY), vec![]);
    assert_eq!(
        r.unwrap(),
        Routed::Ok(201, br#"{"state":"active"}"#.to_vec(), Some(1))
    );
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_SYSTEM_ROLE_BINDINGS_CREATE);
    assert_eq!(o.target_chain.len(), 1);
    assert_eq!(
        (o.target_chain[0].kind, o.target_chain[0].id.as_slice()),
        (ScopeKind::System as i32, CLUSTER.as_slice())
    );
    assert_eq!((o.if_match, o.body.as_slice()), (None, GRANT_BODY));
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.home, PrincipalHome::System);
    assert_eq!(o.principal_state_generation, PSG);
    let b = o.idempotency.as_ref().unwrap();
    let digest = |scope| {
        let input = nv_stx_errors::idempotency::BindingTuple {
            authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
            authority_id: CLUSTER,
            actor_scope: scope,
            actor: PRINCIPAL,
            operation_id: super::OP_SYSTEM_ROLE_BINDINGS_CREATE,
            target: "/v1/system/role-bindings",
            if_match: None,
            schema_digest: None,
            body_digest: crate::mgmt::idempotency::body_digest(GRANT_BODY),
        }
        .digest_input()
        .unwrap();
        nv_stx_package::sha256(&input).to_vec()
    };
    assert_eq!(
        b.binding_digest,
        digest(nv_stx_errors::idempotency::ActorScope::System)
    );
    assert!(dispatch::check_request(o).is_ok());
    assert_eq!(s.asks(), 0, "no evaluate: CP-019 decides");
    assert_eq!(s.forwards.lock().unwrap().len(), 1);
    assert!(matches!(
        h.relayed.lock().unwrap()[0],
        NestedAnswer::Respond(Ok(_))
    ));
}

/// SEAM-14 INV-AUZ-17 DENY, nothing dispatched and storage asked nothing: a tenant-home principal (the tenant's root
/// included), `AUZ_DENIED`; no key, `ERR_IDEMPOTENCY_KEY_REQUIRED`; a node session, `AUZ_DENIED`. PRESERVE: the system
/// principal's grant on the same fixture is dispatched (above).
#[test]
fn s42c_deny_a_tenant_principal_or_a_keyless_grant_with_nothing_sent() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap());
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0e; 16]).unwrap());
    for (session, key, want) in [
        (&tenant, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
        (
            &system_session(),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (&node, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
    ] {
        let (r, h, s) = grant_run(session, key, vec![]);
        assert_eq!(r.unwrap_err(), want);
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

// ---- S3.6 slice 1a: the tenant create, a system principal's System row decided by CP-019 ----

const TENANT_BODY: &[u8] = br#"{"name":"acme"}"#;

/// One `POST /v1/tenants` with `key` for `session`; storage is never asked an evaluate.
fn tenant_create_run(
    session: &VerifiedClusterSession,
    key: Option<&str>,
) -> (Result<Routed, Refused>, Arc<GrantCp023>, Arc<Storage>) {
    let path = "/v1/tenants";
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: TENANT_BODY,
        query: None,
    };
    let h = Arc::new(GrantCp023::default());
    let s = Arc::new(Storage::new(vec![]));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's name is CP-023's and the registry's: `POST /v1/tenants`, cluster authority only, CP-023's row, key
/// required, the action `mgmt:tenants.create`; it is a System write row decided by CP-019, not a tenant row.
#[test]
fn s36_the_tenant_create_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_TENANTS_CREATE,
        nv_stx_cp_023_admin::tenant_create::OPERATION
    );
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", "/v1/tenants").unwrap();
    assert!(params.is_empty());
    assert!(super::is_system_grant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_tenant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
    assert_eq!(
        row.action,
        nv_stx_mgmt_api::route::ActionSelector::Fixed(nv_stx_mgmt_api::route::ActionName(
            nv_stx_auth::catalogue::ACTION_TENANTS_CREATE
        ))
    );
}

/// ALLOW: a system principal's create is dispatched to CP-023 with the chain `[System(the session's cluster)]`, field 4
/// the system-home principal, field 9 bound to the SYSTEM actor scope, field 14 the session's generation, no If-Match,
/// the body as sent; storage is asked no evaluate (CP-019 decides in its own transaction); the nested create is relayed.
#[test]
fn s36_allow_a_system_principals_tenant_create_is_dispatched_on_the_system_chain() {
    let (r, h, s) = tenant_create_run(&system_session(), Some(KEY));
    assert!(matches!(r.unwrap(), Routed::Ok(201, _, Some(1))));
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_TENANTS_CREATE);
    assert_eq!(
        (
            o.target_chain.len(),
            o.target_chain[0].kind,
            o.target_chain[0].id.as_slice()
        ),
        (1, ScopeKind::System as i32, CLUSTER.as_slice())
    );
    assert_eq!((o.if_match, o.body.as_slice()), (None, TENANT_BODY));
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.home, PrincipalHome::System);
    assert_eq!(o.principal_state_generation, PSG);
    assert!(dispatch::check_request(o).is_ok());
    assert_eq!(s.asks(), 0, "no evaluate: CP-019 decides");
    assert_eq!(s.forwards.lock().unwrap().len(), 1);
}

/// SEAM-14 INV-AUZ-17 DENY, nothing dispatched and storage asked nothing: a tenant-home principal (a tenant's root
/// included), `AUZ_DENIED`; no key, `ERR_IDEMPOTENCY_KEY_REQUIRED`; a node session, `AUZ_DENIED`. PRESERVE: the system
/// principal's create on the same fixture is dispatched (above).
#[test]
fn s36_deny_a_tenant_root_or_a_keyless_tenant_create_with_nothing_sent() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap());
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0e; 16]).unwrap());
    for (session, key, want) in [
        (&tenant, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
        (
            &system_session(),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (&node, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
    ] {
        let (r, h, s) = tenant_create_run(session, key);
        assert_eq!(r.unwrap_err(), want);
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

// ---- S3.6 slice 1b: the tenant namespace create, a system principal's row on the path's tenant, CP-019 decides ----

const NS_BODY: &[u8] = br#"{"name":"photos"}"#;

/// The namespace create's path for `tenant` (the ID's canonical text).
fn ns_path_text(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/namespaces")
}

/// The canonical text of the tenant `bytes`.
fn tenant_text(bytes: [u8; 16]) -> String {
    TenantId::from_bytes(bytes).unwrap().to_text()
}

/// One namespace create on `path` with `params` (the router's, unless a test overrides them) and `key` for `session`;
/// storage is never asked an evaluate.
fn ns_create_run(
    session: &VerifiedClusterSession,
    path: &str,
    params: Option<&[(&'static str, &str)]>,
    key: Option<&str>,
) -> (Result<Routed, Refused>, Arc<GrantCp023>, Arc<Storage>) {
    let (row, resolved) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: params.unwrap_or(resolved.as_slice()),
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: NS_BODY,
        query: None,
    };
    let h = Arc::new(GrantCp023::default());
    let s = Arc::new(Storage::new(vec![]));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's name is CP-023's and the registry's: `POST /v1/tenants/{tenant_id}/namespaces`, cluster authority only,
/// CP-023's row, key required, the action `mgmt:tenants.namespaces.create`; a System grant row decided by CP-019, not
/// a tenant row of a tenant-home principal.
#[test]
fn s36b_the_namespace_create_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_TENANTS_NAMESPACES_CREATE,
        nv_stx_cp_023_admin::tenant_namespace_create::OPERATION
    );
    let path = ns_path_text(&tenant_text(TENANT));
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", &path).unwrap();
    assert_eq!(row.operation.0, super::OP_TENANTS_NAMESPACES_CREATE);
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].0, "tenant_id");
    assert!(super::is_system_grant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_tenant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
    assert_eq!(
        row.action,
        nv_stx_mgmt_api::route::ActionSelector::Fixed(nv_stx_mgmt_api::route::ActionName(
            nv_stx_auth::catalogue::ACTION_TENANTS_NAMESPACES_CREATE
        ))
    );
}

/// ALLOW: a system principal's namespace create is dispatched to CP-023 with the chain `[Tenant(the path's tenant)]`,
/// never a body value; field 4 the system-home principal, field 9 the key's binding over the SYSTEM actor scope, the
/// path, no If-Match and the body; field 14 the session's generation; the body as sent; storage is asked no evaluate
/// (CP-019 decides in its own transaction); the nested create is relayed.
#[test]
fn s36b_allow_a_system_principals_namespace_create_is_dispatched_on_the_paths_tenant() {
    let path = ns_path_text(&tenant_text(TENANT));
    let (r, h, s) = ns_create_run(&system_session(), &path, None, Some(KEY));
    assert!(matches!(r.unwrap(), Routed::Ok(201, _, Some(1))));
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_TENANTS_NAMESPACES_CREATE);
    assert_eq!(
        (
            o.target_chain.len(),
            o.target_chain[0].kind,
            o.target_chain[0].id.as_slice()
        ),
        (1, ScopeKind::Tenant as i32, TENANT.as_slice())
    );
    assert!(
        o.path_params.is_empty(),
        "the tenant rides in the chain only"
    );
    assert_eq!((o.if_match, o.body.as_slice()), (None, NS_BODY));
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.home, PrincipalHome::System);
    assert_eq!(o.principal_state_generation, PSG);
    let binding = nv_stx_errors::idempotency::BindingTuple {
        authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
        authority_id: CLUSTER,
        actor_scope: nv_stx_errors::idempotency::ActorScope::System,
        actor: PRINCIPAL,
        operation_id: super::OP_TENANTS_NAMESPACES_CREATE,
        target: &path,
        if_match: None,
        schema_digest: None,
        body_digest: crate::mgmt::idempotency::body_digest(NS_BODY),
    }
    .digest_input()
    .unwrap();
    assert_eq!(
        o.idempotency.as_ref().unwrap().binding_digest,
        nv_stx_package::sha256(&binding).to_vec()
    );
    assert!(dispatch::check_request(o).is_ok());
    assert_eq!(s.asks(), 0, "no evaluate: CP-019 decides");
    assert_eq!(s.forwards.lock().unwrap().len(), 1);
}

/// SEAM-14 INV-AUZ-17 DENY, nothing dispatched and storage asked nothing: a tenant-home principal (a tenant's root)
/// naming its own tenant or another, `AUZ_DENIED`; no key, `ERR_IDEMPOTENCY_KEY_REQUIRED`; a node session,
/// `AUZ_DENIED`. PRESERVE: the system principal's create on the same fixture is dispatched (above).
#[test]
fn s36b_deny_a_tenant_home_principal_or_a_keyless_namespace_create_with_nothing_sent() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap());
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0e; 16]).unwrap());
    let own = ns_path_text(&tenant_text(TENANT));
    let other = ns_path_text(&tenant_text([0x62; 16]));
    for (session, path, key, want) in [
        (&tenant, &own, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
        (&tenant, &other, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
        (
            &system_session(),
            &own,
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (&node, &own, Some(KEY), Refused::Code(auz::AUZ_DENIED)),
    ] {
        let (r, h, s) = ns_create_run(session, path, None, key);
        assert_eq!(r.unwrap_err(), want, "{path}");
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
        assert!(s.forwards.lock().unwrap().is_empty());
    }
}

/// SEAM-20 INV-ERR-06 DENY: a system principal naming a tenant whose text is not a canonical `tn_` ID (another kind,
/// uppercase, too short, too long, not base32), or a row matched with any other path parameter, is the concealed
/// not-found with nothing sent and storage asked nothing. PRESERVE: the canonical text is dispatched (above).
#[test]
fn s36b_deny_a_non_canonical_tenant_is_the_concealed_404_with_nothing_sent() {
    let good = tenant_text(TENANT);
    let mut upper = good.clone();
    upper.make_ascii_uppercase();
    let lower_prefix_upper_body = format!("tn_{}", &upper[3..]);
    let short = good[..good.len() - 1].to_owned();
    let long = format!("{good}0");
    let other_kind = format!("ns_{}", &good[3..]);
    assert_ne!(
        lower_prefix_upper_body, good,
        "the fixture's text holds a letter"
    );
    for bad in [
        "tn_",
        "nope",
        other_kind.as_str(),
        upper.as_str(),
        lower_prefix_upper_body.as_str(),
        short.as_str(),
        long.as_str(),
        "tn_0000000000000000000000000u",
        "tn_00000000000000000000000000",
    ] {
        let path = ns_path_text(bad);
        let (r, h, s) = ns_create_run(&system_session(), &path, None, Some(KEY));
        assert_eq!(
            r.unwrap_err(),
            Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
            "{bad}"
        );
        assert_eq!(s.asks(), 0, "{bad}");
        assert!(h.seen.lock().unwrap().is_empty(), "{bad}");
    }
    // a row matched with another parameter name, or one more, is the same concealed not-found
    let path = ns_path_text(&good);
    for params in [
        vec![("namespace_id", good.as_str())],
        vec![("tenant_id", good.as_str()), ("tenant_id", good.as_str())],
        vec![],
    ] {
        let (r, h, s) = ns_create_run(&system_session(), &path, Some(params.as_slice()), Some(KEY));
        assert_eq!(
            r.unwrap_err(),
            Refused::Code(err::ERR_CONCEALED_NOT_FOUND),
            "{params:?}"
        );
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
    }
    assert_eq!(rendered(err::ERR_CONCEALED_NOT_FOUND).0, 404);
}

// ---------------------------------------------------------------------------------------------------------------------
// S5.8 slice 2 part H: the ingress-group write (nv-stx3's SEAM-17 ruling, nv-stx7's SEAM-14 ruling (a)). Each DENY sends
// nothing to CP-023; those refused before authorization ask storage nothing either.

const GROUP_BODY: &[u8] = br#"{"schema_version":1,"endpoints":[],"members":[],"frontends":[]}"#;

/// CP-023's stand-in for the write: records each dispatch, relays one nested `metadata.ingress_group.put` carrying the
/// open dispatch's fields 4, 9 and 14, its chain, parameter and If-Match (as CP-023 builds it), then answers CP-019's
/// 200 at record revision 2 with a T2 reference.
#[derive(Default)]
struct WriteCp023 {
    seen: Mutex<Vec<DispatchRequest>>,
    relayed: Mutex<Vec<NestedAnswer>>,
}

impl RouteHandler for WriteCp023 {
    fn dispatch(
        &self,
        _role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        let inner = DispatchRequest {
            request_id: request.request_id.clone(),
            operation: "metadata.ingress_group.put".into(),
            target_chain: request.target_chain.clone(),
            path_params: request.path_params.clone(),
            principal: request.principal.clone(),
            idempotency: request.idempotency.clone(),
            if_match: request.if_match,
            body: vec![0x08, 0x01],
            deadline_unix_ms: request.deadline_unix_ms,
            principal_state_generation: request.principal_state_generation,
            ..DispatchRequest::default()
        }
        .encode_to_vec();
        let ids = DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 9 },
            [0; 32],
        )
        .unwrap();
        let a = relay(
            &DIGEST,
            NestedRequest {
                family: 0,
                method: dispatch::METHOD_METADATA_DISPATCH,
                body: &inner,
                deadline: Duration::from_secs(5),
                ids,
            },
        );
        self.relayed.lock().unwrap().push(a);
        Ok(DispatchResponse {
            status: 200,
            body: br#"{"revision":"2"}"#.to_vec(),
            etag_revision: Some(2),
            audit_ref: T2_REF.to_vec(),
        })
    }
}

/// One PUT of `body` on the group's path with `if_match`, `key` and `query` for `session` against storage answering
/// `script`.
#[allow(clippy::too_many_arguments)]
fn put_run(
    session: &VerifiedClusterSession,
    if_match: Option<&str>,
    key: Option<&str>,
    body: &[u8],
    query: Option<&str>,
    script: Vec<SystemAnswer>,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
) -> (Result<Routed, Refused>, Arc<WriteCp023>, Arc<Storage>) {
    let path = get_path();
    let (row, params) = nv_stx_mgmt_api::route::resolve("PUT", &path).unwrap();
    let i = RouteInput {
        row,
        path: &path,
        params: &params,
        if_match: Ok(if_match),
        idempotency_key: Ok(key),
        body,
        query,
    };
    let h = Arc::new(WriteCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, reresolve, &i, &rid()), h, s)
}

/// The agent's name is CP-023's and the registry's: the PUT row is a System write row (PUT on the group's path),
/// If-Match and Idempotency-Key required, a JSON body of at most 16384 bytes, audit code 136, never channel-delegable;
/// the GET on the same path is not a write row.
#[test]
fn s58w_h_the_write_row_is_cp023s_and_the_registrys() {
    use nv_stx_mgmt_api::route::{BodyKind, IdempotencyRule, RevisionRule};
    assert_eq!(
        super::OP_UPDATE,
        nv_stx_cp_023_admin::ingress_groups::OP_UPDATE
    );
    let path = get_path();
    let (row, params) = nv_stx_mgmt_api::route::resolve("PUT", &path).unwrap();
    assert_eq!(row.operation.0, super::OP_UPDATE);
    assert_eq!(params, vec![(PARAM_INGRESS_GROUP_ID, IG)]);
    assert!(super::is_system_row(row) && super::is_system_write_row(row));
    assert_eq!(row.revision, RevisionRule::IfMatchRequired);
    assert_eq!(row.idempotency, IdempotencyRule::Required);
    assert_eq!(row.body, BodyKind::Json { max_bytes: 16384 });
    assert_eq!(row.audit_code, Some(136));
    assert!(!row.channel_delegable);
    let (get, _) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    assert!(super::is_system_row(get) && !super::is_system_write_row(get));
}

/// SEAM-14 INV-AUZ-22 ALLOW: an infrastructure administrator (storage's System ALLOW for
/// `mgmt:system.ingress_groups.write`) writes the group: the chain `[System(cluster)]`, field 6 the group, If-Match
/// "r1" as 1 (and "0" or "r0" as 0, create-only), the body as sent, field 9 bound to the SYSTEM actor over the exact
/// If-Match and body, field 14 the session's generation; the nested write is relayed and CP-019's 200 passes with its
/// revision. The evaluate asked exactly the write action over `[System(cluster)]`, with no field 6 or 7.
#[test]
fn s58w_h_allow_an_infrastructure_administrator_writes_the_group() {
    for (tag, want) in [("\"r1\"", 1), ("\"0\"", 0), ("\"r0\"", 0)] {
        let (r, h, s) = put_run(
            &system_session(),
            Some(tag),
            Some(KEY),
            GROUP_BODY,
            None,
            vec![allow()],
            never,
        );
        assert_eq!(
            r.unwrap(),
            Routed::Ok(200, br#"{"revision":"2"}"#.to_vec(), Some(2)),
            "{tag}"
        );
        let seen = h.seen.lock().unwrap();
        let [o] = seen.as_slice() else {
            panic!("{}", seen.len())
        };
        assert_eq!(o.operation, super::OP_UPDATE);
        assert_eq!(
            (
                o.target_chain.len(),
                o.target_chain[0].kind,
                o.target_chain[0].id.as_slice()
            ),
            (1, ScopeKind::System as i32, CLUSTER.as_slice())
        );
        assert_eq!(
            o.path_params,
            vec![PathParam {
                name: "ingress_group_id".into(),
                value: IG.into()
            }]
        );
        assert!(o.query.is_empty());
        assert_eq!(o.if_match, Some(want), "{tag}");
        assert_eq!(o.body, GROUP_BODY);
        assert_eq!(o.principal_state_generation, PSG);
        let p = o.principal.as_ref().unwrap().to_domain().unwrap();
        assert_eq!(
            (p.principal, p.home),
            (
                PrincipalId::from_bytes(PRINCIPAL).unwrap(),
                PrincipalHome::System
            )
        );
        let binding = nv_stx_errors::idempotency::BindingTuple {
            authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
            authority_id: CLUSTER,
            actor_scope: nv_stx_errors::idempotency::ActorScope::System,
            actor: PRINCIPAL,
            operation_id: super::OP_UPDATE,
            target: &get_path(),
            if_match: Some(tag.as_bytes()),
            schema_digest: None,
            body_digest: crate::mgmt::idempotency::body_digest(GROUP_BODY),
        }
        .digest_input()
        .unwrap();
        assert_eq!(
            o.idempotency.as_ref().unwrap().binding_digest,
            nv_stx_package::sha256(&binding).to_vec()
        );
        assert!(dispatch::check_request(o).is_ok());
        assert_eq!(
            s.forwards.lock().unwrap().len(),
            1,
            "the nested write is relayed"
        );
        assert!(matches!(
            h.relayed.lock().unwrap()[0],
            NestedAnswer::Respond(Ok(_))
        ));
        let asked = s.asked.lock().unwrap();
        let [(ed, rq)] = asked.as_slice() else {
            panic!("{}", asked.len())
        };
        assert!(ed.path_params.is_empty() && ed.query.is_empty());
        assert_eq!(rq.action.as_str(), "mgmt:system.ingress_groups.write");
        assert_eq!(
            rq.action.as_str(),
            nv_stx_auth::catalogue::ACTION_SYSTEM_INGRESS_GROUPS_WRITE
        );
        assert_eq!(rq.cluster, ClusterId::from_bytes(CLUSTER).unwrap());
        assert_eq!(rq.principal_state_generation.get(), PSG);
    }
}

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY, nothing dispatched to CP-023: a tenant-home principal (403) and a node session
/// (421) before storage is asked; an unbound system principal (storage's CONCEALED) is the same 403; twice STALE is 409
/// `AUZ_POLICY_CHANGED`. Before storage is asked: no If-Match is 428, a tag that is not "0", "r0" or "r<n>" is 412, no
/// key is 400, a body over 16384 bytes is 413 and any query is `MGT_FIELD_INVALID`.
#[test]
fn s58w_h_deny_who_and_the_rows_own_refusals_with_nothing_sent() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap());
    let mut node = system_session();
    node.audience = Audience::NodeMgmt(NodeId::from_bytes([0x0D; 16]).unwrap());
    for (who, want) in [
        (&tenant, Refused::Code(auz::AUZ_DENIED)),
        (&node, Refused::Code(mgt::MGT_AUTHORITY_MISMATCH)),
    ] {
        let (r, h, s) = put_run(
            who,
            Some("\"r1\""),
            Some(KEY),
            GROUP_BODY,
            None,
            vec![allow()],
            never,
        );
        assert_eq!(r.unwrap_err(), want);
        assert_eq!(s.asks(), 0, "storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    let (r, h, s) = put_run(
        &system_session(),
        Some("\"r1\""),
        Some(KEY),
        GROUP_BODY,
        None,
        vec![SystemAnswer::Concealed],
        never,
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty(), "nothing dispatched");
    let (r, h, _) = put_run(
        &system_session(),
        Some("\"r1\""),
        Some(KEY),
        GROUP_BODY,
        None,
        vec![SystemAnswer::Stale, SystemAnswer::Stale],
        || Ok(system_session()),
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_POLICY_CHANGED));
    assert!(h.seen.lock().unwrap().is_empty());
    let big = vec![b' '; 16385];
    type Case<'a> = (
        Option<&'a str>,
        Option<&'a str>,
        &'a [u8],
        Option<&'a str>,
        Refused,
    );
    let cases: [Case<'_>; 6] = [
        (
            None,
            Some(KEY),
            GROUP_BODY,
            None,
            Refused::Code(err::ERR_PRECONDITION_REQUIRED),
        ),
        (
            Some("\"1\""),
            Some(KEY),
            GROUP_BODY,
            None,
            Refused::Code(err::ERR_REVISION_CONFLICT),
        ),
        (
            Some("\"rx\""),
            Some(KEY),
            GROUP_BODY,
            None,
            Refused::Code(err::ERR_REVISION_CONFLICT),
        ),
        (
            Some("\"r1\""),
            None,
            GROUP_BODY,
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            Some("\"r1\""),
            Some(KEY),
            &big,
            None,
            Refused::Status(err::ERR_LIMIT_EXCEEDED, 413),
        ),
        (
            Some("\"r1\""),
            Some(KEY),
            GROUP_BODY,
            Some("frontend=fe-public"),
            Refused::Field(dispatch::ParamsField::Query.path()),
        ),
    ];
    for (if_match, key, body, query, want) in cases {
        let (r, h, s) = put_run(
            &system_session(),
            if_match,
            key,
            body,
            query,
            vec![allow()],
            never,
        );
        assert_eq!(r.unwrap_err(), want, "{if_match:?} {key:?} {query:?}");
        assert_eq!(s.asks(), 0, "{if_match:?}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    // PRESERVE: the same request with every field in place is dispatched
    let (r, _, _) = put_run(
        &system_session(),
        Some("\"r1\""),
        Some(KEY),
        GROUP_BODY,
        None,
        vec![allow()],
        never,
    );
    assert!(matches!(r, Ok(Routed::Ok(200, _, Some(2)))));
}

/// SEAM-14 INV-AUZ-22 DENY (nv-stx7's condition 3): the caller is the authenticated session's, never the body's. A PUT
/// body naming another principal (as `principal`, `principal_id` and `actor`) changes nothing: CP-023's field 4, the
/// principal storage's evaluate is asked for, field 9's actor and the relayed nested write's field 4 are all the
/// session's; the body travels as sent, never read for identity. PRESERVE: the write is dispatched (200).
#[test]
fn s58w_h_deny_a_body_naming_another_principal_never_moves_the_caller() {
    let ours = PrincipalId::from_bytes(PRINCIPAL).unwrap();
    let other = PrincipalId::from_bytes([0x6B; 16]).unwrap();
    let body = format!(
        r#"{{"schema_version":1,"principal":"{o}","principal_id":"{o}","actor":"{o}","endpoints":[],"members":[],"frontends":[]}}"#,
        o = other.to_text()
    );
    let (r, h, s) = put_run(
        &system_session(),
        Some("\"r1\""),
        Some(KEY),
        body.as_bytes(),
        None,
        vec![allow()],
        never,
    );
    assert!(
        matches!(r, Ok(Routed::Ok(200, _, Some(2)))),
        "PRESERVE: dispatched"
    );
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.body, body.as_bytes(), "the body travels as sent");
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!((p.principal, p.home), (ours, PrincipalHome::System));
    let binding = nv_stx_errors::idempotency::BindingTuple {
        authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
        authority_id: CLUSTER,
        actor_scope: nv_stx_errors::idempotency::ActorScope::System,
        actor: PRINCIPAL,
        operation_id: super::OP_UPDATE,
        target: &get_path(),
        if_match: Some(b"\"r1\"".as_slice()),
        schema_digest: None,
        body_digest: crate::mgmt::idempotency::body_digest(body.as_bytes()),
    }
    .digest_input()
    .unwrap();
    assert_eq!(
        o.idempotency.as_ref().unwrap().binding_digest,
        nv_stx_package::sha256(&binding).to_vec(),
        "field 9 binds the session's actor"
    );
    let asked = s.asked.lock().unwrap();
    let [(_, rq)] = asked.as_slice() else {
        panic!("{}", asked.len())
    };
    assert_eq!(
        rq.principal, ours,
        "storage evaluates the session's principal"
    );
    let f = s.forwards.lock().unwrap();
    let [(_, nested, _)] = f.as_slice() else {
        panic!("{}", f.len())
    };
    let inner = decode_request(nested).unwrap();
    let q = inner.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(q.principal, ours, "the relayed write carries the session's");
    assert_ne!(q.principal, other);
}

// ---------------------------------------------------------------------------------------------------------------------
// (SEAM-06 §3.15.5) the time-policy rows (nv-stx7's SEAM-14 ruling: the change is super-admin only, the read is held by
// the infrastructure and super administrators; nv-stx3's SEAM-17/SEAM-18 ruling: System scope, If-Match required).
// The agent's evaluate is the edge gate; who holds the action is storage's answer (an infrastructure administrator or
// a read-only principal changing the policy is storage's CONCEALED, tested at storage's evaluate). Each DENY sends
// nothing to CP-023.

const TP_PATH: &str = "/v1/system/time-policy";
const TP_BODY: &[u8] = br#"{"sources":[]}"#;

/// One time-policy request (`method` on `TP_PATH`, `params` as given) for `session` against storage answering
/// `script`; CP-023's stand-in relays one nested write and answers 200 at generation 2 with a T2 reference.
#[allow(clippy::too_many_arguments)]
fn tp_run(
    method: &str,
    session: &VerifiedClusterSession,
    params: &[(&'static str, &str)],
    if_match: Option<&str>,
    key: Option<&str>,
    body: &[u8],
    query: Option<&str>,
    script: Vec<SystemAnswer>,
) -> (Result<Routed, Refused>, Arc<WriteCp023>, Arc<Storage>) {
    let (row, _) = nv_stx_mgmt_api::route::resolve(method, TP_PATH).unwrap();
    let i = RouteInput {
        row,
        path: TP_PATH,
        params,
        if_match: Ok(if_match),
        idempotency_key: Ok(key),
        body,
        query,
    };
    let h = Arc::new(WriteCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's names are CP-023's and the registry's: `GET` and `PATCH S/time-policy` are System rows with no path
/// parameter; the PATCH is the write row (If-Match and Idempotency-Key required, a JSON body of at most 16384 bytes,
/// audit code 144, never channel-delegable), the GET is not.
#[test]
fn ttp_h_the_time_policy_rows_are_cp023s_and_the_registrys() {
    use nv_stx_cp_023_admin::time_policy as cp023;
    use nv_stx_mgmt_api::route::{BodyKind, IdempotencyRule, RevisionRule};
    assert_eq!(super::OP_TIME_POLICY_GET, cp023::OP_GET);
    assert_eq!(super::OP_TIME_POLICY_UPDATE, cp023::OP_UPDATE);
    let (get, gp) = nv_stx_mgmt_api::route::resolve("GET", TP_PATH).unwrap();
    let (patch, pp) = nv_stx_mgmt_api::route::resolve("PATCH", TP_PATH).unwrap();
    assert_eq!(
        (get.operation.0, patch.operation.0),
        (super::OP_TIME_POLICY_GET, super::OP_TIME_POLICY_UPDATE)
    );
    assert!(gp.is_empty() && pp.is_empty());
    assert!(super::is_system_row(get) && !super::is_system_write_row(get));
    assert!(super::is_system_row(patch) && super::is_system_write_row(patch));
    assert_eq!(patch.revision, RevisionRule::IfMatchRequired);
    assert_eq!(patch.idempotency, IdempotencyRule::Required);
    assert_eq!(patch.body, BodyKind::Json { max_bytes: 16384 });
    assert_eq!(patch.audit_code, Some(144));
    assert!(!patch.channel_delegable && !get.channel_delegable);
    assert_eq!(get.audit_code, None);
}

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator (storage's System ALLOW for `mgmt:system.time_policy.update`)
/// changes the policy: the chain `[System(cluster)]`, no field 6 or 7, If-Match "r1" as 1 (and "0" or "r0" as 0, no
/// policy expected), the body as sent, field 9 bound to the SYSTEM actor over the exact If-Match and body, field 14
/// the session's generation; CP-019's 200 passes with its generation. The evaluate asked exactly the update action.
#[test]
fn ttp_h_allow_a_super_admin_patch_dispatches_the_system_chain() {
    for (tag, want) in [("\"r1\"", 1), ("\"0\"", 0), ("\"r0\"", 0)] {
        let (r, h, s) = tp_run(
            "PATCH",
            &system_session(),
            &[],
            Some(tag),
            Some(KEY),
            TP_BODY,
            None,
            vec![allow()],
        );
        assert_eq!(
            r.unwrap(),
            Routed::Ok(200, br#"{"revision":"2"}"#.to_vec(), Some(2)),
            "{tag}"
        );
        let seen = h.seen.lock().unwrap();
        let [o] = seen.as_slice() else {
            panic!("{}", seen.len())
        };
        assert_eq!(o.operation, super::OP_TIME_POLICY_UPDATE);
        assert_eq!(
            (
                o.target_chain.len(),
                o.target_chain[0].kind,
                o.target_chain[0].id.as_slice()
            ),
            (1, ScopeKind::System as i32, CLUSTER.as_slice())
        );
        assert!(o.path_params.is_empty() && o.query.is_empty());
        assert_eq!(o.if_match, Some(want), "{tag}");
        assert_eq!(o.body, TP_BODY);
        assert_eq!(o.principal_state_generation, PSG);
        let binding = nv_stx_errors::idempotency::BindingTuple {
            authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
            authority_id: CLUSTER,
            actor_scope: nv_stx_errors::idempotency::ActorScope::System,
            actor: PRINCIPAL,
            operation_id: super::OP_TIME_POLICY_UPDATE,
            target: TP_PATH,
            if_match: Some(tag.as_bytes()),
            schema_digest: None,
            body_digest: crate::mgmt::idempotency::body_digest(TP_BODY),
        }
        .digest_input()
        .unwrap();
        assert_eq!(
            o.idempotency.as_ref().unwrap().binding_digest,
            nv_stx_package::sha256(&binding).to_vec()
        );
        assert!(dispatch::check_request(o).is_ok());
        let asked = s.asked.lock().unwrap();
        let [(ed, rq)] = asked.as_slice() else {
            panic!("{}", asked.len())
        };
        assert!(ed.path_params.is_empty() && ed.query.is_empty());
        assert_eq!(rq.action.as_str(), "mgmt:system.time_policy.update");
        assert_eq!(
            rq.action.as_str(),
            nv_stx_auth::catalogue::ACTION_SYSTEM_TIME_POLICY_UPDATE
        );
        assert_eq!(rq.cluster, ClusterId::from_bytes(CLUSTER).unwrap());
        assert_eq!(rq.principal_state_generation.get(), PSG);
    }
}

/// ALLOW: the read asks `mgmt:system.time_policy.read` and dispatches the System chain with no field 6, 7 or 9.
#[test]
fn ttp_h_allow_the_read_asks_the_read_action() {
    let (r, h, s) = tp_run(
        "GET",
        &system_session(),
        &[],
        None,
        None,
        b"",
        None,
        vec![allow()],
    );
    assert!(matches!(r, Ok(Routed::Ok(200, _, Some(2)))));
    let seen = h.seen.lock().unwrap();
    assert_eq!(seen[0].operation, super::OP_TIME_POLICY_GET);
    assert!(seen[0].path_params.is_empty() && seen[0].query.is_empty());
    assert!(seen[0].idempotency.is_none() && seen[0].if_match.is_none());
    let asked = s.asked.lock().unwrap();
    assert_eq!(
        asked[0].1.action.as_str(),
        nv_stx_auth::catalogue::ACTION_SYSTEM_TIME_POLICY_READ
    );
    assert_eq!(asked[0].1.action.as_str(), "mgmt:system.time_policy.read");
}

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY, nothing dispatched to CP-023: a tenant principal is 403 before storage is
/// asked; a principal storage does not allow (an infrastructure administrator, a read-only or unbound principal:
/// CONCEALED) is the same 403; no If-Match is 428, a tag that is not "0", "r0" or "r<n>" is 412, no key is 400, any
/// query is `MGT_FIELD_INVALID` and any path parameter is 501, all before storage is asked.
#[test]
fn ttp_h_deny_who_and_the_rows_own_refusals_with_nothing_sent() {
    let mut tenant = system_session();
    tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap());
    for (method, if_match, key, body) in [
        ("GET", None, None, &b""[..]),
        ("PATCH", Some("\"r1\""), Some(KEY), TP_BODY),
    ] {
        let (r, h, s) = tp_run(
            method,
            &tenant,
            &[],
            if_match,
            key,
            body,
            None,
            vec![allow()],
        );
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED), "{method}");
        assert_eq!(s.asks(), 0, "{method}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
        let (r, h, s) = tp_run(
            method,
            &system_session(),
            &[],
            if_match,
            key,
            body,
            None,
            vec![SystemAnswer::Concealed],
        );
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED), "{method}");
        assert_eq!(s.asks(), 1);
        assert!(h.seen.lock().unwrap().is_empty(), "{method}: nothing sent");
    }
    let param: &[(&'static str, &str)] = &[(PARAM_INGRESS_GROUP_ID, IG)];
    type Case<'a> = (
        &'a [(&'static str, &'a str)],
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Refused,
    );
    let cases: [Case<'_>; 6] = [
        (
            &[],
            None,
            Some(KEY),
            None,
            Refused::Code(err::ERR_PRECONDITION_REQUIRED),
        ),
        (
            &[],
            Some("\"1\""),
            Some(KEY),
            None,
            Refused::Code(err::ERR_REVISION_CONFLICT),
        ),
        (
            &[],
            Some("\"r1\""),
            None,
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            &[],
            Some("\"r1\""),
            Some(KEY),
            Some("x=1"),
            Refused::Field(dispatch::ParamsField::Query.path()),
        ),
        (
            param,
            Some("\"r1\""),
            Some(KEY),
            None,
            Refused::Code(err::ERR_FEATURE_PLANNED),
        ),
        (
            &[],
            Some("\"rx\""),
            Some(KEY),
            None,
            Refused::Code(err::ERR_REVISION_CONFLICT),
        ),
    ];
    for (params, if_match, key, query, want) in cases {
        let (r, h, s) = tp_run(
            "PATCH",
            &system_session(),
            params,
            if_match,
            key,
            TP_BODY,
            query,
            vec![allow()],
        );
        assert_eq!(
            r.unwrap_err(),
            want,
            "{params:?} {if_match:?} {key:?} {query:?}"
        );
        assert_eq!(s.asks(), 0, "{if_match:?}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    // the GET's own: a query or a path parameter
    for (params, query, want) in [
        (
            &[][..],
            Some("x=1"),
            Refused::Field(dispatch::ParamsField::Query.path()),
        ),
        (param, None, Refused::Code(err::ERR_FEATURE_PLANNED)),
    ] {
        let (r, h, s) = tp_run(
            "GET",
            &system_session(),
            params,
            None,
            None,
            b"",
            query,
            vec![allow()],
        );
        assert_eq!(r.unwrap_err(), want);
        assert_eq!(s.asks(), 0);
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S3.6 slice 2: the tenant user create, a tenant row a system principal acts on. Each DENY sends nothing to CP-023; those
// refused before authorization ask storage nothing either.

const USERS_BODY: &[u8] =
    br#"{"namespace_id":"ns_01h00000000000000000000035","initial_s3_credential":true}"#;

/// One `POST T/users` on `path` with `key` for `session` against storage answering `script`.
fn users_run(
    session: &VerifiedClusterSession,
    path: &str,
    key: Option<&str>,
    script: Vec<SystemAnswer>,
) -> (Result<Routed, Refused>, Arc<TenantCp023>, Arc<Storage>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: USERS_BODY,
        query: None,
    };
    let h = Arc::new(TenantCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's name is CP-023's and the registry's; the row is a system principal's tenant row (key required, cluster
/// authority only), neither a System row nor the System grant.
#[test]
fn s36u_the_tenant_users_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_TENANT_USERS_CREATE,
        nv_stx_cp_023_admin::tenant_users::OPERATION
    );
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let path = users_path(&t, None);
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", &path).unwrap();
    assert_eq!(params.len(), 1);
    assert!(super::is_system_tenant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_grant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
}

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator (storage's System ALLOW for `mgmt:tenants.users.create`, the row's
/// own action, never the limits row's) creates on the path's tenant: the chain `[Tenant(path)]`, no If-Match, field 4
/// the system-home principal, field 9 bound to the SYSTEM actor scope, field 14 the session's generation, the body as
/// sent.
#[test]
fn s36u_allow_a_super_administrator_creates_on_the_paths_tenant() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let path = users_path(&t, None);
    let (r, h, s) = users_run(&system_session(), &path, Some(KEY), vec![allow()]);
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_TENANT_USERS_CREATE);
    assert_eq!(o.target_chain.len(), 1);
    assert_eq!(
        (o.target_chain[0].kind, o.target_chain[0].id.as_slice()),
        (ScopeKind::Tenant as i32, TENANT.as_slice())
    );
    assert_eq!((o.if_match, o.body.as_slice()), (None, USERS_BODY));
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.home, PrincipalHome::System);
    assert_eq!(o.principal_state_generation, PSG);
    let digest = |scope| {
        let input = nv_stx_errors::idempotency::BindingTuple {
            authority_scope: nv_stx_errors::idempotency::AuthorityScope::Cluster,
            authority_id: CLUSTER,
            actor_scope: scope,
            actor: PRINCIPAL,
            operation_id: super::OP_TENANT_USERS_CREATE,
            target: &path,
            if_match: None,
            schema_digest: None,
            body_digest: crate::mgmt::idempotency::body_digest(USERS_BODY),
        }
        .digest_input()
        .unwrap();
        nv_stx_package::sha256(&input).to_vec()
    };
    let b = o.idempotency.as_ref().unwrap();
    assert_eq!(
        b.binding_digest,
        digest(nv_stx_errors::idempotency::ActorScope::System)
    );
    assert_ne!(
        b.binding_digest,
        digest(nv_stx_errors::idempotency::ActorScope::Tenant(TENANT))
    );
    assert!(dispatch::check_request(o).is_ok());
    let asked = s.asked.lock().unwrap();
    let [(_, rq)] = asked.as_slice() else {
        panic!("{}", asked.len())
    };
    assert_eq!(rq.action.as_str(), "mgmt:tenants.users.create");
    assert_ne!(rq.action.as_str(), ACTION_TENANT_LIMITS_UPDATE);
    assert_eq!(rq.cluster, ClusterId::from_bytes(CLUSTER).unwrap());
    assert_eq!(rq.principal, PrincipalId::from_bytes(PRINCIPAL).unwrap());
}

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY, nothing dispatched to CP-023: a tenant-home principal (this tenant's, its root
/// included, or another's) before storage is asked; a system principal storage CONCEALs (an infrastructure
/// administrator, a namespace administrator, the system root without a binding: no grant of the action), the same 403;
/// one whose evaluate is unavailable, its 503; no key and an unparseable tenant before storage is asked. PRESERVE: the
/// super administrator's create on the same fixture is dispatched (above).
#[test]
fn s36u_deny_a_tenant_principal_an_unbound_system_principal_and_a_malformed_create() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let path = users_path(&t, None);
    for home in [TENANT, [0x62; 16]] {
        let mut tenant = system_session();
        tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(home).unwrap());
        let (r, h, s) = users_run(&tenant, &path, Some(KEY), vec![allow()]);
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
        assert_eq!(s.asks(), 0, "storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    let (r, h, s) = users_run(
        &system_session(),
        &path,
        Some(KEY),
        vec![SystemAnswer::Concealed],
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty());
    let (r, h, _) = users_run(
        &system_session(),
        &path,
        Some(KEY),
        vec![SystemAnswer::Unavailable(Unavailable::Dependency)],
    );
    assert_eq!(
        r.unwrap_err(),
        Refused::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE)
    );
    assert!(h.seen.lock().unwrap().is_empty());
    for (p, key, want) in [
        (
            path.as_str(),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            "/v1/tenants/tn_not-a-tenant/users",
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
    ] {
        let (r, h, s) = users_run(&system_session(), p, key, vec![allow()]);
        assert_eq!(r.unwrap_err(), want, "{p} {key:?}");
        assert_eq!(s.asks(), 0, "{p}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S3.6 slice 3: a tenant user's added S3 key, the same tenant row a system principal acts on, with `{user_id}` carried
// as path parameter 6. Each DENY sends nothing to CP-023; those refused before authorization ask storage nothing either.

const KEYS_BODY: &[u8] = br#"{"namespace_id":"ns_01h00000000000000000000035"}"#;
const USER: [u8; 16] = [0x64; 16];

fn keys_path(tenant: &str, user: &str) -> String {
    format!("/v1/tenants/{tenant}/users/{user}/s3-credentials")
}

/// One `POST T/users/{user_id}/s3-credentials` on `path` with `key` for `session` against storage answering `script`.
fn keys_run(
    session: &VerifiedClusterSession,
    path: &str,
    key: Option<&str>,
    script: Vec<SystemAnswer>,
) -> (Result<Routed, Refused>, Arc<TenantCp023>, Arc<Storage>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: KEYS_BODY,
        query: None,
    };
    let h = Arc::new(TenantCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's names are CP-023's and the registry's; the row is a system principal's tenant row with two path
/// parameters (key required, cluster authority only), neither a System row nor the System grant.
#[test]
fn s36c_the_s3_credentials_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_TENANT_USERS_S3_CREDENTIALS_CREATE,
        nv_stx_cp_023_admin::tenant_user_credentials::OPERATION
    );
    assert_eq!(
        super::PARAM_USER_ID,
        nv_stx_cp_023_admin::tenant_user_credentials::PARAM_USER_ID
    );
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let path = keys_path(&t, &u);
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", &path).unwrap();
    assert_eq!(
        row.operation.0,
        super::OP_TENANT_USERS_S3_CREDENTIALS_CREATE
    );
    assert_eq!(params.len(), 2);
    assert!(super::is_system_tenant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_grant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
}

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator (storage's System ALLOW for `mgmt:tenants.users.s3_credentials.create`,
/// the row's own action) adds a key on the path's tenant: the chain `[Tenant(path)]` only, the user as path parameter
/// `user_id` in its canonical text (passed to CP-023, never dropped), field 4 the system-home principal, field 14 the
/// session's generation, the body as sent. PRESERVE: the user create on the same fixture still sends no path parameter.
#[test]
fn s36c_allow_a_super_administrator_adds_a_key_carrying_the_user() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let path = keys_path(&t, &u);
    let (r, h, s) = keys_run(&system_session(), &path, Some(KEY), vec![allow()]);
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_TENANT_USERS_S3_CREDENTIALS_CREATE);
    assert_eq!(o.target_chain.len(), 1, "the user is no scope");
    assert_eq!(
        (o.target_chain[0].kind, o.target_chain[0].id.as_slice()),
        (ScopeKind::Tenant as i32, TENANT.as_slice())
    );
    assert_eq!(o.path_params.len(), 1);
    assert_eq!(
        o.path_param(super::PARAM_USER_ID),
        Some(u.as_str()),
        "the user rides to CP-023"
    );
    assert_eq!((o.if_match, o.body.as_slice()), (None, KEYS_BODY));
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.home, PrincipalHome::System);
    assert_eq!(o.principal_state_generation, PSG);
    assert!(dispatch::check_request(o).is_ok());
    let asked = s.asked.lock().unwrap();
    let [(_, rq)] = asked.as_slice() else {
        panic!("{}", asked.len())
    };
    assert_eq!(
        rq.action.as_str(),
        "mgmt:tenants.users.s3_credentials.create"
    );
    assert_ne!(rq.action.as_str(), "mgmt:tenants.users.create");
    assert_eq!(rq.principal, PrincipalId::from_bytes(PRINCIPAL).unwrap());
    // PRESERVE: the user create's dispatch carries no path parameter
    let (r, h, _) = users_run(
        &system_session(),
        &users_path(&t, None),
        Some(KEY),
        vec![allow()],
    );
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    let seen = h.seen.lock().unwrap();
    assert!(seen[0].path_params.is_empty());
}

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY, nothing dispatched to CP-023: a tenant-home principal (this tenant's, its root
/// included, or another's) before storage is asked; a system principal storage CONCEALs (an infrastructure
/// administrator, a namespace administrator, the system-home root without a binding: no grant of the action), the same
/// 403; no key, an unparseable tenant and an unparseable user before storage is asked. PRESERVE: the super
/// administrator's add (above).
#[test]
fn s36c_deny_a_tenant_principal_an_unbound_system_principal_and_a_malformed_add() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let path = keys_path(&t, &u);
    for home in [TENANT, [0x62; 16]] {
        let mut tenant = system_session();
        tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(home).unwrap());
        let (r, h, s) = keys_run(&tenant, &path, Some(KEY), vec![allow()]);
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
        assert_eq!(s.asks(), 0, "storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    let (r, h, s) = keys_run(
        &system_session(),
        &path,
        Some(KEY),
        vec![SystemAnswer::Concealed],
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty());
    let other_tenant = keys_path("tn_not-a-tenant", &u);
    let other_user = keys_path(&t, "pr_not-a-user");
    let not_a_principal = keys_path(&t, &t);
    for (p, key, want) in [
        (
            path.as_str(),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            other_tenant.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
        (
            other_user.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
        (
            not_a_principal.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
    ] {
        let (r, h, s) = keys_run(&system_session(), p, key, vec![allow()]);
        assert_eq!(r.unwrap_err(), want, "{p} {key:?}");
        assert_eq!(s.asks(), 0, "{p}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S3.6 slice 4: a tenant user's S3 key revoke, the same tenant row a system principal acts on, with `{user_id}` and
// `{credential_id}` carried as path parameters. Each DENY sends nothing to CP-023.

const CREDENTIAL: [u8; 16] = [0x73; 16];

fn revoke_path(tenant: &str, user: &str, credential: &str) -> String {
    format!("/v1/tenants/{tenant}/users/{user}/s3-credentials/{credential}/revoke")
}

/// The agent's names are CP-023's and the registry's; the row is a system principal's tenant row with three path
/// parameters (key required, cluster authority only), neither a System row nor the System grant.
#[test]
fn s36r_the_revoke_row_is_cp023s_and_the_registrys() {
    assert_eq!(
        super::OP_TENANT_USERS_S3_CREDENTIALS_REVOKE,
        nv_stx_cp_023_admin::tenant_user_credential_revoke::OPERATION
    );
    assert_eq!(
        super::PARAM_CREDENTIAL_ID,
        nv_stx_cp_023_admin::tenant_user_credential_revoke::PARAM_CREDENTIAL_ID
    );
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let c = CredentialId::from_bytes(CREDENTIAL).unwrap().to_text();
    let path = revoke_path(&t, &u, &c);
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", &path).unwrap();
    assert_eq!(
        row.operation.0,
        super::OP_TENANT_USERS_S3_CREDENTIALS_REVOKE
    );
    assert_eq!(params.len(), 3);
    assert!(super::is_system_tenant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_grant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
}

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator (storage's System ALLOW for `mgmt:tenants.users.s3_credentials.revoke`,
/// the row's own action) revokes a key on the path's tenant: the chain `[Tenant(path)]` only, the user and then the
/// credential as path parameters in their canonical text (passed to CP-023), the body as sent. PRESERVE: the add on the
/// same fixture still carries the user alone.
#[test]
fn s36r_allow_a_super_administrator_revokes_a_key_carrying_the_user_and_the_credential() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let c = CredentialId::from_bytes(CREDENTIAL).unwrap().to_text();
    let path = revoke_path(&t, &u, &c);
    let (r, h, s) = keys_run(&system_session(), &path, Some(KEY), vec![allow()]);
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    let seen = h.seen.lock().unwrap();
    let [o] = seen.as_slice() else {
        panic!("{}", seen.len())
    };
    assert_eq!(o.operation, super::OP_TENANT_USERS_S3_CREDENTIALS_REVOKE);
    assert_eq!(
        o.target_chain.len(),
        1,
        "neither the user nor the credential is a scope"
    );
    assert_eq!(
        (o.target_chain[0].kind, o.target_chain[0].id.as_slice()),
        (ScopeKind::Tenant as i32, TENANT.as_slice())
    );
    assert_eq!(o.path_params.len(), 2);
    assert_eq!(o.path_param(super::PARAM_USER_ID), Some(u.as_str()));
    assert_eq!(o.path_param(super::PARAM_CREDENTIAL_ID), Some(c.as_str()));
    assert_eq!((o.if_match, o.body.as_slice()), (None, KEYS_BODY));
    assert!(dispatch::check_request(o).is_ok());
    let asked = s.asked.lock().unwrap();
    let [(_, rq)] = asked.as_slice() else {
        panic!("{}", asked.len())
    };
    assert_eq!(
        rq.action.as_str(),
        "mgmt:tenants.users.s3_credentials.revoke"
    );
    assert_ne!(
        rq.action.as_str(),
        "mgmt:tenants.users.s3_credentials.create"
    );
    // PRESERVE: the add's dispatch carries the user alone
    let (r, h, _) = keys_run(
        &system_session(),
        &keys_path(&t, &u),
        Some(KEY),
        vec![allow()],
    );
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    assert_eq!(h.seen.lock().unwrap()[0].path_params.len(), 1);
}

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY, nothing dispatched to CP-023: a tenant-home principal (this tenant's, its root
/// included, or another's) before storage is asked; a system principal storage CONCEALs (an infrastructure
/// administrator, a namespace administrator, the system-home root without a binding: no grant of the action), the same
/// 403; no key, an unparseable tenant, user or credential before storage is asked. PRESERVE: the super administrator's
/// revoke (above).
#[test]
fn s36r_deny_a_tenant_principal_an_unbound_system_principal_and_a_malformed_revoke() {
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let c = CredentialId::from_bytes(CREDENTIAL).unwrap().to_text();
    let path = revoke_path(&t, &u, &c);
    for home in [TENANT, [0x62; 16]] {
        let mut tenant = system_session();
        tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(home).unwrap());
        let (r, h, s) = keys_run(&tenant, &path, Some(KEY), vec![allow()]);
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
        assert_eq!(s.asks(), 0, "storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    let (r, h, s) = keys_run(
        &system_session(),
        &path,
        Some(KEY),
        vec![SystemAnswer::Concealed],
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert_eq!(s.asks(), 1);
    assert!(h.seen.lock().unwrap().is_empty());
    let other_tenant = revoke_path("tn_not-a-tenant", &u, &c);
    let other_user = revoke_path(&t, "pr_not-a-user", &c);
    let other_credential = revoke_path(&t, &u, "cr_not-a-credential");
    let not_a_credential = revoke_path(&t, &u, &u);
    for (p, key, want) in [
        (
            path.as_str(),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            other_tenant.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
        (
            other_user.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
        (
            other_credential.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
        (
            not_a_credential.as_str(),
            Some(KEY),
            Refused::Code(auz::AUZ_DENIED),
        ),
    ] {
        let (r, h, s) = keys_run(&system_session(), p, key, vec![allow()]);
        assert_eq!(r.unwrap_err(), want, "{p} {key:?}");
        assert_eq!(s.asks(), 0, "{p}: storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S4.10 P2 (b): a tenant user's credential reset, the same tenant row a system principal acts on, `{user_id}` as path
// parameter 6. Each DENY sends nothing to CP-023.

const RESET_BODY: &[u8] = br#"{"login_name":"acme.root"}"#;

fn reset_path(tenant: &str, user: &str) -> String {
    format!("/v1/tenants/{tenant}/users/{user}/credential-resets")
}

/// One `POST T/users/{user_id}/credential-resets` on `path` with `key` for `session` against storage answering `script`.
fn reset_run(
    session: &VerifiedClusterSession,
    path: &str,
    key: Option<&str>,
    script: Vec<SystemAnswer>,
) -> (Result<Routed, Refused>, Arc<TenantCp023>, Arc<Storage>) {
    let (row, params) = nv_stx_mgmt_api::route::resolve("POST", path).unwrap();
    let i = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key: Ok(key),
        body: RESET_BODY,
        query: None,
    };
    let h = Arc::new(TenantCp023::default());
    let s = Arc::new(Storage::new(script));
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    (d.run(session, never, &i, &rid()), h, s)
}

/// The agent's names are CP-023's and the registry's; the row is a system principal's tenant row (key required, cluster
/// authority only). ALLOW: a super administrator (storage's System ALLOW for the row's own action) reaches CP-023 with
/// the chain `[Tenant(path)]` and the user as path parameter `user_id`. DENY, nothing dispatched: a tenant-home
/// principal (this tenant's, its root included) before storage is asked; a system principal storage CONCEALs; no key,
/// an unparseable user.
#[test]
fn p2b_only_a_super_administrator_reaches_cp_023_with_the_user_as_a_path_parameter() {
    assert_eq!(
        super::OP_TENANT_USERS_CREDENTIAL_RESETS_CREATE,
        nv_stx_cp_023_admin::credential_reset_issue::OPERATION
    );
    let t = TenantId::from_bytes(TENANT).unwrap().to_string();
    let u = PrincipalId::from_bytes(USER).unwrap().to_text();
    let path = reset_path(&t, &u);
    let (row, _) = nv_stx_mgmt_api::route::resolve("POST", &path).unwrap();
    assert!(super::is_system_tenant_row(row));
    assert!(!super::is_system_row(row) && !super::is_system_grant_row(row));
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
    assert!(row.authorities.cluster && !row.authorities.node);
    let (r, h, s) = reset_run(&system_session(), &path, Some(KEY), vec![allow()]);
    assert!(matches!(r, Ok(Routed::Ok(200, _, _))), "{r:?}");
    {
        let seen = h.seen.lock().unwrap();
        let [o] = seen.as_slice() else {
            panic!("{}", seen.len())
        };
        assert_eq!(o.operation, super::OP_TENANT_USERS_CREDENTIAL_RESETS_CREATE);
        assert_eq!(
            o.target_chain
                .iter()
                .map(|c| (c.kind, c.id.as_slice()))
                .collect::<Vec<_>>(),
            [(ScopeKind::Tenant as i32, TENANT.as_slice())]
        );
        assert_eq!(o.path_param(super::PARAM_USER_ID), Some(u.as_str()));
        assert_eq!(o.body.as_slice(), RESET_BODY);
        let asked = s.asked.lock().unwrap();
        assert_eq!(
            asked[0].1.action.as_str(),
            "mgmt:tenants.users.credential_resets.create"
        );
    }
    for home in [TENANT, [0x62; 16]] {
        let mut tenant = system_session();
        tenant.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(home).unwrap());
        let (r, h, s) = reset_run(&tenant, &path, Some(KEY), vec![allow()]);
        assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
        assert_eq!(s.asks(), 0, "storage asked nothing");
        assert!(h.seen.lock().unwrap().is_empty());
    }
    let (r, h, _) = reset_run(
        &system_session(),
        &path,
        Some(KEY),
        vec![SystemAnswer::Concealed],
    );
    assert_eq!(r.unwrap_err(), Refused::Code(auz::AUZ_DENIED));
    assert!(h.seen.lock().unwrap().is_empty());
    let bad_user = reset_path(&t, "pr_not-a-user");
    for (p, key, want) in [
        (
            path.as_str(),
            None,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (bad_user.as_str(), Some(KEY), Refused::Code(auz::AUZ_DENIED)),
    ] {
        let (r, h, _) = reset_run(&system_session(), p, key, vec![allow()]);
        assert_eq!(r.unwrap_err(), want, "{p} {key:?}");
        assert!(h.seen.lock().unwrap().is_empty());
    }
}
