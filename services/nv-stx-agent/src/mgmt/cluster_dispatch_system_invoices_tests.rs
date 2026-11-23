//! (S4.20 P3) The tenant's invoice rows at the agent's dispatch core: `tenants.billing.invoices.{create,get,finalize}`
//! for a system principal after storage's System `ALLOW` (the chain `[Tenant(path), Namespace]`, `{invoice_id}` as
//! field 6), the create's InvoiceId lend (field 16, `ROUTE_LEND`) and the relay's lend check of nested
//! `records.commit` inserts of family 0x1C. Every DENY is paired with the ALLOW it must not disturb; each DENY sends
//! nothing to CP-023, and the ones refused before authorization ask storage nothing either.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_auth::authz_evaluate::{
    AnyRequest, SystemAnswer, SystemEvaluateRequest, decode_any_request, encode_system_result,
};
use nv_stx_auth::catalogue::{
    ACTION_TENANTS_BILLING_INVOICES_CREATE, ACTION_TENANTS_BILLING_INVOICES_FINALIZE,
    ACTION_TENANTS_BILLING_INVOICES_GET,
};
use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{Assurance, Restriction};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_extension_api::provider_channel::host::{DispatchIds, NestedAnswer, NestedRequest};
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::provider_records::{
    OPERATION_RECORDS_COMMIT, RecordWrite, RecordsCommit, WriteKind, hex,
};
use nv_stx_mgmt_api::scc::{HandlerRole, ProviderOrigin};
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{
    ClusterId, CredentialId, IdKind, InvoiceId, InvoiceKind, NamespaceId, PrincipalId, RequestId,
    TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use prost::Message as _;

use super::super::super::cluster_session::{SccFailure, StorageScc};
use super::super::{
    ClusterDispatch, ROUTE_LEND, Refused, RouteFailure, RouteHandler, RouteInput, Routed,
};
use super::{
    OP_TENANT_BILLING_INVOICES_CREATE, OP_TENANT_BILLING_INVOICES_FINALIZE,
    OP_TENANT_BILLING_INVOICES_GET, PARAM_INVOICE_ID,
};

const CLUSTER: [u8; 16] = [0x0C; 16];
const PRINCIPAL: [u8; 16] = [0x5A; 16];
const SESSION: [u8; 16] = [0x51; 16];
const DIGEST: [u8; 32] = [0xD7; 32];
const PSG: u64 = 3;
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRV";
const TENANT_A: [u8; 16] = [0x62; 16];
const TENANT_B: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x6E; 16];
const INVOICE: [u8; 16] = [0x1C; 16];
/// An InvoiceId no dispatch was lent.
const FOREIGN: [u8; 16] = [0xEE; 16];
/// The Invoice administrative family (SEAM-03 0x1C).
const FAMILY: u8 = 0x1C;
/// SEAM-02's InvoiceId kind code, written out as an independent oracle of `InvoiceKind::KIND_CODE`.
const INVOICE_KIND: u16 = 0x0095;
/// CP-023's 2xx audit reference (any non-empty bytes: the agent checks only that a mutation carries one).
const T2_REF: &[u8] = &[0x0a, 0x01, 0x02];
const DENIED_CODE: &str = "EXT_CAPABILITY_DENIED";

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

/// A tenant-home caller of `tenant` (its root included: the agent reads only the home).
fn tenant_session(tenant: [u8; 16]) -> VerifiedClusterSession {
    let mut s = system_session();
    s.principal_home = PrincipalHome::Tenant(TenantId::from_bytes(tenant).unwrap());
    s
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x41; 16]).unwrap()
}

fn tn(t: [u8; 16]) -> String {
    TenantId::from_bytes(t).unwrap().to_text()
}

fn ns_text() -> String {
    NamespaceId::from_bytes(NS).unwrap().to_text()
}

fn inv_text() -> String {
    InvoiceId::from_bytes(INVOICE).unwrap().to_text()
}

fn create_path(t: &str) -> String {
    format!("/v1/tenants/{t}/billing/invoices")
}

fn get_path(t: &str, inv: &str) -> String {
    format!("/v1/tenants/{t}/billing/invoices/{inv}")
}

fn finalize_path(t: &str, inv: &str) -> String {
    format!("/v1/tenants/{t}/billing/invoices/{inv}/finalize")
}

fn create_body() -> Vec<u8> {
    format!(r#"{{"namespace_id":"{}"}}"#, ns_text()).into_bytes()
}

fn ns_query() -> String {
    format!("namespace_id={}", ns_text())
}

fn allow() -> SystemAnswer {
    SystemAnswer::Allow {
        snapshot_ts: 7,
        facts_digest: [0xFD; 32],
        binding: Some([0xB1; 16]),
    }
}

fn never() -> Result<VerifiedClusterSession, ErrorCode> {
    panic!("no STALE was answered: nothing re-resolves")
}

/// One nested request CP-023's stand-in builds from the outer dispatch it received.
type Build = Box<dyn Fn(&DispatchRequest) -> DispatchRequest + Send + Sync>;

/// CP-023's stand-in: records each outer request, relays each of `plan`'s nested requests built from it (in order,
/// recording each answer), then answers a 200 with an audit reference.
#[derive(Default)]
struct Cp023 {
    plan: Vec<Build>,
    seen: Mutex<Vec<DispatchRequest>>,
    relayed: Mutex<Vec<NestedAnswer>>,
}

impl RouteHandler for Cp023 {
    fn dispatch(
        &self,
        _role: nv_stx_mgmt_api::discovery::ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push(request.clone());
        for build in &self.plan {
            let inner = build(request).encode_to_vec();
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
        }
        Ok(DispatchResponse {
            status: 200,
            body: b"{}".to_vec(),
            etag_revision: Some(1),
            audit_ref: T2_REF.to_vec(),
        })
    }
}

/// Storage's stand-in: answers its n-th System evaluate with `script[n]` (echoing the request) and records each relayed
/// forward.
struct Storage {
    script: Vec<SystemAnswer>,
    asked: Mutex<Vec<SystemEvaluateRequest>>,
    forwards: Mutex<Vec<(HandlerRole, Vec<u8>, ProviderOrigin)>>,
}

impl Storage {
    fn asks(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
    fn forwarded(&self) -> Vec<DispatchRequest> {
        self.forwards
            .lock()
            .unwrap()
            .iter()
            .map(|(h, b, _)| {
                assert_eq!(*h, HandlerRole::Metadata);
                dispatch::decode_request(b).unwrap()
            })
            .collect()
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
            panic!("an invoice row asks over the System target only")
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
            body: br#"{"written":1}"#.to_vec(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
}

/// One request of the route.
struct Req<'a> {
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    if_match: Option<&'a str>,
    key: Option<&'a str>,
    body: &'a [u8],
}

fn create_req<'a>(path: &'a str, body: &'a [u8]) -> Req<'a> {
    Req {
        method: "POST",
        path,
        query: None,
        if_match: None,
        key: Some(KEY),
        body,
    }
}

fn get_req<'a>(path: &'a str, query: Option<&'a str>) -> Req<'a> {
    Req {
        method: "GET",
        path,
        query,
        if_match: None,
        key: None,
        body: b"",
    }
}

fn finalize_req<'a>(path: &'a str, query: Option<&'a str>) -> Req<'a> {
    Req {
        method: "POST",
        path,
        query,
        if_match: Some("\"r1\""),
        key: Some(KEY),
        body: b"{}",
    }
}

struct Run {
    r: Result<Routed, Refused>,
    h: Arc<Cp023>,
    s: Arc<Storage>,
}

impl Run {
    fn seen(&self) -> Vec<DispatchRequest> {
        self.h.seen.lock().unwrap().clone()
    }
    /// The one outer request the handler received.
    fn outer(&self) -> DispatchRequest {
        let seen = self.seen();
        let [o] = seen.as_slice() else {
            panic!("{} outer requests", seen.len())
        };
        o.clone()
    }
    fn asked_actions(&self) -> Vec<String> {
        self.s
            .asked
            .lock()
            .unwrap()
            .iter()
            .map(|rq| rq.action.as_str().to_owned())
            .collect()
    }
}

/// One run of `req` for `session` against storage answering `script`, CP-023 relaying `plan`.
fn run(
    session: &VerifiedClusterSession,
    req: &Req<'_>,
    script: Vec<SystemAnswer>,
    plan: Vec<Build>,
) -> Run {
    let (row, params) = nv_stx_mgmt_api::route::resolve(req.method, req.path).unwrap();
    let input = RouteInput {
        row,
        path: req.path,
        params: &params,
        if_match: Ok(req.if_match),
        idempotency_key: Ok(req.key),
        body: req.body,
        query: req.query,
    };
    let h = Arc::new(Cp023 {
        plan,
        ..Cp023::default()
    });
    let s = Arc::new(Storage {
        script,
        asked: Mutex::new(Vec::new()),
        forwards: Mutex::new(Vec::new()),
    });
    let d = ClusterDispatch::new(
        Arc::clone(&h) as Arc<dyn RouteHandler>,
        Arc::clone(&s) as Arc<dyn StorageScc>,
    );
    let r = d.run(session, never, &input, &rid());
    Run { r, h, s }
}

/// The whole administrative key of tenant A's Invoice `id` (family 0x1C), hex.
fn invoice_key(id: &[u8; 16]) -> String {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT_A), FAMILY).unwrap();
    k.id(id).unwrap();
    hex(&k.finish().unwrap())
}

/// A `records.commit` body of family-0x1C writes (the value need not be valid for the agent's check).
fn commit_body(writes: &[([u8; 16], WriteKind)]) -> Vec<u8> {
    serde_json::to_vec(&RecordsCommit {
        writes: writes
            .iter()
            .map(|(id, kind)| RecordWrite {
                family: FAMILY,
                key: invoice_key(id),
                value: "00".to_owned(),
                kind: *kind,
                expected_revision: (*kind == WriteKind::Replace).then_some(1),
            })
            .collect(),
        ack: None,
    })
    .unwrap()
}

/// A nested request carrying the outer's request ID, fields 4, 9 and 14 and its chain byte for byte, as CP-023 builds
/// it (field 3 unset).
fn nested(outer: &DispatchRequest, operation: &str, body: Vec<u8>) -> DispatchRequest {
    DispatchRequest {
        request_id: outer.request_id.clone(),
        operation: operation.into(),
        target_chain: outer.target_chain.clone(),
        principal: outer.principal.clone(),
        idempotency: outer.idempotency.clone(),
        body,
        deadline_unix_ms: outer.deadline_unix_ms,
        principal_state_generation: outer.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// The one InvoiceId the outer dispatch was lent.
fn lent_of(outer: &DispatchRequest) -> [u8; 16] {
    outer.lent_one(u32::from(INVOICE_KIND)).unwrap()
}

/// A nested commit of family-0x1C writes, `ids` choosing each write's ID from the outer.
fn commit_of(
    ids: impl Fn(&DispatchRequest) -> Vec<([u8; 16], WriteKind)> + Send + Sync + 'static,
) -> Build {
    Box::new(move |o| nested(o, OPERATION_RECORDS_COMMIT, commit_body(&ids(o))))
}

fn is_forwarded(a: &NestedAnswer) -> bool {
    matches!(a, NestedAnswer::Respond(Ok(_)))
}

fn is_capability_denied(a: &NestedAnswer) -> bool {
    matches!(a, NestedAnswer::Respond(Err(c)) if *c == DENIED_CODE)
}

/// Asserts `o`'s chain is `[Tenant(TENANT_A), Namespace(NS)]`.
fn assert_invoice_chain(o: &DispatchRequest) {
    let chain: Vec<(i32, &[u8])> = o
        .target_chain
        .iter()
        .map(|s| (s.kind, s.id.as_slice()))
        .collect();
    assert_eq!(
        chain,
        vec![
            (ScopeKind::Tenant as i32, TENANT_A.as_slice()),
            (ScopeKind::Namespace as i32, NS.as_slice()),
        ]
    );
}

// ---- 6: the row mapping (unit) ----

/// The three rows are system-principal tenant rows (not System rows), each mapped to its own catalogue action, and the
/// agent's names are CP-023's and the registry's.
#[test]
fn s420p3_the_invoice_rows_map_to_their_catalogue_actions() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let rows = [
        (
            "POST",
            create_path(&a),
            OP_TENANT_BILLING_INVOICES_CREATE,
            ACTION_TENANTS_BILLING_INVOICES_CREATE,
            "mgmt:tenants.billing.invoices.create",
        ),
        (
            "GET",
            get_path(&a, &inv),
            OP_TENANT_BILLING_INVOICES_GET,
            ACTION_TENANTS_BILLING_INVOICES_GET,
            "mgmt:tenants.billing.invoices.get",
        ),
        (
            "POST",
            finalize_path(&a, &inv),
            OP_TENANT_BILLING_INVOICES_FINALIZE,
            ACTION_TENANTS_BILLING_INVOICES_FINALIZE,
            "mgmt:tenants.billing.invoices.finalize",
        ),
    ];
    for (method, path, op, action, spelled) in rows {
        let (row, _) = nv_stx_mgmt_api::route::resolve(method, &path).unwrap();
        assert_eq!(row.operation.0, op, "{path}");
        assert!(super::is_system_tenant_row(row), "{op}");
        assert!(super::is_invoice_row(row), "{op}");
        assert!(!super::is_system_row(row), "{op}");
        assert_eq!(super::system_tenant_action(row), Some(action), "{op}");
        assert_eq!(action, spelled);
        // the registry row's action selector names the same action
        assert_eq!(
            row.action,
            nv_stx_mgmt_api::route::ActionSelector::Fixed(nv_stx_mgmt_api::route::ActionName(
                spelled
            )),
            "{op}"
        );
    }
    // CP-023's names
    use nv_stx_cp_023_admin::billing::invoice_route;
    assert_eq!(
        OP_TENANT_BILLING_INVOICES_CREATE,
        invoice_route::CREATE_OPERATION
    );
    assert_eq!(OP_TENANT_BILLING_INVOICES_GET, invoice_route::GET_OPERATION);
    assert_eq!(
        OP_TENANT_BILLING_INVOICES_FINALIZE,
        invoice_route::FINALIZE_OPERATION
    );
    assert_eq!(PARAM_INVOICE_ID, invoice_route::PARAM_INVOICE_ID);
    // PRESERVE: the usage read is not an invoice row and no other row is mapped to an invoice action
    let (usage, _) =
        nv_stx_mgmt_api::route::resolve("GET", &format!("/v1/tenants/{a}/billing/usage")).unwrap();
    assert!(!super::is_invoice_row(usage));
    assert!(!super::is_system_tenant_row(usage));
}

/// The static lend table: exactly the create row, one InvoiceId (0x0095) for family 0x1C's `invoice_id`; the
/// production draw serves that kind with fresh non-zero IDs. (S4.20 P4a: the table's two further rows, the credit-note
/// and payment-record creates', are pinned in `billing_docs_tests`; no other row lends family 0x1C.)
#[test]
fn s420p3_the_route_lend_table_lends_one_invoice_id_to_the_create_only() {
    let invoice_rows: Vec<_> = ROUTE_LEND
        .iter()
        .filter(|(_, l)| l.family == FAMILY || l.kind == INVOICE_KIND)
        .collect();
    let [(op, lend)] = invoice_rows.as_slice() else {
        panic!("{} invoice lend rows", invoice_rows.len())
    };
    let (op, lend) = (*op, *lend);
    assert_eq!(op, OP_TENANT_BILLING_INVOICES_CREATE);
    assert_eq!(lend.kind, INVOICE_KIND);
    assert_eq!(lend.kind, <InvoiceKind as IdKind>::KIND_CODE);
    assert_eq!(
        (lend.count, lend.family, lend.component),
        (1, FAMILY, "invoice_id")
    );
    let a = super::super::super::provider_tick::os_lend(INVOICE_KIND).unwrap();
    let b = super::super::super::provider_tick::os_lend(INVOICE_KIND).unwrap();
    assert_ne!(a, [0; 16]);
    assert_ne!(a, b);
}

// ---- 1: the create's ALLOW and its lend ----

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator (storage's System ALLOW for `mgmt:tenants.billing.invoices.create`)
/// drafts an invoice: the outer reaching CP-023 has the chain `[Tenant(path), Namespace(body)]`, field 9 set, field 14
/// the session's generation, the body as sent, no path parameter, and exactly one `LentIds {0x0095, [one non-zero
/// 16-byte ID]}`; storage's evaluate was asked for that action alone. A second dispatch is lent another ID.
#[test]
fn s420p3_allow_a_super_admins_create_is_lent_one_invoice_id() {
    let path = create_path(&tn(TENANT_A));
    let body = create_body();
    let r = run(
        &system_session(),
        &create_req(&path, &body),
        vec![allow()],
        Vec::new(),
    );
    assert_eq!(
        r.r.as_ref().unwrap(),
        &Routed::Ok(200, b"{}".to_vec(), Some(1))
    );
    let o = r.outer();
    assert_eq!(o.operation, OP_TENANT_BILLING_INVOICES_CREATE);
    assert_invoice_chain(&o);
    assert!(o.path_params.is_empty());
    assert!(o.query.is_empty());
    assert_eq!(o.body, body);
    assert!(o.idempotency.is_some(), "field 9 is set");
    assert_eq!(o.principal_state_generation, PSG);
    let p = o.principal.as_ref().unwrap().to_domain().unwrap();
    assert_eq!(p.home, PrincipalHome::System);
    let [l] = o.lent_ids.as_slice() else {
        panic!("{} lent kinds", o.lent_ids.len())
    };
    assert_eq!(l.kind, u32::from(INVOICE_KIND));
    let [id] = l.ids.as_slice() else {
        panic!("{} lent ids", l.ids.len())
    };
    assert_eq!(id.len(), 16);
    assert_ne!(id.as_slice(), [0u8; 16].as_slice());
    assert!(dispatch::check_request(&o).is_ok());
    assert_eq!(
        r.asked_actions(),
        vec!["mgmt:tenants.billing.invoices.create".to_owned()]
    );
    let asked = r.s.asked.lock().unwrap();
    assert_eq!(asked[0].cluster, ClusterId::from_bytes(CLUSTER).unwrap());
    assert_eq!(
        asked[0].principal,
        PrincipalId::from_bytes(PRINCIPAL).unwrap()
    );
    drop(asked);
    // a second dispatch draws its own
    let again = run(
        &system_session(),
        &create_req(&path, &body),
        vec![allow()],
        Vec::new(),
    );
    assert_ne!(lent_of(&again.outer()), lent_of(&o));
}

// ---- 2: the relay's lend check ----

/// SEAM-16 INV-EXT-14 ALLOW/DENY in one create dispatch: a nested commit inserting 0x1C with the lent ID is forwarded
/// to storage once, byte for byte; a second inserting the same lent ID and one naming an ID that was not lent are each
/// `EXT_CAPABILITY_DENIED` with nothing forwarded.
#[test]
fn s420p3_relay_forwards_the_lent_insert_once_and_refuses_reuse_and_foreign_ids() {
    let path = create_path(&tn(TENANT_A));
    let body = create_body();
    let plan = vec![
        commit_of(|o| vec![(lent_of(o), WriteKind::Insert)]),
        commit_of(|o| vec![(lent_of(o), WriteKind::Insert)]),
        commit_of(|_| vec![(FOREIGN, WriteKind::Insert)]),
    ];
    let r = run(
        &system_session(),
        &create_req(&path, &body),
        vec![allow()],
        plan,
    );
    assert!(r.r.is_ok(), "{:?}", r.r);
    let o = r.outer();
    let relayed = r.h.relayed.lock().unwrap();
    assert_eq!(relayed.len(), 3);
    assert!(is_forwarded(&relayed[0]), "{:?}", relayed[0]);
    assert!(is_capability_denied(&relayed[1]), "{:?}", relayed[1]);
    assert!(is_capability_denied(&relayed[2]), "{:?}", relayed[2]);
    let fwd = r.s.forwarded();
    let [f] = fwd.as_slice() else {
        panic!("{} forwarded", fwd.len())
    };
    assert_eq!(f.operation, OPERATION_RECORDS_COMMIT);
    assert_eq!(
        f.body,
        commit_body(&[(lent_of(&o), WriteKind::Insert)]),
        "relayed byte for byte"
    );
}

/// SEAM-16 INV-EXT-14 DENY then ALLOW: a commit inserting the lent ID twice is refused with nothing forwarded and
/// consumes nothing, so the single insert after it is forwarded.
#[test]
fn s420p3_relay_refuses_the_lent_id_twice_in_one_commit_and_consumes_nothing() {
    let path = create_path(&tn(TENANT_A));
    let body = create_body();
    let plan = vec![
        commit_of(|o| {
            vec![
                (lent_of(o), WriteKind::Insert),
                (lent_of(o), WriteKind::Insert),
            ]
        }),
        commit_of(|o| vec![(lent_of(o), WriteKind::Insert)]),
    ];
    let r = run(
        &system_session(),
        &create_req(&path, &body),
        vec![allow()],
        plan,
    );
    assert!(r.r.is_ok(), "{:?}", r.r);
    let relayed = r.h.relayed.lock().unwrap();
    assert!(is_capability_denied(&relayed[0]), "{:?}", relayed[0]);
    assert!(is_forwarded(&relayed[1]), "{:?}", relayed[1]);
    assert_eq!(r.s.forwarded().len(), 1);
}

/// SEAM-16 INV-EXT-14 DENY: only the agent lends: a nested request carrying field 16 is a violation, nothing forwarded.
#[test]
fn s420p3_relay_a_nested_request_carrying_lent_ids_is_a_violation() {
    let path = create_path(&tn(TENANT_A));
    let body = create_body();
    let plan: Vec<Build> = vec![Box::new(|o| {
        let mut n = nested(
            o,
            OPERATION_RECORDS_COMMIT,
            commit_body(&[(lent_of(o), WriteKind::Insert)]),
        );
        n.lent_ids = o.lent_ids.clone();
        n
    })];
    let r = run(
        &system_session(),
        &create_req(&path, &body),
        vec![allow()],
        plan,
    );
    let relayed = r.h.relayed.lock().unwrap();
    assert!(
        matches!(relayed[0], NestedAnswer::Violation(_)),
        "{:?}",
        relayed[0]
    );
    assert!(r.s.forwarded().is_empty());
}

/// SEAM-16 INV-EXT-14 DENY/PRESERVE on the reads and the finalize (no lend): a nested 0x1C insert is
/// `EXT_CAPABILITY_DENIED` with nothing forwarded, while a nested 0x1C replace (a compare-and-set, storage's to check)
/// is forwarded.
#[test]
fn s420p3_relay_without_a_lend_refuses_an_insert_and_forwards_a_replace() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let q = ns_query();
    let get = get_path(&a, &inv);
    let fin = finalize_path(&a, &inv);
    for req in [get_req(&get, Some(&q)), finalize_req(&fin, Some(&q))] {
        let plan = vec![
            commit_of(|_| vec![(INVOICE, WriteKind::Insert)]),
            commit_of(|_| vec![(INVOICE, WriteKind::Replace)]),
        ];
        let r = run(&system_session(), &req, vec![allow()], plan);
        assert!(r.r.is_ok(), "{}: {:?}", req.path, r.r);
        assert!(r.outer().lent_ids.is_empty(), "{}", req.path);
        let relayed = r.h.relayed.lock().unwrap();
        assert!(
            is_capability_denied(&relayed[0]),
            "{}: {:?}",
            req.path,
            relayed[0]
        );
        assert!(is_forwarded(&relayed[1]), "{}: {:?}", req.path, relayed[1]);
        let fwd = r.s.forwarded();
        let [f] = fwd.as_slice() else {
            panic!("{}: {} forwarded", req.path, fwd.len())
        };
        assert_eq!(f.body, commit_body(&[(INVOICE, WriteKind::Replace)]));
    }
}

// ---- 3: the get and the finalize ----

/// ALLOW: the get and the finalize carry `[Tenant(path), Namespace(query)]`, `{invoice_id}` as the one path parameter
/// in its canonical text, no lent IDs and no query (the namespace word is consumed); the finalize's If-Match "r1" is 1
/// and its field 9 is set, the get's unset; storage was asked for the row's own action.
#[test]
fn s420p3_allow_get_and_finalize_carry_the_namespace_and_the_invoice() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let q = ns_query();
    let get = get_path(&a, &inv);
    let fin = finalize_path(&a, &inv);
    for (req, op, mutating) in [
        (
            get_req(&get, Some(&q)),
            OP_TENANT_BILLING_INVOICES_GET,
            false,
        ),
        (
            finalize_req(&fin, Some(&q)),
            OP_TENANT_BILLING_INVOICES_FINALIZE,
            true,
        ),
    ] {
        let r = run(&system_session(), &req, vec![allow()], Vec::new());
        assert!(r.r.is_ok(), "{op}: {:?}", r.r);
        let o = r.outer();
        assert_eq!(o.operation, op);
        assert_invoice_chain(&o);
        let params: Vec<(&str, &str)> = o
            .path_params
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(params, vec![(PARAM_INVOICE_ID, inv.as_str())], "{op}");
        assert!(o.lent_ids.is_empty(), "{op}");
        assert!(o.query.is_empty(), "{op}");
        assert_eq!(o.idempotency.is_some(), mutating, "{op}");
        assert_eq!(o.if_match, mutating.then_some(1), "{op}");
        assert!(dispatch::check_request(&o).is_ok(), "{op}");
        assert_eq!(r.asked_actions(), vec![format!("mgmt:{op}")]);
    }
}

/// SEAM-17 INV-MGT-11 / SEAM-20 INV-ERR-24 DENY: the finalize without If-Match is 428 and without a key is the key
/// refusal, before storage is asked and with nothing sent (the ALLOW above carries both).
#[test]
fn s420p3_deny_a_finalize_without_if_match_or_key_sends_nothing() {
    let fin = finalize_path(&tn(TENANT_A), &inv_text());
    let q = ns_query();
    let no_if_match = Req {
        if_match: None,
        ..finalize_req(&fin, Some(&q))
    };
    let no_key = Req {
        key: None,
        ..finalize_req(&fin, Some(&q))
    };
    for (req, want) in [
        (no_if_match, Refused::Code(err::ERR_PRECONDITION_REQUIRED)),
        (no_key, Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED)),
    ] {
        let r = run(&system_session(), &req, vec![allow()], Vec::new());
        assert_eq!(r.r.as_ref().unwrap_err(), &want);
        assert_eq!(r.s.asks(), 0);
        assert!(r.seen().is_empty());
    }
}

/// DENY, nothing sent and storage asked nothing: on the get and the finalize another query word (alone, beside the
/// namespace, or a repeated namespace) is `MGT_FIELD_INVALID` naming the query; a missing or unparseable namespace, an
/// unparseable invoice or tenant is `AUZ_DENIED`; on the create a body without a parseable `namespace_id` is
/// `AUZ_DENIED`.
#[test]
fn s420p3_deny_a_malformed_query_namespace_invoice_or_tenant_sends_nothing() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let ns = ns_text();
    let get = get_path(&a, &inv);
    let fin = finalize_path(&a, &inv);
    let bad_inv_get = get_path(&a, "iv_not-an-invoice");
    let bad_inv_fin = finalize_path(&a, "iv_not-an-invoice");
    let bad_tn_get = get_path("tn_not-a-tenant", &inv);
    let good = ns_query();
    let extra = format!("namespace_id={ns}&limit=1");
    let twice = format!("namespace_id={ns}&namespace_id={ns}");
    let field = || Refused::Field(dispatch::ParamsField::Query.path());
    let denied = || Refused::Code(auz::AUZ_DENIED);
    for (path, fin_row) in [(get.as_str(), false), (fin.as_str(), true)] {
        let cases = [
            (Some("limit=1"), field()),
            (Some(extra.as_str()), field()),
            (Some(twice.as_str()), field()),
            (None, denied()),
            (Some("namespace_id=ns_not-a-namespace"), denied()),
        ];
        for (query, want) in cases {
            let req = if fin_row {
                finalize_req(path, query)
            } else {
                get_req(path, query)
            };
            let r = run(&system_session(), &req, vec![allow()], Vec::new());
            assert_eq!(r.r.as_ref().unwrap_err(), &want, "{path} {query:?}");
            assert_eq!(r.s.asks(), 0, "{path} {query:?}");
            assert!(r.seen().is_empty());
        }
    }
    for req in [
        get_req(&bad_inv_get, Some(&good)),
        finalize_req(&bad_inv_fin, Some(&good)),
        get_req(&bad_tn_get, Some(&good)),
    ] {
        let r = run(&system_session(), &req, vec![allow()], Vec::new());
        assert_eq!(r.r.as_ref().unwrap_err(), &denied(), "{}", req.path);
        assert_eq!(r.s.asks(), 0, "{}", req.path);
        assert!(r.seen().is_empty());
    }
    let create = create_path(&a);
    for body in [
        b"{}".as_slice(),
        b"not json".as_slice(),
        br#"{"namespace_id":"ns_not-a-namespace"}"#.as_slice(),
        br#"{"namespace_id":7}"#.as_slice(),
    ] {
        let r = run(
            &system_session(),
            &create_req(&create, body),
            vec![allow()],
            Vec::new(),
        );
        assert_eq!(
            r.r.as_ref().unwrap_err(),
            &denied(),
            "{}",
            String::from_utf8_lossy(body)
        );
        assert_eq!(r.s.asks(), 0);
        assert!(r.seen().is_empty());
    }
}

// ---- 4: a system principal storage does not allow ----

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY: a system principal whose evaluate answers CONCEALED (not a super
/// administrator) gets 403 `AUZ_DENIED` on the create, the get and the finalize, nothing sent to CP-023 and no ID lent.
#[test]
fn s420p3_deny_a_system_principal_storage_conceals_on_every_invoice_row() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let q = ns_query();
    let create = create_path(&a);
    let body = create_body();
    let get = get_path(&a, &inv);
    let fin = finalize_path(&a, &inv);
    for (req, op) in [
        (
            create_req(&create, &body),
            OP_TENANT_BILLING_INVOICES_CREATE,
        ),
        (get_req(&get, Some(&q)), OP_TENANT_BILLING_INVOICES_GET),
        (
            finalize_req(&fin, Some(&q)),
            OP_TENANT_BILLING_INVOICES_FINALIZE,
        ),
    ] {
        let r = run(
            &system_session(),
            &req,
            vec![SystemAnswer::Concealed],
            vec![commit_of(|_| vec![(INVOICE, WriteKind::Replace)])],
        );
        assert_eq!(
            r.r.as_ref().unwrap_err(),
            &Refused::Code(auz::AUZ_DENIED),
            "{op}"
        );
        assert_eq!(r.asked_actions(), vec![format!("mgmt:{op}")]);
        assert!(r.seen().is_empty(), "{op}: nothing sent");
        assert!(r.s.forwarded().is_empty(), "{op}");
    }
}

// ---- 5: a tenant-home principal ----

/// SEAM-14 INV-AUZ-17 / SEAM-03 INV-MD-02 DENY: a tenant-home principal of tenant A is `AUZ_DENIED` on tenant A's path
/// and the concealed not-found on tenant B's, on all three rows, with storage never asked and nothing sent.
#[test]
fn s420p3_deny_a_tenant_home_principal_own_tenant_denied_other_concealed() {
    let inv = inv_text();
    let q = ns_query();
    let body = create_body();
    for (tenant, want) in [
        (TENANT_A, Refused::Code(auz::AUZ_DENIED)),
        (TENANT_B, Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
    ] {
        let t = tn(tenant);
        let create = create_path(&t);
        let get = get_path(&t, &inv);
        let fin = finalize_path(&t, &inv);
        for req in [
            create_req(&create, &body),
            get_req(&get, Some(&q)),
            finalize_req(&fin, Some(&q)),
        ] {
            let r = run(&tenant_session(TENANT_A), &req, vec![allow()], Vec::new());
            assert_eq!(r.r.as_ref().unwrap_err(), &want, "{}", req.path);
            assert_eq!(r.s.asks(), 0, "{}: storage never asked", req.path);
            assert!(r.seen().is_empty(), "{}: nothing sent", req.path);
        }
    }
}

// ---- 6: (S4.20 P4b1) the discard row and the get's page ----

fn discard_path(t: &str, inv: &str) -> String {
    format!("/v1/tenants/{t}/billing/invoices/{inv}/discard")
}

/// ALLOW: the discard row is a system-principal tenant row mapped to `mgmt:tenants.billing.invoices.discard` (the
/// catalogue's, the registry's and CP-023's name); a super administrator's discard carries `[Tenant(path),
/// Namespace(query)]`, the invoice as field 6, If-Match 1, its key binding, no lent ID and no field 7, after storage
/// was asked for the discard action. DENY (nothing sent, storage asked nothing): no If-Match, no key, a query word past
/// the namespace.
#[test]
fn s420p4b1_allow_a_super_admins_discard_carries_the_invoice_if_match_and_key() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let path = discard_path(&a, &inv);
    let (row, _) = nv_stx_mgmt_api::route::resolve("POST", &path).unwrap();
    assert_eq!(row.operation.0, super::OP_TENANT_BILLING_INVOICES_DISCARD);
    assert!(super::is_system_tenant_row(row) && super::is_invoice_row(row));
    assert!(!super::is_system_row(row));
    assert_eq!(
        super::system_tenant_action(row),
        Some(nv_stx_auth::catalogue::ACTION_TENANTS_BILLING_INVOICES_DISCARD)
    );
    assert_eq!(
        nv_stx_auth::catalogue::ACTION_TENANTS_BILLING_INVOICES_DISCARD,
        "mgmt:tenants.billing.invoices.discard"
    );
    assert_eq!(
        super::OP_TENANT_BILLING_INVOICES_DISCARD,
        nv_stx_cp_023_admin::billing::invoice_route::DISCARD_OPERATION
    );
    let q = ns_query();
    let r = run(
        &system_session(),
        &finalize_req(&path, Some(&q)),
        vec![allow()],
        Vec::new(),
    );
    assert!(r.r.is_ok(), "{:?}", r.r);
    let o = r.outer();
    assert_eq!(o.operation, super::OP_TENANT_BILLING_INVOICES_DISCARD);
    assert_invoice_chain(&o);
    let params: Vec<(&str, &str)> = o
        .path_params
        .iter()
        .map(|p| (p.name.as_str(), p.value.as_str()))
        .collect();
    assert_eq!(params, vec![(PARAM_INVOICE_ID, inv.as_str())]);
    assert!(o.lent_ids.is_empty() && o.query.is_empty());
    assert!(o.idempotency.is_some());
    assert_eq!(o.if_match, Some(1));
    assert_eq!(
        r.asked_actions(),
        vec!["mgmt:tenants.billing.invoices.discard".to_owned()]
    );
    let page = format!("{q}&page=1");
    for (req, want) in [
        (
            Req {
                if_match: None,
                ..finalize_req(&path, Some(&q))
            },
            Refused::Code(err::ERR_PRECONDITION_REQUIRED),
        ),
        (
            Req {
                key: None,
                ..finalize_req(&path, Some(&q))
            },
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            finalize_req(&path, Some(&page)),
            Refused::Field(dispatch::ParamsField::Query.path()),
        ),
    ] {
        let r = run(&system_session(), &req, vec![allow()], Vec::new());
        assert_eq!(r.r.as_ref().unwrap_err(), &want);
        assert_eq!(r.s.asks(), 0);
        assert!(r.seen().is_empty());
    }
}

/// SEAM-14 INV-AUZ-17 DENY on the discard: a system principal storage conceals (not a super administrator) is
/// `AUZ_DENIED` with nothing sent; a tenant-home principal is `AUZ_DENIED` on its own tenant and the concealed
/// not-found on another's, storage never asked.
#[test]
fn s420p4b1_deny_a_discard_by_a_non_super_admin_or_a_tenant_principal() {
    let inv = inv_text();
    let q = ns_query();
    let path = discard_path(&tn(TENANT_A), &inv);
    let r = run(
        &system_session(),
        &finalize_req(&path, Some(&q)),
        vec![SystemAnswer::Concealed],
        Vec::new(),
    );
    assert_eq!(r.r.as_ref().unwrap_err(), &Refused::Code(auz::AUZ_DENIED));
    assert_eq!(
        r.asked_actions(),
        vec!["mgmt:tenants.billing.invoices.discard".to_owned()]
    );
    assert!(r.seen().is_empty() && r.s.forwarded().is_empty());
    for (tenant, want) in [
        (TENANT_A, Refused::Code(auz::AUZ_DENIED)),
        (TENANT_B, Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
    ] {
        let p = discard_path(&tn(tenant), &inv);
        let r = run(
            &tenant_session(TENANT_A),
            &finalize_req(&p, Some(&q)),
            vec![allow()],
            Vec::new(),
        );
        assert_eq!(r.r.as_ref().unwrap_err(), &want, "{p}");
        assert_eq!(r.s.asks(), 0, "{p}: storage never asked");
        assert!(r.seen().is_empty(), "{p}: nothing sent");
    }
}

/// ALLOW: the invoice get's optional `page` rides as the one field-7 word, canonical. DENY (the query field error,
/// nothing sent): a non-canonical, a three-digit or a non-numeric page, a repeated page, and a page on the finalize.
#[test]
fn s420p4b1_the_invoice_get_carries_its_page_word() {
    let a = tn(TENANT_A);
    let inv = inv_text();
    let get = get_path(&a, &inv);
    for p in ["0", "3", "99"] {
        let q = format!("{}&page={p}", ns_query());
        let r = run(
            &system_session(),
            &get_req(&get, Some(&q)),
            vec![allow()],
            Vec::new(),
        );
        assert!(r.r.is_ok(), "{p}: {:?}", r.r);
        let o = r.outer();
        let query: Vec<(&str, &str)> = o
            .query
            .iter()
            .map(|w| (w.name.as_str(), w.value.as_str()))
            .collect();
        assert_eq!(query, vec![(super::QUERY_PAGE, p)]);
        assert_eq!(
            super::QUERY_PAGE,
            nv_stx_cp_023_admin::billing::invoice_route::QUERY_PAGE
        );
    }
    let fin = finalize_path(&a, &inv);
    let field = || Refused::Field(dispatch::ParamsField::Query.path());
    for (path, query, fin_row) in [
        (&get, format!("{}&page=03", ns_query()), false),
        (&get, format!("{}&page=100", ns_query()), false),
        (&get, format!("{}&page=x", ns_query()), false),
        (&get, format!("{}&page=", ns_query()), false),
        (&get, format!("{}&page=1&page=2", ns_query()), false),
        (&fin, format!("{}&page=1", ns_query()), true),
    ] {
        let req = if fin_row {
            finalize_req(path, Some(&query))
        } else {
            get_req(path, Some(&query))
        };
        let r = run(&system_session(), &req, vec![allow()], Vec::new());
        assert_eq!(r.r.as_ref().unwrap_err(), &field(), "{query}");
        assert_eq!(r.s.asks(), 0, "{query}");
        assert!(r.seen().is_empty(), "{query}");
    }
}
