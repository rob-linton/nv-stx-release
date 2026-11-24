//! (S4.20 P4a) The tenant's credit-note and payment-record rows at the agent's dispatch core:
//! `tenants.billing.credit_notes.{create,get}` and `tenants.billing.payment_records.{create,get}` for a system principal
//! after storage's System `ALLOW` (the chain `[Tenant(path), Namespace]`, the record's ID as field 6), each create's
//! lend of one CreditNoteId (0x0097) or PaymentRecordId (0x0098) (field 16, `ROUTE_LEND`), the relay's lend check of
//! nested `records.commit` inserts of family 0x1E, and the route operation the relay names in the forward's origin.
//! Every DENY is paired with the ALLOW it must not disturb; each DENY sends nothing to CP-023, and the ones refused
//! before authorization ask storage nothing either.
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
    ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE, ACTION_TENANTS_BILLING_CREDIT_NOTES_GET,
    ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE, ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET,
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
    ClusterId, CredentialId, CreditNoteId, CreditNoteKind, IdKind, NamespaceId, PaymentRecordId,
    PaymentRecordKind, PrincipalId, RequestId, TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use prost::Message as _;

use super::super::super::cluster_session::{SccFailure, StorageScc};
use super::super::{
    ClusterDispatch, ROUTE_LEND, Refused, RouteFailure, RouteHandler, RouteInput, Routed,
};
use super::{
    OP_TENANT_BILLING_CREDIT_NOTES_CREATE, OP_TENANT_BILLING_CREDIT_NOTES_GET,
    OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE, OP_TENANT_BILLING_PAYMENT_RECORDS_GET,
    PARAM_CREDIT_NOTE_ID, PARAM_PAYMENT_RECORD_ID,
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
const DOC: [u8; 16] = [0x1E; 16];
/// An ID no dispatch was lent.
const FOREIGN: [u8; 16] = [0xEE; 16];
/// The BillingDocument administrative family (SEAM-03 0x1E).
const FAMILY: u8 = 0x1E;
/// SEAM-02's CreditNoteId and PaymentRecordId kind codes, written out as independent oracles of the `KIND_CODE`s.
const CREDIT_NOTE_KIND: u16 = 0x0097;
const PAYMENT_KIND: u16 = 0x0098;
/// The BillingDocument doc kinds (SEAM-25 §3.24): 2 a credit note, 3 a payment record.
const DOC_CREDIT_NOTE: u8 = 2;
const DOC_PAYMENT: u8 = 3;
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

fn cn_text() -> String {
    CreditNoteId::from_bytes(DOC).unwrap().to_text()
}

fn py_text() -> String {
    PaymentRecordId::from_bytes(DOC).unwrap().to_text()
}

fn ns_query() -> String {
    format!("namespace_id={}", ns_text())
}

/// (S4.20 P4b1) The document's invoice (its key is per invoice).
const INVOICE: [u8; 16] = [0x95; 16];

fn ix_text() -> String {
    nv_stx_types::id::InvoiceId::from_bytes(INVOICE)
        .unwrap()
        .to_text()
}

/// (S4.20 P4b1) A document get's query: the namespace and the document's invoice.
fn doc_query() -> String {
    format!("{}&invoice_id={}", ns_query(), ix_text())
}

/// One of the two document kinds' rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doc {
    CreditNote,
    Payment,
}

impl Doc {
    const BOTH: [Self; 2] = [Self::CreditNote, Self::Payment];
    fn collection(self) -> &'static str {
        match self {
            Self::CreditNote => "credit-notes",
            Self::Payment => "payment-records",
        }
    }
    fn create_op(self) -> &'static str {
        match self {
            Self::CreditNote => OP_TENANT_BILLING_CREDIT_NOTES_CREATE,
            Self::Payment => OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE,
        }
    }
    fn get_op(self) -> &'static str {
        match self {
            Self::CreditNote => OP_TENANT_BILLING_CREDIT_NOTES_GET,
            Self::Payment => OP_TENANT_BILLING_PAYMENT_RECORDS_GET,
        }
    }
    fn kind(self) -> u16 {
        match self {
            Self::CreditNote => CREDIT_NOTE_KIND,
            Self::Payment => PAYMENT_KIND,
        }
    }
    fn doc_kind(self) -> u8 {
        match self {
            Self::CreditNote => DOC_CREDIT_NOTE,
            Self::Payment => DOC_PAYMENT,
        }
    }
    /// How many IDs a create is lent: three for an issue (one per attempt of CP-023's `MD_CONFLICT` retry), one for a
    /// payment record.
    fn lent_count(self) -> usize {
        match self {
            Self::CreditNote => 3,
            Self::Payment => 1,
        }
    }
    fn param(self) -> &'static str {
        match self {
            Self::CreditNote => PARAM_CREDIT_NOTE_ID,
            Self::Payment => PARAM_PAYMENT_RECORD_ID,
        }
    }
    /// The canonical text of [`DOC`] as this row's ID kind.
    fn id_text(self) -> String {
        match self {
            Self::CreditNote => cn_text(),
            Self::Payment => py_text(),
        }
    }
    /// The canonical text of [`DOC`] as the OTHER document kind's ID.
    fn other_id_text(self) -> String {
        match self {
            Self::CreditNote => py_text(),
            Self::Payment => cn_text(),
        }
    }
    fn create_path(self, t: &str) -> String {
        format!("/v1/tenants/{t}/billing/{}", self.collection())
    }
    fn get_path(self, t: &str, id: &str) -> String {
        format!("/v1/tenants/{t}/billing/{}/{id}", self.collection())
    }
}

/// A create body naming the test's namespace (the rest is CP-023's to check).
fn create_body() -> Vec<u8> {
    format!(r#"{{"namespace_id":"{}"}}"#, ns_text()).into_bytes()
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
/// recording each answer), then answers a 201 with an audit reference.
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
            status: 201,
            body: b"{}".to_vec(),
            etag_revision: Some(1),
            audit_ref: T2_REF.to_vec(),
        })
    }
}

/// Storage's stand-in: answers its n-th System evaluate with `script[n]` and records each relayed forward with its
/// origin.
struct Storage {
    script: Vec<SystemAnswer>,
    asked: Mutex<Vec<SystemEvaluateRequest>>,
    forwards: Mutex<Vec<(HandlerRole, Vec<u8>, ProviderOrigin)>>,
}

impl Storage {
    fn asks(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
    fn forwarded(&self) -> Vec<(DispatchRequest, ProviderOrigin)> {
        self.forwards
            .lock()
            .unwrap()
            .iter()
            .map(|(h, b, o)| {
                assert_eq!(*h, HandlerRole::Metadata);
                (dispatch::decode_request(b).unwrap(), o.clone())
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
            panic!("a billing document row asks over the System target only")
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
    key: Option<&'a str>,
    body: &'a [u8],
}

fn create_req<'a>(path: &'a str, body: &'a [u8]) -> Req<'a> {
    Req {
        method: "POST",
        path,
        query: None,
        key: Some(KEY),
        body,
    }
}

fn get_req<'a>(path: &'a str, query: Option<&'a str>) -> Req<'a> {
    Req {
        method: "GET",
        path,
        query,
        key: None,
        body: b"",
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
        if_match: Ok(None),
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

/// The whole administrative key of tenant A's BillingDocument `(doc_kind, INVOICE, id)` (family 0x1E; S4.20 P4b1: per
/// invoice), hex.
fn doc_key(doc_kind: u8, id: &[u8; 16]) -> String {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT_A), FAMILY).unwrap();
    k.u8(doc_kind);
    k.id(&INVOICE).unwrap();
    k.id(id).unwrap();
    hex(&k.finish().unwrap())
}

/// A `records.commit` body of family-0x1E writes of `doc_kind` (the value need not be valid for the agent's check).
fn commit_body(doc_kind: u8, writes: &[([u8; 16], WriteKind)]) -> Vec<u8> {
    serde_json::to_vec(&RecordsCommit {
        writes: writes
            .iter()
            .map(|(id, kind)| RecordWrite {
                family: FAMILY,
                key: doc_key(doc_kind, id),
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

/// A nested commit of family-0x1E writes of `doc_kind`, `ids` choosing each write's ID from the outer.
fn commit_of(
    doc_kind: u8,
    ids: impl Fn(&DispatchRequest) -> Vec<([u8; 16], WriteKind)> + Send + Sync + 'static,
) -> Build {
    Box::new(move |o| nested(o, OPERATION_RECORDS_COMMIT, commit_body(doc_kind, &ids(o))))
}

/// The IDs of `kind` the outer dispatch was lent, in order.
fn lent_ids(outer: &DispatchRequest, kind: u32) -> Vec<[u8; 16]> {
    outer
        .lent_ids
        .iter()
        .filter(|l| l.kind == kind)
        .flat_map(|l| l.ids.iter())
        .map(|id| <[u8; 16]>::try_from(id.as_slice()).unwrap())
        .collect()
}

fn is_forwarded(a: &NestedAnswer) -> bool {
    matches!(a, NestedAnswer::Respond(Ok(_)))
}

fn is_capability_denied(a: &NestedAnswer) -> bool {
    matches!(a, NestedAnswer::Respond(Err(c)) if *c == DENIED_CODE)
}

/// Asserts `o`'s chain is `[Tenant(TENANT_A), Namespace(NS)]`.
fn assert_chain(o: &DispatchRequest) {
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

// ---- the row mapping and the lend table (unit) ----

/// The four rows are system-principal billing tenant rows (not invoice rows, not System rows), each mapped to its own
/// catalogue action, which is the registry row's; the agent's names are CP-023's.
#[test]
fn s420p4a_the_document_rows_map_to_their_catalogue_actions() {
    let a = tn(TENANT_A);
    let rows = [
        (
            "POST",
            Doc::CreditNote.create_path(&a),
            ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE,
            "mgmt:tenants.billing.credit_notes.create",
            true,
        ),
        (
            "GET",
            Doc::CreditNote.get_path(&a, &cn_text()),
            ACTION_TENANTS_BILLING_CREDIT_NOTES_GET,
            "mgmt:tenants.billing.credit_notes.get",
            false,
        ),
        (
            "POST",
            Doc::Payment.create_path(&a),
            ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
            "mgmt:tenants.billing.payment_records.create",
            true,
        ),
        (
            "GET",
            Doc::Payment.get_path(&a, &py_text()),
            ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET,
            "mgmt:tenants.billing.payment_records.get",
            false,
        ),
    ];
    for (method, path, action, spelled, create) in rows {
        let (row, _) = nv_stx_mgmt_api::route::resolve(method, &path).unwrap();
        let op = row.operation.0;
        assert_eq!(format!("mgmt:{op}"), spelled, "{path}");
        assert!(super::is_system_tenant_row(row), "{op}");
        assert!(super::is_billing_row(row), "{op}");
        assert_eq!(super::is_billing_create(row), create, "{op}");
        assert!(!super::is_invoice_row(row), "{op}");
        assert!(!super::is_system_row(row), "{op}");
        assert_eq!(super::system_tenant_action(row), Some(action), "{op}");
        assert_eq!(action, spelled);
        assert_eq!(
            row.action,
            nv_stx_mgmt_api::route::ActionSelector::Fixed(nv_stx_mgmt_api::route::ActionName(
                spelled
            )),
            "{op}"
        );
    }
    // CP-023's names
    use nv_stx_cp_023_admin::billing::document_route;
    assert_eq!(
        OP_TENANT_BILLING_CREDIT_NOTES_CREATE,
        document_route::CREDIT_NOTE_CREATE
    );
    assert_eq!(
        OP_TENANT_BILLING_CREDIT_NOTES_GET,
        document_route::CREDIT_NOTE_GET
    );
    assert_eq!(
        OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE,
        document_route::PAYMENT_CREATE
    );
    assert_eq!(
        OP_TENANT_BILLING_PAYMENT_RECORDS_GET,
        document_route::PAYMENT_GET
    );
    assert_eq!(PARAM_CREDIT_NOTE_ID, document_route::PARAM_CREDIT_NOTE_ID);
    assert_eq!(
        PARAM_PAYMENT_RECORD_ID,
        document_route::PARAM_PAYMENT_RECORD_ID
    );
    // PRESERVE: the usage read is no billing row
    let (usage, _) =
        nv_stx_mgmt_api::route::resolve("GET", &format!("/v1/tenants/{a}/billing/usage")).unwrap();
    assert!(!super::is_billing_row(usage));
    assert!(!super::is_billing_create(usage));
}

/// The static lend table: each document create lends IDs of its own kind only (three 0x0097 to an issue, one per
/// attempt of CP-023's retry; one 0x0098 to a payment record) for family 0x1E's `doc_id`, no get lends anything, and
/// the table holds no row beyond the invoice create's, these two and (S4.20 P4b2) the adjustment, reconciliation and
/// accept rows (`p4b2::s420p4b2_the_route_lend_table_lends_each_create_one_id_and_the_accept_sixteen`); the production
/// draw serves both kinds with fresh non-zero IDs.
#[test]
fn s420p4a_the_route_lend_table_lends_one_document_id_to_each_create_only() {
    assert_eq!(ROUTE_LEND.len(), 6);
    for (doc, kind_code) in [
        (Doc::CreditNote, <CreditNoteKind as IdKind>::KIND_CODE),
        (Doc::Payment, <PaymentRecordKind as IdKind>::KIND_CODE),
    ] {
        let rows: Vec<_> = ROUTE_LEND
            .iter()
            .filter(|(op, _)| *op == doc.create_op())
            .collect();
        let [(_, lend)] = rows.as_slice() else {
            panic!("{doc:?}: {} lend rows", rows.len())
        };
        assert_eq!(lend.kind, doc.kind());
        assert_eq!(lend.kind, kind_code);
        assert_eq!(
            (lend.count, lend.family, lend.component),
            (doc.lent_count(), FAMILY, "doc_id")
        );
        if doc == Doc::CreditNote {
            assert_eq!(
                lend.count,
                nv_stx_cp_023_admin::billing::document_route::MAX_ISSUE_ATTEMPTS,
                "the issue's lend is CP-023's retry bound"
            );
        }
        assert!(!ROUTE_LEND.iter().any(|(op, _)| *op == doc.get_op()));
        let a = super::super::super::provider_tick::os_lend(doc.kind()).unwrap();
        let b = super::super::super::provider_tick::os_lend(doc.kind()).unwrap();
        assert_ne!(a, [0; 16]);
        assert_ne!(a, b);
    }
}

// ---- the creates' ALLOW, their lend and the relay ----

/// SEAM-14 INV-AUZ-22 ALLOW: a super administrator's create (storage's System ALLOW for the row's action) reaches
/// CP-023 with the chain `[Tenant(path), Namespace(body)]`, field 9 set, the body as sent, no path parameter, and
/// exactly one `LentIds {kind, [distinct non-zero 16-byte IDs]}` of the row's own kind: three for an issue, one for a
/// payment record.
#[test]
fn s420p4a_allow_a_super_admins_create_is_lent_one_id_of_its_kind() {
    let body = create_body();
    for doc in Doc::BOTH {
        let path = doc.create_path(&tn(TENANT_A));
        let r = run(
            &system_session(),
            &create_req(&path, &body),
            vec![allow()],
            Vec::new(),
        );
        assert_eq!(
            r.r.as_ref().unwrap(),
            &Routed::Ok(201, b"{}".to_vec(), Some(1)),
            "{doc:?}"
        );
        let o = r.outer();
        assert_eq!(o.operation, doc.create_op());
        assert_chain(&o);
        assert!(o.path_params.is_empty());
        assert_eq!(o.body, body);
        assert!(o.idempotency.is_some(), "field 9 is set");
        assert_eq!(o.principal_state_generation, PSG);
        let [l] = o.lent_ids.as_slice() else {
            panic!("{doc:?}: {} lent kinds", o.lent_ids.len())
        };
        assert_eq!(l.kind, u32::from(doc.kind()));
        assert_eq!(l.ids.len(), doc.lent_count(), "{doc:?}");
        let distinct: std::collections::BTreeSet<&Vec<u8>> = l.ids.iter().collect();
        assert_eq!(distinct.len(), l.ids.len());
        for id in &l.ids {
            assert_eq!(id.len(), 16);
            assert_ne!(id.as_slice(), [0u8; 16].as_slice());
        }
        assert!(dispatch::check_request(&o).is_ok());
        assert_eq!(r.asked_actions(), vec![format!("mgmt:{}", doc.create_op())]);
    }
}

/// SEAM-16 INV-EXT-14 ALLOW/DENY in one create dispatch: a nested commit inserting 0x1E with the lent ID is forwarded
/// once, byte for byte, its origin naming the OUTER route operation (storage ties the transition to it); a second
/// insert of the same lent ID and one naming an ID that was not lent are each `EXT_CAPABILITY_DENIED`, nothing
/// forwarded.
#[test]
fn s420p4a_relay_forwards_the_lent_insert_once_naming_the_route_and_refuses_reuse_and_foreign_ids()
{
    let body = create_body();
    for doc in Doc::BOTH {
        let path = doc.create_path(&tn(TENANT_A));
        let k = doc.doc_kind();
        let kind = u32::from(doc.kind());
        let lent = move |o: &DispatchRequest| lent_ids(o, kind)[0];
        let plan = vec![
            commit_of(k, move |o| vec![(lent(o), WriteKind::Insert)]),
            commit_of(k, move |o| vec![(lent(o), WriteKind::Insert)]),
            commit_of(k, |_| vec![(FOREIGN, WriteKind::Insert)]),
        ];
        let r = run(
            &system_session(),
            &create_req(&path, &body),
            vec![allow()],
            plan,
        );
        assert!(r.r.is_ok(), "{doc:?}: {:?}", r.r);
        let o = r.outer();
        let relayed = r.h.relayed.lock().unwrap();
        assert_eq!(relayed.len(), 3);
        assert!(is_forwarded(&relayed[0]), "{doc:?}: {:?}", relayed[0]);
        assert!(
            is_capability_denied(&relayed[1]),
            "{doc:?}: {:?}",
            relayed[1]
        );
        assert!(
            is_capability_denied(&relayed[2]),
            "{doc:?}: {:?}",
            relayed[2]
        );
        let fwd = r.s.forwarded();
        let [(f, origin)] = fwd.as_slice() else {
            panic!("{doc:?}: {} forwarded", fwd.len())
        };
        assert_eq!(f.operation, OPERATION_RECORDS_COMMIT);
        assert_eq!(
            f.body,
            commit_body(k, &[(lent(&o), WriteKind::Insert)]),
            "relayed byte for byte"
        );
        assert_eq!(origin.route_operation, doc.create_op());
        // storage's reader of the field takes it as the route
        let as_storage_sees_it = nv_stx_mgmt_api::scc::DispatchOrigin {
            from: Some(nv_stx_mgmt_api::scc::OriginFrom::Provider(origin.clone())),
        };
        assert_eq!(
            nv_stx_mgmt_api::scc::route_operation_of(Some(&as_storage_sees_it)),
            Some(doc.create_op())
        );
    }
}

/// SEAM-16 INV-EXT-14 ALLOW/DENY (the issue's three lent IDs, one per attempt of CP-023's `MD_CONFLICT` retry): each of
/// the three is forwarded once, in its own commit; reusing a spent one, writing two of them in one commit (which
/// consumes neither), and a fourth ID (fabricated, or drawn but never lent) are each `EXT_CAPABILITY_DENIED`, nothing
/// forwarded.
#[test]
fn s420p4a_relay_admits_the_issues_three_lent_ids_once_each_and_one_per_commit() {
    let body = create_body();
    let path = Doc::CreditNote.create_path(&tn(TENANT_A));
    let k = DOC_CREDIT_NOTE;
    let kind = u32::from(CREDIT_NOTE_KIND);
    let fourth = super::super::super::provider_tick::os_lend(CREDIT_NOTE_KIND).unwrap();
    let nth =
        move |n: usize| move |o: &DispatchRequest| vec![(lent_ids(o, kind)[n], WriteKind::Insert)];
    let plan = vec![
        commit_of(k, nth(0)),
        commit_of(k, nth(0)),
        commit_of(k, move |o| {
            let ids = lent_ids(o, kind);
            vec![(ids[1], WriteKind::Insert), (ids[2], WriteKind::Insert)]
        }),
        commit_of(k, |_| vec![(FOREIGN, WriteKind::Insert)]),
        commit_of(k, nth(1)),
        commit_of(k, nth(2)),
        commit_of(k, move |_| vec![(fourth, WriteKind::Insert)]),
        commit_of(k, nth(2)),
    ];
    let r = run(
        &system_session(),
        &create_req(&path, &body),
        vec![allow()],
        plan,
    );
    assert!(r.r.is_ok(), "{:?}", r.r);
    let o = r.outer();
    let ids = lent_ids(&o, kind);
    assert_eq!(ids.len(), 3);
    assert!(!ids.contains(&fourth) && !ids.contains(&FOREIGN));
    let relayed = r.h.relayed.lock().unwrap();
    let outcome: Vec<bool> = relayed.iter().map(is_forwarded).collect();
    assert_eq!(
        outcome,
        vec![true, false, false, false, true, true, false, false],
        "{relayed:?}"
    );
    for (i, a) in relayed.iter().enumerate().filter(|(i, _)| !outcome[*i]) {
        assert!(is_capability_denied(a), "{i}: {a:?}");
    }
    let fwd = r.s.forwarded();
    let bodies: Vec<Vec<u8>> = fwd.iter().map(|(f, _)| f.body.clone()).collect();
    assert_eq!(
        bodies,
        vec![
            commit_body(k, &[(ids[0], WriteKind::Insert)]),
            commit_body(k, &[(ids[1], WriteKind::Insert)]),
            commit_body(k, &[(ids[2], WriteKind::Insert)]),
        ]
    );
}

/// SEAM-16 INV-EXT-14 DENY: a lent ID serves only its own route: inside a credit-note create, a 0x1E insert keyed by
/// an ID the agent lends a PAYMENT create (drawn for another dispatch) is refused, and the reverse; nothing forwarded.
/// ALLOW (the twin): the dispatch's own lent ID is forwarded.
#[test]
fn s420p4a_relay_refuses_another_dispatchs_lent_id_of_the_other_kind() {
    let body = create_body();
    for (doc, other) in [
        (Doc::CreditNote, Doc::Payment),
        (Doc::Payment, Doc::CreditNote),
    ] {
        let elsewhere = super::super::super::provider_tick::os_lend(other.kind()).unwrap();
        let path = doc.create_path(&tn(TENANT_A));
        let k = doc.doc_kind();
        let kind = u32::from(doc.kind());
        let plan = vec![
            commit_of(k, move |_| vec![(elsewhere, WriteKind::Insert)]),
            commit_of(k, move |o| vec![(lent_ids(o, kind)[0], WriteKind::Insert)]),
        ];
        let r = run(
            &system_session(),
            &create_req(&path, &body),
            vec![allow()],
            plan,
        );
        let relayed = r.h.relayed.lock().unwrap();
        assert!(
            is_capability_denied(&relayed[0]),
            "{doc:?}: {:?}",
            relayed[0]
        );
        assert!(is_forwarded(&relayed[1]), "{doc:?}: {:?}", relayed[1]);
        assert_eq!(r.s.forwarded().len(), 1);
    }
}

/// SEAM-16 INV-EXT-14 DENY/PRESERVE on the gets (no lend): a nested 0x1E insert is `EXT_CAPABILITY_DENIED` with
/// nothing forwarded; a read-shaped commit of no 0x1E insert is the store's to judge and is forwarded, naming the get.
#[test]
fn s420p4a_relay_without_a_lend_refuses_a_document_insert() {
    // (S4.20 P4b1) a get names its invoice
    let q = doc_query();
    for doc in Doc::BOTH {
        let path = doc.get_path(&tn(TENANT_A), &doc.id_text());
        let k = doc.doc_kind();
        let plan = vec![
            commit_of(k, |_| vec![(DOC, WriteKind::Insert)]),
            commit_of(k, |_| vec![(DOC, WriteKind::Replace)]),
        ];
        let r = run(
            &system_session(),
            &get_req(&path, Some(&q)),
            vec![allow()],
            plan,
        );
        assert!(r.r.is_ok(), "{doc:?}: {:?}", r.r);
        assert!(r.outer().lent_ids.is_empty());
        let relayed = r.h.relayed.lock().unwrap();
        assert!(
            is_capability_denied(&relayed[0]),
            "{doc:?}: {:?}",
            relayed[0]
        );
        assert!(is_forwarded(&relayed[1]), "{doc:?}: {:?}", relayed[1]);
        let fwd = r.s.forwarded();
        let [(f, origin)] = fwd.as_slice() else {
            panic!("{doc:?}: {} forwarded", fwd.len())
        };
        assert_eq!(f.body, commit_body(k, &[(DOC, WriteKind::Replace)]));
        assert_eq!(origin.route_operation, doc.get_op());
    }
}

// ---- the gets ----

/// ALLOW: a get carries `[Tenant(path), Namespace(query)]`, the record's ID as the one path parameter in its canonical
/// text, (S4.20 P4b1) its invoice as the one field-7 word `invoice_id` in canonical text, no lent IDs and no field 9;
/// storage was asked for the row's own action. DENY (nothing sent, storage asked nothing): the other document kind's ID
/// text in the path, an unparseable ID, a missing namespace, (S4.20 P4b1) a missing or unparseable `invoice_id`
/// (AUZ_DENIED), and another or a repeated query word (the query field error).
#[test]
fn s420p4a_gets_carry_the_namespace_and_the_id_of_their_own_kind() {
    let a = tn(TENANT_A);
    let q = doc_query();
    for doc in Doc::BOTH {
        let id = doc.id_text();
        let path = doc.get_path(&a, &id);
        let r = run(
            &system_session(),
            &get_req(&path, Some(&q)),
            vec![allow()],
            Vec::new(),
        );
        assert!(r.r.is_ok(), "{doc:?}: {:?}", r.r);
        let o = r.outer();
        assert_eq!(o.operation, doc.get_op());
        assert_chain(&o);
        let params: Vec<(&str, &str)> = o
            .path_params
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(params, vec![(doc.param(), id.as_str())]);
        assert!(o.lent_ids.is_empty());
        let query: Vec<(&str, &str)> = o
            .query
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_str()))
            .collect();
        let ix = ix_text();
        assert_eq!(query, vec![("invoice_id", ix.as_str())], "field 7");
        assert!(o.idempotency.is_none());
        assert_eq!(r.asked_actions(), vec![format!("mgmt:{}", doc.get_op())]);
        let other = doc.get_path(&a, &doc.other_id_text());
        let garbage = doc.get_path(&a, "cd_not-an-id");
        let ns_only = ns_query();
        let bad_ix = format!("{}&invoice_id=ix_not-an-id", ns_query());
        let cn_as_ix = format!("{}&invoice_id={}", ns_query(), cn_text());
        for (req, why) in [
            (get_req(&other, Some(&q)), "the other kind's ID"),
            (get_req(&garbage, Some(&q)), "an unparseable ID"),
            (get_req(&path, None), "no namespace"),
            (get_req(&path, Some(&ns_only)), "no invoice_id"),
            (get_req(&path, Some(&bad_ix)), "an unparseable invoice_id"),
            (
                get_req(&path, Some(&cn_as_ix)),
                "another kind's ID as invoice_id",
            ),
        ] {
            let r = run(&system_session(), &req, vec![allow()], Vec::new());
            assert_eq!(
                r.r.as_ref().unwrap_err(),
                &Refused::Code(auz::AUZ_DENIED),
                "{doc:?}: {why}"
            );
            assert_eq!(r.s.asks(), 0, "{doc:?}: {why}");
            assert!(r.seen().is_empty(), "{doc:?}: {why}");
        }
        let twice = format!("{q}&invoice_id={}", ix_text());
        let page = format!("{q}&page=1");
        for (query, why) in [(twice, "a repeated invoice_id"), (page, "another word")] {
            let r = run(
                &system_session(),
                &get_req(&path, Some(&query)),
                vec![allow()],
                Vec::new(),
            );
            assert!(
                matches!(r.r.as_ref().unwrap_err(), Refused::Field(_)),
                "{doc:?}: {why}: {:?}",
                r.r
            );
            assert_eq!(r.s.asks(), 0, "{doc:?}: {why}");
            assert!(r.seen().is_empty(), "{doc:?}: {why}");
        }
    }
}

// ---- who may act ----

/// SEAM-14 INV-AUZ-17 / INV-AUZ-22 DENY: a system principal whose evaluate answers CONCEALED (not a super
/// administrator) gets 403 `AUZ_DENIED` on all four rows, nothing sent to CP-023 and nothing forwarded.
#[test]
fn s420p4a_deny_a_system_principal_storage_conceals_on_every_document_row() {
    let a = tn(TENANT_A);
    // (S4.20 P4b1) a get names its invoice
    let q = doc_query();
    let body = create_body();
    for doc in Doc::BOTH {
        let create = doc.create_path(&a);
        let get = doc.get_path(&a, &doc.id_text());
        for (req, op) in [
            (create_req(&create, &body), doc.create_op()),
            (get_req(&get, Some(&q)), doc.get_op()),
        ] {
            let r = run(
                &system_session(),
                &req,
                vec![SystemAnswer::Concealed],
                vec![commit_of(doc.doc_kind(), |_| {
                    vec![(DOC, WriteKind::Insert)]
                })],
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
}

/// SEAM-14 INV-AUZ-17 / SEAM-03 INV-MD-02 DENY: a tenant-home principal of tenant A is `AUZ_DENIED` on tenant A's path
/// and the concealed not-found on tenant B's, on all four rows, storage never asked and nothing sent.
#[test]
fn s420p4a_deny_a_tenant_home_principal_own_tenant_denied_other_concealed() {
    // (S4.20 P4b1) a get names its invoice
    let q = doc_query();
    let body = create_body();
    for (tenant, want) in [
        (TENANT_A, Refused::Code(auz::AUZ_DENIED)),
        (TENANT_B, Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
    ] {
        let t = tn(tenant);
        for doc in Doc::BOTH {
            let create = doc.create_path(&t);
            let get = doc.get_path(&t, &doc.id_text());
            for req in [create_req(&create, &body), get_req(&get, Some(&q))] {
                let r = run(&tenant_session(TENANT_A), &req, vec![allow()], Vec::new());
                assert_eq!(r.r.as_ref().unwrap_err(), &want, "{}", req.path);
                assert_eq!(r.s.asks(), 0, "{}: storage never asked", req.path);
                assert!(r.seen().is_empty(), "{}: nothing sent", req.path);
            }
        }
    }
}

// (S4.20 P4b2) the adjustment and reconciliation rows, over this module's stand-ins
#[path = "cluster_dispatch_system_billing_p4b2_tests.rs"]
mod p4b2;
