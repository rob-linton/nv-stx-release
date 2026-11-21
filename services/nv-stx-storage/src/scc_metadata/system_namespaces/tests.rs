//! S4.19 task 1 slice 6: storage's system namespace reads, at their checks and end to end through [`answer`] over an
//! in-memory store whose transactions ask the real purpose-44 `ScopeGate` before every read and count them, with a real
//! kernel-minted `SystemInventoryReadGrant` and a scripted catalog stand-in (the reads themselves are CP-019's, tested
//! over the gated store in `system_namespaces_tests.rs`; the decision is the agent's evaluate, tested in
//! `scc_session::evaluate_system_tests`).
//!
//! - ALLOW: both are on CP-023's allowlist (never the host's or another provider's); the list names its canonical
//!   tenant ID, the get its canonical namespace ID; a stored tenant's namespaces answer 200 as the tenant admin's view
//!   in `NamespaceId` byte order, a namespace with its owner tenant, after one transaction holding one point get.
//! - DENY: every other request shape is malformed before any grant; no verified cluster is unavailable; another
//!   cluster's System scope is the system deny; an ID that does not parse canonically is the plain `AUZ_NOT_FOUND`;
//!   a tenant with no record, a namespace the catalog does not name and one whose owner tenant has no record are the
//!   plain `AUZ_NOT_FOUND`, never the concealed not-found; no catalog is `ERR_DEPENDENCY_UNAVAILABLE`, never an empty
//!   200; 257 namespaces are `MD_BOUND_EXCEEDED` (256 answer whole).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::tenant_namespaces::TenantNamespaceSource;
use nv_stx_errors::{NvStxError, md};
use nv_stx_kernel::authority::LocalService;
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MdError, MetadataAuthority, ObjectSelector, ReadSnapshot,
    ReadTs, Record, RecordKey, SnapshotRecord, TenantRecordKey, TxnOptions, VersionRecordView,
    Versioned,
};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_mgmt_api::dispatch::{PathParam, ScopeRef, problem_response};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};

use super::super::tests::profile_request;
use super::*;
use crate::scc_session::AdmissionLive;

const CLUSTER: [u8; 16] = [0x09; 16];
/// A tenant with a record and its namespaces (out of byte order on purpose).
const TA: [u8; 16] = [0x61; 16];
/// Another tenant with a record and its namespace (never answered for [`TA`]).
const TB: [u8; 16] = [0x62; 16];
/// A tenant the catalog names (with one namespace) but no TenantRecord exists for.
const GHOST: [u8; 16] = [0x7E; 16];
const T0: u64 = 1_800_000_000_000;
const RID: [u8; 16] = [0x41; 16];

fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
fn nid(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn cluster() -> ClusterId {
    ClusterId::from_bytes(CLUSTER).unwrap()
}

// ---- the in-memory store -------------------------------------------------------------------------------------------

#[derive(Default)]
struct Store {
    /// Record bodies by encoded key.
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    begins: AtomicUsize,
    gets: AtomicUsize,
}

struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
}

fn refused() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

impl GuardedTxn for StoreTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.store.gets.fetch_add(1, Ordering::SeqCst);
        let key = k.encode(&self.scope)?;
        // TikvTxn's order: the purpose's gate before the store is asked
        self.gate.get::<R>(&key)?;
        let row = self.store.rows.lock().unwrap().get(&key).cloned();
        row.map(|b| {
            Ok(Versioned {
                record: R::decode_body(&b, R::SCHEMA_VERSION)?,
                revision: 1,
            })
        })
        .transpose()
    }
    async fn scan<R: Record>(
        &mut self,
        _r: &nv_stx_metadata::authority::ScopedRange<R>,
        _limit: u32,
    ) -> Result<nv_stx_metadata::authority::ScanRows<R>, MdError>
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        // (nv-stx5's condition 1) no range read is ever made: a scan fails the read
        panic!("a system namespace read made a range read")
    }
    async fn get_for_update<R: Record>(
        &mut self,
        _k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(refused())
    }
    fn put<R: Record>(&mut self, _k: &R::Key, _v: &R) -> Result<(), MdError> {
        Err(refused())
    }
    fn put_if_revision<R: Record>(
        &mut self,
        _k: &R::Key,
        _v: &R,
        _expected: Option<u64>,
    ) -> Result<(), MdError> {
        Err(refused())
    }
    fn delete<R: Record>(&mut self, _k: &R::Key) -> Result<(), MdError> {
        Err(refused())
    }
    async fn guard(&mut self, _g: nv_stx_metadata::authority::Guard) -> Result<(), MdError> {
        Err(refused())
    }
    async fn get_fenced<R: Record>(
        &mut self,
        _k: &R::Key,
        _expected: nv_stx_types::generation::NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(refused())
    }
    async fn commit(self, _marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        panic!("a system namespace read committed")
    }
    async fn rollback(self) -> Result<(), MdError> {
        Ok(())
    }
}

struct NoSnap(MetadataScope);

impl ReadSnapshot for NoSnap {
    fn scope(&self) -> &MetadataScope {
        &self.0
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::MIN
    }
    async fn get<R: SnapshotRecord>(
        &mut self,
        _k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(refused())
    }
}

impl MetadataAuthority for Store {
    type Txn<'a> = StoreTxn<'a>;
    type Snapshot<'a> = NoSnap;
    async fn read_snapshot(
        &self,
        _scope: &MetadataScope,
        _at: Option<ReadTs>,
    ) -> Result<NoSnap, MdError> {
        Err(refused())
    }
    async fn begin(
        &self,
        scope: &MetadataScope,
        opts: TxnOptions,
    ) -> Result<StoreTxn<'_>, MdError> {
        opts.check()?;
        self.begins.fetch_add(1, Ordering::SeqCst);
        Ok(StoreTxn {
            store: self,
            scope: scope.clone(),
            gate: ScopeGate::new(scope)?,
        })
    }
    async fn resolve(
        &self,
        _scope: &MetadataScope,
        _sel: &ObjectSelector,
    ) -> Result<VersionRecordView, MdError> {
        Err(refused())
    }
}

// ---- the deps and the catalog stand-in -----------------------------------------------------------------------------

fn local() -> LocalService {
    use nv_stx_types::context::AdmissionRef;
    use nv_stx_types::generation::AdmissionGeneration;
    use nv_stx_types::id::{AdmissionId, NodeId};
    use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([0x1E; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([0x1F; 16]).unwrap(),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// A synchronised kernel clock reading at `T0`.
fn clock() -> io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: i128::from(T0) * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

struct Deps {
    store: Store,
    cluster: Option<ClusterId>,
    local: LocalService,
    rt: tokio::runtime::Runtime,
}

impl Deps {
    /// [`TA`]'s and [`TB`]'s TenantRecords (never [`GHOST`]'s), their keys encoded under a real grant's scope exactly
    /// as the read encodes them.
    fn new() -> Self {
        let d = Self {
            store: Store::default(),
            cluster: Some(cluster()),
            local: local(),
            rt: tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap(),
        };
        let live = AdmissionLive {
            local: d.local,
            admission: Some(d.local.admission),
        };
        let grant = nv_stx_kernel::authority::mint_system_inventory_read_grant(
            &live,
            &d.local,
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        let scope = MetadataScope::for_system_inventory_read(grant);
        for (t, name) in [(TA, "alpha"), (TB, "bravo")] {
            let key = TenantRecordKey { tenant: tid(t) }.encode(&scope).unwrap();
            let mut body = Vec::new();
            TenantRecord {
                tenant_id: t.to_vec(),
                root_principal: [0x5a; 16].to_vec(),
                state: TENANT_ACTIVE,
                state_generation: 4,
                name: name.into(),
            }
            .encode_body(&mut body)
            .unwrap();
            d.store.rows.lock().unwrap().insert(key, body);
        }
        d
    }
    /// (transactions, point gets)
    fn counts(&self) -> (usize, usize) {
        (
            self.store.begins.load(Ordering::SeqCst),
            self.store.gets.load(Ordering::SeqCst),
        )
    }
}

impl SessionResolveDeps for Deps {
    type Authority = Store;
    type Live = AdmissionLive;
    fn authority(&self) -> &Store {
        &self.store
    }
    fn cluster(&self) -> Option<ClusterId> {
        self.cluster
    }
    fn local(&self) -> &LocalService {
        &self.local
    }
    fn time(&self) -> Option<nv_stx_auth::cluster_session::wire::ServedTime> {
        None
    }
    fn live(&self) -> Result<AdmissionLive, ErrorCode> {
        Ok(AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        })
    }
    fn namespace_known(&self, _scope: &nv_stx_types::NamespaceScope) -> bool {
        false
    }
    fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
}

/// The catalog stand-in: `rows` of (tenant, namespace), or no catalog at all (`None`).
struct StandIn(Option<Vec<(TenantId, NamespaceId)>>);

impl StandIn {
    /// [`TA`]'s namespaces 0x03 and 0x01, [`TB`]'s 0x02, [`GHOST`]'s 0x09.
    fn product() -> Self {
        Self(Some(vec![
            (tid(TA), nid(0x03)),
            (tid(TB), nid(0x02)),
            (tid(TA), nid(0x01)),
            (tid(GHOST), nid(0x09)),
        ]))
    }
    /// `n` namespaces of [`TA`].
    fn many(n: usize) -> Self {
        Self(Some(
            (0..n)
                .map(|i| {
                    let mut b = [0x40u8; 16];
                    b[14] = u8::try_from(i >> 8).unwrap();
                    b[15] = u8::try_from(i & 0xFF).unwrap();
                    (tid(TA), NamespaceId::from_bytes(b).unwrap())
                })
                .collect(),
        ))
    }
}

impl TenantNamespaceSource for StandIn {
    fn tenant_namespaces(&self, tenant: &TenantId) -> Option<Vec<NamespaceId>> {
        self.0.as_ref().map(|rows| {
            rows.iter()
                .filter(|(t, _)| t == tenant)
                .map(|(_, n)| *n)
                .collect()
        })
    }
}

impl SystemNamespaceSource for StandIn {
    fn namespace_tenants(&self, namespace: &NamespaceId) -> Option<Vec<TenantId>> {
        self.0.as_ref().map(|rows| {
            rows.iter()
                .filter(|(_, n)| n == namespace)
                .map(|(t, _)| *t)
                .collect()
        })
    }
}

// ---- requests ------------------------------------------------------------------------------------------------------

/// A system namespace read as CP-023 forwards it: `[System(cluster)]`, the route's one parameter, nothing else.
fn system_read(op: &str, param: (&str, String)) -> DispatchRequest {
    let mut r = profile_request();
    r.request_id = RID.to_vec();
    r.operation = op.into();
    r.target_chain = vec![ScopeRef {
        kind: ScopeKind::System as i32,
        id: CLUSTER.to_vec(),
    }];
    r.if_match = None;
    r.idempotency = None;
    r.body = Vec::new();
    r.query = Vec::new();
    r.path_params = vec![PathParam {
        name: param.0.into(),
        value: param.1,
    }];
    r.deadline_unix_ms = T0 + 2_000;
    r
}

fn list_of(t: [u8; 16]) -> DispatchRequest {
    system_read(
        OP_SYSTEM_TENANT_NAMESPACES_LIST,
        (PARAM_TENANT_ID, tid(t).to_text()),
    )
}

fn get_of(n: NamespaceId) -> DispatchRequest {
    system_read(OP_SYSTEM_NAMESPACES_GET, (PARAM_NAMESPACE_ID, n.to_text()))
}

fn run(d: &Deps, source: &StandIn, r: &DispatchRequest) -> DispatchResponse {
    answer(d, source, &RID, r, clock())
}

fn plain(code: ErrorCode) -> DispatchResponse {
    problem_response(code, &RID).unwrap()
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

// ---- tests ---------------------------------------------------------------------------------------------------------

/// ALLOW: both reads are admitted for CP-023 only. DENY: the host and another provider.
#[test]
fn s419_t1f_system_namespace_reads_are_admitted_for_cp_023_only() {
    for op in [OP_SYSTEM_TENANT_NAMESPACES_LIST, OP_SYSTEM_NAMESPACES_GET] {
        let provider = |p: &str| Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: p.into(),
            release_digest: [0xc2; 32],
        };
        assert!(super::super::allowed(&provider("cp-023"), op), "{op}");
        assert!(!super::super::allowed(&Origin::Host, op), "{op}");
        assert!(!super::super::allowed(&provider("cp-005"), op), "{op}");
    }
}

/// ALLOW: the list names its canonical tenant ID, the get its canonical namespace ID. DENY: a chain other than
/// `[System]`, a tenant chain, no parameter, the other route's parameter, two parameters, a query, a body and an
/// If-Match are malformed; no verified cluster is `ERR_DEPENDENCY_UNAVAILABLE`; another cluster's System scope is
/// `AUZ_DENIED`; an ID that does not parse, or not canonically, is the plain `AUZ_NOT_FOUND`.
#[test]
fn s419_t1f_a_system_namespace_read_of_another_shape_is_refused_before_any_grant() {
    assert_eq!(
        target(&list_of(TA), Some(cluster())),
        Ok(Asked::Tenant(tid(TA)))
    );
    assert_eq!(
        target(&get_of(nid(0x03)), Some(cluster())),
        Ok(Asked::Namespace(nid(0x03)))
    );
    let mut malformed = Vec::new();
    for base in [list_of(TA), get_of(nid(0x03))] {
        let mut r = base.clone();
        r.target_chain.push(r.target_chain[0].clone());
        malformed.push(r);
        let mut r = base.clone();
        r.target_chain = Vec::new();
        malformed.push(r);
        let mut r = base.clone();
        r.target_chain[0].kind = ScopeKind::Tenant as i32;
        malformed.push(r);
        let mut r = base.clone();
        r.path_params = Vec::new();
        malformed.push(r);
        let mut r = base.clone();
        r.path_params.push(r.path_params[0].clone());
        malformed.push(r);
        let mut r = base.clone();
        r.query = vec![PathParam {
            name: "limit".into(),
            value: "1".into(),
        }];
        malformed.push(r);
        let mut r = base.clone();
        r.body = b"{}".to_vec();
        malformed.push(r);
        let mut r = base.clone();
        r.if_match = Some(1);
        malformed.push(r);
    }
    let mut r = list_of(TA);
    r.path_params[0].name = PARAM_NAMESPACE_ID.into();
    malformed.push(r);
    let mut r = get_of(nid(0x03));
    r.path_params[0].name = PARAM_TENANT_ID.into();
    malformed.push(r);
    for (i, r) in malformed.iter().enumerate() {
        assert_eq!(
            target(r, Some(cluster())),
            Err(err::ERR_MALFORMED_MESSAGE),
            "case {i}"
        );
    }
    assert_eq!(
        target(&list_of(TA), None),
        Err(err::ERR_DEPENDENCY_UNAVAILABLE)
    );
    let mut r = get_of(nid(0x03));
    r.target_chain[0].id = vec![0x0d; 16];
    assert_eq!(target(&r, Some(cluster())), Err(auz::AUZ_DENIED));
    for (op, param, bad) in [
        (
            OP_SYSTEM_TENANT_NAMESPACES_LIST,
            PARAM_TENANT_ID,
            "tn_zzzzzzzzzzzzzzzzzzzzzzzzzz",
        ),
        (
            OP_SYSTEM_NAMESPACES_GET,
            PARAM_NAMESPACE_ID,
            "ns_zzzzzzzzzzzzzzzzzzzzzzzzzz",
        ),
        (
            OP_SYSTEM_NAMESPACES_GET,
            PARAM_NAMESPACE_ID,
            &tid(TA).to_text(),
        ),
        (
            OP_SYSTEM_TENANT_NAMESPACES_LIST,
            PARAM_TENANT_ID,
            &nid(3).to_text(),
        ),
    ] {
        let r = system_read(op, (param, bad.to_owned()));
        assert_eq!(
            target(&r, Some(cluster())),
            Err(auz::AUZ_NOT_FOUND),
            "{bad}"
        );
    }
}

/// ALLOW (nv-stx5's condition 1; nv-stx7's condition 6): the list of [`TA`] is its namespaces in `NamespaceId` byte
/// order as exactly `{namespace_id, tenant_id}` views, nothing of [`TB`], no ETag, count or continuation; the get of
/// any namespace (none the caller's own) is its view in its owner tenant. Each after one transaction holding one point
/// get (the tenant's `0x01`) and no range read (the store refuses one).
#[test]
fn s419_t1f_a_system_namespace_read_answers_the_tenant_admins_view() {
    let d = Deps::new();
    let r = run(&d, &StandIn::product(), &list_of(TA));
    assert_eq!(r.etag_revision, None);
    let v = json(&r);
    assert_eq!(v.as_object().unwrap().len(), 1, "no count, no continuation");
    let views = v["namespaces"].as_array().unwrap();
    assert_eq!(
        *views,
        [
            serde_json::json!({"namespace_id": nid(0x01).to_text(), "tenant_id": tid(TA).to_text()}),
            serde_json::json!({"namespace_id": nid(0x03).to_text(), "tenant_id": tid(TA).to_text()}),
        ]
    );
    assert_eq!(d.counts(), (1, 1));
    for (n, owner) in [(nid(0x01), TA), (nid(0x02), TB)] {
        let d = Deps::new();
        let r = run(&d, &StandIn::product(), &get_of(n));
        assert_eq!(r.etag_revision, None);
        assert_eq!(
            json(&r),
            serde_json::json!({"namespace_id": n.to_text(), "tenant_id": tid(owner).to_text()})
        );
        assert_eq!(d.counts(), (1, 1));
    }
}

/// DENY (nv-stx5's condition 2; nv-stx7's condition 7): the get of a namespace whose catalog owner has no TenantRecord
/// and the list of that tenant are the PLAIN 404 `AUZ_NOT_FOUND`, byte for byte, never the concealed not-found and
/// never its namespace; so are a namespace the catalog does not name (nothing read) and a malformed ID (nothing read).
#[test]
fn s419_t1f_a_missing_tenant_or_namespace_is_the_plain_404() {
    let want = plain(auz::AUZ_NOT_FOUND);
    assert_eq!(want.status, 404);
    assert_ne!(want.body, plain(err::ERR_CONCEALED_NOT_FOUND).body);
    for (r, reads) in [
        (get_of(nid(0x09)), (1, 1)),
        (list_of(GHOST), (1, 1)),
        (get_of(nid(0x55)), (0, 0)),
        (
            system_read(
                OP_SYSTEM_NAMESPACES_GET,
                (PARAM_NAMESPACE_ID, "ns_zzzzzzzzzzzzzzzzzzzzzzzzzz".into()),
            ),
            (0, 0),
        ),
    ] {
        let d = Deps::new();
        let got = run(&d, &StandIn::product(), &r);
        assert_eq!(got, want, "{:?}", r.path_params);
        assert_eq!(d.counts(), reads, "{:?}", r.path_params);
    }
}

/// DENY (nv-stx5's condition 4): no catalog is 503 `ERR_DEPENDENCY_UNAVAILABLE` on the list and the get, never an empty
/// 200, and nothing is read; 257 namespaces refuse the whole list with `MD_BOUND_EXCEEDED`. ALLOW: 256 answer whole.
#[test]
fn s419_t1f_no_catalog_is_unavailable_and_the_cap_holds_whole() {
    for r in [list_of(TA), get_of(nid(0x01))] {
        let d = Deps::new();
        let got = run(&d, &StandIn(None), &r);
        assert_eq!(got, plain(err::ERR_DEPENDENCY_UNAVAILABLE));
        assert_eq!(got.status, 503);
        assert_eq!(d.counts(), (0, 0));
    }
    let d = Deps::new();
    let v = json(&run(&d, &StandIn::many(256), &list_of(TA)));
    assert_eq!(v["namespaces"].as_array().unwrap().len(), 256);
    let d = Deps::new();
    assert_eq!(
        run(&d, &StandIn::many(257), &list_of(TA)),
        plain(md::MD_BOUND_EXCEEDED)
    );
}
