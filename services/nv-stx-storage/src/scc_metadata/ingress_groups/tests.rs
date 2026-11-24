//! S5.8 slice 1 part E: the ingress-group read over an in-memory store, through the supervisor-channel session (its
//! allowlist) and directly (the kernel's mint behind it). Security-relevant (who may read infrastructure records):
//! each refusal is paired with its allowed case.
//!
//! - ALLOW: CP-023's origin reads a seeded group: 200, the stored body's canonical bytes, its `record_revision` as the
//!   ETag revision; one admission view, one transaction, one point get.
//! - DENY (before any grant, so nothing is read): another provider and the host, refused by the allowlist; the host
//!   reaching the handler anyway, refused by the kernel's mint (concealed).
//! - Concealed: an unknown group, an unparseable ID and another cluster's system scope answer the same problem.
//! - Malformed (a host defect, nothing read): another chain, parameter set or a query.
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

use nv_stx_errors::NvStxError;
use nv_stx_kernel::authority::LocalService;
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, IngressGroupKey, MarkerPut, MdError, MetadataAuthority,
    ObjectSelector, ReadSnapshot, ReadTs, Record, RecordKey, SnapshotRecord, TxnOptions,
    VersionRecordView, Versioned,
};
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes, FrontendSpec, IngressGroup, MemberNet, RouteAlias,
};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_mgmt_api::dispatch::{PathParam, ScopeRef, decode_response};
use nv_stx_mgmt_api::scc::{
    DispatchOrigin, HandlerRole, Hello, HostOrigin, OriginFrom, ProviderOrigin, ScBody,
    encode_packet, split_dispatch,
};
use nv_stx_types::id::ClusterId;
use prost::Message as _;

use super::*;
use crate::scc_metadata::{MetadataHandler, Next, SccLaunch, Session, allowed};
use crate::scc_session::AdmissionLive;

pub(super) const CLUSTER: [u8; 16] = [0x09; 16];
const GROUP: [u8; 16] = [0x16; 16];
const T0: u64 = 1_800_000_000_000;
/// The seeded row's `record_revision`.
const REVISION: u64 = 4;

// ---- the in-memory store -------------------------------------------------------------------------------------------

/// A stored row: its body and `record_revision`.
type Row = (Vec<u8>, u64);

#[derive(Default)]
pub(super) struct Store {
    /// Record bodies and revisions by encoded key.
    rows: Mutex<BTreeMap<Vec<u8>, Row>>,
    begins: AtomicUsize,
    gets: AtomicUsize,
}

pub(super) struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
}

fn refused() -> MdError {
    NvStxError::builder(nv_stx_errors::md::MD_SCOPE_VIOLATION).build()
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
        row.map(|(b, revision)| {
            Ok(Versioned {
                record: R::decode_body(&b, R::SCHEMA_VERSION)?,
                revision,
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
        Err(refused())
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
        Err(refused())
    }
    async fn rollback(self) -> Result<(), MdError> {
        Ok(())
    }
}

pub(super) struct NoSnap(MetadataScope);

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

// ---- the deps ------------------------------------------------------------------------------------------------------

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
pub(super) fn clock() -> io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: i128::from(T0) * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

pub(super) struct Deps {
    store: Store,
    cluster: Option<ClusterId>,
    local: LocalService,
    /// Admission views read: the grant is minted only after one.
    lives: AtomicUsize,
    rt: tokio::runtime::Runtime,
}

impl Deps {
    pub(super) fn new() -> Self {
        Self {
            store: Store::default(),
            cluster: Some(ClusterId::from_bytes(CLUSTER).unwrap()),
            local: local(),
            lives: AtomicUsize::new(0),
            rt: tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap(),
        }
    }
    /// (admission views, transactions, point gets)
    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (
            self.lives.load(Ordering::SeqCst),
            self.store.begins.load(Ordering::SeqCst),
            self.store.gets.load(Ordering::SeqCst),
        )
    }
    /// Seeds `g` at [`REVISION`], its key encoded under a real grant's scope exactly as the read encodes it.
    fn seed(&self, g: &IngressGroup) {
        let live = AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        };
        let grant = nv_stx_kernel::authority::mint_ingress_groups_read_grant(
            &live,
            &self.local,
            DispatchOriginRef::Provider {
                code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
                provider: "cp-023",
            },
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        let scope = MetadataScope::for_ingress_groups(grant);
        let group =
            IngressGroupId::from_bytes(<[u8; 16]>::try_from(g.group_id.as_slice()).unwrap())
                .unwrap();
        let key = IngressGroupKey { group }.encode(&scope).unwrap();
        let mut body = Vec::new();
        g.encode_body(&mut body).unwrap();
        self.store
            .rows
            .lock()
            .unwrap()
            .insert(key, (body, REVISION));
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
        self.lives.fetch_add(1, Ordering::SeqCst);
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

// The product handler's routing for this operation, over the test deps
impl MetadataHandler for Deps {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
        match request.operation.as_str() {
            OP_INGRESS_GROUP_GET => answer(self, origin, &id, request, clock()),
            _ => dispatch::problem_response(err::ERR_UNSUPPORTED, &id).unwrap(),
        }
    }
}

// ---- fixtures and the session --------------------------------------------------------------------------------------

/// A group that passes every §3.5 body rule.
pub(super) fn group(id: [u8; 16]) -> IngressGroup {
    IngressGroup {
        schema_version: 1,
        group_id: id.to_vec(),
        revision: 1,
        endpoints: vec![EndpointRoutes {
            endpoint_id: vec![0x3e; 16],
            aliases: vec![RouteAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![MemberNet {
            name: "m1".into(),
            node_id: vec![0x1E; 16],
            s3: "192.0.2.10:443".into(),
            s3_proxied: String::new(),
            readiness_port: 7444,
            weight: 100,
            desired: 1,
        }],
        weights: 1,
        slow_start_s: 60,
        proxy_protocol: 1,
        frontends: vec![FrontendSpec {
            frontend_id: "fe1".into(),
            mode: 2,
            vips: vec!["203.0.113.10:443".into()],
        }],
        drain_bound_s: 120,
    }
}

pub(super) fn ig_text(id: [u8; 16]) -> String {
    IngressGroupId::from_bytes(id).unwrap().to_text()
}

/// The read as CP-023 sends it: `[System(cluster)]`, `ingress_group_id`, the deadline 2 s after the clock.
fn request(rid: [u8; 16], ig: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: rid.to_vec(),
        operation: OP_INGRESS_GROUP_GET.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        path_params: vec![PathParam {
            name: PARAM_INGRESS_GROUP_ID.into(),
            value: ig.into(),
        }],
        deadline_unix_ms: T0 + 2_000,
        ..Default::default()
    }
}

pub(super) fn cp023() -> Origin {
    Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    }
}

fn wire_provider(code: u32, name: &str) -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Provider(ProviderOrigin {
            provider_code: code,
            provider: name.into(),
            release_digest: vec![0xc2; 32],
            route_operation: String::new(),
        })),
    }
}

fn wire_host() -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Host(HostOrigin {})),
    }
}

pub(super) fn fresh() -> [u8; 16] {
    static NEXT: AtomicUsize = AtomicUsize::new(0x20);
    [u8::try_from(NEXT.fetch_add(1, Ordering::Relaxed) % 250 + 1).unwrap(); 16]
}

fn launch() -> SccLaunch {
    SccLaunch::new(
        nv_stx_config::instance_token::InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>())
            .unwrap(),
        [0xd1; 32],
    )
}

fn opened<'a>(l: &'a SccLaunch, d: &'a Deps) -> Session<'a, Deps> {
    let mut s = Session::new(l, d);
    let hello = encode_packet(ScBody::Hello(Hello::current())).unwrap();
    assert!(matches!(s.on_packet(&hello), Next::Answer(_)));
    s
}

/// Feeds one whole Metadata-role dispatch through `on_packet` and returns the reassembled answer.
fn send(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    req: &DispatchRequest,
) -> DispatchResponse {
    let rid = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    let mut out = Vec::new();
    for p in split_dispatch(&rid, HandlerRole::Metadata, origin, &req.encode_to_vec()) {
        match s.on_packet(&encode_packet(p).unwrap()) {
            Next::Answer(a) => out.extend(a),
            Next::Close(why) => panic!("closed: {why}"),
        }
    }
    let mut enc = Vec::new();
    for b in &out {
        let ScBody::ProductDispatchResult(r) = b else {
            panic!("not a result: {b:?}")
        };
        enc.extend_from_slice(&r.fragment);
    }
    decode_response(&enc).unwrap()
}

/// `ERR_CONCEALED_NOT_FOUND`'s problem for `rid` (SEAM-20 INV-ERR-06: it carries no `detail_code`).
fn concealed(rid: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, rid).unwrap()
}

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

// ---- tests ---------------------------------------------------------------------------------------------------------

/// DENY by default: CP-023 under host method 0x0101 names the read and nothing near it; another provider (CP-023's
/// look-alikes, CP-018, CP-019) and the agent's own dispatch name none. ALLOW: CP-023's row.
#[test]
fn s58_e_the_allowlist_names_the_ingress_group_read_for_cp023_only() {
    assert!(allowed(&cp023(), OP_INGRESS_GROUP_GET));
    for provider in ["cp-018", "cp-019", "cp-0230", "cp-02"] {
        let o = Origin::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: provider.into(),
            release_digest: [0xc2; 32],
        };
        assert!(!allowed(&o, OP_INGRESS_GROUP_GET), "{provider}");
    }
    let other_code = Origin::Provider {
        code: 7,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(!allowed(&other_code, OP_INGRESS_GROUP_GET));
    assert!(!allowed(&Origin::Host, OP_INGRESS_GROUP_GET));
    // (S5.8 slice 2) `metadata.ingress_group.put` is CP-023's now (its own test, `put::tests`); a near name is not
    for op in [
        "metadata.ingress_group.delete",
        "metadata.ingress_group.list",
        "metadata.ingress_groups.get",
    ] {
        assert!(!allowed(&cp023(), op), "{op}");
    }
}

/// ALLOW: CP-023's origin, through the session, reads a seeded group: 200, the stored body's canonical bytes (they
/// decode to the seeded group field for field), the row's `record_revision` as the ETag revision, no audit reference;
/// one admission view, one transaction, one point get.
#[test]
fn s58_e_cp023_reads_a_seeded_group() {
    let (l, d) = (launch(), Deps::new());
    let seeded = group(GROUP);
    d.seed(&seeded);
    let mut s = opened(&l, &d);
    let r = send(
        &mut s,
        &wire_provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-023",
        ),
        &request(fresh(), &ig_text(GROUP)),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.etag_revision, Some(REVISION));
    assert!(r.audit_ref.is_empty());
    let read: IngressGroup = nv_stx_metadata::records::publication::decode_body(&r.body).unwrap();
    assert_eq!(read, seeded);
    assert_eq!(
        r.body,
        nv_stx_metadata::records::publication::encode_body(&seeded).unwrap()
    );
    assert_eq!(d.counts(), (1, 1, 1));
}

/// DENY: another provider (CP-018 and CP-005 under 0x0101) and the agent's own dispatch are refused by the allowlist
/// before any handler: `AUZ_DENIED`, no admission view, no grant, no read. The host origin reaching the handler anyway
/// (the allowlist bypassed) is refused by the kernel's mint, concealed, before any transaction; so is CP-023 under
/// another host method.
#[test]
fn s58_e_another_provider_and_the_host_are_refused_before_any_grant() {
    let (l, d) = (launch(), Deps::new());
    d.seed(&group(GROUP));
    let mut s = opened(&l, &d);
    for origin in [
        wire_provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-018",
        ),
        wire_provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-005",
        ),
        wire_host(),
    ] {
        let r = send(&mut s, &origin, &request(fresh(), &ig_text(GROUP)));
        assert_eq!(detail_code(&r), "AUZ_DENIED");
    }
    assert_eq!(d.counts(), (0, 0, 0));
    let other_code = Origin::Provider {
        code: 7,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    for origin in [Origin::Host, other_code] {
        let rid = fresh();
        let r = answer(&d, &origin, &rid, &request(rid, &ig_text(GROUP)), clock());
        assert_eq!(r.status, 404);
        assert_eq!(r, concealed(&rid));
        assert!(r.etag_revision.is_none());
    }
    // the admission view was read; the kernel refused the grant before any transaction
    assert_eq!(d.counts(), (2, 0, 0));
}

/// Concealed: an unknown group (read, absent), an unparseable or non-canonical ID and another cluster's system scope
/// (neither read)
/// answer the byte-identical problem, `ERR_CONCEALED_NOT_FOUND`, for one request ID.
#[test]
fn s58_e_an_unknown_or_unparseable_group_is_concealed() {
    let d = Deps::new();
    d.seed(&group(GROUP));
    let rid = [0x77; 16];
    let unknown = answer(
        &d,
        &cp023(),
        &rid,
        &request(rid, &ig_text([0x17; 16])),
        clock(),
    );
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown, concealed(&rid));
    assert_eq!(d.counts(), (1, 1, 1));
    let mut other_cluster = request(rid, &ig_text(GROUP));
    other_cluster.target_chain[0].id = vec![0x0a; 16];
    for r in [
        request(rid, "ig_zz"),
        request(rid, ""),
        request(rid, &ig_text(GROUP).to_uppercase()),
        // non-canonical: the first base32 digit carries the two bits above 128 (`z` = 31), and a trailing space
        request(rid, &format!("ig_z{}", &ig_text(GROUP)[4..])),
        request(rid, &format!("{} ", ig_text(GROUP))),
        other_cluster,
    ] {
        assert_eq!(answer(&d, &cp023(), &rid, &r, clock()), unknown);
    }
    assert_eq!(d.counts(), (1, 1, 1));
}

/// DENY (malformed, nothing read): a tenant or namespace chain, a two-scope chain, no or two parameters, another
/// parameter name, a query; with no verified cluster the read is `ERR_DEPENDENCY_UNAVAILABLE`, never a guess.
#[test]
fn s58_e_another_chain_parameter_set_or_a_query_is_malformed() {
    let mut d = Deps::new();
    d.seed(&group(GROUP));
    let rid = [0x78; 16];
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 7] = [
        ("tenant chain", |r| {
            r.target_chain[0].kind = ScopeKind::Tenant as i32
        }),
        ("namespace chain", |r| {
            r.target_chain[0].kind = ScopeKind::Namespace as i32;
        }),
        ("two scopes", |r| {
            let s = r.target_chain[0].clone();
            r.target_chain.push(s);
        }),
        ("no parameter", |r| r.path_params.clear()),
        ("two parameters", |r| {
            let p = r.path_params[0].clone();
            r.path_params.push(p);
        }),
        ("another name", |r| {
            r.path_params[0].name = "group_id".into()
        }),
        ("a query", |r| {
            r.query.push(PathParam {
                name: "frontend".into(),
                value: "fe1".into(),
            });
        }),
    ];
    for (why, f) in malformed {
        let mut r = request(rid, &ig_text(GROUP));
        f(&mut r);
        let a = answer(&d, &cp023(), &rid, &r, clock());
        assert_eq!(detail_code(&a), "ERR_MALFORMED_MESSAGE", "{why}");
    }
    assert_eq!(d.counts(), (0, 0, 0));
    d.cluster = None;
    let a = answer(&d, &cp023(), &rid, &request(rid, &ig_text(GROUP)), clock());
    assert_eq!(detail_code(&a), "ERR_DEPENDENCY_UNAVAILABLE");
    assert_eq!(d.counts(), (0, 0, 0));
}
