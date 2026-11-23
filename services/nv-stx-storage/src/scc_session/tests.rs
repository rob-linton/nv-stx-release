//! S1.18 verifier step 4: `internal.auz.session_resolve` through the SCC session (`scc_metadata::Session::on_packet`),
//! over an in-memory store whose transactions ask the real `ScopeGate` before every read and count them, with a real
//! kernel-minted grant. ALLOW: the agent's host origin with a seeded chain answers `FOUND` with the right view. DENY: a
//! provider origin (no grant, no read), another authorization operation, a malformed body, every miss as one byte
//! string, a store failure and no cluster as 503; and no tracing output ever carries the hash.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nv_stx_auth::cluster_session::wire;
use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::{
    ClusterSessionKey, CommitOutcome, CredentialHashIndexKey, GuardedTxn, MarkerPut, MdError,
    ObjectSelector, PrincipalKey, ReadSnapshot, ReadTs, Record, RecordKey, SnapshotRecord,
    TxnOptions, VersionRecordView, Versioned,
};
use nv_stx_metadata::records::cluster_session::{
    ClusterSessionRecord, CredentialHashIndexRecord, PRINCIPAL_ACTIVE, PRINCIPAL_DELETED,
    PRINCIPAL_SUSPENDED, PrincipalRecord, STATE_ACTIVE,
};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_mgmt_api::dispatch::decode_response;
use nv_stx_mgmt_api::scc::{
    DispatchOrigin, HandlerRole, Hello, HostOrigin, OriginFrom, ProviderOrigin, ScBody,
    encode_packet, split_dispatch,
};
use nv_stx_types::id::{CredentialId, PrincipalId, TenantId};
use prost::Message as _;

use super::*;
use crate::scc_metadata::{MetadataHandler, Next, SccLaunch, Session};

const SID: [u8; 16] = [0x28; 16];
const PID: [u8; 16] = [0xA1; 16];
const TENANT: [u8; 16] = [0x0E; 16];
const CLUSTER: [u8; 16] = [0x09; 16];
const T0: u64 = 1_800_000_000_000;
/// Storage's qualified reading the deps hold: `[T0 - 20, T0 + 20]` ms, `Qualified` (XO ruling TT-A1).
const AT: wire::ServedTime = wire::ServedTime {
    lower_ms: T0 - 20,
    upper_ms: T0 + 20,
    quality: wire::QUALITY_QUALIFIED,
};

/// A hash whose 32 bytes are all distinct, so its hex can be searched for in the logs.
fn hash() -> [u8; 32] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0xC3))
}

// ---- the in-memory store -------------------------------------------------------------------------------------------

#[derive(Default)]
struct Store {
    /// Record bodies by encoded key.
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    begins: AtomicUsize,
    gets: AtomicUsize,
    /// Every read answers CP-019's metadata quorum loss, `MD_QUORUM_UNAVAILABLE`.
    unreachable: AtomicBool,
    /// (B5-09) Every read answers CP-019's other unavailable class, `MD_AUTHORITY_UNAVAILABLE` (a failure that is not
    /// quorum loss).
    authority_down: AtomicBool,
    /// (S5.8 part J) Serve the session issue's locking reads and its insert-if-absent commit (off: every write refused,
    /// as before).
    writable: AtomicBool,
}

struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    /// Queued writes `(key, body, insert-if-absent)`, applied all or nothing at commit (a writable store only).
    writes: Vec<(Vec<u8>, Vec<u8>, bool)>,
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
        if self.store.unreachable.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build());
        }
        if self.store.authority_down.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build());
        }
        let body = self.store.rows.lock().unwrap().get(&key).cloned();
        let got = body
            .map(|b| {
                Ok::<_, MdError>(Versioned {
                    record: R::decode_body(&b, R::SCHEMA_VERSION)?,
                    revision: 1,
                })
            })
            .transpose()?;
        // TikvTxn's order (cp-019 authority.rs, after each point read): the gate is told what was read, so a scope
        // whose next key comes from a read (S3.6 slice 4's revoke: the 0x08 the 0x45 names) sees it
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }
    // (S4.21) the evaluate's one bounded range read: the gate first, then the range's bounds under this scope
    async fn scan<R: Record>(
        &mut self,
        r: &nv_stx_metadata::authority::ScopedRange<R>,
        limit: u32,
    ) -> Result<nv_stx_metadata::authority::ScanRows<R>, MdError>
    where
        R::Key: nv_stx_metadata::authority::ScanKey,
    {
        use nv_stx_metadata::authority::ScanKey as _;
        self.gate.scan_of::<R>()?;
        if self.store.unreachable.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build());
        }
        let b = r.bounds(&self.scope)?;
        let rows = self.store.rows.lock().unwrap().clone();
        rows.range(b.start..b.end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, v)| {
                Ok((
                    R::Key::decode_under(&self.scope, k)?,
                    Versioned {
                        record: R::decode_body(v, R::SCHEMA_VERSION)?,
                        revision: 1,
                    },
                ))
            })
            .collect()
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        // (S5.8 part J) a writable store serves the issue's locking reads as plain ones (one test thread)
        if !self.store.writable.load(Ordering::SeqCst) {
            return Err(refused());
        }
        self.get(k).await
    }
    fn put<R: Record>(&mut self, _k: &R::Key, _v: &R) -> Result<(), MdError> {
        Err(refused())
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        if !self.store.writable.load(Ordering::SeqCst) {
            return Err(refused());
        }
        let key = k.encode(&self.scope)?;
        // TikvTxn's queue: every put passes the purpose's gate, with its expectation
        self.gate.put(&key, v, Some(expected))?;
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.writes.push((key, body, expected.is_none()));
        Ok(())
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
        if !self.store.writable.load(Ordering::SeqCst) {
            return Err(refused());
        }
        let mut rows = self.store.rows.lock().unwrap();
        // all or nothing: every insert's absence is checked first
        if self
            .writes
            .iter()
            .any(|(k, _, insert)| *insert && rows.contains_key(k))
        {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build());
        }
        for (k, b, _) in self.writes {
            rows.insert(k, b);
        }
        Ok(CommitOutcome::Committed { commit_ts: 2 })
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
            writes: Vec::new(),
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

struct Deps {
    store: Store,
    cluster: Option<ClusterId>,
    local: LocalService,
    /// Storage's qualified time (`None`: not qualified).
    time: Option<wire::ServedTime>,
    /// Admission views read: the grant is minted only after one.
    lives: AtomicUsize,
    rt: tokio::runtime::Runtime,
    /// (S4.21) The namespaces the verified catalog knows, each under its own tenant.
    known: Mutex<Vec<nv_stx_types::NamespaceScope>>,
    /// (S4.14) The assertion minter (`None`: none, as a storage with no KMS client).
    minter: Option<std::sync::Arc<dyn kms_assertion::KmsMinter>>,
    /// (S4.14) This node's own development mode.
    development: bool,
    /// (S5.8 slice 1, part I) The system-home root an authority record names (`None`: none, the product's answer).
    system_root: Mutex<Option<PrincipalId>>,
    /// (S3.6 slice 1b) When set, `namespace_owned` reads the NamespaceOwnership row as the product does; off by
    /// default (the trait's `false`), so every other test sees the catalog alone.
    owner_rows: std::sync::atomic::AtomicBool,
}

impl Deps {
    fn new() -> Self {
        Self {
            store: Store::default(),
            cluster: Some(ClusterId::from_bytes(CLUSTER).unwrap()),
            local: local(),
            time: Some(AT),
            lives: AtomicUsize::new(0),
            rt: tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap(),
            known: Mutex::new(Vec::new()),
            minter: None,
            development: false,
            system_root: Mutex::new(None),
            owner_rows: std::sync::atomic::AtomicBool::new(false),
        }
    }
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.lives.load(Ordering::SeqCst),
            self.store.begins.load(Ordering::SeqCst),
            self.store.gets.load(Ordering::SeqCst),
        )
    }
    /// A real grant's scope, to encode the seed keys exactly as the lookup will.
    fn key_scope(&self) -> MetadataScope {
        let live = AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        };
        let g = nv_stx_kernel::authority::mint_cluster_session_read_grant(
            &live,
            &self.local,
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        MetadataScope::for_cluster_session_read(g)
    }
    fn put<R: Record>(&self, k: &R::Key, r: &R) {
        let key = k.encode(&self.key_scope()).unwrap();
        let mut body = Vec::new();
        r.encode_body(&mut body).unwrap();
        self.store.rows.lock().unwrap().insert(key, body);
    }
    fn seed(&self, s: &ClusterSessionRecord, i: &CredentialHashIndexRecord, p: &PrincipalRecord) {
        self.put(
            &CredentialHashIndexKey {
                credential_kind: 1,
                token_hash: hash(),
            },
            i,
        );
        self.put(
            &ClusterSessionKey {
                session_id: CredentialId::from_bytes(SID).unwrap(),
            },
            s,
        );
        self.put(
            &PrincipalKey {
                home: Some(TenantId::from_bytes(TENANT).unwrap()),
                principal: PrincipalId::from_bytes(PID).unwrap(),
            },
            p,
        );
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
    fn time(&self) -> Option<wire::ServedTime> {
        self.time
    }
    fn live(&self) -> Result<AdmissionLive, ErrorCode> {
        self.lives.fetch_add(1, Ordering::SeqCst);
        Ok(AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        })
    }
    fn namespace_known(&self, scope: &nv_stx_types::NamespaceScope) -> bool {
        self.known.lock().unwrap().contains(scope)
    }
    fn namespace_owned(&self, scope: &nv_stx_types::NamespaceScope, subject: PrincipalId) -> bool {
        self.owner_rows.load(Ordering::SeqCst)
            && evaluate::namespace_owned_by_row(self, scope, subject)
    }
    fn system_root(&self) -> Option<PrincipalId> {
        *self.system_root.lock().unwrap()
    }
    fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
    fn kms_minter(&self) -> Option<&dyn kms_assertion::KmsMinter> {
        self.minter.as_deref()
    }
    fn development(&self) -> bool {
        self.development
    }
}

// (S5.8 part J) the session issue's IDs: a fresh session ID per issue and one CommitId
impl crate::scc_issue::IssueDeps for Deps {
    fn mint_issue_ids(&self) -> Option<(CredentialId, nv_stx_types::id::CommitId)> {
        Some((
            CredentialId::from_bytes(fresh()).ok()?,
            nv_stx_types::id::CommitId::from_bytes([0x31; 16]).ok()?,
        ))
    }
}

// The product handler's routing for this role, over the test deps (`scc_metadata`'s arms for these operations)
impl MetadataHandler for Deps {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
        match request.operation.as_str() {
            OP_SESSION_RESOLVE => answer(self, origin, &id, request),
            OP_EVALUATE => evaluate::answer(self, origin, &id, request),
            OP_ACCOUNT_LOOKUP => crate::scc_issue::answer_lookup(self, origin, &id, request),
            OP_SESSION_ISSUE => crate::scc_issue::answer_issue(self, origin, &id, request),
            _ => dispatch::problem_response(err::ERR_UNSUPPORTED, &id).unwrap(),
        }
    }
}

// ---- fixtures and the session --------------------------------------------------------------------------------------

fn session() -> ClusterSessionRecord {
    ClusterSessionRecord {
        session_id: SID.to_vec(),
        principal_id: PID.to_vec(),
        home_tenant_id: TENANT.to_vec(),
        cluster_id: CLUSTER.to_vec(),
        realm_id: vec![0x71; 16],
        provider_instance_id: vec![],
        provider_generation: 0,
        aal: 2,
        factors: 3,
        auth_time_ms: T0,
        principal_state_generation: 3,
        access_hash: hash().to_vec(),
        access_expires_at_ms: T0 + 15 * 60_000,
        refresh_hash: vec![0xB6; 32],
        refresh_seq: 0,
        prior_refresh: vec![],
        idle_expires_at_ms: T0 + 60 * 60_000,
        absolute_expires_at_ms: T0 + 12 * 3_600_000,
        state: STATE_ACTIVE,
        revoke_reason: 0,
        restriction: 0,
        mapped_groups: vec![],
        // a row from before field 24 (nv-stx5's ruling (b)): no commit identity, and the resolve still reads it
        commit_id: Vec::new(),
    }
}
fn index() -> CredentialHashIndexRecord {
    CredentialHashIndexRecord {
        credential_kind: 1,
        token_hash: hash().to_vec(),
        credential_id: SID.to_vec(),
        principal_id: PID.to_vec(),
    }
}
fn principal(state: u32, generation: u64) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: PID.to_vec(),
        kind: 1,
        home_tenant_id: TENANT.to_vec(),
        state,
        state_generation: generation,
    }
}

fn host() -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Host(HostOrigin {})),
    }
}
fn provider(code: u32, name: &str) -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Provider(ProviderOrigin {
            provider_code: code,
            provider: name.into(),
            release_digest: vec![0xc2; 32],
            route_operation: String::new(),
        })),
    }
}

fn fresh() -> [u8; 16] {
    static NEXT: AtomicUsize = AtomicUsize::new(0x20);
    [u8::try_from(NEXT.fetch_add(1, Ordering::Relaxed) % 250 + 1).unwrap(); 16]
}

std::thread_local! {
    /// The next request's deadline, Unix ms: 2 s after the reading by default (each test runs on its own thread).
    static DEADLINE: std::cell::Cell<u64> = const { std::cell::Cell::new(T0 + 2_000) };
}

fn request(op: &str, rid: [u8; 16], body: Vec<u8>) -> DispatchRequest {
    DispatchRequest {
        request_id: rid.to_vec(),
        operation: op.into(),
        body,
        deadline_unix_ms: DEADLINE.get(),
        ..Default::default()
    }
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

/// Feeds one whole dispatch through `on_packet` and returns the reassembled answer.
fn send(
    s: &mut Session<'_, Deps>,
    role: HandlerRole,
    origin: &DispatchOrigin,
    op: &str,
    body: Vec<u8>,
) -> DispatchResponse {
    let rid = fresh();
    let req = request(op, rid, body);
    let mut out = Vec::new();
    for p in split_dispatch(&rid, role, origin, &req.encode_to_vec()) {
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

fn resolve_as(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    body: Vec<u8>,
) -> DispatchResponse {
    send(
        s,
        HandlerRole::Authorization,
        origin,
        OP_SESSION_RESOLVE,
        body,
    )
}

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

// ---- tests ---------------------------------------------------------------------------------------------------------

/// ALLOW: the agent's host origin, a seeded chain: 200 `FOUND` with the session's view, an Active standing at the
/// issue generation and the catalog's cluster; one admission view, two snapshots, three point reads.
#[test]
fn s118_step4_a_host_dispatch_with_a_seeded_chain_answers_found() {
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(r.status, 200);
    let decoded = wire::decode(&r.body).unwrap();
    // XO ruling TT-A1: the FOUND answer carries storage's qualified reading as read
    assert_eq!(decoded.time, Some(AT));
    let (found, cluster) = decoded.found.expect("found");
    let c = ClusterId::from_bytes(CLUSTER).unwrap();
    assert_eq!(cluster, c);
    let v = &found.record;
    assert_eq!(v.session_id, CredentialId::from_bytes(SID).unwrap());
    assert_eq!(v.principal_id, PrincipalId::from_bytes(PID).unwrap());
    assert_eq!(v.audience, nv_stx_auth::realm::Audience::ClusterMgmt(c));
    assert_eq!(
        v.access_hash,
        nv_stx_auth::token::TokenHash::from_bytes(hash())
    );
    assert_eq!(
        v.assurance,
        nv_stx_auth::session::Assurance::new(2, 3).unwrap()
    );
    assert_eq!(v.state, nv_stx_auth::session::SessionState::Active);
    assert_eq!(v.access_expires_at_ms, T0 + 15 * 60_000);
    assert_eq!(v.principal_state_generation.get(), 3);
    assert_eq!(found.standing.map(|s| s.state_generation.get()), Some(3));
    assert_eq!(d.counts(), (1, 2, 3));
}

/// DENY: a provider origin (CP-023's code, or any other) naming the operation is `AUZ_DENIED` before any handler: no
/// admission view, so no grant, and no read. The Metadata role naming it from the host is refused by that role's
/// allowlist too (an operation never crosses roles).
#[test]
fn s118_step4_a_provider_origin_is_denied_with_no_grant_and_no_read() {
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    for origin in [
        provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-023",
        ),
        provider(7, "cp-005"),
    ] {
        let r = resolve_as(&mut s, &origin, hash().to_vec());
        assert_eq!(detail_code(&r), "AUZ_DENIED");
    }
    let r = send(
        &mut s,
        HandlerRole::Metadata,
        &host(),
        OP_SESSION_RESOLVE,
        hash().to_vec(),
    );
    assert_eq!(detail_code(&r), "AUZ_DENIED");
    assert_eq!(d.counts(), (0, 0, 0));
}

/// (S4.21, the SEAM-17 co-owner's ruling of 14 November 2026: this was the pin of `internal.auz.evaluate` to 501, now
/// its provider-origin deny) DENY: a provider origin (CP-023's code, or any other) naming `internal.auz.evaluate` is
/// refused by the allowlist before any handler, as one naming `internal.auz.session_resolve` still is: no admission
/// view, no grant, no read. An Authorization-role operation storage does not serve stays `ERR_UNSUPPORTED`, from the
/// host too.
#[test]
fn s118_step4_another_authorization_operation_is_unsupported() {
    let (l, d) = (launch(), Deps::new());
    let mut s = opened(&l, &d);
    for origin in [
        provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-023",
        ),
        provider(7, "cp-020"),
    ] {
        for op in [OP_EVALUATE, OP_SESSION_RESOLVE] {
            let r = send(
                &mut s,
                HandlerRole::Authorization,
                &origin,
                op,
                evaluate_tests::any_body(),
            );
            assert_ne!(r.status, 200);
            assert_eq!(detail_code(&r), "AUZ_DENIED");
        }
    }
    let r = send(
        &mut s,
        HandlerRole::Authorization,
        &host(),
        "internal.auz.session_resolve_all",
        hash().to_vec(),
    );
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (501, "ERR_UNSUPPORTED")
    );
    assert_eq!(d.counts(), (0, 0, 0));
}

/// DENY: a body of 31, 33 or 0 bytes is `ERR_MALFORMED_MESSAGE`, before the grant and any read.
#[test]
fn s118_step4_a_malformed_body_is_refused() {
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    let h = hash();
    let mut long = h.to_vec();
    long.push(0);
    for body in [h[..31].to_vec(), long, Vec::new()] {
        let r = resolve_as(&mut s, &host(), body);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    }
    assert_eq!(d.counts(), (0, 0, 0));
}

/// DENY (nv-stx7's TT-A1 condition): at one injected instant, an unknown token, a Suspended principal, a Deleted one and
/// one Active at another state generation all answer the same `DispatchResponse` bytes, in full: 200 with the one
/// `NOT_FOUND` body, which carries the reading and nothing else, so the time never tells two misses apart.
#[test]
fn s118_step4_every_miss_answers_byte_identical_not_found() {
    let answer_for = |p: Option<PrincipalRecord>| {
        let (l, d) = (launch(), Deps::new());
        if let Some(p) = p {
            d.seed(&session(), &index(), &p);
        }
        let mut s = opened(&l, &d);
        resolve_as(&mut s, &host(), hash().to_vec()).encode_to_vec()
    };
    let unknown = answer_for(None);
    let r = decode_response(&unknown).unwrap();
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, wire::encode_not_found(&AT).as_slice())
    );
    let decoded = wire::decode(&r.body).unwrap();
    assert!(decoded.found.is_none());
    assert_eq!(
        decoded.time,
        Some(AT),
        "the NOT_FOUND answer carries the reading"
    );
    for (what, p) in [
        ("suspended", principal(PRINCIPAL_SUSPENDED, 3)),
        ("deleted", principal(PRINCIPAL_DELETED, 3)),
        ("moved generation", principal(PRINCIPAL_ACTIVE, 4)),
    ] {
        assert_eq!(answer_for(Some(p)), unknown, "{what}");
    }
}

/// DENY (XO ruling TT-A1; no TimePolicy row, so no qualified time): a seeded valid chain and an unknown token alike
/// answer 503 `AUZ_TIME_UNTRUSTED` with no admission view, so no grant, and no read. ALLOW on the same chain: with a
/// qualified reading it is 200 `FOUND` carrying that reading.
#[test]
fn tt_a1_no_qualified_time_is_503_with_no_grant_and_no_read() {
    let (l, mut d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    d.time = None;
    let mut s = opened(&l, &d);
    for body in [hash().to_vec(), [0x11; 32].to_vec()] {
        let r = resolve_as(&mut s, &host(), body);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (503, "AUZ_TIME_UNTRUSTED")
        );
    }
    assert_eq!(
        d.counts(),
        (0, 0, 0),
        "no admission view, no begin, no read"
    );
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(r.status, 200);
    let decoded = wire::decode(&r.body).unwrap();
    assert_eq!(decoded.time, Some(AT));
    assert!(decoded.found.is_some());
}

/// nv-stx's TT-A1 condition: every dispatch deadline is clamped to `min(deadline, reading.upper + 5 s)`, with no special
/// case. ALLOW: a far-future deadline (`DEADLINE_NO_WALL_CLOCK`, the agent's) answers `FOUND`, and its grant lives at
/// most 5 s. DENY: a deadline at or before the reading's upper bound is `ERR_DEADLINE_EXCEEDED` with no read.
#[test]
fn tt_a1_a_far_future_deadline_is_clamped_to_five_seconds() {
    let far = deadline_of(nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK, &AT).unwrap();
    let start = std::time::Instant::now();
    assert!(!far.expired(start + MAX_RESOLVE - Duration::from_millis(100)));
    assert!(far.expired(start + MAX_RESOLVE + Duration::from_millis(100)));
    let near = deadline_of(AT.upper_ms + 1_000, &AT).unwrap();
    assert!(near.expired(start + Duration::from_millis(1_100)));
    assert_eq!(
        deadline_of(AT.upper_ms, &AT).unwrap_err(),
        err::ERR_DEADLINE_EXCEEDED
    );

    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    DEADLINE.set(nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(r.status, 200);
    assert!(wire::decode(&r.body).unwrap().found.is_some());
    DEADLINE.set(AT.upper_ms);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(detail_code(&r), "ERR_DEADLINE_EXCEEDED");
    assert_eq!(d.counts(), (1, 2, 3), "only the far-deadline lookup read");
}

/// DENY (fail closed): a store that cannot answer (for a cause other than quorum loss, which is
/// `b509_quorum_loss_is_md_quorum_unavailable_and_any_other_store_failure_stays_dependency_unavailable`'s), and a
/// storage instance with no verified cluster, both answer 503 `AUZ_DEPENDENCY_UNAVAILABLE`, never `NOT_FOUND`; no
/// cluster reads nothing. A reading of no qualified time is `AUZ_TIME_UNTRUSTED`, before the grant.
#[test]
fn s118_step4_a_store_failure_or_no_cluster_is_503() {
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    d.store.authority_down.store(true, Ordering::SeqCst);
    let mut s = opened(&l, &d);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );

    let (l, mut d) = (launch(), Deps::new());
    d.cluster = None;
    let mut s = opened(&l, &d);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );
    assert_eq!(d.counts(), (0, 0, 0));

    let (l, mut d) = (launch(), Deps::new());
    d.time = None;
    let mut s = opened(&l, &d);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(detail_code(&r), "AUZ_TIME_UNTRUSTED");
    assert_eq!(d.counts(), (0, 0, 0));
}

/// B5-09 (SEAM-14 §6 "Metadata quorum loss"; SEAM-20 OD-ERR-18, CT-ERR-09). DENY: a store read CP-019 answered with
/// metadata quorum loss is 503 with `detail_code = MD_QUORUM_UNAVAILABLE` (never an AUZ code), kind
/// `quorum_unavailable` on this internal wire, retryable, with no session in the answer; a store failure of any other
/// cause (`MD_AUTHORITY_UNAVAILABLE`) stays 503 `AUZ_DEPENDENCY_UNAVAILABLE`, kind `dependency_unavailable`, also
/// retryable. The classifier passes only the typed quorum code: every other registered MD code is the dependency
/// answer. ALLOW: the same seeded chain on a healthy store answers 200 `FOUND`.
#[test]
fn b509_quorum_loss_is_md_quorum_unavailable_and_any_other_store_failure_stays_dependency_unavailable()
 {
    let problem =
        |r: &DispatchResponse| -> serde_json::Value { serde_json::from_slice(&r.body).unwrap() };
    for (flag, code, kind) in [
        ("quorum", "MD_QUORUM_UNAVAILABLE", "quorum_unavailable"),
        (
            "authority",
            "AUZ_DEPENDENCY_UNAVAILABLE",
            "dependency_unavailable",
        ),
    ] {
        let (l, d) = (launch(), Deps::new());
        d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
        match flag {
            "quorum" => d.store.unreachable.store(true, Ordering::SeqCst),
            _ => d.store.authority_down.store(true, Ordering::SeqCst),
        }
        let mut s = opened(&l, &d);
        let r = resolve_as(&mut s, &host(), hash().to_vec());
        let p = problem(&r);
        assert_eq!((r.status, detail_code(&r).as_str()), (503, code), "{flag}");
        assert_eq!(p["code"], kind, "{flag}: {p}");
        assert_eq!(p["retry"]["class"], "backoff", "{flag}: {p}");
        // fail closed: a problem document, never a session resolve answer
        assert!(wire::decode(&r.body).is_err(), "{flag}");
    }
    // the classifier: only the typed quorum code passes; every other MD code (and a non-MD one) is the dependency answer
    let mut quorum = 0;
    for e in nv_stx_errors::registry::entries() {
        let want = if e.name() == "MD_QUORUM_UNAVAILABLE" {
            quorum += 1;
            md::MD_QUORUM_UNAVAILABLE
        } else {
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        };
        assert_eq!(store_refusal(e.code()), want, "{}", e.name());
    }
    assert_eq!(
        quorum, 1,
        "harness: the registry holds the quorum code once"
    );
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    let r = resolve_as(&mut s, &host(), hash().to_vec());
    assert_eq!(r.status, 200);
    assert!(wire::decode(&r.body).unwrap().found.is_some());
}

/// B5-09, no oracle (the SEAM-14 owner's requirement 3): under quorum loss, a valid session's hash, a suspended
/// principal's, an unknown one and a random one, each under the same request ID, answer the same `DispatchResponse`
/// bytes in full: the answer is decided by the store's failure, before anything token-specific.
#[test]
fn b509_quorum_loss_answers_every_token_byte_identically() {
    let rid = [0x77; 16];
    let answer_for = |seed: Option<u32>, body: [u8; 32]| {
        let (l, d) = (launch(), Deps::new());
        if let Some(state) = seed {
            d.seed(&session(), &index(), &principal(state, 3));
        }
        d.store.unreachable.store(true, Ordering::SeqCst);
        let mut s = opened(&l, &d);
        send_request(&mut s, &request(OP_SESSION_RESOLVE, rid, body.to_vec())).encode_to_vec()
    };
    let valid = answer_for(Some(PRINCIPAL_ACTIVE), hash());
    let r = decode_response(&valid).unwrap();
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (503, "MD_QUORUM_UNAVAILABLE")
    );
    for (what, seed, body) in [
        ("suspended", Some(PRINCIPAL_SUSPENDED), hash()),
        ("unknown", None, [0x11; 32]),
        ("random", Some(PRINCIPAL_ACTIVE), [0xA5; 32]),
    ] {
        assert_eq!(answer_for(seed, body), valid, "{what}");
    }
}

/// No tracing output, on any path, carries the hash: allow, a miss, a row that fails its checks (CP-019's error
/// log), a store failure, a provider denial and a malformed body. Harness: the capture saw the admission and refusal
/// lines, so the search is not over an empty log.
#[test]
fn s118_step4_the_hash_never_appears_in_any_log() {
    let ((), text) = crate::exec::tests::captured(|| {
        let l = launch();
        let d = Deps::new();
        d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
        let mut s = opened(&l, &d);
        assert_eq!(resolve_as(&mut s, &host(), hash().to_vec()).status, 200);
        // a session row that does not decode: CP-019 logs the family and the reason
        let key = ClusterSessionKey {
            session_id: CredentialId::from_bytes(SID).unwrap(),
        }
        .encode(&d.key_scope())
        .unwrap();
        d.store.rows.lock().unwrap().insert(key, vec![0xFF; 7]);
        assert_eq!(
            resolve_as(&mut s, &host(), hash().to_vec()).body,
            wire::encode_not_found(&AT)
        );
        d.store.rows.lock().unwrap().clear();
        assert_eq!(
            resolve_as(&mut s, &host(), hash().to_vec()).body,
            wire::encode_not_found(&AT)
        );
        d.store.unreachable.store(true, Ordering::SeqCst);
        assert_eq!(resolve_as(&mut s, &host(), hash().to_vec()).status, 503);
        resolve_as(&mut s, &provider(7, "cp-005"), hash().to_vec());
        resolve_as(&mut s, &host(), hash()[..31].to_vec());
    });
    assert!(text.contains("SCC dispatch admitted"), "harness: {text}");
    assert!(text.contains("failed its checks"), "harness: {text}");
    assert!(
        text.contains("SCC session resolve refused"),
        "harness: {text}"
    );
    let h = hash();
    let lower: String = h.iter().map(|b| format!("{b:02x}")).collect();
    let upper = lower.to_uppercase();
    let list = format!("{:?}", &h[..4]);
    let list = list.trim_end_matches(']');
    for needle in [lower.as_str(), upper.as_str(), &lower[..16], list] {
        assert!(!text.contains(needle), "the log carries {needle}: {text}");
    }
}

/// Feeds `req` whole through `on_packet` from the host, as `send` does, and returns the reassembled answer.
fn send_request(s: &mut Session<'_, Deps>, req: &DispatchRequest) -> DispatchResponse {
    let rid = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
    let mut enc = Vec::new();
    for p in split_dispatch(
        &rid,
        HandlerRole::Authorization,
        &host(),
        &req.encode_to_vec(),
    ) {
        match s.on_packet(&encode_packet(p).unwrap()) {
            Next::Answer(a) => {
                for b in a {
                    let ScBody::ProductDispatchResult(r) = b else {
                        panic!("not a result: {b:?}")
                    };
                    enc.extend_from_slice(&r.fragment);
                }
            }
            Next::Close(why) => panic!("closed: {why}"),
        }
    }
    decode_response(&enc).unwrap()
}

/// `internal.auz.session_resolve` from the host carrying `n` path parameters, each value a distinctive marker the log
/// must never show.
fn resolve_with_path_params(n: usize) -> DispatchRequest {
    let mut req = request(OP_SESSION_RESOLVE, fresh(), hash().to_vec());
    req.path_params = (0..n)
        .map(|i| nv_stx_mgmt_api::dispatch::PathParam {
            name: format!("p{i}"),
            value: format!("pathvaluemarker{i}"),
        })
        .collect();
    req
}

/// SEAM-17 INV-MGT-42 (nv-stx3's ruling), storage's inner hop. DENY: nine path parameters (one past
/// `MAX_PATH_PARAMS`) answer `ERR_MALFORMED_MESSAGE` (no 422 here) before any handler (no read), and the warn names the
/// field `path_params` and the bound `count`, never a value or a parameter name. PRESERVE: eight pass the decode and
/// the seeded session resolves (200), with no breach logged.
#[test]
fn s58_an_inner_hop_with_nine_path_params_is_malformed_and_its_warn_names_only_the_bound() {
    let (l, d) = (launch(), Deps::new());
    d.seed(&session(), &index(), &principal(PRINCIPAL_ACTIVE, 3));
    let mut s = opened(&l, &d);
    let req = resolve_with_path_params(nv_stx_mgmt_api::dispatch::MAX_PATH_PARAMS + 1);
    let (r, text) = crate::exec::tests::captured(|| send_request(&mut s, &req));
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    assert_eq!(d.counts(), (0, 0, 0), "refused before any read");
    let line = text
        .lines()
        .find(|l| {
            l.contains("dispatch Param bounds breached (an agent defect); refused as malformed")
        })
        .unwrap_or_else(|| panic!("no breach warn: {text}"));
    assert!(line.starts_with("WARN "), "{line}");
    assert!(line.contains(r#"field="path_params""#), "{line}");
    assert!(line.contains(r#"bound="count""#), "{line}");
    assert!(
        !text.contains("SCC dispatch body refused"),
        "one warn, not two: {text}"
    );
    assert!(
        !text.contains("pathvaluemarker"),
        "a value was logged: {text}"
    );
    assert!(!text.contains("p8"), "a parameter name was logged: {text}");

    // PRESERVE: at the bound the request decodes and the session resolves
    let req = resolve_with_path_params(nv_stx_mgmt_api::dispatch::MAX_PATH_PARAMS);
    let (r, text) = crate::exec::tests::captured(|| send_request(&mut s, &req));
    assert_eq!(r.status, 200, "{text}");
    assert!(!text.contains("Param bounds breached"), "{text}");
}

// S4.21: `internal.auz.evaluate` through the same session and store
#[path = "evaluate_tests.rs"]
mod evaluate_tests;

// S5.8 slice 1, SEAM-14 part I: `internal.auz.evaluate` over the `[System]` target, the same session and store
#[path = "evaluate_system_tests.rs"]
mod evaluate_system_tests;
