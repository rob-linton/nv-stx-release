//! S1.18 issuer: `internal.auz.account_lookup` and `internal.auz.session_issue` through the SCC session
//! (`scc_metadata::Session::on_packet`), over an in-memory store whose transactions ask the real `ScopeGate` before
//! every read and write, with real kernel-minted grants.
//!
//! - ALLOW: the host origin's lookup of a seeded account answers `FOUND` (four reads, nothing written); its issue writes
//!   the `0x28` and `0x29` rows (access only, from storage's reading) and answers `ISSUED`; the same token hash again
//!   answers the stored session `replayed`, with nothing more written.
//! - DENY: a provider origin is `AUZ_DENIED` for both, with no grant and no read; every lookup miss is one byte string;
//!   a probe answers the bytes of a real refusal with no grant, read or write; no qualified time is 503
//!   `AUZ_TIME_UNTRUSTED` with nothing read or written; a store failure 503; an ambiguous commit
//!   `ERR_OUTCOME_UNKNOWN` (500); a malformed body `ERR_MALFORMED_MESSAGE`; no log line carries the login, the verifier, the
//!   token hash or the minted session ID; and no route registry, OpenAPI document or coverage manifest names either
//!   operation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_auth::cluster_session::issue_wire::{
    IssueInput, decode_issue, decode_lookup, encode_issue_refused, encode_issue_request,
    encode_lookup_not_found, encode_lookup_request, encode_probe,
};
use nv_stx_auth::cluster_session::wire;
use nv_stx_errors::NvStxError;
use nv_stx_kernel::authority::LocalService;
use nv_stx_metadata::authority::{
    ClusterSessionKey, CommitOutcome, GuardedTxn, LocalCredentialKey, LoginNameKey, MarkerPut,
    MdError, MetadataAuthority, ObjectSelector, PrincipalKey, ProductRealmKey, ReadSnapshot,
    ReadTs, Record, RecordKey, SnapshotRecord, TxnOptions, VersionRecordView, Versioned,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
    REALM_DISABLED,
};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_mgmt_api::dispatch::decode_response;
use nv_stx_mgmt_api::scc::{
    DispatchOrigin, HandlerRole, Hello, HostOrigin, OriginFrom, ProviderOrigin, ScBody,
    encode_packet, split_dispatch,
};
use nv_stx_types::id::{ClusterId, CommitId, CredentialId, PrincipalId, TenantId};
use prost::Message as _;

use super::*;
use crate::scc_metadata::{MetadataHandler, Next, SccLaunch, Session};
use crate::scc_session::{AdmissionLive, OP_SESSION_RESOLVE};

const REALM: [u8; 16] = [0x71; 16];
/// The payload digest of the bootstrap statement the product start verified.
const DIGEST: [u8; 32] = [0xD5; 32];
/// `bootstrap_realm_id(DIGEST)`, written out from nv-stx2's pinned vector (never derived here).
const STATEMENT_REALM: [u8; 16] = [
    0xb4, 0x14, 0xc2, 0xd2, 0x52, 0x32, 0x12, 0x82, 0x57, 0x53, 0x9e, 0xde, 0xbe, 0x5f, 0xf5, 0x3f,
];
const LOGIN: &str = "zq-operator-login";
const PID: [u8; 16] = [0xA1; 16];
const CID: [u8; 16] = [0x25; 16];
const TENANT: [u8; 16] = [0x0E; 16];
const CLUSTER: [u8; 16] = [0x09; 16];
/// The session ID the deps mint: distinct bytes, so the log search can find them.
const SID: [u8; 16] = [
    0x3C, 0x91, 0x5E, 0x07, 0xD2, 0x48, 0xAF, 0x13, 0x6B, 0xC4, 0x29, 0x8E, 0x75, 0xF0, 0x1A, 0xB7,
];
/// The CommitId the deps mint for every issue scope.
const ISSUE_COMMIT: [u8; 16] = [0x31; 16];
const T0: u64 = 1_800_000_000_000;
const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";
/// Storage's qualified reading: `[T0 - 20, T0 + 20]` ms, `Qualified`.
const AT: wire::ServedTime = wire::ServedTime {
    lower_ms: T0 - 20,
    upper_ms: T0 + 20,
    quality: wire::QUALITY_QUALIFIED,
};

/// A token hash whose 32 bytes are all distinct (searchable in the logs).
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
    commits: AtomicUsize,
    unreachable: AtomicBool,
    /// The commit lands but its answer is lost.
    ambiguous: AtomicBool,
}

struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    /// Inserts (expected absent) and plain puts, in order.
    writes: Vec<(Vec<u8>, Vec<u8>, bool)>,
}

fn refused() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

impl StoreTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.store.gets.fetch_add(1, Ordering::SeqCst);
        let key = k.encode(&self.scope)?;
        self.gate.get::<R>(&key)?;
        if self.store.unreachable.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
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
        // TikvTxn's order (S4.21): the gate sees the answer, the base of a revoke's compare-and-set
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }
    fn queue<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.put(&key, v, expected)?;
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.writes.push((key, body, expected == Some(None)));
        Ok(())
    }
}

impl GuardedTxn for StoreTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k)
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.read(k)
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        self.queue(k, v, None)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        self.queue(k, v, Some(expected))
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
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        self.store.commits.fetch_add(1, Ordering::SeqCst);
        if marker.is_none() && self.scope.self_marked_commit().is_none() && !self.writes.is_empty()
        {
            return Err(NvStxError::builder(err::ERR_UNSUPPORTED).build());
        }
        let mut rows = self.store.rows.lock().unwrap();
        // all or nothing: every insert's absence is checked first
        if self
            .writes
            .iter()
            .any(|(k, _, insert)| *insert && rows.contains_key(k))
        {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        for (k, b, _) in self.writes {
            rows.insert(k, b);
        }
        if self.store.ambiguous.load(Ordering::SeqCst) {
            let id = self.scope.self_marked_commit().unwrap();
            return Err(NvStxError::builder(md::MD_AMBIGUOUS_COMMIT)
                .reconcile(nv_stx_errors::ReconcileRef::Commit {
                    commit_id: u128::from_be_bytes(*id.as_bytes()),
                })
                .build());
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
    time: Option<wire::ServedTime>,
    /// The verified statement's digest (`None`: storage started without one).
    digest: Option<[u8; 32]>,
    /// Admission views read: a grant is minted only after one.
    lives: AtomicUsize,
    /// ID pairs minted.
    mints: AtomicUsize,
    rt: tokio::runtime::Runtime,
}

impl Deps {
    fn new() -> Self {
        Self {
            store: Store::default(),
            cluster: Some(ClusterId::from_bytes(CLUSTER).unwrap()),
            local: local(),
            time: Some(AT),
            digest: Some(DIGEST),
            lives: AtomicUsize::new(0),
            mints: AtomicUsize::new(0),
            rt: tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap(),
        }
    }
    /// (admission views, begins, point reads, commits, ID mints)
    fn counts(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.lives.load(Ordering::SeqCst),
            self.store.begins.load(Ordering::SeqCst),
            self.store.gets.load(Ordering::SeqCst),
            self.store.commits.load(Ordering::SeqCst),
            self.mints.load(Ordering::SeqCst),
        )
    }
    fn row_count(&self) -> usize {
        self.store.rows.lock().unwrap().len()
    }
    /// A real lookup grant's scope, to encode the seed keys exactly as the lookup will.
    fn key_scope(&self) -> MetadataScope {
        let live = AdmissionLive {
            local: self.local,
            admission: Some(self.local.admission),
        };
        let g = nv_stx_kernel::authority::mint_cluster_account_lookup_grant(
            &live,
            &self.local,
            nv_stx_errors::Deadline::after(std::time::Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        MetadataScope::for_cluster_account_lookup(g)
    }
    /// The stored Session `0x28` row of the first minted session ID (its key encoded under a real session-read grant's
    /// scope, as the verifier reads it).
    fn stored_session(&self) -> ClusterSessionRecord {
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
        let key = ClusterSessionKey {
            session_id: CredentialId::from_bytes(SID).unwrap(),
        }
        .encode(&MetadataScope::for_cluster_session_read(g))
        .unwrap();
        let body = self.store.rows.lock().unwrap().get(&key).cloned();
        <ClusterSessionRecord as Record>::decode_body(
            &body.expect("the 0x28 row is stored"),
            <ClusterSessionRecord as Record>::SCHEMA_VERSION,
        )
        .unwrap()
    }
    fn put<R: Record>(&self, k: &R::Key, r: &R) {
        let key = k.encode(&self.key_scope()).unwrap();
        let mut body = Vec::new();
        r.encode_body(&mut body).unwrap();
        self.store.rows.lock().unwrap().insert(key, body);
    }
    fn seed_realm(&self, state: u32) {
        self.put(
            &ProductRealmKey { realm_id: REALM },
            &ProductRealmBody {
                realm_id: REALM.to_vec(),
                state,
            },
        );
    }
    /// A tenant-homed account: realm, login entry (homed at `entry_home`), principal and credential.
    fn seed_account(&self, entry_home: Option<[u8; 16]>) {
        self.seed_realm(REALM_ACTIVE);
        self.put(
            &LoginNameKey {
                realm_id: REALM,
                login: LOGIN.as_bytes().to_vec(),
            },
            &LoginNameEntry {
                principal_id: PID.to_vec(),
                credential_id: CID.to_vec(),
                home_tenant_id: entry_home.map_or_else(Vec::new, |t| t.to_vec()),
            },
        );
        let home = Some(TenantId::from_bytes(TENANT).unwrap());
        let principal = PrincipalId::from_bytes(PID).unwrap();
        self.put(
            &PrincipalKey { home, principal },
            &PrincipalRecord {
                principal_id: PID.to_vec(),
                kind: 1,
                home_tenant_id: TENANT.to_vec(),
                state: PRINCIPAL_ACTIVE,
                state_generation: 7,
            },
        );
        self.put(
            &LocalCredentialKey {
                home,
                principal,
                credential: CredentialId::from_bytes(CID).unwrap(),
            },
            &LocalCredentialBody {
                credential_id: CID.to_vec(),
                principal_id: PID.to_vec(),
                realm_id: REALM.to_vec(),
                verifier: PHC.to_owned(),
                generation: 2,
                must_change: false,
                state: CREDENTIAL_ACTIVE,
            },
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
    // (S4.21) the issue path never evaluates, so no namespace is known here: fails closed
    fn namespace_known(&self, _scope: &nv_stx_types::NamespaceScope) -> bool {
        false
    }
    fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
}

impl IssueDeps for Deps {
    fn mint_issue_ids(&self) -> Option<(CredentialId, CommitId)> {
        let n = self.mints.fetch_add(1, Ordering::SeqCst);
        let mut sid = SID;
        sid[15] = sid[15].wrapping_add(u8::try_from(n).unwrap());
        Some((
            CredentialId::from_bytes(sid).unwrap(),
            CommitId::from_bytes(ISSUE_COMMIT).unwrap(),
        ))
    }
}

impl RevokeDeps for Deps {
    fn mint_revoke_commit(&self) -> Option<CommitId> {
        self.mints.fetch_add(1, Ordering::SeqCst);
        Some(CommitId::from_bytes([0x41; 16]).unwrap())
    }
}

impl RealmConfirmDeps for Deps {
    fn statement_digest(&self) -> Option<[u8; 32]> {
        self.digest
    }
}

// The product handler's routing for this role, over the test deps
impl MetadataHandler for Deps {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
        match request.operation.as_str() {
            OP_SESSION_RESOLVE => crate::scc_session::answer(self, origin, &id, request),
            OP_ACCOUNT_LOOKUP => answer_lookup(self, origin, &id, request),
            OP_SESSION_ISSUE => answer_issue(self, origin, &id, request),
            OP_REALM_CONFIRM => answer_realm_confirm(self, origin, &id, request),
            OP_SESSION_REVOKE => answer_revoke(self, origin, &id, request),
            _ => dispatch::problem_response(err::ERR_UNSUPPORTED, &id).unwrap(),
        }
    }
}

// ---- the session ---------------------------------------------------------------------------------------------------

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

fn send(
    s: &mut Session<'_, Deps>,
    origin: &DispatchOrigin,
    op: &str,
    body: Vec<u8>,
) -> DispatchResponse {
    let rid = fresh();
    let req = DispatchRequest {
        request_id: rid.to_vec(),
        operation: op.into(),
        body,
        deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
        ..Default::default()
    };
    let mut out = Vec::new();
    for p in split_dispatch(
        &rid,
        HandlerRole::Authorization,
        origin,
        &req.encode_to_vec(),
    ) {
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

fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

fn lookup_body() -> Vec<u8> {
    encode_lookup_request(&REALM, LOGIN)
}

fn input(generation: u64) -> IssueInput {
    IssueInput {
        realm_id: REALM,
        principal_id: PID,
        credential_id: CID,
        credential_generation: generation,
        home: Some(TENANT),
        token_hash: hash(),
    }
}

// ---- tests ---------------------------------------------------------------------------------------------------------

/// ALLOW: the host's lookup of a seeded tenant-homed account answers 200 `FOUND` with the credential row and the
/// principal's facts: one admission view, one snapshot, four point reads, no commit, no ID minted.
#[test]
fn s118_issuer_a_host_lookup_of_a_seeded_account_answers_found() {
    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    let mut s = opened(&l, &d);
    let r = send(&mut s, &host(), OP_ACCOUNT_LOOKUP, lookup_body());
    assert_eq!(r.status, 200);
    let f = decode_lookup(&r.body).unwrap().expect("found");
    assert_eq!(f.verifier.as_str(), PHC);
    assert_eq!(
        (f.credential_id, f.principal_id, f.realm_id, f.home),
        (CID, PID, REALM, Some(TENANT))
    );
    assert_eq!(
        (
            f.generation,
            f.state,
            f.principal_state,
            f.principal_state_generation
        ),
        (2, CREDENTIAL_ACTIVE, PRINCIPAL_ACTIVE, 7)
    );
    assert_eq!(d.counts(), (1, 1, 4, 0, 0));
}

/// DENY: an unknown login, a disabled realm, and an entry naming another home than the rows' (cross-home) answer the
/// same `DispatchResponse` bytes, in full: 200 with the one `NOT_FOUND` body. Nothing is written.
#[test]
fn s118_issuer_every_lookup_miss_is_one_byte_string() {
    let answer_for = |seed: &dyn Fn(&Deps)| {
        let (l, d) = (launch(), Deps::new());
        seed(&d);
        let rows = d.row_count();
        let mut s = opened(&l, &d);
        let r = send(&mut s, &host(), OP_ACCOUNT_LOOKUP, lookup_body());
        assert_eq!(d.row_count(), rows);
        r.encode_to_vec()
    };
    let unknown = answer_for(&|d| d.seed_realm(REALM_ACTIVE));
    let r = decode_response(&unknown).unwrap();
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, encode_lookup_not_found().as_slice())
    );
    assert_eq!(
        answer_for(&|d| {
            d.seed_account(Some(TENANT));
            d.seed_realm(REALM_DISABLED);
        }),
        unknown,
        "a disabled realm"
    );
    assert_eq!(
        answer_for(&|d| d.seed_account(None)),
        unknown,
        "an entry naming the system home, the rows in a tenant"
    );
}

/// DENY: a provider origin (CP-023's code or any other) naming either operation is `AUZ_DENIED` before any handler:
/// no admission view, no grant, no read, no mint.
#[test]
fn s118_issuer_a_provider_origin_is_denied_both_operations() {
    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    let mut s = opened(&l, &d);
    for origin in [
        provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-023",
        ),
        provider(7, "cp-005"),
    ] {
        for (op, body) in [
            (OP_ACCOUNT_LOOKUP, lookup_body()),
            (OP_SESSION_ISSUE, encode_issue_request(&input(2))),
        ] {
            let r = send(&mut s, &origin, op, body);
            assert_eq!(detail_code(&r), "AUZ_DENIED", "{op}");
        }
    }
    assert_eq!(d.counts(), (0, 0, 0, 0, 0));
}

/// ALLOW: a real issue writes exactly the `0x28` and `0x29` rows in one commit and answers `ISSUED`: the minted session
/// ID, access only (access = idle = absolute = the reading's lower bound + 60 min), the locked principal's state
/// generation, the catalog's cluster. The same token hash again replays the stored session (`replayed`, the first ID,
/// nothing more written); the verifier's resolve finds it.
#[test]
fn s118_issuer_an_issue_writes_two_rows_and_a_retry_replays() {
    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    let before = d.row_count();
    let mut s = opened(&l, &d);
    let r = send(
        &mut s,
        &host(),
        OP_SESSION_ISSUE,
        encode_issue_request(&input(2)),
    );
    assert_eq!(r.status, 200);
    let got = decode_issue(&r.body).unwrap().expect("issued");
    let expires = AT.lower_ms + 60 * 60_000;
    assert_eq!(got.session_id, SID);
    assert_eq!(got.cluster_id, CLUSTER);
    assert_eq!(got.principal_state_generation, 7);
    assert_eq!(got.auth_time_ms, AT.lower_ms);
    assert_eq!(
        (
            got.access_expires_at_ms,
            got.idle_expires_at_ms,
            got.absolute_expires_at_ms
        ),
        (expires, expires, expires)
    );
    assert!(!got.replayed);
    assert_eq!(d.row_count(), before + 2, "exactly the 0x28 and 0x29 rows");
    assert_eq!(d.store.commits.load(Ordering::SeqCst), 1);
    // nv-stx5's ruling (b): the 0x28 row records the CommitId storage minted for this issue's scope
    assert_eq!(d.stored_session().commit_id, ISSUE_COMMIT.to_vec());

    let r = send(
        &mut s,
        &host(),
        OP_SESSION_ISSUE,
        encode_issue_request(&input(2)),
    );
    let again = decode_issue(&r.body).unwrap().expect("replayed");
    assert!(again.replayed);
    assert_eq!(again.session_id, SID, "the stored ID, never a second mint");
    assert_eq!(d.row_count(), before + 2, "nothing more written");

    let r = send(&mut s, &host(), OP_SESSION_RESOLVE, hash().to_vec());
    let (found, _) = wire::decode(&r.body).unwrap().found.expect("resolves");
    assert_eq!(
        found.record.session_id,
        CredentialId::from_bytes(SID).unwrap()
    );
}

/// DENY: a probe answers 200 with exactly the bytes of a real refusal (a stale credential generation), after the
/// time read and with no admission view, grant, read, write or mint; the real refusal writes nothing either.
#[test]
fn s118_issuer_a_probe_is_a_refusal_with_no_grant_read_or_write() {
    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    let rows = d.row_count();
    let mut s = opened(&l, &d);
    let probe = send(&mut s, &host(), OP_SESSION_ISSUE, encode_probe());
    assert_eq!(d.counts(), (0, 0, 0, 0, 0), "the probe read nothing");
    let stale = send(
        &mut s,
        &host(),
        OP_SESSION_ISSUE,
        encode_issue_request(&input(1)),
    );
    assert_eq!((probe.status, stale.status), (200, 200));
    assert_eq!(probe.body, stale.body);
    assert_eq!(probe.body, encode_issue_refused());
    assert_eq!(d.row_count(), rows, "a refusal writes nothing");
    assert_eq!(d.store.commits.load(Ordering::SeqCst), 0);
}

/// DENY (XO ruling TT-A1): with no qualified time, a lookup, a real issue and a probe are each 503
/// `AUZ_TIME_UNTRUSTED` with no admission view, grant, read, write or mint: no `0x28` exists afterwards.
#[test]
fn s118_issuer_no_qualified_time_is_503_and_writes_nothing() {
    let (l, mut d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    d.time = None;
    let rows = d.row_count();
    let mut s = opened(&l, &d);
    for (op, body) in [
        (OP_ACCOUNT_LOOKUP, lookup_body()),
        (OP_SESSION_ISSUE, encode_issue_request(&input(2))),
        (OP_SESSION_ISSUE, encode_probe()),
    ] {
        let r = send(&mut s, &host(), op, body);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (503, "AUZ_TIME_UNTRUSTED")
        );
    }
    assert_eq!(d.counts(), (0, 0, 0, 0, 0));
    assert_eq!(d.row_count(), rows);
}

/// DENY: a store that cannot answer is 503 `AUZ_DEPENDENCY_UNAVAILABLE` for both (never `NOT_FOUND` or `REFUSED`);
/// an ambiguous commit is `ERR_OUTCOME_UNKNOWN` (500, reconcile `commit`); no cluster identity is 503 before any grant.
#[test]
fn s118_issuer_store_failure_ambiguity_and_no_cluster_are_503() {
    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    d.store.unreachable.store(true, Ordering::SeqCst);
    let mut s = opened(&l, &d);
    for (op, body) in [
        (OP_ACCOUNT_LOOKUP, lookup_body()),
        (OP_SESSION_ISSUE, encode_issue_request(&input(2))),
    ] {
        let r = send(&mut s, &host(), op, body);
        assert_eq!(
            (r.status, detail_code(&r).as_str()),
            (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
            "{op}"
        );
    }

    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    d.store.ambiguous.store(true, Ordering::SeqCst);
    let mut s = opened(&l, &d);
    let r = send(
        &mut s,
        &host(),
        OP_SESSION_ISSUE,
        encode_issue_request(&input(2)),
    );
    // (SEAM-20 §3.21) outcome_unknown renders 500, with the issue's CommitId to reconcile by (operator audience)
    assert_eq!(
        (r.status, detail_code(&r).as_str()),
        (500, "ERR_OUTCOME_UNKNOWN")
    );
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(p["reconcile"]["kind"], "commit");
    assert_eq!(p["effect"], "unknown");
    // nv-stx5's ruling (b): the reconcile names the issue's CommitId, the very one the landed 0x28 row records
    let own = CommitId::from_bytes(ISSUE_COMMIT).unwrap();
    assert_eq!(p["reconcile"]["id"], own.to_text());
    assert!(d.stored_session().records_commit(&own));

    let (l, mut d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    d.cluster = None;
    let mut s = opened(&l, &d);
    let r = send(
        &mut s,
        &host(),
        OP_SESSION_ISSUE,
        encode_issue_request(&input(2)),
    );
    assert_eq!(detail_code(&r), "AUZ_DEPENDENCY_UNAVAILABLE");
    assert_eq!(d.counts(), (0, 0, 0, 0, 0));
}

/// DENY: a malformed body (not the message, an empty login, a probe carrying a field, generation 0) is
/// `ERR_MALFORMED_MESSAGE` before any grant or read.
#[test]
fn s118_issuer_a_malformed_body_is_refused() {
    let (l, d) = (launch(), Deps::new());
    d.seed_account(Some(TENANT));
    let mut s = opened(&l, &d);
    let probe_plus = nv_stx_auth::cluster_session::issue_wire::SessionIssueRequest {
        probe: true,
        token_hash: hash().to_vec(),
        ..Default::default()
    };
    for (op, body) in [
        (OP_ACCOUNT_LOOKUP, vec![0xFF; 9]),
        (OP_ACCOUNT_LOOKUP, encode_lookup_request(&REALM, "")),
        (OP_SESSION_ISSUE, probe_plus.encode_to_vec()),
        (OP_SESSION_ISSUE, encode_issue_request(&input(0))),
    ] {
        let r = send(&mut s, &host(), op, body);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{op}");
    }
    assert_eq!(d.counts(), (0, 0, 0, 0, 0));
}

/// No tracing output, on any path, carries the login, the verifier, the token hash or the minted session ID: a found
/// lookup, an issue, a replay, a refusal, a store failure, a provider denial. Harness: the capture saw the admission and
/// refusal lines, so the search is not over an empty log.
#[test]
fn s118_issuer_no_log_carries_a_login_verifier_hash_or_session_id() {
    let ((), text) = crate::exec::tests::captured(|| {
        let l = launch();
        let d = Deps::new();
        d.seed_account(Some(TENANT));
        let mut s = opened(&l, &d);
        assert_eq!(
            send(&mut s, &host(), OP_ACCOUNT_LOOKUP, lookup_body()).status,
            200
        );
        let issue = encode_issue_request(&input(2));
        assert_eq!(
            send(&mut s, &host(), OP_SESSION_ISSUE, issue.clone()).status,
            200
        );
        send(&mut s, &host(), OP_SESSION_ISSUE, issue.clone());
        send(
            &mut s,
            &host(),
            OP_SESSION_ISSUE,
            encode_issue_request(&input(1)),
        );
        send(
            &mut s,
            &provider(7, "cp-005"),
            OP_ACCOUNT_LOOKUP,
            lookup_body(),
        );
        d.store.unreachable.store(true, Ordering::SeqCst);
        assert_eq!(
            send(&mut s, &host(), OP_ACCOUNT_LOOKUP, lookup_body()).status,
            503
        );
        assert_eq!(send(&mut s, &host(), OP_SESSION_ISSUE, issue).status, 503);
    });
    assert!(text.contains("SCC dispatch admitted"), "harness: {text}");
    assert!(
        text.contains("SCC cluster issuer refused"),
        "harness: {text}"
    );
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let h = hash();
    let needles = [
        LOGIN.to_owned(),
        "argon2".to_owned(),
        "c2FsdHNhbHQ".to_owned(),
        hex(&h),
        hex(&h).to_uppercase(),
        hex(&h)[..16].to_owned(),
        format!("{:?}", &h[..4]).trim_end_matches(']').to_owned(),
        hex(&SID),
        hex(&SID)[..16].to_owned(),
        format!("{:?}", &SID[..4]).trim_end_matches(']').to_owned(),
    ];
    for n in &needles {
        assert!(!text.contains(n.as_str()), "the log carries {n}: {text}");
    }
}

/// Neither operation is a route: no route-registry row, OpenAPI operation or coverage-manifest entry names it (like
/// `internal.auz.session_resolve`).
#[test]
fn s118_issuer_no_route_registry_openapi_or_coverage_entry_names_the_operations() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/openapi");
    let mut read = 0;
    for f in [
        "route-registry.v1.json",
        "nv-stx-management.v1.openapi.json",
        "coverage-manifest.json",
    ] {
        let text = std::fs::read_to_string(root.join(f)).unwrap();
        assert!(text.len() > 100, "harness: {f} is empty");
        read += 1;
        for op in [
            OP_ACCOUNT_LOOKUP,
            OP_SESSION_ISSUE,
            OP_REALM_CONFIRM,
            OP_SESSION_REVOKE,
        ] {
            assert!(!text.contains(op), "{f} names {op}");
        }
    }
    assert_eq!(read, 3);
}

// ---- realm confirm (S1.18 wiring; nv-stx5's SEAM-03 conditions of 14 November 2026) ----------------------------------

impl Deps {
    /// The ProductRealm `0x03` row under `key_realm`, its body naming `body_realm` in `state`.
    fn seed_realm_row(&self, key_realm: [u8; 16], body_realm: [u8; 16], state: u32) {
        self.put(
            &ProductRealmKey {
                realm_id: key_realm,
            },
            &ProductRealmBody {
                realm_id: body_realm.to_vec(),
                state,
            },
        );
    }
}

/// ALLOW (nv-stx5's conditions 1, 2, 4): the host's realm confirm, with the statement's realm row present and Active,
/// answers 200 with the realm derived from storage's own statement (nv-stx2's pinned vector) and the catalog's cluster:
/// one admission view, one transaction, exactly one point read, no commit, no ID minted, nothing written.
#[test]
fn s118_realm_confirm_answers_the_statements_realm_when_its_row_is_active() {
    let (l, d) = (launch(), Deps::new());
    d.seed_realm_row(STATEMENT_REALM, STATEMENT_REALM, REALM_ACTIVE);
    let before = d.row_count();
    let mut s = opened(&l, &d);
    let r = send(&mut s, &host(), OP_REALM_CONFIRM, Vec::new());
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        nv_stx_auth::cluster_session::issue_wire::decode_realm_confirmed(&r.body).unwrap(),
        (STATEMENT_REALM, CLUSTER)
    );
    assert_eq!(d.counts(), (1, 1, 1, 0, 0));
    assert_eq!(d.row_count(), before);
}

/// DENY (nv-stx5's condition 3): no row for the statement's realm (none at all, or only another realm's), a disabled
/// realm, and a row whose body names another realm are each 503 `AUZ_DEPENDENCY_UNAVAILABLE` after one point read for
/// the statement's realm, and nothing is created or written.
#[test]
fn s118_realm_confirm_refuses_an_absent_inactive_or_foreign_row_and_writes_nothing() {
    type Seed<'a> = &'a dyn Fn(&Deps);
    let cases: [(&str, Seed<'_>); 4] = [
        ("no realm row", &|_| {}),
        ("only another realm's row", &|d| d.seed_realm(REALM_ACTIVE)),
        ("a disabled realm", &|d| {
            d.seed_realm_row(STATEMENT_REALM, STATEMENT_REALM, REALM_DISABLED);
        }),
        ("a row whose body names another realm", &|d| {
            d.seed_realm_row(STATEMENT_REALM, REALM, REALM_ACTIVE);
        }),
    ];
    for (what, seed) in cases {
        let (l, d) = (launch(), Deps::new());
        seed(&d);
        let before = d.row_count();
        let mut s = opened(&l, &d);
        let r = send(&mut s, &host(), OP_REALM_CONFIRM, Vec::new());
        assert_eq!(r.status, 503, "{what}");
        assert_eq!(detail_code(&r), "AUZ_DEPENDENCY_UNAVAILABLE", "{what}");
        assert_eq!(d.counts(), (1, 1, 1, 0, 0), "{what}");
        assert_eq!(d.row_count(), before, "{what}: nothing created");
    }
}

/// DENY: a provider origin is `AUZ_DENIED`; a request naming a realm (any body) is `ERR_MALFORMED_MESSAGE`; no
/// qualified time is `AUZ_TIME_UNTRUSTED`; a storage started without a verified statement, or with no verified catalog,
/// is 503: each before any admission view, grant or read. ALLOW on the same fixture: the empty host request.
#[test]
fn s118_realm_confirm_refuses_providers_named_realms_and_a_storage_without_a_statement() {
    let (l, d) = (launch(), Deps::new());
    d.seed_realm_row(STATEMENT_REALM, STATEMENT_REALM, REALM_ACTIVE);
    let mut s = opened(&l, &d);
    for origin in [
        provider(
            nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            "cp-023",
        ),
        provider(7, "cp-005"),
    ] {
        let r = send(&mut s, &origin, OP_REALM_CONFIRM, Vec::new());
        assert_eq!(detail_code(&r), "AUZ_DENIED");
    }
    for body in [STATEMENT_REALM.to_vec(), REALM.to_vec(), vec![0]] {
        let r = send(&mut s, &host(), OP_REALM_CONFIRM, body);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    }
    assert_eq!(d.counts(), (0, 0, 0, 0, 0), "nothing viewed or read");
    assert_eq!(
        send(&mut s, &host(), OP_REALM_CONFIRM, Vec::new()).status,
        200,
        "the allow on the same fixture"
    );

    for (what, change, code) in [
        (
            "no qualified time",
            (|d: &mut Deps| d.time = None) as fn(&mut Deps),
            "AUZ_TIME_UNTRUSTED",
        ),
        (
            "no verified statement",
            |d: &mut Deps| d.digest = None,
            "AUZ_DEPENDENCY_UNAVAILABLE",
        ),
        (
            "no verified catalog",
            |d: &mut Deps| d.cluster = None,
            "AUZ_DEPENDENCY_UNAVAILABLE",
        ),
    ] {
        let (l, mut d) = (launch(), Deps::new());
        d.seed_realm_row(STATEMENT_REALM, STATEMENT_REALM, REALM_ACTIVE);
        change(&mut d);
        let mut s = opened(&l, &d);
        let r = send(&mut s, &host(), OP_REALM_CONFIRM, Vec::new());
        assert_eq!(r.status, 503, "{what}");
        assert_eq!(detail_code(&r), code, "{what}");
        assert_eq!(
            d.counts(),
            (0, 0, 0, 0, 0),
            "{what}: nothing viewed or read"
        );
    }
}

// (S4.21 cluster logout) `internal.auz.session_revoke` over the same session, store and deps
#[path = "revoke_tests.rs"]
mod revoke;
