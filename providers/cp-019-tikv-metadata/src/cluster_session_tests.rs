//! S1.18 verifier step 3: `cluster_session::resolve` and `to_cluster_view` over an in-memory store whose transactions
//! ask the real `ScopeGate` before every read (as `TikvTxn` does) and count every point read, range read and begin.
//! ALLOW: a seeded `0x29` + `0x28` + `0x04` chain resolves with exactly three point reads and no range read. DENY: each
//! break answers `Ok(None)` alike; a store failure is `Err`; another scope or no cluster identity reads nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::bucket_admin::tests::{NoSnap, block_on};
use crate::read_snapshot::ScopedSnapshot;
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{
    CommitOutcome, Guard, MarkerPut, ObjectSelector, Record, RecordKey, ScanKey, ScanRows,
    ScopedRange, VersionRecordView, Versioned,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_DELETED, PRINCIPAL_SUSPENDED};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::generation::NamespaceEpoch;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const HASH: [u8; 32] = [0x5A; 32];
const SID: [u8; 16] = [0x28; 16];
const PID: [u8; 16] = [0xA1; 16];
const TENANT: [u8; 16] = [0x0E; 16];
const CLUSTER: [u8; 16] = [0x09; 16];
const T0: u64 = 1_800_000_000_000;

/// The in-memory store: encoded values by key, with counters and a failure switch.
#[derive(Default)]
struct Store {
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    begins: AtomicUsize,
    gets: AtomicUsize,
    scans: AtomicUsize,
    /// Locking reads (`get_for_update`): the lookup never takes one.
    locked: AtomicUsize,
    /// Commits: the lookup never commits; its transactions end in rollback.
    commits: AtomicUsize,
    rollbacks: AtomicUsize,
    /// Every point read fails as the store would when it cannot answer.
    unreachable: AtomicBool,
    /// Every point read fails with this code instead (nv-stx5's rider 2: each store failure class).
    fail_with: Mutex<Option<ErrorCode>>,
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
        if self.store.unreachable.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        if let Some(code) = *self.store.fail_with.lock().unwrap() {
            return Err(NvStxError::builder(code).build());
        }
        let bytes = self.store.rows.lock().unwrap().get(&key).cloned();
        bytes
            .map(|b| crate::authority::decode_record::<R>(&key, &b))
            .transpose()
    }
    async fn scan<R: Record>(
        &mut self,
        _r: &ScopedRange<R>,
        _limit: u32,
    ) -> Result<ScanRows<R>, MdError>
    where
        R::Key: ScanKey,
    {
        self.store.scans.fetch_add(1, Ordering::SeqCst);
        self.gate.scan_of::<R>()?;
        Ok(Vec::new())
    }
    async fn get_for_update<R: Record>(
        &mut self,
        _k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.store.locked.fetch_add(1, Ordering::SeqCst);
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
    async fn guard(&mut self, _g: Guard) -> Result<(), MdError> {
        Err(refused())
    }
    async fn get_fenced<R: Record>(
        &mut self,
        _k: &R::Key,
        _expected: NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        Err(refused())
    }
    async fn commit(self, _marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        self.store.commits.fetch_add(1, Ordering::SeqCst);
        Err(refused())
    }
    async fn rollback(self) -> Result<(), MdError> {
        self.store.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

impl MetadataAuthority for Store {
    type Txn<'a> = StoreTxn<'a>;
    type Snapshot<'a> = ScopedSnapshot<NoSnap>;

    async fn read_snapshot(
        &self,
        _scope: &MetadataScope,
        _at: Option<nv_stx_metadata::authority::ReadTs>,
    ) -> Result<ScopedSnapshot<NoSnap>, MdError> {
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

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn read_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_read(deadline())
}
fn cluster() -> ClusterId {
    ClusterId::from_bytes(CLUSTER).unwrap()
}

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
        access_hash: HASH.to_vec(),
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
        credential_kind: u32::from(KIND_ACCESS_TOKEN),
        token_hash: HASH.to_vec(),
        credential_id: SID.to_vec(),
        principal_id: PID.to_vec(),
    }
}
fn principal() -> PrincipalRecord {
    PrincipalRecord {
        principal_id: PID.to_vec(),
        kind: 1,
        home_tenant_id: TENANT.to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 3,
    }
}

/// The value bytes CP-019 stores for `r` at `key`, owner-stamped from the key's administrative scope.
fn value_of<R: Record>(key: &[u8], owner_tenant: [u8; 16], r: &R) -> Vec<u8> {
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(key).unwrap();
    encode_value(&kh, &header, &body).unwrap()
}

fn index_key() -> Vec<u8> {
    CredentialHashIndexKey {
        credential_kind: KIND_ACCESS_TOKEN,
        token_hash: HASH,
    }
    .encode(&read_scope())
    .unwrap()
}
fn session_key() -> Vec<u8> {
    ClusterSessionKey {
        session_id: CredentialId::from_bytes(SID).unwrap(),
    }
    .encode(&read_scope())
    .unwrap()
}
fn principal_key(home: Option<[u8; 16]>) -> Vec<u8> {
    PrincipalKey {
        home: home.map(|t| TenantId::from_bytes(t).unwrap()),
        principal: PrincipalId::from_bytes(PID).unwrap(),
    }
    .encode(&read_scope())
    .unwrap()
}

impl Store {
    fn put_raw(&self, key: Vec<u8>, bytes: Vec<u8>) {
        self.rows.lock().unwrap().insert(key, bytes);
    }
    fn seed_index(&self, r: &CredentialHashIndexRecord) {
        let k = index_key();
        self.put_raw(k.clone(), value_of(&k, [0; 16], r));
    }
    fn seed_session(&self, r: &ClusterSessionRecord) {
        let k = session_key();
        self.put_raw(k.clone(), value_of(&k, [0; 16], r));
    }
    /// The principal under its own body's home.
    fn seed_principal(&self, r: &PrincipalRecord) {
        let home = <[u8; 16]>::try_from(r.home_tenant_id.as_slice()).ok();
        let k = principal_key(home);
        self.put_raw(k.clone(), value_of(&k, home.unwrap_or([0; 16]), r));
    }
    fn seeded(
        s: &ClusterSessionRecord,
        i: &CredentialHashIndexRecord,
        p: &PrincipalRecord,
    ) -> Self {
        let st = Self::default();
        st.seed_index(i);
        st.seed_session(s);
        st.seed_principal(p);
        st
    }
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.begins.load(Ordering::SeqCst),
            self.gets.load(Ordering::SeqCst),
            self.scans.load(Ordering::SeqCst),
        )
    }
}

fn run(store: &Store) -> Result<Option<ResolvedClusterSession>, MdError> {
    block_on(resolve(store, &read_scope(), Some(cluster()), &HASH))
}

/// ALLOW: a seeded tenant-home chain resolves, with two snapshots, exactly three point reads (each through the
/// gate) and no range read; the conversion gives the verifier's view and an Active standing. A system-home chain
/// (the principal read under the system scope) resolves too.
#[test]
fn s118_a_seeded_index_session_and_principal_resolve_with_three_point_reads() {
    let store = Store::seeded(&session(), &index(), &principal());
    let got = run(&store).unwrap().expect("the chain resolves");
    assert_eq!(got.session, session());
    assert_eq!(got.principal, principal());
    assert_eq!(got.home, Some(TENANT));
    assert_eq!(got.cluster, cluster());
    assert_eq!(
        store.counts(),
        (2, 3, 0),
        "two snapshots, three point reads, no range read"
    );
    // nv-stx5's rider 4: no locking read, no commit; each snapshot ends in rollback
    assert_eq!(store.locked.load(Ordering::SeqCst), 0, "a locked read");
    assert_eq!(store.commits.load(Ordering::SeqCst), 0, "a commit");
    assert_eq!(store.rollbacks.load(Ordering::SeqCst), 2);

    let (found, c) = to_cluster_view(&got).unwrap();
    assert_eq!(c, cluster());
    assert_eq!(
        found.record.session_id,
        CredentialId::from_bytes(SID).unwrap()
    );
    assert_eq!(
        found.record.principal_id,
        PrincipalId::from_bytes(PID).unwrap()
    );
    assert_eq!(found.record.audience, Audience::ClusterMgmt(cluster()));
    assert_eq!(found.record.authority, AuthorityScope::Cluster(cluster()));
    assert_eq!(found.record.assurance, Assurance::new(2, 3).unwrap());
    assert_eq!(found.record.access_hash, TokenHash::from_bytes(HASH));
    assert_eq!(found.record.state, SessionState::Active);
    assert_eq!(found.record.restriction, Restriction::None);
    assert_eq!(
        found.record.principal_state_generation,
        PrincipalStateGeneration::new(3).unwrap()
    );
    assert_eq!(
        found.standing,
        Some(ClusterStanding {
            state_generation: PrincipalStateGeneration::new(3).unwrap(),
            // (KMS 2e (ii-a2), nv-stx7) the same 0x04 read's kind and home
            kind: nv_stx_types::principal::PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap()),
        })
    );

    let (mut s, mut p) = (session(), principal());
    s.home_tenant_id.clear();
    p.home_tenant_id.clear();
    let store = Store::seeded(&s, &index(), &p);
    let got = run(&store).unwrap().expect("a system-home chain resolves");
    assert_eq!(got.home, None);
    assert_eq!(store.counts(), (2, 3, 0));
    // (ii-a2) the system home travels as such, never as a tenant
    let (found, _) = to_cluster_view(&got).unwrap();
    assert_eq!(found.standing.unwrap().home, PrincipalHome::System);
}

/// DENY: every break answers `Ok(None)` alike, with no range read: no index row; no session row; no principal row;
/// the principal under another home than the session names; an index row that does not decode; a session row stamped
/// for another owner; a session row stored under another session's key (R9); an index naming another principal; a
/// session whose access hash is not the indexed one.
#[test]
fn s118_each_break_in_the_chain_answers_none_alike() {
    let mut cases: Vec<(&str, Store)> = Vec::new();

    let st = Store::default();
    cases.push(("no index row", st));

    let st = Store::default();
    st.seed_index(&index());
    cases.push(("no session row", st));

    let st = Store::default();
    st.seed_index(&index());
    st.seed_session(&session());
    cases.push(("no principal row", st));

    let st = Store::default();
    st.seed_index(&index());
    st.seed_session(&session());
    let mut p = principal();
    p.home_tenant_id.clear();
    st.seed_principal(&p);
    cases.push((
        "the principal under the system scope, the session homed in a tenant",
        st,
    ));

    let st = Store::seeded(&session(), &index(), &principal());
    st.put_raw(index_key(), vec![0xFF; 40]);
    cases.push(("an index value that does not decode", st));

    // the value a tenant-scope 0x28 key would hold (owner = the tenant), planted under the system-scope key
    let st = Store::seeded(&session(), &index(), &principal());
    let mut tenant_key = nv_stx_metadata::key::KeyBuf::administrative(
        nv_stx_metadata::key::AdminScope::Tenant(TENANT),
        0x28,
    )
    .unwrap();
    tenant_key.id(&SID).unwrap();
    let tenant_key = tenant_key.finish().unwrap();
    st.put_raw(session_key(), value_of(&tenant_key, TENANT, &session()));
    cases.push(("a system-scope session row stamped for a tenant", st));

    let st = Store::seeded(&session(), &index(), &principal());
    let mut s = session();
    s.session_id = vec![0x29; 16];
    let k = session_key();
    st.put_raw(k.clone(), value_of(&k, [0; 16], &s));
    cases.push(("a session row under another session's key", st));

    let mut i = index();
    i.principal_id = vec![0xA2; 16];
    cases.push((
        "an index naming another principal",
        Store::seeded(&session(), &i, &principal()),
    ));

    let mut s = session();
    s.access_hash = vec![0x5B; 32];
    cases.push((
        "a session whose access hash is not the indexed one",
        Store::seeded(&s, &index(), &principal()),
    ));

    for (what, store) in &cases {
        assert_eq!(run(store).unwrap(), None, "{what}");
        assert_eq!(store.counts().2, 0, "{what}: no range read");
        assert!(
            store.counts().1 <= 3,
            "{what}: at most the three point reads"
        );
    }
}

/// DENY: a principal that is not in standing, while the access token is still within its expiry: Suspended,
/// Deleted, and Active at another state generation than the session was issued at. Each answers `Ok(None)` exactly
/// like an unknown token. PRESERVE: Active at the issue generation resolves (the allow test).
#[test]
fn s118_a_disabled_principal_within_access_expiry_answers_none() {
    let unknown = run(&Store::default()).unwrap();
    assert_eq!(unknown, None);
    for (what, state, generation) in [
        ("suspended", PRINCIPAL_SUSPENDED, 3),
        ("deleted", PRINCIPAL_DELETED, 3),
        ("active at another generation", PRINCIPAL_ACTIVE, 4),
    ] {
        let mut p = principal();
        p.state = state;
        p.state_generation = generation;
        let store = Store::seeded(&session(), &index(), &p);
        assert_eq!(run(&store).unwrap(), unknown, "{what}");
        assert_eq!(store.counts(), (2, 3, 0), "{what}");
    }
}

/// DENY (fail closed): a store that cannot answer is `Err` with its own code, never a miss.
#[test]
fn s118_a_store_failure_is_an_error_never_a_miss() {
    let store = Store::seeded(&session(), &index(), &principal());
    store.unreachable.store(true, Ordering::SeqCst);
    let e = run(&store).expect_err("a store failure");
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
    // nv-stx5's rider 2: each store failure class surfaces as its own retryable Err, never a concealed miss
    for code in [
        md::MD_QUORUM_UNAVAILABLE,
        md::MD_AUTHORITY_UNAVAILABLE,
        md::MD_DEADLINE,
    ] {
        let store = Store::seeded(&session(), &index(), &principal());
        *store.fail_with.lock().unwrap() = Some(code);
        let e = run(&store).expect_err("a store failure");
        assert_eq!(e.code(), code);
        assert_eq!(
            e.retry(),
            nv_stx_errors::RetryClass::Backoff,
            "{code} is retryable"
        );
        assert_eq!(store.commits.load(Ordering::SeqCst), 0);
    }
    // a scope violation is a code fault: an Err, never a miss, and not retryable
    let store = Store::seeded(&session(), &index(), &principal());
    *store.fail_with.lock().unwrap() = Some(md::MD_SCOPE_VIOLATION);
    let e = run(&store).expect_err("a scope violation");
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert_eq!(e.retry(), nv_stx_errors::RetryClass::No);
}

/// DENY: a host with no verified cluster identity takes ZERO snapshots and ZERO reads (nv-stx5's rider 1). The
/// cluster ID is only ever the caller's verified catalog's (`resolve`'s `cluster` argument): never request bytes, and
/// never a `0x28` or `0x29` body (the `0x28` row's own `cluster_id` is the session's claim, checked against it by the
/// verifier, never its source).
#[test]
fn s118_no_cluster_takes_zero_snapshots_and_zero_reads() {
    let store = Store::seeded(&session(), &index(), &principal());
    let e = block_on(resolve(&store, &read_scope(), None, &HASH)).expect_err("no cluster");
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(store.begins.load(Ordering::SeqCst), 0, "a snapshot");
    assert_eq!(store.gets.load(Ordering::SeqCst), 0, "a point read");
    assert_eq!(store.scans.load(Ordering::SeqCst), 0, "a range read");
    assert_eq!(store.locked.load(Ordering::SeqCst), 0, "a locked read");
}

/// DENY: another purpose's scope, or a host with no verified cluster identity, reads nothing.
#[test]
fn s118_another_scope_or_no_cluster_reads_nothing() {
    let store = Store::seeded(&session(), &index(), &principal());
    let other = MetadataScope::for_grant_test(
        TenantId::from_bytes(TENANT).unwrap(),
        nv_stx_types::id::NamespaceId::from_bytes([2; 16]).unwrap(),
        ScopePurpose::ObjectIo,
        None,
        deadline(),
    );
    let e = block_on(resolve(&store, &other, Some(cluster()), &HASH)).expect_err("another scope");
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let e = block_on(resolve(&store, &read_scope(), None, &HASH)).expect_err("no cluster");
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(store.counts(), (0, 0, 0));
}

/// The conversion: a principal that is not Active has no standing; a revoked row keeps its reason; a row that
/// carries a restriction or an unknown state forms no view (fail closed).
#[test]
fn s118_the_conversion_keeps_state_and_refuses_what_it_cannot_represent() {
    let base = ResolvedClusterSession {
        session: session(),
        principal: principal(),
        home: Some(TENANT),
        cluster: cluster(),
    };
    let mut r = base.clone();
    r.principal.state = PRINCIPAL_SUSPENDED;
    assert_eq!(to_cluster_view(&r).unwrap().0.standing, None);

    let mut r = base.clone();
    r.session.state = STATE_REVOKED;
    r.session.revoke_reason = 3;
    assert_eq!(
        to_cluster_view(&r).unwrap().0.record.state,
        SessionState::Revoked {
            reason: RevokeReason::RefreshReuse
        }
    );

    let mut r = base.clone();
    r.session.restriction = 1;
    assert!(to_cluster_view(&r).is_none(), "a restricted row");
    let mut r = base;
    r.session.state = 9;
    assert!(to_cluster_view(&r).is_none(), "an unknown state");
}
