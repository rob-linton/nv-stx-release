//! S1.18 issuer, the CP-019 half: `account_lookup`, `session_issue` and `replay` over an in-memory store whose
//! transactions ask the real `ScopeGate` before every read and every write (as `TikvTxn` does), apply a commit only if
//! every insert-if-absent still holds (CP-019's `next_revision`), and count begins, point reads, locking reads, commits
//! and rollbacks. TEST-ONLY (never integration evidence, INV-MD-46).
//!
//! - ALLOW: a seeded realm + login + principal + credential chain is found with four exact point reads in one
//!   snapshot, nothing written; an issue writes exactly the `0x28` and `0x29` rows in one commit, both bound to the
//!   locked `0x04`, access only (60 min, idle = absolute = access, no refresh hash), and the verifier's `resolve` reads
//!   them back.
//! - DENY: every lookup miss answers `Ok(None)` alike (no realm, a disabled realm, no login, no principal, no
//!   credential, a cross-home or cross-principal or cross-realm row, a row that does not decode); a store failure is
//!   `Err`, never a miss; a stale credential generation, a credential not Active, a principal not Active or absent, or
//!   another home refuses the issue and writes nothing; an existing `0x29` or `0x28` refuses the commit and is never
//!   overwritten (`Conflict`, settled by `replay` for the same principal only); an ambiguous commit is
//!   `MD_AMBIGUOUS_COMMIT` naming the issue scope's CommitId, which the `0x28` row records (nv-stx5's ruling (b)); a
//!   `0x28` row with no or another CommitId is never queued; another scope reads nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::authority::{Expect, next_revision};
use crate::bucket_admin::tests::{NoSnap, block_on, commit};
use crate::read_snapshot::ScopedSnapshot;
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{
    CommitOutcome, Guard, MarkerPut, ObjectSelector, Record, RecordKey, ScanKey, ScanRows,
    ScopedRange, VersionRecordView, Versioned,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_SUSPENDED;
use nv_stx_metadata::records::local_account::{CREDENTIAL_DISABLED, REALM_DISABLED};
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use nv_stx_types::generation::NamespaceEpoch;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const REALM: [u8; 16] = [0x71; 16];
const LOGIN: &[u8] = b"root";
const PID: [u8; 16] = [0xA1; 16];
const CID: [u8; 16] = [0x25; 16];
const TENANT: [u8; 16] = [0x0E; 16];
const OTHER_TENANT: [u8; 16] = [0x0F; 16];
const CLUSTER: [u8; 16] = [0x09; 16];
const SID: [u8; 16] = [0x28; 16];
const HASH: [u8; 32] = [0x5A; 32];
const T0: u64 = 1_800_000_000_000;
const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";

/// The in-memory store: encoded values by key, counters and two switches.
#[derive(Default)]
struct Store {
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    begins: AtomicUsize,
    gets: AtomicUsize,
    locked: AtomicUsize,
    commits: AtomicUsize,
    rollbacks: AtomicUsize,
    /// Every point read fails as the store would when it cannot answer.
    unreachable: AtomicBool,
    /// The commit lands but its answer is lost: `MD_AMBIGUOUS_COMMIT` after the rows are applied.
    ambiguous: AtomicBool,
    /// (S4.21) Run once at the start of the next commit, before its expectations are checked: a concurrent writer
    /// committing between this transaction's reads and its commit.
    before_commit: Mutex<Option<Interleaved>>,
}

/// A concurrent writer's commit, run by the store between a transaction's reads and its commit.
type Interleaved = Box<dyn FnOnce(&Store) + Send>;

struct Queued {
    key: Vec<u8>,
    header: ValueHeader,
    body: Vec<u8>,
    expect: Expect,
}

struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    writes: Vec<Queued>,
}

fn refused() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

impl StoreTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.store.gets.fetch_add(1, Ordering::SeqCst);
        let key = k.encode(&self.scope)?;
        // TikvTxn's order: the purpose's gate before the store is asked
        self.gate.get::<R>(&key)?;
        if self.store.unreachable.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        let bytes = self.store.rows.lock().unwrap().get(&key).cloned();
        let got = bytes
            .map(|b| crate::authority::decode_record::<R>(&key, &b))
            .transpose()?;
        // TikvTxn's order (S4.21): the gate sees every point read's answer, the base of a revoke's compare-and-set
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
        // TikvTxn's queue: every put passes the purpose's gate, with its expectation
        self.gate.put(&key, v, expected)?;
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        // CP-019's header_of: a system-scope administrative value's owner is all-zero
        let header = ValueHeader {
            domain: R::DOMAIN,
            family: R::FAMILY,
            protection: ValueProtection::None,
            schema_id: R::SCHEMA_ID,
            schema_version: R::SCHEMA_VERSION,
            flags: 0,
            owner_tenant: self.scope.tenant_id().map_or([0; 16], |t| *t.as_bytes()),
            owner_namespace: [0; 16],
            record_revision: 0,
            required_caps: Vec::new(),
            ext: Vec::new(),
        };
        let expect = match expected {
            None => Expect::Any,
            Some(None) => Expect::Absent,
            Some(Some(r)) => Expect::Revision(r),
        };
        self.writes.push(Queued {
            key,
            header,
            body,
            expect,
        });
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
    async fn scan<R: Record>(
        &mut self,
        _r: &ScopedRange<R>,
        _limit: u32,
    ) -> Result<ScanRows<R>, MdError>
    where
        R::Key: ScanKey,
    {
        self.gate.scan_of::<R>()?;
        Ok(Vec::new())
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.store.locked.fetch_add(1, Ordering::SeqCst);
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
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.delete::<R>(&key)?;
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
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        self.store.commits.fetch_add(1, Ordering::SeqCst);
        let hook = self.store.before_commit.lock().unwrap().take();
        if let Some(h) = hook {
            h(self.store);
        }
        if let Some(m) = &marker {
            self.gate.marker(m)?;
        }
        // CP-019's rule: a write commit needs a marker unless the scope is self-marked (SEAM-20 INV-ERR-13)
        if marker.is_none() && self.scope.self_marked_commit().is_none() && !self.writes.is_empty()
        {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_UNSUPPORTED).build());
        }
        let mut rows = self.store.rows.lock().unwrap();
        let mut staged = rows.clone();
        // every expectation is checked before anything is applied (all or nothing)
        for w in self.writes {
            let (kh, _) = validate_key(&w.key)?;
            let current = staged
                .get(&w.key)
                .map(|b| decode_value(&kh, b, &[]).map(|v| v.header.record_revision))
                .transpose()?;
            let mut h = w.header;
            h.record_revision = next_revision(current, w.expect)?;
            staged.insert(w.key, encode_value(&kh, &h, &w.body)?);
        }
        *rows = staged;
        if self.store.ambiguous.load(Ordering::SeqCst) {
            // CP-019's map_client_error: an undetermined commit names the commit's identity (here the self-marked one)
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

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn lookup_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_account_lookup(deadline())
}
fn issue_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_issue(deadline(), commit(0x31))
}
fn read_scope() -> MetadataScope {
    MetadataScope::for_test_cluster_session_read(deadline())
}
fn cluster() -> ClusterId {
    ClusterId::from_bytes(CLUSTER).unwrap()
}
fn tenant(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}

fn realm() -> ProductRealmBody {
    ProductRealmBody {
        realm_id: REALM.to_vec(),
        state: REALM_ACTIVE,
    }
}
fn entry(home: Option<[u8; 16]>) -> LoginNameEntry {
    LoginNameEntry {
        principal_id: PID.to_vec(),
        credential_id: CID.to_vec(),
        home_tenant_id: home.map_or_else(Vec::new, |t| t.to_vec()),
    }
}
fn principal(home: Option<[u8; 16]>) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: PID.to_vec(),
        kind: 1,
        home_tenant_id: home.map_or_else(Vec::new, |t| t.to_vec()),
        state: PRINCIPAL_ACTIVE,
        state_generation: 7,
    }
}
fn credential() -> LocalCredentialBody {
    LocalCredentialBody {
        credential_id: CID.to_vec(),
        principal_id: PID.to_vec(),
        realm_id: REALM.to_vec(),
        verifier: PHC.to_owned(),
        generation: 2,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    }
}

/// The value bytes CP-019 stores for `r` at `key`, owner-stamped as the key's administrative scope.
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

fn realm_key() -> Vec<u8> {
    ProductRealmKey { realm_id: REALM }
        .encode(&lookup_scope())
        .unwrap()
}
fn login_key() -> Vec<u8> {
    LoginNameKey {
        realm_id: REALM,
        login: LOGIN.to_vec(),
    }
    .encode(&lookup_scope())
    .unwrap()
}
fn principal_key(home: Option<[u8; 16]>) -> Vec<u8> {
    PrincipalKey {
        home: home.map(tenant),
        principal: PrincipalId::from_bytes(PID).unwrap(),
    }
    .encode(&lookup_scope())
    .unwrap()
}
fn credential_key(home: Option<[u8; 16]>) -> Vec<u8> {
    LocalCredentialKey {
        home: home.map(tenant),
        principal: PrincipalId::from_bytes(PID).unwrap(),
        credential: CredentialId::from_bytes(CID).unwrap(),
    }
    .encode(&lookup_scope())
    .unwrap()
}
fn session_key(sid: [u8; 16]) -> Vec<u8> {
    ClusterSessionKey {
        session_id: CredentialId::from_bytes(sid).unwrap(),
    }
    .encode(&read_scope())
    .unwrap()
}
fn index_key(hash: [u8; 32]) -> Vec<u8> {
    CredentialHashIndexKey {
        credential_kind: KIND_ACCESS_TOKEN,
        token_hash: hash,
    }
    .encode(&read_scope())
    .unwrap()
}

impl Store {
    fn put_raw(&self, key: Vec<u8>, bytes: Vec<u8>) {
        self.rows.lock().unwrap().insert(key, bytes);
    }
    fn seed_realm(&self, r: &ProductRealmBody) {
        let k = realm_key();
        self.put_raw(k.clone(), value_of(&k, [0; 16], r));
    }
    fn seed_entry(&self, e: &LoginNameEntry) {
        let k = login_key();
        self.put_raw(k.clone(), value_of(&k, [0; 16], e));
    }
    /// The principal row under `home`'s key (its body may name another home).
    fn seed_principal_at(&self, home: Option<[u8; 16]>, p: &PrincipalRecord) {
        let k = principal_key(home);
        self.put_raw(k.clone(), value_of(&k, home.unwrap_or([0; 16]), p));
    }
    fn seed_credential_at(&self, home: Option<[u8; 16]>, c: &LocalCredentialBody) {
        let k = credential_key(home);
        self.put_raw(k.clone(), value_of(&k, home.unwrap_or([0; 16]), c));
    }
    /// The whole account chain, homed at `home`.
    fn account(home: Option<[u8; 16]>) -> Self {
        let st = Self::default();
        st.seed_realm(&realm());
        st.seed_entry(&entry(home));
        st.seed_principal_at(home, &principal(home));
        st.seed_credential_at(home, &credential());
        st
    }
    fn n(&self, c: &AtomicUsize) -> usize {
        c.load(Ordering::SeqCst)
    }
    fn row_keys(&self) -> Vec<Vec<u8>> {
        self.rows.lock().unwrap().keys().cloned().collect()
    }
}

fn lookup(store: &Store) -> Result<Option<AccountFound>, MdError> {
    block_on(account_lookup(store, &lookup_scope(), REALM, LOGIN))
}

fn request(home: Option<[u8; 16]>) -> IssueRequest {
    IssueRequest {
        realm: REALM,
        principal: PrincipalId::from_bytes(PID).unwrap(),
        credential: CredentialId::from_bytes(CID).unwrap(),
        credential_generation: 2,
        home: home.map(tenant),
        token_hash: HASH,
        session_id: CredentialId::from_bytes(SID).unwrap(),
        cluster: cluster(),
        now_ms: T0,
    }
}

fn issue(store: &Store, req: &IssueRequest) -> Result<Issue, MdError> {
    block_on(session_issue(store, &issue_scope(), req))
}

/// ALLOW: a tenant-home and a system-home account are each found whole, with one snapshot of exactly four point reads
/// through the gate, no locking read, no commit, and a rollback.
#[test]
fn s118_lookup_finds_a_bound_account_with_four_exact_reads_and_no_write() {
    for home in [Some(TENANT), None] {
        let store = Store::account(home);
        let before = store.row_keys();
        let found = lookup(&store).unwrap().expect("the account is found");
        assert_eq!(found.credential, credential());
        assert_eq!(found.principal, principal(home));
        assert_eq!(found.home, home.map(tenant));
        assert_eq!(
            (
                store.n(&store.begins),
                store.n(&store.gets),
                store.n(&store.locked),
                store.n(&store.commits),
                store.n(&store.rollbacks),
            ),
            (1, 4, 0, 0, 1),
            "one snapshot, four point reads, nothing locked or committed"
        );
        assert_eq!(store.row_keys(), before, "a lookup writes nothing");
        // SEAM-14 INV-AUZ-42: the found account's Debug prints no verifier
        assert!(!format!("{found:?}").contains("argon2"));
    }
}

/// DENY: every miss answers `Ok(None)` alike, and nothing is written: no realm row, a disabled realm, no login row, no
/// principal row, no credential row, a principal homed elsewhere than the entry says (cross-home), a principal or
/// credential naming another principal, a credential of another realm or another credential ID, an entry or principal
/// value that does not decode.
#[test]
fn s118_every_lookup_miss_answers_none_alike() {
    let mut cases: Vec<(&str, Store)> = Vec::new();
    let st = Store::account(Some(TENANT));
    st.rows.lock().unwrap().remove(&realm_key());
    cases.push(("no realm row", st));

    let st = Store::account(Some(TENANT));
    st.seed_realm(&ProductRealmBody {
        state: REALM_DISABLED,
        ..realm()
    });
    cases.push(("a disabled realm", st));

    let st = Store::account(Some(TENANT));
    st.rows.lock().unwrap().remove(&login_key());
    cases.push(("no login row", st));

    let st = Store::account(Some(TENANT));
    st.rows.lock().unwrap().remove(&principal_key(Some(TENANT)));
    cases.push(("no principal row", st));

    let st = Store::account(Some(TENANT));
    st.rows
        .lock()
        .unwrap()
        .remove(&credential_key(Some(TENANT)));
    cases.push(("no credential row", st));

    // nv-stx5's ruling Q1: 0x04.home must be the entry's home
    let st = Store::account(Some(TENANT));
    st.seed_principal_at(Some(TENANT), &principal(Some(OTHER_TENANT)));
    cases.push(("a principal body homed in another tenant", st));

    // the entry names the system home; the account's rows live in a tenant only
    let st = Store::account(Some(TENANT));
    st.seed_entry(&entry(None));
    cases.push(("the entry names another home than the rows'", st));

    let st = Store::account(Some(TENANT));
    st.seed_principal_at(
        Some(TENANT),
        &PrincipalRecord {
            principal_id: vec![0xB2; 16],
            ..principal(Some(TENANT))
        },
    );
    cases.push(("a principal row naming another principal", st));

    let st = Store::account(Some(TENANT));
    st.seed_credential_at(
        Some(TENANT),
        &LocalCredentialBody {
            principal_id: vec![0xB2; 16],
            ..credential()
        },
    );
    cases.push(("a credential naming another principal", st));

    let st = Store::account(Some(TENANT));
    st.seed_credential_at(
        Some(TENANT),
        &LocalCredentialBody {
            realm_id: vec![0x72; 16],
            ..credential()
        },
    );
    cases.push(("a credential of another realm", st));

    let st = Store::account(Some(TENANT));
    st.seed_credential_at(
        Some(TENANT),
        &LocalCredentialBody {
            credential_id: vec![0x26; 16],
            ..credential()
        },
    );
    cases.push(("a credential row naming another credential", st));

    let st = Store::account(Some(TENANT));
    st.put_raw(login_key(), vec![0xFF; 40]);
    cases.push(("an entry value that does not decode", st));

    let st = Store::account(Some(TENANT));
    st.put_raw(principal_key(Some(TENANT)), vec![0xFF; 40]);
    cases.push(("a principal value that does not decode", st));

    for (what, st) in cases {
        let before = st.row_keys();
        assert_eq!(lookup(&st).unwrap(), None, "{what}");
        assert_eq!(st.n(&st.commits), 0, "{what}");
        assert_eq!(st.n(&st.locked), 0, "{what}");
        assert_eq!(st.row_keys(), before, "{what}");
    }
}

/// DENY: a store failure is the store's error, never a miss (an outage never reads as "no such user"); another scope
/// (the issue scope, the session-read scope) reads nothing.
#[test]
fn s118_lookup_store_failure_is_an_error_and_other_scopes_read_nothing() {
    let st = Store::account(Some(TENANT));
    st.unreachable.store(true, Ordering::SeqCst);
    assert_eq!(lookup(&st).unwrap_err().code(), md::MD_QUORUM_UNAVAILABLE);
    for scope in [issue_scope(), read_scope()] {
        let st = Store::account(Some(TENANT));
        let e = block_on(account_lookup(&st, &scope, REALM, LOGIN)).unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
        assert_eq!(st.n(&st.begins), 0);
    }
}

/// ALLOW: an issue locks the `0x25` and `0x04` rows, then writes exactly one `0x28` and one `0x29` in one commit (no
/// audit family: the T1 row is owed), access only from storage's time, at the locked principal's state generation; the
/// verifier's `resolve` reads the chain back. A system-home account issues too.
#[test]
fn s118_issue_writes_exactly_the_session_and_its_index_in_one_commit() {
    for home in [Some(TENANT), None] {
        let store = Store::account(home);
        let before = store.row_keys();
        let Issue::Issued(s) = issue(&store, &request(home)).unwrap() else {
            panic!("the issue is refused");
        };
        assert_eq!(store.n(&store.commits), 1);
        assert_eq!(
            store.n(&store.locked),
            2,
            "the 0x25 and 0x04 rows, for update"
        );
        assert_eq!(store.n(&store.gets), 2, "no other read");
        let mut added: Vec<Vec<u8>> = store
            .row_keys()
            .into_iter()
            .filter(|k| !before.contains(k))
            .collect();
        added.sort();
        let mut want = vec![session_key(SID), index_key(HASH)];
        want.sort();
        assert_eq!(added, want, "exactly the 0x28 and 0x29 rows");
        assert_eq!(store.row_keys().len(), before.len() + 2);

        let expires = T0 + 60 * 60_000;
        assert_eq!(s.session_id, SID.to_vec());
        assert_eq!(s.principal_id, PID.to_vec());
        assert_eq!(s.home_tenant_id, home.map_or_else(Vec::new, |t| t.to_vec()));
        assert_eq!(s.cluster_id, CLUSTER.to_vec());
        assert_eq!(s.realm_id, REALM.to_vec());
        assert_eq!((s.aal, s.factors), (1, 1));
        assert_eq!(s.auth_time_ms, T0);
        assert_eq!(s.principal_state_generation, 7);
        assert_eq!(s.access_hash, HASH.to_vec());
        assert_eq!(
            (
                s.access_expires_at_ms,
                s.idle_expires_at_ms,
                s.absolute_expires_at_ms
            ),
            (expires, expires, expires)
        );
        assert!(s.refresh_hash.is_empty() && s.prior_refresh.is_empty());
        assert_eq!(s.state, STATE_ACTIVE);
        // nv-stx5's ruling (b): the row records the issue scope's CommitId, the one its commit is self-marked with
        assert_eq!(
            s.commit_id,
            issue_scope()
                .self_marked_commit()
                .unwrap()
                .as_bytes()
                .to_vec()
        );
        assert!(s.records_commit(&commit(0x31)));

        // the verifier's reader finds the very session written (the chain binds)
        let got = block_on(crate::cluster_session::resolve(
            &store,
            &read_scope(),
            Some(cluster()),
            &HASH,
        ))
        .unwrap()
        .expect("the issued session resolves");
        assert_eq!(got.session, *s);
        assert_eq!(got.session.commit_id, commit(0x31).as_bytes().to_vec());
    }
}

/// nv-stx5's ruling (b). DENY: on the issue write path, a `0x28` row with no commit identity or another CommitId than
/// the issue scope's is never queued (and an all-zero or wrong-length one is refused by the body check before any
/// write). ALLOW: the row recording the scope's CommitId is queued.
#[test]
fn s118_the_session_row_must_record_the_issue_commit() {
    let store = Store::account(Some(TENANT));
    let scope = issue_scope();
    let own = *scope.self_marked_commit().unwrap();
    let sid = CredentialId::from_bytes(SID).unwrap();
    let mut txn = block_on(store.begin(&scope, issue_options(&scope))).unwrap();
    let row = |commit_id: Vec<u8>| ClusterSessionRecord {
        commit_id,
        ..session_like()
    };
    for (what, commit_id) in [
        ("no commit identity", Vec::new()),
        ("another CommitId", commit(0x32).as_bytes().to_vec()),
    ] {
        assert!(
            !insert_session(&mut txn, sid, &row(commit_id), &own).unwrap(),
            "{what}"
        );
        assert!(txn.writes.is_empty(), "{what}: nothing queued");
    }
    for (what, commit_id) in [
        ("an all-zero CommitId", vec![0; 16]),
        ("a 15-byte CommitId", vec![0x31; 15]),
    ] {
        let e = txn
            .put_if_revision(
                &ClusterSessionKey { session_id: sid },
                &row(commit_id),
                None,
            )
            .unwrap_err();
        assert_eq!(e.code(), md::MD_VALUE_MALFORMED, "{what}");
        assert!(txn.writes.is_empty(), "{what}: nothing queued");
    }
    assert!(insert_session(&mut txn, sid, &row(own.as_bytes().to_vec()), &own).unwrap());
    assert_eq!(txn.writes.len(), 1);
}

/// A well-formed session row for `SID` (the commit identity is the caller's).
fn session_like() -> ClusterSessionRecord {
    ClusterSessionRecord {
        session_id: SID.to_vec(),
        principal_id: PID.to_vec(),
        home_tenant_id: TENANT.to_vec(),
        cluster_id: CLUSTER.to_vec(),
        realm_id: REALM.to_vec(),
        aal: 1,
        factors: 1,
        auth_time_ms: T0,
        principal_state_generation: 7,
        access_hash: HASH.to_vec(),
        access_expires_at_ms: T0 + 60_000,
        idle_expires_at_ms: T0 + 60_000,
        absolute_expires_at_ms: T0 + 60_000,
        state: STATE_ACTIVE,
        ..ClusterSessionRecord::default()
    }
}

/// DENY: a stale credential generation, a credential not Active, a credential of another realm, a principal not Active,
/// an absent principal or credential, and another home than the rows' each refuse with one answer, after no write and
/// with no commit.
#[test]
fn s118_issue_refusals_write_nothing() {
    let mut cases: Vec<(&str, Store, IssueRequest)> = Vec::new();
    cases.push((
        "a stale credential generation",
        Store::account(Some(TENANT)),
        IssueRequest {
            credential_generation: 1,
            ..request(Some(TENANT))
        },
    ));
    let st = Store::account(Some(TENANT));
    st.seed_credential_at(
        Some(TENANT),
        &LocalCredentialBody {
            state: CREDENTIAL_DISABLED,
            ..credential()
        },
    );
    cases.push(("a disabled credential", st, request(Some(TENANT))));
    cases.push((
        "another realm",
        Store::account(Some(TENANT)),
        IssueRequest {
            realm: [0x72; 16],
            ..request(Some(TENANT))
        },
    ));
    let st = Store::account(Some(TENANT));
    st.seed_principal_at(
        Some(TENANT),
        &PrincipalRecord {
            state: PRINCIPAL_SUSPENDED,
            ..principal(Some(TENANT))
        },
    );
    cases.push(("a suspended principal", st, request(Some(TENANT))));
    let st = Store::account(Some(TENANT));
    st.rows.lock().unwrap().remove(&principal_key(Some(TENANT)));
    cases.push(("no principal row", st, request(Some(TENANT))));
    let st = Store::account(Some(TENANT));
    st.rows
        .lock()
        .unwrap()
        .remove(&credential_key(Some(TENANT)));
    cases.push(("no credential row", st, request(Some(TENANT))));
    cases.push((
        "another home than the rows'",
        Store::account(Some(TENANT)),
        request(Some(OTHER_TENANT)),
    ));
    let st = Store::account(Some(TENANT));
    st.seed_principal_at(Some(TENANT), &principal(Some(OTHER_TENANT)));
    cases.push((
        "a principal body homed elsewhere",
        st,
        request(Some(TENANT)),
    ));

    for (what, st, req) in cases {
        let before = st.row_keys();
        assert_eq!(issue(&st, &req).unwrap(), Issue::Refused, "{what}");
        assert_eq!(st.n(&st.commits), 0, "{what}");
        assert_eq!(st.n(&st.rollbacks), 1, "{what}");
        assert_eq!(st.row_keys(), before, "{what}");
    }
}

/// DENY: an existing `0x29` under the same token hash (another session ID) refuses the commit and is never
/// overwritten; so does an existing `0x28` under the same session ID. ALLOW: `replay` settles the first conflict with
/// the stored session for the same principal and realm, and refuses (`None`) for another principal.
#[test]
fn s118_an_existing_row_conflicts_and_is_replayed_never_overwritten() {
    let store = Store::account(Some(TENANT));
    let Issue::Issued(first) = issue(&store, &request(Some(TENANT))).unwrap() else {
        panic!("the first issue is refused");
    };
    let stored = store.rows.lock().unwrap().clone();

    let again = IssueRequest {
        session_id: CredentialId::from_bytes([0x29; 16]).unwrap(),
        ..request(Some(TENANT))
    };
    assert_eq!(issue(&store, &again).unwrap(), Issue::Conflict);
    assert_eq!(*store.rows.lock().unwrap(), stored, "nothing overwritten");
    let replayed = block_on(replay(&store, &read_scope(), &again))
        .unwrap()
        .expect("the same principal's retry replays the stored session");
    assert_eq!(replayed, *first);
    assert_eq!(
        replayed.session_id,
        SID.to_vec(),
        "the stored ID, never a second mint"
    );

    let other = IssueRequest {
        principal: PrincipalId::from_bytes([0xB2; 16]).unwrap(),
        ..request(Some(TENANT))
    };
    assert_eq!(
        block_on(replay(&store, &read_scope(), &other)).unwrap(),
        None
    );

    let same_sid = IssueRequest {
        token_hash: [0x5B; 32],
        ..request(Some(TENANT))
    };
    assert_eq!(issue(&store, &same_sid).unwrap(), Issue::Conflict);
    assert_eq!(*store.rows.lock().unwrap(), stored, "nothing overwritten");
}

/// DENY: an ambiguous commit is `MD_AMBIGUOUS_COMMIT`, never an issue or a refusal. It names the issue scope's CommitId
/// (`ReconcileRef::Commit`), the very one the `0x28` row records (nv-stx5's ruling (b)): here the commit landed, and
/// `replay` finds that row through the `0x29` of the token hash.
#[test]
fn s118_an_ambiguous_commit_is_an_error_reconciled_through_the_index() {
    let store = Store::account(Some(TENANT));
    store.ambiguous.store(true, Ordering::SeqCst);
    let e = issue(&store, &request(Some(TENANT))).unwrap_err();
    assert_eq!(e.code(), md::MD_AMBIGUOUS_COMMIT);
    let own = commit(0x31);
    assert_eq!(
        e.reconcile(),
        Some(&nv_stx_errors::ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*own.as_bytes()),
        })
    );
    let s = block_on(replay(&store, &read_scope(), &request(Some(TENANT))))
        .unwrap()
        .expect("the landed commit is found through its 0x29 row");
    assert_eq!(s.session_id, SID.to_vec());
    assert!(
        s.records_commit(&own),
        "the 0x28 row names the reconcile's CommitId"
    );
}

// (S4.21 cluster logout) `session_revoke` over the same in-memory store
#[path = "cluster_revoke_tests.rs"]
mod revoke;

/// DENY: a store failure is the store's error and writes nothing; a scope that is not the self-marked issue scope (the
/// lookup scope, the session-read scope) reads nothing.
#[test]
fn s118_issue_store_failure_and_other_scopes() {
    let st = Store::account(Some(TENANT));
    st.unreachable.store(true, Ordering::SeqCst);
    assert_eq!(
        issue(&st, &request(Some(TENANT))).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(st.n(&st.commits), 0);
    for scope in [lookup_scope(), read_scope()] {
        let st = Store::account(Some(TENANT));
        let e = block_on(session_issue(&st, &scope, &request(Some(TENANT)))).unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
        assert_eq!(st.n(&st.begins), 0);
    }
}

/// DENY: the issue scope writes no other family and nothing but inserts: a `0x05` login row (the issuer never creates
/// a login; a duplicate login is the 9b-3 writer's), a `0x25` credential, a plain put of a session, all
/// `MD_SCOPE_VIOLATION` before anything is queued.
#[test]
fn s118_the_issue_scope_writes_only_session_inserts() {
    let store = Store::account(Some(TENANT));
    let scope = issue_scope();
    let mut txn = block_on(store.begin(&scope, issue_options(&scope))).unwrap();
    let e = txn
        .put_if_revision(
            &LoginNameKey {
                realm_id: REALM,
                login: LOGIN.to_vec(),
            },
            &entry(Some(TENANT)),
            None,
        )
        .unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let e = txn
        .put_if_revision(
            &LocalCredentialKey {
                home: Some(tenant(TENANT)),
                principal: PrincipalId::from_bytes(PID).unwrap(),
                credential: CredentialId::from_bytes(CID).unwrap(),
            },
            &credential(),
            Some(1),
        )
        .unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let s = ClusterSessionRecord {
        session_id: SID.to_vec(),
        ..ClusterSessionRecord::default()
    };
    let e = txn
        .put(
            &ClusterSessionKey {
                session_id: CredentialId::from_bytes(SID).unwrap(),
            },
            &s,
        )
        .unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert!(txn.writes.is_empty());
}

/// SEAM-14 INV-AUZ-42: no Debug of a request or an outcome prints the token hash or the session ID.
#[test]
fn s118_no_debug_prints_the_hash_or_the_session_id() {
    let store = Store::account(Some(TENANT));
    let out = issue(&store, &request(Some(TENANT))).unwrap();
    let printed = format!("{:?} {out:?}", request(Some(TENANT)));
    assert!(!printed.contains("90, 90"), "{printed}");
    assert!(!printed.to_lowercase().contains("5a5a"), "{printed}");
    assert!(!printed.contains("40, 40"), "{printed}");
}

fn confirm(store: &Store, realm: [u8; 16]) -> Result<RealmConfirm, MdError> {
    block_on(realm_confirm(store, &lookup_scope(), realm))
}

/// ALLOW (S1.18 wiring; nv-stx5's conditions 2 and 4): a present, Active realm row is confirmed with exactly one exact
/// point read under the lookup scope, in one read-only transaction that is rolled back: nothing locked, committed or
/// written.
#[test]
fn s118_realm_confirm_reads_one_exact_row_and_writes_nothing() {
    let st = Store::default();
    st.seed_realm(&realm());
    let before = st.row_keys();
    assert_eq!(confirm(&st, REALM).unwrap(), RealmConfirm::Active);
    assert_eq!(
        (
            st.n(&st.begins),
            st.n(&st.gets),
            st.n(&st.locked),
            st.n(&st.commits),
            st.n(&st.rollbacks),
        ),
        (1, 1, 0, 0, 1)
    );
    assert_eq!(st.row_keys(), before);
    assert_eq!(RealmConfirm::Active.refusal(), None);
}

/// DENY (nv-stx5's condition 3): an absent row (no row at all, or only another realm's), a disabled realm, a row whose
/// body names another realm, a row stamped for a tenant owner and a value that does not decode are each refused, with
/// one point read for the asked realm only, and nothing is created, defaulted or written.
#[test]
fn s118_realm_confirm_refuses_an_absent_inactive_or_faulty_row_and_creates_nothing() {
    let other: [u8; 16] = [0x72; 16];
    let mut cases: Vec<(&str, Store, RealmConfirm)> = Vec::new();
    cases.push(("no row", Store::default(), RealmConfirm::Absent));

    let st = Store::default();
    let k = ProductRealmKey { realm_id: other }
        .encode(&lookup_scope())
        .unwrap();
    st.put_raw(
        k.clone(),
        value_of(
            &k,
            [0; 16],
            &ProductRealmBody {
                realm_id: other.to_vec(),
                ..realm()
            },
        ),
    );
    cases.push(("only another realm's row", st, RealmConfirm::Absent));

    let st = Store::default();
    st.seed_realm(&ProductRealmBody {
        state: REALM_DISABLED,
        ..realm()
    });
    cases.push(("a disabled realm", st, RealmConfirm::NotActive));

    let st = Store::default();
    st.seed_realm(&ProductRealmBody {
        realm_id: other.to_vec(),
        ..realm()
    });
    cases.push((
        "a row whose body names another realm",
        st,
        RealmConfirm::BodyCheck,
    ));

    // a value owner-stamped for the tenant-scope 0x03 key, stored at the System key (the encoder refuses a tenant
    // stamp on a System key, so it is built for the key it was stamped for)
    let st = Store::default();
    let mut tenant_key = nv_stx_metadata::key::KeyBuf::administrative(
        nv_stx_metadata::key::AdminScope::Tenant(TENANT),
        0x03,
    )
    .unwrap();
    tenant_key.id(&REALM).unwrap();
    let tenant_key = tenant_key.finish().unwrap();
    st.put_raw(realm_key(), value_of(&tenant_key, TENANT, &realm()));
    cases.push((
        "a row stamped for a tenant owner",
        st,
        RealmConfirm::BodyCheck,
    ));

    let st = Store::default();
    st.put_raw(realm_key(), vec![0xFF; 40]);
    cases.push(("a value that does not decode", st, RealmConfirm::BodyCheck));

    for (what, st, want) in cases {
        let before = st.row_keys();
        let got = confirm(&st, REALM).unwrap();
        assert_eq!(got, want, "{what}");
        assert!(got.refusal().is_some(), "{what}");
        assert_eq!(st.n(&st.gets), 1, "{what}: one point read");
        assert_eq!(st.n(&st.commits), 0, "{what}");
        assert_eq!(st.n(&st.locked), 0, "{what}");
        assert_eq!(st.row_keys(), before, "{what}: nothing created");
    }
}

/// DENY: a store failure is the store's error, never an absent realm; any scope but the lookup's (the issue scope, the
/// session-read scope) is `MD_SCOPE_VIOLATION` before anything is begun or read.
#[test]
fn s118_realm_confirm_store_failure_is_an_error_and_other_scopes_read_nothing() {
    let st = Store::default();
    st.seed_realm(&realm());
    st.unreachable.store(true, Ordering::SeqCst);
    assert_eq!(
        confirm(&st, REALM).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
    for scope in [issue_scope(), read_scope()] {
        let st = Store::default();
        st.seed_realm(&realm());
        let e = block_on(realm_confirm(&st, &scope, REALM)).unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
        assert_eq!((st.n(&st.begins), st.n(&st.gets)), (0, 0));
    }
}
