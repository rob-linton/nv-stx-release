//! (P9 9b-3) T1's tenant rows as storage writes them ([`write_tenant_rows`]), over a TEST-ONLY writable in-memory
//! store that runs the real `ScopeGate` before every read and write (never integration evidence, INV-MD-46), with the
//! real kernel grant (`as_admitted`'s admission view).
//!
//! - allow: after the latch names tenant `t`, the three rows are written in one commit; a re-run (a restart after a
//!   committed or ambiguous attempt) is `AlreadyCreated`, reuses the root PrincipalId the TenantRecord names (the
//!   entropy is never asked again) and writes nothing;
//! - deny: no latch, or a latch naming another tenant, is `Config` with nothing written; the name held by another
//!   tenant is `Config` with nothing written.
//! - (9b-3b) the product realm row 0x03 is written in the same commit, its id from the shared
//!   `nv_stx_identity::bootstrap::bootstrap_realm_id` and checked against an independent (Python hashlib) vector; a
//!   resume that finds the tenant rows but not the realm row adds it; a realm row with other content is `Config` with
//!   nothing written.
//! - (root login) the root's PrincipalByLoginName 0x05 and LocalCredential 0x25 are written in the same commit, the
//!   stored verifier checked by nv-stx-auth's own verify; a resume adds a missing account once; an account with other
//!   content is `Config` with nothing written; a malformed verifier or login is refused before the latch.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::{
    CommitOutcome, MarkerPut, ObjectSelector, ReadSnapshot, ReadTs, Record, RecordKey,
    SnapshotRecord, TenantNameIndexKey, VersionRecordView, Versioned,
};
use nv_stx_metadata::records::cluster_bootstrap::ClusterBootstrap;
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_types::id::NodeId;

use super::*;

/// Record bodies by encoded key; a transaction buffers its puts and applies them at commit.
#[derive(Default)]
pub(super) struct Store {
    pub(super) rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    /// (S4.2-D) Every `begin` refuses while set: a store that cannot be read.
    pub(super) unreadable: std::sync::atomic::AtomicBool,
}

pub(super) struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    puts: Vec<(Vec<u8>, Vec<u8>)>,
}

fn refused() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

impl StoreTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        let key = k.encode(&self.scope)?;
        self.gate.get::<R>(&key)?;
        let body = self.store.rows.lock().unwrap().get(&key).cloned();
        body.map(|b| {
            Ok(Versioned {
                record: R::decode_body(&b, R::SCHEMA_VERSION)?,
                revision: 1,
            })
        })
        .transpose()
    }
}

impl GuardedTxn for StoreTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.read::<R>(k)
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.read::<R>(k)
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
        let key = k.encode(&self.scope)?;
        self.gate.put::<R>(&key, v, Some(expected))?;
        if expected.is_none() && self.store.rows.lock().unwrap().contains_key(&key) {
            return Err(nv_stx_metadata::authority::conflict());
        }
        let mut body = Vec::new();
        v.encode_body(&mut body)?;
        self.puts.push((key, body));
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
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        // the bootstrap scope's commit is self-marked: a marker row is refused
        if marker.is_some() {
            return Err(refused());
        }
        let mut rows = self.store.rows.lock().unwrap();
        for (k, v) in self.puts {
            rows.insert(k, v);
        }
        Ok(CommitOutcome::Committed { commit_ts: 2 })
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
        if self.unreadable.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(refused());
        }
        Ok(StoreTxn {
            store: self,
            scope: scope.clone(),
            gate: ScopeGate::new(scope)?,
            puts: Vec::new(),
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

/// Counts its draws; each is a distinct non-zero ID.
pub(super) struct Counter(pub(super) u8);
impl IdEntropy for Counter {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), nv_stx_types::DomainError> {
        self.0 += 1;
        *out = [0x40 + self.0; 16];
        Ok(())
    }
}

pub(super) fn admission() -> AdmissionRef {
    AdmissionRef {
        admission: AdmissionId::from_bytes([0x1F; 16]).unwrap(),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: ServiceInstanceRef {
            node: NodeId::from_bytes([0x1E; 16]).unwrap(),
            role: ServiceRole::Storage,
        },
    }
}

pub(super) fn tid(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}

const LATCH_KEY: [u8; 4] = [0x01, 0x20, 0x00, 0x2B];

/// Plants the latch naming tenant `t` (as `claim_latch` leaves it).
pub(super) fn latch(store: &Store, t: u8) {
    let row = ClusterBootstrap {
        statement_digest: vec![0xD5; 32],
        tenant_id: vec![t; 16],
        namespace_id: vec![0x0B; 16],
        commit_id: vec![0xC1; 16],
    };
    let mut body = Vec::new();
    row.encode_body(&mut body).unwrap();
    store.rows.lock().unwrap().insert(LATCH_KEY.to_vec(), body);
}

pub(super) fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

/// (P9 root login) The test root's password and its verifier, computed once by nv-stx-auth's own hash at the policy
/// floor (cheapest admitted parameters), so the stored 0x25 is checked by `PasswordPolicy::verify`, an independent path.
pub(super) const PASSWORD: &[u8] = b"correct-horse-battery-staple";
pub(super) fn phc() -> &'static str {
    static PHC: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PHC.get_or_init(|| {
        nv_stx_auth::local::PasswordPolicy::FLOOR
            .hash(&nv_stx_auth::local::SecretBytes::new_password(PASSWORD).unwrap())
            .unwrap()
            .as_str()
            .to_owned()
    })
}

fn write(store: &Store, t: u8, name: &str, e: &mut Counter) -> Result<TenantInsert, StartRefused> {
    let Ok(account) = root_account("acme-admin", phc()) else {
        panic!("the test account is valid")
    };
    let (local, live) = as_admitted(admission());
    rt().block_on(write_tenant_rows(
        store,
        &live,
        &local,
        [0xD5; 32],
        tid(t),
        &TenantName::parse(name).unwrap(),
        &account,
        e,
        step_deadline(),
    ))
}

/// ALLOW: three rows in one commit; a re-run is `AlreadyCreated`, reuses the root and draws nothing.
#[test]
fn p9_9b3_allow_t1_writes_the_tenant_rows_once_and_resumes_on_the_same_root() {
    let store = Store::default();
    latch(&store, 0x0A);
    let mut e = Counter(0);
    assert_eq!(
        write(&store, 0x0A, "acme", &mut e).unwrap(),
        TenantInsert::Inserted
    );
    let rows = store.rows.lock().unwrap().clone();
    // the latch, 0x01, 0x02, 0x04, (9b-3b) the first ProductRealm 0x03 and (root login) the root's 0x05 and 0x25
    assert_eq!(rows.len(), 7);
    let realm = ProductRealmBody::decode_body(&rows[&realm_key()], 1).unwrap();
    assert_eq!(
        (realm.realm_id, realm.state),
        (REALM_D5.to_vec(), REALM_ACTIVE)
    );
    let mut k01 = vec![0x01, 0x20, 0x01];
    k01.extend([0x0A; 16]);
    k01.push(0x01);
    let rec = TenantRecord::decode_body(&rows[&k01], 1).unwrap();
    assert_eq!(rec.name, "acme");
    assert_eq!(rec.tenant_id, vec![0x0A; 16]);
    let drawn = e.0;
    let mut other = Counter(9);
    assert_eq!(
        write(&store, 0x0A, "acme", &mut other).unwrap(),
        TenantInsert::AlreadyCreated
    );
    assert_eq!(
        other.0, 9,
        "a resume never draws a second root or credential"
    );
    assert_eq!(drawn, 2, "one root PrincipalId and one CredentialId");
    assert_eq!(*store.rows.lock().unwrap(), rows);
}

/// (9b-3b) SHA-256("nv-stx/bootstrap/realm/v1" ‖ [0xD5; 32])[..16], from Python's hashlib (an independent oracle).
pub(super) const REALM_D5: [u8; 16] = [
    0xB4, 0x14, 0xC2, 0xD2, 0x52, 0x32, 0x12, 0x82, 0x57, 0x53, 0x9E, 0xDE, 0xBE, 0x5F, 0xF5, 0x3F,
];

/// The ProductRealm `0x03` key bytes for [`REALM_D5`]: `01 20 00 03 ‖ realm_id` (system administrative header).
fn realm_key() -> Vec<u8> {
    let mut k = vec![0x01, 0x20, 0x00, 0x03];
    k.extend(REALM_D5);
    k
}

/// ALLOW (9b-3b): a resume whose tenant rows predate 9b-3b (no 0x03 yet) writes the realm row and nothing else.
#[test]
fn p9_9b3b_allow_a_resume_without_the_realm_row_adds_it() {
    let store = Store::default();
    latch(&store, 0x0A);
    write(&store, 0x0A, "acme", &mut Counter(0)).unwrap();
    store.rows.lock().unwrap().remove(&realm_key()).unwrap();
    let before = store.rows.lock().unwrap().clone();
    assert_eq!(
        write(&store, 0x0A, "acme", &mut Counter(9)).unwrap(),
        TenantInsert::AlreadyCreated
    );
    let after = store.rows.lock().unwrap().clone();
    assert_eq!(after.len(), before.len() + 1);
    assert!(after.contains_key(&realm_key()));
    assert!(before.iter().all(|(k, v)| after.get(k) == Some(v)));
}

/// DENY (9b-3b): a realm row with other content under the derived id: `Config`, nothing written (no tenant row).
#[test]
fn p9_9b3b_deny_a_conflicting_realm_row_writes_nothing() {
    let store = Store::default();
    latch(&store, 0x0A);
    let mut body = Vec::new();
    ProductRealmBody {
        realm_id: REALM_D5.to_vec(),
        state: 2,
    }
    .encode_body(&mut body)
    .unwrap();
    store.rows.lock().unwrap().insert(realm_key(), body);
    let before = store.rows.lock().unwrap().clone();
    let r = write(&store, 0x0A, "acme", &mut Counter(0));
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("first realm row")),
        "{r:?}"
    );
    assert_eq!(*store.rows.lock().unwrap(), before);
}

/// DENY: no latch, or a latch naming another tenant: `Config`, nothing written.
#[test]
fn p9_9b3_deny_t1_rows_without_the_latch_of_this_tenant() {
    let store = Store::default();
    assert!(matches!(
        write(&store, 0x0A, "acme", &mut Counter(0)),
        Err(StartRefused::Config(_))
    ));
    assert!(store.rows.lock().unwrap().is_empty());
    latch(&store, 0x0C);
    assert!(matches!(
        write(&store, 0x0A, "acme", &mut Counter(0)),
        Err(StartRefused::Config(_))
    ));
    assert_eq!(store.rows.lock().unwrap().len(), 1);
}

/// DENY: the name already held by another tenant: `Config`, nothing written.
#[test]
fn p9_9b3_deny_t1_rows_when_the_name_is_held_by_another_tenant() {
    let store = Store::default();
    latch(&store, 0x0A);
    // 0x02 `acme` -> 0x0C, at the key the tenant-rows scope encodes
    let (local, live) = as_admitted(admission());
    let g = mint_first_tenant_rows_grant(
        &live,
        &local,
        [0xD5; 32],
        fresh_commit().unwrap(),
        tid(0x0A),
        step_deadline(),
    )
    .unwrap();
    let s = MetadataScope::for_cluster_bootstrap(g, step_deadline());
    let key = TenantNameIndexKey {
        name: TenantName::parse("acme").unwrap(),
    }
    .encode(&s)
    .unwrap();
    let mut body = Vec::new();
    TenantNameIndex {
        tenant_id: vec![0x0C; 16],
    }
    .encode_body(&mut body)
    .unwrap();
    store.rows.lock().unwrap().insert(key, body);
    let before = store.rows.lock().unwrap().clone();
    let r = write(&store, 0x0A, "acme", &mut Counter(0));
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("held by another tenant")),
        "{r:?}"
    );
    assert_eq!(*store.rows.lock().unwrap(), before);
}

// ---- P9 root login: the root's 0x05 and 0x25 in T1's transaction --------------------------------------------------

/// The PrincipalByLoginName `0x05` key of `acme-admin` in [`REALM_D5`]: `01 20 00 05 ‖ realm ‖ esc(login)`.
fn login_key() -> Vec<u8> {
    nv_stx_metadata::authority::LoginNameKey {
        realm_id: REALM_D5,
        login: b"acme-admin".to_vec(),
    }
    .key_bytes()
    .unwrap()
}

/// The one LocalCredential `0x25` row (prefix `01 20 01 ‖ t ‖ 25`).
pub(super) fn credential_row(
    rows: &BTreeMap<Vec<u8>, Vec<u8>>,
    t: u8,
) -> (Vec<u8>, LocalCredentialBody) {
    let mut p = vec![0x01, 0x20, 0x01];
    p.extend([t; 16]);
    p.push(0x25);
    let found: Vec<_> = rows.iter().filter(|(k, _)| k.starts_with(&p)).collect();
    assert_eq!(found.len(), 1, "one 0x25 row");
    let (k, v) = found[0];
    (k.clone(), LocalCredentialBody::decode_body(v, 1).unwrap())
}

/// ALLOW: T1 writes the root's 0x05 (System: its principal, credential and home) and 0x25 (at `Tenant(t)`: the realm,
/// the statement's verifier, generation 1, Active, no forced change), both naming the root the TenantRecord names; the
/// stored verifier matches the root's password under nv-stx-auth's own verify, and not another password.
#[test]
fn p9_root_allow_t1_writes_the_root_login_account() {
    let store = Store::default();
    latch(&store, 0x0A);
    write(&store, 0x0A, "acme", &mut Counter(0)).unwrap();
    let rows = store.rows.lock().unwrap().clone();
    let entry = LoginNameEntry::decode_body(&rows[&login_key()], 1).unwrap();
    let mut k01 = vec![0x01, 0x20, 0x01];
    k01.extend([0x0A; 16]);
    k01.push(0x01);
    let rec = TenantRecord::decode_body(&rows[&k01], 1).unwrap();
    assert_eq!(entry.principal_id, rec.root_principal);
    assert_eq!(entry.home_tenant_id, vec![0x0A; 16]);
    let (key, cred) = credential_row(&rows, 0x0A);
    assert!(
        key.ends_with(
            &[
                rec.root_principal.as_slice(),
                entry.credential_id.as_slice()
            ]
            .concat()
        )
    );
    assert_eq!(cred.credential_id, entry.credential_id);
    assert_eq!(cred.principal_id, rec.root_principal);
    assert_eq!(cred.realm_id, REALM_D5.to_vec());
    assert_eq!(
        (cred.generation, cred.must_change, cred.state),
        (1, false, CREDENTIAL_ACTIVE)
    );
    let policy = nv_stx_auth::local::PasswordPolicy::FLOOR;
    let stored = PhcString::from_stored(cred.verifier.clone());
    assert!(matches!(
        policy.verify(
            &stored,
            &nv_stx_auth::local::SecretBytes::submitted(PASSWORD)
        ),
        nv_stx_auth::local::Verified::Match { .. }
    ));
    assert_eq!(
        policy.verify(
            &stored,
            &nv_stx_auth::local::SecretBytes::submitted(b"another-password-entirely")
        ),
        nv_stx_auth::local::Verified::Mismatch
    );
}

/// ALLOW: a resume whose rows predate the account (no 0x05, no 0x25) adds both and draws one credential; a resume that
/// finds 0x05 but not 0x25 reuses the credential 0x05 names and draws nothing.
#[test]
fn p9_root_allow_a_resume_adds_a_missing_account_once() {
    let store = Store::default();
    latch(&store, 0x0A);
    write(&store, 0x0A, "acme", &mut Counter(0)).unwrap();
    let full = store.rows.lock().unwrap().clone();
    let (k25, _) = credential_row(&full, 0x0A);
    {
        let mut r = store.rows.lock().unwrap();
        r.remove(&login_key()).unwrap();
        r.remove(&k25).unwrap();
    }
    let mut e = Counter(9);
    write(&store, 0x0A, "acme", &mut e).unwrap();
    assert_eq!(e.0, 10, "one CredentialId drawn, no root");
    assert_eq!(store.rows.lock().unwrap().len(), full.len());

    let k25 = credential_row(&store.rows.lock().unwrap().clone(), 0x0A).0;
    store.rows.lock().unwrap().remove(&k25).unwrap();
    let before = store.rows.lock().unwrap().clone();
    let entry = LoginNameEntry::decode_body(&before[&login_key()], 1).unwrap();
    let mut e = Counter(20);
    write(&store, 0x0A, "acme", &mut e).unwrap();
    assert_eq!(e.0, 20, "the credential 0x05 names is reused");
    let after = store.rows.lock().unwrap().clone();
    assert_eq!(
        credential_row(&after, 0x0A).1.credential_id,
        entry.credential_id
    );
}

/// DENY: a second bootstrap never overwrites an account. A 0x05 for the login naming another principal, or a 0x25 with
/// another verifier, is `Config` and the store is unchanged (the tenant rows of a fresh attempt are not written either).
#[test]
fn p9_root_deny_an_account_with_other_content_writes_nothing() {
    // 0x05 of another principal, planted before T1: nothing of T1 is written
    let store = Store::default();
    latch(&store, 0x0A);
    let mut body = Vec::new();
    LoginNameEntry {
        principal_id: vec![0x99; 16],
        credential_id: vec![0x98; 16],
        home_tenant_id: vec![0x0A; 16],
    }
    .encode_body(&mut body)
    .unwrap();
    store.rows.lock().unwrap().insert(login_key(), body);
    let before = store.rows.lock().unwrap().clone();
    let r = write(&store, 0x0A, "acme", &mut Counter(0));
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("first root account")),
        "{r:?}"
    );
    assert_eq!(*store.rows.lock().unwrap(), before);

    // a 0x25 whose verifier differs (another password set since): a re-run refuses and changes nothing
    let store = Store::default();
    latch(&store, 0x0A);
    write(&store, 0x0A, "acme", &mut Counter(0)).unwrap();
    let rows = store.rows.lock().unwrap().clone();
    let (k25, mut cred) = credential_row(&rows, 0x0A);
    cred.verifier = cred.verifier.replace("m=19456", "m=19457");
    let mut body = Vec::new();
    cred.encode_body(&mut body).unwrap();
    store.rows.lock().unwrap().insert(k25, body);
    let before = store.rows.lock().unwrap().clone();
    let r = write(&store, 0x0A, "acme", &mut Counter(9));
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("first root account")),
        "{r:?}"
    );
    assert_eq!(*store.rows.lock().unwrap(), before);
}

/// DENY, before the latch (`run` checks the statement's account with the tenant name): a verifier that is not an
/// Argon2id v1.3 PHC within the SEAM-14 §3.4 floor..ceiling, and a login outside the §3.3 grammar, are `Config`.
/// ALLOW: the floor-policy verifier and a grammar login. The errors name no byte of either.
#[test]
fn p9_root_deny_a_malformed_verifier_or_login_before_the_latch() {
    assert!(root_account("acme-admin", phc()).is_ok());
    let below_floor = phc().replace("m=19456", "m=1024");
    let argon2i = phc().replace("$argon2id$", "$argon2i$");
    let no_salt = "$argon2id$v=19$m=65536,t=3,p=1$aGFzaA";
    for bad in [
        below_floor.as_str(),
        argon2i.as_str(),
        no_salt,
        "plaintext-password-123",
    ] {
        let r = root_account("acme-admin", bad);
        assert!(
            matches!(&r, Err(StartRefused::Config(m)) if m.contains("root verifier") && !m.contains(bad)),
            "{bad}"
        );
    }
    for bad in ["Acme-Admin", "-admin", "", "admin root"] {
        let r = root_account(bad, phc());
        assert!(
            matches!(&r, Err(StartRefused::Config(m)) if m.contains("root login")),
            "{bad:?}"
        );
    }
}
