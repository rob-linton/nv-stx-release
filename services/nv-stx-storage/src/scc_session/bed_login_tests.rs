//! S5.8 slice 1 part J (nv-stx5's SEAM-03 ruling and nv-stx7's SEAM-14 conditions of 15 November 2026): a principal
//! the bed seed (`bed_system_seed::seed_system_principal_in`, feature `bed-config-source`) writes logs in through the
//! cluster login path and is decided by storage's evaluate, over the same in-memory store (the real `ScopeGate` before
//! every read and write, real kernel-minted grants) and SCC session as the S1.18 and S5.8 part I tests.
//!
//! The login is the agent's `ProductLogin::sign_in` order with the agent's own types: storage's
//! `internal.auz.account_lookup` over the SCC, SEAM-14's `LocalAccountAuthenticator` (the product policy) over exactly
//! that answer, then `internal.auz.session_issue` with the home the lookup named, then the agent's
//! `internal.auz.session_resolve` of the token's hash. The agent crate itself cannot link CP-019 (SEAM-14: the agent
//! never reaches the store), so its half is driven here through the same `nv-stx-auth` calls `cluster_login.rs` makes.
//!
//! The seed writes header-stamped values; storage's reads here see their bodies (`decode_value` of each), and the
//! seed's own reads see the values (`Bed::values`), so both sides read the same rows.
//!
//! - ALLOW: seed, then the login issues a session whose principal's home is the System's (from the `0x04` storage
//!   re-read), and the System evaluate of `mgmt:system.ingress_groups.read` at the session's state generation answers
//!   `Allow` over the seeded binding. Seeding twice with the same password is `Unchanged`.
//! - DENY: a wrong password (`AUZ_LOGIN_FAILED`, no session written); an issue asking another home for the principal
//!   (storage re-reads the `0x04`: refused, nothing written); the seeded principal on a tenant's namespace target
//!   where it holds no binding (`Concealed`); the same principal once its `0x06` is Revoked (`Concealed`); the #2402
//!   tenant root (T1's rows) logs in to a tenant-home session and is `Concealed` on the System target; the root's login
//!   name refused to the seed, and a re-seed with another password over the stored `0x25`, each with nothing written.
#![allow(clippy::too_many_lines)]

use std::sync::Mutex;
use std::time::Instant;

use super::*;
use nv_stx_auth::authz_evaluate::{
    SystemAnswer, SystemEvaluateRequest, decode_system_result, encode_system_request,
};
use nv_stx_auth::cluster_session::issue_wire::{self, FoundAccount, IssueInput, IssuedSession};
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, CredentialState, LocalAccountAuthenticator,
    LocalCredentialRecord, LocalCredentialStore, LoginChannel, LoginName, MECHANISM_LOCAL,
    PasswordPolicy, PhcString, Recorded, SecretBytes, StoreError,
};
use nv_stx_auth::token::{self, TokenKind};
use nv_stx_cp_019_tikv_metadata::bed_source::SeedTxn;
use nv_stx_cp_019_tikv_metadata::bed_system_seed::{
    SeedRefusal, SeedScan, SystemBindingSeed, SystemLoginSeed, SystemSeedOutcome,
    seed_system_principal_in, system_binding,
};
use nv_stx_cp_019_tikv_metadata::system_authz::facts_digest;
use nv_stx_metadata::authority::{
    FAMILY_PRINCIPAL, LocalCredentialKey, LoginNameKey, ProductRealmKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
};
use nv_stx_metadata::records::role_binding::RoleBinding;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{RealmId, RoleBindingId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};

/// The realm cluster login resolves (one per cluster).
const REALM: [u8; 16] = [0x71; 16];
const SYS_LOGIN: &str = "infra-admin";
const SYS_CRED: [u8; 16] = [0x25; 16];
const BINDING: [u8; 16] = [0x31; 16];
/// The #2402 tenant root, its login and credential (T1's rows).
const ROOT: [u8; 16] = [0xC1; 16];
const ROOT_LOGIN: &str = "t1-admin";
const ROOT_CRED: [u8; 16] = [0xC5; 16];
/// Fixed test passwords: never logged, never printed by a passing test.
const SYS_PASSWORD: &[u8] = b"bed-login-test-passphrase-sys";
const ROOT_PASSWORD: &[u8] = b"bed-login-test-passphrase-root";
const WRONG_PASSWORD: &[u8] = b"bed-login-test-passphrase-bad";
const INGRESS_READ: &str = "mgmt:system.ingress_groups.read";

/// The store as the seed sees it (stamped values) beside the store storage reads (their bodies).
struct Bed {
    d: Deps,
    values: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl Bed {
    fn new() -> Self {
        let d = Deps::new();
        d.store.writable.store(true, Ordering::SeqCst);
        let bed = Self {
            d,
            values: Mutex::new(BTreeMap::new()),
        };
        bed.plant_realm();
        bed
    }
    /// Stores `value` at `key` for the seed, and its body for storage.
    fn plant(&self, key: Vec<u8>, value: Vec<u8>) {
        let (kh, _) = validate_key(&key).unwrap();
        let body = decode_value(&kh, &value, &[]).unwrap().body;
        self.d.store.rows.lock().unwrap().insert(key.clone(), body);
        self.values.lock().unwrap().insert(key, value);
    }
    fn plant_realm(&self) {
        let k = ProductRealmKey { realm_id: REALM }.key_bytes().unwrap();
        let v = value_of(
            &k,
            [0; 16],
            &ProductRealmBody {
                realm_id: REALM.to_vec(),
                state: REALM_ACTIVE,
            },
        );
        self.plant(k, v);
    }
    /// The #2402 tenant root's account as T1 lays it out: `0x05` at System naming the root and its tenant home, the
    /// root's `0x04` and `0x25` under `Tenant(t)`.
    fn plant_tenant_root(&self) {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT), FAMILY_PRINCIPAL).unwrap();
        k.id(&ROOT).unwrap();
        let kp = k.finish().unwrap();
        let p = PrincipalRecord {
            principal_id: ROOT.to_vec(),
            kind: 1,
            home_tenant_id: TENANT.to_vec(),
            state: PRINCIPAL_ACTIVE,
            state_generation: 1,
        };
        self.plant(kp.clone(), value_of(&kp, TENANT, &p));
        let kn = LoginNameKey {
            realm_id: REALM,
            login: ROOT_LOGIN.as_bytes().to_vec(),
        }
        .key_bytes()
        .unwrap();
        let entry = LoginNameEntry {
            principal_id: ROOT.to_vec(),
            credential_id: ROOT_CRED.to_vec(),
            home_tenant_id: TENANT.to_vec(),
        };
        self.plant(kn.clone(), value_of(&kn, [0; 16], &entry));
        let kc = LocalCredentialKey {
            home: Some(TenantId::from_bytes(TENANT).unwrap()),
            principal: PrincipalId::from_bytes(ROOT).unwrap(),
            credential: CredentialId::from_bytes(ROOT_CRED).unwrap(),
        }
        .key_bytes()
        .unwrap();
        let body = LocalCredentialBody {
            credential_id: ROOT_CRED.to_vec(),
            principal_id: ROOT.to_vec(),
            realm_id: REALM.to_vec(),
            verifier: PasswordPolicy::DEFAULT
                .hash(&SecretBytes::new_password(ROOT_PASSWORD).unwrap())
                .unwrap()
                .as_str()
                .to_owned(),
            generation: 1,
            must_change: false,
            state: CREDENTIAL_ACTIVE,
        };
        self.plant(kc.clone(), value_of(&kc, TENANT, &body));
    }
    /// One bed seed transaction of the system principal [`PID`] with its login (`password`).
    fn seed(&self, password: &[u8]) -> SystemSeedOutcome {
        self.seed_as(SYS_LOGIN, password)
    }
    fn seed_as(&self, login: &str, password: &[u8]) -> SystemSeedOutcome {
        let l = SystemLoginSeed::new(
            RealmId::from_bytes(REALM).unwrap(),
            login,
            CredentialId::from_bytes(SYS_CRED).unwrap(),
            password,
        )
        .unwrap();
        let mut txn = SeedView(self);
        self.d
            .block_on(seed_system_principal_in(
                &mut txn,
                &binding_seed(),
                Some(&l),
            ))
            .unwrap()
    }
    /// Every row as storage reads it.
    fn rows(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.d.store.rows.lock().unwrap().clone()
    }
}

/// The seed's transaction over the bed: reads see the stamped values; an insert of an existing key fails.
struct SeedView<'a>(&'a Bed);

impl SeedTxn for SeedView<'_> {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.values.lock().unwrap().get(key).cloned())
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        if self.0.values.lock().unwrap().contains_key(&key) {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build());
        }
        self.0.plant(key, value);
        Ok(())
    }
}

impl SeedScan for SeedView<'_> {
    async fn keys_in(
        &mut self,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, MdError> {
        Ok(self
            .0
            .values
            .lock()
            .unwrap()
            .range(start.to_vec()..end.to_vec())
            .take(usize::try_from(limit).unwrap())
            .map(|(k, _)| k.clone())
            .collect())
    }
}

/// The value CP-019 stores for `body` at `key`, owner-stamped `owner` (all-zero for a System row).
fn value_of<R: Record>(key: &[u8], owner: [u8; 16], body: &R) -> Vec<u8> {
    let (kh, _) = validate_key(key).unwrap();
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: body.required_caps(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &b).unwrap()
}

fn binding_seed() -> SystemBindingSeed {
    SystemBindingSeed {
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        principal: PrincipalId::from_bytes(PID).unwrap(),
        granted_by: PrincipalId::from_bytes([0x6B; 16]).unwrap(),
    }
}

fn cluster() -> ClusterId {
    ClusterId::from_bytes(CLUSTER).unwrap()
}

/// The lookup's answer, handed to the authenticator exactly as the agent's `SccAccountStore` hands it (one lookup per
/// login; `record_verified` writes nothing, the issue's transaction is the currency check).
struct Answered {
    record: Mutex<Option<LocalCredentialRecord>>,
}

impl LocalCredentialStore for Answered {
    fn store_scope(&self) -> AuthorityScope {
        AuthorityScope::Cluster(cluster())
    }
    fn lookup(
        &self,
        _realm: RealmId,
        _login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        Ok(self.record.lock().unwrap().take())
    }
    fn record_verified(
        &self,
        _credential: CredentialId,
        _generation: CredentialGeneration,
        _rehash: Option<PhcString>,
    ) -> Result<Recorded, StoreError> {
        Ok(Recorded::Current)
    }
}

/// The agent's `SccAccountStore::record_of`.
fn record_of(f: &FoundAccount) -> Option<LocalCredentialRecord> {
    let state = match (f.state, f.principal_state) {
        (1, 1) => CredentialState::Active,
        (1 | 2, 1..=3) => CredentialState::Disabled,
        (3, 1..=3) => CredentialState::Revoked,
        _ => return None,
    };
    Some(LocalCredentialRecord {
        credential_id: CredentialId::from_bytes(f.credential_id).ok()?,
        principal_id: PrincipalId::from_bytes(f.principal_id).ok()?,
        realm: RealmId::from_bytes(f.realm_id).ok()?,
        verifier: PhcString::from_stored(f.verifier.as_str().to_owned()),
        generation: CredentialGeneration::new(f.generation)?,
        must_change: f.must_change,
        state,
    })
}

/// A cluster session issued by storage, and the hash of the access token the agent minted for it.
struct SignedIn {
    session: IssuedSession,
    token_hash: [u8; 32],
}

fn authz(s: &mut Session<'_, Deps>, op: &str, body: Vec<u8>) -> DispatchResponse {
    send(s, HandlerRole::Authorization, &host(), op, body)
}

/// The cluster login of `login` with `password` (module docs), `home` overriding the home the lookup named when given
/// (a lying agent); `Err` with the AUZ code a refusal answers.
fn cluster_login(
    s: &mut Session<'_, Deps>,
    login: &str,
    password: &[u8],
    home: Option<Option<[u8; 16]>>,
) -> Result<SignedIn, &'static str> {
    let realm = RealmId::from_bytes(REALM).unwrap();
    let r = authz(
        s,
        OP_ACCOUNT_LOOKUP,
        issue_wire::encode_lookup_request(&REALM, login),
    );
    assert_eq!(r.status, 200, "{}", detail_code(&r));
    let found = issue_wire::decode_lookup(&r.body).unwrap();
    let auth = LocalAccountAuthenticator::new(
        Answered {
            record: Mutex::new(found.as_ref().and_then(record_of)),
        },
        PasswordPolicy::DEFAULT,
    )
    .unwrap();
    let limiter = AttemptLimiter::new().unwrap();
    let name = LoginName::new(login).unwrap();
    let attempt = Attempt::account(
        AccountKey {
            authority: AuthorityScope::Cluster(cluster()),
            realm,
            mechanism: MECHANISM_LOCAL,
            login: name.as_str(),
        },
        b"bed-login-test",
        LoginChannel::Remote,
    )
    .unwrap();
    let outcome = auth.login(
        &limiter,
        &attempt,
        realm,
        &name,
        &SecretBytes::submitted(password),
        &Instant::now,
    );
    let v = outcome.result.map_err(|e| e.code().unwrap_or("no code"))?;
    let found = found.expect("a verified login was found");
    let token = token::issue(TokenKind::Access).unwrap();
    let token_hash = *token.hash().as_bytes();
    let r = authz(
        s,
        OP_SESSION_ISSUE,
        issue_wire::encode_issue_request(&IssueInput {
            realm_id: REALM,
            principal_id: *v.principal_id.as_bytes(),
            credential_id: *v.credential_id.as_bytes(),
            credential_generation: v.generation.get(),
            home: home.unwrap_or(found.home),
            token_hash,
        }),
    );
    assert_eq!(r.status, 200, "{}", detail_code(&r));
    let session = issue_wire::decode_issue(&r.body)
        .unwrap()
        .ok_or("AUZ_LOGIN_FAILED")?;
    Ok(SignedIn {
        session,
        token_hash,
    })
}

/// The agent's verify of `signed`'s token: storage's resolve, its standing (home and state generation).
fn standing_of(
    s: &mut Session<'_, Deps>,
    signed: &SignedIn,
) -> nv_stx_auth::cluster_session::ClusterStanding {
    let r = authz(s, OP_SESSION_RESOLVE, signed.token_hash.to_vec());
    assert_eq!(r.status, 200, "{}", detail_code(&r));
    let (found, at) = wire::decode(&r.body)
        .unwrap()
        .found
        .expect("the session resolves");
    assert_eq!(at, cluster());
    assert_eq!(
        found.record.session_id.as_bytes(),
        &signed.session.session_id
    );
    found.standing.expect("an Active standing")
}

/// Storage's System evaluate of `action` for `principal` at `generation`.
fn system_evaluate(
    s: &mut Session<'_, Deps>,
    principal: [u8; 16],
    generation: nv_stx_types::generation::PrincipalStateGeneration,
    action: &str,
) -> SystemAnswer {
    let r = SystemEvaluateRequest {
        request_id: fresh(),
        principal: PrincipalId::from_bytes(principal).unwrap(),
        principal_state_generation: generation,
        action: action.parse().unwrap(),
        cluster: cluster(),
    };
    let resp = send_rid(s, &host(), r.request_id, encode_system_request(&r));
    assert_eq!(resp.status, 200, "{}", detail_code(&resp));
    decode_system_result(&resp.body)
        .unwrap()
        .checked(&r)
        .unwrap()
}

/// ALLOW: seed, cluster login, resolve, then storage's System evaluate allows `mgmt:system.ingress_groups.read` over
/// the seeded binding; the session's home is the System's, taken from the `0x04` storage re-reads. Seeding twice with
/// the same password is `Unchanged`. DENY on the same bed: the same principal on a tenant's namespace target where it
/// holds no binding is `Concealed`; a wrong password is `AUZ_LOGIN_FAILED` with no session written; an issue that names
/// a tenant home for the system principal is refused with nothing written; with its `0x06` Revoked it is `Concealed`.
#[test]
fn s58_j_a_seeded_system_principal_logs_in_and_is_allowed_the_ingress_read() {
    let bed = Bed::new();
    assert_eq!(bed.seed(SYS_PASSWORD), SystemSeedOutcome::Written);
    let rows = bed.rows();
    assert_eq!(bed.seed(SYS_PASSWORD), SystemSeedOutcome::Unchanged);
    assert_eq!(bed.rows(), rows, "nothing written twice");
    let l = launch();
    let mut s = opened(&l, &bed.d);
    let signed = cluster_login(&mut s, SYS_LOGIN, SYS_PASSWORD, None).expect("the login succeeds");
    // SEAM-14 INV-AUZ-15: (nv-stx7's condition 5) the session's scope is the 0x04's home, the System's
    let standing = standing_of(&mut s, &signed);
    assert_eq!(standing.home, PrincipalHome::System);
    assert_eq!(standing.state_generation.get(), 1);
    assert_eq!(signed.session.principal_state_generation, 1);
    assert_eq!(
        system_evaluate(&mut s, PID, standing.state_generation, INGRESS_READ),
        SystemAnswer::Allow {
            snapshot_ts: 1,
            facts_digest: facts_digest(&[(&BINDING[..], 1)], Some(1)),
            binding: Some(BINDING),
        }
    );
    // DENY: a tenant's namespace target, where it holds no binding
    bed.d.namespace(TENANT, NS_A);
    let r = rq(fresh(), TENANT, NS_A, standing.state_generation.get());
    assert_eq!(
        answered(&evaluate_as(&mut s, &host(), &r), &r),
        Answer::Concealed
    );
    // DENY: a wrong password; nothing is written
    let before = bed.rows();
    assert_eq!(
        cluster_login(&mut s, SYS_LOGIN, WRONG_PASSWORD, None).err(),
        Some("AUZ_LOGIN_FAILED")
    );
    // DENY: the issue asks a tenant home for the system principal: storage re-reads its 0x04 and refuses
    assert_eq!(
        cluster_login(&mut s, SYS_LOGIN, SYS_PASSWORD, Some(Some(TENANT))).err(),
        Some("AUZ_LOGIN_FAILED")
    );
    assert_eq!(bed.rows(), before, "no session written");
    // DENY: the seeded binding Revoked
    let revoked = RoleBinding {
        state: nv_stx_metadata::records::role_binding::RoleBindingState::Revoked as i32,
        ..system_binding(&binding_seed())
    };
    let key = {
        let mut k = KeyBuf::administrative(
            AdminScope::System,
            nv_stx_metadata::records::role_binding::FAMILY_ROLE_BINDING,
        )
        .unwrap();
        k.id(&BINDING).unwrap();
        k.finish().unwrap()
    };
    let mut body = Vec::new();
    revoked.encode_body(&mut body).unwrap();
    assert!(
        bed.d.store.rows.lock().unwrap().insert(key, body).is_some(),
        "harness: the seeded 0x06 is the row replaced"
    );
    assert_eq!(
        system_evaluate(&mut s, PID, standing.state_generation, INGRESS_READ),
        SystemAnswer::Concealed
    );
}

/// DENY: the #2402 tenant root (T1's rows) logs in to a session at its tenant home and is `Concealed` on the System
/// target; its login name is refused to the seed (another principal holds it), and a re-seed with another password
/// over the system principal's stored `0x25` is refused; each refusal writes nothing. PRESERVE: the system principal's
/// login beside it still succeeds.
#[test]
fn s58_j_the_tenant_root_is_not_a_system_admin_and_its_login_cannot_be_taken() {
    let bed = Bed::new();
    bed.plant_tenant_root();
    let before = bed.rows();
    assert_eq!(
        bed.seed_as(ROOT_LOGIN, SYS_PASSWORD),
        SystemSeedOutcome::Refused(SeedRefusal::LoginTaken)
    );
    assert_eq!(bed.rows(), before, "nothing written");
    assert_eq!(bed.seed(SYS_PASSWORD), SystemSeedOutcome::Written);
    let before = bed.rows();
    assert_eq!(
        bed.seed(ROOT_PASSWORD),
        SystemSeedOutcome::Refused(SeedRefusal::CredentialStands)
    );
    assert_eq!(bed.rows(), before, "nothing written");
    let l = launch();
    let mut s = opened(&l, &bed.d);
    let root = cluster_login(&mut s, ROOT_LOGIN, ROOT_PASSWORD, None).expect("the root logs in");
    let standing = standing_of(&mut s, &root);
    assert_eq!(
        standing.home,
        PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap())
    );
    // SEAM-14 INV-AUZ-17: (part I, nv-stx7's condition 3) a tenant-home principal is never a system admin
    assert_eq!(
        system_evaluate(&mut s, ROOT, standing.state_generation, INGRESS_READ),
        SystemAnswer::Concealed
    );
    // PRESERVE: the system principal on the same bed
    let sys = cluster_login(&mut s, SYS_LOGIN, SYS_PASSWORD, None).expect("the login succeeds");
    let standing = standing_of(&mut s, &sys);
    assert_eq!(standing.home, PrincipalHome::System);
    assert!(matches!(
        system_evaluate(&mut s, PID, standing.state_generation, INGRESS_READ),
        SystemAnswer::Allow { .. }
    ));
}
