//! (S4.2-D) The system-root step T1s as storage drives it ([`after_latch`], [`write_system_root_step`]), the system
//! root's login derivation ([`system_login`]) and the system root read ([`read_system_root_now`], [`SystemRootCache`]),
//! over the TEST-ONLY gated in-memory store of `tenant_rows_tests` (the real `ScopeGate` before every read and write,
//! the real kernel grants; never integration evidence, INV-MD-46). Security-relevant (the XO's and nv-stx7's SEAM-14
//! rulings of 18 November 2026): each DENY is paired with its ALLOW.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use nv_stx_auth::authz_evaluate::{SystemAnswer, SystemEvaluateRequest};
use nv_stx_auth::catalogue::{
    ACTION_SYSTEM_INGRESS_GROUPS_READ, ACTION_SYSTEM_ROLE_BINDINGS_CREATE,
    ACTION_TENANT_LIMITS_UPDATE,
};
use nv_stx_auth::local::{PasswordPolicy, SecretBytes, Verified};
use nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts;
use nv_stx_cp_019_tikv_metadata::system_role_binding::SystemGrantGrounds;
use nv_stx_metadata::authority::{PrincipalKey, Record, RecordKey, Versioned};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::system_root::SystemRoot;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::ClusterId;

use super::tenant_rows_tests::{
    Counter, PASSWORD, REALM_D5, Store, admission, credential_row, latch, phc, rt, tid,
};
use super::*;

/// The role of the grants these tests make (S5.8 slice 3 gave `grant_grounds` a role argument).
fn super_admin_role() -> nv_stx_types::id::RoleId {
    nv_stx_types::id::RoleId::from_bytes(nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN).unwrap()
}

const DIGEST: [u8; 32] = [0xD5; 32];

fn account() -> RootAccount {
    let Ok(a) = root_account("acme-admin", phc()) else {
        panic!("the test account is valid")
    };
    a
}

/// The system-root step's scope (the latch's, no tenant): what the system-home keys are encoded under.
fn root_scope() -> MetadataScope {
    let (local, live) = as_admitted(admission());
    let g = mint_cluster_bootstrap_grant(
        &live,
        &local,
        DIGEST,
        fresh_commit().unwrap(),
        step_deadline(),
    )
    .unwrap();
    MetadataScope::for_cluster_bootstrap(g, step_deadline())
}

/// T1, then T1s, as a current statement's start runs them after the latch.
fn after(store: &Store, e: &mut Counter) -> Result<SystemRootWrite, StartRefused> {
    let (local, live) = as_admitted(admission());
    rt().block_on(after_latch(
        store,
        &live,
        &local,
        DIGEST,
        tid(0x0A),
        &TenantName::parse("acme").unwrap(),
        &account(),
        e,
        step_deadline(),
    ))
}

/// T1 alone: the start crashed before T1s.
fn t1_only(store: &Store, e: &mut Counter) {
    let (local, live) = as_admitted(admission());
    rt().block_on(write_tenant_rows(
        store,
        &live,
        &local,
        DIGEST,
        tid(0x0A),
        &TenantName::parse("acme").unwrap(),
        &account(),
        e,
        step_deadline(),
    ))
    .unwrap();
}

/// [`read_system_root_now`] under the bootstrap scope of `digest`.
fn read_now(store: &Store, digest: [u8; 32]) -> Result<Option<SystemRootRecord>, String> {
    let (local, live) = as_admitted(admission());
    rt().block_on(read_system_root_now(
        store,
        &live,
        &local,
        digest,
        step_deadline(),
    ))
}

fn rows(store: &Store) -> BTreeMap<Vec<u8>, Vec<u8>> {
    store.rows.lock().unwrap().clone()
}

/// The PrincipalByLoginName `0x05` key of `login` in [`REALM_D5`].
fn login_key(login: &str) -> Vec<u8> {
    LoginNameKey {
        realm_id: REALM_D5,
        login: login.as_bytes().to_vec(),
    }
    .key_bytes()
    .unwrap()
}

/// The system-home rows under `01 20 00 ‖ family`.
fn system_rows(rows: &BTreeMap<Vec<u8>, Vec<u8>>, family: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
    rows.iter()
        .filter(|(k, _)| k.starts_with(&[0x01, 0x20, 0x00, family]))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// ALLOW: T1s writes the system root after T1: the SystemRoot `0x2D` for this statement, the root's system-home `0x04`
/// (LocalUser, Active, generation 1), its `0x05` at the derived login `acme-admin.system` (home empty, naming the root
/// and its credential) and its OWN `0x25` at the system home (nv-stx7's conditions): its own CredentialId, not the
/// tenant root's, generation 1, Active, a verifier the root's password matches under nv-stx-auth's own verify and
/// another password does not. The tenant root's `0x25` is the same row before and after. A re-run writes nothing.
#[test]
fn s42d_allow_t1s_writes_the_system_root_with_its_own_credential() {
    let store = Store::default();
    latch(&store, 0x0A);
    let mut e = Counter(0);
    t1_only(&store, &mut e);
    let tenant_cred = credential_row(&rows(&store), 0x0A);
    let SystemRootWrite::Written(r) = after(&store, &mut e).unwrap() else {
        panic!("a first T1s writes")
    };
    let all = rows(&store);
    assert_eq!(
        credential_row(&all, 0x0A),
        tenant_cred,
        "the tenant root's 0x25 is untouched"
    );
    let root_body = SystemRoot::decode_body(&all[&[0x01, 0x20, 0x00, 0x2D][..]], 1).unwrap();
    assert_eq!(root_body.principal_id, r.principal.as_bytes().to_vec());
    assert_eq!(root_body.credential_id, r.credential.as_bytes().to_vec());
    assert_eq!(root_body.statement_digest, DIGEST.to_vec());
    let p = PrincipalRecord::decode_body(
        &all[&PrincipalKey {
            home: None,
            principal: r.principal,
        }
        .encode(&root_scope())
        .unwrap()],
        1,
    )
    .unwrap();
    assert_eq!(
        (p.home_tenant_id.is_empty(), p.state, p.state_generation),
        (true, PRINCIPAL_ACTIVE, 1)
    );
    let entry = LoginNameEntry::decode_body(&all[&login_key("acme-admin.system")], 1).unwrap();
    assert_eq!(
        entry,
        LoginNameEntry {
            principal_id: r.principal.as_bytes().to_vec(),
            credential_id: r.credential.as_bytes().to_vec(),
            home_tenant_id: Vec::new(),
        }
    );
    let creds = system_rows(&all, 0x25);
    assert_eq!(creds.len(), 1, "one system-home 0x25");
    let cred = LocalCredentialBody::decode_body(&creds[0].1, 1).unwrap();
    assert_eq!(cred.credential_id, r.credential.as_bytes().to_vec());
    assert_ne!(
        cred.credential_id, tenant_cred.1.credential_id,
        "its OWN credential"
    );
    assert_eq!(cred.principal_id, r.principal.as_bytes().to_vec());
    assert_eq!(cred.realm_id, REALM_D5.to_vec());
    assert_eq!(
        (cred.generation, cred.must_change, cred.state),
        (1, false, CREDENTIAL_ACTIVE)
    );
    let stored = PhcString::from_stored(cred.verifier.clone());
    assert!(matches!(
        PasswordPolicy::FLOOR.verify(&stored, &SecretBytes::submitted(PASSWORD)),
        Verified::Match { .. }
    ));
    assert_eq!(
        PasswordPolicy::FLOOR.verify(
            &stored,
            &SecretBytes::submitted(b"another-password-entirely")
        ),
        Verified::Mismatch
    );
    // a re-run (a restart within the window): T1 and T1s both present, nothing written
    let before = rows(&store);
    assert_eq!(
        after(&store, &mut Counter(30)).unwrap(),
        SystemRootWrite::Present(r)
    );
    assert_eq!(rows(&store), before);
}

/// ALLOW (resume): the start crashed after T1's commit and before T1s. A restart re-runs T1 (`AlreadyCreated`, nothing
/// written) and completes T1s; the rows then equal a start that never crashed.
#[test]
fn s42d_allow_a_resume_after_a_crash_between_t1_and_t1s_completes_t1s() {
    let store = Store::default();
    latch(&store, 0x0A);
    t1_only(&store, &mut Counter(0));
    let t1 = rows(&store);
    assert!(system_rows(&t1, 0x2D).is_empty(), "the crash left no T1s");
    assert!(!t1.contains_key(&login_key("acme-admin.system")));
    assert_eq!(read_now(&store, DIGEST), Ok(None));
    let w = after(&store, &mut Counter(10)).unwrap();
    assert!(matches!(w, SystemRootWrite::Written(_)), "{w:?}");
    let resumed = rows(&store);
    assert!(
        t1.iter().all(|(k, v)| resumed.get(k) == Some(v)),
        "T1's rows unchanged"
    );
    // the 0x2D, 0x04, 0x05 and 0x25 of T1s
    assert_eq!(resumed.len(), t1.len() + 4);
    assert_eq!(read_now(&store, DIGEST), Ok(Some(w.record())));

    // the same rows as a start that never crashed (the IDs aside, each attempt draws its own)
    let clean = Store::default();
    latch(&clean, 0x0A);
    after(&clean, &mut Counter(0)).unwrap();
    assert_eq!(rows(&clean).len(), resumed.len());
}

/// DENY (the XO's ruling, a test for each; before the latch: `run` checks the statement's account, this derivation
/// included, before it asks for the grant, so nothing is claimed or written): the derived login longer than 64 bytes
/// (a root login of 58 bytes) is `Config`, and the error names no byte of either login. ALLOW: a root login of 57
/// bytes gives a 64-byte system login.
#[test]
fn s42d_deny_a_derived_login_over_64_bytes_before_the_latch() {
    let fits = "a".repeat(57);
    let a = root_account(&fits, phc()).unwrap();
    assert_eq!(a.system_login.as_str(), format!("{fits}.system"));
    assert_eq!(a.system_login.as_str().len(), 64);
    let long = "b".repeat(58);
    let r = root_account(&long, phc());
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("system root login") && !m.contains("bbbb")),
        "{:?}",
        r.as_ref().err()
    );
}

/// DENY (the XO's ruling, a test for each): a derived login equal to a login the statement names is `Config`, naming
/// no byte. ALLOW: the v1 statement's one login (the tenant root's) never collides with its own `.system` name, so
/// `root_account` gives `acme-admin.system`.
#[test]
fn s42d_deny_a_derived_login_that_collides_with_a_statement_login() {
    let root = canonical_login("acme-admin").unwrap();
    let taken = canonical_login("acme-admin.system").unwrap();
    let r = system_login(&root, &[&root, &taken]);
    assert!(
        matches!(&r, Err(StartRefused::Config(m)) if m.contains("collides") && !m.contains("acme")),
        "{:?}",
        r.as_ref().err()
    );
    assert_eq!(
        system_login(&root, &[&root]).unwrap().as_str(),
        "acme-admin.system"
    );
    assert_eq!(account().system_login.as_str(), "acme-admin.system");
    assert_eq!(account().login.as_str(), "acme-admin");
}

/// The override's read (`SessionResolveDeps::system_root`): None before T1s, Some(root) after, through the real read
/// under the bootstrap scope. DENY: a record written for another statement's digest is None (fail closed).
#[test]
fn s42d_the_system_root_is_none_before_t1s_some_after_and_none_for_another_statement() {
    let store = Store::default();
    latch(&store, 0x0A);
    t1_only(&store, &mut Counter(0));
    let cache = SystemRootCache::default();
    assert_eq!(
        cache.get_or_read(Some(DIGEST), |d| read_now(&store, d)),
        None
    );
    let r = after(&store, &mut Counter(10)).unwrap().record();
    // another statement's digest reads the same record, which names DIGEST: no root, and nothing cached
    let other = SystemRootCache::default();
    assert_eq!(
        other.get_or_read(Some([0xD6; 32]), |d| read_now(&store, d)),
        None
    );
    assert_eq!(other.0.get(), None);
    // no verified statement: no root, nothing read
    assert_eq!(
        other.get_or_read(None, |_| panic!("no statement, no read")),
        None
    );
    assert_eq!(
        cache.get_or_read(Some(DIGEST), |d| read_now(&store, d)),
        Some(r.principal)
    );
}

/// DENY: a read error is None and is not cached (the next call reads again). ALLOW: once read, a positive answer is
/// cached (the record is insert-only), so a later store failure does not take the root away.
#[test]
fn s42d_a_read_error_is_none_and_not_cached_a_positive_answer_is() {
    let store = Store::default();
    latch(&store, 0x0A);
    let r = after(&store, &mut Counter(0)).unwrap().record();
    let cache = SystemRootCache::default();
    store.unreadable.store(true, Ordering::SeqCst);
    assert!(read_now(&store, DIGEST).is_err());
    assert_eq!(
        cache.get_or_read(Some(DIGEST), |d| read_now(&store, d)),
        None
    );
    assert_eq!(cache.0.get(), None, "a failed read is never cached");
    store.unreadable.store(false, Ordering::SeqCst);
    assert_eq!(
        cache.get_or_read(Some(DIGEST), |d| read_now(&store, d)),
        Some(r.principal)
    );
    store.unreadable.store(true, Ordering::SeqCst);
    assert_eq!(
        cache.get_or_read(Some(DIGEST), |_| panic!("a cached root is not read again")),
        Some(r.principal)
    );
}

fn cluster() -> ClusterId {
    ClusterId::from_bytes([0x0C; 16]).unwrap()
}

/// What CP-019 would hand the decision for `principal`: its system-home `0x04` as the store holds it, no binding.
fn facts_of(store: &Store, principal: PrincipalId) -> SystemAuthzFacts {
    let all = rows(store);
    let key = PrincipalKey {
        home: None,
        principal,
    }
    .encode(&root_scope())
    .unwrap();
    SystemAuthzFacts {
        principal: all.get(&key).map(|b| Versioned {
            record: PrincipalRecord::decode_body(b, 1).unwrap(),
            revision: 1,
        }),
        bindings: Vec::new(),
        snapshot_ts: 7,
        digest: [0; 32],
    }
}

fn srq(principal: PrincipalId, action: &str) -> SystemEvaluateRequest {
    SystemEvaluateRequest {
        request_id: [0x41; 16],
        principal,
        principal_state_generation: PrincipalStateGeneration::new(1).unwrap(),
        action: action.parse().unwrap(),
        cluster: cluster(),
    }
}

/// End to end over storage's own paths (the marker and the grant's write are CP-019's closing test, slice 1):
/// bootstrap (T1 + T1s) -> the derived login's `0x05` resolves to the system-home root -> the root, as the override
/// reads it, has the first-grant ground for another principal P (ALLOW) -> the same root is refused a System read and
/// the tenant limits update (DENY: its closed set is the first grant only, nv-stx7's ruling); with no record read (an
/// existing cluster) nobody has the ground.
#[test]
fn s42d_bootstrap_then_first_grant_allowed_and_the_root_refused_elsewhere() {
    let store = Store::default();
    latch(&store, 0x0A);
    after(&store, &mut Counter(0)).unwrap();
    let all = rows(&store);
    let entry = LoginNameEntry::decode_body(&all[&login_key("acme-admin.system")], 1).unwrap();
    assert!(
        entry.home_tenant_id.is_empty(),
        "the derived login's home is System"
    );
    let by_login =
        PrincipalId::from_bytes(<[u8; 16]>::try_from(entry.principal_id.as_slice()).unwrap())
            .unwrap();
    let root = SystemRootCache::default()
        .get_or_read(Some(DIGEST), |d| read_now(&store, d))
        .unwrap();
    assert_eq!(
        root, by_login,
        "the login resolves to the root the record names"
    );
    let facts = facts_of(&store, root);
    let p = PrincipalId::from_bytes([0x5C; 16]).unwrap();
    let grant = srq(root, ACTION_SYSTEM_ROLE_BINDINGS_CREATE);
    assert_eq!(
        crate::scc_metadata::system_role_binding::grant_grounds(
            &grant,
            &facts,
            None,
            Some(root),
            p,
            super_admin_role(),
            None
        ),
        Ok(SystemGrantGrounds::FirstGrant)
    );
    // no record names a root: nobody holds the first-grant ground (fail closed)
    assert_eq!(
        crate::scc_metadata::system_role_binding::grant_grounds(
            &grant,
            &facts,
            None,
            None,
            p,
            super_admin_role(),
            None
        ),
        Err(nv_stx_errors::auz::AUZ_DENIED)
    );
    for action in [
        ACTION_SYSTEM_INGRESS_GROUPS_READ,
        ACTION_TENANT_LIMITS_UPDATE,
    ] {
        let a = crate::scc_session::evaluate_system::decide_timed(
            &srq(root, action),
            &facts,
            None,
            Some(root),
        );
        assert!(
            !matches!(a, Ok(SystemAnswer::Allow { .. })),
            "{action}: the root holds only the first grant, {a:?}"
        );
    }
}
