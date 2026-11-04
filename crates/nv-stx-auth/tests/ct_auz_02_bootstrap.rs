//! CT-AUZ-02 unit part (SEAM-14 §3.19 "First node administrator", §10; SEAM-17 §3.10.3; WP-D0-05 S3d): the node
//! activation claim is consumed once, a second consume fails `AUZ_BOOTSTRAP_CLOSED` (rendered `not_found`), and no
//! default password exists. Every refusal is paired with the consume or login it must not break, on the same fixture;
//! the first administrator logs in through the real `LocalAccountAuthenticator` with real Argon2id at the floor policy.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Instant;

use nv_stx_auth::AuthError;
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, LocalAccountAuthenticator, LocalCredentialRecord,
    LocalCredentialStore, LoginChannel, LoginName, MECHANISM_LOCAL, PasswordPolicy, PhcString,
    Recorded, SecretBytes, StoreError,
};
use nv_stx_auth::node::bootstrap::{
    ActivationClaim, Bootstrap, BootstrapEvent, BootstrapStore, ClaimProof, ClaimState,
    CommitOutcome, ConsumePath, FirstAdmin,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, EnrollmentClaimId, NodeId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b[0] = 0x40;
    b
}

fn node() -> AuthorityScope {
    AuthorityScope::Node(NodeId::from_bytes(id16(9)).unwrap())
}

fn realm() -> RealmId {
    RealmId::from_bytes(id16(1)).unwrap()
}

fn claim_id(n: u8) -> EnrollmentClaimId {
    EnrollmentClaimId::from_bytes(id16(50 + n)).unwrap()
}

fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(100 + n)).unwrap()
}

fn credential(n: u8) -> CredentialId {
    CredentialId::from_bytes(id16(150 + n)).unwrap()
}

fn name(s: &str) -> LoginName {
    LoginName::new(s).unwrap()
}

/// The floor policy: the cheapest the contract allows, never below it.
fn policy() -> PasswordPolicy {
    PasswordPolicy::new(19_456, 2, 1).unwrap()
}

const PW: &[u8] = b"correct horse battery staple";

fn pw() -> SecretBytes {
    SecretBytes::new_password(PW).unwrap()
}

/// The test's in-memory `BootstrapStore` (the library ships none: a store that keeps nothing across a restart would
/// let a restarted node be claimed again, the reset the trait forbids). It keeps the contract's compare-and-set rules;
/// the `LoginTaken` outcome is driven by `Shared`'s hook, since with no administrator there is no login to collide with.
#[derive(Debug, Default)]
struct MemStore {
    claim: Option<ActivationClaim>,
    admins: Vec<FirstAdmin>,
}

impl MemStore {
    fn accounts(&self) -> &[FirstAdmin] {
        &self.admins
    }
}

impl BootstrapStore for MemStore {
    fn claim(&self) -> Result<Option<ActivationClaim>, StoreError> {
        Ok(self.claim.clone())
    }
    fn has_node_admin(&self) -> Result<bool, StoreError> {
        Ok(!self.admins.is_empty())
    }
    fn put_claim(
        &mut self,
        claim: ActivationClaim,
        expected_rev: Option<u64>,
    ) -> Result<bool, StoreError> {
        if self.claim.as_ref().map(|c| c.rev) != expected_rev {
            return Ok(false);
        }
        self.claim = Some(claim);
        Ok(true)
    }
    fn commit_consume(
        &mut self,
        consumed: ActivationClaim,
        expected_rev: u64,
        admin: FirstAdmin,
    ) -> Result<CommitOutcome, StoreError> {
        let open_at_rev = self.claim.as_ref().is_some_and(|c| {
            c.rev == expected_rev && c.state == ClaimState::Open && c.claim_id == consumed.claim_id
        });
        if !open_at_rev {
            return Ok(CommitOutcome::ClaimMoved);
        }
        if !self.admins.is_empty() {
            return Ok(CommitOutcome::AdminExists);
        }
        self.claim = Some(consumed);
        self.admins.push(admin);
        Ok(CommitOutcome::Committed)
    }
}

/// A [`MemStore`] shared with the test, with failure switches per method and hooks that make another writer act
/// between a consume's checks and its write.
#[derive(Clone, Default)]
struct Shared {
    inner: Arc<Mutex<MemStore>>,
    fail_claim: Arc<AtomicBool>,
    fail_admin: Arc<AtomicBool>,
    fail_put: Arc<AtomicBool>,
    fail_commit: Arc<AtomicBool>,
    /// While set, a failing switch answers `StoreError::OutcomeUnknown` (a write or fdatasync that failed after the
    /// batch may have reached the file) instead of `Unavailable` (nothing written).
    outcome_unknown: Arc<AtomicBool>,
    /// The realm has an administrator the claim did not create (one the store reports, e.g. a restored account).
    admin_exists: Arc<AtomicBool>,
    /// Once: another writer renews the claim just before the next commit.
    renew_before_commit: Arc<AtomicBool>,
    /// Once: the next commit answers `AdminExists` / `LoginTaken`.
    commit_admin_exists: Arc<AtomicBool>,
    commit_login_taken: Arc<AtomicBool>,
}

impl Shared {
    fn claim(&self) -> Option<ActivationClaim> {
        self.inner.lock().unwrap().claim().unwrap()
    }
    fn accounts(&self) -> Vec<FirstAdmin> {
        self.inner.lock().unwrap().accounts().to_vec()
    }
    /// Replaces the stored claim outright, as a restored or long-lived journal might hold it.
    fn seed(&self, claim: ActivationClaim) {
        self.inner.lock().unwrap().claim = Some(claim);
    }
}

impl Shared {
    fn down(&self, flag: &AtomicBool) -> Result<(), StoreError> {
        if !flag.load(Ordering::SeqCst) {
            Ok(())
        } else if self.outcome_unknown.load(Ordering::SeqCst) {
            Err(StoreError::OutcomeUnknown)
        } else {
            Err(StoreError::Unavailable)
        }
    }
}

impl BootstrapStore for Shared {
    fn claim(&self) -> Result<Option<ActivationClaim>, StoreError> {
        self.down(&self.fail_claim)?;
        self.inner.lock().unwrap().claim()
    }
    fn has_node_admin(&self) -> Result<bool, StoreError> {
        self.down(&self.fail_admin)?;
        Ok(self.admin_exists.load(Ordering::SeqCst)
            || self.inner.lock().unwrap().has_node_admin()?)
    }
    fn put_claim(
        &mut self,
        claim: ActivationClaim,
        expected_rev: Option<u64>,
    ) -> Result<bool, StoreError> {
        self.down(&self.fail_put)?;
        self.inner.lock().unwrap().put_claim(claim, expected_rev)
    }
    fn commit_consume(
        &mut self,
        consumed: ActivationClaim,
        expected_rev: u64,
        admin: FirstAdmin,
    ) -> Result<CommitOutcome, StoreError> {
        self.down(&self.fail_commit)?;
        if self.commit_admin_exists.swap(false, Ordering::SeqCst) {
            return Ok(CommitOutcome::AdminExists);
        }
        if self.commit_login_taken.swap(false, Ordering::SeqCst) {
            return Ok(CommitOutcome::LoginTaken);
        }
        let mut inner = self.inner.lock().unwrap();
        if self.renew_before_commit.swap(false, Ordering::SeqCst) {
            // the other writer's renew: a new secret and the next revision
            let c = inner.claim()?.unwrap();
            let moved = ActivationClaim {
                secret_hash: nv_stx_auth::token::TokenHash::of("another writer's secret"),
                secret_generation: c.secret_generation + 1,
                rev: c.rev + 1,
                ..c.clone()
            };
            assert!(inner.put_claim(moved, Some(c.rev))?);
        }
        inner.commit_consume(consumed, expected_rev, admin)
    }
}

/// The node realm's accounts as a `LocalCredentialStore`, so the first administrator logs in through the real path.
struct Accounts(Shared);

impl LocalCredentialStore for Accounts {
    fn store_scope(&self) -> AuthorityScope {
        node()
    }
    fn lookup(
        &self,
        r: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        Ok(self
            .0
            .accounts()
            .into_iter()
            .find(|a| &a.login == login && a.record.realm == r)
            .map(|a| a.record))
    }
    fn record_verified(
        &self,
        _: CredentialId,
        _: CredentialGeneration,
        _: Option<PhcString>,
    ) -> Result<Recorded, StoreError> {
        Ok(Recorded::Current)
    }
}

/// A login of `login` with `secret` through `LocalAccountAuthenticator::login`, on the local socket.
fn login(st: &Shared, login: &str, secret: &[u8]) -> Result<PrincipalId, AuthError> {
    let a = LocalAccountAuthenticator::new(Accounts(st.clone()), policy()).unwrap();
    let lim = AttemptLimiter::new().unwrap();
    let key = AccountKey {
        authority: node(),
        realm: realm(),
        mechanism: MECHANISM_LOCAL,
        login,
    };
    let att = Attempt::account(key, b"uid-0", LoginChannel::LocalSocket).unwrap();
    a.login(
        &lim,
        &att,
        realm(),
        &name(login),
        &SecretBytes::submitted(secret),
        &Instant::now,
    )
    .result
    .map(|v| v.principal_id)
}

fn fresh() -> (Shared, Bootstrap<Shared>) {
    let st = Shared::default();
    let b = Bootstrap::new(st.clone(), realm());
    (st, b)
}

fn consume(
    b: &Bootstrap<Shared>,
    proof: ClaimProof<'_>,
    who: u8,
    password: &SecretBytes,
) -> Result<(FirstAdmin, BootstrapEvent), AuthError> {
    b.consume(
        claim_id(1),
        proof,
        &name(&format!("admin{who}")),
        password,
        principal(who),
        credential(who),
        &policy(),
    )
}

#[test]
fn ct_auz_02_the_local_path_consumes_once_and_the_admin_logs_in() {
    let (st, b) = fresh();
    let secret = b.create(claim_id(1)).unwrap();
    // PRESERVE: node-root consumes the open claim and the first administrator exists
    let (first, ev) = consume(&b, ClaimProof::LocalRoot, 1, &pw()).unwrap();
    assert_eq!(
        ev,
        BootstrapEvent::ClaimConsumed {
            claim_id: claim_id(1),
            principal_id: principal(1),
            path: ConsumePath::Local
        }
    );
    assert_eq!(first.login, name("admin1"));
    assert_eq!(first.record.realm, realm());
    assert!(!first.record.must_change);
    assert_eq!(
        st.claim().unwrap().state,
        ClaimState::Consumed { by: principal(1) }
    );
    // PRESERVE: the administrator logs in with the chosen password through the real authenticator
    assert_eq!(login(&st, "admin1", PW), Ok(principal(1)));
    assert_eq!(
        login(&st, "admin1", b"not the chosen password"),
        Err(AuthError::LoginFailed)
    );
    // DENY (CT-AUZ-02): a second consume, on either path, with the right secret or none, is AUZ_BOOTSTRAP_CLOSED
    let before = st.claim();
    for proof in [ClaimProof::LocalRoot, ClaimProof::Secret(secret.text())] {
        let e = consume(&b, proof, 2, &pw()).unwrap_err();
        assert_eq!(e, AuthError::BootstrapClosed, "{proof:?}");
        assert_eq!(e.code(), Some("AUZ_BOOTSTRAP_CLOSED"));
    }
    assert_eq!(st.claim(), before, "a refused consume changed the claim");
    assert_eq!(st.accounts().len(), 1);
    assert_eq!(login(&st, "admin2", PW), Err(AuthError::LoginFailed));
}

#[test]
fn ct_auz_02_the_remote_path_needs_the_exact_secret_and_consumes_once() {
    let (st, b) = fresh();
    let secret = b.create(claim_id(1)).unwrap();
    let text = secret.text().to_owned();
    // DENY: a wrong, malformed or prefixed secret, and another claim ID: one answer, nothing written
    let mut wrong = text.clone();
    wrong.replace_range(0..1, if text.starts_with('A') { "B" } else { "A" });
    let mut unused_bits = text[..42].to_owned();
    unused_bits.push('R'); // 'R' sets the last character's unused bits: never canonical
    for bad in [
        wrong.as_str(),
        &text[..42],
        &format!("{text}A"),
        &format!("{}=", &text[..42]),
        &format!("nvx1a_{text}"),
        unused_bits.as_str(),
        "",
    ] {
        assert_eq!(
            consume(&b, ClaimProof::Secret(bad), 1, &pw()).unwrap_err(),
            AuthError::BootstrapClosed,
            "{bad:?}"
        );
    }
    let other = b.consume(
        claim_id(2),
        ClaimProof::Secret(&text),
        &name("admin1"),
        &pw(),
        principal(1),
        credential(1),
        &policy(),
    );
    assert_eq!(other.unwrap_err(), AuthError::BootstrapClosed);
    assert_eq!(st.claim().unwrap().state, ClaimState::Open);
    assert_eq!(st.claim().unwrap().rev, 1);
    assert!(st.accounts().is_empty());
    // PRESERVE: the exact secret consumes
    let (_, ev) = consume(&b, ClaimProof::Secret(&text), 1, &pw()).unwrap();
    assert!(matches!(
        ev,
        BootstrapEvent::ClaimConsumed {
            path: ConsumePath::Remote,
            ..
        }
    ));
    assert_eq!(login(&st, "admin1", PW), Ok(principal(1)));
    // DENY: the same secret again
    assert_eq!(
        consume(&b, ClaimProof::Secret(&text), 2, &pw()).unwrap_err(),
        AuthError::BootstrapClosed
    );
    assert_eq!(st.accounts().len(), 1);
}

#[test]
fn ct_auz_02_an_existing_administrator_closes_an_open_claim() {
    let (st, b) = fresh();
    let secret = b.create(claim_id(1)).unwrap();
    st.admin_exists.store(true, Ordering::SeqCst);
    // DENY: §3.19 "only while the node realm has no node.admin"
    for proof in [ClaimProof::LocalRoot, ClaimProof::Secret(secret.text())] {
        assert_eq!(
            consume(&b, proof, 1, &pw()).unwrap_err(),
            AuthError::BootstrapClosed
        );
    }
    assert_eq!(st.claim().unwrap().state, ClaimState::Open);
    // DENY: an administrator that appears between the checks and the write (the store's own answer)
    st.admin_exists.store(false, Ordering::SeqCst);
    st.commit_admin_exists.store(true, Ordering::SeqCst);
    assert_eq!(
        consume(&b, ClaimProof::LocalRoot, 1, &pw()).unwrap_err(),
        AuthError::BootstrapClosed
    );
    assert!(
        !st.commit_admin_exists.load(Ordering::SeqCst),
        "NO DATA: the hook never fired"
    );
    // a store reporting the login taken is a caller error, not a closed bootstrap
    st.commit_login_taken.store(true, Ordering::SeqCst);
    assert_eq!(
        consume(&b, ClaimProof::LocalRoot, 1, &pw()).unwrap_err(),
        AuthError::InvalidInput
    );
    // PRESERVE: with neither, the same claim consumes
    assert!(consume(&b, ClaimProof::Secret(secret.text()), 1, &pw()).is_ok());
}

#[test]
fn ct_auz_02_renew_replaces_the_secret_and_never_reopens() {
    let (st, b) = fresh();
    // no claim: nothing to renew
    assert_eq!(
        b.renew(ClaimProof::LocalRoot).unwrap_err(),
        AuthError::BootstrapClosed
    );
    let old = b.create(claim_id(1)).unwrap();
    // DENY: renew is node-root's; a secret holder cannot renew
    assert_eq!(
        b.renew(ClaimProof::Secret(old.text())).unwrap_err(),
        AuthError::InvalidInput
    );
    let (new, ev) = b.renew(ClaimProof::LocalRoot).unwrap();
    assert_eq!(
        ev,
        BootstrapEvent::ClaimRenewed {
            claim_id: claim_id(1),
            secret_generation: 2
        }
    );
    assert_ne!(new.text(), old.text());
    // DENY: the old secret no longer consumes
    assert_eq!(
        consume(&b, ClaimProof::Secret(old.text()), 1, &pw()).unwrap_err(),
        AuthError::BootstrapClosed
    );
    // PRESERVE: the new one does
    consume(&b, ClaimProof::Secret(new.text()), 1, &pw()).unwrap();
    // DENY: a consumed claim is never renewed (never reset), and stays consumed
    assert_eq!(
        b.renew(ClaimProof::LocalRoot).unwrap_err(),
        AuthError::BootstrapClosed
    );
    assert_eq!(
        st.claim().unwrap().state,
        ClaimState::Consumed { by: principal(1) }
    );
}

#[test]
fn ct_auz_02_create_happens_once_and_lost_state_never_resets() {
    // PRESERVE: a fresh store (no claim, no administrator) creates
    let (st, b) = fresh();
    let s = b.create(claim_id(1)).unwrap();
    assert_eq!(s.claim_id(), claim_id(1));
    assert_eq!(st.claim().unwrap().secret_generation, 1);
    // DENY: a second claim over an open one
    assert_eq!(b.create(claim_id(2)).unwrap_err(), AuthError::InvalidInput);
    // DENY: a claim after the consume (never a reset)
    consume(&b, ClaimProof::LocalRoot, 1, &pw()).unwrap();
    assert_eq!(b.create(claim_id(2)).unwrap_err(), AuthError::InvalidInput);
    assert_eq!(st.claim().unwrap().claim_id, claim_id(1));
    // DENY: an administrator but no claim record (lost state): no claim is created
    let (st2, b2) = fresh();
    st2.admin_exists.store(true, Ordering::SeqCst);
    assert_eq!(b2.create(claim_id(1)).unwrap_err(), AuthError::InvalidInput);
    assert!(st2.claim().is_none());
    // PRESERVE, same store: without that administrator it creates, so the administrator check alone refused it
    st2.admin_exists.store(false, Ordering::SeqCst);
    b2.create(claim_id(1)).unwrap();
    assert_eq!(st2.claim().unwrap().state, ClaimState::Open);
    // DENY: an unreadable claim record is a dependency failure, never "no claim"
    let (st3, b3) = fresh();
    st3.fail_claim.store(true, Ordering::SeqCst);
    assert_eq!(
        b3.create(claim_id(1)).unwrap_err(),
        AuthError::DependencyUnavailable
    );
    st3.fail_claim.store(false, Ordering::SeqCst);
    assert!(st3.claim().is_none());
    // PRESERVE, same store: once the claim record reads again, it creates
    b3.create(claim_id(1)).unwrap();
    assert_eq!(st3.claim().unwrap().state, ClaimState::Open);
}

#[test]
fn ct_auz_02_consume_enforces_the_new_password_rule_itself() {
    // DENY: SecretBytes::submitted carries no length rule; consume checks it before reading anything
    let (st, b) = fresh();
    b.create(claim_id(1)).unwrap();
    for bad in [
        Vec::new(),
        vec![b'x'; 14],
        vec![b'x'; 257],
        [&[0xff_u8, 0xfe][..], &[b'x'; 20][..]].concat(),
    ] {
        assert_eq!(
            consume(&b, ClaimProof::LocalRoot, 1, &SecretBytes::submitted(&bad)).unwrap_err(),
            AuthError::InvalidInput,
            "{} bytes",
            bad.len()
        );
    }
    assert_eq!(st.claim().unwrap().state, ClaimState::Open);
    assert_eq!(st.claim().unwrap().rev, 1);
    assert!(st.accounts().is_empty());
    // PRESERVE: the bounds themselves (15 and 256 bytes) consume, each in a fresh store, and log in
    for len in [15, 256] {
        let (st, b) = fresh();
        b.create(claim_id(1)).unwrap();
        let p = vec![b'y'; len];
        consume(&b, ClaimProof::LocalRoot, 1, &SecretBytes::submitted(&p)).unwrap();
        assert_eq!(login(&st, "admin1", &p), Ok(principal(1)), "{len}");
    }
}

#[test]
fn ct_auz_02_a_failing_store_refuses_and_writes_nothing() {
    // DENY: create with a failing administrator check or claim write is a dependency failure and creates nothing
    let (st0, b0) = fresh();
    for flag in [&st0.fail_admin, &st0.fail_put] {
        flag.store(true, Ordering::SeqCst);
        assert_eq!(
            b0.create(claim_id(1)).unwrap_err(),
            AuthError::DependencyUnavailable
        );
        flag.store(false, Ordering::SeqCst);
        assert!(st0.claim().is_none());
    }
    // PRESERVE: once the store is back, the same store creates the claim
    b0.create(claim_id(1)).unwrap();
    assert_eq!(st0.claim().unwrap().state, ClaimState::Open);
    let (st, b) = fresh();
    let secret = b.create(claim_id(1)).unwrap();
    for flag in [&st.fail_claim, &st.fail_admin, &st.fail_commit] {
        flag.store(true, Ordering::SeqCst);
        // DENY: a dependency failure, never AUZ_BOOTSTRAP_CLOSED and never a consume
        assert_eq!(
            consume(&b, ClaimProof::Secret(secret.text()), 1, &pw()).unwrap_err(),
            AuthError::DependencyUnavailable
        );
        flag.store(false, Ordering::SeqCst);
        assert_eq!(st.claim().unwrap().state, ClaimState::Open);
        assert!(st.accounts().is_empty());
    }
    // DENY: renew with an unreadable claim or a failing claim write renews nothing
    for flag in [&st.fail_claim, &st.fail_put] {
        flag.store(true, Ordering::SeqCst);
        assert_eq!(
            b.renew(ClaimProof::LocalRoot).unwrap_err(),
            AuthError::DependencyUnavailable
        );
        flag.store(false, Ordering::SeqCst);
        assert_eq!(st.claim().unwrap().secret_generation, 1);
    }
    // PRESERVE: once the store is back the same secret consumes
    consume(&b, ClaimProof::Secret(secret.text()), 1, &pw()).unwrap();
}

/// SEAM-20 INV-ERR-13 (nv-stx ruling, 4 November 2026; SEAM-14 §6, 0.15): a store write whose outcome is unknown is
/// answered `AuthError::OutcomeUnknown` on each writing path (create's `put_claim`, renew's `put_claim`, consume's
/// `commit_consume`), never `AUZ_DEPENDENCY_UNAVAILABLE`; the same failure as `Unavailable` (nothing written) still is
/// `AUZ_DEPENDENCY_UNAVAILABLE`. Both halves run on the same fixture, and the store then serves again.
#[test]
fn ct_auz_02_an_unknown_write_outcome_is_never_a_dependency_failure() {
    for (unknown, want) in [
        (true, AuthError::OutcomeUnknown),
        (false, AuthError::DependencyUnavailable),
    ] {
        let (st, b) = fresh();
        st.outcome_unknown.store(unknown, Ordering::SeqCst);
        // SEAM-20 INV-ERR-13: create (put_claim)
        st.fail_put.store(true, Ordering::SeqCst);
        let e = b.create(claim_id(1)).unwrap_err();
        assert_eq!(e, want, "create, outcome_unknown={unknown}");
        assert_eq!(
            e.code().is_none(),
            unknown,
            "{e}: only OutcomeUnknown has no AUZ code here"
        );
        st.fail_put.store(false, Ordering::SeqCst);
        assert!(st.claim().is_none(), "the double wrote nothing");
        let secret = b.create(claim_id(1)).unwrap();
        // SEAM-20 INV-ERR-13: renew (put_claim)
        st.fail_put.store(true, Ordering::SeqCst);
        assert_eq!(
            b.renew(ClaimProof::LocalRoot).unwrap_err(),
            want,
            "renew, outcome_unknown={unknown}"
        );
        st.fail_put.store(false, Ordering::SeqCst);
        assert_eq!(st.claim().unwrap().secret_generation, 1);
        // SEAM-20 INV-ERR-13: consume (commit_consume)
        st.fail_commit.store(true, Ordering::SeqCst);
        for proof in [ClaimProof::LocalRoot, ClaimProof::Secret(secret.text())] {
            assert_eq!(
                consume(&b, proof, 1, &pw()).unwrap_err(),
                want,
                "consume {proof:?}, outcome_unknown={unknown}"
            );
        }
        st.fail_commit.store(false, Ordering::SeqCst);
        assert_eq!(st.claim().unwrap().state, ClaimState::Open);
        assert!(st.accounts().is_empty());
        // PRESERVE: the store back, the same claim consumes and the administrator logs in
        consume(&b, ClaimProof::Secret(secret.text()), 1, &pw()).unwrap();
        assert_eq!(login(&st, "admin1", PW), Ok(principal(1)));
    }
}

#[test]
fn ct_auz_02_concurrent_consumes_create_exactly_one_administrator() {
    let st = Shared::default();
    let b = Arc::new(Bootstrap::new(st.clone(), realm()));
    let secret = b.create(claim_id(1)).unwrap().text().to_owned();
    let n = 8;
    let gate = Arc::new(Barrier::new(n));
    let handles: Vec<_> = (0..n)
        .map(|i| {
            let (b, gate, secret) = (b.clone(), gate.clone(), secret.clone());
            std::thread::spawn(move || {
                gate.wait();
                let who = u8::try_from(i).unwrap() + 1;
                if i % 2 == 0 {
                    consume(&b, ClaimProof::LocalRoot, who, &pw())
                } else {
                    consume(&b, ClaimProof::Secret(&secret), who, &pw())
                }
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{results:?}"
    );
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|e| *e == AuthError::BootstrapClosed),
        "{results:?}"
    );
    assert_eq!(st.accounts().len(), 1);
    let ClaimState::Consumed { by } = st.claim().unwrap().state else {
        panic!("the claim is not consumed");
    };
    assert_eq!(st.accounts()[0].record.principal_id, by);
}

#[test]
fn ct_auz_02_a_renew_between_check_and_write_is_never_overwritten() {
    // DENY: the remote path proved a secret a renew then replaced: closed, and the renewed claim stays open
    let (st, b) = fresh();
    let secret = b.create(claim_id(1)).unwrap();
    st.renew_before_commit.store(true, Ordering::SeqCst);
    assert_eq!(
        consume(&b, ClaimProof::Secret(secret.text()), 1, &pw()).unwrap_err(),
        AuthError::BootstrapClosed
    );
    assert!(
        !st.renew_before_commit.load(Ordering::SeqCst),
        "NO DATA: the hook never fired"
    );
    let c = st.claim().unwrap();
    assert_eq!(
        (c.state, c.secret_generation, c.rev),
        (ClaimState::Open, 2, 2)
    );
    assert!(st.accounts().is_empty());
    // PRESERVE: the local path, which proves no secret, consumes on the renewed revision
    let (st, b) = fresh();
    b.create(claim_id(1)).unwrap();
    st.renew_before_commit.store(true, Ordering::SeqCst);
    consume(&b, ClaimProof::LocalRoot, 1, &pw()).unwrap();
    assert!(
        !st.renew_before_commit.load(Ordering::SeqCst),
        "NO DATA: the hook never fired"
    );
    assert_eq!(
        st.claim().unwrap().state,
        ClaimState::Consumed { by: principal(1) }
    );
}

/// A claim at its last revision or secret generation is never written again (S3d R1, nv-stx7's review): the next
/// value is checked, never saturated, because a saturated revision would let a compare-and-set succeed without
/// advancing, so a concurrent writer could not see the change. DENY: at `rev = u64::MAX`, renew and consume (both
/// proofs) answer `DEPENDENCY_UNAVAILABLE`, with the claim unchanged and no account; at `secret_generation = u64::MAX`,
/// renew does too. PRESERVE, on the same store: one below the limit, renew and consume succeed and advance to it, and
/// the administrator then logs in.
#[test]
fn ct_auz_02_a_claim_at_the_last_revision_is_never_overwritten() {
    // the revision
    let (st, b) = fresh();
    b.create(claim_id(1)).unwrap();
    st.seed(ActivationClaim {
        rev: u64::MAX - 1,
        ..st.claim().unwrap()
    });
    let (s, _) = b.renew(ClaimProof::LocalRoot).unwrap();
    let at_max = st.claim().unwrap();
    assert_eq!(
        at_max.rev,
        u64::MAX,
        "PRESERVE: renew advances to the last revision"
    );
    assert_eq!(
        b.renew(ClaimProof::LocalRoot).unwrap_err(),
        AuthError::DependencyUnavailable
    );
    for proof in [ClaimProof::LocalRoot, ClaimProof::Secret(s.text())] {
        assert_eq!(
            consume(&b, proof, 1, &pw()).unwrap_err(),
            AuthError::DependencyUnavailable,
            "{proof:?}"
        );
    }
    assert!(st.claim().unwrap() == at_max, "nothing was written");
    assert!(st.accounts().is_empty());
    // PRESERVE: one below the limit, the same secret consumes and the administrator logs in
    st.seed(ActivationClaim {
        rev: u64::MAX - 1,
        ..at_max
    });
    consume(&b, ClaimProof::Secret(s.text()), 1, &pw()).unwrap();
    let done = st.claim().unwrap();
    assert_eq!(done.rev, u64::MAX);
    assert_eq!(done.state, ClaimState::Consumed { by: principal(1) });
    assert_eq!(login(&st, "admin1", PW), Ok(principal(1)));
    // the secret generation
    let (st, b) = fresh();
    b.create(claim_id(1)).unwrap();
    st.seed(ActivationClaim {
        secret_generation: u64::MAX - 1,
        ..st.claim().unwrap()
    });
    b.renew(ClaimProof::LocalRoot).unwrap();
    let at_max = st.claim().unwrap();
    assert_eq!(
        at_max.secret_generation,
        u64::MAX,
        "PRESERVE: renew advances to the last secret generation"
    );
    assert_eq!(
        b.renew(ClaimProof::LocalRoot).unwrap_err(),
        AuthError::DependencyUnavailable
    );
    assert!(st.claim().unwrap() == at_max, "nothing was written");
}

#[test]
fn ct_auz_02_no_default_password_exists() {
    // DENY: before any consume the node realm has no account, so no name and password logs in
    let (st, b) = fresh();
    b.create(claim_id(1)).unwrap();
    assert!(st.accounts().is_empty());
    for user in ["admin", "root", "nvstx", "node-admin", "administrator"] {
        for p in [
            &b""[..],
            b"admin",
            b"password",
            b"nvstx",
            b"changeme",
            b"correct horse battery staple",
        ] {
            assert_eq!(login(&st, user, p), Err(AuthError::LoginFailed), "{user}");
        }
    }
    // PRESERVE: after the consume only the operator's own choice logs in
    consume(&b, ClaimProof::LocalRoot, 1, &pw()).unwrap();
    assert_eq!(login(&st, "admin1", PW), Ok(principal(1)));
    assert_eq!(login(&st, "admin", PW), Err(AuthError::LoginFailed));
}

/// Renderings of the first 8 bytes of `bytes` that a careless Debug could print: contiguous hex, a hex byte list and
/// a decimal byte list, the lists open-ended so a longer printed list still contains them.
fn renderings(bytes: &[u8]) -> Vec<String> {
    let p = &bytes[..8];
    vec![
        p.iter().map(|b| format!("{b:02x}")).collect(),
        format!("{p:02x?}").trim_end_matches(']').to_owned(),
        format!("{p:?}").trim_end_matches(']').to_owned(),
    ]
}

#[test]
fn ct_auz_02_nothing_prints_a_claim_secret_or_its_hash() {
    let (st, b) = fresh();
    let secret = b.create(claim_id(1)).unwrap();
    let text = secret.text().to_owned();
    let hash = secret.hash();
    let proof = ClaimProof::Secret(&text);
    let (first, ev) = consume(&b, proof, 1, &pw()).unwrap();
    let verifier = format!("{:?}", first.record.verifier);
    let shown = [
        format!("{secret:?}"),
        format!("{:?}", st.claim().unwrap()),
        format!("{b:?}"),
        format!("{ev:?}"),
        format!("{proof:?}"),
        format!("{first:?}"),
        format!("{:?}", st.inner.lock().unwrap()),
    ];
    for s in &shown {
        assert!(!s.contains(&text), "secret text in {s}");
        assert!(!s.contains(&text[..12]), "secret prefix in {s}");
        for r in renderings(hash.as_bytes()) {
            assert!(!s.contains(&r), "hash prefix {r} in {s}");
        }
    }
    // the verifier's Debug shows its parameters only: never the salt and hash fields of the PHC string
    assert!(verifier.contains("argon2id"), "{verifier}");
    let phc: Vec<&str> = first.record.verifier.as_str().split('$').collect();
    assert_eq!(phc.len(), 6, "NO DATA: not a PHC string");
    for field in &phc[4..] {
        for s in &shown {
            assert!(!s.contains(field), "a PHC salt or hash field in {s}");
        }
    }
}
