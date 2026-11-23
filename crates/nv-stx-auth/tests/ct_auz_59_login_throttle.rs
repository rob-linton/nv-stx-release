//! CT-AUZ-59 unit part (SEAM-14 §3.5.1, the login-attempt throttle; WP-D0-05 S3b), on a simulated monotonic clock.
//! Every refusal is paired with the login it must not break, on the same fixture. The numbers are typed from §3.5.1
//! (5, 20, 2^(n − 5), 900 s, 3,600 s), not read from the crate; one test reads them from the document itself.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use nv_stx_auth::AuthError;
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, CredentialState, HASH_PERMITS, HashPermitPool, KeyClass,
    LocalAccountAuthenticator, LocalCredentialRecord, LocalCredentialStore, LoginChannel,
    LoginName, MECHANISM_LOCAL, PasswordPolicy, PhcString, Recorded, SecretBytes, StoreError,
    limiter,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

const SEAM14: &str = include_str!("../../../PLANS/architecture/seams/SEAM-14-authn-authz.md");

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

/// The principal of the store's record `n` (alice 1, bob 2).
fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(100 + n)).unwrap()
}

fn name(s: &str) -> LoginName {
    LoginName::new(s).unwrap()
}

/// A store holding `alice` and `bob` (password `PW`), counting lookups. Logins named `hold*` block in `lookup` until
/// `gate` releases them, and every lookup records its login name in `order`. While `hold` is set, a lookup of
/// `alice` waits (holding its hash permit) until it is cleared.
struct Store {
    records: Vec<(LoginName, LocalCredentialRecord)>,
    lookups: AtomicU64,
    order: Mutex<Vec<String>>,
    gate: Mutex<Option<mpsc::Receiver<()>>>,
    hold: (Mutex<bool>, Condvar),
}

impl LocalCredentialStore for Store {
    fn store_scope(&self) -> AuthorityScope {
        node()
    }
    fn lookup(
        &self,
        _realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.order.lock().unwrap().push(login.as_str().to_owned());
        if login.as_str().starts_with("hold") {
            // a holder keeps its hash permit until the test sends one release; the second holder waits on the gate's
            // lock, still inside lookup, so both permits stay taken
            let gate = self.gate.lock().unwrap();
            if let Some(rx) = gate.as_ref() {
                rx.recv_timeout(Duration::from_secs(20))
                    .expect("harness: hold gate never opened (NO DATA)");
            }
        }
        if login.as_str() == "alice" {
            let (held, cv) = &self.hold;
            let g = held.lock().unwrap();
            let (_g, t) = cv
                .wait_timeout_while(g, Duration::from_secs(20), |h| *h)
                .unwrap();
            assert!(
                !t.timed_out(),
                "harness: the alice hold never cleared (NO DATA)"
            );
        }
        Ok(self
            .records
            .iter()
            .find(|(l, _)| l == login)
            .map(|(_, r)| r.clone()))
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

const PW: &[u8] = b"correct horse battery staple";

/// An authenticator with a hash-permit pool of its own: the order and throttle tests below hold both permits, and the
/// process pool is shared by every test running at once in this binary.
fn auth() -> LocalAccountAuthenticator<Store> {
    auth_in(Arc::new(HashPermitPool::new()))
}

fn auth_in(pool: Arc<HashPermitPool>) -> LocalAccountAuthenticator<Store> {
    // the floor policy: the cheapest the contract allows, never below it
    let pol = PasswordPolicy::new(19_456, 2, 1).unwrap();
    let v = pol.hash(&SecretBytes::new_password(PW).unwrap()).unwrap();
    let rec = |n: u8| LocalCredentialRecord {
        credential_id: CredentialId::from_bytes(id16(n)).unwrap(),
        principal_id: PrincipalId::from_bytes(id16(100 + n)).unwrap(),
        realm: realm(),
        verifier: v.clone(),
        generation: CredentialGeneration::new(1).unwrap(),
        must_change: false,
        state: CredentialState::Active,
    };
    let store = Store {
        records: vec![(name("alice"), rec(1)), (name("bob"), rec(2))],
        lookups: AtomicU64::new(0),
        order: Mutex::new(Vec::new()),
        gate: Mutex::new(None),
        hold: (Mutex::new(false), Condvar::new()),
    };
    LocalAccountAuthenticator::with_hash_pool(store, pol, pool).unwrap()
}

fn key(login: &str) -> AccountKey<'_> {
    AccountKey {
        authority: node(),
        realm: realm(),
        mechanism: MECHANISM_LOCAL,
        login,
    }
}

fn remote<'a>(login: &'a str, src: &'a [u8]) -> Attempt<'a> {
    Attempt::account(key(login), src, LoginChannel::Remote).unwrap()
}

fn local<'a>(login: &'a str, uid: &'a [u8]) -> Attempt<'a> {
    Attempt::account(key(login), uid, LoginChannel::LocalSocket).unwrap()
}

/// A simulated monotonic clock.
struct Clock(Mutex<Instant>);

impl Clock {
    fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }
    fn advance(&self, s: u64) {
        *self.0.lock().unwrap() += Duration::from_secs(s);
    }
}

fn wrong() -> SecretBytes {
    SecretBytes::submitted(b"not the password at all")
}

fn right() -> SecretBytes {
    SecretBytes::submitted(PW)
}

#[test]
fn ct_auz_59_after_5_failures_the_pair_backs_off_with_no_hash_and_doubles_to_900() {
    let a = auth();
    let lim = AttemptLimiter::new().unwrap();
    let c = Clock::new();
    let now = || c.now();
    let att = remote("alice", b"src-S");
    // 5 failures go through to the verifier
    for i in 1..=5 {
        let o = a.login(&lim, &att, realm(), &name("alice"), &wrong(), &now);
        assert_eq!(o.result, Err(AuthError::LoginFailed), "failure {i}");
    }
    // DENY: the next attempt is refused with Retry-After 1 before any lookup or hash (even the right password)
    let (lookups, computed) = (
        a.store().lookups.load(Ordering::SeqCst),
        a.hash_stats().computed,
    );
    let o = a.login(&lim, &att, realm(), &name("alice"), &right(), &now);
    assert_eq!(o.result, Err(AuthError::RateLimited { retry_after_s: 1 }));
    assert_eq!(
        a.store().lookups.load(Ordering::SeqCst),
        lookups,
        "no lookup"
    );
    assert_eq!(a.hash_stats().computed, computed, "no hash, no permit");
    // the backoff doubles per further failure and caps at 900 s; refused attempts neither count nor extend it
    let mut want = 1u64;
    for _ in 0..14 {
        for _ in 0..3 {
            assert_eq!(
                lim.check(&att, c.now()).unwrap_err().retry_after_s,
                u32::try_from(want).unwrap()
            );
        }
        c.advance(want);
        assert!(
            lim.check(&att, c.now()).is_ok(),
            "the backoff ends by itself"
        );
        let _ = lim.record_failure(&att, c.now());
        want = (want * 2).min(900);
    }
    assert_eq!(lim.check(&att, c.now()).unwrap_err().retry_after_s, 900);
}

#[test]
fn ct_auz_59_20_remote_failures_over_distinct_sources_back_off_the_account() {
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let srcs: Vec<[u8; 2]> = (0..25u8).map(|i| [b's', i]).collect();
    for s in &srcs[..19] {
        let _ = lim.record_failure(&remote("alice", s), t);
    }
    // PRESERVE: after 19, a 20th source is still served
    assert!(lim.check(&remote("alice", &srcs[19]), t).is_ok());
    let ev = lim.record_failure(&remote("alice", &srcs[19]), t);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].class, KeyClass::Account);
    assert_eq!((ev[0].failures, ev[0].backoff_s), (20, 1));
    // DENY: a 21st source is refused (the per-account window)
    assert_eq!(
        lim.check(&remote("alice", &srcs[20]), t),
        Err(limiter::Throttled { retry_after_s: 1 })
    );
    // PRESERVE: bob from the same source, and alice over the local socket, are not affected
    assert!(lim.check(&remote("bob", &srcs[20]), t).is_ok());
    assert!(lim.check(&local("alice", b"uid-0"), t).is_ok());
    // Retry-After is the later of the two backoffs, rounded up: the pair of source 0 at 5 failures (1 s) and the
    // account at 21 (2 s) after one more second
    let t1 = t + Duration::from_millis(1_500);
    for _ in 0..4 {
        let _ = lim.record_failure(&remote("alice", &srcs[0]), t1);
    }
    let r = lim.check(&remote("alice", &srcs[0]), t1 + Duration::from_millis(100));
    // account: 24 failures -> 16 s from t1; pair (source 0): 5 failures -> 1 s from t1; later wins, rounded up
    assert_eq!(r, Err(limiter::Throttled { retry_after_s: 16 }));
}

#[test]
fn ct_auz_59_an_unknown_login_is_throttled_exactly_like_an_existing_one() {
    let a = auth();
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let now = || t;
    for login in ["alice", "mallory"] {
        let att = remote(login, b"src-S");
        let before = a.hash_stats().computed;
        for _ in 0..5 {
            assert_eq!(
                a.login(&lim, &att, realm(), &name(login), &wrong(), &now)
                    .result,
                Err(AuthError::LoginFailed)
            );
        }
        // the same hash work for an existing and an unknown login: one computation per failure
        assert_eq!(a.hash_stats().computed - before, 5, "{login}");
        let o = a.login(&lim, &att, realm(), &name(login), &wrong(), &now);
        assert_eq!(
            o.result,
            Err(AuthError::RateLimited { retry_after_s: 1 }),
            "{login}"
        );
        assert_eq!(
            a.hash_stats().computed - before,
            5,
            "{login}: no hash when throttled"
        );
    }
}

#[test]
fn ct_auz_59_the_first_backoff_emits_one_event_with_no_login_name() {
    let lim = AttemptLimiter::new().unwrap();
    let c = Clock::new();
    let att = remote("alice", b"src-S");
    for _ in 0..4 {
        assert!(lim.record_failure(&att, c.now()).is_empty());
    }
    let ev = lim.record_failure(&att, c.now());
    assert_eq!(ev.len(), 1, "one event: the pair window entered backoff");
    let e = &ev[0];
    assert_eq!(e.class, KeyClass::AccountSource);
    assert_eq!(
        (e.failures, e.backoff_s, e.rejected_previous_period),
        (5, 1, 0)
    );
    assert_eq!(e.source, b"src-S");
    assert_eq!(e.authority, Some(1));
    assert_eq!(e.mechanism.as_deref(), Some("local"));
    let shown = format!("{e:?}");
    assert!(!shown.contains("alice"), "{shown}");
    // two refused attempts in that period are reported with the next period's event
    assert!(lim.check(&att, c.now()).is_err());
    assert!(lim.check(&att, c.now()).is_err());
    c.advance(1);
    let ev2 = lim.record_failure(&att, c.now());
    assert_eq!(
        (
            ev2[0].failures,
            ev2[0].backoff_s,
            ev2[0].rejected_previous_period
        ),
        (6, 2, 2)
    );
    assert_eq!(ev2[0].key_digest, e.key_digest, "one key, one digest");
    // another account's digest differs (no collision of keys)
    let other = lim.record_failure(&remote("bob", b"src-S"), c.now());
    assert!(other.is_empty());
}

#[test]
fn ct_auz_59_preserve_other_accounts_the_owner_after_backoff_and_local_break_glass() {
    let a = auth();
    let lim = AttemptLimiter::new().unwrap();
    let c = Clock::new();
    let now = || c.now();
    let att = remote("alice", b"src-S");
    for _ in 0..5 {
        let _ = a.login(&lim, &att, realm(), &name("alice"), &wrong(), &now);
    }
    assert!(matches!(
        a.login(&lim, &att, realm(), &name("alice"), &right(), &now)
            .result,
        Err(AuthError::RateLimited { .. })
    ));
    // PRESERVE: bob logs in from the same source during alice's backoff
    let bob = remote("bob", b"src-S");
    assert_eq!(
        a.login(&lim, &bob, realm(), &name("bob"), &right(), &now)
            .result
            .unwrap()
            .principal_id,
        principal(2)
    );
    // PRESERVE: alice logs in from S with the correct password once the backoff ends
    c.advance(1);
    assert_eq!(
        a.login(&lim, &att, realm(), &name("alice"), &right(), &now)
            .result
            .unwrap()
            .principal_id,
        principal(1)
    );
    // ... and that success reset the pair window: 4 more failures do not throttle
    for _ in 0..4 {
        let _ = lim.record_failure(&att, c.now());
    }
    assert!(lim.check(&att, c.now()).is_ok());
    // a remote flood puts alice's per-account window in backoff
    for i in 0..20u8 {
        let s = [b'f', i];
        let _ = lim.record_failure(&remote("alice", &s), c.now());
    }
    assert!(lim.check(&remote("alice", b"new-src"), c.now()).is_err());
    // PRESERVE: during it, alice logs in over agent.mgmt.local (break-glass), and a recovery login is served
    let loc = local("alice", b"uid-1000");
    assert_eq!(
        a.login(&lim, &loc, realm(), &name("alice"), &right(), &now)
            .result
            .unwrap()
            .principal_id,
        principal(1)
    );
    let rec = Attempt::recovery(b"recovery-key-1", b"src-S", LoginChannel::Remote).unwrap();
    assert!(lim.check(&rec, c.now()).is_ok());
    // a success never resets the per-account window
    assert!(lim.check(&remote("alice", b"new-src"), c.now()).is_err());
}

/// The owner's login does not clear a distributed guesser's count (§3.5.1 "Per-account window"): a remote success
/// resets only its own (account, source) window.
#[test]
fn ct_auz_59_a_remote_success_never_resets_the_account_window() {
    let a = auth();
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let now = || t;
    for i in 0..19u8 {
        let _ = lim.record_failure(&remote("alice", &[b'g', i]), t);
    }
    // PRESERVE: the owner logs in remotely (19 < 20: no account backoff yet)
    let owner = remote("alice", b"owner-src");
    assert_eq!(
        a.login(&lim, &owner, realm(), &name("alice"), &right(), &now)
            .result
            .unwrap()
            .principal_id,
        principal(1)
    );
    // DENY: one more remote failure is the 20th, so the account backs off despite the success
    let ev = lim.record_failure(&remote("alice", b"guess-20"), t);
    assert!(
        ev.iter()
            .any(|e| e.class == KeyClass::Account && e.failures == 20),
        "{ev:?}"
    );
    assert!(lim.check(&remote("alice", b"guess-21"), t).is_err());
    // the owner's own pair window was reset by the success: its count starts again
    assert!(ev.iter().all(|e| e.class == KeyClass::Account));
}

#[test]
fn ct_auz_59_local_socket_failures_never_fill_the_account_window_and_recovery_has_its_own() {
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    for _ in 0..30 {
        let _ = lim.record_failure(&local("alice", b"uid-1000"), t);
    }
    // DENY: the (account, uid) window itself backs off
    assert!(lim.check(&local("alice", b"uid-1000"), t).is_err());
    // PRESERVE: the per-account window stayed empty, so a remote login of alice is served
    assert!(lim.check(&remote("alice", b"src-R"), t).is_ok());
    // recovery: throttled per (recovery key, source) only
    let rec = Attempt::recovery(b"rk", b"src-R", LoginChannel::Remote).unwrap();
    for _ in 0..5 {
        let _ = lim.record_failure(&rec, t);
    }
    assert!(lim.check(&rec, t).is_err());
    let rec_other_src = Attempt::recovery(b"rk", b"src-Q", LoginChannel::Remote).unwrap();
    assert!(lim.check(&rec_other_src, t).is_ok());
    assert!(
        lim.check(&remote("alice", b"src-R"), t).is_ok(),
        "recovery never counts per account"
    );
}

#[test]
fn ct_auz_59_windows_reset_after_3600_s_without_a_failure() {
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let att = remote("alice", b"src-S");
    // 15 failures: 2^10 s, capped at 900 s
    for _ in 0..15 {
        let _ = lim.record_failure(&att, t);
    }
    assert!(lim.check(&att, t + Duration::from_secs(899)).is_err());
    // 3,599 s later the count stands (one more failure backs off again)
    let t2 = t + Duration::from_secs(3_599);
    assert!(lim.check(&att, t2).is_ok(), "the 900 s cap passed");
    let _ = lim.record_failure(&att, t2);
    assert!(lim.check(&att, t2).is_err());
    // 3,600 s after the last failure the window is reset: 4 failures do not throttle
    let t3 = t2 + Duration::from_secs(3_600);
    for _ in 0..4 {
        let _ = lim.record_failure(&att, t3);
    }
    assert!(lim.check(&att, t3).is_ok());
}

#[test]
fn ct_auz_59_the_throttle_key_must_be_the_account_verified() {
    let a = auth();
    let lim = AttemptLimiter::new().unwrap();
    let t = Instant::now();
    let now = || t;
    let other_realm = RealmId::from_bytes(id16(2)).unwrap();
    let cluster =
        AuthorityScope::Cluster(nv_stx_types::id::ClusterId::from_bytes(id16(9)).unwrap());
    let keys = [
        AccountKey {
            authority: cluster,
            ..key("alice")
        },
        AccountKey {
            realm: other_realm,
            ..key("alice")
        },
        AccountKey {
            mechanism: "oidc-code",
            ..key("alice")
        },
        AccountKey {
            login: "alice2",
            ..key("alice")
        },
    ];
    for k in keys {
        let att = Attempt::account(k, b"src-S", LoginChannel::Remote).unwrap();
        let (l, h) = (
            a.store().lookups.load(Ordering::SeqCst),
            a.hash_stats().computed,
        );
        let o = a.login(&lim, &att, realm(), &name("alice"), &wrong(), &now);
        // DENY: refused, nothing looked up, computed or counted
        assert_eq!(o.result, Err(AuthError::InvalidInput), "{k:?}");
        assert_eq!(
            (
                a.store().lookups.load(Ordering::SeqCst),
                a.hash_stats().computed
            ),
            (l, h)
        );
    }
    // PRESERVE: the matching key verifies (and fails) as usual
    let att = remote("alice", b"src-S");
    assert_eq!(
        a.login(&lim, &att, realm(), &name("alice"), &wrong(), &now)
            .result,
        Err(AuthError::LoginFailed)
    );
    // the source is bounded
    assert_eq!(
        Attempt::account(key("alice"), &[0u8; 65], LoginChannel::Remote).unwrap_err(),
        AuthError::InvalidInput
    );
    assert!(Attempt::account(key("alice"), &[0u8; 64], LoginChannel::Remote).is_ok());
    assert!(Attempt::account(key("alice"), b"", LoginChannel::Remote).is_err());
}

/// nv-stx7's review B1 of #558: concurrent attempts that all pass the first check before any failure is recorded must
/// still be bounded by the window, not by hash throughput.
#[test]
fn ct_auz_59_a_concurrent_burst_is_bounded_by_the_window_not_by_hash_throughput() {
    const BURST: usize = 12;
    let a = Arc::new(auth());
    let lim = Arc::new(AttemptLimiter::new().unwrap());
    let t = Instant::now();
    // alice's lookups wait (holding their permits) until every attempt of the burst has passed the first check
    *a.store().hold.0.lock().unwrap() = true;
    let handles: Vec<_> = (0..BURST)
        .map(|_| {
            let (a, lim) = (Arc::clone(&a), Arc::clone(&lim));
            std::thread::spawn(move || {
                let att = remote("alice", b"src-S");
                a.login(&lim, &att, realm(), &name("alice"), &wrong(), &|| t)
                    .result
            })
        })
        .collect();
    // two attempts hold the permits inside lookup; the other ten have passed the first check and wait for a permit
    let start = Instant::now();
    while a.store().lookups.load(Ordering::SeqCst) < 2 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "harness: no attempt reached lookup (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    *a.store().hold.0.lock().unwrap() = false;
    a.store().hold.1.notify_all();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let verified = results
        .iter()
        .filter(|r| **r == Err(AuthError::LoginFailed))
        .count();
    let throttled = results
        .iter()
        .filter(|r| matches!(r, Err(AuthError::RateLimited { .. })))
        .count();
    // DENY: at most the 5 free failures plus one per other permit reach verification; the rest are refused
    assert_eq!(verified + throttled, BURST, "{results:?}");
    assert!(
        (5..=5 + HASH_PERMITS - 1).contains(&verified),
        "verified {verified} of {BURST}: {results:?}"
    );
    assert_eq!(
        a.hash_stats().computed,
        verified as u64,
        "one hash per verified attempt, none for the refused"
    );
    // PRESERVE: the right password from another source, and a local-socket break-glass, still verify
    let other = remote("alice", b"src-T");
    assert_eq!(
        a.login(&lim, &other, realm(), &name("alice"), &right(), &|| t)
            .result
            .unwrap()
            .principal_id,
        principal(1)
    );
    let loc = local("alice", b"uid-0");
    assert_eq!(
        a.login(&lim, &loc, realm(), &name("alice"), &right(), &|| t)
            .result
            .unwrap()
            .principal_id,
        principal(1)
    );
}

/// The other half of B1: an attempt's outcome counts before its hash permit is freed. Each failed login's third clock
/// read (the one its failure is recorded at) is slowed, so a permit freed before the record would let a queued
/// attempt pass its re-check uncounted.
#[test]
fn ct_auz_59_an_outcome_is_counted_before_its_hash_permit_is_freed() {
    const BURST: usize = 12;
    let a = Arc::new(auth());
    let lim = Arc::new(AttemptLimiter::new().unwrap());
    let t = Instant::now();
    *a.store().hold.0.lock().unwrap() = true;
    let handles: Vec<_> = (0..BURST)
        .map(|_| {
            let (a, lim) = (Arc::clone(&a), Arc::clone(&lim));
            std::thread::spawn(move || {
                let att = remote("alice", b"src-S");
                // reads: 1 the first check, 2 the check under the permit, 3 the record after the hash
                let reads = std::cell::Cell::new(0u32);
                let now = || {
                    reads.set(reads.get() + 1);
                    if reads.get() == 3 {
                        std::thread::sleep(Duration::from_millis(300));
                    }
                    t
                };
                a.login(&lim, &att, realm(), &name("alice"), &wrong(), &now)
                    .result
            })
        })
        .collect();
    let start = Instant::now();
    while a.store().lookups.load(Ordering::SeqCst) < 2 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "harness: no attempt reached lookup (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    *a.store().hold.0.lock().unwrap() = false;
    a.store().hold.1.notify_all();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let verified = results
        .iter()
        .filter(|r| **r == Err(AuthError::LoginFailed))
        .count();
    // DENY: a slow record does not widen the bound; the rest are refused with no hash
    assert!(
        (5..=5 + HASH_PERMITS - 1).contains(&verified),
        "verified {verified} of {BURST}: {results:?}"
    );
    assert_eq!(a.hash_stats().computed, verified as u64);
    // PRESERVE: the right password from another source still verifies
    let other = remote("alice", b"src-T");
    assert_eq!(
        a.login(&lim, &other, realm(), &name("alice"), &right(), &|| t)
            .result
            .unwrap()
            .principal_id,
        principal(1)
    );
}

/// §3.5.1 "Hash permits": a throttled attempt never holds or waits for a permit. With both permits held by other
/// logins, an already-throttled attempt is answered at once; an unthrottled one waits its turn and is served.
#[test]
fn ct_auz_59_a_throttled_attempt_never_waits_for_a_hash_permit() {
    let a = Arc::new(auth());
    let (tx, rx) = mpsc::channel();
    *a.store().gate.lock().unwrap() = Some(rx);
    let lim = Arc::new(AttemptLimiter::new().unwrap());
    let t = Instant::now();
    // alice from src-S is in backoff (5 failures at t: 1 s)
    for _ in 0..5 {
        let _ = lim.record_failure(&remote("alice", b"src-S"), t);
    }
    let spawn = |login: &'static str, secret: SecretBytes| {
        let (a, lim) = (Arc::clone(&a), Arc::clone(&lim));
        let (done_tx, done_rx) = mpsc::channel();
        let h = std::thread::spawn(move || {
            let att = Attempt::account(key(login), b"src-S", LoginChannel::Remote).unwrap();
            let r = a
                .login(&lim, &att, realm(), &name(login), &secret, &|| t)
                .result;
            let _ = done_tx.send(r);
        });
        (h, done_rx)
    };
    // two holders take both permits and block in lookup
    let h1 = spawn("hold1", wrong());
    let hold2 = spawn("hold2", wrong());
    let start = Instant::now();
    while a.store().lookups.load(Ordering::SeqCst) < 2 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "harness: holders never started (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // DENY: the throttled attempt is answered while both permits are still held (it never queued for one)
    let (ha, alice) = spawn("alice", right());
    let got = alice.recv_timeout(Duration::from_secs(2));
    // PRESERVE: bob, not throttled, queues for a permit and is served once a holder finishes
    let (hb, bob) = spawn("bob", right());
    std::thread::sleep(Duration::from_millis(200));
    tx.send(()).unwrap();
    let bob_got = bob.recv_timeout(Duration::from_secs(20));
    tx.send(()).unwrap();
    for h in [h1.0, hold2.0, ha, hb] {
        h.join().unwrap();
    }
    assert_eq!(
        got,
        Ok(Err(AuthError::RateLimited { retry_after_s: 1 })),
        "the throttled attempt waited for a permit"
    );
    assert_eq!(bob_got.unwrap().unwrap().principal_id, principal(2));
}

/// CT-AUZ-04 deadline follow-up, on the queue (nv-stx7 items 2 and 3; XO). DENY: while both permits are held, logins
/// whose permit deadline passes as they wait (the right password, a wrong one, an unknown name) each get the one
/// deadline refusal at (not before) their deadline, from inside the queue, with no lookup, no Argon2id computation on
/// their thread and nothing counted: the same source's later failures still have the whole pair window. PRESERVE: the
/// queue is not wedged by the abandoned places: bob, queued behind them with the console's permit deadline, is served
/// as soon as a holder finishes.
#[test]
fn ct_auz_59_a_login_whose_permit_deadline_passes_in_the_queue_is_refused_and_the_queue_moves() {
    let a = Arc::new(auth());
    let (tx, rx) = mpsc::channel();
    *a.store().gate.lock().unwrap() = Some(rx);
    let lim = Arc::new(AttemptLimiter::new().unwrap());
    let t = Instant::now();
    let spawn = |login: &'static str, secret: SecretBytes, by: Option<Instant>| {
        let (a, lim) = (Arc::clone(&a), Arc::clone(&lim));
        std::thread::spawn(move || {
            let att = Attempt::account(key(login), b"src-S", LoginChannel::Remote).unwrap();
            let computed = nv_stx_auth::local::argon2_computations_on_this_thread();
            let o = match by {
                None => a.login(&lim, &att, realm(), &name(login), &secret, &|| t),
                Some(by) => a.login_by(&lim, &att, realm(), &name(login), &secret, &|| t, by),
            };
            let computed = nv_stx_auth::local::argon2_computations_on_this_thread() - computed;
            (o.result, o.audit.len(), computed, Instant::now())
        })
    };
    // two holders take both permits and block in lookup
    let holders = [spawn("hold1", wrong(), None), spawn("hold2", wrong(), None)];
    let start = Instant::now();
    while a.store().lookups.load(Ordering::SeqCst) < 2 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "harness: holders never started (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let by = Instant::now() + Duration::from_millis(500);
    let late: Vec<_> = [("alice", right()), ("alice", wrong()), ("nobody", right())]
        .into_iter()
        .map(|(login, secret)| spawn(login, secret, Some(by)))
        .collect();
    while a.hash_pool().stats().waiting < 3 {
        assert!(
            Instant::now() < by,
            "harness: the late logins did not queue before their deadline (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let bob = spawn(
        "bob",
        right(),
        Some(nv_stx_auth::local::permit_deadline(
            Instant::now() + Duration::from_secs(10),
        )),
    );
    let refusal = LocalAccountAuthenticator::<Store>::deadline_refusal();
    for l in late {
        let (result, audit, computed, at) = l.join().unwrap();
        assert_eq!(result.err(), Some(refusal));
        assert_eq!((audit, computed), (0, 0));
        assert!(at >= by, "refused before its deadline");
    }
    // nothing was looked up for them (the two holders only), and they left the queue: only bob waits
    assert_eq!(a.store().lookups.load(Ordering::SeqCst), 2);
    let s = a.hash_pool().stats();
    assert_eq!((s.waiting, s.timed_out, s.taken), (1, 3, 2), "{s:?}");
    tx.send(()).unwrap();
    let (bob_got, _, bob_computed, _) = bob.join().unwrap();
    assert_eq!(bob_got.unwrap().principal_id, principal(2));
    assert_eq!(bob_computed, 1);
    tx.send(()).unwrap();
    for h in holders {
        let _ = h.join().unwrap();
    }
    // the refusals counted nothing: src-S's pair window for alice still lets 5 failures through, the 6th backs off
    let att = remote("alice", b"src-S");
    for i in 1..=5 {
        let o = a.login(&lim, &att, realm(), &name("alice"), &wrong(), &|| t);
        assert_eq!(o.result, Err(AuthError::LoginFailed), "failure {i}");
    }
    let o = a.login(&lim, &att, realm(), &name("alice"), &right(), &|| t);
    assert_eq!(o.result, Err(AuthError::RateLimited { retry_after_s: 1 }));
    let end = a.hash_pool().stats();
    assert_eq!((end.in_flight, end.waiting), (0, 0), "{end:?}");
}

#[test]
fn ct_auz_59_a_local_socket_attempt_is_served_before_queued_remote_ones() {
    let a = Arc::new(auth());
    let (tx, rx) = mpsc::channel();
    *a.store().gate.lock().unwrap() = Some(rx);
    let lim = Arc::new(AttemptLimiter::new().unwrap());
    let spawn = |login: &'static str, channel: LoginChannel| {
        let (a, lim) = (Arc::clone(&a), Arc::clone(&lim));
        std::thread::spawn(move || {
            let t = Instant::now();
            let att = Attempt::account(key(login), b"src", channel).unwrap();
            let _ = a.login(&lim, &att, realm(), &name(login), &wrong(), &|| t);
        })
    };
    // two holders take both permits and block in lookup
    let h1 = spawn("hold1", LoginChannel::Remote);
    let hold2 = spawn("hold2", LoginChannel::Remote);
    let wait_for = |n: usize| {
        let start = Instant::now();
        while a.store().order.lock().unwrap().len() < n {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "harness: holders never started (NO DATA)"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    wait_for(2);
    // a remote attempt queues first, then a local-socket one
    let r = spawn("remote", LoginChannel::Remote);
    std::thread::sleep(Duration::from_millis(200));
    let l = spawn("local", LoginChannel::LocalSocket);
    std::thread::sleep(Duration::from_millis(200));
    // release one holder: the local-socket attempt must take the freed permit first
    tx.send(()).unwrap();
    wait_for(3);
    // copy the order out first: asserting while holding the lock would deadlock the failure message
    let order = a.store().order.lock().unwrap().clone();
    // release the second holder before asserting, so a failure never leaves a thread blocked on the gate
    tx.send(()).unwrap();
    assert_eq!(order[2], "local", "{order:?}");
    for h in [h1, hold2, r, l] {
        h.join().unwrap();
    }
    assert_eq!(a.store().order.lock().unwrap().len(), 4);
    assert!(a.hash_stats().peak_in_flight <= 2);
}

/// SEAM-14 §3.4 HASH_PERMITS is per process: two authenticators on one pool (the node realm's and the product realm's
/// logins in one agent) never hold more than [`HASH_PERMITS`] hashes at once. Deterministic: the holders block in
/// `lookup` under their permits until the test releases them, and the third login is seen waiting in the pool, never
/// inferred from a sleep.
#[test]
fn ct_auz_59_two_authenticators_share_the_hash_permits() {
    let pool = Arc::new(HashPermitPool::new());
    let a = Arc::new(auth_in(Arc::clone(&pool)));
    let b = Arc::new(auth_in(Arc::clone(&pool)));
    let (tx, rx) = mpsc::channel();
    *a.store().gate.lock().unwrap() = Some(rx);
    let lim = Arc::new(AttemptLimiter::new().unwrap());
    let spawn =
        |on: &Arc<LocalAccountAuthenticator<Store>>, login: &'static str, secret: SecretBytes| {
            let (on, lim) = (Arc::clone(on), Arc::clone(&lim));
            std::thread::spawn(move || {
                let t = Instant::now();
                let att = Attempt::account(key(login), b"src", LoginChannel::Remote).unwrap();
                on.login(&lim, &att, realm(), &name(login), &secret, &|| t)
                    .result
            })
        };
    let wait_for = |what: &str, done: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !done() {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "harness: {what} (NO DATA)"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let held1 = spawn(&a, "hold1", wrong());
    let held2 = spawn(&a, "hold2", wrong());
    wait_for("a's holders never took both permits", &|| {
        a.store().lookups.load(Ordering::SeqCst) == 2
    });
    assert_eq!(pool.stats().in_flight, HASH_PERMITS as u64);
    let hb = spawn(&b, "bob", right());
    wait_for("b's login never queued for a permit", &|| {
        pool.stats().waiting == 1
    });
    // DENY: b's login waits for a's permits: no lookup (so no hash) while both are held
    assert_eq!(b.store().lookups.load(Ordering::SeqCst), 0);
    assert_eq!(pool.stats().in_flight, HASH_PERMITS as u64);
    tx.send(()).unwrap();
    // PRESERVE: a freed permit serves b, whose login succeeds as before
    assert_eq!(hb.join().unwrap().unwrap().principal_id, principal(2));
    tx.send(()).unwrap();
    for h in [held1, held2] {
        assert_eq!(h.join().unwrap(), Err(AuthError::LoginFailed));
    }
    let st = pool.stats();
    assert_eq!((st.in_flight, st.waiting), (0, 0));
    assert_eq!(st.peak_in_flight, HASH_PERMITS as u64);
    assert_eq!(a.hash_stats().computed + b.hash_stats().computed, 3);
}

/// `LocalAccountAuthenticator::new` takes the process's one pool, so every authenticator a service builds shares it;
/// an own pool (`with_hash_pool`) is the only way out of it.
#[test]
fn ct_auz_59_new_authenticators_take_the_process_pool() {
    let pol = PasswordPolicy::new(19_456, 2, 1).unwrap();
    let store = || Store {
        records: Vec::new(),
        lookups: AtomicU64::new(0),
        order: Mutex::new(Vec::new()),
        gate: Mutex::new(None),
        hold: (Mutex::new(false), Condvar::new()),
    };
    let a = LocalAccountAuthenticator::new(store(), pol).unwrap();
    let b = LocalAccountAuthenticator::new(store(), pol).unwrap();
    assert!(Arc::ptr_eq(a.hash_pool(), b.hash_pool()));
    assert!(Arc::ptr_eq(a.hash_pool(), &HashPermitPool::process()));
    assert!(!Arc::ptr_eq(auth().hash_pool(), &HashPermitPool::process()));
}

/// The §3.5.1 numbers, read from the document (an independent source), equal the crate's.
#[test]
fn ct_auz_59_the_crate_constants_are_the_documents() {
    let start = SEAM14
        .find("#### 3.5.1 Login-attempt throttle")
        .expect("§3.5.1");
    let sec = &SEAM14[start..start + SEAM14[start..].find("\n### ").expect("next section")];
    for needle in [
        "| Per-(account, source) window | 5 counted failures are free",
        "| Per-account window (all remote sources) | 20 counted failures are free",
        "(1 s, 2 s, 4 s, ...)",
    ] {
        assert!(
            sec.contains(needle),
            "§3.5.1 changed; re-read it against the code: {needle}"
        );
    }
    assert_eq!(limiter::PAIR_FREE, 5);
    assert_eq!(limiter::ACCOUNT_FREE, 20);
    assert!(sec.contains("2^(n − 5) s") && sec.contains("2^(n − 20) s"));
    assert!(sec.contains("capped at 900 s") && limiter::BACKOFF_CAP_S == 900);
    assert!(
        sec.contains("after 3,600 s with no counted failure") && limiter::IDLE_RESET_S == 3_600
    );
    assert!(sec.contains("16,384 entries per window") && limiter::TABLE_BOUND == 16_384);
}
