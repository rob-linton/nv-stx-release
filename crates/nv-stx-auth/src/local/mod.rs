//! `LocalAccountAuthenticator` (SEAM-14 §3.4): local-user password verification for the node realm (host journal)
//! and an operational product realm (CP-019 records administered by CP-023), with zero plugins (INV-AUZ-02).
//!
//! WP-D0-05 slice S3a (SEAM-14 0.11):
//! - the Argon2id password policy in [`password`];
//! - [`LoginName`] (§3.3 grammar) and [`SecretBytes`] (zeroized, never printed);
//! - the [`LocalCredentialStore`] trait, implemented by the services;
//! - [`LocalAccountAuthenticator::verify`].
//!
//! WP-D0-05 slice S3b: the login-attempt throttle [`AttemptLimiter`] (§3.5.1) and
//! [`LocalAccountAuthenticator::login`], which runs it in the §3.5.1 order (throttle → hash permit → verify → record),
//! with local-socket attempts served first for a hash permit. Under the permit the throttle is checked again and the
//! outcome is recorded before the permit is released, so a concurrent burst stays within the window (nv-stx7's B1).
//! The broker must call `login`, never `verify`, which takes no throttle.
//!
//! The broker's `LoginTransaction` and `AuthenticationResult` (§3.5, §3.6) and sessions (§3.7) come in later slices.

pub mod limiter;
pub mod password;

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;
use zeroize::Zeroizing;

use crate::AuthError;
pub use limiter::{
    AccountKey, Attempt, AttemptLimiter, KeyClass, LoginChannel, MECHANISM_LOCAL, Subject,
    ThrottleEvent, Throttled,
};
pub use password::{
    PasswordPolicy, PhcString, PolicyError, Verified, argon2_computations_on_this_thread,
};

/// Concurrent hash computations per process (SEAM-14 §3.4): the size of the one [`HashPermitPool`] every
/// [`LocalAccountAuthenticator`] in the process shares, so login and verify hashes in flight hold at most
/// `HASH_PERMITS` × the policy's `m` however many authenticators the process holds. Hashes outside a login (an
/// authenticator's dummy verifier at construction, account create, bootstrap consume) take no permit.
pub const HASH_PERMITS: usize = 2;
/// New-password length bounds in bytes, UTF-8 (SEAM-14 §3.4).
pub const PASSWORD_LEN: core::ops::RangeInclusive<usize> = 15..=256;

/// The new-password rule (SEAM-14 §3.4): [`PASSWORD_LEN`] bytes of valid UTF-8. The one definition, applied wherever a
/// password is set: [`SecretBytes::new_password`] and the first node administrator's consume (`node::bootstrap`).
pub(crate) fn meets_new_password_rule(bytes: &[u8]) -> bool {
    PASSWORD_LEN.contains(&bytes.len()) && core::str::from_utf8(bytes).is_ok()
}

/// A login name (SEAM-14 §3.3): 1-64 bytes of `[a-z0-9._-]`, starting with a letter or digit. Unique within its realm
/// only.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LoginName(String);

impl LoginName {
    /// Parses a login name; anything outside the §3.3 grammar is refused (no case folding, no trimming).
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`].
    pub fn new(s: &str) -> Result<Self, AuthError> {
        let b = s.as_bytes();
        let ok = (1..=64).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && b.iter().all(|&c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(AuthError::InvalidInput)
        }
    }
    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The login-name normaliser of every local realm (SEAM-14 §3.3; nv-stx7's S1.18 ruling: a product realm compares
/// login names exactly as the node realm does): exactly [`LoginName::new`], one function, so a product realm's
/// PrincipalByLoginName `0x05` key is built from these bytes and compared byte for byte after it. Nothing is folded or
/// trimmed; a name outside the grammar is refused. The error names no byte of the input: a login name is never
/// logged and never in an error message.
///
/// # Errors
/// [`AuthError::InvalidInput`].
pub fn canonical_login(s: &str) -> Result<LoginName, AuthError> {
    LoginName::new(s)
}

impl fmt::Debug for LoginName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-41: (nv-stx7's S1.18 ruling) a login name never reaches a log or a diagnostic, only its length
        write!(f, "LoginName(len={})", self.0.len())
    }
}

/// A submitted or new password. The bytes are zeroized on drop and never printed (INV-AUZ-42).
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// A secret as submitted at login. No length rule applies here: a wrong length simply never matches, and the
    /// work is the same as for any other failed login.
    pub fn submitted(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }
    /// A new password being set: 15-256 bytes of UTF-8 (SEAM-14 §3.4).
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] outside the length bounds or for invalid UTF-8.
    pub fn new_password(bytes: &[u8]) -> Result<Self, AuthError> {
        if !meets_new_password_rule(bytes) {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self::submitted(bytes))
    }
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: secrets never appear in logs, traces or diagnostics.
        f.write_str("SecretBytes(<redacted>)")
    }
}

// SEAM-18 INV-TEL-07: a password has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for SecretBytes {}

/// The state of a local credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    /// Usable.
    Active,
    /// Administratively disabled.
    Disabled,
    /// Revoked; never usable again.
    Revoked,
}

/// One local password credential (SEAM-14 §3.4). The policy in force is read from the verifier's own PHC parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCredentialRecord {
    /// The credential (kind `LocalPassword`).
    pub credential_id: CredentialId,
    /// The principal it authenticates.
    pub principal_id: PrincipalId,
    /// The realm it belongs to.
    pub realm: RealmId,
    /// The Argon2id verifier.
    pub verifier: PhcString,
    /// Bumped by every password set or reset.
    pub generation: CredentialGeneration,
    /// The holder must change the password before other operations.
    pub must_change: bool,
    /// Active, disabled or revoked.
    pub state: CredentialState,
}

/// Why a store failed. A login answers every store failure as `AUZ_DEPENDENCY_UNAVAILABLE` (a failed lookup) or
/// `AUZ_LOGIN_FAILED` (a failed `record_verified`, INV-AUZ-41), never as a distinct answer. Elsewhere,
/// [`StoreError::OutcomeUnknown`] is passed through as [`AuthError::OutcomeUnknown`] (SEAM-20 INV-ERR-13), and
/// [`StoreError::Unavailable`] is `AUZ_DEPENDENCY_UNAVAILABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The store is unavailable and nothing was written: host journal read-only or damaged, a refused budget, a
    /// failure before the first write, CP-019 unreachable.
    Unavailable,
    /// A write or `fdatasync` failed after the batch may have reached the file: it may or may not be durable. The
    /// outcome is decided by the restart refold, never assumed (SEAM-20 INV-ERR-13; SEAM-14 §6, 0.15).
    OutcomeUnknown,
}

/// Where local credentials live (SEAM-14 §3.4): the node realm's host journal, or CP-019 through the scoped broker for
/// a product realm. Never both (INV-AUZ-04).
pub trait LocalCredentialStore: Send + Sync {
    /// The authority whose accounts this store holds.
    fn store_scope(&self) -> AuthorityScope;
    /// The credential of `login` in `realm`, if any.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`].
    fn lookup(
        &self,
        realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError>;
    /// Records a successful verification of `credential` at `generation` (the generation of the record the
    /// authenticator verified), with a new verifier when the stored one was below the current policy.
    ///
    /// The verification is checked against the stored credential, with or without a rehash (SEAM-14 §3.4, 0.15). If
    /// the stored credential is still `Active` at `generation`, the store writes `rehash`, if given, and answers
    /// [`Recorded::Current`]. Otherwise it writes nothing and answers [`Recorded::Stale`]: a password set, reset,
    /// disable or revoke landed since the lookup. The login then answers `AUZ_LOGIN_FAILED`, so an old-password login
    /// that races a reset or disable never gets a session, and a stale rehash never overwrites a newer verifier.
    ///
    /// The authenticator calls it once with `None` after every match (the check). Only when that answers `Current`
    /// and a rehash is due does it compute the rehash and call again with it, so a stale or failing check costs the
    /// one Argon2id computation a wrong password costs.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`]: nothing was written; [`StoreError::OutcomeUnknown`]: the write may or may not be
    /// durable. On the login path both answer `AUZ_LOGIN_FAILED` (INV-AUZ-41).
    fn record_verified(
        &self,
        credential: CredentialId,
        generation: CredentialGeneration,
        rehash: Option<PhcString>,
    ) -> Result<Recorded, StoreError>;
}

/// What [`LocalCredentialStore::record_verified`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// The credential is still `Active` at the verified generation; the rehash, if any, was written.
    Current,
    /// The credential moved on since the lookup (another generation, not `Active`, or gone); nothing was written and
    /// the login is refused.
    Stale,
}

/// A successful local verification: the inputs the broker needs to finish a login (§3.5 checks 5-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVerified {
    /// The authenticated principal.
    pub principal_id: PrincipalId,
    /// The credential that verified.
    pub credential_id: CredentialId,
    /// Its generation.
    pub generation: CredentialGeneration,
    /// The holder must change the password.
    pub must_change: bool,
}

/// Hash-computation counters, for telemetry and tests. `computed` is what the authenticator reports; the independent
/// count taken where Argon2id actually runs is [`argon2_computations_on_this_thread`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashStats {
    /// Argon2id computations started, real or dummy.
    pub computed: u64,
    /// The most computations in flight at once in this authenticator's [`HashPermitPool`], as seen when it took a
    /// permit (never above [`HASH_PERMITS`]).
    pub peak_in_flight: u64,
}

/// A [`HashPermitPool`]'s counters, for telemetry and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashPoolStats {
    /// Hash permits held now.
    pub in_flight: u64,
    /// Attempts waiting for a permit now, local-socket and remote.
    pub waiting: u64,
    /// The most permits ever held at once (never above [`HASH_PERMITS`]).
    pub peak_in_flight: u64,
}

struct PermitState {
    in_flight: usize,
    /// Local-socket attempts waiting for a permit; while any waits, no remote attempt takes one (§3.5.1).
    local_waiting: usize,
    /// Every attempt waiting for a permit (counters only).
    waiting: usize,
    peak: usize,
    /// The next local-socket ticket to hand out, and the oldest local-socket ticket not yet served: the local queue is
    /// `local_served..local_next`, its length `local_waiting`.
    local_next: u64,
    local_served: u64,
    /// The same pair for remote attempts.
    remote_next: u64,
    remote_served: u64,
}

/// The [`HASH_PERMITS`] hash permits (SEAM-14 §3.5.1 "Hash permits"). [`HashPermitPool::process`] is the one pool
/// every [`LocalAccountAuthenticator::new`] in the process shares (the node realm's and the product realm's logins
/// alike), so their Argon2id computations together never exceed [`HASH_PERMITS`]; local-socket attempts are served
/// first across the whole pool.
///
/// Within each channel the pool is first come, first served: every attempt draws a ticket on arrival and takes a
/// permit only when its ticket is the oldest unserved one of its channel (and, for a remote attempt, no local-socket
/// attempt waits). A freed permit therefore goes to the longest waiter, never to a caller that arrives after it,
/// such as the releasing thread coming straight back for its next attempt (CT-AUZ-04: without the order two looping
/// callers kept both permits and two others waited the whole run). An attempt waits behind at most the attempts
/// queued before it, so its wait is bounded by the queue ahead of it times one computation per permit.
pub struct HashPermitPool {
    state: Mutex<PermitState>,
    freed: Condvar,
}

impl fmt::Debug for HashPermitPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashPermitPool")
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for HashPermitPool {
    fn default() -> Self {
        Self::new()
    }
}

static PROCESS_HASH_POOL: LazyLock<Arc<HashPermitPool>> =
    LazyLock::new(|| Arc::new(HashPermitPool::new()));

impl HashPermitPool {
    /// A pool of its own, shared only by the authenticators given it ([`LocalAccountAuthenticator::with_hash_pool`]).
    /// A service uses [`HashPermitPool::process`]; an own pool is for tests that need permits no other test takes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(PermitState {
                in_flight: 0,
                local_waiting: 0,
                waiting: 0,
                peak: 0,
                local_next: 0,
                local_served: 0,
                remote_next: 0,
                remote_served: 0,
            }),
            freed: Condvar::new(),
        }
    }

    /// The process's one pool, the one [`LocalAccountAuthenticator::new`] uses.
    #[must_use]
    pub fn process() -> Arc<Self> {
        Arc::clone(&PROCESS_HASH_POOL)
    }

    /// The pool's counters now.
    pub fn stats(&self) -> HashPoolStats {
        let s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        HashPoolStats {
            in_flight: s.in_flight as u64,
            waiting: s.waiting as u64,
            peak_in_flight: s.peak as u64,
        }
    }
}

/// Whether the attempt holding `ticket` may take a hash permit now: a permit is free and the ticket is the oldest
/// unserved one of its channel. A local-socket attempt (already counted in `local_waiting` while it waits) needs
/// nothing more; a remote one also waits while any local-socket attempt waits.
const fn may_take(s: &PermitState, local: bool, ticket: u64) -> bool {
    // SEAM-14 INV-AUZ-02: local-socket attempts are served before any queued remote attempt, so a remote flood delays
    // a break-glass login by at most one hash computation (§3.5.1 "Hash permits")
    s.in_flight < HASH_PERMITS
        && if local {
            ticket == s.local_served
        } else {
            s.local_waiting == 0 && ticket == s.remote_served
        }
}

struct PermitGuard<'a>(&'a HashPermitPool);

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        let mut s = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // runs on unwind too, so a holder that panics frees its permit and the next ticket in line is served
        s.in_flight -= 1;
        // waiters wait on different conditions (channel, ticket), so wake them all; only the oldest ticket of the
        // served channel can take the permit
        self.0.freed.notify_all();
    }
}

impl HashPermitPool {
    fn acquire(&self, peak: &AtomicU64, channel: LoginChannel) -> PermitGuard<'_> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let local = channel == LoginChannel::LocalSocket;
        // first come, first served within the channel: the ticket is this attempt's place in its queue, and a caller
        // arriving later (the releasing thread back for its next attempt included) queues behind it
        let ticket = if local {
            s.local_waiting += 1;
            s.local_next += 1;
            s.local_next - 1
        } else {
            s.remote_next += 1;
            s.remote_next - 1
        };
        s.waiting += 1;
        // Nothing in this loop unwinds (the wait's poison is taken over, `may_take` cannot panic), so a queued ticket
        // is always served: a waiter never leaves its place empty and wedges the queue behind it
        while !may_take(&s, local, ticket) {
            s = self
                .freed
                .wait(s)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if local {
            s.local_waiting -= 1;
            s.local_served += 1;
        } else {
            s.remote_served += 1;
        }
        s.waiting -= 1;
        s.in_flight += 1;
        s.peak = s.peak.max(s.in_flight);
        if s.waiting > 0 && s.in_flight < HASH_PERMITS {
            // the next ticket in line (or the remote queue this local attempt held back) may have re-checked before
            // this take and gone back to sleep while a permit is still free
            self.freed.notify_all();
        }
        peak.fetch_max(s.in_flight as u64, Ordering::Relaxed);
        PermitGuard(self)
    }
}

/// The result of [`LocalAccountAuthenticator::login`]: the login result and the throttle events the broker emits as
/// `mgt.session.login_throttled` (§3.21).
#[derive(Debug)]
pub struct LoginOutcome {
    /// The login result. `AUZ_RATE_LIMITED` when a backoff was active (no hash, no lookup).
    pub result: Result<LocalVerified, AuthError>,
    /// Windows that entered a backoff period with this attempt.
    pub audit: Vec<ThrottleEvent>,
}

/// Verifies local passwords against one store, fixed at construction (INV-AUZ-04).
pub struct LocalAccountAuthenticator<S: LocalCredentialStore> {
    store: S,
    policy: PasswordPolicy,
    dummy: PhcString,
    permits: Arc<HashPermitPool>,
    computed: AtomicU64,
    peak: AtomicU64,
}

impl<S: LocalCredentialStore> fmt::Debug for LocalAccountAuthenticator<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAccountAuthenticator")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<S: LocalCredentialStore> LocalAccountAuthenticator<S> {
    /// An authenticator over `store` under `policy`, taking its hash permits from the process's one
    /// [`HashPermitPool`]. A dummy verifier is computed once, under the same policy, so an unknown login costs what a
    /// known one does (SEAM-14 §3.4 "Unknown login name").
    ///
    /// # Errors
    /// [`PolicyError::Hash`] if the dummy verifier cannot be computed.
    pub fn new(store: S, policy: PasswordPolicy) -> Result<Self, PolicyError> {
        Self::with_hash_pool(store, policy, HashPermitPool::process())
    }

    /// [`new`](Self::new) with the hash permits taken from `pool` instead of the process's pool.
    ///
    /// # Errors
    /// [`PolicyError::Hash`] if the dummy verifier cannot be computed.
    pub fn with_hash_pool(
        store: S,
        policy: PasswordPolicy,
        pool: Arc<HashPermitPool>,
    ) -> Result<Self, PolicyError> {
        let mut random = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut random[..])
            .map_err(|_| PolicyError::Hash)?;
        let dummy = policy.hash(&SecretBytes::submitted(&random[..]))?;
        Ok(Self {
            store,
            policy,
            dummy,
            permits: pool,
            computed: AtomicU64::new(0),
            peak: AtomicU64::new(0),
        })
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The pool this authenticator takes its hash permits from.
    pub fn hash_pool(&self) -> &Arc<HashPermitPool> {
        &self.permits
    }

    /// Hash-computation counters.
    pub fn hash_stats(&self) -> HashStats {
        HashStats {
            computed: self.computed.load(Ordering::Relaxed),
            peak_in_flight: self.peak.load(Ordering::Relaxed),
        }
    }

    /// One Argon2id computation, whatever `stored` holds. A malformed or out-of-bounds verifier computes nothing, so
    /// the dummy is computed in its place and the work stays constant (nv-stx7's review A1 of #457).
    fn check(&self, stored: &PhcString, secret: &SecretBytes) -> Verified {
        self.computed.fetch_add(1, Ordering::Relaxed);
        let verdict = self.policy.verify(stored, secret);
        if verdict == Verified::Malformed {
            // SEAM-14 INV-AUZ-41: same work as any other failed login.
            let _ = self.policy.verify(&self.dummy, secret);
        }
        verdict
    }

    /// Verifies `secret` for `login` in `realm` (SEAM-14 §3.4). It holds one of the [`HASH_PERMITS`] hash permits for
    /// the whole check; the broker checks the login-attempt throttle first (§3.5.1).
    ///
    /// Every failure is the same `AUZ_LOGIN_FAILED` after the same work:
    /// - an unknown login is verified against the dummy;
    /// - a disabled, revoked or other-realm credential is verified against its own verifier, then refused.
    ///
    /// No answer reveals that an account exists (INV-AUZ-41).
    ///
    /// A malformed or out-of-bounds stored verifier costs one dummy computation. After a match, a failure to rehash or
    /// to record the verification is still `AUZ_LOGIN_FAILED`.
    ///
    /// The wait for a permit has no deadline of its own: the broker calls this only within the SEAM-12 `PreAuthGate`
    /// budget (`ADM_PREAUTH_BUDGET`, SEAM-21), which bounds both the queue and its wait (§3.4, §3.5.1 "Hash permits").
    ///
    /// # Errors
    /// [`AuthError::LoginFailed`]; [`AuthError::DependencyUnavailable`] when the credential lookup itself fails (before
    /// any secret is checked, so it confirms nothing).
    pub fn verify(
        &self,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
    ) -> Result<LocalVerified, AuthError> {
        let _permit = self.permits.acquire(&self.peak, LoginChannel::Remote);
        self.verify_held(realm, login, secret)
    }

    /// One login in the SEAM-14 §3.5.1 order: the throttle, then one hash permit (a local-socket attempt first), then
    /// [`verify`](Self::verify), then the outcome recorded in the throttle windows.
    ///
    /// - `attempt` must name exactly what is verified: this store's authority, `realm`, [`MECHANISM_LOCAL`] and
    ///   `login`'s text. Otherwise the result is `InvalidInput` and nothing is counted or computed, so no caller can
    ///   key its failures away from the account it guesses against.
    /// - A throttled attempt is `AUZ_RATE_LIMITED` with no hash permit, lookup or computation, and is not counted.
    /// - The throttle is checked again once the permit is held, and the outcome is recorded before the permit is
    ///   released. So at most [`HASH_PERMITS`] attempts per key are ever between a passed check and their record, and
    ///   a burst of concurrent attempts verifies at most `free + HASH_PERMITS - 1` per window, not one per attempt
    ///   (nv-stx7's review B1 of #558). An attempt refused by the second check waited for a permit but computes
    ///   nothing.
    /// - Only `AUZ_LOGIN_FAILED` is counted (§3.5.1 "What is counted"); a success resets the (account, source)
    ///   window only.
    /// - `now` is the monotonic clock, read for each check and again after the hash.
    pub fn login(
        &self,
        limiter: &AttemptLimiter,
        attempt: &Attempt<'_>,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
        now: &dyn Fn() -> Instant,
    ) -> LoginOutcome {
        // SEAM-14 INV-AUZ-41: the throttle key is the account being verified, never a caller's choice (§3.5.1)
        let bound = matches!(attempt.subject(), Subject::Account(k)
            if k.authority == self.store.store_scope()
                && k.realm == realm
                && k.mechanism == MECHANISM_LOCAL
                && k.login == login.as_str());
        if !bound {
            return LoginOutcome {
                result: Err(AuthError::InvalidInput),
                audit: Vec::new(),
            };
        }
        // SEAM-14 INV-AUZ-41: the throttle is checked before a hash permit is taken (§3.5.1 "Hash permits")
        if let Err(t) = limiter.check(attempt, now()) {
            return LoginOutcome {
                result: Err(t.into()),
                audit: Vec::new(),
            };
        }
        let permit = self.permits.acquire(&self.peak, attempt.channel());
        // SEAM-14 INV-AUZ-41: checked again under the permit, so attempts that queued together cannot all pass the
        // first check before any failure is recorded (nv-stx7's review B1 of #558)
        if let Err(t) = limiter.check(attempt, now()) {
            return LoginOutcome {
                result: Err(t.into()),
                audit: Vec::new(),
            };
        }
        let result = self.verify_held(realm, login, secret);
        // recorded while the permit is held: the next attempt for this key re-checks only after this outcome counts
        let audit = match &result {
            Err(AuthError::LoginFailed) => limiter.record_failure(attempt, now()),
            Ok(_) => {
                limiter.record_success(attempt, now());
                Vec::new()
            }
            Err(_) => Vec::new(),
        };
        drop(permit);
        LoginOutcome { result, audit }
    }

    /// The verification itself; the caller holds one hash permit.
    fn verify_held(
        &self,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
    ) -> Result<LocalVerified, AuthError> {
        // A lookup writes nothing, so there is no outcome to reconcile: every lookup failure (OutcomeUnknown included)
        // is a dependency failure, answered before any secret is checked, so it confirms nothing
        let record = self
            .store
            .lookup(realm, login)
            .map_err(|_| AuthError::DependencyUnavailable)?;
        let Some(rec) = record else {
            // SEAM-14 INV-AUZ-41: an unknown login costs one Argon2id computation, like a known one.
            let _ = self.check(&self.dummy, secret);
            return Err(AuthError::LoginFailed);
        };
        let verdict = self.check(&rec.verifier, secret);
        let Verified::Match { needs_rehash } = verdict else {
            return Err(AuthError::LoginFailed);
        };
        // SEAM-14 INV-AUZ-04: a credential of another realm never verifies here, even if a store returned it.
        if rec.state != CredentialState::Active || rec.realm != realm {
            return Err(AuthError::LoginFailed);
        }
        // SEAM-14 INV-AUZ-41: the credential is checked current before any rehash is computed. A credential reset,
        // disabled or revoked while the hash ran (Stale), or a store failure, OutcomeUnknown included, answers
        // AUZ_LOGIN_FAILED after the one computation a wrong password costs: neither the answer nor the work tells a
        // matching password apart (nv-stx7's review A2 of #457; SEAM-14 0.15 §3.4 and its /check-security L4).
        let current = self
            .store
            .record_verified(rec.credential_id, rec.generation, None)
            .map_err(|_| AuthError::LoginFailed)?;
        if current == Recorded::Stale {
            return Err(AuthError::LoginFailed);
        }
        if needs_rehash {
            self.rehash(&rec, secret)?;
        }
        Ok(LocalVerified {
            principal_id: rec.principal_id,
            credential_id: rec.credential_id,
            generation: rec.generation,
            must_change: rec.must_change,
        })
    }

    /// Rehashes a verifier below the current policy, for a credential just checked current, and writes it
    /// compare-and-set at the same generation (SEAM-14 §3.4, 0.15).
    ///
    /// The rehash is best effort: if computing or writing it fails, OutcomeUnknown included, the stored verifier still
    /// verifies this password, so the login stands and the rehash is retried at the next login. A `Stale` answer
    /// means a reset, disable or revoke landed between the check and the write, so the login is refused.
    ///
    /// # Errors
    /// [`AuthError::LoginFailed`] when the write answers `Stale`.
    fn rehash(&self, rec: &LocalCredentialRecord, secret: &SecretBytes) -> Result<(), AuthError> {
        // the rehash is an Argon2id computation like any other, counted in `computed`
        self.computed.fetch_add(1, Ordering::Relaxed);
        let Ok(fresh) = self.policy.hash(secret) else {
            return Ok(());
        };
        match self
            .store
            .record_verified(rec.credential_id, rec.generation, Some(fresh))
        {
            Ok(Recorded::Stale) => Err(AuthError::LoginFailed),
            Ok(Recorded::Current) | Err(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The permit rule of §3.5.1 "Hash permits", deterministically (the threaded order test in CT-AUZ-59 shows the
    /// behaviour; this pins the rule itself).
    #[test]
    fn a_waiting_local_attempt_holds_back_remote_ones_never_the_reverse() {
        // every queue's head is ticket 0 (the oldest unserved), and the local queue holds `local_waiting` tickets
        let st = |in_flight, local_waiting: usize| PermitState {
            in_flight,
            local_waiting,
            waiting: local_waiting,
            peak: in_flight,
            local_next: local_waiting as u64,
            local_served: 0,
            remote_next: 1,
            remote_served: 0,
        };
        // DENY: a free permit while a local-socket attempt waits is not for a remote attempt
        assert!(!may_take(&st(1, 1), false, 0));
        // PRESERVE: it is for the local one; and with no local waiter, remote takes a free permit
        assert!(may_take(&st(1, 1), true, 0));
        assert!(may_take(&st(1, 0), false, 0));
        assert!(may_take(&st(0, 0), false, 0));
        // nobody exceeds the two permits
        assert!(!may_take(&st(HASH_PERMITS, 0), false, 0));
        assert!(!may_take(&st(HASH_PERMITS, 1), true, 0));
        // first come, first served: a free permit is the oldest ticket's, never a later one's, in either channel
        assert!(!may_take(&st(1, 2), true, 1));
        assert!(!may_take(&st(1, 0), false, 1));
    }

    /// Polls `cond` every millisecond for up to 10 s.
    fn wait_until(what: &str, cond: impl Fn() -> bool) {
        let until = Instant::now() + std::time::Duration::from_secs(10);
        while !cond() {
            assert!(Instant::now() < until, "timed out waiting until {what}");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// CT-AUZ-04 (the starvation fix, SEAM-14 §3.5.1 "Hash permits"). DENY: a caller that asks again right after
    /// releasing its permit (the step that starved two of four callers for 30 s, ~6.5 µs on x86 against ~118 µs for
    /// a woken waiter) does not take the permit it freed ahead of an older waiter: the waiter is served first.
    #[test]
    fn a_caller_back_right_after_its_release_queues_behind_an_older_waiter() {
        use std::sync::mpsc;
        let pool = Arc::new(HashPermitPool::new());
        let peak = Arc::new(AtomicU64::new(0));
        let order = Arc::new(Mutex::new(Vec::new()));
        let _held = pool.acquire(&peak, LoginChannel::Remote);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let releaser = {
            let (pool, peak, order) = (Arc::clone(&pool), Arc::clone(&peak), Arc::clone(&order));
            std::thread::spawn(move || {
                let first = pool.acquire(&peak, LoginChannel::Remote);
                ready_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                drop(first);
                let _again = pool.acquire(&peak, LoginChannel::Remote);
                order.lock().unwrap().push("releaser");
            })
        };
        ready_rx.recv().unwrap();
        let waiter = {
            let (pool, peak, order) = (Arc::clone(&pool), Arc::clone(&peak), Arc::clone(&order));
            std::thread::spawn(move || {
                let _p = pool.acquire(&peak, LoginChannel::Remote);
                order.lock().unwrap().push("waiter");
            })
        };
        wait_until("the waiter queues", || pool.stats().waiting == 1);
        go_tx.send(()).unwrap();
        waiter.join().unwrap();
        releaser.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["waiter", "releaser"]);
    }

    /// CT-AUZ-04 (the starvation fix). ALLOW: an uncontended attempt takes a permit at once, and under contention
    /// from 8 callers the pool still never holds more than [`HASH_PERMITS`], uses both, and serves every attempt.
    #[test]
    fn fifo_keeps_the_cap_and_an_uncontended_attempt_takes_a_permit_at_once() {
        let pool = Arc::new(HashPermitPool::new());
        let peak = Arc::new(AtomicU64::new(0));
        {
            let _p = pool.acquire(&peak, LoginChannel::Remote);
            assert_eq!(
                pool.stats(),
                HashPoolStats {
                    in_flight: 1,
                    waiting: 0,
                    peak_in_flight: 1
                }
            );
        }
        let now = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = Arc::new(AtomicU64::new(0));
        let callers: Vec<_> = (0..8)
            .map(|i| {
                let (pool, peak, now, most, served) = (
                    Arc::clone(&pool),
                    Arc::clone(&peak),
                    Arc::clone(&now),
                    Arc::clone(&most),
                    Arc::clone(&served),
                );
                std::thread::spawn(move || {
                    // one caller in four asks over the local socket, so both queues and their order are exercised
                    let channel = if i % 4 == 0 {
                        LoginChannel::LocalSocket
                    } else {
                        LoginChannel::Remote
                    };
                    for _ in 0..100 {
                        let _p = pool.acquire(&peak, channel);
                        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(n, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_micros(200));
                        now.fetch_sub(1, Ordering::SeqCst);
                        served.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for c in callers {
            c.join().unwrap();
        }
        assert_eq!(served.load(Ordering::SeqCst), 800);
        assert_eq!(most.load(Ordering::SeqCst), HASH_PERMITS);
        assert_eq!(
            pool.stats(),
            HashPoolStats {
                in_flight: 0,
                waiting: 0,
                peak_in_flight: HASH_PERMITS as u64
            }
        );
    }

    /// A holder that panics frees its permit on unwind, and the next ticket in line is served (the queue does not
    /// wedge behind it).
    #[test]
    fn a_holder_that_panics_frees_its_permit_to_the_next_in_line() {
        use std::sync::mpsc;
        let pool = Arc::new(HashPermitPool::new());
        let peak = Arc::new(AtomicU64::new(0));
        let _held = pool.acquire(&peak, LoginChannel::Remote);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let holder = {
            let (pool, peak) = (Arc::clone(&pool), Arc::clone(&peak));
            std::thread::spawn(move || {
                let _p = pool.acquire(&peak, LoginChannel::Remote);
                ready_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                panic!("holder panics while holding a hash permit");
            })
        };
        ready_rx.recv().unwrap();
        let waiter = {
            let (pool, peak) = (Arc::clone(&pool), Arc::clone(&peak));
            std::thread::spawn(move || drop(pool.acquire(&peak, LoginChannel::Remote)))
        };
        wait_until("the waiter queues", || pool.stats().waiting == 1);
        go_tx.send(()).unwrap();
        assert!(holder.join().is_err());
        waiter.join().unwrap();
        assert_eq!(pool.stats().in_flight, 1);
        assert_eq!(pool.stats().waiting, 0);
    }

    /// S1.18 (nv-stx7's ruling: the product realm's normaliser is the node realm's): `canonical_login` and
    /// `LoginName::new` agree on every input. PRESERVE: accepted names come back byte for byte (no folding or
    /// trimming). DENY: each refused name is refused by both, with the same error, which names no input byte.
    #[test]
    fn s118_canonical_login_is_the_node_realm_normaliser() {
        let longest = "a".repeat(64);
        let accepted = [
            "root",
            "a",
            "0",
            "tenant-root.1",
            "x_y",
            "9.-_",
            longest.as_str(),
        ];
        for s in accepted {
            let c = canonical_login(s).unwrap();
            assert_eq!(c, LoginName::new(s).unwrap());
            assert_eq!(c.as_str().as_bytes(), s.as_bytes());
        }
        let too_long = "a".repeat(65);
        let refused = [
            "",
            "Root",
            "ROOT",
            " root",
            "root ",
            ".root",
            "-root",
            "_root",
            "ro ot",
            "root\0",
            "r\u{f6}ot",
            "root@x",
            "ro/ot",
            too_long.as_str(),
        ];
        for s in refused {
            let c = canonical_login(s).unwrap_err();
            let n = LoginName::new(s).unwrap_err();
            assert_eq!(c, n, "{s:?}");
            assert_eq!(c, AuthError::InvalidInput);
            if !s.is_empty() {
                assert!(
                    !format!("{c:?} {c}").contains(s),
                    "the error names the input"
                );
            }
        }
    }

    /// S1.18 (owed to nv-stx7): a login name's `Debug` is its length only. DENY: no byte of the name in the output
    /// (alone or inside a containing value's `Debug`). ALLOW: the length is there, so a diagnostic still tells names
    /// of different lengths apart.
    #[test]
    fn s118_login_name_debug_is_its_length_only() {
        let n = LoginName::new("zq-tenant-root.7").unwrap();
        let printed = format!("{n:?}");
        assert_eq!(printed, "LoginName(len=16)");
        let nested = format!("{:?}", (Some(&n), [&n]));
        assert!(!nested.contains("zq-tenant-root"), "{nested}");
        assert!(!nested.contains("tenant"), "{nested}");
        assert_eq!(
            format!("{:?}", LoginName::new("a").unwrap()),
            "LoginName(len=1)"
        );
    }
}
