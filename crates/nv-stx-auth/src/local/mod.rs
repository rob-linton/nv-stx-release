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
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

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

/// How long before a request's deadline its wait for a hash permit ends (CT-AUZ-04 follow-up): the time left for the
/// one Argon2id computation (~0.35 s on a contended x86 builder at `PasswordPolicy::DEFAULT`) and the answer after it,
/// so that a login the queue cannot serve in time is answered by the request deadline instead of dropped at it.
pub const PERMIT_DEADLINE_MARGIN: Duration = Duration::from_secs(2);

/// The permit deadline of a request whose own deadline is `request_deadline`: [`PERMIT_DEADLINE_MARGIN`] before it.
///
/// `request_deadline` must be the server's own deadline for the request (its accept instant plus its fixed request
/// deadline), never a value derived from anything the client sends (a header, a body field, a timeout hint): a client
/// that could move it could hold a queue place longer or skip the queue's refusal.
#[must_use]
pub fn permit_deadline(request_deadline: Instant) -> Instant {
    // `checked_sub` fails only within the margin of the clock's origin, where the deadline itself is the bound left
    request_deadline
        .checked_sub(PERMIT_DEADLINE_MARGIN)
        .unwrap_or(request_deadline)
}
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

/// (S4.10 P2 (c); SEAM-14 §3.4) What proves a password set by [`LocalAccountAuthenticator::set_password`].
pub enum ChangeProof {
    /// An administrative reset's one-time token (§3.4 "Administrative reset"): its locator and the SHA-256 of its secret
    /// half, from [`crate::token::parse_reset`]. The token text itself never reaches the store.
    Reset {
        /// The row the token names.
        locator: crate::token::ResetLocator,
        /// SHA-256 of the token's secret half.
        token_hash: crate::token::TokenHash,
    },
}

impl fmt::Debug for ChangeProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the hash
        f.write_str("ChangeProof::Reset")
    }
}

/// (S4.10 P2 (c)) A store that sets a password under a [`ChangeProof`]: the product realm's, through CP-019's redeem.
pub trait PasswordChangeStore: LocalCredentialStore {
    /// Consumes `proof` for `principal` and sets `verifier` as its password in one transaction: the credential's new
    /// generation, or `None` when the proof does not stand (one answer for every cause: unknown, expired, used,
    /// superseded, another principal's, a wrong secret).
    ///
    /// # Errors
    /// `AUZ_TIME_UNTRUSTED` or `AUZ_DEPENDENCY_UNAVAILABLE` as [`AuthError`]; nothing was set.
    fn redeem_reset(
        &self,
        proof: &ChangeProof,
        verifier: &PhcString,
    ) -> Result<Option<CredentialGeneration>, AuthError>;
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
    /// Permits ever taken: one per attempt served, never one for an attempt whose deadline passed.
    pub taken: u64,
    /// Waits that ended at their deadline with no permit (each left the queue).
    pub timed_out: u64,
}

struct PermitState {
    in_flight: usize,
    /// Local-socket attempts waiting for a permit; while any waits, no remote attempt takes one (§3.5.1).
    local_waiting: usize,
    /// Every attempt waiting for a permit (counters only).
    waiting: usize,
    peak: usize,
    /// The next local-socket ticket to hand out, and the oldest local-socket ticket not yet served nor abandoned: the
    /// local queue is `local_served..local_next` less `local_abandoned`, its length `local_waiting`.
    local_next: u64,
    local_served: u64,
    /// Local-socket tickets above `local_served` whose wait ended at its deadline. The head never rests on one: it
    /// skips them as it advances, so an abandoned place never wedges the queue behind it.
    local_abandoned: BTreeSet<u64>,
    /// The same three for remote attempts.
    remote_next: u64,
    remote_served: u64,
    remote_abandoned: BTreeSet<u64>,
    /// Counters only: permits taken, and waits that ended at their deadline.
    taken: u64,
    timed_out: u64,
}

/// Moves a queue's head past the abandoned tickets it now rests on, dropping them from the set.
fn skip_abandoned(served: &mut u64, abandoned: &mut BTreeSet<u64>) {
    while abandoned.remove(served) {
        *served += 1;
    }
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
///
/// A wait may carry a deadline (CT-AUZ-04 follow-up: the request's deadline less [`PERMIT_DEADLINE_MARGIN`]). A
/// waiter still unserved at its deadline leaves the queue: it takes no permit, its ticket is marked abandoned and the
/// head skips it, so the attempts behind it move up a place and the next live ticket is served by the next freed
/// permit, with no extra wait.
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
                local_abandoned: BTreeSet::new(),
                remote_next: 0,
                remote_served: 0,
                remote_abandoned: BTreeSet::new(),
                taken: 0,
                timed_out: 0,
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
            taken: s.taken,
            timed_out: s.timed_out,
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
    /// Waits, first come first served within `channel`, for a permit, with no deadline.
    fn acquire(&self, peak: &AtomicU64, channel: LoginChannel) -> PermitGuard<'_> {
        let local = channel == LoginChannel::LocalSocket;
        let (mut s, ticket) = self.enqueue(local);
        // Nothing in this loop unwinds (the wait's poison is taken over, `may_take` cannot panic), so a queued ticket
        // is always served: a waiter never leaves its place empty and wedges the queue behind it
        while !may_take(&s, local, ticket) {
            s = self
                .freed
                .wait(s)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        self.take(s, local, peak)
    }

    /// [`acquire`](Self::acquire), but the wait ends at `deadline`: `None` if no permit was taken by then.
    ///
    /// A deadline already passed takes no ticket and answers at once. A waiter whose deadline passes leaves the queue
    /// (its ticket abandoned, the counters adjusted, the others woken) under the same lock a release takes, so a permit
    /// freed at the instant the deadline fires is either taken by this waiter (re-checked first) or left for the next
    /// ticket, never lost: only a take moves `in_flight` up.
    fn acquire_until(
        &self,
        peak: &AtomicU64,
        channel: LoginChannel,
        deadline: Instant,
    ) -> Option<PermitGuard<'_>> {
        if Instant::now() >= deadline {
            return None;
        }
        let local = channel == LoginChannel::LocalSocket;
        let (mut s, ticket) = self.enqueue(local);
        // As in `acquire`, nothing here unwinds: the ticket is either served or abandoned, never left in the queue
        loop {
            if may_take(&s, local, ticket) {
                return Some(self.take(s, local, peak));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.abandon(&mut s, local, ticket);
                return None;
            }
            s = match self.freed.wait_timeout(s, left) {
                Ok((s, _)) => s,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    /// Draws this attempt's ticket in its channel's queue and counts it waiting.
    fn enqueue(&self, local: bool) -> (std::sync::MutexGuard<'_, PermitState>, u64) {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        (s, ticket)
    }

    /// Takes a permit for the head ticket of its channel (the caller checked `may_take`), and moves the head on.
    fn take(
        &self,
        mut s: std::sync::MutexGuard<'_, PermitState>,
        local: bool,
        peak: &AtomicU64,
    ) -> PermitGuard<'_> {
        let st = &mut *s;
        if local {
            st.local_waiting -= 1;
            st.local_served += 1;
            skip_abandoned(&mut st.local_served, &mut st.local_abandoned);
        } else {
            st.remote_served += 1;
            skip_abandoned(&mut st.remote_served, &mut st.remote_abandoned);
        }
        st.waiting -= 1;
        st.in_flight += 1;
        st.taken += 1;
        st.peak = st.peak.max(st.in_flight);
        if st.waiting > 0 && st.in_flight < HASH_PERMITS {
            // the next ticket in line (or the remote queue this local attempt held back) may have re-checked before
            // this take and gone back to sleep while a permit is still free
            self.freed.notify_all();
        }
        peak.fetch_max(st.in_flight as u64, Ordering::Relaxed);
        PermitGuard(self)
    }

    /// Takes `ticket` out of its queue at its deadline: it is marked abandoned (or, at the head, skipped at once), the
    /// waiting counts drop, and every waiter re-checks, since the head or the local-before-remote rule may have moved.
    fn abandon(&self, s: &mut PermitState, local: bool, ticket: u64) {
        if local {
            s.local_waiting -= 1;
            s.local_abandoned.insert(ticket);
            skip_abandoned(&mut s.local_served, &mut s.local_abandoned);
        } else {
            s.remote_abandoned.insert(ticket);
            skip_abandoned(&mut s.remote_served, &mut s.remote_abandoned);
        }
        s.waiting -= 1;
        s.timed_out += 1;
        self.freed.notify_all();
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
    /// A host serving a request under a deadline calls [`verify_by`](Self::verify_by) instead.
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

    /// [`verify`](Self::verify) whose wait for a hash permit ends at `permit_by` (CT-AUZ-04 follow-up).
    ///
    /// `permit_by` is [`permit_deadline`] of the server's own request deadline, never anything the client sends. An
    /// attempt not served by then is [`deadline_refusal`](Self::deadline_refusal): it leaves the queue, and looks up,
    /// computes and records nothing, so the answer is the same whatever the login and password.
    ///
    /// # Errors
    /// As [`verify`](Self::verify), plus the deadline refusal.
    pub fn verify_by(
        &self,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
        permit_by: Instant,
    ) -> Result<LocalVerified, AuthError> {
        let Some(_permit) = self
            .permits
            .acquire_until(&self.peak, LoginChannel::Remote, permit_by)
        else {
            return Err(Self::deadline_refusal());
        };
        self.verify_held(realm, login, secret)
    }

    /// The answer to an attempt whose hash-permit wait reached its deadline: `AUZ_DEPENDENCY_UNAVAILABLE` (SEAM-14 §6;
    /// SEAM-20 kind `dependency_unavailable`, retry `backoff`, effect `none`, HTTP 503). The authenticator's hash
    /// capacity is the dependency that was not available in time; nothing was looked up, computed or counted, so a
    /// retry is safe and the answer names no account (INV-AUZ-41). It is not `AUZ_RATE_LIMITED`, the per-account
    /// throttle's answer, which a host audits as `mgt.session.login_throttled`.
    #[must_use]
    pub const fn deadline_refusal() -> AuthError {
        AuthError::DependencyUnavailable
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
        self.login_until(limiter, attempt, realm, login, secret, now, None)
    }

    /// [`login`](Self::login) whose wait for a hash permit ends at `permit_by` (CT-AUZ-04 follow-up), so a request the
    /// queue cannot serve in time is answered by its deadline instead of being dropped at it.
    ///
    /// - `permit_by` is [`permit_deadline`] of the server's own request deadline (its accept instant plus its fixed
    ///   request deadline), never a value taken from a header, a body field or anything else the client sends.
    /// - An attempt whose `permit_by` has passed on arrival, or passes while it waits, is
    ///   [`deadline_refusal`](Self::deadline_refusal): no lookup, no computation, nothing counted or reset in the
    ///   throttle, and no queue place kept. The answer is the same for every login and password (INV-AUZ-41), checked
    ///   before the throttle so a throttled name answers alike.
    /// - `permit_by` is read on the real monotonic clock, which the permit wait uses; `now` stays the throttle's.
    /// - Otherwise exactly [`login`](Self::login).
    #[allow(clippy::too_many_arguments)] // `login`'s arguments plus the deadline
    pub fn login_by(
        &self,
        limiter: &AttemptLimiter,
        attempt: &Attempt<'_>,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
        now: &dyn Fn() -> Instant,
        permit_by: Instant,
    ) -> LoginOutcome {
        self.login_until(limiter, attempt, realm, login, secret, now, Some(permit_by))
    }

    #[allow(clippy::too_many_arguments)] // `login_by`'s, the deadline optional
    fn login_until(
        &self,
        limiter: &AttemptLimiter,
        attempt: &Attempt<'_>,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
        now: &dyn Fn() -> Instant,
        permit_by: Option<Instant>,
    ) -> LoginOutcome {
        let refused = || LoginOutcome {
            result: Err(Self::deadline_refusal()),
            audit: Vec::new(),
        };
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
        // SEAM-14 INV-AUZ-41: a request out of time is one answer for every name, throttled or not, with nothing done
        if permit_by.is_some_and(|by| Instant::now() >= by) {
            return refused();
        }
        // SEAM-14 INV-AUZ-41: the throttle is checked before a hash permit is taken (§3.5.1 "Hash permits")
        if let Err(t) = limiter.check(attempt, now()) {
            return LoginOutcome {
                result: Err(t.into()),
                audit: Vec::new(),
            };
        }
        let permit = match permit_by {
            None => self.permits.acquire(&self.peak, attempt.channel()),
            Some(by) => match self
                .permits
                .acquire_until(&self.peak, attempt.channel(), by)
            {
                Some(p) => p,
                // left the queue at its deadline: nothing looked up, computed or recorded in the throttle
                None => return refused(),
            },
        };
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

impl<S: PasswordChangeStore> LocalAccountAuthenticator<S> {
    /// (S4.10 P2 (c); SEAM-14 §3.4) Sets `principal`'s password to `new` under `proof`: one hash permit, exactly one
    /// Argon2id computation of `new` under the current policy, then one store call that consumes the proof and writes
    /// the verifier in one transaction. A proof that does not stand costs the same as one that does, and answers one
    /// `AUZ_TOKEN_INVALID` whatever the cause (INV-AUZ-41). The caller checks the throttle first (§3.5.1) and gives `new`
    /// through [`SecretBytes::new_password`] (15-256 bytes of UTF-8); the bundled blocklist is owed.
    ///
    /// # Errors
    /// [`AuthError::TokenInvalid`] (the proof names another principal, or the store refused it);
    /// [`AuthError::TimeUntrusted`]; [`AuthError::DependencyUnavailable`] (no hash, or the store failed).
    pub fn set_password(
        &self,
        principal: PrincipalId,
        new: &SecretBytes,
        proof: &ChangeProof,
    ) -> Result<CredentialGeneration, AuthError> {
        let ChangeProof::Reset { locator, .. } = proof;
        // SEAM-14 INV-AUZ-15: the proof names the principal whose password it sets, never another
        if locator.principal != *principal.as_bytes() {
            return Err(AuthError::TokenInvalid);
        }
        let _permit = self.permits.acquire(&self.peak, LoginChannel::Remote);
        self.computed.fetch_add(1, Ordering::Relaxed);
        let verifier = self
            .policy
            .hash(new)
            .map_err(|_| AuthError::DependencyUnavailable)?;
        // SEAM-14 INV-AUZ-41: one answer for every refused proof
        self.store
            .redeem_reset(proof, &verifier)?
            .ok_or(AuthError::TokenInvalid)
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
            local_abandoned: BTreeSet::new(),
            remote_next: 1,
            remote_served: 0,
            remote_abandoned: BTreeSet::new(),
            taken: 0,
            timed_out: 0,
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
    /// (Deadline follow-up) Beside them 4 more callers wait with a 300 µs deadline each time, so abandoned tickets sit
    /// in both queues throughout: the cap still holds, every attempt of the 8 is still served, and every permit taken
    /// is an attempt served (`taken` = served; a timed-out wait takes none).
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
                    peak_in_flight: 1,
                    taken: 1,
                    timed_out: 0,
                }
            );
        }
        let now = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = Arc::new(AtomicU64::new(0));
        let hurried_served = Arc::new(AtomicU64::new(0));
        let hurried_out = Arc::new(AtomicU64::new(0));
        let callers: Vec<_> = (0..12)
            .map(|i| {
                let (pool, peak, now, most, served, hurried_served, hurried_out) = (
                    Arc::clone(&pool),
                    Arc::clone(&peak),
                    Arc::clone(&now),
                    Arc::clone(&most),
                    Arc::clone(&served),
                    Arc::clone(&hurried_served),
                    Arc::clone(&hurried_out),
                );
                std::thread::spawn(move || {
                    // one caller in four asks over the local socket, so both queues and their order are exercised
                    let channel = if i % 4 == 0 {
                        LoginChannel::LocalSocket
                    } else {
                        LoginChannel::Remote
                    };
                    for _ in 0..100 {
                        let _p = if i < 8 {
                            pool.acquire(&peak, channel)
                        } else {
                            let by = Instant::now() + std::time::Duration::from_micros(300);
                            let Some(p) = pool.acquire_until(&peak, channel, by) else {
                                hurried_out.fetch_add(1, Ordering::SeqCst);
                                continue;
                            };
                            hurried_served.fetch_add(1, Ordering::SeqCst);
                            p
                        };
                        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(n, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_micros(200));
                        now.fetch_sub(1, Ordering::SeqCst);
                        if i < 8 {
                            served.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for c in callers {
            c.join().unwrap();
        }
        let (hs, ho) = (
            hurried_served.load(Ordering::SeqCst),
            hurried_out.load(Ordering::SeqCst),
        );
        assert_eq!(served.load(Ordering::SeqCst), 800);
        assert_eq!(hs + ho, 400);
        assert_eq!(most.load(Ordering::SeqCst), HASH_PERMITS);
        let end = pool.stats();
        assert_eq!(
            (end.in_flight, end.waiting, end.peak_in_flight, end.taken),
            (0, 0, HASH_PERMITS as u64, 1 + 800 + hs),
            "{end:?}"
        );
        // a deadline already passed on arrival is refused without queueing, so not every refusal left the queue
        assert!(end.timed_out <= ho, "{end:?}");
        // the queues are empty and hold no abandoned ticket: every one was skipped as its head passed
        let s = pool.state.lock().unwrap();
        assert!(s.local_abandoned.is_empty() && s.remote_abandoned.is_empty());
        assert_eq!(
            (s.local_served, s.remote_served),
            (s.local_next, s.remote_next)
        );
    }

    /// Holds both permits on two threads until `release` sends one `()` per holder; returns their handles.
    fn hold_both(
        pool: &Arc<HashPermitPool>,
        peak: &Arc<AtomicU64>,
    ) -> (
        Vec<std::thread::JoinHandle<()>>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        let holders = (0..HASH_PERMITS)
            .map(|_| {
                let (pool, peak, rx) = (Arc::clone(pool), Arc::clone(peak), Arc::clone(&rx));
                std::thread::spawn(move || {
                    let _p = pool.acquire(&peak, LoginChannel::Remote);
                    rx.lock().unwrap().recv().unwrap();
                })
            })
            .collect();
        wait_until("both permits are held", || {
            pool.stats().in_flight == HASH_PERMITS as u64
        });
        (holders, tx)
    }

    /// CT-AUZ-04 deadline follow-up. DENY: a waiter whose deadline passes gets no permit, at (not before) its deadline,
    /// and leaves the queue (waiting 0, `timed_out` 1, no permit taken). PRESERVE: the queue behind it is not wedged:
    /// the waiter queued after it takes the next freed permit, and the pool ends with both permits free.
    #[test]
    fn a_waiter_past_its_deadline_leaves_the_queue_and_the_next_is_served() {
        let pool = Arc::new(HashPermitPool::new());
        let peak = Arc::new(AtomicU64::new(0));
        let (holders, release) = hold_both(&pool, &peak);
        let late = {
            let (pool, peak) = (Arc::clone(&pool), Arc::clone(&peak));
            std::thread::spawn(move || {
                let asked = Instant::now();
                let by = asked + std::time::Duration::from_secs(1);
                let got = pool
                    .acquire_until(&peak, LoginChannel::Remote, by)
                    .is_some();
                (got, Instant::now() >= by)
            })
        };
        wait_until("the late waiter queues", || pool.stats().waiting == 1);
        let next = {
            let (pool, peak) = (Arc::clone(&pool), Arc::clone(&peak));
            std::thread::spawn(move || drop(pool.acquire(&peak, LoginChannel::Remote)))
        };
        wait_until("the next waiter queues", || pool.stats().waiting == 2);
        assert_eq!(late.join().unwrap(), (false, true));
        let after = pool.stats();
        assert_eq!((after.waiting, after.timed_out, after.taken), (1, 1, 2));
        release.send(()).unwrap();
        next.join().unwrap();
        release.send(()).unwrap();
        for h in holders {
            h.join().unwrap();
        }
        let end = pool.stats();
        assert_eq!(
            (end.in_flight, end.waiting, end.taken, end.timed_out),
            (0, 0, 3, 1)
        );
    }

    /// CT-AUZ-04 deadline follow-up (XO). After N waiters time out in a queue, the next live waiter is the queue's
    /// head before any permit is freed (no extra wait: the first freed permit is its), and abandoned tickets never take
    /// a permit: `taken` counts only served attempts. FIFO holds with abandoned tickets between live ones, in both
    /// channels, and a timed-out local-socket waiter stops holding remote attempts back.
    #[test]
    fn abandoned_tickets_never_take_a_permit_and_fifo_holds_around_them() {
        const N: u64 = 5;
        let pool = Arc::new(HashPermitPool::new());
        let peak = Arc::new(AtomicU64::new(0));
        let (holders, release) = hold_both(&pool, &peak);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut live = Vec::new();
        // queue, in order: W1, N timing-out remote waiters, a timing-out local one, W2, more timing-out, W3
        let short = || Instant::now() + std::time::Duration::from_secs(1);
        let mut queued = 0;
        let enqueue_live = |name: &'static str, live: &mut Vec<_>, queued: &mut u64| {
            let (p, pk, o) = (Arc::clone(&pool), Arc::clone(&peak), Arc::clone(&order));
            live.push(std::thread::spawn(move || {
                let _p = p.acquire(&pk, LoginChannel::Remote);
                o.lock().unwrap().push(name);
            }));
            *queued += 1;
            let q = *queued;
            wait_until("a live waiter queues", || pool.stats().waiting == q);
        };
        let mut timing_out = Vec::new();
        let enqueue_hurried = |channel, timing_out: &mut Vec<_>, queued: &mut u64| {
            let (p, pk) = (Arc::clone(&pool), Arc::clone(&peak));
            let by = short();
            timing_out.push(std::thread::spawn(move || {
                p.acquire_until(&pk, channel, by).is_none()
            }));
            *queued += 1;
            let q = *queued;
            wait_until("a hurried waiter queues", || pool.stats().waiting == q);
        };
        enqueue_live("w1", &mut live, &mut queued);
        for _ in 0..N {
            enqueue_hurried(LoginChannel::Remote, &mut timing_out, &mut queued);
        }
        enqueue_hurried(LoginChannel::LocalSocket, &mut timing_out, &mut queued);
        enqueue_live("w2", &mut live, &mut queued);
        for _ in 0..N {
            enqueue_hurried(LoginChannel::Remote, &mut timing_out, &mut queued);
        }
        enqueue_live("w3", &mut live, &mut queued);
        for t in timing_out {
            assert!(t.join().unwrap(), "a hurried waiter took a permit");
        }
        let s = pool.stats();
        assert_eq!((s.waiting, s.timed_out, s.taken), (3, 2 * N + 1, 2));
        {
            // W1 (remote ticket 2, after the two holders' 0 and 1) is the head; the local queue is empty again
            let st = pool.state.lock().unwrap();
            assert_eq!((st.remote_served, st.local_waiting), (2, 0));
            assert!(st.local_abandoned.is_empty());
            assert!(may_take(
                &PermitState {
                    in_flight: 1,
                    ..clone_state(&st)
                },
                false,
                2
            ));
        }
        for _ in 0..HASH_PERMITS {
            release.send(()).unwrap();
        }
        for h in holders.into_iter().chain(live) {
            h.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), ["w1", "w2", "w3"]);
        let end = pool.stats();
        assert_eq!(
            (end.in_flight, end.waiting, end.taken, end.timed_out),
            (0, 0, 2 + 3, 2 * N + 1)
        );
        let st = pool.state.lock().unwrap();
        assert!(st.remote_abandoned.is_empty() && st.local_abandoned.is_empty());
    }

    /// A copy of the counters `may_take` reads (the sets are not needed by it).
    fn clone_state(s: &PermitState) -> PermitState {
        PermitState {
            in_flight: s.in_flight,
            local_waiting: s.local_waiting,
            waiting: s.waiting,
            peak: s.peak,
            local_next: s.local_next,
            local_served: s.local_served,
            local_abandoned: BTreeSet::new(),
            remote_next: s.remote_next,
            remote_served: s.remote_served,
            remote_abandoned: BTreeSet::new(),
            taken: s.taken,
            timed_out: s.timed_out,
        }
    }

    /// CT-AUZ-04 deadline follow-up (nv-stx7). No permit leaks at the edge: over many rounds, waiters' deadlines fire
    /// at the instant the holders release (both scheduled for the same moment). Each permit freed then is taken by a
    /// waiter (which is served) or left for the next ticket, never lost: every live waiter is served, a timed-out one
    /// takes nothing, at most [`HASH_PERMITS`] are ever held, permits taken equal attempts served, and the pool ends
    /// each round with both permits free and nobody waiting.
    #[test]
    #[allow(clippy::print_stderr)] // reports how the edge fell in the run log
    fn a_deadline_firing_at_a_release_never_loses_a_permit() {
        const ROUNDS: u64 = 300;
        let pool = Arc::new(HashPermitPool::new());
        let peak = Arc::new(AtomicU64::new(0));
        let now = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut edge_served, mut out) = (0u64, 0u64);
        for round in 0..ROUNDS {
            let (holders, release) = hold_both(&pool, &peak);
            let edge = Instant::now() + std::time::Duration::from_millis(3);
            // 4 hurried waiters whose deadline is the release instant, 2 live ones, interleaved
            let waiters: Vec<_> = (0..6u64)
                .map(|i| {
                    let (pool, peak, now, most) = (
                        Arc::clone(&pool),
                        Arc::clone(&peak),
                        Arc::clone(&now),
                        Arc::clone(&most),
                    );
                    std::thread::spawn(move || {
                        let channel = if (i + round) % 5 == 0 {
                            LoginChannel::LocalSocket
                        } else {
                            LoginChannel::Remote
                        };
                        // a live waiter's deadline is far off: a lost permit shows as its None, not as a hang
                        let live = i % 3 == 2;
                        let by = if live {
                            Instant::now() + std::time::Duration::from_secs(10)
                        } else {
                            edge
                        };
                        let Some(_p) = pool.acquire_until(&peak, channel, by) else {
                            return (live, false);
                        };
                        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(n, Ordering::SeqCst);
                        now.fetch_sub(1, Ordering::SeqCst);
                        (live, true)
                    })
                })
                .collect();
            let wait = edge.saturating_duration_since(Instant::now());
            std::thread::sleep(wait);
            for _ in 0..HASH_PERMITS {
                release.send(()).unwrap();
            }
            for h in holders {
                h.join().unwrap();
            }
            for w in waiters {
                match w.join().unwrap() {
                    (true, got) => assert!(got, "round {round}: a live waiter was never served"),
                    (false, true) => edge_served += 1,
                    (false, false) => out += 1,
                }
            }
            let s = pool.stats();
            assert_eq!((s.in_flight, s.waiting), (0, 0), "round {round}: {s:?}");
            // permits taken = the holders' 2 a round + every attempt served; a timed-out wait took none
            assert_eq!(
                s.taken,
                (round + 1) * 2 + (round + 1) * 2 + edge_served,
                "round {round}: {s:?}"
            );
            // a hurried waiter that arrives after the edge is refused without queueing, so `timed_out` may be lower
            assert!(s.timed_out <= out, "round {round}: {s:?}");
        }
        assert_eq!(edge_served + out, ROUNDS * 4);
        assert!(most.load(Ordering::SeqCst) <= HASH_PERMITS);
        eprintln!(
            "CT-AUZ-04 deadline edge: {ROUNDS} rounds; hurried waiters served at the edge {edge_served}, timed out {out}"
        );
        let st = pool.state.lock().unwrap();
        assert!(st.remote_abandoned.is_empty() && st.local_abandoned.is_empty());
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

    /// (S4.10 P2 (c)) `set_password`: DENY a proof naming another principal (no hash, no store call) and a proof the
    /// store refuses (one `AUZ_TOKEN_INVALID` after the one hash, the verifier a real Argon2id of the new password);
    /// ALLOW the store's new generation.
    #[test]
    fn p2c_set_password_hashes_once_and_answers_one_refusal() {
        use nv_stx_types::id::ClusterId;
        struct Resets(Mutex<Vec<String>>, Option<u64>);
        impl LocalCredentialStore for Resets {
            fn store_scope(&self) -> AuthorityScope {
                AuthorityScope::Cluster(ClusterId::from_bytes([3; 16]).unwrap())
            }
            fn lookup(
                &self,
                _: RealmId,
                _: &LoginName,
            ) -> Result<Option<LocalCredentialRecord>, StoreError> {
                Ok(None)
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
        impl PasswordChangeStore for Resets {
            fn redeem_reset(
                &self,
                _: &ChangeProof,
                verifier: &PhcString,
            ) -> Result<Option<CredentialGeneration>, AuthError> {
                self.0.lock().unwrap().push(verifier.as_str().to_owned());
                Ok(self.1.and_then(CredentialGeneration::new))
            }
        }
        let policy = PasswordPolicy::new(19_456, 2, 1).unwrap();
        let p = PrincipalId::from_bytes([0xA1; 16]).unwrap();
        let proof = |principal: [u8; 16]| ChangeProof::Reset {
            locator: crate::token::ResetLocator {
                tenant: [0x0E; 16],
                principal,
                credential: [0x25; 16],
            },
            token_hash: crate::token::TokenHash::from_bytes([0x77; 32]),
        };
        let new = SecretBytes::new_password(b"correct horse battery staple").unwrap();
        for (answer, want) in [(None, Err(AuthError::TokenInvalid)), (Some(5), Ok(5))] {
            let auth =
                LocalAccountAuthenticator::new(Resets(Mutex::new(Vec::new()), answer), policy)
                    .unwrap();
            let before = auth.hash_stats().computed;
            assert_eq!(
                auth.set_password(p, &new, &proof([0xB1; 16])),
                Err(AuthError::TokenInvalid)
            );
            assert_eq!(
                auth.hash_stats().computed,
                before,
                "another principal: no hash"
            );
            assert!(auth.store().0.lock().unwrap().is_empty());
            let got = auth.set_password(p, &new, &proof([0xA1; 16]));
            assert_eq!(got.map(CredentialGeneration::get), want);
            assert_eq!(auth.hash_stats().computed, before + 1);
            let written = auth.store().0.lock().unwrap().clone();
            assert_eq!(written.len(), 1, "one store call");
            let verifier = written.first().unwrap();
            assert_eq!(
                policy.verify(&PhcString::from_stored(verifier.clone()), &new),
                Verified::Match {
                    needs_rehash: false
                }
            );
        }
    }
}
