//! `console.api` (SEAM-12 0x0050, TLS policy `tls.console`; WP-D0-10 slice 1): the console administrators' login and
//! self view.
//!
//! - `POST /v1/auth/sessions` (SEAM-17 §3.10.2 `LoginRequest`, mechanism `local`): the console realm's local password
//!   login through SEAM-14's authenticator and attempt throttle. Every failure is one `AUZ_LOGIN_FAILED`; a success
//!   issues an unrestricted `ConsoleMgmt(<this console>)` session ([`Sessions::for_console`]).
//! - `GET /v1/me`: needs `Authorization: Bearer nvx1a_…` verified for `ConsoleMgmt(<this console>)` (SEAM-14
//!   INV-AUZ-49). A node's token, another console's, or any other scheme is the §3.8 401 `AUZ_TOKEN_INVALID`.
//! - `DELETE /v1/auth/sessions/current` (SEAM-17 §3.10.1; WP-D1-14 task 2, `nv-stxctl logout --authority console`):
//!   revokes the presented session and answers 204; the token is refused from then on.
//! - The device-authorization ceremony and the registry ([`enroll`], slice 2): create and redeem without a session,
//!   lookup, item, approve, deny and the registry with this console's session.
//! - The unattended enrollment grants ([`grants`], WP-D1-01 task 4): create, list, item and revoke with this console's
//!   session, unrestricted and not under `must_change`.
//! - Every other route needs the same session; a verified caller on an unknown route gets the concealed 404.
//! - Framing: one HTTP/1.1 request per connection (ALPN `http/1.1`), the head and the body at most 16 KiB each,
//!   `Content-Length` only; a request or handshake over [`REQUEST_DEADLINE`] is closed. At most [`MAX_CONNECTIONS`]
//!   connections (SEAM-12 §3.21 `mgmt` row). A connection that negotiates ALPN `h2` carries the card channel only
//!   ([`channel`], S1.9 C1b-1): until a channel stream is admitted it holds one of the connection permits and is
//!   closed at the deadline or after a refusal; an admitted session returns its permit and outlives the deadline.
//!
//! - Sign-in audit (SEAM-18 path C1, WP-D1-01 C1a; [`audit`]): a session issued is `mgt.session.created` in a store
//!   batch before the 201; a refused sign-in is `mgt.session.login_failed` or `_login_throttled`, folded per source and
//!   written off the answer path, the same record for an unknown name and a wrong password.
//!
//! Residuals of slice 1 (PR body): refresh and session listing; `must_change` is not enforced; the throttle's source
//! key is the interim peer-address
//! encoding the agent uses; the sessions are in memory, so a console restart ends them.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::AuthError;
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, LocalAccountAuthenticator, LocalCredentialStore,
    LoginChannel, LoginName, MECHANISM_LOCAL, PasswordPolicy, SecretBytes, permit_deadline,
};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, RevokeReason, Sessions,
    VerifiedSession,
};
use nv_stx_errors::map::problem::{
    CONCEALED_CODES, FieldError, Problem, ProblemReconcile, ProblemReconcileKind, ProblemRetry,
    http_status_for,
};
use nv_stx_errors::{ErrorCode, auz, err, mgt, registry};
use nv_stx_mgmt_api::auth::{
    CURRENT_SESSION_PATH, LOGIN_CREDENTIALS_PATH, LoginCredentialChange, LoginRequest,
    LoginResponse, ME_PATH, MeView, PrincipalRef, SESSIONS_PATH, Secret, SessionView,
};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::DomainError;
use nv_stx_types::id::{CredentialId, IdEntropy, PrincipalId, RequestId};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::store::{Accounts, ConsoleStore, WorkspaceResetKind};

pub(crate) mod actions;
pub(crate) mod admins;
pub(crate) mod audit;
pub(crate) mod cache_evict;
pub(crate) mod channel;
pub(crate) mod desired;
pub(crate) mod dev;
pub(crate) mod enroll;
pub(crate) mod grants;
pub(crate) mod groups;
pub(crate) mod import;
pub(crate) mod issuer;
pub(crate) mod jobs;
pub(crate) mod local;
pub(crate) mod operations;
pub(crate) mod packages;
pub(crate) mod profile;
pub(crate) mod role;
pub(crate) mod rollout;
pub(crate) mod sources;
pub(crate) mod trust;

/// The head and the body bound.
pub(crate) const MAX_HEAD_BYTES: usize = 16 * 1024;
/// The body bound.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024;
/// The deadline of one connection (handshake, request and answer).
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Connections served at once (SEAM-12 §3.21 `mgmt` row: 128).
pub(crate) const MAX_CONNECTIONS: usize = 128;
/// How often lapsed console sessions are expired and recorded.
pub(crate) const EXPIRY_SWEEP: Duration = Duration::from_secs(60);

/// Aborts its task when dropped (the server's own tasks, the expiry sweep and the deployment executor, end with it).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The password factor bit (SEAM-14 §3.6 `FactorSet` bit 0).
const FACTOR_PASSWORD: u16 = 1;

/// The OS CSPRNG as an ID entropy source (SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID, never zeros).
pub(crate) struct OsEntropy(pub(crate) SystemRandom);

impl IdEntropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        self.0.fill(out).map_err(|_| DomainError::InvalidId)
    }
}

pub(crate) fn entropy() -> OsEntropy {
    OsEntropy(SystemRandom::new())
}

/// The serving console: its store, login and sessions.
pub(crate) struct Console {
    store: Arc<ConsoleStore>,
    auth: LocalAccountAuthenticator<Accounts>,
    limiter: AttemptLimiter,
    sessions: Sessions<MemSessionStore>,
    origin: Instant,
    wall_origin_ms: u64,
    /// This console's public name: `console_identity` (§3.4.2), a SAN of its `console.api` certificate, the host of
    /// the `console_url` cards dial (SEAM-23 §3.1).
    name: PublicName,
    /// The device-management CA and the desired-state key (WP-D0-09 slice 3, PR 3a; [`issuer`]).
    issuer: issuer::Issuer,
    /// The channel's in-memory session table and heartbeat (S1.9 C1b-1; [`channel`]).
    pub(crate) channels: channel::Channels,
    /// The password policy new passwords are hashed under: new administrators' (WP-D1-01 T3; [`admins`]) and a
    /// changed one's (C1c).
    policy: PasswordPolicy,
    /// The package uploads and cache (WP-D1-14 slice 7; [`packages`]).
    packages: packages::Packages,
    /// The refused sign-ins' folds (SEAM-18 §3.7), failed and throttled.
    login_failed: std::sync::Mutex<audit::RefusalFold>,
    login_throttled: std::sync::Mutex<audit::RefusalFold>,
    /// The refused password changes' folds (C1c follow-up), failed and throttled: their own windows, the same caps.
    change_failed: std::sync::Mutex<audit::RefusalFold>,
    change_throttled: std::sync::Mutex<audit::RefusalFold>,
    /// `nvstx_console_enrollment_polls_total{answer}` ([`crate::metrics`]), counted by the redeem route.
    pub(crate) enrollment_polls: crate::metrics::EnrollmentPolls,
    /// `nvstx_console_enrollment_budget_events_total{budget}` ([`crate::metrics`]), counted by the create route.
    pub(crate) enrollment_budget: crate::metrics::EnrollmentBudget,
    /// A test's clock for the create's §3.4.6 budget windows only (Unix ms; 0 reads the system clock).
    #[cfg(test)]
    pub(crate) budget_clock_ms: std::sync::atomic::AtomicU64,
    /// A test's console-wide pending bound for the create (0 reads the 1024 constant), so the fair eviction is testable
    /// without 1024 creates.
    #[cfg(test)]
    pub(crate) pending_per_console_cap: std::sync::atomic::AtomicUsize,
    /// A test's console-wide ceiling of terminal authorizations and per-create prune bound for the create's retention
    /// (0 reads the 4096 and 64 constants), so the pruning is testable without thousands of creates.
    #[cfg(test)]
    pub(crate) terminal_ceiling_cap: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) prune_per_create_cap: std::sync::atomic::AtomicUsize,
    /// A test's clock for the retention TTL's age only (Unix ms; 0 reads the system clock): what a terminal record's
    /// expiry is compared with, never whether a record is terminal.
    #[cfg(test)]
    pub(crate) retention_clock_ms: std::sync::atomic::AtomicU64,
    /// A test's crash between an expiry's C1 record and its in-memory mark (the record is durable, the mark is not).
    #[cfg(test)]
    pub(crate) crash_after_expiry_record: std::sync::atomic::AtomicBool,
    /// A test's clock skew, added to the console's monotonic time (moves sessions past their deadlines).
    #[cfg(test)]
    pub(crate) skew_ms: std::sync::atomic::AtomicU64,
    /// The refused sign-in records' global ceiling ([`audit::REFUSAL_CEILING`]; a test lowers it).
    pub(crate) refusal_ceiling: std::sync::atomic::AtomicU64,
    /// `core_upgrade.reconnect_timeout_s` (SEAM-23 §3.26; WP-D1-02 task 6): 600 s unless `serve` was given another
    /// value in 60-3 600 ([`rollout::upgrade`]).
    reconnect_timeout_s: std::sync::atomic::AtomicU64,
    /// The state directory, beneath which [`sources`] checks credential files (WP-D3-29 task 2).
    state_dir: std::path::PathBuf,
    /// The four console keys' P-256 points, taken once at `serve`, which no trust policy may list (SEAM-23
    /// INV-CON-48; [`crate::release_keys`]).
    release_points: crate::release_keys::ConsolePoints,
    /// The egress policy and resolver of [`import`]'s dial (WP-D3-29 task 2 slice 2, R6): always nv-stx-net's
    /// production pair outside tests; no configuration selects another.
    egress_policy: Arc<dyn nv_stx_net::egress::EgressPolicy>,
    resolver: Arc<dyn nv_stx_net::egress::Resolve>,
}

/// The console's public name and origin: `identity` is the host (a DNS name or an IP address), `origin` is
/// `https://<identity>:<port>` (an IPv6 address in brackets).
#[derive(Debug, Clone)]
pub(crate) struct PublicName {
    pub(crate) identity: String,
    pub(crate) origin: String,
}

impl std::fmt::Debug for Console {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Console")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl Console {
    /// The console's role byte (`store::ROLE_PDK` for a PDK console).
    pub(crate) fn role(&self) -> u8 {
        self.store.identity().role
    }

    /// The console's store, for tests that read or seed it beside the running API.
    #[cfg(test)]
    pub(crate) fn store(&self) -> &ConsoleStore {
        &self.store
    }

    /// Argon2id computations the console's authenticator started (tests: none for a refused-in-time sign-in).
    #[cfg(test)]
    pub(crate) fn hash_computed(&self) -> u64 {
        self.auth.hash_stats().computed
    }

    /// The session of access token `token`, verified as the router verifies a bearer (for tests that drive a handler
    /// past the route's action gate, to reach a check inside it).
    #[cfg(test)]
    pub(crate) fn session_for_test(&self, token: &str) -> Result<VerifiedSession, ErrorCode> {
        let standing = |p| self.standing(p);
        self.sessions
            .verify_access(token, &self.audience(), &standing, self.now_ms())
            .map_err(session_refusal)
    }

    /// The cached bytes' path of `artifact`, for tests that seed the package cache beside the running API.
    #[cfg(test)]
    pub(crate) fn cache_file(&self, artifact: &str) -> Option<std::path::PathBuf> {
        self.packages.cache_file(artifact)
    }

    /// The console over `store`, verifying passwords under `policy`, refusing trust policies that list one of
    /// `release_points`; `None` if the CSPRNG, the dummy verifier or the throttle key cannot be made.
    #[allow(clippy::too_many_arguments, reason = "the console's parts, one each")]
    pub(crate) fn new(
        store: Arc<ConsoleStore>,
        policy: PasswordPolicy,
        wall_origin_ms: u64,
        name: PublicName,
        issuer: issuer::Issuer,
        packages: packages::Packages,
        state_dir: std::path::PathBuf,
        release_points: crate::release_keys::ConsolePoints,
    ) -> Option<Self> {
        // SEAM-14 OD-AUZ-05: interim for consoles (see nv-stx-auth::session), a per-process boot ID, so a restart ends
        // every session
        let mut boot_id = [0u8; 16];
        SystemRandom::new().fill(&mut boot_id).ok()?;
        let console_id = store.identity().console_id;
        Some(Self {
            auth: LocalAccountAuthenticator::new(Accounts(Arc::clone(&store)), policy).ok()?,
            policy,
            limiter: AttemptLimiter::new().ok()?,
            sessions: Sessions::for_console(
                MemSessionStore::default(),
                console_id,
                boot_id,
                NodeLifetimes::DEFAULT,
            ),
            store,
            origin: Instant::now(),
            wall_origin_ms,
            name,
            issuer,
            channels: channel::Channels::new(),
            packages,
            login_failed: std::sync::Mutex::default(),
            login_throttled: std::sync::Mutex::default(),
            change_failed: std::sync::Mutex::default(),
            change_throttled: std::sync::Mutex::default(),
            enrollment_polls: crate::metrics::EnrollmentPolls::default(),
            enrollment_budget: crate::metrics::EnrollmentBudget::default(),
            #[cfg(test)]
            budget_clock_ms: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            pending_per_console_cap: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            terminal_ceiling_cap: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            prune_per_create_cap: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            retention_clock_ms: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            crash_after_expiry_record: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            skew_ms: std::sync::atomic::AtomicU64::new(0),
            refusal_ceiling: std::sync::atomic::AtomicU64::new(audit::REFUSAL_CEILING),
            reconnect_timeout_s: std::sync::atomic::AtomicU64::new(
                rollout::upgrade::RECONNECT_TIMEOUT_DEFAULT_S,
            ),
            // R8: a part file left by an interrupted import is never a staged artifact
            state_dir: {
                import::clean_staging(&state_dir);
                state_dir
            },
            release_points,
            // SEAM-12 INV-NET-28: the production policy and resolver, the only pair main can reach
            egress_policy: Arc::new(nv_stx_net::egress::ProductionPolicy),
            resolver: Arc::new(nv_stx_net::egress::SystemResolver),
        })
        // slice 3a R3: an import still pending at open was interrupted by a restart; it fails, and the console does not
        // start if that cannot be recorded. A store refused by the same-boot poison marker keeps the process up
        // without reading or writing its state (every handler answers 503 until a reboot replays it), so it is not
        // swept here: the sweep runs at the open that replays it.
        .filter(|c| {
            c.store.refused()
                || crate::store::import_op::sweep_interrupted(&c.store, enroll::now_ms()).is_ok()
        })
    }

    /// Test only: this console with another egress policy and resolver (the end-to-end import test's loopback server).
    #[cfg(test)]
    pub(crate) fn with_egress(
        mut self,
        policy: Arc<dyn nv_stx_net::egress::EgressPolicy>,
        resolver: Arc<dyn nv_stx_net::egress::Resolve>,
    ) -> Self {
        self.egress_policy = policy;
        self.resolver = resolver;
        self
    }

    /// The wall clock in Unix milliseconds (the console's system clock at start plus its monotonic time since).
    fn wall_ms(&self) -> u64 {
        self.wall_origin_ms.saturating_add(self.now_ms())
    }

    fn now_ms(&self) -> u64 {
        let t = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        #[cfg(test)]
        let t = t.saturating_add(self.skew_ms.load(std::sync::atomic::Ordering::SeqCst));
        t
    }

    fn audience(&self) -> Audience {
        Audience::ConsoleMgmt(self.store.identity().console_id)
    }

    fn wall(&self, mono_ms: u64) -> Option<Rfc3339Millis> {
        Rfc3339Millis::from_unix_millis(self.wall_origin_ms.saturating_add(mono_ms))
    }

    fn standing(
        &self,
        p: PrincipalId,
    ) -> Result<Option<PrincipalStanding>, nv_stx_auth::local::StoreError> {
        self.store.active_admin(p).map(|a| {
            a.map(|(_, generation)| PrincipalStanding {
                credential_generation: generation,
                policy_generation: 0,
            })
        })
    }

    /// Verifies `secret` for `login` from `source` (SEAM-14 §3.5.1 order). Blocking: one Argon2id computation.
    ///
    /// The wait for a hash permit ends at `permit_by`, [`permit_deadline`] of the connection's own deadline (its accept
    /// instant plus [`REQUEST_DEADLINE`], set in [`serve`] or the local socket's loop before any byte is read); no
    /// header, body field or other client input reaches it. Not served by then, the attempt is the authenticator's
    /// deadline refusal (`AUZ_DEPENDENCY_UNAVAILABLE`, 503), answered before the connection's deadline.
    fn login(
        &self,
        login: &LoginName,
        secret: &SecretBytes,
        source: &[u8],
        permit_by: Instant,
    ) -> Result<nv_stx_auth::local::LocalVerified, AuthError> {
        let realm = self.store.identity().realm;
        // SEAM-14 INV-AUZ-41: the throttle key is exactly the account verified
        let key = AccountKey {
            authority: self.auth.store().store_scope(),
            realm,
            mechanism: MECHANISM_LOCAL,
            login: login.as_str(),
        };
        let attempt = Attempt::account(key, source, LoginChannel::Remote)?;
        let outcome = self.auth.login_by(
            &self.limiter,
            &attempt,
            realm,
            login,
            secret,
            &Instant::now,
            permit_by,
        );
        for e in &outcome.audit {
            // the refused attempt itself is recorded by `login_refused` (mgt.session.login_throttled on C1)
            tracing::warn!(event = ?e, "console login throttle entered backoff");
        }
        outcome.result
    }

    /// Expires every console session whose idle or absolute deadline has passed (SEAM-18 `mgt.session.expired`, C1b):
    /// one C1 record per session in one store batch, then the in-memory mark, under the session lock, so a session is
    /// expired once. A session a C1 record already names (a crash between a record and its mark) gets no second record.
    /// Called by the sweep, by the first refused use and before each sign-in. Blocking: at most one store batch.
    pub(crate) fn expire_due(&self) -> usize {
        let console_id = self.store.console_id_bytes();
        let wall = self.wall_ms();
        let record = |events: &[nv_stx_auth::session::SessionEvent]| {
            let ids: Vec<[u8; 16]> = events
                .iter()
                .filter_map(|e| match e {
                    nv_stx_auth::session::SessionEvent::Expired { session_id, .. } => {
                        Some(*session_id.as_bytes())
                    }
                    _ => None,
                })
                .collect();
            let written = self.store.transact(|e| {
                let drafts: Vec<audit::Draft> = ids
                    .iter()
                    .filter(|s| !e.expired_sessions.contains(*s))
                    .map(|s| audit::session_expired(*s))
                    .collect();
                audit::records(e, console_id, wall, &drafts).map(|recs| (recs, ()))
            });
            #[cfg(test)]
            if self
                .crash_after_expiry_record
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return false;
            }
            if let Err(e) = &written {
                tracing::warn!(error = ?e, f.sessions = ids.len(), "console session expiry: the C1 audit records were not written; the sessions stay due");
            }
            written.is_ok()
        };
        self.sessions
            .expire_due(self.now_ms(), record)
            .unwrap_or_default()
    }

    /// Issues the `ConsoleMgmt` session of a verified login.
    fn issue(
        &self,
        v: &nv_stx_auth::local::LocalVerified,
        login: &LoginName,
    ) -> Option<LoginResponse> {
        // a lapsed session is recorded before the issue's table sweep could remove it unrecorded
        self.expire_due();
        let sid = CredentialId::generate(&mut entropy()).ok()?;
        let now = self.now_ms();
        let issued = self
            .sessions
            .issue(
                sid,
                v.principal_id,
                self.store.identity().realm,
                self.audience(),
                Assurance::new(1, FACTOR_PASSWORD).ok()?,
                PrincipalStanding {
                    credential_generation: v.generation,
                    policy_generation: 0,
                },
                now,
            )
            .ok()?;
        // the C1 path: mgt.session.created in its own store batch before the answer; an unwritten record ends the
        // session and the login answers no 2xx
        let draft = audit::session_created(*v.principal_id.as_bytes(), *sid.as_bytes());
        let console_id = self.store.console_id_bytes();
        let wall = self.wall_ms();
        if let Err(e) = self
            .store
            .transact(|e| audit::record(e, console_id, wall, &draft).map(|r| (vec![r], ())))
        {
            let _ = self.sessions.revoke(sid, RevokeReason::Administrative);
            tracing::warn!(error = ?e, f.session_id = %sid.to_text(), "console login: the C1 audit record was not written; the session is ended");
            return None;
        }
        let refresh = issued.refresh?;
        let l = NodeLifetimes::DEFAULT;
        Some(LoginResponse {
            access_token: Secret::new(issued.access.text()),
            refresh_token: Some(Secret::new(refresh.text())),
            session: self.session_view(
                sid,
                &v.principal_id,
                login,
                (
                    now,
                    now.saturating_add(l.access_ms()),
                    now.saturating_add(l.absolute_ms()),
                ),
            )?,
        })
    }

    fn refusal_fold(
        &self,
        r: audit::LoginRefusal,
        what: audit::Verifying,
    ) -> &std::sync::Mutex<audit::RefusalFold> {
        match (what, r) {
            (audit::Verifying::SignIn, audit::LoginRefusal::Failed) => &self.login_failed,
            (audit::Verifying::SignIn, audit::LoginRefusal::Throttled) => &self.login_throttled,
            (audit::Verifying::CredentialChange { .. }, audit::LoginRefusal::Failed) => {
                &self.change_failed
            }
            (audit::Verifying::CredentialChange { .. }, audit::LoginRefusal::Throttled) => {
                &self.change_throttled
            }
        }
    }

    /// Folds a refused sign-in from `source` and writes its C1 record when it opens the source's window (SEAM-18
    /// §3.7). Called off the answer path, so a refused sign-in's answer and timing never wait on the journal, and
    /// nothing in it depends on the login name or whether the account exists. Blocking: at most one store batch.
    pub(crate) fn login_refused(&self, r: audit::LoginRefusal, source: &[u8]) {
        self.verification_refused(r, audit::Verifying::SignIn, source);
    }

    /// Folds a refused password verification `what` (a sign-in, or an own password change's current password) from
    /// `source` and writes its C1 record when it opens the window: per-window cap, overflow record and the shared
    /// global ceiling (SEAM-18 §3.7; #1259). Blocking: at most one store batch.
    pub(crate) fn verification_refused(
        &self,
        r: audit::LoginRefusal,
        what: audit::Verifying,
        source: &[u8],
    ) {
        let fold = self.refusal_fold(r, what);
        let now = self.now_ms();
        let ceiling = self
            .refusal_ceiling
            .load(std::sync::atomic::Ordering::SeqCst);
        // past the ceiling every source folds into the overflow key: one record per kind per window
        let past = self
            .store
            .read(|e| e.refused_sign_ins >= ceiling)
            .unwrap_or(true);
        let Some((suppressed, overflow)) =
            fold.lock().ok().and_then(|mut f| f.note(source, now, past))
        else {
            return;
        };
        let draft = audit::refused(r, what, source, suppressed);
        let console_id = self.store.console_id_bytes();
        let wall = self.wall_ms();
        // the ceiling is read again under the store lock, in the batch it bounds; the marker is written once
        match self.store.transact(|e| {
            let at = e.refused_sign_ins >= ceiling;
            let mut drafts = Vec::new();
            if at && !e.refusal_ceiling_reached {
                drafts.push(audit::refusal_ceiling_reached(ceiling));
            }
            if !at || overflow {
                drafts.push(draft.clone());
            }
            let written = !at || overflow;
            audit::records(e, console_id, wall, &drafts).map(|recs| (recs, written))
        }) {
            Ok(true) => {}
            Ok(false) => {
                // a per-source window opened just as the ceiling tripped: its count joins the overflow key's
                if let Ok(mut f) = fold.lock() {
                    f.unwritten(source, suppressed, true);
                }
            }
            Err(e) => {
                // its count is carried into the next record, never dropped uncounted
                if let Ok(mut f) = fold.lock() {
                    f.unwritten(source, suppressed, overflow);
                }
                tracing::warn!(f.refusal = ?r, f.suppressed = suppressed, error = ?e, "refused console login: the C1 audit record was not written; its count is carried forward");
            }
        }
    }

    /// The SEAM-17 §3.10.2 view of a console session; `times` are (created, access expiry, absolute expiry).
    fn session_view(
        &self,
        sid: CredentialId,
        principal: &PrincipalId,
        login: &LoginName,
        times: (u64, u64, u64),
    ) -> Option<SessionView> {
        Some(SessionView {
            session_id: sid.to_text(),
            principal: PrincipalRef {
                principal_id: principal.to_text(),
                login: login.as_str().to_owned(),
            },
            issuer: format!(
                "nv-stx-console:{}",
                self.store.identity().console_id.to_text()
            ),
            audience: self.audience().text(),
            mechanism: MECHANISM_LOCAL.to_owned(),
            assurance: vec!["password".to_owned()],
            created_at: self.wall(times.0)?,
            access_expires_at: self.wall(times.1)?,
            refresh_expires_at: self.wall(times.2)?,
            policy_generation: 0,
            restricted_host_maintenance: false,
        })
    }
}

/// The throttle's source key of a peer address: interim `[4, a, b, c, d]` or `[6, the /64 prefix]`, as the agent's
/// (SEAM-21 `SourceKey` is owed). An IPv4-mapped IPv6 address is its IPv4 address (SEAM-23 §3.4.6; S5.16), so every
/// IPv4 client of a dual-stack listener does not share the one `::ffff:0:0/64` key.
pub(crate) fn source_key(peer: SocketAddr) -> Vec<u8> {
    match peer.ip().to_canonical() {
        IpAddr::V4(a) => [&[4u8][..], &a.octets()].concat(),
        IpAddr::V6(a) => [&[6u8][..], a.octets().get(..8).unwrap_or_default()].concat(),
    }
}

/// What a request is answered with.
pub(crate) enum Answer {
    Json(u16, Vec<u8>),
    /// JSON with an `ETag` (the quoted entity tag), the `S/trust` revision ([`trust`]).
    Tagged(u16, String, Vec<u8>),
    /// A problem document already rendered (one with `field_errors`, [`trust`]).
    ProblemBody(u16, Vec<u8>),
    /// `200 OK` with a non-JSON body of the given `content-type` (`GET /v1/system/metrics`).
    Text(&'static str, Vec<u8>),
    /// A problem document.
    Problem(ErrorCode, Option<u16>),
    /// The §3.8 401 with `www-authenticate: Bearer`.
    Unauthenticated(ErrorCode),
    /// `204 No Content`: no body and no `content-type` or `content-length`.
    NoContent,
    /// Closed, nothing rendered.
    Close,
}

/// A request head: method, target, lowercased headers, the declared body length and the body bytes already read.
struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    declared: usize,
    prefix: Vec<u8>,
}

impl Head {
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Serves `listener` until the task is dropped.
pub(crate) async fn serve(listener: TcpListener, acceptor: TlsAcceptor, console: Arc<Console>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // WP-D1-02: the deployment executor runs beside the listener and ends with it
    let executor = tokio::spawn(rollout::run(Arc::clone(&console)));
    let _stop = AbortOnDrop(executor);
    // the expiry sweep (SEAM-18 mgt.session.expired): a lapsed session is recorded within a minute even if never used
    let sweeper = Arc::clone(&console);
    let sweep = tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPIRY_SWEEP);
        loop {
            tick.tick().await;
            let c = Arc::clone(&sweeper);
            let _ = tokio::task::spawn_blocking(move || c.expire_due()).await;
        }
    });
    let _sweep = AbortOnDrop(sweep);
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            continue;
        };
        // over the cap: closed at accept, nothing rendered
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };
        let (acceptor, console) = (acceptor.clone(), Arc::clone(&console));
        tokio::spawn(async move {
            // one deadline for the handshake and an HTTP/1.1 request, as before; an admitted channel session outlives it
            let accepted = tokio::time::Instant::now();
            let deadline = accepted + REQUEST_DEADLINE;
            // TLS 1.3 only, ALPN required (tls.console); a failed handshake is closed
            let Ok(Ok(mut tls)) = tokio::time::timeout_at(deadline, acceptor.accept(tcp)).await
            else {
                return;
            };
            // SEAM-23 OD-CON-02: h2 carries the card channel route only (§3.8 default binding, S1.9 C1b-1)
            if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
                channel::serve_connection(tls, console, permit, accepted).await;
                return;
            }
            let _permit = permit;
            let _ = tokio::time::timeout_at(
                deadline,
                respond(&mut tls, peer, &console, deadline.into_std()),
            )
            .await;
        });
    }
}

/// Answers one request on `s` from `peer`, then closes it.
pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    peer: SocketAddr,
    console: &Arc<Console>,
    deadline: Instant,
) {
    respond_from(s, source_key(peer), console, deadline).await;
}

/// Answers one HTTP/1.1 request on `s` whose throttle source key is `source` (an address's, or `console.pdk.local`'s).
///
/// `deadline` is the connection's own deadline, the instant the caller drops it (accept plus [`REQUEST_DEADLINE`]),
/// fixed before any byte of the request is read: a password check's hash-permit wait ends [`permit_deadline`] of it,
/// so the answer (a verify result or the 503 deadline refusal) is written before the connection is dropped. Nothing
/// the client sends moves it.
pub(crate) async fn respond_from<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    source: Vec<u8>,
    console: &Arc<Console>,
    deadline: Instant,
) {
    // one RequestId per request: every problem document's `request_id` and every C1 record its handler builds
    let Ok(rq) = RequestId::generate(&mut entropy()) else {
        let _ = s.shutdown().await;
        return;
    };
    let scope = audit::RequestScope::new(rq);
    let answer = match read_head(s).await {
        Ok(head) => {
            let permit_by = permit_deadline(deadline);
            audit::scoped(
                Arc::clone(&scope),
                route(s, head, source, console, permit_by),
            )
            .await
        }
        Err(a) => a,
    };
    if let Some(bytes) = render(answer, &scope) {
        let _ = s.write_all(&bytes).await;
    }
    let _ = s.shutdown().await;
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Result<Head, Answer> {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(Answer::Problem(err::ERR_LIMIT_EXCEEDED, Some(400)));
        }
        let n = s.read(&mut chunk).await.map_err(|_| Answer::Close)?;
        if n == 0 {
            return Err(Answer::Close);
        }
        buf.extend_from_slice(chunk.get(..n).ok_or(Answer::Close)?);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(Answer::Problem(err::ERR_LIMIT_EXCEEDED, Some(400)));
    }
    let text =
        std::str::from_utf8(buf.get(..head_end).ok_or(Answer::Close)?).map_err(|_| malformed())?;
    let mut lines = text.split("\r\n");
    let mut line = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some("HTTP/1.1"), None) =
        (line.next(), line.next(), line.next(), line.next())
    else {
        return Err(malformed());
    };
    let mut headers = Vec::new();
    for l in lines {
        let (n, v) = l.split_once(':').ok_or_else(malformed)?;
        if n.is_empty() || n.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(malformed());
        }
        headers.push((n.to_ascii_lowercase(), v.trim().to_owned()));
    }
    let mut head = Head {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        declared: 0,
        prefix: buf
            .get(head_end.saturating_add(4)..)
            .unwrap_or_default()
            .to_vec(),
    };
    // SEAM-17 INV-MGT-57: Content-Length framing only
    if !head.all("transfer-encoding").is_empty() || !head.all("expect").is_empty() {
        return Err(malformed());
    }
    head.declared = match head.all("content-length").as_slice() {
        [] => 0,
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse::<usize>()
            .map_err(|_| Answer::Problem(err::ERR_LIMIT_EXCEEDED, Some(413)))?,
        _ => return Err(malformed()),
    };
    Ok(head)
}

async fn read_body<S: AsyncRead + Unpin>(s: &mut S, head: &Head) -> Result<Vec<u8>, Answer> {
    // a package chunk has its own bound (packages::MAX_CHUNK_BYTES); every other body the router's
    let cap = packages::body_cap(&head.method, &head.target).unwrap_or(MAX_BODY_BYTES);
    if head.declared > cap {
        return Err(Answer::Problem(err::ERR_LIMIT_EXCEEDED, Some(413)));
    }
    let mut body = head.prefix.clone();
    let mut chunk = [0u8; 4096];
    while body.len() < head.declared {
        let n = s.read(&mut chunk).await.map_err(|_| Answer::Close)?;
        if n == 0 {
            return Err(Answer::Close);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(Answer::Close)?);
    }
    // a byte after the declared body (a pipelined request)
    if body.len() != head.declared {
        return Err(Answer::Problem(err::ERR_MALFORMED_MESSAGE, None));
    }
    Ok(body)
}

async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    source: Vec<u8>,
    console: &Arc<Console>,
    permit_by: Instant,
) -> Answer {
    // SEAM-17 OD-MGT-27: the authentication entry point is the only route served without a session
    if head.method == "POST" && head.target == SESSIONS_PATH {
        return match read_body(s, &head).await {
            Ok(body) => login(&body, source, console, permit_by).await,
            Err(a) => a,
        };
    }
    // The card's create and redeem (SEAM-23 §3.4.2 and §3.4.4) are pre-authentication routes (no session, no
    // client certificate); the device_code and the MK proof are their credentials
    let authorization = head
        .target
        .strip_prefix(enroll::DEVICE_AUTHORIZATIONS_PATH)
        .map(str::to_owned);
    if head.method == "POST" {
        let pre_auth = match authorization.as_deref() {
            Some("") => Some(None),
            Some(rest) => rest
                .strip_prefix('/')
                .and_then(|r| r.strip_suffix("/redeem"))
                .filter(|dz| !dz.is_empty() && !dz.contains('/'))
                .map(|dz| Some(dz.to_owned())),
            None => None,
        };
        if let Some(dz) = pre_auth {
            return match read_body(s, &head).await {
                Ok(body) => match dz {
                    None => enroll::create(&body, &source, console).await,
                    Some(dz) => enroll::redeem(&dz, &body, console).await,
                },
                Err(a) => a,
            };
        }
    }
    let session = match bearer(&head, console) {
        Ok(v) => v,
        // a failed store read is the dependency's 503, never a 401 that would tell the client to log in again
        Err(code) if code == auz::AUZ_DEPENDENCY_UNAVAILABLE => {
            return Answer::Problem(code, None);
        }
        Err(code) => return Answer::Unauthenticated(code),
    };
    // must_change (SEAM-14, C1c): until the password is changed, a session reaches only the change and its sign-out
    let exempt = matches!(
        (head.method.as_str(), head.target.as_str()),
        ("DELETE", CURRENT_SESSION_PATH) | ("POST", LOGIN_CREDENTIALS_PATH)
    );
    if !exempt {
        match console.store.admin_must_change(session.principal_id) {
            Ok(Some(false)) => {}
            Ok(_) => return Answer::Problem(auz::AUZ_DENIED, None),
            Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
        }
    }
    let body = match read_body(s, &head).await {
        Ok(b) => b,
        Err(a) => return a,
    };
    // WP-D1-01 T3: the one action gate. The route's SEAM-23 §11 action against the administrator's role as stored
    // now (a role change applies to the next request); refused with AUZ_DENIED before any handler runs
    let need = role::required(console, &head.method, &head.target);
    if need != actions::Required::OwnAccount {
        match console.store.admin_role(session.principal_id) {
            Ok(Some(role)) if actions::holds(role, need) => {}
            Ok(_) => return Answer::Problem(auz::AUZ_DENIED, None),
            Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
        }
    }
    // D329a-R3: a production console serves no /dev/v1 route; each answers the unknown path's concealed 404
    // SEAM-23 INV-CON-30 OD-CON-25: production consoles never serve /dev/v1, its only unsigned-artifact ingress
    if role::conceals_dev(console, &head.target) {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    // WP-D1-04: every D/… route answers only its session's creator; anyone else, and an unknown session, is the
    // concealed 404 before any handler runs (nothing read, nothing written)
    if let Some(ds) = dev::session_of(&head.target) {
        match dev::owned_by(console, ds, &session) {
            Ok(true) => {}
            Ok(false) => return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
            Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
        }
    }
    // SEAM-17 INV-MGT-34: a planned D/… row answers unsupported_feature, past the session, action and owner checks
    if dev::planned(&head.method, &head.target) {
        return Answer::Problem(err::ERR_FEATURE_PLANNED, None);
    }
    // WP-D3-29: one cache entry's eviction (its own module: it admits the session itself)
    if let Some(rest) = head
        .target
        .strip_prefix(packages::PACKAGE_CACHE_PATH)
        .and_then(|r| r.strip_prefix('/'))
    {
        return cache_evict::route(&head, rest, &session, console).await;
    }
    // WP-D1-14 slice 7: the package uploads and cache
    if head
        .target
        .starts_with(nv_stx_mgmt_api::package::UPLOADS_PATH)
        || head.target == packages::PACKAGE_CACHE_PATH
    {
        return packages::route(&head, body, session.principal_id.to_text(), console)
            .await
            .unwrap_or(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
    }
    // WP-D1-02 slice 1: the deployment jobs (SEAM-23 §3.18, §3.22)
    if let Some(p) = jobs::path(&head.target) {
        return match (head.method.as_str(), p) {
            ("POST", jobs::JobPath::Collection) => match packages::one_key(&head) {
                Ok(key) => {
                    jobs::create(
                        console,
                        session.principal_id.to_text(),
                        Some(*session.session_id.as_bytes()),
                        key,
                        body,
                    )
                    .await
                }
                Err(code) => Answer::Problem(code, None),
            },
            ("GET", jobs::JobPath::Collection) => jobs::list(console),
            ("GET", jobs::JobPath::Item(dj)) => jobs::get(console, dj),
            ("GET", jobs::JobPath::Devices(dj)) => jobs::devices(console, dj),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        };
    }
    // WP-D1-02 task 8: the profile deployments, each a pinned set installed one job at a time
    if let Some(p) = profile::path(&head.target) {
        return match (head.method.as_str(), p) {
            ("POST", profile::ProfilePath::Collection) => match packages::one_key(&head) {
                Ok(key) => {
                    profile::create(
                        console,
                        session.principal_id.to_text(),
                        Some(*session.session_id.as_bytes()),
                        key,
                        body,
                    )
                    .await
                }
                Err(code) => Answer::Problem(code, None),
            },
            ("GET", profile::ProfilePath::Collection) => profile::list(console),
            ("GET", profile::ProfilePath::Item(id)) => profile::get(console, id),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        };
    }
    let device = head
        .target
        .strip_prefix(enroll::REGISTERED_DEVICES_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let dev_session = head
        .target
        .strip_prefix(dev::DEV_SESSIONS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let dev_os_actions = head
        .target
        .strip_prefix(dev::DEV_SESSIONS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix(dev::OS_ACTIONS_SUFFIX))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let dev_stop = head
        .target
        .strip_prefix(dev::DEV_SESSIONS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix(dev::STOP_SUFFIX))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let dev_start = head
        .target
        .strip_prefix(dev::DEV_SESSIONS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix(dev::START_SUFFIX))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let dev_reset = head
        .target
        .strip_prefix(dev::DEV_SESSIONS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| {
            r.strip_suffix(dev::RESET_SUFFIX)
                .map(|ds| (ds, WorkspaceResetKind::Reset))
                .or_else(|| {
                    r.strip_suffix(dev::RESEED_SUFFIX)
                        .map(|ds| (ds, WorkspaceResetKind::Reseed))
                })
        })
        .filter(|(n, _)| !n.is_empty() && !n.contains('/'));
    let dev_readiness = head
        .target
        .strip_prefix(dev::DEV_SESSIONS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix(dev::READINESS_SUFFIX))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let dev_card_read = dev::card_read_path(&head.target);
    let dev_dump_fetch = dev::dump_fetch_path(&head.target);
    let dev_profiles = dev::profiles_path(&head.target);
    let dev_build = dev::build_path(&head.target);
    let dev_run = dev::run_path(&head.target);
    let dev_fault = dev::fault_path(&head.target);
    let dev_artifact = dev::artifact_path(&head.target);
    let dev_bundle = dev::bundle_path(&head.target);
    let dev_bundle_export = dev::bundle_export_path(&head.target);
    let dev_core_bootstrap = dev::core_bootstrap_path(&head.target);
    let dev_deployment = dev::deployment_path(&head.target);
    let grant_rest = head
        .target
        .strip_prefix(grants::ENROLLMENT_GRANTS_PATH)
        .and_then(|r| r.strip_prefix('/'));
    let grant_item = grant_rest.filter(|g| !g.is_empty() && !g.contains('/'));
    let device_revoke = head
        .target
        .strip_prefix(enroll::REGISTERED_DEVICES_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix("/credentials/revoke"))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let device_desired = head
        .target
        .strip_prefix(enroll::REGISTERED_DEVICES_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix(desired::SUFFIX))
        .filter(|n| !n.is_empty() && !n.contains('/'));
    let registry_query = head
        .target
        .strip_prefix(enroll::REGISTERED_DEVICES_PATH)
        .and_then(|r| r.strip_prefix('?'));
    // one If-Match (SEAM-17 §3.3); a repeated header is no revision this console issued (412)
    let if_match = match head.all("if-match").as_slice() {
        [] => None,
        [one] => Some(*one),
        _ => Some(""),
    };
    let admin_item = head
        .target
        .strip_prefix(admins::ADMINISTRATORS_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .filter(|p| !p.is_empty() && !p.contains('/'));
    let grant_revoke = grant_rest
        .and_then(|r| r.strip_suffix("/revoke"))
        .filter(|g| !g.is_empty() && !g.contains('/'));
    let item = authorization
        .as_deref()
        .and_then(|r| r.strip_prefix('/'))
        .filter(|r| !r.is_empty());
    // `S/audit`'s request_id lookup: the bare path (no query, refused by the handler) or the path and a query
    let audit_query = head.target.strip_prefix(audit::AUDIT_PATH).and_then(|r| {
        if r.is_empty() {
            Some(r)
        } else {
            r.strip_prefix('?')
        }
    });
    match (head.method.as_str(), head.target.as_str()) {
        ("GET", ME_PATH) => me(&session, console),
        ("GET", _) if audit_query.is_some() => {
            audit::lookup(audit_query.unwrap_or_default(), console)
        }
        ("DELETE", CURRENT_SESSION_PATH) => logout(&session, console).await,
        ("POST", LOGIN_CREDENTIALS_PATH) => {
            change_password(&body, &session, source.clone(), console, permit_by).await
        }
        // A console session (the SEAM-23 §3.4.3 and §3.15.1 routes), past the action gate above
        // the collection: `?user_code=…` or `?state=pending`; no query is a malformed list request
        ("GET", _)
            if authorization
                .as_deref()
                .is_some_and(|r| r.is_empty() || r.starts_with('?')) =>
        {
            enroll::list(
                authorization
                    .as_deref()
                    .map(|r| r.strip_prefix('?').unwrap_or(r))
                    .unwrap_or_default(),
                console,
            )
        }
        ("GET", _) if item.is_some_and(|i| !i.contains('/')) => {
            enroll::get(item.unwrap_or_default(), console)
        }
        ("POST", _)
            if item.is_some_and(|i| {
                i.strip_suffix("/approve")
                    .is_some_and(|dz| !dz.contains('/'))
            }) =>
        {
            let dz = item
                .and_then(|i| i.strip_suffix("/approve"))
                .unwrap_or_default();
            enroll::approve(dz, &body, &session, console).await
        }
        // the §3.4.3 deny: the same console session as approve
        ("POST", _)
            if item
                .is_some_and(|i| i.strip_suffix("/deny").is_some_and(|dz| !dz.contains('/'))) =>
        {
            let dz = item
                .and_then(|i| i.strip_suffix("/deny"))
                .unwrap_or_default();
            enroll::deny(dz, &body, &session, console).await
        }
        ("GET", enroll::REGISTERED_DEVICES_PATH) => enroll::devices(None, console),
        ("GET", _) if registry_query.is_some() => enroll::devices(registry_query, console),
        // §3.7.3 removal and §3.6.2 revocation (console:devices.admin)
        ("DELETE", _) if device.is_some() => {
            enroll::end_management(
                device.unwrap_or_default(),
                enroll::EndManagement::Remove,
                &body,
                &session,
                console,
            )
            .await
        }
        ("POST", _) if device_revoke.is_some() => {
            enroll::end_management(
                device_revoke.unwrap_or_default(),
                enroll::EndManagement::Revoke,
                &body,
                &session,
                console,
            )
            .await
        }
        // §11 PATCH of labels and groups (console:devices.admin), If-Match required
        ("PATCH", _) if device.is_some() => {
            enroll::patch_device(
                device.unwrap_or_default(),
                if_match,
                &body,
                &session,
                console,
            )
            .await
        }
        // WP-D3-29 task 5: the device groups (reads console:devices.read, writes console:devices.admin)
        ("POST", groups::DEVICE_GROUPS_PATH) => groups::create(&body, &session, console).await,
        ("GET", groups::DEVICE_GROUPS_PATH) => groups::list(console),
        ("GET", t) if groups::item(t).is_some() => {
            groups::get(groups::item(t).unwrap_or_default(), console)
        }
        ("PATCH", t) if groups::item(t).is_some() => {
            groups::rename(
                groups::item(t).unwrap_or_default(),
                if_match,
                &body,
                &session,
                console,
            )
            .await
        }
        ("DELETE", t) if groups::item(t).is_some() => {
            groups::delete(
                groups::item(t).unwrap_or_default(),
                if_match,
                &body,
                &session,
                console,
            )
            .await
        }
        // §3.15.2 desired state (console:devices.admin), the PUT with If-Match
        ("GET", _) if device_desired.is_some() => {
            desired::get(device_desired.unwrap_or_default(), &session, console)
        }
        ("PUT", _) if device_desired.is_some() => {
            desired::put(
                device_desired.unwrap_or_default(),
                if_match,
                &body,
                &session,
                console,
            )
            .await
        }
        // WP-D3-29 task 2 slice 2: import by reference (console:packages.import)
        ("POST", import::PLUGIN_PACKAGES_PATH) => {
            import::import(&body, &head.all("idempotency-key"), &session, console).await
        }
        // slice 3a: the caller's own import operation (console:packages.import)
        ("GET", t) if operations::item(t).is_some() => {
            operations::get(operations::item(t).unwrap_or_default(), &session, console)
        }
        // WP-D3-29 task 2: the package sources (console:sources.admin, every row)
        ("POST", sources::PACKAGE_SOURCES_PATH) => sources::create(&body, &session, console).await,
        ("GET", sources::PACKAGE_SOURCES_PATH) => sources::list(console),
        ("GET", t) if sources::item(t).is_some() => {
            sources::get(sources::item(t).unwrap_or_default(), console)
        }
        ("PATCH", t) if sources::item(t).is_some() => {
            sources::update(
                sources::item(t).unwrap_or_default(),
                if_match,
                &body,
                &session,
                console,
            )
            .await
        }
        ("DELETE", t) if sources::item(t).is_some() => {
            sources::delete(
                sources::item(t).unwrap_or_default(),
                if_match,
                &body,
                &session,
                console,
            )
            .await
        }
        // the §3.4.5 unattended enrollment grants (console:devices.approve)
        ("POST", grants::ENROLLMENT_GRANTS_PATH) => grants::create(&body, &session, console).await,
        ("GET", grants::ENROLLMENT_GRANTS_PATH) => grants::list(&session, console),
        ("GET", _) if grant_item.is_some() => {
            grants::get(grant_item.unwrap_or_default(), &session, console)
        }
        ("POST", _) if grant_revoke.is_some() => {
            grants::revoke(grant_revoke.unwrap_or_default(), &body, &session, console).await
        }
        ("GET", _) if device.is_some() => enroll::device(device.unwrap_or_default(), console),
        // WP-D1-01 T3: console administrators and their roles (console:administrators.admin)
        // WP-D3-29 task 4: S/trust (console:trust.admin)
        ("GET", trust::TRUST_PATH) => trust::get(console),
        ("PUT", trust::TRUST_PATH) => trust::put(
            if_match,
            &head.all(trust::TIMESTAMP_HEADER),
            &body,
            &session,
            console,
        ),
        ("POST", admins::ADMINISTRATORS_PATH) => admins::create(&body, &session, console).await,
        ("PATCH", _) if admin_item.is_some() => {
            admins::patch(admin_item.unwrap_or_default(), &body, &session, console).await
        }
        // nv-stx3's ruling R1 + A1: the sys-scope Prometheus text (console:administrators.admin, past the gate above);
        // a read, no audit record
        ("GET", crate::metrics::SYSTEM_METRICS_PATH) => system_metrics(console),
        // the PDK role's /dev/v1 sessions (SEAM-17 §3.18.5), console session only
        ("POST", dev::DEV_SESSIONS_PATH) => dev::create(&body, &session, console).await,
        ("GET", dev::DEV_SESSIONS_PATH) => dev::list(&session, console),
        ("GET", _) if dev_session.is_some() => dev::get(dev_session.unwrap_or_default(), console),
        // WP-D1-04: D/stop, the session's creator only
        ("POST", _) if dev_stop.is_some() => {
            dev::stop(dev_stop.unwrap_or_default(), &session, console).await
        }
        // T6b: D/start pins each card's epoch from its live HELLO
        ("POST", _) if dev_start.is_some() => {
            dev::start(dev_start.unwrap_or_default(), &session, console).await
        }
        // WP-D1-04 task 5: D/reset and D/reseed record a new workspace generation, the session's creator only
        ("POST", _) if dev_reset.is_some() => match dev_reset {
            Some((ds, kind)) => dev::reset_workspace(ds, kind, &body, &session, console).await,
            None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // T6c/T6d: D/cards/{node_id}/capabilities and /state send dev.capabilities.get or dev.state.snapshot to the card
        // S2.11: D/cards/{node_id}/processes sends dev.processes.list
        // S2.11 slice 2: GET D/cards/{node_id}/dumps sends dev.dumps.list, its POST dev.dumps.capture
        // WP-D1-04 task 3: D/readiness, the session's cards' readiness projection
        ("GET", _) if dev_readiness.is_some() => {
            dev::readiness(dev_readiness.unwrap_or_default(), &session, console)
        }
        // S2.11 slice 2b: GET D/cards/{node_id}/dumps/{capture_id}/core sends dev.dumps.fetch
        ("GET", _) if dev_dump_fetch.is_some() => match dev_dump_fetch {
            Some((ds, node, cp, q)) => dev::fetch_dump(ds, node, cp, q, &session, console).await,
            None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        ("GET", _) if dev_card_read.is_some() => match dev_card_read {
            Some((ds, node, what)) => dev::card_read(ds, node, what, &session, console).await,
            None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        ("POST", _) if matches!(dev_card_read, Some((_, _, dev::CardRead::Dumps))) => {
            match dev_card_read {
                Some((ds, node, _)) => dev::capture_dump(ds, node, &body, &session, console).await,
                None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
            }
        }
        // S2.11 slice 3: POST D/cards/{node_id}/profiles sends dev.profiles.start
        ("POST", _) if dev_profiles.is_some() => match dev_profiles {
            Some((ds, node)) => dev::start_profile(ds, node, &body, &session, console).await,
            None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // Test-clock slice (c) of SEAM-06: PUT D/cards/{node_id}/test-clock sends dev.test_clock.set (its GET is a card
        // read above, dev.test_clock.get)
        ("PUT", _) if matches!(dev_card_read, Some((_, _, dev::CardRead::TestClock))) => {
            match dev_card_read {
                Some((ds, node, _)) => {
                    dev::set_test_clock(ds, node, &body, &session, console).await
                }
                None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
            }
        }
        // the D/deployments routes (SEAM-17 §3.18.5; S2.6): a core deployment is an ordinary deployment job, so its
        // create takes the request's one Idempotency-Key as S/deployment-jobs does
        (method, _) if dev_deployment.is_some() => match (method, dev_deployment) {
            ("POST", Some(dev::DeploymentPath::Collection(ds))) => match packages::one_key(&head) {
                Ok(key) => dev::create_deployment(ds, key, &body, &session, console).await,
                Err(code) => Answer::Problem(code, None),
            },
            ("GET", Some(dev::DeploymentPath::Collection(ds))) => dev::deployments(ds, console),
            ("GET", Some(dev::DeploymentPath::Item(ds, dj))) => dev::deployment(ds, dj, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // the D/core-bootstraps routes (SEAM-23 §3.20 "Bootstrap record")
        (method, _) if dev_core_bootstrap.is_some() => match (method, dev_core_bootstrap) {
            ("POST", Some((ds, None))) => {
                dev::create_core_bootstrap(ds, &body, &session, console).await
            }
            ("GET", Some((ds, one))) => dev::core_bootstraps(ds, one, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // the D/bundles routes (SEAM-17 §3.18.5)
        (method, _) if dev_bundle.is_some() => match (method, dev_bundle) {
            ("POST", Some((ds, None))) => dev::create_bundle(ds, &body, &session, console).await,
            ("GET", Some((ds, one))) => dev::bundles(ds, one, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // S2.13 EX-D1-15: D/bundles/{seq}/export, the captured document behind the CT-TEL-04 canary scan
        (method, _) if dev_bundle_export.is_some() => match (method, dev_bundle_export) {
            ("POST", Some((ds, n))) => dev::export_bundle(ds, n, &body, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // the D/artifacts routes (SEAM-17 §3.18.5)
        (method, _) if dev_artifact.is_some() => match (method, dev_artifact) {
            ("POST", Some(dev::ArtifactPath::Collection(ds))) => {
                dev::create_artifact(ds, &body, &session, console).await
            }
            ("GET", Some(dev::ArtifactPath::Collection(ds))) => dev::artifacts(ds, console),
            ("GET", Some(dev::ArtifactPath::Item(ds, d))) => dev::artifact(ds, d, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // the D/builds routes (SEAM-17 §3.18.5)
        (method, _) if dev_build.is_some() => match (method, dev_build) {
            ("POST", Some(dev::BuildPath::Collection(ds))) => {
                dev::create_build(ds, &body, &session, console).await
            }
            ("POST", Some(dev::BuildPath::Cancel(ds, n))) => {
                dev::cancel_build(ds, n, &session, console).await
            }
            ("GET", Some(dev::BuildPath::Collection(ds))) => dev::builds(ds, console),
            ("GET", Some(dev::BuildPath::Item(ds, n))) => dev::build(ds, n, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // the D/runs routes (SEAM-17 §3.18.5; WP-D1-09)
        (method, _) if dev_run.is_some() => match (method, dev_run) {
            ("POST", Some(dev::RunPath::Collection(ds))) => {
                dev::submit_run(ds, &body, &session, console).await
            }
            ("POST", Some(dev::RunPath::Cancel(ds, n))) => {
                dev::cancel_run(ds, n, &session, console).await
            }
            ("GET", Some(dev::RunPath::Collection(ds))) => dev::runs(ds, console),
            ("GET", Some(dev::RunPath::Item(ds, n))) => dev::run(ds, n, console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        // the D/faults routes (SEAM-17 §3.18.5, §3.18.6; S2.13 WP-D1-13): relayed to the card, which decides
        (method, _) if dev_fault.is_some() => match (method, dev_fault) {
            ("POST", Some(dev::FaultPath::Collection(ds))) => {
                dev::create_fault(ds, &body, &session, console).await
            }
            ("GET", Some(dev::FaultPath::Collection(ds))) => dev::faults(ds, console),
            ("GET", Some(dev::FaultPath::Item(ds, n))) => dev::fault(ds, n, console),
            ("DELETE", Some(dev::FaultPath::Item(ds, n))) => {
                dev::remove_fault(ds, n, &body, &session, console).await
            }
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        },
        ("POST", _) if dev_os_actions.is_some() => {
            dev::report_os_action(dev_os_actions.unwrap_or_default(), &body, &session, console)
                .await
        }
        ("GET", _) if dev_os_actions.is_some() => {
            dev::os_actions(dev_os_actions.unwrap_or_default(), console)
        }
        // SEAM-20 INV-ERR-06: an unknown route is the concealed not_found, for a verified caller only
        _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
    }
}

/// The code a session refusal renders: a dependency failure is 503, everything else the 401 of its own code.
fn session_refusal(e: AuthError) -> ErrorCode {
    match e {
        AuthError::TokenExpired => auz::AUZ_TOKEN_EXPIRED,
        AuthError::SessionRevoked => auz::AUZ_SESSION_REVOKED,
        AuthError::PrincipalInactive => auz::AUZ_PRINCIPAL_INACTIVE,
        AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        _ => auz::AUZ_TOKEN_INVALID,
    }
}

/// The verified session of the request's one `Authorization: Bearer` header.
fn bearer(head: &Head, console: &Console) -> Result<VerifiedSession, ErrorCode> {
    // SEAM-14 INV-AUZ-14: only a management bearer token is a management credential (CT-AUZ-12)
    let token = match head.all("authorization").as_slice() {
        [one] => match one.split_once(' ') {
            Some((scheme, t)) if scheme.eq_ignore_ascii_case("bearer") && !t.is_empty() => t,
            _ => return Err(auz::AUZ_TOKEN_INVALID),
        },
        _ => return Err(auz::AUZ_TOKEN_INVALID),
    };
    let standing = |p| console.standing(p);
    // SEAM-14 INV-AUZ-49: verified for this console's ConsoleMgmt audience; a node's or another console's token is
    // refused
    console
        .sessions
        .verify_access(token, &console.audience(), &standing, console.now_ms())
        .map_err(|e| {
            if e == AuthError::TokenExpired {
                // the first refused use of a lapsed session records its expiry (a no-op when only its access token
                // lapsed: the session is still live)
                console.expire_due();
            }
            session_refusal(e)
        })
}

/// `POST /v1/auth/sessions`. `permit_by` is the connection's permit deadline (see [`Console::login`]): a sign-in still
/// waiting for a hash permit then is answered 503 `AUZ_DEPENDENCY_UNAVAILABLE` (SEAM-20 retry `backoff`), the same
/// answer for every account and password and for a name that cannot exist, with nothing computed, counted or audited.
async fn login(body: &[u8], source: Vec<u8>, console: &Arc<Console>, permit_by: Instant) -> Answer {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    // one JSON object (serde would also take the array form of a struct)
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return malformed();
    };
    if !value.is_object() {
        return malformed();
    }
    let Ok(req) = serde_json::from_value::<LoginRequest>(value) else {
        return malformed();
    };
    if req.mechanism != MECHANISM_LOCAL {
        return malformed();
    }
    // SEAM-14 INV-AUZ-41: out of time, a name that cannot exist answers as every other name does
    if Instant::now() >= permit_by {
        return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None);
    }
    // SEAM-14 INV-AUZ-41: a name that cannot exist is the same failure as an unknown one
    let Ok(name) = LoginName::new(&req.username) else {
        return Answer::Problem(auz::AUZ_LOGIN_FAILED, None);
    };
    let secret = SecretBytes::submitted(req.password.expose().as_bytes());
    let c = Arc::clone(console);
    let from = source.clone();
    let verified = tokio::task::spawn_blocking(move || {
        c.login(&name, &secret, &source, permit_by).map(|v| {
            let r = c.issue(&v, &name);
            (v, r)
        })
    })
    .await
    .unwrap_or(Err(AuthError::DependencyUnavailable));
    let refusal = match &verified {
        Err(AuthError::LoginFailed) => Some(audit::LoginRefusal::Failed),
        Err(AuthError::RateLimited { .. }) => Some(audit::LoginRefusal::Throttled),
        _ => None,
    };
    if let Some(r) = refusal {
        // written beside the answer, never before it (SEAM-18 §3.7 folding)
        let c = Arc::clone(console);
        drop(tokio::task::spawn_blocking(move || {
            c.login_refused(r, &from)
        }));
    }
    match verified {
        Ok((v, Some(r))) => {
            tracing::info!(
                f.principal_id = %v.principal_id.to_text(),
                f.session_id = %r.session.session_id,
                "console login on console.api"
            );
            serde_json::to_vec(&r).map_or_else(
                |_| Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
                |b| Answer::Json(201, b),
            )
        }
        Ok((_, None)) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
        Err(AuthError::RateLimited { .. }) => Answer::Problem(auz::AUZ_RATE_LIMITED, None),
        Err(AuthError::LoginFailed) => Answer::Problem(auz::AUZ_LOGIN_FAILED, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `DELETE /v1/auth/sessions/current`: revokes the presented session (SEAM-17 §3.10.1). A session already gone was
/// refused by `bearer` before this runs. The C1 `mgt.session.revoked` record is written before the 204; when it is
/// not, the session stays ended and the answer is 503 (as the agent's logout); when the record's batch may be durable,
/// `ERR_OUTCOME_UNKNOWN` (SEAM-20 INV-ERR-13), never a 503 that says it was not written.
async fn logout(v: &VerifiedSession, console: &Arc<Console>) -> Answer {
    let c = Arc::clone(console);
    let (principal, sid) = (v.principal_id, v.session_id);
    let unavailable = || Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None);
    let done = audit::blocking(move || {
        match c.sessions.revoke(sid, RevokeReason::Logout) {
            Ok(Some(_)) => {}
            // revoked or expired by another request since this one was verified: nothing to record
            Ok(None) => return Ok(()),
            Err(_) => return Err(unavailable()),
        }
        let console_id = c.store.console_id_bytes();
        let wall = c.wall_ms();
        let draft = audit::session_revoked(*principal.as_bytes(), *sid.as_bytes());
        c.store
            .transact(|e| audit::record(e, console_id, wall, &draft).map(|r| (vec![r], ())))
            .map_err(|e| {
                tracing::warn!(error = ?e, f.session_id = %sid.to_text(), "console logout: the session is ended, but its C1 audit record was not written or its outcome is unknown");
                match e {
                    crate::store::TxnError::Store(
                        nv_stx_auth::local::StoreError::OutcomeUnknown,
                    ) => Answer::Problem(err::ERR_OUTCOME_UNKNOWN, None),
                    _ => unavailable(),
                }
            })
    })
    .await;
    match done {
        Ok(Ok(())) => {
            tracing::info!(f.session_id = %v.session_id.to_text(), "console logout on console.api");
            Answer::NoContent
        }
        Ok(Err(a)) => a,
        Err(_) => unavailable(),
    }
}

/// `POST /v1/me/login-credentials` (C1c; SEAM-14 §3.4 "Own change"): the administrator changes its own password.
///
/// - The current password is verified through the login throttle (a wrong one counts as a failed login of the account
///   from this source): wrong is `AUZ_LOGIN_FAILED`, throttled is 429 `AUZ_RATE_LIMITED`, as a sign-in's; either is
///   recorded through the sign-in's fold and cap with this session as the actor (C1c follow-up).
/// - The new one must meet SEAM-14 §3.4's length rule and differ from the current one, else 422 `MGT_FIELD_INVALID`.
/// - The new verifier, the generation advance (every session of the principal ends, this one included), `must_change`
///   cleared and the C1 `mgt.credential.rotated` record are one durable batch before the 204; a failed batch answers no
///   2xx and changes nothing. The caller signs in again with the new password.
///
/// The current password's hash-permit wait ends at `permit_by`, the connection's permit deadline (see
/// [`Console::login`]); not served by then, the answer is 503 `AUZ_DEPENDENCY_UNAVAILABLE`, nothing changed or counted.
async fn change_password(
    body: &[u8],
    v: &VerifiedSession,
    source: Vec<u8>,
    console: &Arc<Console>,
    permit_by: Instant,
) -> Answer {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return malformed();
    };
    if !value.is_object() {
        return malformed();
    }
    let Ok(req) = serde_json::from_value::<LoginCredentialChange>(value) else {
        return malformed();
    };
    let Ok(Some((login, generation))) = console.store.active_admin(v.principal_id) else {
        return Answer::Problem(auz::AUZ_DENIED, None);
    };
    let c = Arc::clone(console);
    let (principal, session) = (v.principal_id, v.session_id);
    let done = audit::blocking(move || {
        let current = SecretBytes::submitted(req.current_password.expose().as_bytes());
        let change = audit::Verifying::CredentialChange {
            principal: *principal.as_bytes(),
            session: *session.as_bytes(),
        };
        match c.login(&login, &current, &source, permit_by) {
            Ok(x) if x.principal_id == principal && x.generation == generation => {}
            Ok(_) => return Answer::Problem(auz::AUZ_DENIED, None),
            // a refused current password is a credential-guessing signal from a live session: recorded through the
            // sign-in's fold, cap and ceiling (C1c follow-up), before the answer
            Err(AuthError::RateLimited { .. }) => {
                c.verification_refused(audit::LoginRefusal::Throttled, change, &source);
                return Answer::Problem(auz::AUZ_RATE_LIMITED, None);
            }
            // the sign-in's answer exactly (nv-stx7's ruling): one AUZ_LOGIN_FAILED after one hash, no oracle
            Err(AuthError::LoginFailed) => {
                c.verification_refused(audit::LoginRefusal::Failed, change, &source);
                return Answer::Problem(auz::AUZ_LOGIN_FAILED, None);
            }
            Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
        }
        // the same password again is no change (compared only after the current one verified)
        let new = req.new_password.expose().as_bytes();
        if new == req.current_password.expose().as_bytes() {
            return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
        }
        let Ok(new) = SecretBytes::new_password(new) else {
            return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
        };
        let Ok(verifier) = c.policy.hash(&new) else {
            return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None);
        };
        let console_id = c.store.console_id_bytes();
        let wall = c.wall_ms();
        let changed = c
            .store
            .change_admin_password(principal, generation, verifier, |e, credential| {
                let d = audit::credential_rotated(
                    *principal.as_bytes(),
                    *session.as_bytes(),
                    *credential.as_bytes(),
                );
                audit::records(e, console_id, wall, std::slice::from_ref(&d))
            });
        match changed {
            Ok(()) => {
                tracing::info!(f.principal_id = %principal.to_text(), f.session_id = %session.to_text(), "console password changed; the principal's sessions are ended");
                Answer::NoContent
            }
            Err(crate::store::TxnError::Refused(code)) if code == auz::AUZ_STALE_GENERATION => {
                Answer::Problem(auz::AUZ_DENIED, None)
            }
            // the batch may be durable: never a 503 that says nothing happened (SEAM-20 INV-ERR-13)
            Err(crate::store::TxnError::Store(nv_stx_auth::local::StoreError::OutcomeUnknown)) => {
                tracing::warn!(f.principal_id = %principal.to_text(), "console password change: the batch's outcome is unknown");
                Answer::Problem(err::ERR_OUTCOME_UNKNOWN, None)
            }
            Err(e) => {
                tracing::warn!(error = ?e, f.principal_id = %principal.to_text(), "console password change not written");
                Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None)
            }
        }
    })
    .await;
    done.unwrap_or(Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None))
}

/// `GET /v1/me`: the console administrator and its session.
fn me(v: &VerifiedSession, console: &Console) -> Answer {
    let unavailable = || Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None);
    let Ok(Some((login, _))) = console.store.active_admin(v.principal_id) else {
        return unavailable();
    };
    let Ok(Some(role)) = console.store.admin_role(v.principal_id) else {
        return unavailable();
    };
    let Some(session) = console.session_view(
        v.session_id,
        &v.principal_id,
        &login,
        (
            v.auth_time_ms,
            v.access_expires_at_ms,
            v.absolute_expires_at_ms,
        ),
    ) else {
        return unavailable();
    };
    let body = MeView {
        principal_id: v.principal_id.to_text(),
        login: login.as_str().to_owned(),
        audience: v.audience.text(),
        roles: vec![role.name().to_owned()],
        session,
    };
    serde_json::to_vec(&body).map_or_else(|_| unavailable(), |b| Answer::Json(200, b))
}

/// `GET /v1/system/metrics` (nv-stx3's ruling R1 + A1; SEAM-18 §3.11, scope class sys): the console's metric families
/// through `export::prometheus::render` in the system scope, as `text/plain; version=0.0.4`. A render refusal is the
/// internal 500.
fn system_metrics(console: &Console) -> Answer {
    match crate::metrics::render_console_sys(&console.enrollment_polls, &console.enrollment_budget)
    {
        Ok(text) => Answer::Text(crate::metrics::CONTENT_TYPE, text.into_bytes()),
        Err(e) => {
            tracing::error!(error = ?e, "console metrics: the sys-scope exposition was refused by the renderer");
            Answer::Problem(err::ERR_INTERNAL, None)
        }
    }
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn response(status: u16, content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\n{extra}connection: close\r\n\r\n",
        reason(status),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// The SEAM-20 §3.21 problem document of `code`, or `None` (nothing rendered) for an unregistered code or a failed
/// request-ID mint.
fn problem(code: ErrorCode, status: Option<u16>) -> Option<(u16, Vec<u8>)> {
    let request_id = RequestId::generate(&mut entropy()).ok()?;
    problem_of(code, status, &request_id, None)
}

/// The 422 `MGT_FIELD_INVALID` problem of one field: its `field_errors` names `field` at `pointer` with `constraint`,
/// and never echoes the value.
pub(crate) fn field_invalid(field: &str, pointer: String, constraint: &str) -> Answer {
    let code = mgt::MGT_FIELD_INVALID;
    let Some((status, body)) = problem(code, None) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let Ok(mut doc) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let fe = FieldError {
        code: "MGT_FIELD_INVALID".to_owned(),
        field_id: field.to_owned(),
        pointer,
        schema_digest: String::new(),
        constraint: constraint.to_owned(),
        correction: String::new(),
    };
    let (Some(obj), Ok(fe)) = (doc.as_object_mut(), serde_json::to_value(vec![fe])) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    obj.insert("field_errors".to_owned(), fe);
    serde_json::to_vec(&doc).map_or_else(
        |_| Answer::Problem(err::ERR_INTERNAL, None),
        |b| Answer::ProblemBody(status, b),
    )
}

/// The problem document of `code` answering request `request_id`, with `reconcile` when its effect is unknown, or
/// `None` when the code is unregistered or the document fails its check (an unknown effect without `reconcile`
/// included, SEAM-20 INV-ERR-13).
fn problem_of(
    code: ErrorCode,
    status: Option<u16>,
    request_id: &RequestId,
    reconcile: Option<ProblemReconcile>,
) -> Option<(u16, Vec<u8>)> {
    let entry = registry::lookup(code)?;
    let request_id = request_id.to_text();
    let kind = entry.kind().public_code();
    let status = status.unwrap_or_else(|| http_status_for(entry));
    let p = Problem {
        type_uri: format!("urn:nv-stx:problem:{kind}"),
        title: entry.kind().title().to_owned(),
        status,
        code: kind.to_owned(),
        // SEAM-20 INV-ERR-06: a concealed rejection never names itself
        detail_code: (!CONCEALED_CODES.contains(&entry.name())).then(|| entry.name().to_owned()),
        detail: entry.message().to_owned(),
        request_id,
        retry: ProblemRetry {
            class: entry.retry(),
            after_ms: None,
        },
        effect: entry.effect(),
        reconcile,
        operation_id: None,
        field_errors: Vec::new(),
        params: None,
        guard: None,
        origin: None,
        vendor: None,
    };
    Some((status, serde_json::to_vec(&p).ok()?))
}

/// The `reconcile` of an `ERR_OUTCOME_UNKNOWN` answer to the request of `scope`: `{kind: request, id: <its
/// request_id>}`, only when the failed batch carried a C1 record holding that ID (SEAM-20 owner ruling, 8 November
/// 2026); otherwise none, and the answer is not rendered (logged).
fn reconcile_of(code: ErrorCode, scope: &audit::RequestScope) -> Option<ProblemReconcile> {
    if code != err::ERR_OUTCOME_UNKNOWN {
        return None;
    }
    if scope.audited_unknown() {
        return Some(ProblemReconcile {
            kind: ProblemReconcileKind::Request,
            id: scope.request_id().to_text(),
        });
    }
    tracing::error!(
        f.request_id = %scope.request_id().to_text(),
        "console: a store batch's outcome is unknown and it carried no C1 record of this request; no reconcile \
         identity exists, so the connection closes without an answer"
    );
    None
}

fn render(a: Answer, scope: &audit::RequestScope) -> Option<Vec<u8>> {
    let rq = scope.request_id();
    match a {
        Answer::Json(status, body) => Some(response(status, "application/json", "", &body)),
        Answer::Tagged(status, tag, body) => Some(response(
            status,
            "application/json",
            &format!("etag: {tag}\r\n"),
            &body,
        )),
        Answer::ProblemBody(status, body) => {
            Some(response(status, "application/problem+json", "", &body))
        }
        Answer::Text(content_type, body) => Some(response(200, content_type, "", &body)),
        Answer::Problem(code, status) => problem_of(code, status, rq, reconcile_of(code, scope))
            .map(|(st, b)| response(st, "application/problem+json", "", &b)),
        Answer::Unauthenticated(code) => problem_of(code, Some(401), rq, None).map(|(st, b)| {
            response(
                st,
                "application/problem+json",
                "www-authenticate: Bearer\r\n",
                &b,
            )
        }),
        Answer::NoContent => Some(
            b"HTTP/1.1 204 No Content\r\ncache-control: no-store\r\nconnection: close\r\n\r\n"
                .to_vec(),
        ),
        Answer::Close => None,
    }
}
