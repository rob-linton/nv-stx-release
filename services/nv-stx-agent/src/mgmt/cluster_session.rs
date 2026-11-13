//! The cluster bearer check of `agent.mgmt.cluster` (SEAM-12 0x0007; S1.18 cluster session verifier, step 5): the
//! audience-bound cluster token check that runs before routing (SEAM-14 §3.7; XO assignment of 13 November 2026).
//!
//! - **Order.** [`ClusterVerifier::verify`] runs `nv_stx_auth::cluster_session::verify_cluster_access`: the bearer's
//!   strict `nvx1a_` parse (anything else is `AUZ_TOKEN_INVALID`, the answer an unknown token gets), then one R-A clock
//!   reading ([`cluster_now`]; none is `AUZ_TIME_UNTRUSTED` 503, before any lookup), then one lookup, then the record
//!   checks. A pass reaches the route; every failure is refused before routing.
//! - **Lookup.** One `ProductDispatch` over a fresh SCC session to storage's Authorization role
//!   (`nv_stx_mgmt_api::scc::product_dispatch`, `HelloAck` checked against the storage launch's instance token):
//!   operation [`OP_SESSION_RESOLVE`], body the 32-byte SHA-256 of the presented token, never its text, deadline
//!   [`SCC_BUDGET_MS`] after the reading (storage caps it at 5 s again). The 200 body is decoded with
//!   `cluster_session::wire`: `NOT_FOUND` is a miss, answered `AUZ_TOKEN_INVALID` 401 exactly like an unknown token;
//!   a body that does not decode, any other status (storage's 503 included), no launch token or a failed session is a
//!   store failure, `AUZ_DEPENDENCY_UNAVAILABLE` 503, never a 401.
//! - **Concealment.** A suspended or deleted principal and a moved principal generation answer exactly like an unknown
//!   token (the verifier's rule; nv-stx5's and nv-stx7's rulings of 13 November 2026).
//! - **Logs.** Never the token or its hash (the hash is an index key): a refusal logs its code, a dispatch failure its
//!   error kind or the status only.
//!
//! **Interim, fail closed (both in the PR body).**
//! - *Launch token.* The agent holds no storage launch instance token until the role supervisor launches storage
//!   (WP-D3-14 task 0), so in production [`SupervisorStorageScc`] dials nothing and every lookup is a store failure:
//!   503 `AUZ_DEPENDENCY_UNAVAILABLE`.
//! - *Clock source.* The R-A reading is `adjtimex(2)` through `nv-stx-kernel-clock`, whose first-party `unsafe` may not
//!   enter a core-only graph (SEAM-01 INV-WS-09, `check-unsafe`), so the production agent has no [`KernelClock`]
//!   ([`NoKernelClock`]) and answers 503 `AUZ_TIME_UNTRUSTED` before any lookup. [`cluster_now`] is the one call site
//!   that a ruled source (or SEAM-06 `TrustedClock`) replaces. The refusal is visible but rate-limited ([`ClockLog`]):
//!   the first untrusted reading and each change of `clock_state` warn, naming the cause; repeats log at debug.
//! - *Read-only.* The idle deadline is never extended here (the issuer/refresh slice's CAS write).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use nv_stx_auth::AuthError;
use nv_stx_auth::cluster_session::{self, ResolvedSession, VerifiedClusterSession, wire};
use nv_stx_auth::local::StoreError;
use nv_stx_auth::s3cred::Clock;
use nv_stx_auth::token::TokenHash;
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_errors::{ErrorCode, auz};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{self, HandlerRole, ProductDispatchError, SccTransport};
use nv_stx_types::id::{ClusterId, RequestId};

/// The host-internal Authorization-role operation storage answers (`nv-stx-storage` `scc_session`).
pub(crate) const OP_SESSION_RESOLVE: &str = "internal.auz.session_resolve";
/// SEAM-06 OD-LK-25 (widened, R-A): the largest kernel maximum error accepted, 5 s, as nv-stx-lb's producer.
pub(crate) const SYNC_MAX_ERROR_US: i64 = 5_000_000;
/// The resolve's deadline after the reading, in ms: inside the listener's 10 s request deadline.
pub(crate) const SCC_BUDGET_MS: u64 = 4_000;
/// The bound on each SCC send and receive.
const SCC_TIMEOUT: Duration = Duration::from_secs(4);

/// One kernel clock reading, as the R-A rule needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "no production source yet (module docs)")
)]
pub(crate) struct ClockReading {
    /// `CLOCK_REALTIME`, nanoseconds since the Unix epoch.
    pub(crate) realtime_ns: i128,
    /// The kernel calls the clock disciplined (not `TIME_ERROR`, `STA_UNSYNC` clear).
    pub(crate) synchronised: bool,
    /// The kernel's maximum error, in microseconds.
    pub(crate) max_error_us: i64,
}

/// The kernel clock this verifier reads.
pub(crate) trait KernelClock: Send + Sync {
    /// One reading; `None` when it cannot be read or this process has no source.
    fn read(&self) -> Option<ClockReading>;

    /// Whether this process has a source at all: `false` names the cause `no_source` rather than `unreadable`.
    fn has_source(&self) -> bool {
        true
    }
}

/// The production agent's clock source: none (module docs, "Clock source").
pub(crate) struct NoKernelClock;

impl KernelClock for NoKernelClock {
    fn read(&self) -> Option<ClockReading> {
        None
    }

    fn has_source(&self) -> bool {
        false
    }
}

/// The trusted-time state of one reading: its `clock_state` log field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClockState {
    /// A synchronised reading within [`SYNC_MAX_ERROR_US`].
    Trusted,
    /// This process has no trusted clock source (production until `TrustedClock`; SEAM-01 owners' ruling (c)).
    NoSource,
    /// The source gave no reading.
    Unreadable,
    /// The kernel does not call the clock disciplined.
    Unsynchronised,
    /// The kernel's maximum error is negative or over [`SYNC_MAX_ERROR_US`].
    ErrorBoundExceeded,
}

impl ClockState {
    /// The `clock_state` field.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::NoSource => "no_source",
            Self::Unreadable => "unreadable",
            Self::Unsynchronised => "unsynchronised",
            Self::ErrorBoundExceeded => "error_bound_exceeded",
        }
    }

    /// The cause in words, for the `cause` field.
    const fn cause(self) -> &'static str {
        match self {
            Self::Trusted => "a synchronised reading within the 5 s error bound",
            Self::NoSource => {
                "this agent has no trusted clock source (no kernel-clock link, SEAM-01 owners' ruling (c))"
            }
            Self::Unreadable => "the clock source gave no reading",
            Self::Unsynchronised => "the kernel clock is not synchronised",
            Self::ErrorBoundExceeded => "the kernel clock's maximum error is negative or over 5 s",
        }
    }
}

/// The rate limit on the untrusted-time log lines of one verifier (SEAM-18: WARN never at request rate; the pattern
/// of the kernel's `first_unserved_principal_facts`, widened to state transitions). Until `TrustedClock` every cluster
/// request lands on the refusal, so only the first untrusted reading and each change of [`ClockState`] warn; a repeat
/// of the same state logs at debug and is counted, and the next warning carries that count as `suppressed`. A return
/// to trusted time logs once at info.
pub(crate) struct ClockLog {
    /// The last reading's state and how many repeats of it logged at debug.
    last: Mutex<(ClockState, u64)>,
}

impl ClockLog {
    /// A log that has seen trusted time only, so the first untrusted reading is a transition and warns.
    pub(crate) const fn new() -> Self {
        Self {
            last: Mutex::new((ClockState::Trusted, 0)),
        }
    }

    /// Records `state`: `Some(suppressed)` when it differs from the last reading's (logged at warn, or info for a
    /// return to trusted time), with the previous state's repeats; `None` for a repeat.
    pub(crate) fn transition(&self, state: ClockState) -> Option<u64> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.0 == state {
            last.1 = last.1.saturating_add(1);
            return None;
        }
        let suppressed = if last.0 == ClockState::Trusted {
            0
        } else {
            last.1
        };
        *last = (state, 0);
        Some(suppressed)
    }

    /// Logs one reading's `state` under the rate limit; `max_error_us` is the reading's, when there was one.
    fn note(&self, state: ClockState, max_error_us: Option<i64>) {
        match (state, self.transition(state)) {
            (ClockState::Trusted, None) => {}
            (ClockState::Trusted, Some(suppressed)) => tracing::info!(
                clock_state = state.as_str(),
                suppressed,
                "cluster session: trusted time restored; cluster sessions are verified again"
            ),
            (_, Some(suppressed)) => tracing::warn!(
                clock_state = state.as_str(),
                cause = state.cause(),
                max_error_us,
                suppressed,
                "cluster session: no trusted time, 503 AUZ_TIME_UNTRUSTED before any lookup; cluster sessions stay \
                 503 until a trusted reading exists (TrustedClock); repeats of this state log at debug"
            ),
            (_, None) => tracing::debug!(
                clock_state = state.as_str(),
                max_error_us,
                "cluster session: no trusted time, 503 AUZ_TIME_UNTRUSTED before any lookup"
            ),
        }
    }
}

/// The R-A reading (XO ruling of 10 November 2026): the upper end of `[now - maxerror, now + maxerror]` in Unix ms,
/// the protective side for a check that refuses at or past a deadline; `None` when there is no source, the clock is
/// unreadable or unsynchronised, or its maximum error is negative or over [`SYNC_MAX_ERROR_US`]. Each reading's state
/// goes to `log` ([`ClockLog`]: the cause at warn on the first untrusted reading and each transition, debug otherwise).
pub(crate) fn cluster_now(clock: &dyn KernelClock, log: &ClockLog) -> Option<u64> {
    // SEAM-14 OD-AUZ-05: cluster expiry is judged on trusted time only, never the local wall clock; until SEAM-06
    // TrustedClock this one call site reads the synchronised kernel clock's upper bound (R-A), and nothing extends,
    // skips or treats a missing reading as "no expiry". SEAM-01 owners' ruling (c), 13 November 2026: the agent never
    // links nv-stx-kernel-clock (INV-WS-09, layers.toml); production has no source, so this answers 503
    // AUZ_TIME_UNTRUSTED (refused, never forged) until TrustedClock replaces the source here
    let reading = clock.read();
    let state = match reading {
        None if !clock.has_source() => ClockState::NoSource,
        None => ClockState::Unreadable,
        Some(r) if !r.synchronised => ClockState::Unsynchronised,
        Some(r) if !(0..=SYNC_MAX_ERROR_US).contains(&r.max_error_us) => {
            ClockState::ErrorBoundExceeded
        }
        Some(_) => ClockState::Trusted,
    };
    log.note(state, reading.map(|r| r.max_error_us));
    let r = reading.filter(|_| state == ClockState::Trusted)?;
    let ms = i64::try_from(r.realtime_ns.div_euclid(1_000_000)).ok()?;
    // the bound in whole milliseconds, rounded up, as nv-stx-lb's interval: never more precision than the kernel's
    let err_ms = (r.max_error_us + 999) / 1_000;
    u64::try_from(ms.checked_add(err_ms + 1)?).ok()
}

/// The one reading of one verification, taken at the verifier's clock step and kept for the lookup's deadline.
struct OneReading<'a> {
    clock: &'a dyn KernelClock,
    log: &'a ClockLog,
    now: OnceLock<Option<u64>>,
}

impl Clock for OneReading<'_> {
    fn now_ms(&self) -> Option<u64> {
        *self.now.get_or_init(|| cluster_now(self.clock, self.log))
    }
}

/// Storage's Authorization role over the SCC: one dispatch, its answer.
pub(crate) trait StorageScc: Send + Sync {
    /// Sends `request` over a fresh SCC session.
    ///
    /// # Errors
    /// [`ProductDispatchError`].
    fn dispatch(&self, request: &DispatchRequest)
    -> Result<DispatchResponse, ProductDispatchError>;
}

/// Opens one SCC session to the storage role.
type Dial = dyn Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync;

/// The storage role's supervisor socket (SEAM-12 0x0005, `<runtime>/supervisor/storage/supervisor.sock`) and the
/// instance token of its current launch, which the role supervisor sets when it launches nv-stx-storage (SEAM-19
/// §3.6); without one nothing is dialled.
pub(crate) struct SupervisorStorageScc {
    dial: Box<Dial>,
    launch: Mutex<Option<Arc<InstanceToken>>>,
}

impl SupervisorStorageScc {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self {
            dial: Box::new(move || {
                nv_stx_net::bind::connect_unix_seqpacket(&socket, SCC_TIMEOUT)
                    .map(|c| Box::new(super::kms_relay::Dialled(c)) as Box<dyn SccTransport + Send>)
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))
            }),
            launch: Mutex::new(None),
        }
    }

    /// A test's launch: the storage role behind `dial` was started with `token`.
    #[cfg(test)]
    pub(crate) fn launched(
        token: InstanceToken,
        dial: impl Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            dial: Box::new(dial),
            launch: Mutex::new(Some(Arc::new(token))),
        }
    }
}

impl StorageScc for SupervisorStorageScc {
    fn dispatch(
        &self,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, ProductDispatchError> {
        // no launch this agent supervises: there is no token to hold the role to, so nothing is dialled
        let token = self
            .launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(ProductDispatchError::Unavailable)?;
        let mut t = (self.dial)().map_err(|_| ProductDispatchError::Unavailable)?;
        scc::product_dispatch(&mut *t, &token, HandlerRole::Authorization, request)
    }
}

/// The cluster bearer check: the clock it reads and the storage role it asks.
pub(crate) struct ClusterVerifier {
    clock: Arc<dyn KernelClock>,
    /// The rate limit on this verifier's untrusted-time lines.
    clock_log: ClockLog,
    scc: Arc<dyn StorageScc>,
}

impl ClusterVerifier {
    pub(crate) fn new(clock: Arc<dyn KernelClock>, scc: Arc<dyn StorageScc>) -> Self {
        Self {
            clock,
            clock_log: ClockLog::new(),
            scc,
        }
    }

    /// Verifies `presented` (the one `Authorization: Bearer` value, `None` when there is none or it is not a bearer)
    /// for request `request` (module docs, "Order").
    ///
    /// # Errors
    /// The code to refuse with: `AUZ_TOKEN_INVALID`, `AUZ_TOKEN_EXPIRED` or `AUZ_SESSION_REVOKED` (401),
    /// `AUZ_TIME_UNTRUSTED` or `AUZ_DEPENDENCY_UNAVAILABLE` (503).
    pub(crate) fn verify(
        &self,
        presented: Option<&str>,
        request: &RequestId,
    ) -> Result<VerifiedClusterSession, ErrorCode> {
        let clock = OneReading {
            clock: self.clock.as_ref(),
            log: &self.clock_log,
            now: OnceLock::new(),
        };
        let mut resolve =
            |h: &TokenHash| self.resolve(h, request, clock.now.get().copied().flatten());
        // SEAM-14 INV-AUZ-49: verified for ClusterMgmt(<the cluster storage serves>) only; a missing or non-bearer
        // header is the empty text, refused by the parse like an unknown token
        cluster_session::verify_cluster_access(presented.unwrap_or(""), &clock, &mut resolve)
            .map_err(refusal)
    }

    /// One lookup by `hash`, at the verifier's reading `now`.
    fn resolve(
        &self,
        hash: &TokenHash,
        request: &RequestId,
        now: Option<u64>,
    ) -> Result<Option<(ResolvedSession, ClusterId)>, StoreError> {
        // the verifier reads the clock before it asks; without a reading nothing is asked
        let now = now.ok_or(StoreError::Unavailable)?;
        let rq = DispatchRequest {
            request_id: request.as_bytes().to_vec(),
            operation: OP_SESSION_RESOLVE.to_owned(),
            // the hash only, never the token text; nothing here logs it (DispatchRequest's Debug prints its length)
            body: hash.as_bytes().to_vec(),
            deadline_unix_ms: now.saturating_add(SCC_BUDGET_MS),
            ..DispatchRequest::default()
        };
        let answer = self.scc.dispatch(&rq).map_err(|e| {
            tracing::warn!(error = %e, "cluster session: storage's resolve is unavailable over the SCC");
            StoreError::Unavailable
        })?;
        // SEAM-14 INV-AUZ-41: only storage's NOT_FOUND is a miss; every other answer it gives is a store failure,
        // 503 and never a 401 that would send the client to log in again
        if answer.status != 200 {
            tracing::warn!(
                status = answer.status,
                "cluster session: storage refused the resolve"
            );
            return Err(StoreError::Unavailable);
        }
        wire::decode(&answer.body).map_err(|e| {
            tracing::warn!(error = %e, "cluster session: storage's resolve answer is malformed");
            StoreError::Unavailable
        })
    }
}

/// The code a cluster session refusal renders (module docs).
fn refusal(e: AuthError) -> ErrorCode {
    match e {
        AuthError::TimeUntrusted => auz::AUZ_TIME_UNTRUSTED,
        AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        AuthError::TokenExpired => auz::AUZ_TOKEN_EXPIRED,
        AuthError::SessionRevoked => auz::AUZ_SESSION_REVOKED,
        // SEAM-14 INV-AUZ-41: everything else, a principal's state included, is the unknown token's answer
        _ => auz::AUZ_TOKEN_INVALID,
    }
}

/// Whether `code` is one of the 503s of [`ClusterVerifier::verify`], rendered as a problem rather than the §3.8 401.
pub(crate) fn is_unavailable(code: ErrorCode) -> bool {
    code == auz::AUZ_TIME_UNTRUSTED || code == auz::AUZ_DEPENDENCY_UNAVAILABLE
}
