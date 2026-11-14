//! The cluster bearer check of `agent.mgmt.cluster` (SEAM-12 0x0007; S1.18 cluster session verifier, step 5): the
//! audience-bound cluster token check that runs before routing (SEAM-14 §3.7; XO assignment of 13 November 2026).
//!
//! - **Order.** [`ClusterVerifier::verify`] runs `nv_stx_auth::cluster_session::verify_cluster_access`: the bearer's
//!   strict `nvx1a_` parse (anything else is `AUZ_TOKEN_INVALID`, the answer an unknown token gets), then one lookup,
//!   which brings storage's qualified time; no trusted time is `AUZ_TIME_UNTRUSTED` 503, before anything the answer
//!   found is looked at; then the record checks. A pass reaches the route; every failure is refused before routing.
//! - **Lookup.** One `ProductDispatch` over a fresh SCC session to storage's Authorization role
//!   (`nv_stx_mgmt_api::scc::product_dispatch`, `HelloAck` checked against the storage launch's instance token):
//!   operation [`OP_SESSION_RESOLVE`], body the 32-byte SHA-256 of the presented token, never its text, deadline
//!   `DEADLINE_NO_WALL_CLOCK` (the agent has no wall clock: storage clamps it to its own now + 5 s, and each SCC send
//!   and receive here is bounded by [`SCC_TIMEOUT`] on the monotonic clock). The 200 body is decoded with
//!   `cluster_session::wire`: `NOT_FOUND` is a miss, answered `AUZ_TOKEN_INVALID` 401 exactly like an unknown token;
//!   a body that does not decode, any other status (storage's 503 other than `AUZ_TIME_UNTRUSTED` included), no launch
//!   token or a failed session is a store failure, `AUZ_DEPENDENCY_UNAVAILABLE` 503, never a 401.
//! - **Time** (SEAM-14 OD-AUZ-05; XO ruling TT-A1: storage's qualified time, SEAM-06 T2, over the SCC). The agent never
//!   reads a wall clock. Both answers carry storage's reading `[lower_ms, upper_ms]` and its quality; [`judge`] accepts
//!   it only at quality `Qualified` and an interval at most 2 x 5 s wide (R-A's error bound), and the session is judged
//!   at `upper_ms` plus the agent's own monotonic time elapsed since it sent the request ([`Monotonic`], rounded up),
//!   so every error leans toward refusing. An answer without the time (an older storage), a worse quality, a wider
//!   interval, or storage's own 503 `AUZ_TIME_UNTRUSTED` (no TimePolicy row, not yet qualified) is 503
//!   `AUZ_TIME_UNTRUSTED`. The reading serves the one request it answered: nothing caches it.
//! - **Concealment.** A suspended or deleted principal and a moved principal generation answer exactly like an unknown
//!   token (the verifier's rule; nv-stx5's and nv-stx7's rulings of 13 November 2026).
//! - **Logs.** Never the token or its hash (the hash is an index key): a refusal logs its code, a dispatch failure its
//!   error kind or the status only. The untrusted-time refusal is rate-limited ([`ClockLog`]): the first one and each
//!   change of `clock_state` warn, naming the cause; repeats log at debug.
//!
//! **Interim, fail closed (both in the PR body).**
//! - *Launch token.* The agent holds no storage launch instance token until the role supervisor launches storage
//!   (WP-D3-14 task 0), so in production [`SupervisorStorageScc`] dials nothing and every lookup is a store failure:
//!   503 `AUZ_DEPENDENCY_UNAVAILABLE`.
//! - *Read-only.* The idle deadline is never extended here (the issuer/refresh slice's CAS write).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_auth::AuthError;
use nv_stx_auth::cluster_session::{self, ResolveAnswer, VerifiedClusterSession, wire};
use nv_stx_auth::local::StoreError;
use nv_stx_auth::token::TokenHash;
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_errors::{ErrorCode, auz};
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{self, HandlerRole, ProductDispatchError, SccTransport};
use nv_stx_types::id::RequestId;

/// The host-internal Authorization-role operation storage answers (`nv-stx-storage` `scc_session`).
pub(crate) const OP_SESSION_RESOLVE: &str = "internal.auz.session_resolve";
/// SEAM-14 OD-AUZ-05 (R-A's bound, kept for storage's reading): the largest error accepted, 5 s either side, so the
/// widest interval is twice this.
pub(crate) const MAX_ERROR_MS: u64 = 5_000;
/// The bound on each SCC send and receive, on the monotonic clock.
const SCC_TIMEOUT: Duration = Duration::from_secs(4);

/// The agent's monotonic clock: the one time source it reads itself (never a wall clock).
pub(crate) trait Monotonic: Send + Sync {
    /// Nanoseconds since an arbitrary fixed origin of this process; never goes back.
    fn now_ns(&self) -> u64;
}

/// The production [`Monotonic`]: `std::time::Instant` (`CLOCK_MONOTONIC`).
pub(crate) struct InstantClock;

impl Monotonic for InstantClock {
    fn now_ns(&self) -> u64 {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        u64::try_from(ORIGIN.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// Why one answer gives trusted time or not: its `clock_state` log field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClockState {
    /// Storage's qualified reading, within the bound.
    Trusted,
    /// Storage answered 503 `AUZ_TIME_UNTRUSTED`: it has no qualified time.
    StorageUntrusted,
    /// The answer carried no time (an older storage).
    Absent,
    /// The reading's quality is not `Qualified` (the development test clock, or an unknown code).
    NotQualified,
    /// The reading's interval is wider than 2 x [`MAX_ERROR_MS`].
    ErrorBoundExceeded,
}

impl ClockState {
    /// The `clock_state` field.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::StorageUntrusted => "storage_untrusted",
            Self::Absent => "absent",
            Self::NotQualified => "not_qualified",
            Self::ErrorBoundExceeded => "error_bound_exceeded",
        }
    }

    /// The cause in words, for the `cause` field.
    const fn cause(self) -> &'static str {
        match self {
            Self::Trusted => "storage's qualified time within the 5 s error bound",
            Self::StorageUntrusted => {
                "storage has no qualified time (no TimePolicy row, or its sources do not qualify yet)"
            }
            Self::Absent => "storage's answer carried no time (an older storage)",
            Self::NotQualified => "storage's reading is not of quality Qualified",
            Self::ErrorBoundExceeded => "storage's reading is wider than the 5 s error bound",
        }
    }
}

/// The rate limit on the untrusted-time log lines of one verifier (SEAM-18: WARN never at request rate; the pattern
/// of the kernel's `first_unserved_principal_facts`, widened to state transitions). Only the first untrusted answer and
/// each change of [`ClockState`] warn; a repeat of the same state logs at debug and is counted, and the next warning
/// carries that count as `suppressed`. A return to trusted time logs once at info.
pub(crate) struct ClockLog {
    /// The last answer's state and how many repeats of it logged at debug.
    last: Mutex<(ClockState, u64)>,
}

impl ClockLog {
    /// A log that has seen trusted time only, so the first untrusted answer is a transition and warns.
    pub(crate) const fn new() -> Self {
        Self {
            last: Mutex::new((ClockState::Trusted, 0)),
        }
    }

    /// Records `state`: `Some(suppressed)` when it differs from the last answer's (logged at warn, or info for a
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

    /// Logs one answer's `state` under the rate limit.
    fn note(&self, state: ClockState) {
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
                suppressed,
                "cluster session: no trusted time, 503 AUZ_TIME_UNTRUSTED; cluster sessions stay 503 until a \
                 trusted reading exists (TrustedClock: storage's qualified time); repeats of this state log at debug"
            ),
            (_, None) => tracing::debug!(
                clock_state = state.as_str(),
                "cluster session: no trusted time, 503 AUZ_TIME_UNTRUSTED"
            ),
        }
    }
}

/// The trusted time of one answer: storage's reading `time`, judged (module docs, "Time"), at `upper_ms` plus
/// `elapsed` (the monotonic time since the request was sent) rounded up to whole milliseconds; `None` with its cause.
pub(crate) fn judge(time: Option<wire::ServedTime>, elapsed: Duration) -> Result<u64, ClockState> {
    // SEAM-14 OD-AUZ-05: (XO ruling TT-A1) storage's qualified time over the SCC, the only time a cluster session is
    // judged on; nothing here reads a wall clock, and a missing or doubtful reading is refused, never forged
    let t = time.ok_or(ClockState::Absent)?;
    if t.quality != wire::QUALITY_QUALIFIED {
        return Err(ClockState::NotQualified);
    }
    if t.upper_ms.saturating_sub(t.lower_ms) > 2 * MAX_ERROR_MS {
        return Err(ClockState::ErrorBoundExceeded);
    }
    let elapsed_ms = u64::try_from(elapsed.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
    // this reading answers this request only; any future reuse must add the monotonic time elapsed since that send,
    // never a bare upper_ms
    Ok(t.upper_ms.saturating_add(elapsed_ms))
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

/// Whether `answer` is storage's own 503 `AUZ_TIME_UNTRUSTED` (it has no qualified time).
fn storage_untrusted(answer: &DispatchResponse) -> bool {
    #[derive(serde::Deserialize)]
    struct P {
        detail_code: Option<String>,
    }
    answer.status == 503
        && serde_json::from_slice::<P>(&answer.body)
            .ok()
            .and_then(|p| p.detail_code)
            .is_some_and(|d| auz::AUZ_TIME_UNTRUSTED.name() == Some(d.as_str()))
}

/// The cluster bearer check: the storage role it asks and the monotonic clock it times the asking on.
pub(crate) struct ClusterVerifier {
    scc: Arc<dyn StorageScc>,
    /// The elapsed-time source (nv-stx7's TT-A1 condition: injectable, never `Instant::now()` in the verifier).
    mono: Arc<dyn Monotonic>,
    /// The rate limit on this verifier's untrusted-time lines.
    clock_log: ClockLog,
}

impl ClusterVerifier {
    /// The production verifier: elapsed time on [`InstantClock`].
    pub(crate) fn new(scc: Arc<dyn StorageScc>) -> Self {
        Self::with_monotonic(scc, Arc::new(InstantClock))
    }

    /// A verifier timing its lookups on `mono`.
    pub(crate) fn with_monotonic(scc: Arc<dyn StorageScc>, mono: Arc<dyn Monotonic>) -> Self {
        Self {
            scc,
            mono,
            clock_log: ClockLog::new(),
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
        let mut resolve = |h: &TokenHash| self.resolve(h, request);
        // SEAM-14 INV-AUZ-49: verified for ClusterMgmt(<the cluster storage serves>) only; a missing or non-bearer
        // header is the empty text, refused by the parse like an unknown token
        cluster_session::verify_cluster_access(presented.unwrap_or(""), &mut resolve)
            .map_err(refusal)
    }

    /// One lookup by `hash`, and the trusted time its answer brings.
    fn resolve(&self, hash: &TokenHash, request: &RequestId) -> Result<ResolveAnswer, StoreError> {
        let rq = DispatchRequest {
            request_id: request.as_bytes().to_vec(),
            operation: OP_SESSION_RESOLVE.to_owned(),
            // the hash only, never the token text; nothing here logs it (DispatchRequest's Debug prints its length)
            body: hash.as_bytes().to_vec(),
            // the agent has no wall clock: storage clamps every deadline to its own now + 5 s, and the SCC timeout
            // bounds the wait here on the monotonic clock
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            ..DispatchRequest::default()
        };
        // nv-stx7's TT-A1 condition: elapsed time is measured from the send (taken before the dial), never from the
        // answer's arrival, so it can only overstate
        let sent = self.mono.now_ns();
        let answer = self.scc.dispatch(&rq).map_err(|e| {
            tracing::warn!(error = %e, "cluster session: storage's resolve is unavailable over the SCC");
            StoreError::Unavailable
        })?;
        let elapsed = Duration::from_nanos(self.mono.now_ns().saturating_sub(sent));
        // SEAM-14 OD-AUZ-05: storage without qualified time refuses before any read; the agent answers it 503
        // AUZ_TIME_UNTRUSTED, like every other answer without trusted time
        if storage_untrusted(&answer) {
            self.clock_log.note(ClockState::StorageUntrusted);
            return Ok(ResolveAnswer {
                now_ms: None,
                found: None,
            });
        }
        // SEAM-14 INV-AUZ-41: only storage's NOT_FOUND is a miss; every other answer it gives is a store failure,
        // 503 and never a 401 that would send the client to log in again
        if answer.status != 200 {
            tracing::warn!(
                status = answer.status,
                "cluster session: storage refused the resolve"
            );
            return Err(StoreError::Unavailable);
        }
        let decoded = wire::decode(&answer.body).map_err(|e| {
            tracing::warn!(error = %e, "cluster session: storage's resolve answer is malformed");
            StoreError::Unavailable
        })?;
        let now_ms = match judge(decoded.time, elapsed) {
            Ok(now) => {
                self.clock_log.note(ClockState::Trusted);
                Some(now)
            }
            Err(state) => {
                self.clock_log.note(state);
                None
            }
        };
        Ok(ResolveAnswer {
            now_ms,
            found: decoded.found,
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
