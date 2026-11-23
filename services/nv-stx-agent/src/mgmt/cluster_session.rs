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
//!   token or a failed session is a store failure, `AUZ_DEPENDENCY_UNAVAILABLE` 503, never a 401. The one exception
//!   is storage's own 503 whose typed `detail_code` is `MD_QUORUM_UNAVAILABLE` ([`storage_quorum_lost`]): metadata
//!   quorum loss stays that code (SEAM-14 §6, never an `AUZ_*` code), rendered on this management listener as
//!   `code = dependency_unavailable` (SEAM-20 OD-ERR-18 (b), `super::local::problem_body`). A timeout, a broken
//!   channel or anything unparsed is never classified as quorum loss.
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
//! **Launch token.** [`SupervisorStorageScc`] holds the instance token of the storage launch the agent's storage
//! launch (`super::storage_launch`) ran through the helper, set by [`SupervisorStorageScc::hold`] only after the helper
//! said `executed`. Until then (no admitted storage release, a refused launch, no helper result) it dials nothing and
//! every lookup is a store failure: 503 `AUZ_DEPENDENCY_UNAVAILABLE` (fail closed).
//!
//! **Cache.** None: every dispatch on this listener reads the session again, so a revoke (S4.21's cluster logout,
//! [`ClusterVerifier::revoke`]) takes effect at the next request (nv-stx7's condition 3).
//!
//! **Interim, fail closed.** *Read-only:* the idle deadline is never extended here (the issuer/refresh slice's CAS
//! write).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use nv_stx_auth::cluster_session::issue_wire::Revoked;
use nv_stx_auth::cluster_session::{
    self, ClusterRefusal, ResolveAnswer, ResolveFailure, VerifiedClusterSession, wire,
};
use nv_stx_auth::token::{self, TokenHash, TokenKind};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_errors::{ErrorCode, auz, md};
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{
    HandlerRole, ProductDispatchError, ProviderOrigin, Role, SccSession, SccTransport,
    StorageDiscoveryReport,
};
use nv_stx_types::id::RequestId;

/// The host-internal Authorization-role operation storage answers (`nv-stx-storage` `scc_session`).
pub(crate) const OP_SESSION_RESOLVE: &str = "internal.auz.session_resolve";
/// SEAM-14 OD-AUZ-05 (R-A's bound, kept for storage's reading): the largest error accepted, 5 s either side, so the
/// widest interval is twice this.
pub(crate) const MAX_ERROR_MS: u64 = 5_000;
/// The bound on each SCC send and receive, on the monotonic clock; also the bound on the wait for the one shared
/// storage session ([`SupervisorStorageScc`]).
const SCC_TIMEOUT: Duration = Duration::from_secs(4);
/// The longest park between two tries of [`lock_within`].
const MAX_PARK: Duration = Duration::from_millis(8);

/// Takes `m` within `bound` on the monotonic clock (`std::time::Instant`), or `None` when another holder kept it that
/// long: a `try_lock` loop parking 1 ms, doubling up to [`MAX_PARK`], never past the bound. A poisoned lock is taken as
/// it is (as `lock().unwrap_or_else(PoisonError::into_inner)` does). Blocking: callers run off the async runtime.
pub(crate) fn lock_within<T>(m: &Mutex<T>, bound: Duration) -> Option<MutexGuard<'_, T>> {
    // a bound past the clock's range cannot be measured: refused, never an unbounded wait
    let deadline = Instant::now().checked_add(bound)?;
    let mut park = Duration::from_millis(1);
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(TryLockError::WouldBlock) => {}
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        std::thread::sleep(park.min(left));
        park = park.saturating_mul(2).min(MAX_PARK);
    }
}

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

/// Why storage gave no answer over the SCC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SccFailure {
    /// The queue for the one storage session is full: nothing was sent (503, retry).
    Busy,
    /// Nothing was sent: no launch, the dial or `HELLO` failed, or the request was refused before any part left.
    NotSent,
    /// A part was sent and no answer came: storage may have acted.
    Unknown,
}

impl std::fmt::Display for SccFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Busy => "the storage SCC queue is full; nothing sent",
            Self::NotSent => "storage was not reached over the SCC; nothing sent",
            Self::Unknown => "storage did not answer after the dispatch was sent",
        })
    }
}

/// Storage over the SCC: the agent's own dispatches, and a provider's request relayed byte for byte.
pub(crate) trait StorageScc: Send + Sync {
    /// Sends `request` to `handler` under the agent's own (host) origin.
    ///
    /// # Errors
    /// [`SccFailure`].
    fn dispatch(
        &self,
        handler: HandlerRole,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure>;

    /// Relays `encoded`, a provider's request with ID `id`, to `handler` byte for byte under `origin` (SEAM-16
    /// §3.19.5 host method `0x0101` `metadata.dispatch`).
    ///
    /// # Errors
    /// [`SccFailure`].
    fn forward(
        &self,
        handler: HandlerRole,
        id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure>;

    /// (S1.6 task 5) One read-only storage discovery pass: the `StorageDiscoveryReport` that answered the query,
    /// checked (`nv_stx_mgmt_api::scc::check_report`); a report naming an error is returned as it is. A source that
    /// cannot ask answers [`SccFailure::NotSent`].
    ///
    /// # Errors
    /// [`SccFailure`].
    fn storage_discovery(&self) -> Result<StorageDiscoveryReport, SccFailure> {
        Err(SccFailure::NotSent)
    }

    /// (q192 G5 PR2) One pool adopt of the XFS mounted at `mount` whose fs UUID is `fs_uuid`: storage's checked
    /// answer (`nv_stx_mgmt_api::scc::check_adopt_result`). A source that cannot ask answers [`SccFailure::NotSent`].
    ///
    /// # Errors
    /// [`SccFailure`]: `Unknown` once the request left, since storage may have adopted.
    fn storage_pool_adopt(
        &self,
        _mount: &str,
        _fs_uuid: [u8; 16],
    ) -> Result<nv_stx_mgmt_api::scc::AdoptAnswer, SccFailure> {
        Err(SccFailure::NotSent)
    }
}

/// Opens one SCC session to the storage role.
type Dial = dyn Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync;

/// The one open session and the launch it was checked against.
type Shared = Option<(Arc<InstanceToken>, SccSession<Box<dyn SccTransport + Send>>)>;

/// (#2250 review M1) How many requests may wait for, or use, the one storage session at once; one more is answered
/// [`SccFailure::Busy`] (503) with nothing sent. The wait for the session itself is bounded by [`SCC_TIMEOUT`] on the
/// monotonic clock ([`lock_within`]); past it the request is answered [`SccFailure::Busy`] with nothing sent.
pub(crate) const MAX_SCC_QUEUE: usize = 8;

/// The storage role's supervisor socket (SEAM-12 0x0005, `<runtime>/supervisor/storage/supervisor.sock`) and the
/// instance token of its current launch, which the agent's storage launch (`super::storage_launch`) holds once the
/// helper ran that launch (SEAM-19 §3.6, §3.7); without one nothing is dialled.
///
/// This is the one storage token source of the agent (nv-stx3's condition): `lifecycle::serve` owns it in one `Arc`,
/// shared by the cluster session check, the cluster dispatch's relayed writes and the storage launch, and any later
/// storage SCC user takes the same `Arc`.
///
/// (#2250 review M1) Storage serves at most two agent SCC connections (`scc_metadata` `MAX_AGENT_CONNECTIONS`), so
/// the agent keeps one: opened on first use, shared by every cluster request (the session check and the security
/// profile's relayed write alike), used by one at a time under a lock with at most [`MAX_SCC_QUEUE`] waiting. A
/// session whose exchange failed after a part was sent is dropped and the next request opens another; so is one
/// checked against an earlier launch (a new [`SupervisorStorageScc::hold`] replaces the token the session was opened
/// with, so the next request drops that session before it sends anything).
pub(crate) struct SupervisorStorageScc {
    dial: Box<Dial>,
    launch: Mutex<Option<Arc<InstanceToken>>>,
    shared: Mutex<Shared>,
    queued: AtomicUsize,
    /// The bound on the wait for `shared` ([`SCC_TIMEOUT`]; a test's shorter one).
    lock_wait: Duration,
    /// S4.13 slice 1: one capability query at a time on its own fresh session (storage serves at most two agent
    /// connections, one of them `shared`), waited for at most `lock_wait`.
    capability_gate: Mutex<()>,
    /// (S1.6 task 5) The next storage discovery query's `request_id`, from 1; q192 G5 PR2's pool adopt draws from it
    /// too.
    discovery_ids: AtomicU64,
}

/// One place in the queue, given back on drop.
struct Queued<'a>(&'a AtomicUsize);

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SupervisorStorageScc {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self::with_dial(
            Box::new(move || {
                nv_stx_net::bind::connect_unix_seqpacket(&socket, SCC_TIMEOUT)
                    .map(|c| Box::new(super::kms_relay::Dialled(c)) as Box<dyn SccTransport + Send>)
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))
            }),
            None,
        )
    }

    fn with_dial(dial: Box<Dial>, launch: Option<Arc<InstanceToken>>) -> Self {
        Self {
            dial,
            launch: Mutex::new(launch),
            shared: Mutex::new(None),
            queued: AtomicUsize::new(0),
            lock_wait: SCC_TIMEOUT,
            capability_gate: Mutex::new(()),
            discovery_ids: AtomicU64::new(1),
        }
    }

    /// A test's launch: the storage role behind `dial` was started with `token`.
    #[cfg(test)]
    pub(crate) fn launched(
        token: InstanceToken,
        dial: impl Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync + 'static,
    ) -> Self {
        Self::with_dial(Box::new(dial), Some(Arc::new(token)))
    }

    /// Holds `token` as the current storage launch's: only a role whose `HelloAck` returns it is used from now on, and
    /// a shared session opened under an earlier launch is dropped by the next request. Called only after the helper's
    /// result says the launch carrying it ran.
    pub(crate) fn hold(&self, token: InstanceToken) {
        *self.launch.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(token));
    }

    /// Holds no launch: every request answers [`SccFailure::NotSent`], without a dial, until the next
    /// [`SupervisorStorageScc::hold`].
    pub(crate) fn release(&self) {
        *self.launch.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Whether the storage role behind the socket is the launch carrying `token`: one fresh SCC session's `Hello`, its
    /// `HelloAck` checked against `token` as the storage role (`check_hello_ack`, constant-time token match), then
    /// closed. The agent's start adopts a running storage only on `Ok` (`super::storage_launch`); nothing else is sent.
    ///
    /// # Errors
    /// The dial failed, storage did not answer, or its `HelloAck` was refused (the text names why, never a token).
    pub(crate) fn proves(&self, token: &InstanceToken) -> Result<(), String> {
        let t = (self.dial)().map_err(|e| format!("the supervisor socket was not reached: {e}"))?;
        SccSession::open(t, token, Role::Storage)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Whether a launch is held: the storage relaunch ticker's stop condition (`super::storage_launch`, storage
    /// admission PR2: it never restarts a storage whose token is held), and the tests' view of the launch state.
    pub(crate) fn holds_launch(&self) -> bool {
        self.launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Runs `exchange` on the shared session (opening one if there is none, or it broke, or it was checked against
    /// another launch), after a place in the bounded queue.
    fn on_session<R>(
        &self,
        exchange: impl FnOnce(
            &mut SccSession<Box<dyn SccTransport + Send>>,
        ) -> Result<R, ProductDispatchError>,
    ) -> Result<R, SccFailure> {
        // #2250 review M1: a bounded queue, never an unbounded pile-up behind one slow exchange
        if self.queued.fetch_add(1, Ordering::SeqCst) >= MAX_SCC_QUEUE {
            self.queued.fetch_sub(1, Ordering::SeqCst);
            tracing::warn!(
                queue = MAX_SCC_QUEUE,
                "storage SCC: queue full; answered 503 with nothing sent"
            );
            return Err(SccFailure::Busy);
        }
        let _place = Queued(&self.queued);
        // no launch this agent supervises: there is no token to hold the role to, so nothing is dialled
        let token = self
            .launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(SccFailure::NotSent)?;
        // the wait for the one session is bounded on the monotonic clock: past it, 503 with nothing sent, as a full
        // queue is (never an unbounded wait behind a slow exchange)
        let Some(mut shared) = lock_within(&self.shared, self.lock_wait) else {
            tracing::warn!(
                wait_ms = u64::try_from(self.lock_wait.as_millis()).unwrap_or(u64::MAX),
                "storage SCC: the shared session stayed busy past the wait; answered 503 with nothing sent"
            );
            return Err(SccFailure::Busy);
        };
        let usable = shared
            .as_ref()
            .is_some_and(|(t, s)| Arc::ptr_eq(t, &token) && !s.broken());
        if !usable {
            *shared = None;
            let t = (self.dial)().map_err(|_| SccFailure::NotSent)?;
            let s = SccSession::open(t, &token, Role::Storage).map_err(|e| {
                tracing::warn!(error = %e, "storage SCC: the session did not open");
                SccFailure::NotSent
            })?;
            *shared = Some((Arc::clone(&token), s));
        }
        let Some((_, s)) = shared.as_mut() else {
            return Err(SccFailure::NotSent);
        };
        match exchange(s) {
            Ok(answer) => Ok(answer),
            Err(e) => {
                // a part left only if the session broke; a refusal before sending keeps it
                let sent = s.broken();
                tracing::warn!(error = %e, sent, "storage SCC: no answer");
                if sent {
                    *shared = None;
                    Err(SccFailure::Unknown)
                } else {
                    Err(SccFailure::NotSent)
                }
            }
        }
    }
}

impl StorageScc for SupervisorStorageScc {
    fn dispatch(
        &self,
        handler: HandlerRole,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        self.on_session(|s| s.dispatch(handler, request))
    }

    fn forward(
        &self,
        handler: HandlerRole,
        id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        self.on_session(|s| s.forward(handler, id, encoded, origin))
    }

    fn storage_discovery(&self) -> Result<StorageDiscoveryReport, SccFailure> {
        // never 0: the counter starts at 1, and a wrapped one skips 0
        let id = self.discovery_ids.fetch_add(1, Ordering::Relaxed).max(1);
        self.on_session(|s| s.storage_discovery(id))
    }

    fn storage_pool_adopt(
        &self,
        mount: &str,
        fs_uuid: [u8; 16],
    ) -> Result<nv_stx_mgmt_api::scc::AdoptAnswer, SccFailure> {
        // the discovery counter serves every storage query of this handle: never 0, never repeated on one session
        let id = self.discovery_ids.fetch_add(1, Ordering::Relaxed).max(1);
        self.on_session(|s| s.storage_pool_adopt(id, mount, fs_uuid))
    }
}

/// S4.13 slice 1 (R32a): the node accelerators route's `CapabilityQuery`, on a fresh session of its own to the storage
/// launch this handle holds (`HelloAck` checked against that launch's token as storage, and only when it offered
/// `capability-report.v1`). No launch dials nothing; one query at a time, the wait bounded by `lock_wait`; each send and
/// receive is bounded by [`SCC_TIMEOUT`] (the dial's socket timeouts).
impl super::accelerators::StorageCapability for SupervisorStorageScc {
    fn capability(
        &self,
    ) -> Result<nv_stx_mgmt_api::scc::CapabilityAnswer, super::accelerators::CapabilityFailure>
    {
        use super::accelerators::CapabilityFailure;
        let token = self
            .launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(CapabilityFailure::NotLaunched)?;
        let Some(_one) = lock_within(&self.capability_gate, self.lock_wait) else {
            return Err(CapabilityFailure::Busy);
        };
        let mut t = (self.dial)().map_err(|_| CapabilityFailure::Dial)?;
        nv_stx_mgmt_api::scc::query_capability_report(&mut *t, &token)
            .map_err(CapabilityFailure::Query)
    }
}

/// S2.13 (`dev-failpoints` only): storage failpoints relayed on a fresh session of their own to the storage launch this
/// handle holds, so the token the storage launch holds here is the one the relay checks the `HelloAck` against. No
/// launch dials nothing (`Unavailable`, rendered `ERR_DEPENDENCY_UNAVAILABLE`); the fresh session shares the capability
/// query's gate, so the agent never opens more than storage's two agent connections.
#[cfg(feature = "dev-failpoints")]
impl crate::mgmt::console::faults::StorageFaults for SupervisorStorageScc {
    fn relay(
        &self,
        request: nv_stx_mgmt_api::scc::FaultRequest,
        audit: &mut dyn FnMut() -> bool,
    ) -> Result<nv_stx_mgmt_api::scc::FaultResult, nv_stx_mgmt_api::scc::FaultRelayError> {
        use nv_stx_mgmt_api::scc::FaultRelayError;
        let token = self
            .launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(FaultRelayError::Unavailable)?;
        let Some(_one) = lock_within(&self.capability_gate, self.lock_wait) else {
            return Err(FaultRelayError::Unavailable);
        };
        let mut t = (self.dial)().map_err(|_| FaultRelayError::Unavailable)?;
        nv_stx_mgmt_api::scc::relay_fault(&mut *t, &token, request, audit)
    }
}

/// The request ID of the session check of HTTP request `request` (KMS 2e (ii-a2), with #2250 review M1): the first 16
/// bytes of SHA-256("nv-stx/agent/session-resolve/v1" 0x00 ‖ request ID). One shared SCC session refuses a request
/// ID it has already seen (`DispatchAssembler`, `ClosedRequest`), and the route's own dispatch keeps the request's ID
/// (the T1 audit row names it), so the check takes its own, derived so a log line of either names the other. Never
/// all zero (a zero digest prefix is replaced by the request's own ID, which is never zero).
pub(crate) fn resolve_id(request: &RequestId) -> [u8; 16] {
    let mut input = b"nv-stx/agent/session-resolve/v1\x00".to_vec();
    input.extend_from_slice(request.as_bytes());
    let digest = nv_stx_package::sha256(&input);
    match digest.first_chunk::<16>() {
        Some(id) if *id != [0; 16] => *id,
        _ => *request.as_bytes(),
    }
}

/// (S4.21) The request ID of the one re-resolve after an evaluate's `STALE`: as [`resolve_id`], under the label
/// "nv-stx/agent/session-reresolve/v1", so it never repeats the first lookup's ID on the shared session.
pub(crate) fn reresolve_id(request: &RequestId) -> [u8; 16] {
    let mut input = b"nv-stx/agent/session-reresolve/v1\x00".to_vec();
    input.extend_from_slice(request.as_bytes());
    let digest = nv_stx_package::sha256(&input);
    match digest.first_chunk::<16>() {
        Some(id) if *id != [0; 16] => *id,
        _ => *request.as_bytes(),
    }
}

/// Whether `answer` is storage's own 503 `AUZ_TIME_UNTRUSTED` (it has no qualified time). The cluster login's lookup
/// and issue read it too ([`super::cluster_login`]).
pub(crate) fn storage_untrusted(answer: &DispatchResponse) -> bool {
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

/// Whether `answer` is storage's own 503 for metadata quorum loss: its problem's typed `detail_code` is SEAM-03's
/// `MD_QUORUM_UNAVAILABLE` (CP-019's classification, which storage's resolve passes through). Classified by that cause
/// alone, never by a count or a timing: another status, another code or a body that does not parse is not quorum loss.
// SEAM-20 OD-ERR-18: SEAM-14 §6 "Metadata quorum loss", CT-ERR-09: no quorum stays distinguishable from a dependency
// outage
pub(crate) fn storage_quorum_lost(answer: &DispatchResponse) -> bool {
    #[derive(serde::Deserialize)]
    struct P {
        detail_code: Option<String>,
    }
    answer.status == 503
        && serde_json::from_slice::<P>(&answer.body)
            .ok()
            .and_then(|p| p.detail_code)
            .is_some_and(|d| md::MD_QUORUM_UNAVAILABLE.name() == Some(d.as_str()))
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
        self.verify_as(presented, resolve_id(request))
    }

    /// (S4.21) [`ClusterVerifier::verify`] again for the same HTTP request, after `internal.auz.evaluate` answered
    /// `STALE` (nv-stx7's ruling: one re-resolve): its lookup takes its own derived ID ([`reresolve_id`]), since the
    /// shared SCC session refuses an ID it has seen.
    ///
    /// # Errors
    /// As [`ClusterVerifier::verify`].
    pub(crate) fn reverify(
        &self,
        presented: Option<&str>,
        request: &RequestId,
    ) -> Result<VerifiedClusterSession, ErrorCode> {
        self.verify_as(presented, reresolve_id(request))
    }

    /// (S4.21) Has storage revoke the session `session` that [`ClusterVerifier::verify`] just accepted for `presented`
    /// (the cluster logout; nv-stx7's condition 1): the key is the hash of that same bearer text and the session ID is
    /// verify's, never a request field, so only the presented session can be revoked.
    ///
    /// # Errors
    /// As [`super::cluster_login::revoke`]; `AUZ_TOKEN_INVALID` for a text that does not parse (unreachable after a
    /// verify that accepted it).
    pub(crate) fn revoke(
        &self,
        presented: Option<&str>,
        session: &VerifiedClusterSession,
    ) -> Result<Revoked, ErrorCode> {
        let hash = token::parse(TokenKind::Access, presented.unwrap_or(""))
            .map_err(|_| auz::AUZ_TOKEN_INVALID)?;
        super::cluster_login::revoke(self.scc.as_ref(), &hash, &session.session_id)
    }

    fn verify_as(
        &self,
        presented: Option<&str>,
        id: [u8; 16],
    ) -> Result<VerifiedClusterSession, ErrorCode> {
        let mut resolve = |h: &TokenHash| self.resolve(h, id);
        // SEAM-14 INV-AUZ-49: verified for ClusterMgmt(<the cluster storage serves>) only; a missing or non-bearer
        // header is the empty text, refused by the parse like an unknown token
        cluster_session::verify_cluster_access(presented.unwrap_or(""), &mut resolve)
            .map_err(refusal)
    }

    /// One lookup by `hash` under dispatch ID `id`, and the trusted time its answer brings.
    fn resolve(&self, hash: &TokenHash, id: [u8; 16]) -> Result<ResolveAnswer, ResolveFailure> {
        let rq = DispatchRequest {
            request_id: id.to_vec(),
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
        let answer = self.scc.dispatch(HandlerRole::Authorization, &rq).map_err(|e| {
            // a timeout, a full queue or a broken channel is never quorum loss: only storage's typed answer is
            tracing::warn!(error = %e, "cluster session: storage's resolve is unavailable over the SCC");
            ResolveFailure::Unavailable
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
            // SEAM-20 OD-ERR-18: SEAM-14 §6, storage's typed quorum-loss answer stays MD_QUORUM_UNAVAILABLE; every other
            // refusal is AUZ_DEPENDENCY_UNAVAILABLE. The cause class and the status only, nothing token-derived
            let (failure, cause) = if storage_quorum_lost(&answer) {
                (ResolveFailure::QuorumUnavailable, "quorum_unavailable")
            } else {
                (ResolveFailure::Unavailable, "dependency_unavailable")
            };
            tracing::warn!(
                status = answer.status,
                cause,
                "cluster session: storage refused the resolve"
            );
            return Err(failure);
        }
        let decoded = wire::decode(&answer.body).map_err(|e| {
            tracing::warn!(error = %e, "cluster session: storage's resolve answer is malformed");
            ResolveFailure::Unavailable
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
// Exhaustive, no catch-all arm: a new refusal does not compile until it is given its code here
fn refusal(e: ClusterRefusal) -> ErrorCode {
    match e {
        ClusterRefusal::TimeUntrusted => auz::AUZ_TIME_UNTRUSTED,
        ClusterRefusal::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        // SEAM-20 OD-ERR-18: SEAM-14 §6 "Metadata quorum loss", never an AUZ code; the management render is (b)'s
        ClusterRefusal::QuorumUnavailable => md::MD_QUORUM_UNAVAILABLE,
        ClusterRefusal::TokenExpired => auz::AUZ_TOKEN_EXPIRED,
        ClusterRefusal::SessionRevoked => auz::AUZ_SESSION_REVOKED,
        // SEAM-14 INV-AUZ-41: every other refusal, a principal's state included, is the unknown token's answer
        ClusterRefusal::TokenInvalid => auz::AUZ_TOKEN_INVALID,
    }
}

/// Whether `code` is one of the 503s of [`ClusterVerifier::verify`], rendered as a problem rather than the §3.8 401.
pub(crate) fn is_unavailable(code: ErrorCode) -> bool {
    code == auz::AUZ_TIME_UNTRUSTED
        || code == auz::AUZ_DEPENDENCY_UNAVAILABLE
        || code == md::MD_QUORUM_UNAVAILABLE
}

// S4.21: the `internal.auz.evaluate` client (its product caller: the racks route, `super::racks_dispatch`)
pub(crate) mod evaluate;

#[cfg(test)]
mod tests;
