//! The host's worker supervisor (WP-D1-07 task 2, first slice; SEAM-16 §3.21, §6.2; INV-EXT-29, -59, -80).
//!
//! The supervisor owns the one worker process that serves a binding's hooks in this host, and it starts and replaces
//! that process. It does not decide how a process is made: a [`WorkerLauncher`] does. The production route is the storage
//! `nvstx-worker@<uid>` unit of OD-DEP-06 (SEAM-19 §3.5): storage's launcher starts the unit through systemd and
//! [`crate::sandbox::unit_launch::start_in_unit`] serves it, so the worker is a
//! [`crate::sandbox::unit_launch::UnitWorker`]. The local-development
//! launcher ([`LocalDevLauncher`], feature `local-launch`) runs the real SDK worker under `SpawnPlan::local_dev`, which
//! is development, never isolation evidence.
//!
//! Rules:
//! - **One process per key.** A worker serves exactly one [`WorkerKey`] (binding, binding generation, release digest)
//!   and no other. A different key ends the current worker and starts a fresh one (INV-EXT-29, INV-EXT-59).
//! - **The binding's settings reach the worker.** Each launch gets the binding's validated settings
//!   ([`BindingConfigOffer`], sent in `HELLO_ACK`; S4.23 slice 1b). A worker serves the settings it was launched with
//!   only: other settings under the same key end it and start a fresh one. Settings outside the broker's bounds start
//!   nothing (`EXT_PROVIDER_UNAVAILABLE`, fail closed).
//! - **Only the pinned bytes run.** A launched worker whose executed digest is not the key's is killed before it is
//!   asked anything, and the gate answers `EXT_PROVIDER_UNAVAILABLE`.
//! - **A failed worker is never asked again.** A crash, a missed deadline or a broken session kills the worker at once
//!   (SEAM-16 §6.2: an unresponsive worker is killed), and the gate answers the worker's error, so the caller refuses
//!   the request (INV-EXT-18). The next dispatch starts a fresh process (INV-EXT-80). A typed author answer
//!   (`EXT_HOOK_DENIED`, `EXT_HOOK_ERROR`), or an input the worker's wire cannot carry, leaves the worker in place.
//! - **A failed launch backs off.** It answers `EXT_PROVIDER_UNAVAILABLE`, and no new launch is tried for
//!   [`RESTART_BACKOFF_MIN`], doubling to [`RESTART_BACKOFF_MAX`]. SEAM-16 sets no restart policy for synchronous
//!   workers; these are `nv-stx-plugin dev --serve`'s values.
//! - **A crash loop backs off too.** A worker that fails before it has answered any call counts as a failed launch, so
//!   a release that dies on every first call is not relaunched for every request. A worker that has answered is
//!   replaced at once when it fails, and the backoff starts again from [`RESTART_BACKOFF_MIN`] only once a worker has
//!   answered.
//! - **A retired release is never served again** ([`WorkerSupervisor::retire_release`]; the SEAM-19 ruling of
//!   20 November 2026 on withdrawn plugin releases). The host retires a release when a dispatch finds it withdrawn:
//!   the call in flight finishes with its own answer, then its worker is ended; every later call on that release is
//!   refused `EXT_PROVIDER_UNAVAILABLE`, and no worker of it is launched again on this supervisor.
//!
//! One lock serialises dispatch to the worker: a worker serves one invocation at a time in this slice (the warm pool
//! of §3.21 is later).
//!
//! **Failpoints** (S3.7, feature `dev-failpoints` only; SEAM-20 §3.28 names): every call through the supervisor names
//! its hook and the object key it is for, when it has one, and [`WorkerSupervisor::with_failpoints`] arms
//! [`CallFault`]s ([`FaultArm`]) by key prefix, each for one catalogue hook or for every hook (so a kill meant for a
//! PUT's `object.pre-publish` leaves its `put.admit` alone). Both act at the one call site every hook shares, on the
//! real worker, and the real failure path follows:
//! - `ext.hook.timeout`: the call runs with its deadline already spent, so the session's own deadline check fails the
//!   `INVOKE` (`EXT_HOOK_TIMEOUT`, the session closed) and the worker is replaced as on any timeout.
//! - `ext.worker.kill`: the worker is stopped (`SIGSTOP`), the call runs, and the worker is killed (`SIGKILL`) while
//!   the call waits for its answer (`EXT_WORKER_CRASHED`); the worker is replaced as on any crash. A worker that cannot
//!   be signalled (another account's unit) is killed through its own [`LiveWorker::kill`] before the call instead.
//!
//! A call whose hook and key match no arm, and every call in a build without the feature, runs unchanged.
//!
//! (S3.9 P3) An arm may carry a hit count ([`HitCount`], the bed form's `:<count>` suffix): it then acts on the next
//! `count` matching calls only and is disarmed (logged) by the call that spends it; an arm without one acts on every
//! matching call, as before. Clones of an arm share its count, so the count is the arm's, not one supervisor's. A
//! supervisor may also consult a run-time source ([`CallFaults`], [`WorkerSupervisor::with_fault_source`]): the host's
//! own registry of arms made while the process runs (storage's, armed over its supervisor channel), asked only when no
//! start-time arm matched.
//!
//! **Plugin-work counters** (WP-D2-04 task 7; SEAM-16 §3.25): with [`WorkerSupervisor::with_meters`], every call that
//! reached a running worker (whatever it answered, but not an input the worker's wire could not carry) is counted in
//! the broker's [`PluginMeters`] at the same one call site, keyed from the worker key (namespace, binding, generation)
//! and the caller's [`InvocationCharge`], with what the broker observed of it ([`LiveWorker::usage`]). A call with no
//! charge, or on a key with no namespace or binding (a fixed development key), is not counted.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_extension_api::dispatch::{
    BindingRef, CandidateView, HookDispatcher, MetadataView, PrePublishOutcome, WindowView,
};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::plan::{PlanOperation, PlanRef};

pub use crate::broker::meters::InvocationCharge;
use crate::broker::meters::{InvocationUsage, PluginMeters, PluginSeries};
pub use crate::rpc::hello::BindingConfigOffer;
use nv_stx_types::context::RequestContext;

/// The first wait before a failed launch is tried again.
pub const RESTART_BACKOFF_MIN: Duration = Duration::from_millis(100);
/// The longest wait between launch attempts.
pub const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// A supervisor failpoint (S3.7; SEAM-20 §3.28 names; module docs, "Failpoints").
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallFault {
    /// `ext.hook.timeout`: the call's deadline is spent before it starts.
    HookTimeout,
    /// `ext.worker.kill`: the worker is killed while the call waits for its answer.
    WorkerKill,
}

#[cfg(feature = "dev-failpoints")]
impl CallFault {
    /// Every point, in name order.
    pub const ALL: [Self; 2] = [Self::HookTimeout, Self::WorkerKill];

    /// The SEAM-20 §3.28 name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HookTimeout => "ext.hook.timeout",
            Self::WorkerKill => "ext.worker.kill",
        }
    }

    /// The point named `name`, if any.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// The largest hit count an arm takes (the supervisor channel's `max_hits` bound, SEAM-17 §3.18.6).
#[cfg(feature = "dev-failpoints")]
pub const MAX_HIT_COUNT: u64 = 1_000_000;

/// (S3.9 P3) An arm's hit count: how many more matching calls it acts on. Clones share the count (module docs,
/// "Failpoints"); two counts are equal when they were armed with the same number.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Debug)]
pub struct HitCount {
    armed: u64,
    left: Arc<std::sync::atomic::AtomicU64>,
}

#[cfg(feature = "dev-failpoints")]
impl HitCount {
    /// A count of `n` calls; `None` unless `n` is 1..=[`MAX_HIT_COUNT`].
    #[must_use]
    pub fn new(n: u64) -> Option<Self> {
        (1..=MAX_HIT_COUNT).contains(&n).then(|| Self {
            armed: n,
            left: Arc::new(std::sync::atomic::AtomicU64::new(n)),
        })
    }

    /// The count it was armed with.
    #[must_use]
    pub fn armed(&self) -> u64 {
        self.armed
    }

    /// The calls it still acts on.
    #[must_use]
    pub fn left(&self) -> u64 {
        self.left.load(Ordering::Acquire)
    }

    /// Takes one call: the calls left after it, or `None` when the count is spent (nothing taken).
    fn take(&self) -> Option<u64> {
        self.left
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |l| l.checked_sub(1))
            .ok()
            .map(|before| before - 1)
    }
}

#[cfg(feature = "dev-failpoints")]
impl PartialEq for HitCount {
    fn eq(&self, other: &Self) -> bool {
        self.armed == other.armed
    }
}

#[cfg(feature = "dev-failpoints")]
impl Eq for HitCount {}

/// (S3.9 P3) A run-time source of supervisor failpoints (module docs, "Failpoints"): the host's registry of arms made
/// while the process runs, which the supervisor asks at its one call site when no start-time arm matched.
#[cfg(feature = "dev-failpoints")]
pub trait CallFaults: Send + Sync {
    /// The point armed for a call of `hook` on the object key `object`, if any. A point answered counts one hit of
    /// the arm that answered it (the source disarms an arm its count spends).
    fn fire(&self, hook: HookId, object: &[u8]) -> Option<CallFault>;
}

/// One armed supervisor failpoint: the point, the hook it is confined to (`None`: every hook), the object-key prefix
/// of the calls it acts on and (S3.9 P3) its hit count, if any (module docs, "Failpoints").
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultArm {
    /// The point.
    pub fault: CallFault,
    /// The catalogue hook it acts on; `None` for any hook.
    pub hook: Option<HookId>,
    /// The object-key prefix; never empty once armed.
    pub prefix: Vec<u8>,
    /// The next matching calls it acts on, then none; `None`: every matching call.
    pub count: Option<HitCount>,
}

#[cfg(feature = "dev-failpoints")]
impl FaultArm {
    /// Parses one `<name>[@<hook>][:<count>]=<prefix>` item (a bed fault path's form): `name` a [`CallFault`] name,
    /// `hook` a §3.9 catalogue hook name, `count` (S3.9 P3) a decimal 1..=[`MAX_HIT_COUNT`]: the arm acts on the next
    /// `count` matching calls only. Without `:<count>` it acts on every matching call.
    ///
    /// # Errors
    /// Why the item arms nothing: not `<name>=<prefix>`, an unknown point, an unknown hook, a count that is not a
    /// decimal 1..=[`MAX_HIT_COUNT`], or an empty prefix.
    pub fn parse(item: &str) -> Result<Self, &'static str> {
        let (point, prefix) = item
            .split_once('=')
            .ok_or("not <name>[@<hook>][:<count>]=<prefix>")?;
        // the count is the point's last part: neither a point name nor a catalogue hook name holds a ':'
        let (point, count) = match point.split_once(':') {
            Some((point, n)) => {
                let n = (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| n.parse::<u64>().ok())
                    .flatten()
                    .and_then(HitCount::new)
                    .ok_or("a count that is not a decimal 1..=1000000")?;
                (point, Some(n))
            }
            None => (point, None),
        };
        let (name, hook) = match point.split_once('@') {
            Some((name, hook)) => (
                name,
                Some(HookId::from_name(hook).ok_or("not a catalogue hook name")?),
            ),
            None => (point, None),
        };
        let fault = CallFault::parse(name).ok_or("not an ext.* supervisor failpoint")?;
        if prefix.is_empty() {
            return Err("an empty key prefix");
        }
        Ok(Self {
            fault,
            hook,
            prefix: prefix.as_bytes().to_vec(),
            count,
        })
    }

    /// Whether this arm acts on a call of `hook` on `object`.
    fn matches(&self, hook: HookId, object: &[u8]) -> bool {
        self.hook.is_none_or(|h| h == hook) && object.starts_with(&self.prefix)
    }

    /// Whether this arm acts on a call of `hook` on `object` now: it matches and, with a count, a call of the count is
    /// left, which this takes (the call that spends the count disarms it, logged).
    fn fires(&self, hook: HookId, object: &[u8]) -> bool {
        if !self.matches(hook, object) {
            return false;
        }
        let Some(count) = &self.count else {
            return true;
        };
        match count.take() {
            Some(0) => {
                tracing::warn!(
                    failpoint = self.fault.name(),
                    hook = hook.name(),
                    count = count.armed(),
                    "bed failpoint disarmed: this call spends its count"
                );
                true
            }
            Some(_) => true,
            None => false,
        }
    }
}

/// How long a stopped worker is held before `ext.worker.kill` kills it (at most half the call's deadline), so the
/// `INVOKE` is sent and the call is waiting for its answer when the worker dies.
#[cfg(feature = "dev-failpoints")]
const KILL_AFTER: Duration = Duration::from_millis(50);

/// What a worker process serves: one binding at one generation, from one release (SEAM-16 §3.21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkerKey {
    /// The binding.
    pub binding: [u8; 16],
    /// The binding's generation.
    pub generation: u64,
    /// The SHA-256 of the release the binding pins.
    pub digest: [u8; 32],
    /// (S4.23 piece B) The binding's namespace, as the request or event it serves names it: what a launcher's host
    /// grant scopes the worker's egress to (SEAM-16 INV-EXT-15). `None` for a fixed development key, which has no
    /// namespace and so is granted no egress.
    pub namespace: Option<[u8; 16]>,
}

/// The committed object an `object.committed` observer is invoked on (S3.4; SEAM-16 `CommittedInput`).
#[derive(Clone, Copy, Debug)]
pub struct ObservedObject<'a> {
    /// The bucket's name.
    pub bucket: &'a [u8],
    /// The object key.
    pub key: &'a [u8],
    /// Its length in bytes.
    pub size: u64,
    /// Its `Content-Type`; empty when none was sent.
    pub content_type: &'a [u8],
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub user_metadata: &'a [(&'a [u8], &'a [u8])],
    /// (S3.9 slice 2) The version's place in its key's version order (`ObjectVersion.version_seq`, >= 1); 0: unknown.
    pub version_seq: u64,
    /// (S3.9 slice 2) The version's `PublicVersionKind` (1 null, 2 versioned); 0: unknown.
    pub version_kind: u32,
}

/// A running worker process with its checked session.
pub trait LiveWorker: Send {
    /// The release the process's executed bytes were matched to (a bare development executable: their SHA-256).
    fn digest(&self) -> [u8; 32];
    /// The process id (diagnostics only).
    fn pid(&self) -> i32;
    /// Runs one metadata gate. An `Err` is a gate failure, never a pass.
    fn gate(
        &mut self,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError>;
    /// Delivers one `object.committed` event (S3.4), as a job under `lease` when one is given (the invocation may then
    /// heartbeat and checkpoint). `Ok` is the observer's `Ack`. A worker whose wire cannot carry it answers
    /// `EXT_PROVIDER_UNAVAILABLE` (the default: the production unit worker delivers no event yet).
    fn observe(
        &mut self,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        let _ = (hook, object, deadline, lease);
        Err(ExtError::ProviderUnavailable)
    }
    /// Runs one `object.pre-publish` gate on the exact candidate (S3.8 slice 3). `Ok` is the worker's answer, its
    /// proposal unchecked (the caller rechecks and prefixes it, SEAM-16 INV-EXT-26); an `Err` is never a publish. A
    /// worker whose wire cannot carry it answers `EXT_PROVIDER_UNAVAILABLE` (the default), which fails closed.
    fn pre_publish(
        &mut self,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let _ = (hook, input, deadline);
        Err(ExtError::ProviderUnavailable)
    }
    /// Runs one `put.inspect` gate on one window of a PUT's body (S3.8 slice 8, M1 bounded inspection: the first
    /// window). An `Err` is a gate failure, never a pass. A worker whose wire cannot carry it answers
    /// `EXT_PROVIDER_UNAVAILABLE` (the default), which fails closed.
    fn inspect(
        &mut self,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let _ = (hook, input, deadline);
        Err(ExtError::ProviderUnavailable)
    }
    /// (S3.8 correlated state) Sets, or with `None` clears, the request the next gates are for: they send its
    /// correlation and reach its context on that key (SEAM-16 §3.11). The default ignores it: a worker that cannot
    /// carry it sends no correlation, and its state calls on that key answer as before.
    fn set_request(&mut self, request: Option<crate::broker::state::RequestState>) {
        let _ = request;
    }
    /// (WP-D2-04 task 7) What the broker observed of the last call, from its session ([`InvocationUsage`]; nothing by
    /// default). Never a figure the worker reported (SEAM-16 INV-EXT-61).
    fn usage(&self) -> InvocationUsage {
        InvocationUsage::default()
    }
    /// Kills and reaps the process now. Idempotent.
    /// (S2.8) Runs the worker's `config.validate` callback on `query` within `deadline` (SEAM-16 §3.22.5, SEAM-17
    /// §3.16.6 step 8). `Ok` is the verdict the worker stated explicitly; every `Err` is an unavailable validator, never
    /// valid (SEAM-17 INV-MGT-39). A worker whose wire cannot carry it answers `EXT_PROVIDER_UNAVAILABLE` (the default).
    fn config_validate(
        &mut self,
        query: &crate::rpc::callback::ValidateQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::ValidateVerdict, ExtError> {
        let _ = (query, deadline);
        Err(ExtError::ProviderUnavailable)
    }
    /// (S2.9 G3) Runs the worker's `config.options` callback on `query` within `deadline` (SEAM-16 §3.22.5, SEAM-17
    /// §3.16.7). `Ok` is a page within the bounds and the query's `page_size`; every `Err` is an unavailable resolver,
    /// never an empty page. A worker whose wire cannot carry it answers `EXT_PROVIDER_UNAVAILABLE` (the default).
    fn config_options(
        &mut self,
        query: &crate::rpc::callback::OptionsQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::OptionsPage, ExtError> {
        let _ = (query, deadline);
        Err(ExtError::ProviderUnavailable)
    }
    fn kill(&mut self);
}

/// Makes worker processes. Each call starts a fresh process; a launcher never hands out one it made before.
pub trait WorkerLauncher: Send + Sync {
    /// Starts a fresh worker for `key` and completes its session, sending `config` (the binding's settings) in its
    /// `HELLO_ACK`.
    ///
    /// # Errors
    /// Why no worker runs (settings outside the broker's bounds included); the supervisor answers
    /// `EXT_PROVIDER_UNAVAILABLE` and backs off.
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError>;
}

struct State {
    /// The key and the digest of the settings the current worker was (or is to be) launched with.
    key: Option<(WorkerKey, [u8; 32])>,
    worker: Option<Box<dyn LiveWorker>>,
    retry_at: Option<Instant>,
    backoff: Duration,
    /// Whether the current worker has answered a call (the crash-loop rule).
    served: bool,
}

impl State {
    fn end_worker(&mut self) {
        if let Some(mut w) = self.worker.take() {
            w.kill();
        }
    }

    fn launch_failed(&mut self, now: Instant) -> ExtError {
        self.retry_at = Some(now + self.backoff);
        self.backoff = (self.backoff * 2).min(RESTART_BACKOFF_MAX);
        ExtError::ProviderUnavailable
    }
}

/// Starts, serves and replaces the worker of one host (module docs).
pub struct WorkerSupervisor<L> {
    launcher: L,
    state: Mutex<State>,
    /// (S3.8) The live contexts of the requests this binding's hooks gate: a request's `put.admit` opens its context,
    /// its `object.pre-publish` takes it (SEAM-16 §3.11).
    requests: crate::broker::state::RequestContexts,
    /// The armed failpoints, each with its hook and object-key prefix (module docs, "Failpoints").
    #[cfg(feature = "dev-failpoints")]
    faults: Vec<FaultArm>,
    /// (S3.9 P3) The host's run-time failpoint source, asked when no arm of [`Self::faults`] matches; `None`: none.
    #[cfg(feature = "dev-failpoints")]
    fault_source: Option<Arc<dyn CallFaults>>,
    /// (WP-D2-04 task 7) The broker's plugin-work counters; `None`: nothing is counted (module docs).
    meters: Option<Arc<PluginMeters>>,
    /// The release digests retired here ([`Self::retire_release`]): no call on a key of one starts, and a worker
    /// serving one is ended once its call in flight returns. Its own lock, never held across a call, so retiring
    /// never waits for a worker.
    retired: Mutex<Vec<[u8; 32]>>,
    /// Whether [`Self::retired`] holds any digest: the call path reads this flag alone until a release is retired.
    any_retired: AtomicBool,
}

/// Whether `e` leaves the worker unusable: everything but a typed answer from the hook's author, the launcher's own
/// refusal of an input it cannot carry (`ProviderUnavailable`; the session never answers it), and (S4.23 piece C) an
/// answered delivery whose webhook was not delivered (`DependencyUnavailable`: the destination failed, not the worker).
fn worker_failed(e: &ExtError) -> bool {
    !matches!(
        e,
        ExtError::HookDenied
            | ExtError::HookError
            | ExtError::ProviderUnavailable
            | ExtError::DependencyUnavailable
    )
}

impl<L: WorkerLauncher> WorkerSupervisor<L> {
    /// A supervisor with no worker yet; the first dispatch launches one.
    pub fn new(launcher: L) -> Self {
        WorkerSupervisor {
            launcher,
            state: Mutex::new(State {
                key: None,
                worker: None,
                retry_at: None,
                backoff: RESTART_BACKOFF_MIN,
                served: false,
            }),
            requests: crate::broker::state::RequestContexts::new(),
            #[cfg(feature = "dev-failpoints")]
            faults: Vec::new(),
            #[cfg(feature = "dev-failpoints")]
            fault_source: None,
            meters: None,
            retired: Mutex::new(Vec::new()),
            any_retired: AtomicBool::new(false),
        }
    }

    /// Retires release `digest` on this supervisor (the SEAM-19 ruling of 20 November 2026, nv-stx3, (ii): a withdrawn
    /// release stops node-wide within one request). From now on:
    /// - a call on a key of that release is refused `EXT_PROVIDER_UNAVAILABLE` before it reaches a worker, and no
    ///   worker of it is launched again: a warm worker is never reused;
    /// - a call already in flight on its worker finishes and returns its own answer; then the worker is ended (killed)
    ///   before the supervisor's lock is released, and it is never asked again;
    /// - an idle worker of it is ended now.
    ///
    /// Never blocks on a worker: it marks the release under its own lock, then ends the worker only when the dispatch
    /// lock is free (no call in flight); a call in flight ends it itself, as it returns. Returns whether a worker was
    /// ended here.
    pub fn retire_release(&self, digest: &[u8; 32]) -> bool {
        if let Ok(mut r) = self.retired.lock()
            && !r.contains(digest)
        {
            r.push(*digest);
        }
        self.any_retired.store(true, Ordering::Release);
        // idle: end it now; busy: the call in flight ends it as it returns (`serve`)
        match self.state.try_lock() {
            Ok(mut s) if s.key.is_some_and(|(k, _)| k.digest == *digest) && s.worker.is_some() => {
                s.end_worker();
                true
            }
            _ => false,
        }
    }

    /// Whether release `digest` is retired here ([`Self::retire_release`]); a poisoned lock reads as retired (fail
    /// closed).
    fn is_retired(&self, digest: &[u8; 32]) -> bool {
        self.any_retired.load(Ordering::Acquire)
            && self.retired.lock().map_or(true, |r| r.contains(digest))
    }

    /// How many request contexts are live (S3.8; diagnostics and tests).
    pub fn live_requests(&self) -> usize {
        self.requests.len()
    }

    /// Counts every worker call in `meters`, the broker's plugin-work counters (module docs, "Plugin-work counters").
    #[must_use]
    pub fn with_meters(mut self, meters: Arc<PluginMeters>) -> Self {
        self.meters = Some(meters);
        self
    }

    /// As [`Self::gate_configured`], for the request `ctx` (S3.8 correlated state): a `put.admit` is sent the request's
    /// correlation and reaches its context, opened here when it has none; any other gate (a GET's `get.admit`, which no
    /// pre-publish follows) opens none, so it never takes a slot from a PUT in flight. `ctx`'s object key is the
    /// failpoints' key, and the call is charged to `ctx` ([`charge_of`]).
    ///
    /// # Errors
    /// As [`Self::gate`].
    pub fn gate_request(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let request = (hook.name() == "put.admit")
            .then(|| self.requests.open(correlation_of(ctx)))
            .flatten();
        let charge = charge_of(ctx);
        self.gate_on(
            key,
            config,
            object_key(ctx),
            Some(&charge),
            hook,
            input,
            deadline,
            request,
        )
    }

    /// As [`Self::pre_publish_configured`], for the request `ctx` (S3.8 correlated state): the request's last hook, so
    /// it takes the request's context (what its `put.admit` stored there), which ends with this call. Charged to `ctx`.
    ///
    /// # Errors
    /// As [`Self::gate`]; every `Err` is a refusal, never a publish.
    pub fn pre_publish_request(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        ctx: &RequestContext,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let request = self.requests.take(correlation_of(ctx));
        let charge = charge_of(ctx);
        self.serve(
            key,
            config,
            Some(hook),
            Some(input.key),
            Some(&charge),
            deadline,
            |w, d| in_request(w, request, |w| w.pre_publish(hook, input, d)),
        )
    }

    /// Runs one `put.inspect` gate on one window of the request `ctx`'s body on the worker for `key` (S3.8 slice 8),
    /// starting or replacing it first when needed, as [`Self::gate`] does: the same worker that answers the binding's
    /// `put.admit` (INV-EXT-29). It reaches the request's context, which its `put.admit` opened (its pre-publish takes
    /// it); it opens none. Charged to `ctx`.
    ///
    /// # Errors
    /// As [`Self::gate`]; every `Err` refuses the PUT, never a pass.
    pub fn inspect_request(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        ctx: &RequestContext,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let request = self.requests.find(correlation_of(ctx));
        let charge = charge_of(ctx);
        self.serve(
            key,
            config,
            Some(hook),
            Some(input.key),
            Some(&charge),
            deadline,
            |w, d| in_request(w, request, |w| w.inspect(hook, input, d)),
        )
    }
    /// Arms `faults`, each for the calls of its hook (or of every hook) whose object key starts with its (non-empty)
    /// prefix; an empty prefix arms nothing (module docs, "Failpoints").
    #[cfg(feature = "dev-failpoints")]
    #[must_use]
    pub fn with_failpoints(mut self, faults: Vec<FaultArm>) -> Self {
        self.faults = faults
            .into_iter()
            .filter(|a| !a.prefix.is_empty())
            .collect();
        self
    }

    /// (S3.9 P3) Asks `source` for the failpoint of every call no start-time arm matches (module docs, "Failpoints").
    #[cfg(feature = "dev-failpoints")]
    #[must_use]
    pub fn with_fault_source(mut self, source: Arc<dyn CallFaults>) -> Self {
        self.fault_source = Some(source);
        self
    }

    /// The failpoint armed for a call of `hook` on `object`, if any: the first matching arm with a call left (taking
    /// one call of its count, if it has one), else the run-time source's answer.
    #[cfg(feature = "dev-failpoints")]
    fn fault_at(&self, hook: HookId, object: Option<&[u8]>) -> Option<CallFault> {
        let object = object?;
        self.faults
            .iter()
            .find(|a| a.fires(hook, object))
            .map(|a| a.fault)
            .or_else(|| {
                self.fault_source
                    .as_ref()
                    .and_then(|s| s.fire(hook, object))
            })
    }

    /// The running worker's pid, if one runs (diagnostics and tests).
    pub fn worker_pid(&self) -> Option<i32> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.worker.as_ref().map(|w| w.pid()))
    }

    /// Runs `hook` on `input` within `deadline` on the worker for `key`, starting or replacing it first when needed.
    ///
    /// # Errors
    /// `ProviderUnavailable` when no worker for `key` can run now; the worker's own error otherwise. Every `Err` is a
    /// refusal for the caller, never a pass (INV-EXT-18).
    pub fn gate(
        &self,
        key: &WorkerKey,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.gate_configured(
            key,
            &BindingConfigOffer::default(),
            None,
            hook,
            input,
            deadline,
        )
    }

    /// As [`Self::gate`], on the worker for `key` launched with the binding's settings `config` (S4.23 slice 1c),
    /// charged to `charge` when given (module docs, "Plugin-work counters").
    ///
    /// # Errors
    /// As [`Self::gate`].
    pub fn gate_configured(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        charge: Option<&InvocationCharge>,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.gate_on(key, config, None, charge, hook, input, deadline, None)
    }

    /// As [`Self::gate_configured`], for the request on the object key `object`, when it names one (the failpoints'
    /// key; module docs), charged to `charge` when given (module docs, "Plugin-work counters").
    #[allow(clippy::too_many_arguments)] // the call's key, settings, failpoint key, charge, hook, input, deadline and request
    fn gate_on(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        object: Option<&[u8]>,
        charge: Option<&InvocationCharge>,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
        request: Option<crate::broker::state::RequestState>,
    ) -> Result<GateOutcome, ExtError> {
        self.serve(key, config, Some(hook), object, charge, deadline, |w, d| {
            in_request(w, request, |w| w.gate(hook, input, d))
        })
    }

    /// Delivers one `object.committed` event on the worker for `key` (S3.4), as a job under `lease` when one is given,
    /// starting or replacing the worker first when needed, as [`Self::gate`] does.
    ///
    /// # Errors
    /// As [`Self::gate`]; every `Err` leaves the event undelivered.
    pub fn observe(
        &self,
        key: &WorkerKey,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        self.observe_configured(
            key,
            &BindingConfigOffer::default(),
            hook,
            object,
            deadline,
            lease,
        )
    }

    /// As [`Self::observe`], on the worker for `key` launched with the binding's settings `config` (S4.23 slice 1b).
    ///
    /// # Errors
    /// As [`Self::gate`].
    pub fn observe_configured(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        self.observe_on(key, config, None, hook, object, deadline, lease)
    }

    /// As [`Self::observe_configured`], charged to `charge` when given (module docs, "Plugin-work counters").
    #[allow(clippy::too_many_arguments)]
    fn observe_on(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        charge: Option<&InvocationCharge>,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        self.serve(
            key,
            config,
            Some(hook),
            Some(object.key),
            charge,
            deadline,
            |w, d| w.observe(hook, object, d, lease),
        )
    }

    /// Runs one `object.pre-publish` gate on the worker for `key` (S3.8 slice 3), starting or replacing it first when
    /// needed, as [`Self::gate`] does: the same worker that answers the binding's `put.admit` (INV-EXT-29). The
    /// candidate's key is the failpoints' object key (module docs, "Failpoints").
    ///
    /// # Errors
    /// As [`Self::gate`]; every `Err` is a refusal, never a publish.
    pub fn pre_publish(
        &self,
        key: &WorkerKey,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        self.pre_publish_on(key, None, hook, input, deadline)
    }

    /// As [`Self::pre_publish`], charged to `charge` when given (module docs, "Plugin-work counters").
    fn pre_publish_on(
        &self,
        key: &WorkerKey,
        charge: Option<&InvocationCharge>,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        self.serve(
            key,
            &BindingConfigOffer::default(),
            Some(hook),
            Some(input.key),
            charge,
            deadline,
            |w, d| w.pre_publish(hook, input, d),
        )
    }

    /// As [`Self::pre_publish`], on the worker for `key` launched with the binding's settings `config` (S2.7 3e: the
    /// same worker, and the same settings, as the binding's `put.admit`; INV-EXT-29), charged to `charge` when given
    /// (module docs, "Plugin-work counters").
    ///
    /// # Errors
    /// As [`Self::gate`]; every `Err` is a refusal, never a publish.
    pub fn pre_publish_configured(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        charge: Option<&InvocationCharge>,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        self.serve(
            key,
            config,
            Some(hook),
            Some(input.key),
            charge,
            deadline,
            |w, d| w.pre_publish(hook, input, d),
        )
    }

    /// (S2.8) Runs the `config.validate` callback on `query` on the worker for `key`, starting or replacing it first when
    /// needed, as [`Self::gate`] does. The worker is launched with `config` as its configuration: the caller offers the
    /// configuration the binding has now (none for a binding not yet created), never the candidate under validation.
    ///
    /// # Errors
    /// `ProviderUnavailable` when no worker for `key` can run now; the worker's own error otherwise. Every `Err` is an
    /// unavailable validator for the caller, never a valid candidate (SEAM-17 INV-MGT-39).
    pub fn validate_configured(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        query: &crate::rpc::callback::ValidateQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::ValidateVerdict, ExtError> {
        self.serve(key, config, None, None, None, deadline, |w, d| {
            w.config_validate(query, d)
        })
    }

    /// (S2.9 G3) Runs the `config.options` callback on `query` on the worker for `key`, as
    /// [`Self::validate_configured`] runs `config.validate`: started or replaced first when needed, launched with
    /// `config` as its configuration.
    ///
    /// # Errors
    /// `ProviderUnavailable` when no worker for `key` can run now; the worker's own error otherwise. Every `Err` is an
    /// unavailable resolver for the caller, never an empty page (SEAM-16 §3.22.5).
    pub fn options_configured(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        query: &crate::rpc::callback::OptionsQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::OptionsPage, ExtError> {
        self.serve(key, config, None, None, None, deadline, |w, d| {
            w.config_options(query, d)
        })
    }

    /// Runs `call` with `deadline` on the worker for `key` with the settings `config`, starting or replacing it first
    /// when needed (module rules). `hook` and `object` (the object key the call is for, when it has one) name the call
    /// for the failpoints: one armed for them acts here, the one call site every hook shares (module docs,
    /// "Failpoints"). A configuration callback names no hook and no object, so no failpoint acts on it. With a `charge`,
    /// a call that reached the worker is counted here too (module docs, "Plugin-work counters").
    #[allow(clippy::too_many_arguments)]
    fn serve<O>(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        hook: Option<HookId>,
        object: Option<&[u8]>,
        charge: Option<&InvocationCharge>,
        deadline: Duration,
        call: impl FnOnce(&mut dyn LiveWorker, Duration) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| ExtError::ProviderUnavailable)?;
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (ii)): a retired release is never served again, by a warm
        // worker or a new one; its worker, if one is still up, is ended here
        if self.is_retired(&key.digest) {
            if s.key.is_some_and(|(k, _)| k.digest == key.digest) {
                s.end_worker();
            }
            return Err(ExtError::ProviderUnavailable);
        }
        // SEAM-16 INV-EXT-29: a worker serves one (binding, generation, release) and the settings it was launched
        // with; another key or other settings end it
        let want = (*key, config.digest());
        if s.key != Some(want) {
            s.end_worker();
            s.key = Some(want);
            s.retry_at = None;
            s.backoff = RESTART_BACKOFF_MIN;
        }
        if s.worker.is_none() {
            let now = Instant::now();
            if s.retry_at.is_some_and(|t| now < t) {
                return Err(ExtError::ProviderUnavailable);
            }
            match self.launcher.launch(key, config) {
                Ok(w) if w.digest() == key.digest => {
                    s.worker = Some(w);
                    s.retry_at = None;
                    s.served = false;
                }
                // SEAM-16 INV-EXT-59: other bytes than the pinned release are never asked anything
                Ok(mut w) => {
                    w.kill();
                    return Err(s.launch_failed(now));
                }
                Err(_) => return Err(s.launch_failed(now)),
            }
        }
        let w = s.worker.as_mut().ok_or(ExtError::ProviderUnavailable)?;
        #[cfg(feature = "dev-failpoints")]
        let out = match hook.and_then(|h| self.fault_at(h, object).map(|f| (f, h))) {
            Some((f @ CallFault::HookTimeout, hook)) => {
                tracing::warn!(
                    failpoint = f.name(),
                    hook = hook.name(),
                    pid = w.pid(),
                    "bed failpoint hit: the hook call runs with its deadline spent"
                );
                call(w.as_mut(), Duration::ZERO)
            }
            Some((f @ CallFault::WorkerKill, hook)) => {
                tracing::warn!(
                    failpoint = f.name(),
                    hook = hook.name(),
                    pid = w.pid(),
                    "bed failpoint hit: the worker is killed while the hook call waits for its answer"
                );
                kill_mid_call(w.as_mut(), deadline, call)
            }
            None => call(w.as_mut(), deadline),
        };
        #[cfg(not(feature = "dev-failpoints"))]
        let out = {
            let _ = (hook, object);
            call(w.as_mut(), deadline)
        };
        // WP-D2-04 task 7 (SEAM-16 §3.25): the admitted invocation ended on the worker, however it ended; an input the
        // worker's wire could not carry never reached it and is not counted
        if let (Some(meters), Some(charge)) = (&self.meters, charge)
            && !matches!(out, Err(ExtError::ProviderUnavailable))
            && let Some(series) =
                PluginSeries::of(key.namespace, key.binding, key.generation, charge)
        {
            // SEAM-16 INV-EXT-61: the series from the broker's own worker key and charge, the amounts from what the
            // broker observed of the call, never from the worker
            meters.record(&series, w.usage());
        }
        // SEAM-16 INV-EXT-80: a failed session is never reused; the next dispatch starts a fresh process
        match &out {
            Err(e) if worker_failed(e) => {
                s.end_worker();
                // a worker that never answered is a crash loop: back off as for a failed launch
                if !s.served {
                    let _ = s.launch_failed(Instant::now());
                }
            }
            _ => {
                s.served = true;
                s.backoff = RESTART_BACKOFF_MIN;
            }
        }
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (ii)): retired while this call was in flight: the call keeps its
        // answer, and the worker ends before the lock is released, so no later call reaches it
        if self.is_retired(&key.digest) {
            s.end_worker();
        }
        out
    }

    /// Kills the running worker, if any. The next dispatch starts a fresh one.
    pub fn stop(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.end_worker();
        }
    }
}

/// `ext.worker.kill` (module docs, "Failpoints"): stops `w`'s process, runs `call` (its `INVOKE` is sent and waits for
/// an answer the stopped worker cannot give) and kills the process from another thread after [`KILL_AFTER`] (at most
/// half of `deadline`), so the call sees the worker die mid-invocation. A process this one cannot signal is killed
/// through [`LiveWorker::kill`] before the call instead (logged).
#[cfg(feature = "dev-failpoints")]
fn kill_mid_call<O>(
    w: &mut dyn LiveWorker,
    deadline: Duration,
    call: impl FnOnce(&mut dyn LiveWorker, Duration) -> Result<O, ExtError>,
) -> Result<O, ExtError> {
    use rustix::process::{Pid, Signal, kill_process};
    // only a real process id: 0 and a negative id would signal a process group
    let pid = Some(w.pid()).filter(|p| *p > 0).and_then(Pid::from_raw);
    match pid.map(|p| kill_process(p, Signal::STOP).map(|()| p)) {
        Some(Ok(p)) => {
            let after = KILL_AFTER.min(deadline / 2);
            let killer = std::thread::spawn(move || {
                std::thread::sleep(after);
                kill_process(p, Signal::KILL)
            });
            let out = call(w, deadline);
            if let Ok(Err(e)) = killer.join() {
                tracing::error!(error = %e, "ext.worker.kill: SIGKILL failed after SIGSTOP");
            }
            out
        }
        other => {
            tracing::warn!(
                error = ?other.and_then(Result::err),
                "ext.worker.kill: the worker cannot be signalled; killed through its own kill before the call"
            );
            w.kill();
            call(w, deadline)
        }
    }
}

impl<L> Drop for WorkerSupervisor<L> {
    fn drop(&mut self) {
        if let Ok(s) = self.state.get_mut()
            && let Some(mut w) = s.worker.take()
        {
            w.kill();
        }
    }
}

/// The supervised metadata gate the object engine holds as its [`HookDispatcher`]: one bound worker key, the scope of
/// this slice (the binding resolver, WP-D1-07 task 3, chooses keys per bucket later). [`SupervisedGate::rebind`] moves
/// it to a new key, and the next dispatch replaces the worker.
pub struct SupervisedGate<L> {
    supervisor: WorkerSupervisor<L>,
    key: Mutex<WorkerKey>,
}

impl<L: WorkerLauncher> SupervisedGate<L> {
    /// A gate dispatching to the worker for `key`, launched on first use.
    pub fn new(launcher: L, key: WorkerKey) -> Self {
        SupervisedGate {
            supervisor: WorkerSupervisor::new(launcher),
            key: Mutex::new(key),
        }
    }

    /// Arms `faults` on the gate's supervisor ([`WorkerSupervisor::with_failpoints`]).
    #[cfg(feature = "dev-failpoints")]
    #[must_use]
    pub fn with_failpoints(mut self, faults: Vec<FaultArm>) -> Self {
        self.supervisor = self.supervisor.with_failpoints(faults);
        self
    }

    /// Counts the gate's worker calls in `meters` ([`WorkerSupervisor::with_meters`]).
    #[must_use]
    pub fn with_meters(mut self, meters: Arc<PluginMeters>) -> Self {
        self.supervisor = self.supervisor.with_meters(meters);
        self
    }

    /// The supervisor (diagnostics and tests).
    pub fn supervisor(&self) -> &WorkerSupervisor<L> {
        &self.supervisor
    }

    /// Binds the gate to `key` (a new binding generation or release): the next dispatch runs on a fresh worker.
    pub fn rebind(&self, key: WorkerKey) {
        if let Ok(mut k) = self.key.lock() {
            *k = key;
        }
    }

    /// The gate without a kernel-minted context (a test or a bed tool); [`HookDispatcher::metadata_gate`] calls it.
    ///
    /// # Errors
    /// As [`WorkerSupervisor::gate`].
    pub fn gate(
        &self,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let key = *self.key.lock().map_err(|_| ExtError::ProviderUnavailable)?;
        self.supervisor.gate(&key, hook, input, deadline)
    }

    /// Delivers one `object.committed` event on the bound worker (S3.4), as a job under `lease` when one is given.
    ///
    /// # Errors
    /// As [`WorkerSupervisor::observe`].
    pub fn observe(
        &self,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        let key = *self.key.lock().map_err(|_| ExtError::ProviderUnavailable)?;
        self.supervisor.observe(&key, hook, object, deadline, lease)
    }

    /// Delivers one `object.committed` event on the worker of the binding the event's bucket names, `key`, launched
    /// with that binding's settings `config` (S4.23 slice 1b). The gate's own key is left as it is: the binding
    /// travels with the call, so a concurrent call for another bucket never runs under this binding's settings. The
    /// delivery is charged to `charge`, what the event the broker read names (WP-D2-04 task 7).
    ///
    /// # Errors
    /// As [`WorkerSupervisor::observe`].
    #[allow(clippy::too_many_arguments)]
    pub fn observe_bound(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
        charge: &InvocationCharge,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        self.supervisor
            .observe_on(key, config, Some(charge), hook, object, deadline, lease)
    }
}

impl<L: WorkerLauncher> HookDispatcher for SupervisedGate<L> {
    fn plan(&self, _ctx: &RequestContext, _op: PlanOperation) -> Result<PlanRef, ExtError> {
        // a metadata gate the caller runs before Accepted, not a pipeline step (as the development gate)
        Ok(PlanRef::Empty)
    }

    fn metadata_gate(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let key = *self.key.lock().map_err(|_| ExtError::ProviderUnavailable)?;
        self.supervisor.gate_request(
            &key,
            &BindingConfigOffer::default(),
            ctx,
            hook,
            input,
            deadline,
        )
    }

    // S4.23 slice 1c: the bucket's own binding, its worker launched with the binding's settings; the binding travels
    // with the call, as `observe_bound`'s does, and the release is the gate's own (the plan checked it pins this one)
    fn metadata_gate_bound(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
        binding: BindingRef<'_>,
    ) -> Result<GateOutcome, ExtError> {
        let digest = self
            .key
            .lock()
            .map_err(|_| ExtError::ProviderUnavailable)?
            .digest;
        let key = WorkerKey {
            binding: binding.binding,
            generation: binding.generation,
            digest,
            // the PUT's own namespace, which the binding's bucket is in
            namespace: Some(*ctx.scope().namespace.as_bytes()),
        };
        let config = binding
            .settings_json
            .map_or_else(BindingConfigOffer::default, |s| BindingConfigOffer {
                settings_json: s.to_vec(),
            });
        self.supervisor
            .gate_request(&key, &config, ctx, hook, input, deadline)
    }

    // S3.8 slice 3: the bound worker answers object.pre-publish as it answers put.admit; a worker that cannot carry it,
    // or cannot run, fails closed (INV-EXT-18), never as a pass
    fn pre_publish(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let key = *self.key.lock().map_err(|_| ExtError::ProviderUnavailable)?;
        // S3.8: the request's last hook takes its context, so it is freed as the request ends
        self.supervisor.pre_publish_request(
            &key,
            &BindingConfigOffer::default(),
            ctx,
            hook,
            input,
            deadline,
        )
    }

    // S3.8 slice 8: the bound worker answers put.inspect on a whole PUT's first window, as it answers put.admit; a
    // worker that cannot carry it, or cannot run, fails closed (INV-EXT-18), never as a pass
    fn inspect_window(
        &self,
        ctx: &RequestContext,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let key = *self.key.lock().map_err(|_| ExtError::ProviderUnavailable)?;
        self.supervisor.inspect_request(
            &key,
            &BindingConfigOffer::default(),
            ctx,
            hook,
            input,
            deadline,
        )
    }
}

/// Runs `call` on `w` for the request `request` (S3.8): set before, cleared after, so no later call, for another request,
/// reaches this one's context.
fn in_request<O>(
    w: &mut dyn LiveWorker,
    request: Option<crate::broker::state::RequestState>,
    call: impl FnOnce(&mut dyn LiveWorker) -> O,
) -> O {
    let set = request.is_some();
    if set {
        w.set_request(request);
    }
    let out = call(w);
    if set {
        w.set_request(None);
    }
    out
}

/// (WP-D2-04 task 7) What a kernel-minted request context charges a plugin call to: its bucket and its verified
/// principal (the invoking principal; [`InvocationCharge`]). Public for a host's own [`HookDispatcher`] over the
/// supervisor (storage's bound worker), so every route charges a call alike.
#[must_use]
pub fn charge_of(ctx: &RequestContext) -> InvocationCharge {
    InvocationCharge {
        bucket: ctx.bucket().map(|b| b.bucket),
        principal: Some(ctx.principal().principal),
    }
}

/// The request context's correlation (S3.8; SEAM-16 §3.11 "Request … ID"): the request's ID, which every hook of one
/// request is given in the same context.
fn correlation_of(ctx: &RequestContext) -> [u8; crate::broker::state::CORRELATION_LEN] {
    *ctx.request_id().as_bytes()
}

/// The object key a request's context names (unresolved or resolved), for the supervisor's failpoints; `None` for a
/// request on no object.
fn object_key(ctx: &RequestContext) -> Option<&[u8]> {
    use nv_stx_types::context::ObjectTarget;
    Some(match ctx.object()? {
        ObjectTarget::Unresolved { key, .. } => key.as_bytes(),
        ObjectTarget::Resolved { version, .. } => version.identity().object().key.as_bytes(),
    })
}

/// The local-development launcher: `exe` under `SpawnPlan::local_dev` with `scratch` as its read-write directory,
/// pinned to the key's digest (development, never isolation evidence; SEAM-16 §3.21 "Local development launch").
///
/// A worker's parent-death signal follows the thread that launched it, and a host dispatches from any thread (a
/// storage session thread ends with its connection). So every launch runs on one thread of the launcher's own, which
/// lives as long as the launcher: a dispatching thread that ends never takes the worker with it.
#[cfg(feature = "local-launch")]
pub struct LocalDevLauncher {
    launches: Mutex<std::sync::mpsc::Sender<LaunchJob>>,
    /// The executable of [`Self::new`]: each launch pins it to the key's digest.
    bare: std::path::PathBuf,
    /// (s39cp8) The release executable of [`Self::for_release`]; it serves only keys of that release.
    release: Option<crate::sandbox::unit_launch::PinnedExecutable>,
    grants: Option<LocalGrantResolver>,
    /// (S3.8) The capabilities each worker is granted, as far as local development implements them
    /// (`LocalDevWorker::grant_requested`); empty: none, every host call denied.
    capabilities: Vec<String>,
}

/// (S3.9) Each launch's host grant, by the launch's key; `None`: no grant (every host call denied).
#[cfg(feature = "local-launch")]
pub type LocalGrantResolver = std::sync::Arc<
    dyn Fn(&WorkerKey) -> Option<crate::sandbox::unit_launch::HostGrant> + Send + Sync,
>;

#[cfg(feature = "local-launch")]
type LaunchJob = (
    crate::sandbox::unit_launch::PinnedExecutable,
    BindingConfigOffer,
    std::sync::mpsc::Sender<
        Result<crate::sandbox::local_dev::LocalDevWorker, crate::sandbox::local_dev::LaunchError>,
    >,
);

#[cfg(feature = "local-launch")]
impl LocalDevLauncher {
    /// A launcher of `exe` (its directory is the package tree) with `scratch` as the worker's read-write directory,
    /// and its launching thread.
    ///
    /// # Errors
    /// The launching thread could not be started.
    pub fn new(exe: std::path::PathBuf, scratch: std::path::PathBuf) -> std::io::Result<Self> {
        Self::launching(exe, None, scratch)
    }

    /// (s39cp8) A launcher of the release executable `exe` (a release manifest's entrypoint), as
    /// `SystemdLauncher::for_release` is for the unit route: it serves only keys pinning `exe.release`, the bytes must
    /// be `exe.file_digest`, and the worker's session is pinned to `exe.release` (`local_dev::launch_release`).
    ///
    /// # Errors
    /// The launching thread could not be started.
    pub fn for_release(
        exe: crate::sandbox::unit_launch::PinnedExecutable,
        scratch: std::path::PathBuf,
    ) -> std::io::Result<Self> {
        Self::launching(exe.path.clone(), Some(exe), scratch)
    }

    fn launching(
        bare: std::path::PathBuf,
        release: Option<crate::sandbox::unit_launch::PinnedExecutable>,
        scratch: std::path::PathBuf,
    ) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<LaunchJob>();
        std::thread::Builder::new()
            .name("nvstx-worker-launch".into())
            .spawn(move || {
                // ends when the launcher is dropped; its workers' parent-death signal then ends them too
                for (exe, config, reply) in rx {
                    let _ = reply.send(crate::sandbox::local_dev::launch_release(
                        &exe, &scratch, &config,
                    ));
                }
            })?;
        Ok(LocalDevLauncher {
            launches: Mutex::new(tx),
            bare,
            release,
            grants: None,
            capabilities: Vec::new(),
        })
    }

    /// (S3.9) This launcher with each worker's host grant from `grants`, applied before the worker's first invocation,
    /// as `SystemdLauncher::with_grants` does for the unit route; without it, none.
    #[must_use]
    pub fn with_grants(mut self, grants: LocalGrantResolver) -> Self {
        self.grants = Some(grants);
        self
    }

    /// (S3.8) Grants every worker `capabilities` (the operator's `[dev_worker] capabilities`, as the unit launcher's
    /// grant), intersected with what local development implements (SEAM-16 INV-EXT-14: no input adds a capability).
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Self {
        self.capabilities = capabilities;
        self
    }
}

#[cfg(feature = "local-launch")]
impl WorkerLauncher for LocalDevLauncher {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        use crate::sandbox::unit_launch::PinnedExecutable;
        let exe = match &self.release {
            // the bare executable's own bytes are the pin, as before
            None => PinnedExecutable::bare(self.bare.clone(), key.digest),
            Some(e) if e.release == key.digest => e.clone(),
            // SEAM-16 INV-EXT-29: a release's launcher never starts a worker for a key that pins another release
            // (checked before anything is sent to the launching thread, so nothing is spawned)
            Some(_) => {
                tracing::warn!(
                    "local launch, not isolation evidence: not started (the key pins another release)"
                );
                return Err(ExtError::ProviderUnavailable);
            }
        };
        let (reply, answer) = std::sync::mpsc::channel();
        self.launches
            .lock()
            .map_err(|_| ExtError::ProviderUnavailable)?
            .send((exe, config.clone(), reply))
            .map_err(|_| ExtError::ProviderUnavailable)?;
        let mut w = answer
            .recv()
            .map_err(|_| ExtError::ProviderUnavailable)?
            .map_err(|_| ExtError::ProviderUnavailable)?;
        if !self.capabilities.is_empty() {
            w.grant_requested(&self.capabilities);
        }
        // S3.9: the binding's grant before any invocation (it supersedes the capability list's cut)
        if let Some(g) = self.grants.as_ref().and_then(|g| g(key)) {
            w.set_host_grant(g);
        }
        Ok(Box::new(w))
    }
}

#[cfg(feature = "local-launch")]
impl LiveWorker for crate::sandbox::local_dev::LocalDevWorker {
    fn digest(&self) -> [u8; 32] {
        crate::sandbox::local_dev::LocalDevWorker::digest(self)
    }

    fn pid(&self) -> i32 {
        crate::sandbox::local_dev::LocalDevWorker::pid(self)
    }

    fn gate(
        &mut self,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        // the worker's wire carries text; metadata that is not UTF-8 is refused, never passed through altered
        let text =
            |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| ExtError::ProviderUnavailable);
        let mut md = std::collections::BTreeMap::new();
        for (k, v) in input.user_metadata {
            md.insert(text(k)?, text(v)?);
        }
        let content_type = text(input.content_type)?;
        self.invoke(hook, md, &content_type, deadline)
    }

    fn observe(
        &mut self,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        let input = committed_input(object)?;
        match lease {
            Some(lease) => self.notify_job(hook, input, deadline, lease),
            None => self.notify(hook, input, deadline),
        }
    }

    fn pre_publish(
        &mut self,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let input = candidate_input(input)?;
        crate::sandbox::local_dev::LocalDevWorker::pre_publish(self, hook, input, deadline)
    }

    fn set_request(&mut self, request: Option<crate::broker::state::RequestState>) {
        crate::sandbox::local_dev::LocalDevWorker::set_request(self, request);
    }

    fn inspect(
        &mut self,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let bytes = input.bytes;
        let (input, window) = inspect_input(input)?;
        crate::sandbox::local_dev::LocalDevWorker::inspect(
            self, hook, input, window, bytes, deadline,
        )
    }

    // S2.8: the local worker runs configuration callbacks over the same session
    fn config_validate(
        &mut self,
        query: &crate::rpc::callback::ValidateQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::ValidateVerdict, ExtError> {
        crate::sandbox::local_dev::LocalDevWorker::config_validate(self, query, deadline)
    }

    // S2.9 G3: and the options callback
    fn config_options(
        &mut self,
        query: &crate::rpc::callback::OptionsQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::OptionsPage, ExtError> {
        crate::sandbox::local_dev::LocalDevWorker::config_options(self, query, deadline)
    }

    fn usage(&self) -> InvocationUsage {
        crate::sandbox::local_dev::LocalDevWorker::last_usage(self)
    }

    fn kill(&mut self) {
        self.stop();
    }
}

/// The wire input of one `object.committed` event. As for a gate, text that is not UTF-8 is refused
/// (`EXT_PROVIDER_UNAVAILABLE`), never passed through altered.
fn committed_input(
    object: ObservedObject<'_>,
) -> Result<crate::rpc::proto::CommittedInput, ExtError> {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| ExtError::ProviderUnavailable);
    let mut user_metadata = std::collections::BTreeMap::new();
    for (k, v) in object.user_metadata {
        user_metadata.insert(text(k)?, text(v)?);
    }
    Ok(crate::rpc::proto::CommittedInput {
        bucket: text(object.bucket)?,
        key: text(object.key)?,
        size: object.size,
        content_type: text(object.content_type)?,
        user_metadata,
        // the broker session issues the handles (S3.2, S3.4)
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        output_grant: Vec::new(),
        version_seq: object.version_seq,
        version_kind: object.version_kind,
    })
}

/// The wire input of one `object.pre-publish` candidate (S3.8 slice 3). As for a gate, text that is not UTF-8 is
/// refused (`EXT_PROVIDER_UNAVAILABLE`), never passed through altered.
fn candidate_input(c: CandidateView<'_>) -> Result<crate::rpc::proto::CandidateInput, ExtError> {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| ExtError::ProviderUnavailable);
    let mut user_metadata = std::collections::BTreeMap::new();
    for (k, v) in c.user_metadata {
        user_metadata.insert(text(k)?, text(v)?);
    }
    Ok(crate::rpc::proto::CandidateInput {
        bucket: text(c.bucket)?,
        key: text(c.key)?,
        size: c.size,
        content_type: text(c.content_type)?,
        user_metadata,
        // the broker session issues the Source handle (S3.2)
        source_handle: Vec::new(),
    })
}

/// The wire input of one `put.inspect` window. The window is checked against its SHA-256 before the
/// worker sees a byte; a mismatch, or text that is not UTF-8, is refused (`EXT_PROVIDER_UNAVAILABLE`), never passed
/// through altered.
fn inspect_input(
    w: WindowView<'_>,
) -> Result<
    (
        crate::rpc::proto::InspectInput,
        crate::rpc::proto::StreamWindow,
    ),
    ExtError,
> {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, w.bytes);
    if digest.as_ref() != w.sha256.as_slice() {
        return Err(ExtError::ProviderUnavailable);
    }
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| ExtError::ProviderUnavailable);
    let mut user_metadata = std::collections::BTreeMap::new();
    for (k, v) in w.user_metadata {
        user_metadata.insert(text(k)?, text(v)?);
    }
    let input = crate::rpc::proto::InspectInput {
        bucket: text(w.bucket)?,
        key: text(w.key)?,
        size: w.size,
        content_type: text(w.content_type)?,
        user_metadata,
    };
    let window = crate::rpc::proto::StreamWindow {
        offset: w.offset,
        len: u32::try_from(w.bytes.len()).map_err(|_| ExtError::ProviderUnavailable)?,
        eos: w.eos,
        extensions: Default::default(),
    };
    Ok((input, window))
}

/// The production worker (SEAM-16 §12.2; SEAM-19 §3.5): an `nvstx-worker@<uid>` unit that storage's launcher
/// started through systemd ([`crate::sandbox::unit_launch::start_in_unit`]). Killing it ends the unit.
impl LiveWorker for crate::sandbox::unit_launch::UnitWorker {
    fn digest(&self) -> [u8; 32] {
        crate::sandbox::unit_launch::UnitWorker::digest(self)
    }

    fn pid(&self) -> i32 {
        crate::sandbox::unit_launch::UnitWorker::pid(self)
    }

    fn gate(
        &mut self,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        // as for the local worker: metadata that is not UTF-8 is refused, never passed through altered
        let text =
            |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| ExtError::ProviderUnavailable);
        let mut md = std::collections::BTreeMap::new();
        for (k, v) in input.user_metadata {
            md.insert(text(k)?, text(v)?);
        }
        let content_type = text(input.content_type)?;
        self.invoke(hook, md, &content_type, deadline)
    }

    // S4.23 slice 1b: the production worker delivers `object.committed` too, as the local worker does
    fn observe(
        &mut self,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        let input = committed_input(object)?;
        self.notify(hook, input, deadline, lease)
    }

    // S3.8 slice 3: the production worker answers object.pre-publish too, as the local worker does
    fn pre_publish(
        &mut self,
        hook: HookId,
        input: CandidateView<'_>,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let input = candidate_input(input)?;
        crate::sandbox::unit_launch::UnitWorker::pre_publish(self, hook, input, deadline)
    }

    fn set_request(&mut self, request: Option<crate::broker::state::RequestState>) {
        crate::sandbox::unit_launch::UnitWorker::set_request(self, request);
    }

    // S3.8 slice 8: the production worker answers put.inspect too, as the local worker does
    fn inspect(
        &mut self,
        hook: HookId,
        input: WindowView<'_>,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let bytes = input.bytes;
        let (input, window) = inspect_input(input)?;
        crate::sandbox::unit_launch::UnitWorker::inspect(self, hook, input, window, bytes, deadline)
    }

    // S2.8: the production worker runs the binding scope's `config.validate` callback too
    fn config_validate(
        &mut self,
        query: &crate::rpc::callback::ValidateQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::ValidateVerdict, ExtError> {
        crate::sandbox::unit_launch::UnitWorker::config_validate(self, query, deadline)
    }

    // S2.9 G3: and the binding scope's `config.options` callback
    fn config_options(
        &mut self,
        query: &crate::rpc::callback::OptionsQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::OptionsPage, ExtError> {
        crate::sandbox::unit_launch::UnitWorker::config_options(self, query, deadline)
    }

    fn usage(&self) -> InvocationUsage {
        crate::sandbox::unit_launch::UnitWorker::last_usage(self)
    }

    fn kill(&mut self) {
        self.end();
    }
}

#[cfg(test)]
mod tests;
