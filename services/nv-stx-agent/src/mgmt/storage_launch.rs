//! The agent launches nv-stx-storage on a storage card and holds each launch's instance token (the storage launch
//! token; SEAM-19 §3.6, §3.7, CT-DEP-54; SEAM-17 §3.21.1), so the cluster session check and the cluster dispatch's
//! relayed writes (`super::cluster_session::SupervisorStorageScc`) reach only the storage process this agent launched.
//! Storage is an activated role (storage admission without an agent restart, PR1; the XO's q134): its launches are
//! bound to its `RoleActivation` records exactly as kms's are, through the shared `super::role_launch` bookkeeping, and
//! the helper's storage row is `Activation::Required`.
//!
//! - **Where.** Only on a storage card: the storage unit's account (`nvstx-storage`) is installed, the signal the
//!   helper's `role_eligible` reads too (`lifecycle::serve` decides it). Interim, as for kms: the `0x8080` designation
//!   replaces it.
//! - **When.** At the agent's start, after this start's `UnitControl` requests ([`StorageLauncher::start`]).
//! - **Reconciliation at start.** The storage records are folded, `roles/storage/{active,generation}` read
//!   (`crate::release::role_state`), and `role_activation::reconcile` applied as for kms (`role_launch::reconcile_locked`):
//!   an interrupted `activating` is journalled `active` or `failed`, and the standing `active` record's release is
//!   launched; `FailClosed` launches nothing. One state is found first (storage admission PR2, review MAJOR): the
//!   adopted card's first activation interrupted after the link moved to the new release and before the helper wrote
//!   its `generation` file (`role_launch::interrupted_adoption`). The start asks the helper's `ActivateGeneration`
//!   again, bound to the `activating` record, which finishes it; then `active` is journalled and the release launched
//!   ([`StorageLauncher::finish_adoption`]), with no hand step.
//! - **Adopt-on-start** (the XO's q134, change 1: no operator re-admits a card). A journal with **no** storage record
//!   and a present `roles/storage/active` naming a verified installed release (the helper's own reader,
//!   `crate::release::admitted_role_release`: the link, every directory and a regular, root-owned
//!   `bin/nv-stx-storage`) is a card laid out before storage was activated. Under one hold of the journal, the link's
//!   `active` record is journalled: its artifact the link's release, its generation `roles/storage/generation` when the
//!   card has one, else 1 (no file is written: the XO's ruling on point 4; the helper's role start accepts that
//!   generation-1 record with no `generation` file, `unit_control::current_activation`). Then storage is adopted or
//!   launched exactly as before, bound to that record. No link, or one the reader refuses (an unverified or absent
//!   release, a wrong owner, a dangling link), journals nothing and launches nothing: one warn, no token held, and the
//!   SCC answers 503, as before this slice.
//! - **Release.** A launch's `expected_release` is the standing `active` record's artifact and its `journal_seq` that
//!   record's seq; the helper reads the record, the link and the generation itself and refuses any mismatch.
//! - **Token per launch.** Every launch draws a fresh [`InstanceToken`] from the OS CSPRNG and sends its
//!   unit-environment form in a `UnitControl` `restart` of `nv-stx-storage.service` (a restart also starts a stopped
//!   unit, and never leaves a process launched with an older token beside the new one; the helper replaces the token
//!   file, nv-stx3's ruling (c)). The token held before is released only immediately before that restart is submitted
//!   (q134, self-recovery, XO MAJOR (a) of 23 Nov 2026): a step before it that fails (the configuration, the drop-in, a
//!   worker unit, the token, the request) leaves the running storage serving under its token, with its copy. The new
//!   token is held ([`SupervisorStorageScc::hold`]) only after the helper's result says `executed`; a refused restart or
//!   no result holds none.
//! - **Adopted at the agent's start, never restarted** (SEAM-19 §3.11 step 8; ruling R14). Each launch writes the
//!   agent's own copy of its token and release (`super::launch_copy`) before its request is queued, and removes it
//!   after a launch that did not run or whose outcome is unknown, and before an activation's stop. A token is read back
//!   only from that copy, and only at the agent's start when the reconciliation changed nothing (the adopt-on-start
//!   record included): when the copy is the agent's and names the standing release, systemd reports the unit active,
//!   and the running storage's `HelloAck` returns the copy's token (`SupervisorStorageScc::proves`), storage is
//!   adopted: its token is held and nothing is queued. Anything else (no copy, an untrusted copy, another release, a
//!   unit not active, no answer or another token) is a launch with a fresh token as above.
//! - **Activation** ([`StorageLauncher::activate`], `role_launch::activate`): stop, `activating`, the helper's
//!   `ActivateGeneration { target: Role(Storage) }`, then `active` and the launch, as kms's.
//! - **First admission without an agent restart** (PR2; the XO's q134). `lifecycle::serve` keeps the launcher in an
//!   `Arc` and, once its start has returned ([`StorageLauncher::run_at_start`]; before then the route has no launcher
//!   and refuses), attaches it to the packages store (`PackageHost::set_storage_launcher`), so the data-service service
//!   upgrade (`super::package::service_upgrades`) activates and launches storage in the running agent through
//!   [`StorageLauncher::admit`]: under the launcher's one operation lock (shared with the start and the relaunch
//!   ticker, so no two of them ever interleave helper requests or journal writes) it re-reads systemd's view of the
//!   unit and activates only when nv-stx-storage.service is reported not active
//!   ([`StorageLauncher::first_admission`]). A running storage is never stopped or restarted by this path: a live
//!   storage upgrade (SEAM-19 §3.19 Drain/Resume) is out of scope.
//! - **Retry** ([`StorageLauncher::launch_retrying`]): a launch the helper refused is sent once more under a fresh
//!   `request_id` after a pause, as `super::unit_requests::run` does (the result does not say whether a refusal was
//!   transient). A launch whose restart is still refused, or with no helper result (for its restart or a step before
//!   it), is owed to the relaunch ticker ([`StorageLauncher::start_relaunches`], modelled on
//!   `ProviderSet::start_restarts`), which re-runs the start's reconciliation and launch
//!   ([`StorageLauncher::relaunch_owed`]) until the storage SCC holds a token. It never restarts a storage whose token is
//!   held, except to run again a relaunch on apply that stopped before its restart ("Relaunch on apply"), which is
//!   owed the same way. The ticker backs off (q134 self-recovery, XO MAJOR (a)): after each consecutive failed launch the next look
//!   waits the pause, then twice the wait before, up to [`RELAUNCH_BACKOFF_CAP`], and keeps retrying at the cap for as
//!   long as it fails, never in a tight loop. When the consecutive failures first reach [`RELAUNCH_FAILURES_AUDITED`],
//!   one `dep.storage.relaunched` record with outcome `failed` and the DEP code (reason 2) is journalled. A held token
//!   (the first success), a later apply and the agent's start reset the count, the wait and the record.
//! - **Before every launch** (CP-001 / S4.23 T2 (b) P2; XO rulings, 23 Nov 2026), before the configuration is written
//!   and the token is drawn, in this order, each bound to the same `active` record and each only after the one
//!   before it executed: (a) the helper's `install_unit` of the admitted preset's `nv-stx-storage.service` row
//!   (`super::unit_requests::role_preset_request`, S4.27 PR-2's kms and lb step); a preset with no storage row
//!   (`DEP_PRESET_UNFIT`) or a refusal launches nothing (management stays up); (b) a `UnitControl` `start` of each of
//!   the release's worker plumbing units ([`StorageLauncher::worker_units`], `nv-stx-worker-slots.service` then
//!   `nv-stx-worker-ctl-storage.socket`, installed not enabled by the release's `InstallRelease`; an active unit is
//!   systemd's no-op); a refusal launches nothing. Only then the configuration (so a refused step never moves
//!   `current.json` ahead of the running storage) and the storage restart. A helper with no result for (a) or (b) owes
//!   the launch to the ticker, as a launch with no result does.
//! - **Relaunch on apply** (CP-001 / S4.23 T2 (b) P2; q134: one user step, no operator restart). Once the start has
//!   returned, [`StorageLauncher::run_at_start`] attaches the launcher (weakly) to the desired-configuration store
//!   (`super::desired_config::DesiredConfigHost::set_storage_relauncher`). An apply whose committed document changed
//!   storage's values (their canonical digest; an absent entry is a value too) tells it off the apply's state lock and
//!   off the async runtime ([`StorageLauncher::ask_config_relaunch`]): the ask only queues, on the launcher's own
//!   relaunch thread, so the apply's answer never waits. Coalesced: at most one relaunch runs; asks during it set one
//!   more relaunch, never more, and that one installs the latest applied document (the install reads the store when it
//!   runs). Each relaunch ([`StorageLauncher::relaunch_for_config`]) takes the operation lock, and runs only when
//!   this agent runs storage (the SCC holds the token of a launch it owns or adopted): a storage that is not running,
//!   or not desired, is never started by it (its next launch reads the configuration, as before). It then relaunches
//!   the standing `active` record's release through [`StorageLauncher::launch_retrying`] (the new
//!   `effective-<gen>.json` and `current.json`, the steps above, a fresh token and the restart), and after an executed
//!   restart journals one `dep.storage.relaunched` record (kind 0x000A000F, action 163 `agent.storage.relaunch`; the
//!   reason, the old and new effective generation and the SHA-256 of the installed values read back from the new
//!   file: digests only, never a value). An applied document with no storage entry (XO (b)) relaunches nothing and
//!   journals no record: storage keeps the `current.json` it runs on, by design, and the case is logged. A step before
//!   the restart that fails keeps the running storage and its token (above), and the relaunch is owed to the ticker
//!   ("Retry"; the coordinator's ruling of 23 Nov 2026: an applied document never silently fails to take effect),
//!   which runs it again with the same backoff, failure record and resets until it is executed. At the attach (XO MAJOR (c)), the digest of
//!   the values storage's current launch was given (its `current.json`, read back) is compared with the applied
//!   document's: an apply that landed between the start and the attach asks for one relaunch.
//!
//! The token is never logged and never journalled: it reaches only the helper's queue file (root and the agent only,
//! SEAM-19 §3.6) and the SCC's memory. Logging is `tracing::` only.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_config::helper::{ActivationTarget, HelperAction, HelperRequest, LaunchToken, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_config::role_activation::{ActivationState, Reconcile, RoleActivation, Seen};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;

use super::cluster_session::SupervisorStorageScc;
use super::kms_launch::{EpochSource, HelperPort, Launched, RoleDisk, UnitState};
use super::launch_copy::{self, LaunchCopies};
use super::role_launch::{self, Activated, Decided, RoleLauncher, RoleSpec};
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// The storage role's unit (the helper's compiled `ROLE_UNITS` row).
pub(crate) const STORAGE_UNIT: &str = "nv-stx-storage.service";
/// The role's directory name under `roles/` and its entrypoint below the release's `bin/` (the helper row's).
pub(crate) const STORAGE_ROLE: (&str, &str) = ("storage", "nv-stx-storage");
/// The storage role, as the shared bookkeeping names it: it adopts a link written before it was activated (module
/// doc, "Adopt-on-start"; the helper's storage row has `adopts_link` too).
pub(crate) static STORAGE: RoleSpec = RoleSpec {
    role: ServiceRole::Storage,
    dir: STORAGE_ROLE.0,
    unit: STORAGE_UNIT,
    adopts_link: true,
};

/// How often the relaunch ticker ([`StorageLauncher::start_relaunches`]) looks for an owed launch.
pub(crate) const RELAUNCH_TICK: Duration = Duration::from_secs(15);
/// The longest wait between two looks of the ticker at a launch that keeps failing (module doc, "Retry"): the backoff
/// doubles from the pause up to this, then stays here for as long as the launch fails.
pub(crate) const RELAUNCH_BACKOFF_CAP: Duration = Duration::from_secs(300);
/// The consecutive failed launches at which the one `dep.storage.relaunched` record with outcome `failed` is
/// journalled (module doc, "Retry").
pub(crate) const RELAUNCH_FAILURES_AUDITED: u32 = 5;

/// The launcher's retry state (module doc, "Retry"); the lb launcher's too (`super::lb_launch`, S4.22). The storage
/// launcher also keeps its relaunch-on-apply queue and its backoff here (module doc, "Relaunch on apply").
pub(crate) struct Relaunch {
    /// A launch had no helper result, or its restart was refused: the ticker owes a relaunch.
    pub(crate) owed: AtomicBool,
    /// Held by the start, an admission and a ticker run, so their helper requests and journal writes never interleave.
    pub(crate) op: Mutex<()>,
    /// The pause before a refused launch is sent once more, and the ticker's first backoff.
    pub(crate) pause: Duration,
    /// The longest backoff ([`RELAUNCH_BACKOFF_CAP`]; tests shorten it).
    pub(crate) cap: Duration,
    /// Relaunch on apply: whether a relaunch runs, and whether one more is asked for.
    pub(crate) applied: Mutex<AppliedQueue>,
    /// The configuration step of the last launch (`None` when it wrote none or the launch had no configuration).
    pub(crate) installed: Mutex<Option<super::desired_config::Installed>>,
    /// The storage launcher's consecutive failed launches and the ticker's backoff (module doc, "Retry").
    pub(crate) retry: Mutex<Backoff>,
    /// A relaunch on apply failed before its restart while storage kept its token: the ticker owes that relaunch
    /// (module doc, "Retry"; the coordinator's ruling of 23 Nov 2026: an applied document always takes effect).
    pub(crate) config_owed: AtomicBool,
}

/// The consecutive failed launches, the backoff before the ticker's next look, and whether the failure record was
/// journalled for this run of failures (module doc, "Retry").
#[derive(Debug, Default)]
pub(crate) struct Backoff {
    failures: u32,
    wait: Duration,
    next: Option<Instant>,
    audited: bool,
    /// The DEP code of the last refused step in this attempt: the helper's for a refused drop-in, worker unit or
    /// restart, `DEP_INSTALL_INCOMPLETE` for a configuration that was not installed ([`StorageLauncher::failure_code`]
    /// reads it).
    refusal: Option<String>,
    /// The attempt was a relaunch on apply that found no storage entry (XO (b)): nothing is owed.
    no_entry: bool,
}

/// The relaunch-on-apply queue (module doc, "Relaunch on apply"): at most one relaunch runs and one more waits.
#[derive(Debug, Default)]
pub(crate) struct AppliedQueue {
    /// A relaunch thread runs.
    running: bool,
    /// An apply asked while it ran: one more relaunch follows.
    again: bool,
}

/// What an apply's ask came to ([`StorageLauncher::ask_config_relaunch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigAsk {
    /// A relaunch thread was started.
    Started,
    /// A relaunch runs: one more follows it (coalesced with any other ask meanwhile).
    Queued,
    /// No thread could be started: storage gets the values at its next launch (logged).
    NotStarted,
}

/// What one relaunch on apply came to ([`StorageLauncher::relaunch_for_config`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigRelaunched {
    /// This agent runs no storage (no token held): nothing is started.
    NotRunning,
    /// No standing `active` record (the text names why): nothing is queued.
    NoStanding(String),
    /// Relaunched: the effective generation before and after, and whether its audit record was journalled.
    Relaunched { from: u64, to: u64, audited: bool },
    /// The relaunch did not end with a token held (the text names why).
    NotHeld(String),
    /// A step before the restart failed: nothing was restarted and the running storage keeps its token (the text
    /// names why).
    Kept(String),
    /// The applied document has no storage entry: nothing is relaunched or journalled, and storage keeps the
    /// `current.json` it runs on (XO (b)).
    NoEntry,
}

/// Which launch [`StorageLauncher::launch_once`] runs: a relaunch on apply stops before the restart when the document
/// has no storage entry (XO (b)); every other launch proceeds without a configuration, as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Launch,
    Config,
}

impl Default for Relaunch {
    fn default() -> Self {
        Self::with_pause(super::unit_requests::RETRY_PAUSE)
    }
}

impl Relaunch {
    /// No launch owed, and `pause` before a refused launch is sent once more.
    pub(crate) fn with_pause(pause: Duration) -> Self {
        Self {
            owed: AtomicBool::new(false),
            op: Mutex::new(()),
            pause,
            cap: RELAUNCH_BACKOFF_CAP,
            applied: Mutex::new(AppliedQueue::default()),
            installed: Mutex::new(None),
            retry: Mutex::new(Backoff::default()),
            config_owed: AtomicBool::new(false),
        }
    }

    /// One more consecutive failed launch at `now`: the ticker's next look waits the pause (the first failure) or twice
    /// the wait before, up to [`Relaunch::cap`]. `true` exactly once per run of failures: when they first reach
    /// [`RELAUNCH_FAILURES_AUDITED`] (the failure record is then owed).
    pub(crate) fn failed(&self, now: Instant) -> bool {
        let mut b = lock(&self.retry);
        b.failures = b.failures.saturating_add(1);
        b.wait = if b.failures == 1 {
            self.pause.min(self.cap)
        } else {
            b.wait.saturating_mul(2).min(self.cap)
        };
        b.next = now.checked_add(b.wait);
        if b.failures >= RELAUNCH_FAILURES_AUDITED && !b.audited {
            b.audited = true;
            return true;
        }
        false
    }

    /// A held token (the first success), a later apply or the agent's start: the count, the wait and the failure
    /// record start again.
    pub(crate) fn reset(&self) {
        *lock(&self.retry) = Backoff::default();
    }

    /// Whether the ticker may look at an owed launch at `now` (its backoff has passed).
    pub(crate) fn due(&self, now: Instant) -> bool {
        lock(&self.retry).next.is_none_or(|n| now >= n)
    }

    /// The consecutive failures, the current backoff and whether the failure record was journalled (the tests' view).
    #[cfg(test)]
    pub(crate) fn backoff(&self) -> (u32, Duration, bool) {
        let b = lock(&self.retry);
        (b.failures, b.wait, b.audited)
    }
}

/// Why one launch did not end with a token held (the lb launcher's too).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Miss {
    /// It did: the helper ran it.
    Held,
    /// The helper refused it.
    Refused,
    /// The helper gave no result: the outcome is unknown.
    NoResult,
    /// Nothing was queued (no configuration, token, unit name or request).
    NotSent,
}

/// The storage role's admitted release.
pub(crate) trait StorageRelease: Send + Sync {
    /// The release `roles/storage/active` names.
    ///
    /// # Errors
    /// No link, or anything the helper's reader refuses (the text names why).
    fn admitted(&self) -> Result<ArtifactDigest, String>;
}

/// `roles/storage/active` of the card's state directory, through `crate::release::admitted_role_release`
/// (root-owned, no symlink but the link itself, `bin/nv-stx-storage` a regular file).
pub(crate) struct CardStorage {
    pub(crate) root: PathBuf,
    pub(crate) state: &'static [&'static str],
    pub(crate) owner: u32,
}

impl CardStorage {
    /// `/var/lib/nv-stx/roles/storage`, every component owned by root.
    pub(crate) fn production() -> Self {
        Self {
            root: PathBuf::from("/"),
            state: &crate::release::CARD_STATE,
            owner: 0,
        }
    }
}

impl StorageRelease for CardStorage {
    fn admitted(&self) -> Result<ArtifactDigest, String> {
        let root = rustix::fs::open(
            self.root.as_path(),
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| format!("{}: {e}", self.root.display()))?;
        crate::release::admitted_role_release(
            &crate::release::ReleaseRoot {
                root: &root,
                root_path: &self.root,
                state: self.state,
                owner_uid: self.owner,
            },
            STORAGE_ROLE,
        )
    }
}

/// What the agent's start did with the storage role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AtStart {
    /// No storage `RoleActivation` record and no admitted storage release: nothing is journalled or launched and no
    /// token is held (the text names why).
    NotAdmitted(String),
    /// The reconciliation changed nothing (the adopt-on-start record included) and the standing `active` record's
    /// release was launched or adopted.
    Launch(Launched),
    /// The reconciliation's row when it is not that: an interrupted activation journalled `active` or `failed`, or
    /// `FailClosed`; and the launch of the standing `active` record's release, if one stands.
    Reconciled(Reconcile, Option<Launched>),
    /// The journal, its records or `roles/storage/` cannot be read, or a record cannot be journalled: nothing is
    /// launched (fail closed; the text names why).
    Unavailable(String),
}

/// What the start decided under its hold of the journal.
enum StartDecision {
    /// No record and no admitted release.
    NotAdmitted(String),
    /// The reconciliation's (or the adopt-on-start's) row and the standing `active` record's (seq, release), if any.
    Row(Reconcile, Option<(u64, ArtifactDigest)>),
    /// The adopted link's first activation was interrupted after the link moved (`role_launch::interrupted_adoption`):
    /// its `activating` record and the expected generation, for the helper to finish.
    Finish(Seen, u64),
}

/// The storage card's launcher (module doc).
pub(crate) struct StorageLauncher {
    /// The one storage token source, shared with the cluster verifier and dispatch (`lifecycle::serve`).
    pub(crate) scc: Arc<SupervisorStorageScc>,
    pub(crate) journal: Arc<Mutex<dyn Journal>>,
    pub(crate) helper: Arc<dyn HelperPort>,
    /// The admitted release `roles/storage/active` names, by the helper's reader (adopt-on-start).
    pub(crate) release: Arc<dyn StorageRelease>,
    /// `roles/storage/{active,generation}` (the reconciliation, and the adopt-on-start record's generation).
    pub(crate) disk: Arc<dyn RoleDisk>,
    /// systemd's view of the storage unit (read only).
    pub(crate) units: Arc<dyn UnitState>,
    /// The agent's copies of its launches' tokens (module doc, "Adopted at the agent's start").
    pub(crate) copies: Arc<LaunchCopies>,
    pub(crate) node: NodeId,
    pub(crate) epoch: EpochSource,
    /// S1.6 part 3: where the role's effective configuration is written before each launch
    /// (`super::desired_config::RoleConfig::install`); `None` writes nothing (the launch as before S1.6 part 3).
    pub(crate) config: Option<super::desired_config::RoleConfig>,
    /// S4.13 slice 2 (R34 (2)): the admitted native-shim document written beside the configuration before each launch
    /// (`super::admitted_native`); `None` writes none (storage then reads no document and a selected shim is
    /// unavailable).
    pub(crate) native: Option<super::admitted_native::NativeAdmission>,
    /// CP-001 P2 (S4.27 PR-2's step for storage): the admitted preset's drop-ins; before each launch the helper installs
    /// the storage row's `50-nv-stx-preset.conf` ([`super::unit_requests::role_preset_request`]), and a preset without
    /// the row launches nothing (module doc, "Before every launch"). `None` sends no drop-in (tests only).
    pub(crate) dropins: Option<super::unit_requests::PresetDropins>,
    /// CP-001 P2: the worker plumbing units started before each launch, in order (production:
    /// `nv_stx_config::helper::STORAGE_WORKER_UNITS`; empty starts none, tests only).
    pub(crate) worker_units: &'static [&'static str],
    /// The retry state (module doc, "Retry").
    pub(crate) relaunch: Relaunch,
}

impl StorageLauncher {
    /// The agent's start (module doc). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        let _op = self
            .relaunch
            .op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.start_locked()
    }

    /// [`Self::start`], under the caller's hold of the operation lock.
    fn start_locked(&self) -> AtStart {
        // a new start manages an earlier launch's process only once it proved it is that launch (adopt)
        self.scc.release();
        let decided = {
            let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            match role_launch::interrupted_adoption(&*j, &STORAGE, &*self.disk) {
                Ok(Some((seen, expected))) => Ok(StartDecision::Finish(seen, expected)),
                Ok(None) => match role_launch::reconcile_locked(&mut *j, &STORAGE, &*self.disk) {
                    Ok(Decided::Never) => self.adopt_link_locked(&mut *j),
                    Ok(Decided::Row(row, standing)) => Ok(StartDecision::Row(row, standing)),
                    Err(why) => Err(why),
                },
                Err(why) => Err(why),
            }
        };
        match decided {
            Ok(StartDecision::Finish(seen, expected)) => self.finish_adoption(&seen, expected),
            Ok(StartDecision::NotAdmitted(why)) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage launch: no admitted storage release (roles/storage/active); nothing launched, and \
                     cluster requests answer 503 until a data-service service upgrade admits a storage release");
                AtStart::NotAdmitted(why)
            }
            Ok(StartDecision::Row(row, standing)) => {
                let launched = standing.map(|(seq, artifact)| {
                    // only when the reconciliation changed nothing can the running storage be the copy's launch
                    if row == Reconcile::Nothing && self.adopt(artifact) {
                        // a held token ends a run of failures (module doc, "Retry")
                        self.relaunch.reset();
                        Launched::Adopted
                    } else {
                        self.launch_retrying(seq, artifact)
                    }
                });
                match (row, launched) {
                    (Reconcile::Nothing, Some(l)) => AtStart::Launch(l),
                    (row, launched) => AtStart::Reconciled(row, launched),
                }
            }
            Err(why) => {
                tracing::error!(unit = STORAGE_UNIT, reason = %why,
                    "storage launch: the activation state cannot be read; nothing launched");
                AtStart::Unavailable(why)
            }
        }
    }

    /// Finishes the adopted link's interrupted first activation (module doc, "Reconciliation at start";
    /// `role_launch::interrupted_adoption`): the helper's `ActivateGeneration` of the `activating` record's release is
    /// asked again, bound to that record, at the expected generation; the helper writes the missing `generation` file.
    /// Executed journals `active` and launches the release bound to it. A refusal journals nothing and launches nothing
    /// (fail closed, logged); no result owes a launch to the relaunch ticker, whose next start asks again.
    fn finish_adoption(&self, seen: &Seen, expected: u64) -> AtStart {
        let artifact = seen.record.artifact;
        let generation = seen.record.generation.get();
        tracing::warn!(unit = STORAGE_UNIT, f.journal_seq = seen.seq, f.generation = generation, release = %artifact,
            "storage launch: the adopted link's first activation stopped after the link moved and before its \
             generation was written; ActivateGeneration is asked again to finish it");
        let action = HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Storage),
            artifact,
            generation: expected,
        };
        let answer = match self.request(seen.seq, action) {
            Ok(r) => self.helper.submit(&r),
            Err(why) => Answered::NoResult(why),
        };
        match answer {
            Answered::Executed => {
                let written = {
                    let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
                    role_launch::append(
                        &mut *j,
                        &role_launch::with_state(&seen.record, ActivationState::Active),
                    )
                };
                match written {
                    Ok(seq) => {
                        tracing::info!(unit = STORAGE_UNIT, f.journal_seq = seq, f.generation = generation,
                            release = %artifact, "storage launch: the interrupted activation is finished; active journalled");
                        AtStart::Reconciled(
                            Reconcile::JournalActive,
                            Some(self.launch_retrying(seq, artifact)),
                        )
                    }
                    Err(why) => {
                        tracing::error!(unit = STORAGE_UNIT, reason = %why,
                            "storage launch: the activation finished, but active was not journalled; nothing launched");
                        AtStart::Unavailable(why)
                    }
                }
            }
            Answered::Refused(code, detail) => {
                tracing::error!(unit = STORAGE_UNIT, f.journal_seq = seen.seq, code = ?code, detail = %detail,
                    "storage launch: the helper refused to finish the interrupted activation; nothing journalled or launched");
                AtStart::Reconciled(Reconcile::FailClosed, None)
            }
            Answered::NoResult(why) => {
                self.relaunch.owed.store(true, Ordering::SeqCst);
                tracing::error!(unit = STORAGE_UNIT, f.journal_seq = seen.seq, reason = %why,
                    "storage launch: no helper result for finishing the interrupted activation; the relaunch ticker asks again");
                AtStart::Reconciled(Reconcile::FailClosed, None)
            }
        }
    }

    /// Adopt-on-start (module doc), under the caller's hold of the journal, which has no storage record: with an
    /// admitted release, its `active` record is journalled and stands for the launch; without one, nothing is.
    fn adopt_link_locked(&self, j: &mut dyn Journal) -> Result<StartDecision, String> {
        let artifact = match self.release.admitted() {
            Ok(a) => a,
            Err(why) => return Ok(StartDecision::NotAdmitted(why)),
        };
        let (observed, generation) = self.disk.observe()?;
        if observed != Some(artifact) {
            return Err(format!(
                "roles/storage/active names {}, not the admitted release {artifact}, between two reads",
                observed.map_or_else(|| "nothing".to_owned(), |d| d.to_string())
            ));
        }
        // the card's generation when it has one, else the first: no file is written for the adoption
        let generation = NonZeroU64::new(generation).unwrap_or(NonZeroU64::MIN);
        let record = RoleActivation {
            role: ServiceRole::Storage,
            artifact,
            generation,
            state: ActivationState::Active,
        };
        let seq = role_launch::append(j, &record)?;
        tracing::info!(unit = STORAGE_UNIT, f.journal_seq = seq, f.generation = generation.get(), release = %artifact,
            "storage launch: roles/storage/active names a verified release with no activation record; its active \
             record is journalled (adopted, no operator step)");
        Ok(StartDecision::Row(
            Reconcile::Nothing,
            Some((seq, artifact)),
        ))
    }

    /// Restarts nv-stx-storage with a fresh token, expecting `artifact`, bound to the `active` record at `seq` (module
    /// doc, "Token per launch"). One request: no retry, and nothing owed to the ticker (the tests' single launch; the
    /// agent launches through [`Self::launch_retrying`]).
    #[cfg(test)]
    pub(crate) fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        self.launch_once(seq, artifact, Purpose::Launch).0
    }

    /// [`Self::launch`], sent once more after the pause when the helper refused its restart; a launch whose restart is
    /// still refused, or with no helper result, is owed to the relaunch ticker, which backs off (module doc, "Retry").
    pub(crate) fn launch_retrying(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        self.launch_retrying_for(seq, artifact, Purpose::Launch)
    }

    fn launch_retrying_for(
        &self,
        seq: u64,
        artifact: ArtifactDigest,
        purpose: Purpose,
    ) -> Launched {
        {
            let mut b = lock(&self.relaunch.retry);
            b.refusal = None;
            b.no_entry = false;
        }
        // owed is this launch's own: an earlier launch's owed flag never makes a launch that was not sent read as owed
        // (q134, #4109 review M1); this launch sets it again below when it is refused or has no result
        self.relaunch.owed.store(false, Ordering::SeqCst);
        let (mut launched, mut miss) = self.launch_once(seq, artifact, purpose);
        if miss == Miss::Refused {
            tracing::warn!(unit = STORAGE_UNIT, f.journal_seq = seq, release = %artifact,
                "storage launch: refused; sent once more under a new request after the pause");
            std::thread::sleep(self.relaunch.pause);
            (launched, miss) = self.launch_once(seq, artifact, purpose);
        }
        // the coordinator's ruling (23 Nov 2026): a relaunch on apply that stopped before its restart, storage still
        // serving under its token, is owed too, so an applied document always takes effect; only a document with no
        // storage entry (XO (b)) owes nothing
        let config_kept = purpose == Purpose::Config
            && miss != Miss::Held
            && self.scc.holds_launch()
            && !lock(&self.relaunch.retry).no_entry;
        match miss {
            Miss::Held => {
                // a launch installs the latest configuration: an owed relaunch on apply is settled by it too
                self.relaunch.config_owed.store(false, Ordering::SeqCst);
                self.relaunch.reset();
            }
            _ if config_kept || matches!(miss, Miss::Refused | Miss::NoResult) => {
                // q134 self-recovery (XO MAJOR (a)): a refused restart or an unknown outcome is the ticker's to retry
                if config_kept {
                    self.relaunch.config_owed.store(true, Ordering::SeqCst);
                } else {
                    self.relaunch.owed.store(true, Ordering::SeqCst);
                }
                let code = self.failure_code(miss);
                let audit = self.relaunch.failed(Instant::now());
                let (failures, wait) = {
                    let b = lock(&self.relaunch.retry);
                    (b.failures, b.wait)
                };
                tracing::warn!(unit = STORAGE_UNIT, f.journal_seq = seq, release = %artifact, miss = ?miss,
                    code = %code, f.failures = failures, f.backoff_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "storage launch: not launched; the relaunch ticker owes a launch until a token is held, after the backoff");
                if audit {
                    let audited = self.journal_failed(&code);
                    tracing::error!(unit = STORAGE_UNIT, code = %code, f.failures = failures, audited,
                        "storage launch: the launch keeps failing; one dep.storage.relaunched failure record, the ticker \
                         keeps retrying at the backoff cap");
                }
            }
            _ => {}
        }
        launched
    }

    /// One launch request ([`Self::launch`]) and why it holds no token, if it does not.
    fn launch_once(
        &self,
        seq: u64,
        artifact: ArtifactDigest,
        purpose: Purpose,
    ) -> (Launched, Miss) {
        // CP-001 P2 (module doc, "Before every launch"): (a) the preset row's drop-in, then (b) the worker plumbing,
        // each executed before the next request is sent; anything else launches nothing. q134 (XO MAJOR (a)): the token
        // held is kept through every step before the restart, so a failed step leaves the running storage serving
        if let Some(dropins) = &self.dropins
            && let Err((why, miss)) = self.install_preset(seq, dropins)
        {
            return (self.not_sent(why), miss);
        }
        for unit in self.worker_units {
            if let Err((why, miss)) = self.start_worker_unit(seq, artifact, unit) {
                return (self.not_sent(why), miss);
            }
        }
        let mut installed = None;
        // S1.6 part 3 (SEAM-19 §3.10): the role's configuration for this release is in place before the launch; a
        // role never starts on a configuration it was not given, so a failed write launches nothing
        if let Some(c) = &self.config {
            // CP-012 PR 3 (the SEAM-19 owner's ruling P3): the release's pinned EC provider, rendered by the agent; a
            // pin that does not resolve launches nothing (one ERROR, `not_sent`)
            let agent = match self
                .native
                .as_ref()
                .map(|n| n.storage_agent_values(&artifact))
            {
                None => serde_json::Map::new(),
                Some(Ok(m)) => m,
                Some(Err(why)) => {
                    *lock(&self.relaunch.installed) = None;
                    lock(&self.relaunch.retry).refusal = nv_stx_errors::dep::DEP_DEPENDENCY_MISSING
                        .name()
                        .map(str::to_owned);
                    return (self.not_sent(why), Miss::NotSent);
                }
            };
            match c.install(STORAGE_ROLE.0, &artifact, &agent) {
                // XO (b): a relaunch on apply for a document with no storage entry restarts nothing; storage keeps the
                // current.json it runs on
                Ok(super::desired_config::Installed::NoEntry) if purpose == Purpose::Config => {
                    *lock(&self.relaunch.installed) = None;
                    lock(&self.relaunch.retry).no_entry = true;
                    tracing::info!(
                        unit = STORAGE_UNIT,
                        "storage relaunch: the applied document has no storage entry; nothing is restarted"
                    );
                    return (
                        self.not_sent("the applied document has no storage entry".into()),
                        Miss::NotSent,
                    );
                }
                Ok(i) => installed = Some(i),
                Err(why) => {
                    *lock(&self.relaunch.installed) = None;
                    lock(&self.relaunch.retry).refusal = nv_stx_errors::dep::DEP_INSTALL_INCOMPLETE
                        .name()
                        .map(str::to_owned);
                    return (self.not_sent(why), Miss::NotSent);
                }
            }
        }
        *lock(&self.relaunch.installed) = installed;
        // S4.13 slice 2 (R34 (2)): the admitted-native document for the configuration this launch reads; an unresolved
        // selection removes it and is logged there, and storage then reports its accelerators unavailable (503)
        if let Some(n) = &self.native {
            let _ = n.at_launch();
        }
        let token = match InstanceToken::generate() {
            Ok(t) => t,
            Err(e) => {
                return (
                    self.not_sent(format!("no instance token: {e}")),
                    Miss::NotSent,
                );
            }
        };
        let Ok(unit) = STORAGE_UNIT.parse() else {
            return (
                self.not_sent("the compiled unit name does not parse".into()),
                Miss::NotSent,
            );
        };
        let op = UnitOp::Restart;
        let action = HelperAction::UnitControl {
            unit,
            op,
            expected_release: artifact,
            instance_token: Some(LaunchToken::from_token(&token)),
        };
        let req = match self.request(seq, action) {
            Ok(r) => r,
            Err(why) => return (self.not_sent(why), Miss::NotSent),
        };
        // the agent's copy, before the request is queued (module doc, "Adopted at the agent's start")
        if let Err(why) = self.copies.write(launch_copy::STORAGE, &token, artifact) {
            tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                "storage launch: the launch token's copy was not written; the next agent start restarts storage");
            self.copies.remove(launch_copy::STORAGE);
        }
        // immediately before the restart is submitted (q134, XO MAJOR (a)): until the helper says this launch ran, no
        // storage process is used
        self.scc.release();
        match self.helper.submit(&req) {
            Answered::Executed => {
                // only the launch the helper ran is held, so only its process is used (SEAM-19 §3.7)
                self.scc.hold(token);
                tracing::info!(unit = STORAGE_UNIT, op = op.as_str(), f.journal_seq = seq, release = %artifact,
                    "storage launch: launched; its instance token is held");
                (Launched::Held, Miss::Held)
            }
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::STORAGE);
                tracing::warn!(unit = STORAGE_UNIT, op = op.as_str(), f.journal_seq = seq, code = ?code, detail = %detail,
                    "storage launch: the helper refused the launch; no instance token is held");
                lock(&self.relaunch.retry).refusal = code;
                (
                    Launched::NotHeld(format!("refused: {detail}")),
                    Miss::Refused,
                )
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::STORAGE);
                tracing::error!(unit = STORAGE_UNIT, op = op.as_str(), f.journal_seq = seq, reason = %why,
                    "storage launch: no helper result; the launch's outcome is unknown and no instance token is held");
                (Launched::NotHeld(why), Miss::NoResult)
            }
        }
    }

    /// Adopts the running storage at the agent's start when it proves it is the launch of the agent's copy for the
    /// standing release `artifact` (module doc, "Adopted at the agent's start"); `false` means launch it.
    fn adopt(&self, artifact: ArtifactDigest) -> bool {
        let (token, release) = match self.copies.read(launch_copy::STORAGE) {
            Ok(Some(copy)) => copy,
            Ok(None) => {
                tracing::info!(
                    unit = STORAGE_UNIT,
                    "storage launch: no copy of an earlier launch's token; storage is launched"
                );
                return false;
            }
            Err(why) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage launch: the earlier launch's token copy is not the agent's; storage is restarted with a fresh token");
                return false;
            }
        };
        if release != artifact {
            tracing::info!(unit = STORAGE_UNIT, release = %artifact, f.copy_release = %release,
                "storage launch: the earlier launch ran another release; the admitted release is launched");
            return false;
        }
        if self.units.active(STORAGE_UNIT) != Some(true) {
            tracing::info!(
                unit = STORAGE_UNIT,
                "storage launch: the unit is not reported active; storage is launched"
            );
            return false;
        }
        match self.scc.proves(&token) {
            Ok(()) => {
                self.scc.hold(token);
                tracing::info!(unit = STORAGE_UNIT, release = %artifact,
                    "storage launch: the running storage proved the earlier launch's token; adopted, not restarted");
                true
            }
            Err(why) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage launch: the running storage did not prove the earlier launch's token; it is restarted with a fresh token");
                false
            }
        }
    }

    /// Activates the installed storage release `artifact` and launches it (`super::role_launch`, "Activation, journal
    /// first"), with no admission check: [`Self::admit`] is the route's entry point. Blocking: run it off the async
    /// runtime.
    pub(crate) fn activate(&self, artifact: ArtifactDigest) -> Activated {
        role_launch::activate(self, artifact)
    }

    /// Whether the storage role may be admitted now (module doc, "First admission"): systemd reports
    /// nv-stx-storage.service not active. Active, or a systemd that cannot say, is refused (the text names why).
    ///
    /// # Errors
    /// The unit is active, or its state is unknown.
    pub(crate) fn first_admission(&self) -> Result<(), String> {
        match self.units.active(STORAGE_UNIT) {
            Some(false) => Ok(()),
            Some(true) => Err(format!(
                "{STORAGE_UNIT} is active: only the storage role's first admission is served, and a running storage \
                 is never stopped or restarted by it (a live storage upgrade is out of scope)"
            )),
            None => Err(format!(
                "systemd cannot say whether {STORAGE_UNIT} is active, so storage is not admitted"
            )),
        }
    }

    /// The data-service service upgrade's activation (module doc, "First admission"): under the operation lock, the
    /// unit is checked again ([`Self::first_admission`]) and only then is `artifact` activated and launched
    /// ([`Self::activate`]). A refusal changes nothing: nothing is journalled or queued. Blocking: run it off the async
    /// runtime.
    pub(crate) fn admit(&self, artifact: ArtifactDigest) -> Activated {
        let _op = self
            .relaunch
            .op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // q192 G3: the storage card is the one whose storage account is installed, read now (the release's install
        // creates it), never latched at the agent's start; without it nothing is journalled or queued
        if !self.units.account_installed(ServiceRole::Storage) {
            let why = format!(
                "the storage account is not installed, so this is not a storage card: {STORAGE_UNIT} is not admitted"
            );
            tracing::warn!(unit = STORAGE_UNIT, release = %artifact, reason = %why,
                "storage launch: admission refused; nothing journalled or queued");
            return Activated::Refused(why);
        }
        // SEAM-19 INV-DEP-21: a running storage is never stopped or restarted by the first admission; the check runs
        // again here, under the lock the start and the ticker take, so no launch lands between it and the activation
        if let Err(why) = self.first_admission() {
            tracing::warn!(unit = STORAGE_UNIT, release = %artifact, reason = %why,
                "storage launch: admission refused; nothing journalled or queued");
            return Activated::Refused(why);
        }
        self.activate(artifact)
    }

    /// Whether a launch is owed to the relaunch ticker (a data-service upgrade whose launch holds no token fails
    /// unless it is: `package::service_upgrades`).
    pub(crate) fn launch_is_owed(&self) -> bool {
        self.relaunch.owed.load(Ordering::SeqCst)
    }

    /// The DEP code of the last launch's refused step, if any (`DEP_PRESET_UNFIT` for a preset with no storage row):
    /// the code a data-service upgrade whose launch was not sent fails with.
    pub(crate) fn refusal_code(&self) -> Option<String> {
        lock(&self.relaunch.retry).refusal.clone()
    }

    /// Whether a relaunch on apply is owed to the relaunch ticker.
    #[cfg(test)]
    pub(crate) fn config_is_owed(&self) -> bool {
        self.relaunch.config_owed.load(Ordering::SeqCst)
    }

    /// One look of the relaunch ticker (module doc, "Retry"): when a launch is owed, and the storage SCC holds no
    /// token, the start's reconciliation and launch run again under the operation lock. With a token held, an owed
    /// relaunch on apply runs again ([`Self::relaunch_for_config`]'s steps); any other owed launch is dropped (a
    /// storage whose token is held is never restarted for it, and the backoff starts again). `None` when nothing was
    /// owed, a token is held, or the look was a relaunch on apply. The ticker calls it only once the backoff has passed
    /// ([`Relaunch::due`]).
    pub(crate) fn relaunch_owed(&self) -> Option<AtStart> {
        let owed = self.relaunch.owed.swap(false, Ordering::SeqCst);
        let config = self.relaunch.config_owed.swap(false, Ordering::SeqCst);
        if !owed && !config {
            return None;
        }
        let _op = self
            .relaunch
            .op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.scc.holds_launch() && config {
            tracing::info!(
                unit = STORAGE_UNIT,
                "storage relaunch: an earlier relaunch on apply stopped before its restart; it runs again"
            );
            let done = self.relaunch_for_config_locked();
            tracing::info!(unit = STORAGE_UNIT, outcome = ?done, "storage relaunch: the owed relaunch on apply");
            return None;
        }
        if self.scc.holds_launch() {
            self.relaunch.reset();
            tracing::info!(
                unit = STORAGE_UNIT,
                "storage launch: a token is held; the owed relaunch is dropped"
            );
            return None;
        }
        tracing::info!(
            unit = STORAGE_UNIT,
            "storage launch: an earlier launch was refused or had no helper result; the start's reconciliation and \
             launch run again"
        );
        Some(self.start_locked())
    }

    /// The agent's start of the storage role, run by `lifecycle::serve`'s role-launch thread (module doc, "First
    /// admission"): [`Self::start`], and only once it has returned is the launcher attached to the packages store, so
    /// an admission before then is refused `ERR_FAILED_PREREQUISITE` and no route launch lands inside the start's own
    /// (storage admission PR2, review L1). Then the relaunch ticker every `tick`, and the data-service upgrades an
    /// earlier process left unsettled, once the start has reconciled their activation.
    pub(crate) fn run_at_start(
        self: &Arc<Self>,
        packages: Option<&Arc<super::package::PackageHost>>,
        tick: Duration,
    ) -> AtStart {
        // the agent's start begins a new run of failures (module doc, "Retry")
        self.relaunch.reset();
        // q192 G3: a card with no storage account at the agent's start reconciles and launches nothing, as before;
        // the launcher is still attached below, so the install of a first storage release (which creates the account)
        // is admitted in this process, without an agent restart
        let at = if self.units.account_installed(ServiceRole::Storage) {
            self.start()
        } else {
            tracing::info!(
                unit = STORAGE_UNIT,
                "storage launch: the storage account is not installed; storage is not launched at this start (a \
                 storage release's install makes this a storage card, admitted then)"
            );
            AtStart::NotAdmitted("the storage account is not installed".into())
        };
        if let Some(p) = packages {
            p.set_storage_launcher(Arc::clone(self));
        }
        self.attach_relauncher();
        self.start_relaunches(tick);
        if let Some(p) = packages {
            super::package::service_upgrades::resume_activations(p, ServiceRole::Storage);
        }
        at
    }

    /// CP-001 P2 (module doc, "Relaunch on apply"): attaches the launcher to the desired-configuration store, late, as
    /// the packages store is, and weakly (the store is the launcher's own configuration source). Then (XO MAJOR (c))
    /// the values storage's current launch was given are compared with the applied document's: an apply that landed
    /// before the attach, which told no one, asks for one relaunch. `true` when it asked.
    pub(crate) fn attach_relauncher(self: &Arc<Self>) -> bool {
        let Some(d) = self.config.as_ref().and_then(|c| c.desired.as_ref()) else {
            return false;
        };
        let me: Arc<dyn super::desired_config::StorageValuesChanged> = Arc::clone(self) as _;
        d.set_storage_relauncher(Arc::downgrade(&me));
        // attached first: an apply from here on tells the relauncher itself, one before is seen below
        if !self.scc.holds_launch() {
            return false;
        }
        let Some(want) = self.desired_storage_digest() else {
            // XO (b): no storage entry relaunches nothing
            return false;
        };
        let given = self.given_digest();
        if given == Some(want) {
            return false;
        }
        let asked = self.ask_config_relaunch();
        tracing::info!(unit = STORAGE_UNIT, ask = ?asked, f.given_known = given.is_some(),
            "storage relaunch: storage's current launch was given other values than the applied document's (an apply \
             before the attach); one relaunch is asked for");
        true
    }

    /// The digest of the applied document's storage values, `None` with no store, no document or no storage entry.
    fn desired_storage_digest(&self) -> Option<[u8; 32]> {
        let applied = self.config.as_ref()?.desired.as_ref()?.current()?;
        super::desired_config::storage_values_digest(
            Some(&applied.document),
            super::desired_config::STORAGE,
        )
    }

    /// The digest of the values storage's current launch was given: its `current.json`'s generation, read back
    /// (`None` when none is installed or it cannot be read). The configuration is written immediately before the
    /// restart (module doc, "Before every launch"), so a launch that failed before it never moved the file.
    fn given_digest(&self) -> Option<[u8; 32]> {
        let c = self.config.as_ref()?;
        let generation = c.effective_generation(STORAGE_ROLE.0).ok()??;
        self.installed_digest(generation)
    }

    /// Starts the relaunch ticker: every `tick`, [`Self::relaunch_owed`] once the backoff has passed
    /// ([`Relaunch::due`]; module doc, "Retry"), on its own thread, while the launcher lives (the ticker holds it
    /// weakly).
    pub(crate) fn start_relaunches(self: &Arc<Self>, tick: Duration) {
        let weak = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("nvstx-storage-relaunch".to_owned())
            .spawn(move || {
                loop {
                    std::thread::sleep(tick);
                    let Some(l) = weak.upgrade() else {
                        return;
                    };
                    if l.relaunch.due(Instant::now()) {
                        drop(l.relaunch_owed());
                    }
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, unit = STORAGE_UNIT,
                "storage launch: the relaunch ticker did not start; an owed launch waits for the next agent start");
        }
    }

    /// A step before the restart failed (`why`): nothing was restarted. A storage whose token is held keeps it and its
    /// copy, and goes on serving (q134, XO MAJOR (a)); with none held, the copy of no running launch is removed.
    fn not_sent(&self, why: String) -> Launched {
        if self.scc.holds_launch() {
            tracing::error!(unit = STORAGE_UNIT, reason = %why,
                "storage launch: not relaunched; the running storage keeps its instance token and serves");
        } else {
            self.copies.remove(launch_copy::STORAGE);
            tracing::error!(unit = STORAGE_UNIT, reason = %why, "storage launch: not launched; no instance token is held");
        }
        Launched::NotHeld(why)
    }

    /// The DEP code a failed launch's record names: `DEP_ACTIVATION_UNCERTAIN` when the helper gave no result; else
    /// the code of the refused step (the helper's own for a drop-in, worker unit or restart, when it has the DEP
    /// shape; `DEP_PRESET_UNFIT` for a preset with no storage row; `DEP_INSTALL_INCOMPLETE` for a configuration not
    /// installed), else `DEP_HELPER_REFUSED`.
    fn failure_code(&self, miss: Miss) -> String {
        let refusal = lock(&self.relaunch.retry).refusal.take();
        let (code, fallback) = match miss {
            Miss::NoResult => (None, nv_stx_errors::dep::DEP_ACTIVATION_UNCERTAIN),
            _ => (refusal, nv_stx_errors::dep::DEP_HELPER_REFUSED),
        };
        code.filter(|c| {
            c.strip_prefix("DEP_").is_some_and(|rest| {
                !rest.is_empty()
                    && c.len() <= 64
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
        })
        .unwrap_or_else(|| fallback.name().unwrap_or("DEP_HELPER_REFUSED").to_owned())
    }

    /// The helper's `install_unit` of the storage row's preset drop-in, bound to the `active` record at `seq` (module
    /// doc, "Before every launch" (a)).
    ///
    /// # Errors
    /// No row in the admitted preset or a refusal (nothing owed), or no helper result (owed), the text naming why.
    fn install_preset(
        &self,
        seq: u64,
        dropins: &super::unit_requests::PresetDropins,
    ) -> Result<(), (String, Miss)> {
        // SEAM-19 INV-DEP-27: storage never starts outside its preset row's budget
        let action = super::unit_requests::role_preset_request(ServiceRole::Storage, dropins)
            .map_err(|why| {
                lock(&self.relaunch.retry).refusal = nv_stx_errors::dep::DEP_PRESET_UNFIT
                    .name()
                    .map(str::to_owned);
                (why, Miss::NotSent)
            })?;
        let req = self
            .request(seq, action)
            .map_err(|why| (why, Miss::NotSent))?;
        match self.helper.submit(&req) {
            Answered::Executed => Ok(()),
            Answered::Refused(code, detail) => {
                tracing::warn!(unit = STORAGE_UNIT, f.journal_seq = seq, code = ?code, detail = %detail,
                    "storage launch: the helper refused the preset drop-in; storage is not launched");
                lock(&self.relaunch.retry).refusal = code;
                Err((format!("preset drop-in refused: {detail}"), Miss::NotSent))
            }
            Answered::NoResult(why) => {
                tracing::error!(unit = STORAGE_UNIT, f.journal_seq = seq, reason = %why,
                    "storage launch: no helper result for the preset drop-in; storage is not launched");
                Err((format!("preset drop-in: {why}"), Miss::NoResult))
            }
        }
    }

    /// A `UnitControl` `start` of the worker plumbing unit `unit` for the release `artifact`, bound to the `active`
    /// record at `seq` (module doc, "Before every launch" (b)): no token; an active unit is systemd's no-op.
    ///
    /// # Errors
    /// An unparseable name or a refusal (nothing owed), or no helper result (owed), the text naming why.
    fn start_worker_unit(
        &self,
        seq: u64,
        artifact: ArtifactDigest,
        unit: &str,
    ) -> Result<(), (String, Miss)> {
        let name = unit.parse().map_err(|_| {
            (
                format!("the compiled worker unit name {unit} does not parse"),
                Miss::NotSent,
            )
        })?;
        let action = HelperAction::UnitControl {
            unit: name,
            op: UnitOp::Start,
            expected_release: artifact,
            instance_token: None,
        };
        let req = self
            .request(seq, action)
            .map_err(|why| (why, Miss::NotSent))?;
        match self.helper.submit(&req) {
            Answered::Executed => Ok(()),
            Answered::Refused(code, detail) => {
                tracing::warn!(unit = STORAGE_UNIT, f.worker_unit = unit, f.journal_seq = seq, code = ?code,
                    detail = %detail, "storage launch: the helper refused a worker unit start; storage is not launched");
                lock(&self.relaunch.retry).refusal = code;
                Err((format!("{unit} start refused: {detail}"), Miss::NotSent))
            }
            Answered::NoResult(why) => {
                tracing::error!(unit = STORAGE_UNIT, f.worker_unit = unit, f.journal_seq = seq, reason = %why,
                    "storage launch: no helper result for a worker unit start; storage is not launched");
                Err((format!("{unit} start: {why}"), Miss::NoResult))
            }
        }
    }

    /// Relaunch on apply, the ask (module doc, "Relaunch on apply"): never blocks on the helper or the operation lock.
    /// With no relaunch running, one is started on its own thread; with one running, one more is queued (however many
    /// ask meanwhile, one).
    pub(crate) fn ask_config_relaunch(self: &Arc<Self>) -> ConfigAsk {
        // a later apply begins a new run of failures: an owed launch is looked at again on the ticker's next tick
        self.relaunch.reset();
        {
            let mut q = lock(&self.relaunch.applied);
            if q.running {
                q.again = true;
                tracing::info!(
                    unit = STORAGE_UNIT,
                    "storage relaunch: a relaunch runs; one more follows it with the latest configuration"
                );
                return ConfigAsk::Queued;
            }
            q.running = true;
        }
        let me = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("nvstx-storage-config-relaunch".to_owned())
            .spawn(move || me.config_relaunches());
        match spawned {
            Ok(_) => ConfigAsk::Started,
            Err(e) => {
                lock(&self.relaunch.applied).running = false;
                tracing::warn!(unit = STORAGE_UNIT, error = %e,
                    "storage relaunch: the relaunch thread did not start; storage gets the configuration at its next launch");
                ConfigAsk::NotStarted
            }
        }
    }

    /// The relaunch thread: one relaunch, then one more for each round in which an apply asked meanwhile.
    fn config_relaunches(&self) {
        loop {
            let done = self.relaunch_for_config();
            tracing::debug!(unit = STORAGE_UNIT, outcome = ?done, "storage relaunch: done");
            let mut q = lock(&self.relaunch.applied);
            if q.again {
                q.again = false;
                continue;
            }
            q.running = false;
            return;
        }
    }

    /// Whether a relaunch on apply runs or waits (the tests' wait).
    #[cfg(test)]
    pub(crate) fn config_relaunch_busy(&self) -> bool {
        let q = lock(&self.relaunch.applied);
        q.running || q.again
    }

    /// One relaunch on apply (module doc, "Relaunch on apply"), under the operation lock: only when this agent runs
    /// storage, the standing `active` record's release is relaunched through [`Self::launch_retrying`], and an executed
    /// relaunch journals its `dep.storage.relaunched` record. Blocking: never on the async runtime.
    pub(crate) fn relaunch_for_config(&self) -> ConfigRelaunched {
        let _op = lock(&self.relaunch.op);
        self.relaunch_for_config_locked()
    }

    /// [`Self::relaunch_for_config`], under the caller's hold of the operation lock. A step before the restart that
    /// fails while storage keeps its token owes the relaunch to the ticker (module doc, "Retry").
    fn relaunch_for_config_locked(&self) -> ConfigRelaunched {
        // q134: a storage this agent does not run (no launch it owns or adopted) is never started by an apply
        if !self.scc.holds_launch() {
            tracing::info!(
                unit = STORAGE_UNIT,
                "storage relaunch: this agent runs no storage; nothing is started (its next launch reads the configuration)"
            );
            return ConfigRelaunched::NotRunning;
        }
        // XO (b): an applied document with no storage entry relaunches nothing and journals nothing; storage keeps the
        // current.json it runs on, by design (the launch path checks it again when it installs)
        if self.desired_storage_digest().is_none() {
            tracing::info!(
                unit = STORAGE_UNIT,
                "storage relaunch: the applied document has no storage entry; nothing is relaunched and current.json \
                 is left as it is"
            );
            return ConfigRelaunched::NoEntry;
        }
        let standing = {
            let j = lock(&*self.journal);
            role_launch::fold(&*j, ServiceRole::Storage)
        };
        let (seq, artifact) = match standing {
            Ok(Some(f)) if f.last.record.state != ActivationState::Activating => {
                match f.last_active {
                    Some(a) => (a.seq, a.record.artifact),
                    None => return self.no_standing("no active storage record".into()),
                }
            }
            Ok(Some(_)) => return self.no_standing("a storage activation is in flight".into()),
            Ok(None) => return self.no_standing("no storage record".into()),
            Err(why) => return self.no_standing(why),
        };
        let from = self.effective_generation();
        tracing::info!(unit = STORAGE_UNIT, f.journal_seq = seq, release = %artifact, f.from_generation = from,
            "storage relaunch: the applied configuration changed storage's values; storage is relaunched");
        match self.launch_retrying_for(seq, artifact, Purpose::Config) {
            Launched::Held => {
                let installed = lock(&self.relaunch.installed).take();
                let (to, digest) = match installed {
                    Some(super::desired_config::Installed::Generation(g)) => {
                        (g, self.installed_digest(g))
                    }
                    // no entry: storage keeps the file it had, and the record names no digest
                    _ => (from, None),
                };
                let audited = self.journal_relaunched(from, to, digest);
                tracing::info!(
                    unit = STORAGE_UNIT,
                    f.from_generation = from,
                    f.to_generation = to,
                    audited,
                    "storage relaunch: relaunched on the new effective configuration"
                );
                ConfigRelaunched::Relaunched { from, to, audited }
            }
            Launched::NotHeld(_) if self.desired_storage_digest().is_none() => {
                ConfigRelaunched::NoEntry
            }
            // a step before the restart failed: the running storage serves on under its token, the relaunch is owed
            Launched::NotHeld(why) if self.scc.holds_launch() => ConfigRelaunched::Kept(why),
            Launched::NotHeld(why) => ConfigRelaunched::NotHeld(why),
            Launched::Adopted => ConfigRelaunched::NotHeld("adopted, not relaunched".into()),
        }
    }

    fn no_standing(&self, why: String) -> ConfigRelaunched {
        tracing::warn!(unit = STORAGE_UNIT, reason = %why,
            "storage relaunch: no standing active storage record; nothing is relaunched");
        ConfigRelaunched::NoStanding(why)
    }

    /// The effective generation storage's `current.json` names now (0: none, or no configuration).
    fn effective_generation(&self) -> u64 {
        let Some(c) = &self.config else { return 0 };
        match c.effective_generation(STORAGE_ROLE.0) {
            Ok(g) => g.unwrap_or(0),
            Err(why) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage relaunch: the effective generation cannot be read; the record names 0");
                0
            }
        }
    }

    /// The installed values' digest of `generation`, read back from the file (`None`, logged, when it cannot be).
    fn installed_digest(&self, generation: u64) -> Option<[u8; 32]> {
        let c = self.config.as_ref()?;
        match c.installed_values_digest(STORAGE_ROLE.0, generation) {
            Ok(d) => Some(d),
            Err(why) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage relaunch: the installed values cannot be read back; the record names no digest");
                None
            }
        }
    }

    /// Journals the relaunch's `dep.storage.relaunched` record (reason 1, succeeded) as its own batch; `false`, logged,
    /// when it cannot be.
    fn journal_relaunched(&self, from: u64, to: u64, digest: Option<[u8; 32]>) -> bool {
        self.journal_record(&RelaunchFacts {
            reason: REASON_CONFIG_APPLIED,
            from,
            to,
            digest,
            failed: None,
        })
    }

    /// Journals the one failure record of a run of failed launches (module doc, "Retry"): reason 2, outcome failed with
    /// `code`, the effective generation `current.json` names as both generations, no digest.
    fn journal_failed(&self, code: &str) -> bool {
        let generation = self.effective_generation();
        self.journal_record(&RelaunchFacts {
            reason: REASON_LAUNCH_FAILING,
            from: generation,
            to: generation,
            digest: None,
            failed: Some(code.to_owned()),
        })
    }

    fn journal_record(&self, facts: &RelaunchFacts) -> bool {
        let at = self
            .config
            .as_ref()
            .and_then(|c| c.desired.as_ref())
            .and_then(|d| super::claim_audit::unix_ns(d.wall_now_ms()));
        let Some(at) = at else {
            tracing::error!(
                unit = STORAGE_UNIT,
                "storage relaunch: no wall clock; no dep.storage.relaunched record"
            );
            return false;
        };
        let record = match relaunched_audit_record(*self.node.as_bytes(), at, facts) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(unit = STORAGE_UNIT, error = %e, "storage relaunch: no dep.storage.relaunched record");
                return false;
            }
        };
        match lock(&*self.journal).append_batch(&[record]) {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(unit = STORAGE_UNIT, error = ?e,
                    "storage relaunch: the dep.storage.relaunched record was not journalled");
                false
            }
        }
    }

    /// A helper request of this node under the current epoch, bound to `seq`.
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        role_launch::request(self.node, &self.epoch, seq, action)
    }
}

impl RoleLauncher for StorageLauncher {
    fn spec(&self) -> &'static RoleSpec {
        &STORAGE
    }
    fn journal(&self) -> &Mutex<dyn Journal> {
        &self.journal
    }
    fn helper(&self) -> &dyn HelperPort {
        &*self.helper
    }
    fn forget(&self) {
        self.scc.release();
        self.copies.remove(launch_copy::STORAGE);
    }
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        StorageLauncher::request(self, seq, action)
    }
    fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        // an activation's launch (or the refused activation's relaunch) is retried and owed as the start's is
        StorageLauncher::launch_retrying(self, seq, artifact)
    }
}

impl super::desired_config::StorageValuesChanged for StorageLauncher {
    fn storage_values_changed(self: Arc<Self>, desired_generation: u64) {
        let asked = self.ask_config_relaunch();
        tracing::info!(unit = STORAGE_UNIT, f.desired_generation = desired_generation, ask = ?asked,
            "storage relaunch: asked by an applied configuration");
    }
}

/// The mutex's guard, a poisoned one's too (the state it guards stays consistent: every holder writes whole values).
fn lock<T: ?Sized>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `action` of `dep.storage.relaunched` (`DEP_STORAGE_RELAUNCHED`, 0x000A000F): MGT audit_code 163,
/// `agent.storage.relaunch`, from the XO number register, 23 November 2026 (not a route-registry row).
pub(crate) const ACTION_STORAGE_RELAUNCH: u32 = 163;
/// The relaunch's operation name (`details.common.operation_name`).
const RELAUNCH_OPERATION: &str = "agent.storage.relaunch";
/// `details.reason` 1: an applied desired configuration changed storage's values.
pub(crate) const REASON_CONFIG_APPLIED: u32 = 1;
/// `details.reason` 2: storage's launch failed [`RELAUNCH_FAILURES_AUDITED`] times in a row (outcome failed with the
/// DEP code; module doc, "Retry").
pub(crate) const REASON_LAUNCH_FAILING: u32 = 2;
/// The target's `resource_kind`.
pub(crate) const RELAUNCH_RESOURCE_KIND: &str = "storage_launch";

/// What one `dep.storage.relaunched` record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelaunchFacts {
    /// [`REASON_CONFIG_APPLIED`] or [`REASON_LAUNCH_FAILING`].
    pub(crate) reason: u32,
    /// The effective generation before (reason 2: the one `current.json` names).
    pub(crate) from: u64,
    /// The effective generation the relaunch installed (reason 2: `from`).
    pub(crate) to: u64,
    /// The installed values' digest (none: not read back, or reason 2).
    pub(crate) digest: Option<[u8; 32]>,
    /// `Some(code)`: outcome failed with this DEP code; `None`: succeeded.
    pub(crate) failed: Option<String>,
}

/// The `dep.storage.relaunched` event of the agent's relaunch of storage on `node` at `occurred_unix_ns` (`facts`: the
/// reason, the effective generations, the installed values' digest, the outcome); unencoded. Actor the system (the
/// agent), no request; digests only (module doc, "Relaunch on apply").
pub(crate) fn relaunched_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    facts: &RelaunchFacts,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::DEP_STORAGE_RELAUNCHED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: "agent".into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RELAUNCH_RESOURCE_KIND.into(),
            resource_id: vec![],
        }),
        action: ACTION_STORAGE_RELAUNCH,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(match &facts.failed {
                // module doc, "Retry": the launch keeps failing, with this DEP code
                Some(code) => Outcome::Failed(proto::Failed {
                    error_code: code.clone(),
                }),
                None => Outcome::Succeeded(proto::Succeeded {}),
            }),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        // the mode stamp of the apply that caused it (`mgt.config.applied`'s)
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::DepStorageRelaunched(proto::DepStorageRelaunched {
                common: Some(proto::MgtCommon {
                    // the agent's own relaunch runs on the card, for no request: the local origin
                    origin: proto::MgtOrigin::LocalSocket as i32,
                    operation_name: RELAUNCH_OPERATION.into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                reason: facts.reason,
                from_generation: facts.from,
                to_generation: facts.to,
                // SEAM-17 INV-MGT-13: the values' digest only, never a value
                values_sha256: facts.digest.map(|d| d.to_vec()).unwrap_or_default(),
            })),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the exact SEAM-18 bytes) of [`relaunched_event`], under a fresh event
/// ID.
///
/// # Errors
/// [`super::core_audit::CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn relaunched_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    facts: &RelaunchFacts,
) -> Result<(u16, u16, Vec<u8>), super::core_audit::CoreAuditError> {
    use super::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut super::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    let ev = relaunched_event(*id.as_bytes(), node, occurred_unix_ns, facts);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

#[cfg(test)]
mod tests;
