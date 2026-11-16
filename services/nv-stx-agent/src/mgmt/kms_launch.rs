//! The agent launches nv-stx-kms on a KMS card and holds each launch's instance token (KMS launch token, slice (b);
//! SEAM-19 §3.6, §3.7, CT-DEP-54; SEAM-17 §3.21.1), so the relay's SCC session (`super::kms_relay`) manages only the
//! role process this agent launched.
//!
//! - **Where.** Only on a KMS card: the KMS unit's account is installed, the signal the relay itself is attached on
//!   (`lifecycle::serve`). Interim, as in the helper's `role_eligible`: slice (b2)'s `0x8080` designation replaces it.
//! - **Token per launch.** Every start or restart draws a fresh [`InstanceToken`] from the OS CSPRNG and sends its
//!   unit-environment form in the helper's `UnitControl` for `nv-stx-kms.service`. The op is `start` only when systemd
//!   reports the unit not at work, and `restart` when it is at work or systemd cannot say, so a process launched with
//!   an older token never stays up beside the new token (slice (a)'s review MED). The previous launch's token is
//!   released before the request is queued, and the new one is held (`SupervisorScc::hold`) only after the helper's
//!   result says `executed`; a refusal or no result holds none, and the relay answers 503 without a dial.
//! - **Adopted at the agent's start, never restarted** (SEAM-19 §3.11 step 8; ruling R14). Each launch writes the
//!   agent's own copy of its token and release (`super::launch_copy`) before its request is queued, and removes it
//!   after a launch that did not run or whose outcome is unknown, and before the activation's stop. A token is read
//!   back only from that copy, and only at the agent's start: when the reconciliation changed nothing, the copy is the
//!   agent's and names the standing release, systemd reports the unit active, and the running role's `HelloAck`
//!   returns the copy's token (`SupervisorScc::proves`), the role is adopted: its token is held and nothing is queued.
//!   Anything else (no copy, an untrusted copy, another release, a unit not active, no answer or another token) is a
//!   launch with a fresh token as above.
//! - **Bound to the activation.** A launch's `journal_seq` is the seq of the role's current `active` `RoleActivation`
//!   record (`0x0084`, `nv_stx_config::role_activation`; the co-owners' Q-a), and its `expected_release` that record's
//!   artifact. The helper reads the record and `roles/kms/{active,generation}` itself and refuses any mismatch.
//! - **Reconciliation at start** ([`KmsLauncher::start`]): the `0x0084` records are folded, `roles/kms/active` and
//!   `roles/kms/generation` read (`crate::release::role_state`), and `role_activation::reconcile` applied (ruling 2,
//!   C2): `active` or `failed` is journalled as it says, then the standing `active` record's release is launched. On
//!   `FailClosed` nothing is launched and the state is logged at error; no record of the role means nothing was ever
//!   activated here, and nothing is launched.
//! - **Activation, journal first** ([`KmsLauncher::activate`]). nv-stx-kms is **stopped first** (the helper's role
//!   `Stop`, which needs only the compiled row and removes the token file and drop-in): with the unit stopped, systemd's
//!   `Restart=on-failure` cannot bring up the newly linked release with the old launch's token, and the agent holds no
//!   token while the link changes ((b0)'s review MED; a refused stop activates nothing). Then one batch journals
//!   `activating{kms, artifact, g}` (`fdatasync`ed) before `ActivateGeneration { target: Role(Kms) }` is queued bound
//!   to that record's seq; the result journals `active{g}` (then the new release is launched, bound to that record) or
//!   `failed{g}` (then the release still active is launched again). No result leaves `activating` standing for the next
//!   start's reconciliation and launches nothing.
//! - **No source of a release to activate exists on main yet.** The service-upgrade route refuses `kms-service`
//!   (`ERR_UNSUPPORTED`), so no agent path installs a kms release or names one to activate; an uploaded or installed
//!   release is never activated on its own (SEAM-17 INV-MGT-15; ruling 3: install is inert). The launch source is
//!   therefore the journal's current `active` record, and [`KmsLauncher::activate`] has no production caller until the
//!   route or designation that names the release lands.
//!
//! The token is never logged and never journalled: it reaches only the helper's queue file (root and the agent only,
//! SEAM-19 §3.6) and the relay's memory. Logging is `tracing::` only.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{
    self, ActivationTarget, HelperAction, HelperRequest, LaunchToken, MAX_GENERATION, Outcome,
    UnitOp,
};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_config::role_activation::{
    self, ActivationState, Frame, PAYLOAD_VERSION, RECORD_TYPE, Reconcile, RoleActivation, Seen,
};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId};
use nv_stx_types::topology::ServiceRole;

use super::kms_relay::SupervisorScc;
use super::launch_copy::{self, LaunchCopies};
use super::listener::OsEntropy;
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// The KMS role's unit (the helper's compiled `ROLE_UNITS` row).
pub(crate) const KMS_UNIT: &str = "nv-stx-kms.service";
/// The role's directory name under `roles/` (the SEAM-18 `svc` spelling).
const KMS_ROLE: &str = "kms";
/// How long one helper result is waited for (a start or an activation is seconds; the helper's own start limit is
/// 300 s).
const RESULT_WAIT: Duration = Duration::from_secs(60);

/// The helper queue, as the launcher uses it: one request in, its result out.
pub(crate) trait HelperPort: Send + Sync {
    /// Queues `req` and waits for its result.
    fn submit(&self, req: &HelperRequest) -> Answered;
}

/// The helper's queue and results directories (`<runtime>/helper/{queue,results}`), through
/// `nv_stx_config::helper::submit`, which holds the queue's lock from the write until the result is read, so this
/// request never sits beside another locked producer's.
pub(crate) struct QueuePort {
    queue: PathBuf,
    results: PathBuf,
    wait: Duration,
}

impl QueuePort {
    /// The queue and results below `runtime_dir` (`/run/nv-stx` on a card).
    pub(crate) fn below(runtime_dir: &std::path::Path) -> Self {
        Self {
            queue: runtime_dir.join("helper/queue"),
            results: runtime_dir.join("helper/results"),
            wait: RESULT_WAIT,
        }
    }
}

impl HelperPort for QueuePort {
    fn submit(&self, req: &HelperRequest) -> Answered {
        match helper::submit(&self.queue, &self.results, req, self.wait) {
            Ok(Some((Outcome::Executed, _, _))) => Answered::Executed,
            Ok(Some((Outcome::Refused, code, detail))) => Answered::Refused(code, detail),
            Ok(None) => Answered::NoResult("no result within the wait".into()),
            Err(e) => Answered::NoResult(format!("the request failed: {}", e.kind())),
        }
    }
}

/// What `roles/kms/` holds now: the release `active` names (`None` when absent) and the generation (0 when absent).
pub(crate) trait RoleDisk: Send + Sync {
    /// Reads `roles/kms/active` and `roles/kms/generation`.
    ///
    /// # Errors
    /// Anything but the helper's own form or absence (the text names why).
    fn observe(&self) -> Result<(Option<ArtifactDigest>, u64), String>;
}

/// `roles/kms/` of the card's state directory, through `crate::release::role_state` (root-owned, no symlink).
pub(crate) struct CardRoles {
    root: PathBuf,
    state: &'static [&'static str],
    owner: u32,
}

impl CardRoles {
    /// `/var/lib/nv-stx/roles/kms`, every component owned by root.
    pub(crate) fn production() -> Self {
        Self {
            root: PathBuf::from("/"),
            state: &crate::release::CARD_STATE,
            owner: 0,
        }
    }
}

impl RoleDisk for CardRoles {
    fn observe(&self) -> Result<(Option<ArtifactDigest>, u64), String> {
        let root = rustix::fs::open(
            self.root.as_path(),
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| format!("{}: {e}", self.root.display()))?;
        crate::release::role_state(
            &crate::release::ReleaseRoot {
                root: &root,
                root_path: &self.root,
                state: self.state,
                owner_uid: self.owner,
            },
            KMS_ROLE,
        )
    }
}

/// Whether a unit is at work.
pub(crate) trait UnitState: Send + Sync {
    /// `Some(true)` when systemd reports the unit at work (any `ActiveState` but `inactive` or `failed`),
    /// `Some(false)` when not, `None` when systemd cannot say.
    fn active(&self, unit: &str) -> Option<bool>;
}

/// systemd, through the footprint's `systemctl show` source (fixed argv, cleared environment, no shell).
pub(crate) struct Systemd;

impl UnitState for Systemd {
    fn active(&self, unit: &str) -> Option<bool> {
        use crate::footprint::FootprintSources as _;
        let out = crate::footprint::HostSources
            .systemctl_show(unit, &["ActiveState"])
            .ok()?;
        let state = out
            .lines()
            .find_map(|l| l.strip_prefix("ActiveState="))
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        Some(!matches!(state, "inactive" | "failed"))
    }
}

/// What one launch came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Launched {
    /// The helper ran the launch; its token is held.
    Held,
    /// At the agent's start, the running role proved it is the agent's earlier launch (its `HelloAck` returned the
    /// token of the agent's copy): that token is held and nothing was queued (SEAM-19 §3.11 step 8).
    Adopted,
    /// No launch ran, or its outcome is unknown: no token is held (the text names why).
    NotHeld(String),
}

/// What the agent's start did with the KMS role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AtStart {
    /// No `RoleActivation` record of kms: nothing was ever activated here, so nothing is launched.
    NeverActivated,
    /// The reconciliation's row, and the launch of the standing `active` record's release, if one stands.
    Reconciled(Reconcile, Option<Launched>),
    /// The journal, its records or `roles/kms/` cannot be read, or a record cannot be journalled: nothing is launched
    /// (fail closed; the text names why).
    Unavailable(String),
}

/// What one activation came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Activated {
    /// Refused before any journal write (the stop did not run, an activation is in flight, no epoch, ...).
    Refused(String),
    /// `active{g}` journalled, then the new release's launch.
    Active(Launched),
    /// `failed{g}` journalled (the helper's refusal), then the launch of the release still active, if any.
    Failed(String, Option<Launched>),
    /// The outcome is unknown: `activating` stands for the next start's reconciliation; nothing launched.
    Unknown(String),
}

/// The development epoch the helper requests carry, read when each request is built (`None`: the mode state did not
/// load, and nothing is queued).
pub(crate) type EpochSource = Arc<dyn Fn() -> Option<DevelopmentEpoch> + Send + Sync>;

/// The KMS card's launcher (module doc).
pub(crate) struct KmsLauncher {
    pub(crate) scc: Arc<SupervisorScc>,
    pub(crate) journal: Arc<Mutex<dyn Journal>>,
    pub(crate) helper: Arc<dyn HelperPort>,
    pub(crate) disk: Arc<dyn RoleDisk>,
    pub(crate) units: Arc<dyn UnitState>,
    /// The agent's copies of its launches' tokens (module doc, "Adopted at the agent's start").
    pub(crate) copies: Arc<LaunchCopies>,
    pub(crate) node: NodeId,
    pub(crate) epoch: EpochSource,
    /// S1.6 part 3: where the role's effective configuration is written before each launch
    /// (`super::desired_config::RoleConfig::install`); `None` writes nothing (the launch as before S1.6 part 3).
    pub(crate) config: Option<super::desired_config::RoleConfig>,
}

/// The kms role's fold: its last record and its standing `active` record.
struct KmsFold {
    last: Seen,
    last_active: Option<Seen>,
}

impl KmsLauncher {
    /// The agent's start (module doc, "Reconciliation at start"). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        let decided = {
            let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            self.reconcile_locked(&mut *j)
        };
        match decided {
            Ok(Decided::Never) => {
                tracing::info!(
                    unit = KMS_UNIT,
                    "kms launch: no kms release was ever activated on this node; nothing launched"
                );
                AtStart::NeverActivated
            }
            Ok(Decided::Row(row, standing)) => {
                let launched = standing.map(|(seq, artifact)| {
                    // only when the reconciliation changed nothing can the running role be the copy's launch
                    if row == Reconcile::Nothing && self.adopt(artifact) {
                        Launched::Adopted
                    } else {
                        self.launch(seq, artifact)
                    }
                });
                AtStart::Reconciled(row, launched)
            }
            Err(why) => {
                tracing::error!(unit = KMS_UNIT, reason = %why, "kms launch: the activation state cannot be read; nothing launched");
                AtStart::Unavailable(why)
            }
        }
    }

    /// The fold, the disk, the reconcile row and its journal write, under one hold of the journal.
    fn reconcile_locked(&self, j: &mut dyn Journal) -> Result<Decided, String> {
        let Some(f) = fold(j)? else {
            return Ok(Decided::Never);
        };
        // the last active record before the last record (reconcile's previous_active)
        let previous = f.last_active.as_ref().filter(|a| a.seq != f.last.seq);
        let (observed, generation) = self.disk.observe()?;
        let row = role_activation::reconcile(
            &f.last.record,
            previous.map(|p| &p.record),
            observed.as_ref(),
            generation,
        );
        let standing = |s: &Seen| Some((s.seq, s.record.artifact));
        let launch = match row {
            Reconcile::JournalActive => {
                let seq = append(j, &with_state(&f.last.record, ActivationState::Active))?;
                tracing::info!(f.journal_seq = seq, f.generation = f.last.record.generation.get(), release = %f.last.record.artifact,
                    "kms launch: the interrupted activation completed on disk; active journalled");
                Some((seq, f.last.record.artifact))
            }
            Reconcile::JournalFailed => {
                let seq = append(j, &with_state(&f.last.record, ActivationState::Failed))?;
                tracing::warn!(f.journal_seq = seq, f.generation = f.last.record.generation.get(), release = %f.last.record.artifact,
                    "kms launch: the interrupted activation changed nothing on disk; failed journalled");
                previous.and_then(standing)
            }
            Reconcile::Nothing if f.last.record.state == ActivationState::Active => {
                standing(&f.last)
            }
            Reconcile::Nothing => previous.and_then(standing),
            Reconcile::FailClosed => {
                tracing::error!(
                    unit = KMS_UNIT,
                    f.last_seq = f.last.seq,
                    f.last_state = f.last.record.state.name(),
                    f.last_generation = f.last.record.generation.get(),
                    f.last_release = %f.last.record.artifact,
                    f.previous_seq = ?previous.map(|p| p.seq),
                    f.observed_release = %observed.map_or_else(|| "absent".to_owned(), |d| d.to_string()),
                    f.observed_generation = generation,
                    "kms launch: roles/kms is neither the activation's result nor the state before it; nothing is \
                     launched until a new activation completes"
                );
                None
            }
        };
        Ok(Decided::Row(row, launch))
    }

    /// Launches the release `artifact`, bound to the `active` record at `seq` (module doc, "Token per launch").
    pub(crate) fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        // until the helper says this launch ran, no role is managed
        self.scc.release();
        // S1.6 part 3 (SEAM-19 §3.10): the role's configuration for this release is in place before the launch; a
        // role never starts on a configuration it was not given, so a failed write launches nothing
        if let Some(c) = &self.config
            && let Err(why) = c.install(KMS_ROLE, &artifact)
        {
            return self.not_held(why);
        }
        let token = match InstanceToken::generate() {
            Ok(t) => t,
            Err(e) => return self.not_held(format!("no instance token: {e}")),
        };
        let op = match self.units.active(KMS_UNIT) {
            Some(false) => UnitOp::Start,
            // a running unit, or one systemd cannot report, is restarted: no process keeps an older token
            Some(true) | None => UnitOp::Restart,
        };
        let Ok(unit) = KMS_UNIT.parse() else {
            return self.not_held("the compiled unit name does not parse".into());
        };
        let action = HelperAction::UnitControl {
            unit,
            op,
            expected_release: artifact,
            instance_token: Some(LaunchToken::from_token(&token)),
        };
        let req = match self.request(seq, action) {
            Ok(r) => r,
            Err(why) => return self.not_held(why),
        };
        // the agent's copy, before the request is queued (module doc, "Adopted at the agent's start")
        if let Err(why) = self.copies.write(launch_copy::KMS, &token, artifact) {
            tracing::warn!(unit = KMS_UNIT, reason = %why,
                "kms launch: the launch token's copy was not written; the next agent start launches kms again");
            self.copies.remove(launch_copy::KMS);
        }
        match self.helper.submit(&req) {
            Answered::Executed => {
                // only the launch the helper ran is held, so only its process is managed (SEAM-19 §3.7)
                self.scc.hold(token);
                tracing::info!(unit = KMS_UNIT, op = op.as_str(), f.journal_seq = seq, release = %artifact,
                    "kms launch: launched; its instance token is held");
                Launched::Held
            }
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::KMS);
                tracing::warn!(unit = KMS_UNIT, op = op.as_str(), f.journal_seq = seq, code = ?code, detail = %detail,
                    "kms launch: the helper refused the launch; no instance token is held");
                Launched::NotHeld(format!("refused: {detail}"))
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::KMS);
                tracing::error!(unit = KMS_UNIT, op = op.as_str(), f.journal_seq = seq, reason = %why,
                    "kms launch: no helper result; the launch's outcome is unknown and no instance token is held");
                Launched::NotHeld(why)
            }
        }
    }

    fn not_held(&self, why: String) -> Launched {
        self.copies.remove(launch_copy::KMS);
        tracing::error!(unit = KMS_UNIT, reason = %why, "kms launch: not launched; no instance token is held");
        Launched::NotHeld(why)
    }

    /// Adopts the running role at the agent's start when it proves it is the launch of the agent's copy for the
    /// standing release `artifact` (module doc, "Adopted at the agent's start"); `false` means launch it.
    fn adopt(&self, artifact: ArtifactDigest) -> bool {
        let (token, release) = match self.copies.read(launch_copy::KMS) {
            Ok(Some(copy)) => copy,
            Ok(None) => {
                tracing::info!(
                    unit = KMS_UNIT,
                    "kms launch: no copy of an earlier launch's token; kms is launched"
                );
                return false;
            }
            Err(why) => {
                tracing::warn!(unit = KMS_UNIT, reason = %why,
                    "kms launch: the earlier launch's token copy is not the agent's; kms is launched with a fresh token");
                return false;
            }
        };
        if release != artifact {
            tracing::info!(unit = KMS_UNIT, release = %artifact, f.copy_release = %release,
                "kms launch: the earlier launch ran another release; the standing release is launched");
            return false;
        }
        if self.units.active(KMS_UNIT) != Some(true) {
            tracing::info!(
                unit = KMS_UNIT,
                "kms launch: the unit is not reported active; kms is launched"
            );
            return false;
        }
        match self.scc.proves(&token) {
            Ok(()) => {
                self.scc.hold(token);
                tracing::info!(unit = KMS_UNIT, release = %artifact,
                    "kms launch: the running kms proved the earlier launch's token; adopted, not restarted");
                true
            }
            Err(why) => {
                tracing::warn!(unit = KMS_UNIT, reason = %why,
                    "kms launch: the running kms did not prove the earlier launch's token; it is restarted with a fresh token");
                false
            }
        }
    }

    /// Activates the installed kms release `artifact` and launches it (module doc, "Activation, journal first").
    /// Blocking: run it off the async runtime.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "no route names a kms release to activate on main yet (module doc)"
        )
    )]
    pub(crate) fn activate(&self, artifact: ArtifactDigest) -> Activated {
        // stop first, under the journal's last seq (a role Stop binds no record): with the unit stopped and its token
        // file gone, a crash restart can never run the new release under the old launch's token. The agent's copy goes
        // first: a stopped role is never adopted
        self.scc.release();
        self.copies.remove(launch_copy::KMS);
        let head = {
            let j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            j.frames().last().map(|f| f.seq)
        };
        let Some(head) = head.filter(|s| *s != 0) else {
            return refuse("the host journal has no committed record".into());
        };
        let Ok(unit) = KMS_UNIT.parse() else {
            return refuse("the compiled unit name does not parse".into());
        };
        let stop = HelperAction::UnitControl {
            unit,
            op: UnitOp::Stop,
            expected_release: artifact,
            instance_token: None,
        };
        match self.request(head, stop).map(|r| self.helper.submit(&r)) {
            Ok(Answered::Executed) => {}
            Ok(other) => return refuse(format!("{KMS_UNIT} was not stopped: {other:?}")),
            Err(why) => return refuse(why),
        }
        // activating{g}, journalled before the helper request that it authorizes
        let planned = {
            let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            plan_activation(&mut *j, artifact)
        };
        let (seq, record, expected, standing) = match planned {
            Ok(p) => p,
            Err(why) => return refuse(why),
        };
        let generation = record.generation.get();
        let action = HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Kms),
            artifact,
            generation: expected,
        };
        let answer = match self.request(seq, action) {
            Ok(r) => self.helper.submit(&r),
            Err(why) => Answered::NoResult(why),
        };
        match answer {
            Answered::Executed => {
                let written = {
                    let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
                    append(&mut *j, &with_state(&record, ActivationState::Active))
                };
                match written {
                    Ok(active) => {
                        tracing::info!(f.journal_seq = active, f.generation = generation, release = %artifact,
                            "kms launch: activated; active journalled");
                        Activated::Active(self.launch(active, artifact))
                    }
                    Err(why) => {
                        tracing::error!(f.generation = generation, release = %artifact, reason = %why,
                            "kms launch: activated, but active was not journalled; nothing launched");
                        Activated::Unknown(why)
                    }
                }
            }
            Answered::Refused(code, detail) => {
                let written = {
                    let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
                    append(&mut *j, &with_state(&record, ActivationState::Failed))
                };
                tracing::warn!(f.generation = generation, release = %artifact, code = ?code, detail = %detail,
                    journalled = written.is_ok(), "kms launch: the helper refused the activation; failed journalled");
                if let Err(why) = written {
                    return Activated::Unknown(why);
                }
                // the release still active comes back up, under its own record
                let relaunched = standing.map(|(s, a)| self.launch(s, a));
                Activated::Failed(detail, relaunched)
            }
            Answered::NoResult(why) => {
                tracing::error!(f.journal_seq = seq, f.generation = generation, release = %artifact, reason = %why,
                    "kms launch: no helper result for the activation; activating stands for the next start");
                Activated::Unknown(why)
            }
        }
    }

    /// A helper request of this node under the current epoch, bound to `seq`.
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        let epoch = (self.epoch)().ok_or("no development epoch (the mode state did not load)")?;
        let request_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
            .map_err(|_| "the CSPRNG failed".to_owned())?;
        Ok(HelperRequest {
            request_id,
            node_id: self.node,
            journal_seq: seq,
            expected_development_epoch: epoch,
            action,
        })
    }
}

/// What the start's reconciliation decided.
enum Decided {
    Never,
    /// The row and the standing `active` record's (seq, release) to launch, if any.
    Row(Reconcile, Option<(u64, ArtifactDigest)>),
}

fn refuse(why: String) -> Activated {
    tracing::warn!(unit = KMS_UNIT, reason = %why, "kms launch: activation refused; nothing journalled");
    Activated::Refused(why)
}

/// The kms role's fold of `j`, `None` without any record of it.
fn fold(j: &dyn Journal) -> Result<Option<KmsFold>, String> {
    // SEAM-19 INV-DEP-07: only a cleanly replayed journal says what was activated
    if j.read_only() {
        return Err("the host journal is read-only".into());
    }
    let mut folds = role_activation::fold(j.frames().iter().map(|f| Frame {
        seq: f.seq,
        record_type: f.record_type,
        payload_version: f.payload_version,
        payload: &f.payload,
    }))
    .map_err(|e| e.to_string())?;
    Ok(folds.remove(&ServiceRole::Kms.code()).map(|f| KmsFold {
        last: f.last,
        last_active: f.last_active,
    }))
}

fn with_state(record: &RoleActivation, state: ActivationState) -> RoleActivation {
    RoleActivation {
        state,
        ..record.clone()
    }
}

/// Journals `record` as its own batch, acknowledged after its `fdatasync`; returns its seq.
fn append(j: &mut dyn Journal, record: &RoleActivation) -> Result<u64, String> {
    let bytes = role_activation::encode(record).map_err(|e| e.to_string())?;
    j.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, bytes)])
        .map_err(|e| format!("the RoleActivation record was not journalled: {e:?}"))
}

/// The `activating` record of `artifact`, journalled: generation one past the role's last record's, the expected
/// current generation the standing `active` record's (0 without one). Returns its seq, the record, the expected
/// generation and the standing `active` record's (seq, release).
#[allow(clippy::type_complexity)]
fn plan_activation(
    j: &mut dyn Journal,
    artifact: ArtifactDigest,
) -> Result<(u64, RoleActivation, u64, Option<(u64, ArtifactDigest)>), String> {
    let f = fold(j)?;
    if f.as_ref()
        .is_some_and(|f| f.last.record.state == ActivationState::Activating)
    {
        return Err("an activation of kms is in flight (its last record is activating)".into());
    }
    let next = f
        .as_ref()
        .map_or(1, |f| f.last.record.generation.get().saturating_add(1));
    let generation = NonZeroU64::new(next)
        .filter(|g| g.get() <= MAX_GENERATION)
        .ok_or("the next generation is out of range")?;
    let standing = f
        .as_ref()
        .and_then(|f| f.last_active.as_ref())
        .map(|a| (a.seq, a.record.artifact));
    let expected = f
        .as_ref()
        .and_then(|f| f.last_active.as_ref())
        .map_or(0, |a| a.record.generation.get());
    let record = RoleActivation {
        role: ServiceRole::Kms,
        artifact,
        generation,
        state: ActivationState::Activating,
    };
    let seq = append(j, &record)?;
    Ok((seq, record, expected, standing))
}

#[cfg(test)]
mod tests;
