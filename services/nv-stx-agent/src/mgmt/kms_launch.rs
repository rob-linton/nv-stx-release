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
//! - **Preset drop-in first** (S4.27 PR-2; SEAM-19 §3.5). Before each launch's `UnitControl`, the helper's
//!   `install_unit` of the admitted preset's `nv-stx-kms.service` row (`50-nv-stx-preset.conf`, its `MemoryMax`,
//!   `LimitMEMLOCK` and the rest) is queued bound to the same `active` record; only after it executed is the start or
//!   restart queued. A preset with no kms row (`DEP_PRESET_UNFIT`), a refusal or no result launches nothing, as a
//!   launch the helper refused: no token is held.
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
//!   activated here, and nothing is launched. The bookkeeping is `super::role_launch`'s, shared with storage.
//! - **Activation, journal first** ([`KmsLauncher::activate`], through `super::role_launch::activate`). nv-stx-kms is
//!   **stopped first** (the helper's role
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

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_config::helper::{self, HelperAction, HelperRequest, LaunchToken, Outcome, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_config::role_activation::Reconcile;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;

use super::kms_relay::SupervisorScc;
use super::launch_copy::{self, LaunchCopies};
pub(crate) use super::role_launch::Activated;
use super::role_launch::{self, Decided, RoleLauncher, RoleSpec};
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// The KMS role's unit (the helper's compiled `ROLE_UNITS` row).
pub(crate) const KMS_UNIT: &str = "nv-stx-kms.service";
/// The role's directory name under `roles/` (the SEAM-18 `svc` spelling).
pub(crate) const KMS_ROLE: &str = "kms";
/// The kms role, as the shared bookkeeping names it: its link is only ever written by `ActivateGeneration`, so it never
/// adopts one (`super::role_launch`, "The adopted link").
pub(crate) static KMS: RoleSpec = RoleSpec {
    role: ServiceRole::Kms,
    dir: KMS_ROLE,
    unit: KMS_UNIT,
    adopts_link: false,
};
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

/// What `roles/<role>/` holds now: the release `active` names (`None` when absent) and the generation (0 when absent).
pub(crate) trait RoleDisk: Send + Sync {
    /// Reads `roles/<role>/active` and `roles/<role>/generation`.
    ///
    /// # Errors
    /// Anything but the helper's own form or absence (the text names why).
    fn observe(&self) -> Result<(Option<ArtifactDigest>, u64), String>;
}

/// `roles/<role>/` of the card's state directory, through `crate::release::role_state` (root-owned, no symlink).
pub(crate) struct CardRoles {
    pub(crate) root: PathBuf,
    pub(crate) state: &'static [&'static str],
    pub(crate) owner: u32,
    /// The role's directory name under `roles/` (`kms`, `storage`).
    pub(crate) role: &'static str,
}

impl CardRoles {
    /// `/var/lib/nv-stx/roles/<role>`, every component owned by root.
    pub(crate) fn production(role: &'static str) -> Self {
        Self {
            root: PathBuf::from("/"),
            state: &crate::release::CARD_STATE,
            owner: 0,
            role,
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
            self.role,
        )
    }
}

/// Whether a unit is at work.
pub(crate) trait UnitState: Send + Sync {
    /// `Some(true)` when systemd reports the unit at work (any `ActiveState` but `inactive` or `failed`),
    /// `Some(false)` when not, `None` when systemd cannot say.
    fn active(&self, unit: &str) -> Option<bool>;

    /// Whether `role`'s unit account is in the passwd file now: the helper's `role_eligible` account, which the
    /// install of the role's release creates (`systemd-sysusers` on its fragment). Read at each use, never latched at
    /// the agent's start, so a card whose first role release is installed after the agent started is eligible
    /// without an agent restart (q192 G3).
    fn account_installed(&self, role: ServiceRole) -> bool;
}

/// systemd, through the footprint's `systemctl show` source (fixed argv, cleared environment, no shell).
pub(crate) struct Systemd;

impl UnitState for Systemd {
    fn account_installed(&self, role: ServiceRole) -> bool {
        let src = crate::service_admission::UnitSource::Passwd(PathBuf::from(
            crate::service_admission::PASSWD,
        ));
        src.installed_in(&crate::service_admission::ADMISSION_UNITS, role)
            || src.role_installed(role)
    }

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
    /// S4.27 PR-2: the admitted preset's drop-ins (`ResourcePreset::dropins`); before each launch the helper installs
    /// the kms row's `50-nv-stx-preset.conf` ([`super::unit_requests::role_preset_request`]), and a preset without the
    /// row launches nothing. `None` sends no drop-in (the launch as before S4.27 PR-2; tests only).
    pub(crate) dropins: Option<super::unit_requests::PresetDropins>,
}

impl KmsLauncher {
    /// The agent's start (module doc, "Reconciliation at start"). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        let decided = {
            let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            role_launch::reconcile_locked(&mut *j, &KMS, &*self.disk)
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

    /// Launches the release `artifact`, bound to the `active` record at `seq` (module doc, "Token per launch").
    pub(crate) fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        // until the helper says this launch ran, no role is managed
        self.scc.release();
        // S1.6 part 3 (SEAM-19 §3.10): the role's configuration for this release is in place before the launch; a
        // role never starts on a configuration it was not given, so a failed write launches nothing
        if let Some(c) = &self.config
            && let Err(why) = c.install(KMS_ROLE, &artifact, &serde_json::Map::new())
        {
            return self.not_held(why);
        }
        // S4.27 PR-2 (SEAM-19 §3.5): the role's limits are its preset row's drop-in, in place before the start or
        // restart is asked for; a drop-in not installed launches nothing
        if let Some(dropins) = &self.dropins
            && let Err(why) = self.install_preset(seq, dropins)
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

    /// The helper's `install_unit` of the kms row's preset drop-in, bound to the `active` record at `seq`.
    ///
    /// # Errors
    /// No row in the admitted preset, or the helper did not execute it (the text names why).
    fn install_preset(
        &self,
        seq: u64,
        dropins: &super::unit_requests::PresetDropins,
    ) -> Result<(), String> {
        // SEAM-19 INV-DEP-27: kms never starts outside its preset row's budget
        let action = super::unit_requests::role_preset_request(ServiceRole::Kms, dropins)?;
        match self.helper.submit(&self.request(seq, action)?) {
            Answered::Executed => Ok(()),
            Answered::Refused(code, detail) => {
                tracing::warn!(unit = KMS_UNIT, f.journal_seq = seq, code = ?code, detail = %detail,
                    "kms launch: the helper refused the preset drop-in; kms is not launched");
                Err(format!("preset drop-in refused: {detail}"))
            }
            Answered::NoResult(why) => {
                tracing::error!(unit = KMS_UNIT, f.journal_seq = seq, reason = %why,
                    "kms launch: no helper result for the preset drop-in; kms is not launched");
                Err(format!("preset drop-in: {why}"))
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
        role_launch::activate(self, artifact)
    }

    /// A helper request of this node under the current epoch, bound to `seq`.
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        role_launch::request(self.node, &self.epoch, seq, action)
    }
}

impl RoleLauncher for KmsLauncher {
    fn spec(&self) -> &'static RoleSpec {
        &KMS
    }
    fn journal(&self) -> &Mutex<dyn Journal> {
        &self.journal
    }
    fn helper(&self) -> &dyn HelperPort {
        &*self.helper
    }
    fn forget(&self) {
        self.scc.release();
        self.copies.remove(launch_copy::KMS);
    }
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        KmsLauncher::request(self, seq, action)
    }
    fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        KmsLauncher::launch(self, seq, artifact)
    }
}

#[cfg(test)]
mod tests;
