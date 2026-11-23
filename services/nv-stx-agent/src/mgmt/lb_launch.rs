//! The agent launches nv-stx-lb on an lb card, an activated role (S4.22, the XO's option (b); SEAM-19 §3.6, §3.7,
//! CT-DEP-54; SEAM-17 §3.21.1), exactly as it launches storage (`super::storage_launch`): every launch is bound to the
//! lb's current `active` `RoleActivation` record through the shared `super::role_launch` bookkeeping, the helper's lb
//! row is `Activation::Required`, and each launch's instance token is held on the lb's SCC handle
//! (`super::ns_metrics::SupervisorLbScc`), so the namespace metric store reaches only the lb this agent launched.
//!
//! - **Where.** Only on an lb card: the lb unit's account (`nvstx-lb`) is installed, the signal the helper's
//!   `role_eligible` reads too (`lifecycle::serve` decides it). Interim, as for kms and storage: the `0x8080`
//!   designation replaces it.
//! - **When.** At the agent's start, after this start's `UnitControl` requests and after storage's start returned (the
//!   lb's session needs storage): [`LbLauncher::run_at_start`].
//! - **Reconciliation at start.** As storage's: the lb records are folded, `roles/lb/{active,generation}` read, and
//!   `role_activation::reconcile` applied (`role_launch::reconcile_locked`); an interrupted `activating` is journalled
//!   `active` or `failed` and the standing `active` record's release launched; `FailClosed` launches nothing. The
//!   adopted link's first activation interrupted after the link moved is finished by the helper first
//!   (`role_launch::interrupted_adoption`, [`LbLauncher::finish_adoption`]). A second start over the same state
//!   journals nothing more (idempotent).
//! - **Adopt-on-start** (as storage's, the XO's q134 change 1: no operator re-admits a card), with one more check the
//!   SEAM-19 co-owner made binding for the lb (condition (b), 17 November 2026). A journal with **no** lb record and a
//!   present `roles/lb/active` naming an installed release (the helper's reader, `crate::release::admitted_role_release`:
//!   the link, every directory and a regular, root-owned `bin/nv-stx-lb`) is adopted only when that release's digest is
//!   one the packages store admitted under the node's `TrustPolicy` ([`LbTrust`]): a served, eligible `0x8030` staged
//!   record of kind `data-service` whose kept manifest (re-hashed against the digest) lists `nv-stx-lb.service` and not
//!   `nv-stx-storage.service` ([`trust_verdict`]). Then the link's `active` record is journalled (its generation
//!   `roles/lb/generation` when the card has one, else 1; no file is written; the helper's role start accepts that
//!   generation-1 record with no `generation` file, `unit_control::current_activation`), and the lb is adopted or
//!   launched bound to it. An unverified release, no link, or one the reader refuses journals nothing and launches
//!   nothing: one warn, no token held, and a running lb is left exactly as it is (condition (a): a running lb that is
//!   not journal-bound to an `active` record is never stopped, replaced or restarted).
//! - **Token per launch.** As storage's: the token held is released, a fresh [`InstanceToken`] drawn from the OS
//!   CSPRNG, the agent's copy written (`super::launch_copy`), and a `UnitControl` `restart` of `nv-stx-lb.service`
//!   queued, bound to the standing `active` record (a restart also starts a stopped unit). The token is held
//!   ([`SupervisorLbScc::hold`]) only after the helper's result says `executed`. The helper's role row places the token
//!   in its root 0600 launch file, only for a start bound to the lb's current `active` record (condition (c), at the
//!   agent and helper; the unit itself, as storage's, carries no such check, so lab kits may still drive it directly).
//! - **Preset drop-in first** (S4.27 PR-2; SEAM-19 §3.5). Before each launch's `restart`, the helper's `install_unit`
//!   of the admitted preset's `nv-stx-lb.service` row (`50-nv-stx-preset.conf`, its `MemoryMax`, `LimitMEMLOCK` and
//!   the rest) is queued bound to the same `active` record; only after it executed is the restart queued. A preset with
//!   no lb row (`DEP_PRESET_UNFIT`) launches nothing; a refused drop-in is retried and one with no result is owed to the
//!   relaunch ticker, exactly as a launch is ("Retry").
//! - **Adopted at the agent's start, never restarted** (SEAM-19 §3.11 step 8; ruling R14): when the reconciliation
//!   changed nothing, the copy is the agent's and names the standing release, systemd reports the unit active and the
//!   running lb's `HelloAck` returns the copy's token ([`SupervisorLbScc::proves`]), the lb is adopted: its token is
//!   held and nothing is queued. Otherwise it is launched as above. **S3 availability:** the only restart this causes is
//!   the one-time restart of a running, journal-bound lb with no provable token (the first agent start after this
//!   lands, a lost copy, another release): the lb is the S3 data path, so its connections drop once then.
//! - **Activation** ([`LbLauncher::activate`], `role_launch::activate`): stop, `activating`, the helper's
//!   `ActivateGeneration { target: Role(Lb) }`, then `active` and the launch, as storage's.
//! - **First admission without an agent restart.** `run_at_start` attaches the launcher to the packages store
//!   (`PackageHost::set_lb_launcher`) once its start returned, so the data-service service upgrade of an lb release
//!   (`super::package::service_upgrades`, which resolves the role from the release's kept manifest) activates and
//!   launches the lb through [`LbLauncher::admit`]: under the launcher's one operation lock it re-reads systemd's view
//!   and activates only when nv-stx-lb.service is reported not active ([`LbLauncher::first_admission`]). A running lb
//!   is never stopped or restarted by this path.
//! - **Retry** ([`LbLauncher::launch_retrying`]): as storage's, a refused launch is sent once more after the pause; a
//!   launch with no helper result is owed to the relaunch ticker ([`LbLauncher::start_relaunches`]), which re-runs the
//!   start until the lb SCC holds a token and never restarts an lb whose token is held.
//!
//! The token is never logged and never journalled. Logging is `tracing::` only.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_config::helper::{ActivationTarget, HelperAction, HelperRequest, LaunchToken, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_config::role_activation::{ActivationState, Reconcile, RoleActivation, Seen};
use nv_stx_config::staged_artifact::StagedArtifactRecord;
use nv_stx_types::ArtifactKind;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;

use super::kms_launch::{EpochSource, HelperPort, Launched, RoleDisk, UnitState};
use super::launch_copy::{self, LaunchCopies};
use super::ns_metrics::SupervisorLbScc;
use super::package::{PackageHost, StagedRefusal};
use super::role_launch::{self, Activated, Decided, RoleLauncher, RoleSpec};
use super::storage_launch::{Miss, Relaunch, STORAGE_UNIT};
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// The lb role's unit (the helper's compiled `ROLE_UNITS` row).
pub(crate) const LB_UNIT: &str = "nv-stx-lb.service";
/// The role's directory name under `roles/` and its entrypoint below the release's `bin/` (the helper row's).
pub(crate) const LB_ROLE: (&str, &str) = ("lb", "nv-stx-lb");
/// The lb role, as the shared bookkeeping names it: it adopts a link written before it was activated (module doc,
/// "Adopt-on-start"; the helper's lb row has `adopts_link` too).
pub(crate) static LB: RoleSpec = RoleSpec {
    role: ServiceRole::Lb,
    dir: LB_ROLE.0,
    unit: LB_UNIT,
    adopts_link: true,
};

/// How often the relaunch ticker ([`LbLauncher::start_relaunches`]) looks for an owed launch.
pub(crate) const RELAUNCH_TICK: Duration = super::storage_launch::RELAUNCH_TICK;

/// The lb role's installed release (`roles/lb/active`).
pub(crate) trait LbRelease: Send + Sync {
    /// The release `roles/lb/active` names.
    ///
    /// # Errors
    /// No link, or anything the helper's reader refuses (the text names why).
    fn admitted(&self) -> Result<ArtifactDigest, String>;
}

/// `roles/lb/active` of the card's state directory, through `crate::release::admitted_role_release` (root-owned, no
/// symlink but the link itself, `bin/nv-stx-lb` a regular file).
pub(crate) struct CardLb {
    pub(crate) root: PathBuf,
    pub(crate) state: &'static [&'static str],
    pub(crate) owner: u32,
}

impl CardLb {
    /// `/var/lib/nv-stx/roles/lb`, every component owned by root.
    pub(crate) fn production() -> Self {
        Self {
            root: PathBuf::from("/"),
            state: &crate::release::CARD_STATE,
            owner: 0,
        }
    }
}

impl LbRelease for CardLb {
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
            LB_ROLE,
        )
    }
}

/// Whether an installed lb release may be adopted at start (module doc, "Adopt-on-start"; condition (b)).
pub(crate) trait LbTrust: Send + Sync {
    /// `Ok` when `release` is an lb release the packages store admitted under the node's trust policy.
    ///
    /// # Errors
    /// Why not (the text names it).
    fn verified(&self, release: &ArtifactDigest) -> Result<(), String>;
}

/// The packages store's word ([`trust_verdict`] over its served record and kept manifest).
impl LbTrust for PackageHost {
    fn verified(&self, release: &ArtifactDigest) -> Result<(), String> {
        trust_verdict(self.staged_record(release), self.kept_units(release))
    }
}

/// No packages store (it did not open): nothing can be verified, so nothing is adopted.
pub(crate) struct NoPackages;

impl LbTrust for NoPackages {
    fn verified(&self, _: &ArtifactDigest) -> Result<(), String> {
        Err("the packages store did not open, so no lb release can be verified".into())
    }
}

/// The adopt verdict (module doc, "Adopt-on-start"): `record` the packages store's served `0x8030` record of the
/// release (eligible under the node's mode now, `PackageHost::staged_record`), `units` its kept manifest's units. `Ok`
/// only for a served, eligible `data-service` release whose manifest lists `nv-stx-lb.service` and not
/// `nv-stx-storage.service`.
///
/// # Errors
/// The first rule broken.
pub(crate) fn trust_verdict(
    record: Result<StagedArtifactRecord, StagedRefusal>,
    units: Option<Vec<String>>,
) -> Result<(), String> {
    let rec = match record {
        Ok(r) => r,
        Err(StagedRefusal::NotServed) => {
            return Err(
                "the packages store holds no verified 0x8030 record of the release (never admitted under the trust \
                 policy)"
                    .into(),
            );
        }
        Err(StagedRefusal::Ineligible(_)) => {
            return Err(
                "the release is development-verified and not eligible under the node's mode and epoch".into(),
            );
        }
    };
    if rec.kind != ArtifactKind::DataService {
        return Err(format!(
            "the release is a {:?}, not a data-service",
            rec.kind
        ));
    }
    let Some(units) = units else {
        return Err("the release's kept manifest is missing or does not hash to its digest".into());
    };
    if !units.iter().any(|u| u == LB_UNIT) || units.iter().any(|u| u == STORAGE_UNIT) {
        return Err(format!(
            "the release's manifest does not name the lb role alone (its units: {units:?})"
        ));
    }
    Ok(())
}

/// What the agent's start did with the lb role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AtStart {
    /// No lb `RoleActivation` record and no adoptable lb release: nothing is journalled or launched and no token is held
    /// (the text names why).
    NotAdmitted(String),
    /// The reconciliation changed nothing (the adopt-on-start record included) and the standing `active` record's
    /// release was launched or adopted.
    Launch(Launched),
    /// The reconciliation's row when it is not that, and the launch of the standing `active` record's release, if any.
    Reconciled(Reconcile, Option<Launched>),
    /// The journal, its records or `roles/lb/` cannot be read, or a record cannot be journalled: nothing is launched.
    Unavailable(String),
}

/// What the start decided under its hold of the journal.
enum StartDecision {
    NotAdmitted(String),
    Row(Reconcile, Option<(u64, ArtifactDigest)>),
    Finish(Seen, u64),
}

/// The lb card's launcher (module doc).
pub(crate) struct LbLauncher {
    /// The lb's SCC handle, shared with the namespace metric store (`lifecycle::serve`).
    pub(crate) scc: Arc<SupervisorLbScc>,
    pub(crate) journal: Arc<Mutex<dyn Journal>>,
    pub(crate) helper: Arc<dyn HelperPort>,
    /// The installed release `roles/lb/active` names, by the helper's reader (adopt-on-start).
    pub(crate) release: Arc<dyn LbRelease>,
    /// Whether that release may be adopted (condition (b)).
    pub(crate) trust: Arc<dyn LbTrust>,
    /// `roles/lb/{active,generation}`.
    pub(crate) disk: Arc<dyn RoleDisk>,
    /// systemd's view of the lb unit (read only).
    pub(crate) units: Arc<dyn UnitState>,
    /// The agent's copies of its launches' tokens.
    pub(crate) copies: Arc<LaunchCopies>,
    pub(crate) node: NodeId,
    pub(crate) epoch: EpochSource,
    /// S1.6 part 3: where the lb's effective configuration is written before each launch; `None` writes nothing.
    pub(crate) config: Option<super::desired_config::RoleConfig>,
    /// S4.27 PR-2: the admitted preset's drop-ins (`ResourcePreset::dropins`); before each launch the helper installs
    /// the lb row's `50-nv-stx-preset.conf` ([`super::unit_requests::role_preset_request`]), and a preset without the
    /// row launches nothing. `None` sends no drop-in (the launch as before S4.27 PR-2; tests only).
    pub(crate) dropins: Option<super::unit_requests::PresetDropins>,
    /// The retry state.
    pub(crate) relaunch: Relaunch,
}

impl std::fmt::Debug for LbLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-17 INV-MGT-13: the launch token (held on the SCC handle, copied in the launch copies) is never printed
        f.debug_struct("LbLauncher")
            .field("unit", &LB_UNIT)
            .field("holds_launch", &self.scc.holds_launch())
            .finish_non_exhaustive()
    }
}

impl LbLauncher {
    /// The agent's start (module doc). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        let _op = self
            .relaunch
            .op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.start_locked()
    }

    fn start_locked(&self) -> AtStart {
        // a new start manages an earlier launch's process only once it proved it is that launch (adopt)
        self.scc.release();
        // the adoption's release and trust verdict are read before the journal is held: the packages store takes its
        // own lock and then the journal (or the development-mode cell), so asking it under the journal would invert
        // that order (pilot review M1); the link is re-read under the journal before anything is journalled
        let verdict = self.adoption_verdict();
        let decided = {
            let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            match role_launch::interrupted_adoption(&*j, &LB, &*self.disk) {
                Ok(Some((seen, expected))) => Ok(StartDecision::Finish(seen, expected)),
                Ok(None) => match role_launch::reconcile_locked(&mut *j, &LB, &*self.disk) {
                    Ok(Decided::Never) => self.adopt_link_locked(&mut *j, verdict),
                    Ok(Decided::Row(row, standing)) => Ok(StartDecision::Row(row, standing)),
                    Err(why) => Err(why),
                },
                Err(why) => Err(why),
            }
        };
        match decided {
            Ok(StartDecision::Finish(seen, expected)) => self.finish_adoption(&seen, expected),
            Ok(StartDecision::NotAdmitted(why)) => {
                tracing::warn!(unit = LB_UNIT, reason = %why,
                    "lb launch: no activated or adoptable lb release (roles/lb/active); nothing launched or stopped, \
                     and the lb is not supervised until a data-service service upgrade admits an lb release");
                AtStart::NotAdmitted(why)
            }
            Ok(StartDecision::Row(row, standing)) => {
                let launched = standing.map(|(seq, artifact)| {
                    // only when the reconciliation changed nothing can the running lb be the copy's launch
                    if row == Reconcile::Nothing && self.adopt(artifact) {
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
                tracing::error!(unit = LB_UNIT, reason = %why,
                    "lb launch: the activation state cannot be read; nothing launched");
                AtStart::Unavailable(why)
            }
        }
    }

    /// Finishes the adopted link's interrupted first activation (as storage's `finish_adoption`).
    fn finish_adoption(&self, seen: &Seen, expected: u64) -> AtStart {
        let artifact = seen.record.artifact;
        let generation = seen.record.generation.get();
        tracing::warn!(unit = LB_UNIT, f.journal_seq = seen.seq, f.generation = generation, release = %artifact,
            "lb launch: the adopted link's first activation stopped after the link moved and before its generation \
             was written; ActivateGeneration is asked again to finish it");
        let action = HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(ServiceRole::Lb),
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
                        tracing::info!(unit = LB_UNIT, f.journal_seq = seq, f.generation = generation,
                            release = %artifact, "lb launch: the interrupted activation is finished; active journalled");
                        AtStart::Reconciled(
                            Reconcile::JournalActive,
                            Some(self.launch_retrying(seq, artifact)),
                        )
                    }
                    Err(why) => {
                        tracing::error!(unit = LB_UNIT, reason = %why,
                            "lb launch: the activation finished, but active was not journalled; nothing launched");
                        AtStart::Unavailable(why)
                    }
                }
            }
            Answered::Refused(code, detail) => {
                tracing::error!(unit = LB_UNIT, f.journal_seq = seen.seq, code = ?code, detail = %detail,
                    "lb launch: the helper refused to finish the interrupted activation; nothing journalled or launched");
                AtStart::Reconciled(Reconcile::FailClosed, None)
            }
            Answered::NoResult(why) => {
                self.relaunch.owed.store(true, Ordering::SeqCst);
                tracing::error!(unit = LB_UNIT, f.journal_seq = seen.seq, reason = %why,
                    "lb launch: no helper result for finishing the interrupted activation; the relaunch ticker asks again");
                AtStart::Reconciled(Reconcile::FailClosed, None)
            }
        }
    }

    /// Adopt-on-start (module doc), under the caller's hold of the journal, which has no lb record: with an installed
    /// release the packages store verified (condition (b)), its `active` record is journalled and stands for the
    /// launch; otherwise nothing is.
    /// The installed release and the packages store's trust verdict on it, read with no journal held
    /// ([`LbLauncher::start_locked`]): `Err` is the reason nothing is adopted.
    fn adoption_verdict(&self) -> Result<ArtifactDigest, String> {
        let artifact = self.release.admitted()?;
        // SEAM-19 INV-DEP-21: an unverified release is never adopted as an activation; nothing is journalled or launched
        if let Err(why) = self.trust.verified(&artifact) {
            tracing::warn!(unit = LB_UNIT, release = %artifact, reason = %why,
                "lb launch: roles/lb/active names a release the trust policy did not admit; not adopted");
            return Err(format!(
                "roles/lb/active names {artifact}, which is not adopted: {why}"
            ));
        }
        Ok(artifact)
    }

    fn adopt_link_locked(
        &self,
        j: &mut dyn Journal,
        verdict: Result<ArtifactDigest, String>,
    ) -> Result<StartDecision, String> {
        let artifact = match verdict {
            Ok(a) => a,
            Err(why) => return Ok(StartDecision::NotAdmitted(why)),
        };
        // the link is read again under the journal: the verdict holds only for the release it still names
        let (observed, generation) = self.disk.observe()?;
        if observed != Some(artifact) {
            return Err(format!(
                "roles/lb/active names {}, not the admitted release {artifact}, between two reads",
                observed.map_or_else(|| "nothing".to_owned(), |d| d.to_string())
            ));
        }
        // the card's generation when it has one, else the first: no file is written for the adoption
        let generation = NonZeroU64::new(generation).unwrap_or(NonZeroU64::MIN);
        let record = RoleActivation {
            role: ServiceRole::Lb,
            artifact,
            generation,
            state: ActivationState::Active,
        };
        let seq = role_launch::append(j, &record)?;
        tracing::info!(unit = LB_UNIT, f.journal_seq = seq, f.generation = generation.get(), release = %artifact,
            "lb launch: roles/lb/active names a verified release with no activation record; its active record is \
             journalled (adopted, no operator step)");
        Ok(StartDecision::Row(
            Reconcile::Nothing,
            Some((seq, artifact)),
        ))
    }

    /// A launch, sent once more after the pause when the helper refused it; one with no helper result is owed to the
    /// relaunch ticker.
    pub(crate) fn launch_retrying(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        // owed is this launch's own (q134, #4109 review M1): set again below only when it has no result
        self.relaunch.owed.store(false, Ordering::SeqCst);
        let (mut launched, mut miss) = self.launch_once(seq, artifact);
        if miss == Miss::Refused {
            tracing::warn!(unit = LB_UNIT, f.journal_seq = seq, release = %artifact,
                "lb launch: refused; sent once more under a new request after the pause");
            std::thread::sleep(self.relaunch.pause);
            (launched, miss) = self.launch_once(seq, artifact);
        }
        if miss == Miss::NoResult {
            self.relaunch.owed.store(true, Ordering::SeqCst);
            tracing::warn!(unit = LB_UNIT, f.journal_seq = seq, release = %artifact,
                "lb launch: no helper result; the relaunch ticker owes a launch until a token is held");
        }
        launched
    }

    /// One launch request and why it holds no token, if it does not.
    fn launch_once(&self, seq: u64, artifact: ArtifactDigest) -> (Launched, Miss) {
        // until the helper says this launch ran, no lb process is used
        self.scc.release();
        // S1.6 part 3 (SEAM-19 §3.10): the role's configuration for this release is in place before the launch
        if let Some(c) = &self.config
            && let Err(why) = c.install(LB_ROLE.0, &artifact, &serde_json::Map::new())
        {
            return (self.not_held(why), Miss::NotSent);
        }
        // S4.27 PR-2 (SEAM-19 §3.5): the lb's limits are its preset row's drop-in, in place before the restart is
        // asked for; a drop-in not installed launches nothing (a refusal is retried, no result is owed, as a launch's)
        if let Some(dropins) = &self.dropins
            && let Err(miss) = self.install_preset(seq, dropins)
        {
            return miss;
        }
        let token = match InstanceToken::generate() {
            Ok(t) => t,
            Err(e) => {
                return (
                    self.not_held(format!("no instance token: {e}")),
                    Miss::NotSent,
                );
            }
        };
        let Ok(unit) = LB_UNIT.parse() else {
            return (
                self.not_held("the compiled unit name does not parse".into()),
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
            Err(why) => return (self.not_held(why), Miss::NotSent),
        };
        // the agent's copy, before the request is queued (module doc, "Adopted at the agent's start")
        if let Err(why) = self.copies.write(launch_copy::LB, &token, artifact) {
            tracing::warn!(unit = LB_UNIT, reason = %why,
                "lb launch: the launch token's copy was not written; the next agent start restarts the lb");
            self.copies.remove(launch_copy::LB);
        }
        match self.helper.submit(&req) {
            Answered::Executed => {
                // only the launch the helper ran is held, so only its process is used (SEAM-19 §3.7)
                self.scc.hold(token);
                tracing::info!(unit = LB_UNIT, op = op.as_str(), f.journal_seq = seq, release = %artifact,
                    "lb launch: launched; its instance token is held");
                (Launched::Held, Miss::Held)
            }
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::LB);
                tracing::warn!(unit = LB_UNIT, op = op.as_str(), f.journal_seq = seq, code = ?code, detail = %detail,
                    "lb launch: the helper refused the launch; no instance token is held");
                (
                    Launched::NotHeld(format!("refused: {detail}")),
                    Miss::Refused,
                )
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::LB);
                tracing::error!(unit = LB_UNIT, op = op.as_str(), f.journal_seq = seq, reason = %why,
                    "lb launch: no helper result; the launch's outcome is unknown and no instance token is held");
                (Launched::NotHeld(why), Miss::NoResult)
            }
        }
    }

    /// The helper's `install_unit` of the lb row's preset drop-in, bound to the `active` record at `seq`.
    ///
    /// # Errors
    /// What the launch came to when the drop-in was not installed: no row in the admitted preset (not sent), a
    /// refusal, or no helper result.
    fn install_preset(
        &self,
        seq: u64,
        dropins: &super::unit_requests::PresetDropins,
    ) -> Result<(), (Launched, Miss)> {
        // SEAM-19 INV-DEP-27: the lb never starts outside its preset row's budget
        let action = super::unit_requests::role_preset_request(ServiceRole::Lb, dropins)
            .map_err(|why| (self.not_held(why), Miss::NotSent))?;
        let req = self
            .request(seq, action)
            .map_err(|why| (self.not_held(why), Miss::NotSent))?;
        match self.helper.submit(&req) {
            Answered::Executed => Ok(()),
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::LB);
                tracing::warn!(unit = LB_UNIT, f.journal_seq = seq, code = ?code, detail = %detail,
                    "lb launch: the helper refused the preset drop-in; the lb is not launched");
                Err((
                    Launched::NotHeld(format!("preset drop-in refused: {detail}")),
                    Miss::Refused,
                ))
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::LB);
                tracing::error!(unit = LB_UNIT, f.journal_seq = seq, reason = %why,
                    "lb launch: no helper result for the preset drop-in; the lb is not launched");
                Err((
                    Launched::NotHeld(format!("preset drop-in: {why}")),
                    Miss::NoResult,
                ))
            }
        }
    }

    /// Adopts the running lb at the agent's start when it proves it is the launch of the agent's copy for the standing
    /// release `artifact`; `false` means launch it.
    fn adopt(&self, artifact: ArtifactDigest) -> bool {
        let (token, release) = match self.copies.read(launch_copy::LB) {
            Ok(Some(copy)) => copy,
            Ok(None) => {
                tracing::info!(
                    unit = LB_UNIT,
                    "lb launch: no copy of an earlier launch's token; the lb is launched"
                );
                return false;
            }
            Err(why) => {
                tracing::warn!(unit = LB_UNIT, reason = %why,
                    "lb launch: the earlier launch's token copy is not the agent's; the lb is restarted with a fresh token");
                return false;
            }
        };
        if release != artifact {
            tracing::info!(unit = LB_UNIT, release = %artifact, f.copy_release = %release,
                "lb launch: the earlier launch ran another release; the activated release is launched");
            return false;
        }
        if self.units.active(LB_UNIT) != Some(true) {
            tracing::info!(
                unit = LB_UNIT,
                "lb launch: the unit is not reported active; the lb is launched"
            );
            return false;
        }
        match self.scc.proves(&token) {
            Ok(()) => {
                self.scc.hold(token);
                tracing::info!(unit = LB_UNIT, release = %artifact,
                    "lb launch: the running lb proved the earlier launch's token; adopted, not restarted");
                true
            }
            Err(why) => {
                tracing::warn!(unit = LB_UNIT, reason = %why,
                    "lb launch: the running lb did not prove the earlier launch's token; it is restarted with a fresh token");
                false
            }
        }
    }

    /// Activates the installed lb release `artifact` and launches it (`super::role_launch`, "Activation, journal
    /// first"), with no admission check: [`Self::admit`] is the route's entry point. Blocking.
    pub(crate) fn activate(&self, artifact: ArtifactDigest) -> Activated {
        role_launch::activate(self, artifact)
    }

    /// Whether the lb role may be admitted now: systemd reports nv-stx-lb.service not active. Active, or a systemd
    /// that cannot say, is refused (the text names why).
    ///
    /// # Errors
    /// The unit is active, or its state is unknown.
    pub(crate) fn first_admission(&self) -> Result<(), String> {
        match self.units.active(LB_UNIT) {
            Some(false) => Ok(()),
            Some(true) => Err(format!(
                "{LB_UNIT} is active: only the lb role's first admission is served, and a running lb is never stopped \
                 or restarted by it (a live lb upgrade is out of scope)"
            )),
            None => Err(format!(
                "systemd cannot say whether {LB_UNIT} is active, so the lb is not admitted"
            )),
        }
    }

    /// The data-service service upgrade's activation of an lb release: under the operation lock, the unit is checked
    /// again ([`Self::first_admission`]) and only then is `artifact` activated and launched. A refusal changes nothing.
    /// Blocking.
    pub(crate) fn admit(&self, artifact: ArtifactDigest) -> Activated {
        let _op = self
            .relaunch
            .op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // q192 G3: the lb card is the one whose lb account is installed, read now (the release's install creates it),
        // never latched at the agent's start; without it nothing is journalled or queued
        if !self.units.account_installed(ServiceRole::Lb) {
            let why = format!(
                "the lb account is not installed, so this is not an lb card: {LB_UNIT} is not admitted"
            );
            tracing::warn!(unit = LB_UNIT, release = %artifact, reason = %why,
                "lb launch: admission refused; nothing journalled or queued");
            return Activated::Refused(why);
        }
        // SEAM-19 INV-DEP-21: a running lb is never stopped or restarted by the first admission; checked again here,
        // under the lock the start and the ticker take, so no launch lands between it and the activation
        if let Err(why) = self.first_admission() {
            tracing::warn!(unit = LB_UNIT, release = %artifact, reason = %why,
                "lb launch: admission refused; nothing journalled or queued");
            return Activated::Refused(why);
        }
        self.activate(artifact)
    }

    /// Whether a launch is owed to the relaunch ticker (a data-service upgrade whose launch holds no token fails
    /// unless it is: `package::service_upgrades`).
    pub(crate) fn launch_is_owed(&self) -> bool {
        self.relaunch.owed.load(Ordering::SeqCst)
    }

    /// One look of the relaunch ticker: when a launch is owed and the lb SCC holds no token, the start runs again
    /// under the operation lock. `None` when nothing was owed or a token is held.
    pub(crate) fn relaunch_owed(&self) -> Option<AtStart> {
        if !self.relaunch.owed.swap(false, Ordering::SeqCst) {
            return None;
        }
        let _op = self
            .relaunch
            .op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.scc.holds_launch() {
            tracing::info!(
                unit = LB_UNIT,
                "lb launch: a token is held; the owed relaunch is dropped"
            );
            return None;
        }
        tracing::info!(
            unit = LB_UNIT,
            "lb launch: an earlier launch had no helper result; the start's reconciliation and launch run again"
        );
        Some(self.start_locked())
    }

    /// The agent's start of the lb role, run by `lifecycle::serve`'s role-launch thread after storage's: [`Self::start`],
    /// then the launcher attached to the packages store, the relaunch ticker every `tick`, and the lb data-service
    /// upgrades an earlier process left unsettled.
    pub(crate) fn run_at_start(
        self: &Arc<Self>,
        packages: Option<&Arc<PackageHost>>,
        tick: Duration,
    ) -> AtStart {
        // q192 G3: as storage's: no lb account at the agent's start launches nothing, and the launcher is still
        // attached, so a first lb release's install is admitted in this process
        let at = if self.units.account_installed(ServiceRole::Lb) {
            self.start()
        } else {
            tracing::info!(
                unit = LB_UNIT,
                "lb launch: the lb account is not installed; the lb is not launched at this start (an lb release's \
                 install makes this an lb card, admitted then)"
            );
            AtStart::NotAdmitted("the lb account is not installed".into())
        };
        if let Some(p) = packages {
            p.set_lb_launcher(Arc::clone(self));
        }
        self.start_relaunches(tick);
        if let Some(p) = packages {
            super::package::service_upgrades::resume_activations(p, ServiceRole::Lb);
        }
        at
    }

    /// Starts the relaunch ticker: every `tick`, [`Self::relaunch_owed`], on its own thread, while the launcher lives.
    pub(crate) fn start_relaunches(self: &Arc<Self>, tick: Duration) {
        let weak = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("nvstx-lb-relaunch".to_owned())
            .spawn(move || {
                loop {
                    std::thread::sleep(tick);
                    let Some(l) = weak.upgrade() else {
                        return;
                    };
                    drop(l.relaunch_owed());
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, unit = LB_UNIT,
                "lb launch: the relaunch ticker did not start; an owed launch waits for the next agent start");
        }
    }

    fn not_held(&self, why: String) -> Launched {
        self.copies.remove(launch_copy::LB);
        tracing::error!(unit = LB_UNIT, reason = %why, "lb launch: not launched; no instance token is held");
        Launched::NotHeld(why)
    }

    /// A helper request of this node under the current epoch, bound to `seq`.
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        role_launch::request(self.node, &self.epoch, seq, action)
    }
}

impl RoleLauncher for LbLauncher {
    fn spec(&self) -> &'static RoleSpec {
        &LB
    }
    fn journal(&self) -> &Mutex<dyn Journal> {
        &self.journal
    }
    fn helper(&self) -> &dyn HelperPort {
        &*self.helper
    }
    fn forget(&self) {
        self.scc.release();
        self.copies.remove(launch_copy::LB);
    }
    fn request(&self, seq: u64, action: HelperAction) -> Result<HelperRequest, String> {
        LbLauncher::request(self, seq, action)
    }
    fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        LbLauncher::launch_retrying(self, seq, artifact)
    }
}

#[cfg(test)]
mod tests;
