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
//!   launched; `FailClosed` launches nothing.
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
//! - **Token per launch.** Every launch first releases the token held, then draws a fresh [`InstanceToken`] from the OS
//!   CSPRNG and sends its unit-environment form in a `UnitControl` `restart` of `nv-stx-storage.service` (a restart
//!   also starts a stopped unit, and never leaves a process launched with an older token beside the new one; the
//!   helper replaces the token file, nv-stx3's ruling (c)). The token is held ([`SupervisorStorageScc::hold`]) only
//!   after the helper's result says `executed`; a refusal or no result holds none.
//! - **Adopted at the agent's start, never restarted** (SEAM-19 §3.11 step 8; ruling R14). Each launch writes the
//!   agent's own copy of its token and release (`super::launch_copy`) before its request is queued, and removes it
//!   after a launch that did not run or whose outcome is unknown, and before an activation's stop. A token is read back
//!   only from that copy, and only at the agent's start when the reconciliation changed nothing (the adopt-on-start
//!   record included): when the copy is the agent's and names the standing release, systemd reports the unit active,
//!   and the running storage's `HelloAck` returns the copy's token (`SupervisorStorageScc::proves`), storage is
//!   adopted: its token is held and nothing is queued. Anything else (no copy, an untrusted copy, another release, a
//!   unit not active, no answer or another token) is a launch with a fresh token as above.
//! - **Activation** ([`StorageLauncher::activate`], `role_launch::activate`): stop, `activating`, the helper's
//!   `ActivateGeneration { target: Role(Storage) }`, then `active` and the launch, as kms's. No route calls it yet
//!   (PR2 adds the data-service activation route).
//!
//! The token is never logged and never journalled: it reaches only the helper's queue file (root and the agent only,
//! SEAM-19 §3.6) and the SCC's memory. Logging is `tracing::` only.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_config::helper::{HelperAction, HelperRequest, LaunchToken, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_config::role_activation::{ActivationState, Reconcile, RoleActivation};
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
}

impl StorageLauncher {
    /// The agent's start (module doc). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        // a new start manages an earlier launch's process only once it proved it is that launch (adopt)
        self.scc.release();
        let decided = {
            let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            match role_launch::reconcile_locked(&mut *j, &STORAGE, &*self.disk) {
                Ok(Decided::Never) => self.adopt_link_locked(&mut *j),
                Ok(Decided::Row(row, standing)) => Ok(StartDecision::Row(row, standing)),
                Err(why) => Err(why),
            }
        };
        match decided {
            Ok(StartDecision::NotAdmitted(why)) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage launch: no admitted storage release (roles/storage/active); nothing launched, and \
                     cluster requests answer 503 until a storage release is admitted and the agent restarts");
                AtStart::NotAdmitted(why)
            }
            Ok(StartDecision::Row(row, standing)) => {
                let launched = standing.map(|(seq, artifact)| {
                    // only when the reconciliation changed nothing can the running storage be the copy's launch
                    if row == Reconcile::Nothing && self.adopt(artifact) {
                        Launched::Adopted
                    } else {
                        self.launch(seq, artifact)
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
    /// doc, "Token per launch").
    pub(crate) fn launch(&self, seq: u64, artifact: ArtifactDigest) -> Launched {
        // until the helper says this launch ran, no storage process is used
        self.scc.release();
        // S1.6 part 3 (SEAM-19 §3.10): the role's configuration for this release is in place before the launch; a
        // role never starts on a configuration it was not given, so a failed write launches nothing
        if let Some(c) = &self.config
            && let Err(why) = c.install(STORAGE_ROLE.0, &artifact)
        {
            return self.not_held(why);
        }
        let token = match InstanceToken::generate() {
            Ok(t) => t,
            Err(e) => return self.not_held(format!("no instance token: {e}")),
        };
        let Ok(unit) = STORAGE_UNIT.parse() else {
            return self.not_held("the compiled unit name does not parse".into());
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
            Err(why) => return self.not_held(why),
        };
        // the agent's copy, before the request is queued (module doc, "Adopted at the agent's start")
        if let Err(why) = self.copies.write(launch_copy::STORAGE, &token, artifact) {
            tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                "storage launch: the launch token's copy was not written; the next agent start restarts storage");
            self.copies.remove(launch_copy::STORAGE);
        }
        match self.helper.submit(&req) {
            Answered::Executed => {
                // only the launch the helper ran is held, so only its process is used (SEAM-19 §3.7)
                self.scc.hold(token);
                tracing::info!(unit = STORAGE_UNIT, op = op.as_str(), f.journal_seq = seq, release = %artifact,
                    "storage launch: launched; its instance token is held");
                Launched::Held
            }
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::STORAGE);
                tracing::warn!(unit = STORAGE_UNIT, op = op.as_str(), f.journal_seq = seq, code = ?code, detail = %detail,
                    "storage launch: the helper refused the launch; no instance token is held");
                Launched::NotHeld(format!("refused: {detail}"))
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::STORAGE);
                tracing::error!(unit = STORAGE_UNIT, op = op.as_str(), f.journal_seq = seq, reason = %why,
                    "storage launch: no helper result; the launch's outcome is unknown and no instance token is held");
                Launched::NotHeld(why)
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
    /// first"): the entry point PR2's data-service activation route calls. Blocking: run it off the async runtime.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "no route names a storage release to activate yet (PR2 adds it; module doc)"
        )
    )]
    pub(crate) fn activate(&self, artifact: ArtifactDigest) -> Activated {
        role_launch::activate(self, artifact)
    }

    fn not_held(&self, why: String) -> Launched {
        self.copies.remove(launch_copy::STORAGE);
        tracing::error!(unit = STORAGE_UNIT, reason = %why, "storage launch: not launched; no instance token is held");
        Launched::NotHeld(why)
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
        StorageLauncher::launch(self, seq, artifact)
    }
}

#[cfg(test)]
mod tests;
