//! The agent launches nv-stx-storage on a storage card and holds each launch's instance token (the storage launch
//! token; SEAM-19 §3.6, §3.7, CT-DEP-54; SEAM-17 §3.21.1), so the cluster session check and the cluster dispatch's
//! relayed writes (`super::cluster_session::SupervisorStorageScc`) reach only the storage process this agent launched.
//! The pattern is `super::kms_launch`'s, without the activation records: storage has no activation route yet, and the
//! helper's storage row is `Activation::NotYet` (nv-stx3's option (B), SEAM-19 §3.6 interim).
//!
//! - **Where.** Only on a storage card: the storage unit's account (`nvstx-storage`) is installed, the signal the
//!   helper's `role_eligible` reads too (`lifecycle::serve` decides it). Interim, as for kms: the `0x8080` designation
//!   replaces it.
//! - **When.** At the agent's start, after this start's `UnitControl` requests ([`StorageLauncher::start`]): storage
//!   the agent's earlier run launched is adopted, anything else is launched (below).
//! - **Release.** The release `roles/storage/active` names, by the helper's own reader
//!   (`crate::release::admitted_role_release`, the link and `bin/nv-stx-storage` checked as the helper checks them);
//!   it is the request's `expected_release`. No admitted release launches nothing: one warn, and the SCC stays 503.
//! - **Token per launch.** Every launch first releases the token held, then draws a fresh [`InstanceToken`] from the OS
//!   CSPRNG and sends its unit-environment form in a `UnitControl` `restart` of `nv-stx-storage.service` (a restart
//!   also starts a stopped unit, and never leaves a process launched with an older token beside the new one; the
//!   helper replaces the token file, nv-stx3's ruling (c)). The token is held ([`SupervisorStorageScc::hold`]) only
//!   after the helper's result says `executed`; a refusal or no result holds none.
//! - **Adopted at the agent's start, never restarted** (SEAM-19 §3.11 step 8; ruling R14). Each launch writes the
//!   agent's own copy of its token and release (`super::launch_copy`) before its request is queued, and removes it
//!   after a launch that did not run or whose outcome is unknown. A token is read back only from that copy, and only
//!   at the agent's start: when the copy is the agent's and names the admitted release, systemd reports the unit
//!   active, and the running storage's `HelloAck` returns the copy's token (`SupervisorStorageScc::proves`), storage
//!   is adopted: its token is held and nothing is queued. Anything else (no copy, an untrusted copy, another release,
//!   a unit not active, no answer or another token) is a launch with a fresh token as above.
//! - **`journal_seq`.** The host journal's last committed seq: the storage row binds no record (nothing is journalled
//!   for storage), as the provider rule for an instance with no record ever.
//!
//! The token is never logged and never journalled: it reaches only the helper's queue file (root and the agent only,
//! SEAM-19 §3.6) and the SCC's memory. Logging is `tracing::` only.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{HelperAction, HelperRequest, LaunchToken, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{NodeId, OperationId};

use super::cluster_session::SupervisorStorageScc;
use super::kms_launch::{EpochSource, HelperPort, Launched, UnitState};
use super::launch_copy::{self, LaunchCopies};
use super::listener::OsEntropy;
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// The storage role's unit (the helper's compiled `ROLE_UNITS` row).
pub(crate) const STORAGE_UNIT: &str = "nv-stx-storage.service";
/// The role's directory name under `roles/` and its entrypoint below the release's `bin/` (the helper row's).
const STORAGE_ROLE: (&str, &str) = ("storage", "nv-stx-storage");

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
    root: PathBuf,
    state: &'static [&'static str],
    owner: u32,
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
    /// No admitted storage release: nothing is launched and no token is held (the text names why).
    NotAdmitted(String),
    /// The launch of the admitted release.
    Launch(Launched),
}

/// The storage card's launcher (module doc).
pub(crate) struct StorageLauncher {
    /// The one storage token source, shared with the cluster verifier and dispatch (`lifecycle::serve`).
    pub(crate) scc: Arc<SupervisorStorageScc>,
    pub(crate) journal: Arc<Mutex<dyn Journal>>,
    pub(crate) helper: Arc<dyn HelperPort>,
    pub(crate) release: Arc<dyn StorageRelease>,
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
}

impl StorageLauncher {
    /// The agent's start (module doc). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        // a new start manages an earlier launch's process only once it proved it is that launch (adopt)
        self.scc.release();
        match self.release.admitted() {
            Ok(artifact) if self.adopt(artifact) => AtStart::Launch(Launched::Adopted),
            Ok(artifact) => AtStart::Launch(self.launch(artifact)),
            Err(why) => {
                tracing::warn!(unit = STORAGE_UNIT, reason = %why,
                    "storage launch: no admitted storage release (roles/storage/active); nothing launched, and \
                     cluster requests answer 503 until a storage release is admitted and the agent restarts");
                AtStart::NotAdmitted(why)
            }
        }
    }

    /// Restarts nv-stx-storage with a fresh token, expecting `artifact` (module doc, "Token per launch").
    pub(crate) fn launch(&self, artifact: ArtifactDigest) -> Launched {
        // until the helper says this launch ran, no storage process is used
        self.scc.release();
        let head = {
            let j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            j.frames().last().map(|f| f.seq)
        };
        let Some(seq) = head.filter(|s| *s != 0) else {
            return self.not_held("the host journal has no committed record".into());
        };
        // S1.6 part 3 (SEAM-19 §3.10): the role's configuration for this release is in place before the launch; a
        // role never starts on a configuration it was not given, so a failed write launches nothing
        if let Some(c) = &self.config
            && let Err(why) = c.install(STORAGE_ROLE.0, &artifact)
        {
            return self.not_held(why);
        }
        // S4.13 slice 2 (R34 (2)): the admitted-native document for the configuration this launch reads; an unresolved
        // selection removes it and is logged there, and storage then reports its accelerators unavailable (503)
        if let Some(n) = &self.native {
            let _ = n.at_launch();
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
                // only the launch the helper ran is held, so only its process is used (SEAM-19 §3.7); S4.13 slice 5b:
                // it gets the ownership view as soon as it serves its socket
                self.scc.hold_and_push(token);
                tracing::info!(unit = STORAGE_UNIT, op = op.as_str(), release = %artifact,
                    "storage launch: launched; its instance token is held");
                Launched::Held
            }
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::STORAGE);
                tracing::warn!(unit = STORAGE_UNIT, op = op.as_str(), code = ?code, detail = %detail,
                    "storage launch: the helper refused the launch; no instance token is held");
                Launched::NotHeld(format!("refused: {detail}"))
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::STORAGE);
                tracing::error!(unit = STORAGE_UNIT, op = op.as_str(), reason = %why,
                    "storage launch: no helper result; the launch's outcome is unknown and no instance token is held");
                Launched::NotHeld(why)
            }
        }
    }

    /// Adopts the running storage at the agent's start when it proves it is the launch of the agent's copy for the
    /// admitted release `artifact` (module doc, "Adopted at the agent's start"); `false` means launch it.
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
                // S4.13 slice 5b: an adopted storage gets the view too (it applies only a newer generation)
                self.scc.hold_and_push(token);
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

    fn not_held(&self, why: String) -> Launched {
        self.copies.remove(launch_copy::STORAGE);
        tracing::error!(unit = STORAGE_UNIT, reason = %why, "storage launch: not launched; no instance token is held");
        Launched::NotHeld(why)
    }

    /// A helper request of this node under the current epoch, at `seq`.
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

#[cfg(test)]
mod tests;
