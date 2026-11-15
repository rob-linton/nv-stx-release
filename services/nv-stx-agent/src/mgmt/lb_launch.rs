//! The agent launches nv-stx-lb on an lb card and holds each launch's instance token (S4.22 task 2 slice 1b-2; SEAM-19
//! §3.6, §3.7, CT-DEP-54; SEAM-17 §3.21.1), so the lb's SCC handle (`super::ns_metrics::SupervisorLbScc`) and the
//! namespace metric store behind it reach only the lb process this agent launched or adopted. The pattern is
//! `super::storage_launch`'s; the helper's lb row is `Activation::NotYet` as storage's (no lb activation route exists).
//!
//! - **Where.** Only on an lb card: the lb unit's account (`nvstx-lb`) is installed, the signal the helper's
//!   `role_eligible` reads too (`lifecycle::serve` decides it). Interim, as for storage and kms: the `0x8080`
//!   designation replaces it.
//! - **When.** At the agent's start, after this start's `UnitControl` requests and after the storage launch, on the
//!   same `role-launch` thread ([`LbLauncher::start`]): the lb the agent's earlier run launched is adopted, anything
//!   else is launched (below). A launch that does not run never stops the agent: it is logged and the namespace metric
//!   store stays empty.
//! - **Release.** The release `roles/lb/active` names, by the helper's own reader
//!   (`crate::release::admitted_role_release`, the link and `bin/nv-stx-lb` checked as the helper checks them, the
//!   unit's `ExecStart=`); it is the request's `expected_release`. The agent has no other notion of an lb release. No
//!   admitted release launches nothing: one warn, and the store stays empty.
//! - **Token per launch.** Every launch first releases the token held, then draws a fresh [`InstanceToken`] from the OS
//!   CSPRNG and sends its unit-environment form in a `UnitControl` of `nv-stx-lb.service`: `start` only when systemd
//!   reports the unit not at work, `restart` when it is at work or systemd cannot say (`super::kms_launch`'s rule), so
//!   no lb process launched with an older token stays up beside the new one. The token is held
//!   ([`SupervisorLbScc::hold`]) only after the helper's result says `executed`; a refusal or no result holds none.
//! - **Adopted at the agent's start, never restarted** (SEAM-19 §3.11 step 8; ruling R14 design (a)). Each launch
//!   writes the agent's own copy of its token and release (`super::launch_copy`, role `lb`) before its request is
//!   queued, and removes it after a launch that did not run or whose outcome is unknown. A token is read back only from
//!   that copy, and only at the agent's start: when the copy is the agent's and names the admitted release, systemd
//!   reports the unit active, and the running lb's `HelloAck` returns the copy's token ([`SupervisorLbScc::proves`]),
//!   the lb is adopted: its token is held and nothing is queued. Anything else (no copy, an untrusted copy, another
//!   release, a unit not active, no answer or another token) is a launch with a fresh token as above.
//! - **S3 availability.** The lb is the S3 data path. The only lb restart this launcher causes is the one-time restart
//!   of a running lb that cannot prove a token of this agent's launch: the first agent start after this launcher lands
//!   (no copy yet), after an lb upgrade (the copy names another release) or after a mismatch (an untrusted copy, no
//!   `HelloAck`, another token). An agent restart with a running lb that proves its token never restarts it.
//! - **`journal_seq`.** The host journal's last committed seq: the lb row binds no record (nothing is journalled for the
//!   lb), as storage's.
//!
//! The token is never logged and never journalled: it reaches only the helper's queue file (root and the agent only,
//! SEAM-19 §3.6), the agent's 0600 copy and the SCC handle's memory. Logging is `tracing::` only.

use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{HelperAction, HelperRequest, LaunchToken, UnitOp};
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{NodeId, OperationId};

use super::kms_launch::{EpochSource, HelperPort, Launched, UnitState};
use super::launch_copy::{self, LaunchCopies};
use super::listener::OsEntropy;
use super::ns_metrics::SupervisorLbScc;
use super::storage_launch::{AtStart, CardRelease, RoleRelease};
use super::unit_requests::Answered;
use crate::bootstrap_store::Journal;

/// The lb role's unit (the helper's compiled `ROLE_UNITS` row).
pub(crate) const LB_UNIT: &str = "nv-stx-lb.service";
/// The role's directory name under `roles/` and its entrypoint below the release's `bin/` (the helper row's).
const LB_ROLE: (&str, &str) = ("lb", "nv-stx-lb");

/// `/var/lib/nv-stx/roles/lb`, every component owned by root (module doc, "Release").
pub(crate) fn card_release() -> CardRelease {
    CardRelease::production(LB_ROLE)
}

/// The lb card's launcher (module doc). The only lb restart it causes is the one-time restart of a running lb with no
/// provable token (first agent start after this lands, an upgrade, a mismatch); a running lb that proves its token is
/// adopted, never restarted (module doc, "S3 availability").
pub(crate) struct LbLauncher {
    /// The one lb token source, shared with the namespace metric store (`lifecycle::serve`).
    pub(crate) scc: Arc<SupervisorLbScc>,
    pub(crate) journal: Arc<Mutex<dyn Journal>>,
    pub(crate) helper: Arc<dyn HelperPort>,
    pub(crate) release: Arc<dyn RoleRelease>,
    /// systemd's view of the lb unit (read only).
    pub(crate) units: Arc<dyn UnitState>,
    /// The agent's copies of its launches' tokens (module doc, "Adopted at the agent's start").
    pub(crate) copies: Arc<LaunchCopies>,
    pub(crate) node: NodeId,
    pub(crate) epoch: EpochSource,
}

impl LbLauncher {
    /// The agent's start (module doc). Blocking: run it off the async runtime.
    pub(crate) fn start(&self) -> AtStart {
        // a new start manages an earlier launch's process only once it proved it is that launch (adopt)
        self.scc.release();
        match self.release.admitted() {
            Ok(artifact) if self.adopt(artifact) => AtStart::Launch(Launched::Adopted),
            Ok(artifact) => AtStart::Launch(self.launch(artifact)),
            Err(why) => {
                tracing::warn!(unit = LB_UNIT, reason = %why,
                    "lb launch: no admitted lb release (roles/lb/active); nothing launched, and the namespace metric \
                     store stays empty until an lb release is admitted and the agent restarts");
                AtStart::NotAdmitted(why)
            }
        }
    }

    /// Starts or restarts nv-stx-lb with a fresh token, expecting `artifact` (module doc, "Token per launch").
    pub(crate) fn launch(&self, artifact: ArtifactDigest) -> Launched {
        // until the helper says this launch ran, no lb process is used
        self.scc.release();
        let head = {
            let j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
            j.frames().last().map(|f| f.seq)
        };
        let Some(seq) = head.filter(|s| *s != 0) else {
            return self.not_held("the host journal has no committed record".into());
        };
        let token = match InstanceToken::generate() {
            Ok(t) => t,
            Err(e) => return self.not_held(format!("no instance token: {e}")),
        };
        let op = match self.units.active(LB_UNIT) {
            Some(false) => UnitOp::Start,
            // a running unit, or one systemd cannot report, is restarted: no process keeps an older token
            Some(true) | None => UnitOp::Restart,
        };
        let Ok(unit) = LB_UNIT.parse() else {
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
        if let Err(why) = self.copies.write(launch_copy::LB, &token, artifact) {
            tracing::warn!(unit = LB_UNIT, reason = %why,
                "lb launch: the launch token's copy was not written; the next agent start restarts the lb");
            self.copies.remove(launch_copy::LB);
        }
        match self.helper.submit(&req) {
            Answered::Executed => {
                // only the launch the helper ran is held, so only its process is queried (SEAM-19 §3.7)
                self.scc.hold(token);
                tracing::info!(unit = LB_UNIT, op = op.as_str(), release = %artifact,
                    "lb launch: launched; its instance token is held");
                Launched::Held
            }
            Answered::Refused(code, detail) => {
                self.copies.remove(launch_copy::LB);
                tracing::warn!(unit = LB_UNIT, op = op.as_str(), code = ?code, detail = %detail,
                    "lb launch: the helper refused the launch; no instance token is held");
                Launched::NotHeld(format!("refused: {detail}"))
            }
            Answered::NoResult(why) => {
                self.copies.remove(launch_copy::LB);
                tracing::warn!(unit = LB_UNIT, op = op.as_str(), reason = %why,
                    "lb launch: no helper result; the launch's outcome is unknown and no instance token is held");
                Launched::NotHeld(why)
            }
        }
    }

    /// Adopts the running lb at the agent's start when it proves it is the launch of the agent's copy for the admitted
    /// release `artifact` (module doc, "Adopted at the agent's start"); `false` means launch it.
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
                    "lb launch: the earlier launch's token copy is not the agent's; the lb is launched with a fresh token");
                return false;
            }
        };
        if release != artifact {
            tracing::info!(unit = LB_UNIT, release = %artifact, f.copy_release = %release,
                "lb launch: the earlier launch ran another release; the admitted release is launched");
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

    fn not_held(&self, why: String) -> Launched {
        self.copies.remove(launch_copy::LB);
        tracing::warn!(unit = LB_UNIT, reason = %why, "lb launch: not launched; no instance token is held");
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
