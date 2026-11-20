//! Test-clock slice (c): storage's half of the development test clock's script route (SEAM-06 §3.15.6; nv-stx3's
//! SEAM-17/18/19 rulings (i)-(iv) and nv-stx's SEAM-19 conditions, 20 November 2026). One metadata-role
//! `ProductDispatch` operation, `system.time.test_clock_script`, that the local agent sends under its own (host)
//! origin when a development session's `PUT`/`GET …/cards/{node_id}/test-clock` reaches the card, and at production
//! re-entry.
//!
//! - **Caller.** Exactly slice (a)'s check ([`super::test_clock_frontier::agents_own`]): the host origin alone, trusted
//!   only because the `SO_PEERCRED` peer of the supervisor socket is the local `nvstx-agent` (`serve_agent`), and a
//!   request carrying nothing a route's relayed dispatch carries. Anything else is `AUZ_DENIED` before the slot is
//!   touched.
//! - **Body** (JSON, exactly one form): `{"verb":"set","development_epoch":"<n>","script":{"offset_ms":<i64>,
//!   "uncertainty_ms":<u32>,"steps":[{"at_ms":<u64>,"jump_ms":<i64>}]}}`, `{"verb":"get"}` or `{"verb":"clear"}`;
//!   `n` a canonical non-zero decimal string. Any other body is `ERR_MALFORMED_MESSAGE`.
//! - **Set.** Storage checks its OWN development epoch ([`ScriptSlot::install`]): not `Development`, an unreadable
//!   mode, or an epoch other than the request's is `MGT_DEV_MODE_REQUIRED`; a script the one constructor refuses is
//!   `MGT_FIELD_INVALID`. Either refusal changes nothing and logs a `tracing::warn!`. Accepted, the script replaces any
//!   other and the answer is the get form. Not persisted: it dies with the process and is dropped when the epoch ends.
//! - **Get.** `{"script":null}`, or `{"development_epoch":"<n>","script":{…}}` as set.
//! - **Clear** (production re-entry): `{"cleared":<bool>}`; allowed in any mode (it only removes).
//! - **Audit.** Not written here yet: an accepted set logs `tracing::info!` (node, epoch, step count, offset).

use nv_stx_errors::{auz, err, mgt};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::NodeId;

use super::ProductHandler;
use super::test_clock_frontier::{agents_own, ok, problem};
use crate::time_sampler::ScriptSlot;
use crate::time_sampler::script_slot::{Refused, ScriptSpec};

/// The operation (verbs `set`, `get` and `clear`).
pub(crate) const OP_TEST_CLOCK_SCRIPT: &str = "system.time.test_clock_script";

/// What the handler reads: the script slot, the boottime an install counts from and this node (for the log).
pub(crate) trait ScriptHost {
    /// The process's script slot.
    fn slot(&self) -> &ScriptSlot;
    /// `CLOCK_BOOTTIME` now, ns.
    fn boottime_ns(&self) -> u64;
    /// This node.
    fn node(&self) -> NodeId;
}

/// One verb, parsed from the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verb {
    /// Install a script for an epoch.
    Set {
        epoch: DevelopmentEpoch,
        script: ScriptSpec,
    },
    /// Read the script.
    Get,
    /// Remove the script.
    Clear,
}

/// A canonical non-zero decimal epoch (`"1"`, `"42"`; never `"0"`, `"01"`, `"+1"` or an overflow).
fn epoch_of(s: &str) -> Option<DevelopmentEpoch> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    DevelopmentEpoch::new(s.parse().ok()?)
}

/// The verb of `body` (module docs, "Body"), or `None` for any other body.
pub(crate) fn verb_of(body: &[u8]) -> Option<Verb> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        verb: String,
        #[serde(default)]
        development_epoch: Option<String>,
        #[serde(default)]
        script: Option<ScriptSpec>,
    }
    let b: Body = serde_json::from_slice(body).ok()?;
    match (b.verb.as_str(), b.development_epoch.as_deref(), b.script) {
        ("set", Some(e), Some(script)) => Some(Verb::Set {
            epoch: epoch_of(e)?,
            script,
        }),
        ("get", None, None) => Some(Verb::Get),
        ("clear", None, None) => Some(Verb::Clear),
        _ => None,
    }
}

/// The get form of the slot now.
fn current_body(slot: &ScriptSlot) -> serde_json::Value {
    match slot.current() {
        Some((epoch, script)) => serde_json::json!({
            "development_epoch": epoch.get().to_string(),
            "script": script,
        }),
        None => serde_json::json!({"script": null}),
    }
}

/// `system.time.test_clock_script` over `host` (module docs): the caller and the body are checked before the slot is
/// touched.
pub(crate) fn answer(
    host: &dyn ScriptHost,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    // SEAM-17 INV-MGT-26: the local agent's own dispatch alone (slice (a)'s check), refused before the slot is touched
    if !agents_own(origin, request, OP_TEST_CLOCK_SCRIPT) {
        tracing::warn!("SCC test-clock script: refused, not the local agent's own dispatch");
        return problem(auz::AUZ_DENIED, id);
    }
    let Some(verb) = verb_of(&request.body) else {
        tracing::warn!("SCC test-clock script: refused, a malformed body");
        return problem(err::ERR_MALFORMED_MESSAGE, id);
    };
    let slot = host.slot();
    match verb {
        Verb::Set { epoch, script } => {
            let (steps, offset_ms) = (script.steps.len(), script.offset_ms);
            match slot.install(epoch, script, host.boottime_ns()) {
                Ok(()) => {
                    tracing::info!(
                        node = %host.node().to_text(),
                        epoch = epoch.get(),
                        steps,
                        offset_ms,
                        "SCC test-clock script: set; the development test clock reads it in this epoch only"
                    );
                    ok(current_body(slot))
                }
                Err(why) => {
                    tracing::warn!(
                        node = %host.node().to_text(),
                        epoch = epoch.get(),
                        refusal = ?why,
                        "SCC test-clock script: set refused; the clock is unchanged"
                    );
                    // SEAM-06 INV-LK-47: storage's own epoch decides; no epoch is refused as development mode required
                    let code = match why {
                        Refused::NoActiveEpoch | Refused::EpochMismatch { .. } => {
                            mgt::MGT_DEV_MODE_REQUIRED
                        }
                        Refused::Invalid(_) => mgt::MGT_FIELD_INVALID,
                    };
                    problem(code, id)
                }
            }
        }
        Verb::Get => ok(current_body(slot)),
        Verb::Clear => {
            let cleared = slot.clear();
            tracing::info!(
                node = %host.node().to_text(),
                cleared,
                "SCC test-clock script: cleared"
            );
            ok(serde_json::json!({"cleared": cleared}))
        }
    }
}

impl ScriptHost for ProductHandler {
    fn slot(&self) -> &ScriptSlot {
        self.time.script_slot()
    }

    fn boottime_ns(&self) -> u64 {
        self.time.boottime_ns()
    }

    fn node(&self) -> NodeId {
        self.local.issuer.node
    }
}

#[cfg(test)]
mod tests;
