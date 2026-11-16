//! `GET /v1/system/nodes/{node_id}/accelerators` (SEAM-17 §3.12 node routes, §3.20 node `/accelerators`; S4.13 slice
//! 1, WP-D3-13 task 1; the SEAM-17/19 owner's rulings R32 and R32a): the node's accelerator capability facts, display
//! only.
//!
//! - **Guards** (the caller, `session::node_accelerators`): this node's own ID (another is the concealed 404) and an
//!   unrestricted `node.admin` session (403), before anything is asked.
//! - **Source.** One `CapabilityQuery` over a fresh SCC session to the storage role this agent launched
//!   ([`StorageCapability`], implemented by `cluster_session::SupervisorStorageScc`, the agent's one storage launch-token
//!   handle): `nv_stx_mgmt_api::scc::query_capability_report`, each send and receive bounded on the monotonic clock.
//!   Storage answers from the report CP-015 made at activation; nothing is probed here and nothing is cached.
//! - **Answers.** Storage's explicit absent answer is 200 `state: "absent"` with every engine and counter the word
//!   `absent`, never 0. An observed report that passes `scc::check_report_json` for this node is 200
//!   `state: "observed"`. Unknown is never absent (R32a rule 2): storage not launched or unreachable, no
//!   `capability-report.v1` offered, no answer in time, an unsolicited or other message, a report out of bounds or a
//!   report that fails the check is 503 `ERR_DEPENDENCY_UNAVAILABLE` with one `warn!` naming the cause (never a report
//!   byte).
//! - **Ownership** (S4.13 slice 5b). The query carries the agent's current `OwnershipView` first (to a storage that
//!   offers it), and an observed answer's per-device claims show as `ownership` (owner, generations, delegation); an
//!   absent answer shows `ownership: "absent"`. A claim naming no device of the report is 503, never shown in part.
//! - **Display only.** No decision reads the answer (R32).

use std::sync::Arc;

use nv_stx_errors::err;
use nv_stx_mgmt_api::accelerators::NodeAccelerators;
use nv_stx_mgmt_api::scc::{self, CapabilityAnswer, QueryError};

use super::local::Refusal;
use super::session::Answer;

/// Why storage gave no capability answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CapabilityFailure {
    /// No storage launch is held: nothing was dialled.
    NotLaunched,
    /// Another capability query held the slot past the wait: nothing was dialled.
    Busy,
    /// The storage supervisor socket could not be dialled.
    Dial,
    /// The SCC session gave no answer (`scc::query_capability_report`).
    Query(QueryError),
}

impl std::fmt::Display for CapabilityFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLaunched => f.write_str("no storage launch is held (storage not launched)"),
            Self::Busy => {
                f.write_str("another capability query held the storage slot past the wait")
            }
            Self::Dial => f.write_str("the storage supervisor socket could not be dialled"),
            Self::Query(e) => write!(f, "{e}"),
        }
    }
}

/// Storage's held capability answer, asked over the SCC.
pub(crate) trait StorageCapability: Send + Sync {
    /// One `CapabilityQuery` to the storage role this agent launched.
    ///
    /// # Errors
    /// [`CapabilityFailure`].
    fn capability(&self) -> Result<CapabilityAnswer, CapabilityFailure>;
}

/// The route's answer for this node `own` (its ID text), asking `source` (`None`: no storage SCC wired, 503).
pub(crate) async fn get(source: Option<Arc<dyn StorageCapability>>, own: String) -> Answer {
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    let Some(source) = source else {
        tracing::warn!(
            cause = "no storage capability source",
            "node accelerators: answered 503"
        );
        return unavailable();
    };
    let asked = tokio::task::spawn_blocking(move || source.capability()).await;
    let answer = match asked {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            // R32a rule 2: unknown is never absent
            tracing::warn!(cause = %e, "node accelerators: storage gave no capability answer; answered 503");
            return unavailable();
        }
        Err(_) => return Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    };
    let view = match answer {
        CapabilityAnswer::Absent { .. } => NodeAccelerators::absent(own),
        CapabilityAnswer::Observed {
            report_json,
            provider_generation,
            claims,
            ..
        } => {
            // R32a rule 3: a malformed report is refused and warned, never shown stale or in part
            let report = match scc::check_report_json(&report_json, &own) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        cause = %e,
                        provider_generation,
                        report_bytes = report_json.len(),
                        "node accelerators: storage's capability report refused; answered 503"
                    );
                    return unavailable();
                }
            };
            let Some(v) = NodeAccelerators::observed(own, report) else {
                tracing::warn!(
                    cause = "a device or engine of the report lacks a summary word",
                    provider_generation,
                    "node accelerators: storage's capability report refused; answered 503"
                );
                return unavailable();
            };
            // S4.13 slice 5b: each claimed device shows its ownership; a claim naming no device of the report is
            // refused whole, never shown in part
            let Some(v) = v.with_claims(&claims) else {
                tracing::warn!(
                    cause = "a device claim names no device of the report",
                    provider_generation,
                    claims = claims.len(),
                    "node accelerators: storage's capability report refused; answered 503"
                );
                return unavailable();
            };
            v
        }
    };
    serde_json::to_vec(&view).map_or_else(
        |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Answer::Json(200, b),
    )
}
