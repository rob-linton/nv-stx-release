//! The node's accelerator capability report storage holds for the agent (S4.13 slice 1, WP-D3-13 task 1; SEAM-17
//! §3.21.1 `CapabilityQuery`/`CapabilityReport`; the SEAM-17/19 owner's rulings R32 and R32a).
//!
//! - **Once, at start.** [`at_activation`] runs before the supervisor channel is served and its [`Held`] answer is kept
//!   for the process's life (an `Arc` in the SCC launch). A `CapabilityQuery` is answered from it; it never runs
//!   discovery again and never touches hardware (R32a rule 1).
//! - **With CP-015** (feature `provider-cp-015`): `cp015::discovery::activate` with NO shim source. Main has no shim
//!   admission path: an `AdmittedArtifact` comes only from SEAM-16 package verification of the shim artifact, which does
//!   not exist yet (WP-D3-13 task 1; storage runs Production, whose shim load refuses an unsigned artifact). So the
//!   answer is the explicit absent one until that slice lands.
//! - **Without CP-015** (the generic build): the explicit absent answer directly; no CP-015 code is linked.
//! - **Unknown is not absent.** A configured source that failed is [`Held::Unavailable`]: storage sends nothing for the
//!   query and closes the session, so the agent answers 503, never absent (R32a rule 2).

use std::sync::Arc;

use nv_stx_mgmt_api::scc::CapabilityReport;

/// What storage answers a `CapabilityQuery` with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// The explicit absent answer (no CP-015, or no discovery source).
    Absent {
        /// When it was decided (Unix milliseconds; display only).
        reported_at_ms: u64,
    },
    /// The report CP-015 made at activation, within the SCC bounds.
    #[cfg_attr(
        not(feature = "provider-cp-015"),
        allow(
            dead_code,
            reason = "a generic build links no CP-015, so only its tests hold a report"
        )
    )]
    Observed(CapabilityReport),
    /// A configured source failed: no answer.
    Unavailable,
}

impl Held {
    /// The `CapabilityReport` to send, or `None` when storage holds no definite answer (the session is closed instead).
    pub(crate) fn answer(&self) -> Option<CapabilityReport> {
        match self {
            Self::Absent { reported_at_ms } => Some(CapabilityReport::absent(*reported_at_ms)),
            Self::Observed(r) => Some(r.clone()),
            Self::Unavailable => None,
        }
    }
}

/// The held answer of CP-015's discovery, computed once at start for this node in `mode` (module docs).
#[cfg(feature = "provider-cp-015")]
pub(crate) fn at_activation(
    node: nv_stx_types::id::NodeId,
    mode: nv_stx_config::devmode::NodeMode,
) -> Arc<Held> {
    use nv_stx_cp_015_nvidia_transport::discovery::{self, NodeMode};
    // only Development runs the development admission; every other mode is Production's (fail closed)
    let mode = if mode == nv_stx_config::devmode::NodeMode::Development {
        NodeMode::Development
    } else {
        NodeMode::Production
    };
    // WP-D3-13 task 1: no shim source yet (the SEAM-16 shim admission is the next slice), so this is Absent
    Arc::new(held_of(discovery::activate(None, node, mode)))
}

/// The held answer of the generic build: no CP-015, so the explicit absent answer, decided at start.
#[cfg(not(feature = "provider-cp-015"))]
pub(crate) fn at_activation(
    _node: nv_stx_types::id::NodeId,
    _mode: nv_stx_config::devmode::NodeMode,
) -> Arc<Held> {
    Arc::new(Held::Absent {
        reported_at_ms: now_ms(),
    })
}

/// The SCC answer of a CP-015 discovery result.
#[cfg(feature = "provider-cp-015")]
pub(crate) fn held_of(d: nv_stx_cp_015_nvidia_transport::discovery::Discovery) -> Held {
    use nv_stx_cp_015_nvidia_transport::discovery::Discovery;
    match d {
        Discovery::Absent => Held::Absent {
            reported_at_ms: now_ms(),
        },
        Discovery::Observed {
            report_json,
            provider_generation,
        } => match CapabilityReport::observed(report_json, provider_generation, now_ms()) {
            Ok(r) => Held::Observed(r),
            Err(e) => {
                tracing::warn!(refusal = %e, "CP-015 capability report refused before it could be sent; unavailable");
                Held::Unavailable
            }
        },
        Discovery::Unavailable { stage } => {
            tracing::warn!(
                stage,
                "storage: CP-015 capability discovery unavailable; CapabilityQuery goes unanswered (503 at the agent)"
            );
            Held::Unavailable
        }
    }
}

/// `reported_at_ms`: the producer's wall clock in Unix milliseconds (0 before the epoch).
#[allow(
    clippy::disallowed_methods,
    reason = "CapabilityReport.reported_at_ms is display only and decides nothing (R32); SEAM-06 TrustedTime is not wired to it"
)]
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
