//! Storage's node mode for the pilot: a constant, read at start with no wait on any channel.
//!
//! Pilot shortcut 7b.3 (1) (operator decision, 6 November 2026, "INTEGRATE FIRST"): storage takes its node mode from a
//! constant, not from the SEAM-17 supervisor-channel `Hello`. This overrides SEAM-19 INV-DEP-14 (the mode comes from the
//! agent and is never configured) for the pilot only, and it is reversible: the supervisor channel (backlog) replaces
//! [`at_start`] with the `(mode, epoch)` its `Hello` delivers, and this module goes.
//!
//! The constant is [`NEVER_ENTERED`], `Production` at `DevelopmentEpoch` 1: exactly what the agent's floor read reports
//! for a node whose host journal holds no `0x8050` frame (`services/nv-stx-agent/src/identity_floors.rs`). So the pilot
//! runs the production verification policy and never a development bypass. It is still not a configuration key: no
//! file, flag or environment variable can move a node into a development mode.

use nv_stx_config::devmode::{NEVER_ENTERED, NodeMode};
use nv_stx_types::generation::DevelopmentEpoch;

/// The node mode and development epoch storage runs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NodeState {
    pub(crate) mode: NodeMode,
    pub(crate) epoch: DevelopmentEpoch,
}

/// The pilot's node state: a node that never entered development mode.
pub(crate) const PILOT_NODE: NodeState = NodeState {
    mode: NEVER_ENTERED.0,
    epoch: NEVER_ENTERED.1,
};

/// Storage's node state at start. It returns at once: nothing waits for a supervisor channel (pilot shortcut 7b.3 (1)).
/// Request handling (D9-4) and audit admission read the mode from here.
#[must_use]
pub(crate) const fn at_start() -> NodeState {
    PILOT_NODE
}

impl NodeState {
    /// The `STATUS=` and log form, `mode=<SEAM-17 text> epoch=<n>`.
    pub(crate) fn status_text(self) -> String {
        format!("mode={} epoch={}", self.mode.as_str(), self.epoch.get())
    }

    /// Whether the node's development-mode epoch is active (SEAM-06 §3.15.6: only then may the time evaluator admit
    /// `development_test_clock`): the node is in `Development`, never in any other mode.
    pub(crate) fn development_epoch_active(self) -> bool {
        self.mode == NodeMode::Development
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pilot constant is the never-entered floor (Production, epoch 1), never a development mode.
    #[test]
    fn the_pilot_mode_is_the_never_entered_production_floor() {
        let n = at_start();
        assert_eq!(n.mode, NodeMode::Production);
        assert_eq!(n.epoch, DevelopmentEpoch::FIRST);
        assert_eq!(n.status_text(), "mode=production epoch=1");
    }

    /// WP-D0-13 5a: the pilot node never admits the test clock, so storage's evaluator reports `Unqualified`; a
    /// development node would admit it.
    #[test]
    fn only_a_development_node_admits_the_test_clock() {
        use nv_stx_locks::{Evaluator, SourceKind, TimeSource, TimeState};
        let tc = [TimeSource {
            id: "tc".to_owned(),
            kind: SourceKind::DevelopmentTestClock,
        }];
        let pilot = at_start();
        assert!(!pilot.development_epoch_active());
        let e = Evaluator::new(Some(&tc), pilot.development_epoch_active());
        assert_eq!(e.state(), TimeState::Unqualified);
        assert!(
            e.status_text()
                .starts_with("time=unqualified test_clock=false")
        );
        for mode in [
            NodeMode::EnteringDevelopment,
            NodeMode::Disabling,
            NodeMode::ProductionIneligible,
        ] {
            assert!(!NodeState { mode, ..pilot }.development_epoch_active());
        }
        let dev = NodeState {
            mode: NodeMode::Development,
            epoch: DevelopmentEpoch::new(2).unwrap_or(DevelopmentEpoch::FIRST),
        };
        assert!(dev.development_epoch_active());
        assert!(Evaluator::new(Some(&tc), dev.development_epoch_active()).test_clock());
    }
}
