//! Core upgrade states (SEAM-17 §3.15, the management projection of SEAM-19 §3.18's `CoreUpgrade` record).
//!
//! WP-D1-03 task 2 slice 1: the state set with its wire values and the transition table, pure and host-independent.
//! The create route (none → `planned`, WP-D0-07 task 6), the journal record `0x8041`, the updater and the
//! reconciliation by loaded digest (WP-D1-03 tasks 3-4) use this machine; they are not here.
//! Slice 2: the JSON wire form, the SEAM-17 snake_case string, with every other value refused.

use serde::{Deserialize, Serialize};

/// SEAM-19 §3.18 `CoreUpgradeState`. The two failed states' `DepCode` travels in SEAM-17 `UpgradeView.failure`, so the
/// wire enum carries no payload. On the wire it is exactly `as_str()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreUpgradeState {
    Planned,
    Started,
    Draining,
    /// The unsafe boundary: the updater step journal records it before the payload is installed.
    Installing,
    Restarting,
    Committing,
    Completed,
    Cancelled,
    FailedBeforeBoundary,
    ActivationUncertain,
    FailedAfterBoundary,
    RevertedUncommitted,
}

/// Every state, in SEAM-19 §3.18's declaration order.
pub const ALL_STATES: [CoreUpgradeState; 12] = [
    CoreUpgradeState::Planned,
    CoreUpgradeState::Started,
    CoreUpgradeState::Draining,
    CoreUpgradeState::Installing,
    CoreUpgradeState::Restarting,
    CoreUpgradeState::Committing,
    CoreUpgradeState::Completed,
    CoreUpgradeState::Cancelled,
    CoreUpgradeState::FailedBeforeBoundary,
    CoreUpgradeState::ActivationUncertain,
    CoreUpgradeState::FailedAfterBoundary,
    CoreUpgradeState::RevertedUncommitted,
];

impl CoreUpgradeState {
    /// The SEAM-17 §3.15 wire value (snake case).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Started => "started",
            Self::Draining => "draining",
            Self::Installing => "installing",
            Self::Restarting => "restarting",
            Self::Committing => "committing",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::FailedBeforeBoundary => "failed_before_boundary",
            Self::ActivationUncertain => "activation_uncertain",
            Self::FailedAfterBoundary => "failed_after_boundary",
            Self::RevertedUncommitted => "reverted_uncommitted",
        }
    }

    /// The state with this exact wire value; any other string is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        ALL_STATES.into_iter().find(|st| st.as_str() == s)
    }

    /// Whether the unsafe boundary (`installing`) has been reached: from here on the upgrade cannot be cancelled.
    pub const fn boundary_passed(self) -> bool {
        matches!(
            self,
            Self::Installing
                | Self::Restarting
                | Self::Committing
                | Self::Completed
                | Self::ActivationUncertain
                | Self::FailedAfterBoundary
                | Self::RevertedUncommitted
        )
    }

    /// No transition leaves a terminal state. `activation_uncertain` and `failed_after_boundary` are not terminal: an
    /// explicit operator request can still move them to `reverted_uncommitted`.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Cancelled
                | Self::FailedBeforeBoundary
                | Self::RevertedUncommitted
        )
    }
}

/// The triggers of SEAM-17 §3.15's transition table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UpgradeEvent {
    /// `POST …/{upgrade_id}/start`, after its rechecks pass.
    Start,
    /// The plan requires a drain.
    DrainRequired,
    /// Drain complete or not required; the updater request `core-update` is queued after the journal record.
    InstallQueued,
    /// The updater restarts `nv-stx-agent` through OS supervision.
    UpdaterRestart,
    /// The new core starts and reads record `0x8041`.
    NewCoreStarted,
    /// The loaded digest equals `to_digest` and the core is management-ready.
    Committed,
    /// No readiness within `health_gate_s` and not committed, or the outcome cannot be established.
    OutcomeUncertain,
    /// The loaded digest differs from `to_digest`, or the new core fails.
    NewCoreFailed,
    /// A recheck or the drain fails before `installing`.
    RecheckOrDrainFailed,
    /// `POST …/cancel`.
    Cancel,
    /// An explicit, audited operator request to reinstall `from_artifact` (bootstrap/provisioning path).
    OperatorRevert,
}

/// Every event, in table order.
pub const ALL_EVENTS: [UpgradeEvent; 11] = [
    UpgradeEvent::Start,
    UpgradeEvent::DrainRequired,
    UpgradeEvent::InstallQueued,
    UpgradeEvent::UpdaterRestart,
    UpgradeEvent::NewCoreStarted,
    UpgradeEvent::Committed,
    UpgradeEvent::OutcomeUncertain,
    UpgradeEvent::NewCoreFailed,
    UpgradeEvent::RecheckOrDrainFailed,
    UpgradeEvent::Cancel,
    UpgradeEvent::OperatorRevert,
];

/// Why a transition is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// `cancel` after the unsafe boundary: callers report kind `state_conflict` with `ERR_OPERATION_NOT_CANCELLABLE`
    /// (SEAM-19 `DEP_UNSAFE_BOUNDARY_PASSED`).
    NotCancellable,
    /// The table has no row for this state and event.
    InvalidTransition,
}

/// The next state, exactly as SEAM-17 §3.15's table allows; every other pair is refused.
pub fn next(state: CoreUpgradeState, event: UpgradeEvent) -> Result<CoreUpgradeState, Refused> {
    use CoreUpgradeState as S;
    use UpgradeEvent as E;
    match (state, event) {
        (S::Planned, E::Start) => Ok(S::Started),
        (S::Started, E::DrainRequired) => Ok(S::Draining),
        (S::Started | S::Draining, E::InstallQueued) => Ok(S::Installing),
        (S::Installing, E::UpdaterRestart) => Ok(S::Restarting),
        (S::Restarting, E::NewCoreStarted) => Ok(S::Committing),
        // SEAM-19 INV-DEP-21: completion only from the new core's loaded digest, never from upload or restart success
        (S::Committing, E::Committed) => Ok(S::Completed),
        (S::Restarting | S::Committing, E::OutcomeUncertain) => Ok(S::ActivationUncertain),
        (S::Restarting | S::Committing, E::NewCoreFailed) => Ok(S::FailedAfterBoundary),
        (S::Planned | S::Started | S::Draining, E::RecheckOrDrainFailed) => {
            Ok(S::FailedBeforeBoundary)
        }
        (S::Planned | S::Started | S::Draining, E::Cancel) => Ok(S::Cancelled),
        // SEAM-17 INV-MGT-17: no cancel once the unsafe boundary is passed
        (s, E::Cancel) if s.boundary_passed() && !s.is_terminal() => Err(Refused::NotCancellable),
        // SEAM-19 INV-DEP-48 OD-DEP-03: only an explicit operator request reinstalls from_artifact; nothing reverts by itself
        (S::ActivationUncertain | S::FailedAfterBoundary, E::OperatorRevert) => {
            Ok(S::RevertedUncommitted)
        }
        _ => Err(Refused::InvalidTransition),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CoreUpgradeState as S;
    use UpgradeEvent as E;

    /// The 19 (state, event, next) triples of SEAM-17 §3.15's table rows after the create row, transcribed from the
    /// seam text (SEAM-17-management-api.md, the table after `UpgradeView`), independent of the `match` in `next`.
    const TABLE: [(S, E, S); 19] = [
        (S::Planned, E::Start, S::Started),
        (S::Started, E::DrainRequired, S::Draining),
        (S::Started, E::InstallQueued, S::Installing),
        (S::Draining, E::InstallQueued, S::Installing),
        (S::Installing, E::UpdaterRestart, S::Restarting),
        (S::Restarting, E::NewCoreStarted, S::Committing),
        (S::Committing, E::Committed, S::Completed),
        (S::Restarting, E::OutcomeUncertain, S::ActivationUncertain),
        (S::Committing, E::OutcomeUncertain, S::ActivationUncertain),
        (S::Restarting, E::NewCoreFailed, S::FailedAfterBoundary),
        (S::Committing, E::NewCoreFailed, S::FailedAfterBoundary),
        (S::Planned, E::RecheckOrDrainFailed, S::FailedBeforeBoundary),
        (S::Started, E::RecheckOrDrainFailed, S::FailedBeforeBoundary),
        (
            S::Draining,
            E::RecheckOrDrainFailed,
            S::FailedBeforeBoundary,
        ),
        (S::Planned, E::Cancel, S::Cancelled),
        (S::Started, E::Cancel, S::Cancelled),
        (S::Draining, E::Cancel, S::Cancelled),
        (
            S::ActivationUncertain,
            E::OperatorRevert,
            S::RevertedUncommitted,
        ),
        (
            S::FailedAfterBoundary,
            E::OperatorRevert,
            S::RevertedUncommitted,
        ),
    ];

    #[test]
    fn ct_mgt_17_wire_values_are_seam_17s() {
        // the list as SEAM-17 §3.15 prints it
        let wire = "planned, started, draining, installing, restarting, committing, completed, cancelled, \
                    failed_before_boundary, activation_uncertain, failed_after_boundary, reverted_uncommitted";
        let got: Vec<&str> = ALL_STATES.iter().map(|s| s.as_str()).collect();
        assert_eq!(got, wire.split(", ").collect::<Vec<_>>());
        for s in ALL_STATES {
            assert_eq!(CoreUpgradeState::parse(s.as_str()), Some(s));
        }
        for bad in [
            "Planned",
            "installed",
            "",
            "failed-after-boundary",
            "planned ",
        ] {
            assert_eq!(CoreUpgradeState::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn ct_mgt_17_serde_wire_equals_as_str() {
        // as_str is pinned to the SEAM-17 list above, so this checks the derive's spelling against the seam text
        for s in ALL_STATES {
            let json = serde_json::to_string(&s).unwrap();
            assert_eq!(json, format!("\"{}\"", s.as_str()), "{s:?}");
            assert_eq!(serde_json::from_str::<CoreUpgradeState>(&json).unwrap(), s);
        }
    }

    #[test]
    fn ct_mgt_17_serde_refuses_unknown_states() {
        for bad in [
            "\"Planned\"",
            "\"failed-after-boundary\"",
            "\"installed\"",
            "\"\"",
            "1",
            "null",
        ] {
            assert!(
                serde_json::from_str::<CoreUpgradeState>(bad).is_err(),
                "{bad} was accepted"
            );
        }
    }

    #[test]
    fn ct_mgt_17_transition_table() {
        let mut allowed = 0;
        for s in ALL_STATES {
            for e in ALL_EVENTS {
                let want = TABLE
                    .iter()
                    .find(|(a, b, _)| *a == s && *b == e)
                    .map(|t| t.2);
                match (next(s, e), want) {
                    (Ok(n), Some(w)) => {
                        assert_eq!(n, w, "{s:?} + {e:?}");
                        allowed += 1;
                    }
                    (Err(_), None) => {}
                    (got, want) => panic!("{s:?} + {e:?}: got {got:?}, the table says {want:?}"),
                }
            }
        }
        assert_eq!(allowed, TABLE.len());
    }

    #[test]
    fn ct_mgt_17_cancel_only_before_the_boundary() {
        // PRESERVE: before the boundary a cancel is accepted
        for s in [S::Planned, S::Started, S::Draining] {
            assert!(!s.boundary_passed());
            assert_eq!(next(s, E::Cancel), Ok(S::Cancelled), "{s:?}");
        }
        // DENY: past the boundary it is NotCancellable (state_conflict, ERR_OPERATION_NOT_CANCELLABLE)
        for s in [
            S::Installing,
            S::Restarting,
            S::Committing,
            S::ActivationUncertain,
            S::FailedAfterBoundary,
        ] {
            assert_eq!(next(s, E::Cancel), Err(Refused::NotCancellable), "{s:?}");
        }
        for s in ALL_STATES.into_iter().filter(|s| s.is_terminal()) {
            assert_eq!(next(s, E::Cancel), Err(Refused::InvalidTransition), "{s:?}");
            for e in ALL_EVENTS {
                assert!(next(s, e).is_err(), "{s:?} is terminal, yet {e:?} moves it");
            }
        }
    }

    #[test]
    fn ct_mgt_17_completed_only_through_commit() {
        // every reachable (from, event, to) edge from `planned`
        let mut seen = vec![S::Planned];
        let mut edges = Vec::new();
        let mut i = 0;
        while let Some(&s) = seen.get(i) {
            for e in ALL_EVENTS {
                if let Ok(n) = next(s, e) {
                    edges.push((s, e, n));
                    if !seen.contains(&n) {
                        seen.push(n);
                    }
                }
            }
            i += 1;
        }
        assert_eq!(seen.len(), ALL_STATES.len(), "every state is reachable");
        let into = |t: S| edges.iter().filter(move |(_, _, n)| *n == t);
        // SEAM-19 INV-DEP-21: one way into completed, and only from committing with the loaded digest
        assert_eq!(
            into(S::Completed).collect::<Vec<_>>(),
            [&(S::Committing, E::Committed, S::Completed)]
        );
        // OD-DEP-03: reverted_uncommitted only through the operator's request
        assert!(into(S::RevertedUncommitted).all(|(_, e, _)| *e == E::OperatorRevert));
        // nothing returns from past the boundary to before it
        assert!(
            edges
                .iter()
                .all(|(a, _, b)| !a.boundary_passed() || b.boundary_passed())
        );
    }
}
