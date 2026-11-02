//! Core upgrade states (SEAM-17 §3.15, the management projection of SEAM-19 §3.18's `CoreUpgrade` record).
//!
//! WP-D1-03 task 2 slice 1: the state set with its wire values and the transition table, pure and host-independent.
//! The create route (none → `planned`, WP-D0-07 task 6), the journal record `0x8041`, the updater and the
//! reconciliation by loaded digest (WP-D1-03 tasks 3-4) use this machine; they are not here.
//! Slice 2: the JSON wire form, the SEAM-17 snake_case string, with every other value refused.

//! Slice 3a: `UpgradePlanRequest`, `DrainPolicy` and `PlanCheck` (SEAM-17 0.8 §3.15 JSON).
//! Slice 3b: `UpgradeView`, the resource, with its `ResourceMeta` flattened (nv-stx rulings Q1-Q4, 2 November 2026).

use crate::Problem;
use crate::meta::ResourceMeta;
use nv_stx_errors::map::problem::ProblemReconcileKind;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_types::generation::{ConfigGeneration, DevelopmentEpoch};
use nv_stx_types::id::OperationId;
use nv_stx_types::{ArtifactDigest, ArtifactKind};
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

// ---- slice 3a: the plan request and plan checks (SEAM-17 §3.15 0.8, nv-stx rulings D-A/D-B of 2 November 2026)

/// `POST /v1/system/upgrades` body. Every field is required and unknown fields are refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradePlanRequest {
    /// SEAM-02 §3.7c; anything but `core` is refused by [`Self::validate`].
    pub artifact_kind: ArtifactKind,
    /// SEAM-02 §3.7b; the staged artifact's SEAM-19 `artifact_digest`.
    pub staged_artifact_digest: ArtifactDigest,
    /// SEAM-19's journal `core_generation`, carried as a canonical decimal string (INV-DM-22 form).
    #[serde(with = "decimal_u64")]
    pub expected_core_generation: u64,
    pub expected_config_generation: ConfigGeneration,
    pub expected_development_epoch: DevelopmentEpoch,
    pub drain: DrainPolicy,
}

/// The drain the plan requires, internally tagged by `mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum DrainPolicy {
    /// Drain every role before `installing`, within `deadline_s` seconds (at least 1).
    Required { deadline_s: u32 },
    /// An empty struct variant, not a unit one: serde's `deny_unknown_fields` refuses extra fields on an internally
    /// tagged struct variant but not on a unit variant (`{"mode":"not_required","deadline_s":5}` was accepted).
    NotRequired {},
}

/// Why a well-formed plan request is refused (kind `validation_failed`, with this field error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanRefused {
    /// The JSON path of the field error, e.g. `drain.deadline_s`.
    pub field: &'static str,
    pub reason: &'static str,
}

impl UpgradePlanRequest {
    /// The rules the types cannot express: a core artifact, and a drain deadline of at least 1 s.
    pub fn validate(&self) -> Result<(), PlanRefused> {
        if self.artifact_kind != ArtifactKind::Core {
            return Err(PlanRefused {
                field: "artifact_kind",
                reason: "core upgrades take only artifact_kind \"core\"",
            });
        }
        if self.drain == (DrainPolicy::Required { deadline_s: 0 }) {
            return Err(PlanRefused {
                field: "drain.deadline_s",
                reason: "a required drain needs a deadline of at least 1 s",
            });
        }
        Ok(())
    }
}

/// The registered plan-check names. The set is append-only: a client keeps an unknown name as [`Self::Unrecognized`]
/// and the server never sends one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanCheckName {
    TargetIdentity,
    CpuBspAbi,
    Generations,
    SignaturePolicy,
    Resources,
    Drain,
    /// A name this client does not know (tolerated on receipt, never produced).
    Unrecognized(String),
}

/// The registered names, in SEAM-17 §3.15's order.
pub const PLAN_CHECK_NAMES: [&str; 6] = [
    "target_identity",
    "cpu_bsp_abi",
    "generations",
    "signature_policy",
    "resources",
    "drain",
];

impl PlanCheckName {
    pub fn as_str(&self) -> &str {
        match self {
            Self::TargetIdentity => "target_identity",
            Self::CpuBspAbi => "cpu_bsp_abi",
            Self::Generations => "generations",
            Self::SignaturePolicy => "signature_policy",
            Self::Resources => "resources",
            Self::Drain => "drain",
            Self::Unrecognized(s) => s,
        }
    }

    fn from_wire(s: &str) -> Self {
        match s {
            "target_identity" => Self::TargetIdentity,
            "cpu_bsp_abi" => Self::CpuBspAbi,
            "generations" => Self::Generations,
            "signature_policy" => Self::SignaturePolicy,
            "resources" => Self::Resources,
            "drain" => Self::Drain,
            other => Self::Unrecognized(other.to_owned()),
        }
    }
}

impl Serialize for PlanCheckName {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PlanCheckName {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Self::from_wire(&s))
    }
}

/// A plan check's outcome: a closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanCheckResult {
    Pass,
    Fail,
}

/// Largest `detail`, in UTF-8 bytes.
pub const PLAN_CHECK_DETAIL_MAX: usize = 1024;

/// One plan check. `detail` is omitted when empty, at most 1024 bytes, and never carries a secret (INV-MGT-13).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCheck {
    pub name: PlanCheckName,
    pub result: PlanCheckResult,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "bounded_detail"
    )]
    pub detail: Option<String>,
}

fn bounded_detail<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let s = String::deserialize(d)?;
    if s.len() > PLAN_CHECK_DETAIL_MAX {
        return Err(serde::de::Error::custom("detail is longer than 1024 bytes"));
    }
    // an empty detail is omitted on the wire, so it reads back as absent
    Ok((!s.is_empty()).then_some(s))
}

/// A `u64` as a canonical decimal string: digits only, no sign, no leading zero (`"0"` itself allowed).
mod decimal_u64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        let canonical = !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'));
        if !canonical {
            return Err(serde::de::Error::custom("not a canonical decimal string"));
        }
        s.parse::<u64>()
            .map_err(|_| serde::de::Error::custom("decimal out of u64 range"))
    }
}

// ---- slice 3b: the core-upgrade resource (SEAM-17 §3.15; nv-stx rulings Q1-Q4 of 2 November 2026)

/// `meta.kind` of every core-upgrade resource (Q2).
pub const CORE_UPGRADE_KIND: &str = "core_upgrade";

/// `GET /v1/system/upgrades/{upgrade_id}`: the management projection of SEAM-19 §3.18's `CoreUpgrade` record.
///
/// `ResourceMeta` is flattened into the object (Q1, SEAM-17 §3.4), so no field here may share a name with one of its
/// members. A response type reads tolerantly: unknown members are ignored and never re-emitted. The cross-field
/// rules a server must never break are [`Self::check`], run after decoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeView {
    #[serde(flatten)]
    pub meta: ResourceMeta,
    /// SEAM-19 `CoreUpgrade.upgrade_id`; `meta.id` is its text form.
    pub upgrade_id: OperationId,
    pub request: UpgradePlanRequest,
    /// Its wire value is also `meta.lifecycle_state` (Q2).
    pub state: CoreUpgradeState,
    /// Equals `state.boundary_passed()`.
    pub unsafe_boundary_passed: bool,
    pub checks: Vec<PlanCheck>,
    /// The loaded core when the plan was made, and the staged one (Q4: SEAM-02 §3.7b).
    pub from_digest: ArtifactDigest,
    pub to_digest: ArtifactDigest,
    /// What the new core reported after the restart; omitted until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_digest_after_restart: Option<ArtifactDigest>,
    /// Present exactly in `failed_before_boundary`, `failed_after_boundary` and `activation_uncertain` (Q3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Problem>,
    /// Development artifacts are labelled (PDE §3 L62).
    pub signature_status: String,
    pub provenance_status: String,
}

/// A cross-field rule an `UpgradeView` breaks (a server must never send one; a client may report it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewInconsistent {
    /// `meta.kind` is not `core_upgrade`.
    Kind,
    /// `meta.id` is not `upgrade_id`'s text form.
    Id,
    /// `meta.lifecycle_state` is not `state`'s wire value.
    LifecycleState,
    /// `unsafe_boundary_passed` disagrees with `state`.
    Boundary,
    /// `request.artifact_kind` is not `core`.
    ArtifactKind,
    /// A failed or uncertain state without `failure`, or `failure` in any other state.
    FailurePresence,
    /// `activation_uncertain` whose `failure` is not an `outcome_unknown` problem with `effect: unknown` and
    /// `reconcile {operation, upgrade_id}`.
    UncertainOutcome,
}

impl UpgradeView {
    /// The rules of SEAM-17 §3.15 (and Q1-Q3) that the field types cannot express.
    pub fn check(&self) -> Result<(), ViewInconsistent> {
        if self.meta.kind.as_str() != CORE_UPGRADE_KIND {
            return Err(ViewInconsistent::Kind);
        }
        let id = self.upgrade_id.to_string();
        if self.meta.id != id {
            return Err(ViewInconsistent::Id);
        }
        if self.meta.lifecycle_state != self.state.as_str() {
            return Err(ViewInconsistent::LifecycleState);
        }
        if self.unsafe_boundary_passed != self.state.boundary_passed() {
            return Err(ViewInconsistent::Boundary);
        }
        if self.request.artifact_kind != ArtifactKind::Core {
            return Err(ViewInconsistent::ArtifactKind);
        }
        use CoreUpgradeState as S;
        let needs_failure = matches!(
            self.state,
            S::FailedBeforeBoundary | S::FailedAfterBoundary | S::ActivationUncertain
        );
        if needs_failure != self.failure.is_some() {
            return Err(ViewInconsistent::FailurePresence);
        }
        // An uncertain activation is reported as unknown, to be reconciled by the operation (the SEAM-20 §3.17 rule),
        // never as success or failure
        // SEAM-17 INV-MGT-17: the outcome after the unsafe boundary is established by the loaded digest, never assumed
        if self.state == S::ActivationUncertain {
            let ok = self.failure.as_ref().is_some_and(|p| {
                // the kind is outcome_unknown, not merely some kind with an unknown effect (`internal` can carry
                // one, SEAM-20 §3.17); compared with the generated public code, never a literal (SEAM-17 0.11)
                p.code == ErrorKind::OutcomeUnknown.public_code()
                    && p.effect == Effect::Unknown
                    && p.reconcile
                        .as_ref()
                        .is_some_and(|r| r.kind == ProblemReconcileKind::Operation && r.id == id)
            });
            if !ok {
                return Err(ViewInconsistent::UncertainOutcome);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
// the crate denies indexing for parsers of untrusted bytes (SEAM-01 §3.11); these tests index literal JSON fixtures
// they build, where a panic is a test failure
#[allow(clippy::indexing_slicing)]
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

    /// A plan request in SEAM-17 §3.15's JSON spelling (literal, not produced by this code).
    fn request_json(kind: &str, drain: &str) -> String {
        format!(
            r#"{{"artifact_kind":"{kind}","staged_artifact_digest":"sha256:{d}","expected_core_generation":"7","expected_config_generation":"12","expected_development_epoch":"3","drain":{drain}}}"#,
            d = "ab".repeat(32)
        )
    }

    #[test]
    fn ct_mgt_71_plan_request_round_trip() {
        // PRESERVE: both drain forms, every field in its §3.15 form, and the round trip is byte-identical
        for drain in [
            r#"{"mode":"required","deadline_s":300}"#,
            r#"{"mode":"not_required"}"#,
        ] {
            let text = request_json("core", drain);
            let r: UpgradePlanRequest = serde_json::from_str(&text).unwrap();
            assert_eq!(r.validate(), Ok(()));
            assert_eq!(r.expected_core_generation, 7);
            assert_eq!(serde_json::to_string(&r).unwrap(), text);
        }
        let r: UpgradePlanRequest = serde_json::from_str(&request_json(
            "core",
            r#"{"mode":"required","deadline_s":1}"#,
        ))
        .unwrap();
        assert_eq!(r.drain, DrainPolicy::Required { deadline_s: 1 });
    }

    #[test]
    fn ct_mgt_71_plan_request_refusals() {
        // DENY at validation: a non-core kind, and a zero deadline (field error drain.deadline_s)
        let plugin: UpgradePlanRequest =
            serde_json::from_str(&request_json("plugin", r#"{"mode":"not_required"}"#)).unwrap();
        assert_eq!(plugin.validate().unwrap_err().field, "artifact_kind");
        let zero: UpgradePlanRequest = serde_json::from_str(&request_json(
            "core",
            r#"{"mode":"required","deadline_s":0}"#,
        ))
        .unwrap();
        assert_eq!(zero.validate().unwrap_err().field, "drain.deadline_s");
        // DENY at decode: unknown fields, an unknown mode, a missing deadline, numbers for generations, a non-canonical
        // decimal, an unknown kind
        let core_nr = request_json("core", r#"{"mode":"not_required"}"#);
        let bad = [
            core_nr.replacen('{', r#"{"extra":1,"#, 1),
            request_json("core", r#"{"mode":"not_required","deadline_s":5}"#),
            request_json("core", r#"{"mode":"maybe"}"#),
            request_json("core", r#"{"mode":"required"}"#),
            core_nr.replace(
                r#""expected_core_generation":"7""#,
                r#""expected_core_generation":7"#,
            ),
            core_nr.replace(
                r#""expected_core_generation":"7""#,
                r#""expected_core_generation":"07""#,
            ),
            core_nr.replace(
                r#""expected_config_generation":"12""#,
                r#""expected_config_generation":12"#,
            ),
            request_json("kernel", r#"{"mode":"not_required"}"#),
        ];
        for b in &bad {
            assert!(
                serde_json::from_str::<UpgradePlanRequest>(b).is_err(),
                "{b}"
            );
        }
    }

    #[test]
    fn ct_mgt_71_plan_checks() {
        // PRESERVE: every registered name, both results, detail present and absent
        for name in PLAN_CHECK_NAMES {
            for result in ["pass", "fail"] {
                let text = format!(r#"{{"name":"{name}","result":"{result}"}}"#);
                let c: PlanCheck = serde_json::from_str(&text).unwrap();
                assert!(!matches!(c.name, PlanCheckName::Unrecognized(_)), "{name}");
                assert_eq!(serde_json::to_string(&c).unwrap(), text);
            }
        }
        let with = r#"{"name":"drain","result":"fail","detail":"role nv-stx-storage did not drain in 300 s"}"#;
        let c: PlanCheck = serde_json::from_str(with).unwrap();
        assert_eq!(serde_json::to_string(&c).unwrap(), with);
        // a client tolerates an unknown name, and keeps it
        let c: PlanCheck =
            serde_json::from_str(r#"{"name":"thermal_budget","result":"pass"}"#).unwrap();
        assert_eq!(c.name, PlanCheckName::Unrecognized("thermal_budget".into()));
        // an empty detail is the omitted form
        let c: PlanCheck =
            serde_json::from_str(r#"{"name":"drain","result":"pass","detail":""}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"name":"drain","result":"pass"}"#
        );
        // DENY: an unknown result, an unknown field, a detail over 1024 bytes (1024 itself accepted)
        let long = |n: usize| {
            format!(
                r#"{{"name":"drain","result":"fail","detail":"{}"}}"#,
                "x".repeat(n)
            )
        };
        assert!(serde_json::from_str::<PlanCheck>(&long(1024)).is_ok());
        for b in [
            r#"{"name":"drain","result":"skipped"}"#.to_owned(),
            r#"{"name":"drain","result":"pass","why":"x"}"#.to_owned(),
            long(1025),
        ] {
            assert!(serde_json::from_str::<PlanCheck>(&b).is_err(), "{b}");
        }
    }

    // ---- slice 3b: UpgradeView

    const OP: &str = "op_01jbx7q8m2a0n5v3k9t4c6h1pz";

    /// A core-upgrade resource in SEAM-17 §3.4/§3.15's JSON (flattened meta), written literally.
    fn view_json(
        state: &str,
        boundary: bool,
        failure: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut v = serde_json::json!({
            "id": OP,
            "kind": "core_upgrade",
            "parents": [{"kind": "node", "id": "nd_0d6x3k9qv1n4h8t2r7m5w0yb6c"}],
            "authority_scope": "node",
            "authority_id": "nd_0d6x3k9qv1n4h8t2r7m5w0yb6c",
            "revision": "17",
            "lifecycle_state": state,
            "created_at": "2026-11-02T10:00:00.123Z",
            "updated_at": "2026-11-02T10:00:05.000Z",
            "links": [{"rel": "self", "href": format!("/v1/system/upgrades/{OP}")}],
            "permitted_actions": ["mgmt:system.upgrades.cancel"],
            "upgrade_id": OP,
            "request": serde_json::from_str::<serde_json::Value>(&request_json("core", r#"{"mode":"not_required"}"#)).unwrap(),
            "state": state,
            "unsafe_boundary_passed": boundary,
            "checks": [{"name": "generations", "result": "pass"}],
            "from_digest": format!("sha256:{}", "11".repeat(32)),
            "to_digest": format!("sha256:{}", "ab".repeat(32)),
            "signature_status": "not_required_development",
            "provenance_status": "unverified"
        });
        if let Some(f) = failure {
            v["failure"] = f;
        }
        v
    }

    fn uncertain_problem(reconcile_id: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "urn:nv-stx:problem:outcome_unknown", "title": "Outcome unknown", "status": 500,
            "code": "outcome_unknown", "detail": "The upgrade outcome is being reconciled.",
            "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": {"class": "reconcile"}, "effect": "unknown",
            "reconcile": {"kind": "operation", "id": reconcile_id}
        })
    }

    fn failed_problem() -> serde_json::Value {
        serde_json::json!({
            "type": "urn:nv-stx:problem:validation_failed", "title": "Validation failed", "status": 422,
            "code": "validation_failed", "detail_code": "DEP_TARGET_MISMATCH",
            "detail": "The staged core does not match this node's target.",
            "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": {"class": "after_change"}, "effect": "none"
        })
    }

    fn decode(v: &serde_json::Value) -> UpgradeView {
        serde_json::from_value(v.clone()).unwrap()
    }

    #[test]
    fn ct_mgt_72_upgrade_view_states_round_trip() {
        // PRESERVE: one view per state class, each consistent and byte-identical after a round trip
        let mut completed = view_json("completed", true, None);
        completed["loaded_digest_after_restart"] =
            serde_json::json!(format!("sha256:{}", "ab".repeat(32)));
        for v in [
            view_json("planned", false, None),
            view_json("installing", true, None),
            completed,
            view_json("failed_before_boundary", false, Some(failed_problem())),
            view_json("failed_after_boundary", true, Some(failed_problem())),
            view_json("activation_uncertain", true, Some(uncertain_problem(OP))),
        ] {
            let view = decode(&v);
            assert_eq!(view.check(), Ok(()), "{}", v["state"]);
            assert_eq!(serde_json::to_value(&view).unwrap(), v);
        }
        // tolerant read: an unknown member is ignored and not re-emitted
        let mut extra = view_json("planned", false, None);
        extra["future_member"] = serde_json::json!(1);
        let back = serde_json::to_value(decode(&extra)).unwrap();
        assert!(back.get("future_member").is_none());
        assert_eq!(back, view_json("planned", false, None));
    }

    /// Q1 collision rule, checked mechanically: the flattened object holds every `ResourceMeta` member and every view
    /// field once, so no view field shares a name with a meta member (a collision would collapse two keys into one).
    #[test]
    fn ct_mgt_72_upgrade_view_fields_never_collide_with_meta() {
        let mut v = view_json("activation_uncertain", true, Some(uncertain_problem(OP)));
        v["loaded_digest_after_restart"] = serde_json::json!(format!("sha256:{}", "ab".repeat(32)));
        v["display_name"] = serde_json::json!("nightly");
        let view = decode(&v);
        let meta_keys: std::collections::BTreeSet<String> = serde_json::to_value(&view.meta)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        let all = serde_json::to_value(&view).unwrap();
        let all_keys: std::collections::BTreeSet<String> =
            all.as_object().unwrap().keys().cloned().collect();
        assert!(meta_keys.is_subset(&all_keys));
        let own: Vec<&String> = all_keys.difference(&meta_keys).collect();
        // UpgradeView declares 11 fields besides `meta`; with every optional one present each must survive as its own
        // key, which it cannot if its name were also a meta member's
        assert_eq!(own.len(), 11, "own fields {own:?}, meta {meta_keys:?}");
    }

    #[test]
    fn ct_mgt_72_upgrade_view_check_refusals() {
        let edit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = view_json("planned", false, None);
            f(&mut v);
            decode(&v).check()
        };
        assert_eq!(
            edit(&|v| v["kind"] = "plugin_installation".into()),
            Err(ViewInconsistent::Kind)
        );
        assert_eq!(
            edit(&|v| v["id"] = "op_01jbx7q8m2a0n5v3k9t4c6h1pa".into()),
            Err(ViewInconsistent::Id)
        );
        assert_eq!(
            edit(&|v| v["lifecycle_state"] = "started".into()),
            Err(ViewInconsistent::LifecycleState)
        );
        assert_eq!(
            edit(&|v| v["unsafe_boundary_passed"] = true.into()),
            Err(ViewInconsistent::Boundary)
        );
        assert_eq!(
            edit(&|v| v["request"]["artifact_kind"] = "plugin".into()),
            Err(ViewInconsistent::ArtifactKind)
        );
        assert_eq!(
            edit(&|v| v["failure"] = failed_problem()),
            Err(ViewInconsistent::FailurePresence)
        );
        // a failed state without its failure
        assert_eq!(
            decode(&view_json("failed_after_boundary", true, None)).check(),
            Err(ViewInconsistent::FailurePresence)
        );
        // an uncertain activation reported as a plain failure, or reconciled by another operation
        assert_eq!(
            decode(&view_json(
                "activation_uncertain",
                true,
                Some(failed_problem())
            ))
            .check(),
            Err(ViewInconsistent::UncertainOutcome)
        );
        assert_eq!(
            decode(&view_json(
                "activation_uncertain",
                true,
                Some(uncertain_problem("op_01jbx7q8m2a0n5v3k9t4c6h1pa"))
            ))
            .check(),
            Err(ViewInconsistent::UncertainOutcome)
        );
        // an unknown effect from another kind (`internal`, SEAM-20 §3.17), reconciled by this operation, is still
        // not the uncertain outcome (SEAM-17 0.11; nv-stx's follow-up to #428): only the kind (`code`, with its
        // `type` and `title`) differs from the PRESERVE fixture
        let pass = view_json("activation_uncertain", true, None);
        let mut internal = uncertain_problem(pass["id"].as_str().unwrap());
        internal["type"] = serde_json::json!("urn:nv-stx:problem:internal");
        internal["title"] = serde_json::json!("Internal error");
        internal["code"] = serde_json::json!("internal");
        assert_eq!(
            decode(&view_json("activation_uncertain", true, Some(internal))).check(),
            Err(ViewInconsistent::UncertainOutcome)
        );
        // PRESERVE twin: the same view with the outcome_unknown fixture passes, so the refusal above is the kind alone
        assert_eq!(
            decode(&view_json(
                "activation_uncertain",
                true,
                Some(uncertain_problem(pass["id"].as_str().unwrap()))
            ))
            .check(),
            Ok(())
        );
        // strict member types still refuse at decode
        for (k, bad) in [
            ("to_digest", serde_json::json!("sha256:AB")),
            ("state", serde_json::json!("halfway")),
            ("revision", serde_json::json!(17)),
        ] {
            let mut v = view_json("planned", false, None);
            v[k] = bad;
            assert!(serde_json::from_value::<UpgradeView>(v).is_err(), "{k}");
        }
    }
}
