//! Core upgrade states (SEAM-17 §3.15, the management projection of SEAM-19 §3.18's `CoreUpgrade` record).
//!
//! WP-D1-03 task 2 slice 1: the state set with its wire values and the transition table, pure and host-independent.
//! The create route (none → `planned`, WP-D0-07 task 6), the journal record `0x8041`, the updater and the
//! reconciliation by loaded digest (WP-D1-03 tasks 3-4) use this machine; they are not here.
//! Slice 2: the JSON wire form, the SEAM-17 snake_case string, with every other value refused.

//! Slice 3a: `UpgradePlanRequest`, `DrainPolicy` and `PlanCheck` (SEAM-17 0.8 §3.15 JSON).
//! Slice 3b: `UpgradeView`, the resource, with its `ResourceMeta` flattened (nv-stx rulings Q1-Q4, 2 November 2026).
//! Slice 4b: `plan_checks()`, the six plan checks over SEAM-19 §3.15's steps 1-14 (nv-stx rulings Q1-Q8).

use crate::Problem;
use crate::config::DesiredGeneration;
use crate::meta::ResourceMeta;
use nv_stx_errors::map::problem::ProblemReconcileKind;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::OperationId;
use nv_stx_types::{ArtifactDigest, ArtifactKind, ServiceRole};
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
    /// `from_digest`'s artifact is gone and the loaded core verifies: the record settles on the loaded core.
    // q134 (XO 22 Nov): settled by the product, no operator step
    SupersededByLoaded,
}

/// Every state, in SEAM-19 §3.18's declaration order.
pub const ALL_STATES: [CoreUpgradeState; 13] = [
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
    CoreUpgradeState::SupersededByLoaded,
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
            Self::SupersededByLoaded => "superseded_by_loaded",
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
                | Self::SupersededByLoaded
        )
    }

    /// No transition leaves a terminal (settled) state. The one list is SEAM-19's
    /// `nv_stx_config::upgrade_record::StateCode::is_settled`, read through the shared wire name. `activation_uncertain`
    /// and `failed_after_boundary` are not terminal: the agent settles them by itself ([`reconcile`] R8).
    // q134 (XO 22 Nov): settled by the product, no operator step
    pub fn is_terminal(self) -> bool {
        nv_stx_config::upgrade_record::StateCode::ALL
            .into_iter()
            .find(|c| c.name() == self.as_str())
            .is_some_and(nv_stx_config::upgrade_record::StateCode::is_settled)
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
    /// The record moves to `reverted_uncommitted`: the core loaded after a restart is `from_digest`. Since q134 the
    /// agent applies it by itself (reconcile R8), after its own reinstall of `from_artifact` through the updater or
    /// when the card already runs it; the name is kept from OD-DEP-03's operator request, which q134 supersedes.
    OperatorRevert,
    /// `from_digest`'s artifact is gone and the loaded core verifies as an accepted signed core: the record settles on
    /// the loaded core ([`supersede`]).
    LoadedSupersedes,
}

/// Every event, in table order.
pub const ALL_EVENTS: [UpgradeEvent; 12] = [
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
    UpgradeEvent::LoadedSupersedes,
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
        // SEAM-19 INV-DEP-21: completion only from the new core's loaded digest, never from upload or restart success;
        // q134 (XO 22 Nov): settled by the product, no operator step (L == to and a ready gate, reconcile R8 (a))
        (S::Committing | S::ActivationUncertain | S::FailedAfterBoundary, E::Committed) => {
            Ok(S::Completed)
        }
        (S::Restarting | S::Committing, E::OutcomeUncertain) => Ok(S::ActivationUncertain),
        (S::Restarting | S::Committing, E::NewCoreFailed) => Ok(S::FailedAfterBoundary),
        (S::Planned | S::Started | S::Draining, E::RecheckOrDrainFailed) => {
            Ok(S::FailedBeforeBoundary)
        }
        (S::Planned | S::Started | S::Draining, E::Cancel) => Ok(S::Cancelled),
        // SEAM-17 INV-MGT-17: no cancel once the unsafe boundary is passed
        (s, E::Cancel) if s.boundary_passed() && !s.is_terminal() => Err(Refused::NotCancellable),
        // SEAM-19 INV-DEP-48: OD-DEP-03's "only an operator reinstalls from_artifact" is superseded by q134 for these two
        // states; q134 (XO 22 Nov): settled by the product, no operator step (L == from, reconcile R8 (c))
        (S::ActivationUncertain | S::FailedAfterBoundary, E::OperatorRevert) => {
            Ok(S::RevertedUncommitted)
        }
        // q134 (XO 22 Nov): settled by the product, no operator step (from's artifact gone, L verifies; [`supersede`])
        (S::ActivationUncertain | S::FailedAfterBoundary, E::LoadedSupersedes) => {
            Ok(S::SupersededByLoaded)
        }
        _ => Err(Refused::InvalidTransition),
    }
}

// ---- WP-D1-03 task 4: reconciliation after a restart (SEAM-17 0.13 §3.15; SEAM-19 0.25 §3.18.2, INV-DEP-63)

/// SEAM-19 §6: the agent restarted before the unsafe boundary (§3.18.2 R1).
pub const DEP_UPGRADE_INTERRUPTED: &str = "DEP_UPGRADE_INTERRUPTED";
/// SEAM-19 §6: after the boundary the loaded digest is known and is not `to_digest` (§3.18.2 R4, R6).
pub const DEP_LOADED_DIGEST_MISMATCH: &str = "DEP_LOADED_DIGEST_MISMATCH";
/// SEAM-19 §6: as [`DEP_LOADED_DIGEST_MISMATCH`], and the updater's step journal never reached "installed" (§3.18.2 R4).
pub const DEP_INSTALL_INCOMPLETE: &str = "DEP_INSTALL_INCOMPLETE";

/// The running core's artifact digest, as the agent measured it at start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loaded {
    /// The executable's SHA-256 mapped through the installed release record to this artifact digest.
    Known([u8; 32]),
    /// The mapping failed: what is running cannot be determined.
    Unknown,
}

/// Management readiness within SEAM-19 `health_gate_s`, measured from the first entry into `committing`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Management-ready within the gate.
    Ready,
    /// The gate expired without readiness.
    Expired,
    /// Not ready yet, and the gate is still open.
    Pending,
}

/// What the agent knows at start, after journal replay (SEAM-19 §3.18.2 "Inputs").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconcileInputs {
    /// The `0x8041` record's state.
    pub state: CoreUpgradeState,
    /// The record's `to_digest`.
    pub to: [u8; 32],
    /// The record's `from_digest`.
    pub from: [u8; 32],
    /// The running core's artifact digest.
    pub loaded: Loaded,
    /// `nv-stx-updater.service` is still running.
    pub updater_active: bool,
    /// The updater's step journal reached "installed".
    pub reached_installed: bool,
    /// Read only in `committing`.
    pub gate: Gate,
    /// R8 (c) for a bootstrap `from` (XO ruling on #3905's MAJOR): `from` is the all-zero bootstrap sentinel, a
    /// `0x0044 CoreUpgradeFromFingerprint` names this upgrade, and the running agent executable's SHA-256 (hashed at
    /// this process's start) equals its `from_exe_sha256`. Read only in the two R8 states, with `loaded` unknown and
    /// `from` all zero; it stands for "L == from" there and never supplies a digest.
    pub from_fingerprint_matches: bool,
}

/// The result of [`reconcile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reconciliation {
    /// No decision yet: reconcile again when an input changes (the updater ends, the gate resolves).
    Defer,
    /// The record is settled; it stays as it is.
    NoOp,
    /// Apply `events` through [`next`] (they end in `state`), then record `dep_code` and `loaded`.
    Resolve {
        /// The §3.15 events, in order.
        events: Vec<UpgradeEvent>,
        /// The state they reach.
        state: CoreUpgradeState,
        /// Present exactly in `failed_before_boundary` and `failed_after_boundary`.
        dep_code: Option<&'static str>,
        /// The loaded digest the record keeps (key 11).
        loaded: Option<[u8; 32]>,
    },
    /// R8 (d): reinstall `from_digest`'s kept artifact through the same updater path an upgrade uses. The record stays
    /// as it is: the restart after the reinstall finds L == `from` and settles it under R8 (c). When the artifact is
    /// not available the agent applies [`supersede`] instead.
    // q134 (XO 22 Nov): settled by the product, no operator step
    Revert,
}

/// R8's fallback when [`Reconciliation::Revert`] cannot run because `from_digest`'s artifact is gone: a loaded core
/// that verifies as an accepted signed core (`loaded_accepted`, the verification a plan or start applies to a core)
/// settles the record `superseded_by_loaded` with key 11 = L; otherwise nothing changes (`NoOp`: the card is not
/// running a trusted core, and the record stays unsettled with its DEP code). Pure; only for the two R8 states.
// q134 (XO 22 Nov): settled by the product, no operator step
pub fn supersede(i: &ReconcileInputs, loaded_accepted: bool) -> Reconciliation {
    match (i.state, i.loaded) {
        (
            CoreUpgradeState::ActivationUncertain | CoreUpgradeState::FailedAfterBoundary,
            Loaded::Known(l),
        ) if loaded_accepted => Reconciliation::Resolve {
            events: vec![UpgradeEvent::LoadedSupersedes],
            state: CoreUpgradeState::SupersededByLoaded,
            dep_code: None,
            loaded: Some(l),
        },
        _ => Reconciliation::NoOp,
    }
}

/// Reconcile an interrupted core upgrade by the digest actually loaded: SEAM-19 §3.18.2's table, first match wins.
/// Pure; the agent applies the result. Never completes without L == `to` and a ready gate. R8 (q134) settles
/// `activation_uncertain` and `failed_after_boundary` by themselves: (a) L == `to` with a ready gate completes, (b)
/// with a pending gate defers, (c) L == `from` is `reverted_uncommitted` with nothing reinstalled (for an all-zero
/// bootstrap `from`: L unknown and [`ReconcileInputs::from_fingerprint_matches`], with no loaded digest), and (d) anything
/// else (another or an unknown L, or L == `to` with the gate expired) asks for [`Reconciliation::Revert`].
pub fn reconcile(i: &ReconcileInputs) -> Reconciliation {
    use CoreUpgradeState as S;
    use UpgradeEvent as E;
    let resolve = |events: Vec<UpgradeEvent>, state, dep_code, loaded| Reconciliation::Resolve {
        events,
        state,
        dep_code,
        loaded,
    };
    // the installing rows replay the restart that already happened (this core is a new process) before the outcome
    let restart = |rest: UpgradeEvent| -> Vec<UpgradeEvent> {
        if i.state == S::Installing {
            vec![E::UpdaterRestart, rest]
        } else {
            vec![rest]
        }
    };
    match i.state {
        // R7: settled (`is_terminal`, SEAM-19's one list); nothing moves them
        S::Completed
        | S::Cancelled
        | S::FailedBeforeBoundary
        | S::RevertedUncommitted
        | S::SupersededByLoaded => Reconciliation::NoOp,
        // R8: q134 (XO 22 Nov): settled by the product, no operator step (OD-DEP-03 superseded for these two states)
        S::ActivationUncertain | S::FailedAfterBoundary => match (i.loaded, i.gate) {
            // (a) SEAM-19 INV-DEP-21 in spirit: completion only from L == to and readiness within this process's gate
            (Loaded::Known(l), Gate::Ready) if l == i.to => {
                resolve(vec![E::Committed], S::Completed, None, Some(l))
            }
            // (b)
            (Loaded::Known(l), Gate::Pending) if l == i.to => Reconciliation::Defer,
            // (c) the card already runs from_digest: nothing of the upgrade is in effect, nothing is reinstalled
            (Loaded::Known(l), _) if l == i.from => resolve(
                vec![E::OperatorRevert],
                S::RevertedUncommitted,
                None,
                Some(l),
            ),
            // (c) for a dpkg-installed bootstrap core (XO ruling on #3905's MAJOR): L is unknown, `from` is the zero
            // sentinel and this process's executable is the one the start fingerprinted, so the card runs `from`:
            // reverted_uncommitted with no loaded digest (an executable hash is never an artifact digest)
            (Loaded::Unknown, _) if i.from_fingerprint_matches && i.from == [0; 32] => {
                resolve(vec![E::OperatorRevert], S::RevertedUncommitted, None, None)
            }
            // (d) another or an unknown L, or L == to with the gate expired: reinstall from_digest
            _ => Reconciliation::Revert,
        },
        // SEAM-19 INV-DEP-63: R1, a restart before the boundary fails at once and is never resumed silently
        S::Planned | S::Started | S::Draining => resolve(
            vec![E::RecheckOrDrainFailed],
            S::FailedBeforeBoundary,
            Some(DEP_UPGRADE_INTERRUPTED),
            None,
        ),
        // SEAM-19 INV-DEP-63: R2, nothing resolves while the updater runs
        S::Installing | S::Restarting if i.updater_active => Reconciliation::Defer,
        S::Installing | S::Restarting => match i.loaded {
            // R3
            Loaded::Known(l) if l == i.to => {
                resolve(restart(E::NewCoreStarted), S::Committing, None, Some(l))
            }
            // R4/R5: the state follows the measured digest; the updater journal only picks the code
            Loaded::Known(l) => resolve(
                restart(E::NewCoreFailed),
                S::FailedAfterBoundary,
                Some(if i.reached_installed {
                    DEP_LOADED_DIGEST_MISMATCH
                } else {
                    DEP_INSTALL_INCOMPLETE
                }),
                Some(l),
            ),
            Loaded::Unknown => resolve(
                restart(E::OutcomeUncertain),
                S::ActivationUncertain,
                None,
                None,
            ),
        },
        S::Committing => match (i.loaded, i.gate) {
            // SEAM-19 INV-DEP-63: R6, completion only from L == to and readiness within the gate
            (Loaded::Known(l), Gate::Ready) if l == i.to => {
                resolve(vec![E::Committed], S::Completed, None, Some(l))
            }
            // an expired gate keeps L == to as evidence, never as a completion
            (Loaded::Known(l), Gate::Expired) if l == i.to => resolve(
                vec![E::OutcomeUncertain],
                S::ActivationUncertain,
                None,
                Some(l),
            ),
            (Loaded::Known(l), Gate::Pending) if l == i.to => Reconciliation::Defer,
            (Loaded::Known(l), _) => resolve(
                vec![E::NewCoreFailed],
                S::FailedAfterBoundary,
                Some(DEP_LOADED_DIGEST_MISMATCH),
                Some(l),
            ),
            (Loaded::Unknown, _) => resolve(
                vec![E::OutcomeUncertain],
                S::ActivationUncertain,
                None,
                None,
            ),
        },
    }
}

/// The `committing` gate for [`ReconcileInputs::gate`] (SEAM-17 0.14 §3.15; SEAM-19 0.26 §3.18.2, INV-DEP-64).
///
/// `started_ms` is the monotonic time at which *this agent process* moved the record into `committing` (R3), and
/// `None` when the process found the record already in `committing`. The start is never persisted, so a restart
/// never gets a fresh gate. Pure: the caller re-evaluates at every readiness change and at the deadline.
pub fn committing_gate(
    started_ms: Option<u64>,
    now_ms: u64,
    health_gate_s: u32,
    ready: bool,
) -> Gate {
    let gate_ms = u64::from(health_gate_s) * 1000; // u32::MAX * 1000 < u64::MAX
    // SEAM-19 INV-DEP-64: no start, a clock that ran backwards, or a passed deadline is expired, never pending
    match started_ms.and_then(|s| now_ms.checked_sub(s)) {
        None => Gate::Expired,
        Some(elapsed) if elapsed > gate_ms => Gate::Expired,
        Some(_) if ready => Gate::Ready,
        Some(_) => Gate::Pending,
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
    /// The node's desired-config generation as `GET /v1/system/config` reports it (XO ruling on SEAM-17, 9 November
    /// 2026): always present (a missing field is refused at decode), a canonical decimal string, and an explicit `"0"`
    /// means "no config applied yet", which matches only a node that has applied none. Every other value is a
    /// SEAM-02 `ConfigGeneration`.
    pub expected_config_generation: DesiredGeneration,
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

/// The core-upgrade collection: `POST` plans, `/{upgrade_id}` reads, `/{upgrade_id}/start` starts (SEAM-17 §3.15).
pub const UPGRADES_PATH: &str = "/v1/system/upgrades";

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

// ---- slice 4b: the six plan checks (SEAM-17 0.12 §3.15 plan-check evaluation; nv-stx rulings Q1-Q8, 2 November 2026)

/// SEAM-19 §3.15 steps the plan checks partition: 1-14. Step 15 (persist) is not a plan check.
pub const VERIFY_STEPS: usize = 14;

/// One SEAM-19 §3.15 step's outcome for the staged core, under the node's persisted mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    Pass,
    /// The step failed with this code (SEAM-19 §3.15, a `DEP_*` code).
    Fail {
        code: String,
    },
    /// Not run: verification stops at the first failure, so every later step is `NotRun`.
    NotRun,
}

/// What the agent knows when it plans (POST) or starts a core upgrade (§3.15 Q1). The verifier's result enters as one
/// typed outcome per step, never as an `nv-stx-package` type (this crate is L1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanFacts {
    /// `steps[n - 1]` is SEAM-19 §3.15 step `n`, run under the node's persisted mode only (SEAM-19 INV-DEP-14).
    pub steps: [StepOutcome; VERIFY_STEPS],
    /// Steps 10-14 passed only because the persisted mode is development (an unsigned or `development_only` core).
    pub development_acceptance: bool,
    /// The node's current values, compared with the request's three expected ones.
    pub loaded_core_generation: u64,
    /// `0` while the node has applied no desired config (`GET /v1/system/config`'s `generation`).
    pub config_generation: DesiredGeneration,
    pub development_epoch: DevelopmentEpoch,
    /// The roles running now; lb, storage and kms are the data roles a `not_required` drain refuses.
    pub running_roles: Vec<ServiceRole>,
}

/// The `plan-check-partition` table of SEAM-17 §3.15: each check with the SEAM-19 §3.15 steps it covers, in §3.15
/// order. Every step 1-14 appears exactly once (CT-MGT-73).
pub const PLAN_CHECK_STEPS: [(&str, &[u8]); 6] = [
    ("target_identity", &[1, 2, 3, 4]),
    ("cpu_bsp_abi", &[5, 6, 7, 9]),
    ("generations", &[]),
    ("signature_policy", &[10, 11, 12, 13, 14]),
    ("resources", &[8]),
    ("drain", &[]),
];

/// The six plan checks, always all six and in §3.15 order. A check fails with a `detail`; a passing one has none.
pub fn plan_checks(req: &UpgradePlanRequest, facts: &PlanFacts) -> Vec<PlanCheck> {
    PLAN_CHECK_STEPS
        .iter()
        .map(|&(wire, steps)| {
            let name = PlanCheckName::from_wire(wire);
            let detail = match name {
                PlanCheckName::TargetIdentity => steps_failure(facts, steps).or_else(|| {
                    // SEAM-17 INV-MGT-16: a non-core artifact never plans through /v1/system/upgrades
                    (req.artifact_kind != ArtifactKind::Core)
                        .then(|| "artifact_kind: core upgrades take only \"core\"".to_owned())
                }),
                PlanCheckName::SignaturePolicy => steps_failure(facts, steps).or_else(|| {
                    // a development acceptance holds only at the epoch the request was made for (§3.15 Q5)
                    (facts.development_acceptance && req.expected_development_epoch != facts.development_epoch)
                        .then(|| {
                            format!(
                                "DEP_MODE_EPOCH_STALE: development acceptance at epoch {}, request for epoch {}",
                                facts.development_epoch, req.expected_development_epoch
                            )
                        })
                }),
                PlanCheckName::Generations => generations_failure(req, facts),
                PlanCheckName::Drain => drain_failure(req, facts),
                PlanCheckName::CpuBspAbi | PlanCheckName::Resources | PlanCheckName::Unrecognized(_) => {
                    steps_failure(facts, steps)
                }
            };
            let result = if detail.is_some() { PlanCheckResult::Fail } else { PlanCheckResult::Pass };
            PlanCheck { name, result, detail: detail.map(bounded) }
        })
        .collect()
}

/// True only for exactly the six registered checks, in §3.15 order, each `pass` (the §3.15 Q8 create and start
/// decision). An unrecognized, missing, duplicated, reordered or failing check is false.
pub fn plan_passes(checks: &[PlanCheck]) -> bool {
    checks.len() == PLAN_CHECK_NAMES.len()
        && checks.iter().zip(PLAN_CHECK_NAMES).all(|(c, n)| {
            c.name == PlanCheckName::from_wire(n) && c.result == PlanCheckResult::Pass
        })
}

/// The first of `steps` that did not pass, as a detail; `None` when all passed. Fails closed: a step that did not run,
/// or a step number outside 1-14, fails the check.
fn steps_failure(facts: &PlanFacts, steps: &[u8]) -> Option<String> {
    for &n in steps {
        let outcome = usize::from(n)
            .checked_sub(1)
            .and_then(|i| facts.steps.get(i));
        match outcome {
            Some(StepOutcome::Pass) => {}
            Some(StepOutcome::Fail { code }) => return Some(format!("{code} (SEAM-19 step {n})")),
            Some(StepOutcome::NotRun) => {
                let stopped = facts
                    .steps
                    .iter()
                    .zip(1u8..)
                    .find(|(o, _)| matches!(o, StepOutcome::Fail { .. }))
                    .map(|(_, k)| k);
                return Some(match stopped {
                    Some(k) => format!("not evaluated: verification stopped at step {k}"),
                    None => format!("not evaluated: step {n} did not run"),
                });
            }
            None => return Some(format!("not evaluated: no SEAM-19 step {n}")),
        }
    }
    None
}

fn generations_failure(req: &UpgradePlanRequest, facts: &PlanFacts) -> Option<String> {
    let mut differ = Vec::new();
    if req.expected_core_generation != facts.loaded_core_generation {
        differ.push(format!(
            "expected_core_generation: expected {}, current {}",
            req.expected_core_generation, facts.loaded_core_generation
        ));
    }
    if req.expected_config_generation != facts.config_generation {
        differ.push(format!(
            "expected_config_generation: expected {}, current {}",
            req.expected_config_generation.get(),
            facts.config_generation.get()
        ));
    }
    if req.expected_development_epoch != facts.development_epoch {
        differ.push(format!(
            "expected_development_epoch: expected {}, current {}",
            req.expected_development_epoch, facts.development_epoch
        ));
    }
    (!differ.is_empty()).then(|| differ.join("; "))
}

fn drain_failure(req: &UpgradePlanRequest, facts: &PlanFacts) -> Option<String> {
    if !matches!(req.drain, DrainPolicy::NotRequired {}) {
        return None;
    }
    // the data roles in a fixed order, each named once
    let running: Vec<&str> = [
        (ServiceRole::Lb, "lb"),
        (ServiceRole::Storage, "storage"),
        (ServiceRole::Kms, "kms"),
    ]
    .into_iter()
    .filter(|(r, _)| facts.running_roles.contains(r))
    .map(|(_, s)| s)
    .collect();
    (!running.is_empty()).then(|| format!("data roles running: {}", running.join(", ")))
}

/// Cuts a detail to at most [`PLAN_CHECK_DETAIL_MAX`] bytes, at a char boundary.
fn bounded(mut s: String) -> String {
    if s.len() > PLAN_CHECK_DETAIL_MAX {
        let mut end = PLAN_CHECK_DETAIL_MAX;
        while !s.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        s.truncate(end);
    }
    s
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
    const TABLE: [(S, E, S); 23] = [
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
        // q134 (XO 22 Nov): settled by the product, no operator step
        (S::ActivationUncertain, E::Committed, S::Completed),
        (S::FailedAfterBoundary, E::Committed, S::Completed),
        (
            S::ActivationUncertain,
            E::LoadedSupersedes,
            S::SupersededByLoaded,
        ),
        (
            S::FailedAfterBoundary,
            E::LoadedSupersedes,
            S::SupersededByLoaded,
        ),
    ];

    #[test]
    fn ct_mgt_17_wire_values_are_seam_17s() {
        // the list as SEAM-17 §3.15 prints it, plus q134's superseded_by_loaded (XO 22 November 2026)
        let wire = "planned, started, draining, installing, restarting, committing, completed, cancelled, \
                    failed_before_boundary, activation_uncertain, failed_after_boundary, reverted_uncommitted, \
                    superseded_by_loaded";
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
        // SEAM-19 INV-DEP-21: one event into completed, the loaded digest's commit (q134 adds the two R8 states' self-settle)
        let mut done: Vec<_> = into(S::Completed).collect();
        done.sort_by_key(|(s, _, _)| s.as_str());
        assert_eq!(
            done,
            [
                &(S::ActivationUncertain, E::Committed, S::Completed),
                &(S::Committing, E::Committed, S::Completed),
                &(S::FailedAfterBoundary, E::Committed, S::Completed)
            ]
        );
        // reverted_uncommitted only through the revert event (q134: applied by the agent, L == from)
        assert!(into(S::RevertedUncommitted).all(|(_, e, _)| *e == E::OperatorRevert));
        assert!(into(S::SupersededByLoaded).all(|(_, e, _)| *e == E::LoadedSupersedes));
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

    /// XO ruling on SEAM-17 (9 November 2026): `expected_config_generation` must be present, and an explicit `"0"` is
    /// "no config applied yet". ALLOW: `"0"` decodes as 0 and re-encodes as `"0"` byte for byte (the console's echo is
    /// representable). DENY: a missing field, `null`, a number, `"00"` and `"-1"` are refused at decode.
    #[test]
    fn expected_config_generation_is_present_and_zero_is_explicit() {
        let text = request_json("core", r#"{"mode":"not_required"}"#).replace(
            r#""expected_config_generation":"12""#,
            r#""expected_config_generation":"0""#,
        );
        let r: UpgradePlanRequest = serde_json::from_str(&text).unwrap();
        assert_eq!(r.expected_config_generation.get(), 0);
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(serde_json::to_string(&r).unwrap(), text);
        for bad in [
            text.replace(r#""expected_config_generation":"0","#, ""),
            text.replace(
                r#""expected_config_generation":"0""#,
                r#""expected_config_generation":null"#,
            ),
            text.replace(
                r#""expected_config_generation":"0""#,
                r#""expected_config_generation":0"#,
            ),
            text.replace(
                r#""expected_config_generation":"0""#,
                r#""expected_config_generation":"00""#,
            ),
            text.replace(
                r#""expected_config_generation":"0""#,
                r#""expected_config_generation":"-1""#,
            ),
        ] {
            assert_ne!(bad, text);
            assert!(
                serde_json::from_str::<UpgradePlanRequest>(&bad).is_err(),
                "{bad}"
            );
        }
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

    // ---- CT-MGT-73: the plan checks (SEAM-17 0.12 §3.15 plan-check evaluation)

    const NOT_REQUIRED: &str = r#"{"mode":"not_required"}"#;
    const REQUIRED: &str = r#"{"mode":"required","deadline_s":300}"#;

    fn req(kind: &str, drain: &str) -> UpgradePlanRequest {
        serde_json::from_str(&request_json(kind, drain)).unwrap()
    }

    /// A verified core whose node matches `request_json`'s expected values (core 7, config 12, epoch 3), with only the
    /// agent running.
    fn verified() -> PlanFacts {
        PlanFacts {
            steps: std::array::from_fn(|_| StepOutcome::Pass),
            development_acceptance: false,
            loaded_core_generation: 7,
            config_generation: DesiredGeneration::new(12),
            development_epoch: DevelopmentEpoch::new(3).unwrap(),
            running_roles: vec![ServiceRole::Agent],
        }
    }

    fn detail_of<'a>(checks: &'a [PlanCheck], name: &str) -> Option<&'a str> {
        checks
            .iter()
            .find(|c| c.name.as_str() == name)
            .and_then(|c| c.detail.as_deref())
    }

    /// The `plan-check-partition` table parsed from the SEAM-17 document: the contract text, an oracle independent of
    /// `PLAN_CHECK_STEPS`. Exactly six rows between unique markers, or the test fails (never a vacuous pass).
    fn doc_partition() -> Vec<(String, Vec<u8>)> {
        let doc = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../PLANS/architecture/seams/SEAM-17-management-api.md"
        ))
        .unwrap();
        let (start, end) = (
            "<!-- plan-check-partition:start -->",
            "<!-- plan-check-partition:end -->",
        );
        assert_eq!(
            (doc.matches(start).count(), doc.matches(end).count()),
            (1, 1),
            "partition markers"
        );
        let body = doc.split(start).nth(1).unwrap().split(end).next().unwrap();
        let rows: Vec<(String, Vec<u8>)> = body
            .lines()
            .filter(|l| l.starts_with("| `"))
            .map(|l| {
                let cells: Vec<&str> = l.split('|').map(str::trim).collect();
                let steps = match cells[2] {
                    "none" => vec![],
                    s => s.split(',').map(|n| n.trim().parse().unwrap()).collect(),
                };
                (cells[1].trim_matches('`').to_owned(), steps)
            })
            .collect();
        assert_eq!(rows.len(), 6, "the partition table has exactly six rows");
        rows
    }

    #[test]
    fn ct_mgt_73_partition_matches_the_seam_and_covers_steps_1_to_14() {
        let doc = doc_partition();
        let code: Vec<(String, Vec<u8>)> = PLAN_CHECK_STEPS
            .iter()
            .map(|(n, s)| ((*n).to_owned(), s.to_vec()))
            .collect();
        assert_eq!(doc, code, "SEAM-17 §3.15 table vs PLAN_CHECK_STEPS");
        let names: Vec<&str> = doc.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, PLAN_CHECK_NAMES, "§3.15 order");
        let mut all: Vec<u8> = doc.iter().flat_map(|(_, s)| s.iter().copied()).collect();
        all.sort_unstable();
        assert_eq!(
            all,
            (1u8..=14).collect::<Vec<_>>(),
            "every step 1-14 exactly once"
        );
    }

    #[test]
    fn ct_mgt_73_all_six_pass_on_a_verified_core() {
        let checks = plan_checks(&req("core", NOT_REQUIRED), &verified());
        let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, PLAN_CHECK_NAMES);
        assert!(
            checks
                .iter()
                .all(|c| c.result == PlanCheckResult::Pass && c.detail.is_none()),
            "{checks:?}"
        );
        assert!(plan_passes(&checks));
        // a development acceptance at the request's epoch
        let mut f = verified();
        f.development_acceptance = true;
        assert!(plan_passes(&plan_checks(&req("core", NOT_REQUIRED), &f)));
        // a required drain with every data role running
        let mut f = verified();
        f.running_roles = vec![ServiceRole::Lb, ServiceRole::Storage, ServiceRole::Kms];
        assert!(plan_passes(&plan_checks(&req("core", REQUIRED), &f)));
    }

    #[test]
    fn ct_mgt_73_first_failing_step_fails_its_check_and_later_checks_are_not_evaluated() {
        let doc = doc_partition();
        for k in 1u8..=14 {
            let steps: Vec<StepOutcome> = (1u8..=14)
                .map(|n| match n.cmp(&k) {
                    std::cmp::Ordering::Less => StepOutcome::Pass,
                    std::cmp::Ordering::Equal => StepOutcome::Fail {
                        code: format!("DEP_STEP_{k}"),
                    },
                    std::cmp::Ordering::Greater => StepOutcome::NotRun,
                })
                .collect();
            let mut f = verified();
            f.steps = steps.try_into().unwrap();
            let checks = plan_checks(&req("core", NOT_REQUIRED), &f);
            assert!(!plan_passes(&checks), "step {k}");
            for (name, steps) in &doc {
                let want = if steps.contains(&k) {
                    Some(format!("DEP_STEP_{k} (SEAM-19 step {k})"))
                } else if steps.iter().all(|s| *s < k) {
                    None // wholly before k, or backed by no step (generations, drain follow their own facts)
                } else {
                    Some(format!("not evaluated: verification stopped at step {k}"))
                };
                assert_eq!(
                    detail_of(&checks, name).map(str::to_owned),
                    want,
                    "step {k}, check {name}"
                );
            }
        }
    }

    #[test]
    fn ct_mgt_73_generations_name_each_differing_field() {
        let r = req("core", NOT_REQUIRED);
        let core = "expected_core_generation: expected 7, current 8";
        let config = "expected_config_generation: expected 12, current 13";
        let epoch = "expected_development_epoch: expected 3, current 4";
        let mut f = verified();
        f.loaded_core_generation = 8;
        assert_eq!(detail_of(&plan_checks(&r, &f), "generations"), Some(core));
        let mut f = verified();
        f.config_generation = DesiredGeneration::new(13);
        assert_eq!(detail_of(&plan_checks(&r, &f), "generations"), Some(config));
        // a node with no applied config (0) differs from a request for 12
        let mut f = verified();
        f.config_generation = DesiredGeneration::new(0);
        assert_eq!(
            detail_of(&plan_checks(&r, &f), "generations"),
            Some("expected_config_generation: expected 12, current 0")
        );
        let mut f = verified();
        f.development_epoch = DevelopmentEpoch::new(4).unwrap();
        assert_eq!(detail_of(&plan_checks(&r, &f), "generations"), Some(epoch));
        let mut f = verified();
        f.loaded_core_generation = 8;
        f.config_generation = DesiredGeneration::new(13);
        f.development_epoch = DevelopmentEpoch::new(4).unwrap();
        let all = format!("{core}; {config}; {epoch}");
        assert_eq!(
            detail_of(&plan_checks(&r, &f), "generations"),
            Some(all.as_str())
        );
    }

    #[test]
    fn ct_mgt_73_signature_policy_epoch() {
        // DENY: a development acceptance made at another epoch than the request's (§3.15 Q5)
        let mut f = verified();
        f.development_acceptance = true;
        f.development_epoch = DevelopmentEpoch::new(4).unwrap();
        let checks = plan_checks(&req("core", NOT_REQUIRED), &f);
        assert_eq!(
            detail_of(&checks, "signature_policy"),
            Some("DEP_MODE_EPOCH_STALE: development acceptance at epoch 4, request for epoch 3")
        );
        // PRESERVE: the same epoch mismatch without a development acceptance leaves signature_policy to its steps
        f.development_acceptance = false;
        assert_eq!(
            detail_of(
                &plan_checks(&req("core", NOT_REQUIRED), &f),
                "signature_policy"
            ),
            None
        );
    }

    #[test]
    fn ct_mgt_73_drain() {
        let not_required = req("core", NOT_REQUIRED);
        for (roles, want) in [
            (vec![ServiceRole::Lb], Some("data roles running: lb")),
            (
                vec![ServiceRole::Storage],
                Some("data roles running: storage"),
            ),
            (vec![ServiceRole::Kms], Some("data roles running: kms")),
            (
                vec![
                    ServiceRole::Kms,
                    ServiceRole::Agent,
                    ServiceRole::Lb,
                    ServiceRole::Storage,
                    ServiceRole::Lb,
                ],
                Some("data roles running: lb, storage, kms"),
            ),
            (
                vec![
                    ServiceRole::Agent,
                    ServiceRole::Console,
                    ServiceRole::Verifier,
                ],
                None,
            ),
            (vec![], None),
        ] {
            let mut f = verified();
            f.running_roles = roles.clone();
            assert_eq!(
                detail_of(&plan_checks(&not_required, &f), "drain"),
                want,
                "{roles:?}"
            );
            // a required drain passes whatever runs
            assert_eq!(
                detail_of(&plan_checks(&req("core", REQUIRED), &f), "drain"),
                None,
                "{roles:?}"
            );
        }
    }

    #[test]
    fn ct_mgt_73_non_core_kind_fails_target_identity() {
        let checks = plan_checks(&req("plugin", NOT_REQUIRED), &verified());
        assert_eq!(
            detail_of(&checks, "target_identity"),
            Some("artifact_kind: core upgrades take only \"core\"")
        );
        assert!(!plan_passes(&checks));
    }

    #[test]
    fn ct_mgt_73_plan_passes_is_exact() {
        let good = plan_checks(&req("core", NOT_REQUIRED), &verified());
        assert!(plan_passes(&good));
        let pass = |name: PlanCheckName| PlanCheck {
            name,
            result: PlanCheckResult::Pass,
            detail: None,
        };
        let mut extra = good.clone();
        extra.push(pass(PlanCheckName::Unrecognized("disk_space".into())));
        assert!(!plan_passes(&extra), "extra");
        let mut missing = good.clone();
        missing.pop();
        assert!(!plan_passes(&missing), "missing");
        let mut duplicated = good.clone();
        duplicated[5] = good[4].clone();
        assert!(!plan_passes(&duplicated), "duplicated");
        let mut reordered = good.clone();
        reordered.swap(0, 1);
        assert!(!plan_passes(&reordered), "reordered");
        let mut lookalike = good.clone();
        lookalike[5] = pass(PlanCheckName::Unrecognized("drain".into()));
        assert!(
            !plan_passes(&lookalike),
            "an unrecognized name spelled like a registered one"
        );
        let mut failing = good.clone();
        failing[2].result = PlanCheckResult::Fail;
        assert!(!plan_passes(&failing), "failing");
    }

    #[test]
    fn ct_mgt_73_detail_is_bounded() {
        let mut f = verified();
        f.steps[0] = StepOutcome::Fail {
            code: "é".repeat(2500),
        }; // 5,000 bytes, two per char
        let d = plan_checks(&req("core", NOT_REQUIRED), &f)[0]
            .detail
            .clone()
            .unwrap();
        assert!(
            d.len() <= PLAN_CHECK_DETAIL_MAX && d.len() >= PLAN_CHECK_DETAIL_MAX - 1,
            "{}",
            d.len()
        );
        assert!(
            d.chars().all(|c| c == 'é'),
            "cut at a char boundary, before the step suffix"
        );
    }
}
