//! The node mode of the development-mode state machine (SEAM-19 §3.21): the values, their `u8` tags and their text
//! forms. SEAM-19 owns all three; this module is the one Rust home every consumer uses (L1 `nv-stx-mgmt-api`, L2
//! `nv-stx-identity` for `IdentityFloors.mode`, SEAM-13 §3.3), because an L1 or L2 crate cannot depend on the agent
//! service crate (SEAM-01 §3.3; OD-DEP-29).
//!
//! Only the states are here. The transitions and the preconditions stay with the agent's development-mode state
//! machine (`services/nv-stx-agent/src/devmode.rs`, SEAM-19 §3.21); the payload of host-journal record
//! `0x8050 DevelopmentModeTransition` is [`crate::devmode_record`]. A reader that needs the mode reads a journal with no
//! `0x8050` frame as [`NEVER_ENTERED`], and the last decodable `0x8050` frame otherwise; a frame of an unknown
//! `payload_version`, or one its codec refuses, is undecodable, so management-only, never `Production` (SEAM-19 §3.21,
//! the floor reading of `0x8050`).
//!
//! Two things this enum never is:
//! - `NodeMode::code()` is never written to SEAM-13 admission-decision key 20 `mode`, which has its own codes
//!   (1 production, 2 development; SEAM-13 §3.10);
//! - mode is never a configuration key (SEAM-19 INV-DEP-14), so no configuration struct carries a `NodeMode`.

use nv_stx_types::generation::{DevelopmentEpoch, KeyEpoch};
use serde::{Deserialize, Serialize};

/// The node mode (SEAM-19 §3.21). The `u8` tag is the SEAM-23 channel status field 12 value; the serde text is the
/// SEAM-17 wire value. Both are append-only: a new state is a SEAM-19 change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum NodeMode {
    /// SEAM-19 §3.21: the production verification policy is in force (not a claim of production readiness).
    Production = 0,
    /// SEAM-19 §3.21: preconditions passed; production admission denied; not yet accepting unsigned code.
    EnteringDevelopment = 1,
    /// SEAM-19 §3.21: unsigned admission and development capabilities allowed under the epoch.
    Development = 2,
    /// SEAM-19 §3.21: stopping debug and test work, fencing, revoking.
    Disabling = 3,
    /// SEAM-19 §3.21: requalification pending; management and recovery only, data readiness false.
    ProductionIneligible = 4,
}

/// The mode and epoch of a node that never entered development mode: `Production` and `DevelopmentEpoch` 1 (SEAM-19
/// §3.21: "1 = never entered"). The floor reading of a journal that holds no `0x8050` frame.
pub const NEVER_ENTERED: (NodeMode, DevelopmentEpoch) =
    (NodeMode::Production, DevelopmentEpoch::FIRST);

impl NodeMode {
    /// Every mode, in tag order.
    pub const ALL: [NodeMode; 5] = [
        NodeMode::Production,
        NodeMode::EnteringDevelopment,
        NodeMode::Development,
        NodeMode::Disabling,
        NodeMode::ProductionIneligible,
    ];

    /// The SEAM-19 §3.21 `u8` tag.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The mode with tag `code`; an unknown tag is `None`, never a default. It takes the decoded CBOR integer as a
    /// `u64` (as `updater_journal` and `upgrade_record` do), so a caller never narrows first: `256 as u8` would read as
    /// 0, `Production`.
    #[must_use]
    pub fn from_code(code: u64) -> Option<Self> {
        NodeMode::ALL
            .into_iter()
            .find(|m| u64::from(m.code()) == code)
    }

    /// The SEAM-17 wire text (snake_case).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeMode::Production => "production",
            NodeMode::EnteringDevelopment => "entering_development",
            NodeMode::Development => "development",
            NodeMode::Disabling => "disabling",
            NodeMode::ProductionIneligible => "production_ineligible",
        }
    }
}

/// The requalification record a node in [`NodeMode::ProductionIneligible`] must complete before it may return to
/// [`NodeMode::Production`] (SEAM-19 §3.21 `Requalification`; MVP §3 L256; ADMIN §9.5 L344). The shape is the one the
/// SEAM-19 co-owner agreed for `0x8050` payload v2 key 5 (14 November 2026): `rotated_key_epoch` is the `key_epoch` of
/// the `0x8013` IdentityFloors written in the same batch, and `fresh_admission` binds the exact verifier decision.
/// It is persisted as `0x8050` `payload_version` 2 key 5 ([`crate::devmode_record`]), complete, on the one
/// `ProductionIneligible → Production` step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requalification {
    /// Key 5.1: every development artifact and unsigned installation is removed.
    pub dev_artifacts_removed: bool,
    /// Key 5.2: a signed core is restored (its verification record says `Verified`).
    pub verified_core_restored: bool,
    /// Key 5.3: signed providers and configuration are restored.
    pub verified_providers_and_config_restored: bool,
    /// Key 5.4: node state is sanitized or reprovisioned.
    pub state_sanitized_or_reprovisioned: bool,
    /// Key 5.5: the identity key epoch after the credential rotation (SEAM-13).
    pub rotated_key_epoch: KeyEpoch,
    /// Key 5.6: the fresh, independent admission from `nv-stx-verifier`; never self-issued.
    pub fresh_admission: Option<FreshAdmission>,
}

/// The verifier decision a requalification rests on (key 5.6), as raw bytes: this crate sits below `nv-stx-identity`,
/// which verifies the decision itself (SEAM-13 §3.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshAdmission {
    /// Key 5.6.1: the admission decision's ID.
    pub admission_id: [u8; 16],
    /// Key 5.6.2: when the verifier issued it, Unix milliseconds.
    pub issued_at_ms: u64,
    /// Key 5.6.3: SHA-256 of the exact decision bytes.
    pub decision_sha256: [u8; 32],
}

/// What a requalification is checked against: the node's state when it was disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequalificationBaseline {
    /// The identity key epoch held at disable; the rotation must move past it.
    pub key_epoch_at_disable: KeyEpoch,
    /// When the disable began, Unix milliseconds; the admission must be issued after it.
    pub disabled_at_ms: u64,
}

/// One unmet requalification requirement (SEAM-19 §3.21). Exhaustive: a new requirement is a SEAM-19 change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequalificationMissing {
    /// No requalification record at all.
    NoRecord,
    /// Key 5.1 false.
    DevArtifactsPresent,
    /// Key 5.2 false.
    CoreNotRestored,
    /// Key 5.3 false.
    ProvidersOrConfigNotRestored,
    /// Key 5.4 false.
    StateNotSanitized,
    /// Key 5.5 not above the key epoch held at disable: the credentials were not rotated.
    CredentialsNotRotated,
    /// Key 5.6 absent.
    NoFreshAdmission,
    /// Key 5.6 issued at or before the disable began: not a fresh admission.
    AdmissionNotFresh,
}

impl RequalificationMissing {
    /// The snake_case name a refusal and the status view carry (`params.reasons` of a refused requalification).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RequalificationMissing::NoRecord => "no_record",
            RequalificationMissing::DevArtifactsPresent => "dev_artifacts_present",
            RequalificationMissing::CoreNotRestored => "core_not_restored",
            RequalificationMissing::ProvidersOrConfigNotRestored => {
                "providers_or_config_not_restored"
            }
            RequalificationMissing::StateNotSanitized => "state_not_sanitized",
            RequalificationMissing::CredentialsNotRotated => "credentials_not_rotated",
            RequalificationMissing::NoFreshAdmission => "no_fresh_admission",
            RequalificationMissing::AdmissionNotFresh => "admission_not_fresh",
        }
    }
}

/// Which requirements of `req` are unmet against `base`, in key order; empty means the record is complete. Pure and
/// fail closed: an absent record is [`RequalificationMissing::NoRecord`], and a flag cleared by hand never makes a
/// node eligible (CT-DEP-18, CT-ID-20). Completing the record is necessary, not sufficient: the agent also verifies the
/// decision behind `fresh_admission` (verifier-issued, never self-issued, SEAM-13) before any transition.
#[must_use]
pub fn requalification_missing(
    req: Option<&Requalification>,
    base: &RequalificationBaseline,
) -> Vec<RequalificationMissing> {
    use RequalificationMissing as M;
    let Some(r) = req else {
        return vec![M::NoRecord];
    };
    let mut missing = Vec::new();
    for (ok, m) in [
        (r.dev_artifacts_removed, M::DevArtifactsPresent),
        (r.verified_core_restored, M::CoreNotRestored),
        (
            r.verified_providers_and_config_restored,
            M::ProvidersOrConfigNotRestored,
        ),
        (r.state_sanitized_or_reprovisioned, M::StateNotSanitized),
        (
            r.rotated_key_epoch > base.key_epoch_at_disable,
            M::CredentialsNotRotated,
        ),
    ] {
        if !ok {
            missing.push(m);
        }
    }
    match r.fresh_admission {
        None => missing.push(M::NoFreshAdmission),
        Some(a) if a.issued_at_ms <= base.disabled_at_ms => missing.push(M::AdmissionNotFresh),
        Some(_) => {}
    }
    missing
}

/// The SEAM-17 §3.18.3 `reentry_requirements` wire names, in the view's order. SEAM-17 owns the names; the first four
/// states are derived from the SEAM-19 requirements by [`reentry_states`], the fifth from storage's test-clock frontier
/// inspect ([`TEST_CLOCK_FRONTIERS_DISCARDED`]).
pub const REENTRY_REQUIREMENTS: [&str; 5] = [
    "verified_core_restored",
    "unsigned_artifacts_removed",
    "credentials_rotated",
    "fresh_admission",
    TEST_CLOCK_FRONTIERS_DISCARDED,
];

/// The fifth re-entry requirement (test-clock slice (a); nv-stx3's SEAM-17/19 ruling of 19 November 2026: appended
/// last, the existing `met`/`pending` vocabulary): no TimeFrontier with `test_clock: true` is left, so a production
/// node never takes a development test clock's frontier as its rollback floor (SEAM-06 §3.15.6).
pub const TEST_CLOCK_FRONTIERS_DISCARDED: &str = "test_clock_frontiers_discarded";

/// Storage's answer to the test-clock frontier inspect (`system.time.test_clock_frontier`, verb `inspect`): the stored
/// TimeFrontier `0x16`, read only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontierInspect {
    /// No TimeFrontier is stored (a card whose test clock was never used).
    Absent,
    /// The stored TimeFrontier is a production one (`test_clock: false`).
    Production,
    /// The stored TimeFrontier is a test-clock one, at this generation.
    TestClock {
        /// Its `generation`, the `expected_generation` of the discard.
        generation: u64,
    },
}

/// Whether `test_clock_frontiers_discarded` is met for the inspect answer `inspect` (`None`: storage unreachable, an
/// op error or an unreadable answer). Fail closed (nv-stx3's conditions 3 and 5): only `Absent` or `Production` meet it,
/// so a card that never used the test clock meets it at once.
#[must_use]
pub fn test_clock_frontiers_discarded(inspect: Option<FrontierInspect>) -> bool {
    matches!(
        inspect,
        Some(FrontierInspect::Absent | FrontierInspect::Production)
    )
}

/// Each SEAM-17 re-entry requirement with whether it is met, given the unmet SEAM-19 requirements `missing` (from
/// [`requalification_missing`]) and storage's frontier inspect `frontiers`. One of the first four is met only when none
/// of the SEAM-19 requirements it covers is missing, and none of them is met without a record:
/// - `verified_core_restored`: keys 5.2 and 5.3 (signed core, and signed providers and configuration);
/// - `unsigned_artifacts_removed`: keys 5.1 and 5.4 (development artifacts removed, state sanitized);
/// - `credentials_rotated`: key 5.5;
/// - `fresh_admission`: key 5.6, present and issued after the disable;
/// - `test_clock_frontiers_discarded` (last): [`test_clock_frontiers_discarded`] of `frontiers`, which no record key
///   covers.
#[must_use]
pub fn reentry_states(
    missing: &[RequalificationMissing],
    frontiers: Option<FrontierInspect>,
) -> [(&'static str, bool); 5] {
    use RequalificationMissing as M;
    let covered: [&[M]; 4] = [
        &[M::CoreNotRestored, M::ProvidersOrConfigNotRestored],
        &[M::DevArtifactsPresent, M::StateNotSanitized],
        &[M::CredentialsNotRotated],
        &[M::NoFreshAdmission, M::AdmissionNotFresh],
    ];
    let no_record = missing.contains(&M::NoRecord);
    let mut out = REENTRY_REQUIREMENTS.map(|name| (name, false));
    for ((_, met), cov) in out.iter_mut().zip(covered) {
        *met = !no_record && !cov.iter().any(|m| missing.contains(m));
    }
    if let Some((_, met)) = out.last_mut() {
        *met = test_clock_frontiers_discarded(frontiers);
    }
    out
}

#[cfg(test)]
mod tests;
