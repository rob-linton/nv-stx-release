//! A role's data readiness (SEAM-19 §3.11; INV-DEP-31: management and data readiness are separate signals, kept per
//! role).
//!
//! Only `DataReady` and its two code sets live here so far: `NodeReadiness`, `RoleReadiness` and the rest of the §3.11
//! sketch arrive with the agent's supervisor channel (WP-M0-08 task 5), which is also what carries a role's
//! `DataReady` to the agent. Until then no wire form exists, and a role holds its `DataReady` in process.
//!
//! - `NotReady { reasons }`: the role's own preconditions are not met yet (starting, not opened, not admitted).
//! - `Unavailable { dependency }`: a required external dependency is down or failing.
//! - `Unconfigured`: the empty host, with no data function configured (never a configured role that is not ready).
//!
//! Both code sets are append-only `u16`s with 0 invalid; a code this build does not know is kept as `Unknown` and never
//! reads as ready. Their snake_case names are the wire names SEAM-17's projection will use. Where a reason has a
//! counterpart in SEAM-12's listener `ReasonCode` it carries the same name; the two enums stay separate.

use core::num::NonZeroU16;

/// Why a role's own preconditions are not met (SEAM-19 §3.11 table; append-only, 0 invalid).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReasonCode {
    /// A stage of an engine has no live worker; its supervisor may still replace one. (1)
    EngineStageNoWorker,
    /// A stage of an engine has no live worker and reached its respawn cap: only a restart clears it. (2)
    EngineStageCapped,
    /// The role's configured pools are not open yet. (3)
    PoolsNotOpen,
    /// The role's admission is not current (pending or expired; SEAM-13 INV-ID-47). (4)
    AdmissionNotCurrent,
    /// The node's clock is not trusted (SEAM-12's `ClockUntrusted`). (5)
    ClockUntrusted,
    /// A code this build does not know. It never reads as ready.
    Unknown(NonZeroU16),
}

impl ReasonCode {
    /// The code (append-only).
    pub const fn code(self) -> u16 {
        match self {
            Self::EngineStageNoWorker => 1,
            Self::EngineStageCapped => 2,
            Self::PoolsNotOpen => 3,
            Self::AdmissionNotCurrent => 4,
            Self::ClockUntrusted => 5,
            Self::Unknown(n) => n.get(),
        }
    }

    /// The reason for `code`; `None` for the invalid 0. A code this build does not know is `Unknown`.
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::EngineStageNoWorker,
            2 => Self::EngineStageCapped,
            3 => Self::PoolsNotOpen,
            4 => Self::AdmissionNotCurrent,
            5 => Self::ClockUntrusted,
            n => match NonZeroU16::new(n) {
                Some(n) => Self::Unknown(n),
                None => return None,
            },
        })
    }

    /// The snake_case wire name (`unknown` for a code this build does not know).
    pub const fn name(self) -> &'static str {
        match self {
            Self::EngineStageNoWorker => "engine_stage_no_worker",
            Self::EngineStageCapped => "engine_stage_capped",
            Self::PoolsNotOpen => "pools_not_open",
            Self::AdmissionNotCurrent => "admission_not_current",
            Self::ClockUntrusted => "clock_untrusted",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A required external dependency of a role (SEAM-19 §3.11; append-only, 0 invalid). An absent data-KMS that is not
/// selected is not a failing dependency (§3.11: unused providers are not unhealthy).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DependencyRef {
    /// The metadata store (TiKV/PD through CP-019). (1)
    Metadata,
    /// An opened data pool that failed. (2)
    Pools,
    /// The selected data-KMS. (3)
    Kms,
    /// A dependency this build does not know.
    Unknown(NonZeroU16),
}

impl DependencyRef {
    /// The code (append-only).
    pub const fn code(self) -> u16 {
        match self {
            Self::Metadata => 1,
            Self::Pools => 2,
            Self::Kms => 3,
            Self::Unknown(n) => n.get(),
        }
    }

    /// The dependency for `code`; `None` for the invalid 0. A code this build does not know is `Unknown`.
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::Metadata,
            2 => Self::Pools,
            3 => Self::Kms,
            n => match NonZeroU16::new(n) {
                Some(n) => Self::Unknown(n),
                None => return None,
            },
        })
    }

    /// The snake_case wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Pools => "pools",
            Self::Kms => "kms",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A role's data readiness (SEAM-19 §3.11 sketch). Only `Ready` is ready.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataReady {
    Unconfigured,
    NotReady { reasons: Vec<ReasonCode> },
    Ready,
    Unavailable { dependency: DependencyRef },
}

impl DataReady {
    /// Whether the role is ready: `Ready` and nothing else.
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// The snake_case state name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::NotReady { .. } => "not_ready",
            Self::Ready => "ready",
            Self::Unavailable { .. } => "unavailable",
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const REASONS: [(u16, &str); 5] = [
        (1, "engine_stage_no_worker"),
        (2, "engine_stage_capped"),
        (3, "pools_not_open"),
        (4, "admission_not_current"),
        (5, "clock_untrusted"),
    ];

    /// The codes and names are pinned: append-only, so a renumbering or a rename fails here.
    #[test]
    fn the_reason_and_dependency_codes_are_pinned_and_round_trip() {
        for (code, name) in REASONS {
            let r = ReasonCode::from_code(code).unwrap();
            assert!(!matches!(r, ReasonCode::Unknown(_)), "{code} is known");
            assert_eq!((r.code(), r.name()), (code, name));
        }
        for (code, name) in [(1, "metadata"), (2, "pools"), (3, "kms")] {
            let d = DependencyRef::from_code(code).unwrap();
            assert!(!matches!(d, DependencyRef::Unknown(_)));
            assert_eq!((d.code(), d.name()), (code, name));
        }
        assert_eq!(ReasonCode::from_code(0), None, "0 is invalid");
        assert_eq!(DependencyRef::from_code(0), None, "0 is invalid");
    }

    /// DENY (lane nv-stx's ruling): a code this build does not know is kept, and a role reporting it is not ready;
    /// no state but `Ready` is ready. PRESERVE: `Ready` is ready.
    #[test]
    fn an_unknown_code_is_kept_and_never_ready_only_ready_is_ready() {
        let r = ReasonCode::from_code(999).unwrap();
        assert_eq!((r.code(), r.name()), (999, "unknown"));
        let d = DependencyRef::from_code(77).unwrap();
        assert_eq!(d.code(), 77);
        for s in [
            DataReady::Unconfigured,
            DataReady::NotReady { reasons: vec![r] },
            DataReady::NotReady { reasons: vec![] },
            DataReady::Unavailable { dependency: d },
        ] {
            assert!(!s.is_ready(), "{s:?}");
        }
        assert!(DataReady::Ready.is_ready());
        assert_eq!(DataReady::Ready.name(), "ready");
    }
}
