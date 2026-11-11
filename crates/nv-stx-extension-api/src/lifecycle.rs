//! The evidence and release state machines (SEAM-16 §3.16.2, §3.16.3; CT-EXT-09; WP-D2-03 task 7).
//!
//! Each machine is a closed set of states and the event edges between them, as the seam document draws them and
//! `schemas/records/ext-state-machines.v1.json` lists them. These tables are the transition rule a processing-state
//! store applies: a move that is not an edge is refused, never coerced. CT-EXT-09 (`tests/ct_ext_09_state_machines.rs`)
//! holds the three sources equal and walks random transition sequences. An authorised disposition is not an event
//! edge (§3.16.3): it runs the kernel's own rules and is outside these tables. The installation, binding and job
//! machines join with the code that first needs them.

use nv_stx_types::processing::{EvidenceState, ReleaseState};

/// A closed state machine: its states, entries and event edges.
pub trait StateMachine: Copy + Eq + std::fmt::Debug + 'static {
    /// The machine's name in `ext-state-machines.v1.json`.
    const NAME: &'static str;
    /// Every state.
    const ALL: &'static [Self];
    /// The states a new record may start in (the document's `[*] -->` edges).
    const INITIAL: &'static [Self];
    /// The state's name as the seam document spells it.
    fn name(self) -> &'static str;
    /// Whether `self → to` is an event edge.
    fn allows(self, to: Self) -> bool;
}

impl StateMachine for EvidenceState {
    const NAME: &'static str = "evidence";
    const ALL: &'static [Self] = &[
        Self::Pending,
        Self::Clean,
        Self::Malicious,
        Self::Indeterminate,
        Self::Error,
        Self::Expired,
    ];
    const INITIAL: &'static [Self] = &[Self::Pending];

    fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Clean => "clean",
            Self::Malicious => "malicious",
            Self::Indeterminate => "indeterminate",
            Self::Error => "error",
            Self::Expired => "expired",
        }
    }

    fn allows(self, to: Self) -> bool {
        use EvidenceState::*;
        // §3.16.2: a verdict moves only a pending gate; leaving any outcome is a revalidation back to pending
        matches!(
            (self, to),
            (Pending, Clean | Malicious | Indeterminate | Error)
                | (Clean, Expired)
                | (Indeterminate | Error | Expired | Malicious, Pending)
        )
    }
}

impl StateMachine for ReleaseState {
    const NAME: &'static str = "release";
    const ALL: &'static [Self] = &[
        Self::Released,
        Self::Pending,
        Self::Denied,
        Self::Indeterminate,
        Self::Error,
        Self::Expired,
    ];
    // a committed candidate enters as Released (validate-before-publication) or Pending (store-then-quarantine)
    const INITIAL: &'static [Self] = &[Self::Released, Self::Pending];

    fn name(self) -> &'static str {
        match self {
            Self::Released => "Released",
            Self::Pending => "Pending",
            Self::Denied => "Denied",
            Self::Indeterminate => "Indeterminate",
            Self::Error => "Error",
            Self::Expired => "Expired",
        }
    }

    fn allows(self, to: Self) -> bool {
        use ReleaseState::*;
        // §3.16.3 event rows: only a pending version is decided, and only a released one expires
        matches!(
            (self, to),
            (Pending, Released | Denied | Indeterminate | Error) | (Released, Expired)
        )
    }
}
