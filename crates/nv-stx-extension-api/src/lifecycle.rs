//! The extension lifecycle state machines (SEAM-16 §3.7.2, §3.7.3, §3.16.3, §3.18.1; CT-EXT-09).
//!
//! Each machine is a closed set of states and the edges between them, as the seam document draws them and
//! `schemas/records/ext-state-machines.v1.json` lists them. These tables are the transition rule every lifecycle
//! store applies: a move that is not an edge is refused, never coerced. CT-EXT-09 holds the three sources equal.
//!
//! The evidence machine (§3.16.2) is in the JSON and checked against the document. Its Rust table arrives with
//! `EvidenceState`'s home in `nv-stx-types::processing` (OD-EXT-02 (a)), which needs SEAM-02's module row.

use nv_stx_types::processing::ReleaseState;

/// A closed state machine: its states, entries, exits and edges.
pub trait StateMachine: Copy + Eq + std::fmt::Debug + 'static {
    /// The machine's name in `ext-state-machines.v1.json`.
    const NAME: &'static str;
    /// Every state.
    const ALL: &'static [Self];
    /// The states a new record may start in (the document's `[*] -->` edges).
    const INITIAL: &'static [Self];
    /// The state's name as the seam document spells it.
    fn name(self) -> &'static str;
    /// Whether a record may leave the machine from this state (the document's `--> [*]` edges).
    fn is_final(self) -> bool;
    /// Whether `self → to` is an edge.
    fn allows(self, to: Self) -> bool;
}

/// A tenant or system installation (SEAM-16 §3.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstallationState {
    /// Installed, not enabled.
    Staged,
    /// Enabled; a dependency or executor is not ready.
    WaitingForDependencies,
    /// Enabled and ready.
    Active,
    /// Crash loop, admission loss or provider failure.
    Failed,
    /// Revoked: fenced at once.
    Revoked,
    /// Deleted.
    Removed,
}

impl StateMachine for InstallationState {
    const NAME: &'static str = "installation";
    const ALL: &'static [Self] = &[
        Self::Staged,
        Self::WaitingForDependencies,
        Self::Active,
        Self::Failed,
        Self::Revoked,
        Self::Removed,
    ];
    const INITIAL: &'static [Self] = &[Self::Staged];

    fn name(self) -> &'static str {
        match self {
            Self::Staged => "Staged",
            Self::WaitingForDependencies => "WaitingForDependencies",
            Self::Active => "Active",
            Self::Failed => "Failed",
            Self::Revoked => "Revoked",
            Self::Removed => "Removed",
        }
    }

    fn is_final(self) -> bool {
        false
    }

    fn allows(self, to: Self) -> bool {
        use InstallationState::*;
        matches!(
            (self, to),
            (Staged, WaitingForDependencies)
                | (WaitingForDependencies, Active)
                | (Staged, Active)
                | (Active, Staged)
                | (Active, Failed)
                | (Failed, Active)
                | (Active, Revoked)
                | (Staged, Revoked)
                | (Revoked, Staged)
                | (Staged, Removed)
                | (Failed, Removed)
                | (Revoked, Removed)
        )
    }
}

/// A bucket binding's effective state (SEAM-16 §3.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BindingState {
    /// Enabled; waiting for validation and a ready runtime.
    Pending,
    /// Disabled.
    Disabled,
    /// Dispatching.
    Active,
    /// Parent revoked, profile unavailable or feed gap.
    Suspended,
    /// Disabling in drain mode: no new dispatch, old work finishes.
    Draining,
    /// Disabling in cancel mode: output commits fenced.
    Cancelling,
}

impl StateMachine for BindingState {
    const NAME: &'static str = "binding";
    const ALL: &'static [Self] = &[
        Self::Pending,
        Self::Disabled,
        Self::Active,
        Self::Suspended,
        Self::Draining,
        Self::Cancelling,
    ];
    const INITIAL: &'static [Self] = &[Self::Pending, Self::Disabled];

    fn name(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Disabled => "Disabled",
            Self::Active => "Active",
            Self::Suspended => "Suspended",
            Self::Draining => "Draining",
            Self::Cancelling => "Cancelling",
        }
    }

    fn is_final(self) -> bool {
        // only a disabled binding is removed
        self == Self::Disabled
    }

    fn allows(self, to: Self) -> bool {
        use BindingState::*;
        matches!(
            (self, to),
            (Pending, Active)
                | (Pending, Suspended)
                | (Active, Draining)
                | (Active, Cancelling)
                | (Draining, Disabled)
                | (Cancelling, Disabled)
                | (Active, Suspended)
                | (Suspended, Pending)
                | (Disabled, Pending)
                | (Active, Pending)
        )
    }
}

/// A durable job (SEAM-16 §3.18.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JobState {
    /// Waiting for a lease.
    Queued,
    /// Claimed under a lease and a fence.
    Leased,
    /// A worker accepted the invocation.
    Running,
    /// Output proposals recorded, not yet published.
    StagedOutput,
    /// Done.
    Succeeded,
    /// Failed in a retryable way; waits for backoff.
    Retryable,
    /// Attempts exhausted.
    DeadLetter,
    /// An external side effect's outcome is unknown.
    Indeterminate,
    /// Cancelled.
    Cancelled,
}

impl StateMachine for JobState {
    const NAME: &'static str = "job";
    const ALL: &'static [Self] = &[
        Self::Queued,
        Self::Leased,
        Self::Running,
        Self::StagedOutput,
        Self::Succeeded,
        Self::Retryable,
        Self::DeadLetter,
        Self::Indeterminate,
        Self::Cancelled,
    ];
    const INITIAL: &'static [Self] = &[Self::Queued];

    fn name(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Leased => "leased",
            Self::Running => "running",
            Self::StagedOutput => "staged_output",
            Self::Succeeded => "succeeded",
            Self::Retryable => "retryable",
            Self::DeadLetter => "dead_letter",
            Self::Indeterminate => "indeterminate",
            Self::Cancelled => "cancelled",
        }
    }

    fn is_final(self) -> bool {
        false
    }

    fn allows(self, to: Self) -> bool {
        use JobState::*;
        matches!(
            (self, to),
            (Queued, Leased)
                | (Leased, Running)
                | (Running, StagedOutput)
                | (StagedOutput, Succeeded)
                | (Running, Succeeded)
                | (Running, Retryable)
                | (Leased, Retryable)
                | (Retryable, Queued)
                | (Retryable, DeadLetter)
                | (Running, Indeterminate)
                | (Indeterminate, Queued)
                | (Queued, Cancelled)
                | (Leased, Cancelled)
                | (Running, Cancelled)
                | (StagedOutput, Cancelled)
                | (DeadLetter, Queued)
        )
    }
}

/// The version-level release state (SEAM-16 §3.16.3), on SEAM-05's enum. Its edges are the §3.16.3 event rows; an
/// authorised disposition is a separate rule ([`release_disposition_allows`]), never an event edge.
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

    fn is_final(self) -> bool {
        false
    }

    fn allows(self, to: Self) -> bool {
        use ReleaseState::*;
        matches!(
            (self, to),
            (Pending, Released)
                | (Pending, Denied)
                | (Pending, Indeterminate)
                | (Pending, Error)
                | (Released, Expired)
        )
    }
}

/// An authorised disposition (`POST .../processing/dispositions`, SEAM-16 §3.16.3) may move a version between any two
/// release states, but only through the kernel's disposition path, which applies the retention and
/// all-required-receipts rules. It is never an event edge: [`StateMachine::allows`] does not include it.
pub fn release_disposition_allows(_from: ReleaseState, _to: ReleaseState) -> bool {
    true
}
