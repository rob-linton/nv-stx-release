//! Buffer-slot lifecycle (SEAM-09 §3.5): the pure state machine the kernel ledger and the tests use. No I/O.
//!
//! Only observed completion or a confirmed fence ends a DMA lifetime. Cancel, timeout, lease expiry, token
//! revocation, peer death, a debugger stop and a provider error with unknown device state never do: an in-flight
//! slot stays in flight or becomes `Quarantined`, which only a qualified fence leaves.

/// The eight §3.5 states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotState {
    Cleared,
    Owned,
    Registered,
    InFlight,
    Quarantined,
    Completed,
    Fenced,
    Clearing,
}

/// What can happen to a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// Cleared → Owned under a new `OwnerScope` (`owner_gen` += 1).
    Allocate,
    /// Owned → Registered.
    Expose,
    /// Owned → Clearing (never exposed to a device or foreign reader).
    Release,
    /// Registered → InFlight, or another op while InFlight.
    Submit,
    /// Registered → Owned.
    InvalidateConfirmed,
    /// InFlight → Completed.
    AllCompletionsObserved,
    /// InFlight → Fenced: a device fence or registration invalidation confirmed.
    FenceConfirmed,
    /// Quarantined → Fenced: a qualified fence or observed driver cleanup.
    QualifiedFence,
    /// Completed → Registered: same stream, same scope, consumer released.
    SameStreamReuse,
    /// Completed or Fenced → Clearing.
    LastReferenceReleased,
    /// Clearing → Cleared.
    Zeroed,
    // Non-completion events (SEAM-09 INV-TR-04): none of them ends a lifetime.
    Cancel,
    Timeout,
    LeaseExpired,
    TokenRevoked,
    PeerDeath,
    DebuggerStop,
    ProviderErrorUnknownState,
}

impl Event {
    /// Every event, for exhaustive tests.
    pub const ALL: [Event; 18] = [
        Event::Allocate,
        Event::Expose,
        Event::Release,
        Event::Submit,
        Event::InvalidateConfirmed,
        Event::AllCompletionsObserved,
        Event::FenceConfirmed,
        Event::QualifiedFence,
        Event::SameStreamReuse,
        Event::LastReferenceReleased,
        Event::Zeroed,
        Event::Cancel,
        Event::Timeout,
        Event::LeaseExpired,
        Event::TokenRevoked,
        Event::PeerDeath,
        Event::DebuggerStop,
        Event::ProviderErrorUnknownState,
    ];

    /// The events that are never completion (INV-TR-04).
    pub const NON_COMPLETION: [Event; 7] = [
        Event::Cancel,
        Event::Timeout,
        Event::LeaseExpired,
        Event::TokenRevoked,
        Event::PeerDeath,
        Event::DebuggerStop,
        Event::ProviderErrorUnknownState,
    ];

    pub fn is_non_completion(self) -> bool {
        Self::NON_COMPLETION.contains(&self)
    }
}

/// Why an event was refused. A refused event changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The §3.5 diagram has no such transition from this state.
    NotAllowed { state: SlotState, event: Event },
    /// `owner_gen` cannot increase any further: the slot is retired, never relabelled with a reused generation.
    GenerationExhausted,
}

/// One slot: its state and the ownership generation of its current (or last) scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    state: SlotState,
    owner_gen: u64,
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

impl Slot {
    pub const fn new() -> Self {
        Self {
            state: SlotState::Cleared,
            owner_gen: 0,
        }
    }

    pub fn state(&self) -> SlotState {
        self.state
    }

    pub fn owner_gen(&self) -> u64 {
        self.owner_gen
    }

    /// A slot the pool may hand to a new owner.
    pub fn is_reusable(&self) -> bool {
        self.state == SlotState::Cleared
    }

    pub fn apply(&mut self, ev: Event) -> Result<(), Refused> {
        use Event as E;
        use SlotState as S;
        let next = match (self.state, ev) {
            (S::Cleared, E::Allocate) => {
                // SEAM-09 INV-TR-05: a new owner gets a new ownership generation.
                // SEAM-09 INV-TR-31: owner_gen strictly increases; it never wraps.
                self.owner_gen = self
                    .owner_gen
                    .checked_add(1)
                    .ok_or(Refused::GenerationExhausted)?;
                S::Owned
            }
            (S::Owned, E::Expose) => S::Registered,
            (S::Owned, E::Release) => S::Clearing,
            (S::Registered, E::Submit) => S::InFlight,
            (S::Registered, E::InvalidateConfirmed) => S::Owned,
            (S::InFlight, E::Submit) => S::InFlight,
            (S::InFlight, E::AllCompletionsObserved) => S::Completed,
            (S::InFlight, E::FenceConfirmed) => S::Fenced,
            // SEAM-09 INV-TR-04: timeout, death and a debugger stop never end a DMA lifetime.
            // SEAM-09 INV-TR-35: unknown device state is quarantine, never completion.
            (
                S::InFlight,
                E::Timeout | E::PeerDeath | E::DebuggerStop | E::ProviderErrorUnknownState,
            ) => S::Quarantined,
            // SEAM-09 INV-TR-03: cancel, lease expiry and revocation stop future work, not the DMA in flight.
            (S::InFlight, E::Cancel | E::LeaseExpired | E::TokenRevoked) => S::InFlight,
            (S::Quarantined, E::QualifiedFence) => S::Fenced,
            (S::Completed, E::SameStreamReuse) => S::Registered,
            (S::Completed | S::Fenced, E::LastReferenceReleased) => S::Clearing,
            (S::Clearing, E::Zeroed) => S::Cleared,
            // Outside InFlight a non-completion event has nothing to end; it changes nothing.
            (s, e) if e.is_non_completion() => s,
            (state, event) => return Err(Refused::NotAllowed { state, event }),
        };
        self.state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_happy_path_and_same_stream_reuse() {
        let mut s = Slot::new();
        for e in [
            Event::Allocate,
            Event::Expose,
            Event::Submit,
            Event::AllCompletionsObserved,
            Event::SameStreamReuse,
            Event::Submit,
            Event::AllCompletionsObserved,
            Event::LastReferenceReleased,
            Event::Zeroed,
        ] {
            s.apply(e).unwrap();
        }
        assert!(s.is_reusable());
        assert_eq!(s.owner_gen(), 1);
        s.apply(Event::Allocate).unwrap();
        assert_eq!(s.owner_gen(), 2);
    }

    #[test]
    fn quarantine_leaves_only_by_a_qualified_fence() {
        let mut s = Slot::new();
        for e in [
            Event::Allocate,
            Event::Expose,
            Event::Submit,
            Event::Timeout,
        ] {
            s.apply(e).unwrap();
        }
        assert_eq!(s.state(), SlotState::Quarantined);
        assert!(s.apply(Event::AllCompletionsObserved).is_err());
        assert!(s.apply(Event::LastReferenceReleased).is_err());
        s.apply(Event::QualifiedFence).unwrap();
        assert_eq!(s.state(), SlotState::Fenced);
    }

    #[test]
    fn generation_exhaustion_retires_the_slot() {
        let mut s = Slot {
            state: SlotState::Cleared,
            owner_gen: u64::MAX,
        };
        assert_eq!(s.apply(Event::Allocate), Err(Refused::GenerationExhausted));
        assert_eq!(s.state(), SlotState::Cleared);
        assert_eq!(s.owner_gen(), u64::MAX);
    }
}
