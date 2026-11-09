//! Buffer-slot lifecycle (SEAM-09 §3.5): the pure state machine the kernel ledger and the tests use. No I/O.
//!
//! Only observed completion or a confirmed fence ends a DMA lifetime. Cancel, timeout, lease expiry, token
//! revocation, peer death, a debugger stop and a provider error with unknown device state never do: an in-flight
//! slot stays in flight or becomes `Quarantined`, which only a qualified fence leaves.

/// The eight §3.5 states, and `HandedOff` (R-E read-into-slot, the SEAM-09 owner's ruling of 8 November 2026).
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
    /// A relay slot whose verified bytes this process gave to the peer that reads them (storage to the lb, after the
    /// sealed verifier accepted them): the peer owns the slot, and this process neither writes, clears nor re-leases
    /// it until the peer grants it again. Left only by [`Event::HandBack`] (the same namespace's regrant) or
    /// [`Event::Reclaim`] (another namespace's: through `Clearing` and `Zeroed` first, INV-TR-05).
    HandedOff,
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
    /// Owned → HandedOff: the owner's verified bytes go to the peer, unzeroed (SEAM-09 :345 ownership handoff).
    HandOff,
    /// HandedOff → Cleared: the peer granted the slot again to the namespace that handed it off, whose bytes it may
    /// keep (the caller checks the namespace; the next `Allocate` relabels the slot).
    HandBack,
    /// HandedOff → Clearing: the peer granted the slot again to another owner; the bytes are zeroed (`Zeroed`) before
    /// the slot can be allocated (INV-TR-05).
    Reclaim,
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
    pub const ALL: [Event; 21] = [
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
        Event::HandOff,
        Event::HandBack,
        Event::Reclaim,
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
            // SEAM-09 INV-TR-05: :345 ownership handoff (XO ruling 8 Nov): only an owned (never exposed, so never in
            // flight) slot is handed off, and the hand-off itself zeroes nothing
            (S::Owned, E::HandOff) => S::HandedOff,
            // SEAM-09 INV-TR-05: a handed-off slot comes back unzeroed only to its own namespace; for any other owner
            // it goes through Clearing, so Zeroed precedes the next Allocate
            (S::HandedOff, E::HandBack) => S::Cleared,
            (S::HandedOff, E::Reclaim) => S::Clearing,
            // Outside InFlight a non-completion event has nothing to end; it changes nothing (a HandedOff slot stays
            // the peer's).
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

    // The hand-off (SEAM-09 owner's ruling, 8 November 2026): only an Owned slot is handed off; a HandedOff slot is
    // left only by HandBack (to Cleared, the same namespace) or Reclaim (to Clearing, then Zeroed); every other event
    // is refused or, for a non-completion event, changes nothing; and the generation never moves until the next
    // Allocate.
    #[test]
    fn a_handed_off_slot_leaves_only_by_hand_back_or_reclaim() {
        let mut s = Slot::new();
        assert!(s.apply(Event::HandOff).is_err(), "a Cleared slot");
        s.apply(Event::Allocate).unwrap();
        s.apply(Event::HandOff).unwrap();
        assert_eq!((s.state(), s.owner_gen()), (SlotState::HandedOff, 1));
        assert!(!s.is_reusable());
        for e in Event::ALL {
            let mut t = s;
            match (e, t.apply(e)) {
                (Event::HandBack, Ok(())) => assert_eq!(t.state(), SlotState::Cleared),
                (Event::Reclaim, Ok(())) => assert_eq!(t.state(), SlotState::Clearing),
                (e, Ok(())) if e.is_non_completion() => assert_eq!(t, s, "{e:?} moved it"),
                (e, r) => assert_eq!(
                    r,
                    Err(Refused::NotAllowed {
                        state: SlotState::HandedOff,
                        event: e
                    }),
                    "{e:?}"
                ),
            }
            assert_eq!(t.owner_gen(), 1, "{e:?}");
        }
        // the paired positives: back to the same namespace, then allocated under the next generation; or reclaimed,
        // zeroed and allocated
        let mut same = s;
        same.apply(Event::HandBack).unwrap();
        same.apply(Event::Allocate).unwrap();
        assert_eq!((same.state(), same.owner_gen()), (SlotState::Owned, 2));
        let mut other = s;
        other.apply(Event::Reclaim).unwrap();
        assert!(other.apply(Event::Allocate).is_err(), "not before Zeroed");
        other.apply(Event::Zeroed).unwrap();
        other.apply(Event::Allocate).unwrap();
        assert_eq!(other.owner_gen(), 2);
        // a registered or in-flight slot is never handed off
        let mut t = same;
        t.apply(Event::Expose).unwrap();
        assert!(t.apply(Event::HandOff).is_err(), "Registered");
        t.apply(Event::Submit).unwrap();
        assert!(t.apply(Event::HandOff).is_err(), "InFlight");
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
