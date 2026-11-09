//! CT-TR-03 and CT-TR-04 (SEAM-09 §10, unit, M0) over `nv_stx_transport::state`.
//!
//! Exhaustive rather than sampled: the slot's transitions do not depend on `owner_gen`, so exploring the reachable
//! product space (slot state x "inside a DMA lifetime that no completion or fence has ended yet") covers every event
//! sequence of every length. That is stronger than the bounded-length enumeration the design note planned (PR 2, P4).
#![allow(clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::{HashSet, VecDeque};

use nv_stx_transport::state::{Event, Slot, SlotState};

/// Drives a fresh slot to `target` by a fixed path, so the product search can start from any state.
fn slot_in(target: SlotState) -> Slot {
    use Event as E;
    use SlotState as S;
    let path: &[Event] = match target {
        S::Cleared => &[],
        S::Owned => &[E::Allocate],
        S::Registered => &[E::Allocate, E::Expose],
        S::InFlight => &[E::Allocate, E::Expose, E::Submit],
        S::Quarantined => &[E::Allocate, E::Expose, E::Submit, E::Timeout],
        S::Completed => &[E::Allocate, E::Expose, E::Submit, E::AllCompletionsObserved],
        S::Fenced => &[E::Allocate, E::Expose, E::Submit, E::FenceConfirmed],
        S::Clearing => &[E::Allocate, E::Release],
        S::HandedOff => &[E::Allocate, E::HandOff],
    };
    let mut s = Slot::new();
    for e in path {
        s.apply(*e).unwrap();
    }
    assert_eq!(s.state(), target);
    s
}

#[test]
fn ct_tr_03_no_path_from_inflight_or_quarantined_to_cleared_without_completed_or_fenced() {
    // Node: (state, tainted). Tainted = entered InFlight or Quarantined and not yet passed Completed or Fenced.
    let mut seen = HashSet::new();
    let mut q = VecDeque::from([(SlotState::Cleared, false)]);
    let mut edges = 0usize;
    let mut reached_clearing_after_lifetime = false;
    while let Some((st, tainted)) = q.pop_front() {
        if !seen.insert((st, tainted)) {
            continue;
        }
        for e in Event::ALL {
            let mut s = slot_in(st);
            let before = s.owner_gen();
            if s.apply(e).is_err() {
                continue;
            }
            edges += 1;
            let next = s.state();
            // owner_gen strictly increases on every allocation and never changes otherwise.
            if e == Event::Allocate {
                assert!(
                    s.owner_gen() > before,
                    "{st:?} --Allocate--> gen did not increase"
                );
            } else {
                assert_eq!(s.owner_gen(), before, "{st:?} --{e:?}--> gen changed");
            }
            let tainted_next = match next {
                SlotState::InFlight | SlotState::Quarantined => true,
                SlotState::Completed | SlotState::Fenced => false,
                _ => tainted,
            };
            if matches!(next, SlotState::Clearing | SlotState::Cleared) {
                assert!(
                    !tainted_next,
                    "{st:?} --{e:?}--> {next:?} without Completed or Fenced"
                );
                if st == SlotState::Fenced || st == SlotState::Completed {
                    reached_clearing_after_lifetime = true;
                }
            }
            q.push_back((next, tainted_next));
        }
    }
    // Non-vacuity: all nine states (the eight of §3.5 and HandedOff) are reachable, and a lifetime does end through
    // Completed/Fenced to Clearing.
    let states: HashSet<SlotState> = seen.iter().map(|(s, _)| *s).collect();
    assert_eq!(states.len(), 9, "{states:?}");
    // A HandedOff slot is never reached inside a DMA lifetime (only an Owned slot is handed off).
    assert!(!seen.contains(&(SlotState::HandedOff, true)));
    assert!(
        reached_clearing_after_lifetime && edges > 20,
        "edges={edges}"
    );
}

#[test]
fn ct_tr_04_non_completion_events_never_yield_a_reusable_slot() {
    // From InFlight, the closure over every non-completion event: the slot never becomes Owned, Clearing or Cleared.
    let mut seen = HashSet::new();
    let mut q = VecDeque::from([SlotState::InFlight]);
    while let Some(st) = q.pop_front() {
        if !seen.insert(st) {
            continue;
        }
        for e in Event::NON_COMPLETION {
            let mut s = slot_in(st);
            s.apply(e).unwrap();
            assert!(
                matches!(s.state(), SlotState::InFlight | SlotState::Quarantined),
                "{st:?} --{e:?}--> {:?}",
                s.state()
            );
            assert!(!s.is_reusable());
            q.push_back(s.state());
        }
    }
    // Both are reached: cancel keeps it in flight, a timeout quarantines it.
    assert_eq!(
        seen,
        HashSet::from([SlotState::InFlight, SlotState::Quarantined])
    );
    // The paired positive: a real completion does free it through Clearing.
    let mut s = slot_in(SlotState::InFlight);
    for e in [
        Event::AllCompletionsObserved,
        Event::LastReferenceReleased,
        Event::Zeroed,
    ] {
        s.apply(e).unwrap();
    }
    assert!(s.is_reusable());
}
