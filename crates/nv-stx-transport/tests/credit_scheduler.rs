//! The lb window-slot credit scheduler (WP-D0-16 P2a; plan §3.4; SEAM-09 §3.9, INV-TR-15). Each refusal is paired with
//! the acceptance it must not break, and a seeded property test drives random traffic against the invariants.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use nv_stx_transport::window::credit::{
    AdmitRefusal, BadConfig, CreditRefusal, CreditScheduler, MAX_TARGET, MIN_GRANTS, StreamClass,
};
use nv_stx_types::id::NamespaceId;

const D: StreamClass = StreamClass::Data;
const C: StreamClass = StreamClass::Control;

fn ns(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}

/// A pool with plenty of free slots by its own count (the scheduler's count then decides).
const FREE: u32 = u32::MAX;

#[test]
fn config_needs_the_minimum_grant_plus_the_reserve() {
    assert_eq!(CreditScheduler::new(3, 2).err(), Some(BadConfig));
    assert!(CreditScheduler::new(4, 2).is_ok());
    assert_eq!(CreditScheduler::new(1, 0).err(), Some(BadConfig));
    assert!(CreditScheduler::new(2, 0).is_ok());
}

#[test]
fn a_stream_starts_only_with_two_grantable_slots_by_both_counts() {
    let mut s = CreditScheduler::new(4, 0).unwrap();
    assert_eq!(s.admit(1, ns(1), D, FREE), Ok(MIN_GRANTS));
    assert_eq!(s.admit(2, ns(1), D, FREE), Ok(MIN_GRANTS));
    // The scheduler's own count: 4 of 4 held.
    assert_eq!(s.admit(3, ns(1), D, FREE), Err(AdmitRefusal::NoCapacity));
    // One slot back is still not two.
    s.release(1).unwrap();
    assert_eq!(s.admit(3, ns(1), D, FREE), Err(AdmitRefusal::NoCapacity));
    s.release(1).unwrap();
    assert_eq!(s.admit(3, ns(1), D, FREE), Ok(MIN_GRANTS));
    s.check_invariants().unwrap();

    // The pool's count is the authority: the scheduler has room, the pool says one free.
    let mut p = CreditScheduler::new(16, 0).unwrap();
    assert_eq!(p.admit(1, ns(1), D, 1), Err(AdmitRefusal::NoCapacity));
    assert_eq!(p.held_total(), 0);
    assert_eq!(p.admit(1, ns(1), D, 2), Ok(MIN_GRANTS));
    // A duplicate is refused; a new ID is admitted.
    assert_eq!(
        p.admit(1, ns(2), D, FREE),
        Err(AdmitRefusal::DuplicateStream)
    );
    assert_eq!(p.admit(2, ns(2), D, FREE), Ok(MIN_GRANTS));
    p.check_invariants().unwrap();
}

#[test]
fn a_data_stream_never_uses_the_control_reserve() {
    let mut s = CreditScheduler::new(4, 2).unwrap();
    assert_eq!(s.admit(1, ns(1), D, FREE), Ok(2));
    // Two slots are free, but they are the control reserve.
    assert_eq!(s.admit(2, ns(1), D, FREE), Err(AdmitRefusal::NoCapacity));
    s.set_wanting(1, true).unwrap();
    assert_eq!(s.next_grant(FREE), None);
    // A control stream may use them.
    assert_eq!(s.admit(3, ns(1), C, FREE), Ok(2));
    assert_eq!(s.held_total(), 4);
    s.check_invariants().unwrap();
}

#[test]
fn the_target_is_pool_over_streams_clamped_to_two_and_eight() {
    let mut s = CreditScheduler::new(16, 0).unwrap();
    assert_eq!(s.target(), MAX_TARGET);
    s.admit(1, ns(1), D, FREE).unwrap();
    assert_eq!(s.target(), 8);
    for id in 2..=4 {
        s.admit(id, ns(1), D, FREE).unwrap();
    }
    assert_eq!(s.target(), 4);
    let mut many = CreditScheduler::new(512, 0).unwrap();
    for id in 0..256 {
        many.admit(id, ns(1), D, FREE).unwrap();
    }
    assert_eq!(many.target(), MIN_GRANTS);

    // A stream at its target gets no grant; one under it does.
    let mut t = CreditScheduler::new(8, 0).unwrap();
    t.admit(1, ns(1), D, FREE).unwrap();
    t.admit(2, ns(1), D, FREE).unwrap();
    assert_eq!(t.target(), 4);
    t.set_wanting(1, true).unwrap();
    assert_eq!(t.next_grant(FREE), Some(1));
    assert_eq!(t.next_grant(FREE), Some(1));
    assert_eq!(t.held(1), Some(4));
    assert_eq!(t.next_grant(FREE), None);
    t.set_wanting(2, true).unwrap();
    assert_eq!(t.next_grant(FREE), Some(2));
    t.check_invariants().unwrap();
}

#[test]
fn contended_grants_are_shared_by_namespace_not_by_stream() {
    // Namespace A has 8 streams, namespace B has 1. Pool 64, so target = 64 / 9 = 7.
    let mut s = CreditScheduler::new(64, 0).unwrap();
    for id in 0..8 {
        s.admit(id, ns(0xA), D, FREE).unwrap();
        s.set_wanting(id, true).unwrap();
    }
    s.admit(100, ns(0xB), D, FREE).unwrap();
    s.set_wanting(100, true).unwrap();
    assert_eq!(s.target(), 7);
    // B can take 5 more before its target. In the first 10 contended grants, B gets 5 (half), not 10/9.
    let first: Vec<u64> = (0..10).map(|_| s.next_grant(FREE).unwrap()).collect();
    let b = first.iter().filter(|id| **id == 100).count();
    assert_eq!(b, 5, "{first:?}");
    // Inside A, the grants spread over its streams.
    let a: std::collections::BTreeSet<u64> =
        first.iter().copied().filter(|id| *id != 100).collect();
    assert_eq!(a.len(), 5, "{first:?}");
    s.check_invariants().unwrap();

    // The paired positive: with B not wanting, A takes every grant.
    let mut q = CreditScheduler::new(64, 0).unwrap();
    for id in 0..8 {
        q.admit(id, ns(0xA), D, FREE).unwrap();
        q.set_wanting(id, true).unwrap();
    }
    q.admit(100, ns(0xB), D, FREE).unwrap();
    for _ in 0..10 {
        assert_ne!(q.next_grant(FREE), Some(100));
    }
}

#[test]
fn grants_are_never_revoked_when_the_target_drops() {
    let mut s = CreditScheduler::new(16, 0).unwrap();
    s.admit(1, ns(1), D, FREE).unwrap();
    s.set_wanting(1, true).unwrap();
    while s.next_grant(FREE).is_some() {}
    assert_eq!(s.held(1), Some(8));
    for id in 2..=4 {
        s.admit(id, ns(1), D, FREE).unwrap();
    }
    // The target is now 4. Stream 1 keeps its 8 and gets nothing new.
    assert_eq!(s.target(), 4);
    assert_eq!(s.held(1), Some(8));
    assert_eq!(s.next_grant(FREE), None);
    // Under its target again, it is granted again.
    for _ in 0..5 {
        s.release(1).unwrap();
    }
    assert_eq!(s.held(1), Some(3));
    assert_eq!(s.next_grant(FREE), Some(1));
    s.check_invariants().unwrap();
}

#[test]
fn releases_need_a_held_slot_and_a_closed_stream_goes_with_its_last_slot() {
    let mut s = CreditScheduler::new(8, 0).unwrap();
    assert_eq!(s.release(9), Err(CreditRefusal::UnknownStream));
    s.admit(1, ns(1), D, FREE).unwrap();
    s.release(1).unwrap();
    s.release(1).unwrap();
    assert_eq!(s.release(1), Err(CreditRefusal::NothingHeld));
    assert_eq!(s.held_total(), 0);
    // Closed while holding: forgotten only after the last release.
    s.admit(2, ns(1), D, FREE).unwrap();
    s.close(2).unwrap();
    assert_eq!(s.streams(), 2);
    s.release(2).unwrap();
    assert_eq!(s.streams(), 2);
    s.release(2).unwrap();
    assert_eq!(s.streams(), 1);
    assert_eq!(s.held(2), None);
    // Closed while holding nothing: forgotten at once.
    s.close(1).unwrap();
    assert_eq!(s.streams(), 0);
    s.check_invariants().unwrap();
}

#[test]
fn a_reservation_the_pool_refuses_is_undone() {
    let mut s = CreditScheduler::new(8, 0).unwrap();
    s.admit(1, ns(1), D, FREE).unwrap();
    s.set_wanting(1, true).unwrap();
    assert_eq!(s.next_grant(FREE), Some(1));
    assert_eq!(s.held_total(), 3);
    s.grant_refused(1).unwrap();
    assert_eq!(s.held_total(), 2);
    // The paired positive: the next grant works.
    assert_eq!(s.next_grant(FREE), Some(1));
    assert_eq!(s.held_total(), 3);
    // An admission whose pool grants both fail holds nothing once closed.
    s.admit(2, ns(2), D, FREE).unwrap();
    s.grant_refused(2).unwrap();
    s.grant_refused(2).unwrap();
    assert_eq!(s.grant_refused(2), Err(CreditRefusal::NothingHeld));
    s.close(2).unwrap();
    assert_eq!(s.held(2), None);
    assert_eq!(s.held_total(), 3);
    // A grant is never made with no free slot in the pool.
    assert_eq!(s.next_grant(0), None);
    s.check_invariants().unwrap();
}

#[test]
fn streams_are_bounded_by_admission() {
    let mut s = CreditScheduler::new(64, 0).unwrap();
    let mut id = 0;
    while s.admit(id, ns((id % 5) as u8 + 1), D, FREE).is_ok() {
        id += 1;
    }
    assert_eq!(s.streams(), 64 / MIN_GRANTS as usize);
}

/// xorshift64*: a seeded generator, so no new dependency and every failure reproduces.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_traffic_never_breaks_the_invariants() {
    for (seed, pool, reserve) in [
        (1u64, 8u32, 0u32),
        (2, 16, 2),
        (3, 64, 4),
        (4, 512, 16),
        (5, 5, 3),
    ] {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut s = CreditScheduler::new(pool, reserve).unwrap();
        // The pool's own free count, as the caller would read it (it may run short of the scheduler's view).
        let mut pool_free = pool;
        let mut live: Vec<u64> = Vec::new();
        let mut next_id = 0u64;
        let (mut grants, mut refusals) = (0u32, 0u32);
        for _ in 0..20_000 {
            match rng.below(10) {
                0 | 1 => {
                    let class = if rng.below(4) == 0 { C } else { D };
                    // Namespace bytes 1..=6: an all-zero ID is invalid (SEAM-02).
                    match s.admit(next_id, ns(rng.below(6) as u8 + 1), class, pool_free) {
                        Ok(n) => {
                            pool_free -= n;
                            live.push(next_id);
                        }
                        Err(AdmitRefusal::NoCapacity) => refusals += 1,
                        Err(e) => panic!("{e:?}"),
                    }
                    next_id += 1;
                }
                2 | 3 if !live.is_empty() => {
                    let id = live[rng.below(live.len() as u64) as usize];
                    s.set_wanting(id, rng.below(3) != 0).unwrap();
                }
                4..=6 => {
                    let before = s.target();
                    if let Some(id) = s.next_grant(pool_free) {
                        // A grant goes only to a stream under its target, and takes a pool slot.
                        assert!(s.held(id).unwrap() <= before, "seed {seed}");
                        if rng.below(20) == 0 {
                            s.grant_refused(id).unwrap();
                        } else {
                            pool_free -= 1;
                            grants += 1;
                        }
                    }
                }
                7 | 8 if !live.is_empty() => {
                    let id = live[rng.below(live.len() as u64) as usize];
                    if s.release(id).is_ok() {
                        pool_free += 1;
                    }
                }
                _ if !live.is_empty() => {
                    let at = rng.below(live.len() as u64) as usize;
                    let id = live.swap_remove(at);
                    s.close(id).unwrap();
                    // Its slots come back one by one.
                    while s.release(id).is_ok() {
                        pool_free += 1;
                    }
                    assert_eq!(s.held(id), None, "seed {seed}");
                }
                _ => {}
            }
            s.check_invariants().unwrap();
            assert_eq!(
                s.held_total() + pool_free,
                pool,
                "seed {seed}: scheduler and pool disagree"
            );
        }
        // The run exercised both outcomes.
        assert!(
            grants > 0 && refusals > 0,
            "seed {seed}: grants {grants} refusals {refusals}"
        );
    }
}
