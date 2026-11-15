//! CT-ADM-04 (SEAM-21 §10, INV-ADM-03, -11): random interleavings of reserve / commit / release / free on one
//! escrow shard never take a scope past its constraint, and the shard's `reserved` is always exactly the sum of the
//! open reservations (none lost, none double-released).
//!
//! Scope of this test: the escrow arithmetic of slice 2 (`S = 1`, one shard per limited bucket; `escrow.rs` module
//! docs). With one shard the allowance is the constraint itself, so `Σ allowance ≤ constraint` holds by
//! construction; rebalance and fence steps do not exist yet and are tested when `S > 1` lands. Each step stands for
//! one CP-019 transaction on the counters it read for update (TiKV serialises same-key transactions), so a random
//! order of steps from many concurrent requests is a random serial schedule.
//!
//! The PRNG is a fixed-seed splitmix64, so every failure reproduces from the seed it prints.
#![allow(clippy::unwrap_used, clippy::panic)]

use nv_stx_admission::escrow::{
    EscrowRefusal, ShardCounts, commit_reserved, fits, free, net_delta, release, reserve,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..=n`.
    fn upto(&mut self, n: u64) -> u64 {
        if n == u64::MAX {
            self.next()
        } else {
            self.next() % (n + 1)
        }
    }
}

/// A uniform index into a non-empty list of `len`.
fn pick(g: &mut Rng, len: usize) -> usize {
    let last = u64::try_from(len - 1).unwrap();
    usize::try_from(g.upto(last)).unwrap()
}

/// An open W1 reservation: the amount reserved and the net change it was reserved for.
struct Open {
    r: u64,
    delta: i128,
}

fn total(s: ShardCounts) -> u128 {
    u128::from(s.committed) + u128::from(s.reserved)
}

/// The test's own model of the stored bytes a commit of net change `d` leaves (independent of `escrow.rs`): the
/// running sum of committed changes, floored at zero (bytes stored before the limit were never counted, module
/// docs).
fn stored_after(stored: i128, d: i128) -> i128 {
    (stored + d).max(0)
}

/// One schedule of `steps` steps under `seed`. The ceiling is lowered now and then (a PATCH below usage): the scope
/// may then sit above it (over-limit, INV-ADM-11), but no step that admits growth may leave it above.
fn run(seed: u64, steps: usize) {
    let mut g = Rng(seed);
    let mut ceiling = 1 + g.upto(1 << 20);
    let mut s = ShardCounts::default();
    let mut open: Vec<Open> = Vec::new();
    // what the committed counter must equal: every successful commit's net change, every free, nothing else
    let mut stored: i128 = 0;
    for step in 0..steps {
        let before = s;
        let ctx = format!("seed {seed} step {step} ceiling {ceiling} before {before:?}");
        match g.upto(9) {
            // W1 reserve: a new key (net = len) or an overwrite (net = len - old), with in-process pending bytes
            0..=3 => {
                let len = g.upto(ceiling / 3 + 1);
                let replaced = (g.upto(2) == 0).then(|| g.upto(ceiling / 3 + 1));
                let pending = if g.upto(4) == 0 {
                    g.upto(ceiling / 8 + 1)
                } else {
                    0
                };
                let delta = net_delta(len, replaced);
                let growth = u128::try_from(delta.max(0)).unwrap();
                match reserve(s, pending, delta, ceiling) {
                    Ok((next, r)) => {
                        assert_eq!(u128::from(r), growth, "{ctx}");
                        if r > 0 {
                            // SEAM-21 INV-ADM-03: an admitted growth fits beside everything held and pending
                            assert!(
                                total(next) + u128::from(pending) <= u128::from(ceiling),
                                "{ctx}: admitted past the constraint"
                            );
                            open.push(Open { r, delta });
                        } else {
                            // OD-ADM-06: a net change at or below zero is admitted without a reservation
                            assert_eq!(next, s, "{ctx}");
                        }
                        assert!(fits(s, pending, delta, ceiling), "{ctx}");
                        s = next;
                    }
                    Err(EscrowRefusal::Exceeded) => {
                        assert!(growth > 0, "{ctx}: a net <= 0 change refused");
                        assert!(
                            total(s) + u128::from(pending) + growth > u128::from(ceiling),
                            "{ctx}: refused although it fits"
                        );
                        assert!(!fits(s, pending, delta, ceiling), "{ctx}");
                    }
                    Err(e) => panic!("{ctx}: reserve answered {e:?}"),
                }
            }
            // E8 commit of an open reservation; its net may have moved since W1 (the replaced version shrank or grew)
            4 | 5 if !open.is_empty() => {
                let i = pick(&mut g, open.len());
                let o = open.swap_remove(i);
                let drift = i128::from(g.upto(64)) - 32;
                let d = o.delta + drift;
                match commit_reserved(s, d, o.r, ceiling) {
                    Ok(next) => {
                        stored = stored_after(stored, d);
                        if d > i128::from(o.r) {
                            // the excess over the reservation was rechecked: the bytes now stored plus every
                            // reservation still open fit the constraint (the model's figures, not the shard's)
                            let held: i128 = open.iter().map(|o| i128::from(o.r)).sum();
                            assert!(
                                stored + held <= i128::from(ceiling),
                                "{ctx}: commit excess past the constraint"
                            );
                        }
                        s = next;
                    }
                    Err(EscrowRefusal::Exceeded) => {
                        assert!(
                            d > i128::from(o.r),
                            "{ctx}: a commit within its reservation refused"
                        );
                        // the request fails at commit and its reservation is released, as the caller does
                        s = release(s, o.r);
                    }
                    Err(e) => panic!("{ctx}: commit answered {e:?}"),
                }
            }
            // release of an open reservation (an aborted request)
            6 if !open.is_empty() => {
                let i = pick(&mut g, open.len());
                let o = open.swap_remove(i);
                s = release(s, o.r);
            }
            // a DELETE of counted bytes
            7 => {
                let len = g.upto(u64::try_from(stored).unwrap());
                s = free(s, len);
                stored -= i128::from(len);
                assert!(total(s) <= total(before), "{ctx}");
            }
            // a PATCH: the ceiling is lowered (possibly below usage) or raised
            8 => ceiling = g.upto(ceiling.saturating_mul(2).max(1)),
            _ => {}
        }
        let held: u128 = open.iter().map(|o| u128::from(o.r)).sum();
        assert_eq!(
            u128::from(s.reserved),
            held,
            "seed {seed} step {step}: reserved drifted from the open reservations"
        );
        // the committed counter is exactly the bytes the model says are stored: a commit that under- or
        // over-counts, or a free that removes the wrong amount, fails here
        assert_eq!(
            i128::from(s.committed),
            stored,
            "seed {seed} step {step}: committed drifted from the stored bytes"
        );
    }
    // every open reservation released: nothing stays reserved
    for o in open.drain(..) {
        s = release(s, o.r);
    }
    assert_eq!(
        s.reserved, 0,
        "seed {seed}: reserved left after every release"
    );
}

#[test]
fn ct_adm_04_random_interleavings_never_exceed_the_constraint() {
    for seed in 0..2_000 {
        run(seed, 300);
    }
}

/// A commit naming more than the shard holds reserved is a broken record: refused, nothing changed.
#[test]
fn ct_adm_04_a_commit_of_more_than_is_reserved_is_inconsistent() {
    let s = ShardCounts {
        committed: 10,
        reserved: 5,
    };
    assert_eq!(
        commit_reserved(s, 6, 6, 100),
        Err(EscrowRefusal::Inconsistent)
    );
}
