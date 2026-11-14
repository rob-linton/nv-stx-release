//! S4.4 slice 1 (WP-D3-04 task 3): the compaction planner. It decides WHICH of the mostly-dead segments the kernel's
//! sweep found are compacted, and WHEN: the most-dead first, above a dead-ratio threshold, at most so many per pass,
//! and no faster than a byte rate (a token bucket of live bytes rewritten).
//!
//! Every allocation has its own planner ([`AllocationPlanners`]): its own per-pass segment budget and its own byte
//! bucket, so one namespace that keeps producing mostly-dead segments never takes another's compaction (pilot review
//! HIGH). The bucket is timed by a monotonic clock ([`Instant`]), so a wall-clock step never stalls it.
//!
//! It proposes only (SEAM-03 §3.15; SEAM-05 INV-IO-33: planners have no deletion authority). It sees counts and byte
//! sizes, never a locator, a row or a record: the candidates come from object-io's `reclaim::plan_pass`, which proposes
//! a segment only when every live record is relocatable and no reclaim floor exists, and every chosen one is
//! relocated and switched under object-io's `apply_compaction`, which locks and rechecks each row in the transaction
//! that switches it. Dropping or deferring a candidate is always safe: the segment keeps its bytes.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Instant;

/// What the planner admits, per allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactionPolicy {
    /// A candidate is compacted only when more than this percentage of its records is dead. 50 (the default) is
    /// object-io's own floor (more dead than live); 100 or more admits nothing (compaction off).
    pub min_dead_pct: u8,
    /// The most segments one pass compacts in one allocation.
    pub segments_per_pass: usize,
    /// Live bytes per second one allocation's bucket refills: the long-run rate of its compaction rewrites.
    pub rate_bytes_per_s: u64,
    /// One allocation's bucket capacity, and its content at start: the most live bytes one burst rewrites. Keep it at
    /// least object-io's per-compaction byte bound (`COMPACT_MAX_BYTES`, 64 MiB), or the largest candidates never fit.
    pub burst_bytes: u64,
}

impl Default for CompactionPolicy {
    /// At least the S4.3 slice 2 bound per allocation: a burst of 4 segments of at most 64 MiB live (256 MiB), refilled
    /// at 5 MiB/s, so a 60 s tick refills 300 MiB, more than that bound.
    fn default() -> Self {
        Self {
            min_dead_pct: 50,
            segments_per_pass: 4,
            rate_bytes_per_s: 5 << 20,
            burst_bytes: 256 << 20,
        }
    }
}

/// One mostly-dead segment, as the planner sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Live records a compaction would copy.
    pub live_records: usize,
    /// Dead records whose space the source's reclaim returns.
    pub dead_records: usize,
    /// Live bytes a compaction would copy (the bucket's cost).
    pub live_bytes: u64,
}

/// What [`CompactionPlanner::select`] decided for one call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// Indices into the candidates, best first: compact these.
    pub chosen: Vec<usize>,
    /// Candidates at or below the policy's dead ratio.
    pub below_threshold: usize,
    /// Candidates above it held back by the pass's segment budget or the byte bucket (a later pass may take them).
    pub deferred: usize,
}

/// One allocation's planner state across passes: the byte bucket and the current pass's segment budget.
#[derive(Debug)]
pub struct CompactionPlanner {
    policy: CompactionPolicy,
    tokens: u64,
    last: Option<Instant>,
    pass_left: usize,
}

fn wide(n: usize) -> u128 {
    u128::try_from(n).unwrap_or(u128::MAX)
}

impl Candidate {
    fn total(self) -> u128 {
        wide(self.live_records).saturating_add(wide(self.dead_records))
    }

    /// More than `pct` percent of the records dead (checked u128, no float).
    fn above(self, pct: u8) -> bool {
        let total = self.total();
        total > 0
            && wide(self.dead_records).saturating_mul(100) > u128::from(pct).saturating_mul(total)
    }

    /// Best first: the higher dead ratio (cross-multiplied), then the fewer live bytes (cheaper for the same yield).
    fn rank(self, other: Self) -> core::cmp::Ordering {
        let mine = wide(self.dead_records).saturating_mul(other.total());
        let theirs = wide(other.dead_records).saturating_mul(self.total());
        theirs
            .cmp(&mine)
            .then(self.live_bytes.cmp(&other.live_bytes))
    }
}

impl CompactionPlanner {
    /// A planner under `policy`, its bucket full.
    pub fn new(policy: CompactionPolicy) -> Self {
        Self {
            policy,
            tokens: policy.burst_bytes,
            last: None,
            pass_left: 0,
        }
    }

    /// The policy.
    pub fn policy(&self) -> CompactionPolicy {
        self.policy
    }

    /// Live bytes the bucket holds now.
    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    /// Starts a pass at the monotonic `now`: refills the bucket for the time since the latest pass seen, up to the
    /// burst, and resets the pass's segment budget. An `Instant` never goes back with the wall clock; a stale `now`
    /// (earlier than the latest seen) refills nothing and leaves the latest in place.
    pub fn begin_pass(&mut self, now: Instant) {
        if let Some(last) = self.last {
            let elapsed_ms = now.saturating_duration_since(last).as_millis();
            let add = u128::from(self.policy.rate_bytes_per_s).saturating_mul(elapsed_ms) / 1_000;
            let filled = u128::from(self.tokens).saturating_add(add);
            self.tokens =
                u64::try_from(filled.min(u128::from(self.policy.burst_bytes))).unwrap_or(u64::MAX);
        }
        self.last = Some(self.last.map_or(now, |l| l.max(now)));
        self.pass_left = self.policy.segments_per_pass;
    }

    /// Chooses among the allocation's `candidates` (in scan order): those above the dead ratio, best first, while the
    /// pass's segment budget and the bucket last. Strict order: the first that does not fit stops the choice, so the
    /// best candidate is the next one taken once the bucket refills, and a large one is never starved by smaller ones.
    pub fn select(&mut self, candidates: &[Candidate]) -> Selection {
        let mut eligible: Vec<usize> = (0..candidates.len())
            .filter(|&i| {
                candidates
                    .get(i)
                    .is_some_and(|c| c.above(self.policy.min_dead_pct))
            })
            .collect();
        let below_threshold = candidates.len() - eligible.len();
        // a stable sort: ties keep scan order
        eligible.sort_by(|&a, &b| match (candidates.get(a), candidates.get(b)) {
            (Some(a), Some(b)) => a.rank(*b),
            _ => core::cmp::Ordering::Equal,
        });
        let mut chosen = Vec::new();
        for (n, &i) in eligible.iter().enumerate() {
            let Some(c) = candidates.get(i) else { continue };
            if self.pass_left == 0 || c.live_bytes > self.tokens {
                return Selection {
                    chosen,
                    below_threshold,
                    deferred: eligible.len() - n,
                };
            }
            self.pass_left -= 1;
            self.tokens -= c.live_bytes;
            chosen.push(i);
        }
        Selection {
            chosen,
            below_threshold,
            deferred: 0,
        }
    }
}

/// One [`CompactionPlanner`] per allocation key `K`, under one policy: no allocation's candidates, budget or bucket
/// affect another's. A planner is created, its bucket full, the first time its allocation is seen; the map holds one
/// entry per allocation the caller visits (storage: per namespace it remembers, per pool).
#[derive(Debug)]
pub struct AllocationPlanners<K> {
    policy: CompactionPolicy,
    planners: HashMap<K, CompactionPlanner>,
}

impl<K: Eq + Hash> AllocationPlanners<K> {
    /// No allocation seen yet, each to be planned under `policy`.
    pub fn new(policy: CompactionPolicy) -> Self {
        Self {
            policy,
            planners: HashMap::new(),
        }
    }

    /// The policy.
    pub fn policy(&self) -> CompactionPolicy {
        self.policy
    }

    /// `allocation`'s turn in a pass at the monotonic `now`: its planner's [`CompactionPlanner::begin_pass`], then its
    /// [`CompactionPlanner::select`] over its own `candidates`.
    pub fn select(&mut self, allocation: K, now: Instant, candidates: &[Candidate]) -> Selection {
        let policy = self.policy;
        let planner = self
            .planners
            .entry(allocation)
            .or_insert_with(|| CompactionPlanner::new(policy));
        planner.begin_pass(now);
        planner.select(candidates)
    }

    /// Allocations seen.
    pub fn len(&self) -> usize {
        self.planners.len()
    }

    /// No allocation seen.
    pub fn is_empty(&self) -> bool {
        self.planners.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cand(live: usize, dead: usize, live_bytes: u64) -> Candidate {
        Candidate {
            live_records: live,
            dead_records: dead,
            live_bytes,
        }
    }

    fn policy(segments: usize, rate: u64, burst: u64) -> CompactionPolicy {
        CompactionPolicy {
            segments_per_pass: segments,
            rate_bytes_per_s: rate,
            burst_bytes: burst,
            ..CompactionPolicy::default()
        }
    }

    fn planner(segments: usize, rate: u64, burst: u64) -> CompactionPlanner {
        CompactionPlanner::new(policy(segments, rate, burst))
    }

    fn ms(t0: Instant, n: u64) -> Instant {
        t0 + Duration::from_millis(n)
    }

    /// The most-dead segment first, ties to the fewer live bytes then scan order; at or below the ratio never.
    #[test]
    fn candidates_rank_by_dead_ratio_and_the_threshold_drops_the_rest() {
        let t0 = Instant::now();
        let mut p = planner(10, 0, u64::MAX);
        p.begin_pass(t0);
        let cands = [
            cand(4, 6, 100), // 60 %
            cand(1, 9, 100), // 90 %
            cand(5, 5, 100), // 50 %: not more dead than live
            cand(2, 8, 300), // 80 %
            cand(2, 8, 200), // 80 %, cheaper
            cand(0, 0, 0),   // empty: never
        ];
        let s = p.select(&cands);
        assert_eq!(s.chosen, vec![1, 4, 3, 0]);
        assert_eq!(s.below_threshold, 2);
        assert_eq!(s.deferred, 0);
        let mut strict = CompactionPlanner::new(CompactionPolicy {
            min_dead_pct: 75,
            ..CompactionPolicy::default()
        });
        strict.begin_pass(t0);
        assert_eq!(strict.select(&cands).chosen, vec![1, 4, 3]);
        let mut off = CompactionPlanner::new(CompactionPolicy {
            min_dead_pct: 100,
            ..CompactionPolicy::default()
        });
        off.begin_pass(t0);
        let s = off.select(&cands);
        assert!(s.chosen.is_empty(), "100 %: compaction off");
        assert_eq!(s.below_threshold, cands.len());
    }

    /// One planner's segment budget holds for its pass and resets at the next pass.
    #[test]
    fn the_segment_budget_holds_for_a_pass_and_resets() {
        let t0 = Instant::now();
        let mut p = planner(2, 0, u64::MAX);
        p.begin_pass(t0);
        let s = p.select(&[cand(1, 9, 1), cand(1, 3, 1)]);
        assert_eq!(s.chosen, vec![0, 1]);
        let s = p.select(&[cand(1, 9, 1)]);
        assert!(s.chosen.is_empty(), "the pass's budget is spent");
        assert_eq!(s.deferred, 1);
        p.begin_pass(ms(t0, 1));
        assert_eq!(p.select(&[cand(1, 9, 1)]).chosen, vec![0]);
    }

    /// The bucket: a candidate costs its live bytes; one that does not fit stops the choice (strict order, the best
    /// waits rather than being overtaken), the bucket refills at the rate up to the burst; a stale instant refills
    /// nothing and the next later one refills from the latest seen.
    #[test]
    fn the_byte_bucket_defers_refills_and_caps() {
        let t0 = Instant::now();
        let mut p = planner(10, 1_000, 5_000);
        p.begin_pass(ms(t0, 10_000));
        assert_eq!(p.tokens(), 5_000, "full at start");
        let cands = [cand(1, 9, 4_000), cand(1, 3, 2_000), cand(1, 2, 500)];
        let s = p.select(&cands);
        assert_eq!(s.chosen, vec![0], "the best fits");
        assert_eq!(
            s.deferred, 2,
            "the next does not fit; the cheaper third waits behind it"
        );
        assert_eq!(p.tokens(), 1_000);
        p.begin_pass(ms(t0, 10_999));
        assert_eq!(p.tokens(), 1_999, "999 ms at 1000 B/s");
        assert!(p.select(&cands[1..]).chosen.is_empty());
        p.begin_pass(ms(t0, 5_000));
        assert_eq!(p.tokens(), 1_999, "a stale instant refills nothing");
        p.begin_pass(ms(t0, 11_000));
        assert_eq!(p.tokens(), 2_000, "timed from the latest instant seen");
        assert_eq!(p.select(&cands[1..]).chosen, vec![0]);
        p.begin_pass(ms(t0, 1_000_000_000));
        assert_eq!(p.tokens(), 5_000, "capped at the burst");
        let mut zero = planner(10, 1 << 30, 0);
        zero.begin_pass(t0);
        zero.begin_pass(ms(t0, 60_000));
        let s = zero.select(&cands);
        assert!(s.chosen.is_empty(), "a zero burst admits nothing");
        assert_eq!(s.deferred, 3);
    }

    /// Pilot review MED: the bucket is timed by a monotonic clock, which never goes back, so it refills on every pass
    /// a tick apart whatever the wall clock does (a backward NTP step used to stall it until the wall clock caught up).
    /// Passes a tick apart on that clock each refill exactly the tick's bytes after a drain.
    #[test]
    fn the_bucket_refills_on_a_monotonic_clock_every_pass() {
        let t0 = Instant::now();
        let mut p = planner(100, 1_000, 1_000_000);
        p.begin_pass(t0);
        assert_eq!(
            p.select(&[cand(0, 1, 1_000_000)]).chosen,
            vec![0],
            "drained"
        );
        for tick in 1..=5u64 {
            let now = ms(t0, tick * 60_000);
            assert!(now > t0, "a monotonic clock only moves forward");
            p.begin_pass(now);
            assert_eq!(p.tokens(), 60_000, "tick {tick}: 60 s at 1000 B/s");
            assert_eq!(p.select(&[cand(0, 1, 60_000)]).chosen, vec![0]);
        }
        p.begin_pass(ms(t0, 5 * 60_000));
        assert_eq!(p.tokens(), 0, "no time since the last pass, no bytes");
    }

    /// Pilot review HIGH: every allocation has its own budget and bucket. Allocation A keeps proposing 6 mostly-dead
    /// segments every pass, more than its 4-segment budget; allocation B, visited after A in the same pass, proposes
    /// one, and B's is chosen in that very pass, every pass. A draining its bucket leaves B's full. Falsifier: one
    /// shared planner gives A all 4 and B none.
    #[test]
    fn a_busy_allocation_never_takes_another_allocations_compaction() {
        let t0 = Instant::now();
        let mut planners = AllocationPlanners::new(CompactionPolicy::default());
        let a_cands = [cand(1, 9, 1 << 20); 6];
        let b_cands = [cand(2, 8, 1 << 20)];
        for pass in 0..3u64 {
            let now = ms(t0, pass * 60_000);
            let a = planners.select("A", now, &a_cands);
            assert_eq!(a.chosen.len(), 4, "pass {pass}: A gets its own 4");
            assert_eq!(a.deferred, 2);
            let b = planners.select("B", now, &b_cands);
            assert_eq!(
                b.chosen,
                vec![0],
                "pass {pass}: B is compacted in the same pass"
            );
        }
        assert_eq!(planners.len(), 2);
        let mut tight = AllocationPlanners::new(policy(4, 0, 64 << 20));
        let big = [cand(0, 1, 64 << 20)];
        assert_eq!(tight.select("A", t0, &big).chosen, vec![0]);
        assert!(
            tight.select("A", ms(t0, 60_000), &big).chosen.is_empty(),
            "A's bucket is drained"
        );
        assert_eq!(
            tight.select("B", ms(t0, 60_000), &big).chosen,
            vec![0],
            "B's bucket is its own, still full"
        );
    }
}
