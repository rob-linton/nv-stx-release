//! S4.4 slice 2 (WP-D3-04 task 1): the scrub planner. It decides WHICH sealed segments are re-read and verified, and
//! WHEN: least recently scrubbed first (never-scrubbed before any), no faster than a byte rate (a token bucket of
//! segment bytes timed by a monotonic clock, as CP-017's compaction planner is).
//!
//! It plans only, with no I/O: it sees segment keys and byte lengths, never a path, a locator or a record. The caller
//! reads and verifies each chosen segment (CP-014 `verify_segment_blocking`) and quarantines what it finds corrupt.
//! Deferring a segment is always safe: its bytes stay where they are and a later pass takes it.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Instant;

/// What the planner admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrubPolicy {
    /// Segment bytes per second the bucket refills: the long-run scrub rate. 0 is off: nothing is ever chosen.
    pub bytes_per_s: u64,
    /// The bucket's capacity, and its content at start: the most bytes one pass reads. A segment larger than this is
    /// still taken when the bucket is full, so no segment is starved.
    pub burst_bytes: u64,
}

/// One node's scrub planner across passes, keyed by segment `K`.
#[derive(Debug)]
pub struct ScrubPlanner<K> {
    policy: ScrubPolicy,
    tokens: u64,
    last: Option<Instant>,
    /// The pass each segment was last chosen in; only segments the latest pass listed are kept.
    scrubbed: HashMap<K, u64>,
    pass: u64,
}

impl<K: Copy + Eq + Hash> ScrubPlanner<K> {
    /// A planner under `policy`, its bucket full and no segment scrubbed.
    pub fn new(policy: ScrubPolicy) -> Self {
        Self {
            policy,
            tokens: policy.burst_bytes,
            last: None,
            scrubbed: HashMap::new(),
            pass: 0,
        }
    }

    /// Bytes the bucket holds now.
    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    /// One pass at the monotonic `now` over every sealed segment the caller listed (`(key, bytes)`, in listing
    /// order): refills the bucket for the time since the latest pass seen (a stale `now` refills nothing), then
    /// chooses least recently scrubbed first while the bucket lasts. Strict order: the first that does not fit stops
    /// the choice, so the most overdue segment is the next taken; one larger than the burst is taken on a full bucket.
    /// Returns indices into `segments`, in the order to scrub.
    pub fn select(&mut self, now: Instant, segments: &[(K, u64)]) -> Vec<usize> {
        if let Some(last) = self.last {
            let elapsed_ms = now.saturating_duration_since(last).as_millis();
            let add = u128::from(self.policy.bytes_per_s).saturating_mul(elapsed_ms) / 1_000;
            let filled = u128::from(self.tokens).saturating_add(add);
            self.tokens =
                u64::try_from(filled.min(u128::from(self.policy.burst_bytes))).unwrap_or(u64::MAX);
        }
        self.last = Some(self.last.map_or(now, |l| l.max(now)));
        self.pass = self.pass.saturating_add(1);
        // a segment no longer listed (reclaimed) is forgotten, so the map never outgrows the pool
        self.scrubbed
            .retain(|k, _| segments.iter().any(|(s, _)| s == k));
        if self.policy.bytes_per_s == 0 {
            return Vec::new();
        }
        let mut order: Vec<usize> = (0..segments.len()).collect();
        // a stable sort: never-scrubbed first (None), then the oldest pass; ties keep listing order
        order.sort_by_key(|&i| {
            segments
                .get(i)
                .and_then(|(k, _)| self.scrubbed.get(k).copied())
        });
        let mut chosen = Vec::new();
        for i in order {
            let Some(&(key, bytes)) = segments.get(i) else {
                continue;
            };
            let full = self.tokens >= self.policy.burst_bytes;
            if bytes > self.tokens && !(full && bytes > self.policy.burst_bytes) {
                break;
            }
            self.tokens = self.tokens.saturating_sub(bytes);
            self.scrubbed.insert(key, self.pass);
            chosen.push(i);
        }
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn planner(rate: u64, burst: u64) -> ScrubPlanner<u8> {
        ScrubPlanner::new(ScrubPolicy {
            bytes_per_s: rate,
            burst_bytes: burst,
        })
    }

    fn ms(t0: Instant, n: u64) -> Instant {
        t0 + Duration::from_millis(n)
    }

    /// Never-scrubbed segments first in listing order, then least recently scrubbed; a reclaimed segment is forgotten
    /// and, listed again later, counts as never scrubbed.
    #[test]
    fn segments_are_taken_least_recently_scrubbed_first() {
        let t0 = Instant::now();
        let mut p = planner(1, 2);
        let segs = [(1u8, 1), (2, 1), (3, 1), (4, 1)];
        assert_eq!(
            p.select(t0, &segs),
            vec![0, 1],
            "never scrubbed, listing order"
        );
        p.tokens = 2;
        assert_eq!(
            p.select(ms(t0, 1), &segs),
            vec![2, 3],
            "the never-scrubbed rest"
        );
        p.tokens = 2;
        assert_eq!(
            p.select(ms(t0, 2), &segs),
            vec![0, 1],
            "then the oldest pass"
        );
        p.tokens = 1;
        let fresh = [(1u8, 1), (2, 1), (3, 1), (4, 1), (5, 1)];
        assert_eq!(
            p.select(ms(t0, 3), &fresh),
            vec![4],
            "a new segment before any scrubbed"
        );
        p.tokens = 2;
        assert_eq!(p.select(ms(t0, 4), &[(3u8, 1), (4, 1)]), vec![0, 1]);
        p.tokens = 2;
        assert_eq!(
            p.select(ms(t0, 5), &[(3u8, 1), (1, 1)]),
            vec![1, 0],
            "1 left the listing, so it was forgotten: never scrubbed again, before 3"
        );
    }

    /// Each pass reads at most what the bucket holds; the first that does not fit stops the choice (the most overdue
    /// waits rather than being overtaken by a smaller one); a zero rate is off.
    #[test]
    fn the_byte_budget_holds_per_pass() {
        let t0 = Instant::now();
        let mut p = planner(1_000, 5_000);
        let segs = [(1u8, 3_000), (2, 3_000), (3, 500)];
        assert_eq!(
            p.select(t0, &segs),
            vec![0],
            "the second does not fit; the third waits"
        );
        assert_eq!(p.tokens(), 2_000);
        assert!(
            p.select(ms(t0, 999), &segs).is_empty(),
            "2 999 bytes, 3 000 wanted"
        );
        assert_eq!(
            p.select(ms(t0, 1_500), &segs),
            vec![1, 2],
            "3 500 bytes: both fit"
        );
        let mut off = planner(0, 5_000);
        assert!(
            off.select(t0, &segs).is_empty(),
            "a zero rate scrubs nothing"
        );
        assert!(off.select(ms(t0, 60_000), &segs).is_empty());
    }

    /// A segment larger than the burst is taken once the bucket is full (never starved), emptying it; until full it
    /// waits.
    #[test]
    fn a_segment_larger_than_the_burst_is_taken_on_a_full_bucket() {
        let t0 = Instant::now();
        let mut p = planner(1_000, 4_000);
        let segs = [(1u8, 10_000), (2, 100)];
        assert_eq!(
            p.select(t0, &segs),
            vec![0],
            "full at start: the oversize one goes"
        );
        assert_eq!(p.tokens(), 0);
        assert_eq!(
            p.select(ms(t0, 1_000), &segs),
            vec![1],
            "1 is now the most recently scrubbed"
        );
        assert!(
            p.select(ms(t0, 2_000), &segs).is_empty(),
            "not full: the oversize one waits"
        );
        assert_eq!(p.select(ms(t0, 6_000), &segs), vec![0], "full again");
    }

    /// The bucket is timed by a monotonic clock: a stale instant refills nothing, the next later one refills from the
    /// latest seen, and the content is capped at the burst.
    #[test]
    fn the_bucket_refills_on_a_monotonic_clock() {
        let t0 = Instant::now();
        let mut p = planner(1_000, 5_000);
        assert_eq!(p.select(ms(t0, 10_000), &[(1u8, 5_000)]), vec![0]);
        assert!(p.select(ms(t0, 11_000), &[]).is_empty());
        assert_eq!(p.tokens(), 1_000);
        let _ = p.select(ms(t0, 5_000), &[]);
        assert_eq!(p.tokens(), 1_000, "a stale instant refills nothing");
        let _ = p.select(ms(t0, 11_500), &[]);
        assert_eq!(p.tokens(), 1_500, "timed from the latest instant seen");
        let _ = p.select(ms(t0, 1_000_000), &[]);
        assert_eq!(p.tokens(), 5_000, "capped at the burst");
    }
}
