//! The qualified-time computation of one node (SEAM-06 §3.15.4 steps 1-5 and 9; T2a of the TrustedTime design note).
//!
//! Pure: the caller hands in each source's latest [`SourceSample`] (an NTS reply's interval at the local
//! `CLOCK_BOOTTIME` of receipt, `nts::ntp::Sample`) and the boottime "now"; nothing here reads a clock (rule 8).
//!
//! - Step 1-2: every sample is carried from its receipt to now along boottime and widened by `drift_bound_ppm` of
//!   the carried span; a sample older than `evidence_max_age_ms` is not evidence.
//! - Step 3: the largest set of intersecting intervals (Marzullo's sweep) must have at least `min_agreeing_sources`
//!   members, else `Blocked(SourceDisagreement)`; the qualified interval is that set's intersection. A source whose
//!   carried interval is wider than `2 × max_uncertainty_ms` does not count (XO ruling, 10 November 2026).
//! - Step 4: a half-width above `max_uncertainty_ms`, or too few fresh samples, is `Degraded` once the node has been
//!   `Qualified` (`Qualifying` before).
//! - Step 5: an upper bound more than `rollback_tolerance_ms` below the persisted `TimeFrontier.hwm_lower`, or below
//!   the previous qualified interval carried to now, is `Blocked(Rollback)`; a lower bound more
//!   than `max_forward_step_ms` above that prediction is `Blocked(ForwardJump)`.
//! - Step 9: [`Qualifier::frontier_due`] offers a new `hwm_lower` at most once per `sample_interval_ms`; the caller
//!   CASes it and reports the write through [`Qualifier::frontier_written`].
//!
//! `Blocked` is sticky for the life of the qualifier: only an audited `S/time-verifications` job clears it (§3.15.3),
//! and that route is not here. The bounds are converted to milliseconds outward (lower floored, upper ceiled), so
//! the `QualifiedNow` never claims more than the evidence shows.

use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

use super::{BlockReason, QualifiedNow, TimeEvidenceId, TimeState, TimeUnavailable, UnixMillis};

const NS_PER_MS: i64 = 1_000_000;

/// The `TimePolicy` numbers the computation reads (§3.15.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimePolicyParams {
    /// The policy generation every `QualifiedNow` carries.
    pub generation: TimePolicyGeneration,
    /// Sources whose intervals must intersect (2 in production; 1 only in single-node development).
    pub min_agreeing_sources: u8,
    /// The largest half-width of a qualified interval.
    pub max_uncertainty_ms: u32,
    /// The local clock's rate-error bound.
    pub drift_bound_ppm: u32,
    /// The sampling period, and the least spacing of frontier writes.
    pub sample_interval_ms: u32,
    /// The oldest a sample may be and still count.
    pub evidence_max_age_ms: u32,
    /// The largest step above the carried prediction.
    pub max_forward_step_ms: u32,
    /// The largest step below the frontier or the carried prediction.
    pub rollback_tolerance_ms: u32,
}

impl TimePolicyParams {
    /// The §3.15.2 defaults.
    #[must_use]
    pub const fn defaults(generation: TimePolicyGeneration) -> Self {
        Self {
            generation,
            min_agreeing_sources: 2,
            max_uncertainty_ms: 2_000,
            drift_bound_ppm: 100,
            sample_interval_ms: 32_000,
            evidence_max_age_ms: 300_000,
            max_forward_step_ms: 60_000,
            rollback_tolerance_ms: 2_000,
        }
    }
}

/// One source's interval at the boottime of its receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceSample {
    /// `CLOCK_BOOTTIME` at receipt, ns.
    pub boottime_ns: u64,
    /// Earliest possible true time then, Unix ns.
    pub lower_unix_ns: i64,
    /// Latest possible true time then, Unix ns.
    pub upper_unix_ns: i64,
}

impl From<super::nts::Sample> for SourceSample {
    fn from(s: super::nts::Sample) -> Self {
        Self {
            boottime_ns: s.boottime_ns,
            lower_unix_ns: s.lower_unix_ns,
            upper_unix_ns: s.upper_unix_ns,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Anchor {
    boottime_ns: u64,
    lower: i64,
    upper: i64,
}

/// Carries `[lo, hi]` from `from_ns` to `to_ns` along boottime, widened by `ppm` of the span; `None` if `to < from`
/// or on overflow.
fn carry(lo: i64, hi: i64, from_ns: u64, to_ns: u64, ppm: u32) -> Option<(i64, i64)> {
    let span = to_ns.checked_sub(from_ns)?;
    let widen = u128::from(span).checked_mul(u128::from(ppm))? / 1_000_000;
    let (span, widen) = (i64::try_from(span).ok()?, i64::try_from(widen).ok()?);
    Some((
        lo.checked_add(span)?.checked_sub(widen)?,
        hi.checked_add(span)?.checked_add(widen)?,
    ))
}

/// The largest set of intersecting intervals and its intersection (Marzullo); touching intervals intersect. `tied`
/// is true when another region, disjoint from the returned one, is reached by an equally large set: the sources then
/// agree on two different times and neither may be chosen (review HIGH, 10 November 2026; §3.15.4 step 3).
fn marzullo(intervals: &[(i64, i64)]) -> (usize, i64, i64, bool) {
    // (value, 0 = start, 1 = end): starts sort before ends at the same value
    let mut edges: Vec<(i64, u8)> = intervals
        .iter()
        .flat_map(|&(l, h)| [(l, 0), (h, 1)])
        .collect();
    edges.sort_unstable();
    let (mut count, mut best, mut lo, mut hi, mut tied) = (0usize, 0usize, 0i64, 0i64, false);
    for (i, &(v, kind)) in edges.iter().enumerate() {
        if kind == 0 {
            count += 1;
            if count > best {
                best = count;
                lo = v;
                // the next edge is an end: another start would raise the count and replace this one
                hi = edges.get(i + 1).map_or(v, |e| e.0);
                tied = false;
            } else if count == best && v > hi {
                // Per SEAM-06 §3.15.4 step 3, an equally large agreeing set elsewhere is a disagreement, never the first
                tied = true;
            }
        } else {
            count = count.saturating_sub(1);
        }
    }
    (best, lo, hi, tied)
}

/// The per-node qualification state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qualifier {
    params: TimePolicyParams,
    node: NodeId,
    samples: Vec<Option<SourceSample>>,
    last: Option<Anchor>,
    frontier: Option<UnixMillis>,
    frontier_written_at: Option<u64>,
    blocked: Option<BlockReason>,
    rounds: u64,
}

impl Qualifier {
    /// A qualifier for `sources` admitted sources on `node`, with the persisted frontier `hwm_lower` (if any).
    #[must_use]
    pub fn new(
        params: TimePolicyParams,
        node: NodeId,
        sources: usize,
        hwm_lower: Option<UnixMillis>,
    ) -> Self {
        Self {
            params,
            node,
            samples: vec![None; sources],
            last: None,
            frontier: hwm_lower,
            frontier_written_at: None,
            blocked: None,
            rounds: 0,
        }
    }

    /// Records source `index`'s latest sample. An unknown index or an inverted interval is ignored (`false`).
    pub fn observe(&mut self, index: usize, sample: SourceSample) -> bool {
        if sample.lower_unix_ns > sample.upper_unix_ns {
            return false;
        }
        match self.samples.get_mut(index) {
            Some(slot) => {
                *slot = Some(sample);
                true
            }
            None => false,
        }
    }

    fn unavailable(&self, state: TimeState) -> Result<QualifiedNow, TimeUnavailable> {
        let state = match state {
            // §3.15.3: a node that was never Qualified is still Qualifying; one that was is Degraded
            TimeState::Degraded if self.last.is_none() => TimeState::Qualifying,
            s => s,
        };
        Err(TimeUnavailable { state })
    }

    fn block(&mut self, reason: BlockReason) -> Result<QualifiedNow, TimeUnavailable> {
        self.blocked = Some(reason);
        Err(TimeUnavailable {
            state: TimeState::Blocked(reason),
        })
    }

    /// Qualified time at boottime `now_ns`, or why there is none (§3.15.3 table).
    ///
    /// # Errors
    /// [`TimeUnavailable`]: `Blocked` (sticky), `Degraded`, or `Qualifying`.
    pub fn evaluate(&mut self, now_ns: u64) -> Result<QualifiedNow, TimeUnavailable> {
        if let Some(r) = self.blocked {
            return Err(TimeUnavailable {
                state: TimeState::Blocked(r),
            });
        }
        let p = self.params;
        let max_age = u64::from(p.evidence_max_age_ms).saturating_mul(1_000_000);
        let max_width = i64::from(p.max_uncertainty_ms) * 2 * NS_PER_MS;
        let fresh: Vec<(i64, i64)> = self
            .samples
            .iter()
            .flatten()
            .filter(|s| {
                now_ns
                    .checked_sub(s.boottime_ns)
                    .is_some_and(|age| age <= max_age)
            })
            .filter_map(|s| {
                carry(
                    s.lower_unix_ns,
                    s.upper_unix_ns,
                    s.boottime_ns,
                    now_ns,
                    p.drift_bound_ppm,
                )
            })
            // Per SEAM-06 §3.15.4 step 3 (XO ruling M3, 10 November 2026), a source whose own interval is wider than
            // 2 × max_uncertainty_ms never counts, so one wide (or delay-inflated) source cannot let a bad one
            // intersect a thin edge of it
            .filter(|&(l, h)| h.checked_sub(l).is_some_and(|w| w <= max_width))
            .collect();
        let need = usize::from(p.min_agreeing_sources.max(1));
        if fresh.len() < need {
            return self.unavailable(TimeState::Degraded);
        }
        let (agreeing, lo, hi, tied) = marzullo(&fresh);
        if agreeing < need || tied {
            return self.block(BlockReason::SourceDisagreement);
        }
        if hi.checked_sub(lo).is_none_or(|w| w > max_width) {
            return self.unavailable(TimeState::Degraded);
        }
        let tolerance = i64::from(p.rollback_tolerance_ms) * NS_PER_MS;
        // step 5 (XO ruling M2): the interval's upper bound against the frontier, so normal jitter never blocks
        if let Some(f) = self.frontier
            && hi
                < f.as_millis()
                    .saturating_mul(NS_PER_MS)
                    .saturating_sub(tolerance)
        {
            return self.block(BlockReason::Rollback);
        }
        if let Some(a) = self.last
            && let Some((plo, phi)) =
                carry(a.lower, a.upper, a.boottime_ns, now_ns, p.drift_bound_ppm)
        {
            if hi < plo.saturating_sub(tolerance) {
                return self.block(BlockReason::Rollback);
            }
            if lo > phi.saturating_add(i64::from(p.max_forward_step_ms) * NS_PER_MS) {
                return self.block(BlockReason::ForwardJump);
            }
        }
        self.rounds += 1;
        self.last = Some(Anchor {
            boottime_ns: now_ns,
            lower: lo,
            upper: hi,
        });
        let evidence = TimeEvidenceId::new(self.rounds).ok_or(TimeUnavailable {
            state: TimeState::Qualifying,
        })?;
        QualifiedNow::new(
            UnixMillis::from_millis(lo.div_euclid(NS_PER_MS)),
            UnixMillis::from_millis(
                hi.div_euclid(NS_PER_MS) + i64::from(hi.rem_euclid(NS_PER_MS) != 0),
            ),
            p.generation,
            evidence,
            self.node,
        )
        .map_err(|_| TimeUnavailable {
            state: TimeState::Qualifying,
        })
    }

    /// Step 9: the `hwm_lower` to CAS now, at most once per `sample_interval_ms` and only when it advances the
    /// frontier: the last qualified lower bound, at the boottime it was qualified (never carried forward).
    #[must_use]
    pub fn frontier_due(&self, now_ns: u64) -> Option<UnixMillis> {
        let a = self.last?;
        let spacing = u64::from(self.params.sample_interval_ms).saturating_mul(1_000_000);
        if self
            .frontier_written_at
            .is_some_and(|at| now_ns.saturating_sub(at) < spacing)
        {
            return None;
        }
        let candidate = UnixMillis::from_millis(a.lower.div_euclid(NS_PER_MS));
        (self.frontier.is_none_or(|f| candidate > f)).then_some(candidate)
    }

    /// Records a successful frontier CAS of `hwm_lower` at boottime `now_ns`. The frontier never moves down.
    pub fn frontier_written(&mut self, hwm_lower: UnixMillis, now_ns: u64) {
        self.frontier = Some(self.frontier.map_or(hwm_lower, |f| f.max(hwm_lower)));
        self.frontier_written_at = Some(now_ns);
    }

    /// Records the frontier read from the store this tick (any node's write, §3.15.4 step 9). The step-5 rollback check
    /// then holds every later sample to it, and [`Self::frontier_due`] offers no write that would not advance it. Like
    /// [`Self::frontier_written`], it never moves the frontier down; unlike it, it does not reset the write spacing,
    /// which counts this node's own writes.
    pub fn observe_frontier(&mut self, hwm_lower: UnixMillis) {
        self.frontier = Some(self.frontier.map_or(hwm_lower, |f| f.max(hwm_lower)));
    }

    /// The frontier this qualifier holds.
    #[must_use]
    pub fn frontier(&self) -> Option<UnixMillis> {
        self.frontier
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;
    const T0: i64 = 1_794_268_800_000_000_000; // 2026-11-10T00:00:00Z

    fn node() -> NodeId {
        NodeId::from_bytes([7; 16]).unwrap()
    }

    fn q(min: u8, frontier: Option<UnixMillis>) -> Qualifier {
        let mut p = TimePolicyParams::defaults(TimePolicyGeneration::FIRST);
        p.min_agreeing_sources = min;
        Qualifier::new(p, node(), 2, frontier)
    }

    fn sample(boot_s: u64, mid: i64, half_ms: i64) -> SourceSample {
        SourceSample {
            boottime_ns: boot_s * S,
            lower_unix_ns: mid - half_ms * NS_PER_MS,
            upper_unix_ns: mid + half_ms * NS_PER_MS,
        }
    }

    #[test]
    fn allow_two_agreeing_sources_qualify_to_their_intersection() {
        let mut q = q(2, None);
        assert_eq!(q.evaluate(10 * S).unwrap_err().state, TimeState::Qualifying);
        q.observe(0, sample(10, T0, 5));
        assert_eq!(
            q.evaluate(10 * S).unwrap_err().state,
            TimeState::Qualifying,
            "one of two"
        );
        q.observe(1, sample(10, T0 + 3 * NS_PER_MS, 5));
        let now = q.evaluate(10 * S).unwrap();
        // intersection [T0 − 2 ms, T0 + 5 ms]
        assert_eq!(now.lower().as_millis(), T0 / NS_PER_MS - 2);
        assert_eq!(now.upper().as_millis(), T0 / NS_PER_MS + 5);
        assert_eq!(now.evidence().get(), 1);
        assert_eq!(now.node(), node());
        // carried 100 s later: +100 s, widened by 10 ms each side (100 ppm)
        let later = q.evaluate(110 * S).unwrap();
        assert_eq!(later.lower().as_millis(), T0 / NS_PER_MS + 100_000 - 2 - 10);
        assert_eq!(later.upper().as_millis(), T0 / NS_PER_MS + 100_000 + 5 + 10);
        assert_eq!(later.evidence().get(), 2);
    }

    #[test]
    fn bounds_round_outward_to_milliseconds() {
        let mut q = q(1, None);
        q.observe(
            0,
            SourceSample {
                boottime_ns: S,
                lower_unix_ns: T0 + 1,
                upper_unix_ns: T0 + 1,
            },
        );
        let n = q.evaluate(S).unwrap();
        assert_eq!(
            (n.lower().as_millis(), n.upper().as_millis()),
            (T0 / NS_PER_MS, T0 / NS_PER_MS + 1)
        );
    }

    #[test]
    fn deny_disagreeing_sources_block_and_stay_blocked() {
        let mut q = q(2, None);
        q.observe(0, sample(10, T0, 5));
        q.observe(1, sample(10, T0 + 50 * NS_PER_MS, 5));
        assert_eq!(
            q.evaluate(10 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::SourceDisagreement)
        );
        q.observe(1, sample(11, T0 + S as i64, 5)); // now agreeing again: still blocked
        assert_eq!(
            q.evaluate(11 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::SourceDisagreement)
        );
    }

    #[test]
    fn deny_stale_or_wide_evidence_degrades_after_qualifying() {
        let mut q = q(2, None);
        q.observe(0, sample(10, T0, 5));
        q.observe(1, sample(10, T0, 5));
        q.evaluate(10 * S).unwrap();
        // 300 s is the last fresh instant; 301 s is stale
        q.evaluate(310 * S).unwrap();
        assert_eq!(q.evaluate(311 * S).unwrap_err().state, TimeState::Degraded);
        // fresh but too wide (half-width 2.5 s > 2 s)
        q.observe(0, sample(400, T0 + 390 * S as i64, 2_500));
        q.observe(1, sample(400, T0 + 390 * S as i64, 2_500));
        assert_eq!(q.evaluate(400 * S).unwrap_err().state, TimeState::Degraded);
        // never qualified: the same evidence is Qualifying, not Degraded
        let mut fresh = self::q(2, None);
        fresh.observe(0, sample(400, T0, 2_500));
        fresh.observe(1, sample(400, T0, 2_500));
        assert_eq!(
            fresh.evaluate(400 * S).unwrap_err().state,
            TimeState::Qualifying
        );
    }

    #[test]
    fn deny_rollback_below_the_frontier_or_the_prediction() {
        // the persisted frontier says 10 s later than the sources
        let mut q1 = q(2, Some(UnixMillis::from_millis(T0 / NS_PER_MS + 10_000)));
        q1.observe(0, sample(10, T0, 5));
        q1.observe(1, sample(10, T0, 5));
        assert_eq!(
            q1.evaluate(10 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::Rollback)
        );
        // within the 2 s tolerance: allowed
        let mut q2 = q(2, Some(UnixMillis::from_millis(T0 / NS_PER_MS + 1_000)));
        q2.observe(0, sample(10, T0, 5));
        q2.observe(1, sample(10, T0, 5));
        q2.evaluate(10 * S).unwrap();
        // later samples 10 s behind the carried prediction
        q2.observe(0, sample(20, T0, 5));
        q2.observe(1, sample(20, T0, 5));
        assert_eq!(
            q2.evaluate(20 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::Rollback)
        );
    }

    /// T2b-3 review M1: a frontier another node writes after this qualifier was built reaches the rollback check. A node
    /// started with no frontier qualifies on its own sources. Another node then advances the stored frontier 10 s beyond
    /// them, and the sources' next answer is `Blocked(Rollback)`. A lower stored value never lowers the held frontier,
    /// and no write is offered while the stored one is ahead.
    #[test]
    fn deny_rollback_below_a_frontier_another_node_wrote_after_start() {
        let mut q = q(2, None);
        q.observe(0, sample(10, T0, 5));
        q.observe(1, sample(10, T0, 5));
        q.evaluate(10 * S).unwrap();
        let ahead = UnixMillis::from_millis(T0 / NS_PER_MS + 30_000);
        q.observe_frontier(ahead);
        q.observe_frontier(UnixMillis::from_millis(T0 / NS_PER_MS));
        assert_eq!(q.frontier(), Some(ahead));
        assert_eq!(
            q.frontier_due(10 * S),
            None,
            "no write behind the stored frontier"
        );
        q.observe(0, sample(20, T0 + 10 * S as i64, 5));
        q.observe(1, sample(20, T0 + 10 * S as i64, 5));
        assert_eq!(
            q.evaluate(20 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::Rollback)
        );
        // ALLOW: the same sources with a stored frontier inside the tolerance still qualify
        let mut ok = self::q(2, None);
        ok.observe(0, sample(10, T0, 5));
        ok.observe(1, sample(10, T0, 5));
        ok.evaluate(10 * S).unwrap();
        ok.observe_frontier(UnixMillis::from_millis(T0 / NS_PER_MS + 10_000 + 1_000));
        ok.observe(0, sample(20, T0 + 10 * S as i64, 5));
        ok.observe(1, sample(20, T0 + 10 * S as i64, 5));
        ok.evaluate(20 * S).unwrap();
    }

    /// XO ruling M2: the frontier check reads the upper bound; exactly at hwm_lower − tolerance is allowed, 1 ns
    /// below is Rollback.
    #[test]
    fn the_frontier_rollback_boundary_is_the_upper_bound() {
        let f_ms = T0 / NS_PER_MS + 10_000;
        let at = |upper_ns: i64| {
            let mut q = q(2, Some(UnixMillis::from_millis(f_ms)));
            let s = SourceSample {
                boottime_ns: S,
                lower_unix_ns: upper_ns - 4 * NS_PER_MS,
                upper_unix_ns: upper_ns,
            };
            q.observe(0, s);
            q.observe(1, s);
            q.evaluate(S)
        };
        let edge = (f_ms - 2_000) * NS_PER_MS;
        at(edge).unwrap();
        assert_eq!(
            at(edge - 1).unwrap_err().state,
            TimeState::Blocked(BlockReason::Rollback)
        );
        // normal jitter: the lower bound well below the frontier, the upper bound above it, is not a rollback
        let mut q = q(2, Some(UnixMillis::from_millis(f_ms)));
        let s = SourceSample {
            boottime_ns: S,
            lower_unix_ns: (f_ms - 3_900) * NS_PER_MS,
            upper_unix_ns: (f_ms + 50) * NS_PER_MS,
        };
        q.observe(0, s);
        q.observe(1, s);
        q.evaluate(S).unwrap();
    }

    /// XO ruling M3: a source wider than 2 × max_uncertainty never counts toward min_agreeing.
    #[test]
    fn deny_a_wide_source_does_not_count_and_allow_one_at_the_cap() {
        // DENY: a ±2.5 s source plus one honest ±5 ms source: only one counts, so the node stays Qualifying
        let mut d = q(2, None);
        d.observe(0, sample(10, T0, 2_500));
        d.observe(1, sample(10, T0 + 2_000 * NS_PER_MS, 5));
        assert_eq!(d.evaluate(10 * S).unwrap_err().state, TimeState::Qualifying);
        // ALLOW: a source exactly at the cap (±2 s) counts with an honest one inside it
        let mut a = q(2, None);
        a.observe(0, sample(10, T0, 2_000));
        a.observe(1, sample(10, T0 + 1_000 * NS_PER_MS, 5));
        let n = a.evaluate(10 * S).unwrap();
        assert_eq!(n.lower().as_millis(), T0 / NS_PER_MS + 995);
    }

    #[test]
    fn deny_a_forward_jump_past_the_prediction() {
        let mut q = q(2, None);
        q.observe(0, sample(10, T0, 5));
        q.observe(1, sample(10, T0, 5));
        q.evaluate(10 * S).unwrap();
        // 10 s of boottime later the sources claim 2 min later: 110 s past the prediction, beyond 60 s
        q.observe(0, sample(20, T0 + 120 * S as i64, 5));
        q.observe(1, sample(20, T0 + 120 * S as i64, 5));
        assert_eq!(
            q.evaluate(20 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::ForwardJump)
        );
    }

    #[test]
    fn the_frontier_is_offered_once_per_sample_interval_and_never_down() {
        let mut q = q(2, None);
        assert_eq!(q.frontier_due(10 * S), None, "nothing qualified yet");
        q.observe(0, sample(10, T0, 5));
        q.observe(1, sample(10, T0, 5));
        q.evaluate(10 * S).unwrap();
        let hwm = q.frontier_due(10 * S).unwrap();
        assert_eq!(hwm.as_millis(), T0 / NS_PER_MS - 5);
        q.frontier_written(hwm, 10 * S);
        q.evaluate(20 * S).unwrap();
        assert_eq!(q.frontier_due(20 * S), None, "inside the 32 s spacing");
        q.evaluate(42 * S).unwrap();
        assert!(q.frontier_due(42 * S).unwrap() > hwm);
        q.frontier_written(UnixMillis::from_millis(0), 42 * S);
        assert_eq!(q.frontier(), Some(hwm), "never moves down");
    }

    #[test]
    fn unknown_sources_and_inverted_samples_are_ignored() {
        let mut q = q(1, None);
        assert!(!q.observe(5, sample(1, T0, 1)));
        assert!(!q.observe(
            0,
            SourceSample {
                boottime_ns: S,
                lower_unix_ns: T0 + 1,
                upper_unix_ns: T0
            }
        ));
        // a sample from the future of `now` is not evidence
        q.observe(0, sample(20, T0, 1));
        assert_eq!(q.evaluate(10 * S).unwrap_err().state, TimeState::Qualifying);
    }

    #[test]
    fn marzullo_finds_the_largest_intersecting_set() {
        assert_eq!(marzullo(&[(0, 10), (5, 15), (20, 30)]), (2, 5, 10, false));
        assert_eq!(
            marzullo(&[(0, 10), (10, 20)]),
            (2, 10, 10, false),
            "touching intersects"
        );
        assert_eq!(marzullo(&[(0, 1), (2, 3)]).0, 1);
        assert_eq!(
            marzullo(&[(0, 100), (10, 20), (15, 30), (18, 19)]),
            (4, 18, 19, false)
        );
        // equally large agreeing sets in two disjoint regions are a tie, whichever order the sources come in
        assert!(marzullo(&[(0, 1), (2, 3)]).3);
        assert!(marzullo(&[(100, 110), (100, 110), (0, 10), (0, 10)]).3);
        assert!(marzullo(&[(0, 10), (7, 10), (-10, 2)]).3);
        // a strictly larger set later clears an earlier tie
        assert_eq!(
            marzullo(&[(0, 1), (2, 3), (5, 9), (6, 9), (7, 9)]),
            (3, 7, 9, false)
        );
    }

    /// Review HIGH (10 November 2026): two disjoint agreeing groups block instead of qualifying on the lower one.
    #[test]
    fn deny_two_disjoint_agreeing_groups_block() {
        let mut p = TimePolicyParams::defaults(TimePolicyGeneration::FIRST);
        p.min_agreeing_sources = 2;
        // four sources: two honest at T0 + 100 ms, two at T0
        let mut four = Qualifier::new(p, node(), 4, None);
        four.observe(0, sample(10, T0 + 100 * NS_PER_MS, 5));
        four.observe(1, sample(10, T0 + 100 * NS_PER_MS, 5));
        four.observe(2, sample(10, T0, 5));
        four.observe(3, sample(10, T0, 5));
        assert_eq!(
            four.evaluate(10 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::SourceDisagreement)
        );
        // three sources: A and B honest, C bad, overlapping A only below B
        let mut three = Qualifier::new(p, node(), 3, None);
        let iv = |lo_ms: i64, hi_ms: i64| SourceSample {
            boottime_ns: 10 * S,
            lower_unix_ns: T0 + lo_ms * NS_PER_MS,
            upper_unix_ns: T0 + hi_ms * NS_PER_MS,
        };
        three.observe(0, iv(0, 10));
        three.observe(1, iv(7, 10));
        three.observe(2, iv(-10, 2));
        assert_eq!(
            three.evaluate(10 * S).unwrap_err().state,
            TimeState::Blocked(BlockReason::SourceDisagreement)
        );
        // PRESERVE: the same three with C agreeing qualify on the larger set
        let mut ok = Qualifier::new(p, node(), 3, None);
        ok.observe(0, iv(0, 10));
        ok.observe(1, iv(7, 10));
        ok.observe(2, iv(6, 12));
        let n = ok.evaluate(10 * S).unwrap();
        assert_eq!(
            (n.lower().as_millis(), n.upper().as_millis()),
            (T0 / NS_PER_MS + 7, T0 / NS_PER_MS + 10)
        );
    }
}
