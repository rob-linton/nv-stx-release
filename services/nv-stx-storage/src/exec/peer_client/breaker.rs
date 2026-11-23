//! S4.32 slice S4 (design §3.7 step 1): the coordinator's per-peer slot deadline, slowness test and circuit breaker, as
//! a pure state machine over injected time (`now_ms`, a monotonic millisecond count the caller owns). Nothing here
//! reads a clock, sleeps or does I/O, so every transition is unit-tested ([`super::breaker_tests`]).
//!
//! - **Throughput EWMA** per peer (α 0.2, seeded at 100 MiB/s). A completed slot feeds bytes ÷ elapsed; an in-flight
//!   slot feeds bytes-acked ÷ age at every tick ([`Tuning::tick_ms`]), so a hung peer decays towards 0 with nothing
//!   completed.
//! - **Slot deadline** = 2 s + size ÷ max(10 MiB/s, 0.5 × the median EWMA across this coordinator's peers), capped at
//!   the PUT deadline: a slow peer never sets its own lenient deadline.
//! - **Slow**, whether or not anything timed out: with ≥ 2 peers, an EWMA below 0.25 × the median of the *other*
//!   peers' EWMAs; with 1 peer (2 servers), a short EWMA below 0.25 × its own long-window baseline (10 min), both
//!   normalised by the coordinator's own client-ingest rate per in-flight PUT when the caller supplies it, so a
//!   coordinator-side saturation (both fall together) is not blamed. When all peers slow together the median falls
//!   with them and nobody is blamed.
//! - **Failures**: each completion or tick spent slow counts one, and so does each error (refusal, reset, timeout,
//!   digest mismatch).
//! - **Breaker** (hysteresis): opens after 3 failures within 10 s; stays open 5 s, doubling on each reopen up to 60 s;
//!   half-open admits one probe slot at a time and closes after 3 consecutive probe successes. A probe that completes
//!   within its deadline is a success (MINOR-LOG), and the EWMA is re-seeded when the breaker goes half-open, so the
//!   decayed value of the open period never re-opens it at once. A probe that fails reopens it.
//!
//! The defaults are the design's (H) values; SEAM-18 metrics for them are S5's (an open-breaker count is kept here as a
//! plain number, [`PeerHealth::open_count`]). S5m counts each transition into open, per peer, in the registered
//! counter `nvstx_io_peer_breaker_opens_total` (`crate::exec::protection_metrics`).

use std::collections::{BTreeMap, VecDeque};

use nv_stx_types::id::NodeId;

use crate::exec::protection_metrics::{self, NodeCounts};

const MIB: f64 = 1024.0 * 1024.0;

/// The §3.7 step 1 defaults (`protection.*` keys, all (H)).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Tuning {
    /// EWMA weight of each new sample.
    pub(crate) alpha: f64,
    /// A new peer's EWMA, bytes per second.
    pub(crate) seed_bps: f64,
    /// `protection.ewma_tick_ms`: how often an in-flight slot feeds its peer's EWMA.
    pub(crate) tick_ms: u64,
    /// `protection.slot_floor_mib_s`, in bytes per second: the deadline's rate floor.
    pub(crate) floor_bps: f64,
    /// The deadline's fixed part.
    pub(crate) base_deadline_ms: u64,
    /// `protection.peer_baseline_ms`: the single-peer long-window baseline's time constant.
    pub(crate) baseline_ms: u64,
    /// A peer is slow below this fraction of its comparator.
    pub(crate) slow_ratio: f64,
    /// `protection.breaker_failures`.
    pub(crate) failures: usize,
    /// `protection.breaker_window_ms`.
    pub(crate) window_ms: u64,
    /// `protection.breaker_open_ms`, the first open period.
    pub(crate) open_ms: u64,
    /// The cap of the doubling open period.
    pub(crate) open_max_ms: u64,
    /// `protection.breaker_close_successes`.
    pub(crate) close_successes: u32,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            alpha: 0.2,
            seed_bps: 100.0 * MIB,
            tick_ms: 500,
            floor_bps: 10.0 * MIB,
            base_deadline_ms: 2_000,
            baseline_ms: 600_000,
            slow_ratio: 0.25,
            failures: 3,
            window_ms: 10_000,
            open_ms: 5_000,
            open_max_ms: 60_000,
            close_successes: 3,
        }
    }
}

/// A peer's breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Breaker {
    /// The peer is a target.
    Closed,
    /// Not a target until `until_ms`; `period_ms` is this open period (the next reopen doubles it).
    Open { until_ms: u64, period_ms: u64 },
    /// One probe slot at a time; `successes` consecutive probe successes so far.
    HalfOpen {
        successes: u32,
        probe_out: bool,
        period_ms: u64,
    },
}

/// A breaker transition the caller logs and counts (one WARN each, design §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    Opened,
    HalfOpened,
    Closed,
}

#[derive(Clone, Debug)]
struct Peer {
    /// Raw throughput EWMA, bytes per second (the deadline's and the median's input).
    ewma: f64,
    /// Single-peer test: short EWMA of the normalised sample.
    short: f64,
    /// Single-peer test: long-window baseline of the normalised sample.
    long: f64,
    /// When `long` last moved.
    long_at: Option<u64>,
    /// Counted failures inside the window.
    failures: VecDeque<u64>,
    breaker: Breaker,
}

impl Peer {
    fn new(seed: f64) -> Self {
        Self {
            ewma: seed,
            short: seed,
            long: seed,
            long_at: None,
            failures: VecDeque::new(),
            breaker: Breaker::Closed,
        }
    }
}

/// Every peer of this coordinator.
#[derive(Clone, Debug)]
pub(crate) struct PeerHealth {
    tuning: Tuning,
    peers: BTreeMap<NodeId, Peer>,
    /// The coordinator's client-ingest rate per in-flight PUT (bytes per second), when the caller measures it.
    ingest_per_put: Option<f64>,
    /// (S4.32 S5m) Where each transition into open is counted, per peer: the process's
    /// `nvstx_io_peer_breaker_opens_total` ([`protection_metrics::PEER_BREAKER_OPEN_COUNTS`]), or a test's own.
    opens: &'static NodeCounts,
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    let mid = n / 2;
    Some(if n % 2 == 1 {
        v.get(mid).copied()?
    } else {
        (v.get(mid - 1).copied()? + v.get(mid).copied()?) / 2.0
    })
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "throughputs are f64 estimates; a deadline is clamped to [base, put deadline] before the cast back"
)]
impl PeerHealth {
    /// No peers yet, under `tuning`.
    pub(crate) fn new(tuning: Tuning) -> Self {
        Self {
            tuning,
            peers: BTreeMap::new(),
            ingest_per_put: None,
            opens: &protection_metrics::PEER_BREAKER_OPEN_COUNTS,
        }
    }

    /// The same, counting its transitions into open in `opens` instead of the process's counter (a test's isolated
    /// count).
    #[cfg(test)]
    pub(crate) fn counting_in(mut self, opens: &'static NodeCounts) -> Self {
        self.opens = opens;
        self
    }

    /// The tuning in force.
    pub(crate) fn tuning(&self) -> &Tuning {
        &self.tuning
    }

    /// Adds `node` (seeded, breaker closed) if it is new. The peer set is this coordinator's eligible snapshot's.
    pub(crate) fn add_peer(&mut self, node: NodeId) {
        let seed = self.tuning.seed_bps;
        self.peers.entry(node).or_insert_with(|| Peer::new(seed));
    }

    /// Drops `node` (it left the membership).
    pub(crate) fn remove_peer(&mut self, node: &NodeId) {
        self.peers.remove(node);
    }

    /// The coordinator's own client-ingest rate per in-flight PUT, bytes per second (`None`: not measured).
    pub(crate) fn set_ingest_per_put(&mut self, bps: Option<f64>) {
        self.ingest_per_put = bps.filter(|b| *b > 0.0);
    }

    /// `node`'s raw throughput EWMA, bytes per second.
    pub(crate) fn ewma(&self, node: &NodeId) -> Option<f64> {
        self.peers.get(node).map(|p| p.ewma)
    }

    /// `node`'s breaker.
    pub(crate) fn breaker(&self, node: &NodeId) -> Option<Breaker> {
        self.peers.get(node).map(|p| p.breaker)
    }

    /// `node`'s counted failures in its breaker's current window (0 for an unknown node).
    pub(crate) fn failures(&self, node: &NodeId) -> usize {
        self.peers.get(node).map_or(0, |p| p.failures.len())
    }

    /// How many breakers are not closed (the design's open-breaker count gauge, no node label).
    pub(crate) fn open_count(&self) -> usize {
        self.peers
            .values()
            .filter(|p| p.breaker != Breaker::Closed)
            .count()
    }

    fn median_except(&self, except: Option<&NodeId>) -> Option<f64> {
        median(
            self.peers
                .iter()
                .filter(|(n, _)| Some(*n) != except)
                .map(|(_, p)| p.ewma)
                .collect(),
        )
    }

    /// The slot deadline for `bytes` to any peer: 2 s + bytes ÷ max(floor, 0.5 × the median EWMA across every peer),
    /// capped at `put_deadline_ms` (the PUT's remaining budget).
    pub(crate) fn slot_deadline_ms(&self, bytes: u64, put_deadline_ms: u64) -> u64 {
        let t = &self.tuning;
        let rate = self
            .median_except(None)
            .map_or(t.seed_bps, |m| 0.5 * m)
            .max(t.floor_bps);
        let ms = t.base_deadline_ms as f64 + (bytes as f64) * 1000.0 / rate;
        let ms = if ms.is_finite() { ms } else { f64::MAX };
        (ms.min(put_deadline_ms as f64).max(0.0)) as u64
    }

    fn normalised(&self, sample: f64) -> f64 {
        self.ingest_per_put.map_or(sample, |i| sample / i)
    }

    /// Feeds one throughput sample to `node`, then judges it slow or not.
    fn sample(&mut self, node: &NodeId, sample_bps: f64, now_ms: u64) -> bool {
        let (alpha, baseline_ms) = (self.tuning.alpha, self.tuning.baseline_ms);
        let norm = self.normalised(sample_bps);
        let Some(p) = self.peers.get_mut(node) else {
            return false;
        };
        p.ewma = alpha.mul_add(sample_bps, (1.0 - alpha) * p.ewma);
        p.short = alpha.mul_add(norm, (1.0 - alpha) * p.short);
        match p.long_at {
            // the first sample sets both normalised averages (the seed is not normalised)
            None => {
                p.short = norm;
                p.long = norm;
            }
            Some(at) => {
                let dt = now_ms.saturating_sub(at) as f64;
                let w = 1.0 - (-dt / baseline_ms.max(1) as f64).exp();
                p.long = w.mul_add(norm, (1.0 - w) * p.long);
            }
        }
        p.long_at = Some(now_ms);
        self.is_slow(node)
    }

    /// Whether `node` is slow now (§3.7 step 1): against the other peers' median, or, alone, against its own baseline.
    pub(crate) fn is_slow(&self, node: &NodeId) -> bool {
        let Some(p) = self.peers.get(node) else {
            return false;
        };
        let r = self.tuning.slow_ratio;
        if self.peers.len() >= 2 {
            self.median_except(Some(node))
                .is_some_and(|m| p.ewma < r * m)
        } else {
            p.long_at.is_some() && p.short < r * p.long
        }
    }

    /// A tick of an in-flight slot to `node`: `bytes_acked` of it acknowledged after `age_ms`. Counts a failure when the
    /// peer is slow. Ticks of a slot younger than one tick are not fed.
    pub(crate) fn on_tick(
        &mut self,
        node: &NodeId,
        bytes_acked: u64,
        age_ms: u64,
        now_ms: u64,
    ) -> Option<Transition> {
        if age_ms < self.tuning.tick_ms {
            return None;
        }
        let bps = bytes_acked as f64 * 1000.0 / age_ms as f64;
        if self.sample(node, bps, now_ms) {
            self.on_failure(node, now_ms)
        } else {
            None
        }
    }

    /// A slot to `node` completed: `bytes` in `elapsed_ms` against its `deadline_ms`. A half-open probe that completed
    /// within its deadline is a success (MINOR-LOG); a completion past the deadline, or one that finds the peer slow, is
    /// a failure.
    pub(crate) fn on_complete(
        &mut self,
        node: &NodeId,
        bytes: u64,
        elapsed_ms: u64,
        deadline_ms: u64,
        now_ms: u64,
    ) -> Option<Transition> {
        let bps = bytes as f64 * 1000.0 / elapsed_ms.max(1) as f64;
        let slow = self.sample(node, bps, now_ms);
        let in_time = elapsed_ms <= deadline_ms;
        let close = self.tuning.close_successes;
        let p = self.peers.get_mut(node)?;
        if let Breaker::HalfOpen {
            successes,
            period_ms,
            ..
        } = p.breaker
        {
            if in_time {
                let successes = successes.saturating_add(1);
                if successes >= close {
                    p.breaker = Breaker::Closed;
                    p.failures.clear();
                    return Some(Transition::Closed);
                }
                p.breaker = Breaker::HalfOpen {
                    successes,
                    probe_out: false,
                    period_ms,
                };
                return None;
            }
            return self.on_failure(node, now_ms);
        }
        if slow || !in_time {
            return self.on_failure(node, now_ms);
        }
        None
    }

    /// One counted failure of `node` (an error, a timeout, a digest mismatch, or a slow completion or tick).
    pub(crate) fn on_failure(&mut self, node: &NodeId, now_ms: u64) -> Option<Transition> {
        let t = self.tuning;
        let opens = self.opens;
        let p = self.peers.get_mut(node)?;
        match p.breaker {
            Breaker::Closed => {
                p.failures.push_back(now_ms);
                while p
                    .failures
                    .front()
                    .is_some_and(|f| now_ms.saturating_sub(*f) >= t.window_ms)
                {
                    p.failures.pop_front();
                }
                if p.failures.len() >= t.failures {
                    p.failures.clear();
                    p.breaker = Breaker::Open {
                        until_ms: now_ms.saturating_add(t.open_ms),
                        period_ms: t.open_ms,
                    };
                    // S4.32 S5m: one count per transition into open, labelled with the peer
                    opens.bump(*node);
                    return Some(Transition::Opened);
                }
                None
            }
            // the failed probe reopens it, for twice as long (capped)
            Breaker::HalfOpen { period_ms, .. } => {
                let period_ms = period_ms.saturating_mul(2).min(t.open_max_ms);
                p.breaker = Breaker::Open {
                    until_ms: now_ms.saturating_add(period_ms),
                    period_ms,
                };
                // S4.32 S5m: one count per transition into open, labelled with the peer
                opens.bump(*node);
                Some(Transition::Opened)
            }
            Breaker::Open { .. } => None,
        }
    }

    /// Hands back a half-open breaker's probe that `admit` took for an attempt that sent nothing to `node` (the
    /// coordinator's own input, a stage that needs S2b, or its kernel's mint refusal): no success and no failure is
    /// counted, and the next `admit` takes the probe again. Without it the breaker would stay half-open with its probe
    /// out for good, the peer never eligible again (nv-stx5's #3672 review H1; the pilot review's MED-1). Any other
    /// state is left as it is.
    pub(crate) fn release_probe(&mut self, node: &NodeId) {
        if let Some(p) = self.peers.get_mut(node)
            && let Breaker::HalfOpen {
                successes,
                probe_out: true,
                period_ms,
            } = p.breaker
        {
            p.breaker = Breaker::HalfOpen {
                successes,
                probe_out: false,
                period_ms,
            };
        }
    }

    /// Whether `node` may take a slot now, and the transition taken. An open breaker whose period ended goes half-open
    /// (EWMA re-seeded from the other peers' median, else its baseline, else the seed) and admits one probe; a
    /// half-open breaker with its probe out admits nothing more. Taking the probe marks it out.
    pub(crate) fn admit(&mut self, node: &NodeId, now_ms: u64) -> (bool, Option<Transition>) {
        let reseed = self
            .median_except(Some(node))
            .or_else(|| {
                self.peers
                    .get(node)
                    .filter(|p| p.long_at.is_some())
                    .map(|p| p.long)
            })
            .unwrap_or(self.tuning.seed_bps);
        let norm_seed = self
            .peers
            .get(node)
            .filter(|p| p.long_at.is_some())
            .map_or(reseed, |p| p.long);
        let Some(p) = self.peers.get_mut(node) else {
            return (false, None);
        };
        match p.breaker {
            Breaker::Closed => (true, None),
            Breaker::Open {
                until_ms,
                period_ms,
            } if now_ms >= until_ms => {
                p.ewma = reseed;
                p.short = norm_seed;
                p.breaker = Breaker::HalfOpen {
                    successes: 0,
                    probe_out: true,
                    period_ms,
                };
                (true, Some(Transition::HalfOpened))
            }
            Breaker::Open { .. } => (false, None),
            Breaker::HalfOpen {
                successes,
                probe_out: false,
                period_ms,
            } => {
                p.breaker = Breaker::HalfOpen {
                    successes,
                    probe_out: true,
                    period_ms,
                };
                (true, None)
            }
            Breaker::HalfOpen { .. } => (false, None),
        }
    }

    /// Whether `node` is a target now without taking a probe (the W4 eligible snapshot's breaker input).
    pub(crate) fn eligible(&self, node: &NodeId, now_ms: u64) -> bool {
        match self.peers.get(node).map(|p| p.breaker) {
            Some(Breaker::Closed) => true,
            Some(Breaker::Open { until_ms, .. }) => now_ms >= until_ms,
            Some(Breaker::HalfOpen { probe_out, .. }) => !probe_out,
            None => false,
        }
    }
}
