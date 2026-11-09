//! SEAM-20 §3.12 backoff policies (WP-D2-04 task 2, slice 3): the delay before a retry, from a profile's initial
//! delay, integer multiplier, cap and jitter. The crate is the L0 leaf and has no RNG: the caller passes one uniform
//! random `u64` per delay (the §3.12 sketch's `rand_core` source, as one draw), and tests pass a fixed one.

use core::time::Duration;

/// How a delay is drawn from its ceiling `c` (SEAM-20 §3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Jitter {
    /// Uniform in `[0, c]`.
    Full,
    /// Uniform in `[c * (1 - pct/100), c * (1 + pct/100)]`, clamped to the cap.
    Proportional { pct: u8 },
}

/// One §3.12 profile's delays and bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// The first delay's ceiling.
    pub initial: Duration,
    /// The integer multiplier between attempts.
    pub multiplier: u32,
    /// The largest delay ceiling.
    pub cap: Duration,
    /// Attempts, the first included; `u32::MAX` for a profile bounded by its rate alone.
    pub max_attempts: u32,
    pub jitter: Jitter,
}

/// SEAM-20 §3.12 `ext.job` (`retry-then-dead-letter`, SEAM-16 §3.30): 1 s, doubling to 5 min, 5 attempts then
/// dead-letter, ±20 %.
pub const EXT_JOB: BackoffPolicy = BackoffPolicy {
    initial: Duration::from_secs(1),
    multiplier: 2,
    cap: Duration::from_secs(300),
    max_attempts: 5,
    jitter: Jitter::Proportional { pct: 20 },
};

impl BackoffPolicy {
    /// The ceiling after `attempts` attempts (at least 1): `c = min(cap, initial * multiplier^(attempts - 1))`,
    /// saturating, never above the cap.
    #[must_use]
    pub fn ceiling(&self, attempts: u32) -> Duration {
        let mut c = self.initial;
        for _ in 1..attempts.max(1) {
            if c >= self.cap {
                break;
            }
            c = c.saturating_mul(self.multiplier);
        }
        c.min(self.cap)
    }

    /// The delay before the next attempt after `attempts` attempts, drawn from [`Self::ceiling`] by `jitter` with the
    /// uniform random `draw` (millisecond resolution), never above the cap.
    #[must_use]
    pub fn delay(&self, attempts: u32, draw: u64) -> Duration {
        let c = u64::try_from(self.ceiling(attempts).as_millis()).unwrap_or(u64::MAX);
        let cap = u64::try_from(self.cap.as_millis()).unwrap_or(u64::MAX);
        let (lo, hi) = match self.jitter {
            Jitter::Full => (0, c),
            Jitter::Proportional { pct } => {
                let spread = c.saturating_mul(u64::from(pct.min(100))) / 100;
                (c - spread, c.saturating_add(spread).min(cap))
            }
        };
        let span = hi - lo;
        let pick = if span == u64::MAX {
            draw
        } else {
            draw % (span + 1)
        };
        Duration::from_millis(lo + pick)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ext.job` ceilings double from 1 s and stop at the 5 min cap; ±20 % around each, never above the cap.
    #[test]
    fn ext_job_delays_double_from_one_second_within_twenty_percent_and_stop_at_the_cap() {
        let s = Duration::from_secs;
        assert_eq!(EXT_JOB.ceiling(0), s(1));
        assert_eq!(EXT_JOB.ceiling(1), s(1));
        assert_eq!(EXT_JOB.ceiling(2), s(2));
        assert_eq!(EXT_JOB.ceiling(5), s(16));
        assert_eq!(EXT_JOB.ceiling(9), s(256));
        assert_eq!(EXT_JOB.ceiling(10), s(300));
        assert_eq!(EXT_JOB.ceiling(u32::MAX), s(300));
        // the lowest and highest draws
        assert_eq!(EXT_JOB.delay(1, 0), Duration::from_millis(800));
        assert_eq!(EXT_JOB.delay(1, 400), Duration::from_millis(1_200));
        assert_eq!(EXT_JOB.delay(2, 0), Duration::from_millis(1_600));
        for draw in [0, 1, 7, 401, u64::MAX / 3, u64::MAX] {
            for attempts in 1..=12 {
                let d = EXT_JOB.delay(attempts, draw);
                let c = EXT_JOB.ceiling(attempts);
                assert!(
                    d >= c * 4 / 5 && d <= (c * 6 / 5).min(EXT_JOB.cap),
                    "{attempts} {draw} {d:?}"
                );
            }
        }
        // the cap clamps the upper spread: at the cap the span is [240 s, 300 s], and its top draw is 60 000
        assert_eq!(EXT_JOB.delay(20, 0), s(240));
        assert_eq!(EXT_JOB.delay(20, 60_000), s(300));
        assert_eq!(EXT_JOB.delay(20, 60_001), s(240));
    }

    /// `Full` jitter draws in `[0, c]`.
    #[test]
    fn full_jitter_draws_from_zero_to_the_ceiling() {
        let p = BackoffPolicy {
            jitter: Jitter::Full,
            ..EXT_JOB
        };
        assert_eq!(p.delay(1, 0), Duration::ZERO);
        assert_eq!(p.delay(1, 1_000), Duration::from_secs(1));
        assert!(p.delay(3, u64::MAX) <= Duration::from_secs(4));
    }
}
