//! The development test clock (SEAM-06 §3.15.6): the producer of the `development_test_clock` source kind.
//!
//! A [`Script`] holds an offset, an uncertainty and a bounded list of [`Step`]s (forward jumps and rollbacks). Its
//! reading at a `CLOCK_BOOTTIME` instant `b` is `b + offset + Σ(steps due by b)`, widened by the uncertainty on each
//! side, as a [`SourceSample`] the qualifier takes like an NTS sample. The boottime comes from the caller's
//! [`MonotonicClock`]; nothing here reads a clock, and the host realtime clock is never a part of a reading (§3.15.4
//! rule 8). So a jump or a rollback reaches the qualifier exactly as the script says, and the real §3.15.4 rules
//! (step 5's `Blocked(ForwardJump)` and `Blocked(Rollback)`) judge it.
//!
//! Whether a reading counts is not decided here: the evaluator admits the kind only while the node's development-mode
//! epoch is active (OD-LK-08), and every reading it then qualifies carries `TimeQuality::TestClock`
//! ([`super::Evaluator::quality`]). Where a script comes from (its route) is not here either.

use super::MonotonicClock;
use super::qualify::SourceSample;

const NS_PER_MS: i64 = 1_000_000;

/// The most steps one script holds.
pub const MAX_STEPS: usize = 16;
/// The widest half-width a script may claim, the largest `TimePolicy.max_uncertainty_ms`.
pub const MAX_UNCERTAINTY_MS: u32 = 60_000;

/// One scripted step: from boottime `at_boottime_ns` on, the reading moves by `delta_ms` (forward when positive, a
/// rollback when negative).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// The `CLOCK_BOOTTIME` instant the step takes effect, ns.
    pub at_boottime_ns: u64,
    /// The move, ms; never 0.
    pub delta_ms: i64,
}

/// Why a script is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptError {
    /// More than [`MAX_STEPS`] steps.
    TooManySteps,
    /// The steps are not in strictly increasing boottime order.
    StepsOutOfOrder,
    /// A step that moves nothing.
    ZeroStep,
    /// An uncertainty above [`MAX_UNCERTAINTY_MS`].
    UncertaintyTooWide,
    /// The offset plus the steps leaves the Unix-nanosecond range.
    OutOfRange,
}

/// A development test-clock script (module docs). Built only through [`Script::new`], which checks every bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    offset_ms: i64,
    uncertainty_ms: u32,
    steps: Vec<Step>,
}

impl Script {
    /// A script reading `boottime + offset_ms` ± `uncertainty_ms`, moved by each of `steps` from its instant on.
    ///
    /// # Errors
    /// [`ScriptError`]: too many steps, steps out of order, a zero step, too wide an uncertainty, or an offset that,
    /// with any prefix of the steps, leaves the Unix-nanosecond range.
    pub fn new(offset_ms: i64, uncertainty_ms: u32, steps: Vec<Step>) -> Result<Self, ScriptError> {
        if steps.len() > MAX_STEPS {
            return Err(ScriptError::TooManySteps);
        }
        if uncertainty_ms > MAX_UNCERTAINTY_MS {
            return Err(ScriptError::UncertaintyTooWide);
        }
        if steps
            .windows(2)
            .any(|w| w[0].at_boottime_ns >= w[1].at_boottime_ns)
        {
            return Err(ScriptError::StepsOutOfOrder);
        }
        if steps.iter().any(|s| s.delta_ms == 0) {
            return Err(ScriptError::ZeroStep);
        }
        // every offset a reading can use (no step, then each prefix) must convert to ns: no reading overflows on it
        let mut at = offset_ms;
        at.checked_mul(NS_PER_MS).ok_or(ScriptError::OutOfRange)?;
        for s in &steps {
            at = at.checked_add(s.delta_ms).ok_or(ScriptError::OutOfRange)?;
            at.checked_mul(NS_PER_MS).ok_or(ScriptError::OutOfRange)?;
        }
        Ok(Self {
            offset_ms,
            uncertainty_ms,
            steps,
        })
    }

    /// The offset from boottime before any step, ms.
    #[must_use]
    pub const fn offset_ms(&self) -> i64 {
        self.offset_ms
    }

    /// The half-width of every reading, ms.
    #[must_use]
    pub const fn uncertainty_ms(&self) -> u32 {
        self.uncertainty_ms
    }

    /// The steps, in boottime order.
    #[must_use]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// The reading at boottime `boottime_ns`; `None` when it leaves the Unix-nanosecond range (not a sample).
    #[must_use]
    pub fn sample_at(&self, boottime_ns: u64) -> Option<SourceSample> {
        let mut offset_ms = self.offset_ms;
        for s in self
            .steps
            .iter()
            .take_while(|s| s.at_boottime_ns <= boottime_ns)
        {
            offset_ms = offset_ms.checked_add(s.delta_ms)?;
        }
        let mid = i64::try_from(boottime_ns)
            .ok()?
            .checked_add(offset_ms.checked_mul(NS_PER_MS)?)?;
        let half = i64::from(self.uncertainty_ms) * NS_PER_MS;
        Some(SourceSample {
            boottime_ns,
            lower_unix_ns: mid.checked_sub(half)?,
            upper_unix_ns: mid.checked_add(half)?,
        })
    }

    /// The reading now, on `clock` (`CLOCK_BOOTTIME`).
    #[must_use]
    pub fn sample(&self, clock: &dyn MonotonicClock) -> Option<SourceSample> {
        self.sample_at(clock.boottime_ns())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;
    /// 2026-11-20T00:00:00Z in Unix ms.
    const T0_MS: i64 = 1_795_132_800_000;

    struct Fixed(u64);
    impl MonotonicClock for Fixed {
        fn boottime_ns(&self) -> u64 {
            self.0
        }
    }

    fn step(at_s: u64, delta_ms: i64) -> Step {
        Step {
            at_boottime_ns: at_s * S,
            delta_ms,
        }
    }

    /// The reading is boottime + offset ± uncertainty, and each step applies from its instant on: a forward jump and
    /// a rollback move the reading by exactly their delta, and the reading is the same on the clock as at its boottime.
    #[test]
    fn the_reading_follows_boottime_the_offset_and_the_due_steps() {
        let sc = Script::new(T0_MS, 5, vec![step(20, 120_000), step(30, -10_000)]).unwrap();
        let mid = |b: u64, extra_ms: i64| T0_MS * NS_PER_MS + (b * S) as i64 + extra_ms * NS_PER_MS;
        let at = |b: u64| sc.sample_at(b * S).unwrap();
        assert_eq!(
            at(10),
            SourceSample {
                boottime_ns: 10 * S,
                lower_unix_ns: mid(10, 0) - 5 * NS_PER_MS,
                upper_unix_ns: mid(10, 0) + 5 * NS_PER_MS,
            }
        );
        assert_eq!(at(19).lower_unix_ns, mid(19, -5));
        assert_eq!(
            at(20).lower_unix_ns,
            mid(20, 120_000 - 5),
            "the jump is due at its instant"
        );
        assert_eq!(
            at(30).lower_unix_ns,
            mid(30, 110_000 - 5),
            "then the rollback"
        );
        assert_eq!(sc.sample(&Fixed(30 * S)), Some(at(30)));
    }

    /// The bounds: at most [`MAX_STEPS`] steps, strictly ordered, none zero, the uncertainty capped, and no offset
    /// that a reading could not convert; at the bounds a script is accepted.
    #[test]
    fn deny_out_of_bounds_scripts_and_allow_one_at_the_bounds() {
        let many: Vec<Step> = (1..=17).map(|i| step(i, 1)).collect();
        assert_eq!(
            Script::new(0, 0, many.clone()),
            Err(ScriptError::TooManySteps)
        );
        Script::new(0, MAX_UNCERTAINTY_MS, many[..MAX_STEPS].to_vec()).unwrap();
        assert_eq!(
            Script::new(0, 0, vec![step(2, 1), step(2, 1)]),
            Err(ScriptError::StepsOutOfOrder)
        );
        assert_eq!(
            Script::new(0, 0, vec![step(3, 1), step(2, 1)]),
            Err(ScriptError::StepsOutOfOrder)
        );
        assert_eq!(
            Script::new(0, 0, vec![step(1, 0)]),
            Err(ScriptError::ZeroStep)
        );
        assert_eq!(
            Script::new(0, MAX_UNCERTAINTY_MS + 1, vec![]),
            Err(ScriptError::UncertaintyTooWide)
        );
        assert_eq!(
            Script::new(i64::MAX / NS_PER_MS + 1, 0, vec![]),
            Err(ScriptError::OutOfRange)
        );
        assert_eq!(
            Script::new(i64::MAX / NS_PER_MS, 0, vec![step(1, 1)]),
            Err(ScriptError::OutOfRange)
        );
    }

    /// A reading that would leave the Unix-nanosecond range is no sample, never a wrapped one.
    #[test]
    fn an_out_of_range_reading_is_no_sample() {
        let sc = Script::new(i64::MAX / NS_PER_MS, 0, vec![]).unwrap();
        assert_eq!(sc.sample_at(u64::MAX), None);
        assert_eq!(sc.sample_at(10 * S), None);
        let low = Script::new(i64::MIN / NS_PER_MS, 1, vec![]).unwrap();
        assert_eq!(low.sample_at(0), None, "the lower bound underflows");
    }
}
