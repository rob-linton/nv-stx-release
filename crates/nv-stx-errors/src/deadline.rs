//! Deadlines and budgets (SEAM-20 §3.13).
//!
//! A [`Deadline`] is process-local and monotonic: it is never serialised as a wall-clock instant. Across a process
//! or node boundary it travels only as a [`RemainingBudget`] (u32 milliseconds, never 0), converted back to the
//! receiver's monotonic clock on arrival with [`Deadline::from_wire`]. Each hop keeps a reserve,
//! `clamp(5 % of remaining, 2 ms, 250 ms)` ([`HopReserve::STANDARD`]), and forwards the rest; it never dispatches
//! with less than [`MIN_FORWARD`] (`ERR_DEADLINE_TOO_SHORT`, effect `none`). A child deadline is never later than its
//! parent's ([`Deadline::earliest`]). Expiry is a cancellation request, not completion: outstanding DMA is completed
//! or fenced before buffers are reused (MVP §12 L936), which the buffer owner enforces, not this type.

use core::num::NonZeroU32;
use std::time::{Duration, Instant};

use crate::error::NvStxError;
use crate::generated::err;

/// The smallest budget a hop forwards (SEAM-20 §3.13).
pub const MIN_FORWARD: Duration = Duration::from_millis(10);
/// The largest budget a wire carries (SEAM-20 §3.13).
pub const MAX_WIRE_BUDGET: Duration = Duration::from_secs(900);

/// A process-local, monotonic deadline (SEAM-20 §3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline {
    at: Instant,
}

/// Remaining milliseconds at send time; 0 is invalid on every wire (SEAM-08 §3.4 `budget_ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemainingBudget(NonZeroU32);

impl RemainingBudget {
    /// A budget of `ms` milliseconds; `None` for 0, which no wire accepts.
    pub const fn from_millis(ms: u32) -> Option<Self> {
        match NonZeroU32::new(ms) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// The budget in milliseconds (never 0).
    pub const fn millis(self) -> u32 {
        self.0.get()
    }
}

/// The reserve a hop keeps for its own cleanup and error reporting (SEAM-20 §3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopReserve {
    /// Fraction of the remaining budget, in thousandths.
    pub fraction_milli: u16,
    /// The smallest reserve.
    pub min: Duration,
    /// The largest reserve.
    pub max: Duration,
}

impl HopReserve {
    /// `clamp(5 % of remaining, 2 ms, 250 ms)` (SEAM-20 §3.13).
    pub const STANDARD: Self = Self {
        fraction_milli: 50,
        min: Duration::from_millis(2),
        max: Duration::from_millis(250),
    };

    fn of(&self, remaining: Duration) -> Duration {
        let share = remaining.saturating_mul(u32::from(self.fraction_milli)) / 1000;
        share.clamp(self.min, self.max)
    }
}

/// A stream's progress limits: no total-duration limit, only idle and head-of-stream limits (SEAM-20 §3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgressDeadline {
    /// The longest gap between two units of progress.
    pub idle: Duration,
    /// The longest wait for the first unit.
    pub head: Duration,
}

impl Deadline {
    /// The deadline `budget` after `now`.
    pub fn after(now: Instant, budget: Duration) -> Self {
        // A budget whose instant is unrepresentable falls back to `now + 1000 × MAX_WIRE_BUDGET` (about 10 days), and if
        // even that overflows, to `now`, which is already expired. So an overflow never wraps to an arbitrary instant: it
        // ends far in the future, or fails closed.
        let at = now.checked_add(budget).unwrap_or_else(|| {
            now.checked_add(MAX_WIRE_BUDGET.saturating_mul(1000))
                .unwrap_or(now)
        });
        Self { at }
    }

    /// The time left at `now`; `None` once expired.
    pub fn remaining(self, now: Instant) -> Option<Duration> {
        let left = self.at.checked_duration_since(now)?;
        (!left.is_zero()).then_some(left)
    }

    /// Whether the deadline has passed at `now`.
    pub fn expired(self, now: Instant) -> bool {
        self.remaining(now).is_none()
    }

    /// The earlier of two deadlines: a child never outlives its parent (SEAM-20 §3.13).
    pub fn earliest(self, other: Deadline) -> Deadline {
        if other.at < self.at { other } else { self }
    }

    /// The budget to forward to the next hop after keeping this hop's reserve.
    ///
    /// # Errors
    /// `ERR_DEADLINE_TOO_SHORT` (effect `none`) when the forwardable budget is below [`MIN_FORWARD`], including an
    /// expired deadline. Nothing has been dispatched, so nothing has happened.
    pub fn forward(
        self,
        now: Instant,
        reserve: &HopReserve,
    ) -> Result<RemainingBudget, NvStxError> {
        let too_short = || NvStxError::builder(err::ERR_DEADLINE_TOO_SHORT).build();
        let remaining = self.remaining(now).ok_or_else(too_short)?;
        let forwardable = remaining
            .saturating_sub(reserve.of(remaining))
            .min(MAX_WIRE_BUDGET);
        if forwardable < MIN_FORWARD {
            return Err(too_short());
        }
        // at most MAX_WIRE_BUDGET (900 000 ms), so it fits u32; at least MIN_FORWARD, so it is non-zero
        let ms = u32::try_from(forwardable.as_millis()).map_err(|_| too_short())?;
        RemainingBudget::from_millis(ms).ok_or_else(too_short)
    }

    /// The local deadline for a budget received at `received_at` (the receiver's monotonic clock).
    pub fn from_wire(b: RemainingBudget, received_at: Instant) -> Self {
        Self::after(received_at, Duration::from_millis(u64::from(b.millis())))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn remaining_and_expiry() {
        let t0 = Instant::now();
        let d = Deadline::after(t0, Duration::from_millis(100));
        assert_eq!(d.remaining(t0), Some(Duration::from_millis(100)));
        assert!(!d.expired(t0));
        // exactly at the deadline and after it: expired
        assert_eq!(d.remaining(t0 + Duration::from_millis(100)), None);
        assert!(d.expired(t0 + Duration::from_millis(101)));
    }

    #[test]
    fn earliest_never_later_than_parent() {
        let t0 = Instant::now();
        let parent = Deadline::after(t0, Duration::from_millis(50));
        let own = Deadline::after(t0, Duration::from_millis(500));
        assert_eq!(parent.earliest(own), parent);
        assert_eq!(own.earliest(parent), parent);
    }

    /// PRESERVE: a 1 s budget forwards 1 s minus the 50 ms reserve. DENY: a budget that leaves less than
    /// `MIN_FORWARD` after the reserve, and an expired one, are refused with `ERR_DEADLINE_TOO_SHORT`.
    #[test]
    fn forward_keeps_the_reserve_and_refuses_too_short() {
        let t0 = Instant::now();
        let r = HopReserve::STANDARD;
        let b = Deadline::after(t0, Duration::from_secs(1))
            .forward(t0, &r)
            .unwrap();
        assert_eq!(b.millis(), 950);
        // reserve clamps: 5 % of 20 s is 1 s, clamped to 250 ms
        let b = Deadline::after(t0, Duration::from_secs(20))
            .forward(t0, &r)
            .unwrap();
        assert_eq!(b.millis(), 19_750);
        // 11 ms leaves 9 ms after the 2 ms minimum reserve: below MIN_FORWARD
        let e = Deadline::after(t0, Duration::from_millis(11))
            .forward(t0, &r)
            .unwrap_err();
        assert_eq!(e.code(), err::ERR_DEADLINE_TOO_SHORT);
        let e = Deadline::after(t0, Duration::from_millis(5))
            .forward(t0 + Duration::from_millis(6), &r)
            .unwrap_err();
        assert_eq!(e.code(), err::ERR_DEADLINE_TOO_SHORT);
        // capped at MAX_WIRE_BUDGET
        let b = Deadline::after(t0, Duration::from_secs(3600))
            .forward(t0, &r)
            .unwrap();
        assert_eq!(b.millis(), 900_000);
    }

    #[test]
    fn wire_budget_is_never_zero_and_round_trips() {
        assert_eq!(RemainingBudget::from_millis(0), None);
        let t0 = Instant::now();
        let b = RemainingBudget::from_millis(250).unwrap();
        let d = Deadline::from_wire(b, t0);
        assert_eq!(d.remaining(t0), Some(Duration::from_millis(250)));
    }
}
