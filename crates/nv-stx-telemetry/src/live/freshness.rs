//! Freshness and sample age (SEAM-18 §3.24). Pure and integer-only: no clock is read here. Callers pass wall stamps
//! from frames and the elapsed time on their own monotonic clock.
//!
//! Two rules carry the honesty requirements:
//! - **An age needs two qualified clocks.** [`sample_age_ns`] returns `None` unless the sample's stamp and the
//!   receiver's stamp both come from a qualified clock with a stated uncertainty. `age_p50_ms` is `None` when clocks
//!   are unqualified (§3.24). A clock that is unqualified, qualifying, degraded or blocked yields no number, never a
//!   guessed one.
//! - **Staleness can be proven without any wall clock.** A measurement is at least as old as the time since it was
//!   received. When that lower bound alone passes the stale threshold the sample is `Stale`, however unqualified the
//!   clocks are.

use super::frames::{ClockState, ProducerBlock, UNCERT_UNQUALIFIED, WALL_UNKNOWN};

/// Freshness of a producer's contribution or of a view (SEAM-18 §3.24). `Missing` is never idle and `Unavailable` is
/// never zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Freshness {
    /// A sample within the expected cadence.
    Fresh,
    /// The expected number of updates were missed.
    Late,
    /// The measurement is older than the channel's stale bound.
    Stale,
    /// Nothing has been received.
    Missing,
    /// The source states it cannot measure this (set by the source, never derived here).
    Unavailable,
}

/// Late and stale thresholds of one channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    /// Nominal period.
    pub period_ns: u64,
    /// Late after this many expected updates without a new sample.
    pub late_after_missed: u32,
    /// Stale when the measurement age exceeds this.
    pub stale_after_ns: u64,
}

/// Fast channel: period 1000/30 ms, late after 3 expected intervals, stale above 500 ms ([ARCH] MVP §16 L1167;
/// SEAM-18 §3.24).
pub const FAST: Thresholds = Thresholds {
    period_ns: 33_333_333,
    late_after_missed: 3,
    stale_after_ns: 500_000_000,
};

/// Reliable 1 Hz baseline: late after 2 missed updates, stale after 5 s ([ARCH] MVP §16 L1167; SEAM-18 §3.24).
pub const BASELINE: Thresholds = Thresholds {
    period_ns: 1_000_000_000,
    late_after_missed: 2,
    stale_after_ns: 5_000_000_000,
};

/// A wall-clock stamp with the quality of the clock that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WallStamp {
    /// Wall time in nanoseconds since the Unix epoch, or [`WALL_UNKNOWN`].
    pub wall_ns: i64,
    /// State of the clock that made the stamp (SEAM-06 evaluator, copied).
    pub clock_state: ClockState,
    /// Stated uncertainty in microseconds, or [`UNCERT_UNQUALIFIED`].
    pub uncert_us: u32,
}

impl WallStamp {
    /// The end of a producer block's interval, with the block's clock quality.
    #[must_use]
    pub fn of_block(block: &ProducerBlock) -> Self {
        Self {
            wall_ns: block.interval_end_wall_ns,
            clock_state: block.clock_state,
            uncert_us: block.clock_uncert_us,
        }
    }

    /// True only for a qualified clock with a known wall time and a stated uncertainty.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.clock_state == ClockState::Qualified
            && self.wall_ns != WALL_UNKNOWN
            && self.uncert_us != UNCERT_UNQUALIFIED
    }
}

/// Age of a sample at receipt, in nanoseconds; `None` when either stamp is not qualified.
///
/// A receipt earlier than the sample by no more than the two stated uncertainties together is age 0. Earlier than
/// that, the clocks disagree beyond their own claims and no age is given.
#[must_use]
pub fn sample_age_ns(sample: WallStamp, receipt: WallStamp) -> Option<u64> {
    // the age is `None` when the clocks are unqualified (SEAM-18 §3.24); no age is guessed from a clock that cannot
    // support it
    if !sample.is_qualified() || !receipt.is_qualified() {
        return None;
    }
    let diff = i128::from(receipt.wall_ns).checked_sub(i128::from(sample.wall_ns))?;
    if diff >= 0 {
        return u64::try_from(diff).ok();
    }
    let tolerance_ns = i128::from(sample.uncert_us)
        .checked_add(i128::from(receipt.uncert_us))?
        .checked_mul(1_000)?;
    if diff.checked_add(tolerance_ns)? >= 0 {
        Some(0)
    } else {
        None
    }
}

/// Freshness of the newest sample of one contribution.
///
/// `since_receipt_ns` is the time since that sample arrived, on the receiver's monotonic clock (`None`: nothing ever
/// arrived). `age_at_receipt_ns` is [`sample_age_ns`] for it (`None` when the clocks are unqualified).
#[must_use]
pub fn freshness(
    t: &Thresholds,
    since_receipt_ns: Option<u64>,
    age_at_receipt_ns: Option<u64>,
) -> Freshness {
    let Some(since) = since_receipt_ns else {
        return Freshness::Missing;
    };
    // the measurement is at least `since` old; with qualified clocks it is exactly age at receipt plus `since`
    let age_lower_bound = age_at_receipt_ns.map_or(since, |a| a.saturating_add(since));
    if age_lower_bound > t.stale_after_ns {
        return Freshness::Stale;
    }
    let late_after = t.period_ns.saturating_mul(u64::from(t.late_after_missed));
    if since >= late_after {
        Freshness::Late
    } else {
        Freshness::Fresh
    }
}
