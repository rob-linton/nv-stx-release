//! Trace sampling (SEAM-18 §3.14): decided once at the root and carried in the `TraceContext` flags, so every service
//! keeps or drops the same traces; each service also keeps its own failed spans up to a per-second cap.
//!
//! - Head: a root is sampled when its trace ID draws under the rate (default 1,000 ppm), capped at 50 sampled roots per
//!   second per service. The draw reads the trace ID's last four bytes, which are random (SEAM-02 §3.2 IDs).
//! - Development: `dev_forced` records every span, and the head draw is not taken.
//! - Errors: a span that ends in a failure is kept up to 10 per second per service, whatever the root decided.
//! - Logs are not sampled here: WARN and above are never sampled (§3.4).
//!
//! Pure counting: the caller passes the time as whole seconds, so this module reads no clock and does no I/O. Nothing
//! here waits or allocates (SEAM-18 INV-TEL-36).

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::trace::TraceFlags;

/// The production head-sampling rate, parts per million of roots (SEAM-18 §3.14, [PROPOSED]).
pub const HEAD_RATE_PPM: u32 = 1_000;
/// At most this many roots per second per service are head-sampled.
pub const HEAD_PER_SECOND: u32 = 50;
/// At most this many failed spans per second per service are kept beyond the head decision.
pub const ERRORS_PER_SECOND: u32 = 10;

const MILLION: u32 = 1_000_000;

/// A count of events per whole second, refusing past `cap`. Best effort at a second's edge: a thread that read the old
/// second may count once into the new one, so a second can admit slightly more or fewer than `cap`, never unbounded.
#[derive(Debug)]
pub struct PerSecondCap {
    cap: u32,
    second: AtomicU64,
    used: AtomicU32,
}

impl PerSecondCap {
    /// A cap of `cap` events per second.
    #[must_use]
    pub const fn new(cap: u32) -> Self {
        Self {
            cap,
            second: AtomicU64::new(u64::MAX),
            used: AtomicU32::new(0),
        }
    }

    /// Counts one event in second `now_s`; whether it is within the cap.
    pub fn take(&self, now_s: u64) -> bool {
        let seen = self.second.load(Ordering::Relaxed);
        if seen != now_s
            && self
                .second
                .compare_exchange(seen, now_s, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.used.store(0, Ordering::Relaxed);
        }
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < self.cap).then(|| n.saturating_add(1))
            })
            .is_ok()
    }
}

/// Whether `trace_id` draws under `rate_ppm` (no cap applied).
#[must_use]
pub fn head_draw(trace_id: &[u8; 16], rate_ppm: u32) -> bool {
    let [.., a, b, c, d] = *trace_id;
    u32::from_be_bytes([a, b, c, d])
        .checked_rem(MILLION)
        .unwrap_or(0)
        < rate_ppm
}

/// One service's sampler: the root decision (where the service roots traces) and the keep decision (everywhere).
#[derive(Debug)]
pub struct Sampler {
    rate_ppm: u32,
    head: PerSecondCap,
    errors: PerSecondCap,
}

impl Sampler {
    /// The §3.14 defaults: 1,000 ppm, 50 head-sampled roots and 10 failed spans per second.
    #[must_use]
    pub const fn new() -> Self {
        Self::with(HEAD_RATE_PPM, HEAD_PER_SECOND, ERRORS_PER_SECOND)
    }

    /// A sampler with its own rate and caps.
    #[must_use]
    pub const fn with(rate_ppm: u32, head_per_s: u32, errors_per_s: u32) -> Self {
        Self {
            rate_ppm,
            head: PerSecondCap::new(head_per_s),
            errors: PerSecondCap::new(errors_per_s),
        }
    }

    /// The root's flags for a new trace: `dev_forced` in development (every span recorded, no draw taken), else
    /// `sampled` when the trace ID draws under the rate and the second's head cap has room.
    pub fn root(&self, trace_id: &[u8; 16], development: bool, now_s: u64) -> TraceFlags {
        TraceFlags {
            sampled: !development && head_draw(trace_id, self.rate_ppm) && self.head.take(now_s),
            dev_forced: development,
            parent_untrusted: false,
        }
    }

    /// Whether a span of a trace carrying `flags` is recorded: always when the root sampled it or development forces
    /// it; otherwise only a failed span, within the second's error cap.
    pub fn keep(&self, flags: TraceFlags, failed: bool, now_s: u64) -> bool {
        flags.sampled || flags.dev_forced || (failed && self.errors.take(now_s))
    }
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::indexing_slicing
    )]

    use super::*;

    fn id(n: u32) -> [u8; 16] {
        let mut b = [0x5a; 16];
        b[12..].copy_from_slice(&n.to_be_bytes());
        b
    }

    /// The head draw keeps exactly the IDs whose last four bytes fall under the rate, so every service that sees the
    /// same trace ID would decide the same; over a uniform spread 1,000 ppm keeps one in a thousand.
    #[test]
    fn the_head_draw_keeps_the_rate_and_is_a_function_of_the_trace_id() {
        assert!(head_draw(&id(999), 1_000));
        assert!(!head_draw(&id(1_000), 1_000));
        assert!(head_draw(&id(1_000_000 + 5), 1_000));
        assert!(!head_draw(&id(5), 0));
        let kept = (0..1_000_000u32)
            .filter(|n| head_draw(&id(*n), 1_000))
            .count();
        assert_eq!(kept, 1_000);
    }

    /// The cap admits `cap` events in a second, refuses the rest, and starts again in the next second.
    #[test]
    fn the_per_second_cap_refuses_past_its_cap_and_resets_each_second() {
        let cap = PerSecondCap::new(3);
        let first: Vec<bool> = (0..5).map(|_| cap.take(7)).collect();
        assert_eq!(first, [true, true, true, false, false]);
        assert!(cap.take(8));
        assert!(cap.take(8));
        assert!(cap.take(8));
        assert!(!cap.take(8));
    }

    /// Roots: development forces every span without drawing; otherwise a drawn root is sampled only while the
    /// second's head cap (50) has room, and an undrawn root never is.
    #[test]
    fn roots_are_sampled_by_draw_within_the_head_cap_and_development_forces_all() {
        let s = Sampler::new();
        let dev = s.root(&id(999_999), true, 1);
        assert!(dev.dev_forced && !dev.sampled);
        assert!(!s.root(&id(999_999), false, 1).sampled);
        let drawn: Vec<bool> = (0..60).map(|n| s.root(&id(n), false, 1).sampled).collect();
        assert_eq!(drawn.iter().filter(|b| **b).count(), 50);
        assert!(drawn[..50].iter().all(|b| *b));
        assert!(s.root(&id(0), false, 2).sampled);
    }

    /// Keeping: sampled and forced traces are always kept; an unsampled success never is; an unsampled failure is kept
    /// up to 10 per second.
    #[test]
    fn spans_keep_sampled_forced_and_capped_failures_only() {
        let s = Sampler::new();
        let none = TraceFlags::default();
        let sampled = TraceFlags {
            sampled: true,
            ..TraceFlags::default()
        };
        let forced = TraceFlags {
            dev_forced: true,
            ..TraceFlags::default()
        };
        assert!((0..100).all(|_| s.keep(sampled, false, 3) && s.keep(forced, true, 3)));
        assert!(!s.keep(none, false, 3));
        let failed: Vec<bool> = (0..12).map(|_| s.keep(none, true, 3)).collect();
        assert_eq!(failed.iter().filter(|b| **b).count(), 10);
        assert!(s.keep(none, true, 4));
    }
}
