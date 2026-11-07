//! The rate limit on the WARN lines an unauthenticated client can raise (SEAM-18 §3 log rules: WARN and above are
//! never sampled, only rate-limited, with an explicit `suppressed` count record).
//!
//! A request refused before its SigV4 verified, and a connection's abnormal end, can be raised by anyone who reaches
//! the listener, at request or connection rate. They pass through [`PRE_AUTH`]: at most [`PER_WINDOW`] lines per
//! [`WINDOW_MS`]; the lines over that are counted, and the next window's first line is preceded by one WARN carrying
//! the count. A request whose SigV4 verified logs as before, unlimited.

use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Instant;

/// Lines written per window.
pub(crate) const PER_WINDOW: u32 = 10;
/// The window, in milliseconds of the process's monotonic clock.
pub(crate) const WINDOW_MS: u64 = 1_000;

/// The limiter for the lb's pre-authentication WARN lines (one per process).
pub(crate) static PRE_AUTH: WarnGate = WarnGate::new(PER_WINDOW, WINDOW_MS);

/// A fixed-window line budget with a suppressed count.
pub(crate) struct WarnGate {
    per_window: u32,
    window_ms: u64,
    /// (the window's start, lines written in it, lines suppressed in it)
    state: Mutex<(u64, u32, u64)>,
}

impl WarnGate {
    pub(crate) const fn new(per_window: u32, window_ms: u64) -> Self {
        Self {
            per_window,
            window_ms,
            state: Mutex::new((0, 0, 0)),
        }
    }

    /// One line at `now_ms`: `Some(n)` writes it, after a WARN for the `n` lines the previous window suppressed when
    /// `n > 0`; `None` suppresses it (counted).
    pub(crate) fn admit(&self, now_ms: u64) -> Option<u64> {
        let Ok(mut s) = self.state.lock() else {
            // a poisoned lock never silences a WARN
            return Some(0);
        };
        let mut carried = 0;
        if now_ms.saturating_sub(s.0) >= self.window_ms || s.1 == 0 {
            carried = s.2;
            *s = (now_ms, 0, 0);
        }
        if s.1 < self.per_window {
            s.1 = s.1.saturating_add(1);
            Some(carried)
        } else {
            s.2 = s.2.saturating_add(1);
            None
        }
    }

    /// Runs `emit` (one WARN line) within the budget at `now_ms`, preceded by the suppressed count when a window that
    /// suppressed lines has ended.
    pub(crate) fn warn_at(&self, now_ms: u64, emit: impl FnOnce()) {
        if let Some(suppressed) = self.admit(now_ms) {
            if suppressed > 0 {
                tracing::warn!(
                    listener = crate::serve::LB_S3_NAME,
                    suppressed,
                    window_ms = self.window_ms,
                    "lb.s3 pre-authentication warnings suppressed"
                );
            }
            emit();
        }
    }

    /// [`WarnGate::warn_at`] on the process's monotonic clock.
    pub(crate) fn warn(&self, emit: impl FnOnce()) {
        static START: OnceLock<Instant> = OnceLock::new();
        let ms = START.get_or_init(Instant::now).elapsed().as_millis();
        self.warn_at(u64::try_from(ms).unwrap_or(u64::MAX), emit);
    }
}

#[cfg(test)]
mod tests {
    use super::WarnGate;

    #[test]
    fn a_window_writes_its_budget_and_the_next_reports_the_rest() {
        let g = WarnGate::new(3, 1_000);
        let got: Vec<_> = (0..10).map(|_| g.admit(5)).collect();
        assert_eq!(&got[..3], &[Some(0), Some(0), Some(0)]);
        assert!(got[3..].iter().all(Option::is_none), "{got:?}");
        assert_eq!(g.admit(999), None, "still the first window");
        assert_eq!(
            g.admit(1_005),
            Some(8),
            "the next window carries the 8 suppressed"
        );
        assert_eq!(g.admit(1_006), Some(0), "once");
    }
}
