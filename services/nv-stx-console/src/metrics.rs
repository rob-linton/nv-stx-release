//! The console's metrics (SEAM-18 §3.11-§3.12, P3): registered rows of `schemas/telemetry/metrics.v1.toml`, held in
//! the console's state and named through the generated registry, so an unregistered name does not compile
//! (INV-TEL-47, CT-TEL-20).
//!
//! - `nvstx_console_enrollment_polls_total{answer}` (owner SEAM-23, scope `sys`; nv-stx3's ruling K1, 10 November
//!   2026): the redeem polls answered `CON_AUTHORIZATION_PENDING` (`pending`) or `CON_AUTHORIZATION_SLOW_DOWN`
//!   (`slow_down`, never the third one, which expires the authorization) (SEAM-23 §3.4.6).
//!
//! Exposition is owed: an operator reads these through a console admin route that does not exist yet; the tests render
//! them through `nv_stx_telemetry::export::prometheus::render`.

use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_telemetry::metric::{const_str_eq, metrics};

/// The registry row of the enrollment poll counter (its family's descriptor).
#[cfg(test)]
pub(crate) const ENROLLMENT_POLLS: &nv_stx_telemetry::metric::MetricDesc =
    &metrics::CONSOLE_ENROLLMENT_POLLS_TOTAL;

// CT-TEL-20: the spelled-out name is the registered one; removing or renaming the registry row fails this build.
const _: () = assert!(const_str_eq(
    metrics::CONSOLE_ENROLLMENT_POLLS_TOTAL.name,
    "nvstx_console_enrollment_polls_total"
));

/// A redeem poll's counted answer: the `answer` label's values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollAnswer {
    /// `CON_AUTHORIZATION_PENDING`.
    Pending,
    /// `CON_AUTHORIZATION_SLOW_DOWN`.
    SlowDown,
}

impl PollAnswer {
    /// Both answers, in label order.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 2] = [Self::Pending, Self::SlowDown];

    /// The `answer` label value (the row's enum).
    #[cfg(test)]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::SlowDown => "slow_down",
        }
    }
}

/// `nvstx_console_enrollment_polls_total`, one slot per `answer` value (a `Relaxed` add; SEAM-18 INV-TEL-31).
#[derive(Debug, Default)]
pub(crate) struct EnrollmentPolls {
    pending: AtomicU64,
    slow_down: AtomicU64,
}

impl EnrollmentPolls {
    fn slot(&self, a: PollAnswer) -> &AtomicU64 {
        match a {
            PollAnswer::Pending => &self.pending,
            PollAnswer::SlowDown => &self.slow_down,
        }
    }

    /// Counts one poll answered `a`.
    pub(crate) fn count(&self, a: PollAnswer) {
        self.slot(a).fetch_add(1, Ordering::Relaxed);
    }

    /// The polls answered `a` so far.
    #[cfg(test)]
    pub(crate) fn get(&self, a: PollAnswer) -> u64 {
        self.slot(a).load(Ordering::Relaxed)
    }
}
