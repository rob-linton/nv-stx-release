//! The console's metrics (SEAM-18 §3.11-§3.12, P3): registered rows of `schemas/telemetry/metrics.v1.toml`, held in
//! the console's state and named through the generated registry, so an unregistered name does not compile
//! (INV-TEL-47, CT-TEL-20).
//!
//! - `nvstx_console_enrollment_polls_total{answer}` (owner SEAM-23, scope `sys`; nv-stx3's ruling K1, 10 November
//!   2026): the redeem polls answered `CON_AUTHORIZATION_PENDING` (`pending`) or `CON_AUTHORIZATION_SLOW_DOWN`
//!   (`slow_down`, never the third one, which expires the authorization) (SEAM-23 §3.4.6).
//!
//! Exposition (nv-stx3's ruling R1 + A1, 10 November 2026): `GET /v1/system/metrics` ([`SYSTEM_METRICS_PATH`]), action
//! `console:administrators.admin`, answers [`EnrollmentPolls::render_sys`] as [`CONTENT_TYPE`]: the sys scope only,
//! through `nv_stx_telemetry::export::prometheus::render`, with no tenant or namespace label. A read: no audit record.

use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_telemetry::export::prometheus::{
    ExportScope, Family, Number, RenderError, Sample, Value, render,
};
use nv_stx_telemetry::metric::{LabelDesc, LabelDomain, MetricDesc, const_str_eq, metrics};

/// `GET /v1/system/metrics`: the console's sys-scope Prometheus text.
pub(crate) const SYSTEM_METRICS_PATH: &str = "/v1/system/metrics";

/// The route's `Content-Type`: the Prometheus text exposition format 0.0.4.
pub(crate) const CONTENT_TYPE: &str = "text/plain; version=0.0.4";

/// The registry row of the enrollment poll counter (its family's descriptor).
pub(crate) const ENROLLMENT_POLLS: &MetricDesc = &metrics::CONSOLE_ENROLLMENT_POLLS_TOTAL;

// CT-TEL-20: the spelled-out name is the registered one; removing or renaming the registry row fails this build.
const _: () = assert!(const_str_eq(
    metrics::CONSOLE_ENROLLMENT_POLLS_TOTAL.name,
    "nvstx_console_enrollment_polls_total"
));

/// The row's one label key and its two values, in the row's order, read from the generated row (one source: the
/// samples carry exactly these). Empty strings if the row changed shape; the assert below then fails the build.
const ANSWER_ROW: (&str, &str, &str) = match ENROLLMENT_POLLS.labels {
    [
        LabelDesc {
            key,
            domain: LabelDomain::Enum([pending, slow_down]),
            ..
        },
    ] => (*key, *pending, *slow_down),
    _ => ("", "", ""),
};

// The row is `answer` = {pending, slow_down}, in [`PollAnswer`]'s order; a changed row fails this build.
const _: () = assert!(
    const_str_eq(ANSWER_ROW.0, "answer")
        && const_str_eq(ANSWER_ROW.1, "pending")
        && const_str_eq(ANSWER_ROW.2, "slow_down")
);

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
    pub(crate) const ALL: [Self; 2] = [Self::Pending, Self::SlowDown];

    /// The `answer` label value (the row's enum).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Pending => ANSWER_ROW.1,
            Self::SlowDown => ANSWER_ROW.2,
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
    pub(crate) fn get(&self, a: PollAnswer) -> u64 {
        self.slot(a).load(Ordering::Relaxed)
    }

    /// The family: one system-scope sample per `answer` value, its name, help and label key from the registry row.
    pub(crate) fn family(&self) -> Family {
        Family {
            desc: ENROLLMENT_POLLS,
            samples: PollAnswer::ALL
                .iter()
                .map(|a| Sample {
                    scope: ExportScope::System,
                    labels: vec![(ANSWER_ROW.0, a.label().to_owned())],
                    value: Value::Counter(Number::U64(self.get(*a))),
                })
                .collect(),
        }
    }

    /// The sys-scope Prometheus text of the family (what `GET /v1/system/metrics` answers).
    ///
    /// # Errors
    /// The renderer's [`RenderError`] if the family does not match its row or scope.
    pub(crate) fn render_sys(&self) -> Result<String, RenderError> {
        render(&ExportScope::System, &[self.family()])
    }
}
