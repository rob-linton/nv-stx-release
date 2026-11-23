//! The console's metrics (SEAM-18 §3.11-§3.12, P3): registered rows of `schemas/telemetry/metrics.v1.toml`, held in
//! the console's state and named through the generated registry, so an unregistered name does not compile
//! (INV-TEL-47, CT-TEL-20).
//!
//! - `nvstx_console_enrollment_polls_total{answer}` (owner SEAM-23, scope `sys`; nv-stx3's ruling K1, 10 November
//!   2026): the redeem polls answered `CON_AUTHORIZATION_PENDING` (`pending`) or `CON_AUTHORIZATION_SLOW_DOWN`
//!   (`slow_down`, never the third one, which expires the authorization) (SEAM-23 §3.4.6).
//! - `nvstx_console_enrollment_budget_events_total{budget}` (owner SEAM-23, scope `sys`; S5.16, nv-stx3's lock-out
//!   ruling, 23 November 2026, and the console cap ruling of the same day): creates the §3.4.6 pre-authentication
//!   budgets refused (`source_minute`, `source_hour`, `node_source_day`, `node_source_keys`, `source_pending`) and
//!   pending requests the per-node bound (`node_evicted`) or the console-wide bound (`console_evicted`) evicted;
//!   metric-only, so anonymous traffic never grows the C1 chain.
//!
//! Exposition (nv-stx3's ruling R1 + A1, 10 November 2026): `GET /v1/system/metrics` ([`SYSTEM_METRICS_PATH`]), action
//! `console:administrators.admin`, answers [`render_console_sys`] as [`CONTENT_TYPE`]: the sys scope only,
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

    /// The sys-scope Prometheus text of this family alone (a test's view; the route renders [`render_console_sys`]).
    ///
    /// # Errors
    /// The renderer's [`RenderError`] if the family does not match its row or scope.
    #[cfg(test)]
    pub(crate) fn render_sys(&self) -> Result<String, RenderError> {
        render(&ExportScope::System, &[self.family()])
    }
}

/// The registry row of the enrollment budget counter (S5.16).
pub(crate) const ENROLLMENT_BUDGET: &MetricDesc = &metrics::CONSOLE_ENROLLMENT_BUDGET_EVENTS_TOTAL;

// CT-TEL-20: the spelled-out name is the registered one.
const _: () = assert!(const_str_eq(
    metrics::CONSOLE_ENROLLMENT_BUDGET_EVENTS_TOTAL.name,
    "nvstx_console_enrollment_budget_events_total"
));

/// The row's one label key and its seven values, in the row's order, read from the generated row.
const BUDGET_ROW: (&str, [&str; 7]) = match ENROLLMENT_BUDGET.labels {
    [
        LabelDesc {
            key,
            domain: LabelDomain::Enum([a, b, c, d, e, f, g]),
            ..
        },
    ] => (*key, [*a, *b, *c, *d, *e, *f, *g]),
    _ => ("", ["", "", "", "", "", "", ""]),
};

// The row is `budget` = {source_minute, source_hour, node_source_day, node_source_keys, node_evicted, source_pending,
// console_evicted}, in [`BudgetEvent`]'s order; a changed row fails this build.
const _: () = assert!(
    const_str_eq(BUDGET_ROW.0, "budget")
        && const_str_eq(BUDGET_ROW.1[0], "source_minute")
        && const_str_eq(BUDGET_ROW.1[1], "source_hour")
        && const_str_eq(BUDGET_ROW.1[2], "node_source_day")
        && const_str_eq(BUDGET_ROW.1[3], "node_source_keys")
        && const_str_eq(BUDGET_ROW.1[4], "node_evicted")
        && const_str_eq(BUDGET_ROW.1[5], "source_pending")
        && const_str_eq(BUDGET_ROW.1[6], "console_evicted")
);

/// A pre-authentication budget event (SEAM-23 §3.4.6; S5.16): the `budget` label's values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BudgetEvent {
    /// A create refused by the per-source minute budget (10).
    SourceMinute,
    /// A create refused by the per-source hour budget (60).
    SourceHour,
    /// A create refused by the per (`node_id`, source) day budget (20).
    NodeSourceDay,
    /// A create refused by the per (`node_id`, source) pending other-key cap (3), audited or not.
    NodeSourceKeys,
    /// A pending request the per-node bound (16) evicted.
    NodeEvicted,
    /// A create refused by the per-source pending cap (8).
    SourcePending,
    /// A pending request the console-wide bound (1024) evicted.
    ConsoleEvicted,
}

impl BudgetEvent {
    /// Every event, in label order.
    pub(crate) const ALL: [Self; 7] = [
        Self::SourceMinute,
        Self::SourceHour,
        Self::NodeSourceDay,
        Self::NodeSourceKeys,
        Self::NodeEvicted,
        Self::SourcePending,
        Self::ConsoleEvicted,
    ];

    const fn index(self) -> usize {
        match self {
            Self::SourceMinute => 0,
            Self::SourceHour => 1,
            Self::NodeSourceDay => 2,
            Self::NodeSourceKeys => 3,
            Self::NodeEvicted => 4,
            Self::SourcePending => 5,
            Self::ConsoleEvicted => 6,
        }
    }

    /// The `budget` label value (the row's enum).
    pub(crate) const fn label(self) -> &'static str {
        BUDGET_ROW.1[self.index()]
    }
}

/// `nvstx_console_enrollment_budget_events_total`, one slot per `budget` value (a `Relaxed` add; INV-TEL-31).
#[derive(Debug, Default)]
pub(crate) struct EnrollmentBudget {
    slots: [AtomicU64; 7],
}

impl EnrollmentBudget {
    /// Counts one `e`.
    pub(crate) fn count(&self, e: BudgetEvent) {
        if let Some(s) = self.slots.get(e.index()) {
            s.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The `e` events so far.
    pub(crate) fn get(&self, e: BudgetEvent) -> u64 {
        self.slots
            .get(e.index())
            .map_or(0, |s| s.load(Ordering::Relaxed))
    }

    /// The family: one system-scope sample per `budget` value.
    pub(crate) fn family(&self) -> Family {
        Family {
            desc: ENROLLMENT_BUDGET,
            samples: BudgetEvent::ALL
                .iter()
                .map(|e| Sample {
                    scope: ExportScope::System,
                    labels: vec![(BUDGET_ROW.0, e.label().to_owned())],
                    value: Value::Counter(Number::U64(self.get(*e))),
                })
                .collect(),
        }
    }
}

/// The sys-scope Prometheus text `GET /v1/system/metrics` answers: the poll family, then the budget family.
///
/// # Errors
/// The renderer's [`RenderError`] if a family does not match its row or scope.
pub(crate) fn render_console_sys(
    polls: &EnrollmentPolls,
    budget: &EnrollmentBudget,
) -> Result<String, RenderError> {
    render(&ExportScope::System, &[polls.family(), budget.family()])
}
