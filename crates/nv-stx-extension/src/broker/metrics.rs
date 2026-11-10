//! Plugin metrics (WP-D2-02 slice 7; SEAM-16 §3.12.4 host method 0x000A `emit_metric`, capability `metric.emit`).
//!
//! A binding's approved set is its package's manifest `extension.metrics[]`, which operator admission approved with the
//! rest of the manifest (the SEAM-16 owner's ruling, 10 November 2026: there is no other registry). The session holds
//! that set as [`DeclaredMetrics`] with the binding's typed `BindingId` (never tenant-supplied), looks every call's name
//! up in it, and emits the declared name, never the bytes the worker sent (the SEAM-18 owner's conditions, 10 November
//! 2026).
//!
//! Each session (one binding) bounds its emitted events with [`MetricRate`]: a fixed window of [`METRIC_WINDOW`] with
//! at most [`METRIC_EVENTS_PER_WINDOW`] events. A call past the bound is answered `EXT_WORKER_RESOURCE_EXCEEDED` and
//! its event dropped (the SEAM-16 owner's clarification, 10 November 2026). Dropped and refused calls are never logged
//! one by one: they are counted, and the next emitted event carries the counts in its `dropped` and `refused` fields.
//!
//! [DESIGN] interim: the event is a `tracing` event with target [`METRIC_TARGET`], one per accepted call. The exporter
//! that maps it 1:1 onto SEAM-18's `nvstx_plugin_<approved_name>{binding}` series is owed; the target name is the
//! SEAM-18 owner's interim choice, and renaming it is this one constant.

use std::fmt;
use std::time::{Duration, Instant};

use nv_stx_types::id::BindingId;

/// The `tracing` target of an accepted metric call (SEAM-18 owner nv-stx3, 10 November 2026; interim). Dotted, so it
/// is never an exposition name: the owner's underscored spelling falls inside SEAM-18's
/// `nvstx_plugin_<approved_name>` namespace (a plugin metric named `metric` would share it), which CT-TEL-20's scan
/// refuses.
pub const METRIC_TARGET: &str = "nvstx.plugin.metric";
/// The most `emit_metric` calls served per invocation; the broker refuses the rest.
pub const METRIC_CALLS_PER_INVOCATION: u32 = 64;
/// The most bytes an `EmitMetricArgs` may have, checked before it is read.
pub const METRIC_MAX_ARGS: usize = 128;
/// The most metric events one session (one binding) emits per [`METRIC_WINDOW`].
pub const METRIC_EVENTS_PER_WINDOW: u32 = 256;
/// The rate bound's fixed window.
pub const METRIC_WINDOW: Duration = Duration::from_secs(1);
/// The most metrics a binding may declare (SEAM-16 §3.12.4: ≤ 64 series per binding).
pub const MAX_DECLARED_METRICS: usize = 64;
/// The longest metric name in bytes (`^[a-z][a-z0-9_]{0,47}$`).
pub const MAX_METRIC_NAME: usize = 48;
/// The prefix no declared metric may take: `nvstx_` names are the platform's own series.
pub const RESERVED_PREFIX: &str = "nvstx_";

/// What a metric's value means, from the manifest's `metrics[].kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricKind {
    /// Each call adds a delta ≥ 0.
    Counter,
    /// Each call sets any i64.
    Gauge,
}

impl MetricKind {
    /// The kind's `EmitMetricArgs.kind`: 1 counter, 2 gauge.
    pub const fn wire(self) -> u32 {
        match self {
            MetricKind::Counter => 1,
            MetricKind::Gauge => 2,
        }
    }

    /// The kind's name in the emitted event and the manifest.
    pub const fn name(self) -> &'static str {
        match self {
            MetricKind::Counter => "counter",
            MetricKind::Gauge => "gauge",
        }
    }

    /// Whether `value` is in this kind's domain: a counter's delta is ≥ 0, a gauge takes any i64.
    pub const fn admits(self, value: i64) -> bool {
        match self {
            MetricKind::Counter => value >= 0,
            MetricKind::Gauge => true,
        }
    }
}

/// One declared metric: its manifest name and kind (the help text stays in the manifest; it is never emitted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredMetric {
    /// The manifest's `metrics[].name`.
    pub name: String,
    /// The manifest's `metrics[].kind`.
    pub kind: MetricKind,
}

/// Why a set of declarations cannot be a binding's approved set. The verifier refused such a manifest already (V10
/// and the schema); the session checks again, so a caller's mistake never widens what is emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetricSetError {
    /// More than [`MAX_DECLARED_METRICS`] declarations.
    TooMany,
    /// A name outside `^[a-z][a-z0-9_]{0,47}$` or with [`RESERVED_PREFIX`].
    Name(String),
    /// A name declared twice.
    Duplicate(String),
}

impl fmt::Display for MetricSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetricSetError::TooMany => write!(f, "more than {MAX_DECLARED_METRICS} metrics"),
            MetricSetError::Name(n) => write!(f, "metric name {n:?} is not a declarable name"),
            MetricSetError::Duplicate(n) => write!(f, "metric {n:?} declared twice"),
        }
    }
}

impl std::error::Error for MetricSetError {}

/// Whether `name` matches `^[a-z][a-z0-9_]{0,47}$` and does not start with [`RESERVED_PREFIX`].
pub fn declarable_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && name.len() <= MAX_METRIC_NAME
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with(RESERVED_PREFIX)
}

/// One binding's approved metric set and its typed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredMetrics {
    binding: BindingId,
    /// Sorted by name, no duplicates.
    metrics: Vec<DeclaredMetric>,
}

impl DeclaredMetrics {
    /// The approved set `metrics` of `binding`.
    pub fn new(
        binding: BindingId,
        mut metrics: Vec<DeclaredMetric>,
    ) -> Result<DeclaredMetrics, MetricSetError> {
        if metrics.len() > MAX_DECLARED_METRICS {
            return Err(MetricSetError::TooMany);
        }
        if let Some(bad) = metrics.iter().find(|m| !declarable_name(&m.name)) {
            return Err(MetricSetError::Name(bad.name.clone()));
        }
        metrics.sort_by(|a, b| a.name.cmp(&b.name));
        if let Some(w) = metrics.windows(2).find(|w| w[0].name == w[1].name) {
            return Err(MetricSetError::Duplicate(w[0].name.clone()));
        }
        Ok(DeclaredMetrics { binding, metrics })
    }

    /// The binding the set belongs to: the `binding` of every emitted event.
    pub fn binding(&self) -> BindingId {
        self.binding
    }

    /// Whether the set declares nothing.
    pub fn is_empty(&self) -> bool {
        self.metrics.is_empty()
    }

    /// The declaration named `name`, if the set has one.
    pub fn lookup(&self, name: &str) -> Option<&DeclaredMetric> {
        self.metrics
            .binary_search_by(|m| m.name.as_str().cmp(name))
            .ok()
            .and_then(|i| self.metrics.get(i))
    }
}

/// One session's rate bound on emitted metric events (a fixed window), with the counts of dropped and refused calls
/// the next emitted event carries.
#[derive(Debug, Default)]
pub struct MetricRate {
    window_start: Option<Instant>,
    emitted: u32,
    dropped: u64,
    refused: u64,
}

impl MetricRate {
    /// Counts one refused call (an undeclared name, a kind or value outside the declaration, an args or call bound).
    pub fn refuse(&mut self) {
        self.refused = self.refused.saturating_add(1);
    }

    /// Whether one more event may be emitted at `now`. A window starts at the first event after the last one ended;
    /// past [`METRIC_EVENTS_PER_WINDOW`] events in it the event is dropped and counted.
    pub fn admit(&mut self, now: Instant) -> bool {
        let current = self
            .window_start
            .is_some_and(|s| now.saturating_duration_since(s) < METRIC_WINDOW);
        if !current {
            self.window_start = Some(now);
            self.emitted = 0;
        }
        if self.emitted >= METRIC_EVENTS_PER_WINDOW {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.emitted += 1;
        true
    }

    /// The `(dropped, refused)` counts the next emitted event will carry.
    pub fn pending(&self) -> (u64, u64) {
        (self.dropped, self.refused)
    }

    /// The `(dropped, refused)` counts the event being emitted carries; both start again at 0.
    pub fn take_counts(&mut self) -> (u64, u64) {
        (
            std::mem::take(&mut self.dropped),
            std::mem::take(&mut self.refused),
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;

    fn binding() -> BindingId {
        BindingId::from_bytes([7; 16]).unwrap()
    }

    fn decl(name: &str, kind: MetricKind) -> DeclaredMetric {
        DeclaredMetric {
            name: name.to_owned(),
            kind,
        }
    }

    /// ALLOW: a counter and a gauge, looked up by their exact names. DENY: an unknown, a near-miss or a longer name is
    /// not found; a duplicate, a reserved, malformed or 49-byte name and 65 declarations are refused.
    #[test]
    fn the_declared_set_is_exact() {
        let s = DeclaredMetrics::new(
            binding(),
            vec![
                decl("rows_seen", MetricKind::Counter),
                decl("depth", MetricKind::Gauge),
            ],
        )
        .unwrap();
        assert_eq!(
            s.lookup("rows_seen").map(|m| m.kind),
            Some(MetricKind::Counter)
        );
        assert_eq!(s.lookup("depth").map(|m| m.kind), Some(MetricKind::Gauge));
        for missing in ["rows", "rows_seen_", "Rows_seen", "", "depth\0"] {
            assert!(s.lookup(missing).is_none(), "{missing:?}");
        }
        assert_eq!(s.binding(), binding());
        let a48 = "a".repeat(48);
        assert!(DeclaredMetrics::new(binding(), vec![decl(&a48, MetricKind::Gauge)]).is_ok());
        for bad in [
            "a".repeat(49),
            "nvstx_rows".to_owned(),
            "Rows".to_owned(),
            "1a".to_owned(),
        ] {
            assert_eq!(
                DeclaredMetrics::new(binding(), vec![decl(&bad, MetricKind::Gauge)]),
                Err(MetricSetError::Name(bad.clone()))
            );
        }
        assert_eq!(
            DeclaredMetrics::new(
                binding(),
                vec![decl("x", MetricKind::Gauge), decl("x", MetricKind::Counter)]
            ),
            Err(MetricSetError::Duplicate("x".to_owned()))
        );
        let many: Vec<DeclaredMetric> = (0..65)
            .map(|i| decl(&format!("m{i}"), MetricKind::Gauge))
            .collect();
        assert_eq!(
            DeclaredMetrics::new(binding(), many[..64].to_vec()).map(|s| s.is_empty()),
            Ok(false)
        );
        assert_eq!(
            DeclaredMetrics::new(binding(), many),
            Err(MetricSetError::TooMany)
        );
    }

    /// The value domains: a counter's delta is ≥ 0, a gauge takes every i64.
    #[test]
    fn a_counter_takes_no_negative_delta() {
        assert!(MetricKind::Counter.admits(0) && MetricKind::Counter.admits(i64::MAX));
        assert!(!MetricKind::Counter.admits(-1) && !MetricKind::Counter.admits(i64::MIN));
        assert!(MetricKind::Gauge.admits(i64::MIN) && MetricKind::Gauge.admits(-5));
        assert_eq!(
            (MetricKind::Counter.wire(), MetricKind::Gauge.wire()),
            (1, 2)
        );
    }

    /// The fixed window: 256 events pass, the 257th and later in the window are dropped and counted, a window that has
    /// ended starts a fresh one at its first event, and the counts are carried once.
    #[test]
    fn the_window_bounds_events_and_counts_drops() {
        let t0 = Instant::now();
        let mut r = MetricRate::default();
        for _ in 0..METRIC_EVENTS_PER_WINDOW {
            assert!(r.admit(t0));
        }
        let late = t0 + METRIC_WINDOW - Duration::from_millis(1);
        assert!(!r.admit(t0), "the 257th");
        assert!(!r.admit(late), "still the same window");
        r.refuse();
        assert_eq!(r.take_counts(), (2, 1));
        assert_eq!(r.take_counts(), (0, 0), "carried once");
        let next = t0 + METRIC_WINDOW;
        assert!(r.admit(next), "a new window at its end");
        for _ in 1..METRIC_EVENTS_PER_WINDOW {
            assert!(r.admit(next + Duration::from_millis(999)));
        }
        assert!(!r.admit(next + Duration::from_millis(999)));
    }
}
