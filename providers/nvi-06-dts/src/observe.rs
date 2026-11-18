//! The bounded reader of DTS's Prometheus text and the adapter's state across reads (SEAM-26 §3.21).
//!
//! Only counter families are read: a `# TYPE <name> counter` line names one, and its samples are `<name>` or
//! `<name>_total` lines (Prometheus text 0.0.4 and the OpenMetrics suffix). Which families are read is the configured
//! list, or, with none configured, the first [`MAX_FAMILIES`] counter families the export declares; the export's family
//! names are not pinned by any evidence yet (qualify in M0), so none is built in. At most [`MAX_SERIES`] series are
//! tracked in all; a series past the cap is not tracked and never invented.
//!
//! Across reads the [`Observer`] keeps: the measured interval between the last two successful reads (the real cadence,
//! never the declared one, INV-NVP-31), the last success, every series' last value (a value lower than the last one is
//! a counter reset, counted per family and in total), and each family's measured update interval (the time between the
//! last two reads in which any of its series changed). A failed read changes no series and is reported `unavailable`
//! with its reason: never zeros.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use nv_stx_platform::status::{
    FamilyObservation, Observation, ObservationReport, REPORT_FAMILIES_MAX, REPORT_TEXT_MAX,
};

use crate::client::FetchError;

/// The most counter families read.
pub const MAX_FAMILIES: usize = REPORT_FAMILIES_MAX;
/// The most series tracked, over every family.
pub const MAX_SERIES: usize = 4096;
/// The longest label set kept as a series key.
pub const MAX_LABELS: usize = 512;
/// The longest family name accepted (the report's text bound).
pub const MAX_NAME: usize = REPORT_TEXT_MAX;

/// Which counter families are read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Families {
    /// The first [`MAX_FAMILIES`] counter families the export declares.
    Declared,
    /// Exactly these (at most [`MAX_FAMILIES`]); one the export does not declare is reported missing.
    Only(Vec<String>),
}

/// Whether `name` is a Prometheus metric name (`[a-zA-Z_:][a-zA-Z0-9_:]*`) within [`MAX_NAME`].
#[must_use]
pub fn is_metric_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME
        && b.first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_' || *c == b':')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b':')
}

/// One read's counter samples: family -> series key (the label set as written, `""` for none) -> value.
pub type Samples = BTreeMap<String, BTreeMap<String, f64>>;

/// Reads the counter samples of `text` for `families`: the declared counter families in `text` order, each sample
/// line of one of them, within the caps. A line that does not parse is skipped.
#[must_use]
pub fn counters(text: &str, families: &Families) -> Samples {
    let mut out: Samples = BTreeMap::new();
    let mut series = 0usize;
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut it = rest.split_ascii_whitespace();
            if let (Some(name), Some("counter")) = (it.next(), it.next()) {
                let wanted = match families {
                    Families::Declared => out.len() < MAX_FAMILIES,
                    Families::Only(list) => list.iter().any(|f| f == name),
                };
                if wanted && is_metric_name(name) {
                    out.entry(name.to_owned()).or_default();
                }
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, labels, value)) = sample(line) else {
            continue;
        };
        let family = if out.contains_key(name) {
            name
        } else if let Some(base) = name.strip_suffix("_total")
            && out.contains_key(base)
        {
            base
        } else {
            continue;
        };
        if series >= MAX_SERIES {
            continue;
        }
        if let Some(m) = out.get_mut(family)
            && m.insert(labels.to_owned(), value).is_none()
        {
            series += 1;
        }
    }
    out
}

/// One sample line: its name, its label set as written (with braces, `""` for none) and its value; `None` if the line
/// does not parse or the value is not a number.
fn sample(line: &str) -> Option<(&str, &str, f64)> {
    let name_end = line
        .find(|c: char| c == '{' || c.is_ascii_whitespace())
        .unwrap_or(line.len());
    let name = line.get(..name_end)?;
    if !is_metric_name(name) {
        return None;
    }
    let rest = line.get(name_end..)?;
    let (labels, rest) = if rest.starts_with('{') {
        let end = label_end(rest)?;
        (rest.get(..=end)?, rest.get(end.checked_add(1)?..)?)
    } else {
        ("", rest)
    };
    if labels.len() > MAX_LABELS {
        return None;
    }
    let value: f64 = rest.split_ascii_whitespace().next()?.parse().ok()?;
    value.is_finite().then_some((name, labels, value))
}

/// The index of the `}` closing the label set that `s` starts with, skipping quoted values and their escapes.
fn label_end(s: &str) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in s.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if quoted {
            match c {
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
        } else {
            match c {
                '"' => quoted = true,
                '}' => return Some(i),
                _ => {}
            }
        }
    }
    None
}

/// One family's state across reads.
#[derive(Clone, Debug, Default)]
struct FamilyState {
    series: BTreeMap<String, f64>,
    resets: u64,
    last_change: Option<Instant>,
    update_interval: Option<Duration>,
}

/// The adapter's state across reads.
#[derive(Clone, Debug)]
pub struct Observer {
    integration: String,
    declared: Duration,
    families: Families,
    last_ok_start: Option<Instant>,
    last_ok_end: Option<Instant>,
    measured: Option<Duration>,
    reads_ok: u64,
    reads_failed: u64,
    resets: u64,
    state: BTreeMap<String, FamilyState>,
    latest: Option<Observation>,
}

impl Observer {
    /// A fresh observer of `integration` reading `families` every `declared`.
    #[must_use]
    pub fn new(integration: &str, declared: Duration, families: Families) -> Self {
        Self {
            integration: integration.to_owned(),
            declared,
            families,
            last_ok_start: None,
            last_ok_end: None,
            measured: None,
            reads_ok: 0,
            reads_failed: 0,
            resets: 0,
            state: BTreeMap::new(),
            latest: None,
        }
    }

    /// Records one read that started at `started` and ended at `ended`.
    pub fn record(&mut self, started: Instant, ended: Instant, outcome: Result<&str, &FetchError>) {
        let text = match outcome {
            Ok(t) => t,
            Err(e) => {
                self.reads_failed = self.reads_failed.saturating_add(1);
                let mut reason = e.to_string();
                reason.truncate(REPORT_TEXT_MAX);
                // SEAM-26 INV-NVP-12: an unreadable source is unavailable with its reason, never zeros
                self.latest = Some(Observation::Unavailable { reason });
                return;
            }
        };
        let read = counters(text, &self.families);
        // SEAM-26 INV-NVP-31: the real interval between reads, never the declared one
        if let Some(prev) = self.last_ok_start {
            self.measured = Some(started.saturating_duration_since(prev));
        }
        self.last_ok_start = Some(started);
        self.last_ok_end = Some(ended);
        self.reads_ok = self.reads_ok.saturating_add(1);
        for (family, series) in read.iter() {
            let st = self.state.entry(family.clone()).or_default();
            let mut changed = false;
            for (key, value) in series {
                match st.series.get(key) {
                    // SEAM-26 INV-NVP-31: a counter that went down was reset; it is counted, never subtracted
                    Some(old) if value < old => {
                        st.resets = st.resets.saturating_add(1);
                        self.resets = self.resets.saturating_add(1);
                        changed = true;
                    }
                    Some(old) if value != old => changed = true,
                    Some(_) => {}
                    None => changed = true,
                }
            }
            st.series.clone_from(series);
            if changed {
                if let Some(prev) = st.last_change {
                    st.update_interval = Some(started.saturating_duration_since(prev));
                }
                st.last_change = Some(started);
            }
        }
        let missing = match &self.families {
            Families::Declared => Vec::new(),
            Families::Only(list) => list
                .iter()
                .filter(|f| !read.contains_key(f.as_str()))
                .cloned()
                .collect(),
        };
        let families = read
            .iter()
            .map(|(name, series)| FamilyObservation {
                name: name.clone(),
                series: u32::try_from(series.len()).unwrap_or(u32::MAX),
                resets: self.state.get(name).map_or(0, |s| s.resets),
                update_interval_ms: self.state.get(name).and_then(|s| s.update_interval).map(ms),
            })
            .collect();
        self.latest = Some(Observation::Observed { families, missing });
    }

    /// The report as of `now`; `None` before the first read.
    #[must_use]
    pub fn report(&self, now: Instant) -> Option<ObservationReport> {
        let latest = self.latest.clone()?;
        Some(ObservationReport {
            integration: self.integration.clone(),
            declared_cadence_ms: ms(self.declared),
            measured_cadence_ms: self.measured.map(ms),
            last_success_age_ms: self
                .last_ok_end
                .map(|t| ms(now.saturating_duration_since(t))),
            reads_ok: self.reads_ok,
            reads_failed: self.reads_failed,
            counter_resets: self.resets,
            latest,
            // the DTS adapter reads counters, never an inventory
            inventory: None,
        })
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
