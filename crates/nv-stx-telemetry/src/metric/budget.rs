//! The cardinality budget of one export scope (SEAM-18 §3.11 "Cardinality budgets"; INV-TEL-08, INV-TEL-34; CT-TEL-21,
//! unit half; owner ruling S422-R5). Pure: no clock, no I/O, deterministic order.
//!
//! - At most [`NAMESPACE_SERIES_LIMIT`] active series in a namespace scope and [`SYSTEM_SERIES_LIMIT`] in the system
//!   scope of a node; label values of at most [`MAX_LABEL_VALUE_BYTES`] bytes.
//! - A value over the byte limit, or outside its key's closed enum, becomes [`OVERFLOW`]. A new series past the limit
//!   becomes the metric's all-[`OVERFLOW`] series. Every such point is counted for
//!   `nvstx_tel_label_overflow_total{metric}`; the point is never dropped and the scope never widened.
//! - One series per metric allowed in the scope is reserved for its overflow series up front, so the active count
//!   never passes the limit however the keys arrive.

use super::{MetricDesc, ScopeClass, metrics};
use std::collections::{BTreeMap, BTreeSet};

/// Active series of one namespace scope (§3.11).
pub const NAMESPACE_SERIES_LIMIT: usize = 20_000;
/// Active system-scope series of one node (§3.11).
pub const SYSTEM_SERIES_LIMIT: usize = 50_000;
/// The longest label value (§3.11).
pub const MAX_LABEL_VALUE_BYTES: usize = 64;
/// The value an excess dimension takes (§3.11).
pub const OVERFLOW: &str = "__overflow__";

type Labels = Vec<(&'static str, String)>;

/// Why a point was refused outright: a caller bug, never a budget decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetError {
    /// The metric is not exported in this budget's scope class (the point would widen scope).
    ForeignScope {
        /// The metric.
        metric: &'static str,
    },
    /// A label key the metric's registry row does not declare.
    UndeclaredLabel {
        /// The metric.
        metric: &'static str,
        /// The key.
        key: String,
    },
    /// The label set is not exactly the row's keys, once each.
    IncompleteLabels {
        /// The metric.
        metric: &'static str,
    },
}

/// A point's series after the budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// The labels to export, in the registry row's order; an excess value is [`OVERFLOW`].
    pub labels: Labels,
    /// Some value was replaced by [`OVERFLOW`] (and counted).
    pub overflowed: bool,
}

/// The series budget of one export scope.
#[derive(Clone, Debug)]
pub struct SeriesBudget {
    class: ScopeClass,
    limit: usize,
    capacity: usize,
    normal: usize,
    series: BTreeSet<(&'static str, Labels)>,
    overflow: BTreeMap<&'static str, u64>,
}

impl SeriesBudget {
    fn new(class: ScopeClass, limit: usize) -> Self {
        let reserved = metrics::ALL.iter().filter(|m| m.allows(class)).count();
        Self {
            class,
            limit,
            capacity: limit.saturating_sub(reserved),
            normal: 0,
            series: BTreeSet::new(),
            overflow: BTreeMap::new(),
        }
    }

    /// The budget of one namespace scope.
    pub fn for_namespace() -> Self {
        Self::new(ScopeClass::Namespace, NAMESPACE_SERIES_LIMIT)
    }

    /// The system-scope budget of one node.
    pub fn for_system_node() -> Self {
        Self::new(ScopeClass::System, SYSTEM_SERIES_LIMIT)
    }

    /// The limit on active series.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Active series now (never above [`Self::limit`]).
    pub fn active_series(&self) -> usize {
        self.series.len()
    }

    /// The overflow count of `metric` (`nvstx_tel_label_overflow_total{metric}`).
    pub fn overflow_count(&self, metric: &str) -> u64 {
        self.overflow.get(metric).copied().unwrap_or(0)
    }

    /// Every overflow count, by metric name.
    pub fn overflow_counts(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        self.overflow.iter().map(|(m, n)| (*m, *n))
    }

    // SEAM-18 INV-TEL-08: past the budget a dimension becomes __overflow__ and is counted; the point stays, in scope.
    /// Places one point of `desc` with `labels` (each key of the row once, any order) in the budget.
    ///
    /// # Errors
    /// [`BudgetError`] when the metric is not exported in this scope class or the label set is not the row's keys.
    pub fn admit(
        &mut self,
        desc: &'static MetricDesc,
        labels: &[(&str, &str)],
    ) -> Result<Admitted, BudgetError> {
        if !desc.allows(self.class) {
            return Err(BudgetError::ForeignScope { metric: desc.name });
        }
        if let Some((k, _)) = labels.iter().find(|(k, _)| desc.label(k).is_none()) {
            return Err(BudgetError::UndeclaredLabel {
                metric: desc.name,
                key: (*k).to_owned(),
            });
        }
        if labels.len() != desc.labels.len() {
            return Err(BudgetError::IncompleteLabels { metric: desc.name });
        }
        let mut overflowed = false;
        let mut out: Labels = Vec::with_capacity(desc.labels.len());
        for l in desc.labels {
            let v = labels
                .iter()
                .find(|(k, _)| *k == l.key)
                .map(|(_, v)| *v)
                .ok_or(BudgetError::IncompleteLabels { metric: desc.name })?;
            if v.len() > MAX_LABEL_VALUE_BYTES || !l.admits(v) {
                overflowed = true;
                out.push((l.key, OVERFLOW.to_owned()));
            } else {
                out.push((l.key, v.to_owned()));
            }
        }
        let mut key = (desc.name, out);
        if !self.series.contains(&key) {
            let reserved_slot = key.1.iter().all(|(_, v)| v == OVERFLOW);
            if !reserved_slot && self.normal < self.capacity {
                self.normal = self.normal.saturating_add(1);
            } else if !reserved_slot {
                overflowed = true;
                for (_, v) in &mut key.1 {
                    OVERFLOW.clone_into(v);
                }
            }
            self.series.insert(key.clone());
        }
        if overflowed {
            let n = self.overflow.entry(desc.name).or_insert(0);
            *n = n.saturating_add(1);
        }
        Ok(Admitted {
            labels: key.1,
            overflowed,
        })
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // test arithmetic on small known counts
mod tests {
    use super::*;
    use std::time::Instant;

    /// CT-TEL-21: a synthetic million-key workload stays within the namespace budget, every excess point is counted,
    /// no value passes 64 bytes and no point is dropped.
    #[test]
    fn ct_tel_21_million_keys_stay_within_budget() {
        const KEYS: u64 = 1_000_000;
        let started = Instant::now();
        let mut b = SeriesBudget::for_namespace();
        let m = &metrics::BACKUP_RPO_LAG_SECONDS; // ns, one interned `policy` key
        let mut admitted = 0_u64;
        for i in 0..KEYS {
            let v = format!("policy-{i}");
            let a = b.admit(m, &[("policy", &v)]).unwrap();
            assert!(
                a.labels
                    .iter()
                    .all(|(_, v)| v.len() <= MAX_LABEL_VALUE_BYTES)
            );
            assert_eq!(a.labels.len(), 1, "the point keeps its dimension");
            admitted += 1;
            assert!(b.active_series() <= NAMESPACE_SERIES_LIMIT);
        }
        assert_eq!(admitted, KEYS, "no point dropped");
        let reserved = metrics::ALL
            .iter()
            .filter(|d| d.allows(ScopeClass::Namespace))
            .count();
        let normal = NAMESPACE_SERIES_LIMIT - reserved;
        assert_eq!(
            b.active_series(),
            normal + 1,
            "the admitted keys plus one overflow series"
        );
        assert_eq!(
            b.overflow_count(m.name),
            KEYS - normal as u64,
            "every excess counted"
        );
        // a key admitted before the limit keeps its own series
        let a = b.admit(m, &[("policy", "policy-0")]).unwrap();
        assert!(!a.overflowed);
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    /// CT-TEL-21: a 64-byte value is kept, a 65-byte value becomes __overflow__ and is counted.
    #[test]
    fn ct_tel_21_value_byte_limit() {
        let mut b = SeriesBudget::for_namespace();
        let m = &metrics::BACKUP_RPO_LAG_SECONDS;
        let v64 = "p".repeat(64);
        let a = b.admit(m, &[("policy", &v64)]).unwrap();
        assert_eq!(a.labels, vec![("policy", v64.clone())]);
        assert!(!a.overflowed);
        assert_eq!(b.overflow_count(m.name), 0);
        let a = b.admit(m, &[("policy", &"p".repeat(65))]).unwrap();
        assert_eq!(a.labels, vec![("policy", OVERFLOW.to_owned())]);
        assert!(a.overflowed);
        assert_eq!(b.overflow_count(m.name), 1);
    }

    /// CT-TEL-21: a value outside a closed enum overflows; each overflowing point counts, per metric.
    #[test]
    fn ct_tel_21_overflow_counting() {
        let mut b = SeriesBudget::for_system_node();
        let m = &metrics::IO_STAGE_BYTES_TOTAL;
        let ok = b
            .admit(m, &[("stage", "ingest"), ("dir", "write")])
            .unwrap();
        assert_eq!(
            ok.labels,
            vec![("dir", "write".to_owned()), ("stage", "ingest".to_owned())]
        );
        for _ in 0..3 {
            let a = b
                .admit(m, &[("dir", "write"), ("stage", "teleport")])
                .unwrap();
            assert_eq!(
                a.labels,
                vec![("dir", "write".to_owned()), ("stage", OVERFLOW.to_owned())]
            );
        }
        assert_eq!(b.overflow_count(m.name), 3);
        assert_eq!(b.overflow_counts().collect::<Vec<_>>(), vec![(m.name, 3)]);
        assert_eq!(b.active_series(), 2);
    }

    /// The budget never widens scope and refuses label sets the row does not declare; the paired positive is accepted.
    #[test]
    fn ct_tel_21_scope_and_keys_refused() {
        let mut ns = SeriesBudget::for_namespace();
        assert_eq!(
            ns.admit(
                &metrics::IO_STAGE_BYTES_TOTAL,
                &[("dir", "write"), ("stage", "ingest")]
            ),
            Err(BudgetError::ForeignScope {
                metric: "nvstx_io_stage_bytes_total"
            })
        );
        let mut sys = SeriesBudget::for_system_node();
        let m = &metrics::TEL_LOG_DROPPED_TOTAL;
        assert!(sys.admit(m, &[("reason", "queue_full")]).is_ok());
        assert_eq!(
            sys.admit(m, &[("reason", "queue_full"), ("namespace", "n1")]),
            Err(BudgetError::UndeclaredLabel {
                metric: m.name,
                key: "namespace".to_owned()
            })
        );
        assert_eq!(
            sys.admit(m, &[]),
            Err(BudgetError::IncompleteLabels { metric: m.name })
        );
        // a label-free metric uses its reserved series
        let s = &metrics::TEL_SPANS_DROPPED_TOTAL;
        assert!(!sys.admit(s, &[]).unwrap().overflowed);
        assert_eq!(sys.overflow_count(s.name), 0);
    }
}
