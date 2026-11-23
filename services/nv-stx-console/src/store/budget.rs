//! The SEAM-23 §3.4.6 pre-authentication budget counters (`0xC01B` `budget_counter`; S5.16, nv-stx3's lock-out
//! ruling as SEAM-23 owner, 23 November 2026): the seam's `budget_counter` (kind, key, window) rows, in the console
//! store so they survive a restart and replicas share them (INV-CON-35).
//!
//! A counter counts in one fixed window of its kind, aligned to the Unix epoch (so a day is a UTC day). A record is the
//! key's whole count in its window; a later window's record replaces the key's earlier one. Every counter whose window
//! ended at or before the newest applied record's window start is dropped, so memory holds live windows only; the
//! journal keeps the records (it has no compaction yet, as for every family).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::Enrollment;

/// A counter's kind: what it counts and its window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BudgetKind {
    /// Admitted creates per source key per minute (10).
    SourceMinute,
    /// Admitted creates per source key per hour (60).
    SourceHour,
    /// Admitted creates per (`node_id`, source key) per UTC day (20).
    NodeSourceDay,
    /// `con.enrollment.key_conflict` records written per (`node_id`, source key) per 10 minutes (1).
    KeyConflictAudit,
}

impl BudgetKind {
    /// The window's length in milliseconds.
    pub(crate) const fn window_ms(self) -> u64 {
        match self {
            Self::SourceMinute => 60_000,
            Self::SourceHour => 3_600_000,
            Self::NodeSourceDay => 86_400_000,
            Self::KeyConflictAudit => 600_000,
        }
    }

    /// The start of the window holding `now` (Unix ms).
    pub(crate) const fn window_of(self, now: u64) -> u64 {
        now - now % self.window_ms()
    }
}

/// One counter: its kind, key, window start (Unix ms) and the count in that window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BudgetCounter {
    pub(crate) kind: BudgetKind,
    /// A source key's lowercase hex, or `<node_id>/<source key hex>`.
    pub(crate) key: String,
    pub(crate) window_start_unix_ms: u64,
    pub(crate) count: u32,
}

/// The live counters, by (kind, key).
pub(crate) type Budgets = BTreeMap<(BudgetKind, String), BudgetCounter>;

/// Applies `x`: it replaces its key's counter unless that one is of a later window (a record is never older than the
/// state it lands on when written, but replay keeps the rule exact), then drops every window that has ended.
pub(super) fn apply(budgets: &mut Budgets, x: BudgetCounter) {
    let horizon = x.window_start_unix_ms;
    let slot = (x.kind, x.key.clone());
    if budgets
        .get(&slot)
        .is_none_or(|c| c.window_start_unix_ms <= x.window_start_unix_ms)
    {
        budgets.insert(slot, x);
    }
    budgets
        .retain(|(kind, _), c| c.window_start_unix_ms.saturating_add(kind.window_ms()) > horizon);
}

impl Enrollment {
    /// The count of (`kind`, `key`) in the window holding `now`: 0 when none is stored for that window.
    pub(crate) fn budget_count(&self, kind: BudgetKind, key: &str, now: u64) -> u32 {
        self.budget
            .get(&(kind, key.to_owned()))
            .filter(|c| c.window_start_unix_ms == kind.window_of(now))
            .map_or(0, |c| c.count)
    }

    /// The record that adds one to (`kind`, `key`) in the window holding `now`.
    pub(crate) fn budget_bump(&self, kind: BudgetKind, key: &str, now: u64) -> BudgetCounter {
        BudgetCounter {
            kind,
            key: key.to_owned(),
            window_start_unix_ms: kind.window_of(now),
            count: self.budget_count(kind, key, now).saturating_add(1),
        }
    }
}
