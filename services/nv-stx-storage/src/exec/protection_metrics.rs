//! S4.32 S5m (DESIGN §6.1, saturation arm 7: pass = 0 breaker opens and 0 D2 or R writes): three registered SEAM-18
//! counters of the cross-server PUT path, which a kit reads once after a run without parsing log lines.
//!
//! - `nvstx_io_peer_breaker_opens_total{node}`: each C4 peer breaker transition INTO open (closed → open, half-open →
//!   open; `peer_client::breaker`), labelled with the PEER's NodeId. At most [`NODE_BOUND`] node series (the registry
//!   bound of `node`); a further node counts under [`OVERFLOW`] (SEAM-18 §3.11: overflow never drops a count).
//! - `nvstx_io_put_layout_total{case}`: one count per PUT whose W1 pin resolved a cross-server placement, under its
//!   DESIGN §3.6 case ([`LAYOUT_CASES`]); `R` is a PUT the pin refused (`cross_server::report_level`).
//! - `nvstx_io_put_slots_replaced_total`: `copier`'s count of peer slots re-placed at the W1 pin.
//!
//! **Read path.** Storage serves no metric exposition of its own; its registered gauges are log fields only, and the
//! agent's `GET /v1/system/metrics` serves the agent's own and CP-006's families. The one local status surface storage
//! already keeps is its `STATUS=` line (systemd `StatusText`, read by `systemctl show -p StatusText --value`), which
//! already carries S6.24's kept-floor counts (`bench_ack::kept_floor_status`). [`Snapshot::status_part`] adds one
//! `; counters={...}` part of one-line JSON there, keyed by the registered metric names, sent on the next beat after
//! any count changes. A part that cannot fit the notifier's limit folds node series into [`OVERFLOW`], and if even that
//! does not fit it is left out: absent is NO DATA, never 0 (SEAM-18 INV-TEL-15).
//!
//! Cost: the layout and slots counts are `Relaxed` atomics (one `fetch_add` per PUT, no allocation, no lock). The
//! breaker count takes a leaf mutex only on a transition into open, which is not per PUT; the beat reads it once a
//! second. These counts are display only: nothing decides on them (SEAM-18 INV-TEL-25).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use nv_stx_telemetry::metric::{const_str_eq, metrics};
use nv_stx_topology::layout::Case;
use nv_stx_types::id::NodeId;

use super::cross_server::{RefusedPlacement, ResolvedPlacement};

/// The breaker-open counter's registered name.
pub(crate) const PEER_BREAKER_OPENS: &str = metrics::IO_PEER_BREAKER_OPENS_TOTAL.name;
/// The layout counter's registered name.
pub(crate) const PUT_LAYOUT: &str = metrics::IO_PUT_LAYOUT_TOTAL.name;
/// The re-placed slots counter's registered name.
pub(crate) const PUT_SLOTS_REPLACED: &str = metrics::IO_PUT_SLOTS_REPLACED_TOTAL.name;

// CT-TEL-20: each name this module reports is a registered metric; removing or renaming its row fails this build
const _: () = assert!(const_str_eq(
    PEER_BREAKER_OPENS,
    "nvstx_io_peer_breaker_opens_total"
));
const _: () = assert!(const_str_eq(PUT_LAYOUT, "nvstx_io_put_layout_total"));
const _: () = assert!(const_str_eq(
    PUT_SLOTS_REPLACED,
    "nvstx_io_put_slots_replaced_total"
));

/// The registry bound of the `node` label key.
pub(crate) const NODE_BOUND: usize = 32;
/// The series a node past [`NODE_BOUND`] counts under (SEAM-18 §3.11).
pub(crate) const OVERFLOW: &str = nv_stx_telemetry::metric::OVERFLOW;

/// The `case` label's values, in the registry row's order: the five ok cases of `Case::as_str`, then `R`.
pub(crate) const LAYOUT_CASES: [&str; 7] = ["E6", "E3", "C3", "D2", "U", "local-dev", "R"];
/// The index of `R` in [`LAYOUT_CASES`].
const CASE_R: usize = 6;

/// The position of `case` in [`LAYOUT_CASES`]; `None` for a case this build does not know (`Case` is non-exhaustive).
const fn case_index(case: Case) -> Option<usize> {
    match case {
        Case::E6 => Some(0),
        Case::E3 => Some(1),
        Case::C3 => Some(2),
        Case::D2 => Some(3),
        Case::U => Some(4),
        Case::LocalDev => Some(5),
        _ => None,
    }
}

/// Per-node counts, at most [`NODE_BOUND`] nodes, the rest under [`OVERFLOW`].
#[derive(Debug)]
pub(crate) struct NodeCounts {
    by_node: Mutex<BTreeMap<NodeId, u64>>,
    overflow: AtomicU64,
}

impl NodeCounts {
    /// No counts.
    pub(crate) const fn new() -> Self {
        Self {
            by_node: Mutex::new(BTreeMap::new()),
            overflow: AtomicU64::new(0),
        }
    }

    /// One count for `node`.
    pub(crate) fn bump(&self, node: NodeId) {
        let mut m = self.by_node.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = m.get_mut(&node) {
            *c = c.saturating_add(1);
        } else if m.len() < NODE_BOUND {
            m.insert(node, 1);
        } else {
            drop(m);
            self.overflow.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `node`'s count (0 for a node never counted or counted under [`OVERFLOW`]).
    pub(crate) fn get(&self, node: &NodeId) -> u64 {
        self.by_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(node)
            .copied()
            .unwrap_or(0)
    }

    /// The count under [`OVERFLOW`].
    pub(crate) fn overflow(&self) -> u64 {
        self.overflow.load(Ordering::Relaxed)
    }

    fn snapshot(&self) -> (Vec<(NodeId, u64)>, u64) {
        let m = self.by_node.lock().unwrap_or_else(PoisonError::into_inner);
        (m.iter().map(|(n, c)| (*n, *c)).collect(), self.overflow())
    }
}

/// One count per case of [`LAYOUT_CASES`].
#[derive(Debug)]
pub(crate) struct LayoutCounts([AtomicU64; 7]);

impl LayoutCounts {
    /// No counts.
    pub(crate) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; 7])
    }

    /// One PUT's W1 outcome: its case, or `R` when the pin refused it. A case this build does not know counts
    /// nothing.
    pub(crate) fn record(&self, outcome: &Result<ResolvedPlacement, RefusedPlacement>) {
        let i = match outcome {
            Ok(p) => case_index(p.case()),
            Err(_) => Some(CASE_R),
        };
        if let Some(c) = i.and_then(|i| self.0.get(i)) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The count of `case` (a value of [`LAYOUT_CASES`]); `None` for any other text.
    pub(crate) fn get(&self, case: &str) -> Option<u64> {
        let i = LAYOUT_CASES.iter().position(|c| *c == case)?;
        self.0.get(i).map(|c| c.load(Ordering::Relaxed))
    }

    fn snapshot(&self) -> [u64; 7] {
        let mut v = [0; 7];
        for (o, c) in v.iter_mut().zip(&self.0) {
            *o = c.load(Ordering::Relaxed);
        }
        v
    }
}

/// The process's breaker-open counts (`peer_client::breaker` bumps it).
pub(crate) static PEER_BREAKER_OPEN_COUNTS: NodeCounts = NodeCounts::new();
/// The process's W1 layout counts (`cross_server::report_level` records into it).
pub(crate) static PUT_LAYOUT_COUNTS: LayoutCounts = LayoutCounts::new();

/// The three counters' values at one read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    /// Breaker opens per peer node, in NodeId order.
    pub(crate) opens: Vec<(NodeId, u64)>,
    /// Breaker opens under [`OVERFLOW`].
    pub(crate) opens_overflow: u64,
    /// PUTs per case, in [`LAYOUT_CASES`] order.
    pub(crate) layout: [u64; 7],
    /// Peer slots re-placed.
    pub(crate) slots_replaced: u64,
}

/// The process's counters now.
pub(crate) fn snapshot() -> Snapshot {
    let (opens, opens_overflow) = PEER_BREAKER_OPEN_COUNTS.snapshot();
    Snapshot {
        opens,
        opens_overflow,
        layout: PUT_LAYOUT_COUNTS.snapshot(),
        slots_replaced: super::copier::slots_replaced_count(),
    }
}

impl Snapshot {
    /// The `STATUS=` part, `; counters=<one-line JSON>`, at most `budget` bytes: every node series that fits, the rest
    /// folded into [`OVERFLOW`]; an empty string when not even the part with every node folded fits.
    pub(crate) fn status_part(&self, budget: usize) -> String {
        for shown in (0..=self.opens.len()).rev() {
            let s = self.render(shown);
            if s.len() <= budget {
                return s;
            }
        }
        String::new()
    }

    /// The part with the first `shown` node series, the others added to the overflow series.
    fn render(&self, shown: usize) -> String {
        let (head, tail) = self.opens.split_at(shown.min(self.opens.len()));
        let folded = tail
            .iter()
            .fold(self.opens_overflow, |a, (_, c)| a.saturating_add(*c));
        let mut s = String::with_capacity(256);
        let _ = write!(s, "; counters={{\"{PEER_BREAKER_OPENS}\":{{");
        let mut first = true;
        for (n, c) in head {
            let _ = write!(s, "{}\"{n}\":{c}", if first { "" } else { "," });
            first = false;
        }
        if folded > 0 {
            let _ = write!(s, "{}\"{OVERFLOW}\":{folded}", if first { "" } else { "," });
        }
        let _ = write!(s, "}},\"{PUT_LAYOUT}\":{{");
        for (i, (case, c)) in LAYOUT_CASES.iter().zip(self.layout).enumerate() {
            let _ = write!(s, "{}\"{case}\":{c}", if i == 0 { "" } else { "," });
        }
        let _ = write!(s, "}},\"{PUT_SLOTS_REPLACED}\":{}}}", self.slots_replaced);
        s
    }
}

#[cfg(test)]
mod tests;
