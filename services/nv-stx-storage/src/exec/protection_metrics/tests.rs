//! S4.32 S5m: the three counters' registry rows, the bounded node series and the STATUS read path.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_runtime::notify::MAX_STATUS_BYTES;
use nv_stx_telemetry::metric::{LabelDomain, MetricType, ScopeClass, metrics};
use nv_stx_topology::layout::Case;
use nv_stx_types::id::NodeId;

use super::{
    LAYOUT_CASES, NODE_BOUND, NodeCounts, OVERFLOW, PEER_BREAKER_OPEN_COUNTS, PEER_BREAKER_OPENS,
    PUT_LAYOUT, PUT_SLOTS_REPLACED, Snapshot, case_index, snapshot,
};

fn node(i: u8) -> NodeId {
    NodeId::from_bytes([0x5B, 0x4D, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// The registry is the oracle of the label values: the `case` key's enum is exactly [`LAYOUT_CASES`], in order; `node`
/// is the registry-wide NodeId key with bound [`NODE_BOUND`]; all three rows are system-scope counters.
#[test]
fn s432_s5m_rows_match_the_registry() {
    let layout = &metrics::IO_PUT_LAYOUT_TOTAL;
    assert_eq!(
        layout.label("case").map(|l| l.domain),
        Some(LabelDomain::Enum(&LAYOUT_CASES))
    );
    let opens = &metrics::IO_PEER_BREAKER_OPENS_TOTAL;
    let key = opens.label("node").unwrap();
    assert!(key.registry_wide);
    assert_eq!(
        key.domain,
        LabelDomain::Interned {
            what: "NodeId",
            bound: u32::try_from(NODE_BOUND).unwrap()
        }
    );
    assert!(metrics::IO_PUT_SLOTS_REPLACED_TOTAL.labels.is_empty());
    for m in [opens, layout, &metrics::IO_PUT_SLOTS_REPLACED_TOTAL] {
        assert_eq!(m.ty, MetricType::Counter, "{}", m.name);
        assert_eq!(m.scopes, &[ScopeClass::System], "{}", m.name);
        assert!(metrics::ALL.iter().any(|r| r.name == m.name), "{}", m.name);
    }
}

/// Every case this build knows maps to its own `as_str` text in [`LAYOUT_CASES`], E6 and E3 included; R is last.
#[test]
fn s432_s5m_every_case_maps_to_its_label() {
    for c in [
        Case::E6,
        Case::E3,
        Case::C3,
        Case::D2,
        Case::U,
        Case::LocalDev,
    ] {
        let i = case_index(c).unwrap();
        assert_eq!(LAYOUT_CASES[i], c.as_str());
    }
    assert_eq!(LAYOUT_CASES[super::CASE_R], "R");
}

/// At most [`NODE_BOUND`] node series; a further node counts under the overflow series, never dropped.
#[test]
fn s432_s5m_node_series_are_bounded() {
    static C: NodeCounts = NodeCounts::new();
    for i in 0..u8::try_from(NODE_BOUND).unwrap() {
        C.bump(node(i));
    }
    C.bump(node(0));
    assert_eq!(C.get(&node(0)), 2);
    assert_eq!(C.overflow(), 0);
    let extra = node(200);
    C.bump(extra);
    C.bump(extra);
    assert_eq!(C.get(&extra), 0, "no 33rd series");
    assert_eq!(C.overflow(), 2, "counted under {OVERFLOW}");
}

/// The STATUS part read the way a kit reads it: the JSON after `; counters=`, keyed by the registered names.
fn parse(part: &str) -> serde_json::Value {
    let json = part.strip_prefix("; counters=").expect("the part's prefix");
    serde_json::from_str(json).expect("one-line JSON")
}

/// The read path: a breaker open and a layout count reach the STATUS part through the process's counters, with the
/// slots count beside them; zeros are written, never left out.
#[test]
fn s432_s5m_status_part_reads_the_three_values() {
    let p = node(77);
    PEER_BREAKER_OPEN_COUNTS.bump(p);
    let s = snapshot();
    let v = parse(&s.status_part(MAX_STATUS_BYTES));
    let opens = v[PEER_BREAKER_OPENS].as_object().unwrap();
    // each node series written is the snapshot's; any the budget folded are in the overflow series, the total kept
    for (key, c) in opens {
        if key != OVERFLOW {
            let want = s
                .opens
                .iter()
                .find(|(n, _)| n.to_string() == *key)
                .map(|(_, c)| *c);
            assert_eq!(c.as_u64(), want, "{key}");
        }
    }
    let total: u64 = opens.values().map(|c| c.as_u64().unwrap()).sum();
    assert_eq!(
        total,
        s.opens.iter().map(|(_, c)| c).sum::<u64>() + s.opens_overflow
    );
    // this test's own node is there (or, only if other tests filled the 32 series, the overflow series is)
    assert!(opens.contains_key(&p.to_string()) || opens.contains_key(OVERFLOW));
    let layout = v[PUT_LAYOUT].as_object().unwrap();
    assert_eq!(
        layout.len(),
        LAYOUT_CASES.len(),
        "every case, zeros included"
    );
    for (case, c) in LAYOUT_CASES.iter().zip(s.layout) {
        assert_eq!(layout[*case].as_u64(), Some(c), "{case}");
    }
    assert_eq!(v[PUT_SLOTS_REPLACED].as_u64(), Some(s.slots_replaced));
}

/// An all-zero snapshot is written as zeros (the kit's pass reading), not left out.
#[test]
fn s432_s5m_zero_counts_are_written() {
    let v = parse(&Snapshot::default().status_part(MAX_STATUS_BYTES));
    assert!(v[PEER_BREAKER_OPENS].as_object().unwrap().is_empty());
    for case in LAYOUT_CASES {
        assert_eq!(v[PUT_LAYOUT][case].as_u64(), Some(0), "{case}");
    }
    assert_eq!(v[PUT_SLOTS_REPLACED].as_u64(), Some(0));
}

/// A short budget folds node series into the overflow series (the total kept); one that cannot hold the part with
/// every node folded leaves it out (absent, never 0).
#[test]
fn s432_s5m_status_part_folds_then_leaves_out() {
    let s = Snapshot {
        opens: (0..u8::try_from(NODE_BOUND).unwrap())
            .map(|i| (node(i), 1))
            .collect(),
        opens_overflow: 3,
        layout: [1, 2, 3, 4, 5, 6, 7],
        slots_replaced: 8,
    };
    let full = s.status_part(usize::MAX);
    let all_folded = s.render(0);
    for budget in [
        full.len(),
        full.len() - 1,
        (full.len() + all_folded.len()) / 2,
        all_folded.len(),
    ] {
        let part = s.status_part(budget);
        assert!(part.len() <= budget);
        let v = parse(&part);
        let total: u64 = v[PEER_BREAKER_OPENS]
            .as_object()
            .unwrap()
            .values()
            .map(|c| c.as_u64().unwrap())
            .sum();
        assert_eq!(total, 32 + 3, "budget {budget}: no open is lost by folding");
        assert_eq!(v[PUT_LAYOUT]["R"].as_u64(), Some(7));
    }
    let v = parse(&all_folded);
    assert_eq!(v[PEER_BREAKER_OPENS].as_object().unwrap().len(), 1);
    assert_eq!(v[PEER_BREAKER_OPENS][OVERFLOW].as_u64(), Some(35));
    assert_eq!(s.status_part(all_folded.len() - 1), "", "left out, never 0");
}
