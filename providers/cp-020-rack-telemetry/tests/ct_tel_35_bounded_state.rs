//! CT-TEL-35 unit half, bounded baseline state (SEAM-18 INV-TEL-26; review findings H1 and H2 on WP-D3-21 slice 1).
//!
//! - H1: a `checkpoint_seq` above `MAX_INTERVAL` (`u64::MAX - 2^32`) is refused before any state changes, and
//!   `close_due` always returns, even when the interval index reaches the top of `u64`. The tests that could hang
//!   run in a thread with a 5 s deadline, so a regression fails instead of hanging.
//! - H2: each cap (collectors per scope and in total, counter series, pending bytes) takes its limit and refuses
//!   limit + 1 with the state unchanged; collectors and series idle for 60 intervals are pruned, stop being listed
//!   missing, and free room for a new producer.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

mod common;

use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::*;
use nv_stx_cp_020_rack_telemetry::baseline::{
    Baseline, BaselineConfig, MAX_COLLECTORS, MAX_COLLECTORS_PER_SCOPE, MAX_COUNTER_SERIES,
    MAX_INTERVAL, MAX_PENDING, MAX_PENDING_BYTES, Refused, Scope,
};

/// Runs `f` on its own thread and fails the test if it has not returned within 5 s.
fn within_5s<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("did not return within 5 s (a close loop that never ends?)")
}

/// Everything a refused checkpoint must leave as it was.
#[derive(Debug, PartialEq, Eq)]
struct State {
    accepted: u64,
    pending: usize,
    pending_bytes: usize,
    collectors: usize,
    series: usize,
    next: u64,
    ring_a: Option<(u64, u64)>,
}

fn state(b: &Baseline) -> State {
    State {
        accepted: b.counters().accepted,
        pending: b.pending(),
        pending_bytes: b.pending_bytes(),
        collectors: b.collectors(),
        series: b.counter_series(),
        next: b.next_interval(),
        ring_a: b.retained(&scope_a()),
    }
}

/// A distinct collector per `i`; its first byte (and so its producer's, see `common::producer`) varies with `i`.
fn coll(i: u32) -> [u8; 16] {
    let mut c = [0xee; 16];
    c[0] = (i as u8).wrapping_add(0x10);
    c[1..5].copy_from_slice(&i.to_be_bytes());
    c
}

fn with(cfg: impl FnOnce(&mut BaselineConfig)) -> Baseline {
    let mut c = BaselineConfig::default();
    cfg(&mut c);
    Baseline::new(&KEY, EPOCH, c)
}

#[test]
fn the_limits_are_the_named_constants() {
    let c = BaselineConfig::default();
    assert_eq!(MAX_INTERVAL, u64::MAX - (1u64 << 32));
    assert_eq!((c.max_pending, MAX_PENDING), (4096, 4096));
    assert_eq!(c.max_pending_bytes, MAX_PENDING_BYTES);
    assert_eq!(MAX_PENDING_BYTES, 64 * 1024 * 1024);
    assert_eq!((c.max_counter_series, MAX_COUNTER_SERIES), (65_536, 65_536));
    assert_eq!(
        (c.max_collectors_per_scope, MAX_COLLECTORS_PER_SCOPE),
        (1024, 1024)
    );
    assert_eq!((c.max_collectors, MAX_COLLECTORS), (65_536, 65_536));
}

#[test]
fn h1_an_interval_above_max_interval_is_refused_with_no_state_change() {
    within_5s(|| {
        let t0 = Instant::now();
        for k in [u64::MAX, MAX_INTERVAL + 1] {
            let mut b = baseline();
            let before = state(&b);
            assert_eq!(
                b.ingest(&checkpoint(C1, k, &[scope_a()]), t0),
                Err(Refused::IntervalTooHigh),
                "{k}"
            );
            assert_eq!(state(&b), before);
            assert_eq!(b.counters().refused_limits, 1);
            // nothing anchored, so nothing closes, however late
            assert_eq!(b.close_due(t0 + SECOND * 3600), 0);
        }
    });
}

#[test]
fn h1_an_anchor_at_max_interval_then_dispatches_far_past_due_return() {
    let closed = within_5s(|| {
        let t0 = Instant::now();
        let mut b = baseline();
        b.ingest(&checkpoint(C1, MAX_INTERVAL, &[scope_a()]), t0)
            .unwrap();
        let mut closed = vec![b.close_due(t0 + SECOND * 3600)];
        // 5e9 s later the interval index would pass u64::MAX: the close loop still ends, a ring window at a time
        let far = t0 + Duration::from_secs(5_000_000_000);
        closed.push(b.close_due(far));
        closed.push(b.close_due(far));
        assert!(b.next_interval() > MAX_INTERVAL);
        closed
    });
    assert!(closed.iter().all(|n| *n <= 60), "{closed:?}");
    assert_eq!(closed[2], 0);
}

#[test]
fn h2_collectors_per_scope_take_the_limit_and_refuse_one_more() {
    let t0 = Instant::now();
    let mut b = baseline();
    let n = u32::try_from(MAX_COLLECTORS_PER_SCOPE).unwrap();
    for i in 0..n {
        b.ingest(&checkpoint(coll(i), 1, &[scope_a()]), t0).unwrap();
    }
    assert_eq!(b.collectors(), MAX_COLLECTORS_PER_SCOPE);
    let before = state(&b);
    assert_eq!(
        b.ingest(&checkpoint(coll(n), 1, &[scope_a()]), t0),
        Err(Refused::Collectors)
    );
    assert_eq!(state(&b), before);
    // PRESERVE: a collector already expected still sends; another scope still has room
    b.ingest(&checkpoint(coll(0), 1, &[scope_a()]), t0).unwrap();
    b.ingest(&checkpoint(coll(n), 1, &[scope_b()]), t0).unwrap();
}

#[test]
fn h2_collectors_in_total_take_the_limit_and_refuse_one_more() {
    let t0 = Instant::now();
    let mut b = with(|c| c.max_collectors = 4);
    for i in 0..2 {
        b.ingest(&checkpoint(coll(i), 1, &[scope_a()]), t0).unwrap();
        b.ingest(&checkpoint(coll(i), 1, &[scope_b()]), t0).unwrap();
    }
    assert_eq!(b.collectors(), 4);
    let before = state(&b);
    assert_eq!(
        b.ingest(&checkpoint(coll(2), 1, &[scope_a()]), t0),
        Err(Refused::Collectors)
    );
    assert_eq!(state(&b), before);
}

#[test]
fn h2_counter_series_take_the_limit_and_refuse_one_more() {
    let t0 = Instant::now();
    let mut b = with(|c| c.max_counter_series = 4);
    // one series per collector (distinct producers)
    for i in 0..4 {
        b.ingest(&checkpoint(coll(i), 1, &[scope_a()]), t0).unwrap();
    }
    let before = state(&b);
    assert_eq!(
        b.ingest(&checkpoint(coll(4), 1, &[scope_a()]), t0),
        Err(Refused::CounterSeries)
    );
    assert_eq!(state(&b), before);
    // closing holds exactly the limit; a held series still flows, and a fifth is still refused
    assert_eq!(b.close_due(t0 + MS * 400), 1);
    assert_eq!(b.counter_series(), 4);
    b.ingest(&checkpoint(coll(0), 2, &[scope_a()]), t0 + SECOND)
        .unwrap();
    assert_eq!(
        b.ingest(&checkpoint(coll(4), 2, &[scope_a()]), t0 + SECOND),
        Err(Refused::CounterSeries)
    );
}

#[test]
fn h2_pending_bytes_take_the_limit_and_refuse_one_more() {
    let t0 = Instant::now();
    let frame_len = checkpoint(C1, 1, &[scope_a()]).len();
    let mut b = with(|c| c.max_pending_bytes = 3 * frame_len);
    for _ in 0..3 {
        b.ingest(&checkpoint(C1, 1, &[scope_a()]), t0).unwrap();
    }
    assert_eq!(b.pending_bytes(), 3 * frame_len);
    let before = state(&b);
    assert_eq!(
        b.ingest(&checkpoint(C1, 1, &[scope_a()]), t0),
        Err(Refused::PendingBytes)
    );
    assert_eq!(state(&b), before);
    // closing the interval empties the queue's budget, and a checkpoint is taken again
    assert_eq!(b.close_due(t0 + MS * 400), 1);
    assert_eq!(b.pending_bytes(), 0);
    b.ingest(&checkpoint(C1, 2, &[scope_a()]), t0 + SECOND)
        .unwrap();
}

#[test]
fn h2_after_60_idle_intervals_a_collector_and_its_series_are_pruned_and_a_new_producer_fits() {
    let t0 = Instant::now();
    let mut b = with(|c| {
        c.max_collectors = 2;
        c.max_counter_series = 2;
    });
    let a: [Scope; 1] = [scope_a()];
    let (c1, c2, c3) = (coll(1), coll(2), coll(3));
    // C2 sends interval 1 only; C1 keeps sending
    for k in 1..=61u64 {
        let end = t0 + SECOND * u32::try_from(k - 1).unwrap();
        b.close_due(end);
        b.ingest(&checkpoint(c1, k, &a), end + MS * 10).unwrap();
        if k == 1 {
            b.ingest(&checkpoint(c2, k, &a), end + MS * 20).unwrap();
            // both caps are full: a third producer is refused while C2 is held
            assert_eq!(
                b.ingest(&checkpoint(c3, k, &a), end + MS * 30),
                Err(Refused::Collectors)
            );
        }
    }
    b.close_due(t0 + SECOND * 60 + MS * 500);
    let (_, views, _) = resumed(b.resume(&scope_a(), None));
    let view = |k: u64| views.iter().find(|v| v.seq == k).unwrap();
    // C2 is missing while it is still expected (59 idle intervals) ...
    assert_eq!(view(60).missing, vec![c2]);
    // ... and after 60 idle intervals it is no longer expected, so no longer missing
    assert!(view(61).missing.is_empty());
    assert_eq!(view(61).expected, 1);
    // the pruning freed C2's collector slot and counter series
    assert_eq!((b.collectors(), b.counter_series()), (1, 1));
    // a new producer is accepted
    let end = t0 + SECOND * 61;
    b.close_due(end);
    b.ingest(&checkpoint(c3, 62, &a), end + MS * 10).unwrap();
    assert_eq!(b.collectors(), 2);
}
