//! S4.32 S4: the §3.7 step 1 slot deadline, slowness test and breaker on injected time (design §5 row S4's breaker
//! tests: one slow peer under saturation is excluded; all peers slow together open nothing; a hung single peer on 2
//! servers opens its breaker (S5 then refuses the write, R1); the half-open probe success re-seeds and closes after 3).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_types::id::NodeId;

use super::breaker::{Breaker, PeerHealth, Transition, Tuning};

const MIB: u64 = 1024 * 1024;

fn n(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn health(peers: &[u8]) -> PeerHealth {
    let mut h = PeerHealth::new(Tuning::default());
    for p in peers {
        h.add_peer(n(*p));
    }
    h
}

/// One completed 8 MiB slot to `peer` at `mib_s`, within its deadline.
fn complete(h: &mut PeerHealth, peer: u8, mib_s: u64, now: u64) -> Option<Transition> {
    let bytes = 8 * MIB;
    let elapsed = bytes * 1000 / (mib_s * MIB);
    let deadline = h.slot_deadline_ms(bytes, 30_000);
    h.on_complete(&n(peer), bytes, elapsed, deadline.max(elapsed), now)
}

/// The deadline follows the peer set's median, never the slow peer's own rate; floored at 10 MiB/s and capped at the
/// PUT deadline.
#[test]
fn s432_s4_slot_deadline_is_from_the_median_floor_and_cap() {
    let h = health(&[1, 2, 3]);
    // seeded at 100 MiB/s: 2 s + 100 MiB / 50 MiB/s = 4 s
    assert_eq!(h.slot_deadline_ms(100 * MIB, 60_000), 4_000);
    assert_eq!(h.slot_deadline_ms(100 * MIB, 3_000), 3_000, "capped");
    let mut h = health(&[1, 2, 3]);
    for t in 0..40 {
        complete(&mut h, 1, 4, t * 100);
        complete(&mut h, 2, 4, t * 100);
        complete(&mut h, 3, 4, t * 100);
    }
    // the median ~4 MiB/s, half of it 2 < the 10 MiB/s floor: 2 s + 100 MiB / 10 MiB/s = 12 s
    assert_eq!(h.slot_deadline_ms(100 * MIB, 60_000), 12_000);
}

/// One slow peer (2 MiB/s) among saturated ones (40 MiB/s) is excluded: its breaker opens after 3 counted slow
/// completions; the others' stay closed.
#[test]
fn s432_s4_one_slow_peer_under_saturation_is_excluded() {
    let mut h = health(&[1, 2, 3]);
    let mut opened = None;
    for i in 0..30u64 {
        let now = i * 200;
        complete(&mut h, 2, 40, now);
        complete(&mut h, 3, 40, now);
        if complete(&mut h, 1, 2, now) == Some(Transition::Opened) {
            opened = Some(i);
            break;
        }
    }
    assert!(opened.is_some(), "the slow peer's breaker opened");
    assert!(matches!(h.breaker(&n(1)), Some(Breaker::Open { .. })));
    assert_eq!(h.breaker(&n(2)), Some(Breaker::Closed));
    assert_eq!(h.breaker(&n(3)), Some(Breaker::Closed));
    assert!(!h.eligible(&n(1), 0));
    assert!(h.eligible(&n(2), 0));
    assert_eq!(h.open_count(), 1);
}

/// All peers slow together (coordinator-side saturation): the median falls with them, nobody is slow, no breaker opens.
#[test]
fn s432_s4_all_peers_slow_together_open_no_breaker() {
    let mut h = health(&[1, 2, 3]);
    for i in 0..200u64 {
        let rate = if i < 20 { 100 } else { 6 };
        for p in [1, 2, 3] {
            assert_eq!(complete(&mut h, p, rate, i * 100), None);
        }
    }
    assert_eq!(h.open_count(), 0);
    for p in [1, 2, 3] {
        assert!(!h.is_slow(&n(p)));
    }
}

/// 2 servers (one peer), saturation: the peer and the coordinator's per-PUT ingest fall together; normalised, the
/// peer is not slow and its breaker stays closed.
#[test]
fn s432_s4_two_server_saturation_opens_nothing() {
    let mut h = health(&[1]);
    for i in 0..200u64 {
        let (rate, ingest) = if i < 50 { (100, 100) } else { (8, 8) };
        h.set_ingest_per_put(Some((ingest * MIB) as f64));
        assert_eq!(complete(&mut h, 1, rate, i * 500), None);
    }
    assert_eq!(h.breaker(&n(1)), Some(Breaker::Closed));
}

/// A hung single peer on 2 servers: its in-flight slots feed 0 B ÷ age each tick, so its short EWMA falls below 0.25
/// of its own baseline (the coordinator's ingest unchanged) and the breaker opens within the slot deadline plus one
/// tick; the peer then leaves the eligible set (with no second server left, S5 refuses the write: 503, R1).
#[test]
fn s432_s4_a_hung_single_peer_on_two_servers_opens_within_deadline_plus_tick() {
    let mut h = health(&[1]);
    h.set_ingest_per_put(Some((50 * MIB) as f64));
    for i in 0..60u64 {
        complete(&mut h, 1, 50, i * 500);
    }
    let start = 60 * 500;
    let deadline = h.slot_deadline_ms(8 * MIB, 30_000);
    let tick = h.tuning().tick_ms;
    // four PUTs in flight on the hung peer, each slot ticking
    let mut opened_at = None;
    let mut now = start;
    while now <= start + deadline + tick {
        now += tick;
        for _ in 0..4 {
            if h.on_tick(&n(1), 0, now - start, now) == Some(Transition::Opened) {
                opened_at.get_or_insert(now);
            }
        }
    }
    let at = opened_at.expect("the hung peer's breaker opened");
    assert!(
        at - start <= deadline + tick,
        "opened {} ms in; bound {} ms",
        at - start,
        deadline + tick
    );
    assert!(!h.eligible(&n(1), at));
}

/// The breaker's hysteresis: 3 failures in 10 s open it (2, or 3 spread over more than 10 s, do not); it stays open
/// 5 s; a failed probe reopens it for 10 s, then 20 s, capped at 60 s.
#[test]
fn s432_s4_breaker_opens_after_three_in_the_window_and_doubles() {
    let mut h = health(&[1, 2]);
    let p = n(1);
    assert_eq!(h.on_failure(&p, 0), None);
    assert_eq!(h.on_failure(&p, 6_000), None);
    assert_eq!(
        h.on_failure(&p, 12_000),
        None,
        "the first failure left the window"
    );
    assert_eq!(h.on_failure(&p, 13_000), Some(Transition::Opened));
    assert_eq!(h.admit(&p, 17_999), (false, None), "open for 5 s");
    let mut until = 18_000;
    for period in [10_000u64, 20_000, 40_000, 60_000, 60_000] {
        assert_eq!(h.admit(&p, until), (true, Some(Transition::HalfOpened)));
        assert_eq!(h.admit(&p, until), (false, None), "one probe at a time");
        assert_eq!(h.on_failure(&p, until), Some(Transition::Opened));
        assert_eq!(
            h.breaker(&p),
            Some(Breaker::Open {
                until_ms: until + period,
                period_ms: period
            })
        );
        until += period;
    }
}

/// #3672 review H1 (REGRESSION): a half-open probe whose attempt sent nothing (NeedsS2b, Input, Mint) is handed back,
/// so the next admit takes a probe again and the peer stays eligible. The breaker then closes on successes or reopens
/// on a failure as before, and never stays half-open with its probe out. `release_probe` touches no other state.
#[test]
fn s432_s4_a_half_open_probe_that_sent_nothing_is_released() {
    let mut h = health(&[1, 2]);
    let p = n(1);
    for t in [0u64, 1_000, 2_000] {
        h.on_failure(&p, t);
    }
    assert!(matches!(h.breaker(&p), Some(Breaker::Open { .. })));
    // closed and open breakers: release_probe leaves them alone
    h.release_probe(&n(2));
    assert_eq!(h.breaker(&n(2)), Some(Breaker::Closed));
    let open = h.breaker(&p);
    h.release_probe(&p);
    assert_eq!(h.breaker(&p), open);
    // one release per attempt that sent nothing (NeedsS2b, Input, Mint: three in a row)
    assert_eq!(h.admit(&p, 7_000), (true, Some(Transition::HalfOpened)));
    for _ in 0..3 {
        assert!(!h.eligible(&p, 7_000), "the probe is out");
        h.release_probe(&p);
        assert!(
            h.eligible(&p, 7_000),
            "the probe is back: the peer is eligible"
        );
        assert_eq!(
            h.admit(&p, 7_000),
            (true, None),
            "the next admit takes it again"
        );
    }
    // and the breaker still leaves half-open normally: a failed probe reopens it
    assert_eq!(h.on_failure(&p, 7_000), Some(Transition::Opened));
    assert!(matches!(h.breaker(&p), Some(Breaker::Open { .. })));
}

/// Half-open: the EWMA is re-seeded from the other peers' median when the breaker goes half-open, a probe that
/// completes within its deadline is a success (MINOR-LOG) even though its own throughput sample is low, and the
/// breaker closes only after 3 consecutive successes.
#[test]
fn s432_s4_half_open_probe_success_reseeds_and_closes_after_three() {
    let mut h = health(&[1, 2, 3]);
    for i in 0..20u64 {
        complete(&mut h, 2, 60, i * 100);
        complete(&mut h, 3, 60, i * 100);
    }
    let p = n(1);
    for t in [3_000, 3_001, 3_002] {
        h.on_failure(&p, t);
    }
    // the open period decays it: in-flight ticks feed 0
    for t in 0..12 {
        h.on_tick(&p, 0, 1_000, 3_100 + t);
    }
    let decayed = h.ewma(&p).unwrap();
    let median_others = h.ewma(&n(2)).unwrap();
    assert!(decayed < 0.25 * median_others);
    assert_eq!(h.admit(&p, 8_002), (true, Some(Transition::HalfOpened)));
    assert_eq!(h.ewma(&p), Some(median_others), "re-seeded at half-open");
    let bytes = 8 * MIB;
    let deadline = h.slot_deadline_ms(bytes, 30_000);
    // three probes, each a slow-ish sample but within its deadline
    for (i, at) in [8_100u64, 8_200, 8_300].into_iter().enumerate() {
        if i > 0 {
            assert_eq!(h.admit(&p, at), (true, None));
        }
        let t = h.on_complete(&p, bytes, deadline - 1, deadline, at);
        if i < 2 {
            assert_eq!(t, None);
            assert!(matches!(h.breaker(&p), Some(Breaker::HalfOpen { .. })));
        } else {
            assert_eq!(t, Some(Transition::Closed));
        }
    }
    assert_eq!(h.breaker(&p), Some(Breaker::Closed));
    // DENY: a probe past its deadline is a failure and reopens it
    let q = n(2);
    for t in [9_000, 9_001, 9_002] {
        h.on_failure(&q, t);
    }
    assert_eq!(h.admit(&q, 14_002), (true, Some(Transition::HalfOpened)));
    assert_eq!(
        h.on_complete(&q, bytes, deadline + 1, deadline, 14_100),
        Some(Transition::Opened)
    );
}

/// S4.32 S5m: `nvstx_io_peer_breaker_opens_total{node}` counts each transition into open once, under the PEER's
/// NodeId: closed → open, then (after half-open) a failed probe's half-open → open. DENY: a success, a failure below the
/// threshold, a failure while open and a half-open → closed count nothing; another peer's count is untouched.
#[test]
fn s432_s5m_breaker_opens_count_each_transition_into_open_per_peer() {
    use crate::exec::protection_metrics::NodeCounts;
    static OPENS: NodeCounts = NodeCounts::new();
    let mut h = PeerHealth::new(Tuning::default()).counting_in(&OPENS);
    for p in [1, 2] {
        h.add_peer(n(p));
    }
    let (p, q) = (n(1), n(2));
    // a success and two failures (below the threshold of 3) count nothing
    assert_eq!(complete(&mut h, 1, 100, 0), None);
    assert_eq!(h.on_failure(&p, 1_000), None);
    assert_eq!(h.on_failure(&p, 1_001), None);
    assert_eq!(OPENS.get(&p), 0);
    // closed → open: one
    assert_eq!(h.on_failure(&p, 1_002), Some(Transition::Opened));
    assert_eq!(OPENS.get(&p), 1);
    // a failure while open is no transition and counts nothing
    assert_eq!(h.on_failure(&p, 1_003), None);
    assert_eq!(OPENS.get(&p), 1);
    // open → half-open counts nothing; the failed probe (half-open → open) counts one more
    assert_eq!(h.admit(&p, 6_002), (true, Some(Transition::HalfOpened)));
    assert_eq!(OPENS.get(&p), 1);
    assert_eq!(h.on_failure(&p, 6_003), Some(Transition::Opened));
    assert_eq!(OPENS.get(&p), 2);
    // a half-open breaker that closes (3 probe successes in time) counts nothing
    assert_eq!(h.admit(&p, 16_004), (true, Some(Transition::HalfOpened)));
    let bytes = 8 * MIB;
    let deadline = h.slot_deadline_ms(bytes, 30_000);
    for (i, at) in [16_100u64, 16_200, 16_300].into_iter().enumerate() {
        if i > 0 {
            assert_eq!(h.admit(&p, at), (true, None));
        }
        h.on_complete(&p, bytes, deadline - 1, deadline, at);
    }
    assert_eq!(h.breaker(&p), Some(Breaker::Closed));
    assert_eq!(OPENS.get(&p), 2);
    // the other peer was never opened, and nothing went to the overflow series
    assert_eq!(OPENS.get(&q), 0);
    assert_eq!(OPENS.overflow(), 0);
}

/// S4.32 S5m: a breaker built by `PeerHealth::new` counts in the process's counter, the one the STATUS line reads.
#[test]
fn s432_s5m_breaker_opens_reach_the_process_counter() {
    use crate::exec::protection_metrics::PEER_BREAKER_OPEN_COUNTS;
    // a node no other test uses, so its count is this test's alone
    let p = NodeId::from_bytes([0x5A, 0x4D, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]).unwrap();
    let mut h = PeerHealth::new(Tuning::default());
    h.add_peer(p);
    let (before, before_over) = (
        PEER_BREAKER_OPEN_COUNTS.get(&p),
        PEER_BREAKER_OPEN_COUNTS.overflow(),
    );
    for t in [0, 1, 2] {
        h.on_failure(&p, t);
    }
    let own = PEER_BREAKER_OPEN_COUNTS.get(&p) - before;
    // under the node's own series, or (only if other tests filled the 32 node series) under the overflow one
    assert!(
        own == 1 || (own == 0 && PEER_BREAKER_OPEN_COUNTS.overflow() > before_over),
        "own {own}"
    );
}
