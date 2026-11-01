//! WP-M0-14 P-42, off-card half (design note: "With a qualified clock stamp injected in a unit test the age is
//! computed"), and the SEAM-18 §3.24 freshness thresholds. Every `None` or non-`Fresh` verdict has a paired case that
//! gives the positive answer, so no assertion passes vacuously.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, ProducerBlock, UNCERT_UNQUALIFIED, WALL_UNKNOWN,
};
use nv_stx_telemetry::live::freshness::{
    BASELINE, FAST, Freshness, WallStamp, freshness, sample_age_ns,
};

const T0: i64 = 1_793_000_000_000_000_000; // a wall time in late 2026, ns

fn qualified(wall_ns: i64, uncert_us: u32) -> WallStamp {
    WallStamp {
        wall_ns,
        clock_state: ClockState::Qualified,
        uncert_us,
    }
}

#[test]
fn p42_qualified_stamps_give_the_age_and_unqualified_give_none() {
    let sample = qualified(T0, 2_000);
    let receipt = qualified(T0 + 40_000_000, 2_000);
    // the injected qualified pair: the age is computed (the P-42 off-card half)
    assert_eq!(sample_age_ns(sample, receipt), Some(40_000_000));
    // the same instants with either side unqualified: no age (what the card run must show)
    for (s, r) in [
        (
            WallStamp {
                clock_state: ClockState::Unqualified,
                ..sample
            },
            receipt,
        ),
        (
            sample,
            WallStamp {
                clock_state: ClockState::Unqualified,
                ..receipt
            },
        ),
    ] {
        assert_eq!(sample_age_ns(s, r), None);
    }
}

#[test]
fn p42_every_non_qualified_stamp_gives_no_age() {
    let receipt = qualified(T0 + 1_000_000, 1_000);
    for s in [
        qualified(WALL_UNKNOWN, 1_000),
        qualified(T0, UNCERT_UNQUALIFIED),
        WallStamp {
            clock_state: ClockState::Degraded,
            ..qualified(T0, 1_000)
        },
        WallStamp {
            clock_state: ClockState::Qualifying,
            ..qualified(T0, 1_000)
        },
        WallStamp {
            clock_state: ClockState::Blocked,
            ..qualified(T0, 1_000)
        },
    ] {
        assert_eq!(sample_age_ns(s, receipt), None, "{s:?}");
        assert_eq!(sample_age_ns(receipt, s), None, "{s:?} as receipt");
    }
    // paired positive: the same receipt with a qualified sample gives 1 ms
    assert_eq!(
        sample_age_ns(qualified(T0, 1_000), receipt),
        Some(1_000_000)
    );
}

#[test]
fn p42_receipt_before_sample_within_uncertainty_is_zero_beyond_it_none() {
    // 2 ms + 1 ms of stated uncertainty = 3 ms of tolerance
    let sample = qualified(T0, 2_000);
    assert_eq!(
        sample_age_ns(sample, qualified(T0 - 3_000_000, 1_000)),
        Some(0)
    );
    assert_eq!(
        sample_age_ns(sample, qualified(T0 - 3_000_001, 1_000)),
        None
    );
    assert_eq!(sample_age_ns(sample, qualified(T0, 1_000)), Some(0));
}

#[test]
fn p42_extreme_wall_times_never_overflow() {
    let lo = qualified(i64::MIN + 1, u32::MAX - 1);
    let hi = qualified(i64::MAX, u32::MAX - 1);
    let span = u64::try_from(i128::from(i64::MAX) - i128::from(i64::MIN + 1)).unwrap();
    assert_eq!(sample_age_ns(lo, hi), Some(span));
    assert_eq!(sample_age_ns(hi, lo), None);
}

#[test]
fn p42_stamp_of_block_carries_the_block_clock() {
    let b = ProducerBlock {
        producer_id: [1; 16],
        boot_seq: 1,
        boot_nonce: 2,
        sample_seq: 3,
        interval_start_wall_ns: T0 - 33_333_333,
        interval_end_wall_ns: T0,
        interval_len_us: 33_333,
        clock_uncert_us: UNCERT_UNQUALIFIED,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags: 0,
        missed_ticks: 0,
        entries: Vec::new(),
    };
    let s = WallStamp::of_block(&b);
    assert_eq!(
        (s.wall_ns, s.clock_state, s.uncert_us),
        (T0, ClockState::Unqualified, UNCERT_UNQUALIFIED)
    );
    assert!(!s.is_qualified());
    // the same block from a qualified clock is qualified
    let q = WallStamp::of_block(&ProducerBlock {
        clock_state: ClockState::Qualified,
        clock_uncert_us: 500,
        ..b
    });
    assert!(q.is_qualified());
}

#[test]
fn freshness_fast_channel_boundaries() {
    let p = FAST.period_ns;
    assert_eq!(freshness(&FAST, None, None), Freshness::Missing);
    assert_eq!(freshness(&FAST, Some(0), None), Freshness::Fresh);
    // late after 3 expected intervals without a new sample, not after 2
    assert_eq!(freshness(&FAST, Some(3 * p - 1), None), Freshness::Fresh);
    assert_eq!(freshness(&FAST, Some(3 * p), None), Freshness::Late);
    // stale above 500 ms of age; at exactly 500 ms it is late, not stale
    assert_eq!(freshness(&FAST, Some(500_000_000), None), Freshness::Late);
    assert_eq!(freshness(&FAST, Some(500_000_001), None), Freshness::Stale);
    // with a qualified age the age at receipt counts: 10 ms since receipt, 495 ms old at receipt -> stale
    assert_eq!(
        freshness(&FAST, Some(10_000_000), Some(495_000_000)),
        Freshness::Stale
    );
    // paired positive: the same 10 ms since receipt with a 20 ms age is fresh
    assert_eq!(
        freshness(&FAST, Some(10_000_000), Some(20_000_000)),
        Freshness::Fresh
    );
}

#[test]
fn freshness_baseline_boundaries_and_staleness_without_any_clock() {
    let p = BASELINE.period_ns;
    assert_eq!(
        freshness(&BASELINE, Some(2 * p - 1), None),
        Freshness::Fresh
    );
    assert_eq!(freshness(&BASELINE, Some(2 * p), None), Freshness::Late);
    // no qualified clock anywhere: 5 s + 1 ns since receipt alone proves the measurement is stale
    assert_eq!(
        freshness(&BASELINE, Some(5_000_000_001), None),
        Freshness::Stale
    );
    assert_eq!(
        freshness(&BASELINE, Some(5_000_000_000), None),
        Freshness::Late
    );
    // saturating: an absurd age never wraps into "fresh"
    assert_eq!(
        freshness(&BASELINE, Some(1), Some(u64::MAX)),
        Freshness::Stale
    );
}
