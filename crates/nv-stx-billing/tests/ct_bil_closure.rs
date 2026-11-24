//! SEAM-25 §3.12 interval closure, pure parts (CT-BIL-07 property, CT-BIL-10 unit part): the `IntervalStatus` (0x17)
//! and `LevelCarry` (0x18) bodies and the closer cursor (IntakeCursor kind 3) encode to the proto3 bytes laid out by
//! hand here from the `.proto` files and refuse what their files refuse; [`close_decision`] applies C1-C4 under owner
//! rulings R1, R2 and R3 revised (one test per missing condition); closure never decreases as read time advances and
//! closes intervals in order; [`integrate`] is exact and checked; [`plan_batch`] reports each touched interval with its
//! evidence quality.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_billing::BilError;
use nv_stx_billing::evidence::{
    Body, CounterCheckpoint, LevelDelta, LifecycleDelta, MeteringEvidence, SeriesDelta, encode,
};
use nv_stx_billing::ledger::{
    Batch, CLOSING_GRACE_MS, CloseError, CloseInput, CloseReason, Cursors, Decision, IntervalState,
    LedgerInterval, MAX_CLOSE_DELAY_DEVELOPMENT_MS, MAX_CLOSE_DELAY_MS, OutboxEvent,
    ProducerProgress, ReadTime, close_decision, integrate, plan_batch, time_quality,
};
use nv_stx_billing::records::{
    CURSOR_KIND_CLOSER, CloserCursor, CursorKey, INTERVAL_STATUS_SCHEMA_ID, IntakeCursor,
    IntervalStatus, LEVEL_CARRY_SCHEMA_ID, LevelCarry, decode_intake_cursor,
    decode_interval_status, decode_level_carry, encode_intake_cursor, encode_interval_status,
    encode_level_carry,
};
use nv_stx_errors::registry::lookup_name;
use nv_stx_types::id::{NamespaceId, ProducerId};

/// (S4.20 P2-2) The namespace the rows' keys and values name.
const NS: [u8; 16] = [0x5A; 16];

fn ns() -> NamespaceId {
    NamespaceId::from_bytes(NS).unwrap()
}

/// An hour-aligned UTC time (2026-10-01T00:00Z).
const T0: i64 = 1_790_812_800_000;
const HOUR: i64 = 3_600_000;
const T1: i64 = T0 + HOUR;

fn pid(b: u8) -> ProducerId {
    ProducerId::from_bytes([b; 16]).unwrap()
}

fn rt(lower_ms: i64, quality: u32, development: bool) -> Option<ReadTime> {
    Some(ReadTime {
        lower_ms,
        upper_ms: lower_ms + 50,
        quality,
        development,
    })
}

fn done(b: u8) -> ProducerProgress {
    ProducerProgress {
        producer: pid(b),
        last_interval_end_ms: T1,
        final_seen: false,
    }
}

fn behind(b: u8) -> ProducerProgress {
    ProducerProgress {
        producer: pid(b),
        last_interval_end_ms: T1 - 60_000,
        final_seen: false,
    }
}

/// A production input whose every condition holds at `lower_ms`, on Qualified time and evidence.
fn input(read_time: Option<ReadTime>, producers: &[ProducerProgress]) -> CloseInput<'_> {
    CloseInput {
        read_time,
        t0: T0,
        t1: T1,
        producers,
        gap_overlaps: false,
        evidence_unqualified: false,
        development: false,
    }
}

const BARRIER: i64 = T1 + CLOSING_GRACE_MS;

fn closed(d: &Decision) -> &nv_stx_billing::ledger::Closure {
    match d {
        Decision::Close(c) => c,
        other => panic!("not closed: {other:?}"),
    }
}

// --- records ---

#[test]
fn schema_ids_and_cursor_kind_follow_the_existing_allocations() {
    // SEAM-25 OD-BIL-12: the next free 0x19xx ids after 0x1901-0x1904; cursor kinds 1 and 2 are taken
    assert_eq!(
        (INTERVAL_STATUS_SCHEMA_ID, LEVEL_CARRY_SCHEMA_ID),
        (0x1905, 0x1906)
    );
    assert_eq!(CURSOR_KIND_CLOSER, 3);
    assert_eq!(CloserCursor::KIND, 3);
    assert!(CloserCursor::KEY.is_empty());
}

#[test]
fn interval_status_round_trips_the_hand_laid_bytes() {
    let s = IntervalStatus {
        state: 4,
        reasons: vec![2, 3],
        barrier_time_ms: 1000,
        time_quality: 1,
        evidence_unqualified: false,
        development_clock: false,
        development_interval: true,
        closed_at_ms: 1000,
        namespace_id: NS.to_vec(),
    };
    // field 1 varint 4; field 2 packed [2, 3]; field 3 varint 1000; field 4 varint 1; field 7 true; field 8 varint 1000;
    // (S4.20 P2-2) field 9 length-delimited 16 bytes
    let mut wire = vec![
        0x08, 0x04, 0x12, 0x02, 0x02, 0x03, 0x18, 0xE8, 0x07, 0x20, 0x01, 0x38, 0x01, 0x40, 0xE8,
        0x07, 0x4A, 0x10,
    ];
    wire.extend_from_slice(&NS);
    assert_eq!(encode_interval_status(&s).unwrap(), wire);
    assert_eq!(decode_interval_status(&wire).unwrap(), s);
}

#[test]
fn interval_status_check_refuses_each_broken_rule() {
    let ok = IntervalStatus {
        state: 4,
        reasons: vec![3],
        barrier_time_ms: 5,
        time_quality: 1,
        closed_at_ms: 5,
        namespace_id: NS.to_vec(),
        ..IntervalStatus::default()
    };
    assert!(encode_interval_status(&ok).is_ok());
    let open = IntervalStatus {
        state: 1,
        namespace_id: NS.to_vec(),
        ..IntervalStatus::default()
    };
    assert!(encode_interval_status(&open).is_ok());
    let cases: Vec<(&str, IntervalStatus)> = vec![
        (
            "state 0",
            IntervalStatus {
                state: 0,
                ..ok.clone()
            },
        ),
        (
            "state 5",
            IntervalStatus {
                state: 5,
                ..ok.clone()
            },
        ),
        (
            "Closed with a reason",
            IntervalStatus {
                state: 3,
                ..ok.clone()
            },
        ),
        (
            "ClosedWithGaps without a reason",
            IntervalStatus {
                reasons: vec![],
                ..ok.clone()
            },
        ),
        (
            "closed without closed_at_ms",
            IntervalStatus {
                closed_at_ms: 0,
                ..ok.clone()
            },
        ),
        (
            "closed_at_ms on an open interval",
            IntervalStatus {
                closed_at_ms: 7,
                ..open.clone()
            },
        ),
        (
            "closed_at_ms on a closing interval",
            IntervalStatus {
                state: 2,
                ..ok.clone()
            },
        ),
        (
            "unknown reason 0",
            IntervalStatus {
                reasons: vec![0],
                ..ok.clone()
            },
        ),
        (
            "unknown reason 5",
            IntervalStatus {
                reasons: vec![5],
                ..ok.clone()
            },
        ),
        (
            "reasons out of order",
            IntervalStatus {
                reasons: vec![3, 1],
                ..ok.clone()
            },
        ),
        (
            "a repeated reason",
            IntervalStatus {
                reasons: vec![3, 3],
                ..ok.clone()
            },
        ),
        (
            "time_quality 4",
            IntervalStatus {
                time_quality: 4,
                ..ok.clone()
            },
        ),
        (
            "development_clock on qualified time",
            IntervalStatus {
                development_clock: true,
                ..ok.clone()
            },
        ),
        (
            "a negative barrier",
            IntervalStatus {
                barrier_time_ms: -1,
                ..ok.clone()
            },
        ),
        // (S4.20 P2-2) the value's namespace: missing, short, zero
        (
            "no namespace_id",
            IntervalStatus {
                namespace_id: Vec::new(),
                ..ok.clone()
            },
        ),
        (
            "a 15-byte namespace_id",
            IntervalStatus {
                namespace_id: vec![0x5A; 15],
                ..ok.clone()
            },
        ),
        (
            "a zero namespace_id",
            IntervalStatus {
                namespace_id: vec![0; 16],
                ..ok.clone()
            },
        ),
    ];
    for (why, s) in cases {
        let e = encode_interval_status(&s).expect_err(why);
        assert_eq!(e.code(), "MD_VALUE_MALFORMED", "{why}");
        assert!(
            decode_interval_status(&prost::Message::encode_to_vec(&s)).is_err(),
            "{why}"
        );
    }
    assert!(lookup_name("MD_VALUE_MALFORMED").is_some());
}

#[test]
fn level_carry_round_trips_the_hand_laid_bytes_and_refuses_bad_fields() {
    let c = LevelCarry {
        level: -3,
        principal_kind: 2,
        through_interval_start_ms: 60_000,
        namespace_id: NS.to_vec(),
        corrections_seq: 0,
    };
    // field 1 sint64 zigzag(-3) = 5; field 2 varint 2; field 3 varint 60000; (S4.20 P2-2) field 4 length-delimited 16
    let mut wire = vec![0x08, 0x05, 0x10, 0x02, 0x18, 0xE0, 0xD4, 0x03, 0x22, 0x10];
    wire.extend_from_slice(&NS);
    assert_eq!(encode_level_carry(&c).unwrap(), wire);
    assert_eq!(decode_level_carry(&wire).unwrap(), c);
    // (S4.20 P5a) field 5 varint corrections_seq, after the same bytes: 300 = 0xAC 0x02
    let folded = LevelCarry {
        corrections_seq: 300,
        ..c.clone()
    };
    let mut wire5 = wire.clone();
    wire5.extend_from_slice(&[0x28, 0xAC, 0x02]);
    assert_eq!(encode_level_carry(&folded).unwrap(), wire5);
    assert_eq!(decode_level_carry(&wire5).unwrap(), folded);
    for bad in [
        LevelCarry {
            principal_kind: 0,
            ..c.clone()
        },
        LevelCarry {
            principal_kind: 3,
            ..c.clone()
        },
        LevelCarry {
            through_interval_start_ms: u64::MAX,
            ..c.clone()
        },
        LevelCarry {
            namespace_id: Vec::new(),
            ..c.clone()
        },
        LevelCarry {
            namespace_id: vec![0; 16],
            ..c.clone()
        },
    ] {
        assert!(encode_level_carry(&bad).is_err(), "{bad:?}");
        assert!(decode_level_carry(&prost::Message::encode_to_vec(&bad)).is_err());
    }
}

#[test]
fn the_closer_cursor_round_trips_and_refuses_intake_fields() {
    let c = CloserCursor {
        closed_through_ms: 3_600_000,
    };
    // field 1 varint 3; field 4 varint 3600000
    let wire = [0x08, 0x03, 0x20, 0x80, 0xDD, 0xDB, 0x01];
    assert_eq!(encode_intake_cursor(&c.to_record()).unwrap(), wire);
    let back = decode_intake_cursor(&wire).unwrap();
    assert_eq!(CloserCursor::from_record(&back).unwrap(), c);
    let base = c.to_record();
    for bad in [
        IntakeCursor {
            last_applied_order: 1,
            ..base
        },
        IntakeCursor {
            last_applied_seq: 1,
            ..base
        },
        IntakeCursor {
            r#final: true,
            ..base
        },
        IntakeCursor {
            last_interval_end_ms: -1,
            ..base
        },
        IntakeCursor {
            cursor_kind: 4,
            ..base
        },
    ] {
        assert!(encode_intake_cursor(&bad).is_err(), "{bad:?}");
    }
    // a partition body is not a closer cursor
    let partition = IntakeCursor {
        cursor_kind: 1,
        last_applied_order: 9,
        ..IntakeCursor::default()
    };
    assert!(CloserCursor::from_record(&partition).is_err());
    // (S4.20 P2-3) the closer cursor's key: kind 3, empty cursor_key, and nothing else parses as one
    assert_eq!(CursorKey::from_parts(3, &[]).unwrap(), CursorKey::Closer);
    assert_eq!(
        (CursorKey::Closer.kind(), CursorKey::Closer.key_bytes()),
        (CloserCursor::KIND, Vec::new())
    );
    assert!(CursorKey::from_parts(3, &[0]).is_err());
    assert!(CursorKey::from_parts(4, &[]).is_err());
}

// --- close_decision, CT-BIL-10 unit part: one test per missing condition ---

#[test]
fn ct_bil_10_no_read_time_stays_open() {
    let p = [done(1)];
    assert_eq!(close_decision(&input(None, &p)).unwrap(), Decision::Open);
}

#[test]
fn ct_bil_10_before_the_grace_stays_open_and_the_upper_bound_never_closes() {
    let p = [done(1)];
    let mut t = rt(BARRIER - 1, time_quality::QUALIFIED, false).unwrap();
    // the upper bound is past the barrier; closure uses lower only
    t.upper_ms = BARRIER + HOUR;
    assert_eq!(close_decision(&input(Some(t), &p)).unwrap(), Decision::Open);
    let at = close_decision(&input(rt(BARRIER, time_quality::QUALIFIED, false), &p)).unwrap();
    assert_eq!(at.rank(), 2);
}

#[test]
fn ct_bil_10_unqualified_read_time_never_closes() {
    let p = [done(1)];
    let d = close_decision(&input(
        rt(
            BARRIER + 10 * MAX_CLOSE_DELAY_MS,
            time_quality::UNQUALIFIED,
            false,
        ),
        &p,
    ))
    .unwrap();
    assert_eq!(d, Decision::Open);
}

#[test]
fn ct_bil_10_an_unknown_time_quality_is_refused_never_defaulted() {
    let p = [done(1)];
    for q in [0, 4, u32::MAX] {
        let e = close_decision(&input(rt(BARRIER, q, true), &p)).unwrap_err();
        assert_eq!(e, CloseError::TimeQualityUnknown);
        assert_eq!(e.code(), "BIL_TIME_UNQUALIFIED");
        assert!(lookup_name(e.code()).is_some());
    }
}

#[test]
fn ct_bil_10_a_producer_not_complete_keeps_it_closing() {
    let p = [done(1), behind(2)];
    let d = close_decision(&input(rt(BARRIER, time_quality::QUALIFIED, false), &p)).unwrap();
    assert_eq!(
        d,
        Decision::Closing {
            time_unqualified: false
        }
    );
    // a producer whose newest epoch ended `final` is complete
    let fin = [ProducerProgress {
        final_seen: true,
        ..behind(2)
    }];
    let d = close_decision(&input(rt(BARRIER, time_quality::QUALIFIED, false), &fin)).unwrap();
    assert_eq!(closed(&d).silent_producers, Vec::<ProducerId>::new());
}

#[test]
fn ct_bil_10_past_max_close_delay_closes_with_exactly_the_silent_producers() {
    let p = [behind(3), done(1), behind(2)];
    let before = close_decision(&input(
        rt(T1 + MAX_CLOSE_DELAY_MS - 1, time_quality::QUALIFIED, false),
        &p,
    ))
    .unwrap();
    assert_eq!(before.rank(), 1);
    let d = close_decision(&input(
        rt(T1 + MAX_CLOSE_DELAY_MS, time_quality::QUALIFIED, false),
        &p,
    ))
    .unwrap();
    let c = closed(&d);
    assert_eq!(c.state, IntervalState::ClosedWithGaps);
    assert_eq!(c.silent_producers, vec![pid(2), pid(3)]);
    assert_eq!(
        c.reasons,
        vec![
            CloseReason::ProducerSilent,
            CloseReason::ReconciliationNotRun
        ]
    );
    // a development run waits one hour
    let mut dev = input(
        rt(
            T1 + MAX_CLOSE_DELAY_DEVELOPMENT_MS,
            time_quality::QUALIFIED,
            false,
        ),
        &p,
    );
    dev.development = true;
    assert_eq!(
        closed(&close_decision(&dev).unwrap())
            .silent_producers
            .len(),
        2
    );
    dev.read_time = rt(
        T1 + MAX_CLOSE_DELAY_DEVELOPMENT_MS - 1,
        time_quality::QUALIFIED,
        false,
    );
    assert_eq!(close_decision(&dev).unwrap().rank(), 1);
}

#[test]
fn ct_bil_10_an_overlapping_gap_is_a_reason() {
    let p = [done(1)];
    let mut i = input(rt(BARRIER, time_quality::QUALIFIED, false), &p);
    i.gap_overlaps = true;
    let d = close_decision(&i).unwrap();
    assert_eq!(
        closed(&d).reasons,
        vec![CloseReason::Gap, CloseReason::ReconciliationNotRun]
    );
}

#[test]
fn ct_bil_10_reasons_always_hold_reconciliation_not_run_and_never_closed() {
    // owner ruling R2: no reconciliation in P2, so every close is ClosedWithGaps reconciliation-not-run
    let p = [done(1)];
    let d = close_decision(&input(rt(BARRIER, time_quality::QUALIFIED, false), &p)).unwrap();
    let c = closed(&d);
    assert_eq!(c.state, IntervalState::ClosedWithGaps);
    assert_eq!(c.reasons, vec![CloseReason::ReconciliationNotRun]);
    assert!(!c.development_clock && !c.development_interval);
    let s = d.status(
        &input(rt(BARRIER, time_quality::QUALIFIED, false), &p),
        &ns(),
    );
    assert_eq!(
        s.namespace_id,
        NS.to_vec(),
        "the value names its key's namespace"
    );
    assert_eq!((s.state, s.reasons.clone()), (4, vec![3]));
    assert_eq!(
        (s.closed_at_ms, s.barrier_time_ms, s.time_quality),
        (BARRIER, BARRIER, 1)
    );
    encode_interval_status(&s).unwrap();
}

#[test]
fn ct_bil_10_production_unqualified_evidence_stays_closing_time_unqualified() {
    let p = [behind(1)];
    let mut i = input(
        rt(T1 + 10 * MAX_CLOSE_DELAY_MS, time_quality::QUALIFIED, false),
        &p,
    );
    i.evidence_unqualified = true;
    let d = close_decision(&i).unwrap();
    assert_eq!(
        d,
        Decision::Closing {
            time_unqualified: true
        }
    );
    let s = d.status(&i, &ns());
    assert_eq!(
        (s.state, s.reasons.clone(), s.closed_at_ms),
        (2, vec![4], 0)
    );
    assert!(s.evidence_unqualified);
    encode_interval_status(&s).unwrap();
}

#[test]
fn ct_bil_10_qualified_time_in_development_closes_without_development_clock() {
    // R3 revised: a development run adds only the development_interval label; its unqualified evidence is a reason
    let p = [done(1)];
    let mut i = input(rt(BARRIER, time_quality::QUALIFIED, true), &p);
    i.development = true;
    i.evidence_unqualified = true;
    let d = close_decision(&i).unwrap();
    let c = closed(&d);
    assert!(!c.development_clock);
    assert!(c.development_interval);
    assert_eq!(
        c.reasons,
        vec![
            CloseReason::ReconciliationNotRun,
            CloseReason::TimeUnqualified
        ]
    );
    encode_interval_status(&d.status(&i, &ns())).unwrap();
}

#[test]
fn ct_bil_10_test_clock_in_development_closes_with_development_clock() {
    let p = [done(1)];
    let i = input(rt(BARRIER, time_quality::TEST_CLOCK, true), &p);
    let d = close_decision(&i).unwrap();
    assert!(closed(&d).development_clock);
    let s = d.status(&i, &ns());
    assert!(s.development_clock);
    assert_eq!(s.time_quality, 3);
    encode_interval_status(&s).unwrap();
    // even with unqualified evidence: the interval is development-labelled
    let mut u = i;
    u.evidence_unqualified = true;
    assert!(closed(&close_decision(&u).unwrap()).development_clock);
}

#[test]
fn ct_bil_10_test_clock_without_the_development_flag_is_refused() {
    let p = [done(1)];
    for development_run in [false, true] {
        let mut i = input(rt(BARRIER, time_quality::TEST_CLOCK, false), &p);
        i.development = development_run;
        let e = close_decision(&i).unwrap_err();
        assert_eq!(e, CloseError::TestClockOutsideDevelopment);
        assert!(lookup_name(e.code()).is_some());
    }
}

#[test]
fn ct_bil_10_a_bad_interval_is_refused() {
    let p = [done(1)];
    for (t0, t1) in [(T1, T1), (T1, T0), (-HOUR, 0), (0, i64::MAX)] {
        let mut i = input(rt(BARRIER, time_quality::QUALIFIED, false), &p);
        i.t0 = t0;
        i.t1 = t1;
        assert_eq!(
            close_decision(&i).unwrap_err(),
            CloseError::Interval,
            "{t0} {t1}"
        );
    }
}

// --- CT-BIL-07 property: closure never decreases, and closes in order ---

#[test]
fn ct_bil_07_a_later_read_time_never_lowers_the_decision() {
    let lowers: Vec<i64> = [
        T0,
        T1,
        BARRIER - 1,
        BARRIER,
        BARRIER + 1,
        T1 + MAX_CLOSE_DELAY_DEVELOPMENT_MS - 1,
        T1 + MAX_CLOSE_DELAY_DEVELOPMENT_MS,
        T1 + MAX_CLOSE_DELAY_MS - 1,
        T1 + MAX_CLOSE_DELAY_MS,
        T1 + 2 * MAX_CLOSE_DELAY_MS,
    ]
    .to_vec();
    let producer_sets: [&[ProducerProgress]; 4] =
        [&[], &[done(1)], &[behind(1)], &[done(1), behind(2)]];
    let mut cases = 0;
    for producers in producer_sets {
        for quality in [
            time_quality::QUALIFIED,
            time_quality::UNQUALIFIED,
            time_quality::TEST_CLOCK,
        ] {
            for bits in 0..16u8 {
                let (gap, unq, dev_run, dev_flag) =
                    (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
                let at = |lower: i64| {
                    let mut i = input(rt(lower, quality, dev_flag), producers);
                    i.gap_overlaps = gap;
                    i.evidence_unqualified = unq;
                    i.development = dev_run;
                    close_decision(&i)
                };
                let mut prev: Option<Decision> = None;
                for &lower in &lowers {
                    let d = at(lower);
                    let Ok(d) = d else {
                        // a refusal holds for every read time of that input
                        assert!(lowers.iter().all(|&l| at(l).is_err()));
                        break;
                    };
                    if let Some(p) = &prev {
                        assert!(d.rank() >= p.rank(), "{p:?} -> {d:?} at {lower}");
                        if let (Decision::Close(a), Decision::Close(b)) = (p, &d) {
                            // a closed outcome does not change with a later read
                            assert_eq!(a, b);
                        }
                        if matches!(
                            p,
                            Decision::Closing {
                                time_unqualified: true
                            }
                        ) {
                            assert_eq!(*p, d, "time_unqualified is never lifted by a later read");
                        }
                    }
                    prev = Some(d);
                    cases += 1;
                }
            }
        }
    }
    assert!(cases > 1000);
}

#[test]
fn ct_bil_07_intervals_close_in_order() {
    // the same knowledge never closes a later interval further than an earlier one
    let producers = [ProducerProgress {
        producer: pid(1),
        last_interval_end_ms: T0 + 3 * HOUR,
        final_seen: false,
    }];
    for lower in (0..40).map(|k| T0 + k * 30 * 60_000) {
        let mut prev_rank = u8::MAX;
        for k in 0..6 {
            let mut i = input(rt(lower, time_quality::QUALIFIED, false), &producers);
            i.t0 = T0 + k * HOUR;
            i.t1 = i.t0 + HOUR;
            let r = close_decision(&i).unwrap().rank();
            assert!(r <= prev_rank, "interval {k} at {lower}");
            prev_rank = r;
        }
    }
}

// --- integrate ---

#[test]
fn integrate_is_exact_and_checked() {
    let ten_pib: i128 = 10 << 50;
    assert_eq!(integrate(ten_pib, T0, T1).unwrap(), ten_pib * 3_600_000);
    assert_eq!(integrate(-5, 0, 7).unwrap(), -35);
    assert_eq!(
        integrate(i128::from(i64::MAX), i64::MIN, i64::MAX).unwrap(),
        { i128::from(i64::MAX) * (i128::from(i64::MAX) - i128::from(i64::MIN)) }
    );
    assert_eq!(integrate(9, 5, 5).unwrap(), 0);
    assert_eq!(
        integrate(i128::MAX, 0, 2).unwrap_err(),
        BilError::ArithmeticOverflow
    );
    assert_eq!(
        integrate(i128::MIN, 0, 2).unwrap_err(),
        BilError::ArithmeticOverflow
    );
    // t1 < t0 is no duration
    assert_eq!(
        integrate(1, 2, 1).unwrap_err(),
        BilError::ArithmeticOverflow
    );
    // an i128 level whose product leaves i128 by one step
    let edge = i128::MAX / 3_600_000;
    assert!(integrate(edge, 0, 3_600_000).is_ok());
    assert_eq!(
        integrate(edge + 1, 0, 3_600_000).unwrap_err(),
        BilError::ArithmeticOverflow
    );
}

// --- Plan.intervals ---

fn lifecycle(t: i64, quality: u32) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Lifecycle(LifecycleDelta {
            bucket_id: [0xB1; 16].to_vec(),
            owner_principal: [0x01; 16].to_vec(),
            actor_principal: [0xAC; 16].to_vec(),
            transition: 1,
            deltas: vec![LevelDelta {
                meter_ordinal: 1,
                delta: 100,
            }],
            effective_ms: t,
            time_quality: quality,
            commit_ref: Vec::new(),
        })),
    })
    .unwrap()
}

fn ckpt(start: i64, quality: u32) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Counter(CounterCheckpoint {
            producer_id: [0x9D; 16].to_vec(),
            producer_kind: 1,
            producer_index: 0,
            boot_epoch: (1 << 32) | 0x1111,
            seq: 1,
            interval_start_ms: start,
            interval_end_ms: start + 60_000,
            monotonic_elapsed_ms: 60_000,
            time_quality: quality,
            r#final: false,
            part: 0,
            parts: 1,
            topology_generation: 1,
            series: vec![SeriesDelta {
                bucket_id: [0xB1; 16].to_vec(),
                principal_id: [0xAC; 16].to_vec(),
                principal_kind: 1,
                binding_id: Vec::new(),
                binding_generation: 0,
                meter_ordinal: 0x10,
                delta: 4,
                cumulative: 4,
            }],
        })),
    })
    .unwrap()
}

#[test]
fn the_plan_lists_each_touched_interval_with_its_evidence_quality() {
    let interval = |t: i64| u64::try_from(t).unwrap();
    let b = Batch {
        reached: BTreeMap::from([(0, 1), (3, 3)]),
        events: vec![
            OutboxEvent {
                partition: 0,
                commit_order: 1,
                payload: ckpt(T1 + 60_000, time_quality::UNQUALIFIED),
            },
            OutboxEvent {
                partition: 3,
                commit_order: 1,
                payload: lifecycle(T0 + 60_000, time_quality::QUALIFIED),
            },
            OutboxEvent {
                partition: 3,
                commit_order: 2,
                payload: lifecycle(T0 + 2 * HOUR + 1, time_quality::QUALIFIED),
            },
            OutboxEvent {
                partition: 3,
                commit_order: 3,
                payload: lifecycle(T0 + 2 * HOUR + 2, time_quality::TEST_CLOCK),
            },
        ],
    };
    let plan = plan_batch(&b, &Cursors::default(), LedgerInterval::RELEASE);
    assert!(plan.stopped.is_empty(), "{:?}", plan.stopped);
    assert_eq!(
        plan.intervals,
        BTreeMap::from([
            (interval(T0), false),
            (interval(T1), true),
            (interval(T0 + 2 * HOUR), true),
        ])
    );
    // exactly the intervals of the usage rows
    let usage: std::collections::BTreeSet<u64> =
        plan.usage.keys().map(|k| k.interval_start_ms).collect();
    assert_eq!(
        usage,
        plan.intervals
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    );
    // nothing applied, nothing touched
    let empty = plan_batch(
        &Batch {
            reached: BTreeMap::from([(3, 0)]),
            events: Vec::new(),
        },
        &Cursors::default(),
        LedgerInterval::RELEASE,
    );
    assert!(empty.intervals.is_empty());
}
