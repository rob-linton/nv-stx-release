//! CT-TR-08 (SEAM-09 §10, unit, M0): the cuObject segmentation planner (§3.12). The oracle is the §3.12 rules
//! themselves, checked as properties of every emitted call, plus hand-computed vectors; no second copy of the
//! algorithm.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_transport::segment::{SegmentError, SegmentLimits, SegmentPlan, plan_segments};
use nv_stx_types::ByteRange;

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// cuObject client registration limit (MVP §2 L68).
const REG: u64 = 4 * GIB - 64 * KIB;
const CUOBJ: SegmentLimits = SegmentLimits::CUOBJECT_SERVER_2_0_0;
const QUALIFIED: SegmentLimits = SegmentLimits {
    multi_registration_qualified: true,
    ..SegmentLimits::CUOBJECT_SERVER_2_0_0
};

fn r(start: u64, len: u64) -> ByteRange {
    ByteRange::from_start_len(start, len).unwrap()
}

/// Every §3.12 rule over one plan: each call ≤ `server_call_max` with 1..=`sg_entries_max` entries, each entry
/// ≤ `window`, calls and entries contiguous, exact cover of `req`, every call inside the descriptor, `call_count`
/// equal to the calls iterated, and (when `boundary` is given) no call spanning a registration boundary. Returns the
/// number of calls.
fn check(
    plan: &SegmentPlan,
    req: ByteRange,
    desc: ByteRange,
    lim: &SegmentLimits,
    window: u64,
    boundary: Option<(u64, u64)>,
    check_entries: bool,
) -> u64 {
    assert_eq!(plan.range(), req);
    let mut cursor = req.start();
    let mut calls = 0u64;
    for call in plan.calls() {
        let c = call.range();
        assert_eq!(c.start(), cursor, "calls are contiguous");
        assert!(!c.is_empty(), "no empty call");
        assert!(
            c.len() <= lim.server_call_max,
            "call {} > server_call_max",
            c.len()
        );
        assert!(c.is_within(&desc), "call outside the descriptor");
        let n = call.entry_count();
        assert!(
            (1..=u64::from(lim.sg_entries_max)).contains(&n),
            "{n} entries"
        );
        if let Some((origin, size)) = boundary {
            let first = (c.start() - origin) / size;
            let last = (c.end_exclusive() - 1 - origin) / size;
            assert_eq!(
                first,
                last,
                "call [{}, {}) spans a registration",
                c.start(),
                c.end_exclusive()
            );
        }
        if check_entries {
            let mut e_cursor = c.start();
            let mut seen = 0u64;
            for e in call.entries() {
                assert_eq!(e.start(), e_cursor, "entries are contiguous");
                assert!(
                    !e.is_empty() && e.len() <= window,
                    "entry {} vs window {window}",
                    e.len()
                );
                e_cursor = e.end_exclusive();
                seen += 1;
            }
            assert_eq!(e_cursor, c.end_exclusive(), "entries cover the call");
            assert_eq!(seen, n);
        }
        cursor = c.end_exclusive();
        calls += 1;
    }
    assert_eq!(
        cursor,
        req.end_exclusive(),
        "calls cover the request exactly"
    );
    assert_eq!(plan.call_count(), calls);
    calls
}

#[test]
fn ct_tr_08_bounds_hold_over_a_grid() {
    let windows = [4 * KIB, MIB, 16 * MIB, 128 * MIB, GIB, 2 * GIB];
    for &w in &windows {
        let call_max = (10 * w).min(GIB);
        let lens = [
            0,
            1,
            w - 1,
            w,
            w + 1,
            call_max - 1,
            call_max,
            call_max + 1,
            GIB - 1,
            GIB,
            GIB + 1,
            REG - 1,
            REG,
        ];
        for &len in &lens {
            for &start in &[0u64, 1, 4095, 3 * GIB] {
                let req = r(start, len);
                let desc = r(0, start + len + 7);
                let p = plan_segments(req, desc, &CUOBJ, w).unwrap();
                // Entries are walked for small windows only on short requests (a 4 GiB request in 4 KiB entries is a
                // million entries); the entry count bound is checked for every call either way.
                check(&p, req, desc, &CUOBJ, w, None, w >= MIB || len <= 64 * MIB);
            }
        }
    }
}

#[test]
fn ct_tr_08_hand_vectors() {
    // 1 GiB + 1 in 128 MiB windows: [0, 1 GiB) in 8 entries, then [1 GiB, 1 GiB + 1) in 1.
    let req = r(0, GIB + 1);
    let p = plan_segments(req, req, &CUOBJ, 128 * MIB).unwrap();
    let calls: Vec<_> = p.calls().collect();
    assert_eq!(calls.len(), 2);
    assert_eq!((calls[0].range(), calls[0].entry_count()), (r(0, GIB), 8));
    assert_eq!((calls[1].range(), calls[1].entry_count()), (r(GIB, 1), 1));
    // 2 GiB windows: an entry never exceeds the call, so 3 GiB is three 1 GiB calls of one entry.
    let req = r(0, 3 * GIB);
    let p = plan_segments(req, req, &CUOBJ, 2 * GIB).unwrap();
    let calls: Vec<_> = p.calls().map(|c| (c.range(), c.entry_count())).collect();
    assert_eq!(
        calls,
        vec![(r(0, GIB), 1), (r(GIB, GIB), 1), (r(2 * GIB, GIB), 1)]
    );
    // 16 MiB windows: ten entries make a 160 MiB call; 400 MiB is 160 + 160 + 80.
    let req = r(MIB, 400 * MIB);
    let p = plan_segments(req, r(0, GIB), &CUOBJ, 16 * MIB).unwrap();
    let calls: Vec<_> = p.calls().map(|c| (c.range(), c.entry_count())).collect();
    assert_eq!(
        calls,
        vec![
            (r(MIB, 160 * MIB), 10),
            (r(161 * MIB, 160 * MIB), 10),
            (r(321 * MIB, 80 * MIB), 5)
        ]
    );
}

#[test]
fn ct_tr_08_registration_limit() {
    // Exactly one registration plans.
    let req = r(0, REG);
    let p = plan_segments(req, req, &CUOBJ, 128 * MIB).unwrap();
    check(&p, req, req, &CUOBJ, 128 * MIB, None, true);
    // One byte more is refused unqualified: an error, never a shorter plan.
    let req = r(0, REG + 1);
    assert_eq!(
        plan_segments(req, req, &CUOBJ, 128 * MIB),
        Err(SegmentError::RequiresMultiRegistration)
    );
    // Qualified, it plans, and no call crosses a registration boundary (tiled from the descriptor start).
    let desc = r(100, 3 * REG);
    let req = r(100 + REG - 5 * MIB, REG + 1);
    let p = plan_segments(req, desc, &QUALIFIED, 128 * MIB).unwrap();
    check(
        &p,
        req,
        desc,
        &QUALIFIED,
        128 * MIB,
        Some((desc.start(), REG)),
        true,
    );
    // The boundary at descriptor.start + REG falls 5 MiB into the request: the first call stops there.
    assert_eq!(
        p.calls().next().unwrap().range(),
        r(100 + REG - 5 * MIB, 5 * MIB)
    );
}

#[test]
fn ct_tr_08_requests_outside_the_descriptor_are_refused() {
    let desc = r(GIB, GIB);
    for req in [r(GIB - 1, 10), r(2 * GIB - 5, 10), r(0, 10), r(3 * GIB, 1)] {
        assert_eq!(
            plan_segments(req, desc, &CUOBJ, MIB),
            Err(SegmentError::RangeOutsideDescriptor),
            "{req:?}"
        );
    }
    // Paired positives: the whole descriptor, and a strict sub-range, plan inside it.
    for req in [desc, r(GIB + 3, 100 * MIB)] {
        let p = plan_segments(req, desc, &CUOBJ, MIB).unwrap();
        check(&p, req, desc, &CUOBJ, MIB, None, true);
    }
}

#[test]
fn ct_tr_08_no_size_cap_up_to_10000_parts_of_5_gib() {
    let part = 5 * GIB;
    let object = r(0, 10_000 * part);
    for i in 0..10_000u64 {
        let req = r(i * part, part);
        // Unqualified: refused (served over HTTPS), never capped to a registration.
        assert_eq!(
            plan_segments(req, object, &CUOBJ, 128 * MIB),
            Err(SegmentError::RequiresMultiRegistration)
        );
        // Qualified: covered exactly.
        let p = plan_segments(req, object, &QUALIFIED, 128 * MIB).unwrap();
        if i % 1_000 == 0 || i == 9_999 {
            check(
                &p,
                req,
                object,
                &QUALIFIED,
                128 * MIB,
                Some((0, REG)),
                false,
            );
        } else {
            let covered: u64 = p.calls().map(|c| c.range().len()).sum();
            assert_eq!(covered, part);
        }
    }
    // The whole 48.8 TiB object as one qualified request: exact cover, no overflow, iterated lazily.
    let p = plan_segments(object, object, &QUALIFIED, 128 * MIB).unwrap();
    let calls = check(
        &p,
        object,
        object,
        &QUALIFIED,
        128 * MIB,
        Some((0, REG)),
        false,
    );
    assert!(calls >= object.len() / GIB);
    // With no client registration limit (e.g. a client that does not register), it plans too.
    let unlimited = SegmentLimits {
        client_registration_max: None,
        ..CUOBJ
    };
    let p = plan_segments(object, object, &unlimited, 128 * MIB).unwrap();
    assert_eq!(
        check(&p, object, object, &unlimited, 128 * MIB, None, false),
        object.len() / GIB
    );
    // The plan itself is a small fixed-size value.
    assert!(core::mem::size_of::<SegmentPlan>() <= 64);
}

#[test]
fn ct_tr_08_zero_limits_are_invalid() {
    let req = r(0, MIB);
    let zero_call = SegmentLimits {
        server_call_max: 0,
        ..CUOBJ
    };
    let zero_sg = SegmentLimits {
        sg_entries_max: 0,
        ..CUOBJ
    };
    let zero_reg = SegmentLimits {
        client_registration_max: Some(0),
        ..CUOBJ
    };
    for (lim, w) in [
        (zero_call, MIB),
        (zero_sg, MIB),
        (zero_reg, MIB),
        (CUOBJ, 0),
    ] {
        assert_eq!(
            plan_segments(req, req, &lim, w),
            Err(SegmentError::InvalidLimits)
        );
    }
    // Paired positive: the same request plans under the real limits.
    assert!(plan_segments(req, req, &CUOBJ, MIB).is_ok());
}
