//! CT-TEL-28, the unit half (SEAM-18 §3.21, INV-TEL-23; WP-D3-21 slice 1, rulings R1 and R2). The real-card half
//! (drop every fast datagram on a card and watch the one-second state continue) stays open.
//!
//! - NVTB and NVTF bytes carrying the very counters a checkpoint would are refused, counted, and change no state:
//!   no anchor, nothing pending, no ring, no interval closes.
//! - A checkpoint that misses its collection deadline is `missing` in interval k, and repairs the cumulative state the
//!   next interval's rate is taken against; the closed view of k never changes.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

mod common;

use std::time::Instant;

use common::*;
use nv_stx_cp_020_rack_telemetry::baseline::{Completeness, Refused};

#[test]
fn ct_tel_28_nvtb_and_nvtf_bytes_are_refused_and_change_no_state() {
    let t0 = Instant::now();
    let mut b = baseline();
    let scopes = [scope_a()];
    for (i, bytes) in [nvtb(C1, 1, &scopes), nvtf(C1, 1, &scope_a())]
        .iter()
        .enumerate()
    {
        assert_eq!(
            b.ingest(bytes, t0 + MS * u32::try_from(i).unwrap()),
            Err(Refused::NotNvtc { fast_frame: true })
        );
    }
    // garbage and a corrupted checkpoint are refused the same way, without the fast-frame mark
    let mut corrupt = checkpoint(C1, 1, &scopes);
    corrupt[5] = 0x80; // a reserved NVTC flag bit
    for bytes in [b"not a frame".to_vec(), Vec::new(), corrupt] {
        assert_eq!(
            b.ingest(&bytes, t0),
            Err(Refused::NotNvtc { fast_frame: false })
        );
    }
    let c = b.counters();
    assert_eq!(
        (c.refused_not_nvtc, c.refused_fast_frames, c.accepted),
        (5, 2, 0)
    );
    // no state change: no anchor, nothing pending, nothing closes however long we wait, no ring
    assert_eq!(b.pending(), 0);
    assert_eq!(b.next_interval(), 0);
    assert_eq!(b.close_due(t0 + SECOND * 120), 0);
    assert_eq!(b.retained(&scope_a()), None);
    // PRESERVE: the same counters as an NVTC checkpoint are taken and close into a view
    b.ingest(&checkpoint(C1, 1, &scopes), t0).unwrap();
    assert_eq!(b.close_due(t0 + MS * 400), 1);
    assert_eq!(b.retained(&scope_a()), Some((1, 1)));
}

#[test]
fn ct_tel_28_a_late_checkpoint_is_missing_in_k_and_repairs_k_plus_1() {
    let t0 = Instant::now();
    let mut b = baseline();
    let a = [scope_a()];
    // interval 1: both collectors on time (C1's arrival anchors the schedule: interval 1 ends at t0)
    b.ingest(&checkpoint(C1, 1, &a), t0).unwrap();
    b.ingest(&checkpoint(C2, 1, &a), t0 + MS * 50).unwrap();
    // interval 2 ends at t0 + 1 s, deadline t0 + 1.4 s. C1 is on time. C2 has restarted (producer epoch 2, counters
    // from zero) and its checkpoint arrives 300 ms after the deadline
    assert_eq!(b.close_due(t0 + SECOND), 1);
    b.ingest(&checkpoint(C1, 2, &a), t0 + SECOND + MS * 10)
        .unwrap();
    let late = nvtc_frame(C2, 2, &a, 2).encode().unwrap();
    b.ingest(&late, t0 + SECOND + MS * 700).unwrap();
    // the close runs after the late arrival, yet only what arrived by the deadline counts for interval 2
    assert_eq!(b.close_due(t0 + SECOND + MS * 800), 1);
    // interval 3: both on time, C2 still in epoch 2
    b.ingest(&checkpoint(C1, 3, &a), t0 + SECOND * 2 + MS * 10)
        .unwrap();
    let on_time = nvtc_frame(C2, 3, &a, 2).encode().unwrap();
    b.ingest(&on_time, t0 + SECOND * 2 + MS * 20).unwrap();
    assert_eq!(b.close_due(t0 + SECOND * 2 + MS * 400), 1);

    let (_, views, _) = resumed(b.resume(&scope_a(), None));
    assert_eq!(seqs(&views), [1, 2, 3]);
    let (v1, v2, v3) = (&views[0], &views[1], &views[2]);
    assert_eq!((v1.expected, v1.reporting), (2, 2));
    // k = 2: C2 is missing and none of its counters are relabelled as current
    assert_eq!((v2.expected, v2.reporting), (2, 1));
    assert_eq!(v2.missing, vec![C2]);
    let c2 = producer(C2, &scope_a());
    assert!(v2.edges.iter().all(|e| e.producer != c2));
    assert_eq!(b.counters().late_applied, 1);
    // k + 1 = 3: C2 reports, and its rate is complete because the late epoch-2 checkpoint repaired the cumulative
    // state; without the repair the previous point would be epoch 1 and the rate a reset
    assert_eq!((v3.expected, v3.reporting), (2, 2));
    let e = v3.edges.iter().find(|e| e.producer == c2).unwrap();
    assert_eq!(e.completeness, Completeness::Complete);
    assert_eq!(e.bytes_per_s, Some(2_000));
    assert_eq!(e.cumulative, 8_000);
    // the closed view of k never changes afterwards
    let (_, again, _) = resumed(b.resume(&scope_a(), Some(&b.cursor(&scope_a(), 2))));
    assert_eq!(&again[0], v2);
}
