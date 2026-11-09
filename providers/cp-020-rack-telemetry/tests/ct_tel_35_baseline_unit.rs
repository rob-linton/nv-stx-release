//! CT-TEL-35, the unit half (SEAM-18 §3.21; WP-D3-21 slice 1, rulings R3-R5). The real-card half (SSE ordering,
//! partition, baseline replacement on fsp01) stays open.
//!
//! - ALLOW: a current cursor resumes with exactly the entries after it, with no gap; a null cursor starts at the
//!   oldest retained entry.
//! - DENY: expired, forged, other-epoch, future and garbage cursors each reset; a reset is a typed outcome.
//! - The ring caps: 61 intervals, or one byte over the byte cap, evict the oldest entry, and the ring reports the
//!   range it actually holds.
//! - A pinned cursor vector: a fixed key, epoch, scope and seq give one exact string. The expected text was computed
//!   independently with Python's `hmac`/`hashlib`/`base64` from the R4 formula, not by this crate.
//! - Tenancy pair: scope B presenting scope A's cursor resets and gets none of A's entries (DENY); A resumes (PRESERVE).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

mod common;

use std::time::Instant;

use common::*;
use nv_stx_cp_020_rack_telemetry::baseline::{Baseline, BaselineConfig, ResetReason, Resume};

#[test]
fn ct_tel_35_a_current_cursor_resumes_with_no_gap() {
    let t0 = Instant::now();
    let mut b = baseline();
    run(&mut b, t0, 1, 1..=3, &[scope_a()]);
    // a null cursor starts from the oldest retained entry
    let (retained, views, cursor) = resumed(b.resume(&scope_a(), None));
    assert_eq!(retained, Some((1, 3)));
    assert_eq!(seqs(&views), [1, 2, 3]);
    assert_eq!(cursor, b.cursor(&scope_a(), 4));
    // nothing new: the same cursor resumes with nothing and stays where it is
    let (_, none, again) = resumed(b.resume(&scope_a(), Some(&cursor)));
    assert!(none.is_empty());
    assert_eq!(again, cursor);
    run(&mut b, t0, 1, 4..=6, &[scope_a()]);
    let (retained, views, next) = resumed(b.resume(&scope_a(), Some(&cursor)));
    assert_eq!(retained, Some((1, 6)));
    // exactly the entries after the cursor: no gap, no repeat
    assert_eq!(seqs(&views), [4, 5, 6]);
    assert_eq!(next, b.cursor(&scope_a(), 7));
    // every view had its one collector reporting on time
    assert!(
        views
            .iter()
            .all(|v| v.missing.is_empty() && v.reporting == 1)
    );
}

#[test]
fn ct_tel_35_an_expired_cursor_resets_expired() {
    let t0 = Instant::now();
    let mut b = baseline();
    run(&mut b, t0, 1, 1..=1, &[scope_a()]);
    let (_, _, early) = resumed(b.resume(&scope_a(), None));
    run(&mut b, t0, 1, 2..=70, &[scope_a()]);
    assert_eq!(b.retained(&scope_a()), Some((11, 70)));
    assert_eq!(
        b.resume(&scope_a(), Some(&early)),
        Resume::Reset(ResetReason::Expired)
    );
    // PRESERVE: a cursor at the oldest retained entry still resumes
    let (_, views, _) = resumed(b.resume(&scope_a(), Some(&b.cursor(&scope_a(), 11))));
    assert_eq!(views.len(), 60);
    // the cursor just below it names a dropped entry
    assert_eq!(
        b.resume(&scope_a(), Some(&b.cursor(&scope_a(), 10))),
        Resume::Reset(ResetReason::Expired)
    );
}

#[test]
fn ct_tel_35_forged_other_epoch_future_and_garbage_cursors_reset_snapshot_required() {
    let t0 = Instant::now();
    let mut b = baseline();
    run(&mut b, t0, 1, 1..=3, &[scope_a()]);
    let good = b.cursor(&scope_a(), 2);
    // PRESERVE: the genuine cursor resumes
    assert_eq!(seqs(&resumed(b.resume(&scope_a(), Some(&good))).1), [2, 3]);
    let reset = Resume::Reset(ResetReason::SnapshotRequired);
    // forged: one character of the tag changed
    let mut forged = good.clone().into_bytes();
    let last = forged.len() - 1;
    forged[last] = if forged[last] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    assert_eq!(b.resume(&scope_a(), Some(&forged)), reset);
    // another epoch, same key: a baseline replaced by a restart
    let other = Baseline::new(&KEY, EPOCH + 1, BaselineConfig::default()).cursor(&scope_a(), 2);
    assert_eq!(b.resume(&scope_a(), Some(&other)), reset);
    // another key, same epoch
    let rekeyed =
        Baseline::new(&[0x43; 32], EPOCH, BaselineConfig::default()).cursor(&scope_a(), 2);
    assert_eq!(b.resume(&scope_a(), Some(&rekeyed)), reset);
    // from the future: a well-tagged cursor past the next interval to close
    assert_eq!(b.resume(&scope_a(), Some(&b.cursor(&scope_a(), 5))), reset);
    // garbage
    for g in [
        "",
        "c1.",
        "c2.AQIDBAUGBwgAAAAAAAAACULqyX2mIROq",
        "hello",
        "c1.!!!!",
        &good[..good.len() - 1],
    ] {
        assert_eq!(b.resume(&scope_a(), Some(g)), reset, "{g:?}");
    }
}

#[test]
fn ct_tel_35_the_sixty_first_interval_evicts_the_oldest_and_the_ring_reports_its_range() {
    assert_eq!(BaselineConfig::default().ring_intervals, 60);
    let t0 = Instant::now();
    let mut b = baseline();
    run(&mut b, t0, 1, 1..=60, &[scope_a()]);
    assert_eq!(b.retained(&scope_a()), Some((1, 60)));
    run(&mut b, t0, 1, 61..=61, &[scope_a()]);
    assert_eq!(b.retained(&scope_a()), Some((2, 61)));
    let (retained, views, _) = resumed(b.resume(&scope_a(), None));
    assert_eq!(retained, Some((2, 61)));
    assert_eq!(seqs(&views), (2..=61).collect::<Vec<_>>());
}

#[test]
fn ct_tel_35_one_byte_over_the_byte_cap_evicts_the_oldest() {
    assert_eq!(BaselineConfig::default().ring_bytes, 4 * 1024 * 1024);
    let t0 = Instant::now();
    // measure two views' encoded size with the default cap
    let mut m = baseline();
    run(&mut m, t0, 1, 1..=2, &[scope_a()]);
    let two = m.ring_bytes(&scope_a());
    assert!(two > 0);
    // a cap of exactly two views holds two
    let cfg = BaselineConfig {
        ring_bytes: two,
        ..BaselineConfig::default()
    };
    let mut b = Baseline::new(&KEY, EPOCH, cfg.clone());
    run(&mut b, t0, 1, 1..=2, &[scope_a()]);
    assert_eq!(b.retained(&scope_a()), Some((1, 2)));
    run(&mut b, t0, 1, 3..=3, &[scope_a()]);
    assert_eq!(b.retained(&scope_a()), Some((2, 3)));
    assert!(b.ring_bytes(&scope_a()) <= two);
    // one byte less than two views: the second push already evicts the first
    let mut c = Baseline::new(
        &KEY,
        EPOCH,
        BaselineConfig {
            ring_bytes: two - 1,
            ..cfg
        },
    );
    run(&mut c, t0, 1, 1..=2, &[scope_a()]);
    assert_eq!(c.retained(&scope_a()), Some((2, 2)));
    // the cursor behind the evicted entry resets as expired
    assert_eq!(
        c.resume(&scope_a(), Some(&c.cursor(&scope_a(), 1))),
        Resume::Reset(ResetReason::Expired)
    );
}

#[test]
fn ct_tel_35_a_pinned_cursor_vector() {
    // key 0x42 * 32, epoch 0x0102030405060708, tenant 0x01 * 16, namespace 0x0a * 16, seq 9; expected text from
    // python3: hmac.new(key, t + n + epoch_be, sha256).digest()[:8], urlsafe_b64encode(epoch_be + seq_be + tag)
    assert_eq!(
        baseline().cursor(&scope_a(), 9),
        "c1.AQIDBAUGBwgAAAAAAAAACULqyX2mIROq"
    );
}

#[test]
fn ct_tel_35_tenancy_scope_b_presenting_scope_a_cursor_resets_and_a_resumes() {
    let t0 = Instant::now();
    let mut b = baseline();
    // A has entries; B has none yet
    run(&mut b, t0, 1, 1..=3, &[scope_a()]);
    let a_cursor = b.cursor(&scope_a(), 1);
    // DENY: B with A's cursor and no ring of its own
    assert_eq!(
        b.resume(&scope_b(), Some(&a_cursor)),
        Resume::Reset(ResetReason::SnapshotRequired)
    );
    // now both scopes have entries
    run(&mut b, t0, 1, 4..=6, &[scope_a(), scope_b()]);
    let a_cursor = b.cursor(&scope_a(), 4);
    // DENY: B presenting A's cursor resets and carries none of A's entries
    let denied = b.resume(&scope_b(), Some(&a_cursor));
    assert_eq!(denied, Resume::Reset(ResetReason::SnapshotRequired));
    // PRESERVE: A resumes with its own entries, which carry only A's producers
    let (_, views, _) = resumed(b.resume(&scope_a(), Some(&a_cursor)));
    assert_eq!(seqs(&views), [4, 5, 6]);
    let a_producer = producer(C1, &scope_a());
    assert!(
        views
            .iter()
            .all(|v| v.edges.iter().all(|e| e.producer == a_producer))
    );
    // and B's own view never holds A's edges
    let (_, b_views, _) = resumed(b.resume(&scope_b(), None));
    assert_eq!(seqs(&b_views), [4, 5, 6]);
    assert!(
        b_views
            .iter()
            .all(|v| v.edges.iter().all(|e| e.producer != a_producer))
    );
}
