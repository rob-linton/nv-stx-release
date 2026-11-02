//! CT-TEL-60 (5): after its first emit, `LineEmitter::emit` allocates nothing (SEAM-18 §3.12.1 "The emitter", 0.10).
//!
//! This binary installs `nv-stx-alloc-count` as its allocator (SEAM-01 0.18, CT-WS-56). The emitter keeps one line
//! per stage and updates it in place, and the caller reuses its `String`, so a 1 Hz exporter costs nothing per tick
//! once running. A positive control proves the counter sees allocations in this binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_telemetry::stage::{LineEmitter, RunLabel, Stage, StageMeter};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

#[test]
fn ct_tel_60_emitter_allocates_nothing_after_the_first_emit() {
    // positive control: the counting allocator is installed in this binary
    let (v, control) = count(|| Vec::<u8>::with_capacity(64));
    drop(v);
    assert!(
        control.allocs > 0,
        "harness: the counting allocator is not installed"
    );

    let stages: Vec<(Stage, Arc<StageMeter>, NonZeroU32)> =
        [Stage::Stage, Stage::Durability, Stage::Publish]
            .into_iter()
            .map(|s| (s, Arc::new(StageMeter::new()), NonZeroU32::new(4).unwrap()))
            .collect();
    let meters: Vec<Arc<StageMeter>> = stages.iter().map(|(_, m, _)| m.clone()).collect();
    let mut e = LineEmitter::new(RunLabel::new("t1-alloc").unwrap(), stages).unwrap();
    let mut out = String::new();
    // the first emit may allocate; then `out`, the caller's buffer, is given room for the longest line set, since its
    // growth (seq and t_ns gain digits) is the caller's cost, not the emitter's
    for m in &meters {
        m.record_batch(u64::MAX / 4, u64::MAX / 4, Duration::from_secs(1_000_000));
    }
    e.emit(1, &mut out).unwrap();
    out.reserve(4 * out.len());
    let (_, stats) = count(|| {
        for t in 2..1_002u64 {
            for m in &meters {
                m.record(1, Duration::from_nanos(1));
            }
            out.clear();
            e.emit(t, &mut out).unwrap();
        }
    });
    assert_eq!(stats.allocs, 0, "1,000 emits after the first allocated");
    assert_eq!(out.lines().count(), 3);
}
