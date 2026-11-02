//! D36 rule (a) for `pipeline::export`: a tick of the stage-line exporter allocates nothing. The ticker writes three
//! canonical lines per tick into a sink that discards them; 1,000 ticks must allocate no more than 100 do, because the
//! lines and the buffer are built once and reused (only `StageLineTicker::new` allocates).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_object_io::pipeline::export::{StageLineTicker, StageSource};
use nv_stx_telemetry::stage::{RunLabel, Stage, StageMeter};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn ticks(n: u64) -> u64 {
    let sources: Vec<StageSource> = [Stage::Stage, Stage::Durability, Stage::Publish]
        .into_iter()
        .map(|stage| StageSource {
            stage,
            concurrency: NonZeroU32::new(4).unwrap(),
            meter: Arc::new(StageMeter::new()),
        })
        .collect();
    let mut ticker = StageLineTicker::new(&RunLabel::new("alloc").unwrap(), sources.clone());
    let mut sink = io::sink();
    let (_, stats) = count(|| {
        for t in 0..n {
            // the meters move between ticks, so every line's numbers change
            sources[1]
                .meter
                .record_batch(1 << 20, 1, Duration::from_micros(t));
            ticker.tick(t * 1_000_000, &mut sink).unwrap();
        }
    });
    stats.allocs + stats.reallocs
}

#[test]
fn a_tick_allocates_nothing() {
    // positive control: the counting allocator is installed in this binary
    let (_, on) = count(|| Box::new(1u64));
    assert!(on.allocs >= 1, "harness: allocator not installed");
    let small = ticks(100);
    let large = ticks(1_000);
    assert!(
        large <= small,
        "allocations grew with tick count: {small} for 100 ticks, {large} for 1,000"
    );
    assert_eq!(large, 0, "a tick allocates nothing at all");
}
