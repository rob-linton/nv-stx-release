//! D36 rule (a), the guard for `pipeline::stage`: the runner allocates nothing per item. Two chained stages run on a
//! `current_thread` runtime with `nv-stx-alloc-count` as this binary's allocator. A run of 10,000 items must allocate
//! no more than a run of 1,000: the fixed cost (tasks, channels, the shared receiver) is the same, and anything per
//! item would show as growth.
//!
//! Items are `u64` positions standing in for pooled buffer leases. Moving them allocates nothing, so every allocation
//! counted is the runner's or the channel's.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_object_io::pipeline::meter::StageMeter;
use nv_stx_object_io::pipeline::stage::{channel, spawn_stage};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn run(items: u64) -> u64 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime (harness)");
    let (_, stats) = count(|| {
        rt.block_on(async {
            let (in_tx, in_rx) = channel::<u64>(16);
            let (mid_tx, mid_rx) = channel::<u64>(16);
            let (out_tx, mut out_rx) = channel::<u64>(16);
            let a = spawn_stage(
                Arc::new(StageMeter::new("verify")),
                1,
                in_rx,
                mid_tx,
                |_| 4096,
                |x: u64| async move { Ok::<_, ()>(x) },
            );
            let b = spawn_stage(
                Arc::new(StageMeter::new("media")),
                1,
                mid_rx,
                out_tx,
                |_| 4096,
                |x: u64| async move { Ok::<_, ()>(x.wrapping_add(1)) },
            );
            let feeder = tokio::spawn(async move {
                for i in 0..items {
                    if in_tx.send(i).await.is_err() {
                        break;
                    }
                }
            });
            let mut n = 0u64;
            while out_rx.recv().await.is_some() {
                n += 1;
            }
            feeder.await.expect("feeder");
            assert!(a.await.expect("stage a").is_ok() && b.await.expect("stage b").is_ok());
            assert_eq!(n, items, "every item came through");
        });
    });
    stats.allocs + stats.reallocs
}

#[test]
fn the_stage_runner_allocates_nothing_per_item() {
    // positive control: the counting allocator is installed in this binary
    let (_, on) = count(|| Box::new(1u64));
    assert!(on.allocs >= 1, "harness: allocator not installed");
    // warm up once (lazy statics, first-use allocations), then compare a small and a large run
    run(1_000);
    let small = run(1_000);
    let large = run(10_000);
    assert!(small > 0, "harness: a run allocates its fixed set-up");
    assert!(
        large <= small,
        "allocations grew with item count: {small} for 1,000 items, {large} for 10,000"
    );
}
