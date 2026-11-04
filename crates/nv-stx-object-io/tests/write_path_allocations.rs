//! D36 rule (a), the guard for `pipeline::{durable, write}`: the write path allocates nothing per object or per
//! batch once running. The whole path (stage, group-commit durability stage with its linger timer, publish, acks)
//! runs on a `current_thread` runtime with `nv-stx-alloc-count` as this binary's allocator. A run of 10,000 objects
//! (1,250 batches) must allocate no more than a run of 1,000 (125 batches): the fixed cost (tasks, channels, the first
//! batch buffers) is the same, and anything per object or per batch would show as growth. The batch buffer recycling
//! (`Batcher::recycle`) is what keeps the per-batch cost at zero.
//!
//! Objects are `u64` positions standing in for pooled buffer leases, and the stage functions do no work, so every
//! allocation counted is the path's own.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_object_io::pipeline::batch::Batch;
use nv_stx_object_io::pipeline::durable::BatchLimits;
use nv_stx_object_io::pipeline::failstop::FailStopToken;
use nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN;
use nv_stx_object_io::pipeline::write::{Staged, WriteConfig, start_write_path};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn bytes(_: &u64) -> u64 {
    4096
}

fn key(s: &u64) -> u64 {
    *s
}

fn run(objects: u64) -> u64 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime (harness)");
    let (_, stats) = count(|| {
        rt.block_on(async {
            let cfg = WriteConfig {
                stage_workers: 2,
                publish_workers: 2,
                depth: 16,
                batch: BatchLimits {
                    max_items: 8,
                    max_bytes: u64::MAX,
                    linger: Duration::from_millis(50),
                },
                // supervised stages, as in service: the supervisors and the per-object tickets allocate nothing
                respawn: DEFAULT_RESPAWN,
                // every stage wrapped (M3): with a zero-sized guard the wrapper itself allocates nothing per object
                // (a real opener boxes its guard once per poll, lane nv-stx's accepted cost)
                fail_stop: |_| FailStopToken::new(()),
                fail_stop_stages: true,
            };
            let path = start_write_path(
                cfg,
                bytes,
                key,
                |i: u64| async move { Ok::<u64, ()>(i) },
                |b: Batch<Staged<u64, u64, u64, ()>>| async move { (b, Ok(())) },
                |s: u64| async move { Ok::<u64, ()>(s) },
                |_, _| (),
            );
            // the acks are read through the reader that also watches health (M2): it allocates nothing per ack
            let mut path = path.into_parts();
            let input = path.input.clone();
            drop(path.input);
            let feeder = tokio::spawn(async move {
                for i in 0..objects {
                    if input.send(i).await.is_err() {
                        break;
                    }
                }
            });
            let mut ok = 0u64;
            while let Some(a) = path.acks.next().await {
                let a = a.expect("a healthy path never reports PathDown");
                assert!(a.result.is_ok());
                ok += 1;
            }
            feeder.await.expect("feeder");
            path.tasks.join().await;
            assert_eq!(ok, objects, "every object was acknowledged");
        });
    });
    stats.allocs + stats.reallocs
}

#[test]
fn the_write_path_allocates_nothing_per_object_or_batch() {
    // positive control: the counting allocator is installed in this binary
    let (_, on) = count(|| Box::new(1u64));
    assert!(on.allocs >= 1, "harness: allocator not installed");
    run(1_000);
    let small = run(1_000);
    let large = run(10_000);
    assert!(small > 0, "harness: a run allocates its fixed set-up");
    assert!(
        large <= small,
        "allocations grew with object count: {small} for 1,000 objects, {large} for 10,000"
    );
}
