//! D36 rule (a) for `pipeline::read`: the read path allocates nothing per stream or per window once started. A run of
//! 1,000 streams of 8 windows must allocate no more than a run of 100: the fixed cost (the stream table with its slots,
//! reorder rings, output channels and credit semaphores, the stage tasks and channels) is the same in both, and
//! `open`, `submit`, `recv` and a stream's drop reuse it, so anything per stream or per window would show as growth.
//! Windows are `u64` positions standing in for pooled buffer leases.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_object_io::pipeline::read::{ReadConfig, start_read_path};
use nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn eight(_: &u64) -> u64 {
    8
}

fn streams(n: u64) -> u64 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime (harness)");
    let (_, stats) = count(|| {
        rt.block_on(async {
            let cfg = ReadConfig {
                read_workers: 2,
                verify_workers: 2,
                decode_workers: 2,
                depth: 16,
                max_streams: 4,
                readahead: 4,
                // supervised stages, as in service: the supervisors allocate nothing per window
                respawn: DEFAULT_RESPAWN,
            };
            let path = start_read_path::<u64, u64, u64, u64, u64, (), _, _, _, _, _, _>(
                cfg,
                eight,
                eight,
                eight,
                |w: u64| async move { Ok(w) },
                |w: u64| async move { Ok(w) },
                |w: u64| async move { Ok(w) },
                || (),
            );
            for s in 0..n {
                let mut st = path.open(s).unwrap();
                let mut got = 0u64;
                for i in 0..8u64 {
                    st.submit(i, i == 7).await.unwrap();
                    // keep the consumer moving so readahead 4 never blocks the submits
                    if i >= 3 {
                        got += st.recv().await.unwrap().unwrap();
                    }
                }
                while let Some(v) = st.recv().await {
                    got += v.unwrap();
                }
                assert_eq!(got, 28, "every window of stream {s} came back");
            }
        });
    });
    stats.allocs + stats.reallocs
}

#[test]
fn the_read_path_allocates_nothing_per_stream_or_window() {
    // positive control: the counting allocator is installed in this binary
    let (_, on) = count(|| Box::new(1u64));
    assert!(on.allocs >= 1, "harness: allocator not installed");
    // warm up once (lazy statics, first-use allocations), then compare a small and a large run
    streams(100);
    let small = streams(100);
    let large = streams(1_000);
    assert!(small > 0, "harness: a run allocates its fixed set-up");
    assert!(
        large <= small,
        "allocations grew with the stream count: {small} for 100 streams, {large} for 1,000"
    );
}
