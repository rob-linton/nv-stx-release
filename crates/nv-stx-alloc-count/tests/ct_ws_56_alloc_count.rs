//! CT-WS-56 (SEAM-01 0.18): the test-only counting allocator counts the calling thread's allocations, and only those.
//!
//! - PRESERVE: a 4096-byte `Vec` counts at least one allocation and 4096 bytes; a growing `Vec` counts a
//!   reallocation. These also serve as the positive control that the allocator is installed, so the zero cases
//!   below cannot pass vacuously.
//! - DENY: a closure that does not allocate counts 0; another thread's allocations are not counted; an inner
//!   `count` reports only its own allocations; a panic inside `count` neither leaves counting on nor loses the outer
//!   scope's totals.

use nv_stx_alloc_count::{AllocStats, CountingAlloc, attribute, count};
use std::hint::black_box;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

#[test]
fn ct_ws_56_counts_an_allocation_and_its_bytes() {
    let (v, s) = count(|| black_box(Vec::<u8>::with_capacity(4096)));
    assert!(v.capacity() >= 4096);
    assert!(s.allocs >= 1, "allocation not counted: {s:?}");
    assert!(s.bytes >= 4096, "bytes not counted: {s:?}");
}

#[test]
fn ct_ws_56_counts_a_reallocation() {
    let mut v: Vec<u64> = Vec::with_capacity(1);
    v.push(1);
    let ((), s) = count(|| {
        for i in 0..1024 {
            v.push(black_box(i));
        }
    });
    assert!(s.reallocs >= 1, "reallocation not counted: {s:?}");
    assert!(v.len() == 1025);
}

#[test]
fn ct_ws_56_a_non_allocating_closure_counts_zero() {
    // positive control in the same binary first: the allocator is installed
    let (_, on) = count(|| black_box(Box::new(7u64)));
    assert!(
        on.allocs >= 1,
        "positive control failed, allocator not installed: {on:?}"
    );
    let (r, s) = count(|| black_box(1u64) + black_box(2u64));
    assert_eq!(r, 3);
    assert_eq!(
        s,
        AllocStats::default(),
        "a non-allocating closure counted {s:?}"
    );
}

#[test]
fn ct_ws_56_another_threads_allocations_are_not_counted() {
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<usize>();
    let worker = std::thread::spawn(move || {
        go_rx.recv().ok();
        let mut total = 0;
        for i in 0..2000usize {
            total += black_box(vec![0u8; 64 + i]).len();
        }
        done_tx.send(total).ok();
    });
    let (total, s) = count(|| {
        go_tx.send(()).ok();
        done_rx.recv().unwrap_or(0)
    });
    worker.join().ok();
    assert!(total > 0, "harness: the worker did not run");
    // the channel itself may allocate on this thread, but never the worker's 2000 vectors
    assert!(
        s.allocs < 100,
        "another thread's allocations were counted: {s:?}"
    );
}

#[test]
fn ct_ws_56_nested_counts_are_scoped() {
    let ((inner, _keep), outer) = count(|| {
        let a = black_box(Box::new([0u8; 256]));
        let ((), inner) = count(|| {
            drop(black_box(Box::new([0u8; 512])));
        });
        (inner, a)
    });
    assert_eq!(inner.allocs, 1, "inner count: {inner:?}");
    assert!(
        inner.bytes >= 512 && inner.bytes < 768,
        "inner bytes: {inner:?}"
    );
    assert_eq!(
        outer.allocs, 2,
        "outer count includes the inner one: {outer:?}"
    );
    assert!(outer.bytes >= 768, "outer bytes: {outer:?}");
}

#[test]
fn ct_ws_56_a_panic_inside_count_restores_the_outer_scope() {
    // Many allocations before the panic, so losing them cannot be hidden by the panic machinery's own allocations.
    const BEFORE: u64 = 200;
    let ((), outer) = count(|| {
        for i in 0..BEFORE {
            drop(black_box(Box::new(i)));
        }
        let r = std::panic::catch_unwind(|| {
            count(|| {
                drop(black_box(Box::new(2u64)));
                panic!("inside count");
            })
        });
        assert!(r.is_err(), "harness: the closure did not panic");
        drop(black_box(Box::new(3u64)));
    });
    // the outer scope kept its own allocations from before the panic, plus the inner one and the one after it
    assert!(
        outer.allocs >= BEFORE + 2,
        "outer totals lost after a panic: {outer:?}"
    );
    // counting is switched off again outside every scope: a later count starts clean and counts only its own
    let ((), after) = count(|| drop(black_box(Box::new(4u64))));
    assert_eq!(after.allocs, 1, "state leaked after a panic: {after:?}");
}

// The peak (SEAM-01 0.59): the high-water mark of requested live bytes during the scope.

/// PRESERVE: alloc 4096, free, alloc 4096 is a peak of 4096 while the total stays 8192. DENY: a counter that drops
/// the dealloc decrement reports 8192 here, so the peak is not the total.
#[test]
fn ct_ws_56_peak_is_the_live_high_water_mark_not_the_total() {
    let ((), s) = count(|| {
        drop(black_box(Vec::<u8>::with_capacity(4096)));
        drop(black_box(Vec::<u8>::with_capacity(4096)));
    });
    assert_eq!(s.bytes, 8192, "total requested bytes: {s:?}");
    assert_eq!(s.peak_bytes, 4096, "peak of one live 4 KiB block: {s:?}");
    // two blocks live at once peak at their sum
    let ((), both) = count(|| {
        let a = black_box(Vec::<u8>::with_capacity(4096));
        let b = black_box(Vec::<u8>::with_capacity(4096));
        drop((a, b));
    });
    assert_eq!(both.peak_bytes, 8192, "two live 4 KiB blocks: {both:?}");
}

/// PRESERVE: a growing realloc counts the old and the new block together. DENY: a peak taken before the new size is
/// added (or after the old one is subtracted) reports only the new block or less.
#[test]
fn ct_ws_56_peak_counts_both_blocks_of_a_realloc() {
    let ((), s) = count(|| {
        let mut v = black_box(Vec::<u8>::with_capacity(1024));
        v.reserve_exact(65536);
        drop(black_box(v));
    });
    assert!(s.reallocs >= 1, "harness: no realloc happened: {s:?}");
    assert!(
        s.peak_bytes >= 1024 + 65536,
        "a realloc holds the old and the new block: {s:?}"
    );
}

/// PRESERVE: freeing 8 KiB the scope inherited, then allocating 4 KiB, peaks at 4096: an inherited free never
/// lowers the peak below what the scope itself reached.
#[test]
fn ct_ws_56_an_inherited_free_never_lowers_the_peak() {
    let inherited = black_box(Vec::<u8>::with_capacity(8192));
    let ((), s) = count(move || {
        drop(inherited);
        drop(black_box(Vec::<u8>::with_capacity(4096)));
    });
    assert_eq!(s.peak_bytes, 4096, "{s:?}");
}

/// PRESERVE: an inner scope's peak sits on top of the outer scope's live bytes: outer live 1 KiB and an inner peak of
/// 4 KiB give an outer peak of 5120.
#[test]
fn ct_ws_56_a_nested_peak_rolls_up_onto_the_outer_live_bytes() {
    let ((inner, _keep), outer) = count(|| {
        let keep = black_box(Vec::<u8>::with_capacity(1024));
        let ((), inner) = count(|| drop(black_box(Vec::<u8>::with_capacity(4096))));
        (inner, keep)
    });
    assert_eq!(inner.peak_bytes, 4096, "inner: {inner:?}");
    assert_eq!(outer.peak_bytes, 5120, "outer: {outer:?}");
}

// Attribution (SEAM-01 0.59): the peak split by owner.

/// PRESERVE: 4 KiB live outside `attribute` while 8 KiB is allocated and freed inside it split as 8192 attributed and
/// 4096 other, with a total peak of 12288, no attributed residue and no underflow. DENY: a counter that ignores the
/// mark charges everything to one side, so one side would read 0 or 12288.
#[test]
fn ct_ws_56_attribution_splits_the_peak_by_owner() {
    let ((), s) = count(|| {
        let keep = black_box(Vec::<u8>::with_capacity(4096));
        attribute(|| drop(black_box(Vec::<u8>::with_capacity(8192))));
        drop(keep);
    });
    assert_eq!(s.attributed_peak_bytes, 8192, "{s:?}");
    assert_eq!(s.other_peak_bytes, 4096, "{s:?}");
    assert_eq!(s.peak_bytes, 12288, "{s:?}");
    assert_eq!(s.attributed_live_bytes, 0, "{s:?}");
    assert_eq!(s.attribution_underflows, 0, "{s:?}");
}

/// DENY: a block that crosses sides is reported, so a split built on it reads as NO DATA. Allocated inside and freed
/// outside, it stays in `attributed_live_bytes`. Allocated outside and freed inside, it counts as an underflow.
#[test]
fn ct_ws_56_attribution_reports_a_block_that_crosses_sides() {
    let ((), out) = count(|| {
        let v = attribute(|| black_box(Vec::<u8>::with_capacity(2048)));
        drop(v);
    });
    assert_eq!(out.attributed_live_bytes, 2048, "freed outside: {out:?}");
    assert_eq!(out.attribution_underflows, 0, "{out:?}");
    let ((), inn) = count(|| {
        let v = black_box(Vec::<u8>::with_capacity(2048));
        attribute(move || drop(v));
    });
    assert_eq!(inn.attribution_underflows, 1, "freed inside: {inn:?}");
}

/// PRESERVE: a panic inside `attribute` restores the other side, and outside a `count` scope `attribute` only runs its
/// closure.
#[test]
fn ct_ws_56_attribution_survives_a_panic_and_needs_a_scope() {
    assert_eq!(attribute(|| black_box(7)), 7);
    let ((), s) = count(|| {
        let r = std::panic::catch_unwind(|| attribute(|| panic!("inside attribute")));
        assert!(r.is_err());
        drop(black_box(Vec::<u8>::with_capacity(1024)));
    });
    assert!(
        s.other_peak_bytes >= 1024,
        "the allocation after the panic is on the other side: {s:?}"
    );
}

/// PRESERVE: a nested scope's attributed peak rolls up onto the outer scope's attributed live bytes (1 KiB + 4 KiB).
#[test]
fn ct_ws_56_attribution_rolls_up_like_the_peak() {
    let ((inner, keep), outer) = count(|| {
        let keep = attribute(|| black_box(Vec::<u8>::with_capacity(1024)));
        let ((), inner) = count(|| attribute(|| drop(black_box(Vec::<u8>::with_capacity(4096)))));
        (inner, keep)
    });
    drop(keep);
    assert_eq!(inner.attributed_peak_bytes, 4096, "inner: {inner:?}");
    assert_eq!(outer.attributed_peak_bytes, 5120, "outer: {outer:?}");
}
