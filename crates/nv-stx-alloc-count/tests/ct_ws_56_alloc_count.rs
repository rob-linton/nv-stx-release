//! CT-WS-56 (SEAM-01 0.18): the test-only counting allocator counts the calling thread's allocations, and only those.
//!
//! - PRESERVE: a 4096-byte `Vec` counts at least one allocation and 4096 bytes; a growing `Vec` counts a
//!   reallocation. These also serve as the positive control that the allocator is installed, so the zero cases
//!   below cannot pass vacuously.
//! - DENY: a closure that does not allocate counts 0; another thread's allocations are not counted; an inner
//!   `count` reports only its own allocations; a panic inside `count` neither leaves counting on nor loses the outer
//!   scope's totals.

use nv_stx_alloc_count::{AllocStats, CountingAlloc, count};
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
