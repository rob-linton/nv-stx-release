//! CT-EXT-43 (M0 measure), WP-M0-15 T5-02's zero-allocation half: a request for a bucket with no binding takes the
//! empty plan and allocates nothing (SEAM-16 INV-EXT-38). Since 0.14 the empty plan is the value `PlanRef::Empty`,
//! which shares no counter (INV-EXT-77). This binary installs the counting allocator (`nv-stx-alloc-count`, SEAM-01
//! 0.18, CT-WS-56) and counts on the test thread; counts are per thread.
//!
//! - **Harness gate:** a positive control (a 4096-byte `Vec` counts ≥ 1 allocation and ≥ 4096 bytes) runs before the
//!   first measured call and after the last, so an allocator that is not installed, or counting that is off, fails the
//!   test instead of reading as zero.
//! - **DENY (no allocation):** 10 000 cached lookups for an unbound bucket allocate 0 times, reallocate 0 times and
//!   use 0 bytes.
//! - **PRESERVE (the path did its work):** every lookup returns `PlanRef::Empty`, with no steps.
//! - **Paired positive (the counter sees this path):** the first lookup of a bound bucket builds and allocates its
//!   plan, so a zero on the empty path cannot be blindness.
//! - **CT-EXT-85 (0.15):** the zero-plugin host's W1 plan plus W6 guard G5 allocate nothing over 10 000 writes.
//!
//! The timing half of CT-EXT-43 (≤ 1 µs p99 added, and since 0.14 under concurrency) is `examples/hook_overhead.rs`
//! M3 and M3c (card-U; builder runs are builder evidence only), not this test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)] // test code; prints a recorded count

use std::hint::black_box;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_extension::resolver::{DEFAULT_CAPACITY, PlanCache, PlanRef, PlanStep};
use nv_stx_extension::zero_plugin::{zero_plugin_check_pipeline, zero_plugin_plan};
use nv_stx_extension_api::hooks::{FailurePolicy, HookId};
use nv_stx_extension_api::plan::PlanOperation;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const CALLS: usize = 10_000;

/// The harness gate: counting is on, and this binary's allocator is the counting one.
fn control() {
    let (v, s) = count(|| vec![0u8; 4096]);
    assert!(
        s.allocs >= 1 && s.bytes >= 4096,
        "harness: the counting allocator is not live ({s:?})"
    );
    drop(v);
}

#[test]
fn ct_ext_43_an_unbound_bucket_takes_the_empty_plan_and_allocates_nothing() {
    let cache: PlanCache<u64, u32> = PlanCache::new(DEFAULT_CAPACITY);
    // the bucket's first lookup builds no plan; this thread's map entry may allocate on growth, which INV-EXT-38
    // does not forbid, so it is printed, not asserted
    let (first, s_first) = count(|| cache.get_or_build(&7, Vec::new).unwrap());
    assert_eq!(first, PlanRef::Empty, "no plan is built per unbound bucket");
    println!("first lookup of an unbound bucket (thread map insert): {s_first:?}");

    control();
    let mut same = 0usize;
    let ((), s) = count(|| {
        for _ in 0..CALLS {
            let plan = cache.get_or_build(black_box(&7), Vec::new).unwrap();
            if plan == PlanRef::Empty && plan.steps().is_empty() {
                same += 1;
            }
            black_box(&plan);
        }
    });
    control();
    // PRESERVE: every request took the empty plan
    assert_eq!(same, CALLS);
    // DENY: and none of them allocated
    assert_eq!(
        (s.allocs, s.reallocs, s.bytes),
        (0, 0, 0),
        "the empty-plan path allocated over {CALLS} requests: {s:?}"
    );
}

/// CT-EXT-85 (SEAM-16 0.15): on a zero-plugin node, the W1 plan and the W6 guard G5 together allocate nothing.
#[test]
fn ct_ext_85_the_zero_plugin_plan_and_g5_allocate_nothing() {
    control();
    let mut passed = 0usize;
    let ((), s) = count(|| {
        for i in 0..CALLS {
            let op = PlanOperation::ALL[i % PlanOperation::ALL.len()];
            let plan = zero_plugin_plan(black_box(op));
            if plan.is_empty() && zero_plugin_check_pipeline(black_box(&plan)).is_ok() {
                passed += 1;
            }
            black_box(&plan);
        }
    });
    control();
    // PRESERVE: every write planned no hook and passed G5
    assert_eq!(passed, CALLS);
    // DENY: and none of them allocated
    assert_eq!(
        (s.allocs, s.reallocs, s.bytes),
        (0, 0, 0),
        "the zero-plugin W1 plan + G5 allocated over {CALLS} writes: {s:?}"
    );
}

#[test]
fn ct_ext_43_paired_positive_a_bound_bucket_builds_and_allocates_its_plan() {
    let cache: PlanCache<u64, u32> = PlanCache::new(DEFAULT_CAPACITY);
    control();
    let step = PlanStep {
        hook: HookId::from_name("put.admit").unwrap(),
        binding: 1u32,
        required: true,
        failure: FailurePolicy::Deny,
    };
    let (plan, s) = count(|| cache.get_or_build(&9, || vec![step]).unwrap());
    control();
    assert!(!plan.is_empty());
    assert!(matches!(plan, PlanRef::Bound(_)));
    assert!(
        s.allocs >= 1,
        "a bound bucket's plan is built and allocated, so the counter sees this path: {s:?}"
    );
}
