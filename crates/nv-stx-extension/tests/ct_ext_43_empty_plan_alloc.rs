//! CT-EXT-43 (M0 measure), WP-M0-15 T5-02's zero-allocation half: a request for a bucket with no binding takes the
//! cached shared empty plan and allocates nothing (SEAM-16 INV-EXT-38). This binary installs the counting allocator
//! (`nv-stx-alloc-count`, SEAM-01 0.18, CT-WS-56) and counts on the test thread; counts are per thread.
//!
//! - **Harness gate:** a positive control (a 4096-byte `Vec` counts ≥ 1 allocation and ≥ 4096 bytes) runs before the
//!   first measured call and after the last, so an allocator that is not installed, or counting that is off, fails the
//!   test instead of reading as zero.
//! - **DENY (no allocation):** 10 000 cached lookups for an unbound bucket allocate 0 times, reallocate 0 times and
//!   use 0 bytes.
//! - **PRESERVE (the path did its work):** every lookup returns the shared empty plan (`Arc::ptr_eq`), which is empty.
//! - **Paired positive (the counter sees this path):** the first lookup of a bound bucket builds and allocates its
//!   plan, so a zero on the empty path cannot be blindness.
//!
//! The timing half of CT-EXT-43 (≤ 1 µs p99 added) is card-U (`examples/hook_overhead.rs` M3), not this test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)] // test code; prints a recorded count

use std::hint::black_box;
use std::sync::Arc;

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_extension::resolver::{DEFAULT_CAPACITY, PlanCache, PlanStep};
use nv_stx_extension_api::hooks::{FailurePolicy, HookId};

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
fn ct_ext_43_an_unbound_bucket_takes_the_shared_empty_plan_and_allocates_nothing() {
    let mut cache: PlanCache<u64, u32> = PlanCache::new(DEFAULT_CAPACITY);
    let shared = cache.empty_plan();
    // the bucket's first lookup builds no plan (its key maps to the shared one); the map insert may allocate on
    // growth, which INV-EXT-38 does not forbid, so it is printed, not asserted
    let (first, s_first) = count(|| cache.get_or_build(&7, Vec::new).unwrap());
    assert!(
        Arc::ptr_eq(&first, &shared),
        "no plan is built per unbound bucket"
    );
    println!("first lookup of an unbound bucket (map insert): {s_first:?}");
    drop(first);

    control();
    let mut same = 0usize;
    let ((), s) = count(|| {
        for _ in 0..CALLS {
            let plan = cache.get_or_build(black_box(&7), Vec::new).unwrap();
            if Arc::ptr_eq(&plan, &shared) && plan.is_empty() {
                same += 1;
            }
            black_box(&plan);
        }
    });
    control();
    // PRESERVE: every request took the shared empty plan
    assert_eq!(same, CALLS);
    // DENY: and none of them allocated
    assert_eq!(
        (s.allocs, s.reallocs, s.bytes),
        (0, 0, 0),
        "the empty-plan path allocated over {CALLS} requests: {s:?}"
    );
}

#[test]
fn ct_ext_43_paired_positive_a_bound_bucket_builds_and_allocates_its_plan() {
    let mut cache: PlanCache<u64, u32> = PlanCache::new(DEFAULT_CAPACITY);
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
    assert!(!Arc::ptr_eq(&plan, &cache.empty_plan()));
    assert!(
        s.allocs >= 1,
        "a bound bucket's plan is built and allocated, so the counter sees this path: {s:?}"
    );
}
