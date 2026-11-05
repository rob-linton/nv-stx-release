//! `nv-stx-alloc-count`: the test-only counting allocator (SEAM-01 0.18, CT-WS-56; D36 WP-D0-13 slice S0).
//!
//! [`CountingAlloc`] is a `GlobalAlloc` that delegates every call to `std::alloc::System` and counts, per thread,
//! the allocations made while [`count`] runs. Nothing is counted until a test or benchmark binary installs it as its
//! own allocator:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOC: nv_stx_alloc_count::CountingAlloc = nv_stx_alloc_count::CountingAlloc;
//!
//! let (_, stats) = nv_stx_alloc_count::count(|| encode_into(&mut buf));
//! assert_eq!(stats.allocs, 0);
//! ```
//!
//! A crate of its own so that the one `unsafe impl` stays in a single-purpose, opt-in crate and every other crate,
//! `nv-stx-testkit` included, keeps `#![forbid(unsafe_code)]`. It is T layer and reachable only as a
//! dev-dependency (`check-layers`), so no release artifact links it. The `unsafe` lives only in the allowlisted
//! module `counting` (SEAM-01 §3.10); this crate root denies it everywhere else.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod counting;

pub use counting::{AllocStats, CountingAlloc, attribute, count};
