//! `nv-stx-testkit`: evidence records, health gates, pairing helpers and golden loaders (SEAM-01).
//!
//! Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md` §3.19-§3.20. [`evidence`] holds the run record
//! `nv-stx.evidence.run.v1`, the five outcomes, the `HealthProbe` trait and the §3.20 classification rules that
//! `cargo xtask evidence validate` applies (WP-M0-03 task 1); [`guard`] the `card-guard` rules (task 3); [`runner`]
//! the driver-side runner (task 5); [`publish`] evidence publication (task 6); [`secrets`] the deny patterns shared
//! with `cargo xtask check-secrets`; [`native_absence`] the CT-FFI-11 oracle (no shim, vendor library, pinned
//! memory or device context in a process); [`alloc_count`] the test-only counting allocator (SEAM-01 0.18,
//! CT-WS-56), the crate's only `unsafe`.
#![deny(unsafe_code)]

/// The build record (`nv-stx.workspace.build-record.v1`): since SEAM-01 0.15 it lives in the one build pipeline,
/// `nv-stx-build::record` (INV-WS-56), and this path re-exports it unchanged.
pub use nv_stx_build::record as build_record;
#[allow(unsafe_code)]
pub mod alloc_count;
pub mod evidence;
pub mod guard;
pub mod native_absence;
pub mod publish;
pub mod runner;
pub mod secrets;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.18";
