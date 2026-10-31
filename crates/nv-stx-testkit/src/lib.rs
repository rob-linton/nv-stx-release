//! `nv-stx-testkit`: evidence records, health gates, pairing helpers and golden loaders (SEAM-01).
//!
//! Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md` §3.19-§3.20. [`evidence`] holds the run record
//! `nv-stx.evidence.run.v1`, the five outcomes, the `HealthProbe` trait and the §3.20 classification rules that
//! `cargo xtask evidence validate` applies (WP-M0-03 task 1). Health probes, the card-side guard and the runner
//! follow in later WP-M0-03 tasks and build on these types.
#![forbid(unsafe_code)]

pub mod evidence;
pub mod guard;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.3";
