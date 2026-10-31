//! `nv-stx-testkit`: evidence records, health gates, pairing helpers and golden loaders (SEAM-01).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md`.
//! The evidence contract (`RunRecord`, the five outcomes, health probes, the §3.20 classification rules) arrives
//! with WP-M0-03 task 1; until then `cargo xtask evidence validate` rejects run records instead of passing them.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.2";
