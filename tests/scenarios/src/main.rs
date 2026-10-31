//! `nv-stx-scenarios`: real-card and multi-card scenario driver conventions (SEAM-01 §3.19).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md`.
//! Scenarios are never `#[test]` functions, so `cargo test --workspace` cannot report a vacuous pass for a missing
//! card. The driver arrives with WP-M0-03.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.3";

fn main() {}
