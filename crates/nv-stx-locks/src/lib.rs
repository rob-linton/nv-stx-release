//! `nv-stx-locks`: writer locks, retention, fencing, TrustedTime and FreshnessProvider (SEAM-06).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-06-locking-fencing.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-06-locking-fencing.md`).
pub const SEAM_VERSION: &str = "0.1";
