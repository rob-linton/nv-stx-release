//! `nv-stx-billing`: meter definitions, metering-evidence records, ledger and rating identities (SEAM-25).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-25-billing-metering.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-25-billing-metering.md`).
pub const SEAM_VERSION: &str = "0.1";
