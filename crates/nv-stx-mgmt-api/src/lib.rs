//! `nv-stx-mgmt-api`: management and /dev/v1 API types, OpenAPI generation and the generated client (SEAM-17).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-17-management-api.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

#[cfg(feature = "dev")]
pub mod dev;
pub mod upgrade;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-17-management-api.md`).
pub const SEAM_VERSION: &str = "0.8";
