//! `nv-stx-format`: on-disk record, segment and manifest codecs; pure, no I/O (SEAM-04).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-04-persistence-format.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-04-persistence-format.md`).
pub const SEAM_VERSION: &str = "0.1";
