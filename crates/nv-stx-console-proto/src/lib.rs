//! `nv-stx-console-proto`: card <-> console channel, registration and distribution messages (SEAM-23).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-23-console-distribution.md`.
//! Bodies arrive with the work packages that own this crate. WP-D0-09 slice 1 adds [`binding`] (the `0x8021`
//! `ConsoleBinding` and `0x8023` console-claim payloads, §3.5.1) and [`action_groups`] (§3.5.3).
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod action_groups;
pub mod binding;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-23-console-distribution.md`).
pub const SEAM_VERSION: &str = "1.0";
