//! `nv-stx-kms-proto`: client <-> KMS wire messages, nvkms/1; module admin holds the KmsAdmin types (SEAM-15, admin SEAM-22).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-15-key-provider.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-15-key-provider.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod admin;
pub mod envelope;
pub mod frame;
pub mod keyref;
pub mod lease_types;
pub mod messages;
pub mod registry;
pub mod retire;
pub mod wrap_context;
