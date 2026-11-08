//! `nv-stx-provider-sdk`: published facade for privileged providers and deterministic doubles (SEAM-16).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-16-plugin-extension.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod activation;
pub mod nvpv;
