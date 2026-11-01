//! `nv-stx-encoded-store`: EncodedStore and ProtectionProvider (SEAM-04).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-04-persistence-format.md`.
//! Bodies arrive with the work packages that own this crate; `pool` carries the §3.2 discovery types (WP-M0-12).
#![forbid(unsafe_code)]

pub mod pool;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-04-persistence-format.md`).
pub const SEAM_VERSION: &str = "0.7";
