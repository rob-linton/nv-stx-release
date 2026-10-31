//! `nv-stx-plugin-sdk`: author-facing safe plugin SDK (SEAM-16).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-16-plugin-extension.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "0.2";

pub mod decision;

/// What plugin authors import.
pub mod prelude {
    pub use crate::decision::{Decision, Reason};
}
