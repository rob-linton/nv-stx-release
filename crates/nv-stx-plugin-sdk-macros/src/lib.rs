//! `nv-stx-plugin-sdk-macros`: #[hook(...)] and registration proc macros (SEAM-16).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-16-plugin-extension.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
// A proc-macro crate may export only macros, so the constant is private here (read by `cargo xtask check-seams`).
#[allow(dead_code)]
const SEAM_VERSION: &str = "0.2";
