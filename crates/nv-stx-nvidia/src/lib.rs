//! `nv-stx-nvidia`: safe wrappers over nv-stx-nvidia-sys and capability discovery (SEAM-10).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-10-native-ffi.md`.
//! Bodies arrive with the work packages that own this crate.
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-10-native-ffi.md`).
pub const SEAM_VERSION: &str = "0.1";

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod ffi;
