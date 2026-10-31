//! `nv-stx-nvidia-sys`: checked-in raw bindings and runtime loader for native/nvidia-shim (SEAM-10).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-10-native-ffi.md`.
//! Bodies arrive with the work packages that own this crate.
// SEAM-01 INV-WS-05: native boundary crate; every module is allowlisted (schemas/workspace/unsafe-allowlist.toml).
// Every unsafe block needs a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime (INV-WS-04).
#![allow(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-10-native-ffi.md`).
pub const SEAM_VERSION: &str = "0.1";
