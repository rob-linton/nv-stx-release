//! `nv-stx-package`: artifact container, digests, signature envelope, manifest types and PackageVerifier (SEAM-19, SEAM-16).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-19-deployment-runtime.md` and `PLANS/architecture/seams/SEAM-16-plugin-extension.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-19-deployment-runtime.md`).
pub const SEAM_VERSION: &str = "0.3";

/// Every seam this crate owns, with the document version it implements (SEAM-01 §3.8).
pub const SEAM_VERSIONS: &[(&str, &str)] = &[("SEAM-16", "0.2"), ("SEAM-19", "0.3")];
