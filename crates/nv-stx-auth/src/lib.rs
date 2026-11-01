//! `nv-stx-auth`: broker, principals, LocalAccountAuthenticator, AuthenticationProvider, AuthorizationEvaluator and scoped capabilities (SEAM-14).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-14-authn-authz.md`.
//! Bodies arrive with the work packages that own this crate; so far `guard` (§3.12, the re-exported guard types).
#![forbid(unsafe_code)]

pub mod guard;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-14-authn-authz.md`).
pub const SEAM_VERSION: &str = "0.4";
