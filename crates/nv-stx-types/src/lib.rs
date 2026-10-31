//! `nv-stx-types`: identities, RequestContext, profiles, generations and representation tags (SEAM-02).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-02-domain-model.md`.
//! Bodies arrive with the work packages that own this crate; so far `artifact` (§3.7b), `claims` (§3.7) and the
//! first `DomainError` variants (§6).
#![forbid(unsafe_code)]

pub mod artifact;
pub mod claims;
pub mod error;

pub use artifact::ArtifactDigest;
pub use claims::ClaimClass;
pub use error::DomainError;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-02-domain-model.md`).
pub const SEAM_VERSION: &str = "0.2";
