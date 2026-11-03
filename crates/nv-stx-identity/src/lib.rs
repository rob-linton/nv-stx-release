//! `nv-stx-identity`: service identity, mTLS, AttestationProvider, AdmissionPolicy, EndpointIdentity and the nvid/1 codec (SEAM-13).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-13-service-identity.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-13-service-identity.md`).
pub const SEAM_VERSION: &str = "0.23";

#[cfg(feature = "verifier")]
pub mod attest;
#[cfg(feature = "verify-bf3")]
pub mod bf3;
pub mod cert;
pub mod claims;
pub mod decision;
pub mod evidence;
pub mod keystore;
pub mod names;
pub mod node;
pub mod peer_binding;
pub mod policy;
#[cfg(test)]
mod registry_check;
pub mod tls;
#[cfg(feature = "verify-tpm")]
pub mod tpm2;
