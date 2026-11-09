//! `nv-stx-identity`: service identity, mTLS, AttestationProvider, AdmissionPolicy, EndpointIdentity and the nvid/1 codec (SEAM-13).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-13-service-identity.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-13-service-identity.md`).
pub const SEAM_VERSION: &str = "1.0";

// SEAM-16 INV-EXT-82: no hardware attestation format is implemented here (since SEAM-13 0.25); the vendor parsers
// live in the attestation providers `providers/attest-tpm` and `providers/attest-bf3`, reached through
// `attest::FormatProvider`.
#[cfg(feature = "verifier")]
pub mod attest;
pub mod cert;
pub mod claims;
pub mod decision;
pub mod evidence;
pub mod floors;
pub mod keystore;
pub mod names;
pub mod node;
pub mod peer_binding;
pub mod policy;
#[cfg(test)]
mod registry_check;
pub mod revocation;
pub mod service_peer;
/// Signing use `authz-assertion`: the `KmsAdminAssertion` signer check (§3.19.1, INV-ID-49, CT-ID-52).
pub mod signing;
// WP-D3-17 B3 (q74 (c)): the agent.svcadmit.local codec, shared by nv-stx-agent and its supervised services
pub mod svcadmit;
pub mod tls;
pub mod verifier_rpc;
