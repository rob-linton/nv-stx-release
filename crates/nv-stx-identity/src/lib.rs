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
pub mod bootstrap;
pub mod cert;
pub mod claims;
pub mod decision;
/// P4 of the product data path: the interim `EndpointIdentity`, one namespace endpoint's certificate for `lb.s3`.
#[cfg(feature = "endpoint")]
pub mod endpoint;
pub mod evidence;
pub mod floors;
pub mod keystore;
// S5.4 P1 (WP-D4-04 task 0): the security-administrator approval of a new verifier member (INV-ID-40)
pub mod member_approval;
// P5 of the product data path (XO, 10 November 2026): storage's CP-019 meta-plane credential, checked against P2's bundle
pub mod meta_identity;
pub mod names;
pub mod node;
pub mod node_ref;
pub mod peer_binding;
pub mod policy;
#[cfg(test)]
mod registry_check;
pub mod revocation;
pub mod secrets;
// P2 of the product data path (XO GO, 10 November 2026): a service's identity from the signed §3.4 trust bundle, with no
// `bed-files` code
pub mod service_identity;
pub mod service_peer;
/// Signing use `authz-assertion`: the `KmsAdminAssertion` signer check (§3.19.1, INV-ID-49, CT-ID-52).
pub mod signing;
// WP-D3-17 B3 (q74 (c)): the agent.svcadmit.local codec, shared by nv-stx-agent and its supervised services
pub mod svcadmit;
pub mod tls;
/// The signed trust bundle (§3.4): the product trust root.
pub mod trust;
// S5.4 P3 (WP-D4-04 task 2): the root-signed artefact that founds the verifier journal on its first member (§3.17)
pub mod verifier_bootstrap;
pub mod verifier_rpc;
