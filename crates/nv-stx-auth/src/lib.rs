//! `nv-stx-auth`: broker, principals, LocalAccountAuthenticator, AuthenticationProvider, AuthorizationEvaluator and scoped capabilities (SEAM-14).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-14-authn-authz.md`.
//! Bodies arrive with the work packages that own this crate; so far `guard` (§3.12, the re-exported guard types),
//! `action` (§3.9, the re-exported `ActionId`), `s3cred` (§3.8, the `CredentialAuthority` and SigV4 key derivation,
//! with `s3cred::seal` for dev-only sealed test credentials; WP-D0-17 slice 1), `error` (§3.1, `AuthError`) and
//! `local` (§3.4, the Argon2id password policy and `LocalAccountAuthenticator::verify`; WP-D0-05 slice S3a) and
//! `decision` (§3.11, the authorization-provider trait and the zero-provider `OwnerOnlyEvaluator`; 0.14), and
//! `token`, `realm` and `session` (§3.7, opaque tokens, the session `Audience` and node-scope sessions; WP-D0-05
//! slice S3c), and `node::bootstrap` (§3.19, the node activation claim consumed once; WP-D0-05 slice S3d), and
//! `windows` (§3.14, the Windows descriptor types and lossless self-relative codec; 0.23, WP-D3-07 S1), and
//! `assertion` (§3.20.1, the `KmsAdminAssertion` payload codec and payload checks; WP-D3-14 task 6 slice 3a).
#![forbid(unsafe_code)]

pub mod action;
pub mod assertion;
pub mod authz_evaluate;
pub mod capability;
/// The action and built-in role catalogues (SEAM-14 §3.9), hand-written until codegen (S4.7 S1, WP-D3-07).
pub mod catalogue;
pub mod cluster_session;
pub mod decision;
pub mod ed25519;
pub mod error;
pub mod guard;
pub mod local;
pub mod node;
/// The `nv-stx.authn.v1` provider family bodies and the `ref-keypair` mechanism's crypto (SEAM-14 §3.6; WP-D3-07 4a).
pub mod provider;
/// Role bindings, the delegation check (SEAM-14 §3.9; CT-AUZ-15) and the effective permission (S4.7 S1).
pub mod rbac;
pub mod realm;
pub mod s3cred;
pub mod session;
pub mod token;
pub mod windows;

pub use error::AuthError;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-14-authn-authz.md`).
pub const SEAM_VERSION: &str = "1.0";
