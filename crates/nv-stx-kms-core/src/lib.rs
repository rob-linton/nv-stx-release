//! `nv-stx-kms-core`: key hierarchy, state store, policy, recovery and custody (SEAM-22).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-22-kms-service.md`.
//! Bodies arrive with the work packages that own this crate.
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-22-kms-service.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod admin;
pub mod authority;
pub mod backup;
pub mod consensus;
pub mod destroy;
pub mod hierarchy;
pub mod lease_cbe;
pub mod policy;
pub mod seal;
pub mod state;

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod secret_memory;

/// KMS adapter custody contract (`CustodyProvider`, `ProviderOperation`, `CustodyCapabilities`); the only module
/// `nv-stx-cp-022-kms-adapters` may use through the `layers.toml` `[kms-providers]` edge (SEAM-22 §3.17).
pub mod custody;
