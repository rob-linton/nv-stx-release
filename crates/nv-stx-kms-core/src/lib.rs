//! `nv-stx-kms-core`: key hierarchy, state store, policy, recovery and custody (SEAM-22).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-22-kms-service.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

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

/// The locked, non-dumpable secret arena (SEAM-22 §3.1 `secret_memory`, INV-KMS-31; SEAM-15 INV-KEY-12, §3.16).
///
/// Its implementation moved to `nv-stx-secret-mem` (SEAM-15 OD-KEY-07 interim ruling (b), M0 freeze 6 November 2026),
/// one reviewed arena shared with `nv-stx-kms-client`, and with it this crate's only `unsafe`. This module keeps the
/// paths its callers use; the share-descriptor read stays crate-private, as it was.
pub mod secret_memory {
    pub use nv_stx_secret_mem::{ArenaError, SecretArena, SecretSlot};
    pub(crate) use nv_stx_secret_mem::{FdReadError, read_inherited_fd_into};
}

/// KMS adapter custody contract (`CustodyProvider`, `ProviderOperation`, `CustodyCapabilities`); the only module
/// `nv-stx-cp-022-kms-adapters` may use through the `layers.toml` `[kms-providers]` edge (SEAM-22 §3.17).
pub mod custody;
