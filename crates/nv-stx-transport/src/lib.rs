//! `nv-stx-transport`: local IPC, TCP/TLS, typed buffers, RegisteredBufferLease and TransferBroker (SEAM-09).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-09-data-transport.md`.
//! Bodies arrive with the work packages that own this crate.
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-09-data-transport.md`).
pub const SEAM_VERSION: &str = "0.12";

pub mod buffer;
pub mod class;
pub mod error;
pub mod local_ipc;
/// SEAM-09 §3.4 (0.7): the broker's sealed constructor. Only `nv-stx-kernel` may enable `mint` (SEAM-01 INV-WS-40).
#[cfg(any(test, feature = "mint"))]
pub mod mint;
pub mod profile;
pub mod segment;
pub mod state;
/// SEAM-09 §3.4 (0.12): the sealed record verifier. Behind `mint`, and its call sites are sealed to the kernel's
/// `resources::buffers` by SEAM-01's call-site scan (CT-WS-66).
#[cfg(any(test, feature = "mint"))]
pub mod verify;
pub mod window;
