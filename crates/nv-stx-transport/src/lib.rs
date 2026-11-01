//! `nv-stx-transport`: local IPC, TCP/TLS, typed buffers, RegisteredBufferLease and TransferBroker (SEAM-09).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-09-data-transport.md`.
//! Bodies arrive with the work packages that own this crate.
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-09-data-transport.md`).
pub const SEAM_VERSION: &str = "0.3";

pub mod buffer;
pub mod class;
pub mod error;
pub mod local_ipc;
pub mod profile;
pub mod segment;
pub mod state;
pub mod window;
