//! `nv-stx-cp-015-nvidia-transport`: CP-015 provider (static); implements SEAM-09.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate.
#![deny(unsafe_code)]

// SEAM-26 INV-NVP-02: device open under an OwnershipGuard proof for `Use` on its function (§3.8; S4.13 slice 5).
pub mod claim;

// S4.13 slice 1 (WP-D3-13 task 1): capability discovery at provider activation, held for the SCC answer (SEAM-10
// §3.12; SEAM-17 §3.21.1 CapabilityQuery/CapabilityReport).
pub mod discovery;

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod native_mem;
