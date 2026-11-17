//! `nv-stx-platform`: SoftwareIntegrationDescriptor, ownership registry and NVIDIA adapter traits (SEAM-26).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-26-nvidia-platform.md`.
//! Bodies arrive with the work packages that own this crate. So far: [`ownership`], the resource-ownership registry and
//! `OwnershipGuard` of the generic core (WP-D0-04 task 8).
#![forbid(unsafe_code)]

// SEAM-26 INV-NVP-08: the coexistence report v1 (§3.10, WP-M0-04 task 7), parts never netted, and its fit verdict.
pub mod baseline;
pub mod descriptor;
pub mod matrix;
pub mod ownership;
// SEAM-26 INV-NVP-47: BlueField presence from inventory evidence only (CT-NVP-43, S5.1 WP-D4-01).
pub mod presence;
// SEAM-26 INV-NVP-12: the §3.12 status facets, each with source, time and freshness, and the effective rule (CT-NVP-15).
pub mod status;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-26-nvidia-platform.md`).
pub const SEAM_VERSION: &str = "1.0";
