//! `nv-stx-backup`: RecoveryProvider, CheckpointProposal and the backup manifest schema (SEAM-24).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-24-backup-recovery.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-24-backup-recovery.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod barrier;
pub mod container;
pub mod destination;
pub mod destination_codec;
pub mod envelope;
pub mod export;
pub mod families;
pub mod import;
pub mod inventory;
pub mod manifest;
pub mod proposal;
pub mod receipt;
pub mod recovery_family;
pub mod restore;
pub mod restore_handle;
pub mod restore_records;
pub mod restore_stage;
pub mod restore_verify;
pub mod snapshot;
pub mod verify;
pub mod wire;
