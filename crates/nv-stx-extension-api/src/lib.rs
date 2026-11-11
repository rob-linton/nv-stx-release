//! `nv-stx-extension-api`: provider descriptors, hook catalogue, HookDispatcher, PublicationSink and ProcessingAuthority traits (SEAM-16).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-16-plugin-extension.md`.
//! WP-M0-15 slice 1 adds the hook catalogue, capability intersection, reserved future families and the EXT error
//! names. Every type here is an interim prototype until the Gate B2 freeze (SEAM-16 §9 M0; operator decision,
//! 31 October 2026 (D17)).
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod authority;
pub mod capability;
pub mod dispatch;
pub mod errors;
pub mod future;
pub mod hooks;
pub mod lifecycle;
pub mod nvwk;
pub mod plan;
pub mod provider_channel;
pub mod publication;
pub mod receipts;
pub mod version_lifecycle;
