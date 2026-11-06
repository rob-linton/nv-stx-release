//! `nv-stx-encoded-store`: EncodedStore and ProtectionProvider (SEAM-04).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-04-persistence-format.md`.
//! `pool` carries the §3.2 discovery types (WP-M0-12). `store` and `receipt` carry the §3.21a write/read subset of
//! `EncodedStore` and the §3.16 `DurabilityReceipt` (SEAM-04 0.10, D36 WP-D0-15 S4b-1); 0.12 adds the range-read
//! contract (`EncodedRecord.blocks`, `VerifiedBlocks`, `MAX_READ_WINDOW`; D36 X5-c4).
#![forbid(unsafe_code)]

pub mod pool;
pub mod receipt;
pub mod store;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-04-persistence-format.md`).
pub const SEAM_VERSION: &str = "0.13";
