//! `nv-stx-metadata`: MetadataAuthority, MetadataBackend, ScopedCatalog, key codec and record schemas (SEAM-03).
//!
//! Contract: `PLANS/architecture/seams/SEAM-03-metadata-store.md`. Pure: no I/O, no TiKV client (INV-MD-01,
//! INV-MD-59). This crate holds the only key builder (INV-MD-06) and the value-header codec; record bodies, the family
//! registry and the trait surface arrive with later WP-M0-11 / Gate B work.
#![forbid(unsafe_code)]
// Decoders of values read back from TiKV handle untrusted bytes and must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

// The §3.7 transaction vocabulary and the §3.8/§3.9 stripe and publication key set (D36 S1a).
pub mod authority;
// (S1.18 (C) slice 1) The T2 Administrative audit families 0x20-0x22: keys, records and range bounds.
pub mod admin_audit;
pub mod broker;
// The `nv-stx.bed-metadata-source.v1` catalog document's one parser (S1.23 P11; CP-019 re-exports it).
pub mod catalog;
pub mod crc32c;
pub mod error;
pub mod families;
pub mod key;
pub mod list;
pub mod outbox;
pub mod read_plan;
pub mod record_pins;
pub mod records;
pub mod scope_gate;
pub mod token;
// S4.19 metering-on follow-up: a bucket's UsageDelta 0x64 reads and fold over any GuardedTxn.
pub mod usage_deltas;
pub mod value;

// The nv-stx-lb metadata adapter messages of SEAM-03 §3.16 (WP-M0-11 task 7).
pub mod lb_adapter;

pub use error::MdCodecError;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-03-metadata-store.md`).
pub const SEAM_VERSION: &str = "1.0";
