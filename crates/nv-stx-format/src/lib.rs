//! `nv-stx-format`: on-disk record, segment and manifest codecs; pure, no I/O (SEAM-04).
//!
//! Contract: `PLANS/architecture/seams/SEAM-04-persistence-format.md`. This version carries record framing v1
//! (§3.8-§3.10), the pool and allocation descriptors (§3.5, §3.6) and the segment header, seal index and seal block
//! (§3.7), the manifest page body (§3.13) and record locators (§3.14); stripe descriptors (§3.12, M2) and receipts
//! follow with later work. IDs cross this crate as SEAM-02 canonical 16-byte values (OD-PF-01 default, D20); PF
//! declares no ID type of its own.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod crc32c;
pub mod desc;
#[cfg(feature = "ec-provisional")]
pub mod ec_fragment;
pub mod error;
pub mod locator;
pub mod manifest;
/// Option (A)'s `OBJECT_META` TLV (cargo feature `object-meta`, enabled by storage's data path `bed-config-source`).
#[cfg(feature = "object-meta")]
pub mod object_meta;
/// S6.21 3f(i) B (cargo feature `object-meta`): the `OBJECT_META_SEALED` TLV, an encrypted record's object metadata.
#[cfg(feature = "object-meta")]
pub mod object_meta_sealed;
pub mod record;
/// Option (A)'s replay floor (cargo feature `object-meta`): the settled segments the start's crash-replay scan skips.
#[cfg(feature = "object-meta")]
pub mod replay_floor;
pub mod segment;
/// S4.12 slice 1: the §3.12 stripe descriptor codec (cargo feature `ec-provisional`, enabled by nv-stx-storage's data
/// path through nv-stx-object-io, so every product storage build carries it; coding scheme 0x8001 is registered,
/// SEAM-04 owner ruling 21 Nov).
#[cfg(feature = "ec-provisional")]
pub mod stripe;

pub use error::FormatError;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-04-persistence-format.md`).
pub const SEAM_VERSION: &str = "1.0";
