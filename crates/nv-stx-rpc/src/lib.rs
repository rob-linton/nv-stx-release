//! `nv-stx-rpc`: nv-stx-lb <-> nv-stx-storage and storage <-> storage message schemas and codecs, nvrpc/1 (SEAM-08).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`.
//! Implemented so far (WP-D0-16 P3a): the §3.3 frame header and its datagram and byte-stream decoders ([`frame`]), the
//! §3.3 stream-ID rules ([`session`]) and the §6.1 status numbering ([`status`]). The protobuf messages, feature set
//! and session state machine arrive with P3b.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod frame;
pub mod session;
pub mod status;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`).
pub const SEAM_VERSION: &str = "0.1";
