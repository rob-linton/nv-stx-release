//! `nv-stx-rpc`: nv-stx-lb <-> nv-stx-storage and storage <-> storage message schemas and codecs, nvrpc/1 (SEAM-08).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`.
//! Implemented so far (WP-D0-16 P3a): the §3.3 frame header and its datagram and byte-stream decoders ([`frame`]), the
//! §3.3 stream-ID rules ([`session`]) and the §6.1 status numbering ([`status`]); P3b-0 adds the §5 feature registry
//! ([`features`]) and the §3.6 HELLO negotiation rules (versions, features, limits, in [`session`]); P3b-1 (SEAM-08
//! 0.2) adds the HELLO / HELLO_ACK protobuf bodies ([`proto`], `schemas/rpc/v1/envelope.proto`) and their structural
//! validation and negotiation ([`hello`]). The other session bodies and the session state machine arrive with P3b-2.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod features;
pub mod frame;
pub mod hello;
pub mod proto;
pub mod session;
pub mod status;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`).
pub const SEAM_VERSION: &str = "0.2";
