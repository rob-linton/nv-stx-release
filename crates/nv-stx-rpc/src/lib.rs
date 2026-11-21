//! `nv-stx-rpc`: nv-stx-lb <-> nv-stx-storage and storage <-> storage message schemas and codecs, nvrpc/1 (SEAM-08).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`.
//! Implemented so far (WP-D0-16 P3a): the §3.3 frame header and its datagram and byte-stream decoders ([`frame`]), the
//! §3.3 stream-ID rules ([`session`]) and the §6.1 status numbering ([`status`]); P3b-0 adds the §5 feature registry
//! ([`features`]) and the §3.6 HELLO negotiation rules (versions, features, limits, in [`session`]); P3b-1 (SEAM-08
//! 0.2) adds the HELLO / HELLO_ACK protobuf bodies ([`proto`], `schemas/rpc/v1/envelope.proto`) and their structural
//! validation and negotiation ([`hello`]); P3b-2 (SEAM-08 0.3) adds the GOAWAY, PING/PONG and STREAM_CREDIT bodies and
//! the sans-I/O session state machine ([`machine`], §3.6 rules 8-12); P3b-3 (SEAM-08 0.4) adds the SESSION_ERROR body
//! with SEAM-20's `ErrorStatus` (`proto::errors`, `Action::PeerError`, `Session::session_error`); WP-D0-16 P5-1
//! (SEAM-08 0.5) adds the §3.4 request envelope and the exec service bodies (`proto::exec`,
//! `schemas/rpc/v1/exec.proto`) with their structural rules ([`exec`]); SEAM-08 0.6 adds the permit MAC
//! (HMAC-SHA256, OD-RPC-08) and the per-session permit key of `HELLO_ACK` ([`permit`]); S4.32 S2 adds the C4 PEER
//! bodies (`schemas/rpc/v1/peer.proto`) and their structural rules ([`peer`]).
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod exec;
pub mod features;
pub mod frame;
pub mod hello;
pub mod machine;
pub mod meta;
pub mod peer;
pub mod permit;
pub mod proto;
pub mod session;
pub mod status;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md`).
pub const SEAM_VERSION: &str = "1.0";
