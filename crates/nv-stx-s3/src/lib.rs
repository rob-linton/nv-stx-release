//! `nv-stx-s3`: normalized S3 operation model, ProtocolAdapter, error codes and headers (SEAM-07).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-07-s3-api.md`.
//! Bodies arrive with the work packages that own this crate; so far `sigv4` (§3.6.4: the `SigningKeyProvider` call
//! contract, WP-D0-16 sub-slice S1b), `op` (§3.9, the normalized operation model, S2b-2 subset), `wire` (§3.9.1,
//! its `nvstx-dcbor-v1` wire form; D36 D5, 0.3) and `adapter` (§3.9, the `ProtocolAdapter` family and its object-safe
//! S3 binding `S3ProtocolAdapter`; C2).
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod adapter;
pub mod exposure;
pub mod op;
pub mod sigv4;
pub mod wire;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-07-s3-api.md`).
pub const SEAM_VERSION: &str = "1.0";
