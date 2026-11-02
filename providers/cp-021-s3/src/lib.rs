//! `nv-stx-cp-021-s3`: CP-021 provider (static); implements SEAM-07.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate; so far `sigv4` (WP-D0-16 sub-slice S1a: the SigV4 header
//! verifier and the streaming chunk chain, SEAM-07 §3.6).
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod sigv4;
