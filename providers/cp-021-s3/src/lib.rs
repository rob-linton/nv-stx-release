//! `nv-stx-cp-021-s3`: CP-021 provider (static); implements SEAM-07.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//!
//! WP-D0-16 P1a (`PLANS/implementation/notes/WP-D0-16-P1a-cp021-http.md`): the sans-I/O request side that runs on
//! every S3 request before any dispatch.
//! - `http`: the strict HTTP/1.1 head parser and body framing, the single percent-decoding, and the aws-chunked
//!   decoder.
//! - `ingest`: the fused SHA-256 absorber the body path feeds.
//! - `op`: the DEV-0 operation classification.
//!
//! - `sigv4` (WP-D0-16 sub-slice S1a, lane nv-stx7): the SigV4 header verifier and the streaming chunk chain
//!   (SEAM-07 §3.6). It consumes the hashes `ingest` computes and never hashes body bytes itself.
//! - `adapter` (C2, SEAM-07 §3.9): `Cp021Adapter`, the `nv_stx_s3::adapter::S3ProtocolAdapter` the lb holds, which
//!   composes the modules above, and the Q7 rendering of stored user metadata.
//! - `list` (SEAM-07 §3.13): ListObjectsV2's query values and its `ListBucketResult` document; the page comes from
//!   CP-019 over C2 `ListObjects`.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod adapter;
pub mod bucket;
pub mod checksum;
pub mod complete;
pub mod delete;
pub mod http;
// S4.7 (WP-D3-07 task 2): the namespace identity-mapping extension operations
pub mod identity;
// S4.7 (WP-D3-07): the folder-security extension operations
pub mod folder;
pub mod ingest;
pub mod list;
pub mod list_v1;
pub mod mpl_list;
pub mod op;
pub mod retention;
pub mod sigv4;
pub mod tagging;
pub mod versions;
