//! `nv-stx-dcbor`: the deterministic CBOR profile `nvstx-dcbor-v1` and its COSE_Sign1 subset (SEAM-02 §3.16b).
//!
//! The one first-party crate that names `ciborium`, `ciborium-ll` and `coset` (SEAM-01 0.17; nv-stx's #80 review R1,
//! R3: confined by `deny.toml` wrappers). Pure: no I/O, no clock, no async runtime and no cryptography. Signatures
//! come from caller closures.
//!
//! - [`encode`] writes a [`DValue`] in deterministic form (RFC 8949 §4.2.1): shortest heads, definite lengths, map
//!   keys sorted bytewise by their encoding, duplicate keys refused (E1-E4).
//! - [`decode`] accepts only that form (D1-D6): a size cap first, depth at most 16, no floats, tags, other simple
//!   values or indefinite lengths, keys strictly increasing, no trailing bytes, and the re-encoding must equal the
//!   input byte for byte.
//! - [`cose`] signs and verifies untagged COSE_Sign1 (RFC 9052 §4.2) with ES256 or ES384 and fixed-length `r || s`
//!   signatures (RFC 9053 §2.1).
//!
//! Contract: `PLANS/architecture/seams/SEAM-02-domain-model.md` §3.16b.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-02-domain-model.md`).
pub const SEAM_VERSION: &str = "0.22";

/// The profile name carried in seam text and in any consumer's format registry.
pub const PROFILE: &str = "nvstx-dcbor-v1";

mod codec;
pub mod cose;
mod value;

pub use codec::{DECISION_CAP, DcborError, ForbiddenKind, MAX_CAP, MAX_DEPTH, decode, encode};
pub use value::DValue;
