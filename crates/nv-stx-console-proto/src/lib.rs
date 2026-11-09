//! `nv-stx-console-proto`: card <-> console channel, registration and distribution messages (SEAM-23).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-23-console-distribution.md`.
//! Bodies arrive with the work packages that own this crate. WP-D0-09 slice 1 adds [`binding`] (the `0x8021`
//! `ConsoleBinding` and `0x8023` console-claim payloads, §3.5.1) and [`action_groups`] (§3.5.3). S1.9 C1a adds the
//! `nvcc/1` protocol code with no transport: [`frame`] (the §3.9 header, frame types, flags and the stateless stream
//! rule), [`cbor`] (the §3.9.3 body rules) and [`hello`] (the §3.10.1 `HELLO` and §3.10.2 `HELLO_ACK` bodies, the
//! §3.10.3 feature set and the §3.14.6 limits). S1.9 C1b-1 adds [`session`] (the `GOAWAY` and `SESSION_ERROR`
//! bodies) and makes nested maps ignore unlisted unknown keys (owner ruling R-C1). S1.9 C2a adds [`envelope`] (the
//! §3.11 `channel-request` / `channel-response` envelopes and the §3.6.1 credential-renewal bodies; owner rulings
//! RN-1..RN-3). WP-D1-01 T5 adds [`receipt`] (the §3.15.3 desired-state receipt and the `con.desired_state.put`
//! body).
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod action_groups;
pub mod binding;
pub mod cbor;
pub mod envelope;
pub mod frame;
pub mod hello;
pub mod receipt;
pub mod session;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-23-console-distribution.md`).
pub const SEAM_VERSION: &str = "1.0";
