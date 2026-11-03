//! Shared test support for nv-stx-storage's binary-level tests (D36 D9-1b).
//!
//! * [`bed`]: the bed fixtures a `bed-file-identity` storage needs (SEAM-13 0.23 §3.15a): a scratch CA from
//!   nv-stx-identity's `cert::bed_pki` (test tooling), one fixture admission-signer member whose decisions are signed
//!   with `decision::sign_decision`, as the `bed-admission-fixtures` example does, and the identity files written 0600.
//! * [`lb`]: an in-process nvrpc/1 initiator built from the same crates (nv-stx-rpc client side, nv-stx-identity
//!   `sign_proof`), with knobs to break one rule at a time.
//!
//! It proves self-consistency only; the independent oracle is nv-stx8's real lb against this real storage (plan §4).
#![allow(
    dead_code,
    unreachable_pub,
    reason = "each test crate uses part of the shared support (storage_start, ct_ffi_11, storage_acceptor)"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test support; SEAM-01 §3.11

#[cfg(feature = "bed-file-identity")]
pub mod bed;
#[cfg(feature = "bed-file-identity")]
pub mod lb;
