//! nv-stx-md5x: the MD5 block function on many lanes, for nv-stx-lb's PUT-ETag hasher (S6.27 b1, XO ruling of 12
//! November 2026). MD5 here is the S3 ETag, never a security function.
//!
//! [`compress`] is the portable block function on `N` lanes (`N` independent messages, one 64-byte block each).
//! [`Level`] runs it compiled for the widest instruction set the CPU has, chosen once at run time: AVX-512 on 16 lanes,
//! AVX2 on 8, the target's baseline on 4. It is its own crate so that its one allowlisted module's `unsafe` (calling a
//! `#[target_feature]` function after the run-time check) stays out of nv-stx-lb, which keeps `forbid(unsafe_code)`.
#![deny(unsafe_code)]

mod block;
// the allowlisted module (schemas/workspace/unsafe-allowlist.toml): the run-time dispatch to the AVX2 and AVX-512
// builds of the block function
#[allow(unsafe_code)]
mod dispatch;

pub use block::{INIT, compress};
pub use dispatch::{Level, MAX_LANES};

#[cfg(test)]
mod tests;
