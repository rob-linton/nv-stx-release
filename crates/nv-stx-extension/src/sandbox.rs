//! Worker sandbox (SEAM-16 §3.21): the policy as data (`policy`, safe) and the allowlisted `unsafe` module
//! `sandbox::spawn` that applies it (empty until WP-M0-15 slice 3).

pub mod policy;

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod spawn;
