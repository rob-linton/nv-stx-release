//! Parent of the allowlisted `unsafe` module `sandbox::spawn`.

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod spawn;
