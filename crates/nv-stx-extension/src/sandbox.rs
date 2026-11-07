//! Worker sandbox (SEAM-16 0.3 §3.21). The policy as data (`policy`) and its mappings to a seccomp program
//! (`seccomp`), Landlock masks (`landlock`) and a spawn plan (`plan`) are safe. `peer` checks kernel-attached
//! credentials (safe, rustix). The allowlisted `unsafe` module `sandbox::spawn` applies a plan.

pub mod landlock;
pub mod local_dev;
pub mod peer;
pub mod plan;
pub mod policy;
pub mod seccomp;

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod spawn;
