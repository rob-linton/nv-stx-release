//! `nv-stx-secret-mem`: the locked, non-dumpable secret arena shared by `nv-stx-kms-core` and `nv-stx-kms-client`.
//!
//! SEAM-15 OD-KEY-07, interim ruling (b) (M0 freeze, 6 November 2026): "a small shared `nv-stx-secret-mem` crate
//! (restricted) used by `nv-stx-kms-core` and the client; one reviewed implementation for both sides". It holds what
//! SEAM-15 INV-KEY-12 and §3.16 and SEAM-22 INV-KMS-31 require of secret memory: `mlock`ed, `MADV_DONTDUMP`, fixed-size
//! `!Clone` slots with a redacted `Debug` and no `as_bytes()`, zeroized on drop and before reuse, fail closed.
//!
//! The crate's only `unsafe` module is `arena` (`schemas/workspace/unsafe-allowlist.toml`, owner seam SEAM-15), so its
//! dependents stay `#![forbid(unsafe_code)]`.
//!
//! Features (none is on by default; this crate's own unit tests compile both gated parts under `cfg(test)`):
//! - `inherited-fd`: `read_inherited_fd_into` and [`FdReadError`], the read of an officer share from an inherited
//!   descriptor straight into a slot (SEAM-22 INV-KMS-13). Only `nv-stx-kms-core` may enable it (`check-deps`,
//!   `dependency-policy.toml` `[first-party.granted-features]`), so `nv-stx-kms-client`, `nv-stx-lb` and
//!   `nv-stx-storage` never compile it; its exec protocol is the KMS's (see the function's precondition).
//! - `test-hooks`: address range, raw slot bytes, slot index and slot-to-arena handles for the dependents' memory
//!   tests (they were `#[cfg(test)] pub(crate)` while the arena lived in `nv-stx-kms-core`). Enabled only from the
//!   `[dev-dependencies]` of `nv-stx-kms-core` and `nv-stx-kms-client`. `check-deps` and `xtask dist` refuse it in
//!   every shipped binary graph (`nv_stx_build::graph::test_tier_findings`, INV-WS-59). Examples are exempt: they are
//!   off-card test tooling (`kms-feasibility`, `kms-client-canary`, built with `xtask dist --example`, recorded
//!   `artifact_kind = "example"`, which every packager refuses; SEAM-01 INV-WS-50).
#![deny(unsafe_code)]

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
mod arena;

#[cfg(any(test, feature = "inherited-fd"))]
pub use arena::FdReadError;
#[cfg(any(test, feature = "inherited-fd"))]
#[doc(hidden)]
pub use arena::read_inherited_fd_into;
pub use arena::{ArenaError, SecretArena, SecretSlot};
