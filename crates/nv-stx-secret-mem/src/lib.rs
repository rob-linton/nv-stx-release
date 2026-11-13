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
//! Features:
//! - `inherited-fd` (default): [`read_inherited_fd_into`] and [`FdReadError`], the read of an officer share from an
//!   inherited descriptor straight into a slot (SEAM-22 INV-KMS-13). The workspace dependency turns default features
//!   off and only `nv-stx-kms-core` enables it, so `nv-stx-kms-client`, `nv-stx-lb` and `nv-stx-storage` never compile
//!   it; its exec protocol is the KMS's (see the function's SAFETY argument).
//! - `test-hooks`: address range, raw slot bytes, slot index and slot-to-arena handles for the dependents' memory
//!   tests (they were `#[cfg(test)] pub(crate)` while the arena lived in `nv-stx-kms-core`). Enabled only from the
//!   `[dev-dependencies]` of `nv-stx-kms-core` and `nv-stx-kms-client`, the two packages
//!   `dependency-policy.toml` `[first-party.confined]` lets name this crate, so no service build compiles it. It is not
//!   a `layers.toml` `[mint.dev-only]` seal: `xtask dist --example` audits an example's `normal,dev` graph, so a seal
//!   would refuse the off-card test tooling (`kms-feasibility`, `kms-client-canary`) that CT-KMS-30 runs.
#![deny(unsafe_code)]

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
mod arena;

pub use arena::{ArenaError, SecretArena, SecretSlot};
#[cfg(feature = "inherited-fd")]
pub use arena::{FdReadError, read_inherited_fd_into};
