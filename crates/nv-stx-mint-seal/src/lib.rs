//! `nv-stx-mint-seal`: the token that seals SEAM-02's kernel-only constructors (SEAM-02 §3.13, 0.27; INV-DM-32).
//!
//! `RequestContext::mint`, `RequestContext::with_resolved`, `ResolvedVersion::new`, `ObjectVersionIdentity::new` and
//! `CapabilityBinding::new` each take a `&MintToken`. The only way to obtain one is [`token`], and Rust lets a crate name
//! only its direct dependencies. SEAM-01's `dependency-policy.toml` `[first-party.confined]` allows exactly
//! `nv-stx-types` (which re-exports the type, never the function) and `nv-stx-kernel` (which calls it and never hands a
//! token out) to depend on this crate. So the seal is the checked dependency graph, not a scan of call sites.
//!
//! The type has a private field and no `Clone`, `Copy` or `Default`, so no other crate can build one:
//!
//! ```compile_fail
//! let forged = nv_stx_mint_seal::MintToken { _private: () };
//! ```
//!
//! ```compile_fail
//! let forged: nv_stx_mint_seal::MintToken = Default::default();
//! ```
//!
//! ```
//! let t = nv_stx_mint_seal::token();
//! let _r: &nv_stx_mint_seal::MintToken = &t;
//! ```
#![forbid(unsafe_code)]
#![no_std]

/// Proof that the caller is allowed to use SEAM-02's kernel-only constructors. Zero-sized; never `Clone`, `Copy` or
/// `Default`, so a value exists only where [`token`] was called.
#[derive(Debug)]
#[non_exhaustive]
pub struct MintToken {
    _private: (),
}

/// The only constructor. Callable only from a crate with a direct dependency on this one: `nv-stx-kernel` (SEAM-01
/// `[first-party.confined]`).
#[must_use]
pub const fn token() -> MintToken {
    MintToken { _private: () }
}
