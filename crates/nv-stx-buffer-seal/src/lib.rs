//! `nv-stx-buffer-seal`: the token that seals the transport's buffer entry points (SEAM-09 INV-TR-45; SEAM-01
//! CT-WS-66, 0.69).
//!
//! `nv_stx_transport::mint::mint`, `nv_stx_transport::verify::seal_record` and `TypedBuf::set_written` each take a
//! `&BufferSeal`. The only way to obtain one is [`issue`], and Rust lets a crate name only its direct dependencies.
//! SEAM-01's `dependency-policy.toml` `[first-party.confined]` allows exactly `nv-stx-transport` (whose own tests and
//! internals issue seals) and `nv-stx-kernel-buffers` (the kernel's buffer broker, which issues one for each sealed call
//! and never hands it out) to depend on this crate. So the seal is the checked dependency graph, not a scan of call
//! sites: a foreign crate cannot name this crate even through a macro that writes the path for it (E0433).
//!
//! The limit (SEAM-09 §3.4): a holder crate can still choose to re-export [`issue`] or to expose a public wrapper over a
//! sealed entry point, and `unsafe` code in a crate that declares nv-stx-transport can conjure a reference to this
//! zero-sized type. Both are review checks on the two holders and on `unsafe-allowlist.toml`, not something this crate
//! can refuse.
//!
//! The type has a private field and no `Clone`, `Copy` or `Default`, so no other crate can build or duplicate one:
//!
//! ```compile_fail
//! // D7a (struct literal): the field is private and the type is `#[non_exhaustive]`
//! let forged = nv_stx_buffer_seal::BufferSeal { _private: () };
//! ```
//!
//! ```compile_fail
//! // D7b (`Default`)
//! let forged = nv_stx_buffer_seal::BufferSeal::default();
//! ```
//!
//! ```compile_fail
//! // D7c (`Clone`): a held seal cannot be duplicated
//! let held = nv_stx_buffer_seal::issue();
//! let copy = held.clone();
//! ```
//!
//! The paired positive (the same paths compile when used as intended):
//!
//! ```
//! let held = nv_stx_buffer_seal::issue();
//! let _r: &nv_stx_buffer_seal::BufferSeal = &held;
//! ```
#![forbid(unsafe_code)]
#![no_std]

/// Proof that the caller may use the transport's sealed buffer entry points. Zero-sized; never `Clone`, `Copy` or
/// `Default`, so a value exists only where [`issue`] was called.
#[derive(Debug)]
#[non_exhaustive]
pub struct BufferSeal {
    _private: (),
}

/// The only constructor. Callable only from a crate with a direct dependency on this one: `nv-stx-transport` and
/// `nv-stx-kernel-buffers` (SEAM-01 `[first-party.confined]`).
#[must_use]
pub const fn issue() -> BufferSeal {
    BufferSeal { _private: () }
}
