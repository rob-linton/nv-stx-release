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
//! The limit (SEAM-09 §3.4) is a set of review checks, not something this crate can refuse:
//! - the only public items of nv-stx-kernel-buffers that reach a sealed entry point are `HostPool::grant` (reaches
//!   `mint::mint`), `HostLease::write` and `HostLease::commit` (each reaches `set_written`) and
//!   `HostLease::into_verified` (reaches `seal_record`), and a new one needs SEAM-09 owner review;
//! - apart from the three entry points themselves, no public item of either holder takes, returns or stores a
//!   [`BufferSeal`] (one exception: the never-called `nv_stx_transport::device::DeviceWindow::sealed`, which takes a
//!   `&BufferSeal` only so that no other crate can implement that trait, and keeps nothing), and neither holder re-exports [`issue`], [`BufferSeal`] or this crate, or `#[macro_export]`s a
//!   macro that issues a seal;
//! - `unsafe` code can conjure a reference to this zero-sized type without naming this crate: by type inference in a
//!   crate that declares nv-stx-transport, or through a generic item an allowlisted crate exports (a `pub` function
//!   returning a `&T` or a `T` for any `T` out of nothing), which a crate that declares the transport can call with no
//!   `unsafe` of its own. So every new `unsafe-allowlist.toml` module, whatever its dependencies, needs SEAM-01 owner
//!   review, and no allowlisted module exports such an item.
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
