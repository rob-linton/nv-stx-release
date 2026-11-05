//! The host-memory buffer broker (WP-D0-13 S1.2; SEAM-09 §3.4-§3.6, L77): the kernel crate nv-stx-kernel-buffers,
//! re-exported whole (SEAM-01 §3.5, 0.69). nv-stx-lb, nv-stx-storage and nv-stx-object-io use this path, never that
//! crate: its only first-party dependent is nv-stx-kernel (dependency-policy.toml [first-party.confined]).
//!
//! The broker lives in its own crate because a crate boundary is what rustc enforces. nv-stx-kernel-buffers is the only
//! kernel crate that declares nv-stx-buffer-seal, so it is the only kernel code that can call the sealed `TypedBuf`
//! entry points (`mint::mint`, `verify::seal_record`, `TypedBuf::set_written`; SEAM-09 INV-TR-45, SEAM-01 CT-WS-66).
//! The rest of the kernel cannot name the seal (nv-stx-kernel does not declare it); the compile-fail cases that show it
//! are on `crate::buffer_seal_cases`.
//!
//! The re-export is a glob, so a public item the broker crate adds reaches every kernel consumer. The doctest D8 on
//! `crate::buffer_seal_cases` fails if that ever carries the seal's `issue`.

pub use nv_stx_kernel_buffers::*;

#[cfg(test)]
mod tests;
