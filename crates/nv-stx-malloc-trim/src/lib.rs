//! nv-stx-malloc-trim: one `malloc_trim(0)` call, which asks glibc to give the free memory of its arenas back to the
//! kernel.
//!
//! The lever of nv-stx-storage's idle trim (S6.27, operator decision of 13 November 2026, NOSTROMO-q116): after a
//! large PUT burst glibc keeps the freed window memory in its arenas, so storage stays resident at about 1 GiB more
//! than it uses at idle; one `malloc_trim(0)` returned it (VmRSS 1840 -> 217 MiB, evidence PR #2139). When to call it
//! is the caller's decision; this crate only calls it. It is its own crate so that its unsafe block never enters a
//! service or a core-only graph (SEAM-01 INV-WS-09).
#![deny(unsafe_code)]

// the allowlisted module (schemas/workspace/unsafe-allowlist.toml): one malloc_trim(0) call
#[allow(unsafe_code)]
mod trim;

pub use trim::trim;
