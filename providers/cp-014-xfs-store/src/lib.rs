//! `nv-stx-cp-014-xfs-store`: CP-014 provider (static); implements SEAM-04.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-M0-12 task 3 adds the pure halves of discovery (§3.2) and of the pre-write pool identity check (§3.4); the I/O
//! that gathers their inputs from `/proc`, `/sys`, `statfs` and the pool root arrives with the card work.
#![forbid(unsafe_code)]
// Parsers of kernel-produced text and on-disk bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod discovery;
pub mod pool_identity;
