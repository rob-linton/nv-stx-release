//! `nv-stx-cp-014-xfs-store`: CP-014 provider (static); implements SEAM-04.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-M0-12 task 3 adds discovery (§3.2), the pre-write pool identity check (§3.4) and the read-only per-candidate
//! `probe` (fs UUID, sizes, `POOL.desc` presence, occupancy).
#![forbid(unsafe_code)]
// Parsers of kernel-produced text and on-disk bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

// q192 G5 PR1: pool adoption on a mounted XFS and allocation creation (SEAM-04 §3.2 adopt row, §3.21), moved out of
// `examples/bed-pool-init`.
pub mod adopt;
// S6.29: the data-file read modes (buffered, dontneed, direct) and write DONTNEED, per pool.
pub mod data_io;
pub mod discovery;
// D36 WP-D0-15 task 6: torn-tail and fdatasync fault points, `failpoints` builds only (development_only).
#[cfg(feature = "failpoints")]
pub mod failpoints;
// D36 WP-D0-15 S4a: one write lane and verified range reads (SEAM-04 §3.15, §3.17).
pub mod lane;
// D9 E2b: the SEAM-04 0.13 §3.21a `PoolLifecycle::open` subset (`XfsLifecycle`) and the §8a attachment check.
pub mod lifecycle;
pub mod pool_identity;
pub mod probe;
// Segment recycling (XO format approval, 10 Nov 2026): a dead segment's file reused by the next segment of its
// allocation and security domain, so each pool byte is written once per file life.
pub mod recycle;
// Option (A), S6.20 E5: the replay floor's I/O, which bounds the start's crash-replay scan (`object-meta` builds only).
#[cfg(feature = "object-meta")]
pub mod replay_floor;
// D36 WP-D0-15 S4b-1: the SEAM-04 0.10 §3.21a `EncodedStore` over the lanes (`XfsStore`).
pub mod store;
// D36 (XO GO, 7 Nov 2026): written zeros ahead of a lane's records, off the PUT path (SEAM-04 §3.7 preallocation).
pub mod zero_ahead;
