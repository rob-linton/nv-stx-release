//! `nv-stx-journal`: the NVJ1 framing codec, the recovery and torn-tail scan, and the core updater's step journal
//! (SEAM-19 §3.18.3, §3.20, the only definition of the bytes; SEAM-01 0.48, INV-WS-61).
//!
//! Two artifacts write NVJ1 files: `nv-stx-agent` (the host journal, whose durable store stays in the agent) and the
//! root core updater `nv-stx-helper core-update` (the step journal, [`updater::append_step`]). This crate is the one
//! codec both use (SEAM-01 INV-WS-61; nv-stx ruling, 3 November 2026). Since WP-D0-10 slice 1 `nv-stx-console` links
//! it too: its `ConsoleStore` journal reuses the SEAM-19 frame with console-owned record types (SEAM-23 §3.24,
//! OD-CON-01 (a)) and runs its own replay over [`frame::decode`], since [`recover::scan`] knows the host-journal types
//! only.
//!
//! - [`frame`], [`crc32c`]: the record frame and its checksum.
//! - [`recover`]: the host journal's recovery scan over its segments.
//! - [`header`]: the `JournalHeader` payload.
//! - [`tombstone`]: the `CompactionTombstone` payload (SEAM-19 0.44).
//! - [`updater`]: the updater step journal's reader and its writer, sharing one scan.
//!
//! SEAM-19 INV-DEP-09: a mutation whose record cannot be persisted is rejected, and read-only diagnosis remains.
//! Recovery never resets state: a damaged journal is read-only or corrupt, never empty.
#![forbid(unsafe_code)]
// On-disk journal bytes are untrusted when they are read back: the parsers must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod crc32c;
pub mod frame;
pub mod header;
pub mod recover;
pub mod tombstone;
pub mod updater;
