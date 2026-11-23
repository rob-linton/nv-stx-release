//! The engine's pipeline core (SEAM-05 §8; D36). Disk, verify, crypto and network run as separate stages joined by
//! bounded channels, so no stage serialises another, and backpressure reaches the client instead of a buffer growing.
//!
//! - [`batch`]: the durability group-commit batcher. One flush per batch, and every record gets that flush's outcome.
//! - [`stage`]: the async stage runner (bounded channels, N workers per stage). Each stage records on its
//!   `nv_stx_telemetry::stage::StageMeter` (SEAM-18 §3.12.1), the workspace's one stage meter; its service rate,
//!   Δbytes / (Δbusy / concurrency), names the narrowest stage, and its `nv-stx.stage-meter.v1` line is what the D36
//!   beds parse.
//! - [`durable`]: the durability stage, group commit with a linger timer.
//! - [`write`]: the write path's wiring, stage → durability → publish → acknowledgement (SEAM-05 INV-IO-01).
//! - [`export`]: the stage-line exporter, the canonical `nv-stx.stage-meter.v1` lines a bed reads from a running
//!   server.
//! - [`engine`]: the object engine's request surface and admission (X5-a): a request is bound to the kernel-minted
//!   context's bucket before any record is written or read.
//! - [`read`]: the read path's wiring, read → verify → decode → in-order emit per stream (SEAM-05 R5-R7, INV-IO-12).
//! - [`get`]: the GET path over [`read`] (X5-c3): one metadata snapshot, the inline manifest, `read_record` per record
//!   into kernel leases, the sealed record verifier, and the whole-object digest with the last chunk withheld.
//!
//! - [`health`]: whether every stage of a path has a live worker, on a watch channel that changes only on a change;
//!   [`stage`] replaces a panicked worker after a backoff, up to a cap.
//! - [`multipart`]: PILOT multipart S1, the Create, Abort and part-commit transactions (SEAM-05 §3.17).
//!
//! The CP-014 store and SEAM-03 commit functions plug into [`write`] and [`read`] in WP-D0-13 S2b-2.

pub mod batch;
#[cfg(test)]
pub(crate) mod capture;
pub mod codec;
pub mod committed_event;
pub mod dedup;
pub mod delete;
pub mod digest;
// S6.27: the write path's per-drive submission (storage's `drives::DriveSet` implements it)
pub mod drive_io;
pub mod durable;
// S4.12 slice 1: one-stripe erasure coding (the injected ParityCoder, the EC plan, the stripe rows)
pub mod ec;
// S4.32 S4f: a cross-server stripe's peer members, fetched by the GET (SEAM-08 C4 FetchSource)
#[cfg(feature = "ec-provisional")]
pub mod ec_fetch;
pub mod engine;
pub mod export;
pub mod failstop;
pub mod gc_handoff;
pub mod get;
pub mod health;
// S4.3 C2: the publication guard of SEAM-03 ruling R-S43C1-c (a sealed record's DEK lease deadline + G)
pub mod lease_guard;
pub mod legal_hold;
pub(crate) mod manifest_walk;
pub(crate) mod metering_event;
pub mod multipart;
#[cfg(test)]
pub(crate) mod paged_manifest_fixture;
pub mod publication;
pub(crate) mod published_audit;
pub mod put;
pub mod quota;
pub mod read;
pub mod reclaim;
pub mod reconcile;
pub mod removed_event;
// S4.12b R1a: the on-demand repair of a lost erasure-coded data member
#[cfg(feature = "ec-provisional")]
pub mod repair;
pub mod retention;
// S4.3 PR-B: a same-profile rewrap's SupersedingEnvelope rows (the key half stays with the caller)
pub mod rewrap;
// S4.12b C2: the stripe descriptor's authentication tag (SEAM-15 manifest-auth), checked both ways
#[cfg(feature = "ec-provisional")]
pub mod stripe_auth;
// WP-M0-20 4c slice 2b: the record sealer and opener an encrypted bucket's PUT and GET take (implemented outside the core)
pub mod seal;
// S4.12b part (b): what the host lends the parity scrub to repair a lost data member of a sealed stripe
#[cfg(feature = "ec-provisional")]
pub mod scrub_open;
pub mod stage;
pub mod tagging;
// S4.6 slice 2: the publication coupling of a bucket's versioning (SEAM-05 destructive_gate)
pub mod versioning;
pub(crate) mod withdrawn_audit;
pub mod write;
pub mod writer_lock;
pub mod writer_lock_events;
