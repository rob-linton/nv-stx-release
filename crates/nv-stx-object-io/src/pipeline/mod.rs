//! The engine's pipeline core (SEAM-05 §8; D36). Disk, verify, crypto and network run as separate stages joined by
//! bounded channels, so no stage serialises another, and backpressure reaches the client instead of a buffer growing.
//!
//! - [`batch`]: the durability group-commit batcher. One flush per batch, and every record gets that flush's outcome.
//! - [`stage`]: the async stage runner. Each stage records on its `nv_stx_telemetry::stage::StageMeter` (SEAM-18
//!   §3.12.1), the workspace's one stage meter; its service rate, Δbytes / (Δbusy / concurrency), names the narrowest
//!   stage, and its `nv-stx.stage-meter.v1` line is what the D36 beds parse.
//!
//! The store and commit stages follow (WP-D0-13 S2).

pub mod batch;
pub mod stage;
