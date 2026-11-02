//! The engine's pipeline core (SEAM-05 §8; D36). Disk, verify, crypto and network run as separate stages joined by
//! bounded channels, so no stage serialises another, and backpressure reaches the client instead of a buffer growing.
//!
//! - [`meter`]: per-stage meters. The service rate (bytes per busy second) names the narrowest stage.
//! - [`batch`]: the durability group-commit batcher. One flush per batch, and every record gets that flush's outcome.
//!
//! The async stage runner and the store and commit stages follow (WP-D0-13 S2).

pub mod batch;
pub mod meter;
pub mod stage;
