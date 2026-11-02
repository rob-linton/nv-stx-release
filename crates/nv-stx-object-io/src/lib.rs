//! `nv-stx-object-io`: write, read and publication protocol engine (SEAM-05).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-05-object-io-protocol.md`.
//! Bodies arrive with the work packages that own this crate. So far (WP-D0-13 S1a, D36): [`pipeline`], the stage
//! runner (metered with `nv_stx_telemetry::stage`) and the durability batcher.
#![forbid(unsafe_code)]

pub mod pipeline;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-05-object-io-protocol.md`).
pub const SEAM_VERSION: &str = "0.2";
