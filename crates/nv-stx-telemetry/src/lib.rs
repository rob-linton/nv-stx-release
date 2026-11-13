//! `nv-stx-telemetry`: log, audit, metric and trace types; TelemetrySource, Publisher, ExportSink (SEAM-18).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-18-telemetry-audit.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod trace;
pub use trace::{TraceContext, TraceFlags, TraceScope, W3cTraceparent};

pub mod audit;
/// Causal explanations of one request from its span lines (SEAM-18 §3.14; WP-D1-10 task 4).
pub mod explain;
/// Export sink configuration (SEAM-18 §3.29, §3.32): the configuration-time audit-sink gate.
pub mod export;
mod generated;
pub mod live;
pub mod log;
pub mod metric;
pub mod producer;
pub mod sampling;
pub mod scope;
pub mod stage;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-18-telemetry-audit.md`).
pub const SEAM_VERSION: &str = "1.0";
