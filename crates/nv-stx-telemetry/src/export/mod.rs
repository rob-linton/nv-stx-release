//! Telemetry export (SEAM-18 §3.11, §3.29 "Sink configuration", §3.32): pure mappings and configuration-time types
//! for the CP-006 export sinks. No I/O, no connection: the callers own sockets, routes and scheduling, and the
//! exporter, its spool and its reconnects belong to CP-006 (WP-D3-22 tasks 1, 2 and 4).
//!
//! - [`prometheus`]: one scope's descriptors and samples → text exposition format 0.0.4 (owner ruling S422-R6;
//!   CP-006's published Prometheus mapping, CPD §3 L127).
//! - [`otlp`]: the node's system scope, the same families → an OTLP/HTTP protobuf `ExportMetricsServiceRequest`
//!   (OTLP export profile v1, `schemas/telemetry/otlp-export-profile.v1.md`; S4.22 S2b).
//! - [`stage`]: the §3.12.1 stage meters as samples of the registered `nvstx_io_stage_*` rows.
//! - [`sink`]: the sink-document types and the configuration-time audit-sink gate.
//! - [`channel`]: the bodies of CP-006's `nvpv/1` family `nv-stx.telemetry-export.v1` (S4.22 S2b-2).
//! - [`r2`]: R2 audit delivery (S4.22 S4): the `audit_batches`/`audit_ack` bodies, the J1 batcher and the cursor rule.

pub mod channel;
pub mod otlp;
pub mod prometheus;
pub mod r2;
pub mod sink;
pub mod stage;
