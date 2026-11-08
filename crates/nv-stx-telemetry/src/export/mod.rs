//! Telemetry export (SEAM-18 §3.29 "Sink configuration", §3.32): pure configuration-time types for the CP-006 export
//! sinks. No I/O, no connection: the exporter, its spool and its reconnects belong to CP-006 (WP-D3-22 tasks 1, 2
//! and 4).

pub mod sink;
