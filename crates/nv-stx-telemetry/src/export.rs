//! Metric export mappings (SEAM-18 §3.11; CP-006's published Prometheus mapping, CPD §3 L127). Pure: the callers own
//! sockets, routes and scheduling.
//!
//! - [`prometheus`]: one scope's descriptors and samples → text exposition format 0.0.4 (owner ruling S422-R6).
//! - [`stage`]: the §3.12.1 stage meters as samples of the registered `nvstx_io_stage_*` rows.

pub mod prometheus;
pub mod stage;
