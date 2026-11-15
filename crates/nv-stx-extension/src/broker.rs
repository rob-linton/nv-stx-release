//! `ProcessingBroker` primitives (SEAM-16 §3.12.4, §3.14.3). Slice 1: handle tables and host-call allowlists;
//! the `https-webhook-v1` egress signature (§3.24, OD-EXT-22); binding-private state (WP-D2-02 slice 5); plugin metrics
//! (slice 7); broker egress, host method 0x0011 `egress_request` (S4.23 slice 2 piece A).

pub mod allowlist;
pub mod egress;
pub mod handles;
pub mod job;
pub mod metrics;
pub mod receipts;
pub mod state;
pub mod webhook;
