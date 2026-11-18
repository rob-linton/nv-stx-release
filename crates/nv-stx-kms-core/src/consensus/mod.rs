//! Consensus/state engine (SEAM-22 §3.1 `consensus/{engine,adapter}`, §3.13).
//!
//! SEAM-22 OD-KMS-02 (consensus library) is open: this module carries candidate (b), `openraft` 0.9.25 with `redb`
//! 4.4.0, under test by WP-M0-16 task 1. The results are unit-level engine evidence for WP-M0-19's OD-KMS-02 record;
//! several members in one process are never quorum or HA evidence.

// SEAM-22 OD-KMS-02: candidate (b) under test, not a settled choice.
pub mod adapter;
pub mod codec;
pub mod engine;
// SEAM-22 INV-KMS-09: the nvkms-peer/1 header codec and session gate of §3.13 (the wire, not the library choice)
pub mod peer;
// SEAM-22 INV-KMS-09: the engine's replication over admitted nvkms-peer/1 sessions (§3.13; S5.7 slice 3)
pub mod peer_net;

#[cfg(test)]
mod harness_tests;
