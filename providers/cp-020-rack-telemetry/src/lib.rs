//! `nv-stx-cp-020-rack-telemetry`: CP-020 provider (process); implements SEAM-18.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`). WP-D3-21 slice 1 makes the process `nv-stx-provider@cp-020`, a socket-activated
//! `nvpv/1` provider of the family `nv-stx.telemetry.v1` ([`provider`]), over the pure core of the reliable 1 Hz
//! baseline ([`baseline`]): checkpoint-only intake and interval close, one replay ring per scope, and a cursor that
//! resumes or resets (SEAM-18 §3.21). `main` adopts the socket unit's listener through
//! `nv_stx_provider_sdk::activation::listener` (SEAM-16 OD-EXT-36 (a)) and serves it.
//!
//! WP-D3-21 slice 4 adds `intake` (feature `baseline`): the collectors' `cp020.telemetry.checkpoint` listener
//! (SEAM-12 0x0004), NVTC over TLS 1.3 mTLS into the same baseline, behind an `intake::PeerAdmitter` and fail
//! closed; `main` does not serve it yet (no `svc` identity exists until S4.17).
//!
//! Not in this slice: the SSE listener, snapshot JSON, MD lease, assignment and planner wiring, NVTB and the 30 Hz
//! channel, and agent hosting (SEAM-19 `HOSTABLE_PROVIDERS`).
#![forbid(unsafe_code)]

pub mod baseline;
#[cfg(feature = "baseline")]
pub mod intake;
pub mod provider;

pub use provider::serve_listener;
