//! `nv-stx-cp-020-rack-telemetry`: CP-020 provider (process); implements SEAM-18.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`). WP-D3-21 slice 1 makes the process `nv-stx-provider@cp-020`, a socket-activated
//! `nvpv/1` provider of the family `nv-stx.telemetry.v1` ([`provider`]), over the pure core of the reliable 1 Hz
//! baseline ([`baseline`]): checkpoint-only intake and interval close, one replay ring per scope, and a cursor that
//! resumes or resets (SEAM-18 §3.21). `main` adopts the socket units' two listeners through
//! `nv_stx_provider_sdk::activation::listeners` (SEAM-16 OD-EXT-36 (a)) and serves them: `nvpv` for the hosting
//! data service (nv-stx-lb), and since slice 3 `mgmt` (`provider-mgmt/cp-020/mgmt.sock`) for nv-stx-agent's
//! management session, which nv-stx-agent supervises when node.toml's interim `[providers]` names `cp-020`.
//!
//! WP-D3-21 slice 4 adds `intake` (feature `baseline`): the collectors' `cp020.telemetry.checkpoint` listener
//! (SEAM-12 0x0004), NVTC over TLS 1.3 mTLS into the same baseline, behind an `intake::PeerAdmitter` and fail
//! closed; `main` does not serve it yet (no `svc` identity exists until S4.17).
//!
//! S4.21 adds the first management route: the routed racks snapshot (`provider::mgmt_handle`), `nvstx.racks.snapshot.v1`
//! of the agent's target chain from the one baseline both sessions share (`provider::SharedState`).
//!
//! S4.21 tasks 3-4 add `fast`: the 30 Hz fast sessions (SEAM-18 §3.22): the ticket check against the agent's issuer
//! key, the rotating endpoint certificate, the routed `POST N/observability/racks/sessions` answer, and (feature
//! `quic`) the WebTransport listener with hello / hello-ack, close codes and NVTF datagrams from a [`fast::FastSource`].
//!
//! Not in these slices: the SSE listener, MD lease, assignment and planner wiring, NVTB intake (so no live fast source:
//! every fast session says `fast_source: "none"`), the other management routes (`ERR_FEATURE_PLANNED`), and nv-stx-lb
//! hosting.
#![forbid(unsafe_code)]

pub mod baseline;
pub mod fast;
#[cfg(feature = "baseline")]
pub mod intake;
pub mod provider;

pub use provider::serve_listener;
