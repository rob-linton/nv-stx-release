//! `nv-stx-net`: listener binding, port registry and endpoint resolution (SEAM-12).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-12-network-topology.md`.
//! Bodies arrive with the work packages that own this crate. WP-D0-16 P4a adds the pure modules: the §3.1-§3.2 plane
//! model ([`plane`]), the §3.3 registry row types ([`registry`]), the pure half of the §3.4 bind procedure ([`bind`])
//! and the `NET_*` refusals ([`error`]). P4a-2 adds the generated [`registry::LISTENERS`] table; the IP half of the
//! socket-creating `Binder` follows.
//! SEAM-12 0.5 adds the listener `rustls::ServerConfig` builders for `tls.mgmt` and `tls.s3` ([`tls`]).
//! [`proc_ids`] is SEAM-13's one process-uid reader (§3.5 item 1, INV-ID-58), hosted here for layering.
//! [`endpoint`] is the §3.8.2-§3.8.4 endpoint lifecycle: aliases, states, generation bumps, tombstones, publication.
//! [`haproxy`] is the §3.10.2 frontend renderer and the §3.10.3 lint.
//! [`readiness`] is the §3.11.1 pool readiness model: states, reasons, the body and the evaluation rules.
#![forbid(unsafe_code)]
// Pure modules that judge configuration must not panic on it (SEAM-01 §3.11).
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

pub mod bind;
pub mod egress;
pub mod endpoint;
pub mod error;
mod generated;
pub mod haproxy;
// S5.8 slice 1 (WP-D4-08 task 1): an ingress group's network desired state and its frontend model
pub mod ingress;
pub mod plane;
pub mod proc_ids;
// S5.8 slice 4 (WP-D4-08 task 2): the §3.11.1 pool readiness model, pure; nv-stx-lb serves it on lb.readiness
pub mod readiness;
pub mod registry;
pub mod tls;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-12-network-topology.md`).
pub const SEAM_VERSION: &str = "1.0";
