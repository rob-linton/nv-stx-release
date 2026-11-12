//! `nv-stx-cp-006-telemetry-export`: CP-006 provider (process); implements SEAM-18.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`). S4.22 S2a makes the process `nv-stx-provider@cp-006`, a socket-activated `nvpv/1`
//! provider of the family `nv-stx.telemetry-export.v1` ([`provider`]; SEAM-18 owner ruling Q1), hosted by nv-stx-agent
//! on `providers/cp-006/nvpv.sock` (SEAM-12 0x0062; ruling Q11) and supervised by it when node.toml's interim
//! `[providers]` names `cp-006`. `main` adopts that one listener through `nv_stx_provider_sdk::activation::listener`
//! (SEAM-16 OD-EXT-36 (a)) and serves it.
//!
//! Not in this slice: the methods (`metrics_snapshot`, `audit_batches`, `audit_ack`; every dispatch is
//! `ERR_FEATURE_PLANNED`), `CONFIG_APPLY` of the sink configuration (S2b), the OTLP exporter and egress (S2b), the
//! spool (S3) and R2 audit delivery (S4).
#![forbid(unsafe_code)]

pub mod provider;

pub use provider::serve_listener;
