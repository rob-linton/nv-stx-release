//! `nv-stx-nvi-06-dts`: the NVI-06 DOCA Telemetry Service adapter (S4.28 slice 1, WP-D3-28 task 1), a read-only,
//! observe-only provider process `nv-stx-provider@nvi-06-dts` (SEAM-26 §3.14, §3.21).
//!
//! - [`client`]: the only network code. A GET-only, loopback-only, fixed-path HTTP/1.0 client for DTS's documented
//!   Prometheus export (`http://127.0.0.1:9100/metrics` on fsp01, evidence `s04-t6-dts-dms-pins-20261108`), with a hard
//!   size and time bound. It has no way to send another method, host or path, so the adapter never edits DTS.
//! - [`observe`]: the bounded Prometheus text reader (counter families only) and the state across reads: measured
//!   cadence, last success, counter resets (a decrease is a reset, counted), per-family update interval.
//! - [`provider`]: the `nvpv/1` side. The family is the descriptor's `nv-stx.telemetry.v1`; the adapter answers every
//!   `DISPATCH` `ERR_UNSUPPORTED` (its descriptor lists no operation, SEAM-26 INV-NVP-35) and reports each read to its
//!   host, nv-stx-agent, through the one host method `integration_status`.
//!
//! nv-stx-agent never links this crate (SEAM-01 INV-WS-09; SEAM-26 §3.1): it knows only the generic report body in
//! `nv_stx_platform::status`.
#![forbid(unsafe_code)]

pub mod client;
pub mod observe;
pub mod provider;
