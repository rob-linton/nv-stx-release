//! `nv-stx-scenarios` library half: tooling that scenario drivers and benchmarks import (SEAM-01 §3.19).
//!
//! `sigv4`: the D36 raw-S3 driver's client-side SigV4 signer (`PLANS/implementation/notes/D36-sigv4-client-signer.md`).
//! `s3load`: the D36 T1 load driver and its null sink (`tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`).
//! `scenario`: the `scenario.toml` v1 format and the `scenario run` driver (WP-D1-09 task 1).
//! `mgmt`, `probes`: WP-D1-09 task 3, the management-API `GET` transport and the standard fsp01 health probes (per
//! SEAM-01 §3.20).
//! `lab_inventory`: WP-D4-01 task 3, the `lab-inventory record` step that judges one card's read-only probe set
//! against its platform BOM and writes one run record.
#![forbid(unsafe_code)]

pub mod lab_inventory;
pub mod mgmt;
pub mod probes;
pub mod s3load;
pub mod scenario;
pub mod sigv4;
