//! `nv-stx-scenarios` library half: tooling that scenario drivers and benchmarks import (SEAM-01 §3.19).
//!
//! `sigv4`: the D36 raw-S3 driver's client-side SigV4 signer (`PLANS/implementation/notes/D36-sigv4-client-signer.md`).
//! `s3load`: the D36 T1 load driver and its null sink (`tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`).
#![forbid(unsafe_code)]

pub mod s3load;
pub mod sigv4;
