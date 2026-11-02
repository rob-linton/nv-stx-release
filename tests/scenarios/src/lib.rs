//! `nv-stx-scenarios` library half: tooling that scenario drivers and benchmarks import (SEAM-01 §3.19).
//!
//! `sigv4`: the D36 raw-S3 driver's client-side SigV4 signer (`PLANS/implementation/notes/D36-sigv4-client-signer.md`).
#![forbid(unsafe_code)]

pub mod sigv4;
