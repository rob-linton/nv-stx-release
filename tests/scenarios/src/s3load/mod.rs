//! The D36 T1 raw-S3 load driver and its null sink (`tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`).
//! Product-independent test tooling (layer T): nothing here enters a release graph.
//!
//! - [`data`]: seeded, unique-per-object data and its MD5 / SHA-256 (`gen.rs`; `gen` is reserved in edition 2024).
//! - [`http1`]: a minimal HTTP/1.1 layer with bounded heads and streamed bodies.
//! - [`count`]: the counting rules, the only place bytes are credited.
//! - [`tls`]: rustls on aws-lc-rs; the driver verifies the server against given CAs only.
//! - [`driver`]: the load driver. [`sink`]: the null sink with fault injection.

pub mod count;
#[path = "gen.rs"]
pub mod data;
pub mod driver;
pub mod http1;
pub mod sink;
pub mod tls;
