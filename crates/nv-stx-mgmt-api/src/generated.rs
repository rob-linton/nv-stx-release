//! Code `cargo xtask codegen` writes into `src/generated/` (SEAM-01 §3.17). The files there are committed and checked
//! byte for byte by `cargo xtask codegen --check` (CT-WS-13), so they are never edited by hand and never reformatted.

/// The compiled route registry (generator `route-registry`, from `schemas/openapi/route-registry.v1.json`).
#[rustfmt::skip]
pub mod routes;
