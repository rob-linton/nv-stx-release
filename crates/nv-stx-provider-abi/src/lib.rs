//! `nv-stx-provider-abi`: the export shim of the provider C ABI v1 for Rust providers built as `cdylib`
//! (SEAM-16 §3.19.4; the normative text is `schemas/ffi/ext-provider-abi.v1.h`).
//!
//! Provisional (SEAM-16 0.19, SEAM-01 0.47; WP-M0-15 F46): it exists for the CT-EXT-46 cdylib-vs-static prototype
//! while OD-EXT-03 / OD-WS-04 stay open. A provider author writes safe Rust against [`CAbiProvider`] and calls
//! [`export_provider!`] once; the shim exports `nvstx_provider_query_v1` and the six table functions. Every export
//! wraps `catch_unwind`: a panic returns `NVSTX_E_PANIC` and fail-stops the provider library for the life of the
//! process, so no unwind ever crosses the ABI (MVP §4 L292).
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "0.20";

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
pub mod generated;

pub use generated::abi;
pub use generated::{CAbiProvider, Submitted, is_fail_stopped};
