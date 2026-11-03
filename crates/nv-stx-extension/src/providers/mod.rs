//! Hosting of trusted providers by the data services (SEAM-16 §3.19.3).
//!
//! `cabi` is the provisional `CAbiModule` loader of the provider C ABI v1 (§3.19.4), compiled only under the
//! non-default feature `cabi-prototype`. It exists for the CT-EXT-46 cdylib-vs-static prototype while SEAM-01 OD-WS-04
//! and SEAM-16 OD-EXT-03 are open; no service enables the feature, and `cargo xtask check-layers` refuses an artifact
//! that does (CT-EXT-95).

// SEAM-01 INV-WS-05: `providers::cabi` is an allowlisted unsafe module (schemas/workspace/unsafe-allowlist.toml),
// provisional until OD-EXT-03 is decided.
#[cfg(feature = "cabi-prototype")]
#[allow(unsafe_code)]
pub mod cabi;
