//! Hosting of trusted providers by the data services (SEAM-16 §3.19.3).
//!
//! `cabi` is the provisional `CAbiModule` loader of the provider C ABI v1 (§3.19.4), compiled only under the
//! non-default feature `cabi-prototype`. It exists for the CT-EXT-46 cdylib-vs-static prototype while SEAM-01 OD-WS-04
//! and SEAM-16 OD-EXT-03 are open. One artifact feature may enable it, nv-stx-storage's `data-path`, and only to load
//! the family `nv-stx.ec.v1` through [`ec`] (the XO's ruling of 12 November 2026 under OD-EXT-03 interim (b));
//! `cargo xtask check-layers` refuses every other artifact or feature that does (CT-EXT-95).

// SEAM-01 INV-WS-05: `providers::cabi` is an allowlisted unsafe module (schemas/workspace/unsafe-allowlist.toml),
// provisional until OD-EXT-03 is decided.
#[cfg(feature = "cabi-prototype")]
#[allow(unsafe_code)]
pub mod cabi;

// S4.12: the host side of `nv-stx.ec.v1`, the one family a product artifact loads through `cabi` (safe code)
#[cfg(feature = "cabi-prototype")]
pub mod ec;
