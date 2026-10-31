//! `nv-stx-cp-011-crypto-at-rest`: CP-011 provider (cdylib); implements SEAM-16.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

// SEAM-01 OD-WS-04: declared link-mode "cdylib" (default (b)); the export shim crate nv-stx-provider-abi is
// created only when SEAM-16 OD-EXT-03 selects cdylib, so no service depends on this crate yet.
