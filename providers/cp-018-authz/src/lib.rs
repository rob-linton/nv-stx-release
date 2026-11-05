//! `nv-stx-cp-018-authz`: CP-018 provider (static); implements SEAM-14.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! So far `access` (SEAM-14 §3.14 "Access check details", 0.23, WP-D3-07 S1): the ordered DACL access check over
//! `nv_stx_auth::windows` descriptors. The SID resolver, the `AuthorizationEvaluator` and propagation arrive with
//! the later WP-D3-07 slices.
#![forbid(unsafe_code)]

pub mod access;
