//! `nv-stx-cp-018-authz`: CP-018 provider (static); implements SEAM-14.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! So far `access` (SEAM-14 §3.14 "Access check details", 0.23, WP-D3-07 S1): the ordered DACL access check over
//! `nv_stx_auth::windows` descriptors; and `bucket_policy` (SEAM-14 §3.13, WP-D0-17 task 1): the product
//! `AuthorizationEvaluator`, the bucket policy over the owner-only base; and `sid_token` (SEAM-14 §3.14, WP-D3-07):
//! the SID resolver's token construction from the namespace's IdentityMapping rows; and `inherit` (SEAM-14 §3.14): an
//! object's effective descriptor from its nearest explicit ancestor folder. Propagation arrives with a later WP-D3-07
//! slice.
#![forbid(unsafe_code)]

pub mod access;
pub mod bucket_policy;
pub mod compose;
pub mod inherit;
pub mod sid_token;
pub mod windows_get;
