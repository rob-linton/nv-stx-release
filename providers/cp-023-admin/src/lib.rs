//! `nv-stx-cp-023-admin`: CP-023 provider (process); implements SEAM-17.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate. WP-M0-18 task 7 adds [`billing::model`], the pure
//! rating-v1 core (SEAM-25 §3.16).
#![forbid(unsafe_code)]

pub mod billing;
