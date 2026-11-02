//! `nv-stx-kernel`: authority, scoped capabilities, publication and protection guards, fencing, buffer and resource lifetimes; owns no seam (SEAM-01 §3.5).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate. So far: [`authority`], minting the trusted
//! `RequestContext` from authenticated namespace authority (WP-D0-13 task 1, SEAM-02 §3.13, INV-DM-09).
#![forbid(unsafe_code)]

pub mod authority;
