//! `nv-stx-cp-019-tikv-metadata`: CP-019 provider (static); implements SEAM-03.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-M0-11 task 1 adds `client`: the pinned, vendored TiKV client's configuration (meta-plane mTLS only) and the
//! process crypto-provider precondition. The broker arrives with WP-M0-11 task 3.
#![forbid(unsafe_code)]

pub mod client;
