//! `nv-stx-cp-016-repair`: CP-016 provider (static); implements SEAM-16.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//!
//! S4.4 slice 2 (WP-D3-04 task 1): [`scrub`], the planner that picks which sealed segments are re-read and verified,
//! and when (least recently scrubbed first, under a byte rate). It plans only. S4.4 slice 3: storage routes each corrupt
//! record the scrub finds to the S4.12b repair (an erasure-coded member through its stripe, a copy from another copy).
#![forbid(unsafe_code)]

pub mod scrub;
