//! `nv-stx-cp-022-kms-adapters`: CP-022 KMS custody adapters (static into nv-stx-kms only); implements SEAM-22 §3.17.
//!
//! Depends on `nv-stx-kms-core` only through its `custody` module (SEAM-01 `[kms-providers]`, CT-WS-37).
//!
//! * [`software`]: `local-software` custody on `aws-lc-rs` (WP-D3-14 task 4, first slice).
#![forbid(unsafe_code)]

pub mod software;
