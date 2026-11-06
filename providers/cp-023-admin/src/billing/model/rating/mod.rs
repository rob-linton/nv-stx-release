//! Rating (SEAM-25 §3.16). [`exact`] is the arbitrary-precision rational and the one rounding step; [`v1`] is the
//! `rating-v1` engine. Every engine version stays compiled, so a finalized invoice recomputes to its digest
//! (INV-BIL-34).

pub mod exact;
pub mod v1;

pub use nv_stx_billing::RatingEngineVersion;
