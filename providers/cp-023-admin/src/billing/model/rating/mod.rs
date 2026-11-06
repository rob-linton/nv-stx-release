//! Rating (SEAM-25 §3.16). [`exact`] is the arbitrary-precision rational and the one rounding step; [`interface`] is
//! §3.16.1's inputs and result; [`v1`] is the `rating-v1` engine. Every engine version stays compiled, so a finalized
//! invoice recomputes to its digest (INV-BIL-34).

pub mod exact;
pub mod interface;
pub mod v1;

pub use interface::{RatingInputs, RatingResult};
pub use nv_stx_billing::RatingEngineVersion;
pub use v1::RatingError;

/// Rates `inputs` with the engine they name (§3.16.1). Pure: no clock, randomness, I/O, environment, locale, hash-map
/// iteration or floating point (INV-BIL-07).
///
/// # Errors
/// [`RatingError`]: `EngineUnsupported` for an engine this release does not compile, otherwise the engine's own.
pub fn rate(inputs: &RatingInputs) -> Result<RatingResult, RatingError> {
    if inputs.engine == RatingEngineVersion::V1 {
        v1::rate(inputs)
    } else {
        Err(RatingError::EngineUnsupported)
    }
}
