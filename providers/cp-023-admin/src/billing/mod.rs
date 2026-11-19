//! CP-023 billing (SEAM-25): the pure [`model`] (no I/O, no clock, no float) and (S4.20 P1b-3b2) the host tick's
//! [`intake`] over storage's generic provider-record operations; the closer and the `/billing/*` handlers come later.
// SEAM-25 INV-BIL-06: billing code holds no floating-point type or arithmetic (CT-BIL-01)
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss
)]

pub mod intake;
pub mod model;
