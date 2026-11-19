//! CP-023 billing (SEAM-25): the pure [`model`] (no I/O, no clock, no float) and (S4.20 P1b-3b2) the host tick's
//! [`intake`] over storage's generic provider-record operations, and (P1b-3c1) the first `/billing/*` handler, the
//! provisional [`usage_route`]; (S4.20 P2-4) the interval closer, which the intake runs after each namespace's intake;
//! the other handlers come later.
// SEAM-25 INV-BIL-06: billing code holds no floating-point type or arithmetic (CT-BIL-01)
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss
)]

mod closer;
pub mod intake;
pub mod model;
pub mod usage_route;
