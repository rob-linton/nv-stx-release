//! CP-023 billing (SEAM-25). Today only the pure [`model`]: no I/O, no clock, no float; intake, ledger, closer and
//! the `/billing/*` handlers arrive with DEV-3.
// SEAM-25 INV-BIL-06: billing code holds no floating-point type or arithmetic (CT-BIL-01)
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss
)]

pub mod model;
