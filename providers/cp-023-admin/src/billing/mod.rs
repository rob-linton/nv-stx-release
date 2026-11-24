//! CP-023 billing (SEAM-25): the pure [`model`] (no I/O, no clock, no float) and (S4.20 P1b-3b2) the host tick's
//! [`intake`] over storage's generic provider-record operations, and (P1b-3c1) the first `/billing/*` handler, the
//! provisional [`usage_route`]; (S4.20 P2-4) the interval closer, which the intake runs after each namespace's intake;
//! (S4.20 P3) the [`invoice_route`]s with the model's [`invoice_record`] binding; (S4.20 P4a) the credit-note and
//! payment-record [`document_route`]s; (S4.20 P4b2) the [`adjustment_route`]s of a draft invoice and the usage
//! [`reconcile_route`]s; the other handlers come later.
// SEAM-25 INV-BIL-06: billing code holds no floating-point type or arithmetic (CT-BIL-01)
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss
)]

pub mod adjustment_route;
mod closer;
pub mod document_route;
pub mod intake;
pub mod invoice_record;
pub mod invoice_route;
pub mod model;
pub mod reconcile_route;
pub mod usage_route;
