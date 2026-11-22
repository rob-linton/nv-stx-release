//! `nv-stx-billing`: meter definitions, metering-evidence records, ledger and rating identities (SEAM-25).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-25-billing-metering.md`.
//! Bodies arrive with the work packages that own this crate. WP-M0-18 task 7 (the §3.27 identity freeze) adds the
//! money identity ([`money`], `currencies.v1.toml`), the rating identity ([`rating_id`]), and the meter identity
//! ([`meter`], [`quantity`], `meters.v1.toml`), request classes ([`request_class`]) and the ledger identity
//! ([`family`], `families.v1.toml`) and the evidence identity ([`evidence`], `metering-evidence.v1.proto`). WP-D3-20
//! task 1 adds the producer counter table ([`producer`], §3.9) and the checkpoint position classifier ([`ledger`],
//! §3.11); task 2 adds the intake ledger record bodies ([`records`], §3.24) and the pure intake planner
//! ([`ledger::plan_batch`], §3.11).
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]
// SEAM-25 INV-BIL-06: billing code holds no floating-point type or arithmetic (CT-BIL-01)
#![deny(
    clippy::float_arithmetic,
    clippy::float_cmp,
    clippy::cast_precision_loss
)]

pub mod evidence;
pub mod family;
pub mod ledger;
pub mod meter;
pub mod money;
pub mod producer;
pub mod quantity;
pub mod rating_id;
pub mod records;
pub mod request_class;

pub use meter::{MeterId, MeterOrdinal};
pub use money::{BilError, Currency, Money, RoundingMode, UnitPrice};
pub use quantity::{BaseUnit, Quantity};
pub use rating_id::{DigestAlgorithm, RatingEngineVersion};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-25-billing-metering.md`).
pub const SEAM_VERSION: &str = "1.0";
