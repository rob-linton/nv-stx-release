//! Rate plans and effective-dated versions (SEAM-25 §3.15): the pricing a rating run reads. Pure data; activation,
//! storage and the canonical digest arrive with the routes and the canonical encodings.

use nv_stx_billing::{Currency, MeterId, Money, RatingEngineVersion, RoundingMode, UnitPrice};
use nv_stx_types::id::{RatePlanId, RatePlanVersionId};

/// A rate version's lifecycle state (§3.15).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateVersionState {
    Draft = 1,
    Active = 2,
    Retired = 3,
}

/// One effective-dated version of a rate plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatePlanVersion {
    pub id: RatePlanVersionId,
    pub rate_plan: RatePlanId,
    /// 1, 2, … per rate plan.
    pub version: u32,
    pub state: RateVersionState,
    pub currency: Currency,
    /// Set at activation; aligned to `LEDGER_INTERVAL_MS`.
    pub effective_from_ms: i64,
    /// Set by the next activation or by retire.
    pub effective_until_ms: Option<i64>,
    pub engine: RatingEngineVersion,
    /// Default `HalfEven`.
    pub line_rounding: RoundingMode,
    /// Sorted by meter ID; at most one per meter.
    pub components: Vec<PriceComponent>,
    pub recurring: Vec<RecurringFee>,
    /// SHA-256 of the canonical encoding, set at activation (the encoding arrives in a later slice).
    pub digest: [u8; 32],
}

/// The price of one meter in a version, pinned to a meter definition version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriceComponent {
    pub meter: (MeterId, u32),
    pub pricing: Pricing,
}

/// How a component prices its quantity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pricing {
    PerUnit(UnitPrice),
    /// Each tier prices only the quantity inside it.
    Graduated(Vec<Tier>),
    /// The tier reached by the period total prices all of it.
    Volume(Vec<Tier>),
}

/// A tier: priced up to `up_to_pricing_units` cumulative pricing units of the period (`None` = unbounded, last only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier {
    pub up_to_pricing_units: Option<u128>,
    pub price: UnitPrice,
}

/// A fee charged in full for each billing period (§3.16.2 step 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringFee {
    pub name: String,
    pub amount: Money,
}

/// `LEDGER_INTERVAL_MS` (§3.28): 1 h, UTC aligned; the ledger identity's one definition (§3.27, `families.v1.toml`).
pub use nv_stx_billing::family::LEDGER_INTERVAL_MS;
