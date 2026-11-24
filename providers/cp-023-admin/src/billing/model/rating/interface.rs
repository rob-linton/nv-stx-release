//! The rating interface (SEAM-25 §3.16.1): what a run takes and what it returns. [`super::rate`] dispatches on the
//! engine version.
//!
//! Differences from the seam's sketch, each to be closed by a later slice or the daily docs PR: usage rows carry no
//! attribution key (rating sums across attribution, step 2); adjustments are money adjustments only (quantity
//! adjustments, `Estimate` and `AcceptGap` arrive with gap coverage in step 1); errors are CP-023's `RatingError`
//! (its `code()` gives the `BIL_*` code); the result carries no digests (the canonical encodings arrive later).

use nv_stx_billing::{
    Currency, MeterId, MeterOrdinal, Money, Quantity, RatingEngineVersion, UnitPrice,
};
use nv_stx_types::id::{
    AdjustmentId, BillingAccountId, BillingPlanId, EntitlementId, RatePlanVersionId,
    UsageCorrectionId,
};

use crate::billing::model::pricing::RatePlanVersion;

/// The billing period `[start_ms, end_ms)`, aligned to `LEDGER_INTERVAL_MS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BillingPeriod {
    pub start_ms: i64,
    pub end_ms: i64,
}

/// One plan segment of the period: `[start_ms, end_ms)` under one rate version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanSegment {
    pub start_ms: i64,
    pub end_ms: i64,
    pub rate_version: RatePlanVersion,
    pub plan: BillingPlanId,
}

/// A ledger interval's state (§3.12.2); rating takes only the closed ones.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntervalState {
    Open = 1,
    Closing = 2,
    Closed = 3,
    ClosedWithGaps = 4,
}

/// One closed usage roll-up: a meter's quantity in one ledger interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageRollup {
    pub meter: MeterOrdinal,
    pub interval_start_ms: i64,
    pub quantity: Quantity,
    pub state: IntervalState,
}

/// A linked usage correction consumed by this draft (§3.12.3): a signed delta for one meter and interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageCorrectionInput {
    pub id: UsageCorrectionId,
    pub meter: MeterOrdinal,
    pub interval_start_ms: i64,
    pub delta: Quantity,
}

/// An `IncludedQuantity` entitlement: a period allowance of `included` base units of `meter` (step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntitlementInput {
    pub id: EntitlementId,
    pub meter: MeterOrdinal,
    pub included: Quantity,
}

/// An explicit money adjustment (§3.18), appended as its own line (step 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdjustmentInput {
    pub id: AdjustmentId,
    pub amount: Money,
    /// (S4.20 P4b2) An `Estimate` adjustment: its line is `LineKind::Estimate` (its own, separately identified line,
    /// §3.18), not `Adjustment`; its amount counts in `adjustments_total` as every adjustment's does.
    pub estimate: bool,
}

/// Everything a rating run reads; nothing else (no clock, no store).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatingInputs {
    pub engine: RatingEngineVersion,
    pub account: BillingAccountId,
    pub currency: Currency,
    pub period: BillingPeriod,
    /// Ascending, contiguous, covering the period.
    pub segments: Vec<PlanSegment>,
    /// Closed rows only.
    pub usage: Vec<UsageRollup>,
    pub corrections: Vec<UsageCorrectionInput>,
    pub entitlements: Vec<EntitlementInput>,
    pub adjustments: Vec<AdjustmentInput>,
}

/// The kind of an invoice line (§3.17); this slice produces `Usage`, `Recurring` and `Adjustment`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LineKind {
    Usage = 1,
    Recurring = 2,
    Correction = 3,
    Adjustment = 4,
    Estimate = 5,
    TrueUp = 6,
}

/// Where a line's amount comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceRef {
    RateVersion(RatePlanVersionId),
    Correction(UsageCorrectionId),
    Adjustment(AdjustmentId),
    /// A recurring fee of the rate version, by name.
    Fee(String),
}

/// One invoice line (§3.17 `InvoiceLine`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceLine {
    pub kind: LineKind,
    pub meter: Option<(MeterId, u32)>,
    pub segment: Option<(i64, i64)>,
    pub tier_index: Option<u16>,
    pub quantity_base_units: Option<i128>,
    pub unit_price: Option<UnitPrice>,
    pub amount: Money,
    pub refs: Vec<SourceRef>,
}

/// A run's lines in §3.16.3 order and their exact sums.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatingResult {
    pub lines: Vec<InvoiceLine>,
    /// Usage and recurring lines.
    pub subtotal: Money,
    pub adjustments_total: Money,
    pub total: Money,
}
