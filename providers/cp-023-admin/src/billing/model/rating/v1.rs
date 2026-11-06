//! `rating-v1` (SEAM-25 §3.16.2), first slice: one plan segment with flat (untiered) per-meter prices, included
//! quantities consumed before pricing (step 3), one exact amount per meter (step 5) rounded once with the version's
//! line rounding (step 6), and a total that is the exact sum of the rounded lines. Lines are in §3.16.3 order (by meter
//! ID).
//!
//! Not yet here (later task-7 slices): segments and plan changes, tiers and `Volume` pricing, the meter's quantity
//! rounding (the catalogue does not carry it yet), recurring fees, corrections, adjustments, gap checks, and the
//! canonical input/result encodings with their SHA-256 digests.

use std::collections::BTreeMap;

use num_bigint::{BigInt, BigUint};
use nv_stx_billing::meter::by_ordinal;
use nv_stx_billing::{BilError, Currency, MeterOrdinal, Money, Quantity, RoundingMode, UnitPrice};

use super::RatingEngineVersion;
use super::exact::{Exact, round_to_minor};

/// The price of one meter in the rate version: a flat unit price per pricing unit, and the period allowance in base
/// units (the sum of its `IncludedQuantity` entitlements).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeterPrice {
    pub meter: MeterOrdinal,
    pub price: UnitPrice,
    pub included: Quantity,
}

/// What a flat rating run takes. `usage` rows (closed roll-ups) are summed per meter across attribution keys.
#[derive(Clone, Debug)]
pub struct FlatRatingInputs {
    pub engine: RatingEngineVersion,
    pub currency: Currency,
    pub line_rounding: RoundingMode,
    pub prices: Vec<MeterPrice>,
    pub usage: Vec<(MeterOrdinal, Quantity)>,
}

/// One invoice line: the meter, its summed quantity, the quantity priced after the allowance, and the amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub meter: MeterOrdinal,
    pub quantity: Quantity,
    pub priced_quantity: Quantity,
    pub amount: Money,
}

/// The lines, in §3.16.3 order, and their exact total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatRatingResult {
    pub lines: Vec<Line>,
    pub total: Money,
}

/// Why a run produced no result (no partial invoice is ever returned, step 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RatingError {
    /// A money or arithmetic refusal (`BIL_CURRENCY_MISMATCH`, `BIL_ARITHMETIC_OVERFLOW`).
    Bil(BilError),
    /// The inputs name another engine (`BIL_RATE_VERSION_INVALID`).
    EngineUnsupported,
    /// A price or usage row names a meter the catalogue does not have (`BIL_RATE_VERSION_INVALID`).
    UnknownMeter(MeterOrdinal),
    /// Two prices for one meter (`BIL_RATE_VERSION_INVALID`).
    DuplicatePrice(MeterOrdinal),
}

impl RatingError {
    /// The SEAM-25 error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Bil(e) => e.code(),
            Self::EngineUnsupported | Self::UnknownMeter(_) | Self::DuplicatePrice(_) => {
                "BIL_RATE_VERSION_INVALID"
            }
        }
    }
}

impl From<BilError> for RatingError {
    fn from(e: BilError) -> Self {
        Self::Bil(e)
    }
}

/// Rates `inputs` (pure: no clock, I/O, environment, hash-map iteration or float; INV-BIL-07).
///
/// # Errors
/// [`RatingError`]; any overflow fails the whole run.
pub fn rate_flat(inputs: &FlatRatingInputs) -> Result<FlatRatingResult, RatingError> {
    if inputs.engine != RatingEngineVersion::V1 {
        return Err(RatingError::EngineUnsupported);
    }
    let c = inputs.currency;
    // prices by meter ID (the §3.16.3 line order), each meter at most once and in the catalogue
    let mut prices: BTreeMap<&'static str, MeterPrice> = BTreeMap::new();
    for p in &inputs.prices {
        let row = by_ordinal(p.meter).ok_or(RatingError::UnknownMeter(p.meter))?;
        if p.price.currency() != c {
            return Err(BilError::CurrencyMismatch.into());
        }
        if prices.insert(row.id.as_str(), *p).is_some() {
            return Err(RatingError::DuplicatePrice(p.meter));
        }
    }
    // step 2: sum each meter's quantity across rows
    let mut usage: BTreeMap<MeterOrdinal, Quantity> = BTreeMap::new();
    for &(m, q) in &inputs.usage {
        by_ordinal(m).ok_or(RatingError::UnknownMeter(m))?;
        let sum = usage.entry(m).or_insert(Quantity(0));
        *sum = sum.checked_add(q)?;
    }
    let mut lines = Vec::with_capacity(prices.len());
    let mut total = Money::zero(c);
    for p in prices.values() {
        let row = by_ordinal(p.meter).ok_or(RatingError::UnknownMeter(p.meter))?;
        let quantity = usage.get(&p.meter).copied().unwrap_or(Quantity(0));
        // step 3: the allowance is consumed first; only the remainder is priced, never below zero
        let priced = quantity.checked_sub(p.included)?.max(Quantity(0));
        // step 5: q × price.value / (base_units_per_pricing_unit × 10^price.scale), exact
        let num = BigInt::from(priced.0) * BigInt::from(p.price.value());
        let den = BigUint::from(row.pricing_basis.base_units_per_pricing_unit)
            * BigUint::from(10u8).pow(u32::from(p.price.scale()));
        let exact = Exact::ratio(num, den).ok_or(BilError::ArithmeticOverflow)?;
        // step 6: rounded once to minor units
        let amount = Money::from_minor(c, round_to_minor(&exact, c, inputs.line_rounding)?)?;
        total = total.checked_add(amount)?;
        lines.push(Line {
            meter: p.meter,
            quantity,
            priced_quantity: priced,
            amount,
        });
    }
    Ok(FlatRatingResult { lines, total })
}
