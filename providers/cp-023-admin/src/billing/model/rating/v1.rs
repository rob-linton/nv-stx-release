//! `rating-v1` (SEAM-25 §3.16.2).
//!
//! - [`rate`] is the §3.16.1 run over `RatingInputs`: aligned contiguous segments, closed usage plus linked
//!   corrections (step 2), allowances consumed in interval order on priced intervals only (step 3), `PerUnit`,
//!   `Graduated` and `Volume` pricing, each segment in its own version's mode, with the tier position (every priced
//!   quantity of the period) carried across segments, `Volume`'s tier index k taken under the last segment's version
//!   that prices the meter `Volume` and each `Volume` segment priced at its own version's tier min(k, highest) (step 4;
//!   SEAM-25 owner rulings, nv-stx3, 7 November 2026), one exact amount per (meter, segment, tier) rounded once
//!   with that version's line rounding (steps 5-6), the first segment's recurring fees (step 7), money adjustments
//!   (step 8), exact totals and no partial result (step 9).
//! - [`rate_flat`] is the single-segment flat form of the first slice.
//!
//! Not yet here (later task-7 slices): step 1's gap coverage (`Estimate`/`AcceptGap`), quantity adjustments, the
//! meter's quantity rounding (the catalogue does not carry it yet), and the canonical input/result encodings with
//! their SHA-256 digests.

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
    /// Inputs that break a §3.16.2 step 1 or §3.15 structural rule: the period or segments not aligned, contiguous
    /// and covering; tiers not strictly ascending with only the last unbounded; a row outside the period
    /// (`BIL_RATE_VERSION_INVALID`).
    InvalidInputs(&'static str),
    /// A usage row that is not `Closed` or `ClosedWithGaps` (`BIL_INTERVAL_NOT_CLOSED`).
    IntervalNotClosed,
    /// A `ClosedWithGaps` row: step 1 needs every gap covered by an `Estimate` or `AcceptGap` adjustment, and the
    /// inputs cannot carry that coverage yet (`BIL_UNRESOLVED_GAP`; SEAM-25 owner ruling, nv-stx3, 7 November 2026).
    UnresolvedGap,
    /// An interval whose usage plus corrections is negative: a reconciliation discrepancy, never a negative charge or
    /// a silent zero (INV-BIL-39; `BIL_UNRESOLVED_GAP`, the registry having no discrepancy code; owner ruling).
    NegativeNet(MeterOrdinal),
}

impl RatingError {
    /// The SEAM-25 error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Bil(e) => e.code(),
            Self::EngineUnsupported
            | Self::UnknownMeter(_)
            | Self::DuplicatePrice(_)
            | Self::InvalidInputs(_) => "BIL_RATE_VERSION_INVALID",
            Self::IntervalNotClosed => "BIL_INTERVAL_NOT_CLOSED",
            Self::UnresolvedGap | Self::NegativeNet(_) => "BIL_UNRESOLVED_GAP",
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

// ---------------------------------------------------------------------------------------------------------------
// §3.16.1 `rate` over `RatingInputs`: segments, tiers, recurring fees, corrections and money adjustments.
// ---------------------------------------------------------------------------------------------------------------

use std::collections::BTreeSet;

use nv_stx_billing::meter::by_id;

use super::interface::{
    IntervalState, InvoiceLine, LineKind, RatingInputs, RatingResult, SourceRef,
};
use crate::billing::model::pricing::{LEDGER_INTERVAL_MS, Pricing, RatePlanVersion, Tier};

fn aligned(t: i64) -> bool {
    t.checked_rem(LEDGER_INTERVAL_MS) == Some(0)
}

fn invalid(why: &'static str) -> RatingError {
    RatingError::InvalidInputs(why)
}

/// A version's components by meter ordinal, each checked: catalogue meter, at most once, valid tiers, the run's
/// currency.
fn components(
    v: &RatePlanVersion,
    c: Currency,
) -> Result<BTreeMap<MeterOrdinal, Pricing>, RatingError> {
    if v.engine != RatingEngineVersion::V1 {
        return Err(RatingError::EngineUnsupported);
    }
    if v.currency != c {
        return Err(BilError::CurrencyMismatch.into());
    }
    let mut out = BTreeMap::new();
    for comp in &v.components {
        let row =
            by_id(comp.meter.0.as_str()).ok_or(invalid("component meter not in the catalogue"))?;
        if row.version != comp.meter.1 {
            return Err(invalid("the pinned meter version is not in the catalogue"));
        }
        let tiers: &[Tier] = match &comp.pricing {
            Pricing::PerUnit(p) => {
                if p.currency() != c {
                    return Err(BilError::CurrencyMismatch.into());
                }
                &[]
            }
            Pricing::Graduated(t) | Pricing::Volume(t) => t,
        };
        if matches!(comp.pricing, Pricing::Graduated(_) | Pricing::Volume(_)) {
            check_tiers(tiers, c)?;
        }
        if out.insert(row.ordinal, comp.pricing.clone()).is_some() {
            return Err(RatingError::DuplicatePrice(row.ordinal));
        }
    }
    Ok(out)
}

/// §3.15: tiers non-empty, strictly ascending, only the last unbounded, all in the run's currency.
fn check_tiers(tiers: &[Tier], c: Currency) -> Result<(), RatingError> {
    let mut prev: u128 = 0;
    for (k, t) in tiers.iter().enumerate() {
        if t.price.currency() != c {
            return Err(BilError::CurrencyMismatch.into());
        }
        let last = k.checked_add(1) == Some(tiers.len());
        match t.up_to_pricing_units {
            Some(u) if u > prev => prev = u,
            Some(_) => return Err(invalid("tiers are not strictly ascending")),
            None if last => {}
            None => return Err(invalid("only the last tier may be unbounded")),
        }
    }
    if tiers.is_empty() {
        return Err(invalid("a tiered price has no tier"));
    }
    Ok(())
}

/// A tier bound in base units.
fn bound(t: &Tier, basis: u128) -> Result<Option<i128>, RatingError> {
    t.up_to_pricing_units
        .map(|u| {
            u.checked_mul(basis)
                .and_then(|b| i128::try_from(b).ok())
                .ok_or(RatingError::Bil(BilError::ArithmeticOverflow))
        })
        .transpose()
}

fn line_amount(
    q: i128,
    price: &UnitPrice,
    basis: u128,
    c: Currency,
    mode: RoundingMode,
) -> Result<Money, RatingError> {
    let num = BigInt::from(q) * BigInt::from(price.value());
    let den = BigUint::from(basis) * BigUint::from(10u8).pow(u32::from(price.scale()));
    let exact = Exact::ratio(num, den).ok_or(BilError::ArithmeticOverflow)?;
    Ok(Money::from_minor(c, round_to_minor(&exact, c, mode)?)?)
}

/// `rating-v1` over [`RatingInputs`] (§3.16.2 steps 1-9; step 1's gap coverage and quantity adjustments are later
/// slices).
///
/// # Errors
/// [`RatingError`]; no partial result.
#[allow(clippy::too_many_lines)] // the algorithm reads top to bottom in the seam's step order
pub fn rate(i: &RatingInputs) -> Result<RatingResult, RatingError> {
    if i.engine != RatingEngineVersion::V1 {
        return Err(RatingError::EngineUnsupported);
    }
    let c = i.currency;
    let (p0, p1) = (i.period.start_ms, i.period.end_ms);
    // step 1: the period and its segments: aligned, ascending, contiguous, covering
    if !(p0 < p1 && aligned(p0) && aligned(p1)) {
        return Err(invalid("the period is empty or not aligned"));
    }
    let (Some(first), Some(last)) = (i.segments.first(), i.segments.last()) else {
        return Err(invalid("no plan segment"));
    };
    if first.start_ms != p0 || last.end_ms != p1 {
        return Err(invalid("the segments do not cover the period"));
    }
    let mut priced: Vec<BTreeMap<MeterOrdinal, Pricing>> = Vec::with_capacity(i.segments.len());
    for (k, s) in i.segments.iter().enumerate() {
        if !(s.start_ms < s.end_ms && aligned(s.start_ms) && aligned(s.end_ms)) {
            return Err(invalid("a segment is empty or not aligned"));
        }
        if let Some(next) = i.segments.get(k.saturating_add(1))
            && next.start_ms != s.end_ms
        {
            return Err(invalid("the segments are not contiguous"));
        }
        priced.push(components(&s.rate_version, c)?);
    }
    let segment_of = |t: i64| {
        i.segments
            .iter()
            .position(|s| s.start_ms <= t && t < s.end_ms)
    };
    let in_period = |m: MeterOrdinal, t: i64| -> Result<(), RatingError> {
        by_ordinal(m).ok_or(RatingError::UnknownMeter(m))?;
        if aligned(t) && p0 <= t && t < p1 {
            Ok(())
        } else {
            Err(invalid(
                "a usage or correction row is outside the period or not aligned",
            ))
        }
    };
    // step 2: q_i = usage plus corrections, per (meter, interval)
    let mut q: BTreeMap<(MeterOrdinal, i64), Quantity> = BTreeMap::new();
    for u in &i.usage {
        match u.state {
            IntervalState::Closed => {}
            IntervalState::ClosedWithGaps => return Err(RatingError::UnresolvedGap),
            IntervalState::Open | IntervalState::Closing => {
                return Err(RatingError::IntervalNotClosed);
            }
        }
        in_period(u.meter, u.interval_start_ms)?;
        let e = q
            .entry((u.meter, u.interval_start_ms))
            .or_insert(Quantity(0));
        *e = e.checked_add(u.quantity)?;
    }
    for x in &i.corrections {
        in_period(x.meter, x.interval_start_ms)?;
        let e = q
            .entry((x.meter, x.interval_start_ms))
            .or_insert(Quantity(0));
        *e = e.checked_add(x.delta)?;
    }
    if let Some(((m, _), _)) = q.iter().find(|(_, n)| n.0 < 0) {
        return Err(RatingError::NegativeNet(*m));
    }
    let unique = |n: usize, set: usize, what| {
        if n == set { Ok(()) } else { Err(invalid(what)) }
    };
    // Per the SEAM-25 owner ruling on #984 (nv-stx3, 7 November 2026), one UsageCorrection spans first..through
    // interval of one meter (§3.12.3), so its rows share an ID: (id, interval) is unique and one ID names one meter
    let mut correction_meter = BTreeMap::new();
    for x in &i.corrections {
        if *correction_meter.entry(x.id).or_insert(x.meter) != x.meter {
            return Err(invalid("a correction ID names two meters"));
        }
    }
    unique(
        i.corrections.len(),
        i.corrections
            .iter()
            .map(|x| (x.id, x.interval_start_ms))
            .collect::<BTreeSet<_>>()
            .len(),
        "a correction ID appears twice for one interval",
    )?;
    unique(
        i.entitlements.len(),
        i.entitlements
            .iter()
            .map(|x| x.id)
            .collect::<BTreeSet<_>>()
            .len(),
        "an entitlement ID appears twice",
    )?;
    unique(
        i.adjustments.len(),
        i.adjustments
            .iter()
            .map(|x| x.id)
            .collect::<BTreeSet<_>>()
            .len(),
        "an adjustment ID appears twice",
    )?;
    let mut allowance: BTreeMap<MeterOrdinal, i128> = BTreeMap::new();
    for e in &i.entitlements {
        by_ordinal(e.meter).ok_or(RatingError::UnknownMeter(e.meter))?;
        if e.included.0 < 0 {
            return Err(invalid("a negative included quantity"));
        }
        let a = allowance.entry(e.meter).or_insert(0);
        *a = a
            .checked_add(e.included.0)
            .ok_or(BilError::ArithmeticOverflow)?;
    }

    let mut lines: Vec<InvoiceLine> = Vec::new();
    let meters: BTreeSet<MeterOrdinal> = priced.iter().flat_map(|p| p.keys().copied()).collect();
    for m in meters {
        let row = by_ordinal(m).ok_or(RatingError::UnknownMeter(m))?;
        let basis = row.pricing_basis.base_units_per_pricing_unit;
        let is_volume = |s: usize| {
            matches!(
                priced.get(s).and_then(|p| p.get(&m)),
                Some(Pricing::Volume(_))
            )
        };
        // the last segment whose version prices the meter `Volume` picks k (owner ruling on mixed tier modes)
        let last_volume = (0..priced.len()).rev().find(|&s| is_volume(s));
        let mut left = allowance.get(&m).copied().unwrap_or(0);
        let mut position: i128 = 0; // cumulative priced base units of the period (step 4)
        let mut acc: BTreeMap<(usize, usize), i128> = BTreeMap::new(); // (segment, tier) -> base units
        for (&(_, t), &qi) in q.range((m, i64::MIN)..=(m, i64::MAX)) {
            // a negative net interval was refused above (INV-BIL-39)
            let qi = qi.0;
            let Some(seg) = segment_of(t) else {
                return Err(invalid("an interval outside every segment"));
            };
            // Per the SEAM-25 owner ruling (nv-stx3, 7 November 2026, #969 follow-up), usage under a version without a
            // price component for the meter consumes neither the allowance nor tier position
            let Some(pricing) = priced.get(seg).and_then(|p| p.get(&m)) else {
                continue;
            };
            // step 3: the allowance is consumed in interval order, on priced intervals only
            let take = qi.min(left);
            left = left.checked_sub(take).ok_or(BilError::ArithmeticOverflow)?;
            let mut rest = qi.checked_sub(take).ok_or(BilError::ArithmeticOverflow)?;
            if rest == 0 {
                continue;
            }
            match pricing {
                Pricing::PerUnit(_) | Pricing::Volume(_) => {
                    let e = acc.entry((seg, 0)).or_insert(0);
                    *e = e.checked_add(rest).ok_or(BilError::ArithmeticOverflow)?;
                    position = position
                        .checked_add(rest)
                        .ok_or(BilError::ArithmeticOverflow)?;
                }
                Pricing::Graduated(tiers) => {
                    // step 4: each part of the interval is priced at the tier its cumulative position falls in
                    for (k, tier) in tiers.iter().enumerate() {
                        let room = match bound(tier, basis)? {
                            Some(b) if position >= b => continue,
                            Some(b) => b
                                .checked_sub(position)
                                .ok_or(BilError::ArithmeticOverflow)?,
                            None => rest,
                        };
                        let part = rest.min(room);
                        let e = acc.entry((seg, k)).or_insert(0);
                        *e = e.checked_add(part).ok_or(BilError::ArithmeticOverflow)?;
                        position = position
                            .checked_add(part)
                            .ok_or(BilError::ArithmeticOverflow)?;
                        rest = rest.checked_sub(part).ok_or(BilError::ArithmeticOverflow)?;
                        if rest == 0 {
                            break;
                        }
                    }
                    if rest > 0 {
                        return Err(invalid(
                            "the period quantity exceeds the last Graduated tier",
                        ));
                    }
                }
            }
        }
        if let Some(seg) = last_volume.filter(|_| position > 0) {
            // step 4, Volume (owner rulings, nv-stx3, 7 November 2026): the last segment whose version prices the
            // meter `Volume` picks tier index k from the period total (`position`: every priced quantity of the period,
            // whatever each segment's mode); each `Volume` segment's quantity is priced at its own version's tier-k
            // price, clamped to its highest tier, one line per (meter, segment, tier). `PerUnit` and `Graduated`
            // segments keep their own pricing (each segment in its own version's mode).
            let Some(Pricing::Volume(tiers)) = priced.get(seg).and_then(|p| p.get(&m)) else {
                return Err(invalid("no Volume segment"));
            };
            let mut chosen = None;
            for (k, tier) in tiers.iter().enumerate() {
                if bound(tier, basis)?.is_none_or(|b| position <= b) {
                    chosen = Some(k);
                    break;
                }
            }
            let k = chosen.ok_or(invalid("the period total exceeds every Volume tier"))?;
            let mut retiered: BTreeMap<(usize, usize), i128> = BTreeMap::new();
            for ((s, t), qty) in acc {
                let key = match priced.get(s).and_then(|p| p.get(&m)) {
                    Some(Pricing::Volume(tiers_s)) => (s, k.min(tiers_s.len().saturating_sub(1))),
                    _ => (s, t),
                };
                let e = retiered.entry(key).or_insert(0);
                *e = e.checked_add(qty).ok_or(BilError::ArithmeticOverflow)?;
            }
            acc = retiered;
        }
        // steps 5-6: one exact amount per (meter, segment, tier), rounded once with that version's line rounding
        for ((seg, k), qty) in acc {
            let s = i.segments.get(seg).ok_or(invalid("segment index"))?;
            let v = &s.rate_version;
            let price = match priced.get(seg).and_then(|p| p.get(&m)) {
                Some(Pricing::PerUnit(p)) => *p,
                Some(Pricing::Graduated(t) | Pricing::Volume(t)) => {
                    t.get(k).ok_or(invalid("tier index"))?.price
                }
                None => return Err(invalid("unpriced segment in a line")),
            };
            lines.push(InvoiceLine {
                kind: LineKind::Usage,
                meter: Some((row.id.clone(), row.version)),
                segment: Some((s.start_ms, s.end_ms)),
                tier_index: Some(u16::try_from(k).map_err(|_| invalid("too many tiers"))?),
                quantity_base_units: Some(qty),
                unit_price: Some(price),
                amount: line_amount(qty, &price, basis, c, v.line_rounding)?,
                refs: vec![SourceRef::RateVersion(v.id)],
            });
        }
    }
    // step 7: recurring fees of the first segment's version, in full for the period
    for fee in &first.rate_version.recurring {
        if fee.amount.currency() != c {
            return Err(BilError::CurrencyMismatch.into());
        }
        lines.push(InvoiceLine {
            kind: LineKind::Recurring,
            meter: None,
            segment: Some((first.start_ms, first.end_ms)),
            tier_index: None,
            quantity_base_units: None,
            unit_price: None,
            amount: fee.amount,
            refs: vec![
                SourceRef::RateVersion(first.rate_version.id),
                SourceRef::Fee(fee.name.clone()),
            ],
        });
    }
    // step 8: money adjustments as their own lines, by adjustment ID
    let mut adjustments: Vec<_> = i.adjustments.iter().collect();
    adjustments.sort_by_key(|a| a.id);
    for a in adjustments {
        if a.amount.currency() != c {
            return Err(BilError::CurrencyMismatch.into());
        }
        lines.push(InvoiceLine {
            // (S4.20 P4b2) an Estimate is its own, separately identified line (§3.18)
            kind: if a.estimate {
                LineKind::Estimate
            } else {
                LineKind::Adjustment
            },
            meter: None,
            segment: None,
            tier_index: None,
            quantity_base_units: None,
            unit_price: None,
            amount: a.amount,
            refs: vec![SourceRef::Adjustment(a.id)],
        });
    }
    // §3.16.3 order: (kind, meter_id, segment_start, tier_index); recurring keep the version's order, adjustments by ID
    lines.sort_by(|a, b| {
        let key = |l: &InvoiceLine| {
            (
                l.kind,
                l.meter.as_ref().map(|(id, _)| id.as_str().to_owned()),
                l.segment.map(|s| s.0),
                l.tier_index,
            )
        };
        key(a).cmp(&key(b))
    });
    let mut subtotal = Money::zero(c);
    let mut adjustments_total = Money::zero(c);
    for l in &lines {
        // (S4.20 P4b2) an Estimate line is an adjustment's, as its Adjustment lines are
        if matches!(l.kind, LineKind::Adjustment | LineKind::Estimate) {
            adjustments_total = adjustments_total.checked_add(l.amount)?;
        } else {
            subtotal = subtotal.checked_add(l.amount)?;
        }
    }
    let total = subtotal.checked_add(adjustments_total)?;
    Ok(RatingResult {
        lines,
        subtotal,
        adjustments_total,
        total,
    })
}
