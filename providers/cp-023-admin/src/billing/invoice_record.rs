//! S4.20 P3: the record binding of the invoice model (SEAM-25 §3.17, §3.24): [`model::invoice::Invoice`] to the typed
//! `0x1C` Invoice body (`nv_stx_billing::records::Invoice`, `schemas/records/bil/invoice.v1.proto` fields 1-21) and back.
//!
//! [`to_record`] then [`from_record`] gives the model back unchanged, and a decoded body re-encodes to the very bytes
//! stored (the record's fields are canonical: every amount a canonical i128 decimal of minor units, every quantity of
//! base units, a unit price as its normalised value and scale), so a replay or a GET answers the stored record byte
//! for byte. A body that breaks a rule here (an unknown code, a non-canonical number, an ID of the wrong length) is
//! refused, never repaired: the caller fails the read (INV-BIL-04).
//!
//! (S4.20 P4b1) Field 22 `line_count` and the finalization's field 10 `input_pages` bind too. The route stores
//! [`stored_form`] (the inline lines, the watermark without its intervals) and writes the rest as the finalization's
//! `0x1D` pages ([`pages_of`]).

use std::collections::BTreeMap;

use nv_stx_billing::records::{
    self, InvoiceFinalization, InvoiceGapRef, InvoiceIntervalRef, InvoiceLineRecord,
    InvoiceNamespaceWatermark, InvoiceRateVersion, InvoiceSourceRef, MAX_INPUT_PAGE_BYTES,
    invoice_source,
};
use nv_stx_billing::{Currency, MeterId, Money, RatingEngineVersion, UnitPrice};
use nv_stx_locks::time::TimeQuality;
use nv_stx_types::id::{
    AdjustmentId, BillingAccountId, GapRecordId, InvoiceId, NamespaceId, OperationId, PrincipalId,
    RatePlanVersionId, TenantId, UsageCorrectionId,
};
use prost::Message;

use crate::billing::model::invoice::{
    FinalizationRecord, GapRef, IntervalRef, Invoice, InvoiceLabels, InvoicePrefix, InvoiceState,
    MAX_INLINE_LINES, MeteringWatermark, NamespaceWatermark, RateVersionPin,
};
use crate::billing::model::pricing::RateVersionState;
use crate::billing::model::rating::interface::{
    BillingPeriod, IntervalState, InvoiceLine, LineKind, SourceRef, UsageRollup,
};

/// Why a stored body does not bind to the model.
pub type BindError = &'static str;

/// The `0x1C` body of `inv`, rated in `namespace` (the route's chain namespace).
#[must_use]
pub fn to_record(inv: &Invoice, namespace: &[u8; 16]) -> records::Invoice {
    records::Invoice {
        tenant_id: inv.tenant.as_bytes().to_vec(),
        invoice_id: inv.id.as_bytes().to_vec(),
        state: u32::from(inv.state as u8),
        revision: inv.revision,
        account_id: inv.account.as_bytes().to_vec(),
        period_start_ms: inv.period.start_ms,
        period_end_ms: inv.period.end_ms,
        currency: inv.currency.code().to_owned(),
        engine: inv.engine.as_str().to_owned(),
        rate_versions: inv
            .rate_versions
            .iter()
            .map(|p| InvoiceRateVersion {
                id: p.id.as_bytes().to_vec(),
                state: u32::from(p.state as u8),
                digest: p.digest.to_vec(),
            })
            .collect(),
        lines: inv.lines.iter().map(line_record).collect(),
        subtotal_minor: inv.subtotal.minor().to_string(),
        adjustments_total_minor: inv.adjustments_total.minor().to_string(),
        total_minor: inv.total.minor().to_string(),
        draft_inputs_digest: inv.draft_inputs_digest.to_vec(),
        watermark_period_end_ms: inv.watermark.period_end_ms,
        watermark: inv
            .watermark
            .namespaces
            .iter()
            .map(|n| InvoiceNamespaceWatermark {
                namespace_id: n.namespace.as_bytes().to_vec(),
                intervals: n.intervals.iter().map(interval_record).collect(),
                intervals_digest: n.intervals_digest.to_vec(),
                gaps: n
                    .gaps
                    .iter()
                    .map(|g| InvoiceGapRef {
                        gap_id: g.id.as_bytes().to_vec(),
                        namespace_id: g.namespace.as_bytes().to_vec(),
                        covered_by: g
                            .covered_by
                            .map_or_else(Vec::new, |a| a.as_bytes().to_vec()),
                    })
                    .collect(),
            })
            .collect(),
        development_clock: inv.labels.development_clock,
        development_interval: inv.labels.development_interval,
        finalization: inv.finalization.as_ref().map(|f| InvoiceFinalization {
            prefix: f.prefix.as_str().to_owned(),
            seq: f.seq,
            number: f.number.clone(),
            finalized_at_ms: f.finalized_at_ms,
            time_quality: u32::from(f.time_quality.code()),
            inputs_digest: f.inputs_digest.to_vec(),
            idempotency_key: f.idempotency_key.clone(),
            actor: f.actor.as_bytes().to_vec(),
            operation: f.operation.as_bytes().to_vec(),
            input_pages: f.input_pages,
        }),
        namespace_id: namespace.to_vec(),
        line_count: inv.line_count,
    }
}

/// (S4.20 P4b1) The form of `inv` its `0x1C` row stores: the first [`MAX_INLINE_LINES`] lines (the rest are the
/// finalization's pages, [`pages_of`]) and each namespace's watermark without its intervals (their row digests are a
/// page's, and a draft's are read again at finalize and checked against `intervals_digest`); `line_count`, the totals,
/// the digests and the gaps unchanged.
#[must_use]
pub fn stored_form(inv: &Invoice) -> Invoice {
    let mut out = inv.clone();
    out.lines.truncate(MAX_INLINE_LINES);
    for n in &mut out.watermark.namespaces {
        n.intervals.clear();
    }
    out
}

/// (S4.20 P4b1) The `0x1D` InvoiceInputPage bodies of the finalized `inv` (every line, every interval) rated from
/// `usage`, in `tenant`: its lines past [`MAX_INLINE_LINES`], then one roll-up per (meter, interval, state) summed over
/// `usage`, then every namespace's intervals, packed in that order into pages of at most [`MAX_INPUT_PAGE_BYTES`]
/// each. Always at least one page.
///
/// # Errors
/// [`BindError`] when one item alone does not fit a page or a roll-up sum overflows.
pub fn pages_of(
    inv: &Invoice,
    usage: &[UsageRollup],
    tenant: &[u8; 16],
) -> Result<Vec<records::InvoiceInputPage>, BindError> {
    let mut sums: BTreeMap<(u16, i64, u8), i128> = BTreeMap::new();
    for u in usage {
        let e = sums
            .entry((u.meter.0, u.interval_start_ms, u.state as u8))
            .or_insert(0);
        *e = e.checked_add(u.quantity.0).ok_or("a roll-up overflows")?;
    }
    let mut items = Vec::new();
    for (k, l) in inv.lines.iter().enumerate().skip(MAX_INLINE_LINES) {
        items.push(PageItem::Line(
            u32::try_from(k).map_err(|_| "a line index")?,
            line_record(l),
        ));
    }
    for ((meter, start, state), q) in sums {
        items.push(PageItem::Rollup(records::InvoiceRollup {
            meter_ordinal: u32::from(meter),
            interval_start_ms: start,
            quantity: q.to_string(),
            state: u32::from(state),
        }));
    }
    for n in &inv.watermark.namespaces {
        for i in &n.intervals {
            items.push(PageItem::Interval(interval_record(i)));
        }
    }
    let after_lines = inv
        .line_count
        .max(u32::try_from(MAX_INLINE_LINES).map_err(|_| "the inline bound")?);
    let new_page = |page: usize, first_line: u32| -> Result<records::InvoiceInputPage, BindError> {
        Ok(records::InvoiceInputPage {
            tenant_id: tenant.to_vec(),
            invoice_id: inv.id.as_bytes().to_vec(),
            page: u32::try_from(page).map_err(|_| "a page index")?,
            first_line,
            lines: Vec::new(),
            rollups: Vec::new(),
            intervals: Vec::new(),
        })
    };
    let first_of = |item: &PageItem| match item {
        PageItem::Line(k, _) => *k,
        _ => after_lines,
    };
    let mut pages = vec![new_page(0, items.first().map_or(after_lines, first_of))?];
    for item in items {
        let last = pages.last_mut().ok_or("no page")?;
        item.push(last);
        if last.encoded_len() <= MAX_INPUT_PAGE_BYTES {
            continue;
        }
        // the item does not fit: take it off and start the next page with it
        item.pop(last);
        let mut p = new_page(pages.len(), first_of(&item))?;
        item.push(&mut p);
        if p.encoded_len() > MAX_INPUT_PAGE_BYTES {
            return Err("an item larger than a page");
        }
        pages.push(p);
    }
    Ok(pages)
}

/// One item of a page (in page order: lines, roll-ups, intervals).
enum PageItem {
    Line(u32, InvoiceLineRecord),
    Rollup(records::InvoiceRollup),
    Interval(InvoiceIntervalRef),
}

impl PageItem {
    fn push(&self, p: &mut records::InvoiceInputPage) {
        match self {
            Self::Line(_, l) => p.lines.push(l.clone()),
            Self::Rollup(r) => p.rollups.push(r.clone()),
            Self::Interval(i) => p.intervals.push(i.clone()),
        }
    }

    fn pop(&self, p: &mut records::InvoiceInputPage) {
        match self {
            Self::Line(..) => drop(p.lines.pop()),
            Self::Rollup(_) => drop(p.rollups.pop()),
            Self::Interval(_) => drop(p.intervals.pop()),
        }
    }
}

/// (S4.20 P4b1) The lines a page holds, as the model's, with the page's first line index.
///
/// # Errors
/// [`BindError`] naming the first field that does not bind.
pub fn page_lines(
    p: &records::InvoiceInputPage,
    currency: Currency,
) -> Result<Vec<InvoiceLine>, BindError> {
    p.lines.iter().map(|l| line_of(l, currency)).collect()
}

fn line_record(l: &InvoiceLine) -> InvoiceLineRecord {
    InvoiceLineRecord {
        kind: u32::from(l.kind as u8),
        meter_id: l
            .meter
            .as_ref()
            .map_or_else(String::new, |(m, _)| m.as_str().to_owned()),
        meter_version: l.meter.as_ref().map_or(0, |(_, v)| *v),
        segment_start_ms: l.segment.map(|s| s.0),
        segment_end_ms: l.segment.map(|s| s.1),
        tier_index: l.tier_index.map(u32::from),
        quantity_base_units: l.quantity_base_units.map(|q| q.to_string()),
        unit_price_value: l.unit_price.map(|p| p.value().to_string()),
        unit_price_scale: l.unit_price.map(|p| u32::from(p.scale())),
        amount_minor: l.amount.minor().to_string(),
        refs: l
            .refs
            .iter()
            .map(|r| match r {
                SourceRef::RateVersion(id) => source(invoice_source::RATE_VERSION, id.as_bytes()),
                SourceRef::Correction(id) => source(invoice_source::CORRECTION, id.as_bytes()),
                SourceRef::Adjustment(id) => source(invoice_source::ADJUSTMENT, id.as_bytes()),
                SourceRef::Fee(name) => InvoiceSourceRef {
                    kind: invoice_source::FEE,
                    id: Vec::new(),
                    fee: name.clone(),
                },
            })
            .collect(),
    }
}

fn source(kind: u32, id: &[u8; 16]) -> InvoiceSourceRef {
    InvoiceSourceRef {
        kind,
        id: id.to_vec(),
        fee: String::new(),
    }
}

fn interval_record(i: &IntervalRef) -> InvoiceIntervalRef {
    InvoiceIntervalRef {
        namespace_id: i.namespace.as_bytes().to_vec(),
        start_ms: i.start_ms,
        end_ms: i.end_ms,
        state: u32::from(i.state as u8),
        time_quality: i.time_quality.map_or(0, |q| u32::from(q.code())),
        development_clock: i.development_clock,
        development_interval: i.development_interval,
        status_digest: i.status_digest.to_vec(),
    }
}

/// The model of a stored `0x1C` body (module docs).
///
/// # Errors
/// [`BindError`] naming the first field that does not bind.
pub fn from_record(r: &records::Invoice) -> Result<Invoice, BindError> {
    let currency = Currency::lookup(&r.currency).map_err(|_| "currency")?;
    let money = |s: &str, what| -> Result<Money, BindError> {
        Money::from_minor(currency, canonical(s).ok_or(what)?).map_err(|_| what)
    };
    let finalization = r
        .finalization
        .as_ref()
        .map(|f| -> Result<FinalizationRecord, BindError> {
            Ok(FinalizationRecord {
                prefix: InvoicePrefix::new(&f.prefix).ok_or("finalization prefix")?,
                seq: f.seq,
                number: f.number.clone(),
                finalized_at_ms: f.finalized_at_ms,
                time_quality: quality(f.time_quality)?.ok_or("finalization time quality")?,
                inputs_digest: digest(&f.inputs_digest, "finalization inputs digest")?,
                idempotency_key: f.idempotency_key.clone(),
                actor: PrincipalId::from_bytes(id16(&f.actor, "finalization actor")?)
                    .map_err(|_| "finalization actor")?,
                operation: OperationId::from_bytes(id16(&f.operation, "finalization operation")?)
                    .map_err(|_| "finalization operation")?,
                input_pages: f.input_pages,
            })
        })
        .transpose()?;
    // (S4.20 P4b1) 0 in a body from before the field: its lines are all inline
    let line_count = if r.line_count == 0 {
        u32::try_from(r.lines.len()).map_err(|_| "line count")?
    } else {
        r.line_count
    };
    Ok(Invoice {
        id: InvoiceId::from_bytes(id16(&r.invoice_id, "invoice id")?).map_err(|_| "invoice id")?,
        tenant: TenantId::from_bytes(id16(&r.tenant_id, "tenant id")?).map_err(|_| "tenant id")?,
        account: BillingAccountId::from_bytes(id16(&r.account_id, "account id")?)
            .map_err(|_| "account id")?,
        period: BillingPeriod {
            start_ms: r.period_start_ms,
            end_ms: r.period_end_ms,
        },
        state: match r.state {
            records::invoice_state::DRAFT => InvoiceState::Draft,
            records::invoice_state::FINALIZING => InvoiceState::Finalizing,
            records::invoice_state::FINALIZED => InvoiceState::Finalized,
            records::invoice_state::DISCARDED => InvoiceState::Discarded,
            _ => return Err("state"),
        },
        revision: r.revision,
        currency,
        engine: RatingEngineVersion::lookup(&r.engine).ok_or("engine")?,
        rate_versions: r
            .rate_versions
            .iter()
            .map(|p| {
                Ok(RateVersionPin {
                    id: RatePlanVersionId::from_bytes(id16(&p.id, "rate version id")?)
                        .map_err(|_| "rate version id")?,
                    state: match p.state {
                        1 => RateVersionState::Draft,
                        2 => RateVersionState::Active,
                        3 => RateVersionState::Retired,
                        _ => return Err("rate version state"),
                    },
                    digest: digest(&p.digest, "rate version digest")?,
                })
            })
            .collect::<Result<_, BindError>>()?,
        lines: r
            .lines
            .iter()
            .map(|l| line_of(l, currency))
            .collect::<Result<_, _>>()?,
        line_count,
        subtotal: money(&r.subtotal_minor, "subtotal")?,
        adjustments_total: money(&r.adjustments_total_minor, "adjustments total")?,
        total: money(&r.total_minor, "total")?,
        draft_inputs_digest: digest(&r.draft_inputs_digest, "draft inputs digest")?,
        watermark: MeteringWatermark {
            period_end_ms: r.watermark_period_end_ms,
            namespaces: r
                .watermark
                .iter()
                .map(|n| {
                    Ok(NamespaceWatermark {
                        namespace: namespace_id(&n.namespace_id)?,
                        intervals: n
                            .intervals
                            .iter()
                            .map(interval_of)
                            .collect::<Result<_, _>>()?,
                        intervals_digest: digest(&n.intervals_digest, "intervals digest")?,
                        gaps: n
                            .gaps
                            .iter()
                            .map(|g| {
                                Ok(GapRef {
                                    id: GapRecordId::from_bytes(id16(&g.gap_id, "gap id")?)
                                        .map_err(|_| "gap id")?,
                                    namespace: namespace_id(&g.namespace_id)?,
                                    covered_by: if g.covered_by.is_empty() {
                                        None
                                    } else {
                                        Some(
                                            AdjustmentId::from_bytes(id16(
                                                &g.covered_by,
                                                "gap coverage",
                                            )?)
                                            .map_err(|_| "gap coverage")?,
                                        )
                                    },
                                })
                            })
                            .collect::<Result<_, BindError>>()?,
                    })
                })
                .collect::<Result<_, BindError>>()?,
        },
        labels: InvoiceLabels {
            development_clock: r.development_clock,
            development_interval: r.development_interval,
        },
        finalization,
    })
}

fn line_of(l: &InvoiceLineRecord, currency: Currency) -> Result<InvoiceLine, BindError> {
    let kind = match l.kind {
        1 => LineKind::Usage,
        2 => LineKind::Recurring,
        3 => LineKind::Correction,
        4 => LineKind::Adjustment,
        5 => LineKind::Estimate,
        6 => LineKind::TrueUp,
        _ => return Err("line kind"),
    };
    let meter = if l.meter_id.is_empty() {
        if l.meter_version != 0 {
            return Err("line meter");
        }
        None
    } else {
        Some((
            MeterId::parse(&l.meter_id).ok_or("line meter")?,
            l.meter_version,
        ))
    };
    let segment = match (l.segment_start_ms, l.segment_end_ms) {
        (Some(a), Some(b)) => Some((a, b)),
        (None, None) => None,
        _ => return Err("line segment"),
    };
    let unit_price = match (&l.unit_price_value, l.unit_price_scale) {
        (Some(v), Some(s)) => {
            let value = canonical(v).ok_or("line unit price")?;
            let scale = u8::try_from(s).map_err(|_| "line unit price")?;
            let p = UnitPrice::new(currency, value, scale).map_err(|_| "line unit price")?;
            // normalised as stored, so the body re-encodes to the same bytes
            if p.value() != value || p.scale() != scale {
                return Err("line unit price");
            }
            Some(p)
        }
        (None, None) => None,
        _ => return Err("line unit price"),
    };
    Ok(InvoiceLine {
        kind,
        meter,
        segment,
        tier_index: l
            .tier_index
            .map(|t| u16::try_from(t).map_err(|_| "line tier"))
            .transpose()?,
        quantity_base_units: l
            .quantity_base_units
            .as_deref()
            .map(|q| canonical(q).ok_or("line quantity"))
            .transpose()?,
        unit_price,
        amount: Money::from_minor(currency, canonical(&l.amount_minor).ok_or("line amount")?)
            .map_err(|_| "line amount")?,
        refs: l
            .refs
            .iter()
            .map(|s| match s.kind {
                invoice_source::RATE_VERSION if s.fee.is_empty() => Ok(SourceRef::RateVersion(
                    RatePlanVersionId::from_bytes(id16(&s.id, "line source")?)
                        .map_err(|_| "line source")?,
                )),
                invoice_source::CORRECTION if s.fee.is_empty() => Ok(SourceRef::Correction(
                    UsageCorrectionId::from_bytes(id16(&s.id, "line source")?)
                        .map_err(|_| "line source")?,
                )),
                invoice_source::ADJUSTMENT if s.fee.is_empty() => Ok(SourceRef::Adjustment(
                    AdjustmentId::from_bytes(id16(&s.id, "line source")?)
                        .map_err(|_| "line source")?,
                )),
                invoice_source::FEE if s.id.is_empty() => Ok(SourceRef::Fee(s.fee.clone())),
                _ => Err("line source"),
            })
            .collect::<Result<_, _>>()?,
    })
}

fn interval_of(i: &InvoiceIntervalRef) -> Result<IntervalRef, BindError> {
    Ok(IntervalRef {
        namespace: namespace_id(&i.namespace_id)?,
        start_ms: i.start_ms,
        end_ms: i.end_ms,
        state: interval_state(i.state).ok_or("interval state")?,
        time_quality: quality(i.time_quality)?,
        development_clock: i.development_clock,
        development_interval: i.development_interval,
        status_digest: digest(&i.status_digest, "interval status digest")?,
    })
}

/// The model state of an `IntervalStatus.state` code.
#[must_use]
pub fn interval_state(code: u32) -> Option<IntervalState> {
    match code {
        records::interval_state::OPEN => Some(IntervalState::Open),
        records::interval_state::CLOSING => Some(IntervalState::Closing),
        records::interval_state::CLOSED => Some(IntervalState::Closed),
        records::interval_state::CLOSED_WITH_GAPS => Some(IntervalState::ClosedWithGaps),
        _ => None,
    }
}

/// A SEAM-06 `TimeQuality` code: 0 is none; an unassigned code is refused.
fn quality(code: u32) -> Result<Option<TimeQuality>, BindError> {
    if code == 0 {
        return Ok(None);
    }
    u8::try_from(code)
        .ok()
        .and_then(TimeQuality::from_code)
        .map(Some)
        .ok_or("time quality")
}

/// A canonical i128 decimal (no sign on zero, no leading zero, no `+`): what [`to_record`] writes.
fn canonical(s: &str) -> Option<i128> {
    let v: i128 = s.parse().ok()?;
    (v.to_string() == s).then_some(v)
}

fn id16(b: &[u8], what: BindError) -> Result<[u8; 16], BindError> {
    <[u8; 16]>::try_from(b).map_err(|_| what)
}

fn digest(b: &[u8], what: BindError) -> Result<[u8; 32], BindError> {
    <[u8; 32]>::try_from(b).map_err(|_| what)
}

fn namespace_id(b: &[u8]) -> Result<NamespaceId, BindError> {
    NamespaceId::from_bytes(id16(b, "namespace id")?).map_err(|_| "namespace id")
}

#[cfg(test)]
mod tests {
    //! S4.20 P3: the record binding round-trips a drafted and a finalized model invoice unchanged and byte for byte,
    //! and refuses a non-canonical number or an unknown code (INV-BIL-04: never repaired).
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use nv_stx_billing::meter::by_ordinal;
    use nv_stx_billing::{MeterOrdinal, Quantity, RoundingMode};
    use nv_stx_types::id::{BillingPlanId, RatePlanId};

    use super::*;
    use crate::billing::model::invoice::{
        self as model, DraftInputs, FinalizeRequest, Mode, NumberCounter,
    };
    use crate::billing::model::pricing::{PriceComponent, Pricing, RatePlanVersion};
    use crate::billing::model::rating::interface::{
        AdjustmentInput, PlanSegment, RatingInputs, UsageRollup,
    };

    const H: i64 = 3_600_000;
    /// 1 October 2026 00:00 UTC.
    const P0: i64 = 1_790_812_800_000;
    const NS: [u8; 16] = [0x5A; 16];

    fn usd() -> Currency {
        Currency::lookup("USD").unwrap()
    }

    fn tenant() -> TenantId {
        TenantId::from_bytes([0x11; 16]).unwrap()
    }

    /// Two closed hours of 1,000,000 and 500,000 `requests.read` at 0.0004 USD per 1,000, a gap covered by an
    /// adjustment of -0.1 USD: a usage line with a unit price and an adjustment line with its source reference.
    fn inputs() -> DraftInputs {
        let row = by_ordinal(MeterOrdinal(0x0010)).unwrap();
        let ns = NamespaceId::from_bytes(NS).unwrap();
        let version = RatePlanVersion {
            id: RatePlanVersionId::from_bytes([0x71; 16]).unwrap(),
            rate_plan: RatePlanId::from_bytes([0x77; 16]).unwrap(),
            version: 1,
            state: RateVersionState::Active,
            currency: usd(),
            effective_from_ms: P0,
            effective_until_ms: None,
            engine: RatingEngineVersion::V1,
            line_rounding: RoundingMode::from_code(1).unwrap(),
            components: vec![PriceComponent {
                meter: (row.id.clone(), row.version),
                pricing: Pricing::PerUnit(UnitPrice::parse_amount(usd(), "0.0004").unwrap()),
            }],
            recurring: Vec::new(),
            digest: [0xD1; 32],
        };
        let usage = |t, q| UsageRollup {
            meter: MeterOrdinal(0x0010),
            interval_start_ms: t,
            quantity: Quantity(q),
            state: IntervalState::Closed,
        };
        let interval = |k: i64| IntervalRef {
            namespace: ns,
            start_ms: P0 + k * H,
            end_ms: P0 + (k + 1) * H,
            state: IntervalState::Closed,
            time_quality: Some(TimeQuality::Qualified),
            development_clock: false,
            development_interval: false,
            status_digest: [u8::try_from(k + 1).unwrap(); 32],
        };
        let adjustment = AdjustmentId::from_bytes([0xA1; 16]).unwrap();
        DraftInputs {
            invoice: InvoiceId::from_bytes([0x1E; 16]).unwrap(),
            tenant: tenant(),
            rating: RatingInputs {
                engine: RatingEngineVersion::V1,
                account: BillingAccountId::from_bytes([0xBA; 16]).unwrap(),
                currency: usd(),
                period: BillingPeriod {
                    start_ms: P0,
                    end_ms: P0 + 2 * H,
                },
                segments: vec![PlanSegment {
                    start_ms: P0,
                    end_ms: P0 + 2 * H,
                    rate_version: version,
                    plan: BillingPlanId::from_bytes([0x66; 16]).unwrap(),
                }],
                usage: vec![usage(P0, 1_000_000), usage(P0 + H, 500_000)],
                corrections: Vec::new(),
                entitlements: Vec::new(),
                adjustments: vec![AdjustmentInput {
                    id: adjustment,
                    amount: Money::parse_amount(usd(), "-0.1").unwrap(),
                    estimate: false,
                }],
            },
            intervals: vec![interval(0), interval(1)],
            gaps: vec![GapRef {
                id: GapRecordId::from_bytes([0x6A; 16]).unwrap(),
                namespace: ns,
                covered_by: Some(adjustment),
            }],
        }
    }

    fn drafted() -> Invoice {
        model::draft(&tenant(), &inputs()).unwrap()
    }

    fn finalized() -> Invoice {
        let i = inputs();
        let d = drafted();
        let req = FinalizeRequest {
            idempotency_key: "0102030405060708".to_owned(),
            if_match: d.revision,
            actor: PrincipalId::from_bytes([0x9A; 16]).unwrap(),
            operation: OperationId::from_bytes([0x0B; 16]).unwrap(),
            now_ms: P0 + 3 * H,
            time_quality: TimeQuality::Qualified,
            mode: Mode::Production,
        };
        let counter = NumberCounter::new(InvoicePrefix::new("INV").unwrap());
        model::finalize(&tenant(), &d, &counter, &req, &model::inputs_digest(&i))
            .unwrap()
            .invoice
    }

    /// ALLOW (INV-BIL-08 replay bytes): to_record -> encode -> decode -> from_record gives the model back unchanged, and
    /// the decoded body re-encodes to the very bytes stored, for a draft and a finalized invoice.
    #[test]
    fn s420p3_a_drafted_and_a_finalized_invoice_round_trip_byte_for_byte() {
        let d = drafted();
        assert!(
            d.lines.iter().any(|l| l.unit_price.is_some()),
            "a priced usage line"
        );
        assert!(
            d.lines.iter().any(|l| !l.refs.is_empty()),
            "a line with a source reference"
        );
        let f = finalized();
        assert_eq!(f.number(), Some("INV-2026-000001"));
        for (what, inv) in [("draft", d), ("finalized", f)] {
            let rec = to_record(&inv, &NS);
            let bytes = records::encode_invoice(&rec).unwrap();
            let back = records::decode_invoice(&bytes).unwrap();
            assert_eq!(back, rec, "{what}: the body decodes to the record");
            let model = from_record(&back).unwrap();
            assert_eq!(model, inv, "{what}: the model comes back unchanged");
            let again = records::encode_invoice(&to_record(&model, &NS)).unwrap();
            assert_eq!(again, bytes, "{what}: re-encoded byte for byte");
            assert_eq!(back.namespace().unwrap(), Some(NS));
        }
    }

    /// DENY (INV-BIL-04): a non-canonical amount ("01", "-0", "+5") or quantity, or an unknown line kind, state or
    /// time quality is refused by from_record, never repaired; the ALLOW pair is the untouched record.
    #[test]
    fn s420p3_a_non_canonical_number_or_unknown_code_is_refused() {
        let rec = to_record(&finalized(), &NS);
        assert!(from_record(&rec).is_ok());
        type Edit = fn(&mut records::Invoice);
        let cases: [(&str, Edit); 8] = [
            ("total", |r| r.total_minor = "01".to_owned()),
            ("subtotal", |r| r.subtotal_minor = "-0".to_owned()),
            ("line amount", |r| r.lines[0].amount_minor = "+5".to_owned()),
            ("line quantity", |r| {
                let q = r
                    .lines
                    .iter_mut()
                    .find(|l| l.quantity_base_units.is_some())
                    .unwrap();
                q.quantity_base_units = Some("01500000".to_owned());
            }),
            ("line kind", |r| r.lines[0].kind = 99),
            ("state", |r| r.state = 9),
            ("finalization time quality", |r| {
                r.finalization.as_mut().unwrap().time_quality = 0;
            }),
            ("line unit price", |r| {
                let l = r
                    .lines
                    .iter_mut()
                    .find(|l| l.unit_price_value.is_some())
                    .unwrap();
                // 0.0004 not normalised: 40 at scale 5
                l.unit_price_value = Some("40".to_owned());
                l.unit_price_scale = Some(5);
            }),
        ];
        for (what, edit) in cases {
            let mut bad = rec.clone();
            edit(&mut bad);
            assert_eq!(from_record(&bad), Err(what), "{what}");
        }
    }
}
