//! SEAM-25 §3.16.1 `rate()` over `RatingInputs`: CT-BIL-12's x86_64 half for segments, tiers, allowances,
//! corrections, recurring fees and money adjustments; CT-BIL-13 as 120 seeded random cases over graduated and volume
//! tiers, allowances, segment splits and rounding once per line; and the step-1 refusals. Expected values come from the
//! independent Python reference `tools/fixture-ref/bil_rating_rate.py`; the §3.16.3 example also through `rate()`,
//! against the seam's own table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_billing::meter::{by_id, by_ordinal};
use nv_stx_billing::{Currency, MeterOrdinal, Money, Quantity, RoundingMode, UnitPrice};
use nv_stx_cp_023_admin::billing::model::pricing::{
    PriceComponent, Pricing, RatePlanVersion, RateVersionState, RecurringFee, Tier,
};
use nv_stx_cp_023_admin::billing::model::rating::interface::{
    AdjustmentInput, BillingPeriod, EntitlementInput, IntervalState, PlanSegment,
    UsageCorrectionInput, UsageRollup,
};
use nv_stx_cp_023_admin::billing::model::rating::{
    RatingEngineVersion, RatingError, RatingInputs, rate,
};
use nv_stx_types::id::{
    AdjustmentId, BillingAccountId, BillingPlanId, EntitlementId, RatePlanId, RatePlanVersionId,
    UsageCorrectionId,
};

const VECTORS: &str = include_str!("../../../schemas/records/bil/fixtures/rating/v1-rate.txt");

fn version(tag: u8, c: Currency, start: i64, end: i64, mode: u8) -> RatePlanVersion {
    RatePlanVersion {
        id: RatePlanVersionId::from_bytes([tag; 16]).unwrap(),
        rate_plan: RatePlanId::from_bytes([0x77; 16]).unwrap(),
        version: u32::from(tag),
        state: RateVersionState::Active,
        currency: c,
        effective_from_ms: start,
        effective_until_ms: Some(end),
        engine: RatingEngineVersion::V1,
        line_rounding: RoundingMode::from_code(mode).unwrap(),
        components: Vec::new(),
        recurring: Vec::new(),
        digest: [0; 32],
    }
}

fn component(m: u16, pricing: Pricing) -> PriceComponent {
    let row = by_ordinal(MeterOrdinal(m)).unwrap();
    PriceComponent {
        meter: (row.id.clone(), row.version),
        pricing,
    }
}

fn inputs(c: Currency, p0: i64, p1: i64) -> RatingInputs {
    RatingInputs {
        engine: RatingEngineVersion::V1,
        account: BillingAccountId::from_bytes([0xBA; 16]).unwrap(),
        currency: c,
        period: BillingPeriod {
            start_ms: p0,
            end_ms: p1,
        },
        segments: Vec::new(),
        usage: Vec::new(),
        corrections: Vec::new(),
        entitlements: Vec::new(),
        adjustments: Vec::new(),
    }
}

type Expected = (Vec<String>, [String; 3]);

fn cases() -> Vec<(String, RatingInputs, Expected)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, RatingInputs, Vec<String>)> = None;
    let mut modes: BTreeMap<u8, (i64, i64, u8)> = BTreeMap::new();
    let mut comps: BTreeMap<u8, Vec<PriceComponent>> = BTreeMap::new();
    let mut fees: BTreeMap<u8, Vec<RecurringFee>> = BTreeMap::new();
    for l in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split(' ').collect();
        let c = cur.as_ref().map(|x| x.1.currency);
        match f[0] {
            "rcase" => {
                cur = Some((
                    f[1].to_owned(),
                    inputs(Currency::lookup(f[2]).unwrap(), 0, 0),
                    Vec::new(),
                ));
                modes.clear();
                comps.clear();
                fees.clear();
            }
            "period" => {
                let i = &mut cur.as_mut().unwrap().1;
                i.period = BillingPeriod {
                    start_ms: f[1].parse().unwrap(),
                    end_ms: f[2].parse().unwrap(),
                };
            }
            "segment" => {
                modes.insert(
                    f[3].parse().unwrap(),
                    (
                        f[1].parse().unwrap(),
                        f[2].parse().unwrap(),
                        f[4].parse().unwrap(),
                    ),
                );
            }
            "comp" => {
                let c = c.unwrap();
                let price = |s: &str| UnitPrice::parse_amount(c, s).unwrap();
                let tiers = |s: &str| -> Vec<Tier> {
                    s.split(',')
                        .map(|t| {
                            let (p, u) = t.split_once(':').unwrap();
                            Tier {
                                up_to_pricing_units: (u != "-").then(|| u.parse().unwrap()),
                                price: price(p),
                            }
                        })
                        .collect()
                };
                let pricing = match f[3] {
                    "per" => Pricing::PerUnit(price(f[4])),
                    "grad" => Pricing::Graduated(tiers(f[4])),
                    "vol" => Pricing::Volume(tiers(f[4])),
                    k => panic!("{k}"),
                };
                comps
                    .entry(f[1].parse().unwrap())
                    .or_default()
                    .push(component(f[2].parse().unwrap(), pricing));
            }
            "fee" => fees
                .entry(f[1].parse().unwrap())
                .or_default()
                .push(RecurringFee {
                    name: f[2].to_owned(),
                    amount: Money::parse_amount(c.unwrap(), f[3]).unwrap(),
                }),
            "usage" => cur.as_mut().unwrap().1.usage.push(UsageRollup {
                meter: MeterOrdinal(f[1].parse().unwrap()),
                interval_start_ms: f[2].parse().unwrap(),
                quantity: Quantity(f[3].parse().unwrap()),
                state: IntervalState::Closed,
            }),
            "corr" => cur
                .as_mut()
                .unwrap()
                .1
                .corrections
                .push(UsageCorrectionInput {
                    id: UsageCorrectionId::from_bytes([f[4].parse().unwrap(); 16]).unwrap(),
                    meter: MeterOrdinal(f[1].parse().unwrap()),
                    interval_start_ms: f[2].parse().unwrap(),
                    delta: Quantity(f[3].parse().unwrap()),
                }),
            "ent" => cur.as_mut().unwrap().1.entitlements.push(EntitlementInput {
                id: EntitlementId::from_bytes([f[3].parse().unwrap(); 16]).unwrap(),
                meter: MeterOrdinal(f[1].parse().unwrap()),
                included: Quantity(f[2].parse().unwrap()),
            }),
            "adj" => cur.as_mut().unwrap().1.adjustments.push(AdjustmentInput {
                id: AdjustmentId::from_bytes([f[1].parse().unwrap(); 16]).unwrap(),
                amount: Money::parse_amount(c.unwrap(), f[2]).unwrap(),
            }),
            "line" => cur.as_mut().unwrap().2.push(f[1..].join(" ")),
            "sums" => {
                let (name, mut i, lines) = cur.take().unwrap();
                for (tag, (s, e, mode)) in &modes {
                    let mut v = version(*tag, i.currency, *s, *e, *mode);
                    let mut cs = comps.remove(tag).unwrap_or_default();
                    cs.sort_by(|a, b| a.meter.0.as_str().cmp(b.meter.0.as_str()));
                    v.components = cs;
                    v.recurring = fees.remove(tag).unwrap_or_default();
                    i.segments.push(PlanSegment {
                        start_ms: *s,
                        end_ms: *e,
                        rate_version: v,
                        plan: BillingPlanId::from_bytes([0x66; 16]).unwrap(),
                    });
                }
                out.push((
                    name,
                    i,
                    (lines, [f[1].to_owned(), f[2].to_owned(), f[3].to_owned()]),
                ));
            }
            "end" => {}
            k => panic!("unknown vector line {k}"),
        }
    }
    out
}

#[test]
fn ct_bil_12_13_rate_matches_the_reference() {
    let all = cases();
    assert!(all.len() >= 120, "{} cases", all.len());
    for (name, i, (lines, sums)) in &all {
        let r = rate(i).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let dash = |v: Option<String>| v.unwrap_or_else(|| "-".to_owned());
        let got: Vec<String> = r
            .lines
            .iter()
            .map(|l| {
                let meter = l
                    .meter
                    .as_ref()
                    .map(|(id, _)| by_id(id.as_str()).unwrap().ordinal.0.to_string());
                let seg = if l.meter.is_some() || l.kind as u8 == 2 {
                    l.segment.map(|s| s.0.to_string())
                } else {
                    None
                };
                format!(
                    "{} {} {} {} {} {}",
                    l.kind as u8,
                    dash(meter),
                    dash(seg),
                    dash(l.tier_index.map(|t| t.to_string())),
                    dash(l.quantity_base_units.map(|q| q.to_string())),
                    l.amount.amount()
                )
            })
            .collect();
        assert_eq!(&got, lines, "{name}");
        assert_eq!(
            [
                r.subtotal.amount(),
                r.adjustments_total.amount(),
                r.total.amount()
            ],
            *sums,
            "{name}"
        );
        // determinism: input order does not change the result
        let mut rev = i.clone();
        rev.usage.reverse();
        rev.corrections.reverse();
        rev.entitlements.reverse();
        rev.adjustments.reverse();
        assert_eq!(rate(&rev).unwrap(), r, "{name}");
    }
}

/// The §3.16.3 example through `rate()`: October 2026 (744 h) as hourly closed rows; the seam's lines 0.02, 0.49,
/// 0.81 and total 1.32.
#[test]
fn the_seam_golden_example_through_rate() {
    let usd = Currency::lookup("USD").unwrap();
    let (p0, p1) = (1_790_812_800_000_i64, 1_793_491_200_000_i64);
    let h = 3_600_000_i64;
    let mut i = inputs(usd, p0, p1);
    let mut v = version(1, usd, p0, p1, 1);
    let price = |s| UnitPrice::parse_amount(usd, s).unwrap();
    v.components = vec![
        component(0x0010, Pricing::PerUnit(price("0.0004"))),
        component(0x0001, Pricing::PerUnit(price("0.023"))),
        component(0x0020, Pricing::PerUnit(price("0.09"))),
    ];
    v.components
        .sort_by(|a, b| a.meter.0.as_str().cmp(b.meter.0.as_str()));
    i.segments.push(PlanSegment {
        start_ms: p0,
        end_ms: p1,
        rate_version: v,
        plan: BillingPlanId::from_bytes([0x66; 16]).unwrap(),
    });
    let row = |m, t, q| UsageRollup {
        meter: MeterOrdinal(m),
        interval_start_ms: t,
        quantity: Quantity(q),
        state: IntervalState::Closed,
    };
    let gib: i128 = 1 << 30;
    for k in 0..744 {
        // 1 GiB held for the whole hour
        i.usage.push(row(0x0001, p0 + k * h, gib * 3_600_000));
    }
    i.usage.push(row(0x0010, p0 + 5 * h, 1_234_567));
    i.usage.push(row(0x0020, p0 + 9 * h, 10 * gib));
    i.entitlements.push(EntitlementInput {
        id: EntitlementId::from_bytes([1; 16]).unwrap(),
        meter: MeterOrdinal(0x0020),
        included: Quantity(gib),
    });
    let r = rate(&i).unwrap();
    let got: Vec<(String, String)> = r
        .lines
        .iter()
        .map(|l| {
            (
                l.meter.as_ref().unwrap().0.as_str().to_owned(),
                l.amount.amount(),
            )
        })
        .collect();
    let want = [
        ("requests.read", "0.49"),
        ("storage.logical_retained", "0.02"),
        ("transfer.client_egress", "0.81"),
    ];
    assert_eq!(got, want.map(|(a, b)| (a.to_owned(), b.to_owned())));
    assert_eq!(
        (r.subtotal.amount(), r.total.amount()),
        ("1.32".to_owned(), "1.32".to_owned())
    );
}

/// Step 1 and §3.15 refusals; each starts from a run that rates.
#[test]
fn step_1_and_pricing_refusals() {
    let usd = Currency::lookup("USD").unwrap();
    let h = 3_600_000_i64;
    let p0 = 491_000 * h;
    let price = |s| UnitPrice::parse_amount(usd, s).unwrap();
    let seg = |s: i64, e: i64, tag: u8, pricing: Pricing| {
        let mut v = version(tag, usd, s, e, 1);
        v.components = vec![component(0x0010, pricing)];
        PlanSegment {
            start_ms: s,
            end_ms: e,
            rate_version: v,
            plan: BillingPlanId::from_bytes([0x66; 16]).unwrap(),
        }
    };
    let mut base = inputs(usd, p0, p0 + 4 * h);
    base.segments = vec![
        seg(p0, p0 + 2 * h, 1, Pricing::PerUnit(price("0.01"))),
        seg(p0 + 2 * h, p0 + 4 * h, 2, Pricing::PerUnit(price("0.02"))),
    ];
    base.usage.push(UsageRollup {
        meter: MeterOrdinal(0x0010),
        interval_start_ms: p0,
        quantity: Quantity(5000),
        state: IntervalState::Closed,
    });
    assert!(rate(&base).is_ok());
    let with = |f: &dyn Fn(&mut RatingInputs)| {
        let mut i = base.clone();
        f(&mut i);
        rate(&i).unwrap_err()
    };
    let tiers = |b: &[Option<u128>]| {
        b.iter()
            .map(|&u| Tier {
                up_to_pricing_units: u,
                price: price("0.01"),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        with(&|i| i.usage[0].state = IntervalState::Open),
        RatingError::IntervalNotClosed
    );
    assert_eq!(
        with(&|i| i.usage[0].state = IntervalState::Closing).code(),
        "BIL_INTERVAL_NOT_CLOSED"
    );
    // Per the SEAM-25 owner ruling (nv-stx3, 7 November 2026), a gap the inputs cannot cover refuses the run
    assert_eq!(
        with(&|i| i.usage[0].state = IntervalState::ClosedWithGaps).code(),
        "BIL_UNRESOLVED_GAP"
    );
    for (what, f) in [
        (
            "gap between segments",
            Box::new(|i: &mut RatingInputs| i.segments[1].start_ms += h)
                as Box<dyn Fn(&mut RatingInputs)>,
        ),
        (
            "not covering",
            Box::new(|i: &mut RatingInputs| i.period.end_ms += h),
        ),
        (
            "misaligned period",
            Box::new(|i: &mut RatingInputs| i.period.start_ms += 1),
        ),
        (
            "no segment",
            Box::new(|i: &mut RatingInputs| i.segments.clear()),
        ),
        (
            "row outside the period",
            Box::new(|i: &mut RatingInputs| i.usage[0].interval_start_ms = p0 + 4 * h),
        ),
        (
            "misaligned row",
            Box::new(|i: &mut RatingInputs| i.usage[0].interval_start_ms += 1),
        ),
        (
            "tiers not ascending",
            Box::new(move |i: &mut RatingInputs| {
                i.segments[0].rate_version.components[0].pricing =
                    Pricing::Graduated(tiers(&[Some(5), Some(5), None]))
            }),
        ),
        (
            "unbounded not last",
            Box::new(move |i: &mut RatingInputs| {
                i.segments[0].rate_version.components[0].pricing =
                    Pricing::Graduated(tiers(&[None, Some(5)]))
            }),
        ),
        (
            "no tier",
            Box::new(move |i: &mut RatingInputs| {
                i.segments[0].rate_version.components[0].pricing = Pricing::Volume(Vec::new())
            }),
        ),
        (
            "mixed Volume",
            Box::new(move |i: &mut RatingInputs| {
                i.segments[0].rate_version.components[0].pricing = Pricing::Volume(tiers(&[None]))
            }),
        ),
        (
            "beyond the last tier",
            Box::new(move |i: &mut RatingInputs| {
                i.segments[0].rate_version.components[0].pricing =
                    Pricing::Graduated(tiers(&[Some(1)]))
            }),
        ),
        (
            "negative allowance",
            Box::new(|i: &mut RatingInputs| {
                i.entitlements.push(EntitlementInput {
                    id: EntitlementId::from_bytes([1; 16]).unwrap(),
                    meter: MeterOrdinal(0x0010),
                    included: Quantity(-1),
                })
            }),
        ),
    ] {
        assert_eq!(with(&*f).code(), "BIL_RATE_VERSION_INVALID", "{what}");
    }
    assert_eq!(
        with(&|i| i.engine = RatingEngineVersion("rating-v2")),
        RatingError::EngineUnsupported
    );
    assert_eq!(
        with(&|i| i.segments[1].rate_version.engine = RatingEngineVersion("rating-v2")),
        RatingError::EngineUnsupported
    );
    assert_eq!(
        with(&|i| i.segments[0].rate_version.currency = Currency::lookup("EUR").unwrap()).code(),
        "BIL_CURRENCY_MISMATCH"
    );
    assert_eq!(
        with(&|i| {
            let c = i.segments[0].rate_version.components[0].clone();
            i.segments[0].rate_version.components.push(c);
        }),
        RatingError::DuplicatePrice(MeterOrdinal(0x0010))
    );
    assert_eq!(
        with(&|i| i.usage.push(UsageRollup {
            meter: MeterOrdinal(0x0040),
            interval_start_ms: p0,
            quantity: Quantity(1),
            state: IntervalState::Closed
        })),
        RatingError::UnknownMeter(MeterOrdinal(0x0040))
    );
    assert_eq!(
        with(&|i| i.adjustments.push(AdjustmentInput {
            id: AdjustmentId::from_bytes([1; 16]).unwrap(),
            amount: Money::zero(Currency::lookup("EUR").unwrap())
        }))
        .code(),
        "BIL_CURRENCY_MISMATCH"
    );
}
