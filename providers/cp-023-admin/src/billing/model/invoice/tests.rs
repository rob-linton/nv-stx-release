//! SEAM-25 §3.17-§3.18 invoice model, unit parts of CT-BIL-17 (preconditions 2-7 each refused with its code, and
//! met), CT-BIL-18 (same-key replay, gap-free numbers under a refused and a concurrent finalize) and CT-BIL-42
//! (a development-labelled invoice is refused production finalization); INV-BIL-08/-09/-10 deny and allow pairs and
//! INV-BIL-17's concealed foreign invoice.

use nv_stx_billing::meter::by_ordinal;
use nv_stx_billing::{Currency, MeterOrdinal, Money, Quantity, RoundingMode, UnitPrice};
use nv_stx_locks::time::TimeQuality;
use nv_stx_types::id::{
    AdjustmentId, BillingAccountId, BillingPlanId, GapRecordId, InvoiceId, NamespaceId,
    OperationId, PrincipalId, RatePlanId, RatePlanVersionId, TenantId,
};

use super::*;
use crate::billing::model::pricing::{PriceComponent, Pricing, RatePlanVersion};
use crate::billing::model::rating::interface::{PlanSegment, UsageRollup};

const H: i64 = 3_600_000;
/// 1 October 2026 00:00 UTC.
const P0: i64 = 1_790_812_800_000;
const P1: i64 = P0 + 2 * H;
const NOW: i64 = P1 + H;

fn usd() -> Currency {
    Currency::lookup("USD").unwrap()
}

fn tenant(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}

fn ns() -> NamespaceId {
    NamespaceId::from_bytes([0x5A; 16]).unwrap()
}

fn version() -> RatePlanVersion {
    let row = by_ordinal(MeterOrdinal(0x0010)).unwrap();
    RatePlanVersion {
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
    }
}

fn interval(k: i64) -> IntervalRef {
    IntervalRef {
        namespace: ns(),
        start_ms: P0 + k * H,
        end_ms: P0 + (k + 1) * H,
        state: IntervalState::Closed,
        time_quality: Some(TimeQuality::Qualified),
        development_clock: false,
        development_interval: false,
        status_digest: [u8::try_from(k).unwrap(); 32],
    }
}

/// Invoice `id` of tenant 0x11 over two closed hours of 1,000,000 and 500,000 reads at 0.0004 USD per 1000 (0.4 + 0.2 USD).
fn inputs(id: u8) -> DraftInputs {
    let row = |t, q| UsageRollup {
        meter: MeterOrdinal(0x0010),
        interval_start_ms: t,
        quantity: Quantity(q),
        state: IntervalState::Closed,
    };
    DraftInputs {
        invoice: InvoiceId::from_bytes([id; 16]).unwrap(),
        tenant: tenant(0x11),
        rating: RatingInputs {
            engine: RatingEngineVersion::V1,
            account: BillingAccountId::from_bytes([0xBA; 16]).unwrap(),
            currency: usd(),
            period: BillingPeriod {
                start_ms: P0,
                end_ms: P1,
            },
            segments: vec![PlanSegment {
                start_ms: P0,
                end_ms: P1,
                rate_version: version(),
                plan: BillingPlanId::from_bytes([0x66; 16]).unwrap(),
            }],
            usage: vec![row(P0, 1_000_000), row(P0 + H, 500_000)],
            corrections: Vec::new(),
            entitlements: Vec::new(),
            adjustments: Vec::new(),
        },
        intervals: vec![interval(0), interval(1)],
        gaps: Vec::new(),
    }
}

fn request(key: &str, if_match: u64) -> FinalizeRequest {
    FinalizeRequest {
        idempotency_key: key.to_owned(),
        if_match,
        actor: PrincipalId::from_bytes([0x9A; 16]).unwrap(),
        operation: OperationId::from_bytes([0x0B; 16]).unwrap(),
        now_ms: NOW,
        time_quality: TimeQuality::Qualified,
        mode: Mode::Production,
    }
}

fn counter() -> NumberCounter {
    NumberCounter::new(InvoicePrefix::new("INV").unwrap())
}

fn adjustment(b: u8, amount: &str) -> AdjustmentInput {
    AdjustmentInput {
        id: AdjustmentId::from_bytes([b; 16]).unwrap(),
        amount: Money::parse_amount(usd(), amount).unwrap(),
        estimate: false,
    }
}

/// Drafts `i` and finalizes it under `key` from `c`, committing against `c`.
fn finalize_ok(i: &DraftInputs, c: &NumberCounter, key: &str) -> (Invoice, NumberCounter) {
    let scope = tenant(0x11);
    let d = draft(&scope, i).unwrap();
    let f = finalize(&scope, &d, c, &request(key, d.revision), &inputs_digest(i)).unwrap();
    let stored = f.commit(c).unwrap();
    (f.invoice, stored)
}

fn code<T: std::fmt::Debug>(r: Result<T, InvoiceError>) -> &'static str {
    r.unwrap_err().code()
}

#[test]
fn allow_a_draft_over_closed_intervals_finalizes_once() {
    let scope = tenant(0x11);
    let i = inputs(1);
    let d = draft(&scope, &i).unwrap();
    assert_eq!(
        (d.state, d.revision, d.labels, d.finalization.as_ref()),
        (InvoiceState::Draft, 1, InvoiceLabels::default(), None)
    );
    assert_eq!((d.total.amount(), d.lines.len()), ("0.6".to_owned(), 1));
    assert_eq!(
        d.rate_versions,
        vec![RateVersionPin {
            id: version().id,
            state: RateVersionState::Active,
            digest: [0xD1; 32],
        }]
    );
    assert_eq!(d.watermark.namespaces.len(), 1);
    assert_eq!(d.watermark.namespaces[0].intervals.len(), 2);
    assert_eq!(d.draft_inputs_digest, inputs_digest(&i));

    let c0 = counter();
    let f = finalize(&scope, &d, &c0, &request("k-1", 1), &inputs_digest(&i)).unwrap();
    assert!(!f.replay);
    assert_eq!(f.read, c0);
    let stored = f.commit(&c0).unwrap();
    assert_eq!(stored.last(), 1);
    let inv = f.invoice;
    assert_eq!((inv.state, inv.revision), (InvoiceState::Finalized, 2));
    assert_eq!(inv.number(), Some("INV-2026-000001"));
    let rec = inv.finalization.as_ref().unwrap();
    assert_eq!(
        (
            rec.seq,
            rec.finalized_at_ms,
            rec.time_quality,
            rec.inputs_digest
        ),
        (1, NOW, TimeQuality::Qualified, inputs_digest(&i))
    );
    // everything rated is carried over unchanged
    assert_eq!(
        (&inv.lines, inv.total, &inv.watermark),
        (&d.lines, d.total, &d.watermark)
    );
}

#[test]
fn allow_a_same_key_replay_returns_the_identical_record() {
    let scope = tenant(0x11);
    let i = inputs(1);
    let (inv, stored) = finalize_ok(&i, &counter(), "k-1");
    let r = finalize(
        &scope,
        &inv,
        &stored,
        &request("k-1", 1),
        &inputs_digest(&i),
    )
    .unwrap();
    assert!(r.replay);
    assert_eq!(r.invoice, inv);
    assert_eq!(r.counter, stored);
    // a replay writes nothing: the stored counter comes back as it is, even if it moved since
    let moved = NumberCounter::from_parts(stored.prefix().clone(), 7);
    assert_eq!(r.commit(&moved).unwrap(), moved);
}

#[test]
fn deny_a_finalized_invoice_is_never_changed() {
    let scope = tenant(0x11);
    let i = inputs(1);
    let (inv, stored) = finalize_ok(&i, &counter(), "k-1");
    let before = inv.clone();
    let counter_before = stored.clone();

    let e = recalculate(&scope, &inv, &i).unwrap_err();
    assert_eq!(e.code(), "BIL_INVOICE_FINALIZED");
    assert!(e.hint().unwrap().contains("credit note"));
    assert!(e.hint().unwrap().contains("next-period adjustment"));
    // an adjustment against it is refused, pointing to a credit note
    let e = adjust(&scope, &inv, &i, adjustment(0xA1, "-0.1")).unwrap_err();
    assert_eq!(
        (e.code(), e.hint()),
        ("BIL_INVOICE_FINALIZED", Some(FINALIZED_HINT))
    );
    assert_eq!(code(discard(&scope, &inv)), "BIL_INVOICE_FINALIZED");
    // re-finalizing under another key
    assert_eq!(
        code(finalize(
            &scope,
            &inv,
            &stored,
            &request("k-2", 2),
            &inputs_digest(&i)
        )),
        "BIL_INVOICE_FINALIZED"
    );
    // its own key with other inputs is an idempotency conflict, never a second finalization
    let mut other = i.clone();
    other.rating.usage[0].quantity = Quantity(1001);
    assert_eq!(
        code(finalize(
            &scope,
            &inv,
            &stored,
            &request("k-1", 1),
            &inputs_digest(&other)
        )),
        "ERR_IDEMPOTENCY_KEY_REUSED"
    );
    assert_eq!(inv, before);
    assert_eq!(stored, counter_before);
}

#[test]
fn allow_a_draft_is_recalculated_adjusted_and_discarded() {
    let scope = tenant(0x11);
    let i = inputs(1);
    let d = draft(&scope, &i).unwrap();
    let a = adjust(&scope, &d, &i, adjustment(0xA1, "-0.1")).unwrap();
    assert_eq!(
        (a.revision, a.total.amount(), a.state),
        (2, "0.5".to_owned(), InvoiceState::Draft)
    );
    assert_ne!(a.draft_inputs_digest, d.draft_inputs_digest);
    let x = discard(&scope, &a).unwrap();
    assert_eq!((x.state, x.revision), (InvoiceState::Discarded, 3));
    assert_eq!(
        code(finalize(
            &scope,
            &x,
            &counter(),
            &request("k", 3),
            &x.draft_inputs_digest
        )),
        "ERR_FAILED_PREREQUISITE"
    );
    assert_eq!(code(recalculate(&scope, &x, &i)), "ERR_FAILED_PREREQUISITE");
    // a recalculation takes this invoice's inputs only
    assert_eq!(
        code(recalculate(&scope, &d, &inputs(2))),
        "BIL_RATE_VERSION_INVALID"
    );
}

#[test]
fn deny_an_open_closing_or_missing_interval() {
    let scope = tenant(0x11);
    for state in [IntervalState::Open, IntervalState::Closing] {
        let mut i = inputs(1);
        i.intervals[1].state = state;
        assert_eq!(code(draft(&scope, &i)), "BIL_INTERVAL_NOT_CLOSED");
    }
    // a missing interval never closed
    let mut i = inputs(1);
    i.intervals.remove(0);
    assert_eq!(code(draft(&scope, &i)), "BIL_INTERVAL_NOT_CLOSED");
    let mut i = inputs(1);
    i.intervals.pop();
    assert_eq!(code(draft(&scope, &i)), "BIL_INTERVAL_NOT_CLOSED");
    // a usage row the rating run sees open is refused there too
    let mut i = inputs(1);
    i.rating.usage[0].state = IntervalState::Open;
    assert_eq!(code(draft(&scope, &i)), "BIL_INTERVAL_NOT_CLOSED");
    // overlapping intervals are malformed
    let mut i = inputs(1);
    i.intervals.push(interval(1));
    assert_eq!(code(draft(&scope, &i)), "BIL_RATE_VERSION_INVALID");
    // and the recorded watermark is checked again at finalize
    let mut d = draft(&scope, &inputs(1)).unwrap();
    d.watermark.namespaces[0].intervals[0].state = IntervalState::Closing;
    assert_eq!(
        code(finalize(
            &scope,
            &d,
            &counter(),
            &request("k", 1),
            &d.draft_inputs_digest
        )),
        "BIL_INTERVAL_NOT_CLOSED"
    );
}

#[test]
fn deny_an_unresolved_gap_allow_a_covered_one() {
    let scope = tenant(0x11);
    let gap = GapRef {
        id: GapRecordId::from_bytes([0x6B; 16]).unwrap(),
        namespace: ns(),
        covered_by: None,
    };
    let mut i = inputs(1);
    i.gaps.push(gap);
    // (S4.20 P4b2) precondition 4 is the finalization's: the draft records the uncovered gap, the finalize refuses it
    let d = draft(&scope, &i).unwrap();
    assert_eq!(d.watermark.namespaces[0].gaps, i.gaps);
    assert_eq!(
        code(finalize(
            &scope,
            &d,
            &counter(),
            &request("k", 1),
            &d.draft_inputs_digest
        )),
        "BIL_UNRESOLVED_GAP"
    );
    i.gaps[0].covered_by = Some(AdjustmentId::from_bytes([0xAC; 16]).unwrap());
    let d = draft(&scope, &i).unwrap();
    assert_eq!(d.watermark.namespaces[0].gaps, i.gaps);
    let (inv, _) = finalize_ok(&i, &counter(), "k");
    assert_eq!(inv.state, InvoiceState::Finalized);
}

#[test]
fn deny_development_labelled_invoice_outside_development_mode() {
    let scope = tenant(0x11);
    let mut i = inputs(1);
    for iv in &mut i.intervals {
        iv.time_quality = Some(TimeQuality::TestClock);
        iv.development_clock = true;
    }
    let d = draft(&scope, &i).unwrap();
    assert!(d.labels.development_clock && d.labels.is_development());
    let c0 = counter();
    let digest = inputs_digest(&i);
    assert_eq!(
        code(finalize(&scope, &d, &c0, &request("k", 1), &digest)),
        "BIL_TIME_UNQUALIFIED"
    );
    // the development-interval label alone is enough
    let mut j = inputs(1);
    j.intervals[0].development_interval = true;
    let dj = draft(&scope, &j).unwrap();
    assert!(dj.labels.development_interval);
    assert_eq!(
        code(finalize(
            &scope,
            &dj,
            &c0,
            &request("k", 1),
            &inputs_digest(&j)
        )),
        "BIL_TIME_UNQUALIFIED"
    );
    // in development mode it finalizes, on the test clock too, and the refusals consumed no number
    let mut dev = request("k", 1);
    dev.mode = Mode::Development;
    dev.time_quality = TimeQuality::TestClock;
    let f = finalize(&scope, &d, &c0, &dev, &digest).unwrap();
    assert_eq!(f.invoice.number(), Some("INV-2026-000001"));
    assert!(f.invoice.labels.development_clock);
}

#[test]
fn deny_unqualified_time() {
    let scope = tenant(0x11);
    let c0 = counter();
    // a closure without qualified time
    for q in [
        None,
        Some(TimeQuality::Unqualified),
        Some(TimeQuality::TestClock),
    ] {
        let i = inputs(1);
        let mut d = draft(&scope, &i).unwrap();
        d.watermark.namespaces[0].intervals[0].time_quality = q;
        assert_eq!(
            code(finalize(
                &scope,
                &d,
                &c0,
                &request("k", 1),
                &inputs_digest(&i)
            )),
            "BIL_TIME_UNQUALIFIED"
        );
    }
    // finalization time not qualified, or the test clock for a production invoice even in development mode
    let i = inputs(1);
    let d = draft(&scope, &i).unwrap();
    for (q, mode) in [
        (TimeQuality::Unqualified, Mode::Production),
        (TimeQuality::TestClock, Mode::Production),
        (TimeQuality::TestClock, Mode::Development),
    ] {
        let mut r = request("k", 1);
        r.time_quality = q;
        r.mode = mode;
        assert_eq!(
            code(finalize(&scope, &d, &c0, &r, &inputs_digest(&i))),
            "BIL_TIME_UNQUALIFIED"
        );
    }
    // a production invoice with qualified time also finalizes in development mode
    let mut r = request("k", 1);
    r.mode = Mode::Development;
    assert!(finalize(&scope, &d, &c0, &r, &inputs_digest(&i)).is_ok());
}

#[test]
fn deny_each_remaining_precondition_in_order() {
    let scope = tenant(0x11);
    let c0 = counter();
    let i = inputs(1);
    let digest = inputs_digest(&i);
    let d = draft(&scope, &i).unwrap();
    // 2: Idempotency-Key and If-Match
    assert_eq!(
        code(finalize(&scope, &d, &c0, &request("", 1), &digest)),
        "ERR_IDEMPOTENCY_KEY_REQUIRED"
    );
    assert_eq!(
        code(finalize(&scope, &d, &c0, &request("a b", 1), &digest)),
        "ERR_IDEMPOTENCY_KEY_INVALID"
    );
    let long = "k".repeat(MAX_IDEMPOTENCY_KEY_LEN + 1);
    assert_eq!(
        code(finalize(&scope, &d, &c0, &request(&long, 1), &digest)),
        "ERR_IDEMPOTENCY_KEY_INVALID"
    );
    assert_eq!(
        code(finalize(&scope, &d, &c0, &request("k", 2), &digest)),
        "ERR_REVISION_CONFLICT"
    );
    // 6: a rate version not Active or Retired, or without a recorded digest
    let mut draft_state = inputs(1);
    draft_state.rating.segments[0].rate_version.state = RateVersionState::Draft;
    let mut no_digest = inputs(1);
    no_digest.rating.segments[0].rate_version.digest = [0; 32];
    for j in [draft_state, no_digest] {
        let dj = draft(&scope, &j).unwrap();
        // also stale: 6 is checked before 7
        assert_eq!(
            code(finalize(&scope, &dj, &c0, &request("k", 1), &[0xEE; 32])),
            "BIL_RATE_VERSION_INVALID"
        );
    }
    let mut retired = inputs(1);
    retired.rating.segments[0].rate_version.state = RateVersionState::Retired;
    let dr = draft(&scope, &retired).unwrap();
    assert!(finalize(&scope, &dr, &c0, &request("k", 1), &inputs_digest(&retired)).is_ok());
    // 7: the inputs changed since the draft (an interval status row rewritten, a new adjustment)
    let mut changed = inputs(1);
    changed.intervals[1].status_digest = [0xEE; 32];
    assert_eq!(
        code(finalize(
            &scope,
            &d,
            &c0,
            &request("k", 1),
            &inputs_digest(&changed)
        )),
        "BIL_INVOICE_STALE_INPUTS"
    );
    let mut adj = inputs(1);
    adj.rating.adjustments.push(adjustment(0xA2, "1"));
    assert_eq!(
        code(finalize(
            &scope,
            &d,
            &c0,
            &request("k", 1),
            &inputs_digest(&adj)
        )),
        "BIL_INVOICE_STALE_INPUTS"
    );
    // 3 before 7: an open interval wins over stale inputs
    let mut open = d.clone();
    open.watermark.namespaces[0].intervals[1].state = IntervalState::Open;
    assert_eq!(
        code(finalize(&scope, &open, &c0, &request("k", 1), &[0xEE; 32])),
        "BIL_INTERVAL_NOT_CLOSED"
    );
    // met: it finalizes
    assert!(finalize(&scope, &d, &c0, &request("k", 1), &digest).is_ok());
}

#[test]
fn deny_a_refused_finalize_consumes_no_number_allow_consecutive_numbers() {
    let scope = tenant(0x11);
    let c0 = counter();
    let a = inputs(1);
    let da = draft(&scope, &a).unwrap();
    // refused (stale): no number, the counter unchanged
    assert!(finalize(&scope, &da, &c0, &request("ka", 1), &[0xEE; 32]).is_err());
    assert_eq!(c0.last(), 0);
    let (ia, c1) = finalize_ok(&a, &c0, "ka");
    let (ib, c2) = finalize_ok(&inputs(2), &c1, "kb");
    assert_eq!(
        (ia.number(), ib.number(), c2.last()),
        (Some("INV-2026-000001"), Some("INV-2026-000002"), 2)
    );
    // per prefix: another prefix counts from 1
    let other = NumberCounter::new(InvoicePrefix::new("EU1").unwrap());
    let (ic, _) = finalize_ok(&inputs(3), &other, "kc");
    assert_eq!(ic.number(), Some("EU1-2026-000001"));
}

#[test]
fn deny_the_losing_concurrent_finalize_then_it_takes_the_next_number() {
    let scope = tenant(0x11);
    let c0 = counter();
    let (a, b) = (inputs(1), inputs(2));
    let (da, db) = (draft(&scope, &a).unwrap(), draft(&scope, &b).unwrap());
    // both read the same counter value
    let fa = finalize(&scope, &da, &c0, &request("ka", 1), &inputs_digest(&a)).unwrap();
    let fb = finalize(&scope, &db, &c0, &request("kb", 1), &inputs_digest(&b)).unwrap();
    assert_eq!(fa.invoice.number(), fb.invoice.number());
    let stored = fa.commit(&c0).unwrap();
    // the second commit conflicts and writes nothing
    let e = fb.commit(&stored).unwrap_err();
    assert_eq!(
        (e, e.code()),
        (InvoiceError::CounterConflict, "MD_CONFLICT")
    );
    assert_eq!(stored.last(), 1);
    // its retry re-reads the counter and takes the next number
    let fb = finalize(&scope, &db, &stored, &request("kb", 1), &inputs_digest(&b)).unwrap();
    let stored = fb.commit(&stored).unwrap();
    assert_eq!(
        (fa.invoice.number(), fb.invoice.number(), stored.last()),
        (Some("INV-2026-000001"), Some("INV-2026-000002"), 2)
    );
}

#[test]
fn deny_another_tenants_invoice_is_concealed_allow_the_own() {
    let own = tenant(0x11);
    let foreign = tenant(0x22);
    let i = inputs(1);
    let d = draft(&own, &i).unwrap();
    let (fin, stored) = finalize_ok(&i, &counter(), "k");
    assert_eq!(get(&own, &d).unwrap(), &d);
    assert_eq!(code(draft(&foreign, &i)), "ERR_CONCEALED_NOT_FOUND");
    // the same answer for a draft and a finalized invoice: nothing about its state leaks
    for inv in [&d, &fin] {
        assert_eq!(code(get(&foreign, inv)), "ERR_CONCEALED_NOT_FOUND");
        assert_eq!(
            code(recalculate(&foreign, inv, &i)),
            "ERR_CONCEALED_NOT_FOUND"
        );
        assert_eq!(
            code(adjust(&foreign, inv, &i, adjustment(0xA1, "1"))),
            "ERR_CONCEALED_NOT_FOUND"
        );
        assert_eq!(code(discard(&foreign, inv)), "ERR_CONCEALED_NOT_FOUND");
        assert_eq!(
            code(finalize(
                &foreign,
                inv,
                &stored,
                &request("k", inv.revision),
                &inputs_digest(&i)
            )),
            "ERR_CONCEALED_NOT_FOUND"
        );
    }
    // recalculating the own draft with inputs naming another tenant is concealed too
    let mut theirs = i.clone();
    theirs.tenant = foreign;
    assert_eq!(
        code(recalculate(&own, &d, &theirs)),
        "ERR_CONCEALED_NOT_FOUND"
    );
}

#[test]
fn deny_more_lines_than_the_total_limit() {
    // (S4.20 P4b1) the bound moved from the inline 256 to the total MAX_LINES: past the inline lines the route pages
    let scope = tenant(0x11);
    let mut i = inputs(1);
    // one usage line plus 255 adjustment lines: the inline bound, still a draft
    let push = |i: &mut DraftInputs, k: u16| {
        let mut id = [0xA0; 16];
        id[..2].copy_from_slice(&k.to_be_bytes());
        i.rating.adjustments.push(AdjustmentInput {
            id: AdjustmentId::from_bytes(id).unwrap(),
            amount: Money::parse_amount(usd(), "0.01").unwrap(),
            estimate: false,
        });
    };
    for k in 0..255u16 {
        push(&mut i, k);
    }
    assert_eq!(draft(&scope, &i).unwrap().lines.len(), MAX_INLINE_LINES);
    // one more is now a draft too (paged at finalize), up to MAX_LINES; one past it is refused
    for k in 255..u16::try_from(MAX_LINES - 1).unwrap() {
        push(&mut i, k);
    }
    let d = draft(&scope, &i).unwrap();
    assert_eq!(
        (d.lines.len(), d.line_count),
        (MAX_LINES, u32::try_from(MAX_LINES).unwrap())
    );
    i.rating.adjustments.push(adjustment(0xFF, "0.01"));
    assert_eq!(code(draft(&scope, &i)), "ERR_LIMIT_EXCEEDED");
}

#[test]
fn the_inputs_digest_is_order_independent_and_covers_every_input() {
    let i = inputs(1);
    let base = inputs_digest(&i);
    let mut reordered = i.clone();
    reordered.rating.usage.reverse();
    reordered.intervals.reverse();
    assert_eq!(inputs_digest(&reordered), base);
    let edits: [&dyn Fn(&mut DraftInputs); 5] = [
        &|x| x.rating.usage[1].quantity = Quantity(501),
        &|x| x.intervals[0].status_digest = [0xEE; 32],
        &|x| x.rating.segments[0].rate_version.digest = [0xD2; 32],
        &|x| x.rating.segments[0].rate_version.state = RateVersionState::Retired,
        &|x| x.invoice = InvoiceId::from_bytes([0x02; 16]).unwrap(),
    ];
    for edit in edits {
        let mut x = i.clone();
        edit(&mut x);
        assert_ne!(inputs_digest(&x), base);
    }
}

#[test]
fn utc_years_and_prefixes() {
    assert_eq!(utc_year(0), 1970);
    assert_eq!(utc_year(-1), 1969);
    assert_eq!(utc_year(P0), 2026);
    // 2026-12-31T23:59:59.999Z and 2027-01-01T00:00:00Z
    assert_eq!(utc_year(1_798_761_599_999), 2026);
    assert_eq!(utc_year(1_798_761_600_000), 2027);
    // 2028-02-29T12:00:00Z
    assert_eq!(utc_year(1_835_438_400_000), 2028);
    assert!(InvoicePrefix::new("INV").is_some());
    assert!(InvoicePrefix::new("ABCDEFGHIJ012345").is_some());
    for bad in ["", "inv", "IN-V", "ABCDEFGHIJ0123456", "É"] {
        assert!(InvoicePrefix::new(bad).is_none(), "{bad}");
    }
}
