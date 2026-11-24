//! S4.20 P4b1 over the invoice routes' stand-in (the parent module's): a draft over 256 lines finalizes to
//! InvoiceInputPage `0x1D` pages that the GET pages back; the worst-case finalize commit (4,096 lines over 744
//! intervals) stays under 1 MiB; the finalized invoice's ETag folds in its documents while a draft's stays the revision
//! a finalize's `If-Match` names; and discard's deny and allow pairs (INV-BIL-08, INV-BIL-17, INV-AUZ-17, INV-ERR-24).

use std::collections::BTreeSet;

use nv_stx_billing::records::{
    BillingDocument, MAX_INPUT_PAGE_BYTES, MAX_VALUE_BYTES, PaymentRecordBody, payment_kind,
};
use nv_stx_errors::mgt;

use super::*;
use crate::billing::model::invoice::MAX_LINES;
use crate::billing::model::pricing::Tier;

/// Sets this thread's rate version to `Graduated` over `tiers` tiers of one pricing unit (1,000 reads) each at 1 USD
/// (the last unbounded), so the period's quantity rates to one line per tier reached; reset on drop.
struct Graduated;

impl Graduated {
    fn tiers(tiers: usize) -> Graduated {
        let mut v = builtin_rate_version().unwrap();
        let usd = v.currency;
        let row = meter::by_id("requests.read").unwrap();
        v.components = vec![PriceComponent {
            meter: (row.id.clone(), row.version),
            pricing: Pricing::Graduated(
                (0..tiers)
                    .map(|k| Tier {
                        up_to_pricing_units: (k + 1 < tiers)
                            .then(|| u128::try_from(k + 1).unwrap()),
                        price: UnitPrice::parse_amount(usd, "1").unwrap(),
                    })
                    .collect(),
            ),
        }];
        RATE_VERSION.with(|r| *r.borrow_mut() = Some(v));
        Graduated
    }
}

impl Drop for Graduated {
    fn drop(&mut self) {
        RATE_VERSION.with(|r| *r.borrow_mut() = None);
    }
}

fn page_req(id: [u8; 16], page: &str) -> DispatchRequest {
    DispatchRequest {
        query: vec![dispatch::PathParam {
            name: QUERY_PAGE.to_owned(),
            value: page.to_owned(),
        }],
        ..get_req(TA, NS, id)
    }
}

fn discard_req(
    t: [u8; 16],
    n: [u8; 16],
    id: [u8; 16],
    if_match: Option<u64>,
    fp: u8,
    digest: u8,
) -> DispatchRequest {
    DispatchRequest {
        body: b"{}".to_vec(),
        path_params: param(id),
        if_match,
        idempotency: Some(binding(fp, digest)),
        ..base(DISCARD_OPERATION, RID, t, n)
    }
}

/// `n` closed development-clock hours from P0 in `ns`, each of `reads` reads.
fn seed_hours(s: &Stand, ns: [u8; 16], n: i64, reads: i128) {
    for k in 0..n {
        let start = P0 + k * H;
        put_status(
            s,
            ns,
            &status(ns, start, interval_state::CLOSED, true),
            start,
        );
        put_usage(s, ns, start, 0xB1, reads);
    }
}

/// Every line of the finalized `id` across its GET pages: page 0, then 1..=input_pages, each checked for its
/// `page` and `first_line`.
fn all_lines(s: &Stand, id: [u8; 16]) -> Vec<serde_json::Value> {
    let g = run(s, &get_req(TA, NS, id));
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    let v = json(&g);
    let pages: u32 = v["finalization"]["input_pages"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut lines = v["lines"].as_array().unwrap().clone();
    for p in 1..=pages {
        let r = run(s, &page_req(id, &p.to_string()));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let pv = json(&r);
        assert_eq!(pv["page"], p.to_string());
        let page_lines = pv["lines"].as_array().unwrap();
        if !page_lines.is_empty() {
            assert_eq!(
                pv["first_line"],
                lines.len().to_string(),
                "page {p} starts where the last stopped"
            );
        }
        lines.extend(page_lines.iter().cloned());
        assert_eq!(pv["total"], v["total"], "every page is the same invoice");
        assert_eq!(
            r.etag_revision, g.etag_revision,
            "every page has the invoice's ETag"
        );
    }
    assert_eq!(v["line_count"], lines.len().to_string());
    lines
}

fn tier_set(lines: &[serde_json::Value]) -> BTreeSet<u64> {
    lines
        .iter()
        .map(|l| l["tier_index"].as_u64().expect("a tiered line"))
        .collect()
}

/// ALLOW (S4.20 P4b1, §3.17 LinesRef): a draft rated to 300 lines (Graduated, 300 tiers) is no longer refused: its row
/// holds the first 256 lines, `line_count` 300 and the watermark without its intervals, and its GET shows page 0
/// only. Its finalize writes one 0x1D page (lines 256..300, the roll-ups, the interval digests), sets input_pages, and
/// the GET's page 1 answers the 44 lines from first_line 256: every tier exactly once across the pages. DENY twins: a
/// draft's page 1, a page past input_pages and a non-canonical page are MGT_FIELD_INVALID.
#[test]
fn s420p4b1_allow_a_draft_over_256_lines_finalizes_to_pages_and_the_get_reads_them() {
    let _g = Graduated::tiers(300);
    let s = Stand::new();
    // 1,500 pricing units: 299 one-unit tiers and the unbounded last
    seed_closed(&s, NS, true);
    let d = drafted(&s, IA, 1);
    let v = json(&d);
    assert_eq!(v["line_count"], "300");
    assert_eq!(
        v["lines"].as_array().unwrap().len(),
        256,
        "page 0: the inline lines"
    );
    assert!(v.get("page").is_none() && v.get("first_line").is_none());
    let (row, _) = stored(&s, IA);
    assert_eq!((row.lines.len(), row.line_count), (256, 300));
    assert!(
        row.watermark.iter().all(|n| n.intervals.is_empty()),
        "the row keeps no interval list"
    );
    assert_refused(
        &run(&s, &page_req(IA, "1")),
        mgt::MGT_FIELD_INVALID,
        "a draft's page 1",
    );

    test_clock(&s);
    s.clear_log();
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    let fv = json(&f);
    assert_eq!(fv["finalization"]["input_pages"], "1");
    assert_eq!(fv["lines"].as_array().unwrap().len(), 256);
    let pages: Vec<_> = s.commits(RID)[0]
        .writes
        .iter()
        .filter(|w| w.family == FAMILY_PAGE)
        .map(|w| unhex(&w.key).unwrap())
        .collect();
    assert_eq!(pages, vec![page_key_of(TA, IA, 0)]);

    let p = run(&s, &page_req(IA, "1"));
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    let pv = json(&p);
    assert_eq!(
        (pv["page"].as_str(), pv["first_line"].as_str()),
        (Some("1"), Some("256"))
    );
    assert_eq!(pv["lines"].as_array().unwrap().len(), 44);
    assert_eq!(pv["total"], fv["total"], "the same invoice's totals");
    let lines = all_lines(&s, IA);
    assert_eq!(lines.len(), 300);
    assert_eq!(tier_set(&lines), (0..300).collect(), "every tier once");
    let usd = Currency::lookup("USD").unwrap();
    let minor = |t: &serde_json::Value| {
        Money::parse_amount(usd, t.as_str().unwrap())
            .unwrap()
            .minor()
    };
    let sum: i128 = lines.iter().map(|l| minor(&l["amount"])).sum();
    assert_eq!(
        sum,
        minor(&fv["subtotal"]),
        "the lines across the pages sum to the subtotal"
    );

    for bad in ["2", "01", "100", "x", ""] {
        assert_refused(
            &run(&s, &page_req(IA, bad)),
            mgt::MGT_FIELD_INVALID,
            &format!("page {bad:?}"),
        );
    }
    let mut other = get_req(TA, NS, IA);
    other.query = vec![dispatch::PathParam {
        name: "invoice_id".to_owned(),
        value: "1".to_owned(),
    }];
    assert_refused(
        &run(&s, &other),
        mgt::MGT_FIELD_INVALID,
        "another query word",
    );
}

/// ALLOW (S4.20 P4b1, the worst case): a draft of MAX_LINES = 4,096 lines over MAX_INTERVALS = 744 hours (one
/// 31-day month) finalizes in ONE commit whose key and value bytes stay under SEAM-03's 1 MiB transaction bound, with
/// 2..=MAX_INPUT_PAGES pages of at most 60 KiB each; every line reads back once across the pages. The static bound
/// holds too: MAX_INPUT_PAGES values of at most 64 KiB plus the invoice's 64 KiB and the counter stay under 1 MiB.
/// DENY twins: 745 intervals is MGT_FIELD_INVALID, and 4,097 tiers' worth of lines is ERR_LIMIT_EXCEEDED, nothing
/// written.
#[test]
fn s420p4b1_allow_the_worst_case_finalize_commit_stays_under_one_mebibyte() {
    // the static bound: every page at its most plus its envelope, the invoice row and the counter at a whole value
    // each, and every key at 256 bytes
    let pages = usize::try_from(MAX_INPUT_PAGES).unwrap();
    let n_writes = pages + 2;
    let worst = pages * (MAX_INPUT_PAGE_BYTES + 512) + 2 * MAX_VALUE_BYTES + n_writes * 256;
    assert!(worst < 1 << 20, "{worst} bytes");
    const { assert!(MAX_INPUT_PAGE_BYTES < MAX_VALUE_BYTES) };

    let n = MAX_INTERVALS;
    let s = Stand::new();
    // 744 × 6 pricing units = 4,464 units: every one of 4,096 tiers is reached
    seed_hours(&s, NS, n, 6_000);
    let over = DispatchRequest {
        body: draft_body(NS, P0, P0 + (n + 1) * H),
        ..create_req(TA, NS, IA, 1, 1)
    };
    assert_refused(&run(&s, &over), mgt::MGT_FIELD_INVALID, "745 intervals");
    {
        let _g = Graduated::tiers(MAX_LINES + 1);
        let before = s.snapshot();
        let r = run(
            &s,
            &DispatchRequest {
                body: draft_body(NS, P0, P0 + n * H),
                ..create_req(TA, NS, IB, 7, 7)
            },
        );
        assert_refused(&r, err::ERR_LIMIT_EXCEEDED, "4,097 lines");
        assert_eq!(s.snapshot(), before, "nothing written");
    }
    let _g = Graduated::tiers(MAX_LINES);
    let d = run(
        &s,
        &DispatchRequest {
            body: draft_body(NS, P0, P0 + n * H),
            ..create_req(TA, NS, IA, 1, 1)
        },
    );
    assert_eq!(d.status, 201, "{}", String::from_utf8_lossy(&d.body));
    assert_eq!(json(&d)["line_count"], MAX_LINES.to_string());

    s.set_time(Some(rt(P0 + (n + 1) * H, TimeQuality::TestClock, true)));
    s.clear_log();
    let f = run(&s, &finalize_req(TA, NS, IA, Some(1), 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    let commits: Vec<_> = s
        .commits(RID)
        .into_iter()
        .filter(|c| !c.writes.is_empty())
        .collect();
    assert_eq!(commits.len(), 1, "one transaction");
    let w = &commits[0].writes;
    let bytes: usize = w
        .iter()
        .map(|w| unhex(&w.key).unwrap().len() + unhex(&w.value).unwrap().len())
        .sum();
    let pages = w.iter().filter(|w| w.family == FAMILY_PAGE).count();
    tracing::info!(
        bytes,
        pages,
        writes = w.len(),
        "the worst-case finalize commit"
    );
    assert!(bytes < 1 << 20, "the commit is {bytes} bytes");
    assert!(
        (2..=usize::try_from(MAX_INPUT_PAGES).unwrap()).contains(&pages),
        "{pages} pages"
    );
    assert_eq!(json(&f)["finalization"]["input_pages"], pages.to_string());
    for p in w.iter().filter(|w| w.family == FAMILY_PAGE) {
        let (kh, _) = validate_key(&unhex(&p.key).unwrap()).unwrap();
        let v = decode_value(&kh, &unhex(&p.value).unwrap(), &[]).unwrap();
        assert!(v.body.len() <= MAX_INPUT_PAGE_BYTES);
    }
    // the pages hold the roll-ups and every interval's row digest too
    let mut rollups = 0;
    let mut intervals = 0;
    for p in w.iter().filter(|w| w.family == FAMILY_PAGE) {
        let (kh, _) = validate_key(&unhex(&p.key).unwrap()).unwrap();
        let v = decode_value(&kh, &unhex(&p.value).unwrap(), &[]).unwrap();
        let page = records::decode_invoice_input_page(&v.body).unwrap();
        rollups += page.rollups.len();
        intervals += page.intervals.len();
    }
    assert_eq!(
        (rollups, intervals),
        (usize::try_from(n).unwrap(), usize::try_from(n).unwrap()),
        "one roll-up and one row digest per interval"
    );
    let lines = all_lines(&s, IA);
    assert_eq!(lines.len(), MAX_LINES);
    assert_eq!(
        tier_set(&lines),
        (0..u64::try_from(MAX_LINES).unwrap()).collect(),
        "every line once"
    );
}

/// The payment record `id` of `minor` units against IA, written straight to the store.
fn put_payment(s: &Stand, id: [u8; 16], minor: &str) {
    let d = BillingDocument {
        doc_kind: 3,
        tenant_id: TA.to_vec(),
        doc_id: id.to_vec(),
        namespace_id: NS.to_vec(),
        invoice_id: IA.to_vec(),
        currency: "USD".into(),
        actor: SUPER.to_vec(),
        idempotency_key: "00000000000000aa".into(),
        credit_note: None,
        payment: Some(PaymentRecordBody {
            kind: payment_kind::MANUAL_ENTRY,
            amount_minor: minor.into(),
            external_reference: String::new(),
            received_at_ms: 0,
            recorded_at_ms: NOW,
            reverses: Vec::new(),
        }),
        adjustment: None,
        reconciliation: None,
    };
    s.put(
        key(AdminScope::Tenant(TA), FAMILY_DOCUMENT, |k| {
            k.u8(3).id(&IA).unwrap().id(&id).unwrap();
        }),
        records::encode_billing_document(&d).unwrap(),
    );
}

/// ALLOW (S4.20 P4b1, the folded ETag): a draft's ETag is its revision, and a finalize's If-Match of it still works;
/// the finalized invoice's GET ETag is revision 2 with no documents, then moves with each payment (amount_due and
/// payment_status with it): revision + documents × 2^32. DENY twin: an unchanged invoice keeps its ETag.
#[test]
fn s420p4b1_allow_the_invoice_etag_moves_with_amount_due_and_a_draft_if_match_works() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    let g = run(&s, &get_req(TA, NS, IA));
    assert_eq!(g.etag_revision, Some(1), "a draft's ETag is its revision");
    test_clock(&s);
    let f = run(&s, &finalize_req(TA, NS, IA, g.etag_revision, 2, 2));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    assert_eq!(f.etag_revision, Some(2));
    let g1 = run(&s, &get_req(TA, NS, IA));
    assert_eq!(g1.etag_revision, Some(2), "no documents: the revision");
    assert_eq!(json(&g1)["amount_due"], "0.6");
    let again = run(&s, &get_req(TA, NS, IA));
    assert_eq!(
        again.etag_revision, g1.etag_revision,
        "unchanged: the same ETag"
    );

    put_payment(&s, [0xD1; 16], "10");
    let g2 = run(&s, &get_req(TA, NS, IA));
    let v2 = json(&g2);
    assert_eq!(
        (v2["amount_due"].as_str(), v2["payment_status"].as_str()),
        (Some("0.5"), Some("partially_paid"))
    );
    assert_eq!(g2.etag_revision, Some(2 + (1 << 32)));
    assert_ne!(
        g2.etag_revision, g1.etag_revision,
        "amount_due moved: the ETag moved"
    );
    put_payment(&s, [0xD2; 16], "50");
    let g3 = run(&s, &get_req(TA, NS, IA));
    assert_eq!(json(&g3)["payment_status"], "paid");
    assert_eq!(g3.etag_revision, Some(2 + (2 << 32)));
    // the folded ETag never reaches a finalize's If-Match path: a finalized invoice replays or is refused by key
    let r = run(&s, &finalize_req(TA, NS, IA, g3.etag_revision, 3, 3));
    assert_refused(&r, nv_stx_errors::bil::BIL_INVOICE_FINALIZED, "finalized");
}

/// ALLOW (S4.20 P4b1, §3.17 discard): a super administrator discards a draft at its If-Match revision: 200, state
/// discarded at revision 2, ONE commit of one compare-and-set at the stored revision, acknowledged after storage's
/// audit row; a same-key repeat replays the body with the original AuditRef and writes nothing. DENY: a discarded
/// invoice refuses a finalize and a discard under another key (ERR_FAILED_PREREQUISITE); nothing written.
#[test]
fn s420p4b1_allow_a_super_admin_discards_a_draft_and_a_repeat_replays() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    s.clear_log();
    let r = run(&s, &discard_req(TA, NS, IA, Some(1), 4, 4));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(
        (v["state"].as_str(), v["revision"].as_str()),
        (Some("discarded"), Some("2"))
    );
    assert_eq!(r.etag_revision, Some(2));
    assert!(
        !r.audit_ref.is_empty(),
        "acknowledged after storage's audit row"
    );
    let commits = s.commits(RID);
    assert_eq!(commits.len(), 1);
    let w = &commits[0].writes;
    assert_eq!(w.len(), 1);
    assert_eq!(
        (w[0].family, w[0].kind, w[0].expected_revision),
        (FAMILY_INVOICE, WriteKind::Replace, Some(1))
    );
    let (row, rev) = stored(&s, IA);
    assert_eq!(
        (row.state, row.revision, rev),
        (invoice_state::DISCARDED, 2, 2)
    );
    assert_eq!(row.line_count, 1, "the row's count kept");

    let before = s.snapshot();
    s.clear_log();
    let again = run(&s, &discard_req(TA, NS, IA, Some(1), 4, 4));
    assert_eq!(
        again.status,
        200,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
    assert_eq!(
        (again.body.clone(), again.audit_ref.clone()),
        (r.body.clone(), r.audit_ref.clone())
    );
    assert_eq!(s.snapshot(), before, "a replay writes nothing");
    assert!(s.commits(RID).iter().all(|c| c.writes.is_empty()));

    let other = run(&s, &discard_req(TA, NS, IA, Some(2), 5, 5));
    assert_refused(
        &other,
        err::ERR_FAILED_PREREQUISITE,
        "a discard of a discarded invoice",
    );
    test_clock(&s);
    let fin = run(&s, &finalize_req(TA, NS, IA, Some(2), 6, 6));
    assert_refused(
        &fin,
        err::ERR_FAILED_PREREQUISITE,
        "a finalize of a discarded invoice",
    );
    assert_eq!(s.snapshot(), before, "nothing written");
}

/// DENY (S4.20 P4b1): a discard of a finalized invoice is BIL_INVOICE_FINALIZED (with the credit-note hint); without
/// If-Match ERR_PRECONDITION_REQUIRED, at a stale one ERR_REVISION_CONFLICT, without a key
/// ERR_IDEMPOTENCY_KEY_REQUIRED, a body other than {} malformed; another tenant's or namespace's invoice is the
/// concealed not-found; a tenant-home principal is AUZ_DENIED on its own tenant and concealed on another's, nothing
/// sent. Nothing is written by any of them; the ALLOW twin discards the draft.
#[test]
fn s420p4b1_deny_discard_of_a_finalized_or_foreign_invoice_and_without_its_headers() {
    let s = Stand::new();
    seed_closed(&s, NS, true);
    drafted(&s, IA, 1);
    drafted(&s, IB, 2);
    test_clock(&s);
    assert_eq!(
        run(&s, &finalize_req(TA, NS, IA, Some(1), 3, 3)).status,
        200
    );
    let before = s.snapshot();
    let fin = run(&s, &discard_req(TA, NS, IA, Some(2), 4, 4));
    assert_refused(
        &fin,
        nv_stx_errors::bil::BIL_INVOICE_FINALIZED,
        "a finalized invoice",
    );
    assert!(
        String::from_utf8_lossy(&fin.body).contains("credit note"),
        "the hint names a credit note"
    );
    let mut no_if = discard_req(TA, NS, IB, None, 5, 5);
    assert_refused(
        &run(&s, &no_if),
        err::ERR_PRECONDITION_REQUIRED,
        "no If-Match",
    );
    no_if.if_match = Some(9);
    assert_refused(
        &run(&s, &no_if),
        err::ERR_REVISION_CONFLICT,
        "a stale If-Match",
    );
    let mut no_key = discard_req(TA, NS, IB, Some(1), 5, 5);
    no_key.idempotency = None;
    assert_refused(
        &run(&s, &no_key),
        err::ERR_IDEMPOTENCY_KEY_REQUIRED,
        "no key",
    );
    let mut body = discard_req(TA, NS, IB, Some(1), 5, 5);
    body.body = br#"{"reason":"x"}"#.to_vec();
    assert_refused(
        &run(&s, &body),
        err::ERR_MALFORMED_MESSAGE,
        "a body other than {}",
    );
    assert_concealed(
        &run(&s, &discard_req(TB, NS, IB, Some(1), 5, 5)),
        "tenant B's chain",
    );
    assert_concealed(
        &run(&s, &discard_req(TA, NS2, IB, Some(1), 5, 5)),
        "another namespace",
    );
    for (home, what) in [(TA, "its own tenant"), (TB, "another tenant")] {
        let mut req = discard_req(TA, NS, IB, Some(1), 5, 5);
        req.principal = Some(principal(&home));
        s.clear_log();
        let r = run(&s, &req);
        if home == TA {
            assert_eq!(
                (r.status, detail_code(&r)),
                (403, "AUZ_DENIED".to_owned()),
                "{what}"
            );
        } else {
            assert_concealed(&r, what);
        }
        assert!(s.calls().is_empty(), "{what}: nothing read or written");
    }
    assert_eq!(s.snapshot(), before, "nothing written");
    // ALLOW twin
    assert_eq!(run(&s, &discard_req(TA, NS, IB, Some(1), 5, 5)).status, 200);
}
