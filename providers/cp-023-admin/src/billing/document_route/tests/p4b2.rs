//! S4.20 P4b2: the adjustment and reconciliation routes over the parent's stand-in storage (module docs of
//! `adjustment_route` and `reconcile_route`): CT-BIL-17 precondition 4 with an AcceptGap and an Estimate, the
//! INV-BIL-10 adjustment rules on a Draft only, and the INV-BIL-12 reconciliation whose proposals become UsageCorrection
//! rows only through its accept. Every DENY writes nothing and is paired with the ALLOW it must not disturb.

use nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS;
use nv_stx_billing::records::{GapRecord, LevelCarry, gap_reason};
use nv_stx_mgmt_api::provider_records::BucketLevelsRow;
use nv_stx_types::id::{
    AdjustmentId, AdjustmentKind, GapRecordId, ReconciliationId, ReconciliationKind,
    UsageCorrectionKind,
};

use super::*;

/// A written correction's (meter, bucket, level delta, quantity, source kind, reconciliation).
type CorrectionRow = (u32, Vec<u8>, i64, String, u32, Vec<u8>);

const FAMILY_GAP: u8 = 0x1A;
const FAMILY_CARRY: u8 = 0x18;
/// A third namespace of tenant A, closed on PRODUCTION time (a reconciliation's corrections link only there).
const NS3: [u8; 16] = [0x3C; 16];
const GAP: u8 = 0x6A;

fn aj(n: u8) -> [u8; 16] {
    [0xAA, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
}

fn rn(n: u8) -> [u8; 16] {
    [0x5E, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
}

fn bg_text(id: u8) -> String {
    GapRecordId::from_bytes([id; 16]).unwrap().to_text()
}

fn ordinal(id: &str) -> u16 {
    meter::by_id(id).unwrap().ordinal.0
}

/// A GapRecord `[id; 16]` of `ns` (tenant `t`) over `[from_ms, to_ms)` (0: open-ended).
fn put_gap(s: &Stand, t: [u8; 16], ns: [u8; 16], id: u8, from_ms: i64, to_ms: i64) {
    let k = key(AdminScope::Tenant(t), FAMILY_GAP, |k| {
        k.id(&ns).unwrap().id(&[id; 16]).unwrap();
    });
    let body = records::encode_gap_record(&GapRecord {
        reason: gap_reason::METERING_DISABLED,
        from_ms,
        to_ms,
        reset_seen: false,
        producer_id: Vec::new(),
        boot_epoch: 0,
    })
    .unwrap();
    s.put(k, body);
}

/// The stand-in with IA finalized and IC a draft in NS (as the parent's `setup`), and a gap of NS inside the period.
fn with_gap() -> Stand {
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    seed_closed(&s, NS);
    seed_closed(&s, NS2);
    put_gap(&s, TA, NS, GAP, P0 + 600_000, P0 + 1_200_000);
    invoice(&s, NS, IA, 0x10, false);
    s.clear_log();
    s
}

/// An adjustment create of `body` (merged into the invoice, currency and namespace of NS's IA) under key `fp`, lent
/// `lent`.
fn adj_req(fields: serde_json::Value, fp: u8, lent: [u8; 16]) -> DispatchRequest {
    let mut body = serde_json::json!({
        "namespace_id": ns_text(NS),
        "invoice_id": ix_text(IA),
        "currency": "USD",
        "reason_code": "billing_error",
        "reason_text": "a metering outage",
    });
    for (k, v) in fields.as_object().unwrap() {
        body[k] = v.clone();
    }
    DispatchRequest {
        body: serde_json::to_vec(&body).unwrap(),
        idempotency: Some(binding(fp, fp)),
        lent_ids: vec![LentIds {
            kind: u32::from(<AdjustmentKind as IdKind>::KIND_CODE),
            ids: vec![lent.to_vec()],
        }],
        ..base(
            adjustment_route::ADJUSTMENT_CREATE,
            [0x7A, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            TA,
            NS,
        )
    }
}

fn finalize(id: [u8; 16], rev: u64, fp: u8) -> DispatchRequest {
    DispatchRequest {
        body: b"{}".to_vec(),
        path_params: vec![PathParam {
            name: inv::PARAM_INVOICE_ID.to_owned(),
            value: ix_text(id),
        }],
        if_match: Some(rev),
        idempotency: Some(binding(fp, fp)),
        ..base(
            inv::FINALIZE_OPERATION,
            [0x7F, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            TA,
            NS,
        )
    }
}

/// `r` refuses with `code` (the registry's status and codes), and the stand's rows are `before`: nothing was written.
fn refused_nothing_written(
    s: &Stand,
    r: &DispatchResponse,
    code: ErrorCode,
    before: &Rows,
    what: &str,
) {
    assert_refused(r, code, what);
    assert_eq!(&s.snapshot(), before, "{what}: nothing written");
}

// ---- adjustments -------------------------------------------------------------------------------------------------------

/// ALLOW (CT-BIL-17 precondition 4, INV-BIL-09): a draft over a period with an uncovered gap finalizes only once an
/// `accept_gap` adjustment covers it: before it the finalize is `BIL_UNRESOLVED_GAP` with nothing written; the
/// adjustment (201) re-rates the draft in its own commit (revision 2, a zero `adjustment` line, the total unchanged),
/// and the finalize at revision 2 then lands with that line. The get answers the stored adjustment.
#[test]
fn s420p4b2_allow_accept_gap_lets_finalize_succeed_with_the_zero_line() {
    let s = with_gap();
    let before = s.snapshot();
    let f = run(&s, &finalize(IA, 1, 0x50));
    refused_nothing_written(&s, &f, bil::BIL_UNRESOLVED_GAP, &before, "an uncovered gap");
    let a = run(
        &s,
        &adj_req(
            serde_json::json!({"kind": "accept_gap", "gap_ids": [bg_text(GAP)]}),
            0x51,
            aj(1),
        ),
    );
    assert_eq!(a.status, 201, "{}", String::from_utf8_lossy(&a.body));
    let v = json(&a);
    assert_eq!(
        (v["kind"].as_str(), v["amount"].as_str()),
        (Some("accept_gap"), Some("0"))
    );
    assert_eq!(
        v["adjustment_id"],
        AdjustmentId::from_bytes(aj(1)).unwrap().to_text()
    );
    assert!(!a.audit_ref.is_empty());
    let commits = s.writing_commits(a_rid(0x51));
    assert_eq!(commits.len(), 1, "one commit: the adjustment and its draft");
    let g = run(&s, &get_invoice(NS, IA));
    let gv = json(&g);
    assert_eq!(gv["revision"], "2");
    assert_eq!(gv["total"], "0.6");
    let lines = gv["lines"].as_array().unwrap();
    let adj: Vec<_> = lines.iter().filter(|l| l["kind"] == "adjustment").collect();
    assert_eq!(adj.len(), 1, "{gv}");
    assert_eq!(adj[0]["amount"], "0");
    let f = run(&s, &finalize(IA, 2, 0x52));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    let fv = json(&f);
    assert_eq!(fv["state"], "finalized");
    assert_eq!(fv["total"], "0.6");
    let get = run(
        &s,
        &get_doc_of(
            adjustment_route::ADJUSTMENT_GET,
            adjustment_route::PARAM_ADJUSTMENT_ID,
            AdjustmentId::from_bytes(aj(1)).unwrap().to_text(),
            NS,
            IA,
        ),
    );
    assert_eq!(get.status, 200, "{}", String::from_utf8_lossy(&get.body));
    assert_eq!(get.body, a.body, "the get answers the create's bytes");
}

/// ALLOW (§3.18): an `estimate` covering the gap is priced as its own `estimate` line and enters the total (0.6 + 1.5);
/// the finalize lands with it.
#[test]
fn s420p4b2_allow_an_estimate_line_is_priced() {
    let s = with_gap();
    let a = run(
        &s,
        &adj_req(
            serde_json::json!({"kind": "estimate", "amount": "1.5", "estimate_basis": "the prior week's mean", "gap_ids": [bg_text(GAP)]}),
            0x51,
            aj(1),
        ),
    );
    assert_eq!(a.status, 201, "{}", String::from_utf8_lossy(&a.body));
    let gv = json(&run(&s, &get_invoice(NS, IA)));
    assert_eq!(gv["total"], "2.1", "{gv}");
    let est: Vec<_> = gv["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["kind"] == "estimate")
        .cloned()
        .collect();
    assert_eq!(est.len(), 1, "{gv}");
    assert_eq!(est[0]["amount"], "1.5");
    let f = run(&s, &finalize(IA, 2, 0x52));
    assert_eq!(f.status, 200, "{}", String::from_utf8_lossy(&f.body));
    assert_eq!(json(&f)["total"], "2.1");
}

/// The request ID `adj_req` gives key `fp`.
fn a_rid(fp: u8) -> [u8; 16] {
    [0x7A, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

/// DENY (INV-BIL-10, nothing written): an adjustment on a Finalized invoice (`BIL_INVOICE_FINALIZED`) or a Discarded
/// one (`ERR_FAILED_PREREQUISITE`); an `accept_gap` naming a gap of another namespace, of another tenant, or outside
/// the period (`MGT_FIELD_INVALID`); another currency (`BIL_CURRENCY_MISMATCH`); a second reversal of one adjustment
/// (`ERR_FAILED_PREREQUISITE`). ALLOW (the twins): a charge and its first reversal.
#[test]
fn s420p4b2_deny_adjustments_off_a_draft_foreign_gaps_and_a_double_reversal() {
    let s = setup();
    // gaps the draft IC's period does not admit: NS2's, tenant B's (under NS's id), and NS's own outside the period
    put_gap(&s, TA, NS2, 0x61, P0, P0 + H);
    put_gap(&s, TB, NS, 0x62, P0, P0 + H);
    put_gap(&s, TA, NS, 0x63, P0 - 3 * H, P0 - 2 * H);
    let on = |inv_id: [u8; 16], fields: serde_json::Value, fp: u8| {
        let mut r = adj_req(fields, fp, aj(fp));
        let mut b: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        b["invoice_id"] = serde_json::Value::String(ix_text(inv_id));
        r.body = serde_json::to_vec(&b).unwrap();
        r
    };
    let charge = serde_json::json!({"kind": "charge", "amount": "2.5"});
    let before = s.snapshot();
    let r = run(&s, &on(IA, charge.clone(), 0x41));
    refused_nothing_written(
        &s,
        &r,
        bil::BIL_INVOICE_FINALIZED,
        &before,
        "a Finalized invoice",
    );
    for (gap, what) in [
        (0x61, "a gap of another namespace"),
        (0x62, "a gap of another tenant"),
        (0x63, "a gap outside the period"),
    ] {
        let r = run(
            &s,
            &on(
                IC,
                serde_json::json!({"kind": "accept_gap", "gap_ids": [bg_text(gap)]}),
                0x42,
            ),
        );
        refused_nothing_written(&s, &r, mgt::MGT_FIELD_INVALID, &before, what);
    }
    let mut eur = on(IC, charge.clone(), 0x43);
    let mut b: serde_json::Value = serde_json::from_slice(&eur.body).unwrap();
    b["currency"] = "EUR".into();
    eur.body = serde_json::to_vec(&b).unwrap();
    let r = run(&s, &eur);
    refused_nothing_written(
        &s,
        &r,
        bil::BIL_CURRENCY_MISMATCH,
        &before,
        "another currency",
    );
    // ALLOW: a charge and its reversal
    let r = run(&s, &on(IC, charge, 0x44));
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let reverse = serde_json::json!({"kind": "reversal", "reverses": AdjustmentId::from_bytes(aj(0x44)).unwrap().to_text()});
    let r = run(&s, &on(IC, reverse.clone(), 0x45));
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json(&r)["amount"], "-2.5", "the reversed amount, negated");
    let before = s.snapshot();
    let r = run(&s, &on(IC, reverse, 0x46));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a second reversal",
    );
    // a Discarded invoice
    let discard = DispatchRequest {
        body: b"{}".to_vec(),
        path_params: vec![PathParam {
            name: inv::PARAM_INVOICE_ID.to_owned(),
            value: ix_text(IC),
        }],
        if_match: Some(3),
        idempotency: Some(binding(0x47, 0x47)),
        ..base(
            inv::DISCARD_OPERATION,
            [0x7D, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            TA,
            NS,
        )
    };
    let d = run(&s, &discard);
    assert_eq!(d.status, 200, "{}", String::from_utf8_lossy(&d.body));
    let before = s.snapshot();
    let r = run(
        &s,
        &on(
            IC,
            serde_json::json!({"kind": "charge", "amount": "1"}),
            0x48,
        ),
    );
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a Discarded invoice",
    );
}

/// DENY (§3.17 precondition 7): adjustments enter the inputs digest, so an adjustment row the draft was not re-rated
/// with (stored behind the route's back) makes the finalize `BIL_INVOICE_STALE_INPUTS`, nothing written.
#[test]
fn s420p4b2_deny_an_adjustment_the_draft_was_not_rated_with_is_stale_inputs() {
    let s = setup();
    let doc = records::BillingDocument {
        doc_kind: records::DOC_KIND_ADJUSTMENT,
        tenant_id: TA.to_vec(),
        doc_id: aj(9).to_vec(),
        namespace_id: NS.to_vec(),
        invoice_id: IC.to_vec(),
        currency: "USD".into(),
        actor: SUPER.to_vec(),
        idempotency_key: idem_key_of(&[9; 8]),
        credit_note: None,
        payment: None,
        adjustment: Some(records::AdjustmentBody {
            kind: records::adjustment_kind::CHARGE,
            amount_minor: "250".into(),
            reason_code: records::reason_code::BILLING_ERROR,
            reason_text: String::new(),
            gap_ids: Vec::new(),
            estimate_basis: String::new(),
            reverses: Vec::new(),
            created_at_ms: NOW,
        }),
        reconciliation: None,
    };
    s.put(
        [
            header(TA, FAMILY_DOCUMENT),
            doc.key().unwrap().to_tuple().to_vec(),
        ]
        .concat(),
        records::encode_billing_document(&doc).unwrap(),
    );
    let before = s.snapshot();
    let mut f = finalize(IC, 1, 0x55);
    f.path_params[0].value = ix_text(IC);
    let r = run(&s, &f);
    refused_nothing_written(
        &s,
        &r,
        bil::BIL_INVOICE_STALE_INPUTS,
        &before,
        "an unrated adjustment",
    );
}

// ---- reconciliations -------------------------------------------------------------------------------------------------

/// One production-closed hour of NS3 at P0.
fn seed_production(s: &Stand, development: bool) {
    let mut st = status(NS3, P0);
    st.development_clock = development;
    s.put(
        key(AdminScope::Tenant(TA), FAMILY_STATUS, |b| {
            b.id(&NS3).unwrap().u64(u64::try_from(P0).unwrap());
        }),
        records::encode_interval_status(&st).unwrap(),
    );
}

/// The ledger's closing level `level` of `meter` in `bucket` (NS3), carried through P0.
fn put_carry(s: &Stand, bucket: u8, meter_id: &str, level: i64) {
    let k = key(AdminScope::Tenant(TA), FAMILY_CARRY, |b| {
        b.id(&NS3)
            .unwrap()
            .id_or_zero(Some(&[bucket; 16]))
            .unwrap()
            .id_or_zero(None)
            .unwrap()
            .u16(ordinal(meter_id));
    });
    s.put(
        k,
        records::encode_level_carry(&LevelCarry {
            level,
            principal_kind: PRINCIPAL_KIND_ANONYMOUS,
            through_interval_start_ms: u64::try_from(P0).unwrap(),
            namespace_id: NS3.to_vec(),
            corrections_seq: 0,
        })
        .unwrap(),
    );
}

fn levels(rows: &[(u8, i64, i64)]) -> Vec<BucketLevelsRow> {
    rows.iter()
        .map(|(b, l, st)| BucketLevelsRow {
            bucket_id: hex(&[*b; 16]),
            logical_retained: *l,
            staged: *st,
        })
        .collect()
}

fn rec_create(fp: u8, id: [u8; 16]) -> DispatchRequest {
    DispatchRequest {
        body: serde_json::to_vec(&serde_json::json!({
            "namespace_id": ns_text(NS3),
            "interval_start_ms": P0.to_string(),
            "interval_end_ms": (P0 + H).to_string(),
        }))
        .unwrap(),
        idempotency: Some(binding(fp, fp)),
        lent_ids: vec![LentIds {
            kind: u32::from(<ReconciliationKind as IdKind>::KIND_CODE),
            ids: vec![id.to_vec()],
        }],
        ..base(
            reconcile_route::RECONCILIATION_CREATE,
            [0x7C, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            TA,
            NS3,
        )
    }
}

fn uc(n: u8) -> [u8; 16] {
    [0x0C, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
}

fn accept_req(fp: u8, id: [u8; 16], if_match: u64) -> DispatchRequest {
    DispatchRequest {
        body: b"{}".to_vec(),
        path_params: vec![PathParam {
            name: reconcile_route::PARAM_RECONCILIATION_ID.to_owned(),
            value: ReconciliationId::from_bytes(id).unwrap().to_text(),
        }],
        if_match: Some(if_match),
        idempotency: Some(binding(fp, fp)),
        lent_ids: vec![LentIds {
            kind: u32::from(<UsageCorrectionKind as IdKind>::KIND_CODE),
            ids: (0..16).map(|i| uc(fp.wrapping_add(i)).to_vec()).collect(),
        }],
        ..base(
            reconcile_route::RECONCILIATION_ACCEPT,
            [0x7E, fp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            TA,
            NS3,
        )
    }
}

/// ALLOW (SEAM-25 §3.13, INV-BIL-12): with the ledger's closing levels (B1: 1000 retained, 50 staged) and storage's
/// mapped ADM levels (B1: 1100 and 50; B2: 0 and 7), the reconciliation proposes exactly δ = +100 for B1's
/// `storage.logical_retained` and +7 for B2's `storage.staged` at the range's last interval, writes no UsageCorrection,
/// and answers 200 at ETag 1. Its accept (If-Match 1) writes exactly those two rows (level only, no quantity, its
/// reconciliation named, under lent UsageCorrectionIds) and its marker in ONE commit, and the get then answers
/// `accepted` at ETag 2. DENY: a second accept under a fresh key is `ERR_FAILED_PREREQUISITE`, nothing written; the
/// same-key replay answers without a write. ALLOW: equal levels write the document with no proposal ("no
/// discrepancy").
#[test]
fn s420p4b2_allow_a_reconciliation_proposes_the_adm_delta_and_accept_writes_exactly_those_rows() {
    // (S4.20 P5a) the accept past its interim refusal (the test seam; the refusal itself: p5a's interim test)
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    seed_production(&s, false);
    put_carry(&s, 0xB1, "storage.logical_retained", 1000);
    put_carry(&s, 0xB1, "storage.staged", 50);
    *s.levels.lock().unwrap() = levels(&[(0xB1, 1100, 50), (0xB2, 0, 7)]);
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(c.etag_revision, Some(1));
    let v = json(&c);
    assert_eq!(v["discrepancy"], true);
    assert_eq!(v["accepted"], false);
    let props: Vec<(String, String, String)> = v["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["meter"].as_str().unwrap().to_owned(),
                p["delta"].as_str().unwrap().to_owned(),
                p["interval_start_ms"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        props,
        vec![
            (
                "storage.logical_retained".to_owned(),
                "100".to_owned(),
                P0.to_string()
            ),
            ("storage.staged".to_owned(), "7".to_owned(), P0.to_string()),
        ]
    );
    let w = s.writing_commits([0x7C, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(w.len(), 1);
    assert!(
        w[0].writes.iter().all(|x| x.family == FAMILY_DOCUMENT),
        "no correction yet"
    );
    // the accept
    let a = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(json(&a)["accepted"], true);
    let arid = [0x7E, 0x61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let w = s.writing_commits(arid);
    assert_eq!(w.len(), 1, "one commit");
    let rows: Vec<records::UsageCorrection> = w[0]
        .writes
        .iter()
        .filter(|x| x.family == FAMILY_CORRECTION)
        .map(|x| {
            let key = unhex(&x.key).unwrap();
            let (kh, _) = validate_key(&key).unwrap();
            let v = decode_value(&kh, &unhex(&x.value).unwrap(), &[]).unwrap();
            records::decode_usage_correction(&v.body).unwrap()
        })
        .collect();
    let got: Vec<CorrectionRow> = rows
        .iter()
        .map(|c| {
            (
                c.meter_ordinal,
                c.bucket_id.clone(),
                c.level_delta,
                c.quantity.clone(),
                c.source_cursor_kind,
                c.reconciliation_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                u32::from(ordinal("storage.logical_retained")),
                vec![0xB1; 16],
                100,
                "0".to_owned(),
                records::CORRECTION_SOURCE_RECONCILIATION,
                rn(1).to_vec()
            ),
            (
                u32::from(ordinal("storage.staged")),
                vec![0xB2; 16],
                7,
                "0".to_owned(),
                records::CORRECTION_SOURCE_RECONCILIATION,
                rn(1).to_vec()
            ),
        ]
    );
    assert!(
        rows.iter()
            .all(|c| c.interval_start_ms == u64::try_from(P0).unwrap())
    );
    // (S4.20 P5a, XO G1/G2) each correction's index row and the sequence's one move ride the same commit
    assert_eq!(
        w[0].writes.len(),
        6,
        "two corrections, their index rows, the sequence and the marker"
    );
    let get = DispatchRequest {
        path_params: vec![PathParam {
            name: reconcile_route::PARAM_RECONCILIATION_ID.to_owned(),
            value: ReconciliationId::from_bytes(rn(1)).unwrap().to_text(),
        }],
        ..base(reconcile_route::RECONCILIATION_GET, [0x7B; 16], TA, NS3)
    };
    let g = run(&s, &get);
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    assert_eq!(
        (g.etag_revision, json(&g)["accepted"].clone()),
        (Some(2), true.into())
    );
    // DENY: a second accept, a fresh key
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x70, rn(1), 2));
    refused_nothing_written(
        &s,
        &r,
        err::ERR_FAILED_PREREQUISITE,
        &before,
        "a second accept",
    );
    // the same-key replay writes nothing and answers accepted
    let r = run(&s, &accept_req(0x61, rn(1), 1));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(s.snapshot(), before);
    // ALLOW: no discrepancy. (S4.20 P5a, XO M2 of #4107) ADM unchanged: the ledger's level is now the carry plus the
    // accepted corrections (B1 1100 and 50, B2 0 and 7), so it matches; resetting ADM to the pre-correction levels, as
    // this tail did under P4b2, would rightly propose the reverse δ
    let r = run(&s, &rec_create(0x62, rn(2)));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = json(&r);
    assert_eq!(v["discrepancy"], false);
    assert!(v["proposals"].as_array().unwrap().is_empty());
}

/// DENY (the XO's ruling): an accept whose reconciliation holds 18 proposals (nine buckets, both meters) needs more
/// than the 16 corrections one accept may write: `ERR_LIMIT_EXCEEDED`, nothing written, no correction committed.
#[test]
fn s420p4b2_deny_an_accept_of_more_than_16_corrections_writes_nothing() {
    // (S4.20 P5a) past the interim refusal, so the 16-correction limit is what refuses
    let _accept = reconcile_route::test_seam::AcceptOn::new();
    let s = Stand::default();
    *s.read_time.lock().unwrap() = Some(rt(NOW));
    seed_production(&s, false);
    let rows: Vec<(u8, i64, i64)> = (0..9u8).map(|i| (0xC0 + i, 10, 20)).collect();
    *s.levels.lock().unwrap() = levels(&rows);
    let c = run(&s, &rec_create(0x60, rn(1)));
    assert_eq!(c.status, 200, "{}", String::from_utf8_lossy(&c.body));
    assert_eq!(json(&c)["proposals"].as_array().unwrap().len(), 18);
    let before = s.snapshot();
    let r = run(&s, &accept_req(0x61, rn(1), 1));
    refused_nothing_written(&s, &r, err::ERR_LIMIT_EXCEEDED, &before, "18 proposals");
    assert!(
        s.writing_commits([0x7E, 0x61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            .is_empty()
    );
}

/// DENY (INV-BIL-32): a reconciliation over a development-clock closure (not production-closed) or an open hour is
/// `BIL_INTERVAL_NOT_CLOSED`, nothing written and storage's levels never asked for.
#[test]
fn s420p4b2_deny_a_reconciliation_over_a_development_or_open_interval() {
    for development in [Some(true), None] {
        let s = Stand::default();
        *s.read_time.lock().unwrap() = Some(rt(NOW));
        if let Some(dev) = development {
            seed_production(&s, dev);
        }
        let before = s.snapshot();
        let r = run(&s, &rec_create(0x60, rn(1)));
        refused_nothing_written(
            &s,
            &r,
            bil::BIL_INTERVAL_NOT_CLOSED,
            &before,
            "not production-closed",
        );
        assert!(
            s.calls().iter().all(
                |c| c.operation != nv_stx_mgmt_api::provider_records::OPERATION_METERING_LEVELS
            )
        );
    }
}

/// (S4.20 P5a) The reconciliation's fold of accepted corrections (XO M2 of #4107).
mod p5a;
