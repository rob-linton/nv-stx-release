//! S4.20 P4b2 (SEAM-25 §3.13, §3.17, §3.18, §3.24; INV-BIL-08, INV-BIL-10, INV-BIL-12; #4091 M1, M2, L2), over the
//! same in-memory store with the real `ScopeGate`: storage ties an adjustment (BillingDocument `0x1E` doc_kind 1) to
//! its route and to a stored Draft re-rated in the same commit, a reconciliation (doc_kind 4) to its create route, and
//! an accept's UsageCorrection `0x1B` inserts to the stored proposals, one for one, with its marker; it requires a
//! finalization's input pages (M1), holds the per-invoice `0x1E` range and the `0x1D` keys-only reads (M2) and a
//! credit note's lines below the invoice's line count (L2); and it answers `records.metering_levels` inside the
//! reconciliation create only. Forged commits are refused and write nothing; each is paired with the allowed case.

use nv_stx_billing::records::{
    ADJUSTMENT_REVERSAL_MARKER_PREFIX, AdjustmentBody, BILLING_DOCUMENT_SCHEMA_ID, BillingDocument,
    CORRECTION_SOURCE_RECONCILIATION, CreditLineRecord, DOC_KIND_ADJUSTMENT,
    DOC_KIND_RECONCILIATION, Invoice, InvoiceInputPage, ProposedCorrection,
    RECONCILIATION_ACCEPT_MARKER_PREFIX, ReconciliationBody, USAGE_CORRECTION_SCHEMA_ID,
    UsageCorrection, adjustment_kind, encode_billing_document, encode_invoice_input_page,
    encode_usage_correction, invoice_state, reason_code,
};
use nv_stx_metadata::authority::UsageCounterShardKey;
use nv_stx_metadata::records::quota::{SCOPE_KIND_BUCKET, UsageCounterShard};
use nv_stx_mgmt_api::provider_records::{MeteringLevelsAnswer, OPERATION_METERING_LEVELS_ROUTE};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::BucketId;

use super::p3::{
    Binding, PRINCIPAL, committed, ctr_body, ctr_key, ctr_key_in, ctr_write, draft_of, enc,
    finalized_of, fresh, ix_key, ix_write, own, own_prefix, page0_write, prefix_of, seed_raw, val,
};
use super::p4a::{
    commit_in, credit_note, doc_key_of, doc_write, events, last_audit, refused_unwritten,
    seed_usd_invoice, snapshot,
};
use super::*;

const ADJ: &str = route_audit::ADJUSTMENT_OPERATION;
const REC: &str = route_audit::RECONCILIATION_CREATE_OPERATION;
const ACCEPT: &str = route_audit::RECONCILIATION_ACCEPT_OPERATION;
const CN: &str = route_audit::CREDIT_NOTE_OPERATION;
const FINALIZE: &str = route_audit::FINALIZE_OPERATION;
const FOREIGN: [u8; 16] = [0x99; 16];
/// The reconciled hour (1 October 2026 00:00 UTC) and its end.
const I0: u64 = 1_790_812_800_000;
const I1: u64 = I0 + 3_600_000;

fn ordinal(id: &str) -> u32 {
    u32::from(nv_stx_billing::meter::by_id(id).unwrap().ordinal.0)
}

// ---- fixtures -------------------------------------------------------------------------------------------------------

/// The own USD Draft `id` at `revision` (an adjustment's invoice).
fn usd_draft(id: u8, revision: u64) -> Invoice {
    Invoice {
        currency: "USD".into(),
        revision,
        ..draft_of(own(), id)
    }
}

fn seed_draft(d: &Deps, id: u8) {
    seed_raw(d, &ix_key(own(), id), enc(&usd_draft(id, 1)), 1);
}

/// The own adjustment `id` of `kind` against invoice `invoice` under `b` (an AcceptGap names one gap, a reversal
/// `reverses`).
fn adjustment(
    id: u8,
    invoice: u8,
    b: &Binding,
    kind: u32,
    reverses: Option<u8>,
) -> BillingDocument {
    let amount = match kind {
        adjustment_kind::CHARGE => "250",
        adjustment_kind::CREDIT => "-250",
        adjustment_kind::REVERSAL => "-250",
        _ => "0",
    };
    BillingDocument {
        doc_kind: DOC_KIND_ADJUSTMENT,
        adjustment: Some(AdjustmentBody {
            kind,
            amount_minor: amount.into(),
            reason_code: reason_code::BILLING_ERROR,
            reason_text: String::new(),
            gap_ids: if kind == adjustment_kind::ACCEPT_GAP {
                vec![vec![0x6A; 16]]
            } else {
                Vec::new()
            },
            estimate_basis: String::new(),
            reverses: reverses.map_or_else(Vec::new, |r| vec![r; 16]),
            created_at_ms: 1_801_440_000_500,
        }),
        credit_note: None,
        ..credit_note(id, invoice, b, 1)
    }
}

/// An adjustment's commit: its insert and its draft's compare-and-set (Draft at 1 to Draft at 2).
fn adjust_writes(doc: &BillingDocument, invoice: u8) -> Vec<serde_json::Value> {
    vec![
        doc_write(doc, "insert", None),
        ix_write(
            &ix_key(own(), invoice),
            &enc(&usd_draft(invoice, 2)),
            "replace",
            Some(1),
        ),
    ]
}

/// The adjustment reversal marker's insert of reversed adjustment `reversed`.
fn rj_marker(reversed: u8) -> serde_json::Value {
    let p = prefix_of(
        own(),
        &[
            ADJUSTMENT_REVERSAL_MARKER_PREFIX.as_bytes(),
            &[reversed; 16],
        ]
        .concat(),
    );
    ctr_write(
        &ctr_key_in(AdminScope::System, &p),
        &ctr_body(&p, 1),
        "insert",
        None,
    )
}

/// The reconciliation `rid`'s key: `4 ‖ namespace_id ‖ rid`.
fn rec_key(rid: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own()), 0x1E).unwrap();
    k.u8(4)
        .id(ns().namespace.as_bytes())
        .unwrap()
        .id(&[rid; 16])
        .unwrap();
    k.finish().unwrap()
}

/// `n` proposals over distinct (bucket, meter) pairs, each δ = 5 + i.
fn proposals(n: usize) -> Vec<ProposedCorrection> {
    (0..n)
        .map(|i| {
            let meter = if i % 2 == 0 {
                "storage.logical_retained"
            } else {
                "storage.staged"
            };
            let delta = 5 + i64::try_from(i).unwrap();
            ProposedCorrection {
                meter_ordinal: ordinal(meter),
                bucket_id: vec![0xB0 + u8::try_from(i / 2).unwrap(); 16],
                interval_start_ms: I0,
                delta,
                ledger_level: 100,
                adm_level: 100 + delta,
            }
        })
        .collect()
}

/// The reconciliation `rid` of the namespace holding `props`, by the route's principal under `b`.
fn reconciliation(rid: u8, b: &Binding, props: Vec<ProposedCorrection>) -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_RECONCILIATION,
        tenant_id: own().to_vec(),
        doc_id: vec![rid; 16],
        namespace_id: ns().namespace.as_bytes().to_vec(),
        invoice_id: Vec::new(),
        currency: String::new(),
        actor: PRINCIPAL.to_vec(),
        idempotency_key: b.key_hex(),
        credit_note: None,
        payment: None,
        adjustment: None,
        reconciliation: Some(ReconciliationBody {
            interval_start_ms: I0,
            interval_end_ms: I1,
            buckets_compared: 9,
            proposals: props,
            created_at_ms: 1_801_440_000_500,
            // (S4.20 P5a) CP-023's fold record; storage's accept rule does not read it
            corrections_folded: 0,
            corrections_digest: vec![0; 32],
        }),
    }
}

fn rec_write(doc: &BillingDocument) -> serde_json::Value {
    let key = rec_key(doc.doc_id[0]);
    let body = encode_billing_document(doc).unwrap();
    write(
        0x1E,
        &key,
        &val(&key, BILLING_DOCUMENT_SCHEMA_ID, &body),
        "insert",
        None,
    )
}

fn seed_reconciliation(d: &Deps, rid: u8, props: Vec<ProposedCorrection>) {
    let doc = reconciliation(rid, &fresh(), props);
    seed_raw(d, &rec_key(rid), encode_billing_document(&doc).unwrap(), 1);
}

/// The UsageCorrection insert of proposal `p` under correction ID `[cid; 16]` for reconciliation `rid`.
fn correction_write(p: &ProposedCorrection, cid: u8, rid: u8, seq: u64) -> serde_json::Value {
    correction_with(p, cid, rid, seq, "0")
}

/// [`correction_write`] carrying `quantity` (a reconciliation's correction carries none: "0").
fn correction_with(
    p: &ProposedCorrection,
    cid: u8,
    rid: u8,
    seq: u64,
    quantity: &str,
) -> serde_json::Value {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own()), 0x1B).unwrap();
    k.id(ns().namespace.as_bytes())
        .unwrap()
        .u64(p.interval_start_ms);
    k.id(&[cid; 16]).unwrap();
    let key = k.finish().unwrap();
    let body = encode_usage_correction(&UsageCorrection {
        namespace_id: ns().namespace.as_bytes().to_vec(),
        interval_start_ms: p.interval_start_ms,
        correction_id: vec![cid; 16],
        meter_ordinal: p.meter_ordinal,
        bucket_id: p.bucket_id.clone(),
        principal_kind: nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS,
        principal_id: Vec::new(),
        quantity: quantity.into(),
        level_delta: p.delta,
        source_cursor_kind: CORRECTION_SOURCE_RECONCILIATION,
        producer_id: Vec::new(),
        boot_epoch: 0,
        seq,
        partition: 0,
        development_interval: false,
        reconciliation_id: vec![rid; 16],
    })
    .unwrap();
    write(
        0x1B,
        &key,
        &value(&key, USAGE_CORRECTION_SCHEMA_ID, &body),
        "insert",
        None,
    )
}

/// The accept marker's insert of reconciliation `rid`: `tenant ‖ "INV-RA" ‖ rid` at 1.
fn ra_marker(rid: u8) -> serde_json::Value {
    let p = prefix_of(
        own(),
        &[RECONCILIATION_ACCEPT_MARKER_PREFIX.as_bytes(), &[rid; 16]].concat(),
    );
    ctr_write(
        &ctr_key_in(AdminScope::System, &p),
        &ctr_body(&p, 1),
        "insert",
        None,
    )
}

/// An accept's writes: one correction per proposal (IDs 0x40..), then the marker.
fn accept_writes(props: &[ProposedCorrection], rid: u8) -> Vec<serde_json::Value> {
    let mut w: Vec<serde_json::Value> = props
        .iter()
        .enumerate()
        .map(|(i, p)| {
            correction_write(
                p,
                0x40 + u8::try_from(i).unwrap(),
                rid,
                u64::try_from(i).unwrap() + 1,
            )
        })
        .collect();
    w.push(ra_marker(rid));
    w
}

// ---- M1: a finalization's input pages ------------------------------------------------------------------------------

/// DENY (#4091 M1): a forged finalize naming `input_pages = 0` and writing no page; one naming one page whose lines do
/// not cover the invoice's `line_count` (300 lines, so 44 past the inline 256, and a page of none). Each refused,
/// nothing written. ALLOW: the finalize with its one page.
#[test]
fn s420p4b2_deny_a_finalize_without_its_pages() {
    let d = Deps::new();
    seed_raw(&d, &ix_key(own(), 0x11), enc(&draft_of(own(), 0x11)), 1);
    let before = snapshot(&d);
    let b = fresh();
    let mut none = finalized_of(own(), 0x11, &b, 1);
    none.finalization.as_mut().unwrap().input_pages = 0;
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(&ix_key(own(), 0x11), &enc(&none), "replace", Some(1)),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
        ],
    );
    refused_unwritten(&d, &r, &before, "input_pages = 0");
    let b = fresh();
    let short = Invoice {
        line_count: 300,
        ..finalized_of(own(), 0x11, &b, 1)
    };
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(&ix_key(own(), 0x11), &enc(&short), "replace", Some(1)),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x11),
        ],
    );
    refused_unwritten(&d, &r, &before, "pages not covering line_count");
    let b = fresh();
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(
                &ix_key(own(), 0x11),
                &enc(&finalized_of(own(), 0x11, &b, 1)),
                "replace",
                Some(1),
            ),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x11),
        ],
    );
    assert_eq!(committed(&r).written, 3);
}

// ---- M2: the per-invoice 0x1E range and the 0x1D keys-only reads -----------------------------------------------------

fn header_len(family: u8) -> usize {
    KeyBuf::administrative(AdminScope::Tenant(own()), family)
        .unwrap()
        .as_bytes()
        .len()
}

fn suffix(family: u8, key: &[u8]) -> String {
    hex(&key[header_len(family)..])
}

fn route_read(d: &Deps, home: Option<[u8; 16]>, body: &serde_json::Value) -> DispatchResponse {
    let req = as_route(request(OP_RECORDS_READ, ns(), body), home);
    answer_records_read(d, &cp023(), &RID, &req, clock(T0, 0))
}

fn range_body(family: u8, prefix: &[u8], after: Option<String>) -> serde_json::Value {
    let mut b = serde_json::json!({"family": family, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(prefix), "limit": 256});
    if let Some(a) = after {
        b["after"] = serde_json::Value::String(a);
    }
    b
}

fn keys_body(family: u8, keys: &[String]) -> serde_json::Value {
    serde_json::json!({"family": family, "namespace_id": hex(ns().namespace.as_bytes()), "keys": keys, "limit": 256})
}

fn rows_of(r: &DispatchResponse) -> Vec<String> {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: nv_stx_mgmt_api::provider_records::RecordsReadAnswer =
        serde_json::from_slice(&r.body).unwrap();
    a.rows.into_iter().map(|r| r.key).collect()
}

/// ALLOW (#4091 M2): the route reads one invoice's documents of one kind as exactly `doc_kind ‖ invoice_id` (17 bytes;
/// kinds 1, 2 and 3), paged by a cursor inside that prefix, and an input page by key. DENY: a cursor leaving the
/// prefix (another invoice's document), a prefix of 16 or 18 bytes, of doc_kind 4 or 5, of the zero invoice, a caller
/// of another tenant (concealed), a `0x1D` range read (keys only) and a `0x1D` key read by a caller of another tenant.
/// Nothing of the other invoice or tenant is released.
#[test]
fn s420p4b2_m2_per_invoice_document_range_and_page_keys_only_reads() {
    let d = Deps::new();
    let mine = [doc_key_of(2, 0x11, 0x97), doc_key_of(2, 0x11, 0x98)];
    let other = doc_key_of(2, 0x12, 0x99);
    for (k, id, inv) in [
        (&mine[0], 0x97, 0x11),
        (&mine[1], 0x98, 0x11),
        (&other, 0x99, 0x12),
    ] {
        seed_raw(
            &d,
            k,
            encode_billing_document(&credit_note(id, inv, &fresh(), 1)).unwrap(),
            1,
        );
    }
    let adj = doc_key_of(1, 0x11, 0xA1);
    seed_raw(
        &d,
        &adj,
        encode_billing_document(&adjustment(
            0xA1,
            0x11,
            &fresh(),
            adjustment_kind::CHARGE,
            None,
        ))
        .unwrap(),
        1,
    );
    let mut page_key = KeyBuf::administrative(AdminScope::Tenant(own()), 0x1D).unwrap();
    page_key.id(&[0x11; 16]).unwrap().u32(0);
    let page_key = page_key.finish().unwrap();
    let page = encode_invoice_input_page(&InvoiceInputPage {
        tenant_id: own().to_vec(),
        invoice_id: vec![0x11; 16],
        page: 0,
        ..InvoiceInputPage::default()
    })
    .unwrap();
    seed_raw(&d, &page_key, page.clone(), 1);
    let p = |kind: u8, inv: u8| [vec![kind], vec![inv; 16]].concat();
    // ALLOW
    let home = Some(own());
    assert_eq!(
        rows_of(&route_read(&d, home, &range_body(0x1E, &p(2, 0x11), None))),
        vec![suffix(0x1E, &mine[0]), suffix(0x1E, &mine[1])]
    );
    assert_eq!(
        rows_of(&route_read(
            &d,
            home,
            &range_body(0x1E, &p(2, 0x11), Some(suffix(0x1E, &mine[0])))
        )),
        vec![suffix(0x1E, &mine[1])]
    );
    assert_eq!(
        rows_of(&route_read(&d, home, &range_body(0x1E, &p(1, 0x11), None))),
        vec![suffix(0x1E, &adj)],
        "an invoice's adjustments"
    );
    assert_eq!(
        rows_of(&route_read(
            &d,
            None,
            &keys_body(0x1D, &[suffix(0x1D, &page_key)])
        )),
        vec![suffix(0x1D, &page_key)]
    );
    // DENY
    let other_hex = hex(&encode_billing_document(&credit_note(0x99, 0x12, &fresh(), 1)).unwrap());
    for (body, what) in [
        (
            range_body(0x1E, &p(2, 0x11), Some(suffix(0x1E, &other))),
            "a cursor leaving the prefix",
        ),
        (
            range_body(0x1E, &p(2, 0x11)[..16], None),
            "a 16-byte prefix",
        ),
        (
            range_body(0x1E, &[p(2, 0x11), vec![0]].concat(), None),
            "an 18-byte prefix",
        ),
        (range_body(0x1E, &p(4, 0x11), None), "doc_kind 4 by range"),
        (range_body(0x1E, &p(5, 0x11), None), "doc_kind 5"),
        (range_body(0x1E, &p(2, 0x00), None), "the zero invoice"),
        (range_body(0x1D, &[0x11; 16], None), "a 0x1D range read"),
    ] {
        let r = route_read(&d, home, &body);
        assert_ne!(r.status, 200, "{what}");
        assert!(
            !String::from_utf8_lossy(&r.body).contains(&other_hex),
            "{what}"
        );
    }
    for body in [
        range_body(0x1E, &p(2, 0x11), None),
        keys_body(0x1D, &[suffix(0x1D, &page_key)]),
    ] {
        let r = route_read(&d, Some(FOREIGN), &body);
        assert_eq!(r, concealed(), "a caller of another tenant");
        assert!(!String::from_utf8_lossy(&r.body).contains(&hex(&page)));
    }
}

// ---- L2: a credit note's lines -------------------------------------------------------------------------------------

/// DENY (#4091 L2): a credit note citing line 1 of an invoice whose `line_count` is 1 is refused, nothing written.
/// ALLOW: line 0 (the fixture's one line) is admitted.
#[test]
fn s420p4b2_deny_a_credit_line_past_the_invoices_line_count() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let before = snapshot(&d);
    let b = fresh();
    let mut cn = credit_note(0x97, 0x11, &b, 1);
    cn.credit_note.as_mut().unwrap().lines = vec![CreditLineRecord {
        invoice_line: 1,
        amount_minor: "-10".into(),
    }];
    let cn_ctr = || {
        let p = prefix_of(own(), b"INV-CN");
        ctr_write(
            &ctr_key_in(AdminScope::System, &p),
            &ctr_body(&p, 1),
            "insert",
            None,
        )
    };
    let r = commit_in(
        &d,
        Some(CN),
        b,
        vec![doc_write(&cn, "insert", None), cn_ctr()],
    );
    refused_unwritten(&d, &r, &before, "line 1 of a 1-line invoice");
    let b = fresh();
    let r = commit_in(
        &d,
        Some(CN),
        b,
        vec![
            doc_write(&credit_note(0x97, 0x11, &b, 1), "insert", None),
            cn_ctr(),
        ],
    );
    committed(&r);
}

// ---- adjustments ---------------------------------------------------------------------------------------------------

/// ALLOW: an adjustment inserted with its draft's compare-and-set (Draft to Draft) inside the adjustment route commits
/// both and writes its `bil.adjustment.created` event (0x0007002B, ids and counts, no amount); its reversal with its
/// `INV-RJ` marker commits. DENY (forged, each refused with nothing written): the adjustment on a Finalized or a
/// Discarded invoice, without its draft's compare-and-set, with the compare-and-set of another invoice, inside the
/// credit-note route, an adjustment-kind document inside the reconciliation create; a reversal without its marker, a
/// second reversal of the same adjustment, and a reversal of a reversal.
#[test]
fn s420p4b2_adjustments_ride_their_route_and_a_stored_draft() {
    let d = Deps::new();
    seed_draft(&d, 0x31);
    seed_usd_invoice(&d, 0x32);
    let disc = Invoice {
        state: invoice_state::DISCARDED,
        ..usd_draft(0x33, 2)
    };
    seed_raw(&d, &ix_key(own(), 0x33), enc(&disc), 2);
    seed_draft(&d, 0x34);
    let before = snapshot(&d);
    let deny = |route: &str, f: &dyn Fn(&Binding) -> Vec<serde_json::Value>, what: &str| {
        let b = fresh();
        let r = commit_in(&d, Some(route), b, f(&b));
        refused_unwritten(&d, &r, &before, what);
    };
    let charge = |b: &Binding, inv: u8| adjustment(0xA1, inv, b, adjustment_kind::CHARGE, None);
    deny(
        ADJ,
        &|b| adjust_writes(&charge(b, 0x32), 0x32),
        "on a Finalized invoice",
    );
    deny(
        ADJ,
        &|b| {
            vec![
                doc_write(&charge(b, 0x33), "insert", None),
                ix_write(
                    &ix_key(own(), 0x33),
                    &enc(&usd_draft(0x33, 3)),
                    "replace",
                    Some(2),
                ),
            ]
        },
        "on a Discarded invoice",
    );
    deny(
        ADJ,
        &|b| vec![doc_write(&charge(b, 0x31), "insert", None)],
        "without its draft's compare-and-set",
    );
    deny(
        ADJ,
        &|b| {
            vec![
                doc_write(&charge(b, 0x31), "insert", None),
                ix_write(
                    &ix_key(own(), 0x34),
                    &enc(&usd_draft(0x34, 2)),
                    "replace",
                    Some(1),
                ),
            ]
        },
        "with another invoice's compare-and-set",
    );
    deny(
        CN,
        &|b| adjust_writes(&charge(b, 0x31), 0x31),
        "inside the credit-note route",
    );
    deny(
        REC,
        &|b| vec![doc_write(&charge(b, 0x31), "insert", None)],
        "inside the reconciliation create",
    );
    // ALLOW
    let b = fresh();
    let a = committed(&commit_in(
        &d,
        Some(ADJ),
        b,
        adjust_writes(&charge(&b, 0x31), 0x31),
    ));
    assert_eq!(a.written, 2);
    let ev = last_audit(&d);
    assert_eq!(ev.kind_code, 0x0007_002B, "bil.adjustment.created");
    match ev.details.and_then(|x| x.details) {
        Some(Details::BilAdjustmentCreated(x)) => {
            assert_eq!(x.adjustment_id, vec![0xA1; 16]);
            assert_eq!(x.invoice_id, vec![0x31; 16]);
            assert_eq!(
                (x.adjustment_kind, x.gap_count),
                (adjustment_kind::CHARGE, 0)
            );
        }
        other => panic!("{other:?}"),
    }
    // the reversal: the draft now at 2
    let rev_writes = |b: &Binding, id: u8, of: u8, from: u64| {
        vec![
            doc_write(
                &adjustment(id, 0x31, b, adjustment_kind::REVERSAL, Some(of)),
                "insert",
                None,
            ),
            ix_write(
                &ix_key(own(), 0x31),
                &enc(&usd_draft(0x31, from + 1)),
                "replace",
                Some(from),
            ),
            rj_marker(of),
        ]
    };
    let before = snapshot(&d);
    let b = fresh();
    let mut no_marker = rev_writes(&b, 0xA2, 0xA1, 2);
    no_marker.pop();
    let r = commit_in(&d, Some(ADJ), b, no_marker);
    refused_unwritten(&d, &r, &before, "a reversal without its marker");
    let b = fresh();
    committed(&commit_in(&d, Some(ADJ), b, rev_writes(&b, 0xA2, 0xA1, 2)));
    let before = snapshot(&d);
    let b = fresh();
    let r = commit_in(&d, Some(ADJ), b, rev_writes(&b, 0xA3, 0xA1, 3));
    refused_unwritten(&d, &r, &before, "a second reversal");
    let b = fresh();
    let r = commit_in(&d, Some(ADJ), b, rev_writes(&b, 0xA4, 0xA2, 3));
    refused_unwritten(&d, &r, &before, "a reversal of a reversal");
}

// ---- reconciliations and the accept ----------------------------------------------------------------------------------

/// ALLOW: a reconciliation (doc_kind 4) inserted alone inside its create route, with its `bil.reconciliation.created`
/// event (0x0007002C: the range, the counts). DENY (forged, nothing written): the same document inside the adjustment
/// or credit-note route, and beside a `0x1B` correction inside its create.
#[test]
fn s420p4b2_a_reconciliation_rides_its_create_route_only() {
    let d = Deps::new();
    let before = snapshot(&d);
    let props = proposals(2);
    for (route, extra, what) in [
        (ADJ, false, "inside the adjustment route"),
        (CN, false, "inside the credit-note route"),
        (REC, true, "beside a correction"),
    ] {
        let b = fresh();
        let mut w = vec![rec_write(&reconciliation(0x51, &b, props.clone()))];
        if extra {
            w.push(correction_write(&props[0], 0x40, 0x51, 1));
        }
        let r = commit_in(&d, Some(route), b, w);
        refused_unwritten(&d, &r, &before, what);
    }
    let b = fresh();
    let a = committed(&commit_in(
        &d,
        Some(REC),
        b,
        vec![rec_write(&reconciliation(0x51, &b, props))],
    ));
    assert_eq!(a.written, 1);
    let ev = last_audit(&d);
    assert_eq!(ev.kind_code, 0x0007_002C, "bil.reconciliation.created");
    match ev.details.and_then(|x| x.details) {
        Some(Details::BilReconciliationCreated(x)) => {
            assert_eq!(x.reconciliation_id, vec![0x51; 16]);
            assert_eq!(
                (
                    x.interval_start_ms,
                    x.interval_end_ms,
                    x.buckets_compared,
                    x.proposals
                ),
                (I0, I1, 9, 2)
            );
        }
        other => panic!("{other:?}"),
    }
}

/// ALLOW: an accept writing exactly the stored proposals' corrections (one for one: meter, bucket, interval, δ, no
/// quantity) with its marker commits them all and writes `bil.reconciliation.accepted` (0x0007002D) naming the
/// correction IDs. DENY (forged, nothing written): a correction whose δ differs, a missing correction, an extra
/// correction (17 of 16), a correction with a quantity, the corrections without the marker, a marker of another
/// reconciliation, corrections inside the credit-note or create route, and a second accept (its marker stored).
#[test]
fn s420p4b2_an_accept_writes_exactly_the_proposals_once() {
    let d = Deps::new();
    let props = proposals(16);
    seed_reconciliation(&d, 0x51, props.clone());
    let before = snapshot(&d);
    let deny = |route: &str, w: Vec<serde_json::Value>, what: &str| {
        let r = commit_in(&d, Some(route), fresh(), w);
        refused_unwritten(&d, &r, &before, what);
    };
    let mut off = props.clone();
    off[3].delta += 1;
    deny(
        ACCEPT,
        accept_writes(&off, 0x51),
        "a correction whose delta differs",
    );
    let mut missing = accept_writes(&props, 0x51);
    missing.remove(0);
    deny(ACCEPT, missing, "a missing correction");
    let mut extra = accept_writes(&props, 0x51);
    extra.insert(0, correction_write(&props[0], 0x7F, 0x51, 17));
    deny(ACCEPT, extra, "a seventeenth correction");
    let mut no_marker = accept_writes(&props, 0x51);
    no_marker.pop();
    deny(ACCEPT, no_marker, "without the marker");
    let mut other_marker = accept_writes(&props, 0x51);
    other_marker.pop();
    other_marker.push(ra_marker(0x52));
    deny(ACCEPT, other_marker, "a marker of another reconciliation");
    deny(
        CN,
        accept_writes(&props, 0x51),
        "inside the credit-note route",
    );
    deny(
        REC,
        accept_writes(&props, 0x51),
        "inside the reconciliation create",
    );
    // a correction carrying a quantity: the stored proposal names a level only
    let mut quantity = accept_writes(&props, 0x51);
    quantity[0] = correction_with(&props[0], 0x40, 0x51, 1, "3");
    deny(ACCEPT, quantity, "a correction with a quantity");
    // ALLOW
    let a = committed(&commit_in(
        &d,
        Some(ACCEPT),
        fresh(),
        accept_writes(&props, 0x51),
    ));
    assert_eq!(a.written, 17);
    let ev = last_audit(&d);
    assert_eq!(ev.kind_code, 0x0007_002D, "bil.reconciliation.accepted");
    match ev.details.and_then(|x| x.details) {
        Some(Details::BilReconciliationAccepted(x)) => {
            assert_eq!(x.reconciliation_id, vec![0x51; 16]);
            let want: Vec<u8> = (0..16u8).flat_map(|i| [0x40 + i; 16]).collect();
            assert_eq!(x.correction_ids, want, "the IDs, concatenated");
        }
        other => panic!("{other:?}"),
    }
    let n = events(&d).len();
    // a second accept: its marker is stored
    let before = snapshot(&d);
    let mut again = accept_writes(&props, 0x51);
    for (i, w) in again.iter_mut().enumerate().take(16) {
        *w = correction_write(
            &props[i],
            0x60 + u8::try_from(i).unwrap(),
            0x51,
            u64::try_from(i).unwrap() + 1,
        );
    }
    let r = commit_in(&d, Some(ACCEPT), fresh(), again);
    refused_unwritten(&d, &r, &before, "a second accept");
    assert_eq!(events(&d).len(), n);
}

// ---- records.metering_levels ----------------------------------------------------------------------------------------

fn levels_req(home: Option<[u8; 16]>) -> DispatchRequest {
    as_route(
        request(OP_METERING_LEVELS, ns(), &serde_json::json!({})),
        home,
    )
}

fn shard(
    bucket: u8,
    dimension: u16,
    shard_no: u16,
    committed: i64,
) -> (UsageCounterShardKey, UsageCounterShard) {
    let b = BucketId::from_bytes([bucket; 16]).unwrap();
    (
        UsageCounterShardKey::bucket(b, dimension, shard_no),
        UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: vec![bucket; 16],
            dimension: u32::from(dimension),
            shard: u32::from(shard_no),
            committed,
            ..UsageCounterShard::default()
        },
    )
}

/// ALLOW (SEAM-25 §3.13): inside the reconciliation create, CP-023's route reads its namespace's mapped ADM levels:
/// per bucket, `logical_retained` = Σ committed of dimensions 0x0001 and 0x0002 over its shards, `staged` = Σ of 0x0003;
/// other dimensions are not summed. DENY (concealed, nothing read): the tick, another provider, CP-023 inside any other
/// route or none, a caller of another tenant, and a body that is not `{}`.
#[test]
fn s420p4b2_metering_levels_inside_the_reconciliation_create_only() {
    let d = Deps::new();
    for (bucket, dim, s, c) in [
        (0xB1, 1, 0, 100),
        (0xB1, 1, 1, 20),
        (0xB1, 2, 0, 7),
        (0xB1, 3, 0, 9),
        (0xB1, 4, 0, 1_000),
        (0xB2, 3, 2, 5),
    ] {
        let (k, v) = shard(bucket, dim, s, c);
        d.put_row(&k, &v, 1);
    }
    let r = answer_metering_levels(
        &d,
        &cp023(),
        Some(OPERATION_METERING_LEVELS_ROUTE),
        &RID,
        &levels_req(Some(own())),
        clock(T0, 0),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: MeteringLevelsAnswer = serde_json::from_slice(&r.body).unwrap();
    let got: Vec<(String, i64, i64)> = a
        .buckets
        .iter()
        .map(|b| (b.bucket_id.clone(), b.logical_retained, b.staged))
        .collect();
    assert_eq!(
        got,
        vec![(hex(&[0xB1; 16]), 127, 9), (hex(&[0xB2; 16]), 0, 5)]
    );
    let tick = request(OP_METERING_LEVELS, ns(), &serde_json::json!({}));
    let mut bad_body = levels_req(Some(own()));
    bad_body.body = br#"{"bucket":"x"}"#.to_vec();
    for (origin, route, req, what) in [
        (
            cp023(),
            Some(OPERATION_METERING_LEVELS_ROUTE),
            tick,
            "the tick",
        ),
        (
            provider(HOST_METHOD_METADATA_DISPATCH, "cp-005"),
            Some(OPERATION_METERING_LEVELS_ROUTE),
            levels_req(Some(own())),
            "another provider",
        ),
        (cp023(), Some(ADJ), levels_req(Some(own())), "another route"),
        (cp023(), None, levels_req(Some(own())), "no route"),
        (
            cp023(),
            Some(OPERATION_METERING_LEVELS_ROUTE),
            levels_req(Some(FOREIGN)),
            "a caller of another tenant",
        ),
        (
            cp023(),
            Some(OPERATION_METERING_LEVELS_ROUTE),
            bad_body,
            "a body that is not {}",
        ),
    ] {
        let r = answer_metering_levels(&d, &origin, route, &RID, &req, clock(T0, 0));
        assert_ne!(r.status, 200, "{what}");
        assert!(!String::from_utf8_lossy(&r.body).contains("127"), "{what}");
    }
}
