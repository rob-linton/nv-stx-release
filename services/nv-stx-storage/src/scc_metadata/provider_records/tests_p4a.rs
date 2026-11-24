//! S4.20 P4a (SEAM-25 §3.18, §3.19, INV-BIL-08, INV-BIL-10, INV-BIL-35; P3's storage MED), over the same in-memory store
//! with the real `ScopeGate` and the kernel's real mints: storage ties a ROUTE `records.commit`'s transition to the
//! OUTER route operation the agent's relay named, and judges it from the stored rows read in its own transaction.
//! Forged commits sent straight to storage (what a compromised provider could send) are refused and write nothing;
//! each is paired with the allowed case.
//!
//! - ALLOW: a credit note (BillingDocument `0x1E` doc_kind 2) against a Finalized invoice with its `INV-CN` counter's
//!   first number, then the next one by compare-and-set; a payment record (doc_kind 3) and its reversal; each writes
//!   its T1 `bil.credit_note.issued` / `bil.payment.recorded` event (actions 166 / 167, ids and numbers only) and the
//!   actor's `0x0B` record.
//! - DENY (the brief's forged commits): a compare-and-set away from a Finalized invoice; a counter skip from 3 to 5;
//!   a finalization inside a create dispatch; a `0x1E` Replace. Also: a commit naming no route operation; a document
//!   on an invoice route and an invoice write on a document route; a credit note under the payment route; a credit
//!   note without its counter move or with the invoice counter; a payment moving a counter; a document against a Draft
//!   invoice, another currency, another namespace or another actor; a reversal of a missing record or of a refund;
//!   the tick writing a document.

use nv_stx_billing::records::{
    BILLING_DOCUMENT_SCHEMA_ID, BillingDocument, CREDIT_NOTE_PREFIX, CreditLineRecord,
    CreditNoteBody, DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD, Invoice, PaymentRecordBody,
    REVERSAL_MARKER_PREFIX, encode_billing_document, payment_kind, reason_code,
};
use nv_stx_metadata::authority::FAMILY_OUTBOX_EVENT;
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_telemetry::audit::proto::audit_details::Details;

use super::p3::{
    Binding, PRINCIPAL, committed, ctr_body, ctr_key, ctr_key_in, ctr_write, enc, finalized_of,
    fresh, ix_body, ix_key, ix_write, own, own_prefix, page0_write, prefix_of, route_request,
    seed_raw, send_as, val,
};
use super::*;

const CN: &str = route_audit::CREDIT_NOTE_OPERATION;
const PAY: &str = route_audit::PAYMENT_OPERATION;
const CREATE: &str = route_audit::CREATE_OPERATION;
const FINALIZE: &str = route_audit::FINALIZE_OPERATION;

/// A route commit of `writes` under `b`, relayed inside `route`.
pub(super) fn commit_in(
    d: &Deps,
    route: Option<&str>,
    b: Binding,
    writes: Vec<serde_json::Value>,
) -> DispatchResponse {
    send_as(
        d,
        &cp023(),
        route,
        &route_request(ns(), Some(own()), &commit_body(writes, None), Some(b)),
    )
}

fn cn_ctr_key() -> Vec<u8> {
    ctr_key_in(
        AdminScope::System,
        &prefix_of(own(), CREDIT_NOTE_PREFIX.as_bytes()),
    )
}

/// The reversal marker's counter prefix of reversed record `reversed`: `tenant ‖ "INV-RV" ‖ id`.
pub(super) fn rv_prefix(reversed: u8) -> Vec<u8> {
    prefix_of(
        own(),
        &[REVERSAL_MARKER_PREFIX.as_bytes(), &[reversed; 16]].concat(),
    )
}

/// The reversal marker's insert of reversed record `reversed` (`last_number` `n`, 1 when well formed).
pub(super) fn rv_marker(reversed: u8, n: u64, kind: &str, rev: Option<u64>) -> serde_json::Value {
    let p = rv_prefix(reversed);
    ctr_write(
        &ctr_key_in(AdminScope::System, &p),
        &ctr_body(&p, n),
        kind,
        rev,
    )
}

/// (S4.20 P4b1) A document's key, per invoice: `doc_kind ‖ invoice_id ‖ doc_id` (the P4a fixtures' invoice 0x11 unless
/// [`doc_key_of`] names another).
pub(super) fn doc_key(kind: u8, id: u8) -> Vec<u8> {
    doc_key_of(kind, 0x11, id)
}

pub(super) fn doc_key_of(kind: u8, invoice: u8, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own()), 0x1E).unwrap();
    k.u8(kind)
        .id(&[invoice; 16])
        .unwrap()
        .id(&[id; 16])
        .unwrap();
    k.finish().unwrap()
}

pub(super) fn doc_write(d: &BillingDocument, kind: &str, rev: Option<u64>) -> serde_json::Value {
    let key = doc_key_of(
        u8::try_from(d.doc_kind).unwrap(),
        d.invoice_id[0],
        d.doc_id[0],
    );
    let body = encode_billing_document(d).unwrap();
    write(
        0x1E,
        &key,
        &val(&key, BILLING_DOCUMENT_SCHEMA_ID, &body),
        kind,
        rev,
    )
}

/// The own credit note `id` against invoice `invoice`, by the route's principal under `b`, at sequence `seq`.
pub(super) fn credit_note(id: u8, invoice: u8, b: &Binding, seq: u64) -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_CREDIT_NOTE,
        tenant_id: own().to_vec(),
        doc_id: vec![id; 16],
        namespace_id: ns().namespace.as_bytes().to_vec(),
        invoice_id: vec![invoice; 16],
        currency: "USD".into(),
        actor: PRINCIPAL.to_vec(),
        idempotency_key: b.key_hex(),
        credit_note: Some(CreditNoteBody {
            prefix: CREDIT_NOTE_PREFIX.into(),
            seq,
            number: format!("INV-CN-2026-{seq:06}"),
            lines: vec![CreditLineRecord {
                invoice_line: 0,
                amount_minor: "-10".into(),
            }],
            total_minor: "-10".into(),
            reason_code: reason_code::BILLING_ERROR,
            issued_at_ms: 1_801_440_000_500,
        }),
        payment: None,
        adjustment: None,
        reconciliation: None,
    }
}

/// The own payment record `id` of `kind` against invoice `invoice` under `b`.
pub(super) fn payment(
    id: u8,
    invoice: u8,
    b: &Binding,
    kind: u32,
    reverses: Option<u8>,
) -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_PAYMENT_RECORD,
        doc_id: vec![id; 16],
        credit_note: None,
        payment: Some(PaymentRecordBody {
            kind,
            amount_minor: "10".into(),
            external_reference: String::new(),
            received_at_ms: 1_801_440_000_000,
            recorded_at_ms: 1_801_440_000_500,
            reverses: reverses.map_or_else(Vec::new, |r| vec![r; 16]),
        }),
        ..credit_note(id, invoice, b, 1)
    }
}

/// Seeds the own Finalized invoice `id` in USD (the documents' currency).
pub(super) fn seed_usd_invoice(d: &Deps, id: u8) {
    let inv = Invoice {
        currency: "USD".into(),
        ..finalized_of(own(), id, &fresh(), 1)
    };
    seed_raw(d, &ix_key(own(), id), enc(&inv), 2);
}

pub(super) fn events(d: &Deps) -> Vec<OutboxEvent> {
    d.store
        .rows
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| {
            nv_stx_metadata::families::validate_key(k).is_ok_and(|(h, _)| {
                h.family == FAMILY_OUTBOX_EVENT && h.namespace == Some(*ns().namespace.as_bytes())
            })
        })
        .map(|(_, (b, _))| OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap())
        .collect()
}

pub(super) fn last_audit(d: &Deps) -> nv_stx_telemetry::audit::proto::AuditEvent {
    let evs = events(d);
    nv_stx_telemetry::audit::decode(&evs.last().unwrap().data)
        .unwrap()
        .event()
        .clone()
}

/// The store's rows: equal before and after a refused call.
pub(super) fn snapshot(d: &Deps) -> std::collections::BTreeMap<Vec<u8>, Row> {
    d.store.rows.lock().unwrap().clone()
}

/// One forged commit's writes, built under its dispatch's binding.
type Forge<'a> = Box<dyn Fn(&Binding) -> Vec<serde_json::Value> + 'a>;

/// A refused forged commit: concealed, and nothing of the store changed.
pub(super) fn refused_unwritten(
    d: &Deps,
    r: &DispatchResponse,
    before: &std::collections::BTreeMap<Vec<u8>, Row>,
    what: &str,
) {
    assert_eq!(
        r,
        &concealed(),
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(&snapshot(d), before, "{what}: nothing written");
}

// ---- ALLOW ----------------------------------------------------------------------------------------------------------

/// ALLOW: two credit notes against a Finalized invoice, the `INV-CN` counter's first number by insert and its second
/// by compare-and-set, each with its `bil.credit_note.issued` event (action 166) naming ids and the number only.
#[test]
fn s420p4a_allow_credit_notes_with_their_gap_free_counter_and_audit() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let c = cn_ctr_key();
    let cn_ctr = |n: u64| ctr_body(&prefix_of(own(), CREDIT_NOTE_PREFIX.as_bytes()), n);
    let b = fresh();
    let a = committed(&commit_in(
        &d,
        Some(CN),
        b,
        vec![
            doc_write(&credit_note(0x97, 0x11, &b, 1), "insert", None),
            ctr_write(&c, &cn_ctr(1), "insert", None),
        ],
    ));
    assert_eq!(a.written, 2);
    assert_eq!(d.raw(&c), Some((cn_ctr(1), 1)));
    let ae = last_audit(&d);
    assert_eq!(ae.kind_code, 0x0007_0028);
    assert_eq!(
        ae.kind_code,
        nv_stx_telemetry::audit::kinds::BIL_CREDIT_NOTE_ISSUED
    );
    assert_eq!(ae.action, 166);
    let t = ae.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.clone()),
        ("credit_note", vec![0x97; 16])
    );
    match ae.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::BilCreditNoteIssued(m)) => {
            assert_eq!(m.credit_note_id, vec![0x97; 16]);
            assert_eq!(m.invoice_id, vec![0x11; 16]);
            assert_eq!((m.number.as_str(), m.seq), ("INV-CN-2026-000001", 1));
            assert_eq!(m.key_fingerprint, b.fp.to_vec());
        }
        other => panic!("not BilCreditNoteIssued: {other:?}"),
    }
    let b2 = fresh();
    committed(&commit_in(
        &d,
        Some(CN),
        b2,
        vec![
            doc_write(&credit_note(0x98, 0x11, &b2, 2), "insert", None),
            ctr_write(&c, &cn_ctr(2), "replace", Some(1)),
        ],
    ));
    assert_eq!(d.raw(&c), Some((cn_ctr(2), 2)));
    // the invoice counter never moved
    assert_eq!(d.raw(&ctr_key()), None);
}

/// ALLOW: a payment record and its reversal, each with its `bil.payment.recorded` event (action 167), no counter.
#[test]
fn s420p4a_allow_a_payment_and_its_reversal() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![doc_write(
            &payment(0x21, 0x11, &b, payment_kind::EXTERNAL_REFERENCE, None),
            "insert",
            None,
        )],
    ));
    let ae = last_audit(&d);
    assert_eq!(
        (ae.kind_code, ae.action),
        (nv_stx_telemetry::audit::kinds::BIL_PAYMENT_RECORDED, 167)
    );
    assert_eq!(ae.kind_code, 0x0007_0029);
    let b2 = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b2,
        vec![
            doc_write(
                &payment(0x22, 0x11, &b2, payment_kind::REVERSAL, Some(0x21)),
                "insert",
                None,
            ),
            rv_marker(0x21, 1, "insert", None),
        ],
    ));
    let p = rv_prefix(0x21);
    assert_eq!(
        d.raw(&ctr_key_in(AdminScope::System, &p)),
        Some((ctr_body(&p, 1), 1))
    );
    match last_audit(&d)
        .details
        .as_ref()
        .and_then(|x| x.details.as_ref())
    {
        Some(Details::BilPaymentRecorded(m)) => {
            assert_eq!(m.payment_record_id, vec![0x22; 16]);
            assert_eq!(m.payment_kind, payment_kind::REVERSAL);
            assert_eq!(m.reverses, vec![0x21; 16]);
        }
        other => panic!("not BilPaymentRecorded: {other:?}"),
    }
    assert!(d.raw(&doc_key(3, 0x22)).is_some());
}

// ---- DENY: the brief's forged commits -------------------------------------------------------------------------------

/// DENY: a compare-and-set away from a Finalized invoice (to another Finalized body, at its stored revision, inside a
/// finalize dispatch), refused from the stored row; ALLOW: the same finalize of a Draft.
#[test]
fn s420p4a_deny_a_cas_away_from_finalized() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let before = snapshot(&d);
    let b = fresh();
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(
                &ix_key(own(), 0x11),
                &enc(&Invoice {
                    revision: 3,
                    ..finalized_of(own(), 0x11, &b, 1)
                }),
                "replace",
                Some(2),
            ),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
            // (S4.20 P4b2, #4091 M1) each finalization here carries its one input page
            page0_write(0x11),
        ],
    );
    refused_unwritten(&d, &r, &before, "a CAS away from Finalized");
    // a Draft at revision 1 finalizes
    seed_raw(&d, &ix_key(own(), 0x12), ix_body(own(), 0x12), 1);
    let b = fresh();
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(
                &ix_key(own(), 0x12),
                &enc(&finalized_of(own(), 0x12, &b, 1)),
                "replace",
                Some(1),
            ),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x12),
        ],
    );
    committed(&r);
}

/// DENY: a counter skip from 3 to 5 (the stored counter at 3, a finalization at sequence 5 compare-and-setting it at
/// its stored revision), and a first number other than 1; ALLOW: 3 to 4.
#[test]
fn s420p4a_deny_a_counter_skip_from_3_to_5() {
    let d = Deps::new();
    seed_raw(&d, &ctr_key(), ctr_body(&own_prefix(), 3), 3);
    seed_raw(&d, &ix_key(own(), 0x11), ix_body(own(), 0x11), 1);
    let before = snapshot(&d);
    let b = fresh();
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(
                &ix_key(own(), 0x11),
                &enc(&finalized_of(own(), 0x11, &b, 5)),
                "replace",
                Some(1),
            ),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 5), "replace", Some(3)),
            page0_write(0x11),
        ],
    );
    refused_unwritten(&d, &r, &before, "a counter skip from 3 to 5");
    // a credit note's first number at 2 (no stored counter)
    seed_usd_invoice(&d, 0x12);
    let before = snapshot(&d);
    let b = fresh();
    let r = commit_in(
        &d,
        Some(CN),
        b,
        vec![
            doc_write(&credit_note(0x97, 0x12, &b, 2), "insert", None),
            ctr_write(
                &cn_ctr_key(),
                &ctr_body(&prefix_of(own(), CREDIT_NOTE_PREFIX.as_bytes()), 2),
                "insert",
                None,
            ),
        ],
    );
    refused_unwritten(&d, &r, &before, "a first number of 2");
    let b = fresh();
    let r = commit_in(
        &d,
        Some(FINALIZE),
        b,
        vec![
            ix_write(
                &ix_key(own(), 0x11),
                &enc(&finalized_of(own(), 0x11, &b, 4)),
                "replace",
                Some(1),
            ),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 4), "replace", Some(3)),
            page0_write(0x11),
        ],
    );
    committed(&r);
    assert_eq!(d.raw(&ctr_key()), Some((ctr_body(&own_prefix(), 4), 4)));
}

/// DENY: a finalization inside a create dispatch, a draft inside a finalize dispatch, and either with no route named;
/// ALLOW: the draft inside its create.
#[test]
fn s420p4a_deny_a_finalization_inside_a_create_dispatch() {
    let d = Deps::new();
    seed_raw(&d, &ix_key(own(), 0x11), ix_body(own(), 0x11), 1);
    let before = snapshot(&d);
    let b = fresh();
    let fin = vec![
        ix_write(
            &ix_key(own(), 0x11),
            &enc(&finalized_of(own(), 0x11, &b, 1)),
            "replace",
            Some(1),
        ),
        ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
        page0_write(0x11),
    ];
    for route in [
        Some(CREATE),
        Some(CN),
        Some(PAY),
        None,
        Some("tenants.billing.invoices.discard"),
    ] {
        let r = commit_in(&d, route, b, fin.clone());
        refused_unwritten(&d, &r, &before, &format!("a finalization inside {route:?}"));
    }
    let draft = vec![ix_write(
        &ix_key(own(), 0x22),
        &ix_body(own(), 0x22),
        "insert",
        None,
    )];
    let r = commit_in(&d, Some(FINALIZE), fresh(), draft.clone());
    refused_unwritten(&d, &r, &before, "a draft inside a finalize dispatch");
    committed(&commit_in(&d, Some(CREATE), fresh(), draft));
}

/// DENY: a `0x1E` Replace (at the stored revision) and an insert over a stored document; ALLOW: the insert.
#[test]
fn s420p4a_deny_a_billing_document_replace() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let b = fresh();
    let p = payment(0x21, 0x11, &b, payment_kind::MANUAL_ENTRY, None);
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![doc_write(&p, "insert", None)],
    ));
    let before = snapshot(&d);
    let b2 = fresh();
    let again = payment(0x21, 0x11, &b2, payment_kind::MANUAL_ENTRY, None);
    let r = commit_in(
        &d,
        Some(PAY),
        b2,
        vec![doc_write(&again, "replace", Some(1))],
    );
    refused_unwritten(&d, &r, &before, "a 0x1E Replace");
    let r = commit_in(&d, Some(PAY), b2, vec![doc_write(&again, "insert", None)]);
    assert_eq!(
        detail_code(&r),
        "MD_CONFLICT",
        "an insert over a stored document"
    );
    assert_eq!(snapshot(&d), before);
}

// ---- DENY: documents ------------------------------------------------------------------------------------------------

/// DENY: each document commit the route, the stored invoice or the rules do not admit, concealed with nothing written.
#[test]
fn s420p4a_deny_documents_outside_their_rules() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    seed_raw(&d, &ix_key(own(), 0x12), ix_body(own(), 0x12), 1); // a Draft
    let eur = Invoice {
        currency: "EUR".into(),
        ..finalized_of(own(), 0x13, &fresh(), 1)
    };
    seed_raw(&d, &ix_key(own(), 0x13), enc(&eur), 2);
    // a refund to reverse
    let b0 = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b0,
        vec![doc_write(
            &payment(0x31, 0x11, &b0, payment_kind::REFUND, None),
            "insert",
            None,
        )],
    ));
    let before = snapshot(&d);
    let cn_ctr = |n: u64| {
        ctr_write(
            &cn_ctr_key(),
            &ctr_body(&prefix_of(own(), CREDIT_NOTE_PREFIX.as_bytes()), n),
            "insert",
            None,
        )
    };
    let cases: Vec<(&str, Option<&str>, Forge<'_>)> = vec![
        (
            "a credit note on a Draft invoice",
            Some(CN),
            Box::new(|b| {
                vec![
                    doc_write(&credit_note(0x97, 0x12, b, 1), "insert", None),
                    cn_ctr(1),
                ]
            }),
        ),
        (
            "a credit note in another currency",
            Some(CN),
            Box::new(|b| {
                vec![
                    doc_write(&credit_note(0x97, 0x13, b, 1), "insert", None),
                    cn_ctr(1),
                ]
            }),
        ),
        (
            "a credit note on a missing invoice",
            Some(CN),
            Box::new(|b| {
                vec![
                    doc_write(&credit_note(0x97, 0x44, b, 1), "insert", None),
                    cn_ctr(1),
                ]
            }),
        ),
        (
            "a credit note under the payment route",
            Some(PAY),
            Box::new(|b| {
                vec![
                    doc_write(&credit_note(0x97, 0x11, b, 1), "insert", None),
                    cn_ctr(1),
                ]
            }),
        ),
        (
            "a credit note without its counter",
            Some(CN),
            Box::new(|b| vec![doc_write(&credit_note(0x97, 0x11, b, 1), "insert", None)]),
        ),
        (
            "a credit note moving the invoice counter",
            Some(CN),
            Box::new(|b| {
                vec![
                    doc_write(&credit_note(0x97, 0x11, b, 1), "insert", None),
                    ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
                ]
            }),
        ),
        (
            "a credit note inside an invoice route",
            Some(CREATE),
            Box::new(|b| {
                vec![
                    doc_write(&credit_note(0x97, 0x11, b, 1), "insert", None),
                    cn_ctr(1),
                ]
            }),
        ),
        (
            "an invoice draft inside a credit-note route",
            Some(CN),
            Box::new(|_| {
                vec![ix_write(
                    &ix_key(own(), 0x55),
                    &ix_body(own(), 0x55),
                    "insert",
                    None,
                )]
            }),
        ),
        (
            "a payment moving a counter",
            Some(PAY),
            Box::new(|b| {
                vec![
                    doc_write(
                        &payment(0x21, 0x11, b, payment_kind::MANUAL_ENTRY, None),
                        "insert",
                        None,
                    ),
                    cn_ctr(1),
                ]
            }),
        ),
        (
            "a payment under the credit-note route",
            Some(CN),
            Box::new(|b| {
                vec![doc_write(
                    &payment(0x21, 0x11, b, payment_kind::MANUAL_ENTRY, None),
                    "insert",
                    None,
                )]
            }),
        ),
        (
            "a payment on a Draft invoice",
            Some(PAY),
            Box::new(|b| {
                vec![doc_write(
                    &payment(0x21, 0x12, b, payment_kind::MANUAL_ENTRY, None),
                    "insert",
                    None,
                )]
            }),
        ),
        (
            "a reversal of a missing record",
            Some(PAY),
            Box::new(|b| {
                vec![
                    doc_write(
                        &payment(0x21, 0x11, b, payment_kind::REVERSAL, Some(0x77)),
                        "insert",
                        None,
                    ),
                    rv_marker(0x77, 1, "insert", None),
                ]
            }),
        ),
        (
            "a reversal of a refund",
            Some(PAY),
            Box::new(|b| {
                vec![
                    doc_write(
                        &payment(0x21, 0x11, b, payment_kind::REVERSAL, Some(0x31)),
                        "insert",
                        None,
                    ),
                    rv_marker(0x31, 1, "insert", None),
                ]
            }),
        ),
        (
            "a document of another actor",
            Some(PAY),
            Box::new(|b| {
                let mut p = payment(0x21, 0x11, b, payment_kind::MANUAL_ENTRY, None);
                p.actor = vec![0x74; 16];
                vec![doc_write(&p, "insert", None)]
            }),
        ),
        (
            "a document under another key fingerprint",
            Some(PAY),
            Box::new(|_| {
                vec![doc_write(
                    &payment(0x21, 0x11, &fresh(), payment_kind::MANUAL_ENTRY, None),
                    "insert",
                    None,
                )]
            }),
        ),
        (
            "a document of another namespace",
            Some(PAY),
            Box::new(|b| {
                let mut p = payment(0x21, 0x11, b, payment_kind::MANUAL_ENTRY, None);
                p.namespace_id = other_ns().namespace.as_bytes().to_vec();
                vec![doc_write(&p, "insert", None)]
            }),
        ),
    ];
    for (what, route, writes) in &cases {
        let b = fresh();
        let r = commit_in(&d, *route, b, writes(&b));
        refused_unwritten(&d, &r, &before, what);
    }
    // the tick never writes a document
    let b = fresh();
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(
            vec![doc_write(
                &payment(0x21, 0x11, &b, payment_kind::MANUAL_ENTRY, None),
                "insert",
                None,
            )],
            None,
        ),
    );
    assert_ne!(r.status, 200, "a tick document write");
    assert_eq!(snapshot(&d), before);
    // the allowed payment still commits
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![doc_write(
            &payment(0x21, 0x11, &b, payment_kind::MANUAL_ENTRY, None),
            "insert",
            None,
        )],
    ));
}

// ---- concurrency: the INV-CN counter serializes the issues ---------------------------------------------------------

/// SEAM-25 INV-BIL-10 / OD-BIL-10 (the brief's concurrency design): two credit notes prepared concurrently, each having
/// read the `INV-CN` counter at revision 1 (last number 1) before its credited-sum scan, both claim number 2 by a
/// compare-and-set at revision 1. Exactly one lands; the other is `MD_CONFLICT` and writes nothing (no document, no
/// number, no event, no `0x0B` record), so the provider re-reads the counter and the credited sum. Its retry at
/// revision 2 takes number 3: the numbers stay gap-free (1, 2, 3) and each issue wrote exactly one event.
#[test]
fn s420p4a_two_concurrent_credit_notes_exactly_one_lands_and_numbers_stay_gap_free() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let c = cn_ctr_key();
    let cn_ctr = |n: u64| ctr_body(&prefix_of(own(), CREDIT_NOTE_PREFIX.as_bytes()), n);
    let b0 = fresh();
    committed(&commit_in(
        &d,
        Some(CN),
        b0,
        vec![
            doc_write(&credit_note(0x90, 0x11, &b0, 1), "insert", None),
            ctr_write(&c, &cn_ctr(1), "insert", None),
        ],
    ));
    let events_before = events(&d).len();
    // both prepared against revision 1
    let (ba, bb) = (fresh(), fresh());
    let issue = |id: u8, b: Binding, seq: u64, at: u64| {
        commit_in(
            &d,
            Some(CN),
            b,
            vec![
                doc_write(&credit_note(id, 0x11, &b, seq), "insert", None),
                ctr_write(&c, &cn_ctr(seq), "replace", Some(at)),
            ],
        )
    };
    let first = issue(0xA1, ba, 2, 1);
    committed(&first);
    let before = snapshot(&d);
    let second = issue(0xB1, bb, 2, 1);
    assert_eq!(detail_code(&second), "MD_CONFLICT", "the loser of the race");
    assert_eq!(snapshot(&d), before, "the loser wrote nothing");
    assert_eq!(d.raw(&doc_key(2, 0xB1)), None);
    assert_eq!(events(&d).len(), events_before + 1);
    // the loser's retry, re-read: revision 2, number 3
    committed(&issue(0xB1, bb, 3, 2));
    assert_eq!(d.raw(&c), Some((cn_ctr(3), 3)));
    assert_eq!(events(&d).len(), events_before + 2);
    let numbers: Vec<String> = [0x90, 0xA1, 0xB1]
        .iter()
        .map(|id| {
            let (v, _) = d.raw(&doc_key(2, *id)).unwrap();
            let doc = nv_stx_billing::records::decode_billing_document(&v).unwrap();
            doc.credit_note.unwrap().number
        })
        .collect();
    assert_eq!(
        numbers,
        vec![
            "INV-CN-2026-000001",
            "INV-CN-2026-000002",
            "INV-CN-2026-000003"
        ]
    );
}

/// SEAM-25 INV-BIL-10 DENY (the first-number race): two first credit notes of a tenant, each having read NO counter,
/// both insert the counter at 1. Exactly one lands; the other's insert over the stored counter is `MD_CONFLICT` and
/// writes nothing.
#[test]
fn s420p4a_two_concurrent_first_credit_notes_exactly_one_lands() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let c = cn_ctr_key();
    let cn_ctr = |n: u64| ctr_body(&prefix_of(own(), CREDIT_NOTE_PREFIX.as_bytes()), n);
    let (ba, bb) = (fresh(), fresh());
    committed(&commit_in(
        &d,
        Some(CN),
        ba,
        vec![
            doc_write(&credit_note(0xA1, 0x11, &ba, 1), "insert", None),
            ctr_write(&c, &cn_ctr(1), "insert", None),
        ],
    ));
    let before = snapshot(&d);
    let r = commit_in(
        &d,
        Some(CN),
        bb,
        vec![
            doc_write(&credit_note(0xB1, 0x11, &bb, 1), "insert", None),
            ctr_write(&c, &cn_ctr(1), "insert", None),
        ],
    );
    assert_eq!(detail_code(&r), "MD_CONFLICT");
    assert_eq!(snapshot(&d), before);
}

// ---- a payment is reversed at most once: the INV-RV marker ----------------------------------------------------------

/// Seeds invoice 0x11 and its ExternalReference payment 0x21 (committed through the route).
fn with_a_payment() -> Deps {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![doc_write(
            &payment(0x21, 0x11, &b, payment_kind::EXTERNAL_REFERENCE, None),
            "insert",
            None,
        )],
    ));
    d
}

/// The reversal `id` of payment 0x21 under `b`, with its marker.
fn reversal(id: u8, b: &Binding) -> Vec<serde_json::Value> {
    vec![
        doc_write(
            &payment(id, 0x11, b, payment_kind::REVERSAL, Some(0x21)),
            "insert",
            None,
        ),
        rv_marker(0x21, 1, "insert", None),
    ]
}

/// SEAM-25 INV-BIL-10 (the coordinator's double-reversal race): two reversals of payment 0x21 run concurrently: B
/// commits between A's reads (A saw no reversal and no marker) and A's commit. Exactly one lands: A's commit is
/// `MD_CONFLICT` (its marker insert-if-absent collides with B's) and writes nothing; one reversal and one marker of
/// 0x21 are stored, B's.
#[test]
fn s420p4a_two_concurrent_reversals_of_one_payment_exactly_one_lands() {
    let d = with_a_payment();
    let start = snapshot(&d);
    // B's committed rows, recorded by running it first, then the store put back to before it
    let bb = fresh();
    committed(&commit_in(&d, Some(PAY), bb, reversal(0xB2, &bb)));
    let after_b = snapshot(&d);
    *d.store.rows.lock().unwrap() = start;
    let concurrent = after_b.clone();
    *d.store.before_commit.lock().unwrap() = Some(Box::new(move |rows| *rows = concurrent));
    let ba = fresh();
    let a = commit_in(&d, Some(PAY), ba, reversal(0xA2, &ba));
    assert_eq!(detail_code(&a), "MD_CONFLICT", "the loser of the race");
    assert_eq!(snapshot(&d), after_b, "only B's rows are stored");
    assert!(d.raw(&doc_key(3, 0xB2)).is_some());
    assert!(d.raw(&doc_key(3, 0xA2)).is_none());
    let p = rv_prefix(0x21);
    assert_eq!(
        d.raw(&ctr_key_in(AdminScope::System, &p)),
        Some((ctr_body(&p, 1), 1))
    );
}

/// SEAM-25 INV-BIL-10 DENY (forged commits sent straight to storage, what a compromised provider could send), each
/// refused and writing nothing: a second reversal of an already reversed payment (its marker is stored); a reversal
/// without its marker; a reversal whose marker names another record, is a compare-and-set, or is not at 1; a marker
/// on a payment that is no reversal. ALLOW (the twin, before the forgeries): the first reversal with its marker.
#[test]
fn s420p4a_deny_a_second_reversal_and_reversals_without_their_marker() {
    let d = with_a_payment();
    // a second payment, never reversed, to forge against
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![doc_write(
            &payment(0x24, 0x11, &b, payment_kind::MANUAL_ENTRY, None),
            "insert",
            None,
        )],
    ));
    let b = fresh();
    committed(&commit_in(&d, Some(PAY), b, reversal(0x22, &b)));
    let before = snapshot(&d);
    let rev_of_24 = |id: u8, b: &Binding| {
        doc_write(
            &payment(id, 0x11, b, payment_kind::REVERSAL, Some(0x24)),
            "insert",
            None,
        )
    };
    let cases: Vec<(&str, Forge<'_>)> = vec![
        (
            "a second reversal of a reversed payment",
            Box::new(|b| reversal(0x23, b)),
        ),
        (
            "a reversal without its marker",
            Box::new(move |b| vec![rev_of_24(0x25, b)]),
        ),
        (
            "a marker naming another record",
            Box::new(move |b| vec![rev_of_24(0x25, b), rv_marker(0x26, 1, "insert", None)]),
        ),
        (
            "a marker at 2",
            Box::new(move |b| vec![rev_of_24(0x25, b), rv_marker(0x24, 2, "insert", None)]),
        ),
        (
            "the reversed payment's marker moved by compare-and-set",
            Box::new(|b| {
                vec![
                    doc_write(
                        &payment(0x23, 0x11, b, payment_kind::REVERSAL, Some(0x21)),
                        "insert",
                        None,
                    ),
                    rv_marker(0x21, 2, "replace", Some(1)),
                ]
            }),
        ),
        (
            "two markers",
            Box::new(move |b| {
                vec![
                    rev_of_24(0x25, b),
                    rv_marker(0x24, 1, "insert", None),
                    rv_marker(0x21, 1, "insert", None),
                ]
            }),
        ),
        (
            "a marker on a manual entry",
            Box::new(|b| {
                vec![
                    doc_write(
                        &payment(0x25, 0x11, b, payment_kind::MANUAL_ENTRY, None),
                        "insert",
                        None,
                    ),
                    rv_marker(0x24, 1, "insert", None),
                ]
            }),
        ),
    ];
    for (what, writes) in &cases {
        let b = fresh();
        let r = commit_in(&d, Some(PAY), b, writes(&b));
        refused_unwritten(&d, &r, &before, what);
    }
    // the allowed reversal of the other payment still lands
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![rev_of_24(0x25, &b), rv_marker(0x24, 1, "insert", None)],
    ));
}
