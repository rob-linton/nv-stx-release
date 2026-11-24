//! S4.20 P4b1 (SEAM-25 §3.17 `LinesRef` and discard, §3.24; INV-BIL-08, INV-BIL-10, INV-BIL-17), over the same
//! in-memory store with the real `ScopeGate`: storage admits an InvoiceInputPage `0x1D` only as an insert inside a
//! finalization's own commit, its pages contiguous from 0, as many as the FinalizationRecord names, each of the
//! finalized invoice, of this tenant and at most 60 KiB; a discard only as a Draft's compare-and-set to Discarded inside
//! the discard route; and (LOW-2 of P4a's review) never a document whose body names another tenant under this tenant's
//! key, nor a reversal marker under another tenant's prefix. Forged commits are refused and write nothing; each is
//! paired with the allowed case.

use nv_stx_billing::records::{
    BillingDocument, INVOICE_INPUT_PAGE_SCHEMA_ID, Invoice, InvoiceInputPage, InvoiceIntervalRef,
    InvoiceRollup, encode_invoice_input_page, invoice_state, payment_kind,
};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use prost::Message;

use super::p3::{
    Binding, committed, ctr_body, ctr_key, ctr_key_in, ctr_write, draft_of, enc, finalized_of,
    fresh, ix_body, ix_key, ix_write, own, own_prefix, prefix_of, seed_raw, val,
};
use super::p4a::{
    commit_in, credit_note, doc_key_of, doc_write, last_audit, payment, seed_usd_invoice, snapshot,
};
use super::*;

const FINALIZE: &str = route_audit::FINALIZE_OPERATION;
const CREATE: &str = route_audit::CREATE_OPERATION;
const DISCARD: &str = route_audit::DISCARD_OPERATION;
const PAY: &str = route_audit::PAYMENT_OPERATION;
const CN: &str = route_audit::CREDIT_NOTE_OPERATION;
const FOREIGN: [u8; 16] = [0x99; 16];

fn page_key_in(tenant: [u8; 16], invoice: u8, page: u32) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), 0x1D).unwrap();
    k.id(&[invoice; 16]).unwrap().u32(page);
    k.finish().unwrap()
}

/// Page `page` of `invoice` in `tenant`'s body: one roll-up and one interval digest.
fn page_of(tenant: [u8; 16], invoice: u8, page: u32) -> InvoiceInputPage {
    InvoiceInputPage {
        tenant_id: tenant.to_vec(),
        invoice_id: vec![invoice; 16],
        page,
        first_line: 256,
        lines: Vec::new(),
        rollups: vec![InvoiceRollup {
            meter_ordinal: 0x10,
            interval_start_ms: 1_798_761_600_000,
            quantity: "1000".into(),
            state: 3,
        }],
        intervals: vec![InvoiceIntervalRef {
            namespace_id: ns().namespace.as_bytes().to_vec(),
            start_ms: 1_798_761_600_000,
            end_ms: 1_798_765_200_000,
            state: 3,
            time_quality: 1,
            development_clock: false,
            development_interval: false,
            status_digest: vec![0x5D; 32],
        }],
    }
}

/// The insert of `body` (already encoded) under `key`.
fn page_write_raw(key: &[u8], body: &[u8], kind: &str, rev: Option<u64>) -> serde_json::Value {
    write(
        0x1D,
        key,
        &val(key, INVOICE_INPUT_PAGE_SCHEMA_ID, body),
        kind,
        rev,
    )
}

fn page_write(p: &InvoiceInputPage) -> serde_json::Value {
    let key = page_key_in(own(), p.invoice_id[0], p.page);
    page_write_raw(&key, &encode_invoice_input_page(p).unwrap(), "insert", None)
}

/// The own draft `id`'s finalization under `b` naming `pages` input pages: its compare-and-set and the counter's
/// first number.
fn finalize_writes(id: u8, b: &Binding, pages: u32) -> Vec<serde_json::Value> {
    let mut inv = finalized_of(own(), id, b, 1);
    inv.finalization.as_mut().unwrap().input_pages = pages;
    vec![
        ix_write(&ix_key(own(), id), &enc(&inv), "replace", Some(1)),
        ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
    ]
}

/// A refused commit (any refusal code: concealed, a malformed value, a scope violation) that wrote nothing.
fn refused_any(
    d: &Deps,
    r: &DispatchResponse,
    before: &std::collections::BTreeMap<Vec<u8>, Row>,
    what: &str,
) {
    assert_ne!(
        r.status,
        200,
        "{what}: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(&snapshot(d), before, "{what}: nothing written");
}

/// ALLOW: a finalization naming 2 input pages commits with its pages 0 and 1 (insert-only) in the same transaction.
/// DENY (each against a fresh draft, nothing written): a page inside a create dispatch, a page alone inside a finalize,
/// a page inside a credit-note route, a page Replace, a page gap (0 and 2 of 2), fewer pages than named, more pages than
/// named, page 0 twice, an oversize page (over 60 KiB), a page of another invoice of this tenant, a page whose body names
/// another tenant under this tenant's key, and a page under another tenant's prefix.
#[test]
fn s420p4b1_input_pages_only_inside_a_finalize_contiguous_and_of_its_invoice() {
    let d = Deps::new();
    seed_raw(&d, &ix_key(own(), 0x51), ix_body(own(), 0x51), 1);
    let before = snapshot(&d);
    let big = {
        let mut p = page_of(own(), 0x51, 0);
        // just past 60 KiB, still inside a 64 KiB value
        while p.encoded_len() <= nv_stx_billing::records::MAX_INPUT_PAGE_BYTES {
            p.intervals.push(p.intervals[0].clone());
        }
        assert!(p.encoded_len() < nv_stx_billing::records::MAX_VALUE_BYTES - 256);
        p.encode_to_vec()
    };
    type Case<'a> = (
        &'a str,
        &'a str,
        Box<dyn Fn(&Binding) -> Vec<serde_json::Value> + 'a>,
    );
    let with = |pages: u32, extra: Vec<serde_json::Value>| {
        move |b: &Binding| {
            let mut w = finalize_writes(0x51, b, pages);
            w.extend(extra.clone());
            w
        }
    };
    let cases: Vec<Case<'_>> = vec![
        (
            "a page inside a create dispatch",
            CREATE,
            Box::new(|_| {
                vec![
                    ix_write(&ix_key(own(), 0x52), &ix_body(own(), 0x52), "insert", None),
                    page_write(&page_of(own(), 0x52, 0)),
                ]
            }),
        ),
        (
            "a page alone inside a finalize",
            FINALIZE,
            Box::new(|_| vec![page_write(&page_of(own(), 0x51, 0))]),
        ),
        (
            "a page inside a credit-note route",
            CN,
            Box::new(|_| vec![page_write(&page_of(own(), 0x51, 0))]),
        ),
        (
            "a page Replace",
            FINALIZE,
            Box::new(with(
                1,
                vec![page_write_raw(
                    &page_key_in(own(), 0x51, 0),
                    &encode_invoice_input_page(&page_of(own(), 0x51, 0)).unwrap(),
                    "replace",
                    Some(1),
                )],
            )),
        ),
        (
            "a page gap (0 and 2 of 2)",
            FINALIZE,
            Box::new(with(
                2,
                vec![
                    page_write(&page_of(own(), 0x51, 0)),
                    page_write(&page_of(own(), 0x51, 2)),
                ],
            )),
        ),
        (
            "fewer pages than the record names",
            FINALIZE,
            Box::new(with(2, vec![page_write(&page_of(own(), 0x51, 0))])),
        ),
        (
            "more pages than the record names",
            FINALIZE,
            Box::new(with(
                1,
                vec![
                    page_write(&page_of(own(), 0x51, 0)),
                    page_write(&page_of(own(), 0x51, 1)),
                ],
            )),
        ),
        (
            "page 0 twice",
            FINALIZE,
            Box::new(with(
                2,
                vec![
                    page_write(&page_of(own(), 0x51, 0)),
                    page_write(&page_of(own(), 0x51, 0)),
                ],
            )),
        ),
        (
            "an oversize page",
            FINALIZE,
            Box::new(with(
                1,
                vec![page_write_raw(
                    &page_key_in(own(), 0x51, 0),
                    &big,
                    "insert",
                    None,
                )],
            )),
        ),
        (
            "a page of another invoice of this tenant",
            FINALIZE,
            Box::new(with(1, vec![page_write(&page_of(own(), 0x53, 0))])),
        ),
        (
            "a page whose body names another tenant under this tenant's key",
            FINALIZE,
            Box::new(with(
                1,
                vec![page_write_raw(
                    &page_key_in(own(), 0x51, 0),
                    &encode_invoice_input_page(&page_of(FOREIGN, 0x51, 0)).unwrap(),
                    "insert",
                    None,
                )],
            )),
        ),
        (
            "a page under another tenant's prefix",
            FINALIZE,
            Box::new(with(
                1,
                vec![page_write_raw(
                    &page_key_in(FOREIGN, 0x51, 0),
                    &encode_invoice_input_page(&page_of(FOREIGN, 0x51, 0)).unwrap(),
                    "insert",
                    None,
                )],
            )),
        ),
    ];
    for (what, route, writes) in &cases {
        let b = fresh();
        let r = commit_in(&d, Some(route), b, writes(&b));
        refused_any(&d, &r, &before, what);
    }
    // ALLOW: the finalization and its two pages, one transaction
    let b = fresh();
    let a = committed(&commit_in(
        &d,
        Some(FINALIZE),
        b,
        with(
            2,
            vec![
                page_write(&page_of(own(), 0x51, 1)),
                page_write(&page_of(own(), 0x51, 0)),
            ],
        )(&b),
    ));
    assert_eq!(a.written, 4);
    for p in 0..2 {
        assert_eq!(
            d.raw(&page_key_in(own(), 0x51, p)),
            Some((
                encode_invoice_input_page(&page_of(own(), 0x51, p)).unwrap(),
                1
            )),
            "page {p} inserted"
        );
    }
}

/// The own draft `id` discarded: revision 2, state Discarded, no FinalizationRecord.
fn discarded_of(id: u8) -> Invoice {
    Invoice {
        state: invoice_state::DISCARDED,
        revision: 2,
        ..draft_of(own(), id)
    }
}

/// ALLOW: a discard of a stored Draft inside `invoices.discard`: one compare-and-set to Discarded, its T1
/// `bil.invoice.discarded` event (kind 0x0007002A, action 172, ids and the revision only). DENY (nothing written): the
/// same write inside the finalize or create route; a discard of a stored Finalized or Discarded invoice; a discard
/// carrying a counter or a page; a discard at revision 1 (no move); and a finalization inside the discard route.
#[test]
fn s420p4b1_discard_only_a_draft_and_only_inside_its_route() {
    let d = Deps::new();
    seed_raw(&d, &ix_key(own(), 0x61), ix_body(own(), 0x61), 1);
    seed_raw(
        &d,
        &ix_key(own(), 0x62),
        enc(&finalized_of(own(), 0x62, &fresh(), 1)),
        2,
    );
    seed_raw(&d, &ix_key(own(), 0x63), enc(&discarded_of(0x63)), 2);
    let before = snapshot(&d);
    let disc = |id: u8, rev: u64| {
        ix_write(
            &ix_key(own(), id),
            &enc(&discarded_of(id)),
            "replace",
            Some(rev),
        )
    };
    let cases: Vec<(&str, &str, Vec<serde_json::Value>)> = vec![
        (
            "a discard inside the finalize route",
            FINALIZE,
            vec![disc(0x61, 1)],
        ),
        (
            "a discard inside the create route",
            CREATE,
            vec![disc(0x61, 1)],
        ),
        (
            "a discard of a stored Finalized invoice",
            DISCARD,
            vec![disc(0x62, 2)],
        ),
        (
            "a discard of a stored Discarded invoice",
            DISCARD,
            vec![disc(0x63, 2)],
        ),
        (
            "a discard carrying a counter",
            DISCARD,
            vec![
                disc(0x61, 1),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
            ],
        ),
        (
            "a discard carrying a page",
            DISCARD,
            vec![disc(0x61, 1), page_write(&page_of(own(), 0x61, 0))],
        ),
        (
            "a discard at revision 1",
            DISCARD,
            vec![ix_write(
                &ix_key(own(), 0x61),
                &enc(&Invoice {
                    revision: 1,
                    ..discarded_of(0x61)
                }),
                "replace",
                Some(1),
            )],
        ),
    ];
    for (what, route, writes) in cases {
        let r = commit_in(&d, Some(route), fresh(), writes);
        refused_any(&d, &r, &before, what);
    }
    let b = fresh();
    let r = commit_in(&d, Some(DISCARD), b, finalize_writes(0x61, &b, 0));
    refused_any(&d, &r, &before, "a finalization inside the discard route");

    // ALLOW
    let b = fresh();
    let a = committed(&commit_in(&d, Some(DISCARD), b, vec![disc(0x61, 1)]));
    assert_eq!(a.written, 1);
    assert_eq!(
        d.raw(&ix_key(own(), 0x61)),
        Some((enc(&discarded_of(0x61)), 2))
    );
    let ae = last_audit(&d);
    assert_eq!(ae.kind_code, 0x0007_002A);
    assert_eq!(
        ae.kind_code,
        nv_stx_telemetry::audit::kinds::BIL_INVOICE_DISCARDED
    );
    assert_eq!(ae.action, 172);
    let t = ae.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.clone()),
        ("invoice", vec![0x61; 16])
    );
    match ae.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::BilInvoiceDiscarded(m)) => {
            assert_eq!(m.invoice_id, vec![0x61; 16]);
            assert_eq!(m.revision, 2);
            assert_eq!(m.key_fingerprint, b.fp.to_vec());
        }
        other => panic!("not BilInvoiceDiscarded: {other:?}"),
    }
    // the discarded invoice is never written again, even by its own route
    let before = snapshot(&d);
    let r = commit_in(&d, Some(DISCARD), fresh(), vec![disc(0x61, 2)]);
    refused_any(&d, &r, &before, "a second discard");
}

/// DENY (S4.20 P4b1, the per-invoice key; P4a review LOW-2): a document whose key names one invoice and whose body
/// another; a document body naming another tenant under this tenant's key; a reversal whose marker is under another
/// tenant's prefix; a reversal of a record keyed under another invoice. ALLOW twins: the document and the reversal of
/// the own tenant's own invoice.
#[test]
fn s420p4b1_deny_cross_invoice_and_cross_tenant_documents_and_markers() {
    let d = Deps::new();
    seed_usd_invoice(&d, 0x11);
    seed_usd_invoice(&d, 0x12);
    // a payment of invoice 0x12 to name from 0x11
    let b0 = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b0,
        vec![doc_write(
            &payment(0x31, 0x12, &b0, payment_kind::MANUAL_ENTRY, None),
            "insert",
            None,
        )],
    ));
    let before = snapshot(&d);
    let raw_doc = |key: Vec<u8>, doc: &BillingDocument| {
        write(
            0x1E,
            &key,
            &val(
                &key,
                nv_stx_billing::records::BILLING_DOCUMENT_SCHEMA_ID,
                &nv_stx_billing::records::encode_billing_document(doc).unwrap(),
            ),
            "insert",
            None,
        )
    };
    // a key naming invoice 0x12, a body naming 0x11
    let b = fresh();
    let r = commit_in(
        &d,
        Some(PAY),
        b,
        vec![raw_doc(
            doc_key_of(3, 0x12, 0x21),
            &payment(0x21, 0x11, &b, payment_kind::MANUAL_ENTRY, None),
        )],
    );
    refused_any(&d, &r, &before, "a key's invoice the body does not name");
    // a body naming another tenant under this tenant's key
    let b = fresh();
    let mut foreign = payment(0x21, 0x11, &b, payment_kind::MANUAL_ENTRY, None);
    foreign.tenant_id = FOREIGN.to_vec();
    let r = commit_in(
        &d,
        Some(PAY),
        b,
        vec![raw_doc(doc_key_of(3, 0x11, 0x21), &foreign)],
    );
    refused_any(
        &d,
        &r,
        &before,
        "a body naming another tenant under this tenant's key",
    );
    // a reversal of 0x12's record from invoice 0x11 (the target is keyed under 0x12)
    let b = fresh();
    let marker = |tenant: [u8; 16], reversed: u8| {
        let p = prefix_of(
            tenant,
            &[
                nv_stx_billing::records::REVERSAL_MARKER_PREFIX.as_bytes(),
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
    };
    let r = commit_in(
        &d,
        Some(PAY),
        b,
        vec![
            doc_write(
                &payment(0x22, 0x11, &b, payment_kind::REVERSAL, Some(0x31)),
                "insert",
                None,
            ),
            marker(own(), 0x31),
        ],
    );
    refused_any(&d, &r, &before, "a reversal of another invoice's record");
    // ALLOW: an own payment on 0x11, then its reversal with the own marker
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![doc_write(
            &payment(0x23, 0x11, &b, payment_kind::EXTERNAL_REFERENCE, None),
            "insert",
            None,
        )],
    ));
    let before = snapshot(&d);
    // a reversal whose marker is under another tenant's prefix
    let b = fresh();
    let r = commit_in(
        &d,
        Some(PAY),
        b,
        vec![
            doc_write(
                &payment(0x24, 0x11, &b, payment_kind::REVERSAL, Some(0x23)),
                "insert",
                None,
            ),
            marker(FOREIGN, 0x23),
        ],
    );
    refused_any(
        &d,
        &r,
        &before,
        "a reversal marker under another tenant's prefix",
    );
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(PAY),
        b,
        vec![
            doc_write(
                &payment(0x24, 0x11, &b, payment_kind::REVERSAL, Some(0x23)),
                "insert",
                None,
            ),
            marker(own(), 0x23),
        ],
    ));
    assert!(d.raw(&doc_key_of(3, 0x11, 0x24)).is_some());
    // and the credit note of the own invoice, keyed under it
    let b = fresh();
    committed(&commit_in(
        &d,
        Some(CN),
        b,
        vec![
            doc_write(&credit_note(0x97, 0x11, &b, 1), "insert", None),
            ctr_write(
                &ctr_key_in(
                    AdminScope::System,
                    &prefix_of(
                        own(),
                        nv_stx_billing::records::CREDIT_NOTE_PREFIX.as_bytes(),
                    ),
                ),
                &ctr_body(
                    &prefix_of(
                        own(),
                        nv_stx_billing::records::CREDIT_NOTE_PREFIX.as_bytes(),
                    ),
                    1,
                ),
                "insert",
                None,
            ),
        ],
    ));
    assert!(d.raw(&doc_key_of(2, 0x11, 0x97)).is_some());
}
