//! S4.20 P4a: the `0x1E` BillingDocument body (SEAM-25 §3.18, §3.19, §3.24; CT-BIL-19, CT-BIL-20 unit parts):
//! a credit note (doc_kind 2) and a payment record (doc_kind 3) round-trip byte for byte, and every rule of
//! `schemas/records/bil/billing-document.v1.proto` refuses its breach with `MD_VALUE_MALFORMED`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::records::{
    BILLING_DOCUMENT_SCHEMA_ID, BillingDocument, BillingDocumentKey, CREDIT_NOTE_PREFIX,
    CreditLineRecord, CreditNoteBody, DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD,
    PaymentRecordBody, decode_billing_document, encode_billing_document, payment_kind, reason_code,
};

fn credit_note() -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_CREDIT_NOTE,
        tenant_id: vec![0x11; 16],
        doc_id: vec![0x97; 16],
        namespace_id: vec![0x22; 16],
        invoice_id: vec![0x95; 16],
        currency: "USD".into(),
        actor: vec![0xA1; 16],
        idempotency_key: "0011223344556677".into(),
        credit_note: Some(CreditNoteBody {
            prefix: CREDIT_NOTE_PREFIX.into(),
            seq: 1,
            number: "INV-CN-2026-000001".into(),
            lines: vec![
                CreditLineRecord {
                    invoice_line: 0,
                    amount_minor: "-150".into(),
                },
                CreditLineRecord {
                    invoice_line: 2,
                    amount_minor: "-5".into(),
                },
            ],
            total_minor: "-155".into(),
            reason_code: reason_code::BILLING_ERROR,
            issued_at_ms: 1_795_000_000_000,
        }),
        payment: None,
    }
}

fn payment() -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_PAYMENT_RECORD,
        doc_id: vec![0x98; 16],
        credit_note: None,
        payment: Some(PaymentRecordBody {
            kind: payment_kind::EXTERNAL_REFERENCE,
            amount_minor: "1000".into(),
            external_reference: "wire 2026-11-23 ref A17".into(),
            received_at_ms: 1_795_000_000_000,
            recorded_at_ms: 1_795_000_100_000,
            reverses: Vec::new(),
        }),
        ..credit_note()
    }
}

fn refused(d: &BillingDocument, what: &str) {
    let e = encode_billing_document(d).expect_err(what);
    assert_eq!(e.code(), "MD_VALUE_MALFORMED", "{what}");
}

#[test]
fn ct_bil_19_20_documents_round_trip_and_name_their_key() {
    assert_eq!(BILLING_DOCUMENT_SCHEMA_ID, 0x190A);
    for d in [credit_note(), payment()] {
        let bytes = encode_billing_document(&d).unwrap();
        let back = decode_billing_document(&bytes).unwrap();
        assert_eq!(back, d);
        assert_eq!(encode_billing_document(&back).unwrap(), bytes);
        let k = d.key().unwrap();
        assert_eq!(BillingDocumentKey::from_tuple(&k.to_tuple()).unwrap(), k);
        assert_eq!(u32::from(k.doc_kind), d.doc_kind);
    }
    // a reversal names the record it reverses
    let mut r = payment();
    if let Some(p) = r.payment.as_mut() {
        p.kind = payment_kind::REVERSAL;
        p.reverses = vec![0x98; 16];
    }
    encode_billing_document(&r).unwrap();
}

#[test]
fn ct_bil_19_a_credit_note_breaking_its_rules_is_refused() {
    let with = |f: &dyn Fn(&mut CreditNoteBody)| {
        let mut d = credit_note();
        if let Some(c) = d.credit_note.as_mut() {
            f(c);
        }
        d
    };
    refused(
        &with(&|c| c.lines[0].amount_minor = "150".into()),
        "a positive line",
    );
    refused(
        &with(&|c| c.lines[0].amount_minor = "0".into()),
        "a zero line",
    );
    refused(&with(&|c| c.total_minor = "-154".into()), "a wrong total");
    refused(
        &with(&|c| c.lines[1].invoice_line = 0),
        "an invoice line credited twice",
    );
    refused(
        &with(&|c| c.lines[1].invoice_line = 256),
        "a line index out of range",
    );
    refused(&with(&|c| c.lines.clear()), "no line");
    refused(&with(&|c| c.prefix = "INV".into()), "the invoice prefix");
    refused(&with(&|c| c.seq = 0), "seq 0");
    refused(&with(&|c| c.reason_code = 6), "an unknown reason");
    refused(
        &with(&|c| c.lines[0].amount_minor = "-0150".into()),
        "a non-canonical amount",
    );
    let mut d = credit_note();
    d.payment = payment().payment;
    refused(&d, "a credit note carrying a payment");
    let mut d = credit_note();
    d.doc_kind = 1;
    refused(&d, "an adjustment (kind 1, not defined in v1)");
    let mut d = credit_note();
    d.tenant_id = vec![0; 16];
    refused(&d, "a zero tenant");
    let mut d = credit_note();
    d.currency = "usd".into();
    refused(&d, "a lower-case currency");
    let mut d = credit_note();
    d.idempotency_key = "the raw key".into();
    refused(&d, "a key that is not a fingerprint");
}

#[test]
fn ct_bil_20_a_payment_record_breaking_its_rules_is_refused() {
    let with = |f: &dyn Fn(&mut PaymentRecordBody)| {
        let mut d = payment();
        if let Some(p) = d.payment.as_mut() {
            f(p);
        }
        d
    };
    refused(&with(&|p| p.amount_minor = "0".into()), "a zero amount");
    refused(
        &with(&|p| p.amount_minor = "-1".into()),
        "a negative amount",
    );
    refused(&with(&|p| p.kind = 0), "kind 0");
    refused(&with(&|p| p.kind = 5), "kind 5");
    refused(
        &with(&|p| p.external_reference = "x".repeat(257)),
        "a reference over 256 bytes",
    );
    refused(
        &with(&|p| p.kind = payment_kind::REVERSAL),
        "a reversal naming nothing",
    );
    refused(
        &with(&|p| p.reverses = vec![0x98; 16]),
        "reverses on a payment that is not a reversal",
    );
    refused(&with(&|p| p.received_at_ms = -1), "a negative receipt time");
    let mut d = payment();
    d.credit_note = credit_note().credit_note;
    refused(&d, "a payment carrying a credit note");
    assert!(BillingDocumentKey::from_tuple(&[2; 16]).is_err());
    // (S4.20 P4b1) the per-invoice tuple: a kind v1 does not define, a zero invoice, the old 17-byte tuple
    assert!(BillingDocumentKey::from_tuple(&[[4u8].as_slice(), &[7; 32]].concat()).is_err());
    assert!(
        BillingDocumentKey::from_tuple(&[[2u8].as_slice(), &[0; 16], &[0x97; 16]].concat())
            .is_err()
    );
    assert!(BillingDocumentKey::from_tuple(&[[2u8].as_slice(), &[0x97; 16]].concat()).is_err());
}

/// (S4.20 P4b1) The key is per invoice: `doc_kind ‖ invoice_id ‖ doc_id`, the body's invoice in it, and one
/// invoice's prefix of a kind is the tuple's first 17 bytes.
#[test]
fn s420p4b1_the_document_key_names_its_invoice() {
    for d in [credit_note(), payment()] {
        let k = d.key().unwrap();
        let t = k.to_tuple();
        assert_eq!(t.len(), 33);
        assert_eq!(t[0], u8::try_from(d.doc_kind).unwrap());
        assert_eq!(&t[1..17], d.invoice_id.as_slice());
        assert_eq!(&t[17..], d.doc_id.as_slice());
        assert_eq!(
            BillingDocumentKey::invoice_prefix(k.doc_kind, &k.invoice_id),
            <[u8; 17]>::try_from(&t[..17]).unwrap()
        );
        // another invoice in the body is another key
        let mut other = d.clone();
        other.invoice_id = vec![0x5D; 16];
        assert_ne!(other.key().unwrap(), k);
    }
}
