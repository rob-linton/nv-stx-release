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
    AdjustmentBody, BILLING_DOCUMENT_SCHEMA_ID, BillingDocument, BillingDocumentKey,
    CREDIT_NOTE_PREFIX, CreditLineRecord, CreditNoteBody, DOC_KIND_ADJUSTMENT,
    DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD, DOC_KIND_RECONCILIATION, PaymentRecordBody,
    ProposedCorrection, ReconciliationBody, adjustment_kind, decode_billing_document,
    encode_billing_document, payment_kind, reason_code,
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
        adjustment: None,
        reconciliation: None,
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
    // (S4.20 P4b2, #4091 L2) a credit line may cite a paged line (index 256 and up): the bound is the invoice's total
    // line limit, 4,096
    refused(
        &with(&|c| c.lines[1].invoice_line = 4096),
        "a line index out of range",
    );
    assert!(encode_billing_document(&with(&|c| c.lines[1].invoice_line = 4095)).is_ok());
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
    // (S4.20 P4b2) kind 1 is defined now: an adjustment carrying a credit-note body instead of its own
    refused(&d, "an adjustment kind carrying a credit-note body");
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
    // (S4.20 P4b2) kind 4 (a reconciliation) is defined now: kind 5 (an export) is the one v1 still refuses
    assert!(BillingDocumentKey::from_tuple(&[[5u8].as_slice(), &[7; 32]].concat()).is_err());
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

fn adjustment(kind: u32, amount: &str) -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_ADJUSTMENT,
        doc_id: vec![0x96; 16],
        credit_note: None,
        adjustment: Some(AdjustmentBody {
            kind,
            amount_minor: amount.into(),
            reason_code: reason_code::OTHER,
            reason_text: "metering outage".into(),
            gap_ids: if matches!(
                kind,
                adjustment_kind::ESTIMATE | adjustment_kind::ACCEPT_GAP
            ) {
                vec![vec![0x9B; 16]]
            } else {
                Vec::new()
            },
            estimate_basis: if kind == adjustment_kind::ESTIMATE {
                "the previous week's mean".into()
            } else {
                String::new()
            },
            reverses: if kind == adjustment_kind::REVERSAL {
                vec![0x96; 16]
            } else {
                Vec::new()
            },
            created_at_ms: 1_795_000_000_000,
        }),
        ..credit_note()
    }
}

fn reconciliation() -> BillingDocument {
    BillingDocument {
        doc_kind: DOC_KIND_RECONCILIATION,
        doc_id: vec![0x9A; 16],
        invoice_id: Vec::new(),
        currency: String::new(),
        credit_note: None,
        reconciliation: Some(ReconciliationBody {
            interval_start_ms: 1_790_812_800_000,
            interval_end_ms: 1_790_820_000_000,
            buckets_compared: 2,
            proposals: vec![ProposedCorrection {
                meter_ordinal: 1,
                bucket_id: vec![0xB1; 16],
                interval_start_ms: 1_790_816_400_000,
                delta: 40,
                ledger_level: 60,
                adm_level: 100,
            }],
            created_at_ms: 1_795_000_000_000,
            corrections_seq: 2,
            ..ReconciliationBody::default()
        }),
        ..credit_note()
    }
}

/// (S4.20 P5a c3) An intake-made reconciliation of the ReconcileDelta `[0xB2; 16]` (generation 5) of bucket `0xB1` at
/// `effective_ms` inside the hour `I`: one drift proposal per drifted meter, no levels, no idempotency key.
fn intake_reconciliation() -> BillingDocument {
    const I: u64 = 1_790_812_800_000;
    BillingDocument {
        idempotency_key: String::new(),
        reconciliation: Some(ReconciliationBody {
            interval_start_ms: I,
            interval_end_ms: I + 3_600_000,
            buckets_compared: 1,
            proposals: vec![
                ProposedCorrection {
                    meter_ordinal: 1,
                    bucket_id: vec![0xB1; 16],
                    interval_start_ms: I,
                    delta: -4096,
                    ledger_level: 0,
                    adm_level: 0,
                },
                ProposedCorrection {
                    meter_ordinal: 2,
                    bucket_id: vec![0xB1; 16],
                    interval_start_ms: I,
                    delta: 512,
                    ledger_level: 0,
                    adm_level: 0,
                },
            ],
            created_at_ms: 1_795_000_000_000,
            corrections_seq: 3,
            source_reconciliation_id: vec![0xB2; 16],
            source_generation: 5,
            source_effective_ms: 1_790_814_000_000,
            source_bucket_id: vec![0xB1; 16],
        }),
        ..reconciliation()
    }
}

/// (S4.20 P5a c3, SEAM-25 §3.13, CT-BIL-41 intake half, unit part) ALLOW: an intake-made reconciliation records its
/// ReconcileDelta source and round-trips. DENY (each a defect of the body): an idempotency key on it, a zero source
/// id or bucket, an effective_ms outside its interval, more than one bucket compared, a proposal of another bucket or
/// interval, one carrying a level or a zero δ, and on a route-created body (no source id) any source field set.
#[test]
fn s420p5a_c3_an_intake_reconciliation_keeps_its_source_rules() {
    let d = intake_reconciliation();
    let back = decode_billing_document(&encode_billing_document(&d).unwrap()).unwrap();
    assert_eq!(back, d);
    assert!(back.reconciliation.unwrap().has_source());
    assert!(!reconciliation().reconciliation.unwrap().has_source());
    let with = |f: &dyn Fn(&mut BillingDocument)| {
        let mut d = intake_reconciliation();
        f(&mut d);
        d
    };
    let body = |f: &dyn Fn(&mut ReconciliationBody)| {
        with(&|d| {
            if let Some(r) = d.reconciliation.as_mut() {
                f(r);
            }
        })
    };
    refused(
        &with(&|d| d.idempotency_key = "0011223344556677".into()),
        "an idempotency key on an intake-made reconciliation",
    );
    refused(
        &body(&|r| r.source_reconciliation_id = vec![0; 16]),
        "a zero source id",
    );
    refused(
        &body(&|r| r.source_reconciliation_id = vec![0xB2; 8]),
        "a short source id",
    );
    refused(
        &body(&|r| r.source_bucket_id = Vec::new()),
        "no source bucket",
    );
    refused(
        &body(&|r| r.source_effective_ms = 1_790_816_400_000),
        "effective_ms past the interval",
    );
    refused(
        &body(&|r| r.source_effective_ms = -1),
        "a negative effective_ms",
    );
    refused(&body(&|r| r.buckets_compared = 2), "two buckets compared");
    refused(
        &body(&|r| r.proposals[1].bucket_id = vec![0xB9; 16]),
        "a proposal of another bucket",
    );
    refused(
        &body(&|r| r.proposals[1].interval_start_ms = 1_790_812_860_000),
        "a proposal of another interval start",
    );
    refused(
        &body(&|r| {
            r.proposals[0].ledger_level = 10;
            r.proposals[0].adm_level = 10 - 4096;
        }),
        "a drift proposal carrying levels",
    );
    refused(&body(&|r| r.proposals[0].delta = 0), "a zero drift");
    refused(
        &body(&|r| r.proposals[0].meter_ordinal = 3),
        "a meter ADM does not map",
    );
    // a route-created body carries no source field
    let route = |f: &dyn Fn(&mut ReconciliationBody)| {
        let mut d = reconciliation();
        if let Some(r) = d.reconciliation.as_mut() {
            f(r);
        }
        d
    };
    refused(
        &route(&|r| r.source_bucket_id = vec![0xB1; 16]),
        "a source bucket without a source",
    );
    refused(
        &route(&|r| r.source_generation = 5),
        "a generation without a source",
    );
    refused(
        &route(&|r| r.source_effective_ms = 1_790_814_000_000),
        "an effective_ms without a source",
    );
    // and a route-created body still needs its key fingerprint
    let mut keyless = reconciliation();
    keyless.idempotency_key = String::new();
    refused(
        &keyless,
        "a route-created reconciliation without its key fingerprint",
    );
}

/// (S4.20 P5a, SEAM-25 §3.13, CT-BIL-41 unit part; XO G1) ALLOW: a reconciliation records the correction sequence its
/// create read (the accept's compare-and-set base) and round-trips it; a P4b2 body (no sequence: 0) decodes as one
/// read before any correction.
#[test]
fn s420p5a_a_reconciliation_records_its_correction_sequence() {
    let d = reconciliation();
    let bytes = encode_billing_document(&d).unwrap();
    let back = decode_billing_document(&bytes).unwrap();
    assert_eq!(back, d);
    assert_eq!(back.reconciliation.unwrap().corrections_seq, 2);
    let mut legacy = reconciliation();
    if let Some(r) = legacy.reconciliation.as_mut() {
        r.corrections_seq = 0;
    }
    let back = decode_billing_document(&encode_billing_document(&legacy).unwrap()).unwrap();
    assert_eq!(
        back.reconciliation.unwrap().corrections_seq,
        0,
        "a P4b2 body"
    );
}

/// (S4.20 P4b2, SEAM-25 §3.18, CT-BIL-19 unit part) ALLOW: each adjustment kind round-trips and is keyed
/// `1 ‖ invoice_id ‖ adjustment_id`. DENY: each kind's sign rule, gaps exactly on an Estimate or AcceptGap (distinct,
/// non-zero, at most 16), a basis exactly on an Estimate, `reverses` exactly on a Reversal, texts over 1 KiB, and a
/// body of another kind.
#[test]
fn s420p4b2_an_adjustment_keeps_its_rules() {
    use adjustment_kind::{ACCEPT_GAP, CHARGE, CREDIT, ESTIMATE, REVERSAL};
    for d in [
        adjustment(CHARGE, "100"),
        adjustment(CREDIT, "-100"),
        adjustment(ESTIMATE, "250"),
        adjustment(ACCEPT_GAP, "0"),
        adjustment(REVERSAL, "-250"),
        // a reversed accept-gap: its zero negated (it uncovers the gaps)
        adjustment(REVERSAL, "0"),
    ] {
        let bytes = encode_billing_document(&d).unwrap();
        assert_eq!(decode_billing_document(&bytes).unwrap(), d);
        let t = d.key().unwrap().to_tuple();
        assert_eq!(t[0], 1);
        assert_eq!(&t[1..17], d.invoice_id.as_slice());
    }
    refused(&adjustment(CHARGE, "-1"), "a negative charge");
    refused(&adjustment(CHARGE, "0"), "a zero charge");
    refused(&adjustment(CREDIT, "1"), "a positive credit");
    refused(&adjustment(ESTIMATE, "-1"), "a negative estimate");
    refused(&adjustment(ACCEPT_GAP, "1"), "a priced accept-gap");
    refused(&adjustment(6, "1"), "an unknown kind");
    let with = |kind: u32, amount: &str, f: &dyn Fn(&mut AdjustmentBody)| {
        let mut d = adjustment(kind, amount);
        if let Some(a) = d.adjustment.as_mut() {
            f(a);
        }
        d
    };
    refused(
        &with(ESTIMATE, "1", &|a| a.gap_ids.clear()),
        "an estimate covering no gap",
    );
    refused(
        &with(ACCEPT_GAP, "0", &|a| a.gap_ids.push(vec![0x9B; 16])),
        "a gap covered twice",
    );
    refused(
        &with(ACCEPT_GAP, "0", &|a| a.gap_ids = vec![vec![0; 16]]),
        "a zero gap ID",
    );
    refused(
        &with(ACCEPT_GAP, "0", &|a| {
            a.gap_ids = (1..=17u8).map(|i| vec![i; 16]).collect();
        }),
        "seventeen gaps",
    );
    refused(
        &with(CHARGE, "1", &|a| a.gap_ids = vec![vec![0x9B; 16]]),
        "a charge naming a gap",
    );
    refused(
        &with(ESTIMATE, "1", &|a| a.estimate_basis.clear()),
        "an estimate without its basis",
    );
    refused(
        &with(CHARGE, "1", &|a| a.estimate_basis = "x".into()),
        "a basis on a charge",
    );
    refused(
        &with(REVERSAL, "-1", &|a| a.reverses.clear()),
        "a reversal naming nothing",
    );
    refused(
        &with(CREDIT, "-1", &|a| a.reverses = vec![0x96; 16]),
        "reverses on a credit",
    );
    refused(
        &with(CHARGE, "1", &|a| a.reason_text = "x".repeat(1025)),
        "a reason over 1 KiB",
    );
    assert!(
        encode_billing_document(&with(CHARGE, "1", &|a| a.reason_text = "x".repeat(1024))).is_ok()
    );
    refused(&with(CHARGE, "1", &|a| a.reason_code = 0), "reason 0");
    let mut d = adjustment(CHARGE, "1");
    d.credit_note = credit_note().credit_note;
    refused(&d, "an adjustment carrying a credit note");
}

/// (S4.20 P4b2, SEAM-25 §3.13, CT-BIL-41 unit part) ALLOW: a reconciliation round-trips, keyed `4 ‖ namespace_id ‖
/// reconciliation_id`, also with no proposal ("no discrepancy"). DENY: an invoice or a currency on it, an empty range, a
/// proposal of an unmapped meter, outside the range, whose delta is not `adm − ledger` or is 0, a (meter, bucket) twice,
/// more than 64 proposals.
#[test]
fn s420p4b2_a_reconciliation_keeps_its_rules() {
    let d = reconciliation();
    let bytes = encode_billing_document(&d).unwrap();
    assert_eq!(decode_billing_document(&bytes).unwrap(), d);
    let t = d.key().unwrap().to_tuple();
    assert_eq!(t[0], 4);
    assert_eq!(&t[1..17], d.namespace_id.as_slice());
    assert_eq!(&t[17..], d.doc_id.as_slice());
    let mut empty = reconciliation();
    if let Some(r) = empty.reconciliation.as_mut() {
        r.proposals.clear();
    }
    assert!(encode_billing_document(&empty).is_ok(), "no discrepancy");
    let with = |f: &dyn Fn(&mut ReconciliationBody)| {
        let mut d = reconciliation();
        if let Some(r) = d.reconciliation.as_mut() {
            f(r);
        }
        d
    };
    let mut d = reconciliation();
    d.invoice_id = vec![0x95; 16];
    refused(&d, "a reconciliation naming an invoice");
    let mut d = reconciliation();
    d.currency = "USD".into();
    refused(&d, "a reconciliation naming a currency");
    refused(
        &with(&|r| r.interval_end_ms = r.interval_start_ms),
        "an empty range",
    );
    refused(
        &with(&|r| r.proposals[0].meter_ordinal = 0x10),
        "a counter meter",
    );
    refused(
        &with(&|r| r.proposals[0].interval_start_ms = r.interval_end_ms),
        "a proposal past the range",
    );
    refused(
        &with(&|r| r.proposals[0].delta = 41),
        "a delta off its levels",
    );
    refused(
        &with(&|r| {
            r.proposals[0].delta = 0;
            r.proposals[0].adm_level = 60;
        }),
        "a zero delta",
    );
    refused(
        &with(&|r| r.proposals.push(r.proposals[0].clone())),
        "a (meter, bucket) twice",
    );
    refused(
        &with(&|r| {
            r.proposals = (0..65u8)
                .map(|i| ProposedCorrection {
                    bucket_id: vec![i + 1; 16],
                    ..r.proposals[0].clone()
                })
                .collect();
        }),
        "sixty-five proposals",
    );
}
