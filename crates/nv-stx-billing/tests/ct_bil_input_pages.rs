//! (S4.20 P4b1) The `0x1D` InvoiceInputPage body (`schemas/records/bil/invoice-input-page.v1.proto`): it round-trips,
//! names its key, and every rule of the file refuses its breach with `MD_VALUE_MALFORMED` (unit part of CT-BIL-17).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_billing::records::{
    INVOICE_INPUT_PAGE_SCHEMA_ID, InvoiceInputPage, InvoiceInputPageKey, InvoiceIntervalRef,
    InvoiceLineRecord, InvoiceRollup, MAX_INPUT_PAGE_BYTES, MAX_INPUT_PAGES,
    decode_invoice_input_page, encode_invoice_input_page,
};

fn line(i: u32) -> InvoiceLineRecord {
    InvoiceLineRecord {
        kind: 4,
        meter_id: String::new(),
        meter_version: 0,
        segment_start_ms: None,
        segment_end_ms: None,
        tier_index: None,
        quantity_base_units: None,
        unit_price_value: None,
        unit_price_scale: None,
        amount_minor: i.to_string(),
        refs: Vec::new(),
    }
}

fn page() -> InvoiceInputPage {
    InvoiceInputPage {
        tenant_id: vec![0x11; 16],
        invoice_id: vec![0x95; 16],
        page: 0,
        first_line: 256,
        lines: (0..3).map(line).collect(),
        rollups: vec![InvoiceRollup {
            meter_ordinal: 1,
            interval_start_ms: 3_600_000,
            quantity: "1500000".to_owned(),
            state: 3,
        }],
        intervals: vec![InvoiceIntervalRef {
            namespace_id: vec![0x3A; 16],
            start_ms: 3_600_000,
            end_ms: 7_200_000,
            state: 3,
            time_quality: 1,
            development_clock: false,
            development_interval: false,
            status_digest: vec![0xD1; 32],
        }],
    }
}

fn refused(p: &InvoiceInputPage, what: &str) {
    let e = encode_invoice_input_page(p).expect_err(what);
    assert_eq!(e.code(), "MD_VALUE_MALFORMED", "{what}");
}

#[test]
fn s420p4b1_a_page_round_trips_and_names_its_key() {
    assert_eq!(INVOICE_INPUT_PAGE_SCHEMA_ID, 0x190B);
    let p = page();
    let bytes = encode_invoice_input_page(&p).unwrap();
    let back = decode_invoice_input_page(&bytes).unwrap();
    assert_eq!(back, p);
    let k = p.key().unwrap();
    assert_eq!(k.page, 0);
    let t = k.to_tuple();
    assert_eq!(t.len(), 20);
    assert_eq!(&t[..16], p.invoice_id.as_slice());
    assert_eq!(&t[16..], 0u32.to_be_bytes().as_slice());
    assert_eq!(InvoiceInputPageKey::from_tuple(&t).unwrap(), k);
    assert!(InvoiceInputPageKey::from_tuple(&t[..19]).is_err());
}

#[test]
fn s420p4b1_deny_a_page_breaking_its_rules() {
    let mut p = page();
    p.tenant_id = vec![0; 16];
    refused(&p, "a zero tenant");
    let mut p = page();
    p.invoice_id = vec![0x95; 15];
    refused(&p, "a short invoice");
    let mut p = page();
    p.page = MAX_INPUT_PAGES;
    refused(&p, "a page past the bound");
    let mut p = page();
    p.first_line = 255;
    refused(&p, "lines inside the inline bound");
    let mut p = page();
    p.rollups[0].quantity = "01".to_owned();
    refused(&p, "a non-canonical quantity");
    let mut p = page();
    p.rollups[0].state = 9;
    refused(&p, "an unknown state");
    let mut p = page();
    p.intervals[0].status_digest = vec![1; 31];
    refused(&p, "a short status digest");
    // the 60 KiB bound, on encode and on decode
    let mut p = page();
    p.lines = (0..2000).map(|i| line(1_000_000 + i)).collect();
    let mut big = p.clone();
    while prost::Message::encoded_len(&big) <= MAX_INPUT_PAGE_BYTES {
        big.lines.extend((0..200).map(|i| line(2_000_000 + i)));
    }
    refused(&big, "a page over 60 KiB");
    assert!(decode_invoice_input_page(&prost::Message::encode_to_vec(&big)).is_err());
}
