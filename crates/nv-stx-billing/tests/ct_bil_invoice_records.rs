//! S4.20 P3 prerequisite (XO ruling of 23 November 2026), SEAM-25 §3.17/§3.24: the minimal `0x1C` Invoice body (schema
//! 0x1908, tenant scope, key `invoice_id`) and `0x1F` BillingSystem body (schema 0x1909, system scope, key
//! `kind ‖ key`). Each round-trips, names its key, and is refused `MD_VALUE_MALFORMED` when it breaks its file's rules
//! (`schemas/records/bil/{invoice,billing-system}.v1.proto`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BILLING_SYSTEM_TENANT_LEN,
    BillingSystem, INVOICE_SCHEMA_ID, Invoice, InvoiceKey, MAX_BILLING_SYSTEM_KEY,
    billing_system_key_tenant, decode_billing_system, decode_invoice, encode_billing_system,
    encode_invoice, invoice_state,
};
use prost::Message as _;

const TENANT: [u8; 16] = [0x7E; 16];
const FOREIGN: [u8; 16] = [0x99; 16];
const IX: [u8; 16] = [0x95; 16];

fn draft() -> Invoice {
    Invoice {
        tenant_id: TENANT.to_vec(),
        invoice_id: IX.to_vec(),
        state: invoice_state::DRAFT,
        ..Invoice::default()
    }
}

/// A tenant-bound number prefix: `TENANT ‖ rest` (XO tenancy ruling of 23 November 2026).
fn prefix_of(tenant: [u8; 16], rest: &[u8]) -> Vec<u8> {
    [&tenant[..], rest].concat()
}

fn counter() -> BillingSystem {
    BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: prefix_of(TENANT, b"INV-2026"),
        last_number: 1,
        tenant_id: TENANT.to_vec(),
    }
}

#[test]
fn schema_ids_follow_the_range() {
    assert_eq!(INVOICE_SCHEMA_ID, 0x1908);
    assert_eq!(BILLING_SYSTEM_SCHEMA_ID, 0x1909);
}

#[test]
fn an_invoice_round_trips_and_names_its_key_and_tenant() {
    for state in [
        invoice_state::DRAFT,
        invoice_state::FINALIZING,
        invoice_state::FINALIZED,
        invoice_state::DISCARDED,
    ] {
        let v = Invoice { state, ..draft() };
        let b = encode_invoice(&v).unwrap();
        let back = decode_invoice(&b).unwrap();
        assert_eq!(back, v);
        assert_eq!(back.key().unwrap().to_tuple(), IX);
        assert_eq!(back.tenant().unwrap(), TENANT);
        assert_eq!(InvoiceKey::from_tuple(&IX).unwrap(), back.key().unwrap());
    }
}

#[test]
fn an_invoice_breaking_the_rules_is_refused() {
    let bad = [
        Invoice {
            tenant_id: Vec::new(),
            ..draft()
        },
        Invoice {
            tenant_id: [0; 16].to_vec(),
            ..draft()
        },
        Invoice {
            invoice_id: [0; 16].to_vec(),
            ..draft()
        },
        Invoice {
            invoice_id: [1; 15].to_vec(),
            ..draft()
        },
        Invoice {
            state: 0,
            ..draft()
        },
        Invoice {
            state: 5,
            ..draft()
        },
    ];
    for v in bad {
        assert_eq!(encode_invoice(&v).unwrap_err().code(), "MD_VALUE_MALFORMED");
        assert_eq!(
            decode_invoice(&v.encode_to_vec()).unwrap_err().code(),
            "MD_VALUE_MALFORMED"
        );
    }
    assert!(InvoiceKey::from_tuple(&[0; 16]).is_err());
    assert!(InvoiceKey::from_tuple(&[1; 17]).is_err());
}

#[test]
fn a_counter_round_trips() {
    let v = counter();
    let back = decode_billing_system(&encode_billing_system(&v).unwrap()).unwrap();
    assert_eq!(back, v);
    assert_eq!(back.tenant().unwrap(), TENANT);
    assert_eq!(billing_system_key_tenant(&back.key).unwrap(), TENANT);
    let max = BillingSystem {
        key: prefix_of(
            TENANT,
            &[b'P'; MAX_BILLING_SYSTEM_KEY - BILLING_SYSTEM_TENANT_LEN],
        ),
        last_number: u64::MAX,
        ..counter()
    };
    assert!(encode_billing_system(&max).is_ok());
    // ALLOW: the bare tenant_id is the shortest prefix
    let bare = BillingSystem {
        key: TENANT.to_vec(),
        ..counter()
    };
    assert!(encode_billing_system(&bare).is_ok());
}

#[test]
fn a_counter_breaking_the_rules_is_refused() {
    let bad = [
        BillingSystem {
            kind: 2,
            ..counter()
        },
        BillingSystem {
            kind: 0,
            ..counter()
        },
        BillingSystem {
            key: Vec::new(),
            ..counter()
        },
        BillingSystem {
            key: prefix_of(
                TENANT,
                &[b'P'; MAX_BILLING_SYSTEM_KEY - BILLING_SYSTEM_TENANT_LEN + 1],
            ),
            ..counter()
        },
        BillingSystem {
            last_number: 0,
            ..counter()
        },
        // DENY (XO tenancy ruling of 23 November 2026): a prefix not bound to the value's tenant
        BillingSystem {
            key: b"INV-2026".to_vec(),
            ..counter()
        },
        BillingSystem {
            key: TENANT[..15].to_vec(),
            ..counter()
        },
        BillingSystem {
            key: prefix_of(FOREIGN, b"INV-2026"),
            ..counter()
        },
        BillingSystem {
            key: prefix_of([0; 16], b"INV-2026"),
            tenant_id: [0; 16].to_vec(),
            ..counter()
        },
        BillingSystem {
            tenant_id: Vec::new(),
            ..counter()
        },
        BillingSystem {
            tenant_id: FOREIGN.to_vec(),
            ..counter()
        },
        BillingSystem {
            tenant_id: TENANT[..15].to_vec(),
            ..counter()
        },
    ];
    for v in bad {
        assert_eq!(
            encode_billing_system(&v).unwrap_err().code(),
            "MD_VALUE_MALFORMED"
        );
        assert_eq!(
            decode_billing_system(&v.encode_to_vec())
                .unwrap_err()
                .code(),
            "MD_VALUE_MALFORMED"
        );
    }
}

/// (S4.20 P3) A finalized invoice carrying the model's fields: lines, pins, watermark, labels, FinalizationRecord.
fn finalized() -> Invoice {
    use nv_stx_billing::records::{
        InvoiceFinalization, InvoiceGapRef, InvoiceIntervalRef, InvoiceLineRecord,
        InvoiceNamespaceWatermark, InvoiceRateVersion, InvoiceSourceRef, invoice_source,
    };
    Invoice {
        state: invoice_state::FINALIZED,
        revision: 2,
        account_id: vec![0xBA; 16],
        period_start_ms: 1_790_812_800_000,
        period_end_ms: 1_790_816_400_000,
        currency: "USD".into(),
        engine: "rating-v1".into(),
        rate_versions: vec![InvoiceRateVersion {
            id: vec![0x71; 16],
            state: 2,
            digest: vec![0xD1; 32],
        }],
        lines: vec![InvoiceLineRecord {
            kind: 1,
            meter_id: "s3.requests.read".into(),
            meter_version: 1,
            segment_start_ms: Some(1_790_812_800_000),
            segment_end_ms: Some(1_790_816_400_000),
            tier_index: Some(0),
            quantity_base_units: Some("1000000".into()),
            unit_price_value: Some("4".into()),
            unit_price_scale: Some(4),
            amount_minor: "40".into(),
            refs: vec![InvoiceSourceRef {
                kind: invoice_source::RATE_VERSION,
                id: vec![0x71; 16],
                fee: String::new(),
            }],
        }],
        subtotal_minor: "40".into(),
        adjustments_total_minor: "0".into(),
        total_minor: "40".into(),
        draft_inputs_digest: vec![0xAB; 32],
        watermark_period_end_ms: 1_790_816_400_000,
        watermark: vec![InvoiceNamespaceWatermark {
            namespace_id: vec![0x5A; 16],
            intervals: vec![InvoiceIntervalRef {
                namespace_id: vec![0x5A; 16],
                start_ms: 1_790_812_800_000,
                end_ms: 1_790_816_400_000,
                state: 3,
                time_quality: 3,
                development_clock: true,
                development_interval: false,
                status_digest: vec![0x01; 32],
            }],
            intervals_digest: vec![0x02; 32],
            gaps: vec![InvoiceGapRef {
                gap_id: vec![0x9B; 16],
                namespace_id: vec![0x5A; 16],
                covered_by: vec![0x96; 16],
            }],
        }],
        development_clock: true,
        development_interval: false,
        finalization: Some(InvoiceFinalization {
            prefix: "INV".into(),
            seq: 1,
            number: "INV-2026-000001".into(),
            finalized_at_ms: 1_790_820_000_000,
            time_quality: 3,
            inputs_digest: vec![0xAB; 32],
            idempotency_key: "0011223344556677".into(),
            actor: vec![0x9A; 16],
            operation: vec![0x0B; 16],
            // (S4.20 P4b1) the finalization's input pages
            input_pages: 2,
        }),
        namespace_id: vec![0x5A; 16],
        // (S4.20 P4b1) every line, inline and paged
        line_count: 300,
        ..draft()
    }
}

/// (S4.20 P3) The model fields round-trip, and a decoded body re-encodes to the very bytes stored.
#[test]
fn s420p3_a_finalized_invoice_round_trips_byte_identically() {
    let v = finalized();
    let b = encode_invoice(&v).unwrap();
    let back = decode_invoice(&b).unwrap();
    assert_eq!(back, v);
    assert_eq!(encode_invoice(&back).unwrap(), b);
    assert_eq!(back.namespace().unwrap(), Some([0x5A; 16]));
    // a v1 body from before the fields still decodes, naming no namespace
    assert_eq!(
        decode_invoice(&encode_invoice(&draft()).unwrap())
            .unwrap()
            .namespace()
            .unwrap(),
        None
    );
}

/// (S4.20 P3) DENY: a FinalizationRecord on a draft, more than 256 lines, a short namespace; ALLOW: 256 lines.
#[test]
fn s420p3_an_invoice_over_its_bounds_is_refused() {
    let mut many = finalized();
    many.lines = vec![many.lines[0].clone(); nv_stx_billing::records::MAX_INVOICE_LINES];
    assert!(encode_invoice(&many).is_ok());
    many.lines.push(many.lines[0].clone());
    let bad = [
        Invoice {
            state: invoice_state::DRAFT,
            ..finalized()
        },
        many,
        Invoice {
            namespace_id: vec![0x5A; 15],
            ..finalized()
        },
    ];
    for v in bad {
        assert_eq!(encode_invoice(&v).unwrap_err().code(), "MD_VALUE_MALFORMED");
        assert_eq!(
            decode_invoice(&v.encode_to_vec()).unwrap_err().code(),
            "MD_VALUE_MALFORMED"
        );
    }
}
