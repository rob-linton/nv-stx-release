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
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingSystem, INVOICE_SCHEMA_ID,
    Invoice, InvoiceKey, MAX_BILLING_SYSTEM_KEY, decode_billing_system, decode_invoice,
    encode_billing_system, encode_invoice, invoice_state,
};
use prost::Message as _;

const TENANT: [u8; 16] = [0x7E; 16];
const IX: [u8; 16] = [0x95; 16];

fn draft() -> Invoice {
    Invoice {
        tenant_id: TENANT.to_vec(),
        invoice_id: IX.to_vec(),
        state: invoice_state::DRAFT,
    }
}

fn counter() -> BillingSystem {
    BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: b"INV-2026".to_vec(),
        last_number: 1,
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
    let max = BillingSystem {
        key: vec![b'P'; MAX_BILLING_SYSTEM_KEY],
        last_number: u64::MAX,
        ..counter()
    };
    assert!(encode_billing_system(&max).is_ok());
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
            key: vec![b'P'; MAX_BILLING_SYSTEM_KEY + 1],
            ..counter()
        },
        BillingSystem {
            last_number: 0,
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
