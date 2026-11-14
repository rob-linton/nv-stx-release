//! S3.3 (WP-D2-03; SEAM-16 OD-EXT-02 default (a)): `processing::ReceiptRef` v1 bytes.
//!
//! The expected bytes are laid out by hand here from the layout in the type's documentation (version, kind-coded
//! receipt, kind-coded binding, hook, evidence, expiry presence and value), not by `to_bytes`. Every strict-decode
//! refusal has its own DENY case.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use nv_stx_types::id::{BindingId, ReceiptId};
use nv_stx_types::processing::{EvidenceState, RECEIPT_REF_V1_LEN, ReceiptRef, ReceiptRefError};

fn sample(expires_at_ms: Option<u64>) -> ReceiptRef {
    ReceiptRef {
        receipt: ReceiptId::from_bytes([0x11; 16]).unwrap(),
        binding: BindingId::from_bytes([0x22; 16]).unwrap(),
        hook: 0x0006,
        evidence: EvidenceState::Clean,
        expires_at_ms,
    }
}

/// The v1 bytes of [`sample`], laid by hand.
fn golden(expires_at_ms: Option<u64>) -> Vec<u8> {
    let mut b = vec![0x01, 0x00, 0x46];
    b.extend([0x11; 16]);
    b.extend([0x00, 0x43]);
    b.extend([0x22; 16]);
    b.extend([0x00, 0x06, 0x02]);
    match expires_at_ms {
        Some(t) => {
            b.push(1);
            b.extend(t.to_be_bytes());
        }
        None => b.extend([0; 9]),
    }
    b
}

// PRESERVE: both expiry forms encode to the hand-laid 49 bytes and decode back
#[test]
fn a_receipt_ref_round_trips_through_its_v1_bytes() {
    for t in [Some(1_793_664_000_000), Some(0), Some(u64::MAX), None] {
        let r = sample(t);
        let bytes = r.to_bytes();
        assert_eq!(bytes, golden(t), "{t:?}");
        assert_eq!(bytes.len(), RECEIPT_REF_V1_LEN);
        assert_eq!(ReceiptRef::from_bytes(&bytes), Ok(r));
    }
    // every evidence state has its own code, 1..6 in the declared order
    for (code, e) in [
        (1, EvidenceState::Pending),
        (2, EvidenceState::Clean),
        (3, EvidenceState::Malicious),
        (4, EvidenceState::Indeterminate),
        (5, EvidenceState::Error),
        (6, EvidenceState::Expired),
    ] {
        let r = ReceiptRef {
            evidence: e,
            ..sample(None)
        };
        let bytes = r.to_bytes();
        assert_eq!(bytes[39], code);
        assert_eq!(ReceiptRef::from_bytes(&bytes), Ok(r));
    }
}

fn refused(bytes: &[u8], want: ReceiptRefError) {
    assert_eq!(ReceiptRef::from_bytes(bytes), Err(want), "{bytes:02x?}");
}

// DENY: a length other than 49
#[test]
fn deny_a_receipt_ref_of_the_wrong_length() {
    let g = golden(Some(5));
    refused(&g[..48], ReceiptRefError::Length);
    refused(&[g.clone(), vec![0]].concat(), ReceiptRefError::Length);
    refused(&[], ReceiptRefError::Length);
}

// DENY: an unknown version byte
#[test]
fn deny_a_receipt_ref_of_an_unknown_version() {
    for v in [0x00, 0x02, 0xFF] {
        let mut b = golden(Some(5));
        b[0] = v;
        refused(&b, ReceiptRefError::Version);
    }
}

// DENY: evidence code 0 and 7
#[test]
fn deny_a_receipt_ref_with_an_unknown_evidence_code() {
    for c in [0, 7] {
        let mut b = golden(Some(5));
        b[39] = c;
        refused(&b, ReceiptRefError::Evidence);
    }
}

// DENY: an ID carrying another kind's code (the receipt as a binding, the binding as a receipt, an unrelated kind)
#[test]
fn deny_a_receipt_ref_with_the_wrong_id_kind() {
    let mut b = golden(Some(5));
    b[1..3].copy_from_slice(&0x0043u16.to_be_bytes());
    refused(&b, ReceiptRefError::IdKind);
    let mut b = golden(Some(5));
    b[19..21].copy_from_slice(&0x0046u16.to_be_bytes());
    refused(&b, ReceiptRefError::IdKind);
    let mut b = golden(Some(5));
    b[1..3].copy_from_slice(&0x0001u16.to_be_bytes());
    refused(&b, ReceiptRefError::IdKind);
}

// DENY: an all-zero ID, hook 0 and a non-canonical expiry
#[test]
fn deny_a_receipt_ref_with_a_zero_id_hook_0_or_a_bad_expiry() {
    let mut b = golden(Some(5));
    b[3..19].copy_from_slice(&[0; 16]);
    refused(&b, ReceiptRefError::InvalidId);
    let mut b = golden(Some(5));
    b[21..37].copy_from_slice(&[0; 16]);
    refused(&b, ReceiptRefError::InvalidId);
    let mut b = golden(Some(5));
    b[37..39].copy_from_slice(&[0, 0]);
    refused(&b, ReceiptRefError::Hook);
    // presence 2
    let mut b = golden(Some(5));
    b[40] = 2;
    refused(&b, ReceiptRefError::Expiry);
    // absent with a non-zero value
    let mut b = golden(None);
    b[48] = 1;
    refused(&b, ReceiptRefError::Expiry);
}
