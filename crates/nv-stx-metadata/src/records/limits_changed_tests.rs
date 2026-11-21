//! S4.19 T3 follow-up: the `limits.changed` event data (`limits-changed.v1.proto`): golden bytes, unknown fields, and
//! one refusal per decoder rule.
#![allow(clippy::unwrap_used)]

use super::*;

const NS: [u8; 16] = [0x11; 16];

/// Golden bytes hand-encoded from `limits-changed.v1.proto`: field 1 varint (tag 0x08) 3, field 2 length-delimited
/// (tag 0x12) 16 bytes, field 3 varint (tag 0x18) 7. A field renumber or retype fails here.
fn golden() -> Vec<u8> {
    let mut b = vec![0x08, 0x03, 0x12, 0x10];
    b.extend_from_slice(&NS);
    b.extend_from_slice(&[0x18, 0x07]);
    b
}

#[test]
fn allow_the_namespace_event_encodes_to_the_golden_bytes_and_decodes_back() {
    let e = LimitsChanged::namespace(NS, 7);
    assert_eq!(e.encode_data().unwrap(), golden());
    assert_eq!(LimitsChanged::decode_data(&golden()).unwrap(), e);
}

#[test]
fn allow_an_unknown_field_is_skipped() {
    // field 9 varint (tag 0x48) 1, appended
    let mut b = golden();
    b.extend_from_slice(&[0x48, 0x01]);
    assert_eq!(
        LimitsChanged::decode_data(&b).unwrap(),
        LimitsChanged::namespace(NS, 7)
    );
}

fn refused(e: &LimitsChanged) {
    let bytes = ::prost::Message::encode_to_vec(e);
    assert!(matches!(
        LimitsChanged::decode_data(&bytes),
        Err(MdCodecError::ValueMalformed(_))
    ));
    // a writer never emits what a reader refuses
    assert!(e.encode_data().is_err());
}

#[test]
fn deny_scope_kind_zero() {
    refused(&LimitsChanged {
        scope_kind: 0,
        ..LimitsChanged::namespace(NS, 7)
    });
}

#[test]
fn deny_an_unregistered_scope_kind() {
    refused(&LimitsChanged {
        scope_kind: LIMITS_SCOPE_KIND_MAX + 1,
        ..LimitsChanged::namespace(NS, 7)
    });
}

/// (S4.19 T3 user grant, nv-stx8's ruling (c)) a registered kind nothing emits is still refused: System, Tenant,
/// Bucket and the user-level Principal scope; 0x03 and 0x06 are the two this release emits.
#[test]
fn deny_a_registered_scope_kind_other_than_namespace_or_principal_in_namespace() {
    for k in [0x01, 0x02, 0x04, 0x05] {
        refused(&LimitsChanged {
            scope_kind: k,
            ..LimitsChanged::namespace(NS, 7)
        });
    }
}

const P: [u8; 16] = [0x5A; 16];

/// (S4.19 T3 user grant) ALLOW: the principal-in-namespace event (scope_kind 0x06, the principal as scope_id) encodes to
/// golden bytes hand-encoded from `limits-changed.v1.proto` (field 1 varint 6, field 2 16 bytes, field 3 varint 9) and
/// decodes back. DENY: its zero principal and its generation 0.
#[test]
fn allow_the_principal_in_namespace_event_encodes_to_the_golden_bytes_and_decodes_back() {
    let mut golden = vec![0x08, 0x06, 0x12, 0x10];
    golden.extend_from_slice(&P);
    golden.extend_from_slice(&[0x18, 0x09]);
    let e = LimitsChanged::principal_in_namespace(P, 9);
    assert_eq!(e.scope_kind, 0x06);
    assert_eq!(e.encode_data().unwrap(), golden);
    assert_eq!(LimitsChanged::decode_data(&golden).unwrap(), e);
    refused(&LimitsChanged::principal_in_namespace([0; 16], 9));
    refused(&LimitsChanged::principal_in_namespace(P, 0));
}

#[test]
fn deny_a_scope_id_that_is_not_16_bytes() {
    for len in [0, 15, 17] {
        refused(&LimitsChanged {
            scope_id: vec![0x11; len],
            ..LimitsChanged::namespace(NS, 7)
        });
    }
}

#[test]
fn deny_an_all_zero_scope_id() {
    refused(&LimitsChanged::namespace([0; 16], 7));
}

#[test]
fn deny_limits_generation_zero() {
    refused(&LimitsChanged::namespace(NS, 0));
}

#[test]
fn deny_data_that_does_not_decode_or_is_above_16_kib() {
    // a truncated length-delimited field
    assert!(LimitsChanged::decode_data(&[0x12, 0x10, 0x11]).is_err());
    let mut big = golden();
    big.resize(MAX_OUTBOX_DATA_LEN + 1, 0);
    assert!(LimitsChanged::decode_data(&big).is_err());
}
