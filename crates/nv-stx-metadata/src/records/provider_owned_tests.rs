//! S4.20 P1b-1: the generic provider-owned record carries its row's family and `schema_id`, version 1, and its body
//! bytes unchanged; a newer or an unknown body version is refused, never read. Its key rules are tested with the
//! scope gate (`scope_gate/tests_provider_owned.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

type Gap = ProviderOwnedBody<0x1A, 0x1904>;

#[test]
fn p1b1_the_record_is_its_rows_family_and_schema_and_its_bytes() {
    assert_eq!(Gap::DOMAIN, DomainClass::Administrative);
    assert_eq!(
        (Gap::FAMILY, Gap::SCHEMA_ID, Gap::SCHEMA_VERSION),
        (0x1A, 0x1904, 1)
    );
    let g = Gap::new(vec![0x08, 0x04, 0x10, 0x01]);
    let mut out = Vec::new();
    g.encode_body(&mut out).unwrap();
    assert_eq!(out, g.as_bytes());
    assert_eq!(Gap::decode_body(&out, 1).unwrap(), g);
    assert_eq!(
        Gap::decode_body(&out, 2).unwrap_err().code(),
        md::MD_SCHEMA_TOO_NEW
    );
    assert_eq!(
        Gap::decode_body(&out, 0).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
}
