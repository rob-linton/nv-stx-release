#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::super::publication::{decode_body, encode_body};
use super::*;

const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

fn entry() -> LoginNameEntry {
    LoginNameEntry {
        principal_id: vec![0xA1; 16],
        credential_id: vec![0xC1; 16],
        home_tenant_id: vec![0x61; 16],
    }
}

fn credential() -> LocalCredentialBody {
    LocalCredentialBody {
        credential_id: vec![0xC1; 16],
        principal_id: vec![0xA1; 16],
        realm_id: vec![0x71; 16],
        verifier: PHC.to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    }
}

fn realm() -> ProductRealmBody {
    ProductRealmBody {
        realm_id: vec![0x71; 16],
        state: REALM_ACTIVE,
    }
}

/// Every body in `bads` is refused on encode and on decode of its raw prost bytes.
fn refused<B: Body + fmt::Debug>(bads: &[B]) {
    for r in bads {
        assert!(encode_body(r).is_err(), "{r:?}");
        let raw = prost::Message::encode_to_vec(r);
        assert!(decode_body::<B>(&raw).is_err(), "{r:?}");
    }
}

/// PRESERVE: a LoginNameEntry round-trips with a tenant home and with the System home (empty). DENY: a principal or
/// credential of 15 bytes or all zero, a home of 15 bytes or all zero, and a non-canonical encoding (R4).
#[test]
fn s118_login_name_entry_is_decoded_strictly() {
    for home in [vec![0x61; 16], vec![]] {
        let r = LoginNameEntry {
            home_tenant_id: home,
            ..entry()
        };
        let b = encode_body(&r).unwrap();
        assert_eq!(decode_body::<LoginNameEntry>(&b).unwrap(), r);
    }
    refused(&[
        LoginNameEntry {
            principal_id: vec![0xA1; 15],
            ..entry()
        },
        LoginNameEntry {
            principal_id: vec![0; 16],
            ..entry()
        },
        LoginNameEntry {
            credential_id: vec![0xC1; 15],
            ..entry()
        },
        LoginNameEntry {
            credential_id: vec![0; 16],
            ..entry()
        },
        LoginNameEntry {
            home_tenant_id: vec![0x61; 15],
            ..entry()
        },
        LoginNameEntry {
            home_tenant_id: vec![0; 16],
            ..entry()
        },
    ]);
    // R4: the same fields out of tag order are not the canonical encoding
    let canonical = encode_body(&entry()).unwrap();
    let mut swapped = Vec::new();
    swapped.extend([0x12, 16]);
    swapped.extend([0xC1; 16]);
    swapped.extend([0x0a, 16]);
    swapped.extend([0xA1; 16]);
    swapped.extend([0x1a, 16]);
    swapped.extend([0x61; 16]);
    assert_ne!(swapped, canonical);
    assert!(decode_body::<LoginNameEntry>(&swapped).is_err());
}

/// PRESERVE: a LocalCredential round-trips in each state, with `must_change` either way and a 128-byte verifier.
/// DENY: each id of 15 bytes or all zero, an empty or 129-byte verifier, generation 0, state 0 or 4, and a
/// non-canonical encoding (R4).
#[test]
fn s118_local_credential_is_decoded_strictly() {
    for state in [CREDENTIAL_ACTIVE, CREDENTIAL_DISABLED, CREDENTIAL_REVOKED] {
        for must_change in [false, true] {
            let r = LocalCredentialBody {
                state,
                must_change,
                ..credential()
            };
            let b = encode_body(&r).unwrap();
            assert_eq!(decode_body::<LocalCredentialBody>(&b).unwrap(), r);
        }
    }
    let longest = LocalCredentialBody {
        verifier: "v".repeat(MAX_VERIFIER_LEN),
        ..credential()
    };
    let b = encode_body(&longest).unwrap();
    assert_eq!(decode_body::<LocalCredentialBody>(&b).unwrap(), longest);
    refused(&[
        LocalCredentialBody {
            credential_id: vec![0xC1; 15],
            ..credential()
        },
        LocalCredentialBody {
            credential_id: vec![0; 16],
            ..credential()
        },
        LocalCredentialBody {
            principal_id: vec![0xA1; 15],
            ..credential()
        },
        LocalCredentialBody {
            principal_id: vec![0; 16],
            ..credential()
        },
        LocalCredentialBody {
            realm_id: vec![0x71; 15],
            ..credential()
        },
        LocalCredentialBody {
            realm_id: vec![0; 16],
            ..credential()
        },
        LocalCredentialBody {
            verifier: String::new(),
            ..credential()
        },
        LocalCredentialBody {
            verifier: "v".repeat(MAX_VERIFIER_LEN + 1),
            ..credential()
        },
        LocalCredentialBody {
            generation: 0,
            ..credential()
        },
        LocalCredentialBody {
            state: 0,
            ..credential()
        },
        LocalCredentialBody {
            state: 4,
            ..credential()
        },
    ]);
    // R4: field 2 before field 1 is not the canonical encoding
    let canonical = encode_body(&credential()).unwrap();
    let mut swapped = canonical.clone();
    swapped[..18].copy_from_slice(&[[0x12, 16].as_slice(), &[0xA1; 16]].concat());
    swapped[18..36].copy_from_slice(&[[0x0a, 16].as_slice(), &[0xC1; 16]].concat());
    assert_ne!(swapped, canonical);
    assert!(decode_body::<LocalCredentialBody>(&swapped).is_err());
}

/// PRESERVE: a ProductRealm round-trips in each state. DENY: a realm of 15 bytes or all zero, state 0 or 3, and a
/// non-canonical encoding (R4).
#[test]
fn s118_product_realm_is_decoded_strictly() {
    for state in [REALM_ACTIVE, REALM_DISABLED] {
        let r = ProductRealmBody { state, ..realm() };
        let b = encode_body(&r).unwrap();
        assert_eq!(decode_body::<ProductRealmBody>(&b).unwrap(), r);
    }
    refused(&[
        ProductRealmBody {
            realm_id: vec![0x71; 15],
            ..realm()
        },
        ProductRealmBody {
            realm_id: vec![0; 16],
            ..realm()
        },
        ProductRealmBody {
            state: 0,
            ..realm()
        },
        ProductRealmBody {
            state: 3,
            ..realm()
        },
    ]);
    let canonical = encode_body(&realm()).unwrap();
    let mut swapped = vec![0x10, 1, 0x0a, 16];
    swapped.extend([0x71; 16]);
    assert_ne!(swapped, canonical);
    assert!(decode_body::<ProductRealmBody>(&swapped).is_err());
}

/// DENY: the verifier is in no `Debug` form of a LocalCredential body (text, hex or byte list), and the body is
/// never-emit (SEAM-18 INV-TEL-07). PRESERVE: the non-secret fields still show, so the check is not vacuous.
#[test]
fn s118_local_credential_debug_never_names_the_verifier() {
    let r = credential();
    assert!(nv_stx_telemetry::scope::debug_names_none_of(
        &r,
        PHC.as_bytes()
    ));
    // the salt and hash parts alone are not shown either
    for part in PHC.split('$').filter(|p| p.len() > 8) {
        assert!(nv_stx_telemetry::scope::debug_names_none_of(
            &r,
            part.as_bytes()
        ));
    }
    let shown = format!("{r:?}");
    assert!(
        shown.contains("generation: 1") && shown.contains("state: 1"),
        "{shown}"
    );
}
