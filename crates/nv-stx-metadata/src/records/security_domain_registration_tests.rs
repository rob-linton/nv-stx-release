#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::super::namespace_security_profile::ProfileRefBody;
use super::super::publication::{decode_body, encode_body};
use super::*;
use crate::error::MdCodecError;
use std::path::PathBuf;
use std::str::FromStr;

use nv_stx_types::ProfileRef;
use nv_stx_types::id::KeyAuthorityId;

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/security-domain-registration-bodies/v1")
        .join(name);
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn sd(b: u8) -> SecurityDomainId {
    SecurityDomainId::from_bytes([b; 16]).unwrap()
}

/// The value `registered-v1.hex` lays (tools/fixture-ref/md_sdr_body.py), built here independently.
fn parts() -> RegistrationParts {
    RegistrationParts {
        security_domain: sd(0x0C),
        suite: ReprTag {
            code: 0x0202,
            version: 1,
        },
        key_authority: KeyAuthorityRef {
            authority: KeyAuthorityId::from_bytes([0x62; 16]).unwrap(),
            custody: ProfileRef {
                id: nv_stx_types::ProfileId::from_str("kms-custody-dedicated-dpu").unwrap(),
                version: 1,
            },
            transport: ProfileRef {
                id: nv_stx_types::ProfileId::from_str("hybrid-kms").unwrap(),
                version: 1,
            },
        },
        kms_member: KmsMemberId::from_bytes([0x6D; 16]).unwrap(),
        registered_by: PrincipalId::from_bytes([0x70; 16]).unwrap(),
        registered_at_ms: 1_795_000_000_000,
    }
}

fn malformed<T: core::fmt::Debug>(r: Result<T, MdCodecError>) {
    assert!(
        matches!(r, Err(MdCodecError::ValueMalformed(_))),
        "expected MD_VALUE_MALFORMED, got {r:?}"
    );
}

/// [C5] golden: the independent encoder's bytes decode to the built value, re-encode byte for byte, and read back every
/// typed field.
#[test]
fn s410b2_golden_registration_round_trips_byte_for_byte() {
    let bytes = fixture("registered-v1.hex");
    let built = SecurityDomainRegistration::new(&parts());
    assert_eq!(
        encode_registration(sd(0x0C), &built).unwrap(),
        bytes,
        "the Rust encoder lays the reference bytes"
    );
    let got = decode_registration(sd(0x0C), &bytes).unwrap();
    assert_eq!(got, built);
    assert_eq!(got.security_domain().unwrap(), sd(0x0C));
    assert_eq!(got.suite().unwrap(), parts().suite);
    assert_eq!(got.key_authority_ref().unwrap(), parts().key_authority);
    assert_eq!(got.kms_member().unwrap(), parts().kms_member);
    assert_eq!(got.registered_by().unwrap(), parts().registered_by);
    assert_eq!(got.revision, 1);
}

/// (nv-stx's condition 3) DENY: a body naming another security domain than its key is refused on read and on write;
/// PRESERVE: the same body under its own key passes both.
#[test]
fn s410b2_a_key_and_body_security_domain_mismatch_is_refused_on_read_and_write() {
    let bytes = fixture("registered-v1.hex");
    let body = SecurityDomainRegistration::new(&parts());
    malformed(decode_registration(sd(0x0D), &bytes));
    malformed(encode_registration(sd(0x0D), &body));
    decode_registration(sd(0x0C), &bytes).unwrap();
    encode_registration(sd(0x0C), &body).unwrap();
}

/// (nv-stx's condition 4) DENY: suite 0x0000, none (0x0201), 0x0200, another family's code, a code above 0xFFFF,
/// version 0 and a version above 0xFFFF, at the encoder and at the decoder; PRESERVE: 0x0202 v1 and 0x0203 v0xFFFF.
#[test]
fn s410b2_suite_none_zero_and_out_of_range_are_refused_both_ways() {
    let with = |code: u32, version: u32| SecurityDomainRegistration {
        suite_code: code,
        suite_version: version,
        ..SecurityDomainRegistration::new(&parts())
    };
    for (code, version) in [
        (0x0000, 1),
        (0x0201, 1),
        (0x0200, 1),
        (0x0102, 1),
        (0x1_0202, 1),
        (0x0202, 0),
        (0x0202, 0x1_0000),
    ] {
        let b = with(code, version);
        malformed(encode_body(&b));
        malformed(decode_body::<SecurityDomainRegistration>(
            &prost::Message::encode_to_vec(&b),
        ));
    }
    for (code, version) in [(0x0202, 1), (0x0203, 0xFFFF)] {
        let b = with(code, version);
        let bytes = encode_body(&b).unwrap();
        assert_eq!(
            decode_body::<SecurityDomainRegistration>(&bytes).unwrap(),
            b
        );
    }
}

/// [C5] DENY: every required field absent or zero is refused, never defaulted (nv-stx's condition 1: no key authority
/// is invented): a zero or short ID, no key authority, a key authority without custody or transport, a zero time, a zero
/// revision; and trailing or unknown bytes (R4).
#[test]
fn s410b2_absent_zero_and_trailing_fields_are_refused() {
    let base = SecurityDomainRegistration::new(&parts());
    let cases: Vec<SecurityDomainRegistration> = vec![
        SecurityDomainRegistration {
            security_domain_id: vec![0; 16],
            ..base.clone()
        },
        SecurityDomainRegistration {
            security_domain_id: vec![0x0C; 15],
            ..base.clone()
        },
        SecurityDomainRegistration {
            key_authority: None,
            ..base.clone()
        },
        SecurityDomainRegistration {
            key_authority: Some(KeyAuthorityRefBody {
                custody: None,
                ..base.key_authority.clone().unwrap()
            }),
            ..base.clone()
        },
        SecurityDomainRegistration {
            key_authority: Some(KeyAuthorityRefBody {
                transport: None,
                ..base.key_authority.clone().unwrap()
            }),
            ..base.clone()
        },
        SecurityDomainRegistration {
            key_authority: Some(KeyAuthorityRefBody {
                authority: vec![0; 16],
                ..base.key_authority.clone().unwrap()
            }),
            ..base.clone()
        },
        SecurityDomainRegistration {
            key_authority: Some(KeyAuthorityRefBody {
                custody: Some(ProfileRefBody {
                    id: "Not A Profile".into(),
                    version: 1,
                }),
                ..base.key_authority.clone().unwrap()
            }),
            ..base.clone()
        },
        SecurityDomainRegistration {
            kms_member_id: Vec::new(),
            ..base.clone()
        },
        SecurityDomainRegistration {
            registered_by: vec![0; 16],
            ..base.clone()
        },
        SecurityDomainRegistration {
            registered_at_ms: 0,
            ..base.clone()
        },
        SecurityDomainRegistration {
            revision: 0,
            ..base.clone()
        },
    ];
    for b in cases {
        malformed(encode_body(&b));
        malformed(decode_body::<SecurityDomainRegistration>(
            &prost::Message::encode_to_vec(&b),
        ));
    }
    // R4: trailing bytes (an unknown field 99) are refused, never stripped
    let mut bytes = fixture("registered-v1.hex");
    bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
    malformed(decode_registration(sd(0x0C), &bytes));
}

/// (nv-stx3's SEAM-17 ruling Q5 (b); b2-1 review M1) `same_registration` compares the security domain and the suite
/// only: a retry by another principal, at another time, after a KMS leader change (another member) or naming the
/// authority again is the same registration; another suite code or version, or another security domain, is not.
#[test]
fn s410b2_same_registration_is_the_domain_and_suite_only() {
    let a = SecurityDomainRegistration::new(&parts());
    for retry in [
        SecurityDomainRegistration {
            registered_by: vec![0x71; 16],
            registered_at_ms: a.registered_at_ms + 5_000,
            ..a.clone()
        },
        SecurityDomainRegistration {
            kms_member_id: vec![0x6E; 16],
            ..a.clone()
        },
        SecurityDomainRegistration {
            key_authority: Some(KeyAuthorityRefBody {
                authority: vec![0x63; 16],
                ..a.key_authority.clone().unwrap()
            }),
            ..a.clone()
        },
    ] {
        assert!(a.same_registration(&retry));
    }
    for other in [
        SecurityDomainRegistration {
            suite_code: 0x0203,
            ..a.clone()
        },
        SecurityDomainRegistration {
            suite_version: a.suite_version + 1,
            ..a.clone()
        },
        SecurityDomainRegistration {
            security_domain_id: vec![0x0D; 16],
            ..a.clone()
        },
    ] {
        assert!(!a.same_registration(&other));
    }
}

/// The forwarded dispatch body: ALLOW a canonical forward; DENY an absent op body or assertion, an over-long one, and
/// trailing bytes.
#[test]
fn s410b2_forward_decodes_canonical_bodies_only() {
    let f = RegistrationForward {
        op_body: vec![1; 20],
        assertion: vec![2; 300],
        kms_audit_index: 7,
    };
    let bytes = prost::Message::encode_to_vec(&f);
    assert_eq!(decode_forward(&bytes).unwrap(), f);
    for bad in [
        RegistrationForward {
            op_body: Vec::new(),
            ..f.clone()
        },
        RegistrationForward {
            assertion: Vec::new(),
            ..f.clone()
        },
        RegistrationForward {
            op_body: vec![1; MAX_OP_BODY + 1],
            ..f.clone()
        },
        RegistrationForward {
            assertion: vec![2; MAX_ASSERTION + 1],
            ..f.clone()
        },
    ] {
        malformed(decode_forward(&prost::Message::encode_to_vec(&bad)));
    }
    let mut trailing = bytes;
    trailing.extend_from_slice(&[0x98, 0x06, 0x01]);
    malformed(decode_forward(&trailing));
}
