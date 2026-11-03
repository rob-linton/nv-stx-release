//! CT-MD-04 body half, SEAM-03 0.21 §3.6.11 R17: the S3Credential `0x08` body (`S3CredentialBody`, `0x030C`) and its
//! key (`S3CredentialKey`, `access_key_id:esc`).
//!
//! - **Golden.** `schemas/records/md/fixtures/s3-credential-bodies/v1/cases.hex` is laid by
//!   `tools/fixture-ref/md_s3_credential.py`, which writes the protobuf wire format itself.
//!   - Every `ok` case decodes to the value built here (independently of the reference) and re-encodes byte for byte,
//!     also through `Record`.
//!   - Every negative is `MD_VALUE_MALFORMED` (R1, R2, R4, R17).
//! - **Key.** `S3CredentialKey` encodes the SEAM-14 §3.8 form and refuses any other tail with `MD_KEY_MALFORMED`; the key
//!   is the §3.4.4 `access_key_id:esc` layout the family registry validates.
//! - **Self key (R17).** A body names the key it is stored under (`Record::self_key`, `Record::self_key_in`); a body
//!   under another credential's key is told apart.
//! - **Registry:** `key-layout.v1.toml` lists exactly this schema for `0x08`, as the `Record` constants say.
//! - **Non-vacuity:** the case counts are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{FAMILY_S3_CREDENTIAL, NamespaceKey, Record, S3CredentialKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::credential::{
    CredentialKind, CredentialState, Restriction, S3CredentialBody, SealedSecret,
};
use nv_stx_metadata::records::publication::{decode_body, encode_body};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, TenantId};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Case {
    name: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let text = std::fs::read_to_string(
        root().join("schemas/records/md/fixtures/s3-credential-bodies/v1/cases.hex"),
    )
    .unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let (mut name, mut message, mut expect, mut hex) = (None, None, None, String::new());
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("# name: ") {
                name = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# message: ") {
                message = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# expect: ") {
                expect = Some(v.to_string());
            } else if !line.starts_with('#') && line != "-" {
                hex.push_str(line.trim());
            }
        }
        assert_eq!(message.as_deref(), Some("S3CredentialBody"));
        let expect = expect.unwrap();
        assert!(expect == "ok" || expect == "MD_VALUE_MALFORMED", "{expect}");
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        out.push(Case {
            name: name.unwrap(),
            ok: expect == "ok",
            bytes,
        });
    }
    out
}

const AKID: &[u8] = b"NXAB2345CDEFGH67IJKL";
const CREATED: u64 = 1_793_000_000_000;

/// The reference's BASE body, built here from the R17 field list (not from the reference).
fn base() -> S3CredentialBody {
    S3CredentialBody {
        credential_id: vec![0x43; 16],
        access_key_id: AKID.to_vec(),
        principal_id: vec![0x50; 16],
        kind: CredentialKind::Permanent as i32,
        restriction: None,
        sealed_secret: Some(SealedSecret {
            key_id: 3,
            nonce: vec![0xA1; 12],
            ciphertext: vec![0xA2; 30],
            tag: vec![0xA3; 16],
        }),
        state: CredentialState::Active as i32,
        credential_generation: 1,
        created_at_ms: CREATED,
        expires_at_ms: None,
    }
}

fn restricted(buckets: &[u8], actions: &[&str]) -> S3CredentialBody {
    S3CredentialBody {
        restriction: Some(Restriction {
            buckets: buckets.iter().map(|b| vec![*b; 16]).collect(),
            actions: actions.iter().map(|a| (*a).to_string()).collect(),
        }),
        ..base()
    }
}

fn want(name: &str) -> S3CredentialBody {
    match name {
        "minimal" => base(),
        "restricted" => restricted(&[0x42, 0x44], &["s3:GetObject", "s3:PutObject"]),
        "restricted-buckets-only" => restricted(&[0x42], &[]),
        "restricted-actions-only" => restricted(&[], &["s3:ListBucket"]),
        "with-expiry" => S3CredentialBody {
            expires_at_ms: Some(CREATED + 86_400_000),
            ..base()
        },
        "state-disabled" => S3CredentialBody {
            state: CredentialState::Disabled as i32,
            ..base()
        },
        "state-revoked" => S3CredentialBody {
            state: CredentialState::Revoked as i32,
            credential_generation: 7,
            ..base()
        },
        "state-expired" => S3CredentialBody {
            state: CredentialState::Expired as i32,
            expires_at_ms: Some(CREATED + 1),
            ..base()
        },
        "key-id-zero" => {
            let mut b = base();
            b.sealed_secret.as_mut().unwrap().key_id = 0;
            b
        }
        n => panic!("{n}: no expected value for this ok case"),
    }
}

fn code(e: impl Into<NvStxError>) -> nv_stx_errors::ErrorCode {
    e.into().code()
}

#[test]
fn ct_md_04_s3_credential_bodies_golden() {
    let all = cases();
    let (ok, bad): (Vec<_>, Vec<_>) = all.iter().partition(|c| c.ok);
    assert_eq!((ok.len(), bad.len()), (9, 41), "case set changed");
    for c in &all {
        if c.ok {
            let got: S3CredentialBody =
                decode_body(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
            assert_eq!(got, want(&c.name), "{}", c.name);
            assert_eq!(encode_body(&got).unwrap(), c.bytes, "{}: re-encode", c.name);
            let mut out = Vec::new();
            Record::encode_body(&got, &mut out).unwrap();
            assert_eq!(out, c.bytes, "{}", c.name);
            assert_eq!(
                <S3CredentialBody as Record>::decode_body(&out, 1).unwrap(),
                got
            );
        } else {
            let err = decode_body::<S3CredentialBody>(&c.bytes).expect_err(&c.name);
            assert_eq!(code(err), md::MD_VALUE_MALFORMED, "{}", c.name);
            let err = <S3CredentialBody as Record>::decode_body(&c.bytes, 1).expect_err(&c.name);
            assert_eq!(err.code(), md::MD_VALUE_MALFORMED, "{}", c.name);
        }
    }
}

#[test]
fn writers_refuse_what_readers_refuse() {
    // PRESERVE: the base body is written
    encode_body(&base()).unwrap();
    // DENY: a writer never stores a body that breaks R17 (one rule each)
    let breaks = [
        S3CredentialBody {
            kind: CredentialKind::Temporary as i32,
            ..base()
        },
        S3CredentialBody {
            sealed_secret: None,
            ..base()
        },
        S3CredentialBody {
            expires_at_ms: Some(CREATED),
            ..base()
        },
        S3CredentialBody {
            access_key_id: b"NXAB2345CDEFGH67IJK".to_vec(),
            ..base()
        },
        restricted(&[], &[]),
        restricted(&[0x42, 0x42], &[]),
        restricted(&[], &["mgmt:bad name"]),
    ];
    for b in &breaks {
        assert_eq!(code(encode_body(b).unwrap_err()), md::MD_VALUE_MALFORMED);
        let mut out = Vec::new();
        assert!(Record::encode_body(b, &mut out).is_err() && out.is_empty());
    }
    // the R17 limit is 64 each (SEAM-14 §3.8): 64 distinct buckets and 64 distinct actions are accepted
    let names: Vec<String> = (0..64).map(|i| format!("s3:A{i}")).collect();
    let max = S3CredentialBody {
        restriction: Some(Restriction {
            buckets: (1..=64u8).map(|i| vec![i; 16]).collect(),
            actions: names,
        }),
        ..base()
    };
    let bytes = encode_body(&max).unwrap();
    assert_eq!(decode_body::<S3CredentialBody>(&bytes).unwrap(), max);
}

fn ns(tenant: u8, namespace: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([tenant; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
    }
}

#[test]
fn s3_credential_key_both_halves() {
    let n = ns(0x11, 0x22);
    // PRESERVE: the SEAM-14 §3.8 form encodes as the §3.4.4 `access_key_id:esc` layout
    let key = S3CredentialKey {
        access_key_id: AKID.to_vec(),
    }
    .encode_in(&n)
    .unwrap();
    let mut want = KeyBuf::namespace(&[0x11; 16], &[0x22; 16], FAMILY_S3_CREDENTIAL).unwrap();
    want.esc(AKID);
    assert_eq!(key, want.finish().unwrap());
    assert_eq!(validate_key(&key).unwrap().1.name, "S3Credential");
    // DENY: 19 bytes, lowercase, another prefix, a digit outside base32, 21 bytes
    for bad in [
        &b"NXAB2345CDEFGH67IJK"[..],
        b"NXab2345CDEFGH67IJKL",
        b"NYAB2345CDEFGH67IJKL",
        b"NXAB1345CDEFGH67IJKL",
        b"NXAB2345CDEFGH67IJKLM",
        b"",
    ] {
        let err = S3CredentialKey {
            access_key_id: bad.to_vec(),
        }
        .encode_in(&n)
        .unwrap_err();
        assert_eq!(err.code(), md::MD_KEY_MALFORMED);
    }
    // Debug shows the length only
    let text = format!(
        "{:?}",
        S3CredentialKey {
            access_key_id: AKID.to_vec()
        }
    );
    assert!(!text.contains("NXAB"), "{text}");
}

#[test]
fn r17_a_body_names_the_key_it_is_stored_under() {
    let n = ns(0x11, 0x22);
    let body = base();
    let own = S3CredentialKey {
        access_key_id: AKID.to_vec(),
    };
    let other = S3CredentialKey {
        access_key_id: b"NXZZ2345CDEFGH67IJKL".to_vec(),
    };
    // PRESERVE: the self key is the key the body's own access_key_id forms, by both routes
    assert_eq!(body.self_key().unwrap(), Some(own.clone()));
    assert_eq!(
        body.self_key_in(&n).unwrap(),
        Some(own.encode_in(&n).unwrap())
    );
    // DENY: under another credential's key, or another namespace's, the comparison a store makes fails
    assert_ne!(
        body.self_key_in(&n).unwrap(),
        Some(other.encode_in(&n).unwrap())
    );
    assert_ne!(
        body.self_key_in(&n).unwrap(),
        Some(own.encode_in(&ns(0x11, 0x23)).unwrap())
    );
    // DENY: a body whose access_key_id cannot form a key gives no self key
    let bad = S3CredentialBody {
        access_key_id: b"nxab".to_vec(),
        ..base()
    };
    assert_eq!(bad.self_key().unwrap_err().code(), md::MD_VALUE_MALFORMED);
    assert!(bad.self_key_in(&n).is_err());
}

#[test]
fn registry_lists_this_schema() {
    let text =
        std::fs::read_to_string(root().join("schemas/records/md/key-layout.v1.toml")).unwrap();
    let line = text
        .lines()
        .find(|l| {
            l.contains("domain = \"namespace\"")
                && l.contains(&format!("tag = 0x{FAMILY_S3_CREDENTIAL:02X},"))
        })
        .unwrap();
    let entry = format!(
        "schemas = [{{ id = 0x{:04X}, version = 1, file = \"s3-credential.v1.proto\", message = \"S3CredentialBody\" }}]",
        <S3CredentialBody as Record>::SCHEMA_ID
    );
    assert!(line.contains(&entry), "{line}");
    assert_eq!(<S3CredentialBody as Record>::SCHEMA_VERSION, 1);
    assert_eq!(<S3CredentialBody as Record>::FAMILY, 0x08);
}
