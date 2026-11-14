#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::super::publication::{decode_body, encode_body};
use super::*;
use crate::error::MdCodecError;
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1")
        .join(name);
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn profile_ref(id: &str) -> Option<ProfileRefBody> {
    Some(ProfileRefBody {
        id: id.to_string(),
        version: 1,
    })
}

/// The value the `selected-v2.hex` fixture lays (tools/fixture-ref/md_nsp_body.py), built here independently.
fn selected_default(sd: [u8; 16]) -> EncryptionDefaultBody {
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_SELECTED,
        provider: Some(ProviderRefBody {
            package: vec![0x40; 16],
            release: vec![0x41; 16],
            release_digest: vec![0xD7; 32],
        }),
        suite_code: 0x0202,
        suite_version: 1,
        settings: vec![0xA0],
        settings_digest: vec![0x5E; 32],
        key_authority: Some(KeyAuthorityRefBody {
            authority: vec![0x62; 16],
            custody: profile_ref("kms-custody-dedicated-dpu"),
            transport: profile_ref("hybrid-kms-tls"),
        }),
        security_domain_id: sd.to_vec(),
    }
}

/// Refused by the rules on both paths: `check` (the reader's) and `encode_body` (the writer's).
fn refused(b: &NamespaceSecurityProfile) -> bool {
    matches!(b.check(), Err(MdCodecError::ValueMalformed(_))) && encode_body(b).is_err()
}

/// One edit of a selected default.
type Edit = fn(&mut EncryptionDefaultBody);

/// `selected_default` with `edit` applied, at version 2.
fn edited(edit: Edit) -> NamespaceSecurityProfile {
    let mut e = selected_default([0x0C; 16]);
    edit(&mut e);
    NamespaceSecurityProfile::new(2, Some(e))
}

#[test]
fn golden_selected_decodes_to_the_built_value_and_re_encodes_byte_for_byte() {
    let bytes = fixture("selected-v2.hex");
    let built = NamespaceSecurityProfile::new(2, Some(selected_default([0x0C; 16])));
    let got: NamespaceSecurityProfile = decode_body(&bytes).unwrap();
    assert_eq!(got, built);
    assert_eq!(encode_body(&built).unwrap(), bytes);
    let (d, sd) = got.encryption_default().unwrap();
    let EncryptionDefault::Selected(p) = d else {
        panic!("a selected default decoded as none")
    };
    assert_eq!(p.suite.tag().code, 0x0202);
    let custody = p.key_authority.custody.id.as_str();
    assert_eq!(custody, "kms-custody-dedicated-dpu");
    assert_eq!(sd.unwrap().as_bytes(), &[0x0C; 16]);
}

#[test]
fn golden_none_v1_is_the_namespace_creation_body() {
    let bytes = fixture("none-v1.hex");
    let initial = NamespaceSecurityProfile::initial_none();
    assert_eq!(encode_body(&initial).unwrap(), bytes);
    let got: NamespaceSecurityProfile = decode_body(&bytes).unwrap();
    let none = (EncryptionDefault::None, None);
    assert_eq!(got.encryption_default().unwrap(), none);
}

#[test]
fn an_absent_encryption_message_is_explicit_none() {
    let b = NamespaceSecurityProfile::new(3, None);
    let none = (EncryptionDefault::None, None);
    assert_eq!(b.encryption_default().unwrap(), none);
    let round: NamespaceSecurityProfile = decode_body(&encode_body(&b).unwrap()).unwrap();
    assert_eq!(round, b);
}

#[test]
fn deny_kind_zero_or_unknown_is_refused_never_read_as_none() {
    assert!(refused(&edited(|e| e.kind = 0)));
    assert!(refused(&edited(|e| e.kind = 3)));
    assert!(refused(&edited(|e| e.kind = 255)));
}

#[test]
fn deny_a_selected_default_missing_or_breaking_a_field_is_refused() {
    let cases: [(&str, Edit); 17] = [
        ("no provider", |e| e.provider = None),
        ("no key authority", |e| e.key_authority = None),
        ("no sd", |e| e.security_domain_id = vec![]),
        ("zero sd", |e| e.security_domain_id = vec![0; 16]),
        ("short sd", |e| e.security_domain_id = vec![0x0C; 15]),
        ("suite none 0x0201", |e| e.suite_code = 0x0201),
        ("suite unset", |e| e.suite_code = 0),
        ("third-party suite", |e| e.suite_code = 0x0280),
        ("backup suite", |e| e.suite_code = 0x0203),
        ("suite version > u16", |e| e.suite_version = 0x1_0000),
        // owner pass H1: an absent suite_version reads as 0 in proto3 and is refused, never defaulted
        ("suite version absent (0)", |e| e.suite_version = 0),
        ("suite version 2 (undefined)", |e| e.suite_version = 2),
        ("digest short", |e| e.settings_digest = vec![0x5E; 31]),
        ("settings too long", |e| {
            e.settings = vec![0; MAX_SETTINGS_LEN + 1];
        }),
        ("no custody", |e| {
            e.key_authority.as_mut().unwrap().custody = None;
        }),
        ("bad profile id", |e| {
            e.key_authority.as_mut().unwrap().transport = profile_ref("Not_A_Profile");
        }),
        ("zero package", |e| {
            e.provider.as_mut().unwrap().package = vec![0; 16];
        }),
    ];
    for (name, edit) in cases {
        assert!(refused(&edited(edit)), "{name}");
    }
}

#[test]
fn deny_a_none_default_with_selection_fields_is_refused() {
    assert!(refused(&edited(|e| e.kind = ENCRYPTION_KIND_NONE)));
    let half = EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        security_domain_id: vec![0x0C; 16],
        ..EncryptionDefaultBody::default()
    };
    assert!(refused(&NamespaceSecurityProfile::new(2, Some(half))));
}

#[test]
fn deny_version_zero_or_no_defaults_is_refused() {
    assert!(refused(&NamespaceSecurityProfile::new(0, None)));
    let no_defaults = NamespaceSecurityProfile {
        profile_version: 1,
        defaults: None,
    };
    assert!(refused(&no_defaults));
}

/// KMS 2e (ii-a1), nv-stx5's ask: the forwarded default decodes through this codec. Allow: a selected default and an
/// explicit none decode to themselves. Deny: garbage, a non-canonical encoding (a trailing unknown field, a repeated
/// field), and every default the record's own rules refuse (the same edits `check` refuses, unset kind).
#[test]
fn a_forwarded_default_decodes_only_through_the_record_rules() {
    use prost::Message;
    let sel = selected_default([0x0C; 16]);
    assert_eq!(
        decode_encryption_default(&sel.encode_to_vec()).unwrap(),
        sel
    );
    let none = EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..EncryptionDefaultBody::default()
    };
    assert_eq!(
        decode_encryption_default(&none.encode_to_vec()).unwrap(),
        none
    );
    let malformed = |b: &[u8]| {
        matches!(
            decode_encryption_default(b),
            Err(MdCodecError::ValueMalformed(_))
        )
    };
    assert!(malformed(&[0xff, 0xff, 0xff]));
    // field 99, varint 1: decodes in prost (unknown fields are skipped) but is not canonical
    let mut unknown = sel.encode_to_vec();
    unknown.extend_from_slice(&[0x98, 0x06, 0x01]);
    assert!(malformed(&unknown));
    // kind written twice: the last wins on decode, so the re-encode differs
    let mut twice = vec![0x08, 0x02];
    twice.extend_from_slice(&sel.encode_to_vec());
    assert!(malformed(&twice));
    assert!(malformed(&EncryptionDefaultBody::default().encode_to_vec()));
    let mut no_provider = sel.clone();
    no_provider.provider = None;
    assert!(malformed(&no_provider.encode_to_vec()));
    let mut half_none = none.clone();
    half_none.suite_code = 0x0202;
    assert!(malformed(&half_none.encode_to_vec()));
    let mut no_sd = sel;
    no_sd.security_domain_id.clear();
    assert!(malformed(&no_sd.encode_to_vec()));
}
