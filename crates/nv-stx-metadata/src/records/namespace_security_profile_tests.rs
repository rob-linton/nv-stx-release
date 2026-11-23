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
    NamespaceSecurityProfile::new(2, Some(e), MetadataValueProtection::None)
}

/// `b` as a profile written before field 16 (S4.15 MV-b): the protection absent.
fn legacy(mut b: NamespaceSecurityProfile) -> NamespaceSecurityProfile {
    b.metadata_value_protection = None;
    b
}

const NONE: MetadataValueProtection = MetadataValueProtection::None;

#[test]
fn golden_selected_decodes_to_the_built_value_and_re_encodes_byte_for_byte() {
    // a pre-field body (S4.15 MV-b): decoded and re-encoded, its bytes are unchanged and it reads as none
    let bytes = fixture("selected-v2.hex");
    let built = legacy(NamespaceSecurityProfile::new(
        2,
        Some(selected_default([0x0C; 16])),
        NONE,
    ));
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
fn golden_none_v1_is_the_pre_field_namespace_creation_body() {
    // S4.15 MV-b: the creation body written before field 16 keeps its canonical bytes and reads as protection none
    let bytes = fixture("none-v1.hex");
    let initial = legacy(NamespaceSecurityProfile::initial_none());
    assert_eq!(encode_body(&initial).unwrap(), bytes);
    let got: NamespaceSecurityProfile = decode_body(&bytes).unwrap();
    assert_eq!(got, initial);
    assert_eq!(got.metadata_value_protection, None);
    assert_eq!(got.value_protection_selection().unwrap(), NONE);
    let none = (EncryptionDefault::None, None);
    assert_eq!(got.encryption_default().unwrap(), none);
}

/// S4.15 MV-b: the namespace-creation body now carries the protection explicitly (0x01 none, 0x02 sealed); each
/// golden decodes to the built value, re-encodes byte for byte, and differs from the pre-field body only by field 16.
#[test]
fn golden_protection_none_and_sealed_round_trip() {
    let pre = fixture("none-v1.hex");
    for (name, p, code) in [
        ("mvp-none-v1.hex", NONE, 0x01u8),
        ("mvp-sealed-v1.hex", MetadataValueProtection::Sealed, 0x02),
    ] {
        let bytes = fixture(name);
        let built = NamespaceSecurityProfile::initial(p);
        assert_eq!(encode_body(&built).unwrap(), bytes, "{name}");
        let got: NamespaceSecurityProfile = decode_body(&bytes).unwrap();
        assert_eq!(got, built, "{name}");
        assert_eq!(got.value_protection_selection().unwrap(), p, "{name}");
        // field 16, varint: tag bytes 0x80 0x01, then the code
        let mut want = pre.clone();
        want.extend_from_slice(&[0x80, 0x01, code]);
        assert_eq!(bytes, want, "{name}");
    }
    assert_eq!(
        NamespaceSecurityProfile::initial_none(),
        NamespaceSecurityProfile::initial(NONE)
    );
}

/// S4.15 MV-b, DENY: a present protection of 0 or an unknown code is refused at decode (`MD_VALUE_MALFORMED`), never
/// read as none, on the golden bytes and on the writer's path.
#[test]
fn deny_protection_zero_or_unknown_is_refused() {
    for name in ["mvp-zero-v1.hex", "mvp-unknown-v1.hex"] {
        let r: Result<NamespaceSecurityProfile, _> = decode_body(&fixture(name));
        assert!(
            matches!(r, Err(MdCodecError::ValueMalformed(_))),
            "{name}: {r:?}"
        );
    }
    for code in [0u32, 3, 0xFF, 0x101, u32::MAX] {
        let mut b = NamespaceSecurityProfile::initial_none();
        b.metadata_value_protection = Some(code);
        assert!(refused(&b), "{code:#x}");
        assert!(b.value_protection_selection().is_err(), "{code:#x}");
    }
}

#[test]
fn an_absent_encryption_message_is_explicit_none() {
    let b = NamespaceSecurityProfile::new(3, None, NONE);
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
    assert!(refused(&NamespaceSecurityProfile::new(2, Some(half), NONE)));
}

#[test]
fn deny_version_zero_or_no_defaults_is_refused() {
    assert!(refused(&NamespaceSecurityProfile::new(0, None, NONE)));
    let no_defaults = NamespaceSecurityProfile {
        profile_version: 1,
        defaults: None,
        metadata_value_protection: Some(1),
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

/// S4.10b2-2: a forwarded selected default may name no key authority (CP-019 fills it from the namespace's 0xC3
/// registration), and only the forward may. ALLOW: the forward decodes (both forms) and `requested` answers no key
/// authority with every other field; bound with `with_key_authority`, the row decodes to exactly that authority. DENY:
/// a stored row without it (the record's decoder stays strict), a forward with a present but malformed one, and a
/// forward without it that breaks any other rule.
#[test]
fn s410b22_only_a_forward_may_omit_the_key_authority() {
    use prost::Message;
    let sel = selected_default([0x0C; 16]);
    let mut open = sel.clone();
    open.key_authority = None;
    let fwd = decode_encryption_default(&open.encode_to_vec()).unwrap();
    assert_eq!(fwd, open);
    let both = DefaultsUpdate {
        encryption: open.clone(),
        compression: Some(CompressionDefaultBody::of(&Selection::None)),
        dedup: None,
    };
    assert_eq!(decode_defaults_update(&both.encode()).unwrap(), both);
    let r = fwd.requested().unwrap().expect("selected");
    assert_eq!(r.key_authority, None);
    assert_eq!(r.security_domain.as_bytes(), &[0x0C; 16]);
    assert_eq!(r.settings_digest, [0x5E; 32]);
    // explicit none is no request
    assert_eq!(none_encryption().requested().unwrap(), None);
    // the stored row: refused without it, and exactly the bound one with it
    assert!(refused(&NamespaceSecurityProfile::new(
        2,
        Some(open.clone()),
        NONE
    )));
    assert!(open.selection().is_err(), "the record's own decode");
    let ka = sel
        .key_authority
        .as_ref()
        .unwrap()
        .key_authority_ref()
        .unwrap();
    let bound = open.clone().with_key_authority(&ka);
    assert_eq!(bound, sel);
    let row = NamespaceSecurityProfile::new(2, Some(bound), NONE);
    let round: NamespaceSecurityProfile = decode_body(&encode_body(&row).unwrap()).unwrap();
    let (EncryptionDefault::Selected(p), _) = round.encryption_default().unwrap() else {
        panic!("selected")
    };
    assert_eq!(p.key_authority, ka);
    // DENY: a present key authority is still checked in full on the forward
    let malformed = |b: &EncryptionDefaultBody| {
        matches!(
            decode_encryption_default(&b.encode_to_vec()),
            Err(MdCodecError::ValueMalformed(_))
        )
    };
    let mut bad_ka = sel.clone();
    bad_ka.key_authority.as_mut().unwrap().custody = None;
    assert!(malformed(&bad_ka));
    let mut zero_ka = sel;
    zero_ka.key_authority.as_mut().unwrap().authority = vec![0; 16];
    assert!(malformed(&zero_ka));
    // DENY: without it, every other rule still holds
    let mut no_sd = open.clone();
    no_sd.security_domain_id.clear();
    assert!(malformed(&no_sd));
    let mut bad_suite = open;
    bad_suite.suite_code = 0x0280;
    assert!(malformed(&bad_suite));
}

/// S4.8 task 3: the built-in CP-010 compression default as a body (the value the `compression-builtin-v2.hex` and
/// `update-compression-builtin.hex` fixtures lay by hand).
fn builtin_compression() -> CompressionDefaultBody {
    CompressionDefaultBody::of(&Selection::Selected(
        CodecSelection::new(
            nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
            nv_stx_types::profile::BUILTIN_CP010_CODEC,
        )
        .unwrap(),
    ))
}

fn none_encryption() -> EncryptionDefaultBody {
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..EncryptionDefaultBody::default()
    }
}

/// S4.8 task 3 ALLOW: field 2 decodes to the built-in selection and re-encodes byte for byte against the independent
/// encoder; a body written before the field (every earlier fixture) reads as compression none.
#[test]
fn s48_golden_compression_default_round_trips_and_pre_field_bodies_read_none() {
    let bytes = fixture("compression-builtin-v2.hex");
    let built = NamespaceSecurityProfile::new(2, Some(none_encryption()), NONE)
        .with_compression(Some(builtin_compression()));
    let got: NamespaceSecurityProfile = decode_body(&bytes).unwrap();
    assert_eq!(got, built);
    assert_eq!(encode_body(&built).unwrap(), bytes);
    let Selection::Selected(c) = got.compression_default().unwrap() else {
        panic!("a selected compression default decoded as none")
    };
    assert_eq!(c.provider(), &nv_stx_types::profile::BUILTIN_CP010_PROVIDER);
    assert_eq!(c.codec(), nv_stx_types::profile::BUILTIN_CP010_CODEC);
    for name in ["none-v1.hex", "selected-v2.hex", "mvp-none-v1.hex"] {
        let got: NamespaceSecurityProfile = decode_body(&fixture(name)).unwrap();
        assert_eq!(
            got.compression_default().unwrap(),
            Selection::None,
            "{name}"
        );
    }
    // an explicit none is written as kind 1 and reads as none
    let none = NamespaceSecurityProfile::new(2, Some(none_encryption()), NONE)
        .with_compression(Some(CompressionDefaultBody::of(&Selection::None)));
    let back: NamespaceSecurityProfile = decode_body(&encode_body(&none).unwrap()).unwrap();
    assert_eq!(back.compression_default().unwrap(), Selection::None);
}

/// S4.8 task 3 DENY: every compression default the rules refuse fails the record on both paths (never read as none):
/// kind 0 and an unknown kind, a none with selection fields, a selected default without its provider or with a
/// zero ID, and a codec SEAM-02 does not admit (lz4 version 4, compression `none` 0x0101 as a "codec").
#[test]
fn s48_a_refused_compression_default_fails_the_record() {
    let edits: [fn(&mut CompressionDefaultBody); 7] = [
        |c| c.kind = 0,
        |c| c.kind = 3,
        |c| {
            c.kind = COMPRESSION_KIND_NONE;
        },
        |c| c.provider = None,
        |c| c.provider.as_mut().unwrap().package = vec![0; 16],
        |c| c.codec_version = 4,
        |c| {
            c.codec_code = 0x0101;
            c.codec_version = 1;
        },
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut c = builtin_compression();
        edit(&mut c);
        let p = NamespaceSecurityProfile::new(2, Some(none_encryption()), NONE)
            .with_compression(Some(c));
        assert!(refused(&p), "edit {i}");
    }
}

/// S4.8 task 3: the forwarded update's two forms. ALLOW: the fixture laid by the independent encoder decodes to the
/// built-in selection and [`DefaultsUpdate::encode`] lays the same bytes; an update naming no compression is the
/// encryption default's own encoding, byte for byte (the form before the field). DENY: a NamespaceDefaults naming one
/// field only, a non-canonical body, garbage, and a refused compression default.
#[test]
fn s48_a_forwarded_defaults_update_decodes_only_in_its_two_forms() {
    use prost::Message;
    let bytes = fixture("update-compression-builtin.hex");
    let want = DefaultsUpdate {
        encryption: none_encryption(),
        compression: Some(builtin_compression()),
        dedup: None,
    };
    assert_eq!(decode_defaults_update(&bytes).unwrap(), want);
    assert_eq!(want.encode(), bytes);
    let legacy = DefaultsUpdate::from(none_encryption());
    assert_eq!(legacy.encode(), none_encryption().encode_to_vec());
    assert_eq!(decode_defaults_update(&legacy.encode()).unwrap(), legacy);
    let malformed = |b: &[u8]| {
        matches!(
            decode_defaults_update(b),
            Err(MdCodecError::ValueMalformed(_))
        )
    };
    let only = |e: Option<EncryptionDefaultBody>, c: Option<CompressionDefaultBody>| {
        NamespaceDefaults {
            encryption: e,
            compression: c,
            dedup: None,
        }
        .encode_to_vec()
    };
    assert!(malformed(&only(Some(none_encryption()), None)));
    assert!(malformed(&only(None, Some(builtin_compression()))));
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(&[0x98, 0x06, 0x01]);
    assert!(malformed(&trailing));
    assert!(malformed(&[0xff, 0xff, 0xff]));
    let mut bad = builtin_compression();
    bad.codec_version = 9;
    assert!(malformed(
        &DefaultsUpdate {
            encryption: none_encryption(),
            compression: Some(bad),
            dedup: None,
        }
        .encode()
    ));
}

/// S4.9 slice 1: the built-in CP-009 dedup default as a body (the value the `dedup-builtin-v2.hex` and
/// `update-dedup-builtin.hex` fixtures lay by hand).
fn builtin_dedup() -> DedupDefaultBody {
    DedupDefaultBody::of(&Selection::Selected(
        DedupSelection::new(
            nv_stx_types::profile::BUILTIN_CP009_PROVIDER,
            nv_stx_types::profile::BUILTIN_CP009_CHUNKING,
        )
        .unwrap(),
    ))
}

/// S4.9 slice 1 ALLOW: field 3 decodes to the built-in selection and re-encodes byte for byte against the independent
/// encoder; every body written before the field (each earlier fixture, the compression one included) reads as dedup
/// none and re-encodes to its own bytes, so adding the field changed no stored body (old bytes unchanged golden).
#[test]
fn s49_golden_dedup_default_round_trips_and_pre_field_bodies_keep_their_bytes() {
    let bytes = fixture("dedup-builtin-v2.hex");
    let built = NamespaceSecurityProfile::new(2, Some(none_encryption()), NONE)
        .with_dedup(Some(builtin_dedup()));
    let got: NamespaceSecurityProfile = decode_body(&bytes).unwrap();
    assert_eq!(got, built);
    assert_eq!(encode_body(&built).unwrap(), bytes);
    let Selection::Selected(d) = got.dedup_default().unwrap() else {
        panic!("a selected dedup default decoded as none")
    };
    assert_eq!(d.provider(), &nv_stx_types::profile::BUILTIN_CP009_PROVIDER);
    assert_eq!(d.chunking(), nv_stx_types::profile::BUILTIN_CP009_CHUNKING);
    assert_eq!(got.compression_default().unwrap(), Selection::None);
    for name in [
        "none-v1.hex",
        "selected-v2.hex",
        "mvp-none-v1.hex",
        "mvp-sealed-v1.hex",
        "compression-builtin-v2.hex",
    ] {
        let old = fixture(name);
        let got: NamespaceSecurityProfile = decode_body(&old).unwrap();
        assert_eq!(got.dedup_default().unwrap(), Selection::None, "{name}");
        assert_eq!(
            got.defaults.as_ref().unwrap().dedup,
            None,
            "{name}: absent stays absent"
        );
        assert_eq!(encode_body(&got).unwrap(), old, "{name}: bytes unchanged");
    }
    // an explicit none is written as kind 1 and reads as none
    let none = NamespaceSecurityProfile::new(2, Some(none_encryption()), NONE)
        .with_dedup(Some(DedupDefaultBody::of(&Selection::None)));
    let back: NamespaceSecurityProfile = decode_body(&encode_body(&none).unwrap()).unwrap();
    assert_eq!(back.dedup_default().unwrap(), Selection::None);
}

/// S4.9 slice 1 DENY: every dedup default the rules refuse fails the record on both paths (never read as none): kind
/// 0 and an unknown kind, a none with selection fields, a selected default without its provider or with a zero ID, an
/// unknown chunking (raw-framing 0x0301, a compression code, an unregistered code) and a chunking version fixed-size
/// does not define (0, i.e. absent, and 2).
#[test]
fn s49_an_unknown_kind_or_chunking_fails_the_record() {
    let edits: [fn(&mut DedupDefaultBody); 10] = [
        |d| d.kind = 0,
        |d| d.kind = 3,
        |d| {
            d.kind = DEDUP_KIND_NONE;
        },
        |d| d.provider = None,
        |d| d.provider.as_mut().unwrap().release = vec![0; 16],
        |d| d.chunking_code = 0x0301,
        |d| d.chunking_code = 0x0102,
        |d| d.chunking_code = 0x03FF,
        |d| d.chunking_version = 0,
        |d| d.chunking_version = 2,
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut d = builtin_dedup();
        edit(&mut d);
        let p = NamespaceSecurityProfile::new(2, Some(none_encryption()), NONE).with_dedup(Some(d));
        assert!(refused(&p), "edit {i}");
    }
}

/// S4.9 slice 1: the forwarded update naming a dedup default. ALLOW: the fixture laid by the independent encoder
/// decodes to the built-in selection with compression unnamed (kept), and [`DefaultsUpdate::encode`] lays the same
/// bytes; an update naming both compression and dedup round-trips. DENY: a refused dedup default, and a
/// NamespaceDefaults naming dedup without its encryption.
#[test]
fn s49_a_forwarded_update_names_dedup_and_keeps_its_rules() {
    use prost::Message;
    let bytes = fixture("update-dedup-builtin.hex");
    let want = DefaultsUpdate {
        encryption: none_encryption(),
        compression: None,
        dedup: Some(builtin_dedup()),
    };
    assert_eq!(decode_defaults_update(&bytes).unwrap(), want);
    assert_eq!(want.encode(), bytes);
    let both = DefaultsUpdate {
        encryption: none_encryption(),
        compression: Some(builtin_compression()),
        dedup: Some(builtin_dedup()),
    };
    assert_eq!(decode_defaults_update(&both.encode()).unwrap(), both);
    let malformed = |b: &[u8]| {
        matches!(
            decode_defaults_update(b),
            Err(MdCodecError::ValueMalformed(_))
        )
    };
    let mut bad = builtin_dedup();
    bad.chunking_code = 0x0301;
    assert!(malformed(
        &DefaultsUpdate {
            encryption: none_encryption(),
            compression: None,
            dedup: Some(bad),
        }
        .encode()
    ));
    assert!(malformed(
        &NamespaceDefaults {
            encryption: None,
            compression: None,
            dedup: Some(builtin_dedup()),
        }
        .encode_to_vec()
    ));
}
