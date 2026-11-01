//! CT-DM-29 (INV-DM-42; SEAM-02 0.9): the DM-CBE variant codes of `VersionKind`, `PublicVersionId` and
//! `PublicVersionSelector` (§3.4), and the `ActionId` grammar and encoding (§3.13c; SEAM-14 CT-AUZ-60, INV-AUZ-61).
//! The expected bytes are written out by hand from the §3.4 table (variant code big-endian, then the 16 token bytes of
//! the §3.16 example generation, whose bytes come from an independent Python base32 decode, as in CT-DM-06). They are
//! not produced by this crate's encoder.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_types::action::ACTION_ID_MAX;
use nv_stx_types::id::InternalGenerationId;
use nv_stx_types::{
    ActionId, Cbe, DomainError, NameKind, PublicVersionId, PublicVersionSelector, VersionKind,
    VersionToken,
};

const GEN: [u8; 16] = [
    0x0d, 0x37, 0x47, 0x34, 0xdf, 0x61, 0xa9, 0x22, 0x8d, 0x0b, 0x07, 0xa1, 0x78, 0x0f, 0x2c, 0xcc,
];

fn token() -> VersionToken {
    VersionToken::of(InternalGenerationId::from_bytes(GEN).unwrap())
}

fn with(code: [u8; 2], tail: &[u8]) -> Vec<u8> {
    let mut v = code.to_vec();
    v.extend_from_slice(tail);
    v
}

fn decode<T: Cbe>(b: &[u8]) -> Result<T, DomainError> {
    T::from_cbe_slice(b)
}

#[test]
fn ct_dm_29_version_kind_codes() {
    // PRESERVE: the hand-written §3.4 bytes, both ways
    for (k, b) in [
        (VersionKind::Object, [0x00, 0x01]),
        (VersionKind::DeleteMarker, [0x00, 0x02]),
    ] {
        assert_eq!(k.to_cbe_vec(), b);
        assert_eq!(decode::<VersionKind>(&b).unwrap(), k);
    }
    // DENY: code 0, the first unlisted code, truncation and trailing bytes
    for bad in [
        &[0x00, 0x00][..],
        &[0x00, 0x03],
        &[0x00],
        &[0x00, 0x01, 0x00],
    ] {
        assert!(decode::<VersionKind>(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn ct_dm_29_public_version_id_codes() {
    let versioned = with([0x00, 0x02], &GEN);
    // PRESERVE
    assert_eq!(PublicVersionId::Null.to_cbe_vec(), [0x00, 0x01]);
    assert_eq!(PublicVersionId::Versioned(token()).to_cbe_vec(), versioned);
    assert_eq!(
        decode::<PublicVersionId>(&[0x00, 0x01]).unwrap(),
        PublicVersionId::Null
    );
    assert_eq!(
        decode::<PublicVersionId>(&versioned).unwrap(),
        PublicVersionId::Versioned(token())
    );
    // DENY: code 0, an unlisted code, a truncated token, an all-zero token, trailing bytes
    assert_eq!(
        decode::<PublicVersionId>(&[0x00, 0x00]),
        Err(DomainError::MalformedEncoding)
    );
    assert_eq!(
        decode::<PublicVersionId>(&[0x00, 0x03]),
        Err(DomainError::MalformedEncoding)
    );
    assert!(decode::<PublicVersionId>(&versioned[..17]).is_err());
    assert_eq!(
        decode::<PublicVersionId>(&with([0x00, 0x02], &[0; 16])),
        Err(DomainError::InvalidId)
    );
    assert!(decode::<PublicVersionId>(&with([0x00, 0x01], &[0x00])).is_err());
}

#[test]
fn ct_dm_29_selector_codes_and_one_spelling_of_null() {
    let id = with([0x00, 0x03], &GEN);
    // PRESERVE
    for (s, b) in [
        (PublicVersionSelector::Current, vec![0x00, 0x01]),
        (PublicVersionSelector::Null, vec![0x00, 0x02]),
        (PublicVersionSelector::Id(token()), id.clone()),
    ] {
        assert_eq!(s.to_cbe_vec(), b);
        assert_eq!(decode::<PublicVersionSelector>(&b).unwrap(), s);
    }
    // DENY: code 0, the first unlisted code, an all-zero token under Id, truncation, trailing bytes
    assert_eq!(
        decode::<PublicVersionSelector>(&[0x00, 0x00]),
        Err(DomainError::MalformedEncoding)
    );
    assert_eq!(
        decode::<PublicVersionSelector>(&[0x00, 0x04]),
        Err(DomainError::MalformedEncoding)
    );
    assert_eq!(
        decode::<PublicVersionSelector>(&with([0x00, 0x03], &[0; 16])),
        Err(DomainError::InvalidId)
    );
    assert!(decode::<PublicVersionSelector>(&id[..10]).is_err());
    assert!(decode::<PublicVersionSelector>(&with([0x00, 0x02], &[0x00])).is_err());
    // `Null` has one encoding: the only selector bytes that decode to `Null` are 00 02
    assert_ne!(
        PublicVersionSelector::Null.to_cbe_vec(),
        PublicVersionSelector::Id(token()).to_cbe_vec()
    );
}

fn refused(s: &str) -> bool {
    s.parse::<ActionId>()
        == Err(DomainError::InvalidName {
            kind: NameKind::ActionId,
        })
}

#[test]
fn ct_dm_29_action_id_grammar() {
    // PRESERVE: real spellings from the seams, and the 128-byte bound itself: the longest plane (`console`, 7 bytes)
    // plus `:` plus the longest name (120 bytes) is exactly 128
    let long = format!("console:{}", "a".repeat(120));
    assert_eq!(long.len(), ACTION_ID_MAX);
    for ok in [
        "s3:GetObject",
        "mgmt:system.plugin_installations.create",
        "console:devices.approve",
        "nvstx:derived.create",
        "dev:x",
        long.as_str(),
    ] {
        let a: ActionId = ok.parse().unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        assert_eq!(a.as_str(), ok);
        assert_eq!(a.to_string(), ok);
        assert_eq!(decode::<ActionId>(&a.to_cbe_vec()).unwrap(), a);
        assert_eq!(serde_json::to_string(&a).unwrap(), format!("\"{ok}\""));
        assert_eq!(
            serde_json::from_str::<ActionId>(&format!("\"{ok}\"")).unwrap(),
            a
        );
    }
    let a: ActionId = "mgmt:tenants.create".parse().unwrap();
    assert_eq!((a.plane(), a.name()), ("mgmt", "tenants.create"));
    // DENY: retired and unknown planes, empty parts, colons, dots, characters, length
    // a 121-byte name: 129 bytes in all, past both bounds; and a 121-byte name under a short plane
    let too_long = format!("console:{}", "a".repeat(121));
    let long_name = format!("s3:{}", "a".repeat(121));
    assert!(refused(&long_name));
    for bad in [
        "node:x",
        "recovery:x",
        "foo:x",
        "S3:GetObject",
        "s3:",
        ":x",
        "s3",
        "s3:a:b",
        "s3:a..b",
        "s3:.a",
        "s3:a.",
        "s3:a b",
        "s3:a*",
        "s3:a-b",
        "s3:é",
        too_long.as_str(),
    ] {
        assert!(refused(bad), "{bad} must be refused");
    }
    assert!(serde_json::from_str::<ActionId>("\"node:x\"").is_err());
}

#[test]
fn ct_dm_29_action_id_encoding_bounds() {
    // DM-CBE: 2-byte length then the bytes; the hand-written form of `dev:x`
    let a: ActionId = "dev:x".parse().unwrap();
    assert_eq!(a.to_cbe_vec(), [0x00, 0x05, b'd', b'e', b'v', b':', b'x']);
    // DENY: a declared length of 129 (bytes present), invalid UTF-8, a valid length carrying a refused text,
    // truncation and trailing bytes
    let mut over = vec![0x00, 0x81];
    over.extend_from_slice(format!("mgmt:{}", "a".repeat(124)).as_bytes());
    assert_eq!(over.len(), 2 + 129);
    assert!(decode::<ActionId>(&over).is_err());
    assert!(decode::<ActionId>(&[0x00, 0x03, b's', b'3', 0xff]).is_err());
    let node = [0x00, 0x06, b'n', b'o', b'd', b'e', b':', b'x'];
    assert!(decode::<ActionId>(&node).is_err());
    assert!(decode::<ActionId>(&[0x00, 0x05, b'd', b'e', b'v']).is_err());
    assert!(decode::<ActionId>(&[0x00, 0x05, b'd', b'e', b'v', b':', b'x', 0x00]).is_err());
}
