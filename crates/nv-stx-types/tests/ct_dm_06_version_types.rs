//! CT-DM-06 (version resolution inputs: unit and compile-fail halves) and the DM slice 4 value types: `VersionSeq`,
//! `PublicVersionId`, `PublicVersionSelector`, `VersionKind` (SEAM-02 §3.4), `ByteRange` (§3.5) and `CredentialRef`
//! (§3.6). Golden bytes come from an independent Python reference (Crockford base32 decode of the §3.16 example, and
//! `struct.pack('>Q…')`), recorded in the verification manifest; they are not derived from this crate's codec.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_types::id::{CredentialId, InternalGenerationId};
use nv_stx_types::{
    ByteRange, Cbe, CredentialRef, DomainError, Generation, PublicVersionId, PublicVersionSelector,
    VersionKind, VersionToken,
};

/// The §3.16 JSON example `"10d6x3k9qv1n4h8t2r7m5w0yb6c"`: `1` plus the digits of the generation
/// `gn_0d6x3k9qv1n4h8t2r7m5w0yb6c`, whose bytes Python's base32 decode gives as below.
const EXAMPLE: &str = "10d6x3k9qv1n4h8t2r7m5w0yb6c";
const EXAMPLE_GEN: [u8; 16] = [
    0x0d, 0x37, 0x47, 0x34, 0xdf, 0x61, 0xa9, 0x22, 0x8d, 0x0b, 0x07, 0xa1, 0x78, 0x0f, 0x2c, 0xcc,
];

#[test]
fn ct_dm_06_public_version_id_text_is_one_plus_the_generation_digits() {
    let v: PublicVersionId = EXAMPLE.parse().unwrap();
    let PublicVersionId::Versioned(token) = v else {
        panic!("{v:?}")
    };
    assert_eq!(token.generation().as_bytes(), &EXAMPLE_GEN);
    assert_eq!(v.to_string(), EXAMPLE);
    assert_eq!(EXAMPLE.len(), 27);
    // the same generation's canonical ID text carries the same 26 digits
    let g = InternalGenerationId::from_bytes(EXAMPLE_GEN).unwrap();
    assert_eq!(g.to_text(), format!("gn_{}", &EXAMPLE[1..]));
    assert_eq!(
        PublicVersionId::Versioned(VersionToken::of(g)).to_string(),
        EXAMPLE
    );
    // null
    assert_eq!(
        "null".parse::<PublicVersionId>().unwrap(),
        PublicVersionId::Null
    );
    assert_eq!(PublicVersionId::Null.to_string(), "null");
}

#[test]
fn ct_dm_06_non_canonical_version_ids_are_refused() {
    let upper = EXAMPLE.to_uppercase();
    let short = &EXAMPLE[..26];
    let long = format!("{EXAMPLE}0");
    let lead2 = format!("2{}", &EXAMPLE[1..]);
    let top_digit = format!("18{}", &EXAMPLE[2..]); // first digit above 7: more than 128 bits
    let letter_i = format!("{}i", &EXAMPLE[..26]); // `i` is not a Crockford digit
    let prefixed = format!("gn_{}", &EXAMPLE[1..]);
    for bad in [
        upper.as_str(),
        short,
        long.as_str(),
        lead2.as_str(),
        top_digit.as_str(),
        letter_i.as_str(),
        prefixed.as_str(),
        "Null",
        "NULL",
        "",
        "1",
    ] {
        assert_eq!(
            bad.parse::<PublicVersionId>(),
            Err(DomainError::NonCanonicalText),
            "{bad:?}"
        );
    }
    // the all-zero generation is not an identifier
    let zero = format!("1{}", "0".repeat(26));
    assert_eq!(zero.parse::<PublicVersionId>(), Err(DomainError::InvalidId));
}

#[test]
fn ct_dm_06_version_id_json_is_its_text_from_borrowed_and_owned_input() {
    let v: PublicVersionId = EXAMPLE.parse().unwrap();
    let json = serde_json::to_string(&v).unwrap();
    assert_eq!(json, format!("\"{EXAMPLE}\""));
    // borrowed (from_str), owned (from_reader, from_value) and escaped input all decode
    assert_eq!(serde_json::from_str::<PublicVersionId>(&json).unwrap(), v);
    assert_eq!(
        serde_json::from_reader::<_, PublicVersionId>(json.as_bytes()).unwrap(),
        v
    );
    assert_eq!(
        serde_json::from_value::<PublicVersionId>(serde_json::Value::String(EXAMPLE.into()))
            .unwrap(),
        v
    );
    assert_eq!(
        serde_json::from_str::<PublicVersionId>("\"n\\u0075ll\"").unwrap(),
        PublicVersionId::Null
    );
    // non-canonical text is refused, and the error does not echo the input
    let err = serde_json::from_str::<PublicVersionId>("\"1SECRETLOOKINGTOKEN\"")
        .unwrap_err()
        .to_string();
    assert!(!err.contains("SECRETLOOKING"), "{err}");
    assert!(serde_json::from_str::<PublicVersionId>("42").is_err());
}

#[test]
fn ct_dm_06_selector_from_the_version_id_parameter() {
    assert_eq!(
        PublicVersionSelector::from_version_id_param(None).unwrap(),
        PublicVersionSelector::Current
    );
    assert_eq!(
        PublicVersionSelector::from_version_id_param(Some("null")).unwrap(),
        PublicVersionSelector::Null
    );
    let s = PublicVersionSelector::from_version_id_param(Some(EXAMPLE)).unwrap();
    let PublicVersionId::Versioned(token) = EXAMPLE.parse::<PublicVersionId>().unwrap() else {
        panic!("the example is versioned")
    };
    assert_eq!(s, PublicVersionSelector::Id(token));
    // SEAM-02 INV-DM-42: since 0.9 `Id` carries a `VersionToken`, so `Id(Null)` cannot even be written; `null` is only `Null`
    assert_eq!(
        PublicVersionSelector::from_version_id_param(Some("latest")),
        Err(DomainError::NonCanonicalText)
    );
}

#[test]
fn version_kind_is_object_or_delete_marker() {
    assert_ne!(VersionKind::Object, VersionKind::DeleteMarker);
}

#[test]
fn byte_range_is_checked_and_narrowing_never_widens() {
    assert!(ByteRange::new(5, 4).is_none());
    let empty = ByteRange::new(7, 7).unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(ByteRange::from_start_len(u64::MAX, 1).is_none());
    assert_eq!(
        ByteRange::from_start_len(u64::MAX, 0),
        ByteRange::new(u64::MAX, u64::MAX)
    );
    let r = ByteRange::from_start_len(16, 4080).unwrap();
    assert_eq!((r.start(), r.end_exclusive(), r.len()), (16, 4096, 4080));
    let outer = ByteRange::new(0, 8192).unwrap();
    assert!(r.is_within(&outer));
    assert!(r.is_within(&r));
    assert!(!outer.is_within(&r));
    assert!(!ByteRange::new(4000, 8200).unwrap().is_within(&outer));
}

#[test]
fn byte_range_dm_cbe_is_16_bytes_and_refuses_an_inverted_range() {
    let r = ByteRange::new(0x10, 0x1000).unwrap();
    let golden = [0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0x10, 0];
    assert_eq!(r.to_cbe_vec(), golden);
    assert_eq!(ByteRange::from_cbe_slice(&golden).unwrap(), r);
    let mut inverted = [0u8; 16];
    inverted[7] = 2;
    inverted[15] = 1;
    assert_eq!(
        ByteRange::from_cbe_slice(&inverted),
        Err(DomainError::MalformedEncoding)
    );
    let mut trailing = golden.to_vec();
    trailing.push(0);
    assert!(ByteRange::from_cbe_slice(&trailing).is_err());
    assert!(ByteRange::from_cbe_slice(&golden[..15]).is_err());
}

#[test]
fn credential_ref_dm_cbe_is_24_bytes() {
    let id_bytes = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];
    let c = CredentialRef {
        id: CredentialId::from_bytes(id_bytes).unwrap(),
        generation: Generation::new(42).unwrap(),
    };
    // python3: (bytes.fromhex("0123456789abcdef0011223344556677") + struct.pack('>Q', 42)).hex()
    let golden: Vec<u8> = id_bytes
        .iter()
        .copied()
        .chain([0, 0, 0, 0, 0, 0, 0, 0x2a])
        .collect();
    assert_eq!(c.to_cbe_vec(), golden);
    assert_eq!(golden.len(), 24);
    assert_eq!(CredentialRef::from_cbe_slice(&golden).unwrap(), c);
    // a zero ID or a zero generation is refused, never defaulted
    let mut zero_id = golden.clone();
    zero_id[..16].fill(0);
    assert!(CredentialRef::from_cbe_slice(&zero_id).is_err());
    let mut zero_gen = golden.clone();
    zero_gen[16..].fill(0);
    assert!(CredentialRef::from_cbe_slice(&zero_gen).is_err());
}
