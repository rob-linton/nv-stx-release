//! CT-DM-07 (SEAM-02 §10, the `nv-stx-types` half): representation decode.
//!
//! - Code `0x0000` in any family position decodes to `MissingRepresentation` (§3.11: "decoding it ⇒
//!   `MissingRepresentation`").
//! - A well-formed but unregistered code is `UnknownRepresentation` wherever a selection or suite admits it
//!   (INV-DM-43).
//! - The `none` codes are never admitted as a codec or a suite: "none" is the explicit `Selection::None` /
//!   `EncryptionSummary::None` variant (§3.10, §3.13), encoded as its own tag 0x0001.
//!
//! The bytes are written out by hand from the §3.16 rule ("`code` u16 then `version` u16, big-endian, no struct
//! header"). The record-level half, "envelope required iff encryption != `0x0201`", is SEAM-04's `nv-stx-format`
//! record check (INV-PF-05) and is not repeated here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::id::{PackageId, ReleaseId};
use nv_stx_types::repr::{
    CHUNKING_RAW_FRAMING, COMPRESSION_LZ4, COMPRESSION_NONE, ENCRYPTION_AES_256_GCM,
    ENCRYPTION_NONE, LZ4_BLOCK,
};
use nv_stx_types::{
    ArtifactDigest, CodecSelection, DomainError, EncryptionSummary, ProviderRef, ReprTag,
};

fn decode(bytes: &[u8]) -> Result<ReprTag, DomainError> {
    let mut r = Reader::new(bytes);
    let t = ReprTag::decode(&mut r)?;
    r.finish()?;
    Ok(t)
}

fn provider() -> ProviderRef {
    ProviderRef {
        package: PackageId::from_bytes([1; 16]).unwrap(),
        release: ReleaseId::from_bytes([2; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([3; 32]),
    }
}

#[test]
fn ct_dm_07_code_zero_is_missing_in_every_position() {
    // 0x0000 with any version: missing, never `none` and never an unknown code.
    for version in [0x0000_u16, 0x0001, 0xFFFF] {
        let [hi, lo] = version.to_be_bytes();
        assert_eq!(
            decode(&[0x00, 0x00, hi, lo]),
            Err(DomainError::MissingRepresentation),
            "version {version:#06x}"
        );
    }
}

#[test]
fn ct_dm_07_a_registered_tag_round_trips_byte_exactly() {
    // PRESERVE: lz4 version 1 is 0x0102 0x0001 on the wire and decodes back to itself.
    let bytes = [0x01, 0x02, 0x00, 0x01];
    let t = decode(&bytes).unwrap();
    assert_eq!(
        t,
        ReprTag {
            code: COMPRESSION_LZ4,
            version: LZ4_BLOCK
        }
    );
    let mut w = Writer::new();
    t.encode(&mut w);
    assert_eq!(w.into_bytes(), bytes);
}

#[test]
fn ct_dm_07_unregistered_codes_are_unknown_where_admitted() {
    // A first-party compression code with no §3.11 row decodes as a tag but is never a codec.
    let t = decode(&[0x01, 0x05, 0x00, 0x01]).unwrap();
    assert_eq!(
        CodecSelection::new(provider(), t).unwrap_err(),
        DomainError::UnknownRepresentation { code: 0x0105 }
    );
    // An unregistered encryption code is never a payload suite.
    let t = ReprTag {
        code: 0x0204,
        version: 1,
    };
    assert_eq!(
        EncryptionSummary::encrypted(t).unwrap_err(),
        DomainError::UnknownRepresentation { code: 0x0204 }
    );
    // PRESERVE: the registered codes are admitted.
    let lz4 = ReprTag {
        code: COMPRESSION_LZ4,
        version: LZ4_BLOCK,
    };
    assert!(CodecSelection::new(provider(), lz4).is_ok());
    let gcm = ReprTag {
        code: ENCRYPTION_AES_256_GCM,
        version: 1,
    };
    assert!(EncryptionSummary::encrypted(gcm).is_ok());
}

#[test]
fn ct_dm_07_none_codes_are_never_a_selection_and_none_is_explicit() {
    let none = |code| ReprTag { code, version: 1 };
    assert_eq!(
        CodecSelection::new(provider(), none(COMPRESSION_NONE)).unwrap_err(),
        DomainError::UnknownRepresentation {
            code: COMPRESSION_NONE
        }
    );
    assert_eq!(
        EncryptionSummary::encrypted(none(ENCRYPTION_NONE)).unwrap_err(),
        DomainError::UnknownRepresentation {
            code: ENCRYPTION_NONE
        }
    );
    assert!(!none(CHUNKING_RAW_FRAMING).is_selectable_chunking());
    // "none" is its own variant with its own tag: 0x0001, then nothing.
    let mut w = Writer::new();
    EncryptionSummary::None.encode(&mut w);
    assert_eq!(w.into_bytes(), [0x00, 0x01]);
}
