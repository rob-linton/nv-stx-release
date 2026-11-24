//! S6.21 3f(i) B, slice B1: the `OBJECT_META_SEALED` TLV (0x000C) in record framing v1 (SEAM-04 §3.9, §3.11; the
//! SEAM-05 owner's condition B(1), the XO's "older binaries refuse it"). The crypto (K_meta, seal, open) is storage's
//! CP-011 module and its tests; this file pins the format rules: flags, bounds, where the TLV may sit, the AAD, and the
//! refusal of an older reader.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_format::record::*;

/// The SEAM-02 §3.11 codes SEAM-04 §3.10 lists for v1 readers (test registry only; production uses SEAM-02's).
struct V1Codes;

impl ReprRegistry for V1Codes {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        version == 1
            && match field {
                ReprField::Compression => [0x0101, 0x0102].contains(&code),
                ReprField::Encryption => [0x0201, 0x0202].contains(&code),
                ReprField::Chunking => [0x0301, 0x0302].contains(&code),
            }
    }
}

/// The type under test, spelled as a literal so the older-reader build (no `object-meta`) names it too.
const SEALED: u16 = 0x000C;

fn tlv(typ: u16, flags: u16, value: Vec<u8>) -> Tlv {
    Tlv { typ, flags, value }
}

/// PROFILE_CONTEXT with trust_class 1 and zero reserved bytes (§3.9).
fn profile_context() -> Tlv {
    let mut pc = vec![0x55; 40];
    pc[24..32].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    tlv(TLV_PROFILE_CONTEXT, TLV_CRITICAL | TLV_IN_AAD, pc)
}

/// An encrypted (AES-256-GCM v1) data-chunk header with CP-011's envelope TLVs, `wrapped` bytes of WRAPPED_DEK.
fn encrypted(wrapped: usize) -> RecordHeaderV1 {
    let mut aead = vec![0xA3; 32];
    aead[28..].fill(0);
    RecordHeaderV1 {
        required_features: REQ_ENCRYPTED,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: 0x0301,
        chunking_version: 1,
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression_code: COMPRESSION_NONE,
        compression_version: 1,
        encryption_code: 0x0202,
        encryption_version: 1,
        tenant: [0x11; 16],
        namespace: [0x22; 16],
        security_domain: [0x44; 16],
        record_id: [0x66; 16],
        allocation_id: [0x77; 16],
        allocation_generation: 3,
        segment_generation: 4,
        logical_length: 8,
        stored_length: 8,
        check_block_size: 4096,
        record_sequence: 1,
        staging_lease_id: [0x88; 16],
        tlvs: vec![
            profile_context(),
            tlv(TLV_KEY_CONTEXT, TLV_CRITICAL | TLV_IN_AAD, vec![0x2C; 40]),
            tlv(TLV_AEAD_PARAMS, TLV_CRITICAL, aead),
            tlv(TLV_WRAPPED_DEK, TLV_CRITICAL, vec![0x7D; wrapped]),
        ],
    }
}

/// The same header, unencrypted (no envelope TLVs, encryption `none`).
#[cfg(feature = "object-meta")]
fn raw() -> RecordHeaderV1 {
    let mut h = encrypted(72);
    h.required_features = 0;
    h.encryption_code = ENCRYPTION_NONE;
    h.tlvs.truncate(1);
    h
}

fn encode(h: &RecordHeaderV1) -> Result<(Vec<u8>, u32), nv_stx_format::FormatError> {
    encode_record_prefix(h, &[0], &V1Codes)
}

#[cfg(not(feature = "object-meta"))]
/// Re-closes the prefix CRC of an encoded prefix (bytes 184..188, over the prefix with the field zeroed; §3.8).
fn reclose_crc(b: &mut [u8]) {
    b[184..188].fill(0);
    let c = nv_stx_format::crc32c::crc32c(b);
    b[184..188].copy_from_slice(&c.to_le_bytes());
}

#[cfg(not(feature = "object-meta"))]
/// The byte offset of the first TLV of type `typ` in an encoded prefix (the TLV walk of §3.8).
fn tlv_offset(b: &[u8], typ: u16) -> usize {
    // total_header_len: u32 at 12..16, after the magic, header_format_version and fixed_header_len (§3.8)
    let total = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
    let mut at = FIXED_HEADER_LEN;
    while at < total {
        let t = u16::from_le_bytes([b[at], b[at + 1]]);
        if t == typ {
            return at;
        }
        let len = u32::from_le_bytes(b[at + 4..at + 8].try_into().unwrap()) as usize;
        at += 8 + len.next_multiple_of(8);
    }
    panic!("no TLV {typ:#06x}");
}

/// s621_3f_sealed (XO: "older binaries refuse it"). DENY, the older reader: a build without `object-meta` (every
/// reader before 0x000C was assigned runs the same unknown-critical rule, record.rs `check_tlvs`) refuses a record that
/// carries the sealed TLV, on encode and, from CRC-valid stored bytes, on decode: `PF_FORMAT_UNSUPPORTED` with the
/// unknown-critical-TLV reason, never ignored. PRESERVE: the same bytes with the TLV non-critical decode (the
/// unknown-non-critical rule), so the refusal is the critical bit's.
#[cfg(not(feature = "object-meta"))]
#[test]
fn s621_3f_sealed_an_older_reader_refuses_the_sealed_tlv_as_unknown_critical() {
    let mut h = encrypted(72);
    h.tlvs.push(tlv(SEALED, TLV_CRITICAL, vec![0x5E; 300]));
    let e = encode(&h).unwrap_err();
    assert_eq!(
        e,
        nv_stx_format::FormatError::Unsupported("unknown critical TLV")
    );
    // stored bytes: written non-critical (accepted), then the critical bit set and the CRC re-closed
    let mut soft = encrypted(72);
    soft.tlvs.push(tlv(SEALED, 0, vec![0x5E; 300]));
    let (mut b, _) = encode(&soft).unwrap();
    let back = decode_record_prefix(&b, &V1Codes, DecodeOptions::default()).unwrap();
    assert_eq!(
        back.header, soft,
        "PRESERVE: unknown non-critical is ignored"
    );
    let at = tlv_offset(&b, SEALED);
    b[at + 2..at + 4].copy_from_slice(&TLV_CRITICAL.to_le_bytes());
    reclose_crc(&mut b);
    let e = decode_record_prefix(&b, &V1Codes, DecodeOptions::default()).unwrap_err();
    assert_eq!(
        e,
        nv_stx_format::FormatError::Unsupported("unknown critical TLV")
    );
    assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED");
}

#[cfg(feature = "object-meta")]
mod with_feature {
    use super::*;

    /// A named one-field change of a header.
    type HeaderEdit<'a> = (&'a str, &'a dyn Fn(&mut RecordHeaderV1));
    use nv_stx_format::object_meta::{TLV_CHUNK_LINK, TLV_OBJECT_META};
    use nv_stx_format::object_meta_sealed::{
        MAX_OBJECT_META_SEALED_LEN, MAX_SEALED_META_PLAINTEXT, SEALED_OVERHEAD,
        TLV_OBJECT_META_SEALED, WRAPPED_DEK_BUDGET, object_meta_sealed_aad_into, split_value,
    };

    fn sealed(len: usize) -> Tlv {
        tlv(SEALED, TLV_CRITICAL, vec![0x5E; len])
    }

    fn refused(h: &RecordHeaderV1, why: &str) {
        match encode(h) {
            Ok(_) => panic!("{why}: encoded, not refused"),
            Err(e) => assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED", "{why}: {e:?}"),
        }
    }

    /// The type is the next free §3.9 code, 0x000C, and the bounds are the header budget's.
    #[test]
    fn s621_3f_sealed_type_code_and_bounds() {
        assert_eq!(TLV_OBJECT_META_SEALED, SEALED);
        assert_eq!(SEALED_OVERHEAD, 28);
        assert_eq!(MAX_OBJECT_META_SEALED_LEN, 7336);
        assert_eq!(MAX_SEALED_META_PLAINTEXT, 7308);
        assert_eq!(WRAPPED_DEK_BUDGET, 512);
        let v = vec![7u8; 100];
        let p = split_value(&v).unwrap();
        assert_eq!(
            (p.nonce.len(), p.ciphertext.len(), p.tag.len()),
            (12, 72, 16)
        );
        assert!(split_value(&v[..28]).is_err());
        assert!(split_value(&vec![0; MAX_OBJECT_META_SEALED_LEN + 1]).is_err());
    }

    /// ALLOW: an encrypted data record with one sealed TLV (critical, not IN_AAD) round-trips, at the smallest value and
    /// at the worst case beside a [`WRAPPED_DEK_BUDGET`]-byte WRAPPED_DEK, inside the 8,192-byte header. DENY
    /// (`PF_FORMAT_UNSUPPORTED`): wrong flags, a value too short or over the bound, a duplicate, a non-data record,
    /// an unencrypted record, one encrypted but missing an envelope TLV, beside a plain OBJECT_META or a CHUNK_LINK, and
    /// a plain OBJECT_META on an encrypted record (the SEAM-05 owner's B(1): the sealed form is the only one there).
    #[test]
    fn s621_3f_sealed_format_validity() {
        let mut h = encrypted(72);
        h.tlvs.push(sealed(SEALED_OVERHEAD + 1));
        let (b, _) = encode(&h).unwrap();
        let back = decode_record_prefix(&b, &V1Codes, DecodeOptions::default()).unwrap();
        assert_eq!(back.header, h);
        // the worst case fits the header
        let mut worst = encrypted(WRAPPED_DEK_BUDGET);
        worst.tlvs.push(sealed(MAX_OBJECT_META_SEALED_LEN));
        let (b, _) = encode(&worst).unwrap();
        assert!(b.len() <= MAX_TOTAL_HEADER_LEN + 8, "{}", b.len());
        assert_eq!(
            decode_record_prefix(&b, &V1Codes, DecodeOptions::default())
                .unwrap()
                .header,
            worst
        );

        for (why, t) in [
            (
                "in the AAD",
                tlv(SEALED, TLV_CRITICAL | TLV_IN_AAD, vec![1; 64]),
            ),
            ("not critical", tlv(SEALED, 0, vec![1; 64])),
            ("short", sealed(SEALED_OVERHEAD)),
            ("over", sealed(MAX_OBJECT_META_SEALED_LEN + 1)),
        ] {
            let mut b = encrypted(72);
            b.tlvs.push(t);
            refused(&b, why);
        }
        let mut dup = h.clone();
        dup.tlvs.push(sealed(64));
        refused(&dup, "duplicate");
        let mut page = h.clone();
        page.kind = RecordKind::ManifestPage;
        let mut binding = vec![0u8; 32];
        binding[..16].fill(0x3C);
        page.tlvs.push(tlv(
            TLV_MANIFEST_BINDING,
            TLV_CRITICAL | TLV_IN_AAD,
            binding,
        ));
        refused(&page, "on a manifest page");
        let mut plain = raw();
        plain.tlvs.push(sealed(64));
        refused(&plain, "on an unencrypted record");
        for missing in [TLV_KEY_CONTEXT, TLV_AEAD_PARAMS, TLV_WRAPPED_DEK] {
            let mut m = h.clone();
            m.tlvs.retain(|t| t.typ != missing);
            refused(&m, &format!("encrypted without {missing:#06x}"));
        }
        let meta = || tlv(TLV_OBJECT_META, TLV_CRITICAL | TLV_IN_AAD, vec![1; 200]);
        let mut both = h.clone();
        both.tlvs.push(meta());
        refused(&both, "beside a plain OBJECT_META");
        let mut link = h.clone();
        link.tlvs
            .push(tlv(TLV_CHUNK_LINK, TLV_CRITICAL | TLV_IN_AAD, vec![1; 48]));
        refused(&link, "beside a CHUNK_LINK");
        let mut plain_on_sealed = encrypted(72);
        plain_on_sealed.tlvs.push(meta());
        refused(&plain_on_sealed, "plain OBJECT_META on an encrypted record");
        // PRESERVE: a plain OBJECT_META on an unencrypted record is still the raw carrier's form (the refusals above
        // are the sealed rules', not a blanket one); its value rules are the codec's, so the length bound is enough here
        let mut raw_carrier = raw();
        raw_carrier.tlvs.push(meta());
        encode(&raw_carrier).unwrap();
    }

    /// The AAD is `record_aad_into(header)` ‖ 0x000C (LE) ‖ the KEY_CONTEXT value; adding the sealed TLV leaves both the
    /// record AAD and its own AAD unchanged (it is not IN_AAD); another record ID or tenant changes it; an unencrypted
    /// record has none.
    #[test]
    fn s621_3f_sealed_aad_binds_the_record_and_its_key_context() {
        let h = encrypted(72);
        let mut rec = Vec::new();
        record_aad_into(&h, &mut rec).unwrap();
        let mut aad = Vec::new();
        object_meta_sealed_aad_into(&h, &mut aad).unwrap();
        let mut want = rec.clone();
        want.extend_from_slice(&[0x0C, 0x00]);
        want.extend_from_slice(&[0x2C; 40]);
        assert_eq!(aad, want);
        let mut with = h.clone();
        with.tlvs.push(sealed(64));
        let mut rec2 = Vec::new();
        record_aad_into(&with, &mut rec2).unwrap();
        assert_eq!(rec2, rec, "the sealed TLV is not in the record AAD");
        let mut aad2 = Vec::new();
        object_meta_sealed_aad_into(&with, &mut aad2).unwrap();
        assert_eq!(aad2, aad);
        let edits: [HeaderEdit<'_>; 4] = [
            ("record_id", &|h| h.record_id[0] ^= 1),
            ("tenant", &|h| h.tenant[15] ^= 1),
            ("logical_length", &|h| h.logical_length += 1),
            ("key_context", &|h| h.tlvs[1].value[39] ^= 1),
        ];
        for (why, edit) in edits {
            let mut o = h.clone();
            edit(&mut o);
            let mut a = Vec::new();
            object_meta_sealed_aad_into(&o, &mut a).unwrap();
            assert_ne!(a, aad, "{why}");
        }
        assert_eq!(
            object_meta_sealed_aad_into(&raw(), &mut aad)
                .unwrap_err()
                .code(),
            "PF_FORMAT_UNSUPPORTED"
        );
    }
}
