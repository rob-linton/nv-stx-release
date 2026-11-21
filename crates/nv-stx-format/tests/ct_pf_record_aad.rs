//! SEAM-04 §3.11: `record_aad_into` against the independent CP-011 reference vectors
//! (`schemas/records/fixtures/ext/cp-011/aes-256-gcm-records.v1.txt`, written by `tools/fixture-ref/cp011_ref.py` with
//! Python's `struct` from the seam text, never with nv-stx code). Each record vector's AAD is read back into a
//! `RecordHeaderV1` at the §3.11 field positions, and the header is encoded again by this crate's builder: the bytes
//! must be identical. A builder that reorders, resizes or omits a field, or orders the TLVs otherwise, differs from the
//! reference. The header then gains everything §3.11 excludes (the physical fields and the TLVs without IN_AAD), and the
//! AAD must not move; changing any included field must move it.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use nv_stx_format::record::{
    AAD_FIXED_LEN, AAD_LABEL, RecordHeaderV1, RecordKind, TLV_AEAD_PARAMS, TLV_CRITICAL,
    TLV_IN_AAD, TLV_WRAPPED_DEK, Tlv, record_aad_into,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-011/aes-256-gcm-records.v1.txt");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `(case, aad)` of every vector in the file.
fn vectors() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut case = None;
    for line in VECTORS.lines() {
        if let Some(v) = line.strip_prefix("case = ") {
            case = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("aad = ") {
            out.push((case.take().unwrap(), hex(v)));
        }
    }
    out
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn id_at(b: &[u8], at: usize) -> [u8; 16] {
    b[at..at + 16].try_into().unwrap()
}

/// The header a reference AAD names, read at the §3.11 positions; physical fields zero.
fn header_of(aad: &[u8]) -> RecordHeaderV1 {
    assert_eq!(&aad[..12], &AAD_LABEL);
    assert_eq!(u16_at(aad, 12), 1, "header_format_version");
    assert_eq!(u16_at(aad, 16), 1, "record_kind: data chunk");
    let mut tlvs = Vec::new();
    let mut at = AAD_FIXED_LEN;
    while at < aad.len() {
        let typ = u16_at(aad, at);
        let len = u32_at(aad, at + 2) as usize;
        tlvs.push(Tlv {
            typ,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: aad[at + 6..at + 6 + len].to_vec(),
        });
        at += 6 + len;
    }
    assert_eq!(at, aad.len());
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: u16_at(aad, 14),
        tenant: id_at(aad, 18),
        namespace: id_at(aad, 34),
        security_domain: id_at(aad, 50),
        record_id: id_at(aad, 66),
        logical_length: u64_at(aad, 82),
        stored_length: u64_at(aad, 90),
        chunking_code: u16_at(aad, 98),
        chunking_version: u16_at(aad, 100),
        compression_code: u16_at(aad, 102),
        compression_version: u16_at(aad, 104),
        encryption_code: u16_at(aad, 106),
        encryption_version: u16_at(aad, 108),
        checksum_code: 1,
        allocation_id: [0; 16],
        allocation_generation: 0,
        segment_generation: 0,
        check_block_size: 0,
        record_sequence: 0,
        staging_lease_id: [0; 16],
        tlvs,
    }
}

fn aad(h: &RecordHeaderV1) -> Vec<u8> {
    let mut out = Vec::new();
    record_aad_into(h, &mut out).unwrap();
    out
}

/// ALLOW (golden): every record vector's AAD, rebuilt from its fields by this crate, equals the reference bytes.
#[test]
fn ct_pf_record_aad_matches_the_independent_reference() {
    let record_vectors: Vec<_> = vectors()
        .into_iter()
        // the engine-limit case's AAD is raw bytes at the engine bound, not a record AAD (the file's header says so)
        .filter(|(case, _)| case != "aad-at-engine-limit")
        .collect();
    assert_eq!(record_vectors.len(), 4, "the file's four record vectors");
    for (case, want) in record_vectors {
        let h = header_of(&want);
        assert_eq!(aad(&h), want, "{case}");
    }
}

/// PRESERVE: what §3.11 leaves out (allocation, generations, sequence, staging lease, block size, TLVs without IN_AAD)
/// never moves the AAD, so relocation and same-profile rewrap keep the ciphertext. DENY: each included field does.
#[test]
fn ct_pf_record_aad_excludes_physical_fields_and_binds_the_rest() {
    let (_, reference) = vectors().into_iter().next().unwrap();
    let base = header_of(&reference);
    let mut physical = base.clone();
    physical.allocation_id = [0xA1; 16];
    physical.allocation_generation = 9;
    physical.segment_generation = 7;
    physical.record_sequence = 5;
    physical.staging_lease_id = [0xA2; 16];
    physical.check_block_size = 4096;
    physical.required_features = 1;
    physical.tlvs.push(Tlv {
        typ: TLV_AEAD_PARAMS,
        flags: TLV_CRITICAL,
        value: vec![3; 32],
    });
    physical.tlvs.push(Tlv {
        typ: TLV_WRAPPED_DEK,
        flags: TLV_CRITICAL,
        value: vec![4; 72],
    });
    assert_eq!(aad(&physical), reference);
    type Change = fn(&mut RecordHeaderV1);
    let changes: [(&str, Change); 8] = [
        ("tenant", |h| h.tenant[0] ^= 1),
        ("namespace", |h| h.namespace[0] ^= 1),
        ("security domain", |h| h.security_domain[0] ^= 1),
        ("record", |h| h.record_id[0] ^= 1),
        ("logical length", |h| h.logical_length += 1),
        ("stored length", |h| h.stored_length += 1),
        ("encryption code", |h| h.encryption_code ^= 1),
        ("key context", |h| h.tlvs[1].value[0] ^= 1),
    ];
    for (name, change) in changes {
        let mut h = base.clone();
        change(&mut h);
        assert_ne!(aad(&h), reference, "{name} is bound into the AAD");
    }
}

/// S4.18 T2-1e-2 golden (the SEAM-04 owner's ruling of 17 November 2026, envelope option (D)): a sealed record split
/// into its backup image (`record_image_v1`, no `WRAPPED_DEK`, no `SEGMENT_BINDING`) and its envelope
/// (`record_envelope_v1`) and rebuilt by `record_from_image_v1` has the reference AAD (the independent oracle: the
/// CP-011 vector's own bytes, never this crate's encoder) and the original's IN_AAD TLVs, with `WRAPPED_DEK` back at
/// its canonical position (ascending TLV type) wherever the writer had put it.
#[test]
fn ct_pf_a_record_rebuilt_from_its_image_and_envelope_has_the_reference_aad() {
    use nv_stx_format::record::{
        TLV_SEGMENT_BINDING, record_envelope_v1, record_from_image_v1, record_image_v1,
    };
    let record_vectors: Vec<_> = vectors()
        .into_iter()
        .filter(|(case, _)| case != "aad-at-engine-limit")
        .collect();
    assert_eq!(record_vectors.len(), 4, "the file's four record vectors");
    let tlv = |typ: u16, value: Vec<u8>| Tlv {
        typ,
        flags: TLV_CRITICAL,
        value,
    };
    for (case, want) in record_vectors {
        let base = header_of(&want);
        let payload: Vec<u8> = (0..base.stored_length).map(|i| (i % 251) as u8).collect();
        let dek = vec![0xD7; 72];
        // the writer's order, and the same record with WRAPPED_DEK written last (after SEGMENT_BINDING)
        for dek_last in [false, true] {
            let mut h = base.clone();
            h.allocation_id = [0xA1; 16];
            h.allocation_generation = 3;
            h.segment_generation = 4;
            h.record_sequence = 9;
            h.staging_lease_id = [0x5E; 16];
            let params: Vec<u8> = [3u8; 28].into_iter().chain([0; 4]).collect();
            h.tlvs.push(tlv(TLV_AEAD_PARAMS, params));
            if !dek_last {
                h.tlvs.push(tlv(TLV_WRAPPED_DEK, dek.clone()));
            }
            h.tlvs.push(tlv(TLV_SEGMENT_BINDING, vec![0xB1; 16]));
            if dek_last {
                h.tlvs.push(tlv(TLV_WRAPPED_DEK, dek.clone()));
            }
            assert_eq!(aad(&h), want, "{case}: harness, the stored record's AAD");
            let image = record_image_v1(&h, &payload).unwrap();
            let env = record_envelope_v1(&h).unwrap().unwrap();
            assert_eq!(
                env,
                dek.as_slice(),
                "{case}: the envelope is the WRAPPED_DEK value"
            );
            let (rebuilt, body) = record_from_image_v1(&image, Some(env)).unwrap();
            assert_eq!(body, payload.as_slice(), "{case}");
            assert_eq!(
                aad(&rebuilt),
                want,
                "{case} (dek_last {dek_last}): the reference AAD"
            );
            let in_aad = |h: &RecordHeaderV1| -> Vec<Tlv> {
                h.tlvs
                    .iter()
                    .filter(|t| t.flags & TLV_IN_AAD != 0)
                    .cloned()
                    .collect()
            };
            assert_eq!(in_aad(&rebuilt), in_aad(&h), "{case}");
            let types: Vec<u16> = rebuilt.tlvs.iter().map(|t| t.typ).collect();
            assert_eq!(
                types,
                [1, 2, TLV_AEAD_PARAMS, TLV_WRAPPED_DEK],
                "{case}: canonical order"
            );
            assert_eq!(
                rebuilt.allocation_id, [0; 16],
                "{case}: physical fields stay zero"
            );
            assert_eq!(
                record_image_v1(&rebuilt, body).unwrap(),
                image,
                "{case}: round trip"
            );
            // DENY: no envelope for a sealed record is refused; another envelope rebuilds another record
            assert!(record_from_image_v1(&image, None).is_err(), "{case}");
            let (other, _) = record_from_image_v1(&image, Some(&[0xEE; 72])).unwrap();
            assert_ne!(other, rebuilt, "{case}");
        }
    }
}

/// S4.18 T2-1e-2 DENY: a sealed header with `WRAPPED_DEK` missing or twice, an envelope for an unencrypted record, an
/// image with a physical field or CRC set, a truncated image.
#[test]
fn ct_pf_record_envelope_and_rebuild_refuse_what_no_writer_wrote() {
    use nv_stx_format::record::{
        ENCRYPTION_NONE, record_envelope_v1, record_from_image_v1, record_image_v1,
    };
    let (_, reference) = vectors().into_iter().next().unwrap();
    let mut h = header_of(&reference);
    h.tlvs.push(Tlv {
        typ: TLV_AEAD_PARAMS,
        flags: TLV_CRITICAL,
        value: vec![0; 32],
    });
    let payload = vec![0x11; h.stored_length as usize];
    assert!(record_envelope_v1(&h).is_err(), "sealed, no WRAPPED_DEK");
    let dek = Tlv {
        typ: TLV_WRAPPED_DEK,
        flags: TLV_CRITICAL,
        value: vec![4; 72],
    };
    let mut twice = h.clone();
    twice.tlvs.extend([dek.clone(), dek.clone()]);
    assert!(record_envelope_v1(&twice).is_err(), "WRAPPED_DEK twice");
    h.tlvs.push(dek);
    assert!(record_envelope_v1(&h).unwrap().is_some());
    // an unencrypted record: no envelope out, none accepted in
    let mut plain = header_of(&reference);
    plain.encryption_code = ENCRYPTION_NONE;
    plain.tlvs.retain(|t| t.typ == 1);
    assert_eq!(record_envelope_v1(&plain).unwrap(), None);
    let pimage = record_image_v1(&plain, &payload).unwrap();
    assert!(record_from_image_v1(&pimage, None).is_ok());
    assert!(record_from_image_v1(&pimage, Some(&[4; 72])).is_err());
    let mut wrapped_plain = plain.clone();
    wrapped_plain.tlvs.push(h.tlvs.last().unwrap().clone());
    assert!(
        record_envelope_v1(&wrapped_plain).is_err(),
        "unencrypted with WRAPPED_DEK"
    );
    // an image with a physical field or CRC set, or cut short
    let image = record_image_v1(&h, &payload).unwrap();
    let env = [4u8; 72];
    assert!(record_from_image_v1(&image, Some(&env)).is_ok());
    for (at, what) in [
        (96, "allocation_id"),
        (160, "record_sequence"),
        (184, "prefix_crc32c"),
    ] {
        let mut bad = image.clone();
        bad[at] = 1;
        assert!(record_from_image_v1(&bad, Some(&env)).is_err(), "{what}");
    }
    assert!(record_from_image_v1(&image[..image.len() - 1], Some(&env)).is_err());
}
