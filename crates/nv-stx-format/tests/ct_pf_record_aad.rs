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
