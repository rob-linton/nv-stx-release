//! CT-PF-01 (record prefix and trailer), CT-PF-04 and CT-PF-12 (unit half) for SEAM-04 record framing v1.
//! Golden fixtures under `schemas/formats/fixtures/pf/` are laid out from the §3.8/§3.9 tables by the independent
//! reference `tools/fixture-ref/pf.py` (F24); the Rust codec must accept and reproduce them byte for byte.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_format::record::*;
use std::path::PathBuf;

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

struct Fx {
    name: String,
    meta: Vec<(String, String)>,
    bytes: Vec<u8>,
}

fn load(dir: &str) -> Vec<Fx> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf")
        .join(dir);
    let mut out: Vec<Fx> = std::fs::read_dir(&d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
        .map(|e| {
            let p = e.unwrap().path();
            let text = std::fs::read_to_string(&p).unwrap();
            let mut meta = Vec::new();
            let mut bytes = Vec::new();
            for line in text.lines() {
                if let Some(m) = line.strip_prefix("# ") {
                    if let Some((k, v)) = m.split_once(": ") {
                        meta.push((k.into(), v.into()));
                    }
                } else {
                    let data = line.split('#').next().unwrap();
                    bytes.extend(
                        data.split_whitespace()
                            .map(|t| u8::from_str_radix(t, 16).unwrap()),
                    );
                }
            }
            Fx {
                name: p.file_name().unwrap().to_string_lossy().into(),
                meta,
                bytes,
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn meta<'a>(f: &'a Fx, k: &str) -> &'a str {
    &f.meta
        .iter()
        .find(|(mk, _)| mk == k)
        .unwrap_or_else(|| panic!("{}: no {k}", f.name))
        .1
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn valid_prefix() -> Fx {
    load("record-prefix/v1")
        .into_iter()
        .find(|f| f.name == "raw-data-chunk.hex")
        .unwrap()
}

#[test]
fn ct_pf_01_prefix_and_trailer_match_the_reference() {
    let p = valid_prefix();
    let d = decode_record_prefix(&p.bytes, &V1Codes, DecodeOptions::default()).unwrap();
    assert_eq!(d.prefix_len, p.bytes.len());
    assert_eq!(d.header.kind, RecordKind::DataChunk);
    assert_eq!(
        (d.header.compression_code, d.header.encryption_code),
        (COMPRESSION_NONE, ENCRYPTION_NONE)
    );
    assert_eq!(
        (
            d.header.stored_length,
            d.header.logical_length,
            d.header.record_sequence
        ),
        (8, 8, 1)
    );
    // the encoder reproduces the independent reference byte for byte
    let (enc, crc) = encode_record_prefix(&d.header, &d.block_crcs, &V1Codes).unwrap();
    assert_eq!(enc, p.bytes);
    assert_eq!(crc, d.prefix_crc);
    let payload = unhex(meta(&p, "payload"));
    assert_eq!(block_crcs(&payload, 4096).unwrap(), d.block_crcs);
    let mut ok = 0;
    for t in load("record-trailer/v1") {
        let arr: [u8; TRAILER_LEN] = t.bytes.clone().try_into().unwrap();
        let r = verify_trailer(&d.header, d.prefix_crc, &arr);
        match meta(&t, "expect") {
            "ok" => {
                let tr = r.unwrap();
                verify_payload(&d, &tr, &payload).unwrap();
                assert_eq!(
                    encode_trailer(&d.header, d.prefix_crc, tr.payload_crc, tr.n_blocks).to_vec(),
                    t.bytes
                );
                ok += 1;
            }
            code => assert_eq!(r.err().map(|e| e.code()), Some(code), "{}", t.name),
        }
    }
    assert_eq!(ok, 1, "the trailer positive control must verify");
}

#[test]
fn ct_pf_04_negative_fixtures_rejected_with_their_code() {
    let fx = load("record-prefix/v1");
    assert_eq!(fx.len(), 6, "fixture set changed or missing");
    let mut negatives = 0;
    for f in &fx {
        let r = decode_record_prefix(&f.bytes, &V1Codes, DecodeOptions::default());
        match meta(f, "expect") {
            "ok" => assert!(r.is_ok(), "{}: {:?}", f.name, r.err()),
            code => {
                assert_eq!(r.err().map(|e| e.code()), Some(code), "{}", f.name);
                negatives += 1;
            }
        }
    }
    assert_eq!(negatives, 5);
}

#[test]
fn ct_pf_04_feature_and_tlv_rules() {
    let d =
        decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default()).unwrap();
    // unknown optional bits are ignored; unknown non-critical TLVs are ignored
    let mut h = d.header.clone();
    h.optional_features = 0x8000_0000;
    h.tlvs.push(Tlv {
        typ: 0x0100,
        flags: 0,
        value: vec![1, 2, 3],
    });
    let (b, _) = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap();
    assert_eq!(
        decode_record_prefix(&b, &V1Codes, DecodeOptions::default())
            .unwrap()
            .header,
        h
    );
    // an unknown critical TLV cannot be written, confidential-range critical TLVs are profile-unsupported
    let mut c = d.header.clone();
    c.tlvs.push(Tlv {
        typ: 0x0100,
        flags: TLV_CRITICAL,
        value: vec![],
    });
    assert_eq!(
        encode_record_prefix(&c, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    let mut c = d.header.clone();
    c.tlvs.push(Tlv {
        typ: 0x8001,
        flags: TLV_CRITICAL,
        value: vec![],
    });
    assert_eq!(
        encode_record_prefix(&c, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_PROFILE_UNSUPPORTED"
    );
    // test-only TLVs are rejected unless explicitly allowed
    let mut t = d.header.clone();
    t.tlvs.push(Tlv {
        typ: 0xF000,
        flags: 0,
        value: vec![],
    });
    assert!(encode_record_prefix(&t, &d.block_crcs, &V1Codes).is_err());
    // the ENCRYPTED bit must agree with encryption_code; the COMPRESSED bit with compression_code
    let mut e = d.header.clone();
    e.required_features = REQ_ENCRYPTED;
    assert_eq!(
        encode_record_prefix(&e, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_TORN_RECORD"
    );
    let mut z = d.header.clone();
    z.compression_code = 0x0102;
    assert_eq!(
        encode_record_prefix(&z, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_TORN_RECORD"
    );
    z.required_features = REQ_COMPRESSED;
    assert!(encode_record_prefix(&z, &d.block_crcs, &V1Codes).is_ok());
    // CONFIDENTIAL_PROFILE on a raw record is corrupt, not a profile
    let mut cp = d.header.clone();
    cp.required_features = REQ_CONFIDENTIAL_PROFILE;
    assert_eq!(
        encode_record_prefix(&cp, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_TORN_RECORD"
    );
    // EC kinds are M2 and unsupported by this reader; zero IDs are rejected
    let mut zid = d.header.clone();
    zid.record_id = [0; 16];
    assert!(encode_record_prefix(&zid, &d.block_crcs, &V1Codes).is_err());
    assert!(span_len(240, 8, 4096).is_ok());
    assert!(span_len(240, 8, 1000).is_err());
    assert_eq!(span_len(240, 8, 4096).unwrap(), 4096);
    assert_eq!(
        span_len(u64::from(u32::MAX), 1, 4096).unwrap_err().code(),
        "PF_LENGTH_OVERFLOW"
    );
}

/// Reads one complete record from `buf` (§3.8 "complete"): prefix, span, trailer at `span - 48`, payload.
fn read_record(buf: &[u8]) -> Result<Vec<u8>, nv_stx_format::FormatError> {
    let d = decode_record_prefix(buf, &V1Codes, DecodeOptions::default())?;
    let span = span_len(
        d.prefix_len as u64,
        d.header.stored_length,
        DEFAULT_RECORD_ALIGNMENT,
    )? as usize;
    let tail = buf
        .get(span - TRAILER_LEN..span)
        .ok_or(nv_stx_format::FormatError::Torn("short span"))?;
    let tr = verify_trailer(&d.header, d.prefix_crc, &tail.try_into().unwrap())?;
    let payload = buf
        .get(d.prefix_len..d.prefix_len + d.header.stored_length as usize)
        .ok_or(nv_stx_format::FormatError::Torn("short payload"))?;
    verify_payload(&d, &tr, payload)?;
    Ok(payload.to_vec())
}

#[test]
fn ct_pf_12_torn_and_corrupt_records_are_never_complete() {
    let p = valid_prefix();
    let payload = unhex(meta(&p, "payload"));
    let tfx = load("record-trailer/v1")
        .into_iter()
        .find(|f| f.name == "raw-data-chunk.hex")
        .unwrap();
    let span = span_len(
        p.bytes.len() as u64,
        payload.len() as u64,
        DEFAULT_RECORD_ALIGNMENT,
    )
    .unwrap() as usize;
    let mut full = vec![0u8; span];
    full[..p.bytes.len()].copy_from_slice(&p.bytes);
    full[p.bytes.len()..p.bytes.len() + payload.len()].copy_from_slice(&payload);
    full[span - TRAILER_LEN..].copy_from_slice(&tfx.bytes);
    assert_eq!(read_record(&full).unwrap(), payload, "positive control");
    // every truncation point is torn
    for cut in 0..span {
        assert!(read_record(&full[..cut]).is_err(), "truncated at {cut}");
    }
    // every checksummed byte class: header, TLV area, block table, payload, trailer
    let classes: Vec<usize> = (0..p.bytes.len())
        .chain(p.bytes.len()..p.bytes.len() + payload.len())
        .chain(span - TRAILER_LEN..span)
        .collect();
    for i in classes {
        let mut b = full.clone();
        b[i] ^= 0x40;
        assert!(read_record(&b).is_err(), "corruption at {i} accepted");
    }
}
