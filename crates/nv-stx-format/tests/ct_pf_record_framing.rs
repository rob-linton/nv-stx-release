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
    assert_eq!(fx.len(), 36, "fixture set changed or missing");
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
    assert_eq!(negatives, 35);
}

/// SEAM-04 0.2 (nv-stx review on #72), both halves for every reclassified rule: a CRC-valid prefix that breaks a
/// field rule (reserved fields, a zero ID, flag/code consistency, an out-of-range check_block_size, more than 32 TLVs)
/// is rejected explicitly and never as torn, so recovery stops and reports instead of truncating it; the same bytes
/// with a broken CRC (what a torn tail looks like) are a checksum failure, treated as absent; and a tail whose
/// n_blocks overflows cannot locate its span, so it is torn, never a length error that would stall recovery.
#[test]
fn crc_valid_rule_breaks_are_unsupported_and_torn_tails_stay_torn() {
    let fx = load("record-prefix/v1");
    let code = |n: &str| {
        let f = fx.iter().find(|f| f.name == n).unwrap();
        decode_record_prefix(&f.bytes, &V1Codes, DecodeOptions::default())
            .err()
            .map(|e| e.code())
    };
    assert_eq!(code("raw-data-chunk.hex"), None, "positive control");
    for (valid, want) in [
        ("reserved-u16-158-set", "PF_FORMAT_UNSUPPORTED"),
        ("reserved-u32-188-set", "PF_FORMAT_UNSUPPORTED"),
        ("tlv-count-33", "PF_LENGTH_OVERFLOW"),
    ] {
        assert_eq!(code(&format!("{valid}.hex")), Some(want), "{valid}");
        assert_eq!(
            code(&format!("torn-tail-{valid}.hex")),
            Some("PF_CHECKSUM_MISMATCH"),
            "torn-tail-{valid}"
        );
    }
    for valid in [
        "zero-record-id",
        "encrypted-bit-without-encryption",
        "check-block-size-512",
        "key-context-on-raw-record",
    ] {
        assert_eq!(
            code(&format!("{valid}.hex")),
            Some("PF_FORMAT_UNSUPPORTED"),
            "{valid}"
        );
    }
    assert_eq!(
        code("torn-tail-n-blocks-overflow.hex"),
        Some("PF_TORN_RECORD")
    );
}

/// SEAM-04 0.2 §3.8/§3.9 (rulings on #57), both halves: a CRC-valid prefix carrying an undefined TLV flag bit is
/// refused as unsupported (a newer writer's record, never "torn", which recovery would treat as absent), while the
/// same bytes with a broken prefix CRC (what a torn tail looks like) stay a checksum failure. The clean prefix decodes.
#[test]
fn undefined_flag_bit_is_unsupported_only_on_a_crc_valid_prefix() {
    let by = |n: &str| {
        load("record-prefix/v1")
            .into_iter()
            .find(|f| f.name == n)
            .unwrap()
            .bytes
    };
    let code = |b: &[u8]| {
        decode_record_prefix(b, &V1Codes, DecodeOptions::default())
            .err()
            .map(|e| e.code())
    };
    assert_eq!(code(&by("raw-data-chunk.hex")), None, "positive control");
    assert_eq!(
        code(&by("reserved-tlv-flag-bit.hex")),
        Some("PF_FORMAT_UNSUPPORTED")
    );
    assert_eq!(
        code(&by("torn-tail-reserved-flag.hex")),
        Some("PF_CHECKSUM_MISMATCH")
    );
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
    // the ENCRYPTED bit must agree with encryption_code; the COMPRESSED bit with compression_code. These rules run
    // after the CRC on decode, so a broken one is unsupported, never torn (SEAM-04 0.2 §3.8, review on #72)
    let mut e = d.header.clone();
    e.required_features = REQ_ENCRYPTED;
    assert_eq!(
        encode_record_prefix(&e, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    let mut z = d.header.clone();
    z.compression_code = 0x0102;
    assert_eq!(
        encode_record_prefix(&z, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    z.required_features = REQ_COMPRESSED;
    assert!(encode_record_prefix(&z, &d.block_crcs, &V1Codes).is_ok());
    // CONFIDENTIAL_PROFILE on a raw record is malformed, not a profile
    let mut cp = d.header.clone();
    cp.required_features = REQ_CONFIDENTIAL_PROFILE;
    assert_eq!(
        encode_record_prefix(&cp, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    // EC kinds are M2 and unsupported by this reader; zero IDs are rejected as malformed (INV-PF-34)
    let mut zid = d.header.clone();
    zid.record_id = [0; 16];
    assert_eq!(
        encode_record_prefix(&zid, &d.block_crcs, &V1Codes)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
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

/// SEAM-04 0.3 §3.7 (lane nv-stx's review on #113), both halves at the record level: a seal index is decoded only from
/// a complete kind-5 record, so a wrong magic or an `entry_count` that disagrees with the length inside a CRC-valid
/// record is `PF_FORMAT_UNSUPPORTED` (reported, never truncated), while the same record torn fails its framing first
/// (`PF_CHECKSUM_MISMATCH`) and never reaches the decoder. The valid record decodes to its two entries.
#[test]
fn seal_index_rule_breaks_in_a_verified_record_are_unsupported() {
    let sha256 = |b: &[u8]| -> [u8; 32] {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
            .as_ref()
            .try_into()
            .unwrap()
    };
    let fx = load("seal-index-record/v1");
    assert_eq!(fx.len(), 5, "fixture set changed or missing");
    let mut seen = 0;
    for f in &fx {
        let r = read_record(&f.bytes).and_then(|p| {
            nv_stx_format::segment::decode_seal_index(&p, &sha256).map(|ix| ix.entries.len())
        });
        match meta(f, "expect") {
            "ok" => assert_eq!(r.unwrap(), 2, "{}", f.name),
            code => assert_eq!(r.err().map(|e| e.code()), Some(code), "{}", f.name),
        }
        seen += 1;
    }
    assert_eq!(seen, 5);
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

/// D36 WP-D0-15 S4a: the caller-buffer variants are the same codec. Over every record-prefix fixture (positive and
/// negative), the `_into` decoder with a warm scratch returns exactly what `decode_record_prefix` returns, and
/// re-encoding through a reused buffer reproduces the reference bytes.
#[test]
fn into_variants_equal_the_allocating_codec_on_every_fixture() {
    let fx = load("record-prefix/v1");
    assert!(fx.len() > 20, "fixture set present");
    let warm =
        decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default()).unwrap();
    let mut out = Vec::with_capacity(8192);
    let (mut ok, mut refused) = (0, 0);
    for f in &fx {
        let want = decode_record_prefix(&f.bytes, &V1Codes, DecodeOptions::default());
        let mut scratch = Some(warm.clone());
        let got =
            decode_record_prefix_into(&f.bytes, &V1Codes, DecodeOptions::default(), &mut scratch)
                .cloned();
        assert_eq!(got, want, "{}", f.name);
        if let Ok(d) = want {
            let crc =
                encode_record_prefix_into(&d.header, &d.block_crcs, &V1Codes, &mut out).unwrap();
            assert_eq!(out, f.bytes[..d.prefix_len], "{}", f.name);
            assert_eq!(crc, d.prefix_crc, "{}", f.name);
            ok += 1;
        } else {
            assert!(scratch.is_none(), "{}: scratch left empty on error", f.name);
            refused += 1;
        }
    }
    assert!(
        ok >= 1 && refused >= 20,
        "both halves exercised: {ok} ok, {refused} refused"
    );
    // block_crcs_into equals block_crcs and reuses its table
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let mut table = Vec::with_capacity(8);
    block_crcs_into(&payload, 4096, &mut table).unwrap();
    assert_eq!(table, block_crcs(&payload, 4096).unwrap());
}

/// `verify_blocks` (§3.17 step 4): every whole-block window of a valid payload verifies; a flipped byte fails only
/// the window that covers it; a short block is accepted only at the end of the payload.
#[test]
fn verify_blocks_checks_exactly_the_covering_blocks() {
    let p = valid_prefix();
    let mut d = decode_record_prefix(&p.bytes, &V1Codes, DecodeOptions::default()).unwrap();
    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 253) as u8).collect();
    d.header.stored_length = payload.len() as u64;
    d.block_crcs = block_crcs(&payload, d.header.check_block_size).unwrap();
    let b = d.header.check_block_size as usize;
    assert_eq!(d.block_crcs.len(), 3);
    // PRESERVE: each block alone, and the whole payload
    verify_blocks(&d, 0, &payload[..b]).unwrap();
    verify_blocks(&d, 1, &payload[b..2 * b]).unwrap();
    verify_blocks(&d, 2, &payload[2 * b..]).unwrap();
    verify_blocks(&d, 0, &payload).unwrap();
    // DENY: a flipped byte in block 1 fails block 1 and any window containing it, never block 0 or 2
    let mut bad = payload.clone();
    bad[b + 7] ^= 1;
    verify_blocks(&d, 0, &bad[..b]).unwrap();
    verify_blocks(&d, 2, &bad[2 * b..]).unwrap();
    assert!(matches!(
        verify_blocks(&d, 1, &bad[b..2 * b]),
        Err(nv_stx_format::FormatError::ChecksumMismatch(_))
    ));
    assert!(verify_blocks(&d, 0, &bad).is_err());
    // a short window before the end, a window past the table, and a misaligned start are refused
    assert!(verify_blocks(&d, 0, &payload[..b - 1]).is_err());
    assert!(verify_blocks(&d, 3, &payload[..1]).is_err());
    assert!(verify_blocks(&d, 1, &payload[1..b + 1]).is_err());
}

/// SEAM-04 §3.9 PROFILE_CONTEXT `policy_generation` (bytes 32..40): a record written before 7 November 2026 carries 0
/// there, and one written since carries the request's generation. Both decode, so stored development data stays
/// readable; the reader never compares the field with its own generation (§3.11 takes the AAD from the record's own
/// IN_AAD bytes). The field is inside the CRC-covered prefix, so a different generation gives a different CRC.
#[test]
fn profile_context_policy_generation_zero_and_set_both_decode() {
    let p = valid_prefix();
    let d = decode_record_prefix(&p.bytes, &V1Codes, DecodeOptions::default()).unwrap();
    let pc = d
        .header
        .tlvs
        .iter()
        .position(|t| t.typ == TLV_PROFILE_CONTEXT)
        .unwrap();
    let mut crcs = Vec::new();
    for generation in [0u64, 4, u64::MAX] {
        let mut h = d.header.clone();
        h.tlvs[pc].value[32..40].copy_from_slice(&generation.to_le_bytes());
        let (enc, crc) = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap();
        let back = decode_record_prefix(&enc, &V1Codes, DecodeOptions::default())
            .unwrap_or_else(|e| panic!("generation {generation}: {e:?}"));
        assert_eq!(back.header.tlvs[pc].value[32..40], generation.to_le_bytes());
        crcs.push(crc);
    }
    assert_ne!(
        crcs[0], crcs[1],
        "the generation is inside the CRC-covered prefix"
    );
}

/// Segment recycling (XO format approval, 10 Nov 2026; nv-stx7 C2): the SEGMENT_BINDING TLV (0x0009) and the segment
/// header's RECYCLED required bit.
mod recycling {
    use super::*;
    use nv_stx_format::desc::MediaClass;
    use nv_stx_format::segment::{
        LaneClass, SEG_REQ_RECYCLED, SegmentHeaderV1, decode_segment_header, encode_segment_header,
    };

    fn binding(value: Vec<u8>, flags: u16) -> Tlv {
        Tlv {
            typ: TLV_SEGMENT_BINDING,
            flags,
            value,
        }
    }

    /// A segment header owning the fixture record (its tenant, namespace, domain, allocation and generation).
    fn owner_of(h: &RecordHeaderV1, required_features: u32) -> SegmentHeaderV1 {
        let mut pc = vec![0u8; 40];
        pc[..16].copy_from_slice(&[0x77; 16]);
        pc[24..26].copy_from_slice(&1u16.to_le_bytes());
        SegmentHeaderV1 {
            required_features,
            optional_features: 0,
            record_alignment: 4096,
            check_block_size: 4096,
            segment_id: [0x5E; 16],
            pool_id: [0x51; 16],
            allocation_id: h.allocation_id,
            tenant_id: h.tenant,
            namespace_id: h.namespace,
            security_domain_id: h.security_domain,
            segment_generation: h.segment_generation,
            allocation_generation: h.allocation_generation,
            target_size_bytes: 1 << 30,
            media_class: MediaClass::Nvme,
            lane_class: LaneClass::SmallActiveIngest,
            created_by_node_id: [0x52; 16],
            writer_epoch: 1,
            tlvs: vec![Tlv {
                typ: TLV_PROFILE_CONTEXT,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                value: pc,
            }],
        }
    }

    /// ALLOW: a record bound to a recycled segment round-trips, and its binding is inside the CRC'd prefix. DENY: a
    /// binding that is not critical, is in the AAD, is not 16 bytes, is the zero ID or is duplicated is refused by
    /// the codec (encode and decode share the rule).
    #[test]
    fn a_segment_binding_round_trips_and_every_malformed_one_is_refused() {
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        let mut h = d.header.clone();
        h.tlvs.push(binding(vec![0x5E; 16], TLV_CRITICAL));
        let (enc, crc) = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap();
        let back = decode_record_prefix(&enc, &V1Codes, DecodeOptions::default()).unwrap();
        assert_eq!(back.header, h);
        // the binding is CRC-covered: another segment ID gives another prefix CRC
        let mut other = h.clone();
        other.tlvs.last_mut().unwrap().value = vec![0x5F; 16];
        let (_, crc2) = encode_record_prefix(&other, &d.block_crcs, &V1Codes).unwrap();
        assert_ne!(crc, crc2);
        for (why, bad) in [
            ("not critical", binding(vec![0x5E; 16], 0)),
            (
                "in the AAD",
                binding(vec![0x5E; 16], TLV_CRITICAL | TLV_IN_AAD),
            ),
            ("15 bytes", binding(vec![0x5E; 15], TLV_CRITICAL)),
            ("the zero ID", binding(vec![0; 16], TLV_CRITICAL)),
        ] {
            let mut b = d.header.clone();
            b.tlvs.push(bad);
            let e = encode_record_prefix(&b, &d.block_crcs, &V1Codes).unwrap_err();
            assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED", "{why}");
        }
        let mut dup = h.clone();
        dup.tlvs.push(binding(vec![0x5E; 16], TLV_CRITICAL));
        let e = encode_record_prefix(&dup, &d.block_crcs, &V1Codes).unwrap_err();
        assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED", "duplicate");
    }

    /// INV-PF-04: the RECYCLED bit is bit 0 of the header's `required_features` (bytes 12..16). A v1 reader before
    /// this change refused every non-zero value there (segment.rs on main ba3f26ae2: `if c.u32()? != 0`); this reader
    /// still refuses every bit it does not know, shown with bit 1. The header round-trips with the bit.
    #[test]
    fn the_recycled_bit_is_a_required_bit_and_unknown_bits_still_refuse() {
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        let sh = owner_of(&d.header, SEG_REQ_RECYCLED);
        let img = encode_segment_header(&sh).unwrap();
        assert_eq!(img[12..16], 1u32.to_le_bytes());
        let back = decode_segment_header(&img, DecodeOptions::default()).unwrap();
        assert!(back.is_recycled());
        assert_eq!(back, sh);
        let plain = encode_segment_header(&owner_of(&d.header, 0)).unwrap();
        assert_eq!(plain[12..16], [0; 4]);
        let e = encode_segment_header(&owner_of(&d.header, 1 << 1)).unwrap_err();
        assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED");
        // the same unknown bit in stored bytes, CRC re-closed: refused on decode
        let mut forged = plain.clone();
        forged[12..16].copy_from_slice(&(1u32 << 1).to_le_bytes());
        let n = forged.len();
        let c = nv_stx_format::crc32c::crc32c(&forged[..n - 4]);
        forged[n - 4..].copy_from_slice(&c.to_le_bytes());
        let e = decode_segment_header(&forged, DecodeOptions::default()).unwrap_err();
        assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED");
    }

    /// INV-PF-18 (nv-stx7 C2): a recycled segment owns only records bound to its own `segment_id`; a plain segment
    /// owns no bound record; the owner and generation checks stay.
    #[test]
    fn a_recycled_segment_owns_only_records_bound_to_it() {
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        let unbound = d.header.clone();
        let mut bound = d.header.clone();
        bound.tlvs.push(binding(vec![0x5E; 16], TLV_CRITICAL));
        let mut wrong = d.header.clone();
        wrong.tlvs.push(binding(vec![0x5F; 16], TLV_CRITICAL));
        let recycled = owner_of(&d.header, SEG_REQ_RECYCLED);
        let plain = owner_of(&d.header, 0);
        // ALLOW
        assert!(recycled.owns_record(&bound));
        assert!(plain.owns_record(&unbound));
        // DENY: an unbound record (a forgery of the predicted generation, or the earlier life's), another binding,
        // a bound record in a plain segment, and a bound record of another generation
        assert!(!recycled.owns_record(&unbound));
        assert!(!recycled.owns_record(&wrong));
        assert!(!plain.owns_record(&bound));
        let mut older = bound.clone();
        older.segment_generation = older.segment_generation.wrapping_sub(1);
        assert!(!recycled.owns_record(&older));
        let mut twice = bound.clone();
        twice.tlvs.push(binding(vec![0x5E; 16], TLV_CRITICAL));
        assert!(!recycled.owns_record(&twice));
    }
}

/// q79 C1: the CHUNK_LINK TLV (0x000A) on a chunked one-sync body's link records.
mod chunk_link {
    use super::*;

    fn link_tlv(value: Vec<u8>, flags: u16) -> Tlv {
        Tlv {
            typ: 0x000A,
            flags,
            value,
        }
    }

    /// A chunk-1 link value (v2, the form written since q79 slice 3) naming its `prev` and one earlier record, from the
    /// codec.
    #[cfg(feature = "object-meta")]
    fn link_value() -> Vec<u8> {
        use nv_stx_format::locator::RecordLocatorV1;
        use nv_stx_format::object_meta::{ChunkLink, EntryCheck, MetaEarlierRecord};
        let e = |tag: u8| MetaEarlierRecord {
            record_id: [tag; 16],
            locator: RecordLocatorV1 {
                span_len: 4096,
                offset: 65536,
                segment_generation: 1,
                pool_id: [1; 16],
                allocation_id: [2; 16],
                segment_id: [3; 16],
                prefix_crc: 7,
            },
            check: EntryCheck::Crc {
                logical_length: 4000,
                payload_crc32c: u32::from(tag),
            },
        };
        ChunkLink {
            chunk_index: 1,
            commit_id: [0x31; 16],
            manifest_id: [0x32; 16],
            prev: Some(e(0x50)),
            earlier: vec![e(0x51)],
        }
        .encode()
        .unwrap()
    }

    /// The same shape built by hand (magic, version 2, one entry, chunk 1, IDs, two 108-byte entries' worth of bytes): a
    /// reader without the feature refuses the TLV before it looks at the value.
    #[cfg(not(feature = "object-meta"))]
    fn link_value() -> Vec<u8> {
        let mut v = b"NVXCLINK".to_vec();
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&[0x31; 32]);
        v.extend_from_slice(&[0x44; 216]);
        v
    }

    /// DENY: a reader built without `object-meta` refuses a link record as an unknown critical TLV
    /// (`PF_FORMAT_UNSUPPORTED`, INV-PF-04), so it never reads one as plain data.
    #[cfg(not(feature = "object-meta"))]
    #[test]
    fn without_the_feature_a_link_record_is_an_unknown_critical_tlv() {
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        let mut h = d.header.clone();
        h.tlvs
            .push(link_tlv(link_value(), TLV_CRITICAL | TLV_IN_AAD));
        let e = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap_err();
        assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED");
    }

    /// ALLOW: a data record with one CHUNK_LINK round-trips, CRC-covered. DENY: a link that is not critical, not in the
    /// AAD, shorter than its fixed part or over its bound, duplicated, beside OBJECT_META or on a manifest page is
    /// refused (`PF_FORMAT_UNSUPPORTED`).
    #[cfg(feature = "object-meta")]
    #[test]
    fn a_link_record_round_trips_and_every_misplaced_or_malformed_link_is_refused() {
        use nv_stx_format::object_meta::{
            CHUNK_LINK_FIXED, ChunkLink, MAX_CHUNK_LINK_LEN, TLV_OBJECT_META,
        };
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        assert_eq!(d.header.kind, RecordKind::DataChunk);
        let both = TLV_CRITICAL | TLV_IN_AAD;
        let mut h = d.header.clone();
        h.tlvs.push(link_tlv(link_value(), both));
        // q79 C10: a link record carries REQ_CHAINED
        h.required_features = REQ_CHAINED;
        let (enc, crc) = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap();
        let back = decode_record_prefix(&enc, &V1Codes, DecodeOptions::default()).unwrap();
        assert_eq!(back.header, h);
        let l = ChunkLink::decode(&back.header.tlvs.last().unwrap().value).unwrap();
        assert_eq!((l.chunk_index, l.earlier.len()), (1, 1));
        let mut other = h.clone();
        other.tlvs.last_mut().unwrap().value[12] = 2;
        let (_, crc2) = encode_record_prefix(&other, &d.block_crcs, &V1Codes).unwrap();
        assert_ne!(crc, crc2, "the link is inside the CRC-covered prefix");
        let refused = |b: &RecordHeaderV1, why: &str| {
            let e = encode_record_prefix(b, &d.block_crcs, &V1Codes).unwrap_err();
            assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED", "{why}");
        };
        for (why, bad) in [
            ("not critical", link_tlv(link_value(), TLV_IN_AAD)),
            ("not in the AAD", link_tlv(link_value(), TLV_CRITICAL)),
            ("short", link_tlv(vec![1; CHUNK_LINK_FIXED - 1], both)),
            ("over", link_tlv(vec![1; MAX_CHUNK_LINK_LEN + 1], both)),
        ] {
            let mut b = d.header.clone();
            b.tlvs.push(bad);
            refused(&b, why);
        }
        let mut dup = h.clone();
        dup.tlvs.push(link_tlv(link_value(), both));
        refused(&dup, "duplicate");
        let mut beside = h.clone();
        beside.tlvs.push(Tlv {
            typ: TLV_OBJECT_META,
            flags: both,
            value: vec![1; 200],
        });
        refused(&beside, "beside OBJECT_META");
        let mut page = h;
        page.kind = RecordKind::ManifestPage;
        refused(&page, "on a manifest page");
    }

    /// q79 C10 (XO must-fix, 14 November 2026: a rollback refuses chained data, never loses it). DENY, the older
    /// reader: a build that does not know `REQ_CHAINED` (here one without `object-meta`, which runs the unknown-bit rule
    /// every build before C10 runs, record.rs `validate`, shared by encode and decode) refuses a record carrying it, so
    /// it neither replays nor serves part of a chained body.
    #[cfg(not(feature = "object-meta"))]
    #[test]
    fn c10_a_reader_that_does_not_know_the_chained_bit_refuses_the_record() {
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        let mut h = d.header.clone();
        h.required_features = 1 << 3;
        let e = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap_err();
        assert_eq!(e.code(), "PF_FORMAT_UNSUPPORTED");
    }

    /// q79 C10: `REQ_CHAINED` is required exactly on a chained body's records. ALLOW: a link record and a v6
    /// `OBJECT_META` carrier with the bit round-trip, the bit kept; a v5 carrier and a plain record without it still
    /// encode. DENY: a link record or a v6 carrier without the bit, and the bit on a v5 carrier or a plain record, are
    /// refused (`PF_FORMAT_UNSUPPORTED`: the bit and the TLVs disagree). The bit lies outside every pre-C10 known mask.
    #[cfg(feature = "object-meta")]
    #[test]
    fn c10_the_chained_bit_is_required_exactly_on_a_chained_record() {
        use nv_stx_format::object_meta::TLV_OBJECT_META;
        assert_eq!(REQ_CHAINED, 1 << 3);
        assert_eq!(
            REQ_CHAINED
                & (REQ_ENCRYPTED | REQ_COMPRESSED | REQ_EC_FRAGMENT | REQ_CONFIDENTIAL_PROFILE),
            0,
            "a bit no earlier reader knows"
        );
        let d = decode_record_prefix(&valid_prefix().bytes, &V1Codes, DecodeOptions::default())
            .unwrap();
        let both = TLV_CRITICAL | TLV_IN_AAD;
        let meta = |version: u16| {
            let mut v = b"NVXOMETA".to_vec();
            v.extend_from_slice(&version.to_le_bytes());
            v.resize(200, 0);
            Tlv {
                typ: TLV_OBJECT_META,
                flags: both,
                value: v,
            }
        };
        let with = |tlv: Option<Tlv>, bit: bool| {
            let mut h = d.header.clone();
            h.tlvs.extend(tlv);
            h.required_features = if bit { REQ_CHAINED } else { 0 };
            h
        };
        let code = |h: &RecordHeaderV1| {
            encode_record_prefix(h, &d.block_crcs, &V1Codes)
                .err()
                .map(|e| e.code())
        };
        // q79 slice 3: v8 is v6 with CRC entries (chained), v7 is v5's (not chained)
        for (why, h) in [
            (
                "a link record",
                with(Some(link_tlv(link_value(), both)), true),
            ),
            ("a v6 carrier", with(Some(meta(6)), true)),
            ("a v8 carrier", with(Some(meta(8)), true)),
        ] {
            let (b, _) = encode_record_prefix(&h, &d.block_crcs, &V1Codes).unwrap();
            let back = decode_record_prefix(&b, &V1Codes, DecodeOptions::default()).unwrap();
            assert_eq!(back.header.required_features, REQ_CHAINED, "{why}");
        }
        for (why, h) in [
            ("a v5 carrier", with(Some(meta(5)), false)),
            ("a v7 carrier", with(Some(meta(7)), false)),
            ("a plain record", with(None, false)),
        ] {
            assert_eq!(code(&h), None, "{why} without the bit");
        }
        for (why, h) in [
            (
                "a link record without the bit",
                with(Some(link_tlv(link_value(), both)), false),
            ),
            ("a v6 carrier without the bit", with(Some(meta(6)), false)),
            ("a v8 carrier without the bit", with(Some(meta(8)), false)),
            ("the bit on a v5 carrier", with(Some(meta(5)), true)),
            ("the bit on a v7 carrier", with(Some(meta(7)), true)),
            ("the bit on a plain record", with(None, true)),
        ] {
            assert_eq!(code(&h), Some("PF_FORMAT_UNSUPPORTED"), "{why}");
        }
    }
}
