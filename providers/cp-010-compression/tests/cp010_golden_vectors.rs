//! CP-010 software codec against the independent liblz4 vectors (D35 item 3b; SEAM-16 §3.32 interchangeable records).
//!
//! Decode direction: every liblz4 `reference` blob decodes to its plaintext. Encode direction: CP-010's output equals
//! the committed `software` blob, which `tools/fixture-ref/cp010_ref.py --check` proves liblz4 decodes. With
//! `NVSTX_CP010_SOFTWARE_OUT=<file>`, `software_blobs_match_the_committed_ones` writes this codec's blobs there instead,
//! for `cp010_ref.py --import-software`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeMap;

use nv_stx_cp_010_compression::{
    CodecError, Decoder, DecoderChoice, Encoded, FrameChecks, Lz4Form, MAX_LOGICAL_LEN,
    SoftwareCodec, select_decoder,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt");

struct Vector {
    name: String,
    form: Lz4Form,
    plaintext: Vec<u8>,
    reference: Vec<u8>,
    software: String,
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn form(name: &str) -> Lz4Form {
    match name {
        "block" => Lz4Form::Block,
        "frame-plain" => Lz4Form::Frame(FrameChecks::None),
        "frame-checked" => Lz4Form::Frame(FrameChecks::BlockAndContent),
        other => panic!("unknown form {other}"),
    }
}

fn vectors() -> Vec<Vector> {
    let mut plain = BTreeMap::new();
    let mut out = Vec::new();
    for block in VECTORS.split("\n\n") {
        let f: BTreeMap<&str, &str> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| l.split_once(" = ").unwrap())
            .collect();
        if let Some(case) = f.get("case") {
            plain.insert((*case).to_owned(), unhex(f["plaintext"]));
        } else if let Some(v) = f.get("vector") {
            let (form_name, case) = v.split_once('/').unwrap();
            out.push(Vector {
                name: (*v).to_owned(),
                form: form(form_name),
                plaintext: plain[case].clone(),
                reference: unhex(f["reference"]),
                software: f["software"].to_owned(),
            });
        }
    }
    out
}

#[test]
fn the_vector_file_covers_every_form_and_case() {
    let vs = vectors();
    assert_eq!(vs.len(), 15);
    for f in ["block/", "frame-plain/", "frame-checked/"] {
        assert_eq!(
            vs.iter().filter(|v| v.name.starts_with(f)).count(),
            5,
            "{f}"
        );
    }
}

#[test]
fn every_liblz4_blob_decodes_to_its_plaintext() {
    for v in vectors() {
        let out = SoftwareCodec
            .decode(v.form, &v.reference, v.plaintext.len())
            .unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(out, v.plaintext, "{}", v.name);
    }
}

#[test]
fn software_blobs_match_the_committed_ones() {
    let mut emitted = String::new();
    for v in vectors() {
        let got = match SoftwareCodec.encode(v.form, &v.plaintext).unwrap() {
            Encoded::Compressed(b) => {
                // and this codec decodes its own output back
                assert_eq!(
                    SoftwareCodec.decode(v.form, &b, v.plaintext.len()).unwrap(),
                    v.plaintext
                );
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            }
            Encoded::Incompressible => "incompressible".to_owned(),
        };
        emitted.push_str(&format!("vector = {}\nsoftware = {got}\n\n", v.name));
        if std::env::var_os("NVSTX_CP010_SOFTWARE_OUT").is_none() {
            assert_eq!(
                got, v.software,
                "{}: encode output differs from the liblz4-validated blob",
                v.name
            );
        }
    }
    if let Some(path) = std::env::var_os("NVSTX_CP010_SOFTWARE_OUT") {
        std::fs::write(path, emitted).unwrap();
    }
}

#[test]
fn incompressible_input_is_reported_not_stored_larger() {
    let v = vectors()
        .into_iter()
        .find(|v| v.name == "block/random-4096")
        .unwrap();
    for f in [
        Lz4Form::Block,
        Lz4Form::Frame(FrameChecks::None),
        Lz4Form::Frame(FrameChecks::BlockAndContent),
    ] {
        assert_eq!(
            SoftwareCodec.encode(f, &v.plaintext).unwrap(),
            Encoded::Incompressible,
            "{f:?}"
        );
    }
    // paired positive: compressible input in the same forms compresses
    let t = vectors()
        .into_iter()
        .find(|v| v.name == "block/text-4k")
        .unwrap();
    assert!(matches!(
        SoftwareCodec.encode(Lz4Form::Block, &t.plaintext).unwrap(),
        Encoded::Compressed(_)
    ));
}

#[test]
fn a_wrong_length_truncation_or_trailing_byte_is_refused() {
    for v in vectors() {
        let n = v.plaintext.len();
        // paired positive
        assert!(
            SoftwareCodec.decode(v.form, &v.reference, n).is_ok(),
            "{}",
            v.name
        );
        assert_eq!(
            SoftwareCodec.decode(v.form, &v.reference, n + 1),
            Err(CodecError::Malformed),
            "{} n+1",
            v.name
        );
        if n > 1 {
            assert_eq!(
                SoftwareCodec.decode(v.form, &v.reference, n - 1),
                Err(CodecError::Malformed),
                "{} n-1",
                v.name
            );
        }
        let short = &v.reference[..v.reference.len() - 1];
        assert_eq!(
            SoftwareCodec.decode(v.form, short, n),
            Err(CodecError::Malformed),
            "{} truncated",
            v.name
        );
        let mut long = v.reference.clone();
        long.push(0);
        assert_eq!(
            SoftwareCodec.decode(v.form, &long, n),
            Err(CodecError::Malformed),
            "{} trailing",
            v.name
        );
    }
}

#[test]
fn a_corrupted_byte_never_yields_the_plaintext() {
    // LZ4 block and checksum-free frames carry no integrity check (the record's SEAM-04 payload CRC and, when
    // encrypted, the AEAD do): a flipped byte may decode to other bytes, but never to the plaintext. With block and
    // content checksums the frame itself refuses it.
    for v in vectors() {
        let mut bad = v.reference.clone();
        let i = bad.len() / 2;
        bad[i] ^= 0x01;
        let r = SoftwareCodec.decode(v.form, &bad, v.plaintext.len());
        match v.form {
            Lz4Form::Frame(FrameChecks::BlockAndContent) => {
                assert_eq!(r, Err(CodecError::Malformed), "{}", v.name)
            }
            _ => assert_ne!(r.ok(), Some(v.plaintext.clone()), "{}", v.name),
        }
    }
}

#[test]
fn a_blob_of_one_form_is_refused_as_the_other() {
    for v in vectors()
        .into_iter()
        .filter(|v| v.name.ends_with("/text-4k"))
    {
        let other = match v.form {
            Lz4Form::Block => Lz4Form::Frame(FrameChecks::None),
            Lz4Form::Frame(_) => Lz4Form::Block,
        };
        assert_eq!(
            SoftwareCodec.decode(other, &v.reference, v.plaintext.len()),
            Err(CodecError::Malformed),
            "{}",
            v.name
        );
    }
}

#[test]
fn an_oversized_logical_length_is_refused_before_allocation() {
    let v = &vectors()[0];
    assert_eq!(
        SoftwareCodec.decode(v.form, &v.reference, MAX_LOGICAL_LEN + 1),
        Err(CodecError::LogicalLengthTooLarge(MAX_LOGICAL_LEN + 1))
    );
}

#[test]
fn doca_decoder_selection_fails_closed_and_never_yields_the_software_decoder() {
    assert!(matches!(
        select_decoder(DecoderChoice::Software),
        Ok(Decoder::Software(_))
    ));
    assert_eq!(
        select_decoder(DecoderChoice::Doca).err(),
        Some(CodecError::Unavailable(DecoderChoice::Doca))
    );
}

#[test]
fn a_frame_is_decoded_only_under_its_own_exact_descriptor() {
    let plain = Lz4Form::Frame(FrameChecks::None);
    let checked = Lz4Form::Frame(FrameChecks::BlockAndContent);
    for v in vectors()
        .into_iter()
        .filter(|v| v.name.starts_with("frame-"))
    {
        let n = v.plaintext.len();
        // paired positive: its own form decodes
        assert!(
            SoftwareCodec.decode(v.form, &v.reference, n).is_ok(),
            "{}",
            v.name
        );
        let other = if v.form == plain { checked } else { plain };
        assert_eq!(
            SoftwareCodec.decode(other, &v.reference, n),
            Err(CodecError::Malformed),
            "{} under the other frame form",
            v.name
        );
    }
    // a well-formed frame with another block size (256 KiB), built with lz4_flex directly, not with this codec
    let data = vectors()
        .into_iter()
        .find(|v| v.name == "frame-plain/text-4k")
        .unwrap()
        .plaintext;
    let mut fi = lz4_flex::frame::FrameInfo::new();
    fi.block_size = lz4_flex::frame::BlockSize::Max256KB;
    fi.block_mode = lz4_flex::frame::BlockMode::Independent;
    fi.content_size = Some(data.len() as u64);
    let mut enc = lz4_flex::frame::FrameEncoder::with_frame_info(fi, Vec::new());
    std::io::Write::write_all(&mut enc, &data).unwrap();
    let other_bd = enc.finish().unwrap();
    assert_eq!(
        SoftwareCodec.decode(plain, &other_bd, data.len()),
        Err(CodecError::Malformed)
    );
}

#[test]
fn the_proposed_compression_versions_map_each_form_and_nothing_else() {
    for (v, f) in [
        (1u16, Lz4Form::Block),
        (2, Lz4Form::Frame(FrameChecks::None)),
        (3, Lz4Form::Frame(FrameChecks::BlockAndContent)),
    ] {
        assert_eq!(Lz4Form::from_compression_version(v), Some(f));
        assert_eq!(f.compression_version(), v);
    }
    for v in [0u16, 4, u16::MAX] {
        assert_eq!(Lz4Form::from_compression_version(v), None, "{v}");
    }
}
