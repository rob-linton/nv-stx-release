//! CP-010's caller-buffer calls (D36: no copy and no per-record output allocation on the provider path; SEAM-16
//! INV-EXT-41). The oracles are the committed vectors: `encode_into` writes the committed `software` blob into the
//! caller's own buffer, and `decode_into` turns liblz4's `reference` blob into the plaintext in the caller's buffer.
//! Every refusal is paired with the call it refuses beside one that passes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeMap;

use nv_stx_cp_010_compression::{
    CodecError, DecoderChoice, EncodedLen, FrameChecks, Lz4Form, SoftwareCodec, max_encoded_len,
    select_decoder,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt");
const SENTINEL: u8 = 0xA5;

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
            let form = match form_name {
                "block" => Lz4Form::Block,
                "frame-plain" => Lz4Form::Frame(FrameChecks::None),
                "frame-checked" => Lz4Form::Frame(FrameChecks::BlockAndContent),
                other => panic!("unknown form {other}"),
            };
            out.push(Vector {
                name: (*v).to_owned(),
                form,
                plaintext: plain[case].clone(),
                reference: unhex(f["reference"]),
                software: f["software"].to_owned(),
            });
        }
    }
    assert!(out.len() >= 8, "harness: the vector file is present");
    out
}

#[test]
fn encode_into_writes_the_committed_blob_into_the_callers_buffer() {
    let codec = SoftwareCodec;
    for v in vectors() {
        let need = max_encoded_len(v.form, v.plaintext.len()).unwrap();
        let mut out = vec![SENTINEL; need];
        let got = codec.encode_into(v.form, &v.plaintext, &mut out).unwrap();
        if v.software == "incompressible" {
            assert_eq!(got, EncodedLen::Incompressible, "{}", v.name);
        } else {
            let EncodedLen::Compressed(n) = got else {
                panic!("{}: not compressed", v.name)
            };
            assert_eq!(out[..n], unhex(&v.software)[..], "{}", v.name);
            assert!(
                out[n..].iter().all(|b| *b == SENTINEL),
                "{}: wrote past its length",
                v.name
            );
        }
    }
}

#[test]
fn decode_into_writes_the_plaintext_into_the_callers_buffer() {
    let decoder = select_decoder(DecoderChoice::Software).unwrap();
    for v in vectors() {
        let mut out = vec![SENTINEL; v.plaintext.len()];
        decoder.decode_into(v.form, &v.reference, &mut out).unwrap();
        assert_eq!(out, v.plaintext, "{}", v.name);
    }
}

#[test]
fn an_output_buffer_one_byte_short_is_refused_and_the_exact_bound_passes() {
    let codec = SoftwareCodec;
    let v = vectors()
        .into_iter()
        .find(|v| v.software != "incompressible")
        .unwrap();
    let need = max_encoded_len(v.form, v.plaintext.len()).unwrap();
    let mut short = vec![0u8; need - 1];
    assert_eq!(
        codec.encode_into(v.form, &v.plaintext, &mut short),
        Err(CodecError::OutputTooSmall {
            need,
            have: need - 1
        })
    );
    let mut exact = vec![0u8; need];
    assert!(matches!(
        codec.encode_into(v.form, &v.plaintext, &mut exact),
        Ok(EncodedLen::Compressed(_))
    ));
}

#[test]
fn decode_into_a_buffer_of_another_length_is_refused() {
    let decoder = select_decoder(DecoderChoice::Software).unwrap();
    for v in vectors() {
        let mut longer = vec![0u8; v.plaintext.len() + 1];
        assert_eq!(
            decoder.decode_into(v.form, &v.reference, &mut longer),
            Err(CodecError::Malformed),
            "{}",
            v.name
        );
        if !v.plaintext.is_empty() {
            let mut shorter = vec![0u8; v.plaintext.len() - 1];
            assert_eq!(
                decoder.decode_into(v.form, &v.reference, &mut shorter),
                Err(CodecError::Malformed),
                "{}",
                v.name
            );
        }
        let mut exact = vec![0u8; v.plaintext.len()];
        assert!(
            decoder
                .decode_into(v.form, &v.reference, &mut exact)
                .is_ok()
        );
    }
}

#[test]
fn the_frame_bound_holds_for_incompressible_input_across_block_boundaries() {
    // a frame stores a block raw when it does not shrink: the bound must cover that for every block count
    let codec = SoftwareCodec;
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for len in [0usize, 1, 65535, 65536, 65537, 200_000] {
        let data: Vec<u8> = (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        for form in [
            Lz4Form::Block,
            Lz4Form::Frame(FrameChecks::None),
            Lz4Form::Frame(FrameChecks::BlockAndContent),
        ] {
            let need = max_encoded_len(form, len).unwrap();
            let mut out = vec![0u8; need];
            codec
                .encode_into(form, &data, &mut out)
                .unwrap_or_else(|e| panic!("{form:?} {len}: {e}"));
        }
    }
}
