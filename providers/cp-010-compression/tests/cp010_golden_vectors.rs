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
fn the_registry_compression_versions_map_each_form_and_nothing_else() {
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

const REGISTRY: &str = include_str!("../../../schemas/records/dm/representation-codes.v1.json");

/// `0x..` hex byte after `key ` in the registry's `version_forms` text, e.g. "FLG 0x68" → 0x68.
fn byte_after(text: &str, key: &str) -> Option<u8> {
    let rest = text.split(&format!("{key} 0x")).nth(1)?;
    u8::from_str_radix(rest.get(..2)?, 16).ok()
}

/// CP-010 against the committed SEAM-02 §3.11 registry (0.11), an oracle this crate does not write: the version set,
/// the form each version names, and the frame descriptor bytes the registry states.
#[test]
fn cp010_agrees_with_the_seam_02_lz4_registry() {
    let reg: serde_json::Value = serde_json::from_str(REGISTRY).unwrap();
    let row = reg["codes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "lz4" && r["from"] == "0x0102")
        .expect("harness: the lz4 row is in the registry");
    let versions: Vec<u16> = row["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| u16::try_from(v.as_u64().unwrap()).unwrap())
        .collect();
    assert_eq!(versions.len(), 3, "harness: three lz4 versions");
    // the versions CP-010 accepts are exactly the registry's
    let accepted: Vec<u16> = (0..=16)
        .chain([u16::MAX])
        .filter(|v| Lz4Form::from_compression_version(*v).is_some())
        .collect();
    assert_eq!(accepted, versions);
    let plaintext = "registry ".repeat(64).into_bytes();
    for v in versions {
        let text = row["version_forms"][v.to_string()].as_str().unwrap();
        let form = Lz4Form::from_compression_version(v).unwrap();
        assert_eq!(form.compression_version(), v);
        if text.starts_with("LZ4 block") {
            assert_eq!(form, Lz4Form::Block, "{v}: {text}");
            continue;
        }
        let checks = if text.contains("block and content checksums") {
            FrameChecks::BlockAndContent
        } else {
            FrameChecks::None
        };
        assert_eq!(form, Lz4Form::Frame(checks), "{v}: {text}");
        // the descriptor CP-010 writes is the one the registry fixes for the version (FLG, BD after the 4-byte magic)
        let Encoded::Compressed(frame) = SoftwareCodec.encode(form, &plaintext).unwrap() else {
            panic!("{v}: compressible input")
        };
        assert_eq!(Some(frame[4]), byte_after(text, "FLG"), "{v}: FLG");
        assert_eq!(Some(frame[5]), byte_after(text, "BD"), "{v}: BD");
        // paired positive: the record decodes under its own version
        assert_eq!(
            SoftwareCodec.decode(form, &frame, plaintext.len()).unwrap(),
            plaintext
        );
    }
}

// ------------------------------------------------------------------------------------------------ engine interchange
//
// Rule (SEAM-16 §3.32, XO ruling R-J): golden vectors prove interchangeability in both directions, each decoder reads every
// encoder's records of the named form to the same plaintext; CP-010 encoder output need not be byte-identical. The
// suite runs over every decoder `select_decoder` accepts in this build, through the engine-agnostic `Decoder` API, so
// a decoder added later runs the same assertions. Off card that set is the software decoder alone; the DOCA half is
// NOT_AVAILABLE (the DOCA decoder needs a device CP-015 lends, so `select_decoder` refuses it; its verifier is tested
// with a fake device in `cp010_device_verify.rs`) and is never simulated. The CT row naming this suite is a SEAM-16
// contract follow-up.

/// Every `DecoderChoice`. The match stops compiling when a choice is added, so the suite is extended with it.
fn every_choice() -> [DecoderChoice; 2] {
    let all = [DecoderChoice::Software, DecoderChoice::Doca];
    for c in all {
        match c {
            DecoderChoice::Software | DecoderChoice::Doca => {}
        }
    }
    all
}

/// The decoders this build can select, each checked to be the decoder its choice names (no substitution).
fn selectable() -> Vec<Decoder> {
    let mut out = Vec::new();
    for c in every_choice() {
        if let Ok(d) = select_decoder(c) {
            assert_eq!(
                d.choice(),
                c,
                "select_decoder({c:?}) returned another decoder"
            );
            out.push(d);
        }
    }
    out
}

#[test]
fn interchange_selection_is_explicit_and_fails_closed() {
    let sel: Vec<DecoderChoice> = selectable().iter().map(Decoder::choice).collect();
    // every build: the software decoder only, since no device is lent here (`select_decoder_with_device` takes one)
    assert_eq!(sel, [DecoderChoice::Software]);
    for c in every_choice() {
        if !sel.contains(&c) {
            // SEAM-16 INV-EXT-39: a refused choice is refused as itself, never answered with another decoder
            assert_eq!(select_decoder(c).err(), Some(CodecError::Unavailable(c)));
        }
    }
}

#[test]
fn interchange_every_decoder_reads_the_reference_and_the_software_records() {
    let vs = vectors();
    let decoders = selectable();
    assert!(vs.len() == 15 && !decoders.is_empty(), "harness: NO DATA");
    let mut software_blobs = 0;
    for d in &decoders {
        for v in &vs {
            let n = v.plaintext.len();
            // liblz4's record (the reference encoder)
            assert_eq!(
                d.decode(v.form, &v.reference, n).unwrap(),
                v.plaintext,
                "{:?} {}: reference",
                d.choice(),
                v.name
            );
            // this crate's encoder's committed record, which liblz4 also decodes (cp010_ref.py --check)
            if v.software != "incompressible" {
                assert_eq!(
                    d.decode(v.form, &unhex(&v.software), n).unwrap(),
                    v.plaintext,
                    "{:?} {}: software",
                    d.choice(),
                    v.name
                );
                software_blobs += 1;
            }
        }
    }
    assert!(software_blobs > 0, "harness: no software blob decoded");
}

#[test]
fn interchange_every_decoder_reads_what_the_encoder_writes_now() {
    let vs = vectors();
    let decoders = selectable();
    assert!(vs.len() == 15 && !decoders.is_empty(), "harness: NO DATA");
    for d in &decoders {
        for v in &vs {
            let Encoded::Compressed(blob) = SoftwareCodec.encode(v.form, &v.plaintext).unwrap()
            else {
                continue;
            };
            let n = v.plaintext.len();
            assert_eq!(
                d.decode(v.form, &blob, n).unwrap(),
                v.plaintext,
                "{:?} {}",
                d.choice(),
                v.name
            );
            // paired negative: the same record under a wrong logical length is refused, with no bytes
            assert_eq!(
                d.decode(v.form, &blob, n + 1),
                Err(CodecError::Malformed),
                "{:?} {}",
                d.choice(),
                v.name
            );
        }
    }
}
