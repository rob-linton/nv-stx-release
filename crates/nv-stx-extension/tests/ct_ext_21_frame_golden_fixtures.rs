//! CT-EXT-21 (golden-fixture half, frame layer): the `nvwk/1` header codec against hand-assembled fixtures in
//! `schemas/rpc/fixtures/ext-worker/frame-header.v1/` (SEAM-16 §3.12; F24: fixtures independent of the codec).
#![allow(clippy::unwrap_used)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fs;
use std::path::PathBuf;

use nv_stx_extension::rpc::frame::{FrameError, decode_header, encode_header};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/ext-worker/frame-header.v1")
}

struct Fixture {
    name: String,
    expect: String,
    max_body: u32,
    bytes: Vec<u8>,
}

fn parse(name: &str, text: &str) -> Fixture {
    let mut expect = String::new();
    let mut max_body = 0u32;
    let mut bytes = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("# expect:") {
            expect = v.trim().to_owned();
            continue;
        }
        if let Some(v) = line.strip_prefix("# max_body:") {
            max_body = v.trim().parse().unwrap();
            continue;
        }
        let data = line.split('#').next().unwrap_or("");
        for tok in data.split_whitespace() {
            bytes.push(u8::from_str_radix(tok, 16).unwrap());
        }
    }
    assert!(!expect.is_empty(), "{name}: no `# expect:` line");
    Fixture {
        name: name.to_owned(),
        expect,
        max_body,
        bytes,
    }
}

fn load() -> Vec<Fixture> {
    let mut out = Vec::new();
    for e in fs::read_dir(fixture_dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "hex") {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            out.push(parse(&name, &fs::read_to_string(&p).unwrap()));
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn error_name(e: FrameError) -> &'static str {
    match e {
        FrameError::Short => "Short",
        FrameError::BadMagic => "BadMagic",
        FrameError::VersionUnsupported => "VersionUnsupported",
        FrameError::UnknownType => "UnknownType",
        FrameError::UndefinedFlags => "UndefinedFlags",
        FrameError::BodyTooLarge => "BodyTooLarge",
        FrameError::ReservedNonZero => "ReservedNonZero",
    }
}

#[test]
fn ct_ext_21_frame_golden_fixtures() {
    let fixtures = load();
    // Harness health: the fixture set is present and has both halves, or the test would pass vacuously.
    assert!(
        fixtures.len() >= 10,
        "only {} fixtures found in {:?}",
        fixtures.len(),
        fixture_dir()
    );
    assert!(fixtures.iter().any(|f| f.expect == "ok"));
    assert!(fixtures.iter().any(|f| f.expect != "ok"));
    for f in &fixtures {
        match decode_header(&f.bytes, f.max_body) {
            Ok(h) => {
                assert_eq!(
                    f.expect, "ok",
                    "{}: decoded but expected {}",
                    f.name, f.expect
                );
                assert_eq!(
                    &encode_header(&h)[..],
                    &f.bytes[..],
                    "{}: re-encode differs",
                    f.name
                );
            }
            Err(e) => assert_eq!(error_name(e), f.expect, "{}", f.name),
        }
    }
}

/// The worker's copy of the codec (`nv-stx-plugin-sdk-rt::frame`, kept separate because the SDK depends on no
/// internal crate) gives the same verdict on every fixture, and re-encodes accepted headers byte for byte.
#[test]
fn ct_ext_21_worker_codec_agrees_with_fixtures() {
    use nv_stx_plugin_sdk_rt::frame as wf;
    let fixtures = load();
    assert!(fixtures.len() >= 10);
    for f in &fixtures {
        match wf::decode_header(&f.bytes, f.max_body) {
            Ok(h) => {
                assert_eq!(f.expect, "ok", "{}: worker decoded it", f.name);
                assert_eq!(&wf::encode_header(&h)[..], &f.bytes[..], "{}", f.name);
            }
            Err(e) => assert_eq!(format!("{e:?}"), f.expect, "{}", f.name),
        }
    }
}

#[test]
fn ct_ext_21_every_reject_class_has_a_fixture() {
    let fixtures = load();
    for class in [
        "Short",
        "BadMagic",
        "VersionUnsupported",
        "UnknownType",
        "UndefinedFlags",
        "BodyTooLarge",
        "ReservedNonZero",
    ] {
        assert!(
            fixtures.iter().any(|f| f.expect == class),
            "no fixture for {class}"
        );
    }
}
