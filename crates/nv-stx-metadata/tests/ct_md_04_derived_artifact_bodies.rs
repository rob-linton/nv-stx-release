//! S3.5 slice 2 (SEAM-16 §3.17, WP-D2-05): the DerivedArtifact `0x17` body v1 (`schema_id` 0x0335), a derived output's
//! lineage record.
//!
//! - Golden: `schemas/records/md/fixtures/derived-artifact-bodies/v1/` is laid by `tools/fixture-ref/md_bodies.py`,
//!   which writes the protobuf wire format itself. Every `ok` fixture decodes to the values built here (independently
//!   of the reference) and re-encodes byte for byte; every negative is `MD_VALUE_MALFORMED`.
//! - Writers are held to the same rules: `encode_body` refuses what `decode_body` refuses, including the bounds the
//!   oracle does not commit as hex (65 sources, a 1,025-byte key, source keys one byte over 60 KiB).
//! - Max row: 64 sources whose keys fill the 60 KiB bound encode, and the whole value fits `MAX_VALUE_LEN`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::records::derived_artifact::{
    DERIVED_ARTIFACT_SCHEMA_ID, DependencyPolicy, DerivedArtifact, MAX_SOURCE_KEY_BYTES,
    MAX_SOURCES, SourceDependency,
};
use nv_stx_metadata::records::publication::{Body, decode_body, encode_body};
use std::path::PathBuf;

struct Fixture {
    name: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn load() -> Vec<Fixture> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/derived-artifact-bodies/v1");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display())) {
        let text = std::fs::read_to_string(e.unwrap().path()).unwrap();
        let (mut name, mut message, mut expect, mut hex) = (None, None, None, String::new());
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("# name: ") {
                name = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# message: ") {
                message = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# expect: ") {
                expect = Some(v.to_string());
            } else if !line.starts_with('#') && line != "-" {
                hex.push_str(line);
            }
        }
        assert_eq!(message.as_deref(), Some("DerivedArtifact"));
        let expect = expect.unwrap();
        assert!(expect == "ok" || expect == "MD_VALUE_MALFORMED", "{expect}");
        out.push(Fixture {
            name: name.unwrap(),
            ok: expect == "ok",
            bytes: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn b(byte: u8, n: usize) -> Vec<u8> {
    vec![byte; n]
}

fn src(bucket: u8, key: &[u8], generation: u8) -> SourceDependency {
    SourceDependency {
        bucket_id: b(bucket, 16),
        key: key.to_vec(),
        generation: b(generation, 16),
    }
}

/// The oracle's DA_ONE: one source, binding generation 1, a first hop, Dependent.
fn one() -> DerivedArtifact {
    DerivedArtifact {
        artifact_id: b(0x47, 16),
        sources: vec![src(0x65, b"photos/a.jpg", 0x61)],
        binding_id: b(0x43, 16),
        binding_generation: 1,
        release_digest: b(0xD1, 32),
        config_digest: b(0xC0, 32),
        hop_count: 1,
        policy: DependencyPolicy::Dependent.code(),
    }
}

/// 64 sources of one bucket and generation, keys `NNNN` then `k` filler, `len` bytes each, ascending.
fn wide(len: usize) -> Vec<SourceDependency> {
    (0..MAX_SOURCES)
        .map(|i| {
            let mut key = format!("{i:04}").into_bytes();
            key.resize(len, b'k');
            src(0x65, &key, 0x61)
        })
        .collect()
}

#[test]
fn s35_derived_artifact_bodies_golden() {
    let fx = load();
    let (ok, bad): (Vec<_>, Vec<_>) = fx.iter().partition(|f| f.ok);
    assert_eq!(
        (ok.len(), bad.len()),
        (2, 21),
        "fixture set changed: update both sides"
    );
    for f in ok {
        let want = match f.name.as_str() {
            "derived-artifact-one-source" => one(),
            "derived-artifact-three-sources" => DerivedArtifact {
                sources: vec![
                    src(0x65, b"a", 0x61),
                    src(0x65, b"a", 0x62),
                    src(0x6C, b"b", 0x61),
                ],
                binding_generation: 7,
                hop_count: 3,
                ..one()
            },
            other => panic!("ok fixture {other} has no expected value in this test"),
        };
        let got: DerivedArtifact =
            decode_body(&f.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", f.name));
        assert_eq!(got, want, "{}", f.name);
        assert_eq!(encode_body(&want).unwrap(), f.bytes, "{}: encode", f.name);
    }
    for f in bad {
        match decode_body::<DerivedArtifact>(&f.bytes) {
            Err(MdCodecError::ValueMalformed(_)) => {}
            other => panic!("{}: expected MD_VALUE_MALFORMED, got {other:?}", f.name),
        }
    }
    assert_eq!(DERIVED_ARTIFACT_SCHEMA_ID, 0x0335);
    assert_eq!(<DerivedArtifact as Body>::SCHEMA_ID, 0x0335);
}

/// The writer refuses every body the reader refuses, including the bounds the oracle states but does not commit.
#[test]
fn s35_derived_artifact_writers_are_held_to_the_reader_rules() {
    assert!(encode_body(&one()).is_ok());
    assert_eq!(one().artifact().map(|a| *a.as_bytes()), Some([0x47; 16]));
    let cases: Vec<(&str, DerivedArtifact)> = vec![
        (
            "65 sources",
            DerivedArtifact {
                sources: (0..65)
                    .map(|i| src(0x65, format!("{i:03}").as_bytes(), 0x61))
                    .collect(),
                ..one()
            },
        ),
        (
            "1,025-byte key",
            DerivedArtifact {
                sources: vec![src(0x65, &b(b'k', 1025), 0x61)],
                ..one()
            },
        ),
        (
            "unsorted",
            DerivedArtifact {
                sources: vec![src(0x65, b"b", 0x61), src(0x65, b"a", 0x61)],
                ..one()
            },
        ),
        (
            "duplicate",
            DerivedArtifact {
                sources: vec![src(0x65, b"a", 0x61), src(0x65, b"a", 0x61)],
                ..one()
            },
        ),
        (
            "binding_generation 0",
            DerivedArtifact {
                binding_generation: 0,
                ..one()
            },
        ),
        (
            "IndependentlyReleased",
            DerivedArtifact {
                policy: DependencyPolicy::IndependentlyReleased.code(),
                ..one()
            },
        ),
        (
            "keys one byte over 60 KiB",
            DerivedArtifact {
                sources: {
                    let mut s = wide(MAX_SOURCE_KEY_BYTES / MAX_SOURCES);
                    s[0].key.push(b'k');
                    s
                },
                ..one()
            },
        ),
    ];
    for (what, v) in cases {
        assert!(
            matches!(encode_body(&v), Err(MdCodecError::ValueMalformed(_))),
            "{what}"
        );
    }
}

/// Max row: the largest body the rules admit (64 sources, their keys exactly 60 KiB, every varint at its widest) is
/// 64,248 bytes, as the oracle derives (`md_bodies.py` DA_MAX_BODY_LEN; by hand: 120 fixed field bytes + 64 x 42
/// source overhead + 61,440 key bytes), and its whole value (66 bytes of §3.5 framing) fits under `MAX_VALUE_LEN`.
#[test]
fn s35_derived_artifact_max_row_fits_one_value() {
    use nv_stx_metadata::key::{DomainClass, KeyBuf, read_header};
    use nv_stx_metadata::value::{MAX_VALUE_LEN, ValueHeader, ValueProtection, encode_value};
    let max = DerivedArtifact {
        sources: wide(MAX_SOURCE_KEY_BYTES / MAX_SOURCES),
        binding_generation: u64::MAX,
        hop_count: 255,
        config_digest: b(0xFF, 32),
        ..one()
    };
    assert_eq!(
        max.sources.iter().map(|s| s.key.len()).sum::<usize>(),
        MAX_SOURCE_KEY_BYTES
    );
    let body = encode_body(&max).unwrap();
    assert_eq!(body.len(), 64_248);
    let (t, n) = ([0x31; 16], [0x32; 16]);
    let kb = KeyBuf::namespace(&t, &n, 0x17).unwrap();
    let kh = read_header(kb.as_bytes()).unwrap().0;
    let h = ValueHeader {
        domain: DomainClass::Namespace,
        family: 0x17,
        protection: ValueProtection::None,
        schema_id: DERIVED_ARTIFACT_SCHEMA_ID,
        schema_version: 1,
        flags: 0,
        owner_tenant: t,
        owner_namespace: n,
        record_revision: u64::MAX,
        required_caps: vec![],
        ext: vec![],
    };
    let v = encode_value(&kh, &h, &body).unwrap();
    assert_eq!(v.len(), 64_248 + 66);
    assert!(v.len() <= MAX_VALUE_LEN);
}
