//! SEAM-05 §3.15 / SEAM-02 §3.16a (S4.6 slice 3): DM-CBE of `IoCapabilityFields` (struct code 0x0501 v1), both
//! halves. The CT-IO row is owed in the docs PR (nv-stx's ruling asks for a version-2 deny and a golden v1 vector).
//!
//! Oracle: `tests/vectors/io-capability-fields-v1.txt`, written by the independent reference
//! `tools/fixture-ref/dm_io_capability_ref.py` (its own big-endian writer from the ruling's text; `--check` reproduces
//! it). Every `ok` case decodes and re-encodes byte for byte; every `err` case is refused with its own error.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_types::Cbe;
use nv_stx_types::error::DomainError;
use nv_stx_types::io_capability::{IO_CAPABILITY_FIELDS_CBE_MAX, IoCapabilityFields};

const VECTORS: &str = include_str!("vectors/io-capability-fields-v1.txt");

struct Case {
    name: String,
    typ: String,
    bytes: Vec<u8>,
    expect: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: n.to_owned(),
                typ: String::new(),
                bytes: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(t) = line.strip_prefix("type=") {
            out.last_mut().unwrap().typ = t.to_owned();
        } else if let Some(h) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    out
}

fn case(name: &str) -> Case {
    cases().into_iter().find(|c| c.name == name).unwrap()
}

#[test]
fn io_fields_vectors_cover_both_halves() {
    let c = cases();
    assert_eq!(c.len(), 13);
    assert!(c.iter().all(|c| c.typ == "io"));
    assert_eq!(c.iter().filter(|c| c.expect == "ok").count(), 2);
    assert_eq!(
        c.iter().filter(|c| c.expect.starts_with("err=")).count(),
        11
    );
}

/// PRESERVE (the golden v1 vectors): each decodes, re-encodes byte for byte, and the struct value builds the same
/// bytes; the fingerprint is the 32 raw bytes after the presence byte.
#[test]
fn io_fields_golden_v1_round_trips() {
    let none = case("ok-none");
    assert_eq!(
        IoCapabilityFields::from_cbe_slice(&none.bytes).unwrap(),
        IoCapabilityFields {
            lock_token_fp: None
        }
    );
    assert_eq!(
        IoCapabilityFields {
            lock_token_fp: None
        }
        .to_cbe_vec(),
        none.bytes
    );
    let some = case("ok-fp");
    assert_eq!(some.bytes.len(), IO_CAPABILITY_FIELDS_CBE_MAX);
    let fp: [u8; 32] = some.bytes[5..].try_into().unwrap();
    let decoded = IoCapabilityFields::from_cbe_slice(&some.bytes).unwrap();
    assert_eq!(decoded.lock_token_fp, Some(fp));
    assert_eq!(decoded.to_cbe_vec(), some.bytes);
    assert_eq!(
        IoCapabilityFields {
            lock_token_fp: Some(fp)
        }
        .to_cbe_vec(),
        some.bytes
    );
}

/// DENY: every structural defect is refused with its own error, the version-2 form included (fail closed: never read
/// as version 1).
#[test]
fn io_fields_refuses_every_structural_defect() {
    for c in cases().iter().filter(|c| c.expect.starts_with("err=")) {
        let got = IoCapabilityFields::from_cbe_slice(&c.bytes)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let want = match c.expect.as_str() {
            "err=UnsupportedSchema" => DomainError::UnsupportedSchema,
            "err=MalformedEncoding" => DomainError::MalformedEncoding,
            other => panic!("[{}] unknown expectation {other}", c.name),
        };
        assert_eq!(got, want, "[{}]", c.name);
    }
    assert_eq!(
        IoCapabilityFields::from_cbe_slice(&case("err-version-2").bytes),
        Err(DomainError::UnsupportedSchema)
    );
}
