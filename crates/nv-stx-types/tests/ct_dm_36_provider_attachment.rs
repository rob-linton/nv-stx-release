//! SEAM-02 CT-DM-36 (0.26): DM-CBE of `ProviderAttachment` (struct code 0x0203), both halves.
//!
//! Oracle: `tests/vectors/provider-attachment-v1.txt`, written by the independent reference
//! `tools/fixture-ref/dm_provider_attachment_ref.py` (its own big-endian writer from the seam text; `--check`
//! reproduces it). Every `ok` case decodes and re-encodes byte for byte, and `new` builds the same bytes; every `err`
//! case is refused with its own error. `new` refuses what the decoder refuses (INV-DM-46).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_types::attachment::{
    PROVIDER_ATTACHMENT_BYTES_MAX, PROVIDER_ATTACHMENT_CBE_MAX, ProviderAttachment,
};
use nv_stx_types::error::DomainError;
use nv_stx_types::id::{PackageId, ReleaseId};
use nv_stx_types::{ArtifactDigest, Cbe, ProviderRef};

const VECTORS: &str = include_str!("vectors/provider-attachment-v1.txt");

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

/// The oracle's provider: package `00..01`, release `00..02`, digest 32 x 0x5A.
fn provider() -> ProviderRef {
    let mut package = [0u8; 16];
    package[15] = 1;
    let mut release = [0u8; 16];
    release[15] = 2;
    ProviderRef {
        package: PackageId::from_bytes(package).unwrap(),
        release: ReleaseId::from_bytes(release).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x5A; 32]),
    }
}

#[test]
fn ct_dm_36_vectors_cover_both_halves() {
    let c = cases();
    assert_eq!(c.len(), 12);
    assert!(c.iter().all(|c| c.typ == "attachment"));
    assert_eq!(c.iter().filter(|c| c.expect == "ok").count(), 3);
    assert_eq!(c.iter().filter(|c| c.expect.starts_with("err=")).count(), 9);
}

/// PRESERVE: every reference value decodes and re-encodes byte for byte; the largest is the documented bound.
#[test]
fn ct_dm_36_reference_values_round_trip() {
    for c in cases().iter().filter(|c| c.expect == "ok") {
        let a = ProviderAttachment::from_cbe_slice(&c.bytes)
            .unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(a.to_cbe_vec(), c.bytes, "[{}]", c.name);
        assert_eq!(a.provider(), &provider(), "[{}]", c.name);
    }
    assert_eq!(case("ok-max").bytes.len(), PROVIDER_ATTACHMENT_CBE_MAX);
    assert_eq!(PROVIDER_ATTACHMENT_CBE_MAX, 1096);
}

/// PRESERVE with the constructor: `new` builds exactly the reference bytes, and the accessors return its inputs.
#[test]
fn ct_dm_36_new_builds_the_reference_bytes() {
    let min = ProviderAttachment::new(provider(), 1, vec![0x42]).unwrap();
    assert_eq!(min.to_cbe_vec(), case("ok-min").bytes);
    assert_eq!(min.schema().get(), 1);
    assert_eq!(min.provider_bytes(), &[0x42]);
    let seven = ProviderAttachment::new(provider(), 7, vec![0xA5; 16]).unwrap();
    assert_eq!(seven.to_cbe_vec(), case("ok-schema-7").bytes);
    let payload: Vec<u8> = (0..PROVIDER_ATTACHMENT_BYTES_MAX)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let max = ProviderAttachment::new(provider(), 0xFFFF, payload).unwrap();
    assert_eq!(max.to_cbe_vec(), case("ok-max").bytes);
}

/// DENY: each reference negative is refused with its own error.
#[test]
fn ct_dm_36_reference_negatives_are_refused() {
    for c in cases().iter().filter(|c| c.expect.starts_with("err=")) {
        let want = c.expect.strip_prefix("err=").unwrap();
        let e = ProviderAttachment::from_cbe_slice(&c.bytes)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let got = format!("{e:?}");
        assert!(got.starts_with(want), "[{}] want {want}, got {got}", c.name);
    }
}

/// DENY: `new` refuses schema 0, empty bytes and 1,025 bytes; "no provider" is absence, not an empty attachment.
#[test]
fn ct_dm_36_new_refuses_what_the_decoder_refuses() {
    for (schema, bytes) in [
        (0u16, vec![1u8]),
        (1, Vec::new()),
        (1, vec![0; PROVIDER_ATTACHMENT_BYTES_MAX + 1]),
    ] {
        assert_eq!(
            ProviderAttachment::new(provider(), schema, bytes),
            Err(DomainError::MalformedEncoding)
        );
    }
}

/// DENY: every truncation of the smallest valid attachment is refused.
#[test]
fn ct_dm_36_every_truncation_is_refused() {
    let full = case("ok-min").bytes;
    for n in 0..full.len() {
        assert!(
            ProviderAttachment::from_cbe_slice(&full[..n]).is_err(),
            "prefix of {n} bytes accepted"
        );
    }
}

/// The provider's bytes never appear in `Debug` (they are the provider's, and may be sensitive).
#[test]
fn ct_dm_36_debug_shows_the_length_not_the_bytes() {
    let a = ProviderAttachment::new(provider(), 7, b"secret-retention".to_vec()).unwrap();
    let d = format!("{a:?}");
    assert!(d.contains("len: 16"), "{d}");
    assert!(!d.contains("secret"), "{d}");
}
