//! SEAM-15 §3.19 (0.3) `KeyTransportReport v1` canonical bytes (DM-CBE struct 0x1502) against the independent golden
//! vectors of `tools/fixture-ref/transport_report.py` (`tests/vectors/transport-report-v1.txt`). Valid cases decode,
//! re-encode byte-identically and give the reference's `meets_profile(hybrid-kms@1)` result; invalid cases are
//! refused by name (CT-KEY-25 for the unknown schema version, variant codes and profiles), each beside a valid twin.
//! Since SEAM-15 0.13 v1 is read-only: every v1 report decodes with no separation, keeps schema version 1 and
//! re-encodes to its own bytes (CT-KEY-46 compatibility half); construction (always v2) is `transport_report_v2.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_proto::lease_types::{
    HopProtection, KEY_TRANSPORT_REPORT_SCHEMA_VERSION_V1, KeyTransportReport, TransportMismatch,
};
use nv_stx_kms_proto::registry::TransportProfile;
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::profile::ProfileRef;

const VECTORS: &str = include_str!("vectors/transport-report-v1.txt");

struct Case {
    name: String,
    bytes: Vec<u8>,
    meets: Option<String>,
    error: Option<String>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: name.to_owned(),
                bytes: Vec::new(),
                meets: None,
                error: None,
            });
        } else if let Some(v) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(v);
        } else if let Some(v) = line.strip_prefix("meets=") {
            out.last_mut().unwrap().meets = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("error=") {
            out.last_mut().unwrap().error = Some(v.to_owned());
        } else {
            panic!("unexpected vector line: {line}");
        }
    }
    out
}

/// The reference's spelling of a `meets_profile` result.
fn meets_text(r: Result<(), TransportMismatch>) -> String {
    match r {
        Ok(()) => "ok".to_owned(),
        Err(TransportMismatch::Profile { reported }) => format!("Profile({reported:?})"),
        Err(TransportMismatch::TlsVersion(v)) => format!("TlsVersion({v:#06x})"),
        Err(TransportMismatch::CipherSuite(v)) => format!("CipherSuite({v:#06x})"),
        Err(TransportMismatch::KxGroup(v)) => format!("KxGroup({v:#06x})"),
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn vectors_cover_both_halves() {
    let all = cases();
    let valid = all.iter().filter(|c| c.meets.is_some()).count();
    let invalid = all.iter().filter(|c| c.error.is_some()).count();
    assert_eq!(valid, 9, "valid cases");
    assert_eq!(invalid, 31, "invalid cases");
    assert!(all.iter().all(|c| c.meets.is_some() != c.error.is_some()));
}

#[test]
fn valid_vectors_round_trip_and_meet_as_the_reference_says() {
    for c in cases().iter().filter(|c| c.meets.is_some()) {
        let r = KeyTransportReport::from_cbe_bytes(&c.bytes)
            .unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        assert_eq!(r.to_cbe_vec(), c.bytes, "{}: re-encode", c.name);
        // SEAM-15 INV-KEY-20: (0.13) a v1 report keeps its version and is never given a separation it did not carry.
        assert_eq!(
            r.schema_version(),
            KEY_TRANSPORT_REPORT_SCHEMA_VERSION_V1,
            "{}",
            c.name
        );
        assert_eq!(r.separation(), None, "{}: no inferred separation", c.name);
        assert_eq!(
            meets_text(r.meets_profile(TransportProfile::HybridKms1)),
            *c.meets.as_ref().unwrap(),
            "{}: meets_profile",
            c.name
        );
    }
}

#[test]
fn ct_key_25_invalid_vectors_are_refused_by_name() {
    for c in cases().iter().filter(|c| c.error.is_some()) {
        let e = KeyTransportReport::from_cbe_bytes(&c.bytes)
            .expect_err(&format!("{}: must be refused", c.name));
        assert_eq!(format!("{e:?}"), *c.error.as_ref().unwrap(), "{}", c.name);
    }
}

fn profile(id: &str, version: u16) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version,
    }
}

fn vector(name: &str) -> Vec<u8> {
    cases().into_iter().find(|c| c.name == name).unwrap().bytes
}

#[test]
fn embedded_report_decodes_through_the_cbe_trait_and_leaves_the_reader_after_it() {
    let report = KeyTransportReport::from_cbe_bytes(&vector("v-colocated-dev")).unwrap();
    let mut w = Writer::new();
    report.encode(&mut w);
    w.u32(0xDEAD_BEEF); // a following field of the embedding struct
    let bytes = w.into_bytes();
    let mut r = Reader::new(&bytes);
    assert_eq!(KeyTransportReport::decode(&mut r).unwrap(), report);
    assert_eq!(r.u32().unwrap(), 0xDEAD_BEEF);
    r.finish().unwrap();
    // Folded errors: an unknown schema version is UnsupportedSchema; a refused report is MalformedEncoding.
    for (name, want) in [
        ("x-schema-version-3", DomainError::UnsupportedSchema),
        (
            "x-dev-boundary-on-dedicated",
            DomainError::MalformedEncoding,
        ),
        ("x-transport-3", DomainError::MalformedEncoding),
        ("x-zero-authority", DomainError::InvalidId),
    ] {
        let b = vector(name);
        assert_eq!(
            KeyTransportReport::decode(&mut Reader::new(&b)),
            Err(want),
            "{name}"
        );
    }
}

#[test]
fn hop_protection_cbe_round_trips_and_refuses_bad_labels() {
    let hsm = profile("kms-custody-external-hsm", 1);
    let hop = HopProtection::new("kms-to-hsm".to_owned(), hsm.clone()).unwrap();
    assert_eq!(
        HopProtection::from_cbe_slice(&hop.to_cbe_vec()).unwrap(),
        hop
    );
    let mut w = Writer::new();
    w.name8(b"").unwrap();
    hsm.encode(&mut w);
    assert_eq!(
        HopProtection::from_cbe_slice(&w.into_bytes()),
        Err(DomainError::MalformedEncoding)
    );
}
