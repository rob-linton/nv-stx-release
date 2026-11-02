//! CT-KEY-46 (SEAM-15 §3.19, 0.13; D35.2): `KeyTransportReport v2` (DM-CBE struct 0x1502, schema version 2) against
//! the independent golden vectors of `tools/fixture-ref/transport_report.py` (`tests/vectors/transport-report-v2.txt`).
//! v2 adds field 16 `separation` and rule 8: `kms-custody-dedicated-host` is reported as `Host` and never as card
//! separation, `kms-custody-dedicated-dpu` as `Dpu` (INV-KEY-20; SEAM-22 INV-KMS-28). Every new report is v2; the v1
//! compatibility half is `transport_report_v1.rs`. Every refusal is asserted by name beside an accepted twin.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_proto::lease_types::{
    AuthClass, HopProtection, KEY_TRANSPORT_REPORT_SCHEMA_VERSION,
    KEY_TRANSPORT_REPORT_SCHEMA_VERSION_V1, KEY_TRANSPORT_REPORT_STRUCT_CODE, KeyTransportReport,
    KeyTransportReportParts, KxClass, Separation, TransportKind, TransportMismatch,
    TransportReportError,
};
use nv_stx_kms_proto::registry::TransportProfile;
use nv_stx_types::canon::{Cbe, Reader};
use nv_stx_types::error::DomainError;
use nv_stx_types::id::KeyAuthorityId;
use nv_stx_types::profile::ProfileRef;

const VECTORS: &str = include_str!("vectors/transport-report-v2.txt");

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

fn vector(name: &str) -> Vec<u8> {
    cases().into_iter().find(|c| c.name == name).unwrap().bytes
}

/// The reference's spelling of a `meets_profile` result.
fn meets_text(r: Result<(), TransportMismatch>) -> String {
    match r {
        Ok(()) => "ok".to_owned(),
        Err(TransportMismatch::Profile { reported }) => format!("Profile({reported:?})"),
        Err(e) => format!("{e:?}"),
    }
}

fn profile(id: &str, version: u16) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version,
    }
}

/// The reference's base report (`BASE` in the generator) as constructor parts: hybrid-kms@1, dedicated DPU custody.
fn dedicated_dpu() -> KeyTransportReportParts {
    KeyTransportReportParts {
        authority: KeyAuthorityId::from_bytes(0x0A01u128.to_be_bytes()).unwrap(),
        profile: profile("hybrid-kms", 1),
        transport: TransportKind::Tcp,
        tls_version: 0x0304,
        cipher_suite: 0x1302,
        kx_group: 0x11EC,
        kx_class: KxClass::HybridPq,
        server_auth_alg: 0x0403,
        client_auth_alg: 0x0403,
        auth_class: AuthClass::Classical,
        resumed: false,
        fresh_kx_on_resumption: false,
        custody: profile("kms-custody-dedicated-dpu", 1),
        downstream_hops: Vec::new(),
        development_boundary: false,
        separation: Some(Separation::Dpu),
    }
}

fn dedicated_host() -> KeyTransportReportParts {
    KeyTransportReportParts {
        custody: profile("kms-custody-dedicated-host", 1),
        separation: Some(Separation::Host),
        ..dedicated_dpu()
    }
}

#[test]
fn vectors_cover_both_halves() {
    let all = cases();
    assert_eq!(all.iter().filter(|c| c.meets.is_some()).count(), 7);
    assert_eq!(all.iter().filter(|c| c.error.is_some()).count(), 12);
    assert!(all.iter().all(|c| c.meets.is_some() != c.error.is_some()));
}

#[test]
fn ct_key_46_valid_v2_vectors_round_trip_with_their_separation() {
    for c in cases().iter().filter(|c| c.meets.is_some()) {
        let r = KeyTransportReport::from_cbe_bytes(&c.bytes)
            .unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        assert_eq!(r.to_cbe_vec(), c.bytes, "{}: re-encode", c.name);
        assert_eq!(
            r.schema_version(),
            KEY_TRANSPORT_REPORT_SCHEMA_VERSION,
            "{}",
            c.name
        );
        let want = if c.name.ends_with("-host") {
            Separation::Host
        } else {
            Separation::Dpu
        };
        assert_eq!(r.separation(), Some(want), "{}: separation", c.name);
        assert_eq!(
            meets_text(r.meets_profile(TransportProfile::HybridKms1)),
            *c.meets.as_ref().unwrap(),
            "{}: meets_profile",
            c.name
        );
    }
}

#[test]
fn ct_key_46_invalid_v2_vectors_are_refused_by_name() {
    for c in cases().iter().filter(|c| c.error.is_some()) {
        let e = KeyTransportReport::from_cbe_bytes(&c.bytes)
            .expect_err(&format!("{}: must be refused", c.name));
        assert_eq!(format!("{e:?}"), *c.error.as_ref().unwrap(), "{}", c.name);
    }
}

#[test]
fn ct_key_46_new_reports_are_v2_and_encode_to_the_reference_bytes() {
    // The constructor path, not only decode-then-encode, matches the independent reference (moved here from the v1
    // suite when construction became v2-only).
    let dpu = KeyTransportReport::new(dedicated_dpu()).unwrap();
    assert_eq!(dpu.to_cbe_vec(), vector("v2-dedicated-dpu"));
    let host = KeyTransportReport::new(dedicated_host()).unwrap();
    assert_eq!(host.to_cbe_vec(), vector("v2-dedicated-host"));
    assert_eq!(host.separation(), Some(Separation::Host));
    // Hops supplied out of canonical order are held sorted, so the bytes are the reference's.
    let hsm = profile("kms-custody-external-hsm", 1);
    let two = KeyTransportReport::new(KeyTransportReportParts {
        custody: hsm.clone(),
        downstream_hops: vec![
            HopProtection::new("kms-to-hsm".to_owned(), hsm.clone()).unwrap(),
            HopProtection::new("hsm-backup".to_owned(), hsm.clone()).unwrap(),
        ],
        separation: Some(Separation::Host),
        ..dedicated_dpu()
    })
    .unwrap();
    assert_eq!(two.to_cbe_vec(), vector("v2-two-hops-host"));
    assert_eq!(two.downstream_hops()[0].hop(), "hsm-backup");
    assert_eq!(
        (
            KEY_TRANSPORT_REPORT_STRUCT_CODE,
            KEY_TRANSPORT_REPORT_SCHEMA_VERSION,
            KEY_TRANSPORT_REPORT_SCHEMA_VERSION_V1
        ),
        (0x1502, 2, 1)
    );
}

#[test]
fn ct_key_46_rule_8_separation_follows_the_custody() {
    // DENY: host custody never reported as card separation, and DPU custody never as host separation.
    assert_eq!(
        KeyTransportReport::new(KeyTransportReportParts {
            separation: Some(Separation::Dpu),
            ..dedicated_host()
        }),
        Err(TransportReportError::SeparationLabel)
    );
    assert_eq!(
        KeyTransportReport::new(KeyTransportReportParts {
            separation: Some(Separation::Host),
            ..dedicated_dpu()
        }),
        Err(TransportReportError::SeparationLabel)
    );
    // DENY: a new report must state its separation; only decoded v1 bytes lack one.
    assert_eq!(
        KeyTransportReport::new(KeyTransportReportParts {
            separation: None,
            ..dedicated_host()
        }),
        Err(TransportReportError::SeparationMissing)
    );
    assert_eq!(
        KeyTransportReport::new(KeyTransportReportParts {
            separation: None,
            ..dedicated_dpu()
        }),
        Err(TransportReportError::SeparationMissing)
    );
    // PRESERVE: the matching labels construct, and the other custody profiles take either boundary.
    KeyTransportReport::new(dedicated_host()).unwrap();
    KeyTransportReport::new(dedicated_dpu()).unwrap();
    for id in ["kms-custody-external-hsm", "kms-custody-tpm-bootstrap"] {
        for s in [Separation::Dpu, Separation::Host] {
            KeyTransportReport::new(KeyTransportReportParts {
                custody: profile(id, 1),
                separation: Some(s),
                ..dedicated_dpu()
            })
            .unwrap_or_else(|e| panic!("{id} {s:?}: {e:?}"));
        }
    }
    for s in [Separation::Dpu, Separation::Host] {
        KeyTransportReport::new(KeyTransportReportParts {
            transport: TransportKind::LocalUds,
            custody: profile("kms-custody-colocated-dev", 1),
            development_boundary: true,
            separation: Some(s),
            ..dedicated_dpu()
        })
        .unwrap_or_else(|e| panic!("colocated-dev {s:?}: {e:?}"));
    }
}

#[test]
fn ct_key_46_v2_embeds_and_folds_errors_like_v1() {
    let report = KeyTransportReport::from_cbe_bytes(&vector("v2-dedicated-host")).unwrap();
    let bytes = report.to_cbe_vec();
    let mut r = Reader::new(&bytes);
    assert_eq!(KeyTransportReport::decode(&mut r).unwrap(), report);
    r.finish().unwrap();
    for (name, want) in [
        ("x2-schema-version-3", DomainError::UnsupportedSchema),
        ("x2-separation-3", DomainError::MalformedEncoding),
        (
            "x2-host-custody-labelled-dpu",
            DomainError::MalformedEncoding,
        ),
        ("x2-v2-header-on-v1-body", DomainError::MalformedEncoding),
    ] {
        let b = vector(name);
        assert_eq!(
            KeyTransportReport::decode(&mut Reader::new(&b)),
            Err(want),
            "{name}"
        );
    }
}
