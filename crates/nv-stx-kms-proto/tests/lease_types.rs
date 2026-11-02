//! SEAM-15 0.2 lease-path value types (`lease_types.rs`): `KeySelector` (§3.9), `AuthorityStamp` order (§3.11,
//! INV-KEY-08: the client-logic part of CT-KEY-15, unit level; the multi-card partition run is not claimed), and
//! `KeyTransportReport` labelling rules 1-6 and `meets_profile` (§3.19; INV-KEY-15, -16, -20, -25, -39). Every
//! refusal is asserted by name beside an accepted twin that differs only in the field under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, HopProtection, KeySelector, KeyTransportReport,
    KeyTransportReportParts, KxClass, Separation, TransportKind, TransportMismatch,
    TransportReportError,
};
use nv_stx_kms_proto::registry::{
    ProfileError, TLS_GROUP_X25519MLKEM768, TLS_SUITE_AES_256_GCM_SHA384, TLS_VERSION_1_3,
    TransportProfile,
};
use nv_stx_types::id::{KeyAuthorityId, KeyId, KmsMemberId};
use nv_stx_types::profile::ProfileRef;

/// IANA group code point of classical `x25519`, used only as a non-hybrid group.
const GROUP_X25519: u16 = 0x001D;
/// IANA TLS 1.2 version code point.
const TLS_VERSION_1_2: u16 = 0x0303;
/// IANA `TLS_AES_128_GCM_SHA256`.
const SUITE_AES_128_GCM: u16 = 0x1301;
/// IANA signature scheme `ecdsa_secp256r1_sha256`, a classical authentication algorithm.
const SIG_ECDSA_P256: u16 = 0x0403;

fn profile(id: &str, version: u16) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version,
    }
}

fn member(b: u8) -> KmsMemberId {
    KmsMemberId::from_bytes([b; 16]).unwrap()
}

/// An honest `hybrid-kms@1` session with dedicated-card custody that meets the profile.
fn hybrid_dedicated() -> KeyTransportReportParts {
    KeyTransportReportParts {
        authority: KeyAuthorityId::from_bytes([0x0a; 16]).unwrap(),
        profile: profile("hybrid-kms", 1),
        transport: TransportKind::Tcp,
        tls_version: TLS_VERSION_1_3,
        cipher_suite: TLS_SUITE_AES_256_GCM_SHA384,
        kx_group: TLS_GROUP_X25519MLKEM768,
        kx_class: KxClass::HybridPq,
        server_auth_alg: SIG_ECDSA_P256,
        client_auth_alg: SIG_ECDSA_P256,
        auth_class: AuthClass::Classical,
        resumed: false,
        fresh_kx_on_resumption: false,
        custody: profile("kms-custody-dedicated-dpu", 1),
        downstream_hops: Vec::new(),
        development_boundary: false,
        separation: Some(Separation::Dpu),
    }
}

/// The same session with colocated development custody over the local socket.
fn hybrid_colocated_dev() -> KeyTransportReportParts {
    KeyTransportReportParts {
        transport: TransportKind::LocalUds,
        custody: profile("kms-custody-colocated-dev", 1),
        development_boundary: true,
        ..hybrid_dedicated()
    }
}

fn build(parts: KeyTransportReportParts) -> Result<KeyTransportReport, TransportReportError> {
    KeyTransportReport::new(parts)
}

#[test]
fn key_selector_exact_compares_key_and_version() {
    let k = KeyId::from_bytes([0x6b; 16]).unwrap();
    let v1 = KeySelector::Exact {
        key_id: k,
        version: KeyVersion::new(1).unwrap(),
    };
    let v2 = KeySelector::Exact {
        key_id: k,
        version: KeyVersion::new(2).unwrap(),
    };
    assert_eq!(v1, v1);
    assert_ne!(v1, v2);
    assert_ne!(v1, KeySelector::CurrentForWrite);
}

#[test]
fn authority_stamp_lower_is_stale_equal_or_higher_is_not() {
    let seen = AuthorityStamp::new(5, 100, member(0x10));
    // DENY: a lower term, or the same term with a lower index, is stale (INV-KEY-08).
    assert!(AuthorityStamp::new(4, 100, member(0x10)).is_stale_against(&seen));
    assert!(AuthorityStamp::new(5, 99, member(0x10)).is_stale_against(&seen));
    // Lexicographic, not a sum: a lower term loses even with a far higher index.
    assert!(AuthorityStamp::new(4, u64::MAX, member(0xff)).is_stale_against(&seen));
    // PRESERVE: equal (a retry) and higher are not stale.
    assert!(!seen.is_stale_against(&seen));
    assert!(!AuthorityStamp::new(5, 101, member(0x10)).is_stale_against(&seen));
    assert!(!AuthorityStamp::new(6, 0, member(0x01)).is_stale_against(&seen));
    // Equal term and index: ordered by member bytes, so the order stays total.
    assert!(AuthorityStamp::new(5, 100, member(0x0f)).is_stale_against(&seen));
    assert!(!AuthorityStamp::new(5, 100, member(0x11)).is_stale_against(&seen));
    let s = AuthorityStamp::new(7, 8, member(0x22));
    assert_eq!(
        (s.term(), s.commit_index(), s.member_id()),
        (7, 8, member(0x22))
    );
}

#[test]
fn honest_reports_are_built_and_keep_their_fields() {
    let r = build(hybrid_dedicated()).unwrap();
    assert_eq!(r.transport_profile(), TransportProfile::HybridKms1);
    assert!(!r.development_boundary());
    assert_eq!(r.kx_class(), KxClass::HybridPq);
    assert_eq!(r.auth_class(), AuthClass::Classical);
    assert_eq!(r.custody(), &profile("kms-custody-dedicated-dpu", 1));
    let dev = build(hybrid_colocated_dev()).unwrap();
    assert!(dev.development_boundary());
    assert_eq!(dev.transport(), TransportKind::LocalUds);
    for id in ["kms-custody-external-hsm", "kms-custody-tpm-bootstrap"] {
        build(KeyTransportReportParts {
            custody: profile(id, 1),
            ..hybrid_dedicated()
        })
        .unwrap();
    }
}

#[test]
fn development_boundary_must_match_colocated_custody() {
    // INV-KEY-39, both directions, beside the accepted twins above.
    assert_eq!(
        build(KeyTransportReportParts {
            development_boundary: false,
            ..hybrid_colocated_dev()
        }),
        Err(TransportReportError::DevelopmentBoundary)
    );
    assert_eq!(
        build(KeyTransportReportParts {
            development_boundary: true,
            ..hybrid_dedicated()
        }),
        Err(TransportReportError::DevelopmentBoundary)
    );
}

#[test]
fn ct_key_25_unknown_transport_or_custody_profile_refused() {
    // Unknown transport profile id, unknown version, and a registered id at the wrong version.
    for p in [
        profile("hybrid-kms-x", 1),
        profile("hybrid-kms", 2),
        profile("tls13", 1),
    ] {
        assert_eq!(
            build(KeyTransportReportParts {
                profile: p,
                ..hybrid_dedicated()
            }),
            Err(TransportReportError::UnknownProfile)
        );
    }
    // Unknown custody id, and a known custody id at an unknown version.
    for c in [
        profile("kms-custody-cloud", 1),
        profile("kms-custody-dedicated-dpu", 2),
    ] {
        assert_eq!(
            build(KeyTransportReportParts {
                custody: c,
                ..hybrid_dedicated()
            }),
            Err(TransportReportError::UnknownCustody)
        );
    }
    // The reserved colocated production profile is recognised and refused, with either boundary value.
    for boundary in [false, true] {
        assert_eq!(
            build(KeyTransportReportParts {
                custody: profile("kms-custody-colocated-production", 1),
                development_boundary: boundary,
                ..hybrid_dedicated()
            }),
            Err(TransportReportError::CustodyNotImplemented)
        );
    }
}

#[test]
fn kx_class_must_be_the_class_of_the_group() {
    // INV-KEY-20: a classical group labelled hybrid PQ is an overclaim; the hybrid group labelled classical is a
    // mislabel. The honest classical report is accepted (and then fails meets_profile, below).
    assert_eq!(
        build(KeyTransportReportParts {
            kx_group: GROUP_X25519,
            ..hybrid_dedicated()
        }),
        Err(TransportReportError::KxClassLabel)
    );
    assert_eq!(
        build(KeyTransportReportParts {
            kx_class: KxClass::Classical,
            ..hybrid_dedicated()
        }),
        Err(TransportReportError::KxClassLabel)
    );
    build(KeyTransportReportParts {
        kx_group: GROUP_X25519,
        kx_class: KxClass::Classical,
        ..hybrid_dedicated()
    })
    .unwrap();
}

#[test]
fn hybrid_kms_is_never_labelled_pq_authenticated() {
    // INV-KEY-20 under hybrid-kms@1 and legacy-classical-only@1.
    for p in [
        profile("hybrid-kms", 1),
        profile("legacy-classical-only", 1),
    ] {
        for a in [AuthClass::Pq, AuthClass::Hybrid] {
            assert_eq!(
                build(KeyTransportReportParts {
                    profile: p.clone(),
                    auth_class: a,
                    ..hybrid_dedicated()
                }),
                Err(TransportReportError::AuthClassLabel)
            );
        }
        build(KeyTransportReportParts {
            profile: p,
            ..hybrid_dedicated()
        })
        .unwrap();
    }
    // The M2 PQ-authenticated profile may report a PQ class (its acceptance is refused by meets_profile below).
    build(KeyTransportReportParts {
        profile: profile("pqc-authenticated-kms", 1),
        auth_class: AuthClass::Pq,
        ..hybrid_dedicated()
    })
    .unwrap();
}

#[test]
fn fresh_kx_needs_a_resumption() {
    assert_eq!(
        build(KeyTransportReportParts {
            fresh_kx_on_resumption: true,
            ..hybrid_dedicated()
        }),
        Err(TransportReportError::FreshKxWithoutResumption)
    );
    build(KeyTransportReportParts {
        resumed: true,
        fresh_kx_on_resumption: true,
        ..hybrid_dedicated()
    })
    .unwrap();
}

#[test]
fn hop_labels_are_checked() {
    let hsm = profile("kms-custody-external-hsm", 1);
    for bad in ["", "kms\nhsm", "hsm\u{7f}"] {
        assert_eq!(
            HopProtection::new(bad.to_owned(), hsm.clone()),
            Err(TransportReportError::HopLabel)
        );
    }
    let hop = HopProtection::new("kms-to-hsm".to_owned(), hsm.clone()).unwrap();
    assert_eq!((hop.hop(), hop.protection_profile()), ("kms-to-hsm", &hsm));
    let r = build(KeyTransportReportParts {
        downstream_hops: vec![hop.clone()],
        ..hybrid_dedicated()
    })
    .unwrap();
    assert_eq!(r.downstream_hops(), &[hop]);
}

#[test]
fn hop_labels_are_name_types_and_hops_are_distinct() {
    // Rule 7 (0.3): at most 63 bytes, the SEAM-02 name type; 63 accepted, 64 refused.
    let hsm = profile("kms-custody-external-hsm", 1);
    assert!(HopProtection::new("a".repeat(63), hsm.clone()).is_ok());
    assert_eq!(
        HopProtection::new("a".repeat(64), hsm.clone()),
        Err(TransportReportError::HopLabel)
    );
    // A multi-byte label is measured in bytes: 21 three-byte characters = 63 bytes passes, 22 = 66 fails.
    assert!(HopProtection::new("€".repeat(21), hsm.clone()).is_ok());
    assert_eq!(
        HopProtection::new("€".repeat(22), hsm.clone()),
        Err(TransportReportError::HopLabel)
    );
    // Distinct hops: the same hop twice is refused; two different hops are kept, in canonical order.
    let a = HopProtection::new("kms-to-hsm".to_owned(), hsm.clone()).unwrap();
    let b = HopProtection::new("hsm-backup".to_owned(), hsm.clone()).unwrap();
    assert_eq!(
        build(KeyTransportReportParts {
            downstream_hops: vec![a.clone(), a.clone()],
            ..hybrid_dedicated()
        }),
        Err(TransportReportError::DuplicateHop)
    );
    let r = build(KeyTransportReportParts {
        downstream_hops: vec![a.clone(), b.clone()],
        ..hybrid_dedicated()
    })
    .unwrap();
    assert_eq!(r.downstream_hops(), &[b, a]);
}

#[test]
fn meets_profile_accepts_the_pinned_hybrid_session() {
    // PRESERVE half for every refusal below; resumption with a fresh exchange is acceptable too.
    build(hybrid_dedicated())
        .unwrap()
        .meets_profile(TransportProfile::HybridKms1)
        .unwrap();
    build(hybrid_colocated_dev())
        .unwrap()
        .meets_profile(TransportProfile::HybridKms1)
        .unwrap();
    build(KeyTransportReportParts {
        resumed: true,
        fresh_kx_on_resumption: true,
        ..hybrid_dedicated()
    })
    .unwrap()
    .meets_profile(TransportProfile::HybridKms1)
    .unwrap();
}

#[test]
fn meets_profile_refuses_each_weaker_negotiation_by_name() {
    let refuse = |parts: KeyTransportReportParts| {
        build(parts)
            .expect("an honest report is built even when the profile refuses it")
            .meets_profile(TransportProfile::HybridKms1)
            .unwrap_err()
    };
    // INV-KEY-15: version, suite and group pins.
    assert_eq!(
        refuse(KeyTransportReportParts {
            tls_version: TLS_VERSION_1_2,
            ..hybrid_dedicated()
        }),
        TransportMismatch::TlsVersion(TLS_VERSION_1_2)
    );
    assert_eq!(
        refuse(KeyTransportReportParts {
            cipher_suite: SUITE_AES_128_GCM,
            ..hybrid_dedicated()
        }),
        TransportMismatch::CipherSuite(SUITE_AES_128_GCM)
    );
    assert_eq!(
        refuse(KeyTransportReportParts {
            kx_group: GROUP_X25519,
            kx_class: KxClass::Classical,
            ..hybrid_dedicated()
        }),
        TransportMismatch::KxGroup(GROUP_X25519)
    );
    // INV-KEY-16: a resumption without a fresh exchange.
    assert_eq!(
        refuse(KeyTransportReportParts {
            resumed: true,
            ..hybrid_dedicated()
        }),
        TransportMismatch::ResumptionWithoutFreshKx
    );
    // INV-KEY-17: another profile never stands in for the required one.
    assert_eq!(
        refuse(KeyTransportReportParts {
            profile: profile("legacy-classical-only", 1),
            ..hybrid_dedicated()
        }),
        TransportMismatch::Profile {
            reported: TransportProfile::LegacyClassicalOnly1
        }
    );
}

#[test]
fn meets_profile_fails_closed_for_profiles_without_pins() {
    let pqc = build(KeyTransportReportParts {
        profile: profile("pqc-authenticated-kms", 1),
        auth_class: AuthClass::Pq,
        ..hybrid_dedicated()
    })
    .unwrap();
    assert_eq!(
        pqc.meets_profile(TransportProfile::PqcAuthenticatedKms1),
        Err(TransportMismatch::ProfileNotPinned(
            ProfileError::NotImplemented
        ))
    );
    let legacy = build(KeyTransportReportParts {
        profile: profile("legacy-classical-only", 1),
        ..hybrid_dedicated()
    })
    .unwrap();
    assert_eq!(
        legacy.meets_profile(TransportProfile::LegacyClassicalOnly1),
        Err(TransportMismatch::ProfileNotPinned(
            ProfileError::ExplicitSelectionRequired
        ))
    );
}
