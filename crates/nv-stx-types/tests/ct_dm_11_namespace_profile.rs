//! CT-DM-11 (SEAM-02 §10): trust class and `profile_id` immutable; a downgrade-class change without
//! `allow_downgrade_class` is refused; a confidential profile accepts tightening only. Also the baseline admission
//! (INV-DM-10/11): an unknown or confidential class refuses and never defaults to baseline.
//!
//! The oracles are the seam document's own tables (§3.9 field table, §3.12 capability registry), read at test time,
//! not the code's constants.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;

use nv_stx_types::error::DomainError;
use nv_stx_types::generation::{PolicyGeneration, ProfileVersion};
use nv_stx_types::id::{NamespaceId, NamespaceProfileId, TenantId};
use nv_stx_types::profile::{
    AlgId, AlgorithmCapabilities, CapabilityId, CapabilityLevel, CapabilityRequirement,
    ChangeClass, EncryptionDefault, IMMUTABLE_FIELDS, KeyProfileSelection, MetadataValueProtection,
    NamespaceDefaults, NamespaceSecurityProfile, ProfileRef, ProviderAdmissions,
    REGISTERED_CAPABILITIES, SchemaVersion, Selection, TransportCapabilities, TrustClass,
};
use nv_stx_types::repr::ReprTag;
use nv_stx_types::scope::NamespaceScope;

const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");

/// The rows of the first table after `heading`: cells split on `|`, header and separator dropped.
fn table_after(heading: &str) -> Vec<Vec<String>> {
    let start = SEAM02.find(heading).unwrap_or_else(|| panic!("{heading}"));
    SEAM02[start..]
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| l.split('|').map(|c| c.trim().to_owned()).collect())
        .collect()
}

fn tick(s: &str) -> String {
    s.split('`').nth(1).unwrap_or_default().to_owned()
}

fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn cap(id: &str, level: CapabilityLevel) -> CapabilityRequirement {
    CapabilityRequirement {
        id: id.parse().unwrap(),
        level,
        min_version: 1,
    }
}

fn baseline() -> NamespaceSecurityProfile {
    NamespaceSecurityProfile {
        schema: SchemaVersion::V1_0,
        profile_id: NamespaceProfileId::from_bytes([7; 16]).unwrap(),
        profile_version: ProfileVersion::new(1).unwrap(),
        base_profile: ProfileRef {
            id: "trusted-infrastructure".parse().unwrap(),
            version: 1,
        },
        owner: scope(2),
        trust_class: TrustClass::TrustedInfrastructure,
        policy_generation: PolicyGeneration::new(3).unwrap(),
        admitted_hardware: ["dev-bf3-b3220-doca-3_5_0098".parse().unwrap()].into(),
        algorithms: AlgorithmCapabilities {
            encryption_suites: [ReprTag {
                code: 0x0202,
                version: 1,
            }]
            .into(),
            compression_codecs: [ReprTag {
                code: 0x0102,
                version: 2,
            }]
            .into(),
            fingerprint_algs: [AlgId::new(0x0601).unwrap()].into(),
        },
        transport: TransportCapabilities {
            allowed: ["format.record".parse().unwrap()].into(),
            plaintext_rdma_permitted: false,
        },
        providers: ProviderAdmissions::default(),
        defaults: NamespaceDefaults {
            encryption: EncryptionDefault::None,
            compression: Selection::None,
            dedup: Selection::None,
        },
        key_profiles: KeyProfileSelection::None,
        required: [cap("format.record", CapabilityLevel::Required)].into(),
        extensions: Default::default(),
        metadata_value_protection: MetadataValueProtection::None,
    }
}

/// The next version of `p` with `edit` applied.
fn next(
    p: &NamespaceSecurityProfile,
    edit: impl FnOnce(&mut NamespaceSecurityProfile),
) -> NamespaceSecurityProfile {
    let mut n = p.clone();
    n.profile_version = p.profile_version.next().unwrap();
    edit(&mut n);
    n
}

fn confidential() -> NamespaceSecurityProfile {
    let mut p = baseline();
    p.trust_class = TrustClass::ConfidentialNamespace;
    p.base_profile.id = "confidential-namespace".parse().unwrap();
    p
}

/// §3.9's field table, read from the seam: the fields marked "Mutable after creation: No" are exactly the code's
/// immutable set, and every row names a field of the struct.
#[test]
fn immutable_fields_match_the_seam_table() {
    let rows = table_after("### 3.9 NamespaceSecurityProfile");
    let fields: Vec<String> = rows.iter().map(|r| tick(&r[1])).collect();
    assert_eq!(fields.len(), 15, "§3.9 lists 15 fields: {fields:?}");
    let seam_immutable: BTreeSet<String> = rows
        .iter()
        .filter(|r| r[3] == "No")
        .map(|r| tick(&r[1]))
        .collect();
    let ours: BTreeSet<String> = IMMUTABLE_FIELDS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(seam_immutable, ours);
    let shown = format!("{:?}", baseline());
    for f in &fields {
        assert!(shown.contains(&format!("{f}: ")), "struct lacks {f}");
    }
}

/// DENY: each immutable field refuses a change, with the downgrade flag set or not. PRESERVE: the same profile with
/// only its version advanced is an ordinary change.
#[test]
fn trust_class_and_profile_identity_are_immutable() {
    let p = baseline();
    let changes: [(&str, NamespaceSecurityProfile, DomainError); 4] = [
        (
            "trust_class",
            next(&p, |n| n.trust_class = TrustClass::ConfidentialNamespace),
            DomainError::TrustClassImmutable,
        ),
        (
            "profile_id",
            next(&p, |n| {
                n.profile_id = NamespaceProfileId::from_bytes([8; 16]).unwrap();
            }),
            DomainError::ProfileDowngradeForbidden,
        ),
        (
            "base_profile",
            next(&p, |n| n.base_profile.version = 2),
            DomainError::ProfileDowngradeForbidden,
        ),
        (
            "owner",
            next(&p, |n| n.owner = scope(9)),
            DomainError::ProfileDowngradeForbidden,
        ),
    ];
    let named: BTreeSet<&str> = changes.iter().map(|c| c.0).collect();
    assert_eq!(named, IMMUTABLE_FIELDS.iter().copied().collect());
    for (field, n, want) in &changes {
        for flag in [false, true] {
            assert_eq!(p.check_change(n, flag), Err(*want), "{field}, flag {flag}");
        }
    }
    // PRESERVE
    assert_eq!(
        p.check_change(&next(&p, |_| {}), false),
        Ok(ChangeClass::Ordinary)
    );
    // a change must advance the version by exactly one
    assert_eq!(
        p.check_change(&p.clone(), false),
        Err(DomainError::StaleGeneration)
    );
}

/// DENY: each downgrade-class change (§3.9: removing a Required capability, adding a transport permission, widening
/// admitted_hardware) is refused without `allow_downgrade_class`. ALLOW: with it, the change is admitted and
/// classified as downgrade-class; a tightening needs no flag.
#[test]
fn a_downgrade_class_change_needs_the_flag() {
    let p = baseline();
    let downgrades = [
        (
            "removes a Required capability",
            next(&p, |n| n.required.clear()),
        ),
        (
            "makes a Required capability Optional",
            next(&p, |n| {
                n.required = [cap("format.record", CapabilityLevel::Optional)].into()
            }),
        ),
        (
            "adds a transport permission",
            next(&p, |n| {
                n.transport
                    .allowed
                    .insert("transport.rdma.plaintext".parse().unwrap());
            }),
        ),
        (
            "permits plaintext RDMA",
            next(&p, |n| n.transport.plaintext_rdma_permitted = true),
        ),
        (
            "widens admitted_hardware",
            next(&p, |n| {
                n.admitted_hardware.insert("bf3-b3240".parse().unwrap());
            }),
        ),
    ];
    for (what, n) in &downgrades {
        assert_eq!(
            p.check_change(n, false),
            Err(DomainError::ProfileDowngradeForbidden),
            "{what}"
        );
        assert_eq!(
            p.check_change(n, true),
            Ok(ChangeClass::DowngradeClass),
            "{what}"
        );
    }
    let tighten = next(&p, |n| {
        n.admitted_hardware.clear();
        n.required
            .insert(cap("crypto.suite.aes-256-gcm", CapabilityLevel::Required));
    });
    assert_eq!(p.check_change(&tighten, false), Ok(ChangeClass::Ordinary));
}

/// A confidential profile only tightens (CONF §1.2 L48): DENY every widening and every downgrade-class change, even
/// with the flag; ALLOW a tightening. (Fixture for the future layer: a baseline build never admits the class.)
#[test]
fn a_confidential_profile_accepts_tightening_only() {
    let p = confidential();
    let widenings = [
        next(&p, |n| n.transport.plaintext_rdma_permitted = true),
        next(&p, |n| n.required.clear()),
        next(&p, |n| {
            n.algorithms.encryption_suites.insert(ReprTag {
                code: 0x0280,
                version: 1,
            });
        }),
        next(&p, |n| {
            n.key_profiles = KeyProfileSelection::Profiles {
                custody: ProfileRef {
                    id: "kms-custody-dedicated-dpu".parse().unwrap(),
                    version: 1,
                },
                transport: ProfileRef {
                    id: "kms-transport-hybrid".parse().unwrap(),
                    version: 1,
                },
            };
        }),
    ];
    for (i, n) in widenings.iter().enumerate() {
        for flag in [false, true] {
            assert_eq!(
                p.check_change(n, flag),
                Err(DomainError::ProfileDowngradeForbidden),
                "widening {i}, flag {flag}"
            );
        }
    }
    let tighten = next(&p, |n| {
        n.admitted_hardware.clear();
        n.algorithms.compression_codecs.clear();
    });
    assert_eq!(p.check_change(&tighten, false), Ok(ChangeClass::Ordinary));
}

/// INV-DM-11 / INV-DM-10, fail closed. ALLOW: the baseline profile, and an unknown Optional capability. DENY: the
/// confidential class (either spelling), any other base profile, an unknown schema major and an unknown Required
/// capability; none of them falls back to baseline.
#[test]
fn baseline_admission_refuses_what_it_does_not_implement() {
    assert_eq!(baseline().admit_baseline(), Ok(()));
    let optional_unknown = next(&baseline(), |n| {
        n.required
            .insert(cap("future.thing", CapabilityLevel::Optional));
    });
    assert_eq!(optional_unknown.admit_baseline(), Ok(()));

    let class_only = next(&baseline(), |n| {
        n.trust_class = TrustClass::ConfidentialNamespace
    });
    let base_only = next(&baseline(), |n| {
        n.base_profile.id = "confidential-namespace".parse().unwrap();
    });
    let unknown_base = next(&baseline(), |n| {
        n.base_profile.id = "made-up".parse().unwrap()
    });
    let schema2 = next(&baseline(), |n| {
        n.schema = SchemaVersion { major: 2, minor: 0 }
    });
    let required_unknown = next(&baseline(), |n| {
        n.required
            .insert(cap("future.thing", CapabilityLevel::Required));
    });
    let required_too_new = next(&baseline(), |n| {
        n.required = [CapabilityRequirement {
            id: "format.record".parse().unwrap(),
            level: CapabilityLevel::Required,
            min_version: 2,
        }]
        .into();
    });
    let bad_suite = next(&baseline(), |n| {
        n.algorithms.encryption_suites.insert(ReprTag {
            code: 0x0203,
            version: 1,
        });
    });
    for (what, p, want) in [
        (
            "confidential class",
            confidential(),
            DomainError::ProfileNotImplemented,
        ),
        ("class only", class_only, DomainError::ProfileNotImplemented),
        (
            "base profile only",
            base_only,
            DomainError::ProfileNotImplemented,
        ),
        (
            "unknown base profile",
            unknown_base,
            DomainError::UnknownProfile,
        ),
        ("schema major 2", schema2, DomainError::UnsupportedSchema),
        (
            "unknown Required",
            required_unknown,
            DomainError::UnknownRequiredCapability,
        ),
        (
            "Required v2",
            required_too_new,
            DomainError::UnknownRequiredCapability,
        ),
        (
            "backup suite",
            bad_suite,
            DomainError::UnknownRepresentation { code: 0x0203 },
        ),
    ] {
        assert_eq!(p.admit_baseline(), Err(want), "{what}");
    }
}

/// The capability registry rows the code implements are §3.12's table, read from the seam (id, compact_code, minimum
/// version), and an identifier outside the syntax is refused.
#[test]
fn capability_registry_matches_the_seam() {
    let seam: Vec<(String, u16, u16)> = table_after("| `CapabilityId` | `compact_code` |")
        .iter()
        .filter(|r| r[1].starts_with('`') && r[1] != "`(invalid)`")
        .map(|r| {
            let code = u16::from_str_radix(tick(&r[2]).trim_start_matches("0x"), 16).unwrap();
            (tick(&r[1]), code, r[3].parse().unwrap())
        })
        .collect();
    let ours: Vec<(String, u16, u16)> = REGISTERED_CAPABILITIES
        .iter()
        .map(|&(id, code, min)| (id.to_owned(), code, min))
        .collect();
    assert_eq!(seam, ours);
    for bad in ["", "1abc", "Format.record", "a b", &"a".repeat(64)] {
        assert!(bad.parse::<CapabilityId>().is_err(), "{bad:?}");
    }
    assert!(
        "format.record"
            .parse::<CapabilityId>()
            .unwrap()
            .registered()
            .is_some()
    );
}

/// S4.15 MV-b: the metadata-value protection byte round-trips for 0x01 and 0x02 only; 0x00 and every other byte are
/// refused, never read as none.
#[test]
fn metadata_value_protection_codes_round_trip_and_refuse_the_rest() {
    for p in [
        MetadataValueProtection::None,
        MetadataValueProtection::Sealed,
    ] {
        assert_eq!(MetadataValueProtection::from_code(p.code()), Ok(p));
    }
    assert_eq!(MetadataValueProtection::None.code(), 0x01);
    assert_eq!(MetadataValueProtection::Sealed.code(), 0x02);
    for b in (0u8..=0xFF).filter(|b| !matches!(b, 0x01 | 0x02)) {
        assert_eq!(
            MetadataValueProtection::from_code(b),
            Err(DomainError::MalformedEncoding),
            "{b:#04x}"
        );
    }
}

/// S4.15 MV-b, immutability. DENY: a next version that changes the protection either way is refused, flag or not.
/// ALLOW: a next version that keeps it (none or sealed) is an ordinary change.
#[test]
fn metadata_value_protection_is_immutable() {
    let none = baseline();
    let mut sealed = baseline();
    sealed.metadata_value_protection = MetadataValueProtection::Sealed;
    for (from, to) in [
        (&none, MetadataValueProtection::Sealed),
        (&sealed, MetadataValueProtection::None),
    ] {
        let n = next(from, |n| n.metadata_value_protection = to);
        for flag in [false, true] {
            assert_eq!(
                from.check_change(&n, flag),
                Err(DomainError::ProfileDowngradeForbidden),
                "{to:?}, flag {flag}"
            );
        }
    }
    for p in [&none, &sealed] {
        assert_eq!(
            p.check_change(&next(p, |_| {}), false),
            Ok(ChangeClass::Ordinary)
        );
    }
}

/// S4.15 MV-b, SEAM-03 §3.22 row 6. DENY: value-only sealing under the confidential class. ALLOW: sealing under
/// trusted-infrastructure, and none under either class.
#[test]
fn confidential_class_refuses_value_only_sealing() {
    let sealed = MetadataValueProtection::Sealed;
    assert_eq!(
        sealed.admitted_for(TrustClass::ConfidentialNamespace),
        Err(DomainError::ProfileNotAdmitted)
    );
    assert_eq!(
        sealed.admitted_for(TrustClass::TrustedInfrastructure),
        Ok(())
    );
    for t in [
        TrustClass::TrustedInfrastructure,
        TrustClass::ConfidentialNamespace,
    ] {
        assert_eq!(MetadataValueProtection::None.admitted_for(t), Ok(()));
    }
    let mut c = confidential();
    c.metadata_value_protection = sealed;
    assert_eq!(
        c.check_change(&next(&c, |_| {}), false),
        Err(DomainError::ProfileNotAdmitted)
    );
}
