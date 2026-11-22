//! CT-DM-08 (SEAM-02 §10): `BucketEncryptionProfile` has no mutation API (a PATCH is `EncryptionProfileImmutable`);
//! a persisted record with absent encryption is an error; a create request with absent encryption resolves the
//! namespace default; a selected-but-missing provider fails explicitly; all eight transform combinations validate;
//! `reuse_compatible` is false across namespaces, security domains and differing content, and true only for equal
//! content in one domain (INV-DM-38).
//!
//! The persisted-form oracle is the §3.10 configuration table, read from the seam document at test time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_types::ArtifactDigest;
use nv_stx_types::Cbe;
use nv_stx_types::context::{EncryptionSummary, PayloadSuite};
use nv_stx_types::error::DomainError;
use nv_stx_types::generation::{PipelineGeneration, PolicyGeneration, ProfileVersion};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, KeyAuthorityId, NamespaceId, NamespaceProfileId,
    PackageId, ReleaseId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::{
    AlgorithmCapabilities, BucketEncryptionProfile, BucketTransformConfig, CanonicalSettings,
    CodecSelection, CreateTransforms, DedupSelection, EncryptedProfile, EncryptionDefault,
    EncryptionMode, KeyAuthorityRef, KeyProfileSelection, NamespaceDefaults,
    NamespaceSecurityProfile, ProfileRef, ProviderAdmissions, ProviderRef, SchemaVersion,
    Selection, TransportCapabilities, TrustClass, reuse_compatible,
};
use nv_stx_types::repr::ReprTag;
use nv_stx_types::scope::NamespaceScope;

const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");

fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn provider(n: u8) -> ProviderRef {
    ProviderRef {
        package: PackageId::from_bytes([n; 16]).unwrap(),
        release: ReleaseId::from_bytes([n.wrapping_add(1); 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([n; 32]),
    }
}

fn encrypted(digest: u8) -> Box<EncryptedProfile> {
    let p = |id: &str| ProfileRef {
        id: id.parse().unwrap(),
        version: 1,
    };
    Box::new(EncryptedProfile {
        provider: provider(0x50),
        suite: PayloadSuite::new(ReprTag {
            code: 0x0202,
            version: 1,
        })
        .unwrap(),
        settings: CanonicalSettings::new(vec![0x01, 0x02]).unwrap(),
        settings_digest: [digest; 32],
        key_authority: KeyAuthorityRef {
            authority: KeyAuthorityId::from_bytes([0x62; 16]).unwrap(),
            custody: p("kms-custody-dedicated-dpu"),
            transport: p("kms-transport-hybrid"),
        },
    })
}

fn codec() -> CodecSelection {
    CodecSelection::new(
        provider(0x10),
        ReprTag {
            code: 0x0102,
            version: 2,
        },
    )
    .unwrap()
}

fn dedup() -> DedupSelection {
    DedupSelection::new(
        provider(0x30),
        ReprTag {
            code: 0x0302,
            version: 1,
        },
    )
    .unwrap()
}

/// A baseline namespace admitting the three providers above, with the given defaults.
fn namespace(defaults: NamespaceDefaults) -> NamespaceSecurityProfile {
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
        policy_generation: PolicyGeneration::new(1).unwrap(),
        admitted_hardware: Default::default(),
        algorithms: AlgorithmCapabilities::default(),
        transport: TransportCapabilities {
            allowed: Default::default(),
            plaintext_rdma_permitted: false,
        },
        providers: ProviderAdmissions {
            dedup: [provider(0x30)].into(),
            compression: [provider(0x10)].into(),
            encryption: [provider(0x50)].into(),
        },
        defaults,
        key_profiles: KeyProfileSelection::None,
        required: Default::default(),
        extensions: Default::default(),
        metadata_value_protection: nv_stx_types::profile::MetadataValueProtection::None,
    }
}

fn none_defaults() -> NamespaceDefaults {
    NamespaceDefaults {
        encryption: EncryptionDefault::None,
        compression: Selection::None,
        dedup: Selection::None,
    }
}

fn record(owner: u8, id: u8, mode: EncryptionMode, domain: u8) -> BucketEncryptionProfile {
    BucketEncryptionProfile::create(
        BucketEncryptionProfileId::from_bytes([id; 16]).unwrap(),
        scope(owner),
        BucketId::from_bytes([id; 16]).unwrap(),
        mode,
        SecurityDomainId::from_bytes([domain; 16]).unwrap(),
        (
            ProfileVersion::new(1).unwrap(),
            PolicyGeneration::new(1).unwrap(),
        ),
    )
}

/// §3.10's configuration table, read from the seam: the "Encrypted" row's persisted fields are exactly the record's
/// `mode` and `security_domain` plus the encrypted content's fields, and "No encryption" carries only `mode` and
/// `security_domain` (no provider or KMS field can be expressed under `EncryptionMode::None`).
#[test]
fn the_persisted_form_matches_the_seam_table() {
    let row = |name: &str| {
        SEAM02
            .lines()
            .find(|l| l.starts_with(&format!("| {name} | `\"encryption\"")))
            .unwrap_or_else(|| panic!("§3.10 row {name}"))
            .to_owned()
    };
    let keys = |l: &str| -> Vec<String> {
        let json = l.split('`').nth(1).unwrap();
        json.split('"')
            .collect::<Vec<_>>()
            .windows(2)
            .filter(|w| w[1].starts_with(':'))
            .map(|w| w[0].to_owned())
            .filter(|k| k != "encryption" && k != "code" && k != "version")
            .collect()
    };
    let mut enc = keys(&row("Encrypted"));
    enc.sort();
    let shown = format!("{:?}", encrypted(1));
    let mut ours: Vec<String> = ["mode", "security_domain"]
        .into_iter()
        .map(str::to_owned)
        .chain(
            [
                "provider",
                "suite",
                "settings",
                "settings_digest",
                "key_authority",
            ]
            .into_iter()
            .inspect(|f| assert!(shown.contains(&format!("{f}: ")), "{f}"))
            .map(str::to_owned),
        )
        .collect();
    ours.sort();
    assert_eq!(enc, ours);
    let mut none = keys(&row("No encryption"));
    none.sort();
    assert_eq!(none, ["mode", "security_domain"]);
}

/// DENY: every change to the record is refused (no setter exists; `check_update` is the PATCH path). PRESERVE: an
/// identical replay succeeds.
#[test]
fn the_encryption_profile_has_no_mutation_api() {
    let none = record(2, 1, EncryptionMode::None, 9);
    let enc = record(2, 1, EncryptionMode::Encrypted(encrypted(1)), 9);
    assert_eq!(none.check_update(&none.clone()), Ok(()));
    for (from, to) in [
        (&none, &enc),
        (&enc, &none),
        (
            &enc,
            &record(2, 1, EncryptionMode::Encrypted(encrypted(2)), 9),
        ),
        (&none, &record(2, 1, EncryptionMode::None, 8)),
    ] {
        assert_eq!(
            from.check_update(to),
            Err(DomainError::EncryptionProfileImmutable)
        );
    }
}

/// A persisted mode that is absent, zeroed or unknown is an error, never `none`; both modes round-trip.
#[test]
fn absent_persisted_encryption_is_an_error() {
    assert_eq!(
        EncryptionMode::from_cbe_slice(&[0x00, 0x00]),
        Err(DomainError::MissingRepresentation)
    );
    assert_eq!(
        EncryptionMode::from_cbe_slice(&[]),
        Err(DomainError::MalformedEncoding)
    );
    assert_eq!(
        EncryptionMode::from_cbe_slice(&[0x00, 0x03]),
        Err(DomainError::UnknownRepresentation { code: 3 })
    );
    for m in [
        EncryptionMode::None,
        EncryptionMode::Encrypted(encrypted(1)),
    ] {
        assert_eq!(EncryptionMode::from_cbe_slice(&m.to_cbe_vec()), Ok(m));
    }
    assert_eq!(EncryptionMode::None.to_cbe_vec(), [0x00, 0x01]);
}

/// (S4.10a) The persisted record's DM-CBE (struct code `0x0204` v1, then the §3.10 fields in declared order), the
/// SEAM-03 `0xC1` value. PRESERVE: a `none` record encodes to bytes written here by hand from that order and both modes
/// round-trip. DENY: every truncation, a trailing byte, another struct code, struct version 2, schema 2.0 and 1.1, an
/// all-zero ID, a zeroed mode (never read as `none`) and a zero generation are each refused.
#[test]
fn the_record_encodes_in_field_order_and_refuses_corrupt_bytes() {
    let none = record(2, 1, EncryptionMode::None, 9);
    let mut want = vec![0x02, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00];
    want.extend([1; 16]); // id
    want.extend([1; 16]); // owner tenant
    want.extend([2; 16]); // owner namespace
    want.extend([1; 16]); // bucket
    want.extend([0x00, 0x01]); // mode none
    want.extend([9; 16]); // security_domain
    want.extend(1u64.to_be_bytes()); // created_with.0, ProfileVersion
    want.extend(1u64.to_be_bytes()); // created_with.1, PolicyGeneration
    let bytes = none.to_cbe_vec();
    assert_eq!(bytes, want);
    assert_eq!(
        BucketEncryptionProfile::from_cbe_slice(&bytes),
        Ok(none.clone())
    );
    let enc = record(2, 1, EncryptionMode::Encrypted(encrypted(1)), 9);
    let enc_bytes = enc.to_cbe_vec();
    assert_eq!(BucketEncryptionProfile::from_cbe_slice(&enc_bytes), Ok(enc));
    for b in [&bytes, &enc_bytes] {
        for n in 0..b.len() {
            assert!(
                BucketEncryptionProfile::from_cbe_slice(&b[..n]).is_err(),
                "truncated at {n}"
            );
        }
        let mut trailing = b.clone();
        trailing.push(0);
        assert_eq!(
            BucketEncryptionProfile::from_cbe_slice(&trailing),
            Err(DomainError::MalformedEncoding)
        );
    }
    let with = |at: usize, patch: &[u8]| {
        let mut b = bytes.clone();
        b[at..at + patch.len()].copy_from_slice(patch);
        BucketEncryptionProfile::from_cbe_slice(&b)
    };
    for (at, patch, want) in [
        (0, &[0x02, 0x03][..], DomainError::UnsupportedSchema), // ProviderAttachment's code
        (0, &[0x00, 0x00][..], DomainError::UnsupportedSchema),
        (2, &[0x00, 0x02][..], DomainError::UnsupportedSchema), // struct version 2
        (4, &[0x00, 0x02][..], DomainError::UnsupportedSchema), // schema 2.0
        (6, &[0x00, 0x01][..], DomainError::UnsupportedSchema), // schema 1.1
        (8, &[0; 16][..], DomainError::InvalidId),              // id
        (56, &[0; 16][..], DomainError::InvalidId),             // bucket
        (72, &[0x00, 0x00][..], DomainError::MissingRepresentation), // zeroed mode
        (74, &[0; 16][..], DomainError::InvalidId),             // security_domain
        (90, &[0; 8][..], DomainError::MalformedEncoding),      // ProfileVersion 0
        (98, &[0; 8][..], DomainError::MalformedEncoding),      // PolicyGeneration 0
    ] {
        assert_eq!(with(at, patch), Err(want), "patch at {at}");
    }
}

/// Absent request fields resolve the namespace defaults; an explicit `none` in the request stays `none` even when the
/// namespace defaults to a selection.
#[test]
fn a_create_request_resolves_absent_fields_from_the_namespace() {
    let ns = namespace(NamespaceDefaults {
        encryption: EncryptionDefault::Selected(encrypted(1)),
        compression: Selection::Selected(codec()),
        dedup: Selection::Selected(dedup()),
    });
    let r = CreateTransforms::default().resolve(&ns, |_| true).unwrap();
    assert_eq!(r.encryption, EncryptionMode::Encrypted(encrypted(1)));
    assert_eq!(r.compression, Selection::Selected(codec()));
    assert_eq!(r.deduplication, Selection::Selected(dedup()));
    let explicit_none = CreateTransforms {
        encryption: Some(EncryptionMode::None),
        compression: Some(Selection::None),
        deduplication: Some(Selection::None),
    }
    .resolve(&ns, |_| true)
    .unwrap();
    assert_eq!(explicit_none.encryption, EncryptionMode::None);
    assert_eq!(explicit_none.compression, Selection::None);
    assert_eq!(explicit_none.deduplication, Selection::None);
}

/// DENY: a selected provider that is not installed, or not admitted by the namespace, fails the create, whether the
/// request named it or the default did; it never becomes `none`. ALLOW: the same request with the provider installed.
#[test]
fn a_selected_but_missing_provider_fails_explicitly() {
    let ns = namespace(NamespaceDefaults {
        encryption: EncryptionDefault::Selected(encrypted(1)),
        ..none_defaults()
    });
    let missing = |p: &ProviderRef| *p != provider(0x50);
    assert_eq!(
        CreateTransforms::default().resolve(&ns, missing),
        Err(DomainError::ProfileNotAdmitted)
    );
    let mut foreign = encrypted(1);
    foreign.provider = provider(0x77);
    assert_eq!(
        CreateTransforms {
            encryption: Some(EncryptionMode::Encrypted(foreign)),
            ..Default::default()
        }
        .resolve(&ns, |_| true),
        Err(DomainError::ProfileNotAdmitted)
    );
    let not_installed_codec = CreateTransforms {
        compression: Some(Selection::Selected(codec())),
        ..Default::default()
    };
    assert_eq!(
        not_installed_codec
            .clone()
            .resolve(&namespace(none_defaults()), |p| *p != provider(0x10)),
        Err(DomainError::ProfileNotAdmitted)
    );
    // ALLOW
    assert!(
        not_installed_codec
            .resolve(&namespace(none_defaults()), |_| true)
            .is_ok()
    );
}

/// All eight combinations of none and selected resolve and form a transform config, with no dummy provider.
#[test]
fn all_eight_transform_combinations_validate() {
    let ns = namespace(none_defaults());
    for bits in 0u8..8 {
        let req = CreateTransforms {
            encryption: Some(if bits & 1 == 0 {
                EncryptionMode::None
            } else {
                EncryptionMode::Encrypted(encrypted(1))
            }),
            compression: Some(if bits & 2 == 0 {
                Selection::None
            } else {
                Selection::Selected(codec())
            }),
            deduplication: Some(if bits & 4 == 0 {
                Selection::None
            } else {
                Selection::Selected(dedup())
            }),
        };
        let r = req.resolve(&ns, |_| true).unwrap();
        let profile = record(2, bits + 1, r.encryption, 9);
        let config = BucketTransformConfig {
            pipeline_generation: PipelineGeneration::new(1).unwrap(),
            deduplication: r.deduplication,
            compression: r.compression,
            encryption: profile.id(),
        };
        assert_eq!(
            config.encryption,
            profile.summary().id,
            "combination {bits}"
        );
    }
}

/// INV-DM-38: false across namespaces, across security domains and across differing content; true for equal content
/// in one domain whatever the profile IDs, including two `none` profiles.
#[test]
fn reuse_compatible_needs_one_namespace_one_domain_and_equal_content() {
    let enc = |d| EncryptionMode::Encrypted(encrypted(d));
    let a = record(2, 1, enc(1), 9);
    assert!(reuse_compatible(&a, &record(2, 2, enc(1), 9)));
    assert!(reuse_compatible(
        &record(2, 3, EncryptionMode::None, 9),
        &record(2, 4, EncryptionMode::None, 9)
    ));
    assert!(!reuse_compatible(&a, &record(3, 2, enc(1), 9)), "namespace");
    assert!(!reuse_compatible(&a, &record(2, 2, enc(1), 8)), "domain");
    assert!(!reuse_compatible(&a, &record(2, 2, enc(2), 9)), "content");
    assert!(
        !reuse_compatible(&a, &record(2, 2, EncryptionMode::None, 9)),
        "mode"
    );
}

/// The LB/kernel projection carries the mode and suite only.
#[test]
fn summary_is_the_bucket_context_projection() {
    let none = record(2, 1, EncryptionMode::None, 9).summary();
    assert_eq!(none.mode, EncryptionSummary::None);
    let enc = record(2, 1, EncryptionMode::Encrypted(encrypted(1)), 9).summary();
    assert_eq!(
        enc.mode,
        EncryptionSummary::encrypted(ReprTag {
            code: 0x0202,
            version: 1
        })
        .unwrap()
    );
    assert_eq!(
        enc.security_domain,
        SecurityDomainId::from_bytes([9; 16]).unwrap()
    );
}
