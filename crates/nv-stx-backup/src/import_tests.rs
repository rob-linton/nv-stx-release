//! CT-BAK-30 (import admission matrix), unit half: one ALLOW and a DENY per refusal of I1-I5 (SEAM-24 §3.16).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_types::id::TypedId;
use nv_stx_types::lifecycle::{NamespaceState, NamespaceSuspensionReason};

use super::*;

fn id<K: nv_stx_types::IdKind>(n: u8) -> TypedId<K> {
    TypedId::from_bytes([n; 16]).unwrap()
}

fn bucket(s: &str) -> BucketName {
    BucketName::new(s).unwrap()
}

struct Fx {
    destination: ImportDestination,
    source: ImportSource,
    manifest_verified: bool,
    import_authorized: bool,
    package: Vec<BucketName>,
    mapping: Vec<BucketMapping>,
    existing: Vec<BucketName>,
}

/// A baseline -> baseline import from tenant 1 namespace 2 into tenant 1 namespace 3, two buckets mapped.
fn fx() -> Fx {
    Fx {
        destination: ImportDestination {
            tenant: id(1),
            namespace: id(3),
            state: NamespaceState::Active,
            trust_class: TrustClass::TrustedInfrastructure,
        },
        source: ImportSource {
            export_id: id(9),
            tenant: id(1),
            namespace: id(2),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        manifest_verified: true,
        import_authorized: true,
        package: vec![bucket("photos"), bucket("logs")],
        mapping: vec![
            BucketMapping {
                source: bucket("photos"),
                destination: bucket("photos-copy"),
            },
            BucketMapping {
                source: bucket("logs"),
                destination: bucket("archive"),
            },
        ],
        existing: vec![bucket("photos-copy"), bucket("archive"), bucket("other")],
    }
}

fn run(f: &Fx) -> Result<(), ImportRefusal> {
    admit(&ImportFacts {
        destination: f.destination,
        source: f.source,
        manifest_verified: f.manifest_verified,
        import_authorized: f.import_authorized,
        package_buckets: &f.package,
        mapping: &f.mapping,
        destination_buckets: &f.existing,
    })
}

fn refused(f: &Fx) -> (ImportCheck, &'static str) {
    let r = run(f).expect_err("must be refused");
    (r.check, r.code.name())
}

#[test]
fn ct_bak_30_allow_baseline_to_baseline_into_another_namespace() {
    let f = fx();
    assert_eq!(run(&f), Ok(()));
    assert_eq!(
        destination_bucket(&f.mapping, &bucket("logs")),
        Some(&bucket("archive"))
    );
    assert_eq!(destination_bucket(&f.mapping, &bucket("other")), None);
}

#[test]
fn ct_bak_30_allow_from_another_tenant_with_the_grants() {
    // administrative rights decide (I4) and the signed manifest proves the source grant (I2); tenants may differ
    let mut f = fx();
    f.source.tenant = id(7);
    assert_eq!(run(&f), Ok(()));
}

#[test]
fn ct_bak_30_deny_import_into_the_source_namespace() {
    let mut f = fx();
    f.destination.namespace = f.source.namespace;
    assert_eq!(refused(&f), (ImportCheck::I1, "BAK_IMPORT_NOT_ADMITTED"));
}

#[test]
fn ct_bak_30_deny_a_destination_that_is_not_active() {
    for state in [
        NamespaceState::Provisioning,
        NamespaceState::Unavailable,
        NamespaceState::Restoring,
        NamespaceState::Deleting,
        NamespaceState::Tombstoned,
        NamespaceState::Suspended(NamespaceSuspensionReason::Operator),
    ] {
        let mut f = fx();
        f.destination.state = state;
        assert_eq!(
            refused(&f),
            (ImportCheck::I1, "BAK_IMPORT_NOT_ADMITTED"),
            "{state:?}"
        );
    }
}

#[test]
fn ct_bak_30_deny_a_manifest_that_does_not_verify_under_the_anchor() {
    // bad signature or wrong anchor: verify_manifest failed, nothing is admitted
    let mut f = fx();
    f.manifest_verified = false;
    assert_eq!(refused(&f), (ImportCheck::I2, "BAK_REPOSITORY_INTEGRITY"));
}

#[test]
fn ct_bak_30_deny_baseline_to_confidential() {
    let mut f = fx();
    f.destination.trust_class = TrustClass::ConfidentialNamespace;
    assert_eq!(refused(&f), (ImportCheck::I3, "BAK_TRUST_CLASS_MISMATCH"));
}

#[test]
fn ct_bak_30_deny_confidential_to_baseline() {
    // OD-BAK-24: no automatic downgrade into an ordinary namespace
    let mut f = fx();
    f.source.trust_class = TrustClass::ConfidentialNamespace;
    assert_eq!(refused(&f), (ImportCheck::I3, "BAK_TRUST_CLASS_MISMATCH"));
}

#[test]
fn ct_bak_30_deny_a_caller_without_imports_create() {
    let mut f = fx();
    f.import_authorized = false;
    assert_eq!(refused(&f), (ImportCheck::I4, "BAK_IMPORT_NOT_ADMITTED"));
}

#[test]
fn ct_bak_30_deny_a_package_bucket_left_unmapped() {
    let mut f = fx();
    f.mapping.pop();
    assert_eq!(refused(&f), (ImportCheck::I5, "MGT_FIELD_INVALID"));
}

#[test]
fn ct_bak_30_deny_a_bucket_mapped_twice() {
    let mut f = fx();
    f.mapping.push(BucketMapping {
        source: bucket("logs"),
        destination: bucket("other"),
    });
    assert_eq!(refused(&f), (ImportCheck::I5, "MGT_FIELD_INVALID"));
}

#[test]
fn ct_bak_30_deny_a_mapping_onto_a_missing_destination_bucket() {
    let mut f = fx();
    f.mapping[0].destination = bucket("nowhere");
    assert_eq!(refused(&f), (ImportCheck::I5, "MGT_FIELD_INVALID"));
}

#[test]
fn ct_bak_30_deny_a_mapping_for_a_bucket_the_package_does_not_hold() {
    let mut f = fx();
    f.mapping.push(BucketMapping {
        source: bucket("stranger"),
        destination: bucket("other"),
    });
    assert_eq!(refused(&f), (ImportCheck::I5, "MGT_FIELD_INVALID"));
}

#[test]
fn ct_bak_30_checks_run_in_table_order() {
    // every check fails: I1 is reported; with I1 fixed, I2; and so on
    let mut f = fx();
    f.destination.state = NamespaceState::Deleting;
    f.manifest_verified = false;
    f.source.trust_class = TrustClass::ConfidentialNamespace;
    f.import_authorized = false;
    f.mapping.clear();
    assert_eq!(refused(&f).0, ImportCheck::I1);
    f.destination.state = NamespaceState::Active;
    assert_eq!(refused(&f).0, ImportCheck::I2);
    f.manifest_verified = true;
    assert_eq!(refused(&f).0, ImportCheck::I3);
    f.source.trust_class = TrustClass::TrustedInfrastructure;
    assert_eq!(refused(&f).0, ImportCheck::I4);
    f.import_authorized = true;
    assert_eq!(refused(&f).0, ImportCheck::I5);
}

#[test]
fn ct_bak_30_an_unverified_package_names_no_source_so_i2_refuses_it() {
    // nv-stx7's SEAM-14 condition 5: header data is never authority; an unverified package that would name the
    // destination itself is refused at I2 (integrity), never judged by what its unverified header says
    let mut f = fx();
    f.source.namespace = f.destination.namespace;
    f.manifest_verified = false;
    assert_eq!(refused(&f), (ImportCheck::I2, "BAK_REPOSITORY_INTEGRITY"));
    // verified, the same package is the destination's own source: I1
    f.manifest_verified = true;
    assert_eq!(refused(&f), (ImportCheck::I1, "BAK_IMPORT_NOT_ADMITTED"));
}
