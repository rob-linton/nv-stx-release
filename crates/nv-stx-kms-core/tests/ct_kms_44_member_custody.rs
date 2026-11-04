//! SEAM-22 CT-KMS-44 (0.13), **unit part**: the member custody decision `authority::admit_member` (§3.25.1 item 1,
//! INV-KMS-42; §3.3, INV-KMS-38; INV-KMS-27) and `authority::check_report` (INV-KMS-28), both halves. Each DENY
//! sits beside the PRESERVE it differs from in one field.
//!
//! What this is not: a generic-host run. The hardening verdict stands in for the SEAM-19 0.20 record and the
//! evidence facts for a SEAM-13 device decision (no codec yet); the generic-host part of CT-KMS-44 stays owed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_identity::evidence::{DeploymentProfile, EvidenceFormat, TrustRoot};
use nv_stx_kms_core::authority::{
    CustodyProfile, HardeningVerdict, MemberCustody, MemberEvidence, MemberFacts, MemberRefusal,
    ReportMismatch, admit_member, check_report,
};
use nv_stx_kms_proto::lease_types::{
    AuthClass, KeyTransportReport, KeyTransportReportParts, KxClass, Separation, TransportKind,
};
use nv_stx_types::id::KeyAuthorityId;
use nv_stx_types::profile::ProfileRef;

/// A SEAM-13 evidence format by its table code (SEAM-13 0.25: core names codes, never vendor formats).
fn fmt(code: u64) -> EvidenceFormat {
    EvidenceFormat::from_code(code).unwrap()
}

fn passing() -> HardeningVerdict {
    HardeningVerdict::Passing {
        record_digest: [0x11; 32],
    }
}

/// A generic host whose device decision is in format 4 (the SEAM-13 table's `generic-host` row).
fn host_member(root: Option<TrustRoot>) -> MemberFacts {
    MemberFacts {
        evidence: MemberEvidence {
            deployment: DeploymentProfile::GenericHost,
            format: fmt(4),
            trust_root: root,
        },
        other_nvstx_roles: false,
        hardening: passing(),
    }
}

/// A BlueField card whose device decision is in format 1 (the SEAM-13 table's `bluefield` provider row).
fn card_member() -> MemberFacts {
    MemberFacts {
        evidence: MemberEvidence {
            deployment: DeploymentProfile::Bluefield,
            format: fmt(1),
            trust_root: None,
        },
        other_nvstx_roles: false,
        hardening: passing(),
    }
}

fn dev(deployment: DeploymentProfile) -> MemberFacts {
    MemberFacts {
        evidence: MemberEvidence {
            deployment,
            format: EvidenceFormat::DevelopmentNone,
            trust_root: None,
        },
        other_nvstx_roles: true,
        hardening: HardeningVerdict::Absent,
    }
}

fn with_evidence(
    mut f: MemberFacts,
    deployment: DeploymentProfile,
    format: EvidenceFormat,
) -> MemberFacts {
    f.evidence.deployment = deployment;
    f.evidence.format = format;
    f
}

/// INV-KMS-42 (SEAM-22 0.14): each dedicated profile names the SEAM-13 format codes it admits; the profiles with no
/// written rule name none.
#[test]
fn ct_kms_44_profiles_name_their_evidence_codes() {
    assert_eq!(CustodyProfile::DedicatedHost.evidence_codes(), &[4]);
    assert_eq!(CustodyProfile::DedicatedDpu.evidence_codes(), &[1]);
    for p in [
        CustodyProfile::ExternalHsm,
        CustodyProfile::HardwareSealedBootstrap,
        CustodyProfile::ColocatedDev,
    ] {
        assert!(p.evidence_codes().is_empty(), "{p:?}");
    }
    // the registered wire string is unchanged by the neutral Rust name
    assert_eq!(
        CustodyProfile::HardwareSealedBootstrap.id(),
        "kms-custody-tpm-bootstrap"
    );
}

#[test]
fn ct_kms_44_dedicated_host_preserve_and_deny() {
    use CustodyProfile::DedicatedHost as H;
    // PRESERVE: a generic host with a format-4 decision, both roots, passing record, no other role → Host, root
    // surfaced.
    for root in [TrustRoot::HardwareVendor, TrustRoot::CloudProvider] {
        assert_eq!(
            admit_member(H, &host_member(Some(root))),
            Ok(MemberCustody {
                profile: H,
                separation: Separation::Host,
                trust_root: Some(root),
            })
        );
    }
    // DENY, one field each:
    assert_eq!(
        admit_member(H, &host_member(None)),
        Err(MemberRefusal::TrustRootMissing)
    );
    let mut f = host_member(Some(TrustRoot::HardwareVendor));
    f.hardening = HardeningVerdict::Failing {
        item: "swap-off-or-encrypted".into(),
    };
    assert_eq!(
        admit_member(H, &f),
        Err(MemberRefusal::HardeningFailing {
            item: "swap-off-or-encrypted".into()
        })
    );
    f.hardening = HardeningVerdict::Absent;
    assert_eq!(admit_member(H, &f), Err(MemberRefusal::HardeningAbsent));
    let mut f = host_member(Some(TrustRoot::HardwareVendor));
    f.other_nvstx_roles = true;
    assert_eq!(admit_member(H, &f), Err(MemberRefusal::OtherRolePresent));
    // Format 1, DevelopmentNone, and format 4 on a BlueField class are not this profile's evidence.
    assert_eq!(
        admit_member(H, &card_member()),
        Err(MemberRefusal::EvidenceNotForProfile)
    );
    let f = with_evidence(
        host_member(Some(TrustRoot::HardwareVendor)),
        DeploymentProfile::GenericHost,
        EvidenceFormat::DevelopmentNone,
    );
    assert_eq!(
        admit_member(H, &f),
        Err(MemberRefusal::EvidenceNotForProfile)
    );
    let f = with_evidence(
        host_member(Some(TrustRoot::HardwareVendor)),
        DeploymentProfile::Bluefield,
        fmt(4),
    );
    assert_eq!(
        admit_member(H, &f),
        Err(MemberRefusal::EvidenceProfileMismatch)
    );
}

#[test]
fn ct_kms_44_dedicated_dpu_preserve_and_deny() {
    use CustodyProfile::DedicatedDpu as D;
    // PRESERVE: format-1 evidence, passing card record, KMS only → Dpu.
    assert_eq!(
        admit_member(D, &card_member()),
        Ok(MemberCustody {
            profile: D,
            separation: Separation::Dpu,
            trust_root: None,
        })
    );
    // DENY: format 4, format 2 (unowned, never admitted), DevelopmentNone, format 1 on a generic class.
    assert_eq!(
        admit_member(D, &host_member(Some(TrustRoot::HardwareVendor))),
        Err(MemberRefusal::EvidenceNotForProfile)
    );
    let f = with_evidence(card_member(), DeploymentProfile::Bluefield, fmt(2));
    assert_eq!(
        admit_member(D, &f),
        Err(MemberRefusal::EvidenceNotForProfile)
    );
    let f = with_evidence(
        card_member(),
        DeploymentProfile::Bluefield,
        EvidenceFormat::DevelopmentNone,
    );
    assert_eq!(
        admit_member(D, &f),
        Err(MemberRefusal::EvidenceNotForProfile)
    );
    let f = with_evidence(card_member(), DeploymentProfile::GenericHost, fmt(1));
    assert_eq!(
        admit_member(D, &f),
        Err(MemberRefusal::EvidenceProfileMismatch)
    );
    let mut f = card_member();
    f.hardening = HardeningVerdict::Absent;
    assert_eq!(admit_member(D, &f), Err(MemberRefusal::HardeningAbsent));
    let mut f = card_member();
    f.other_nvstx_roles = true;
    assert_eq!(admit_member(D, &f), Err(MemberRefusal::OtherRolePresent));
}

#[test]
fn ct_kms_44_colocated_dev_follows_the_node_and_uncovered_profiles_refuse() {
    // PRESERVE: the development profile on either deployment, with other roles and no record, keeps its node's
    // separation (INV-KMS-27: it is a development boundary, never a dedicated one).
    assert_eq!(
        admit_member(
            CustodyProfile::ColocatedDev,
            &dev(DeploymentProfile::Bluefield)
        )
        .unwrap()
        .separation,
        Separation::Dpu
    );
    assert_eq!(
        admit_member(
            CustodyProfile::ColocatedDev,
            &dev(DeploymentProfile::GenericHost)
        )
        .unwrap()
        .separation,
        Separation::Host
    );
    // DENY: development evidence never reaches a dedicated profile.
    for p in [CustodyProfile::DedicatedDpu, CustodyProfile::DedicatedHost] {
        assert!(admit_member(p, &dev(DeploymentProfile::Bluefield)).is_err());
        assert!(admit_member(p, &dev(DeploymentProfile::GenericHost)).is_err());
    }
    // DENY: profiles with no rule in this build fail closed, even on otherwise perfect facts.
    for p in [
        CustodyProfile::ExternalHsm,
        CustodyProfile::HardwareSealedBootstrap,
    ] {
        assert_eq!(
            admit_member(p, &host_member(Some(TrustRoot::HardwareVendor))),
            Err(MemberRefusal::ProfileNotCovered)
        );
        assert_eq!(
            admit_member(p, &card_member()),
            Err(MemberRefusal::ProfileNotCovered)
        );
    }
}

fn profile(id: &str, version: u16) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version,
    }
}

/// A valid report (the SEAM-15 constructor's rules hold) naming `custody` with `separation`.
fn report(custody: &str, separation: Option<Separation>, development: bool) -> KeyTransportReport {
    KeyTransportReport::new(KeyTransportReportParts {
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
        custody: profile(custody, 1),
        downstream_hops: Vec::new(),
        development_boundary: development,
        separation,
    })
    .expect("a valid SEAM-15 report")
}

#[test]
fn ct_kms_44_report_matches_the_admission() {
    let host = admit_member(
        CustodyProfile::DedicatedHost,
        &host_member(Some(TrustRoot::CloudProvider)),
    )
    .unwrap();
    let card = admit_member(CustodyProfile::DedicatedDpu, &card_member()).unwrap();
    let dev_host = admit_member(
        CustodyProfile::ColocatedDev,
        &dev(DeploymentProfile::GenericHost),
    )
    .unwrap();
    // PRESERVE: each member's own report.
    assert_eq!(
        check_report(
            &report("kms-custody-dedicated-host", Some(Separation::Host), false),
            &host
        ),
        Ok(())
    );
    assert_eq!(
        check_report(
            &report("kms-custody-dedicated-dpu", Some(Separation::Dpu), false),
            &card
        ),
        Ok(())
    );
    assert_eq!(
        check_report(
            &report("kms-custody-colocated-dev", Some(Separation::Host), true),
            &dev_host
        ),
        Ok(())
    );
    // DENY: a report naming another custody profile than the admission.
    assert_eq!(
        check_report(
            &report("kms-custody-dedicated-dpu", Some(Separation::Dpu), false),
            &host
        ),
        Err(ReportMismatch::Custody)
    );
    assert_eq!(
        check_report(
            &report("kms-custody-dedicated-host", Some(Separation::Host), false),
            &card
        ),
        Err(ReportMismatch::Custody)
    );
    // DENY: a development member whose report claims the other separation (rule 8 lets colocated-dev carry either,
    // so only the admission catches it).
    assert_eq!(
        check_report(
            &report("kms-custody-colocated-dev", Some(Separation::Dpu), true),
            &dev_host
        ),
        Err(ReportMismatch::Separation)
    );
}
