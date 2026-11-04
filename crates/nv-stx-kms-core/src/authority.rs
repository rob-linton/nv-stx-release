//! Member custody admission (SEAM-22 §3.25.1 item 1, §3.3 card preflight; 0.13): which custody profile a KMS member
//! may hold, and the separation its SEAM-15 `KeyTransportReport v2` must then carry.
//!
//! [`admit_member`] is the one decision point that connects a member's attestation (the facts of its SEAM-13 device
//! decision: deployment profile, evidence format, trust root) to custody. [`check_report`] holds a member's custody
//! report to what it was admitted as, so a report can never claim a boundary its evidence does not give it.
//!
//! The inputs are plain facts. Their sources arrive later and are not invented here:
//! - the evidence facts come from the SEAM-13 device decision once its codec exists (SEAM-13 "still to come");
//! - the hardening verdict comes from the SEAM-19 hardening record: the card record of SEAM-19 §3.25 for
//!   `kms-custody-dedicated-dpu`, and the generic record SEAM-19 0.20 defines for `kms-custody-dedicated-host`.
//!   Until then nothing outside tests produces [`HardeningVerdict::Passing`] for a generic host, so a generic
//!   production member cannot be admitted.

use nv_stx_identity::evidence::{DeploymentProfile, EvidenceFormat, TrustRoot};
use nv_stx_kms_proto::lease_types::{KeyTransportReport, Separation};

/// The custody profiles (SEAM-02 §3.12 `kms-custody-*`; SEAM-15 §3.19 rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CustodyProfile {
    /// `kms-custody-dedicated-dpu`: dedicated BlueField KMS cards (§3.3).
    DedicatedDpu,
    /// `kms-custody-dedicated-host`: dedicated generic production hosts (§3.25.1, D35.2).
    DedicatedHost,
    /// `kms-custody-external-hsm`.
    ExternalHsm,
    /// `kms-custody-tpm-bootstrap` (registered wire string, unchanged): the hardware-sealed bootstrap, implemented by a
    /// SEAM-22 custody provider (CP-022) when `CustodyProvider` lands (SEAM-22 0.14 neutral Rust name).
    HardwareSealedBootstrap,
    /// `kms-custody-colocated-dev`: the colocated development KMS (§3.22).
    ColocatedDev,
}

impl CustodyProfile {
    /// The SEAM-02 §3.12 profile identifier.
    pub const fn id(self) -> &'static str {
        match self {
            CustodyProfile::DedicatedDpu => "kms-custody-dedicated-dpu",
            CustodyProfile::DedicatedHost => "kms-custody-dedicated-host",
            CustodyProfile::ExternalHsm => "kms-custody-external-hsm",
            // The registered wire string is unchanged by the 0.14 neutral name (SEAM-22 §3.25.1, SEAM-15 §3.19)
            CustodyProfile::HardwareSealedBootstrap => "kms-custody-tpm-bootstrap",
            CustodyProfile::ColocatedDev => "kms-custody-colocated-dev",
        }
    }

    /// The SEAM-13 evidence-format codes a member of this profile may be admitted with (SEAM-22 §3.25.1, 0.14: "a
    /// current decision in a provider format the custody profile names"; SEAM-13 §3.8 format table). Empty for a
    /// profile whose admission rule is not written (refused) or that takes any admitted format (`ColocatedDev`).
    pub const fn evidence_codes(self) -> &'static [u64] {
        match self {
            // Row 4 of the SEAM-13 §3.8 format table (`generic-host`)
            CustodyProfile::DedicatedHost => &[4],
            // Row 1 of the SEAM-13 §3.8 format table (`bluefield`)
            CustodyProfile::DedicatedDpu => &[1],
            CustodyProfile::ExternalHsm
            | CustodyProfile::HardwareSealedBootstrap
            | CustodyProfile::ColocatedDev => &[],
        }
    }
}

/// The member's hardening record, as its verdict (the record is SEAM-19's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardeningVerdict {
    /// Every row of the record passes; the digest is the record's (SEAM-22 §3.3 `record_digest`).
    Passing {
        /// SHA-256 of the canonical record.
        record_digest: [u8; 32],
    },
    /// A row fails.
    Failing {
        /// The failing row's id.
        item: String,
    },
    /// No record (or none of the right kind for this profile).
    Absent,
}

/// What the member's current SEAM-13 device decision says about its evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberEvidence {
    /// The deployment profile of the member's hardware class (SEAM-19 §3.28).
    pub deployment: DeploymentProfile,
    /// The admitted evidence format.
    pub format: EvidenceFormat,
    /// The root the evidence chained to (SEAM-13 §3.27.1 item 8); `Some` for a format whose SEAM-13 table row sets
    /// `needs_trust_root` (code 4).
    pub trust_root: Option<TrustRoot>,
}

/// The facts one admission decision reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberFacts {
    /// From the member's current device decision.
    pub evidence: MemberEvidence,
    /// Whether any other nv-stx role runs on the member's node (`kms_only_roles`, §3.3; the generic record's
    /// `dedicated-host` row, §3.25.1).
    pub other_nvstx_roles: bool,
    /// The member's hardening verdict.
    pub hardening: HardeningVerdict,
}

/// What a member was admitted as; its custody reports must say exactly this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberCustody {
    /// The custody profile.
    pub profile: CustodyProfile,
    /// The separation its `KeyTransportReport v2` carries (SEAM-15 §3.19 field 16).
    pub separation: Separation,
    /// The root its evidence reached, surfaced to whoever relies on its reports (§3.25.1 item 1, T3).
    pub trust_root: Option<TrustRoot>,
}

/// Why a member is refused a custody profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberRefusal {
    /// The evidence format does not belong to the member's deployment profile (SEAM-13 INV-ID-52).
    EvidenceProfileMismatch,
    /// The profile needs another deployment profile or evidence format.
    EvidenceNotForProfile,
    /// A dedicated-host member's decision names no trust root.
    TrustRootMissing,
    /// The hardening record has a failing row.
    HardeningFailing {
        /// The failing row's id.
        item: String,
    },
    /// No hardening record.
    HardeningAbsent,
    /// Another nv-stx role runs on the member's node.
    OtherRolePresent,
    /// No rule for this profile exists in this build (fail closed).
    ProfileNotCovered,
}

/// Admit a member to `profile`, or refuse it. Pure: the same facts give the same answer on every member.
pub fn admit_member(
    profile: CustodyProfile,
    facts: &MemberFacts,
) -> Result<MemberCustody, MemberRefusal> {
    let ev = facts.evidence;
    // SEAM-13 INV-ID-52: mirrored at the KMS; an evidence format outside its deployment profile is never admitted.
    if !ev.deployment.admits(ev.format) {
        return Err(MemberRefusal::EvidenceProfileMismatch);
    }
    match profile {
        CustodyProfile::DedicatedHost => {
            // SEAM-22 INV-KMS-42: a dedicated-host member needs a current decision in a provider format the custody
            // profile names (SEAM-13 table code 4, with its trust root, §3.25.1 item 1, T3), a passing generic
            // hardening record and no other nv-stx role; it is a host separation, never a card one.
            if ev.deployment != DeploymentProfile::GenericHost
                || !profile.evidence_codes().contains(&ev.format.code())
            {
                return Err(MemberRefusal::EvidenceNotForProfile);
            }
            if ev.trust_root.is_none() {
                return Err(MemberRefusal::TrustRootMissing);
            }
            dedicated_preconditions(facts)?;
            Ok(MemberCustody {
                profile,
                separation: Separation::Host,
                trust_root: ev.trust_root,
            })
        }
        CustodyProfile::DedicatedDpu => {
            // SEAM-22 INV-KMS-38: a production card member needs a passing hardening record and a current verifier
            // admission of NVIDIA device evidence; only KMS runs on the card (§3.3 `kms_only_roles`).
            if ev.deployment != DeploymentProfile::Bluefield
                || !profile.evidence_codes().contains(&ev.format.code())
            {
                return Err(MemberRefusal::EvidenceNotForProfile);
            }
            dedicated_preconditions(facts)?;
            Ok(MemberCustody {
                profile,
                separation: Separation::Dpu,
                trust_root: ev.trust_root,
            })
        }
        CustodyProfile::ColocatedDev => {
            // SEAM-22 INV-KMS-27: the colocated development profile is a development boundary on the node's own
            // separation and never satisfies a dedicated profile; the separation follows the deployment profile.
            let separation = match ev.deployment {
                DeploymentProfile::Bluefield => Separation::Dpu,
                DeploymentProfile::GenericHost => Separation::Host,
            };
            Ok(MemberCustody {
                profile,
                separation,
                trust_root: ev.trust_root,
            })
        }
        // External HSM custody and the U3 hardware-sealed bootstrap have their own admission rules (SEAM-22 §3.17,
        // §3.14 and §3.25.1 item 4, after qualification); none is written yet, so they are refused rather than guessed.
        CustodyProfile::ExternalHsm | CustodyProfile::HardwareSealedBootstrap => {
            Err(MemberRefusal::ProfileNotCovered)
        }
    }
}

fn dedicated_preconditions(facts: &MemberFacts) -> Result<(), MemberRefusal> {
    match &facts.hardening {
        HardeningVerdict::Passing { .. } => {}
        HardeningVerdict::Failing { item } => {
            return Err(MemberRefusal::HardeningFailing { item: item.clone() });
        }
        HardeningVerdict::Absent => return Err(MemberRefusal::HardeningAbsent),
    }
    if facts.other_nvstx_roles {
        return Err(MemberRefusal::OtherRolePresent);
    }
    Ok(())
}

/// Why a member's custody report does not match its admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportMismatch {
    /// The report names another custody profile, or another version of it.
    Custody,
    /// The report carries the other separation, or none where the admission needs one.
    Separation,
}

/// Hold a member's `KeyTransportReport` to its admission (INV-KMS-28, INV-KMS-42): the same custody profile, and
/// the admitted separation. A `v1` report has no separation; it is accepted only for a profile other than
/// `kms-custody-dedicated-host`, which `v1` can never name anyway (SEAM-15 §3.19 rule 1), so that branch is belt
/// and braces.
pub fn check_report(
    report: &KeyTransportReport,
    admitted: &MemberCustody,
) -> Result<(), ReportMismatch> {
    let custody = report.custody();
    if custody.version != 1 || custody.id.to_string() != admitted.profile.id() {
        return Err(ReportMismatch::Custody);
    }
    match report.separation() {
        // SEAM-22 INV-KMS-28: the reported boundary is the admitted one; a host member is never labelled as a card.
        Some(s) if s == admitted.separation => Ok(()),
        Some(_) => Err(ReportMismatch::Separation),
        None if admitted.profile == CustodyProfile::DedicatedHost => {
            Err(ReportMismatch::Separation)
        }
        None => Ok(()),
    }
}
