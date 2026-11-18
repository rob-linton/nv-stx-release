//! Key-destruction guards (SEAM-22 §3.20, WP-D3-14 task 6 slice 1): [`evaluate`], the pure check of guards 1-8
//! that `RequestKeyDestruction` runs before it commits a `DestroyIntent`, that runs again when the cooling period
//! ends, and that runs a third time in `ProviderOperation::Destroy` ([`DestroyPhase`]).
//!
//! Like [`crate::policy::decide_lease`], nothing here reads a clock, a store or the network: the caller gathers
//! [`DestroyFacts`] from replicated state and the entry's `QualifiedNow`, so every member decides the same way. The
//! guards run in table order and the first one that fails is returned.
//!
//! The `DestroyIntent` bytes are `state::records::DestroyIntent`, the store writes `Store::destroy_step` and the
//! `KmsAdmin` handler `admin::handle_destroy` (slice 2). Not yet: the provider call (`ProviderOperation::Destroy`).

use std::collections::BTreeSet;

use nv_stx_kms_proto::keyref::KeyRef;
use nv_stx_kms_proto::registry::KeyPurpose;
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::id::PrincipalId;
use nv_stx_types::scope::NamespaceScope;

use crate::policy::KeyVersionState;
use crate::state::records::RevocationReason;

/// Default destruction cooling period in days (SEAM-22 §3.24; OD-KMS-11 interim).
pub const COOLING_DAYS_DEFAULT: u32 = 7;
/// Shortest configurable cooling period in days (SEAM-22 §3.24 "1-90 d").
pub const COOLING_DAYS_MIN: u32 = 1;
/// Longest configurable cooling period in days (SEAM-22 §3.24 "1-90 d").
pub const COOLING_DAYS_MAX: u32 = 90;
/// Default `destroy_approvals` (SEAM-22 §3.9, §3.20 guard 5).
pub const DESTROY_APPROVALS_DEFAULT: u8 = 2;

const DAY_MS: u64 = 86_400_000;

/// Where the guards are being evaluated (SEAM-22 §3.20: "the same guards are re-evaluated when the cooling period
/// ends and in `ProviderOperation::Destroy`").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestroyPhase {
    /// `RequestKeyDestruction`, before the `DestroyIntent` commits. The cooling period starts here, so guard 7 checks
    /// only that the period is within bounds.
    Request,
    /// The cooling period has ended; before the version moves to `Destroyed`.
    CoolingEnded,
    /// `ProviderOperation::Destroy`, before the provider destroys the material.
    ProviderDestroy,
}

/// The reason a destruction request states (SEAM-22 §3.8, §3.20 guard 8). [PROPOSED] SEAM-22 defines no
/// destruction-reason enum; this one reuses the §3.11 reasons, which have no billing or licence code, and names
/// billing and licensing explicitly so that guard 8 can refuse them when a request states one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestroyReason {
    /// One of the §3.11 reasons (`security_incident`, `key_compromised`, `policy_change`, `operator_request`, ...).
    Stated(RevocationReason),
    /// Billing state (refused: SEAM-22 INV-KMS-21).
    Billing,
    /// Licence state (refused: SEAM-22 INV-KMS-21).
    Licensing,
}

/// The clearance issuer's read of the version's SEAM-24 `BackupKeyDependency` (`0xB0` kind `0x0B`) at the clearance's
/// snapshot: the answer of CP-019 `backup_coverage::backup_dependency_in` (SEAM-24 §3.12.1, the BackupCoverage rule),
/// one variant for each of its `Dependency` answers. The KMS links no metadata store (SEAM-01 `layers.toml`: no
/// `nv-stx-kms` edge to `nv-stx-metadata` or a provider other than CP-022; SEAM-22 §3.21 keeps it independent of TiKV),
/// so the read reaches guard 3 through the clearance the kernel computed it for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupDependencyRead {
    /// No retained data backup depends on the version (coverage accepted and no `0x0B` row, or no backup ever accepted).
    None,
    /// A `0x0B` row names the version: refused, with no override (a dependency ends only by SEAM-24 thinning).
    Found,
    /// The namespace has no coverage row, or a row did not read: refused (fail-closed), retryable.
    Unknown,
}

/// Why the kernel issued no `KeyRetentionClearance` (SEAM-06 §3.18, nv-stx8's ruling of 17 Nov 2026 on #2826): the
/// issuer answers `Result<clearance, ClearanceRefusal>`, and any retained dependency means no clearance. Guard 2 maps
/// the cause to its code, so a backup dependency still reads `KMS_BACKUP_DEPENDENCY` (CT-BAK-45).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClearanceRefusal {
    /// No clearance reached the KMS (no issuer wired yet, or none passed for this evaluation).
    NotIssued,
    /// CP-019 `backup_dependency_in` answered `Found`: a `0xB0` kind `0x0B` row names the `KeyRef` (no override).
    BackupDependency,
    /// CP-019 `backup_dependency_in` answered `Unknown`: no BackupCoverage row, or a row that does not read.
    BackupCoverageUnknown,
    /// A RecordDirectory entry or a SupersedingEnvelope still depends on the `KeyRef`.
    RetainedRecords,
    /// The namespace's `protection_state` is `uncertain` (SEAM-06 §3.17).
    Uncertain,
}

/// The issuer's answer for one evaluation: the clearance, or why none was issued.
pub type ClearanceAnswer = Result<KeyRetentionClearanceView, ClearanceRefusal>;

/// The KMS-side view of a SEAM-06 `KeyRetentionClearance` (SEAM-22 §3.20 guard 2; SEAM-06 §3.18).
///
/// The SEAM-06 type (`nv-stx-locks::retention::KeyRetentionClearance`) does not exist in code yet; this view is its
/// stand-in until it lands, carrying only the fields guard 2 reads. SEAM-22 names the fields `{namespace,
/// key_version, checked_protection_generation_watermark}`; SEAM-06 §3.18 binds the clearance to one exact `KeyRef`
/// ("never for a whole namespace or a bare version number"), so `key_version` is the full `KeyRef` here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRetentionClearanceView {
    /// The namespace the kernel computed the clearance for.
    pub namespace: NamespaceScope,
    /// The exact key version the clearance covers (SEAM-15 `KeyRef`).
    pub key_version: KeyRef,
    /// The highest `ProtectionGeneration` change the kernel's check observed (carried for the audit record).
    pub checked_protection_generation_watermark: u64,
    /// Guard 3 (defence in depth): the issuer's read of this exact `KeyRef`'s data-backup dependency, in the
    /// clearance's snapshot. An issued clearance only ever carries `None` (a dependency means no clearance); any other
    /// value refuses, never passes.
    pub data_backups: BackupDependencyRead,
}

/// Everything the guards read, supplied by the caller from replicated state and the entry's trusted time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyFacts {
    /// The version the request targets.
    pub key: KeyRef,
    /// The version's current state (guard 1).
    pub state: KeyVersionState,
    /// The kernel's answer for this evaluation: the clearance it issued, or why it issued none (guard 2). The caller
    /// passes a newly computed answer at each phase (SEAM-06 §3.18).
    pub clearance: ClearanceAnswer,
    /// SEAM-24 `BackupKeyDependency` entries naming the version (guard 3).
    pub data_backup_dependencies: u32,
    /// Retained KMS backups that must stay restorable and hold the version (guard 3, §3.21).
    pub retained_kms_backups: u32,
    /// For a `manifest-auth` version: the v2 stripe descriptors whose tag it keys (S4.12b C2b; SEAM-04 0.13 condition
    /// 3, "no destroy while v2 descriptors reference the key"), `None` when no count is available (guard 3). Ignored
    /// for every other purpose.
    pub tagged_descriptor_refs: Option<u64>,
    /// The latest instant up to which a lease on this version is possibly live (guard 4, §3.10): the largest
    /// `issued_at.upper + ttl` over its lease records, raised by the caller to at least the new leader's election plus
    /// `max_ttl` after a leader change. `None` when no lease record names the version.
    pub leases_possibly_live_until: Option<UnixMillis>,
    /// The principal that requested the destruction (guard 5).
    pub requester: PrincipalId,
    /// The key admins that approved the exact request (guard 5), in any order; duplicates are allowed here and count
    /// once.
    pub approvers: Vec<PrincipalId>,
    /// The policy's `destroy_approvals` (guard 5).
    pub required_approvals: u8,
    /// The namespace's SEAM-06 `retention-strict` profile restricts key destruction (guard 6).
    pub retention_strict: bool,
    /// When the `DestroyIntent` committed (guard 7; ignored at [`DestroyPhase::Request`]).
    pub requested_at: UnixMillis,
    /// The configured cooling period in days (guard 7).
    pub cooling_days: u32,
    /// The entry's trusted time, `None` while the KMS has no trusted time (guards 4 and 7).
    pub now: Option<QualifiedNow>,
    /// The stated reason (guard 8).
    pub reason: DestroyReason,
}

/// Why a destruction was refused: one variant per check, each naming its §3.20 guard ([`DestroyRefusal::guard`]) and
/// its SEAM-20 code ([`DestroyRefusal::as_str`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestroyRefusal {
    /// Guard 1: the version is not `Retired` or `Revoked` at request, or not `DestroyPending` afterwards.
    VersionState(KeyVersionState),
    /// Guard 2: the kernel issued no clearance.
    NoClearance,
    /// Guard 2: the clearance names another namespace or another `KeyRef`.
    ClearanceMismatch,
    /// Guard 2: the kernel refused the clearance for a named cause (other than [`ClearanceRefusal::NotIssued`]).
    ClearanceRefused(ClearanceRefusal),
    /// Guard 3: a data backup or a retained KMS backup depends on the version. No override exists.
    BackupDependency {
        /// SEAM-24 `BackupKeyDependency` entries.
        data_backups: u32,
        /// Retained KMS backups.
        kms_backups: u32,
    },
    /// Guard 3: the data-backup dependency could not be read (no BackupCoverage row, a row that does not read, or no
    /// clearance carrying the read): refused, never passed.
    BackupDependencyUnknown,
    /// Guard 3: a `manifest-auth` version still keys the tag of stored v2 stripe descriptors (`Some(n)`, n > 0), or
    /// no count is available (`None`): a destroyed key would make every such stripe unreadable.
    DescriptorReferences(Option<u64>),
    /// Guard 4: a lease on the version is possibly live, or the KMS has no trusted time to tell.
    LiveLeases,
    /// Guard 5: too few distinct approvers other than the requester (or a policy that requires none).
    ApprovalRequired {
        /// Distinct approvers counted.
        counted: u32,
        /// Approvals the policy requires.
        required: u8,
    },
    /// Guard 6: the strict retention profile restricts destruction in this namespace.
    RetentionStrict,
    /// Guard 7: the cooling period is outside 1-90 days.
    CoolingOutOfRange {
        /// The configured value.
        days: u32,
    },
    /// Guard 7: the cooling period has not provably elapsed (or there is no trusted time to tell).
    CoolingPending,
    /// Guard 7: `requested_at + cooling` overflows.
    CoolingOverflow,
    /// Guard 8: billing or licensing reason.
    ReasonRejected(DestroyReason),
}

impl DestroyRefusal {
    /// The §3.20 guard number (1-8).
    pub const fn guard(&self) -> u8 {
        match self {
            DestroyRefusal::VersionState(_) => 1,
            DestroyRefusal::NoClearance
            | DestroyRefusal::ClearanceMismatch
            | DestroyRefusal::ClearanceRefused(_) => 2,
            DestroyRefusal::BackupDependency { .. }
            | DestroyRefusal::BackupDependencyUnknown
            | DestroyRefusal::DescriptorReferences(_) => 3,
            DestroyRefusal::LiveLeases => 4,
            DestroyRefusal::ApprovalRequired { .. } => 5,
            DestroyRefusal::RetentionStrict => 6,
            DestroyRefusal::CoolingOutOfRange { .. }
            | DestroyRefusal::CoolingPending
            | DestroyRefusal::CoolingOverflow => 7,
            DestroyRefusal::ReasonRejected(_) => 8,
        }
    }

    /// The SEAM-20 code name of the refusal (SEAM-22 §3.20 "Failure" column, §6).
    pub const fn as_str(&self) -> &'static str {
        match self {
            DestroyRefusal::VersionState(_) => "KMS_STATE_CONFLICT",
            DestroyRefusal::NoClearance
            | DestroyRefusal::ClearanceMismatch
            | DestroyRefusal::RetentionStrict => "KMS_RETENTION_BLOCKED",
            // a backup dependency, or one that cannot be read, keeps its own code (CT-BAK-45): the operator path is to
            // retire the backups first (or backfill the coverage row), never an override
            DestroyRefusal::ClearanceRefused(
                ClearanceRefusal::BackupDependency | ClearanceRefusal::BackupCoverageUnknown,
            ) => "KMS_BACKUP_DEPENDENCY",
            DestroyRefusal::ClearanceRefused(_) => "KMS_RETENTION_BLOCKED",
            DestroyRefusal::BackupDependency { .. } | DestroyRefusal::BackupDependencyUnknown => {
                "KMS_BACKUP_DEPENDENCY"
            }
            // [PROPOSED] stored data still depends on the version, as for a retention block
            DestroyRefusal::DescriptorReferences(_) => "KMS_RETENTION_BLOCKED",
            DestroyRefusal::LiveLeases => "KMS_LIVE_LEASES",
            DestroyRefusal::ApprovalRequired { .. } => "KMS_APPROVAL_REQUIRED",
            // [PROPOSED] §3.20 gives guard 7 no code. KMS_STATE_CONFLICT ("illegal version/domain transition") is the
            // narrowest existing name: DestroyPending -> Destroyed before cooling ends is an illegal transition, and
            // a request with an out-of-range period may not enter DestroyPending.
            DestroyRefusal::CoolingOutOfRange { .. }
            | DestroyRefusal::CoolingPending
            | DestroyRefusal::CoolingOverflow => "KMS_STATE_CONFLICT",
            DestroyRefusal::ReasonRejected(_) => "KMS_REASON_REJECTED",
        }
    }
}

/// Evaluates the §3.20 destruction guards 1-8 at `phase`, in table order, and returns the first refusal.
///
/// # Errors
/// The first failing guard as a [`DestroyRefusal`].
pub fn evaluate(phase: DestroyPhase, f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    // SEAM-22 INV-KMS-19: a version is destroyed only when all eight guards pass, at request and again at completion.
    version_state(phase, f.state)?;
    clearance(f)?;
    backups(f)?;
    descriptors(f)?;
    leases(f)?;
    approvals(f)?;
    if f.retention_strict {
        // SEAM-22 INV-KMS-19: the strict retention profile cannot be replaced by a key-delete shortcut (MVP §7 L554).
        return Err(DestroyRefusal::RetentionStrict);
    }
    cooling(phase, f)?;
    reason(f.reason)
}

/// Evaluates every guard of [`evaluate`] except guard 5, in the same order. It never authorises a destruction: the
/// `KmsAdmin` handler uses it only after [`evaluate`] refused with guard 5 alone at [`DestroyPhase::Request`], to decide
/// whether a request may wait for approvals (SEAM-22 §3.19: approvers approve the exact request, then it executes and
/// [`evaluate`] runs again in full).
///
/// # Errors
/// The first failing guard other than guard 5.
pub fn evaluate_except_approvals(
    phase: DestroyPhase,
    f: &DestroyFacts,
) -> Result<(), DestroyRefusal> {
    version_state(phase, f.state)?;
    clearance(f)?;
    backups(f)?;
    descriptors(f)?;
    leases(f)?;
    if f.retention_strict {
        return Err(DestroyRefusal::RetentionStrict);
    }
    cooling(phase, f)?;
    reason(f.reason)
}

/// Guard 1. The table says `Retired` or `Revoked`; that holds at request time. Once the `DestroyIntent` commits the
/// version is `DestroyPending` (§3.7 state machine), so the re-checks require `DestroyPending`: a version back in
/// `Retired` was cancelled and is not destroyed.
fn version_state(phase: DestroyPhase, s: KeyVersionState) -> Result<(), DestroyRefusal> {
    let ok = match phase {
        DestroyPhase::Request => matches!(s, KeyVersionState::Retired | KeyVersionState::Revoked),
        DestroyPhase::CoolingEnded | DestroyPhase::ProviderDestroy => {
            s == KeyVersionState::DestroyPending
        }
    };
    if ok {
        Ok(())
    } else {
        Err(DestroyRefusal::VersionState(s))
    }
}

/// Guard 2: the clearance must name this namespace and this exact `KeyRef`.
fn clearance(f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    // SEAM-22 INV-KMS-19: no destruction without a kernel KeyRetentionClearance for this exact KeyRef (SEAM-06
    // INV-LK-45); a clearance for another version, key or namespace covers nothing here.
    let c = match &f.clearance {
        Ok(c) => c,
        Err(ClearanceRefusal::NotIssued) => return Err(DestroyRefusal::NoClearance),
        Err(cause) => return Err(DestroyRefusal::ClearanceRefused(*cause)),
    };
    if c.namespace != *f.key.domain().scope() || c.key_version != f.key {
        return Err(DestroyRefusal::ClearanceMismatch);
    }
    Ok(())
}

/// Guard 3: no data-backup dependency and no retained KMS backup.
fn backups(f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    // SEAM-22 INV-KMS-20: versions stay recoverable while backups depend on them. No operator override: a
    // data-backup dependency ends only when SEAM-24 thinning removes its BackupKeyDependency entry.
    // Defence in depth: an issued clearance carries the issuer's CP-019 read (SEAM-24 §3.12.1) and only ever says
    // `None`. Anything else, or no clearance (guard 2's refusal, which runs first), refuses here, never passes.
    let data_backups = match f.clearance.as_ref().map(|c| c.data_backups) {
        Ok(BackupDependencyRead::None) => f.data_backup_dependencies,
        Ok(BackupDependencyRead::Found) => f.data_backup_dependencies.max(1),
        Ok(BackupDependencyRead::Unknown) | Err(_) => {
            return Err(DestroyRefusal::BackupDependencyUnknown);
        }
    };
    if data_backups == 0 && f.retained_kms_backups == 0 {
        Ok(())
    } else {
        Err(DestroyRefusal::BackupDependency {
            data_backups,
            kms_backups: f.retained_kms_backups,
        })
    }
}

/// Guard 3, stored descriptors: a `manifest-auth` version is destroyed only when it provably keys no v2 stripe
/// descriptor's tag; an unknown count refuses, never passes.
fn descriptors(f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    if f.key.domain().purpose() != KeyPurpose::ManifestAuth {
        return Ok(());
    }
    // S4.12b C2b (SEAM-04 0.13 condition 3): a destroyed manifest-auth key would leave every v2 descriptor it tagged
    // unverifiable, so those stripes could never be read again
    match f.tagged_descriptor_refs {
        Some(0) => Ok(()),
        refs => Err(DestroyRefusal::DescriptorReferences(refs)),
    }
}

/// Guard 4: a lease is possibly live until the KMS's `QualifiedNow.lower` passes its bound (§3.10), so the bound
/// itself is still live, and every lease is possibly live while there is no trusted time.
fn leases(f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    // SEAM-22 INV-KMS-19: no destruction while a lease on the version may still be in use.
    match (f.leases_possibly_live_until, f.now.as_ref()) {
        (None, _) => Ok(()),
        (Some(bound), Some(now)) if now.definitely_after(bound) => Ok(()),
        (Some(_), _) => Err(DestroyRefusal::LiveLeases),
    }
}

/// Guard 5: `required_approvals` distinct approvers, never the requester. A policy requiring none is refused: a
/// destructive root operation needs protected administrative approval (MVP §10 L667).
fn approvals(f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    // SEAM-22 INV-KMS-22: approvers differ from the requester and from each other.
    let distinct: BTreeSet<&PrincipalId> =
        f.approvers.iter().filter(|a| **a != f.requester).collect();
    let counted = u32::try_from(distinct.len()).unwrap_or(u32::MAX);
    if f.required_approvals == 0 || counted < u32::from(f.required_approvals) {
        return Err(DestroyRefusal::ApprovalRequired {
            counted,
            required: f.required_approvals,
        });
    }
    Ok(())
}

/// Guard 7: the period must be 1-90 days at every phase; after the request, `now >= requested_at + cooling` must hold
/// on the qualified lower bound. Overflow and missing trusted time refuse, never pass.
fn cooling(phase: DestroyPhase, f: &DestroyFacts) -> Result<(), DestroyRefusal> {
    if !(COOLING_DAYS_MIN..=COOLING_DAYS_MAX).contains(&f.cooling_days) {
        return Err(DestroyRefusal::CoolingOutOfRange {
            days: f.cooling_days,
        });
    }
    if phase == DestroyPhase::Request {
        return Ok(());
    }
    // SEAM-22 INV-KMS-19: the cooling period is re-checked at completion; uncertain time only delays.
    let end = u64::from(f.cooling_days)
        .checked_mul(DAY_MS)
        .and_then(|ms| f.requested_at.checked_add_ms(ms))
        .ok_or(DestroyRefusal::CoolingOverflow)?;
    match f.now.as_ref() {
        Some(now) if now.definitely_reached(end) => Ok(()),
        _ => Err(DestroyRefusal::CoolingPending),
    }
}

/// Guard 8: billing and licensing reasons are refused; every other reason is allowed.
fn reason(r: DestroyReason) -> Result<(), DestroyRefusal> {
    // SEAM-22 INV-KMS-21: billing, licensing or console state never causes a key destruction.
    match r {
        DestroyReason::Billing | DestroyReason::Licensing => Err(DestroyRefusal::ReasonRejected(r)),
        DestroyReason::Stated(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests;
