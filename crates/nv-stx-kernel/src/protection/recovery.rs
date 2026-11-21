//! SEAM-24 §3.7.2, §3.8 (S4.18 T2-1b): the kernel's half of a checkpoint.
//!
//! - **Ticket IDs.** [`mint_ticket_ids`] draws the ticket's `CheckpointId` (0x0082 `ck`) and `BackupAttemptId`
//!   (0x0086 `bt`) through [`crate::ids::mint`] under the storage marker, from the caller's [`IdEntropy`] (in production
//!   storage's OS CSPRNG). nv-stx's SEAM-02 ruling of 16 November 2026: only the storage kernel issues them; CP-005
//!   only echoes them, and A4 refuses any other ([`crate::ids::STORAGE_PILOT_ISSUED`]).
//! - **Restore ID.** (S4.18 T4-1b) [`mint_restore_id`] draws a restore's `RestoreId` (0x0083 `rd`) the same way
//!   (nv-stx's SEAM-02 ruling R5a of 21 November 2026): only the storage kernel issues it, before the restore's one
//!   planning transaction; the request never names it. [`plan_error_code`] is the registered SEAM-20 code of a plan
//!   refusal.
//! - **Acceptance.** [`accept_checkpoint`] is the only function that decides a checkpoint is `Accepted`. CP-019's
//!   acceptance transaction calls it inside its closure with the [`MdReads`] it read in that transaction; it runs the
//!   pure [`validate`] (A1..A13) over those and the session's [`SessionFacts`], and answers the manifest commitment the
//!   A-commit records, or the refusal. It does no I/O and never writes.

use nv_stx_backup::manifest;
use nv_stx_backup::proposal::{
    AcceptanceInputs, BakRefusal, CheckpointProposal, ManifestRead, MdReads, validate,
};
use nv_stx_backup::receipt::ReceiptMac;
use nv_stx_backup::restore::PlanCode;
use nv_stx_errors::{ErrorCode, bak};
use nv_stx_types::DomainError;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{
    BackupAttemptId, BackupAttemptKind, CheckpointId, CheckpointKind, IdEntropy, NamespaceId,
    RestoreId, RestoreKind, TenantId,
};

use crate::ids::{self, Storage};

/// A new ticket's `(CheckpointId, BackupAttemptId)`, both drawn from `entropy`.
///
/// # Errors
/// The entropy's failure, or `InvalidId` for a source that keeps returning zeros (SEAM-02 INV-DM-24).
// SEAM-02 INV-DM-32: ck and bt are kernel-issued only (nv-stx's ruling); CP-005 chooses neither (SEAM-24 INV-BAK-03)
pub fn mint_ticket_ids<E: IdEntropy>(
    entropy: &mut E,
) -> Result<(CheckpointId, BackupAttemptId), DomainError> {
    let checkpoint = ids::mint::<Storage, CheckpointKind>(entropy)?;
    let attempt = ids::mint::<Storage, BackupAttemptKind>(entropy)?;
    Ok((checkpoint, attempt))
}

/// A new restore's `RestoreId`, drawn from `entropy`.
///
/// # Errors
/// The entropy's failure, or `InvalidId` for a source that keeps returning zeros (SEAM-02 INV-DM-24).
// SEAM-02 INV-DM-32: rd is kernel-issued only (nv-stx's ruling R5a); neither the request nor CP-005 names it
pub fn mint_restore_id<E: IdEntropy>(entropy: &mut E) -> Result<RestoreId, DomainError> {
    ids::mint::<Storage, RestoreKind>(entropy)
}

/// The registered SEAM-24 §6.1 code of a plan refusal (`schemas/errors/bak.v1.toml`): what a `Failed` restore record
/// stores as its `failure_code` (by name) and what the restore's view renders.
// SEAM-24 INV-BAK-07: V2 is the uniform BAK_SCOPE_MISMATCH, never a code that says which part differed
#[must_use]
pub const fn plan_error_code(code: PlanCode) -> ErrorCode {
    match code {
        PlanCode::RepositoryIntegrity => bak::BAK_REPOSITORY_INTEGRITY,
        PlanCode::ScopeMismatch => bak::BAK_SCOPE_MISMATCH,
        PlanCode::SchemaUnsupported => bak::BAK_SCHEMA_UNSUPPORTED,
    }
}

/// What the proposal's session establishes: A1 (the admitted CP-005 session and its release), A2 (the scope its
/// session ticket names), A8 (the kernel's receipt MAC) and A9 (the kernel's own readback of the stored manifest).
pub struct SessionFacts<'a> {
    /// A1: the proposal came on the admitted CP-005 session.
    pub admitted_session: bool,
    /// A1: that session's admitted release digest.
    pub admitted_release: ArtifactDigest,
    /// A2: the session ticket's tenant.
    pub tenant: TenantId,
    /// A2: the session ticket's namespace.
    pub namespace: NamespaceId,
    /// A9: the kernel's readback (`None`: nothing could be read).
    pub manifest: Option<&'a ManifestRead>,
    /// A8: the kernel's receipt MAC.
    pub mac: &'a dyn ReceiptMac,
    /// SHA-256 from the caller's crypto provider (the kernel has no crypto edge).
    pub sha256: &'a dyn Fn(&[u8]) -> [u8; 32],
}

/// SEAM-24 §3.8: whether `p` is accepted against `session` and `md` (read in the acceptance transaction). On
/// acceptance it answers the manifest commitment (§3.11) the A-commit records as `BackupState.accepted.manifest_digest`.
///
/// # Errors
/// [`BakRefusal`]: the first of A1..A13 that failed, with its code. A10 has no namespace protection generation in
/// T2-1 (`protection_generation_at_barrier` is `None`).
// SEAM-24 INV-BAK-01: the kernel alone decides acceptance, by the pure A1..A13 over what it read in the transaction
pub fn accept_checkpoint(
    p: &CheckpointProposal,
    session: &SessionFacts<'_>,
    md: &MdReads,
) -> Result<[u8; 32], BakRefusal> {
    let i = AcceptanceInputs {
        admitted_session: session.admitted_session,
        admitted_release: session.admitted_release,
        tenant: session.tenant,
        namespace: session.namespace,
        state: &md.state,
        policy: &md.policy,
        profile_version: md.profile_version,
        provider_profile_generation: md.provider_profile_generation,
        lease_active: md.lease_active,
        protection_generation_at_barrier: None,
        manifest: session.manifest,
        recount: md.recount,
        needed_keys: &md.needed_keys,
        mac: session.mac,
        sha256: session.sha256,
    };
    validate(p, &i)?;
    // A9 passed, so the kernel's own read is present and its body is the one the proposal commits to
    readback_commitment(session).ok_or(BakRefusal {
        check: nv_stx_backup::proposal::Check::A9,
        code: nv_stx_backup::proposal::BakCode::CheckpointNotDurable,
    })
}

/// The manifest commitment of the kernel's own readback (`None`: nothing was read). CP-019's acceptance transaction
/// compares it with an `Accepted` Checkpoint's stored digest to answer a resend after a commit whose result was lost.
// SEAM-24 INV-BAK-04: acceptance is idempotent by (checkpoint_id, manifest_digest), the digest of the kernel's own read
#[must_use]
pub fn readback_commitment(session: &SessionFacts<'_>) -> Option<[u8; 32]> {
    session
        .manifest
        .map(|read| manifest::commitment(&manifest::strip(&read.body), session.sha256))
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;
