//! Approvals of op `0x0225` (SEAM-22 §3.19, §3.20 guard 5), kept on the version's `DestroyIntent`: no general
//! approvals engine (`ApprovalRecord`, family 0x40) in this slice.
//!
//! Expiry (§3.19 `ApprovalRecord.expires_at`, default creation + 24 h; §3.24 "Approval expiry 24 h"): while a request
//! awaits approvals, an approval counts only while `now.upper < approved_at + 24 h`, where `approved_at` is the
//! trusted-time lower bound of the approving entry (the earliest it can have been) and `now.upper` the latest the
//! deciding entry can be, so an approval never counts late. An expired approval is kept and counts again only when the
//! same admin approves afresh.

use std::collections::BTreeSet;

use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::id::PrincipalId;

use crate::destroy::{DESTROY_APPROVALS_DEFAULT, DestroyReason};
use crate::state::records::DestroyIntent;

/// How long an approval counts while the request awaits approvals (SEAM-22 §3.19, §3.24: 24 h).
pub const APPROVAL_EXPIRY_MS: u64 = 86_400_000;

/// What an approval does to an intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproverCheck {
    /// The approver is new: record it.
    Add,
    /// The approver's earlier approval has expired: record it again with the new time.
    Refresh,
    /// The approver's approval still counts: nothing changes (idempotent).
    Duplicate,
}

/// Why an approval is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalFault {
    /// The approver is the requester (`KMS_APPROVAL_SELF`).
    SelfApproval,
    /// The approval names another request than the one awaiting approvals (`KMS_STATE_CONFLICT`).
    OtherRequest,
}

/// The policy's `destroy_approvals`, or the §3.9 default when the key domain has no policy.
pub fn required_approvals(policy: Option<u8>) -> u8 {
    policy.unwrap_or(DESTROY_APPROVALS_DEFAULT)
}

/// Whether an approval given at `approved_at` still counts at `now` (checked arithmetic: an end that overflows never
/// counts).
pub fn approval_counts(approved_at: UnixMillis, now: &QualifiedNow) -> bool {
    // SEAM-22 INV-KMS-22: an expired approval never counts; the upper bound makes expiry early, never late.
    approved_at
        .checked_add_ms(APPROVAL_EXPIRY_MS)
        .is_some_and(|end| now.upper() < end)
}

/// The approvers of an intent awaiting approvals whose approvals count at `now` (never the requester: the record
/// refuses it).
pub fn counting(intent: &DestroyIntent, now: &QualifiedNow) -> BTreeSet<PrincipalId> {
    intent
        .approvers
        .iter()
        .filter(|(_, at)| approval_counts(**at, now))
        .map(|(a, _)| *a)
        .collect()
}

/// Whether `reason` and `cooling_days` are the exact request the intent records (§3.19: an approver approves the
/// exact request).
pub fn same_request(intent: &DestroyIntent, reason: DestroyReason, cooling_days: u32) -> bool {
    reason == DestroyReason::Stated(intent.reason) && cooling_days == intent.cooling_days
}

/// Checks one approval of `intent` by `approver` (who holds `namespace.key-admin`, checked by the handler) for the
/// request `(reason, cooling_days)` at `now`.
///
/// # Errors
/// [`ApprovalFault::OtherRequest`] for another request; [`ApprovalFault::SelfApproval`] for the requester.
pub fn check_approver(
    intent: &DestroyIntent,
    approver: PrincipalId,
    reason: DestroyReason,
    cooling_days: u32,
    now: &QualifiedNow,
) -> Result<ApproverCheck, ApprovalFault> {
    if !same_request(intent, reason, cooling_days) {
        return Err(ApprovalFault::OtherRequest);
    }
    // SEAM-22 INV-KMS-22: no self-approval (MVP §3 L274).
    if approver == intent.requester {
        return Err(ApprovalFault::SelfApproval);
    }
    Ok(match intent.approvers.get(&approver) {
        None => ApproverCheck::Add,
        Some(at) if approval_counts(*at, now) => ApproverCheck::Duplicate,
        Some(_) => ApproverCheck::Refresh,
    })
}
