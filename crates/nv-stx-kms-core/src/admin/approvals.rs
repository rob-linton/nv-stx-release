//! Approvals of op `0x0225` (SEAM-22 §3.19, §3.20 guard 5), kept on the version's `DestroyIntent`: no general
//! approvals engine (`ApprovalRecord`, family 0x40) in this slice.

use nv_stx_types::id::PrincipalId;

use crate::destroy::{DESTROY_APPROVALS_DEFAULT, DestroyReason};
use crate::state::records::DestroyIntent;

/// What an approval does to an intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproverCheck {
    /// The approver is new: record it.
    Add,
    /// The approver already approved: nothing changes (idempotent).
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

/// The distinct approvers counted for guard 5 (never the requester: the record refuses it).
pub fn counted(intent: &DestroyIntent) -> u32 {
    u32::try_from(intent.approvers.len()).unwrap_or(u32::MAX)
}

/// Whether `reason` and `cooling_days` are the exact request the intent records (§3.19: an approver approves the
/// exact request).
pub fn same_request(intent: &DestroyIntent, reason: DestroyReason, cooling_days: u32) -> bool {
    reason == DestroyReason::Stated(intent.reason) && cooling_days == intent.cooling_days
}

/// Checks one approval of `intent` by `approver` (who holds `namespace.key-admin`, checked by the handler) for the
/// request `(reason, cooling_days)`.
///
/// # Errors
/// [`ApprovalFault::OtherRequest`] for another request; [`ApprovalFault::SelfApproval`] for the requester.
pub fn check_approver(
    intent: &DestroyIntent,
    approver: PrincipalId,
    reason: DestroyReason,
    cooling_days: u32,
) -> Result<ApproverCheck, ApprovalFault> {
    if !same_request(intent, reason, cooling_days) {
        return Err(ApprovalFault::OtherRequest);
    }
    // SEAM-22 INV-KMS-22: no self-approval (MVP §3 L274).
    if approver == intent.requester {
        return Err(ApprovalFault::SelfApproval);
    }
    if intent.approvers.contains(&approver) {
        Ok(ApproverCheck::Duplicate)
    } else {
        Ok(ApproverCheck::Add)
    }
}
