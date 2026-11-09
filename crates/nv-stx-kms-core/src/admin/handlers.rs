//! The `KmsAdmin` handler of op `0x0225` (SEAM-22 §3.19 op table; §3.7 transitions; §3.20 guards and completion).
//!
//! Flow (§3.19: approvers approve the exact request, then it executes and every guard runs again):
//! 1. `Request` with no intent runs `evaluate(Request)`. When guard 5 is the only failing guard, an
//!    `AwaitingApprovals` intent is written (the version stays `Retired`/`Revoked`) and the outcome is
//!    [`DestroyOutcome::ApprovalPending`]; any other refusal writes nothing.
//! 2. `Approve` by distinct key admins other than the requester, for that exact request.
//! 3. `Request` again (same requester, reason and cooling) re-runs `evaluate(Request)` with the recorded approvers; on a
//!    pass the version is `DestroyPending` and the intent `Cooling` from the entry's trusted-time upper bound.
//! 4. `Complete` runs `evaluate(CoolingEnded)` and then `evaluate(ProviderDestroy)` immediately before the material
//!    write. `Cancel` drops an intent awaiting approvals or returns a cooling version to its prior state.

use std::collections::BTreeSet;

use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_locks::UnixMillis;
use nv_stx_types::id::{KeyId, KmsBackupId, PrincipalId};
use nv_stx_types::scope::NamespaceScope;

use crate::admin::approvals::{
    ApprovalFault, ApproverCheck, check_approver, counted, required_approvals, same_request,
};
use crate::destroy::{
    DestroyFacts, DestroyPhase, DestroyReason, DestroyRefusal, KeyRetentionClearanceView, evaluate,
    evaluate_except_approvals,
};
use crate::policy::KeyVersionState;
use crate::state::records::{DestroyIntent, DestroyStage, KeyMaterialRef};
use crate::state::{DestroyRead, DestroyStep, EntryContext, Store, StoreError, destroy_commitment};

/// The §3.19 op code of `RequestKeyDestruction` / `CancelKeyDestruction`.
pub const OP_KEY_DESTRUCTION: u16 = 0x0225;

const DAY_MS: u64 = 86_400_000;

/// A SEAM-14 built-in role the `KmsAdmin` path reads (SEAM-14 §3.9; SEAM-22 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdminRole {
    /// `namespace.key-admin`: the only role op 0x0225 accepts (§3.19 op table).
    NamespaceKeyAdmin,
    /// `system.kms-admin`.
    SystemKmsAdmin,
    /// A read-only role.
    ReadOnly,
}

impl AdminRole {
    /// The SEAM-14 role name.
    pub const fn name(self) -> &'static str {
        match self {
            AdminRole::NamespaceKeyAdmin => "namespace.key-admin",
            AdminRole::SystemKmsAdmin => "system.kms-admin",
            AdminRole::ReadOnly => "read-only",
        }
    }
}

/// The already-authenticated caller and the facts that come from outside the KMS.
///
/// The principal, roles and scope are the result of verifying the request's SEAM-14 `KmsAdminAssertion` (SEAM-22
/// §3.19; SEAM-13 §3.19.1 `authz-assertion` signer check). That verification is owed (OD-KMS-15, with CT-ID-52): this
/// slice takes the context as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminContext {
    /// The authenticated principal.
    pub principal: PrincipalId,
    /// The roles it holds in `scope` at decision time.
    pub roles: BTreeSet<AdminRole>,
    /// The namespace the request is scoped to (`KmsAdminRequest.scope.namespace`).
    pub scope: NamespaceScope,
    /// The entry the request applies in: its stamp, its K1 `AuditIndex` (the index the result reports; this slice
    /// writes no K1 record) and the leader's `QualifiedNow`.
    pub entry: EntryContext,
    /// Guard 2: the kernel's `KeyRetentionClearance` computed for this evaluation (SEAM-06 §3.18), `None` when it
    /// issued none.
    pub clearance: Option<KeyRetentionClearanceView>,
    /// Guard 3: the number of SEAM-24 `BackupKeyDependency` entries naming the version. Stand-in: the KMS store has no
    /// such index, so the caller supplies the count.
    pub backup_key_dependencies: u32,
    /// Guard 3: retained KMS backups that must stay restorable and hold the version. Stand-in: the store has no
    /// backup family (0x50) yet.
    pub retained_kms_backups: u32,
    /// Guard 4: after a leader change, the new leader's election plus `max_ttl` (§3.10). Stand-in: consensus is not
    /// wired, so the caller supplies it; the handler takes the later of it and the store's lease bound.
    pub leader_change_lease_floor: Option<UnixMillis>,
    /// Guard 6: the namespace's SEAM-06 `retention-strict` profile restricts key destruction. Stand-in: the store
    /// holds no retention profile.
    pub retention_strict: bool,
}

/// A key version named by the route (`N/keys/{key_id}`), resolved only under the caller's namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyVersionTarget {
    /// The lineage.
    pub key_id: KeyId,
    /// The version.
    pub version: KeyVersion,
}

/// One op `0x0225` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestroyOp {
    /// `RequestKeyDestruction` (`POST N/keys/{key_id}/destroy`), first to collect approvals, then to execute.
    Request {
        /// The version.
        key: KeyVersionTarget,
        /// The stated reason (guard 8).
        reason: DestroyReason,
        /// The cooling period in days (guard 7).
        cooling_days: u32,
    },
    /// An approval of the exact request awaiting approvals (§3.19 `Approve`, for op 0x0225 only).
    Approve {
        /// The version.
        key: KeyVersionTarget,
        /// The request's reason.
        reason: DestroyReason,
        /// The request's cooling period.
        cooling_days: u32,
    },
    /// `CancelKeyDestruction` (`POST N/keys/{key_id}/cancel-destroy`).
    Cancel {
        /// The version.
        key: KeyVersionTarget,
    },
    /// Completion after the cooling period (software custody only).
    Complete {
        /// The version.
        key: KeyVersionTarget,
    },
}

impl DestroyOp {
    fn key(&self) -> KeyVersionTarget {
        match *self {
            DestroyOp::Request { key, .. }
            | DestroyOp::Approve { key, .. }
            | DestroyOp::Cancel { key }
            | DestroyOp::Complete { key } => key,
        }
    }
}

/// How honestly erased a destroyed version is (SEAM-22 §3.20 `erasure_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErasureState {
    /// The live material is destroyed and no KMS backup is known to hold it.
    LiveDestroyed,
    /// KMS backups made before destruction still hold the escrowed version until they are deleted.
    PendingBackupExpiry {
        /// The backups known to hold it (the version's `backup_coverage`).
        kms_backup_ids: Vec<KmsBackupId>,
    },
}

/// What a successful op did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestroyOutcome {
    /// Every guard but guard 5 passes; the request waits for approvals (nothing else changed).
    ApprovalPending {
        /// Distinct approvers counted.
        counted: u32,
        /// Approvals required.
        required: u8,
    },
    /// An approval was recorded (`added`), or was already recorded (`!added`, idempotent).
    Approved {
        /// Distinct approvers counted after this approval.
        counted: u32,
        /// Approvals required.
        required: u8,
        /// Whether this call added the approver.
        added: bool,
    },
    /// The intent committed: the version is `DestroyPending`.
    DestroyPending {
        /// The trusted-time upper bound of the committing entry.
        requested_at: UnixMillis,
        /// When the cooling period ends (`requested_at + cooling_days`).
        cooling_ends: UnixMillis,
    },
    /// The destruction was cancelled; the version is in `state`.
    Cancelled {
        /// The version's state after the cancel.
        state: KeyVersionState,
    },
    /// The version is `Destroyed`.
    Destroyed {
        /// The commitment kept in place of the material.
        commitment: [u8; 32],
        /// What still holds the version.
        erasure: ErasureState,
    },
}

/// Why an op was refused. Nothing is written for any refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminRefusal {
    /// The key version does not resolve under the caller's namespace: an unknown version and another namespace's or
    /// tenant's version are this one refusal, byte for byte (`AUZ_NOT_FOUND`).
    NotFound,
    /// The caller does not hold `namespace.key-admin` (`AUZ_DENIED`).
    Denied,
    /// The approver is the requester (`KMS_APPROVAL_SELF`).
    ApprovalSelf,
    /// A §3.20 guard refused; its code is [`DestroyRefusal::as_str`].
    Guard(DestroyRefusal),
    /// The op does not fit the version's destruction state (`KMS_STATE_CONFLICT`).
    StateConflict(&'static str),
    /// The store refused or failed.
    Store(StoreError),
}

impl From<StoreError> for AdminRefusal {
    fn from(e: StoreError) -> Self {
        AdminRefusal::Store(e)
    }
}

impl AdminRefusal {
    /// The SEAM-20 code name. `AUZ_*` are the SEAM-14 codes registered in `schemas/errors/auz.v1.toml` (ordinals 16
    /// and 17), spelled here as names because `nv-stx-kms-core` has no `nv-stx-errors` edge.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            AdminRefusal::NotFound => Some("AUZ_NOT_FOUND"),
            AdminRefusal::Denied => Some("AUZ_DENIED"),
            AdminRefusal::ApprovalSelf => Some("KMS_APPROVAL_SELF"),
            AdminRefusal::Guard(g) => Some(g.as_str()),
            AdminRefusal::StateConflict(_) => Some("KMS_STATE_CONFLICT"),
            AdminRefusal::Store(e) => e.code(),
        }
    }

    /// The caller-safe detail. `NotFound` has one fixed text whatever the cause.
    pub fn detail(&self) -> &'static str {
        match self {
            AdminRefusal::NotFound => "key version not found",
            AdminRefusal::Denied => "access denied",
            AdminRefusal::ApprovalSelf => "the requester cannot approve its own request",
            AdminRefusal::Guard(_) => "a destruction guard refused",
            AdminRefusal::StateConflict(d) => d,
            AdminRefusal::Store(_) => "state store refused",
        }
    }
}

/// Handles one op `0x0225` request in one store transaction (see the module documentation for the flow).
///
/// # Errors
/// [`AdminRefusal`]; the store record is unchanged for every refusal.
pub fn handle_destroy(
    store: &Store,
    ctx: &AdminContext,
    op: &DestroyOp,
) -> Result<DestroyOutcome, AdminRefusal> {
    let key = op.key();
    store.destroy_step(&ctx.entry, &ctx.scope, &key.key_id, key.version, |read| {
        // SEAM-14 INV-AUZ-15: (§3.20) the key ID resolves only under the caller's authorized namespace, else
        // AUZ_NOT_FOUND; SEAM-20 §3.9: a foreign-scope identifier renders exactly like an unknown one of the caller's
        // own scope. The store reads only `ctx.scope`'s keys (SEAM-22 §3.10 row 6 style), so another namespace's or
        // tenant's version takes this same path; the scope comparison below is a second check of the same rule.
        let Some(read) = read else {
            return Err(AdminRefusal::NotFound);
        };
        if *read.record.key.domain().scope() != ctx.scope
            || *read.record.key.authority() != store.authority()
        {
            return Err(AdminRefusal::NotFound);
        }
        // SEAM-22 INV-KMS-22: op 0x0225 is `namespace.key-admin` only (§3.19); key administration stays separate.
        if !ctx.roles.contains(&AdminRole::NamespaceKeyAdmin) {
            return Err(AdminRefusal::Denied);
        }
        match *op {
            DestroyOp::Request {
                reason,
                cooling_days,
                ..
            } => request(ctx, read, reason, cooling_days),
            DestroyOp::Approve {
                reason,
                cooling_days,
                ..
            } => approve(ctx, read, reason, cooling_days),
            DestroyOp::Cancel { .. } => cancel(ctx, read),
            DestroyOp::Complete { .. } => complete(ctx, read),
        }
    })
}

type Decision = Result<(Option<DestroyStep>, DestroyOutcome), AdminRefusal>;

/// The §3.20 facts of one evaluation: the stored version and policy, the store's lease bound and the caller's
/// external facts.
fn facts(
    ctx: &AdminContext,
    read: &DestroyRead,
    requester: PrincipalId,
    approvers: &BTreeSet<PrincipalId>,
    reason: DestroyReason,
    cooling_days: u32,
    requested_at: UnixMillis,
) -> DestroyFacts {
    let leases = match (
        read.leases_possibly_live_until,
        ctx.leader_change_lease_floor,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    DestroyFacts {
        key: read.record.key,
        state: read.record.state,
        clearance: ctx.clearance,
        data_backup_dependencies: ctx.backup_key_dependencies,
        retained_kms_backups: ctx.retained_kms_backups,
        leases_possibly_live_until: leases,
        requester,
        approvers: approvers.iter().copied().collect(),
        required_approvals: required_approvals(read.destroy_approvals),
        retention_strict: ctx.retention_strict,
        requested_at,
        cooling_days,
        now: Some(ctx.entry.now),
        reason,
    }
}

fn cooling_end(requested_at: UnixMillis, cooling_days: u32) -> Option<UnixMillis> {
    u64::from(cooling_days)
        .checked_mul(DAY_MS)
        .and_then(|ms| requested_at.checked_add_ms(ms))
}

/// Guard 5 is the only failing guard: the request may wait for approvals. Any other refusal is returned.
fn awaiting(f: &DestroyFacts, refusal: DestroyRefusal) -> Result<(u32, u8), AdminRefusal> {
    match refusal {
        DestroyRefusal::ApprovalRequired { counted, required } if required > 0 => {
            evaluate_except_approvals(DestroyPhase::Request, f).map_err(AdminRefusal::Guard)?;
            Ok((counted, required))
        }
        other => Err(AdminRefusal::Guard(other)),
    }
}

fn request(
    ctx: &AdminContext,
    read: &DestroyRead,
    reason: DestroyReason,
    cooling_days: u32,
) -> Decision {
    let rec = &read.record;
    let now_upper = ctx.entry.now.upper();
    match &rec.destroy {
        None => {
            let f = facts(
                ctx,
                read,
                ctx.principal,
                &BTreeSet::new(),
                reason,
                cooling_days,
                now_upper,
            );
            // SEAM-22 INV-KMS-19: every guard runs; with no approvals yet only guard 5 may fail for the request to
            // wait for them.
            let refusal = match evaluate(DestroyPhase::Request, &f) {
                Ok(()) => return Err(AdminRefusal::StateConflict("no approvals recorded")),
                Err(r) => r,
            };
            let (counted, required) = awaiting(&f, refusal)?;
            let DestroyReason::Stated(stated) = reason else {
                return Err(AdminRefusal::Guard(DestroyRefusal::ReasonRejected(reason)));
            };
            let intent = DestroyIntent {
                requester: ctx.principal,
                reason: stated,
                cooling_days,
                approvers: BTreeSet::new(),
                stage: DestroyStage::AwaitingApprovals,
            };
            Ok((
                Some(DestroyStep::Await(intent)),
                DestroyOutcome::ApprovalPending { counted, required },
            ))
        }
        Some(intent) if intent.stage == DestroyStage::AwaitingApprovals => {
            if intent.requester != ctx.principal || !same_request(intent, reason, cooling_days) {
                return Err(AdminRefusal::StateConflict(
                    "another destruction request is awaiting approvals",
                ));
            }
            let f = facts(
                ctx,
                read,
                intent.requester,
                &intent.approvers,
                reason,
                cooling_days,
                now_upper,
            );
            // SEAM-22 INV-KMS-19: the request executes only when every guard passes with the recorded approvers.
            match evaluate(DestroyPhase::Request, &f) {
                Ok(()) => {
                    let cooling_ends = cooling_end(now_upper, cooling_days)
                        .ok_or(AdminRefusal::Guard(DestroyRefusal::CoolingOverflow))?;
                    Ok((
                        Some(DestroyStep::Commit {
                            requested_at: now_upper,
                        }),
                        DestroyOutcome::DestroyPending {
                            requested_at: now_upper,
                            cooling_ends,
                        },
                    ))
                }
                Err(r) => {
                    let (counted, required) = awaiting(&f, r)?;
                    Ok((None, DestroyOutcome::ApprovalPending { counted, required }))
                }
            }
        }
        Some(intent) => {
            // Already committed: guard 1 refuses (the version is DestroyPending).
            let f = facts(
                ctx,
                read,
                intent.requester,
                &intent.approvers,
                reason,
                cooling_days,
                now_upper,
            );
            match evaluate(DestroyPhase::Request, &f) {
                Err(r) => Err(AdminRefusal::Guard(r)),
                Ok(()) => Err(AdminRefusal::StateConflict("destruction already committed")),
            }
        }
    }
}

fn approve(
    ctx: &AdminContext,
    read: &DestroyRead,
    reason: DestroyReason,
    cooling_days: u32,
) -> Decision {
    let required = required_approvals(read.destroy_approvals);
    let Some(intent) = read
        .record
        .destroy
        .as_ref()
        .filter(|i| i.stage == DestroyStage::AwaitingApprovals)
    else {
        return Err(AdminRefusal::StateConflict(
            "no destruction request awaiting approvals",
        ));
    };
    match check_approver(intent, ctx.principal, reason, cooling_days) {
        Err(ApprovalFault::SelfApproval) => Err(AdminRefusal::ApprovalSelf),
        Err(ApprovalFault::OtherRequest) => Err(AdminRefusal::StateConflict(
            "the approval does not match the request awaiting approvals",
        )),
        Ok(ApproverCheck::Duplicate) => Ok((
            None,
            DestroyOutcome::Approved {
                counted: counted(intent),
                required,
                added: false,
            },
        )),
        Ok(ApproverCheck::Add) => Ok((
            Some(DestroyStep::Approve(ctx.principal)),
            DestroyOutcome::Approved {
                counted: counted(intent).saturating_add(1),
                required,
                added: true,
            },
        )),
    }
}

fn cancel(ctx: &AdminContext, read: &DestroyRead) -> Decision {
    let rec = &read.record;
    match rec.destroy.as_ref() {
        None => Err(AdminRefusal::StateConflict("no destruction to cancel")),
        Some(i) => match i.stage {
            DestroyStage::AwaitingApprovals => Ok((
                Some(DestroyStep::Cancel),
                DestroyOutcome::Cancelled { state: rec.state },
            )),
            DestroyStage::Cooling {
                prior,
                requested_at,
            } => {
                // SEAM-22 INV-KMS-19: (§3.7) cancellable within the cooling period; refused once trusted
                // time has certainly passed its end (an end that overflows never passes).
                if cooling_end(requested_at, i.cooling_days)
                    .is_some_and(|end| ctx.entry.now.definitely_reached(end))
                {
                    return Err(AdminRefusal::StateConflict("the cooling period has ended"));
                }
                Ok((
                    Some(DestroyStep::Cancel),
                    DestroyOutcome::Cancelled { state: prior },
                ))
            }
        },
    }
}

fn complete(ctx: &AdminContext, read: &DestroyRead) -> Decision {
    let rec = &read.record;
    let (intent, requested_at) = match rec.destroy.as_ref() {
        Some(i) => match i.stage {
            DestroyStage::Cooling { requested_at, .. } => (i, requested_at),
            // Not committed: guard 1 (the version is still Retired or Revoked).
            DestroyStage::AwaitingApprovals => {
                return Err(AdminRefusal::Guard(DestroyRefusal::VersionState(rec.state)));
            }
        },
        // No destruction in progress (never requested, cancelled or already destroyed): guard 1.
        None => return Err(AdminRefusal::Guard(DestroyRefusal::VersionState(rec.state))),
    };
    let f = facts(
        ctx,
        read,
        intent.requester,
        &intent.approvers,
        DestroyReason::Stated(intent.reason),
        intent.cooling_days,
        requested_at,
    );
    // SEAM-22 INV-KMS-19: the guards are re-evaluated when the cooling period ends and again in the provider destroy,
    // immediately before the material is replaced.
    evaluate(DestroyPhase::CoolingEnded, &f).map_err(AdminRefusal::Guard)?;
    let KeyMaterialRef::Software { blob } = &rec.material else {
        return Err(AdminRefusal::Store(StoreError::Unsupported(
            "provider-held material: ProviderOperation::Destroy (CP-022), a later slice",
        )));
    };
    evaluate(DestroyPhase::ProviderDestroy, &f).map_err(AdminRefusal::Guard)?;
    let erasure = match rec.backup_coverage {
        Some(b) => ErasureState::PendingBackupExpiry {
            kms_backup_ids: vec![b],
        },
        None => ErasureState::LiveDestroyed,
    };
    Ok((
        Some(DestroyStep::Complete),
        DestroyOutcome::Destroyed {
            commitment: destroy_commitment(&rec.key, blob),
            erasure,
        },
    ))
}
