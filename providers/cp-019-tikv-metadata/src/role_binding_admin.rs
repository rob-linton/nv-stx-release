//! S4.7 slice 5: a namespace's NamespaceRoleBinding `0x43` rows created and revoked for the forwarded
//! `metadata.namespace_role_binding.create` and `.revoke` dispatches (SEAM-17 §3.2.1), under the `RoleBindingAdmin`
//! scope (purpose 26; nv-stx5's SEAM-03 ruling of 14 November 2026), each with its idempotency record, its T1 audit row
//! and the namespace `NsPolicy` bump in one transaction, as the profile update writes its own
//! ([`crate::namespace_profile`]).
//!
//! - **Who.** The tenant's Active root only (SEAM-14 §3.11.1 rule 3, owner-only with no provider): the scope's tenant's
//!   TenantRecord `0x01` and the actor's Principal `0x04` are read locked, first, and anything but an Active tenant
//!   whose `root_principal` is the actor, Active at its session's generation, is `AUZ_DENIED`.
//! - **What.** Built-in namespace roles only (`namespace.admin`, `namespace.key-admin`), namespace scope, a subject
//!   that is a principal Active and homed in the tenant (its exact `0x04` read locked, so a concurrent disable
//!   conflicts), no expiry, no conditions, not delegable. The binding ID is the transaction's CommitId, a fresh
//!   CSPRNG Id128 the storage kernel drew for this dispatch (never derived from the subject or role), so a replay
//!   recovers it from the idempotency record's `commit_id`.
//! - **Bound.** Every `0x43` row of the namespace counts, `Revoked` ones included, read in the same transaction as the
//!   insert. The #2293 grant reader grants nothing at [`MAX_SCAN_READ`] rows, so a create is refused with
//!   `MD_BOUND_EXCEEDED` once the namespace holds [`BINDINGS_MAX`] (`MAX_SCAN_READ - 1`): the reader never reaches its
//!   bound. Since a revoke never deletes, that many grants fill a namespace's lifetime.
//! - **Revoke** is a compare-and-set of exactly `Active` → `Revoked` at `generation + 1` (never a delete). Revoking a
//!   `Revoked` row writes nothing and bumps nothing; a missing row is `AUZ_NOT_FOUND`.
//! - **NsPolicy.** Every write advances all `S` namespace stripes (SEAM-14 §3.12), so every decision bound to the old
//!   policy is refused at acceptance.

use nv_stx_errors::{ErrorCode, NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope,
    NamespaceRoleBindingKey, OutboxPosition, PolicyStripeKey, PrincipalKey, STRIPES, ScopePurpose,
    ScopedRange, StripeScope, TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, NamespaceRoleBinding, RoleBindingState,
    binding_subject::Subject,
};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::id::{RoleBindingId, RoleId};

use crate::bucket_admin::BucketAdminTxn;
use crate::namespace_profile::{ProfileAudit, ProfileIdempotency};

/// The most `0x43` rows a namespace holds: one below the grant reader's scan bound, so that reader always sees them all.
pub const BINDINGS_MAX: u32 = MAX_SCAN_READ - 1;

/// The roles a binding may name in this slice: the built-in namespace roles.
pub const GRANTABLE: [[u8; 16]; 2] = [
    nv_stx_auth::catalogue::ROLE_NAMESPACE_ADMIN,
    nv_stx_auth::catalogue::ROLE_NAMESPACE_KEY_ADMIN,
];

/// A committed create or revoke (or the answer to a replay or a no-op revoke).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingWritten {
    /// The binding.
    pub binding: RoleBindingId,
    /// Its generation after the write (a create's is 1).
    pub generation: u64,
    /// The audit row's position and event ID; `None` for a revoke of a row already `Revoked` (nothing written).
    pub audit: Option<(OutboxPosition, [u8; 16])>,
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// Creates a binding of `role` for the scope's subject in the scope's namespace (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `RoleBindingAdmin` scope of `idem.actor` with a subject.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` 0, or a role outside [`GRANTABLE`]; nothing is read.
/// - `AUZ_DENIED`: the caller is not the tenant's Active root (module docs), or (SEAM-14 INV-AUZ-47) the subject holds
///   an Active binding of a role the catalogue never combines with `role` (`namespace.admin` and `namespace.key-admin`).
/// - `AUZ_NOT_FOUND`: the subject is not a principal Active and homed in the tenant.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`; `MD_BOUND_EXCEEDED` at [`BINDINGS_MAX`]; the audit closure's refusal; `MD_CONFLICT`,
///   `MD_AMBIGUOUS_COMMIT` or the store's failure class. Nothing is written on any error.
pub async fn create_role_binding<A, F>(
    authority: &A,
    scope: &MetadataScope,
    role: RoleId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<BindingWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: ProfileAudit,
{
    let subject = scope_checked(scope, idem)?
        .binding_subject()
        .copied()
        .ok_or_else(violation)?;
    if !GRANTABLE.contains(role.as_bytes()) {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage_create(&mut txn, scope, subject, role, idem, audit).await;
    finish(txn, staged).await
}

/// Revokes `binding` of the scope's namespace (module docs).
///
/// # Errors
/// As [`create_role_binding`], less the role and subject rules; `AUZ_NOT_FOUND` for a binding the namespace does not
/// hold.
pub async fn revoke_role_binding<A, F>(
    authority: &A,
    scope: &MetadataScope,
    binding: RoleBindingId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<BindingWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: ProfileAudit,
{
    scope_checked(scope, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage_revoke(&mut txn, scope, binding, idem, audit).await;
    finish(txn, staged).await
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

fn code(c: ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

// SEAM-03 INV-MD-02: only the grant's purpose-26 scope, with its own reconcile identity and the dispatch's actor
fn scope_checked<'s>(
    scope: &'s MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<&'s MetadataScope, MdError> {
    if scope.purpose() != ScopePurpose::RoleBindingAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(violation());
    }
    // SEAM-14 INV-AUZ-62: the root check needs the generation the session was verified at
    if idem.principal_state_generation == 0 {
        return Err(code(err::ERR_MALFORMED_MESSAGE));
    }
    Ok(scope)
}

/// A write commits (self-marked); a replay or a no-op revoke is let go; an error rolls back.
async fn finish<T: GuardedTxn>(
    txn: T,
    staged: Result<(BindingWritten, bool), MdError>,
) -> Result<BindingWritten, MdError> {
    match staged {
        Ok((w, true)) => txn.commit(None).await.map(|_| w),
        Ok((w, false)) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Whether a read failed on the record itself rather than the store (answered as the check's own refusal).
fn record_fault(e: &MdError) -> bool {
    [
        md::MD_VALUE_MALFORMED,
        md::MD_OWNERSHIP_MISMATCH,
        md::MD_UNKNOWN_REQUIRED_CAPABILITY,
        md::MD_SCHEMA_TOO_NEW,
        md::MD_KEY_MALFORMED,
    ]
    .contains(&e.code())
}

/// The tenant's Active root, Active at its session's generation, homed in the tenant; locked reads, first.
async fn root_check<T: BucketAdminTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<nv_stx_types::id::TenantId, MdError> {
    // SEAM-03 INV-MD-02: the tenant comes from the verified scope, never the request
    let tenant = scope.tenant_id().ok_or_else(violation)?;
    let denied = || code(auz::AUZ_DENIED);
    let fault = |e: MdError| if record_fault(&e) { denied() } else { e };
    let t = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await
        .map_err(fault)?;
    let p = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: idem.actor,
        })
        .await
        .map_err(fault)?;
    let actor = idem.actor.as_bytes().as_slice();
    // SEAM-14 INV-AUZ-62: (S4.7 slice 5) tenant root only: no role binding grants a binding write
    let root = matches!((&t, &p), (Some(t), Some(p))
        if t.record.state == TENANT_ACTIVE
            && t.record.root_principal.as_slice() == actor
            && p.record.state == PRINCIPAL_ACTIVE
            && p.record.state_generation == idem.principal_state_generation
            && p.record.principal_id.as_slice() == actor
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice());
    if !root {
        tracing::info!("role binding write refused: the caller is not this tenant's active root");
        return Err(denied());
    }
    Ok(tenant)
}

/// The stored outcome of an earlier commit under the same key and digest, if there is one.
async fn replay<T: BucketAdminTxn>(
    txn: &mut T,
    idem: &ProfileIdempotency,
    binding: impl FnOnce(&IdempotencyRecord) -> Option<RoleBindingId>,
) -> Result<Option<BindingWritten>, MdError> {
    let key = idem_key(idem);
    let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? else {
        return Ok(None);
    };
    let r = prior.record;
    // SEAM-20 INV-ERR-24: a key reused for another request is refused, never answered
    if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    let (Some(generation), Some(b), Ok(event), Ok(partition)) = (
        r.etag_revision,
        binding(&r),
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(malformed("idempotency record names no outcome"));
    };
    Ok(Some(BindingWritten {
        binding: b,
        generation,
        audit: Some((
            OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            event,
        )),
        replayed: true,
    }))
}

fn idem_key(idem: &ProfileIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

/// Whether `row`, an Active binding of `subject`, names a role the catalogue never combines with `role` (in either
/// role's `never_combined_with`). A row of another subject, a `Revoked` row or an unknown role never conflicts.
fn combines_against(
    row: &NamespaceRoleBinding,
    subject: nv_stx_types::id::PrincipalId,
    role: RoleId,
) -> bool {
    let own = matches!(&row.subject, Some(Subject::PrincipalId(p)) if p.as_slice() == subject.as_bytes().as_slice());
    if !own || row.state != RoleBindingState::Active as i32 {
        return false;
    }
    let held = <[u8; 16]>::try_from(row.role_id.as_slice())
        .ok()
        .and_then(|b| RoleId::from_bytes(b).ok());
    let (Some(new), Some(held)) = (
        nv_stx_auth::catalogue::builtin_role(&role),
        held.as_ref().and_then(nv_stx_auth::catalogue::builtin_role),
    ) else {
        return false;
    };
    new.never_combined_with.contains(&held.name) || held.never_combined_with.contains(&new.name)
}

async fn stage_create<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    subject: nv_stx_types::id::PrincipalId,
    role: RoleId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<(BindingWritten, bool), MdError> {
    let tenant = root_check(txn, scope, idem).await?;
    let commit = *scope.self_marked_commit().ok_or_else(violation)?;
    if let Some(w) = replay(txn, idem, |r| {
        RoleBindingId::from_bytes(r.commit_id.as_slice().try_into().ok()?).ok()
    })
    .await?
    {
        return Ok((w, false));
    }
    let namespace = scope.namespace_id().ok_or_else(violation)?;
    // SEAM-14 INV-AUZ-62: (nv-stx5's ruling) the subject's exact 0x04, locked, so a concurrent disable conflicts
    let s = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: subject,
        })
        .await
        .map_err(|e| {
            if record_fault(&e) {
                code(auz::AUZ_NOT_FOUND)
            } else {
                e
            }
        })?;
    let active = s.is_some_and(|p| {
        p.record.state == PRINCIPAL_ACTIVE
            && p.record.principal_id.as_slice() == subject.as_bytes().as_slice()
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice()
    });
    if !active {
        return Err(code(auz::AUZ_NOT_FOUND));
    }
    // SEAM-03 INV-MD-16: (nv-stx5's M1 ruling of 14 November 2026) the count below is read at the transaction's start
    // timestamp, unlocked (TiKV takes no predicate lock on a range read), and a pessimistic lock lost to a later commit
    // is retaken at a fresh for_update_ts without a conflict. So stripe 0 is read twice: at the start timestamp, then
    // locked. Every binding write advances it, so if the two differ a write committed after this transaction began
    // and the count may be stale: refused, retryable, before anything is written. Never narrow the bump to one stripe
    let stripe0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    };
    let at_start = txn
        .get::<PolicyStripe>(&stripe0)
        .await?
        .map(|v| v.record.policy_generation);
    let locked = txn
        .get_for_update::<PolicyStripe>(&stripe0)
        .await?
        .map(|v| v.record.policy_generation);
    if at_start != locked {
        tracing::info!(
            "role binding create: the namespace policy moved since this transaction began; retry"
        );
        return Err(code(md::MD_CONFLICT));
    }
    // the count reads every 0x43 row of the namespace, Revoked included, in this transaction
    let rows = txn
        .scan(
            &ScopedRange::<NamespaceRoleBinding>::family(),
            MAX_SCAN_READ,
        )
        .await?;
    if u32::try_from(rows.len()).unwrap_or(u32::MAX) >= BINDINGS_MAX {
        tracing::warn!(
            limit = BINDINGS_MAX,
            "role binding create refused: the namespace holds the most role bindings it may"
        );
        return Err(code(md::MD_BOUND_EXCEEDED));
    }
    // SEAM-14 INV-AUZ-47: (S4.7, CT-AUZ-44) storage and key administrators are separate roles: a subject that holds an
    // Active binding of a role the catalogue never combines with `role` (`never_combined_with`, either way) is refused,
    // read from the same rows as the count above
    if rows
        .iter()
        .any(|(_, v)| combines_against(&v.record, subject, role))
    {
        tracing::info!(
            "role binding create refused: the subject holds a role this role is never combined with"
        );
        return Err(code(auz::AUZ_DENIED));
    }
    // Interim, per the SEAM-03 owner nv-stx5's ruling (2) of 14 November 2026: the binding ID is the dispatch's CommitId bytes, a
    // fresh CSPRNG Id128, stored as a RoleBindingId (kind 0x00D4); a replay recovers it from the 0x0B record. A SEAM-01
    // [mint] follow-up making RoleBindingId kernel-issued is owed. Never look a binding up by CommitId anywhere else
    let binding =
        RoleBindingId::from_bytes(*commit.as_bytes()).map_err(|_| malformed("binding id"))?;
    let row = NamespaceRoleBinding {
        binding_id: binding.as_bytes().to_vec(),
        subject: Some(Subject::PrincipalId(subject.as_bytes().to_vec())),
        role_id: role.as_bytes().to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::Namespace as i32,
            tenant_id: tenant.as_bytes().to_vec(),
            namespace_id: namespace.as_bytes().to_vec(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: idem.actor.as_bytes().to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    };
    // SEAM-03 INV-MD-12: insert-if-absent
    txn.put_if_revision(&NamespaceRoleBindingKey { binding }, &row, None)?;
    write_outcome(txn, scope, idem, audit, binding, (0, 1), 201).await
}

async fn stage_revoke<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    binding: RoleBindingId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<(BindingWritten, bool), MdError> {
    root_check(txn, scope, idem).await?;
    if let Some(w) = replay(txn, idem, |_| Some(binding)).await? {
        return Ok((w, false));
    }
    let key = NamespaceRoleBindingKey { binding };
    let Some(v) = txn.get_for_update::<NamespaceRoleBinding>(&key).await? else {
        return Err(code(auz::AUZ_NOT_FOUND));
    };
    let mut row = v.record;
    if row.state == RoleBindingState::Revoked as i32 {
        // an idempotent no-op: nothing written, no bump (nv-stx5's ruling (a))
        return Ok((
            BindingWritten {
                binding,
                generation: row.generation,
                audit: None,
                replayed: false,
            },
            false,
        ));
    }
    if row.state != RoleBindingState::Active as i32 {
        return Err(malformed("role binding state"));
    }
    let from = row.generation;
    let to = from
        .checked_add(1)
        .ok_or_else(|| malformed("the role binding generation is exhausted"))?;
    row.state = RoleBindingState::Revoked as i32;
    row.generation = to;
    // SEAM-03 INV-MD-12: a compare-and-set at the revision read: a concurrent rewrite conflicts
    txn.put_if_revision(&key, &row, Some(v.revision))?;
    write_outcome(txn, scope, idem, audit, binding, (from, to), 200).await
}

/// The NsPolicy bump, the T1 audit row and the idempotency record of a write.
async fn write_outcome<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    audit: F,
    binding: RoleBindingId,
    (from, to): (u64, u64),
    status: u32,
) -> Result<(BindingWritten, bool), MdError> {
    bump_ns_policy(txn).await?;
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all
    let (draft, audit_event_id) = audit(from, to)?;
    let at = txn.emit(draft).await?;
    let commit = scope.self_marked_commit().ok_or_else(violation)?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, insert-if-absent, in the same transaction
    txn.put_if_revision(
        &idem_key(idem),
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status,
            etag_revision: Some(to),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            // (S2.7 task 3 field 12) a role binding's replay is answered from its row, so no created ID is recorded
            resource_id: Vec::new(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok((
        BindingWritten {
            binding,
            generation: to,
            audit: Some((at, audit_event_id)),
            replayed: false,
        },
        true,
    ))
}

/// Advances every namespace `NsPolicy` stripe (SEAM-14 §3.12), as `identity_admin` and `folder_admin` do.
// SEAM-03 INV-MD-16: all S stripes, never one: a decision is bound to the stripe its key hashes to, so a partial bump
// leaves the others valid (nv-stx5's ruling (a)); stripe 0 is read for update, so two writes conflict
async fn bump_ns_policy<T: BucketAdminTxn>(txn: &mut T) -> Result<(), MdError> {
    let now = txn
        .get_for_update::<PolicyStripe>(&PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        })
        .await?
        .map_or(0, |v| v.record.policy_generation);
    let next = now
        .checked_add(1)
        .ok_or_else(|| malformed("the namespace policy generation is exhausted"))?;
    for stripe in 0..STRIPES {
        txn.put(
            &PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            },
            &PolicyStripe {
                policy_generation: next,
            },
        )?;
    }
    Ok(())
}
