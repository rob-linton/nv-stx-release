//! S3.6 slice 1a (EN-D2-07): one new tenant created for the forwarded `metadata.tenant.create` dispatch (SEAM-17
//! operation `tenants.create`, `POST /v1/tenants`, action `mgmt:tenants.create`), under the `TenantCreate` scope (purpose
//! 51), with its AdminIdempotency `0x0B` record and its T2 `mgt.tenant.created` event in one transaction.
//!
//! - **Who.** Decided on the actor's system-home `0x04` and System `0x06` rows as this transaction reads and LOCKS them
//!   ([`crate::scope_limits::locked_system_facts`], as the System grant's): the caller's `decide` closure (storage's
//!   SEAM-14 system decision for `mgmt:tenants.create`, a super-admin-only action) allows or names the refusal. A
//!   principal with no system-home `0x04` (a tenant-home one, any tenant's root included) is `AUZ_DENIED` before
//!   `decide` is asked. CP-019 checks again that the actor is `Active` at its session's generation and holds one
//!   locked `Active` System `system.super-admin` binding of its own, whatever the decision says.
//! - **What.** The tenant and its root principal are the IDs the storage kernel drew inside its sealed
//!   `tenant-create-mint` grant and the scope carries (never the request's): the three rows of
//!   `nv_stx_metadata::records::tenant_create`, written by [`crate::tenant_create::insert_tenant`], insert-if-absent. A
//!   name the system TenantNameIndex already maps to another tenant is `MD_TENANT_NAME_TAKEN` (409); a drawn ID that
//!   already has rows is `MD_CONFLICT` (a retry draws new IDs). Nothing is written on any refusal.
//! - **Replay.** A committed request under the same actor, key and digest answers its stored outcome (the tenant, which
//!   the `0x0B` record names; the root is not recorded there, so a replay does not name it) and writes nothing (SEAM-20
//!   INV-ERR-24); the same key under another digest is `ERR_IDEMPOTENCY_KEY_REUSED`. The `0x0B` record sits under the
//!   System header, so a retry, which draws another tenant, still finds it.

use nv_stx_errors::{ErrorCode, NvStxError, auz, err, md};
use nv_stx_metadata::admin_audit::{T2_PARTITION, created_tenant};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, GuardedTxn, MdError, MetadataAuthority,
    MetadataScope, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingScope, BindingScopeKind, RoleBinding, RoleBindingState,
    binding_subject::Subject,
};
use nv_stx_metadata::records::tenant_create::{TenantCreate, tenant_create_rows};
use nv_stx_types::id::{PrincipalId, TenantId};
use nv_stx_types::name::TenantName;

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};
use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::namespace_profile::ProfileIdempotency;
use crate::scope_limits::{locked_system_facts, system_rows_unread};
use crate::system_authz::SystemAuthzFacts;
use crate::tenant_create::{TenantInsert, TenantInsertError, insert_tenant};

/// The one role that holds `mgmt:tenants.create`: the built-in `system.super-admin` (SEAM-14 §3.9 row 1).
pub const CREATOR_ROLE: [u8; 16] = nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;

/// What the audit closure is told of the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantCreateAudit {
    /// The new tenant.
    pub tenant: TenantId,
    /// Its root principal.
    pub root: PrincipalId,
}

/// A committed create, or the stored outcome of a replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantWritten {
    /// The tenant.
    pub tenant: TenantId,
    /// Its root principal; `None` for a replay (the stored record names only the tenant).
    pub root: Option<PrincipalId>,
    /// The T2 event's head seq in the System administrative stream (partition [`T2_PARTITION`]).
    pub audit_seq: u64,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// The request's own checks, before any transaction: the scope is a self-marked `TenantCreate` scope of the dispatch's
/// actor naming the new tenant and its root, and the session's generation is named.
fn checked(
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<(TenantId, PrincipalId), MdError> {
    // SEAM-03 INV-MD-02: only the tenant create's purpose-51 scope, self-marked, of the dispatch's actor
    let Some(tenant) = created_tenant(scope) else {
        return Err(violation());
    };
    if scope.profile_actor() != Some(&idem.actor) {
        return Err(violation());
    }
    let root = *scope.binding_subject().ok_or_else(violation)?;
    // SEAM-14 INV-AUZ-62: the decision needs the generation the session was verified at; 0 names none
    if idem.principal_state_generation == 0 {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    Ok((tenant, root))
}

/// Creates the scope's tenant named `name`, with the scope's root (module docs). `decide` is the caller's SEAM-14
/// decision over the facts this transaction read and LOCKED: `Ok(())` to allow, or the code to refuse with. `audit`
/// builds the create's T2 event and names its SEAM-18 event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `TenantCreate` scope of `idem.actor`; `ERR_MALFORMED_MESSAGE`:
///   `principal_state_generation` 0. Both before anything is read.
/// - `AUZ_DENIED`: no system-home `0x04` for the actor (before `decide`), or the grounds are not on the locked rows;
///   `decide`'s code; `AUZ_DEPENDENCY_UNAVAILABLE` (or `MD_QUORUM_UNAVAILABLE`) when the System rows were not read
///   whole.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`; `MD_TENANT_NAME_TAKEN`: the name is another tenant's; `MD_CONFLICT`: the drawn IDs
///   have rows; `TEL_AUDIT_RESERVE_FULL`, the audit closure's refusal, `MD_AMBIGUOUS_COMMIT` or the store's failure
///   class. Nothing is written on any error.
pub async fn create_tenant<A, D, F>(
    authority: &A,
    scope: &MetadataScope,
    name: &TenantName,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<TenantWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(&TenantCreateAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let (tenant, root) = checked(scope, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, scope, tenant, root, name, idem, decide, audit).await;
    match staged {
        Ok(w) if w.replayed => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Ok(w) => txn.commit(None).await.map(|_| w),
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Whether `v` is an `Active` System `system.super-admin` binding of `actor`.
pub(crate) fn own_super_admin(v: &RoleBinding, actor: PrincipalId) -> bool {
    matches!(v.subject(), Some(Subject::PrincipalId(p)) if p.as_slice() == actor.as_bytes().as_slice())
        && v.role_id() == CREATOR_ROLE
        && v.binding_state() == Some(RoleBindingState::Active)
        && v.scope().and_then(BindingScope::scope_kind) == Some(BindingScopeKind::System)
}

/// The create's reads, checks and writes, staged in `txn` (module docs); the caller commits or rolls back.
#[allow(clippy::too_many_arguments)]
async fn stage<T, D, F>(
    txn: &mut T,
    scope: &MetadataScope,
    tenant: TenantId,
    root: PrincipalId,
    name: &TenantName,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<TenantWritten, MdError>
where
    T: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(&TenantCreateAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let actor = idem.actor;
    // (1) SEAM-14 INV-AUZ-17: the actor's standing first, from the System rows this transaction LOCKS; a read that
    // failed or stopped short is never decided on
    let facts = locked_system_facts(txn, actor)
        .await
        .map_err(system_rows_unread)?;
    // SEAM-14 INV-AUZ-17: a tenant-home principal (any tenant's root included) has no system-home 0x04 and never
    // creates a tenant
    let Some(principal) = facts.principal.as_ref() else {
        tracing::info!("tenant create refused: the actor has no system-home principal");
        return Err(refuse(auz::AUZ_DENIED));
    };
    decide(&facts).map_err(|code| {
        tracing::info!(code = %code, "tenant create: the system decision refused the actor");
        refuse(code)
    })?;
    // SEAM-14 INV-AUZ-17: the grounds stand on the locked rows themselves, whatever the decision says: the actor Active at
    // its session's generation, with an Active System super-admin binding of its own
    let stands = principal.record.state == PRINCIPAL_ACTIVE
        && principal.record.state_generation == idem.principal_state_generation
        && facts
            .bindings
            .iter()
            .any(|v| own_super_admin(&v.record, actor));
    if !stands {
        tracing::warn!("tenant create refused: the decision's grounds are not on the locked rows");
        return Err(refuse(auz::AUZ_DENIED));
    }
    // (2) SEAM-20 INV-ERR-24: the key's first outcome, or a changed request refused, before anything is written
    let idem_key = AdminIdempotencyKey {
        actor_id: *actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&idem_key).await? {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Ok(tenant), Ok(audit_event_id), true) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .map_err(|_| ())
                .and_then(|b| TenantId::from_bytes(b).map_err(|_| ())),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            r.audit_partition == u32::from(T2_PARTITION) && r.audit_commit_order >= 1,
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(TenantWritten {
            tenant,
            root: None,
            audit_seq: r.audit_commit_order,
            audit_event_id,
            replayed: true,
        });
    }
    // (3) SEAM-03 INV-MD-12: the three tenant rows, insert-if-absent; a taken name or a drawn ID with rows writes nothing
    let rows = tenant_create_rows(&TenantCreate {
        tenant,
        name: name.clone(),
        root,
    });
    match insert_tenant(txn, scope, &rows).await {
        Ok(TenantInsert::Inserted) => {}
        Err(TenantInsertError::NameTaken) => {
            tracing::info!("tenant create refused: the name is held by another tenant");
            return Err(refuse(md::MD_TENANT_NAME_TAKEN));
        }
        Ok(TenantInsert::AlreadyCreated)
        | Err(TenantInsertError::TenantExists | TenantInsertError::PrincipalExists) => {
            tracing::warn!("tenant create refused: the drawn tenant or root already has rows");
            return Err(refuse(md::MD_CONFLICT));
        }
        Err(TenantInsertError::Md(e)) => return Err(e),
    }
    // (4) SEAM-18 INV-TEL-02: the create's T2 event commits with it or not at all (SEAM-17 INV-MGT-12)
    let (draft, audit_event_id) = audit(&TenantCreateAudit { tenant, root })?;
    let at = append_admin_audit(txn, scope, draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, inserted if absent in the same transaction
    let commit = *scope.self_marked_commit().ok_or_else(violation)?;
    txn.put_if_revision(
        &idem_key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: Some(1),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.seq,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: tenant.as_bytes().to_vec(),
            // (S4.3 merge) no two-phase answer: a tenant create replays from its own resource
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok(TenantWritten {
        tenant,
        root: Some(root),
        audit_seq: at.seq,
        audit_event_id,
        replayed: false,
    })
}

#[cfg(test)]
#[path = "tenant_admin_tests.rs"]
mod tests;
