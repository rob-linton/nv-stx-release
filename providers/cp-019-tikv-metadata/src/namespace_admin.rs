//! S3.6 slice 1b (EN-D2-07): one new namespace created in a tenant for the forwarded `metadata.tenant.namespace.create`
//! dispatch (SEAM-17 operation `tenants.namespaces.create`, `POST /v1/tenants/{tenant_id}/namespaces`, action
//! `mgmt:tenants.namespaces.create`), under the `NamespaceCreate` scope (purpose 52), with its AdminIdempotency `0x0B`
//! record and its T2 `mgt.tenant.namespace_created` event in one transaction. Also the namespace-authority lookup's read
//! of the NamespaceOwnership row ([`namespace_owner`]).
//!
//! - **Who.** Decided exactly as [`crate::tenant_admin`]'s tenant create (the XO's ruling of 19 November 2026, option
//!   (b)): on the actor's system-home `0x04` and System `0x06` rows as this transaction reads and LOCKS them, the
//!   caller's `decide` closure (storage's SEAM-14 system decision for `mgmt:tenants.namespaces.create`, a
//!   super-admin-only System action) allows or names the refusal. A principal with no system-home `0x04` (a tenant-home
//!   one, any tenant's root or admin included) is `AUZ_DENIED` before `decide` is asked; CP-019 checks again that the
//!   actor is `Active` at its session's generation and holds one locked `Active` System `system.super-admin` binding of
//!   its own, whatever the decision says.
//! - **Where.** The tenant is the scope's (the dispatch's chain, the route's path; never a body field). Its TenantRecord
//!   `0x01` must exist and be `Active`, else `ERR_CONCEALED_NOT_FOUND`: an unknown tenant and a suspended or deleted one
//!   answer alike, after the decision (a super administrator only learns it).
//! - **What** (SEAM-03 owner nv-stx5's conditions): the NamespaceOwnership `0x02` row (namespace and tenant, created at,
//!   `Active`), the tenant's NamespaceNameIndex `0x2E` row for the canonical name, the new namespace's NamespaceFence
//!   `0x0F` (`Active` at epoch 1), its NamespaceSecurityProfile `0xC0` version 1 (explicit `none`) and its `STRIPES`
//!   namespace PolicyStripe `0x05` rows at generation 1 (the fixed count `bed_source`'s `PolicyStripes::BED_DEFAULT`
//!   is), and (S2.x-M, XO GO of 22 November 2026) the tenant root's principal mirror (PolicyStripe `0x05`,
//!   `scope_kind` `0x03`, stripe 0, under the new namespace's header: `LocalUser`, home the tenant, membership `Active`,
//!   generation 1, as CreatePrincipal writes one; the root is the TenantRecord's `root_principal` as this transaction
//!   read it), so the root, the namespace owner (SEAM-14 §3.3), can add its own S3 credential; every one
//!   insert-if-absent. A name the tenant's index already holds is `MD_NAMESPACE_NAME_TAKEN` (409),
//!   raised only here, after the decision, echoing no ID; another tenant's same name is no conflict. A drawn namespace
//!   that already has rows is `MD_CONFLICT` (a retry draws another). Nothing is written on any refusal.
//! - **Replay.** A committed request under the same actor, key and digest answers its stored outcome (the namespace the
//!   `0x0B` record names, its commit time) and writes nothing (SEAM-20 INV-ERR-24); the same key under another digest is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`. The `0x0B` record sits under the System header, so a retry, which draws another
//!   namespace, still finds it.

use nv_stx_errors::{ErrorCode, NvStxError, auz, err, md};
use nv_stx_metadata::admin_audit::{T2_PARTITION, created_namespace};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, GuardedTxn, MdError, MetadataAuthority,
    MetadataScope, NamespaceFenceKey, NamespaceNameIndexKey, NamespaceOwnershipKey,
    NamespaceSecurityProfileKey, PolicyStripeKey, PrincipalMirrorKey, STRIPES, ScopePurpose,
    StripeScope, TenantRecordKey, TxnMode, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_create::{
    NAMESPACE_OWNERSHIP_ACTIVE, NamespaceNameIndex, NamespaceOwnership,
};
use nv_stx_metadata::records::namespace_fence::NamespaceFence;
use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingScope, BindingScopeKind, RoleBinding, RoleBindingState,
    binding_subject::Subject,
};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::NamespaceName;
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};
use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::namespace_profile::ProfileIdempotency;
use crate::scope_limits::{locked_system_facts, system_rows_unread};
use crate::system_authz::SystemAuthzFacts;

/// The one role that holds `mgmt:tenants.namespaces.create`: the built-in `system.super-admin`.
pub const CREATOR_ROLE: [u8; 16] = nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;

/// The new namespace's fence epoch: `NamespaceEpoch::FIRST`.
pub const NEW_NAMESPACE_EPOCH: u64 = 1;

/// What the audit closure is told of the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceCreateAudit {
    /// The tenant (the path's).
    pub tenant: TenantId,
    /// The new namespace.
    pub namespace: NamespaceId,
}

/// A committed create, or the stored outcome of a replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceWritten {
    /// The namespace.
    pub namespace: NamespaceId,
    /// Unix milliseconds of the create (a replay's: the first commit's).
    pub created_unix_ms: u64,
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

/// The request's own checks, before any transaction: the scope is a self-marked `NamespaceCreate` scope of the
/// dispatch's actor, and the session's generation is named.
fn checked(scope: &MetadataScope, idem: &ProfileIdempotency) -> Result<NamespaceScope, MdError> {
    // SEAM-03 INV-MD-02: only the namespace create's purpose-52 scope, self-marked, of the dispatch's actor
    let Some(ns) = created_namespace(scope) else {
        return Err(violation());
    };
    if scope.profile_actor() != Some(&idem.actor) {
        return Err(violation());
    }
    // SEAM-14 INV-AUZ-62: the decision needs the generation the session was verified at; 0 names none
    if idem.principal_state_generation == 0 {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    Ok(ns)
}

/// Creates the scope's namespace named `name` in the scope's tenant (module docs). `decide` is the caller's SEAM-14
/// decision over the facts this transaction read and LOCKED: `Ok(())` to allow, or the code to refuse with. `audit`
/// builds the create's T2 event and names its SEAM-18 event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `NamespaceCreate` scope of `idem.actor`; `ERR_MALFORMED_MESSAGE`:
///   `principal_state_generation` 0. Both before anything is read.
/// - `AUZ_DENIED`: no system-home `0x04` for the actor (before `decide`), or the grounds are not on the locked rows;
///   `decide`'s code; `AUZ_DEPENDENCY_UNAVAILABLE` (or `MD_QUORUM_UNAVAILABLE`) when the System rows were not read
///   whole.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`; `ERR_CONCEALED_NOT_FOUND`: the tenant has no `Active` TenantRecord;
///   `MD_NAMESPACE_NAME_TAKEN`: the tenant holds the name; `MD_CONFLICT`: the drawn namespace has rows;
///   `TEL_AUDIT_RESERVE_FULL`, the audit closure's refusal, `MD_AMBIGUOUS_COMMIT` or the store's failure class.
///   Nothing is written on any error.
pub async fn create_namespace<A, D, F>(
    authority: &A,
    scope: &MetadataScope,
    name: &NamespaceName,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<NamespaceWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(&NamespaceCreateAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let ns = checked(scope, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, scope, ns, name, idem, decide, audit).await;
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
fn own_super_admin(v: &RoleBinding, actor: PrincipalId) -> bool {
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
    ns: NamespaceScope,
    name: &NamespaceName,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<NamespaceWritten, MdError>
where
    T: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(&NamespaceCreateAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let actor = idem.actor;
    // (1) SEAM-14 INV-AUZ-17: the actor's standing first, from the System rows this transaction LOCKS; a read that
    // failed or stopped short is never decided on
    let facts = locked_system_facts(txn, actor)
        .await
        .map_err(system_rows_unread)?;
    // SEAM-14 INV-AUZ-17: a tenant-home principal (any tenant's root or admin included, the path's tenant's own too) has
    // no system-home 0x04 and never creates a namespace through this System action
    let Some(principal) = facts.principal.as_ref() else {
        tracing::info!("namespace create refused: the actor has no system-home principal");
        return Err(refuse(auz::AUZ_DENIED));
    };
    decide(&facts).map_err(|code| {
        tracing::info!(code = %code, "namespace create: the system decision refused the actor");
        refuse(code)
    })?;
    // SEAM-14 INV-AUZ-17: the grounds stand on the locked rows themselves, whatever the decision says
    let stands = principal.record.state == PRINCIPAL_ACTIVE
        && principal.record.state_generation == idem.principal_state_generation
        && facts
            .bindings
            .iter()
            .any(|v| own_super_admin(&v.record, actor));
    if !stands {
        tracing::warn!(
            "namespace create refused: the decision's grounds are not on the locked rows"
        );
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
        let (Ok(namespace), Ok(audit_event_id), true) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .map_err(|_| ())
                .and_then(|b| NamespaceId::from_bytes(b).map_err(|_| ())),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            r.audit_partition == u32::from(T2_PARTITION) && r.audit_commit_order >= 1,
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(NamespaceWritten {
            namespace,
            created_unix_ms: u64::try_from(r.committed_unix_ms).unwrap_or(0),
            audit_seq: r.audit_commit_order,
            audit_event_id,
            replayed: true,
        });
    }
    // (3) SEAM-14 INV-AUZ-15: the path's tenant must be an Active tenant; an unknown one and an inactive one answer
    // alike (the concealed not-found), and nothing is written
    let tenant = txn
        .get::<TenantRecord>(&TenantRecordKey { tenant: ns.tenant })
        .await?;
    let Some(tenant) = tenant.filter(|t| t.record.state == TENANT_ACTIVE) else {
        tracing::info!("namespace create refused: no Active tenant at the path's ID; concealed");
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    // (S2.x-M) the tenant root, from the record this transaction read (its body check holds it 16 non-zero bytes)
    let root = <[u8; 16]>::try_from(tenant.record.root_principal.as_slice())
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or_else(|| integrity("tenant record names no root principal"))?;
    // (4) SEAM-03 INV-MD-12: the tenant's name row, insert-if-absent; a held name is the one 409, echoing no ID
    let name_key = NamespaceNameIndexKey { name: name.clone() };
    if txn.get::<NamespaceNameIndex>(&name_key).await?.is_some() {
        tracing::info!("namespace create refused: the tenant already holds the name");
        return Err(refuse(md::MD_NAMESPACE_NAME_TAKEN));
    }
    // (5) SEAM-03 INV-MD-12: the drawn namespace has no rows (a collision refuses, never overwrites)
    let owner_key = NamespaceOwnershipKey { scope: ns };
    if txn.get::<NamespaceOwnership>(&owner_key).await?.is_some()
        || txn
            .get::<NamespaceFence>(&NamespaceFenceKey)
            .await?
            .is_some()
    {
        tracing::warn!("namespace create refused: the drawn namespace already has rows");
        return Err(refuse(md::MD_CONFLICT));
    }
    // ProfileIdempotency's commit time is > 0 by contract; a non-positive one is clamped to 1 (never 0, never negative)
    let committed_unix_ms = idem.committed_unix_ms.max(1);
    let created_unix_ms = u64::try_from(committed_unix_ms).unwrap_or(1);
    txn.put_if_revision(
        &name_key,
        &NamespaceNameIndex {
            namespace_id: ns.namespace.as_bytes().to_vec(),
        },
        None,
    )?;
    // SEAM-03 INV-MD-61 OD-MD-36: the minimal ownership body, the tenant in the value as in the key
    txn.put_if_revision(
        &owner_key,
        &NamespaceOwnership {
            namespace_id: ns.namespace.as_bytes().to_vec(),
            tenant_id: ns.tenant.as_bytes().to_vec(),
            created_unix_ms,
            state: NAMESPACE_OWNERSHIP_ACTIVE,
        },
        None,
    )?;
    // the fence at the first epoch: the publication path refuses every write of a namespace without one
    txn.put_if_revision(
        &NamespaceFenceKey,
        &NamespaceFence::active(NEW_NAMESPACE_EPOCH),
        None,
    )?;
    // SEAM-02 INV-DM-14: version 1 is explicit `none`, persisted, never inferred from absence
    txn.put_if_revision(
        &NamespaceSecurityProfileKey { profile_version: 1 },
        &NamespaceSecurityProfile::initial_none(),
        None,
    )?;
    // SEAM-03 INV-MD-16 OD-MD-07: exactly the STRIPES namespace stripes, each at generation 1 (SEAM-02 INV-DM-22)
    for stripe in 0..STRIPES {
        txn.put_if_revision(
            &PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            },
            &PolicyStripe {
                policy_generation: 1,
            },
            None,
        )?;
    }
    // SEAM-14 INV-AUZ-62: (S2.x-M, XO GO of 22 November 2026) the tenant root, the namespace owner (§3.3), is an Active
    // member of its tenant's new namespace from the create's own commit: its mirror (OD-MD-24 (a)), as CreatePrincipal
    // writes one, so the root's own S3 credential create finds it
    // SEAM-02 INV-DM-30: homed in the scope's own tenant, never another
    // SEAM-03 INV-MD-16: insert-if-absent, never an overwrite
    txn.put_if_revision(
        &PrincipalMirrorKey { principal: root },
        &PrincipalMirror::new(
            &root,
            1,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(ns.tenant),
            true,
        ),
        None,
    )?;
    // (6) SEAM-18 INV-TEL-02: the create's T2 event commits with it or not at all (SEAM-17 INV-MGT-12)
    let (draft, audit_event_id) = audit(&NamespaceCreateAudit {
        tenant: ns.tenant,
        namespace: ns.namespace,
    })?;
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
            committed_unix_ms,
            resource_id: ns.namespace.as_bytes().to_vec(),
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok(NamespaceWritten {
        namespace: ns.namespace,
        created_unix_ms,
        audit_seq: at.seq,
        audit_event_id,
        replayed: false,
    })
}

/// (S3.6 slice 1b, nv-stx5's condition 5) The namespace-authority lookup's store half: the tenant the scope's own
/// NamespaceOwnership `0x02` row names, read under a `NamespaceAuthzRead` scope (its exact pair, read only). `Some(t)`
/// only when the row exists, is `Active` and its value's tenant is the scope's (`t` is then the scope's tenant);
/// `None` for an absent row and for one naming another tenant or namespace, which the caller conceals.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope; a row that fails the §3.5 owner check, R9 or its body rules; the store's
/// failure class (the caller conceals, never allows).
pub async fn namespace_owner<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<Option<TenantId>, MdError> {
    // SEAM-03 INV-MD-02: only the read-only namespace authorization scope, of its own pair
    let (ScopePurpose::NamespaceAuthzRead, Some(tenant), Some(namespace)) =
        (scope.purpose(), scope.tenant_id(), scope.namespace_id())
    else {
        return Err(violation());
    };
    let key = NamespaceOwnershipKey {
        scope: NamespaceScope { tenant, namespace },
    };
    // read only: no mutation, one start timestamp
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut txn = authority.begin(scope, options).await?;
    let row = txn.get::<NamespaceOwnership>(&key).await;
    let _ = txn.rollback().await;
    let Some(v) = row? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-61 OD-MD-36: the stored tenant must be the scope's, never trusted from the key alone
    let r = v.record;
    let same = r.tenant_id.as_slice() == tenant.as_bytes().as_slice()
        && r.namespace_id.as_slice() == namespace.as_bytes().as_slice()
        && r.state == NAMESPACE_OWNERSHIP_ACTIVE;
    Ok(same.then_some(tenant))
}

#[cfg(test)]
#[path = "namespace_admin_tests.rs"]
mod tests;
