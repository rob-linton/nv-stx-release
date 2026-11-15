//! Tenant and namespace limits (SEAM-21 §3.5, §3.8.3, §3.20; WP-D3-19 task 2, S4.19 slice (b)): the configured limits
//! document of a tenant or a namespace, SEAM-03 LimitsConfig `0x09` (administrative, under the owning tenant), read and
//! written for a `metadata.tenant_limits.*` / `metadata.namespace_limits.*` dispatch that CP-023 forwarded over the
//! supervisor channel.
//!
//! - **Scope.** Only a self-marked `LimitsAdmin` scope, built from a kernel-minted `LimitsAdminGrant`
//!   (`MetadataScope::for_limits_admin`). The store's gate admits under it only the grant target's document and, for
//!   a namespace target, its tenant's (written: the target's only, by compare-and-set), and for a namespace target the
//!   actor's Idempotency `0x0B` rows and outbox partition 0 (`nv_stx_metadata::scope_gate`).
//! - **Reads.** [`read_scope_limits`] answers either target's document (generation 0: none), to the tenant's Active
//!   root only: the same owner check runs first in the read's transaction (XO ruling of 14 November 2026, fail closed;
//!   a `limits.get` role for other principals is SEAM-14's to rule when they exist).
//! - **Who may set (SEAM-21 §3.5, SEAM-14 §3.11.1 rule 3, OD-AUZ-30).** With no authorization provider the only
//!   tenant administrator is the tenant's root, and no super-administrator session reaches a cluster route yet, so
//!   the writer decides the role itself and never takes it from the request: the security-profile route's owner check
//!   (`namespace_profile::owner_check`) runs first in the transaction (the Active tenant's `root_principal` is the
//!   actor, Active at the session's `principal_state_generation`; every failure is `AUZ_DENIED`), and the change is
//!   then judged as [`AdminRole::TenantAdministrator`]'s.
//! - **Namespace writes (XO ruling R(1), 14 November 2026).** [`put_namespace_limits`] runs as the security-profile
//!   route does, in ONE transaction: after the owner check the actor's `0x0B` record for the key fingerprint is read (same digest: the
//!   stored outcome is answered and nothing is written; another digest: `ERR_IDEMPOTENCY_KEY_REUSED`). Absent, the
//!   namespace's document is read for update and compared with the caller's `If-Match` (`ERR_REVISION_CONFLICT`), its
//!   tenant's document is read for update and the change is checked against SEAM-21 §3.5 (who may set, settable,
//!   guarantee, and `ADM_PARENT_LIMIT` against the tenant's current ceilings, INV-ADM-18), the document is written at the
//!   next generation recording the scope's CommitId (the commit is self-marked, no marker row), the caller's T1
//!   `audit.required` event is emitted into partition 0, and the outcome's `0x0B` record is inserted. All of it commits
//!   together or none of it does; a concurrent change of the tenant's document conflicts instead of passing unseen.
//! - **Tenant writes (ruling R(2)).** [`put_namespace_limits`] refuses a tenant target `ERR_FEATURE_PLANNED` before
//!   anything is read: no transactional tenant audit stream exists (T2, the AuditHead family, has no writer), and no
//!   mutation is acknowledged without its audit in the same commit (SEAM-17 INV-MGT-12). Task 3 adds it.
//! - **Configured only (SEAM-21 owner ruling, 13 November 2026).** Nothing else is written: no tenant envelope or
//!   namespace grant (BudgetGrant `0x0A`, task 3), no `limits.changed` event, and nothing admits against the document.

use std::collections::BTreeMap;

use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::{AdminRole, LimitsTarget, ParentCeilings, ScopePatchRefusal};
use nv_stx_admission::{DimensionCode, DimensionRegistry, LimitTerms};
use nv_stx_errors::{NvStxError, adm, auz, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn as _, IdempotencyRecordKey, LimitsConfigKey, MdError, MetadataAuthority,
    MetadataScope, OutboxPosition, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::limits_config::LimitsConfigDocument;
use nv_stx_metadata::records::publication::Body as _;

use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::bucket_limits::{configured_of_entries, entries_of, patch_error};
use crate::namespace_profile::{ProfileAudit, ProfileIdempotency, owner_check, owner_check_as};

/// A tenant's or namespace's limits as stored: the configured document's generation (0: no document, ETag
/// `"lim-0"`) and its configured terms (an absent dimension takes its SEAM-21 registry default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeLimits {
    /// The document's `configured_generation`, 0 when the scope has no document.
    pub generation: u64,
    /// The configured terms by dimension.
    pub configured: BTreeMap<DimensionCode, LimitTerms>,
}

/// A namespace limits change's outcome: the new generation (its ETag is `"lim-<generation>"`) and where its T1 audit
/// row sits; for a replay, the first commit's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceLimitsWritten {
    /// The generation written (or, for a replay, the one the first request wrote).
    pub generation: u64,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// A namespace limits change under a `LimitsAdmin` scope.
#[derive(Debug)]
pub struct PutScopeLimitsRequest<'a> {
    /// `MetadataScope::for_limits_admin` of the kernel-minted grant, with `idem.actor` as its actor; its deadline
    /// bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The generation the caller's `If-Match` names (`"lim-<generation>"`; 0 for a scope with no document).
    pub expected_generation: u64,
    /// The typed change.
    pub patch: &'a LimitsPatch,
    /// The dimensions this binary enforces: [`DimensionRegistry::production`] in every product caller.
    pub registry: &'a DimensionRegistry,
    /// The route's idempotency binding as the agent filled it (SEAM-17 §3.2.1 fields 4 and 9).
    pub idem: &'a ProfileIdempotency,
}

/// The scope must be a self-marked `LimitsAdmin` scope.
fn check_scope(scope: &MetadataScope) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity, reaches a limits document
    if scope.purpose() != ScopePurpose::LimitsAdmin || scope.self_marked_commit().is_none() {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    Ok(())
}

/// The target document's key: the grant's namespace's, or the tenant's own.
fn target_key(scope: &MetadataScope) -> Result<LimitsConfigKey, MdError> {
    match (scope.limits_namespace(), scope.tenant_id()) {
        (Some(n), _) => Ok(LimitsConfigKey::namespace(n)),
        (None, Some(t)) => Ok(LimitsConfigKey::tenant(t)),
        (None, None) => Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    }
}

fn limits_of(doc: Option<&LimitsConfigDocument>) -> Result<ScopeLimits, MdError> {
    match doc {
        None => Ok(ScopeLimits {
            generation: 0,
            configured: BTreeMap::new(),
        }),
        Some(d) => Ok(ScopeLimits {
            generation: d.configured_generation,
            configured: configured_of_entries(&d.entries)?,
        }),
    }
}

/// The registered refusal of a well-formed tenant or namespace change.
fn scope_refusal(r: ScopePatchRefusal) -> MdError {
    match r {
        // SEAM-21 INV-ADM-19: no self-raise; a tenant administrator may not set this field at this scope
        ScopePatchRefusal::NotPermitted => refuse(auz::AUZ_DENIED),
        // SEAM-21 INV-ADM-18: above the parent's current ceiling
        ScopePatchRefusal::ParentLimit(_) => refuse(adm::ADM_PARENT_LIMIT),
        // Per SEAM-21 §3.17.1: no guarantee ledger yet, so a guarantee is a feature this release does not offer
        ScopePatchRefusal::GuaranteeUnsupported(_) => refuse(err::ERR_UNSUPPORTED),
        // SEAM-21 INV-ADM-17: not settable at this scope, or not enforced by this binary
        _ => refuse(adm::ADM_DIMENSION_UNSUPPORTED),
    }
}

/// Reads the grant target's configured limits document in one transaction that writes nothing, for the scope's actor
/// only if it is the tenant's Active root at `principal_state_generation` (the owner check the write runs; XO ruling of
/// 14 November 2026: the reads fail closed to the root until SEAM-14 rules a `limits.get` role).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope with an actor, before anything is read.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0, before anything is read.
/// - `AUZ_DENIED`: the owner check failed.
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored document this binary cannot read.
/// - the store's failure class.
pub async fn read_scope_limits<A>(
    authority: &A,
    scope: &MetadataScope,
    principal_state_generation: u64,
) -> Result<ScopeLimits, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(scope)?;
    let actor = *scope
        .profile_actor()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let key = target_key(scope)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: owner-only with no provider, for a read as for the write (XO ruling, fail closed)
    let out = match owner_check_as(&mut txn, scope, actor, principal_state_generation).await {
        Err(e) => Err(e),
        Ok(()) => match txn.get::<LimitsConfigDocument>(&key).await {
            Ok(v) => limits_of(v.as_ref().map(|v| &v.record)),
            Err(e) => Err(e),
        },
    };
    // a read commits nothing
    let _ = txn.rollback().await;
    out
}

async fn stage_put<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
    audit: F,
) -> Result<NamespaceLimitsWritten, MdError> {
    let scope = req.scope;
    let idem = req.idem;
    // SEAM-14 INV-AUZ-62: the owner check runs first, in this transaction (module docs "Who may set")
    owner_check(txn, scope, idem).await?;
    let idem_key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request, before anything
    // else is read or written
    if let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key).await? {
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Some(generation), Ok(audit_event_id), Ok(partition)) = (
            r.etag_revision,
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(NamespaceLimitsWritten {
            generation,
            audit: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
        });
    }
    let key = target_key(scope)?;
    // read for update, so two writes from one generation conflict instead of both advancing it
    let current = txn.get_for_update::<LimitsConfigDocument>(&key).await?;
    let stored = current
        .as_ref()
        .map_or(0, |v| v.record.configured_generation);
    // SEAM-20 OD-ERR-04: a write against another generation than the stored one is a revision conflict (412)
    if stored != req.expected_generation {
        return Err(refuse(err::ERR_REVISION_CONFLICT));
    }
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-21 INV-ADM-18: the change is checked against the tenant's document as this transaction reads it, locked, so
    // a concurrent lowering of the tenant's ceiling conflicts with it instead of passing unseen
    let tenant_doc = txn
        .get_for_update::<LimitsConfigDocument>(&LimitsConfigKey::tenant(tenant))
        .await?;
    let parent =
        ParentCeilings::of_tenant(&limits_of(tenant_doc.as_ref().map(|v| &v.record))?.configured);
    // SEAM-21 INV-ADM-19: the role is the owner check's (the tenant's root is its administrator), never the request's
    req.registry
        .check_scope_patch(
            LimitsTarget::Namespace(&parent),
            AdminRole::TenantAdministrator,
            req.patch,
        )
        .map_err(scope_refusal)?;
    let mut configured = limits_of(current.as_ref().map(|v| &v.record))?.configured;
    req.patch.apply(&mut configured);
    let next = stored
        .checked_add(1)
        .ok_or_else(|| integrity("the limits generation is exhausted"))?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let doc = LimitsConfigDocument {
        scope_kind: u32::from(key.scope_kind),
        scope_id: key.scope_id.to_vec(),
        configured_generation: next,
        entries: entries_of(&configured),
        commit_id: commit.as_bytes().to_vec(),
    };
    // SEAM-03 INV-MD-38: the body's own rules before it is queued (a writer never stores what a reader refuses)
    doc.check()?;
    // SEAM-21 INV-ADM-17 OD-ADM-10: (owner ruling, 13 November 2026) only the configured document is written; nothing
    // admits against it until task 3's tenant envelope and namespace grant exist. Task 3's first apply treats a
    // configured document with no enforced record as pending: it enforces it first, then stamps both generations
    // equal, never reading the missing enforced record as stale or as "applied"
    txn.put_if_revision(&key, &doc, current.map(|v| v.revision))?;
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all (SEAM-17 §3.6 "Storage")
    let (draft, audit_event_id) = audit(stored, next)?;
    let at = txn.emit(draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, in the same transaction; insert-if-absent, so a concurrent
    // first request under the same key conflicts instead of overwriting
    txn.put_if_revision(
        &idem_key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(next),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            // a limits change creates no resource: the field is empty (SEAM-03 IdempotencyRecord field 12)
            resource_id: Vec::new(),
        },
        None,
    )?;
    Ok(NamespaceLimitsWritten {
        generation: next,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// Applies a namespace limits change with its T1 audit row and idempotency record in one transaction, or answers the
/// stored outcome of an earlier commit under the same key and digest (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope whose actor is `idem.actor`, before anything is read.
/// - `ERR_FEATURE_PLANNED`: a tenant target (ruling R(2)), before anything is read.
/// - `ADM_LIMIT_ENCODING_INVALID`: an empty change or one naming a dimension twice, before anything is read.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key fingerprint's record holds another binding digest.
/// - `ERR_REVISION_CONFLICT`: `expected_generation` is not the stored generation (0 for no document).
/// - `AUZ_DENIED`, `ADM_DIMENSION_UNSUPPORTED`, `ERR_UNSUPPORTED`, `ADM_PARENT_LIMIT`: SEAM-21 §3.5's refusals.
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored document this binary cannot read.
/// - the audit closure's refusal; `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the scope's `CommitId`, or the store's
///   failure class. Every refusal writes nothing.
pub async fn put_namespace_limits<A, F>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    audit: F,
) -> Result<NamespaceLimitsWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: ProfileAudit,
{
    check_scope(req.scope)?;
    // SEAM-03 INV-MD-02: the scope's actor is the request's, so only that actor's idempotency records are reachable
    if req.scope.profile_actor() != Some(&req.idem.actor) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-17 INV-MGT-12: (ruling R(2)) no transactional tenant audit stream exists yet, so a tenant change is planned
    if req.scope.limits_namespace().is_none() {
        return Err(refuse(err::ERR_FEATURE_PLANNED));
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if req.idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    req.patch.check().map_err(patch_error)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put(&mut txn, req, audit).await {
        // the commit is self-marked (the scope's CommitId, recorded in the document): no marker row
        Ok(w) if !w.replayed => txn.commit(None).await.map(|_| w),
        // a replay wrote nothing: the transaction is let go
        Ok(w) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

#[cfg(test)]
#[path = "scope_limits_tests.rs"]
pub(crate) mod tests;
