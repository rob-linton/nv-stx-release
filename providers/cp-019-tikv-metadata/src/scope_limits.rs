//! Tenant and namespace limits (SEAM-21 §3.5, §3.8.3, §3.20; WP-D3-19 task 2, S4.19 slice (b)): the configured limits
//! document of a tenant or a namespace, SEAM-03 LimitsConfig `0x09` (administrative, under the owning tenant), read and
//! written for a `metadata.tenant_limits.*` / `metadata.namespace_limits.*` dispatch that CP-023 forwarded over the
//! supervisor channel.
//!
//! - **Scope.** Only a self-marked `LimitsAdmin` scope, built from a kernel-minted `LimitsAdminGrant`
//!   (`MetadataScope::for_limits_admin`). The store's gate admits under it only the grant target's document and, for
//!   a namespace target, its tenant's; it writes the target's only, by compare-and-set
//!   (`nv_stx_metadata::scope_gate`).
//! - **Validation.** [`put_scope_limits`] checks the change's own rules and SEAM-21 §3.5's who-may-set, settable and
//!   guarantee rules before anything is read; then, in one transaction, it reads the target's document for update,
//!   refuses an `expected_generation` other than the stored one (0 for no document) with `ERR_REVISION_CONFLICT`, and
//!   for a namespace reads its tenant's document for update and refuses a `Max` above the tenant's ceiling with
//!   `ADM_PARENT_LIMIT` (INV-ADM-18), so a concurrent change of the tenant's document conflicts instead of passing
//!   unseen. The document is written at the next generation, recording the scope's CommitId (its reconcile identity:
//!   the commit is self-marked, no marker row). Two writes from one generation: one commits, the other conflicts.
//! - **Configured only (SEAM-21 owner ruling, 13 November 2026).** This writes the configured document and nothing
//!   else: no tenant envelope or namespace grant (BudgetGrant `0x0A`, WP-D3-19 task 3), no `limits.changed` event, and
//!   nothing admits against it. The answer's enforced generation is therefore 0 and its state "pending" (CP-023
//!   renders them).
//!
//! **Deferred:** the idempotency record and the audit row in the same transaction (the tenant administrative scope
//! has no namespace outbox; task 3 with the envelope), the tenant record check (S1.18 adds tenant records).

use std::collections::BTreeMap;

use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::{AdminRole, LimitsTarget, ParentCeilings, ScopePatchRefusal};
use nv_stx_admission::{DimensionCode, DimensionRegistry, LimitTerms};
use nv_stx_errors::{NvStxError, adm, auz, err, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn as _, LimitsConfigKey, MdError, MetadataAuthority, MetadataScope,
    ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::limits_config::LimitsConfigDocument;
use nv_stx_metadata::records::publication::Body as _;

use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::bucket_limits::{configured_of_entries, entries_of, patch_error};

/// A tenant's or namespace's limits as stored: the configured document's generation (0: no document, ETag
/// `"lim-0"`) and its configured terms (an absent dimension takes its SEAM-21 registry default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeLimits {
    /// The document's `configured_generation`, 0 when the scope has no document.
    pub generation: u64,
    /// The configured terms by dimension.
    pub configured: BTreeMap<DimensionCode, LimitTerms>,
}

/// A committed write: the commit and the document's new generation (its ETag is `"lim-<generation>"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeLimitsWritten {
    pub outcome: CommitOutcome,
    pub generation: u64,
}

/// A tenant or namespace limits change under a `LimitsAdmin` scope.
#[derive(Debug)]
pub struct PutScopeLimitsRequest<'a> {
    /// `MetadataScope::for_limits_admin` of the kernel-minted grant; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The generation the caller's `If-Match` names (`"lim-<generation>"`; 0 for a scope with no document).
    pub expected_generation: u64,
    /// The typed change.
    pub patch: &'a LimitsPatch,
    /// The caller's role over the scope, as CP-023 decided it (SEAM-21 §3.5 rule 1).
    pub role: AdminRole,
    /// The dimensions this binary enforces: [`DimensionRegistry::production`] in every product caller.
    pub registry: &'a DimensionRegistry,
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
        // SEAM-21 INV-ADM-19: no self-raise; CP-023 already refused this role, so reaching here is a second check
        ScopePatchRefusal::NotPermitted => refuse(auz::AUZ_DENIED),
        // SEAM-21 INV-ADM-18: above the parent's current ceiling
        ScopePatchRefusal::ParentLimit(_) => refuse(adm::ADM_PARENT_LIMIT),
        // Per SEAM-21 §3.17.1: no guarantee ledger yet, so a guarantee is a feature this release does not offer
        ScopePatchRefusal::GuaranteeUnsupported(_) => refuse(err::ERR_UNSUPPORTED),
        // SEAM-21 INV-ADM-17: not settable at this scope, or not enforced by this binary
        _ => refuse(adm::ADM_DIMENSION_UNSUPPORTED),
    }
}

/// Reads the grant target's configured limits document in one transaction that writes nothing.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope, before anything is read.
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored document this binary cannot read.
/// - the store's failure class.
pub async fn read_scope_limits<A>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<ScopeLimits, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(scope)?;
    let key = target_key(scope)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = match txn.get::<LimitsConfigDocument>(&key).await {
        Ok(v) => limits_of(v.as_ref().map(|v| &v.record)),
        Err(e) => Err(e),
    };
    // a read commits nothing
    let _ = txn.rollback().await;
    out
}

async fn stage_put<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
) -> Result<u64, MdError> {
    let scope = req.scope;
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
    // SEAM-21 INV-ADM-18: a namespace's change is checked against its tenant's document as this transaction reads it,
    // locked, so a concurrent lowering of the tenant's ceiling conflicts with it instead of passing unseen
    let parent = match (scope.limits_namespace(), scope.tenant_id()) {
        (Some(_), Some(t)) => {
            let tenant_doc = txn
                .get_for_update::<LimitsConfigDocument>(&LimitsConfigKey::tenant(t))
                .await?;
            Some(ParentCeilings::of_tenant(
                &limits_of(tenant_doc.as_ref().map(|v| &v.record))?.configured,
            ))
        }
        _ => None,
    };
    let target = match &parent {
        Some(p) => LimitsTarget::Namespace(p),
        None => LimitsTarget::Tenant,
    };
    req.registry
        .check_scope_patch(target, req.role, req.patch)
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
    Ok(next)
}

/// Applies a tenant or namespace limits change in one transaction (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope, before anything is read.
/// - `ADM_LIMIT_ENCODING_INVALID`: an empty change or one naming a dimension twice, before anything is read.
/// - `AUZ_DENIED`: the role may not change this scope (a tenant administrator on a tenant's limits).
/// - `ADM_DIMENSION_UNSUPPORTED`: a dimension not settable at this scope or not enforced; `ERR_UNSUPPORTED`: a
///   non-zero guarantee.
/// - `ERR_REVISION_CONFLICT`: `expected_generation` is not the stored generation (0 for no document).
/// - `ADM_PARENT_LIMIT`: a namespace `Max` above its tenant's current ceiling.
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored document this binary cannot read.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the scope's `CommitId`, or the store's failure class.
pub async fn put_scope_limits<A>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
) -> Result<ScopeLimitsWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope)?;
    req.patch.check().map_err(patch_error)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put(&mut txn, req).await {
        // the commit is self-marked (the scope's CommitId, recorded in the document): no marker row
        Ok(generation) => txn.commit(None).await.map(|outcome| ScopeLimitsWritten {
            outcome,
            generation,
        }),
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

#[cfg(test)]
#[path = "scope_limits_tests.rs"]
mod tests;
