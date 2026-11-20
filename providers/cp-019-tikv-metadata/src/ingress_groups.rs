//! S5.8 slice 1 part D, `GET S/ingress-groups/{ig}` and `.../frontend-config` (nv-stx5's SEAM-03 ruling of 15 November
//! 2026, item 3): the CP-019 half of one CP-023 ingress-group read. Under the `IngressGroups` scope only (built from a
//! kernel-minted `IngressGroupReadGrant`, `MetadataScope::for_ingress_groups`), it reads ONE infrastructure
//! IngressGroup `0x0B` row by exact point get, in one read-only transaction: no range read, no write, nothing else.
//!
//! The row is decoded with every §3.5 check before a field is used (the store's decoder: the value header against the
//! key, the schema, the body's own rules) and its body must name the key it was read under (R9). Every error is the
//! store's or the row's own, never an empty answer: an absent group is `Ok(None)`, quorum loss stays
//! `MD_QUORUM_UNAVAILABLE`, and a row that fails its checks fails the read. Nothing is cached; nothing here logs a key.
//!
//! S5.8 slice 2 part D, `PUT S/ingress-groups/{ig}` (nv-stx5's SEAM-03 rulings (A), (B), (D) and the 0x04 guard;
//! nv-stx7's binding lock): [`write_ingress_group`], ONE transaction under the `IngressGroupsWrite` scope (from a
//! kernel-minted `IngressGroupWriteGrant`) with the system's `AdminAudit` scope joined to it (two scopes, the #2382
//! append), in this order, nothing written before step 4 and nothing at all on a refusal:
//! 1. the grant principal's system-home Principal `0x04`, read FOR UPDATE: absent, another principal's, a tenant-home
//!    one, not `Active` or at another `principal_state_generation` than the grant's is `AUZ_POLICY_CHANGED`;
//! 2. the System RoleBinding `0x06` row the evaluation decided on, read FOR UPDATE: absent, not `Active`, another
//!    subject's, not System-scoped, or at another record revision than the grant's (a revoke bumps it) is
//!    `AUZ_POLICY_CHANGED`. Both rows are locked, so a disable or revoke committing after these reads conflicts with
//!    this commit (`MD_CONFLICT`) instead of passing unseen;
//! 3. the group's IngressGroup `0x0B`, read FOR UPDATE, compared with the caller's expectation: `0` means expected
//!    absent (create only), `r` the stored record revision `r` (compare-and-put); anything else, an absent group named
//!    by a revision included, is `ERR_REVISION_CONFLICT`;
//! 4. the body written by compare-and-put at the revision read (the next record revision: `1` on create, `r + 1`), its
//!    server-owned SEAM-11 `revision` set to 1 on create and the stored one + 1 on a replace;
//! 5. the change's T2 event appended to the SYSTEM's administrative stream by `append_admin_audit` under the joined
//!    scope (its reserve refusal, `TEL_AUDIT_RESERVE_FULL`, writes nothing).
//!
//! The commit is self-marked (the dispatch's CommitId).

use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IngressGroupKey, IngressWriteFacts, MdError, MetadataAuthority, MetadataScope,
    PrincipalKey, RoleBindingKey, ScopePurpose, TxnMode, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::ingress_group::{IngressGroup, ingress_group_key};
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingScopeKind, RoleBinding, RoleBindingState, binding_subject::Subject,
};
use nv_stx_types::id::IngressGroupId;

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// Reads ingress group `group` under `scope`: its body and `record_revision` (the revision CP-023 answers as the
/// group's ETag), or `None` when no such group is stored (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not an `IngressGroups` scope, before any read.
/// - `MD_VALUE_MALFORMED`: a stored body that names another group (R9), or a row that fails its §3.5 checks
///   (`MD_OWNERSHIP_MISMATCH` and the codec's codes too).
/// - The store's failure class (`MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, ...): never an empty answer.
pub async fn read_ingress_group<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    group: IngressGroupId,
) -> Result<Option<(IngressGroup, u64)>, MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's item 3 (a), (b)) only the kernel-granted read-only scope reads here
    if scope.purpose() != ScopePurpose::IngressGroups {
        return Err(violation());
    }
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut txn = authority.begin(scope, options).await?;
    // SEAM-03 INV-MD-02: (item 3 (c)) one exact point get, the key built from the group ID alone
    let read = txn.get::<IngressGroup>(&IngressGroupKey { group }).await;
    let _ = txn.rollback().await;
    let Some(v) = read? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-38: R9, the body names the group it was read under (the store's decoder checks it too)
    let key = ingress_group_key(group.as_bytes())?;
    if !v.record.is_stored_under(&key) {
        tracing::warn!("ingress group read: a stored body names another group; refused");
        return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
    }
    Ok(Some((v.record, v.revision)))
}

/// One ingress group's write (module docs, "S5.8 slice 2").
#[derive(Debug)]
pub struct WriteIngressGroup<'a> {
    /// `MetadataScope::for_ingress_groups_write` of the kernel-minted grant; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// `MetadataScope::for_admin_audit(scope)`: the system's administrative stream, joined to the same transaction.
    pub audit: &'a MetadataScope,
    /// The group the path names.
    pub group: IngressGroupId,
    /// The body to store (its `group_id` must be `group`'s).
    pub body: &'a IngressGroup,
    /// The caller's `If-Match`: `0` expected absent (create only), `r` the stored record revision.
    pub expected_revision: u64,
}

/// A committed ingress-group write: the revisions and where its T2 event sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngressGroupWritten {
    /// The record revision before the write (0: the group was created).
    pub prior_revision: u64,
    /// The record revision written (the group's new ETag).
    pub revision: u64,
    /// Whether the group was created.
    pub created: bool,
    /// The stored body's server-owned SEAM-11 `IngressRevision` (1 on create, the prior one + 1 on a replace).
    pub ingress_revision: u64,
    /// The T2 event's head seq in the system's administrative stream.
    pub audit_seq: u64,
    /// The event's SEAM-18 event ID.
    pub audit_event_id: [u8; 16],
}

/// Whether `p` is still the principal the grant `f` was decided on: the system home's row of that principal, `Active`,
/// at the grant's state generation (the 0x04 guard). Shared with the TimePolicy change (`time_state`, XO ruling M1).
pub(crate) fn principal_stands(p: Option<&PrincipalRecord>, f: &IngressWriteFacts) -> bool {
    p.is_some_and(|p| {
        p.principal_id.as_slice() == f.principal.as_bytes().as_slice()
            && p.home_tenant_id.is_empty()
            && p.state == PRINCIPAL_ACTIVE
            && p.state_generation == f.principal_state_generation
    })
}

/// Whether `b` (at record revision `revision`) is still the binding the grant `f` was decided on: that binding,
/// `Active`, the principal's own, System-scoped, at the revision read (nv-stx7's binding lock). Shared with the
/// TimePolicy change (`time_state`, XO ruling M1).
pub(crate) fn binding_stands(b: Option<(&RoleBinding, u64)>, f: &IngressWriteFacts) -> bool {
    b.is_some_and(|(b, revision)| {
        revision == f.binding_revision
            && b.binding_id.as_slice() == f.binding.as_bytes().as_slice()
            && b.binding_state() == Some(RoleBindingState::Active)
            && matches!(
                b.subject(),
                Some(Subject::PrincipalId(p)) if p.as_slice() == f.principal.as_bytes().as_slice()
            )
            && b.scope().is_some_and(|s| {
                BindingScopeKind::try_from(s.kind).ok() == Some(BindingScopeKind::System)
            })
    })
}

/// Steps 1 and 2 of [`write_ingress_group`] inside the caller's open transaction `txn`: the System allow `facts` was
/// decided on, re-read and re-checked before anything is written. The principal's system-home `0x04` and the deciding
/// System `0x06` are each read FOR UPDATE (so a disable or revoke committing after these reads conflicts with the
/// caller's commit, `MD_CONFLICT`, instead of passing unseen) and must still stand as decided ([`principal_stands`],
/// [`binding_stands`]). Shared by every write whose grant carries a System allow's facts: the ingress-group write and
/// (S3.6 slice 2) the tenant user create (`write` names it in the log line). Writes nothing.
///
/// # Errors
/// - `AUZ_POLICY_CHANGED`: the principal or the binding no longer stands as decided.
/// - The store's failure class, and `MD_SCOPE_VIOLATION` when the transaction's scope does not admit the two keys.
pub(crate) async fn recheck_system_allow<T: GuardedTxn>(
    txn: &mut T,
    facts: &IngressWriteFacts,
    write: &'static str,
) -> Result<(), MdError> {
    // (1) SEAM-14 INV-AUZ-30: (the 0x04 guard) the principal as decided, locked: a disable since the evaluation writes
    // nothing, and one after this read conflicts with the commit
    let principal = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: None,
            principal: facts.principal,
        })
        .await?;
    if !principal_stands(principal.as_ref().map(|v| &v.record), facts) {
        tracing::info!(
            write,
            "System allow re-check: the principal moved since its evaluation; refused"
        );
        return Err(NvStxError::builder(auz::AUZ_POLICY_CHANGED).build());
    }
    // (2) SEAM-14 INV-AUZ-30: (nv-stx7's binding lock: a revoke bumps the row, never the principal's generation) the
    // granting binding as decided, locked
    let binding = txn
        .get_for_update::<RoleBinding>(&RoleBindingKey {
            binding: facts.binding,
        })
        .await?;
    if !binding_stands(binding.as_ref().map(|v| (&v.record, v.revision)), facts) {
        tracing::info!(
            write,
            "System allow re-check: the granting binding changed since its evaluation; refused"
        );
        return Err(NvStxError::builder(auz::AUZ_POLICY_CHANGED).build());
    }
    Ok(())
}

/// Steps 1-5 of [`write_ingress_group`] inside the caller's open transaction `txn` (module docs). `audit` builds the
/// change's T2 event of `prior` → `next` (`created`) and names its SEAM-18 event ID. Durability is the caller's commit;
/// on any `Err` the caller rolls back.
///
/// # Errors
/// As [`write_ingress_group`].
pub async fn stage_write_ingress_group<T, F>(
    txn: &mut T,
    req: &WriteIngressGroup<'_>,
    audit: F,
) -> Result<IngressGroupWritten, MdError>
where
    T: GuardedTxn,
    F: FnOnce(u64, u64, bool) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let facts = *req.scope.ingress_write().ok_or_else(violation)?;
    // SEAM-03 INV-MD-02: (ruling (A)) the audit rows go under the system's AdminAudit scope, joined to this transaction
    txn.join_admin_audit(req.audit)?;
    // (1), (2) SEAM-14 INV-AUZ-30: the principal and the granting binding as decided, both locked
    recheck_system_allow(txn, &facts, "ingress group write").await?;
    // (3) SEAM-03 INV-MD-16: (ruling (D)) compare-and-put on the record revision, inside the locking read
    let key = IngressGroupKey { group: req.group };
    let current = txn.get_for_update::<IngressGroup>(&key).await?;
    let prior = current.as_ref().map_or(0, |v| v.revision);
    let matches = match (&current, req.expected_revision) {
        (None, 0) => true,
        (Some(v), r) => r != 0 && v.revision == r,
        (None, _) => false,
    };
    if !matches {
        tracing::info!(
            present = current.is_some(),
            "ingress group write: If-Match does not name the stored revision; refused"
        );
        return Err(NvStxError::builder(err::ERR_REVISION_CONFLICT).build());
    }
    // SEAM-03 INV-MD-38: R9, the body names the group it is stored under (the store checks it again at the put)
    let stored_key = ingress_group_key(req.group.as_bytes())?;
    if !req.body.is_stored_under(&stored_key) {
        return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
    }
    let next = prior
        .checked_add(1)
        .ok_or_else(|| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?;
    // (4) the body, by compare-and-put at the revision read. Its SEAM-11 `revision` (IngressRevision, the desired-state
    // revision agents converge on) is server-owned: 1 on create, the stored one + 1 on a replace, never the caller's
    let mut stored = req.body.clone();
    stored.revision = match &current {
        None => 1,
        Some(v) => v
            .record
            .revision
            .checked_add(1)
            .ok_or_else(|| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?,
    };
    txn.put_if_revision(&key, &stored, current.as_ref().map(|v| v.revision))?;
    // (5) SEAM-18 INV-TEL-02: the change's T2 event commits with it or not at all (SEAM-17 INV-MGT-12)
    let created = current.is_none();
    let (draft, audit_event_id) = audit(prior, next, created)?;
    let at = append_admin_audit(txn, req.audit, draft).await?;
    Ok(IngressGroupWritten {
        prior_revision: prior,
        revision: next,
        created,
        ingress_revision: stored.revision,
        audit_seq: at.seq,
        audit_event_id,
    })
}

/// Writes ingress group `req.group` (create or compare-and-put) with its T2 audit event, in one transaction (module
/// docs, "S5.8 slice 2").
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: `req.scope` is not an `IngressGroupsWrite` scope, or `req.audit` is not the AdminAudit scope
///   built of it, before anything is read.
/// - `AUZ_POLICY_CHANGED`: the principal or the granting binding no longer stands as evaluated (steps 1, 2).
/// - `ERR_REVISION_CONFLICT`: the expectation does not name the stored state (step 3).
/// - `MD_VALUE_MALFORMED`: a body naming another group; `TEL_AUDIT_RESERVE_FULL` and the append's own refusals;
///   `audit`'s error; the store's failure class, `MD_CONFLICT` (a concurrent write of any locked row) or
///   `MD_AMBIGUOUS_COMMIT`. Every refusal writes nothing.
pub async fn write_ingress_group<A, F>(
    authority: &A,
    req: &WriteIngressGroup<'_>,
    audit: F,
) -> Result<IngressGroupWritten, MdError>
where
    A: MetadataAuthority,
    F: FnOnce(u64, u64, bool) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    // SEAM-03 INV-MD-02: only the kernel-granted write scope, with the audit scope built of it
    if req.scope.purpose() != ScopePurpose::IngressGroupsWrite {
        return Err(violation());
    }
    MetadataScope::check_admin_audit_join(req.scope, req.audit)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_write_ingress_group(&mut txn, req, audit).await {
        // the commit is self-marked (the scope's CommitId)
        Ok(w) => txn.commit(None).await.map(|_| w),
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

#[cfg(test)]
#[path = "ingress_groups_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "ingress_groups_write_tests.rs"]
mod write_tests;
