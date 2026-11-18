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
//! - **Who may set (SEAM-21 §3.5, SEAM-14 §3.11.1 rule 3, OD-AUZ-30).** The writer decides the role itself and never
//!   takes it from the request. A NAMESPACE's limits: with no authorization provider the only tenant administrator is
//!   the tenant's root, so the security-profile route's owner check (`namespace_profile::owner_check`) runs first in
//!   the transaction (the Active tenant's `root_principal` is the actor, Active at the session's
//!   `principal_state_generation`; every failure is `AUZ_DENIED`), and the change is then judged as
//!   [`AdminRole::TenantAdministrator`]'s. A TENANT's limits: only a super administrator, decided on the System rows
//!   the write locks ("Tenant writes" below), the change judged as [`AdminRole::SuperAdministrator`]'s.
//! - **Namespace writes (XO ruling R(1), 14 November 2026).** [`put_namespace_limits`] runs as the security-profile
//!   route does, in ONE transaction: after the owner check the actor's `0x0B` record for the key fingerprint is read (same digest: the
//!   stored outcome is answered and nothing is written; another digest: `ERR_IDEMPOTENCY_KEY_REUSED`). Absent, the
//!   namespace's document is read for update and compared with the caller's `If-Match` (`ERR_REVISION_CONFLICT`), its
//!   tenant's document is read for update and the change is checked against SEAM-21 §3.5 (who may set, settable,
//!   guarantee, and `ADM_PARENT_LIMIT` against the tenant's current ceilings, INV-ADM-18), the document is written at the
//!   next generation recording the scope's CommitId (the commit is self-marked, no marker row), the caller's T1
//!   `audit.required` event is emitted into partition 0, and the outcome's `0x0B` record is inserted. All of it commits
//!   together or none of it does; a concurrent change of the tenant's document conflicts instead of passing unseen.
//! - **Tenant writes (S4.2-B, WP-D3-02 task 5).** [`put_namespace_limits`] still refuses a tenant target
//!   (`ERR_FEATURE_PLANNED`, before anything is read); [`put_tenant_limits`] serves it, its document write in ONE
//!   transaction under the tenant target's `LimitsAdmin` scope (after a read-only PRE run of the same checks and the
//!   envelope refresh, "Enforced first" below):
//!   1. **Role (SEAM-21 INV-ADM-19: only a super administrator sets a tenant's ceilings; SEAM-14 INV-AUZ-17).** The
//!      role is never the request's and no owner check grants it. The actor's Principal `0x04` at the SYSTEM home is
//!      read for update, the System RoleBinding `0x06` rows are read in one bounded range (the System scope at
//!      `MAX_SCAN_READ` rows is `MD_BOUND_EXCEEDED`, never truncated), and each of them whose subject is the actor is
//!      read again FOR UPDATE: the facts handed to the caller's SEAM-14 decision are those locked rows, so a binding
//!      revoked after the range read is decided on as revoked, and one revoked after the locking read conflicts with
//!      this commit. Only the decision's `Ok` is a super administrator; a tenant-home principal (its tenant's root
//!      included) has no system-home `0x04` and is refused before anything else is read. A failed or partial read of
//!      those rows (a store failure, the scan bound, a row that does not decode) is never decided on: it answers
//!      `AUZ_DEPENDENCY_UNAVAILABLE`, or `MD_QUORUM_UNAVAILABLE` on quorum loss (nv-stx7's SEAM-14 ruling D (c)).
//!   2. The actor's AdminIdempotency `0x0B` record (same digest: the stored outcome, nothing written; another digest:
//!      `ERR_IDEMPOTENCY_KEY_REUSED`). The record is the actor's own key, so another actor's same Idempotency-Key never
//!      matches it.
//!   3. The tenant's TenantRecord `0x01` by its exact key, read for update: absent or not `Active` is
//!      `ERR_CONCEALED_NOT_FOUND`, as the namespace route answers an unknown or inactive namespace (review M1).
//!   4. The tenant's `0x09` read for update and compared with `If-Match` (`ERR_REVISION_CONFLICT`), the change checked
//!      by SEAM-21's `check_scope_patch` (CT-ADM-04's validation, #2317) as the super administrator's, and written at
//!      the next generation.
//!   5. The change's T2 administrative audit event appended by [`append_admin_audit`] (its reserve refusal,
//!      `TEL_AUDIT_RESERVE_FULL`, writes nothing), then the outcome's `0x0B` record naming the event's head seq.
//!
//!   All of it commits together or none of it does (SEAM-17 INV-MGT-12).
//! - **Enforced first (S4.19 T3, SEAM-21 §3.8.3).** Before a namespace's document is written, [`put_namespace_limits`]
//!   issues, installs and accepts the namespace's BudgetGrant in their own transactions ([`crate::budget_grant`]).
//!   (S4.19 envelope refresh) Before a tenant's document is written, [`put_tenant_limits`] brings the tenant envelope
//!   to the candidate's ceilings in its own transaction ([`crate::budget_grant`], "Envelope refresh"). No
//!   `limits.changed` event is emitted, and nothing charges a namespace's shards yet, so `/limits` reports
//!   `apply_state` `pending`.

use std::collections::BTreeMap;

use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::{
    AdminRole, ApplyState, LimitsTarget, ParentCeilings, ScopePatchRefusal,
};
use nv_stx_admission::{DimensionCode, DimensionRegistry, LimitTerms};
use nv_stx_errors::{ErrorCode, NvStxError, adm, auz, err, md};
use nv_stx_metadata::admin_audit::{T2_PARTITION, is_tenant_limits_admin};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, GuardedTxn as _, IdempotencyRecordKey,
    LimitsConfigKey, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, OutboxPosition,
    PrincipalKey, ScopePurpose, ScopedRange, TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::key::AdminScope;
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::limits_config::LimitsConfigDocument;
use nv_stx_metadata::records::publication::Body as _;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, RoleBinding, admin_scope_of as role_binding_scope_of,
    binding_subject::Subject,
};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::id::PrincipalId;

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};
use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::bucket_limits::{configured_of_entries, entries_of, patch_error};
use crate::namespace_profile::{ProfileAudit, ProfileIdempotency, owner_check, owner_check_as};
use crate::system_authz::{SystemAuthzFacts, facts_digest};

/// A tenant's or namespace's limits as stored: the configured document's generation (0: no document, ETag
/// `"lim-0"`) and its configured terms (an absent dimension takes its SEAM-21 registry default), and (S4.19 T3,
/// SEAM-21 §3.8.3) the enforced generation and the apply state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeLimits {
    /// The document's `configured_generation`, 0 when the scope has no document.
    pub generation: u64,
    /// The configured terms by dimension.
    pub configured: BTreeMap<DimensionCode, LimitTerms>,
    /// A namespace's enforced generation: its Active NamespaceGrant instance's `grant_generation`, read in the same
    /// transaction; `None` with no instance, and always for a tenant (its envelope is infrastructure, not read here).
    pub enforced_generation: Option<u64>,
    /// [`ApplyState::Pending`] in this release: nothing charges a namespace's shards yet.
    pub apply_state: ApplyState,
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

pub(crate) fn limits_of(doc: Option<&LimitsConfigDocument>) -> Result<ScopeLimits, MdError> {
    let (generation, configured) = match doc {
        None => (0, BTreeMap::new()),
        Some(d) => (d.configured_generation, configured_of_entries(&d.entries)?),
    };
    Ok(ScopeLimits {
        generation,
        configured,
        enforced_generation: None,
        // SEAM-21 OD-ADM-10: (§3.8.3, S4.19 T3) never `applied` while nothing charges the namespace's shards
        apply_state: ApplyState::Pending,
    })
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
            Ok(v) => match limits_of(v.as_ref().map(|v| &v.record)) {
                // SEAM-21 OD-ADM-10: (§3.8.3, S4.19 T3) a namespace's enforced generation, in the same transaction
                Ok(mut l) if scope.limits_namespace().is_some() => {
                    match crate::budget_grant::enforced_generation(&mut txn).await {
                        Ok(g) => {
                            l.enforced_generation = g;
                            Ok(l)
                        }
                        Err(e) => Err(e),
                    }
                }
                other => other,
            },
            Err(e) => Err(e),
        },
    };
    // a read commits nothing
    let _ = txn.rollback().await;
    out
}

/// What a namespace limits change's checks found before anything is written: the stage of the doc write, and (S4.19
/// T3) the enforced-first apply's read-only PRE transaction, which runs the same checks first.
pub(crate) enum Prepared {
    /// A committed request under the same key and digest: its stored outcome (nothing is to be written).
    Replay(NamespaceLimitsWritten),
    /// A fresh change that passed every check.
    Fresh {
        /// The target document's key.
        key: LimitsConfigKey,
        /// The stored document's revision (`None`: no document).
        current_revision: Option<u64>,
        /// The stored generation (0: no document).
        stored: u64,
        /// The candidate generation, `stored + 1`.
        next: u64,
        /// The candidate configured terms: the stored ones with the change applied.
        configured: BTreeMap<DimensionCode, LimitTerms>,
    },
}

fn idem_record_key(idem: &ProfileIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

/// The checks of a namespace limits change, in order, inside `txn` (module docs "Namespace writes"): the owner check,
/// the idempotency record, `If-Match`, then SEAM-21 §3.5 against the tenant's document as `txn` reads it. Writes
/// nothing.
pub(crate) async fn prepare<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
) -> Result<Prepared, MdError> {
    let scope = req.scope;
    let idem = req.idem;
    // SEAM-14 INV-AUZ-62: the owner check runs first, in this transaction (module docs "Who may set")
    owner_check(txn, scope, idem).await?;
    let idem_key = idem_record_key(idem);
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
        return Ok(Prepared::Replay(NamespaceLimitsWritten {
            generation,
            audit: OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
            replayed: true,
        }));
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
    Ok(Prepared::Fresh {
        key,
        current_revision: current.map(|v| v.revision),
        stored,
        next,
        configured,
    })
}

async fn stage_put<T: BucketAdminTxn, F: ProfileAudit>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
    audit: F,
) -> Result<NamespaceLimitsWritten, MdError> {
    let (key, current_revision, stored, next, configured) = match prepare(txn, req).await? {
        Prepared::Replay(w) => return Ok(w),
        Prepared::Fresh {
            key,
            current_revision,
            stored,
            next,
            configured,
        } => (key, current_revision, stored, next, configured),
    };
    let scope = req.scope;
    let idem = req.idem;
    let idem_key = idem_record_key(idem);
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
    // SEAM-21 INV-ADM-17: (S4.19 T3, §3.8.3 enforced-first) `put_namespace_limits` has already issued, installed and
    // accepted the namespace's grant from these terms in their own transactions; the document is written last, at the
    // grant's `source_generation`
    txn.put_if_revision(&key, &doc, current_revision)?;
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

/// Applies a namespace limits change ENFORCED-FIRST (SEAM-21 §3.8.3; S4.19 T3, module docs of
/// [`crate::budget_grant`]): a read-only PRE transaction runs the doc write's checks; then the namespace's BudgetGrant
/// is issued (infrastructure), installed (namespace) and accepted (infrastructure), each in its own transaction under
/// `enforce`'s scopes; then the configured document is written with its T1 audit row and idempotency record in one
/// transaction, or the stored outcome of an earlier commit under the same key and digest is answered (a replay
/// issues nothing).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope whose actor is `idem.actor`, or `enforce`'s scopes
///   are not this change's (module docs of [`crate::budget_grant`]), before anything is read.
/// - `ERR_FEATURE_PLANNED`: a tenant target (ruling R(2)), before anything is read; a grant decrease or a grant not
///   `Issued`/`Accepted`, nothing written.
/// - `ADM_LIMIT_ENCODING_INVALID`: an empty change or one naming a dimension twice, before anything is read.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key fingerprint's record holds another binding digest.
/// - `ERR_REVISION_CONFLICT`: `expected_generation` is not the stored generation (0 for no document).
/// - `AUZ_DENIED`, `ADM_DIMENSION_UNSUPPORTED`, `ERR_UNSUPPORTED`, `ADM_PARENT_LIMIT`: SEAM-21 §3.5's refusals;
///   `ADM_PARENT_LIMIT` also for a grant that does not fit its tenant envelope (INV-ADM-04).
/// - `MD_CONFLICT`: the owner rows moved between the PRE check and the issue, or the grant moved before its install
///   or acceptance.
/// - `MD_BOUND_EXCEEDED`: the tenant holds more than `MAX_BUDGET_GRANT_SCAN` BudgetGrant rows.
/// - `TEL_AUDIT_RESERVE_FULL`: the infrastructure audit stream is at a reserve floor; nothing issued.
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored record this binary cannot read.
/// - the audit closures' refusals; `MD_AMBIGUOUS_COMMIT` with a step's `CommitId`, or the store's failure class.
///   A refusal in the PRE check or the issue writes nothing anywhere; a refusal after the issue leaves the committed
///   steps (a retry under the same key finishes them as no-ops).
pub async fn put_namespace_limits<A, F>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    enforce: &crate::budget_grant::EnforceFirst<'_>,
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
    // SEAM-03 INV-MD-02: each step's scope is this change's, with its own CommitId, before anything is read
    enforce.check(req.scope)?;
    // SEAM-21 OD-ADM-10: §3.8.3 enforced-first, owner check -> issue -> install -> accept -> configured document (owner rulings, nv-stx7)
    crate::budget_grant::apply_enforced_first(authority, req, enforce).await?;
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

/// A tenant limits change's outcome: the new generation and where its T2 audit event sits; for a replay, the first
/// commit's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantLimitsWritten {
    /// The generation written (or, for a replay, the one the first request wrote).
    pub generation: u64,
    /// The T2 event's head seq in its tenant's administrative stream (partition [`T2_PARTITION`]).
    pub audit_seq: u64,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The actor's system facts as this transaction holds them: the system-home `0x04` read for update, the System `0x06`
/// rows in one bounded range read, and each of the actor's own bindings read again for update (the locked rows are the
/// facts). Rows that fail their checks fail the read, never skipped.
async fn locked_system_facts<T: BucketAdminTxn>(
    txn: &mut T,
    actor: PrincipalId,
) -> Result<SystemAuthzFacts, MdError> {
    // SEAM-14 INV-AUZ-17: the system home's row only; a tenant-home principal has none here
    let principal = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: None,
            principal: actor,
        })
        .await?;
    if principal
        .as_ref()
        .is_some_and(|p| p.record.principal_id.as_slice() != actor.as_bytes().as_slice())
    {
        return Err(MdCodecError::ValueMalformed("system 0x04 names another principal").into());
    }
    let rows = txn
        .scan(&ScopedRange::<RoleBinding>::family(), MAX_SCAN_READ)
        .await?;
    // SEAM-03 INV-MD-19: the System scope at the bound is refused, never decided on a truncated read
    if u32::try_from(rows.len()).unwrap_or(u32::MAX) >= MAX_SCAN_READ {
        tracing::warn!(
            limit = MAX_SCAN_READ,
            "tenant limits: the System role bindings reach the scan bound; refused"
        );
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    let mut bindings = Vec::new();
    for (key, v) in rows {
        // SEAM-03 INV-MD-05: a System row names the System scope and its own binding_id (as `read_system_authz`)
        if role_binding_scope_of(&v.record)? != AdminScope::System
            || v.record.binding_id.as_slice() != key.binding.as_bytes().as_slice()
        {
            tracing::warn!(
                "tenant limits: a System 0x06 row names another scope or binding; refused"
            );
            return Err(MdCodecError::ValueMalformed("system 0x06 row outside its key").into());
        }
        let own = matches!(
            v.record.subject(),
            Some(Subject::PrincipalId(p)) if p.as_slice() == actor.as_bytes().as_slice()
        );
        if !own {
            continue;
        }
        // SEAM-21 INV-ADM-19: the decision is taken on the actor's binding as locked now, so a revocation since the
        // range read is decided on, and one after this read conflicts with the commit
        if let Some(locked) = txn.get_for_update::<RoleBinding>(&key).await? {
            bindings.push(locked);
        }
    }
    bindings.sort_unstable_by(|a, b| a.record.binding_id.cmp(&b.record.binding_id));
    let pairs: Vec<(&[u8], u64)> = bindings
        .iter()
        .map(|v| (v.record.binding_id.as_slice(), v.revision))
        .collect();
    let digest = facts_digest(&pairs, principal.as_ref().map(|p| p.revision));
    Ok(SystemAuthzFacts {
        principal,
        bindings,
        snapshot_ts: txn.start_ts(),
        digest,
    })
}

/// A failed or partial read of the System rows (nv-stx7's ruling D (c)): never an allow and never a deny, but
/// `MD_QUORUM_UNAVAILABLE` on quorum loss (SEAM-14 §6) and `AUZ_DEPENDENCY_UNAVAILABLE` for anything else (a store
/// failure, the scan bound, a row that does not decode or sits outside its key).
fn system_rows_unread(e: MdError) -> MdError {
    if e.code() == md::MD_QUORUM_UNAVAILABLE {
        return e;
    }
    tracing::warn!(
        code = %e.code(),
        "tenant limits: the System rows were not read whole; no decision"
    );
    refuse(auz::AUZ_DEPENDENCY_UNAVAILABLE)
}

/// What a tenant limits change's checks found before anything is written: the doc write's stage, and (S4.19 envelope
/// refresh) the read-only PRE transaction's, which runs the same checks first.
enum TenantPrepared {
    /// A committed request under the same key and digest: its stored outcome (nothing is to be written).
    Replay(TenantLimitsWritten),
    /// A fresh change that passed every check.
    Fresh {
        /// The document's key.
        key: LimitsConfigKey,
        /// The stored document's revision (`None`: no document).
        current_revision: Option<u64>,
        /// The stored generation (0: no document).
        stored: u64,
        /// The candidate document, at `stored + 1`, recording the scope's CommitId.
        doc: LimitsConfigDocument,
        /// The actor's AdminIdempotency key for the outcome.
        idem_key: AdminIdempotencyKey,
    },
}

/// The checks of a tenant limits change, in order, inside `txn` (module docs "Tenant writes", steps 1-4): the role
/// from the locked System rows, the idempotency record, the tenant Active, `If-Match` and SEAM-21 §3.5, then the
/// candidate document. Writes nothing.
async fn prepare_tenant<T, D>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
    super_admin: &D,
) -> Result<TenantPrepared, MdError>
where
    T: BucketAdminTxn,
    D: Fn(&SystemAuthzFacts) -> Result<(), ErrorCode>,
{
    let scope = req.scope;
    let idem = req.idem;
    // (1) SEAM-21 INV-ADM-19: the role first, from the locked System rows, never from the request; a read that failed
    // or stopped short is never decided on (nv-stx7's ruling D (c))
    let facts = locked_system_facts(txn, idem.actor)
        .await
        .map_err(system_rows_unread)?;
    // a principal with no system-home 0x04 (a tenant-home one, its tenant's root included) is never a super
    // administrator, whatever the caller's decision says
    if facts.principal.is_none() {
        tracing::info!("tenant limits: the actor has no system-home principal; refused");
        return Err(refuse(auz::AUZ_DENIED));
    }
    // SEAM-14 INV-AUZ-16: decided on the rows this transaction read and LOCKED, the snapshot that commits: only the
    // actor's own Active, unexpired System-scope bindings grant (trusted time only), its system-home 0x04 must be Active
    // at the session's generation (else AUZ_POLICY_CHANGED), and a tenant-home principal never passes (also INV-AUZ-17
    // and INV-AUZ-59)
    if let Err(code) = super_admin(&facts) {
        tracing::info!(code = %code, "tenant limits: the system decision refused the actor");
        return Err(refuse(code));
    }
    // (2) SEAM-20 INV-ERR-24: the key's first outcome, or a changed request refused, before the document is read
    let idem_key = AdminIdempotencyKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&idem_key).await? {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Some(generation), Ok(audit_event_id), true) = (
            r.etag_revision,
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            r.audit_partition == u32::from(T2_PARTITION) && r.audit_commit_order >= 1,
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(TenantPrepared::Replay(TenantLimitsWritten {
            generation,
            audit_seq: r.audit_commit_order,
            audit_event_id,
            replayed: true,
        }));
    }
    // (3) review M1: the tenant exists and is Active, its 0x01 by exact key and locked, so a concurrent suspension or
    // deletion conflicts with this commit; absent or not Active is the namespace route's concealed not-found
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let t = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await?;
    if !t.as_ref().is_some_and(|t| {
        t.record.state == TENANT_ACTIVE
            && t.record.tenant_id.as_slice() == tenant.as_bytes().as_slice()
    }) {
        tracing::info!(
            present = t.is_some(),
            "tenant limits: the tenant is unknown or not Active; refused"
        );
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    // (4) the document, locked, at the caller's If-Match
    let key = target_key(scope)?;
    let current = txn.get_for_update::<LimitsConfigDocument>(&key).await?;
    let stored = current
        .as_ref()
        .map_or(0, |v| v.record.configured_generation);
    // SEAM-20 OD-ERR-04: a write against another generation than the stored one is a revision conflict (412)
    if stored != req.expected_generation {
        return Err(refuse(err::ERR_REVISION_CONFLICT));
    }
    // SEAM-21 INV-ADM-17: #2317's validation (and INV-ADM-19), as the super administrator the locked rows proved
    req.registry
        .check_scope_patch(
            LimitsTarget::Tenant,
            AdminRole::SuperAdministrator,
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
    // SEAM-03 INV-MD-38: the body's own rules before it is queued
    doc.check()?;
    Ok(TenantPrepared::Fresh {
        key,
        current_revision: current.map(|v| v.revision),
        stored,
        doc,
        idem_key,
    })
}

async fn stage_put_tenant<T, D, F>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
    super_admin: &D,
    audit: F,
) -> Result<TenantLimitsWritten, MdError>
where
    T: BucketAdminTxn,
    D: Fn(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(u64, u64) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let (key, current_revision, stored, doc, idem_key) =
        match prepare_tenant(txn, req, super_admin).await? {
            TenantPrepared::Replay(w) => return Ok(w),
            TenantPrepared::Fresh {
                key,
                current_revision,
                stored,
                doc,
                idem_key,
            } => (key, current_revision, stored, doc, idem_key),
        };
    let scope = req.scope;
    let idem = req.idem;
    let next = doc.configured_generation;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-21 INV-ADM-17: (S4.19 envelope refresh, §3.8.3 enforced-first) `put_tenant_limits` has already brought the
    // tenant envelope to this document's ceilings in its own transaction; the document is written last
    txn.put_if_revision(&key, &doc, current_revision)?;
    // (5) SEAM-18 INV-TEL-02: the change's T2 event commits with it or not at all (SEAM-17 INV-MGT-12)
    let (draft, audit_event_id) = audit(stored, next)?;
    let at = append_admin_audit(txn, scope, draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, inserted if absent in the same transaction
    txn.put_if_revision(
        &idem_key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(next),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            // a T2 event: its stream's partition and its head seq (SEAM-18 HeadPosition)
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.seq,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: Vec::new(),
        }),
        None,
    )?;
    Ok(TenantLimitsWritten {
        generation: next,
        audit_seq: at.seq,
        audit_event_id,
        replayed: false,
    })
}

/// Applies a TENANT limits change for a super administrator, with its T2 audit event and AdminIdempotency record, in
/// one transaction, or answers the stored outcome of an earlier commit under the same key and digest (module docs,
/// "Tenant writes"). `super_admin` is the caller's SEAM-14 system decision over the facts this transaction read and
/// LOCKED: `Ok` only when the actor holds `mgmt:tenants.limits.update` through an `Active` System-scope binding (the
/// super administrator), otherwise the code to refuse with. `audit` builds the change's T2 event of the generation
/// change `from` → `to` and names its SEAM-18 event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a tenant target's self-marked `LimitsAdmin` scope whose actor is `idem.actor`, before
///   anything is read.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0; `ADM_LIMIT_ENCODING_INVALID`: an empty or doubled
///   change; both before anything is read.
/// - `super_admin`'s code (`AUZ_DENIED` for any principal that is not a super administrator, the tenant's root
///   included; `AUZ_POLICY_CHANGED` for a principal moved since its session; `AUZ_TIME_UNTRUSTED` for a time-limited
///   binding with no trusted time; a dependency code) before the document or the idempotency record is read.
/// - `AUZ_DEPENDENCY_UNAVAILABLE` (or `MD_QUORUM_UNAVAILABLE` on quorum loss) when the System rows were not read whole
///   (a store failure, the scan bound, a row that does not decode): never decided on.
/// - `ERR_CONCEALED_NOT_FOUND`: the tenant is unknown or not `Active` (after the decision and the replay check).
/// - `ERR_IDEMPOTENCY_KEY_REUSED`, `ERR_REVISION_CONFLICT`, SEAM-21 §3.5's refusals, `TEL_AUDIT_RESERVE_FULL`, the
///   store's failure class, `MD_CONFLICT` (a binding, principal or tenant changed after its locking read) or
///   `MD_AMBIGUOUS_COMMIT`. Every refusal writes nothing.
///
/// (S4.19 envelope refresh, SEAM-21 §3.8.3 enforced-first; module docs of [`crate::budget_grant`]) The checks above run
/// first in a read-only PRE transaction (`super_admin` is asked there and again in the doc write); then the tenant
/// envelope is brought to the candidate document's ceilings under `refresh`'s scope in its own transaction; then the
/// document is written as above. A replay refreshes nothing. Besides the above:
/// - `MD_SCOPE_VIOLATION`: `refresh`'s scope is not this tenant's envelope-refresh scope of this actor with its own
///   CommitId, before anything is read.
/// - `ADM_PARENT_LIMIT`: the namespaces' grants do not fit the new envelope; neither the envelope nor the document is
///   written. `MD_CONFLICT` or `MD_BOUND_EXCEEDED` from the refresh's scan, `TEL_AUDIT_RESERVE_FULL` from its record.
///   A refusal after the refresh committed leaves the envelope ahead; the retry under the same key finds it equal.
pub async fn put_tenant_limits<A, D, F>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    refresh: &crate::budget_grant::EnvelopeRefresh<'_>,
    super_admin: D,
    audit: F,
) -> Result<TenantLimitsWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    D: Fn(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(u64, u64) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    check_scope(req.scope)?;
    // SEAM-03 INV-MD-02: the scope's actor is the request's; a tenant target only
    if req.scope.profile_actor() != Some(&req.idem.actor) || !is_tenant_limits_admin(req.scope) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-14 INV-AUZ-62: the decision needs the generation the session was verified at; 0 names none
    if req.idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    req.patch.check().map_err(patch_error)?;
    // SEAM-03 INV-MD-02: the refresh's scope is this change's, with its own CommitId, before anything is read
    refresh.check(req.scope)?;
    // PRE: the doc write's checks, read-only, rolled back whatever they found
    let prepared = {
        let mut txn = authority
            .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
            .await?;
        let r = prepare_tenant(&mut txn, req, &super_admin).await;
        let _ = txn.rollback().await;
        r?
    };
    // SEAM-21 INV-ADM-04: (§3.8.3 enforced-first) the envelope first, from the document about to be written; a replay
    // refreshes nothing
    if let TenantPrepared::Fresh { doc, .. } = &prepared {
        crate::budget_grant::apply_envelope_refresh(authority, req, refresh, doc).await?;
    }
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put_tenant(&mut txn, req, &super_admin, audit).await {
        // the commit is self-marked (the scope's CommitId, recorded in the document)
        Ok(w) if !w.replayed => txn.commit(None).await.map(|_| w),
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

#[cfg(test)]
#[path = "scope_limits_tenant_tests.rs"]
mod tenant_tests;
