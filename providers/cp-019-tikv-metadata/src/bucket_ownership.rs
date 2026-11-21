//! S4.19 T3 (WP-D3-19 task 3, the XO's ruling (b) of 18 November 2026): a bucket's ownership transfer within its
//! namespace, owner-only, for the forwarded `metadata.bucket_ownership.transfer` dispatch (SEAM-17 §3.2.1), under the
//! `BucketOwnershipAdmin` scope (purpose 40; nv-stx5's SEAM-03 conditions C1-C6). One namespace transaction, in this
//! order (each refusal writes nothing):
//!
//! 1. **Caller.** The scope's tenant's TenantRecord `0x01` is Active and the actor's Principal `0x04` is Active at the
//!    generation its session was verified at, homed in the tenant (both read locked); else `AUZ_DENIED`.
//! 2. **Replay.** The actor's idempotency record under the key: the same digest and operation answer the stored outcome
//!    and write nothing (never applied twice); another digest is `ERR_IDEMPOTENCY_KEY_REUSED` (SEAM-20 INV-ERR-24).
//! 3. **Bucket.** Its BucketRecord `0x03`, read for update under the scope's namespace key: absent or not `Active` is
//!    `ERR_CONCEALED_NOT_FOUND`, the same answer as a bucket of another namespace or tenant (SEAM-14 INV-AUZ-18).
//! 4. **Who** (SEAM-14 §3.9, nv-stx7's condition 1): the bucket's current owner, or a principal a `namespace.admin`
//!    binding of this namespace grants `mgmt:namespaces.buckets.ownership.transfer` (the bindings read locked). Nothing
//!    else: not the tenant root by itself (`tenant.admin` has no bucket action), not a bucket-scope binding
//!    (`bucket.admin` is "owner actions except ownership transfer"). Else `AUZ_DENIED`.
//! 5. **If-Match.** The route's revision is the record's `bucket_policy_generation`; another is `ERR_REVISION_CONFLICT`.
//! 6. **Target** (nv-stx7's conditions 2 and 3, nv-stx5's C3, read in this same snapshot, locked): a Principal `0x04`
//!    Active and homed in this tenant, whose principal mirror in this namespace is an Active membership of the same
//!    tenant. A principal of another tenant has no `0x04` under this tenant's key, so every failure (absent, other
//!    tenant, not Active, not a member, a record that does not decode) is the one concealed `AUZ_NOT_FOUND`.
//! 7. **Write** (nv-stx5's C1): the record's `owner_principal` and `bucket_policy_generation + 1` by compare-and-set at
//!    the revision read, the BucketNameCatalog `0x02` entry's `owner_principal` by compare-and-set (nothing else of it:
//!    its `generation` is the bucket generation the BucketContext binds, which no owner change moves), all S bucket
//!    policy stripes at the new generation (SEAM-14 §3.12 `BucketPolicy(b)`: every decision bound to the old owner is
//!    refused at acceptance), the T1 audit row and the idempotency record; then a self-marked commit.
//!
//! (S4.19 PR-B) Between steps 6 and 7, [`crate::owner_transfer::check_move`]: with metering on, or a finite allowance
//! of the target, the bucket's counter shards are read locked; with metering on, a bucket with no counted history is
//! `ERR_FEATURE_PLANNED`; a target whose finite allowance has no room is `ADM_TRANSFER_TARGET_CAPACITY`. With metering
//! on, step 7 also emits the `metering.evidence` `AttributionTransfer` beside the audit row (one `emit_all`). The
//! owner change itself moves the owner levels: an owner's level is the sum of its buckets' levels, summed at read time
//! (no owner counter, XO Q1), so no counter row is written.
//!
//! What it never does (nv-stx5's C5, nv-stx7's condition 4): write a usage counter (usage is counted per bucket and
//! stays with the bucket), create or remove a role binding, or touch the bucket policy document. Ownership confers no
//! data rights (SEAM-14 §3.9 L1393).
// SEAM-21 INV-ADM-15: capacity, level move and attribution in the owner change's one transaction (owner_transfer.rs);
// the §3.10 drain of open reservations is owed

use nv_stx_errors::{ErrorCode, NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketRecordKey, GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority,
    MetadataScope, OutboxEventDraft, OutboxPosition, PolicyStripeKey, PrincipalKey,
    PrincipalMirrorKey, STRIPES, ScopePurpose, StripeScope, TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord, BucketState};
use nv_stx_metadata::records::principal_mirror::{HomeCode, MembershipCode, PrincipalMirror};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::id::{BucketId, PrincipalId, TenantId};

use crate::bucket_admin::BucketAdminTxn;
use crate::namespace_profile::{ProfileIdempotency, role_grants};
pub use crate::owner_transfer::MeteredTransfer;

/// One transfer's request: the bucket (the route's `{bucket_id}`), its new owner, and the `If-Match` revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferRequest {
    /// The bucket, resolved under the scope's namespace only.
    pub bucket: BucketId,
    /// The new owner; equal to the scope's target.
    pub target: PrincipalId,
    /// The `If-Match` revision: the record's current `bucket_policy_generation`.
    pub expected_generation: u64,
    /// (S4.19 PR-B) `Some` while the host's metering switch is on: the transfer then needs a counted bucket and emits
    /// its `AttributionTransfer` evidence; `None`: metering is off, no evidence.
    pub metering: Option<MeteredTransfer>,
    /// (S4.19 PR-B) The new owner's FINITE owner allowance (`logical_total_bytes`, bytes), when it has one: its level
    /// plus the bucket's must fit (`ADM_TRANSFER_TARGET_CAPACITY`). `None`: no allowance, no check. Nothing on main
    /// writes a finite owner allowance yet (WP-D3-19 task 3's grants; XO Q2 (a)), so storage passes `None`.
    pub target_allowance: Option<u64>,
}

/// A committed transfer (or the answer to a replay).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnershipTransferred {
    /// The bucket's policy generation after the transfer, the route's new revision.
    pub generation: u64,
    /// The audit row's position and event ID.
    pub audit: (OutboxPosition, [u8; 16]),
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The caller's T1 audit event of one transfer `(from_owner, from_generation, to_generation)`: the `audit.required`
/// outbox draft (partition 0) carrying the encoded SEAM-18 event, and that event's 16-byte event ID. A refusal is
/// returned as is, and nothing commits.
pub trait TransferAudit:
    FnOnce(PrincipalId, u64, u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(PrincipalId, u64, u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send>
    TransferAudit for F
{
}

/// Transfers the scope's bucket to the scope's target in one namespace transaction (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BucketOwnershipAdmin` scope of `idem.actor` for this bucket and target;
///   `ERR_MALFORMED_MESSAGE`: `principal_state_generation` 0, or a revision of 0; both before anything is read.
/// - `AUZ_DENIED` (the caller), `ERR_CONCEALED_NOT_FOUND` (the bucket), `ERR_REVISION_CONFLICT` (`If-Match`),
///   `AUZ_NOT_FOUND` (the target), `ERR_IDEMPOTENCY_KEY_REUSED`; (S4.19 PR-B) `ERR_FEATURE_PLANNED` (metering on and the
///   bucket uncounted, or a finite allowance met by a partial level), `ADM_TRANSFER_TARGET_CAPACITY` (the target's
///   allowance has no room), `ERR_INTERNAL` (evidence refused by its checks); the audit closure's refusal; `MD_VALUE_MALFORMED` for a
///   name entry that disagrees with its record; `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` or the store's failure class.
///   Nothing is written on any error.
pub async fn transfer_bucket_ownership<A, F>(
    authority: &A,
    scope: &MetadataScope,
    req: &TransferRequest,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<OwnershipTransferred, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: TransferAudit,
{
    scope_checked(scope, req, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, scope, req, idem, audit).await;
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

fn code(c: ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

fn violation() -> MdError {
    code(md::MD_SCOPE_VIOLATION)
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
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

// SEAM-03 INV-MD-02: only the transfer's purpose-40 scope, self-marked, of the dispatch's actor, naming this very
// bucket and target
fn scope_checked(
    scope: &MetadataScope,
    req: &TransferRequest,
    idem: &ProfileIdempotency,
) -> Result<(), MdError> {
    if scope.purpose() != ScopePurpose::BucketOwnershipAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
        || scope.ownership_bucket() != Some(&req.bucket)
        || scope.binding_subject() != Some(&req.target)
    {
        return Err(violation());
    }
    // SEAM-14 INV-AUZ-62: the caller check needs the generation the session was verified at; SEAM-17 revisions start
    // at 1
    if idem.principal_state_generation == 0 || req.expected_generation == 0 {
        return Err(code(err::ERR_MALFORMED_MESSAGE));
    }
    Ok(())
}

/// The caller: an Active principal of an Active tenant, at its session's generation, homed in that tenant (module docs
/// step 1). Who it may act as is decided once the bucket is read (step 4).
async fn caller_check<T: BucketAdminTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<TenantId, MdError> {
    // SEAM-03 INV-MD-02: the tenant comes from the verified scope, never the request
    let tenant = scope.tenant_id().ok_or_else(violation)?;
    let denied = || code(auz::AUZ_DENIED);
    let fault = |e: MdError| if record_fault(&e) { denied() } else { e };
    // SEAM-14 INV-AUZ-62: locked reads, so a concurrent suspension or generation move conflicts with this commit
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
    let ok = matches!((&t, &p), (Some(t), Some(p))
        if t.record.state == TENANT_ACTIVE
            && p.record.state == PRINCIPAL_ACTIVE
            && p.record.state_generation == idem.principal_state_generation
            && p.record.principal_id.as_slice() == actor
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice());
    if !ok {
        tracing::info!(
            "bucket ownership transfer refused: the caller is not an active principal of this tenant"
        );
        return Err(denied());
    }
    Ok(tenant)
}

fn idem_key(idem: &ProfileIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

/// The stored outcome of an earlier commit under the same key and digest, if there is one.
async fn replay<T: BucketAdminTxn>(
    txn: &mut T,
    idem: &ProfileIdempotency,
) -> Result<Option<OwnershipTransferred>, MdError> {
    let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key(idem)).await? else {
        return Ok(None);
    };
    let r = prior.record;
    // SEAM-20 INV-ERR-24: a key reused for another request is refused, never answered (nv-stx5's C1)
    if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    let (Some(generation), Ok(event), Ok(partition)) = (
        r.etag_revision,
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(malformed("idempotency record names no outcome"));
    };
    Ok(Some(OwnershipTransferred {
        generation,
        audit: (
            OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            event,
        ),
        replayed: true,
    }))
}

/// The target (module docs step 6): `Ok(())` only for an Active principal homed in `tenant` with an Active membership
/// of this namespace; every other answer is the one concealed `AUZ_NOT_FOUND`.
async fn target_check<T: BucketAdminTxn>(
    txn: &mut T,
    tenant: TenantId,
    target: PrincipalId,
) -> Result<(), MdError> {
    let absent = || code(auz::AUZ_NOT_FOUND);
    let fault = |e: MdError| if record_fault(&e) { absent() } else { e };
    // SEAM-14 INV-AUZ-62: locked, so a concurrent disable or membership change conflicts with this commit
    let p = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: target,
        })
        .await
        .map_err(fault)?;
    let active = p.is_some_and(|p| {
        p.record.state == PRINCIPAL_ACTIVE
            && p.record.principal_id.as_slice() == target.as_bytes().as_slice()
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice()
    });
    let m = txn
        .get_for_update::<PrincipalMirror>(&PrincipalMirrorKey { principal: target })
        .await
        .map_err(fault)?;
    let member = m.is_some_and(|m| {
        m.record.membership == MembershipCode::Active as i32
            && m.record.home == HomeCode::Tenant as i32
            && m.record.home_tenant.as_slice() == tenant.as_bytes().as_slice()
            && m.record.principal_id.as_slice() == target.as_bytes().as_slice()
    });
    // SEAM-14 INV-AUZ-41: one answer for every way the target is not eligible, so no principal can be probed
    if active && member {
        Ok(())
    } else {
        tracing::info!(
            "bucket ownership transfer refused: the target is not an active member of this namespace"
        );
        Err(absent())
    }
}

async fn stage<T: BucketAdminTxn, F: TransferAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    req: &TransferRequest,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<(OwnershipTransferred, bool), MdError> {
    let tenant = caller_check(txn, scope, idem).await?;
    if let Some(w) = replay(txn, idem).await? {
        return Ok((w, false));
    }
    let record_key = BucketRecordKey { bucket: req.bucket };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's (or tenant's) bucket of this ID is the
    // same concealed answer as none; a row stamped for another tenant is answered the same (SEAM-14 condition 2)
    let read = txn
        .get_for_update::<BucketRecord>(&record_key)
        .await
        .map_err(|e| {
            if e.code() == md::MD_OWNERSHIP_MISMATCH {
                code(err::ERR_CONCEALED_NOT_FOUND)
            } else {
                e
            }
        })?;
    let Some(current) = read else {
        return Err(code(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32
        || current.record.bucket_id.as_slice() != req.bucket.as_bytes().as_slice()
    {
        return Err(code(err::ERR_CONCEALED_NOT_FOUND));
    }
    let from: [u8; 16] = current
        .record
        .owner_principal
        .as_slice()
        .try_into()
        .map_err(|_| malformed("the bucket record's owner is not a principal"))?;
    let from = PrincipalId::from_bytes(from)
        .map_err(|_| malformed("the bucket record's owner is not a principal"))?;
    // SEAM-14 INV-AUZ-15: §3.9 the bucket's owner, or a namespace.admin of this namespace; nothing else (module docs step 4)
    let owner = from == idem.actor;
    if !owner {
        let granted = role_grants(
            txn,
            scope,
            tenant,
            idem.actor,
            nv_stx_auth::catalogue::ACTION_NAMESPACE_BUCKET_OWNERSHIP_TRANSFER,
        )
        .await
        .map_err(|e| {
            if record_fault(&e) {
                code(auz::AUZ_DENIED)
            } else {
                e
            }
        })?;
        if !granted {
            tracing::info!(
                "bucket ownership transfer refused: the caller is neither the bucket's owner nor a namespace.admin"
            );
            return Err(code(auz::AUZ_DENIED));
        }
    }
    // SEAM-17 INV-MGT-11: the route's revision is the bucket's policy generation
    if current.record.bucket_policy_generation != req.expected_generation {
        return Err(code(err::ERR_REVISION_CONFLICT));
    }
    target_check(txn, tenant, req.target).await?;
    // SEAM-21 INV-ADM-15: (S4.19 PR-B) the level the change moves and the target's room, read before any write
    let level = crate::owner_transfer::check_move(
        txn,
        req.bucket,
        req.target.as_bytes(),
        req.metering.is_some(),
        req.target_allowance,
    )
    .await?;
    let to = current
        .record
        .bucket_policy_generation
        .checked_add(1)
        .ok_or_else(|| malformed("the bucket policy generation is exhausted"))?;
    // SEAM-03 INV-MD-38: (nv-stx5's C6) the name entry must name this bucket and the owner the record names, or the
    // pair is corrupt and nothing is written
    let name_key = BucketNameKey {
        name: current.record.name.clone(),
    };
    let Some(entry) = txn.get_for_update::<BucketNameEntry>(&name_key).await? else {
        return Err(malformed("an Active bucket with no catalog entry"));
    };
    if entry.record.bucket_id != current.record.bucket_id
        || entry.record.owner_principal != current.record.owner_principal
    {
        return Err(malformed(
            "the catalog entry disagrees with the bucket record",
        ));
    }
    let mut record = current.record.clone();
    record.owner_principal = req.target.as_bytes().to_vec();
    record.bucket_policy_generation = to;
    // SEAM-03 INV-MD-12: (nv-stx5's C1) a compare-and-set at the revision read: a concurrent change conflicts
    txn.put_if_revision(&record_key, &record, Some(current.revision))?;
    let mut moved = entry.record.clone();
    moved.owner_principal = req.target.as_bytes().to_vec();
    txn.put_if_revision(&name_key, &moved, Some(entry.revision))?;
    // SEAM-03 INV-MD-16: every one of the bucket's S stripes carries its one policy generation (SEAM-14 §3.12)
    for stripe in 0..STRIPES {
        txn.put(
            &PolicyStripeKey {
                scope: StripeScope::Bucket(req.bucket),
                stripe,
            },
            &PolicyStripe {
                policy_generation: to,
            },
        )?;
    }
    // SEAM-18 INV-TEL-02: the change's T1 audit row commits with it or not at all
    let (draft, audit_event_id) = audit(from, req.expected_generation, to)?;
    let commit = scope.self_marked_commit().ok_or_else(violation)?;
    let mut drafts = Vec::with_capacity(2);
    // SEAM-25 INV-BIL-22: (S4.19 PR-B, nv-stx3 conditions 1-2) with metering on, the attribution boundary is evidence
    // in this transaction's partition 0, beside the audit row (one `emit_all`: one head read, consecutive orders);
    // `effective_ms` is this transaction's start TSO (physical ms): the commit TSO is not known before the commit
    let evidence = match (&req.metering, level) {
        (Some(m), Some(level)) => Some(crate::owner_transfer::evidence_draft(
            m,
            &current.record,
            &record,
            level,
            i64::try_from(txn.start_ts() >> 18).map_err(|_| malformed("start TSO"))?,
            *commit,
            draft.policy_generation,
        )?),
        (Some(_), None) => return Err(malformed("a metered transfer read no level")),
        (None, _) => None,
    };
    drafts.push(draft);
    drafts.extend(evidence);
    let at = txn
        .emit_all(drafts)
        .await?
        .first()
        .copied()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, insert-if-absent, in the same transaction
    txn.put_if_revision(
        &idem_key(idem),
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(to),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.bucket.as_bytes().to_vec(),
            // (merge with S4.3) one-phase route: no stored answer body
            answer: Vec::new(),
        },
        None,
    )?;
    Ok((
        OwnershipTransferred {
            generation: to,
            audit: (at, audit_event_id),
            replayed: false,
        },
        true,
    ))
}
