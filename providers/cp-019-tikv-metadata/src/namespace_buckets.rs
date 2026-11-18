//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 2): a namespace's own BucketRecord `0x03` rows, read for a
//! `metadata.namespace_buckets.get` / `metadata.namespace_buckets.list` dispatch that CP-023 forwarded over the
//! supervisor channel (SEAM-17 §3.2.1), for the Active root of the namespace's tenant only (SEAM-03 owner nv-stx5's yes
//! of 18 November 2026, the tenant slice's C1-C4 one level down plus C5-C6; SEAM-14 owner nv-stx7's yes, conditions
//! 1-7 one level down plus 8-10).
//!
//! - **Scope (C2).** Only a self-marked `LimitsAdmin` scope of a namespace target, built from a kernel-minted
//!   `LimitsAdminGrant` naming the dispatch's principal as its actor (`MetadataScope::for_limits_admin`), as the
//!   namespace usage read's ([`crate::scope_usage`]). No new purpose and no gate change: that scope's gate already
//!   admits its tenant's `0x01` and its actor's `0x04` by point get (the owner check) and its own namespace's `0x03`
//!   rows by point get and range read (`nv_stx_metadata::scope_gate`). The kernel mints that grant only for a live,
//!   Active namespace of the named tenant, so an unknown namespace and another tenant's are refused before any read.
//! - **Keys from the scope (C5).** The get's key is the path's bucket ID under the scope's own namespace header
//!   (`BucketRecordKey::encode` under the transaction's scope), so a bucket of another namespace is simply absent here.
//!   The list's range is `ScopedRange::<BucketRecord>::family()`, whose bounds the key codec builds from the
//!   transaction's scope (`ScopedRange::bounds`), never from a request value; the gate then refuses any range that
//!   leaves the scope namespace's `0x03` prefix (`ScopeGate::scan_range`'s LimitsAdmin arm, C5 (a)).
//! - **Read only (C1).** One transaction that writes nothing: the owner check and the reads, all plain (unlocked) reads
//!   in its one snapshot, then a rollback, never a commit (a failed rollback is logged). Nothing here puts, deletes or
//!   emits, though the scope's gate would admit an idempotency put and an outbox emit. During an ownership transfer
//!   either the old or the new owner may show (nv-stx7's condition 10).
//! - **Owner check** (`tenant_installation::owner_check_as`, unlocked). The tenant Active, its `root_principal` the
//!   actor, the actor Active at the session's `principal_state_generation` and homed in the tenant; and the route's
//!   action in the tenant root's closed implicit set (`nv_stx_auth::catalogue::tenant_root_holds`). The check's refusal
//!   wins over any read answer, so a caller who is not the root never learns whether a bucket exists.
//! - **Answers.** Every refusal of the caller is the one `ERR_CONCEALED_NOT_FOUND`, on the get and on the list alike
//!   (the list has a target namespace: never an empty 200 and never a deny that differs from a missing namespace). The
//!   get's absent bucket and a Tombstoned one are that same answer. A stored row that does not read is the store's
//!   error for the root (never mapped to absent, never skipped from a list).
//! - **States.** [`list_buckets`] answers the `Active` and `Deleting` buckets, as [`crate::scope_usage`] counts them;
//!   a `Tombstoned` bucket (emptied and gone) is not listed, and its get is the concealed not-found.
//! - **Bound (C6).** More than [`BUCKETS_LIST_MAX`] stored `0x03` rows in the namespace (any state) refuses the whole
//!   list with `MD_BOUND_EXCEEDED`: never truncated, no continuation.
//!
//! The records are returned whole to storage, with their `record_revision`, and storage projects only the view's
//! fields (C3).

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BucketRecordKey, GuardedTxn as _, MdError, MetadataAuthority, MetadataScope, ScopePurpose,
    ScopedRange, TxnOptions,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_types::id::{BucketId, PrincipalId};

use crate::tenant_installation::owner_check_as;

/// The most buckets one list answers: the namespace usage read's bound (the `ListBuckets` bound, SEAM-03 §3.23).
pub const BUCKETS_LIST_MAX: usize = crate::scope_usage::USAGE_BUCKETS_MAX;

/// A bucket read's caller, as the agent filled SEAM-17 §3.2.1 fields 4 and 14, and the route's action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketReader<'a> {
    /// The dispatch's principal; equal to the scope's actor.
    pub actor: PrincipalId,
    /// The Principal `0x04` state generation the session was verified at (≥ 1).
    pub principal_state_generation: u64,
    /// The route's `ActionId` text: one of the tenant root's implicit reads (`nv_stx_auth::catalogue`).
    pub action: &'a str,
}

/// One of the scope namespace's buckets as stored: its key's bucket ID, the record whole and its `record_revision`
/// (SEAM-03 §3.5: incremented on every rewrite, the record's compare-and-swap revision).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceBucket {
    /// The bucket ID of the row's key.
    pub bucket: BucketId,
    /// The stored BucketRecord.
    pub record: BucketRecord,
    /// The value header's `record_revision` (≥ 1 for any stored row).
    pub revision: u64,
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

/// The read's scope and caller checks, before any transaction.
fn check_reader(scope: &MetadataScope, reader: &BucketReader<'_>) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's C2) only a kernel grant's LimitsAdmin scope of a namespace target, naming the actor
    if scope.purpose() != ScopePurpose::LimitsAdmin
        || scope.self_marked_commit().is_none()
        || scope.limits_namespace().is_none()
        || scope.tenant_id().is_none()
        || scope.profile_actor() != Some(&reader.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if reader.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    Ok(())
}

/// Whether a stored bucket is answered: `Active` and `Deleting` are, `Tombstoned` is not (module docs, "States").
fn answered(record: &BucketRecord) -> bool {
    record.state != BucketState::Tombstoned as i32
}

/// The scope namespace's bucket `bucket`, for its tenant's Active root at the session's generation (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope of a namespace target naming `reader.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails, the action is not the root's, the namespace has no such bucket
///   (another namespace's included) or it is Tombstoned.
/// - a stored row that does not read, and the store's failure class, as they are.
pub async fn read_bucket<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &BucketReader<'_>,
    bucket: BucketId,
) -> Result<NamespaceBucket, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    check_reader(scope, reader)?;
    // SEAM-14 OD-AUZ-30: (nv-stx7's condition 2) only the tenant root's closed implicit set, matched exactly
    let holds = nv_stx_auth::catalogue::tenant_root_holds(reader.action);
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62: (nv-stx5's C3 of S3.6; nv-stx7's condition 10) a read locks nothing: the check reads in the
    // one snapshot
    let owner = owner_check_as(
        &mut txn,
        scope,
        reader.actor,
        reader.principal_state_generation,
        false,
    )
    .await;
    // SEAM-03 INV-MD-02: (C2, C5) the key is the path's bucket under the scope's own namespace header, never another's
    let got = txn.get::<BucketRecord>(&BucketRecordKey { bucket }).await;
    // SEAM-03 INV-MD-02: (C1) a read commits nothing: rolled back, whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "namespace bucket read: rollback failed");
    }
    match owner {
        Ok(()) if holds => match got {
            Ok(Some(v)) if answered(&v.record) => Ok(NamespaceBucket {
                bucket,
                record: v.record,
                revision: v.revision,
            }),
            Ok(_) => Err(concealed()),
            Err(e) => Err(e),
        },
        Ok(()) => {
            tracing::info!("namespace bucket read refused: the action is not the root's");
            Err(concealed())
        }
        Err(e) => Err(e),
    }
}

/// The scope namespace's `Active` and `Deleting` buckets in key order, whole, for its tenant's Active root at the
/// session's generation (module docs).
///
/// # Errors
/// [`read_bucket`]'s, plus `MD_BOUND_EXCEEDED` for a namespace holding more than [`BUCKETS_LIST_MAX`] stored rows.
pub async fn list_buckets<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &BucketReader<'_>,
) -> Result<Vec<NamespaceBucket>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    check_reader(scope, reader)?;
    // SEAM-14 OD-AUZ-30: (nv-stx7's condition 2) only the tenant root's closed implicit set, matched exactly
    let holds = nv_stx_auth::catalogue::tenant_root_holds(reader.action);
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62: a read locks nothing: the check reads in the one snapshot
    let owner = owner_check_as(
        &mut txn,
        scope,
        reader.actor,
        reader.principal_state_generation,
        false,
    )
    .await;
    let out = match owner {
        Ok(()) if holds => scan_answered(&mut txn).await,
        Ok(()) => {
            tracing::info!("namespace bucket list refused: the action is not the root's");
            Err(concealed())
        }
        Err(e) => Err(e),
    };
    // SEAM-03 INV-MD-02: (C1) a read commits nothing: rolled back, whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "namespace bucket list: rollback failed");
    }
    out
}

/// The scope namespace's answered buckets, refused whole past [`BUCKETS_LIST_MAX`] stored rows.
async fn scan_answered<T: nv_stx_metadata::authority::GuardedTxn + Send>(
    txn: &mut T,
) -> Result<Vec<NamespaceBucket>, MdError> {
    let limit = u32::try_from(BUCKETS_LIST_MAX)
        .map_err(|_| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?;
    // SEAM-03 INV-MD-07: (C5) the bounds are the key codec's, under the transaction's own scope: its namespace's 0x03
    // prefix, never a request value
    let rows = txn
        .scan(&ScopedRange::<BucketRecord>::family(), limit)
        .await?;
    // SEAM-20 INV-ERR-01: (C6) a namespace over the bound is an explicit refusal, never a silently short list
    if rows.len() >= BUCKETS_LIST_MAX
        && let Some((last, _)) = rows.last()
        && !txn
            .scan(&ScopedRange::<BucketRecord>::family().after(*last), 1)
            .await?
            .is_empty()
    {
        tracing::info!(
            max = BUCKETS_LIST_MAX,
            "namespace bucket list refused: more buckets than the bound"
        );
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    Ok(rows
        .into_iter()
        .filter(|(_, v)| answered(&v.record))
        .map(|(k, v)| NamespaceBucket {
            bucket: k.bucket,
            record: v.record,
            revision: v.revision,
        })
        .collect())
}

#[cfg(test)]
#[path = "namespace_buckets_tests.rs"]
mod tests;
