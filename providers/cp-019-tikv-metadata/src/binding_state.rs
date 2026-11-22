//! S85 (the SEAM-03 owner nv-stx5's ruling of 19 November 2026, conditions 1-6): one plugin binding's private state,
//! namespace family BindingState `0x85` (SEAM-16 §3.12.4 `state_get` / `state_compare_exchange`, capability
//! `state.private`), read and written for the broker session that serves the binding's worker.
//!
//! - **Scope.** Only a self-marked `BindingState` scope (`MetadataScope::for_binding_state`, built from the broker
//!   session's verified binding: the worker never names a binding) with its tenant, namespace, bucket and binding. The
//!   store's gate admits under it only that binding's `0x85` rows (point get; insert-if-absent or compare-and-set) and
//!   its own `0x80` rows in its bucket, read for the Active check (`nv_stx_metadata::scope_gate`).
//! - **Active check, first.** In the same transaction as the state access, the binding's one live row is found
//!   exactly as the owner's read finds it ([`crate::plugin_binding::live_binding`]: inside the scope's bucket, key and
//!   record naming the binding) and must be effective `Active`. An absent binding, a binding that is not `Active`
//!   (pending, disabled, draining, suspended, revoked), a row that does not decode or is stamped for another namespace,
//!   and a state row whose body names another binding are all `ERR_CONCEALED_NOT_FOUND`: one answer, never a code that
//!   tells them apart. Another binding's or namespace's key cannot be named at all (the key is built under the scope).
//! - **Get** ([`get_state`]) is one read-only transaction: optimistic, no mutation budget, one start timestamp, every
//!   read unlocked, rolled back. The answer is the value and its version, the value header's `record_revision`.
//! - **Compare-exchange** ([`compare_exchange_state`]) is one pessimistic transaction: the binding's live row locked
//!   and re-checked `Active` (a concurrent disable conflicts with this commit), the state row read for update, its
//!   revision compared with `expected` (`None`: absent). A mismatch is [`StateCas::Mismatch`] with the current version
//!   (0 when absent), never an error, and writes nothing. A match writes `{binding_id, value, commit_id}` by
//!   insert-if-absent or compare-and-set at the revision read, self-marked by the scope's CommitId.
//! - **Settling.** `MD_CONFLICT` (another writer won) re-reads the row and answers its version as a mismatch.
//!   `MD_AMBIGUOUS_COMMIT` re-reads the row and compares its `commit_id` with the scope's: this call's write landed
//!   exactly when the row is at the next version and names this CommitId; anything else is a mismatch. The write is
//!   never re-applied blind.
//! - **Not here** (nv-stx5's condition 6): deleting a binding's state when the binding is deleted is a follow-up.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BindingStateKey, GuardedTxn, MdError, MetadataAuthority, MetadataScope, RecordKey,
    ScopePurpose, TxnMode, TxnOptions, Versioned,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::binding_state::{BindingStateValue, MAX_BINDING_STATE_VALUE};
use nv_stx_metadata::records::plugin_binding::{EffectiveState, PluginBinding};
use nv_stx_types::id::{BindingId, BucketId, CommitId};

/// What a compare-exchange did (SEAM-16 §3.12.4; the broker's `CasOutcome`, which CP-019 does not link).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateCas {
    /// The value was stored; this is its new version (1 for a created key).
    Swapped(u64),
    /// Nothing changed: the expected version did not match. This is the key's current version, 0 when it is absent.
    Mismatch(u64),
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

/// The one scope check of both calls: a self-marked `BindingState` scope naming its bucket and binding. Answers them
/// with the scope's CommitId.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` otherwise, before any transaction begins.
fn state_scope(scope: &MetadataScope) -> Result<(BucketId, BindingId, CommitId), MdError> {
    // SEAM-03 INV-MD-02: only the binding state scope, built from the broker session's verified binding
    match (
        scope.binding_bucket(),
        scope.state_binding(),
        scope.self_marked_commit(),
    ) {
        (Some(bucket), Some(binding), Some(commit))
            if scope.purpose() == ScopePurpose::BindingState
                && scope.tenant_id().is_some()
                && scope.namespace_id().is_some() =>
        {
            Ok((*bucket, *binding, *commit))
        }
        _ => Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    }
}

/// The binding's live row must be effective `Active` (module docs); locked when `lock` (the compare-exchange), so a
/// concurrent disable or revoke conflicts with the commit.
async fn active<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    binding: BindingId,
    lock: bool,
) -> Result<(), MdError> {
    let fault = |e: MdError| {
        if crate::plugin_binding::record_fault(&e) {
            concealed()
        } else {
            e
        }
    };
    let (key, row) =
        crate::plugin_binding::live_binding(txn, bucket, binding, "binding state").await?;
    let row = if lock {
        // SEAM-03 INV-MD-16: the Active check conflicts with a concurrent change of the binding (no write skew)
        match txn
            .get_for_update::<PluginBinding>(&key)
            .await
            .map_err(fault)?
        {
            Some(r) => r,
            None => return Err(concealed()),
        }
    } else {
        row
    };
    // SEAM-03 INV-MD-02: a binding that is not Active reaches no state; the answer is the absent binding's
    if row.record.binding().ok() != Some(binding)
        || row.record.effective().ok() != Some(EffectiveState::Active)
    {
        tracing::info!("binding state refused: the binding is not Active");
        return Err(concealed());
    }
    Ok(())
}

/// The state row at `key`, held to the scope's binding.
async fn state_row<T: GuardedTxn + Send>(
    txn: &mut T,
    key: &BindingStateKey,
    lock: bool,
) -> Result<Option<Versioned<BindingStateValue>>, MdError> {
    let fault = |e: MdError| {
        if crate::plugin_binding::record_fault(&e) {
            concealed()
        } else {
            e
        }
    };
    let row = if lock {
        txn.get_for_update::<BindingStateValue>(key).await
    } else {
        txn.get::<BindingStateValue>(key).await
    }
    .map_err(fault)?;
    // SEAM-03 INV-MD-02: ownership in both key and value: a body naming another binding is answered as an absent
    // binding (its tenant and namespace were checked against the key on decode, INV-MD-05)
    match row {
        Some(v) if v.record.binding().ok() != Some(key.binding) => {
            tracing::warn!(
                "binding state refused: the row's body names another binding than its key"
            );
            Err(concealed())
        }
        other => Ok(other),
    }
}

/// The read-only transaction of [`get_state`] and of settling: the Active check, then the row, rolled back.
async fn read_row<A>(
    authority: &A,
    scope: &MetadataScope,
    key: &BindingStateKey,
) -> Result<Option<Versioned<BindingStateValue>>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    let (bucket, binding, _) = state_scope(scope)?;
    // SEAM-03 INV-MD-08: one read-only transaction: optimistic, no mutation budget, every read unlocked
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut txn = authority.begin(scope, options).await?;
    let read = async {
        active(&mut txn, bucket, binding, false).await?;
        state_row(&mut txn, key, false).await
    }
    .await;
    let _ = txn.rollback().await;
    read
}

fn key_of(scope: &MetadataScope, binding_key: &[u8]) -> Result<BindingStateKey, MdError> {
    let (_, binding, _) = state_scope(scope)?;
    let key = BindingStateKey {
        binding,
        binding_key: binding_key.to_vec(),
    };
    // SEAM-03 INV-MD-08: a key outside 1..=256 bytes is refused by the codec before any transaction begins
    key.encode(scope)?;
    Ok(key)
}

/// The binding's version and value of `binding_key` (1..=256 bytes), or `None` when it is absent (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BindingState` scope with a bucket and binding, before any read.
/// - `MD_KEY_MALFORMED`: a key outside 1..=256 bytes.
/// - `ERR_CONCEALED_NOT_FOUND`: the binding is absent or not `Active`, or a row fails its read (one answer for all).
/// - The store's failure class (`MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, ...): never an absent answer.
pub async fn get_state<A>(
    authority: &A,
    scope: &MetadataScope,
    binding_key: &[u8],
) -> Result<Option<(u64, Vec<u8>)>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    let key = key_of(scope, binding_key)?;
    Ok(read_row(authority, scope, &key)
        .await?
        .map(|v| (v.revision, v.record.value)))
}

/// Stores `value` (at most 61,440 bytes) under `binding_key` if the key's current version is `expected` (`None`:
/// absent, create only), in one transaction (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `BindingState` scope with a bucket and binding, before any read.
/// - `MD_KEY_MALFORMED`: a key outside 1..=256 bytes; `MD_BOUND_EXCEEDED`: a value over 61,440 bytes or a version
///   past `u64::MAX`.
/// - `ERR_CONCEALED_NOT_FOUND`: the binding is absent or not `Active`, or a row fails its read (one answer for all).
/// - `MD_AMBIGUOUS_COMMIT` when the settling read itself fails, or the store's failure class.
pub async fn compare_exchange_state<A>(
    authority: &A,
    scope: &MetadataScope,
    binding_key: &[u8],
    expected: Option<u64>,
    value: &[u8],
) -> Result<StateCas, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    let (bucket, binding, commit) = state_scope(scope)?;
    let key = key_of(scope, binding_key)?;
    // SEAM-03 INV-MD-08: the value bound (SEAM-16 §3.12.4), before any transaction
    if value.len() > MAX_BINDING_STATE_VALUE {
        return Err(MdCodecError::BoundExceeded("binding state value is over 61,440 bytes").into());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = async {
        active(&mut txn, bucket, binding, true).await?;
        let current = state_row(&mut txn, &key, true).await?.map(|v| v.revision);
        if current != expected {
            return Ok(Err(StateCas::Mismatch(current.unwrap_or(0))));
        }
        let next = match current {
            None => 1,
            Some(r) => r
                .checked_add(1)
                .ok_or_else(|| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?,
        };
        let body = BindingStateValue {
            binding_id: binding.as_bytes().to_vec(),
            value: value.to_vec(),
            commit_id: commit.as_bytes().to_vec(),
        };
        // SEAM-03 INV-MD-16: insert-if-absent or compare-and-set at the revision this transaction read
        txn.put_if_revision(&key, &body, current)?;
        Ok::<_, MdError>(Ok(next))
    }
    .await;
    let next = match staged {
        Ok(Ok(next)) => next,
        Ok(Err(mismatch)) => {
            let _ = txn.rollback().await;
            return Ok(mismatch);
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return settle_error(authority, scope, &key, &commit, None, e).await;
        }
    };
    // the commit is self-marked (the scope's CommitId): no marker row
    match txn.commit(None).await {
        Ok(_) => Ok(StateCas::Swapped(next)),
        Err(e) => settle_error(authority, scope, &key, &commit, Some(next), e).await,
    }
}

/// After a failed exchange: `MD_CONFLICT` re-reads and answers a mismatch; `MD_AMBIGUOUS_COMMIT` (only after a commit
/// was asked, `next` set) re-reads and [`settle`]s by the row's CommitId; every other error is returned as it is.
async fn settle_error<A>(
    authority: &A,
    scope: &MetadataScope,
    key: &BindingStateKey,
    commit: &CommitId,
    next: Option<u64>,
    e: MdError,
) -> Result<StateCas, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    let ambiguous = e.code() == md::MD_AMBIGUOUS_COMMIT;
    if e.code() != md::MD_CONFLICT && !ambiguous {
        return Err(e);
    }
    let row = match read_row(authority, scope, key).await {
        Ok(row) => row,
        Err(read) => {
            tracing::warn!(
                code = %read.code(),
                ambiguous,
                "binding state: the settling read failed; the exchange's outcome is reported as it was"
            );
            return Err(e);
        }
    };
    Ok(match next {
        Some(next) if ambiguous => settle(row.as_ref(), commit, next),
        // a conflict committed nothing: the row as it stands now is the current version
        _ => StateCas::Mismatch(row.map_or(0, |v| v.revision)),
    })
}

/// (nv-stx5's ruling) Whether an undetermined commit of this call landed, from the row read after it: it did exactly
/// when the row is at `next` and names `ours`; otherwise the row's version (0 when absent) is a mismatch. Never a
/// re-applied write.
#[must_use]
pub fn settle(row: Option<&Versioned<BindingStateValue>>, ours: &CommitId, next: u64) -> StateCas {
    match row {
        Some(v) if v.revision == next && v.record.commit_id.as_slice() == ours.as_bytes() => {
            StateCas::Swapped(next)
        }
        Some(v) => StateCas::Mismatch(v.revision),
        None => StateCas::Mismatch(0),
    }
}
