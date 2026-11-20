//! Bucket limits (SEAM-21 §3.5, §3.8.3, §3.20; SEAM-21 slice 1): a bucket's configured limits document, SEAM-03
//! BucketConfigDocument `0x0A` with `config_kind` `0x0100` (OD-ADM-10), read and written under a `BucketAdmin` scope of
//! S3 `GetBucketLimits` (63) / `PutBucketLimits` (64), the owner-only bucket-admin operations of SEAM-07 (pilot
//! allocation; the operator's D2 ruling: an S3 bucket-admin op pair, wired exactly like the destination-grant ops).
//!
//! - [`read_bucket_limits`] answers the document's generation (0: no document) and its configured terms, decoded with
//!   nv-stx-admission. An absent bucket, one of another namespace and one not `Active` are all
//!   `ERR_CONCEALED_NOT_FOUND`.
//! - [`put_bucket_limits`] validates the change against the caller's [`DimensionRegistry`] before anything is read
//!   (`ADM_LIMIT_ENCODING_INVALID` for a change that names nothing or a dimension twice; `ADM_DIMENSION_UNSUPPORTED`
//!   for a dimension the registry does not enforce at bucket scope, SEAM-21 INV-ADM-17; `ERR_UNSUPPORTED` for a
//!   non-zero guarantee), then reads the document for update, refuses an `expected_generation` other than the stored
//!   one (0 for no document) with `ERR_REVISION_CONFLICT`, applies the change and writes the document at the next
//!   generation, in one guarded transaction with a publication marker carrying the caller's `CommitId`. A document
//!   whose every dimension went back to its default stays (empty), so a generation is never reused.
//!
//! The production registry ([`DimensionRegistry::production`]) enforces `logical_total_bytes` only (SEAM-21 slice 2:
//! storage's W1 reservation and E8 conversion), so in production a write naming any other dimension is refused
//! `ADM_DIMENSION_UNSUPPORTED`. (S4.19 PR-A) A write folds the bucket's usage shards into shard 0 and seals the rest
//! when it makes the bucket limited, and unseals them otherwise ([`shards_follow_limit`]); it never changes the
//! bucket's usage total (owner ruling R2), except that a total below zero (legacy or corrupt) folds to 0, uncounted.
//!
//! **Deferred (SEAM-21 §3.8.3, slice 2):** the `limits.changed` and `bucket.config-changed` outbox events, the
//! parent-ceiling check (`ADM_PARENT_LIMIT`) and the guarantee ledger.

use std::collections::BTreeMap;

use nv_stx_admission::bucket::{LimitsPatch, PatchError, PatchRefusal};
use nv_stx_admission::{BurstPolicy, DimensionCode, DimensionRegistry, LimitTerms, LimitValue};
use nv_stx_errors::{adm, err};
use nv_stx_metadata::authority::{
    BucketLimitsKey, BucketRecordKey, CommitOutcome, GuardedTxn as _, MarkerPut, MdError,
    MetadataAuthority, MetadataScope, OP_GET_BUCKET_LIMITS, OP_PUT_BUCKET_LIMITS, PolicyStripeKey,
    STRIPES, ScopedRange, StripeScope, TxnOptions, UsageCounterShardKey, commit_placed,
};
use nv_stx_metadata::records::bucket_limits::{BucketLimitEntry, BucketLimitsDocument};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::publication::Body as _;
use nv_stx_metadata::records::publication::{PolicyStripe, PublicationMarker};
use nv_stx_metadata::records::quota::{
    COVERAGE_SINCE_CREATE, COVERAGE_UNKNOWN, MAX_SHARDS, METERED_SHARDS, SCOPE_KIND_BUCKET,
    UsageCounterShard,
};
use nv_stx_metadata::records::usage_delta::UsageDelta;
use nv_stx_metadata::usage_deltas;
use nv_stx_types::id::{BucketId, CommitId};

use crate::bucket_admin::{BucketAdminTxn, check_scope, integrity, marker, refuse};

/// A bucket's limits as stored: the document's generation (0: no document, ETag `"lim-0"`) and the configured terms
/// (an absent dimension takes its SEAM-21 registry default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketLimits {
    /// The document's `limits_generation`, 0 when the bucket has no document.
    pub generation: u64,
    /// The configured terms by dimension.
    pub configured: BTreeMap<DimensionCode, LimitTerms>,
}

/// A GetBucketLimits read (SEAM-21 slice 1) under a `BucketAdmin` scope of that operation.
#[derive(Debug)]
pub struct ReadBucketLimitsRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The context's bucket, resolved in the scope's namespace.
    pub bucket: BucketId,
}

/// A PutBucketLimits write (SEAM-21 slice 1) under a `BucketAdmin` scope of that operation.
#[derive(Debug)]
pub struct PutBucketLimitsRequest<'a> {
    /// `MetadataScope::for_bucket_admin` of the kernel-minted context; its deadline bounds the transaction.
    pub scope: &'a MetadataScope,
    /// The context's bucket, resolved in the scope's namespace.
    pub bucket: BucketId,
    /// The generation the caller's `If-Match` names (`"lim-<generation>"`; 0 for a bucket with no document).
    pub expected_generation: u64,
    /// The typed change.
    pub patch: &'a LimitsPatch,
    /// The dimensions this binary enforces: [`DimensionRegistry::production`] in every product caller.
    pub registry: &'a DimensionRegistry,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// A committed limits write: the commit and the document's new generation (its ETag is `"lim-<generation>"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsWritten {
    pub outcome: CommitOutcome,
    pub generation: u64,
}

/// The registered refusal of a change whose encoding or form is refused (`ADM_LIMIT_ENCODING_INVALID`, a 400). An
/// unknown dimension name is refused here too: SEAM-21 §6.1 classifies `ADM_DIMENSION_UNKNOWN` as
/// `dependency_unavailable` (a 503, a binary that cannot read a stored dimension), never a caller's typo.
pub fn patch_error(e: PatchError) -> MdError {
    // the kind of encoding fault names itself; no request bytes are logged
    tracing::debug!(fault = ?e, "bucket limits change refused");
    refuse(adm::ADM_LIMIT_ENCODING_INVALID)
}

/// The registered refusal of a well-formed change the registry does not accept.
pub fn patch_refusal(r: PatchRefusal) -> MdError {
    match r {
        // SEAM-21 INV-ADM-17: a dimension this binary does not enforce never accepts a ceiling ([ARCH] ADMIN §6 L210)
        PatchRefusal::Unsupported(_) => refuse(adm::ADM_DIMENSION_UNSUPPORTED),
        // Per SEAM-21 §3.17.1: no guarantee ledger yet, so a guarantee is a feature this release does not offer
        PatchRefusal::GuaranteeUnsupported(_) => refuse(err::ERR_UNSUPPORTED),
        _ => refuse(adm::ADM_DIMENSION_UNSUPPORTED),
    }
}

/// A stored document's terms, decoded with nv-stx-admission.
///
/// # Errors
/// - `ADM_DIMENSION_UNKNOWN`: an entry names a dimension this binary has no registry row for (a newer writer).
/// - `MD_VALUE_MALFORMED`: a term that does not decode (SEAM-21 INV-ADM-16: never read as a default).
pub(crate) fn configured_of(
    doc: &BucketLimitsDocument,
) -> Result<BTreeMap<DimensionCode, LimitTerms>, MdError> {
    configured_of_entries(&doc.entries)
}

/// [`configured_of`] over any limits document's entries (WP-D3-19: the tenant and namespace documents share them).
///
/// # Errors
/// As [`configured_of`].
pub(crate) fn configured_of_entries(
    entries: &[BucketLimitEntry],
) -> Result<BTreeMap<DimensionCode, LimitTerms>, MdError> {
    let mut out = BTreeMap::new();
    for e in entries {
        let code =
            u16::try_from(e.dimension).map_err(|_| integrity("a limit dimension above 0xFFFF"))?;
        let d = DimensionCode(code);
        if d.row().is_none() {
            // Per SEAM-21 §6.1: a stored dimension this binary cannot read is refused, never skipped or defaulted
            tracing::error!(
                dimension = code,
                "bucket limits name a dimension this binary does not know"
            );
            return Err(refuse(adm::ADM_DIMENSION_UNKNOWN));
        }
        let ceiling = LimitValue::decode(&e.ceiling)
            .map_err(|_| integrity("a stored limit ceiling does not decode"))?;
        let burst = BurstPolicy::decode(&e.burst)
            .map_err(|_| integrity("a stored limit burst does not decode"))?;
        out.insert(
            d,
            LimitTerms {
                ceiling,
                guaranteed: e.guaranteed,
                burst,
            },
        );
    }
    Ok(out)
}

/// The document of `bucket` at `generation` holding `configured` (ascending by code, as the body requires).
fn document_of(
    bucket: BucketId,
    generation: u64,
    configured: &BTreeMap<DimensionCode, LimitTerms>,
) -> BucketLimitsDocument {
    BucketLimitsDocument {
        bucket: bucket.as_bytes().to_vec(),
        limits_generation: generation,
        entries: entries_of(configured),
    }
}

/// `configured` as document entries, ascending by code (as every limits body requires).
pub(crate) fn entries_of(
    configured: &BTreeMap<DimensionCode, LimitTerms>,
) -> Vec<BucketLimitEntry> {
    configured
        .iter()
        .map(|(d, t)| BucketLimitEntry {
            dimension: u32::from(d.0),
            ceiling: t.ceiling.to_bytes(),
            guaranteed: t.guaranteed,
            burst: t.burst.to_bytes(),
        })
        .collect()
}

/// The bucket's record must be `Active` in the scope's namespace.
async fn active_bucket<T: BucketAdminTxn>(txn: &mut T, bucket: BucketId) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is concealed
    let Some(current) = txn.get::<BucketRecord>(&BucketRecordKey { bucket }).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    Ok(())
}

async fn stage_read<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
) -> Result<BucketLimits, MdError> {
    active_bucket(txn, bucket).await?;
    match txn
        .get::<BucketLimitsDocument>(&BucketLimitsKey { bucket })
        .await?
    {
        None => Ok(BucketLimits {
            generation: 0,
            configured: BTreeMap::new(),
        }),
        Some(v) => Ok(BucketLimits {
            generation: v.record.limits_generation,
            configured: configured_of(&v.record)?,
        }),
    }
}

/// Reads a bucket's limits document (SEAM-21 slice 1) in one transaction that writes nothing.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `GetBucketLimits`, before anything is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored document this binary cannot read.
/// - the store's failure class.
pub async fn read_bucket_limits<A>(
    authority: &A,
    req: &ReadBucketLimitsRequest<'_>,
) -> Result<BucketLimits, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_GET_BUCKET_LIMITS)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let out = stage_read(&mut txn, req.bucket).await;
    // a read commits nothing
    let _ = txn.rollback().await;
    out
}

/// (S4.19 PR-A, the fold) Brings `bucket`'s UsageCounterShard `0x61` rows in line with its new `logical_total_bytes`
/// term `ceiling` (`None`: the registry default), in the limits write's own transaction:
/// - `Max(n)` (limited): every shard but 0 is folded into shard 0 and sealed, so the limited path, which reads and
///   writes shard 0 only, sees the bucket's whole usage, and no shard 1..7 holds usage while the bucket is limited.
///   Shards 0..[`METERED_SHARDS`] are read locked whether present or not, plus any other shard the bucket's range
///   holds, and every one of 1..[`METERED_SHARDS`] is written sealed (present or not), so a metered PUT whose
///   snapshot predates this write meets the seal (or the lock) and counts on shard 0 instead. Shards that sum below
///   zero (a legacy or corrupt counter) fold to 0 with shard 0's coverage dropped (a warning), never a refusal.
///   (S4.19 metering-on follow-up) One page (`usage_deltas::FOLD_PAGE`) of the bucket's unfolded UsageDelta `0x64`
///   rows folds into shard 0 too and is deleted; a metered growth whose snapshot predates this write lands its delta
///   after it (the C2 window: counted by every reader, folded later by storage).
/// - otherwise: sealed shards are removed (they hold nothing), so metered writes count on them again. `Disabled`
///   also clears shard 0's coverage: nothing counts the bucket any more (SEAM-21 owner nv-stx8's condition (a)).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a bucket whose shards hold more than [`MAX_SHARDS`] rows; the store's failure class.
async fn shards_follow_limit<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: BucketId,
    ceiling: Option<LimitValue>,
) -> Result<(), MdError> {
    let dimension = DimensionCode::LOGICAL_TOTAL_BYTES.0;
    let key = |shard: u16| UsageCounterShardKey {
        bucket,
        dimension,
        shard,
    };
    let rows = txn
        .scan(
            &ScopedRange::<UsageCounterShard>::bucket_shards(&bucket),
            MAX_SHARDS + 1,
        )
        .await?;
    if rows.len() > usize::try_from(MAX_SHARDS).unwrap_or(usize::MAX) {
        return Err(integrity("a bucket holds more usage shards than the bound"));
    }
    let limited = matches!(ceiling, Some(LimitValue::Max(_)));
    let mut shards: Vec<u16> = (0..METERED_SHARDS).collect();
    for (k, _) in &rows {
        if k.dimension == dimension && !shards.contains(&k.shard) {
            shards.push(k.shard);
        }
    }
    if !limited {
        let disabled = matches!(ceiling, Some(LimitValue::Disabled));
        for (k, v) in rows.iter().filter(|(k, _)| k.dimension == dimension) {
            let locked = txn.get_for_update::<UsageCounterShard>(k).await?;
            let Some(locked) = locked else { continue };
            if locked.record.sealed {
                txn.delete::<UsageCounterShard>(k)?;
            } else if disabled && k.shard == 0 && v.record.coverage != COVERAGE_UNKNOWN {
                let mut cleared = locked.record.clone();
                cleared.coverage = COVERAGE_UNKNOWN;
                txn.put_if_revision(k, &cleared, Some(locked.revision))?;
            }
        }
        return Ok(());
    }
    // the limited path counts on shard 0 alone from here on: everything else moves there
    let mut read = Vec::with_capacity(shards.len());
    for s in shards {
        read.push((s, txn.get_for_update::<UsageCounterShard>(&key(s)).await?));
    }
    // SEAM-21 INV-ADM-03: (S4.19 metering-on follow-up, C2) one page of the bucket's unfolded UsageDelta 0x64 rows, read
    // locked after the shards, folds into shard 0 in this same transaction and the rows are deleted, so the limited path
    // starts from a shard 0 that holds them; any rows past the page (and a PUT's delta landing after this commit) are
    // still counted by every reader and folded by storage's background fold
    let (folded, _, _) =
        usage_deltas::locked_page(txn, &bucket, dimension, None, usage_deltas::FOLD_PAGE).await?;
    for (k, _) in &folded {
        txn.delete::<UsageDelta>(k)?;
    }
    // at most MAX_SHARDS i64 values and FOLD_PAGE positive i64 deltas: the i128 sum cannot overflow
    let sum: i128 = read
        .iter()
        .filter_map(|(_, v)| v.as_ref().map(|v| i128::from(v.record.committed)))
        .sum::<i128>()
        + folded.iter().map(|(_, d)| i128::from(*d)).sum::<i128>();
    // SEAM-21 INV-ADM-03: (S4.19 PR-A, H1) a sum below zero (a legacy or corrupt counter) folds to 0 with shard 0's
    // coverage dropped, never refused: the limit is still set, and the bucket reads uncounted, never negative
    let negative = sum < 0;
    if negative {
        let counted = i64::try_from(sum).unwrap_or(i64::MIN);
        // SEAM-21 INV-ADM-03: (nv-stx8 amended (3) (b)) one event per repair: WARN when it ends a bucket's exact count
        // (shard 0's coverage SINCE_CREATE as read), DEBUG on a bucket already uncounted; the repair lands on shard 0
        if read.iter().any(|(s, v)| {
            *s == 0
                && v.as_ref()
                    .is_some_and(|v| v.record.coverage == COVERAGE_SINCE_CREATE)
        }) {
            tracing::warn!(
                bucket = ?bucket,
                counted,
                decrement = 0u64,
                shard = 0u16,
                "bucket limits: a counted bucket's usage shards sum below zero; folded to 0 and marked uncounted"
            );
        } else {
            tracing::debug!(
                bucket = ?bucket,
                counted,
                decrement = 0u64,
                shard = 0u16,
                "bucket limits: an uncounted bucket's usage shards sum below zero; folded to 0"
            );
        }
    }
    let moved = read
        .iter()
        .filter(|(s, v)| *s != 0 && v.as_ref().is_some_and(|v| v.record.committed != 0))
        .count();
    for (s, v) in &read {
        if *s == 0 {
            continue;
        }
        if v.as_ref().is_some_and(|v| v.record.sealed) {
            continue;
        }
        let sealed = UsageCounterShard {
            scope_kind: SCOPE_KIND_BUCKET,
            scope_id: bucket.as_bytes().to_vec(),
            dimension: u32::from(dimension),
            shard: u32::from(*s),
            sealed: true,
            ..UsageCounterShard::default()
        };
        txn.put_if_revision(&key(*s), &sealed, v.as_ref().map(|v| v.revision))?;
    }
    if moved > 0 || negative || !folded.is_empty() {
        let zero = read
            .iter()
            .find(|(s, _)| *s == 0)
            .and_then(|(_, v)| v.as_ref());
        let mut body = zero.map_or_else(
            || UsageCounterShard {
                scope_kind: SCOPE_KIND_BUCKET,
                scope_id: bucket.as_bytes().to_vec(),
                dimension: u32::from(dimension),
                shard: 0,
                ..UsageCounterShard::default()
            },
            |z| z.record.clone(),
        );
        body.committed = i64::try_from(sum.max(0))
            .map_err(|_| integrity("a bucket's usage overflows its shard"))?;
        if negative {
            body.coverage = COVERAGE_UNKNOWN;
        }
        txn.put_if_revision(&key(0), &body, zero.map(|z| z.revision))?;
    }
    Ok(())
}

/// (pfdel lever, XO GO of 20 November 2026) A limits write advances the bucket's policy generation and every one of its
/// S stripes, as a versioning write does (`bucket_admin::stage_put_versioning`). An object DELETE reads the bucket's
/// usage shard 0 without a lock when it is absent at its snapshot (nv-stx-object-io `quota::free_in`, stripe-fenced):
/// a DELETE whose snapshot predates this write locks its key's stripe, finds it newer and decides again; one that
/// locked first makes this write wait. The stripes are locked first, before the document and the shards, in the order
/// the DELETE takes them (stripe, then shard), so the two never wait on each other in a cycle.
async fn fence_deletes<T: BucketAdminTxn>(txn: &mut T, bucket: BucketId) -> Result<(), MdError> {
    let record_key = BucketRecordKey { bucket };
    // SEAM-03 INV-MD-02: the key derives from the scope, so another namespace's bucket of this ID is concealed
    let Some(current) = txn.get_for_update::<BucketRecord>(&record_key).await? else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    if current.record.state != BucketState::Active as i32 {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    let stripes: Vec<PolicyStripeKey> = (0..STRIPES)
        .map(|stripe| PolicyStripeKey {
            scope: StripeScope::Bucket(bucket),
            stripe,
        })
        .collect();
    txn.get_many::<PolicyStripe>(&stripes, true).await?;
    let next = current
        .record
        .bucket_policy_generation
        .checked_add(1)
        .ok_or_else(|| integrity("the bucket policy generation is exhausted"))?;
    let mut record = current.record.clone();
    record.bucket_policy_generation = next;
    txn.put_if_revision(&record_key, &record, Some(current.revision))?;
    // SEAM-03 INV-MD-16: every one of the bucket's S stripes carries its one policy generation
    for key in &stripes {
        txn.put(
            key,
            &PolicyStripe {
                policy_generation: next,
            },
        )?;
    }
    Ok(())
}

async fn stage_put<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutBucketLimitsRequest<'_>,
) -> Result<(PublicationMarker, u64), MdError> {
    fence_deletes(txn, req.bucket).await?;
    let key = BucketLimitsKey { bucket: req.bucket };
    // read for update, so two writes from one generation conflict instead of both advancing it
    let current = txn.get_for_update::<BucketLimitsDocument>(&key).await?;
    let stored = current.as_ref().map_or(0, |v| v.record.limits_generation);
    // SEAM-20 OD-ERR-04: a write against another generation than the stored one is a revision conflict (412)
    if stored != req.expected_generation {
        return Err(refuse(err::ERR_REVISION_CONFLICT));
    }
    let mut configured = match &current {
        Some(v) => configured_of(&v.record)?,
        None => BTreeMap::new(),
    };
    req.patch.apply(&mut configured);
    let next = stored
        .checked_add(1)
        .ok_or_else(|| integrity("the limits generation is exhausted"))?;
    let doc = document_of(req.bucket, next, &configured);
    // SEAM-03 INV-MD-38: the body's own rules before it is queued (a writer never stores what a reader refuses)
    doc.check()?;
    txn.put_if_revision(&key, &doc, current.map(|v| v.revision))?;
    // SEAM-21 INV-ADM-03: (S4.19 PR-A) the bucket's usage shards follow its new logical_total_bytes term in this
    // transaction: limited folds into shard 0, otherwise unsealed
    shards_follow_limit(
        txn,
        req.bucket,
        configured
            .get(&DimensionCode::LOGICAL_TOTAL_BYTES)
            .map(|t| t.ceiling),
    )
    .await?;
    // Per SEAM-21 §3.8.3: the `limits.changed` and `bucket.config-changed` outbox events are deferred to slice 2; nothing
    // consumes them yet, and the document's generation is the change's only record
    Ok((marker(req.bucket, req.commit_id), next))
}

/// Applies a bucket-limits change (SEAM-21 slice 1) in one guarded transaction: the BucketConfigDocument `0x0A` /
/// `0x0100` rewritten at the next generation.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `BucketAdmin` with operation `PutBucketLimits`, before anything is read.
/// - `ADM_LIMIT_ENCODING_INVALID`: an empty change or one naming a dimension twice, before anything is read.
/// - `ADM_DIMENSION_UNSUPPORTED`: a dimension the registry does not enforce at bucket scope; `ERR_UNSUPPORTED`: a
///   non-zero guarantee; both before anything is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the scope's namespace.
/// - `ERR_REVISION_CONFLICT`: `expected_generation` is not the stored generation (0 for no document).
/// - `ADM_DIMENSION_UNKNOWN` / `MD_VALUE_MALFORMED`: a stored document this binary cannot read.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn put_bucket_limits<A>(
    authority: &A,
    req: &PutBucketLimitsRequest<'_>,
) -> Result<LimitsWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    check_scope(req.scope, OP_PUT_BUCKET_LIMITS)?;
    req.patch.check().map_err(patch_error)?;
    req.registry
        .check_bucket_patch(req.patch)
        .map_err(patch_refusal)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_put(&mut txn, req).await {
        // D37 K1: a bucket operation publishes no object; its marker stays at `0x16 commit_id`
        Ok((m, generation)) => commit_placed(txn, MarkerPut::standalone, m)
            .await
            .map(|outcome| LimitsWritten {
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
#[path = "bucket_limits_tests.rs"]
mod tests;
