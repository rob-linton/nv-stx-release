//! A namespace's usage (SEAM-21 §3.20; WP-D3-19, S4.19 slice (c)): what `GET /v1/namespaces/{namespace_id}/usage`
//! reports, read for a `metadata.namespace_usage.get` dispatch that CP-023 forwarded over the supervisor channel.
//!
//! The SEAM-21 owner's ruling (B) of 14 November 2026 (nv-stx8) decides what may be reported:
//! - **Counted usage only, with its coverage.** The usage counters (UsageCounterShard `0x61`) exist only for a
//!   bucket whose limits document holds a finite `logical_total_bytes` ceiling (object-io's slice-2 ruling R1), and
//!   counting starts when that limit is first set, so bytes stored before it were never counted (gap F5), nor is a
//!   PUT whose W1 ran before the limit (R2). A bucket counts as counted only when its records prove its counter has
//!   covered every byte since the bucket was created. No record proves that yet, so every live bucket is
//!   uncounted: the coverage is `complete` only for a namespace with no live bucket, and `committed` and `reserved`
//!   are a lower bound (the counters that exist) everywhere else. An uncounted bucket is never reported as 0.
//! - **One snapshot.** The namespace's own BucketRecord `0x03` rows and their counters are read in one transaction
//!   that writes nothing. A counter that does not decode leaves its bucket uncounted (and is logged); a failed read is
//!   the store's error, never a partial answer.
//! - **Who may read.** As for `/limits`: the tenant's Active root only (XO ruling of 14 November 2026, fail closed),
//!   by the owner check, first in the transaction.
//! - **Scope.** The namespace target's `LimitsAdmin` scope, which the gate admits to these two families read-only
//!   (`nv_stx_metadata::scope_gate`).
//!
//! A Tombstoned bucket holds nothing (a bucket is tombstoned only once empty) and is not reported. A namespace with
//! more than [`USAGE_BUCKETS_MAX`] live or deleting buckets is refused `MD_BOUND_EXCEEDED`, never truncated.

use nv_stx_admission::DimensionCode;
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn as _, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, ScopePurpose,
    ScopedRange, TxnOptions, UsageCounterShardKey,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::quota::UsageCounterShard;

use crate::bucket_admin::{BucketAdminTxn, integrity};
use crate::namespace_profile::owner_check_as;

/// The most buckets one usage read reports (the `ListBuckets` bound, SEAM-03 §3.23).
pub const USAGE_BUCKETS_MAX: usize = 256;

/// A namespace's `logical_total_bytes` usage as its counters record it (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceUsage {
    /// The namespace's live and deleting buckets.
    pub buckets: u64,
    /// Those of them whose counter is not proven to cover all their bytes (today: all of them).
    pub uncounted_buckets: u64,
    /// The sum of the counters' committed bytes: exact when `uncounted_buckets` is 0, a lower bound otherwise.
    pub committed: u64,
    /// The sum of the counters' reserved bytes, under the same rule.
    pub reserved: u64,
}

impl NamespaceUsage {
    /// Whether the sums cover every bucket (`coverage: complete`).
    #[must_use]
    pub fn complete(&self) -> bool {
        self.uncounted_buckets == 0
    }
}

/// Reads the namespace's usage in one transaction that writes nothing, for the scope's actor only if it is the
/// tenant's Active root at `principal_state_generation` (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope of a namespace target with an actor, before anything
///   is read.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0, before anything is read.
/// - `AUZ_DENIED`: the owner check failed.
/// - `MD_BOUND_EXCEEDED`: more than [`USAGE_BUCKETS_MAX`] buckets.
/// - `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH`: a bucket record that does not decode; the store's failure class.
pub async fn read_namespace_usage<A>(
    authority: &A,
    scope: &MetadataScope,
    principal_state_generation: u64,
) -> Result<NamespaceUsage, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    // SEAM-03 INV-MD-02: only a namespace target's grant scope, with its own reconcile identity, reads usage
    if scope.purpose() != ScopePurpose::LimitsAdmin
        || scope.self_marked_commit().is_none()
        || scope.limits_namespace().is_none()
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    let actor = *scope
        .profile_actor()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: owner-only, as the /limits reads (XO ruling, fail closed)
    let out = match owner_check_as(&mut txn, scope, actor, principal_state_generation).await {
        Err(e) => Err(e),
        Ok(()) => tally(&mut txn).await,
    };
    // a read commits nothing
    let _ = txn.rollback().await;
    out
}

async fn tally<T: BucketAdminTxn>(txn: &mut T) -> Result<NamespaceUsage, MdError> {
    let range = ScopedRange::<BucketRecord>::family();
    let rows = txn.scan(&range, MAX_SCAN_READ).await?;
    // SEAM-20 INV-ERR-01: a namespace over the bound is an explicit refusal, never a silently short answer
    if let Some((last, _)) = rows.last()
        && rows.len() >= USAGE_BUCKETS_MAX
        && !txn
            .scan(&ScopedRange::<BucketRecord>::family().after(*last), 1)
            .await?
            .is_empty()
    {
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    let mut usage = NamespaceUsage {
        buckets: 0,
        uncounted_buckets: 0,
        committed: 0,
        reserved: 0,
    };
    for (key, record) in &rows {
        if record.record.state == BucketState::Tombstoned as i32 {
            continue;
        }
        usage.buckets = usage.buckets.saturating_add(1);
        // SEAM-21 OD-ADM-03: (owner ruling (B), condition 2) no record proves a counter covered the bucket since its
        // creation (R1 starts counting at the first finite limit, R2 misses a PUT in flight across it), so the bucket
        // is uncounted and its counter, where one exists, only adds to the lower bound
        usage.uncounted_buckets = usage.uncounted_buckets.saturating_add(1);
        let shard = UsageCounterShardKey {
            bucket: key.bucket,
            dimension: DimensionCode::LOGICAL_TOTAL_BYTES.0,
            shard: 0,
        };
        let counts = match txn.get::<UsageCounterShard>(&shard).await {
            Ok(Some(v)) => match u64::try_from(v.record.committed) {
                Ok(c) => Some((c, v.record.reserved)),
                Err(_) => None,
            },
            Ok(None) => None,
            // SEAM-21 INV-ADM-43: (condition 3) a counter that does not decode leaves its bucket uncounted, never 0
            Err(e)
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH =>
            {
                tracing::error!(code = %e.code(), "md.usage: a bucket's usage counter does not decode; reported uncounted");
                None
            }
            Err(e) => return Err(e),
        };
        if let Some((committed, reserved)) = counts {
            usage.committed = usage
                .committed
                .checked_add(committed)
                .ok_or_else(|| integrity("the namespace's committed usage overflows"))?;
            usage.reserved = usage
                .reserved
                .checked_add(reserved)
                .ok_or_else(|| integrity("the namespace's reserved usage overflows"))?;
        }
    }
    Ok(usage)
}

#[cfg(test)]
#[path = "scope_usage_tests.rs"]
mod tests;
