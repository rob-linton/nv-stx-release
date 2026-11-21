//! A namespace's usage (SEAM-21 §3.20; WP-D3-19, S4.19 slice (c)): what `GET /v1/namespaces/{namespace_id}/usage`
//! reports, read for a `metadata.namespace_usage.get` dispatch that CP-023 forwarded over the supervisor channel.
//!
//! The SEAM-21 owner's ruling (B) of 14 November 2026 (nv-stx8) decides what may be reported:
//! - **Counted usage only, with its coverage.** The usage counters (UsageCounterShard `0x61`) exist only for a
//!   bucket whose limits document holds a finite `logical_total_bytes` ceiling (object-io's slice-2 ruling R1), and
//!   counting starts when that limit is first set, so bytes stored before it were never counted (gap F5), nor is a
//!   PUT whose W1 ran before the limit (R2). A bucket counts as counted only when its records prove its counter has
//!   covered every byte since the bucket was created: (S4.19 PR-A) shard 0's `coverage` SINCE_CREATE, written by a
//!   create while metering is on. Every other bucket is uncounted: the coverage is `complete` only when no live bucket
//!   is uncounted, and `committed` and `reserved` are advisory (the counters that exist; (M32) not a bound once
//!   unfolded delta rows may be negative) otherwise. An uncounted
//!   bucket is never reported as 0.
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
//!
//! S4.19 PR-A (XO rulings of 18 November 2026; SEAM-21 owner nv-stx8's conditions (2)(a)-(c), (3)-(6); SEAM-17
//! co-owner nv-stx3's condition on owners[]):
//! - **Every shard.** A bucket's level is the sum of every UsageCounterShard `0x61` row present under its prefix (one
//!   bounded range read, never an assumed shard count; a metered unlimited bucket counts on 8 shards). A sum below
//!   zero is corruption: refused for that bucket (uncounted and logged), never clamped. (S4.19 metering-on follow-up,
//!   C1) plus every unfolded UsageDelta `0x64` row of the bucket (a metered growth not yet folded into shard 0), read in
//!   the same snapshot; a bucket with more unfolded rows than one read takes (C4) is uncounted, its rows read a lower
//!   bound.
//! - **Coverage.** A bucket is counted only when its shard 0 says `coverage` SINCE_CREATE (it was created while
//!   metering was on, and nothing since dropped it); any other bucket is uncounted, its sum only advisory.
//! - **owners[].** Per `BucketRecord.owner_principal`, the sum of its buckets' levels, summed here at read time (no
//!   owner counter exists), `counted` only when every one of its buckets is counted. An owner is listed only when it
//!   is a principal homed in the caller's own tenant (its Principal `0x04` row under the scope's tenant, one exact
//!   point get); any other owner is concealed (not listed), its buckets still in the namespace's sums.

use std::collections::BTreeMap;

use nv_stx_admission::DimensionCode;
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn as _, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, PrincipalKey,
    ScopePurpose, ScopedRange, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::quota::{
    COVERAGE_SINCE_CREATE, MAX_SHARDS, UsageCounterShard, sum_usage,
};
use nv_stx_metadata::usage_deltas;
use nv_stx_types::id::{BucketId, PrincipalId, TenantId};

use crate::bucket_admin::{BucketAdminTxn, integrity};
use crate::namespace_profile::owner_check_as;

/// The most buckets one usage read reports (the `ListBuckets` bound, SEAM-03 §3.23).
pub const USAGE_BUCKETS_MAX: usize = 256;

/// A namespace's `logical_total_bytes` usage as its counters record it (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceUsage {
    /// The namespace's live and deleting buckets.
    pub buckets: u64,
    /// Those of them whose counters are not proven to cover all their bytes (coverage not SINCE_CREATE, or a counter
    /// that does not decode or sums below zero).
    pub uncounted_buckets: u64,
    /// The sum of the counters' committed bytes: exact when `uncounted_buckets` is 0, advisory (not a bound) otherwise.
    pub committed: u64,
    /// The sum of the counters' reserved bytes, under the same rule.
    pub reserved: u64,
    /// (S4.19 PR-A) Per bucket owner homed in the caller's own tenant, ascending by principal ID (module docs).
    pub owners: Vec<OwnerUsage>,
}

/// (S4.19 PR-A) One owner's level: the sum of its buckets' levels in the namespace, summed at read time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerUsage {
    /// The owner (`BucketRecord.owner_principal`), a principal homed in the caller's tenant.
    pub owner: PrincipalId,
    /// Its live and deleting buckets in the namespace.
    pub buckets: u64,
    /// The sum of those buckets' committed bytes: exact when `counted`, advisory (not a bound) otherwise.
    pub committed: u64,
    /// The sum of their reserved bytes, under the same rule.
    pub reserved: u64,
    /// Every one of its buckets is counted (coverage SINCE_CREATE); `false` makes the sums partial.
    pub counted: bool,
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
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    let out = match owner_check_as(&mut txn, scope, actor, principal_state_generation).await {
        Err(e) => Err(e),
        Ok(()) => tally(&mut txn, tenant).await,
    };
    // a read commits nothing
    let _ = txn.rollback().await;
    out
}

/// One bucket's level: the sums of every shard present, and whether they are proven whole. (S4.19 PR-B) Also the
/// new owner's level an ownership transfer checks a finite allowance against (`owner_transfer`).
pub(crate) struct Level {
    pub(crate) committed: u64,
    pub(crate) reserved: u64,
    pub(crate) counted: bool,
}

/// Whether `e` is a record that does not decode or is foreign-owned (an uncounted level), not a store failure.
fn record_fault(e: &MdError) -> bool {
    [
        md::MD_VALUE_MALFORMED,
        md::MD_OWNERSHIP_MISMATCH,
        md::MD_SCHEMA_TOO_NEW,
        md::MD_KEY_MALFORMED,
    ]
    .contains(&e.code())
}

/// `bucket`'s level: one bounded range read of its shards (module docs). `None` for counters that do not decode, hold
/// more than [`MAX_SHARDS`] rows or sum below zero: refused, logged and left uncounted, never 0.
pub(crate) async fn level_of<T: BucketAdminTxn>(
    txn: &mut T,
    bucket: &BucketId,
) -> Result<Option<Level>, MdError> {
    let dimension = DimensionCode::LOGICAL_TOTAL_BYTES.0;
    let rows = match txn
        .scan(
            &ScopedRange::<UsageCounterShard>::bucket_shards(bucket),
            MAX_SHARDS + 1,
        )
        .await
    {
        Ok(rows) => rows,
        // SEAM-21 INV-ADM-43: (condition 3) a counter that does not decode leaves its bucket uncounted, never 0
        Err(e) if record_fault(&e) => {
            tracing::error!(code = %e.code(), "md.usage: a bucket's usage counters do not decode; reported uncounted");
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if rows.len() > usize::try_from(MAX_SHARDS).unwrap_or(usize::MAX) {
        tracing::error!(
            "md.usage: a bucket holds more usage shards than the bound; reported uncounted"
        );
        return Ok(None);
    }
    let shards = rows.iter().filter(|(k, _)| k.dimension == dimension);
    // SEAM-21 INV-ADM-03: (S4.19 metering-on follow-up, C1) the bucket's unfolded UsageDelta 0x64 rows, read in this
    // same snapshot: its usage is the shards plus the deltas
    let deltas = match usage_deltas::snapshot_sum(txn, bucket, dimension).await {
        Ok(d) => d,
        // SEAM-21 INV-ADM-43: a delta that does not decode leaves its bucket uncounted, never 0
        Err(e) if record_fault(&e) => {
            tracing::error!(code = %e.code(), "md.usage: a bucket's usage deltas do not decode; reported uncounted");
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if !deltas.complete {
        // C4: more unfolded deltas than one read takes. SEAM-21 INV-ADM-43: SEAM-21 owner ruling, nv-stx8, 21 Nov 2026
        // (M32, signed UsageDelta, review M1): the rows read are signed, so their partial sum is left out and the figure
        // is the shards alone; with signed rows it is not a bound when complete=false (neither lower nor upper), and
        // it is reported uncounted, never as exact
        tracing::warn!(
            rows = deltas.rows,
            "md.usage: a bucket holds more unfolded usage deltas than one read takes; reported uncounted"
        );
        let committed = shards
            .clone()
            .map(|(_, v)| i128::from(v.record.committed))
            .sum::<i128>()
            .max(0);
        let reserved = shards
            .clone()
            .fold(0u64, |r, (_, v)| r.saturating_add(v.record.reserved));
        return Ok(Some(Level {
            committed: u64::try_from(committed).unwrap_or(u64::MAX),
            reserved,
            counted: false,
        }));
    }
    // SEAM-21 INV-ADM-43: SEAM-21 owner ruling, nv-stx8, 21 Nov 2026 (M32, signed UsageDelta), condition (5): a
    // COMPLETE sum below zero (a race of two frees of bytes never counted, now that a metered decrement may be a
    // negative row) reads as uncounted (`counted: false`, adding nothing to the namespace's sums), with one WARN for
    // this bucket in this pass (one `level_of` per bucket per tally): never a negative or silently exact number
    let total = shards
        .clone()
        .map(|(_, v)| i128::from(v.record.committed))
        .sum::<i128>()
        .saturating_add(deltas.sum);
    if total < 0 {
        tracing::warn!(
            rows = deltas.rows,
            "md.usage: a bucket's complete usage sums below zero; reported uncounted"
        );
        return Ok(None);
    }
    let sum = match sum_usage(shards.clone().map(|(_, v)| &v.record), deltas.sum) {
        Ok(s) => s,
        Err(_) => {
            tracing::error!("md.usage: a bucket's usage counters overflow; reported uncounted");
            return Ok(None);
        }
    };
    // SEAM-21 OD-ADM-03: (nv-stx8 condition (c)) counted only when shard 0 proves coverage since creation
    let counted = shards
        .clone()
        .any(|(k, v)| k.shard == 0 && v.record.coverage == COVERAGE_SINCE_CREATE);
    Ok(Some(Level {
        committed: sum.committed,
        reserved: sum.reserved,
        counted,
    }))
}

/// Whether `owner` is a principal homed in `tenant`: its `0x04` row there, one exact point get. Anything else (absent,
/// a record that does not decode) conceals it (module docs).
async fn same_tenant<T: BucketAdminTxn>(
    txn: &mut T,
    tenant: TenantId,
    owner: PrincipalId,
) -> Result<bool, MdError> {
    // SEAM-03 INV-MD-02: (SEAM-17 co-owner nv-stx3's condition) the key is built under the verified scope's own tenant
    let key = PrincipalKey {
        home: Some(tenant),
        principal: owner,
    };
    match txn.get::<PrincipalRecord>(&key).await {
        Ok(Some(p)) => Ok(
            p.record.principal_id.as_slice() == owner.as_bytes().as_slice()
                && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice(),
        ),
        Ok(None) => Ok(false),
        Err(e) if record_fault(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

async fn tally<T: BucketAdminTxn>(
    txn: &mut T,
    tenant: TenantId,
) -> Result<NamespaceUsage, MdError> {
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
        owners: Vec::new(),
    };
    let overflow = || integrity("the namespace's usage overflows");
    let mut owners: BTreeMap<[u8; 16], OwnerUsage> = BTreeMap::new();
    let mut concealed: Vec<[u8; 16]> = Vec::new();
    for (key, record) in &rows {
        if record.record.state == BucketState::Tombstoned as i32 {
            continue;
        }
        usage.buckets = usage.buckets.saturating_add(1);
        let level = level_of(txn, &key.bucket).await?;
        // SEAM-21 OD-ADM-03: (owner ruling (B), condition 2; S4.19 PR-A) a bucket not proven counted since its
        // creation is uncounted, and its counters, where they decode, only add to the advisory sum
        let counted = level.as_ref().is_some_and(|l| l.counted);
        if !counted {
            usage.uncounted_buckets = usage.uncounted_buckets.saturating_add(1);
        }
        let (committed, reserved) = level.map_or((0, 0), |l| (l.committed, l.reserved));
        usage.committed = usage
            .committed
            .checked_add(committed)
            .ok_or_else(overflow)?;
        usage.reserved = usage.reserved.checked_add(reserved).ok_or_else(overflow)?;
        // (S4.19 PR-A owners[]) the owner as the record names it; one listed only once proven of the caller's tenant
        let Ok(raw) = <[u8; 16]>::try_from(record.record.owner_principal.as_slice()) else {
            continue;
        };
        if concealed.contains(&raw) {
            continue;
        }
        if !owners.contains_key(&raw) {
            let owner = PrincipalId::from_bytes(raw).ok();
            let listed = match owner {
                Some(p) => same_tenant(txn, tenant, p).await?,
                None => false,
            };
            let Some(owner) = owner.filter(|_| listed) else {
                concealed.push(raw);
                continue;
            };
            owners.entry(raw).or_insert(OwnerUsage {
                owner,
                buckets: 0,
                committed: 0,
                reserved: 0,
                counted: true,
            });
        }
        if let Some(o) = owners.get_mut(&raw) {
            o.buckets = o.buckets.saturating_add(1);
            o.committed = o.committed.checked_add(committed).ok_or_else(overflow)?;
            o.reserved = o.reserved.checked_add(reserved).ok_or_else(overflow)?;
            // (nv-stx8 condition (6)) one uncounted bucket makes its owner's sums partial
            o.counted &= counted;
        }
    }
    usage.owners = owners.into_values().collect();
    Ok(usage)
}

#[cfg(test)]
#[path = "scope_usage_tests.rs"]
mod tests;
