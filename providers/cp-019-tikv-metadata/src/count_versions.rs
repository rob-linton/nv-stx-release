//! S4.2 task 8b (WP-D3-02 task 8; SEAM-03 §3.7 `count_bucket_versions` rule, OD-MD-26 (a), SEAM-25 OD-BIL-23 (a);
//! CT-MD-61): the metering baseline count of one bucket, for CP-023 usage reconciliation.
//!
//! The call is accepted only for a [`ScopePurpose::MeteringReconcile`] scope and a snapshot lease whose `owner_scope`
//! is that scope's namespace. It answers [`BucketVersionCount`] and nothing else: no key, version ID, generation or
//! resume position leaves the broker.
//!
//! **The lease (slice choice).** The count reads under an EXISTING ProtectedTimestampLease `0x05` row. It does not
//! register one: namespace snapshot-lease registration (`open_snapshot`, §3.14) is a step of its own, and CP-019 has
//! none yet. The row is read in a fresh snapshot. It must exist, be owned by `Namespace{tenant, namespace}` of the
//! scope (else `MD_SCOPE_VIOLATION`), and be `Active`. Its `protected_ts` must be above the deployment's SafePoint.
//! Anything else is `MD_LEASE_FENCED`, because TiKV answers EMPTY, not an error, for a read below its GC safe point.
//! The same checks run again after the scan, so a lease fenced (and the safe point advanced past it) during the scan
//! fails the call instead of returning a short count. The SafePoint never moves back, so a post-scan SafePoint still
//! below `protected_ts` held there for the whole scan.
//!
//! **The scan.** Since D37 K1 an object's ObjectVersionOrder `0x19` rows live in its ObjectGroup
//! (`ns ‖ 0xE7 ‖ bucket_id ‖ esc(key) ‖ 0x19 ‖ inv(version_seq)`). The count therefore range-reads the bucket's group
//! range `ns ‖ 0xE7 ‖ bucket_id` of the scope's own namespace, at the lease's `protected_ts`, in reads of at most
//! [`COUNT_SCAN_BATCH`] examined keys. It counts the rows whose logical family is `0x19` by their `kind`, each through
//! the §3.5 owner check (INV-MD-05). It decodes no other row: the group's ObjectHead `0x10`, ObjectVersion `0x11` and
//! marker rows are passed over by key, and their bodies are never decoded. A foreign or non-existent bucket ID has no
//! rows in the scope's namespace and answers zero counts. The deadline is checked before every read: `MD_DEADLINE`,
//! never a partial count.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    FAMILY_OBJECT_VERSION_ORDER, MdError, MetadataScope, ScopePurpose,
};
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, KeyBuf, read_header, strinc};
use nv_stx_metadata::records::deployment_gc::{self as dg, LeaseState, OwnerScopeKind, SafePoint};
use nv_stx_metadata::records::publication::{EntryKind, ObjectVersionOrder};
use nv_stx_types::id::{BucketId, MvccLeaseId, NamespaceId, TenantId};
use std::time::Instant;

use crate::authority::{TikvAuthority, decode_record};
use crate::lb_adapter::PolicySnapshot;
use crate::read_snapshot::SnapshotSource;

/// At most this many keys examined per read (SEAM-03 §3.23, the `count_bucket_versions` row).
pub const COUNT_SCAN_BATCH: u32 = 10_000;

/// The answer of `count_bucket_versions` (SEAM-03 §3.7): counts only, with no key, version ID, generation or resume
/// position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketVersionCount {
    pub bucket_id: BucketId,
    /// The lease's `protected_ts`, the one timestamp every count was read at.
    pub snapshot_ts: u64,
    /// ObjectVersionOrder `0x19` rows of kind Object.
    pub versions: u64,
    /// ObjectVersionOrder `0x19` rows of kind DeleteMarker.
    pub delete_markers: u64,
}

impl TikvAuthority {
    /// SEAM-03 §3.7 `count_bucket_versions` (OD-MD-26 (a)): the whole-bucket counts of `bucket` at `lease`'s
    /// protected timestamp (module doc).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a scope of any other purpose or a lease of another owner; `MD_LEASE_FENCED` for a
    /// lease that is absent, not `Active`, or at or below the SafePoint, before or after the scan; `MD_DEADLINE` past
    /// the scope's deadline; the store's failure class. Never a partial count.
    pub async fn count_bucket_versions(
        &self,
        scope: &MetadataScope,
        lease: &MvccLeaseId,
        bucket: BucketId,
    ) -> Result<BucketVersionCount, MdError> {
        count(self, scope, lease, bucket, COUNT_SCAN_BATCH).await
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn fenced() -> MdError {
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

fn within(scope: &MetadataScope) -> Result<(), MdError> {
    if scope.deadline().expired(Instant::now()) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    Ok(())
}

/// The protected timestamp of `lease` for the namespace `(t, n)`, read in one fresh snapshot (module doc).
async fn leased_ts<S: SnapshotSource>(
    src: &S,
    t: &TenantId,
    n: &NamespaceId,
    lease: &MvccLeaseId,
) -> Result<u64, MdError> {
    let (_, mut snap) = src.raw_snapshot(None).await?;
    let key = dg::lease_key(lease.as_bytes())?;
    // a lease whose registered row is gone fails MD_LEASE_FENCED (§3.14)
    let Some(v) = snap.get(key.clone()).await? else {
        return Err(fenced());
    };
    let (l, _) = dg::decode_lease(&key, &v)?;
    // SEAM-03 INV-MD-02: OD-MD-26 (a), only a snapshot lease of the scope's own namespace
    let owner = OwnerScopeKind::try_from(l.owner_scope).map_err(|_| malformed())?;
    if owner != OwnerScopeKind::Namespace
        || l.owner_tenant.as_slice() != t.as_bytes()
        || l.owner_namespace.as_slice() != n.as_bytes()
    {
        return Err(violation());
    }
    if l.lease_state()? != LeaseState::Active {
        return Err(fenced());
    }
    let sp_key = dg::safe_point_key()?;
    let safe_point = match snap.get(sp_key.clone()).await? {
        Some(v) => dg::decode_record::<SafePoint>(&sp_key, &v)?.0.safe_point_ts,
        None => 0,
    };
    // SEAM-03 OD-MD-35: TiKV answers EMPTY below its GC safe point, so a lease at or below it counts nothing true
    if l.protected_ts <= safe_point {
        return Err(fenced());
    }
    Ok(l.protected_ts)
}

/// [`TikvAuthority::count_bucket_versions`] over any snapshot source, in reads of at most `batch` keys.
pub(crate) async fn count<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    lease: &MvccLeaseId,
    bucket: BucketId,
    batch: u32,
) -> Result<BucketVersionCount, MdError> {
    // SEAM-03 INV-MD-02: OD-MD-26 (a), MeteringReconcile scopes only
    if scope.purpose() != ScopePurpose::MeteringReconcile {
        return Err(violation());
    }
    let (Some(t), Some(n)) = (scope.tenant_id(), scope.namespace_id()) else {
        return Err(violation());
    };
    if batch == 0 {
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    within(scope)?;
    let ts = leased_ts(src, &t, &n, lease).await?;
    // SEAM-03 INV-MD-07: both bounds extend the scope's own namespace header and this bucket's group prefix
    let mut k = KeyBuf::namespace(t.as_bytes(), n.as_bytes(), FAMILY_OBJECT_GROUP)?;
    k.id(bucket.as_bytes())?;
    let prefix = k.as_bytes().to_vec();
    let end = strinc(&prefix)?;
    let (_, mut snap) = src.raw_snapshot(Some(ts)).await?;
    let (mut versions, mut delete_markers) = (0u64, 0u64);
    let mut start = prefix.clone();
    let want = usize::try_from(batch).unwrap_or(usize::MAX);
    loop {
        within(scope)?;
        let rows = snap.scan(start.clone(), end.clone(), batch).await?;
        for (key, value) in &rows {
            // SEAM-03 INV-MD-07: a scanned row outside the bucket's group range is a store fault, never counted
            if !key.starts_with(prefix.as_slice()) || key.as_slice() >= end.as_slice() {
                return Err(malformed());
            }
            let (h, _) = read_header(key)?;
            if h.record_family != FAMILY_OBJECT_VERSION_ORDER {
                continue;
            }
            // SEAM-03 INV-MD-05: every counted row passes the §3.5 owner check
            let order = decode_record::<ObjectVersionOrder>(key, value)?.record;
            let slot = match EntryKind::try_from(order.kind) {
                Ok(EntryKind::Object) => &mut versions,
                Ok(EntryKind::DeleteMarker) => &mut delete_markers,
                _ => return Err(malformed()),
            };
            *slot = slot.checked_add(1).ok_or_else(malformed)?;
        }
        if rows.len() < want {
            break;
        }
        let Some((last, _)) = rows.last() else {
            break;
        };
        start = last.clone();
        start.push(0x00);
    }
    // the lease still protects `ts` after the scan: a fence mid-scan is MD_LEASE_FENCED, never a short count
    if leased_ts(src, &t, &n, lease).await? != ts {
        return Err(fenced());
    }
    within(scope)?;
    Ok(BucketVersionCount {
        bucket_id: bucket,
        snapshot_ts: ts,
        versions,
        delete_markers,
    })
}

#[cfg(test)]
#[path = "count_versions_tests.rs"]
mod tests;
