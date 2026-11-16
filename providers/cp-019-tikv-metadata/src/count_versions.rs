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
//!
//! **Layout 4** (`object_meta_head_in_group`, `head_place.rs`). A head row is stored inside its group, at
//! `ns ‖ 0xE7 ‖ bucket_id ‖ esc(key) ‖ 0x10`, but every read answers it under its logical key `ns ‖ 0x10 ‖ bucket_id ‖
//! esc(key)`. Each answered key is therefore mapped back through layout 4's own bijection
//! (`Placement::store_key`, which is the identity for every key that is not a complete head key) before the range
//! check and before the next read's start. A head is not counted, and the next read never restarts outside the group
//! range.
//!
//! **Read size** (the tikv-client response cap). A read answers whole values, and a group holds ObjectVersion rows of
//! up to `MAX_STORED_VALUE_LEN` bytes (an inline payload). So each read asks for at most [`COUNT_SCAN_BATCH`] rows:
//! the most rows of the largest key and value that fit `BATCH_ANSWER_BUDGET`, CP-019's one bound below the client's
//! 4 MiB decoding cap. This is far below §3.23's 10,000 examined keys, so it conforms. A key-only read would be
//! faster; it is not built.

use nv_stx_errors::{Deadline, NvStxError, err, md};
use nv_stx_metadata::authority::{
    FAMILY_OBJECT_VERSION_ORDER, MdError, MetadataScope, ScopePurpose,
};
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, KeyBuf, MAX_KEY_LEN, read_header, strinc};
use nv_stx_metadata::records::deployment_gc::{
    self as dg, LeaseKind, LeaseState, OwnerScopeKind, SafePoint,
};
use nv_stx_metadata::records::publication::{EntryKind, ObjectVersionOrder};
use nv_stx_metadata::value::MAX_STORED_VALUE_LEN;
use nv_stx_types::id::{BucketId, MvccLeaseId, NamespaceId, TenantId};
use std::time::Instant;

use crate::authority::{BATCH_ANSWER_BUDGET, TikvAuthority, decode_record};
use crate::head_place::Placement;
use crate::lb_adapter::PolicySnapshot;
use crate::read_snapshot::SnapshotSource;

/// SEAM-03 §3.23's bound: at most this many keys examined per read (the `count_bucket_versions` row).
pub const COUNT_EXAMINED_MAX: u32 = 10_000;

/// The framing allowance per answered pair (field tags and length prefixes, with margin).
const PAIR_FRAMING: usize = 64;

/// The rows one read asks for: as many rows of the largest key ([`MAX_KEY_LEN`]) and the largest stored value
/// ([`MAX_STORED_VALUE_LEN`]) as fit [`BATCH_ANSWER_BUDGET`], and never more than [`COUNT_EXAMINED_MAX`] (module doc).
pub const COUNT_SCAN_BATCH: u32 = {
    let row = MAX_KEY_LEN + MAX_STORED_VALUE_LEN + PAIR_FRAMING;
    let n = BATCH_ANSWER_BUDGET / row;
    if n > COUNT_EXAMINED_MAX as usize {
        COUNT_EXAMINED_MAX
    } else {
        n as u32
    }
};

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

    /// (S4.2 C1) `count_bucket_versions` at one fresh timestamp: registers a `SnapshotInventory` lease of the scope's
    /// namespace held by this broker (`BrokerLease::register_namespace`), counts under it, then releases it.
    /// The purpose is checked before anything is registered. A release that fails is logged; its row expires after
    /// [`COUNT_LEASE_TTL`], and the coordinator fences and sweeps it, so it never holds the safe point for good.
    ///
    /// # Errors
    /// As [`TikvAuthority::count_bucket_versions`]; `MD_AUTHORITY_UNAVAILABLE` on an authority without a broker
    /// lease (no GC coordination, so no lease can protect the read); the registration's refusal.
    pub async fn count_bucket_versions_now(
        &self,
        scope: &MetadataScope,
        bucket: BucketId,
    ) -> Result<BucketVersionCount, MdError> {
        // SEAM-03 INV-MD-02: OD-MD-26 (a), MeteringReconcile scopes only, before any lease is written
        let (t, n) = metering(scope)?;
        self.counted_now(&t, &n, scope.deadline(), bucket).await
    }

    /// (S4.2 C1) [`TikvAuthority::count_bucket_versions_now`] for namespace `(t, n)` as its caller admitted it: the
    /// broker's own `CountVersions` operation, whose admission (the principal's `Active` membership and
    /// `s3:ListBucketVersions` on the bucket, `lb_adapter_counts.rs`) derives the metering authority itself (SEAM-03
    /// §3.7 [ARCH]: "scope derived by the broker"). Crate-private: no scope is minted for any other caller.
    pub(crate) async fn counted_now(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        deadline: Deadline,
        bucket: BucketId,
    ) -> Result<BucketVersionCount, MdError> {
        within(deadline)?;
        let gc = self
            .gc_lease()
            .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())?;
        let lease = gc
            .register_namespace(
                self.client(),
                t.as_bytes(),
                n.as_bytes(),
                LeaseKind::SnapshotInventory,
                COUNT_LEASE_TTL,
                deadline,
            )
            .await?;
        let id = MvccLeaseId::from_bytes(lease.lease_id).map_err(|_| malformed())?;
        let counted = count_in(self, t, n, deadline, &id, bucket, COUNT_SCAN_BATCH).await;
        if let Err(e) = gc
            .release_namespace(self.client(), t.as_bytes(), n.as_bytes(), &lease)
            .await
        {
            tracing::warn!(code = %e.code(), "cp-019: a count's namespace lease was not released; it expires");
        }
        counted
    }
}

/// How long a [`TikvAuthority::count_bucket_versions_now`] lease protects its timestamp if it is never released.
pub const COUNT_LEASE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn fenced() -> MdError {
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

pub(crate) fn within(deadline: Deadline) -> Result<(), MdError> {
    if deadline.expired(Instant::now()) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    Ok(())
}

/// The namespace of a `MeteringReconcile` scope; any other purpose, or a scope without a namespace, is refused.
fn metering(scope: &MetadataScope) -> Result<(TenantId, NamespaceId), MdError> {
    // SEAM-03 INV-MD-02: OD-MD-26 (a), MeteringReconcile scopes only
    if scope.purpose() != ScopePurpose::MeteringReconcile {
        return Err(violation());
    }
    match (scope.tenant_id(), scope.namespace_id()) {
        (Some(t), Some(n)) => Ok((t, n)),
        _ => Err(violation()),
    }
}

/// The protected timestamp of `lease` for the namespace `(t, n)`, read in one fresh snapshot (module doc).
pub(crate) async fn leased_ts<S: SnapshotSource>(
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
    let (t, n) = metering(scope)?;
    count_in(src, &t, &n, scope.deadline(), lease, bucket, batch).await
}

/// The count of namespace `(t, n)`'s `bucket` under `lease`, its caller's authority already checked.
pub(crate) async fn count_in<S: SnapshotSource>(
    src: &S,
    t: &TenantId,
    n: &NamespaceId,
    deadline: Deadline,
    lease: &MvccLeaseId,
    bucket: BucketId,
    batch: u32,
) -> Result<BucketVersionCount, MdError> {
    if batch == 0 {
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    within(deadline)?;
    let ts = leased_ts(src, t, n, lease).await?;
    // SEAM-03 INV-MD-07: both bounds extend the scope's own namespace header and this bucket's group prefix
    let mut k = KeyBuf::namespace(t.as_bytes(), n.as_bytes(), FAMILY_OBJECT_GROUP)?;
    k.id(bucket.as_bytes())?;
    let prefix = k.as_bytes().to_vec();
    let end = strinc(&prefix)?;
    // layout 4's head bijection (module doc); the identity for every key that is not a complete head key
    let grouped = Placement::HEADS_GROUPED;
    let (_, mut snap) = src.raw_snapshot(Some(ts)).await?;
    let (mut versions, mut delete_markers) = (0u64, 0u64);
    let mut start = prefix.clone();
    let want = usize::try_from(batch).unwrap_or(usize::MAX);
    loop {
        within(deadline)?;
        let rows = snap.scan(start.clone(), end.clone(), batch).await?;
        let mut stored_last = None;
        for (key, value) in &rows {
            let stored = grouped.store_key(key.clone());
            // SEAM-03 INV-MD-07: a scanned row outside the bucket's group range is a store fault, never counted
            if !stored.starts_with(prefix.as_slice()) || stored.as_slice() >= end.as_slice() {
                return Err(malformed());
            }
            stored_last = Some(stored);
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
        // the next read starts after the last row's STORED key (a layout-4 head answers under its logical key)
        let Some(last) = stored_last else {
            break;
        };
        start = last;
        start.push(0x00);
    }
    // the lease still protects `ts` after the scan: a fence mid-scan is MD_LEASE_FENCED, never a short count
    if leased_ts(src, t, n, lease).await? != ts {
        return Err(fenced());
    }
    within(deadline)?;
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
