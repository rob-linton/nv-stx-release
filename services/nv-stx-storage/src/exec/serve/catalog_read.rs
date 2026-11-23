//! (S4.24 slice 1, WP-D3-24) The exec server's catalog read for a job's `catalog_snapshot` (SEAM-16 §3.12.4 0x0010,
//! `catalog.snapshot`): the committed feed's [`CatalogRead`] port. Each page is one read-only snapshot of the job's own
//! bucket under the job's own context, minted by the kernel for the event's bucket (`derived::job_read_context`, as a
//! source read mints it: the page's source context lends only its tenant, namespace and epoch), then the key
//! provider's admit; never the committing PUT's context, which may name another bucket of the namespace (SEAM-03 owner's
//! condition C3). The scope is that context's `ObjectIo` scope (`MetadataScope::from_verified`, INV-MD-02). The first
//! page reads at a fresh timestamp and every later page pins it (`read_snapshot(scope, Some(at))`, rider (a)), which
//! the store refuses past its hold (`MD_SNAPSHOT_TOO_OLD`, INV-MD-62): the hold is below the GC coordinator's
//! `min_mvcc_history` (OD-MD-35), so no page ever reads below the safe point (C1). The rows are the bucket's ObjectHead
//! `0x10` range in key order (`ScopedRange::lead`, resumed strictly after the cursor, C2), each decoded with the §3.5
//! owner check (a row that fails decode fails the page, C4); a head whose current version is not an object (a delete
//! marker, a cleared head) is passed over. Each row is exactly key, length, ETag, last-modified and storage class (C6),
//! within the page's row limit and byte budget (C5).
use std::sync::{Arc, OnceLock};

use nv_stx_extension::broker::job::{CatalogPage, CatalogRow, MAX_CATALOG_ROWS};
use nv_stx_kernel::authority::LocalService;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::{
    MAX_SCAN_READ, MetadataAuthority, MetadataScope, ObjectHeadKey, ReadSnapshot, ReadTs,
    ScopePurpose, ScopedRange,
};
use nv_stx_metadata::records::publication::{EntryKind, ObjectHead};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::BucketId;
use nv_stx_types::name::ObjectKey;

use super::{DataPath, ExecHost, ExecSource};
use crate::exec::bed_authority::ExecReads;
use crate::exec::committed_feed::{CatalogRead, CatalogReadError, HostPage, PageBound, RowVersion};
use crate::exec::derived::{ExtensionRef, job_read_context_until};
use crate::meta_serve::SharedAuthority;
use nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource;
use nv_stx_extension_api::publication::PublishFailure;

/// The catalog row of `head` at `key`, or `None` when its current version is not an object.
pub(in crate::exec) fn catalog_row(key: &ObjectKey, head: &ObjectHead) -> Option<CatalogRow> {
    if head.current.is_empty() || head.current_kind != EntryKind::Object as i32 {
        return None;
    }
    let s = head.summary.as_ref()?;
    Some(CatalogRow {
        key: key.as_bytes().to_vec(),
        logical_length: s.logical_length,
        etag: s.etag.clone(),
        last_modified_ns: s.last_modified_ns,
        storage_class: s.storage_class,
    })
}

/// The `ObjectIo` scope a catalog page of `bucket` reads under: `ctx` must be the job's context for that bucket
/// (SEAM-03 owner's condition C3); a context of any other bucket is refused unread, since the scope itself bounds only
/// the namespace.
pub(crate) fn job_scope(
    ctx: &RequestContext,
    bucket: BucketId,
) -> Result<MetadataScope, CatalogReadError> {
    if ctx.bucket().map(|b| b.bucket) != Some(bucket) {
        tracing::warn!("exec: a catalog page under a context of another bucket; refused");
        return Err(CatalogReadError::Refused);
    }
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).map_err(|_| CatalogReadError::Refused)
}

/// One page of `bucket`'s current objects in `md` under `scope` (the job's `ObjectIo` scope, whose context the caller
/// checked names `bucket`: C3), at `at` (`None`: a fresh timestamp), strictly after `after`, within `limit` rows and
/// `max_bytes` bytes. The scope's namespace bounds every key (INV-MD-07), the bucket lead bounds the range. (S4.25
/// sweep) The worker's page of [`read_host_page`]; the exec server reads through that one.
#[cfg(test)]
pub(crate) async fn read_page<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    at: Option<ReadTs>,
    after: Option<&[u8]>,
    limit: u32,
    max_bytes: usize,
) -> Result<(ReadTs, CatalogPage), CatalogReadError> {
    read_host_page(md, scope, bucket, at, after, limit, max_bytes)
        .await
        .map(|(ts, host)| (ts, host.page))
}

/// (S4.25 sweep) The current version of the head a catalog row was built from: its generation and whether it is the
/// key's null version. A current generation that is not 16 bytes fails the page (C4).
fn row_version(head: &ObjectHead) -> Result<RowVersion, CatalogReadError> {
    let generation =
        <[u8; 16]>::try_from(head.current.as_slice()).map_err(|_| CatalogReadError::Refused)?;
    Ok(RowVersion {
        generation,
        null_version: head.null_version == head.current,
    })
}

/// (S4.25 sweep) [`read_page`], with each row's current version kept host-side ([`HostPage::versions`], one per row,
/// read in the same snapshot as the row), for the feed's snapshot to target a served key's delete at.
pub(crate) async fn read_host_page<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    at: Option<ReadTs>,
    after: Option<&[u8]>,
    limit: u32,
    max_bytes: usize,
) -> Result<(ReadTs, HostPage), CatalogReadError> {
    if !(1..=MAX_CATALOG_ROWS).contains(&limit) {
        return Err(CatalogReadError::Refused);
    }
    let mut snap = md
        .read_snapshot(scope, at)
        .await
        .map_err(snapshot_failure)?;
    let ts = snap.read_ts();
    // Condition C2 of the SEAM-03 owner: the cursor is re-derived as a key of this bucket and lies inside its range
    let mut range = ScopedRange::<ObjectHead>::lead(&bucket);
    if let Some(k) = after {
        let key = ObjectKey::from_wire_bytes(k).map_err(|_| CatalogReadError::Refused)?;
        range = range.after(ObjectHeadKey { bucket, key });
    }
    // (S4.24 slice 2, SEAM-03 owner's ruling of 19 November 2026) one scan of at most MAX_SCAN_READ heads per page,
    // markers and cleared heads counted as scanned: a marker-dense range pages instead of riding the page's deadline
    let want = MAX_SCAN_READ;
    let got = snap.scan(&range, want).await.map_err(snapshot_failure)?;
    let exhausted = got.len() < want as usize;
    let mut rows = Vec::new();
    let mut versions = Vec::new();
    let mut bytes = 0usize;
    let mut passed = None;
    for (k, v) in got {
        // C4: every row passed the store's §3.5 decode and owner check; a marker or cleared head is passed over
        let Some(row) = catalog_row(&k.key, &v.record) else {
            passed = Some(k.key);
            continue;
        };
        // C5: the page stops at its row limit or byte budget; the next page resumes after its last row
        if rows.len() >= limit as usize || bytes.saturating_add(row.size()) > max_bytes {
            return Ok((ts, host_page(rows, versions, false, None)));
        }
        bytes = bytes.saturating_add(row.size());
        versions.push(row_version(&v.record)?);
        rows.push(row);
        passed = None;
    }
    // the scan's bound reached on a head the page did not answer: the next page resumes after that head
    let resume = passed.filter(|_| !exhausted).map(|k| k.as_bytes().to_vec());
    Ok((ts, host_page(rows, versions, exhausted, resume)))
}

/// (S4.25 task 2) The current version of `key` in `bucket` at `at` under `scope` (as [`read_page`]'s, C3): its
/// generation and whether it is the key's null version, or `None` when the key has no current object there (no head, a
/// delete marker or a cleared head, which a page passes over too).
pub(crate) async fn read_current_at<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    at: ReadTs,
    key: &[u8],
) -> Result<Option<([u8; 16], bool)>, CatalogReadError> {
    let key = ObjectKey::from_wire_bytes(key).map_err(|_| CatalogReadError::Refused)?;
    let mut snap = md
        .read_snapshot(scope, Some(at))
        .await
        .map_err(snapshot_failure)?;
    let got = snap
        .get::<ObjectHead>(&ObjectHeadKey { bucket, key })
        .await
        .map_err(snapshot_failure)?;
    let Some(head) = got.map(|v| v.record) else {
        return Ok(None);
    };
    if head.current.is_empty() || head.current_kind != EntryKind::Object as i32 {
        return Ok(None);
    }
    let generation =
        <[u8; 16]>::try_from(head.current.as_slice()).map_err(|_| CatalogReadError::Refused)?;
    Ok(Some((generation, head.null_version == head.current)))
}

fn host_page(
    rows: Vec<CatalogRow>,
    versions: Vec<RowVersion>,
    done: bool,
    resume: Option<Vec<u8>>,
) -> HostPage {
    HostPage {
        page: CatalogPage { rows, done, resume },
        versions,
    }
}

/// A store refusal as the page's: the hold past (`MD_SNAPSHOT_TOO_OLD`) is the snapshot's end, a malformed row or a
/// scope violation is refused for good, anything else is retried.
fn snapshot_failure(e: nv_stx_errors::NvStxError) -> CatalogReadError {
    let c = e.code();
    if c == nv_stx_errors::md::MD_SNAPSHOT_TOO_OLD || c == nv_stx_errors::md::MD_DEADLINE {
        CatalogReadError::Expired
    } else if c == nv_stx_errors::md::MD_VALUE_MALFORMED
        || c == nv_stx_errors::md::MD_OWNERSHIP_MISMATCH
        || c == nv_stx_errors::md::MD_SCOPE_VIOLATION
        || c == nv_stx_errors::md::MD_KEY_MALFORMED
    {
        tracing::warn!(code = %c, "exec: a catalog page was refused by the store");
        CatalogReadError::Refused
    } else {
        tracing::warn!(code = %c, "exec: a catalog page was not read now; retried");
        CatalogReadError::Retry
    }
}

/// The catalog reader over one exec server's metadata, for the extension `ext`'s jobs.
struct ExecCatalogRead {
    data: Arc<OnceLock<DataPath>>,
    meta: SharedAuthority,
    reads: Arc<ExecReads<SharedAuthority, SharedBedSource>>,
    service: LocalService,
    keys: KeyProviderHandle,
    ext: ExtensionRef,
}

impl ExecCatalogRead {
    async fn page_one(
        &self,
        source: Option<&RequestContext>,
        bucket: BucketId,
        at: Option<ReadTs>,
        after: Option<&[u8]>,
        bound: PageBound,
    ) -> Result<(ReadTs, HostPage), CatalogReadError> {
        let PageBound {
            limit,
            max_bytes,
            until,
        } = bound;
        let Some(source) = source else {
            tracing::warn!(
                "exec: a job's catalog page under an outbox grant (no source context); retried"
            );
            return Err(CatalogReadError::Retry);
        };
        if self.data.get().is_none() {
            return Err(CatalogReadError::Retry);
        }
        // (S4.24 slice 2) the context ends with the snapshot, so the first page's timestamp is held exactly that long
        let now = std::time::Instant::now();
        let deadline = nv_stx_errors::Deadline::after(now, until.saturating_duration_since(now));
        // SEAM-02 INV-DM-09: the job's own context, kernel-minted for the event's bucket, with the key provider's admit
        let ctx = job_read_context_until(
            &self.reads,
            &self.service,
            &self.ext,
            &self.keys,
            source,
            bucket,
            deadline,
        )
        .await
        .map_err(|f| match f {
            PublishFailure::Retry(_) => CatalogReadError::Retry,
            PublishFailure::Refused(_) | PublishFailure::Fenced => CatalogReadError::Refused,
        })?;
        let scope = job_scope(&ctx, bucket)?;
        read_host_page(
            self.meta.authority(),
            &scope,
            bucket,
            at,
            after,
            limit,
            max_bytes,
        )
        .await
    }
}

impl ExecCatalogRead {
    /// (S4.25 task 2) [`read_current_at`] under the job's own context for `bucket`, minted as a page's is (C3), with a
    /// deadline of [`CURRENT_AT_DEADLINE`]; the store still refuses a timestamp past its hold.
    async fn current_one(
        &self,
        source: Option<&RequestContext>,
        bucket: BucketId,
        at: ReadTs,
        key: &[u8],
    ) -> Result<Option<([u8; 16], bool)>, CatalogReadError> {
        let Some(source) = source else {
            return Err(CatalogReadError::Retry);
        };
        if self.data.get().is_none() {
            return Err(CatalogReadError::Retry);
        }
        let deadline =
            nv_stx_errors::Deadline::after(std::time::Instant::now(), CURRENT_AT_DEADLINE);
        // SEAM-02 INV-DM-09: the job's own context, kernel-minted for the event's bucket, with the key provider's admit
        let ctx = job_read_context_until(
            &self.reads,
            &self.service,
            &self.ext,
            &self.keys,
            source,
            bucket,
            deadline,
        )
        .await
        .map_err(|f| match f {
            PublishFailure::Retry(_) => CatalogReadError::Retry,
            PublishFailure::Refused(_) | PublishFailure::Fenced => CatalogReadError::Refused,
        })?;
        let scope = job_scope(&ctx, bucket)?;
        read_current_at(self.meta.authority(), &scope, bucket, at, key).await
    }
}

/// (S4.25 task 2) How long a proposal's read of its version at the snapshot may take.
const CURRENT_AT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

impl CatalogRead for ExecCatalogRead {
    fn current_at<'a>(
        &'a self,
        source: Option<&'a RequestContext>,
        bucket: BucketId,
        at: ReadTs,
        key: &'a [u8],
    ) -> core::pin::Pin<
        Box<
            dyn core::future::Future<Output = Result<Option<([u8; 16], bool)>, CatalogReadError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(self.current_one(source, bucket, at, key))
    }

    fn page<'a>(
        &'a self,
        source: Option<&'a RequestContext>,
        bucket: BucketId,
        at: Option<ReadTs>,
        after: Option<&'a [u8]>,
        bound: PageBound,
    ) -> core::pin::Pin<
        Box<
            dyn core::future::Future<Output = Result<(ReadTs, HostPage), CatalogReadError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(self.page_one(source, bucket, at, after, bound))
    }
}

impl<S: ExecSource<StandIns = SharedBedSource>> ExecHost<S> {
    /// (S4.24 slice 1) This server's catalog reader for the jobs of the extension `ext`, for the `job.requested` feed
    /// ([`Self::with_requested`]). Build it after [`Self::with_keys`].
    pub(crate) fn catalog_reader(&self, ext: ExtensionRef) -> Arc<dyn CatalogRead> {
        Arc::new(ExecCatalogRead {
            data: Arc::clone(&self.data),
            meta: self.meta.clone(),
            reads: Arc::clone(&self.reads),
            service: self.service,
            keys: self.keys.clone(),
            ext,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;
    use nv_stx_metadata::records::publication::HeadSummary;

    /// (S4.24 slice 1, SEAM-20 owner's condition 1; SEAM-03 owner's rider (b)) The metadata hold past
    /// (`MD_SNAPSHOT_TOO_OLD`, or the hold-bounded deadline) is the snapshot's end, never passed through as the MD code;
    /// a malformed row fails the page for good (C4); an outage is retried.
    #[test]
    fn s424_the_hold_past_is_the_snapshots_end_and_a_bad_row_fails_the_page() {
        let e = |c| nv_stx_errors::NvStxError::builder(c).build();
        assert_eq!(
            snapshot_failure(e(nv_stx_errors::md::MD_SNAPSHOT_TOO_OLD)),
            CatalogReadError::Expired
        );
        assert_eq!(
            snapshot_failure(e(nv_stx_errors::md::MD_DEADLINE)),
            CatalogReadError::Expired
        );
        assert_eq!(
            snapshot_failure(e(nv_stx_errors::md::MD_VALUE_MALFORMED)),
            CatalogReadError::Refused
        );
        assert_eq!(
            snapshot_failure(e(nv_stx_errors::md::MD_OWNERSHIP_MISMATCH)),
            CatalogReadError::Refused
        );
        assert_eq!(
            snapshot_failure(e(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE)),
            CatalogReadError::Retry
        );
    }

    /// (S4.24 slice 1, C6) A head whose current version is an object is one row of exactly key, length, ETag,
    /// last-modified and storage class; a delete marker, a cleared head and a head without a summary are none.
    #[test]
    fn s424_only_an_object_head_is_a_row() {
        let key = ObjectKey::from_wire_bytes(b"k/1").unwrap();
        let head = ObjectHead {
            current: vec![0x31; 16],
            current_kind: EntryKind::Object as i32,
            last_version_seq: 1,
            summary: Some(HeadSummary {
                logical_length: 9,
                etag: b"e1".to_vec(),
                last_modified_ns: 5,
                storage_class: 2,
                tso_ordered: false,
            }),
            ..ObjectHead::default()
        };
        assert_eq!(
            catalog_row(&key, &head),
            Some(CatalogRow {
                key: b"k/1".to_vec(),
                logical_length: 9,
                etag: b"e1".to_vec(),
                last_modified_ns: 5,
                storage_class: 2,
            })
        );
        let marker = ObjectHead {
            current_kind: EntryKind::DeleteMarker as i32,
            ..head.clone()
        };
        let cleared = ObjectHead {
            current: Vec::new(),
            ..head.clone()
        };
        let bare = ObjectHead {
            summary: None,
            ..head
        };
        for h in [marker, cleared, bare] {
            assert_eq!(catalog_row(&key, &h), None);
        }
    }
}
