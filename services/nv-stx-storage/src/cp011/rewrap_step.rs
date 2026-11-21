//! S4.3 slices (a)+(b): one bounded, synchronous step of the key-rewrap route (`POST /v1/namespaces/{namespace_id}/
//! keys/{key_id}/rewrap`), storage's half under the SCC handler (`crate::scc_metadata::key_rewrap`).
//!
//! - **Which records.** One snapshot under the kernel-minted `RetireCensus` scope (purpose 37, widened to point gets of
//!   RecordOwner `0x2B`) pages the namespace's RecordDirectory rows, plain then grouped, as the retirement census does
//!   (within [`CENSUS_MAX_ROWS`], else `ERR_LIMIT_EXCEEDED`). A record's current envelope is its newest
//!   SupersedingEnvelope `0x26` row's `key_ref`, else its directory `key_ref` (a row naming no key is left out). It
//!   is of the key's lineage when that `KeyRef`'s `key_id` is the path's and its domain is this namespace's; it is
//!   **outstanding** when it is also `PROTECTED` and its version is below `to` (retiring and staged rows cannot be
//!   rewrapped, as `write_superseding` needs `PROTECTED`, so `complete` is not the retirement test).
//! - **Lineage ownership (nv-stx7's condition 3).** The key belongs to the namespace iff at least one of the namespace's
//!   own directory rows (the scope admits no other namespace's) names it in a `KeyRef` whose domain scope is this
//!   namespace. Otherwise the step is refused `ERR_CONCEALED_NOT_FOUND`, the same as an unknown key, before any rewrap
//!   work: another namespace's or tenant's `key_id` finds no row here.
//! - **The target (condition 4).** [`check_step`] asks the KMS for one pool DEK of a lineage record's bucket domain and
//!   reads the lease's `KeyRef`: `to` must be exactly that key's current issuing (Active) version, else
//!   `ERR_REVISION_CONFLICT`. The KMS's own `RewrapEnvelopes` check refuses a target that is not later or not Active
//!   again, per call.
//! - **The step.** The first [`STEP_VERSIONS`] distinct object versions holding an outstanding record (named by the
//!   records' RecordOwner rows) are rewrapped by [`rewrap_object`], each under its own kernel-minted context
//!   (`mint_rewrap_context`: the caller's principal, that bucket of this namespace, never cached). Only `0x26` rows are
//!   written. A version whose rewrap fails is counted under its error code, never answered as a 500.
//! - **Concurrency.** Each `0x26` row is insert-only under the record's locked directory entry; a concurrent step's
//!   batch that commits first makes this one's conflict (`MD_CONFLICT`), and its rows are skipped, so each record is
//!   rewritten once and counted once across both answers. The done-skip reads the committed envelope (the engine's
//!   read of the newest `0x26` row), never a cache.
//! - **`outstanding`.** One rescan after the step (a full run costs about N²/8 row reads; a resume cursor is a later
//!   fix).

use std::sync::Arc;

use nv_stx_encoded_store::store::EncodedStore;
use nv_stx_errors::{NvStxError, err};
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_kms_client::pool::{KeyRef, KeyVersion};
use nv_stx_metadata::authority::{
    CensusPart, MAX_SCAN_READ, MetadataAuthority, MetadataScope, ReadSnapshot, RecordOwnerKey,
    ScopedRange,
};
use nv_stx_metadata::records::record_directory::{
    ProtectionState, RecordDirectoryEntry, RecordOwner, SupersedingEnvelope,
};
use nv_stx_object_io::pipeline::engine::{GetRequest, ReadRange, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, ReadScopes, SnapshotSource};
use nv_stx_types::context::{RequestContext, RetireCensusGrant};
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, KeyId, RecordId};
use nv_stx_types::name::ObjectKey;

use super::retire_census::CENSUS_MAX_ROWS;
use crate::scc_metadata::key_rewrap::StepAnswer;

/// The most object versions one step rewraps.
pub(crate) const STEP_VERSIONS: usize = 8;

/// The static origin of every step refusal (operator audience only).
const ORIGIN: &str = "nv-stx-storage/cp011.rewrap_step";

fn refused(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// One object version holding at least one outstanding record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VersionRef {
    pub(crate) bucket: BucketId,
    pub(crate) key: ObjectKey,
    pub(crate) generation: InternalGenerationId,
}

/// What one scan of the namespace found (module docs).
#[derive(Clone, Debug, Default)]
pub(crate) struct Scan {
    /// Directory rows, in any state, whose current envelope is of the key's lineage in this namespace.
    pub(crate) lineage: u64,
    /// Lineage rows that are `PROTECTED` with their current envelope under a version below the target.
    pub(crate) outstanding: u64,
    /// The first distinct versions of outstanding records, at most the scan's `want`.
    pub(crate) versions: Vec<VersionRef>,
    /// One lineage record's bucket (the target check's domain), when its RecordOwner row exists.
    pub(crate) bucket: Option<BucketId>,
}

/// The per-node half of a step: the kernel mints and the store scopes, from the live view read now.
pub(crate) trait StepHost: Sync {
    /// A `RetireCensus` grant for the step's namespace.
    fn census_grant(&self) -> impl Future<Output = Result<RetireCensusGrant, NvStxError>> + Send;
    /// The kernel's rewrap context for one bucket of the step's namespace (`mint_rewrap_context`).
    fn context(
        &self,
        bucket: BucketId,
    ) -> impl Future<Output = Result<Arc<RequestContext>, NvStxError>> + Send;
    /// The kernel READ scopes of `ctx` on this node's pools.
    ///
    /// # Errors
    /// `ERR_NOT_AVAILABLE` when no open pool holds the namespace's allocation.
    fn read_scopes(&self, ctx: &RequestContext) -> Result<ReadScopes, NvStxError>;
    /// A storage-kernel CommitId for one `0x26` batch's marker.
    fn commit_id(&self) -> Result<CommitId, NvStxError>;
}

/// The record's current envelope key (module docs): its newest `0x26` row's `key_ref`, else its directory `key_ref`;
/// `None` when it names none.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a `key_ref` that is not a `KeyRef`; the snapshot's.
async fn current_envelope<Sn: ReadSnapshot>(
    snap: &mut Sn,
    record: &RecordId,
    entry: &RecordDirectoryEntry,
) -> Result<Option<KeyRef>, NvStxError> {
    let newest = snap
        .scan::<SupersedingEnvelope>(&ScopedRange::of_record(record), 1)
        .await?;
    let bytes = match newest.into_iter().next() {
        Some((_, row)) => row.record.key_ref,
        None if entry.key_ref.is_empty() => return Ok(None),
        None => entry.key_ref.clone(),
    };
    KeyRef::from_bytes(&bytes).map(Some).map_err(|_| {
        tracing::warn!("storage: key rewrap step: a key_ref is not a KeyRef; refused");
        refused(nv_stx_errors::md::MD_VALUE_MALFORMED)
    })
}

/// The object version `record` belongs to, from its RecordOwner `0x2B` row; `None` without one.
async fn owner_of<Sn: ReadSnapshot>(
    snap: &mut Sn,
    record: &RecordId,
) -> Result<Option<VersionRef>, NvStxError> {
    let Some(owner) = snap
        .get::<RecordOwner>(&RecordOwnerKey { record: *record })
        .await?
    else {
        tracing::warn!(
            "storage: key rewrap step: an outstanding record has no RecordOwner row; left as it is"
        );
        return Ok(None);
    };
    let o = owner.record;
    let id16 = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
    let v = (|| {
        Some(VersionRef {
            bucket: BucketId::from_bytes(id16(&o.bucket_id)?).ok()?,
            key: ObjectKey::from_wire_bytes(&o.key).ok()?,
            generation: InternalGenerationId::from_bytes(id16(&o.generation)?).ok()?,
        })
    })();
    v.map(Some)
        .ok_or_else(|| refused(nv_stx_errors::md::MD_VALUE_MALFORMED))
}

/// One scan of `grant`'s namespace for `key_id` and target `to` (module docs), naming at most `want` versions.
///
/// # Errors
/// `ERR_LIMIT_EXCEEDED` at the row bound with a range unread; [`current_envelope`]'s; the snapshot's.
pub(crate) async fn scan_lineage<S: SnapshotSource>(
    snaps: &S,
    grant: RetireCensusGrant,
    key_id: &KeyId,
    to: KeyVersion,
    want: usize,
) -> Result<Scan, NvStxError> {
    let namespace = grant.scope();
    let scope = MetadataScope::for_retire_census(grant);
    let mut snap = snaps.open_snapshot(&scope).await?;
    let mut out = Scan::default();
    let mut scanned = 0u64;
    for part in [CensusPart::Plain, CensusPart::Grouped] {
        let mut after = None;
        loop {
            let left = CENSUS_MAX_ROWS.saturating_sub(scanned);
            if left == 0 {
                tracing::warn!(
                    scanned,
                    "storage: key rewrap step: row bound reached; refused"
                );
                return Err(refused(err::ERR_LIMIT_EXCEEDED));
            }
            let limit = u32::try_from(left.min(u64::from(MAX_SCAN_READ))).unwrap_or(MAX_SCAN_READ);
            let page = snap
                .scan_directory_census(part, after.take(), limit)
                .await?;
            scanned = scanned.saturating_add(u64::from(page.scanned));
            for (record, row) in &page.rows {
                let Some(current) = current_envelope(&mut snap, record, &row.record).await? else {
                    continue;
                };
                // nv-stx7's condition 3: a key of this namespace's own lineage, never one named by key_id alone
                if current.key_id() != key_id || *current.domain().scope() != namespace {
                    continue;
                }
                out.lineage += 1;
                if out.bucket.is_none() {
                    out.bucket = owner_of(&mut snap, record).await?.map(|v| v.bucket);
                }
                let protected = row.record.protection_state == ProtectionState::Protected as i32;
                if !protected || current.version().get() >= to.get() {
                    continue;
                }
                out.outstanding += 1;
                if out.versions.len() < want
                    && let Some(v) = owner_of(&mut snap, record).await?
                    && !out.versions.contains(&v)
                {
                    out.versions.push(v);
                }
            }
            match page.next {
                Some(c) => after = Some(c),
                None => break,
            }
        }
    }
    Ok(out)
}

/// The step's checks before its admit (module docs): the key is a lineage of the namespace, and `to` its current
/// Active version.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for a key of no record of the namespace (or none whose version can be located);
/// `ERR_REVISION_CONFLICT` for another target; the scan's, the mint's and the KMS's refusals.
pub(crate) async fn check_step<H: StepHost, S: SnapshotSource>(
    host: &H,
    census: &S,
    keys: &KeyProviderHandle,
    key_id: &KeyId,
    to: KeyVersion,
) -> Result<(), NvStxError> {
    let scan = scan_lineage(census, host.census_grant().await?, key_id, to, 0).await?;
    let Some(bucket) = scan.bucket.filter(|_| scan.lineage > 0) else {
        tracing::warn!(
            "storage: key rewrap step: the key is no lineage of the namespace; concealed"
        );
        return Err(refused(err::ERR_CONCEALED_NOT_FOUND));
    };
    let ctx = host.context(bucket).await?;
    let current = super::issuing_key(keys, &ctx)?;
    if current.key_id() != key_id || current.version() != to {
        tracing::warn!(
            asked = to.get(),
            same_key = current.key_id() == key_id,
            "storage: key rewrap step: the target is not the key's current Active version; refused"
        );
        return Err(refused(err::ERR_REVISION_CONFLICT));
    }
    Ok(())
}

/// One step (module docs): at most [`STEP_VERSIONS`] versions rewrapped to `to`, then one rescan for `outstanding`.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` when the key is no longer a lineage of the namespace; the scans'; a version's own
/// failure is counted in the answer's `refused` under its code instead.
#[allow(
    clippy::too_many_arguments,
    reason = "one step's inputs: the host, the census source, the key client, the read engine, store and metadata"
)]
pub(crate) async fn rewrap_step<H, S, Sn, M, St>(
    host: &H,
    census: &S,
    keys: &KeyProviderHandle,
    engine: &GetEngine<Sn>,
    md: &M,
    store: &St,
    key_id: &KeyId,
    to: KeyVersion,
) -> Result<StepAnswer, NvStxError>
where
    H: StepHost,
    S: SnapshotSource,
    Sn: SnapshotSource,
    M: MetadataAuthority,
    St: EncodedStore,
{
    let scan = scan_lineage(
        census,
        host.census_grant().await?,
        key_id,
        to,
        STEP_VERSIONS,
    )
    .await?;
    if scan.lineage == 0 {
        return Err(refused(err::ERR_CONCEALED_NOT_FOUND));
    }
    let mut answer = StepAnswer::default();
    for v in &scan.versions {
        let one = async {
            let ctx = host.context(v.bucket).await?;
            let scopes = host.read_scopes(&ctx)?;
            let req = GetRequest {
                bucket: v.bucket,
                key: v.key.clone(),
                version: VersionSelector::Generation(v.generation),
                range: ReadRange::Whole,
            };
            super::rewrap_object(keys, engine, md, store, &ctx, &req, scopes, to, || {
                host.commit_id()
            })
            .await
        };
        match one.await {
            Ok(o) => {
                answer.rewrapped += o.written as u64;
                for (reason, n) in o.refused_by {
                    answer.refuse(reason, n as u64);
                }
            }
            Err(e) => {
                tracing::warn!(code = %e.code(), "storage: key rewrap step: a version was not rewrapped");
                answer.refuse(&e.code().to_string(), 1);
            }
        }
    }
    answer.outstanding = scan_lineage(census, host.census_grant().await?, key_id, to, 0)
        .await?
        .outstanding;
    Ok(answer)
}
