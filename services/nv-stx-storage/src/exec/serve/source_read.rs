//! (S3.9 slice 3, WP-D2-09) The exec server's source read for a job's `read_range` (SEAM-16 §3.12.4 `source.read`,
//! INV-EXT-32/33): the committed feed's [`SourceRead`] port. Each read is one exact-range GET of exactly the committed
//! generation the job's `object.committed` event names (`VersionSelector::Generation`), at the event's key in the
//! event's own bucket, through `GetEngine::get` with its normal visibility (a version that is not released,
//! quarantined, gone or unknown is the engine's refusal and never bytes; a miss never falls back to the key's current
//! version or any other). The context is the job's own, minted by the kernel for the event's bucket
//! (`derived::job_read_context`: the page's source context lends only its tenant, namespace and epoch), then the key
//! provider's admit; never the committing PUT's context, which may name another bucket of the namespace. The kernel
//! READ scopes are the ones every GET takes ([`DataPath::read_scopes`]), under a capability ID the storage kernel draws
//! for this read, and a fresh execution generation of this worker.

use std::sync::{Arc, OnceLock};

use nv_stx_kernel::authority::LocalService;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_object_io::pipeline::engine::{GetRequest, ReadRange, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, ReadScopes, SnapshotSource};
use nv_stx_types::ByteRange;
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::id::{BucketId, InternalGenerationId, ScopedCapabilityKind};
use nv_stx_types::name::ObjectKey;

use super::{DataPath, ExecHost, ExecSource};
use crate::exec::Executions;
use crate::exec::bed_authority::ExecReads;
use crate::exec::committed_feed::{CommittedEvent, SourceRead, SourceReadError};
use crate::exec::derived::{ExtensionRef, job_read_context};
use crate::exec::entropy::OsEntropy;
use crate::meta_serve::SharedAuthority;
use nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource;
use nv_stx_extension_api::publication::PublishFailure;

/// One committed version a job reads: the event's bucket, key, generation and length.
#[derive(Clone, Copy, Debug)]
pub(in crate::exec) struct PinnedSource<'a> {
    pub(in crate::exec) bucket: BucketId,
    pub(in crate::exec) key: &'a [u8],
    pub(in crate::exec) generation: [u8; 16],
    pub(in crate::exec) size: u64,
}

/// Whether a failed GET may succeed later (an outage of the read path) or never will for this version. A failure after
/// bytes started (`Terminated`) is judged by its cause, so a store or backpressure failure mid-stream is retried, never
/// taken for a permanent refusal (pilot review M2 of #2987, XO MAJOR).
fn get_failure(e: &GetError) -> SourceReadError {
    match e.cause() {
        GetError::Backpressure
        | GetError::NotLocal
        | GetError::Snapshot(_)
        | GetError::Metadata(_)
        | GetError::Store(_)
        | GetError::Key(_)
        | GetError::PanicContained => SourceReadError::Retry,
        _ => SourceReadError::Refused,
    }
}

/// Exactly `len` bytes at `offset` of `src`'s committed generation, read by `engine` under `ctx` (whose bucket must be
/// `src`'s) and `scopes`, or why not. A generation that does not resolve (gone, unknown, another bucket's or
/// namespace's), a version whose length is not the event's, a range outside it or a short read refuses with no bytes:
/// never another version's.
pub(in crate::exec) async fn read_pinned<M: SnapshotSource>(
    engine: &GetEngine<M>,
    ctx: Arc<RequestContext>,
    scopes: ReadScopes,
    exec: ExecutionGeneration,
    src: PinnedSource<'_>,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, SourceReadError> {
    // SEAM-05 INV-IO-14: the job's context is for the event's own bucket; any other is refused before a read
    if ctx.bucket().map(|b| b.bucket) != Some(src.bucket) {
        tracing::warn!("exec: a job's source read under a context of another bucket; refused");
        return Err(SourceReadError::Refused);
    }
    let (Ok(key), Ok(generation)) = (
        ObjectKey::from_wire_bytes(src.key),
        InternalGenerationId::from_bytes(src.generation),
    ) else {
        return Err(SourceReadError::Refused);
    };
    let range = offset
        .checked_add(u64::from(len))
        .filter(|end| *end <= src.size)
        .and_then(|end| ByteRange::new(offset, end))
        .ok_or(SourceReadError::Refused)?;
    let req = GetRequest {
        bucket: src.bucket,
        key,
        // SEAM-16 INV-EXT-32: exactly the committed generation the event names; never `Current`, never a fallback
        version: VersionSelector::Generation(generation),
        range: ReadRange::Exact(range),
    };
    let mut session = engine.get(ctx, &req, scopes, exec).await.map_err(|e| {
        let why = get_failure(&e);
        tracing::warn!(error = ?e, retry = why == SourceReadError::Retry, "exec: a job's source read was not served");
        why
    })?;
    let meta = *session.meta();
    // SEAM-05 INV-IO-28: the one generation pinned, of the length the event (and the worker's handle) names
    if meta.generation != generation || meta.logical_length != src.size {
        tracing::warn!(
            want = src.size,
            got = meta.logical_length,
            "exec: a job's source version does not match its event; refused"
        );
        return Err(SourceReadError::Refused);
    }
    let want = usize::try_from(len).map_err(|_| SourceReadError::Refused)?;
    let mut out = Vec::with_capacity(want);
    while let Some(lease) = session.next().await {
        let lease = lease.map_err(|e| {
            tracing::warn!(error = ?e, "exec: a job's source read ended early");
            get_failure(&e)
        })?;
        // never more than the range asked for
        if out.len().saturating_add(lease.view().len()) > want {
            return Err(SourceReadError::Refused);
        }
        out.extend_from_slice(lease.view());
    }
    if out.len() != want {
        tracing::error!(
            want = len,
            got = out.len(),
            "exec: a job's source read ended short of its range"
        );
        return Err(SourceReadError::Refused);
    }
    Ok(out)
}

/// The reader over one exec server's data path, for the extension `ext`'s jobs.
struct ExecSourceRead {
    data: Arc<OnceLock<DataPath>>,
    executions: Arc<Executions>,
    reads: Arc<ExecReads<SharedAuthority, SharedBedSource>>,
    service: LocalService,
    keys: KeyProviderHandle,
    ext: ExtensionRef,
}

impl ExecSourceRead {
    async fn read_one(
        &self,
        source: Option<&RequestContext>,
        ev: &CommittedEvent,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, SourceReadError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        // an idle namespace's page under an outbox grant has no source context to mint the job's from
        let Some(source) = source else {
            tracing::warn!(
                "exec: a job's source read under an outbox grant (no source context); retried"
            );
            return Err(SourceReadError::Retry);
        };
        let Some(data) = self.data.get() else {
            tracing::warn!("exec: a job's source read with the data path not open; retried");
            return Err(SourceReadError::Retry);
        };
        // SEAM-02 INV-DM-09: the job's own context, kernel-minted for the event's bucket, with the key provider's admit
        let ctx = job_read_context(
            &self.reads,
            &self.service,
            &self.ext,
            &self.keys,
            source,
            ev.bucket_id,
        )
        .await
        .map_err(|f| match f {
            PublishFailure::Retry(code) => {
                tracing::warn!(code = %code, "exec: a job's read context was not minted now; retried");
                SourceReadError::Retry
            }
            PublishFailure::Refused(code) => {
                tracing::warn!(code = %code, "exec: a job's read context was refused");
                SourceReadError::Refused
            }
            PublishFailure::Fenced => SourceReadError::Refused,
        })?;
        let exec = self.executions.draw().ok_or(SourceReadError::Retry)?;
        let cap = ids::mint::<Storage, ScopedCapabilityKind>(&mut OsEntropy::new())
            .map_err(|_| SourceReadError::Retry)?;
        let Some(scopes) = data.read_scopes(&ctx, *cap.as_bytes()) else {
            tracing::warn!(
                "exec: a job's source read: no allocation for the namespace on an open pool"
            );
            return Err(SourceReadError::Refused);
        };
        let src = PinnedSource {
            bucket: ev.bucket_id,
            key: &ev.key,
            generation: ev.generation,
            size: ev.size,
        };
        read_pinned(&data.engine, ctx, scopes, exec, src, offset, len).await
    }
}

impl SourceRead for ExecSourceRead {
    fn read<'a>(
        &'a self,
        source: Option<&'a RequestContext>,
        ev: &'a CommittedEvent,
        offset: u64,
        len: u32,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<Vec<u8>, SourceReadError>> + Send + 'a>,
    > {
        Box::pin(self.read_one(source, ev, offset, len))
    }
}

impl<S: ExecSource<StandIns = SharedBedSource>> ExecHost<S> {
    /// (S3.9 slice 3) This server's source reader for the jobs of the extension `ext` (whose job principal reads), for
    /// the committed feed ([`Self::with_committed`]). Build it after [`Self::with_keys`].
    pub(crate) fn source_reader(&self, ext: ExtensionRef) -> Arc<dyn SourceRead> {
        Arc::new(ExecSourceRead {
            data: Arc::clone(&self.data),
            executions: Arc::clone(&self.executions),
            reads: Arc::clone(&self.reads),
            service: self.service,
            keys: self.keys.clone(),
            ext,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod failure_tests {
    use super::*;

    /// (#2987 review M2, XO MAJOR) A failure after bytes started is judged by its cause: a store hiccup or backpressure
    /// mid-stream is retried; a version that is gone stays a refusal, mid-stream or not.
    #[test]
    fn s39_a_mid_stream_failure_is_judged_by_its_cause() {
        let mid = |cause: GetError| GetError::Terminated {
            cause: Box::new(cause),
        };
        assert_eq!(
            get_failure(&mid(GetError::Backpressure)),
            SourceReadError::Retry
        );
        assert_eq!(
            get_failure(&mid(GetError::PanicContained)),
            SourceReadError::Retry
        );
        assert_eq!(get_failure(&GetError::Backpressure), SourceReadError::Retry);
        assert_eq!(
            get_failure(&mid(GetError::NotFound)),
            SourceReadError::Refused
        );
        assert_eq!(get_failure(&GetError::NotFound), SourceReadError::Refused);
    }
}
