//! (S4.18 B3a) The exec server's repository read for storage's `repository.get` handler
//! (`crate::scc_metadata::repository_get`, nv-stx 3 and 5): one current-version GET of a minted backup read context,
//! only through `GetEngine::get` with its normal visibility (a version that is not released, quarantined or unpublished,
//! is the engine's refusal and never bytes), at most `max` bytes, judged from the version's head before any body byte.
//! The kernel READ scopes are the ones every GET takes ([`DataPath::read_scopes`]), under a capability ID the storage
//! kernel draws for this read, and a fresh execution generation of this worker.

use std::sync::{Arc, OnceLock};

use nv_stx_errors::{ErrorCode, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_object_io::pipeline::engine::{GetRequest, ReadRange, VersionSelector};
use nv_stx_object_io::pipeline::get::GetError;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, ScopedCapabilityKind};
use nv_stx_types::name::ObjectKey;
use tokio::runtime::Handle;

use super::{DataPath, ExecHost, ExecSource};
use crate::exec::Executions;
use crate::exec::entropy::OsEntropy;

/// The reader over one exec server's data path.
struct ExecRepositoryRead {
    data: Arc<OnceLock<DataPath>>,
    executions: Arc<Executions>,
    rt: Handle,
}

fn get_code(e: GetError) -> ErrorCode {
    match e {
        GetError::NotLocal => err::ERR_NOT_AVAILABLE,
        e => e.into_error().code(),
    }
}

impl crate::scc_metadata::repository_get::RepositoryRead for ExecRepositoryRead {
    fn read(
        &self,
        ctx: Arc<RequestContext>,
        bucket: BucketId,
        key: ObjectKey,
        max: usize,
    ) -> Result<Vec<u8>, ErrorCode> {
        let Some(data) = self.data.get() else {
            tracing::warn!("SCC repository read: the data path is not open; refused");
            return Err(err::ERR_NOT_AVAILABLE);
        };
        let exec = self.executions.draw().ok_or(err::ERR_INTERNAL)?;
        let cap = ids::mint::<Storage, ScopedCapabilityKind>(&mut OsEntropy::new())
            .map_err(|_| err::ERR_INTERNAL)?;
        let Some(scopes) = data.read_scopes(&ctx, *cap.as_bytes()) else {
            tracing::warn!("SCC repository read: no allocation for the namespace on an open pool");
            return Err(err::ERR_NOT_AVAILABLE);
        };
        let req = GetRequest {
            bucket,
            key,
            version: VersionSelector::Current,
            range: ReadRange::Whole,
        };
        let engine = Arc::clone(&data.engine);
        self.rt.block_on(async move {
            // SEAM-05 INV-IO-28: the engine's own visibility; an unreleased version is its refusal, never bytes
            let mut session = engine
                .get(ctx, &req, scopes, exec)
                .await
                .map_err(get_code)?;
            let len = session.meta().logical_length;
            // nv-stx 5: over the reply bound is refused from the head, before any body byte (never truncated)
            if len > u64::try_from(max).unwrap_or(u64::MAX) {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(max));
            while let Some(lease) = session.next().await {
                let lease = lease.map_err(get_code)?;
                if out.len().saturating_add(lease.view().len()) > max {
                    return Err(err::ERR_LIMIT_EXCEEDED);
                }
                out.extend_from_slice(lease.view());
            }
            if out.len() as u64 != len {
                tracing::error!(
                    want = len,
                    got = out.len(),
                    "SCC repository read: the GET ended short of its length"
                );
                return Err(err::ERR_INTERNAL);
            }
            Ok(out)
        })
    }
}

impl<S: ExecSource> ExecHost<S> {
    /// (S4.18 B3a) This server's repository read for the SCC `repository.get` handler.
    pub(crate) fn repository_reader(
        &self,
    ) -> Arc<dyn crate::scc_metadata::repository_get::RepositoryRead> {
        Arc::new(ExecRepositoryRead {
            data: Arc::clone(&self.data),
            executions: Arc::clone(&self.executions),
            rt: self.rt.clone(),
        })
    }
}
