//! S4.3 slices (a)+(b): the exec server's key-rewrap step for storage's SCC handler
//! (`crate::scc_metadata::key_rewrap`), over [`crate::cp011::rewrap_step`]. Every kernel input is minted per call from
//! the namespace's live view read now (`ExecReads::recovery_live`, this instance's own admission as it verifies now):
//! the `RetireCensus` grant of each scan, and each version's rewrap context (`mint_rewrap_context`: the caller's
//! principal, that bucket of this namespace). The kernel READ scopes are the ones every GET takes
//! ([`DataPath::read_scopes`]) under a capability the storage kernel draws for this step. Nothing is cached.

use std::sync::{Arc, OnceLock};

use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_kernel::authority::LocalService;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_kms_client::pool::KeyVersion;
use nv_stx_object_io::pipeline::get::ReadScopes;
use nv_stx_types::DomainError;
use nv_stx_types::context::{RequestContext, RetireCensusGrant};
use nv_stx_types::id::{BucketId, CommitId, CommitKind, IdEntropy, ScopedCapabilityKind};
use tokio::runtime::Handle;

use super::{DataPath, ExecHost, ExecSource};
use crate::exec::bed_authority::ExecReads;
use crate::exec::entropy::OsEntropy;
use crate::meta_serve::SharedAuthority;
use crate::scc_metadata::key_rewrap::{KeyRewrap, StepAnswer, StepRequest};

/// The exec server's step.
struct ExecKeyRewrap<T> {
    data: Arc<OnceLock<DataPath>>,
    meta: SharedAuthority,
    reads: Arc<ExecReads<SharedAuthority, T>>,
    local: LocalService,
    admitted: Arc<dyn crate::exec::bench_replay::AdmittedNow>,
    keys: KeyProviderHandle,
    rt: Handle,
}

/// One call's [`crate::cp011::rewrap_step::StepHost`].
struct CallHost<'a, T> {
    host: &'a ExecKeyRewrap<T>,
    data: &'a DataPath,
    req: &'a StepRequest,
}

fn mint_refused(e: &DomainError) -> NvStxError {
    tracing::warn!(refusal = ?e, "SCC key rewrap step: the kernel refused a mint");
    let code = match e {
        DomainError::ScopeMismatch => err::ERR_CONCEALED_NOT_FOUND,
        _ => err::ERR_DEPENDENCY_UNAVAILABLE,
    };
    NvStxError::builder(code).build()
}

impl<T: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns + Clone + Send + Sync + 'static>
    CallHost<'_, T>
{
    async fn live(
        &self,
        buckets: &[BucketId],
    ) -> Result<crate::exec::bench_replay::RecoveryLive, NvStxError> {
        // a passed deadline is its own answer, never a mint refusal read as a concealed key
        if self.req.deadline.expired(std::time::Instant::now()) {
            return Err(NvStxError::builder(err::ERR_DEADLINE_EXCEEDED).build());
        }
        self.host
            .reads
            .recovery_live(self.host.local, &*self.host.admitted, self.req.scope, buckets)
            .await
            .map_err(|f| {
                tracing::warn!(code = %f.error.code(), "SCC key rewrap step: the live view was not read");
                NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build()
            })
    }
}

impl<T: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns + Clone + Send + Sync + 'static>
    crate::cp011::rewrap_step::StepHost for CallHost<'_, T>
{
    async fn census_grant(&self) -> Result<RetireCensusGrant, NvStxError> {
        let live = self.live(&[]).await?;
        nv_stx_kernel::authority::mint_retire_census_grant(
            &live,
            &self.host.local,
            self.req.scope,
            self.req.deadline,
        )
        .map_err(|e| mint_refused(&e))
    }

    async fn context(&self, bucket: BucketId) -> Result<Arc<RequestContext>, NvStxError> {
        let live = self.live(&[bucket]).await?;
        let mut request = [0u8; 16];
        OsEntropy::new()
            .fill(&mut request)
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        let request = nv_stx_types::id::RequestId::from_bytes(request)
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        nv_stx_kernel::authority::mint_rewrap_context(
            &live,
            &self.host.local,
            self.req.scope,
            bucket,
            self.req.principal,
            request,
            self.req.deadline,
        )
        .map_err(|e| mint_refused(&e))
    }

    fn read_scopes(&self, ctx: &RequestContext) -> Result<ReadScopes, NvStxError> {
        let cap = ids::mint::<Storage, ScopedCapabilityKind>(&mut OsEntropy::new())
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())?;
        self.data.read_scopes(ctx, *cap.as_bytes()).ok_or_else(|| {
            tracing::warn!("SCC key rewrap step: no allocation for the namespace on an open pool");
            NvStxError::builder(err::ERR_NOT_AVAILABLE).build()
        })
    }

    fn commit_id(&self) -> Result<CommitId, NvStxError> {
        ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
            .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
    }
}

impl<T> ExecKeyRewrap<T> {
    /// The open data path and the step's target, or the refusal.
    fn ready(&self, req: &StepRequest) -> Result<(&DataPath, KeyVersion), ErrorCode> {
        let Some(data) = self.data.get() else {
            tracing::warn!("SCC key rewrap step: the data path is not open; refused");
            return Err(err::ERR_NOT_AVAILABLE);
        };
        let to = KeyVersion::new(req.to_version).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        Ok((data, to))
    }
}

impl<T: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns + Clone + Send + Sync + 'static>
    KeyRewrap for ExecKeyRewrap<T>
{
    fn check(&self, req: &StepRequest) -> Result<(), ErrorCode> {
        let (data, to) = self.ready(req)?;
        let host = CallHost {
            host: self,
            data,
            req,
        };
        self.rt
            .block_on(crate::cp011::rewrap_step::check_step(
                &host,
                &self.meta,
                &self.keys,
                &req.key_id,
                to,
            ))
            .map_err(|e| e.code())
    }

    fn step(&self, req: &StepRequest) -> Result<StepAnswer, ErrorCode> {
        let (data, to) = self.ready(req)?;
        let host = CallHost {
            host: self,
            data,
            req,
        };
        self.rt
            .block_on(crate::cp011::rewrap_step::rewrap_step(
                &host,
                &self.meta,
                &self.keys,
                &data.engine,
                self.meta.authority(),
                &*data.drives,
                &req.key_id,
                to,
            ))
            .map_err(|e| e.code())
    }
}

impl<S: ExecSource> ExecHost<S> {
    /// (S4.3 slices (a)+(b)) This server's key-rewrap step for the SCC handler, or `None` when no data-KMS is
    /// configured (every step is then `ERR_FEATURE_DISABLED`).
    pub(crate) fn key_rewrap(&self) -> Option<Arc<dyn KeyRewrap>> {
        if matches!(self.keys, KeyProviderHandle::Absent) {
            return None;
        }
        Some(Arc::new(ExecKeyRewrap {
            data: Arc::clone(&self.data),
            meta: self.meta.clone(),
            reads: Arc::clone(&self.reads),
            local: self.service,
            admitted: Arc::clone(&self.admitted),
            keys: self.keys.clone(),
            rt: self.rt.clone(),
        }))
    }
}
