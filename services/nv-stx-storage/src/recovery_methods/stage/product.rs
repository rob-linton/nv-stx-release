//! S4.18 T4-3d: the product [`StagePort`] over the exec server's writer handles, blocking on its runtime (the session
//! thread is not a runtime thread).
//!
//! - **CP-019 calls** (`restore_staging_record`, `restore_stage_batch`, `restore_complete_stage`,
//!   `restore_fail_staging`) run under a `RestoreStage` scope of that one restore, from a kernel-minted grant on a live
//!   view of this instance's admission now (`port.rs`'s rule, `MetadataScope::for_restore_stage`), never a request field.
//! - **Audit rows**: `bak.restore.staged` (CP-019's completion) and `bak.restore.stage_failed` (a content refusal, with
//!   the failed step) are T1 `audit.required` events of the namespace (partition 0) in the same transaction as the
//!   record, actor `nv-stx-storage` (the kernel ran the step), target the restore, action 161
//!   (`namespaces.restores.stage`).
//! - **The restore read path** ([`StagePort::read_object`]) authorizes as the restore's `requested_by` principal under
//!   the RestoreStage grant (nv-stx7's Q-6), on its own 960 KiB cap; it is the next slice's. Until it lands every read
//!   is `ERR_FEATURE_PLANNED`, so a product start issues no handle (`BeginStage` reads the sealed manifest first) and
//!   stages nothing; it never falls back to storage's own service identity.

use nv_stx_backup::restore::StageFence;
use nv_stx_backup::restore_stage::CompleteReport;
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_cp_019_tikv_metadata::restore_stage::{
    ACTION_RESTORES_STAGE, StageWritten, StagedFacts, StagingFailedFacts,
};
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_metadata::authority::{MdError, OutboxEventDraft};
use nv_stx_metadata::records::restore::RestoreRecord;
use nv_stx_telemetry::audit::proto::{self, audit_details::Details, audit_outcome::Outcome};
use nv_stx_types::id::ClusterId;
use nv_stx_types::scope::NamespaceScope;

use super::{FailStep, StageLease, StagePort};
use crate::exec::source::ExecSource;
use crate::recovery_methods::BlockingWriter;
use crate::recovery_methods::port::{AuditAt, kernel_audit};

/// The product stage port: the writer's CP-019 handles and the exec source's `cp019-token-root` ring.
pub(crate) struct ProductStages<S, G, X> {
    pub(crate) writer: BlockingWriter<S, G>,
    pub(crate) source: X,
}

/// The operation name of audit action 161 (`tools/xtask` `audit_codes`): the staging the start dispatches.
const OPERATION_RESTORES_STAGE: &str = "namespaces.restores.stage";

fn code(e: &NvStxError) -> ErrorCode {
    e.code()
}

/// The `bak.restore.staged` row of `f` in `ns`.
///
/// # Errors
/// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
pub(crate) fn staged_draft(
    at: &AuditAt,
    ns: NamespaceScope,
    f: &StagedFacts,
) -> Result<OutboxEventDraft, MdError> {
    kernel_audit(
        at,
        ns,
        nv_stx_telemetry::audit::kinds::BAK_RESTORE_STAGED,
        ("restore", f.restore.as_bytes()),
        ACTION_RESTORES_STAGE,
        Outcome::Succeeded(proto::Succeeded {}),
        Details::BakRestoreStaged(proto::BakRestoreStaged {
            restore_id: f.restore.as_bytes().to_vec(),
            policy_id: f.policy.as_bytes().to_vec(),
            stage_generation: f.stage_generation.get(),
            staged_batches: f.batches,
            staged_rows: f.rows,
            stage_chain: f.chain.to_vec(),
            plan_digest: f.plan_digest.to_vec(),
        }),
    )
}

/// The `bak.restore.stage_failed` row of `f` (the nv-stx3 SEAM-18 ruling of 23 November 2026) at `step` in `ns`.
///
/// # Errors
/// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
pub(crate) fn stage_failed_draft(
    at: &AuditAt,
    ns: NamespaceScope,
    f: &StagingFailedFacts,
    step: FailStep,
) -> Result<OutboxEventDraft, MdError> {
    // SEAM-24 INV-BAK-10: identifiers, numbers and the registered code only
    kernel_audit(
        at,
        ns,
        nv_stx_telemetry::audit::kinds::BAK_RESTORE_STAGE_FAILED,
        ("restore", f.restore.as_bytes()),
        ACTION_RESTORES_STAGE,
        Outcome::Failed(proto::Failed {
            error_code: f.code.clone(),
        }),
        Details::BakRestoreStageFailed(proto::BakRestoreStageFailed {
            // the staging runs under the owner's accepted start (202), as audit action 161 names it
            common: Some(proto::MgtCommon {
                origin: proto::MgtOrigin::HttpCluster as i32,
                operation_name: OPERATION_RESTORES_STAGE.into(),
                route_registry_version: u32::from(
                    nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                ),
                accepted_async: true,
            }),
            restore_id: f.restore.as_bytes().to_vec(),
            stage_generation: f.stage_generation.get(),
            batches_staged: f.batches_staged,
            code: f.code.clone(),
            step: step as u32,
        }),
    )
}

impl<S, G, X> StagePort for ProductStages<S, G, X>
where
    S: PolicyStateStore + Send + Sync,
    G: GuardStandIns + Send + Sync,
    X: ExecSource,
{
    fn cluster(&self) -> Option<ClusterId> {
        self.writer.writer.cluster
    }

    fn ring(&self) -> &dyn TokenRootRing {
        self.source.token_root()
    }

    fn record(&self, lease: &StageLease) -> Result<Option<RestoreRecord>, ErrorCode> {
        let w = &self.writer.writer;
        self.writer.rt.block_on(async {
            let (scope, _) = w.restore_stage_scope(lease.scope, lease.restore).await?;
            w.meta
                .authority()
                .restore_staging_record(&scope)
                .await
                .map_err(|e| code(&e))
        })
    }

    fn read_object(
        &self,
        lease: &StageLease,
        _record: &RestoreRecord,
        key: &str,
        _max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        // SEAM-14 INV-AUZ-62: the restore's own principal under the RestoreStage grant, never storage's service identity
        tracing::warn!(
            restore = %lease.restore.to_text(),
            key,
            "recovery: the restore read path is not served in this build yet; refused"
        );
        Err(err::ERR_FEATURE_PLANNED)
    }

    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
    ) -> Result<StageWritten, ErrorCode> {
        let w = &self.writer.writer;
        self.writer.rt.block_on(async {
            let (scope, _) = w.restore_stage_scope(lease.scope, lease.restore).await?;
            w.meta
                .authority()
                .restore_stage_batch(&scope, fence, index, frames)
                .await
                .map_err(|e| code(&e))
        })
    }

    fn complete(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        report: &CompleteReport,
    ) -> Result<StageWritten, ErrorCode> {
        let w = &self.writer.writer;
        let ns = lease.scope;
        self.writer.rt.block_on(async {
            let (scope, at) = w.restore_stage_scope(ns, lease.restore).await?;
            w.meta
                .authority()
                .restore_complete_stage(&scope, fence, report, |f: &StagedFacts| {
                    staged_draft(&at, ns, f)
                })
                .await
                .map_err(|e| code(&e))
        })
    }

    fn fail(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        failure: ErrorCode,
        step: FailStep,
    ) -> Result<(), ErrorCode> {
        let w = &self.writer.writer;
        let ns = lease.scope;
        let name = failure.name().ok_or(err::ERR_INTERNAL)?;
        self.writer.rt.block_on(async {
            let (scope, at) = w.restore_stage_scope(ns, lease.restore).await?;
            w.meta
                .authority()
                .restore_fail_staging(&scope, fence, name, |f: &StagingFailedFacts| {
                    stage_failed_draft(&at, ns, f, step)
                })
                .await
                .map(|_| ())
                .map_err(|e| code(&e))
        })
    }
}
