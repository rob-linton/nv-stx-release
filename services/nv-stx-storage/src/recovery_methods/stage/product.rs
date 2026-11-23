//! S4.18 T4-3d: the product [`StagePort`] over the exec server's writer handles, blocking on its runtime (the session
//! thread is not a runtime thread).
//!
//! - **CP-019 calls** (`restore_staging_record`, `restore_stage_batch`, `restore_complete_stage`,
//!   `restore_verify_stage` (d2), `restore_fail_staging`) run under a `RestoreStage` scope of that one restore, from a kernel-minted grant on a live
//!   view of this instance's admission now (`port.rs`'s rule, `MetadataScope::for_restore_stage`), never a request field.
//! - **Audit rows**: `bak.restore.staged` (CP-019's completion), (d2) `bak.restore.verified` (T4-3b's verification) and
//!   `bak.restore.stage_failed` (a content refusal or a verification refusal, with the failed step) are T1 `audit.required` events of the namespace (partition 0) in the same transaction as the
//!   record, actor `nv-stx-storage` (the kernel ran the step), target the restore, action 161
//!   (`namespaces.restores.stage`).
//! - **The restore read path** ([`StagePort::read_object`], [`restore_read`]; nv-stx7's Q-6) authorizes as the
//!   restore's `requested_by` principal under the RestoreStage grant, never as storage's service identity. In this
//!   order, each refusal before anything after it is read: the kernel's grant of the lease's namespace minted now on
//!   the live view (this instance admitted now, the namespace `Active`; else concealed); the lease's requester (the
//!   start's verified caller) the record's `requested_by` (else concealed); storage's development switch (off:
//!   concealed); `repository_get`'s own authorization as that requester at its verified state generation over the
//!   record's own Destination and repository (the #2308 owner check, so a revoked requester stops the stage; the
//!   owner's `s3:GetObject` decision; the kernel's backup read mint, whose context names the requester, so audit
//!   attributes the read to it), each refusal its code (`ERR_CONCEALED_NOT_FOUND`, `AUZ_DENIED`, `AUZ_POLICY_CHANGED`,
//!   or the retryable `AUZ_DEPENDENCY_UNAVAILABLE` / `MD_QUORUM_UNAVAILABLE`), never `Ok(None)`; then the read, at
//!   most `min(max, PART_READ_MAX)` (960 KiB) bytes, the management route's 256 KiB bound untouched. `Ok(None)` is only
//!   an object the authorized repository does not hold. The authorization runs on the runtime and the read after it,
//!   on the session thread (the exec read blocks on the runtime itself). Before every `StageMetadata` batch,
//!   [`requester_current`] re-checks the requester (nv-stx7's ruling: CP-019's owner read of the restore, no
//!   repository read; the cached part stays). A build without `backup-loopback` (no backup read mint) answers every
//!   read and re-check `ERR_FEATURE_PLANNED`.

use nv_stx_backup::restore::StageFence;
use nv_stx_backup::restore_stage::CompleteReport;
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_cp_019_tikv_metadata::restore_stage::{
    ACTION_RESTORES_STAGE, RecordFill, StageWritten, StagedFacts, StagingFailedFacts,
};
use nv_stx_cp_019_tikv_metadata::restore_verify::{NoTrueUp, VerifiedFacts};
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_encoded_store::store::{RecordWrite, Representation};
use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_metadata::authority::RecordDirectoryKey;
use nv_stx_metadata::authority::{MdError, OutboxEventDraft};
use nv_stx_metadata::records::record_directory::RecordDirectoryEntry;
use nv_stx_metadata::records::restore::RestoreRecord;
use nv_stx_telemetry::audit::proto::{self, audit_details::Details, audit_outcome::Outcome};
use nv_stx_types::id::ClusterId;
use nv_stx_types::id::{RecordId, SecurityDomainId, StagingLeaseId};
use nv_stx_types::scope::NamespaceScope;

#[cfg(feature = "backup-loopback")]
use nv_stx_backup::restore_stage::PART_READ_MAX;
#[cfg(feature = "backup-loopback")]
use nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders;
#[cfg(feature = "backup-loopback")]
use nv_stx_errors::Deadline;
#[cfg(feature = "backup-loopback")]
use nv_stx_types::id::RepositoryId;

use super::{FailStep, RestoredCopy, RestoredRecord, StageLease, StagePort, Verification};
use crate::exec::source::ExecSource;
use crate::recovery_methods::BlockingWriter;
use crate::recovery_methods::port::{AuditAt, kernel_audit};
#[cfg(feature = "backup-loopback")]
use crate::scc_metadata::repository_get::{
    Authorized, Deps, GetInput, RepositoryRead, authorize, read_at_most, store_code,
};

/// The product stage port: the writer's CP-019 handles, the exec source's `cp019-token-root` ring and (a
/// `backup-loopback` build) the restore read path's handles.
pub(crate) struct ProductStages<S, G, X> {
    pub(crate) writer: BlockingWriter<S, G>,
    pub(crate) source: X,
    #[cfg(feature = "backup-loopback")]
    pub(crate) reads: RestoreReads,
}

/// The restore read path's handles: the exec server's repository read and the host's admitted authorization providers
/// (none: a namespace that selects one is refused, never decided by a default).
#[cfg(feature = "backup-loopback")]
pub(crate) struct RestoreReads {
    pub(crate) reader: std::sync::Arc<dyn RepositoryRead>,
    pub(crate) authz: Option<AuthzProviders>,
}

/// How long one restore part read's context lives.
#[cfg(feature = "backup-loopback")]
const PART_READ_CALL: std::time::Duration = std::time::Duration::from_secs(10);

/// One restore part read on the session thread (module docs "The restore read path"): `key` of `record`'s repository
/// for `lease`'s restore, at most `min(max, PART_READ_MAX)` bytes. The live view (`live`) and the authorization over
/// `deps` run on `rt`; the read through `reader` runs AFTER that `block_on` returns, never inside it (the exec read
/// blocks on the runtime itself, as `repository.get`'s and the restore planner's reads do). `Ok(None)` only when the
/// authorized repository holds no such object.
///
/// # Errors
/// Every refusal as its code, nothing read after it: `ERR_CONCEALED_NOT_FOUND` (no grant, another requester,
/// development off, another namespace's Destination or repository, a revoked or stale requester, a refused admission),
/// `AUZ_DENIED`, `AUZ_POLICY_CHANGED`, the retryable `AUZ_DEPENDENCY_UNAVAILABLE` / `MD_QUORUM_UNAVAILABLE`, the live
/// view's own code, the read's own (`ERR_LIMIT_EXCEEDED` over the cap, `IO_NOT_RELEASED`, `ERR_NOT_AVAILABLE`);
/// `ERR_INTERNAL` for a malformed record.
#[cfg(feature = "backup-loopback")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_read<S, G, L, F>(
    rt: &tokio::runtime::Handle,
    live: F,
    deps: &Deps<'_, S, G>,
    reader: &dyn RepositoryRead,
    lease: &StageLease,
    record: &RestoreRecord,
    key: &str,
    max: usize,
    request_id: nv_stx_types::id::RequestId,
) -> Result<Option<Vec<u8>>, ErrorCode>
where
    S: PolicyStateStore,
    G: GuardStandIns,
    L: nv_stx_kernel::authority::LiveAuthority,
    F: core::future::Future<Output = Result<L, ErrorCode>>,
{
    let authorized = rt.block_on(async {
        let live = live.await?;
        restore_authorize(deps, &live, lease, record, key, request_id).await
    })?;
    // the exec read blocks on the runtime itself: outside the block_on above (a nested one panics)
    // SEAM-24 INV-BAK-07: the restore read path's own cap, whatever the caller asks; never the route's 256 KiB
    match read_at_most(reader, authorized, max.min(PART_READ_MAX)) {
        Ok(b) => Ok(Some(b)),
        Err(c) if c == nv_stx_errors::io::IO_NOT_FOUND => Ok(None),
        Err(c) => Err(c),
    }
}

/// The requester's own check (module docs "The restore read path"): the lease's requester the record's
/// `requested_by`, else concealed. (S4.18 T4-3f-2b commit C) A restart resume's principal comes only from the kernel's
/// resume context, for this restore and `operation` (a RestoreStage read or a staging write), never from elsewhere.
#[cfg(feature = "backup-loopback")]
fn requester_of(
    lease: &StageLease,
    record: &RestoreRecord,
    operation: nv_stx_types::context::OperationCode,
) -> Result<super::StageRequester, ErrorCode> {
    let mut requester = lease.requester.clone();
    if let Some(r) = requester.resumed.as_ref() {
        // SEAM-14 INV-AUZ-62: (nv-stx7's Q-S14-2 (1)) the resume context only for its own restore and use
        let principal = r
            .context
            .as_ref()
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?
            .requester_for(&lease.restore, operation)
            .map_err(|_| {
                tracing::warn!(
                    restore = %lease.restore.to_text(),
                    "recovery: the restore's resume context does not stand for this use; refused"
                );
                err::ERR_CONCEALED_NOT_FOUND
            })?;
        requester.principal = principal;
    }
    // SEAM-14 INV-AUZ-62: the restore's own requester, never storage's service identity nor another principal
    if record.requested_by.as_slice() != requester.principal.principal.as_bytes().as_slice() {
        tracing::warn!(
            restore = %lease.restore.to_text(),
            "recovery: the restore's requester is not the record's; refused"
        );
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    Ok(requester)
}

/// (nv-stx7's ruling, review MED-1) The requester re-check before every `StageMetadata` batch: the lease's requester the
/// record's, then CP-019's owner read of the restore in one snapshot (the #2308 owner check at the session's verified
/// state generation, then the restore's own row under its namespace's key); no repository read.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for another requester or a failed owner read (a revoked, suspended or moved requester, a
/// restore no longer under the namespace); `AUZ_DEPENDENCY_UNAVAILABLE` / `MD_QUORUM_UNAVAILABLE` (retryable) when the
/// store did not answer.
#[cfg(feature = "backup-loopback")]
pub(crate) async fn requester_current<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    lease: &StageLease,
    record: &RestoreRecord,
) -> Result<(), ErrorCode> {
    // (commit C) a staging write's re-check: the resume operation stands for it
    let requester = requester_of(lease, record, nv_stx_kernel::authority::op::RESTORE_RESUME)?;
    let ask = nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::RestoreAsk {
        scope: lease.scope,
        principal: requester.principal.principal,
        principal_state_generation: requester.state_generation,
        restore: lease.restore,
    };
    // SEAM-14 INV-AUZ-30 OD-AUZ-07: a revocation reaches the staging at its next batch
    match nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_restore(store, stand_ins, &ask)
        .await
    {
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            tracing::warn!(
                restore = %lease.restore.to_text(),
                "recovery: the restore's requester no longer reads it; the batch was refused"
            );
            Err(err::ERR_CONCEALED_NOT_FOUND)
        }
        Err(e) => Err(store_code(&e)),
    }
}

/// Steps 1-4 of the restore read (module docs): the grant, the requester, the development switch and
/// `repository_get`'s authorization, giving the read its minted context.
#[cfg(feature = "backup-loopback")]
async fn restore_authorize<S: PolicyStateStore, G: GuardStandIns>(
    deps: &Deps<'_, S, G>,
    live: &dyn nv_stx_kernel::authority::LiveAuthority,
    lease: &StageLease,
    record: &RestoreRecord,
    key: &str,
    request_id: nv_stx_types::id::RequestId,
) -> Result<Authorized, ErrorCode> {
    // SEAM-14 INV-AUZ-34: under the restore's grant, minted now: an instance no longer admitted, or a namespace no
    // longer Active, reads nothing
    let _grant = crate::recovery_methods::port::policy_grant(live, deps.local, lease.scope)?;
    // (commit C) a RestoreStage read: the backup read mint's GetObject
    let requester = requester_of(lease, record, nv_stx_kernel::authority::op::GET_OBJECT)?;
    // nv-stx 4 + SEAM-19 INV-DEP-14 (F1): storage's own development switch, read for this read; off is concealed
    if !deps.development {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    let dest_id = <[u8; 16]>::try_from(record.dest_id.as_slice()).map_err(|_| err::ERR_INTERNAL)?;
    let repository = <[u8; 16]>::try_from(record.repository_id.as_slice())
        .ok()
        .and_then(|b| RepositoryId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let input = GetInput::for_restore(
        lease.scope,
        requester.principal,
        requester.state_generation,
        dest_id,
        repository,
        key.to_owned(),
        request_id,
    );
    let deadline = Deadline::after(std::time::Instant::now(), PART_READ_CALL);
    authorize(deps, &input, deadline).await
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

/// (d2) The `bak.restore.verified` row of `f` (T4-3b's kind 0x00090010) in `ns`: the restored totals summed over its
/// per-bucket levels (the levels themselves stay in the RestoreRecord).
///
/// # Errors
/// `ERR_INTERNAL` when the codec refuses the event or a total overflows: nothing commits.
pub(crate) fn verified_draft(
    at: &AuditAt,
    ns: NamespaceScope,
    f: &VerifiedFacts,
) -> Result<OutboxEventDraft, MdError> {
    let overflow = || NvStxError::builder(err::ERR_INTERNAL).build();
    let (versions, bytes) = f
        .levels
        .iter()
        .try_fold((0u64, 0u64), |(v, b), l| {
            Some((
                v.checked_add(l.versions)?,
                b.checked_add(l.logical_total_bytes)?,
            ))
        })
        .ok_or_else(overflow)?;
    // SEAM-24 INV-BAK-10: identifiers and numbers only
    kernel_audit(
        at,
        ns,
        nv_stx_telemetry::audit::kinds::BAK_RESTORE_VERIFIED,
        ("restore", f.restore.as_bytes()),
        ACTION_RESTORES_STAGE,
        Outcome::Succeeded(proto::Succeeded {}),
        Details::BakRestoreVerified(proto::BakRestoreVerified {
            restore_id: f.restore.as_bytes().to_vec(),
            policy_id: f.policy.as_bytes().to_vec(),
            stage_generation: f.stage_generation.get(),
            plan_digest: f.plan_digest.to_vec(),
            rows: f.rows,
            buckets: u32::try_from(f.levels.len()).map_err(|_| overflow())?,
            versions,
            logical_total_bytes: bytes,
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

/// (S4.18 T4-3f-2b commit C; nv-stx3's SEAM-18 ruling) The one `bak.restore.resumed` row (0x00090012) of `restore` at
/// `generation`, found in `state` (4 Staging, 5 Staged) in `ns`: cause 1 (a restart re-drive) with no code, actor its
/// requester `by` (never storage); or cause 2 (past its TTL) with the registered `code`, a system actor (`by` `None`),
/// outcome failed with the code. Identifiers and numbers only.
///
/// # Errors
/// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
pub(crate) fn resumed_draft(
    at: &AuditAt,
    ns: NamespaceScope,
    (restore, generation, state): (&nv_stx_types::id::RestoreId, u64, u32),
    cause: u32,
    code: &str,
    by: Option<nv_stx_types::id::PrincipalId>,
) -> Result<OutboxEventDraft, MdError> {
    let outcome = if code.is_empty() {
        Outcome::Succeeded(proto::Succeeded {})
    } else {
        Outcome::Failed(proto::Failed {
            error_code: code.to_owned(),
        })
    };
    // SEAM-24 INV-BAK-10: identifiers, numbers and the registered code only; the cause never in the envelope's reason
    crate::recovery_methods::port::audit_by(
        at,
        ns,
        nv_stx_telemetry::audit::kinds::BAK_RESTORE_RESUMED,
        ("restore", restore.as_bytes()),
        ACTION_RESTORES_STAGE,
        outcome,
        Details::BakRestoreResumed(proto::BakRestoreResumed {
            common: Some(proto::MgtCommon {
                origin: proto::MgtOrigin::HttpCluster as i32,
                operation_name: OPERATION_RESTORES_STAGE.into(),
                route_registry_version: u32::from(
                    nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                ),
                accepted_async: true,
            }),
            restore_id: restore.as_bytes().to_vec(),
            stage_generation: generation,
            state,
            cause,
            code: code.to_owned(),
        }),
        by,
    )
}

/// (S4.18 T4-3f-2b commit C) `lease`'s owed cause-1 row, when it is a restart resume whose row no step has committed.
///
/// # Errors
/// As [`resumed_draft`].
fn owed_resumed(lease: &StageLease, at: &AuditAt) -> Result<Option<OutboxEventDraft>, MdError> {
    let Some(r) = lease.requester.resumed.as_ref() else {
        return Ok(None);
    };
    if !r.pending.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(None);
    }
    resumed_draft(
        at,
        lease.scope,
        (&lease.restore, lease.generation.get(), r.state),
        nv_stx_telemetry::audit::proto::BAK_RESUME_CAUSE_RESTART_REDRIVE,
        "",
        // SEAM-14 INV-AUZ-62: (nv-stx3's ruling) the re-drive is the requester's act, never storage's
        Some(lease.requester.principal.principal),
    )
    .map(Some)
}

/// (S4.18 T4-3f-2b commit C) Marks `lease`'s owed row committed, once a step that carried it wrote.
fn resumed_written(lease: &StageLease, carried: bool) {
    if carried && let Some(r) = lease.requester.resumed.as_ref() {
        r.pending.store(false, std::sync::atomic::Ordering::Release);
    }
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

    #[cfg(feature = "backup-loopback")]
    fn read_object(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
        key: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        use nv_stx_kernel::ids::{self, Storage};
        let w = &self.writer.writer;
        let request_id = ids::mint::<Storage, nv_stx_types::id::RequestKind>(
            &mut crate::exec::entropy::OsEntropy::new(),
        )
        .map_err(|_| err::ERR_INTERNAL)?;
        let (store, stand_ins) = w.reads.policy_state();
        let deps = Deps {
            store,
            stand_ins,
            providers: self.reads.authz.as_ref(),
            local: &w.service,
            // SEAM-13 INV-ID-09: this instance's admission now; expired, revoked or invalid: the kernel refuses the mint
            admission: w.admitted.admitted_now().ok(),
            development: w.development.on(),
        };
        let live = async {
            w.reads
                .recovery_live(w.service, &*w.admitted, lease.scope, &[])
                .await
                .map_err(|f| f.error.code())
        };
        restore_read(
            &self.writer.rt,
            live,
            &deps,
            self.reads.reader.as_ref(),
            lease,
            record,
            key,
            max,
            request_id,
        )
    }

    #[cfg(feature = "backup-loopback")]
    fn requester_current(
        &self,
        lease: &StageLease,
        record: &RestoreRecord,
    ) -> Result<(), ErrorCode> {
        let (store, stand_ins) = self.writer.writer.reads.policy_state();
        self.writer
            .rt
            .block_on(requester_current(store, stand_ins, lease, record))
    }

    #[cfg(not(feature = "backup-loopback"))]
    fn requester_current(&self, _: &StageLease, _: &RestoreRecord) -> Result<(), ErrorCode> {
        // no restore read path in this build, so no requester is ever checked as current
        Err(err::ERR_FEATURE_PLANNED)
    }

    #[cfg(not(feature = "backup-loopback"))]
    fn read_object(
        &self,
        lease: &StageLease,
        _record: &RestoreRecord,
        key: &str,
        _max: usize,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        // the backup read mint is a backup-loopback build's only (check-layers): no restore read here, and never one as
        // storage's own service identity
        tracing::warn!(
            restore = %lease.restore.to_text(),
            key,
            "recovery: no restore read path in this build; refused"
        );
        Err(err::ERR_FEATURE_PLANNED)
    }

    fn stage(
        &self,
        lease: &StageLease,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
        fills: &[RecordFill],
    ) -> Result<StageWritten, ErrorCode> {
        let w = &self.writer.writer;
        self.writer.rt.block_on(async {
            let (scope, at) = w.restore_stage_scope(lease.scope, lease.restore).await?;
            let owed = owed_resumed(lease, &at).map_err(|e| code(&e))?;
            let carried = owed.is_some();
            // (T4-3f-2a) a batch without a record row has no fill; CP-019 refuses a 0x22 row without one
            // SEAM-18 INV-TEL-02: (commit C) a resume's row commits with its first resumed step that writes
            let written = w
                .meta
                .authority()
                .restore_stage_batch_with_records(&scope, fence, index, frames, fills, owed)
                .await
                .map_err(|e| code(&e))?;
            resumed_written(lease, carried && !written.replayed);
            Ok(written)
        })
    }

    fn live_records(
        &self,
        lease: &StageLease,
        keys: &[RecordDirectoryKey],
    ) -> Result<Vec<Option<RecordDirectoryEntry>>, ErrorCode> {
        let w = &self.writer.writer;
        self.writer.rt.block_on(async {
            let (scope, _) = w.restore_stage_scope(lease.scope, lease.restore).await?;
            w.meta
                .authority()
                .restore_live_records(&scope, keys)
                .await
                .map_err(|e| code(&e))
        })
    }

    fn renew_record_lease(&self, record_lease: StagingLeaseId) {
        self.writer
            .writer
            .reclaim
            .live()
            .renew_restore(record_lease);
    }

    fn restore_records(
        &self,
        lease: &StageLease,
        record_lease: StagingLeaseId,
        records: &[RestoredRecord<'_>],
    ) -> Result<Vec<RestoredCopy>, ErrorCode> {
        let w = &self.writer.writer;
        let Some(data) = w.data.get() else {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let writes = records
            .iter()
            .map(|r| {
                let h = r.header;
                Ok(RecordWrite {
                    record_id: RecordId::from_bytes(h.record_id).map_err(|_| err::ERR_INTERNAL)?,
                    kind: h.kind,
                    security_domain: SecurityDomainId::from_bytes(h.security_domain)
                        .map_err(|_| err::ERR_INTERNAL)?,
                    representation: Representation::of(h),
                    logical_length: h.logical_length,
                    payload: r.payload,
                    tlvs: &h.tlvs,
                    staging_lease: record_lease,
                })
            })
            .collect::<Result<Vec<_>, ErrorCode>>()?;
        // SEAM-05 INV-IO-23: (Q-S05-1) the copies are held for the call and guarded by the renewed lease after it
        let live = w.reclaim.live();
        live.renew_restore(record_lease);
        let _hold = live.hold(record_lease);
        let written =
            self.writer
                .rt
                .block_on(data.write_restored(&lease.scope, record_lease, &writes))?;
        written
            .into_iter()
            .map(|c| {
                // SEAM-05 INV-IO-16: (Q-S05-2) placed from its receipt by PUT's own rule, at the node's current
                // placement generation (FIRST until TOP records exist, as every PUT of this node)
                let placement = nv_stx_object_io::pipeline::publication::placement(
                    &c.receipt,
                    nv_stx_types::generation::PlacementGeneration::FIRST.get(),
                )
                .map_err(|e| e.code())?;
                Ok(RestoredCopy {
                    record_id: *c.receipt.record_id.as_bytes(),
                    image: c.image,
                    placements: vec![placement],
                })
            })
            .collect()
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
            let owed = owed_resumed(lease, &at).map_err(|e| code(&e))?;
            let carried = owed.is_some();
            let written = w
                .meta
                .authority()
                .restore_complete_stage(
                    &scope,
                    fence,
                    report,
                    |f: &StagedFacts| staged_draft(&at, ns, f),
                    owed,
                )
                .await
                .map_err(|e| code(&e))?;
            resumed_written(lease, carried && !written.replayed);
            Ok(written)
        })
    }

    fn verify(&self, lease: &StageLease, fence: &StageFence) -> Result<Verification, ErrorCode> {
        let w = &self.writer.writer;
        let ns = lease.scope;
        self.writer.rt.block_on(async {
            let (scope, at) = w.restore_stage_scope(ns, lease.restore).await?;
            let owed = owed_resumed(lease, &at).map_err(|e| code(&e))?;
            let carried = owed.is_some();
            // no V7 true-up yet: T4-3e passes its hook in place of NoTrueUp, which writes nothing
            let v = w
                .meta
                .authority()
                .restore_verify_stage_resumed(
                    &scope,
                    fence,
                    &NoTrueUp,
                    |f: &VerifiedFacts| verified_draft(&at, ns, f),
                    |f: &StagingFailedFacts| stage_failed_draft(&at, ns, f, FailStep::Verify),
                    owed,
                )
                .await
                .map_err(|e| code(&e))?;
            resumed_written(lease, carried && !v.written.replayed);
            Ok(Verification {
                state: v.written.state,
                refused: v.refused.map(super::stage_code),
            })
        })
    }

    fn staged_records(&self, lease: &StageLease) -> Result<Vec<RecordDirectoryEntry>, ErrorCode> {
        let w = &self.writer.writer;
        self.writer.rt.block_on(async {
            let (scope, _) = w.restore_stage_scope(lease.scope, lease.restore).await?;
            w.meta
                .authority()
                .restore_staged_records(&scope)
                .await
                .map_err(|e| code(&e))
        })
    }

    fn read_restored(
        &self,
        lease: &StageLease,
        row: &RecordDirectoryEntry,
    ) -> Result<Vec<u8>, ErrorCode> {
        let w = &self.writer.writer;
        let Some(data) = w.data.get() else {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        // SEAM-05 INV-IO-23: a read only; the copy stays held by the restore's record lease
        self.writer
            .rt
            .block_on(data.read_restored(&lease.scope, row))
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
            let owed = owed_resumed(lease, &at).map_err(|e| code(&e))?;
            let carried = owed.is_some();
            w.meta
                .authority()
                .restore_fail_staging(
                    &scope,
                    fence,
                    name,
                    |f: &StagingFailedFacts| stage_failed_draft(&at, ns, f, step),
                    owed,
                )
                .await
                .map_err(|e| code(&e))?;
            resumed_written(lease, carried);
            Ok(())
        })
    }

    fn node(&self) -> Option<[u8; 16]> {
        // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) this node's admitted NodeId (the exec host's ServiceIdentity issuer, the
        // node its kernel mints the restore grants as), never config text or a record
        let node = self.writer.writer.node;
        (node != [0; 16]).then_some(node)
    }

    fn restart_namespaces(&self) -> Vec<NamespaceScope> {
        self.writer
            .writer
            .data
            .get()
            .map(|d| d.namespaces())
            .unwrap_or_default()
    }

    fn open_staging(&self, ns: NamespaceScope) -> Result<Option<RestoreRecord>, ErrorCode> {
        let w = &self.writer.writer;
        self.writer.rt.block_on(async {
            // SEAM-03 INV-MD-02: storage's own RestoreAdmin scope (no actor), never the resume context
            let scope = w.restore_admin_scope(ns).await?;
            w.meta
                .authority()
                .restore_open_staging(&scope)
                .await
                .map_err(|e| code(&e))
        })
    }

    #[cfg(feature = "backup-loopback")]
    fn resume(
        &self,
        ns: NamespaceScope,
        restore: nv_stx_types::id::RestoreId,
        record: &RestoreRecord,
        pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<super::StageRequester, ErrorCode> {
        resume_product(self, ns, restore, record, pending)
    }

    fn fail_at_restart(
        &self,
        ns: NamespaceScope,
        fence: &StageFence,
        why: super::RestartFail,
    ) -> Result<(), ErrorCode> {
        let w = &self.writer.writer;
        let past_ttl = nv_stx_errors::bak::BAK_RESTORE_STATE_CONFLICT;
        let failure = match why {
            super::RestartFail::PastTtl(_) => past_ttl,
            super::RestartFail::Refused(c) => c,
        };
        let name = failure.name().ok_or(err::ERR_INTERNAL)?;
        self.writer.rt.block_on(async {
            // SEAM-24 INV-BAK-12: (the SEAM-24 owner's ruling (A)) storage's own RestoreStage scope from its grant on
            // the live view: never the resume context, and no RestoreStage read
            let (scope, at) = w.restore_stage_scope(ns, fence.restore).await?;
            w.meta
                .authority()
                .restore_fail_staging(
                    &scope,
                    fence,
                    name,
                    |f: &StagingFailedFacts| match why {
                        // cause 2: the system's act, in the Failed transition's batch (nv-stx3's ruling)
                        super::RestartFail::PastTtl(state) => resumed_draft(
                            &at,
                            ns,
                            (&f.restore, f.stage_generation.get(), state),
                            nv_stx_telemetry::audit::proto::BAK_RESUME_CAUSE_RESTART_PAST_TTL,
                            &f.code,
                            None,
                        ),
                        super::RestartFail::Refused(_) => {
                            stage_failed_draft(&at, ns, f, FailStep::Stage)
                        }
                    },
                    None,
                )
                .await
                .map(|_| ())
                .map_err(|e| code(&e))
        })
    }
}

/// (S4.18 T4-3f-2b commit C) The product resume ([`StagePort::resume`]): this instance admitted now (else transient,
/// nothing failed), then [`resume_authorize`] on the runtime with the recovery live view.
#[cfg(feature = "backup-loopback")]
fn resume_product<S, G, X>(
    port: &ProductStages<S, G, X>,
    ns: NamespaceScope,
    restore: nv_stx_types::id::RestoreId,
    record: &RestoreRecord,
    pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<super::StageRequester, ErrorCode>
where
    S: PolicyStateStore + Send + Sync,
    G: GuardStandIns + Send + Sync,
    X: ExecSource,
{
    use nv_stx_kernel::ids::{self, Storage};
    let w = &port.writer.writer;
    let cluster = w.cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-13 INV-ID-09: an instance not admitted now resumes nothing, and fails nothing for it (transient)
    let admission = w
        .admitted
        .admitted_now()
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
    let request_id = ids::mint::<Storage, nv_stx_types::id::RequestKind>(
        &mut crate::exec::entropy::OsEntropy::new(),
    )
    .map_err(|_| err::ERR_INTERNAL)?;
    let (store, stand_ins) = w.reads.policy_state();
    let deps = Deps {
        store,
        stand_ins,
        providers: port.reads.authz.as_ref(),
        local: &w.service,
        admission: Some(admission),
        development: w.development.on(),
    };
    port.writer.rt.block_on(resume_authorize(
        &deps,
        async {
            w.reads
                .recovery_live(w.service, &*w.admitted, ns, &[])
                .await
                .map_err(|f| f.error.code())
        },
        cluster,
        ns,
        restore,
        record,
        pending,
        request_id,
    ))
}

/// (S4.18 T4-3f-2b commit C; SEAM-14 owner nv-stx7's Q-S14-2 (1), (2)) The resume's authorization, in this order, each
/// refusal before anything after it: CP-019's guard read of the current authority in one snapshot
/// (`read_restore_resume`: the requester Active at its current state generation, the tenant's root, an Active member
/// by its namespace PrincipalMirror, the record its requester's; else concealed, for good); the live view; the
/// kernel's resume mint, bound to the restore, its namespace and the stored `requested_by` (never storage's identity);
/// then the restore read path's own authorization of the seal's key as the resumed requester, exactly as a live
/// request's (the RestoreStage grant minted now, the owner's `s3:GetObject` decision accepted at the live policy
/// generation), with no repository read. The requester carries the state found.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` or `AUZ_DENIED` for good (the restore fails closed); `ERR_DEPENDENCY_UNAVAILABLE`,
/// `AUZ_DEPENDENCY_UNAVAILABLE`, `MD_QUORUM_UNAVAILABLE` or the live view's code when transient; `ERR_INTERNAL` for a
/// malformed record.
#[cfg(feature = "backup-loopback")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resume_authorize<S, G, L, F>(
    deps: &Deps<'_, S, G>,
    live: F,
    cluster: nv_stx_types::id::ClusterId,
    ns: NamespaceScope,
    restore: nv_stx_types::id::RestoreId,
    record: &RestoreRecord,
    pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    request_id: nv_stx_types::id::RequestId,
) -> Result<super::StageRequester, ErrorCode>
where
    S: PolicyStateStore,
    G: GuardStandIns,
    L: nv_stx_kernel::authority::LiveAuthority,
    F: core::future::Future<Output = Result<L, ErrorCode>>,
{
    use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{
        RestoreResumeAsk, read_restore_resume,
    };
    use nv_stx_kernel::authority::{
        RESTORE_RESUME_MAX_DEADLINE, RestoreResumeAuthority, ResumeMirrorFacts,
        mint_restore_resume_context, op,
    };
    use nv_stx_metadata::lb_adapter::MembershipFact;
    let requested_by = <[u8; 16]>::try_from(record.requested_by.as_slice())
        .ok()
        .and_then(|b| nv_stx_types::id::PrincipalId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let state = u32::try_from(record.state).map_err(|_| err::ERR_INTERNAL)?;
    let generation =
        core::num::NonZeroU64::new(record.stage_generation).ok_or(err::ERR_INTERNAL)?;
    // SEAM-14 INV-AUZ-30: (Q-S14-2 (2)) the current authority, read now, never the start's session
    let view = read_restore_resume(
        deps.store,
        deps.stand_ins,
        &RestoreResumeAsk {
            scope: ns,
            principal: requested_by,
            restore,
        },
    )
    .await
    .map_err(|e| store_code(&e))?
    .ok_or_else(|| {
        tracing::warn!(
            restore = %restore.to_text(),
            "recovery: the restore's requester no longer stands at its current generations; not resumed"
        );
        err::ERR_CONCEALED_NOT_FOUND
    })?;
    let live = live.await?;
    // SEAM-14 INV-AUZ-62: (Q-S14-2 (1)) the kernel's narrow resume mint: this restore, as its stored requester
    let context = mint_restore_resume_context(
        &live,
        deps.local,
        RestoreResumeAuthority {
            scope: ns,
            cluster,
            restore,
            requested_by,
            mirror: ResumeMirrorFacts {
                kind: view.facts.kind,
                home: view.facts.home,
                active: view.facts.membership == MembershipFact::Active,
            },
        },
        request_id,
        Deadline::after(std::time::Instant::now(), RESTORE_RESUME_MAX_DEADLINE),
    )
    .map_err(|e| match e {
        nv_stx_types::DomainError::StaleGeneration => err::ERR_DEPENDENCY_UNAVAILABLE,
        _ => err::ERR_CONCEALED_NOT_FOUND,
    })?;
    let principal = context
        .requester_for(&restore, op::RESTORE_RESUME)
        .map_err(|_| err::ERR_CONCEALED_NOT_FOUND)?;
    let requester = super::StageRequester {
        principal,
        state_generation: view.state_generation,
        resumed: Some(std::sync::Arc::new(super::Resumed {
            context: Some(context),
            state,
            pending,
        })),
    };
    // SEAM-14 INV-AUZ-21: (Q-S14-2 (2)) the RestoreStage grant and the policy at their current generations, decided
    // exactly as a live request's read of the restore's first object (its seal); nothing is read
    let probe = StageLease {
        scope: ns,
        restore,
        generation,
        requester: requester.clone(),
        session: None,
        held: std::sync::Arc::default(),
        live_until: None,
    };
    let seal = nv_stx_backup::verify::seal_key(view.record.resolved_seq);
    restore_authorize(deps, &live, &probe, &view.record, &seal, request_id).await?;
    Ok(requester)
}
