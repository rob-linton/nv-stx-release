//! S4.18 T4-3f-2b commit C: the restart resume mint (SEAM-14 owner nv-stx7's Q-S14-2, binding; kernel feature
//! `backup-read-mint`, enabled only by nv-stx-storage's `backup-loopback`, called only from its stage product,
//! `src/recovery_methods/stage/product.rs`). After a storage restart the restore start's verified caller is gone (it
//! lived in memory only); a Staging or Staged restore is resumed under this context instead, bound to the restore's ID,
//! its namespace and the RestoreRecord's stored `requested_by`. Shaped as the S6r repair mints
//! ([`super::mint_scrub_open_context`]): every authority value comes from the live view or this instance's own
//! admission; the caller names, never grants.
//!
//! 1. (Q-S14-2 (1)) The deadline is bounded by [`RESTORE_RESUME_MAX_DEADLINE`] (one resumed dispatch, never a standing
//!    context) and not passed.
//! 2. This is a storage instance admitted now (`ScopeMismatch`, or `StaleGeneration` for another admission).
//! 3. The namespace is active in the live view.
//! 4. (Q-S14-2 (2)) The requester's PrincipalMirror facts, read by the caller now: an Active member, homed in the
//!    scope's tenant, of a kind that may own a restore (never a node, a service identity, an extension job or a backup
//!    writer, INV-AUZ-13), and never this instance's own identity (the resume never carries storage's service identity).
//!
//! The principal is `requested_by` at principal level only: no credential is presented after a restart, so its
//! credential reference is the principal itself at generation 1 (as the backup writer's, which also holds none); its
//! revocation points are the caller's guard read at current generations and the per-batch re-check, never a credential.
//! The context carries [`op::RESTORE_RESUME`] (0x7F06), access `Read`, no bucket, endpoint, object, range, writer fence
//! or placement pin. It is sealed in [`RestoreResumeContext`]: the principal leaves it only through
//! [`RestoreResumeContext::requester_for`], for this restore and one of [`RESTORE_RESUME_USES`]. Its only minter:
//! `mint_request_context` and `revalidate` refuse `RESTORE_RESUME`.

use std::sync::Arc;

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, FencingRef, OperationCode, RequestContext, RequestContextParts,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, RequestId, RestoreId};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::scope::NamespaceScope;

use super::{LiveAuthority, LocalService, SEAL, op, storage_admitted_now};

/// The longest deadline a resume context may carry: one resumed `StageRestore` dispatch (the stage lease's 300 s);
/// every later dispatch of the same restore mints again after its guard read.
pub const RESTORE_RESUME_MAX_DEADLINE: core::time::Duration = core::time::Duration::from_secs(300);

/// The operations a resume context may stand for (Q-S14-2 (1)): the restore's RestoreStage repository reads (the
/// backup read mint's `GET_OBJECT`) and its own staging writes (the per-batch requester re-check names the resume op).
pub const RESTORE_RESUME_USES: [OperationCode; 2] = [op::GET_OBJECT, op::RESTORE_RESUME];

/// The requester's namespace PrincipalMirror facts, read by the caller now (Q-S14-2 (2)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeMirrorFacts {
    /// Its kind.
    pub kind: PrincipalKind,
    /// Its home.
    pub home: PrincipalHome,
    /// Whether the principal and its membership in the namespace are both `Active`.
    pub active: bool,
}

/// What one resume names: the namespace, this instance's cluster, the restore, the record's stored `requested_by`
/// and its mirror facts read now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreResumeAuthority {
    /// The namespace whose open RestoreHead names the restore.
    pub scope: NamespaceScope,
    /// This instance's admitted cluster: the authority the requester acts under.
    pub cluster: ClusterId,
    /// The restore.
    pub restore: RestoreId,
    /// The RestoreRecord's `requested_by` (field 21).
    pub requested_by: PrincipalId,
    /// Its PrincipalMirror facts now.
    pub mirror: ResumeMirrorFacts,
}

/// A minted resume context (module docs): sealed, no constructor outside this module, no `Clone`.
#[derive(Debug)]
pub struct RestoreResumeContext {
    ctx: Arc<RequestContext>,
    restore: RestoreId,
}

impl RestoreResumeContext {
    /// The restore it is bound to.
    #[must_use]
    pub const fn restore(&self) -> RestoreId {
        self.restore
    }

    /// The namespace it is bound to.
    #[must_use]
    pub fn scope(&self) -> NamespaceScope {
        *self.ctx.scope()
    }

    /// The requester's principal for `operation` of `restore`.
    ///
    /// # Errors
    /// `ScopeMismatch` (concealed) for another restore, an operation outside [`RESTORE_RESUME_USES`], or a context past
    /// its deadline.
    // SEAM-14 INV-AUZ-62: (nv-stx7's Q-S14-2 (1)) only this restore's RestoreStage reads and staging writes
    pub fn requester_for(
        &self,
        restore: &RestoreId,
        operation: OperationCode,
    ) -> Result<PrincipalContext, DomainError> {
        if *restore != self.restore
            || self.ctx.operation() != op::RESTORE_RESUME
            || !RESTORE_RESUME_USES.contains(&operation)
            || self.ctx.deadline().expired(std::time::Instant::now())
        {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(*self.ctx.principal())
    }

    /// The context itself (tests and audit attribution).
    #[must_use]
    pub fn context(&self) -> &RequestContext {
        &self.ctx
    }
}

/// Mints the context a restart resumes `resume.restore` under (module docs).
///
/// # Errors
/// - `ScopeMismatch` (concealed): a deadline past its bound or passed; not an admitted storage instance; the namespace
///   unknown to the live view or not `Active`; an inactive requester, one homed elsewhere or of a kind that owns no
///   restore, or this instance's own identity.
/// - `StaleGeneration`: this instance's admission is not the live one.
///
/// Each refusal is logged (`tracing::warn!` with the namespace and the restore, never a principal's secret).
// SEAM-02 INV-DM-09: a resume context takes its authority from the live view and the guard read only
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
pub fn mint_restore_resume_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    resume: RestoreResumeAuthority,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<RestoreResumeContext, DomainError> {
    let minted = resume_context(live, local, resume, request_id, deadline);
    if let Err(e) = &minted {
        tracing::warn!(
            namespace = ?resume.scope.namespace,
            restore = %resume.restore.to_text(),
            error = ?e,
            "kernel: restore resume context refused"
        );
    }
    minted
}

fn resume_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    resume: RestoreResumeAuthority,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<RestoreResumeContext, DomainError> {
    // SEAM-14 INV-AUZ-13: a bounded deadline per resumed dispatch, never a standing context, and never one passed
    match deadline.remaining(std::time::Instant::now()) {
        Some(left) if left <= RESTORE_RESUME_MAX_DEADLINE => {}
        _ => return Err(DomainError::ScopeMismatch),
    }
    storage_admitted_now(live, local)?;
    let scope = resume.scope;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let m = resume.mirror;
    // SEAM-14 INV-AUZ-30: (Q-S14-2 (2)) the requester as its mirror stands now: Active, homed in this tenant
    if !m.active || !matches!(m.home, PrincipalHome::Tenant(t) if t == scope.tenant) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: never a node, a service identity, an extension job or a backup writer
    if matches!(
        m.kind,
        PrincipalKind::NodeMaintenance
            | PrincipalKind::ServiceIdentity
            | PrincipalKind::ExtensionJob
            | PrincipalKind::BackupWriter
    ) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-62: (Q-S14-2 (1)) never storage's own service identity
    if resume.requested_by.as_bytes() == local.admission.admission.as_bytes() {
        return Err(DomainError::ScopeMismatch);
    }
    let principal = PrincipalContext {
        principal: resume.requested_by,
        kind: m.kind,
        home: m.home,
        // principal level only (Q-S14-2): no credential is presented after a restart
        credential: CredentialRef {
            id: CredentialId::from_bytes(*resume.requested_by.as_bytes())?,
            generation: CredentialGeneration::new(1).ok_or(DomainError::InvalidId)?,
        },
        authority: AuthorityScope::Cluster(resume.cluster),
    };
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::RESTORE_RESUME,
            access: AccessClass::Read,
            bucket: None,
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(RestoreResumeContext {
        ctx: Arc::new(ctx),
        restore: resume.restore,
    })
}
