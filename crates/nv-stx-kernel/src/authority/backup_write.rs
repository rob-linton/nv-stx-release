//! S4.18 T2-1c-1: the backup write mint (SEAM-02 ruling, nv-stx, 16 November 2026; SEAM-14 YES, nv-stx7; SEAM-05 YES,
//! nv-stx). It mints the one context storage's recovery host method 0x0219 (`PutRepositoryObject`) publishes a repository
//! object under: a write of the namespace's own development-loopback bucket, by the storage kernel's own backup writer,
//! for one live checkpoint ticket. A sibling of [`super::mint_job_context`], with the same checks in the same order:
//!
//! 1. The bucket the fresh read answered is owned by the ticket's namespace (`ScopeMismatch`): the loopback bucket is
//!    the namespace's own, never another's (SEAM-02 INV-DM-18).
//! 2. The ticket acts under a cluster authority, never a node's (`ScopeMismatch`, SEAM-14 INV-AUZ-13), and this instance's
//!    admission is its own (`ScopeMismatch`).
//! 3. The namespace epoch the fresh read answered is the ticket's (`StaleGeneration`): a moved epoch mints nothing
//!    (SEAM-05 ruling condition 1).
//!
//! The principal is [`PrincipalKind::BackupWriter`], homed in the source tenant, its pseudo-credential the principal
//! itself at generation 1 (it holds none; its revocation point is the ticket, re-read locked inside every publication
//! attempt). The context carries `PutObject` and `AccessClass::Write`, no endpoint, object, range, writer fence or
//! placement pin. The caller derives the principal ID (the kernel takes no crypto edge) as the first 16 bytes of
//! SHA-256("nvstx-bak-writer-principal-v1" ‖ tenant ‖ namespace ‖ attempt), every field fixed-width.

use std::sync::Arc;

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{AccessClass, FencingRef, RequestContext, RequestContextParts};
use nv_stx_types::generation::{CredentialGeneration, NamespaceEpoch};
use nv_stx_types::id::{CredentialId, PrincipalId, RequestId};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::scope::NamespaceScope;

use super::{JobAuthorityRead, LocalService, SEAL, op};

/// The live checkpoint ticket a backup write acts for, as the storage kernel holds it: its namespace, the namespace
/// epoch it was opened at, the cluster authority it acts under, and the backup writer principal keyed by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupTicketAuthority {
    /// The ticket's tenant and namespace.
    pub scope: NamespaceScope,
    /// The namespace epoch at the ticket's open.
    pub namespace_epoch: NamespaceEpoch,
    /// The authority the ticket was opened under.
    pub authority: AuthorityScope,
    /// The backup writer principal, derived as the module docs say.
    pub principal: PrincipalId,
}

/// The context one repository object is published under (module docs).
///
/// # Errors
/// Nothing is minted when:
/// - `ScopeMismatch`: the bucket's owner is not the ticket's namespace (or its ID disagrees with its context), the
///   ticket acts under a node authority, or this instance's admission is not its own;
/// - `StaleGeneration`: the namespace epoch moved since the ticket opened.
// SEAM-02 INV-DM-09: the context comes from kernel authority (the ticket the kernel holds and a fresh read) only
pub fn mint_backup_write_context(
    local: &LocalService,
    ticket: BackupTicketAuthority,
    fresh: JobAuthorityRead,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    let scope = ticket.scope;
    // SEAM-02 INV-DM-18: the loopback bucket is bound only when its owner is the ticket's namespace
    if fresh.bucket.scope.ns != scope || fresh.bucket.scope.bucket != fresh.bucket.context.bucket {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: never a node authority at namespace scope
    if matches!(ticket.authority, AuthorityScope::Node(_)) {
        return Err(DomainError::ScopeMismatch);
    }
    if local.admission.service != local.issuer {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-05 INV-IO-31: a revocation or rotation since the ticket opened refuses the write (a moved epoch mints nothing)
    if fresh.namespace_epoch != ticket.namespace_epoch {
        return Err(DomainError::StaleGeneration);
    }
    let generation = CredentialGeneration::new(1).ok_or(DomainError::InvalidId)?;
    let principal = PrincipalContext {
        principal: ticket.principal,
        kind: PrincipalKind::BackupWriter,
        // SEAM-02 INV-DM-30: homed in the source tenant (the SEAM-02 ruling's Tenant(source))
        home: PrincipalHome::Tenant(scope.tenant),
        credential: CredentialRef {
            id: CredentialId::from_bytes(*ticket.principal.as_bytes())?,
            generation,
        },
        authority: ticket.authority,
    };
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: fresh.profile,
            policy_generation: fresh.policy_generation,
            storage_format: fresh.storage_format,
            principal,
            operation: op::PUT_OBJECT,
            access: AccessClass::Write,
            bucket: Some(fresh.bucket.context),
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: fresh.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}
