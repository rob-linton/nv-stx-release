//! S3.9 slice 5b B2: the source-context mint of one `job.requested` job (kernel feature `job-source-mint`, granted to
//! nv-stx-storage alone and enabled only by its `dev-gate`; nv-stx7's SEAM-14 conditions B1-B5 and rulings of 18 and 19
//! November 2026, nv-stx5's SEAM-03 rulings of the same days). It mints the read-only context a requested job's source
//! is read under, from the binding the POST recorded in its `job.requested` event and the rows the mint's own
//! `JobRequestedMint` transaction read (purpose 45; the caller copies them into the plain facts below, so the kernel
//! names no metadata type). It is a sibling of [`super::mint_backup_read_context`]: the same admission and principal
//! checks, then the B2 re-checks, each refusal one code of SEAM-18's closed `ExtJobMintRefusal` set
//! ([`JobMintRefusal`]), checked in this order:
//!
//! 1. This instance is a storage instance admitted now (else [`JobMintError::Unavailable`]: nothing is refused or
//!    audited, the job waits).
//! 2. The request's event is still in the outbox (`EventTrimmed`: never minted unbound, nv-stx7's condition 5).
//! 3. The job row exists, is still open and names exactly this event; the principal is a product principal of the
//!    scope's tenant; the DestinationGrant row is the one the binding names and is for the source's bucket
//!    (`BindingMismatch`, condition 3).
//! 4. The tenant record is Active and the namespace is active in the live view (`ScopeSuspended`).
//! 5. The namespace epoch and the policy generation are the ones the POST's decision was read and accepted at
//!    (`PolicyChanged`; the epoch is the `StaleGeneration` of [`super::mint_job_context`]).
//! 6. The requester's Principal `0x04` row is Active and homed in the scope's tenant (`PrincipalInactive`).
//! 7. The POST's credential is still there: its Session `0x28` row exists, is Active and is the requester's
//!    (`CredentialGone`).
//! 8. The credential did not change: the session's field 11 and the principal's current state generation both EQUAL
//!    the generation the POST's session was verified at, never newer (`CredentialChanged`).
//! 9. The grant still covers the job's output now and the source's bucket is still the namespace's own
//!    (`CapabilityGone`).
//!
//! The context: the POST's principal, its credential reference as recorded, the cluster's authority, operation
//! `GetObject`, access `Read`, the source's bucket and exactly the pinned version (its token is the source generation,
//! or `null`), no endpoint, range, writer fence or placement pin; the live view's profile, policy generation, storage
//! format and epoch (equal to the recorded ones, step 5). One context per call, for one job: nothing is cached. A
//! derived output is published only through [`super::mint_job_context`] from it (INV-DM-09, INV-DM-18 kept).

use std::sync::Arc;

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, FencingRef, ObjectTarget, RequestContext, RequestContextParts,
};
use nv_stx_types::id::{
    BucketId, ClusterId, DestinationGrantId, InternalGenerationId, JobId, PrincipalId, RequestId,
    TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::version::{PublicVersionSelector, VersionToken};

use super::{LiveAuthority, LocalService, SEAL, op, storage_admitted_now};

/// Why a requested job's source context was not minted: SEAM-18 `ExtJobMintRefusal` (S3.9 slice 5b), the same codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum JobMintRefusal {
    /// The requester's principal is no longer Active.
    PrincipalInactive = 1,
    /// The tenant or namespace is suspended or gone.
    ScopeSuspended = 2,
    /// The recorded policy generation (or namespace epoch) is no longer live.
    PolicyChanged = 3,
    /// The request's event is gone (trimmed).
    EventTrimmed = 4,
    /// The event, its binding and the job row do not name one request.
    BindingMismatch = 5,
    /// No covering grant (or the source's bucket) any more.
    CapabilityGone = 6,
    /// The POST's credential is revoked, deleted or another principal's.
    CredentialGone = 7,
    /// The POST's credential generation moved.
    CredentialChanged = 8,
}

impl JobMintRefusal {
    /// The SEAM-18 `ExtJobMintRefusal` code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// What the mint did not do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobMintError {
    /// Refused for good: nothing minted; the caller audits the refusal (with the POST's audit reference) and ends the
    /// job refused.
    Refused(JobMintRefusal),
    /// This instance cannot mint now (its admission is not the live one, or the context did not build): nothing
    /// minted, nothing refused; the job is tried again.
    Unavailable(DomainError),
}

/// The POST decision's binding, as the `job.requested` event recorded it in the POST's transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedBinding {
    /// The POST's verified session principal.
    pub principal: PrincipalId,
    /// The namespace policy generation the decision was accepted at.
    pub policy_generation: u64,
    /// The namespace epoch the decision was read at.
    pub namespace_epoch: u64,
    /// The POST's credential reference as dispatched (for a cluster session: the session ID, constant generation).
    pub credential: CredentialRef,
    /// The Principal `0x04` state generation the POST's session was verified at.
    pub principal_state_generation: u64,
    /// The DestinationGrant the POST's 403 found covering.
    pub grant: DestinationGrantId,
}

/// The pinned source version the event names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedSource {
    /// The source's bucket.
    pub bucket: BucketId,
    /// Its exact key.
    pub key: ObjectKey,
    /// Its exact generation.
    pub generation: InternalGenerationId,
    /// The source is the `null` version.
    pub null_version: bool,
}

/// The Job `0x82` row as the mint's transaction read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedJobRow {
    /// Its hook, input partition, order and commit ID name exactly this event.
    pub names_event: bool,
    /// It has not ended (not Succeeded, DeadLetter or Cancelled).
    pub open: bool,
}

/// The requester's Principal `0x04` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedPrincipalRow {
    /// Its kind.
    pub kind: PrincipalKind,
    /// Its home tenant (`None`: the system home).
    pub home: Option<TenantId>,
    /// Its state is Active.
    pub active: bool,
    /// Its current state generation.
    pub state_generation: u64,
}

/// The POST credential's Session `0x28` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedSessionRow {
    /// The principal it was issued to.
    pub principal: PrincipalId,
    /// Its state is Active.
    pub active: bool,
    /// Field 11: the principal state generation it was issued (and last verified) at.
    pub principal_state_generation: u64,
}

/// The DestinationGrant `0x44` row the binding names (read under the scope's own namespace: its owner stamp is the
/// scope's, checked by the store).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestedGrantRow {
    /// Its ID.
    pub grant: DestinationGrantId,
    /// Its destination bucket.
    pub bucket: BucketId,
    /// It is Active, unexpired and for this node's extension release now (the caller's `covers`).
    pub covers: bool,
}

/// Everything one mint decides on: the event's namespace (the feed page's), the job, the event's source and binding, and
/// the rows the `JobRequestedMint` transaction read (`None`: absent).
#[derive(Clone, Debug)]
pub struct RequestedJobFacts {
    /// The feed page's namespace, whose outbox the event is in.
    pub scope: NamespaceScope,
    /// The job (its ID is the request's CommitId).
    pub job: JobId,
    /// The event row is still in the outbox.
    pub event_present: bool,
    /// The pinned source version.
    pub source: RequestedSource,
    /// The POST's binding.
    pub binding: RequestedBinding,
    /// The Job row.
    pub job_row: Option<RequestedJobRow>,
    /// The tenant record is Active (`None`: absent).
    pub tenant_active: Option<bool>,
    /// The requester's Principal row.
    pub principal: Option<RequestedPrincipalRow>,
    /// The credential's Session row.
    pub session: Option<RequestedSessionRow>,
    /// The named grant row.
    pub grant: Option<RequestedGrantRow>,
}

/// Mints the source context of one requested job (module docs).
///
/// # Errors
/// [`JobMintError::Refused`] with the first failed step's refusal, [`JobMintError::Unavailable`] when this instance is
/// not admitted now or the context does not build. Nothing is minted on any error.
// SEAM-02 INV-DM-09: authority from the live view and the rows read in the mint's own transaction; the caller names
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
pub fn mint_requested_job_source_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    facts: RequestedJobFacts,
    cluster: ClusterId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, JobMintError> {
    use JobMintRefusal as R;
    let refuse = |r: R| Err(JobMintError::Refused(r));
    storage_admitted_now(live, local).map_err(JobMintError::Unavailable)?;
    let scope = facts.scope;
    let b = facts.binding;
    // nv-stx7's condition 5: an event the retention trim removed never mints
    if !facts.event_present {
        return refuse(R::EventTrimmed);
    }
    // nv-stx7's condition 3: one event backs exactly one open job
    if !facts.job_row.is_some_and(|j| j.names_event && j.open) {
        return refuse(R::BindingMismatch);
    }
    let Some(principal) = facts.principal else {
        return refuse(R::PrincipalInactive);
    };
    // nv-stx7's A2: a product principal only; never a node, a service identity or an extension job
    if matches!(
        principal.kind,
        PrincipalKind::NodeMaintenance
            | PrincipalKind::ServiceIdentity
            | PrincipalKind::ExtensionJob
    ) {
        return refuse(R::BindingMismatch);
    }
    // nv-stx5's ruling (2): the grant row is the binding's and is for the source's own bucket
    if facts
        .grant
        .is_some_and(|g| g.grant != b.grant || g.bucket != facts.source.bucket)
    {
        return refuse(R::BindingMismatch);
    }
    // SEAM-14: (B2) the tenant and the namespace are not suspended
    if facts.tenant_active != Some(true) {
        return refuse(R::ScopeSuspended);
    }
    let Some(ns) = live.namespace(&scope) else {
        return refuse(R::ScopeSuspended);
    };
    // SEAM-14 INV-AUZ-63: (B2) the recorded epoch and policy generation are still live (equal, never newer)
    if ns.namespace_epoch.get() != b.namespace_epoch
        || ns.policy_generation.get() != b.policy_generation
    {
        return refuse(R::PolicyChanged);
    }
    // SEAM-14: (B2) the requester is still Active, at home in the scope's tenant (INV-DM-30)
    if !principal.active || principal.home != Some(scope.tenant) {
        return refuse(R::PrincipalInactive);
    }
    // nv-stx7's ruling (a): the POST's credential exists, is Active and is the requester's, else 'credential gone'
    let Some(session) = facts
        .session
        .filter(|s| s.active && s.principal == b.principal)
    else {
        return refuse(R::CredentialGone);
    };
    // nv-stx7's ruling (a): EQUAL to the generation the POST verified, never newer, else 'credential changed'
    if session.principal_state_generation != b.principal_state_generation
        || principal.state_generation != b.principal_state_generation
    {
        return refuse(R::CredentialChanged);
    }
    // SEAM-14: (B2, fail closed) a covering grant now, and the source's bucket still the namespace's own (INV-DM-18)
    if !facts.grant.is_some_and(|g| g.covers) {
        return refuse(R::CapabilityGone);
    }
    let Some(bucket) = live.bucket(&scope, facts.source.bucket) else {
        return refuse(R::CapabilityGone);
    };
    let selector = if facts.source.null_version {
        PublicVersionSelector::Null
    } else {
        PublicVersionSelector::Id(VersionToken::of(facts.source.generation))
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
            principal: PrincipalContext {
                principal: b.principal,
                kind: principal.kind,
                home: PrincipalHome::Tenant(scope.tenant),
                credential: b.credential,
                authority: AuthorityScope::Cluster(cluster),
            },
            operation: op::GET_OBJECT,
            access: AccessClass::Read,
            bucket: Some(bucket),
            object: Some(ObjectTarget::Unresolved {
                key: facts.source.key,
                selector,
            }),
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )
    .map_err(JobMintError::Unavailable)?;
    Ok(Arc::new(ctx))
}

#[cfg(test)]
#[path = "job_source_tests.rs"]
mod tests;
