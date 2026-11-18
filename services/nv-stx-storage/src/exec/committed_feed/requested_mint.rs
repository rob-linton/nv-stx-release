//! (S3.9 slice 5b B2; nv-stx7's SEAM-14 conditions B1-B5 and rulings of 18 and 19 November 2026, nv-stx5's SEAM-03
//! purpose 45 and rulings of the same days, nv-stx3's SEAM-18 ruling) The one call site of the requested job's source
//! mint, in the `job.requested` feed's wake path (`deliver_owed`), only with `[jobs] requested_events` on (the feed
//! exists only then). For one owed job and the request event its page read:
//!
//! 1. builds the `JobRequestedMint` scope (purpose 45) from the feed's page scope and the event's pins (its outbox key,
//!    the job, and the binding's principal, session and grant: never a request field);
//! 2. reads a live view of the event's namespace and source bucket, as the outbox grant's is read;
//! 3. runs CP-019's mint transaction: the pinned rows (the principal, tenant, session and grant locked), the kernel's
//!    `mint_requested_job_source_context` over them, and for a first attempt one T1 `ext.job.requested_minted` row
//!    (minted or refused, naming the POST's audit event) with the event's dedupe marker, in the same commit.
//!
//! A minted context is the job's source context (its output still publishes only through the kernel's
//! `mint_job_context` from it); a refusal ends the job refused, never delivered; anything else is tried again later.
//! Window (MINOR, stated for the PR body): the namespace's epoch and policy generation come from the live view read
//! just before the transaction, not a locked row, so a policy or epoch change landing between that read and the
//! commit is caught by the job's next step (each source read and each publication re-checks), not by the mint.

use std::sync::Arc;

use nv_stx_cp_019_tikv_metadata::job_mint::{JobMintRows, JobMintWrite, mint_job_requested};
use nv_stx_errors::{Deadline, NvStxError};
use nv_stx_kernel::authority::{
    JobMintError, JobMintRefusal, LiveAuthority, LiveNamespace, LocalService, RequestedBinding,
    RequestedGrantRow, RequestedJobFacts, RequestedJobRow, RequestedPrincipalRow,
    RequestedSessionRow, RequestedSource, mint_requested_job_source_context,
};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    JobMintPins, JobMintRecorded, MetadataAuthority, MetadataScope, OutboxEventDraft,
    OutboxEventKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, STATE_ACTIVE};
use nv_stx_metadata::records::job::JobState;
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_types::context::{AdmissionRef, BucketContext, RequestContext};
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::{
    AuditEventKind, BucketId, ClusterId, CommitKind, DestinationGrantId, EndpointId, JobId,
    OutboxEventKind, PrincipalId, RequestKind, TenantId,
};
use nv_stx_types::principal::{CredentialRef, PrincipalKind};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceInstanceRef;

use super::super::outbox_scan::GrantLive;
use super::super::requested_event::{RequestedEvent, target_digest};
use crate::exec::entropy::OsEntropy;

/// The route's registry `audit_code` the mint's record names: the POST's (nv-stx3's SEAM-18 ruling: action 124).
const ACTION: u32 = 124;

/// What this storage process names in a mint: its admitted cluster (the context's authority) and its audit boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MintIdentity {
    /// The cluster this instance is admitted to.
    pub(crate) cluster: ClusterId,
    /// The S1 spool's boot (>= 1), the audit record's `boot_epoch`.
    pub(crate) boot_epoch: u32,
}

/// What one mint came to.
pub(crate) enum Minted {
    /// The job's source context.
    Context(Arc<RequestContext>),
    /// Refused (now, or as the event's marker recorded): the job ends refused with this code, never delivered.
    Refused(&'static str),
    /// Not now (no live view, a store failure, this instance not admitted): tried again on a later pass.
    Retry,
}

/// The live view one mint decides on, copied for the event's namespace and source bucket only (plain values, so the
/// decision can run inside the transaction).
struct LiveSnap {
    issuer: ServiceInstanceRef,
    admission: Option<AdmissionRef>,
    scope: NamespaceScope,
    namespace: Option<LiveNamespace>,
    bucket: Option<(BucketId, BucketContext)>,
}

impl LiveSnap {
    fn of(
        live: &dyn LiveAuthority,
        local: &LocalService,
        scope: NamespaceScope,
        bucket: BucketId,
    ) -> Self {
        Self {
            issuer: local.issuer,
            admission: live.admission(&local.issuer),
            scope,
            namespace: live.namespace(&scope),
            bucket: live.bucket(&scope, bucket).map(|c| (bucket, c)),
        }
    }
}

impl LiveAuthority for LiveSnap {
    fn admission(&self, s: &ServiceInstanceRef) -> Option<AdmissionRef> {
        (*s == self.issuer).then_some(self.admission).flatten()
    }
    fn namespace(&self, s: &NamespaceScope) -> Option<LiveNamespace> {
        (*s == self.scope).then_some(self.namespace).flatten()
    }
    fn endpoint(&self, _: &NamespaceScope, _: EndpointId) -> Option<EndpointGeneration> {
        None
    }
    fn bucket(&self, s: &NamespaceScope, b: BucketId) -> Option<BucketContext> {
        self.bucket
            .as_ref()
            .filter(|(id, _)| *s == self.scope && *id == b)
            .map(|(_, c)| c.clone())
    }
}

/// The job outcome code a refusal ends the job with (registered, never replayable: `jobs::REPLAYABLE` lists neither).
fn job_code(refusal: u8) -> &'static str {
    if refusal == JobMintRefusal::EventTrimmed.code() {
        super::code_name(nv_stx_errors::md::MD_FEED_GAP)
    } else {
        super::code_name(nv_stx_errors::ext::EXT_CAPABILITY_DENIED)
    }
}

/// SEAM-02 `PrincipalKind` of a Principal `0x04` row's code (1..=6); `None` for any other.
fn kind_of(code: u32) -> Option<PrincipalKind> {
    Some(match code {
        1 => PrincipalKind::LocalUser,
        2 => PrincipalKind::ServiceAccount,
        3 => PrincipalKind::MappedExternal,
        4 => PrincipalKind::ServiceIdentity,
        5 => PrincipalKind::NodeMaintenance,
        6 => PrincipalKind::ExtensionJob,
        _ => return None,
    })
}

/// The kernel's facts: the event's source and binding, and the rows the mint transaction read.
fn facts_of(
    scope: NamespaceScope,
    job: JobId,
    event: &OutboxEventKey,
    request: &RequestedEvent,
    rows: &JobMintRows,
    package: Option<[u8; 32]>,
    now_ms: u64,
) -> Option<RequestedJobFacts> {
    let b = &request.binding;
    let s = &request.source;
    let credential = CredentialRef {
        id: b.credential_id,
        generation: CredentialGeneration::new(b.credential_generation)?,
    };
    let job_row = rows.job.as_ref().map(|j| RequestedJobRow {
        // SEAM-14 (nv-stx7's condition 3): the row names exactly this event, and this request's CommitId
        names_event: j.job_id.as_slice() == job.as_bytes()
            && j.hook == super::FeedKind::REQUESTED.hook
            && j.input_partition == u32::from(event.partition)
            && j.input_order == event.commit_order
            && j.input_commit_id.as_slice() == job.as_bytes(),
        open: !matches!(
            j.job_state(),
            Some(JobState::Succeeded | JobState::DeadLetter | JobState::Cancelled) | None
        ),
    });
    let principal = rows.principal.as_ref().and_then(|p| {
        Some(RequestedPrincipalRow {
            kind: kind_of(p.kind)?,
            home: TenantId::from_bytes(p.home_tenant_id.as_slice().try_into().ok()?).ok(),
            active: p.state == PRINCIPAL_ACTIVE,
            state_generation: p.state_generation,
        })
    });
    let session = rows.session.as_ref().and_then(|r| {
        Some(RequestedSessionRow {
            principal: PrincipalId::from_bytes(r.principal_id.as_slice().try_into().ok()?).ok()?,
            active: r.state == STATE_ACTIVE,
            principal_state_generation: r.principal_state_generation,
        })
    });
    let grant = rows.grant.as_ref().and_then(|g| {
        let bucket: [u8; 16] = g.bucket.as_slice().try_into().ok()?;
        Some(RequestedGrantRow {
            grant: DestinationGrantId::from_bytes(g.grant_id.as_slice().try_into().ok()?).ok()?,
            bucket: BucketId::from_bytes(bucket).ok()?,
            // SEAM-14 B2 (fail closed): Active, unexpired and for this node's extension release now
            covers: package.is_some_and(|p| g.covers(s.bucket.as_bytes(), &p, now_ms).is_ok()),
        })
    });
    Some(RequestedJobFacts {
        scope,
        job,
        event_present: rows.event.is_some(),
        source: RequestedSource {
            bucket: s.bucket,
            key: s.key.clone(),
            generation: s.generation,
            null_version: b.null_version,
        },
        binding: RequestedBinding {
            principal: b.principal,
            policy_generation: b.policy_generation,
            namespace_epoch: b.namespace_epoch,
            credential,
            principal_state_generation: b.principal_state_generation,
            grant: b.grant,
        },
        job_row,
        tenant_active: rows.tenant.as_ref().map(|t| t.state == TENANT_ACTIVE),
        principal,
        session,
        grant,
    })
}

/// The mint's `ext.job.requested_minted` record (SEAM-18 0x00080013): the job and the POST's audit event by ID, the
/// outcome and (refused) its closed reason; actor the POST's principal, target the job, action the POST's.
#[allow(clippy::too_many_arguments)]
fn audit_event(
    scope: NamespaceScope,
    node: [u8; 16],
    boot_epoch: u32,
    event_id: [u8; 16],
    job: JobId,
    request: &RequestedEvent,
    outcome: JobMintRecorded,
    occurred_unix_ns: i64,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let ns_scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: scope.tenant.as_bytes().to_vec(),
        namespace_id: scope.namespace.as_bytes().to_vec(),
        ..Default::default()
    };
    let (result, mint, refusal) = match outcome {
        JobMintRecorded::Minted => (
            Outcome::Succeeded(proto::Succeeded {}),
            proto::ExtJobMintOutcome::Minted,
            0,
        ),
        JobMintRecorded::Refused(code) => (
            Outcome::Failed(proto::Failed {
                error_code: job_code(code).into(),
            }),
            proto::ExtJobMintOutcome::Refused,
            i32::from(code),
        ),
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::EXT_JOB_REQUESTED_MINTED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(ns_scope.clone()),
            stream_kind: proto::StreamKind::T1 as i32,
            partition: 0u16.to_be_bytes().to_vec(),
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "storage".into(),
                boot_epoch: u64::from(boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: request.binding.principal.as_bytes().to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(ns_scope),
            resource_kind: "job".into(),
            resource_id: job.as_bytes().to_vec(),
        }),
        action: ACTION,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(result),
        }),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        // SEAM-18 INV-TEL-03: ids and closed sets only; never the context, a token or free text
        details: Some(proto::AuditDetails {
            details: Some(Details::ExtJobRequestedMinted(
                proto::ExtJobRequestedMinted {
                    job_id: job.as_bytes().to_vec(),
                    request_audit_event_id: request.binding.audit_event_id.to_vec(),
                    outcome: mint as i32,
                    refusal,
                },
            )),
        }),
        ..Default::default()
    }
}

/// One owed requested job's mint (module docs).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn mint<M: MetadataAuthority>(
    md: &M,
    page: &MetadataScope,
    port: &dyn GrantLive,
    id: MintIdentity,
    event: OutboxEventKey,
    job: JobId,
    request: &RequestedEvent,
    package: Option<[u8; 32]>,
) -> Minted {
    let (Some(tenant), Some(namespace)) = (page.tenant_id(), page.namespace_id()) else {
        return Minted::Retry;
    };
    let scope = NamespaceScope { tenant, namespace };
    let b = &request.binding;
    let pins = JobMintPins {
        event,
        job,
        principal: b.principal,
        session: b.credential_id,
        grant: b.grant,
    };
    let mut entropy = OsEntropy::new();
    let drawn = (
        ids::mint::<Storage, CommitKind>(&mut entropy),
        ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        ids::mint::<Storage, AuditEventKind>(&mut entropy),
        ids::mint::<Storage, RequestKind>(&mut entropy),
    );
    let (Ok(commit), Ok(outbox_id), Ok(audit_id), Ok(request_id)) = drawn else {
        tracing::error!(job = %job.to_text(), "job.requested mint: no CommitId, OutboxEventId, AuditEventId or RequestId drawn");
        return Minted::Retry;
    };
    // SEAM-03 INV-MD-02: purpose 45 is built from this page's scope and the revalidated event's pins only
    let mint_scope = match MetadataScope::for_job_requested_mint(page, pins, commit) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(code = %e.code(), job = %job.to_text(), "job.requested mint: no mint scope; retried later");
            return Minted::Retry;
        }
    };
    let local = port.local();
    let live = match port.live_bucket(scope, request.source.bucket).await {
        Ok(l) => LiveSnap::of(&*l, &local, scope, request.source.bucket),
        Err(e) => {
            tracing::warn!(code = %e.code(), job = %job.to_text(), "job.requested mint: no live view; retried later");
            return Minted::Retry;
        }
    };
    let now_ns = crate::exec::audit_s1::wall_ns();
    let now_ms = u64::try_from(now_ns.div_euclid(1_000_000)).unwrap_or(0);
    // nv-stx7's B1: the digest the POST bound is this exact source version's, recomputed here, never trusted
    let digest_ok = b.target_digest
        == target_digest(
            &scope,
            request.source.bucket,
            &request.source.key,
            request.source.generation,
        );
    let deadline = Deadline::after(
        std::time::Instant::now(),
        std::time::Duration::from_secs(10),
    )
    .earliest(page.deadline());
    let decide = |rows: &JobMintRows| -> Result<Result<Arc<RequestContext>, u8>, NvStxError> {
        let Some(facts) = facts_of(scope, job, &event, request, rows, package, now_ms) else {
            return Ok(Err(JobMintRefusal::BindingMismatch.code()));
        };
        if !digest_ok {
            return Ok(Err(JobMintRefusal::BindingMismatch.code()));
        }
        match mint_requested_job_source_context(
            &live, &local, facts, id.cluster, request_id, deadline,
        ) {
            Ok(ctx) => Ok(Ok(ctx)),
            Err(JobMintError::Refused(r)) => Ok(Err(r.code())),
            Err(JobMintError::Unavailable(e)) => Err(NvStxError::from(e)),
        }
    };
    let node = *local.issuer.node.as_bytes();
    let write = |outcome: JobMintRecorded| -> Result<JobMintWrite, NvStxError> {
        let event = audit_event(
            scope,
            node,
            id.boot_epoch,
            *audit_id.as_bytes(),
            job,
            request,
            outcome,
            now_ns,
        );
        let data = nv_stx_telemetry::audit::encode(&event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "job.requested mint: the audit record was refused by its codec; nothing commits"
            );
            NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build()
        })?;
        Ok(JobMintWrite {
            audit: OutboxEventDraft {
                event_id: outbox_id,
                class: EventClass::AuditRequired,
                partition: 0,
                time_ns: now_ns,
                commit_id: Some(commit),
                policy_generation: b.policy_generation.max(1),
                trace_id: None,
                data,
            },
            audit_event_id: *audit_id.as_bytes(),
            binding_digest: b.target_digest,
            committed_unix_ms: now_ns.div_euclid(1_000_000).max(1),
        })
    };
    match mint_job_requested(md, &mint_scope, decide, write).await {
        Ok(a) => match (a.outcome, a.value) {
            (JobMintRecorded::Minted, Some(ctx)) => Minted::Context(ctx),
            // a recorded mint whose fresh rows no longer mint: never delivered, and no second record
            (JobMintRecorded::Minted, None) => {
                tracing::warn!(job = %job.to_text(), "job.requested mint: minted before, refused now; the job is refused");
                Minted::Refused(job_code(JobMintRefusal::CredentialGone.code()))
            }
            (JobMintRecorded::Refused(code), _) => {
                tracing::warn!(job = %job.to_text(), refusal = code, recorded = a.audit.is_none(), "job.requested mint: refused; the job is refused, never run");
                Minted::Refused(job_code(code))
            }
        },
        Err(e) => {
            tracing::warn!(code = %e.code(), job = %job.to_text(), "job.requested mint: not decided; retried later");
            Minted::Retry
        }
    }
}

#[cfg(test)]
#[path = "requested_mint_tests.rs"]
mod tests;
