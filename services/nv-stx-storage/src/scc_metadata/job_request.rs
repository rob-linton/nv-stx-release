//! S3.9 slice 5: storage's answer to CP-023's forwarded `metadata.namespace_job.create` (SEAM-17 route
//! `namespaces.jobs.create`, `POST /v1/namespaces/{namespace_id}/jobs`): one user-callable `job.requested` entry for one
//! exact source version, written under the `JobRequestAdmin` scope (purpose 43; nv-stx5's SEAM-03 option (a)) after the
//! kernel accepted the caller's read decision (nv-stx's ruling (A); nv-stx7's SEAM-14 A1-A4 and B1). A `dev-gate`
//! build only: the acceptance is the kernel's `backup-read-mint` feature, and check-layers pins this file as its second
//! caller, of `accept_owner_read_decision` only.
//!
//! In this order, each refusal before anything after it is read or written:
//! 1. **The switch.** Storage's `[jobs] requested_events`; off is `ERR_FEATURE_DISABLED`, nothing read or written.
//! 2. **Request.** The chain is `[tenant, namespace]`, fields 4, 9 and 14 are present, no `If-Match`; else
//!    `ERR_MALFORMED_MESSAGE`. The body `{bucket_id, key, version_id}` (CP-023 checked it; storage parses it again and
//!    is its authority): anything else is `MGT_FIELD_INVALID`.
//! 3. **The source** (A2-A4): CP-019's `read_job_source` in one snapshot, then the kernel's
//!    `accept_owner_read_decision` (unchanged) of the POST's verified session principal on `s3:GetObjectVersion` of
//!    `AuthzTarget::Object(bucket, key)`. A missing version, a delete marker, a foreign namespace or bucket, a non-member
//!    and every acceptance refusal are the one `ERR_CONCEALED_NOT_FOUND`, byte-identical. A store or evaluator failure
//!    is its own code (`AUZ_DEPENDENCY_UNAVAILABLE`, `MD_QUORUM_UNAVAILABLE`), never not-found.
//! 4. **The grant**: this process's audit boot epoch, then the kernel's `NamespaceAdminOp::JobRequest` grant over the
//!    live view.
//! 5. **The write** (CP-019 `jobs_admin::write_job_request`): one transaction; a replay answers the stored job. A new
//!    request is first judged in that transaction: no `job.requested` binding this process runs on the source's bucket
//!    with a DestinationGrant that covers its output now is `EXT_CAPABILITY_DENIED` (403, only now that the source is
//!    known visible). Then the idempotency record, the T1 `mgt.namespace.job_requested` row and the `job.requested`
//!    event, whose data is the source and the decision's binding ([`crate::exec::requested_event`]).
//!
//! The answer is 201 with the job's 16-byte ID (the request's CommitId) and the T1 audit reference. The backlog cap is
//! OPEN (not in this slice).

use core::str::FromStr as _;

use nv_stx_auth::action::ActionId;
use nv_stx_auth::decision::AuthzTarget;
use nv_stx_cp_019_tikv_metadata::jobs_admin::{
    CapabilityRows, JobCapability, JobRequestDrafts, JobRequested, write_job_request,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::job_source::{
    ACTION_GET_OBJECT_VERSION, JobSourceAsk, JobSourceView, read_job_source,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{AuthzProviders, GuardStandIns, PolicyStateStore};
use nv_stx_errors::{ErrorCode, auz, err, ext, md, mgt};
use nv_stx_kernel::authority::accept_owner_read_decision;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_object_io::pipeline::committed_event::Committed;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, CommitId, DestinationGrantId, OutboxEventId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::PrincipalContext;
use nv_stx_types::version::PublicVersionId;

use super::{
    Caller, PROFILE_PARTITION, ProductHandler, boot_epoch_of, caller_of, chain_scope, grant_for_op,
    namespace_scope, profile_stream,
};
use crate::exec::requested_event::{JobBinding, RequestedEvent, target_digest};

/// The inner create CP-023 may name (CP-019's allowlist).
pub(crate) const OP_JOB_CREATE: &str = "metadata.namespace_job.create";
/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
pub(super) const OPERATION: &str = "namespaces.jobs.create";
/// The route's registry `audit_code` (the event's `action`).
pub(super) const ACTION: u32 = 124;

/// What a job request may run with on this process (module docs steps 1 and 5): the switch, the release this process's
/// worker serves (`None`: none) and the DestinationGrant its outputs publish under (`None`: none).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct JobsPort {
    pub(crate) requested_events: bool,
    pub(crate) package: Option<[u8; 32]>,
    pub(crate) grant: Option<DestinationGrantId>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    bucket_id: String,
    key: String,
    version_id: String,
}

/// A job request, checked before anything is read (module docs step 2).
#[derive(Clone, Debug)]
pub(super) struct JobInput {
    pub(super) scope: NamespaceScope,
    pub(super) principal: PrincipalContext,
    pub(super) caller: Caller,
    pub(super) bucket: BucketId,
    pub(super) key: ObjectKey,
    pub(super) version: PublicVersionId,
}

/// `request`'s [`JobInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for the dispatch's fields, `MGT_FIELD_INVALID` for the body (module docs step 2).
pub(super) fn job_input(request: &DispatchRequest) -> Result<JobInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(malformed)?;
    if request.if_match.is_some() {
        return Err(malformed);
    }
    let invalid = mgt::MGT_FIELD_INVALID;
    let b: CreateBody = serde_json::from_slice(&request.body).map_err(|_| invalid)?;
    let bucket = BucketId::parse_text(&b.bucket_id).map_err(|_| invalid)?;
    // SEAM-02 INV-DM-05: 1-1,024 bytes, checked, never truncated
    let key = ObjectKey::from_wire_bytes(b.key.as_bytes()).map_err(|_| invalid)?;
    let version = b
        .version_id
        .parse::<PublicVersionId>()
        .map_err(|_| invalid)?;
    Ok(JobInput {
        scope,
        principal,
        caller,
        bucket,
        key,
        version,
    })
}

/// Module docs steps 1 and 2: the switch first (off reads and writes nothing), then the request.
///
/// # Errors
/// `ERR_FEATURE_DISABLED` with the switch off; [`job_input`]'s.
pub(super) fn admit(port: &JobsPort, request: &DispatchRequest) -> Result<JobInput, ErrorCode> {
    if !port.requested_events {
        return Err(err::ERR_FEATURE_DISABLED);
    }
    job_input(request)
}

/// The CP-019 read's failure as this route answers it: never not-found (R3).
fn store_code(e: &nv_stx_errors::NvStxError) -> ErrorCode {
    let c = e.code();
    if c == md::MD_QUORUM_UNAVAILABLE || c == auz::AUZ_DEPENDENCY_UNAVAILABLE {
        return c;
    }
    tracing::warn!(code = %c, "SCC job request: the source did not read; refused");
    auz::AUZ_DEPENDENCY_UNAVAILABLE
}

/// The kernel's acceptance of `view`'s decision for `input` (module docs step 3); every refusal is the one concealed
/// answer (A4: nothing tells a version the caller may not read from a missing one).
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND`.
pub(super) fn accept(input: &JobInput, view: &JobSourceView) -> Result<(), ErrorCode> {
    let action =
        ActionId::from_str(ACTION_GET_OBJECT_VERSION).map_err(|_| err::ERR_CONCEALED_NOT_FOUND)?;
    let target = AuthzTarget::Object(view.bucket.bucket, input.key.clone());
    // SEAM-14 INV-AUZ-21: (A3) the kernel accepts the POST principal's own decision, unchanged, before any write
    accept_owner_read_decision(
        &input.principal,
        &input.scope,
        view.namespace.policy_generation,
        &view.guards,
        &target,
        &action,
        &view.decision,
    )
    .map(|_| ())
    .map_err(|r| {
        tracing::info!(refusal = ?r, "SCC job request: the read decision was not accepted (concealed)");
        err::ERR_CONCEALED_NOT_FOUND
    })
}

/// Module docs step 3 for a parsed request: the visible, accepted source.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for every hidden or missing source; the store's code (R3).
pub(super) async fn source<S: PolicyStateStore, G: GuardStandIns>(
    store: &S,
    stand_ins: &G,
    providers: Option<&AuthzProviders>,
    input: &JobInput,
) -> Result<JobSourceView, ErrorCode> {
    let ask = JobSourceAsk {
        scope: input.scope,
        principal: input.principal.principal,
        bucket: input.bucket,
        key: input.key.clone(),
        version: input.version,
    };
    let view = read_job_source(store, stand_ins, providers, &ask)
        .await
        .map_err(|e| store_code(&e))?
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    accept(input, &view)?;
    Ok(view)
}

/// Whether `rows` let a job of `bucket` run on this process now (module docs step 5): a `job.requested` binding of
/// `port`'s release, and its grant covering an output in `bucket` at `now_ms`.
pub(super) fn covers(
    port: &JobsPort,
    bucket: BucketId,
    rows: &CapabilityRows,
    now_ms: u64,
) -> bool {
    let Some(package) = port.package else {
        return false;
    };
    crate::exec::binding_gate::requested_runs(rows.bindings.as_ref(), Some(package))
        && rows
            .grant
            .as_ref()
            .is_some_and(|g| g.covers(bucket.as_bytes(), &package, now_ms).is_ok())
}

/// The `mgt.namespace.job_requested` event of one request (SEAM-18 0x0007001C).
pub(super) struct JobEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: OutboxEventId,
    pub(super) commit: CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) scope: NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) bucket: BucketId,
    pub(super) version: PublicVersionId,
    pub(super) key_fingerprint: [u8; 8],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl JobEvent {
    pub(super) fn event(&self) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_JOB_REQUESTED,
            stream: Some(profile_stream(self.scope)),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(namespace_scope(self.scope)),
                resource_kind: "job".into(),
                resource_id: self.commit.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            // SEAM-18 INV-TEL-03: the job, bucket, public version and key fingerprint; never the object key or the
            // Idempotency-Key in clear
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtNamespaceJobRequested(
                    proto::MgtNamespaceJobRequested {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        job_id: self.commit.as_bytes().to_vec(),
                        bucket_id: self.bucket.as_bytes().to_vec(),
                        source_version_id: self.version.to_string(),
                        key_fingerprint: self.key_fingerprint.to_vec(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` draft (partition 0) carrying the encoded event.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        &self,
    ) -> Result<nv_stx_metadata::authority::OutboxEventDraft, nv_stx_errors::NvStxError> {
        let data = nv_stx_telemetry::audit::encode(&self.event()).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC job request: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok(nv_stx_metadata::authority::OutboxEventDraft {
            event_id: self.outbox_event_id,
            class: nv_stx_metadata::outbox::EventClass::AuditRequired,
            partition: PROFILE_PARTITION,
            time_ns: self.occurred_unix_ns,
            commit_id: Some(self.commit),
            policy_generation: self.policy_generation,
            trace_id: None,
            data,
        })
    }
}

/// The `job.requested` draft of `event` (partition 0, the request's own commit): its data is the source as `view`
/// read it and the decision's binding, naming the audit event `audit_event_id` and (B2) the DestinationGrant `grant`
/// the request's 403 found covering.
///
/// # Errors
/// `ERR_INTERNAL` for a source the payload cannot hold.
pub(super) fn requested_draft(
    input: &JobInput,
    view: &JobSourceView,
    event: &JobEvent,
    requested_id: OutboxEventId,
    grant: DestinationGrantId,
) -> Result<nv_stx_metadata::authority::OutboxEventDraft, nv_stx_errors::NvStxError> {
    let data = RequestedEvent {
        source: Committed {
            bucket: view.bucket.bucket,
            key: input.key.clone(),
            generation: view.generation,
            // review M4 of #3006: the request's own commit, never the source version's
            commit_id: event.commit,
            version_seq: view.version_seq,
            length: view.length,
        },
        // SEAM-14 INV-AUZ-21: (B1) exactly what the kernel accepted: this principal, at this generation, on this
        // version, for this action, under this audit row
        binding: JobBinding {
            principal: input.principal.principal,
            policy_generation: view.namespace.policy_generation.get(),
            target_digest: target_digest(
                &input.scope,
                view.bucket.bucket,
                &input.key,
                view.generation,
            ),
            action: ACTION_GET_OBJECT_VERSION.into(),
            audit_event_id: event.event_id,
            // SEAM-14 INV-AUZ-30: (B2, nv-stx7's ruling (a)) the POST's credential and the generation it was checked
            // at, so the mint re-checks the same credential at the same generation (equal, never newer)
            credential_id: input.principal.credential.id,
            credential_generation: input.principal.credential.generation.get(),
            principal_state_generation: input.caller.principal_state_generation,
            namespace_epoch: view.namespace.namespace_epoch.get(),
            null_version: input.version == PublicVersionId::Null,
            grant,
        },
    }
    .encode()
    .ok_or_else(|| nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build())?;
    Ok(nv_stx_metadata::authority::OutboxEventDraft {
        event_id: requested_id,
        class: nv_stx_metadata::outbox::EventClass::JobRequested,
        partition: PROFILE_PARTITION,
        time_ns: event.occurred_unix_ns,
        commit_id: Some(event.commit),
        policy_generation: event.policy_generation,
        trace_id: None,
        data,
    })
}

/// The dispatch answer to CP-019's result: 201 with the job ID and the T1 audit reference, or the problem document.
pub(super) fn answer(
    result: Result<JobRequested, nv_stx_errors::NvStxError>,
    scope: NamespaceScope,
    id: &[u8; 16],
    commit: CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
    let internal = || DispatchResponse {
        status: 500,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    match result {
        Ok(w) => {
            tracing::info!(replayed = w.replayed, "SCC job request answered");
            let (at, event) = w.audit;
            DispatchResponse {
                status: 201,
                body: w.job.as_bytes().to_vec(),
                etag_revision: None,
                audit_ref: AuditRef {
                    stream: Some(profile_stream(scope)),
                    event_id: event.to_vec(),
                    position: Some(Position::Outbox(OutboxPosition {
                        partition: u32::from(at.partition),
                        commit_order: at.commit_order,
                    })),
                }
                .encode_to_vec(),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
        Err(e) => {
            if e.code() != ext::EXT_CAPABILITY_DENIED {
                tracing::warn!(code = %e.code(), "SCC job request refused by CP-019");
            }
            refuse(e.code(), id)
        }
    }
}

/// The problem document of `code`.
pub(super) fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

impl ProductHandler {
    /// (S3.9 slice 5) One forwarded job request (module docs).
    pub(super) fn job_request(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        let port = self.jobs;
        let input = match admit(&port, request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let view = match self.rt.block_on(source(
            &self.authority,
            &self.stand_ins,
            self.authz.as_ref(),
            &input,
        )) {
            Ok(v) => v,
            Err(code) => return refuse(code, id),
        };
        // a live audit source names this process's real boot epoch; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let grant = match grant_for_op(
            nv_stx_types::context::NamespaceAdminOp::JobRequest,
            input.scope,
            request.deadline_unix_ms,
            nv_stx_kernel_clock::read(),
            |s| self.live(s),
            &self.local,
        ) {
            Ok(g) => g,
            Err(code) => return refuse(code, id),
        };
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<
                nv_stx_kernel::ids::Storage,
                nv_stx_types::id::OutboxEventKind,
            >(&mut entropy),
            nv_stx_kernel::ids::mint::<
                nv_stx_kernel::ids::Storage,
                nv_stx_types::id::OutboxEventKind,
            >(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event), Ok(audit_outbox), Ok(requested_outbox)) = ids else {
            tracing::error!("SCC job request: no CommitId, AuditEventId or OutboxEventId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let Ok(md_scope) = nv_stx_metadata::authority::MetadataScope::for_job_request_admin(
            grant,
            commit,
            input.caller.principal,
        ) else {
            return refuse(err::ERR_INTERNAL, id);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let now_ms = u64::try_from(now.div_euclid(1_000_000)).unwrap_or(0);
        let event = JobEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: audit_outbox,
            commit,
            policy_generation: view.namespace.policy_generation.get(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            actor: *input.caller.principal.as_bytes(),
            bucket: view.bucket.bucket,
            version: input.version,
            key_fingerprint: input.caller.fingerprint,
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        let idem = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let bucket = view.bucket.bucket;
        let capability = JobCapability {
            bucket,
            grant: port.grant,
            covers: move |rows: &CapabilityRows| covers(&port, bucket, rows, now_ms),
        };
        let drafts = || {
            // the 403 passed only with a covering grant, so a grant is named here
            let grant = port
                .grant
                .ok_or_else(|| nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build())?;
            Ok(JobRequestDrafts {
                audit: event.draft()?,
                audit_event_id: event.event_id,
                requested: requested_draft(&input, &view, &event, requested_outbox, grant)?,
            })
        };
        let result = self.rt.block_on(write_job_request(
            self.authority.authority(),
            &md_scope,
            &idem,
            capability,
            drafts,
        ));
        answer(result, input.scope, id, commit)
    }
}

#[cfg(test)]
mod tests;
// S3.9 slice 5b: the handler's steps over the pinned real TiKV/PD (`#[ignore]`, run with `--ignored`)
#[cfg(test)]
mod e2e_tests;
