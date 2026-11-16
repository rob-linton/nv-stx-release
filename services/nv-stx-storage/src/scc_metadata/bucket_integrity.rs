//! q143 PR 3: storage's answer to CP-023's forwarded `metadata.bucket_integrity.get` and `.update` (SEAM-17 routes
//! `GET`/`PUT /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity`, cluster authority), shaped as the limits
//! change's ([`super::limits`]): the request is checked, the kernel mints the namespace grant over the live view for
//! `NamespaceAdminOp::BucketIntegrity`, the IDs are the storage kernel's, and CP-019 reads or writes under the
//! `BucketIntegrityAdmin` scope (purpose 36; the SEAM-03 owners' conditions, `nv_stx_cp_019_tikv_metadata::bucket_admin`
//! `get_bucket_integrity` / `put_bucket_integrity`).
//!
//! - **Request.** The chain is `[tenant, namespace]`. The body is SEAM-03's own `BucketRecord` encoding with exactly
//!   the named fields set: the bucket ID (field 1, 16 bytes) and, for an update that sets the flag, field 12; anything
//!   else is `ERR_MALFORMED_MESSAGE`. A read needs fields 4 and 14; an update fields 4, 9 and 14 and `If-Match` (the
//!   bucket policy generation the caller read; absent is `ERR_PRECONDITION_REQUIRED`).
//! - **Who.** No role is named: CP-019's owner check decides, in the read's or the write's own transaction (only the
//!   tenant's Active root, at the session's principal state generation; SEAM-14 INV-AUZ-62).
//! - **Answer.** 200 with the same `BucketRecord` form (bucket ID, and field 12 when set) as its body and the bucket
//!   policy generation as its revision; an update carries the encoded T1 `AuditRef` of its row (a request for the state
//!   the bucket is already in still writes its own audit row and idempotency record, and bumps nothing).
//!   `MD_AMBIGUOUS_COMMIT` carries the commit to reconcile by; any other refusal is its registered problem document.
//! - **Enforcement.** Storage stores the flag and answers it; it does not enforce it. The integrity choice for a PUT is
//!   nv-stx-lb's alone (SEAM-08), from `PolicyStateAnswer` field 16.

use nv_stx_cp_019_tikv_metadata::bucket_admin::{
    BucketIntegrity, BucketIntegrityWritten, PutBucketIntegrityRequest, get_bucket_integrity,
    put_bucket_integrity,
};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::BucketId;
use prost::Message as _;

use super::{
    Caller, PROFILE_PARTITION, ProductHandler, boot_epoch_of, caller_of, chain_scope, grant_for_op,
    namespace_scope, profile_stream,
};

/// The inner read CP-023 may name (CP-019's allowlist).
pub(crate) const OP_BUCKET_INTEGRITY_GET: &str = "metadata.bucket_integrity.get";
/// The inner write CP-023 may name (CP-019's allowlist).
pub(crate) const OP_BUCKET_INTEGRITY_UPDATE: &str = "metadata.bucket_integrity.update";

/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
const INTEGRITY_OPERATION: &str = "namespaces.buckets.integrity.update";
/// The route's registry `audit_code` (SEAM-17; the event's `action`).
pub(super) const INTEGRITY_ACTION: u32 = 118;

fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

/// The bucket and the asked flag of a request body (module docs "Request"); a read's must not set the flag.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a body that does not decode, sets any other field, or names no 16-byte bucket.
pub(super) fn body_of(body: &[u8], update: bool) -> Result<(BucketId, bool), ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let b = BucketRecord::decode(body).map_err(|_| malformed)?;
    let only = BucketRecord {
        bucket_id: b.bucket_id.clone(),
        require_whole_sha256: b.require_whole_sha256,
        ..BucketRecord::default()
    };
    if b != only || (!update && b.require_whole_sha256) {
        return Err(malformed);
    }
    let bucket = <[u8; 16]>::try_from(b.bucket_id.as_slice())
        .ok()
        .and_then(|id| BucketId::from_bytes(id).ok())
        .ok_or(malformed)?;
    Ok((bucket, b.require_whole_sha256))
}

/// The answer body: the bucket ID and, when set, field 12 (the request body's own form).
pub(super) fn view_body(view: &BucketIntegrity) -> Vec<u8> {
    BucketRecord {
        bucket_id: view.bucket.as_bytes().to_vec(),
        require_whole_sha256: view.require_whole_sha256,
        ..BucketRecord::default()
    }
    .encode_to_vec()
}

/// An update's request, checked before anything is granted, read or written.
#[derive(Debug)]
pub(super) struct UpdateInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) caller: Caller,
    pub(super) if_match: u64,
    pub(super) bucket: BucketId,
    pub(super) require_whole_sha256: bool,
}

/// `request`'s [`UpdateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a chain other than `[tenant, namespace]`, absent or malformed fields 4, 9 or 14, or a
/// body outside the module docs' "Request"; `ERR_PRECONDITION_REQUIRED` without `If-Match`.
pub(super) fn update_input(request: &DispatchRequest) -> Result<UpdateInput, ErrorCode> {
    let scope = chain_scope(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable, replayable or owner-checked
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    let (bucket, require_whole_sha256) = body_of(&request.body, true)?;
    Ok(UpdateInput {
        scope,
        caller,
        if_match,
        bucket,
        require_whole_sha256,
    })
}

/// Everything of the write's `mgt.bucket.integrity_updated` event but its generations, which only the transaction
/// reads (kind 0x00070017).
pub(super) struct IntegrityEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    pub(super) boot_epoch: u32,
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) bucket: BucketId,
    pub(super) require_whole_sha256: bool,
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) key_fingerprint: [u8; 8],
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` verbatim; `None` leaves it unset.
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl IntegrityEvent {
    /// The unencoded event of the generation step `from` → `to`.
    pub(super) fn event(&self, from: u64, to: u64) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_BUCKET_INTEGRITY_UPDATED,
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
                resource_kind: "bucket".into(),
                resource_id: self.bucket.as_bytes().to_vec(),
            }),
            action: INTEGRITY_ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            // field 13 (trace_id) stays unset: no TraceContext reaches this path
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtBucketIntegrityUpdated(
                    proto::MgtBucketIntegrityUpdated {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: INTEGRITY_OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        from_generation: from,
                        to_generation: to,
                        require_whole_sha256: self.require_whole_sha256,
                        key_fingerprint: self.key_fingerprint.to_vec(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event of `from` → `to`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit row.
    pub(super) fn draft(
        self,
        from: u64,
        to: u64,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event(from, to)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC bucket integrity update: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_metadata::authority::OutboxEventDraft {
                event_id: self.outbox_event_id,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation: self.policy_generation,
                trace_id: None,
                data,
            },
            self.event_id,
        ))
    }
}

/// The dispatch answer to CP-019's write result (module docs "Answer").
pub(super) fn update_answer(
    result: Result<BucketIntegrityWritten, nv_stx_errors::NvStxError>,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                generation = w.view.generation,
                changed = w.changed,
                replayed = w.replayed,
                audit.partition = w.audit.partition,
                audit.commit_order = w.audit.commit_order,
                "SCC bucket integrity update: committed with its T1 audit row and idempotency record"
            );
            DispatchResponse {
                status: 200,
                body: view_body(&w.view),
                etag_revision: Some(w.view.generation),
                audit_ref: AuditRef {
                    stream: Some(profile_stream(scope)),
                    event_id: w.audit_event_id.to_vec(),
                    position: Some(Position::Outbox(OutboxPosition {
                        partition: u32::from(w.audit.partition),
                        commit_order: w.audit.commit_order,
                    })),
                }
                .encode_to_vec(),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC bucket integrity update refused by CP-019");
            problem(e.code(), id)
        }
    }
}

impl ProductHandler {
    /// The kernel's grant for `scope` (`NamespaceAdminOp::BucketIntegrity`) and the namespace's policy generation as
    /// the live view read it.
    fn integrity_grant(
        &self,
        scope: nv_stx_types::NamespaceScope,
        deadline_unix_ms: u64,
    ) -> Result<(nv_stx_types::context::NamespaceProfileGrant, u64), ErrorCode> {
        let policy = std::cell::Cell::new(None);
        let grant = grant_for_op(
            nv_stx_types::context::NamespaceAdminOp::BucketIntegrity,
            scope,
            deadline_unix_ms,
            nv_stx_kernel_clock::read(),
            |s| {
                let live = self.live(s)?;
                policy.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        )?;
        let policy = policy.get().ok_or(err::ERR_INTERNAL)?;
        Ok((grant, policy))
    }

    /// `metadata.bucket_integrity.get` (module docs).
    pub(super) fn bucket_integrity_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let Some(scope) = chain_scope(&request.target_chain) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        // field 4: the actor the scope names, and field 14: the generation CP-019's owner check requires
        let Some(actor) = request
            .principal
            .as_ref()
            .and_then(|p| p.to_domain())
            .map(|p| p.principal)
        else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        if request.principal_state_generation == 0 || request.if_match.is_some() {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        }
        let bucket = match body_of(&request.body, false) {
            Ok((b, _)) => b,
            Err(code) => return problem(code, id),
        };
        let (grant, _) = match self.integrity_grant(scope, request.deadline_unix_ms) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(commit) = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::CommitKind,
        >(&mut entropy) else {
            return problem(err::ERR_INTERNAL, id);
        };
        // the grant was minted for this operation, so this never refuses
        let Ok(md_scope) =
            nv_stx_metadata::authority::MetadataScope::for_bucket_integrity(grant, commit, actor)
        else {
            return problem(err::ERR_INTERNAL, id);
        };
        match self.rt.block_on(get_bucket_integrity(
            self.authority.authority(),
            &md_scope,
            bucket,
            actor,
            request.principal_state_generation,
        )) {
            Ok(view) => DispatchResponse {
                status: 200,
                body: view_body(&view),
                etag_revision: Some(view.generation),
                audit_ref: Vec::new(),
            },
            Err(e) => {
                tracing::warn!(code = %e.code(), "SCC bucket integrity read refused by CP-019");
                problem(e.code(), id)
            }
        }
    }

    /// `metadata.bucket_integrity.update` (module docs).
    pub(super) fn bucket_integrity_update(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match update_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        // a live audit source names this process's real boot epoch, never 0; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let scope = input.scope;
        let (grant, policy_generation) = match self.integrity_grant(scope, request.deadline_unix_ms)
        {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        // CommitId (0x0013), AuditEventId (0x00A3) and OutboxEventId (0x0022) are the storage kernel's to mint (SEAM-02)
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
        );
        let (Ok(commit), Ok(audit_event), Ok(outbox_event)) = ids else {
            tracing::error!(
                "SCC bucket integrity update: no CommitId, AuditEventId or OutboxEventId drawn"
            );
            return problem(err::ERR_INTERNAL, id);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let event = IntegrityEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: outbox_event,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope,
            actor: *input.caller.principal.as_bytes(),
            bucket: input.bucket,
            require_whole_sha256: input.require_whole_sha256,
            request_id: *id,
            occurred_unix_ns: now,
            key_fingerprint: input.caller.fingerprint,
            idempotency_digest: input.caller.actor_key_digest,
        };
        // the grant was minted for this operation (`integrity_grant`), so this never refuses
        let Ok(md_scope) = nv_stx_metadata::authority::MetadataScope::for_bucket_integrity(
            grant,
            commit,
            input.caller.principal,
        ) else {
            return problem(err::ERR_INTERNAL, id);
        };
        let idem = ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: INTEGRITY_OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let result = self.rt.block_on(put_bucket_integrity(
            self.authority.authority(),
            &PutBucketIntegrityRequest {
                scope: &md_scope,
                bucket: input.bucket,
                require_whole_sha256: input.require_whole_sha256,
                if_match: input.if_match,
                idem: &idem,
            },
            move |from, to| event.draft(from, to),
        ));
        update_answer(result, scope, id, commit)
    }
}

#[cfg(test)]
mod tests;
