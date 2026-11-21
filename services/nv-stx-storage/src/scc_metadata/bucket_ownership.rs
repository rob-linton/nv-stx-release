//! S4.19 T3: storage's answer to CP-023's forwarded `metadata.bucket_ownership.transfer` (SEAM-17 §3.2.1; route
//! `namespaces.buckets.ownership.transfer`, `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/ownership`), shaped
//! as the role-binding write's ([`super::role_binding`]): the metering switch is read first, then the request is
//! checked, this process's audit boot epoch is required, the kernel mints the namespace grant over the live view for
//! `NamespaceAdminOp::BucketOwnershipTransfer`, the IDs are the storage kernel's, and CP-019 writes under the
//! `BucketOwnershipAdmin` scope (purpose 40; `nv_stx_cp_019_tikv_metadata::bucket_ownership`).
//!
//! - **Metering.** This exec host's EFFECTIVE metering switch (the value its PUT publishers pass to `capture_put`,
//!   handed over at start: `serve.rs`, [`super::ProductHandler::with_metering`]) goes to CP-019 with the request.
//!   (S4.19 PR-B) With it on, the transfer needs the bucket's counted history and commits its SEAM-25
//!   `AttributionTransfer` evidence with the owner change (`nv_stx_cp_019_tikv_metadata::owner_transfer`); with it
//!   off, no evidence. A switch that was never handed over is still `ERR_FEATURE_PLANNED` before anything is read or
//!   written (fail closed: an unknown switch never commits an owner change without its evidence). Nothing here turns
//!   metering on: `[billing] metering_enabled` stays off by default (`config.rs`).
//! - **Request.** The chain is `[tenant, namespace]`, fields 4, 9 and 14 are present ([`super::caller_of`]), `If-Match`
//!   is required (the bucket's policy generation, >= 1), field 6 is exactly `bucket_id` (a text that is no BucketId is
//!   the concealed not-found), and the body is exactly `{"new_owner_principal_id": "<PrincipalId text>"}`.
//! - **Answer.** 200 with `{"bucket_id","owner_principal_id","etag"}`, the new policy generation as its revision and the
//!   encoded T1 `AuditRef` of its row (a replay answers the first commit's). `MD_AMBIGUOUS_COMMIT` carries the commit to
//!   reconcile by; any other refusal is its registered problem document.
// SEAM-21 INV-ADM-15: (S4.19 PR-B) capacity, level move and attribution are CP-019's, in the owner change's transaction;
// the §3.10 drain is owed

use prost::Message as _;

use nv_stx_kernel::resources::metering::Metering;
use nv_stx_types::id::{BucketId, PrincipalId};

use super::{
    Caller, DispatchRequest, DispatchResponse, ErrorCode, PROFILE_PARTITION, ProductHandler,
    boot_epoch_of, caller_of, chain_scope, dispatch, err, grant_for_op, namespace_scope,
    profile_stream,
};

/// The inner transfer CP-023 may name (CP-019's allowlist).
pub(crate) const OP_BUCKET_OWNERSHIP_TRANSFER: &str = "metadata.bucket_ownership.transfer";
/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
pub(super) const TRANSFER_OPERATION: &str = "namespaces.buckets.ownership.transfer";
/// The route's registry `audit_code` (the event's `action`).
pub(super) const TRANSFER_ACTION: u32 = 120;
/// The one body member.
const NEW_OWNER: &str = "new_owner_principal_id";

/// A transfer request, checked before anything is granted, read or written.
#[derive(Debug)]
pub(super) struct TransferInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) caller: Caller,
    pub(super) bucket: BucketId,
    pub(super) target: PrincipalId,
    pub(super) if_match: u64,
}

/// `request`'s [`TransferInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for another chain, an absent field 4, 9 or 14, an `If-Match` of 0, field 6 other than one
/// `bucket_id`, or another body; `ERR_PRECONDITION_REQUIRED` without `If-Match`; `ERR_CONCEALED_NOT_FOUND` for a
/// `bucket_id` that is no BucketId.
pub(super) fn transfer_input(request: &DispatchRequest) -> Result<TransferInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    // SEAM-17 INV-MGT-11: §3.3 revisions start at 1 (CP-023 answers "r0" itself)
    if if_match == 0 {
        return Err(malformed);
    }
    let [param] = request.path_params.as_slice() else {
        return Err(malformed);
    };
    if param.name != "bucket_id" {
        return Err(malformed);
    }
    let bucket = BucketId::parse_text(&param.value).map_err(|_| err::ERR_CONCEALED_NOT_FOUND)?;
    let body: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&request.body).map_err(|_| malformed)?;
    let (Some(serde_json::Value::String(t)), 1) = (body.get(NEW_OWNER), body.len()) else {
        return Err(malformed);
    };
    let target = PrincipalId::parse_text(t).map_err(|_| malformed)?;
    Ok(TransferInput {
        scope,
        caller,
        bucket,
        target,
        if_match,
    })
}

/// The metering gate, then the request: `then` (the only path to CP-019) runs only when this host's effective switch
/// is known and the request is well formed, and is given that switch.
///
/// # Errors
/// `ERR_FEATURE_PLANNED` while the metering switch was never handed over, before the request is read;
/// [`transfer_input`]'s.
pub(super) fn admit_transfer<T>(
    metering: Option<Metering>,
    request: &DispatchRequest,
    then: impl FnOnce(TransferInput, Metering) -> T,
) -> Result<T, ErrorCode> {
    // SEAM-25 INV-BIL-22: (S4.19 PR-B) a metered transfer commits its AttributionTransfer with the owner change
    // (CP-019); an UNKNOWN switch still refuses, so no owner moves without the evidence a metering host owes
    let Some(metering) = metering else {
        tracing::warn!(
            "SCC bucket ownership transfer refused: this host's metering switch is unknown"
        );
        return Err(err::ERR_FEATURE_PLANNED);
    };
    Ok(then(transfer_input(request)?, metering))
}

/// (S4.19 PR-B) The metering side of a transfer while this host's switch is on: the storage kernel's `OutboxEventId`
/// (`0x0022`) for its `metering.evidence` event, and as `transfer_operation` the route's `RequestId` `id` (the agent
/// minted it; the T1 audit event carries the same `request_id`). The route is synchronous (`async_kind` none), so no
/// SEAM-17 `OperationId` exists for it, and storage may not draw one (SEAM-02 §3.2: `0x0017` is not a kernel kind).
///
/// # Errors
/// `ERR_INTERNAL` when no `OutboxEventId` is drawn.
fn metered_transfer(
    entropy: &mut crate::exec::entropy::OsEntropy,
    id: &[u8; 16],
    now_ns: i64,
) -> Result<nv_stx_cp_019_tikv_metadata::bucket_ownership::MeteredTransfer, ErrorCode> {
    let event = nv_stx_kernel::ids::mint::<
        nv_stx_kernel::ids::Storage,
        nv_stx_types::id::OutboxEventKind,
    >(entropy)
    .map_err(|_| {
        tracing::error!(
            "SCC bucket ownership transfer: no OutboxEventId drawn for its metering evidence"
        );
        err::ERR_INTERNAL
    })?;
    Ok(
        nv_stx_cp_019_tikv_metadata::bucket_ownership::MeteredTransfer {
            event_id: event,
            transfer_operation: *id,
            trace_id: Some(*id),
            time_ns: now_ns,
        },
    )
}

/// The `mgt.bucket.ownership_transferred` event of one transfer (SEAM-18 kind `0x0007001A`; ids only).
pub(super) struct TransferEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) bucket: [u8; 16],
    pub(super) to: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl TransferEvent {
    /// The unencoded event of the move from `from`.
    pub(super) fn event(&self, from: &PrincipalId) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_BUCKET_OWNERSHIP_TRANSFERRED,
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
                resource_id: self.bucket.to_vec(),
            }),
            action: TRANSFER_ACTION,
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
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtBucketOwnershipTransferred(
                    proto::MgtBucketOwnershipTransferred {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: TRANSFER_OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        bucket_id: self.bucket.to_vec(),
                        from_principal_id: from.as_bytes().to_vec(),
                        to_principal_id: self.to.to_vec(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event of the move from `from`, and the
    /// event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
        from: &PrincipalId,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event(from)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC bucket ownership transfer: the audit event was refused by its codec; nothing commits"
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

/// The 200's body: the bucket, its new owner and the ETag of its policy generation `generation` (byte-identical on a
/// replay: the same key and digest name the same bucket and target).
pub(super) fn written_body(bucket: &BucketId, owner: &PrincipalId, generation: u64) -> Vec<u8> {
    serde_json::json!({
        "bucket_id": bucket.to_text(),
        "owner_principal_id": owner.to_text(),
        "etag": format!("\"r{generation}\""),
    })
    .to_string()
    .into_bytes()
}

/// The dispatch answer to CP-019's result (module docs "Answer").
pub(super) fn transfer_answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::bucket_ownership::OwnershipTransferred,
        nv_stx_errors::NvStxError,
    >,
    input: &TransferInput,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    let internal = || DispatchResponse {
        status: 500,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    match result {
        Ok(w) => {
            let (at, event) = w.audit;
            tracing::info!(
                generation = w.generation,
                replayed = w.replayed,
                audit.partition = at.partition,
                audit.commit_order = at.commit_order,
                "SCC bucket ownership transfer: owner, BucketPolicy and T1 audit row committed together"
            );
            DispatchResponse {
                status: 200,
                body: written_body(&input.bucket, &input.target, w.generation),
                etag_revision: Some(w.generation),
                audit_ref: AuditRef {
                    stream: Some(profile_stream(input.scope)),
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
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC bucket ownership transfer refused by CP-019");
            dispatch::problem_response(e.code(), id)
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
    }
}

impl ProductHandler {
    /// One forwarded bucket ownership transfer (module docs).
    pub(super) fn bucket_ownership_transfer(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let refuse = |code: ErrorCode| {
            dispatch::problem_response(code, id).unwrap_or_else(|| {
                tracing::error!(code = %code, "SCC bucket ownership transfer: a refusal rendered no problem document");
                DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                }
            })
        };
        match admit_transfer(self.metering, request, |input, metering| {
            self.transfer(id, request, &input, metering)
        }) {
            Ok(Ok(answer)) => answer,
            Ok(Err(code)) | Err(code) => refuse(code),
        }
    }

    /// The admitted transfer: the boot epoch, the grant, the IDs, then CP-019's one transaction.
    fn transfer(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
        input: &TransferInput,
        metering: Metering,
    ) -> Result<DispatchResponse, ErrorCode> {
        // a live audit source names this process's real boot epoch; without one nothing is written
        let boot_epoch = boot_epoch_of(self.boot_epoch).ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
        let policy = std::cell::Cell::new(None);
        let grant = grant_for_op(
            nv_stx_types::context::NamespaceAdminOp::BucketOwnershipTransfer,
            input.scope,
            request.deadline_unix_ms,
            nv_stx_kernel_clock::read(),
            |s| {
                let live = self.live(s)?;
                policy.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        )?;
        let policy_generation = policy.get().ok_or(err::ERR_INTERNAL)?;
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
                "SCC bucket ownership transfer: no CommitId, AuditEventId or OutboxEventId drawn"
            );
            return Err(err::ERR_INTERNAL);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let event = TransferEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: outbox_event,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            actor: *input.caller.principal.as_bytes(),
            bucket: *input.bucket.as_bytes(),
            to: *input.target.as_bytes(),
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        // the grant was minted for this operation (`grant_for_op`), so this never refuses
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_bucket_ownership_admin(
            grant,
            commit,
            input.caller.principal,
            input.target,
            input.bucket,
        )
        .map_err(|_| err::ERR_INTERNAL)?;
        let idem = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: TRANSFER_OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let metered = match metering {
            Metering::Disabled => None,
            Metering::Enabled => Some(metered_transfer(&mut entropy, id, now)?),
        };
        let req = nv_stx_cp_019_tikv_metadata::bucket_ownership::TransferRequest {
            bucket: input.bucket,
            target: input.target,
            expected_generation: input.if_match,
            metering: metered,
            // SEAM-21 INV-ADM-15: (XO Q2 (a)) no finite owner allowance exists on main until WP-D3-19 task 3's grants
            target_allowance: None,
        };
        let result = self.rt.block_on(
            nv_stx_cp_019_tikv_metadata::bucket_ownership::transfer_bucket_ownership(
                self.authority.authority(),
                &md_scope,
                &req,
                &idem,
                move |from: PrincipalId, _: u64, _: u64| event.draft(&from),
            ),
        );
        Ok(transfer_answer(result, input, id, commit))
    }
}

#[cfg(test)]
mod tests;
