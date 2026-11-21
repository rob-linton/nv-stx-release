//! S4.3 slices (a)+(b): storage's answer to CP-023's forwarded `metadata.namespace_key.rewrap`, one bounded,
//! synchronous key-rewrap step (`POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap`). Shaped as the role-binding
//! write ([`super::role_binding`]): the request is checked, this process's audit boot epoch is required, the kernel
//! mints the namespace grant (operation `KeyRewrap`) over the live view, the IDs are the storage kernel's, and CP-019
//! decides, admits and finishes under the `KeyRewrapAdmin` scope (purpose 48;
//! `nv_stx_cp_019_tikv_metadata::key_rewrap`).
//!
//! Order (nothing below a refusal runs):
//! 1. **Request.** The chain is `[tenant, namespace]` (the namespace is the route path's, never the body's), fields 4,
//!    9 and 14 are present, there is no `If-Match`, and the body is exactly 24 bytes: the `KeyId`'s 16 raw bytes
//!    (non-zero) and `to_version` as a big-endian u64 (≥ 1). Anything else is `ERR_MALFORMED_MESSAGE`.
//! 2. **Decision.** CP-019's owner check for `mgmt:namespaces.keys.rewrap` and the actor's `0x0B` record, read only: a
//!    finished key answers its stored answer and the admit's audit reference (no second step, no second audit row);
//!    a key in progress is `MD_CONFLICT`; another digest under the key is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! 3. **Key and version.** The step's own checks ([`KeyRewrap::check`]), before any rewrap work: the key must be a
//!    lineage of THIS namespace (else `ERR_CONCEALED_NOT_FOUND`, the same as an unknown key), and `to_version` must be
//!    that key's current Active version (else `ERR_REVISION_CONFLICT`, 412).
//! 4. **Admit.** CP-019 commits the `0x0B` record in progress and ONE T1 audit row (`mgt.namespace.key_rewrap_step`:
//!    namespace, key, `to_version`; never key bytes or object keys).
//! 5. **Step.** [`KeyRewrap::step`]: at most 8 object versions rewrapped (SupersedingEnvelope `0x26` rows only).
//! 6. **Finish.** Under a freshly minted grant, CP-019 compares and sets the record to 200 with the answer. A finish
//!    that fails is logged and the step's answer is still returned: the key then stays in progress (a replay of it is
//!    `MD_CONFLICT`), and a new key proceeds, which the per-record fence of the `0x26` writes makes safe.
//!
//! The 200 answer is the JSON `{"key_id","to_version","rewrapped","refused":{<reason>: n},"outstanding","complete"}`
//! with the admit's T1 `AuditRef` (SEAM-17 INV-MGT-12). Without a data path that can rewrap (no `[kms]`, or no
//! `provider-cp-011` build), every request is `ERR_FEATURE_DISABLED` after the request check.

use std::collections::BTreeMap;

use prost::Message as _;

use nv_stx_types::id::KeyId;
use nv_stx_types::principal::PrincipalContext;

use super::{
    Caller, DispatchRequest, DispatchResponse, ErrorCode, PROFILE_PARTITION, ProductHandler,
    boot_epoch_of, caller_of, chain_scope, deadline_of, dispatch, err, grant_for_op,
    namespace_scope, profile_stream,
};

/// The inner operation CP-023 may name (CP-019's allowlist).
pub(crate) const OP_KEY_REWRAP: &str = "metadata.namespace_key.rewrap";

/// The route's registry operation (SEAM-17), recorded in the idempotency record.
pub(super) const OPERATION: &str = "namespaces.keys.rewrap";
/// The route's registry `audit_code` (the event's `action`).
pub(super) const ACTION: u32 = 139;
/// The inner body: the key's 16 raw bytes, then `to_version` as a big-endian u64.
const BODY_BYTES: usize = 24;
/// The most `refused` reasons an answer names; further reasons count under [`OTHER_REASON`] (the stored answer stays
/// inside the idempotency record's 512-byte bound).
pub(crate) const MAX_REASONS: usize = 6;
/// The reason further refusals are counted under once [`MAX_REASONS`] are named.
pub(crate) const OTHER_REASON: &str = "OTHER";

/// One step as the data path runs it: the namespace (the route path's), the caller's principal (each version's
/// context is minted for it), the key and target version, and the step's deadline.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StepRequest {
    pub(crate) scope: nv_stx_types::NamespaceScope,
    pub(crate) principal: PrincipalContext,
    pub(crate) key_id: KeyId,
    pub(crate) to_version: u64,
    pub(crate) deadline: nv_stx_errors::Deadline,
}

/// What one step did, by count (never key material, object keys or record IDs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StepAnswer {
    /// SupersedingEnvelope `0x26` rows this step wrote (records rewrapped).
    pub(crate) rewrapped: u64,
    /// Records (or, for a version whose rewrap failed as a whole, versions) left on their envelope, by reason.
    pub(crate) refused: BTreeMap<String, u64>,
    /// PROTECTED records of the namespace whose current envelope is still under an older version of the key, counted
    /// after the step by one rescan.
    pub(crate) outstanding: u64,
}

impl StepAnswer {
    /// Nothing outstanding and nothing refused.
    pub(crate) fn complete(&self) -> bool {
        self.outstanding == 0 && self.refused.is_empty()
    }

    /// Counts `n` refusals under `reason`, folding a reason past [`MAX_REASONS`] into [`OTHER_REASON`].
    pub(crate) fn refuse(&mut self, reason: &str, n: u64) {
        if n == 0 {
            return;
        }
        let reason = if self.refused.contains_key(reason) || self.refused.len() < MAX_REASONS - 1 {
            reason
        } else {
            OTHER_REASON
        };
        *self.refused.entry(reason.to_owned()).or_default() += n;
    }
}

/// The data path's half of a step (`crate::exec::serve::key_rewrap` in a `provider-cp-011` build).
pub(crate) trait KeyRewrap: Send + Sync {
    /// The step's checks before any rewrap work (module docs, step 3).
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for a key that is not a lineage of the namespace; `ERR_REVISION_CONFLICT` when
    /// `to_version` is not the key's current Active version; the scan's or the key service's refusal.
    fn check(&self, req: &StepRequest) -> Result<(), ErrorCode>;

    /// One step (module docs, step 5).
    ///
    /// # Errors
    /// As [`Self::check`]'s scan; a failure of one version is counted in [`StepAnswer::refused`], not returned.
    fn step(&self, req: &StepRequest) -> Result<StepAnswer, ErrorCode>;
}

/// A step's request, checked before anything is granted, read or written.
#[derive(Debug)]
pub(super) struct RewrapInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) caller: Caller,
    pub(super) principal: PrincipalContext,
    pub(super) key_id: KeyId,
    pub(super) to_version: u64,
}

/// `request`'s [`RewrapInput`] (module docs, step 1).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything else.
pub(super) fn rewrap_input(request: &DispatchRequest) -> Result<RewrapInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(malformed)?;
    if request.if_match.is_some() || request.body.len() != BODY_BYTES {
        return Err(malformed);
    }
    let (key, version) = request.body.split_at(16);
    let key_id = <[u8; 16]>::try_from(key)
        .ok()
        .and_then(|k| KeyId::from_bytes(k).ok())
        .ok_or(malformed)?;
    let to_version = <[u8; 8]>::try_from(version)
        .map(u64::from_be_bytes)
        .ok()
        .filter(|v| *v >= 1)
        .ok_or(malformed)?;
    Ok(RewrapInput {
        scope,
        caller,
        principal,
        key_id,
        to_version,
    })
}

/// The step's answer JSON (module docs).
pub(super) fn answer_json(key_id: &KeyId, to_version: u64, a: &StepAnswer) -> Vec<u8> {
    serde_json::json!({
        "key_id": key_id.to_text(),
        "to_version": to_version,
        "rewrapped": a.rewrapped,
        "refused": a.refused,
        "outstanding": a.outstanding,
        "complete": a.complete(),
    })
    .to_string()
    .into_bytes()
}

/// The `mgt.namespace.key_rewrap_step` event of one admit (SEAM-18 kind `0x0007001E`).
pub(super) struct RewrapEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) key_id: KeyId,
    pub(super) to_version: u64,
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl RewrapEvent {
    pub(super) fn event(&self) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_KEY_REWRAP_STEP,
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
                resource_kind: "key".into(),
                resource_id: self.key_id.as_bytes().to_vec(),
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
            // SEAM-18 INV-TEL-02: identifiers and the target version only
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtNamespaceKeyRewrapStep(
                    proto::MgtNamespaceKeyRewrapStep {
                        namespace_id: self.scope.namespace.as_bytes().to_vec(),
                        key_id: self.key_id.as_bytes().to_vec(),
                        to_version: self.to_version,
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event()).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC key rewrap step: the audit event was refused by its codec; nothing commits"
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

/// The encoded T1 `AuditRef` of the admit's audit row.
fn audit_ref(
    scope: nv_stx_types::NamespaceScope,
    audit: &nv_stx_cp_019_tikv_metadata::key_rewrap::RewrapAudit,
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    AuditRef {
        stream: Some(profile_stream(scope)),
        event_id: audit.event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(audit.at.partition),
            commit_order: audit.at.commit_order,
        })),
    }
    .encode_to_vec()
}

/// A 200 with `answer` and the admit's audit reference.
fn answered(
    scope: nv_stx_types::NamespaceScope,
    answer: Vec<u8>,
    audit: &nv_stx_cp_019_tikv_metadata::key_rewrap::RewrapAudit,
) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: answer,
        etag_revision: None,
        audit_ref: audit_ref(scope, audit),
    }
}

/// The three IDs one transaction of the step draws from the storage kernel: a commit, an audit event and an outbox
/// event.
fn mint_ids() -> Option<(
    nv_stx_types::id::CommitId,
    nv_stx_types::id::AuditEventId,
    nv_stx_types::id::OutboxEventId,
)> {
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let ids = (
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::OutboxEventKind>(
            &mut entropy,
        ),
    );
    match ids {
        (Ok(c), Ok(a), Ok(o)) => Some((c, a, o)),
        _ => None,
    }
}

impl ProductHandler {
    /// (S4.18 B3a pattern) This handler serving `metadata.namespace_key.rewrap` through `rewrap`.
    #[must_use]
    #[cfg_attr(
        not(feature = "provider-cp-011"),
        allow(dead_code, reason = "only a CP-011 build has a step to serve")
    )]
    pub(crate) fn with_key_rewrap(mut self, rewrap: Option<std::sync::Arc<dyn KeyRewrap>>) -> Self {
        self.rewrap = rewrap;
        self
    }

    /// The `KeyRewrapAdmin` scope of one transaction of the step, under a grant minted now.
    fn rewrap_scope(
        &self,
        input: &RewrapInput,
        deadline_unix_ms: u64,
        commit: nv_stx_types::id::CommitId,
        policy: &std::cell::Cell<Option<u64>>,
    ) -> Result<nv_stx_metadata::authority::MetadataScope, ErrorCode> {
        let grant = grant_for_op(
            nv_stx_types::context::NamespaceAdminOp::KeyRewrap,
            input.scope,
            deadline_unix_ms,
            nv_stx_kernel_clock::read(),
            |s| {
                let live = self.live(s)?;
                policy.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        )?;
        // the grant was minted for this operation (`grant_for_op`), so this never refuses
        nv_stx_metadata::authority::MetadataScope::for_key_rewrap_admin(
            grant,
            commit,
            input.caller.principal,
        )
        .map_err(|_| err::ERR_INTERNAL)
    }

    /// One forwarded key-rewrap step (module docs).
    pub(super) fn key_rewrap(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        use nv_stx_cp_019_tikv_metadata::key_rewrap::{
            RewrapAdmission, admit_rewrap_step, decide_rewrap_step, finish_rewrap_step,
        };
        let refuse = |code: ErrorCode| {
            dispatch::problem_response(code, id).unwrap_or_else(|| {
                tracing::error!(code = %code, "SCC key rewrap step: a refusal rendered no problem document");
                DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                }
            })
        };
        let refused = |e: &nv_stx_errors::NvStxError| {
            tracing::warn!(code = %e.code(), "SCC key rewrap step refused by CP-019");
            refuse(e.code())
        };
        let input = match rewrap_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code),
        };
        let Some(rewrap) = self.rewrap.as_ref() else {
            tracing::warn!("SCC key rewrap step: no data path can rewrap on this node; refused");
            return refuse(err::ERR_FEATURE_DISABLED);
        };
        // a live audit source names this process's real boot epoch; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let deadline = match deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
            Ok(d) => d,
            Err(code) => return refuse(code),
        };
        let Some((commit, audit_event, outbox_event)) = mint_ids() else {
            tracing::error!(
                "SCC key rewrap step: no CommitId, AuditEventId or OutboxEventId drawn"
            );
            return refuse(err::ERR_INTERNAL);
        };
        let policy = std::cell::Cell::new(None);
        let md_scope = match self.rewrap_scope(&input, request.deadline_unix_ms, commit, &policy) {
            Ok(s) => s,
            Err(code) => return refuse(code),
        };
        let Some(policy_generation) = policy.get() else {
            return refuse(err::ERR_INTERNAL);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let idem = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let authority = self.authority.authority();
        // step 2: the decision and the key's record, before any other read
        match self
            .rt
            .block_on(decide_rewrap_step(authority, &md_scope, &idem))
        {
            Ok(RewrapAdmission::Replay { answer, audit }) => {
                tracing::info!("SCC key rewrap step: a replay answered from its record");
                return answered(input.scope, answer, &audit);
            }
            Ok(RewrapAdmission::Fresh(_)) => {}
            Err(e) => return refused(&e),
        }
        let step = StepRequest {
            scope: input.scope,
            principal: input.principal,
            key_id: input.key_id,
            to_version: input.to_version,
            deadline,
        };
        // step 3: SEAM-15: the key is this namespace's, and the target its current Active version, before any work
        if let Err(code) = rewrap.check(&step) {
            tracing::warn!(code = %code, "SCC key rewrap step: refused before the admit");
            return refuse(code);
        }
        // step 4: the record in progress and the ONE T1 audit row, before any rewrap work
        let event = RewrapEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: outbox_event,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            actor: *input.caller.principal.as_bytes(),
            key_id: input.key_id,
            to_version: input.to_version,
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        let audit =
            match self
                .rt
                .block_on(admit_rewrap_step(authority, &md_scope, &idem, move || {
                    event.draft()
                })) {
                Ok(RewrapAdmission::Fresh(Some(audit))) => audit,
                // a concurrent admit of the same key finished first: its answer, no step here
                Ok(RewrapAdmission::Replay { answer, audit }) => {
                    return answered(input.scope, answer, &audit);
                }
                Ok(RewrapAdmission::Fresh(None)) => return refuse(err::ERR_INTERNAL),
                Err(e) => return refused(&e),
            };
        // step 5: the step itself (0x26 rows only)
        let answer = match rewrap.step(&step) {
            Ok(a) => a,
            Err(code) => {
                // the admit's record stays in progress; a new key proceeds (module docs, step 6)
                tracing::warn!(code = %code, "SCC key rewrap step: the step failed after its admit");
                return refuse(code);
            }
        };
        let body = answer_json(&input.key_id, input.to_version, &answer);
        tracing::info!(
            rewrapped = answer.rewrapped,
            refused = answer.refused.values().sum::<u64>(),
            outstanding = answer.outstanding,
            complete = answer.complete(),
            "SCC key rewrap step answered"
        );
        // step 6: the finish, under a grant minted now (the admit's may have expired during the step)
        let finished = mint_ids()
            .ok_or(err::ERR_INTERNAL)
            .and_then(|(c, _, _)| self.rewrap_scope(&input, request.deadline_unix_ms, c, &policy))
            .and_then(|s| {
                self.rt
                    .block_on(finish_rewrap_step(authority, &s, &idem, &body))
                    .map_err(|e| e.code())
            });
        if let Err(code) = finished {
            tracing::warn!(code = %code, "SCC key rewrap step: the finish did not commit; the key stays in progress");
        }
        answered(input.scope, body, &audit)
    }
}

#[cfg(test)]
mod tests;
