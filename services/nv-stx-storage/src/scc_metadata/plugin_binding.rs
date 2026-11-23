//! S2.7 task 3 slice 1: CP-019's answer to an admitted `metadata.plugin_bindings.create`, the bucket owner's
//! `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings` forwarded by CP-023 (SEAM-17 §3.2.1).
//!
//! In order, a refusal at any step reading or writing nothing after it:
//! 1. the request: `target_chain` is exactly `[tenant, namespace, bucket]`, the agent filled fields 4, 9 and 14
//!    (`ERR_MALFORMED_MESSAGE` otherwise); an `If-Match` is `ERR_REVISION_CONFLICT` (a create has no revision); the
//!    body is the route's JSON (`PluginBindingCreate`, unknown members refused), every subscription passes R22's rules
//!    and names each hook once, and (S3.5 (b)) an `output.destination_grant` is the grant's canonical `gt_…` text form
//!    or 32 lower-case hex digits, not all zero (`MGT_FIELD_INVALID`, 422);
//! 2. a staged release on this node (`[dev_gate] release_digest`, else (S2.7 3e) the installed tree of the body's
//!    release, `releases/<hex>/`, whose subscriptions must all be hooks the binding resolver runs): none is
//!    `EXT_PROVIDER_MISSING` (503), a refused tree `EXT_PROVIDER_UNAVAILABLE`, so no binding is ever created that this
//!    build cannot enforce (SEAM-16 INV-EXT-18); then (slice 2) the body's `settings` against
//!    the staged release's descriptor ([`super::descriptor::binding_settings`], `MGT_FIELD_INVALID` or
//!    `MGT_FIELD_NOT_INTEGER`, 422), giving the canonical settings and the schema digest CP-019 checks against the
//!    installation's;
//! 3. this process's audit boot epoch, then the dispatch's deadline on the kernel clock and the live namespace view for
//!    the kernel's `BucketBindingGrant` (unknown namespace or another tenant's: `ERR_CONCEALED_NOT_FOUND`);
//! 4. `nv_stx_cp_019_tikv_metadata::plugin_binding::create_binding` under `MetadataScope::for_binding_admin`: the owner
//!    check, the replay, the pin, (S3.5 (b)) the output grant and the one transaction with the binding, its events, its T1 audit row
//!    (`ext.binding.created`, action 107) and its idempotency record.
//!
//! A commit or a replay answers 201 `{"binding_id","generation":"1","effective_state"}` with ETag 1 and the T1 row's
//! `AuditRef`; `effective_state` is `active` or `pending` on a create, the stored binding's state (its live row) on a
//! replay.
//!
//! S2.7 task 3 slice 3: `metadata.plugin_bindings.enable` and `.disable`, the owner's
//! `POST …/plugin-bindings/{plugin_binding_id}/enable` and `/disable`, take the same steps ([`change_input`], then the
//! shared admission and grant): `target_chain` is exactly `[tenant, namespace, bucket]` and field 6 `path_params` names
//! the binding as `plugin_binding_id`, re-parsed here (a malformed one is the concealed not-found); an enable has no body,
//! a disable the body `{"teardown": "drain" | "cancel"}` (S3.9, CT-EXT-38: `cancel` disables and bumps the generation in
//! the change's one transaction, answered 200 only once it committed, never a silent drain); an
//! enable stages the bed's `[dev_gate]` release, else (S2.7 3e, as a create) the binding's own pinned release when its
//! tree is installed on this node, and is `EXT_PROVIDER_MISSING` when neither is; a disable needs none (SEAM-16
//! INV-EXT-12). Then `change_binding` in one transaction, with its `ext.binding.enabled` (action 108) or
//! `ext.binding.disabled` (109) T1 row. A commit, a change that changed nothing and a replay answer 200 `{"binding_id","generation"}` with the
//! generation as the ETag and the T1 row's `AuditRef`.
//!
//! S2.7 task 3 slice 4: `metadata.plugin_bindings.config.get` and `.config.update`, the owner's `GET` and `PATCH
//! …/plugin-bindings/{plugin_binding_id}/config` (SEAM-17 §3.16.5/§3.16.6, the minimal subset), over the same chain,
//! field 6 and admission ([`config_get_input`], [`config_update_input`]):
//! - **GET**: no If-Match, no body, fields 4 and 14 (no key: a read); CP-019's `read_binding_config` in a transaction
//!   rolled back. 200 `{"values","revision","schema_digest"}` with the generation as the ETag, no audit (a T0 read).
//! - **PATCH**: If-Match required (`ERR_PRECONDITION_REQUIRED` without), fields 4, 9 and 14, the body
//!   `{"schema_digest","changes"}` (`MGT_FIELD_INVALID` otherwise). CP-019's `update_binding_config` runs the replay and
//!   the If-Match, then this module's apply step on the stored row: the body's `schema_digest` must be the one the
//!   binding pins (`MGT_FIELD_INVALID`, field `schema_digest`), then [`super::descriptor::binding_patch`] merges and
//!   validates under the pinned release's descriptor. The commit writes the next generation (or nothing, for unchanged
//!   values) with its `ext.binding.config_updated` T1 row ([`CONFIG_UPDATE_ACTION`]) and record. 200 with the GET's body,
//!   the generation as the ETag and the T1 row's `AuditRef`; a replay whose revision was since superseded omits
//!   `values`.
//!
//! S2.9 G3: `metadata.plugin_bindings.config_options.query`, the owner's `POST
//! …/plugin-bindings/{plugin_binding_id}/config-options/{field_id}/queries` (SEAM-17 §3.16.7, PCFG §3 L72), over the
//! same chain and admission, field 6 naming the binding then the field ([`config_options_input`]): no If-Match, fields
//! 4 and 14, the body `{draft?, search?, cursor?, page_size?}` within the callback's bounds (`MGT_FIELD_INVALID`
//! otherwise). CP-019's `read_binding` finds the owner's live row; the pinned release's descriptor must declare an
//! `options` callback for the field ([`super::descriptor::binding_options`]), which runs on the release's preview
//! worker under the broker's scope. 200 `{"options","next_cursor","options_revision"?}`, no ETag and no audit (a read);
//! no runner or no answer is `MGT_VALIDATION_UNAVAILABLE`, never an empty page.

use std::sync::Arc;

use nv_stx_cp_019_tikv_metadata::plugin_binding::ChangeAudit;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::plugin_binding::{
    EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{BindingId, BucketId, DestinationGrantId, InstallationId};

/// The operation CP-023 names through `metadata.dispatch` for the route.
pub(crate) const OP_BINDING_CREATE: &str = "metadata.plugin_bindings.create";

/// The route's registry operation (SEAM-17), recorded in the idempotency record.
const BINDING_OPERATION: &str = "namespaces.buckets.plugin_bindings.create";

/// The route's registry `audit_code` (SEAM-17; the event's `action`; nv-stx3's allocation, 94 being taken on main).
const BINDING_ACTION: u32 = 107;

/// (S2.7 3e) The hooks the binding resolver runs on a product start, by code: `put.admit` (0x0001),
/// (S3.8) `put.inspect` (0x0002, the W2 window gate `put_admit` installs), `object.pre-publish` (0x0006) and
/// `get.admit` (0x0009); (S4.23 task 5 slice 1c) and `object.committed` (0x0008), delivered by the committed feed to
/// the binding's own worker. With no `[dev_gate]` release staged, a binding that subscribes to any other hook is
/// refused before anything is read.
pub(crate) const RESOLVED_HOOKS: [u32; 5] = [
    crate::exec::binding_gate::PUT_ADMIT,
    crate::exec::binding_gate::PUT_INSPECT,
    crate::exec::binding_gate::PRE_PUBLISH,
    crate::exec::binding_gate::GET_ADMIT,
    crate::exec::binding_gate::OBJECT_COMMITTED,
];

/// (S3.3) The 201 body (`PluginBindingCreated`): the binding's ID, its generation as a JSON decimal string, and its
/// SEAM-16 §3.7.3 effective state in lowercase, so a caller can tell an Active binding from a Pending one.
pub(crate) fn created_body(
    binding: BindingId,
    generation: u64,
    effective: EffectiveState,
) -> Vec<u8> {
    let state = match effective {
        EffectiveState::Pending => "pending",
        EffectiveState::Active => "active",
        EffectiveState::Draining => "draining",
        EffectiveState::Cancelling => "cancelling",
        EffectiveState::Suspended => "suspended",
        EffectiveState::Disabled => "disabled",
        // a stored binding with no state is refused by `PluginBinding::effective`; never reached
        EffectiveState::Unspecified => "pending",
    };
    format!(
        "{{\"binding_id\":\"{}\",\"generation\":\"{generation}\",\"effective_state\":\"{state}\"}}",
        binding.to_text()
    )
    .into_bytes()
}

/// (S2.7 3e) The first subscribed hook the binding resolver does not run ([`RESOLVED_HOOKS`]), if any.
pub(crate) fn unresolved_hook(subscriptions: &[Subscription]) -> Option<u32> {
    subscriptions
        .iter()
        .map(|s| s.hook)
        .find(|h| !RESOLVED_HOOKS.contains(h))
}

/// The route's JSON body (`components.v1.json` `PluginBindingCreate`).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    installation_id: String,
    release_digest: String,
    subscriptions: Vec<SubscriptionBody>,
    /// (slice 2) the binding's `bucket_binding` settings, checked against the staged release's descriptor.
    #[serde(default)]
    settings: Option<serde_json::Value>,
    /// (S3.5 (b)) the binding's derived output: its DestinationGrant, checked by CP-019 in the create transaction.
    #[serde(default)]
    output: Option<OutputBody>,
}

/// (S3.5 (b)) SEAM-16 §3.8 `output`: only `destination_grant` is built (`prefix` is unbuilt and refused as an unknown
/// member).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputBody {
    /// The grant's canonical text form `gt_…` (as `nv-stxctl grant create` prints it) or 32 lower-case hex digits
    /// (the `[dev_worker] output_grant` form), not all zero.
    destination_grant: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionBody {
    hook: String,
    mode: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    deadline_ms: Option<u32>,
}

/// A checked create request: nothing granted, read or written yet.
#[derive(Debug, PartialEq)]
pub(super) struct CreateInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) caller: super::Caller,
    pub(super) installation: InstallationId,
    pub(super) release_digest: [u8; 32],
    /// Strictly increasing by hook code, each passing R22.
    pub(super) subscriptions: Vec<Subscription>,
    /// (slice 2) The sent settings, not yet checked: [`super::descriptor::binding_settings`] checks them once the
    /// staged release is known.
    pub(super) settings: Option<serde_json::Value>,
    /// (S3.5 (b)) The output grant as sent, not yet read: CP-019 reads and checks it in the create transaction.
    pub(super) output: Option<DestinationGrantId>,
}

/// (S3.5 (b)) A DestinationGrant ID from its canonical SEAM-02 text form `gt_…` (what `nv-stxctl grant create`
/// prints) or from 32 lower-case hex digits; `None` for anything else, or all zeros. The text form goes through the
/// SEAM-02 decoder only, so another kind's prefix, uppercase or a non-canonical spelling is refused there.
fn destination_grant_of(text: &str) -> Option<DestinationGrantId> {
    if text.starts_with("gt_") {
        return DestinationGrantId::parse_text(text).ok();
    }
    grant_hex(text)
}

/// (S3.5 (b)) A DestinationGrant ID from 32 lower-case hex digits; `None` for anything else, or all zeros.
fn grant_hex(hex: &str) -> Option<DestinationGrantId> {
    if hex.len() != 32 || !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    DestinationGrantId::from_bytes(out).ok()
}

/// The `[tenant, namespace, bucket]` a request's `target_chain` names, or `None` for any other chain.
fn chain_bucket(chain: &[dispatch::ScopeRef]) -> Option<(nv_stx_types::NamespaceScope, BucketId)> {
    let [t, n, b] = chain else { return None };
    if b.kind != ScopeKind::Bucket as i32 {
        return None;
    }
    let scope = super::chain_scope(&[t.clone(), n.clone()])?;
    let bucket = BucketId::from_bytes(<[u8; 16]>::try_from(b.id.as_slice()).ok()?).ok()?;
    Some((scope, bucket))
}

/// `sha256:<64 lowercase hex>` as its 32 bytes.
pub(super) fn sha256_text(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn mode_of(s: &str) -> Option<HookMode> {
    Some(match s {
        "sync" => HookMode::Sync,
        "streaming" => HookMode::Streaming,
        "async" => HookMode::Async,
        "job" => HookMode::Job,
        "best-effort" => HookMode::BestEffort,
        _ => return None,
    })
}

/// The body's subscriptions as R22 records, sorted by hook code; `None` for an unknown hook name or mode, a hook named
/// twice, a count outside 1..=26 or a subscription R22 refuses.
fn subscriptions_of(body: Vec<SubscriptionBody>) -> Option<Vec<Subscription>> {
    use nv_stx_metadata::records::plugin_binding::MAX_SUBSCRIPTIONS;
    if body.is_empty() || body.len() > MAX_SUBSCRIPTIONS {
        return None;
    }
    let mut out = body
        .into_iter()
        .map(|s| {
            let hook = nv_stx_extension_api::hooks::HookId::from_name(&s.hook)?;
            let sub = Subscription {
                hook: u32::from(hook.code()),
                mode: mode_of(&s.mode)? as i32,
                required: s.required,
                deadline_ms: s.deadline_ms.unwrap_or(0),
            };
            sub.check().ok().map(|()| sub)
        })
        .collect::<Option<Vec<_>>>()?;
    out.sort_by_key(|s| s.hook);
    // each hook at most once (R22: strictly increasing)
    out.windows(2).all(|w| w[0].hook < w[1].hook).then_some(out)
}

/// `request`'s [`CreateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (chain, fields 4/9/14), `ERR_REVISION_CONFLICT` (an `If-Match`), `MGT_FIELD_INVALID` (the
/// body).
pub(super) fn create_input(request: &DispatchRequest) -> Result<CreateInput, ErrorCode> {
    let (scope, bucket) = chain_bucket(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = super::caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // a create has no revision to match (the agent's RevisionRule::Create refuses it first)
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let body: CreateBody = serde_json::from_slice(&request.body).map_err(|_| invalid)?;
    let installation = body
        .installation_id
        .parse::<InstallationId>()
        .map_err(|_| invalid)?;
    let release_digest = sha256_text(&body.release_digest).ok_or(invalid)?;
    let subscriptions = subscriptions_of(body.subscriptions).ok_or(invalid)?;
    let output = match body.output {
        Some(o) => Some(destination_grant_of(&o.destination_grant).ok_or(invalid)?),
        None => None,
    };
    Ok(CreateInput {
        scope,
        bucket,
        caller,
        installation,
        release_digest,
        subscriptions,
        settings: body.settings,
        output,
    })
}

/// Everything of the create's `ext.binding.created` event but its details, which only the transaction's binding gives.
pub(super) struct BindingEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) actor: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl BindingEvent {
    /// The unencoded event of `binding` as created (SEAM-18: LEAF details, IDs, the digest and the state code only).
    pub(super) fn event(
        &self,
        binding: &PluginBinding,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
        let mut ev = self.envelope(
            nv_stx_telemetry::audit::kinds::EXT_BINDING_CREATED,
            BINDING_ACTION,
        );
        ev.details = Some(proto::AuditDetails {
            details: Some(Details::ExtBindingCreated(proto::ExtBindingCreated {
                binding_id: binding.binding_id.clone(),
                installation_id: binding.installation_id.clone(),
                release_digest: binding.release_digest.clone(),
                effective_state: u32::try_from(binding.effective_state).unwrap_or(0),
            })),
        });
        ev
    }

    /// (CT-AUZ-34 1a; nv-stx7 SEAM-14, XO grant 23 Nov 2026) The unencoded `auz.destination_grant.claimed` event, its own
    /// `event_id`, of `binding` (generation 1) claiming the second bucket's `grant` at create: the create's envelope and
    /// action (107, the claim is a step of the bind transaction), the grant as the target, IDs only in the details.
    pub(super) fn claim_event(
        &self,
        grant: DestinationGrantId,
        binding: BindingId,
        event_id: [u8; 16],
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
        let mut ev = self.envelope(
            nv_stx_telemetry::audit::kinds::AUZ_DESTINATION_GRANT_CLAIMED,
            BINDING_ACTION,
        );
        ev.event_id = event_id.to_vec();
        ev.target = Some(proto::AuditTarget {
            scope: Some(super::namespace_scope(self.scope)),
            resource_kind: "destination_grant".into(),
            resource_id: grant.as_bytes().to_vec(),
        });
        ev.details = Some(proto::AuditDetails {
            details: Some(Details::AuzDestinationGrantClaimed(
                proto::AuzDestinationGrantClaimed {
                    grant_id: grant.as_bytes().to_vec(),
                    binding_id: binding.as_bytes().to_vec(),
                    bucket_id: self.bucket.as_bytes().to_vec(),
                    binding_generation: 1,
                    actor_principal_id: self.actor.to_vec(),
                },
            )),
        });
        ev
    }

    /// (CT-AUZ-34 1a) The `audit.required` outbox draft (partition 0, its own outbox event ID) of
    /// [`Self::claim_event`], which CP-019 appends only when the bind transaction claims `grant`.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn claim_draft(
        &self,
        grant: DestinationGrantId,
        binding: BindingId,
        event_id: [u8; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId,
    ) -> Result<nv_stx_metadata::authority::OutboxEventDraft, nv_stx_errors::NvStxError> {
        let (mut draft, _) = self.draft_of(&self.claim_event(grant, binding, event_id))?;
        draft.event_id = outbox_event_id;
        Ok(draft)
    }

    /// The event's envelope of kind `kind_code` and action `action`, without details: the namespace's T1 stream, this
    /// node's storage as the live source, the bucket owner as the actor, the bucket as the target.
    pub(super) fn envelope(
        &self,
        kind_code: u32,
        action: u32,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
            mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code,
            stream: Some(super::profile_stream(self.scope)),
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
                scope: Some(super::namespace_scope(self.scope)),
                resource_kind: "bucket".into(),
                resource_id: self.bucket.as_bytes().to_vec(),
            }),
            action,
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
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event of `binding`, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
        binding: &PluginBinding,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let ev = self.event(binding);
        self.draft_of(&ev)
    }

    /// The `audit.required` outbox draft (partition 0) carrying `ev` encoded, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft_of(
        &self,
        ev: &nv_stx_telemetry::audit::proto::AuditEvent,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(ev).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                kind = ev.kind_code,
                "SCC binding route: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_metadata::authority::OutboxEventDraft {
                event_id: self.outbox_event_id,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: super::PROFILE_PARTITION,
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

/// A refusal's problem document (`ERR_INTERNAL`'s, or a bare 500, when none renders).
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

/// The dispatch answer to CP-019's result: a commit or a replay is 201 with the binding, ETag 1 and the encoded T1
/// `AuditRef` of the first commit's row; `MD_AMBIGUOUS_COMMIT` carries `commit` to reconcile by; any other refusal is
/// its registered problem document.
pub(super) fn answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::plugin_binding::BindingCreated,
        nv_stx_errors::NvStxError,
    >,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    match result {
        Ok(c) => {
            tracing::info!(
                replayed = c.replayed,
                audit.partition = c.audit.partition,
                audit.commit_order = c.audit.commit_order,
                "SCC binding create: 0x80 binding committed with its T1 audit row and idempotency record"
            );
            let mut answer = ok_answer(
                201,
                scope,
                c.binding,
                c.generation,
                c.audit,
                c.audit_event_id,
            );
            // (S3.3) a create's body also names the binding's effective state
            answer.body = created_body(c.binding, c.generation, c.effective);
            answer
        }
        Err(e) => refusal_answer(e, id, commit),
    }
}

/// A committed answer: `status` with `{"binding_id","generation"}`, the generation as the ETag and the encoded T1
/// `AuditRef` of the commit's audit row in `scope`'s namespace.
fn ok_answer(
    status: u32,
    scope: nv_stx_types::NamespaceScope,
    binding: BindingId,
    generation: u64,
    audit: nv_stx_metadata::authority::OutboxPosition,
    audit_event_id: [u8; 16],
) -> DispatchResponse {
    let audit_ref = encoded_audit_ref(scope, audit, audit_event_id);
    DispatchResponse {
        status,
        body: format!(
            "{{\"binding_id\":\"{}\",\"generation\":\"{}\"}}",
            binding.to_text(),
            generation
        )
        .into_bytes(),
        etag_revision: Some(generation),
        audit_ref,
    }
}

/// The encoded T1 `AuditRef` of a commit's audit row at `audit` in `scope`'s namespace.
fn encoded_audit_ref(
    scope: nv_stx_types::NamespaceScope,
    audit: nv_stx_metadata::authority::OutboxPosition,
    audit_event_id: [u8; 16],
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
    AuditRef {
        stream: Some(super::profile_stream(scope)),
        event_id: audit_event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(audit.partition),
            commit_order: audit.commit_order,
        })),
    }
    .encode_to_vec()
}

/// CP-019's refusal as its problem document; `MD_AMBIGUOUS_COMMIT` carries `commit` to reconcile by.
fn refusal_answer(
    e: nv_stx_errors::NvStxError,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
    if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT {
        let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
            kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
            id: commit.to_text(),
        };
        return dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
            .unwrap_or_else(|| refuse(err::ERR_INTERNAL, id));
    }
    tracing::warn!(code = %e.code(), "SCC binding route refused by CP-019");
    refuse(e.code(), id)
}

/// A binding create once admitted: the kernel's grant, the namespace's live policy generation, and the settings that
/// the staged descriptor and (S2.8) its declared validate callback accepted.
pub(super) struct CreateAdmitted {
    pub(super) grant: nv_stx_kernel::authority::BucketBindingGrant,
    pub(super) policy_generation: u64,
    pub(super) schema_digest: [u8; 32],
    pub(super) settings: Option<Vec<u8>>,
}

/// (S2.8, review H1) A binding create's grant, then its settings, in that order. The live namespace and the kernel's
/// bucket-binding grant come first, so a caller with no grant on the namespace (unknown, another tenant's or not
/// Active; or this instance not admitted) is refused before the release's validate callback is ever asked. Only then
/// are the settings (taken from `input`) checked against `descriptor` (SEAM-17 §3.16.6 step 7) and the declared
/// callback run (step 8), under the grant's `[tenant, namespace, bucket]` and the live policy generation (§3.16.7).
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` (no live, Active namespace for the scope, or a scope mismatch at the grant),
/// `ERR_DEPENDENCY_UNAVAILABLE` (any other grant refusal), then [`super::descriptor::binding_settings`]'s.
pub(super) fn grant_then_settings(
    live: &super::ProfileLive,
    local: &nv_stx_kernel::authority::LocalService,
    input: &mut CreateInput,
    deadline: nv_stx_errors::Deadline,
    descriptor: Option<&super::descriptor::StagedDescriptor>,
    runner: Option<&dyn super::descriptor::SettingsCallback>,
    release: [u8; 32],
) -> Result<CreateAdmitted, ErrorCode> {
    let Some(policy_generation) = live.namespace.as_ref().map(|n| n.policy_generation.get()) else {
        // an unknown namespace, another tenant's or not Active (the kernel would refuse the grant the same way)
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, never from the request alone
    let grant = match nv_stx_kernel::authority::mint_bucket_binding_grant(
        live,
        local,
        input.scope,
        input.bucket,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => return Err(err::ERR_CONCEALED_NOT_FOUND),
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC binding create: grant refused");
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
    };
    let (schema_digest, settings) = super::descriptor::binding_settings(
        descriptor,
        input.settings.take(),
        &super::descriptor::CallbackSite {
            runner,
            release,
            scope: input.scope,
            bucket: *input.bucket.as_bytes(),
            policy_generation,
        },
    )?;
    Ok(CreateAdmitted {
        grant,
        policy_generation,
        schema_digest,
        settings,
    })
}

impl super::ProductHandler {
    pub(super) fn create_binding(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let mut input = match create_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        // SEAM-16 INV-EXT-18: a build with no staged release creates no binding it cannot enforce: the bed's
        // `[dev_gate]` release, else (S2.7 3e) the installed tree of the binding's release, whose hooks must all be
        // ones the binding resolver runs (a binding it could not enforce is never created)
        let (staged, descriptor) = match self.staged_release {
            Some(r) => (r, self.staged_descriptor.clone()),
            None => {
                if let Some(hook) = unresolved_hook(&input.subscriptions) {
                    tracing::info!(
                        hook,
                        "SCC binding create: a hook this build's binding resolver does not run"
                    );
                    return refuse(nv_stx_errors::ext::EXT_PROVIDER_MISSING, id);
                }
                match self.installed(&input.release_digest) {
                    Ok(d) => (input.release_digest, Some(d)),
                    Err(code) => return refuse(code, id),
                }
            }
        };
        let Some(boot_epoch) = super::boot_epoch_of(self.boot_epoch) else {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return refuse(code, id),
            };
        let live = match self.live(input.scope) {
            Ok(l) => l,
            Err(code) => return refuse(code, id),
        };
        let CreateAdmitted {
            grant,
            policy_generation,
            schema_digest,
            settings,
        } = match grant_then_settings(
            &live,
            &self.local,
            &mut input,
            deadline,
            descriptor.as_deref(),
            self.callback.as_deref(),
            staged,
        ) {
            Ok(a) => a,
            Err(code) => return refuse(code, id),
        };
        // BindingId (0x0043), CommitId, AuditEventId and OutboxEventId are the storage kernel's to mint (SEAM-02)
        use nv_stx_kernel::ids::Storage;
        use nv_stx_types::id::{AuditEventKind, BindingKind, CommitKind, OutboxEventKind};
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<Storage, BindingKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, CommitKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, AuditEventKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        );
        let (Ok(binding), Ok(commit), Ok(audit_event), Ok(audit_outbox), Ok(changed_id)) = ids
        else {
            tracing::error!(
                "SCC binding create: no BindingId, CommitId, AuditEventId or OutboxEventId drawn"
            );
            return refuse(err::ERR_INTERNAL, id);
        };
        let binding: BindingId = binding;
        let now = crate::exec::audit_s1::wall_ns();
        let event = BindingEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: audit_outbox,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            bucket: input.bucket,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        // (CT-AUZ-34 1a) the output grant's claim record, its own AuditEventId and OutboxEventId: CP-019 appends it in
        // the bind transaction only if that transaction claims a second bucket's grant
        let claim_audit = match input.output {
            Some(grant) => {
                let (Ok(claim_event), Ok(claim_outbox)) = (
                    nv_stx_kernel::ids::mint::<Storage, AuditEventKind>(&mut entropy),
                    nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
                ) else {
                    tracing::error!(
                        "SCC binding create: no AuditEventId or OutboxEventId drawn for the grant claim record"
                    );
                    return refuse(err::ERR_INTERNAL, id);
                };
                match event.claim_draft(grant, binding, *claim_event.as_bytes(), claim_outbox) {
                    Ok(d) => Some(d),
                    Err(e) => return refuse(e.code(), id),
                }
            }
            None => None,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_binding_admin(
            grant,
            input.caller.principal,
            commit,
            deadline,
        );
        let req = nv_stx_cp_019_tikv_metadata::plugin_binding::BindingCreate {
            binding,
            installation: input.installation,
            release_digest: input.release_digest,
            subscriptions: input.subscriptions,
            settings,
            schema_digest,
            output: input.output,
        };
        let idem = nv_stx_cp_019_tikv_metadata::plugin_binding::CreateIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: BINDING_OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
        };
        let staging = nv_stx_cp_019_tikv_metadata::plugin_binding::StagedRelease(staged);
        let events = nv_stx_cp_019_tikv_metadata::plugin_binding::CreateEvents {
            changed_id,
            time_ns: now,
            policy_generation,
            audit: move |b: &PluginBinding| event.draft(b),
            claim_audit,
        };
        let result = self
            .rt
            .block_on(nv_stx_cp_019_tikv_metadata::plugin_binding::create_binding(
                self.authority.authority(),
                &md_scope,
                &req,
                &idem,
                &staging,
                events,
            ));
        answer(result, input.scope, id, commit)
    }

    /// The steps a binding create, enable and disable share before their IDs are drawn: this process's audit boot
    /// epoch, the dispatch's deadline on the kernel clock, and the kernel's `BucketBindingGrant` over the live namespace
    /// view (an unknown namespace, another tenant's or one not Active is the concealed not-found).
    ///
    /// # Errors
    /// The refusal's code.
    fn admit(
        &self,
        scope: nv_stx_types::NamespaceScope,
        bucket: BucketId,
        deadline_unix_ms: u64,
    ) -> Result<Admitted, ErrorCode> {
        let boot_epoch =
            super::boot_epoch_of(self.boot_epoch).ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
        let (deadline, policy_generation, grant) =
            self.bucket_grant(scope, bucket, deadline_unix_ms)?;
        Ok(Admitted {
            boot_epoch,
            deadline,
            policy_generation,
            grant,
        })
    }

    /// The steps every binding route shares, the read included (which writes no audit row, so needs no boot epoch):
    /// the dispatch's deadline on the kernel clock, the namespace's policy generation and the kernel's
    /// `BucketBindingGrant` over the live namespace view (an unknown namespace, another tenant's or one not Active is
    /// the concealed not-found).
    ///
    /// # Errors
    /// The refusal's code.
    fn bucket_grant(
        &self,
        scope: nv_stx_types::NamespaceScope,
        bucket: BucketId,
        deadline_unix_ms: u64,
    ) -> Result<
        (
            nv_stx_errors::Deadline,
            u64,
            nv_stx_types::context::BucketBindingGrant,
        ),
        ErrorCode,
    > {
        let deadline = super::deadline_of(deadline_unix_ms, nv_stx_kernel_clock::read())?;
        let live = self.live(scope)?;
        // an unknown namespace, another tenant's or not Active (the kernel would refuse the grant the same way)
        let policy_generation = live
            .namespace
            .as_ref()
            .map(|n| n.policy_generation.get())
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, never from the request alone
        let grant = match nv_stx_kernel::authority::mint_bucket_binding_grant(
            &live,
            &self.local,
            scope,
            bucket,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC binding route: grant refused");
                return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
        };
        Ok((deadline, policy_generation, grant))
    }

    /// S2.7 task 3 slice 3: the bucket owner's enable or disable of one binding (module docs of
    /// `nv_stx_cp_019_tikv_metadata::plugin_binding`), forwarded by CP-023 as `metadata.plugin_bindings.enable` or
    /// `.disable`.
    pub(super) fn change_binding(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
        change: Change,
    ) -> DispatchResponse {
        let input = match change_input(request, change) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let Admitted {
            boot_epoch,
            deadline,
            policy_generation,
            grant,
        } = match self.admit(input.scope, input.bucket, request.deadline_unix_ms) {
            Ok(a) => a,
            Err(code) => return refuse(code, id),
        };
        // CommitId, AuditEventId and OutboxEventId are the storage kernel's to mint (SEAM-02)
        use nv_stx_kernel::ids::Storage;
        use nv_stx_types::id::{AuditEventKind, CommitKind, OutboxEventKind};
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<Storage, CommitKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, AuditEventKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event), Ok(audit_outbox), Ok(changed_id)) = ids else {
            tracing::error!("SCC binding change: no CommitId, AuditEventId or OutboxEventId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let event = ChangeEvent {
            change,
            common: BindingEvent {
                event_id: *audit_event.as_bytes(),
                outbox_event_id: audit_outbox,
                commit,
                policy_generation,
                node: *self.local.issuer.node.as_bytes(),
                boot_epoch,
                scope: input.scope,
                bucket: input.bucket,
                actor: *input.caller.principal.as_bytes(),
                request_id: *id,
                occurred_unix_ns: now,
                idempotency_digest: input.caller.actor_key_digest,
            },
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_binding_admin(
            grant,
            input.caller.principal,
            commit,
            deadline,
        );
        // SEAM-16 INV-EXT-18: (enable) a binding is enabled only under a release staged on this node: the bed's
        // `[dev_gate]` release, else (S2.7 3e, as a create resolves it; S2.6 run 15 F1) the binding's own pinned release
        // when its tree is installed here, read once under this scope before the change's transaction (a pin that moves
        // in between is not staged there, so the binding stays `Pending`, fail closed); a disable needs none (INV-EXT-12)
        let staged = match (change, self.staged_release) {
            (Change::Enable, None) => {
                let row = match self.rt.block_on(
                    nv_stx_cp_019_tikv_metadata::plugin_binding::read_binding(
                        self.authority.authority(),
                        &md_scope,
                        &input.caller.principal,
                        input.binding,
                    ),
                ) {
                    Ok(b) => b,
                    Err(e) => return refuse(e.code(), id),
                };
                match enable_staged_release(self.releases.as_deref(), &row.release_digest) {
                    Ok(r) => Some(r),
                    Err(code) => return refuse(code, id),
                }
            }
            (_, s) => s,
        };
        let idem = nv_stx_cp_019_tikv_metadata::plugin_binding::CreateIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: change.operation().into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
        };
        let events = nv_stx_cp_019_tikv_metadata::plugin_binding::CreateEvents {
            changed_id,
            time_ns: now,
            policy_generation,
            audit: move |a: &ChangeAudit<'_>| event.draft(a),
            claim_audit: None,
        };
        let req = nv_stx_cp_019_tikv_metadata::plugin_binding::BindingChange {
            binding: input.binding,
            change: input.md(change),
        };
        let result = match staged {
            Some(r) => {
                self.rt
                    .block_on(nv_stx_cp_019_tikv_metadata::plugin_binding::change_binding(
                        self.authority.authority(),
                        &md_scope,
                        req,
                        &idem,
                        &nv_stx_cp_019_tikv_metadata::plugin_binding::StagedRelease(r),
                        events,
                    ))
            }
            None => self
                .rt
                .block_on(nv_stx_cp_019_tikv_metadata::plugin_binding::change_binding(
                    self.authority.authority(),
                    &md_scope,
                    req,
                    &idem,
                    &nv_stx_cp_019_tikv_metadata::plugin_binding::NothingStaged,
                    events,
                )),
        };
        change_answer(result, input.scope, id, commit)
    }
}

/// [`super::ProductHandler::admit`]'s answer.
struct Admitted {
    boot_epoch: u32,
    deadline: nv_stx_errors::Deadline,
    policy_generation: u64,
    grant: nv_stx_types::context::BucketBindingGrant,
}

/// The operation CP-023 names through `metadata.dispatch` for the enable route.
pub(crate) const OP_BINDING_ENABLE: &str = "metadata.plugin_bindings.enable";
/// The operation CP-023 names through `metadata.dispatch` for the disable route.
pub(crate) const OP_BINDING_DISABLE: &str = "metadata.plugin_bindings.disable";

/// The owner's change of one binding, as the two routes name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// `POST …/plugin-bindings/{plugin_binding_id}/enable`.
    Enable,
    /// `POST …/plugin-bindings/{plugin_binding_id}/disable`.
    Disable,
}

impl Change {
    /// The route's registry operation (SEAM-17), recorded in the idempotency record.
    fn operation(self) -> &'static str {
        match self {
            Self::Enable => "namespaces.buckets.plugin_bindings.enable",
            Self::Disable => "namespaces.buckets.plugin_bindings.disable",
        }
    }

    /// The route's registry `audit_code` (SEAM-17; the event's `action`; nv-stx3's allocation of 15 November 2026).
    fn action(self) -> u32 {
        match self {
            Self::Enable => 108,
            Self::Disable => 109,
        }
    }

    fn md(self) -> nv_stx_cp_019_tikv_metadata::plugin_binding::Change {
        match self {
            Self::Enable => nv_stx_cp_019_tikv_metadata::plugin_binding::Change::Enable,
            Self::Disable => nv_stx_cp_019_tikv_metadata::plugin_binding::Change::Disable,
        }
    }
}

/// The disable route's JSON body (`components.v1.json` `PluginBindingDisable`).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableBody {
    teardown: String,
}

/// A checked enable or disable request: nothing granted, read or written yet.
#[derive(Debug, PartialEq)]
pub(super) struct ChangeInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) binding: BindingId,
    pub(super) caller: super::Caller,
    /// (S3.9, CT-EXT-38) A disable with teardown `cancel`; `false` for an enable and a drain.
    pub(super) cancel: bool,
}

impl ChangeInput {
    /// The CP-019 change this request names for the route's `change`.
    pub(super) fn md(&self, change: Change) -> nv_stx_cp_019_tikv_metadata::plugin_binding::Change {
        match change {
            Change::Disable if self.cancel => {
                nv_stx_cp_019_tikv_metadata::plugin_binding::Change::Cancel
            }
            _ => change.md(),
        }
    }
}

/// (S2.7 task 3 slice 3) The change routes' path parameter (field 6), as the agent and CP-023 name it.
pub(crate) const PLUGIN_BINDING_ID: &str = "plugin_binding_id";

/// The binding field 6 names (nv-stx3's SEAM-17 ruling of 16 November 2026: a sub-resource of the chain's bucket, never
/// a scope): exactly one entry, [`PLUGIN_BINDING_ID`], whose text parses to a `BindingId` and is that ID's canonical
/// text; `None` otherwise. Re-parsed here, never trusted as the sender checked it.
fn binding_of(path_params: &[dispatch::PathParam]) -> Option<BindingId> {
    let [p] = path_params else { return None };
    if p.name != PLUGIN_BINDING_ID {
        return None;
    }
    let id = BindingId::parse_text(&p.value).ok()?;
    (id.to_text() == p.value).then_some(id)
}

/// `request`'s [`ChangeInput`] for `change`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (a chain other than `[tenant, namespace, bucket]`, fields 4/9/14),
/// `ERR_CONCEALED_NOT_FOUND` (field 6 names no well-formed binding: a malformed ID names none),
/// `ERR_REVISION_CONFLICT` (an `If-Match`: the route takes none), `MGT_FIELD_INVALID` (an enable with a body; a disable
/// whose body is not `{"teardown": "drain" | "cancel"}`).
pub(super) fn change_input(
    request: &DispatchRequest,
    change: Change,
) -> Result<ChangeInput, ErrorCode> {
    let (scope, bucket) = chain_bucket(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = super::caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket (CP-019)
    let binding = binding_of(&request.path_params).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    // the routes take no If-Match (the agent never forwards one for them)
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let cancel = match change {
        Change::Enable if !request.body.is_empty() => return Err(invalid),
        Change::Enable => false,
        Change::Disable => {
            let body: DisableBody = serde_json::from_slice(&request.body).map_err(|_| invalid)?;
            match body.teardown.as_str() {
                // DEV-1's drain: no in-flight work exists yet, so the binding is Disabled at once
                "drain" => false,
                // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the cancel disables and bumps the generation in one CP-019
                // transaction, never a silent drain; the old generation's output commits are fenced from that commit
                "cancel" => true,
                _ => return Err(invalid),
            }
        }
    };
    Ok(ChangeInput {
        scope,
        bucket,
        binding,
        caller,
        cancel,
    })
}

/// A change's `ext.binding.enabled` or `ext.binding.disabled` event, all but its details.
pub(super) struct ChangeEvent {
    pub(super) change: Change,
    pub(super) common: BindingEvent,
}

impl ChangeEvent {
    /// The unencoded event of `a` (SEAM-18: the create's details shape with the states before and after and both
    /// generations; IDs, digest, codes and counters only).
    pub(super) fn event(&self, a: &ChangeAudit<'_>) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
        let b = a.binding;
        let (from_state, to_state) = (a.from as u32, a.to as u32);
        let details = match self.change {
            Change::Enable => Details::ExtBindingEnabled(proto::ExtBindingEnabled {
                binding_id: b.binding_id.clone(),
                installation_id: b.installation_id.clone(),
                release_digest: b.release_digest.clone(),
                from_state,
                to_state,
                binding_generation: b.generation,
                binding_set_generation: a.binding_set_generation,
            }),
            Change::Disable => Details::ExtBindingDisabled(proto::ExtBindingDisabled {
                binding_id: b.binding_id.clone(),
                installation_id: b.installation_id.clone(),
                release_digest: b.release_digest.clone(),
                from_state,
                to_state,
                binding_generation: b.generation,
                binding_set_generation: a.binding_set_generation,
            }),
        };
        let kind = match self.change {
            Change::Enable => nv_stx_telemetry::audit::kinds::EXT_BINDING_ENABLED,
            Change::Disable => nv_stx_telemetry::audit::kinds::EXT_BINDING_DISABLED,
        };
        let mut ev = self.common.envelope(kind, self.change.action());
        ev.details = Some(proto::AuditDetails {
            details: Some(details),
        });
        ev
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event of `a`, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
        a: &ChangeAudit<'_>,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let ev = self.event(a);
        self.common.draft_of(&ev)
    }
}

/// The operation CP-023 names through `metadata.dispatch` for the read route.
pub(crate) const OP_BINDING_GET: &str = "metadata.plugin_bindings.get";

/// A checked read request: nothing granted or read yet.
#[derive(Debug, PartialEq)]
pub(super) struct ReadInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) binding: BindingId,
    /// Field 4's principal: the actor the `BindingAdmin` scope names and the owner check compares.
    pub(super) reader: nv_stx_types::id::PrincipalId,
}

/// `request`'s [`ReadInput`]. A read takes no idempotency binding (field 9 is neither required nor read), no If-Match
/// and no body.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (a chain other than `[tenant, namespace, bucket]`, field 4 absent or not a principal, field 14
/// 0), `ERR_CONCEALED_NOT_FOUND` (field 6 names no well-formed binding), `ERR_REVISION_CONFLICT` (an `If-Match`),
/// `MGT_FIELD_INVALID` (a body).
pub(super) fn read_input(request: &DispatchRequest) -> Result<ReadInput, ErrorCode> {
    let (scope, bucket) = chain_bucket(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let reader = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .map(|p| p.principal)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // the agent fills field 14 on every cluster route; without it the dispatch is not the agent's
    if request.principal_state_generation == 0 {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket (CP-019)
    let binding = binding_of(&request.path_params).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    if !request.body.is_empty() {
        return Err(nv_stx_errors::mgt::MGT_FIELD_INVALID);
    }
    Ok(ReadInput {
        scope,
        bucket,
        binding,
        reader,
    })
}

fn mode_name(mode: i32) -> Option<&'static str> {
    Some(match HookMode::try_from(mode).ok()? {
        HookMode::Sync => "sync",
        HookMode::Streaming => "streaming",
        HookMode::Async => "async",
        HookMode::Job => "job",
        HookMode::BestEffort => "best-effort",
        HookMode::Unspecified => return None,
    })
}

/// The route's `PluginBindingView` of `b` (`components.v1.json`): its ID, generation (a JSON decimal string), desired
/// and effective state, pinned release digest and subscriptions as the create's body names them (`deadline_ms` only for
/// a timed mode); `None` when a stored code has no name (a row this build cannot render, never guessed).
pub(super) fn binding_view(b: &PluginBinding) -> Option<Vec<u8>> {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, EffectiveState};
    let desired = match b.desired().ok()? {
        DesiredState::Enabled => "enabled",
        DesiredState::Disabled => "disabled",
        DesiredState::Unspecified => return None,
    };
    let effective = match b.effective().ok()? {
        EffectiveState::Pending => "pending",
        EffectiveState::Active => "active",
        EffectiveState::Draining => "draining",
        EffectiveState::Cancelling => "cancelling",
        EffectiveState::Suspended => "suspended",
        EffectiveState::Disabled => "disabled",
        EffectiveState::Unspecified => return None,
    };
    let release: String = b
        .release()
        .ok()?
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let subscriptions = b
        .subscriptions
        .iter()
        .map(|s| {
            let hook = nv_stx_extension_api::hooks::HookId::from_code(u16::try_from(s.hook).ok()?)?;
            let mut item = serde_json::json!({
                "hook": hook.name(),
                "mode": mode_name(s.mode)?,
                "required": s.required,
            });
            if s.deadline_ms != 0 {
                item.as_object_mut()?
                    .insert("deadline_ms".to_owned(), s.deadline_ms.into());
            }
            Some(item)
        })
        .collect::<Option<Vec<_>>>()?;
    serde_json::to_vec(&serde_json::json!({
        "binding_id": b.binding().ok()?.to_text(),
        "generation": b.generation.to_string(),
        "desired_state": desired,
        "effective_state": effective,
        "release_digest": format!("sha256:{release}"),
        "subscriptions": subscriptions,
    }))
    .ok()
}

impl super::ProductHandler {
    /// The bucket owner's read of one binding (`GET …/plugin-bindings/{plugin_binding_id}`), forwarded by CP-023 as
    /// `metadata.plugin_bindings.get`: [`read_input`], the kernel's `BucketBindingGrant` as for a change, then
    /// `nv_stx_cp_019_tikv_metadata::plugin_binding::read_binding` under the same `BindingAdmin` scope (one unlocked
    /// read-only transaction; the owner check and the live-row lookup the change uses). 200 with the
    /// [`binding_view`] and the generation as the ETag; no audit row (a read), so no `AuditRef`. Every concealed cause
    /// is the one `ERR_CONCEALED_NOT_FOUND` document.
    pub(super) fn read_binding(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match read_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let (deadline, _, grant) =
            match self.bucket_grant(input.scope, input.bucket, request.deadline_unix_ms) {
                Ok(g) => g,
                Err(code) => return refuse(code, id),
            };
        // the scope's reconcile identity (BindingAdmin is self-marked); the read never commits, so it is never used
        use nv_stx_kernel::ids::Storage;
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(commit) =
            nv_stx_kernel::ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut entropy)
        else {
            tracing::error!("SCC binding read: no CommitId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_binding_admin(
            grant,
            input.reader,
            commit,
            deadline,
        );
        let read = self
            .rt
            .block_on(nv_stx_cp_019_tikv_metadata::plugin_binding::read_binding(
                self.authority.authority(),
                &md_scope,
                &input.reader,
                input.binding,
            ));
        read_answer(read, id)
    }
}

/// The dispatch answer to CP-019's read: 200 with the view and the generation as the ETag, or the refusal's problem
/// document (a row this build cannot render is `ERR_INTERNAL`, never a partial view).
pub(super) fn read_answer(
    read: Result<PluginBinding, nv_stx_errors::NvStxError>,
    id: &[u8; 16],
) -> DispatchResponse {
    let b = match read {
        Ok(b) => b,
        Err(e) => {
            if e.code() != err::ERR_CONCEALED_NOT_FOUND {
                tracing::warn!(code = %e.code(), "SCC binding read refused by CP-019");
            }
            return refuse(e.code(), id);
        }
    };
    let Some(body) = binding_view(&b) else {
        tracing::error!(
            generation = b.generation,
            "SCC binding read: the stored binding has a code this build cannot name; refused"
        );
        return refuse(err::ERR_INTERNAL, id);
    };
    DispatchResponse {
        status: 200,
        body,
        etag_revision: Some(b.generation),
        audit_ref: Vec::new(),
    }
}

/// The dispatch answer to CP-019's result of a change: a commit (a change or none) or a replay is 200 with the binding,
/// its generation as the ETag and the encoded T1 `AuditRef` of the first commit's row; `MD_AMBIGUOUS_COMMIT` carries
/// `commit` to reconcile by; any other refusal is its registered problem document.
pub(super) fn change_answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::plugin_binding::BindingChangeDone,
        nv_stx_errors::NvStxError,
    >,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    match result {
        Ok(c) => {
            tracing::info!(
                replayed = c.replayed,
                changed = c.changed,
                generation = c.generation,
                audit.partition = c.audit.partition,
                audit.commit_order = c.audit.commit_order,
                "SCC binding change: committed with its T1 audit row and idempotency record"
            );
            ok_answer(
                200,
                scope,
                c.binding,
                c.generation,
                c.audit,
                c.audit_event_id,
            )
        }
        Err(e) => refusal_answer(e, id, commit),
    }
}

/// (S2.7 task 3 slice 4) The operation CP-023 names through `metadata.dispatch` for `GET …/config`.
pub(crate) const OP_BINDING_CONFIG_GET: &str = "metadata.plugin_bindings.config.get";
/// (S2.7 task 3 slice 4) The operation CP-023 names through `metadata.dispatch` for `PATCH …/config`.
pub(crate) const OP_BINDING_CONFIG_UPDATE: &str = "metadata.plugin_bindings.config.update";

/// The PATCH route's registry operation (SEAM-17), recorded in the idempotency record.
pub(crate) const CONFIG_UPDATE_OPERATION: &str = "namespaces.buckets.plugin_bindings.config.update";

/// The PATCH route's registry `audit_code`, the `ext.binding.config_updated` event's `action` (proposed; the SEAM-17/18
/// owner nv-stx3's confirmation pending: one constant to swap, held to the registry row by a test).
pub(crate) const CONFIG_UPDATE_ACTION: u32 = 117;

/// A checked `GET …/config`: nothing granted or read yet.
#[derive(Debug, PartialEq)]
pub(super) struct ConfigGetInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) binding: BindingId,
    pub(super) actor: nv_stx_types::id::PrincipalId,
}

/// `request`'s [`ConfigGetInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (a chain other than `[tenant, namespace, bucket]`, no field 4 or 14, a body),
/// `ERR_CONCEALED_NOT_FOUND` (field 6 names no well-formed binding), `ERR_REVISION_CONFLICT` (an If-Match: the route
/// takes none).
pub(super) fn config_get_input(request: &DispatchRequest) -> Result<ConfigGetInput, ErrorCode> {
    let (scope, bucket) = chain_bucket(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4 and 14: the actor CP-019's owner check reads, at the session's generation (a read has no key)
    let actor = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .map(|p| p.principal)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    if request.principal_state_generation == 0 || !request.body.is_empty() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket (CP-019)
    let binding = binding_of(&request.path_params).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    Ok(ConfigGetInput {
        scope,
        bucket,
        binding,
        actor,
    })
}

/// (S2.9 G3) The operation CP-023 names through `metadata.dispatch` for `POST …/config-options/{field_id}/queries`.
pub(crate) const OP_BINDING_CONFIG_OPTIONS: &str = "metadata.plugin_bindings.config_options.query";

/// (S2.9 G3) The options route's second path parameter, as the agent names it in field 6.
pub(crate) const FIELD_ID: &str = "field_id";

/// (S2.9 G3) The page size of an options query that names none: SEAM-17 §3.5's default page, inside the callback's
/// `page_size` bound (1..=200, SEAM-17 §3.16.7).
const DEFAULT_OPTIONS_PAGE: u16 = 100;

/// (S2.9 G3) The options route's JSON body (`components.v1.json` `PluginBindingConfigOptionsQuery`); every member is
/// optional, and an empty body is `{}`.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionsQueryBody {
    #[serde(default)]
    draft: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    page_size: Option<u16>,
}

/// (S2.9 G3) A checked `POST …/config-options/{field_id}/queries`: nothing granted or read yet. The query holds the
/// field, page size, search and cursor within the callback's bounds; its scope is set only after the grant.
#[derive(Debug, PartialEq)]
pub(super) struct ConfigOptionsInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) binding: BindingId,
    pub(super) actor: nv_stx_types::id::PrincipalId,
    pub(super) query: nv_stx_extension::rpc::callback::OptionsQuery,
}

/// The binding and field an options request's field 6 names: exactly [`PLUGIN_BINDING_ID`] (as [`binding_of`] reads
/// it) then [`FIELD_ID`]; `None` otherwise.
fn binding_field_of(path_params: &[dispatch::PathParam]) -> Option<(BindingId, &str)> {
    let [b, f] = path_params else { return None };
    if f.name != FIELD_ID {
        return None;
    }
    Some((binding_of(std::slice::from_ref(b))?, f.value.as_str()))
}

/// `request`'s [`ConfigOptionsInput`]. A read: no idempotency binding, no If-Match.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (a chain other than `[tenant, namespace, bucket]`, no field 4 or 14),
/// `ERR_CONCEALED_NOT_FOUND` (field 6 names no well-formed binding and field), `ERR_REVISION_CONFLICT` (an If-Match),
/// `MGT_FIELD_INVALID` (a body other than the route's, or a field ID, page size, search, cursor or draft outside the
/// callback's bounds).
pub(super) fn config_options_input(
    request: &DispatchRequest,
) -> Result<ConfigOptionsInput, ErrorCode> {
    use nv_stx_extension::rpc::callback::OptionsQuery;
    let (scope, bucket) = chain_bucket(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let actor = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .map(|p| p.principal)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    if request.principal_state_generation == 0 {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket (CP-019)
    let (binding, field) =
        binding_field_of(&request.path_params).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    // an object only: serde would read a JSON array as the struct's members in order
    let body: OptionsQueryBody = if request.body.is_empty() {
        OptionsQueryBody::default()
    } else {
        serde_json::from_slice::<serde_json::Value>(&request.body)
            .ok()
            .filter(serde_json::Value::is_object)
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or(invalid)?
    };
    let mut query = OptionsQuery::new(field, body.page_size.unwrap_or(DEFAULT_OPTIONS_PAGE))
        .map_err(|_| invalid)?;
    if let Some(s) = &body.search {
        query = query.search(s).map_err(|_| invalid)?;
    }
    if let Some(c) = &body.cursor {
        query = query.cursor(c).map_err(|_| invalid)?;
    }
    // Rule (SEAM-17 §3.16.7): the draft is bounded as the callback's dependencies are (field IDs, 16 KiB in all), and
    // only declared dependencies are carried: the admitted descriptor profile declares none yet, so none is sent
    body.draft
        .iter()
        .try_fold(query.clone(), |q, (f, v)| q.dependency(f, &v.to_string()))
        .map_err(|_| invalid)?;
    Ok(ConfigOptionsInput {
        scope,
        bucket,
        binding,
        actor,
        query,
    })
}

/// (S2.9 G3) The options route's answer body (`components.v1.json` `PluginBindingConfigOptionsPage`): the page's
/// choices in the worker's order (`reason` only when stated), `next_cursor` (`null` on the last page) and
/// `options_revision` as a JSON decimal string when stated.
pub(super) fn options_body(
    page: &nv_stx_extension::rpc::callback::OptionsPage,
) -> Result<Vec<u8>, ErrorCode> {
    let options: Vec<serde_json::Value> = page
        .options
        .iter()
        .map(|c| {
            let mut o = serde_json::json!({
                "value": c.value,
                "label": c.label,
                "available": c.available,
            });
            if !c.reason.is_empty()
                && let Some(m) = o.as_object_mut()
            {
                m.insert("reason".into(), c.reason.clone().into());
            }
            o
        })
        .collect();
    let mut body = serde_json::Map::new();
    body.insert("options".into(), options.into());
    body.insert(
        "next_cursor".into(),
        page.next_cursor
            .clone()
            .map_or(serde_json::Value::Null, Into::into),
    );
    if let Some(r) = page.options_revision {
        body.insert("options_revision".into(), r.to_string().into());
    }
    serde_json::to_vec(&body).map_err(|_| err::ERR_INTERNAL)
}

/// The PATCH route's JSON body (`components.v1.json` `PluginBindingConfigPatch`).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigPatchBody {
    schema_digest: String,
    changes: Vec<serde_json::Map<String, serde_json::Value>>,
}

/// One change of the body as the PCFG engine takes it: `{"op":"set","path","value"}` or `{"op":"unset","path"}`,
/// nothing else; `None` otherwise.
fn change_of(
    mut c: serde_json::Map<String, serde_json::Value>,
) -> Option<nv_stx_mgmt_api::pcfg::settings::Change> {
    use nv_stx_mgmt_api::pcfg::settings::Change as PcfgChange;
    let op = c.remove("op")?;
    let path = c.remove("path")?.as_str()?.to_owned();
    let value = c.remove("value");
    if !c.is_empty() {
        return None;
    }
    match (op.as_str()?, value) {
        ("set", Some(value)) => Some(PcfgChange::Set { path, value }),
        ("unset", None) => Some(PcfgChange::Unset { path }),
        _ => None,
    }
}

/// A checked `PATCH …/config`: nothing granted, read or written yet.
#[derive(Debug, PartialEq)]
pub(super) struct ConfigUpdateInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) bucket: BucketId,
    pub(super) binding: BindingId,
    pub(super) caller: super::Caller,
    pub(super) if_match: u64,
    pub(super) schema_digest: [u8; 32],
    pub(super) changes: Vec<nv_stx_mgmt_api::pcfg::settings::Change>,
}

/// `request`'s [`ConfigUpdateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (a chain other than `[tenant, namespace, bucket]`, fields 4/9/14),
/// `ERR_CONCEALED_NOT_FOUND` (field 6 names no well-formed binding), `ERR_PRECONDITION_REQUIRED` (no If-Match),
/// `MGT_FIELD_INVALID` (a body other than `{"schema_digest","changes"}` with each change well formed).
pub(super) fn config_update_input(
    request: &DispatchRequest,
) -> Result<ConfigUpdateInput, ErrorCode> {
    let (scope, bucket) = chain_bucket(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = super::caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket (CP-019)
    let binding = binding_of(&request.path_params).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    // SEAM-17 INV-MGT-11: a configuration change is never applied blind (the agent's IfMatchRequired refuses it first)
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let body: ConfigPatchBody = serde_json::from_slice(&request.body).map_err(|_| invalid)?;
    let schema_digest = sha256_text(&body.schema_digest).ok_or(invalid)?;
    let changes = body
        .changes
        .into_iter()
        .map(change_of)
        .collect::<Option<Vec<_>>>()
        .ok_or(invalid)?;
    Ok(ConfigUpdateInput {
        scope,
        bucket,
        binding,
        caller,
        if_match,
        schema_digest,
        changes,
    })
}

/// `sha256:` and the lowercase hex of `digest`.
fn digest_text(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(7 + 2 * digest.len());
    s.push_str("sha256:");
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The configuration's answer body (`components.v1.json` `PluginBindingConfig`): `values` (omitted when `values` is
/// `None`: a replay whose revision was since superseded), the generation as `revision` and the pinned `schema_digest`.
pub(super) fn config_body(
    values: Option<serde_json::Value>,
    generation: u64,
    schema_digest: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let mut body = serde_json::Map::new();
    if let Some(v) = values {
        body.insert("values".into(), v);
    }
    body.insert("revision".into(), generation.to_string().into());
    body.insert("schema_digest".into(), digest_text(schema_digest).into());
    serde_json::to_vec(&body).map_err(|_| err::ERR_INTERNAL)
}

/// A configuration change's `ext.binding.config_updated` event, all but its details.
pub(super) struct ConfigEvent {
    pub(super) common: BindingEvent,
}

impl ConfigEvent {
    /// The unencoded event of `a` (SEAM-18 ruling R27: IDs, digest, generations and the changed count; never a value,
    /// a JSON Pointer or schema text).
    pub(super) fn event(
        &self,
        a: &nv_stx_cp_019_tikv_metadata::plugin_binding::ConfigAudit<'_>,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
        let b = a.binding;
        let mut ev = self.common.envelope(
            nv_stx_telemetry::audit::kinds::EXT_BINDING_CONFIG_UPDATED,
            CONFIG_UPDATE_ACTION,
        );
        ev.details = Some(proto::AuditDetails {
            details: Some(Details::ExtBindingConfigUpdated(
                proto::ExtBindingConfigUpdated {
                    binding_id: b.binding_id.clone(),
                    installation_id: b.installation_id.clone(),
                    release_digest: b.release_digest.clone(),
                    binding_generation: b.generation,
                    binding_set_generation: a.binding_set_generation,
                    changed_count: a.changed_count,
                },
            )),
        });
        ev
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event of `a`, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
        a: &nv_stx_cp_019_tikv_metadata::plugin_binding::ConfigAudit<'_>,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let ev = self.event(a);
        self.common.draft_of(&ev)
    }
}

/// The pinned release's descriptor for a configuration change of `row`: the staged one when it is the schema the
/// binding pins (a bed `[dev_gate]` start), else (S2.9 G1) the installed tree of the release the binding pins, as a
/// binding create resolves it (`installed_release`). `None` when this node holds neither (`binding_patch` then refuses
/// any change of a configured binding `EXT_PROVIDER_MISSING`; a configless one needs no descriptor).
pub(super) fn pinned_descriptor(
    staged: Option<&Arc<super::descriptor::StagedDescriptor>>,
    releases: Option<&dyn crate::releases::ReleaseStore>,
    row: &PluginBinding,
) -> Option<Arc<super::descriptor::StagedDescriptor>> {
    if let Some(d) = staged.filter(|d| d.schema_digest().as_slice() == row.schema_digest) {
        return Some(Arc::clone(d));
    }
    if nv_stx_metadata::records::binding_settings::is_configless(&row.schema_digest) {
        return None;
    }
    let release = <[u8; 32]>::try_from(row.release_digest.as_slice()).ok()?;
    super::installed_release(releases, &release)
        .map_err(|code| {
            tracing::info!(%code, "binding config update: the pinned release is not installed here");
        })
        .ok()
}

/// The release an enable stages when no `[dev_gate]` release is (S2.7 3e, as a binding create resolves it; S2.6 run 15
/// F1): the release the binding pins, only when its tree is installed and admitted on this node (`installed_release`).
///
/// # Errors
/// `EXT_PROVIDER_MISSING` (no release store, or the release is not on this node), `EXT_PROVIDER_UNAVAILABLE` (its tree
/// is refused or withdrawn), `MD_VALUE_MALFORMED` (a stored pin that is not 32 bytes).
pub(super) fn enable_staged_release(
    releases: Option<&dyn crate::releases::ReleaseStore>,
    pinned: &[u8],
) -> Result<[u8; 32], ErrorCode> {
    let Ok(release) = <[u8; 32]>::try_from(pinned) else {
        tracing::error!(
            len = pinned.len(),
            "binding enable: the stored release pin is not 32 bytes"
        );
        return Err(nv_stx_errors::md::MD_VALUE_MALFORMED);
    };
    super::installed_release(releases, &release)?;
    Ok(release)
}

/// The apply step `update_binding_config` runs on the stored row: the request's `schema_digest` against the binding's
/// pin, then [`super::descriptor::binding_patch`] under `descriptor` with the binding's declared callback run at `site`
/// (whose release is the binding's own).
///
/// # Errors
/// `MGT_FIELD_INVALID` for another `schema_digest` (SEAM-17 §3.16.6 step 2), else `binding_patch`'s refusal.
pub(super) fn apply_patch(
    descriptor: Option<&super::descriptor::StagedDescriptor>,
    schema_digest: &[u8; 32],
    changes: &[nv_stx_mgmt_api::pcfg::settings::Change],
    row: &PluginBinding,
    site: &super::descriptor::CallbackSite<'_>,
) -> Result<nv_stx_cp_019_tikv_metadata::plugin_binding::NextSettings, ErrorCode> {
    if row.schema_digest.as_slice() != schema_digest {
        tracing::info!(
            field = "schema_digest",
            "binding config update refused: the schema digest is not the one the binding pins"
        );
        return Err(nv_stx_errors::mgt::MGT_FIELD_INVALID);
    }
    let (settings, changed_count) = super::descriptor::binding_patch(
        descriptor,
        &row.schema_digest,
        row.settings.as_deref(),
        changes,
        site,
    )?;
    Ok(nv_stx_cp_019_tikv_metadata::plugin_binding::NextSettings {
        settings,
        changed_count,
    })
}

impl super::ProductHandler {
    /// S2.7 task 3 slice 4: the bucket owner's `GET …/plugin-bindings/{plugin_binding_id}/config` (module docs).
    pub(super) fn config_get(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        let input = match config_get_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let Admitted {
            deadline, grant, ..
        } = match self.admit(input.scope, input.bucket, request.deadline_unix_ms) {
            Ok(a) => a,
            Err(code) => return refuse(code, id),
        };
        // the BindingAdmin scope carries a CommitId; a read commits nothing under it
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(commit) = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::CommitKind,
        >(&mut entropy) else {
            tracing::error!("SCC binding config read: no CommitId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_binding_admin(
            grant,
            input.actor,
            commit,
            deadline,
        );
        let read = self.rt.block_on(
            nv_stx_cp_019_tikv_metadata::plugin_binding::read_binding_config(
                self.authority.authority(),
                &md_scope,
                &input.actor,
                input.binding,
            ),
        );
        let config = match read {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(code = %e.code(), "SCC binding config read refused by CP-019");
                return refuse(e.code(), id);
            }
        };
        let body = super::descriptor::config_values(config.settings.as_deref())
            .and_then(|v| config_body(Some(v), config.generation, &config.schema_digest));
        match body {
            Ok(body) => DispatchResponse {
                status: 200,
                body,
                etag_revision: Some(config.generation),
                audit_ref: Vec::new(),
            },
            Err(code) => refuse(code, id),
        }
    }

    /// S2.9 G3: the bucket owner's `POST …/plugin-bindings/{plugin_binding_id}/config-options/{field_id}/queries`
    /// (module docs): the checked query, the kernel's grant, the owner's live binding row (CP-019's `read_binding`, one
    /// rolled-back read), then the pinned release's declared options callback at the binding's site. A read: no audit
    /// row, no ETag.
    pub(super) fn config_options(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match config_options_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let (deadline, policy_generation, grant) =
            match self.bucket_grant(input.scope, input.bucket, request.deadline_unix_ms) {
                Ok(g) => g,
                Err(code) => return refuse(code, id),
            };
        // the BindingAdmin scope carries a CommitId; a read commits nothing under it
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(commit) = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::CommitKind,
        >(&mut entropy) else {
            tracing::error!("SCC binding config options: no CommitId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_binding_admin(
            grant,
            input.actor,
            commit,
            deadline,
        );
        let read = self
            .rt
            .block_on(nv_stx_cp_019_tikv_metadata::plugin_binding::read_binding(
                self.authority.authority(),
                &md_scope,
                &input.actor,
                input.binding,
            ));
        let row = match read {
            Ok(r) => r,
            Err(e) => {
                if e.code() != err::ERR_CONCEALED_NOT_FOUND {
                    tracing::warn!(code = %e.code(), "SCC binding config options refused by CP-019");
                }
                return refuse(e.code(), id);
            }
        };
        let Ok(release) = <[u8; 32]>::try_from(row.release_digest.as_slice()) else {
            tracing::error!(
                "SCC binding config options: the stored binding pins no 32-byte release"
            );
            return refuse(err::ERR_INTERNAL, id);
        };
        // the pinned release's descriptor (staged, else installed on this node), its declared options callback on the
        // binding resolver, under the broker's scope and the live policy generation (SEAM-17 §3.16.7)
        let descriptor = pinned_descriptor(
            self.staged_descriptor.as_ref(),
            self.releases.as_deref(),
            &row,
        );
        let site = super::descriptor::CallbackSite {
            runner: self.callback.as_deref(),
            release,
            scope: input.scope,
            bucket: *input.bucket.as_bytes(),
            policy_generation,
        };
        let page = super::descriptor::binding_options(
            descriptor.as_deref(),
            &row.schema_digest,
            input.query,
            &site,
        );
        match page.and_then(|p| options_body(&p)) {
            Ok(body) => DispatchResponse {
                status: 200,
                body,
                etag_revision: None,
                audit_ref: Vec::new(),
            },
            Err(code) => refuse(code, id),
        }
    }

    /// S2.7 task 3 slice 4: the bucket owner's `PATCH …/plugin-bindings/{plugin_binding_id}/config` (module docs).
    pub(super) fn config_update(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match config_update_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let Admitted {
            boot_epoch,
            deadline,
            policy_generation,
            grant,
        } = match self.admit(input.scope, input.bucket, request.deadline_unix_ms) {
            Ok(a) => a,
            Err(code) => return refuse(code, id),
        };
        // CommitId, AuditEventId and OutboxEventId are the storage kernel's to mint (SEAM-02)
        use nv_stx_kernel::ids::Storage;
        use nv_stx_types::id::{AuditEventKind, CommitKind, OutboxEventKind};
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<Storage, CommitKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, AuditEventKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, OutboxEventKind>(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event), Ok(audit_outbox), Ok(changed_id)) = ids else {
            tracing::error!(
                "SCC binding config update: no CommitId, AuditEventId or OutboxEventId drawn"
            );
            return refuse(err::ERR_INTERNAL, id);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let event = ConfigEvent {
            common: BindingEvent {
                event_id: *audit_event.as_bytes(),
                outbox_event_id: audit_outbox,
                commit,
                policy_generation,
                node: *self.local.issuer.node.as_bytes(),
                boot_epoch,
                scope: input.scope,
                bucket: input.bucket,
                actor: *input.caller.principal.as_bytes(),
                request_id: *id,
                occurred_unix_ns: now,
                idempotency_digest: input.caller.actor_key_digest,
            },
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_binding_admin(
            grant,
            input.caller.principal,
            commit,
            deadline,
        );
        let idem = nv_stx_cp_019_tikv_metadata::plugin_binding::CreateIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: CONFIG_UPDATE_OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
        };
        let events = nv_stx_cp_019_tikv_metadata::plugin_binding::CreateEvents {
            changed_id,
            time_ns: now,
            policy_generation,
            audit: move |a: &nv_stx_cp_019_tikv_metadata::plugin_binding::ConfigAudit<'_>| {
                event.draft(a)
            },
            claim_audit: None,
        };
        // S2.9 G1/G2: the pinned release's descriptor (staged, else installed on this node) and its declared validate
        // callback on the binding resolver, under the broker's scope and the live policy generation (§3.16.7)
        let (staged, releases, runner) = (
            self.staged_descriptor.clone(),
            self.releases.clone(),
            self.callback.clone(),
        );
        let (schema_digest, changes, scope, bucket) = (
            input.schema_digest,
            input.changes,
            input.scope,
            input.bucket,
        );
        let apply = move |row: &PluginBinding| {
            let descriptor = pinned_descriptor(staged.as_ref(), releases.as_deref(), row);
            let site = super::descriptor::CallbackSite {
                runner: runner.as_deref(),
                release: <[u8; 32]>::try_from(row.release_digest.as_slice()).unwrap_or([0; 32]),
                scope,
                bucket: *bucket.as_bytes(),
                policy_generation,
            };
            apply_patch(descriptor.as_deref(), &schema_digest, &changes, row, &site)
                .map_err(|code| nv_stx_errors::NvStxError::builder(code).build())
        };
        let req = nv_stx_cp_019_tikv_metadata::plugin_binding::ConfigChange {
            binding: input.binding,
            if_match: input.if_match,
        };
        let result = self.rt.block_on(
            nv_stx_cp_019_tikv_metadata::plugin_binding::update_binding_config(
                self.authority.authority(),
                &md_scope,
                req,
                &idem,
                apply,
                events,
            ),
        );
        config_answer(result, input.scope, id, commit)
    }
}

/// The dispatch answer to CP-019's result of a configuration change: a commit (a change or none) or a replay is 200 with
/// the configuration (without `values` on a replay whose revision was since superseded), the generation as the ETag and
/// the encoded T1 `AuditRef` of the first commit's row; `MD_AMBIGUOUS_COMMIT` carries `commit` to reconcile by; any
/// other refusal is its registered problem document.
pub(super) fn config_answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::plugin_binding::BindingConfigDone,
        nv_stx_errors::NvStxError,
    >,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    let c = match result {
        Ok(c) => c,
        Err(e) => return refusal_answer(e, id, commit),
    };
    tracing::info!(
        replayed = c.replayed,
        changed = c.changed,
        generation = c.config.generation,
        audit.partition = c.audit.partition,
        audit.commit_order = c.audit.commit_order,
        "SCC binding config update: committed with its T1 audit row and idempotency record"
    );
    let values = if c.values_known {
        match super::descriptor::config_values(c.config.settings.as_deref()) {
            Ok(v) => Some(v),
            Err(code) => return refuse(code, id),
        }
    } else {
        None
    };
    match config_body(values, c.config.generation, &c.config.schema_digest) {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: Some(c.config.generation),
            audit_ref: encoded_audit_ref(scope, c.audit, c.audit_event_id),
        },
        Err(code) => refuse(code, id),
    }
}
