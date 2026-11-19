//! S2.7 task 3 slice 1: CP-019's answer to an admitted `metadata.plugin_bindings.create`, the bucket owner's
//! `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings` forwarded by CP-023 (SEAM-17 §3.2.1).
//!
//! In order, a refusal at any step reading or writing nothing after it:
//! 1. the request: `target_chain` is exactly `[tenant, namespace, bucket]`, the agent filled fields 4, 9 and 14
//!    (`ERR_MALFORMED_MESSAGE` otherwise); an `If-Match` is `ERR_REVISION_CONFLICT` (a create has no revision); the
//!    body is the route's JSON (`PluginBindingCreate`, unknown members refused), every subscription passes R22's rules
//!    and names each hook once, and (S3.5 (b)) an `output.destination_grant` is 32 lower-case hex digits, not all
//!    zero (`MGT_FIELD_INVALID`, 422);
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
//! A commit or a replay answers 201 `{"binding_id","generation":"1"}` with ETag 1 and the T1 row's `AuditRef`.

use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::plugin_binding::{HookMode, PluginBinding, Subscription};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{BindingId, BucketId, DestinationGrantId, InstallationId};

/// The operation CP-023 names through `metadata.dispatch` for the route.
pub(crate) const OP_BINDING_CREATE: &str = "metadata.plugin_bindings.create";

/// The route's registry operation (SEAM-17), recorded in the idempotency record.
const BINDING_OPERATION: &str = "namespaces.buckets.plugin_bindings.create";

/// The route's registry `audit_code` (SEAM-17; the event's `action`; nv-stx3's allocation, 94 being taken on main).
const BINDING_ACTION: u32 = 107;

/// (S2.7 3e) The hooks the binding resolver runs on a product start, by code: `put.admit` (0x0001),
/// `object.pre-publish` (0x0006) and `get.admit` (0x0009); (S4.23 task 5 slice 1c) and `object.committed` (0x0008),
/// delivered by the committed feed to the binding's own worker. With no `[dev_gate]` release staged, a binding that
/// subscribes to any other hook is refused before anything is read.
pub(crate) const RESOLVED_HOOKS: [u32; 4] = [
    crate::exec::binding_gate::PUT_ADMIT,
    crate::exec::binding_gate::PRE_PUBLISH,
    crate::exec::binding_gate::GET_ADMIT,
    crate::exec::binding_gate::OBJECT_COMMITTED,
];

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
    /// 32 lower-case hex digits, not all zero (the `[dev_worker] output_grant` form).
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
        Some(o) => Some(grant_hex(&o.destination_grant).ok_or(invalid)?),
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
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::EXT_BINDING_CREATED,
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
            action: BINDING_ACTION,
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
                details: Some(Details::ExtBindingCreated(proto::ExtBindingCreated {
                    binding_id: binding.binding_id.clone(),
                    installation_id: binding.installation_id.clone(),
                    release_digest: binding.release_digest.clone(),
                    effective_state: u32::try_from(binding.effective_state).unwrap_or(0),
                })),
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
        let data = nv_stx_telemetry::audit::encode(&self.event(binding)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC binding create: the audit event was refused by its codec; nothing commits"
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
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
    match result {
        Ok(c) => {
            tracing::info!(
                replayed = c.replayed,
                audit.partition = c.audit.partition,
                audit.commit_order = c.audit.commit_order,
                "SCC binding create: 0x80 binding committed with its T1 audit row and idempotency record"
            );
            let audit_ref = AuditRef {
                stream: Some(super::profile_stream(scope)),
                event_id: c.audit_event_id.to_vec(),
                position: Some(Position::Outbox(OutboxPosition {
                    partition: u32::from(c.audit.partition),
                    commit_order: c.audit.commit_order,
                })),
            }
            .encode_to_vec();
            DispatchResponse {
                status: 201,
                body: format!(
                    "{{\"binding_id\":\"{}\",\"generation\":\"{}\"}}",
                    c.binding.to_text(),
                    c.generation
                )
                .into_bytes(),
                etag_revision: Some(c.generation),
                audit_ref,
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| refuse(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC binding create refused by CP-019");
            refuse(e.code(), id)
        }
    }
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
}
