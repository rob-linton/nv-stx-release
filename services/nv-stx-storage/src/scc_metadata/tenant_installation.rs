//! S2.7 task 3 slice 1: CP-019's answer to an admitted `metadata.tenant_plugin_installations.create`, the tenant root's
//! `POST /v1/tenants/{tenant_id}/plugin-installations` forwarded by CP-023 (SEAM-17 §3.2.1).
//!
//! In order, a refusal at any step reading or writing nothing after it:
//! 1. the request: `target_chain` is exactly `[tenant]`, the agent filled fields 4, 9 and 14 (`ERR_MALFORMED_MESSAGE`
//!    otherwise); an `If-Match` is `ERR_REVISION_CONFLICT`; the body is the route's JSON (`TenantInstallationCreate`,
//!    unknown members refused): a `sha256:` release digest, 1-26 distinct subscribable hook names, and
//!    `automatic_bucket_activation` absent or false (`MGT_FIELD_INVALID`, 422; nv-stx3's (f));
//! 2. the release staged on this node (`[dev_gate] release_digest`, else (S2.7 3e) the installed tree
//!    `releases/<hex>/` of [`crate::releases`]): none, or another, is `EXT_PROVIDER_MISSING` (503), a tree refused
//!    `EXT_PROVIDER_UNAVAILABLE`;
//! 3. this process's audit boot epoch, then the dispatch's deadline on the kernel clock and this instance's admission
//!    for the kernel's `TenantInstallationGrant`;
//! 4. `nv_stx_cp_019_tikv_metadata::tenant_installation::create_tenant_installation` under
//!    `MetadataScope::for_installation_admin`: the tenant-root check, the replay, the installation, its T2 audit event
//!    (`ext.tenant_installation.created`, action 106) and its idempotency record in one transaction.
//!
//! A commit or a replay answers 201 `{"installation_id","generation":"1"}` with ETag 1 and the T2 event's `AuditRef`.
//! The `InstallationId` (0x0042) of a TENANT installation is minted here, by the storage kernel alone (nv-stx's
//! SEAM-02 ruling of 14 November 2026); the agent never mints one for a tenant installation.
//!
//! S2.7 task 3 lend: `metadata.tenant_plugin_installations.enable` and `.disable`, the tenant root's
//! `POST /v1/tenants/{tenant_id}/plugin-installations/{installation_id}/enable` and `/disable`, take the same steps
//! ([`change_input`], then the boot epoch, deadline and grant): `target_chain` is exactly `[tenant]` and field 6
//! `path_params` names the installation as `installation_id`, re-parsed here (a malformed one is the concealed
//! not-found); neither route takes a body (`MGT_FIELD_INVALID`) or an `If-Match`. Neither needs a staged release (SEAM-16
//! INV-EXT-12): the staging check decides only an enable's effective state. Then `change_tenant_installation` in one
//! transaction, with its `ext.tenant_installation.enabled` (action 137) or `.disabled` (138) T2 event. A commit, a
//! request that changed nothing and a replay answer 200 `{"installation_id","generation"}` with the generation as the
//! ETag and the T2 event's `AuditRef`.

use nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationChangeAudit;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::plugin_binding::{HOOK_MODES, MAX_SUBSCRIPTIONS};
use nv_stx_metadata::records::tenant_installation::TenantInstallation;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{InstallationId, TenantId};

use super::plugin_binding::{refuse, sha256_text};

/// The operation CP-023 names through `metadata.dispatch` for the route.
pub(crate) const OP_INSTALLATION_CREATE: &str = "metadata.tenant_plugin_installations.create";

/// The route's registry operation (SEAM-17), recorded in the idempotency record.
const INSTALLATION_OPERATION: &str = "tenants.plugin_installations.create";

/// The route's registry `audit_code` (SEAM-17; the event's `action`; nv-stx3's allocation).
const INSTALLATION_ACTION: u32 = 106;

/// The T2 stream's partition (`audit_t2::T2_PARTITION`), as the stream's partition bytes.
const T2_PARTITION_BYTES: [u8; 2] = 0u16.to_be_bytes();

/// The route's JSON body (`components.v1.json` `TenantInstallationCreate`).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    release_digest: String,
    allowed_hooks: Vec<String>,
    #[serde(default)]
    automatic_bucket_activation: bool,
}

/// A checked create request: nothing granted, read or written yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CreateInput {
    pub(super) tenant: TenantId,
    pub(super) caller: super::Caller,
    pub(super) release_digest: [u8; 32],
    /// Strictly increasing subscribable hook codes.
    pub(super) allowed_hooks: Vec<u32>,
}

/// The body's hook names as strictly increasing subscribable codes; `None` for an unknown name, a hook no binding can
/// subscribe, a name given twice, or a count outside 1..=26.
fn hooks_of(names: &[String]) -> Option<Vec<u32>> {
    if names.is_empty() || names.len() > MAX_SUBSCRIPTIONS {
        return None;
    }
    let mut codes = names
        .iter()
        .map(|n| {
            let code = u32::from(nv_stx_extension_api::hooks::HookId::from_name(n)?.code());
            // SEAM-16 INV-EXT-18: only a hook the catalogue marks subscribable
            let subscribable = usize::try_from(code)
                .ok()
                .and_then(|i| HOOK_MODES.get(i))
                .is_some_and(|m| *m != 0);
            subscribable.then_some(code)
        })
        .collect::<Option<Vec<_>>>()?;
    codes.sort_unstable();
    codes.windows(2).all(|w| w[0] < w[1]).then_some(codes)
}

/// `request`'s [`CreateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (chain, fields 4/9/14), `ERR_REVISION_CONFLICT` (an `If-Match`), `MGT_FIELD_INVALID` (the
/// body).
pub(super) fn create_input(request: &DispatchRequest) -> Result<CreateInput, ErrorCode> {
    let [t] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let tenant = (t.kind == ScopeKind::Tenant as i32)
        .then(|| <[u8; 16]>::try_from(t.id.as_slice()).ok())
        .flatten()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = super::caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let body: CreateBody = serde_json::from_slice(&request.body).map_err(|_| invalid)?;
    // (nv-stx3's (f)) automatic activation is not a slice-1 behaviour: refused, never ignored
    if body.automatic_bucket_activation {
        return Err(invalid);
    }
    let release_digest = sha256_text(&body.release_digest).ok_or(invalid)?;
    let allowed_hooks = hooks_of(&body.allowed_hooks).ok_or(invalid)?;
    Ok(CreateInput {
        tenant,
        caller,
        release_digest,
        allowed_hooks,
    })
}

/// Everything of the create's `ext.tenant_installation.created` event but its details.
pub(super) struct InstallationEvent {
    pub(super) event_id: [u8; 16],
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) tenant: TenantId,
    pub(super) actor: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

fn tenant_stream(tenant: TenantId) -> nv_stx_telemetry::audit::proto::AuditStreamRef {
    use nv_stx_telemetry::audit::proto;
    proto::AuditStreamRef {
        scope: Some(tenant_scope(tenant)),
        stream_kind: proto::StreamKind::T2 as i32,
        partition: T2_PARTITION_BYTES.to_vec(),
    }
}

fn tenant_scope(tenant: TenantId) -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::Tenant as i32,
        tenant_id: tenant.as_bytes().to_vec(),
        ..Default::default()
    }
}

impl InstallationEvent {
    /// The unencoded event of `install` as created (SEAM-18: LEAF details, IDs, digests and codes only).
    pub(super) fn event(
        &self,
        install: &TenantInstallation,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::EXT_TENANT_INSTALLATION_CREATED,
            stream: Some(tenant_stream(self.tenant)),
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
                scope: Some(tenant_scope(self.tenant)),
                resource_kind: "tenant_installation".into(),
                resource_id: install.install_id.clone(),
            }),
            action: INSTALLATION_ACTION,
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
                details: Some(Details::ExtTenantInstallationCreated(
                    proto::ExtTenantInstallationCreated {
                        installation_id: install.install_id.clone(),
                        release_digest: install.release_digest.clone(),
                        schema_digest: install.schema_digest.clone(),
                        // packed: one byte per hook code (SEAM-18 §3.5 allows no repeated field)
                        allowed_hooks: install
                            .allowed_hooks
                            .iter()
                            .map(|h| u8::try_from(*h).unwrap_or(0))
                            .collect(),
                        generation: install.generation,
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The encoded event of `install` and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
        install: &TenantInstallation,
    ) -> Result<(Vec<u8>, [u8; 16]), nv_stx_errors::NvStxError> {
        let data = nv_stx_telemetry::audit::encode(&self.event(install)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC installation create: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((data, self.event_id))
    }
}

/// The dispatch answer to CP-019's result (as [`super::plugin_binding::answer`], with the T2 head position).
fn answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationCreated,
        nv_stx_errors::NvStxError,
    >,
    tenant: TenantId,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    match result {
        Ok(c) => {
            tracing::info!(
                replayed = c.replayed,
                audit.seq = c.audit_seq,
                "SCC installation create: 0x07 installation committed with its T2 audit event and idempotency record"
            );
            ok_answer(
                201,
                tenant,
                c.install,
                c.generation,
                c.audit_seq,
                c.audit_event_id,
            )
        }
        Err(e) => refusal_answer(e, id, commit),
    }
}

/// A committed answer: `status` with `{"installation_id","generation"}`, the generation as the ETag and the encoded T2
/// `AuditRef` (the tenant's administrative stream, partition 0, head position `seq`).
fn ok_answer(
    status: u32,
    tenant: TenantId,
    install: InstallationId,
    generation: u64,
    seq: u64,
    audit_event_id: [u8; 16],
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    use prost::Message as _;
    let audit_ref = AuditRef {
        stream: Some(tenant_stream(tenant)),
        event_id: audit_event_id.to_vec(),
        position: Some(Position::Head(HeadPosition { seq })),
    }
    .encode_to_vec();
    DispatchResponse {
        status,
        body: format!(
            "{{\"installation_id\":\"{}\",\"generation\":\"{}\"}}",
            install.to_text(),
            generation
        )
        .into_bytes(),
        etag_revision: Some(generation),
        audit_ref,
    }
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
        return nv_stx_mgmt_api::dispatch::problem_response_reconciled(
            e.code(),
            id,
            Some(reconcile),
        )
        .unwrap_or_else(|| refuse(err::ERR_INTERNAL, id));
    }
    tracing::warn!(code = %e.code(), "SCC installation route refused by CP-019");
    refuse(e.code(), id)
}

impl super::ProductHandler {
    pub(super) fn create_installation(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match create_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        // SEAM-16 INV-EXT-18: only a release this node has staged (nv-stx3's (e): by digest only): the bed's
        // `[dev_gate]` release, else (S2.7 3e) an installed release tree, whose descriptor gives the schema digest
        let (staged, schema_digest) = match self.staged_release {
            Some(r) if r == input.release_digest => (r, self.staged_schema_digest()),
            Some(_) => return refuse(nv_stx_errors::ext::EXT_PROVIDER_MISSING, id),
            None => match self.installed(&input.release_digest) {
                Ok(d) => (input.release_digest, d.schema_digest()),
                Err(code) => return refuse(code, id),
            },
        };
        let Some(boot_epoch) = super::boot_epoch_of(self.boot_epoch) else {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return refuse(code, id),
            };
        // SEAM-13 INV-ID-09: this dispatch's own admission probe; expired, revoked or invalid: no grant
        let live = crate::scc_session::AdmissionLive {
            local: self.local,
            admission: self.own.admitted_now().ok(),
        };
        let grant = match nv_stx_kernel::authority::mint_tenant_installation_grant(
            &live,
            &self.local,
            input.tenant,
            deadline,
        ) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC installation create: grant refused");
                return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // InstallationId (0x0042, a TENANT installation's: the storage kernel's alone), CommitId and AuditEventId
        use nv_stx_kernel::ids::Storage;
        use nv_stx_types::id::{AuditEventKind, CommitKind, InstallationKind};
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<Storage, InstallationKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, CommitKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, AuditEventKind>(&mut entropy),
        );
        let (Ok(install), Ok(commit), Ok(audit_event)) = ids else {
            tracing::error!(
                "SCC installation create: no InstallationId, CommitId or AuditEventId drawn"
            );
            return refuse(err::ERR_INTERNAL, id);
        };
        let install: InstallationId = install;
        let now = crate::exec::audit_s1::wall_ns();
        let event = InstallationEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            tenant: input.tenant,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_installation_admin(
            grant,
            input.caller.principal,
            commit,
            deadline,
        );
        let req = nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationCreate {
            install,
            release_digest: input.release_digest,
            allowed_hooks: input.allowed_hooks,
            schema_digest,
        };
        let idem = nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: INSTALLATION_OPERATION.into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let staging = nv_stx_cp_019_tikv_metadata::plugin_binding::StagedRelease(staged);
        let result = self.rt.block_on(
            nv_stx_cp_019_tikv_metadata::tenant_installation::create_tenant_installation(
                self.authority.authority(),
                &md_scope,
                &req,
                &idem,
                &staging,
                move |i: &TenantInstallation| event.draft(i),
            ),
        );
        answer(result, input.tenant, id, commit)
    }

    /// S2.7 task 3 lend: the tenant root's enable or disable of one installation (module docs of
    /// `nv_stx_cp_019_tikv_metadata::tenant_installation`), forwarded by CP-023 as
    /// `metadata.tenant_plugin_installations.enable` or `.disable`.
    pub(super) fn change_installation(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
        verb: Verb,
    ) -> DispatchResponse {
        let input = match change_input(request) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let Some(boot_epoch) = super::boot_epoch_of(self.boot_epoch) else {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return refuse(code, id),
            };
        // SEAM-13 INV-ID-09: this dispatch's own admission probe; expired, revoked or invalid: no grant
        let live = crate::scc_session::AdmissionLive {
            local: self.local,
            admission: self.own.admitted_now().ok(),
        };
        let grant = match nv_stx_kernel::authority::mint_tenant_installation_grant(
            &live,
            &self.local,
            input.tenant,
            deadline,
        ) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(refusal = ?e, ?verb, "SCC installation change: grant refused");
                return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // CommitId and AuditEventId are the storage kernel's to mint (SEAM-02)
        use nv_stx_kernel::ids::Storage;
        use nv_stx_types::id::{AuditEventKind, CommitKind};
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<Storage, CommitKind>(&mut entropy),
            nv_stx_kernel::ids::mint::<Storage, AuditEventKind>(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event)) = ids else {
            tracing::error!("SCC installation change: no CommitId or AuditEventId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let now = crate::exec::audit_s1::wall_ns();
        let event = InstallationEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            tenant: input.tenant,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_installation_admin(
            grant,
            input.caller.principal,
            commit,
            deadline,
        );
        let req = nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationChange {
            install: input.install,
            verb: verb.md(),
        };
        let idem = nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: verb.operation().into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let audit = move |a: &InstallationChangeAudit<'_>| event.change_draft(verb, a);
        // SEAM-16 INV-EXT-12: the staging check only decides an enable's effective state; nothing staged is no refusal
        let result = match self.staged_release {
            Some(r) => self.rt.block_on(
                nv_stx_cp_019_tikv_metadata::tenant_installation::change_tenant_installation(
                    self.authority.authority(),
                    &md_scope,
                    req,
                    &idem,
                    &nv_stx_cp_019_tikv_metadata::plugin_binding::StagedRelease(r),
                    audit,
                ),
            ),
            None => self.rt.block_on(
                nv_stx_cp_019_tikv_metadata::tenant_installation::change_tenant_installation(
                    self.authority.authority(),
                    &md_scope,
                    req,
                    &idem,
                    &nv_stx_cp_019_tikv_metadata::plugin_binding::NothingStaged,
                    audit,
                ),
            ),
        };
        match result {
            Ok(c) => {
                tracing::info!(
                    ?verb,
                    replayed = c.replayed,
                    changed = c.changed,
                    generation = c.generation,
                    audit.seq = c.audit_seq,
                    "SCC installation change: committed with its T2 audit event and idempotency record"
                );
                ok_answer(
                    200,
                    input.tenant,
                    c.install,
                    c.generation,
                    c.audit_seq,
                    c.audit_event_id,
                )
            }
            Err(e) => refusal_answer(e, id, commit),
        }
    }
}

/// The operation CP-023 names through `metadata.dispatch` for the enable route (S2.7 task 3 lend).
pub(crate) const OP_INSTALLATION_ENABLE: &str = "metadata.tenant_plugin_installations.enable";
/// The operation CP-023 names through `metadata.dispatch` for the disable route (S2.7 task 3 lend).
pub(crate) const OP_INSTALLATION_DISABLE: &str = "metadata.tenant_plugin_installations.disable";

/// (S2.7 task 3 lend) The change routes' path parameter (field 6), as the agent and CP-023 name it.
pub(crate) const INSTALLATION_ID: &str = "installation_id";

/// The tenant root's change of one installation, as the two routes name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verb {
    /// `POST /v1/tenants/{tenant_id}/plugin-installations/{installation_id}/enable`.
    Enable,
    /// `POST /v1/tenants/{tenant_id}/plugin-installations/{installation_id}/disable`.
    Disable,
}

impl Verb {
    /// The route's registry operation (SEAM-17), recorded in the idempotency record.
    fn operation(self) -> &'static str {
        match self {
            Self::Enable => "tenants.plugin_installations.enable",
            Self::Disable => "tenants.plugin_installations.disable",
        }
    }

    /// The route's registry `audit_code` (SEAM-17; the event's `action`; nv-stx3's SEAM-18 rows of 19 November 2026).
    fn action(self) -> u32 {
        match self {
            Self::Enable => 137,
            Self::Disable => 138,
        }
    }

    fn md(self) -> nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationVerb {
        use nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationVerb;
        match self {
            Self::Enable => InstallationVerb::Enable,
            Self::Disable => InstallationVerb::Disable,
        }
    }
}

/// A checked enable or disable request: nothing granted, read or written yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ChangeInput {
    pub(super) tenant: TenantId,
    pub(super) caller: super::Caller,
    pub(super) install: InstallationId,
}

/// The installation field 6 names: exactly one entry, [`INSTALLATION_ID`], whose text parses to an `InstallationId` and
/// is that ID's canonical text; `None` otherwise. Re-parsed here, never trusted as the sender checked it.
fn installation_of(path_params: &[nv_stx_mgmt_api::dispatch::PathParam]) -> Option<InstallationId> {
    let [p] = path_params else { return None };
    if p.name != INSTALLATION_ID {
        return None;
    }
    let id = InstallationId::parse_text(&p.value).ok()?;
    (id.to_text() == p.value).then_some(id)
}

/// `request`'s [`ChangeInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (a chain other than `[tenant]`, fields 4/9/14), `ERR_CONCEALED_NOT_FOUND` (field 6 names no
/// well-formed installation), `ERR_REVISION_CONFLICT` (an `If-Match`: the routes take none), `MGT_FIELD_INVALID` (a
/// body: the routes take none).
pub(super) fn change_input(request: &DispatchRequest) -> Result<ChangeInput, ErrorCode> {
    let [t] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let tenant = (t.kind == ScopeKind::Tenant as i32)
        .then(|| <[u8; 16]>::try_from(t.id.as_slice()).ok())
        .flatten()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = super::caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 INV-AUZ-15: the installation is looked up only under the chain's tenant (CP-019)
    let install = installation_of(&request.path_params).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    // the routes take no If-Match (the agent never forwards one for them)
    if request.if_match.is_some() {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    // the routes take no body (the installation record has no disable mode)
    if !request.body.is_empty() {
        return Err(nv_stx_errors::mgt::MGT_FIELD_INVALID);
    }
    Ok(ChangeInput {
        tenant,
        caller,
        install,
    })
}

impl InstallationEvent {
    /// The unencoded `ext.tenant_installation.enabled` or `.disabled` event of `a` (SEAM-18: LEAF details, IDs, the
    /// digest, codes and the generation only; nv-stx3's SEAM-18 answer of 19 November 2026).
    pub(super) fn change_event(
        &self,
        verb: Verb,
        a: &InstallationChangeAudit<'_>,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
        let i = a.installation;
        let (old, new) = (a.old_desired as u32, i.desired_state);
        let tenant_id = self.tenant.as_bytes().to_vec();
        let (kind, details) = match verb {
            Verb::Enable => (
                nv_stx_telemetry::audit::kinds::EXT_TENANT_INSTALLATION_ENABLED,
                Details::ExtTenantInstallationEnabled(proto::ExtTenantInstallationEnabled {
                    installation_id: i.install_id.clone(),
                    tenant_id,
                    old_desired_state: old,
                    new_desired_state: new,
                    generation: i.generation,
                    release_digest: i.release_digest.clone(),
                }),
            ),
            Verb::Disable => (
                nv_stx_telemetry::audit::kinds::EXT_TENANT_INSTALLATION_DISABLED,
                Details::ExtTenantInstallationDisabled(proto::ExtTenantInstallationDisabled {
                    installation_id: i.install_id.clone(),
                    tenant_id,
                    old_desired_state: old,
                    new_desired_state: new,
                    generation: i.generation,
                    release_digest: i.release_digest.clone(),
                }),
            ),
        };
        // the create's envelope (the tenant's T2 stream, this node's storage, the root as actor, the installation as
        // target) under the change's kind and action
        let mut ev = self.event(i);
        ev.kind_code = kind;
        ev.action = verb.action();
        ev.details = Some(proto::AuditDetails {
            details: Some(details),
        });
        ev
    }

    /// The encoded change event of `a` and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn change_draft(
        self,
        verb: Verb,
        a: &InstallationChangeAudit<'_>,
    ) -> Result<(Vec<u8>, [u8; 16]), nv_stx_errors::NvStxError> {
        let data = nv_stx_telemetry::audit::encode(&self.change_event(verb, a)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                ?verb,
                "SCC installation change: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((data, self.event_id))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S3.6 task 1 (WP-D2-06): the tenant root's installation reads, `GET /v1/tenants/{tenant_id}/plugin-installations` and
// `.../{installation_id}`, forwarded by CP-023
// ---------------------------------------------------------------------------------------------------------------------

/// The operation CP-023 names through `metadata.dispatch` for the get route.
pub(crate) const OP_INSTALLATION_GET: &str = "metadata.tenant_plugin_installations.get";
/// The operation CP-023 names through `metadata.dispatch` for the list route.
pub(crate) const OP_INSTALLATION_LIST: &str = "metadata.tenant_plugin_installations.list";

/// The get route's one path parameter.
pub(super) const PARAM_INSTALLATION_ID: &str = "installation_id";

/// A checked read request: nothing granted or read yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ReadInput {
    pub(super) tenant: TenantId,
    pub(super) actor: nv_stx_types::id::PrincipalId,
    pub(super) principal_state_generation: u64,
    /// `Some` for the get, `None` for the list.
    pub(super) install: Option<InstallationId>,
}

/// `request`'s [`ReadInput`]; `get` says which route it is.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` (chain, field 4, field 14 of 0, an `If-Match`, a body, a query, or path parameters other
/// than the route's); `ERR_CONCEALED_NOT_FOUND` for an installation ID that does not parse or is not in its canonical
/// text: the same answer an unknown or another tenant's installation gets (nv-stx6's tenancy condition).
pub(super) fn read_input(request: &DispatchRequest, get: bool) -> Result<ReadInput, ErrorCode> {
    let [t] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let tenant = (t.kind == ScopeKind::Tenant as i32)
        .then(|| <[u8; 16]>::try_from(t.id.as_slice()).ok())
        .flatten()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let actor = request
        .principal
        .as_ref()
        .and_then(|p| p.to_domain())
        .map(|p| p.principal)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if request.principal_state_generation == 0
        || request.if_match.is_some()
        || !request.body.is_empty()
        || !request.query.is_empty()
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let install = match (get, request.path_params.as_slice()) {
        (false, []) => None,
        (true, [p]) if p.name == PARAM_INSTALLATION_ID => Some(
            // an unparseable or non-canonical ID answers exactly as an unknown installation does
            InstallationId::parse_text(&p.value)
                .ok()
                .filter(|i| i.to_text() == p.value)
                .ok_or(err::ERR_CONCEALED_NOT_FOUND)?,
        ),
        _ => return Err(err::ERR_MALFORMED_MESSAGE),
    };
    Ok(ReadInput {
        tenant,
        actor,
        principal_state_generation: request.principal_state_generation,
        install,
    })
}

fn hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// One installation's `TenantInstallationView` (`components.v1.json`; nv-stx6's SEAM-16 conditions (a)-(e)): the
/// create's `installation_id` and `generation`, then the stored fields: the digests in the create body's
/// `sha256:<hex>` form (`schema_digest` absent for a configless release, which stores all-zero: the create's view has
/// none, and 64 zeros are never rendered), the allowed hooks as catalogue names in stored (code) order, the desired
/// state and the CLUSTER effective summary as names, `revocation_floor` as a decimal string, and
/// `automatic_bucket_activation` the constant `false` (nothing stores or changes it). `None` (an `ERR_INTERNAL`) for
/// a hook code the catalogue does not name or a state code outside the record's sets, never a skipped or mapped value.
pub(super) fn view_of(i: &TenantInstallation) -> Option<serde_json::Value> {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, EffectiveState};
    let install =
        InstallationId::from_bytes(<[u8; 16]>::try_from(i.install_id.as_slice()).ok()?).ok()?;
    let release = i.release()?;
    let schema = i.schema()?;
    let hooks = i
        .allowed_hooks
        .iter()
        .map(|c| {
            let h = nv_stx_extension_api::hooks::HookId::from_code(u16::try_from(*c).ok()?)?;
            Some(serde_json::Value::String(h.name().to_owned()))
        })
        .collect::<Option<Vec<_>>>()?;
    let desired = match DesiredState::try_from(i32::try_from(i.desired_state).ok()?).ok()? {
        DesiredState::Enabled => "enabled",
        DesiredState::Disabled => "disabled",
        _ => return None,
    };
    // (SEAM-16 §3.8) the cluster summary's three v1 states only (nv-stx6's condition (c)); never a per-node state
    let effective = match EffectiveState::try_from(i32::try_from(i.effective_state).ok()?).ok()? {
        EffectiveState::Pending => "pending",
        EffectiveState::Active => "active",
        EffectiveState::Disabled => "disabled",
        _ => return None,
    };
    if i.generation == 0 {
        return None;
    }
    let mut v = serde_json::json!({
        "installation_id": install.to_text(),
        // generations in JSON are decimal strings (SEAM-02)
        "generation": i.generation.to_string(),
        "release_digest": format!("sha256:{}", hex(&release)),
        "allowed_hooks": hooks,
        "desired_state": desired,
        "effective_state": effective,
        "revocation_floor": i.revocation_floor.to_string(),
        // SEAM-17 INV-MGT-49: nothing activates a bucket
        "automatic_bucket_activation": false,
    });
    if schema != [0; 32] {
        v.as_object_mut()?.insert(
            "schema_digest".to_owned(),
            serde_json::Value::String(format!("sha256:{}", hex(&schema))),
        );
    }
    Some(v)
}

impl super::ProductHandler {
    /// `metadata.tenant_plugin_installations.get` / `.list` (S3.6 task 1): the checks, the kernel grant, then CP-019's
    /// read under `MetadataScope::for_installation_admin`; 200 with the view (the get's ETag is the generation) or
    /// with `{"installations": [...]}`.
    pub(super) fn read_installations(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let get = request.operation == OP_INSTALLATION_GET;
        let input = match read_input(request, get) {
            Ok(i) => i,
            Err(code) => return refuse(code, id),
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return refuse(code, id),
            };
        // SEAM-13 INV-ID-09: this dispatch's own admission probe; expired, revoked or invalid: no grant
        let live = crate::scc_session::AdmissionLive {
            local: self.local,
            admission: self.own.admitted_now().ok(),
        };
        let grant = match nv_stx_kernel::authority::mint_tenant_installation_grant(
            &live,
            &self.local,
            input.tenant,
            deadline,
        ) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC installation read: grant refused");
                return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // the scope's own reconcile identity; a read commits nothing under it
        use nv_stx_kernel::ids::Storage;
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(commit) =
            nv_stx_kernel::ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut entropy)
        else {
            tracing::error!("SCC installation read: no CommitId drawn");
            return refuse(err::ERR_INTERNAL, id);
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_installation_admin(
            grant,
            input.actor,
            commit,
            deadline,
        );
        let action = if get {
            nv_stx_auth::catalogue::ACTION_TENANT_PLUGIN_INSTALLATIONS_GET
        } else {
            nv_stx_auth::catalogue::ACTION_TENANT_PLUGIN_INSTALLATIONS_LIST
        };
        let reader = nv_stx_cp_019_tikv_metadata::tenant_installation::InstallationReader {
            actor: input.actor,
            principal_state_generation: input.principal_state_generation,
            action,
        };
        use nv_stx_cp_019_tikv_metadata::tenant_installation as ti;
        let authority = self.authority.authority();
        let read = match input.install {
            Some(install) => self
                .rt
                .block_on(ti::read_tenant_installation(
                    authority, &md_scope, &reader, install,
                ))
                .map(|i| vec![i]),
            None => self
                .rt
                .block_on(ti::list_tenant_installations(authority, &md_scope, &reader)),
        };
        let rows = match read {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(code = %e.code(), "SCC installation read refused by CP-019");
                return refuse(e.code(), id);
            }
        };
        let Some(views) = rows.iter().map(view_of).collect::<Option<Vec<_>>>() else {
            tracing::error!(
                "SCC installation read: a stored installation has no view; nothing served"
            );
            return refuse(err::ERR_INTERNAL, id);
        };
        let (body, etag_revision) = match (get, rows.first(), views.as_slice()) {
            (true, Some(i), [v]) => (v.to_string(), Some(i.generation)),
            (false, _, _) => (
                serde_json::json!({ "installations": views }).to_string(),
                None,
            ),
            _ => return refuse(err::ERR_INTERNAL, id),
        };
        DispatchResponse {
            status: 200,
            body: body.into_bytes(),
            etag_revision,
            audit_ref: Vec::new(),
        }
    }
}

/// `allowed_hooks` checked against the hook catalogue (SEAM-16 INV-EXT-18; nv-stx3's request on #2394: one test per
/// refusal and one that pins the order). The producer checks the catalogue; the L1 audit codec checks shape only.
#[cfg(test)]
mod hooks_tests {
    use super::{HOOK_MODES, hooks_of};
    use nv_stx_extension_api::hooks::HookId;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    /// DENY: no hooks at all.
    #[test]
    fn s27_an_empty_hook_list_is_refused() {
        assert_eq!(hooks_of(&[]), None);
    }

    /// DENY: a name the catalogue does not hold, alone or beside a good one.
    #[test]
    fn s27_a_hook_outside_the_catalogue_is_refused() {
        assert!(HookId::from_name("no.such-hook").is_none());
        assert_eq!(hooks_of(&names(&["no.such-hook"])), None);
        assert_eq!(hooks_of(&names(&["put.admit", "no.such-hook"])), None);
    }

    /// DENY: a catalogue hook no package may subscribe to (`object.commit-check` is core only: mode 0).
    #[test]
    fn s27_an_unsubscribable_catalogue_hook_is_refused() {
        let cc = HookId::from_name("object.commit-check").map(|h| h.code());
        let mode = cc.and_then(|c| HOOK_MODES.get(usize::from(c)).copied());
        assert_eq!(
            mode,
            Some(0),
            "the oracle: a catalogue hook with no subscribable mode"
        );
        assert_eq!(hooks_of(&names(&["object.commit-check"])), None);
        assert_eq!(
            hooks_of(&names(&["put.admit", "object.commit-check"])),
            None
        );
    }

    /// ALLOW: subscribable hooks in any order come back as their codes, strictly increasing; a repeated hook is
    /// refused, never silently deduplicated.
    #[test]
    fn s27_hooks_are_sorted_by_code_and_a_repeat_is_refused() {
        assert_eq!(
            hooks_of(&names(&["object.committed", "put.admit"])),
            Some(vec![1, 8])
        );
        assert_eq!(
            hooks_of(&names(&["put.admit", "object.committed"])),
            Some(vec![1, 8])
        );
        assert_eq!(hooks_of(&names(&["put.admit", "put.admit"])), None);
    }
}
