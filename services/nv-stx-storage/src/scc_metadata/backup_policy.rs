//! S4.18 B4: storage's answer to an admitted `metadata.backup_policy.create`, the one operation CP-005 may name through
//! `metadata.dispatch` (SEAM-24 §3.5.1, §3.9, §3.18; the XO brief of 14 November 2026). It sits beside the profile
//! update and reuses its checks: the request's `target_chain` is exactly `[tenant, namespace]` and fields 4, 9 and 14
//! are required ([`super::chain_scope`], [`super::caller_of`]), the audit boot epoch, then the kernel clock and the
//! live view for the grant ([`super::deadline_of`], [`super::ProductHandler::live`]).
//!
//! - **Body**: the JSON `{"destination":{"kind","bucket","prefix"},"interval_s","verify_every_s"}`, unknown fields
//!   refused. v1 qualifies one kind, `development_loopback`; any other kind is `BAK_DESTINATION_NOT_QUALIFIED`.
//! - **Development mode** is storage's own ([`BackupDevelopment`], S4.18 F1): in a `backup-loopback` build, its
//!   current agent-served, unexpired admission decision in development at a live epoch, or (R10a) a live probe of the
//!   agent, read for each create; in a `dev-gate` build also the `[dev_gate]` table the bed's staged releases use; a
//!   build with neither is never in development. A
//!   mode bit in the request is never read (the XO's ruling: never trust CP-005's). With it off, a
//!   `DevelopmentLoopback` is `BAK_DESTINATION_NOT_QUALIFIED` before anything is granted, read or written.
//! - **IDs** are the storage kernel's (SEAM-02 pilot allocation, `nv_stx_kernel::ids::STORAGE_PILOT_ISSUED`), never the
//!   request's: the policy, its one repository, the E-11 egress grant, the Destination's `dest_id`, the CommitId and the
//!   two audit and outbox event IDs.
//! - **Records**: the Destination `0x0E` row (owner `Provider("cp-005")`, E-11, GET/HEAD/PUT under the repository root
//!   `/<bucket>/<prefix>/nvstx-bak/v1/<repository_id>/`, no credential, `Injected`, the profile's bytes
//!   [`nv_stx_backup::destination_codec`]) and the BackupPolicy `0xB0` row (generation 1, Active, not required,
//!   explicit no backup encryption); CP-019 writes both, the two T1 rows and the idempotency record in one
//!   transaction under the kernel's `BackupPolicyGrant` ([`nv_stx_cp_019_tikv_metadata::backup_policy`]).
//! - **Answer**: `201` with `{"policy_id", "repository_id"}`, ETag revision 1 and the `bak.policy.created` row's
//!   AuditRef (a replay's are the first commit's); `MD_AMBIGUOUS_COMMIT` carries the CommitId; any other refusal is its
//!   problem document.

use std::io;

use nv_stx_backup::destination::{DestinationError, DestinationProfile, repository_root};
use nv_stx_errors::{ErrorCode, bak, err, mgt};
use nv_stx_metadata::records::backup_policy::{
    BackupPolicy, ENCRYPTION_NONE, MAX_INTERVAL_S, MIN_INTERVAL_S, STATE_ACTIVE,
};
use nv_stx_metadata::records::destination::{
    CREDENTIAL_INJECTED, Destination, METHOD_GET, METHOD_HEAD, METHOD_PUT, OWNER_PROVIDER,
    PURPOSE_E11_BACKUP,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{BackupPolicyId, EgressGrantId, RepositoryId};
use nv_stx_types::name::BucketName;

use super::{Caller, ProductHandler, caller_of, chain_scope, deadline_of};

/// The one operation CP-005 may name through `metadata.dispatch`.
pub(crate) const OP_BACKUP_POLICY_CREATE: &str = "metadata.backup_policy.create";
/// The forwarding provider admitted to name it (SEAM-24 §3.9: CP-005 is every backup Destination's only holder).
pub(crate) const CP_005: &str = nv_stx_cp_019_tikv_metadata::backup_policy::BACKUP_PROVIDER;

/// The route's registry operation (SEAM-17 API-B21), recorded in the idempotency record and the audit details.
const POLICY_OPERATION: &str = "namespaces.backup_policies.create";
/// The route's registry `audit_code` (SEAM-17 §3.2 MGT operation codes; xtask audit_codes CODES).
const POLICY_ACTION: u32 = 98;
/// The destination kind v1 qualifies.
const KIND_LOOPBACK: &str = "development_loopback";
/// The Destination's per-request limits: a single PUT up to the profile's multipart threshold, a read of the same
/// bound, 30 s per request.
const DEST_MAX_BYTES: u64 = nv_stx_backup::destination::MULTIPART_THRESHOLD;
const DEST_TIMEOUT_MS: u32 = 30_000;

/// Storage's own development switch for a `DevelopmentLoopback` destination (S4.18 F1; nv-stx3's SEAM-19 ruling and
/// nv-stx's feature ruling, 21 November 2026; amendment R10a). Read-only, and answered afresh on every
/// [`BackupDevelopment::on`] (each create, each repository read, each repository write), never cached:
/// - a build without `backup-loopback` (which `dev-gate` implies) is never in development, and never probes;
/// - a `dev-gate` build whose local configuration names a `[dev_gate]` is (the bed's staged-release switch, unchanged);
/// - otherwise storage is in development while its CURRENT own admission decision (the one HELLO presents, swapped on
///   every refresh the agent serves) is agent-served, mode development (key 20), at a `development_epoch` (key 38)
///   above 0 and not expired on the identity's clock (`acceptor::OwnDecision::backup_development`);
/// - or (R10a) while a live probe of the agent succeeds at this very call ([`AgentProbe`],
///   `svcadmit_client::probe_development`).
///
/// Anything else is off: it fails closed.
#[derive(Clone, Default)]
pub(crate) struct BackupDevelopment {
    /// A `dev-gate` build's `[dev_gate]` table is configured (always false in every other build).
    dev_gate: bool,
    /// Storage's current own decision, shared with its identity, and the identity's clock (`None`: no decision).
    decision: Option<(
        std::sync::Arc<crate::acceptor::HeldDecision>,
        crate::acceptor::Clock,
    )>,
    /// (R10a) The agent probe (`None`: none, off).
    probe: Option<std::sync::Arc<AgentProbe>>,
}

impl core::fmt::Debug for BackupDevelopment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: never the decision bytes
        f.debug_struct("BackupDevelopment")
            .field("dev_gate", &self.dev_gate)
            .field("decision", &self.decision.is_some())
            .field("probe", &self.probe.is_some())
            .finish()
    }
}

/// How the probe resolves the `nvstx-agent` account's uid at each check: the `/etc/passwd` lookup in production
/// ([`agent_account_uid_now`]); a test injects its own.
pub(crate) type AgentUid = std::sync::Arc<dyn Fn() -> Option<u32> + Send + Sync>;

/// (S4.18 F1 R10a) A live development probe of the agent on `<runtime_dir>/agent/svcadmit.sock`: storage's own node
/// (from its identity, never from the reply) and the resolver of the agent account's uid.
pub(crate) struct AgentProbe {
    socket: std::path::PathBuf,
    node: nv_stx_types::id::NodeId,
    agent_uid: AgentUid,
}

impl AgentProbe {
    /// A probe of `socket` for `node`, judging the replier against `agent_uid` at each check.
    pub(crate) fn new(
        socket: std::path::PathBuf,
        node: nv_stx_types::id::NodeId,
        agent_uid: AgentUid,
    ) -> Self {
        Self {
            socket,
            node,
            agent_uid,
        }
    }

    /// One probe now (no cache); the outcome is logged, never the nonce.
    fn development_now(&self) -> bool {
        let outcome =
            crate::svcadmit_client::probe_development(&self.socket, &self.node, (self.agent_uid)());
        // SEAM-19 INV-DEP-17: the reply carries no epoch. The agent answers a Nonce only through DevMode::dev_root()
        // (nv-stx-agent service_admission `LocalIssuer::nonce`; devmode.rs `dev_root`: mode == Development and a Ready
        // root), and Development is entered only by an enable that persists the 0x8050 record at epoch + 1 before the
        // state becomes Development (devmode.rs module docs, "Enable"), so a Nonce implies development_epoch >= 1
        tracing::info!(
            outcome = ?outcome,
            "S4.18 backup development: agent probe (agent.svcadmit.local, NonceRequest only)"
        );
        outcome == crate::svcadmit_client::DevProbe::Development
    }
}

/// The `nvstx-agent` account's uid from this host's `/etc/passwd` (exactly one entry, no NSS), read at each check;
/// `None` (logged) when it is absent, ambiguous, malformed, reserved or unreadable. Never a default.
pub(crate) fn agent_account_uid_now() -> Option<u32> {
    match nv_stx_net::proc_ids::read_account_uid(nv_stx_config::core_layout::AGENT_ACCOUNT) {
        Ok(uid) => Some(uid),
        Err(why) => {
            tracing::warn!(
                reason = %why,
                "S4.18 backup development: the nvstx-agent account cannot be resolved; the agent probe is refused"
            );
            None
        }
    }
}

impl BackupDevelopment {
    /// The switch over storage's current own decision `decision` read at `clock` and, when given, `probe` (no
    /// `[dev_gate]`), as the tests build it.
    #[cfg(test)]
    pub(crate) fn of_parts(
        decision: Option<(
            std::sync::Arc<crate::acceptor::HeldDecision>,
            crate::acceptor::Clock,
        )>,
        probe: Option<AgentProbe>,
    ) -> Self {
        Self {
            dev_gate: false,
            decision,
            probe: probe.map(std::sync::Arc::new),
        }
    }

    /// Whether storage is in development for a `DevelopmentLoopback` now (type docs): one snapshot of the current
    /// decision on the identity's clock, then, only if that is off, one probe of the agent.
    pub(crate) fn on(&self) -> bool {
        development_from(cfg!(feature = "backup-loopback"), self.dev_gate, || {
            let served = self.decision.as_ref().is_some_and(|(h, clock)| {
                let (now_ms, _) = clock();
                h.current().backup_development(now_ms)
            });
            served || self.probe.as_ref().is_some_and(|p| p.development_now())
        })
    }
}

/// [`BackupDevelopment::on`]'s rule: `loopback_built` is whether this build carries `backup-loopback`, `dev_gate`
/// whether a `dev-gate` build's `[dev_gate]` is configured, and `live` reads the current decision and probes the agent
/// (called only when the build carries the feature and no `[dev_gate]` decides).
fn development_from(loopback_built: bool, dev_gate: bool, live: impl FnOnce() -> bool) -> bool {
    // SEAM-24 INV-BAK-07: a loopback only in development; a build without the feature never is
    loopback_built && (dev_gate || live())
}

/// Storage's [`BackupDevelopment`] over its local configuration `cfg` (a `dev-gate` build's `[dev_gate]`, and the
/// runtime directory of the agent's socket) and its identity `ident` (the shared current decision, its clock, and its
/// own node for the probe; R10a).
pub(crate) fn backup_development(
    cfg: &crate::config::StorageConfig,
    ident: &crate::acceptor::Identity,
) -> BackupDevelopment {
    #[cfg(feature = "dev-gate")]
    let dev_gate = cfg.dev_gate.is_some();
    #[cfg(not(feature = "dev-gate"))]
    let dev_gate = false;
    let probe = nv_stx_types::id::NodeId::from_bytes(ident.node_id())
        .ok()
        .map(|node| {
            std::sync::Arc::new(AgentProbe::new(
                crate::svcadmit_client::agent_socket(&cfg.runtime_dir),
                node,
                std::sync::Arc::new(agent_account_uid_now),
            ))
        });
    BackupDevelopment {
        dev_gate,
        decision: Some((std::sync::Arc::clone(ident.held()), ident.clock())),
        probe,
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationBody {
    kind: String,
    bucket: String,
    prefix: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    destination: DestinationBody,
    interval_s: u32,
    verify_every_s: u32,
}

/// A create's request, checked before anything is minted, granted, read or written.
struct CreateInput {
    scope: nv_stx_types::NamespaceScope,
    caller: Caller,
    bucket: BucketName,
    prefix: String,
    interval_s: u32,
    verify_every_s: u32,
}

/// `request`'s [`CreateInput`], with the destination checked against `development` (module docs).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for another target chain, an absent or malformed field 4, 9 or 14, or a body that is not
/// the JSON form; `BAK_DESTINATION_NOT_QUALIFIED` for a kind other than `development_loopback`, or that kind with
/// `development` off; `MGT_FIELD_INVALID` for a bucket, prefix or interval the profile or record refuses.
fn create_input(request: &DispatchRequest, development: bool) -> Result<CreateInput, ErrorCode> {
    let scope = chain_scope(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let body: CreateBody =
        serde_json::from_slice(&request.body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    if body.destination.kind != KIND_LOOPBACK {
        return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
    }
    let bucket = BucketName::new(&body.destination.bucket).map_err(|_| mgt::MGT_FIELD_INVALID)?;
    // (SEAM-24 §3.9.1) the card's own mode decides a loopback, never a request field (the grant ID is not yet minted;
    // the check reads no ID)
    let probe = DestinationProfile::development_loopback_v1(
        EgressGrantId::from_bytes([1; 16]).map_err(|_| err::ERR_INTERNAL)?,
        bucket.clone(),
        &body.destination.prefix,
    );
    probe.check(development).map_err(|e| match e {
        DestinationError::NotQualified => bak::BAK_DESTINATION_NOT_QUALIFIED,
        DestinationError::Field(_) => mgt::MGT_FIELD_INVALID,
    })?;
    if !(MIN_INTERVAL_S..=MAX_INTERVAL_S).contains(&body.interval_s) || body.verify_every_s == 0 {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    Ok(CreateInput {
        scope,
        caller,
        bucket,
        prefix: body.destination.prefix,
        interval_s: body.interval_s,
        verify_every_s: body.verify_every_s,
    })
}

/// The IDs one create draws from the storage kernel.
struct CreateIds {
    commit: nv_stx_types::id::CommitId,
    policy: BackupPolicyId,
    repository: RepositoryId,
    egress_grant: EgressGrantId,
    dest_id: [u8; 16],
    /// `(audit event, outbox event)` of `bak.policy.created`, then of `bak.destination.granted`.
    events: [([u8; 16], nv_stx_types::id::OutboxEventId); 2],
}

/// Draws [`CreateIds`] from `entropy`.
///
/// # Errors
/// The source's refusal, or an all-zero `dest_id` (SEAM-02 INV-DM-24: never zero).
fn draw_ids(
    entropy: &mut impl nv_stx_types::id::IdEntropy,
) -> Result<CreateIds, nv_stx_types::DomainError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::{
        AuditEventKind, BackupPolicyKind, CommitKind, EgressGrantKind, OutboxEventKind,
        RepositoryKind,
    };
    let mut dest_id = [0u8; 16];
    entropy.fill(&mut dest_id)?;
    if dest_id == [0; 16] {
        return Err(nv_stx_types::DomainError::InvalidId);
    }
    fn event(
        e: &mut impl nv_stx_types::id::IdEntropy,
    ) -> Result<([u8; 16], nv_stx_types::id::OutboxEventId), nv_stx_types::DomainError> {
        Ok((
            *ids::mint::<Storage, AuditEventKind>(e)?.as_bytes(),
            ids::mint::<Storage, OutboxEventKind>(e)?,
        ))
    }
    let events = [event(entropy)?, event(entropy)?];
    Ok(CreateIds {
        commit: ids::mint::<Storage, CommitKind>(entropy)?,
        policy: ids::mint::<Storage, BackupPolicyKind>(entropy)?,
        repository: ids::mint::<Storage, RepositoryKind>(entropy)?,
        egress_grant: ids::mint::<Storage, EgressGrantKind>(entropy)?,
        dest_id,
        events,
    })
}

/// The Destination `0x0E` row and BackupPolicy `0xB0` row of `input` under `ids` (module docs "Records").
fn records(input: &CreateInput, ids: &CreateIds) -> (Destination, BackupPolicy) {
    let profile = DestinationProfile::development_loopback_v1(
        ids.egress_grant,
        input.bucket.clone(),
        &input.prefix,
    );
    // SEAM-24 INV-BAK-07: one repository per policy; the grant's path is its root only, so no other root lies under it
    let path_prefix = format!(
        "/{}/{}",
        input.bucket.as_str(),
        repository_root(&profile, ids.repository)
    );
    let destination = Destination {
        dest_id: ids.dest_id.to_vec(),
        egress_grant: ids.egress_grant.as_bytes().to_vec(),
        owner_kind: OWNER_PROVIDER,
        owner_provider: CP_005.into(),
        owner_binding: Vec::new(),
        purpose: PURPOSE_E11_BACKUP,
        methods: METHOD_GET | METHOD_HEAD | METHOD_PUT,
        path_prefix,
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: DEST_MAX_BYTES,
        max_response_bytes: DEST_MAX_BYTES,
        timeout_ms: DEST_TIMEOUT_MS,
        generation: 1,
        backup_profile: nv_stx_backup::destination_codec::encode(&profile),
    };
    let policy = BackupPolicy {
        policy_id: ids.policy.as_bytes().to_vec(),
        generation: 1,
        dest_id: ids.dest_id.to_vec(),
        egress_grant: ids.egress_grant.as_bytes().to_vec(),
        repository_id: ids.repository.as_bytes().to_vec(),
        interval_s: input.interval_s,
        verify_every_s: input.verify_every_s,
        state: STATE_ACTIVE,
        required: false,
        // SEAM-24 INV-BAK-08: explicit none, written and reported, never implied
        backup_encryption: ENCRYPTION_NONE,
    };
    (destination, policy)
}

/// Everything the two T1 events of one create share (SEAM-18 §3.6, SEAM-24 §3.19).
struct PolicyEvents {
    scope: nv_stx_types::NamespaceScope,
    node: [u8; 16],
    boot_epoch: u32,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    commit: nv_stx_types::id::CommitId,
    policy_generation: u64,
    key_fingerprint: [u8; 8],
    idempotency_digest: Option<[u8; 32]>,
    repository: [u8; 16],
    dest_id: [u8; 16],
    egress_grant: [u8; 16],
    events: [([u8; 16], nv_stx_types::id::OutboxEventId); 2],
}

impl PolicyEvents {
    fn common() -> nv_stx_telemetry::audit::proto::MgtCommon {
        nv_stx_telemetry::audit::proto::MgtCommon {
            origin: nv_stx_telemetry::audit::proto::MgtOrigin::HttpCluster as i32,
            operation_name: POLICY_OPERATION.into(),
            route_registry_version: u32::from(nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION),
            accepted_async: false,
        }
    }

    /// The event `kind_code` with `details`, about `resource_kind`/`resource_id`, as event `event_id`.
    fn event(
        &self,
        event_id: [u8; 16],
        kind_code: u32,
        resource: (&str, &[u8; 16]),
        details: nv_stx_telemetry::audit::proto::audit_details::Details,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
            mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: event_id.to_vec(),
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
                resource_kind: resource.0.into(),
                resource_id: resource.1.to_vec(),
            }),
            action: POLICY_ACTION,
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
                details: Some(details),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` draft (partition 0) of `event`, published under `outbox`.
    fn draft(
        &self,
        event: &nv_stx_telemetry::audit::proto::AuditEvent,
        outbox: nv_stx_types::id::OutboxEventId,
    ) -> Result<nv_stx_metadata::authority::OutboxEventDraft, nv_stx_errors::NvStxError> {
        let data = nv_stx_telemetry::audit::encode(event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC backup-policy create: an audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok(nv_stx_metadata::authority::OutboxEventDraft {
            event_id: outbox,
            class: nv_stx_metadata::outbox::EventClass::AuditRequired,
            partition: super::PROFILE_PARTITION,
            time_ns: self.occurred_unix_ns,
            commit_id: Some(self.commit),
            policy_generation: self.policy_generation,
            trace_id: None,
            data,
        })
    }

    /// Both drafts for the policy `policy` (CP-019's [`nv_stx_cp_019_tikv_metadata::backup_policy::PolicyAudit`]).
    fn drafts(
        &self,
        policy: &BackupPolicyId,
    ) -> Result<
        nv_stx_cp_019_tikv_metadata::backup_policy::PolicyAuditDrafts,
        nv_stx_errors::NvStxError,
    > {
        use nv_stx_telemetry::audit::kinds::{BAK_DESTINATION_GRANTED, BAK_POLICY_CREATED};
        use nv_stx_telemetry::audit::proto::{
            BakDestinationGranted, BakDestinationKind, BakPolicyCreated, audit_details::Details,
        };
        let [(created_id, created_outbox), (granted_id, granted_outbox)] = self.events;
        let created = self.event(
            created_id,
            BAK_POLICY_CREATED,
            ("backup_policy", policy.as_bytes()),
            Details::BakPolicyCreated(BakPolicyCreated {
                common: Some(Self::common()),
                policy_id: policy.as_bytes().to_vec(),
                generation: 1,
                required: false,
                repository_id: self.repository.to_vec(),
                dest_id: self.dest_id.to_vec(),
                key_fingerprint: self.key_fingerprint.to_vec(),
            }),
        );
        let granted = self.event(
            granted_id,
            BAK_DESTINATION_GRANTED,
            ("backup_destination", &self.dest_id),
            Details::BakDestinationGranted(BakDestinationGranted {
                common: Some(Self::common()),
                dest_id: self.dest_id.to_vec(),
                egress_grant: self.egress_grant.to_vec(),
                destination_kind: BakDestinationKind::DevelopmentLoopback as i32,
                policy_id: policy.as_bytes().to_vec(),
            }),
        );
        Ok(
            nv_stx_cp_019_tikv_metadata::backup_policy::PolicyAuditDrafts {
                policy: (self.draft(&created, created_outbox)?, created_id),
                destination: self.draft(&granted, granted_outbox)?,
            },
        )
    }
}

/// The encoded AuditRef of `created`'s `bak.policy.created` row in `scope`'s T1 stream.
fn policy_audit_ref(
    scope: nv_stx_types::NamespaceScope,
    created: &nv_stx_cp_019_tikv_metadata::backup_policy::BackupPolicyCreated,
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
    AuditRef {
        stream: Some(super::profile_stream(scope)),
        event_id: created.audit_event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(created.audit.partition),
            commit_order: created.audit.commit_order,
        })),
    }
    .encode_to_vec()
}

/// A response with no problem document (the renderer refused even `ERR_INTERNAL`).
fn bare(status: u32) -> DispatchResponse {
    DispatchResponse {
        status,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// The problem document of `code` for request `id`.
fn refusal(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or_else(|| bare(500))
}

/// The dispatch answer to CP-019's result (module docs "Answer").
fn policy_answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::backup_policy::BackupPolicyCreated,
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
                "SCC backup-policy create: policy and destination committed with their T1 rows and idempotency record"
            );
            DispatchResponse {
                status: 201,
                // S4.18 B4 step 7: the repository too, so CP-005's public view names where the repository lives
                body: format!(
                    "{{\"policy_id\":\"{}\",\"repository_id\":\"{}\"}}",
                    c.policy_id.to_text(),
                    c.repository_id.to_text()
                )
                .into_bytes(),
                etag_revision: Some(1),
                audit_ref: policy_audit_ref(scope, &c),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| refusal(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC backup-policy create refused by CP-019");
            refusal(e.code(), id)
        }
    }
}

/// A create admitted up to its grant.
struct Admitted {
    input: CreateInput,
    boot_epoch: u32,
    grant: nv_stx_types::context::BackupPolicyGrant,
}

/// Everything [`ProductHandler::create_backup_policy`] does before it draws an ID or touches CP-019, in order: the
/// request and its destination against `development` ([`create_input`]), the boot epoch, then the kernel clock and the
/// live view for the kernel's grant. A refusal at any step reads nothing after it.
///
/// # Errors
/// [`create_input`]'s; `ERR_DEPENDENCY_UNAVAILABLE` without a boot epoch, an unreadable or unsynchronised clock, an
/// unreadable live view or a stale admission; `ERR_DEADLINE_EXCEEDED`; `ERR_CONCEALED_NOT_FOUND` for an unknown
/// namespace or another tenant's.
fn admit_create<L: nv_stx_kernel::authority::LiveAuthority>(
    request: &DispatchRequest,
    development: bool,
    boot: Option<u32>,
    clock: impl FnOnce() -> io::Result<nv_stx_kernel_clock::KernelClockReading>,
    live: impl FnOnce(nv_stx_types::NamespaceScope) -> Result<L, ErrorCode>,
    local: &nv_stx_kernel::authority::LocalService,
) -> Result<Admitted, ErrorCode> {
    let input = create_input(request, development)?;
    let boot_epoch = super::boot_epoch_of(boot).ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    let deadline = deadline_of(request.deadline_unix_ms, clock())?;
    let live = live(input.scope)?;
    // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, never from the request alone
    let grant = match nv_stx_kernel::authority::mint_backup_policy_grant(
        &live,
        local,
        input.scope,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => return Err(err::ERR_CONCEALED_NOT_FOUND),
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC backup-policy create: grant refused");
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
    };
    Ok(Admitted {
        input,
        boot_epoch,
        grant,
    })
}

impl ProductHandler {
    pub(super) fn create_backup_policy(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let policy_generation = std::cell::Cell::new(None);
        let Admitted {
            input,
            boot_epoch,
            grant,
        } = match admit_create(
            request,
            // SEAM-19 INV-DEP-14: the current decision, read for this create (never a cached answer)
            self.backup_development.on(),
            self.boot_epoch,
            nv_stx_kernel_clock::read,
            |s| {
                let live = self.live(s)?;
                policy_generation.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        ) {
            Ok(a) => a,
            Err(code) => return refusal(code, id),
        };
        let Some(policy_generation) = policy_generation.get() else {
            // the kernel grants only over a live namespace; never reached
            return refusal(err::ERR_INTERNAL, id);
        };
        let Ok(ids) = draw_ids(&mut crate::exec::entropy::OsEntropy::new()) else {
            tracing::error!("SCC backup-policy create: the kernel drew no IDs");
            return refusal(err::ERR_INTERNAL, id);
        };
        let (destination, policy) = records(&input, &ids);
        let events = PolicyEvents {
            scope: input.scope,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            commit: ids.commit,
            policy_generation,
            key_fingerprint: input.caller.fingerprint,
            idempotency_digest: input.caller.actor_key_digest,
            repository: *ids.repository.as_bytes(),
            dest_id: ids.dest_id,
            egress_grant: *ids.egress_grant.as_bytes(),
            events: ids.events,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_backup_policy(
            grant,
            ids.commit,
            input.caller.principal,
        );
        let idem = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: POLICY_OPERATION.into(),
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let result = self.rt.block_on(
            nv_stx_cp_019_tikv_metadata::backup_policy::create_backup_policy(
                self.authority.authority(),
                &md_scope,
                destination,
                policy,
                &idem,
                move |p: &BackupPolicyId| events.drafts(p),
            ),
        );
        policy_answer(result, input.scope, id, ids.commit)
    }
}

#[cfg(test)]
mod tests;
