//! Protobuf mirror of `schemas/telemetry/audit-event.v1.proto` (`nvstx.audit.v1`, SEAM-18 §3.5, 0.10).
//!
//! Written by hand from the `.proto` file (prost derive only: no prost-build, no protoc, no build script; the nv-stx-rpc
//! precedent). The golden vectors in `schemas/telemetry/fixtures/audit/`, written by the independent reference
//! `tools/fixture-ref/telemetry/audit_ref.py` from the `.proto` text, hold this file to the schema field by field
//! (CT-TEL-60). A decoded event is never re-encoded for storage, export or forwarding: prost drops unknown fields
//! (SEAM-18 §3.5, M4). Enum fields are `i32` as prost represents them; the codec refuses values the contract does not
//! define.

// SEAM-18 INV-TEL-54: the envelope bytes are this mirror's deterministic prost encoding (no `map` fields).

/// `AuditEvent`, the envelope.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuditEvent {
    /// 1: `1`.
    #[prost(uint32, tag = "1")]
    pub schema_version: u32,
    /// 2: 16-byte `AuditEventId` (SEAM-02 0x00A3).
    #[prost(bytes = "vec", tag = "2")]
    pub event_id: Vec<u8>,
    /// 3: the registry kind code; no name on the wire.
    #[prost(uint32, tag = "3")]
    pub kind_code: u32,
    /// 4.
    #[prost(message, optional, tag = "4")]
    pub stream: Option<AuditStreamRef>,
    /// 5: creating service wall clock.
    #[prost(int64, tag = "5")]
    pub occurred_unix_ns: i64,
    /// 6.
    #[prost(message, optional, tag = "6")]
    pub clock: Option<ClockQualityStamp>,
    /// 7.
    #[prost(message, optional, tag = "7")]
    pub source: Option<AuditSource>,
    /// 8.
    #[prost(message, optional, tag = "8")]
    pub actor: Option<Actor>,
    /// 9.
    #[prost(message, optional, tag = "9")]
    pub target: Option<AuditTarget>,
    /// 10: operation code, never 0.
    #[prost(uint32, tag = "10")]
    pub action: u32,
    /// 11.
    #[prost(message, optional, tag = "11")]
    pub outcome: Option<AuditOutcome>,
    /// 12: 16 bytes when request-bound.
    #[prost(bytes = "vec", tag = "12")]
    pub request_id: Vec<u8>,
    /// 13: 16 bytes when traced.
    #[prost(bytes = "vec", tag = "13")]
    pub trace_id: Vec<u8>,
    /// 14: 16 bytes when an operation exists.
    #[prost(bytes = "vec", tag = "14")]
    pub operation_id: Vec<u8>,
    /// 15: 32-byte SHA-256 over (actor, key).
    #[prost(bytes = "vec", tag = "15")]
    pub idempotency_digest: Vec<u8>,
    /// 16.
    #[prost(message, optional, tag = "16")]
    pub revisions: Option<Revisions>,
    /// 17: at most 4 KiB encoded.
    #[prost(message, optional, tag = "17")]
    pub diff: Option<RedactedDiff>,
    /// 18: at most 1 KiB encoded.
    #[prost(message, optional, tag = "18")]
    pub effective_permissions: Option<PermissionSummary>,
    /// 19: [`ClaimClass`].
    #[prost(enumeration = "ClaimClass", tag = "19")]
    pub claim_class: i32,
    /// 20.
    #[prost(message, optional, tag = "20")]
    pub extension: Option<ExtensionProvenance>,
    /// 21.
    #[prost(message, optional, tag = "21")]
    pub mode: Option<ModeStamp>,
    /// 22: at most 512 bytes.
    #[prost(string, tag = "22")]
    pub reason: String,
    /// 23: member number = `kind_code`; at most 6 KiB.
    #[prost(message, optional, tag = "23")]
    pub details: Option<AuditDetails>,
    /// 24: bit0 break-glass, bit1 recovery-role, bit2 bypass-used, bit3 log-export-origin.
    #[prost(uint32, tag = "24")]
    pub origin_flags: u32,
}

/// `ScopeKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ScopeKind {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `System`.
    System = 1,
    /// `Node(NodeId)`.
    Node = 2,
    /// `Tenant(TenantId)`.
    Tenant = 3,
    /// `Namespace(NamespaceScope)`.
    Namespace = 4,
}

/// `TelemetryScope` (§3.2).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TelemetryScope {
    /// [`ScopeKind`].
    #[prost(enumeration = "ScopeKind", tag = "1")]
    pub kind: i32,
    /// 16 bytes for `Node`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// 16 bytes for `Tenant` and `Namespace`.
    #[prost(bytes = "vec", tag = "3")]
    pub tenant_id: Vec<u8>,
    /// 16 bytes for `Namespace`.
    #[prost(bytes = "vec", tag = "4")]
    pub namespace_id: Vec<u8>,
}

/// `StreamKind` (§3.7 paths).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum StreamKind {
    /// Invalid on the wire.
    Unspecified = 0,
    /// T1 in-transaction outbox.
    T1 = 1,
    /// T2 in-transaction audit head.
    T2 = 2,
    /// S1 node protected spool.
    S1 = 3,
    /// J1 host journal.
    J1 = 4,
    /// K1 KMS quorum.
    K1 = 5,
    /// V1 verifier store.
    V1 = 6,
    /// C1 console store.
    C1 = 7,
}

/// `AuditStreamRef`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuditStreamRef {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub scope: Option<TelemetryScope>,
    /// [`StreamKind`], required.
    #[prost(enumeration = "StreamKind", tag = "2")]
    pub stream_kind: i32,
    /// At most 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub partition: Vec<u8>,
}

/// `ClockState` (SEAM-06 §3.15.3; §3.18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ClockState {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `Unqualified`.
    Unqualified = 1,
    /// `Qualifying`.
    Qualifying = 2,
    /// `Qualified`.
    Qualified = 3,
    /// `Degraded`.
    Degraded = 4,
    /// `Blocked`.
    Blocked = 5,
}

/// `ClockQualityStamp` (§3.18).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ClockQualityStamp {
    /// [`ClockState`], required.
    #[prost(enumeration = "ClockState", tag = "1")]
    pub state: i32,
    /// Absent = unknown.
    #[prost(uint64, optional, tag = "2")]
    pub uncertainty_ns: Option<u64>,
    /// LK time-policy generation.
    #[prost(uint64, tag = "3")]
    pub policy_generation: u64,
}

/// `AuditSource`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuditSource {
    /// The form.
    #[prost(oneof = "audit_source::Source", tags = "1, 2")]
    pub source: Option<audit_source::Source>,
}

/// `AuditSource` forms.
pub mod audit_source {
    /// The `source` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Source {
        /// A live source.
        #[prost(message, tag = "1")]
        Live(super::LiveSource),
        /// An action reconciled after the fact.
        #[prost(message, tag = "2")]
        Reconciled(super::ReconciledSource),
    }
}

/// `LiveSource`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LiveSource {
    /// 16-byte `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// 1-32 bytes.
    #[prost(string, tag = "2")]
    pub service: String,
    /// Process boot epoch.
    #[prost(uint64, tag = "3")]
    pub boot_epoch: u64,
    /// 16-byte `ConsoleId`: the producer of a C1 event (then `node_id` is empty); empty on every other stream.
    #[prost(bytes = "vec", tag = "4")]
    pub console_id: Vec<u8>,
}

/// `OriginalSource`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum OriginalSource {
    /// Invalid on the wire.
    Unspecified = 0,
    /// OS audit evidence.
    Os = 1,
    /// SSH.
    Ssh = 2,
    /// Console.
    Console = 3,
}

/// `ReconciledSource`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ReconciledSource {
    /// [`OriginalSource`], required.
    #[prost(enumeration = "OriginalSource", tag = "1")]
    pub original_source: i32,
    /// The original timestamp.
    #[prost(int64, tag = "2")]
    pub original_unix_ns: i64,
    /// The importing service, required.
    #[prost(message, optional, tag = "3")]
    pub importer: Option<LiveSource>,
}

/// `Actor`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Actor {
    /// The form.
    #[prost(oneof = "actor::Actor", tags = "1, 2, 3, 4, 5")]
    pub actor: Option<actor::Actor>,
}

/// `Actor` forms.
pub mod actor {
    /// The `actor` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Actor {
        /// An authenticated principal.
        #[prost(message, tag = "1")]
        Principal(super::PrincipalActor),
        /// `node-root` on a local socket.
        #[prost(message, tag = "2")]
        NodeRoot(super::NodeRootActor),
        /// A non-root local-socket peer.
        #[prost(message, tag = "3")]
        LocalPeer(super::LocalPeerActor),
        /// A service.
        #[prost(message, tag = "4")]
        System(super::SystemActor),
        /// Unauthenticated.
        #[prost(message, tag = "5")]
        Anonymous(super::AnonymousActor),
    }
}

/// `PrincipalActor`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PrincipalActor {
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// At most 64 bytes.
    #[prost(string, tag = "2")]
    pub realm: String,
    /// Empty or 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub session_id: Vec<u8>,
    /// At most 128 bytes.
    #[prost(string, tag = "4")]
    pub issuer: String,
    /// At most 32 bytes.
    #[prost(string, tag = "5")]
    pub authn_method: String,
    /// At most 32 bytes.
    #[prost(string, tag = "6")]
    pub assurance: String,
}

/// `NodeRootActor`; `uid` is 0.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct NodeRootActor {
    /// Peer uid.
    #[prost(uint32, tag = "1")]
    pub uid: u32,
    /// Peer gid.
    #[prost(uint32, tag = "2")]
    pub gid: u32,
    /// Peer pid.
    #[prost(uint32, tag = "3")]
    pub pid: u32,
    /// `/proc/<pid>/loginuid`.
    #[prost(uint32, tag = "4")]
    pub loginuid: u32,
    /// `SUDO_USER`, informational, at most 32 bytes.
    #[prost(string, optional, tag = "5")]
    pub sudo_user: Option<String>,
}

/// `LocalPeerActor`; `uid` is not 0.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LocalPeerActor {
    /// Peer uid.
    #[prost(uint32, tag = "1")]
    pub uid: u32,
    /// Peer gid.
    #[prost(uint32, tag = "2")]
    pub gid: u32,
    /// Peer pid.
    #[prost(uint32, tag = "3")]
    pub pid: u32,
    /// `/proc/<pid>/loginuid`.
    #[prost(uint32, tag = "4")]
    pub loginuid: u32,
}

/// `SystemActor`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SystemActor {
    /// 1-32 bytes.
    #[prost(string, tag = "1")]
    pub service: String,
}

/// `AnonymousActor`: no authenticated principal; carries nothing, never the client's access-key ID.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AnonymousActor {}

/// `AuditTarget`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuditTarget {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub scope: Option<TelemetryScope>,
    /// At most 32 bytes.
    #[prost(string, tag = "2")]
    pub resource_kind: String,
    /// At most 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub resource_id: Vec<u8>,
}

/// `AuditOutcome`, the five §3.5 values.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuditOutcome {
    /// The value.
    #[prost(oneof = "audit_outcome::Outcome", tags = "1, 2, 3, 4, 5")]
    pub outcome: Option<audit_outcome::Outcome>,
}

/// `AuditOutcome` values.
pub mod audit_outcome {
    /// The `outcome` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Outcome {
        /// `succeeded`.
        #[prost(message, tag = "1")]
        Succeeded(super::Succeeded),
        /// `denied{reason}`.
        #[prost(message, tag = "2")]
        Denied(super::Denied),
        /// `failed{error_code}`.
        #[prost(message, tag = "3")]
        Failed(super::Failed),
        /// `ambiguous`.
        #[prost(message, tag = "4")]
        Ambiguous(super::Ambiguous),
        /// `interrupted`.
        #[prost(message, tag = "5")]
        Interrupted(super::Interrupted),
    }
}

/// `Succeeded`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Succeeded {}

/// `Denied`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Denied {
    /// A code name of SEAM-20 registry shape (`[A-Z][A-Z0-9_]{0,63}`), never free text. Whether it is registered is
    /// checked by the producer and the renderer, not the codec.
    #[prost(string, tag = "1")]
    pub reason: String,
}

/// `Failed`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Failed {
    /// A code name of SEAM-20 registry shape (`[A-Z][A-Z0-9_]{0,63}`); registration is not checked by the codec.
    #[prost(string, tag = "1")]
    pub error_code: String,
}

/// `Ambiguous`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Ambiguous {}

/// `Interrupted`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Interrupted {}

/// `Revisions` (stub).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Revisions {
    /// 0 = none.
    #[prost(uint64, tag = "1")]
    pub old_revision: u64,
    /// 0 = none.
    #[prost(uint64, tag = "2")]
    pub new_revision: u64,
}

/// `RedactedDiff` (stub).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RedactedDiff {
    /// Redacted JSON.
    #[prost(string, tag = "1")]
    pub redacted_json: String,
}

/// `PermissionSummary` (stub).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PermissionSummary {
    /// The evaluated action.
    #[prost(string, tag = "1")]
    pub action: String,
    /// Policy generation.
    #[prost(uint64, tag = "2")]
    pub policy_generation: u64,
    /// The decision.
    #[prost(string, tag = "3")]
    pub decision: String,
}

/// `ClaimClass` (`nv_stx_types::ClaimClass` codes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ClaimClass {
    /// Not an admission or evidence event.
    Unspecified = 0,
    /// `HardwareMeasured`.
    HardwareMeasured = 1,
    /// `AdministratorAuthorized`.
    AdministratorAuthorized = 2,
    /// `RuntimeObserved`.
    RuntimeObserved = 3,
}

/// `ExtensionProvenance` (stub).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtensionProvenance {
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub package_digest: Vec<u8>,
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub provider_digest: Vec<u8>,
    /// Binding generation.
    #[prost(uint64, tag = "3")]
    pub binding_generation: u64,
    /// Pipeline generation.
    #[prost(uint64, tag = "4")]
    pub pipeline_generation: u64,
    /// Hook name.
    #[prost(string, tag = "5")]
    pub hook: String,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub lease_or_job_id: Vec<u8>,
}

/// `ModeStamp`, the two §3.5 forms.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ModeStamp {
    /// The form.
    #[prost(oneof = "mode_stamp::Mode", tags = "1, 2")]
    pub mode: Option<mode_stamp::Mode>,
}

/// `ModeStamp` forms.
pub mod mode_stamp {
    /// The `mode` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Mode {
        /// `production`.
        #[prost(message, tag = "1")]
        Production(super::Production),
        /// `development{epoch, signature_policy}`.
        #[prost(message, tag = "2")]
        Development(super::Development),
    }
}

/// `Production`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Production {}

/// `SignaturePolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SignaturePolicy {
    /// Invalid on the wire.
    Unspecified = 0,
    /// Signatures enforced.
    Enforced = 1,
    /// Signature checks bypassed.
    Bypassed = 2,
}

/// `Development`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Development {
    /// `DevelopmentEpoch`, at least 1.
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    /// [`SignaturePolicy`], required.
    #[prost(enumeration = "SignaturePolicy", tag = "2")]
    pub signature_policy: i32,
}

// `AuditDetails` (member field number = kind code) is generated: its oneof tag list is the code of every registry
// kind whose details member is a message of audit-event.v1.proto and is not owed (`cargo xtask codegen`, generator
// `audit-kinds`). A new member is a variant below plus its registry row.
pub use crate::generated::audit_details::AuditDetails;

/// `AuditDetails` members (65537 `s3.access.allowed`, 65538 `s3.access.denied` and 458753
/// `mgt.session.bootstrap_consumed` are SEAM-14's and owed).
pub mod audit_details {
    /// The `details` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Details {
        /// 0x00010007 `auz.principal.created` (SEAM-14; S3.6 slice 2).
        #[prost(message, tag = "65543")]
        AuzPrincipalCreated(super::AuzPrincipalCreated),
        /// 0x00010008 `auz.s3_credential.created` (SEAM-14; S3.6 slice 3).
        #[prost(message, tag = "65544")]
        AuzS3CredentialCreated(super::AuzS3CredentialCreated),
        /// 0x00010009 `auz.s3_credential.revoked` (SEAM-14; S3.6 slice 4).
        #[prost(message, tag = "65545")]
        AuzS3CredentialRevoked(super::AuzS3CredentialRevoked),
        /// 0x0001000A `auz.destination_grant.claimed` (SEAM-14; S3.9 CT-AUZ-34 1a).
        #[prost(message, tag = "65546")]
        AuzDestinationGrantClaimed(super::AuzDestinationGrantClaimed),
        /// 0x00020001 `io.object.published` (SEAM-05; 0.15).
        #[prost(message, tag = "131073")]
        IoObjectPublished(super::IoObjectPublished),
        /// 0x00020002 `io.replay.record_quarantined` (SEAM-05).
        #[prost(message, tag = "131074")]
        IoReplayRecordQuarantined(super::IoReplayRecordQuarantined),
        /// 0x00020003 `io.publication.superseded` (SEAM-05; an S1 integrity alarm).
        #[prost(message, tag = "131075")]
        IoPublicationSuperseded(super::IoPublicationSuperseded),
        /// 0x00020004 `io.object.withdrawn` (SEAM-05; S6.23 D2-2; SEAM-18 owner ruling, 11 November 2026).
        #[prost(message, tag = "131076")]
        IoObjectWithdrawn(super::IoObjectWithdrawn),
        /// 0x00030005 `lk.writer_lock.broken` (SEAM-06; S4.6 slice 3).
        #[prost(message, tag = "196613")]
        LkWriterLockBroken(super::LkWriterLockBroken),
        /// 0x00030007 `lk.time_policy.updated` (SEAM-06 §3.15.5).
        #[prost(message, tag = "196615")]
        LkTimePolicyUpdated(super::LkTimePolicyUpdated),
        /// 0x00060001 `top.membership.changed` (SEAM-11; S6.23 M6b-1).
        #[prost(message, tag = "393217")]
        TopMembershipChanged(super::TopMembershipChanged),
        /// 0x00080004 `ext.installation.activating` (SEAM-16).
        #[prost(message, tag = "524292")]
        ExtInstallationActivating(super::ExtInstallationChange),
        /// 0x00080005 `ext.installation.activated` (SEAM-16).
        #[prost(message, tag = "524293")]
        ExtInstallationActivated(super::ExtInstallationChange),
        /// 0x00080006 `ext.installation.failed` (SEAM-16).
        #[prost(message, tag = "524294")]
        ExtInstallationFailed(super::ExtInstallationChange),
        /// 0x00080007 `ext.installation.disabled` (SEAM-16; S2.2 task 5b).
        #[prost(message, tag = "524295")]
        ExtInstallationDisabled(super::ExtInstallationDesired),
        /// 0x00080008 `ext.installation.enabled` (SEAM-16; S2.2 task 5b).
        #[prost(message, tag = "524296")]
        ExtInstallationEnabled(super::ExtInstallationDesired),
        /// 0x00080009 `ext.package.staged_removed` (SEAM-16; S2.2 task 5c).
        #[prost(message, tag = "524297")]
        ExtPackageStagedRemoved(super::ExtPackageStagedRemoved),
        /// 0x0008000A `ext.installation.removed` (SEAM-16; S2.2 task 5d-a).
        #[prost(message, tag = "524298")]
        ExtInstallationRemoved(super::ExtInstallationRemoved),
        /// 0x0008000B `ext.installation.revoked` (SEAM-16; the revoke writer).
        #[prost(message, tag = "524299")]
        ExtInstallationRevoked(super::ExtInstallationRevoked),
        /// 0x0008000C `ext.binding.created` (SEAM-16; S2.7 task 3).
        #[prost(message, tag = "524300")]
        ExtBindingCreated(super::ExtBindingCreated),
        /// 0x0008000D `ext.tenant_installation.created` (SEAM-16; S2.7 task 3).
        #[prost(message, tag = "524301")]
        ExtTenantInstallationCreated(super::ExtTenantInstallationCreated),
        /// 0x0008000E `ext.binding.enabled` (SEAM-16; S2.7 task 3 slice 3).
        #[prost(message, tag = "524302")]
        ExtBindingEnabled(super::ExtBindingEnabled),
        /// 0x0008000F `ext.binding.disabled` (SEAM-16; S2.7 task 3 slice 3).
        #[prost(message, tag = "524303")]
        ExtBindingDisabled(super::ExtBindingDisabled),
        /// 0x00080012 `ext.binding.config_updated` (SEAM-16; S2.7 task 3 slice 4).
        #[prost(message, tag = "524306")]
        ExtBindingConfigUpdated(super::ExtBindingConfigUpdated),
        /// 0x00080011 `ext.installation.installed` (SEAM-16; S2.7 3e B1, a plugin create).
        #[prost(message, tag = "524305")]
        ExtInstallationInstalled(super::ExtInstallationChange),
        /// 0x00080013 `ext.job.requested_minted` (SEAM-16; S3.9 slice 5b).
        #[prost(message, tag = "524307")]
        ExtJobRequestedMinted(super::ExtJobRequestedMinted),
        /// 0x00080014 `ext.job.finished` (SEAM-16; S3.7 task 4a).
        #[prost(message, tag = "524308")]
        ExtJobFinished(super::ExtJobFinished),
        /// 0x00080015 `ext.hook.denied` (SEAM-16; S3.7 task 4b).
        #[prost(message, tag = "524309")]
        ExtHookDenied(super::ExtHookDenied),
        /// 0x00080016 `ext.job.replayed` (SEAM-16; S3.7, ruling R45).
        #[prost(message, tag = "524310")]
        ExtJobReplayed(super::ExtJobReplayed),
        /// 0x00080017 `ext.tenant_installation.enabled` (SEAM-16; S2.7 task 3 lend).
        #[prost(message, tag = "524311")]
        ExtTenantInstallationEnabled(super::ExtTenantInstallationEnabled),
        /// 0x00080018 `ext.tenant_installation.disabled` (SEAM-16; S2.7 task 3 lend).
        #[prost(message, tag = "524312")]
        ExtTenantInstallationDisabled(super::ExtTenantInstallationDisabled),
        /// 0x00080019 `ext.installation.configured` (SEAM-16; EX-D0-04 configure).
        #[prost(message, tag = "524313")]
        ExtInstallationConfigured(super::ExtInstallationConfigured),
        /// 0x000A0009 `dep.upgrade.planned` (SEAM-19).
        #[prost(message, tag = "655369")]
        DepUpgradePlanned(super::DepUpgradePlanned),
        /// 0x000A000A `dep.upgrade.started` (SEAM-19).
        #[prost(message, tag = "655370")]
        DepUpgradeStarted(super::DepUpgradeStarted),
        /// 0x000A000D `dep.upgrade.settled` (SEAM-19).
        #[prost(message, tag = "655373")]
        DepUpgradeSettled(super::DepUpgradeSettled),
        /// 0x000A000E `dep.storage.webhook_file_installed` (SEAM-19; CP-001 / S4.23 T2 (b) P1).
        #[prost(message, tag = "655374")]
        DepStorageWebhookFileInstalled(super::DepStorageWebhookFileInstalled),
        /// 0x000A000F `dep.storage.relaunched` (SEAM-19; CP-001 / S4.23 T2 (b) P2).
        #[prost(message, tag = "655375")]
        DepStorageRelaunched(super::DepStorageRelaunched),
        /// 0x000A000C `dev.os_action.reconciled` (SEAM-17 §3.18.7; S2.12).
        #[prost(message, tag = "655372")]
        DevOsActionReconciled(super::DevOsActionReconciled),
        /// 0x00070002 `mgt.claim.renewed` (SEAM-17).
        #[prost(message, tag = "458754")]
        MgtClaimRenewed(super::MgtClaimRenewed),
        /// 0x00070003 `mgt.local_only.refused` (SEAM-17).
        #[prost(message, tag = "458755")]
        MgtLocalOnlyRefused(super::MgtLocalOnlyRefused),
        /// 0x00070006 `mgt.session.login_failed` (SEAM-14, held here).
        #[prost(message, tag = "458758")]
        MgtSessionLoginFailed(super::MgtLoginRefused),
        /// 0x00070007 `mgt.session.login_throttled` (SEAM-14, held here).
        #[prost(message, tag = "458759")]
        MgtSessionLoginThrottled(super::MgtLoginRefused),
        /// 0x00070008 `mgt.trust.updated` (SEAM-17).
        #[prost(message, tag = "458760")]
        MgtTrustUpdated(super::MgtTrustUpdated),
        /// 0x00070009 `mgt.trust.reprovisioned` (SEAM-17).
        #[prost(message, tag = "458761")]
        MgtTrustReprovisioned(super::MgtTrustReprovisioned),
        /// 0x0007000C `mgt.recovery.policy_set` (SEAM-17; WP-D1-18 slice 1a).
        #[prost(message, tag = "458764")]
        MgtRecoveryPolicySet(super::MgtRecoveryPolicySet),
        /// 0x0007000D `mgt.account.created` (SEAM-17; S0.7 WP-M0-07 task 7).
        #[prost(message, tag = "458765")]
        MgtAccountCreated(super::MgtAccountChanged),
        /// 0x0007000E `mgt.account.disabled` (SEAM-17; S0.7 WP-M0-07 task 7).
        #[prost(message, tag = "458766")]
        MgtAccountDisabled(super::MgtAccountChanged),
        /// 0x0007000F `mgt.recovery.resumed` (SEAM-17; WP-D1-18 slice 3).
        #[prost(message, tag = "458767")]
        MgtRecoveryResumed(super::MgtRecoveryResumed),
        /// 0x00070010 `mgt.recovery.journal_rebuilt` (SEAM-17; WP-D1-18 S2.18).
        #[prost(message, tag = "458768")]
        MgtRecoveryJournalRebuilt(super::MgtRecoveryJournalRebuilt),
        /// 0x00070011 `mgt.namespace.security_profile_updated` (SEAM-17; KMS 2e (ii-a2)).
        #[prost(message, tag = "458769")]
        MgtNamespaceSecurityProfileUpdated(super::MgtNamespaceSecurityProfileUpdated),
        /// 0x00090001 `bak.policy.created` (SEAM-24; S4.18 B4).
        #[prost(message, tag = "589825")]
        BakPolicyCreated(super::BakPolicyCreated),
        /// 0x00090002 `bak.destination.granted` (SEAM-24; S4.18 B4).
        #[prost(message, tag = "589826")]
        BakDestinationGranted(super::BakDestinationGranted),
        /// 0x00090003 `bak.checkpoint.accepted` (SEAM-24; S4.18 T2-1b).
        #[prost(message, tag = "589827")]
        BakCheckpointAccepted(super::BakCheckpointAccepted),
        /// 0x00090004 `bak.checkpoint.rejected` (SEAM-24; S4.18 T2-1b).
        #[prost(message, tag = "589828")]
        BakCheckpointRejected(super::BakCheckpointRejected),
        /// 0x00090005 `bak.checkpoint.abandoned` (SEAM-24; S4.18 T2-1b).
        #[prost(message, tag = "589829")]
        BakCheckpointAbandoned(super::BakCheckpointAbandoned),
        /// 0x00090006 `bak.checkpoint.opened` (SEAM-24; S4.18 T2-1d-3b).
        #[prost(message, tag = "589830")]
        BakCheckpointOpened(super::BakCheckpointOpened),
        /// 0x00090007 `bak.restore.created` (SEAM-24; S4.18 T4-1c).
        #[prost(message, tag = "589831")]
        BakRestoreCreated(super::BakRestoreCreated),
        /// 0x00090008 `bak.restore.aborted` (SEAM-24; S4.18 T4-1c).
        #[prost(message, tag = "589832")]
        BakRestoreAborted(super::BakRestoreAborted),
        /// 0x00090009 `bak.restore.failed` (SEAM-24; S4.18 T4-1c).
        #[prost(message, tag = "589833")]
        BakRestoreFailed(super::BakRestoreFailed),
        /// 0x0009000A `bak.export.started` (SEAM-24; S4.18 T5-1).
        #[prost(message, tag = "589834")]
        BakExportStarted(super::BakExportStarted),
        /// 0x0009000B `bak.import.admitted` (SEAM-24; S4.18 T5-2).
        #[prost(message, tag = "589835")]
        BakImportAdmitted(super::BakImportAdmitted),
        /// 0x0009000C `bak.import.refused` (SEAM-24; S4.18 T5-2).
        #[prost(message, tag = "589836")]
        BakImportRefused(super::BakImportRefused),
        /// 0x0009000D `bak.restore.validated` (SEAM-24; S4.18 T4-2).
        #[prost(message, tag = "589837")]
        BakRestoreValidated(super::BakRestoreValidated),
        /// 0x0009000E `bak.restore.started` (SEAM-24; S4.18 T4-2).
        #[prost(message, tag = "589838")]
        BakRestoreStarted(super::BakRestoreStarted),
        /// 0x0009000F `bak.restore.staged` (SEAM-24; S4.18 T4-3a).
        #[prost(message, tag = "589839")]
        BakRestoreStaged(super::BakRestoreStaged),
        /// 0x00090010 `bak.restore.verified` (SEAM-24; S4.18 T4-3b).
        #[prost(message, tag = "589840")]
        BakRestoreVerified(super::BakRestoreVerified),
        /// 0x00090011 `bak.restore.stage_failed` (SEAM-24; S4.18 T4-3d).
        #[prost(message, tag = "589841")]
        BakRestoreStageFailed(super::BakRestoreStageFailed),
        /// 0x00070015 `mgt.namespace.limits_updated` (SEAM-17; WP-D3-19 task 2).
        #[prost(message, tag = "458773")]
        MgtNamespaceLimitsUpdated(super::MgtNamespaceLimitsUpdated),
        /// 0x00070016 `mgt.dev.fault` (SEAM-17; S2.13 PR-3).
        #[prost(message, tag = "458774")]
        MgtDevFault(super::MgtDevFault),
        /// 0x00070017 `mgt.bucket.integrity_updated` (SEAM-17; q143 PR 3).
        #[prost(message, tag = "458775")]
        MgtBucketIntegrityUpdated(super::MgtBucketIntegrityUpdated),
        /// 0x00070019 `mgt.system.role_binding_created` (SEAM-17; S4.2-C).
        #[prost(message, tag = "458777")]
        MgtSystemRoleBindingCreated(super::MgtSystemRoleBindingCreated),
        /// 0x0007001C `mgt.namespace.job_requested` (SEAM-16; S3.9 slice 5).
        #[prost(message, tag = "458780")]
        MgtNamespaceJobRequested(super::MgtNamespaceJobRequested),
        /// 0x0007001A `mgt.bucket.ownership_transferred` (SEAM-14; S4.19 T3).
        #[prost(message, tag = "458778")]
        MgtBucketOwnershipTransferred(super::MgtBucketOwnershipTransferred),
        /// 0x0007001B `adm.budget_grant.issued` (SEAM-21; S4.19 T3).
        #[prost(message, tag = "458779")]
        AdmBudgetGrantIssued(super::AdmBudgetGrantIssued),
        /// 0x00010005 `auz.system_read.allowed` (SEAM-14; S4.19 T1 slice 5).
        #[prost(message, tag = "65541")]
        AuzSystemReadAllowed(super::AuzSystemReadAllowed),
        /// 0x00010006 `auz.system_read.denied` (SEAM-14; S4.19 T1 slice 5).
        #[prost(message, tag = "65542")]
        AuzSystemReadDenied(super::AuzSystemReadDenied),
        /// 0x0007001D `mgt.system.ingress_group_updated` (SEAM-17; S5.8 slice 2).
        #[prost(message, tag = "458781")]
        MgtSystemIngressGroupUpdated(super::MgtSystemIngressGroupUpdated),
        /// 0x0007001E `mgt.namespace.key_rewrap_step` (SEAM-17; S4.3).
        #[prost(message, tag = "458782")]
        MgtNamespaceKeyRewrapStep(super::MgtNamespaceKeyRewrapStep),
        /// 0x0007001F `mgt.devmode.test_clock_frontier_discarded` (SEAM-17; test-clock slice (a)).
        #[prost(message, tag = "458783")]
        MgtDevmodeTestClockFrontierDiscarded(super::MgtDevmodeTestClockFrontierDiscarded),
        /// 0x00070020 `mgt.tenant.created` (SEAM-17; S3.6 slice 1a).
        #[prost(message, tag = "458784")]
        MgtTenantCreated(super::MgtTenantCreated),
        /// 0x00070021 `mgt.tenant.namespace_created` (SEAM-17; S3.6 slice 1b).
        #[prost(message, tag = "458785")]
        MgtTenantNamespaceCreated(super::MgtTenantNamespaceCreated),
        /// 0x00070022 `mgt.devmode.test_clock_script_set` (SEAM-17; test-clock slice (c)).
        #[prost(message, tag = "458786")]
        MgtDevmodeTestClockScriptSet(super::MgtDevmodeTestClockScriptSet),
        /// 0x00070024 `mgt.namespace.security_domain_registered` (SEAM-17; S4.10b2-1).
        #[prost(message, tag = "458788")]
        MgtNamespaceSecurityDomainRegistered(super::MgtNamespaceSecurityDomainRegistered),
        /// 0x00070025 `mgt.recovery.reconciled` (SEAM-19; S2.12 N1).
        #[prost(message, tag = "458789")]
        MgtRecoveryReconciled(super::MgtRecoveryReconciled),
        /// 0x00070026 `bil.invoice.drafted` (SEAM-25; S4.20 P3).
        #[prost(message, tag = "458790")]
        BilInvoiceDrafted(super::BilInvoiceDrafted),
        /// 0x00070027 `bil.invoice.finalized` (SEAM-25; S4.20 P3).
        #[prost(message, tag = "458791")]
        BilInvoiceFinalized(super::BilInvoiceFinalized),
        /// 0x00070028 `bil.credit_note.issued` (SEAM-25; S4.20 P4a).
        #[prost(message, tag = "458792")]
        BilCreditNoteIssued(super::BilCreditNoteIssued),
        /// 0x00070029 `bil.payment.recorded` (SEAM-25; S4.20 P4a).
        #[prost(message, tag = "458793")]
        BilPaymentRecorded(super::BilPaymentRecorded),
        /// 0x0007002A `bil.invoice.discarded` (SEAM-25; S4.20 P4b1).
        #[prost(message, tag = "458794")]
        BilInvoiceDiscarded(super::BilInvoiceDiscarded),
        /// 0x0007002B `bil.adjustment.created` (SEAM-25; S4.20 P4b2).
        #[prost(message, tag = "458795")]
        BilAdjustmentCreated(super::BilAdjustmentCreated),
        /// 0x0007002C `bil.reconciliation.created` (SEAM-25; S4.20 P4b2).
        #[prost(message, tag = "458796")]
        BilReconciliationCreated(super::BilReconciliationCreated),
        /// 0x0007002D `bil.reconciliation.accepted` (SEAM-25; S4.20 P4b2).
        #[prost(message, tag = "458797")]
        BilReconciliationAccepted(super::BilReconciliationAccepted),
        /// 0x000B0001 `con.binding.requested` (SEAM-23).
        #[prost(message, tag = "720897")]
        ConBindingRequested(super::ConBindingRequested),
        /// 0x000B0002 `con.binding.activated` (SEAM-23).
        #[prost(message, tag = "720898")]
        ConBindingActivated(super::ConBindingActivated),
        /// 0x000B0003 `con.binding.removed` (SEAM-23).
        #[prost(message, tag = "720899")]
        ConBindingRemoved(super::ConBindingRemoved),
        /// 0x000B0004 `con.delegation.updated` (SEAM-23; WP-D1-01 C3).
        #[prost(message, tag = "720900")]
        ConDelegationUpdated(super::ConDelegationUpdated),
        /// 0x000B000B `con.desired_state.updated` (SEAM-23; WP-D1-01 T5).
        #[prost(message, tag = "720907")]
        ConDesiredStateUpdated(super::ConDesiredStateUpdated),
        /// 0x000B000D `con.dev_session.invalidated` (SEAM-23; WP-D1-01 T6b).
        #[prost(message, tag = "720909")]
        ConDevSessionInvalidated(super::ConDevSessionInvalidated),
        /// 0x000B000E `con.admin.role_changed` (SEAM-23; WP-D1-01 T3).
        #[prost(message, tag = "720910")]
        ConAdminRoleChanged(super::ConAdminRoleChanged),
        /// 0x000B0012 `con.device_group.changed` (SEAM-23; WP-D3-29 task 5).
        #[prost(message, tag = "720914")]
        ConDeviceGroupChanged(super::ConDeviceGroupChanged),
        /// 0x000B0013 `con.source.changed` (SEAM-23; WP-D3-29 task 2).
        #[prost(message, tag = "720915")]
        ConSourceChanged(super::ConSourceChanged),
        /// 0x000B0017 `con.enrollment.requested` (SEAM-23).
        #[prost(message, tag = "720919")]
        ConEnrollmentRequested(super::ConEnrollmentRequested),
        /// 0x000B0018 `con.enrollment.approved` (SEAM-23).
        #[prost(message, tag = "720920")]
        ConEnrollmentApproved(super::ConEnrollmentApproved),
        /// 0x000B0019 `con.enrollment.denied` (SEAM-23).
        #[prost(message, tag = "720921")]
        ConEnrollmentDenied(super::ConEnrollmentDenied),
        /// 0x000B001A `con.enrollment.redeemed` (SEAM-23).
        #[prost(message, tag = "720922")]
        ConEnrollmentRedeemed(super::ConEnrollmentRedeemed),
        /// 0x000B001B `con.device.updated` (SEAM-23).
        #[prost(message, tag = "720923")]
        ConDeviceUpdated(super::ConDeviceUpdated),
        /// 0x000B001C `con.job.created` (SEAM-23).
        #[prost(message, tag = "720924")]
        ConJobCreated(super::ConJobCreated),
        /// 0x000B001D `con.dev_session.created` (SEAM-23).
        #[prost(message, tag = "720925")]
        ConDevSessionCreated(super::ConDevSessionCreated),
        /// 0x000B001E `con.dev_session.operation` (SEAM-23).
        #[prost(message, tag = "720926")]
        ConDevSessionOperation(super::ConDevSessionOperation),
        /// 0x000B001F `con.store.recovered` (SEAM-23).
        #[prost(message, tag = "720927")]
        ConStoreRecovered(super::ConStoreRecovered),
        /// 0x000B0020 `con.enrollment.mismatch` (SEAM-23).
        #[prost(message, tag = "720928")]
        ConEnrollmentMismatch(super::ConEnrollmentMismatch),
        /// 0x000B0021 `con.enrollment.expired` (SEAM-23).
        #[prost(message, tag = "720929")]
        ConEnrollmentExpired(super::ConEnrollmentExpired),
        /// 0x000B0022 `con.dev_session.fault` (SEAM-23; S2.13).
        #[prost(message, tag = "720930")]
        ConDevSessionFault(super::ConDevSessionFault),
        /// 0x000B0024 `con.enrollment.key_conflict` (SEAM-23; S5.16).
        #[prost(message, tag = "720932")]
        ConEnrollmentKeyConflict(super::ConEnrollmentKeyConflict),
        /// 0x000C0001 `tel.audit.reserve_tier_changed` (SEAM-18).
        #[prost(message, tag = "786433")]
        TelAuditReserveTierChanged(super::TelAuditReserveTierChanged),
        /// 0x000C0002 `tel.audit.refusal_ceiling_reached` (SEAM-18).
        #[prost(message, tag = "786434")]
        TelAuditRefusalCeilingReached(super::TelAuditRefusalCeilingReached),
        /// 0x000C0003 `tel.observability.config_changed` (SEAM-18; S4.22 S1).
        #[prost(message, tag = "786435")]
        TelObservabilityConfigChanged(super::TelObservabilityConfigChanged),
        /// 0x000C0004 `tel.capture.created` (SEAM-18; S2.11 slice 2b).
        #[prost(message, tag = "786436")]
        TelCaptureCreated(super::TelCaptureCreated),
        /// 0x000C0005 `tel.profile.created` (SEAM-18; S2.11 slice 3).
        #[prost(message, tag = "786437")]
        TelProfileCreated(super::TelProfileCreated),
        /// 0x000F0001 `rpc.request.rejected` (SEAM-08; 0.15).
        #[prost(message, tag = "983041")]
        RpcRequestRejected(super::RpcRequestRejected),
        /// 0x00040002 `kms.unseal.share_submitted` (SEAM-22; WP-D3-14 task 5).
        #[prost(message, tag = "262146")]
        KmsUnsealShareSubmitted(super::KmsUnsealShareSubmitted),
    }
}

/// `MgtOrigin`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum MgtOrigin {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `http_node`.
    HttpNode = 1,
    /// `http_cluster`.
    HttpCluster = 2,
    /// `local_socket`.
    LocalSocket = 3,
    /// `console_channel`.
    ConsoleChannel = 4,
    /// `recovery`.
    Recovery = 5,
    /// `http_console`: the console's own `console.api` (C1).
    HttpConsole = 6,
}

/// `MgtCommon` (SEAM-17 §3.23).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtCommon {
    /// [`MgtOrigin`], required.
    #[prost(enumeration = "MgtOrigin", tag = "1")]
    pub origin: i32,
    /// 1-64 bytes.
    #[prost(string, tag = "2")]
    pub operation_name: String,
    /// Route registry version.
    #[prost(uint32, tag = "3")]
    pub route_registry_version: u32,
    /// `succeeded` with an operation ID.
    #[prost(bool, tag = "4")]
    pub accepted_async: bool,
}

/// `MgtClaimRenewed`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtClaimRenewed {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub claim_id: Vec<u8>,
    /// At least 1.
    #[prost(uint64, tag = "3")]
    pub secret_generation: u64,
}

/// `MgtTrustUpdated` (S1.6 S6-R25): never key bytes.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtTrustUpdated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// At least 1: the replaced policy's generation.
    #[prost(uint64, tag = "2")]
    pub from_generation: u64,
    /// Greater than `from_generation`.
    #[prost(uint64, tag = "3")]
    pub to_generation: u64,
    /// 64 lowercase hex: SHA-256 of the new policy's exact JSON bytes.
    #[prost(string, tag = "4")]
    pub policy_sha256: String,
    /// `production`, `pre-release` or `fixture`.
    #[prost(string, tag = "5")]
    pub policy_class: String,
    /// At least 1 when present: the new policy's `freshness.sequence` (F3 of #2150).
    #[prost(uint64, optional, tag = "6")]
    pub freshness_sequence: Option<u64>,
    /// 64 lowercase hex when present: SHA-256 of the verified trust timestamp envelope's exact bytes (never the
    /// envelope); absent when the PUT sent none.
    #[prost(string, optional, tag = "7")]
    pub timestamp_sha256: Option<String>,
}

/// `DepUpgradePlanned` (SEAM-19 §3.18.1, `POST /v1/system/upgrades`): identifiers and digests only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DepUpgradePlanned {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 bytes: the upgrade's `OperationId`.
    #[prost(bytes = "vec", tag = "2")]
    pub upgrade_id: Vec<u8>,
    /// 32 bytes: the `ArtifactDigest` loaded when planned; all zero = unknown (the bootstrap `from_digest`).
    #[prost(bytes = "vec", tag = "3")]
    pub from_digest: Vec<u8>,
    /// 32 bytes: the staged core's `ArtifactDigest`.
    #[prost(bytes = "vec", tag = "4")]
    pub to_digest: Vec<u8>,
}

/// `DepUpgradeStarted` (SEAM-19 §3.18.1, `POST /v1/system/upgrades/{upgrade_id}/start`, or the local verb
/// `local.core.update`): identifiers, digests and the drain flag only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DepUpgradeStarted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 bytes: the upgrade's `OperationId`.
    #[prost(bytes = "vec", tag = "2")]
    pub upgrade_id: Vec<u8>,
    /// 32 bytes: as [`DepUpgradePlanned::from_digest`].
    #[prost(bytes = "vec", tag = "3")]
    pub from_digest: Vec<u8>,
    /// 32 bytes: the staged core's `ArtifactDigest`.
    #[prost(bytes = "vec", tag = "4")]
    pub to_digest: Vec<u8>,
    /// The plan's drain is `required`.
    #[prost(bool, tag = "5")]
    pub drain_required: bool,
}

/// `DepUpgradeSettled` (SEAM-19 §3.18.1, operator rule q134): the agent settled the upgrade's `0x8041` record by itself
/// after the unsafe boundary, in the batch of the settling record. Identifiers, digests and the settled state only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DepUpgradeSettled {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 bytes: the upgrade's `OperationId`.
    #[prost(bytes = "vec", tag = "2")]
    pub upgrade_id: Vec<u8>,
    /// 32 bytes: as [`DepUpgradePlanned::from_digest`] (all zero = the bootstrap's unknown core).
    #[prost(bytes = "vec", tag = "3")]
    pub from_digest: Vec<u8>,
    /// 32 bytes: the staged core's `ArtifactDigest`.
    #[prost(bytes = "vec", tag = "4")]
    pub to_digest: Vec<u8>,
    /// The `0x8041` state code it settled into: 7 completed, 12 reverted_uncommitted, 13 superseded_by_loaded.
    #[prost(uint32, tag = "5")]
    pub state: u32,
    /// 32 bytes: the loaded core's `ArtifactDigest` (`0x8041` key 11). Empty only in state 12 with an all-zero
    /// `from_digest`: settled by the `0x0044` from fingerprint, key 11 absent.
    #[prost(bytes = "vec", tag = "6")]
    pub loaded_digest: Vec<u8>,
}

/// `DepStorageWebhookFileInstalled` (CP-001 / S4.23 T2 (b) P1): one of the storage service's webhook files delivered, in
/// the batch of its host-journal type `0x0045` record. The name, kind, SHA-256 and length only, never the content.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DepStorageWebhookFileInstalled {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 1-64 bytes, `[a-z0-9][a-z0-9._-]{0,63}`: the destination name.
    #[prost(string, tag = "2")]
    pub name: String,
    /// 1 key, 2 trust_anchor.
    #[prost(uint32, tag = "3")]
    pub kind: u32,
    /// 32 bytes: the content's SHA-256.
    #[prost(bytes = "vec", tag = "4")]
    pub sha256: Vec<u8>,
    /// 1-65,536: the content's length in bytes.
    #[prost(uint64, tag = "5")]
    pub content_len: u64,
}

/// `DepStorageRelaunched` (CP-001 / S4.23 T2 (b) P2): the agent relaunched nv-stx-storage because an applied desired
/// configuration changed storage's values. The reason, the effective generations and the new values' digest only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DepStorageRelaunched {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 1 config_applied, 2 launch_failing (outcome failed with the DEP code).
    #[prost(uint32, tag = "2")]
    pub reason: u32,
    /// The effective generation storage ran before; 0 when none was installed (reason 2: the one `current.json`
    /// names).
    #[prost(uint64, tag = "3")]
    pub from_generation: u64,
    /// The effective generation the relaunch installed; never below `from_generation` (reason 2: equal).
    #[prost(uint64, tag = "4")]
    pub to_generation: u64,
    /// 32 bytes: SHA-256 of the new storage values' canonical bytes; empty when they could not be read back, and
    /// always for reason 2.
    #[prost(bytes = "vec", tag = "5")]
    pub values_sha256: Vec<u8>,
}

/// `DevOsActionReconciled` (SEAM-17 §3.18.7; S2.12): one SSH/OS evidence item imported after a core outage. The body is
/// the `0x0043` record of the same batch, named here by its SHA-256 and length only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DevOsActionReconciled {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 bytes, the `DevSessionId` the action was taken in.
    #[prost(bytes = "vec", tag = "2")]
    pub dev_session: Vec<u8>,
    /// 1 inspect, 2 restart.
    #[prost(uint32, tag = "3")]
    pub action: u32,
    /// 1-256 printable ASCII bytes (0x20-0x7E), the command as reported.
    #[prost(string, tag = "4")]
    pub command: String,
    /// The command's exit status, in the `i32` range; `None` when it has none.
    #[prost(int64, optional, tag = "5")]
    pub exit_code: Option<i64>,
    /// 32 bytes, SHA-256 of the `0x0043` body's bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub evidence_sha256: Vec<u8>,
    /// 1-16,384, the body's length in bytes.
    #[prost(uint32, tag = "7")]
    pub evidence_len: u32,
}

/// `MgtRecoveryPolicySet` (WP-D1-18 slice 1a, D118a-R5): never key bytes, only the keys' SHA-256 digests.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtRecoveryPolicySet {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The replaced policy's generation; 0 when there was none.
    #[prost(uint64, tag = "2")]
    pub from_generation: u64,
    /// `from_generation` + 1.
    #[prost(uint64, tag = "3")]
    pub to_generation: u64,
    /// 1..=8 SHA-256 digests of 32 bytes each (the keys' `key_id`s), in policy order.
    #[prost(bytes = "vec", tag = "4")]
    pub key_ids: Vec<u8>,
}

/// `MgtRecoveryResumed` (WP-D1-18 slice 3): never key bytes, a token or a nonce.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtRecoveryResumed {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The provider ticker was asked to recompute the run set.
    #[prost(bool, tag = "2")]
    pub reconcile_requested: bool,
    /// `sha256:` and the 64 lowercase hex SHA-256 of the session's recovery public key.
    #[prost(string, tag = "3")]
    pub key_id: String,
}

/// `MgtRecoveryReconciled` (S2.12 N1; SEAM-19 §3.22): the agent's restart after a recovery, naming the previous run from
/// its run marker. Never key bytes, a token or a path.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtRecoveryReconciled {
    /// 1 clean (the previous run stopped on SIGTERM or SIGINT), 2 unclean.
    #[prost(uint32, tag = "1")]
    pub previous_exit: u32,
    /// The previous run was in this kernel boot.
    #[prost(bool, tag = "2")]
    pub same_boot: bool,
    /// 16 B: the previous run's kernel boot ID, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub previous_boot_id: Vec<u8>,
    /// >= 1: the previous run's same-boot start count.
    #[prost(uint64, tag = "4")]
    pub previous_run_count: u64,
    /// >= 1: when the previous run reached READY, Unix ms.
    #[prost(uint64, tag = "5")]
    pub previous_started_at_ms: u64,
    /// When the previous run stopped cleanly, Unix ms; 0 for an unclean exit.
    #[prost(uint64, tag = "6")]
    pub previous_stopped_at_ms: u64,
    /// At most 256 B: the session context the operator or tool supplied; empty when none was.
    #[prost(string, tag = "7")]
    pub session_context: String,
}

/// `MgtRecoveryJournalRebuilt` (WP-D1-18 S2.18): never key bytes, a token, a nonce or a file path.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtRecoveryJournalRebuilt {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The unacknowledged tail cut back to the last acknowledged frame boundary, in bytes.
    #[prost(uint64, tag = "2")]
    pub truncated_bytes: u64,
    /// The whole frames that tail held (none was ever acknowledged).
    #[prost(uint64, tag = "3")]
    pub unacknowledged_frames: u64,
    /// `sha256:` and the 64 lowercase hex SHA-256 of the session's recovery public key.
    #[prost(string, tag = "4")]
    pub key_id: String,
}

/// `BakPolicyCreated` (SEAM-24 §3.19; S4.18 B4): a namespace's backup policy created by CP-019 in the create's own
/// transaction (T1), with its Destination. Never a path, secret or credential.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakPolicyCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    /// The policy's required flag.
    #[prost(bool, tag = "4")]
    pub required: bool,
    /// 16 B `RepositoryId`, never all zero.
    #[prost(bytes = "vec", tag = "5")]
    pub repository_id: Vec<u8>,
    /// 16 B: the MD `0x0E` Destination the policy names, never all zero.
    #[prost(bytes = "vec", tag = "6")]
    pub dest_id: Vec<u8>,
    /// The SEAM-20 8-byte key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "7")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakDestinationKind` (SEAM-24 §3.9): the kind of a backup Destination; closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum BakDestinationKind {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `DevelopmentLoopback`.
    DevelopmentLoopback = 1,
}

/// `BakDestinationGranted` (SEAM-24 §3.19; S4.18 B4): the create's Destination, in the same transaction as
/// `bak.policy.created`. Identifiers only: never grant material, an address, a path or a credential.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakDestinationGranted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the MD `0x0E` Destination, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub dest_id: Vec<u8>,
    /// 16 B: the SEAM-12 `EgressGrant` id, never grant material.
    #[prost(bytes = "vec", tag = "3")]
    pub egress_grant: Vec<u8>,
    /// Never `Unspecified`.
    #[prost(enumeration = "BakDestinationKind", tag = "4")]
    pub destination_kind: i32,
    /// 16 B: the `BackupPolicyId` that names it, never all zero.
    #[prost(bytes = "vec", tag = "5")]
    pub policy_id: Vec<u8>,
}

/// `BakCheckpointAccepted` (SEAM-24 §3.8 A-commit step 1; S4.18 T2-1b; nv-stx3's R35 ruling): a checkpoint accepted by
/// CP-019 in the acceptance transaction (T1). Identifiers and numbers only: never a path, name, key or address.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakCheckpointAccepted {
    /// 16 B `CheckpointId`, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    /// The SEAM-24 checkpoint kind code: 1 Full, 2 Incremental; 0 invalid.
    #[prost(uint32, tag = "4")]
    pub kind: u32,
    /// The barrier's PD TSO, ≥ 1.
    #[prost(uint64, tag = "5")]
    pub barrier_ts: u64,
    /// 32 B: the barrier vector digest.
    #[prost(bytes = "vec", tag = "6")]
    pub vector_digest: Vec<u8>,
    /// 32 B: the manifest commitment.
    #[prost(bytes = "vec", tag = "7")]
    pub manifest_digest: Vec<u8>,
    /// The repository bytes written.
    #[prost(uint64, tag = "8")]
    pub bytes: u64,
    /// The lag at acceptance, PD TSO physical milliseconds.
    #[prost(uint64, tag = "9")]
    pub lag_ms: u64,
}

/// `BakCheckpointRejected` (SEAM-24 §3.8; S4.18 T2-1b; nv-stx3's R35 ruling): a checkpoint proposal rejected by CP-019 in
/// the transaction that records `Checkpoint{Rejected, code}` (T1). Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakCheckpointRejected {
    /// 16 B `CheckpointId`, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    /// ≥ 1.
    #[prost(uint32, tag = "4")]
    pub attempt: u32,
    /// A SEAM-20 code name, `[A-Z][A-Z0-9_]{0,63}`.
    #[prost(string, tag = "5")]
    pub code: ::prost::alloc::string::String,
}

/// `BakCheckpointAbandoned` (SEAM-24 §3.3; S4.18 T2-1b; nv-stx3's R35 ruling): an open ticket abandoned, in the
/// transaction that records the old ticket `Abandoned` (T1). The same fields as [`BakCheckpointRejected`].
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakCheckpointAbandoned {
    /// 16 B `CheckpointId`, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    /// ≥ 1.
    #[prost(uint32, tag = "4")]
    pub attempt: u32,
    /// A SEAM-20 code name, `[A-Z][A-Z0-9_]{0,63}`.
    #[prost(string, tag = "5")]
    pub code: ::prost::alloc::string::String,
}

/// `BakCheckpointOpened` (SEAM-24 §3.7.2; S4.18 T2-1d-3b): the namespace owner's `POST N/backups` opened a checkpoint
/// ticket, in the open's own transaction (T1). Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakCheckpointOpened {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `CheckpointId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub checkpoint_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    /// The SEAM-24 checkpoint kind code: 1 Full, 2 Incremental.
    #[prost(uint32, tag = "5")]
    pub kind: u32,
    /// The barrier's PD TSO, ≥ 1.
    #[prost(uint64, tag = "6")]
    pub barrier_ts: u64,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "7")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakRestoreCreated` (SEAM-24 §3.14.2, §3.19; S4.18 T4-1c): the namespace owner's `POST N/restores` planned a
/// restore, the record written Planned in the create's own transaction (T1). Also the audit of the planner's
/// backup-read mint, audited for the restore (nv-stx ruling R5b). Identifiers and numbers only; the trust anchor's
/// SHA-256 fingerprint, never its bytes.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// The resolved checkpoint sequence, ≥ 1.
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    /// 16 B `CheckpointId` the seal names, never all zero.
    #[prost(bytes = "vec", tag = "5")]
    pub checkpoint_id: Vec<u8>,
    /// The target mode: 1 replace, 2 rollback.
    #[prost(uint32, tag = "6")]
    pub target_mode: u32,
    /// 32 B: the plan digest.
    #[prost(bytes = "vec", tag = "7")]
    pub plan_digest: Vec<u8>,
    /// 32 B: SHA-256 of the trust anchor's DER SPKI, never the key.
    #[prost(bytes = "vec", tag = "8")]
    pub anchor_fingerprint: Vec<u8>,
    /// Repository objects read under the backup-read mint for this restore: exactly 3.
    #[prost(uint32, tag = "9")]
    pub objects_read: u32,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "10")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakRestoreAborted` (SEAM-24 §3.14.2, §3.19; S4.18 T4-1c): the namespace owner's `POST N/restores/{id}/abort` moved
/// a non-terminal restore to Aborted and cleared the namespace's restore head, in the abort's own transaction (T1).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreAborted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// The SEAM-24 restore state it left: 1 Planning ..= 7 Promoting, never terminal.
    #[prost(uint32, tag = "4")]
    pub from_state: u32,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakRestoreFailed` (SEAM-24 §3.14.2, §3.19; S4.18 T4-1c): the namespace owner's `POST N/restores` whose plan the
/// kernel refused, the record written Failed{code} in the create's own transaction (T1). The registered generic code
/// only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreFailed {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// ≥ 1.
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    /// A SEAM-20 code name, `[A-Z][A-Z0-9_]{0,63}`.
    #[prost(string, tag = "5")]
    pub code: ::prost::alloc::string::String,
    /// Repository objects read before the refusal: 1 ..= 3.
    #[prost(uint32, tag = "6")]
    pub objects_read: u32,
    /// 32 B: SHA-256 of the trust anchor's DER SPKI, never the key.
    #[prost(bytes = "vec", tag = "7")]
    pub anchor_fingerprint: Vec<u8>,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "8")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakExportStarted` (SEAM-24 §3.16, §3.19; S4.18 T5-1): the namespace owner's `POST N/backups/{checkpoint_id}/export`
/// opened an export, in the open's own transaction (T1). Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakExportStarted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `ExportId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub export_id: Vec<u8>,
    /// 16 B source `CheckpointId` (provenance), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub checkpoint_id: Vec<u8>,
    /// 32 B: SHA-256 of the canonical `ExportScope` body.
    #[prost(bytes = "vec", tag = "4")]
    pub scope_digest: Vec<u8>,
    /// The named buckets in the scope; 0 = every bucket of the namespace.
    #[prost(uint64, tag = "5")]
    pub buckets: u64,
    /// The SEAM-24 trust class code: 1 trusted infrastructure, 2 confidential namespace.
    #[prost(uint32, tag = "6")]
    pub trust_class: u32,
    /// The export snapshot's PD TSO, ≥ 1.
    #[prost(uint64, tag = "7")]
    pub snapshot_ts: u64,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "8")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakImportAdmitted` (SEAM-24 §3.16, INV-BAK-10; S4.18 T5-2): the destination kernel admitted an operator-directed
/// namespace import after `ImportAdmission` I1-I5 passed, written with the import record. Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakImportAdmitted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `ImportId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub import_id: Vec<u8>,
    /// 16 B `ExportId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub export_id: Vec<u8>,
    /// The verified manifest's object count (may be 0).
    #[prost(uint64, tag = "4")]
    pub objects_total: u64,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakImportRefused` (SEAM-24 §3.16, INV-BAK-10; S4.18 T5-2): `ImportAdmission` refused an operator-directed
/// namespace import at its first failed check. Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakImportRefused {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `ImportId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub import_id: Vec<u8>,
    /// 16 B `ExportId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub export_id: Vec<u8>,
    /// 1..=5 = I1..I5, the first failed `ImportAdmission` check.
    #[prost(uint32, tag = "4")]
    pub check: u32,
    /// A SEAM-20 code name, `[A-Z][A-Z0-9_]{0,63}`.
    #[prost(string, tag = "5")]
    pub code: ::prost::alloc::string::String,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "6")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakRestoreValidated` (SEAM-24 §3.14.2, §3.14.3, §3.19; S4.18 T4-2): the namespace owner's
/// `POST N/restores/{id}/validate` passed V1-V6 over the plan's three repository objects, and the record was written
/// Validated in the validate's own transaction (T1). Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreValidated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// The restore's checkpoint sequence, ≥ 1.
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    /// 16 B `CheckpointId` the seal names, never all zero.
    #[prost(bytes = "vec", tag = "5")]
    pub checkpoint_id: Vec<u8>,
    /// 32 B: the plan the restore validated.
    #[prost(bytes = "vec", tag = "6")]
    pub plan_digest: Vec<u8>,
    /// The namespace profile version V3 matched, ≥ 1.
    #[prost(uint64, tag = "7")]
    pub profile_version: u64,
    /// Repository objects read under the backup-read mint: exactly 3.
    #[prost(uint32, tag = "8")]
    pub objects_read: u32,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "9")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakRestoreStarted` (SEAM-24 §3.14.2, §3.19; S4.18 T4-2): the namespace owner's `POST N/restores/{id}/start` moved a
/// Validated restore to Staging at generation 1, or a Staging one to its next generation, in the start's own
/// transaction (T1). Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreStarted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub policy_id: Vec<u8>,
    /// The SEAM-24 restore state it left: 3 Validated or 4 Staging.
    #[prost(uint32, tag = "4")]
    pub from_state: u32,
    /// The stage generation written, ≥ 1.
    #[prost(uint64, tag = "5")]
    pub stage_generation: u64,
    /// 32 B: the plan staging is bound to.
    #[prost(bytes = "vec", tag = "6")]
    pub plan_digest: Vec<u8>,
    /// 8 B: the SEAM-20 key fingerprint, never the `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "7")]
    pub key_fingerprint: Vec<u8>,
}

/// `BakRestoreStaged` (SEAM-24 §3.14.2, §3.19; S4.18 T4-3a): CP-019 moved a restore Staging to Staged under its
/// RestoreStage scope, in the completion's own transaction (T1), once the staging writer's report equalled the record's
/// stage cursor. A system action, no management actor. Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreStaged {
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_id: Vec<u8>,
    /// The stage generation staging completed at, ≥ 1.
    #[prost(uint64, tag = "3")]
    pub stage_generation: u64,
    /// Batches staged, ≥ 1.
    #[prost(uint32, tag = "4")]
    pub staged_batches: u32,
    /// Rows staged into `0x31`.
    #[prost(uint64, tag = "5")]
    pub staged_rows: u64,
    /// 32 B: the cursor's chain digest over every batch digest.
    #[prost(bytes = "vec", tag = "6")]
    pub stage_chain: Vec<u8>,
    /// 32 B: the plan staging is bound to.
    #[prost(bytes = "vec", tag = "7")]
    pub plan_digest: Vec<u8>,
}

/// `BakRestoreVerified` (SEAM-24 §3.14.2, §3.14.3, §3.19; S4.18 T4-3b): CP-019 moved a restore Staged to Verified under
/// its RestoreStage scope, in the verification's own transaction (T1), after a bounded snapshot scan of its `0x31` rows.
/// A system action, no management actor. Identifiers and numbers only (the per-bucket levels stay in the record).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreVerified {
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    /// 16 B `BackupPolicyId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub policy_id: Vec<u8>,
    /// The stage generation the restore was staged at, ≥ 1.
    #[prost(uint64, tag = "3")]
    pub stage_generation: u64,
    /// 32 B: the plan staging is bound to.
    #[prost(bytes = "vec", tag = "4")]
    pub plan_digest: Vec<u8>,
    /// Staged rows verified, ≥ 1.
    #[prost(uint64, tag = "5")]
    pub rows: u64,
    /// Restored buckets, ≤ 1,024.
    #[prost(uint32, tag = "6")]
    pub buckets: u32,
    /// Restored ObjectVersion rows, delete markers included.
    #[prost(uint64, tag = "7")]
    pub versions: u64,
    /// Σ `logical_length` of the restored Object versions.
    #[prost(uint64, tag = "8")]
    pub logical_total_bytes: u64,
}

/// `BakRestoreStageFailed` (SEAM-24 §3.14.2, §3.19; S4.18 T4-3d; the SEAM-18 owner's ruling of 23 November 2026): a
/// restore's staging failed at a step the storage kernel ran, Staging to Failed{code}, in the same transaction as the
/// Failed record (T1). A system action. Identifiers and numbers only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BakRestoreStageFailed {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B `RestoreId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    /// The stage generation that failed, ≥ 1.
    #[prost(uint64, tag = "3")]
    pub stage_generation: u64,
    /// Batches the record had staged (0 allowed).
    #[prost(uint64, tag = "4")]
    pub batches_staged: u64,
    /// A registered SEAM-20 code name.
    #[prost(string, tag = "5")]
    pub code: String,
    /// 1 stage, 2 complete, 3 verify.
    #[prost(uint32, tag = "6")]
    pub step: u32,
}

/// `MgtNamespaceSecurityProfileUpdated` (KMS 2e (ii-a2)): a namespace's security profile moved to its next version,
/// committed by CP-019 in the version's own transaction (T1). Only the new default's mode, never its settings,
/// provider, key authority or security domain, and the key's fingerprint, never the `Idempotency-Key`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtNamespaceSecurityProfileUpdated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The replaced version (0: the namespace had none).
    #[prost(uint64, tag = "2")]
    pub from_version: u64,
    /// The new version: `from_version + 1`.
    #[prost(uint64, tag = "3")]
    pub to_version: u64,
    /// The new default's mode: 1 explicit none, 2 selected.
    #[prost(uint32, tag = "4")]
    pub encryption_kind: u32,
    /// The SEAM-20 8-byte key fingerprint of the request's `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `MgtNamespaceLimitsUpdated` (WP-D3-19 task 2; SEAM-18 owner ruling of 14 November 2026): a namespace's configured
/// limits moved to their next generation, committed by CP-019 in the generation's own transaction (T1). No limit
/// values, and the key's fingerprint, never the `Idempotency-Key`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtNamespaceLimitsUpdated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The replaced generation (0: the namespace had none).
    #[prost(uint64, tag = "2")]
    pub from_generation: u64,
    /// The new generation: `from_generation + 1`.
    #[prost(uint64, tag = "3")]
    pub to_generation: u64,
    /// The SEAM-20 8-byte key fingerprint of the request's `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "4")]
    pub key_fingerprint: Vec<u8>,
}

/// `MgtBucketIntegrityUpdated` (q143 PR 3): a bucket's "requires whole SHA-256" setting was set or cleared, committed by
/// CP-019 in the write's own transaction (T1). The bucket is the event's target; the key's fingerprint, never the
/// `Idempotency-Key`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtBucketIntegrityUpdated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The bucket policy generation the write read (>= 1).
    #[prost(uint64, tag = "2")]
    pub from_generation: u64,
    /// `from_generation + 1`, or `from_generation` when the bucket was already in the asked state.
    #[prost(uint64, tag = "3")]
    pub to_generation: u64,
    /// The asked setting.
    #[prost(bool, tag = "4")]
    pub require_whole_sha256: bool,
    /// The SEAM-20 8-byte key fingerprint of the request's `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `AuzPrincipalCreated` (S3.6 slice 2, EN-D2-07; the SEAM-14 owner's ruling Q3 of 20 November 2026): a tenant user and
/// its first S3 credential, created by CP-019 in the create's own transaction (T1). The IDs and the access key ID only,
/// never the secret, its hash or the sealed blob.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuzPrincipalCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the new principal, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// 16 B: its first credential, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub credential_id: Vec<u8>,
    /// `NX` and 18 base32 characters (`A-Z`, `2-7`).
    #[prost(string, tag = "4")]
    pub access_key_id: String,
}

/// `AuzS3CredentialCreated` (S3.6 slice 3; the SEAM-14 owner's ruling Q5 of 20 November 2026): one more S3 credential of
/// an existing tenant user, added by CP-019 in the add's own transaction (T1). The IDs and the access key ID only, never
/// the secret, its hash or the sealed blob.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuzS3CredentialCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the user, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// 16 B: the added credential, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub credential_id: Vec<u8>,
    /// `NX` and 18 base32 characters (`A-Z`, `2-7`).
    #[prost(string, tag = "4")]
    pub access_key_id: String,
}

/// `AuzS3CredentialRevoked` (S3.6 slice 4; the SEAM-14 owner's rulings Q5 and amended Q1 of 20 November 2026): one S3
/// credential of a tenant user revoked by CP-019 in the revoke's own transaction (T1), or, under a new idempotency key,
/// the attempt on a credential already `Revoked` (`already_revoked`, no credential write). The IDs and the access key ID
/// only, never the secret, its hash or the sealed blob.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuzS3CredentialRevoked {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the user, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// 16 B: the revoked credential, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub credential_id: Vec<u8>,
    /// `NX` and 18 base32 characters (`A-Z`, `2-7`).
    #[prost(string, tag = "4")]
    pub access_key_id: String,
    /// `true`: the credential was already `Revoked` and nothing of it was written (nv-stx7's amended Q1); absent (the
    /// proto3 default `false`) for the revoke that moved it.
    #[prost(bool, tag = "5")]
    pub already_revoked: bool,
}

/// `AuzDestinationGrantClaimed` (S3.9 CT-AUZ-34 1a; nv-stx7 SEAM-14, XO grant 23 Nov 2026): a plugin binding's create
/// claimed a second bucket's DestinationGrant (first claim wins) in the CP-019 bind transaction that wrote the claim (T1,
/// the namespace of both buckets). The grant is the envelope's target. IDs only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuzDestinationGrantClaimed {
    /// 16 B, the SEAM-02 `DestinationGrantId` claimed, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub grant_id: Vec<u8>,
    /// 16 B, the claiming SEAM-02 `BindingId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub binding_id: Vec<u8>,
    /// 16 B, the claiming binding's bucket, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub bucket_id: Vec<u8>,
    /// ≥ 1: the claiming binding's generation (1 at create).
    #[prost(uint64, tag = "4")]
    pub binding_generation: u64,
    /// 16 B, the claiming principal (the envelope's actor), never all zero.
    #[prost(bytes = "vec", tag = "5")]
    pub actor_principal_id: Vec<u8>,
}

/// `MgtSystemIngressGroupUpdated` (S5.8 slice 2; nv-stx3's SEAM-17/18 ruling): one ingress group created or replaced,
/// committed by CP-019 in the group write's own transaction (T2, the system's administrative stream). The group's ID
/// and its record revisions only, never an address, hostname, alias or SNI of the body.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtSystemIngressGroupUpdated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The 16-byte SEAM-02 `IngressGroupId`.
    #[prost(bytes = "vec", tag = "2")]
    pub ingress_group_id: Vec<u8>,
    /// The replaced record revision (0: the group was created).
    #[prost(uint64, tag = "3")]
    pub prior_revision: u64,
    /// The new record revision: `prior_revision + 1`.
    #[prost(uint64, tag = "4")]
    pub new_revision: u64,
    /// Whether the group was created (`prior_revision == 0`).
    #[prost(bool, tag = "5")]
    pub created: bool,
}

/// `MgtTenantCreated` (S3.6 slice 1a, EN-D2-07): a tenant created by a super administrator, its three rows committed by
/// CP-019 in the create's own transaction (the system's T2 stream). The tenant is the envelope's target; the actor is
/// the creator. No tenant name.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtTenantCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the new TenantId, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// 16 B: its root PrincipalId, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub root_principal_id: Vec<u8>,
}

/// `MgtTenantNamespaceCreated` (S3.6 slice 1b, EN-D2-07): a namespace created in a tenant by a super administrator, its
/// rows committed by CP-019 in the create's own transaction (the system's T2 stream). The namespace is the envelope's
/// target; the actor is the creator. No namespace name.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtTenantNamespaceCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the owning TenantId, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// 16 B: the new NamespaceId, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub namespace_id: Vec<u8>,
}

/// `KmsUnsealShareSubmitted` (WP-D3-14 task 5): an officer unseal share submitted at node authority; never a share
/// byte, its length or anything derived from it (SEAM-22 §3.14).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct KmsUnsealShareSubmitted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 1 accepted, 2 malformed_share, 3 not_an_officer, 4 already_submitted, 5 commitment_mismatch,
    /// 6 already_unsealed, 7 unseal_failed (the KMS answered); 8 dependency_unavailable, 9 answer_invalid.
    #[prost(uint32, tag = "2")]
    pub outcome: u32,
    /// Outcome 1-7: the distinct shares the KMS holds (0..=threshold, 0 when unsealed); else 0.
    #[prost(uint32, tag = "3")]
    pub held: u32,
    /// Outcome 1-7: the manifest's threshold k (1-16); else 0.
    #[prost(uint32, tag = "4")]
    pub threshold: u32,
    /// Outcome 1-7: 1 sealed, 2 unsealed; else 0.
    #[prost(uint32, tag = "5")]
    pub seal_state: u32,
    /// The KMS member (16 bytes) when known; else empty.
    #[prost(bytes = "vec", tag = "6")]
    pub member_id: Vec<u8>,
}

/// `MgtSystemRoleBindingCreated` (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026): a System-scope
/// RoleBinding `0x06` created for a system-home principal, committed by CP-019 in the binding's own transaction (T2).
/// The binding is the envelope's target; the actor is the granter.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtSystemRoleBindingCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the system-home principal granted, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// 16 B: the built-in role bound, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub role_id: Vec<u8>,
    /// The system root's single-use first grant.
    #[prost(bool, tag = "4")]
    pub first_grant: bool,
    /// The binding's expiry, Unix ns on trusted time; 0: none.
    #[prost(uint64, tag = "5")]
    pub not_after_ns: u64,
}

/// `MgtNamespaceJobRequested` (S3.9 slice 5; nv-stx3 as SEAM-18 owner, 18 Nov 2026, code first under pilot): a
/// job.requested job requested over `POST /v1/namespaces/{namespace_id}/jobs`, written by storage in the request's own
/// transaction (T1). Never the object key, and the key's fingerprint, never the `Idempotency-Key`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtNamespaceJobRequested {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The 16-byte `JobId`, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub job_id: Vec<u8>,
    /// The 16-byte `BucketId` of the source, never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub bucket_id: Vec<u8>,
    /// The source's public `versionId`: `null` or 27 characters.
    #[prost(string, tag = "4")]
    pub source_version_id: String,
    /// The SEAM-20 8-byte key fingerprint of the request's `Idempotency-Key`.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `MgtNamespaceKeyRewrapStep` (S4.3 slices (a)+(b)): the admit of one key-rewrap step, committed by CP-019 in the
/// step's admit transaction (T1) before any rewrap work. The key is the envelope's target (`resource_kind` "key", its
/// KeyId). Identifiers and the target version only: never key or DEK bytes, never an object key or name.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtNamespaceKeyRewrapStep {
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the namespace's KeyId, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub key_id: Vec<u8>,
    /// >= 1: the key version the step rewraps to.
    #[prost(uint64, tag = "3")]
    pub to_version: u64,
}

/// `MgtDevmodeTestClockFrontierDiscarded` (test-clock slice (a); nv-stx3's ruling of 19 November 2026, condition 4): a
/// production re-entry discarded the stored test-clock TimeFrontier, committed by CP-019 in the discard's own transaction
/// (T2). The generation and the node only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtDevmodeTestClockFrontierDiscarded {
    /// The discarded frontier's generation, at least 1.
    #[prost(uint64, tag = "1")]
    pub generation: u64,
    /// 16 B: the node whose storage discarded it, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub node: Vec<u8>,
}

/// `MgtDevmodeTestClockScriptSet` (test-clock slice (c); owner ruling "(C)" of 19 November 2026): a development
/// session's test-clock script, accepted by the card's storage, written by the agent on its J1 node stream after
/// storage's answer and before the route's. Only what storage confirmed: never the steps themselves.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtDevmodeTestClockScriptSet {
    /// 16 B: the node whose storage holds the script, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub node: Vec<u8>,
    /// The development epoch storage holds it for, at least 1.
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    /// The held script's steps, at most 16.
    #[prost(uint32, tag = "3")]
    pub step_count: u32,
    /// The held script's offset from the real clock, ms (0 is a real value).
    #[prost(int64, tag = "4")]
    pub offset_ms: i64,
}

/// `MgtNamespaceSecurityDomainRegistered` (S4.10b2-1; nv-stx3's SEAM-18 ruling of 22 November 2026): the first
/// registration of one (namespace, security domain) key-domain registration record 0xC3, committed by CP-019 in the
/// 0xC3 insert's own transaction (T1); an idempotent replay of an identical record writes none. The security domain is
/// the envelope's target (`resource_kind` "security_domain", its SecurityDomainId). Identifiers and counters only:
/// never key material.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtNamespaceSecurityDomainRegistered {
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the SecurityDomainId, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub security_domain_id: Vec<u8>,
    /// The KMS K1 `audit_index` of the 0x0201 registration (any value).
    #[prost(uint64, tag = "3")]
    pub kms_audit_index: u64,
    /// >= 1: the 0xC3 record's revision.
    #[prost(uint64, tag = "4")]
    pub revision: u64,
}

/// `BilInvoiceDrafted` (S4.20 P3; SEAM-25 §3.17, INV-BIL-35): one invoice drafted for a closed billing period, written
/// by nv-stx-storage as the namespace's T1 `audit.required` event in the Invoice 0x1C insert's own transaction; a
/// same-key replay writes none. The invoice is the envelope's target (`resource_kind` "invoice", its InvoiceId). Ids
/// and counters only: never an amount, a line or a key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilInvoiceDrafted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the InvoiceId (0x0095), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub invoice_id: Vec<u8>,
    /// >= 1: the invoice's revision.
    #[prost(uint64, tag = "4")]
    pub revision: u64,
    /// >= 0: the period's start, Unix ms.
    #[prost(int64, tag = "5")]
    pub period_start_ms: i64,
    /// > `period_start_ms`: the period's end, Unix ms.
    #[prost(int64, tag = "6")]
    pub period_end_ms: i64,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "7")]
    pub key_fingerprint: Vec<u8>,
    /// The invoice is development-labelled.
    #[prost(bool, tag = "8")]
    pub development: bool,
}

/// `BilInvoiceFinalized` (S4.20 P3; SEAM-25 §3.17, INV-BIL-35): one draft invoice finalized, written by nv-stx-storage
/// as the namespace's T1 `audit.required` event in the transaction of the Invoice 0x1C compare-and-set to Finalized and
/// the BillingSystem 0x1F number counter write; a same-key replay writes none. The invoice is the envelope's target.
/// Ids, counters, the gap-free number and the inputs digest only: never an amount, a line or a key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilInvoiceFinalized {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the InvoiceId (0x0095), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub invoice_id: Vec<u8>,
    /// >= 2: the finalized revision.
    #[prost(uint64, tag = "4")]
    pub revision: u64,
    /// 1..=64 bytes: the gap-free number, `<prefix>-<yyyy>-<seq:06>`.
    #[prost(string, tag = "5")]
    pub number: String,
    /// >= 1: the number's sequence.
    #[prost(uint64, tag = "6")]
    pub seq: u64,
    /// 32 B: the finalized inputs' digest.
    #[prost(bytes = "vec", tag = "7")]
    pub inputs_digest: Vec<u8>,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "8")]
    pub key_fingerprint: Vec<u8>,
    /// The invoice is development-labelled.
    #[prost(bool, tag = "9")]
    pub development: bool,
}

/// `BilCreditNoteIssued` (S4.20 P4a; SEAM-25 §3.17, INV-BIL-35): one credit note issued against a finalized invoice,
/// written by nv-stx-storage as the namespace's T1 `audit.required` event in the transaction of the BillingDocument
/// 0x1E insert (doc_kind 2) and the BillingSystem 0x1F credit-note number counter write; a same-key replay writes none.
/// The credit note is the envelope's target (`resource_kind` "credit_note", its CreditNoteId). Ids, counters and the
/// number only: never an amount, a line, a reason text or a key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilCreditNoteIssued {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the CreditNoteId (0x0097), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub credit_note_id: Vec<u8>,
    /// 16 B: the credited InvoiceId (0x0095), never all zero.
    #[prost(bytes = "vec", tag = "4")]
    pub invoice_id: Vec<u8>,
    /// 1..=64 bytes: the gap-free number, `INV-CN-<yyyy>-<seq:06>`.
    #[prost(string, tag = "5")]
    pub number: String,
    /// >= 1: the number's sequence.
    #[prost(uint64, tag = "6")]
    pub seq: u64,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "7")]
    pub key_fingerprint: Vec<u8>,
}

/// `BilPaymentRecorded` (S4.20 P4a; SEAM-25 §3.17, INV-BIL-35): one payment record against an invoice, written by
/// nv-stx-storage as the namespace's T1 `audit.required` event in the BillingDocument 0x1E insert's (doc_kind 3)
/// own transaction; a same-key replay writes none. The payment record is the envelope's target (`resource_kind`
/// "payment_record", its PaymentRecordId). Ids and codes only: never an amount, the external reference (never logged
/// or audited) or a key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilPaymentRecorded {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the PaymentRecordId (0x0098), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub payment_record_id: Vec<u8>,
    /// 16 B: the InvoiceId (0x0095), never all zero.
    #[prost(bytes = "vec", tag = "4")]
    pub invoice_id: Vec<u8>,
    /// 1..=4: 1 external_reference, 2 manual_entry, 3 refund, 4 reversal.
    #[prost(uint32, tag = "5")]
    pub payment_kind: u32,
    /// Empty, or 16 B: the reversed record's PaymentRecordId, never all zero; non-empty iff `payment_kind` is 4.
    #[prost(bytes = "vec", tag = "6")]
    pub reverses: Vec<u8>,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "7")]
    pub key_fingerprint: Vec<u8>,
}

/// `BilInvoiceDiscarded` (S4.20 P4b1; SEAM-25 §3.17, INV-BIL-35): one draft invoice discarded, written by
/// nv-stx-storage as the namespace's T1 `audit.required` event in the transaction of the Invoice 0x1C compare-and-set
/// from Draft to Discarded; a same-key replay writes none. The invoice is the envelope's target (`resource_kind`
/// "invoice", its InvoiceId). Ids and the revision only: never an amount or a key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilInvoiceDiscarded {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the InvoiceId (0x0095), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub invoice_id: Vec<u8>,
    /// >= 2: the discarded revision.
    #[prost(uint64, tag = "4")]
    pub revision: u64,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `BilAdjustmentCreated` (S4.20 P4b2; SEAM-25 §3.18, INV-BIL-10, INV-BIL-35): one adjustment of a draft invoice,
/// written by nv-stx-storage as the namespace's T1 `audit.required` event in the transaction of the BillingDocument
/// 0x1E doc_kind 1 insert and the draft's compare-and-set. Ids, the kind and a count only: never an amount, a reason
/// text or an estimate basis.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilAdjustmentCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the AdjustmentId (0x0096), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub adjustment_id: Vec<u8>,
    /// 16 B: the InvoiceId (0x0095), never all zero.
    #[prost(bytes = "vec", tag = "4")]
    pub invoice_id: Vec<u8>,
    /// 1..=5: charge, credit, estimate, accept-gap, reversal.
    #[prost(uint32, tag = "5")]
    pub adjustment_kind: u32,
    /// 1..=16 for an estimate or accept-gap, else 0.
    #[prost(uint32, tag = "6")]
    pub gap_count: u32,
    /// Empty, or (iff kind 5) the reversed 16 B AdjustmentId.
    #[prost(bytes = "vec", tag = "7")]
    pub reverses: Vec<u8>,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "8")]
    pub key_fingerprint: Vec<u8>,
}

/// `BilReconciliationCreated` (S4.20 P4b2; SEAM-25 §3.13, INV-BIL-12): one usage reconciliation of a namespace, in the
/// transaction of its BillingDocument 0x1E doc_kind 4 insert. The range and counts only: never a level or a delta.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilReconciliationCreated {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the ReconciliationId (0x009A), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub reconciliation_id: Vec<u8>,
    /// The range's start, Unix ms.
    #[prost(uint64, tag = "4")]
    pub interval_start_ms: u64,
    /// The range's end, Unix ms, past its start.
    #[prost(uint64, tag = "5")]
    pub interval_end_ms: u64,
    /// The buckets whose levels were compared.
    #[prost(uint32, tag = "6")]
    pub buckets_compared: u32,
    /// 0..=64 proposed corrections.
    #[prost(uint32, tag = "7")]
    pub proposals: u32,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "8")]
    pub key_fingerprint: Vec<u8>,
}

/// `BilReconciliationAccepted` (S4.20 P4b2; SEAM-25 §3.13, INV-BIL-12): a reconciliation's proposals accepted, in the
/// transaction of its UsageCorrection 0x1B inserts and its accept marker. Ids only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BilReconciliationAccepted {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the namespace, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 B: the ReconciliationId (0x009A), never all zero.
    #[prost(bytes = "vec", tag = "3")]
    pub reconciliation_id: Vec<u8>,
    /// 0..=16 UsageCorrectionIds (0x009C) concatenated, 16 B each, distinct (SEAM-18 §3.5: no repeated field).
    #[prost(bytes = "vec", tag = "4")]
    pub correction_ids: Vec<u8>,
    /// 8 B: the request key's SEAM-20 fingerprint, never the key.
    #[prost(bytes = "vec", tag = "5")]
    pub key_fingerprint: Vec<u8>,
}

/// `MgtDevFault` (S2.13 PR-3): the card's relay of a storage failpoint; never the key prefix's bytes, a principal or a
/// payload.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtDevFault {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 1 arm, 2 disarm, 3 disarm-all.
    #[prost(uint32, tag = "2")]
    pub action: u32,
    /// The development session (16 bytes); empty for a disarm-all.
    #[prost(bytes = "vec", tag = "3")]
    pub session_id: Vec<u8>,
    /// The fault's sequence number in the session (>= 1); 0 for a disarm-all.
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    /// The failpoint name; empty for a disarm-all.
    #[prost(string, tag = "5")]
    pub failpoint: String,
    /// The selector's namespace (16 bytes); empty for a disarm-all.
    #[prost(bytes = "vec", tag = "6")]
    pub namespace_id: Vec<u8>,
    /// The selector's bucket (16 bytes); empty for a disarm-all.
    #[prost(bytes = "vec", tag = "7")]
    pub bucket_id: Vec<u8>,
    /// The selector key prefix's length (1-1024), never its bytes; 0 for a disarm-all.
    #[prost(uint32, tag = "8")]
    pub key_prefix_len: u32,
    /// An arm's lifetime in milliseconds (1-3600000); 0 otherwise.
    #[prost(uint64, tag = "9")]
    pub expires_ms: u64,
    /// An arm's hit bound (1-1000000); 0 otherwise.
    #[prost(uint64, tag = "10")]
    pub max_hits: u64,
    /// The nvcc/1 request (16 bytes); empty for a disarm-all.
    #[prost(bytes = "vec", tag = "11")]
    pub request_id: Vec<u8>,
    /// A disarm-all's count of arms storage removed (>= 1); 0 otherwise.
    #[prost(uint32, tag = "12")]
    pub removed: u32,
}

/// `MgtBucketOwnershipTransferred` (S4.19 T3; nv-stx3 as SEAM-18 owner, 18 November 2026): a bucket's owner moved
/// within one namespace, committed by CP-019 in the transfer's own transaction (T1). IDs only: never a bucket name, a
/// key or a policy; the actor is the event's actor.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtBucketOwnershipTransferred {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The bucket (16 bytes).
    #[prost(bytes = "vec", tag = "2")]
    pub bucket_id: Vec<u8>,
    /// The owner before the transfer (16 bytes).
    #[prost(bytes = "vec", tag = "3")]
    pub from_principal_id: Vec<u8>,
    /// The owner after it (16 bytes).
    #[prost(bytes = "vec", tag = "4")]
    pub to_principal_id: Vec<u8>,
}

/// `MgtTrustReprovisioned` (S1.6 S6-R27, C4): never key bytes.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtTrustReprovisioned {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// At least 1 when present: the highest readable `0x8011` generation.
    #[prost(uint64, optional, tag = "2")]
    pub from_generation: Option<u64>,
    /// At least 1, greater than `from_generation` when present.
    #[prost(uint64, tag = "3")]
    pub to_generation: u64,
    /// 64 lowercase hex: SHA-256 of the new policy's exact JSON bytes.
    #[prost(string, tag = "4")]
    pub policy_sha256: String,
    /// `production`, `pre-release` or `fixture`.
    #[prost(string, tag = "5")]
    pub policy_class: String,
    /// The `0x8011` records whose generation could not be read.
    #[prost(uint32, tag = "6")]
    pub unreadable_skipped: u32,
}

/// `MgtAccountChanged` (S0.7 WP-M0-07 task 7), the details of `mgt.account.created` and `mgt.account.disabled`: never
/// the login, the password or its verifier.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtAccountChanged {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 bytes: the account's `PrincipalId`.
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    /// 1-3: bit 0 `node.operator`, bit 1 `node.read-only` (no repeated field, §3.5).
    #[prost(uint32, tag = "3")]
    pub role_set: u32,
}

/// `AuzSystemReadAllowed` (S4.19 T1 slice 5; nv-stx3 as SEAM-18 owner, 18 November 2026): a system-role caller's
/// tenant read, recorded by the agent on its J1 node stream before the 200. The actor is the caller with its session;
/// the action the route's MGT audit_code (127 `tenants.get`, 128 `tenants.list`; S4.19 T1 slice 6: 129
/// `tenants.namespaces.list`, 130 `namespaces.get`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuzSystemReadAllowed {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B: the System-scope RoleBinding that granted the read, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub binding_id: Vec<u8>,
    /// `tenants.get`, `tenants.namespaces.list` and `namespaces.get`: 16 B, the target tenant, never all zero;
    /// `tenants.list`: empty.
    #[prost(bytes = "vec", tag = "3")]
    pub tenant_id: Vec<u8>,
    /// `tenants.list` and `tenants.namespaces.list`: the rows answered (0-256); absent on the gets.
    #[prost(uint32, optional, tag = "4")]
    pub returned: Option<u32>,
    /// (S4.19 T1 slice 6) `namespaces.get`: 16 B, the namespace read, never all zero; empty (absent) on every other
    /// route, so a tenant read's record is byte-identical to slice 5's.
    #[prost(bytes = "vec", tag = "5")]
    pub namespace_id: Vec<u8>,
}

/// `AuzSystemReadDenial`: why a system caller's read was refused (internal only; the client sees `AUZ_DENIED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AuzSystemReadDenial {
    /// Invalid on the wire.
    Unspecified = 0,
    /// Storage's evaluate answered `CONCEALED`: no Active binding grants the read.
    NoGrant = 1,
    /// The principal moved again after the session was re-resolved.
    StaleSession = 2,
    /// A restricted session never reaches a product row.
    RestrictedSession = 3,
    /// A session that is not the cluster's (a node-only caller).
    OtherAudience = 4,
}

/// `AuzSystemReadDenied` (S4.19 T1 slice 5): the same routes refused to a system caller with the system deny; the
/// outcome is denied with the client's code, the reason here internal only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuzSystemReadDenied {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// [`AuzSystemReadDenial`], required (never 0).
    #[prost(enumeration = "AuzSystemReadDenial", tag = "2")]
    pub reason: i32,
}

/// `LocalOnlyTransport`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum LocalOnlyTransport {
    /// Invalid on the wire.
    Unspecified = 0,
    /// A non-root peer on `agent.mgmt.local`.
    LocalSocket = 1,
    /// A TCP listener.
    TcpListener = 2,
    /// The console channel.
    ConsoleChannel = 3,
}

/// `MgtLocalOnlyRefused`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtLocalOnlyRefused {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 1-128 bytes: the route registry's path template (e.g. `/local/v1/node/claim`), never the raw request path or
    /// query; a request that matched no route records the fixed token `unrouted` (the route side is SEAM-17's).
    #[prost(string, tag = "2")]
    pub route: String,
    /// [`LocalOnlyTransport`], required.
    #[prost(enumeration = "LocalOnlyTransport", tag = "3")]
    pub transport: i32,
    /// Refusals from the same uid folded into this record.
    #[prost(uint32, tag = "4")]
    pub suppressed: u32,
}

/// `MgtLoginRefused` (SEAM-14's, held here): one refused-login window of one source, for `mgt.session.login_failed`
/// and `mgt.session.login_throttled`. Never the login name, the secret or whether the account exists.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MgtLoginRefused {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 1-16 bytes: the throttle's `SourceKey` of the window's first refusal.
    #[prost(bytes = "vec", tag = "2")]
    pub source_key: Vec<u8>,
    /// Refusals of the same kind from the same source folded into the source's previous window.
    #[prost(uint32, tag = "3")]
    pub suppressed: u32,
    /// (S1.18) The accepting listener's authority, `node` or `cluster`; absent in records written before it.
    #[prost(string, optional, tag = "4")]
    pub authority: Option<String>,
}

/// `ReserveTier` (§3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ReserveTier {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `normal`.
    Normal = 1,
    /// `warn`.
    Warn = 2,
    /// `mutation-floor`.
    MutationFloor = 3,
    /// `recovery-floor`.
    RecoveryFloor = 4,
}

/// `AuditReserve` (§3.9 reserves).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AuditReserve {
    /// Invalid on the wire.
    Unspecified = 0,
    /// Node protected spool.
    NodeSpool = 1,
    /// Host-journal audit share.
    HostJournalShare = 2,
    /// Namespace outbox budget used by audit.
    NamespaceOutbox = 3,
    /// R1 store quota.
    R1Store = 4,
    /// nv-stx-kms K1 store.
    K1Store = 5,
    /// nv-stx-verifier V1 store.
    V1Store = 6,
    /// nv-stx-console C1 store.
    C1Store = 7,
}

/// `ConBindingRequested` (SEAM-23 §3.4.1): never the URL's path or query, a trust digest or a secret.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConBindingRequested {
    /// 16 bytes, the `0x8021` `binding_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the `0x8023` `claim_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub claim_id: Vec<u8>,
    /// At least 1: the reservation g.
    #[prost(uint64, tag = "3")]
    pub binding_generation: u64,
    /// `binding_generation` - 1.
    #[prost(uint64, tag = "4")]
    pub binding_floor: u64,
    /// 1-253 bytes, the URL's host.
    #[prost(string, tag = "5")]
    pub console_identity: String,
    /// At most 8 bytes, one per SEAM-23 §3.5.3 code (1-8), strictly ascending.
    #[prost(bytes = "vec", tag = "6")]
    pub requested_groups: Vec<u8>,
    /// `0x8021` key 15.
    #[prost(bool, tag = "7")]
    pub channel_enabled: bool,
}

/// `ConBindingActivated` (SEAM-23 §3.4.4, §3.5.1): never a certificate, a key, the device code or a nonce.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConBindingActivated {
    /// 16 bytes, the `0x8021` `binding_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the consumed `0x8023` `claim_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub claim_id: Vec<u8>,
    /// At least 1 (`0x8021` key 6).
    #[prost(uint64, tag = "3")]
    pub binding_generation: u64,
    /// 16 bytes, the console's `ConsoleId` (`0x8021` key 5).
    #[prost(bytes = "vec", tag = "4")]
    pub console_id: Vec<u8>,
    /// At least 1 (`0x8021` key 7).
    #[prost(uint64, tag = "5")]
    pub credential_generation: u64,
    /// At least 1 (`0x8021` key 13).
    #[prost(uint64, tag = "6")]
    pub delegation_revision: u64,
    /// At most 8 bytes, one per SEAM-23 §3.5.3 code (1-8), strictly ascending (`0x8021` key 11).
    #[prost(bytes = "vec", tag = "7")]
    pub delegated_groups: Vec<u8>,
    /// 0 production, 1 pdk (`0x8021` key 16).
    #[prost(uint32, tag = "8")]
    pub console_role: u32,
    /// The success body's role differs from the `201`'s.
    #[prost(bool, tag = "9")]
    pub role_changed: bool,
    /// At least 1: the leaf's `notAfter`, Unix seconds (`0x8021` key 10).
    #[prost(uint64, tag = "10")]
    pub credential_not_after: u64,
    /// 32 bytes, SHA-256 of the credential leaf's DER.
    #[prost(bytes = "vec", tag = "11")]
    pub leaf_sha256: Vec<u8>,
    /// At least 1: the MK `KeyEpoch` at activation (`0x8021` key 8).
    #[prost(uint64, tag = "12")]
    pub key_epoch: u64,
    /// 1-64 ASCII graphic bytes: the success body's `alg.credential_sig` (SEAM-23 INV-CON-48).
    #[prost(string, tag = "13")]
    pub alg_credential: String,
    /// 1-64 ASCII graphic bytes: the success body's `alg.desired_state_sig` (SEAM-23 INV-CON-48).
    #[prost(string, tag = "14")]
    pub alg_desired_state: String,
}

/// `ConDesiredStateUpdated` (SEAM-23 §3.15.2): the revision replaced and the new one.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDesiredStateUpdated {
    /// The revision replaced: 0 = absent (first PUT); a revision is never 0 (SEAM-18 §3.5 presence).
    #[prost(uint64, tag = "1")]
    pub from_revision: u64,
    /// At least 1 and greater than `from_revision`.
    #[prost(uint64, tag = "2")]
    pub to_revision: u64,
}

/// `ConDevSessionInvalidated` (SEAM-23 §3.20.1): the card, its pin and what its HELLO showed.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDevSessionInvalidated {
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// At least 1: the session's pin for the card.
    #[prost(uint64, tag = "2")]
    pub pinned_epoch: u64,
    /// At least 1: the HELLO's development epoch.
    #[prost(uint64, tag = "3")]
    pub observed_epoch: u64,
    /// 0-4: the HELLO's mode code.
    #[prost(uint32, tag = "4")]
    pub observed_mode: u32,
}

/// `ConDelegationUpdated` (SEAM-23 §3.13; nv-stx3's ruling R-C3-8): never key material.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDelegationUpdated {
    /// 16 bytes, the `0x8021` `binding_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// At least 1 (`0x8021` key 6).
    #[prost(uint64, tag = "2")]
    pub binding_generation: u64,
    /// At least 1: key 13 before.
    #[prost(uint64, tag = "3")]
    pub from_revision: u64,
    /// `from_revision` + 1: key 13 after.
    #[prost(uint64, tag = "4")]
    pub to_revision: u64,
    /// 1-8 bytes, the console's approval set, one per SEAM-23 §3.5.3 code, strictly ascending.
    #[prost(bytes = "vec", tag = "5")]
    pub approval_groups: Vec<u8>,
    /// At most 8 bytes, approval ∩ the key-12 ceiling, strictly ascending (key 11).
    #[prost(bytes = "vec", tag = "6")]
    pub effective_groups: Vec<u8>,
}

/// `ConDeviceGroupChanged` (SEAM-23 §3.24; nv-stx3's ruling D329g-R7): the group is the envelope's target, never its
/// name here.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDeviceGroupChanged {
    /// 1-3: 1 created, 2 renamed, 3 deleted.
    #[prost(uint32, tag = "1")]
    pub change: u32,
}

/// `LkWriterLockBroken` (SEAM-06 §3.11, §3.19; the XO's ruling, 9 November 2026): the breaker is the envelope's actor
/// and the bucket its target; never the key, a lock token, its fingerprint or a hash of either.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LkWriterLockBroken {
    /// 1-1,024 printable ASCII bytes (0x20-0x7E): the request's reason.
    #[prost(string, tag = "1")]
    pub reason: String,
    /// At least 1: the counter the break named (the record's before the break).
    #[prost(uint64, tag = "2")]
    pub expected_fencing_counter: u64,
}

/// `LkTimePolicyUpdated` (SEAM-06 §3.15.5; nv-stx3's ruling of 20 November 2026): a super administrator replaced the
/// cluster's trusted-time policy, committed by CP-019 in the policy's own compare-and-swap transaction (T2). The actor
/// is the envelope's; never a source's id, endpoint, trust anchor or operator name.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LkTimePolicyUpdated {
    /// The stored generation before; 0 when no policy was stored.
    #[prost(uint64, tag = "1")]
    pub old_generation: u64,
    /// `old_generation + 1`, at least 1.
    #[prost(uint64, tag = "2")]
    pub new_generation: u64,
    /// 1-16: the stored policy's sources.
    #[prost(uint32, tag = "3")]
    pub source_count: u32,
    /// `2..=source_count`: its distinct operators.
    #[prost(uint32, tag = "4")]
    pub operator_count: u32,
}

/// `ConSourceChanged` (SEAM-23 §3.16.1; nv-stx3's ruling, 9 November 2026): identifiers only, never the base URL, the
/// allowed hosts or the credential reference.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConSourceChanged {
    /// 16 bytes, the `PackageSourceId`.
    #[prost(bytes = "vec", tag = "1")]
    pub source_id: Vec<u8>,
    /// 1-3: 1 created, 2 updated, 3 deleted.
    #[prost(uint32, tag = "2")]
    pub change: u32,
}

/// `ConAdminRoleChanged` (SEAM-23 §11 presets; WP-D1-01 T3): role codes are the console store's `0xC002` role byte
/// (1 `console.admin`, 2 `console.read-only`); IDs and codes only, never a login, password, verifier, session or
/// credential.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConAdminRoleChanged {
    /// 16 bytes, the acting administrator's `PrincipalId`.
    #[prost(bytes = "vec", tag = "1")]
    pub actor: Vec<u8>,
    /// 16 bytes, the administrator changed (`PrincipalId`).
    #[prost(bytes = "vec", tag = "2")]
    pub target: Vec<u8>,
    /// 1-255 when present: the stored role code before; absent on a create.
    #[prost(uint32, optional, tag = "3")]
    pub from_role: Option<u32>,
    /// 1-2 when present: the role set, never `from_role`; absent only on a remove, so never both absent.
    #[prost(uint32, optional, tag = "4")]
    pub to_role: Option<u32>,
}

/// `ConEnrollmentRequested` (SEAM-23 §3.4.2; nv-stx3's shape, 9 November 2026). IDs only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentRequested {
    /// 16 bytes, the `DeviceAuthorizationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub authorization_id: Vec<u8>,
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// 32 bytes, the card's v1 `NodeFingerprint`.
    #[prost(bytes = "vec", tag = "3")]
    pub key_fingerprint: Vec<u8>,
}

/// `ConEnrollmentApproved` (SEAM-23 §3.4.3).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentApproved {
    /// 16 bytes, the `DeviceAuthorizationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub authorization_id: Vec<u8>,
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// 0-8 bytes, the delegated groups' SEAM-23 §3.5.3 codes (1-8), strictly ascending.
    #[prost(bytes = "vec", tag = "3")]
    pub action_groups: Vec<u8>,
    /// 0-16: the distinct delegated names that are not §3.5.3 group names (they grant nothing).
    #[prost(uint32, tag = "4")]
    pub unrecognized_count: u32,
}

/// `ConEnrollmentDenied` (SEAM-23 §3.4.3).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentDenied {
    /// 16 bytes, the `DeviceAuthorizationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub authorization_id: Vec<u8>,
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
}

/// `ConEnrollmentRedeemed` (SEAM-23 §3.4.4).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentRedeemed {
    /// 16 bytes, the `DeviceAuthorizationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub authorization_id: Vec<u8>,
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// 0 or 16 bytes, the `ConsoleBindingId` the console knows (empty until the card's HELLO names it).
    #[prost(bytes = "vec", tag = "3")]
    pub binding_id: Vec<u8>,
    /// 1 first (the consumption), 2 redelivery (the stored credential re-delivered, INV-CON-06).
    #[prost(uint32, tag = "4")]
    pub delivery: u32,
}

/// `ConDeviceUpdated` (SEAM-23 §11 `S/registered-devices` PATCH).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDeviceUpdated {
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// 1-3 bytes, strictly ascending: 1 labels, 2 groups, 3 `delegated_actions`.
    #[prost(bytes = "vec", tag = "2")]
    pub changed_fields: Vec<u8>,
}

/// `ConJobCreated` (SEAM-23 §3.18).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConJobCreated {
    /// 16 bytes, the `DeploymentJobId`.
    #[prost(bytes = "vec", tag = "1")]
    pub job_id: Vec<u8>,
    /// 1 stage (the job's action).
    #[prost(uint32, tag = "2")]
    pub job_kind: u32,
    /// At least 1: the job's target cards.
    #[prost(uint32, tag = "3")]
    pub device_count: u32,
}

/// `ConDevSessionCreated` (SEAM-23 §3.20.1).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDevSessionCreated {
    /// 16 bytes, the `DevSessionId`.
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    /// 16 bytes per pinned card, 1-16 cards, in the session's order.
    #[prost(bytes = "vec", tag = "2")]
    pub node_ids: Vec<u8>,
}

/// `ConDevSessionOperation` (SEAM-23 §3.19, §3.20).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDevSessionOperation {
    /// 16 bytes, the `DevSessionId`.
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    /// 1 stop, 2 `os_action`, 3 build, 4 `build_cancel`, 5 artifact, 6 bundle, 7 `core_bootstrap`, 8 run, 9
    /// `run_cancel`.
    #[prost(uint32, tag = "2")]
    pub op: u32,
    /// At least 1 when present: the record's seq in the session.
    #[prost(uint64, optional, tag = "3")]
    pub seq: Option<u64>,
    /// 0 or 32 bytes: the SHA-256 artifact digest the record names.
    #[prost(bytes = "vec", tag = "4")]
    pub digest: Vec<u8>,
}

/// `ConStoreRecovered` (SEAM-23; the console store's poison-marker recovery).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConStoreRecovered {
    /// 16 bytes, the poison marker's `boot_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub poisoned_boot_id: Vec<u8>,
    /// 16 bytes, the running boot's `boot_id`, never `poisoned_boot_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub current_boot_id: Vec<u8>,
    /// The last C1 index replayed; 0 when none.
    #[prost(uint64, tag = "3")]
    pub chain_index: u64,
}

/// `ConEnrollmentMismatch` (SEAM-23 §3.4.3, §3.4.6; nv-stx3's shape, 9 November 2026). Fingerprints only, never key
/// bytes.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentMismatch {
    /// 16 bytes, the `DeviceAuthorizationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub authorization_id: Vec<u8>,
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// 0 or 32 bytes: the administrator's `expected_fingerprint` as a v1 `NodeFingerprint` (empty when it is not one).
    #[prost(bytes = "vec", tag = "3")]
    pub expected_fingerprint: Vec<u8>,
    /// 32 bytes, the card's v1 `NodeFingerprint`, as presented at create.
    #[prost(bytes = "vec", tag = "4")]
    pub presented_fingerprint: Vec<u8>,
}

/// `ConEnrollmentExpired` (SEAM-23 §3.4.7; nv-stx3's shape, 9 November 2026).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentExpired {
    /// 16 bytes, the `DeviceAuthorizationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub authorization_id: Vec<u8>,
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "2")]
    pub node_id: Vec<u8>,
    /// The route that observed the transition: 1 approve, 2 deny, 3 redeem.
    #[prost(uint32, tag = "3")]
    pub observed_by: u32,
}

/// `ConDevSessionFault` (SEAM-17 §3.18.6; S2.13): a `D/faults` arm or disarm the PDK console relays to the card.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConDevSessionFault {
    /// 16 bytes, the `DevSessionId`.
    #[prost(bytes = "vec", tag = "1")]
    pub session_id: Vec<u8>,
    /// 1 arm, 2 disarm.
    #[prost(uint32, tag = "2")]
    pub op: u32,
    /// At least 1: the fault's seq in the session.
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    /// 1-128 bytes, the failpoint name (`<domain>.<step>.<point>`).
    #[prost(string, tag = "4")]
    pub failpoint: String,
    /// 16 bytes, the target card's `NodeId`.
    #[prost(bytes = "vec", tag = "5")]
    pub node_id: Vec<u8>,
}

/// `ConEnrollmentKeyConflict` (SEAM-23 §3.4.6; S5.16, nv-stx3's grant, 23 November 2026): a pre-authentication create
/// refused because its (node, source) already holds 3 pending requests under other keys. A digest of the key, never
/// the key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConEnrollmentKeyConflict {
    /// 16 bytes, the card's `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// 32 bytes, SHA-256 of the refused request's SubjectPublicKeyInfo DER.
    #[prost(bytes = "vec", tag = "2")]
    pub key_spki_sha256: Vec<u8>,
    /// The create's source key: `[4, IPv4]` (5 bytes) or `[6, the IPv6 /64]` (9 bytes); IPv4-mapped IPv6 is IPv4.
    #[prost(bytes = "vec", tag = "3")]
    pub source_key: Vec<u8>,
}

/// `ConBindingRemoved` (SEAM-23 §3.5.1).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConBindingRemoved {
    /// 16 bytes, the `0x8021` `binding_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the failed `0x8023` `claim_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub claim_id: Vec<u8>,
    /// At least 1 (`0x8021` key 6).
    #[prost(uint64, tag = "3")]
    pub binding_generation: u64,
    /// 1-8, the `0x8023` key 11 claim-cause code; 0 in the unregister form.
    #[prost(uint32, tag = "4")]
    pub cause: u32,
    /// The unregister form (SEAM-23 §3.7.3): 1 active, 3 revoked or 4 removed (`0x8021` key 14 before); else 0.
    #[prost(uint32, tag = "5")]
    pub from_state: u32,
    /// The unregister form: `0x8021` key 7, 0 when never established; else 0.
    #[prost(uint64, tag = "6")]
    pub credential_generation: u64,
    /// The unregister form: true exactly when `from_state` is 4 (a no-op, SEAM-13 §3.3 item 8).
    #[prost(bool, tag = "7")]
    pub unchanged: bool,
    /// The unregister form: 1 local; else 0.
    #[prost(uint32, tag = "8")]
    pub initiator: u32,
}

/// `TelAuditRefusalCeilingReached`: the refused sign-in ceiling in force when it tripped.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TelAuditRefusalCeilingReached {
    /// At least 1.
    #[prost(uint64, tag = "1")]
    pub ceiling: u64,
}

/// `TelObservabilityConfigChanged` (S4.22 S1): the node's export-sink configuration replaced. Never a sink's name or
/// endpoint (class S3, §3.2).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TelObservabilityConfigChanged {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// The replaced configuration's generation; 0 when none existed.
    #[prost(uint64, tag = "2")]
    pub from_generation: u64,
    /// Greater than `from_generation`.
    #[prost(uint64, tag = "3")]
    pub to_generation: u64,
    /// 64 lowercase hex: SHA-256 of the new document's exact JSON bytes.
    #[prost(string, tag = "4")]
    pub document_sha256: String,
    /// 0..=16.
    #[prost(uint32, tag = "5")]
    pub sink_count: u32,
    /// The sinks carrying the audit plane, at most `sink_count`.
    #[prost(uint32, tag = "6")]
    pub audit_sink_count: u32,
}

/// `TelCaptureCreated` (S2.11 slice 2b): one controlled development core dump of one hosted provider process. Ids,
/// digests, sizes and counts only: never memory bytes, a path, a symbol name or an environment.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TelCaptureCreated {
    /// Required; origin `CONSOLE_CHANNEL`.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B, SEAM-02 `CaptureId`.
    #[prost(bytes = "vec", tag = "2")]
    pub capture_id: Vec<u8>,
    /// 16 B, the dumped provider's installation.
    #[prost(bytes = "vec", tag = "3")]
    pub installation_id: Vec<u8>,
    /// 1-32 B, the hosted provider instance.
    #[prost(string, tag = "4")]
    pub instance: String,
    /// 16 B, the development session.
    #[prost(bytes = "vec", tag = "5")]
    pub dev_session_id: Vec<u8>,
    /// At least 1.
    #[prost(uint64, tag = "6")]
    pub development_epoch: u64,
    /// At least 1: the `0x8032` deciding record the dump was bound to.
    #[prost(uint64, tag = "7")]
    pub journal_seq: u64,
    /// 64 lowercase hex: the installation's release artifact digest.
    #[prost(string, tag = "8")]
    pub release_sha256: String,
    /// The core file's size, at least 64 (one ELF header).
    #[prost(uint64, tag = "9")]
    pub core_size: u64,
    /// 64 lowercase hex: SHA-256 of the core file.
    #[prost(string, tag = "10")]
    pub core_sha256: String,
    /// Readable bytes the size cap left out.
    #[prost(uint64, tag = "11")]
    pub truncated_bytes: u64,
    /// Mappings that could not be read.
    #[prost(uint64, tag = "12")]
    pub unreadable_segments: u64,
    /// Always true.
    #[prost(bool, tag = "13")]
    pub may_contain_secrets: bool,
    /// Always `dev-capture`.
    #[prost(string, tag = "14")]
    pub class: String,
}

/// `TelProfileCreated` (S2.11 slice 3): one controlled development CPU profile (perf.data) of one hosted provider
/// process. Ids, digests, sizes and the parameters actually used only: never samples, a path, a symbol name or an
/// environment.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TelProfileCreated {
    /// Required; origin `CONSOLE_CHANNEL`.
    #[prost(message, optional, tag = "1")]
    pub common: Option<MgtCommon>,
    /// 16 B, SEAM-02 `CaptureId`.
    #[prost(bytes = "vec", tag = "2")]
    pub capture_id: Vec<u8>,
    /// 16 B, the profiled provider's installation.
    #[prost(bytes = "vec", tag = "3")]
    pub installation_id: Vec<u8>,
    /// 1-32 B, the hosted provider instance.
    #[prost(string, tag = "4")]
    pub instance: String,
    /// 16 B, the development session.
    #[prost(bytes = "vec", tag = "5")]
    pub dev_session_id: Vec<u8>,
    /// At least 1.
    #[prost(uint64, tag = "6")]
    pub development_epoch: u64,
    /// At least 1: the deciding record the profile was bound to.
    #[prost(uint64, tag = "7")]
    pub journal_seq: u64,
    /// 64 lowercase hex: the installation's release artifact digest.
    #[prost(string, tag = "8")]
    pub release_sha256: String,
    /// The perf.data file's size, at least 1 (never empty).
    #[prost(uint64, tag = "9")]
    pub profile_size: u64,
    /// 64 lowercase hex: SHA-256 of the perf.data file.
    #[prost(string, tag = "10")]
    pub profile_sha256: String,
    /// 1-5: the seconds the helper actually recorded.
    #[prost(uint64, tag = "11")]
    pub seconds: u64,
    /// 1-999: the sampling frequency the helper actually used.
    #[prost(uint64, tag = "12")]
    pub frequency_hz: u64,
    /// Samples perf reported lost; `None` when not read (never 0 for unknown).
    #[prost(uint64, optional, tag = "13")]
    pub samples_lost: Option<u64>,
    /// Always true.
    #[prost(bool, tag = "14")]
    pub may_contain_secrets: bool,
    /// Always `dev-profile`.
    #[prost(string, tag = "15")]
    pub class: String,
}

/// `TelAuditReserveTierChanged`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TelAuditReserveTierChanged {
    /// [`ReserveTier`], required.
    #[prost(enumeration = "ReserveTier", tag = "1")]
    pub from_tier: i32,
    /// [`ReserveTier`], required, different from `from_tier`.
    #[prost(enumeration = "ReserveTier", tag = "2")]
    pub to_tier: i32,
    /// [`AuditReserve`], required.
    #[prost(enumeration = "AuditReserve", tag = "3")]
    pub reserve: i32,
}

/// `IoObjectPublished` (SEAM-05 E11; 0.15). No object key or payload digest.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct IoObjectPublished {
    /// 16 bytes, SEAM-02 `CommitId`; required.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// 16 bytes, `InternalGenerationId`; required.
    #[prost(bytes = "vec", tag = "2")]
    pub internal_generation: Vec<u8>,
    /// 1-27 bytes, the `PublicVersionId` text form.
    #[prost(string, tag = "3")]
    pub public_version_id: String,
    /// At least 1, SEAM-03 `VersionSeq`.
    #[prost(uint64, tag = "4")]
    pub version_seq: u64,
}

/// `IoObjectWithdrawn` (S6.23 D2-2): a given-up one-sync PUT withdrawn by a DELETE of its key. No object key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct IoObjectWithdrawn {
    /// 16 bytes, the withdrawn PUT's `CommitId`; required.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// 16 bytes, the withdrawn PUT's `InternalGenerationId`; required.
    #[prost(bytes = "vec", tag = "2")]
    pub internal_generation: Vec<u8>,
    /// Empty (absent) iff a blind withdraw-only DELETE (S6.23 D2-3) made the withdrawal, its request ID tying the record
    /// to that DELETE; otherwise 16 bytes, the DELETE's own `CommitId`, never `commit_id`.
    #[prost(bytes = "vec", tag = "3")]
    pub withdrawn_by: Vec<u8>,
}

/// `TopMembershipStatus` (S6.23 M6b; nv-stx3's ruling, 16 November 2026): closed and append-only, 0 refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum TopMembershipStatus {
    /// Invalid on the wire.
    Unspecified = 0,
    /// Written at the release: what may be lost is not known yet.
    Provisional = 1,
    /// Written at the member's return, once its pending acks are reconciled.
    Final = 2,
    /// (S6.23 M9-2) Written by a cluster administrator's declare of the member (DeclaredApi): no release, so no release
    /// field and no count.
    Declared = 3,
    /// (S6.23 M9-2b, R28) Written by a cluster administrator's drain of the member: field rules as `Declared`.
    Draining = 4,
    /// (S6.23 M9-2b, R28) Written by a cluster administrator's remove of the member: field rules as `Declared`.
    Removed = 5,
    /// (SKEW-STALE-READ, nv-stx3's R38) Written by a product storage node that found no record and created it from its
    /// signed catalog's `holders[]` (action 133 `membership.seed`, a system actor, the member the writing node): field
    /// rules as `Declared`.
    Seeded = 6,
    /// (SKEW-STALE-READ, R38) Written by a product storage node that added its own entry to a record that did not name it
    /// (action 134 `membership.self_add`, a system actor, the member the writing node): field rules as `Declared`.
    SelfAdded = 7,
    /// (q163 = B) Written by another member when a Fenced member stayed absent past `membership.unblock_after_ms` and
    /// its pending bucket list expired (action 111, a system actor): the one record naming every affected bucket
    /// (`expired_buckets` or `expired_all`) and the key range, the whole bucket.
    ListExpired = 8,
}

/// `TopMembershipKeyRange` (q163 = B): the key range a `ListExpired` record's buckets lost; closed and append-only, 0
/// refused there and required unset in every other status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum TopMembershipKeyRange {
    /// Invalid in a `ListExpired` record; the only value of every other status.
    Unspecified = 0,
    /// Every key of each named bucket (q162 C tracks buckets only).
    WholeBucket = 1,
}

/// `TopMembershipChanged` (S6.23 M6b; SEAM-11 content): a storage member's ClusterMembership entry changed by another
/// member, on the infrastructure T2 stream, committed with the change. Counts only: never a key or ack, and never a
/// bucket outside a `ListExpired` record's `expired_buckets` (q163 = B).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct TopMembershipChanged {
    /// 16 bytes, the changed member's `NodeId`; required.
    #[prost(bytes = "vec", tag = "1")]
    pub member: Vec<u8>,
    /// The record's cluster epoch the release committed; at least 1 in a PROVISIONAL record.
    #[prost(uint64, tag = "2")]
    pub cluster_epoch: u64,
    /// [`TopMembershipStatus`], required.
    #[prost(enumeration = "TopMembershipStatus", tag = "3")]
    pub status: i32,
    /// PROVISIONAL: the buckets the member's settled window rows listed (a saturating count, never a list).
    #[prost(uint32, tag = "4")]
    pub pending_buckets: u32,
    /// The release transaction's start TSO; at least 1 in a PROVISIONAL record.
    #[prost(uint64, tag = "5")]
    pub release_tso: u64,
    /// FINAL only: covered acks published after the release; 0 in a PROVISIONAL record.
    #[prost(uint32, tag = "6")]
    pub late_published: u32,
    /// FINAL only: covered acks withdrawn; 0 in a PROVISIONAL record.
    #[prost(uint32, tag = "7")]
    pub dropped: u32,
    /// 16 bytes, the releasing member's `NodeId`, never `member`; required in a PROVISIONAL record (a FINAL record
    /// whose return found no PROVISIONAL may omit the release's fields, M6b-2).
    #[prost(bytes = "vec", tag = "8")]
    pub released_by: Vec<u8>,
    /// FINAL only: covered acks withdrawn because a newer committed version superseded them (CP-019 commit order); 0
    /// in every other record.
    #[prost(uint32, tag = "9")]
    pub superseded: u32,
    /// FINAL only: covered acks held unpublished because their key's head was emptied by a DELETE with no order stamp
    /// (an older binary's), so they cannot be ordered against it; 0 in every other record. Each covered ack is counted
    /// exactly once across `late_published`, `superseded`, `dropped` and this.
    #[prost(uint32, tag = "10")]
    pub held_unresolved: u32,
    /// (q163 = B) `ListExpired` only: the expired list's 16-byte `BucketId`s, concatenated, strictly ascending, at most
    /// 256; empty with `expired_all`, and in every other status.
    #[prost(bytes = "vec", tag = "11")]
    pub expired_buckets: Vec<u8>,
    /// (q163 = B) `ListExpired` only: the expired list was `pending_all` (every bucket); `false` in every other status.
    #[prost(bool, tag = "12")]
    pub expired_all: bool,
    /// (q163 = B) [`TopMembershipKeyRange`]: `WholeBucket` in a `ListExpired` record, unset in every other.
    #[prost(enumeration = "TopMembershipKeyRange", tag = "13")]
    pub key_range: i32,
}

/// `AdmBudgetGrantIssued` (S4.19 T3; SEAM-21 §3.8.2 content): the infrastructure authority issued a namespace's
/// BudgetGrant, on the infrastructure T2 stream, committed in the issuing transaction of a namespace limits PUT. Ids
/// only: never a limit value or an amount.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AdmBudgetGrantIssued {
    /// 16 bytes, the grant's `TenantId`; required.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    /// 16 bytes, the grant's `NamespaceId`; required.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
    /// 16 bytes, the `GrantId`; required.
    #[prost(bytes = "vec", tag = "3")]
    pub grant_id: Vec<u8>,
    /// The issued grant's generation; at least 1.
    #[prost(uint64, tag = "4")]
    pub grant_generation: u64,
    /// 16 bytes, the PUT's `PrincipalId`; required.
    #[prost(bytes = "vec", tag = "5")]
    pub actor: Vec<u8>,
}

/// `IoReplayRecordQuarantined` (SEAM-05, option (A) start replay). No object key or payload.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct IoReplayRecordQuarantined {
    /// 16 bytes, SEAM-04 `SegmentId`; required.
    #[prost(bytes = "vec", tag = "1")]
    pub segment_id: Vec<u8>,
    /// The record's offset in its segment.
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    /// The quarantined span's length; 0 = to the segment's end.
    #[prost(uint64, tag = "3")]
    pub len: u64,
    /// The SEAM-20 `ErrorCode` that refused it; never 0.
    #[prost(uint32, tag = "4")]
    pub reason_code: u32,
    /// Empty, or 16 bytes, SEAM-02 `CommitId`.
    #[prost(bytes = "vec", tag = "5")]
    pub commit_id: Vec<u8>,
    /// Empty, or 16 bytes, `InternalGenerationId`.
    #[prost(bytes = "vec", tag = "6")]
    pub internal_generation: Vec<u8>,
}

/// `IoPublicationSuperseded` (SEAM-05 content; nv-stx3's rulings of 10 November 2026): an acknowledged PUT whose
/// publication the writer-lock fence refused afterwards. Its marker stays Absent and its durable OBJECT_META is not
/// withdrawn; the record never says the version was deleted or abandoned. Nothing of the PUT but its `CommitId`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct IoPublicationSuperseded {
    /// 16 bytes, SEAM-02 `CommitId` of the acknowledged PUT; required.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// The fence refusal's SEAM-20 code name; required, equal to the envelope's denial reason.
    #[prost(string, tag = "2")]
    pub refusal_code: String,
    /// SEAM-18 §3.7 visible loss: occurrences of this commit not admitted since its last admitted event.
    #[prost(uint32, tag = "3")]
    pub unadmitted: u32,
}

/// `ExtInstallationChange` (SEAM-16): the one details shape of `ext.installation.activating`, `.activated`,
/// `.failed` and (S2.7 3e B1) `.installed`, a plugin create's (instance `"plugin"`, generation 1). The installation is
/// the envelope's target. No paths, no principal-supplied text.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtInstallationChange {
    /// 1-64 bytes, `[a-z][a-z0-9-]*`: the hosted provider instance (a SEAM-19 `HOSTABLE_PROVIDERS` entry).
    #[prost(string, tag = "1")]
    pub instance: String,
    /// 32 bytes, the SEAM-19 `ArtifactDigest` (SHA-256 of the canonical manifest).
    #[prost(bytes = "vec", tag = "2")]
    pub artifact: Vec<u8>,
    /// At least 1: the installation generation being activated.
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    /// `failed` only: the registered SEAM-20 code name that failed it; empty otherwise.
    #[prost(string, tag = "4")]
    pub code: String,
}

/// `ExtJobRequestedMinted` (S3.9 slice 5b; nv-stx3 as SEAM-18 owner, 18 Nov 2026, code first under pilot): one mint of
/// a job.requested job's source context, or one refusal at that mint, written by storage in the mint's own transaction
/// (T1). Ids and closed sets only: never the context, a token or free text. The job is also the envelope's target.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtJobRequestedMinted {
    /// The 16-byte `JobId`, never all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub job_id: Vec<u8>,
    /// The 16-byte event ID of the POST's `mgt.namespace.job_requested` record, never all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub request_audit_event_id: Vec<u8>,
    /// [`ExtJobMintOutcome`], required.
    #[prost(enumeration = "ExtJobMintOutcome", tag = "3")]
    pub outcome: i32,
    /// [`ExtJobMintRefusal`]: non-zero exactly when `outcome` is `Refused`.
    #[prost(enumeration = "ExtJobMintRefusal", tag = "4")]
    pub refusal: i32,
}

/// `ExtJobMintOutcome` (S3.9 slice 5b): closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExtJobMintOutcome {
    /// Invalid on the wire.
    Unspecified = 0,
    /// The context was minted.
    Minted = 1,
    /// The mint was refused; nothing was minted.
    Refused = 2,
}

/// `ExtJobMintRefusal` (S3.9 slice 5b; SEAM-14 B2/B3 re-checks): closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExtJobMintRefusal {
    /// Invalid on the wire (and the value of a mint).
    Unspecified = 0,
    /// The requester's principal is no longer Active.
    PrincipalInactive = 1,
    /// The tenant or namespace is suspended or gone.
    ScopeSuspended = 2,
    /// The recorded policy generation is no longer live.
    PolicyChanged = 3,
    /// The request's event is gone (trimmed): never minted unbound.
    EventTrimmed = 4,
    /// The event, its binding and the job row do not name one request.
    BindingMismatch = 5,
    /// No job.requested binding with a covering grant any more.
    CapabilityGone = 6,
    /// (B2, nv-stx7's SEAM-14 ruling (a)) The POST's credential is revoked or deleted: the requester re-POSTs.
    CredentialGone = 7,
    /// (B2) The POST's credential generation moved since the POST (equal, never newer): the requester re-POSTs.
    CredentialChanged = 8,
}

/// `ExtDesiredState` (S2.2 task 5b): the desired state an installation PATCH recorded; closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExtDesiredState {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `enabled`.
    Enabled = 1,
    /// `disabled`.
    Disabled = 2,
}

/// `ExtInstallationDesired` (SEAM-16; S2.2 task 5b): the details of `ext.installation.disabled` and `.enabled`, the
/// desired state a PATCH recorded with the installation's old and new revision (INV-TEL-43). The effective state is
/// not changed by it. The installation is the envelope's target. No principal-supplied text.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtInstallationDesired {
    /// 1-64 bytes, `[a-z][a-z0-9-]*`: the hosted provider instance (a SEAM-19 `HOSTABLE_PROVIDERS` entry).
    #[prost(string, tag = "1")]
    pub instance: String,
    /// 32 bytes, the SEAM-19 `ArtifactDigest` of the installation's release.
    #[prost(bytes = "vec", tag = "2")]
    pub artifact: Vec<u8>,
    /// At least 1: the installation generation, kept.
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    /// At least 1: the installation's revision the `If-Match` named.
    #[prost(uint64, tag = "4")]
    pub old_revision: u64,
    /// `old_revision + 1`: the installation's revision after this record.
    #[prost(uint64, tag = "5")]
    pub new_revision: u64,
    /// [`ExtDesiredState`]: `Disabled` for `ext.installation.disabled`, `Enabled` for `.enabled`.
    #[prost(enumeration = "ExtDesiredState", tag = "6")]
    pub desired_state: i32,
}

/// `ExtRemovalOrigin` (S2.2 task 5c): where a staged-artifact removal came from; closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExtRemovalOrigin {
    /// Invalid on the wire.
    Unspecified = 0,
    /// A node-local session on `agent.mgmt`: `initiator_id` is its principal.
    Local = 1,
    /// A console binding's delegate: `initiator_id` is the binding ID.
    ConsoleChannel = 2,
}

/// `ExtPackageStagedRemoved` (SEAM-16; S2.2 task 5c, nv-stx6's details): the details of `ext.package.staged_removed`,
/// a staged artifact no installation references, removed. The staged package is the envelope's target. No path or host
/// file name; the name and version are the verified manifest's.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtPackageStagedRemoved {
    /// 32 bytes, the SEAM-19 `ArtifactDigest` removed.
    #[prost(bytes = "vec", tag = "1")]
    pub artifact_digest: Vec<u8>,
    /// The staged tree's regular-file bytes reclaimed.
    #[prost(uint64, tag = "2")]
    pub size_bytes: u64,
    /// [`ExtRemovalOrigin`]: `Local` or `ConsoleChannel`.
    #[prost(enumeration = "ExtRemovalOrigin", tag = "3")]
    pub origin: i32,
    /// 16 bytes, never all-zero: the principal (`Local`) or the console binding (`ConsoleChannel`).
    #[prost(bytes = "vec", tag = "4")]
    pub initiator_id: Vec<u8>,
    /// The manifest name, `^[a-z0-9-]{1,64}$`.
    #[prost(string, tag = "5")]
    pub package_name: String,
    /// The manifest version, 5..=128 characters.
    #[prost(string, tag = "6")]
    pub package_version: String,
    /// The first admitted signer's key ID, `^[a-z0-9][a-z0-9._-]{0,63}$`; empty when unsigned.
    #[prost(string, tag = "7")]
    pub publisher_key_id: String,
}

/// `InstallStateCode` (S2.2 task 5d-a, nv-stx6's details): an installation's state, the codes of SEAM-19's `0x8032`
/// key 5 table; closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum InstallStateCode {
    /// Invalid on the wire.
    Unspecified = 0,
    /// 1: activating.
    Activating = 1,
    /// 2: active.
    Active = 2,
    /// 3: failed.
    Failed = 3,
    /// 4: removed.
    Removed = 4,
    /// 5: revoked.
    Revoked = 5,
    /// 6: installed (S2.7 3e B1): a plugin installation's release is installed; never a provider's state.
    Installed = 6,
}

/// `ExtTeardownMode` (S2.2 task 5d-a): the `?teardown=` an installation removal was asked for; closed and
/// append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExtTeardownMode {
    /// Invalid on the wire.
    Unspecified = 0,
    /// 1: drain (the default).
    Drain = 1,
    /// 2: cancel.
    Cancel = 2,
}

/// `ExtInstallationRemoved` (SEAM-16; S2.2 task 5d-a, nv-stx6's details): the details of `ext.installation.removed`,
/// an installation that was not running, removed in the batch of its `0x8032` version-3 record. Nothing else.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtInstallationRemoved {
    /// 16 bytes, the SEAM-02 `InstallationId` removed, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the SEAM-19 `ArtifactDigest` the installation pinned.
    #[prost(bytes = "vec", tag = "2")]
    pub artifact_digest: Vec<u8>,
    /// [`InstallStateCode`]: the effective state read in the removing transaction.
    #[prost(enumeration = "InstallStateCode", tag = "3")]
    pub prior_state: i32,
    /// [`ExtTeardownMode`]: `Drain` or `Cancel`, as asked for.
    #[prost(enumeration = "ExtTeardownMode", tag = "4")]
    pub teardown: i32,
}

/// `ExtInstallationRevoked` (SEAM-16; the revoke writer): the details of `ext.installation.revoked`, an active
/// installation revoked in the batch of its `0x8032` `revoked` record, whose key 7 holds `revocation_floor`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtInstallationRevoked {
    /// 16 bytes, the SEAM-02 `InstallationId` revoked, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the SEAM-19 `ArtifactDigest` the installation pinned.
    #[prost(bytes = "vec", tag = "2")]
    pub artifact_digest: Vec<u8>,
    /// [`InstallStateCode`]: the effective state read in the revoking transaction (only `Active` is revocable).
    #[prost(enumeration = "InstallStateCode", tag = "3")]
    pub prior_state: i32,
    /// The node-scope revocation floor the record holds (key 7), at least 1.
    #[prost(uint64, tag = "4")]
    pub revocation_floor: u64,
    /// [`ExtTeardownMode`]: the revoke's `mode` as asked for (`Drain` or `Cancel`); recorded only, no stop path yet.
    #[prost(enumeration = "ExtTeardownMode", tag = "5")]
    pub mode: i32,
}

/// `ExtBindingCreated` (SEAM-16; S2.7 task 3 slice 1): the details of `ext.binding.created`, a bucket's plugin binding
/// created at generation 1. The bucket is the envelope's target, never a details field.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtBindingCreated {
    /// 16 bytes, the SEAM-02 `BindingId` created, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the tenant installation the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the release the installation pins, never all-zero.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// R22's `EffectiveState` code at create: 1 `Pending` or 2 `Active`.
    #[prost(uint32, tag = "4")]
    pub effective_state: u32,
}

/// `ExtTenantInstallationCreated` (SEAM-16; S2.7 task 3 slice 1): the details of `ext.tenant_installation.created`, a
/// tenant installation (`0x07`) created; the tenant is the stream's scope.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtTenantInstallationCreated {
    /// 16 bytes, the SEAM-02 `InstallationId` created, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the admitted release pinned, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub release_digest: Vec<u8>,
    /// 32 bytes; all-zero only for a configless release.
    #[prost(bytes = "vec", tag = "3")]
    pub schema_digest: Vec<u8>,
    /// 1..=26 bytes, one SEAM-16 hook code (1..=27) each, strictly increasing (packed: §3.5 has no repeated field).
    #[prost(bytes = "vec", tag = "4")]
    pub allowed_hooks: Vec<u8>,
    /// The installation's generation, at least 1.
    #[prost(uint64, tag = "5")]
    pub generation: u64,
}

/// `ExtTenantInstallationEnabled` (SEAM-16; S2.7 task 3 lend): the details of `ext.tenant_installation.enabled`, a
/// tenant installation (`0x07`) desired `Enabled` by its tenant root (or found so: then `old_desired_state` equals
/// `new_desired_state` and the generation is unchanged).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtTenantInstallationEnabled {
    /// 16 bytes, the SEAM-02 `InstallationId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub installation_id: Vec<u8>,
    /// 16 bytes, the installation's tenant, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// The record's `desired_state` before: 1 `Enabled` or 2 `Disabled`.
    #[prost(uint32, tag = "3")]
    pub old_desired_state: u32,
    /// The record's `desired_state` after: 1 `Enabled`.
    #[prost(uint32, tag = "4")]
    pub new_desired_state: u32,
    /// The record's generation after the write, at least 1.
    #[prost(uint64, tag = "5")]
    pub generation: u64,
    /// 32 bytes, the release the installation pins, never all-zero.
    #[prost(bytes = "vec", tag = "6")]
    pub release_digest: Vec<u8>,
}

/// `ExtTenantInstallationDisabled` (SEAM-16; S2.7 task 3 lend): the details of `ext.tenant_installation.disabled`, the
/// same shape as [`ExtTenantInstallationEnabled`]; `new_desired_state` is 2 `Disabled`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtTenantInstallationDisabled {
    /// 16 bytes, the SEAM-02 `InstallationId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub installation_id: Vec<u8>,
    /// 16 bytes, the installation's tenant, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// The record's `desired_state` before: 1 `Enabled` or 2 `Disabled`.
    #[prost(uint32, tag = "3")]
    pub old_desired_state: u32,
    /// The record's `desired_state` after: 2 `Disabled`.
    #[prost(uint32, tag = "4")]
    pub new_desired_state: u32,
    /// The record's generation after the write, at least 1.
    #[prost(uint64, tag = "5")]
    pub generation: u64,
    /// 32 bytes, the release the installation pins, never all-zero.
    #[prost(bytes = "vec", tag = "6")]
    pub release_digest: Vec<u8>,
}

/// `ExtJobOutcome` (S3.7 task 4a): how a hook delivery job ended (SEAM-16 §3.18.1); closed and append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExtJobOutcome {
    /// Invalid on the wire.
    Unspecified = 0,
    /// 1: succeeded.
    Succeeded = 1,
    /// 2: dead-letter (refused for good, or its attempts spent).
    DeadLetter = 2,
    /// 3: cancelled.
    Cancelled = 3,
}

/// `ExtJobFinished` (SEAM-16; S3.7 task 4a): the details of `ext.job.finished`, the job step that ended a hook
/// delivery job, written in that step's transaction. IDs, generations, counts and closed code names only: no object
/// key, user metadata or payload (CT-TEL-12).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtJobFinished {
    /// 16 bytes, the SEAM-02 `JobId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub job_id: Vec<u8>,
    /// The catalogue hook the job delivered (1-64 bytes, `[a-z][a-z0-9.-]*`).
    #[prost(string, tag = "2")]
    pub hook: String,
    /// [`ExtJobOutcome`], never `Unspecified`.
    #[prost(enumeration = "ExtJobOutcome", tag = "3")]
    pub outcome: i32,
    /// `DeadLetter` only: the SEAM-20 code name that ended the job; empty otherwise.
    #[prost(string, tag = "4")]
    pub outcome_code: String,
    /// The job's fence when it ended.
    #[prost(uint64, tag = "5")]
    pub lease_fence: u64,
    /// The attempts spent (0 for a job cancelled before its first claim).
    #[prost(uint32, tag = "6")]
    pub attempts: u32,
    /// The authorised dead-letter replays before this end.
    #[prost(uint32, tag = "7")]
    pub replays: u32,
    /// Empty, or 16 bytes, the SEAM-02 `PluginBindingId`.
    #[prost(bytes = "vec", tag = "8")]
    pub binding_id: Vec<u8>,
    /// At least 1 with a `binding_id`, 0 exactly when it is empty.
    #[prost(uint64, tag = "9")]
    pub binding_generation: u64,
    /// Empty, or 16 bytes, the `CommitId` of the publication the delivered event announced.
    #[prost(bytes = "vec", tag = "10")]
    pub input_commit_id: Vec<u8>,
    /// Empty, or 16 bytes, the `InternalGenerationId` of the job's derived output.
    #[prost(bytes = "vec", tag = "11")]
    pub output_generation: Vec<u8>,
}

/// `ExtHookDenied` (SEAM-16; S3.7 task 4b): the details of `ext.hook.denied`, a metadata gate's refusal of a PUT, one
/// record per (namespace, bucket, hook, refusal code) per 60 s window (S1, folded at emission). Code names, the bucket
/// ID and counts only: no object key, user metadata or payload (CT-TEL-12).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtHookDenied {
    /// `put.admit` or `object.pre-publish`.
    #[prost(string, tag = "1")]
    pub hook: String,
    /// The SEAM-20 code name the caller saw.
    #[prost(string, tag = "2")]
    pub refusal_code: String,
    /// 16 bytes, the SEAM-02 `BucketId`; empty exactly on an overflow record.
    #[prost(bytes = "vec", tag = "3")]
    pub bucket_id: Vec<u8>,
    /// The window's later refusals folded into this record (saturating).
    #[prost(uint32, tag = "4")]
    pub suppressed: u32,
    /// The hook's overflow record: refusals of keys the full fold table did not hold.
    #[prost(bool, tag = "5")]
    pub overflow: bool,
}

/// `ExtJobReplayed` (SEAM-16; S3.7, nv-stx3's SEAM-18 ruling R45): the details of `ext.job.replayed`, the replay that
/// moved a dead-letter hook delivery job back to queued, written in that replay's transaction. `(job_id, replays)` lines
/// up with `ext.job.finished`'s. IDs, generations, counts and closed code names only: no object key, user metadata or
/// payload (CT-TEL-12).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtJobReplayed {
    /// 16 bytes, the SEAM-02 `JobId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub job_id: Vec<u8>,
    /// The catalogue hook the job delivers (1-64 bytes, `[a-z][a-z0-9.-]*`).
    #[prost(string, tag = "2")]
    pub hook: String,
    /// The job's authorised replays after this one (at least 1).
    #[prost(uint32, tag = "3")]
    pub replays: u32,
    /// The job's fence, kept by the replay (at least 1: a job whose attempts were spent was claimed).
    #[prost(uint64, tag = "4")]
    pub lease_fence: u64,
    /// The SEAM-20 code name that dead-lettered the job, kept by the replay.
    #[prost(string, tag = "5")]
    pub last_outcome_code: String,
    /// Empty, or 16 bytes, the SEAM-02 `PluginBindingId`.
    #[prost(bytes = "vec", tag = "6")]
    pub binding_id: Vec<u8>,
    /// At least 1 with a `binding_id`, 0 exactly when it is empty.
    #[prost(uint64, tag = "7")]
    pub binding_generation: u64,
}

/// `ExtBindingEnabled` (SEAM-16; S2.7 task 3 slice 3): the details of `ext.binding.enabled`, a bucket's plugin binding
/// enabled (or found enabled at that state: then the generations are unchanged and the states equal); `to_state` is 1
/// `Pending` or 2 `Active`. The bucket is the envelope's target, never a details field.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtBindingEnabled {
    /// 16 bytes, the SEAM-02 `BindingId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the tenant installation the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the release the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// R22's `EffectiveState` code before the change, 1..=6.
    #[prost(uint32, tag = "4")]
    pub from_state: u32,
    /// R22's `EffectiveState` code after the change (equal to `from_state` when nothing changed).
    #[prost(uint32, tag = "5")]
    pub to_state: u32,
    /// The binding's generation after, at least 1.
    #[prost(uint64, tag = "6")]
    pub binding_generation: u64,
    /// The bucket's `BindingSetGeneration` after, at least 1.
    #[prost(uint64, tag = "7")]
    pub binding_set_generation: u64,
}

/// `ExtBindingDisabled` (SEAM-16; S2.7 task 3 slice 3): the details of `ext.binding.disabled`, the same shape as
/// [`ExtBindingEnabled`]; `to_state` is 3 `Draining`, 4 `Cancelling` or 6 `Disabled`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtBindingDisabled {
    /// 16 bytes, the SEAM-02 `BindingId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the tenant installation the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the release the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// R22's `EffectiveState` code before the change, 1..=6.
    #[prost(uint32, tag = "4")]
    pub from_state: u32,
    /// R22's `EffectiveState` code after the change (equal to `from_state` when nothing changed).
    #[prost(uint32, tag = "5")]
    pub to_state: u32,
    /// The binding's generation after, at least 1.
    #[prost(uint64, tag = "6")]
    pub binding_generation: u64,
    /// The bucket's `BindingSetGeneration` after, at least 1.
    #[prost(uint64, tag = "7")]
    pub binding_set_generation: u64,
}

/// `ExtBindingConfigUpdated` (SEAM-16; S2.7 task 3 slice 4): the details of `ext.binding.config_updated`, a bucket's
/// plugin binding's settings changed (or found unchanged: then the generations are unchanged and `changed_count` is 0).
/// The bucket is the envelope's target, never a details field. Never a value or a path (SEAM-17 INV-MGT-13).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtBindingConfigUpdated {
    /// 16 bytes, the SEAM-02 `BindingId`, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// 16 bytes, the tenant installation the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "2")]
    pub installation_id: Vec<u8>,
    /// 32 bytes, the release the binding pins, never all-zero.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// The binding's generation after, at least 1.
    #[prost(uint64, tag = "4")]
    pub binding_generation: u64,
    /// The bucket's `BindingSetGeneration` after, at least 1.
    #[prost(uint64, tag = "5")]
    pub binding_set_generation: u64,
    /// How many of the request's changes changed a value, 0..=256 (0: nothing changed); a count only (ruling R27).
    #[prost(uint32, tag = "6")]
    pub changed_count: u32,
}

/// `ExtInstallationConfigured` (SEAM-16; EX-D0-04 configure, nv-stx3's SEAM-18 bounds of 24 November 2026): the details
/// of `ext.installation.configured`, a plugin installation's system-scope settings changed in the batch of the `0x8032`
/// version-6 record that stores them. Digests, revisions and paths only: never a value, old or new, and never a type.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExtInstallationConfigured {
    /// 16 bytes, never all-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub installation_id: Vec<u8>,
    /// 32 bytes: the release's SEAM-19 `ArtifactDigest`.
    #[prost(bytes = "vec", tag = "2")]
    pub artifact: Vec<u8>,
    /// The record's generation (key 4), at least 1.
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    /// The installation's revision before the write (0 on a create).
    #[prost(uint64, tag = "4")]
    pub old_revision: u64,
    /// `old_revision + 1`: the revision of the record the batch writes.
    #[prost(uint64, tag = "5")]
    pub new_revision: u64,
    /// Empty when the installation had no settings (always on a create), else 32 bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub old_settings_digest: Vec<u8>,
    /// 32 bytes: the record's key 27.
    #[prost(bytes = "vec", tag = "7")]
    pub new_settings_digest: Vec<u8>,
    /// 32 bytes: the descriptor `schema_digest` the settings were validated against (key 28).
    #[prost(bytes = "vec", tag = "8")]
    pub schema_digest: Vec<u8>,
    /// 1-32 RFC 6901 JSON Pointers joined by one LF, each 1-256 bytes, in strictly increasing byte order (packed: §3.5
    /// has no repeated field). Never a value.
    #[prost(string, tag = "9")]
    pub changed_paths: String,
    /// True only when more than 32 paths changed; then exactly 32 are named.
    #[prost(bool, tag = "10")]
    pub paths_truncated: bool,
}

/// `RpcRejectReason`: closed and append-only (SEAM-08 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum RpcRejectReason {
    /// Invalid on the wire.
    Unspecified = 0,
    /// `capability_invalid`.
    CapabilityInvalid = 1,
    /// `namespace_mismatch`.
    NamespaceMismatch = 2,
    /// `permit_mismatch`.
    PermitMismatch = 3,
    /// `permit_issuer_mismatch`.
    PermitIssuerMismatch = 4,
    /// `forged_peer`.
    ForgedPeer = 5,
}

/// `RpcRequestRejected` (SEAM-08 §7; INV-TEL-55): nothing of the refused request beyond its `RequestId`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RpcRequestRejected {
    /// [`RpcRejectReason`], required.
    #[prost(enumeration = "RpcRejectReason", tag = "1")]
    pub reason: i32,
    /// 16 bytes: the verified `NodeId`, or for `forged_peer` the claimed one (empty when none was claimed).
    #[prost(bytes = "vec", tag = "2")]
    pub peer_node_id: Vec<u8>,
    /// True only for a peer that passed HELLO admission.
    #[prost(bool, tag = "3")]
    pub peer_verified: bool,
    /// 16 bytes; required.
    #[prost(bytes = "vec", tag = "4")]
    pub first_request_id: Vec<u8>,
    /// 16 bytes; required (equal to `first_request_id` for a first-in-window record).
    #[prost(bytes = "vec", tag = "5")]
    pub last_request_id: Vec<u8>,
    /// At least 1: the rejections this record stands for.
    #[prost(uint64, tag = "6")]
    pub folded: u64,
}

/// `ExternalStore` (an `AuditRef` `external` position).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ExternalStore {
    /// Invalid on the wire.
    Unspecified = 0,
    /// nv-stx-kms K1.
    Kms = 1,
    /// nv-stx-verifier V1.
    Verifier = 2,
    /// nv-stx-console C1.
    Console = 3,
}

/// `AuditRef` (0.15): the bytes of SEAM-08 `AuditEvidence.persisted`, at most 128 bytes. Not part of `AuditEvent`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuditRef {
    /// Required.
    #[prost(message, optional, tag = "1")]
    pub stream: Option<AuditStreamRef>,
    /// 16 bytes, not all zero; required.
    #[prost(bytes = "vec", tag = "2")]
    pub event_id: Vec<u8>,
    /// Exactly one position. Every member's tag is listed here: prost silently drops a member whose tag is missing.
    #[prost(oneof = "audit_ref::Position", tags = "3, 4, 5, 6, 7, 8")]
    pub position: Option<audit_ref::Position>,
}

/// `AuditRef` positions.
pub mod audit_ref {
    /// The `position` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Position {
        /// T1 outbox.
        #[prost(message, tag = "3")]
        Outbox(super::OutboxPosition),
        /// T2 audit head.
        #[prost(message, tag = "4")]
        Head(super::HeadPosition),
        /// S1 node spool.
        #[prost(message, tag = "5")]
        Spool(super::SpoolPosition),
        /// J1 host journal.
        #[prost(message, tag = "6")]
        Journal(super::JournalPosition),
        /// K1, V1 or C1.
        #[prost(message, tag = "7")]
        External(super::ExternalPosition),
        /// T1, carried by a commit's carrier record before its outbox commit order is assigned (S6.20 E3b-1).
        #[prost(message, tag = "8")]
        Carried(super::CarriedPosition),
    }
}

/// `OutboxPosition`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct OutboxPosition {
    /// At most 0xFFFF.
    #[prost(uint32, tag = "1")]
    pub partition: u32,
    /// Commit order within the partition.
    #[prost(uint64, tag = "2")]
    pub commit_order: u64,
}

/// `HeadPosition`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HeadPosition {
    /// At least 1.
    #[prost(uint64, tag = "1")]
    pub seq: u64,
}

/// `SpoolPosition`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SpoolPosition {
    /// 16 bytes; required.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// At least 1: the producer epoch.
    #[prost(uint32, tag = "2")]
    pub boot: u32,
    /// At least 1, gap-free per (node, boot).
    #[prost(uint64, tag = "3")]
    pub seq: u64,
}

/// `JournalPosition`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct JournalPosition {
    /// 16 bytes; required.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// At least 1.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
}

/// `ExternalPosition`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ExternalPosition {
    /// [`ExternalStore`], required.
    #[prost(enumeration = "ExternalStore", tag = "1")]
    pub store: i32,
    /// The store's log index.
    #[prost(uint64, tag = "2")]
    pub index: u64,
}

/// `CarriedPosition` (S6.20 E3b-1): the T1 event was durably admitted by the fdatasync of commit `commit_id`'s
/// carrier record; a reader resolves it to its outbox position through SEAM-03 `PublicationMarker(commit_id)`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CarriedPosition {
    /// 16 bytes, a SEAM-02 `CommitId`, not all zero; required.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
}
