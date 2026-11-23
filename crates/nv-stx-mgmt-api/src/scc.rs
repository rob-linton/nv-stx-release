//! The supervisor-channel (SCC) message set, first slice (SEAM-17 §3.21.1; packetization SEAM-19 §3.7).
//!
//! - **Schema.** `schemas/rpc/mgmt/v1/service-control.proto` (package `nvstx.mgmt.scc.v1`). The prost mirrors below
//!   are hand-written from it and held to it by the golden fixtures in `schemas/rpc/fixtures/mgmt-scc/v1/`, which
//!   `tools/fixture-ref/mgmt_scc.py` lays without a protobuf library (`tests/ct_mgt_64_scc_messages.rs`).
//! - **Messages.** `Hello`/`HelloAck` (session start and launch proof) and `KmsAdmin`/`KmsAdminResult` (the SEAM-22
//!   §3.19 administration relay, carried opaquely), `ProductDispatch`/`ProductDispatchResult`, and the storage
//!   failpoint messages `FaultArm`/`FaultDisarm`/`FaultResult` (`faults`; the first two only with the `dev-failpoints`
//!   feature), and the accelerator capability pair `CapabilityQuery`/`CapabilityReport` (`capability`, tags 15 and 14;
//!   S4.13 slice 1, R32/R32a). The other §3.21.1 messages take later `ScMessage.body` tags.
//! - **Packets.** Exactly one [`ScMessage`] per `SOCK_SEQPACKET` packet, at most [`MAX_PACKET_BYTES`], no `nvrpc/1`
//!   framing. [`decode_packet`] refuses a longer packet before it decodes any byte and refuses an envelope with no
//!   known body; [`encode_packet`] refuses to produce a longer one.
//! - **Launch proof.** [`check_hello_ack`] is the agent's pure check of a role's `HelloAck`: protocol major, role,
//!   pid, the per-launch [`InstanceToken`] (constant-time), digest, release and capability forms.
//! - **KMS relay.** [`may_relay_kms_admin`]: the agent relays `KmsAdmin` only to a KMS role that offered
//!   [`CAP_KMS_ADMIN_V1`]. [`relay_kms_admin`] is the agent's whole session for one request over an
//!   [`SccTransport`] the caller supplies: `Hello`, the checked `HelloAck`, one `KmsAdmin`, its `KmsAdminResult`.
//! - **Host dispatch.** [`product_dispatch`] is the agent's own `ProductDispatch` of one `DispatchRequest` to a linked
//!   handler over the same [`SccTransport`] (S1.18: the cluster session verifier's `internal.auz.session_resolve`).
//! - **Storage discovery.** [`StorageDiscoveryQuery`]/[`StorageDiscoveryReport`] (tags 10 and 11, S1.6 task 5), checked
//!   by [`check_report`]; [`SccSession::storage_discovery`] is the agent's exchange.
//! - **Namespace metrics** (S4.22 task 2 slice 1b, rulings R9/R10): tags 12/13, `NamespaceMetricsQuery` /
//!   `NamespaceMetricsReport`, the agent's on-demand pull of the lb's per-namespace S3 request metrics, only from an lb
//!   that offered [`CAP_NS_METRICS_V1`] ([`may_query_ns_metrics`]); [`pack_reports`] (lb) and [`NsMetricsAssembler`]
//!   (agent), module `ns_metrics`.
//!
//! No I/O here: the socket, peer check and session loop are `nv-stx-runtime::supervisor` (SEAM-19 §3.7).

use core::fmt;

use nv_stx_config::instance_token::{INSTANCE_TOKEN_LEN, InstanceToken};
use prost::Message as _;

mod discovery;
pub use discovery::{
    MAX_DISCOVERIES, MAX_ERROR_BYTES, MAX_FIELD_BYTES, ReportRefusal, StorageDiscoveryEntry,
    StorageDiscoveryQuery, StorageDiscoveryReport, check_report, field_ok,
};
mod host_dispatch;
pub use host_dispatch::{MAX_RESULT_PARTS, ProductDispatchError, SccSession, product_dispatch};
mod capability;
pub use capability::{
    CAP_CAPABILITY_REPORT_V1, CapabilityAnswer, CapabilityQuery, CapabilityRefusal,
    CapabilityReport, MAX_REPORT_JSON_BYTES, QueryError, REPORT_CLAIM_CLASS, REPORT_MEMBERS,
    REPORT_SCHEMA_V1, ReportJsonRefusal, check_capability_report, check_report_json,
    may_query_capability, query_capability_report,
};
mod faults;
pub use faults::{CAP_DEV_FAULTS_V1, FaultResult, FaultState, may_relay_dev_faults};
#[cfg(feature = "dev-failpoints")]
pub use faults::{
    FAULT_EXPIRES_MS_MAX, FAULT_ID_LEN, FAULT_MAX_HITS_MAX, FaultArm, FaultDisarm, FaultRelayError,
    FaultRequest, FaultSelector, MAX_FAULT_KEY_PREFIX_BYTES, MAX_STORAGE_FAULTS, check_fault_arm,
    fault_id, relay_fault,
};
mod ns_metrics;
pub use ns_metrics::{
    MAX_REPORT_FAMILIES, MAX_REPORT_PARTS, MAX_REPORT_SAMPLES, NamespaceFamily,
    NamespaceMetricsQuery, NamespaceMetricsReport, NsMetricsAssembler, NsMetricsError,
    NsMetricsRefusal, NsMetricsSnapshot, PACK_TARGET_BYTES, Packed, pack_reports,
};
mod product;
pub use product::{
    Assembled, CAP_MGMT_HANDLER_PREFIX, DispatchAssembler, HandlerRole, HandlerSet,
    MAX_FRAGMENT_BYTES, MAX_OPEN_DISPATCHES, PartRefusal, Refused, split_dispatch,
    split_dispatch_result,
};

/// SCC protocol major this build speaks; a `Hello`/`HelloAck` with another major is refused (SEAM-17 §5).
pub const SCC_PROTOCOL_MAJOR: u32 = 1;
/// SCC protocol minor this build speaks; any minor of the same major is accepted.
pub const SCC_PROTOCOL_MINOR: u32 = 0;
/// Largest SCC packet, in bytes: one message per packet, at most 64 KiB (SEAM-19 §3.7; SEAM-17 §3.21.1).
pub const MAX_PACKET_BYTES: usize = 65_536;
/// Longest `HelloAck.release_version`, in bytes.
pub const MAX_RELEASE_VERSION_BYTES: usize = 64;
/// Most `HelloAck.capabilities` entries.
pub const MAX_CAPABILITIES: usize = 32;
/// Longest `HelloAck.capabilities` entry, in bytes.
pub const MAX_CAPABILITY_BYTES: usize = 64;
/// Length of `HelloAck.loaded_artifact_digest` (SEAM-02 §3.7b `ArtifactDigest`, raw).
pub const ARTIFACT_DIGEST_LEN: usize = 32;
/// The capability a KMS role offers in `HelloAck.capabilities` when it accepts `KmsAdmin` over its SCC.
pub const CAP_KMS_ADMIN_V1: &str = "kms-admin.v1";
/// The capability an lb role offers in `HelloAck.capabilities` when it answers `NamespaceMetricsQuery` (S4.22 slice
/// 1b, ruling R9); the agent queries only an lb that offered it ([`may_query_ns_metrics`]).
pub const CAP_NS_METRICS_V1: &str = "ns-metrics.v1";

/// One SCC packet (`nvstx.mgmt.scc.v1.ScMessage`).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ScMessage {
    /// The one message; `None` for an empty envelope or one whose only tag this version does not know. Without the
    /// `dev-failpoints` feature tags 7 (`FaultArm`) and 8 (`FaultDisarm`) are such tags: the build has no decoder for
    /// them (the SEAM-17/19 owner's ruling of 13 November 2026, condition 2).
    #[cfg_attr(
        feature = "dev-failpoints",
        prost(
            oneof = "ScBody",
            tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15"
        )
    )]
    #[cfg_attr(
        not(feature = "dev-failpoints"),
        prost(oneof = "ScBody", tags = "1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15")
    )]
    pub body: Option<ScBody>,
}

/// `ScMessage.body`. Tags 16 and up are reserved for the other §3.21.1 messages.
#[derive(Clone, PartialEq, ::prost::Oneof)]
pub enum ScBody {
    /// nv-stx-storage → agent: the held accelerator capability report, or the explicit absent answer (S4.13 slice 1).
    #[prost(message, tag = "14")]
    CapabilityReport(CapabilityReport),
    /// Agent → nv-stx-storage: ask for the held capability report (S4.13 slice 1).
    #[prost(message, tag = "15")]
    CapabilityQuery(CapabilityQuery),
    /// Agent → nv-stx-storage: arm one storage failpoint (`dev-failpoints` builds only).
    #[cfg(feature = "dev-failpoints")]
    #[prost(message, tag = "7")]
    FaultArm(FaultArm),
    /// Agent → nv-stx-storage: disarm one storage failpoint or all of them (`dev-failpoints` builds only).
    #[cfg(feature = "dev-failpoints")]
    #[prost(message, tag = "8")]
    FaultDisarm(FaultDisarm),
    /// nv-stx-storage → agent: the answer to a fault message, or the typed refusal of a body the role does not know.
    #[prost(message, tag = "9")]
    FaultResult(FaultResult),
    /// Agent → role.
    #[prost(message, tag = "1")]
    Hello(Hello),
    /// Role → agent.
    #[prost(message, tag = "2")]
    HelloAck(HelloAck),
    /// Agent → nv-stx-kms.
    #[prost(message, tag = "3")]
    KmsAdmin(KmsAdmin),
    /// nv-stx-kms → agent.
    #[prost(message, tag = "4")]
    KmsAdminResult(KmsAdminResult),
    /// Agent → role: one fragment of an encoded `DispatchRequest` (§3.2.1).
    #[prost(message, tag = "5")]
    ProductDispatch(ProductDispatch),
    /// Role → agent: one fragment of an encoded `DispatchResponse` (§3.2.1).
    #[prost(message, tag = "6")]
    ProductDispatchResult(ProductDispatchResult),
    /// Agent → nv-stx-storage: one read-only discovery pass (S1.6 task 5).
    #[prost(message, tag = "10")]
    StorageDiscoveryQuery(StorageDiscoveryQuery),
    /// nv-stx-storage → agent: the pass's records or its error.
    #[prost(message, tag = "11")]
    StorageDiscoveryReport(StorageDiscoveryReport),
    /// Agent → nv-stx-lb: one part of a namespace metrics pull (S4.22 slice 1b, ruling R9).
    #[prost(message, tag = "12")]
    NamespaceMetricsQuery(NamespaceMetricsQuery),
    /// nv-stx-lb → agent: one part of the lb's namespace metrics snapshot (S4.22 slice 1b, ruling R9).
    #[prost(message, tag = "13")]
    NamespaceMetricsReport(NamespaceMetricsReport),
}

/// One fragment of an encoded [`crate::dispatch::DispatchRequest`], agent → role (§3.2.1 rule 1). `Debug` prints the
/// fragment's length only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct ProductDispatch {
    /// The SEAM-02 `RequestId`: 16 raw bytes, not all zero, equal to `DispatchRequest.request_id`, the same in every part.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// The `ProviderRole` wire name ([`HandlerRole::wire`]).
    #[prost(string, tag = "2")]
    pub role: String,
    /// The fragment's index, from 0, with no gap or repeat.
    #[prost(uint32, tag = "3")]
    pub part: u32,
    /// Set on the final fragment.
    #[prost(bool, tag = "4")]
    pub last: bool,
    /// The bytes of this fragment.
    #[prost(bytes = "vec", tag = "5")]
    pub fragment: Vec<u8>,
    /// Who caused the dispatch; set only by the agent, never from the body. Required ([`check_origin`]).
    #[prost(message, optional, tag = "6")]
    pub origin: Option<DispatchOrigin>,
}

impl fmt::Debug for ProductDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProductDispatch")
            .field("role", &self.role)
            .field("part", &self.part)
            .field("last", &self.last)
            .field("fragment", &format_args!("<{} bytes>", self.fragment.len()))
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// `DispatchOrigin`: who caused a `ProductDispatch` (SEAM-17 owners' ruling, 13 November 2026).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DispatchOrigin {
    /// `None` when unset, which [`check_origin`] refuses.
    #[prost(oneof = "OriginFrom", tags = "1, 2")]
    pub from: Option<OriginFrom>,
}

/// `DispatchOrigin.from`.
#[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
pub enum OriginFrom {
    /// The agent's own dispatch.
    #[prost(message, tag = "1")]
    Host(HostOrigin),
    /// A forwarded provider `REQUEST`.
    #[prost(message, tag = "2")]
    Provider(ProviderOrigin),
}

/// The agent's own dispatch.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct HostOrigin {}

/// A forwarded provider `REQUEST`: the host method's code, the admitted provider instance and its release digest.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProviderOrigin {
    /// The host method's code (`0x0101` `metadata.dispatch`, SEAM-16 §3.19.5).
    #[prost(uint32, tag = "1")]
    pub provider_code: u32,
    /// The admitted provider instance, for example `cp-023`.
    #[prost(string, tag = "2")]
    pub provider: String,
    /// The admitted release digest: 32 bytes, not all zero. Logged, never an allowlist key.
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
    /// (S4.20 P4a, P3's storage MED) The registry operation of the open route dispatch a nested `metadata.dispatch`
    /// was relayed inside (for example `tenants.billing.invoices.create`), set by the agent's route relay from the
    /// outer `DISPATCH` it built, never from the provider's bytes; empty for a tick's or any other forward. Storage ties
    /// a ROUTE `records.commit`'s transition to it ([`route_operation_of`]).
    #[prost(string, tag = "4")]
    pub route_operation: String,
}

/// (S4.20 P4a) The longest [`ProviderOrigin::route_operation`], in bytes.
pub const MAX_ROUTE_OPERATION_BYTES: usize = 128;

/// (S4.20 P4a) The outer route operation a provider origin names ([`ProviderOrigin::route_operation`]): `None` for a
/// host origin, an empty one, or one that is not 1 to [`MAX_ROUTE_OPERATION_BYTES`] bytes of `a-z`, `0-9`, `.` and `_`.
#[must_use]
pub fn route_operation_of(origin: Option<&DispatchOrigin>) -> Option<&str> {
    match origin.and_then(|o| o.from.as_ref()) {
        Some(OriginFrom::Provider(p)) => {
            let op = p.route_operation.as_str();
            let ok = (1..=MAX_ROUTE_OPERATION_BYTES).contains(&op.len())
                && op.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_'
                });
            ok.then_some(op)
        }
        _ => None,
    }
}

/// SEAM-16 §3.19.5 host method `metadata.dispatch` (#2224): the `provider_code` of a forwarded CP-023 `REQUEST`.
pub const HOST_METHOD_METADATA_DISPATCH: u32 = 0x0101;
/// (S4.18 B3a) SEAM-16 §3.19.5 host method `repository.get`: the `provider_code` of a forwarded CP-005 repository read
/// ([`crate::dispatch::METHOD_REPOSITORY_GET`]); storage's allowlist keys on it with the provider and operation.
pub const HOST_METHOD_REPOSITORY_GET: u32 = 0x0102;
/// Longest `ProviderOrigin.provider`, in bytes.
pub const MAX_PROVIDER_NAME_BYTES: usize = 64;

/// A checked origin: the agent's own, or a provider's `(provider_code, provider)` with its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The agent's own dispatch.
    Host,
    /// A forwarded provider `REQUEST`.
    Provider {
        /// The host method's code.
        code: u32,
        /// The provider instance.
        provider: String,
        /// The admitted release digest (logged only).
        release_digest: [u8; 32],
    },
}

/// Checks a dispatch's origin (SEAM-17 owners' ruling): present, `from` set, and a provider origin well formed.
///
/// # Errors
/// [`SccRefusal::OriginMissing`] when absent or `from` is unset; [`SccRefusal::OriginMalformed`] for a provider origin
/// with code 0, an empty, too long or non-printable name, or a digest that is not 32 non-zero bytes.
pub fn check_origin(origin: Option<&DispatchOrigin>) -> Result<Origin, SccRefusal> {
    match origin.and_then(|o| o.from.as_ref()) {
        None => Err(SccRefusal::OriginMissing),
        Some(OriginFrom::Host(_)) => Ok(Origin::Host),
        Some(OriginFrom::Provider(p)) => {
            let name_ok = !p.provider.is_empty()
                && p.provider.len() <= MAX_PROVIDER_NAME_BYTES
                && p.provider.bytes().all(|b| b.is_ascii_graphic());
            let digest = <[u8; ARTIFACT_DIGEST_LEN]>::try_from(p.release_digest.as_slice())
                .ok()
                .filter(|d| !all_zero(d));
            match digest {
                Some(release_digest) if p.provider_code != 0 && name_ok => Ok(Origin::Provider {
                    code: p.provider_code,
                    provider: p.provider.clone(),
                    release_digest,
                }),
                _ => Err(SccRefusal::OriginMalformed),
            }
        }
    }
}

/// One fragment of an encoded [`crate::dispatch::DispatchResponse`], role → agent (§3.2.1 rule 1). `Debug` prints the
/// fragment's length only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct ProductDispatchResult {
    /// The request's `RequestId`, as in its [`ProductDispatch`].
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// The fragment's index, from 0, with no gap or repeat.
    #[prost(uint32, tag = "2")]
    pub part: u32,
    /// Set on the final fragment.
    #[prost(bool, tag = "3")]
    pub last: bool,
    /// The bytes of this fragment.
    #[prost(bytes = "vec", tag = "4")]
    pub fragment: Vec<u8>,
}

impl fmt::Debug for ProductDispatchResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProductDispatchResult")
            .field("part", &self.part)
            .field("last", &self.last)
            .field("fragment", &format_args!("<{} bytes>", self.fragment.len()))
            .finish_non_exhaustive()
    }
}

/// Session start, agent → role.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Hello {
    /// Protocol major ([`SCC_PROTOCOL_MAJOR`]).
    #[prost(uint32, tag = "1")]
    pub protocol_major: u32,
    /// Protocol minor.
    #[prost(uint32, tag = "2")]
    pub protocol_minor: u32,
}

impl Hello {
    /// The `Hello` this build sends.
    pub const fn current() -> Self {
        Self {
            protocol_major: SCC_PROTOCOL_MAJOR,
            protocol_minor: SCC_PROTOCOL_MINOR,
        }
    }
}

/// `nvstx.mgmt.scc.v1.Role`: the role service answering on a supervisor socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum Role {
    /// 0: refused.
    Unspecified = 0,
    /// nv-stx-lb.
    Lb = 1,
    /// nv-stx-storage.
    Storage = 2,
    /// nv-stx-kms.
    Kms = 3,
}

/// Session start and launch proof, role → agent. `Debug` prints no byte of `instance_token`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct HelloAck {
    /// Protocol major; must equal [`SCC_PROTOCOL_MAJOR`].
    #[prost(uint32, tag = "1")]
    pub protocol_major: u32,
    /// Protocol minor.
    #[prost(uint32, tag = "2")]
    pub protocol_minor: u32,
    /// [`Role`] as its wire value.
    #[prost(enumeration = "Role", tag = "3")]
    pub role: i32,
    /// The role process's pid; not 0.
    #[prost(uint32, tag = "4")]
    pub pid: u32,
    /// The per-launch token from the unit environment: exactly 32 bytes, not all zero.
    #[prost(bytes = "vec", tag = "5")]
    pub instance_token: Vec<u8>,
    /// The loaded release's `ArtifactDigest`: exactly 32 bytes, not all zero.
    #[prost(bytes = "vec", tag = "6")]
    pub loaded_artifact_digest: Vec<u8>,
    /// The loaded release's version text: 1..=64 bytes of printable ASCII.
    #[prost(string, tag = "7")]
    pub release_version: String,
    /// Offered capabilities: at most 32, each 1..=64 bytes of printable ASCII without spaces; unknown ones ignored.
    #[prost(string, repeated, tag = "8")]
    pub capabilities: Vec<String>,
}

impl fmt::Debug for HelloAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloAck")
            .field("protocol_major", &self.protocol_major)
            .field("protocol_minor", &self.protocol_minor)
            .field("role", &self.role)
            .field("pid", &self.pid)
            .field(
                "instance_token",
                &format_args!("<redacted {} bytes>", self.instance_token.len()),
            )
            .field("loaded_artifact_digest", &self.loaded_artifact_digest)
            .field("release_version", &self.release_version)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

/// SEAM-22 §3.19 `KmsAdminRequest`, protobuf-encoded and opaque to the relaying agent (agent → nv-stx-kms).
/// `Debug` prints only the length.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct KmsAdmin {
    /// The encoded `KmsAdminRequest`, unchanged.
    #[prost(bytes = "vec", tag = "1")]
    pub request: Vec<u8>,
}

impl fmt::Debug for KmsAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KmsAdmin {{ request: <{} bytes> }}", self.request.len())
    }
}

/// SEAM-22 §3.19 `KmsAdminResult`, protobuf-encoded and opaque to the relaying agent (nv-stx-kms → agent).
/// `Debug` prints only the length.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct KmsAdminResult {
    /// The encoded `KmsAdminResult`, unchanged.
    #[prost(bytes = "vec", tag = "1")]
    pub result: Vec<u8>,
}

impl fmt::Debug for KmsAdminResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KmsAdminResult {{ result: <{} bytes> }}",
            self.result.len()
        )
    }
}

/// Why an SCC packet or `HelloAck` was refused. Carries no token byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SccRefusal {
    /// The packet is longer than [`MAX_PACKET_BYTES`]; nothing was decoded (or encoded).
    Oversize {
        /// The packet length.
        len: usize,
    },
    /// The bytes are not a valid `ScMessage` encoding.
    Malformed,
    /// The envelope holds no body this version knows.
    EmptyEnvelope,
    /// The protocol major differs from [`SCC_PROTOCOL_MAJOR`].
    ProtocolMajor {
        /// The major received.
        got: u32,
    },
    /// `role` is 0 or not a known [`Role`].
    RoleInvalid {
        /// The wire value received.
        got: i32,
    },
    /// `role` is valid but not the role launched on this socket.
    RoleMismatch,
    /// `pid` is 0.
    PidZero,
    /// `instance_token` is not 32 bytes, or is all zero.
    TokenMalformed,
    /// `instance_token` is well formed but not the current launch's token.
    TokenMismatch,
    /// `loaded_artifact_digest` is not 32 bytes, or is all zero.
    DigestMalformed,
    /// `release_version` is empty, too long or not printable ASCII.
    ReleaseVersionMalformed,
    /// `capabilities` has too many entries, or an entry is empty, too long or not printable ASCII without spaces.
    CapabilitiesMalformed,
    /// A `ProductDispatch` without an origin, or with `from` unset.
    OriginMissing,
    /// A provider origin with code 0, a malformed name or a malformed digest.
    OriginMalformed,
}

impl fmt::Display for SccRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { len } => {
                write!(f, "SCC packet of {len} bytes exceeds {MAX_PACKET_BYTES}")
            }
            Self::Malformed => f.write_str("SCC packet is not a valid ScMessage"),
            Self::EmptyEnvelope => f.write_str("SCC packet holds no known message"),
            Self::ProtocolMajor { got } => write!(
                f,
                "SCC protocol major {got} differs from {SCC_PROTOCOL_MAJOR}"
            ),
            Self::RoleInvalid { got } => write!(f, "HelloAck role {got} is not a known role"),
            Self::RoleMismatch => f.write_str("HelloAck role is not the launched role"),
            Self::PidZero => f.write_str("HelloAck pid is 0"),
            Self::TokenMalformed => f.write_str("HelloAck instance_token is malformed"),
            Self::TokenMismatch => {
                f.write_str("HelloAck instance_token is not the current launch's")
            }
            Self::DigestMalformed => f.write_str("HelloAck loaded_artifact_digest is malformed"),
            Self::ReleaseVersionMalformed => f.write_str("HelloAck release_version is malformed"),
            Self::CapabilitiesMalformed => f.write_str("HelloAck capabilities are malformed"),
            Self::OriginMissing => f.write_str("ProductDispatch has no origin"),
            Self::OriginMalformed => f.write_str("ProductDispatch origin is malformed"),
        }
    }
}

impl std::error::Error for SccRefusal {}

/// Decodes one SCC packet. A packet over [`MAX_PACKET_BYTES`] is refused before any byte is decoded; an envelope
/// without a known body is refused.
///
/// # Errors
/// [`SccRefusal::Oversize`], [`SccRefusal::Malformed`] or [`SccRefusal::EmptyEnvelope`].
pub fn decode_packet(packet: &[u8]) -> Result<ScBody, SccRefusal> {
    if packet.len() > MAX_PACKET_BYTES {
        return Err(SccRefusal::Oversize { len: packet.len() });
    }
    let msg = ScMessage::decode(packet).map_err(|_| SccRefusal::Malformed)?;
    msg.body.ok_or(SccRefusal::EmptyEnvelope)
}

/// Encodes one SCC packet; refuses one that would exceed [`MAX_PACKET_BYTES`].
///
/// # Errors
/// [`SccRefusal::Oversize`].
pub fn encode_packet(body: ScBody) -> Result<Vec<u8>, SccRefusal> {
    let msg = ScMessage { body: Some(body) };
    let len = msg.encoded_len();
    if len > MAX_PACKET_BYTES {
        return Err(SccRefusal::Oversize { len });
    }
    Ok(msg.encode_to_vec())
}

/// The role side's check of the agent's `Hello`: the major must match.
///
/// # Errors
/// [`SccRefusal::ProtocolMajor`].
pub fn check_hello(hello: &Hello) -> Result<(), SccRefusal> {
    if hello.protocol_major != SCC_PROTOCOL_MAJOR {
        return Err(SccRefusal::ProtocolMajor {
            got: hello.protocol_major,
        });
    }
    Ok(())
}

/// A `HelloAck` that [`check_hello_ack`] accepted: the role the agent launched behind the socket and whether that
/// role offered [`CAP_KMS_ADMIN_V1`]. Its fields are private and `check_hello_ack` is its only constructor, so a
/// relay decision can never rest on an unchecked ack's claimed role (SEAM-17 §3.21.1). It holds no token bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckedHelloAck {
    role: Role,
    kms_admin_v1: bool,
    dev_faults_v1: bool,
    capability_report_v1: bool,
    ns_metrics_v1: bool,
    handlers: HandlerSet,
}

impl CheckedHelloAck {
    /// The role the agent expected and the ack confirmed.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }
}

/// The agent's check of a role's `HelloAck` (SEAM-17 §3.21.1; SEAM-19 §3.7 peer check): it manages the role only if
/// this passes. `expected` is the token the agent generated for the current launch of the unit behind this socket and
/// `expected_role` the role it launched there.
///
/// # Errors
/// The first rule broken, in this order: protocol major, role form, role match, pid, token form, token match (constant
/// time over the 32 bytes), digest, release version, capabilities.
pub fn check_hello_ack(
    expected: &InstanceToken,
    expected_role: Role,
    ack: &HelloAck,
) -> Result<CheckedHelloAck, SccRefusal> {
    if ack.protocol_major != SCC_PROTOCOL_MAJOR {
        return Err(SccRefusal::ProtocolMajor {
            got: ack.protocol_major,
        });
    }
    let role = match Role::try_from(ack.role) {
        Ok(Role::Unspecified) | Err(_) => return Err(SccRefusal::RoleInvalid { got: ack.role }),
        Ok(r) => r,
    };
    if role != expected_role {
        return Err(SccRefusal::RoleMismatch);
    }
    if ack.pid == 0 {
        return Err(SccRefusal::PidZero);
    }
    // A token of the wrong length or all zero is malformed and never compared (SEAM-19 §3.7).
    if ack.instance_token.len() != INSTANCE_TOKEN_LEN || all_zero(&ack.instance_token) {
        return Err(SccRefusal::TokenMalformed);
    }
    // The agent refuses to manage a role whose token differs from the current launch's (SEAM-17 §3.21.1).
    if !expected.matches_wire(&ack.instance_token) {
        return Err(SccRefusal::TokenMismatch);
    }
    if ack.loaded_artifact_digest.len() != ARTIFACT_DIGEST_LEN
        || all_zero(&ack.loaded_artifact_digest)
    {
        return Err(SccRefusal::DigestMalformed);
    }
    let rv = ack.release_version.as_bytes();
    if rv.is_empty()
        || rv.len() > MAX_RELEASE_VERSION_BYTES
        || !rv.iter().all(|c| (0x20..=0x7e).contains(c))
    {
        return Err(SccRefusal::ReleaseVersionMalformed);
    }
    if ack.capabilities.len() > MAX_CAPABILITIES
        || !ack.capabilities.iter().all(|c| {
            !c.is_empty()
                && c.len() <= MAX_CAPABILITY_BYTES
                && c.bytes().all(|b| b.is_ascii_graphic())
        })
    {
        return Err(SccRefusal::CapabilitiesMalformed);
    }
    Ok(CheckedHelloAck {
        role,
        kms_admin_v1: ack.capabilities.iter().any(|c| c == CAP_KMS_ADMIN_V1),
        dev_faults_v1: ack.capabilities.iter().any(|c| c == CAP_DEV_FAULTS_V1),
        capability_report_v1: ack
            .capabilities
            .iter()
            .any(|c| c == CAP_CAPABILITY_REPORT_V1),
        ns_metrics_v1: ack.capabilities.iter().any(|c| c == CAP_NS_METRICS_V1),
        handlers: HandlerSet::offered(&ack.capabilities),
    })
}

/// Whether the agent may send `NamespaceMetricsQuery` to the role behind `ack` (S4.22 slice 1b, ruling R9): only an lb
/// role that offered exactly [`CAP_NS_METRICS_V1`]. Like [`may_relay_kms_admin`] it takes only a [`CheckedHelloAck`].
#[must_use]
pub fn may_query_ns_metrics(ack: &CheckedHelloAck) -> bool {
    ack.role == Role::Lb && ack.ns_metrics_v1
}

/// Whether the agent may send `ProductDispatch` for `handler` to the role behind `ack` (SEAM-17 §3.2.1): only to the
/// role service that links that handler (CP-018/CP-019 in storage, CP-021 in lb) and only when it offered
/// `mgmt-handler.v1:<role>`. Like [`may_relay_kms_admin`] it takes only a [`CheckedHelloAck`].
#[must_use]
pub fn may_product_dispatch(ack: &CheckedHelloAck, handler: HandlerRole) -> bool {
    ack.role == handler.service() && ack.handlers.contains(handler)
}

/// Whether the agent may relay `KmsAdmin` to the role behind `ack`: only a KMS role that offered exactly
/// [`CAP_KMS_ADMIN_V1`]. Other capability strings are ignored; without it there is no relay. It takes only a
/// [`CheckedHelloAck`], so the role is the one the agent launched, never one the peer merely claimed.
#[must_use]
pub fn may_relay_kms_admin(ack: &CheckedHelloAck) -> bool {
    ack.role == Role::Kms && ack.kms_admin_v1
}

/// The agent's end of one SCC session, one packet per call (SEAM-19 §3.7: one message per `SOCK_SEQPACKET` packet).
/// The agent implements it over its supervisor-socket connection; this crate does no I/O.
pub trait SccTransport {
    /// Sends one packet.
    ///
    /// # Errors
    /// The socket's error.
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()>;
    /// Receives one packet; `Ok(None)` when the role closed the connection.
    ///
    /// # Errors
    /// The socket's error (a timeout included).
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>>;
}

/// Why [`relay_kms_admin`] relayed nothing, or got no answer. Carries no request or token byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayError {
    /// The request does not fit one SCC packet; nothing was sent.
    Oversize,
    /// The role's `HelloAck` failed [`check_hello_ack`]; no `KmsAdmin` was sent.
    Refused(SccRefusal),
    /// The checked role is not a KMS role offering [`CAP_KMS_ADMIN_V1`]; no `KmsAdmin` was sent.
    NotOffered,
    /// The socket failed or timed out, the role closed, or it answered with another message or bytes that do not
    /// decode.
    Unavailable,
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize => f.write_str("the KmsAdmin request does not fit one SCC packet"),
            Self::Refused(r) => write!(f, "the role's HelloAck was refused: {r}"),
            Self::NotOffered => f.write_str("the role did not offer kms-admin.v1"),
            Self::Unavailable => f.write_str("the SCC session failed or got no KmsAdminResult"),
        }
    }
}

impl std::error::Error for RelayError {}

/// The agent's relay of one SEAM-22 §3.19 `KmsAdminRequest` over a fresh SCC session `t` (SEAM-17 §3.21.3): `Hello`,
/// the role's `HelloAck` checked against `token` (the current launch's) with [`check_hello_ack`] as [`Role::Kms`],
/// [`may_relay_kms_admin`], then exactly one `KmsAdmin` carrying `request` unchanged, and the role's
/// `KmsAdminResult.result` returned unchanged. The relay adds no authority: it never decodes `request` or the result,
/// and nv-stx-kms verifies the assertion inside the request itself.
///
/// # Errors
/// [`RelayError`]; every error before the `KmsAdmin` send means nothing of `request` left this process.
pub fn relay_kms_admin<T: SccTransport + ?Sized>(
    t: &mut T,
    token: &InstanceToken,
    request: &[u8],
) -> Result<Vec<u8>, RelayError> {
    // encoded first, so an oversize request is refused before the session opens
    let admin = encode_packet(ScBody::KmsAdmin(KmsAdmin {
        request: request.to_vec(),
    }))
    .map_err(|_| RelayError::Oversize)?;
    let hello = encode_packet(ScBody::Hello(Hello::current())).map_err(|_| RelayError::Oversize)?;
    t.send(&hello).map_err(|_| RelayError::Unavailable)?;
    let ack = match next(t)? {
        ScBody::HelloAck(ack) => ack,
        _ => return Err(RelayError::Unavailable),
    };
    let checked = check_hello_ack(token, Role::Kms, &ack).map_err(RelayError::Refused)?;
    // SEAM-17 OD-MGT-08: KmsAdmin goes only to the KMS role that offered it on this session (§3.21.1)
    if !may_relay_kms_admin(&checked) {
        return Err(RelayError::NotOffered);
    }
    t.send(&admin).map_err(|_| RelayError::Unavailable)?;
    match next(t)? {
        ScBody::KmsAdminResult(r) => Ok(r.result),
        _ => Err(RelayError::Unavailable),
    }
}

/// The next packet of `t`, decoded; a close, a socket error or an undecodable packet is [`RelayError::Unavailable`].
fn next<T: SccTransport + ?Sized>(t: &mut T) -> Result<ScBody, RelayError> {
    let packet = t
        .recv()
        .map_err(|_| RelayError::Unavailable)?
        .ok_or(RelayError::Unavailable)?;
    decode_packet(&packet).map_err(|_| RelayError::Unavailable)
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0)
}
