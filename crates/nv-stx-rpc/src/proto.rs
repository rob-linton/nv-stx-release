//! `nvrpc/1` protobuf bodies (`schemas/rpc/v1/envelope.proto`, SEAM-08 0.2 §3.6; 0.5 adds the §3.4 request envelope
//! and, in [`exec`], `schemas/rpc/v1/exec.proto`; `InstanceRef` is `common.proto`'s, unchanged).
//!
//! [DESIGN] interim: written by hand from the `.proto` file until an `xtask codegen` generator is registered (SEAM-01
//! §3.17; SEAM-08 §3.2 names `src/generated/`). The golden fixtures in `schemas/rpc/v1/fixtures/hello.v1/`, written by
//! an independent encoder, hold this file to the schema field by field. A decoded message is never re-encoded and
//! forwarded (§5: prost drops unknown fields).

use crate::features;

/// `FeatureSet`: bit n of `lo` is feature n, bit n of `hi` is feature 64 + n.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct FeatureSet {
    /// Bits 0-63.
    #[prost(fixed64, tag = "1")]
    pub lo: u64,
    /// Bits 64-127.
    #[prost(fixed64, tag = "2")]
    pub hi: u64,
}

impl From<features::FeatureSet> for FeatureSet {
    fn from(s: features::FeatureSet) -> FeatureSet {
        let b = s.to_bits();
        FeatureSet {
            lo: u64::try_from(b & u128::from(u64::MAX)).unwrap_or(u64::MAX),
            hi: u64::try_from(b.checked_shr(64).unwrap_or(0)).unwrap_or(u64::MAX),
        }
    }
}

impl From<FeatureSet> for features::FeatureSet {
    fn from(s: FeatureSet) -> features::FeatureSet {
        features::FeatureSet::from_bits(
            u128::from(s.hi).checked_shl(64).unwrap_or(0) | u128::from(s.lo),
        )
    }
}

/// SEAM-11 instance reference.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct InstanceRef {
    /// 16-byte SEAM-02 `InstanceId`.
    #[prost(bytes = "vec", tag = "1")]
    pub instance_id: Vec<u8>,
    /// `InstanceGeneration`, never 0.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
}

/// SEAM-02 `ServiceInstanceRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceInstanceRef {
    /// 16-byte `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// SEAM-02 `ServiceRole` code.
    #[prost(uint32, tag = "2")]
    pub role: u32,
}

/// SEAM-02 §3.13 `AdmissionRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AdmissionRef {
    /// 16-byte `AdmissionId`.
    #[prost(bytes = "vec", tag = "1")]
    pub admission_id: Vec<u8>,
    /// `AdmissionGeneration`, never 0.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// The admitted service instance.
    #[prost(message, optional, tag = "3")]
    pub service: Option<ServiceInstanceRef>,
}

/// SEAM-11 topology (informational).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Topology {
    /// SEAM-02 `SiteName`.
    #[prost(string, tag = "1")]
    pub site: String,
    /// SEAM-02 `RackName`.
    #[prost(string, tag = "2")]
    pub rack: String,
    /// SEAM-02 `ServerName`.
    #[prost(string, tag = "3")]
    pub server: String,
    /// `TopologyGeneration`, never 0.
    #[prost(uint64, tag = "4")]
    pub topology_generation: u64,
}

/// `HELLO` (0x01).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Hello {
    /// u16 range.
    #[prost(uint32, tag = "1")]
    pub protocol_major_min: u32,
    /// u16 range.
    #[prost(uint32, tag = "2")]
    pub protocol_major_max: u32,
    /// u16 range.
    #[prost(uint32, tag = "3")]
    pub protocol_minor: u32,
    /// 32-byte SHA-256.
    #[prost(bytes = "vec", tag = "4")]
    pub schema_bundle_digest: Vec<u8>,
    /// Supported features.
    #[prost(message, optional, tag = "5")]
    pub features_supported: Option<FeatureSet>,
    /// Required features.
    #[prost(message, optional, tag = "6")]
    pub features_required: Option<FeatureSet>,
    /// SEAM-02 `ServiceRole` code, 2 or 3.
    #[prost(uint32, tag = "7")]
    pub role: u32,
    /// The sender's instance.
    #[prost(message, optional, tag = "8")]
    pub instance: Option<InstanceRef>,
    /// The sender's topology.
    #[prost(message, optional, tag = "9")]
    pub topology: Option<Topology>,
    /// SEAM-13 COSE_Sign1 admission decision, 1-4096 bytes.
    #[prost(bytes = "vec", tag = "10")]
    pub admission_result: Vec<u8>,
    /// Names the decision in `admission_result`.
    #[prost(message, optional, tag = "11")]
    pub admission_ref: Option<AdmissionRef>,
    /// u64 snapshot counter, never 0.
    #[prost(uint64, tag = "12")]
    pub authorized_namespaces_generation: u64,
    /// Never 0.
    #[prost(uint32, tag = "13")]
    pub max_frame_body: u32,
    /// Never 0.
    #[prost(uint32, tag = "14")]
    pub max_streams: u32,
    /// Never 0.
    #[prost(uint32, tag = "15")]
    pub initial_event_credits: u32,
    /// SEAM-09 `TransportKind` codes.
    #[prost(uint32, repeated, tag = "16")]
    pub payload_transports: Vec<u32>,
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "17")]
    pub nonce: Vec<u8>,
    /// SEAM-13 §3.14 proof of possession.
    #[prost(bytes = "vec", tag = "18")]
    pub channel_binding_proof: Vec<u8>,
    /// SEAM-02 `TrustBundleGeneration`, never 0.
    #[prost(uint64, tag = "19")]
    pub trust_bundle_generation: u64,
    /// DER certificates, Unix-domain sessions only.
    #[prost(bytes = "vec", repeated, tag = "20")]
    pub service_cert_chain: Vec<Vec<u8>>,
    /// Ephemeral public key, Unix-domain sessions only.
    #[prost(bytes = "vec", tag = "21")]
    pub cap_key_share: Vec<u8>,
    /// (D36 (c), feature bit 20) The most windows a single-shot PutObject may post before `Accepted`: a Storage
    /// acceptor's HELLO only, at most [`crate::hello::MAX_EARLY_WINDOWS`]; 0 = none.
    #[prost(uint32, tag = "22")]
    pub max_early_windows: u32,
}

/// `HELLO_ACK` (0x02). `Debug` is written by hand: `permit_key` is a secret (SEAM-08 0.6 §3.6 rule 14).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct HelloAck {
    /// The acceptor's own HELLO fields.
    #[prost(message, optional, tag = "1")]
    pub hello: Option<Hello>,
    /// Never 0.
    #[prost(uint32, tag = "2")]
    pub cap_key_id: u32,
    /// 0.6: names the session's permit key (16 bytes; Storage acceptor to Lb initiator only).
    #[prost(bytes = "vec", tag = "3")]
    pub permit_key_ref: Vec<u8>,
    /// 0.6: the session's permit key, 32 bytes since 0.8. Secret. An acceptor writes it with
    /// `PermitKey::write_to_ack`.
    #[prost(bytes = "vec", tag = "4")]
    pub permit_key: Vec<u8>,
    /// 0.6: the session epoch, never 0 on the Storage-to-Lb pairing.
    #[prost(uint64, tag = "5")]
    pub permit_key_generation: u64,
}

impl core::fmt::Debug for HelloAck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-08 OD-RPC-08: the permit key is a secret; only its length is shown
        f.debug_struct("HelloAck")
            .field("hello", &self.hello)
            .field("cap_key_id", &self.cap_key_id)
            .field("permit_key_ref", &self.permit_key_ref)
            .field("permit_key_len", &self.permit_key.len())
            .field("permit_key_generation", &self.permit_key_generation)
            .finish()
    }
}

impl HelloAck {
    /// Wipes the permit key this ack may carry (`permit_key`); every other field is left as is.
    pub fn wipe_secrets(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.permit_key);
    }
}

// SEAM-08 OD-RPC-08: the permit key is zeroized when dropped (§3.6 rule 14), on every path: a decoded ack dropped
// before validation, a clone, and every error return.
impl Drop for HelloAck {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

/// `HELLO_FINISH` (0x03; 0.9, §3.6 rule 15): the initiator's SEAM-13 §3.14 channel-binding proof, sent after it has
/// verified the HELLO_ACK. `Debug` shows only the proof's length, like `Hello`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct HelloFinish {
    /// DER ECDSA-P256-SHA256 over `transcript_v1` (`signer_side` 1), 1-72 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub channel_binding_proof: Vec<u8>,
}

impl core::fmt::Debug for HelloFinish {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelloFinish")
            .field(
                "channel_binding_proof_len",
                &self.channel_binding_proof.len(),
            )
            .finish()
    }
}

/// `GOAWAY` (0x40).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct GoAway {
    /// Highest receiver-opened stream the sender accepted; 0 = none.
    #[prost(uint64, tag = "1")]
    pub last_accepted_stream: u64,
    /// `GoAwayReason` code; 0 invalid.
    #[prost(uint32, tag = "2")]
    pub reason: u32,
    /// The sender's drain budget.
    #[prost(uint32, tag = "3")]
    pub drain_budget_ms: u32,
}

/// `PING` (0x30) and `PONG` (0x31).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Ping {
    /// Echoed by the PONG.
    #[prost(fixed64, tag = "1")]
    pub nonce: u64,
}

/// `STREAM_CREDIT` (0x21).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Credit {
    /// Control-event credits returned, at least 1.
    #[prost(uint32, tag = "1")]
    pub events: u32,
}

/// `SESSION_ERROR` (0x41): the sender then closes (SEAM-08 0.4).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SessionError {
    /// `RpcStatus` (§6.1); never `OK`.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// SEAM-20 `ErrorStatus`; required and authoritative.
    #[prost(message, optional, tag = "2")]
    pub error: Option<errors::ErrorStatus>,
}

/// §3.5 request identity (SEAM-08 0.5).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RequestIds {
    /// 16-byte SEAM-02 `RequestId`.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// `RouteAttemptId`, never 0.
    #[prost(uint32, tag = "2")]
    pub route_attempt: u32,
    /// Exactly 1 for lb to storage.
    #[prost(uint32, tag = "3")]
    pub delegation_depth: u32,
    /// 16-byte `CommitId`: absent on `Dispatch`, set on `Reconcile`.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
}

/// §3.4 envelope scope (SEAM-08 0.5).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EnvelopeScope {
    /// 16-byte `TenantId`.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant: Vec<u8>,
    /// 16-byte `NamespaceId`.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace: Vec<u8>,
    /// 16-byte `NamespaceProfileId`.
    #[prost(bytes = "vec", tag = "3")]
    pub profile_id: Vec<u8>,
    /// `ProfileVersion`, never 0.
    #[prost(uint64, tag = "4")]
    pub profile_version: u64,
    /// `PolicyGeneration`, never 0.
    #[prost(uint64, tag = "5")]
    pub policy_generation: u64,
    /// `NamespaceEpoch`, never 0.
    #[prost(uint64, tag = "6")]
    pub namespace_epoch: u64,
    /// `StorageFormatVersion` (u16), never 0.
    #[prost(uint32, tag = "7")]
    pub storage_format_version: u32,
}

/// The `REQUEST` (0x10) body (§3.4, SEAM-08 0.5).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Envelope {
    /// `Service` code.
    #[prost(uint32, tag = "1")]
    pub service: u32,
    /// Method within the service.
    #[prost(uint32, tag = "2")]
    pub method: u32,
    /// Features this message relies on.
    #[prost(message, optional, tag = "3")]
    pub required: Option<FeatureSet>,
    /// Request identity.
    #[prost(message, optional, tag = "4")]
    pub ids: Option<RequestIds>,
    /// The stream's namespace scope.
    #[prost(message, optional, tag = "5")]
    pub scope: Option<EnvelopeScope>,
    /// Remaining budget in milliseconds, never 0.
    #[prost(uint32, tag = "6")]
    pub budget_ms: u32,
    /// SEAM-18 binary `TraceContext` v1, 32 bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub trace: Vec<u8>,
    /// `ConfigGeneration`, never 0.
    #[prost(uint64, tag = "8")]
    pub config_generation: u64,
    /// Reserved `ExtensionContext`; empty in baseline.
    #[prost(bytes = "vec", tag = "15")]
    pub ext: Vec<u8>,
    /// The request body.
    #[prost(
        oneof = "envelope::Body",
        tags = "16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34"
    )]
    pub body: Option<envelope::Body>,
}

/// `Envelope` bodies.
pub mod envelope {
    /// An `Envelope` body.
    // A wire mirror, decoded once per request into a value that lives for the request: `Dispatch` is large by design
    // (the full delegated operation), and boxing it would only add an allocation on the hot path.
    #[allow(clippy::large_enum_variant)]
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    #[prost(skip_debug)]
    pub enum Body {
        /// EXEC 1.
        #[prost(message, tag = "16")]
        ReserveCredits(super::exec::ReserveCredits),
        /// EXEC 2.
        #[prost(message, tag = "17")]
        ReleaseCredits(super::exec::ReleaseCredits),
        /// EXEC 3.
        #[prost(message, tag = "18")]
        Dispatch(super::exec::Dispatch),
        /// EXEC 4.
        #[prost(message, tag = "19")]
        Reconcile(super::exec::Reconcile),
        /// META 1 (0.7): `nvstx.md.lb.v1.ResolveReadRequest`, its encoded bytes (wire-identical to the message).
        #[prost(bytes = "vec", tag = "20")]
        ResolveRead(Vec<u8>),
        /// META 4 (0.7): `nvstx.md.lb.v1.LookupCredentialRequest`, encoded.
        #[prost(bytes = "vec", tag = "21")]
        LookupCredential(Vec<u8>),
        /// META 8 (0.7): `nvstx.md.lb.v1.ReadPolicyStateRequest`, encoded.
        #[prost(bytes = "vec", tag = "22")]
        ReadPolicyState(Vec<u8>),
        /// META 10 (XO ruling R1, 6 November 2026): `nvstx.md.lb.v1.ListObjectsRequest`, encoded.
        #[prost(bytes = "vec", tag = "23")]
        ListObjects(Vec<u8>),
        /// META 11: `nvstx.md.lb.v1.ListBucketsRequest`, encoded.
        #[prost(bytes = "vec", tag = "24")]
        ListBuckets(Vec<u8>),
        /// META 12 (pilot multipart listing): `nvstx.md.lb.v1.ListUploadsRequest`, encoded. Tag 24 is main's META 11
        /// `ListBuckets` (#777).
        #[prost(bytes = "vec", tag = "25")]
        ListUploads(Vec<u8>),
        /// META 13 (pilot multipart listing): `nvstx.md.lb.v1.ListPartsRequest`, encoded.
        #[prost(bytes = "vec", tag = "26")]
        ListParts(Vec<u8>),
        /// EXEC 5 (operator q44 R-E, feature bit 19).
        #[prost(message, tag = "27")]
        BindRelayPool(super::exec::BindRelayPool),
        /// META 7 (S4.20 slice 1; feature bit 14 `meta.meter-checkpoint`): `nvstx.md.lb.v1.AppendMeterCheckpointRequest`,
        /// encoded; one frame (OD-RPC-19 (a)).
        #[prost(bytes = "vec", tag = "28")]
        AppendMeterCheckpoint(Vec<u8>),
        /// META 14 (S6.23 M5a, bed only): the ClusterMembership `0x22` key the lb reads (`nv_stx_metadata::records::
        /// cluster_membership::cluster_membership_key`), its bytes.
        #[prost(bytes = "vec", tag = "29")]
        ReadClusterMembership(Vec<u8>),
        /// META 15 (S4.21 5b-2; feature bit 14 `meta.meter-checkpoint`): `nvstx.md.lb.v1.OwnMeterProducerRequest`,
        /// encoded (the empty message, zero bytes); its envelope carries no `EnvelopeScope`.
        #[prost(bytes = "vec", tag = "30")]
        OwnMeterProducer(Vec<u8>),
        /// PEER 1 (S4.32 S2, `peer.proto`): stage records into the target's own allocation.
        #[prost(message, tag = "31")]
        StageProtected(super::peer::StageProtected),
        /// PEER 3 (S4.32 S2).
        #[prost(message, tag = "32")]
        AbandonStage(super::peer::AbandonStage),
        /// PEER 4 (S4.32 S2).
        #[prost(message, tag = "33")]
        StageStatus(super::peer::StageStatus),
        /// PEER 2 (S4.32 S2f): return the stored encoded bytes of named records.
        #[prost(message, tag = "34")]
        FetchSource(super::peer::FetchSource),
    }

    impl core::fmt::Debug for Body {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            // META bodies are SEAM-03's encodings: shown by length only (SEAM-08 0.7 §3.28)
            match self {
                Body::ReserveCredits(b) => f.debug_tuple("ReserveCredits").field(b).finish(),
                Body::ReleaseCredits(b) => f.debug_tuple("ReleaseCredits").field(b).finish(),
                Body::Dispatch(b) => f.debug_tuple("Dispatch").field(b).finish(),
                Body::Reconcile(b) => f.debug_tuple("Reconcile").field(b).finish(),
                Body::ResolveRead(b) => write!(f, "ResolveRead({} bytes)", b.len()),
                Body::LookupCredential(b) => write!(f, "LookupCredential({} bytes)", b.len()),
                Body::ReadPolicyState(b) => write!(f, "ReadPolicyState({} bytes)", b.len()),
                Body::ListObjects(b) => write!(f, "ListObjects({} bytes)", b.len()),
                Body::ListBuckets(b) => write!(f, "ListBuckets({} bytes)", b.len()),
                Body::ListUploads(b) => write!(f, "ListUploads({} bytes)", b.len()),
                Body::ListParts(b) => write!(f, "ListParts({} bytes)", b.len()),
                Body::BindRelayPool(b) => f.debug_tuple("BindRelayPool").field(b).finish(),
                Body::AppendMeterCheckpoint(b) => {
                    write!(f, "AppendMeterCheckpoint({} bytes)", b.len())
                }
                Body::ReadClusterMembership(b) => {
                    write!(f, "ReadClusterMembership({} bytes)", b.len())
                }
                Body::OwnMeterProducer(b) => write!(f, "OwnMeterProducer({} bytes)", b.len()),
                // tenant payload is shown by size only, never its bytes; the capability by length
                Body::StageProtected(b) => write!(
                    f,
                    "StageProtected({} records, {} payload bytes, capability {} bytes)",
                    b.records.len(),
                    b.records
                        .iter()
                        .fold(0usize, |n, r| n.saturating_add(r.payload.len())),
                    b.capability.len()
                ),
                Body::AbandonStage(b) => f.debug_tuple("AbandonStage").field(b).finish(),
                Body::StageStatus(b) => f.debug_tuple("StageStatus").field(b).finish(),
                Body::FetchSource(b) => write!(
                    f,
                    "FetchSource(purpose {}, {} records, capability {} bytes)",
                    b.purpose,
                    b.records.len(),
                    b.capability.len()
                ),
            }
        }
    }
}

/// The `RESPONSE` (0x11) body (§3.4, SEAM-08 0.5).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ResponseEnvelope {
    /// `RpcStatus` (§6.1).
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// SEAM-20 `ErrorStatus`; required whenever `status` is not OK.
    #[prost(message, optional, tag = "2")]
    pub error: Option<errors::ErrorStatus>,
    /// Features this message relies on.
    #[prost(message, optional, tag = "3")]
    pub required: Option<FeatureSet>,
    /// The result body.
    #[prost(
        oneof = "response_envelope::Body",
        tags = "16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33"
    )]
    pub body: Option<response_envelope::Body>,
}

/// `ResponseEnvelope` bodies.
pub mod response_envelope {
    /// A `ResponseEnvelope` body.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    #[prost(skip_debug)]
    pub enum Body {
        /// EXEC 1.
        #[prost(message, tag = "16")]
        CreditGrant(super::exec::CreditGrant),
        /// EXEC 3, terminal.
        #[prost(message, tag = "17")]
        Completed(super::exec::Completed),
        /// EXEC 4.
        #[prost(message, tag = "18")]
        ReconcileResult(super::exec::ReconcileResult),
        /// META 1 (0.7): `nvstx.md.lb.v1.LbReadPlan`, encoded.
        #[prost(bytes = "vec", tag = "19")]
        LbReadPlan(Vec<u8>),
        /// META 4 (0.7): `nvstx.md.lb.v1.CredentialAnswer`, encoded. It holds the scoped signing key: never logged.
        #[prost(bytes = "vec", tag = "20")]
        CredentialAnswer(Vec<u8>),
        /// META 8 (0.7): `nvstx.md.lb.v1.PolicyStateAnswer`, encoded.
        #[prost(bytes = "vec", tag = "21")]
        PolicyStateAnswer(Vec<u8>),
        /// META 10 (XO ruling R1, 6 November 2026): `nvstx.md.lb.v1.ListObjectsAnswer`, encoded.
        #[prost(bytes = "vec", tag = "22")]
        ListObjectsAnswer(Vec<u8>),
        /// META 11: `nvstx.md.lb.v1.ListBucketsAnswer`, encoded.
        #[prost(bytes = "vec", tag = "23")]
        ListBucketsAnswer(Vec<u8>),
        /// META 12 (pilot multipart listing): `nvstx.md.lb.v1.ListUploadsAnswer`, encoded. Tag 23 is main's META 11
        /// `ListBucketsAnswer` (#777).
        #[prost(bytes = "vec", tag = "24")]
        ListUploadsAnswer(Vec<u8>),
        /// META 13 (pilot multipart listing): `nvstx.md.lb.v1.ListPartsAnswer`, encoded.
        #[prost(bytes = "vec", tag = "25")]
        ListPartsAnswer(Vec<u8>),
        /// META 7 (S4.20 slice 1; feature bit 14): `nvstx.md.lb.v1.AppendMeterCheckpointAnswer`, encoded.
        #[prost(bytes = "vec", tag = "26")]
        AppendMeterCheckpointAnswer(Vec<u8>),
        /// META 14 (S6.23 M5a, bed only): the stored ClusterMembership `0x22` value (SEAM-03's §3.5 header and body,
        /// `encode_cluster_membership`); empty when no record exists.
        #[prost(bytes = "vec", tag = "27")]
        ClusterMembership(Vec<u8>),
        /// META 15 (S4.21 5b-2; feature bit 14): `nvstx.md.lb.v1.OwnMeterProducerAnswer`, encoded.
        #[prost(bytes = "vec", tag = "28")]
        OwnMeterProducerAnswer(Vec<u8>),
        /// PEER 1 (S4.32 S2): the terminal answer, after the target's fdatasync.
        #[prost(message, tag = "29")]
        StageReceipt(super::peer::StageReceipt),
        /// PEER 3 (S4.32 S2).
        #[prost(message, tag = "30")]
        StageAbandoned(super::peer::StageAbandoned),
        /// PEER 4 (S4.32 S2).
        #[prost(message, tag = "31")]
        StageStatusAnswer(super::peer::StageStatusAnswer),
        /// PEER 1 windowed (S4.32 S2b): not terminal; the windows, then the `StageReceipt`, follow on the stream.
        #[prost(message, tag = "32")]
        StageAccepted(super::peer::StageAccepted),
        /// PEER 2 (S4.32 S2f): not terminal; the windows, then the holder's `StreamEnd`, follow on the stream.
        #[prost(message, tag = "33")]
        FetchAccepted(super::peer::FetchAccepted),
    }

    impl core::fmt::Debug for Body {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            // SEAM-08 INV-RPC-19: META results are shown by length only; CredentialAnswer carries a signing key
            match self {
                Body::CreditGrant(b) => f.debug_tuple("CreditGrant").field(b).finish(),
                Body::Completed(b) => f.debug_tuple("Completed").field(b).finish(),
                Body::ReconcileResult(b) => f.debug_tuple("ReconcileResult").field(b).finish(),
                Body::LbReadPlan(b) => write!(f, "LbReadPlan({} bytes)", b.len()),
                Body::CredentialAnswer(b) => write!(f, "CredentialAnswer({} bytes)", b.len()),
                Body::PolicyStateAnswer(b) => write!(f, "PolicyStateAnswer({} bytes)", b.len()),
                Body::ListObjectsAnswer(b) => write!(f, "ListObjectsAnswer({} bytes)", b.len()),
                Body::ListBucketsAnswer(b) => write!(f, "ListBucketsAnswer({} bytes)", b.len()),
                Body::ListUploadsAnswer(b) => write!(f, "ListUploadsAnswer({} bytes)", b.len()),
                Body::ListPartsAnswer(b) => write!(f, "ListPartsAnswer({} bytes)", b.len()),
                Body::AppendMeterCheckpointAnswer(b) => {
                    write!(f, "AppendMeterCheckpointAnswer({} bytes)", b.len())
                }
                Body::ClusterMembership(b) => write!(f, "ClusterMembership({} bytes)", b.len()),
                Body::OwnMeterProducerAnswer(b) => {
                    write!(f, "OwnMeterProducerAnswer({} bytes)", b.len())
                }
                Body::StageReceipt(b) => write!(f, "StageReceipt({} receipts)", b.receipts.len()),
                Body::StageAbandoned(b) => f.debug_tuple("StageAbandoned").field(b).finish(),
                Body::StageStatusAnswer(b) => {
                    write!(f, "StageStatusAnswer({} stages)", b.stages.len())
                }
                Body::StageAccepted(b) => write!(f, "StageAccepted({} windows)", b.windows.len()),
                Body::FetchAccepted(b) => write!(f, "FetchAccepted({} records)", b.records.len()),
            }
        }
    }

    // SEAM-08 INV-RPC-19: a CredentialAnswer holds the scoped signing key, so every copy of it in this body is wiped
    // when it is dropped. That covers a decoded response dropped without `meta::take_response_body`, a clone of it
    // (which is itself a Body), a body put back after a mismatch, and every error path.
    impl Body {
        /// Wipes the secret this body may hold (a `CredentialAnswer`'s bytes); every other member is left as is.
        pub fn wipe_secrets(&mut self) {
            if let Body::CredentialAnswer(b) = self {
                zeroize::Zeroize::zeroize(b);
            }
        }
    }

    impl Drop for Body {
        fn drop(&mut self) {
            self.wipe_secrets();
        }
    }
}

pub mod exec;
pub mod peer;

/// The prost mirror of `schemas/errors/error-status.v1.proto` (package `nvstx.errors.v1`, SEAM-20 0.14), with the
/// conversions to and from the dependency-free model `nv_stx_errors::map::rpc`, which owns the decoding rules.
pub mod errors {
    use nv_stx_errors::map::rpc as model;

    /// `ErrorStatus`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ErrorStatus {
        /// `ErrorCode`; 0 invalid.
        #[prost(fixed32, tag = "1")]
        pub code: u32,
        /// `ErrorKind` wire value.
        #[prost(uint32, tag = "2")]
        pub kind: u32,
        /// `RetryClass` wire value.
        #[prost(uint32, tag = "3")]
        pub retry: u32,
        /// `Effect` wire value.
        #[prost(uint32, tag = "4")]
        pub effect: u32,
        /// `GuardId`.
        #[prost(string, tag = "5")]
        pub guard: String,
        /// Retry-after hint in milliseconds; 0 = none.
        #[prost(uint32, tag = "6")]
        pub retry_after_ms: u32,
        /// The reconcile identity.
        #[prost(message, optional, tag = "7")]
        pub reconcile: Option<ReconcileRef>,
        /// Detail params.
        #[prost(message, repeated, tag = "8")]
        pub params: Vec<DetailParam>,
        /// Partial-outcome summary.
        #[prost(message, optional, tag = "9")]
        pub partial: Option<PartialSummary>,
        /// Origin (operator audience).
        #[prost(string, tag = "10")]
        pub origin: String,
        /// Registry message ID.
        #[prost(string, tag = "11")]
        pub message_id: String,
        /// Vendor detail (operator audience).
        #[prost(bytes = "vec", tag = "12")]
        pub vendor: Vec<u8>,
    }

    /// `DetailParam`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct DetailParam {
        /// Registered detail key.
        #[prost(string, tag = "1")]
        pub key: String,
        /// The value.
        #[prost(oneof = "Value", tags = "2, 3, 4, 5")]
        pub value: Option<Value>,
        /// Owner scope of an `OwnScope` param.
        #[prost(bytes = "vec", tag = "6")]
        pub owner_scope: Vec<u8>,
    }

    /// The `DetailParam.value` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Value {
        /// `uint64`.
        #[prost(uint64, tag = "2")]
        U(u64),
        /// `sint64`.
        #[prost(sint64, tag = "3")]
        I(i64),
        /// `string`.
        #[prost(string, tag = "4")]
        S(String),
        /// `bytes`.
        #[prost(bytes, tag = "5")]
        Id(Vec<u8>),
    }

    /// `ReconcileRef`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ReconcileRef {
        /// 1 Commit … 9 Checkpoint.
        #[prost(uint32, tag = "1")]
        pub kind: u32,
        /// The ID or fingerprint.
        #[prost(bytes = "vec", tag = "2")]
        pub id: Vec<u8>,
        /// Upload part or VendorTask owner.
        #[prost(uint32, tag = "3")]
        pub part: u32,
        /// ChannelOperation artifact digest.
        #[prost(bytes = "vec", tag = "4")]
        pub digest: Vec<u8>,
        /// Job attempt.
        #[prost(uint32, tag = "5")]
        pub attempt: u32,
    }

    /// `PartialSummary`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct PartialSummary {
        /// Items in total.
        #[prost(uint64, tag = "1")]
        pub total: u64,
        /// Succeeded.
        #[prost(uint64, tag = "2")]
        pub succeeded: u64,
        /// Failed.
        #[prost(uint64, tag = "3")]
        pub failed: u64,
        /// Indeterminate.
        #[prost(uint64, tag = "4")]
        pub indeterminate: u64,
        /// Skipped.
        #[prost(uint64, tag = "5")]
        pub skipped: u64,
        /// Cancelled.
        #[prost(uint64, tag = "6")]
        pub cancelled: u64,
        /// Cursor over the item results.
        #[prost(bytes = "vec", tag = "7")]
        pub items_cursor: Vec<u8>,
    }

    impl From<ErrorStatus> for model::ErrorStatus {
        fn from(m: ErrorStatus) -> Self {
            model::ErrorStatus {
                code: m.code,
                kind: m.kind,
                retry: m.retry,
                effect: m.effect,
                guard: m.guard,
                retry_after_ms: m.retry_after_ms,
                reconcile: m.reconcile.map(|r| model::WireReconcile {
                    kind: r.kind,
                    id: r.id,
                    part: r.part,
                    digest: r.digest,
                    attempt: r.attempt,
                }),
                params: m
                    .params
                    .into_iter()
                    .map(|p| model::WireParam {
                        key: p.key,
                        value: p.value.map(|v| match v {
                            Value::U(x) => model::WireValue::U(x),
                            Value::I(x) => model::WireValue::I(x),
                            Value::S(x) => model::WireValue::S(x),
                            Value::Id(x) => model::WireValue::Id(x),
                        }),
                        owner_scope: p.owner_scope,
                    })
                    .collect(),
                partial: m.partial.map(|p| model::WirePartial {
                    total: p.total,
                    succeeded: p.succeeded,
                    failed: p.failed,
                    indeterminate: p.indeterminate,
                    skipped: p.skipped,
                    cancelled: p.cancelled,
                    items_cursor: p.items_cursor,
                }),
                origin: m.origin,
                message_id: m.message_id,
                vendor: m.vendor,
            }
        }
    }

    impl From<model::ErrorStatus> for ErrorStatus {
        fn from(m: model::ErrorStatus) -> Self {
            ErrorStatus {
                code: m.code,
                kind: m.kind,
                retry: m.retry,
                effect: m.effect,
                guard: m.guard,
                retry_after_ms: m.retry_after_ms,
                reconcile: m.reconcile.map(|r| ReconcileRef {
                    kind: r.kind,
                    id: r.id,
                    part: r.part,
                    digest: r.digest,
                    attempt: r.attempt,
                }),
                params: m
                    .params
                    .into_iter()
                    .map(|p| DetailParam {
                        key: p.key,
                        value: p.value.map(|v| match v {
                            model::WireValue::U(x) => Value::U(x),
                            model::WireValue::I(x) => Value::I(x),
                            model::WireValue::S(x) => Value::S(x),
                            model::WireValue::Id(x) => Value::Id(x),
                        }),
                        owner_scope: p.owner_scope,
                    })
                    .collect(),
                partial: m.partial.map(|p| PartialSummary {
                    total: p.total,
                    succeeded: p.succeeded,
                    failed: p.failed,
                    indeterminate: p.indeterminate,
                    skipped: p.skipped,
                    cancelled: p.cancelled,
                    items_cursor: p.items_cursor,
                }),
                origin: m.origin,
                message_id: m.message_id,
                vendor: m.vendor,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn feature_set_round_trips_through_the_wire_form() {
        for bits in [
            0u128,
            1,
            1 << 16,
            1 << 63,
            1 << 64,
            1 << 127,
            u128::MAX,
            0x1_0000_0000_0000_0001_FFFF,
        ] {
            let w = FeatureSet::from(features::FeatureSet::from_bits(bits));
            assert_eq!(features::FeatureSet::from(w).to_bits(), bits, "{bits:#x}");
        }
        let w = FeatureSet::from(features::FeatureSet::from_bits(1 | 1 << 64));
        assert_eq!((w.lo, w.hi), (1, 1), "bit 0 in lo, bit 64 in hi");
    }
}
