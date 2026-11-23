//! `nvwk/1` protobuf bodies, broker side (`schemas/rpc/ext-worker/v1/{worker,hook}.proto`, SEAM-16 0.3).
//!
//! [DESIGN] interim: written by hand from the `.proto` files until an `xtask codegen` generator is registered
//! (SEAM-01 §3.17; SEAM-16 §3.12.1 names `prost` generation). The worker keeps an identical copy in
//! `nv-stx-plugin-sdk-rt::proto` (the SDK depends on no internal crate). Both are held to the `.proto` by the golden
//! fixtures in `schemas/rpc/fixtures/ext-worker/messages.v1/`, and a test checks that the two copies are identical
//! from line 8 down.
use std::collections::BTreeMap;

/// One `extensions` entry (INV-EXT-75).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Extension {
    /// An unknown critical entry is a protocol violation.
    #[prost(bool, tag = "1")]
    pub critical: bool,
    /// Opaque value.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// `0x03 LAUNCH`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Launch {
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub spawn_nonce: Vec<u8>,
    /// 32 bytes, the supervisor's measurement.
    #[prost(bytes = "vec", tag = "2")]
    pub release_digest: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x01 HELLO`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Hello {
    /// SDK version.
    #[prost(string, tag = "1")]
    pub sdk_version: String,
    /// Lowest RPC version (u16 range).
    #[prost(uint32, tag = "2")]
    pub rpc_min: u32,
    /// Highest RPC version (u16 range).
    #[prost(uint32, tag = "3")]
    pub rpc_max: u32,
    /// Echo of `LAUNCH.release_digest`.
    #[prost(bytes = "vec", tag = "4")]
    pub release_digest: Vec<u8>,
    /// Entry name.
    #[prost(string, tag = "5")]
    pub entry: String,
    /// Offered feature bits.
    #[prost(uint64, tag = "6")]
    pub features: u64,
    /// Required feature bits (subset of `features`).
    #[prost(uint64, tag = "7")]
    pub features_required: u64,
    /// Echo of `LAUNCH.spawn_nonce`.
    #[prost(bytes = "vec", tag = "8")]
    pub spawn_nonce: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// Session limits in `HELLO_ACK`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SessionLimits {
    /// Control body bound.
    #[prost(uint32, tag = "1")]
    pub max_control_body: u32,
    /// `DATA` frame bound.
    #[prost(uint32, tag = "2")]
    pub max_data_frame: u32,
    /// Invocations in flight.
    #[prost(uint32, tag = "3")]
    pub max_inflight_invocations: u32,
    /// Host calls in flight.
    #[prost(uint32, tag = "4")]
    pub max_inflight_host_calls: u32,
}

/// `0x02 HELLO_ACK`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HelloAck {
    /// Agreed version.
    #[prost(uint32, tag = "1")]
    pub rpc_version: u32,
    /// Agreed features.
    #[prost(uint64, tag = "2")]
    pub features: u64,
    /// Limits.
    #[prost(message, optional, tag = "3")]
    pub limits: Option<SessionLimits>,
    /// Worker instance id bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub worker_instance: Vec<u8>,
    /// Digest of the host-call allowlist.
    #[prost(bytes = "vec", tag = "5")]
    pub allowlist_digest: Vec<u8>,
    /// The binding's settings (WP-D2-02 slice 4); the worker refuses a `HELLO_ACK` without it.
    #[prost(message, optional, tag = "6")]
    pub config: Option<BindingConfig>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The binding's validated settings in `HELLO_ACK` (one per worker: it serves one binding generation, INV-EXT-29).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BindingConfig {
    /// The settings as RFC 8785 (JCS) JSON, at most 32 KiB; `{}` for a configless package.
    #[prost(bytes = "vec", tag = "1")]
    pub settings_json: Vec<u8>,
    /// SHA-256 of `settings_json` (32 bytes), the receipts' `config_digest`.
    #[prost(bytes = "vec", tag = "2")]
    pub config_digest: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// Invocation context.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct InvocationContext {
    /// SEAM-02 `InvocationId` bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub invocation_id: Vec<u8>,
    /// §3.9 hook code.
    #[prost(uint32, tag = "2")]
    pub hook: u32,
    /// SEAM-02 `BindingSetGeneration`.
    #[prost(uint64, tag = "3")]
    pub binding_set_generation: u64,
    /// Deadline in milliseconds.
    #[prost(uint32, tag = "4")]
    pub deadline_ms: u32,
    /// Empty or exactly 16 bytes: the SEAM-20 `ReconcileRef` ID bytes of the gated operation (WP-D2-02 slice 5); a
    /// reconcile key, never a deduplication key.
    #[prost(bytes = "vec", tag = "6")]
    pub correlation: Vec<u8>,
}

/// Read-only request metadata.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MetadataInput {
    /// User metadata.
    #[prost(btree_map = "string, string", tag = "1")]
    pub user_metadata: BTreeMap<String, String>,
    /// Content type.
    #[prost(string, tag = "2")]
    pub content_type: String,
}

/// What an `object.committed` observer sees of a committed PutObject.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CommittedInput {
    /// Bucket name.
    #[prost(string, tag = "1")]
    pub bucket: String,
    /// Object key.
    #[prost(string, tag = "2")]
    pub key: String,
    /// Object length in bytes.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// Content type.
    #[prost(string, tag = "4")]
    pub content_type: String,
    /// User metadata.
    #[prost(btree_map = "string, string", tag = "5")]
    pub user_metadata: BTreeMap<String, String>,
    /// S3.2 `describe`: this object's Source handle (a 17-byte `HandleRef`, see [`DescribeArgs`]), or empty when the
    /// invocation may not call `describe`.
    #[prost(bytes = "vec", tag = "6")]
    pub source_handle: Vec<u8>,
    /// S3.4: this delivery's Job handle (a 17-byte `HandleRef` of kind 3, see [`HeartbeatArgs`]), or empty when the
    /// delivery is not a job.
    #[prost(bytes = "vec", tag = "7")]
    pub job_handle: Vec<u8>,
    /// S3.9: the 16-byte `DestinationGrantId` this job's `begin_output` must name, or empty when the delivery has no
    /// Job handle or its lease names no output grant. The broker fills it from the lease; a caller's value is dropped.
    #[prost(bytes = "vec", tag = "8")]
    pub output_grant: Vec<u8>,
    /// S3.9 slice 2: the source version's place in its key's version order (`ObjectVersion.version_seq`, >= 1), or
    /// 0 when unknown.
    #[prost(uint64, tag = "9")]
    pub version_seq: u64,
    /// S3.9 slice 2: the source version's `PublicVersionKind` (1 null, 2 versioned), or 0 when unknown.
    #[prost(uint32, tag = "10")]
    pub version_kind: u32,
}

/// What an `object.pre-publish` gate sees of the exact candidate; no body handle.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CandidateInput {
    /// Bucket name.
    #[prost(string, tag = "1")]
    pub bucket: String,
    /// Object key.
    #[prost(string, tag = "2")]
    pub key: String,
    /// Candidate length in bytes.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// Content type.
    #[prost(string, tag = "4")]
    pub content_type: String,
    /// User metadata.
    #[prost(btree_map = "string, string", tag = "5")]
    pub user_metadata: BTreeMap<String, String>,
    /// S3.2 `describe`: this candidate's Source handle (a 17-byte `HandleRef`, see [`DescribeArgs`]), or empty when the
    /// invocation may not call `describe`.
    #[prost(bytes = "vec", tag = "6")]
    pub source_handle: Vec<u8>,
}

/// The prospective scope the broker derived (`config-callback.proto` `DerivedScope`, SEAM-17 §3.16.7).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DerivedScope {
    /// SEAM-02 `AuthorityScope` ordinal; 0 = not stated.
    #[prost(uint32, tag = "1")]
    pub authority: u32,
    /// 16 bytes or empty.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// 16 bytes or empty.
    #[prost(bytes = "vec", tag = "3")]
    pub namespace_id: Vec<u8>,
    /// 16 bytes or empty.
    #[prost(bytes = "vec", tag = "4")]
    pub bucket_id: Vec<u8>,
}

/// One declared dependency field of the draft and its value as JSON text.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Dependency {
    /// Field ID.
    #[prost(string, tag = "1")]
    pub field_id: String,
    /// The draft value as JSON text.
    #[prost(string, tag = "2")]
    pub value_json: String,
}

/// `ConfigCallbackRequest` (SEAM-17 §3.16.7), carried in `HookInput.config_callback`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConfigCallbackRequest {
    /// [`CallbackKind`].
    #[prost(enumeration = "CallbackKind", tag = "1")]
    pub kind: i32,
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub release_digest: Vec<u8>,
    /// 32 bytes or empty.
    #[prost(bytes = "vec", tag = "3")]
    pub schema_digest: Vec<u8>,
    /// Broker-derived scope.
    #[prost(message, optional, tag = "4")]
    pub scope: Option<DerivedScope>,
    /// Parent-policy generation.
    #[prost(uint64, tag = "5")]
    pub policy_generation: u64,
    /// SEAM-02 `DevelopmentEpoch`; 0 = not stated.
    #[prost(uint64, tag = "6")]
    pub development_epoch: u64,
    /// `OPTIONS`: the field being resolved.
    #[prost(string, tag = "7")]
    pub field_id: String,
    /// Declared dependency fields only.
    #[prost(message, repeated, tag = "8")]
    pub dependencies: Vec<Dependency>,
    /// `VALIDATE`: the full candidate as JSON text.
    #[prost(string, tag = "9")]
    pub candidate_json: String,
    /// Empty = no search.
    #[prost(string, tag = "10")]
    pub search: String,
    /// Empty = first page.
    #[prost(string, tag = "11")]
    pub cursor: String,
    /// 1..200.
    #[prost(uint32, tag = "12")]
    pub page_size: u32,
    /// `VALIDATE`: the candidate's field values, each as JSON text.
    #[prost(message, repeated, tag = "13")]
    pub candidate_values: Vec<Dependency>,
}

/// `CallbackKind` (SEAM-17 §3.16.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CallbackKind {
    /// Unset: refused.
    Unspecified = 0,
    /// `config.validate`.
    Validate = 1,
    /// `config.options`.
    Options = 2,
}

/// One choice: its stable wire value, a label, and whether the caller may choose it now.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct OptionItem {
    /// Stable wire value.
    #[prost(string, tag = "1")]
    pub value: String,
    /// Label.
    #[prost(string, tag = "2")]
    pub label: String,
    /// Whether it may be chosen now.
    #[prost(bool, tag = "3")]
    pub available: bool,
    /// Why not, when unavailable.
    #[prost(string, tag = "4")]
    pub reason: String,
}

/// `Verdict` (`config-callback.proto`): whether a `VALIDATE` answer accepts the candidate; unspecified is never valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum Verdict {
    /// No verdict: refused.
    Unspecified = 0,
    /// The candidate passes; no field errors.
    Valid = 1,
    /// The candidate fails; one or more field errors.
    Invalid = 2,
}

/// One field-scoped finding of a `VALIDATE` answer.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FieldError {
    /// The field the finding is about.
    #[prost(string, tag = "1")]
    pub field_id: String,
    /// The author's code.
    #[prost(string, tag = "2")]
    pub code: String,
    /// What is wrong.
    #[prost(string, tag = "3")]
    pub message: String,
}

/// `ConfigCallbackResponse` (SEAM-17 §3.16.7), carried in `HookResult.config_callback`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConfigCallbackResponse {
    /// `VALIDATE`: the findings, in order.
    #[prost(message, repeated, tag = "1")]
    pub field_errors: Vec<FieldError>,
    /// `VALIDATE`: [`Verdict`].
    #[prost(enumeration = "Verdict", tag = "2")]
    pub verdict: i32,
    /// The page's choices, in order.
    #[prost(message, repeated, tag = "3")]
    pub options: Vec<OptionItem>,
    /// Empty = last page.
    #[prost(string, tag = "4")]
    pub next_cursor: String,
    /// 0 = not stated.
    #[prost(uint64, tag = "5")]
    pub options_revision: u64,
}

/// What a `put.inspect` gate sees of the PUT besides its window bytes (WP-D2-03 task 3, M1 bounded inspection).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct InspectInput {
    /// Bucket name.
    #[prost(string, tag = "1")]
    pub bucket: String,
    /// Object key.
    #[prost(string, tag = "2")]
    pub key: String,
    /// The object's declared length in bytes; the inspected window may cover less.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// Content type.
    #[prost(string, tag = "4")]
    pub content_type: String,
    /// User metadata.
    #[prost(btree_map = "string, string", tag = "5")]
    pub user_metadata: BTreeMap<String, String>,
}

/// What a `multipart.part-ready` gate sees of one UploadPart (WP-D2-03 task 3; M1: no part bytes).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PartInput {
    /// Bucket name.
    #[prost(string, tag = "1")]
    pub bucket: String,
    /// Object key.
    #[prost(string, tag = "2")]
    pub key: String,
    /// The upload's ID text.
    #[prost(string, tag = "3")]
    pub upload_id: String,
    /// The part number, 1..=10000.
    #[prost(uint32, tag = "4")]
    pub part_number: u32,
    /// The part's length in bytes.
    #[prost(uint64, tag = "5")]
    pub size: u64,
}

/// `INVOKE_EVENT` body for `put.inspect`: one window's place in the stream (SEAM-16 §3.11 stream envelope). Its bytes
/// follow on the same stream in `DATA` frames, the last with `END_STREAM`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StreamWindow {
    /// Logical byte offset of the window.
    #[prost(uint64, tag = "1")]
    pub offset: u64,
    /// Window length in bytes.
    #[prost(uint32, tag = "2")]
    pub len: u32,
    /// Whether the window ends the object.
    #[prost(bool, tag = "3")]
    pub eos: bool,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// Hook input.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HookInput {
    /// The input.
    #[prost(oneof = "hook_input::Input", tags = "1, 2, 3, 4, 5, 6")]
    pub input: Option<hook_input::Input>,
}

/// `HookInput` oneof.
pub mod hook_input {
    /// Hook input variants.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Input {
        /// Metadata gates.
        #[prost(message, tag = "1")]
        Metadata(super::MetadataInput),
        /// `object.committed` observers.
        #[prost(message, tag = "2")]
        Committed(super::CommittedInput),
        /// `object.pre-publish` gates.
        #[prost(message, tag = "3")]
        Candidate(super::CandidateInput),
        /// `put.inspect` gates; the window follows in `INVOKE_EVENT` and `DATA` frames.
        #[prost(message, tag = "4")]
        Inspect(super::InspectInput),
        /// `multipart.part-ready` gates.
        #[prost(message, tag = "5")]
        Part(super::PartInput),
        /// Configuration callbacks (`config.validate`, `config.options`).
        #[prost(message, tag = "6")]
        ConfigCallback(super::ConfigCallbackRequest),
    }
}

/// `0x10 INVOKE`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Invoke {
    /// Context.
    #[prost(message, optional, tag = "1")]
    pub context: Option<InvocationContext>,
    /// Input.
    #[prost(message, optional, tag = "2")]
    pub input: Option<HookInput>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// A gate decision.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Decision {
    /// [`decision::Kind`].
    #[prost(enumeration = "decision::Kind", tag = "1")]
    pub kind: i32,
    /// At most 256 bytes.
    #[prost(string, tag = "2")]
    pub reason: String,
    /// A manifest-declared code (V12 syntax, at most 64 bytes) on `DENY`, or empty.
    #[prost(string, tag = "3")]
    pub code: String,
}

/// `Decision` enum.
pub mod decision {
    /// Decision kinds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub enum Kind {
        /// Unset or unknown: indeterminate.
        Unspecified = 0,
        /// No additional veto.
        Continue = 1,
        /// Veto.
        Deny = 2,
        /// Narrow.
        Restrict = 3,
        /// Require a profile.
        RequireProfile = 4,
        /// Cannot decide.
        Indeterminate = 5,
    }
}

/// A typed author error.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WorkerError {
    /// Declared code or empty.
    #[prost(string, tag = "1")]
    pub code: String,
    /// At most 256 bytes.
    #[prost(string, tag = "2")]
    pub detail: String,
}

/// An observer handled the event; never a decision, a grant or a receipt.
#[derive(Clone, Copy, PartialEq, ::prost::Message)]
pub struct Ack {}

/// One proposed custom metadata entry; the name is the author's suffix, never a full header name.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MetadataProposal {
    /// Name suffix.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// `object.pre-publish`: publish, proposing these custom metadata entries (possibly none).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PrePublish {
    /// The proposed entries, in order.
    #[prost(message, repeated, tag = "1")]
    pub metadata: Vec<MetadataProposal>,
}

/// Hook result.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HookResult {
    /// The result.
    #[prost(oneof = "hook_result::Result", tags = "1, 3, 5, 6, 15")]
    pub result: Option<hook_result::Result>,
}

/// `HookResult` oneof.
pub mod hook_result {
    /// Result variants.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Result {
        /// A metadata gate decision.
        #[prost(message, tag = "1")]
        Decision(super::Decision),
        /// An `object.pre-publish` proposal.
        #[prost(message, tag = "3")]
        Prepublish(super::PrePublish),
        /// An observer's acknowledgement.
        #[prost(message, tag = "5")]
        Ack(super::Ack),
        /// A configuration callback's answer.
        #[prost(message, tag = "6")]
        ConfigCallback(super::ConfigCallbackResponse),
        /// A typed author error.
        #[prost(message, tag = "15")]
        Error(super::WorkerError),
    }
}

/// `0x11 INVOKE_RESULT`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct InvokeResult {
    /// The outcome.
    #[prost(message, optional, tag = "1")]
    pub outcome: Option<HookResult>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x20 CANCEL`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Cancel {
    /// Stream to cancel.
    #[prost(uint64, tag = "1")]
    pub stream: u64,
    /// Reason.
    #[prost(string, tag = "2")]
    pub reason: String,
    /// Grace in milliseconds.
    #[prost(uint32, tag = "3")]
    pub grace_ms: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x30 PING` / `0x31 PONG`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Ping {
    /// Echoed nonce.
    #[prost(uint64, tag = "1")]
    pub nonce: u64,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x40 GOAWAY`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GoAway {
    /// Reason.
    #[prost(string, tag = "1")]
    pub reason: String,
    /// Drain time in milliseconds.
    #[prost(uint32, tag = "2")]
    pub drain_ms: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x41 SESSION_ERROR`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SessionError {
    /// An `EXT_*` code name or `protocol_violation`.
    #[prost(string, tag = "1")]
    pub status: String,
    /// At most 256 bytes.
    #[prost(string, tag = "2")]
    pub detail: String,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x18 HOST_CALL`, worker → broker, on a new even stream; it references the invocation in flight.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HostCall {
    /// Equals the in-flight `INVOKE`'s `InvocationContext.invocation_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub invocation_id: Vec<u8>,
    /// SEAM-16 §3.12.4 method ID (u16 range).
    #[prost(uint32, tag = "2")]
    pub method: u32,
    /// The method's argument message, encoded ([`ReadRangeArgs`] for 0x0001, [`DescribeArgs`] for 0x0002,
    /// [`LogRecord`] for 0x000B `log`,
    /// [`StateGetArgs`] for 0x0006,
    /// [`StateCasArgs`] for 0x0007, [`EmitMetricArgs`] for 0x000A, [`HeartbeatArgs`] for 0x0009, [`CheckpointArgs`]
    /// for 0x0008, [`BeginOutputArgs`] for 0x0003, [`WriteOutputArgs`] for 0x0004, [`FinishOutputArgs`] for 0x0005).
    #[prost(bytes = "vec", tag = "3")]
    pub args: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x19 HOST_RESULT`, broker → worker, terminal on the call's stream, except an OK `read_range`'s, which `DATA`
/// frames follow on the same stream up to `END_STREAM` (S3.2).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HostResult {
    /// Empty: OK; otherwise an `EXT_*` code name (as `SessionError.status`).
    #[prost(string, tag = "1")]
    pub status: String,
    /// The method's result message, encoded; empty for `log`, for `emit_metric` and with every error status
    /// ([`StateGetValue`] for 0x0006, [`StateCasValue`] for 0x0007, [`BeginOutputValue`] for 0x0003,
    /// [`WriteOutputValue`] for 0x0004, [`FinishOutputValue`] for 0x0005).
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The arguments of host method 0x0001 `read_range` (S3.2, WP-D2-02; SEAM-16 §3.12.4, capability `source.read`): the
/// invocation's Source handle, the offset (the bytes already read) and the length (at most 1 MiB).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ReadRangeArgs {
    /// A `HandleRef` the broker issued in this invocation.
    #[prost(bytes = "vec", tag = "1")]
    pub source_handle: Vec<u8>,
    /// The bytes already read in this invocation (reads are sequential).
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    /// The most bytes to read, at most 1 MiB.
    #[prost(uint32, tag = "3")]
    pub len: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The value of host method 0x0001 `read_range`: the length the `DATA` frames that follow on the call's stream carry,
/// and whether they end the object.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ReadRangeValue {
    /// The bytes the `DATA` frames carry.
    #[prost(uint32, tag = "1")]
    pub len: u32,
    /// Whether they end the object.
    #[prost(bool, tag = "2")]
    pub eof: bool,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The arguments of host method 0x0002 `describe` (S3.2, WP-D2-02; SEAM-16 §3.12.4, capability `metadata.read`). A
/// `HandleRef` is 17 opaque bytes: kind (1 = source) | slot (u32 BE) | generation (u32 BE) | session tag (u64 BE); it
/// means something only in the session and invocation it was issued for.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DescribeArgs {
    /// A `HandleRef` the broker issued in this invocation.
    #[prost(bytes = "vec", tag = "1")]
    pub source_handle: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The value of host method 0x0002 `describe`: the object the handle was issued for, at most 8 KiB encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PermittedMetadata {
    /// Bucket name.
    #[prost(string, tag = "1")]
    pub bucket: String,
    /// Object key.
    #[prost(string, tag = "2")]
    pub key: String,
    /// Length in bytes.
    #[prost(uint64, tag = "3")]
    pub size: u64,
    /// Content type.
    #[prost(string, tag = "4")]
    pub content_type: String,
    /// User metadata.
    #[prost(btree_map = "string, string", tag = "5")]
    pub user_metadata: BTreeMap<String, String>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The arguments of host method 0x000B `log`: at most 4 KiB encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LogRecord {
    /// 1 error, 2 warn, 3 info, 4 debug; anything else is refused.
    #[prost(uint32, tag = "1")]
    pub level: u32,
    /// At most 1024 bytes, no Unicode Cc character (refused, not stripped).
    #[prost(string, tag = "2")]
    pub message: String,
    /// At most 16 entries; key `[a-z][a-z0-9_]{0,31}`; value at most 256 bytes, no Cc character.
    #[prost(btree_map = "string, string", tag = "3")]
    pub fields: BTreeMap<String, String>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The arguments of host method 0x0006 `state_get` (WP-D2-02 slice 5).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateGetArgs {
    /// The binding key, 1..=256 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The value of host method 0x0006 `state_get`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateGetValue {
    /// `false`: the key is absent, and `version` and `value` are empty.
    #[prost(bool, tag = "1")]
    pub found: bool,
    /// At least 1 when found.
    #[prost(uint64, tag = "2")]
    pub version: u64,
    /// At most 61,440 bytes (60 KiB).
    #[prost(bytes = "vec", tag = "3")]
    pub value: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The arguments of host method 0x0007 `state_compare_exchange`: without `has_expected`, create only if absent; with
/// it, replace only at `expected_version`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateCasArgs {
    /// The binding key, 1..=256 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    /// Whether `expected_version` is set.
    #[prost(bool, tag = "2")]
    pub has_expected: bool,
    /// The version the key must have (0 never matches).
    #[prost(uint64, tag = "3")]
    pub expected_version: u64,
    /// At most 61,440 bytes (60 KiB).
    #[prost(bytes = "vec", tag = "4")]
    pub value: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The value of host method 0x0007 `state_compare_exchange`: a mismatch is `swapped = false` with the current version
/// (0 when absent), never an error status.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StateCasValue {
    /// Whether the value was stored.
    #[prost(bool, tag = "1")]
    pub swapped: bool,
    /// The new version when swapped; otherwise the current one, 0 when absent.
    #[prost(uint64, tag = "2")]
    pub version: u64,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The arguments of host method 0x000A `emit_metric` (WP-D2-02 slice 7): at most 128 bytes encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct EmitMetricArgs {
    /// A declared `extension.metrics[].name`.
    #[prost(string, tag = "1")]
    pub name: String,
    /// A counter's delta (≥ 0) or a gauge's value (any i64).
    #[prost(sint64, tag = "2")]
    pub value: i64,
    /// 1 counter, 2 gauge; must equal the declared kind.
    #[prost(uint32, tag = "3")]
    pub kind: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0009 heartbeat`'s args (S3.4; SEAM-16 §3.12.4, job context).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HeartbeatArgs {
    /// The Job `HandleRef` the broker issued in this invocation's `CommittedInput.job_handle`.
    #[prost(bytes = "vec", tag = "1")]
    pub job_handle: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0008 checkpoint`'s args (S3.4; SEAM-16 §3.12.4, job context).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CheckpointArgs {
    /// The Job `HandleRef` the broker issued in this invocation's `CommittedInput.job_handle`.
    #[prost(bytes = "vec", tag = "1")]
    pub job_handle: Vec<u8>,
    /// The job's progress, at most 4 KiB; it replaces the job's last checkpoint.
    #[prost(bytes = "vec", tag = "2")]
    pub progress: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0003 begin_output`'s args (S3.2; SEAM-16 §3.12.4, capability `derived.create`): at most 2,048 bytes encoded.
/// [DESIGN] interim: one output per job invocation (min(max_fanout, 1)); the content type stands for the schema
/// ("schema (content_type)") and lineage is the host's. The worker's idempotency key only dedupes a repeated
/// `begin_output` in one invocation: the published output's key is the job's, kernel-derived (SEAM-16 ruling Q2).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BeginOutputArgs {
    /// The Job `HandleRef` the broker issued in this invocation's `CommittedInput.job_handle`.
    #[prost(bytes = "vec", tag = "1")]
    pub job_handle: Vec<u8>,
    /// 16 bytes: the SEAM-14 §3.16 `DestinationGrantId` the host names; any other is refused.
    #[prost(bytes = "vec", tag = "2")]
    pub destination_grant: Vec<u8>,
    /// The output's object key, under `.nvstx-derived/`.
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    /// The output's `Content-Type`, at most 256 printable ASCII bytes; empty for none.
    #[prost(string, tag = "4")]
    pub content_type: String,
    /// 32 bytes, the worker's idempotency key: a repeated `begin_output` with it (and the same grant, key and content
    /// type) in this invocation answers the same output handle.
    #[prost(bytes = "vec", tag = "5")]
    pub idempotency_key: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0003 begin_output`'s value.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct BeginOutputValue {
    /// 16 opaque bytes naming the open output, meaningful only in this invocation.
    #[prost(bytes = "vec", tag = "1")]
    pub output_handle: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0004 write_output`'s args: the chunk is appended to the open output (a total of at most 1 MiB).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WriteOutputArgs {
    /// The open output's handle ([`BeginOutputValue::output_handle`]).
    #[prost(bytes = "vec", tag = "1")]
    pub output_handle: Vec<u8>,
    /// The chunk.
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0004 write_output`'s value, the chunk receipt.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct WriteOutputValue {
    /// The output's length before this chunk.
    #[prost(uint64, tag = "1")]
    pub offset: u64,
    /// This chunk's length.
    #[prost(uint64, tag = "2")]
    pub length: u64,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0005 finish_output`'s args: at most 128 bytes encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FinishOutputArgs {
    /// The open output's handle.
    #[prost(bytes = "vec", tag = "1")]
    pub output_handle: Vec<u8>,
    /// 32 bytes: the SHA-256 of every byte written.
    #[prost(bytes = "vec", tag = "2")]
    pub sha256: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0005 finish_output`'s value, the staged result (a proposal; the host publishes it, SEAM-16 §3.15).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FinishOutputValue {
    /// The staged output's length.
    #[prost(uint64, tag = "1")]
    pub length: u64,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0011 egress_request`'s args (S4.23 slice 2 piece A; SEAM-16 §3.12.4, §3.24): at most 40 KiB encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct EgressRequestArgs {
    /// The egress profile, the call's allowlist target: `https-webhook-v1`.
    #[prost(string, tag = "1")]
    pub profile: String,
    /// The name of a destination the operator configured for the binding's namespace; never a URL.
    #[prost(string, tag = "2")]
    pub destination: String,
    /// The `webhook-id`: `[A-Za-z0-9_-]{1,128}`, the same on every attempt of one delivery.
    #[prost(string, tag = "3")]
    pub delivery_id: String,
    /// The body, at most 32 KiB, sent and signed exactly as given.
    #[prost(bytes = "vec", tag = "4")]
    pub body: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0011 egress_request`'s OK value.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct EgressRequestValue {
    /// The destination's HTTP status: 2xx is delivered; a 3xx is never followed.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0010 catalog_snapshot`'s args (S4.24 slice 1; SEAM-16 §3.12.4, `catalog.snapshot`, job context): at most 128
/// bytes encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CatalogSnapshotArgs {
    /// The Job `HandleRef` the broker issued for this invocation.
    #[prost(bytes = "vec", tag = "1")]
    pub job_handle: Vec<u8>,
    /// 1 open, 2 scan, 3 close.
    #[prost(uint32, tag = "2")]
    pub op: u32,
    /// 16 bytes (scan, close): the handle open answered.
    #[prost(bytes = "vec", tag = "3")]
    pub snapshot_handle: Vec<u8>,
    /// Scan: 1..=256 rows.
    #[prost(uint32, tag = "4")]
    pub limit: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// One current object of a catalog snapshot: exactly these fields (SEAM-03 owner's condition C6).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CatalogEntry {
    /// The object key.
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    /// Its current version's length.
    #[prost(uint64, tag = "2")]
    pub logical_length: u64,
    /// At most 64 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub etag: Vec<u8>,
    /// Its last-modified time, Unix nanoseconds.
    #[prost(int64, tag = "4")]
    pub last_modified_ns: i64,
    /// Its storage class.
    #[prost(uint32, tag = "5")]
    pub storage_class: u32,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x0010 catalog_snapshot`'s value: open fills `snapshot_handle` and `expires_in_ms`; scan fills `entries` and
/// `done`; close is empty.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CatalogSnapshotValue {
    /// 16 opaque bytes, meaningful only in this invocation.
    #[prost(bytes = "vec", tag = "1")]
    pub snapshot_handle: Vec<u8>,
    /// The snapshot's remaining lease at open.
    #[prost(uint64, tag = "2")]
    pub expires_in_ms: u64,
    /// The page, in key order.
    #[prost(message, repeated, tag = "3")]
    pub entries: Vec<CatalogEntry>,
    /// No entries follow this page.
    #[prost(bool, tag = "4")]
    pub done: bool,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x000E propose_mutation`'s args (S4.25 task 2; SEAM-16 §3.12.4, `mutation.propose:<kind>`, job context): one
/// object of the job's own bucket as this invocation's open catalog snapshot answered it; at most 1152 bytes encoded.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ProposeMutationArgs {
    /// The Job `HandleRef` the broker issued for this invocation.
    #[prost(bytes = "vec", tag = "1")]
    pub job_handle: Vec<u8>,
    /// 2 delete (1 copy and 3 tag are reserved).
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    /// 16 bytes: this invocation's open catalog snapshot.
    #[prost(bytes = "vec", tag = "3")]
    pub snapshot_handle: Vec<u8>,
    /// The object key, 1..=1024 bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub key: Vec<u8>,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x000E propose_mutation`'s value: 1 applied, 2 absent, 3 refused (with the refusal's code name).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ProposeMutationValue {
    /// 1 applied, 2 absent, 3 refused.
    #[prost(uint32, tag = "1")]
    pub outcome: u32,
    /// Refused: the refusal's code name; otherwise empty.
    #[prost(string, tag = "2")]
    pub refusal: String,
    /// Extensions.
    #[prost(btree_map = "string, message", tag = "100")]
    pub extensions: BTreeMap<String, Extension>,
}

/// Whether an `extensions` map holds a critical entry. No extension is defined in 0.3, so every critical entry is
/// unknown and the frame is a protocol violation (INV-EXT-75, INV-EXT-05).
pub fn has_unknown_critical(ext: &BTreeMap<String, Extension>) -> bool {
    ext.values().any(|e| e.critical)
}
