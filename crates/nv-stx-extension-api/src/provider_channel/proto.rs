//! `nvpv/1` protobuf bodies (`schemas/rpc/ext-provider/v1/channel.proto`, SEAM-16 0.17).
//!
//! [DESIGN] interim: written by hand from the `.proto` file, as `nvwk/1`'s are, until an `xtask codegen` generator is
//! registered. Held to the `.proto` by the golden fixtures in `schemas/rpc/fixtures/ext-provider/messages.v1/`,
//! produced independently by `tools/fixture-ref/nvpv_ref.py`.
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

/// One contract family the provider offers; its index in [`Hello::families`] is the `family` number of a dispatch.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FamilyOffer {
    /// `nv-stx.<family>.v<major>`.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Major version.
    #[prost(uint32, tag = "2")]
    pub major: u32,
    /// Minor version.
    #[prost(uint32, tag = "3")]
    pub minor: u32,
}

/// `0x01 HELLO`, provider → host.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Hello {
    /// 32 bytes: the admitted release digest.
    #[prost(bytes = "vec", tag = "1")]
    pub release_digest: Vec<u8>,
    /// Ordered family offers.
    #[prost(message, repeated, tag = "2")]
    pub families: Vec<FamilyOffer>,
    /// The provider's admitted service identity reference (SEAM-13).
    #[prost(string, tag = "3")]
    pub service_identity_ref: String,
    /// Lowest `nvpv` ABI the provider speaks.
    #[prost(uint32, tag = "4")]
    pub abi_min: u32,
    /// Highest `nvpv` ABI the provider speaks.
    #[prost(uint32, tag = "5")]
    pub abi_max: u32,
    /// Feature bits the host must know (an unknown bit is refused, never stripped).
    #[prost(uint64, tag = "6")]
    pub features_required: u64,
    /// Feature bits the host may ignore.
    #[prost(uint64, tag = "7")]
    pub features_optional: u64,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x02 HELLO_ACK`, host → provider.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HelloAck {
    /// Indices into [`Hello::families`] the host accepted.
    #[prost(uint32, repeated, tag = "1")]
    pub accepted_families: Vec<u32>,
    /// Negotiated frame body limit.
    #[prost(uint32, tag = "2")]
    pub max_body: u32,
    /// Credit window (no credited streams in 0.17).
    #[prost(uint32, tag = "3")]
    pub credit_window: u32,
    /// The agreed ABI.
    #[prost(uint32, tag = "4")]
    pub abi: u32,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// The dispatch header, carried by `0x10 DISPATCH`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Dispatch {
    /// Index into the negotiated families (u16 range).
    #[prost(uint32, tag = "1")]
    pub family: u32,
    /// Method number (u16 range).
    #[prost(uint32, tag = "2")]
    pub method: u32,
    /// Unique per connection.
    #[prost(uint64, tag = "3")]
    pub request_id: u64,
    /// Relative budget in milliseconds.
    #[prost(uint32, tag = "4")]
    pub deadline_ms: u32,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub correlation: Vec<u8>,
    /// SEAM-18 `TraceContext` v1, 32 bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub trace: Vec<u8>,
    /// Equals `body.len()` in 0.17.
    #[prost(uint64, tag = "7")]
    pub body_total: u64,
    /// The family body.
    #[prost(bytes = "vec", tag = "8")]
    pub body: Vec<u8>,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x11 DISPATCH_RESULT`, provider → host.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DispatchResult {
    /// `""` = success, else a registered SEAM-20 code name.
    #[prost(string, tag = "1")]
    pub status: String,
    /// Equals `body.len()` in 0.17.
    #[prost(uint64, tag = "2")]
    pub body_total: u64,
    /// The family body.
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x08 CONFIG_APPLY`, host → provider, on stream 0 (S4.22 S2b-2): validated typed configuration pinned to a
/// generation (SEAM-16 §3.19.5, §3.22). There is no answer frame.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ConfigApply {
    /// Index into the negotiated families (u16 range).
    #[prost(uint32, tag = "1")]
    pub family: u32,
    /// The configuration generation, at least 1.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// The family's configuration body.
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x41 SESSION_ERROR`, either direction.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SessionError {
    /// A SEAM-20 code name or kind.
    #[prost(string, tag = "1")]
    pub status: String,
    /// At most 256 bytes; never a secret.
    #[prost(string, tag = "2")]
    pub detail: String,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// `0x42 SHUTDOWN`, host → provider.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Shutdown {
    /// How long the provider may take to finish.
    #[prost(uint32, tag = "1")]
    pub grace_ms: u32,
    /// Extensions (INV-EXT-75).
    #[prost(btree_map = "string, message", tag = "15")]
    pub extensions: BTreeMap<String, Extension>,
}

/// Whether any extension is critical: an unknown critical entry is a protocol violation (INV-EXT-75). No extension is
/// defined in 0.17, so any critical entry is unknown.
pub fn has_critical(ext: &BTreeMap<String, Extension>) -> bool {
    ext.values().any(|e| e.critical)
}
