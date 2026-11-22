//! The storage-to-storage peer service (C4) bodies, `schemas/rpc/v1/peer.proto` (SEAM-08 §3.23; S4.32 slice S2).
//!
//! [DESIGN] interim, as the rest of [`crate::proto`]: written by hand from the `.proto` file until an `xtask codegen`
//! generator is registered; `crate::peer`'s tests check every field name and tag here against the `.proto` file and
//! round-trip each message byte-exact. Structural rules are in [`crate::peer`].

use super::InstanceRef;

/// SEAM-04 §3.21a `Representation`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Representation {
    /// u16 range.
    #[prost(uint32, tag = "1")]
    pub representation_version: u32,
    /// u16 range.
    #[prost(uint32, tag = "2")]
    pub chunking_code: u32,
    /// u16 range.
    #[prost(uint32, tag = "3")]
    pub chunking_version: u32,
    /// u16 range.
    #[prost(uint32, tag = "4")]
    pub checksum_code: u32,
    /// u16 range.
    #[prost(uint32, tag = "5")]
    pub compression_code: u32,
    /// u16 range.
    #[prost(uint32, tag = "6")]
    pub compression_version: u32,
    /// u16 range.
    #[prost(uint32, tag = "7")]
    pub encryption_code: u32,
    /// u16 range.
    #[prost(uint32, tag = "8")]
    pub encryption_version: u32,
}

/// SEAM-04 §3.8 record TLV.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RecordTlv {
    /// u16 range.
    #[prost(uint32, tag = "1")]
    pub typ: u32,
    /// u16 range.
    #[prost(uint32, tag = "2")]
    pub flags: u32,
    /// The value.
    #[prost(bytes = "vec", tag = "3")]
    pub value: Vec<u8>,
}

/// One SEAM-04 `RecordWrite`, its payload inline.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StagedRecord {
    /// 16-byte `RecordId`.
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    /// SEAM-04 `RecordKind` code.
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    /// 16-byte `SecurityDomainId`.
    #[prost(bytes = "vec", tag = "3")]
    pub security_domain: Vec<u8>,
    /// Required.
    #[prost(message, optional, tag = "4")]
    pub representation: Option<Representation>,
    /// Never 0.
    #[prost(uint64, tag = "5")]
    pub logical_length: u64,
    /// 16-byte `StagingLeaseId`.
    #[prost(bytes = "vec", tag = "6")]
    pub staging_lease: Vec<u8>,
    /// Inline: the encoded payload, 1 byte to `MAX_STAGED_PAYLOAD`. Windowed (S2b): empty.
    #[prost(bytes = "vec", tag = "7")]
    pub payload: Vec<u8>,
    /// 32 bytes: the coordinator's SHA-256 of the payload (inline or windowed).
    #[prost(bytes = "vec", tag = "8")]
    pub payload_sha256: Vec<u8>,
    /// At most 16.
    #[prost(message, repeated, tag = "9")]
    pub tlvs: Vec<RecordTlv>,
    /// S2b windowed: the payload's length, 1 byte to 16 MiB, its bytes posted in windows; 0 for an inline record.
    #[prost(uint64, tag = "10")]
    pub payload_len: u64,
}

/// PEER method 1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StageProtected {
    /// 16 random bytes (`StageNonce`).
    #[prost(bytes = "vec", tag = "1")]
    pub stage_id: Vec<u8>,
    /// 16-byte `AllocationId`: the target's allocation.
    #[prost(bytes = "vec", tag = "2")]
    pub allocation: Vec<u8>,
    /// 1 Replica, 2 Fragment.
    #[prost(uint32, tag = "3")]
    pub role: u32,
    /// The replica or fragment index.
    #[prost(uint32, tag = "4")]
    pub index: u32,
    /// Never 0.
    #[prost(uint64, tag = "5")]
    pub placement_generation: u64,
    /// Never 0.
    #[prost(uint64, tag = "6")]
    pub topology_generation: u64,
    /// SEAM-14 `ReplicaWrite` token.
    #[prost(bytes = "vec", tag = "7")]
    pub capability: Vec<u8>,
    /// 1..=128.
    #[prost(message, repeated, tag = "8")]
    pub records: Vec<StagedRecord>,
}

/// SEAM-04 §3.16 `DurabilityReceipt`, plus the digest of the bytes written.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DurabilityReceipt {
    /// u16 range.
    #[prost(uint32, tag = "1")]
    pub receipt_version: u32,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub record_id: Vec<u8>,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub tenant: Vec<u8>,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub namespace: Vec<u8>,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub security_domain: Vec<u8>,
    /// 16-byte `NodeId`: the target's own.
    #[prost(bytes = "vec", tag = "6")]
    pub node: Vec<u8>,
    /// The 80-byte SEAM-04 kind-1 locator encoding.
    #[prost(bytes = "vec", tag = "7")]
    pub locator: Vec<u8>,
    /// Allocation generation.
    #[prost(uint64, tag = "8")]
    pub allocation_generation: u64,
    /// Logical length.
    #[prost(uint64, tag = "9")]
    pub logical_length: u64,
    /// Stored length.
    #[prost(uint64, tag = "10")]
    pub stored_length: u64,
    /// Prefix CRC32C.
    #[prost(fixed32, tag = "11")]
    pub prefix_crc32c: u32,
    /// Payload CRC32C.
    #[prost(fixed32, tag = "12")]
    pub payload_crc32c: u32,
    /// Echoed from the written header.
    #[prost(message, optional, tag = "13")]
    pub representation: Option<Representation>,
    /// SEAM-04 §3.15 code.
    #[prost(uint32, tag = "14")]
    pub flush_profile: u32,
    /// SEAM-04 §3.10 code.
    #[prost(uint32, tag = "15")]
    pub qualification: u32,
    /// The lane's sync count.
    #[prost(uint64, tag = "16")]
    pub sync_seq: u64,
    /// Writer epoch.
    #[prost(uint64, tag = "17")]
    pub writer_epoch: u64,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "18")]
    pub staging_lease_id: Vec<u8>,
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "19")]
    pub provider_digest: Vec<u8>,
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "20")]
    pub scope_capability: Vec<u8>,
    /// 32 bytes: SHA-256 of the payload bytes written and synced.
    #[prost(bytes = "vec", tag = "21")]
    pub payload_sha256: Vec<u8>,
}

/// The terminal answer to `StageProtected`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StageReceipt {
    /// The request's `StageNonce`.
    #[prost(bytes = "vec", tag = "1")]
    pub stage_id: Vec<u8>,
    /// The target's instance.
    #[prost(message, optional, tag = "2")]
    pub target: Option<InstanceRef>,
    /// Echoed, never 0.
    #[prost(uint64, tag = "3")]
    pub placement_generation: u64,
    /// Echoed, never 0.
    #[prost(uint64, tag = "4")]
    pub topology_generation: u64,
    /// One per staged record, in request order.
    #[prost(message, repeated, tag = "5")]
    pub receipts: Vec<DurabilityReceipt>,
    /// 16-byte `NodeId` every receipt names.
    #[prost(bytes = "vec", tag = "6")]
    pub target_node: Vec<u8>,
}

/// S2b: the target's non-terminal answer to a windowed `StageProtected` (`ResponseEnvelope.body` 32).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StageAccepted {
    /// The first grants, `window_seq` 0.. in order, each with an empty `remote_window` (the bytes ride inline).
    #[prost(message, repeated, tag = "1")]
    pub windows: Vec<super::exec::WindowGrantEntry>,
    /// Absent: the windows ride inline on the C4 stream (no payload channel yet).
    #[prost(message, optional, tag = "2")]
    pub payload_bind: Option<super::exec::PayloadChannelToken>,
}

/// PEER method 3.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AbandonStage {
    /// 16 bytes, or empty for the whole commit.
    #[prost(bytes = "vec", tag = "1")]
    pub stage_id: Vec<u8>,
}

/// The `AbandonStage` result.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct StageAbandoned {
    /// Stages this call moved to Abandoned.
    #[prost(uint32, tag = "1")]
    pub abandoned: u32,
}

/// PEER method 4.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct StageStatus {}

/// One stage's state.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StageState {
    /// 16 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub stage_id: Vec<u8>,
    /// 1 Reserved, 2 Durable, 3 Abandoned.
    #[prost(uint32, tag = "2")]
    pub state: u32,
}

/// The `StageStatus` result.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StageStatusAnswer {
    /// May be empty.
    #[prost(message, repeated, tag = "1")]
    pub stages: Vec<StageState>,
}

/// S2f: one record a `FetchSource` asks the holder for.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FetchRecordRef {
    /// 16-byte `RecordId`.
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    /// 16-byte `SecurityDomainId`.
    #[prost(bytes = "vec", tag = "2")]
    pub security_domain: Vec<u8>,
    /// The holder's SEAM-04 kind-1 locator, 80 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub locator: Vec<u8>,
}

/// PEER method 2 (S2f).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FetchSource {
    /// 2 Reconstruct, 3 Repair, 4 Read ([`crate::peer::purpose`]).
    #[prost(uint32, tag = "1")]
    pub purpose: u32,
    /// The `PlacementGeneration` the coordinator resolved the holder under; 0 is malformed.
    #[prost(uint64, tag = "2")]
    pub read_generation: u64,
    /// SEAM-14 `PeerFetch` (kind 7) token.
    #[prost(bytes = "vec", tag = "3")]
    pub capability: Vec<u8>,
    /// 1..=128.
    #[prost(message, repeated, tag = "4")]
    pub records: Vec<FetchRecordRef>,
    /// The `InternalGenerationId` (16 bytes) every record was written under.
    #[prost(bytes = "vec", tag = "6")]
    pub generation: Vec<u8>,
}

/// S2f: one fetched record as the holder stored it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FetchedRecord {
    /// 16 bytes, the request's.
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    /// SEAM-04 `RecordKind` code.
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    /// Required.
    #[prost(message, optional, tag = "3")]
    pub representation: Option<Representation>,
    /// Never 0.
    #[prost(uint64, tag = "4")]
    pub logical_length: u64,
    /// The stored payload's length: the bytes that ride windows.
    #[prost(uint64, tag = "5")]
    pub stored_length: u64,
    /// 32 bytes: SHA-256 of the stored bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub payload_sha256: Vec<u8>,
    /// The record's TLVs as stored.
    #[prost(message, repeated, tag = "7")]
    pub tlvs: Vec<RecordTlv>,
}

/// S2f: the holder's non-terminal answer to `FetchSource` (`ResponseEnvelope.body` 33).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FetchAccepted {
    /// One per requested record, in request order.
    #[prost(message, repeated, tag = "1")]
    pub records: Vec<FetchedRecord>,
    /// Absent: the windows ride inline on the C4 stream (no payload channel yet).
    #[prost(message, optional, tag = "2")]
    pub payload_bind: Option<super::exec::PayloadChannelToken>,
}
