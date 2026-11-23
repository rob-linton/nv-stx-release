//! The `nv-stx.recovery.v1` bodies S4.18 T2-1 carries (SEAM-24 §3.6 wire mapping; `schemas/rpc/bak/recovery.v1.proto`
//! is their schema) and the backup manifest body (§3.11, the `NXBK` kind-2 body), as proto3 through prost. Field numbers
//! are append-only and the encoding has no maps, so one message has one byte form (§3.10, INV-BAK-22: a retried write
//! carries identical bytes).
//!
//! Decoding into the [`crate::proposal`] types is fail-closed (SEAM-24 INV-BAK-09): an all-zero or short ID, a digest
//! that is not 32 bytes, an unknown kind, durability, lock mode or encryption code, or a partition count over u16 is a
//! [`WireError`] naming the field, never a default.

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{IdKind, TypedId};
use prost::Message;

use crate::barrier::BarrierVector;
use crate::destination::{DurabilityClass, ObjectLockMode};
use crate::envelope::EnvelopeCommitment;
use crate::proposal::{
    AcceptedRef, BackupEncryption, CheckpointKind, CheckpointProposal, CheckpointTicket,
    InventoryCommitment, KeyDependency, ManifestReadback, ProtectionCommitment, ReceiptCommitment,
    SegmentReceipt,
};
use crate::receipt::ObjectReceipt;

/// Why a body does not decode (the field that decided).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireError(pub &'static str);

/// SEAM-02 §3.11 encryption code: explicit `none`.
pub const ENCRYPTION_NONE: u32 = 0x0201;
/// SEAM-02 §3.11 encryption code: `aes-256-gcm-seg-v1`, the backup segment suite.
pub const ENCRYPTION_SEG_V1: u32 = 0x0203;

/// §3.7.2 `BarrierVector`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Barrier {
    #[prost(uint64, tag = "1")]
    pub barrier_ts: u64,
    #[prost(uint32, tag = "2")]
    pub partitions: u32,
    #[prost(uint64, repeated, tag = "3")]
    pub last_order: Vec<u64>,
}

/// §3.8 `ObjectReceipt`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Receipt {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub sha256: Vec<u8>,
    #[prost(string, optional, tag = "4")]
    pub dest_version_id: Option<String>,
    #[prost(string, tag = "5")]
    pub etag: String,
    #[prost(uint64, optional, tag = "6")]
    pub retain_until_ms: Option<u64>,
    /// 0 none, 1 Compliance, 2 Governance.
    #[prost(uint32, tag = "7")]
    pub lock_mode: u32,
    /// 1 DestinationCommitted, 2 QualifiedS3Durable (then `qualification_id`).
    #[prost(uint32, tag = "8")]
    pub durability: u32,
    #[prost(bytes = "vec", tag = "9")]
    pub qualification_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "10")]
    pub binding_mac: Vec<u8>,
}

/// §3.8 `SegmentReceipt`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Segment {
    #[prost(uint32, tag = "1")]
    pub partition: u32,
    #[prost(uint64, tag = "2")]
    pub from_exclusive: u64,
    #[prost(uint64, tag = "3")]
    pub to_inclusive: u64,
    #[prost(uint32, tag = "4")]
    pub events: u32,
    #[prost(message, optional, tag = "5")]
    pub object: Option<Receipt>,
}

/// §3.8 `ManifestReadback`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Readback {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(bytes = "vec", tag = "2")]
    pub sha256: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub size: u64,
    #[prost(string, optional, tag = "4")]
    pub dest_version_id: Option<String>,
    #[prost(uint32, tag = "5")]
    pub read_after_receipt_index: u32,
    #[prost(bytes = "vec", tag = "6")]
    pub binding_mac: Vec<u8>,
}

/// §3.8 `InventoryCommitment`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Inventory {
    #[prost(bytes = "vec", tag = "1")]
    pub merkle_root: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub records: u64,
    #[prost(uint64, tag = "3")]
    pub stored_bytes: u64,
    #[prost(uint64, tag = "4")]
    pub added: u64,
    #[prost(uint64, tag = "5")]
    pub removed: u64,
    #[prost(message, repeated, tag = "6")]
    pub parts: Vec<Receipt>,
}

/// §3.8 `ReceiptCommitment`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Data {
    #[prost(bytes = "vec", tag = "1")]
    pub merkle_root: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub objects: u64,
    #[prost(uint64, tag = "3")]
    pub bytes: u64,
}

/// §3.8 `ProtectionCommitment`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Protection {
    #[prost(uint64, tag = "1")]
    pub generation_watermark: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub state_digest: Vec<u8>,
    #[prost(uint64, optional, tag = "3")]
    pub ledger_frontier: Option<u64>,
}

/// §3.11 `KeyDependency` (S4.18 T2-1e-2: fields 5-7 complete the seven).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct KeyDep {
    #[prost(bytes = "vec", tag = "1")]
    pub security_domain: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub purpose: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub key_id: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub key_version: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub bep: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub provider: Vec<u8>,
    #[prost(uint32, tag = "7")]
    pub wrap_alg: u32,
}

/// §3.11 `KeyDependencies.envelopes` (S4.18 T2-1e-2): the envelope root, the encrypted records and the `env/` parts.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Envelopes {
    #[prost(bytes = "vec", tag = "1")]
    pub merkle_root: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub records: u64,
    #[prost(message, repeated, tag = "3")]
    pub parts: Vec<Receipt>,
}

/// `BackupEncryption`: the SEAM-02 §3.11 code, never 0 ([`ENCRYPTION_NONE`] is the explicit none).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Encryption {
    #[prost(uint32, tag = "1")]
    pub code: u32,
    #[prost(uint64, tag = "2")]
    pub key_version: u64,
}

/// §3.7.2 `AcceptedRef`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Accepted {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(message, optional, tag = "2")]
    pub barrier: Option<Barrier>,
    #[prost(bytes = "vec", tag = "3")]
    pub manifest_digest: Vec<u8>,
}

/// `OpenCheckpoint` (`0x0211`) request.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OpenCheckpointRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub policy: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub policy_generation: u64,
    #[prost(uint64, tag = "3")]
    pub builder_fence: u64,
}

/// `CheckpointTicket`, the `OpenCheckpoint` reply.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Ticket {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub checkpoint_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub namespace: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub policy: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub policy_generation: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub repository: Vec<u8>,
    #[prost(uint64, tag = "8")]
    pub seq: u64,
    /// 1 Full, 2 Incremental.
    #[prost(uint32, tag = "9")]
    pub kind: u32,
    #[prost(uint64, tag = "10")]
    pub base_seq: u64,
    #[prost(message, optional, tag = "11")]
    pub barrier: Option<Barrier>,
    #[prost(message, optional, tag = "12")]
    pub prev: Option<Accepted>,
    #[prost(bytes = "vec", tag = "13")]
    pub snapshot_lease: Vec<u8>,
    #[prost(uint64, tag = "14")]
    pub builder_fence: u64,
    #[prost(message, optional, tag = "15")]
    pub encryption: Option<Encryption>,
    #[prost(uint64, tag = "16")]
    pub expires_at_tso_ms: u64,
    #[prost(uint64, tag = "17")]
    pub profile_version: u64,
    #[prost(uint64, tag = "18")]
    pub provider_profile_generation: u64,
    /// (S4.18 T2-1e-1b) The largest repository object the host's `PutRepositoryObject` takes, `min(960 KiB, B4)`, which
    /// bounds every part and `FetchRecords` chunk CP-005 sends (refused past it, never truncated); answered by the host's
    /// `OpenCheckpoint` only, never part of the kernel's ticket. 0: not named.
    #[prost(uint32, tag = "19")]
    pub object_max: u32,
}

/// `ReadSnapshot` (`0x0214`) request: the next page of the ticket's snapshot after `cursor` (empty: the start).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ReadSnapshotRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cursor: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub limit: u32,
}

/// One `ReadSnapshot` page: §3.10.3 SnapshotPart frames, and the cursor of the next page (empty with `done`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SnapshotPage {
    #[prost(bytes = "vec", tag = "1")]
    pub frames: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub next_cursor: Vec<u8>,
    #[prost(bool, tag = "3")]
    pub done: bool,
    /// (S4.18 T2-1e) One per live RecordDirectory `0x22` row the page's frames carry (top level or grouped), in frame
    /// order.
    #[prost(message, repeated, tag = "4")]
    pub records: Vec<SnapshotRecord>,
}

/// (S4.18 T2-1e) One record a snapshot page names: its ID, its `stored_length` and the opaque `record_ref` CP-005 passes
/// back to `FetchRecords`. The image length is not known here (the SEAM-24 owner's ruling): the first `FetchRecords`
/// answer carries it.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SnapshotRecord {
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub stored_length: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub record_ref: Vec<u8>,
}

/// `FetchRecords` (`0x0216`) request (S4.18 T2-1e): `max_len` bytes of the record image `record_ref` names, from
/// `offset` (offsets run in order from 0).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FetchRecordsRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub record_ref: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub offset: u64,
    #[prost(uint32, tag = "4")]
    pub max_len: u32,
}

/// The `FetchRecords` answer: the chunk of the record image at `offset`, the image's length (every answer) and its
/// SHA-256 (the last chunk's answer only; empty otherwise). (S4.18 T2-1e-1b) Every answer also repeats the two fields of
/// the record's inventory entry the kernel took from the record it read and CP-005 cannot know without decoding it: its
/// SEAM-02 encryption code and its security domain.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FetchRecordsAnswer {
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub bytes: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub image_len: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub image_sha256: Vec<u8>,
    #[prost(uint32, tag = "6")]
    pub representation: u32,
    #[prost(bytes = "vec", tag = "7")]
    pub security_domain: Vec<u8>,
    /// (S4.18 T2-1e-2) The record's envelope, its stored `WRAPPED_DEK` value verbatim, every answer; empty for a record
    /// whose encryption is `none`.
    #[prost(bytes = "vec", tag = "8")]
    pub envelope: Vec<u8>,
    /// (S4.18 T2-1e-2) The key version its sealed header names, every answer; absent for a `none` record.
    #[prost(message, optional, tag = "9")]
    pub key: Option<KeyDep>,
}

/// `PutRepositoryObject` request (S4.18 T2-1c, the loopback put): one repository object under the attempt's prefix,
/// with the SHA-256 storage checks before the write; the reply is a [`Receipt`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct PutRepositoryObjectRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(bytes = "vec", tag = "3")]
    pub bytes: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub sha256: Vec<u8>,
}

/// `SignManifest` (`0x021A`) request (S4.18 T2-1d-3a): the manifest body (§3.11, the [`Manifest`] bytes CP-005 is about
/// to store as the `NXBK` kind-2 body) of the held attempt `attempt`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SignManifestRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub manifest_body: Vec<u8>,
}

/// The `SignManifest` reply: the manifest's signed trailer (`crate::container::SignedTrailer`'s fields: `alg` 1 is
/// ES256 with an ASN.1 DER `signature` over [`crate::manifest::manifest_signing_input`] of the body's commitment, the
/// signer's SPKI SHA-256) and the chain `[signing leaf DER, issuing CA DER]`. Never the key.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SignManifestAnswer {
    #[prost(uint32, tag = "1")]
    pub alg: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub signer_spki_sha256: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "4")]
    pub chain: Vec<Vec<u8>>,
}

/// `ProposeCheckpoint` (`0x0217`) request.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Proposal {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub checkpoint_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub policy: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub policy_generation: u64,
    #[prost(bytes = "vec", tag = "6")]
    pub repository: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub builder_fence: u64,
    #[prost(bytes = "vec", tag = "8")]
    pub provider_release: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub seq: u64,
    #[prost(uint32, tag = "10")]
    pub kind: u32,
    #[prost(uint64, tag = "11")]
    pub base_seq: u64,
    #[prost(bytes = "vec", tag = "12")]
    pub barrier_digest: Vec<u8>,
    #[prost(bytes = "vec", optional, tag = "13")]
    pub prev_manifest_digest: Option<Vec<u8>>,
    #[prost(message, optional, tag = "14")]
    pub manifest: Option<Receipt>,
    #[prost(message, optional, tag = "15")]
    pub manifest_readback: Option<Readback>,
    #[prost(message, repeated, tag = "16")]
    pub segments: Vec<Segment>,
    #[prost(message, repeated, tag = "17")]
    pub snapshot_parts: Vec<Receipt>,
    #[prost(message, optional, tag = "18")]
    pub inventory: Option<Inventory>,
    #[prost(message, optional, tag = "19")]
    pub data: Option<Data>,
    #[prost(message, optional, tag = "20")]
    pub protection: Option<Protection>,
    #[prost(bytes = "vec", tag = "21")]
    pub key_dependencies_digest: Vec<u8>,
    #[prost(message, repeated, tag = "22")]
    pub key_dependencies: Vec<KeyDep>,
    #[prost(bytes = "vec", tag = "23")]
    pub extension_state_digest: Vec<u8>,
    #[prost(message, optional, tag = "24")]
    pub encryption: Option<Encryption>,
    /// (S4.18 T2-1e-2) `KeyDependencies.envelopes`.
    #[prost(message, optional, tag = "25")]
    pub envelopes: Option<Envelopes>,
}

/// `CheckpointAcceptance`, the `ProposeCheckpoint` reply and the seal body (§3.10.3 kind 8). The signature covers
/// [`crate::manifest::seal_signing_input`]; `chain` is the signing leaf's DER, then its issuing CA's DER.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Acceptance {
    #[prost(bytes = "vec", tag = "1")]
    pub checkpoint_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(uint64, tag = "3")]
    pub barrier_ts: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub manifest_digest: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub accepted_commit_ts: u64,
    #[prost(bytes = "vec", tag = "6")]
    pub signer_node: Vec<u8>,
    #[prost(uint32, tag = "7")]
    pub signer_role: u32,
    #[prost(bytes = "vec", tag = "8")]
    pub signer_spki_sha256: Vec<u8>,
    #[prost(bytes = "vec", tag = "9")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", repeated, tag = "10")]
    pub chain: Vec<Vec<u8>>,
}

/// `AbandonCheckpoint` (`0x0218`) request.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AbandonCheckpointRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub attempt: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub reason: u32,
}

/// `BuildCheckpoint` (`0x0201`, kernel → CP-005) request.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BuildCheckpointRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub policy: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub policy_generation: u64,
    #[prost(bool, tag = "3")]
    pub force_full: bool,
    #[prost(bytes = "vec", tag = "4")]
    pub operation_id: Vec<u8>,
}

/// The backup manifest body (§3.11), the subset a T2-1 `Full` fills. Its SHA-256 is the manifest digest
/// ([`crate::manifest::commitment`]).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Manifest {
    #[prost(bytes = "vec", tag = "1")]
    pub repository: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub checkpoint_id: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    #[prost(uint32, tag = "4")]
    pub kind: u32,
    #[prost(uint64, tag = "5")]
    pub base_seq: u64,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub prev_manifest_digest: Option<Vec<u8>>,
    #[prost(bytes = "vec", tag = "7")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    pub namespace: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub profile_version: u64,
    #[prost(uint64, tag = "10")]
    pub provider_profile_generation: u64,
    #[prost(uint64, tag = "11")]
    pub policy_generation: u64,
    #[prost(message, optional, tag = "12")]
    pub barrier: Option<Barrier>,
    #[prost(message, optional, tag = "13")]
    pub protection: Option<Protection>,
    #[prost(message, repeated, tag = "14")]
    pub snapshot_parts: Vec<Receipt>,
    #[prost(message, optional, tag = "15")]
    pub inventory: Option<Inventory>,
    #[prost(message, optional, tag = "16")]
    pub data: Option<Data>,
    #[prost(message, repeated, tag = "17")]
    pub key_dependencies: Vec<KeyDep>,
    #[prost(bytes = "vec", tag = "18")]
    pub key_dependencies_digest: Vec<u8>,
    #[prost(message, optional, tag = "19")]
    pub encryption: Option<Encryption>,
    #[prost(bytes = "vec", tag = "20")]
    pub writer_release: Vec<u8>,
    /// The MD families the snapshot carries ([`crate::families::snapshot_families`]).
    #[prost(uint32, repeated, tag = "21")]
    pub families: Vec<u32>,
    #[prost(bytes = "vec", tag = "22")]
    pub extension_state_digest: Vec<u8>,
    /// Advisory (§3.11), never a recovery ordering input.
    #[prost(uint64, tag = "23")]
    pub created_tso: u64,
    /// (S4.18 T2-1e-2) `KeyDependencies.envelopes`: the signed manifest binds the envelope root (nv-stx7's I3).
    #[prost(message, optional, tag = "24")]
    pub envelopes: Option<Envelopes>,
}

/// The `repository` object body (§3.10.1, the `NXBK` kind-1 body; S4.18): what the repository is bound to, written once
/// by the storage kernel at the repository's first accepted checkpoint and signed by storage's service leaf. Its
/// tenant, namespace and repository are the container header's ([`crate::verify::descriptor_body`]).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RepositoryDescriptor {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub namespace: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub repository: Vec<u8>,
    /// The Destination's `dest_id`.
    #[prost(bytes = "vec", tag = "4")]
    pub destination: Vec<u8>,
    /// SHA-256 of the Destination's encoded backup profile at activation.
    #[prost(bytes = "vec", tag = "5")]
    pub destination_profile_sha256: Vec<u8>,
    /// SHA-256 of the writer's (storage service leaf's) DER SubjectPublicKeyInfo.
    #[prost(bytes = "vec", tag = "6")]
    pub writer_spki_sha256: Vec<u8>,
    /// The `NXBK` `format_major` ([`crate::container::FORMAT_MAJOR`]).
    #[prost(uint32, tag = "7")]
    pub format_major: u32,
}

// ---- domain -> wire ----

impl From<&BarrierVector> for Barrier {
    fn from(b: &BarrierVector) -> Self {
        Self {
            barrier_ts: b.barrier_ts,
            partitions: u32::from(b.partitions),
            last_order: b.last_order.clone(),
        }
    }
}

impl From<&ObjectReceipt> for Receipt {
    fn from(r: &ObjectReceipt) -> Self {
        let (durability, qualification_id) = match r.durability {
            DurabilityClass::DestinationCommitted => (1, Vec::new()),
            DurabilityClass::QualifiedS3Durable { qualification_id } => {
                (2, qualification_id.to_vec())
            }
        };
        Self {
            key: r.key.clone(),
            size: r.size,
            sha256: r.sha256.to_vec(),
            dest_version_id: r.dest_version_id.clone(),
            etag: r.etag.clone(),
            retain_until_ms: r.retain_until_ms,
            lock_mode: match r.lock_mode {
                None => 0,
                Some(ObjectLockMode::Compliance) => 1,
                Some(ObjectLockMode::Governance) => 2,
            },
            durability,
            qualification_id,
            binding_mac: r.binding_mac.to_vec(),
        }
    }
}

impl From<&InventoryCommitment> for Inventory {
    fn from(i: &InventoryCommitment) -> Self {
        Self {
            merkle_root: i.merkle_root.to_vec(),
            records: i.records,
            stored_bytes: i.stored_bytes,
            added: i.added,
            removed: i.removed,
            parts: i.parts.iter().map(Receipt::from).collect(),
        }
    }
}

impl From<&ReceiptCommitment> for Data {
    fn from(d: &ReceiptCommitment) -> Self {
        Self {
            merkle_root: d.merkle_root.to_vec(),
            objects: d.objects,
            bytes: d.bytes,
        }
    }
}

impl From<&ProtectionCommitment> for Protection {
    fn from(p: &ProtectionCommitment) -> Self {
        Self {
            generation_watermark: p.generation_watermark,
            state_digest: p.state_digest.to_vec(),
            ledger_frontier: p.ledger_frontier,
        }
    }
}

impl From<&KeyDependency> for KeyDep {
    fn from(k: &KeyDependency) -> Self {
        Self {
            security_domain: k.security_domain.to_vec(),
            purpose: u32::from(k.purpose),
            key_id: k.key_id.to_vec(),
            key_version: k.key_version,
            bep: k.bep.to_vec(),
            provider: k.provider.to_vec(),
            wrap_alg: u32::from(k.wrap_alg),
        }
    }
}

impl From<&EnvelopeCommitment> for Envelopes {
    fn from(e: &EnvelopeCommitment) -> Self {
        Self {
            merkle_root: e.merkle_root.to_vec(),
            records: e.records,
            parts: e.parts.iter().map(Receipt::from).collect(),
        }
    }
}

impl From<&BackupEncryption> for Encryption {
    fn from(e: &BackupEncryption) -> Self {
        match *e {
            BackupEncryption::None => Self {
                code: ENCRYPTION_NONE,
                key_version: 0,
            },
            BackupEncryption::Encrypted { code, key_version } => Self {
                code: u32::from(code),
                key_version,
            },
        }
    }
}

/// The wire code of a checkpoint kind.
#[must_use]
pub fn kind_code(k: CheckpointKind) -> u32 {
    match k {
        CheckpointKind::Full => 1,
        CheckpointKind::Incremental => 2,
    }
}

fn accepted(a: &AcceptedRef) -> Accepted {
    Accepted {
        seq: a.seq,
        barrier: Some(Barrier::from(&a.barrier)),
        manifest_digest: a.manifest_digest.to_vec(),
    }
}

impl From<&CheckpointTicket> for Ticket {
    fn from(t: &CheckpointTicket) -> Self {
        Self {
            attempt: t.attempt.as_bytes().to_vec(),
            checkpoint_id: t.checkpoint_id.as_bytes().to_vec(),
            tenant: t.tenant.as_bytes().to_vec(),
            namespace: t.namespace.as_bytes().to_vec(),
            policy: t.policy.as_bytes().to_vec(),
            policy_generation: t.policy_generation,
            repository: t.repository.as_bytes().to_vec(),
            seq: t.seq,
            kind: kind_code(t.kind),
            base_seq: t.base_seq,
            barrier: Some(Barrier::from(&t.barrier)),
            prev: t.prev.as_ref().map(accepted),
            snapshot_lease: t.snapshot_lease.as_bytes().to_vec(),
            builder_fence: t.builder_fence,
            encryption: Some(Encryption::from(&t.encryption)),
            expires_at_tso_ms: t.expires_at_tso_ms,
            profile_version: t.profile_version,
            provider_profile_generation: t.provider_profile_generation,
            object_max: 0,
        }
    }
}

impl From<&CheckpointProposal> for Proposal {
    fn from(p: &CheckpointProposal) -> Self {
        Self {
            attempt: p.attempt.as_bytes().to_vec(),
            checkpoint_id: p.checkpoint_id.as_bytes().to_vec(),
            namespace: p.namespace.as_bytes().to_vec(),
            policy: p.policy.as_bytes().to_vec(),
            policy_generation: p.policy_generation,
            repository: p.repository.as_bytes().to_vec(),
            builder_fence: p.builder_fence,
            provider_release: p.provider_release.0.to_vec(),
            seq: p.seq,
            kind: kind_code(p.kind),
            base_seq: p.base_seq,
            barrier_digest: p.barrier_digest.to_vec(),
            prev_manifest_digest: p.prev_manifest_digest.map(|d| d.to_vec()),
            manifest: Some(Receipt::from(&p.manifest)),
            manifest_readback: Some(Readback {
                key: p.manifest_readback.key.clone(),
                sha256: p.manifest_readback.sha256.to_vec(),
                size: p.manifest_readback.size,
                dest_version_id: p.manifest_readback.dest_version_id.clone(),
                read_after_receipt_index: p.manifest_readback.read_after_receipt_index,
                binding_mac: p.manifest_readback.binding_mac.to_vec(),
            }),
            segments: p
                .segments
                .iter()
                .map(|s| Segment {
                    partition: u32::from(s.partition),
                    from_exclusive: s.from_exclusive,
                    to_inclusive: s.to_inclusive,
                    events: s.events,
                    object: Some(Receipt::from(&s.object)),
                })
                .collect(),
            snapshot_parts: p.snapshot_parts.iter().map(Receipt::from).collect(),
            inventory: Some(Inventory::from(&p.inventory)),
            data: Some(Data::from(&p.data)),
            protection: Some(Protection::from(&p.protection)),
            key_dependencies_digest: p.key_dependencies_digest.to_vec(),
            key_dependencies: p.key_dependencies.iter().map(KeyDep::from).collect(),
            extension_state_digest: p.extension_state_digest.to_vec(),
            encryption: Some(Encryption::from(&p.encryption)),
            envelopes: Some(Envelopes::from(&p.envelopes)),
        }
    }
}

// ---- wire -> domain (fail-closed) ----

fn id<K: IdKind>(b: &[u8], f: &'static str) -> Result<TypedId<K>, WireError> {
    let a = <[u8; 16]>::try_from(b).map_err(|_| WireError(f))?;
    TypedId::from_bytes(a).map_err(|_| WireError(f))
}

fn d32(b: &[u8], f: &'static str) -> Result<[u8; 32], WireError> {
    <[u8; 32]>::try_from(b).map_err(|_| WireError(f))
}

fn d16(b: &[u8], f: &'static str) -> Result<[u8; 16], WireError> {
    <[u8; 16]>::try_from(b).map_err(|_| WireError(f))
}

fn need<'a, T>(v: Option<&'a T>, f: &'static str) -> Result<&'a T, WireError> {
    v.ok_or(WireError(f))
}

/// The checkpoint kind of a wire code.
///
/// # Errors
/// [`WireError`] for any code but 1 and 2.
pub fn kind_of(code: u32) -> Result<CheckpointKind, WireError> {
    match code {
        1 => Ok(CheckpointKind::Full),
        2 => Ok(CheckpointKind::Incremental),
        _ => Err(WireError("kind")),
    }
}

impl TryFrom<&Barrier> for BarrierVector {
    type Error = WireError;
    fn try_from(b: &Barrier) -> Result<Self, WireError> {
        let v = Self {
            barrier_ts: b.barrier_ts,
            partitions: u16::try_from(b.partitions).map_err(|_| WireError("barrier.partitions"))?,
            last_order: b.last_order.clone(),
        };
        if !v.is_well_formed() {
            return Err(WireError("barrier"));
        }
        Ok(v)
    }
}

impl TryFrom<&Receipt> for ObjectReceipt {
    type Error = WireError;
    fn try_from(r: &Receipt) -> Result<Self, WireError> {
        let durability = match r.durability {
            1 if r.qualification_id.is_empty() => DurabilityClass::DestinationCommitted,
            2 => {
                let q = d16(&r.qualification_id, "receipt.qualification_id")?;
                if q == [0; 16] {
                    return Err(WireError("receipt.qualification_id"));
                }
                DurabilityClass::QualifiedS3Durable {
                    qualification_id: q,
                }
            }
            _ => return Err(WireError("receipt.durability")),
        };
        Ok(Self {
            key: r.key.clone(),
            size: r.size,
            sha256: d32(&r.sha256, "receipt.sha256")?,
            dest_version_id: r.dest_version_id.clone(),
            etag: r.etag.clone(),
            retain_until_ms: r.retain_until_ms,
            lock_mode: match r.lock_mode {
                0 => None,
                1 => Some(ObjectLockMode::Compliance),
                2 => Some(ObjectLockMode::Governance),
                _ => return Err(WireError("receipt.lock_mode")),
            },
            durability,
            binding_mac: d32(&r.binding_mac, "receipt.binding_mac")?,
        })
    }
}

impl TryFrom<&Encryption> for BackupEncryption {
    type Error = WireError;
    fn try_from(e: &Encryption) -> Result<Self, WireError> {
        // SEAM-24 INV-BAK-09: 0, another family or an unknown code is refused, never read as none
        match e.code {
            ENCRYPTION_NONE if e.key_version == 0 => Ok(Self::None),
            ENCRYPTION_SEG_V1 if e.key_version != 0 => Ok(Self::Encrypted {
                code: 0x0203,
                key_version: e.key_version,
            }),
            _ => Err(WireError("encryption")),
        }
    }
}

/// The domain form of a wire `KeyDep`: every ID 16 non-zero bytes, a non-zero purpose, version and wrap algorithm.
///
/// # Errors
/// [`WireError`] naming the field.
pub fn key_dep(k: &KeyDep) -> Result<KeyDependency, WireError> {
    // SEAM-24 INV-BAK-09: a dependency missing a field is refused, never read with a default
    let nz16 = |b: &[u8], f: &'static str| {
        d16(b, f).and_then(|a| (a != [0; 16]).then_some(a).ok_or(WireError(f)))
    };
    let purpose = u16::try_from(k.purpose).map_err(|_| WireError("key_dependency.purpose"))?;
    let wrap_alg = u16::try_from(k.wrap_alg).map_err(|_| WireError("key_dependency.wrap_alg"))?;
    if purpose == 0 || wrap_alg == 0 || k.key_version == 0 {
        return Err(WireError("key_dependency"));
    }
    Ok(KeyDependency {
        security_domain: nz16(&k.security_domain, "key_dependency.security_domain")?,
        bep: nz16(&k.bep, "key_dependency.bep")?,
        purpose,
        key_id: nz16(&k.key_id, "key_dependency.key_id")?,
        key_version: k.key_version,
        provider: nz16(&k.provider, "key_dependency.provider")?,
        wrap_alg,
    })
}

/// The domain form of a wire `Envelopes`.
///
/// # Errors
/// [`WireError`] naming the field.
pub fn envelopes_of(e: &Envelopes) -> Result<EnvelopeCommitment, WireError> {
    Ok(EnvelopeCommitment {
        merkle_root: d32(&e.merkle_root, "envelopes.merkle_root")?,
        records: e.records,
        parts: e
            .parts
            .iter()
            .map(ObjectReceipt::try_from)
            .collect::<Result<_, _>>()?,
    })
}

impl TryFrom<&Ticket> for CheckpointTicket {
    type Error = WireError;
    fn try_from(t: &Ticket) -> Result<Self, WireError> {
        let prev = match &t.prev {
            None => None,
            Some(a) => Some(AcceptedRef {
                seq: a.seq,
                barrier: BarrierVector::try_from(need(a.barrier.as_ref(), "prev.barrier")?)?,
                manifest_digest: d32(&a.manifest_digest, "prev.manifest_digest")?,
            }),
        };
        Ok(Self {
            attempt: id(&t.attempt, "attempt")?,
            checkpoint_id: id(&t.checkpoint_id, "checkpoint_id")?,
            tenant: id(&t.tenant, "tenant")?,
            namespace: id(&t.namespace, "namespace")?,
            policy: id(&t.policy, "policy")?,
            policy_generation: t.policy_generation,
            repository: id(&t.repository, "repository")?,
            seq: t.seq,
            kind: kind_of(t.kind)?,
            base_seq: t.base_seq,
            barrier: BarrierVector::try_from(need(t.barrier.as_ref(), "barrier")?)?,
            prev,
            snapshot_lease: id(&t.snapshot_lease, "snapshot_lease")?,
            builder_fence: t.builder_fence,
            encryption: BackupEncryption::try_from(need(t.encryption.as_ref(), "encryption")?)?,
            expires_at_tso_ms: t.expires_at_tso_ms,
            profile_version: t.profile_version,
            provider_profile_generation: t.provider_profile_generation,
        })
    }
}

impl TryFrom<&Proposal> for CheckpointProposal {
    type Error = WireError;
    fn try_from(p: &Proposal) -> Result<Self, WireError> {
        let rb = need(p.manifest_readback.as_ref(), "manifest_readback")?;
        let inv = need(p.inventory.as_ref(), "inventory")?;
        let data = need(p.data.as_ref(), "data")?;
        let prot = need(p.protection.as_ref(), "protection")?;
        let receipts = |v: &[Receipt]| -> Result<Vec<ObjectReceipt>, WireError> {
            v.iter().map(ObjectReceipt::try_from).collect()
        };
        Ok(Self {
            attempt: id(&p.attempt, "attempt")?,
            checkpoint_id: id(&p.checkpoint_id, "checkpoint_id")?,
            namespace: id(&p.namespace, "namespace")?,
            policy: id(&p.policy, "policy")?,
            policy_generation: p.policy_generation,
            repository: id(&p.repository, "repository")?,
            builder_fence: p.builder_fence,
            provider_release: ArtifactDigest(d32(&p.provider_release, "provider_release")?),
            seq: p.seq,
            kind: kind_of(p.kind)?,
            base_seq: p.base_seq,
            barrier_digest: d32(&p.barrier_digest, "barrier_digest")?,
            prev_manifest_digest: p
                .prev_manifest_digest
                .as_deref()
                .map(|d| d32(d, "prev_manifest_digest"))
                .transpose()?,
            manifest: ObjectReceipt::try_from(need(p.manifest.as_ref(), "manifest")?)?,
            manifest_readback: ManifestReadback {
                key: rb.key.clone(),
                sha256: d32(&rb.sha256, "manifest_readback.sha256")?,
                size: rb.size,
                dest_version_id: rb.dest_version_id.clone(),
                read_after_receipt_index: rb.read_after_receipt_index,
                binding_mac: d32(&rb.binding_mac, "manifest_readback.binding_mac")?,
            },
            segments: p
                .segments
                .iter()
                .map(|s| {
                    Ok(SegmentReceipt {
                        partition: u16::try_from(s.partition)
                            .map_err(|_| WireError("segment.partition"))?,
                        from_exclusive: s.from_exclusive,
                        to_inclusive: s.to_inclusive,
                        events: s.events,
                        object: ObjectReceipt::try_from(need(
                            s.object.as_ref(),
                            "segment.object",
                        )?)?,
                    })
                })
                .collect::<Result<_, WireError>>()?,
            snapshot_parts: receipts(&p.snapshot_parts)?,
            inventory: InventoryCommitment {
                merkle_root: d32(&inv.merkle_root, "inventory.merkle_root")?,
                records: inv.records,
                stored_bytes: inv.stored_bytes,
                added: inv.added,
                removed: inv.removed,
                parts: receipts(&inv.parts)?,
            },
            data: ReceiptCommitment {
                merkle_root: d32(&data.merkle_root, "data.merkle_root")?,
                objects: data.objects,
                bytes: data.bytes,
            },
            protection: ProtectionCommitment {
                generation_watermark: prot.generation_watermark,
                state_digest: d32(&prot.state_digest, "protection.state_digest")?,
                ledger_frontier: prot.ledger_frontier,
            },
            key_dependencies_digest: d32(&p.key_dependencies_digest, "key_dependencies_digest")?,
            key_dependencies: p
                .key_dependencies
                .iter()
                .map(key_dep)
                .collect::<Result<_, _>>()?,
            extension_state_digest: d32(&p.extension_state_digest, "extension_state_digest")?,
            encryption: BackupEncryption::try_from(need(p.encryption.as_ref(), "encryption")?)?,
            envelopes: envelopes_of(need(p.envelopes.as_ref(), "envelopes")?)?,
        })
    }
}

// ---- S4.18 T5-1: namespace export (SEAM-24 §3.6 `begin_export`/`export_read`, §3.16) ----

/// `Export` (kernel → CP-005 `DISPATCH`) request: build the package of the export the kernel opened.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub operation_id: Vec<u8>,
}

/// `Export` reply: what CP-005 stored; the kernel records it only after its own readback of the manifest.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportReport {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    /// SHA-256 of the kind-12 body.
    #[prost(bytes = "vec", tag = "2")]
    pub manifest_digest: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub objects: u64,
    #[prost(uint64, tag = "4")]
    pub bytes: u64,
}

/// `BeginExport` request.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BeginExportRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
}

/// `ExportTicket`, the `BeginExport` reply: the export as the kernel opened it, under its `Export` snapshot lease.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportTicket {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    /// Provenance: the source checkpoint.
    #[prost(bytes = "vec", tag = "4")]
    pub checkpoint_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub seq: u64,
    #[prost(uint64, tag = "6")]
    pub barrier_ts: u64,
    /// The live snapshot the objects are read at.
    #[prost(uint64, tag = "7")]
    pub snapshot_ts: u64,
    #[prost(bytes = "vec", tag = "8")]
    pub profile_id: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub profile_version: u64,
    /// SEAM-02 §3.16 code.
    #[prost(uint32, tag = "10")]
    pub trust_class: u32,
    #[prost(uint64, tag = "11")]
    pub expires_at_tso_ms: u64,
    /// The storage node whose service leaf signs the manifest.
    #[prost(bytes = "vec", tag = "12")]
    pub node: Vec<u8>,
    /// (S4.18 T5-1b) The package object bound, `min(960 KiB, B4)`, from the same derivation as `CheckpointTicket` field
    /// 19, snapshotted at `BeginExport`: every package put is judged against it. 0: a host before T5-1b
    /// ([`crate::export::effective_object_max`] then gives the fallback).
    #[prost(uint32, tag = "13")]
    pub object_max: u32,
}

/// `ExportRead` request; an empty cursor is the start.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportReadRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cursor: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub limit: u32,
}

/// `ExportRead` page: decoded logical objects only (INV-BAK-20).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportPage {
    /// (S4.18 T5-1b) One package container body each (a whole object or one part of one); a page fits the session's
    /// `max_body`, so it may end inside a multi-part object, whose next parts open the next page.
    #[prost(message, repeated, tag = "1")]
    pub objects: Vec<crate::export::ExportObject>,
    #[prost(bytes = "vec", tag = "2")]
    pub next_cursor: Vec<u8>,
    #[prost(bool, tag = "3")]
    pub done: bool,
    /// (S4.18 T5-1b) The heads this page walked whose current entry is a delete marker: omitted, never exported (the
    /// SEAM-24 owner's ruling Q2); CP-005 sums them into the manifest.
    #[prost(uint64, tag = "4")]
    pub skipped_delete_markers: u64,
}

/// `SignExportManifest` request; the reply is a [`SignManifestAnswer`] over the export tag.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SignExportManifestRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub manifest_body: Vec<u8>,
}

/// `PutExportObject` request: one package object at `path` under the export's root.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct PutExportObjectRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub export_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(bytes = "vec", tag = "3")]
    pub bytes: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub sha256: Vec<u8>,
}

/// `PutExportObject` reply.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ExportPut {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub sha256: Vec<u8>,
    #[prost(string, tag = "4")]
    pub etag: String,
}

// ---- S4.18 T4-3d: restore staging (SEAM-24 §3.6 `RestoreHost`, §3.14.2) ----

/// `StageRestore` (kernel → CP-005 `DISPATCH`) request: stage the restore the kernel started at `stage_generation`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageRestoreRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub stage_generation: u64,
}

/// `StageRestore` reply: what CP-005 tallied (the kernel trusts only its own record).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageRestoreReport {
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub stage_generation: u64,
    #[prost(message, optional, tag = "3")]
    pub progress: Option<StageProgress>,
}

/// A restore's staging progress (the RestoreRecord cursor, fields 25-28); both digests are 32 bytes, all zero before
/// the first batch.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageProgress {
    #[prost(uint32, tag = "1")]
    pub batches: u32,
    #[prost(uint64, tag = "2")]
    pub rows: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub chain: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub last_digest: Vec<u8>,
}

/// One snapshot part the verified manifest lists.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StagePart {
    #[prost(uint32, tag = "1")]
    pub index: u32,
    /// Under the repository root ([`crate::verify::snapshot_part_key`]).
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(uint64, tag = "3")]
    pub size: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub sha256: Vec<u8>,
}

/// `BeginStage` request.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BeginStageRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub stage_generation: u64,
}

/// `BeginStage` reply: the sealed kind-4 restore handle ([`crate::restore_handle::RESTORE_HANDLE_LEN`] bytes) and what
/// it stages.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageTicket {
    #[prost(bytes = "vec", tag = "1")]
    pub handle: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub restore_id: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub stage_generation: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub tenant: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub namespace: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub checkpoint_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    pub plan_digest: Vec<u8>,
    /// The handle's expiry; never renewed (a new `BeginStage` gives a new handle).
    #[prost(uint64, tag = "9")]
    pub expires_at_ms: u64,
    #[prost(message, optional, tag = "10")]
    pub cursor: Option<StageProgress>,
    #[prost(message, repeated, tag = "11")]
    pub parts: Vec<StagePart>,
    /// The part holding batch `cursor.batches` (`parts.len()` when every batch is staged).
    #[prost(uint32, tag = "12")]
    pub resume_part: u32,
}

/// `StageMetadata` request: stage batch `batch_index` (the restore's cursor index), which part `part` holds.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageMetadataRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub handle: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub batch_index: u32,
    #[prost(uint32, tag = "4")]
    pub part: u32,
}

/// `StageMetadata` reply.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageAck {
    #[prost(uint32, tag = "1")]
    pub batch_index: u32,
    #[prost(uint32, tag = "2")]
    pub rows: u32,
    /// The last batch again with the same content: nothing written.
    #[prost(bool, tag = "3")]
    pub replayed: bool,
    #[prost(uint32, tag = "4")]
    pub next_part: u32,
    #[prost(uint32, tag = "5")]
    pub next_batch_index: u32,
    /// The batch was the last of the last part: `CompleteStage` next.
    #[prost(bool, tag = "6")]
    pub done: bool,
}

/// `CompleteStage` request: the writer's claim, which must equal the record's cursor.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CompleteStageRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub restore_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub handle: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub report: Option<StageProgress>,
}

/// `CompleteStage` reply.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct StageCompleted {
    /// The RestoreRecord state code (`Staged`).
    #[prost(uint32, tag = "1")]
    pub state: u32,
    #[prost(uint64, tag = "2")]
    pub stage_generation: u64,
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
