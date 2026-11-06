//! SEAM-03 §3.6.4: the pilot bodies of MultipartUpload `0x30` and MultipartPart `0x31` (multipart pilot, PR "M").
//!
//! The fields are §3.6.4's. The keys are §3.4.4's: `(bucket_id, upload_id)` and `(bucket_id, upload_id, part:u16)`,
//! so the parts of one upload are one ordered range (SEAM-07 §3.15: `(tenant, namespace, bucket, upload-id,
//! part-number)`). Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]:
//! wire decode, the canonical re-encode check (R4), then [`Body::check`] (R1-R3 as §3.6.11 states them for the other
//! bodies). Every refusal is `MD_VALUE_MALFORMED`.
//!
//! Pilot status: the `schema_id`s `0x030D`/`0x030E` are this pilot's allocation in MD's `0x03xx` range. The §3.6.11
//! table rows, a `multipart.v1.proto`, the generated `key-layout.v1.toml` `schemas` entries and reference-laid golden
//! fixtures are owed with the seam text; until then these structs are the only definition of the bytes. Fields a
//! slice cannot fill yet stay at their zero or empty value; the two whose bytes no seam defines yet (`writer_fence`,
//! `receipt_set_ref`) are refused when non-empty, as R6 refuses `required_receipts`.

use super::publication::{
    Body, Checksum, ChecksumScope, MAX_CHECKSUM_LEN, MAX_CONTENT_TYPE_LEN, MAX_ETAG_LEN,
    MetadataEntry, at_most, bad, id, in_range, opt_id, required_enum, user_metadata_rule,
};
use crate::error::MdCodecError;
use nv_stx_types::name::ObjectKey;

/// `schema_id` of the MultipartUpload body (pilot allocation, see the module note).
pub const MULTIPART_UPLOAD_SCHEMA_ID: u16 = 0x030D;
/// `schema_id` of the MultipartPart body (pilot allocation, see the module note).
pub const MULTIPART_PART_SCHEMA_ID: u16 = 0x030E;
/// `schema_version` of both multipart bodies.
pub const MULTIPART_SCHEMA_VERSION: u16 = 1;
/// SEAM-02 `PartNumber`: 1..=10,000 (MVP §8 L578).
pub const MIN_PART_NUMBER: u16 = 1;
pub const MAX_PART_NUMBER: u16 = 10_000;

/// Whether `n` is a SEAM-02 `PartNumber` (1..=10,000).
pub fn is_part_number(n: u32) -> bool {
    (u32::from(MIN_PART_NUMBER)..=u32::from(MAX_PART_NUMBER)).contains(&n)
}

/// §3.6.4 MultipartUpload `state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum UploadState {
    Unspecified = 0,
    Initiated = 1,
    Completing = 2,
    Completed = 3,
    Aborted = 4,
    Expired = 5,
}

/// MultipartUpload body, family `0x30`, keyed `(bucket_id, upload_id)`. The requested-headers snapshot is the
/// `content_type` and `user_metadata` the completed ObjectVersion will carry, under the same R3 bounds.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MultipartUpload {
    #[prost(bytes = "vec", tag = "1")]
    pub upload_id: Vec<u8>,
    /// The object key, as SEAM-02 `ObjectKey` (1..=1,024 bytes of UTF-8, never normalized).
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub initiated_ns: u64,
    /// The S3 initiator (`PrincipalId`); empty when it is the owner.
    #[prost(bytes = "vec", tag = "4")]
    pub initiator: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub owner_principal: Vec<u8>,
    #[prost(enumeration = "UploadState", tag = "6")]
    pub state: i32,
    /// Pinned generations; 0 = not pinned by this slice (only `policy_generation` is required).
    #[prost(uint64, tag = "7")]
    pub pipeline_generation: u64,
    #[prost(uint64, tag = "8")]
    pub provider_profile_generation: u64,
    #[prost(uint64, tag = "9")]
    pub policy_generation: u64,
    #[prost(uint64, tag = "10")]
    pub placement_generation: u64,
    /// The pinned `BucketEncryptionProfileId` (explicit none is a profile, never absence).
    #[prost(bytes = "vec", tag = "11")]
    pub encryption_profile: Vec<u8>,
    /// SEAM-06 `WriterFenceRef`; empty in v1 (no bytes defined yet).
    #[prost(bytes = "vec", tag = "12")]
    pub writer_fence: Vec<u8>,
    #[prost(bytes = "vec", tag = "13")]
    pub content_type: Vec<u8>,
    #[prost(message, repeated, tag = "14")]
    pub user_metadata: Vec<MetadataEntry>,
    /// The requested checksum algorithm, 1..=255; 0 = none requested.
    #[prost(uint32, tag = "15")]
    pub checksum_alg: u32,
    /// `StagingLeaseId`; empty until staging leases are written.
    #[prost(bytes = "vec", tag = "16")]
    pub staging_id: Vec<u8>,
    /// `ReservationId`; empty until quota reservations are written.
    #[prost(bytes = "vec", tag = "17")]
    pub quota_reservation_id: Vec<u8>,
}

impl MultipartUpload {
    /// The decoded `state`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for code 0 or an unknown code.
    pub fn upload_state(&self) -> Result<UploadState, MdCodecError> {
        required_enum(self.state, "state unspecified or unknown")
    }
}

impl Body for MultipartUpload {
    const SCHEMA_ID: u16 = MULTIPART_UPLOAD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.upload_id, "upload_id is not a 16-byte non-zero id")?;
        // SEAM-03 INV-MD-09: the key is the exact SEAM-02 ObjectKey bytes, never normalized or truncated
        ObjectKey::from_wire_bytes(&self.key).map_err(|_| bad("key is not a SEAM-02 ObjectKey"))?;
        if self.initiated_ns == 0 {
            return Err(bad("initiated_ns is 0"));
        }
        opt_id(&self.initiator, "initiator is not a 16-byte non-zero id")?;
        id(
            &self.owner_principal,
            "owner_principal is not a 16-byte non-zero id",
        )?;
        self.upload_state()?;
        if self.policy_generation == 0 {
            return Err(bad("policy_generation is 0"));
        }
        // SEAM-03 INV-MD-38: the pinned encryption profile is always present; explicit none is a profile mode
        id(
            &self.encryption_profile,
            "encryption_profile is not a 16-byte non-zero id",
        )?;
        if !self.writer_fence.is_empty() {
            return Err(bad("writer_fence is not part of v1"));
        }
        at_most(
            &self.content_type,
            MAX_CONTENT_TYPE_LEN,
            "content_type above 1 KiB",
        )?;
        user_metadata_rule(
            self.user_metadata
                .iter()
                .map(|e| (e.name.as_slice(), e.value.as_slice())),
        )
        .map_err(bad)?;
        in_range(self.checksum_alg, 0, 255, "checksum_alg above 255")?;
        opt_id(&self.staging_id, "staging_id is not a 16-byte non-zero id")?;
        opt_id(
            &self.quota_reservation_id,
            "quota_reservation_id is not a 16-byte non-zero id",
        )
    }
}

/// MultipartPart body, family `0x31`, keyed `(bucket_id, upload_id, part:u16)`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MultipartPart {
    /// SEAM-02 `PartNumber`, 1..=10,000; equal to the key's `part`.
    #[prost(uint32, tag = "1")]
    pub part_number: u32,
    /// SEAM-02 `PartGeneration`, ≥ 1; a re-uploaded part gets a new one.
    #[prost(uint64, tag = "2")]
    pub part_generation: u64,
    #[prost(uint32, tag = "3")]
    pub attempt: u32,
    #[prost(uint64, tag = "4")]
    pub size: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub etag: Vec<u8>,
    #[prost(message, optional, tag = "6")]
    pub checksum: Option<Checksum>,
    #[prost(bytes = "vec", tag = "7")]
    pub staged_manifest_id: Vec<u8>,
    /// Empty in v1 (no receipt-set bytes defined yet).
    #[prost(bytes = "vec", tag = "8")]
    pub receipt_set_ref: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub uploaded_ns: u64,
}

impl Body for MultipartPart {
    const SCHEMA_ID: u16 = MULTIPART_PART_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: a part number outside SEAM-02 PartNumber is refused, never clamped
        if !is_part_number(self.part_number) {
            return Err(bad("part_number outside 1..=10,000"));
        }
        if self.part_generation == 0 {
            return Err(bad("part_generation is 0"));
        }
        if self.attempt == 0 {
            return Err(bad("attempt is 0"));
        }
        if self.etag.is_empty() || self.etag.len() > MAX_ETAG_LEN {
            return Err(bad("etag outside 1..=64 bytes"));
        }
        if let Some(c) = &self.checksum {
            in_range(c.alg, 1, 255, "checksum alg outside 1..=255")?;
            let _: ChecksumScope = required_enum(c.scope, "checksum scope unspecified or unknown")?;
            if c.value.is_empty() || c.value.len() > MAX_CHECKSUM_LEN {
                return Err(bad("checksum value outside 1..=64 bytes"));
            }
        }
        id(
            &self.staged_manifest_id,
            "staged_manifest_id is not a 16-byte non-zero id",
        )?;
        if !self.receipt_set_ref.is_empty() {
            return Err(bad("receipt_set_ref is not part of v1"));
        }
        if self.uploaded_ns == 0 {
            return Err(bad("uploaded_ns is 0"));
        }
        Ok(())
    }
}
