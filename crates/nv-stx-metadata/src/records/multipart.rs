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
//! slice cannot fill yet stay at their zero or empty value; `receipt_set_ref`, whose bytes no seam defines yet, is
//! refused when non-empty, as R6 refuses `required_receipts`. `writer_fence` is empty or a
//! [`super::writer_lock::WriterFencePin`] form (S5.12 steps 2a and 2b).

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
    /// q87 MP2: an `Aborted` upload whose staging CP-017 reclaimed; a late publication meeting it never publishes.
    Reclaimed = 6,
}

/// The most completions (and, separately, holds) one upload records (q87 MP2).
pub const MAX_UPLOAD_COMPLETIONS: usize = 16;

/// q79 C8c (nv-stx's SEAM-05 ruling of 13 November 2026): the most part attempts one held upload records for CP-017
/// to re-hand off once its last hold drops. Past it an attempt is not recorded (a counted, bounded leak, never a retire).
pub const MAX_HELD_ATTEMPTS: usize = 64;
/// [`HeldAttempt::kind`] of a part's staged leaf pages (`gc.handoff` kind 7).
pub const HELD_ATTEMPT_STAGED_PAGES: u32 = 7;
/// [`HeldAttempt::kind`] of a part manifest a re-upload replaced (`gc.handoff` kind 8).
pub const HELD_ATTEMPT_REPLACED: u32 = 8;

/// q79 C8c: a part attempt CP-017 met while its upload held a given-up ordered Complete, left in place and recorded
/// here, on the upload it belongs to (attribution by construction), so the gate re-hands it off when the last hold
/// drops. Kind 7 carries the staging lease and the leaf count (pages 1..=`leaves`); kind 8 the root's SHA-256.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HeldAttempt {
    /// [`HELD_ATTEMPT_STAGED_PAGES`] or [`HELD_ATTEMPT_REPLACED`].
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// 1..=10,000.
    #[prost(uint32, tag = "2")]
    pub part_number: u32,
    /// The part manifest (a non-zero 16-byte ID).
    #[prost(bytes = "vec", tag = "3")]
    pub manifest_id: Vec<u8>,
    /// The handoff's generation (a non-zero 16-byte ID).
    #[prost(bytes = "vec", tag = "4")]
    pub generation: Vec<u8>,
    /// Kind 7: the part's staging lease (a non-zero 16-byte ID); empty for kind 8.
    #[prost(bytes = "vec", tag = "5")]
    pub staging_lease: Vec<u8>,
    /// Kind 7: the leaf count, 1..=509; 0 for kind 8.
    #[prost(uint32, tag = "6")]
    pub leaves: u32,
    /// Kind 8: the SHA-256 of the replaced manifest's root (32 bytes); empty for kind 7.
    #[prost(bytes = "vec", tag = "7")]
    pub root_sha256: Vec<u8>,
}

/// q87 MP2: one published (or publishing) Complete of an upload: its version and its pinned ASSEMBLY root. The
/// upload-level reclaim gate keeps the parts of the completion that is the key's current head.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct UploadCompletion {
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// The version's `InternalGenerationId`.
    #[prost(bytes = "vec", tag = "2")]
    pub generation: Vec<u8>,
    /// The Complete's order stamp (`T_c`, its `committed_at_ns`), > 0.
    #[prost(uint64, tag = "3")]
    pub order_ts: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub manifest_id: Vec<u8>,
    /// SHA-256 of the ASSEMBLY root page (32 bytes): two Completes of one part list pin the same root.
    #[prost(bytes = "vec", tag = "5")]
    pub root_sha256: Vec<u8>,
}

/// q87 MP2 (design v2, H3): an acked Complete given up by the crash replay. While held, an Abort answers NoSuchUpload
/// and CP-017 reclaims none of the upload's parts.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct UploadHold {
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// The given-up Complete's order stamp, > 0.
    #[prost(uint64, tag = "2")]
    pub order_ts: u64,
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
    /// SEAM-06 `WriterFenceRef`: a `writer_lock::WriterFencePin` form pinned at Create (S5.12 step 2a; the lock
    /// holder's own Create pins the held form, step 2b); empty for an upload created before step 2a (not pinned: its
    /// Complete keeps only `Guard::NoWriterLock`).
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
    /// q87 MP2: an upper bound of the Abort's commit TSO, stamped by CP-017's first pass that reads the upload
    /// `Aborted` (a fresh TSO taken after that read); 0 until then. Only `Aborted` or `Reclaimed`.
    #[prost(uint64, tag = "18")]
    pub abort_ts: u64,
    /// q87 MP2: an upper bound of the commit TSO of the transition into `Completed`, stamped the same way; 0 until then.
    /// Only `Completed`.
    #[prost(uint64, tag = "19")]
    pub completed_ts: u64,
    /// q87 MP2: the upload's completions (at most [`MAX_UPLOAD_COMPLETIONS`]); only `Completed`. Empty for an upload
    /// completed before MP2.
    #[prost(message, repeated, tag = "20")]
    pub completions: Vec<UploadCompletion>,
    /// q87 MP2: given-up acked Completes (at most [`MAX_UPLOAD_COMPLETIONS`]), any state.
    #[prost(message, repeated, tag = "21")]
    pub holds: Vec<UploadHold>,
    /// q79 C8c: part attempts CP-017 left in place while the upload was held (at most [`MAX_HELD_ATTEMPTS`], unique by
    /// kind, part number and manifest), re-handed off when the last hold drops; empty without a hold having been met.
    /// A binary older than this field drops it on a rewrite of the row: a leak on rollback only, never a retire.
    #[prost(message, repeated, tag = "22")]
    pub held_attempts: Vec<HeldAttempt>,
}

impl HeldAttempt {
    /// Whole for its kind: kind 7 names a staging lease and 1..=509 leaves and no root digest; kind 8 a 32-byte root
    /// digest and no lease or leaves; both a part number in 1..=10,000 and non-zero manifest and generation IDs.
    fn check(&self) -> Result<(), MdCodecError> {
        in_range(
            self.part_number,
            u32::from(MIN_PART_NUMBER),
            u32::from(MAX_PART_NUMBER),
            "held attempt part_number outside 1..=10,000",
        )?;
        id(
            &self.manifest_id,
            "held attempt manifest_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.generation,
            "held attempt generation is not a 16-byte non-zero id",
        )?;
        match self.kind {
            HELD_ATTEMPT_STAGED_PAGES => {
                id(
                    &self.staging_lease,
                    "held attempt staging_lease is not a 16-byte non-zero id",
                )?;
                if self.leaves == 0 || self.leaves > 509 || !self.root_sha256.is_empty() {
                    return Err(bad(
                        "held staged pages: leaves outside 1..=509 or a root digest",
                    ));
                }
            }
            HELD_ATTEMPT_REPLACED => {
                if self.root_sha256.len() != 32
                    || !self.staging_lease.is_empty()
                    || self.leaves != 0
                {
                    return Err(bad(
                        "held replaced part: no 32-byte root digest, or a lease or leaves",
                    ));
                }
            }
            _ => return Err(bad("held attempt kind is not 7 or 8")),
        }
        Ok(())
    }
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
        // SEAM-06 INV-LK-05: S5.12 step 2a, writer_fence is empty (not pinned: an upload created before the pin) or a
        // WriterFencePin form (absent, released or, step 2b, held); an unknown form is refused, never read as not pinned
        crate::records::writer_lock::WriterFencePin::from_bytes(&self.writer_fence)?;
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
        )?;
        // SEAM-03 INV-MD-38: q87 MP2, each stamp and the completion set belong to their state; never read as absent
        let state = self.upload_state()?;
        if self.abort_ts != 0 && !matches!(state, UploadState::Aborted | UploadState::Reclaimed) {
            return Err(bad("abort_ts outside Aborted or Reclaimed"));
        }
        if self.completed_ts != 0 && state != UploadState::Completed {
            return Err(bad("completed_ts outside Completed"));
        }
        if !self.completions.is_empty() && state != UploadState::Completed {
            return Err(bad("completions outside Completed"));
        }
        if self.completions.len() > MAX_UPLOAD_COMPLETIONS
            || self.holds.len() > MAX_UPLOAD_COMPLETIONS
        {
            return Err(bad("more than 16 completions or holds"));
        }
        for c in &self.completions {
            id(
                &c.commit_id,
                "completion commit_id is not a 16-byte non-zero id",
            )?;
            id(
                &c.generation,
                "completion generation is not a 16-byte non-zero id",
            )?;
            id(
                &c.manifest_id,
                "completion manifest_id is not a 16-byte non-zero id",
            )?;
            if c.order_ts == 0 || c.root_sha256.len() != 32 {
                return Err(bad("completion order_ts 0 or root_sha256 not 32 bytes"));
            }
        }
        for h in &self.holds {
            id(&h.commit_id, "hold commit_id is not a 16-byte non-zero id")?;
            if h.order_ts == 0 {
                return Err(bad("hold order_ts is 0"));
            }
        }
        // SEAM-03 INV-MD-38: q79 C8c, each held attempt is whole for its kind and listed once; never read as a default
        if self.held_attempts.len() > MAX_HELD_ATTEMPTS {
            return Err(bad("more than 64 held attempts"));
        }
        for (i, a) in self.held_attempts.iter().enumerate() {
            a.check()?;
            if self.held_attempts.iter().take(i).any(|b| {
                (b.kind, b.part_number, &b.manifest_id) == (a.kind, a.part_number, &a.manifest_id)
            }) {
                return Err(bad("a held attempt is listed twice"));
            }
        }
        Ok(())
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
