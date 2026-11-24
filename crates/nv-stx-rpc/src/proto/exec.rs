//! The exec service (C1) bodies, `schemas/rpc/v1/exec.proto` (SEAM-08 0.5, §3.9-§3.14).
//!
//! [DESIGN] interim, as the rest of [`crate::proto`]: written by hand from the `.proto` file until an `xtask codegen`
//! generator is registered. The golden fixtures in `schemas/rpc/v1/fixtures/exec.v1/`, written by an independent
//! encoder, hold this file to the schema, and `tests/ct_rpc_01_exec_bodies.rs` checks every field name and tag here
//! against the `.proto` file. Structural rules are in [`crate::exec`].

use super::InstanceRef;

/// EXEC method 1.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ReserveCredits {
    /// `OpClass` code: 1 READ, 2 WRITE, 3 META.
    #[prost(uint32, tag = "1")]
    pub op_class: u32,
    /// Estimated bytes.
    #[prost(uint64, tag = "2")]
    pub est_bytes: u64,
    /// Estimated CPU microseconds.
    #[prost(uint64, tag = "3")]
    pub est_cpu_us: u64,
    /// 16-byte `NamespaceId`.
    #[prost(bytes = "vec", tag = "4")]
    pub namespace: Vec<u8>,
}

/// The `ReserveCredits` result.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct CreditGrant {
    /// `CreditGrantId`, never 0.
    #[prost(uint64, tag = "1")]
    pub grant_id: u64,
    /// Credits, at least 1.
    #[prost(uint32, tag = "2")]
    pub credits: u32,
    /// Staging bytes the execution may hold in flight.
    #[prost(uint64, tag = "3")]
    pub staging_bytes: u64,
    /// Relative lifetime, never 0.
    #[prost(uint32, tag = "4")]
    pub ttl_ms: u32,
}

/// EXEC method 2.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct ReleaseCredits {
    /// The grant to release, never 0.
    #[prost(uint64, tag = "1")]
    pub grant_id: u64,
}

/// EXEC method 5 (operator q44 R-E, feature bit 19): binds the lb-owned GET relay pool; the memfd rides as the packet's
/// one `SCM_RIGHTS`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct BindRelayPool {
    /// The slot count, 1..=[`crate::exec::MAX_RELAY_SLOTS`].
    #[prost(uint32, tag = "1")]
    pub slots: u32,
    /// The slot size, one of [`crate::exec::RELAY_SLOT_SIZES`].
    #[prost(uint32, tag = "2")]
    pub slot_size: u32,
}

/// EXEC method 3: `DelegatedOperation` (§3.10).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Dispatch {
    /// `S3OperationWire` (SEAM-07 §3.9), opaque here.
    #[prost(bytes = "vec", tag = "1")]
    pub op: Vec<u8>,
    /// `ContextClaim` v1 (SEAM-02 §3.13), opaque here.
    #[prost(bytes = "vec", tag = "2")]
    pub context: Vec<u8>,
    /// `ScopedCapability` token bytes (SEAM-14 §3.15).
    #[prost(bytes = "vec", tag = "3")]
    pub capability: Vec<u8>,
    /// 16-byte `ScopedCapabilityId`.
    #[prost(bytes = "vec", tag = "4")]
    pub capability_id: Vec<u8>,
    /// The original request.
    #[prost(message, optional, tag = "5")]
    pub evidence: Option<OriginalRequestEvidence>,
    /// The pinned generations.
    #[prost(message, optional, tag = "6")]
    pub pins: Option<PinnedGenerations>,
    /// The dispatch-time target.
    #[prost(message, optional, tag = "7")]
    pub target: Option<TargetIdentity>,
    /// The credit reference.
    #[prost(message, optional, tag = "8")]
    pub credit: Option<CreditRef>,
    /// The transport plan.
    #[prost(message, optional, tag = "9")]
    pub transport: Option<TransportPlan>,
    /// The route record.
    #[prost(message, optional, tag = "10")]
    pub route: Option<RouteDecisionRecord>,
    /// (0.14) The decision's `PolicyGuardSet` DM-CBE (SEAM-02 §3.13b), the bytes the token's `guard_digest` hashes.
    #[prost(bytes = "vec", tag = "13")]
    pub policy_guards: Vec<u8>,
    /// (D36 (c), feature bit 20) The windows (seq 0..k) a single-shot PutObject posts before `Accepted`; 0 = none.
    #[prost(uint32, tag = "14")]
    pub early_windows: u32,
}

/// The original request, byte-exact (§3.10).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct OriginalRequestEvidence {
    /// HTTP method.
    #[prost(bytes = "vec", tag = "1")]
    pub method: Vec<u8>,
    /// Host, as signed.
    #[prost(bytes = "vec", tag = "2")]
    pub host: Vec<u8>,
    /// Raw path.
    #[prost(bytes = "vec", tag = "3")]
    pub raw_path: Vec<u8>,
    /// Raw query.
    #[prost(bytes = "vec", tag = "4")]
    pub raw_query: Vec<u8>,
    /// Signed header names, as signed.
    #[prost(bytes = "vec", repeated, tag = "5")]
    pub signed_header_names: Vec<Vec<u8>>,
    /// Signed header values, in the same order.
    #[prost(bytes = "vec", repeated, tag = "6")]
    pub signed_header_values: Vec<Vec<u8>>,
    /// The SigV4 credential scope.
    #[prost(bytes = "vec", tag = "7")]
    pub credential_scope: Vec<u8>,
}

/// The pinned generations (§3.10).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PinnedGenerations {
    /// Bucket pipeline generation.
    #[prost(uint64, tag = "1")]
    pub bucket_pipeline: u64,
    /// Provider profile generation.
    #[prost(uint64, tag = "2")]
    pub provider_profile: u64,
    /// Authorization policy generation.
    #[prost(uint64, tag = "3")]
    pub policy: u64,
    /// Binding generation.
    #[prost(uint64, tag = "4")]
    pub binding: u64,
    /// Placement generation.
    #[prost(uint64, tag = "5")]
    pub placement: u64,
    /// Topology generation.
    #[prost(uint64, tag = "6")]
    pub topology: u64,
    /// Configuration generation.
    #[prost(uint64, tag = "7")]
    pub configuration: u64,
    /// Namespace epoch.
    #[prost(uint64, tag = "8")]
    pub namespace_epoch: u64,
    /// Prefix lock-policy generation, when one applies.
    #[prost(uint64, optional, tag = "9")]
    pub lock_policy: Option<u64>,
    /// SEAM-02 `WriterFenceRef` DM-CBE; empty when no writer lock.
    #[prost(bytes = "vec", tag = "10")]
    pub writer_fence: Vec<u8>,
}

/// The dispatch-time target (§3.10).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TargetIdentity {
    /// The variant; `None` when absent or unknown to this release.
    #[prost(
        oneof = "target_identity::Kind",
        tags = "1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13"
    )]
    pub kind: Option<target_identity::Kind>,
}

/// `TargetIdentity` variants.
pub mod target_identity {
    /// A `TargetIdentity` variant.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Kind {
        /// A read of one resolved generation.
        #[prost(message, tag = "1")]
        Read(super::ReadTarget),
        /// A PUT.
        #[prost(message, tag = "2")]
        Put(super::PutTarget),
        /// A DELETE of one resolved generation (the pilot's unary key DELETE, XO ruling R2).
        #[prost(message, tag = "3")]
        Delete(super::DeleteTarget),
        /// A multipart UploadPart (pilot), streamed like a PUT.
        #[prost(message, tag = "4")]
        Part(super::PartTarget),
        /// A CompleteMultipartUpload (pilot), unary.
        #[prost(message, tag = "5")]
        Complete(super::CompleteTarget),
        /// A CreateMultipartUpload or AbortMultipartUpload (pilot), unary.
        #[prost(message, tag = "8")]
        Upload(super::UploadTarget),
        /// A CreateBucket or DeleteBucket (bucket ops), unary.
        #[prost(message, tag = "9")]
        Bucket(super::BucketTarget),
        /// (S1.14 task 3, pilot) A CreateTenantPrincipal, unary.
        #[prost(message, tag = "10")]
        Principal(super::PrincipalTarget),
        /// (S4.6 tagging slice 2) A PutObjectTagging or DeleteObjectTagging of one resolved version, unary: SEAM-08
        /// §3.10's `Metadata` target, at the tag reserved for it.
        #[prost(message, tag = "7")]
        Metadata(super::MetadataTarget),
        /// (S4.6 writer locks, pilot) A WriterLock Acquire, Heartbeat or Release of one exact key, unary.
        #[prost(message, tag = "11")]
        WriterLock(super::WriterLockTarget),
        /// (S4.7, pilot) A Put/Get/Delete/ListIdentityMappings on the namespace's SID realm, unary.
        #[prost(message, tag = "12")]
        IdentityMapping(super::IdentityMappingTarget),
        /// (S4.7, WP-D3-07, pilot) A Put/Get/DeleteFolderSecurity of one exact prefix of a bucket, unary.
        #[prost(message, tag = "13")]
        FolderSecurity(super::FolderSecurityTarget),
    }
}

/// (S4.7, WP-D3-07 task 2, pilot allocation; the SEAM-08 §3.10 row is owed in the docs PR) One namespace
/// identity-mapping operation (SEAM-14 §3.14 SID realm), carrying a SEAM-14 kind 13 `BucketAdmin` token whose binding
/// target is `IdentityAdmin`. `Dispatch.op` is the 2-byte big-endian `S3OperationId` of its operation (65-68). The
/// subject and the SID are tenant data: `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct IdentityMappingTarget {
    /// [`IDENTITY_MAPPING_OP_PUT`], [`IDENTITY_MAPPING_OP_GET`], [`IDENTITY_MAPPING_OP_DELETE`] or
    /// [`IDENTITY_MAPPING_OP_LIST`]; 0 and every other code are refused.
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// PUT, GET, DELETE: [`SUBJECT_KIND_PRINCIPAL`] or [`SUBJECT_KIND_GROUP`]; LIST: the cursor's, 0 for none.
    #[prost(uint32, tag = "2")]
    pub subject_kind: u32,
    /// PUT, GET, DELETE: the 16-byte `PrincipalId` or `GroupId`; LIST: the cursor's (strictly after it), or empty.
    #[prost(bytes = "vec", tag = "3")]
    pub subject: Vec<u8>,
    /// PUT: the SID, MS-DTYP binary form, 12..=68 bytes; empty otherwise.
    #[prost(bytes = "vec", tag = "4")]
    pub sid: Vec<u8>,
    /// LIST: 1..=[`IDENTITY_MAPPING_LIST_MAX`]; 0 otherwise.
    #[prost(uint32, tag = "5")]
    pub max_keys: u32,
}

impl core::fmt::Debug for IdentityMappingTarget {
    // SEAM-18 INV-TEL-10: subjects and SIDs are tenant data; only lengths show
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityMappingTarget")
            .field("op", &self.op)
            .field("subject_kind", &self.subject_kind)
            .field("subject_len", &self.subject.len())
            .field("sid_len", &self.sid.len())
            .field("max_keys", &self.max_keys)
            .finish()
    }
}

/// `IdentityMappingTarget.op`: PutIdentityMapping.
pub const IDENTITY_MAPPING_OP_PUT: u32 = 1;
/// `IdentityMappingTarget.op`: GetIdentityMapping.
pub const IDENTITY_MAPPING_OP_GET: u32 = 2;
/// `IdentityMappingTarget.op`: DeleteIdentityMapping.
pub const IDENTITY_MAPPING_OP_DELETE: u32 = 3;
/// `IdentityMappingTarget.op`: ListIdentityMappings.
pub const IDENTITY_MAPPING_OP_LIST: u32 = 4;
/// `subject_kind`: a principal (SEAM-03 `SubjectKind::Principal`).
pub const SUBJECT_KIND_PRINCIPAL: u32 = 1;
/// `subject_kind`: a group (SEAM-03 `SubjectKind::Group`).
pub const SUBJECT_KIND_GROUP: u32 = 2;
/// The largest LIST page (CP-019's scan bound).
pub const IDENTITY_MAPPING_LIST_MAX: u32 = 256;

/// (S4.7) What an `IdentityMappingTarget` answers. `Debug` shows counts only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct IdentityMappingDone {
    /// PUT, GET: exactly the one stored mapping; DELETE: none; LIST: at most `max_keys`, in subject order.
    #[prost(message, repeated, tag = "1")]
    pub mappings: Vec<IdentityMappingEntry>,
    /// LIST: more may follow the last entry; false otherwise.
    #[prost(bool, tag = "2")]
    pub truncated: bool,
    /// PUT, DELETE: the 16-byte storage-minted `CommitId`; GET, LIST: empty.
    #[prost(bytes = "vec", tag = "3")]
    pub commit_id: Vec<u8>,
}

impl core::fmt::Debug for IdentityMappingDone {
    // SEAM-18 INV-TEL-10: subjects and SIDs are tenant data; only counts show
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityMappingDone")
            .field("mappings", &self.mappings.len())
            .field("truncated", &self.truncated)
            .field("commit_id_len", &self.commit_id.len())
            .finish()
    }
}

/// (S4.7) One stored subject row (SEAM-03 IdentityMapping `0x07`). `Debug` shows no subject or SID byte.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct IdentityMappingEntry {
    /// [`SUBJECT_KIND_PRINCIPAL`] or [`SUBJECT_KIND_GROUP`].
    #[prost(uint32, tag = "1")]
    pub subject_kind: u32,
    /// 16-byte `PrincipalId` or `GroupId`.
    #[prost(bytes = "vec", tag = "2")]
    pub subject: Vec<u8>,
    /// The SID, MS-DTYP binary form, 12..=68 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub sid: Vec<u8>,
    /// Start of validity, Unix ms.
    #[prost(uint64, tag = "4")]
    pub valid_from_ms: u64,
    /// End of validity, Unix ms; 0 = no end.
    #[prost(uint64, tag = "5")]
    pub valid_until_ms: u64,
    /// 16-byte `PrincipalId` of the administrator who wrote it.
    #[prost(bytes = "vec", tag = "6")]
    pub admin: Vec<u8>,
    /// >= 1.
    #[prost(uint64, tag = "7")]
    pub generation: u64,
}

impl core::fmt::Debug for IdentityMappingEntry {
    // SEAM-18 INV-TEL-10: subjects and SIDs are tenant data; only the kind, lengths and numbers show
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IdentityMappingEntry")
            .field("subject_kind", &self.subject_kind)
            .field("subject_len", &self.subject.len())
            .field("sid_len", &self.sid.len())
            .field("valid_from_ms", &self.valid_from_ms)
            .field("valid_until_ms", &self.valid_until_ms)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// (S4.7, WP-D3-07, pilot allocation; the SEAM-08 §3.10 row is owed in the docs PR) One folder-security operation on
/// one exact prefix of a bucket of the namespace (SEAM-14 §3.14 FolderSecurity), carrying a SEAM-14 kind 13
/// `BucketAdmin` token whose binding target is `FolderSecurity`. `Dispatch.op` is the 2-byte big-endian `S3OperationId`
/// of its operation (69-71). The bucket name, the prefix and the descriptor are tenant data: `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct FolderSecurityTarget {
    /// [`FOLDER_SECURITY_OP_PUT`], [`FOLDER_SECURITY_OP_GET`] or [`FOLDER_SECURITY_OP_DELETE`]; 0 and every other code
    /// are refused.
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// The bucket's name, 3..=63 bytes, resolved by CP-019 inside the envelope's namespace only.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket: Vec<u8>,
    /// The exact prefix, 1..=[`FOLDER_SECURITY_PREFIX_MAX`] bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub prefix: Vec<u8>,
    /// PUT: the canonical self-relative descriptor the lb validated, 1..=[`FOLDER_SECURITY_DESCRIPTOR_MAX`] bytes;
    /// empty otherwise.
    #[prost(bytes = "vec", tag = "4")]
    pub descriptor: Vec<u8>,
}

impl core::fmt::Debug for FolderSecurityTarget {
    // SEAM-18 INV-TEL-10: bucket names, prefixes and descriptors are tenant data; only lengths show
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FolderSecurityTarget")
            .field("op", &self.op)
            .field("bucket_len", &self.bucket.len())
            .field("prefix_len", &self.prefix.len())
            .field("descriptor_len", &self.descriptor.len())
            .finish()
    }
}

/// `FolderSecurityTarget.op`: PutFolderSecurity.
pub const FOLDER_SECURITY_OP_PUT: u32 = 1;
/// `FolderSecurityTarget.op`: GetFolderSecurity.
pub const FOLDER_SECURITY_OP_GET: u32 = 2;
/// `FolderSecurityTarget.op`: DeleteFolderSecurity.
pub const FOLDER_SECURITY_OP_DELETE: u32 = 3;
/// The longest exact prefix (an S3 key's bound).
pub const FOLDER_SECURITY_PREFIX_MAX: usize = 1_024;
/// The largest descriptor (SEAM-03 §3.6.10, 60 KiB; equal to nv-stx-metadata's `MAX_DESCRIPTOR_BYTES`).
pub const FOLDER_SECURITY_DESCRIPTOR_MAX: usize = 61_440;

/// (S4.7) What a `FolderSecurityTarget` answers. `Debug` shows lengths and numbers only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct FolderSecurityDone {
    /// GET: the stored canonical descriptor, 1..=[`FOLDER_SECURITY_DESCRIPTOR_MAX`] bytes; PUT, DELETE: empty.
    #[prost(bytes = "vec", tag = "1")]
    pub descriptor: Vec<u8>,
    /// PUT, GET: the descriptor record's generation, >= 1; DELETE: 0.
    #[prost(uint64, tag = "2")]
    pub descriptor_generation: u64,
    /// PUT, GET: the folder record's guard generation, >= 1; DELETE: 0.
    #[prost(uint64, tag = "3")]
    pub guard_generation: u64,
    /// PUT, DELETE: the 16-byte storage-minted `CommitId`; GET: empty.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
}

impl core::fmt::Debug for FolderSecurityDone {
    // SEAM-18 INV-TEL-10: a descriptor's SIDs are tenant data; only its length shows
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FolderSecurityDone")
            .field("descriptor_len", &self.descriptor.len())
            .field("descriptor_generation", &self.descriptor_generation)
            .field("guard_generation", &self.guard_generation)
            .field("commit_id_len", &self.commit_id.len())
            .finish()
    }
}

/// (S4.6 writer locks, pilot allocation; the SEAM-08 §3.10 row is owed in the docs PR) One SEAM-06 §3.13 lock
/// operation on one exact key, carrying a SEAM-14 kind 15 `WriterLock` token with exactly `LOCK`. `Dispatch.op` is the
/// 2-byte big-endian `S3OperationId` of its operation (58-62). `Debug` shows the lock token's and the reason's lengths
/// only, and the token is wiped on drop.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct WriterLockTarget {
    /// [`WRITER_LOCK_OP_ACQUIRE`], [`WRITER_LOCK_OP_HEARTBEAT`], [`WRITER_LOCK_OP_RELEASE`],
    /// [`WRITER_LOCK_OP_RECONCILE`] or [`WRITER_LOCK_OP_BREAK`]; 0 and every other code are refused.
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    /// HEARTBEAT, RELEASE and RECONCILE: the client's SEAM-06 §3.8 lock token, exactly 210 bytes; ACQUIRE and BREAK:
    /// empty.
    #[prost(bytes = "vec", tag = "4")]
    pub lock_token: Vec<u8>,
    /// (slice 3) BREAK: the client's `expected_fencing_counter`, >= 1; every other op: 0.
    #[prost(uint64, tag = "5")]
    pub expected_counter: u64,
    /// (slice 3) BREAK: the client's reason, 1..=1,024 printable ASCII bytes; every other op: empty.
    #[prost(string, tag = "6")]
    pub reason: String,
}

impl core::fmt::Debug for WriterLockTarget {
    // SEAM-06 INV-LK-40: a lock token never reaches a log; only its length shows (the reason likewise: operator text)
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLockTarget")
            .field("op", &self.op)
            .field("bucket_len", &self.bucket.len())
            .field("key_len", &self.key.len())
            .field("lock_token_len", &self.lock_token.len())
            .field("expected_counter", &self.expected_counter)
            .field("reason_len", &self.reason.len())
            .finish()
    }
}

impl Drop for WriterLockTarget {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.lock_token.zeroize();
    }
}

/// `WriterLockTarget.op`: WriterLockAcquire.
pub const WRITER_LOCK_OP_ACQUIRE: u32 = 1;
/// `WriterLockTarget.op`: WriterLockHeartbeat.
pub const WRITER_LOCK_OP_HEARTBEAT: u32 = 2;
/// `WriterLockTarget.op`: WriterLockRelease.
pub const WRITER_LOCK_OP_RELEASE: u32 = 3;
/// `WriterLockTarget.op`: WriterLockReconcile (slice 3).
pub const WRITER_LOCK_OP_RECONCILE: u32 = 4;
/// `WriterLockTarget.op`: WriterLockBreak (slice 3).
pub const WRITER_LOCK_OP_BREAK: u32 = 5;

/// (S4.6 tagging slice 2; the SEAM-08 §3.10 row is owed in the docs PR) A write of one resolved version's metadata,
/// carrying a SEAM-14 kind 14 `ObjectMetadata` token with exactly `TAG` bound to the same version. `Dispatch.op` is the
/// 2-byte big-endian `S3OperationId` of its operation (27 or 28), as a `Bucket` Dispatch's is.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MetadataTarget {
    /// [`METADATA_OP_PUT_TAGGING`] or [`METADATA_OP_DELETE_TAGGING`]; 0 and every other code are refused.
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    /// 16-byte `InternalGenerationId`: the version the lb resolved as current and the token binds.
    #[prost(bytes = "vec", tag = "4")]
    pub generation: Vec<u8>,
    /// PUT_TAGGING: the new tag set (0-10 tags, keys strictly ascending; empty removes the set); every other op: none.
    #[prost(message, repeated, tag = "5")]
    pub tags: Vec<Tag>,
    /// (S4.6 Object Lock slice 1) PUT_LEGAL_HOLD: [`LEGAL_HOLD_OFF`] or [`LEGAL_HOLD_ON`]; every other op: 0.
    #[prost(uint32, tag = "6")]
    pub legal_hold: u32,
    /// (S4.6 Object Lock slice 2) PUT_RETENTION: [`RETENTION_MODE_NONE`] (clears), [`RETENTION_MODE_GOVERNANCE`] or
    /// [`RETENTION_MODE_COMPLIANCE`]; every other op: 0.
    #[prost(uint32, tag = "7")]
    pub retention_mode: u32,
    /// PUT_RETENTION: the RetainUntilDate in Unix ms, non-zero exactly when `retention_mode` is; every other op: 0.
    #[prost(int64, tag = "8")]
    pub retain_until_ms: i64,
    /// PUT_RETENTION only: the lb authorized `s3:BypassGovernanceRetention` and the request carried the header; the
    /// token must then carry `RETENTION_BYPASS`.
    #[prost(bool, tag = "9")]
    pub bypass_governance: bool,
}

/// `MetadataTarget.op`: PutObjectTagging (replace the version's tag set).
pub const METADATA_OP_PUT_TAGGING: u32 = 1;
/// `MetadataTarget.op`: DeleteObjectTagging (remove the version's tag set).
pub const METADATA_OP_DELETE_TAGGING: u32 = 2;
/// `MetadataTarget.op` (S4.6 Object Lock slice 1): PutObjectLegalHold, with a kind 14 `LEGAL_HOLD` token; the version
/// may be a named one (`generation` is the version the token binds). Answered `Committed`.
pub const METADATA_OP_PUT_LEGAL_HOLD: u32 = 3;
/// `MetadataTarget.op` (S4.6 Object Lock slice 1): GetObjectLegalHold, with an `ObjectRead` token. Answered
/// `LegalHoldDone`.
pub const METADATA_OP_GET_LEGAL_HOLD: u32 = 4;
/// `MetadataTarget.legal_hold` and `LegalHoldDone.status`: `OFF`.
pub const LEGAL_HOLD_OFF: u32 = 1;
/// `MetadataTarget.legal_hold` and `LegalHoldDone.status`: `ON`.
pub const LEGAL_HOLD_ON: u32 = 2;
/// `MetadataTarget.op` (S4.6 Object Lock slice 2): PutObjectRetention, with a kind 14 `RETENTION` token (plus
/// `RETENTION_BYPASS` when `bypass_governance`); the version may be a named one. Answered `Committed`.
pub const METADATA_OP_PUT_RETENTION: u32 = 5;
/// `MetadataTarget.op` (S4.6 Object Lock slice 2): GetObjectRetention, with an `ObjectRead` token. Answered
/// `RetentionDone`.
pub const METADATA_OP_GET_RETENTION: u32 = 6;
/// `MetadataTarget.retention_mode` and `RetentionDone.mode`: no retention.
pub const RETENTION_MODE_NONE: u32 = 0;
/// `MetadataTarget.retention_mode` and `RetentionDone.mode`: GOVERNANCE.
pub const RETENTION_MODE_GOVERNANCE: u32 = 1;
/// `MetadataTarget.retention_mode` and `RetentionDone.mode`: COMPLIANCE.
pub const RETENTION_MODE_COMPLIANCE: u32 = 2;

/// (S4.6 Object Lock slice 1) The legal hold a `GET_LEGAL_HOLD` read.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LegalHoldDone {
    /// 16-byte `InternalGenerationId` of the version read (the one dispatched).
    #[prost(bytes = "vec", tag = "1")]
    pub internal_generation: Vec<u8>,
    /// [`LEGAL_HOLD_OFF`] or [`LEGAL_HOLD_ON`].
    #[prost(uint32, tag = "2")]
    pub status: u32,
}

/// (S4.6 Object Lock slice 2) The retention a `GET_RETENTION` read.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RetentionDone {
    /// 16-byte `InternalGenerationId` of the version read (the one dispatched).
    #[prost(bytes = "vec", tag = "1")]
    pub internal_generation: Vec<u8>,
    /// [`RETENTION_MODE_NONE`], [`RETENTION_MODE_GOVERNANCE`] or [`RETENTION_MODE_COMPLIANCE`].
    #[prost(uint32, tag = "2")]
    pub mode: u32,
    /// Unix ms, non-zero exactly when `mode` is.
    #[prost(int64, tag = "3")]
    pub retain_until_ms: i64,
}

/// (S1.14 task 3, pilot allocation; the SEAM-08 §3.10 row is owed in lane nv-stx's docs PR) A CreateTenantPrincipal
/// target, carrying a SEAM-14 kind 13 token whose binding target is `CreatePrincipal`. It names nothing but the
/// operation: storage mints every ID, the access key ID and the secret.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PrincipalTarget {
    /// [`PRINCIPAL_OP_CREATE`]; 0 and every other code are refused.
    #[prost(uint32, tag = "1")]
    pub op: u32,
}

/// `PrincipalTarget.op`: CreateTenantPrincipal.
pub const PRINCIPAL_OP_CREATE: u32 = 1;

/// A CreateBucket or DeleteBucket target (bucket ops; SEAM-14 kind 13 token).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BucketTarget {
    /// [`BUCKET_OP_CREATE`] or [`BUCKET_OP_DELETE`].
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// CREATE: the bucket name bytes, exactly as signed; empty for DELETE.
    #[prost(bytes = "vec", tag = "2")]
    pub name: Vec<u8>,
    /// DELETE, PUT_POLICY and DELETE_POLICY: 16-byte `BucketId`; empty for CREATE.
    #[prost(bytes = "vec", tag = "3")]
    pub bucket: Vec<u8>,
    /// PUT_POLICY (WP-D0-17 PR-2): the SEAM-14 §3.13 bucket policy document, 1..=20,480 bytes; PUT_VERSIONING: one
    /// byte; PUT_LOCK_CONFIG (S4.6 Object Lock slice 2): the 6-byte configuration; empty otherwise.
    #[prost(bytes = "vec", tag = "4")]
    pub document: Vec<u8>,
    /// CREATE_GRANT (WP-D2-05 task 2 PR-2): the extension release's 32-byte digest; empty otherwise.
    #[prost(bytes = "vec", tag = "5")]
    pub release_digest: Vec<u8>,
    /// REVOKE_GRANT (WP-D2-05 task 2 PR-2): the 16-byte `DestinationGrantId`; empty otherwise.
    #[prost(bytes = "vec", tag = "6")]
    pub grant_id: Vec<u8>,
    /// (SEAM-21 slice 1) PUT_LIMITS: the generation the request's `If-Match` names (`"lim-<generation>"`; 0 for a
    /// bucket with no limits document yet); 0 for every other op. Its `document` is the SEAM-21 JSON change.
    #[prost(uint64, tag = "7")]
    pub expected_generation: u64,
    /// CREATE only (S4.6 Object Lock slice 2; SEAM-08 co-owner ruling of 10 November 2026): an Object Lock enabled
    /// bucket (S3 `x-amz-bucket-object-lock-enabled: true`). Set on any other op it is refused; sent only on a session
    /// that negotiated `Feature::EXEC_OBJECT_LOCK_CONFIG`.
    #[prost(bool, tag = "8")]
    pub object_lock_enabled: bool,
    /// CREATE_GRANT only (S4.25): the grant also names `nvstx:mutation.delete` (S3 `x-nv-stx-grant-actions:
    /// mutation.delete`). Set on any other op it is refused; false otherwise.
    #[prost(bool, tag = "9")]
    pub grant_delete: bool,
    /// CREATE_GRANT only (S3.9 1b): the 16-byte source `BucketId` nv-stx-lb resolved in the target's namespace, or
    /// empty for none (DestinationGrant field 14). Set on any other op it is refused.
    #[prost(bytes = "vec", tag = "10")]
    pub grant_source_bucket: Vec<u8>,
    /// CREATE_GRANT only (S3.9 1b): the 16-byte grantee `PrincipalId`, or empty for none (DestinationGrant field 15).
    /// Set on any other op it is refused.
    #[prost(bytes = "vec", tag = "11")]
    pub grant_grantee: Vec<u8>,
}

/// `BucketTarget.op`: CreateBucket.
pub const BUCKET_OP_CREATE: u32 = 1;
/// `BucketTarget.op`: DeleteBucket.
pub const BUCKET_OP_DELETE: u32 = 2;
/// `BucketTarget.op`: PutBucketPolicy (WP-D0-17 PR-2).
pub const BUCKET_OP_PUT_POLICY: u32 = 3;
/// `BucketTarget.op`: DeleteBucketPolicy (WP-D0-17 PR-2): the bucket's document becomes the owner-only one.
pub const BUCKET_OP_DELETE_POLICY: u32 = 4;
/// `BucketTarget.op`: PutBucketVersioning (S4.6 slice 1): the bucket and a one-byte `document`, the requested state's
/// `BucketRecord` code (2 Enabled, 3 Suspended).
pub const BUCKET_OP_PUT_VERSIONING: u32 = 5;
/// `BucketTarget.op`: CreateDestinationGrant (WP-D2-05 task 2 PR-2, pilot): the bucket and the release's 32-byte
/// `release_digest`; storage mints the grant ID.
pub const BUCKET_OP_CREATE_GRANT: u32 = 6;
/// `BucketTarget.op`: RevokeDestinationGrant (WP-D2-05 task 2 PR-2, pilot): the bucket and the 16-byte `grant_id`.
pub const BUCKET_OP_REVOKE_GRANT: u32 = 7;
/// `BucketTarget.op`: GetBucketLimits (SEAM-21 slice 1, pilot): the bucket alone; answered with the limits view.
pub const BUCKET_OP_GET_LIMITS: u32 = 8;
/// `BucketTarget.op`: PutBucketLimits (SEAM-21 slice 1, pilot): the bucket, the JSON change in `document` and the
/// `expected_generation`.
pub const BUCKET_OP_PUT_LIMITS: u32 = 9;
/// `BucketTarget.op`: PutObjectLockConfiguration (S4.6 Object Lock slice 2): the bucket and the 6-byte configuration
/// `document` (`exec::LOCK_CONFIG_LEN`); storage's version-lifecycle provider admits and encodes it.
pub const BUCKET_OP_PUT_LOCK_CONFIG: u32 = 10;
/// `BucketTarget.op`: GetObjectLockConfiguration (S4.6 Object Lock slice 2): the bucket only; `BucketDone.object_lock`
/// answers the configuration.
pub const BUCKET_OP_GET_LOCK_CONFIG: u32 = 11;

/// A multipart UploadPart target (pilot; the XO's approved multipart plan, 6 November 2026). `Debug` shows the lock
/// token's length only (S5.12 step 2b).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct PartTarget {
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// 16-byte `UploadId`.
    #[prost(bytes = "vec", tag = "3")]
    pub upload_id: Vec<u8>,
    /// The part number, 1..=10,000.
    #[prost(uint32, tag = "4")]
    pub part_number: u32,
    /// The part's declared decoded length, when known.
    #[prost(uint64, optional, tag = "5")]
    pub declared_len: Option<u64>,
    /// 16-byte `InternalGenerationId` the part's staged records carry, lb-minted and token-bound.
    #[prost(bytes = "vec", tag = "6")]
    pub generation: Vec<u8>,
    /// The `CHECKSUM_ALG_*` code the part's checksum names (the lb verified it); [`CHECKSUM_ALG_NONE`] for none.
    #[prost(uint32, tag = "7")]
    pub checksum_alg: u32,
    /// S5.12 step 2b: as [`PutTarget::lock_token`], the holder's SEAM-06 §3.8 writer-lock token, exactly
    /// [`crate::exec::LOCK_TOKEN_LEN`] bytes, or empty for none (zero wire bytes). The capability's SEAM-05 `io` names
    /// its `lock_token_fp`; storage compares the two before anything opens the token.
    #[prost(bytes = "vec", tag = "8")]
    pub lock_token: Vec<u8>,
}

impl core::fmt::Debug for PartTarget {
    // SEAM-06 INV-LK-40: a lock token never reaches a log; only its length shows. The other fields print as prost's
    // derive printed them
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PartTarget")
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("upload_id", &self.upload_id)
            .field("part_number", &self.part_number)
            .field("declared_len", &self.declared_len)
            .field("generation", &self.generation)
            .field("checksum_alg", &self.checksum_alg)
            .field("lock_token_len", &self.lock_token.len())
            .finish()
    }
}

/// `checksum_alg`: no checksum.
pub const CHECKSUM_ALG_NONE: u32 = 0;
/// `checksum_alg`: CRC-32.
pub const CHECKSUM_ALG_CRC32: u32 = 1;
/// `checksum_alg`: CRC-32C.
pub const CHECKSUM_ALG_CRC32C: u32 = 2;
/// `checksum_alg`: SHA-256.
pub const CHECKSUM_ALG_SHA256: u32 = 3;
/// `checksum_alg`: CRC-64/NVME.
pub const CHECKSUM_ALG_CRC64NVME: u32 = 4;

/// The `checksum_alg` code of a permit `ChecksumValue.algorithm` (the S3 SDK name the lb writes: `CRC32`, `CRC32C`,
/// `SHA256`, `CRC64NVME`); `None` for any other.
pub fn checksum_alg_code(algorithm: &[u8]) -> Option<u32> {
    match algorithm {
        b"CRC32" => Some(CHECKSUM_ALG_CRC32),
        b"CRC32C" => Some(CHECKSUM_ALG_CRC32C),
        b"SHA256" => Some(CHECKSUM_ALG_SHA256),
        b"CRC64NVME" => Some(CHECKSUM_ALG_CRC64NVME),
        _ => None,
    }
}

/// A CompleteMultipartUpload target (pilot). `Debug` shows the lock token's length only (S5.12 step 2b).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct CompleteTarget {
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// 16-byte `UploadId`.
    #[prost(bytes = "vec", tag = "3")]
    pub upload_id: Vec<u8>,
    /// 16-byte `InternalGenerationId` of the assembled object, lb-minted and token-bound.
    #[prost(bytes = "vec", tag = "4")]
    pub generation: Vec<u8>,
    /// The client's ordered part list, strictly ascending. With `continued` it is the list's first chunk.
    #[prost(message, repeated, tag = "5")]
    pub parts: Vec<CompletedPart>,
    /// The list continues in `CompleteParts` EVENTs, the last one marked and carrying END_STREAM (§3.3). Valid only
    /// with feature bit 17 `exec.complete-continuation` enabled on the session.
    #[prost(bool, tag = "6")]
    pub continued: bool,
    /// S4.7 folder ACL slice B: the oneof `expected_head` (fields 7 and 8), the selection nv-stx-lb's fresh Complete-time
    /// folder decision was made on, held as `PutTarget.expected_head` is (SEAM-05 G3 `HeadIs`); absent: no pin. Sent
    /// only on a session with feature bit 25 `exec.put-pin`.
    #[prost(oneof = "complete_target::ExpectedHead", tags = "7, 8")]
    pub expected_head: Option<complete_target::ExpectedHead>,
    /// S3 `If-None-Match: *`, held as `PutTarget.if_none_match_any` is. Sent `true` only on a session with feature bit
    /// 26 `exec.put-if-none-match`.
    #[prost(bool, tag = "9")]
    pub if_none_match_any: bool,
    /// S5.12 step 2b: as [`PutTarget::lock_token`], the holder's SEAM-06 §3.8 writer-lock token, exactly
    /// [`crate::exec::LOCK_TOKEN_LEN`] bytes, or empty for none (zero wire bytes). The capability's SEAM-05 `io` names
    /// its `lock_token_fp`; storage compares the two before anything opens the token.
    #[prost(bytes = "vec", tag = "10")]
    pub lock_token: Vec<u8>,
}

impl core::fmt::Debug for CompleteTarget {
    // SEAM-06 INV-LK-40: a lock token never reaches a log; only its length shows. The other fields print as prost's
    // derive printed them
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompleteTarget")
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("upload_id", &self.upload_id)
            .field("generation", &self.generation)
            .field("parts", &self.parts)
            .field("continued", &self.continued)
            .field("expected_head", &self.expected_head)
            .field("if_none_match_any", &self.if_none_match_any)
            .field("lock_token_len", &self.lock_token.len())
            .finish()
    }
}

/// Nested types of [`CompleteTarget`].
pub mod complete_target {
    /// The oneof `expected_head`: what the key's head selected when nv-stx-lb decided the Complete.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum ExpectedHead {
        /// The head selected this version: exactly 16 bytes, not all zero (`crate::exec` refuses any other).
        #[prost(bytes = "vec", tag = "7")]
        ExpectedGeneration(Vec<u8>),
        /// The head selected nothing; only `true` is valid (`crate::exec` refuses `false`).
        #[prost(bool, tag = "8")]
        ExpectedNone(bool),
    }
}

/// A continuation chunk of a CompleteMultipartUpload part list (`StreamEvent` member 8, §3.3).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CompleteParts {
    /// The next parts, continuing the strictly ascending order of the chunks before.
    #[prost(message, repeated, tag = "1")]
    pub parts: Vec<CompletedPart>,
    /// The list's last chunk.
    #[prost(bool, tag = "2")]
    pub last: bool,
}

/// One entry of a CompleteMultipartUpload part list.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CompletedPart {
    /// The part number, 1..=10,000.
    #[prost(uint32, tag = "1")]
    pub part_number: u32,
    /// The part's ETag as UploadPart answered it.
    #[prost(bytes = "vec", tag = "2")]
    pub etag: Vec<u8>,
    /// The ChecksumAlg of the client's part `Checksum<ALG>` element (codes as `PartTarget.checksum_alg`); 0 none.
    #[prost(uint32, tag = "3")]
    pub checksum_alg: u32,
    /// That element's decoded value, 4..=32 bytes; empty when `checksum_alg` is 0. Storage compares it with the
    /// checksum the part was verified and stored with.
    #[prost(bytes = "vec", tag = "4")]
    pub checksum: Vec<u8>,
}

/// A CreateMultipartUpload or AbortMultipartUpload target (pilot). `Debug` shows the lock token's length only (S5.12
/// step 2b).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct UploadTarget {
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// 16-byte `UploadId`, minted by the lb at Create.
    #[prost(bytes = "vec", tag = "3")]
    pub upload_id: Vec<u8>,
    /// [`UPLOAD_OP_CREATE`] or [`UPLOAD_OP_ABORT`].
    #[prost(uint32, tag = "4")]
    pub op: u32,
    /// 16-byte `InternalGenerationId` the lb kernel minted with the `ObjectStage` token (every binding names one); it
    /// names no version.
    #[prost(bytes = "vec", tag = "5")]
    pub generation: Vec<u8>,
    /// Create only: the `CHECKSUM_ALG_*` code `x-amz-checksum-algorithm` requested, recorded on the upload;
    /// [`CHECKSUM_ALG_NONE`] for none (and always on Abort).
    #[prost(uint32, tag = "6")]
    pub checksum_alg: u32,
    /// S5.12 step 2b, Create only: as [`PutTarget::lock_token`], the holder's SEAM-06 §3.8 writer-lock token, exactly
    /// [`crate::exec::LOCK_TOKEN_LEN`] bytes, or empty for none (zero wire bytes; always on Abort). The capability's
    /// SEAM-05 `io` names its `lock_token_fp`; storage compares the two before anything opens the token.
    #[prost(bytes = "vec", tag = "7")]
    pub lock_token: Vec<u8>,
}

impl core::fmt::Debug for UploadTarget {
    // SEAM-06 INV-LK-40: a lock token never reaches a log; only its length shows. The other fields print as prost's
    // derive printed them
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UploadTarget")
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("upload_id", &self.upload_id)
            .field("op", &self.op)
            .field("generation", &self.generation)
            .field("checksum_alg", &self.checksum_alg)
            .field("lock_token_len", &self.lock_token.len())
            .finish()
    }
}

/// `UploadTarget.op`: CreateMultipartUpload.
pub const UPLOAD_OP_CREATE: u32 = 1;
/// `UploadTarget.op`: AbortMultipartUpload.
pub const UPLOAD_OP_ABORT: u32 = 2;

/// A DELETE target: the version the DELETE token binds (XO ruling R2, 6 November 2026).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeleteTarget {
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// 16-byte `InternalGenerationId`: the generation the lb resolved as current and the token binds.
    #[prost(bytes = "vec", tag = "3")]
    pub generation: Vec<u8>,
}

/// A read target.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ReadTarget {
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes, exactly as signed.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// 16-byte `InternalGenerationId`; B3: empty for an unresolved read of the current version.
    #[prost(bytes = "vec", tag = "3")]
    pub generation: Vec<u8>,
    /// The absolute range; absent for the whole object. The proto's `oneof span` with `range_spec`: mirrored as two
    /// fields (the same wire), at most one present (`validate_target`).
    #[prost(message, optional, tag = "4")]
    pub range: Option<ByteRange>,
    /// B3: the S3 Range as sent, resolved by the worker (unresolved reads only).
    #[prost(message, optional, tag = "5")]
    pub range_spec: Option<RangeSpec>,
    /// B3: an `If-Match` ETag, at most 64 bytes; empty for none.
    #[prost(bytes = "vec", tag = "6")]
    pub if_match: Vec<u8>,
}

/// B3: one S3 byte range before resolution.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct RangeSpec {
    /// The first byte (`bytes=first-[last]`).
    #[prost(uint64, optional, tag = "1")]
    pub first: Option<u64>,
    /// The inclusive last byte; absent with `first` = to the end.
    #[prost(uint64, optional, tag = "2")]
    pub last: Option<u64>,
    /// The suffix length (`bytes=-n`), alone.
    #[prost(uint64, optional, tag = "3")]
    pub suffix_len: Option<u64>,
}

/// A PUT target. `Debug` shows the lock token's length only (S4.6 slice 3).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct PutTarget {
    /// 16-byte `BucketId`.
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// `ObjectKey` bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// The declared decoded length, when known.
    #[prost(uint64, optional, tag = "3")]
    pub declared_len: Option<u64>,
    /// 16-byte `InternalGenerationId` the nv-stx-lb kernel minted with the PUT token, the same bytes the token binds;
    /// required (SEAM-08 0.10, INV-RPC-37).
    #[prost(bytes = "vec", tag = "4")]
    pub generation: Vec<u8>,
    /// The client's `Content-Type` as CP-021 parsed it; empty when none was sent (zero wire bytes). At most
    /// [`crate::exec::MAX_PUT_CONTENT_TYPE`] bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub content_type: Vec<u8>,
    /// `x-amz-meta-*` as CP-021 parsed them, strictly ascending by name; empty when none (zero wire bytes).
    #[prost(message, repeated, tag = "6")]
    pub user_metadata: Vec<UserMetadataEntry>,
    /// S4.6: `x-amz-tagging` as CP-021 parsed it, strictly ascending by key; empty when none (zero wire bytes). At most
    /// [`crate::exec::MAX_TAGS`] tags.
    #[prost(message, repeated, tag = "7")]
    pub tags: Vec<Tag>,
    /// S4.6 slice 3: the holder's SEAM-06 §3.8 writer-lock token, exactly [`crate::exec::LOCK_TOKEN_LEN`] bytes, or
    /// empty for none (zero wire bytes). The capability's SEAM-05 `io` names its `lock_token_fp`; storage compares the
    /// two before anything opens the token.
    #[prost(bytes = "vec", tag = "8")]
    pub lock_token: Vec<u8>,
    /// S4.7 folder ACL slice B: the oneof `expected_head` (fields 9 and 10), the selection nv-stx-lb's folder decision
    /// was made on and storage's publication is held to (SEAM-05 G3 `HeadIs(Selection)`); `None` pins nothing (zero
    /// wire bytes). Sent only on a session that negotiated feature bit 25 `exec.put-pin`.
    #[prost(oneof = "put_target::ExpectedHead", tags = "9, 10")]
    pub expected_head: Option<put_target::ExpectedHead>,
    /// S3 `If-None-Match: *` (SEAM-07 §3.11): publish only when the key has no current object (SEAM-05 G3
    /// `IfNoneMatchAny`); `false` is unconditional (zero wire bytes). Sent `true` only on a session that negotiated
    /// feature bit 26 `exec.put-if-none-match`.
    #[prost(bool, tag = "11")]
    pub if_none_match_any: bool,
}

/// `PutTarget` oneofs.
pub mod put_target {
    /// The oneof `expected_head`: what the key's head selected when nv-stx-lb decided the PUT.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum ExpectedHead {
        /// The head selected this version: exactly 16 bytes, not all zero (`crate::exec` refuses any other).
        #[prost(bytes = "vec", tag = "9")]
        ExpectedGeneration(Vec<u8>),
        /// The head selected nothing; only `true` is valid (`crate::exec` refuses `false`).
        #[prost(bool, tag = "10")]
        ExpectedNone(bool),
    }
}

impl core::fmt::Debug for PutTarget {
    // SEAM-06 INV-LK-40: a lock token never reaches a log; only its length shows. The other fields print as prost's
    // derive printed them (the key and metadata were shown before; their own redaction is not this slice's)
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PutTarget")
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("declared_len", &self.declared_len)
            .field("generation", &self.generation)
            .field("content_type", &self.content_type)
            .field("user_metadata", &self.user_metadata)
            .field("tags", &self.tags)
            .field("lock_token_len", &self.lock_token.len())
            // SEAM-18 INV-TEL-10: (S4.7 folder ACL slice B) which pin rides, never the generation it names
            .field(
                "expected_head",
                &match &self.expected_head {
                    None => "none",
                    Some(put_target::ExpectedHead::ExpectedGeneration(_)) => "generation",
                    Some(put_target::ExpectedHead::ExpectedNone(_)) => "no-version",
                },
            )
            .field("if_none_match_any", &self.if_none_match_any)
            .finish()
    }
}

/// One S3 tag (S4.6). `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct Tag {
    /// The tag key, UTF-8.
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    /// The tag value, UTF-8.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

impl core::fmt::Debug for Tag {
    // Rule (SEAM-07 INV-S3-39): a tag is customer data, so a log shows its lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tag")
            .field("key_len", &self.key.len())
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// One `x-amz-meta-*` pair: the name without its prefix, in lower case, and the value. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct UserMetadataEntry {
    /// The name, without `x-amz-meta-`.
    #[prost(bytes = "vec", tag = "1")]
    pub name: Vec<u8>,
    /// The value.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

impl core::fmt::Debug for UserMetadataEntry {
    // Rule (SEAM-07 INV-S3-39): user metadata is customer data, so a log shows its lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserMetadataEntry")
            .field("name_len", &self.name.len())
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// SEAM-02 `ByteRange`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct ByteRange {
    /// First byte.
    #[prost(uint64, tag = "1")]
    pub start: u64,
    /// One past the last byte.
    #[prost(uint64, tag = "2")]
    pub end_exclusive: u64,
}

/// The credit reference.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct CreditRef {
    /// The variant; `None` when absent or unknown to this release.
    #[prost(oneof = "credit_ref::Kind", tags = "1, 2")]
    pub kind: Option<credit_ref::Kind>,
}

/// `CreditRef` variants.
pub mod credit_ref {
    /// A `CreditRef` variant.
    #[derive(Clone, Copy, PartialEq, Eq, ::prost::Oneof)]
    pub enum Kind {
        /// An explicit `CreditGrant`.
        #[prost(uint64, tag = "1")]
        GrantId(u64),
        /// OD-RPC-15 (b): the worker reserves and consumes credit atomically at §3.8 check e (feature bit 12 only).
        #[prost(message, tag = "2")]
        ReserveInline(super::ReserveInline),
    }
}

/// OD-RPC-15 (b) reserve on dispatch: the class is the `Dispatch` target's; no other terms yet.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct ReserveInline {}

/// The SEAM-09 transport plan (§3.9).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TransportPlan {
    /// SEAM-09 `TransportKind` code.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// SEAM-09 `FabricProtection` code.
    #[prost(uint32, tag = "2")]
    pub protection: u32,
    /// `FabricSuiteId`, `EncryptedFabric` only.
    #[prost(uint32, tag = "3")]
    pub suite: u32,
    /// Window size in bytes.
    #[prost(uint32, tag = "4")]
    pub window_size: u32,
    /// Initial window credits.
    #[prost(uint32, tag = "5")]
    pub initial_window_credits: u32,
    /// SEAM-02 payload-class code.
    #[prost(uint32, tag = "6")]
    pub class: u32,
    /// Permit digest algorithm.
    #[prost(uint32, tag = "7")]
    pub digest_alg: u32,
    /// TL-01 release token.
    #[prost(bytes = "vec", tag = "8")]
    pub release_token: Vec<u8>,
}

/// The §3.11 route record.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RouteDecisionRecord {
    /// The route attempt.
    #[prost(uint32, tag = "1")]
    pub attempt: u32,
    /// The chosen worker.
    #[prost(message, optional, tag = "2")]
    pub chosen: Option<InstanceRef>,
    /// `SelectionReason` code.
    #[prost(uint32, tag = "3")]
    pub reason: u32,
    /// Lowest estimate.
    #[prost(uint64, tag = "4")]
    pub band_floor_us: u64,
    /// Band ceiling.
    #[prost(uint64, tag = "5")]
    pub band_ceiling_us: u64,
    /// Candidates considered.
    #[prost(uint32, tag = "6")]
    pub candidates_considered: u32,
    /// `FallbackReason` code; 0 none.
    #[prost(uint32, tag = "7")]
    pub fallback: u32,
}

/// EXEC method 4.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Reconcile {
    /// 16-byte `CommitId`.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// Fence the commit when it is not published.
    #[prost(bool, tag = "2")]
    pub fence_if_unpublished: bool,
    /// S1.16: 16-byte `BucketId` of the candidate the marker names.
    #[prost(bytes = "vec", tag = "3")]
    pub bucket: Vec<u8>,
    /// S1.16: the candidate's `ObjectKey`.
    #[prost(bytes = "vec", tag = "4")]
    pub key: Vec<u8>,
    /// S1.16: 16-byte `InternalGenerationId` of the candidate.
    #[prost(bytes = "vec", tag = "5")]
    pub generation: Vec<u8>,
}

/// The `Reconcile` result.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ReconcileResult {
    /// The definitive outcome; `None` when absent or unknown to this release.
    #[prost(oneof = "reconcile_result::Outcome", tags = "1, 2, 3")]
    pub outcome: Option<reconcile_result::Outcome>,
}

/// `ReconcileResult` variants.
pub mod reconcile_result {
    /// A `ReconcileResult` outcome.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Outcome {
        /// Published once.
        #[prost(message, tag = "1")]
        Committed(super::CommittedOutcome),
        /// Fenced: never published.
        #[prost(message, tag = "2")]
        Fenced(super::Fenced),
        /// Not yet decided (`fence_if_unpublished = false` only).
        #[prost(message, tag = "3")]
        Pending(super::Pending),
    }
}

/// `Fenced`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Fenced {}

/// `Pending`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Pending {}

/// The terminal OK response body of a `Dispatch`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Completed {
    /// The outcome.
    #[prost(message, optional, tag = "1")]
    pub outcome: Option<Outcome>,
    /// The audit evidence.
    #[prost(message, optional, tag = "2")]
    pub audit: Option<AuditEvidence>,
}

/// A `Completed` outcome.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Outcome {
    /// The variant; `None` when absent or unknown to this release.
    #[prost(oneof = "outcome::Kind", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11")]
    pub kind: Option<outcome::Kind>,
}

/// `Outcome` variants.
pub mod outcome {
    /// An `Outcome` variant.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Kind {
        /// A published mutation.
        #[prost(message, tag = "1")]
        Committed(super::CommittedOutcome),
        /// A completed read.
        #[prost(message, tag = "2")]
        ReadDone(super::ReadDone),
        /// A committed multipart part record (pilot).
        #[prost(message, tag = "3")]
        PartStaged(super::PartStaged),
        /// A committed multipart Create or Abort (pilot).
        #[prost(message, tag = "4")]
        Meta(super::MetaDone),
        /// A committed CreateBucket or DeleteBucket (bucket ops).
        #[prost(message, tag = "5")]
        Bucket(super::BucketDone),
        /// (S1.14 task 3, pilot) A committed CreateTenantPrincipal, with its new secret.
        #[prost(message, tag = "6")]
        Principal(super::PrincipalDone),
        /// (S4.6 writer locks, pilot) A committed lock operation, with the new token on acquire.
        #[prost(message, tag = "7")]
        WriterLock(super::WriterLockDone),
        /// (S4.6 Object Lock slice 1) A GetObjectLegalHold's answer.
        #[prost(message, tag = "8")]
        LegalHold(super::LegalHoldDone),
        /// (S4.6 Object Lock slice 2) A GetObjectRetention's answer.
        #[prost(message, tag = "9")]
        Retention(super::RetentionDone),
        /// (S4.7, pilot) An identity-mapping operation's answer.
        #[prost(message, tag = "10")]
        IdentityMapping(super::IdentityMappingDone),
        /// (S4.7, WP-D3-07, pilot) A folder-security operation's answer.
        #[prost(message, tag = "11")]
        FolderSecurity(super::FolderSecurityDone),
    }
}

/// (S4.6 writer locks, pilot) The lock record a committed `WriterLockTarget` left: ACTIVE after acquire, heartbeat and
/// reconcile, RELEASED after release and break. The acquire's or reconcile's new token is a bearer secret carried once
/// from storage to the lb: `Debug` shows its length only, and it is wiped on drop.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct WriterLockDone {
    /// [`WRITER_LOCK_STATE_ACTIVE`] or [`WRITER_LOCK_STATE_RELEASED`].
    #[prost(uint32, tag = "1")]
    pub state: u32,
    /// The record's fencing counter, >= 1.
    #[prost(uint64, tag = "2")]
    pub fencing_counter: u64,
    /// The namespace epoch the record was written under, >= 1.
    #[prost(uint64, tag = "3")]
    pub namespace_epoch: u64,
    /// The record's `heartbeat_seq` after the operation.
    #[prost(uint64, tag = "4")]
    pub heartbeat_seq: u64,
    /// ACQUIRE and RECONCILE: the new SEAM-06 §3.8 token, exactly 210 bytes; otherwise empty.
    #[prost(bytes = "vec", tag = "5")]
    pub lock_token: Vec<u8>,
    /// 16-byte storage-minted `CommitId`.
    #[prost(bytes = "vec", tag = "6")]
    pub commit_id: Vec<u8>,
}

impl core::fmt::Debug for WriterLockDone {
    // SEAM-06 INV-LK-40: a lock token never reaches a log; only its length shows
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLockDone")
            .field("state", &self.state)
            .field("fencing_counter", &self.fencing_counter)
            .field("namespace_epoch", &self.namespace_epoch)
            .field("heartbeat_seq", &self.heartbeat_seq)
            .field("lock_token_len", &self.lock_token.len())
            .field("commit_id_len", &self.commit_id.len())
            .finish()
    }
}

impl Drop for WriterLockDone {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.lock_token.zeroize();
    }
}

/// `WriterLockDone.state`: SEAM-06 §3.6 `active`.
pub const WRITER_LOCK_STATE_ACTIVE: u32 = 1;
/// `WriterLockDone.state`: SEAM-06 §3.6 `released`.
pub const WRITER_LOCK_STATE_RELEASED: u32 = 4;

/// (S1.14 task 3, pilot) A committed CreateTenantPrincipal: the one message that carries a new S3 secret, from storage
/// to the lb, once. `Debug` shows only lengths, never the access key ID or a secret byte, and the secret is wiped on
/// drop (as `HelloAck`'s permit key).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct PrincipalDone {
    /// 16-byte storage-minted `PrincipalId`.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// The new access key ID, `NX` and 18 RFC 4648 base32 characters.
    #[prost(bytes = "vec", tag = "2")]
    pub access_key_id: Vec<u8>,
    /// The new secret, exactly 30 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub secret: Vec<u8>,
    /// 16-byte storage-minted `CommitId`.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
}

impl core::fmt::Debug for PrincipalDone {
    // SEAM-08 INV-RPC-19: a client secret never reaches a log, trace or ErrorStatus through this message
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrincipalDone")
            .field("principal_id_len", &self.principal_id.len())
            .field("access_key_id_len", &self.access_key_id.len())
            .field("secret_len", &self.secret.len())
            .field("commit_id_len", &self.commit_id.len())
            .finish()
    }
}

// SEAM-08 INV-RPC-19: the secret and its access key ID are zeroized when the message is dropped, on every path
impl Drop for PrincipalDone {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.secret.zeroize();
        self.access_key_id.zeroize();
    }
}

/// A committed CreateBucket or DeleteBucket.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BucketDone {
    /// 16-byte `BucketId`: storage-minted (CREATE) or the target's (DELETE).
    #[prost(bytes = "vec", tag = "1")]
    pub bucket: Vec<u8>,
    /// 16-byte storage-minted `CommitId`.
    #[prost(bytes = "vec", tag = "2")]
    pub commit_id: Vec<u8>,
    /// (WP-D2-05 task 2 PR-2) CREATE_GRANT: the storage-minted 16-byte `DestinationGrantId`; empty for every other op.
    #[prost(bytes = "vec", tag = "3")]
    pub grant_id: Vec<u8>,
    /// (SEAM-21 slice 1) GET_LIMITS: the bucket's limits view (SEAM-21 JSON, storage-rendered); empty for every other
    /// op. A read commits nothing, so a `BucketDone` with a document carries no `commit_id`.
    #[prost(bytes = "vec", tag = "4")]
    pub document: Vec<u8>,
    /// (SEAM-21 slice 1) GET_LIMITS: the limits document's generation (0: none); PUT_LIMITS: the new generation
    /// (at least 1); 0 for every other op.
    #[prost(uint64, tag = "5")]
    pub limits_generation: u64,
    /// (S4.6 Object Lock slice 2) GET_LOCK_CONFIG: the bucket's configuration, the 6-byte form of
    /// `BucketTarget.document` (`exec::LOCK_CONFIG_LEN`); empty for every other op.
    #[prost(bytes = "vec", tag = "6")]
    pub object_lock: Vec<u8>,
}

/// A committed multipart part record (pilot).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PartStaged {
    /// 16-byte `UploadId`, the target's.
    #[prost(bytes = "vec", tag = "1")]
    pub upload_id: Vec<u8>,
    /// The target's part number.
    #[prost(uint32, tag = "2")]
    pub part_number: u32,
    /// The part generation committed, at least 1.
    #[prost(uint64, tag = "3")]
    pub part_generation: u64,
    /// The part's ETag.
    #[prost(bytes = "vec", tag = "4")]
    pub etag: Vec<u8>,
    /// 16-byte `CommitId`, equal to `Accepted.commit_id`.
    #[prost(bytes = "vec", tag = "5")]
    pub commit_id: Vec<u8>,
}

/// A committed multipart Create or Abort (pilot).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MetaDone {
    /// 16-byte `UploadId`, the target's.
    #[prost(bytes = "vec", tag = "1")]
    pub upload_id: Vec<u8>,
}

/// A published mutation.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CommittedOutcome {
    /// 16-byte `InternalGenerationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub internal_generation: Vec<u8>,
    /// SEAM-02 `PublicVersionId` text; empty for none.
    #[prost(bytes = "vec", tag = "2")]
    pub public_version_id: Vec<u8>,
    /// SEAM-02 `ETag` bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub etag: Vec<u8>,
    /// 16-byte `CommitId`.
    #[prost(bytes = "vec", tag = "4")]
    pub commit_id: Vec<u8>,
    /// S4.6 slice 2: a key DELETE wrote a delete marker (S3 `x-amz-delete-marker: true`); `public_version_id` is
    /// then the marker's own version (`null` or its ID), and `internal_generation` stays the generation the DELETE was
    /// dispatched for. `false` otherwise, and on every other outcome.
    #[prost(bool, tag = "5")]
    pub delete_marker: bool,
}

/// A completed read.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct ReadDone {
    /// Bytes sent.
    #[prost(uint64, tag = "1")]
    pub bytes_sent: u64,
    /// The stored checksums verified.
    #[prost(bool, tag = "2")]
    pub checksum_verified: bool,
}

/// SEAM-18 audit evidence.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuditEvidence {
    /// An audit event is required.
    #[prost(bool, tag = "1")]
    pub required: bool,
    /// SEAM-18 `AuditRef` bytes; empty for none.
    #[prost(bytes = "vec", tag = "2")]
    pub persisted: Vec<u8>,
}

/// An exec stream event (`EVENT` frame).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StreamEvent {
    /// The event; `None` when absent or unknown to this release.
    #[prost(oneof = "stream_event::Event", tags = "1, 2, 3, 4, 5, 7, 8")]
    pub event: Option<stream_event::Event>,
}

/// `StreamEvent` variants.
pub mod stream_event {
    /// A `StreamEvent` variant.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Event {
        /// Worker: the execution started.
        #[prost(message, tag = "1")]
        Accepted(super::Accepted),
        /// Receiver: windows granted.
        #[prost(message, tag = "2")]
        WindowGrant(super::WindowGrant),
        /// Producer: a window holds bytes.
        #[prost(message, tag = "3")]
        WindowPosted(super::WindowPosted),
        /// Consumer: a window is free.
        #[prost(message, tag = "4")]
        WindowReleased(super::WindowReleased),
        /// Producer: the payload ended.
        #[prost(message, tag = "5")]
        StreamEnd(super::StreamEnd),
        /// LB: the final-validation permit.
        #[prost(message, tag = "7")]
        FinalValidationPermit(super::FinalValidationPermit),
        /// LB: a continuation chunk of a Complete's part list (§3.3).
        #[prost(message, tag = "8")]
        CompleteParts(super::CompleteParts),
    }
}

/// The §3.5 execution reference.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ExecutionRef {
    /// 16-byte `InstanceId` of the worker.
    #[prost(bytes = "vec", tag = "1")]
    pub worker: Vec<u8>,
    /// `InstanceGeneration`, never 0.
    #[prost(uint64, tag = "2")]
    pub instance_generation: u64,
    /// `ExecutionGeneration`, never 0.
    #[prost(uint64, tag = "3")]
    pub execution_generation: u64,
}

/// `Accepted`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Accepted {
    /// The execution.
    #[prost(message, optional, tag = "1")]
    pub exec: Option<ExecutionRef>,
    /// 16-byte `CommitId`, a Put only.
    #[prost(bytes = "vec", tag = "2")]
    pub commit_id: Vec<u8>,
    /// The first staging grant (PUT).
    #[prost(message, repeated, tag = "3")]
    pub windows: Vec<WindowGrantEntry>,
    /// The head (GET).
    #[prost(message, optional, tag = "4")]
    pub head: Option<HeadConfirm>,
    /// The payload-channel token (local IPC).
    #[prost(message, optional, tag = "5")]
    pub payload_bind: Option<PayloadChannelToken>,
    /// (operator q44 R-E, the size band) A `LocalRelay` GET the worker serves inline: its served length is outside
    /// [`crate::exec::RELAY_BAND`].
    #[prost(bool, tag = "6")]
    pub served_inline: bool,
    /// (D36 (c), feature bit 20) A PUT dispatched with `early_windows` k: k, the first sequence `windows` grants (the
    /// lb held 0..k); 0 on every other `Accepted`.
    #[prost(uint32, tag = "7")]
    pub first_granted_seq: u32,
}

/// The GET head.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct HeadConfirm {
    /// 16-byte `InternalGenerationId`.
    #[prost(bytes = "vec", tag = "1")]
    pub internal_generation: Vec<u8>,
    /// Logical length.
    #[prost(uint64, tag = "2")]
    pub length: u64,
    /// SEAM-02 representation tag DM-CBE.
    #[prost(bytes = "vec", tag = "3")]
    pub representation: Vec<u8>,
    /// `ETag` bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub etag: Vec<u8>,
    /// B3: 16-byte `PublicVersionId`; empty for the null version.
    #[prost(bytes = "vec", tag = "5")]
    pub public_version: Vec<u8>,
    /// B3: the version's commit time, Unix ms.
    #[prost(uint64, tag = "6")]
    pub last_modified_ms: u64,
    /// B3: `Content-Type`, at most 1,024 bytes (`exec::MAX_CONTENT_TYPE`).
    #[prost(string, tag = "7")]
    pub content_type: String,
    /// B3: the bytes served; absent for the whole object.
    #[prost(message, optional, tag = "8")]
    pub served: Option<ByteRange>,
    /// The version's stored user metadata (ObjectVersion field 12), as `LbReadPlan.user_metadata`: names 1..=2,048
    /// bytes in strictly ascending order, names plus values at most 2,048 bytes (`exec::MAX_PUT_USER_METADATA`).
    #[prost(message, repeated, tag = "9")]
    pub user_metadata: Vec<UserMetadataEntry>,
    /// S4.6: the version's stored tag count (ObjectTags `0x15`), 0..=[`crate::exec::MAX_TAGS`]; rendered as
    /// `x-amz-tagging-count` when above 0.
    #[prost(uint32, tag = "10")]
    pub tag_count: u32,
}

/// The local payload-channel token.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PayloadChannelToken {
    /// 16-byte `NamespaceId`.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace: Vec<u8>,
    /// 32-byte single-use token.
    #[prost(bytes = "vec", tag = "2")]
    pub token: Vec<u8>,
    /// Relative lifetime.
    #[prost(uint32, tag = "3")]
    pub ttl_ms: u32,
}

/// One granted window.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct WindowGrantEntry {
    /// The window sequence number.
    #[prost(uint32, tag = "1")]
    pub window_seq: u32,
    /// SEAM-09 `RemoteWindowRef`; empty on local IPC.
    #[prost(bytes = "vec", tag = "2")]
    pub remote_window: Vec<u8>,
}

/// `WindowGrant`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct WindowGrant {
    /// The grants.
    #[prost(message, repeated, tag = "1")]
    pub grants: Vec<WindowGrantEntry>,
}

/// `WindowPosted`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct WindowPosted {
    /// The window sequence number.
    #[prost(uint32, tag = "1")]
    pub seq: u32,
    /// Logical offset of the window's first byte.
    #[prost(uint64, tag = "2")]
    pub logical_offset: u64,
    /// Bytes in the window.
    #[prost(uint32, tag = "3")]
    pub len: u32,
    /// SEAM-09 `WindowRef`; empty on local IPC.
    #[prost(bytes = "vec", tag = "4")]
    pub window: Vec<u8>,
    /// CRC-32C of the window's bytes.
    #[prost(uint32, tag = "5")]
    pub crc32c: u32,
}

/// S6.27 (the PUT copy-cut): [`WindowPosted`] with `window` as a [`prost::bytes::Bytes`]. Same message, same tags, same
/// wire bytes; only the decoded form differs: decoded from a `Bytes` frame body, `window` is a slice of that body (prost
/// takes a `Bytes` field from a `Bytes` input without copying), never a copy of it. Decode-side only: nothing sends it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct WindowPostedShared {
    /// The window sequence number.
    #[prost(uint32, tag = "1")]
    pub seq: u32,
    /// Logical offset of the window's first byte.
    #[prost(uint64, tag = "2")]
    pub logical_offset: u64,
    /// Bytes in the window.
    #[prost(uint32, tag = "3")]
    pub len: u32,
    /// SEAM-09 `WindowRef`; empty on local IPC. A slice of the frame it was decoded from.
    #[prost(bytes = "bytes", tag = "4")]
    pub window: ::prost::bytes::Bytes,
    /// CRC-32C of the window's bytes.
    #[prost(uint32, tag = "5")]
    pub crc32c: u32,
}

impl WindowPostedShared {
    /// The window's fields without its bytes (`window` empty): what the stream machines read (`seq`, the offset, `len`
    /// and the CRC), with no copy.
    pub fn fields(&self) -> WindowPosted {
        WindowPosted {
            seq: self.seq,
            logical_offset: self.logical_offset,
            len: self.len,
            window: Vec::new(),
            crc32c: self.crc32c,
        }
    }
}

impl From<WindowPosted> for WindowPostedShared {
    /// Takes the `Vec`'s buffer as it is (`Bytes::from(Vec<u8>)` copies nothing).
    fn from(w: WindowPosted) -> Self {
        Self {
            seq: w.seq,
            logical_offset: w.logical_offset,
            len: w.len,
            window: ::prost::bytes::Bytes::from(w.window),
            crc32c: w.crc32c,
        }
    }
}

impl From<WindowPostedShared> for WindowPosted {
    /// Back to the owned form: the window's bytes are copied unless the `Bytes` uniquely owns a `Vec` buffer.
    fn from(w: WindowPostedShared) -> Self {
        Self {
            seq: w.seq,
            logical_offset: w.logical_offset,
            len: w.len,
            window: Vec::from(w.window),
            crc32c: w.crc32c,
        }
    }
}

/// S6.27: [`StreamEvent`] decoded with its `WindowPosted` member as [`WindowPostedShared`]. The same oneof, the same
/// tags (a body is read exactly as `StreamEvent` reads it, the last oneof member winning); only member 3's decoded form
/// differs. Decode-side only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StreamEventShared {
    /// The event; `None` when absent or unknown to this release.
    #[prost(oneof = "stream_event_shared::Event", tags = "1, 2, 3, 4, 5, 7, 8")]
    pub event: Option<stream_event_shared::Event>,
}

/// `StreamEventShared` variants: [`stream_event::Event`]'s, with member 3 shared.
pub mod stream_event_shared {
    /// A `StreamEventShared` variant.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Event {
        /// Worker: the execution started.
        #[prost(message, tag = "1")]
        Accepted(super::Accepted),
        /// Receiver: windows granted.
        #[prost(message, tag = "2")]
        WindowGrant(super::WindowGrant),
        /// Producer: a window holds bytes (a slice of the received frame).
        #[prost(message, tag = "3")]
        WindowPosted(super::WindowPostedShared),
        /// Consumer: a window is free.
        #[prost(message, tag = "4")]
        WindowReleased(super::WindowReleased),
        /// Producer: the payload ended.
        #[prost(message, tag = "5")]
        StreamEnd(super::StreamEnd),
        /// LB: the final-validation permit.
        #[prost(message, tag = "7")]
        FinalValidationPermit(super::FinalValidationPermit),
        /// LB: a continuation chunk of a Complete's part list (§3.3).
        #[prost(message, tag = "8")]
        CompleteParts(super::CompleteParts),
    }
}

impl From<StreamEvent> for StreamEventShared {
    /// Moves every member; a window's `Vec` becomes its `Bytes` without a copy.
    fn from(ev: StreamEvent) -> Self {
        use stream_event::Event as E;
        use stream_event_shared::Event as S;
        Self {
            event: ev.event.map(|e| match e {
                E::Accepted(x) => S::Accepted(x),
                E::WindowGrant(x) => S::WindowGrant(x),
                E::WindowPosted(x) => S::WindowPosted(x.into()),
                E::WindowReleased(x) => S::WindowReleased(x),
                E::StreamEnd(x) => S::StreamEnd(x),
                E::FinalValidationPermit(x) => S::FinalValidationPermit(x),
                E::CompleteParts(x) => S::CompleteParts(x),
            }),
        }
    }
}

impl From<StreamEventShared> for StreamEvent {
    /// Moves every member; only a window's bytes may be copied ([`WindowPosted`]'s `From<WindowPostedShared>`).
    fn from(ev: StreamEventShared) -> Self {
        use stream_event::Event as E;
        use stream_event_shared::Event as S;
        Self {
            event: ev.event.map(|e| match e {
                S::Accepted(x) => E::Accepted(x),
                S::WindowGrant(x) => E::WindowGrant(x),
                S::WindowPosted(x) => E::WindowPosted(x.into()),
                S::WindowReleased(x) => E::WindowReleased(x),
                S::StreamEnd(x) => E::StreamEnd(x),
                S::FinalValidationPermit(x) => E::FinalValidationPermit(x),
                S::CompleteParts(x) => E::CompleteParts(x),
            }),
        }
    }
}

/// `WindowReleased`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct WindowReleased {
    /// The window sequence number.
    #[prost(uint32, tag = "1")]
    pub seq: u32,
}

/// `StreamEnd`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct StreamEnd {
    /// Total payload length.
    #[prost(uint64, tag = "1")]
    pub total_len: u64,
}

/// The §3.14 final-validation permit.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FinalValidationPermit {
    /// 16-byte `PermitNonce`.
    #[prost(bytes = "vec", tag = "1")]
    pub permit_id: Vec<u8>,
    /// 16-byte `TenantId`.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant: Vec<u8>,
    /// 16-byte `NamespaceId`.
    #[prost(bytes = "vec", tag = "3")]
    pub namespace: Vec<u8>,
    /// The target.
    #[prost(message, optional, tag = "4")]
    pub target: Option<PermitTarget>,
    /// The execution.
    #[prost(message, optional, tag = "5")]
    pub exec: Option<ExecutionRef>,
    /// Decoded payload length.
    #[prost(uint64, tag = "6")]
    pub actual_len: u64,
    /// Digest of the decoded payload.
    #[prost(message, optional, tag = "7")]
    pub digest: Option<Digest>,
    /// MD5 of the decoded payload.
    #[prost(bytes = "vec", tag = "8")]
    pub content_md5: Vec<u8>,
    /// Validated `x-amz-checksum-*` values.
    #[prost(message, repeated, tag = "9")]
    pub checksums: Vec<ChecksumValue>,
    /// SEAM-05 `ValidatedChecks` bits.
    #[prost(uint32, tag = "10")]
    pub validated: u32,
    /// The issuing LB instance.
    #[prost(message, optional, tag = "11")]
    pub issuer: Option<InstanceRef>,
    /// The permit authenticator.
    #[prost(message, optional, tag = "12")]
    pub auth: Option<PermitAuth>,
}

/// The permit target.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PermitTarget {
    /// The variant; `None` when absent or unknown to this release.
    #[prost(oneof = "permit_target::Kind", tags = "1, 2, 3")]
    pub kind: Option<permit_target::Kind>,
}

/// `PermitTarget` variants.
pub mod permit_target {
    /// A `PermitTarget` variant.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Kind {
        /// A PUT.
        #[prost(message, tag = "1")]
        Put(super::PermitPut),
        /// A multipart part (pilot).
        #[prost(message, tag = "2")]
        Part(super::PermitPart),
        /// S1.16 (G4 PR-2): a bit-27 session's CompleteMultipartUpload.
        #[prost(message, tag = "3")]
        Complete(super::PermitComplete),
    }
}

/// A PUT permit target.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PermitPut {
    /// 16-byte `CommitId`.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
}

/// A multipart part's permit target (pilot); every field equals the worker's own `PartTarget` and `Accepted`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PermitPart {
    /// 16-byte `CommitId`, equal to `Accepted.commit_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// 16-byte `UploadId`.
    #[prost(bytes = "vec", tag = "2")]
    pub upload_id: Vec<u8>,
    /// 1..=10,000.
    #[prost(uint32, tag = "3")]
    pub part_number: u32,
    /// 16-byte `InternalGenerationId`, the target's.
    #[prost(bytes = "vec", tag = "4")]
    pub generation: Vec<u8>,
}

/// S1.16 (G4 PR-2): a bit-27 Complete's permit target; every field equals the worker's own `CompleteTarget` and
/// `Accepted`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PermitComplete {
    /// 16-byte `CommitId`, equal to `Accepted.commit_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    /// 16-byte `UploadId`.
    #[prost(bytes = "vec", tag = "2")]
    pub upload_id: Vec<u8>,
    /// 16-byte `InternalGenerationId`, the target's.
    #[prost(bytes = "vec", tag = "3")]
    pub generation: Vec<u8>,
}

/// A digest.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Digest {
    /// Algorithm: 1 SHA-256.
    #[prost(uint32, tag = "1")]
    pub alg: u32,
    /// The digest bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// A validated checksum value.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ChecksumValue {
    /// The algorithm's S3 name.
    #[prost(bytes = "vec", tag = "1")]
    pub algorithm: Vec<u8>,
    /// The value.
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

/// The permit authenticator (OD-RPC-08 (b)).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PermitAuth {
    /// Algorithm code; 0.6 registers 1, HMAC-SHA256.
    #[prost(uint32, tag = "1")]
    pub alg: u32,
    /// Key reference (16 bytes with `alg` 1: `HelloAck.permit_key_ref`).
    #[prost(bytes = "vec", tag = "2")]
    pub key_ref: Vec<u8>,
    /// The MAC (the 32-byte tag with `alg` 1).
    #[prost(bytes = "vec", tag = "3")]
    pub value: Vec<u8>,
    /// The key's session epoch (`HelloAck.permit_key_generation`; 0.6).
    #[prost(uint64, tag = "4")]
    pub key_generation: u64,
}

/// `CANCEL` (0x20).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Cancel {
    /// `CancelReason` code.
    #[prost(uint32, tag = "1")]
    pub reason: u32,
    /// SEAM-09 TR code, `TRANSPORT` only.
    #[prost(uint32, optional, tag = "2")]
    pub transport_reason: Option<u32>,
    /// SEAM-09 fence sequence.
    #[prost(uint64, tag = "3")]
    pub fence_seq: u64,
    /// Operator detail.
    #[prost(string, tag = "4")]
    pub detail: String,
}
