//! SEAM-03 §3.16 "Wire form v1" (0.14): the logical messages of `schemas/rpc/md-lb-adapter.v1.proto` for
//! `LookupCredential`, `ReadPolicyState` and `ResolveRead`, and their strict conversion to and from the
//! [`super`] types.
//!
//! - **Decode:**
//!   1. prost wire decode;
//!   2. a strict conversion: exact ID lengths, IDs and generations never zero, every SEAM-02 DM-CBE field consumed
//!      whole, only listed codes, explicit presence;
//!   3. the fixed-shape check of the operation (`check_shape`, or `check_against` for an answer).
//!
//!   Every failure is a [`ShapeReject`], refused before any read. Its C2 status is SEAM-08's.
//! - **Encode:** runs the same shape checks first, so a writer cannot send what a reader refuses.
//! - **Secret:** `CredentialAnswer.k_signing` is wiped from every buffer this module owns: the decoded prost field
//!   after it is copied into the [`SigningKey`], and the encoded bytes, which are returned in a [`Zeroizing`].
//!
//! The prost mirrors in [`pb`] are hand-written from the proto and held to it by the golden fixtures in
//! `schemas/rpc/fixtures/md-lb-adapter/v1/` (`tools/fixture-ref/md_lb_adapter.py`).

use nv_stx_types::generation::{
    EndpointGeneration, InstanceGeneration, LimitsGeneration, NamespaceEpoch, PolicyGeneration,
    ProfileVersion, ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketId, DerivedArtifactId, EndpointId, InstanceId, InternalGenerationId, NamespaceId,
    NamespaceProfileId, PrincipalId, ProducerId, UploadId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::TrustClass;
use nv_stx_types::{
    BucketContext, ByteRange, Cbe, CredentialRef, DomainError, InstanceRef, NamespaceScope,
    PolicyGuardKey, PolicyGuardSet, ProviderRef, PublicVersionId, PublicVersionSelector, Selection,
    VersionKind, VersionSeq,
};
use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use core::num::{NonZeroU16, NonZeroU64};

use super::{AppendMeterCheckpoint, AppendMeterCheckpointResult, OwnMeterProducerAnswer};
use super::{
    BucketPolicyState, CandidateHolder, CredentialAnswer, GuardRead, LayoutTag, LbReadPlan,
    LbVerifiedContext, LimitsAnswer, ListBuckets, ListBucketsAnswer, ListEntry, ListObjects,
    ListObjectsAnswer, ListParts, ListPartsAnswer, ListUploads, ListUploadsAnswer, ListedBucket,
    LookupCredential, LookupLimits, MembershipFact, NamespaceAuthorityView, PageSummary, PartEntry,
    PolicyStateAnswer, QuotaScopeRef, ReadAudit, ReadPlanToken, ReadPolicyState, ResolveRead,
    ShapeReject, SigningKey, TagEntry, USER_METADATA_MAX, UploadEntry, UserMetadataEntry,
    release_state_code, release_state_from_code,
};
use super::{CallerSidMapping, FolderAnswer, FolderDescriptor, FolderRead, SidRowState};
use super::{EntryVersion, VersionListing, VersionMarker};
use super::{EvaluatedSelection, LINEAGE_SOURCES_MAX, LineageSource};
use crate::records::folder_security::MAX_DESCRIPTOR_BYTES;
use nv_stx_types::id::DescriptorId;

/// `LbReadPlan.etag`: at most 64 bytes (§3.6.11 R3, the stored ETag bound).
pub const ETAG_MAX: usize = 64;
/// `GuardAnswer.state` codes.
pub const GUARD_PRESENT: u32 = 1;
/// `GuardAnswer.state` codes.
pub const GUARD_ABSENT: u32 = 2;

/// The prost mirrors of `md-lb-adapter.v1.proto` (package `nvstx.md.lb.v1`), for SEAM-08's `meta.proto` to embed.
pub mod pb {
    /// `LookupCredentialRequest`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct LookupCredentialRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub endpoint: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub endpoint_generation: u64,
        #[prost(bytes = "vec", tag = "3")]
        pub access_key_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub date: Vec<u8>,
        #[prost(string, tag = "5")]
        pub region: String,
    }

    /// `CredentialRestriction`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct CredentialRestriction {
        #[prost(bytes = "vec", repeated, tag = "1")]
        pub buckets: Vec<Vec<u8>>,
        #[prost(string, repeated, tag = "2")]
        pub actions: Vec<String>,
    }

    /// `CredentialAnswer`. `Debug` is redacted: `k_signing` is a secret.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct CredentialAnswer {
        #[prost(bytes = "vec", tag = "1")]
        pub k_signing: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub credential: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub principal: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub namespace_id: Vec<u8>,
        #[prost(message, optional, tag = "5")]
        pub restriction: Option<CredentialRestriction>,
        #[prost(uint64, tag = "6")]
        pub not_after_ms: u64,
        /// (0.32) SEAM-02 `PrincipalKind`, DM-CBE.
        #[prost(bytes = "vec", tag = "7")]
        pub principal_kind: Vec<u8>,
        /// (0.32) SEAM-02 `PrincipalHome`, DM-CBE.
        #[prost(bytes = "vec", tag = "8")]
        pub principal_home: Vec<u8>,
        /// (0.32) 1 Active, 2 Inactive. `uint64` (D16): prost narrows `uint32` with `as u32`, so 2^32 + 1 would read
        /// as Active; as `u64` every value above 2 is refused.
        #[prost(uint64, tag = "9")]
        pub membership: u64,
        /// (0.32) The `PrincipalMirror(p)` guard generation of the facts' row; ≥ 1, required.
        #[prost(uint64, tag = "10")]
        pub principal_mirror_generation: u64,
    }

    impl core::fmt::Debug for CredentialAnswer {
        // SEAM-03 INV-MD-34: the signing key is never rendered
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("CredentialAnswer")
                .field("k_signing", &"<redacted>")
                .finish_non_exhaustive()
        }
    }

    /// `ReadPolicyStateRequest`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ReadPolicyStateRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub endpoint: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub endpoint_generation: u64,
        #[prost(bytes = "vec", tag = "3")]
        pub credential: Vec<u8>,
        #[prost(bytes = "vec", repeated, tag = "4")]
        pub guard_keys: Vec<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "5")]
        pub bucket: Option<Vec<u8>>,
        /// S4.7 (ruling (B)): the object key whose candidate ancestors are asked for, once.
        #[prost(bytes = "vec", tag = "6")]
        pub folder_key: Vec<u8>,
        /// S4.7 (ruling (B)): each ancestor's length in `folder_key`, shortest first (packed).
        #[prost(uint32, repeated, tag = "7")]
        pub folder_lengths: Vec<u32>,
        /// S4.7 task 3: the read's explicit versionId, `PublicVersionId` DM-CBE; absent: the current version.
        #[prost(bytes = "vec", optional, tag = "8")]
        pub version_id: Option<Vec<u8>>,
        /// S4.7 folder ACL slice C: `folder_key` is a listed prefix and the chain its own, the prefix included.
        #[prost(bool, tag = "9")]
        pub container: bool,
    }

    /// `FolderAnswer` (S4.7): one requested prefix's FolderSecurity row, positionally.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct FolderAnswer {
        /// 1 present, 2 absent; 0 and others refused.
        #[prost(uint32, tag = "1")]
        pub state: u32,
        #[prost(bytes = "vec", tag = "2")]
        pub descriptor_id: Vec<u8>,
        #[prost(uint64, tag = "3")]
        pub descriptor_generation: u64,
        #[prost(uint64, tag = "4")]
        pub guard_generation: u64,
        #[prost(message, optional, tag = "5")]
        pub descriptor: Option<FolderDescriptor>,
    }

    /// `FolderDescriptor` (S4.7): the nearest present folder's SecurityDescriptor `0x41`. `Debug` shows the length.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct FolderDescriptor {
        #[prost(uint64, tag = "1")]
        pub generation: u64,
        #[prost(bytes = "vec", tag = "2")]
        pub canonical: Vec<u8>,
    }

    impl core::fmt::Debug for FolderDescriptor {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            // SEAM-18 INV-TEL-10: a descriptor's SIDs are tenant data
            f.debug_struct("FolderDescriptor")
                .field("generation", &self.generation)
                .field("canonical_len", &self.canonical.len())
                .finish()
        }
    }

    /// `CallerSidMapping` (S4.7): the verified caller's IdentityMapping row. `Debug` shows the SID's length only.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct CallerSidMapping {
        #[prost(bytes = "vec", tag = "1")]
        pub sid: Vec<u8>,
        /// 1 Active, 2 Retired, 3 OtherSubject, 4 Absent; 0 and others refused.
        #[prost(uint32, tag = "2")]
        pub sid_row: u32,
        #[prost(uint64, tag = "3")]
        pub valid_from_ms: u64,
        #[prost(uint64, tag = "4")]
        pub valid_until_ms: u64,
    }

    impl core::fmt::Debug for CallerSidMapping {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            // SEAM-18 INV-TEL-10: a SID is tenant data
            f.debug_struct("CallerSidMapping")
                .field("sid_len", &self.sid.len())
                .field("sid_row", &self.sid_row)
                .finish_non_exhaustive()
        }
    }

    /// `GuardAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct GuardAnswer {
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        #[prost(uint32, tag = "2")]
        pub state: u32,
        #[prost(uint64, tag = "3")]
        pub generation: u64,
    }

    /// `PolicyStateAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct PolicyStateAnswer {
        #[prost(message, repeated, tag = "1")]
        pub guards: Vec<GuardAnswer>,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub bucket_context: Option<Vec<u8>>,
        #[prost(message, optional, tag = "3")]
        pub bucket_policy: Option<BucketPolicyState>,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub bucket_owner: Option<Vec<u8>>,
        #[prost(bytes = "vec", optional, tag = "5")]
        pub namespace_owner: Option<Vec<u8>>,
        #[prost(message, optional, tag = "6")]
        pub namespace_authority: Option<NamespaceAuthorityView>,
        #[prost(uint32, optional, tag = "7")]
        pub bucket_versioning: Option<u32>,
        /// S4.7: the answered bucket's `folders_ever`.
        #[prost(bool, tag = "8")]
        pub bucket_has_folders: bool,
        /// S4.7: one per requested prefix, in request order, when `bucket_has_folders`.
        #[prost(message, repeated, tag = "9")]
        pub folders: Vec<FolderAnswer>,
        /// S4.7: the caller's mapping, read only beside a present folder.
        #[prost(message, optional, tag = "10")]
        pub caller_mapping: Option<CallerSidMapping>,
        /// S4.7 slice 3: the caller's active NamespaceRoleBinding bodies (schema 0x0E01), each verbatim.
        #[prost(bytes = "vec", repeated, tag = "11")]
        pub role_bindings: Vec<Vec<u8>>,
        /// S4.7 task 3: whether the object's owner is the caller, compared only beside a present folder; absent: the
        /// owner is unknown (explicit presence, so `false` is written and stays distinct from absent).
        #[prost(bool, optional, tag = "12")]
        pub caller_is_owner: Option<bool>,
        /// S4.7 task 3 (the M1 pin): what the head selected for field 12's comparison, when it selected: the oneof of
        /// field 13 `evaluated_generation` and field 14 `evaluated_none`.
        #[prost(oneof = "Evaluated", tags = "13, 14")]
        pub evaluated: Option<Evaluated>,
        /// S4.7 folder ACL (the SEAM-14 owner's ruling): the version field 13 names is a delete marker; true only
        /// beside field 13.
        #[prost(bool, tag = "15")]
        pub evaluated_delete_marker: bool,
        /// S3.3 task 6: the answered bucket's BindingSetHead generation, present only beside field 2 and only with a
        /// head row; absent: none (R23) or an older broker.
        #[prost(uint64, optional, tag = "16")]
        pub binding_set_generation: Option<u64>,
        /// q143 PR 3: the answered bucket's `require_whole_sha256`; explicit presence, so an encoded `false` is seen and
        /// refused. Written only as `Some(true)`.
        #[prost(bool, optional, tag = "17")]
        pub bucket_requires_whole_sha256: Option<bool>,
    }

    /// S4.7 task 3 (the M1 pin): `PolicyStateAnswer`'s `oneof evaluated`. A generation is not secret; `Debug` shows it.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Evaluated {
        /// The version selected, 16 bytes non-zero.
        #[prost(bytes = "vec", tag = "13")]
        EvaluatedGeneration(Vec<u8>),
        /// The head selected nothing; `true` only.
        #[prost(bool, tag = "14")]
        EvaluatedNone(bool),
    }

    /// S4.7 task 3 (the M1 pin): `ResolveReadRequest`'s `oneof expected`, the same two shapes.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Expected {
        /// The version expected, 16 bytes non-zero.
        #[prost(bytes = "vec", tag = "8")]
        ExpectedGeneration(Vec<u8>),
        /// Nothing expected; `true` only.
        #[prost(bool, tag = "9")]
        ExpectedNone(bool),
    }

    /// `NamespaceAuthorityView` (SEAM-03 0.25). `read_audit` is the proto3 enum `ReadAudit`, carried as its `int32`
    /// wire value (identical bytes to a prost enumeration).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct NamespaceAuthorityView {
        #[prost(bytes = "vec", tag = "1")]
        pub profile_id: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub profile_version: u64,
        #[prost(uint32, tag = "3")]
        pub trust_class: u32,
        #[prost(uint64, tag = "4")]
        pub policy_generation: u64,
        #[prost(uint64, tag = "5")]
        pub namespace_epoch: u64,
        #[prost(uint32, tag = "6")]
        pub storage_format_version: u32,
        #[prost(bytes = "vec", tag = "7")]
        pub authz_selection: Vec<u8>,
        #[prost(int32, tag = "8")]
        pub read_audit: i32,
        #[prost(uint64, tag = "9")]
        pub storage_provider_profile_generation: u64,
    }

    /// `BucketPolicyState` (SEAM-03 0.16, D13). `Debug` shows the document's length only.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct BucketPolicyState {
        #[prost(uint64, tag = "1")]
        pub generation: u64,
        #[prost(bytes = "vec", optional, tag = "2")]
        pub document: Option<Vec<u8>>,
    }

    impl core::fmt::Debug for BucketPolicyState {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            // SEAM-03 INV-MD-38: R15, a policy document is never rendered (owner ruling C3)
            f.debug_struct("BucketPolicyState")
                .field("generation", &self.generation)
                .field("document_len", &self.document.as_ref().map(Vec::len))
                .finish()
        }
    }

    /// `LbVerifiedContext`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct LbVerifiedContext {
        #[prost(bytes = "vec", tag = "1")]
        pub endpoint: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub endpoint_generation: u64,
        #[prost(bytes = "vec", tag = "3")]
        pub scope: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub principal: Vec<u8>,
        #[prost(bytes = "vec", tag = "5")]
        pub credential: Vec<u8>,
        #[prost(uint64, tag = "6")]
        pub policy_generation: u64,
        #[prost(bytes = "vec", tag = "7")]
        pub guards: Vec<u8>,
    }

    /// `ResolveReadRequest`. The key is customer data: `Debug` shows only its length.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ResolveReadRequest {
        #[prost(message, optional, tag = "1")]
        pub ctx: Option<LbVerifiedContext>,
        #[prost(bytes = "vec", tag = "2")]
        pub bucket: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub key: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub version: Vec<u8>,
        #[prost(bytes = "vec", optional, tag = "5")]
        pub range: Option<Vec<u8>>,
        #[prost(uint32, tag = "6")]
        pub window_pages: u32,
        #[prost(bool, tag = "7")]
        pub lineage_aware: bool,
        /// S4.7 task 3 (the M1 pin): the selection the policy read evaluated, the oneof of field 8
        /// `expected_generation` and field 9 `expected_none`.
        #[prost(oneof = "Expected", tags = "8, 9")]
        pub expected: Option<Expected>,
    }

    impl core::fmt::Debug for ResolveReadRequest {
        // SEAM-02 INV-DM-34: the object key is never rendered; only its length
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ResolveReadRequest")
                .field("key_len", &self.key.len())
                .field("window_pages", &self.window_pages)
                .finish_non_exhaustive()
        }
    }

    /// `ListObjectsRequest` (C2 method 10). Prefixes and keys are customer data: `Debug` shows only lengths.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListObjectsRequest {
        #[prost(message, optional, tag = "1")]
        pub ctx: Option<LbVerifiedContext>,
        #[prost(bytes = "vec", tag = "2")]
        pub bucket: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub prefix: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub delimiter: Vec<u8>,
        #[prost(bytes = "vec", tag = "5")]
        pub start_after: Vec<u8>,
        #[prost(bytes = "vec", optional, tag = "6")]
        pub continuation: Option<Vec<u8>>,
        #[prost(uint32, tag = "7")]
        pub max_keys: u32,
        #[prost(bool, tag = "8")]
        pub encoding_url: bool,
        #[prost(bool, tag = "9")]
        pub versions: bool,
        #[prost(bytes = "vec", optional, tag = "10")]
        pub version_marker: Option<Vec<u8>>,
    }

    impl core::fmt::Debug for ListObjectsRequest {
        // SEAM-02 INV-DM-34: names are never rendered; only their lengths
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListObjectsRequest")
                .field("prefix_len", &self.prefix.len())
                .field("max_keys", &self.max_keys)
                .finish_non_exhaustive()
        }
    }

    /// `ListEntry`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListEntry {
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub logical_length: u64,
        #[prost(bytes = "vec", tag = "3")]
        pub etag: Vec<u8>,
        #[prost(uint64, tag = "4")]
        pub last_modified_ms: u64,
        #[prost(bytes = "vec", tag = "5")]
        pub version: Vec<u8>,
        #[prost(bool, tag = "6")]
        pub null_version: bool,
        #[prost(bool, tag = "7")]
        pub is_latest: bool,
        #[prost(bool, tag = "8")]
        pub delete_marker: bool,
    }

    impl core::fmt::Debug for ListEntry {
        // SEAM-02 INV-DM-34: the object key is never rendered; only its length
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListEntry")
                .field("key_len", &self.key.len())
                .finish_non_exhaustive()
        }
    }

    /// `ListObjectsAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListObjectsAnswer {
        #[prost(message, repeated, tag = "1")]
        pub entries: Vec<ListEntry>,
        #[prost(bytes = "vec", repeated, tag = "2")]
        pub common_prefixes: Vec<Vec<u8>>,
        #[prost(bool, tag = "3")]
        pub is_truncated: bool,
        #[prost(bytes = "vec", optional, tag = "4")]
        pub next_continuation: Option<Vec<u8>>,
    }

    impl core::fmt::Debug for ListObjectsAnswer {
        // SEAM-02 INV-DM-34: names are never rendered; only counts
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListObjectsAnswer")
                .field("entries", &self.entries.len())
                .field("common_prefixes", &self.common_prefixes.len())
                .field("is_truncated", &self.is_truncated)
                .finish_non_exhaustive()
        }
    }

    /// `ListBucketsRequest` (C2 method 11).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ListBucketsRequest {
        #[prost(message, optional, tag = "1")]
        pub ctx: Option<LbVerifiedContext>,
    }

    /// `ListedBucket`. The name is customer data: `Debug` shows only its length.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListedBucket {
        #[prost(bytes = "vec", tag = "1")]
        pub bucket_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub name: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub owner_principal: Vec<u8>,
        #[prost(int64, tag = "4")]
        pub created_at_ns: i64,
        #[prost(uint64, tag = "5")]
        pub policy_generation: u64,
    }

    impl core::fmt::Debug for ListedBucket {
        // SEAM-02 INV-DM-34: the bucket name is never rendered; only its length
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListedBucket")
                .field("name_len", &self.name.len())
                .field("created_at_ns", &self.created_at_ns)
                .field("policy_generation", &self.policy_generation)
                .finish_non_exhaustive()
        }
    }

    /// `ListUploadsRequest` (C2 method 12, pilot multipart listing).
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListUploadsRequest {
        #[prost(message, optional, tag = "1")]
        pub ctx: Option<LbVerifiedContext>,
        #[prost(bytes = "vec", tag = "2")]
        pub bucket: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub prefix: Vec<u8>,
        #[prost(uint32, tag = "4")]
        pub max_uploads: u32,
        /// Empty: not given.
        #[prost(bytes = "vec", tag = "5")]
        pub key_marker: Vec<u8>,
        /// Empty: not given; else a 16-byte non-zero `UploadId`.
        #[prost(bytes = "vec", tag = "6")]
        pub upload_id_marker: Vec<u8>,
    }

    impl core::fmt::Debug for ListUploadsRequest {
        // SEAM-02 INV-DM-34: names are never rendered; only their lengths
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListUploadsRequest")
                .field("prefix_len", &self.prefix.len())
                .field("max_uploads", &self.max_uploads)
                .field("key_marker_len", &self.key_marker.len())
                .finish_non_exhaustive()
        }
    }

    /// `ListBucketsAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListBucketsAnswer {
        #[prost(message, repeated, tag = "1")]
        pub buckets: Vec<ListedBucket>,
    }

    impl core::fmt::Debug for ListBucketsAnswer {
        // SEAM-02 INV-DM-34: names are never rendered; only the count
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListBucketsAnswer")
                .field("buckets", &self.buckets.len())
                .finish()
        }
    }

    /// `QuotaScope` (SEAM-21 slice 1, LookupLimits): `kind` is the SEAM-21 §3.3 `scope_kind` (3 Namespace, 4 Bucket,
    /// 6 PrincipalInNamespace), `id` the bucket or principal (empty for the namespace, which the context names).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct QuotaScope {
        #[prost(uint32, tag = "1")]
        pub kind: u32,
        #[prost(bytes = "vec", tag = "2")]
        pub id: Vec<u8>,
    }

    /// `LookupLimitsRequest` (C2 method 6).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct LookupLimitsRequest {
        #[prost(message, optional, tag = "1")]
        pub ctx: Option<LbVerifiedContext>,
        #[prost(message, repeated, tag = "2")]
        pub scopes: Vec<QuotaScope>,
    }

    /// `LimitTerm`: one scope's terms for one dimension.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct LimitTerm {
        #[prost(message, optional, tag = "1")]
        pub scope: Option<QuotaScope>,
        #[prost(uint32, tag = "2")]
        pub dimension: u32,
        #[prost(bytes = "vec", tag = "3")]
        pub terms: Vec<u8>,
    }

    /// `LimitsAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct LimitsAnswer {
        #[prost(message, repeated, tag = "1")]
        pub terms: Vec<LimitTerm>,
        /// 0: the scope has no limits document.
        #[prost(uint64, tag = "2")]
        pub limits_generation: u64,
    }

    /// (S4.20) `AppendMeterCheckpointRequest` (C2 method 7). The parts are SEAM-25 evidence: `Debug` shows their
    /// count and sizes only.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct AppendMeterCheckpointRequest {
        #[prost(bytes = "vec", tag = "1")]
        pub namespace: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub producer_id: Vec<u8>,
        #[prost(uint32, tag = "3")]
        pub producer_kind: u32,
        #[prost(uint32, tag = "4")]
        pub producer_index: u32,
        #[prost(fixed64, tag = "5")]
        pub boot_epoch: u64,
        #[prost(uint64, tag = "6")]
        pub seq: u64,
        #[prost(bytes = "vec", repeated, tag = "7")]
        pub parts: Vec<Vec<u8>>,
    }

    impl core::fmt::Debug for AppendMeterCheckpointRequest {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("AppendMeterCheckpointRequest")
                .field("producer_kind", &self.producer_kind)
                .field("producer_index", &self.producer_index)
                .field("seq", &self.seq)
                .field("parts", &self.parts.len())
                .finish_non_exhaustive()
        }
    }

    /// (S4.20) `AppendMeterCheckpointAnswer`: exactly one member.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct AppendMeterCheckpointAnswer {
        #[prost(oneof = "append_meter_checkpoint_answer::Result", tags = "1, 2")]
        pub result: Option<append_meter_checkpoint_answer::Result>,
    }

    /// `AppendMeterCheckpointAnswer.result`.
    pub mod append_meter_checkpoint_answer {
        /// The answer's one member: the first part's commit order.
        #[derive(Clone, Copy, PartialEq, Eq, ::prost::Oneof)]
        pub enum Result {
            #[prost(uint64, tag = "1")]
            Committed(u64),
            #[prost(uint64, tag = "2")]
            Duplicate(u64),
        }
    }

    /// (S4.21 5b-2) `OwnMeterProducerRequest` (C2 method 15): no field. The producer is the authenticated peer's node's.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct OwnMeterProducerRequest {}

    /// (S4.21 5b-2) `OwnMeterProducerAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct OwnMeterProducerAnswer {
        #[prost(bytes = "vec", tag = "1")]
        pub producer_id: Vec<u8>,
        #[prost(uint32, tag = "2")]
        pub producer_index: u32,
        #[prost(uint64, tag = "3")]
        pub assignment_generation: u64,
    }

    /// `UploadEntry`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct UploadEntry {
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub upload_id: Vec<u8>,
        #[prost(uint64, tag = "3")]
        pub initiated_ms: u64,
    }

    impl core::fmt::Debug for UploadEntry {
        // SEAM-02 INV-DM-34: the object key is never rendered; only its length
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("UploadEntry")
                .field("key_len", &self.key.len())
                .finish_non_exhaustive()
        }
    }

    /// `ListUploadsAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ListUploadsAnswer {
        #[prost(message, repeated, tag = "1")]
        pub uploads: Vec<UploadEntry>,
        #[prost(bool, tag = "2")]
        pub is_truncated: bool,
    }

    /// `ListPartsRequest` (C2 method 13, pilot multipart listing).
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct ListPartsRequest {
        #[prost(message, optional, tag = "1")]
        pub ctx: Option<LbVerifiedContext>,
        #[prost(bytes = "vec", tag = "2")]
        pub bucket: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        pub key: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub upload_id: Vec<u8>,
        #[prost(uint32, tag = "5")]
        pub part_number_marker: u32,
        #[prost(uint32, tag = "6")]
        pub max_parts: u32,
    }

    impl core::fmt::Debug for ListPartsRequest {
        // SEAM-02 INV-DM-34: the object key is never rendered; only its length
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ListPartsRequest")
                .field("key_len", &self.key.len())
                .field("part_number_marker", &self.part_number_marker)
                .field("max_parts", &self.max_parts)
                .finish_non_exhaustive()
        }
    }

    /// `PartEntry`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct PartEntry {
        #[prost(uint32, tag = "1")]
        pub part_number: u32,
        #[prost(uint64, tag = "2")]
        pub size: u64,
        #[prost(bytes = "vec", tag = "3")]
        pub etag: Vec<u8>,
        #[prost(uint64, tag = "4")]
        pub last_modified_ms: u64,
    }

    /// `ListPartsAnswer`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ListPartsAnswer {
        #[prost(message, repeated, tag = "1")]
        pub parts: Vec<PartEntry>,
        #[prost(bool, tag = "2")]
        pub is_truncated: bool,
        #[prost(uint32, tag = "3")]
        pub next_part_number_marker: u32,
        /// The upload's initiator, a 16-byte non-zero `PrincipalId` (required).
        #[prost(bytes = "vec", tag = "4")]
        pub initiator: Vec<u8>,
    }

    /// `InstanceRef`, wire-identical to SEAM-08's `nvstx.rpc.v1.InstanceRef` (mirrored, not imported).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct InstanceRef {
        #[prost(bytes = "vec", tag = "1")]
        pub instance_id: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub generation: u64,
    }

    /// `CandidateHolder`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct CandidateHolder {
        #[prost(message, optional, tag = "1")]
        pub worker: Option<InstanceRef>,
        #[prost(uint64, tag = "2")]
        pub local_encoded_bytes: u64,
    }

    /// `PageSummary`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct PageSummary {
        #[prost(uint32, tag = "1")]
        pub page: u32,
        #[prost(uint64, tag = "2")]
        pub logical_start: u64,
        #[prost(uint64, tag = "3")]
        pub logical_len: u64,
        #[prost(message, repeated, tag = "4")]
        pub candidates: Vec<CandidateHolder>,
        #[prost(bytes = "vec", tag = "5")]
        pub layout: Vec<u8>,
    }

    /// `UserMetadataEntry` (SEAM-03 0.22). Customer data: `Debug` shows only the lengths.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct UserMetadataEntry {
        #[prost(bytes = "vec", tag = "1")]
        pub name: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub value: Vec<u8>,
    }

    impl core::fmt::Debug for UserMetadataEntry {
        // SEAM-03 INV-MD-34: user metadata is never rendered; only its lengths
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("UserMetadataEntry")
                .field("name_len", &self.name.len())
                .field("value_len", &self.value.len())
                .finish()
        }
    }

    /// `Tag` (S4.6, `LbReadPlan` field 16). Customer data: `Debug` shows only the lengths.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct Tag {
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub value: Vec<u8>,
    }

    impl core::fmt::Debug for Tag {
        // SEAM-03 INV-MD-34: a tag is never rendered; only its lengths
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Tag")
                .field("key_len", &self.key.len())
                .field("value_len", &self.value.len())
                .finish()
        }
    }

    /// `LbReadPlan`. The content type and user metadata are customer data: `Debug` shows only their lengths.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct LbReadPlan {
        #[prost(bytes = "vec", tag = "1")]
        pub plan: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub generation: Vec<u8>,
        #[prost(uint64, tag = "3")]
        pub version_seq: u64,
        #[prost(uint32, tag = "4")]
        pub kind: u32,
        #[prost(uint64, tag = "5")]
        pub logical_length: u64,
        #[prost(bytes = "vec", tag = "6")]
        pub etag: Vec<u8>,
        #[prost(uint32, tag = "7")]
        pub release_state: u32,
        #[prost(message, repeated, tag = "8")]
        pub pages: Vec<PageSummary>,
        #[prost(uint64, tag = "9")]
        pub placement_generation: u64,
        #[prost(uint32, tag = "10")]
        pub ttl_ms: u32,
        #[prost(uint32, tag = "11")]
        pub confidence: u32,
        #[prost(bytes = "vec", optional, tag = "12")]
        pub public_version: Option<Vec<u8>>,
        #[prost(uint64, tag = "13")]
        pub last_modified_ms: u64,
        #[prost(bytes = "vec", tag = "14")]
        pub content_type: Vec<u8>,
        #[prost(message, repeated, tag = "15")]
        pub user_metadata: Vec<UserMetadataEntry>,
        #[prost(message, repeated, tag = "16")]
        pub tags: Vec<Tag>,
        #[prost(bytes = "vec", tag = "17")]
        pub lineage_ref: Vec<u8>,
        #[prost(message, repeated, tag = "18")]
        pub lineage_sources: Vec<LineageSource>,
    }

    /// S3.5 slice 3b-i: `LineageSource`. The bucket name and key are customer data: `Debug` shows only their lengths.
    #[derive(Clone, PartialEq, ::prost::Message)]
    #[prost(skip_debug)]
    pub struct LineageSource {
        #[prost(bytes = "vec", tag = "1")]
        pub bucket_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub key: Vec<u8>,
        #[prost(string, tag = "3")]
        pub version_id: String,
        #[prost(bytes = "vec", tag = "4")]
        pub bucket_name: Vec<u8>,
        /// S4.7 task 3 (the lineage pin): the source's InternalGenerationId, 16 bytes non-zero, always present.
        #[prost(bytes = "vec", tag = "5")]
        pub generation: Vec<u8>,
    }

    impl core::fmt::Debug for LineageSource {
        // SEAM-03 INV-MD-34: a bucket name and a key are never rendered; only their lengths
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("LineageSource")
                .field("bucket_id_len", &self.bucket_id.len())
                .field("key_len", &self.key.len())
                .field("version_id_len", &self.version_id.len())
                .field("bucket_name_len", &self.bucket_name.len())
                .field("generation_len", &self.generation.len())
                .finish()
        }
    }

    impl core::fmt::Debug for LbReadPlan {
        // SEAM-03 INV-MD-34: the content type and the user metadata are never rendered; only their lengths
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("LbReadPlan")
                .field("plan_len", &self.plan.len())
                .field("kind", &self.kind)
                .field("logical_length", &self.logical_length)
                .field("pages", &self.pages.len())
                .field("last_modified_ms", &self.last_modified_ms)
                .field("content_type_len", &self.content_type.len())
                .field("user_metadata", &self.user_metadata)
                .field("tags", &self.tags)
                .finish_non_exhaustive()
        }
    }
}

const OP_CRED: &str = "LookupCredential";
const OP_POLICY: &str = "ReadPolicyState";
const OP_RESOLVE: &str = "ResolveRead";
const OP_LIST: &str = "ListObjects";
const OP_LIST_ANSWER: &str = "ListObjectsAnswer";
const OP_BUCKETS: &str = "ListBuckets";
const OP_BUCKETS_ANSWER: &str = "ListBucketsAnswer";

fn reject(op: &'static str, why: &'static str) -> ShapeReject {
    ShapeReject::shape(op, why)
}

fn wire<M: Message + Default>(bytes: &[u8], op: &'static str) -> Result<M, ShapeReject> {
    M::decode(bytes).map_err(|_| reject(op, "not a valid protobuf message"))
}

// SEAM-03 INV-MD-38: an ID field is exactly 16 bytes and never all zero (R1); never read as a default
fn id<T>(
    b: &[u8],
    from: fn([u8; 16]) -> Result<T, DomainError>,
    op: &'static str,
    why: &'static str,
) -> Result<T, ShapeReject> {
    let a: [u8; 16] = b.try_into().map_err(|_| reject(op, why))?;
    from(a).map_err(|_| reject(op, why))
}

// SEAM-02 INV-DM-22: generations start at 1; a 0 is refused, never read as "absent"
fn generation<T>(
    v: u64,
    new: fn(u64) -> Option<T>,
    op: &'static str,
    why: &'static str,
) -> Result<T, ShapeReject> {
    new(v).ok_or_else(|| reject(op, why))
}

// SEAM-03 INV-MD-34: a DM-CBE field is its owner's canonical bytes (SEAM-02 §3.16), consumed whole; a trailing byte
// is outside the fixed shape
fn cbe<T: Cbe>(b: &[u8], op: &'static str, why: &'static str) -> Result<T, ShapeReject> {
    T::from_cbe_slice(b).map_err(|_| reject(op, why))
}

fn encode<M: Message>(m: &M) -> Vec<u8> {
    m.encode_to_vec()
}

// --- LookupCredential ------------------------------------------------------------------------------------------------

/// Encodes a `LookupCredentialRequest` after the §3.16 shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_lookup_credential(r: &LookupCredential) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::LookupCredentialRequest {
        endpoint: r.endpoint.as_bytes().to_vec(),
        endpoint_generation: r.endpoint_generation.get(),
        access_key_id: r.access_key_id.clone(),
        date: r.date.to_vec(),
        region: r.region.clone(),
    }))
}

/// Decodes a `LookupCredentialRequest` and checks its §3.16 shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_lookup_credential(bytes: &[u8]) -> Result<LookupCredential, ShapeReject> {
    let w: pb::LookupCredentialRequest = wire(bytes, OP_CRED)?;
    let r = LookupCredential {
        endpoint: id(
            &w.endpoint,
            EndpointId::from_bytes,
            OP_CRED,
            "endpoint is not a 16-byte non-zero id",
        )?,
        endpoint_generation: generation(
            w.endpoint_generation,
            EndpointGeneration::new,
            OP_CRED,
            "endpoint_generation is 0",
        )?,
        access_key_id: w.access_key_id,
        date: w
            .date
            .as_slice()
            .try_into()
            .map_err(|_| reject(OP_CRED, "date is not 8 bytes"))?,
        region: w.region,
    };
    r.check_shape()?;
    Ok(r)
}

fn restriction_to_pb(
    r: &Option<(Vec<BucketId>, Vec<String>)>,
) -> Option<pb::CredentialRestriction> {
    r.as_ref().map(|(b, a)| pb::CredentialRestriction {
        buckets: b.iter().map(|x| x.as_bytes().to_vec()).collect(),
        actions: a.clone(),
    })
}

/// Encodes a `CredentialAnswer` after its §3.16 shape check. The bytes hold the signing key and are wiped on drop.
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_credential_answer(a: &CredentialAnswer) -> Result<Zeroizing<Vec<u8>>, ShapeReject> {
    a.check_shape()?;
    // SEAM-03 INV-MD-34: no secret-bearing buffer of this module outlives the call unwiped
    let mut m = pb::CredentialAnswer {
        k_signing: a.k_signing.expose().to_vec(),
        credential: a.credential.to_cbe_vec(),
        principal: a.principal.as_bytes().to_vec(),
        namespace_id: a.namespace_id.as_bytes().to_vec(),
        restriction: restriction_to_pb(&a.restriction),
        not_after_ms: a.not_after_ms,
        // SEAM-03 INV-MD-34: (0.32) the three facts are always written; a reader refuses an answer without them
        principal_kind: a.principal_kind.to_cbe_vec(),
        principal_home: a.principal_home.to_cbe_vec(),
        membership: a.membership.code(),
        // SEAM-03 INV-MD-34: (0.32) the fencing generation is always written (≥ 1 by type)
        principal_mirror_generation: a.principal_mirror_generation.get(),
    };
    let out = Zeroizing::new(m.encode_to_vec());
    m.k_signing.zeroize();
    Ok(out)
}

/// Decodes a `CredentialAnswer`, checks its §3.16 shape and its namespace against the endpoint's, and wipes the
/// decoded key bytes once they are in the [`SigningKey`].
///
/// # Errors
/// [`ShapeReject`] for any wire, field, shape or namespace violation.
pub fn decode_credential_answer(
    bytes: &[u8],
    endpoint_namespace: &NamespaceId,
) -> Result<CredentialAnswer, ShapeReject> {
    let mut w: pb::CredentialAnswer = wire(bytes, OP_CRED)?;
    let key: Result<[u8; 32], _> = w.k_signing.as_slice().try_into();
    w.k_signing.zeroize();
    let k_signing = SigningKey::new(key.map_err(|_| reject(OP_CRED, "k_signing is not 32 bytes"))?);
    let restriction = match w.restriction.take() {
        None => None,
        Some(r) => Some((
            r.buckets
                .iter()
                .map(|b| {
                    id(
                        b,
                        BucketId::from_bytes,
                        OP_CRED,
                        "restriction bucket is not a 16-byte non-zero id",
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
            r.actions,
        )),
    };
    let a = CredentialAnswer {
        k_signing,
        credential: cbe::<CredentialRef>(
            &w.credential,
            OP_CRED,
            "credential is not a CredentialRef",
        )?,
        principal: id(
            &w.principal,
            PrincipalId::from_bytes,
            OP_CRED,
            "principal is not a 16-byte non-zero id",
        )?,
        namespace_id: id(
            &w.namespace_id,
            NamespaceId::from_bytes,
            OP_CRED,
            "namespace_id is not a 16-byte non-zero id",
        )?,
        restriction,
        not_after_ms: if w.not_after_ms == 0 {
            return Err(reject(OP_CRED, "not_after_ms is 0"));
        } else {
            w.not_after_ms
        },
        // SEAM-03 INV-MD-34: (0.32) required DM-CBE facts, consumed whole; an absent (empty) field, an unknown code, a
        // trailing byte or a zero TenantId is refused, never defaulted
        // an extension job (WP-D2-05 slice 1) holds no S3 credential: its kind in an answer is refused like an unknown
        // code, never a principal the lb authorizes
        principal_kind: match cbe::<PrincipalKind>(
            &w.principal_kind,
            OP_CRED,
            "principal_kind is not one PrincipalKind",
        )? {
            // (S4.18 T2-1c) nor a backup writer, which no code decodes to (defence in depth)
            PrincipalKind::ExtensionJob | PrincipalKind::BackupWriter => {
                return Err(reject(OP_CRED, "principal_kind is not one PrincipalKind"));
            }
            k => k,
        },
        principal_home: cbe::<PrincipalHome>(
            &w.principal_home,
            OP_CRED,
            "principal_home is not one PrincipalHome",
        )?,
        membership: MembershipFact::from_code(w.membership)?,
        // SEAM-03 INV-MD-34: (0.32) an absent field 10 (read as 0) and an explicit 0 are refused, never defaulted
        // (SEAM-02 INV-DM-22: a generation is never 0)
        principal_mirror_generation: NonZeroU64::new(w.principal_mirror_generation)
            .ok_or_else(|| reject(OP_CRED, "principal_mirror_generation absent or 0"))?,
    };
    a.check_shape()?;
    a.check_namespace(endpoint_namespace)?;
    Ok(a)
}

// --- ReadPolicyState -------------------------------------------------------------------------------------------------

/// Encodes a `ReadPolicyStateRequest` after the §3.16 shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_read_policy_state(r: &ReadPolicyState) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::ReadPolicyStateRequest {
        endpoint: r.endpoint.as_bytes().to_vec(),
        endpoint_generation: r.endpoint_generation.get(),
        credential: r.credential.to_cbe_vec(),
        guard_keys: r.guard_keys.iter().map(Cbe::to_cbe_vec).collect(),
        bucket: r.bucket.clone(),
        folder_key: r.folder_chain.key().to_vec(),
        folder_lengths: r
            .folder_chain
            .lengths()
            .iter()
            .map(|l| u32::from(*l))
            .collect(),
        version_id: r.version_id.as_ref().map(Cbe::to_cbe_vec),
        container: r.folder_chain.is_container(),
    }))
}

/// Decodes a `ReadPolicyStateRequest` and checks its §3.16 shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_read_policy_state(bytes: &[u8]) -> Result<ReadPolicyState, ShapeReject> {
    let w: pb::ReadPolicyStateRequest = wire(bytes, OP_POLICY)?;
    // SEAM-03 INV-MD-34: the count bound holds before any key is decoded
    if w.guard_keys.len() > super::POLICY_GUARD_KEYS_MAX {
        return Err(reject(OP_POLICY, "more than 32 guard keys"));
    }
    // SEAM-03 INV-MD-34: (S4.7 folder ACL slice C, the SEAM-03 owner's ruling) a container ask names no version: one
    // that does is refused MD_KEY_MALFORMED first, whatever else it carries
    if w.container && w.version_id.is_some() {
        return Err(super::ShapeReject::key(
            OP_POLICY,
            "a container ask with a version_id",
        ));
    }
    // SEAM-03 INV-MD-34: (S4.7) the chain's rules hold before any guard key is decoded (`FolderChain::from_wire`:
    // at most 128 lengths, strictly increasing, each ending at a '/' of a key of at most 1,024 bytes); (slice C) a
    // container's chain is exactly its listed prefix's own, the prefix included
    let folder_chain = if w.container {
        super::FolderChain::container_from_wire(w.folder_key, &w.folder_lengths)?
    } else {
        super::FolderChain::from_wire(w.folder_key, &w.folder_lengths)?
    };
    let r = ReadPolicyState {
        endpoint: id(
            &w.endpoint,
            EndpointId::from_bytes,
            OP_POLICY,
            "endpoint is not a 16-byte non-zero id",
        )?,
        endpoint_generation: generation(
            w.endpoint_generation,
            EndpointGeneration::new,
            OP_POLICY,
            "endpoint_generation is 0",
        )?,
        credential: cbe(
            &w.credential,
            OP_POLICY,
            "credential is not a CredentialRef",
        )?,
        guard_keys: w
            .guard_keys
            .iter()
            .map(|k| cbe::<PolicyGuardKey>(k, OP_POLICY, "a guard key is not a PolicyGuardKey"))
            .collect::<Result<_, _>>()?,
        bucket: w.bucket,
        folder_chain,
        // SEAM-03 INV-MD-34: (S4.7 task 3) exactly one PublicVersionId, consumed whole, or refused
        version_id: w
            .version_id
            .as_ref()
            .map(|b| cbe::<PublicVersionId>(b, OP_POLICY, "version_id is not a PublicVersionId"))
            .transpose()?,
    };
    r.check_shape()?;
    Ok(r)
}

fn folder_to_pb(f: &FolderAnswer) -> pb::FolderAnswer {
    let descriptor = f.descriptor.as_ref().map(|d| pb::FolderDescriptor {
        generation: d.generation.get(),
        canonical: d.canonical.clone(),
    });
    match f.read {
        FolderRead::Present {
            descriptor_id,
            descriptor_generation,
            guard_generation,
        } => pb::FolderAnswer {
            state: GUARD_PRESENT,
            descriptor_id: descriptor_id.as_bytes().to_vec(),
            descriptor_generation: descriptor_generation.get(),
            guard_generation: guard_generation.get(),
            descriptor,
        },
        FolderRead::Absent => pb::FolderAnswer {
            state: GUARD_ABSENT,
            descriptor_id: Vec::new(),
            descriptor_generation: 0,
            guard_generation: 0,
            descriptor,
        },
    }
}

// SEAM-03 INV-MD-38: (S4.7) the state is explicit; a present folder carries a 16-byte non-zero DescriptorId and two
// generations ≥ 1, an absent one carries nothing; the canonical bound holds at decode
fn folder_from_pb(f: &pb::FolderAnswer) -> Result<FolderAnswer, ShapeReject> {
    let read = match f.state {
        GUARD_PRESENT => FolderRead::Present {
            descriptor_id: id(
                &f.descriptor_id,
                DescriptorId::from_bytes,
                OP_POLICY,
                "a folder descriptor_id is not a 16-byte non-zero id",
            )?,
            descriptor_generation: NonZeroU64::new(f.descriptor_generation)
                .ok_or_else(|| reject(OP_POLICY, "a folder descriptor_generation is 0"))?,
            guard_generation: NonZeroU64::new(f.guard_generation)
                .ok_or_else(|| reject(OP_POLICY, "a folder guard_generation is 0"))?,
        },
        GUARD_ABSENT
            if f.descriptor_id.is_empty()
                && f.descriptor_generation == 0
                && f.guard_generation == 0 =>
        {
            FolderRead::Absent
        }
        GUARD_ABSENT => return Err(reject(OP_POLICY, "an absent folder carries state")),
        _ => return Err(reject(OP_POLICY, "folder state unspecified or unknown")),
    };
    let descriptor = f
        .descriptor
        .as_ref()
        .map(|d| {
            if d.canonical.is_empty() || d.canonical.len() > MAX_DESCRIPTOR_BYTES {
                return Err(reject(
                    OP_POLICY,
                    "folder descriptor canonical is not 1..=61440 bytes",
                ));
            }
            Ok(FolderDescriptor {
                generation: NonZeroU64::new(d.generation)
                    .ok_or_else(|| reject(OP_POLICY, "a folder descriptor generation is 0"))?,
                canonical: d.canonical.clone(),
            })
        })
        .transpose()?;
    Ok(FolderAnswer { read, descriptor })
}

fn caller_to_pb(c: &CallerSidMapping) -> pb::CallerSidMapping {
    pb::CallerSidMapping {
        sid: c.sid.clone(),
        sid_row: c.sid_row.code(),
        valid_from_ms: c.valid_from_ms,
        valid_until_ms: c.valid_until_ms,
    }
}

fn caller_from_pb(c: &pb::CallerSidMapping) -> Result<CallerSidMapping, ShapeReject> {
    let m = CallerSidMapping {
        sid: c.sid.clone(),
        sid_row: SidRowState::from_code(c.sid_row)?,
        valid_from_ms: c.valid_from_ms,
        valid_until_ms: c.valid_until_ms,
    };
    m.check_shape()?;
    Ok(m)
}

fn guard_to_pb((k, g): &(PolicyGuardKey, GuardRead)) -> pb::GuardAnswer {
    let (state, generation) = match g {
        GuardRead::Present(n) => (GUARD_PRESENT, n.get()),
        GuardRead::Absent => (GUARD_ABSENT, 0),
    };
    pb::GuardAnswer {
        key: k.to_cbe_vec(),
        state,
        generation,
    }
}

fn guard_from_pb(g: &pb::GuardAnswer) -> Result<(PolicyGuardKey, GuardRead), ShapeReject> {
    let key = cbe::<PolicyGuardKey>(&g.key, OP_POLICY, "a guard key is not a PolicyGuardKey")?;
    // SEAM-03 INV-MD-38: the state is explicit; 0 or an unlisted state is refused, and the generation is present
    // exactly when the state is
    let read = match (g.state, g.generation) {
        (GUARD_PRESENT, n) => GuardRead::present(n)?,
        (GUARD_ABSENT, 0) => GuardRead::Absent,
        (GUARD_ABSENT, _) => return Err(reject(OP_POLICY, "an absent guard carries a generation")),
        _ => return Err(reject(OP_POLICY, "guard state unspecified or unknown")),
    };
    Ok((key, read))
}

/// Encodes a `PolicyStateAnswer` after checking it against its request (§3.16).
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_policy_state_answer(
    a: &PolicyStateAnswer,
    request: &ReadPolicyState,
) -> Result<Vec<u8>, ShapeReject> {
    a.check_against(request)?;
    Ok(encode(&pb::PolicyStateAnswer {
        guards: a.guards.iter().map(guard_to_pb).collect(),
        bucket_context: a.bucket.as_ref().map(Cbe::to_cbe_vec),
        bucket_policy: a.bucket_policy.as_ref().map(|p| pb::BucketPolicyState {
            generation: p.generation.get(),
            document: p.document.clone(),
        }),
        bucket_owner: a.bucket_owner.map(|p| p.as_bytes().to_vec()),
        namespace_owner: a.namespace_owner.map(|p| p.as_bytes().to_vec()),
        namespace_authority: Some(view_to_pb(&a.namespace_authority)),
        bucket_versioning: a
            .bucket_versioning
            .and_then(|v| u32::try_from(v as i32).ok()),
        bucket_has_folders: a.bucket_has_folders,
        folders: a.folders.iter().map(folder_to_pb).collect(),
        caller_mapping: a.caller_mapping.as_ref().map(caller_to_pb),
        role_bindings: a
            .role_bindings
            .iter()
            .map(|b| {
                crate::records::publication::encode_body(b)
                    .map_err(|_| ShapeReject::shape(OP_POLICY, "a role binding breaks its rules"))
            })
            .collect::<Result<_, _>>()?,
        caller_is_owner: a.caller_is_owner,
        evaluated: a.evaluated_selection.map(|e| match e {
            EvaluatedSelection::Version(g) => {
                pb::Evaluated::EvaluatedGeneration(g.as_bytes().to_vec())
            }
            EvaluatedSelection::NoVersion => pb::Evaluated::EvaluatedNone(true),
        }),
        evaluated_delete_marker: a.evaluated_delete_marker,
        // 0 (no head row) is the absent field, so an answer for an unbound bucket stays byte-identical
        binding_set_generation: (a.binding_set_generation != 0).then_some(a.binding_set_generation),
        // SEAM-03 INV-MD-38: (q143 PR 3) written only when true, so an unflagged answer is byte-identical to one from a
        // broker before field 17
        bucket_requires_whole_sha256: a.bucket_requires_whole_sha256.then_some(true),
    }))
}

fn trust_class_code(t: TrustClass) -> u32 {
    match t {
        TrustClass::TrustedInfrastructure => 1,
        TrustClass::ConfidentialNamespace => 2,
    }
}

fn view_to_pb(v: &NamespaceAuthorityView) -> pb::NamespaceAuthorityView {
    pb::NamespaceAuthorityView {
        profile_id: v.profile_id.as_bytes().to_vec(),
        profile_version: v.profile_version.get(),
        trust_class: trust_class_code(v.trust_class),
        policy_generation: v.policy_generation.get(),
        namespace_epoch: v.namespace_epoch.get(),
        storage_format_version: u32::from(v.storage_format_version.get()),
        authz_selection: v.authz_selection.to_cbe_vec(),
        read_audit: v.read_audit.code(),
        storage_provider_profile_generation: v.storage_provider_profile_generation.get(),
    }
}

// SEAM-03 INV-MD-38 OD-MD-36: (0.25) every view field is explicit and checked; a zero, an unlisted code or a selection
// that is not exactly one canonical DM-CBE value is refused, never read as a default
fn view_from_pb(v: &pb::NamespaceAuthorityView) -> Result<NamespaceAuthorityView, ShapeReject> {
    let view = NamespaceAuthorityView {
        profile_id: id(
            &v.profile_id,
            NamespaceProfileId::from_bytes,
            OP_POLICY,
            "profile_id is not a 16-byte non-zero id",
        )?,
        profile_version: generation(
            v.profile_version,
            ProfileVersion::new,
            OP_POLICY,
            "profile_version is 0",
        )?,
        trust_class: match v.trust_class {
            1 => TrustClass::TrustedInfrastructure,
            // decoded as a class so that check_shape refuses it with its own reason (INV-DM-11)
            2 => TrustClass::ConfidentialNamespace,
            _ => return Err(reject(OP_POLICY, "trust_class unspecified or unknown")),
        },
        policy_generation: generation(
            v.policy_generation,
            PolicyGeneration::new,
            OP_POLICY,
            "view policy_generation is 0",
        )?,
        namespace_epoch: generation(
            v.namespace_epoch,
            NamespaceEpoch::new,
            OP_POLICY,
            "namespace_epoch is 0",
        )?,
        storage_format_version: u16::try_from(v.storage_format_version)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| reject(OP_POLICY, "storage_format_version is not 1..=65535"))?,
        authz_selection: cbe::<Selection<ProviderRef>>(
            &v.authz_selection,
            OP_POLICY,
            "authz_selection is not a Selection<ProviderRef>",
        )?,
        read_audit: ReadAudit::from_code(v.read_audit)?,
        storage_provider_profile_generation: generation(
            v.storage_provider_profile_generation,
            ProviderProfileGeneration::new,
            OP_POLICY,
            "storage_provider_profile_generation is 0",
        )?,
    };
    view.check_shape()?;
    Ok(view)
}

/// Decodes a `PolicyStateAnswer` and checks it against the request it answers (§3.16).
///
/// # Errors
/// [`ShapeReject`] for any wire, field or answer violation.
pub fn decode_policy_state_answer(
    bytes: &[u8],
    request: &ReadPolicyState,
) -> Result<PolicyStateAnswer, ShapeReject> {
    let w: pb::PolicyStateAnswer = wire(bytes, OP_POLICY)?;
    if w.guards.len() > super::POLICY_GUARD_KEYS_MAX {
        return Err(reject(OP_POLICY, "more than 32 guard answers"));
    }
    // SEAM-03 INV-MD-34: (S4.7) the folder count bound holds before any folder answer is decoded
    if w.folders.len() > super::FOLDER_PREFIXES_MAX {
        return Err(reject(OP_POLICY, "more than 128 folder answers"));
    }
    let a = PolicyStateAnswer {
        guards: w
            .guards
            .iter()
            .map(guard_from_pb)
            .collect::<Result<_, _>>()?,
        bucket: w
            .bucket_context
            .as_deref()
            .map(|b| cbe::<BucketContext>(b, OP_POLICY, "bucket_context is not a BucketContext"))
            .transpose()?,
        bucket_policy: w
            .bucket_policy
            .map(|p| {
                // SEAM-02 INV-DM-22: the policy generation is a generation, never 0
                Ok::<_, ShapeReject>(BucketPolicyState {
                    generation: NonZeroU64::new(p.generation)
                        .ok_or_else(|| reject(OP_POLICY, "bucket policy generation 0"))?,
                    document: p.document,
                })
            })
            .transpose()?,
        // SEAM-03 INV-MD-38: (0.18) an owner is a 16-byte non-zero PrincipalId; anything else is refused, never read
        // as "no owner"
        bucket_owner: w
            .bucket_owner
            .as_deref()
            .map(|b| {
                id(
                    b,
                    PrincipalId::from_bytes,
                    OP_POLICY,
                    "bucket_owner is not a 16-byte non-zero id",
                )
            })
            .transpose()?,
        namespace_owner: w
            .namespace_owner
            .as_deref()
            .map(|b| {
                id(
                    b,
                    PrincipalId::from_bytes,
                    OP_POLICY,
                    "namespace_owner is not a 16-byte non-zero id",
                )
            })
            .transpose()?,
        // SEAM-03 INV-MD-38 OD-MD-36: (0.25) the view is required; an answer without it is refused, never read as
        // "no view"
        namespace_authority: view_from_pb(
            w.namespace_authority
                .as_ref()
                .ok_or_else(|| reject(OP_POLICY, "namespace_authority absent"))?,
        )?,
        // SEAM-03 INV-MD-38: (S4.6 slice 2) only 1 Unversioned, 2 Enabled or 3 Suspended; 0 and every other value are
        // refused, never read as a default state
        bucket_versioning: w
            .bucket_versioning
            .map(|v| match v {
                1 => Ok(crate::records::policy_state::Versioning::Unversioned),
                2 => Ok(crate::records::policy_state::Versioning::Enabled),
                3 => Ok(crate::records::policy_state::Versioning::Suspended),
                _ => Err(reject(OP_POLICY, "bucket_versioning is not 1, 2 or 3")),
            })
            .transpose()?,
        bucket_has_folders: w.bucket_has_folders,
        folders: w
            .folders
            .iter()
            .map(folder_from_pb)
            .collect::<Result<_, _>>()?,
        caller_mapping: w.caller_mapping.as_ref().map(caller_from_pb).transpose()?,
        // SEAM-03 INV-MD-38: (S4.7 slice 3) the count first, then every body under its own rules
        role_bindings: if w.role_bindings.len() > super::ROLE_BINDINGS_ANSWERED_MAX {
            return Err(reject(
                OP_POLICY,
                "more role bindings than one answer carries",
            ));
        } else {
            w.role_bindings
                .iter()
                .map(|b| {
                    crate::records::publication::decode_body(b)
                        .map_err(|_| reject(OP_POLICY, "a role binding does not decode"))
                })
                .collect::<Result<_, _>>()?
        },
        // SEAM-03 INV-MD-34: (S4.7 task 3) explicit presence: absent is an unknown owner, never read as false
        caller_is_owner: w.caller_is_owner,
        // SEAM-03 INV-MD-38: (S4.7 task 3, the M1 pin) a generation of exactly 16 bytes, never all zero, or
        // `evaluated_none = true`; any other length, and an explicit `false`, are refused
        evaluated_selection: match w.evaluated {
            None => None,
            Some(pb::Evaluated::EvaluatedGeneration(b)) => Some(EvaluatedSelection::Version(id(
                &b,
                InternalGenerationId::from_bytes,
                OP_POLICY,
                "evaluated_generation is not a 16-byte non-zero id",
            )?)),
            Some(pb::Evaluated::EvaluatedNone(true)) => Some(EvaluatedSelection::NoVersion),
            Some(pb::Evaluated::EvaluatedNone(false)) => {
                return Err(reject(OP_POLICY, "evaluated_none is false"));
            }
        },
        // SEAM-03 INV-MD-38: (S4.7 folder ACL, the SEAM-14 owner's ruling) true only beside field 13, which
        // `check_against` holds; absent (an older broker) is false, an object version
        evaluated_delete_marker: w.evaluated_delete_marker,
        // SEAM-03 INV-MD-38: (S3.3 task 6) a stored head row is never generation 0, so a present 0 is refused; absent
        // is 0, no head row (R23). `check_against` refuses it without a bucket context
        binding_set_generation: match w.binding_set_generation {
            None => 0,
            Some(0) => return Err(reject(OP_POLICY, "binding_set_generation is 0")),
            Some(g) => g,
        },
        // SEAM-03 INV-MD-38: (q143 PR 3) absent is false (a bucket without the flag, or a broker before field 17); an
        // encoded false is non-canonical and refused, never read as false; `check_against` holds true to an answered
        // bucket
        bucket_requires_whole_sha256: match w.bucket_requires_whole_sha256 {
            None => false,
            Some(true) => true,
            Some(false) => {
                return Err(reject(
                    OP_POLICY,
                    "bucket_requires_whole_sha256 is encoded false",
                ));
            }
        },
    };
    a.check_against(request)?;
    Ok(a)
}

// --- ResolveRead -----------------------------------------------------------------------------------------------------

fn ctx_to_pb(c: &LbVerifiedContext) -> pb::LbVerifiedContext {
    pb::LbVerifiedContext {
        endpoint: c.endpoint.as_bytes().to_vec(),
        endpoint_generation: c.endpoint_generation.get(),
        scope: c.scope.to_cbe_vec(),
        principal: c.principal.as_bytes().to_vec(),
        credential: c.credential.to_cbe_vec(),
        policy_generation: c.policy_generation.get(),
        guards: c.guards.to_cbe_vec(),
    }
}

fn ctx_from_pb(
    c: &pb::LbVerifiedContext,
    op: &'static str,
) -> Result<LbVerifiedContext, ShapeReject> {
    Ok(LbVerifiedContext {
        endpoint: id(
            &c.endpoint,
            EndpointId::from_bytes,
            op,
            "ctx endpoint is not a 16-byte non-zero id",
        )?,
        endpoint_generation: generation(
            c.endpoint_generation,
            EndpointGeneration::new,
            op,
            "ctx endpoint_generation is 0",
        )?,
        scope: cbe::<NamespaceScope>(&c.scope, op, "ctx scope is not a NamespaceScope")?,
        principal: id(
            &c.principal,
            PrincipalId::from_bytes,
            op,
            "ctx principal is not a 16-byte non-zero id",
        )?,
        credential: cbe(&c.credential, op, "ctx credential is not a CredentialRef")?,
        policy_generation: generation(
            c.policy_generation,
            PolicyGeneration::new,
            op,
            "ctx policy_generation is 0",
        )?,
        guards: cbe::<PolicyGuardSet>(&c.guards, op, "ctx guards is not a PolicyGuardSet")?,
    })
}

// --- ListObjects (C2 method 10; XO ruling R1, 6 November 2026) ---------------------------------------------------------

/// Encodes a `ListObjectsRequest` after its shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_list_objects(r: &ListObjects) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::ListObjectsRequest {
        ctx: Some(ctx_to_pb(&r.ctx)),
        bucket: r.bucket.as_bytes().to_vec(),
        prefix: r.prefix.clone(),
        delimiter: r.delimiter.clone(),
        start_after: r.start_after.clone(),
        continuation: r.continuation.clone(),
        max_keys: u32::from(r.max_keys),
        encoding_url: r.encoding_url,
        versions: r.versions.is_some(),
        // S4.6 slice 3b: `null` is the empty marker, a versioned ID its token's 16-byte generation
        version_marker: r.versions.and_then(|v| v.after).map(|m| match m {
            VersionMarker::Null => Vec::new(),
            VersionMarker::Generation(g) => g.as_bytes().to_vec(),
        }),
    }))
}

/// Decodes a `ListObjectsRequest` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_list_objects(bytes: &[u8]) -> Result<ListObjects, ShapeReject> {
    let w: pb::ListObjectsRequest = wire(bytes, OP_LIST)?;
    let ctx = w
        .ctx
        .as_ref()
        .ok_or_else(|| reject(OP_LIST, "ctx is absent"))?;
    let r = ListObjects {
        ctx: ctx_from_pb(ctx, OP_LIST)?,
        bucket: id(
            &w.bucket,
            BucketId::from_bytes,
            OP_LIST,
            "bucket is not a 16-byte non-zero id",
        )?,
        prefix: w.prefix,
        delimiter: w.delimiter,
        start_after: w.start_after,
        continuation: w.continuation,
        max_keys: u16::try_from(w.max_keys).map_err(|_| reject(OP_LIST, "max_keys above 1,000"))?,
        encoding_url: w.encoding_url,
        versions: match (w.versions, w.version_marker) {
            (false, None) => None,
            (false, Some(_)) => {
                return Err(reject(
                    OP_LIST,
                    "a version marker outside the versions mode",
                ));
            }
            (true, None) => Some(VersionListing { after: None }),
            (true, Some(m)) if m.is_empty() => Some(VersionListing {
                after: Some(VersionMarker::Null),
            }),
            (true, Some(m)) => Some(VersionListing {
                after: Some(VersionMarker::Generation(id(
                    &m,
                    InternalGenerationId::from_bytes,
                    OP_LIST,
                    "version_marker is not empty or a 16-byte non-zero generation",
                )?)),
            }),
        },
    };
    r.check_shape()?;
    Ok(r)
}

/// (S4.6 slice 3b) A versions-mode entry's version: a 16-byte non-zero generation, or none with every flag clear.
fn entry_version(e: &pb::ListEntry) -> Result<Option<EntryVersion>, ShapeReject> {
    if e.version.is_empty() {
        if e.null_version || e.is_latest || e.delete_marker {
            return Err(reject(OP_LIST_ANSWER, "version flags without a version"));
        }
        return Ok(None);
    }
    Ok(Some(EntryVersion {
        generation: id(
            &e.version,
            InternalGenerationId::from_bytes,
            OP_LIST_ANSWER,
            "version is not a 16-byte non-zero generation",
        )?,
        null: e.null_version,
        latest: e.is_latest,
        delete_marker: e.delete_marker,
    }))
}

/// Encodes a `ListObjectsAnswer` after its shape check.
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_list_objects_answer(a: &ListObjectsAnswer) -> Result<Vec<u8>, ShapeReject> {
    a.check_shape()?;
    Ok(encode(&pb::ListObjectsAnswer {
        entries: a
            .entries
            .iter()
            .map(|e| pb::ListEntry {
                key: e.key.clone(),
                logical_length: e.logical_length,
                etag: e.etag.clone(),
                last_modified_ms: e.last_modified_ms,
                version: e
                    .version
                    .map(|v| v.generation.as_bytes().to_vec())
                    .unwrap_or_default(),
                null_version: e.version.is_some_and(|v| v.null),
                is_latest: e.version.is_some_and(|v| v.latest),
                delete_marker: e.version.is_some_and(|v| v.delete_marker),
            })
            .collect(),
        common_prefixes: a.common_prefixes.clone(),
        is_truncated: a.is_truncated,
        next_continuation: a.next_continuation.clone(),
    }))
}

/// Decodes a `ListObjectsAnswer` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire or shape violation.
pub fn decode_list_objects_answer(bytes: &[u8]) -> Result<ListObjectsAnswer, ShapeReject> {
    let w: pb::ListObjectsAnswer = wire(bytes, OP_LIST_ANSWER)?;
    let a = ListObjectsAnswer {
        entries: w
            .entries
            .into_iter()
            .map(|e| {
                Ok(ListEntry {
                    version: entry_version(&e)?,
                    key: e.key,
                    logical_length: e.logical_length,
                    etag: e.etag,
                    last_modified_ms: e.last_modified_ms,
                })
            })
            .collect::<Result<_, ShapeReject>>()?,
        common_prefixes: w.common_prefixes,
        is_truncated: w.is_truncated,
        next_continuation: w.next_continuation,
    };
    a.check_shape()?;
    Ok(a)
}

// --- ListBuckets (C2 method 11) --------------------------------------------------------------------------------------

/// Encodes a `ListBucketsRequest` after its shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_list_buckets(r: &ListBuckets) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::ListBucketsRequest {
        ctx: Some(ctx_to_pb(&r.ctx)),
    }))
}

/// Decodes a `ListBucketsRequest` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_list_buckets(bytes: &[u8]) -> Result<ListBuckets, ShapeReject> {
    let w: pb::ListBucketsRequest = wire(bytes, OP_BUCKETS)?;
    let ctx = w
        .ctx
        .as_ref()
        .ok_or_else(|| reject(OP_BUCKETS, "ctx is absent"))?;
    let r = ListBuckets {
        ctx: ctx_from_pb(ctx, OP_BUCKETS)?,
    };
    r.check_shape()?;
    Ok(r)
}

// --- LookupLimits (C2 method 6; SEAM-21 slice 1) -------------------------------------------------------------------

const OP_LIMITS: &str = "LookupLimits";
const OP_LIMITS_ANSWER: &str = "LimitsAnswer";
/// SEAM-21 §3.3 `scope_kind` codes a `QuotaScope` may carry.
const SCOPE_NAMESPACE: u32 = 3;
const SCOPE_BUCKET: u32 = 4;
const SCOPE_PRINCIPAL_IN_NAMESPACE: u32 = 6;

fn scope_to_pb(s: &QuotaScopeRef) -> pb::QuotaScope {
    match s {
        QuotaScopeRef::Namespace => pb::QuotaScope {
            kind: SCOPE_NAMESPACE,
            id: Vec::new(),
        },
        QuotaScopeRef::Bucket(b) => pb::QuotaScope {
            kind: SCOPE_BUCKET,
            id: b.as_bytes().to_vec(),
        },
        QuotaScopeRef::PrincipalInNamespace(p) => pb::QuotaScope {
            kind: SCOPE_PRINCIPAL_IN_NAMESPACE,
            id: p.as_bytes().to_vec(),
        },
    }
}

// SEAM-03 INV-MD-34: a scope kind outside the three this operation serves, or an ID that does not match its kind, is
// refused, never read as the namespace
fn scope_from_pb(s: &pb::QuotaScope, op: &'static str) -> Result<QuotaScopeRef, ShapeReject> {
    match s.kind {
        SCOPE_NAMESPACE if s.id.is_empty() => Ok(QuotaScopeRef::Namespace),
        SCOPE_NAMESPACE => Err(reject(op, "a namespace scope carries an id")),
        SCOPE_BUCKET => Ok(QuotaScopeRef::Bucket(id(
            &s.id,
            BucketId::from_bytes,
            op,
            "scope bucket is not a 16-byte non-zero id",
        )?)),
        SCOPE_PRINCIPAL_IN_NAMESPACE => Ok(QuotaScopeRef::PrincipalInNamespace(id(
            &s.id,
            PrincipalId::from_bytes,
            op,
            "scope principal is not a 16-byte non-zero id",
        )?)),
        _ => Err(reject(op, "scope kind is not 3, 4 or 6")),
    }
}

/// Encodes a `LookupLimitsRequest` after its shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_lookup_limits(r: &LookupLimits) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::LookupLimitsRequest {
        ctx: Some(ctx_to_pb(&r.ctx)),
        scopes: r.scopes.iter().map(scope_to_pb).collect(),
    }))
}

/// Decodes a `LookupLimitsRequest` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_lookup_limits(bytes: &[u8]) -> Result<LookupLimits, ShapeReject> {
    let w: pb::LookupLimitsRequest = wire(bytes, OP_LIMITS)?;
    let ctx = w
        .ctx
        .as_ref()
        .ok_or_else(|| reject(OP_LIMITS, "ctx is absent"))?;
    // SEAM-03 INV-MD-34: the scope bound holds before any scope is converted
    if w.scopes.len() != super::LOOKUP_LIMITS_SCOPES {
        return Err(reject(OP_LIMITS, "not exactly one scope"));
    }
    let r = LookupLimits {
        ctx: ctx_from_pb(ctx, OP_LIMITS)?,
        scopes: w
            .scopes
            .iter()
            .map(|s| scope_from_pb(s, OP_LIMITS))
            .collect::<Result<_, _>>()?,
    };
    r.check_shape()?;
    Ok(r)
}

/// Encodes a `LimitsAnswer` after its shape check.
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_limits_answer(a: &LimitsAnswer) -> Result<Vec<u8>, ShapeReject> {
    a.check_shape()?;
    Ok(encode(&pb::LimitsAnswer {
        terms: a
            .terms
            .iter()
            .map(|(s, d, t)| pb::LimitTerm {
                scope: Some(scope_to_pb(s)),
                dimension: u32::from(*d),
                terms: t.clone(),
            })
            .collect(),
        limits_generation: a.limits_generation.map_or(0, LimitsGeneration::get),
    }))
}

/// Decodes a `LimitsAnswer` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_limits_answer(bytes: &[u8]) -> Result<LimitsAnswer, ShapeReject> {
    let w: pb::LimitsAnswer = wire(bytes, OP_LIMITS_ANSWER)?;
    if w.terms.len() > super::LOOKUP_LIMITS_SCOPES * super::LIMIT_DIMENSIONS.len() {
        return Err(reject(OP_LIMITS_ANSWER, "more than four terms"));
    }
    let a = LimitsAnswer {
        terms: w
            .terms
            .into_iter()
            .map(|t| {
                let scope = t
                    .scope
                    .as_ref()
                    .ok_or_else(|| reject(OP_LIMITS_ANSWER, "a term's scope is absent"))?;
                let d = u16::try_from(t.dimension)
                    .map_err(|_| reject(OP_LIMITS_ANSWER, "dimension above 0xFFFF"))?;
                Ok((scope_from_pb(scope, OP_LIMITS_ANSWER)?, d, t.terms))
            })
            .collect::<Result<_, ShapeReject>>()?,
        // 0 is the explicit "no document" (proto3 omits it); never a generation
        limits_generation: LimitsGeneration::new(w.limits_generation),
    };
    a.check_shape()?;
    Ok(a)
}

// --- AppendMeterCheckpoint (C2 method 7; S4.20 slice 1) ---------------------------------------------------------------

const OP_METER: &str = "AppendMeterCheckpoint";
const OP_METER_ANSWER: &str = "AppendMeterCheckpointAnswer";

/// Encodes an `AppendMeterCheckpointRequest` after its §3.16 shape check.
///
/// # Errors
/// The request's [`ShapeReject`] (a `producer_kind` other than 1 is an evidence rejection).
pub fn encode_append_meter_checkpoint(r: &AppendMeterCheckpoint) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::AppendMeterCheckpointRequest {
        namespace: r.namespace.as_bytes().to_vec(),
        producer_id: r.producer_id.as_bytes().to_vec(),
        producer_kind: u32::from(r.producer_kind),
        producer_index: u32::from(r.producer_index),
        boot_epoch: r.boot_epoch,
        seq: r.seq,
        parts: r.parts.clone(),
    }))
}

/// Decodes an `AppendMeterCheckpointRequest` and checks its §3.16 shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation. A `producer_kind` other than 1 (`LbRelay`), 0 and any value
/// above `u8` included, is an evidence rejection ([`ShapeReject::is_evidence_rejection`], SEAM-25
/// `BIL_EVIDENCE_REJECTED`); every other refusal is a shape refusal.
pub fn decode_append_meter_checkpoint(bytes: &[u8]) -> Result<AppendMeterCheckpoint, ShapeReject> {
    let w: pb::AppendMeterCheckpointRequest = wire(bytes, OP_METER)?;
    // SEAM-03 INV-MD-61: the kind rule is SEAM-25's evidence rule (§3.16): a code that does not fit the u8 SEAM-18
    // code is no LbRelay either, never narrowed into one
    let producer_kind = u8::try_from(w.producer_kind)
        .ok()
        .filter(|k| *k == super::PRODUCER_KIND_LB_RELAY)
        .ok_or(ShapeReject {
            op: OP_METER,
            why: "producer_kind is not LbRelay (1)",
            evidence: true,
            key: false,
        })?;
    // SEAM-03 INV-MD-61: the bounds hold before any part is copied (one frame, OD-RPC-19 (a), bounds the bytes too)
    if w.parts.len() > super::METER_PARTS_MAX {
        return Err(reject(OP_METER, "more than 52 parts"));
    }
    let r = AppendMeterCheckpoint {
        namespace: id(
            &w.namespace,
            NamespaceId::from_bytes,
            OP_METER,
            "namespace is not a 16-byte non-zero id",
        )?,
        producer_id: id(
            &w.producer_id,
            ProducerId::from_bytes,
            OP_METER,
            "producer_id is not a 16-byte non-zero id",
        )?,
        producer_kind,
        producer_index: u16::try_from(w.producer_index)
            .map_err(|_| reject(OP_METER, "producer_index above 65535"))?,
        boot_epoch: w.boot_epoch,
        seq: w.seq,
        parts: w.parts,
    };
    r.check_shape()?;
    Ok(r)
}

/// Encodes an `AppendMeterCheckpointAnswer`.
///
/// # Errors
/// [`ShapeReject`] for a commit order of 0 (the outbox's orders start at 1, §3.12).
pub fn encode_append_meter_checkpoint_answer(
    a: &AppendMeterCheckpointResult,
) -> Result<Vec<u8>, ShapeReject> {
    use pb::append_meter_checkpoint_answer::Result as R;
    let result = match *a {
        AppendMeterCheckpointResult::Committed { commit_order } => R::Committed(commit_order),
        AppendMeterCheckpointResult::Duplicate { commit_order } => R::Duplicate(commit_order),
    };
    if matches!(result, R::Committed(0) | R::Duplicate(0)) {
        return Err(reject(OP_METER_ANSWER, "commit_order is 0"));
    }
    Ok(encode(&pb::AppendMeterCheckpointAnswer {
        result: Some(result),
    }))
}

/// Decodes an `AppendMeterCheckpointAnswer`.
///
/// # Errors
/// [`ShapeReject`] for bytes that are not the message, no member, or a commit order of 0.
pub fn decode_append_meter_checkpoint_answer(
    bytes: &[u8],
) -> Result<AppendMeterCheckpointResult, ShapeReject> {
    use pb::append_meter_checkpoint_answer::Result as R;
    let w: pb::AppendMeterCheckpointAnswer = wire(bytes, OP_METER_ANSWER)?;
    match w.result {
        None => Err(reject(OP_METER_ANSWER, "no member")),
        Some(R::Committed(0) | R::Duplicate(0)) => {
            Err(reject(OP_METER_ANSWER, "commit_order is 0"))
        }
        Some(R::Committed(commit_order)) => {
            Ok(AppendMeterCheckpointResult::Committed { commit_order })
        }
        Some(R::Duplicate(commit_order)) => {
            Ok(AppendMeterCheckpointResult::Duplicate { commit_order })
        }
    }
}

// --- OwnMeterProducer (C2 method 15; S4.21 5b-2) ----------------------------------------------------------------------

const OP_OWN_PRODUCER: &str = "OwnMeterProducer";
const OP_OWN_PRODUCER_ANSWER: &str = "OwnMeterProducerAnswer";

/// Encodes an `OwnMeterProducerRequest`: the empty message (zero bytes).
#[must_use]
pub fn encode_own_meter_producer() -> Vec<u8> {
    encode(&pb::OwnMeterProducerRequest {})
}

/// Decodes an `OwnMeterProducerRequest`. It has no field, so any well-formed protobuf is the request (unknown fields
/// are ignored and never read, as in every message of this file).
///
/// # Errors
/// [`ShapeReject`] for bytes that are not a protobuf message.
pub fn decode_own_meter_producer(bytes: &[u8]) -> Result<(), ShapeReject> {
    let _: pb::OwnMeterProducerRequest = wire(bytes, OP_OWN_PRODUCER)?;
    Ok(())
}

/// Encodes an `OwnMeterProducerAnswer`.
#[must_use]
pub fn encode_own_meter_producer_answer(a: &OwnMeterProducerAnswer) -> Vec<u8> {
    encode(&pb::OwnMeterProducerAnswer {
        producer_id: a.producer_id.as_bytes().to_vec(),
        producer_index: u32::from(a.producer_index),
        assignment_generation: a.assignment_generation.get(),
    })
}

/// Decodes an `OwnMeterProducerAnswer`.
///
/// # Errors
/// [`ShapeReject`] for bytes that are not the message, a `producer_id` that is not a 16-byte non-zero id, a
/// `producer_index` above 65535, or an `assignment_generation` of 0 (absent).
pub fn decode_own_meter_producer_answer(
    bytes: &[u8],
) -> Result<OwnMeterProducerAnswer, ShapeReject> {
    let w: pb::OwnMeterProducerAnswer = wire(bytes, OP_OWN_PRODUCER_ANSWER)?;
    Ok(OwnMeterProducerAnswer {
        producer_id: id(
            &w.producer_id,
            ProducerId::from_bytes,
            OP_OWN_PRODUCER_ANSWER,
            "producer_id is not a 16-byte non-zero id",
        )?,
        producer_index: u16::try_from(w.producer_index)
            .map_err(|_| reject(OP_OWN_PRODUCER_ANSWER, "producer_index above 65535"))?,
        // SEAM-02 INV-DM-22: a record's generation starts at 1; 0 (absent) is refused, never read as a default
        assignment_generation: generation(
            w.assignment_generation,
            NonZeroU64::new,
            OP_OWN_PRODUCER_ANSWER,
            "assignment_generation absent or 0",
        )?,
    })
}

// --- ListUploads / ListParts (C2 methods 12, 13; pilot multipart listing) ---------------------------------------------

const OP_LIST_UPLOADS: &str = "ListUploads";
const OP_LIST_UPLOADS_ANSWER: &str = "ListUploadsAnswer";
const OP_LIST_PARTS: &str = "ListParts";
const OP_LIST_PARTS_ANSWER: &str = "ListPartsAnswer";

fn page_count(v: u32, op: &'static str, why: &'static str) -> Result<u16, ShapeReject> {
    u16::try_from(v).map_err(|_| reject(op, why))
}

/// Encodes a `ListUploadsRequest` after its shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_list_uploads(r: &ListUploads) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::ListUploadsRequest {
        ctx: Some(ctx_to_pb(&r.ctx)),
        bucket: r.bucket.as_bytes().to_vec(),
        prefix: r.prefix.clone(),
        max_uploads: u32::from(r.max_uploads),
        key_marker: r.key_marker.clone(),
        upload_id_marker: r
            .upload_id_marker
            .as_ref()
            .map(|u| u.as_bytes().to_vec())
            .unwrap_or_default(),
    }))
}

/// Decodes a `ListUploadsRequest` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_list_uploads(bytes: &[u8]) -> Result<ListUploads, ShapeReject> {
    let op = OP_LIST_UPLOADS;
    let w: pb::ListUploadsRequest = wire(bytes, op)?;
    let ctx = w.ctx.as_ref().ok_or_else(|| reject(op, "ctx is absent"))?;
    let r = ListUploads {
        ctx: ctx_from_pb(ctx, op)?,
        bucket: id(
            &w.bucket,
            BucketId::from_bytes,
            op,
            "bucket is not a 16-byte non-zero id",
        )?,
        prefix: w.prefix,
        max_uploads: page_count(w.max_uploads, op, "max_uploads above 1,000")?,
        key_marker: w.key_marker,
        upload_id_marker: if w.upload_id_marker.is_empty() {
            None
        } else {
            Some(id(
                &w.upload_id_marker,
                UploadId::from_bytes,
                op,
                "upload_id_marker is not a 16-byte non-zero id",
            )?)
        },
    };
    r.check_shape()?;
    Ok(r)
}

/// Encodes a `ListBucketsAnswer` after its shape check.
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_list_buckets_answer(a: &ListBucketsAnswer) -> Result<Vec<u8>, ShapeReject> {
    a.check_shape()?;
    Ok(encode(&pb::ListBucketsAnswer {
        buckets: a
            .buckets
            .iter()
            .map(|b| pb::ListedBucket {
                bucket_id: b.bucket.as_bytes().to_vec(),
                name: b.name.clone(),
                owner_principal: b.owner.as_bytes().to_vec(),
                created_at_ns: b.created_at_ns,
                policy_generation: b.policy_generation.get(),
            })
            .collect(),
    }))
}

/// Decodes a `ListBucketsAnswer` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_list_buckets_answer(bytes: &[u8]) -> Result<ListBucketsAnswer, ShapeReject> {
    let w: pb::ListBucketsAnswer = wire(bytes, OP_BUCKETS_ANSWER)?;
    // SEAM-03 INV-MD-34: the entry bound holds before any entry is converted
    if w.buckets.len() > super::LIST_BUCKETS_MAX {
        return Err(reject(OP_BUCKETS_ANSWER, "more than 256 buckets"));
    }
    let a = ListBucketsAnswer {
        buckets: w
            .buckets
            .into_iter()
            .map(|b| {
                Ok(ListedBucket {
                    bucket: id(
                        &b.bucket_id,
                        BucketId::from_bytes,
                        OP_BUCKETS_ANSWER,
                        "bucket_id is not a 16-byte non-zero id",
                    )?,
                    name: b.name,
                    owner: id(
                        &b.owner_principal,
                        PrincipalId::from_bytes,
                        OP_BUCKETS_ANSWER,
                        "owner_principal is not a 16-byte non-zero id",
                    )?,
                    // SEAM-02 INV-DM-22: the owner's fence is a generation, never 0; absent is refused, never read as
                    // "no fence"
                    policy_generation: NonZeroU64::new(b.policy_generation).ok_or_else(|| {
                        reject(OP_BUCKETS_ANSWER, "policy_generation absent or 0")
                    })?,
                    created_at_ns: b.created_at_ns,
                })
            })
            .collect::<Result<_, ShapeReject>>()?,
    };
    a.check_shape()?;
    Ok(a)
}

/// Encodes a `ListUploadsAnswer` after its shape check.
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_list_uploads_answer(a: &ListUploadsAnswer) -> Result<Vec<u8>, ShapeReject> {
    a.check_shape()?;
    Ok(encode(&pb::ListUploadsAnswer {
        uploads: a
            .uploads
            .iter()
            .map(|u| pb::UploadEntry {
                key: u.key.clone(),
                upload_id: u.upload.as_bytes().to_vec(),
                initiated_ms: u.initiated_ms,
            })
            .collect(),
        is_truncated: a.is_truncated,
    }))
}

/// Decodes a `ListUploadsAnswer` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire or shape violation.
pub fn decode_list_uploads_answer(bytes: &[u8]) -> Result<ListUploadsAnswer, ShapeReject> {
    let op = OP_LIST_UPLOADS_ANSWER;
    let w: pb::ListUploadsAnswer = wire(bytes, op)?;
    let mut uploads = Vec::with_capacity(w.uploads.len());
    for u in w.uploads {
        uploads.push(UploadEntry {
            key: u.key,
            upload: id(
                &u.upload_id,
                UploadId::from_bytes,
                op,
                "upload_id is not a 16-byte non-zero id",
            )?,
            initiated_ms: u.initiated_ms,
        });
    }
    let a = ListUploadsAnswer {
        uploads,
        is_truncated: w.is_truncated,
    };
    a.check_shape()?;
    Ok(a)
}

/// Encodes a `ListPartsRequest` after its shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_list_parts(r: &ListParts) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::ListPartsRequest {
        ctx: Some(ctx_to_pb(&r.ctx)),
        bucket: r.bucket.as_bytes().to_vec(),
        key: r.key.clone(),
        upload_id: r.upload.as_bytes().to_vec(),
        part_number_marker: u32::from(r.part_number_marker),
        max_parts: u32::from(r.max_parts),
    }))
}

/// Decodes a `ListPartsRequest` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_list_parts(bytes: &[u8]) -> Result<ListParts, ShapeReject> {
    let op = OP_LIST_PARTS;
    let w: pb::ListPartsRequest = wire(bytes, op)?;
    let ctx = w.ctx.as_ref().ok_or_else(|| reject(op, "ctx is absent"))?;
    let r = ListParts {
        ctx: ctx_from_pb(ctx, op)?,
        bucket: id(
            &w.bucket,
            BucketId::from_bytes,
            op,
            "bucket is not a 16-byte non-zero id",
        )?,
        key: w.key,
        upload: id(
            &w.upload_id,
            UploadId::from_bytes,
            op,
            "upload_id is not a 16-byte non-zero id",
        )?,
        part_number_marker: page_count(
            w.part_number_marker,
            op,
            "part_number_marker above 10,000",
        )?,
        max_parts: page_count(w.max_parts, op, "max_parts above 1,000")?,
    };
    r.check_shape()?;
    Ok(r)
}

/// Encodes a `ListPartsAnswer` after its shape check.
///
/// # Errors
/// The answer's [`ShapeReject`].
pub fn encode_list_parts_answer(a: &ListPartsAnswer) -> Result<Vec<u8>, ShapeReject> {
    a.check_shape()?;
    Ok(encode(&pb::ListPartsAnswer {
        parts: a
            .parts
            .iter()
            .map(|p| pb::PartEntry {
                part_number: u32::from(p.part_number),
                size: p.size,
                etag: p.etag.clone(),
                last_modified_ms: p.last_modified_ms,
            })
            .collect(),
        is_truncated: a.is_truncated,
        next_part_number_marker: u32::from(a.next_part_number_marker),
        initiator: a.initiator.as_bytes().to_vec(),
    }))
}

/// Decodes a `ListPartsAnswer` and checks its shape.
///
/// # Errors
/// [`ShapeReject`] for any wire or shape violation.
pub fn decode_list_parts_answer(bytes: &[u8]) -> Result<ListPartsAnswer, ShapeReject> {
    let op = OP_LIST_PARTS_ANSWER;
    let w: pb::ListPartsAnswer = wire(bytes, op)?;
    let mut parts = Vec::with_capacity(w.parts.len());
    for p in w.parts {
        parts.push(PartEntry {
            part_number: page_count(p.part_number, op, "part_number above 10,000")?,
            size: p.size,
            etag: p.etag,
            last_modified_ms: p.last_modified_ms,
        });
    }
    let a = ListPartsAnswer {
        // an initiator is a 16-byte non-zero PrincipalId, required; anything else is refused, never read as "none"
        initiator: id(
            &w.initiator,
            PrincipalId::from_bytes,
            op,
            "initiator is not a 16-byte non-zero id",
        )?,
        parts,
        is_truncated: w.is_truncated,
        next_part_number_marker: page_count(
            w.next_part_number_marker,
            op,
            "next_part_number_marker above 10,000",
        )?,
    };
    a.check_shape()?;
    Ok(a)
}

/// Encodes a `ResolveReadRequest` after the §3.16 shape check.
///
/// # Errors
/// The request's [`ShapeReject`].
pub fn encode_resolve_read(r: &ResolveRead) -> Result<Vec<u8>, ShapeReject> {
    r.check_shape()?;
    Ok(encode(&pb::ResolveReadRequest {
        ctx: Some(ctx_to_pb(&r.ctx)),
        bucket: r.bucket.as_bytes().to_vec(),
        key: r.key.clone(),
        version: r.version.to_cbe_vec(),
        range: r.range.as_ref().map(Cbe::to_cbe_vec),
        window_pages: u32::from(r.window_pages),
        lineage_aware: r.lineage_aware,
        expected: r.expected_selection.map(|e| match e {
            EvaluatedSelection::Version(g) => {
                pb::Expected::ExpectedGeneration(g.as_bytes().to_vec())
            }
            EvaluatedSelection::NoVersion => pb::Expected::ExpectedNone(true),
        }),
    }))
}

/// Decodes a `ResolveReadRequest` and checks its §3.16 shape.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_resolve_read(bytes: &[u8]) -> Result<ResolveRead, ShapeReject> {
    let w: pb::ResolveReadRequest = wire(bytes, OP_RESOLVE)?;
    let ctx = w
        .ctx
        .as_ref()
        .ok_or_else(|| reject(OP_RESOLVE, "ctx is absent"))?;
    let r = ResolveRead {
        ctx: ctx_from_pb(ctx, OP_RESOLVE)?,
        bucket: id(
            &w.bucket,
            BucketId::from_bytes,
            OP_RESOLVE,
            "bucket is not a 16-byte non-zero id",
        )?,
        key: w.key,
        version: cbe::<PublicVersionSelector>(
            &w.version,
            OP_RESOLVE,
            "version is not a PublicVersionSelector",
        )?,
        range: w
            .range
            .as_deref()
            .map(|b| cbe::<ByteRange>(b, OP_RESOLVE, "range is not a ByteRange"))
            .transpose()?,
        window_pages: u16::try_from(w.window_pages)
            .map_err(|_| reject(OP_RESOLVE, "window_pages outside 1..=16"))?,
        lineage_aware: w.lineage_aware,
        // SEAM-03 INV-MD-38: (S4.7 task 3, the M1 pin) a generation of exactly 16 bytes, never all zero, or
        // `expected_none = true`; an explicit `false` is refused; absent is no pin
        expected_selection: match w.expected {
            None => None,
            Some(pb::Expected::ExpectedGeneration(b)) => Some(EvaluatedSelection::Version(id(
                &b,
                InternalGenerationId::from_bytes,
                OP_RESOLVE,
                "expected_generation is not a 16-byte non-zero id",
            )?)),
            Some(pb::Expected::ExpectedNone(true)) => Some(EvaluatedSelection::NoVersion),
            Some(pb::Expected::ExpectedNone(false)) => {
                return Err(reject(OP_RESOLVE, "expected_none is false"));
            }
        },
    };
    r.check_shape()?;
    Ok(r)
}

fn page_to_pb(p: &PageSummary) -> pb::PageSummary {
    pb::PageSummary {
        page: p.page,
        logical_start: p.logical_start,
        logical_len: p.logical_len,
        candidates: p
            .candidates
            .iter()
            .map(|c| pb::CandidateHolder {
                worker: Some(pb::InstanceRef {
                    instance_id: c.worker.id.as_bytes().to_vec(),
                    generation: c.worker.generation.get(),
                }),
                local_encoded_bytes: c.local_encoded_bytes,
            })
            .collect(),
        layout: p.layout.as_bytes().to_vec(),
    }
}

fn page_from_pb(p: &pb::PageSummary) -> Result<PageSummary, ShapeReject> {
    // SEAM-03 INV-MD-34: the candidate bound holds before any holder is decoded
    if p.candidates.len() > super::CANDIDATES_MAX {
        return Err(reject(OP_RESOLVE, "more than 4 candidates"));
    }
    let candidates = p
        .candidates
        .iter()
        .map(|c| {
            let w = c
                .worker
                .as_ref()
                .ok_or_else(|| reject(OP_RESOLVE, "candidate worker is absent"))?;
            Ok(CandidateHolder {
                worker: InstanceRef {
                    id: id(
                        &w.instance_id,
                        InstanceId::from_bytes,
                        OP_RESOLVE,
                        "candidate worker is not a 16-byte non-zero id",
                    )?,
                    generation: generation(
                        w.generation,
                        InstanceGeneration::new,
                        OP_RESOLVE,
                        "candidate worker generation is 0",
                    )?,
                },
                local_encoded_bytes: c.local_encoded_bytes,
            })
        })
        .collect::<Result<_, ShapeReject>>()?;
    Ok(PageSummary {
        page: p.page,
        logical_start: p.logical_start,
        logical_len: p.logical_len,
        candidates,
        layout: LayoutTag::new(p.layout.clone())?,
    })
}

fn kind_code(k: VersionKind) -> u32 {
    match k {
        VersionKind::Object => 1,
        VersionKind::DeleteMarker => 2,
    }
}

fn kind_from_code(c: u32) -> Result<VersionKind, ShapeReject> {
    // SEAM-03 INV-MD-38: 0 and unlisted codes are refused, never read as a default kind
    match c {
        1 => Ok(VersionKind::Object),
        2 => Ok(VersionKind::DeleteMarker),
        _ => Err(reject(OP_RESOLVE, "kind unspecified or unknown")),
    }
}

/// Encodes an `LbReadPlan` after its §3.16 shape check against the request's `window_pages`.
///
/// # Errors
/// The plan's [`ShapeReject`].
pub fn encode_lb_read_plan(p: &LbReadPlan, window_pages: u16) -> Result<Vec<u8>, ShapeReject> {
    p.check_shape(window_pages)?;
    if p.etag.len() > ETAG_MAX {
        return Err(reject(OP_RESOLVE, "etag above 64 bytes"));
    }
    Ok(encode(&pb::LbReadPlan {
        plan: p.plan.0.clone(),
        generation: p.generation.as_bytes().to_vec(),
        version_seq: p.version_seq.get(),
        kind: kind_code(p.kind),
        logical_length: p.logical_length,
        etag: p.etag.clone(),
        release_state: release_state_code(p.release_state),
        pages: p.pages.iter().map(page_to_pb).collect(),
        placement_generation: p.placement_generation,
        ttl_ms: p.ttl_ms,
        confidence: u32::from(p.confidence),
        public_version: p.public_version.as_ref().map(Cbe::to_cbe_vec),
        last_modified_ms: p.last_modified_ms.get(),
        content_type: p.content_type.clone(),
        user_metadata: p
            .user_metadata
            .iter()
            .map(|e| pb::UserMetadataEntry {
                name: e.name.clone(),
                value: e.value.clone(),
            })
            .collect(),
        tags: p
            .tags
            .iter()
            .map(|t| pb::Tag {
                key: t.key.clone(),
                value: t.value.clone(),
            })
            .collect(),
        // S3.5 slice 3a: absent costs zero bytes, so an ordinary version's plan is byte-identical to before field 17
        lineage_ref: p
            .lineage_ref
            .map(|l| l.as_bytes().to_vec())
            .unwrap_or_default(),
        // S3.5 slice 3b-i: none for an ordinary version, so its plan stays byte-identical to before field 18
        lineage_sources: p
            .lineage_sources
            .iter()
            .map(|s| pb::LineageSource {
                bucket_id: s.bucket.as_bytes().to_vec(),
                key: s.key.clone(),
                version_id: s
                    .version_id
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                bucket_name: s.bucket_name.clone(),
                generation: s.generation.as_bytes().to_vec(),
            })
            .collect(),
    }))
}

/// One `LineageSource` from the wire (S3.5 slice 3b-i): a non-zero 16-byte bucket, a key and a bucket name in shape
/// ([`LineageSource::check_shape`], run with the plan's), and a version ID that is empty (the current version) or the
/// canonical SEAM-02 text of a public version ID, never read leniently. (S4.7 task 3, the lineage pin) The generation
/// is required: a missing, wrong-length or zero one is refused, never read as "any version".
fn lineage_source_from_pb(s: pb::LineageSource) -> Result<LineageSource, ShapeReject> {
    Ok(LineageSource {
        bucket: id(
            &s.bucket_id,
            BucketId::from_bytes,
            OP_RESOLVE,
            "a lineage source's bucket_id is not a 16-byte non-zero id",
        )?,
        bucket_name: s.bucket_name,
        key: s.key,
        version_id: if s.version_id.is_empty() {
            None
        } else {
            Some(
                s.version_id
                    .parse::<PublicVersionId>()
                    .map_err(|_| reject(OP_RESOLVE, "a lineage source's version_id"))?,
            )
        },
        generation: id(
            &s.generation,
            InternalGenerationId::from_bytes,
            OP_RESOLVE,
            "a lineage source's generation is not a 16-byte non-zero id",
        )?,
    })
}

/// Decodes an `LbReadPlan` and checks its §3.16 shape against the request's `window_pages`.
///
/// # Errors
/// [`ShapeReject`] for any wire, field or shape violation.
pub fn decode_lb_read_plan(bytes: &[u8], window_pages: u16) -> Result<LbReadPlan, ShapeReject> {
    let w: pb::LbReadPlan = wire(bytes, OP_RESOLVE)?;
    // SEAM-03 INV-MD-34: the page bound holds before any page is decoded
    if w.pages.len() > usize::from(window_pages) {
        return Err(reject(OP_RESOLVE, "more pages than the window"));
    }
    if w.etag.len() > ETAG_MAX {
        return Err(reject(OP_RESOLVE, "etag above 64 bytes"));
    }
    // SEAM-03 INV-MD-34: every name is at least one byte (R3, 0.22), so more than 2,048 entries is outside the shape
    // before any entry is converted
    if w.user_metadata.len() > USER_METADATA_MAX {
        return Err(reject(OP_RESOLVE, "more than 2,048 user-metadata entries"));
    }
    // SEAM-07 INV-S3-11: at most 10 tags before any is converted
    if w.tags.len() > crate::records::object_tags::MAX_TAGS {
        return Err(reject(OP_RESOLVE, "more than 10 tags"));
    }
    // SEAM-16 INV-EXT-27: S3.5 slice 3b-i, the 64-source bound holds before any source is converted
    if w.lineage_sources.len() > LINEAGE_SOURCES_MAX {
        return Err(reject(OP_RESOLVE, "more than 64 lineage sources"));
    }
    let p = LbReadPlan {
        plan: ReadPlanToken(w.plan),
        generation: id(
            &w.generation,
            InternalGenerationId::from_bytes,
            OP_RESOLVE,
            "generation is not a 16-byte non-zero id",
        )?,
        version_seq: VersionSeq::new(w.version_seq)
            .ok_or_else(|| reject(OP_RESOLVE, "version_seq is 0"))?,
        kind: kind_from_code(w.kind)?,
        logical_length: w.logical_length,
        etag: w.etag,
        release_state: release_state_from_code(w.release_state)
            .map_err(|_| reject(OP_RESOLVE, "release_state unspecified or unknown"))?,
        pages: w.pages.iter().map(page_from_pb).collect::<Result<_, _>>()?,
        placement_generation: w.placement_generation,
        ttl_ms: w.ttl_ms,
        confidence: u8::try_from(w.confidence)
            .map_err(|_| reject(OP_RESOLVE, "confidence above 100"))?,
        public_version: w
            .public_version
            .as_deref()
            .map(|b| {
                cbe::<PublicVersionId>(b, OP_RESOLVE, "public_version is not a PublicVersionId")
            })
            .transpose()?,
        // SEAM-03 INV-MD-38: last-modified is required for both kinds; 0 is refused, never read as "unknown"
        last_modified_ms: NonZeroU64::new(w.last_modified_ms)
            .ok_or_else(|| reject(OP_RESOLVE, "last_modified_ms is 0"))?,
        content_type: w.content_type,
        user_metadata: w
            .user_metadata
            .into_iter()
            .map(|e| UserMetadataEntry {
                name: e.name,
                value: e.value,
            })
            .collect(),
        tags: w
            .tags
            .into_iter()
            .map(|t| TagEntry {
                key: t.key,
                value: t.value,
            })
            .collect(),
        // SEAM-03 INV-MD-38: S3.5 slice 3a, empty is an ordinary version; anything else is exactly one 16-byte non-zero
        // DerivedArtifactId, never truncated, padded or read as absent
        lineage_ref: if w.lineage_ref.is_empty() {
            None
        } else {
            Some(id(
                &w.lineage_ref,
                DerivedArtifactId::from_bytes,
                OP_RESOLVE,
                "lineage_ref is not a 16-byte non-zero id",
            )?)
        },
        lineage_sources: w
            .lineage_sources
            .into_iter()
            .map(lineage_source_from_pb)
            .collect::<Result<_, _>>()?,
    };
    p.check_shape(window_pages)?;
    Ok(p)
}
