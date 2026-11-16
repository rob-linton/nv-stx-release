//! The normalized operation model (SEAM-07 §3.9; wire form §3.9.1, 0.3): what CP-021 submits to the kernel after
//! verification. It carries evidence and parsed arguments, never trusted authority: the kernel derives the
//! `RequestContext` from the capability and the session (MVP §4 L333; INV-S3-01).
//!
//! **S2b-2 subset (D36, 0.3).** `PutObject` (single shot) and `GetObject` (whole or one range) of one resolved
//! generation. Every other operation, argument and field is refused explicitly on the wire (INV-S3-22) and arrives
//! append-only behind a SEAM-08 feature bit or a required capability (§3.9.1 "Forward compatibility").

use core::num::NonZeroU64;

use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::{CredentialId, EndpointId, NamespaceId, PrincipalId, RequestId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{ArtifactDigest, PublicVersionSelector};

/// The SEAM-07 §3.9 operation codes (`u16`, append-only within `0x0001`-`0x7FFF`; INV-S3-43).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum S3OperationId {
    /// 1
    ListBuckets,
    /// 2
    CreateBucket,
    /// 3
    DeleteBucket,
    /// 4
    HeadBucket,
    /// 5
    GetBucketLocation,
    /// 6
    GetBucketVersioning,
    /// 7
    PutBucketVersioning,
    /// 8 (WP-D0-17 PR-2): `PUT /{b}?policy`, the SEAM-14 §3.13 document.
    PutBucketPolicy,
    /// 9 (WP-D0-17 PR-2): `GET /{b}?policy`.
    GetBucketPolicy,
    /// 13 (WP-D0-17 PR-2): `DELETE /{b}?policy`.
    DeleteBucketPolicy,
    /// 10
    ListObjectsV2,
    /// 11
    ListObjects,
    /// 12
    ListObjectVersions,
    /// 20
    PutObject,
    /// 21
    GetObject,
    /// 22
    HeadObject,
    /// 23
    DeleteObject,
    /// 24
    DeleteObjects,
    /// 25
    CopyObject,
    /// 26
    GetObjectTagging,
    /// 27
    PutObjectTagging,
    /// 28
    DeleteObjectTagging,
    /// 30
    CreateMultipartUpload,
    /// 31
    UploadPart,
    /// 32
    UploadPartCopy,
    /// 33
    CompleteMultipartUpload,
    /// 34
    AbortMultipartUpload,
    /// 35
    ListParts,
    /// 36
    ListMultipartUploads,
    /// 40
    PutObjectLockConfiguration,
    /// 41
    GetObjectLockConfiguration,
    /// 42
    PutObjectRetention,
    /// 43
    GetObjectRetention,
    /// 44
    PutObjectLegalHold,
    /// 45
    GetObjectLegalHold,
    /// 50
    PutBucketLifecycleConfiguration,
    /// 51
    GetBucketLifecycleConfiguration,
    /// 52
    DeleteBucketLifecycle,
    /// 53
    PutBucketNotificationConfiguration,
    /// 54
    GetBucketNotificationConfiguration,
    /// 55 (S1.14 task 3, pilot allocation): `POST /?x-nv-stx-principals`, an nv-stx extension of the S3 surface that
    /// creates a principal in the endpoint's namespace with its first S3 credential, for the namespace owner only. The
    /// SEAM-07 §3.8/§3.9 rows are owed in lane nv-stx's docs PR.
    CreateTenantPrincipal,
    /// 56 (WP-D2-05 task 2 PR-2, pilot allocation): `POST /{bucket}?x-nv-stx-destination-grants=<release digest>`, an
    /// nv-stx extension of the S3 surface: the bucket's owner grants one extension release the right to write derived
    /// output into the bucket (SEAM-14 §3.16). The SEAM-07 §3.8/§3.9 rows are owed in lane nv-stx's docs PR.
    CreateDestinationGrant,
    /// 57 (WP-D2-05 task 2 PR-2, pilot allocation): `DELETE /{bucket}?x-nv-stx-destination-grant=<grant ID>`, its
    /// revoke, likewise the bucket owner's alone.
    RevokeDestinationGrant,
    /// 58 (S4.6 writer locks, pilot allocation; 56 and 57 are lane nv-stx's DestinationGrant operations): `POST /{bucket}/{key}?x-nv-stx-lock-acquire`, an nv-stx extension of
    /// the S3 surface that acquires the key's writer lock (SEAM-06 §3.7, `nvstx:WriterLockAcquire`). The SEAM-07
    /// §3.8/§3.9 rows are owed in the docs PR.
    WriterLockAcquire,
    /// 59 (S4.6 writer locks, pilot): `POST /{bucket}/{key}?x-nv-stx-lock-heartbeat` with the lock token.
    WriterLockHeartbeat,
    /// 60 (S4.6 writer locks, pilot): `POST /{bucket}/{key}?x-nv-stx-lock-release` with the lock token.
    WriterLockRelease,
    /// 61 (S4.6 writer locks slice 3, pilot allocation): `POST /{bucket}/{key}?x-nv-stx-lock-reconcile` with the old
    /// lock token: the owner reactivates an orphaned lock (SEAM-06 §3.7, §3.11, `nvstx:WriterLockReconcile`).
    WriterLockReconcile,
    /// 62 (S4.6 writer locks slice 3, pilot allocation): `POST /{bucket}/{key}?x-nv-stx-lock-break` with the signed
    /// `x-nv-stx-lock-expected-counter` and `x-nv-stx-lock-reason`: the administrative break of an orphaned lock
    /// (SEAM-06 §3.7, §3.11, `nvstx:WriterLockBreak`).
    WriterLockBreak,
    /// 63 (SEAM-21 slice 1, pilot allocation): `GET /{bucket}?x-nv-stx-limits`, an nv-stx extension of the S3
    /// surface: the bucket's owner reads its SEAM-21 limits (every bucket-scope dimension, configured or default, with
    /// the document's ETag). The SEAM-07 §3.8/§3.9 rows are owed in lane nv-stx's docs PR.
    GetBucketLimits,
    /// 64 (SEAM-21 slice 1, pilot allocation): `PUT /{bucket}?x-nv-stx-limits`, its typed `set`/`unset` change under
    /// `If-Match`, likewise the bucket owner's alone.
    PutBucketLimits,
    /// 65 (S4.7, WP-D3-07 task 2, pilot allocation; 58-62 are the writer locks, 63-64 the bucket limits): `PUT
    /// /?x-nv-stx-identity-mapping=<subject>&x-nv-stx-sid=<S-1-...>`, an nv-stx extension of the S3 surface that maps one
    /// principal or group of the endpoint's namespace to a SID (SEAM-14 §3.14 SID realm), for the namespace owner only
    /// (`nvstx:PutIdentityMapping`). The SEAM-07 §3.8/§3.9 rows are owed in the docs PR.
    PutIdentityMapping,
    /// 66 (S4.7, pilot): `GET /?x-nv-stx-identity-mapping=<subject>`, that subject's mapping
    /// (`nvstx:GetIdentityMapping`).
    GetIdentityMapping,
    /// 67 (S4.7, pilot): `DELETE /?x-nv-stx-identity-mapping=<subject>`, its removal (`nvstx:DeleteIdentityMapping`).
    DeleteIdentityMapping,
    /// 68 (S4.7, pilot): `GET /?x-nv-stx-identity-mappings[&max-keys=N][&start-after=<subject>]`, the namespace's
    /// mappings in subject order (`nvstx:ListIdentityMappings`).
    ListIdentityMappings,
    /// 69 (S4.7, WP-D3-07, pilot allocation; 65-68 are the identity mappings): `PUT
    /// /{bucket}?x-nv-stx-folder-security=<exact prefix>` with the SEAM-14 0.23 canonical self-relative descriptor as
    /// the body, an nv-stx extension of the S3 surface that creates or replaces the bucket's FolderSecurity record of
    /// that exact prefix (SEAM-14 §3.14), for the namespace owner only (`nvstx:PutFolderSecurity`). The SEAM-07
    /// §3.8/§3.9 rows are owed in the docs PR.
    PutFolderSecurity,
    /// 70 (S4.7, pilot): `GET /{bucket}?x-nv-stx-folder-security=<exact prefix>`, the stored descriptor bytes and
    /// generations (`nvstx:GetFolderSecurity`).
    GetFolderSecurity,
    /// 71 (S4.7, pilot): `DELETE /{bucket}?x-nv-stx-folder-security=<exact prefix>`, its removal
    /// (`nvstx:DeleteFolderSecurity`).
    DeleteFolderSecurity,
}

const CODES: [(S3OperationId, u16); 57] = [
    (S3OperationId::ListBuckets, 1),
    (S3OperationId::CreateBucket, 2),
    (S3OperationId::DeleteBucket, 3),
    (S3OperationId::HeadBucket, 4),
    (S3OperationId::GetBucketLocation, 5),
    (S3OperationId::GetBucketVersioning, 6),
    (S3OperationId::PutBucketVersioning, 7),
    (S3OperationId::PutBucketPolicy, 8),
    (S3OperationId::GetBucketPolicy, 9),
    (S3OperationId::DeleteBucketPolicy, 13),
    (S3OperationId::ListObjectsV2, 10),
    (S3OperationId::ListObjects, 11),
    (S3OperationId::ListObjectVersions, 12),
    (S3OperationId::PutObject, 20),
    (S3OperationId::GetObject, 21),
    (S3OperationId::HeadObject, 22),
    (S3OperationId::DeleteObject, 23),
    (S3OperationId::DeleteObjects, 24),
    (S3OperationId::CopyObject, 25),
    (S3OperationId::GetObjectTagging, 26),
    (S3OperationId::PutObjectTagging, 27),
    (S3OperationId::DeleteObjectTagging, 28),
    (S3OperationId::CreateMultipartUpload, 30),
    (S3OperationId::UploadPart, 31),
    (S3OperationId::UploadPartCopy, 32),
    (S3OperationId::CompleteMultipartUpload, 33),
    (S3OperationId::AbortMultipartUpload, 34),
    (S3OperationId::ListParts, 35),
    (S3OperationId::ListMultipartUploads, 36),
    (S3OperationId::PutObjectLockConfiguration, 40),
    (S3OperationId::GetObjectLockConfiguration, 41),
    (S3OperationId::PutObjectRetention, 42),
    (S3OperationId::GetObjectRetention, 43),
    (S3OperationId::PutObjectLegalHold, 44),
    (S3OperationId::GetObjectLegalHold, 45),
    (S3OperationId::PutBucketLifecycleConfiguration, 50),
    (S3OperationId::GetBucketLifecycleConfiguration, 51),
    (S3OperationId::DeleteBucketLifecycle, 52),
    (S3OperationId::PutBucketNotificationConfiguration, 53),
    (S3OperationId::GetBucketNotificationConfiguration, 54),
    (S3OperationId::CreateTenantPrincipal, 55),
    (S3OperationId::CreateDestinationGrant, 56),
    (S3OperationId::RevokeDestinationGrant, 57),
    (S3OperationId::WriterLockAcquire, 58),
    (S3OperationId::WriterLockHeartbeat, 59),
    (S3OperationId::WriterLockRelease, 60),
    (S3OperationId::WriterLockReconcile, 61),
    (S3OperationId::WriterLockBreak, 62),
    (S3OperationId::GetBucketLimits, 63),
    (S3OperationId::PutBucketLimits, 64),
    (S3OperationId::PutIdentityMapping, 65),
    (S3OperationId::GetIdentityMapping, 66),
    (S3OperationId::DeleteIdentityMapping, 67),
    (S3OperationId::ListIdentityMappings, 68),
    (S3OperationId::PutFolderSecurity, 69),
    (S3OperationId::GetFolderSecurity, 70),
    (S3OperationId::DeleteFolderSecurity, 71),
];

impl S3OperationId {
    /// The §3.9 code.
    pub fn code(self) -> u16 {
        CODES
            .iter()
            .find_map(|(op, c)| (*op == self).then_some(*c))
            .unwrap_or(0)
    }

    /// The operation with §3.9 code `code`; `None` for 0 and every unregistered code.
    pub fn from_code(code: u64) -> Option<Self> {
        CODES
            .iter()
            .find_map(|(op, c)| (u64::from(*c) == code).then_some(*op))
    }
}

/// How the request was authenticated (§3.6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthForm {
    /// The `Authorization` header.
    Header,
    /// A presigned URL with its expiry (Unix milliseconds). S2b-2 does not produce it.
    Presigned {
        /// Expiry.
        expires_at_ms: u64,
    },
}

/// The payload mode SigV4 verified (§3.6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadMode {
    /// `x-amz-content-sha256` is the SHA-256 of the body.
    SignedSha256([u8; 32]),
    /// `UNSIGNED-PAYLOAD`.
    Unsigned,
    /// aws-chunked streaming.
    Streaming {
        /// Each chunk carries a signature.
        chunk_signed: bool,
        /// A trailer follows the last chunk.
        trailer: bool,
    },
}

/// Path- or virtual-hosted-style addressing (§3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    /// `https://host/bucket/key`.
    Path,
    /// `https://bucket.host/key`.
    Virtual,
}

/// The ingress transport facts (§3.6.5). TLS 1.3 only (0-RTT refused, INV-S3-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportFacts {
    /// Whether the TLS session was resumed.
    pub resumed: bool,
}

/// The client address: audit and pre-authentication budgets only, never authority (§3.6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceAddr {
    /// IPv4 and port.
    V4([u8; 4], u16),
    /// IPv6 and port.
    V6([u8; 16], u16),
}

/// What CP-021 verified about the request (§3.6.5). Evidence, never authority.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedRequestEvidence {
    /// The CP-021 package digest (SEAM-19 `ArtifactDigest`).
    pub adapter_digest: ArtifactDigest,
    /// The adapter's instance generation (SEAM-16).
    pub adapter_instance_generation: NonZeroU64,
    /// The endpoint the request arrived on.
    pub endpoint: EndpointId,
    /// Its generation.
    pub endpoint_generation: EndpointGeneration,
    /// The endpoint's tenant.
    pub tenant: TenantId,
    /// The endpoint's namespace.
    pub namespace: NamespaceId,
    /// The credential.
    pub credential: CredentialId,
    /// Its generation.
    pub credential_generation: CredentialGeneration,
    /// Its owner.
    pub principal: PrincipalId,
    /// Header or presigned.
    pub auth_form: AuthForm,
    /// The verified payload mode.
    pub payload: PayloadMode,
    /// The signed header names: lowercase, strictly ascending, including `host`.
    pub signed_headers: Vec<String>,
    /// The request time (Unix milliseconds).
    pub request_time_ms: u64,
    /// The TLS SNI host.
    pub sni_host: String,
    /// The `Host` / `:authority` value.
    pub authority: String,
    /// The addressing style.
    pub addressing: Addressing,
    /// The ingress transport.
    pub transport: TransportFacts,
    /// The client address.
    pub source: SourceAddr,
}

impl core::fmt::Debug for VerifiedRequestEvidence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-07 INV-S3-39: host names and the client address are customer data; only shapes are rendered
        f.debug_struct("VerifiedRequestEvidence")
            .field("endpoint", &self.endpoint)
            .field("credential", &self.credential)
            .field("auth_form", &self.auth_form)
            .field("signed_headers", &self.signed_headers.len())
            .finish_non_exhaustive()
    }
}

/// A single byte range (§3.9; one range only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeSpec {
    /// `bytes=first-last`, `first ≤ last`.
    FromTo(u64, u64),
    /// `bytes=first-`.
    From(u64),
    /// `bytes=-n`, `n ≥ 1`.
    Suffix(u64),
}

impl RangeSpec {
    /// The inclusive `(first, last)` bytes this range selects of an object of `length` bytes (§3.11 "Ranges"): a `last`
    /// past the end is clamped, a suffix longer than the object is the whole object, and `None` is unsatisfiable
    /// (`416 InvalidRange`): a first byte at or past the end, or any range of an empty object.
    pub fn resolve(self, length: u64) -> Option<(u64, u64)> {
        let end = length.checked_sub(1)?;
        match self {
            RangeSpec::FromTo(first, last) if first <= last && first <= end => {
                Some((first, last.min(end)))
            }
            RangeSpec::From(first) if first <= end => Some((first, end)),
            RangeSpec::Suffix(n) if n >= 1 => Some((length.saturating_sub(n), end)),
            _ => None,
        }
    }
}

/// PutObject arguments, S2b-2 subset (§3.9 `PutArgs`).
#[derive(Clone, PartialEq, Eq)]
pub struct PutArgs {
    /// The declared logical length.
    pub content_length: u64,
    /// `Content-MD5`.
    pub content_md5: Option<[u8; 16]>,
    /// `Content-Type`: printable ASCII, at most 256 bytes.
    pub content_type: Option<String>,
    /// `x-amz-meta-*`: names at most 128 bytes, names plus values at most 2,048 bytes (INV-S3-36).
    pub user_metadata: Vec<(String, String)>,
}

impl core::fmt::Debug for PutArgs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-07 INV-S3-39: metadata is customer data; lengths only
        f.debug_struct("PutArgs")
            .field("content_length", &self.content_length)
            .field("content_md5", &self.content_md5.is_some())
            .field("content_type", &self.content_type.as_ref().map(String::len))
            .field("user_metadata", &self.user_metadata.len())
            .finish()
    }
}

/// GetObject arguments, S2b-2 subset (§3.9 `GetArgs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetArgs {
    /// One range, or the whole object.
    pub range: Option<RangeSpec>,
}

/// Per-operation arguments (§3.9 `OperationArgs`, S2b-2 subset).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationArgs {
    /// PutObject.
    PutObject(PutArgs),
    /// GetObject.
    GetObject(GetArgs),
    /// DeleteObject of the current version (XO ruling R2): no arguments, no body.
    DeleteObject,
    /// HeadObject (§3.9 `HeadObject(GetArgs)`): answered by nv-stx-lb from the resolved version, never relayed, so it
    /// has no wire form (§3.9.1).
    HeadObject(GetArgs),
    /// CreateMultipartUpload (pilot multipart): no arguments, no body; the lb kernel draws the upload's ID and it travels
    /// in the SEAM-08 `UploadTarget`.
    CreateMultipartUpload,
    /// UploadPart (pilot multipart): the part number and the part's body; the upload's ID travels in the SEAM-08
    /// `PartTarget`.
    UploadPart(PartArgs),
    /// CompleteMultipartUpload (pilot multipart): no arguments and no relayed body; the lb reads the part list from the
    /// request body and it travels in the SEAM-08 `CompleteTarget`.
    CompleteMultipartUpload,
    /// AbortMultipartUpload (pilot multipart): no arguments, no body.
    AbortMultipartUpload,
}

/// UploadPart's arguments (pilot multipart).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartArgs {
    /// `partNumber`, 1..=10,000.
    pub part_number: u16,
    /// The part's declared logical length.
    pub content_length: u64,
    /// `Content-MD5`.
    pub content_md5: Option<[u8; 16]>,
}

impl OperationArgs {
    /// The operation these arguments belong to.
    pub fn op(&self) -> S3OperationId {
        match self {
            OperationArgs::PutObject(_) => S3OperationId::PutObject,
            OperationArgs::GetObject(_) => S3OperationId::GetObject,
            OperationArgs::DeleteObject => S3OperationId::DeleteObject,
            OperationArgs::HeadObject(_) => S3OperationId::HeadObject,
            OperationArgs::CreateMultipartUpload => S3OperationId::CreateMultipartUpload,
            OperationArgs::UploadPart(_) => S3OperationId::UploadPart,
            OperationArgs::CompleteMultipartUpload => S3OperationId::CompleteMultipartUpload,
            OperationArgs::AbortMultipartUpload => S3OperationId::AbortMultipartUpload,
        }
    }
}

/// The request body (§3.21, S2b-2 subset).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyPlan {
    /// No request body (GetObject).
    None,
    /// The body is relayed over the SEAM-09 payload channel; its declared length.
    Relay {
        /// Equals `PutArgs::content_length`.
        declared_length: u64,
    },
}

/// The normalized operation (§3.9), S2b-2 subset. The process-local `deadline` (tag 14) is not here: it never crosses
/// the wire, and the receiver attaches its own from `Envelope.budget_ms` (SEAM-08 §3.4).
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizedOperation {
    /// The operation (tag 2).
    pub op: S3OperationId,
    /// The request (tag 3).
    pub request_id: RequestId,
    /// What CP-021 verified (tag 4).
    pub evidence: VerifiedRequestEvidence,
    /// The bucket name as the request named it (tag 5); the kernel resolves it.
    pub bucket: String,
    /// The key, byte-exact (tag 6).
    pub key: ObjectKey,
    /// The version selector (tag 7).
    pub version: PublicVersionSelector,
    /// The arguments (tag 8); their operation equals `op`.
    pub args: OperationArgs,
    /// The body plan (tag 10).
    pub body: BodyPlan,
    /// SEAM-02 capability compact codes the receiver must support (tag 13).
    pub required_capabilities: Vec<u16>,
    /// The request's preconditions (tag 9, §3.11). Not on the v1 wire (`UnsupportedField`): whoever relays the
    /// operation evaluates them against the version it pinned, or hands them to the publication that checks them,
    /// and clears them first.
    pub conditions: Conditions,
}

/// The preconditions of a request (§3.9 `Conditions`, pilot subset: `If-Match` on GET and HEAD; `If-None-Match: *` on
/// PutObject and CompleteMultipartUpload).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conditions {
    /// `If-Match`; `None`: no precondition.
    pub if_match: Option<IfMatch>,
    /// `If-None-Match: *` on a PutObject or CompleteMultipartUpload (§3.11: create only if absent): the write publishes
    /// only when the key has no current object (a current delete marker is no object). Checked inside the publication
    /// transaction (SEAM-05 guard G3), never at the relay; nv-stx-lb carries it in SEAM-08 `PutTarget` and
    /// `CompleteTarget` field `if_none_match_any`.
    pub if_none_match_any: bool,
}

/// An `If-Match` value (RFC 9110 §13.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfMatch {
    /// `*`: any current version.
    Any,
    /// The entity tags listed, each without its quotes; a weak tag (`W/"…"`) is kept with its `W/` prefix and never
    /// matches (strong comparison).
    Tags(Vec<Vec<u8>>),
}

impl IfMatch {
    /// Whether the current version, whose stored ETag is `etag` (quoted or not), satisfies this precondition. The
    /// comparison is strong and byte-exact (RFC 9110 §8.8.3.2).
    pub fn matches(&self, etag: &[u8]) -> bool {
        let stored = unquote(etag);
        match self {
            IfMatch::Any => true,
            IfMatch::Tags(tags) => {
                !stored.starts_with(b"W/") && tags.iter().any(|t| t.as_slice() == stored)
            }
        }
    }
}

/// An entity tag without its surrounding quotes, if it has both.
fn unquote(t: &[u8]) -> &[u8] {
    t.strip_prefix(b"\"")
        .and_then(|t| t.strip_suffix(b"\""))
        .unwrap_or(t)
}

impl core::fmt::Debug for NormalizedOperation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-07 INV-S3-39: bucket names and keys are customer data (SEAM-18 INV-TEL-10); lengths only
        f.debug_struct("NormalizedOperation")
            .field("op", &self.op)
            .field("request_id", &self.request_id)
            .field("evidence", &self.evidence)
            .field("bucket_len", &self.bucket.len())
            .field("key_len", &self.key.len())
            // SEAM-07 INV-S3-39: no internal generation ID in a log, so a versioned selector shows only its kind
            .field(
                "version",
                &match self.version {
                    PublicVersionSelector::Current => "current",
                    PublicVersionSelector::Null => "null",
                    PublicVersionSelector::Id(_) => "versioned",
                },
            )
            .field("args", &self.args)
            .field("body", &self.body)
            .field("required_capabilities", &self.required_capabilities)
            .field("if_match", &self.conditions.if_match.is_some())
            .finish()
    }
}
