//! The protocol-adapter contract (SEAM-07 §3.9 "Protocol adapter", 0.6). `ProtocolAdapter` is the [ARCH] contract
//! family (MVP §20 L1492); its shape here is [PROPOSED].
//!
//! - [`ProtocolAdapter`] identifies the adapter. [`S3ProtocolAdapter`] is its S3 binding. nv-stx-lb holds the
//!   statically linked CP-021 (the concrete `Cp021Adapter` since SEAM-07 0.7); the trait stays object safe. The
//!   methods are lifetime-generic instead of the sketch's associated types, because a parsed request that borrows the
//!   head would need a generic associated type, which is not dyn-compatible.
//! - The adapter's own [`ProtocolAdapter::adapter_digest`] is reporting, not enforcement. What makes the adapter the
//!   configured trusted module is the static link (SEAM-16, "Static in nv-stx-lb"). The kernel compares the evidence's
//!   `adapter_digest` with its own configured value, never with the adapter's claim.
//! - The lb drives one request in this order: `parse_head`, `precheck_time`, its grant lookup (`SigningKeyProvider`),
//!   `verify`, `normalize`, `body_validator`; `render_error` at any failure. `parse_head` and `precheck_time` take no
//!   key provider, so every check they make runs before any lookup by the shape of the signatures.

use core::num::NonZeroU64;

use nv_stx_errors::map::s3::S3Resource;
use nv_stx_errors::{ErrorCode, NvStxError};
use nv_stx_locks::time::QualifiedNow;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{RequestId, UploadId};
use nv_stx_types::name::ObjectKey;

use crate::op::{
    Addressing, NormalizedOperation, PayloadMode, S3OperationId, SourceAddr, TransportFacts,
    VerifiedRequestEvidence,
};
use crate::sigv4::{AccessKeyId, EndpointBindingRef, SigV4Date, SigningKeyProvider, SigningRegion};

/// The protocol-adapter family (MVP §20 L1492): what every protocol adapter reports about itself.
pub trait ProtocolAdapter: Send + Sync {
    /// The digest of the artifact the adapter is built into (SEAM-19 `ArtifactDigest` of the lb's build record),
    /// given at construction. Reporting only: the kernel compares the evidence with its configured value.
    fn adapter_digest(&self) -> ArtifactDigest;
    /// The adapter's instance generation (SEAM-16).
    fn instance_generation(&self) -> NonZeroU64;
}

/// The S3 binding of [`ProtocolAdapter`]. CP-021 implements it; nv-stx-lb calls it in process.
pub trait S3ProtocolAdapter: ProtocolAdapter {
    /// Parse a complete request head (the lb has already bounded it by its `HEAD_MAX`) and run, in order, before any
    /// lookup: `Host` equals SNI (else `421`); the endpoint state (`Suspended` `403`, `Pending`/`Retired` `421`); the
    /// `Authorization` refusals (presigned, unsupported form or payload mode, anonymous, malformed, unsigned
    /// `x-nv-stx-*`); the credential scope against the endpoint (service `s3`, region, the `x-amz-date` day); the
    /// addressing style; the operation classification (anything not served is `501`).
    ///
    /// # Errors
    /// [`S3Error`] carrying the registered code of the first failed check.
    fn parse_head<'a>(
        &self,
        conn: &ConnectionContext<'_>,
        head: &'a [u8],
    ) -> Result<ParsedRequest<'a>, S3Error>;

    /// The ±15 min skew bound on both sides of the qualified interval (§3.6.3), so a skewed request is refused before
    /// the lb's grant lookup. `verify` checks it again.
    ///
    /// # Errors
    /// `S3_REQUEST_TIME_SKEWED`, or `S3_AUTH_HEADER_MALFORMED` for a missing or malformed `x-amz-date`.
    fn precheck_time(&self, req: &ParsedRequest<'_>, now: &QualifiedNow) -> Result<(), S3Error>;

    /// Verify the header signature over the original bytes with the key the provider grants for the request's scope
    /// (§3.6.2-§3.6.4). The lb has fetched the grant into its cache, so `keys` answers synchronously.
    ///
    /// # Errors
    /// [`S3Error`]: the provider's registered code, or the SigV4 refusal.
    fn verify(
        &self,
        req: &ParsedRequest<'_>,
        conn: &ConnectionContext<'_>,
        keys: &dyn SigningKeyProvider,
        now: &QualifiedNow,
    ) -> Result<VerifiedRequestEvidence, S3Error>;

    /// The normalized operation of a request with no control body (§3.9). Operations that need a control body arrive
    /// through [`S3ProtocolAdapter::normalize_control`].
    ///
    /// # Errors
    /// [`S3Error`]: `501` for an operation, header or mode not served, `400`-class for bad arguments.
    fn normalize(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
    ) -> Result<NormalizedOperation, S3Error>;

    /// The stateful validator of the request body. It fetches the grant again and refuses, fail closed, when its
    /// credential or generation differs from the evidence's.
    ///
    /// # Errors
    /// [`S3Error`]: the provider's code, `S3_SIGNATURE_MISMATCH` for a changed grant, `411` for an unframed body.
    fn body_validator(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        keys: &dyn SigningKeyProvider,
    ) -> Result<Box<dyn BodyValidator>, S3Error>;

    /// Rule (SEAM-08 §3.14 rule 14, feature bit 18 `permit.crc32c`): [`S3ProtocolAdapter::body_validator`] for a
    /// PutObject whose permit carries digest alg 2. The validator checks everything `body_validator`'s does, and takes
    /// a running CRC-32C of the decoded bytes in place of their SHA-256, only for `UNSIGNED-PAYLOAD` and
    /// `STREAMING-UNSIGNED-PAYLOAD-TRAILER` with no SHA-256 checksum. For every other payload mode it refuses
    /// (`ERR_INTERNAL`): the caller asks for it only for an eligible request, so a refusal is a caller bug, never a
    /// silent SHA-256. The default refuses for every request.
    ///
    /// # Errors
    /// As `body_validator`; `ERR_INTERNAL` for a payload mode that is not eligible, or an adapter without it.
    fn body_validator_crc32c(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        keys: &dyn SigningKeyProvider,
    ) -> Result<Box<dyn BodyValidator>, S3Error> {
        let _ = (req, ev, keys);
        Err(S3Error::code(nv_stx_errors::err::ERR_INTERNAL))
    }

    /// The normalized operation of a request with a control body (the bounded XML envelope, §3.3). No operation of
    /// this version takes one, so the default answers `501`; an operation that needs one overrides it, additively.
    ///
    /// # Errors
    /// `S3_OPERATION_UNSUPPORTED` (`501 NotImplemented`) unless overridden.
    fn normalize_control(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        control: &[u8],
    ) -> Result<NormalizedOperation, S3Error> {
        let _ = (req, ev, control);
        // SEAM-07 INV-S3-22: an operation outside the manifest is an explicit 501, never a silent success
        Err(S3Error::code(nv_stx_errors::s3::S3_OPERATION_UNSUPPORTED))
    }

    /// The §3.22 error response for `err`: the S3 code, status and `Retry-After` rule from SEAM-20 §3.20, the
    /// registered message template, `x-amz-request-id` equal to `<RequestId>`; no body for HEAD.
    fn render_error(
        &self,
        err: &S3Error,
        target: ErrorTarget,
        request_id: &RequestId,
    ) -> S3Response;

    /// The success response of a served operation (pilot, goal 1): one [`SuccessOutcome`] arm per operation, each with
    /// `x-amz-request-id` equal to `<RequestId>` (INV-S3-40). A new operation adds an arm.
    fn render_success(&self, outcome: SuccessOutcome<'_>, request_id: &RequestId) -> S3Response;
}

/// A satisfied byte range as `Content-Range` carries it (RFC 9110 §14.4): `first..=last` of an object of `total`
/// bytes, so `first <= last < total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentRange {
    /// The first byte served.
    pub first: u64,
    /// The last byte served (inclusive).
    pub last: u64,
    /// The object's length.
    pub total: u64,
}

impl ContentRange {
    /// The number of bytes the range holds, or `None` when it is not `first <= last < total`.
    pub fn byte_count(&self) -> Option<u64> {
        (self.first <= self.last && self.last < self.total)
            .then(|| self.last.checked_sub(self.first)?.checked_add(1))
            .flatten()
    }
}

/// A completed multipart object's ETag, quoted as S3 renders it: the lower-case hex of the MD5 over the parts' binary
/// MD5s in part order, a `-`, and the part count (`"<32 hex>-<N>"`). The digest is computed by whoever holds the
/// part MD5s (the storage completion); this only spells it.
pub fn multipart_etag(md5_of_part_md5s: [u8; 16], parts: u16) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(42);
    s.push('"');
    for b in md5_of_part_md5s {
        let _ = write!(s, "{b:02x}");
    }
    let _ = write!(s, "-{parts}\"");
    s
}

/// What one committed CreateTenantPrincipal hands its caller (S1.14 task 3): the principal's canonical SEAM-02 text, the
/// access key ID and the secret's text form (RFC 4648 base64 of the 30 secret bytes). The secret is held zeroizing and
/// `Debug` shows neither it nor the access key ID, so neither reaches a log through this type.
pub struct CreatedPrincipalCredential {
    principal: String,
    access_key_id: String,
    secret: zeroize::Zeroizing<String>,
}

impl CreatedPrincipalCredential {
    /// The three values, as storage returned them and the lb rendered them to text.
    pub fn new(
        principal: String,
        access_key_id: String,
        secret: zeroize::Zeroizing<String>,
    ) -> Self {
        Self {
            principal,
            access_key_id,
            secret,
        }
    }

    /// The principal's canonical SEAM-02 text (`pr_` and 26 base32 characters).
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// The access key ID (`NX` and 18 base32 characters).
    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    /// The secret's text form; rendered only into the one 2xx body.
    pub fn secret(&self) -> &str {
        &self.secret
    }
}

impl core::fmt::Debug for CreatedPrincipalCredential {
    // SEAM-07 INV-S3-39: the secret (and its access key ID) never reach Debug output, so never a log
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CreatedPrincipalCredential")
            .field("principal", &self.principal)
            .field("access_key_id", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// (S4.7, WP-D3-07 task 2) The subject of a namespace identity mapping (SEAM-14 §3.14): a principal or a group of the
/// endpoint's namespace. Its text form on the wire is `principal:<PrincipalId text>` or `group:<GroupId text>`, the
/// SEAM-02 canonical text after a fixed kind prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentitySubject {
    /// A principal.
    Principal(nv_stx_types::id::PrincipalId),
    /// A group.
    Group(nv_stx_types::id::GroupId),
}

impl IdentitySubject {
    /// The kind prefix of a principal subject's text.
    pub const PRINCIPAL_PREFIX: &'static str = "principal:";
    /// The kind prefix of a group subject's text.
    pub const GROUP_PREFIX: &'static str = "group:";

    /// The subject's text form: the kind prefix and the ID's canonical SEAM-02 text.
    pub fn to_text(&self) -> String {
        match self {
            Self::Principal(p) => format!("{}{}", Self::PRINCIPAL_PREFIX, p.to_text()),
            Self::Group(g) => format!("{}{}", Self::GROUP_PREFIX, g.to_text()),
        }
    }

    /// The subject a text form names; `None` for anything but a kind prefix and the canonical text of that kind's ID
    /// (another kind's prefix, an upper-case or padded ID, and an all-zero ID included).
    pub fn parse_text(text: &str) -> Option<Self> {
        if let Some(id) = text.strip_prefix(Self::PRINCIPAL_PREFIX) {
            return nv_stx_types::id::PrincipalId::parse_text(id)
                .ok()
                .map(Self::Principal);
        }
        let id = text.strip_prefix(Self::GROUP_PREFIX)?;
        nv_stx_types::id::GroupId::parse_text(id)
            .ok()
            .map(Self::Group)
    }

    /// The subject's 16 ID bytes.
    pub fn id_bytes(&self) -> [u8; 16] {
        match self {
            Self::Principal(p) => *p.as_bytes(),
            Self::Group(g) => *g.as_bytes(),
        }
    }
}

/// (S4.7, WP-D3-07 task 2) One namespace identity mapping as a client sees it: the subject, the SID's `S-1-...` text
/// (the lb renders it from the stored MS-DTYP form), its validity, the administrator who wrote it and its generation.
/// Subjects and SIDs are tenant data: `Debug` shows the subject's kind and the SID's length only.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityMappingView {
    /// The mapped principal or group.
    pub subject: IdentitySubject,
    /// The SID's text form, `S-1-` and its authority and sub-authorities.
    pub sid: String,
    /// The start of validity, Unix milliseconds.
    pub valid_from_ms: u64,
    /// The end of validity, Unix milliseconds; 0 = no end.
    pub valid_until_ms: u64,
    /// The principal who wrote the mapping.
    pub admin: nv_stx_types::id::PrincipalId,
    /// 1 on create, +1 on every change.
    pub generation: u64,
}

impl core::fmt::Debug for IdentityMappingView {
    // SEAM-18 INV-TEL-10: subjects and SIDs are tenant data; only the kind and the SID's length show
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match self.subject {
            IdentitySubject::Principal(_) => "principal",
            IdentitySubject::Group(_) => "group",
        };
        f.debug_struct("IdentityMappingView")
            .field("subject_kind", &kind)
            .field("sid_len", &self.sid.len())
            .field("valid_from_ms", &self.valid_from_ms)
            .field("valid_until_ms", &self.valid_until_ms)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// (S4.7, WP-D3-07) A stored canonical security descriptor as an answer carries it. Its SIDs are tenant data: `Debug`
/// shows the length only (SEAM-18 INV-TEL-10).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DescriptorBytes<'a>(pub &'a [u8]);

impl core::fmt::Debug for DescriptorBytes<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DescriptorBytes(<len={}>)", self.0.len())
    }
}

/// What one committed writer-lock operation hands its caller (S4.6, SEAM-06 §3.13's response fields): the lock's
/// state, fencing counter, namespace epoch and heartbeat sequence, and, on acquire and reconcile only, the token's
/// 280-character text form. The token is held zeroizing and `Debug` never shows it (SEAM-06 INV-LK-40).
pub struct WriterLockGranted {
    state: &'static str,
    fencing_counter: u64,
    namespace_epoch: u64,
    heartbeat_seq: u64,
    token: Option<zeroize::Zeroizing<String>>,
}

impl WriterLockGranted {
    /// The values as storage returned them; `state` is `"active"` or `"released"`.
    pub fn new(
        state: &'static str,
        fencing_counter: u64,
        namespace_epoch: u64,
        heartbeat_seq: u64,
        token: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        Self {
            state,
            fencing_counter,
            namespace_epoch,
            heartbeat_seq,
            token,
        }
    }

    /// `"active"` or `"released"`.
    pub fn state(&self) -> &'static str {
        self.state
    }

    /// The lock's fencing counter.
    pub fn fencing_counter(&self) -> u64 {
        self.fencing_counter
    }

    /// The namespace epoch the lock was acquired under.
    pub fn namespace_epoch(&self) -> u64 {
        self.namespace_epoch
    }

    /// The accepted heartbeats so far.
    pub fn heartbeat_seq(&self) -> u64 {
        self.heartbeat_seq
    }

    /// The token's text form (acquire only); rendered only into the one 2xx body.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref().map(String::as_str)
    }
}

impl core::fmt::Debug for WriterLockGranted {
    // SEAM-06 INV-LK-40: a lock token never reaches Debug output, so never a log
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLockGranted")
            .field("state", &self.state)
            .field("fencing_counter", &self.fencing_counter)
            .field("namespace_epoch", &self.namespace_epoch)
            .field("heartbeat_seq", &self.heartbeat_seq)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What a served operation answers on the wire (§3.9 `OperationOutcome`, the parts a client sees), one arm per
/// operation. Exhaustive on purpose: an added arm must be rendered by every adapter in the same change, never by a
/// fallback.
#[derive(Debug)]
pub enum SuccessOutcome<'a> {
    /// `ListBuckets` (§3.8 row 1): `200` with the `ListAllMyBucketsResult` document CP-021 built and checked before
    /// this call (`bucket::list_buckets_document`), so this arm only frames it.
    ListBuckets {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `CreateBucket` (§3.8 row 2): `200` with `Location: /{bucket}`.
    CreateBucket {
        /// The created bucket's name, as the request named it.
        bucket: &'a [u8],
    },
    /// `DeleteBucket` (§3.8 row 3): `204` with no body.
    DeleteBucket,
    /// `CreateTenantPrincipal` (S1.14 task 3, operation 55; pilot, SEAM-07 text owed in nv-stx's docs PR): `200` with
    /// the `CreateTenantPrincipalResult` document naming the new principal, its access key ID and its secret, and
    /// `Cache-Control: no-store`. The only response that ever carries the secret.
    CreateTenantPrincipal {
        /// The new principal and its first credential.
        created: &'a CreatedPrincipalCredential,
    },
    /// The five S4.6 writer-lock operations (58-62; pilot, SEAM-07 text owed in the docs PR): `200` with the
    /// `WriterLockResult` document and `Cache-Control: no-store`. Only acquire's and reconcile's carry the lock token.
    WriterLock {
        /// The lock's state after the operation.
        result: &'a WriterLockGranted,
    },
    /// `PutBucketPolicy` (WP-D0-17 PR-2): `204` with no body.
    PutBucketPolicy,
    /// `PutBucketVersioning` (S4.6 slice 1): `200` with no body, as S3 answers. Only after the version-lifecycle
    /// provider admitted the change and storage committed it.
    PutBucketVersioning,
    /// `CreateDestinationGrant` (WP-D2-05 task 2 PR-2, operation 56; pilot, SEAM-07 text owed in nv-stx's docs PR):
    /// `200` with the `CreateDestinationGrantResult` document naming the storage-minted grant. Only after storage
    /// committed the grant.
    CreateDestinationGrant {
        /// The grant's canonical SEAM-02 text (`gt_` and 26 base32 characters).
        grant_id: &'a str,
    },
    /// `RevokeDestinationGrant` (WP-D2-05 task 2 PR-2, operation 57): `204` with no body, also for a grant already
    /// revoked.
    RevokeDestinationGrant,
    /// `GetBucketLimits` (SEAM-21 slice 1, operation 63; pilot, SEAM-07 text owed in nv-stx's docs PR): `200` with the
    /// SEAM-21 limits view storage rendered, `application/json`, and the document's `ETag` (`"lim-<generation>"`).
    GetBucketLimits {
        /// The JSON view, rendered verbatim.
        document: Vec<u8>,
        /// The limits document's generation (0: none).
        generation: u64,
    },
    /// `PutBucketLimits` (SEAM-21 slice 1, operation 64): `200` with no body and the new document's `ETag`. Only after
    /// storage committed the change.
    PutBucketLimits {
        /// The new generation.
        generation: u64,
    },
    /// `PutIdentityMapping` and `GetIdentityMapping` (S4.7, operations 65 and 66; pilot, SEAM-07 text owed in the docs
    /// PR): `200` with the `IdentityMapping` document of the stored mapping and `Cache-Control: no-store`. A put only
    /// after storage committed it (or found it already stored).
    IdentityMapping {
        /// The stored mapping.
        mapping: &'a IdentityMappingView,
    },
    /// `DeleteIdentityMapping` (S4.7, operation 67): `204` with no body, once the removal committed.
    DeleteIdentityMapping,
    /// `ListIdentityMappings` (S4.7, operation 68): `200` with the `ListIdentityMappingsResult` document, the page in
    /// subject order, and `Cache-Control: no-store`.
    ListIdentityMappings {
        /// The page, at most `max_keys` mappings.
        mappings: &'a [IdentityMappingView],
        /// The page size the request asked for (1..=256).
        max_keys: u16,
        /// The subject the request listed after, if any.
        start_after: Option<&'a IdentitySubject>,
        /// More mappings may follow the page's last subject.
        truncated: bool,
    },
    /// `PutFolderSecurity` and `GetFolderSecurity` (S4.7, WP-D3-07, operations 69 and 70; pilot, SEAM-07 text owed in
    /// the docs PR): `200` with `x-nv-stx-descriptor-generation`, `x-nv-stx-guard-generation` and `Cache-Control:
    /// no-store`. A put answers with no body, only after storage committed it (or found the same bytes stored); a get
    /// with the stored canonical descriptor bytes as `application/octet-stream`.
    FolderSecurity {
        /// The stored canonical descriptor bytes (a get's body); `None` for a put.
        descriptor: Option<DescriptorBytes<'a>>,
        /// The descriptor record's generation, >= 1.
        descriptor_generation: u64,
        /// The folder record's guard generation, >= 1.
        guard_generation: u64,
    },
    /// `DeleteFolderSecurity` (S4.7, operation 71): `204` with no body, once the removal committed.
    DeleteFolderSecurity,
    /// `GetBucketPolicy` (WP-D0-17 PR-2): `200` with the stored SEAM-14 §3.13 document, `application/json`.
    GetBucketPolicy {
        /// The stored document, rendered verbatim.
        document: Vec<u8>,
    },
    /// `DeleteBucketPolicy` (WP-D0-17 PR-2): `204` with no body.
    DeleteBucketPolicy,
    /// `DeleteObjects` (§3.14): `200` with the `DeleteResult` document CP-021 built from the per-key outcomes
    /// (`delete::delete_result_document`), so this arm only frames it.
    DeleteObjects {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `PutObject`: `200` with the ETag as storage stored it (already quoted) and, for a versioned bucket, the version
    /// ID.
    PutObject {
        /// The stored ETag bytes, rendered verbatim.
        etag: &'a [u8],
        /// The public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
    },
    /// `GetObject`: `200` with the version's headers and its bytes, or `206 Partial Content` with `Content-Range` for
    /// a satisfiable range (§3.11).
    GetObject {
        /// The stored ETag bytes, rendered verbatim.
        etag: &'a [u8],
        /// The stored `Content-Type`; empty: none rendered.
        content_type: &'a [u8],
        /// The version's last-modified time, Unix milliseconds.
        last_modified_ms: u64,
        /// The public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
        /// The range served: `None` for the whole object (`200`), `Some` for `206`; the body is then exactly it.
        range: Option<ContentRange>,
        /// The stored user metadata, `(name, value)` with the name as stored (no `x-amz-meta-` prefix).
        user_metadata: &'a [(&'a [u8], &'a [u8])],
        /// The version's stored tag count (S4.6); above 0 it is rendered as `x-amz-tagging-count`.
        tag_count: u32,
        /// The object's bytes, or the range's.
        body: Vec<u8>,
    },
    /// `HeadObject`: `200` with the version's headers and no body; `Content-Length` is the object's length.
    HeadObject {
        /// The stored ETag bytes, rendered verbatim.
        etag: &'a [u8],
        /// The stored `Content-Type`; empty: none rendered.
        content_type: &'a [u8],
        /// The version's last-modified time, Unix milliseconds.
        last_modified_ms: u64,
        /// The public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
        /// The stored user metadata, `(name, value)` with the name as stored (no `x-amz-meta-` prefix).
        user_metadata: &'a [(&'a [u8], &'a [u8])],
        /// The version's stored tag count (S4.6); above 0 it is rendered as `x-amz-tagging-count`.
        tag_count: u32,
        /// The object's logical length in bytes.
        content_length: u64,
    },
    /// `GetObjectTagging` (S4.6, pilot): `200` with a `Tagging` document holding the resolved version's stored tag set
    /// (empty for an untagged version). A PutObject stores its `x-amz-tagging`; a COPY carries the source's set.
    GetObjectTagging {
        /// The public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
        /// The stored tags, `(key, value)`, in stored (ascending key) order.
        tags: &'a [(&'a [u8], &'a [u8])],
    },
    /// `PutObjectTagging` (S4.6 tagging slice 2): `200` with no body, once the current version's new tag set is
    /// committed.
    PutObjectTagging {
        /// The public version ID of the version tagged; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
    },
    /// `DeleteObjectTagging` (S4.6 tagging slice 2): `204` with no body, once the current version's tag set is removed
    /// (also when it had none).
    DeleteObjectTagging {
        /// The public version ID of the version untagged; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
    },
    /// `PutObjectLegalHold` (S4.6 Object Lock slice 1): `200` with no body, once the version's hold is committed.
    PutObjectLegalHold,
    /// `GetObjectLegalHold` (S4.6 Object Lock slice 1): `200` with a `LegalHold` document whose `Status` is `ON` or
    /// `OFF` (a version that never had a hold is `OFF`).
    GetObjectLegalHold {
        /// The hold is `ON`.
        on: bool,
    },
    /// `PutObjectRetention` (S4.6 Object Lock slice 2): `200` with no body, once the version's retention is committed.
    PutObjectRetention,
    /// `GetObjectRetention` (S4.6 Object Lock slice 2): `200` with the version's `Retention` document. A version with
    /// no retention is the handler's refusal, never this outcome.
    GetObjectRetention {
        /// COMPLIANCE (else GOVERNANCE).
        compliance: bool,
        /// The RetainUntilDate, Unix milliseconds (at or after the epoch).
        retain_until_ms: i64,
    },
    /// `PutObjectLockConfiguration` (§3.8 row 7, S4.6 Object Lock slice 2): `200` with no body, as S3 answers, once
    /// the version-lifecycle provider admitted the configuration and storage committed it.
    PutObjectLockConfiguration,
    /// `GetObjectLockConfiguration` (§3.8 row 7, S4.6 Object Lock slice 2): `200` with the `ObjectLockConfiguration`
    /// document CP-021 built from the stored configuration (`bucket::render_object_lock_configuration`), so this arm
    /// only frames it, `application/xml`.
    GetObjectLockConfiguration {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `CreateMultipartUpload`: `200` with the `InitiateMultipartUploadResult` document (§3.15).
    CreateMultipartUpload {
        /// The bucket name as the request named it.
        bucket: &'a str,
        /// The key, byte-exact.
        key: &'a ObjectKey,
        /// The upload's ID; on the wire its canonical SEAM-02 text (`up_` + 26 digits).
        upload_id: &'a UploadId,
    },
    /// `UploadPart`: `200` with the part's ETag as storage stored it (already quoted).
    UploadPart {
        /// The stored part ETag bytes, rendered verbatim.
        etag: &'a [u8],
        /// The part's verified trailer checksum, echoed as `x-amz-checksum-<alg>` (as S3 answers); `None` without one.
        checksum: Option<&'a VerifiedChecksum>,
    },
    /// `UploadPartCopy` (S4.6, pilot): `200` with the `CopyPartResult` document, the staged part's ETag (the MD5 of its
    /// bytes) and the time the copy was answered.
    UploadPartCopy {
        /// The stored part ETag bytes (already quoted).
        etag: &'a [u8],
        /// The qualified time after the part was staged, Unix milliseconds.
        last_modified_ms: u64,
    },
    /// `CompleteMultipartUpload`: `200` with the `CompleteMultipartUploadResult` document, sent only once the
    /// completion's outcome is known (OD-S3-11 default: no `200` followed by an error body).
    CompleteMultipartUpload {
        /// The bucket name as the request named it.
        bucket: &'a str,
        /// The key, byte-exact.
        key: &'a ObjectKey,
        /// The object's ETag, already quoted: [`multipart_etag`]'s `"<md5 of the part MD5s>-<N>"`.
        etag: &'a [u8],
        /// The public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
    },
    /// `AbortMultipartUpload`: `204` with no body.
    AbortMultipartUpload,
    /// The head of a `GetObject` whose body the front end streams after it: `GetObject`'s status and headers
    /// (`200`, or `206` with `Content-Range`) plus `Content-Length`, the bytes that follow, and no body. The front end
    /// frames it as head-only and then writes exactly `content_length` bytes, or aborts the connection short of them.
    GetObjectHead {
        /// The stored ETag bytes, rendered verbatim.
        etag: &'a [u8],
        /// The stored `Content-Type`; empty: none rendered.
        content_type: &'a [u8],
        /// The version's last-modified time, Unix milliseconds.
        last_modified_ms: u64,
        /// The public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
        /// The range served: `None` for the whole object (`200`), `Some` for `206`; `content_length` is then its size.
        range: Option<ContentRange>,
        /// The stored user metadata, `(name, value)` with the name as stored (no `x-amz-meta-` prefix).
        user_metadata: &'a [(&'a [u8], &'a [u8])],
        /// The version's stored tag count (S4.6); above 0 it is rendered as `x-amz-tagging-count`.
        tag_count: u32,
        /// The bytes the body will carry: the object's length, or the range's.
        content_length: u64,
    },
    /// `ListObjectsV2`: `200` with the page's `ListBucketResult` document (§3.13). The adapter built and checked it
    /// before this call (CP-021's `list::list_document`, the step that can refuse a page), so this arm only frames it.
    ListObjectsV2 {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `ListObjects` v1 (§3.8 row 11): `200` with the page's v1 `ListBucketResult` document (§3.13), built and checked
    /// by CP-021's `list_v1::list_v1_document`; this arm only frames it.
    ListObjects {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `ListObjectVersions` (WP-D3-02 task 7): `200` with the page's `ListVersionsResult` document (§3.12, §3.13),
    /// built and checked by CP-021's `versions::versions_document`; this arm only frames it.
    ListObjectVersions {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `ListMultipartUploads` (pilot): `200` with the page's `ListMultipartUploadsResult` document (§3.15), built and
    /// checked by CP-021's `mpl_list::uploads_document`; this arm only frames it.
    ListMultipartUploads {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `ListParts` (pilot): `200` with the page's `ListPartsResult` document (§3.15), built and checked by CP-021's
    /// `mpl_list::parts_document`; this arm only frames it.
    ListParts {
        /// The XML document.
        document: Vec<u8>,
    },
    /// `HeadBucket` (§3.8 row 4): `200` with no body and `x-amz-bucket-region`, the endpoint's signing region.
    HeadBucket {
        /// The endpoint's `signing_region` (OD-S3-06).
        region: &'a crate::sigv4::SigningRegion,
    },
    /// `GetBucketLocation` (§3.8 row 5): `200` with a `LocationConstraint` document naming the endpoint's signing
    /// region (OD-S3-06 (a)), empty for `us-east-1`.
    GetBucketLocation {
        /// The endpoint's `signing_region` (OD-S3-06).
        region: &'a crate::sigv4::SigningRegion,
    },
    /// `GetBucketVersioning` (§3.8 row 6) of a bucket that has never been versioned: `200` with an empty
    /// `VersioningConfiguration` (no `Status`), as S3 answers it. With no versioning provider every bucket is
    /// unversioned (operator directive, 3 November 2026: versioning is a SEAM-16 provider).
    GetBucketVersioningUnversioned,
    /// `GetBucketVersioning` (§3.8 row 6, S4.6 slice 2) of a bucket the version-lifecycle provider has versioned:
    /// `200` with `<Status>Enabled</Status>` (`true`) or `<Status>Suspended</Status>` (`false`).
    GetBucketVersioningStatus {
        /// Enabled (`true`) or Suspended (`false`).
        enabled: bool,
    },
    /// `DeleteObject` of an unversioned bucket's key (XO ruling R2): `204` with no body and no version header, also
    /// for a key that did not exist (S3 semantics).
    DeleteObject,
    /// `DeleteObject` that wrote a delete marker (S4.6 slice 2): `204` with `x-amz-delete-marker: true` and the
    /// marker's `x-amz-version-id` (SEAM-02 text, checked by the lb before it reaches here).
    DeleteMarker {
        /// The marker's public version ID (`null` or `1` plus 26 digits).
        version_id: &'a [u8],
    },
    /// `DeleteObject` naming a version (S4.6 slice 3c, SEAM-07 §3.12): that version was removed. `204` with the removed
    /// version's `x-amz-version-id`, and `x-amz-delete-marker: true` when it was a delete marker.
    DeleteVersion {
        /// The removed version's public version ID, exactly as the request named it (SEAM-02 text).
        version_id: &'a [u8],
        /// The removed version was a delete marker.
        delete_marker: bool,
    },
    /// `CopyObject` (§3.16, same namespace): `200` with the `CopyObjectResult` document (the destination's ETag and
    /// time), sent only once the destination is committed.
    CopyObject {
        /// The destination's ETag as storage stored it (already quoted).
        etag: &'a [u8],
        /// The destination's last-modified time, Unix milliseconds.
        last_modified_ms: u64,
        /// The destination's public version ID; `None` for an unversioned bucket.
        version_id: Option<&'a [u8]>,
    },
}

/// The endpoint's lifecycle state as the lb read it (SEAM-12 §3.8.1 `EndpointState`, copied value for value; this
/// crate has no `nv-stx-net` edge, SEAM-01 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointStateView {
    /// Not yet published.
    Pending,
    /// Serving.
    Active,
    /// Suspended: new access is denied.
    Suspended,
    /// Retired; the generation stays tombstoned.
    Retired,
}

/// What the lb knows about the connection and the endpoint a request arrived on (§3.5). The lb builds one per
/// request: it borrows, and it carries that request's minted `RequestId`.
#[derive(Clone, Copy)]
pub struct ConnectionContext<'a> {
    /// The TLS SNI host, lower case.
    pub sni_host: &'a [u8],
    /// The alias the SNI and authority binding matched (§3.5 step 2), lower case.
    pub endpoint_alias: &'a [u8],
    /// The endpoint, its generation, tenant and namespace.
    pub endpoint: EndpointBindingRef,
    /// The endpoint's `signing_region` (§3.5, OD-S3-06), beside the binding, not inside it.
    pub signing_region: &'a SigningRegion,
    /// The endpoint's state, read per request.
    pub state: EndpointStateView,
    /// The ingress transport facts.
    pub transport: TransportFacts,
    /// The client address: audit and budgets only, never authority.
    pub source: SourceAddr,
    /// The request's `RequestId`, minted by the lb (SEAM-18 INV-TEL-45).
    pub request_id: RequestId,
}

impl core::fmt::Debug for ConnectionContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-07 INV-S3-39: host names and the client address are customer data; shapes only
        f.debug_struct("ConnectionContext")
            .field("sni_host_len", &self.sni_host.len())
            .field("endpoint", &self.endpoint.binding.endpoint)
            .field("state", &self.state)
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

/// How the request body is framed at the HTTP layer (aws-chunked is a content encoding over a `Length` body).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    None,
    /// `Content-Length` bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
}

/// A parsed request head: borrowed slices of the head as received, the classified operation and the credential
/// scope. Built only by an adapter's `parse_head` ([`ParsedRequest::new`] is for adapters, R2).
pub struct ParsedRequest<'a> {
    p: ParsedParts<'a>,
}

/// The parts of a [`ParsedRequest`]. For adapter implementations only.
#[doc(hidden)]
pub struct ParsedParts<'a> {
    /// The head's length, the final empty line included: the body starts here.
    pub head_len: usize,
    /// The method token.
    pub method: &'a [u8],
    /// The path as received, before `?`.
    pub raw_path: &'a [u8],
    /// The query as received, after `?` (empty when absent).
    pub raw_query: &'a [u8],
    /// Header pairs in wire order.
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    /// The `Host` value.
    pub authority: &'a [u8],
    /// The body framing.
    pub framing: Framing,
    /// `Expect: 100-continue`.
    pub expect_continue: bool,
    /// False after `Connection: close`.
    pub keep_alive: bool,
    /// The classified operation.
    pub op: S3OperationId,
    /// The bucket, from the once-decoded path.
    pub bucket: Option<Vec<u8>>,
    /// The key, from the once-decoded path.
    pub key: Option<Vec<u8>>,
    /// The addressing style.
    pub addressing: Addressing,
    /// The credential-scope access key ID.
    pub access_key_id: AccessKeyId,
    /// The credential-scope date.
    pub date: SigV4Date,
    /// The credential-scope region.
    pub region: SigningRegion,
    /// The request's `RequestId` (from the connection context).
    pub request_id: RequestId,
}

impl<'a> ParsedRequest<'a> {
    /// For adapter implementations only: the parts a `parse_head` produced.
    #[doc(hidden)]
    pub fn new(parts: ParsedParts<'a>) -> Self {
        Self { p: parts }
    }
    /// The head's length; the body starts at this offset.
    pub fn head_len(&self) -> usize {
        self.p.head_len
    }
    /// The method token.
    pub fn method(&self) -> &'a [u8] {
        self.p.method
    }
    /// The path as received.
    pub fn raw_path(&self) -> &'a [u8] {
        self.p.raw_path
    }
    /// The query as received (empty when absent).
    pub fn raw_query(&self) -> &'a [u8] {
        self.p.raw_query
    }
    /// Header pairs in wire order.
    pub fn headers(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.p.headers
    }
    /// The first value of header `name` (ASCII case-insensitive).
    pub fn header(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.p
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|&(_, v)| v)
    }
    /// The `Host` value.
    pub fn authority(&self) -> &'a [u8] {
        self.p.authority
    }
    /// The body framing.
    pub fn framing(&self) -> Framing {
        self.p.framing
    }
    /// `Expect: 100-continue` was sent.
    pub fn expect_continue(&self) -> bool {
        self.p.expect_continue
    }
    /// False after `Connection: close`.
    pub fn keep_alive(&self) -> bool {
        self.p.keep_alive
    }
    /// The classified operation.
    pub fn op(&self) -> S3OperationId {
        self.p.op
    }
    /// The bucket, once decoded.
    pub fn bucket(&self) -> Option<&[u8]> {
        self.p.bucket.as_deref()
    }
    /// The key, once decoded.
    pub fn key(&self) -> Option<&[u8]> {
        self.p.key.as_deref()
    }
    /// The addressing style.
    pub fn addressing(&self) -> Addressing {
        self.p.addressing
    }
    /// The credential-scope access key ID.
    pub fn access_key_id(&self) -> &AccessKeyId {
        &self.p.access_key_id
    }
    /// The credential-scope date.
    pub fn date(&self) -> SigV4Date {
        self.p.date
    }
    /// The credential-scope region.
    pub fn region(&self) -> &SigningRegion {
        &self.p.region
    }
    /// The request's `RequestId`.
    pub fn request_id(&self) -> &RequestId {
        &self.p.request_id
    }
    /// Whether the query names a `versionId` (selects `S3Resource::Version` for Get/Head errors).
    pub fn version_selected(&self) -> bool {
        self.p
            .raw_query
            .split(|&c| c == b'&')
            .any(|p| p == b"versionId" || p.starts_with(b"versionId="))
    }
}

impl core::fmt::Debug for ParsedRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-07 INV-S3-39: paths, header values and the access key ID are customer data; shapes only
        f.debug_struct("ParsedRequest")
            .field("op", &self.p.op)
            .field("head_len", &self.p.head_len)
            .field("path_len", &self.p.raw_path.len())
            .field("query_len", &self.p.raw_query.len())
            .field("headers", &self.p.headers.len())
            .field("framing", &self.p.framing)
            .field("addressing", &self.p.addressing)
            .field("request_id", &self.p.request_id)
            .finish_non_exhaustive()
    }
}

/// What an error response is rendered for. Known even when `parse_head` failed: the lb reads the method token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorTarget {
    /// The request was a HEAD: no body (SEAM-20 §3.20).
    pub head_only: bool,
    /// The classified operation; `None` when the request failed before classification.
    pub op: Option<S3OperationId>,
    /// The query named a `versionId` ([`ParsedRequest::version_selected`]); false when `parse_head` failed.
    pub version_selected: bool,
}

impl ErrorTarget {
    /// The target of a parsed request.
    pub fn for_request(req: &ParsedRequest<'_>) -> Self {
        Self {
            head_only: req.method() == b"HEAD",
            op: Some(req.op()),
            version_selected: req.version_selected(),
        }
    }

    /// The target of a request that failed before classification.
    pub fn unparsed(head_only: bool) -> Self {
        Self {
            head_only,
            op: None,
            version_selected: false,
        }
    }

    /// The resource a `not_found` is about (SEAM-20 §3.20 "by resource"). A request that failed before
    /// classification names none: [`S3Resource::Service`], whose only resource-dependent kind cannot occur there.
    pub fn resource(&self) -> S3Resource {
        let Some(op) = self.op else {
            return S3Resource::Service;
        };
        // An exhaustive match, no wildcard: a new operation must choose its resource here (this crate defines the
        // `#[non_exhaustive]` enum, so the compiler enforces it).
        match op {
            // S1.14 task 3: CreateTenantPrincipal acts on the service path (the endpoint's namespace), never a bucket
            // S4.7: so does a mapping listing (no subject is named, so no not_found is about one)
            S3OperationId::ListBuckets
            | S3OperationId::CreateTenantPrincipal
            | S3OperationId::ListIdentityMappings => S3Resource::Service,
            // S4.7: a mapping operation names one subject, so an absent mapping (or another namespace's, which is
            // simply absent here) is the concealed `NoSuchKey`, as a revoked grant's is
            S3OperationId::PutIdentityMapping
            | S3OperationId::GetIdentityMapping
            | S3OperationId::DeleteIdentityMapping => S3Resource::Object,
            // S4.7 (WP-D3-07): a folder-security operation names one exact prefix of a bucket, so an absent record, an
            // absent bucket and another namespace's bucket are one concealed `NoSuchKey`, never a hint which is absent
            S3OperationId::PutFolderSecurity
            | S3OperationId::GetFolderSecurity
            | S3OperationId::DeleteFolderSecurity => S3Resource::Object,
            S3OperationId::CreateBucket
            | S3OperationId::DeleteBucket
            | S3OperationId::HeadBucket
            | S3OperationId::GetBucketLocation
            | S3OperationId::GetBucketVersioning
            | S3OperationId::PutBucketVersioning
            | S3OperationId::PutBucketPolicy
            | S3OperationId::GetBucketPolicy
            | S3OperationId::DeleteBucketPolicy
            | S3OperationId::ListObjectsV2
            | S3OperationId::ListObjects
            | S3OperationId::ListObjectVersions
            | S3OperationId::DeleteObjects
            | S3OperationId::ListMultipartUploads
            | S3OperationId::PutBucketLifecycleConfiguration
            | S3OperationId::GetBucketLifecycleConfiguration
            | S3OperationId::DeleteBucketLifecycle
            | S3OperationId::PutBucketNotificationConfiguration
            | S3OperationId::GetBucketNotificationConfiguration
            // WP-D2-05 task 2 PR-2: a grant is created on its bucket
            | S3OperationId::CreateDestinationGrant
            // Slice 1 of SEAM-21: limits are the bucket's
            | S3OperationId::GetBucketLimits
            | S3OperationId::PutBucketLimits => S3Resource::Bucket,
            // WP-D2-05 task 2 PR-2: a revoke names a grant, so an absent one (or another bucket's, concealed alike) is
            // `NoSuchKey`, never a hint that the bucket exists
            S3OperationId::RevokeDestinationGrant => S3Resource::Object,
            // S4.6 slice 3c: a DELETE naming a version is about that version too (SEAM-07 §3.12: an unknown versionId for
            // an existing key is 404 NoSuchVersion)
            S3OperationId::GetObject | S3OperationId::HeadObject | S3OperationId::DeleteObject
                if self.version_selected =>
            {
                S3Resource::Version
            }
            S3OperationId::GetObject
            | S3OperationId::HeadObject
            | S3OperationId::PutObject
            | S3OperationId::DeleteObject
            | S3OperationId::CopyObject
            | S3OperationId::GetObjectTagging
            | S3OperationId::PutObjectTagging
            | S3OperationId::DeleteObjectTagging
            | S3OperationId::CreateMultipartUpload
            // S4.6 writer locks: a lock is on the object key, including a key not yet created (SEAM-06 §3.5)
            | S3OperationId::WriterLockAcquire
            | S3OperationId::WriterLockHeartbeat
            | S3OperationId::WriterLockRelease
            | S3OperationId::WriterLockReconcile
            | S3OperationId::WriterLockBreak => S3Resource::Object,
            S3OperationId::UploadPart
            | S3OperationId::UploadPartCopy
            | S3OperationId::CompleteMultipartUpload
            | S3OperationId::AbortMultipartUpload
            | S3OperationId::ListParts => S3Resource::Upload,
            S3OperationId::PutObjectLockConfiguration
            | S3OperationId::GetObjectLockConfiguration => S3Resource::ObjectLockConfiguration,
            S3OperationId::PutObjectRetention
            | S3OperationId::GetObjectRetention
            | S3OperationId::PutObjectLegalHold
            | S3OperationId::GetObjectLegalHold => S3Resource::ObjectLockSetting,
        }
    }
}

/// An S3-path error: a registered SEAM-20 error (§3.23). CP-021 renders it through SEAM-20 §3.20.
pub struct S3Error(NvStxError);

impl S3Error {
    /// Wrap a registered error.
    pub fn new(err: NvStxError) -> Self {
        Self(err)
    }
    /// The registry defaults of `code`.
    pub fn code(code: ErrorCode) -> Self {
        Self(NvStxError::builder(code).build())
    }
    /// The error.
    pub fn error(&self) -> &NvStxError {
        &self.0
    }
    /// The error, unwrapped.
    pub fn into_inner(self) -> NvStxError {
        self.0
    }
    /// The registered code name (`ERR_UNKNOWN_CODE` for a code this build does not know).
    pub fn code_name(&self) -> &'static str {
        self.0.entry().map_or("ERR_UNKNOWN_CODE", |e| e.name())
    }
}

impl From<NvStxError> for S3Error {
    fn from(err: NvStxError) -> Self {
        Self(err)
    }
}

impl core::fmt::Debug for S3Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-07 INV-S3-39: the registered code name only
        f.debug_tuple("S3Error").field(&self.code_name()).finish()
    }
}

impl core::fmt::Display for S3Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code_name())
    }
}

impl std::error::Error for S3Error {}

/// A rendered response: status, headers and body. The lb frames it (`Content-Length`, `Connection`).
#[derive(Clone, PartialEq, Eq)]
pub struct S3Response {
    /// The HTTP status.
    pub status: u16,
    /// Headers, in order.
    pub headers: Vec<(&'static str, String)>,
    /// The headers whose names are the client's, framed after `headers` as `name: value`: a GET's or HEAD's stored
    /// user metadata as CP-021's `render_user_metadata` admits it (§3.10 Q7: `x-amz-meta-<token>` with an RFC 9110
    /// field-value, then `x-amz-missing-meta` when it omitted any). Empty on every other response.
    pub meta_headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The body; empty for HEAD.
    pub body: Vec<u8>,
}

impl core::fmt::Debug for S3Response {
    // SEAM-07 INV-S3-39: the body is shown as its length only, so a CreateTenantPrincipal body (the one response that
    // carries a secret) never reaches a log through Debug; the tenant's metadata headers are shown as a count only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("S3Response")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("meta_headers", &self.meta_headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl S3Response {
    /// The first value of header `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// How much one [`BodyValidator::feed`] call took and gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fed {
    /// Wire bytes consumed from the input; never past the declared wire length, so a pipelined next request is
    /// untouched.
    pub consumed: usize,
    /// Decoded bytes written to the start of the caller's slots.
    pub produced: usize,
}

/// What a completed body proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalValidation {
    /// The decoded length.
    pub decoded_length: u64,
    /// The digest of the decoded bytes bound into the permit: their SHA-256, or (an unsigned payload with no SHA-256
    /// checksum, from [`S3ProtocolAdapter::body_validator_crc32c`]) their CRC-32C.
    pub received_digest: ReceivedDigest,
    /// The trailer checksum the client sent and the validator matched over the decoded bytes (`-TRAILER` modes only);
    /// `None` otherwise. It goes into the permit, so storage keeps it with a part and a completion can verify it.
    pub checksum: Option<VerifiedChecksum>,
}

/// The permit digest of a completed body (SEAM-08 §3.14 rule 14). The SHA-256 form is the default for every payload
/// mode. The CRC-32C form exists only for a payload the client did not sign and gave no SHA-256 for: its one
/// constructor, [`ReceivedDigest::unsigned_crc32c`], refuses every signed mode, so a signed payload's digest is always
/// its SHA-256 (the value its signature was checked against).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceivedDigest(DigestValue);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestValue {
    Sha256([u8; 32]),
    Crc32c(u32),
}

impl ReceivedDigest {
    /// The SHA-256 of the decoded bytes.
    pub fn sha256(digest: [u8; 32]) -> Self {
        Self(DigestValue::Sha256(digest))
    }

    /// The CRC-32C of the decoded bytes, for `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` whose trailer
    /// checksum (if any) is not SHA-256; `None` for every other mode.
    pub fn unsigned_crc32c(payload: PayloadMode, sha256_checksum: bool, crc: u32) -> Option<Self> {
        let unsigned = match payload {
            PayloadMode::Unsigned => true,
            PayloadMode::Streaming {
                chunk_signed: false,
                trailer: true,
            } => true,
            PayloadMode::SignedSha256(_) | PayloadMode::Streaming { .. } => false,
        };
        (unsigned && !sha256_checksum).then_some(Self(DigestValue::Crc32c(crc)))
    }

    /// The SHA-256, when this is the SHA-256 form.
    pub fn as_sha256(&self) -> Option<&[u8; 32]> {
        match &self.0 {
            DigestValue::Sha256(d) => Some(d),
            DigestValue::Crc32c(_) => None,
        }
    }

    /// The CRC-32C, when this is the CRC-32C form.
    pub fn as_crc32c(&self) -> Option<u32> {
        match self.0 {
            DigestValue::Crc32c(c) => Some(c),
            DigestValue::Sha256(_) => None,
        }
    }
}

/// A client checksum verified over the decoded bytes: the algorithm's SDK name (`CRC32`, `CRC32C`, `CRC64NVME`,
/// `SHA256`) and its value (at most 32 bytes, in `value[..len]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedChecksum {
    /// The algorithm's SDK name, upper case.
    pub algorithm: &'static str,
    /// The value, zero-padded past `len`.
    pub value: [u8; 32],
    /// The value's length, 4..=32.
    pub len: usize,
}

impl VerifiedChecksum {
    /// The value's bytes.
    pub fn value(&self) -> &[u8] {
        self.value.get(..self.len).unwrap_or_default()
    }
}

/// The stateful validator of one request body. It never buffers a whole object.
pub trait BodyValidator: Send {
    /// Take the next received wire bytes and write the decoded bytes into `out`. Call again with the rest of the
    /// input when `consumed` is short of it.
    ///
    /// # Errors
    /// [`S3Error`]: framing, chunk signature or length; the stream is then aborted.
    fn feed(&mut self, wire: &[u8], out: &mut [u8]) -> Result<Fed, S3Error>;

    /// Whether the body has reached the end its own framing gives (an HTTP/1.1 `Transfer-Encoding: chunked` body,
    /// which carries no `Content-Length`): the relay stops reading once it is true, and `feed` consumes nothing past
    /// it. `false` for a body the relay bounds by `Content-Length` (SEAM-07 §3.6.1).
    fn is_done(&self) -> bool {
        false
    }

    /// The end of the stream: succeeds only when the framing, the length, every chunk signature and the signed
    /// digest validated.
    ///
    /// # Errors
    /// [`S3Error`]: `S3_INCOMPLETE_BODY`, `S3_CONTENT_SHA256_MISMATCH`.
    fn finish(self: Box<Self>) -> Result<FinalValidation, S3Error>;
}
