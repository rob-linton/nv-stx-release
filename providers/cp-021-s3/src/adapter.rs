//! CP-021's implementation of the SEAM-07 `S3ProtocolAdapter` (§3.9, 0.6; plan-c2). It composes the P1a head parser,
//! the SigV4 verifier, the operation classifier and the aws-chunked decoder behind the contract trait, and renders
//! errors through SEAM-20 §3.20 (`nv_stx_errors::map::s3`).
//!
//! CP-021 is a sans-I/O library: it holds no state between requests, makes no lookup of its own (the lb hands it the
//! `SigningKeyProvider`) and commits nothing.

use core::num::NonZeroU64;

use nv_stx_errors::map::s3::S3Resource;
use nv_stx_errors::map::s3::{RetryAfterRule, to_s3};
use nv_stx_errors::registry::lookup;
use nv_stx_errors::{ErrorCode, ErrorKind, NvStxError, auz, dm, err, lk, net, s3 as codes};
use nv_stx_locks::time::QualifiedNow;
use nv_stx_s3::adapter::{
    BodyValidator, ConnectionContext, EndpointStateView, ErrorTarget, Fed, FinalValidation,
    Framing, ParsedParts, ParsedRequest, ProtocolAdapter, ReceivedDigest, S3Error,
    S3ProtocolAdapter, S3Response, SuccessOutcome, VerifiedChecksum,
};
use nv_stx_s3::op::{
    Addressing, AuthForm, BodyPlan, Conditions, GetArgs, IfMatch, NormalizedOperation,
    OperationArgs, PartArgs, PayloadMode, PutArgs, RangeSpec, S3OperationId,
    VerifiedRequestEvidence,
};
use nv_stx_s3::sigv4::{
    AccessKeyId, EndpointBindingRef, SigV4Date, SigningKeyGrant, SigningKeyProvider, SigningRegion,
};
use nv_stx_types::context::EndpointBinding;
use nv_stx_types::id::{RequestId, UploadId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{ArtifactDigest, DomainError, NamespaceScope, PublicVersionSelector};

use crate::checksum;
use crate::http::aws_chunked::{ChunkError, Decoder, Event, Mode};
use crate::http::head::{BodyFraming, DEFAULT_LIMITS, HeadError, parse_head as parse_http_head};
use crate::http::pct::decode_once;
use crate::http::te_chunked;
use crate::ingest::{IngestHasher, StreamDigest};
use crate::op::{Classified, Op, classify};
use crate::sigv4::{
    self, AuthHeader, ChunkChain, Expect, RawRequestHead, Scratch, SigV4Error, parse_amz_date,
    parse_authorization, verify_header, verify_payload_digest,
};

/// The `<Message>` of every `InternalError` (SEAM-20 §3.20): `ERR_INTERNAL`'s template, whatever the code was.
const INTERNAL_FALLBACK: &str = "Internal error.";
/// `Content-Type` of the user metadata a PUT may store: printable ASCII, at most 256 bytes (§3.9.1).
const CONTENT_TYPE_MAX: usize = 256;
/// A user-metadata name, without its prefix, is at most 128 bytes (§3.9.1).
const META_NAME_MAX: usize = 128;
/// User metadata, names plus values, is at most 2,048 bytes (INV-S3-36).
const META_TOTAL_MAX: usize = 2_048;
/// The longest `Retry-After` CP-021 sends, in seconds (SEAM-20 §3.14).
const RETRY_AFTER_MAX_S: u32 = 3_600;
/// The codes an error response names in `x-nv-stx-error-code` (SEAM-07 §3.22 "nv-stx detail"), the first entries of
/// OD-S3-02's exposed list, which no manifest carries yet. `IO_PUBLISH_CONFLICT`: a `503 SlowDown` that the client
/// cannot otherwise tell from load shedding (XO, 7 November 2026). The three put.admit gate outcomes (WP-D1-07 bed
/// finding, XO 9 November 2026), each the "product extension" SEAM-20's S3 table gives its kind: `EXT_HOOK_DENIED` (a
/// veto, `403 AccessDenied`, final), `EXT_WORKER_CRASHED` (the gate's worker died, `403 AccessDenied` too, since
/// `gate_indeterminate` never fails open, but not a veto) and `EXT_PROVIDER_UNAVAILABLE` (`503 ServiceUnavailable`,
/// retry with backoff). Without the header a client cannot tell the first two apart.
const EXPOSED_CODES: [ErrorCode; 4] = [
    nv_stx_errors::io::IO_PUBLISH_CONFLICT,
    nv_stx_errors::ext::EXT_HOOK_DENIED,
    nv_stx_errors::ext::EXT_WORKER_CRASHED,
    nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE,
];

/// CP-021, the S3 protocol adapter. Built by nv-stx-lb with the digest of its own build record and its instance
/// generation (SEAM-16).
#[derive(Clone, Copy, Debug)]
pub struct Cp021Adapter {
    digest: ArtifactDigest,
    generation: NonZeroU64,
    /// [`Cp021Adapter::with_cuobject_get`].
    cuobject_get: bool,
    /// [`Cp021Adapter::with_cuobject_put`].
    cuobject_put: bool,
}

impl Cp021Adapter {
    /// The adapter of the lb artifact whose digest is `adapter_digest` (SEAM-19 build record).
    pub fn new(adapter_digest: ArtifactDigest, instance_generation: NonZeroU64) -> Self {
        Self {
            digest: adapter_digest,
            generation: instance_generation,
            cuobject_get: false,
            cuobject_put: false,
        }
    }

    /// Admits one SigV4-signed `x-amz-rdma-token` on GetObject (the lb then writes the body into the client's RDMA
    /// region and answers `x-amz-rdma-reply`). DEVELOPMENT-ONLY and not M0-qualified (SEAM-07 OD-S3-24, OD-S3-29; XO
    /// ruling of 7 November 2026): set only by an lb that holds a direct-client RDMA provider. Without it, and on
    /// every other operation, a cuObject header stays `501 S3_CUOBJECT_NOT_QUALIFIED`.
    pub fn with_cuobject_get(mut self) -> Self {
        self.cuobject_get = true;
        self
    }

    /// Admits one SigV4-signed `x-amz-rdma-token` on PutObject (RDMA R3; the lb then reads the object out of the
    /// client's RDMA region). DEVELOPMENT-ONLY, not M0-qualified (SEAM-07 OD-S3-24/29; the XO's ruling (a) of
    /// 7 November 2026): the wire `Content-Length` is 0 and the object length is the signed
    /// `x-amz-decoded-content-length` ([`cuobject_put_precheck`]). Without it a cuObject PUT stays
    /// `501 S3_CUOBJECT_NOT_QUALIFIED`.
    pub fn with_cuobject_put(mut self) -> Self {
        self.cuobject_put = true;
        self
    }
}

/// The lb's check of a PutObject's cuObject headers before it dispatches (the rule `put_args` applies, so a refusal
/// never depends on a storage session): none is `Ok(None)`; with `enabled` false (no provider) it is
/// `501 S3_CUOBJECT_NOT_QUALIFIED`; with `enabled`, the object length [`cuobject_put_admitted`] admits.
pub fn cuobject_put_precheck(
    req: &ParsedRequest<'_>,
    enabled: bool,
) -> Result<Option<u64>, S3Error> {
    if !req.headers().iter().any(|&(n, _)| cuobject(n)) {
        return Ok(None);
    }
    if !enabled {
        return Err(fail(codes::S3_CUOBJECT_NOT_QUALIFIED));
    }
    cuobject_put_admitted(req).map(Some)
}

/// The cuObject PUT admission (development-only, [`Cp021Adapter::with_cuobject_put`]; the SEAM-07 §3.20 dev row ACKed
/// by its owner, 7 November 2026): the GET token rule ([`cuobject_get_admitted`]); no wire body (`Content-Length: 0`
/// or none, else `S3_RDMA_WRONG_OPERATION`); no streaming payload mode and no `aws-chunked` content encoding (400);
/// and the object length from exactly one signed `x-amz-decoded-content-length` of at least 1 (absent, malformed or 0:
/// `S3_MISSING_CONTENT_LENGTH`; unsigned: the SigV4 signed-header refusal). The lb checks the length against the
/// descriptor's region size, and a hex `x-amz-content-sha256` and any `Content-MD5` against the bytes it read.
fn cuobject_put_admitted(req: &ParsedRequest<'_>) -> Result<u64, S3Error> {
    cuobject_get_admitted(req)?;
    let wrong = || fail(codes::S3_RDMA_WRONG_OPERATION);
    match req.framing() {
        Framing::Length(0) | Framing::None => {}
        _ => return Err(wrong()),
    }
    let headers = req.headers();
    if single(headers, b"x-amz-content-sha256")
        .ok()
        .flatten()
        .is_some_and(|v| v.starts_with(b"STREAMING-"))
    {
        return Err(wrong());
    }
    if headers.iter().any(|&(n, v)| {
        n.eq_ignore_ascii_case(b"content-encoding")
            && v.split(|&c| c == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"aws-chunked"))
    }) {
        return Err(wrong());
    }
    let len = decoded_length(req)?;
    if len == 0 {
        return Err(fail(codes::S3_MISSING_CONTENT_LENGTH));
    }
    let auth = parse_authorization(&raw(req)).map_err(sig)?;
    if !auth.is_signed(b"x-amz-decoded-content-length") {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    Ok(len)
}

/// The GetObject's `x-amz-rdma-token` bytes, when it carries one (opaque here; the lb parses the descriptor). Never
/// log or render them: the descriptor is a bearer capability (SEAM-07 INV-S3-14).
pub fn cuobject_token<'a>(req: &ParsedRequest<'a>) -> Option<&'a [u8]> {
    single(req.headers(), b"x-amz-rdma-token").ok().flatten()
}

/// The lb's check of a GetObject's cuObject headers before it dispatches (the same rule [`normalize`] applies, so a
/// refusal never depends on a storage session being up): none is `Ok`; with `enabled` false (no provider) it is
/// `501 S3_CUOBJECT_NOT_QUALIFIED`; with `enabled`, [`cuobject_get_admitted`]'s signed-token rule.
///
/// [`normalize`]: nv_stx_s3::adapter::S3ProtocolAdapter::normalize
pub fn cuobject_get_precheck(req: &ParsedRequest<'_>, enabled: bool) -> Result<(), S3Error> {
    if !req.headers().iter().any(|&(n, _)| cuobject(n)) {
        return Ok(());
    }
    if !enabled {
        return Err(fail(codes::S3_CUOBJECT_NOT_QUALIFIED));
    }
    cuobject_get_admitted(req)
}

/// The provisional bound on a cuObject header (SEAM-07 §3.20 "Opaque handling": 4 KiB until M0 measures it).
const CUOBJECT_HEADER_MAX: usize = 4096;

/// The cuObject GET admission (development-only, [`Cp021Adapter::with_cuobject_get`]): exactly one
/// `x-amz-rdma-token` of at most 4 KiB, no `x-amz-rdma-reply` (a response header), and the token covered by the
/// signature, so an injected header can never redirect a body into another region (SEAM-07 INV-S3-02, as for
/// `x-amz-copy-source`).
fn cuobject_get_admitted(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    let headers = req.headers();
    let wrong = || fail(codes::S3_RDMA_WRONG_OPERATION);
    if headers
        .iter()
        .any(|&(n, _)| n.eq_ignore_ascii_case(b"x-amz-rdma-reply"))
    {
        return Err(wrong());
    }
    match single(headers, b"x-amz-rdma-token") {
        Ok(Some(v)) if !v.is_empty() && v.len() <= CUOBJECT_HEADER_MAX => {}
        _ => return Err(wrong()),
    }
    let auth = parse_authorization(&raw(req)).map_err(sig)?;
    if !auth.is_signed(b"x-amz-rdma-token") {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    Ok(())
}

fn fail(code: ErrorCode) -> S3Error {
    S3Error::code(code)
}

/// The registered code of each SigV4 refusal (SEAM-07 §3.23; `SigV4Error::code_name`).
fn sigv4_code(e: SigV4Error) -> ErrorCode {
    match e {
        SigV4Error::Anonymous => codes::S3_ANONYMOUS_REJECTED,
        SigV4Error::AuthFormUnsupported => codes::S3_AUTH_FORM_UNSUPPORTED,
        SigV4Error::PayloadModeNotImplemented => codes::S3_PAYLOAD_MODE_NOT_IMPLEMENTED,
        SigV4Error::PresignedNotImplemented => codes::S3_PRESIGNED_NOT_IMPLEMENTED,
        SigV4Error::AuthHeaderMalformed => codes::S3_AUTH_HEADER_MALFORMED,
        SigV4Error::UriMalformed => codes::S3_URI_INVALID,
        SigV4Error::RequestTimeSkewed => codes::S3_REQUEST_TIME_SKEWED,
        SigV4Error::SignatureMismatch | SigV4Error::SignedHeaderMissing => {
            codes::S3_SIGNATURE_MISMATCH
        }
        SigV4Error::UnsignedAuthorityHeader => codes::S3_AUTHORITY_HEADER_UNSIGNED,
        SigV4Error::ContentSha256Mismatch => codes::S3_CONTENT_SHA256_MISMATCH,
        SigV4Error::ChunkSignatureMismatch => codes::S3_CHUNK_SIGNATURE_MISMATCH,
    }
}

fn sig(e: SigV4Error) -> S3Error {
    fail(sigv4_code(e))
}

/// The registered code of each head refusal (SEAM-07 §3.3).
fn head_code(e: HeadError) -> ErrorCode {
    match e {
        HeadError::RequestLineTooLong | HeadError::BadTarget => codes::S3_URI_INVALID,
        HeadError::HeaderSectionTooLarge
        | HeadError::TooManyHeaders
        | HeadError::HeaderValueTooLarge => codes::S3_HEADER_SECTION_TOO_LARGE,
        HeadError::UnsupportedTransferEncoding | HeadError::UnsupportedExpect => {
            codes::S3_HEADER_UNSUPPORTED
        }
        HeadError::Incomplete
        | HeadError::BareCr
        | HeadError::BareLf
        | HeadError::ObsFold
        | HeadError::BadRequestLine
        | HeadError::BadMethod
        | HeadError::UnsupportedVersion
        | HeadError::BadHeaderName
        | HeadError::BadHeaderValue
        | HeadError::BadContentLength
        | HeadError::DuplicateContentLength
        | HeadError::ContentLengthWithTransferEncoding
        | HeadError::HostMissingOrDuplicate => err::ERR_MALFORMED_MESSAGE,
    }
}

/// The registered code of each aws-chunked refusal (plan-c2 D5). `BadSignature` is malformed framing (no MAC was
/// compared), never `S3_CHUNK_SIGNATURE_MISMATCH`; a final chunk while decoded bytes are owed is a short body.
fn chunk_code(e: ChunkError, decoder: &Decoder) -> ErrorCode {
    match e {
        ChunkError::TrailerNotSupported => codes::S3_PAYLOAD_MODE_NOT_IMPLEMENTED,
        ChunkError::LengthMismatch if decoder.ended_short() => codes::S3_INCOMPLETE_BODY,
        ChunkError::HeaderTooLong
        | ChunkError::BadSize
        | ChunkError::BadExtension
        | ChunkError::BadSignature
        | ChunkError::MissingCrlf
        | ChunkError::LengthMismatch
        | ChunkError::TrailerMalformed
        | ChunkError::TrailingBytes => codes::S3_CHUNK_FRAMING_INVALID,
    }
}

/// The SigV4 view of a parsed request: the very bytes `parse_head` stored (`verify_header`'s caller contract).
fn raw<'r>(req: &'r ParsedRequest<'_>) -> RawRequestHead<'r> {
    RawRequestHead {
        method: req.method(),
        raw_path: req.raw_path(),
        raw_query: req.raw_query(),
        headers: req.headers(),
    }
}

/// The single value of `name`: `Ok(None)` when absent, `Err` when repeated.
fn single<'h>(headers: &[(&'h [u8], &'h [u8])], name: &[u8]) -> Result<Option<&'h [u8]>, ()> {
    let mut it = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, v)| v);
    match (it.next(), it.next()) {
        (first, None) => Ok(first),
        (Some(_), Some(_)) | (None, Some(_)) => Err(()),
    }
}

/// `Host` without `:port`.
fn host_of(authority: &[u8]) -> &[u8] {
    match authority.iter().rposition(|&c| c == b':') {
        Some(colon) => {
            let (host, port) = authority.split_at(colon);
            let digits = port.get(1..).unwrap_or_default();
            if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
                host
            } else {
                authority
            }
        }
        None => authority,
    }
}

/// The addressing style of `host` on an endpoint whose alias is `alias` (§3.5 step 4).
fn addressing(host: &[u8], alias: &[u8]) -> Result<Addressing, ErrorCode> {
    if !alias.is_empty() && host.eq_ignore_ascii_case(alias) {
        return Ok(Addressing::Path);
    }
    let label = host
        .len()
        .checked_sub(alias.len())
        .filter(|_| !alias.is_empty())
        .and_then(|at| {
            let (head, tail) = host.split_at(at);
            tail.eq_ignore_ascii_case(alias).then_some(head)
        })
        .and_then(|head| head.strip_suffix(b"."));
    match label {
        // SEAM-07 INV-S3-22: virtual-hosted addressing is an explicit 501 until P5-3d-2 serves it (owner ruling Q-f,
        // 5 November 2026); the bucket is never taken from the path instead
        Some(l) if !l.is_empty() && !l.contains(&b'.') => Err(codes::S3_OPERATION_UNSUPPORTED),
        _ => Err(net::NET_MISDIRECTED),
    }
}

/// (S4.7) An identity-mapping document's response: `200` with `Cache-Control: no-store` and the XML body, or a `500`
/// with no body when the document could not be formed (a value outside its alphabet).
fn identity_response(
    mut headers: Vec<(&'static str, String)>,
    body: Option<Vec<u8>>,
) -> S3Response {
    headers.push(("Cache-Control", "no-store".to_owned()));
    let Some(body) = body else {
        tracing::error!("an identity-mapping document cannot be formed");
        return S3Response {
            status: 500,
            headers,
            meta_headers: Vec::new(),
            body: Vec::new(),
        };
    };
    headers.push(("Content-Type", "application/xml".to_owned()));
    S3Response {
        status: 200,
        headers,
        meta_headers: Vec::new(),
        body,
    }
}

/// The DEV-0 operation's §3.9 identifier.
pub(crate) fn operation_id(op: Op) -> S3OperationId {
    match op {
        Op::ListBuckets => S3OperationId::ListBuckets,
        Op::CreateBucket => S3OperationId::CreateBucket,
        Op::DeleteBucket => S3OperationId::DeleteBucket,
        Op::HeadBucket => S3OperationId::HeadBucket,
        Op::GetBucketLocation => S3OperationId::GetBucketLocation,
        Op::GetBucketVersioning => S3OperationId::GetBucketVersioning,
        Op::PutBucketVersioning => S3OperationId::PutBucketVersioning,
        Op::PutObjectLockConfiguration => S3OperationId::PutObjectLockConfiguration,
        Op::GetObjectLockConfiguration => S3OperationId::GetObjectLockConfiguration,
        Op::PutBucketPolicy => S3OperationId::PutBucketPolicy,
        Op::GetBucketPolicy => S3OperationId::GetBucketPolicy,
        Op::DeleteBucketPolicy => S3OperationId::DeleteBucketPolicy,
        Op::ListObjectsV2 => S3OperationId::ListObjectsV2,
        Op::ListObjects => S3OperationId::ListObjects,
        Op::ListObjectVersions => S3OperationId::ListObjectVersions,
        Op::PutObject => S3OperationId::PutObject,
        Op::CopyObject => S3OperationId::CopyObject,
        Op::GetObject => S3OperationId::GetObject,
        Op::HeadObject => S3OperationId::HeadObject,
        Op::GetObjectTagging => S3OperationId::GetObjectTagging,
        Op::PutObjectTagging => S3OperationId::PutObjectTagging,
        Op::DeleteObjectTagging => S3OperationId::DeleteObjectTagging,
        Op::DeleteObject => S3OperationId::DeleteObject,
        Op::DeleteObjects => S3OperationId::DeleteObjects,
        Op::CreateMultipartUpload => S3OperationId::CreateMultipartUpload,
        Op::UploadPart => S3OperationId::UploadPart,
        Op::UploadPartCopy => S3OperationId::UploadPartCopy,
        Op::CompleteMultipartUpload => S3OperationId::CompleteMultipartUpload,
        Op::AbortMultipartUpload => S3OperationId::AbortMultipartUpload,
        Op::ListMultipartUploads => S3OperationId::ListMultipartUploads,
        Op::ListParts => S3OperationId::ListParts,
        Op::CreateTenantPrincipal => S3OperationId::CreateTenantPrincipal,
        Op::CreateDestinationGrant => S3OperationId::CreateDestinationGrant,
        Op::RevokeDestinationGrant => S3OperationId::RevokeDestinationGrant,
        Op::WriterLockAcquire => S3OperationId::WriterLockAcquire,
        Op::WriterLockHeartbeat => S3OperationId::WriterLockHeartbeat,
        Op::WriterLockRelease => S3OperationId::WriterLockRelease,
        Op::PutObjectLegalHold => S3OperationId::PutObjectLegalHold,
        Op::GetObjectLegalHold => S3OperationId::GetObjectLegalHold,
        Op::PutObjectRetention => S3OperationId::PutObjectRetention,
        Op::GetObjectRetention => S3OperationId::GetObjectRetention,
        Op::WriterLockReconcile => S3OperationId::WriterLockReconcile,
        Op::WriterLockBreak => S3OperationId::WriterLockBreak,
        Op::GetBucketLimits => S3OperationId::GetBucketLimits,
        Op::PutBucketLimits => S3OperationId::PutBucketLimits,
        Op::PutIdentityMapping => S3OperationId::PutIdentityMapping,
        Op::GetIdentityMapping => S3OperationId::GetIdentityMapping,
        Op::DeleteIdentityMapping => S3OperationId::DeleteIdentityMapping,
        Op::ListIdentityMappings => S3OperationId::ListIdentityMappings,
        Op::PutFolderSecurity => S3OperationId::PutFolderSecurity,
        Op::GetFolderSecurity => S3OperationId::GetFolderSecurity,
        Op::DeleteFolderSecurity => S3OperationId::DeleteFolderSecurity,
    }
}

/// The credential scope checked against the endpoint, before any lookup (plan-c2 D4 step 4).
fn scope(
    head: &RawRequestHead<'_>,
    auth: &AuthHeader<'_>,
    region: &SigningRegion,
) -> Result<(AccessKeyId, SigV4Date, SigningRegion), S3Error> {
    let bad = || fail(codes::S3_AUTH_HEADER_MALFORMED);
    // SEAM-07 INV-S3-02: the checks verify_header makes (service `s3`, the endpoint's region, the x-amz-date day), run
    // here before the lookup with the same code (OD-S3-06: the region is never taken from a header)
    if auth.service != b"s3" || auth.region != region.as_str().as_bytes() {
        return Err(bad());
    }
    let amz_date = single(head.headers, b"x-amz-date")
        .map_err(|()| bad())?
        .ok_or_else(bad)?;
    let (amz_date, _) = parse_amz_date(amz_date).map_err(sig)?;
    if amz_date.get(..8) != Some(&auth.date[..]) {
        return Err(bad());
    }
    let akid = AccessKeyId::new(auth.access_key_id).ok_or_else(bad)?;
    let date = SigV4Date::new(auth.date).ok_or_else(bad)?;
    let region = SigningRegion::new(auth.region).ok_or_else(bad)?;
    Ok((akid, date, region))
}

fn decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.iter().try_fold(0u64, |acc, d| {
        acc.checked_mul(10)?
            .checked_add(u64::from(d.wrapping_sub(b'0')))
    })
}

/// `x-amz-decoded-content-length`, required for an aws-chunked body.
fn decoded_length(req: &ParsedRequest<'_>) -> Result<u64, S3Error> {
    single(req.headers(), b"x-amz-decoded-content-length")
        .map_err(|()| fail(codes::S3_MISSING_CONTENT_LENGTH))?
        .and_then(decimal)
        .ok_or_else(|| fail(codes::S3_MISSING_CONTENT_LENGTH))
}

/// The SEAM-07 §3.9.1 bucket-name rules.
pub(crate) fn bucket_name(b: &[u8]) -> bool {
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-';
    let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    (3..=63).contains(&b.len()) && b.iter().all(inner) && edge(b.first()) && edge(b.last())
}

fn printable(s: &[u8], max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.iter().all(|b| (0x20..=0x7E).contains(b))
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// RFC 9110 `field-vchar`: VCHAR or obs-text.
fn is_field_vchar(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) || b >= 0x80
}

/// RFC 9110 `field-value`: field-vchar, SP and HTAB inside, no leading or trailing whitespace; empty is allowed.
fn is_field_value(v: &[u8]) -> bool {
    let inner = v
        .iter()
        .all(|&b| is_field_vchar(b) || b == b' ' || b == b'\t');
    let edges = match (v.first(), v.last()) {
        (Some(&a), Some(&z)) => is_field_vchar(a) && is_field_vchar(z),
        _ => true,
    };
    inner && edges
}

/// Standard base64 with padding, decoded to exactly 16 bytes (`Content-MD5`).
fn base64_md5(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() != 24 || !s.ends_with(b"==") {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c.wrapping_sub(b'A'))),
            b'a'..=b'z' => Some(u32::from(c.wrapping_sub(b'a')).wrapping_add(26)),
            b'0'..=b'9' => Some(u32::from(c.wrapping_sub(b'0')).wrapping_add(52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut bits: u32 = 0;
    let mut nbits: u32 = 0;
    let mut out = Vec::with_capacity(16);
    for &c in s.get(..22)? {
        bits = (bits.wrapping_shl(6)) | val(c)?;
        nbits = nbits.wrapping_add(6);
        if nbits >= 8 {
            nbits = nbits.wrapping_sub(8);
            out.push(u8::try_from((bits.wrapping_shr(nbits)) & 0xFF).ok()?);
        }
    }
    // the 4 bits left over must be zero (one canonical encoding)
    if bits & ((1u32.wrapping_shl(nbits)).wrapping_sub(1)) != 0 {
        return None;
    }
    out.try_into().ok()
}

/// One `Range: bytes=…` spec (§3.11); `None` for anything else, multiple ranges included.
fn range(v: &[u8]) -> Option<RangeSpec> {
    let spec = v.strip_prefix(b"bytes=")?;
    if spec.contains(&b',') {
        return None;
    }
    let dash = spec.iter().position(|&c| c == b'-')?;
    let (first, last) = spec.split_at(dash);
    let last = last.get(1..)?;
    match (first.is_empty(), last.is_empty()) {
        (true, false) => decimal(last).filter(|&n| n >= 1).map(RangeSpec::Suffix),
        (false, true) => decimal(first).map(RangeSpec::From),
        (false, false) => {
            let (a, b) = (decimal(first)?, decimal(last)?);
            (a <= b).then_some(RangeSpec::FromTo(a, b))
        }
        (true, true) => None,
    }
}

pub(crate) fn starts_with_ci(name: &[u8], prefix: &[u8]) -> bool {
    name.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// The OD-MD-33 interim (plan-c2 D7): the headers a PUT may not store yet, and a `Content-Encoding` that still names a
/// coding once `aws-chunked` is removed. Callers carve out what they validate without storing: a trailer's
/// `x-amz-sdk-checksum-algorithm` ([`names_the_trailer`]) and, on a whole single-shot PutObject only, a signed
/// `x-amz-checksum-sha256` with an `x-amz-sdk-checksum-algorithm: SHA256` beside it ([`put_checksum_sha256`], q143).
fn od_md_33_refused(name: &[u8], value: &[u8]) -> bool {
    let unstored: [&[u8]; 5] = [
        b"x-amz-sdk-checksum-algorithm",
        b"cache-control",
        b"content-disposition",
        b"content-language",
        b"expires",
    ];
    if starts_with_ci(name, b"x-amz-checksum-")
        || unstored.iter().any(|u| name.eq_ignore_ascii_case(u))
    {
        return true;
    }
    name.eq_ignore_ascii_case(b"content-encoding")
        && value
            .split(|&c| c == b',')
            .map(<[u8]>::trim_ascii)
            .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"aws-chunked"))
}

/// The trailer checksum of an aws-chunked `-TRAILER` request (SEAM-07 §3.6.1, §3.11; the OD-S3-15 deferral of the
/// trailer overridden, XO 2026-11-06): the one served algorithm its `x-amz-trailer` names, `None` for any other payload
/// mode. The body validator compares the trailing value with the checksum it computes over the decoded bytes before
/// the permit. #786's UploadPart normalizes through `put_args`, so it gets the same check.
///
/// # Errors
/// `S3_HEADER_UNSUPPORTED` for an `x-amz-trailer` naming an algorithm not served (SHA1, a list) or sent
/// without a `-TRAILER` mode (it could not be honoured, SEAM-07 INV-S3-22); `S3_CHUNK_FRAMING_INVALID` for a `-TRAILER`
/// mode with no `x-amz-trailer`, or with two.
pub(crate) fn trailer_algorithm(
    req: &ParsedRequest<'_>,
    payload: PayloadMode,
) -> Result<Option<checksum::Algorithm>, S3Error> {
    let trailer_mode = matches!(payload, PayloadMode::Streaming { trailer: true, .. });
    let declared = single(req.headers(), b"x-amz-trailer")
        .map_err(|()| fail(codes::S3_CHUNK_FRAMING_INVALID))?;
    match (trailer_mode, declared) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(fail(codes::S3_HEADER_UNSUPPORTED)),
        (true, None) => Err(fail(codes::S3_CHUNK_FRAMING_INVALID)),
        (true, Some(v)) => checksum::Algorithm::from_header_name(v.trim_ascii())
            .map(Some)
            .ok_or_else(|| fail(codes::S3_HEADER_UNSUPPORTED)),
    }
}

/// An `x-amz-sdk-checksum-algorithm` that names the request's trailer checksum: the SDK's statement of the checksum the
/// trailer carries, validated in the body and not stored (SEAM-03 OD-MD-33 (a)), so not an OD-MD-33 refusal. Any other
/// value stays refused.
fn names_the_trailer(name: &[u8], value: &[u8], trailer: Option<checksum::Algorithm>) -> bool {
    name.eq_ignore_ascii_case(b"x-amz-sdk-checksum-algorithm")
        && trailer
            .is_some_and(|t| checksum::Algorithm::from_sdk_name(value.trim_ascii()) == Some(t))
}

/// The one `x-amz-checksum-*` request header a PutObject serves (q143): validated against the body and not stored
/// (SEAM-03 OD-MD-33 (a)).
const CHECKSUM_SHA256: &[u8] = b"x-amz-checksum-sha256";

/// Whether a request carries `x-amz-checksum-sha256`, in any header-name case.
fn has_checksum_sha256(req: &ParsedRequest<'_>) -> bool {
    req.headers()
        .iter()
        .any(|&(n, _)| n.eq_ignore_ascii_case(CHECKSUM_SHA256))
}

/// The SHA-256 a whole PutObject's `x-amz-checksum-sha256` header names over its single-shot body (q143), `None` when
/// it sends none. The body validator compares it with the SHA-256 it computes for the permit before the permit; it is
/// validated and never stored (SEAM-03 OD-MD-33 (a)). Only a whole PutObject with a single-shot body calls this
/// (`put_args_with`, and `validator` for a PutObject): every other operation and the aws-chunked header form refuse
/// the header `501` first.
///
/// # Errors
/// `S3_HEADER_UNSUPPORTED` (`501`) for the header on an aws-chunked request (the form is not served there, SEAM-07
/// INV-S3-22); SigV4 `SignedHeaderMissing` (`403 SignatureDoesNotMatch`) for a header outside SignedHeaders;
/// `S3_DIGEST_MALFORMED` (`400 InvalidDigest`) for a value that is not standard base64 of exactly 32 bytes, or for the
/// header sent twice.
fn put_checksum_sha256(
    req: &ParsedRequest<'_>,
    payload: PayloadMode,
) -> Result<Option<[u8; 32]>, S3Error> {
    if !has_checksum_sha256(req) {
        return Ok(None);
    }
    if matches!(payload, PayloadMode::Streaming { .. }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    // SEAM-07 INV-S3-02: the checksum decides whether the body is accepted, so it counts only when the signature covers
    // it: one outside SignedHeaders is refused before any body byte (SigV4 `SignedHeaderMissing`, 403), never read
    // from a header a proxy could have added. Signed, it is in the forwarded evidence, which keeps the permit digest
    // SHA-256 (Rule (SEAM-08 §3.14 rule 14, bit 18): `crc32c_digest_eligible`)
    let auth = parse_authorization(&raw(req)).map_err(sig)?;
    if !auth.is_signed(CHECKSUM_SHA256) {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    let malformed = || fail(codes::S3_DIGEST_MALFORMED);
    let value = single(req.headers(), CHECKSUM_SHA256)
        .map_err(|()| malformed())?
        .ok_or_else(|| fail(err::ERR_INTERNAL))?;
    let raw = checksum::decode_base64(value).ok_or_else(malformed)?;
    <[u8; 32]>::try_from(raw.as_slice())
        .map(Some)
        .map_err(|_| malformed())
}

/// The one `x-amz-checksum-*` request header an UploadPart serves (S4.3 row 45: the pinned mc sends it signed on every
/// part, with `x-amz-checksum-algorithm: CRC32C` at Create): validated against the part body and stored as the part's
/// checksum, as an aws-chunked CRC32C trailer is.
const CHECKSUM_CRC32C: &[u8] = b"x-amz-checksum-crc32c";

/// Whether a request carries `x-amz-checksum-crc32c`, in any header-name case.
fn has_checksum_crc32c(req: &ParsedRequest<'_>) -> bool {
    req.headers()
        .iter()
        .any(|&(n, _)| n.eq_ignore_ascii_case(CHECKSUM_CRC32C))
}

/// The CRC-32C an UploadPart's `x-amz-checksum-crc32c` header names over its single-shot body (S4.3 row 45), `None`
/// when it sends none. The body validator compares it with the CRC-32C of the part's bytes before the permit, and the
/// matched value is the part's checksum (as an aws-chunked CRC32C trailer's is); storage refuses it on an upload that
/// requested another algorithm. Only an UploadPart calls this (`put_args_with` with `whole_put` false, `validator`
/// and `part_checksum_algorithm` for an UploadPart).
///
/// # Errors
/// `S3_HEADER_UNSUPPORTED` (`501`) for the header on an aws-chunked request (the form is not served there, SEAM-07
/// INV-S3-22); SigV4 `SignedHeaderMissing` (`403 SignatureDoesNotMatch`) for a header outside SignedHeaders;
/// `S3_DIGEST_MALFORMED` (`400 InvalidDigest`) for a value that is not standard base64 of exactly 4 bytes, or for the
/// header sent twice.
fn part_checksum_crc32c(
    req: &ParsedRequest<'_>,
    payload: PayloadMode,
) -> Result<Option<[u8; 4]>, S3Error> {
    if !has_checksum_crc32c(req) {
        return Ok(None);
    }
    if matches!(payload, PayloadMode::Streaming { .. }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    // SEAM-07 INV-S3-02: the checksum decides whether the part is accepted and is stored as its checksum, so it counts
    // only when the signature covers it (the pinned mc signs it); one outside SignedHeaders is refused before any body
    // byte, never read from a header a proxy could have added
    let auth = parse_authorization(&raw(req)).map_err(sig)?;
    if !auth.is_signed(CHECKSUM_CRC32C) {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    let malformed = || fail(codes::S3_DIGEST_MALFORMED);
    let value = single(req.headers(), CHECKSUM_CRC32C)
        .map_err(|()| malformed())?
        .ok_or_else(|| fail(err::ERR_INTERNAL))?;
    let raw = checksum::decode_base64(value).ok_or_else(malformed)?;
    <[u8; 4]>::try_from(raw.as_slice())
        .map(Some)
        .map_err(|_| malformed())
}

/// The §3.10 headers refused on any operation in this version: server-side encryption (`501` until FF-023, no false
/// SSE claim), grants (`501`, OD-S3-08), and the expected-owner checks, which need the bucket owner that P5-3d-2
/// supplies (`501` until then; never ignored, since a mismatch must be `403`).
pub(crate) fn refused_on_any_op(name: &[u8]) -> bool {
    starts_with_ci(name, b"x-amz-server-side-encryption")
        || starts_with_ci(name, b"x-amz-grant-")
        || name.eq_ignore_ascii_case(b"x-amz-expected-bucket-owner")
        || name.eq_ignore_ascii_case(b"x-amz-source-expected-bucket-owner")
}

/// The PutObject refusal of a §3.10 header the 0.3 operation model cannot carry or this version does not serve, all
/// `S3_HEADER_UNSUPPORTED` (`501`): the any-operation refusals, `x-amz-acl` other than `private` (OD-S3-08), the
/// Object Lock fields (§3.17), `x-amz-tagging` (OD-S3-25; served on PutObject alone since S4.6, which exempts it),
/// `x-amz-website-redirect-location` and `x-amz-mfa`
/// (`fields.rejected[]`).
fn put_header_unsupported(name: &[u8], value: &[u8]) -> bool {
    let unmodelled: [&[u8]; 7] = [
        // §3.17 L1315: the writer-lock token reaches the kernel only on a whole PutObject and an UploadPart (S4.6 slice
        // 3, S5.12 step 2b, which exempt it in `put_args_with`), a CreateMultipartUpload (`create_args`), a
        // CompleteMultipartUpload and the lock operations; every other operation refusing PUT headers refuses it
        b"x-nv-stx-lock-token",
        b"x-amz-object-lock-mode",
        b"x-amz-object-lock-retain-until-date",
        b"x-amz-object-lock-legal-hold",
        b"x-amz-tagging",
        b"x-amz-website-redirect-location",
        b"x-amz-mfa",
    ];
    refused_on_any_op(name)
        || unmodelled.iter().any(|u| name.eq_ignore_ascii_case(u))
        || (name.eq_ignore_ascii_case(b"x-amz-acl") && value != b"private")
}

/// `x-amz-storage-class` other than `STANDARD`: `S3_STORAGE_CLASS_INVALID` (`400 InvalidStorageClass`).
fn storage_class_invalid(name: &[u8], value: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"x-amz-storage-class") && value != b"STANDARD"
}

/// The cuObject control headers (§3.10, §3.20): until a release's manifest marks cuObject qualified, a request
/// selecting it is `501 S3_CUOBJECT_NOT_QUALIFIED`, never a silent HTTPS body (OD-S3-29). Which of the two the client
/// sends is not yet qualified (OD-S3-24), so both are refused.
fn cuobject(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"x-amz-rdma-token") || name.eq_ignore_ascii_case(b"x-amz-rdma-reply")
}

/// Conditional headers. An operation serves only the forms its `Conditions` carry (GET and HEAD `If-Match`; a whole
/// PutObject's and a CompleteMultipartUpload's `If-None-Match: *`, [`if_none_match_star`]); every other one is refused,
/// since ignoring it would change the result.
pub(crate) fn conditional(name: &[u8]) -> bool {
    let names: [&[u8]; 4] = [
        b"if-match",
        b"if-none-match",
        b"if-modified-since",
        b"if-unmodified-since",
    ];
    names.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// SEAM-07 §3.11: `If-None-Match: *` (create only if absent), the one conditional form a whole PutObject and a
/// CompleteMultipartUpload serve. Exactly `*`, optional whitespace around it; an entity-tag list (`"a"`, `*, "a"`)
/// stays refused (`S3_HEADER_UNSUPPORTED`), as do `If-Match` and the date conditions on those operations.
pub(crate) fn if_none_match_star(name: &[u8], value: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"if-none-match") && value.trim_ascii() == b"*"
}

/// Whether a request that passed its operation's header checks carries `If-None-Match: *`.
fn has_if_none_match_star(req: &ParsedRequest<'_>) -> bool {
    req.headers().iter().any(|&(n, v)| if_none_match_star(n, v))
}

/// HeadBucket's checks (§3.8 row 4), the lb op gate's oracle for it (HeadBucket is never normalized: nothing is
/// relayed), and GetBucketLocation's (§3.8 row 5) and GetBucketVersioning's (row 6), which are answered the same way. A valid bucket name; no request body; and no §3.10 header this version cannot honour (the any-operation
/// refusals, a conditional), each an explicit refusal, never ignored (SEAM-07 INV-S3-22).
///
/// # Errors
/// `DM_INVALID_NAME` for a bucket name outside the rules; `S3_OPERATION_UNSUPPORTED` for a body;
/// `S3_HEADER_UNSUPPORTED` for a refused header.
pub fn head_bucket_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    if !req.bucket().is_some_and(bucket_name) {
        return Err(fail(dm::DM_INVALID_NAME));
    }
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    if req
        .headers()
        .iter()
        .any(|&(n, _)| conditional(n) || refused_on_any_op(n))
    {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    Ok(())
}

/// GetObjectTagging's checks (S4.6, pilot), the lb op gate's oracle for it (it is answered from the resolved version's
/// metadata, never relayed or normalized): a valid bucket and key, no request body, and no §3.10 header this version
/// cannot honour (a conditional, or an any-operation refusal), each an explicit refusal, never ignored (SEAM-07
/// INV-S3-22). `op::classify` already admitted the query `tagging` alone, so a `versionId` never reaches here.
///
/// # Errors
/// `DM_INVALID_NAME` for a bucket name outside the rules; `S3_KEY_INVALID` or `S3_KEY_TOO_LONG` for the key;
/// `S3_OPERATION_UNSUPPORTED` for a body; `S3_HEADER_UNSUPPORTED` for a refused header.
pub fn get_object_tagging_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    target(req)?;
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    if req
        .headers()
        .iter()
        .any(|&(n, _)| conditional(n) || refused_on_any_op(n))
    {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    Ok(())
}

/// What a PutObjectTagging names past its head (S4.6 tagging slice 2): the body's declared length and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutTaggingArgs {
    /// The declared body length, 1..=[`crate::tagging::BODY_MAX`].
    pub body_len: u64,
    /// The digest the request names over its body (`Content-MD5` or one `x-amz-checksum-*`; current AWS SDKs always
    /// send one), compared with the whole body by [`crate::delete::check_digest`] before the document is parsed.
    pub digest: Option<crate::delete::BodyDigest>,
}

/// PutObjectTagging's head checks (S4.6 tagging slice 2), the lb op gate's oracle for it, before any lookup: a valid
/// bucket and key; no §3.10 header this version cannot honour; a plain body of 1..=[`crate::tagging::BODY_MAX`]
/// bytes; at most one body digest, which the lb verifies (SEAM-07 INV-S3-20: never accepted unchecked).
/// `op::classify` already admitted the query `tagging` alone, so a `versionId` never reaches here.
///
/// # Errors
/// `DM_INVALID_NAME`, `S3_KEY_INVALID` or `S3_KEY_TOO_LONG` for the target; `S3_HEADER_UNSUPPORTED` for a refused
/// header; `S3_MISSING_BODY` for no body; `S3_CONTROL_TOO_LARGE` for one over the bound; `S3_OPERATION_UNSUPPORTED`
/// for a chunked or aws-chunked body; the digest headers' own refusals.
pub fn put_object_tagging_args(req: &ParsedRequest<'_>) -> Result<PutTaggingArgs, S3Error> {
    target(req)?;
    // SEAM-07 INV-S3-22: a header this version cannot honour is refused, never ignored (slice 3: a lock token too)
    if req.headers().iter().any(|&(n, _)| {
        conditional(n)
            || refused_on_any_op(n)
            || lock_token_header(n)
            || n.eq_ignore_ascii_case(b"content-encoding")
            || n.eq_ignore_ascii_case(b"x-amz-decoded-content-length")
    }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    let max = u64::try_from(crate::tagging::BODY_MAX).unwrap_or(u64::MAX);
    let body_len = match req.framing() {
        Framing::None | Framing::Length(0) => return Err(fail(codes::S3_MISSING_BODY)),
        Framing::Length(n) if n > max => return Err(fail(codes::S3_CONTROL_TOO_LARGE)),
        Framing::Length(n) => n,
        _ => return Err(fail(codes::S3_OPERATION_UNSUPPORTED)),
    };
    let digest = crate::delete::named_digest(req)?;
    let named = match &digest {
        Some(crate::delete::BodyDigest::Checksum(alg, _)) => Some(*alg),
        _ => None,
    };
    for &(n, v) in req.headers() {
        if n.eq_ignore_ascii_case(b"x-amz-sdk-checksum-algorithm")
            && (named.is_none() || checksum::Algorithm::from_sdk_name(v.trim_ascii()) != named)
        {
            return Err(fail(codes::S3_HEADER_UNSUPPORTED));
        }
    }
    Ok(PutTaggingArgs { body_len, digest })
}

/// DeleteObjectTagging's head checks (S4.6 tagging slice 2): GetObjectTagging's, since it too takes no body, and (slice
/// 3) no `x-nv-stx-lock-token` ([`lock_token_header`]).
///
/// # Errors
/// As [`get_object_tagging_args`]; `S3_HEADER_UNSUPPORTED` for a lock token.
pub fn delete_object_tagging_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    get_object_tagging_args(req)?;
    if req.headers().iter().any(|&(n, _)| lock_token_header(n)) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    Ok(())
}

/// PutObjectLegalHold's head checks (S4.6 Object Lock slice 1): PutObjectTagging's (a body of 1 byte to
/// [`crate::tagging::BODY_MAX`], at most one named digest, no header this version cannot honour), and the version the
/// query names (`versionId`, or none for the current version; a malformed one is `DM_INVALID_ID`).
///
/// # Errors
/// As [`put_object_tagging_args`] and [`version_selector`].
pub fn put_object_legal_hold_args(
    req: &ParsedRequest<'_>,
) -> Result<(PutTaggingArgs, PublicVersionSelector), S3Error> {
    let args = put_object_tagging_args(req)?;
    Ok((args, version_selector(req.raw_query())?))
}

/// GetObjectLegalHold's head checks (S4.6 Object Lock slice 1): GetObjectTagging's, and the version the query names.
///
/// # Errors
/// As [`get_object_tagging_args`] and [`version_selector`].
pub fn get_object_legal_hold_args(
    req: &ParsedRequest<'_>,
) -> Result<PublicVersionSelector, S3Error> {
    get_object_tagging_args(req)?;
    version_selector(req.raw_query())
}

/// PutObjectRetention's head checks (S4.6 Object Lock slice 2): PutObjectLegalHold's. The GOVERNANCE bypass header is
/// read once, by `retention::bypass_governance`, where the lb forms its decision (the SEAM-14 owner's condition 1).
///
/// # Errors
/// As [`put_object_legal_hold_args`].
pub fn put_object_retention_args(
    req: &ParsedRequest<'_>,
) -> Result<(PutTaggingArgs, PublicVersionSelector), S3Error> {
    put_object_legal_hold_args(req)
}

/// GetObjectRetention's head checks (S4.6 Object Lock slice 2): GetObjectLegalHold's.
///
/// # Errors
/// As [`get_object_legal_hold_args`].
pub fn get_object_retention_args(
    req: &ParsedRequest<'_>,
) -> Result<PublicVersionSelector, S3Error> {
    get_object_legal_hold_args(req)
}

/// The writer-lock token header (S4.6 slice 3). Served on a whole PutObject and (S5.12 step 2b, SEAM-06 §3.9
/// "Multipart on a held object") on CreateMultipartUpload, UploadPart and CompleteMultipartUpload ([`put_lock_token`]),
/// and on the lock operations ([`writer_lock_args`]); every other mutation that carries it is refused
/// `501 S3_HEADER_UNSUPPORTED` until it is served there (COPY, UploadPartCopy, AbortMultipartUpload, DELETE and the tag
/// writes are owed), never ignored (SEAM-07 INV-S3-22: a mutation under a lock must not pass as if unlocked).
pub(crate) fn lock_token_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"x-nv-stx-lock-token")
}

/// The `x-nv-stx-lock-token` text of a whole PutObject (S4.6 slice 3) or of a CreateMultipartUpload, UploadPart or
/// CompleteMultipartUpload (S5.12 step 2b) (SEAM-07 §3.17, SEAM-06 §3.8 step 1, §3.9): `None` when the request carries
/// none. SigV4 already refused an unsigned `x-nv-stx-*` header (INV-S3-25), so a token that reaches here was signed
/// (INV-LK-10); its shape and namespace are the kernel's and storage's (steps 2-7). The lb calls it after `normalize`,
/// which ran it too, so a malformed one never reaches a dispatch.
///
/// # Errors
/// `LK_TOKEN_INVALID` (400 `InvalidArgument`) for a repeated, empty or non-ASCII token (SEAM-06 INV-LK-17: the one
/// token refusal, whatever the cause).
pub fn put_lock_token(req: &ParsedRequest<'_>) -> Result<Option<String>, S3Error> {
    let bad = || fail(lk::LK_TOKEN_INVALID);
    match single_header(req, b"x-nv-stx-lock-token").map_err(|()| bad())? {
        None => Ok(None),
        Some(v) => {
            let text = core::str::from_utf8(v.trim_ascii()).map_err(|_| bad())?;
            if text.is_empty() || !text.is_ascii() {
                return Err(bad());
            }
            Ok(Some(text.to_owned()))
        }
    }
}

/// The break's `reason` is 1..=1,024 bytes (SEAM-06 §3.11, §3.20: "≤ 1 KiB").
pub const LOCK_BREAK_REASON_MAX: usize = 1024;

/// What a writer-lock operation's head names past its target (S4.6): the presented lock token's text (heartbeat,
/// release and reconcile), and a break's expected fencing counter and reason. `Debug` never shows the token.
#[derive(Clone, PartialEq, Eq)]
pub struct WriterLockArgs {
    /// The `x-nv-stx-lock-token` text: `Some` exactly for heartbeat, release and reconcile.
    pub token: Option<String>,
    /// `x-nv-stx-lock-expected-counter`: `Some` (>= 1) exactly for break.
    pub expected_counter: Option<u64>,
    /// `x-nv-stx-lock-reason`, 1..=1,024 printable ASCII bytes: `Some` exactly for break.
    pub reason: Option<String>,
}

impl core::fmt::Debug for WriterLockArgs {
    // SEAM-06 INV-LK-40: a lock token never reaches Debug output; the reason is operator text, shown by length
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLockArgs")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("expected_counter", &self.expected_counter)
            .field("reason_len", &self.reason.as_ref().map(String::len))
            .finish()
    }
}

/// The one header named `name`: `Ok(None)` absent, `Err(())` repeated.
pub(crate) fn single_header<'a>(
    req: &'a ParsedRequest<'_>,
    name: &[u8],
) -> Result<Option<&'a [u8]>, ()> {
    let mut it = req
        .headers()
        .iter()
        .filter(|&&(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, v)| v);
    let first = it.next();
    if it.next().is_some() {
        return Err(());
    }
    Ok(first)
}

/// `x-nv-stx-lock-expected-counter`: a canonical decimal u64 >= 1 (no sign, no leading zero, no space inside).
fn expected_counter(v: &[u8]) -> Option<u64> {
    let v = v.trim_ascii();
    if v.is_empty() || v.first() == Some(&b'0') || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(v).ok()?.parse::<u64>().ok()
}

/// `x-nv-stx-lock-reason`: 1..=1,024 bytes of printable ASCII (0x20..=0x7E) after the surrounding whitespace HTTP
/// strips.
fn lock_reason(v: &[u8]) -> Option<String> {
    let v = v.trim_ascii();
    if v.is_empty()
        || v.len() > LOCK_BREAK_REASON_MAX
        || !v.iter().all(|c| (0x20..=0x7E).contains(c))
    {
        return None;
    }
    core::str::from_utf8(v).ok().map(str::to_owned)
}

/// The head checks of the five S4.6 writer-lock operations (58-62): GetObjectTagging's (a valid bucket and key, no
/// body, no header this version cannot honour), then the `x-nv-stx-lock-token` rule and the break headers.
///
/// - The token: acquire and break carry none; heartbeat, release and reconcile carry exactly one, returned as its
///   text. SigV4 already refused an unsigned `x-nv-stx-*` header (INV-S3-25), so a token that reaches here was signed
///   (SEAM-06 §3.8 step 1, INV-LK-10). Only the token's shape is left to the kernel and storage (steps 2-7).
/// - Break (slice 3): exactly one `x-nv-stx-lock-expected-counter`, a canonical decimal u64 >= 1, and exactly one
///   `x-nv-stx-lock-reason`, 1..=1,024 printable ASCII bytes, both signed (INV-S3-25 again). Every other operation
///   refuses either header as one it cannot honour (SEAM-07 INV-S3-22: never ignored).
///
/// # Errors
/// As [`get_object_tagging_args`]; `LK_TOKEN_INVALID` (400 `InvalidArgument`) for a token on acquire or break, a
/// missing or repeated token on heartbeat, release or reconcile, or one that is not ASCII; `DM_NON_CANONICAL_TEXT`
/// (400 `InvalidArgument`) for a break whose expected counter or reason is missing, repeated or outside its form;
/// `S3_HEADER_UNSUPPORTED` (501) for either break header on another operation.
pub fn writer_lock_args(req: &ParsedRequest<'_>) -> Result<WriterLockArgs, S3Error> {
    get_object_tagging_args(req)?;
    let op = req.op();
    if !matches!(
        op,
        S3OperationId::WriterLockAcquire
            | S3OperationId::WriterLockHeartbeat
            | S3OperationId::WriterLockRelease
            | S3OperationId::WriterLockReconcile
            | S3OperationId::WriterLockBreak
    ) {
        return Err(fail(err::ERR_INTERNAL));
    }
    // SEAM-06 INV-LK-17: every token failure is the one LK_TOKEN_INVALID (§3.8), whatever the cause
    let bad = || fail(lk::LK_TOKEN_INVALID);
    let presented = single_header(req, b"x-nv-stx-lock-token").map_err(|()| bad())?;
    let token = match (op, presented) {
        (S3OperationId::WriterLockAcquire | S3OperationId::WriterLockBreak, None) => None,
        (
            S3OperationId::WriterLockHeartbeat
            | S3OperationId::WriterLockRelease
            | S3OperationId::WriterLockReconcile,
            Some(v),
        ) => {
            let text = core::str::from_utf8(v.trim_ascii()).map_err(|_| bad())?;
            if text.is_empty() || !text.is_ascii() {
                return Err(bad());
            }
            Some(text.to_owned())
        }
        _ => return Err(bad()),
    };
    let counter = single_header(req, b"x-nv-stx-lock-expected-counter");
    let reason = single_header(req, b"x-nv-stx-lock-reason");
    if op != S3OperationId::WriterLockBreak {
        // SEAM-07 INV-S3-22: a break header on another lock operation is refused, never ignored
        if !matches!(counter, Ok(None)) || !matches!(reason, Ok(None)) {
            return Err(fail(codes::S3_HEADER_UNSUPPORTED));
        }
        return Ok(WriterLockArgs {
            token,
            expected_counter: None,
            reason: None,
        });
    }
    // SEAM-06 INV-LK-08: a break names the counter it breaks and a reason. No registered code is specific to a
    // malformed x-nv-stx-* value, so it is SEAM-02's "not in its canonical text form" (400 InvalidArgument), as a
    // malformed version-id-marker reuses DM_INVALID_ID
    let malformed = || fail(dm::DM_NON_CANONICAL_TEXT);
    let expected = match counter {
        Ok(Some(v)) => expected_counter(v).ok_or_else(malformed)?,
        _ => return Err(malformed()),
    };
    let reason = match reason {
        Ok(Some(v)) => lock_reason(v).ok_or_else(malformed)?,
        _ => return Err(malformed()),
    };
    Ok(WriterLockArgs {
        token,
        expected_counter: Some(expected),
        reason: Some(reason),
    })
}

#[cfg(test)]
#[path = "writer_lock_tests.rs"]
mod writer_lock_tests;

/// A CopyObject's source (SEAM-07 §3.16): a bucket the lb resolves inside the request's own namespace, and a key, both
/// from `x-amz-copy-source` decoded once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopySource {
    /// The source bucket's name, as the header named it.
    pub bucket: Vec<u8>,
    /// The source key, byte-exact.
    pub key: Vec<u8>,
}

/// CopyObject's checks (§3.16), the lb op gate's oracle for it (CopyObject is never normalized; the lb reads the source
/// and writes the destination as a GET and a PUT of its own). Before any lookup: a valid destination, no request body,
/// no header this version cannot honour, and a copy source of the one form §3.16 admits.
///
/// Served: the `COPY` directives only (the destination gets the source's bytes; nothing else is stored yet,
/// OD-MD-33). Refused `501` (`S3_HEADER_UNSUPPORTED`), never ignored (SEAM-07 INV-S3-22): `REPLACE`, any
/// `x-amz-copy-source-*` condition, range or key, `x-amz-meta-*`, `Content-Type`, `Content-MD5`, a `versionId` source,
/// and every header a PUT refuses.
///
/// # Errors
/// `DM_INVALID_NAME`, `S3_KEY_INVALID` or `S3_KEY_TOO_LONG` for the destination; `S3_OPERATION_UNSUPPORTED` for a body;
/// `S3_CUOBJECT_NOT_QUALIFIED`, `S3_HEADER_UNSUPPORTED` or `S3_STORAGE_CLASS_INVALID` for a header; `S3_KEY_INVALID`
/// (`400 InvalidArgument`) for a copy source that is absent, repeated or of any other form (an ARN, a namespace, an
/// alias), `S3_KEY_TOO_LONG` for an over-long source key; `S3_SIGNATURE_MISMATCH` (403) for a copy source outside
/// `SignedHeaders`.
pub fn copy_object_args(req: &ParsedRequest<'_>) -> Result<CopySource, S3Error> {
    target(req)?;
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    let headers = req.headers();
    // SEAM-07 INV-S3-33: a cuObject-selecting request is refused before qualification, as on a PUT
    if headers.iter().any(|&(n, _)| cuobject(n)) {
        return Err(fail(codes::S3_CUOBJECT_NOT_QUALIFIED));
    }
    // SEAM-07 INV-S3-22: what a PUT cannot store, a conditional, or a copy header this version does not serve is an
    // explicit 501, never dropped
    if headers.iter().any(|&(n, v)| {
        od_md_33_refused(n, v)
            || conditional(n)
            || put_header_unsupported(n, v)
            || copy_header_unsupported(n, v)
    }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    if headers.iter().any(|&(n, v)| storage_class_invalid(n, v)) {
        return Err(fail(codes::S3_STORAGE_CLASS_INVALID));
    }
    let value = single(headers, b"x-amz-copy-source")
        .ok()
        .flatten()
        .ok_or_else(|| fail(codes::S3_KEY_INVALID))?;
    // SEAM-07 INV-S3-02: the copy source names the object read, so it counts only when the signature covers it: one
    // outside SignedHeaders is refused before any lookup (SigV4 `SignedHeaderMissing`, 403 SignatureDoesNotMatch),
    // never read from a header a proxy could have added
    let auth = parse_authorization(&raw(req)).map_err(sig)?;
    if !auth.is_signed(b"x-amz-copy-source") {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    let source = copy_source(value)?;
    // a copy onto itself changes nothing a COPY directive could (S3 refuses it 400); REPLACE is not served yet
    if Some(source.bucket.as_slice()) == req.bucket() && Some(source.key.as_slice()) == req.key() {
        return Err(fail(codes::S3_KEY_INVALID));
    }
    Ok(source)
}

/// The copy headers this version does not serve (§3.16): a directive other than `COPY`, every `x-amz-copy-source-*`
/// (conditions, range, customer keys), and the metadata a `COPY` directive would not store.
fn copy_header_unsupported(name: &[u8], value: &[u8]) -> bool {
    let not_copy = |n: &[u8]| name.eq_ignore_ascii_case(n) && !value.eq_ignore_ascii_case(b"COPY");
    starts_with_ci(name, b"x-amz-copy-source-")
        || starts_with_ci(name, b"x-amz-meta-")
        || name.eq_ignore_ascii_case(b"content-type")
        || name.eq_ignore_ascii_case(b"content-md5")
        || not_copy(b"x-amz-metadata-directive")
        || not_copy(b"x-amz-tagging-directive")
}

/// `x-amz-copy-source: /{bucket}/{key}` (the leading `/` optional), decoded once (§3.16). A `?versionId=` source is
/// `501` (no version is read yet, never the current one instead); any other query, a missing key or a name that is not
/// a bucket's (an ARN, a namespace ID, an alias) is `400 InvalidArgument`.
fn copy_source(raw: &[u8]) -> Result<CopySource, S3Error> {
    let bad = || fail(codes::S3_KEY_INVALID);
    let (path, query) = match raw.iter().position(|&c| c == b'?') {
        Some(q) => (
            raw.get(..q).unwrap_or_default(),
            raw.get(q.saturating_add(1)..),
        ),
        None => (raw, None),
    };
    if let Some(q) = query {
        return Err(if starts_with_ci(q, b"versionId=") {
            fail(codes::S3_HEADER_UNSUPPORTED)
        } else {
            bad()
        });
    }
    let path = path.strip_prefix(b"/").unwrap_or(path);
    let decoded = decode_once(path).map_err(|_| bad())?;
    let slash = decoded.iter().position(|&c| c == b'/').ok_or_else(bad)?;
    let bucket = decoded.get(..slash).unwrap_or_default();
    let key = decoded.get(slash.saturating_add(1)..).unwrap_or_default();
    if !bucket_name(bucket) {
        return Err(bad());
    }
    ObjectKey::from_wire_bytes(key).map_err(|e| match e {
        DomainError::KeyTooLong => fail(codes::S3_KEY_TOO_LONG),
        _ => bad(),
    })?;
    Ok(CopySource {
        bucket: bucket.to_vec(),
        key: key.to_vec(),
    })
}

/// An UploadPartCopy's source and part (S4.6, pilot; SEAM-07 §3.15, §3.16): the lb reads the source's bytes (the range,
/// or all of it) and writes them as the part, through the paths a GET and an UploadPart take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartCopy {
    /// The source, as for CopyObject.
    pub source: CopySource,
    /// `x-amz-copy-source-range`, as the inclusive `(first, last)` bytes; `None`: the whole source. Checked against the
    /// source's length only once the lb has resolved it.
    pub range: Option<(u64, u64)>,
    /// `x-amz-copy-source-if-match`: the source's ETag the client read (aws-cli sends it on every part, so the parts
    /// come from one version); the lb compares it with the resolved source's, `412` on a mismatch.
    pub if_match: Option<IfMatch>,
    /// The part number, 1-10,000.
    pub part_number: u16,
    /// The upload.
    pub upload: UploadId,
}

/// UploadPartCopy's checks (S4.6, pilot), the lb op gate's oracle for it (it is never normalized). Before any lookup: a
/// valid destination, its `uploadId` and `partNumber`, no request body, no header this version cannot honour, a copy
/// source of the one form §3.16 admits and, if present, a signed `x-amz-copy-source-range` of the form `bytes=a-b`
/// with `a ≤ b`, and a signed `x-amz-copy-source-if-match` (parsed as `If-Match`; the lb compares it with the source).
/// Refused `501` (`S3_HEADER_UNSUPPORTED`), never ignored (SEAM-07 INV-S3-22): every other `x-amz-copy-source-*`
/// (the other conditions, customer keys), `x-amz-meta-*`, `Content-MD5`, a metadata or tagging directive, a storage
/// class, and every header a PUT refuses.
///
/// # Errors
/// As [`copy_object_args`], plus [`upload_id`]'s and `S3_URI_INVALID` for a part number outside 1-10,000;
/// `S3_COPY_SOURCE_RANGE_INVALID` (400 `InvalidArgument`) for a range of any other form; `S3_SIGNATURE_MISMATCH` (403)
/// for a range outside
/// `SignedHeaders`.
pub fn upload_part_copy_args(req: &ParsedRequest<'_>) -> Result<PartCopy, S3Error> {
    target(req)?;
    let upload = upload_id(req)?;
    let part_number = part_number(req.raw_query())?;
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    let headers = req.headers();
    // SEAM-07 INV-S3-33: a cuObject-selecting request is refused before qualification, as on a PUT
    if headers.iter().any(|&(n, _)| cuobject(n)) {
        return Err(fail(codes::S3_CUOBJECT_NOT_QUALIFIED));
    }
    // SEAM-07 INV-S3-22: what a PUT cannot store, a conditional, or a copy header this version does not serve is an
    // explicit 501, never dropped
    if headers.iter().any(|&(n, v)| {
        od_md_33_refused(n, v)
            || conditional(n)
            || put_header_unsupported(n, v)
            || part_copy_header_unsupported(n)
    }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    let value = single(headers, b"x-amz-copy-source")
        .ok()
        .flatten()
        .ok_or_else(|| fail(codes::S3_KEY_INVALID))?;
    // SEAM-07 INV-S3-02: the source and its range name the bytes read, so each counts only when the signature covers it
    let auth = parse_authorization(&raw(req)).map_err(sig)?;
    if !auth.is_signed(b"x-amz-copy-source") {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    let source = copy_source(value)?;
    let range = match single(headers, b"x-amz-copy-source-range") {
        Ok(None) => None,
        Ok(Some(v)) => {
            if !auth.is_signed(b"x-amz-copy-source-range") {
                return Err(sig(SigV4Error::SignedHeaderMissing));
            }
            Some(copy_range(v)?)
        }
        Err(()) => return Err(fail(codes::S3_COPY_SOURCE_RANGE_INVALID)),
    };
    let if_match = if_match_header(req, b"x-amz-copy-source-if-match")?;
    if if_match.is_some() && !auth.is_signed(b"x-amz-copy-source-if-match") {
        return Err(sig(SigV4Error::SignedHeaderMissing));
    }
    Ok(PartCopy {
        source,
        range,
        if_match,
        part_number,
        upload,
    })
}

/// The copy headers an UploadPartCopy does not serve: every `x-amz-copy-source-*` but the range and `if-match`, the
/// metadata a part cannot carry, the directives, and a storage class (a part has none of its own).
fn part_copy_header_unsupported(name: &[u8]) -> bool {
    (starts_with_ci(name, b"x-amz-copy-source-")
        && !name.eq_ignore_ascii_case(b"x-amz-copy-source-range")
        && !name.eq_ignore_ascii_case(b"x-amz-copy-source-if-match"))
        || starts_with_ci(name, b"x-amz-meta-")
        || name.eq_ignore_ascii_case(b"content-md5")
        || name.eq_ignore_ascii_case(b"x-amz-metadata-directive")
        || name.eq_ignore_ascii_case(b"x-amz-tagging-directive")
        || name.eq_ignore_ascii_case(b"x-amz-storage-class")
}

/// `x-amz-copy-source-range: bytes=a-b`, `a ≤ b`, as `(a, b)`; any other form is `S3_COPY_SOURCE_RANGE_INVALID`
/// (400 `InvalidArgument`, as AWS and MinIO answer it).
fn copy_range(v: &[u8]) -> Result<(u64, u64), S3Error> {
    let bad = || fail(codes::S3_COPY_SOURCE_RANGE_INVALID);
    let num = |s: &[u8]| -> Option<u64> {
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        core::str::from_utf8(s).ok()?.parse().ok()
    };
    let rest = v.strip_prefix(b"bytes=").ok_or_else(bad)?;
    let dash = rest.iter().position(|&c| c == b'-').ok_or_else(bad)?;
    let first = rest.get(..dash).and_then(num).ok_or_else(bad)?;
    let last = rest
        .get(dash.saturating_add(1)..)
        .and_then(num)
        .ok_or_else(bad)?;
    if first > last {
        return Err(bad());
    }
    Ok((first, last))
}

/// The bucket and key of an object operation.
fn target(req: &ParsedRequest<'_>) -> Result<(String, ObjectKey), S3Error> {
    let bucket = req
        .bucket()
        .filter(|b| bucket_name(b))
        .ok_or_else(|| fail(dm::DM_INVALID_NAME))?;
    let bucket = String::from_utf8(bucket.to_vec()).map_err(|_| fail(dm::DM_INVALID_NAME))?;
    let key = req.key().ok_or_else(|| fail(codes::S3_KEY_INVALID))?;
    let key = ObjectKey::from_wire_bytes(key).map_err(|e| match e {
        DomainError::KeyTooLong => fail(codes::S3_KEY_TOO_LONG),
        _ => fail(codes::S3_KEY_INVALID),
    })?;
    Ok((bucket, key))
}

fn put_args(req: &ParsedRequest<'_>, ev: &VerifiedRequestEvidence) -> Result<PutArgs, S3Error> {
    put_args_with(req, ev, false, false)
}

/// [`put_args`], with `cuobject_put` admitting a signed `x-amz-rdma-token` on PutObject
/// ([`Cp021Adapter::with_cuobject_put`]): the object length is then the admitted `x-amz-decoded-content-length`.
/// `whole_put`: a whole PutObject (`false`: an UploadPart). Both admit a signed `x-nv-stx-lock-token`
/// ([`put_lock_token`]; S4.6 slice 3 the PUT's, S5.12 step 2b the part's).
fn put_args_with(
    req: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
    cuobject_put: bool,
    whole_put: bool,
) -> Result<PutArgs, S3Error> {
    let unsupported = || fail(codes::S3_HEADER_UNSUPPORTED);
    let mut user_metadata: Vec<(String, String)> = Vec::new();
    let mut total: usize = 0;
    let headers = req.headers();
    // The refusal is chosen by precedence over all headers, never by header order (§3.23 "Other §3.10 headers"):
    // cuObject, then a named-header 501, then the storage class, then the user-metadata checks below.
    // SEAM-07 INV-S3-33: a cuObject-selecting PUT is refused before qualification, never relayed as an HTTPS body;
    // the development-only cuObject PUT (RDMA R3) is admitted only with the adapter's flag and its own rule
    let cuobject_len = if headers.iter().any(|&(n, _)| cuobject(n)) {
        if !cuobject_put {
            return Err(fail(codes::S3_CUOBJECT_NOT_QUALIFIED));
        }
        Some(cuobject_put_admitted(req)?)
    } else {
        None
    };
    let trailer = trailer_algorithm(req, ev.payload)?;
    // q143: a whole PutObject with a single-shot body (no aws-chunked mode, no cuObject) serves x-amz-checksum-sha256,
    // validated against the body and not stored (OD-MD-33 (a)), and an x-amz-sdk-checksum-algorithm naming SHA256
    // beside it. UploadPart, the aws-chunked header form and every other algorithm stay refused
    let header_sha256 = whole_put
        && cuobject_len.is_none()
        && !matches!(ev.payload, PayloadMode::Streaming { .. })
        && has_checksum_sha256(req);
    // S4.3 row 45: an UploadPart with a single-shot body serves x-amz-checksum-crc32c (and an
    // x-amz-sdk-checksum-algorithm naming CRC32C beside it), validated against the part and stored as its checksum.
    // Every other algorithm's header form and the aws-chunked header form stay refused
    let header_crc32c = !whole_put
        && cuobject_len.is_none()
        && !matches!(ev.payload, PayloadMode::Streaming { .. })
        && has_checksum_crc32c(req);
    let served_checksum = |n: &[u8], v: &[u8]| {
        let sdk_names = |alg| {
            n.eq_ignore_ascii_case(b"x-amz-sdk-checksum-algorithm")
                && checksum::Algorithm::from_sdk_name(v.trim_ascii()) == Some(alg)
        };
        (header_sha256
            && (n.eq_ignore_ascii_case(CHECKSUM_SHA256) || sdk_names(checksum::Algorithm::Sha256)))
            || (header_crc32c
                && (n.eq_ignore_ascii_case(CHECKSUM_CRC32C)
                    || sdk_names(checksum::Algorithm::Crc32c)))
    };
    // SEAM-07 INV-S3-22: a header whose meaning cannot be stored yet (OD-MD-33), a conditional, or a §3.10 header
    // this version does not serve is an explicit 501, never dropped (no false SSE, ACL, lock or tagging claim)
    // S4.6: a PutObject's x-amz-tagging is served (stored as the version's tag set), so it is a PUT-refused header
    // this check passes; the lb takes the set from tagging::put_tagging. Slice 3: a whole PutObject's lock token is
    // the other (the lb takes it from put_lock_token); S5.12 step 2b: an UploadPart's too (SEAM-06 §3.9: parts carry
    // the owner's token while the key is locked)
    // S3 If-None-Match: a whole PutObject serves `If-None-Match: *` (Conditions.if_none_match_any); an UploadPart
    // refuses it, and every other conditional form stays refused on both
    if headers.iter().any(|&(n, v)| {
        (od_md_33_refused(n, v) && !names_the_trailer(n, v, trailer) && !served_checksum(n, v))
            || (conditional(n) && !(whole_put && if_none_match_star(n, v)))
            || (put_header_unsupported(n, v)
                && !n.eq_ignore_ascii_case(b"x-amz-tagging")
                && !lock_token_header(n))
    }) {
        return Err(unsupported());
    }
    // SEAM-07 INV-S3-20: the served checksum is signed and well formed before any body byte (403, then 400); the body
    // validator compares it with the body's SHA-256 before the permit
    if header_sha256 {
        put_checksum_sha256(req, ev.payload)?;
    }
    if header_crc32c {
        part_checksum_crc32c(req, ev.payload)?;
    }
    // SEAM-06 INV-LK-17: a malformed token on a whole PutObject or an UploadPart is the one LK_TOKEN_INVALID, before any
    // dispatch
    put_lock_token(req)?;
    // SEAM-07 INV-S3-22: a storage class other than STANDARD is refused precisely, never stored as STANDARD
    if headers.iter().any(|&(n, v)| storage_class_invalid(n, v)) {
        return Err(fail(codes::S3_STORAGE_CLASS_INVALID));
    }
    // SEAM-07 INV-S3-11: a tag set outside S3's bounds is refused at normalization, before any dispatch
    crate::tagging::put_tagging(req)?;
    for &(name, value) in headers {
        if starts_with_ci(name, b"x-amz-meta-") {
            let n = name
                .get(b"x-amz-meta-".len()..)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let name_ok =
                !n.is_empty() && n.len() <= META_NAME_MAX && n.iter().all(|&b| is_tchar(b));
            let value_ok = value.is_empty() || printable(value, META_TOTAL_MAX);
            if !name_ok || !value_ok {
                return Err(unsupported());
            }
            total = total.saturating_add(n.len()).saturating_add(value.len());
            let n = String::from_utf8(n).map_err(|_| unsupported())?;
            let v = String::from_utf8(value.to_vec()).map_err(|_| unsupported())?;
            if user_metadata.iter().any(|(m, _)| *m == n) {
                return Err(unsupported());
            }
            user_metadata.push((n, v));
        }
    }
    // SEAM-07 INV-S3-36: user metadata at most 2,048 bytes, refused precisely, never truncated
    if total > META_TOTAL_MAX {
        return Err(fail(codes::S3_METADATA_TOO_LARGE));
    }
    user_metadata.sort();
    let content_length = match (cuobject_len, ev.payload, req.framing()) {
        (Some(n), _, _) => n,
        (None, PayloadMode::Streaming { .. }, Framing::Length(_) | Framing::Chunked) => {
            decoded_length(req)?
        }
        (None, PayloadMode::SignedSha256(_) | PayloadMode::Unsigned, Framing::Length(n)) => n,
        _ => return Err(fail(codes::S3_MISSING_CONTENT_LENGTH)),
    };
    let content_md5 = match single(req.headers(), b"content-md5") {
        Ok(None) => None,
        Ok(Some(v)) => Some(base64_md5(v).ok_or_else(|| fail(codes::S3_DIGEST_MALFORMED))?),
        Err(()) => return Err(fail(codes::S3_DIGEST_MALFORMED)),
    };
    let content_type = match single(req.headers(), b"content-type") {
        Ok(None) => None,
        Ok(Some(v)) if printable(v, CONTENT_TYPE_MAX) => {
            Some(String::from_utf8(v.to_vec()).map_err(|_| unsupported())?)
        }
        _ => return Err(unsupported()),
    };
    Ok(PutArgs {
        content_length,
        content_md5,
        content_type,
        user_metadata,
    })
}

/// A key DELETE's checks (XO ruling R2): no request body, and no conditional, SSE, writer-lock token (S4.6 slice 3:
/// owed) or other header this version cannot honour (SEAM-07 INV-S3-22: an explicit 501, never ignored). The GOVERNANCE
/// bypass header is accepted only where it can act, `bypass_ok`: a DELETE naming a version (S4.6, SEAM-07 §3.17; the lb
/// reads it once, `retention::bypass_governance`, and asks SEAM-14 for `s3:BypassGovernanceRetention`).
fn delete_args(req: &ParsedRequest<'_>, bypass_ok: bool) -> Result<(), S3Error> {
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    if req.headers().iter().any(|&(n, _)| {
        conditional(n)
            || refused_on_any_op(n)
            || lock_token_header(n)
            || (!bypass_ok && n.eq_ignore_ascii_case(b"x-amz-bypass-governance-retention"))
            || n.eq_ignore_ascii_case(b"x-amz-mfa")
    }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    Ok(())
}

/// A CreateMultipartUpload's checks (pilot multipart): no request body, and no conditional, SSE, ACL, Object Lock,
/// tagging or other header a PUT refuses (SEAM-07 INV-S3-22: an explicit 501, never ignored). One
/// `x-amz-checksum-algorithm` naming a served algorithm is accepted ([`create_checksum_algorithm`]): the upload records
/// it and every part's checksum must name it. A signed `x-nv-stx-lock-token` is accepted (S5.12 step 2b,
/// [`put_lock_token`]): the lock holder initiates on its locked key.
fn create_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    create_checksum_algorithm(req)?;
    if req.headers().iter().any(|&(n, v)| {
        cuobject(n)
            || (od_md_33_refused(n, v) && !n.eq_ignore_ascii_case(b"x-amz-checksum-algorithm"))
            || conditional(n)
            || (put_header_unsupported(n, v) && !lock_token_header(n))
    }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    // SEAM-06 INV-LK-17: a malformed token is the one LK_TOKEN_INVALID, before any dispatch
    put_lock_token(req)?;
    if req
        .headers()
        .iter()
        .any(|&(n, v)| storage_class_invalid(n, v))
    {
        return Err(fail(codes::S3_STORAGE_CLASS_INVALID));
    }
    Ok(())
}

/// The checksum algorithm a CreateMultipartUpload requests (`x-amz-checksum-algorithm`; a stock aws-cli 2.31.35
/// `aws s3 cp` sends `CRC64NVME`), `None` when it requests none. The lb carries it to storage, which records it on the
/// upload.
///
/// # Errors
/// `S3_HEADER_UNSUPPORTED` (`501`) for an algorithm not served (SHA1) or the header sent twice (SEAM-07 INV-S3-22).
pub fn create_checksum_algorithm(
    req: &ParsedRequest<'_>,
) -> Result<Option<checksum::Algorithm>, S3Error> {
    match single(req.headers(), b"x-amz-checksum-algorithm") {
        Ok(None) => Ok(None),
        Ok(Some(v)) => checksum::Algorithm::from_sdk_name(v.trim_ascii())
            .map(Some)
            .ok_or_else(|| fail(codes::S3_HEADER_UNSUPPORTED)),
        Err(()) => Err(fail(codes::S3_HEADER_UNSUPPORTED)),
    }
}

/// The checksum algorithm an UploadPart's checksum names: its aws-chunked trailer's, or CRC32C for a single-shot part
/// with a signed `x-amz-checksum-crc32c` header (S4.3 row 45; the body validator compares either value with the
/// checksum it computes before the permit), `None` for a part without one. Storage refuses a part naming another
/// algorithm than its upload's.
///
/// # Errors
/// As the trailer checks of a PUT (`S3_HEADER_UNSUPPORTED`, `S3_CHUNK_FRAMING_INVALID`), and the header's
/// ([`part_checksum_crc32c`]).
pub fn part_checksum_algorithm(
    req: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
) -> Result<Option<checksum::Algorithm>, S3Error> {
    match trailer_algorithm(req, ev.payload)? {
        Some(alg) => Ok(Some(alg)),
        None => Ok(part_checksum_crc32c(req, ev.payload)?.map(|_| checksum::Algorithm::Crc32c)),
    }
}

/// An UploadPart's `partNumber`: exactly one, a decimal 1..=10,000 with no sign or leading zero.
///
/// # Errors
/// `S3_URI_INVALID` (400) for an absent, repeated or out-of-range value.
fn part_number(raw_query: &[u8]) -> Result<u16, S3Error> {
    let bad = || fail(codes::S3_URI_INVALID);
    let mut found: Option<u16> = None;
    for p in raw_query.split(|b| *b == b'&') {
        let Some(value) = p.strip_prefix(b"partNumber=") else {
            continue;
        };
        if found.is_some() || value.first() == Some(&b'0') || value.len() > 5 {
            return Err(bad());
        }
        let n = core::str::from_utf8(value)
            .ok()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|n| (1..=10_000).contains(n))
            .ok_or_else(bad)?;
        found = Some(n);
    }
    found.ok_or_else(bad)
}

fn get_args(req: &ParsedRequest<'_>) -> Result<GetArgs, S3Error> {
    get_args_with(req, false)
}

/// [`get_args`], with `cuobject_get` admitting a signed `x-amz-rdma-token` ([`Cp021Adapter::with_cuobject_get`]).
fn get_args_with(req: &ParsedRequest<'_>, cuobject_get: bool) -> Result<GetArgs, S3Error> {
    let unsupported = || fail(codes::S3_HEADER_UNSUPPORTED);
    // SEAM-07 INV-S3-33: a cuObject-selecting GET is refused before qualification, never served as an HTTPS body;
    // the development-only provider path admits a signed token (OD-S3-24, OD-S3-29; XO ruling, 7 November 2026)
    if req.headers().iter().any(|&(n, _)| cuobject(n)) {
        if !cuobject_get {
            return Err(fail(codes::S3_CUOBJECT_NOT_QUALIFIED));
        }
        cuobject_get_admitted(req)?;
    }
    // SEAM-07 INV-S3-22: SSE-C, the other any-operation refusals of §3.10 and the processing-state opt-in (§3.19, not
    // carried by the 0.3 model) are explicit 501s on a GET
    // `If-Match` is the one precondition served (normalize carries it; the lb checks it against the pinned version);
    // the other three stay 501 until they are evaluated
    if req.headers().iter().any(|&(n, _)| {
        (conditional(n) && !n.eq_ignore_ascii_case(b"if-match"))
            || refused_on_any_op(n)
            || n.eq_ignore_ascii_case(b"x-nv-stx-processing-state")
    }) {
        return Err(unsupported());
    }
    // SEAM-07 INV-S3-22: `x-amz-checksum-mode: ENABLED` is accepted and returns no checksum, which is true only while
    // no checksum is stored: a PutObject's signed x-amz-checksum-sha256 header (q143) and a trailer checksum are
    // validated, never stored (SEAM-03 OD-MD-33 (a)), and every other header checksum is refused (§3.23 OD-MD-33
    // interim); storing checksums must change this in the same change
    let range = match single(req.headers(), b"range") {
        Ok(None) => None,
        // SEAM-07 INV-S3-22: anything but one well-formed range is refused, never served as the whole object
        Ok(Some(v)) => Some(range(v).ok_or_else(unsupported)?),
        Err(()) => return Err(unsupported()),
    };
    Ok(GetArgs { range })
}

/// A GET's or HEAD's `If-Match` (RFC 9110 §13.1.1): `*`, or a comma-separated list of entity tags, quoted (`"x"`,
/// `W/"x"`) or, leniently, bare. Absent: `None`. Anything else, an empty list or a repeated header included, is a 501:
/// a precondition that cannot be read is never dropped, so the request is never served unconditionally.
fn if_match(req: &ParsedRequest<'_>) -> Result<Option<IfMatch>, S3Error> {
    if_match_header(req, b"if-match")
}

/// [`if_match`] of header `name` (`If-Match`, or an UploadPartCopy's `x-amz-copy-source-if-match`, which S3 compares
/// with the source's ETag the same way).
fn if_match_header(req: &ParsedRequest<'_>, name: &[u8]) -> Result<Option<IfMatch>, S3Error> {
    let unsupported = || fail(codes::S3_HEADER_UNSUPPORTED);
    let v = match single(req.headers(), name) {
        Ok(None) => return Ok(None),
        Ok(Some(v)) => v,
        Err(()) => return Err(unsupported()),
    };
    let v = core::str::from_utf8(v).map_err(|_| unsupported())?.trim();
    if v == "*" {
        return Ok(Some(IfMatch::Any));
    }
    let mut tags = Vec::new();
    for t in v.split(',').map(str::trim) {
        let (weak, rest) = t.strip_prefix("W/").map_or((false, t), |r| (true, r));
        let inner = match rest.strip_prefix('"') {
            Some(q) => q.strip_suffix('"').ok_or_else(unsupported)?,
            None if !weak => rest,
            None => return Err(unsupported()),
        };
        if inner.is_empty() || inner.bytes().any(|b| b == b'"' || !b.is_ascii_graphic()) {
            return Err(unsupported());
        }
        // a weak tag is kept whole, so it never equals a stored strong tag
        tags.push(if weak { t.as_bytes() } else { inner.as_bytes() }.to_vec());
    }
    Ok(Some(IfMatch::Tags(tags)))
}

/// The `<Message>` of a code rendered to an S3 client (SEAM-20 §3.20): its registry template, or, while the
/// `SafeDetail` placeholder renderer does not exist (`map/problem.rs`), the kind's title for a template with a
/// placeholder, so a raw `{param}` is never sent.
pub(crate) fn s3_message(
    code_name: &'static str,
    template: &'static str,
    kind: ErrorKind,
) -> &'static str {
    if template.contains('{') {
        tracing::warn!(
            err.code = code_name,
            err.kind = kind.public_code(),
            "s3: a message template with a placeholder is rendered as its kind's title"
        );
        return kind.title();
    }
    template
}

/// The S3 `Code` and `Message` an error renders with, for an error document and for a DeleteObjects `<Error>` entry
/// alike. An internal error is `InternalError` with `ERR_INTERNAL`'s message, nothing else (SEAM-20 INV-ERR-05); its
/// registered code goes to the log only.
pub(crate) fn error_mapping(e: &NvStxError, resource: S3Resource) -> (&'static str, &'static str) {
    let mapping = to_s3(e, resource);
    if mapping.http == 500 || mapping.code == "InternalError" {
        tracing::error!(
            err.code = e.entry().map_or("unregistered", |en| en.name()),
            err.kind = e.kind().public_code(),
            err.retry = e.retry().name(),
            err.effect = e.effect().name(),
            resource = ?resource,
            "s3: an internal error rendered as InternalError; the client sees the request id only"
        );
        let message = lookup(err::ERR_INTERNAL).map_or(INTERNAL_FALLBACK, |en| en.message());
        return (mapping.code, message);
    }
    let message = e.entry().map_or(INTERNAL_FALLBACK, |en| {
        s3_message(en.name(), en.message(), en.kind())
    });
    (mapping.code, message)
}

pub(crate) fn xml_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

/// Render stored user metadata on a GET (SEAM-07 §3.10, Q7). A name is rendered only if it is an RFC 9110 token, and
/// a value only if it is an RFC 9110 field-value; any other entry is omitted and counted, and `x-amz-missing-meta:
/// <n>` is appended when `n` is not zero. The GET never fails and no byte is escaped. Returns `n`.
pub fn render_user_metadata(entries: &[(&[u8], &[u8])], out: &mut Vec<(Vec<u8>, Vec<u8>)>) -> u32 {
    let mut missing: u32 = 0;
    for &(name, value) in entries {
        let name_ok = !name.is_empty() && name.iter().all(|&b| is_tchar(b));
        if name_ok && is_field_value(value) {
            let mut n = b"x-amz-meta-".to_vec();
            n.extend_from_slice(name);
            out.push((n, value.to_vec()));
        } else {
            missing = missing.saturating_add(1);
        }
    }
    if missing != 0 {
        out.push((
            b"x-amz-missing-meta".to_vec(),
            missing.to_string().into_bytes(),
        ));
    }
    missing
}

/// The `x-amz-meta-*` lines of a GET or HEAD: [`render_user_metadata`] over the stored entries (an entry a header
/// cannot carry is omitted and counted in `x-amz-missing-meta`, never escaped and never a failure).
fn meta_headers(stored: &[(&[u8], &[u8])]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::with_capacity(stored.len());
    // SEAM-07 INV-S3-14: only the version's own stored entries, through the §3.10 Q7 rules; nothing is rewritten
    let _ = render_user_metadata(stored, &mut out);
    out
}

impl ProtocolAdapter for Cp021Adapter {
    fn adapter_digest(&self) -> ArtifactDigest {
        self.digest
    }

    fn instance_generation(&self) -> NonZeroU64 {
        self.generation
    }
}

// SEAM-07 INV-S3-46: CP-021 contains no commit protocol; it verifies and normalizes, and the kernel publishes
// SEAM-07 INV-S3-02: SigV4 is verified over the original bytes parse_head stored, never a rebuilt or normalized head
impl S3ProtocolAdapter for Cp021Adapter {
    fn parse_head<'a>(
        &self,
        conn: &ConnectionContext<'_>,
        head: &'a [u8],
    ) -> Result<ParsedRequest<'a>, S3Error> {
        let (rh, head_len) =
            parse_http_head(head, &DEFAULT_LIMITS).map_err(|e| fail(head_code(e)))?;
        let authority = rh.header(b"host").unwrap_or_default();
        let host = host_of(authority);
        // SEAM-07 INV-S3-04: Host is checked against SNI on every request, before anything else
        if !host.eq_ignore_ascii_case(conn.sni_host) {
            return Err(fail(net::NET_MISDIRECTED));
        }
        match conn.state {
            EndpointStateView::Active => {}
            EndpointStateView::Suspended => return Err(fail(codes::S3_ENDPOINT_SUSPENDED)),
            EndpointStateView::Pending | EndpointStateView::Retired => {
                return Err(fail(net::NET_MISDIRECTED));
            }
        }
        let headers: Vec<(&'a [u8], &'a [u8])> =
            rh.headers.iter().map(|h| (h.name, h.value)).collect();
        let sigv4_head = RawRequestHead {
            method: rh.method,
            raw_path: rh.path,
            raw_query: rh.query.unwrap_or_default(),
            headers: &headers,
        };
        // SEAM-07 INV-S3-25: the Authorization refusals, unsigned x-nv-stx-* included, run before any lookup
        let auth = parse_authorization(&sigv4_head).map_err(sig)?;
        let (access_key_id, date, region) = scope(&sigv4_head, &auth, conn.signing_region)?;
        let addressing = addressing(host, conn.endpoint_alias).map_err(fail)?;
        let decoded = decode_once(rh.path).map_err(|_| fail(codes::S3_URI_INVALID))?;
        let copy_source = rh.header(b"x-amz-copy-source").is_some();
        let (op, bucket, key) = match classify(rh.method, &decoded, rh.query, copy_source) {
            Classified::Op { op, bucket, key } => (
                operation_id(op),
                bucket.map(<[u8]>::to_vec),
                key.map(<[u8]>::to_vec),
            ),
            // SEAM-07 INV-S3-22: an operation outside the served subset is an explicit 501
            Classified::NotImplemented => return Err(fail(codes::S3_OPERATION_UNSUPPORTED)),
        };
        let framing = match rh.framing {
            BodyFraming::None => Framing::None,
            BodyFraming::Length(n) => Framing::Length(n),
            BodyFraming::Chunked => Framing::Chunked,
        };
        Ok(ParsedRequest::new(ParsedParts {
            head_len,
            method: rh.method,
            raw_path: rh.path,
            raw_query: rh.query.unwrap_or_default(),
            headers,
            authority,
            framing,
            expect_continue: rh.expect_continue,
            keep_alive: rh.keep_alive,
            op,
            bucket,
            key,
            addressing,
            access_key_id,
            date,
            region,
            request_id: conn.request_id,
        }))
    }

    fn precheck_time(&self, req: &ParsedRequest<'_>, now: &QualifiedNow) -> Result<(), S3Error> {
        let bad = || fail(codes::S3_AUTH_HEADER_MALFORMED);
        let amz_date = single(req.headers(), b"x-amz-date")
            .map_err(|()| bad())?
            .ok_or_else(bad)?;
        let (_, request_time_ms) = parse_amz_date(amz_date).map_err(sig)?;
        sigv4::check_skew(request_time_ms, now).map_err(sig)
    }

    fn verify(
        &self,
        req: &ParsedRequest<'_>,
        conn: &ConnectionContext<'_>,
        keys: &dyn SigningKeyProvider,
        now: &QualifiedNow,
    ) -> Result<VerifiedRequestEvidence, S3Error> {
        let head = raw(req);
        let auth = parse_authorization(&head).map_err(sig)?;
        // SEAM-07 INV-S3-02: the key looked up is the one the signature names: the Authorization this call parses must
        // agree with the scope `parse_head` classified (access key, date, region), else the grant would be fetched for
        // one key and checked against another's header; a disagreement is a defect, never a lookup (#673 SECURITY
        // low-2, P5-3d-2)
        if auth.access_key_id != req.access_key_id().as_str().as_bytes()
            || &auth.date != req.date().as_bytes()
            || auth.region != req.region().as_str().as_bytes()
        {
            tracing::error!(
                "s3: the Authorization scope verify parsed differs from the one parse_head classified"
            );
            return Err(fail(err::ERR_INTERNAL));
        }
        let grant = keys
            .signing_key(
                &conn.endpoint,
                req.access_key_id(),
                req.date(),
                req.region(),
            )
            .map_err(|e| S3Error::new(e.0))?;
        // SEAM-14 INV-AUZ-18: binding check 3 (Active, unexpired) at the head only: a grant past its not_after_ms
        // (SEAM-14 §3.8 L834, a validity bound, not a deadline) is never used; measured on the protective side
        // (QualifiedNow.upper), and answered like a revoked credential, which renders as an unknown one
        let expired = u64::try_from(now.upper().as_millis())
            .map_or(true, |upper| grant.not_after_ms <= upper);
        if expired {
            return Err(fail(auz::AUZ_CREDENTIAL_REVOKED));
        }
        let expect = Expect {
            region: conn.signing_region.as_str().as_bytes(),
            now,
        };
        let verified = verify_header(
            &head,
            &auth,
            &grant.k_signing,
            &expect,
            &mut Scratch::default(),
        )
        .map_err(sig)?;
        // SEAM-07 INV-S3-03: the credential's namespace is the endpoint's, else 403 with no detail; checked after the
        // signature (§3.5 step 8, "after SigV4"), so that answer needs a valid signature
        if grant.namespace_id != conn.endpoint.scope.namespace {
            return Err(fail(auz::AUZ_NAMESPACE_MISMATCH));
        }
        let payload = match verified.payload {
            sigv4::PayloadMode::SignedSha256(d) => PayloadMode::SignedSha256(d),
            sigv4::PayloadMode::Unsigned => PayloadMode::Unsigned,
            sigv4::PayloadMode::Streaming {
                chunk_signed,
                trailer,
            } => PayloadMode::Streaming {
                chunk_signed,
                trailer,
            },
        };
        let signed_headers = auth
            .signed_headers()
            .split(|&c| c == b';')
            .map(|h| String::from_utf8_lossy(h).into_owned())
            .collect();
        let request_time_ms = u64::try_from(verified.request_time_ms)
            .map_err(|_| fail(codes::S3_AUTH_HEADER_MALFORMED))?;
        let ep = conn.endpoint;
        Ok(VerifiedRequestEvidence {
            adapter_digest: self.digest,
            adapter_instance_generation: self.generation,
            endpoint: ep.binding.endpoint,
            endpoint_generation: ep.binding.generation,
            tenant: ep.scope.tenant,
            namespace: ep.scope.namespace,
            credential: grant.credential.id,
            credential_generation: grant.credential.generation,
            principal: grant.principal,
            auth_form: AuthForm::Header,
            payload,
            signed_headers,
            request_time_ms,
            sni_host: String::from_utf8_lossy(conn.sni_host).to_ascii_lowercase(),
            authority: String::from_utf8_lossy(req.authority()).into_owned(),
            addressing: req.addressing(),
            transport: conn.transport,
            source: conn.source,
        })
    }

    fn normalize(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
    ) -> Result<NormalizedOperation, S3Error> {
        let (args, body) = match req.op() {
            S3OperationId::PutObject => {
                let put = put_args_with(req, ev, self.cuobject_put, true)?;
                let declared_length = put.content_length;
                (
                    OperationArgs::PutObject(put),
                    BodyPlan::Relay { declared_length },
                )
            }
            S3OperationId::GetObject => (
                OperationArgs::GetObject(get_args_with(req, self.cuobject_get)?),
                BodyPlan::None,
            ),
            // XO ruling R2: a key DELETE of the current version, or (S4.6 slice 3c) of the one `versionId` names (the
            // classifier admits no other query on it); a request body or an unsupported header is refused, never ignored
            S3OperationId::DeleteObject => {
                delete_args(req, req.version_selected())?;
                (OperationArgs::DeleteObject, BodyPlan::None)
            }
            // pilot multipart (row L): what the target carries is checked here (an upload ID that is not canonical is
            // NoSuchUpload before any lookup), the rest by each step's own checks
            S3OperationId::CreateMultipartUpload => {
                create_args(req)?;
                (OperationArgs::CreateMultipartUpload, BodyPlan::None)
            }
            S3OperationId::UploadPart => {
                upload_id(req)?;
                let part_number = part_number(req.raw_query())?;
                let put = put_args(req, ev)?;
                let declared_length = put.content_length;
                (
                    OperationArgs::UploadPart(PartArgs {
                        part_number,
                        content_length: put.content_length,
                        content_md5: put.content_md5,
                    }),
                    BodyPlan::Relay { declared_length },
                )
            }
            // the part list is the request body, which the lb reads and bounds itself (complete::parse_complete)
            S3OperationId::CompleteMultipartUpload => {
                upload_id(req)?;
                // `If-None-Match: *` is served (Conditions.if_none_match_any), every other conditional form refused
                let refused = |n: &[u8], v: &[u8]| {
                    (conditional(n) && !if_none_match_star(n, v)) || refused_on_any_op(n)
                };
                if req.headers().iter().any(|&(n, v)| refused(n, v)) {
                    return Err(fail(codes::S3_HEADER_UNSUPPORTED));
                }
                // SEAM-06 INV-LK-17: S5.12 step 2b, a signed lock token on a Complete is the holder's (SEAM-06 §3.9
                // rows 7-9, taken by the lb from put_lock_token); a malformed one is the one LK_TOKEN_INVALID
                put_lock_token(req)?;
                (OperationArgs::CompleteMultipartUpload, BodyPlan::None)
            }
            S3OperationId::AbortMultipartUpload => {
                upload_id(req)?;
                delete_args(req, false)?;
                (OperationArgs::AbortMultipartUpload, BodyPlan::None)
            }
            // a HEAD takes a GET's headers and refusals (§3.9 `HeadObject(GetArgs)`)
            S3OperationId::HeadObject => {
                let head = get_args(req)?;
                // SEAM-07 INV-S3-22: a ranged HEAD (206 on AWS) is not served yet, and never answered as the whole
                // object
                if head.range.is_some() {
                    return Err(fail(codes::S3_HEADER_UNSUPPORTED));
                }
                (OperationArgs::HeadObject(head), BodyPlan::None)
            }
            // SEAM-07 INV-S3-22: only PutObject, GetObject, HeadObject, DeleteObject and the four pilot multipart steps
            // are normalized in this version (§3.9.1)
            _ => return Err(fail(codes::S3_OPERATION_UNSUPPORTED)),
        };
        // Per SEAM-07 §3.11, a GET's or HEAD's If-Match; a whole PutObject's or a Complete's `If-None-Match: *` (their
        // checks above refused every other precondition)
        let conditions = match &args {
            OperationArgs::GetObject(_) | OperationArgs::HeadObject(_) => Conditions {
                if_match: if_match(req)?,
                ..Conditions::default()
            },
            OperationArgs::PutObject(_) | OperationArgs::CompleteMultipartUpload => Conditions {
                if_none_match_any: has_if_none_match_star(req),
                ..Conditions::default()
            },
            _ => Conditions::default(),
        };
        let (bucket, key) = target(req)?;
        // S4.6 slice 3a: a GET or HEAD may name one version; slice 3c: a key DELETE too (the classifier admits
        // `versionId` on those three only)
        let version = match &args {
            OperationArgs::GetObject(_)
            | OperationArgs::HeadObject(_)
            | OperationArgs::DeleteObject => version_selector(req.raw_query())?,
            _ => PublicVersionSelector::Current,
        };
        Ok(NormalizedOperation {
            op: req.op(),
            request_id: *req.request_id(),
            evidence: ev.clone(),
            bucket,
            key,
            version,
            args,
            body,
            required_capabilities: Vec::new(),
            conditions,
        })
    }

    fn body_validator(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        keys: &dyn SigningKeyProvider,
    ) -> Result<Box<dyn BodyValidator>, S3Error> {
        validator(req, ev, keys, false)
    }

    fn body_validator_crc32c(
        &self,
        req: &ParsedRequest<'_>,
        ev: &VerifiedRequestEvidence,
        keys: &dyn SigningKeyProvider,
    ) -> Result<Box<dyn BodyValidator>, S3Error> {
        validator(req, ev, keys, true)
    }

    fn render_error(
        &self,
        error: &S3Error,
        target: ErrorTarget,
        request_id: &RequestId,
    ) -> S3Response {
        let resource = target.resource();
        let e: &NvStxError = error.error();
        let mapping = to_s3(e, resource);
        let rid = request_id.to_text();
        let internal = mapping.http == 500 || mapping.code == "InternalError";
        let message = if internal {
            // SEAM-20 INV-ERR-05: an InternalError carries the S3 code, ERR_INTERNAL's message and the request ID,
            // nothing else (§3.20, nv-stx's conditions); the registered code goes to the log only
            tracing::error!(
                err.code = error.code_name(),
                err.kind = e.kind().public_code(),
                err.retry = e.retry().name(),
                err.effect = e.effect().name(),
                resource = ?resource,
                req = %rid,
                "s3: an internal error rendered as InternalError; the client sees the request id only"
            );
            lookup(err::ERR_INTERNAL).map_or(INTERNAL_FALLBACK, |en| en.message())
        } else {
            e.entry().map_or(INTERNAL_FALLBACK, |en| {
                s3_message(en.name(), en.message(), en.kind())
            })
        };
        let retry_after = match (mapping.retry_after, e.retry_after()) {
            (RetryAfterRule::Never, _) | (RetryAfterRule::WhenHintKnown, None) => None,
            (_, Some(hint)) => Some(hint.as_secs_ceil().clamp(1, RETRY_AFTER_MAX_S)),
            (RetryAfterRule::Always, None) => Some(1),
        };
        // SEAM-07 INV-S3-40: every response carries x-amz-request-id, the canonical rq_ text, equal to <RequestId>;
        // no x-amz-id-2 and an empty <HostId/> until the SEAM-13 member secret exists (§3.22)
        let mut headers = vec![("x-amz-request-id", rid.clone())];
        if let Some(s) = retry_after {
            headers.push(("Retry-After", s.to_string()));
        }
        // SEAM-07 INV-S3-14: x-nv-stx-error-code (§3.22) names a registered code only when the exposed list holds it,
        // never on an InternalError, and never a code `check_exposable` refuses (credential, binding, concealed)
        if !internal
            && EXPOSED_CODES.contains(&e.code())
            && nv_stx_s3::exposure::check_exposable(error.code_name()).is_ok()
        {
            headers.push(("x-nv-stx-error-code", error.code_name().to_owned()));
        }
        // SEAM-20 INV-ERR-01: an error never renders below 400; a HEAD error is the status alone
        if target.head_only {
            return S3Response {
                status: mapping.http,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            };
        }
        headers.push(("Content-Type", "application/xml".to_owned()));
        let mut body = String::with_capacity(256);
        body.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>");
        xml_text(mapping.code, &mut body);
        body.push_str("</Code><Message>");
        xml_text(message, &mut body);
        body.push_str("</Message><Resource/><RequestId>");
        xml_text(&rid, &mut body);
        body.push_str("</RequestId><HostId/></Error>");
        S3Response {
            status: mapping.http,
            headers,
            meta_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    fn render_success(&self, outcome: SuccessOutcome<'_>, request_id: &RequestId) -> S3Response {
        let put_tagging = matches!(outcome, SuccessOutcome::PutObjectTagging { .. });
        // SEAM-07 INV-S3-40: every response carries x-amz-request-id, the canonical rq_ text of the RequestId
        let mut headers = vec![("x-amz-request-id", request_id.to_text())];
        // SEAM-07 INV-S3-39: only stored, client-facing values; a value that is not a safe header value is not rendered
        let mut push = |name: &'static str, v: &[u8]| {
            if let Some(s) = header_value(v) {
                headers.push((name, s));
            }
        };
        match outcome {
            SuccessOutcome::ListBuckets { document } => {
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: document,
                }
            }
            SuccessOutcome::CreateBucket { bucket } => {
                // only a name the §3.9.1 rules accept is rendered (it is then a safe header value as it stands)
                if bucket_name(bucket)
                    && let Ok(b) = core::str::from_utf8(bucket)
                {
                    headers.push(("Location", format!("/{b}")));
                }
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: Vec::new(),
                }
            }
            SuccessOutcome::CreateTenantPrincipal { created } => {
                // SEAM-07 INV-S3-39: pilot exception (XO ruling (a), 7 Nov 2026): the new secret appears exactly once, in this owner-authorised 2xx body only, with Cache-Control: no-store; never in a header, error, log, audit row or trace; SEAM-07 text owed (nv-stx docs PR)
                headers.push(("Cache-Control", "no-store".to_owned()));
                // only values of their own closed alphabets are rendered (none needs XML escaping); anything else
                // is a 500 with no body, never a partial document
                let safe = |s: &str, extra: &[u8]| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
                };
                if !(created.principal().starts_with("pr_")
                    && safe(created.principal(), b"_")
                    && created.access_key_id().len() == 20
                    && created.access_key_id().starts_with("NX")
                    && safe(created.access_key_id(), b"")
                    && safe(created.secret(), b"+/="))
                {
                    return S3Response {
                        status: 500,
                        headers,
                        meta_headers: Vec::new(),
                        body: Vec::new(),
                    };
                }
                headers.push(("Content-Type", "application/xml".to_owned()));
                let mut body = String::with_capacity(256);
                body.push_str(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateTenantPrincipalResult><Principal>",
                );
                body.push_str(created.principal());
                body.push_str("</Principal><AccessKeyId>");
                body.push_str(created.access_key_id());
                body.push_str("</AccessKeyId><SecretAccessKey>");
                body.push_str(created.secret());
                body.push_str("</SecretAccessKey></CreateTenantPrincipalResult>");
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            SuccessOutcome::WriterLock { result } => {
                // SEAM-06 INV-LK-40: the token appears only in acquire's and reconcile's 2xx body, never in a header,
                // error or log
                headers.push(("Cache-Control", "no-store".to_owned()));
                // The SEAM-06 §3.8 text form is exactly 280 base64url characters; anything else is a 500 with no
                // body, never a partial document
                let token_ok = result.token().is_none_or(|t| {
                    t.len() == 280
                        && t.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                });
                if !token_ok || !matches!(result.state(), "active" | "released") {
                    return S3Response {
                        status: 500,
                        headers,
                        meta_headers: Vec::new(),
                        body: Vec::new(),
                    };
                }
                headers.push(("Content-Type", "application/xml".to_owned()));
                let mut body = String::with_capacity(512);
                body.push_str(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><WriterLockResult><State>",
                );
                body.push_str(result.state());
                body.push_str("</State><FencingCounter>");
                body.push_str(&result.fencing_counter().to_string());
                body.push_str("</FencingCounter><NamespaceEpoch>");
                body.push_str(&result.namespace_epoch().to_string());
                body.push_str("</NamespaceEpoch><HeartbeatSeq>");
                body.push_str(&result.heartbeat_seq().to_string());
                body.push_str("</HeartbeatSeq>");
                if let Some(t) = result.token() {
                    body.push_str("<LockToken>");
                    body.push_str(t);
                    body.push_str("</LockToken>");
                }
                body.push_str("</WriterLockResult>");
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // S4.7 (pilot; SEAM-07 text owed in the docs PR): the mapping documents, every value of its own closed
            // alphabet (none needs escaping); anything else is a 500 with no body, never a partial document
            SuccessOutcome::IdentityMapping { mapping } => {
                identity_response(headers, crate::identity::mapping_document(mapping))
            }
            SuccessOutcome::ListIdentityMappings {
                mappings,
                max_keys,
                start_after,
                truncated,
            } => identity_response(
                headers,
                crate::identity::list_document(mappings, max_keys, start_after, truncated),
            ),
            // S4.7 (WP-D3-07, pilot; SEAM-07 text owed in the docs PR): the two generations as headers, a get's stored
            // canonical bytes as the body; a value outside its form is a 500 with no body, never a partial answer
            SuccessOutcome::FolderSecurity {
                descriptor,
                descriptor_generation,
                guard_generation,
            } => crate::folder::folder_response(
                headers,
                descriptor,
                descriptor_generation,
                guard_generation,
            ),
            SuccessOutcome::DeleteBucket
            | SuccessOutcome::PutBucketPolicy
            | SuccessOutcome::DeleteBucketPolicy
            | SuccessOutcome::RevokeDestinationGrant
            | SuccessOutcome::DeleteIdentityMapping
            | SuccessOutcome::DeleteFolderSecurity => S3Response {
                status: 204,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            // WP-D2-05 task 2 PR-2 (pilot; SEAM-07 text owed in nv-stx's docs PR): the minted grant's canonical text,
            // the one value in the document; anything but `gt_` and its closed alphabet is a 500 with no body
            SuccessOutcome::CreateDestinationGrant { grant_id } => {
                let canonical = grant_id.len() == 29
                    && grant_id.starts_with("gt_")
                    && grant_id
                        .bytes()
                        .skip(3)
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
                if !canonical {
                    return S3Response {
                        status: 500,
                        headers,
                        meta_headers: Vec::new(),
                        body: Vec::new(),
                    };
                }
                headers.push(("Content-Type", "application/xml".to_owned()));
                let mut body = String::with_capacity(128);
                body.push_str(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateDestinationGrantResult><GrantId>",
                );
                body.push_str(grant_id);
                body.push_str("</GrantId></CreateDestinationGrantResult>");
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            SuccessOutcome::PutBucketVersioning => S3Response {
                status: 200,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            // Slice 1 of SEAM-21 (pilot; SEAM-07 text owed in nv-stx's docs PR): the storage-rendered view and the
            // document's ETag, `"lim-<generation>"` (`"lim-0"` for none), the one value a PutBucketLimits If-Match names
            SuccessOutcome::GetBucketLimits {
                document,
                generation,
            } => {
                headers.push(("Content-Type", "application/json".to_owned()));
                headers.push(("ETag", nv_stx_admission::bucket::etag(generation)));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: document,
                }
            }
            // Slice 1 of SEAM-21: `200` with no body and the new document's ETag
            SuccessOutcome::PutBucketLimits { generation } => {
                headers.push(("ETag", nv_stx_admission::bucket::etag(generation)));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: Vec::new(),
                }
            }
            SuccessOutcome::GetBucketPolicy { document } => {
                headers.push(("Content-Type", "application/json".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: document,
                }
            }
            SuccessOutcome::DeleteObjects { document } => {
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: document,
                }
            }
            SuccessOutcome::PutObject { etag, version_id } => {
                push("ETag", etag);
                if let Some(v) = version_id.filter(|v| !v.is_empty()) {
                    push("x-amz-version-id", v);
                }
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: Vec::new(),
                }
            }
            SuccessOutcome::GetObject {
                etag,
                content_type,
                last_modified_ms,
                version_id,
                range,
                user_metadata,
                tag_count,
                body,
            } => {
                tagging_count(&mut headers, tag_count);
                let status = match range {
                    None => 200,
                    // SEAM-07 INV-S3-19: a Content-Range that does not describe the body is never sent; a range the
                    // relay got wrong is a 500 before any byte, never a lying 206
                    Some(r) if r.byte_count() == u64::try_from(body.len()).ok() => {
                        headers.push((
                            "Content-Range",
                            format!("bytes {}-{}/{}", r.first, r.last, r.total),
                        ));
                        206
                    }
                    Some(_) => {
                        let target = ErrorTarget {
                            head_only: false,
                            op: Some(S3OperationId::GetObject),
                            version_selected: false,
                        };
                        return self.render_error(
                            &S3Error::code(err::ERR_INTERNAL),
                            target,
                            request_id,
                        );
                    }
                };
                version_headers(
                    &mut headers,
                    etag,
                    content_type,
                    last_modified_ms,
                    version_id,
                );
                S3Response {
                    status,
                    headers,
                    meta_headers: meta_headers(user_metadata),
                    body,
                }
            }
            // a streamed GET's head: GetObject's status and headers, and the Content-Length of the bytes that follow
            // (the lb frames a head-only answer with none of its own)
            SuccessOutcome::GetObjectHead {
                etag,
                content_type,
                last_modified_ms,
                version_id,
                range,
                user_metadata,
                tag_count,
                content_length,
            } => {
                tagging_count(&mut headers, tag_count);
                let status = match range {
                    None => 200,
                    // SEAM-07 INV-S3-19: a Content-Range that does not describe the body is never sent, here as for a
                    // gathered GET: a 500 before any byte
                    Some(r) if r.byte_count() == Some(content_length) => {
                        headers.push((
                            "Content-Range",
                            format!("bytes {}-{}/{}", r.first, r.last, r.total),
                        ));
                        206
                    }
                    Some(_) => {
                        let target = ErrorTarget {
                            head_only: false,
                            op: Some(S3OperationId::GetObject),
                            version_selected: false,
                        };
                        return self.render_error(
                            &S3Error::code(err::ERR_INTERNAL),
                            target,
                            request_id,
                        );
                    }
                };
                headers.push(("Content-Length", content_length.to_string()));
                version_headers(
                    &mut headers,
                    etag,
                    content_type,
                    last_modified_ms,
                    version_id,
                );
                S3Response {
                    status,
                    headers,
                    meta_headers: meta_headers(user_metadata),
                    body: Vec::new(),
                }
            }
            // HEAD: the lb frames no Content-Length for a head-only answer, so the object's length is rendered here
            SuccessOutcome::HeadObject {
                etag,
                content_type,
                last_modified_ms,
                version_id,
                user_metadata,
                tag_count,
                content_length,
            } => {
                tagging_count(&mut headers, tag_count);
                headers.push(("Content-Length", content_length.to_string()));
                version_headers(
                    &mut headers,
                    etag,
                    content_type,
                    last_modified_ms,
                    version_id,
                );
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: meta_headers(user_metadata),
                    body: Vec::new(),
                }
            }
            // S4.6: the resolved version's stored tag set (empty for an untagged version)
            SuccessOutcome::GetObjectTagging { version_id, tags } => {
                if let Some(v) = version_id.filter(|v| !v.is_empty()).and_then(header_value) {
                    headers.push(("x-amz-version-id", v));
                }
                let mut body = String::from(XML_DECL);
                body.push_str("<Tagging xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><TagSet>");
                crate::tagging::tag_set_xml(tags, &mut body);
                body.push_str("</TagSet></Tagging>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // S4.6 slice 2: S3 answers PutObjectTagging 200 and DeleteObjectTagging 204, both with no body and the
            // version's ID when the bucket is versioned
            SuccessOutcome::PutObjectTagging { version_id }
            | SuccessOutcome::DeleteObjectTagging { version_id } => {
                let status = if put_tagging { 200 } else { 204 };
                if let Some(v) = version_id.filter(|v| !v.is_empty()).and_then(header_value) {
                    headers.push(("x-amz-version-id", v));
                }
                S3Response {
                    status,
                    headers,
                    meta_headers: Vec::new(),
                    body: Vec::new(),
                }
            }
            // S4.6 Object Lock slice 1: S3 answers PutObjectLegalHold 200 with no body, and GetObjectLegalHold 200 with
            // the version's `LegalHold` document
            SuccessOutcome::PutObjectLegalHold => S3Response {
                status: 200,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            SuccessOutcome::GetObjectLegalHold { on } => {
                let mut body = String::from(XML_DECL);
                body.push_str("<LegalHold xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><Status>");
                body.push_str(if on { "ON" } else { "OFF" });
                body.push_str("</Status></LegalHold>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // S4.6 Object Lock slice 2 (SEAM-07 §3.8 row 7): S3 answers PutObjectLockConfiguration 200 with no body,
            // and GetObjectLockConfiguration 200 with the document `bucket::render_object_lock_configuration` built
            SuccessOutcome::PutObjectLockConfiguration => S3Response {
                status: 200,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            SuccessOutcome::GetObjectLockConfiguration { document } => {
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: document,
                }
            }
            // S4.6 Object Lock slice 2: PutObjectRetention 200 with no body; GetObjectRetention 200 with the version's
            // `Retention` document
            SuccessOutcome::PutObjectRetention => S3Response {
                status: 200,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            SuccessOutcome::GetObjectRetention {
                compliance,
                retain_until_ms,
            } => match crate::retention::render_retention(crate::retention::RetentionDoc {
                compliance,
                retain_until_ms,
            }) {
                Some(body) => {
                    headers.push(("Content-Type", "application/xml".to_owned()));
                    S3Response {
                        status: 200,
                        headers,
                        meta_headers: Vec::new(),
                        body: body.into_bytes(),
                    }
                }
                // a date before the epoch is not renderable: the handler's contract says it never reaches here
                None => {
                    tracing::error!(
                        "a GetObjectRetention date before the epoch reached render_success"
                    );
                    S3Response {
                        status: 500,
                        headers,
                        meta_headers: Vec::new(),
                        body: Vec::new(),
                    }
                }
            },
            SuccessOutcome::CreateMultipartUpload {
                bucket,
                key,
                upload_id,
            } => {
                let mut body = String::from(XML_DECL);
                body.push_str("<InitiateMultipartUploadResult xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><Bucket>");
                xml_text(bucket, &mut body);
                body.push_str("</Bucket><Key>");
                xml_text(key.as_str(), &mut body);
                body.push_str("</Key><UploadId>");
                // the canonical SEAM-02 text: `up_` and 26 Crockford digits, nothing to escape
                body.push_str(&upload_id.to_text());
                body.push_str("</UploadId></InitiateMultipartUploadResult>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            SuccessOutcome::UploadPart { etag, checksum } => {
                push("ETag", etag);
                // as S3 answers: the part's verified checksum, which a client may send back in Complete's part list
                if let Some(c) = checksum
                    && let Some(alg) = checksum::Algorithm::from_sdk_name(c.algorithm.as_bytes())
                {
                    push(
                        alg.header_str(),
                        checksum::encode_base64(c.value()).as_bytes(),
                    );
                }
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: Vec::new(),
                }
            }
            SuccessOutcome::CompleteMultipartUpload {
                bucket,
                key,
                etag,
                version_id,
            } => {
                // the completion's own result: an ETag that is not a safe value is a storage fault, rendered 500
                // before any byte, never an empty or altered ETag
                let Some(etag) = header_value(etag) else {
                    let target = ErrorTarget {
                        head_only: false,
                        op: Some(S3OperationId::CompleteMultipartUpload),
                        version_selected: false,
                    };
                    return self.render_error(
                        &S3Error::code(err::ERR_INTERNAL),
                        target,
                        request_id,
                    );
                };
                if let Some(v) = version_id.filter(|v| !v.is_empty()) {
                    push("x-amz-version-id", v);
                }
                let mut body = String::from(XML_DECL);
                body.push_str("<CompleteMultipartUploadResult xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><Bucket>");
                xml_text(bucket, &mut body);
                body.push_str("</Bucket><Key>");
                xml_text(key.as_str(), &mut body);
                body.push_str("</Key>");
                // S1.16 (G4 PR-2, note r3 §3.2): a Complete reconciled `committed` after its version was superseded or
                // deleted has no ETag (storage never invents one): the element is omitted, never rendered empty
                if !etag.is_empty() {
                    body.push_str("<ETag>");
                    xml_text(&etag, &mut body);
                    body.push_str("</ETag>");
                }
                body.push_str("</CompleteMultipartUploadResult>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // §3.15: an abort answers 204 with only the request id
            SuccessOutcome::AbortMultipartUpload => S3Response {
                status: 204,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            SuccessOutcome::ListObjectsV2 { document }
            | SuccessOutcome::ListObjects { document }
            | SuccessOutcome::ListObjectVersions { document }
            | SuccessOutcome::ListMultipartUploads { document }
            | SuccessOutcome::ListParts { document } => {
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: document,
                }
            }
            // HeadBucket (SEAM-07 §3.8 row 4): the bucket exists and the caller may list it; the region is the
            // endpoint's
            SuccessOutcome::HeadBucket { region } => {
                headers.push(("x-amz-bucket-region", region.as_str().to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: Vec::new(),
                }
            }
            // GetBucketLocation (SEAM-07 §3.8 row 5, OD-S3-06 (a)): the endpoint's region as a `LocationConstraint`,
            // empty for `us-east-1` as S3 answers it (clients read an empty constraint as `us-east-1`)
            SuccessOutcome::GetBucketLocation { region } => {
                let mut body = String::from(XML_DECL);
                body.push_str("<LocationConstraint xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\">");
                if region.as_str() != "us-east-1" {
                    xml_text(region.as_str(), &mut body);
                }
                body.push_str("</LocationConstraint>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // GetBucketVersioning (SEAM-07 §3.8 row 6) of a never-versioned bucket: no `Status` element, as S3 answers
            // it (clients read the absence as unversioned, never as Suspended)
            SuccessOutcome::GetBucketVersioningUnversioned => {
                let mut body = String::from(XML_DECL);
                body.push_str("<VersioningConfiguration xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"></VersioningConfiguration>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // S4.6 slice 2: a versioned bucket's state, as the provider set it and the lb's policy read answered it
            SuccessOutcome::GetBucketVersioningStatus { enabled } => {
                let mut body = String::from(XML_DECL);
                body.push_str("<VersioningConfiguration xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><Status>");
                body.push_str(if enabled { "Enabled" } else { "Suspended" });
                body.push_str("</Status></VersioningConfiguration>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            // Per SEAM-07 §3.19, a key DELETE answers 204 with only the request id, whether or not the key existed
            SuccessOutcome::DeleteObject => S3Response {
                status: 204,
                headers,
                meta_headers: Vec::new(),
                body: Vec::new(),
            },
            // S4.6 slice 2: a DELETE that wrote a delete marker names it; a value that cannot be a header is a fault, 500
            // before any byte, never an empty or altered field
            SuccessOutcome::DeleteMarker { version_id } => {
                match header_value(version_id).filter(|v| !v.is_empty()) {
                    Some(v) => {
                        headers.push(("x-amz-delete-marker", "true".to_owned()));
                        headers.push(("x-amz-version-id", v));
                        S3Response {
                            status: 204,
                            headers,
                            meta_headers: Vec::new(),
                            body: Vec::new(),
                        }
                    }
                    None => self.render_error(
                        &S3Error::code(err::ERR_INTERNAL),
                        ErrorTarget {
                            head_only: false,
                            op: Some(S3OperationId::DeleteObject),
                            version_selected: false,
                        },
                        request_id,
                    ),
                }
            }
            // S4.6 slice 3c: a DELETE naming a version names the version removed, and says when it was a delete marker;
            // a value that cannot be a header is a fault, 500 before any byte
            SuccessOutcome::DeleteVersion {
                version_id,
                delete_marker,
            } => match header_value(version_id).filter(|v| !v.is_empty()) {
                Some(v) => {
                    if delete_marker {
                        headers.push(("x-amz-delete-marker", "true".to_owned()));
                    }
                    headers.push(("x-amz-version-id", v));
                    S3Response {
                        status: 204,
                        headers,
                        meta_headers: Vec::new(),
                        body: Vec::new(),
                    }
                }
                None => self.render_error(
                    &S3Error::code(err::ERR_INTERNAL),
                    ErrorTarget {
                        head_only: false,
                        op: Some(S3OperationId::DeleteObject),
                        version_selected: true,
                    },
                    request_id,
                ),
            },
            // Per SEAM-07 §3.16, the destination's ETag and time; a value that cannot be rendered is a fault, 500 before
            // any byte, never an empty or altered field
            SuccessOutcome::CopyObject {
                etag,
                last_modified_ms,
                version_id,
            } => {
                let (Some(etag), Some(time)) = (
                    header_value(etag).filter(|e| !e.is_empty()),
                    crate::list::iso8601_ms(last_modified_ms),
                ) else {
                    let target = ErrorTarget {
                        head_only: false,
                        op: Some(S3OperationId::CopyObject),
                        version_selected: false,
                    };
                    return self.render_error(
                        &S3Error::code(err::ERR_INTERNAL),
                        target,
                        request_id,
                    );
                };
                if let Some(v) = version_id.filter(|v| !v.is_empty()) {
                    push("x-amz-version-id", v);
                }
                let mut body = String::from(XML_DECL);
                body.push_str("<CopyObjectResult xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><LastModified>");
                body.push_str(&time);
                body.push_str("</LastModified><ETag>");
                xml_text(&etag, &mut body);
                body.push_str("</ETag></CopyObjectResult>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
            SuccessOutcome::UploadPartCopy {
                etag,
                last_modified_ms,
            } => {
                let (Some(etag), Some(time)) = (
                    header_value(etag).filter(|e| !e.is_empty()),
                    crate::list::iso8601_ms(last_modified_ms),
                ) else {
                    let target = ErrorTarget {
                        head_only: false,
                        op: Some(S3OperationId::UploadPartCopy),
                        version_selected: false,
                    };
                    return self.render_error(
                        &S3Error::code(err::ERR_INTERNAL),
                        target,
                        request_id,
                    );
                };
                let mut body = String::from(XML_DECL);
                body.push_str("<CopyPartResult xmlns=\"");
                body.push_str(S3_XMLNS);
                body.push_str("\"><LastModified>");
                body.push_str(&time);
                body.push_str("</LastModified><ETag>");
                xml_text(&etag, &mut body);
                body.push_str("</ETag></CopyPartResult>");
                headers.push(("Content-Type", "application/xml".to_owned()));
                S3Response {
                    status: 200,
                    headers,
                    meta_headers: Vec::new(),
                    body: body.into_bytes(),
                }
            }
        }
    }
}

/// The `uploadId` of an UploadPart, CompleteMultipartUpload or AbortMultipartUpload request: the query value, decoded
/// once, in its canonical SEAM-02 text (kind 0x0005, `up_` + 26 digits; §3.15 "format owned by SEAM-02").
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for a value that is absent, repeated or not a canonical upload ID: rendered `404
/// NoSuchUpload` by resource (§3.22), byte for byte as an upload that does not exist in this bucket, so a malformed ID
/// says nothing an unknown one would not.
pub fn upload_id(req: &ParsedRequest<'_>) -> Result<UploadId, S3Error> {
    upload_id_in_query(req.raw_query())
}

/// (S4.6 slice 3a) The version a GetObject or HeadObject names: no `versionId` is the current version; `null` the null
/// version; otherwise SEAM-02's canonical versioned text (§3.12). A `versionId` that is empty, repeated, not decodable or
/// not canonical is `DM_INVALID_ID` (400 `InvalidArgument`, §3.12 "malformed"), never read as the current version.
///
/// # Errors
/// `DM_INVALID_ID` as above.
pub fn version_selector(raw_query: &[u8]) -> Result<PublicVersionSelector, S3Error> {
    let bad = || S3Error::code(nv_stx_errors::dm::DM_INVALID_ID);
    let mut found: Option<Vec<u8>> = None;
    for p in raw_query.split(|b| *b == b'&') {
        let (name, value) = match p.iter().position(|b| *b == b'=') {
            Some(eq) => (
                p.get(..eq).unwrap_or_default(),
                p.get(eq.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (p, &b""[..]),
        };
        if name != b"versionId" {
            continue;
        }
        if found.is_some() {
            return Err(bad());
        }
        found = Some(decode_once(value).map_err(|_| bad())?);
    }
    let Some(text) = found else {
        return Ok(PublicVersionSelector::Current);
    };
    let text = core::str::from_utf8(&text).map_err(|_| bad())?;
    PublicVersionSelector::from_version_id_param(Some(text)).map_err(|_| bad())
}

/// [`upload_id`] over the raw query.
///
/// # Errors
/// As [`upload_id`].
pub fn upload_id_in_query(raw_query: &[u8]) -> Result<UploadId, S3Error> {
    let unknown = || S3Error::code(err::ERR_CONCEALED_NOT_FOUND);
    let mut found: Option<Vec<u8>> = None;
    for p in raw_query.split(|b| *b == b'&') {
        let (name, value) = match p.iter().position(|b| *b == b'=') {
            Some(eq) => (
                p.get(..eq).unwrap_or_default(),
                p.get(eq.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (p, &b""[..]),
        };
        if name != b"uploadId" {
            continue;
        }
        if found.is_some() {
            return Err(unknown());
        }
        found = Some(decode_once(value).map_err(|_| unknown())?);
    }
    let text = found.ok_or_else(unknown)?;
    core::str::from_utf8(&text)
        .ok()
        .and_then(|t| t.parse::<UploadId>().ok())
        .ok_or_else(unknown)
}

/// The XML declaration every result document starts with (as the error document, §3.22).
pub(crate) const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
/// The S3 document namespace.
pub(crate) const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// S4.6: `x-amz-tagging-count` on a GET or HEAD of a tagged version (S3 sends it only when the version has tags).
fn tagging_count(headers: &mut Vec<(&'static str, String)>, tag_count: u32) {
    if tag_count > 0 {
        headers.push(("x-amz-tagging-count", tag_count.to_string()));
    }
}

/// A version's headers, shared by GET (200 and 206) and HEAD: ETag, Content-Type when stored, the version ID when the
/// bucket is versioned, Last-Modified and `Accept-Ranges: bytes`. A stored value that is not a safe header value is not
/// rendered (SEAM-07 INV-S3-39).
fn version_headers(
    headers: &mut Vec<(&'static str, String)>,
    etag: &[u8],
    content_type: &[u8],
    last_modified_ms: u64,
    version_id: Option<&[u8]>,
) {
    let mut push = |name: &'static str, v: &[u8]| {
        if let Some(s) = header_value(v) {
            headers.push((name, s));
        }
    };
    push("ETag", etag);
    if !content_type.is_empty() {
        push("Content-Type", content_type);
    }
    if let Some(v) = version_id.filter(|v| !v.is_empty()) {
        push("x-amz-version-id", v);
    }
    headers.push(("Last-Modified", http_date(last_modified_ms)));
    headers.push(("Accept-Ranges", "bytes".to_owned()));
}

/// A stored value as a header value: visible ASCII and spaces only, else `None` (never a CR, LF or control byte).
fn header_value(v: &[u8]) -> Option<String> {
    if v.iter().all(|b| *b == b' ' || b.is_ascii_graphic()) {
        core::str::from_utf8(v).ok().map(str::to_owned)
    } else {
        None
    }
}

/// RFC 9110 §5.6.7 IMF-fixdate of Unix milliseconds (UTC), e.g. `Thu, 05 Nov 2026 23:14:00 GMT`.
fn http_date(ms: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = ms / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // H. Hinnant's civil_from_days, for days since 1970-01-01 (non-negative here); every step is bounded by the
    // u64 milliseconds input, so saturating arithmetic never actually saturates
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z.saturating_sub(era.saturating_mul(146_097));
    let yoe = doe
        .saturating_sub(doe / 1460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096)
        / 365;
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(1);
    let month0 = if mp < 10 {
        mp.saturating_add(2)
    } else {
        mp.saturating_sub(10)
    };
    let y = yoe
        .saturating_add(era.saturating_mul(400))
        .saturating_add(u64::from(month0 <= 1));
    let wd = DAYS
        .get(usize::try_from(days % 7).unwrap_or(0))
        .copied()
        .unwrap_or("Thu");
    let mon = MONTHS
        .get(usize::try_from(month0).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!("{wd}, {d:02} {mon} {y:04} {h:02}:{m:02}:{s:02} GMT")
}

/// The body validator of `body_validator` (`crc32c` false) and `body_validator_crc32c` (`crc32c` true): the same
/// checks, with the permit digest the stream SHA-256 or (bit 18) the stream CRC-32C.
fn validator(
    req: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
    keys: &dyn SigningKeyProvider,
    crc32c: bool,
) -> Result<Box<dyn BodyValidator>, S3Error> {
    let head = raw(req);
    let auth = parse_authorization(&head).map_err(sig)?;
    let endpoint = EndpointBindingRef {
        binding: EndpointBinding {
            endpoint: ev.endpoint,
            generation: ev.endpoint_generation,
        },
        scope: NamespaceScope {
            tenant: ev.tenant,
            namespace: ev.namespace,
        },
    };
    let grant: SigningKeyGrant = keys
        .signing_key(&endpoint, req.access_key_id(), req.date(), req.region())
        .map_err(|e| S3Error::new(e.0))?;
    // SEAM-14 INV-AUZ-18: binding check 2 first: a re-fetched grant for another namespace is a binding refusal,
    // never a retryable change
    if grant.namespace_id != ev.namespace {
        return Err(fail(auz::AUZ_NAMESPACE_MISMATCH));
    }
    // SEAM-07 INV-S3-02: the body is checked under the credential verify accepted. A changed credential or
    // generation is a guard change after the decision (SEAM-14 §3.12: Credential(c) is bumped on disable, revoke
    // or expiry change; §6: AUZ_POLICY_CHANGED, refresh and retry); a changed principal under the same credential
    // and generation is impossible by contract and fails closed the same way. Expiry is decided once, at the head,
    // in `verify` (binding check 3); withdrawal during the body is G2's at publication (SEAM-14 INV-AUZ-28)
    if grant.credential.id != ev.credential
        || grant.credential.generation != ev.credential_generation
        || grant.principal != ev.principal
    {
        return Err(fail(auz::AUZ_POLICY_CHANGED));
    }
    let streaming = matches!(ev.payload, PayloadMode::Streaming { .. });
    let (wire_len, te) = match req.framing() {
        Framing::Length(n) => (n, None),
        Framing::None => (0, None),
        // SEAM-07 OD-S3-15: (§3.6.1) an aws-chunked body may come HTTP-chunked with no Content-Length (botocore's
        // every trailer PUT); its end is the last HTTP chunk, and the aws-chunked decoder bounds the decoded length
        Framing::Chunked if streaming => (u64::MAX, Some(te_chunked::Decoder::new())),
        Framing::Chunked => return Err(fail(codes::S3_MISSING_CONTENT_LENGTH)),
    };
    // q143: a PutObject's x-amz-checksum-sha256 (single-shot bodies only; the head's checks again, so a validator is
    // never built for a header it would not compare). An UploadPart refused the header at normalize; should one reach
    // here it is refused again, never ignored (SEAM-07 INV-S3-22). Other operations validate their own named digest
    let expected_sha256 = match req.op() {
        S3OperationId::PutObject => put_checksum_sha256(req, ev.payload)?,
        S3OperationId::UploadPart if has_checksum_sha256(req) => {
            return Err(fail(codes::S3_HEADER_UNSUPPORTED));
        }
        _ => None,
    };
    // S4.3 row 45: an UploadPart's signed x-amz-checksum-crc32c (single-shot bodies only; the head's checks again), the
    // part's checksum once it matches. Under the CRC-32C permit digest (bit 18) the hasher's own CRC-32C is compared,
    // so the bytes are checksummed once; otherwise one CRC-32C (hardware, crc-fast) runs beside the SHA-256
    let expected_crc32c = match req.op() {
        S3OperationId::UploadPart => part_checksum_crc32c(req, ev.payload)?,
        _ => None,
    };
    let crc32c_running = expected_crc32c
        .filter(|_| !crc32c)
        .map(|_| checksum::Running::new(checksum::Algorithm::Crc32c));
    // the stream hasher: SHA-256 unless the caller asked for the CRC-32C permit digest, which only an unsigned payload
    // with no SHA-256 checksum may have (rule (SEAM-08 §3.14 rule 14, bit 18); the SHA-256 checksums a body can carry
    // are a SHA-256 trailer and a PutObject's signed x-amz-checksum-sha256 header, every other x-amz-checksum-* header
    // being 501 on a PUT). Anything else is a caller bug: refused, never a silent SHA-256 under an alg-2 permit
    let hasher = |algorithm: Option<checksum::Algorithm>, per_chunk: bool| {
        if !crc32c {
            return Ok(IngestHasher::new(per_chunk));
        }
        let sha_checksum = algorithm == Some(checksum::Algorithm::Sha256);
        match ReceivedDigest::unsigned_crc32c(ev.payload, sha_checksum, 0) {
            Some(_) => Ok(IngestHasher::crc32c()),
            None => Err(fail(err::ERR_INTERNAL)),
        }
    };
    match ev.payload {
        PayloadMode::Streaming {
            chunk_signed,
            trailer,
        } => {
            let decoded = decoded_length(req)?;
            // the head's checks again, so a validator is never built for a trailer it cannot name
            let algorithm = trailer_algorithm(req, ev.payload)?;
            let hasher = hasher(algorithm, chunk_signed)?;
            let chain = if chunk_signed {
                Some(sigv4::chain_for(&head, &auth, &grant.k_signing).map_err(sig)?)
            } else {
                None
            };
            Ok(Box::new(Chunked {
                decoder: Decoder::with_mode(
                    decoded,
                    Mode {
                        signed_chunks: chunk_signed,
                        trailer,
                    },
                ),
                chain,
                hasher,
                payload: ev.payload,
                sha_checksum: algorithm == Some(checksum::Algorithm::Sha256),
                checksum: algorithm.map(checksum::Running::new),
                trailer,
                checksum_verified: false,
                verified: None,
                te,
                wire_left: wire_len,
                data_left: 0,
                pending: None,
            }))
        }
        PayloadMode::SignedSha256(declared) => Ok(Box::new(Plain {
            left: wire_len,
            hasher: hasher(expected_sha256.map(|_| checksum::Algorithm::Sha256), false)?,
            payload: ev.payload,
            declared: Some(declared),
            expected_sha256,
            expected_crc32c,
            crc32c_running,
        })),
        PayloadMode::Unsigned => Ok(Box::new(Plain {
            left: wire_len,
            hasher: hasher(expected_sha256.map(|_| checksum::Algorithm::Sha256), false)?,
            payload: ev.payload,
            declared: None,
            expected_sha256,
            expected_crc32c,
            crc32c_running,
        })),
    }
}

/// The permit digest of a finished stream: its SHA-256, or the CRC-32C of a hasher only an eligible payload gets
/// (`validator`); `ERR_INTERNAL` should the two ever disagree.
fn received(
    digest: StreamDigest,
    payload: PayloadMode,
    sha_checksum: bool,
) -> Result<ReceivedDigest, S3Error> {
    match digest {
        StreamDigest::Sha256(d) => Ok(ReceivedDigest::sha256(d)),
        StreamDigest::Crc32c(c) => ReceivedDigest::unsigned_crc32c(payload, sha_checksum, c)
            .ok_or_else(|| fail(err::ERR_INTERNAL)),
    }
}

/// The validator of a single-shot body (signed digest or `UNSIGNED-PAYLOAD`).
struct Plain {
    left: u64,
    hasher: IngestHasher,
    payload: PayloadMode,
    declared: Option<[u8; 32]>,
    /// A PutObject's signed `x-amz-checksum-sha256` (q143), compared with the SHA-256 the hasher computes for the
    /// permit; `None` without one.
    expected_sha256: Option<[u8; 32]>,
    /// An UploadPart's signed `x-amz-checksum-crc32c` (S4.3 row 45), compared with the part's CRC-32C and, matched, the
    /// part's checksum; `None` without one.
    expected_crc32c: Option<[u8; 4]>,
    /// The CRC-32C beside a SHA-256 hasher for `expected_crc32c`; `None` when the hasher computes the CRC-32C itself
    /// (the bit-18 permit digest) or there is no header.
    crc32c_running: Option<checksum::Running>,
}

impl BodyValidator for Plain {
    fn feed(&mut self, wire: &[u8], out: &mut [u8]) -> Result<Fed, S3Error> {
        let left = usize::try_from(self.left).unwrap_or(usize::MAX);
        let take = wire.len().min(out.len()).min(left);
        let (Some(src), Some(dst)) = (wire.get(..take), out.get_mut(..take)) else {
            return Err(fail(err::ERR_INTERNAL));
        };
        dst.copy_from_slice(src);
        self.hasher.absorb(src);
        if let Some(running) = self.crc32c_running.as_mut() {
            running.update(src);
        }
        self.left = self
            .left
            .saturating_sub(u64::try_from(take).unwrap_or(u64::MAX));
        Ok(Fed {
            consumed: take,
            produced: take,
        })
    }

    fn finish(self: Box<Self>) -> Result<FinalValidation, S3Error> {
        if self.left != 0 {
            return Err(fail(codes::S3_INCOMPLETE_BODY));
        }
        let (digest, len) = self.hasher.finish();
        if let Some(declared) = self.declared {
            // a signed payload always has the SHA-256 hasher (`validator` refuses the CRC-32C one for it)
            let Some(sha) = digest.sha256() else {
                return Err(fail(err::ERR_INTERNAL));
            };
            verify_payload_digest(&declared, &sha).map_err(sig)?;
        }
        if let Some(expected) = self.expected_sha256 {
            // a header checksum always has the SHA-256 hasher (`validator` refuses the CRC-32C one for it), so this is
            // the digest the permit carries, never a second hash; another hasher is a bug, refused, never a pass
            let Some(sha) = digest.sha256() else {
                return Err(fail(err::ERR_INTERNAL));
            };
            // SEAM-07 INV-S3-20: the header checksum equals the body's SHA-256 before the permit; a mismatch publishes
            // nothing (S3_CHECKSUM_MISMATCH, `400 BadDigest`)
            if sha != expected {
                return Err(fail(codes::S3_CHECKSUM_MISMATCH));
            }
        }
        let mut part_checksum = None;
        if let Some(expected) = self.expected_crc32c {
            let computed: [u8; 4] = match (self.crc32c_running, digest) {
                (Some(running), _) => <[u8; 4]>::try_from(running.finish().as_slice())
                    .map_err(|_| fail(err::ERR_INTERNAL))?,
                (None, StreamDigest::Crc32c(c)) => c.to_be_bytes(),
                // a header checksum has a CRC-32C beside a SHA-256 hasher (`validator`); neither is a bug, refused
                (None, StreamDigest::Sha256(_)) => return Err(fail(err::ERR_INTERNAL)),
            };
            // SEAM-07 INV-S3-20: the header checksum equals the part's CRC-32C before the permit; a mismatch stores
            // nothing (S3_CHECKSUM_MISMATCH, `400 BadDigest`)
            if computed != expected {
                return Err(fail(codes::S3_CHECKSUM_MISMATCH));
            }
            let mut value = [0u8; 32];
            value
                .get_mut(..4)
                .ok_or_else(|| fail(err::ERR_INTERNAL))?
                .copy_from_slice(&expected);
            part_checksum = Some(VerifiedChecksum {
                algorithm: checksum::Algorithm::Crc32c.sdk_name(),
                value,
                len: 4,
            });
        }
        Ok(FinalValidation {
            decoded_length: len,
            received_digest: received(digest, self.payload, self.expected_sha256.is_some())?,
            // a PutObject's header checksum is validated, not stored (SEAM-03 OD-MD-33 (a)); an UploadPart's CRC32C
            // header is the part's checksum, as an aws-chunked trailer's is (S4.3 row 45)
            checksum: part_checksum,
        })
    }
}

/// The validator of an aws-chunked body: framing, every chunk signature (signed modes), the decoded length, and for the
/// `-TRAILER` modes the trailer checksum (and, signed, the trailer signature). One validator for every operation that
/// relays an aws-chunked body (PutObject; UploadPart with #786), keyed on the verified payload mode only.
struct Chunked {
    decoder: Decoder,
    /// The chunk-signature chain; `None` for unsigned chunks (`STREAMING-UNSIGNED-PAYLOAD-TRAILER`).
    chain: Option<ChunkChain>,
    hasher: IngestHasher,
    /// The verified payload mode and whether its trailer checksum is SHA-256, for the permit digest's form.
    payload: PayloadMode,
    sha_checksum: bool,
    /// The checksum `x-amz-trailer` names, over the decoded bytes; `None` without a trailer.
    checksum: Option<checksum::Running>,
    /// A `-TRAILER` mode: completion needs the trailer checksum (and, signed, the trailer signature) verified.
    trailer: bool,
    checksum_verified: bool,
    /// The trailer checksum once matched, for [`FinalValidation::checksum`].
    verified: Option<VerifiedChecksum>,
    /// The HTTP/1.1 chunked framing around the aws-chunked content, for a body sent with `Transfer-Encoding: chunked`
    /// and no `Content-Length` (then `wire_left` is unbounded and the end is this decoder's).
    te: Option<te_chunked::Decoder>,
    /// Wire bytes still owed by `Content-Length`; nothing past it is consumed (a pipelined next request).
    wire_left: u64,
    /// Data bytes still owed by the current chunk.
    data_left: u64,
    pending: Option<(u64, Option<[u8; 64]>)>,
}

impl Chunked {
    /// Step the chunk chain for a chunk of `size` whose data hashed to the hasher's current chunk (signed modes only;
    /// the decoder guarantees a signature exactly when chunks are signed).
    fn step_chunk(&mut self, size: u64, signature: Option<[u8; 64]>) -> Result<(), S3Error> {
        let Some(chain) = self.chain.as_mut() else {
            return Ok(());
        };
        let signature = signature.ok_or_else(|| fail(codes::S3_CHUNK_FRAMING_INVALID))?;
        let digest = self
            .hasher
            .end_chunk()
            .ok_or_else(|| fail(err::ERR_INTERNAL))?;
        // SEAM-07 INV-S3-20: every chunk signature verifies before the body can complete
        chain.step(size, &digest, &signature).map_err(sig)
    }

    /// At the end of a `-TRAILER` body: the trailer names the declared algorithm, its signature verifies (signed
    /// modes), and its value equals the checksum computed over the decoded bytes.
    fn check_trailer(&mut self) -> Result<(), S3Error> {
        let Some(running) = self.checksum.take() else {
            return Ok(());
        };
        let framing = || fail(codes::S3_CHUNK_FRAMING_INVALID);
        let trailer = self.decoder.trailer().ok_or_else(framing)?;
        // the trailing header must be the one `x-amz-trailer` declared
        if trailer.name != running.algorithm().header_name() {
            return Err(framing());
        }
        if let Some(chain) = self.chain.as_mut() {
            let signature = trailer.signature.ok_or_else(framing)?;
            // both are bounded by the trailer line (MAX_HEADER_LINE)
            let mut canonical = Vec::with_capacity(
                trailer
                    .name
                    .len()
                    .saturating_add(trailer.value.len())
                    .saturating_add(2),
            );
            canonical.extend_from_slice(trailer.name);
            canonical.push(b':');
            canonical.extend_from_slice(trailer.value);
            canonical.push(b'\n');
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &canonical);
            let digest: [u8; 32] = digest
                .as_ref()
                .try_into()
                .map_err(|_| fail(err::ERR_INTERNAL))?;
            // SEAM-07 INV-S3-20: the trailer signature verifies before the body can complete
            chain.step_trailer(&digest, &signature).map_err(sig)?;
        }
        let sent = checksum::decode_base64(trailer.value).ok_or_else(framing)?;
        // SEAM-07 INV-S3-20: the trailer checksum equals the decoded bytes' before the permit; a mismatch publishes
        // nothing (S3_CHECKSUM_MISMATCH, `400 BadDigest`)
        let algorithm = running.algorithm();
        if sent != running.finish() {
            return Err(fail(codes::S3_CHECKSUM_MISMATCH));
        }
        let mut value = [0u8; 32];
        value
            .get_mut(..sent.len())
            .ok_or_else(|| fail(err::ERR_INTERNAL))?
            .copy_from_slice(&sent);
        self.verified = Some(VerifiedChecksum {
            algorithm: algorithm.sdk_name(),
            value,
            len: sent.len(),
        });
        self.checksum_verified = true;
        Ok(())
    }
}

impl Chunked {
    /// The aws-chunked content bytes `wire` (the body itself, or the data of its HTTP chunks), decoded into `out`.
    fn feed_aws(&mut self, wire: &[u8], out: &mut [u8]) -> Result<Fed, S3Error> {
        let limit = usize::try_from(self.wire_left)
            .unwrap_or(usize::MAX)
            .min(wire.len());
        let mut rest = wire.get(..limit).unwrap_or_default();
        let (mut consumed, mut produced) = (0usize, 0usize);
        while !rest.is_empty() {
            let room = out.len().saturating_sub(produced);
            let cap = if self.data_left > 0 {
                rest.len().min(room)
            } else {
                rest.len()
            };
            if cap == 0 {
                break;
            }
            let input = rest.get(..cap).unwrap_or_default();
            let (n, event) = self
                .decoder
                .feed(input)
                .map_err(|e| fail(chunk_code(e, &self.decoder)))?;
            match event {
                Some(Event::ChunkStart { size: 0, signature }) => {
                    self.step_chunk(0, signature)?;
                }
                Some(Event::ChunkStart { size, signature }) => {
                    self.pending = Some((size, signature));
                    self.data_left = size;
                }
                Some(Event::Data(data)) => {
                    let end = produced
                        .checked_add(data.len())
                        .ok_or_else(|| fail(err::ERR_INTERNAL))?;
                    let dst = out
                        .get_mut(produced..end)
                        .ok_or_else(|| fail(err::ERR_INTERNAL))?;
                    dst.copy_from_slice(data);
                    self.hasher.absorb(data);
                    if let Some(c) = self.checksum.as_mut() {
                        c.update(data);
                    }
                    produced = end;
                    self.data_left = self
                        .data_left
                        .saturating_sub(u64::try_from(data.len()).unwrap_or(u64::MAX));
                }
                Some(Event::ChunkEnd) => {
                    let (size, signature) =
                        self.pending.take().ok_or_else(|| fail(err::ERR_INTERNAL))?;
                    self.step_chunk(size, signature)?;
                }
                Some(Event::End) => self.check_trailer()?,
                None => {}
            }
            if n == 0 && event.is_none() {
                break;
            }
            consumed = consumed.saturating_add(n);
            self.wire_left = self
                .wire_left
                .saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
            rest = rest.get(n..).unwrap_or_default();
        }
        Ok(Fed { consumed, produced })
    }
}

impl BodyValidator for Chunked {
    fn feed(&mut self, wire: &[u8], out: &mut [u8]) -> Result<Fed, S3Error> {
        let Some(mut te) = self.te.take() else {
            return self.feed_aws(wire, out);
        };
        // the HTTP chunked layer: framing bytes are consumed here, chunk data goes to the aws-chunked decoder
        let result = (|| -> Result<Fed, S3Error> {
            let (mut consumed, mut produced) = (0usize, 0usize);
            while !te.is_done() {
                let rest = wire.get(consumed..).unwrap_or_default();
                if rest.is_empty() {
                    break;
                }
                if let Some(remaining) = te.data_remaining() {
                    let k = usize::try_from(remaining)
                        .unwrap_or(usize::MAX)
                        .min(rest.len());
                    let dst = out.get_mut(produced..).unwrap_or_default();
                    let fed = self.feed_aws(rest.get(..k).unwrap_or_default(), dst)?;
                    te.advance_data(u64::try_from(fed.consumed).unwrap_or(u64::MAX));
                    consumed = consumed.saturating_add(fed.consumed);
                    produced = produced.saturating_add(fed.produced);
                    if fed.consumed == 0 {
                        // `out` is full: the caller drains it and feeds the rest
                        break;
                    }
                } else {
                    let n = te
                        .feed_control(rest)
                        .map_err(|_| fail(err::ERR_MALFORMED_MESSAGE))?;
                    consumed = consumed.saturating_add(n);
                    if n == 0 {
                        break;
                    }
                }
            }
            Ok(Fed { consumed, produced })
        })();
        self.te = Some(te);
        result
    }

    fn is_done(&self) -> bool {
        self.te.as_ref().is_some_and(te_chunked::Decoder::is_done)
    }

    fn finish(self: Box<Self>) -> Result<FinalValidation, S3Error> {
        // SEAM-07 INV-S3-20: complete only with the framing done (the Content-Length consumed, or the last HTTP
        // chunk), every chunk signature (and the trailer signature) verified, and the trailer checksum matched
        let framing_done = self
            .te
            .as_ref()
            .map_or(self.wire_left == 0, te_chunked::Decoder::is_done);
        let chain_done = self
            .chain
            .as_ref()
            .is_none_or(|c| c.is_finished() && (!self.trailer || c.is_trailer_verified()));
        let checksum_done = !self.trailer || self.checksum_verified;
        if !(self.decoder.is_done() && chain_done && checksum_done && framing_done) {
            return Err(fail(codes::S3_INCOMPLETE_BODY));
        }
        let (digest, len) = self.hasher.finish();
        Ok(FinalValidation {
            decoded_length: len,
            received_digest: received(digest, self.payload, self.sha_checksum)?,
            checksum: self.verified,
        })
    }
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod copy_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    /// The UploadPart normalization half of the trailer (XO 2026-11-06). #786's UploadPart normalizes through
    /// `put_args`, so this drives `put_args` itself with an UploadPart-classified request (`?partNumber=1&uploadId=u`).
    /// PRESERVE: the stock aws-cli trailer headers (HTTP-chunked, CRC32, the matching SDK algorithm) normalize to the
    /// decoded length. DENY on the same request: an unserved trailer algorithm, an SDK algorithm other than the
    /// trailer's, and a trailer mode with no `x-amz-trailer`.
    #[test]
    fn upload_part_normalization_runs_the_trailer_header_checks() {
        use nv_stx_s3::adapter::ParsedParts;
        use nv_stx_s3::op::{SourceAddr, TransportFacts};
        use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date};
        use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
        use nv_stx_types::id::TypedId;
        let id = |b: u8| {
            let mut a = [0u8; 16];
            a[15] = b;
            a
        };
        let ev = VerifiedRequestEvidence {
            adapter_digest: ArtifactDigest([7; 32]),
            adapter_instance_generation: NonZeroU64::new(1).unwrap(),
            endpoint: TypedId::from_bytes(id(3)).unwrap(),
            endpoint_generation: EndpointGeneration::new(1).unwrap(),
            tenant: TypedId::from_bytes(id(1)).unwrap(),
            namespace: TypedId::from_bytes(id(2)).unwrap(),
            credential: TypedId::from_bytes(id(4)).unwrap(),
            credential_generation: CredentialGeneration::new(1).unwrap(),
            principal: TypedId::from_bytes(id(5)).unwrap(),
            auth_form: AuthForm::Header,
            payload: PayloadMode::Streaming {
                chunk_signed: false,
                trailer: true,
            },
            signed_headers: vec!["host".into()],
            request_time_ms: 0,
            sni_host: "s3.example".into(),
            authority: "s3.example".into(),
            addressing: Addressing::Path,
            transport: TransportFacts { resumed: false },
            source: SourceAddr::V4([192, 0, 2, 1], 1),
        };
        let part = |headers: Vec<(&'static [u8], &'static [u8])>| {
            let req = ParsedRequest::new(ParsedParts {
                head_len: 0,
                method: b"PUT",
                raw_path: b"/b/k",
                raw_query: b"partNumber=1&uploadId=u",
                headers,
                authority: b"s3.example",
                framing: Framing::Chunked,
                expect_continue: true,
                keep_alive: false,
                op: S3OperationId::UploadPart,
                bucket: Some(b"bkt".to_vec()),
                key: Some(b"k".to_vec()),
                addressing: Addressing::Path,
                access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").unwrap(),
                date: SigV4Date::new(*b"20261106").unwrap(),
                region: SigningRegion::new(b"us-east-1").unwrap(),
                request_id: TypedId::from_bytes(id(9)).unwrap(),
            });
            assert_eq!(req.op(), S3OperationId::UploadPart);
            put_args(&req, &ev).map(|p| p.content_length)
        };
        let base: [(&'static [u8], &'static [u8]); 3] = [
            (b"transfer-encoding", b"chunked"),
            (b"content-encoding", b"aws-chunked"),
            (b"x-amz-decoded-content-length", b"11"),
        ];
        let with = |extra: &[(&'static [u8], &'static [u8])]| {
            let mut h = base.to_vec();
            h.extend_from_slice(extra);
            h
        };
        let crc32: (&'static [u8], &'static [u8]) = (b"x-amz-trailer", b"x-amz-checksum-crc32");
        assert_eq!(
            part(with(&[crc32, (b"x-amz-sdk-checksum-algorithm", b"CRC32")])).ok(),
            Some(11)
        );
        let refused = |h, want: ErrorCode| {
            assert_eq!(part(h).unwrap_err().error().code(), want);
        };
        refused(
            with(&[(b"x-amz-trailer", b"x-amz-checksum-sha1")]),
            codes::S3_HEADER_UNSUPPORTED,
        );
        refused(
            with(&[crc32, (b"x-amz-sdk-checksum-algorithm", b"SHA256")]),
            codes::S3_HEADER_UNSUPPORTED,
        );
        refused(with(&[]), codes::S3_CHUNK_FRAMING_INVALID);
    }

    /// DENY (rev5 M-1): a template with a placeholder renders the kind's title; neither the placeholder nor a value
    /// that would fill it appears. PRESERVE: a template without one renders itself.
    #[test]
    fn ct_s3_49_a_placeholder_template_renders_the_kind_title() {
        let shown = s3_message(
            "S3_TEST_PLACEHOLDER",
            "Bucket {bucket} is gone.",
            ErrorKind::NotFound,
        );
        assert_eq!(shown, ErrorKind::NotFound.title());
        assert!(!shown.contains("{bucket}") && !shown.contains("Bucket"));
        assert_eq!(
            s3_message(
                "S3_TEST_PLAIN",
                "The access key is not active.",
                ErrorKind::Unauthenticated
            ),
            "The access key is not active."
        );
    }

    /// The `Content-MD5` decoder against RFC 4648 §10 style vectors: the MD5 of "" and of "abc" (RFC 1321 A.5).
    #[test]
    fn content_md5_decodes_only_canonical_base64_of_16_bytes() {
        assert_eq!(
            base64_md5(b"1B2M2Y8AsgTpgAmY7PhCfg=="),
            Some([
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ])
        );
        assert_eq!(
            base64_md5(b"kAFQmDzST7DWlj99KOF/cg=="),
            Some([
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ])
        );
        for bad in [
            &b"1B2M2Y8AsgTpgAmY7PhCfh=="[..],
            b"1B2M2Y8AsgTpgAmY7PhCfg=",
            b"1B2M2Y8AsgTpgAmY7PhC*g==",
            b"",
        ] {
            assert_eq!(base64_md5(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn ranges_parse_one_spec_only() {
        assert_eq!(range(b"bytes=0-9"), Some(RangeSpec::FromTo(0, 9)));
        assert_eq!(range(b"bytes=5-"), Some(RangeSpec::From(5)));
        assert_eq!(range(b"bytes=-3"), Some(RangeSpec::Suffix(3)));
        for bad in [
            &b"bytes=9-0"[..],
            b"bytes=-0",
            b"bytes=-",
            b"bytes=0-1,3-4",
            b"items=0-1",
            b"bytes=a-1",
        ] {
            assert_eq!(range(bad), None, "{bad:?}");
        }
    }
}
