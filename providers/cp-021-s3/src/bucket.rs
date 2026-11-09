//! The bucket operations' request checks and the `ListAllMyBucketsResult` document (SEAM-07 §3.8 rows 1-3): the lb op
//! gate's oracles for ListBuckets, CreateBucket and DeleteBucket (none of them is normalized: nothing is relayed as an
//! object operation), and the one request body CP-021 reads for them, CreateBucket's `CreateBucketConfiguration`.
//!
//! `op::classify` already admits these operations only with an empty query (bar `x-id`), so no query parameter
//! reaches here. Every header this version cannot honour is an explicit refusal, never ignored (SEAM-07 INV-S3-22).
//!
//! The configuration body is recognised, not parsed by a general XML parser: an empty body, or exactly one
//! `CreateBucketConfiguration` root (optionally after the XML declaration, with at most the S3 namespace attribute)
//! holding at most one `LocationConstraint`. No DTD, processing instruction other than the declaration, comment, CDATA
//! section or entity or character reference is accepted at all, so none can be expanded (SEAM-07 INV-S3-08).

use nv_stx_errors::{err, s3 as codes};
use nv_stx_s3::adapter::{Framing, ParsedRequest, S3Error};
use nv_stx_s3::sigv4::SigningRegion;

use crate::adapter::{bucket_name, conditional, refused_on_any_op, starts_with_ci};
use crate::checksum::Algorithm;
use crate::delete::{BodyDigest, named_digest};
use crate::list::iso8601_ms;

/// The largest `CreateBucketConfiguration` CP-021 reads, in bytes. A body over it is `S3_XML_MALFORMED`, refused from
/// its declared length before a byte is read (SEAM-07 INV-S3-08, INV-S3-11).
pub const CREATE_BUCKET_BODY_MAX: u64 = 1_024;

/// The S3 XML namespace, the only attribute value the configuration root may carry.
const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// What CreateBucket's head says about its body: the bytes the lb reads and hands to [`create_bucket_config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateBucketArgs {
    /// The declared body length, at most [`CREATE_BUCKET_BODY_MAX`]; 0 for no body.
    pub body_len: u64,
}

fn fail(code: nv_stx_errors::ErrorCode) -> S3Error {
    S3Error::code(code)
}

/// No body and no refused header: ListBuckets' and DeleteBucket's shared checks.
fn plain(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    if !matches!(req.framing(), Framing::None | Framing::Length(0)) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    // SEAM-07 INV-S3-22: a header this version cannot honour is refused, never ignored
    if req
        .headers()
        .iter()
        .any(|&(n, _)| conditional(n) || refused_on_any_op(n))
    {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    Ok(())
}

/// ListBuckets' checks (§3.8 row 1): the service path (no bucket), no body, no refused header.
///
/// # Errors
/// `S3_OPERATION_UNSUPPORTED` for a bucket in the path or a body; `S3_HEADER_UNSUPPORTED` for a refused header.
pub fn list_buckets_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    if req.bucket().is_some_and(|b| !b.is_empty()) {
        return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
    }
    plain(req)
}

/// (S1.14 task 3, pilot) CreateTenantPrincipal's checks: as [`list_buckets_args`], the service path, no body, no
/// refused header. The request names nothing: storage mints the principal, the credential and its secret.
///
/// # Errors
/// As [`list_buckets_args`].
pub fn create_principal_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    list_buckets_args(req)
}

/// The one query value of a destination-grant request, decoded once (`op::classify` admitted exactly one parameter,
/// `name`); `None` for no value.
fn grant_query_value(req: &ParsedRequest<'_>, name: &[u8]) -> Option<Vec<u8>> {
    let raw = req.raw_query();
    let value = raw.strip_prefix(name)?.strip_prefix(b"=")?;
    crate::http::pct::decode_once(value).ok()
}

/// (WP-D2-05 task 2 PR-2, pilot) CreateDestinationGrant's checks, before any lookup: DeleteBucket's (a valid bucket
/// name, no body, no refused header) and the `x-nv-stx-destination-grants` value: the extension release digest as
/// exactly 64 lowercase hex digits. Returns the 32 digest bytes; the grant ID is storage's to mint, never the request's.
///
/// # Errors
/// As [`delete_bucket_args`]; `DM_NON_CANONICAL_TEXT` (400 `InvalidArgument`) for a missing, short, long, uppercase or
/// non-hex digest.
pub fn create_destination_grant_args(req: &ParsedRequest<'_>) -> Result<[u8; 32], S3Error> {
    delete_bucket_args(req)?;
    let bad = || fail(nv_stx_errors::dm::DM_NON_CANONICAL_TEXT);
    let text = grant_query_value(req, b"x-nv-stx-destination-grants").ok_or_else(bad)?;
    // Lowercase hex only: checked here, so `from_str_radix` never sees a sign or an uppercase digit.
    if text.len() != 64 || !text.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad());
    }
    let (pairs, rest) = text.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(bad());
    }
    let mut digest = [0u8; 32];
    for (out, pair) in digest.iter_mut().zip(pairs) {
        *out = std::str::from_utf8(pair)
            .ok()
            .and_then(|s| u8::from_str_radix(s, 16).ok())
            .ok_or_else(bad)?;
    }
    Ok(digest)
}

/// (WP-D2-05 task 2 PR-2, pilot) RevokeDestinationGrant's checks, before any lookup: DeleteBucket's and the
/// `x-nv-stx-destination-grant` value: the grant's canonical SEAM-02 text (`gt_` and 26 lowercase base32 characters).
///
/// # Errors
/// As [`delete_bucket_args`]; `DM_INVALID_ID` (400 `InvalidArgument`) for a missing value or one that is not a
/// canonical `DestinationGrantId` (another kind's prefix included).
pub fn revoke_destination_grant_args(
    req: &ParsedRequest<'_>,
) -> Result<nv_stx_types::id::DestinationGrantId, S3Error> {
    delete_bucket_args(req)?;
    let bad = || fail(nv_stx_errors::dm::DM_INVALID_ID);
    let text = grant_query_value(req, b"x-nv-stx-destination-grant").ok_or_else(bad)?;
    let text = core::str::from_utf8(&text).map_err(|_| bad())?;
    nv_stx_types::id::DestinationGrantId::parse_text(text).map_err(|_| bad())
}

/// (SEAM-21 slice 1, pilot) GetBucketLimits' checks, before any lookup: DeleteBucket's (a valid bucket name, no body,
/// no refused header, no conditional); `op::classify` admitted the query `x-nv-stx-limits` alone.
///
/// # Errors
/// As [`delete_bucket_args`].
pub fn get_bucket_limits_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    delete_bucket_args(req)
}

/// The largest PutBucketLimits body (nv-stx-admission `bucket::LIMITS_BODY_MAX`, 4 KiB).
pub const LIMITS_BODY_MAX: u64 = nv_stx_admission::bucket::LIMITS_BODY_MAX as u64;

/// What [`put_bucket_limits_args`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitsArgs {
    /// The declared body length, 1..=[`LIMITS_BODY_MAX`].
    pub body_len: u64,
    /// The body digest the request names, if any, compared with the whole body before the change is parsed.
    pub digest: Option<BodyDigest>,
    /// The limits document generation the `If-Match` names (`"lim-<generation>"`; 0 for a bucket with no document).
    pub expected_generation: u64,
}

/// (SEAM-21 slice 1, pilot) PutBucketLimits' head checks, before any lookup: PutBucketPolicy's (a valid bucket name, no
/// refused header, a plain body of 1..=[`LIMITS_BODY_MAX`] bytes, at most one digest), and exactly one `If-Match`
/// naming a limits ETag. The write is conditional by construction: a blind overwrite of the bucket's limits is never
/// served (SEAM-21 §3.20 "If-Match on the document").
///
/// # Errors
/// As [`put_bucket_policy_args`], with `ADM_LIMIT_ENCODING_INVALID` for a body over the bound; `ERR_PRECONDITION_REQUIRED`
/// for no `If-Match`; `ERR_REVISION_CONFLICT` (412) for two of them or one that is not a `"lim-<generation>"` ETag (it
/// can never match the document's).
pub fn put_bucket_limits_args(req: &ParsedRequest<'_>) -> Result<LimitsArgs, S3Error> {
    let (body_len, digest) = body_head(
        req,
        LIMITS_BODY_MAX,
        nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID,
        true,
    )?;
    let mut values = req
        .headers()
        .iter()
        .filter(|&&(n, _)| n.eq_ignore_ascii_case(b"if-match"))
        .map(|&(_, v)| v);
    let first = values
        .next()
        .ok_or_else(|| fail(err::ERR_PRECONDITION_REQUIRED))?;
    if values.next().is_some() {
        return Err(fail(err::ERR_REVISION_CONFLICT));
    }
    let expected_generation = nv_stx_admission::bucket::parse_if_match(first)
        .ok_or_else(|| fail(err::ERR_REVISION_CONFLICT))?;
    Ok(LimitsArgs {
        body_len,
        digest,
        expected_generation,
    })
}

/// DeleteBucket's checks (§3.8 row 3): a valid bucket name, no body, no refused header.
///
/// # Errors
/// `DM_INVALID_NAME` for a bucket name outside the rules; `S3_OPERATION_UNSUPPORTED` for a body;
/// `S3_HEADER_UNSUPPORTED` for a refused header.
pub fn delete_bucket_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    if !req.bucket().is_some_and(bucket_name) {
        return Err(fail(nv_stx_errors::dm::DM_INVALID_NAME));
    }
    plain(req)
}

/// GetBucketPolicy's and DeleteBucketPolicy's checks (WP-D0-17 PR-2): a valid bucket name, no body, no refused header
/// (`op::classify` admitted the query `policy` alone).
///
/// # Errors
/// As [`delete_bucket_args`].
pub fn bucket_policy_args(req: &ParsedRequest<'_>) -> Result<(), S3Error> {
    delete_bucket_args(req)
}

/// The largest bucket policy document (SEAM-14 §3.13 "Limits": 20 KiB).
pub const POLICY_BODY_MAX: u64 = 20 * 1024;

/// What [`put_bucket_policy_args`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyArgs {
    /// The declared body length, 1..=[`POLICY_BODY_MAX`].
    pub body_len: u64,
    /// The digest the request names over its body (`Content-MD5` or one `x-amz-checksum-*`; current AWS SDKs always
    /// send one), compared with the whole body by [`crate::delete::check_digest`] before the document is parsed.
    pub digest: Option<BodyDigest>,
}

/// PutBucketPolicy's head checks (WP-D0-17 PR-2), before any lookup: a valid bucket name; no header this version
/// cannot honour; a plain body of 1..=[`POLICY_BODY_MAX`] bytes; at most one body digest, which the lb verifies
/// (SEAM-07 INV-S3-20: never accepted unchecked). An `x-amz-sdk-checksum-algorithm` is accepted only when it names the
/// checksum header sent. The document's grammar is the namespace's authorization provider's (CP-018), checked by the lb
/// once the body is read.
///
/// # Errors
/// `DM_INVALID_NAME`; `S3_HEADER_UNSUPPORTED` for a refused header, a checksum algorithm not served or an
/// `x-amz-sdk-checksum-algorithm` naming another one; `S3_DIGEST_MALFORMED` for a malformed or second digest;
/// `S3_OPERATION_UNSUPPORTED` for a chunked or aws-chunked body; `S3_MISSING_BODY` for an empty one;
/// `S3_POLICY_MALFORMED` for one over the bound, refused from its declared length before a byte is read (SEAM-07
/// INV-S3-11).
pub fn put_bucket_policy_args(req: &ParsedRequest<'_>) -> Result<PolicyArgs, S3Error> {
    let (body_len, digest) = config_body_head(req, POLICY_BODY_MAX, codes::S3_POLICY_MALFORMED)?;
    Ok(PolicyArgs { body_len, digest })
}

/// The largest `VersioningConfiguration` CP-021 reads, in bytes (S4.6 slice 1).
pub const VERSIONING_BODY_MAX: u64 = 1_024;

/// The `Status` a PutBucketVersioning asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersioningStatus {
    /// `Enabled`.
    Enabled,
    /// `Suspended`.
    Suspended,
}

impl VersioningStatus {
    /// The state's byte in the SEAM-08 `BucketTarget` document (`nv_stx_rpc::exec::VERSIONING_ENABLED` / `_SUSPENDED`,
    /// the SEAM-03 `Versioning` enum values).
    #[must_use]
    pub fn wire(self) -> u8 {
        match self {
            Self::Enabled => 2,
            Self::Suspended => 3,
        }
    }
}

/// PutBucketVersioning's head checks (S4.6 slice 1), before any lookup: PutBucketPolicy's, with a body of
/// 1..=[`VERSIONING_BODY_MAX`] bytes, and no `x-amz-mfa` (MFA delete is not served: refused, never ignored).
///
/// # Errors
/// As [`put_bucket_policy_args`], with `S3_XML_MALFORMED` for a body over the bound; `S3_HEADER_UNSUPPORTED` for
/// `x-amz-mfa`.
pub fn put_bucket_versioning_args(req: &ParsedRequest<'_>) -> Result<PolicyArgs, S3Error> {
    // SEAM-07 INV-S3-22: MFA delete is not served; its header is refused, never ignored
    if req
        .headers()
        .iter()
        .any(|&(n, _)| n.eq_ignore_ascii_case(b"x-amz-mfa"))
    {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    let (body_len, digest) = config_body_head(req, VERSIONING_BODY_MAX, codes::S3_XML_MALFORMED)?;
    Ok(PolicyArgs { body_len, digest })
}

/// A PutBucketVersioning body: exactly one `VersioningConfiguration` root (optionally after the XML declaration, with
/// at most the S3 namespace attribute) holding one `Status` of `Enabled` or `Suspended`, and at most one `MfaDelete`
/// of `Disabled`. No DTD, comment or CDATA section is accepted (SEAM-07 INV-S3-08).
///
/// # Errors
/// `S3_MISSING_BODY` for an empty body; `S3_XML_MALFORMED` for anything else outside that form, including no
/// `Status` (nothing to change is refused, never a silent success); `S3_HEADER_UNSUPPORTED` for `MfaDelete` `Enabled`.
pub fn parse_versioning(body: &[u8]) -> Result<VersioningStatus, S3Error> {
    let malformed = || fail(codes::S3_XML_MALFORMED);
    if body.is_empty() {
        return Err(fail(codes::S3_MISSING_BODY));
    }
    if u64::try_from(body.len()).map_or(true, |n| n > VERSIONING_BODY_MAX) {
        return Err(malformed());
    }
    let mut c = crate::complete::Cursor::new(body);
    c.prolog()?;
    c.open("VersioningConfiguration", true)?;
    let mut status = None;
    let mut mfa = false;
    loop {
        c.ws();
        if c.at(b"</") {
            c.close("VersioningConfiguration")?;
            break;
        }
        let name = c.open_any()?;
        c.attributes(false)?;
        match name.as_slice() {
            b"Status" if status.is_none() => {
                status = Some(match c.text(9)?.as_slice() {
                    b"Enabled" => VersioningStatus::Enabled,
                    b"Suspended" => VersioningStatus::Suspended,
                    _ => return Err(malformed()),
                });
                c.close("Status")?;
            }
            b"MfaDelete" if !mfa => {
                mfa = true;
                match c.text(8)?.as_slice() {
                    b"Disabled" => {}
                    // SEAM-07 INV-S3-22: MFA delete is not served; refused, never stored as if it were
                    b"Enabled" => return Err(fail(codes::S3_HEADER_UNSUPPORTED)),
                    _ => return Err(malformed()),
                }
                c.close("MfaDelete")?;
            }
            _ => return Err(malformed()),
        }
    }
    c.ws();
    if !c.at_end() {
        return Err(malformed());
    }
    status.ok_or_else(malformed)
}

/// A bucket-configuration write's shared head checks: a valid bucket name; no header this version cannot honour; a
/// plain body of 1..=`max` bytes (`over` past it, from the declared length); at most one body digest, and an
/// `x-amz-sdk-checksum-algorithm` only naming the checksum header sent.
fn config_body_head(
    req: &ParsedRequest<'_>,
    max: u64,
    over: nv_stx_errors::ErrorCode,
) -> Result<(u64, Option<BodyDigest>), S3Error> {
    body_head(req, max, over, false)
}

/// [`config_body_head`], with `If-Match` left to the caller when `if_match` is set (PutBucketLimits); every other
/// conditional is refused as before.
fn body_head(
    req: &ParsedRequest<'_>,
    max: u64,
    over: nv_stx_errors::ErrorCode,
    if_match: bool,
) -> Result<(u64, Option<BodyDigest>), S3Error> {
    if !req.bucket().is_some_and(bucket_name) {
        return Err(fail(nv_stx_errors::dm::DM_INVALID_NAME));
    }
    // SEAM-07 INV-S3-22: a header this version cannot honour is refused, never ignored
    if req.headers().iter().any(|&(n, _)| {
        refused_on_any_op(n)
            || (conditional(n) && !(if_match && n.eq_ignore_ascii_case(b"if-match")))
            || n.eq_ignore_ascii_case(b"content-encoding")
            || n.eq_ignore_ascii_case(b"x-amz-decoded-content-length")
            || n.eq_ignore_ascii_case(b"x-amz-confirm-remove-self-bucket-access")
    }) {
        return Err(fail(codes::S3_HEADER_UNSUPPORTED));
    }
    let body_len = match req.framing() {
        Framing::None | Framing::Length(0) => return Err(fail(codes::S3_MISSING_BODY)),
        Framing::Length(n) if n > max => return Err(fail(over)),
        Framing::Length(n) => n,
        _ => return Err(fail(codes::S3_OPERATION_UNSUPPORTED)),
    };
    let digest = named_digest(req)?;
    let named = match &digest {
        Some(BodyDigest::Checksum(alg, _)) => Some(*alg),
        _ => None,
    };
    for &(n, v) in req.headers() {
        if n.eq_ignore_ascii_case(b"x-amz-sdk-checksum-algorithm")
            && (named.is_none() || Algorithm::from_sdk_name(v.trim_ascii()) != named)
        {
            return Err(fail(codes::S3_HEADER_UNSUPPORTED));
        }
    }
    Ok((body_len, digest))
}

/// A CreateBucket header this version cannot honour, other than the lock flag: the any-operation refusals, the
/// conditionals, an ACL other than `private` (OD-S3-08), ownership controls other than the only mode served
/// (`BucketOwnerEnforced`), request checksums (none is verified for this body), and any content coding or decoded
/// length (the configuration is read as plain bytes; aws-chunked is not decoded here).
fn create_header_unsupported(name: &[u8], value: &[u8]) -> bool {
    refused_on_any_op(name)
        || conditional(name)
        || name.eq_ignore_ascii_case(b"content-encoding")
        || name.eq_ignore_ascii_case(b"x-amz-decoded-content-length")
        || starts_with_ci(name, b"x-amz-checksum-")
        || name.eq_ignore_ascii_case(b"x-amz-sdk-checksum-algorithm")
        || (name.eq_ignore_ascii_case(b"x-amz-acl") && value != b"private")
        || (name.eq_ignore_ascii_case(b"x-amz-object-ownership") && value != b"BucketOwnerEnforced")
}

/// CreateBucket's head checks (§3.8 row 2), before any lookup: a valid bucket name; no lock-enabled bucket; no
/// header this version cannot honour; a plain body of at most [`CREATE_BUCKET_BODY_MAX`] bytes.
///
/// # Errors
/// `DM_INVALID_NAME` for a bucket name outside the rules; `ERR_FEATURE_NOT_INSTALLED` (501) for
/// `x-amz-bucket-object-lock-enabled: true`, before authorization (SEAM-14 §3.11.1 rule 2); `S3_HEADER_UNSUPPORTED`
/// for a refused header; `S3_OPERATION_UNSUPPORTED` for a chunked or aws-chunked body; `S3_XML_MALFORMED` for a body
/// over the bound.
pub fn create_bucket_args(req: &ParsedRequest<'_>) -> Result<CreateBucketArgs, S3Error> {
    if !req.bucket().is_some_and(bucket_name) {
        return Err(fail(nv_stx_errors::dm::DM_INVALID_NAME));
    }
    for &(n, v) in req.headers() {
        if n.eq_ignore_ascii_case(b"x-amz-bucket-object-lock-enabled") {
            if v.eq_ignore_ascii_case(b"true") {
                // SEAM-07 INV-S3-22: Object Lock is not installed; a lock-enabled bucket is never created unlocked
                return Err(fail(err::ERR_FEATURE_NOT_INSTALLED));
            }
            if !v.eq_ignore_ascii_case(b"false") {
                return Err(fail(codes::S3_HEADER_UNSUPPORTED));
            }
        } else if create_header_unsupported(n, v) {
            return Err(fail(codes::S3_HEADER_UNSUPPORTED));
        }
    }
    let body_len = match req.framing() {
        Framing::None => 0,
        Framing::Length(n) => n,
        _ => return Err(fail(codes::S3_OPERATION_UNSUPPORTED)),
    };
    // SEAM-07 INV-S3-11: an overrun is the precise error, refused before the body is read
    if body_len > CREATE_BUCKET_BODY_MAX {
        return Err(fail(codes::S3_XML_MALFORMED));
    }
    Ok(CreateBucketArgs { body_len })
}

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// `s` with `tag` (an exact `<…>` token) removed from its front after leading whitespace, or `None`.
fn eat<'s>(s: &'s str, tag: &str) -> Option<&'s str> {
    s.trim_start_matches(is_ws).strip_prefix(tag)
}

/// The configuration root's attributes (the text between the element name and `>`): nothing, or exactly the S3
/// namespace declaration in either quote style.
fn root_attributes_ok(attrs: &str) -> bool {
    let a = attrs.trim_matches(is_ws);
    a.is_empty()
        || a.strip_prefix("xmlns=")
            .is_some_and(|v| v == format!("\"{S3_XMLNS}\"") || v == format!("'{S3_XMLNS}'"))
}

/// The `LocationConstraint` a `CreateBucketConfiguration` body names (`None` for an empty body, no element or an empty
/// one), recognised exactly as the module documentation says.
///
/// # Errors
/// `S3_XML_MALFORMED` for anything else: more than [`CREATE_BUCKET_BODY_MAX`] bytes, not UTF-8, a markup declaration,
/// a processing instruction other than the leading XML declaration, a reference, another root, another attribute, a
/// second `LocationConstraint`, or bytes after the root. `S3_OPERATION_UNSUPPORTED` for a child element other than
/// `LocationConstraint` (a configuration this version cannot honour, never ignored).
fn location_constraint(body: &[u8]) -> Result<Option<&str>, S3Error> {
    let malformed = || fail(codes::S3_XML_MALFORMED);
    if u64::try_from(body.len()).unwrap_or(u64::MAX) > CREATE_BUCKET_BODY_MAX {
        return Err(malformed());
    }
    let s = core::str::from_utf8(body).map_err(|_| malformed())?;
    let mut rest = s.trim_matches(is_ws);
    if rest.is_empty() {
        return Ok(None);
    }
    // the XML declaration, once, first; its content holds no markup
    if let Some(r) = rest.strip_prefix("<?xml") {
        let end = r.find("?>").ok_or_else(malformed)?;
        let decl = r.get(..end).ok_or_else(malformed)?;
        if !decl.starts_with(is_ws) || decl.contains(['<', '>']) {
            return Err(malformed());
        }
        rest = r.get(end.saturating_add(2)..).ok_or_else(malformed)?;
    }
    // SEAM-07 INV-S3-08: no DTD, other processing instruction, comment, CDATA or reference anywhere
    if rest.contains("<!") || rest.contains("<?") || rest.contains('&') {
        return Err(malformed());
    }
    let r = eat(rest, "<CreateBucketConfiguration").ok_or_else(malformed)?;
    let close = r.find('>').ok_or_else(malformed)?;
    let attrs = r.get(..close).ok_or_else(malformed)?;
    if attrs.ends_with('/') {
        // `<CreateBucketConfiguration/>`: an empty configuration
        if !root_attributes_ok(attrs.trim_end_matches('/'))
            || !r
                .get(close.saturating_add(1)..)
                .ok_or_else(malformed)?
                .trim_matches(is_ws)
                .is_empty()
        {
            return Err(malformed());
        }
        return Ok(None);
    }
    if !(attrs.is_empty() || attrs.starts_with(is_ws)) || !root_attributes_ok(attrs) {
        return Err(malformed());
    }
    let mut r = r.get(close.saturating_add(1)..).ok_or_else(malformed)?;
    let mut constraint = None;
    let mut seen = false;
    loop {
        if let Some(after) = eat(r, "</CreateBucketConfiguration>") {
            if !after.trim_matches(is_ws).is_empty() {
                return Err(malformed());
            }
            return Ok(constraint);
        }
        let t = r.trim_start_matches(is_ws);
        if let Some(after) = t.strip_prefix("<LocationConstraint/>") {
            if seen {
                return Err(malformed());
            }
            seen = true;
            r = after;
        } else if let Some(after) = t.strip_prefix("<LocationConstraint>") {
            if seen {
                return Err(malformed());
            }
            seen = true;
            let end = after.find("</LocationConstraint>").ok_or_else(malformed)?;
            let text = after.get(..end).ok_or_else(malformed)?;
            if text.contains('<') {
                return Err(malformed());
            }
            constraint = Some(text).filter(|v| !v.is_empty());
            r = after
                .get(end.saturating_add("</LocationConstraint>".len())..)
                .ok_or_else(malformed)?;
        } else if t.starts_with('<') && !t.starts_with("</") {
            // SEAM-07 INV-S3-22: another configuration element (a location type, a directory bucket's fields) is a
            // feature this version does not serve, never ignored
            return Err(fail(codes::S3_OPERATION_UNSUPPORTED));
        } else {
            return Err(malformed());
        }
    }
}

/// CreateBucket's body check (§3.8 row 2): a `LocationConstraint`, when present and non-empty, must equal the
/// endpoint's `signing_region` (OD-S3-06's default; an empty or absent one is the endpoint's region).
///
/// # Errors
/// `S3_LOCATION_CONSTRAINT_INVALID` (`400 InvalidLocationConstraint`) for another region; the refusals of the
/// recognizer (see the module documentation).
pub fn create_bucket_config(body: &[u8], region: &SigningRegion) -> Result<(), S3Error> {
    match location_constraint(body)? {
        Some(c) if c != region.as_str() => Err(fail(codes::S3_LOCATION_CONSTRAINT_INVALID)),
        _ => Ok(()),
    }
}

/// One bucket of a ListBuckets answer: its name and creation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketEntry<'a> {
    /// The bucket name, as stored.
    pub name: &'a [u8],
    /// The creation time, Unix milliseconds.
    pub created_ms: u64,
}

/// The `ListAllMyBucketsResult` document for `buckets` (the caller-visible ones, in the order given) on an endpoint
/// whose region is `region`; `owner_id`, when given, is rendered as `<Owner><ID>`. `render_success` frames it
/// (`SuccessOutcome::ListBuckets`).
///
/// # Errors
/// `ERR_INTERNAL` for an entry outside its shape (a name the §3.9.1 rules refuse, a time that cannot be rendered), so
/// a corrupt answer is never rendered as a partial list.
pub fn list_buckets_document(
    buckets: &[BucketEntry<'_>],
    owner_id: Option<&str>,
    region: &SigningRegion,
) -> Result<Vec<u8>, S3Error> {
    let internal = |what: &'static str| {
        tracing::error!(
            what,
            "a ListBuckets answer outside its shape was not rendered"
        );
        S3Error::code(err::ERR_INTERNAL)
    };
    let mut b = String::with_capacity(buckets.len().saturating_mul(160).saturating_add(256));
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    b.push_str("<ListAllMyBucketsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    if let Some(id) = owner_id {
        b.push_str("<Owner><ID>");
        crate::adapter::xml_text(id, &mut b);
        b.push_str("</ID></Owner>");
    }
    b.push_str("<Buckets>");
    for e in buckets {
        if !bucket_name(e.name) {
            return Err(internal("name"));
        }
        let name = core::str::from_utf8(e.name).map_err(|_| internal("name"))?;
        let when = iso8601_ms(e.created_ms).ok_or_else(|| internal("time"))?;
        b.push_str("<Bucket><Name>");
        b.push_str(name);
        b.push_str("</Name><CreationDate>");
        b.push_str(&when);
        b.push_str("</CreationDate><BucketRegion>");
        crate::adapter::xml_text(region.as_str(), &mut b);
        b.push_str("</BucketRegion></Bucket>");
    }
    b.push_str("</Buckets></ListAllMyBucketsResult>");
    Ok(b.into_bytes())
}

#[cfg(test)]
#[path = "bucket_tests.rs"]
mod tests;
