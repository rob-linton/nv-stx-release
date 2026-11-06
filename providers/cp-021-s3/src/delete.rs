//! DeleteObjects (SEAM-07 §3.14, `POST /{bucket}?delete`): the request checks, the body digest, the bounded parse of
//!
//! ```xml
//! <Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
//!   <Object><Key>k</Key></Object>
//!   ...
//!   <Quiet>true</Quiet>
//! </Delete>
//! ```
//!
//! and the `DeleteResult` document. nv-stx-lb runs each key through its key DELETE path and hands the per-key outcome
//! back here for rendering.
//!
//! Refusals, each a registered code:
//! - **Before any lookup** ([`delete_objects_args`]): a body framed other than by `Content-Length` is
//!   `S3_MISSING_CONTENT_LENGTH`; an empty one `S3_MISSING_BODY`; one over [`BODY_MAX`] (the §3.3 8 MiB envelope)
//!   `S3_CONTROL_TOO_LARGE`. Neither `Content-MD5` nor one `x-amz-checksum-{crc32,crc32c,crc64nvme,sha256}` (§3.14: one is
//!   required), a malformed value, or more than one of them: `S3_DIGEST_MALFORMED` (`400 InvalidDigest`). Another
//!   checksum algorithm, `x-amz-bypass-governance-retention` (no Object Lock is served), `x-amz-mfa`, a conditional or
//!   an any-operation refusal: `S3_HEADER_UNSUPPORTED` (`501`), never ignored (INV-S3-22).
//! - **The digest** ([`check_digest`]), over the whole body before it is parsed: `S3_CONTENT_MD5_MISMATCH` or
//!   `S3_CHECKSUM_MISMATCH` (both `400 BadDigest`).
//! - **The document** ([`parse_delete`]): `S3_XML_MALFORMED` for a DTD, comment, CDATA section, processing instruction
//!   (INV-S3-08), an unknown element or attribute, no `Object`, more than [`KEYS_MAX`] (INV-S3-15), an empty `Key`, a
//!   key over 1,024 bytes, not UTF-8 or holding a control character (so every key parsed is a SEAM-02 `ObjectKey`), `Quiet` other than `true`/`false`, or bytes after the root.
//!   A `VersionId` is `S3_HEADER_UNSUPPORTED` (`501`): version deletes are not served yet, so one is refused, never
//!   dropped to a current-version delete.
//!
//! A key named twice is deleted once and reported once (§3.14).

use md5::{Digest as _, Md5};
use nv_stx_errors::map::s3::S3Resource;
use nv_stx_errors::{NvStxError, dm, s3 as codes};
use nv_stx_s3::adapter::{Framing, ParsedRequest, S3Error};
use nv_stx_s3::op::{
    BodyPlan, Conditions, NormalizedOperation, OperationArgs, S3OperationId,
    VerifiedRequestEvidence,
};
use nv_stx_types::id::RequestId;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{DomainError, PublicVersionSelector};

use crate::adapter::{
    bucket_name, conditional, error_mapping, refused_on_any_op, starts_with_ci, xml_text,
};
use crate::checksum::{Algorithm, Running, decode_base64};
use crate::complete::Cursor;

/// The DeleteObjects envelope (SEAM-07 §3.3: `DeleteObjects` 8 MiB).
pub const BODY_MAX: u64 = 8_388_608;
/// The most keys one request names (SEAM-07 §3.14, MVP §7 L522).
pub const KEYS_MAX: usize = 1_000;
/// The longest key, in bytes (SEAM-07 INV-S3-10).
pub const KEY_MAX: usize = 1_024;

/// The digest the request names over its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyDigest {
    /// `Content-MD5`.
    Md5([u8; 16]),
    /// `x-amz-checksum-<alg>`, decoded.
    Checksum(Algorithm, Vec<u8>),
}

/// What [`delete_objects_args`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteArgs {
    /// The body length, 1..=[`BODY_MAX`].
    pub body_len: u64,
    /// The digest to compare the body with.
    pub digest: BodyDigest,
}

/// The parsed document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    /// `Quiet`: only errors are reported.
    pub quiet: bool,
    /// The keys, byte-exact, in document order, each once.
    pub keys: Vec<Vec<u8>>,
}

fn fail(code: nv_stx_errors::ErrorCode) -> S3Error {
    S3Error::code(code)
}

/// The header checks of a DeleteObjects, before any lookup (the lb op gate's oracle).
///
/// # Errors
/// See the module documentation.
pub fn delete_objects_args(req: &ParsedRequest<'_>) -> Result<DeleteArgs, S3Error> {
    let body_len = match req.framing() {
        Framing::Length(0) | Framing::None => return Err(fail(codes::S3_MISSING_BODY)),
        Framing::Length(n) => n,
        Framing::Chunked => return Err(fail(codes::S3_MISSING_CONTENT_LENGTH)),
    };
    if body_len > BODY_MAX {
        return Err(fail(codes::S3_CONTROL_TOO_LARGE));
    }
    for &(name, _) in req.headers() {
        // SEAM-07 INV-S3-22: a header this version cannot honour is refused, never ignored
        if conditional(name)
            || refused_on_any_op(name)
            || name.eq_ignore_ascii_case(b"x-amz-bypass-governance-retention")
            || name.eq_ignore_ascii_case(b"x-amz-mfa")
        {
            return Err(fail(codes::S3_HEADER_UNSUPPORTED));
        }
    }
    // SEAM-07 INV-S3-20: (§3.14) Content-MD5 or an x-amz-checksum-* header is required on the body
    let digest = named_digest(req)?.ok_or_else(|| fail(codes::S3_DIGEST_MALFORMED))?;
    Ok(DeleteArgs { body_len, digest })
}

/// The one body digest a request names, `Content-MD5` or one `x-amz-checksum-{crc32,crc32c,crc64nvme,sha256}`, decoded; `None`
/// when it names none. Shared by DeleteObjects and PutBucketPolicy, each of which compares it with the whole body
/// through [`check_digest`].
///
/// # Errors
/// `S3_DIGEST_MALFORMED` (`400 InvalidDigest`) for a malformed value or more than one digest; `S3_HEADER_UNSUPPORTED`
/// (`501`) for a checksum algorithm not served (SHA1).
pub fn named_digest(req: &ParsedRequest<'_>) -> Result<Option<BodyDigest>, S3Error> {
    let mut digest: Option<BodyDigest> = None;
    for &(name, value) in req.headers() {
        let this = if name.eq_ignore_ascii_case(b"content-md5") {
            let raw = decode_base64(value).ok_or_else(|| fail(codes::S3_DIGEST_MALFORMED))?;
            let md5: [u8; 16] = raw
                .try_into()
                .map_err(|_| fail(codes::S3_DIGEST_MALFORMED))?;
            BodyDigest::Md5(md5)
        } else if starts_with_ci(name, b"x-amz-checksum-") {
            let alg = Algorithm::from_header_name(name)
                .ok_or_else(|| fail(codes::S3_HEADER_UNSUPPORTED))?;
            let raw = decode_base64(value).ok_or_else(|| fail(codes::S3_DIGEST_MALFORMED))?;
            if raw.len() != Running::new(alg).finish().len() {
                return Err(fail(codes::S3_DIGEST_MALFORMED));
            }
            BodyDigest::Checksum(alg, raw)
        } else {
            continue;
        };
        if digest.replace(this).is_some() {
            return Err(fail(codes::S3_DIGEST_MALFORMED));
        }
    }
    Ok(digest)
}

/// Compare the whole body with the digest the request named.
///
/// # Errors
/// `S3_CONTENT_MD5_MISMATCH` or `S3_CHECKSUM_MISMATCH` (`400 BadDigest`).
pub fn check_digest(digest: &BodyDigest, body: &[u8]) -> Result<(), S3Error> {
    match digest {
        BodyDigest::Md5(want) => {
            if Md5::digest(body).as_slice() != want.as_slice() {
                return Err(fail(codes::S3_CONTENT_MD5_MISMATCH));
            }
        }
        BodyDigest::Checksum(alg, want) => {
            let mut r = Running::new(*alg);
            r.update(body);
            if r.finish() != *want {
                return Err(fail(codes::S3_CHECKSUM_MISMATCH));
            }
        }
    }
    Ok(())
}

fn malformed() -> S3Error {
    fail(codes::S3_XML_MALFORMED)
}

/// The keys and `Quiet` of a DeleteObjects body.
///
/// # Errors
/// See the module documentation.
pub fn parse_delete(body: &[u8]) -> Result<DeleteRequest, S3Error> {
    if body.is_empty() {
        return Err(fail(codes::S3_MISSING_BODY));
    }
    if u64::try_from(body.len()).map_or(true, |n| n > BODY_MAX) {
        return Err(fail(codes::S3_CONTROL_TOO_LARGE));
    }
    let mut c = Cursor::new(body);
    c.prolog()?;
    c.open("Delete", true)?;
    let mut quiet: Option<bool> = None;
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut objects = 0usize;
    loop {
        c.ws();
        if c.at(b"</") {
            c.close("Delete")?;
            break;
        }
        let name = c.open_any()?;
        c.attributes(false)?;
        match name.as_slice() {
            b"Object" => {
                objects = objects.saturating_add(1);
                // SEAM-07 INV-S3-15: more than 1,000 keys is MalformedXML, counted before deduplication
                if objects > KEYS_MAX {
                    return Err(malformed());
                }
                let key = object(&mut c)?;
                // SEAM-07 INV-S3-15: (§3.14) a duplicate entry is processed once and reported once
                if seen.insert(key.clone()) {
                    keys.push(key);
                }
            }
            b"Quiet" if quiet.is_none() => {
                quiet = Some(match c.text(5)?.as_slice() {
                    b"true" => true,
                    b"false" => false,
                    _ => return Err(malformed()),
                });
                c.close("Quiet")?;
            }
            _ => return Err(malformed()),
        }
    }
    c.ws();
    if !c.at_end() || keys.is_empty() {
        return Err(malformed());
    }
    Ok(DeleteRequest {
        quiet: quiet.unwrap_or(false),
        keys,
    })
}

/// The content of one `<Object>` after its open tag, through `</Object>`: its key.
fn object(c: &mut Cursor<'_>) -> Result<Vec<u8>, S3Error> {
    let mut key: Option<Vec<u8>> = None;
    loop {
        c.ws();
        if c.at(b"</") {
            c.close("Object")?;
            break;
        }
        let name = c.open_any()?;
        c.attributes(false)?;
        match name.as_slice() {
            b"Key" if key.is_none() => {
                let k = c.text(KEY_MAX)?;
                // a control character cannot be rendered back in the result (XML 1.0 Char), so it is refused here
                // and a key that is not UTF-8 is not a key (SEAM-02 ObjectKey), so every key parsed here is one
                if k.is_empty()
                    || k.iter().any(|b| b.is_ascii_control() && *b != b'\t')
                    || core::str::from_utf8(&k).is_err()
                {
                    return Err(malformed());
                }
                key = Some(k);
                c.close("Key")?;
            }
            // SEAM-07 INV-S3-22: a version delete is not served yet; refused, never taken as a current-version delete
            b"VersionId" => return Err(fail(codes::S3_HEADER_UNSUPPORTED)),
            _ => return Err(malformed()),
        }
    }
    key.ok_or_else(malformed)
}

/// The key DELETE one entry stands for (§3.9 `NormalizedOperation`, `DeleteObject` of the current version, no body),
/// so nv-stx-lb relays each entry exactly as it relays `DELETE /{bucket}/{key}`. `request_id` is the entry's own: the
/// storage worker deduplicates dispatches by request, and each entry is its own execution (SEAM-08 §3.9).
///
/// # Errors
/// `S3_KEY_TOO_LONG` or `S3_KEY_INVALID` for a key SEAM-02 refuses (an entry's `<Error>`); `DM_INVALID_NAME` for the
/// request's bucket.
pub fn normalize_entry(
    req: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
    key: &[u8],
    request_id: RequestId,
) -> Result<NormalizedOperation, S3Error> {
    let bucket = req
        .bucket()
        .filter(|b| bucket_name(b))
        .and_then(|b| String::from_utf8(b.to_vec()).ok())
        .ok_or_else(|| fail(dm::DM_INVALID_NAME))?;
    let key = ObjectKey::from_wire_bytes(key).map_err(|e| match e {
        DomainError::KeyTooLong => fail(codes::S3_KEY_TOO_LONG),
        _ => fail(codes::S3_KEY_INVALID),
    })?;
    Ok(NormalizedOperation {
        op: S3OperationId::DeleteObject,
        request_id,
        evidence: ev.clone(),
        bucket,
        key,
        version: PublicVersionSelector::Current,
        args: OperationArgs::DeleteObject,
        body: BodyPlan::None,
        required_capabilities: Vec::new(),
        conditions: Conditions::default(),
    })
}

/// One key's outcome, in request order.
#[derive(Debug)]
pub struct KeyOutcome<'a> {
    /// The key, as the request named it.
    pub key: &'a [u8],
    /// `None`: deleted (an absent key included, §3.14); `Some`: why not.
    pub error: Option<&'a NvStxError>,
}

/// The `DeleteResult` document: a `Deleted` per deleted key (none when `quiet`), an `Error` with `Code` and `Message`
/// per refused key. An internal refusal renders `InternalError` with no detail, as an error document would (SEAM-20
/// INV-ERR-05). A key that is not UTF-8 is rendered with U+FFFD for its invalid bytes (the parser accepted it from an
/// XML document, so it is UTF-8 there in practice).
pub fn delete_result_document(quiet: bool, outcomes: &[KeyOutcome<'_>]) -> Vec<u8> {
    let mut s = String::with_capacity(outcomes.len().saturating_mul(64).saturating_add(128));
    s.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    for o in outcomes {
        let key = String::from_utf8_lossy(o.key);
        match o.error {
            None if quiet => {}
            None => {
                s.push_str("<Deleted><Key>");
                xml_text(&key, &mut s);
                s.push_str("</Key></Deleted>");
            }
            Some(e) => {
                let (code, message) = error_mapping(e, S3Resource::Object);
                s.push_str("<Error><Key>");
                xml_text(&key, &mut s);
                s.push_str("</Key><Code>");
                xml_text(code, &mut s);
                s.push_str("</Code><Message>");
                xml_text(message, &mut s);
                s.push_str("</Message></Error>");
            }
        }
    }
    s.push_str("</DeleteResult>");
    s.into_bytes()
}

#[cfg(test)]
#[path = "delete_tests.rs"]
mod tests;
