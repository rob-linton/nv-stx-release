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
//!   A second `VersionId` in one `Object`, or one over [`VERSION_ID_MAX`] bytes, is malformed too.
//!
//! An entry's `VersionId` (S4.6) names the version to remove permanently, exactly as `DELETE /{bucket}/{key}?versionId=`
//! does (§3.12): its text is kept as sent and checked per entry ([`normalize_entry`]), so a version ID that is not
//! `null` or SEAM-02's canonical versioned text is that entry's `<Error>` (`DM_INVALID_ID`, `400 InvalidArgument`),
//! never a current-version delete. Its result echoes the `VersionId`; a removed or created delete marker adds
//! `DeleteMarker` and `DeleteMarkerVersionId` (from the entry's own DELETE answer, [`KeyOutcome::marker`]).
//!
//! An entry (key and `VersionId`) named twice is deleted once and reported once (§3.14).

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
/// The longest `VersionId` text read (SEAM-02's canonical forms are far shorter; a longer one is malformed).
pub const VERSION_ID_MAX: usize = 128;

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
    /// The entries, in document order, each (key, version) once.
    pub entries: Vec<DeleteEntry>,
}

/// One `<Object>`: its key, byte-exact, and the `VersionId` it names, as sent (checked by [`normalize_entry`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeleteEntry {
    /// The key.
    pub key: Vec<u8>,
    /// `None`: the current version; `Some`: the `VersionId` text.
    pub version: Option<Vec<u8>>,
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
    let mut entries: Vec<DeleteEntry> = Vec::new();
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
                let entry = object(&mut c)?;
                // SEAM-07 INV-S3-15: (§3.14) a duplicate entry (the same key and version) is processed once and
                // reported once; the same key with another version is another entry
                if seen.insert(entry.clone()) {
                    entries.push(entry);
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
    if !c.at_end() || entries.is_empty() {
        return Err(malformed());
    }
    Ok(DeleteRequest {
        quiet: quiet.unwrap_or(false),
        entries,
    })
}

/// The content of one `<Object>` after its open tag, through `</Object>`: its key and the `VersionId` it names.
fn object(c: &mut Cursor<'_>) -> Result<DeleteEntry, S3Error> {
    let mut key: Option<Vec<u8>> = None;
    let mut version: Option<Vec<u8>> = None;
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
            // S4.6: the version this entry removes, kept as sent; its form is checked per entry (normalize_entry), so a
            // bad one is that entry's error, never a current-version delete
            b"VersionId" if version.is_none() => {
                version = Some(c.text(VERSION_ID_MAX)?);
                c.close("VersionId")?;
            }
            _ => return Err(malformed()),
        }
    }
    Ok(DeleteEntry {
        key: key.ok_or_else(malformed)?,
        version,
    })
}

/// The version an entry's `VersionId` names (S4.6): `None` is the current version; `null` the null version; otherwise
/// SEAM-02's canonical versioned text, exactly as `?versionId=` is read (§3.12). Anything else (empty, not UTF-8, not
/// decodable, not canonical) is `DM_INVALID_ID` (`400 InvalidArgument`), that entry's error, never the current version.
///
/// # Errors
/// `DM_INVALID_ID` as above.
pub fn entry_version(version: Option<&[u8]>) -> Result<PublicVersionSelector, S3Error> {
    let Some(v) = version else {
        return Ok(PublicVersionSelector::Current);
    };
    let text = core::str::from_utf8(v).map_err(|_| fail(dm::DM_INVALID_ID))?;
    // SEAM-07 INV-S3-32: the selector is SEAM-02's; nv-stx-lb resolves it to a generation before any capability exists
    PublicVersionSelector::from_version_id_param(Some(text)).map_err(|_| fail(dm::DM_INVALID_ID))
}

/// The DELETE one entry stands for (§3.9 `NormalizedOperation`, `DeleteObject` of the current version or, with a
/// `VersionId`, of that version; no body), so nv-stx-lb relays each entry exactly as it relays `DELETE /{bucket}/{key}`
/// or `DELETE /{bucket}/{key}?versionId=`. `request_id` is the entry's own: the storage worker deduplicates dispatches by
/// request, and each entry is its own execution (SEAM-08 §3.9).
///
/// # Errors
/// `S3_KEY_TOO_LONG` or `S3_KEY_INVALID` for a key SEAM-02 refuses and `DM_INVALID_ID` for a bad `VersionId`
/// ([`entry_version`]) (an entry's `<Error>`); `DM_INVALID_NAME` for the request's bucket.
pub fn normalize_entry(
    req: &ParsedRequest<'_>,
    ev: &VerifiedRequestEvidence,
    key: &[u8],
    version: Option<&[u8]>,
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
    let version = entry_version(version)?;
    Ok(NormalizedOperation {
        op: S3OperationId::DeleteObject,
        request_id,
        evidence: ev.clone(),
        bucket,
        key,
        version,
        args: OperationArgs::DeleteObject,
        body: BodyPlan::None,
        required_capabilities: Vec::new(),
        conditions: Conditions::default(),
    })
}

/// One entry's outcome, in request order.
#[derive(Debug)]
pub struct KeyOutcome<'a> {
    /// The key, as the request named it.
    pub key: &'a [u8],
    /// The `VersionId` the entry named, as sent; echoed in its result.
    pub version: Option<&'a [u8]>,
    /// `None`: deleted (an absent key included, §3.14); `Some`: why not.
    pub error: Option<&'a NvStxError>,
    /// A deleted entry whose DELETE created a delete marker or removed one: that marker's version ID, as its own DELETE
    /// answered it (`x-amz-delete-marker: true` with `x-amz-version-id`). `None` otherwise.
    pub marker: Option<&'a str>,
}

/// The `DeleteResult` document: a `Deleted` per deleted entry (none when `quiet`), with the `VersionId` it named and,
/// for a delete marker created or removed, `DeleteMarker` and `DeleteMarkerVersionId`; an `Error` with `Code` and
/// `Message` (and the `VersionId` it named) per refused entry, a version entry's absence rendered as a version's
/// (`NoSuchVersion`). An internal refusal renders `InternalError` with no detail, as an error document would (SEAM-20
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
        let version = o.version.map(String::from_utf8_lossy);
        let push_version = |s: &mut String| {
            if let Some(v) = &version {
                s.push_str("<VersionId>");
                xml_text(v.as_ref(), s);
                s.push_str("</VersionId>");
            }
        };
        match o.error {
            None if quiet => {}
            None => {
                s.push_str("<Deleted><Key>");
                xml_text(&key, &mut s);
                s.push_str("</Key>");
                push_version(&mut s);
                if let Some(m) = o.marker {
                    s.push_str("<DeleteMarker>true</DeleteMarker><DeleteMarkerVersionId>");
                    xml_text(m, &mut s);
                    s.push_str("</DeleteMarkerVersionId>");
                }
                s.push_str("</Deleted>");
            }
            Some(e) => {
                // SEAM-07 §3.12: a named version that is not there is NoSuchVersion, as for `?versionId=`
                let resource = if o.version.is_some() {
                    S3Resource::Version
                } else {
                    S3Resource::Object
                };
                let (code, message) = error_mapping(e, resource);
                s.push_str("<Error><Key>");
                xml_text(&key, &mut s);
                s.push_str("</Key>");
                push_version(&mut s);
                s.push_str("<Code>");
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
