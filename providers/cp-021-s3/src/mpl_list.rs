//! Pilot multipart listing: the `ListMultipartUploads` and `ListParts` query values and their result documents
//! (SEAM-07 §3.15), for nv-stx-lb's C2 `ListUploads` and `ListParts` pages.
//!
//! The query is parsed before authentication, as ListObjectsV2's is (§3.13): names as received, a repeated name
//! `S3_URI_INVALID`, `max-uploads`/`max-parts` decimal and clamped to 1,000, `prefix` and `key-marker` key-sized UTF-8
//! names, `upload-id-marker` an upload ID (ignored without `key-marker`, as S3 does). A truncated uploads page names
//! `NextKeyMarker`/`NextUploadIdMarker`, its last upload. `delimiter` and `encoding-type` are an explicit 501
//! (`S3_OPERATION_UNSUPPORTED`, INV-S3-22), never ignored. `part-number-marker` is served (0..=10,000).

use nv_stx_errors::{err, s3 as s3_codes};
use nv_stx_s3::adapter::{ParsedRequest, S3Error};
use nv_stx_types::id::UploadId;

use crate::http::pct::decode_once;
use crate::list::{PAGE_MAX, iso8601_ms, max_keys, name_text, name_value};

/// The largest `part-number-marker`: SEAM-02 `PartNumber`'s bound.
const PART_NUMBER_MAX: u16 = 10_000;
const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// ListMultipartUploads' query values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadsArgs {
    /// Empty when not given.
    pub prefix: Vec<u8>,
    /// 0..=1,000.
    pub max_uploads: u16,
    /// Empty when not given.
    pub key_marker: Vec<u8>,
    /// Only with a `key-marker` (S3 ignores it alone).
    pub upload_id_marker: Option<UploadId>,
}

/// ListParts' query values (the upload ID is [`crate::adapter::upload_id`]'s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartsArgs {
    pub upload: UploadId,
    /// 0..=10,000.
    pub part_number_marker: u16,
    /// 0..=1,000.
    pub max_parts: u16,
}

/// One raw query parameter: (name, value), both as received.
type Pair<'a> = (&'a [u8], &'a [u8]);

/// The query's `(name, value)` pairs, `x-id` dropped (an SDK routing hint), a repeated name refused.
fn pairs(raw: &[u8]) -> Result<Vec<Pair<'_>>, S3Error> {
    let mut out: Vec<Pair<'_>> = Vec::new();
    for p in raw.split(|b| *b == b'&').filter(|p| !p.is_empty()) {
        let (name, value) = match p.iter().position(|b| *b == b'=') {
            Some(eq) => (
                p.get(..eq).unwrap_or_default(),
                p.get(eq.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (p, &b""[..]),
        };
        if name == b"x-id" {
            continue;
        }
        // SEAM-07 INV-S3-02: a repeated name has no one meaning
        if out.iter().any(|(n, _)| *n == name) {
            return Err(S3Error::code(s3_codes::S3_URI_INVALID));
        }
        out.push((name, value));
    }
    Ok(out)
}

/// ListMultipartUploads' query values.
///
/// # Errors
/// `S3_URI_INVALID` for a malformed or unknown value, `S3_KEY_TOO_LONG` / `S3_KEY_INVALID` for a prefix outside a key's
/// bound, `S3_OPERATION_UNSUPPORTED` (501) for a parameter the pilot does not serve.
pub fn uploads_args(req: &ParsedRequest<'_>) -> Result<UploadsArgs, S3Error> {
    uploads_query(req.raw_query())
}

/// [`uploads_args`] over the raw query.
///
/// # Errors
/// As [`uploads_args`].
pub fn uploads_query(raw: &[u8]) -> Result<UploadsArgs, S3Error> {
    let mut a = UploadsArgs {
        prefix: Vec::new(),
        max_uploads: PAGE_MAX,
        key_marker: Vec::new(),
        upload_id_marker: None,
    };
    for (name, value) in pairs(raw)? {
        match name {
            b"uploads" if value.is_empty() => {}
            b"prefix" => a.prefix = name_value(value)?,
            b"max-uploads" => a.max_uploads = max_keys(value)?,
            b"key-marker" => a.key_marker = name_value(value)?,
            b"upload-id-marker" => a.upload_id_marker = upload_id_marker(value)?,
            // SEAM-07 INV-S3-22: no roll-up: an explicit 501, never a page that ignores it
            b"delimiter" | b"encoding-type" => {
                return Err(S3Error::code(s3_codes::S3_OPERATION_UNSUPPORTED));
            }
            _ => return Err(S3Error::code(s3_codes::S3_URI_INVALID)),
        }
    }
    // S3 ignores upload-id-marker without key-marker
    if a.key_marker.is_empty() {
        a.upload_id_marker = None;
    }
    Ok(a)
}

/// `upload-id-marker`: empty is "not given", else an upload ID as this service renders them.
fn upload_id_marker(raw: &[u8]) -> Result<Option<UploadId>, S3Error> {
    let uri = || S3Error::code(s3_codes::S3_URI_INVALID);
    let v = decode_once(raw).map_err(|_| uri())?;
    if v.is_empty() {
        return Ok(None);
    }
    core::str::from_utf8(&v)
        .ok()
        .and_then(|t| t.parse::<UploadId>().ok())
        .map(Some)
        .ok_or_else(uri)
}

/// ListParts' query values.
///
/// # Errors
/// The upload ID's concealed `ERR_CONCEALED_NOT_FOUND` (NoSuchUpload), `S3_URI_INVALID` for a malformed or unknown
/// value.
pub fn parts_args(req: &ParsedRequest<'_>) -> Result<PartsArgs, S3Error> {
    parts_query(req.raw_query())
}

/// [`parts_args`] over the raw query.
///
/// # Errors
/// As [`parts_args`].
pub fn parts_query(raw: &[u8]) -> Result<PartsArgs, S3Error> {
    let upload = crate::adapter::upload_id_in_query(raw)?;
    let mut a = PartsArgs {
        upload,
        part_number_marker: 0,
        max_parts: PAGE_MAX,
    };
    for (name, value) in pairs(raw)? {
        match name {
            b"uploadId" => {}
            b"max-parts" => a.max_parts = max_keys(value)?,
            b"part-number-marker" => a.part_number_marker = part_number_marker(value)?,
            _ => return Err(S3Error::code(s3_codes::S3_URI_INVALID)),
        }
    }
    Ok(a)
}

/// `part-number-marker`: decimal digits only, 0..=10,000.
fn part_number_marker(raw: &[u8]) -> Result<u16, S3Error> {
    let uri = || S3Error::code(s3_codes::S3_URI_INVALID);
    let v = decode_once(raw).map_err(|_| uri())?;
    if v.is_empty() || v.len() > 5 || !v.iter().all(u8::is_ascii_digit) {
        return Err(uri());
    }
    let n = core::str::from_utf8(&v)
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(uri)?;
    if n > PART_NUMBER_MAX {
        return Err(uri());
    }
    Ok(n)
}

/// One listed upload: (key, upload ID, initiation time in Unix milliseconds).
pub type UploadRow = (Vec<u8>, UploadId, u64);
/// One listed part: (part number, size, ETag as stored, last-modified in Unix milliseconds).
pub type PartRow = (u16, u64, Vec<u8>, u64);

fn internal(what: &'static str) -> S3Error {
    tracing::error!(
        what,
        "a multipart listing page outside its shape was not rendered"
    );
    S3Error::code(err::ERR_INTERNAL)
}

fn truncated(t: bool) -> &'static str {
    if t {
        "<IsTruncated>true</IsTruncated>"
    } else {
        "<IsTruncated>false</IsTruncated>"
    }
}

/// The `ListMultipartUploadsResult` of one page.
///
/// # Errors
/// `ERR_INTERNAL` for a page outside its shape (more than `max-uploads`, a name or time that cannot be rendered).
pub fn uploads_document(
    bucket: &[u8],
    args: &UploadsArgs,
    uploads: &[UploadRow],
    is_truncated: bool,
) -> Result<Vec<u8>, S3Error> {
    // SEAM-07 INV-S3-12: never more than max-uploads
    if uploads.len() > usize::from(args.max_uploads) {
        return Err(internal("count"));
    }
    let bucket = core::str::from_utf8(bucket).map_err(|_| internal("bucket"))?;
    let mut b = String::with_capacity(uploads.len().saturating_mul(256).saturating_add(512));
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    b.push_str(&format!(
        "<ListMultipartUploadsResult xmlns=\"{XMLNS}\"><Bucket>"
    ));
    crate::adapter::xml_text(bucket, &mut b);
    b.push_str("</Bucket><KeyMarker>");
    name_text(&args.key_marker, false, &mut b)?;
    b.push_str("</KeyMarker><UploadIdMarker>");
    if let Some(m) = &args.upload_id_marker {
        b.push_str(&m.to_string());
    }
    b.push_str("</UploadIdMarker>");
    // SEAM-07 INV-S3-12: a truncated page names where the next one starts, its last upload
    if is_truncated {
        let Some((key, upload, _)) = uploads.last() else {
            return Err(internal("next marker"));
        };
        b.push_str("<NextKeyMarker>");
        name_text(key, false, &mut b)?;
        b.push_str("</NextKeyMarker><NextUploadIdMarker>");
        b.push_str(&upload.to_string());
        b.push_str("</NextUploadIdMarker>");
    }
    b.push_str("<Prefix>");
    name_text(&args.prefix, false, &mut b)?;
    b.push_str(&format!(
        "</Prefix><MaxUploads>{}</MaxUploads>",
        args.max_uploads
    ));
    b.push_str(truncated(is_truncated));
    for (key, upload, initiated_ms) in uploads {
        let time = iso8601_ms(*initiated_ms).ok_or_else(|| internal("time"))?;
        b.push_str("<Upload><Key>");
        name_text(key, false, &mut b)?;
        b.push_str("</Key><UploadId>");
        b.push_str(&upload.to_string());
        b.push_str("</UploadId><StorageClass>STANDARD</StorageClass><Initiated>");
        b.push_str(&time);
        b.push_str("</Initiated></Upload>");
    }
    b.push_str("</ListMultipartUploadsResult>");
    Ok(b.into_bytes())
}

/// The `ListPartsResult` of one page.
///
/// # Errors
/// `ERR_INTERNAL` for a page outside its shape (more than `max-parts`, a marker that is not the last part's number
/// exactly when truncated, an ETag or time that cannot be rendered).
#[allow(clippy::too_many_arguments)]
pub fn parts_document(
    bucket: &[u8],
    key: &[u8],
    args: &PartsArgs,
    initiator: &str,
    owner: &str,
    parts: &[PartRow],
    is_truncated: bool,
    next_part_number_marker: u16,
) -> Result<Vec<u8>, S3Error> {
    if parts.len() > usize::from(args.max_parts) {
        return Err(internal("count"));
    }
    let last = parts.last().map(|p| p.0);
    if is_truncated && last != Some(next_part_number_marker) {
        return Err(internal("marker"));
    }
    let bucket = core::str::from_utf8(bucket).map_err(|_| internal("bucket"))?;
    let mut b = String::with_capacity(parts.len().saturating_mul(192).saturating_add(512));
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    b.push_str(&format!("<ListPartsResult xmlns=\"{XMLNS}\"><Bucket>"));
    crate::adapter::xml_text(bucket, &mut b);
    b.push_str("</Bucket><Key>");
    name_text(key, false, &mut b)?;
    b.push_str("</Key><UploadId>");
    b.push_str(&args.upload.to_string());
    // the upload's initiator and the bucket owner, as principal IDs (no display name), in S3's element order
    b.push_str("</UploadId><Initiator><ID>");
    crate::adapter::xml_text(initiator, &mut b);
    b.push_str("</ID></Initiator><Owner><ID>");
    crate::adapter::xml_text(owner, &mut b);
    b.push_str(&format!(
        "</ID></Owner><StorageClass>STANDARD</StorageClass><PartNumberMarker>{}</PartNumberMarker>",
        args.part_number_marker
    ));
    if is_truncated {
        b.push_str(&format!(
            "<NextPartNumberMarker>{next_part_number_marker}</NextPartNumberMarker>"
        ));
    }
    b.push_str(&format!("<MaxParts>{}</MaxParts>", args.max_parts));
    b.push_str(truncated(is_truncated));
    for (number, size, etag, ms) in parts {
        let etag = core::str::from_utf8(etag).map_err(|_| internal("etag"))?;
        let time = iso8601_ms(*ms).ok_or_else(|| internal("time"))?;
        b.push_str(&format!(
            "<Part><PartNumber>{number}</PartNumber><LastModified>"
        ));
        b.push_str(&time);
        b.push_str("</LastModified><ETag>");
        crate::adapter::xml_text(etag, &mut b);
        b.push_str(&format!("</ETag><Size>{size}</Size></Part>"));
    }
    b.push_str("</ListPartsResult>");
    Ok(b.into_bytes())
}

#[cfg(test)]
#[path = "mpl_list_tests.rs"]
mod tests;
