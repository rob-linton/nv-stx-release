//! ListObjects v1 (WP-D3-02; SEAM-07 §3.8 row 11, §3.13): the query values of a request `op::classify` named
//! ListObjects, and its v1 `ListBucketResult` document.
//!
//! The page is the one ListObjectVersions reads (`versions`): nv-stx-lb's C2 `ListObjects` head page, with the
//! client's `marker` as `start_after` and a common prefix at or before it dropped (returned on the previous page). The
//! query is held as [`VersionsArgs`], `marker` in `key_marker` and never a `version_id_marker`.
//!
//! `NextMarker` is written only for a truncated page of a request with a `delimiter`, as S3 does; without one the client
//! resumes after the last `Key`, which is then the last returned item. Each `Contents` names the bucket owner, as in
//! `versions` (nv-stx has no object ACLs).
//!
//! Refusals use registered codes only: a repeated or unknown name, or a malformed value, is `S3_URI_INVALID`; a name
//! over 1,024 bytes `S3_KEY_TOO_LONG`, and one that is not UTF-8 `S3_KEY_INVALID`.

use nv_stx_errors::{err, s3 as s3_codes};
use nv_stx_s3::adapter::{ParsedRequest, S3Error};

use crate::http::pct::decode_once;
use crate::list::{PAGE_MAX, iso8601_ms, max_keys, name_text, name_value};
use crate::versions::{VersionsArgs, VersionsPage};

const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// The query values of `req`, a request `op::classify` named ListObjects.
///
/// # Errors
/// [`S3Error`]: see the module documentation.
pub fn list_v1_args(req: &ParsedRequest<'_>) -> Result<VersionsArgs, S3Error> {
    list_v1_query(req.raw_query())
}

/// [`list_v1_args`] over the raw query.
///
/// # Errors
/// As [`list_v1_args`].
pub fn list_v1_query(raw: &[u8]) -> Result<VersionsArgs, S3Error> {
    let uri = || S3Error::code(s3_codes::S3_URI_INVALID);
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut a = VersionsArgs {
        prefix: Vec::new(),
        delimiter: Vec::new(),
        key_marker: Vec::new(),
        version_id_marker: None,
        max_keys: PAGE_MAX,
        encoding_url: false,
    };
    for p in raw.split(|b| *b == b'&').filter(|p| !p.is_empty()) {
        let (name, value) = match p.iter().position(|b| *b == b'=') {
            Some(eq) => (
                p.get(..eq).unwrap_or_default(),
                p.get(eq.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (p, &b""[..]),
        };
        // `x-id` is an SDK routing hint, never authority (op::classify drops it too)
        if name == b"x-id" {
            continue;
        }
        // SEAM-07 INV-S3-02: names as received; a repeated name has no one meaning
        if seen.contains(&name) {
            return Err(uri());
        }
        seen.push(name);
        match name {
            b"prefix" => a.prefix = name_value(value)?,
            b"delimiter" => a.delimiter = name_value(value)?,
            b"marker" => a.key_marker = name_value(value)?,
            b"max-keys" => a.max_keys = max_keys(value)?,
            b"encoding-type" => {
                a.encoding_url = match decode_once(value).map_err(|_| uri())?.as_slice() {
                    b"url" => true,
                    _ => return Err(uri()),
                }
            }
            // op::classify admits no other name; one here is a defect, refused, never ignored
            _ => return Err(uri()),
        }
    }
    Ok(a)
}

/// Strictly ascending byte order: a repeated or out-of-order name is a page outside its shape.
fn ascending<'a>(names: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut prev: Option<&[u8]> = None;
    for k in names {
        if prev.is_some_and(|p| p >= k) {
            return false;
        }
        prev = Some(k);
    }
    true
}

fn internal(what: &'static str) -> S3Error {
    tracing::error!(
        what,
        "a ListObjects page outside its shape was not rendered"
    );
    S3Error::code(err::ERR_INTERNAL)
}

/// The v1 `ListBucketResult` document of `page`; `render_success` frames it (`SuccessOutcome::ListObjects`).
///
/// # Errors
/// `S3_KEY_INVALID` when the page is not encoded and a name holds a character XML 1.0 cannot carry (OD-S3-14);
/// `ERR_INTERNAL` for a page outside its shape (more items than `max-keys`, items not in key order, a truncated page
/// with nothing returned, a `version_id_marker`, a bucket name, ETag or time that cannot be rendered).
pub fn list_v1_document(
    bucket: &[u8],
    args: &VersionsArgs,
    page: &VersionsPage,
    owner_id: Option<&str>,
) -> Result<Vec<u8>, S3Error> {
    if args.version_id_marker.is_some() {
        return Err(internal("version marker"));
    }
    let count = page
        .versions
        .len()
        .saturating_add(page.common_prefixes.len());
    // SEAM-07 INV-S3-12: never more than max-keys
    if count > usize::from(args.max_keys) {
        return Err(internal("count"));
    }
    if !ascending(page.versions.iter().map(|v| v.key.as_slice()))
        || !ascending(page.common_prefixes.iter().map(Vec::as_slice))
    {
        return Err(internal("order"));
    }
    // Per SEAM-07 §3.13, the next marker is the last *returned* key or common prefix, never a scanned hidden key
    let last_key = page.versions.last().map(|v| v.key.as_slice());
    let last_prefix = page.common_prefixes.last().map(Vec::as_slice);
    let next = match (last_key, last_prefix) {
        (Some(k), Some(p)) => Some(k.max(p)),
        (k, p) => k.or(p),
    };
    if page.is_truncated && next.is_none() {
        return Err(internal("next marker"));
    }
    let bucket = core::str::from_utf8(bucket).map_err(|_| internal("bucket"))?;
    let url = args.encoding_url;
    let mut b = String::with_capacity(count.saturating_mul(320).saturating_add(512));
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    b.push_str(&format!("<ListBucketResult xmlns=\"{XMLNS}\"><Name>"));
    crate::adapter::xml_text(bucket, &mut b);
    b.push_str("</Name><Prefix>");
    name_text(&args.prefix, url, &mut b)?;
    b.push_str("</Prefix><Marker>");
    name_text(&args.key_marker, url, &mut b)?;
    b.push_str("</Marker>");
    // S3: NextMarker only with a delimiter; without one the last Key is the next marker
    if page.is_truncated
        && !args.delimiter.is_empty()
        && let Some(name) = next
    {
        b.push_str("<NextMarker>");
        name_text(name, url, &mut b)?;
        b.push_str("</NextMarker>");
    }
    b.push_str(&format!("<MaxKeys>{}</MaxKeys>", args.max_keys));
    if !args.delimiter.is_empty() {
        b.push_str("<Delimiter>");
        name_text(&args.delimiter, url, &mut b)?;
        b.push_str("</Delimiter>");
    }
    if url {
        b.push_str("<EncodingType>url</EncodingType>");
    }
    b.push_str(if page.is_truncated {
        "<IsTruncated>true</IsTruncated>"
    } else {
        "<IsTruncated>false</IsTruncated>"
    });
    for v in &page.versions {
        let etag = core::str::from_utf8(&v.etag).map_err(|_| internal("etag"))?;
        let time = iso8601_ms(v.last_modified_ms).ok_or_else(|| internal("time"))?;
        b.push_str("<Contents><Key>");
        name_text(&v.key, url, &mut b)?;
        b.push_str("</Key><LastModified>");
        b.push_str(&time);
        b.push_str("</LastModified><ETag>");
        crate::adapter::xml_text(etag, &mut b);
        b.push_str(&format!("</ETag><Size>{}</Size>", v.size));
        if let Some(id) = owner_id.filter(|id| !id.is_empty()) {
            b.push_str("<Owner><ID>");
            crate::adapter::xml_text(id, &mut b);
            b.push_str("</ID></Owner>");
        }
        b.push_str("<StorageClass>STANDARD</StorageClass></Contents>");
    }
    for p in &page.common_prefixes {
        b.push_str("<CommonPrefixes><Prefix>");
        name_text(p, url, &mut b)?;
        b.push_str("</Prefix></CommonPrefixes>");
    }
    b.push_str("</ListBucketResult>");
    Ok(b.into_bytes())
}

#[cfg(test)]
#[path = "list_v1_tests.rs"]
mod tests;
