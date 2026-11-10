//! ListObjectVersions (WP-D3-02 task 7; SEAM-07 §3.8 row 12, §3.12, §3.13): the query values of a request
//! `op::classify` named ListObjectVersions, and its `ListVersionsResult` document.
//!
//! Every bucket nv-stx can hold today is `Unversioned` (SEAM-07 §3.12): CP-019's CreateBucket writes no other state,
//! no PutBucketVersioning exists, and DELETE writes no delete marker. Each listed object is therefore its key's one
//! version, the `null` version, and the latest. The page is nv-stx-lb's C2 `ListObjects` head page; ObjectVersionOrder
//! (`0x19`) is not read, because an unversioned overwrite leaves the old generation's row, which S3 must never show as
//! a historical version ([ARCH] MVP §6 L494, §3.12). Versioned buckets read it when they exist.
//!
//! S4.6 slice 3b: a versioned (Enabled or Suspended) bucket's page comes from CP-019's versions mode instead: each
//! row carries its [`RowVersion`] (public ID, `IsLatest`, delete marker), a key's versions newest first, a delete
//! marker rendered as `<DeleteMarker>` with no ETag or size, and `NextVersionIdMarker` naming the last returned
//! version. nv-stx-lb passes `version-id-marker` to CP-019, which resumes after that version of the `key-marker`'s
//! key. What follows describes the unversioned page.
//!
//! Markers are client-visible keys (§3.13): `key-marker` resumes after that key; `version-id-marker` needs a
//! `key-marker` and must be a canonical `versionId` (SEAM-02 OD-DM-02 (a)). With only `null` versions, every version of
//! the marker's key is at or before the marker, so the page resumes after the key whichever version it names. A
//! truncated page names `NextKeyMarker`, its last returned key or common prefix, and `NextVersionIdMarker` (`null`)
//! when that is a version.
//!
//! Refusals use registered codes only: a malformed `version-id-marker` is `DM_INVALID_ID` (`400 InvalidArgument`,
//! §3.12's malformed `versionId`), a `version-id-marker` without `key-marker` or any other malformed value
//! `S3_URI_INVALID`, a name over 1,024 bytes `S3_KEY_TOO_LONG`, and one that is not UTF-8 `S3_KEY_INVALID`.

use nv_stx_errors::{dm, err, s3 as s3_codes};
use nv_stx_s3::adapter::{ParsedRequest, S3Error};
use nv_stx_types::version::PublicVersionId;

use crate::http::pct::decode_once;
use crate::list::{PAGE_MAX, iso8601_ms, max_keys, name_text, name_value};

const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// The query values of one ListObjectVersions request.
#[derive(Clone, PartialEq, Eq)]
pub struct VersionsArgs {
    /// `prefix`, decoded once; empty when absent.
    pub prefix: Vec<u8>,
    /// `delimiter`, decoded once; empty when absent.
    pub delimiter: Vec<u8>,
    /// `key-marker`, decoded once; empty when absent.
    pub key_marker: Vec<u8>,
    /// `version-id-marker`, canonical; only with a `key-marker`.
    pub version_id_marker: Option<PublicVersionId>,
    /// `max-keys`, clamped to [`PAGE_MAX`]; 1,000 when absent.
    pub max_keys: u16,
    /// `encoding-type=url`.
    pub encoding_url: bool,
}

impl core::fmt::Debug for VersionsArgs {
    // SEAM-07 INV-S3-39: prefixes and keys are customer data; lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VersionsArgs")
            .field("prefix_len", &self.prefix.len())
            .field("delimiter_len", &self.delimiter.len())
            .field("key_marker_len", &self.key_marker.len())
            .field("version_id_marker", &self.version_id_marker.is_some())
            .field("max_keys", &self.max_keys)
            .field("encoding_url", &self.encoding_url)
            .finish()
    }
}

/// The query values of `req`, a request `op::classify` named ListObjectVersions.
///
/// # Errors
/// [`S3Error`]: see the module documentation.
pub fn versions_args(req: &ParsedRequest<'_>) -> Result<VersionsArgs, S3Error> {
    versions_query(req.raw_query())
}

/// [`versions_args`] over the raw query.
///
/// # Errors
/// As [`versions_args`].
pub fn versions_query(raw: &[u8]) -> Result<VersionsArgs, S3Error> {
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
    let mut version_marker_given = false;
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
            b"versions" if value.is_empty() => {}
            b"prefix" => a.prefix = name_value(value)?,
            b"delimiter" => a.delimiter = name_value(value)?,
            b"key-marker" => a.key_marker = name_value(value)?,
            b"max-keys" => a.max_keys = max_keys(value)?,
            b"version-id-marker" => {
                let v = decode_once(value).map_err(|_| uri())?;
                if !v.is_empty() {
                    // Per SEAM-07 §3.12, a malformed versionId is 400 InvalidArgument
                    let id = core::str::from_utf8(&v)
                        .ok()
                        .and_then(|t| t.parse::<PublicVersionId>().ok())
                        .ok_or_else(|| S3Error::code(dm::DM_INVALID_ID))?;
                    a.version_id_marker = Some(id);
                    version_marker_given = true;
                }
            }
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
    // S3: a version-id-marker without a key-marker is refused, never ignored
    if version_marker_given && a.key_marker.is_empty() {
        return Err(uri());
    }
    Ok(a)
}

/// (S4.6 slice 3b) What a versioned bucket's row says of its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowVersion {
    /// The public version ID (SEAM-02 OD-DM-02 (a)): `null`, or `1` + the 26-character base32 of the generation.
    pub id: PublicVersionId,
    /// The key's current version (`IsLatest`).
    pub latest: bool,
    /// A delete marker: rendered as `<DeleteMarker>`, with no ETag or size.
    pub delete_marker: bool,
}

/// One listed version: an unversioned bucket's object (its `null` version, the latest; `version` `None`), or (S4.6
/// slice 3b) one version of a versioned bucket's key.
#[derive(Clone, PartialEq, Eq)]
pub struct VersionRow {
    /// `None`: the key's `null` version and the latest (an unversioned bucket's head).
    pub version: Option<RowVersion>,
    /// The exact key.
    pub key: Vec<u8>,
    /// The logical length.
    pub size: u64,
    /// The stored ETag text, quotes included.
    pub etag: Vec<u8>,
    /// Milliseconds since the Unix epoch.
    pub last_modified_ms: u64,
}

impl core::fmt::Debug for VersionRow {
    // SEAM-07 INV-S3-39: keys are customer data; lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VersionRow")
            .field("key_len", &self.key.len())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// One page: the versions and common prefixes, each in key order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionsPage {
    pub versions: Vec<VersionRow>,
    pub common_prefixes: Vec<Vec<u8>>,
    /// More remain after the last returned item.
    pub is_truncated: bool,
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
        "a ListObjectVersions page outside its shape was not rendered"
    );
    S3Error::code(err::ERR_INTERNAL)
}

/// The `ListVersionsResult` document of `page`; `render_success` frames it (`SuccessOutcome::ListObjectVersions`).
/// Each version names `owner_id`, the bucket owner's principal ID, when there is one (nv-stx has no object ACLs, so
/// every object is its bucket owner's, as in `list`).
///
/// # Errors
/// `S3_KEY_INVALID` when the page is not encoded and a name holds a character XML 1.0 cannot carry (OD-S3-14);
/// `ERR_INTERNAL` for a page outside its shape (more items than `max-keys`, items not in key order, a truncated page
/// with nothing returned, a bucket name, ETag or time that cannot be rendered).
pub fn versions_document(
    bucket: &[u8],
    args: &VersionsArgs,
    page: &VersionsPage,
    owner_id: Option<&str>,
) -> Result<Vec<u8>, S3Error> {
    let count = page
        .versions
        .len()
        .saturating_add(page.common_prefixes.len());
    // SEAM-07 INV-S3-12: never more than max-keys
    if count > usize::from(args.max_keys) {
        return Err(internal("count"));
    }
    // S4.6 slice 3b: a versioned bucket lists each key's versions together (newest first), so its keys only never
    // descend; an unversioned bucket's rows are one per key
    let versioned = page.versions.iter().any(|v| v.version.is_some());
    if versioned && page.versions.iter().any(|v| v.version.is_none()) {
        return Err(internal("mixed rows"));
    }
    let keys_in_order = if versioned {
        page.versions.windows(2).all(|w| match w {
            [a, b] => a.key <= b.key,
            _ => true,
        })
    } else {
        ascending(page.versions.iter().map(|v| v.key.as_slice()))
    };
    if !keys_in_order || !ascending(page.common_prefixes.iter().map(Vec::as_slice)) {
        return Err(internal("order"));
    }
    // Per SEAM-07 §3.13, the next marker is the last *returned* key or common prefix, never a scanned hidden key
    let last_version = page.versions.last();
    let last_prefix = page.common_prefixes.last().map(Vec::as_slice);
    let next = match (last_version, last_prefix) {
        (Some(v), Some(p)) if p > v.key.as_slice() => Some((p, None)),
        (Some(v), _) => Some((
            v.key.as_slice(),
            Some(v.version.map_or(PublicVersionId::Null, |r| r.id)),
        )),
        (None, Some(p)) => Some((p, None)),
        (None, None) => None,
    };
    if page.is_truncated && next.is_none() {
        return Err(internal("next marker"));
    }
    let bucket = core::str::from_utf8(bucket).map_err(|_| internal("bucket"))?;
    let url = args.encoding_url;
    let mut b = String::with_capacity(count.saturating_mul(320).saturating_add(512));
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    b.push_str(&format!("<ListVersionsResult xmlns=\"{XMLNS}\"><Name>"));
    crate::adapter::xml_text(bucket, &mut b);
    b.push_str("</Name><Prefix>");
    name_text(&args.prefix, url, &mut b)?;
    b.push_str("</Prefix><KeyMarker>");
    name_text(&args.key_marker, url, &mut b)?;
    b.push_str("</KeyMarker><VersionIdMarker>");
    if let Some(m) = &args.version_id_marker {
        b.push_str(&m.to_string());
    }
    b.push_str("</VersionIdMarker>");
    if page.is_truncated
        && let Some((name, version)) = next
    {
        b.push_str("<NextKeyMarker>");
        name_text(name, url, &mut b)?;
        b.push_str("</NextKeyMarker>");
        if let Some(id) = version {
            b.push_str(&format!("<NextVersionIdMarker>{id}</NextVersionIdMarker>"));
        }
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
        let time = iso8601_ms(v.last_modified_ms).ok_or_else(|| internal("time"))?;
        // Per SEAM-07 §3.12, an unversioned bucket's only version is `null`, and it is the latest
        let r = v.version.unwrap_or(RowVersion {
            id: PublicVersionId::Null,
            latest: true,
            delete_marker: false,
        });
        let element = if r.delete_marker {
            "DeleteMarker"
        } else {
            "Version"
        };
        b.push_str(&format!("<{element}><Key>"));
        name_text(&v.key, url, &mut b)?;
        b.push_str(&format!(
            "</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>",
            r.id, r.latest
        ));
        b.push_str(&time);
        b.push_str("</LastModified>");
        // a delete marker has no bytes: no ETag, size or storage class (S3's DeleteMarkerEntry)
        if !r.delete_marker {
            let etag = core::str::from_utf8(&v.etag).map_err(|_| internal("etag"))?;
            b.push_str("<ETag>");
            crate::adapter::xml_text(etag, &mut b);
            b.push_str(&format!("</ETag><Size>{}</Size>", v.size));
        }
        if let Some(id) = owner_id.filter(|id| !id.is_empty()) {
            b.push_str("<Owner><ID>");
            crate::adapter::xml_text(id, &mut b);
            b.push_str("</ID></Owner>");
        }
        if !r.delete_marker {
            b.push_str("<StorageClass>STANDARD</StorageClass>");
        }
        b.push_str(&format!("</{element}>"));
    }
    for p in &page.common_prefixes {
        b.push_str("<CommonPrefixes><Prefix>");
        name_text(p, url, &mut b)?;
        b.push_str("</Prefix></CommonPrefixes>");
    }
    b.push_str("</ListVersionsResult>");
    Ok(b.into_bytes())
}

#[cfg(test)]
#[path = "versions_tests.rs"]
mod tests;
