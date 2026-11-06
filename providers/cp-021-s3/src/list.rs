//! ListObjectsV2 (SEAM-07 §3.13): the query values of a request `op::classify` named ListObjectsV2, and its
//! `ListBucketResult` document.
//!
//! The page itself comes from CP-019 over C2 `ListObjects` (method 10; XO ruling R1 of 6 November 2026). This module
//! only reads the query and renders the answer. The continuation token is opaque bytes CP-019 seals and opens
//! (INV-S3-12); here it is only base64url text on the wire, decoded strictly and re-encoded canonically for the echo.
//!
//! Refusals use registered codes only: a token that is too long or not base64url is `MD_TOKEN_INVALID` (400
//! `InvalidArgument`, the one token answer, INV-S3-13); any other malformed value is `S3_URI_INVALID`, a name over
//! 1,024 bytes `S3_KEY_TOO_LONG`, and one that is not UTF-8 `S3_KEY_INVALID`.
//!
//! `fetch-owner=true` (minio-go and warp send it by default) renders each object's `<Owner><ID>`: the bucket owner's
//! principal ID (§3.13 "the owner principal's opaque ID"). nv-stx has no object ACLs, so every object is owned by its
//! bucket's owner, as S3's default `BucketOwnerEnforced` object ownership has it. No display name is rendered.

use nv_stx_errors::{err, md, s3 as s3_codes};
use nv_stx_s3::adapter::{ParsedRequest, S3Error};

use crate::http::pct::decode_once;

/// The longest `continuation-token` text, refused before any metadata call (§3.13 "Length on the wire").
pub const TOKEN_TEXT_MAX: usize = 4_096;
/// The page cap; a larger `max-keys` is clamped to it (§3.13).
pub const PAGE_MAX: u16 = 1_000;
/// The longest `prefix`, `delimiter` or `start-after`: a key's bound (INV-S3-10).
pub const NAME_MAX: usize = 1_024;

/// The query values of one ListObjectsV2 request.
#[derive(Clone, PartialEq, Eq)]
pub struct ListV2Args {
    /// `prefix`, decoded once; empty when absent.
    pub prefix: Vec<u8>,
    /// `delimiter`, decoded once; empty when absent.
    pub delimiter: Vec<u8>,
    /// `start-after`, decoded once; empty when absent. CP-019 ignores it when a token is present (§3.13).
    pub start_after: Vec<u8>,
    /// The sealed token's bytes, opaque here.
    pub continuation: Option<Vec<u8>>,
    /// `max-keys`, clamped to [`PAGE_MAX`]; 1,000 when absent.
    pub max_keys: u16,
    /// `encoding-type=url`.
    pub encoding_url: bool,
    /// `fetch-owner=true`: each object names its owner.
    pub fetch_owner: bool,
}

impl core::fmt::Debug for ListV2Args {
    // SEAM-07 INV-S3-39: prefixes and keys are customer data and the token is sealed state; lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListV2Args")
            .field("prefix_len", &self.prefix.len())
            .field("delimiter_len", &self.delimiter.len())
            .field("start_after_len", &self.start_after.len())
            .field(
                "continuation_len",
                &self.continuation.as_ref().map(Vec::len),
            )
            .field("max_keys", &self.max_keys)
            .field("encoding_url", &self.encoding_url)
            .field("fetch_owner", &self.fetch_owner)
            .finish()
    }
}

/// The query values of `req`, a request `op::classify` named ListObjectsV2.
///
/// # Errors
/// [`S3Error`]: see the module documentation.
pub fn list_v2_args(req: &ParsedRequest<'_>) -> Result<ListV2Args, S3Error> {
    parse_query(req.raw_query())
}

/// [`list_v2_args`] over the raw query.
///
/// # Errors
/// [`S3Error`]: see the module documentation.
pub fn parse_query(raw: &[u8]) -> Result<ListV2Args, S3Error> {
    let uri = || S3Error::code(s3_codes::S3_URI_INVALID);
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut a = ListV2Args {
        prefix: Vec::new(),
        delimiter: Vec::new(),
        start_after: Vec::new(),
        continuation: None,
        max_keys: PAGE_MAX,
        encoding_url: false,
        fetch_owner: false,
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
        // SEAM-07 INV-S3-02: names as received, as op::classify matched them; a repeated name has no one meaning
        if seen.contains(&name) {
            return Err(uri());
        }
        seen.push(name);
        match name {
            b"list-type" => {
                if value != b"2" {
                    return Err(uri());
                }
            }
            b"prefix" => a.prefix = name_value(value)?,
            b"delimiter" => a.delimiter = name_value(value)?,
            b"start-after" => a.start_after = name_value(value)?,
            b"max-keys" => a.max_keys = max_keys(value)?,
            b"continuation-token" => a.continuation = Some(token_value(value)?),
            b"encoding-type" => {
                a.encoding_url = match decode_once(value).map_err(|_| uri())?.as_slice() {
                    b"url" => true,
                    _ => return Err(uri()),
                }
            }
            b"fetch-owner" => match decode_once(value).map_err(|_| uri())?.as_slice() {
                b"false" => a.fetch_owner = false,
                b"true" => a.fetch_owner = true,
                _ => return Err(uri()),
            },
            // op::classify admits no other name; one here is a defect, refused, never ignored
            _ => return Err(uri()),
        }
    }
    Ok(a)
}

/// A `prefix`, `delimiter` or `start-after` value: decoded once, UTF-8, at most [`NAME_MAX`] bytes.
pub(crate) fn name_value(raw: &[u8]) -> Result<Vec<u8>, S3Error> {
    let v = decode_once(raw).map_err(|_| S3Error::code(s3_codes::S3_URI_INVALID))?;
    // SEAM-07 INV-S3-11: an overrun is the precise error, never a truncation
    if v.len() > NAME_MAX {
        return Err(S3Error::code(s3_codes::S3_KEY_TOO_LONG));
    }
    if core::str::from_utf8(&v).is_err() {
        return Err(S3Error::code(s3_codes::S3_KEY_INVALID));
    }
    Ok(v)
}

/// `max-keys`: decimal digits only, clamped to [`PAGE_MAX`].
pub(crate) fn max_keys(raw: &[u8]) -> Result<u16, S3Error> {
    if raw.is_empty() || !raw.iter().all(u8::is_ascii_digit) {
        return Err(S3Error::code(s3_codes::S3_URI_INVALID));
    }
    // Per SEAM-07 §3.13, above 1,000 is clamped, never refused
    let mut n: u16 = 0;
    for d in raw {
        n = n
            .saturating_mul(10)
            .saturating_add(u16::from(d.wrapping_sub(b'0')))
            .min(PAGE_MAX);
    }
    Ok(n)
}

/// `continuation-token`: 1 to [`TOKEN_TEXT_MAX`] characters of unpadded base64url.
fn token_value(raw: &[u8]) -> Result<Vec<u8>, S3Error> {
    // SEAM-07 INV-S3-13: one answer for every token failure, before any metadata call
    let bad = || S3Error::code(md::MD_TOKEN_INVALID);
    if raw.is_empty() || raw.len() > TOKEN_TEXT_MAX {
        return Err(bad());
    }
    token_bytes(raw).ok_or_else(bad)
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(c.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(c.wrapping_sub(b'0').wrapping_add(52)),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict unpadded base64url: the alphabet only, no padding, no dangling bits, so each byte string has exactly one
/// text and [`token_text`] gives the input back.
pub fn token_bytes(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for chunk in text.chunks(4) {
        let mut s = [0u8; 4];
        for (slot, &c) in s.iter_mut().zip(chunk) {
            *slot = sextet(c)?;
        }
        let [s0, s1, s2, s3] = s;
        let b0 = s0.wrapping_shl(2) | s1.wrapping_shr(4);
        let b1 = (s1 & 0x0F).wrapping_shl(4) | s2.wrapping_shr(2);
        let b2 = (s2 & 0x03).wrapping_shl(6) | s3;
        match chunk.len() {
            4 => out.extend_from_slice(&[b0, b1, b2]),
            3 if s2 & 0x03 == 0 => out.extend_from_slice(&[b0, b1]),
            2 if s1 & 0x0F == 0 => out.push(b0),
            _ => return None,
        }
    }
    Some(out)
}

/// Unpadded base64url of `bytes`.
pub fn token_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    let mut push = |v: u8| {
        if let Some(&c) = B64URL.get(usize::from(v & 0x3F)) {
            out.push(char::from(c));
        }
    };
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied();
        let b2 = chunk.get(2).copied();
        let (c1, c2) = (b1.unwrap_or(0), b2.unwrap_or(0));
        push(b0.wrapping_shr(2));
        push(b0.wrapping_shl(4) | c1.wrapping_shr(4));
        if b1.is_some() {
            push(c1.wrapping_shl(2) | c2.wrapping_shr(6));
        }
        if b2.is_some() {
            push(c2);
        }
    }
    out
}

/// One listed object.
#[derive(Clone, PartialEq, Eq)]
pub struct ListV2Entry {
    /// The exact key.
    pub key: Vec<u8>,
    /// The logical length.
    pub size: u64,
    /// The stored ETag text, quotes included.
    pub etag: Vec<u8>,
    /// Milliseconds since the Unix epoch.
    pub last_modified_ms: u64,
}

impl core::fmt::Debug for ListV2Entry {
    // SEAM-07 INV-S3-39: keys are customer data; lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ListV2Entry")
            .field("key_len", &self.key.len())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// One page, as CP-019 answered it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListV2Page {
    /// The objects, in key order.
    pub entries: Vec<ListV2Entry>,
    /// The common prefixes, in key order.
    pub common_prefixes: Vec<Vec<u8>>,
    /// More remain.
    pub is_truncated: bool,
    /// The sealed token of the next page, opaque here; present exactly when truncated.
    pub next_continuation: Option<Vec<u8>>,
}

/// [`list_document_for`] with no owner to name (a `fetch-owner=true` request is then `ERR_INTERNAL`).
///
/// # Errors
/// As [`list_document_for`].
pub fn list_document(
    bucket: &[u8],
    args: &ListV2Args,
    page: &ListV2Page,
) -> Result<Vec<u8>, S3Error> {
    list_document_for(bucket, args, page, None)
}

/// The `ListBucketResult` document of `page` for the request whose bucket and query values are `bucket` and `args`;
/// `render_success` frames it (`SuccessOutcome::ListObjectsV2`: `200`, `x-amz-request-id`, `Content-Type`). With
/// `fetch-owner=true` each `Contents` names `owner_id`, the bucket owner's principal ID (the module documentation).
///
/// # Errors
/// `S3_KEY_INVALID` when the page is not encoded and a name holds a character XML 1.0 cannot carry (OD-S3-14's
/// default: the client asks again with `encoding-type=url`); `ERR_INTERNAL` for a page outside its shape (more items
/// than `max-keys`, a token without truncation, a bucket name, ETag or time that cannot be rendered) or for
/// `fetch-owner=true` with no owner to name (never a page without it, INV-S3-22).
pub fn list_document_for(
    bucket: &[u8],
    args: &ListV2Args,
    page: &ListV2Page,
    owner_id: Option<&str>,
) -> Result<Vec<u8>, S3Error> {
    let internal = |what: &'static str| {
        tracing::error!(
            what,
            "a ListObjectsV2 page outside its shape was not rendered"
        );
        S3Error::code(err::ERR_INTERNAL)
    };
    let count = page
        .entries
        .len()
        .saturating_add(page.common_prefixes.len());
    // SEAM-07 INV-S3-12: never more than max-keys, and a token exactly when truncated
    if count > usize::from(args.max_keys) {
        return Err(internal("count"));
    }
    if page.is_truncated != page.next_continuation.is_some() {
        return Err(internal("truncation"));
    }
    // SEAM-07 INV-S3-22: fetch-owner=true is answered with the owner, never with a page that silently omits it
    let owner = match (args.fetch_owner, owner_id) {
        (true, Some(id)) if !id.is_empty() => Some(id),
        (true, _) => return Err(internal("owner")),
        (false, _) => None,
    };
    let bucket = core::str::from_utf8(bucket).map_err(|_| internal("bucket"))?;
    let url = args.encoding_url;
    let mut b = String::with_capacity(count.saturating_mul(256).saturating_add(512));
    b.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    b.push_str("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>");
    crate::adapter::xml_text(bucket, &mut b);
    b.push_str("</Name><Prefix>");
    name_text(&args.prefix, url, &mut b)?;
    b.push_str("</Prefix>");
    if !args.delimiter.is_empty() {
        b.push_str("<Delimiter>");
        name_text(&args.delimiter, url, &mut b)?;
        b.push_str("</Delimiter>");
    }
    b.push_str(&format!(
        "<MaxKeys>{}</MaxKeys><KeyCount>{count}</KeyCount>",
        args.max_keys
    ));
    if url {
        b.push_str("<EncodingType>url</EncodingType>");
    }
    b.push_str(if page.is_truncated {
        "<IsTruncated>true</IsTruncated>"
    } else {
        "<IsTruncated>false</IsTruncated>"
    });
    if let Some(t) = &args.continuation {
        b.push_str("<ContinuationToken>");
        b.push_str(&token_text(t));
        b.push_str("</ContinuationToken>");
    }
    if let Some(t) = &page.next_continuation {
        b.push_str("<NextContinuationToken>");
        b.push_str(&token_text(t));
        b.push_str("</NextContinuationToken>");
    }
    if !args.start_after.is_empty() {
        b.push_str("<StartAfter>");
        name_text(&args.start_after, url, &mut b)?;
        b.push_str("</StartAfter>");
    }
    for e in &page.entries {
        let etag = core::str::from_utf8(&e.etag).map_err(|_| internal("etag"))?;
        let time = iso8601_ms(e.last_modified_ms).ok_or_else(|| internal("time"))?;
        b.push_str("<Contents><Key>");
        name_text(&e.key, url, &mut b)?;
        b.push_str("</Key><LastModified>");
        b.push_str(&time);
        b.push_str("</LastModified><ETag>");
        crate::adapter::xml_text(etag, &mut b);
        b.push_str(&format!(
            "</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass>",
            e.size
        ));
        if let Some(id) = owner {
            b.push_str("<Owner><ID>");
            crate::adapter::xml_text(id, &mut b);
            b.push_str("</ID></Owner>");
        }
        b.push_str("</Contents>");
    }
    for p in &page.common_prefixes {
        b.push_str("<CommonPrefixes><Prefix>");
        name_text(p, url, &mut b)?;
        b.push_str("</Prefix></CommonPrefixes>");
    }
    b.push_str("</ListBucketResult>");
    Ok(b.into_bytes())
}

/// A key, prefix, delimiter or start-after in the document: percent-encoded under `encoding-type=url` (every byte but
/// the unreserved set and `/`, so both URL decoders clients use read it back exactly), else XML text.
pub(crate) fn name_text(name: &[u8], url: bool, out: &mut String) -> Result<(), S3Error> {
    if url {
        for &c in name {
            if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'/') {
                out.push(char::from(c));
            } else {
                out.push_str(&format!("%{c:02X}"));
            }
        }
        return Ok(());
    }
    let s = core::str::from_utf8(name).map_err(|_| S3Error::code(s3_codes::S3_KEY_INVALID))?;
    // SEAM-07 OD-S3-14: a name XML 1.0 cannot carry refuses the unencoded page; it is never dropped or altered
    let unencodable = |c: char| {
        matches!(
            c,
            '\u{0}'..='\u{8}' | '\u{B}' | '\u{C}' | '\u{E}'..='\u{1F}' | '\u{FFFE}' | '\u{FFFF}'
        )
    };
    if s.chars().any(unencodable) {
        return Err(S3Error::code(s3_codes::S3_KEY_INVALID));
    }
    // a carriage return survives an XML parser only as a character reference
    for (i, part) in s.split('\r').enumerate() {
        if i > 0 {
            out.push_str("&#13;");
        }
        crate::adapter::xml_text(part, out);
    }
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` of `ms` since the Unix epoch (H. Hinnant's `civil_from_days`).
pub(crate) fn iso8601_ms(ms: u64) -> Option<String> {
    let secs = ms.checked_div(1_000)?;
    let millis = ms.checked_rem(1_000)?;
    let days = i64::try_from(secs.checked_div(86_400)?).ok()?;
    let sod = secs.checked_rem(86_400)?;
    let z = days.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let doe = z.checked_sub(era.checked_mul(146_097)?)?;
    let yoe = doe
        .checked_sub(doe.checked_div(1_460)?)?
        .checked_add(doe.checked_div(36_524)?)?
        .checked_sub(doe.checked_div(146_096)?)?
        .checked_div(365)?;
    let doy = doe.checked_sub(
        yoe.checked_mul(365)?
            .checked_add(yoe.checked_div(4)?)?
            .checked_sub(yoe.checked_div(100)?)?,
    )?;
    let mp = doy.checked_mul(5)?.checked_add(2)?.checked_div(153)?;
    let d = doy
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let m = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let y = yoe
        .checked_add(era.checked_mul(400)?)?
        .checked_add(i64::from(m <= 2))?;
    let (h, mi, s) = (
        sod.checked_div(3_600)?,
        sod.checked_rem(3_600)?.checked_div(60)?,
        sod.checked_rem(60)?,
    );
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z"
    ))
}

#[cfg(test)]
#[path = "list_tests.rs"]
mod tests;
