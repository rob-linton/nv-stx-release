//! SigV4 canonical request, string to sign and signature (SEAM-07 §3.6.2). No normalisation of any kind: the path is
//! decoded exactly once (the key's single decoding) and re-encoded with the AWS S3 rule, slashes kept; `+` is a
//! literal plus in path and query. The exact AWS specification revision is the M0 pin (SEAM-07 §3.6.1).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;

use super::{RawRequestHead, SigV4Error};

/// SHA-256 of the empty string, hex: the hash of the empty chunk and of an empty body.
pub const EMPTY_SHA256_HEX: &[u8; 64] =
    b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Reused buffers, one per connection, so verification allocates nothing after warm-up (WP-D0-16 §5.2).
#[derive(Default)]
pub struct Scratch {
    pub(crate) canonical: Vec<u8>,
    pub(crate) query: Vec<u8>,
    pub(crate) query_index: Vec<(usize, usize, usize)>,
    pub(crate) string_to_sign: Vec<u8>,
}

impl core::fmt::Debug for Scratch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Scratch { .. }")
    }
}

fn nibble(table: &[u8; 16], n: u8) -> u8 {
    table.get(usize::from(n & 0x0f)).copied().unwrap_or(b'0')
}

/// Lower-case hex of `bytes` appended to `out`.
pub fn push_hex_lower(bytes: &[u8], out: &mut Vec<u8>) {
    for &b in bytes {
        out.push(nibble(HEX_LOWER, b.wrapping_shr(4)));
        out.push(nibble(HEX_LOWER, b));
    }
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Decode `%XX` escapes exactly once, calling `emit` per byte; `+` stays a literal plus. A malformed escape is
/// refused (`S3_URI_INVALID`) before any lookup.
fn decode_once(raw: &[u8], mut emit: impl FnMut(u8)) -> Result<(), SigV4Error> {
    let mut it = raw.iter().copied();
    while let Some(c) = it.next() {
        if c == b'%' {
            let hi = it
                .next()
                .and_then(hex_value)
                .ok_or(SigV4Error::UriMalformed)?;
            let lo = it
                .next()
                .and_then(hex_value)
                .ok_or(SigV4Error::UriMalformed)?;
            emit(hi.wrapping_shl(4) | lo);
        } else {
            emit(c);
        }
    }
    Ok(())
}

/// AWS UriEncode of one byte: unreserved `A-Za-z0-9-._~` kept, `/` kept when `keep_slash`, everything else `%XX`
/// in upper-case hex.
fn encode_byte(b: u8, keep_slash: bool, out: &mut Vec<u8>) {
    if b.is_ascii_alphanumeric()
        || matches!(b, b'-' | b'.' | b'_' | b'~')
        || (keep_slash && b == b'/')
    {
        out.push(b);
    } else {
        out.push(b'%');
        out.push(nibble(HEX_UPPER, b.wrapping_shr(4)));
        out.push(nibble(HEX_UPPER, b));
    }
}

/// Append the canonical form of `raw` (decode once, re-encode) to `out`.
fn canonicalize(raw: &[u8], keep_slash: bool, out: &mut Vec<u8>) -> Result<(), SigV4Error> {
    decode_once(raw, |b| encode_byte(b, keep_slash, out))
}

fn push_canonical_query(
    raw_query: &[u8],
    scratch: &mut Scratch,
    out: &mut Vec<u8>,
) -> Result<(), SigV4Error> {
    scratch.query.clear();
    scratch.query_index.clear();
    if raw_query.is_empty() {
        return Ok(());
    }
    for param in raw_query.split(|&c| c == b'&') {
        if param.is_empty() {
            return Err(SigV4Error::UriMalformed);
        }
        let (name, value) = match param.iter().position(|&c| c == b'=') {
            Some(eq) => (
                param.get(..eq).unwrap_or_default(),
                param.get(eq.saturating_add(1)..).unwrap_or_default(),
            ),
            None => (param, &[][..]),
        };
        let start = scratch.query.len();
        canonicalize(name, false, &mut scratch.query)?;
        let name_end = scratch.query.len();
        canonicalize(value, false, &mut scratch.query)?;
        scratch
            .query_index
            .push((start, name_end, scratch.query.len()));
    }
    let buf = &scratch.query;
    let slice = |a: usize, b: usize| buf.get(a..b).unwrap_or_default();
    scratch.query_index.sort_unstable_by(|x, y| {
        (slice(x.0, x.1), slice(x.1, x.2)).cmp(&(slice(y.0, y.1), slice(y.1, y.2)))
    });
    for (i, &(s, n, e)) in scratch.query_index.iter().enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        out.extend_from_slice(slice(s, n));
        out.push(b'=');
        out.extend_from_slice(slice(n, e));
    }
    Ok(())
}

/// Append a header value trimmed, with runs of spaces and tabs collapsed to one space (AWS rule).
fn push_trimmed(value: &[u8], out: &mut Vec<u8>) {
    let mut pending_space = false;
    let mut started = false;
    for &c in value {
        if c == b' ' || c == b'\t' {
            pending_space = started;
        } else {
            if pending_space {
                out.push(b' ');
                pending_space = false;
            }
            out.push(c);
            started = true;
        }
    }
}

/// The canonical request into `scratch` (returned as a slice): method, canonical URI, canonical query, canonical
/// headers for exactly `signed_headers` (a `;`-separated lower-case list), the signed-header list and the hashed
/// payload line. Duplicate header names are joined with `,` in received order.
///
/// # Errors
/// `UriMalformed` for a malformed escape or an empty query parameter; `SignedHeaderMissing` when a signed header is
/// absent from the request.
pub fn canonical_request<'s>(
    head: &RawRequestHead<'_>,
    signed_headers: &[u8],
    hashed_payload: &[u8],
    scratch: &'s mut Scratch,
) -> Result<&'s [u8], SigV4Error> {
    let mut out = core::mem::take(&mut scratch.canonical);
    out.clear();
    let result = build(head, signed_headers, hashed_payload, scratch, &mut out);
    scratch.canonical = out;
    result?;
    Ok(&scratch.canonical)
}

fn build(
    head: &RawRequestHead<'_>,
    signed_headers: &[u8],
    hashed_payload: &[u8],
    scratch: &mut Scratch,
    out: &mut Vec<u8>,
) -> Result<(), SigV4Error> {
    out.extend_from_slice(head.method);
    out.push(b'\n');
    if head.raw_path.is_empty() {
        out.push(b'/');
    } else {
        canonicalize(head.raw_path, true, out)?;
    }
    out.push(b'\n');
    push_canonical_query(head.raw_query, scratch, out)?;
    out.push(b'\n');
    for name in signed_headers.split(|&c| c == b';') {
        let mut any = false;
        out.extend_from_slice(name);
        out.push(b':');
        for value in head.values(name) {
            if any {
                out.push(b',');
            }
            push_trimmed(value, out);
            any = true;
        }
        if !any {
            return Err(SigV4Error::SignedHeaderMissing);
        }
        out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(signed_headers);
    out.push(b'\n');
    out.extend_from_slice(hashed_payload);
    Ok(())
}

/// The SigV4 string to sign into `scratch` (returned as a slice):
/// `AWS4-HMAC-SHA256\n<amz_date>\n<scope>\n<hex(sha256(canonical))>`.
pub fn string_to_sign<'s>(
    amz_date: &[u8],
    scope: &[u8],
    canonical: &[u8],
    out: &'s mut Vec<u8>,
) -> &'s [u8] {
    out.clear();
    out.extend_from_slice(b"AWS4-HMAC-SHA256\n");
    out.extend_from_slice(amz_date);
    out.push(b'\n');
    out.extend_from_slice(scope);
    out.push(b'\n');
    push_hex_lower(digest(&SHA256, canonical).as_ref(), out);
    out
}

/// HMAC-SHA256(kSigning, string to sign).
pub fn signature(k_signing: &[u8; 32], string_to_sign: &[u8]) -> [u8; 32] {
    // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap, outside any locked arena.
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, k_signing),
        string_to_sign,
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}
