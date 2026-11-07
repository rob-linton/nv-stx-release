//! The `https-webhook-v1` egress profile's message signature (SEAM-16 §3.24, OD-EXT-22; CPD §3 L97: CP-001's one
//! authenticated HTTPS destination). Pure: no clock, no I/O; the broker calls [`sign`] with the key it resolved from
//! the destination's secret reference and injects the three headers itself, so the worker never sees the key
//! (`Injected` mode, INV-EXT-31, INV-EXT-60). [`verify`] is the receiver's check, used by conformance receivers and
//! tests.
//!
//! The layout is the Standard Webhooks v1 signature scheme (SEAM-16 owner's OD-EXT-22 ruling, 7 November 2026; the
//! §3.24 text follows in the daily docs PR): `webhook-id`, `webhook-timestamp` (Unix seconds, decimal) and
//! `webhook-signature: v1,<base64 HMAC-SHA256(key, "{id}.{timestamp}.{body}")>`, the current and previous key
//! space-separated during a rotation. Per the same ruling:
//! - `webhook-id` is the same on every attempt of one delivery; the timestamp and signature are taken at each send, so
//!   a receiver's [`TOLERANCE_S`] window never refuses a legitimate retry;
//! - the signed bytes are exactly the body bytes sent, never a re-serialisation;
//! - v1 follows no redirect (a 3xx is a delivery failure), is TLS 1.3 only and has no mTLS
//!   (`https-webhook-mtls-v1` later);
//! - the key and the signature value are never logged or put in a receipt; the id and timestamp may be logged.

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;

/// The `webhook-id` header: the delivery's stable identity (CP-001 sends the CloudEvents `id`), equal across retries.
pub const HEADER_ID: &str = "webhook-id";
/// The `webhook-timestamp` header: the send attempt's Unix time in seconds, decimal.
pub const HEADER_TIMESTAMP: &str = "webhook-timestamp";
/// The `webhook-signature` header: one or more space-separated `v1,<base64>` signatures.
pub const HEADER_SIGNATURE: &str = "webhook-signature";
/// The receiver's window either side of its clock (OD-EXT-22 default: five minutes).
pub const TOLERANCE_S: u64 = 300;
/// Key length bounds in bytes (Standard Webhooks: 24 to 64).
pub const KEY_MIN: usize = 24;
/// See [`KEY_MIN`].
pub const KEY_MAX: usize = 64;
/// At most this many keys sign one message: the current and, during a rotation, the previous key.
pub const MAX_KEYS: usize = 2;
/// Longest `webhook-id`.
pub const ID_MAX: usize = 128;

/// Why a message could not be signed, or a received one was refused. Carries no key or signature bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookError {
    /// A key shorter than [`KEY_MIN`] or longer than [`KEY_MAX`] bytes, no key, or more than [`MAX_KEYS`].
    Key,
    /// An id that is empty, longer than [`ID_MAX`] or outside `[A-Za-z0-9_-]`.
    Id,
    /// A `webhook-timestamp` that is not a canonical decimal (receiver side).
    Timestamp,
    /// The timestamp is more than [`TOLERANCE_S`] from the receiver's clock.
    Stale,
    /// No `v1` signature in the header matches.
    Signature,
}

impl WebhookError {
    /// The registered SEAM-20 code a broker refusal raises (`schemas/errors/ext.v1.toml`): the signer refuses an id
    /// or key it was given, never rewrites it. The receiver-side variants are a destination's, not nv-stx's, and
    /// have no code.
    pub const fn code(self) -> Option<&'static str> {
        match self {
            // SEAM-16 OD-EXT-22: an id outside [A-Za-z0-9_-]{1,128} or a key outside 24-64 bytes is refused
            Self::Key | Self::Id => Some("EXT_EGRESS_REQUEST_INVALID"),
            Self::Timestamp | Self::Stale | Self::Signature => None,
        }
    }
}

/// The three headers the broker adds to the request. `Debug` shows the id and timestamp and only the signature's
/// length, so a log or trace that holds one never carries the signature (owner's OD-EXT-22 ruling, item 3).
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookHeaders {
    /// [`HEADER_ID`]'s value.
    pub id: String,
    /// [`HEADER_TIMESTAMP`]'s value.
    pub timestamp: String,
    /// [`HEADER_SIGNATURE`]'s value: one `v1,<base64>` per key, in key order, space-separated.
    pub signature: String,
}

impl core::fmt::Debug for WebhookHeaders {
    // SEAM-16 OD-EXT-22: the signature value is never logged; the id and timestamp may be
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebhookHeaders")
            .field("id", &self.id)
            .field("timestamp", &self.timestamp)
            .field(
                "signature",
                &format_args!("<redacted, {} bytes>", self.signature.len()),
            )
            .finish()
    }
}

fn check_id(id: &str) -> Result<(), WebhookError> {
    let ok = !id.is_empty()
        && id.len() <= ID_MAX
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok { Ok(()) } else { Err(WebhookError::Id) }
}

fn check_key(key: &[u8]) -> Result<(), WebhookError> {
    if (KEY_MIN..=KEY_MAX).contains(&key.len()) {
        Ok(())
    } else {
        Err(WebhookError::Key)
    }
}

fn mac(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> hmac::Tag {
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    ctx.update(id.as_bytes());
    ctx.update(b".");
    ctx.update(timestamp.as_bytes());
    ctx.update(b".");
    ctx.update(body);
    ctx.sign()
}

/// Sign one delivery attempt with every key in `keys` (one, or two during a rotation).
///
/// # Errors
/// [`WebhookError::Key`] or [`WebhookError::Id`]; nothing is signed.
pub fn sign(
    keys: &[&[u8]],
    id: &str,
    timestamp_s: u64,
    body: &[u8],
) -> Result<WebhookHeaders, WebhookError> {
    check_id(id)?;
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(WebhookError::Key);
    }
    for k in keys {
        check_key(k)?;
    }
    let timestamp = timestamp_s.to_string();
    let mut signature = String::new();
    for k in keys {
        if !signature.is_empty() {
            signature.push(' ');
        }
        signature.push_str("v1,");
        base64_into(mac(k, id, &timestamp, body).as_ref(), &mut signature);
    }
    Ok(WebhookHeaders {
        id: id.to_owned(),
        timestamp,
        signature,
    })
}

/// The receiver's check: the id is well formed, the timestamp canonical and within [`TOLERANCE_S`] of `now_s`, and
/// one `v1` signature in the header verifies under `key` (constant-time compare). Entries of another version are
/// skipped, as the scheme requires.
///
/// # Errors
/// The first failing check, in the order id, timestamp, staleness, key, signature.
pub fn verify(
    key: &[u8],
    headers: &WebhookHeaders,
    body: &[u8],
    now_s: u64,
) -> Result<(), WebhookError> {
    check_id(&headers.id)?;
    let ts = &headers.timestamp;
    let canonical = !ts.is_empty()
        && ts.bytes().all(|b| b.is_ascii_digit())
        && (ts == "0" || !ts.starts_with('0'));
    let t: u64 = if canonical { ts.parse().ok() } else { None }.ok_or(WebhookError::Timestamp)?;
    if t.abs_diff(now_s) > TOLERANCE_S {
        return Err(WebhookError::Stale);
    }
    check_key(key)?;
    let mut want = String::new();
    base64_into(mac(key, &headers.id, ts, body).as_ref(), &mut want);
    let hit = headers
        .signature
        .split(' ')
        .filter_map(|s| s.strip_prefix("v1,"))
        .any(|s| verify_slices_are_equal(s.as_bytes(), want.as_bytes()).is_ok());
    if hit {
        Ok(())
    } else {
        Err(WebhookError::Signature)
    }
}

/// Standard base64 (RFC 4648 §4) with padding.
fn base64_into(bytes: &[u8], out: &mut String) {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let six = (n >> (18 - 6 * i)) & 0x3F;
                out.push(char::from(A[six as usize]));
            } else {
                out.push('=');
            }
        }
    }
}
