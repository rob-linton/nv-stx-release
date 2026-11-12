//! SigV4 header-signature verification for CP-021 (SEAM-07 §3.6; WP-D0-16 §3.2 step 2, §3.7; sub-slice executed by
//! lane nv-stx7 under lane nv-stx8's WP-D0-16 design).
//!
//! The verifier takes the request head exactly as received ([`RawRequestHead`]), the signing key from the
//! `SigningKeyProvider` grant cache and the endpoint's expectations, and verifies the header signature once per
//! request, before any body byte. It never hashes body bytes: the fused `IngestHasher` (CP-021 P1) computes the body
//! SHA-256 that also feeds the permit digest, and hands the results to [`verify_payload_digest`] and [`ChunkChain`].
//! It spawns no threads; throughput comes from connections across cores (WP-D0-16 §5.2).
//!
//! DEV-0 subset: header SigV4 with a signed digest, `UNSIGNED-PAYLOAD` or `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`.
//! Presigned URLs (SEAM-07 §9 DEV-1 row) and the trailer modes (OD-S3-15) are refused explicitly with
//! `501 NotImplemented` (INV-S3-22), never passed silently.

mod canonical;
mod chunk;
pub(crate) mod time;

pub use canonical::{
    EMPTY_SHA256_HEX, Scratch, canonical_request, push_hex_lower, signature, string_to_sign,
};
pub use chunk::{ChunkChain, EMPTY_SHA256};
pub use time::parse_amz_date;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use nv_stx_locks::time::QualifiedNow;
use nv_stx_s3::sigv4::{ACCESS_KEY_ID_MAX, SIGNING_REGION_MAX};

/// The skew window: ±15 min (SEAM-07 §3.6.3).
pub const SKEW_MS: i64 = 900_000;
/// Credential-scope terminator.
const TERMINATOR: &[u8] = b"aws4_request";
/// The credential-scope service's bound. nv-stx-s3 names no constant for it (only `s3` verifies, §3.6.2); the
/// access-key and region bounds are the contract crate's `nv_stx_s3::sigv4` constants.
const SERVICE_MAX: usize = 32;

/// A request head exactly as received: method, raw path (before `?`), raw query (after `?`, without it) and header
/// `(name, value)` byte pairs in received order. The CP-021 HTTP/1.1 head parser (P1) fills it; SigV4 needs the
/// original bytes (INV-S3-02).
#[derive(Clone, Copy)]
pub struct RawRequestHead<'a> {
    /// Request method, for example `PUT`.
    pub method: &'a [u8],
    /// The path as received, before `?`.
    pub raw_path: &'a [u8],
    /// The query as received, after `?` (empty when absent).
    pub raw_query: &'a [u8],
    /// Header name and value pairs, in received order, names in any case.
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

impl core::fmt::Debug for RawRequestHead<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // the Authorization header carries the signature: never printed (INV-RPC-19, INV-AUZ-42)
        f.debug_struct("RawRequestHead")
            .field("method_len", &self.method.len())
            .field("path_len", &self.raw_path.len())
            .field("headers", &self.headers.len())
            .finish()
    }
}

impl<'a> RawRequestHead<'a> {
    /// Every value of header `name` (ASCII case-insensitive), in received order.
    pub fn values<'n>(&self, name: &'n [u8]) -> impl Iterator<Item = &'a [u8]> + use<'a, 'n> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|&(_, v)| v)
    }

    /// The single value of `name`, `None` when absent; `Err` when it occurs more than once.
    fn single(&self, name: &[u8], dup: SigV4Error) -> Result<Option<&'a [u8]>, SigV4Error> {
        let mut it = self.values(name);
        let first = it.next();
        if it.next().is_some() {
            return Err(dup);
        }
        Ok(first)
    }
}

/// Why a request failed SigV4. Each variant names its SEAM-07 §3.23 registry code and S3 rendering. Variants carry no
/// data, so no error can leak a signature, key or canonical request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigV4Error {
    /// No `Authorization` (OD-S3-07): `S3_ANONYMOUS_REJECTED`, `403 AccessDenied`.
    Anonymous,
    /// SigV4A, SigV2 or an STS session token (§3.6.1): `S3_AUTH_FORM_UNSUPPORTED`, `400 InvalidRequest`.
    AuthFormUnsupported,
    /// A payload mode not implemented (SEAM-07 §3.6.1, OD-S3-15): `S3_PAYLOAD_MODE_NOT_IMPLEMENTED`,
    /// `501 NotImplemented` (INV-S3-22). No longer raised for the two trailer modes, which are served since DEV-1; the
    /// variant and its registered ordinal stay (never reused).
    PayloadModeNotImplemented,
    /// Presigned query authentication before DEV-1 (SEAM-07 §3.6.1, §9): `S3_PRESIGNED_NOT_IMPLEMENTED`,
    /// `501 NotImplemented` (INV-S3-22).
    PresignedNotImplemented,
    /// Malformed `Authorization`, credential scope, `x-amz-date` or `x-amz-content-sha256`, wrong service or region,
    /// `host` unsigned: `S3_AUTH_HEADER_MALFORMED`, `400 AuthorizationHeaderMalformed`.
    AuthHeaderMalformed,
    /// Malformed percent-encoding in path or query: `S3_URI_INVALID`, `400 InvalidURI`.
    UriMalformed,
    /// `x-amz-date` outside ±15 min of trusted time: `S3_REQUEST_TIME_SKEWED`, `403 RequestTimeTooSkewed`.
    RequestTimeSkewed,
    /// A signed header is absent, or the signature does not verify: `S3_SIGNATURE_MISMATCH`,
    /// `403 SignatureDoesNotMatch`.
    SignatureMismatch,
    /// An `x-nv-stx-*` header that is not signed (INV-S3-25): `S3_AUTHORITY_HEADER_UNSIGNED`, `400 InvalidRequest`,
    /// refused before any credential lookup.
    UnsignedAuthorityHeader,
    /// A signed header listed but absent from the request: `S3_SIGNATURE_MISMATCH`, `403 SignatureDoesNotMatch`.
    SignedHeaderMissing,
    /// The signed payload digest does not match the body: `S3_CONTENT_SHA256_MISMATCH`,
    /// `400 XAmzContentSHA256Mismatch`.
    ContentSha256Mismatch,
    /// A streaming chunk signature does not verify, or a chunk follows the final one: `S3_CHUNK_SIGNATURE_MISMATCH`,
    /// `403 SignatureDoesNotMatch`.
    ChunkSignatureMismatch,
}

impl SigV4Error {
    /// The SEAM-07 §3.23 registry code name (`schemas/errors/s3.v1.toml`, domain `0x07`). Every variant has one
    /// since SEAM-07 0.2.
    pub const fn code_name(self) -> Option<&'static str> {
        match self {
            Self::Anonymous => Some("S3_ANONYMOUS_REJECTED"),
            Self::AuthFormUnsupported => Some("S3_AUTH_FORM_UNSUPPORTED"),
            Self::PayloadModeNotImplemented => Some("S3_PAYLOAD_MODE_NOT_IMPLEMENTED"),
            Self::PresignedNotImplemented => Some("S3_PRESIGNED_NOT_IMPLEMENTED"),
            Self::AuthHeaderMalformed => Some("S3_AUTH_HEADER_MALFORMED"),
            Self::UriMalformed => Some("S3_URI_INVALID"),
            Self::RequestTimeSkewed => Some("S3_REQUEST_TIME_SKEWED"),
            Self::SignatureMismatch | Self::SignedHeaderMissing => Some("S3_SIGNATURE_MISMATCH"),
            Self::UnsignedAuthorityHeader => Some("S3_AUTHORITY_HEADER_UNSIGNED"),
            Self::ContentSha256Mismatch => Some("S3_CONTENT_SHA256_MISMATCH"),
            Self::ChunkSignatureMismatch => Some("S3_CHUNK_SIGNATURE_MISMATCH"),
        }
    }

    /// The S3 error code and HTTP status this renders as (SEAM-07 §3.23).
    pub const fn s3_error(self) -> (&'static str, u16) {
        match self {
            Self::Anonymous => ("AccessDenied", 403),
            Self::AuthFormUnsupported | Self::UnsignedAuthorityHeader => ("InvalidRequest", 400),
            Self::PayloadModeNotImplemented | Self::PresignedNotImplemented => {
                ("NotImplemented", 501)
            }
            Self::AuthHeaderMalformed => ("AuthorizationHeaderMalformed", 400),
            Self::UriMalformed => ("InvalidURI", 400),
            Self::RequestTimeSkewed => ("RequestTimeTooSkewed", 403),
            Self::SignatureMismatch | Self::SignedHeaderMissing | Self::ChunkSignatureMismatch => {
                ("SignatureDoesNotMatch", 403)
            }
            Self::ContentSha256Mismatch => ("XAmzContentSHA256Mismatch", 400),
        }
    }
}

impl core::fmt::Display for SigV4Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.s3_error().0)
    }
}

impl std::error::Error for SigV4Error {}

/// The parsed `Authorization: AWS4-HMAC-SHA256 Credential=…, SignedHeaders=…, Signature=…` header.
#[derive(Clone, Copy)]
pub struct AuthHeader<'a> {
    /// The access key ID, as received (≤ [`nv_stx_s3::sigv4::ACCESS_KEY_ID_MAX`] printable ASCII bytes).
    pub access_key_id: &'a [u8],
    /// The credential-scope date `yyyymmdd`.
    pub date: [u8; 8],
    /// The credential-scope region (≤ [`nv_stx_s3::sigv4::SIGNING_REGION_MAX`] printable ASCII bytes, no `/`).
    pub region: &'a [u8],
    /// The credential-scope service.
    pub service: &'a [u8],
    signed_headers: &'a [u8],
    signature: [u8; 32],
}

impl core::fmt::Debug for AuthHeader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthHeader")
            .field("akid_len", &self.access_key_id.len())
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl<'a> AuthHeader<'a> {
    /// The signed-header list, `;`-separated, lower case, strictly ascending.
    pub fn signed_headers(&self) -> &'a [u8] {
        self.signed_headers
    }

    pub(crate) fn is_signed(&self, name: &[u8]) -> bool {
        self.signed_headers
            .split(|&c| c == b';')
            .any(|s| s.eq_ignore_ascii_case(name))
    }

    /// Write `date/region/service/aws4_request` into `out`.
    fn scope_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.date);
        out.push(b'/');
        out.extend_from_slice(self.region);
        out.push(b'/');
        out.extend_from_slice(self.service);
        out.push(b'/');
        out.extend_from_slice(TERMINATOR);
    }
}

fn printable_ascii(b: &[u8], max: usize) -> bool {
    !b.is_empty() && b.len() <= max && b.iter().all(|c| c.is_ascii_graphic() && *c != b'/')
}

pub(crate) fn decode_hex32(text: &[u8]) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        let mut v = 0u8;
        for &c in pair {
            let d = match c {
                b'0'..=b'9' => c.wrapping_sub(b'0'),
                b'a'..=b'f' => c.wrapping_sub(b'a').wrapping_add(10),
                _ => return None,
            };
            v = v.wrapping_shl(4) | d;
        }
        *dst = v;
    }
    Some(out)
}

/// Parse the `Authorization` header. Refuses, before any key lookup:
/// - presigned query authentication (`X-Amz-Algorithm` / `X-Amz-Signature`): [`SigV4Error::PresignedNotImplemented`];
/// - `x-amz-security-token` (STS, FF-001), SigV4A and SigV2: [`SigV4Error::AuthFormUnsupported`];
/// - no `Authorization`: [`SigV4Error::Anonymous`];
/// - anything malformed: [`SigV4Error::AuthHeaderMalformed`];
/// - an `x-nv-stx-*` header absent from `SignedHeaders` (INV-S3-25): [`SigV4Error::UnsignedAuthorityHeader`].
///
/// # Errors
/// As listed.
pub fn parse_authorization<'a>(head: &RawRequestHead<'a>) -> Result<AuthHeader<'a>, SigV4Error> {
    let presigned = head.raw_query.split(|&c| c == b'&').any(|p| {
        p.starts_with(b"X-Amz-Algorithm=")
            || p.starts_with(b"X-Amz-Signature=")
            || p.starts_with(b"X-Amz-Credential=")
    });
    // SEAM-07 INV-S3-22: presigned authentication is DEV-1; refused before any lookup (§3.6.1). The two trailer modes
    // are served (OD-S3-15 default: by DEV-1, the SDK default checksum path)
    if presigned {
        return Err(SigV4Error::PresignedNotImplemented);
    }
    if head.values(b"x-amz-security-token").next().is_some() {
        return Err(SigV4Error::AuthFormUnsupported);
    }
    let value = head
        .single(b"authorization", SigV4Error::AuthHeaderMalformed)?
        .ok_or(SigV4Error::Anonymous)?;
    let rest = if let Some(rest) = value.strip_prefix(b"AWS4-HMAC-SHA256 ") {
        rest
    } else if value.starts_with(b"AWS4-ECDSA-P256-SHA256") || value.starts_with(b"AWS ") {
        return Err(SigV4Error::AuthFormUnsupported);
    } else {
        return Err(SigV4Error::AuthHeaderMalformed);
    };
    let (mut credential, mut signed, mut sig) = (None, None, None);
    for part in rest.split(|&c| c == b',') {
        let part = part.trim_ascii();
        let slot = if let Some(v) = part.strip_prefix(b"Credential=") {
            (&mut credential, v)
        } else if let Some(v) = part.strip_prefix(b"SignedHeaders=") {
            (&mut signed, v)
        } else if let Some(v) = part.strip_prefix(b"Signature=") {
            (&mut sig, v)
        } else {
            return Err(SigV4Error::AuthHeaderMalformed);
        };
        if slot.0.replace(slot.1).is_some() {
            return Err(SigV4Error::AuthHeaderMalformed);
        }
    }
    let (credential, signed, sig) = match (credential, signed, sig) {
        (Some(c), Some(h), Some(s)) => (c, h, s),
        _ => return Err(SigV4Error::AuthHeaderMalformed),
    };
    let mut fields = credential.split(|&c| c == b'/');
    let (akid, date, region, service, term) = match (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) {
        (Some(a), Some(d), Some(r), Some(s), Some(t), None) => (a, d, r, s, t),
        _ => return Err(SigV4Error::AuthHeaderMalformed),
    };
    let date: [u8; 8] = date
        .try_into()
        .map_err(|_| SigV4Error::AuthHeaderMalformed)?;
    // SEAM-07 INV-S3-11: the bounds are the contract crate's, so the parser and the SigningKeyProvider types agree
    let ok = printable_ascii(akid, ACCESS_KEY_ID_MAX)
        && date.iter().all(u8::is_ascii_digit)
        && printable_ascii(region, SIGNING_REGION_MAX)
        && printable_ascii(service, SERVICE_MAX)
        && term == TERMINATOR;
    if !ok || !valid_signed_list(signed) {
        return Err(SigV4Error::AuthHeaderMalformed);
    }
    let signature = decode_hex32(sig).ok_or(SigV4Error::AuthHeaderMalformed)?;
    let auth = AuthHeader {
        access_key_id: akid,
        date,
        region,
        service,
        signed_headers: signed,
        signature,
    };
    // SEAM-07 INV-S3-25: authority-bearing extension headers count only when signed; unsigned copies are rejected,
    // here, before any credential lookup (the akid is only handed to the SigningKeyProvider after this returns)
    for &(name, _) in head.headers {
        let lower_prefix = name
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"x-nv-stx-"));
        if lower_prefix && !auth.is_signed(name) {
            return Err(SigV4Error::UnsignedAuthorityHeader);
        }
    }
    Ok(auth)
}

/// `;`-separated, non-empty, lower-case token names in strictly ascending order.
fn valid_signed_list(list: &[u8]) -> bool {
    let mut prev: Option<&[u8]> = None;
    for name in list.split(|&c| c == b';') {
        let token = !name.is_empty()
            && name.iter().all(|&c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
            });
        if !token || prev.is_some_and(|p| p >= name) {
            return false;
        }
        prev = Some(name);
    }
    prev.is_some()
}

/// What the endpoint expects: its signing region (OD-S3-06, never taken from a header) and trusted time.
#[derive(Clone, Copy, Debug)]
pub struct Expect<'e> {
    /// The endpoint's `signing_region` (SEAM-07 §3.5).
    pub region: &'e [u8],
    /// Trusted time (SEAM-06 `QualifiedNow`); the system realtime clock is never a source.
    pub now: &'e QualifiedNow,
}

/// The declared payload mode (`x-amz-content-sha256`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadMode {
    /// A hex SHA-256 of the body; the `IngestHasher` result must match ([`verify_payload_digest`]).
    SignedSha256([u8; 32]),
    /// `UNSIGNED-PAYLOAD` (over TLS).
    Unsigned,
    /// aws-chunked streaming (`Content-Encoding: aws-chunked`):
    /// - `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`: `chunk_signed`, no trailer;
    /// - `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`: `chunk_signed` and a signed trailer;
    /// - `STREAMING-UNSIGNED-PAYLOAD-TRAILER`: unsigned chunks and an unsigned trailer.
    ///
    /// Signed chunks and the trailer signature chain from the seed ([`ChunkChain`]).
    Streaming { chunk_signed: bool, trailer: bool },
}

/// The result of a verified header signature.
#[derive(Clone, Copy)]
pub struct VerifiedHeader {
    /// The declared payload mode.
    pub payload: PayloadMode,
    /// `x-amz-date` in Unix milliseconds.
    pub request_time_ms: i64,
    amz_date: [u8; 16],
    seed_signature: [u8; 32],
}

impl core::fmt::Debug for VerifiedHeader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedHeader")
            .field("payload", &self.payload)
            .field("request_time_ms", &self.request_time_ms)
            .finish_non_exhaustive()
    }
}

fn payload_mode(value: &[u8]) -> Result<PayloadMode, SigV4Error> {
    // SEAM-07 INV-S3-02: the mode is the exact signed literal (§3.6.1); anything else must be a hex digest
    match value {
        b"UNSIGNED-PAYLOAD" => Ok(PayloadMode::Unsigned),
        b"STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => Ok(PayloadMode::Streaming {
            chunk_signed: true,
            trailer: false,
        }),
        b"STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => Ok(PayloadMode::Streaming {
            chunk_signed: true,
            trailer: true,
        }),
        b"STREAMING-UNSIGNED-PAYLOAD-TRAILER" => Ok(PayloadMode::Streaming {
            chunk_signed: false,
            trailer: true,
        }),
        hex => decode_hex32(hex)
            .map(PayloadMode::SignedSha256)
            .ok_or(SigV4Error::AuthHeaderMalformed),
    }
}

/// Verify the header signature of `head` with `k_signing`, before any body byte (SEAM-07 §3.6.2, §3.6.3). Checks, in
/// order: service `s3`; region equals the endpoint's; `x-amz-date` present, well formed and on the scope date; skew
/// within ±15 min of trusted time on both sides of the qualified interval; `host` signed; `x-amz-content-sha256`
/// present and of a known form; then the canonical request, string to sign and HMAC,
/// compared in constant time.
///
/// **Caller contract:** `auth` is the result of [`parse_authorization`] on this same `head`. The INV-S3-25 refusal of
/// an unsigned authority-bearing `x-nv-stx-*` header runs there, before any credential lookup (#379), and the signed
/// header list is read from `auth`. An `auth` parsed from another head would skip that check for this one, so the lb
/// parses and verifies one `RawRequestHead`, never a copy or a rebuilt one.
///
/// # Errors
/// [`SigV4Error`] for the first failed check.
pub fn verify_header(
    head: &RawRequestHead<'_>,
    auth: &AuthHeader<'_>,
    k_signing: &[u8; 32],
    expect: &Expect<'_>,
    scratch: &mut Scratch,
) -> Result<VerifiedHeader, SigV4Error> {
    // SEAM-07 INV-S3-02 OD-S3-06: scope service `s3`, region = the endpoint's signing region
    if auth.service != b"s3" || auth.region != expect.region {
        return Err(SigV4Error::AuthHeaderMalformed);
    }
    let amz_date = head
        .single(b"x-amz-date", SigV4Error::AuthHeaderMalformed)?
        .ok_or(SigV4Error::AuthHeaderMalformed)?;
    let (amz_date, request_time_ms) = parse_amz_date(amz_date)?;
    if amz_date.get(..8) != Some(&auth.date[..]) {
        return Err(SigV4Error::AuthHeaderMalformed);
    }
    check_skew(request_time_ms, expect.now)?;
    // SEAM-07 INV-S3-02: `host` must be signed
    if !auth.is_signed(b"host") {
        return Err(SigV4Error::AuthHeaderMalformed);
    }
    // (unsigned `x-nv-stx-*` headers were already refused by `parse_authorization`, before any lookup)
    let declared = head
        .single(b"x-amz-content-sha256", SigV4Error::AuthHeaderMalformed)?
        .ok_or(SigV4Error::AuthHeaderMalformed)?;
    let payload = payload_mode(declared)?;
    let canonical_len = canonical_request(head, auth.signed_headers, declared, scratch)?.len();
    let mut scope = core::mem::take(&mut scratch.query);
    scope.clear();
    auth.scope_into(&mut scope);
    let canonical = scratch.canonical.get(..canonical_len).unwrap_or_default();
    let sts = string_to_sign(&amz_date, &scope, canonical, &mut scratch.string_to_sign);
    let computed = signature(k_signing, sts);
    scratch.query = scope;
    verify_slices_are_equal(&computed, &auth.signature)
        .map_err(|_| SigV4Error::SignatureMismatch)?;
    Ok(VerifiedHeader {
        payload,
        request_time_ms,
        amz_date,
        seed_signature: auth.signature,
    })
}

/// The skew check of SEAM-07 §3.6.3, shared by [`verify_header`] and the adapter's `precheck_time` (C2): accepted
/// only if `request_time_ms ≥ upper − 900 s` and `request_time_ms ≤ lower + 900 s`, so both sides of the qualified
/// interval hold.
///
/// # Errors
/// [`SigV4Error::RequestTimeSkewed`].
pub(crate) fn check_skew(request_time_ms: i64, now: &QualifiedNow) -> Result<(), SigV4Error> {
    // Skew (SEAM-07 §3.6.3): accepted only if date ≥ upper − 900 s and date ≤ lower + 900 s
    let lo = now.upper().as_millis().checked_sub(SKEW_MS);
    let hi = now.lower().as_millis().checked_add(SKEW_MS);
    match (lo, hi) {
        (Some(lo), Some(hi)) if request_time_ms >= lo && request_time_ms <= hi => Ok(()),
        _ => Err(SigV4Error::RequestTimeSkewed),
    }
}

/// The chunk chain of a streaming request whose header signature `verify` already accepted, rebuilt for the body
/// validator from the same head (`x-amz-date`) and `auth` (its signature is the seed). The chunk signatures are HMACs
/// under `k_signing`, so a chain built from a head that did not verify still refuses every chunk.
///
/// # Errors
/// [`SigV4Error::AuthHeaderMalformed`] for a missing or malformed `x-amz-date`.
pub(crate) fn chain_for(
    head: &RawRequestHead<'_>,
    auth: &AuthHeader<'_>,
    k_signing: &[u8; 32],
) -> Result<ChunkChain, SigV4Error> {
    let amz_date = head
        .single(b"x-amz-date", SigV4Error::AuthHeaderMalformed)?
        .ok_or(SigV4Error::AuthHeaderMalformed)?;
    let (amz_date, request_time_ms) = parse_amz_date(amz_date)?;
    let seed = VerifiedHeader {
        payload: PayloadMode::Streaming {
            chunk_signed: true,
            trailer: false,
        },
        request_time_ms,
        amz_date,
        seed_signature: auth.signature,
    };
    Ok(ChunkChain::new(k_signing, &seed, auth))
}

/// Compare the declared signed-payload digest with the `IngestHasher` result, in constant time.
///
/// # Errors
/// [`SigV4Error::ContentSha256Mismatch`].
pub fn verify_payload_digest(declared: &[u8; 32], computed: &[u8; 32]) -> Result<(), SigV4Error> {
    verify_slices_are_equal(declared, computed).map_err(|_| SigV4Error::ContentSha256Mismatch)
}
