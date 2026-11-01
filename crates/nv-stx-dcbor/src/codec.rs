//! Deterministic encode and strict decode of `nvstx-dcbor-v1` (SEAM-02 §3.16b E1-E4, D1-D6), over `ciborium-ll`
//! heads.

use ciborium_io::Read;
use ciborium_ll::{Decoder, Encoder, Header};

use crate::DValue;

/// D1 cap for signed decisions and other small control objects (SEAM-02 §3.16b).
pub const DECISION_CAP: usize = 4096;
/// D1 ceiling: no caller may decode more than this in v1; a larger cap is treated as this one.
pub const MAX_CAP: usize = 65_536;
/// D2: the top-level item is at depth 1, an item inside an array or map is one deeper, and an item deeper than this
/// is refused.
pub const MAX_DEPTH: usize = 16;

/// Why a byte string is not a `nvstx-dcbor-v1` item. The classes are the ones SEAM-02 §3.16b names; consumers map
/// them to their own error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DcborError {
    /// D1: the input is longer than the cap.
    TooLarge,
    /// D2: an item is nested deeper than [`MAX_DEPTH`] (also refused on encode).
    TooDeep,
    /// D3: a float, tag, simple value other than false/true/null, or an indefinite length.
    Forbidden(ForbiddenKind),
    /// D4: well-formed, but not in the deterministic form (for example a head longer than needed).
    NotCanonical,
    /// D5: map keys not strictly increasing by their encoded bytes (unsorted or duplicate).
    KeyOrder,
    /// E4: a map given to [`encode`] holds two equal keys.
    DuplicateKey,
    /// D6: bytes remain after the top-level item.
    Trailing,
    /// Not well-formed CBOR: truncated, a reserved head, a stray break, or text that is not UTF-8.
    Malformed,
}

/// The D3 refusal kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForbiddenKind {
    /// Major type 7 floats (half, single or double).
    Float,
    /// Major type 6 tags (including the COSE_Sign1 tag 18).
    Tag,
    /// A simple value other than 20 (false), 21 (true) and 22 (null).
    Simple,
    /// An indefinite-length string, array or map.
    Indefinite,
}

impl DcborError {
    /// The class name used by SEAM-02 §3.16b and the golden vectors.
    pub fn class(&self) -> &'static str {
        match self {
            DcborError::TooLarge => "TooLarge",
            DcborError::TooDeep => "TooDeep",
            DcborError::Forbidden(_) => "Forbidden",
            DcborError::NotCanonical => "NotCanonical",
            DcborError::KeyOrder => "KeyOrder",
            DcborError::DuplicateKey => "DuplicateKey",
            DcborError::Trailing => "Trailing",
            DcborError::Malformed => "Malformed",
        }
    }
}

impl std::fmt::Display for DcborError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nvstx-dcbor-v1: {}", self.class())
    }
}

impl std::error::Error for DcborError {}

/// Encode `value` in the deterministic form (SEAM-02 §3.16b E1-E4).
///
/// # Errors
/// [`DcborError::DuplicateKey`] when a map holds two equal keys (E4); [`DcborError::TooDeep`] when the value nests
/// deeper than [`MAX_DEPTH`], so the encoder never writes what [`decode`] refuses.
pub fn encode(value: &DValue) -> Result<Vec<u8>, DcborError> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 1)?;
    Ok(out)
}

fn encode_into(value: &DValue, out: &mut Vec<u8>, depth: usize) -> Result<(), DcborError> {
    // SEAM-02 INV-DM-44: the encoder refuses what the strict decoder would refuse (depth).
    if depth > MAX_DEPTH {
        return Err(DcborError::TooDeep);
    }
    let child = depth.saturating_add(1);
    match value {
        DValue::Uint(n) => head(out, Header::Positive(*n))?,
        DValue::Nint(n) => head(out, Header::Negative(*n))?,
        DValue::Bytes(b) => {
            head(out, Header::Bytes(Some(b.len())))?;
            out.extend_from_slice(b);
        }
        DValue::Text(t) => {
            head(out, Header::Text(Some(t.len())))?;
            out.extend_from_slice(t.as_bytes());
        }
        DValue::Array(items) => {
            head(out, Header::Array(Some(items.len())))?;
            for item in items {
                encode_into(item, out, child)?;
            }
        }
        DValue::Map(entries) => {
            head(out, Header::Map(Some(entries.len())))?;
            // E3: entries sorted bytewise by the encoded key; E4: equal encoded keys refused.
            let mut encoded = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                encode_into(k, &mut kb, child)?;
                encoded.push((kb, v));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            if encoded
                .windows(2)
                .any(|w| matches!(w, [a, b] if a.0 == b.0))
            {
                return Err(DcborError::DuplicateKey);
            }
            for (kb, v) in encoded {
                out.extend_from_slice(&kb);
                encode_into(v, out, child)?;
            }
        }
        DValue::Bool(false) => head(out, Header::Simple(20))?,
        DValue::Bool(true) => head(out, Header::Simple(21))?,
        DValue::Null => head(out, Header::Simple(22))?,
    }
    Ok(())
}

/// E2: ciborium-ll writes every head in its shortest form, always with a definite length. With its `std` feature the
/// writer is `std::io::Write`, whose `Vec<u8>` impl never fails; the error is still carried, never unwrapped.
fn head(out: &mut Vec<u8>, header: Header) -> Result<(), DcborError> {
    Encoder::from(out)
        .push(header)
        .map_err(|_| DcborError::Malformed)
}

/// Decode `bytes` as one `nvstx-dcbor-v1` item, refusing anything else (SEAM-02 §3.16b D1-D6).
///
/// `cap` is the caller's size limit ([`DECISION_CAP`] for decisions); a value above [`MAX_CAP`] is treated as
/// [`MAX_CAP`].
///
/// # Errors
/// The [`DcborError`] class of the first rule the input breaks; D1 is checked before any byte is parsed and D4 after
/// the whole item has been read.
pub fn decode(bytes: &[u8], cap: usize) -> Result<DValue, DcborError> {
    // SEAM-02 INV-DM-44: D1, the cap is checked before any parsing.
    if bytes.len() > cap.min(MAX_CAP) {
        return Err(DcborError::TooLarge);
    }
    let mut dec = Decoder::from(bytes);
    let value = item(&mut dec, bytes, 1)?;
    // SEAM-02 INV-DM-44: D6, nothing may follow the top-level item.
    if dec.offset() != bytes.len() {
        return Err(DcborError::Trailing);
    }
    // SEAM-02 INV-DM-44: D4, the deterministic re-encoding must equal the input (shortest heads, sorted keys).
    if encode(&value)? != bytes {
        return Err(DcborError::NotCanonical);
    }
    Ok(value)
}

/// The decoder reads from its own advancing copy of the input; `input` is the whole original slice, used for the
/// bytes-left bound and for the D5 comparison of encoded keys.
fn remaining(dec: &mut Decoder<&[u8]>, input: &[u8]) -> usize {
    input.len().saturating_sub(dec.offset())
}

fn read_exactly(dec: &mut Decoder<&[u8]>, input: &[u8], len: usize) -> Result<Vec<u8>, DcborError> {
    // Bound the allocation by the bytes that are actually left (no allocation from an untrusted length).
    if len > remaining(dec, input) {
        return Err(DcborError::Malformed);
    }
    let mut buf = vec![0u8; len];
    dec.read_exact(&mut buf)
        .map_err(|_| DcborError::Malformed)?;
    Ok(buf)
}

fn item(dec: &mut Decoder<&[u8]>, input: &[u8], depth: usize) -> Result<DValue, DcborError> {
    // SEAM-02 INV-DM-44: D2, depth at most 16 (bounds recursion too).
    if depth > MAX_DEPTH {
        return Err(DcborError::TooDeep);
    }
    let child = depth.saturating_add(1);
    let header = dec.pull().map_err(|_| DcborError::Malformed)?;
    match header {
        Header::Positive(n) => Ok(DValue::Uint(n)),
        Header::Negative(n) => Ok(DValue::Nint(n)),
        Header::Bytes(Some(len)) => Ok(DValue::Bytes(read_exactly(dec, input, len)?)),
        Header::Text(Some(len)) => {
            let raw = read_exactly(dec, input, len)?;
            String::from_utf8(raw)
                .map(DValue::Text)
                .map_err(|_| DcborError::Malformed)
        }
        Header::Array(Some(n)) => {
            // Each element takes at least one byte.
            if n > remaining(dec, input) {
                return Err(DcborError::Malformed);
            }
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(item(dec, input, child)?);
            }
            Ok(DValue::Array(items))
        }
        Header::Map(Some(n)) => {
            if n.checked_mul(2)
                .is_none_or(|need| need > remaining(dec, input))
            {
                return Err(DcborError::Malformed);
            }
            let mut entries = Vec::with_capacity(n);
            let mut prev: Option<&[u8]> = None;
            for _ in 0..n {
                let start = dec.offset();
                let key = item(dec, input, child)?;
                let end = dec.offset();
                let encoded_key = input.get(start..end).ok_or(DcborError::Malformed)?;
                // SEAM-02 INV-DM-44: D5, keys strictly increasing by their encoded bytes (refuses duplicates).
                if prev.is_some_and(|p| encoded_key <= p) {
                    return Err(DcborError::KeyOrder);
                }
                prev = Some(encoded_key);
                let value = item(dec, input, child)?;
                entries.push((key, value));
            }
            Ok(DValue::Map(entries))
        }
        // SEAM-02 INV-DM-44: D3, only false, true and null among the simple values; no floats, tags or
        // indefinite lengths.
        Header::Simple(20) => Ok(DValue::Bool(false)),
        Header::Simple(21) => Ok(DValue::Bool(true)),
        Header::Simple(22) => Ok(DValue::Null),
        Header::Simple(_) => Err(DcborError::Forbidden(ForbiddenKind::Simple)),
        Header::Float(_) => Err(DcborError::Forbidden(ForbiddenKind::Float)),
        Header::Tag(_) => Err(DcborError::Forbidden(ForbiddenKind::Tag)),
        Header::Bytes(None) | Header::Text(None) | Header::Array(None) | Header::Map(None) => {
            Err(DcborError::Forbidden(ForbiddenKind::Indefinite))
        }
        Header::Break => Err(DcborError::Malformed),
    }
}
