//! The `nvcc/1` structured-body rules (SEAM-23 §3.9.3), shared by every CBOR channel body: one `nvstx-dcbor-v1` item
//! (SEAM-02 §3.16b), a map with unsigned-integer keys, and key `0` as the critical-keys array.
//!
//! - A top-level key that is not an unsigned integer is refused ([`BodyError::Rule`]).
//! - Key `0`, when present, is a non-empty, strictly ascending array of unsigned integers, so the same set has one
//!   encoding (INV-CON-44). A listed key that is not a field of the message is [`BodyError::UnknownCriticalKey`].
//! - An unlisted unknown top-level key is ignored.
//! - Nested maps ignore an unlisted unknown unsigned-integer key like the top level (SEAM-23 owner ruling R-C1);
//!   key `0` or a key that is not an unsigned integer there is [`BodyError::UnknownKey`].

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};

/// Why a channel body is refused. No variant carries body bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6), or the encoding exceeds its cap.
    Malformed(DcborError),
    /// Key `0` lists a key this message does not define (INV-CON-41).
    UnknownCriticalKey(u64),
    /// Key `0` or a key that is not an unsigned integer inside a nested map.
    UnknownKey,
    /// A body rule is broken; the text names it.
    Rule(&'static str),
}

impl BodyError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            BodyError::Malformed(_) => "Malformed",
            BodyError::UnknownCriticalKey(_) => "UnknownCriticalKey",
            BodyError::UnknownKey => "UnknownKey",
            BodyError::Rule(_) => "Rule",
        }
    }
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyError::Malformed(e) => write!(f, "nvcc/1 body: {e}"),
            BodyError::UnknownCriticalKey(k) => write!(f, "nvcc/1 body: unknown critical key {k}"),
            BodyError::UnknownKey => write!(f, "nvcc/1 body: unknown key in a nested map"),
            BodyError::Rule(r) => write!(f, "nvcc/1 body: {r}"),
        }
    }
}

impl std::error::Error for BodyError {}

pub(crate) type Res<T> = Result<T, BodyError>;

/// The decode cap of a structured body. `nvstx-dcbor-v1` refuses more than [`MAX_CAP`] (64 KiB) in v1, below the
/// 256 KiB default frame body; bulk bytes travel as `DATA` frames, never inside a CBOR body (§3.9.3).
pub const MAX_BODY_CBOR: usize = MAX_CAP;

/// The top-level map of a body after the key-0 rule: known keys only, in ascending order, and the critical list.
pub(crate) struct Body<'a> {
    fields: Vec<(u64, &'a DValue)>,
    pub(crate) critical: Vec<u64>,
}

impl<'a> Body<'a> {
    /// The value under `key`, if present.
    pub(crate) fn get(&self, key: u64) -> Option<&'a DValue> {
        self.fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    /// The value under a required `key`.
    pub(crate) fn need(&self, key: u64, what: &'static str) -> Res<&'a DValue> {
        self.get(key).ok_or(BodyError::Rule(what))
    }
}

/// Decode `bytes` as one `nvstx-dcbor-v1` item under the body cap.
pub(crate) fn decode_value(bytes: &[u8]) -> Res<DValue> {
    nv_stx_dcbor::decode(bytes, MAX_BODY_CBOR).map_err(BodyError::Malformed)
}

/// Split a decoded body into its known fields (keys `1..=last`) and its critical list (§3.9.3).
// SEAM-23 INV-CON-41: an unknown critical key is refused, never stripped; unlisted unknown keys are ignored.
pub(crate) fn body<'a>(v: &'a DValue, last: u64, not_a_map: &'static str) -> Res<Body<'a>> {
    let DValue::Map(entries) = v else {
        return Err(BodyError::Rule(not_a_map));
    };
    let mut fields = Vec::with_capacity(entries.len());
    let mut crit_value = None;
    for (k, val) in entries {
        let DValue::Uint(k) = k else {
            return Err(BodyError::Rule("a map key is not an unsigned integer"));
        };
        match *k {
            0 => crit_value = Some(val),
            k if k <= last => fields.push((k, val)),
            _ => {} // unlisted unknown keys are ignored; listed ones are refused below
        }
    }
    let critical = match crit_value {
        None => Vec::new(),
        Some(c) => critical_keys(c, last)?,
    };
    Ok(Body { fields, critical })
}

fn critical_keys(v: &DValue, last: u64) -> Res<Vec<u64>> {
    let DValue::Array(items) = v else {
        return Err(BodyError::Rule("key 0 is not an array"));
    };
    if items.is_empty() {
        return Err(BodyError::Rule("key 0 is an empty array"));
    }
    let mut out: Vec<u64> = Vec::with_capacity(items.len());
    for i in items {
        let DValue::Uint(k) = i else {
            return Err(BodyError::Rule(
                "key 0 lists a key that is not an unsigned integer",
            ));
        };
        if out.last().is_some_and(|p| p >= k) {
            return Err(BodyError::Rule("key 0 is not strictly ascending"));
        }
        out.push(*k);
    }
    // the order checks come first, so a malformed list is Rule whatever it names
    if let Some(k) = out.iter().find(|k| !(1..=last).contains(*k)) {
        return Err(BodyError::UnknownCriticalKey(*k));
    }
    Ok(out)
}

/// Encode a body: `fields` plus key `0` when `critical` is not empty. The critical list must name known keys in
/// strictly ascending order, so the encoder never writes what the decoder refuses.
pub(crate) fn encode_body(
    mut fields: Vec<(DValue, DValue)>,
    critical: &[u64],
    last: u64,
) -> Res<Vec<u8>> {
    if !critical.is_empty() {
        if critical.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(BodyError::Rule("key 0 is not strictly ascending"));
        }
        if let Some(k) = critical.iter().find(|k| !(1..=last).contains(*k)) {
            return Err(BodyError::UnknownCriticalKey(*k));
        }
        fields.push((
            DValue::Uint(0),
            DValue::Array(critical.iter().map(|k| DValue::Uint(*k)).collect()),
        ));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(fields)).map_err(BodyError::Malformed)?;
    if bytes.len() > MAX_BODY_CBOR {
        return Err(BodyError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

/// The entries of a nested map (SEAM-23 owner ruling R-C1, 7 November 2026). The caller reads its table's keys
/// (`1..=last`) with [`field`] / [`need`], so an unsigned-integer key above the table is ignored, like an unlisted
/// unknown top-level key (§3.9.3, the §5 minor-version window). Key `0` (a nested map has no critical list) and a key
/// that is not an unsigned integer are [`BodyError::UnknownKey`].
pub(crate) fn nested_map<'a>(
    v: &'a DValue,
    not_a_map: &'static str,
) -> Res<&'a [(DValue, DValue)]> {
    let DValue::Map(entries) = v else {
        return Err(BodyError::Rule(not_a_map));
    };
    // SEAM-23 INV-CON-41: only a listed critical key refuses; nested maps list none, so a key 0 there is refused
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if *n >= 1))
    {
        return Err(BodyError::UnknownKey);
    }
    Ok(entries)
}

pub(crate) fn field(entries: &[(DValue, DValue)], key: u64) -> Option<&DValue> {
    entries
        .iter()
        .find(|(k, _)| *k == DValue::Uint(key))
        .map(|(_, v)| v)
}

pub(crate) fn need<'a>(
    entries: &'a [(DValue, DValue)],
    key: u64,
    what: &'static str,
) -> Res<&'a DValue> {
    field(entries, key).ok_or(BodyError::Rule(what))
}

pub(crate) fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Res<[u8; N]> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| BodyError::Rule(what)),
        _ => Err(BodyError::Rule(what)),
    }
}

/// A 16-byte SEAM-02 ID field that is never all-zero (INV-DM-24).
pub(crate) fn id16(v: &DValue, what: &'static str) -> Res<[u8; 16]> {
    let b = fixed::<16>(v, what)?;
    if b == [0u8; 16] {
        return Err(BodyError::Rule(what));
    }
    Ok(b)
}

pub(crate) fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(BodyError::Rule(what)),
    }
}

pub(crate) fn boolean(v: &DValue, what: &'static str) -> Res<bool> {
    match v {
        DValue::Bool(b) => Ok(*b),
        _ => Err(BodyError::Rule(what)),
    }
}

pub(crate) fn text<'a>(v: &'a DValue, what: &'static str) -> Res<&'a str> {
    match v {
        DValue::Text(t) => Ok(t),
        _ => Err(BodyError::Rule(what)),
    }
}

pub(crate) fn array<'a>(v: &'a DValue, what: &'static str) -> Res<&'a [DValue]> {
    match v {
        DValue::Array(a) => Ok(a),
        _ => Err(BodyError::Rule(what)),
    }
}

pub(crate) fn u(n: u64) -> DValue {
    DValue::Uint(n)
}

pub(crate) fn bytes(b: &[u8]) -> DValue {
    DValue::Bytes(b.to_vec())
}
