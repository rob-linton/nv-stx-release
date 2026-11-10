//! The `JournalHeader` (`0x8001`) payload (SEAM-19 §3.20), the first record of every host-journal segment, of the
//! core updater's step journal and (0.46) of every node-spool segment.
//!
//! Format 1 is `{1: format_version, 2: node_id, 3: created_seq}`; format 2 adds `4: kind` (1 host installation
//! journal, 2 node spool, 3 core updater step journal). [`parse`] reads either strictly and [`Reader::accepts`] is
//! SEAM-19 0.46's reader table. The host journal and the updater still write format 1 and do not yet judge the header
//! by that table (owed, SEAM-19 0.46 "Writers"); the node spool writes and reads only format 2 kind 2.

/// `JournalHeader` payload format version.
const HEADER_FORMAT: u64 = 1;
/// Format 2, the one with key 4 `kind` (SEAM-19 0.46).
const HEADER_FORMAT_V2: u64 = 2;

/// The NVJ1 file family a format 2 header names (SEAM-19 0.46 key 4; append-only, 0 and every other value refused).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 1: the host installation journal.
    Host,
    /// 2: the node spool (SEAM-18 §3.8).
    Spool,
    /// 3: the core updater's step journal.
    Updater,
}

impl Kind {
    /// The wire code of key 4.
    #[must_use]
    pub fn code(self) -> u64 {
        match self {
            Kind::Host => 1,
            Kind::Spool => 2,
            Kind::Updater => 3,
        }
    }

    fn from_code(c: u64) -> Option<Self> {
        match c {
            1 => Some(Kind::Host),
            2 => Some(Kind::Spool),
            3 => Some(Kind::Updater),
            _ => None,
        }
    }
}

/// A decoded `JournalHeader` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// 1 or 2.
    pub format_version: u64,
    /// The node's ID.
    pub node_id: [u8; 16],
    /// The seq of the header frame that carries it.
    pub created_seq: u64,
    /// `None` for format 1; the family for format 2.
    pub kind: Option<Kind>,
}

/// Why a header payload was refused (the classes of `journal-header.v1.vectors.txt`, CT-DEP-87).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Not `nvstx-dcbor-v1`: a non-shortest head, keys out of order, trailing bytes, a short buffer, not a map.
    Malformed,
    /// `format_version` other than 1 and 2.
    UnknownFormat,
    /// A format 2 `kind` other than 1, 2, 3.
    UnknownKind,
    /// A key missing, extra or wrong for the format.
    KeySet,
    /// A key holds the wrong type or size.
    Type,
}

/// The three NVJ1 readers of SEAM-19 0.46's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// The host installation journal: format 1, or format 2 with kind 1.
    Host,
    /// The node spool: format 2 with kind 2 only.
    Spool,
    /// The core updater's step journal: format 1, or format 2 with kind 3.
    Updater,
}

impl Reader {
    /// Whether this reader accepts `h` (SEAM-19 0.46 "Which reader accepts which header").
    #[must_use]
    pub fn accepts(self, h: &Header) -> bool {
        match (h.format_version, h.kind) {
            (1, None) => matches!(self, Reader::Host | Reader::Updater),
            (2, Some(k)) => matches!(
                (self, k),
                (Reader::Host, Kind::Host)
                    | (Reader::Spool, Kind::Spool)
                    | (Reader::Updater, Kind::Updater)
            ),
            _ => false,
        }
    }
}

/// One CBOR data item's head: (major type, argument), refusing a non-shortest argument and indefinite lengths.
fn read_head(b: &[u8], at: &mut usize) -> Result<(u8, u64), HeaderError> {
    let first = *b.get(*at).ok_or(HeaderError::Malformed)?;
    *at = at.checked_add(1).ok_or(HeaderError::Malformed)?;
    let major = first.wrapping_shr(5);
    let info = first & 0x1f;
    let mut take = |n: usize| -> Result<u64, HeaderError> {
        let end = at.checked_add(n).ok_or(HeaderError::Malformed)?;
        let s = b.get(*at..end).ok_or(HeaderError::Malformed)?;
        *at = end;
        // at most 8 bytes, so no bit is shifted out
        Ok(s.iter()
            .fold(0u64, |acc, x| acc.wrapping_shl(8) | u64::from(*x)))
    };
    let (v, min) = match info {
        0..=23 => (u64::from(info), 0),
        24 => (take(1)?, 24),
        25 => (take(2)?, 0x100),
        26 => (take(4)?, 0x1_0000),
        27 => (take(8)?, 0x1_0000_0000),
        _ => return Err(HeaderError::Malformed),
    };
    if v < min {
        return Err(HeaderError::Malformed);
    }
    Ok((major, v))
}

/// One value of the map: a uint, a byte string's bytes, or another single-head item (a text string, a negative
/// integer, a simple value), which no key of a header holds.
enum Value<'a> {
    Uint(u64),
    Bytes(&'a [u8]),
    Other,
}

fn read_value<'a>(b: &'a [u8], at: &mut usize) -> Result<Value<'a>, HeaderError> {
    let (major, v) = read_head(b, at)?;
    match major {
        0 => Ok(Value::Uint(v)),
        2 | 3 => {
            let n = usize::try_from(v).map_err(|_| HeaderError::Malformed)?;
            let end = at.checked_add(n).ok_or(HeaderError::Malformed)?;
            let s = b.get(*at..end).ok_or(HeaderError::Malformed)?;
            *at = end;
            Ok(if major == 2 {
                Value::Bytes(s)
            } else {
                Value::Other
            })
        }
        1 | 7 => Ok(Value::Other),
        // arrays, maps and tags are never a header value; refused as not this encoding
        _ => Err(HeaderError::Malformed),
    }
}

/// Decodes a `JournalHeader` payload strictly (SEAM-19 0.46 "Bytes"): `nvstx-dcbor-v1` first (`Malformed`), then
/// the format, the key set, the kind and the types, as the reference `tools/fixture-ref/journal_header_ref.py`
/// classifies them.
///
/// # Errors
/// The [`HeaderError`] class of the refusal.
pub fn parse(b: &[u8]) -> Result<Header, HeaderError> {
    let mut at = 0usize;
    let (major, n) = read_head(b, &mut at)?;
    if major != 5 || n > 16 {
        return Err(HeaderError::Malformed);
    }
    let mut entries: Vec<(u64, Value<'_>)> = Vec::new();
    let mut last: Option<u64> = None;
    for _ in 0..n {
        let (km, key) = read_head(b, &mut at)?;
        // uint keys in ascending order, each once (deterministic encoding)
        if km != 0 || last.is_some_and(|l| key <= l) {
            return Err(HeaderError::Malformed);
        }
        last = Some(key);
        entries.push((key, read_value(b, &mut at)?));
    }
    if at != b.len() {
        return Err(HeaderError::Malformed);
    }
    let get = |k: u64| entries.iter().find(|(key, _)| *key == k).map(|(_, v)| v);
    let format = match get(1) {
        Some(Value::Uint(f)) => *f,
        Some(_) => return Err(HeaderError::Type),
        None => return Err(HeaderError::KeySet),
    };
    let want: &[u64] = match format {
        HEADER_FORMAT => &[1, 2, 3],
        HEADER_FORMAT_V2 => &[1, 2, 3, 4],
        _ => return Err(HeaderError::UnknownFormat),
    };
    if !entries.iter().map(|(k, _)| *k).eq(want.iter().copied()) {
        return Err(HeaderError::KeySet);
    }
    let node_id: [u8; 16] = match get(2) {
        Some(Value::Bytes(s)) => (*s).try_into().map_err(|_| HeaderError::Type)?,
        _ => return Err(HeaderError::Type),
    };
    let created_seq = match get(3) {
        Some(Value::Uint(s)) => *s,
        _ => return Err(HeaderError::Type),
    };
    let kind = match get(4) {
        None => None,
        Some(Value::Uint(k)) => Some(Kind::from_code(*k).ok_or(HeaderError::UnknownKind)?),
        Some(_) => return Err(HeaderError::Type),
    };
    Ok(Header {
        format_version: format,
        node_id,
        created_seq,
        kind,
    })
}

/// A format 2 `JournalHeader` payload naming `kind`: `{1: 2, 2: node_id, 3: created_seq, 4: kind}`.
// SEAM-19 OD-DEP-10: deterministic CBOR is the only body encoding of a state record.
#[must_use]
pub fn header_payload_v2(node_id: &[u8; 16], seq: u64, kind: Kind) -> Vec<u8> {
    let mut out = Vec::with_capacity(34);
    cbor_head(&mut out, 5, 4); // map(4)
    cbor_head(&mut out, 0, 1);
    cbor_head(&mut out, 0, HEADER_FORMAT_V2);
    cbor_head(&mut out, 0, 2);
    cbor_head(&mut out, 2, 16);
    out.extend_from_slice(node_id);
    cbor_head(&mut out, 0, 3);
    cbor_head(&mut out, 0, seq);
    cbor_head(&mut out, 0, 4);
    cbor_head(&mut out, 0, kind.code());
    out
}

/// CBOR (RFC 8949 §3.1) head of major type `major` with argument `v`, shortest form (deterministic, §4.2.1).
fn cbor_head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    if let Ok(b) = u8::try_from(v)
        && b < 24
    {
        out.push(m | b);
    } else if let Ok(b) = u8::try_from(v) {
        out.extend_from_slice(&[m | 24, b]);
    } else if let Ok(s) = u16::try_from(v) {
        out.push(m | 25);
        out.extend_from_slice(&s.to_be_bytes());
    } else if let Ok(w) = u32::try_from(v) {
        out.push(m | 26);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// `JournalHeader` payload: `{1: format_version, 2: node_id (16-byte bstr), 3: created_seq}`, integer keys ascending.
// SEAM-19 OD-DEP-10: deterministic CBOR is the only body encoding of a state record.
pub fn header_payload(node_id: &[u8; 16], seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    cbor_head(&mut out, 5, 3); // map(3)
    cbor_head(&mut out, 0, 1);
    cbor_head(&mut out, 0, HEADER_FORMAT);
    cbor_head(&mut out, 0, 2);
    cbor_head(&mut out, 2, 16);
    out.extend_from_slice(node_id);
    cbor_head(&mut out, 0, 3);
    cbor_head(&mut out, 0, seq);
    out
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// SEAM-19 CT-DEP-87: every line of the vectors that `tools/fixture-ref/journal_header_ref.py` wrote from the seam
    /// text (never from this codec): each well-formed header parses to its format and kind, each reader gives the
    /// table's verdict, each refusal has its class; and the spool writer's bytes equal the reference's v2 spool header.
    #[test]
    fn ct_dep_87_header_vectors_from_the_reference() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/formats/fixtures/host-journal/journal-header.v1.vectors.txt"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut headers = std::collections::HashMap::new();
        let (mut read, mut refused) = (0, 0);
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "header" => {
                    let h = parse(&unhex(f[4])).unwrap_or_else(|e| panic!("{line}: {e:?}"));
                    assert_eq!(h.format_version.to_string(), f[2], "{line}");
                    let kind = h.kind.map_or("-".to_owned(), |k| k.code().to_string());
                    assert_eq!(kind, f[3], "{line}");
                    assert_eq!(h.node_id, core::array::from_fn(|i| i as u8 + 1));
                    assert_eq!(h.created_seq, 1_000_001);
                    if f[1] == "v2-spool" {
                        assert_eq!(
                            header_payload_v2(&h.node_id, h.created_seq, Kind::Spool),
                            unhex(f[4])
                        );
                    }
                    if f[1] == "v1-legacy" {
                        assert_eq!(header_payload(&h.node_id, h.created_seq), unhex(f[4]));
                    }
                    headers.insert(f[1].to_owned(), h);
                }
                "read" => {
                    let reader = match f[2] {
                        "host" => Reader::Host,
                        "spool" => Reader::Spool,
                        "updater" => Reader::Updater,
                        r => panic!("unknown reader {r}"),
                    };
                    let want = f[3] == "accept";
                    assert_eq!(reader.accepts(&headers[f[1]]), want, "{line}");
                    read += 1;
                }
                "refuse" => {
                    let got = parse(&unhex(f[3])).expect_err(line);
                    assert_eq!(format!("{got:?}"), f[2], "{line}");
                    refused += 1;
                }
                other => panic!("unknown line kind {other}"),
            }
        }
        // the file is not vacuous: four headers, twelve verdicts, every refusal class
        assert_eq!((headers.len(), read), (4, 12));
        assert!(refused >= 14, "{refused}");
    }
}
