//! The host-journal record `0x80B1` `AuditExportCursor`, `payload_version` 1 (SEAM-19 §3.20 register, number assigned
//! by nv-stx for S4.22 S4, critical, owner TEL; payload owner SEAM-18 §3.8 "Audit acknowledgment contract"): the R2
//! cursor of one `(sink, stream)`, the last batch that sink acknowledged `Durable`.
//!
//! One `nvstx-dcbor-v1` map with uint keys: 1 `sink` (tstr, the configured sink name, 1..=63 bytes), 2 `stream_kind`
//! (uint, the SEAM-18 `StreamKind` code, 1..=255; J1 is 4), 3 `batch_seq` (uint, at least 1), 4 `batch_digest` (bstr
//! 32), 5 `last_audit_seq` (uint, at least 1), 6 `last_position` (uint, at least 1: the end of the batch's source
//! range, the J1 journal seq it scanned to), 7 `acked_unix_ms` (uint: when the host journalled the ack; display
//! only). Unknown keys are refused, never skipped.
//!
//! The fold key is `(sink, stream_kind)`, read from the decoded fields ([`AuditExportCursorRecord::key`]), never from
//! a frame's position; the journal folds to the last frame per key. The cursor only moves forward: a frame whose
//! `batch_seq` is at or below the folded one for its key is refused by the fold rule, never folded backwards
//! ([`AuditExportCursorRecord::moves_forward_from`]).

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};

/// The `0x80B1` record type (SEAM-19 §3.20 register; the critical bit is set: an agent that does not know it opens
/// the journal read-only).
pub const RECORD_TYPE: u16 = 0x80B1;
/// The only `payload_version` this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The longest sink name (the sink document's name rule, `[a-z][a-z0-9-]{0,62}`).
pub const MAX_SINK_BYTES: usize = 63;

const K_SINK: u64 = 1;
const K_STREAM_KIND: u64 = 2;
const K_BATCH_SEQ: u64 = 3;
const K_BATCH_DIGEST: u64 = 4;
const K_LAST_AUDIT_SEQ: u64 = 5;
const K_LAST_POSITION: u64 = 6;
const K_ACKED_UNIX_MS: u64 = 7;

/// A `0x80B1` payload's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditExportCursorRecord {
    /// Key 1: the R2 sink's configured name.
    pub sink: String,
    /// Key 2: the stream's `StreamKind` code.
    pub stream_kind: u8,
    /// Key 3: the last durable `batch_seq`.
    pub batch_seq: u64,
    /// Key 4: its `batch_digest`.
    pub batch_digest: [u8; 32],
    /// Key 5: its `last_audit_seq`.
    pub last_audit_seq: u64,
    /// Key 6: the end of its source range.
    pub last_position: u64,
    /// Key 7: when the host journalled the ack (Unix ms; display only).
    pub acked_unix_ms: u64,
}

impl AuditExportCursorRecord {
    /// The fold key: `(sink, stream_kind)`, from the decoded fields.
    #[must_use]
    pub fn key(&self) -> (String, u8) {
        (self.sink.clone(), self.stream_kind)
    }

    /// Whether this record may follow `folded` (the record its key folded to so far): only a strictly greater
    /// `batch_seq` moves the cursor; equal or lower never folds backwards.
    #[must_use]
    pub fn moves_forward_from(&self, folded: Option<&Self>) -> bool {
        folded.is_none_or(|f| self.batch_seq > f.batch_seq)
    }
}

/// Why a `0x80B1` payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item.
    Malformed(DcborError),
    /// A top-level key other than uint 1..7.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A missing key, a value of the wrong type or outside its bounds; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name.
    #[must_use]
    pub fn class(&self) -> &'static str {
        match self {
            RecordError::Malformed(_) => "Malformed",
            RecordError::UnknownKey => "UnknownKey",
            RecordError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            RecordError::Rule(_) => "Rule",
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x80B1 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x80B1 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x80B1 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x80B1 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

/// The field rules both directions check.
fn check(r: &AuditExportCursorRecord) -> Result<(), RecordError> {
    if r.sink.is_empty() || r.sink.len() > MAX_SINK_BYTES {
        return Err(RecordError::Rule("sink is empty or longer than 63 bytes"));
    }
    if r.stream_kind == 0 {
        return Err(RecordError::Rule("stream_kind is 0"));
    }
    if r.batch_seq == 0 {
        return Err(RecordError::Rule("batch_seq is 0"));
    }
    if r.last_audit_seq == 0 {
        return Err(RecordError::Rule("last_audit_seq is 0"));
    }
    if r.last_position == 0 {
        return Err(RecordError::Rule("last_position is 0"));
    }
    Ok(())
}

/// Encodes `record`.
///
/// # Errors
/// [`RecordError::Rule`] for a field outside its bounds (encode refuses what decode refuses); [`RecordError::Malformed`]
/// if the encoder refuses.
pub fn encode(record: &AuditExportCursorRecord) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses what decode refuses
    check(record)?;
    let map = vec![
        (DValue::Uint(K_SINK), DValue::Text(record.sink.clone())),
        (
            DValue::Uint(K_STREAM_KIND),
            DValue::Uint(u64::from(record.stream_kind)),
        ),
        (DValue::Uint(K_BATCH_SEQ), DValue::Uint(record.batch_seq)),
        (
            DValue::Uint(K_BATCH_DIGEST),
            DValue::Bytes(record.batch_digest.to_vec()),
        ),
        (
            DValue::Uint(K_LAST_AUDIT_SEQ),
            DValue::Uint(record.last_audit_seq),
        ),
        (
            DValue::Uint(K_LAST_POSITION),
            DValue::Uint(record.last_position),
        ),
        (
            DValue::Uint(K_ACKED_UNIX_MS),
            DValue::Uint(record.acked_unix_ms),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

/// Decodes a `0x80B1` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`];
/// [`RecordError::UnknownKey`] for a key outside 1..7; [`RecordError::Rule`] for a missing or mistyped key or a value
/// outside its bounds.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<AuditExportCursorRecord, RecordError> {
    // SEAM-19 INV-DEP-62: an unknown payload_version is a typed refusal, before any byte is parsed
    if payload_version != PAYLOAD_VERSION {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // SEAM-19 INV-DEP-62: a key outside the v1 table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_SINK..=K_ACKED_UNIX_MS).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let uint = |key: u64, what: &'static str| match field(key) {
        Some(DValue::Uint(n)) => Ok(*n),
        _ => Err(RecordError::Rule(what)),
    };
    let Some(DValue::Text(sink)) = field(K_SINK) else {
        return Err(RecordError::Rule("sink is missing or not a tstr"));
    };
    let stream_kind = u8::try_from(uint(K_STREAM_KIND, "stream_kind is missing or not a uint")?)
        .map_err(|_| RecordError::Rule("stream_kind is over 255"))?;
    let Some(DValue::Bytes(digest)) = field(K_BATCH_DIGEST) else {
        return Err(RecordError::Rule("batch_digest is missing or not a bstr"));
    };
    let batch_digest: [u8; 32] = digest
        .as_slice()
        .try_into()
        .map_err(|_| RecordError::Rule("batch_digest is not 32 bytes"))?;
    let r = AuditExportCursorRecord {
        sink: sink.clone(),
        stream_kind,
        batch_seq: uint(K_BATCH_SEQ, "batch_seq is missing or not a uint")?,
        batch_digest,
        last_audit_seq: uint(K_LAST_AUDIT_SEQ, "last_audit_seq is missing or not a uint")?,
        last_position: uint(K_LAST_POSITION, "last_position is missing or not a uint")?,
        acked_unix_ms: uint(K_ACKED_UNIX_MS, "acked_unix_ms is missing or not a uint")?,
    };
    check(&r)?;
    Ok(r)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn rec(seq: u64) -> AuditExportCursorRecord {
        AuditExportCursorRecord {
            sink: "siem".into(),
            stream_kind: 4,
            batch_seq: seq,
            batch_digest: [0xab; 32],
            last_audit_seq: 10,
            last_position: 42,
            acked_unix_ms: 1_762_400_000_000,
        }
    }

    /// The words and the key order of the encoding, written out by hand from the module's key table.
    #[test]
    fn the_record_words_and_layout_are_pinned() {
        assert_eq!(RECORD_TYPE, 0x80B1);
        assert_eq!(PAYLOAD_VERSION, 1);
        let b = encode(&rec(3)).unwrap();
        // map(7), 1: tstr(4) "siem", 2: 4, 3: 3, 4: bstr(32) ...
        assert_eq!(
            &b[..11],
            &[
                0xa7, 0x01, 0x64, b's', b'i', b'e', b'm', 0x02, 0x04, 0x03, 0x03
            ]
        );
        assert_eq!(&b[11..14], &[0x04, 0x58, 0x20]);
        assert_eq!(decode(&b, 1).unwrap(), rec(3));
        assert_eq!(
            decode(&b, 2).unwrap_err(),
            RecordError::UnknownPayloadVersion(2)
        );
    }

    /// DENY: an unknown key, a zero batch_seq and a short digest are refused; encode refuses what decode refuses.
    #[test]
    fn unknown_keys_and_out_of_bound_values_are_refused() {
        let mut map = vec![(DValue::Uint(8), DValue::Uint(1))];
        if let Ok(DValue::Map(m)) = nv_stx_dcbor::decode(&encode(&rec(1)).unwrap(), MAX_CAP) {
            map.extend(m);
        }
        let extra = nv_stx_dcbor::encode(&DValue::Map(map)).unwrap();
        assert_eq!(decode(&extra, 1).unwrap_err(), RecordError::UnknownKey);
        assert_eq!(encode(&rec(0)).unwrap_err().class(), "Rule");
        let mut empty = rec(1);
        empty.sink = String::new();
        assert_eq!(encode(&empty).unwrap_err().class(), "Rule");
        let short = nv_stx_dcbor::encode(&DValue::Map(vec![
            (DValue::Uint(1), DValue::Text("siem".into())),
            (DValue::Uint(2), DValue::Uint(4)),
            (DValue::Uint(3), DValue::Uint(1)),
            (DValue::Uint(4), DValue::Bytes(vec![1; 31])),
            (DValue::Uint(5), DValue::Uint(1)),
            (DValue::Uint(6), DValue::Uint(1)),
            (DValue::Uint(7), DValue::Uint(0)),
        ]))
        .unwrap();
        assert_eq!(decode(&short, 1).unwrap_err().class(), "Rule");
    }

    /// The cursor moves forward only: a lower or equal batch_seq never follows the folded record.
    #[test]
    fn the_cursor_moves_forward_only() {
        assert!(rec(1).moves_forward_from(None));
        assert!(rec(5).moves_forward_from(Some(&rec(4))));
        assert!(!rec(4).moves_forward_from(Some(&rec(4))));
        assert!(!rec(3).moves_forward_from(Some(&rec(4))));
        assert_eq!(rec(3).key(), ("siem".to_owned(), 4));
    }
}
