//! The host-journal record `0x80B0` `ObservabilityConfig`, `payload_version` 1 (SEAM-19 §3.20 register, number
//! assigned by nv-stx for S4.22 S1; payload owner SEAM-18 §3.29): the map layer. One `nvstx-dcbor-v1` map with uint
//! keys: 1 `document` (bstr, the exact `nv-stx.telemetry-sinks.v1` JSON bytes, at most [`MAX_DOCUMENT`]), 2
//! `generation` (uint, at least 1), 3 `document_sha256` (bstr 32, the SHA-256 of key 1). Unknown keys are refused.
//!
//! The node holds one export-sink configuration, so every `0x80B0` frame has the same key and the journal folds to the
//! last frame. This crate has no sink-document checker (`nv-stx-telemetry` is not one of its edges), so the rule that
//! key 1 is a valid document for the system scope is the agent's (`mgmt::observability`), which composes this codec
//! with `nv_stx_telemetry::export::sink::SinkSet::configure`, as the `0x8011` record composes
//! [`crate::trust_record`] with the trust-policy parser. Golden vectors:
//! `schemas/formats/fixtures/host-journal/observability-config-record.v1.vectors.txt`, from
//! `tools/fixture-ref/tel_observability_record_ref.py`.

use aws_lc_rs::digest;
use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};

/// The `0x80B0` record type (SEAM-19 §3.20 register; the critical bit is set: an agent that does not know it opens
/// the journal read-only).
pub const RECORD_TYPE: u16 = 0x80B0;
/// The only `payload_version` this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The ceiling on key 1: 61,440 bytes, as the `0x8011` record's key 1 ([`crate::trust_record::MAX_POLICY_JSON`]),
/// so the whole record always fits one 65,536-byte host-journal frame. `PUT /v1/system/observability/config` takes no
/// larger body.
pub const MAX_DOCUMENT: usize = 61_440;

const K_DOCUMENT: u64 = 1;
const K_GENERATION: u64 = 2;
const K_SHA256: u64 = 3;

/// A `0x80B0` payload's fields; key 3 is derived, never held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservabilityRecord {
    /// Key 1: the document's exact JSON bytes.
    pub document: Vec<u8>,
    /// Key 2: the configuration's generation, at least 1.
    pub generation: u64,
}

/// Why a `0x80B0` payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6), D1's 64 KiB cap included.
    Malformed(DcborError),
    /// A top-level key other than uint 1..3.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// Key 1 is longer than [`MAX_DOCUMENT`].
    TooLarge,
    /// Key 3 is not the SHA-256 of key 1.
    Digest,
    /// A missing key, a value of the wrong type or a generation of 0; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            RecordError::Malformed(_) => "Malformed",
            RecordError::UnknownKey => "UnknownKey",
            RecordError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            RecordError::TooLarge => "TooLarge",
            RecordError::Digest => "Digest",
            RecordError::Rule(_) => "Rule",
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x80B0 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x80B0 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x80B0 payload: unknown payload_version {v}")
            }
            RecordError::TooLarge => write!(f, "0x80B0 payload: document over 61,440 bytes"),
            RecordError::Digest => write!(
                f,
                "0x80B0 payload: document_sha256 is not the SHA-256 of document"
            ),
            RecordError::Rule(r) => write!(f, "0x80B0 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

fn sha256(b: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, b).as_ref().to_vec()
}

/// Encodes `record`, with key 3 computed from key 1.
///
/// # Errors
/// [`RecordError::TooLarge`] for a key 1 over [`MAX_DOCUMENT`]; [`RecordError::Rule`] for a generation of 0;
/// [`RecordError::Malformed`] if the encoder refuses.
pub fn encode(record: &ObservabilityRecord) -> Result<Vec<u8>, RecordError> {
    if record.document.len() > MAX_DOCUMENT {
        return Err(RecordError::TooLarge);
    }
    // SEAM-19 INV-DEP-62: encode refuses what decode refuses
    if record.generation == 0 {
        return Err(RecordError::Rule("generation is 0"));
    }
    let map = vec![
        (
            DValue::Uint(K_DOCUMENT),
            DValue::Bytes(record.document.clone()),
        ),
        (DValue::Uint(K_GENERATION), DValue::Uint(record.generation)),
        (
            DValue::Uint(K_SHA256),
            DValue::Bytes(sha256(&record.document)),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

/// Decodes a `0x80B0` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for a key outside 1..3; [`RecordError::Rule`] for a missing key, a
/// mistyped value or a generation of 0; [`RecordError::TooLarge`]; [`RecordError::Digest`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<ObservabilityRecord, RecordError> {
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
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_DOCUMENT..=K_SHA256).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let Some(DValue::Bytes(document)) = field(K_DOCUMENT) else {
        return Err(RecordError::Rule("document is missing or not a bstr"));
    };
    let Some(DValue::Uint(generation)) = field(K_GENERATION) else {
        return Err(RecordError::Rule("generation is missing or not a uint"));
    };
    let Some(DValue::Bytes(sha)) = field(K_SHA256) else {
        return Err(RecordError::Rule(
            "document_sha256 is missing or not a bstr",
        ));
    };
    if sha.len() != 32 {
        return Err(RecordError::Rule("document_sha256 is not 32 bytes"));
    }
    if *generation == 0 {
        return Err(RecordError::Rule("generation is 0"));
    }
    if document.len() > MAX_DOCUMENT {
        return Err(RecordError::TooLarge);
    }
    if *sha != sha256(document) {
        return Err(RecordError::Digest);
    }
    Ok(ObservabilityRecord {
        document: document.clone(),
        generation: *generation,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The words, written out, and a round trip that pins the key order of the encoding.
    #[test]
    fn the_record_words_and_layout_are_pinned() {
        assert_eq!(RECORD_TYPE, 0x80B0);
        assert_eq!(PAYLOAD_VERSION, 1);
        assert_eq!(MAX_DOCUMENT, crate::trust_record::MAX_POLICY_JSON);
        let r = ObservabilityRecord {
            document: b"{}".to_vec(),
            generation: 3,
        };
        let b = encode(&r).unwrap();
        // map(3), 1: bstr(2) "{}", 2: 3, 3: bstr(32)
        assert_eq!(&b[..8], &[0xa3, 0x01, 0x42, b'{', b'}', 0x02, 0x03, 0x03]);
        assert_eq!(b[8], 0x58);
        assert_eq!(decode(&b, 1).unwrap(), r);
        assert_eq!(
            decode(&b, 2).unwrap_err(),
            RecordError::UnknownPayloadVersion(2)
        );
    }

    /// DENY: encode refuses what decode refuses (a generation of 0, a document over the ceiling); PRESERVE: the
    /// ceiling itself encodes.
    #[test]
    fn encode_refuses_what_decode_refuses() {
        let zero = ObservabilityRecord {
            document: b"{}".to_vec(),
            generation: 0,
        };
        assert_eq!(encode(&zero).unwrap_err().class(), "Rule");
        let big = ObservabilityRecord {
            document: vec![b' '; MAX_DOCUMENT + 1],
            generation: 1,
        };
        assert_eq!(encode(&big).unwrap_err(), RecordError::TooLarge);
        let edge = ObservabilityRecord {
            document: vec![b' '; MAX_DOCUMENT],
            generation: 1,
        };
        assert_eq!(decode(&encode(&edge).unwrap(), 1).unwrap(), edge);
    }
}
