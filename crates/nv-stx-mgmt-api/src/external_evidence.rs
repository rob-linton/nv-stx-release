//! The `0x0043` ExternalEvidence host-journal payload (S2.12, WP-D1-12 task 5; per SEAM-17 §3.18.7 and its §3.13.1
//! row `ExternalEvidence`, payload owner MGT / TEL; SEAM-19 §3.20 registry row `0x0043`, not critical).
//!
//! Pure: no I/O. The payload is one `nvstx-dcbor-v1` map (SEAM-02 §3.16b) whose rule is `external-evidence-v1` in
//! `schemas/records/mgmt/host-journal-mgt.v1.cddl`: the bounded body of one SSH/OS evidence item imported through
//! `POST /local/v1/audit/external-evidence` after a core outage, and the `AuditEventId` of the
//! `dev.os_action.reconciled` event that carries the body's SHA-256. The record and its event are one batch, the record
//! first; the event is the authoritative record (SEAM-17 §3.13.1), and the record is kept as long as the event (the
//! store's compaction never folds a `0x0043`: it is not in its fold allowlist).
//!
//! The vectors in this module's tests are laid by hand from the CDDL (CBOR heads written out byte by byte), never
//! produced by this codec.

use core::fmt;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_telemetry::audit::MAX_EVIDENCE_BYTES;
use nv_stx_types::id::AuditEventId;

/// The host-journal record type of an ExternalEvidence record (SEAM-19 §3.20 registry).
pub const RECORD_TYPE: u16 = 0x0043;
/// The only payload version this codec reads or writes; a new field is payload_version 2.
pub const PAYLOAD_VERSION: u16 = 1;

const K_BODY: u64 = 1;
const K_AUDIT_EVENT: u64 = 2;

/// One `0x0043` record.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalEvidenceRecord {
    /// Key 1: the evidence body, 1..=[`MAX_EVIDENCE_BYTES`] bytes of UTF-8 (the bytes the event's SHA-256 is over).
    pub body: String,
    /// Key 2: the `dev.os_action.reconciled` event in the same batch that names this body.
    pub audit_event: AuditEventId,
}

impl fmt::Debug for ExternalEvidenceRecord {
    // the body is operator evidence (command output, log lines): never in a log line, only its length
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalEvidenceRecord")
            .field("body_len", &self.body.len())
            .field("audit_event", &self.audit_event)
            .finish()
    }
}

/// Why a payload is refused. No variant carries payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalEvidenceCodecError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b).
    Malformed(DcborError),
    /// A map key other than 1 and 2.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl fmt::Display for ExternalEvidenceCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "0x0043 payload: {e}"),
            Self::UnknownKey => f.write_str("0x0043 payload: unknown key"),
            Self::UnknownPayloadVersion(v) => {
                write!(f, "0x0043 payload: unknown payload_version {v}")
            }
            Self::Rule(r) => write!(f, "0x0043 payload: {r}"),
        }
    }
}

impl std::error::Error for ExternalEvidenceCodecError {}

type Res<T> = Result<T, ExternalEvidenceCodecError>;

fn rule(what: &'static str) -> ExternalEvidenceCodecError {
    ExternalEvidenceCodecError::Rule(what)
}

fn check_body(body: &str) -> Res<()> {
    if (1..=MAX_EVIDENCE_BYTES).contains(&body.len()) {
        Ok(())
    } else {
        Err(rule("body is not 1..=16384 bytes"))
    }
}

/// Encodes a record as its `0x0043` `payload_version` 1 bytes.
///
/// # Errors
/// [`ExternalEvidenceCodecError::Rule`] for a body the decoder refuses (empty or over [`MAX_EVIDENCE_BYTES`]).
pub fn encode_external_evidence(rec: &ExternalEvidenceRecord) -> Res<Vec<u8>> {
    check_body(&rec.body)?;
    let map = vec![
        (DValue::Uint(K_BODY), DValue::Text(rec.body.clone())),
        (
            DValue::Uint(K_AUDIT_EVENT),
            DValue::Bytes(rec.audit_event.as_bytes().to_vec()),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(ExternalEvidenceCodecError::Malformed)
}

/// Decodes a `0x0043` payload of the given `payload_version`.
///
/// # Errors
/// [`ExternalEvidenceCodecError::UnknownPayloadVersion`] before any byte is read; `Malformed` when the bytes are not
/// `nvstx-dcbor-v1`; `UnknownKey` for a key other than 1 and 2; otherwise `Rule`.
pub fn decode_external_evidence(bytes: &[u8], payload_version: u16) -> Res<ExternalEvidenceRecord> {
    if payload_version != PAYLOAD_VERSION {
        return Err(ExternalEvidenceCodecError::UnknownPayloadVersion(
            payload_version,
        ));
    }
    let value =
        nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(ExternalEvidenceCodecError::Malformed)?;
    let DValue::Map(m) = value else {
        return Err(rule("the 0x0043 payload is not a map"));
    };
    // S2.12, per SEAM-17 §3.13.1 "Common rules": an unknown key is refused, never skipped
    if m.iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(K_BODY | K_AUDIT_EVENT)))
    {
        return Err(ExternalEvidenceCodecError::UnknownKey);
    }
    let field = |key| {
        m.iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let body = match field(K_BODY) {
        Some(DValue::Text(t)) => t.clone(),
        Some(_) => return Err(rule("body is not a tstr")),
        None => return Err(rule("body is missing")),
    };
    check_body(&body)?;
    let audit_event = match field(K_AUDIT_EVENT) {
        Some(DValue::Bytes(b)) => <[u8; 16]>::try_from(b.as_slice())
            .map_err(|_| rule("audit_event is not a 16-byte bstr"))?,
        Some(_) => return Err(rule("audit_event is not a 16-byte bstr")),
        None => return Err(rule("audit_event is missing")),
    };
    // S2.12, per SEAM-02 INV-DM-24: an all-zero ID is refused by its constructor
    let audit_event =
        AuditEventId::from_bytes(audit_event).map_err(|_| rule("audit_event is all-zero"))?;
    Ok(ExternalEvidenceRecord { body, audit_event })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    const EVENT: [u8; 16] = [0xA0, 0x5A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x5A];

    /// The CDDL's bytes laid by hand: `a2` (map of 2), `01` `62 6f6b` (key 1, tstr "ok"), `02` `50` + 16 bytes (key
    /// 2, bstr of 16).
    fn hand_laid() -> Vec<u8> {
        let mut b = vec![0xa2, 0x01, 0x62, b'o', b'k', 0x02, 0x50];
        b.extend_from_slice(&EVENT);
        b
    }

    /// The codec writes exactly the hand-laid bytes and reads them back.
    #[test]
    fn the_payload_matches_the_hand_laid_vector() {
        let rec = ExternalEvidenceRecord {
            body: "ok".into(),
            audit_event: AuditEventId::from_bytes(EVENT).unwrap(),
        };
        assert_eq!(encode_external_evidence(&rec).unwrap(), hand_laid());
        assert_eq!(decode_external_evidence(&hand_laid(), 1).unwrap(), rec);
        // the body at its bound: a 16,384-byte tstr head is `79 4000`
        let big = "x".repeat(MAX_EVIDENCE_BYTES);
        let bytes = encode_external_evidence(&ExternalEvidenceRecord {
            body: big.clone(),
            audit_event: rec.audit_event,
        })
        .unwrap();
        assert_eq!(&bytes[..5], &[0xa2, 0x01, 0x79, 0x40, 0x00]);
        assert_eq!(decode_external_evidence(&bytes, 1).unwrap().body, big);
        assert!(
            !format!("{rec:?}").contains("ok"),
            "Debug never shows the body"
        );
    }

    /// Every refusal: version, extra key, empty and oversized body, a bstr body, a short or all-zero event ID.
    #[test]
    fn bad_payloads_are_refused() {
        assert_eq!(
            decode_external_evidence(&hand_laid(), 2),
            Err(ExternalEvidenceCodecError::UnknownPayloadVersion(2))
        );
        // a map of 3 with key 3 = 0
        let mut extra = hand_laid();
        extra[0] = 0xa3;
        extra.extend_from_slice(&[0x03, 0x00]);
        assert_eq!(
            decode_external_evidence(&extra, 1),
            Err(ExternalEvidenceCodecError::UnknownKey)
        );
        // the empty body (`60`)
        let mut empty = vec![0xa2, 0x01, 0x60, 0x02, 0x50];
        empty.extend_from_slice(&EVENT);
        assert!(matches!(
            decode_external_evidence(&empty, 1),
            Err(ExternalEvidenceCodecError::Rule(_))
        ));
        // a bstr body (`42 6f6b`)
        let mut bstr = hand_laid();
        bstr[2] = 0x42;
        assert!(matches!(
            decode_external_evidence(&bstr, 1),
            Err(ExternalEvidenceCodecError::Rule(_))
        ));
        // a 15-byte event ID
        let mut short = vec![0xa2, 0x01, 0x62, b'o', b'k', 0x02, 0x4f];
        short.extend_from_slice(&EVENT[..15]);
        assert!(matches!(
            decode_external_evidence(&short, 1),
            Err(ExternalEvidenceCodecError::Rule(_))
        ));
        let mut zero = vec![0xa2, 0x01, 0x62, b'o', b'k', 0x02, 0x50];
        zero.extend_from_slice(&[0; 16]);
        assert_eq!(
            decode_external_evidence(&zero, 1),
            Err(ExternalEvidenceCodecError::Rule("audit_event is all-zero"))
        );
        // the encoder refuses what the decoder refuses
        let over = ExternalEvidenceRecord {
            body: "x".repeat(MAX_EVIDENCE_BYTES + 1),
            audit_event: AuditEventId::from_bytes(EVENT).unwrap(),
        };
        assert!(encode_external_evidence(&over).is_err());
    }
}
