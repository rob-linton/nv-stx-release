//! The host-journal record `0x8011` `TrustPolicy`, `payload_version` 1 (SEAM-19 §3.15, §3.20; S1.6 ruling S6-R22):
//! the map layer. One `nvstx-dcbor-v1` map with uint keys: 1 `policy_json` (bstr, the exact trust-policy.v1 JSON bytes,
//! at most [`MAX_POLICY_JSON`]), 2 `generation` (uint), 3 `policy_sha256` (bstr 32, the SHA-256 of key 1). Unknown
//! keys are refused. CDDL: `trust-policy-record-v1` in `schemas/records/dep/host-journal-dep.v1.cddl`.
//!
//! This crate has no trust-policy parser (nv-stx-package is not one of its edges), so the two rules that need the
//! parsed policy (key 1 parses, key 2 equals its generation) are the agent's (`mgmt::trust_record`), which composes
//! this codec with `TrustPolicy::from_json`.

use aws_lc_rs::digest;
use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};

/// The `0x8011` record type (SEAM-19 §3.20 registry).
pub const RECORD_TYPE: u16 = 0x8011;
/// The only `payload_version` this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The ceiling on key 1: 61,440 bytes (60 KiB; S6-R22 as amended 8 November 2026). It sits below the host journal's
/// largest frame payload and the D1 decode cap (both 65,536 bytes), so the whole record (key 1 plus the map head, key
/// 2 and key 3) always fits one journal frame. A payload over 64 KiB is refused by D1 as `Malformed` before any key is
/// read; a key 1 over this bound in a smaller payload is refused as `TooLarge`.
pub const MAX_POLICY_JSON: usize = 61_440;

const K_JSON: u64 = 1;
const K_GENERATION: u64 = 2;
const K_SHA256: u64 = 3;

/// A `0x8011` payload's fields; key 3 is derived, never held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRecord {
    /// Key 1: the policy's exact JSON bytes.
    pub policy_json: Vec<u8>,
    /// Key 2: the policy's generation.
    pub generation: u64,
}

/// Why a `0x8011` payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6), D1's 64 KiB cap included.
    Malformed(DcborError),
    /// A top-level key other than uint 1..3.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// Key 1 is longer than [`MAX_POLICY_JSON`].
    TooLarge,
    /// Key 3 is not the SHA-256 of key 1.
    Digest,
    /// A missing key or a value of the wrong type; the text names it.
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
            RecordError::Malformed(e) => write!(f, "0x8011 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8011 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8011 payload: unknown payload_version {v}")
            }
            RecordError::TooLarge => write!(f, "0x8011 payload: policy_json over 61,440 bytes"),
            RecordError::Digest => {
                write!(
                    f,
                    "0x8011 payload: policy_sha256 is not the SHA-256 of policy_json"
                )
            }
            RecordError::Rule(r) => write!(f, "0x8011 payload: {r}"),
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
/// [`RecordError::TooLarge`] for a key 1 over [`MAX_POLICY_JSON`]; [`RecordError::Malformed`] if the encoder refuses.
pub fn encode(record: &TrustRecord) -> Result<Vec<u8>, RecordError> {
    if record.policy_json.len() > MAX_POLICY_JSON {
        return Err(RecordError::TooLarge);
    }
    let map = vec![
        (
            DValue::Uint(K_JSON),
            DValue::Bytes(record.policy_json.clone()),
        ),
        (DValue::Uint(K_GENERATION), DValue::Uint(record.generation)),
        (
            DValue::Uint(K_SHA256),
            DValue::Bytes(sha256(&record.policy_json)),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

/// Decodes a `0x8011` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for a key outside 1..3; [`RecordError::Rule`] for a missing key or a
/// mistyped value; [`RecordError::TooLarge`]; [`RecordError::Digest`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<TrustRecord, RecordError> {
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
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_JSON..=K_SHA256).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let Some(DValue::Bytes(json)) = field(K_JSON) else {
        return Err(RecordError::Rule("policy_json is missing or not a bstr"));
    };
    let Some(DValue::Uint(generation)) = field(K_GENERATION) else {
        return Err(RecordError::Rule("generation is missing or not a uint"));
    };
    let Some(DValue::Bytes(sha)) = field(K_SHA256) else {
        return Err(RecordError::Rule("policy_sha256 is missing or not a bstr"));
    };
    if sha.len() != 32 {
        return Err(RecordError::Rule("policy_sha256 is not 32 bytes"));
    }
    if json.len() > MAX_POLICY_JSON {
        return Err(RecordError::TooLarge);
    }
    // S6-R22: a key 3 that disagrees with key 1 is a corrupt record
    if *sha != sha256(json) {
        return Err(RecordError::Digest);
    }
    Ok(TrustRecord {
        policy_json: json.clone(),
        generation: *generation,
    })
}

/// What a `0x8011` payload [`decode`] refuses may still say (S1.6 S6-R27 C1): key 2 as a uint, with key 1 when it is
/// a bstr, from bytes that are one `nvstx-dcbor-v1` map at `payload_version` 1. `None` when the generation cannot be
/// read. Never a policy: the caller only learns a generation that a reprovision must exceed.
#[must_use]
pub fn salvage(bytes: &[u8], payload_version: u16) -> Option<(u64, Option<Vec<u8>>)> {
    if payload_version != PAYLOAD_VERSION {
        return None;
    }
    let Ok(DValue::Map(entries)) = nv_stx_dcbor::decode(bytes, MAX_CAP) else {
        return None;
    };
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let Some(DValue::Uint(generation)) = field(K_GENERATION) else {
        return None;
    };
    let json = match field(K_JSON) {
        Some(DValue::Bytes(j)) => Some(j.clone()),
        _ => None,
    };
    Some((*generation, json))
}
