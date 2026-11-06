//! The host-journal `0x8050 DevelopmentModeTransition` payload, version 1 (SEAM-19 §3.21; nv-stx3's ruling of
//! 7 November 2026, code first, the seam rows in the docs PR).
//!
//! The one encoder and decoder of the record. nv-stx-agent's development-mode state machine writes it (one record per
//! persisted transition, in the batch that also carries the `0x8013` floor advance of `mode` and `development_epoch`,
//! SEAM-19 §3.21 "Floor reading of `0x8050`"), and its identity-floors fold and mode loader read it; nothing else reads
//! the bytes. The payload is an `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded
//! strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `mode` | uint, a [`NodeMode::code`], read through [`NodeMode::from_code`] unnarrowed |
//! | 2 | `development_epoch` | uint ≥ 1 |
//! | 3 | `actor_uid` | uint ≤ 2^32 − 1: the `SO_PEERCRED` uid that caused the transition |
//! | 4 | `actor_tty` | optional tstr, 1..=64 bytes of printable ASCII (0x20..=0x7e); absent when unknown |
//!
//! Every other key is refused, including the `DevelopmentModeRecord` sketch fields that are not in v1
//! (`transition_step`, `workspace`, `requalification`, the session ID): they need types no crate has, so adding one is
//! `payload_version` 2.
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/devmode_record_ref.py`, never from this
//! codec.

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::generation::DevelopmentEpoch;

use crate::devmode::NodeMode;

/// The host-journal record type of this payload (SEAM-19 §3.20 registry; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8050;
/// The one payload version this codec reads and writes (SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The longest `actor_tty`, in bytes.
pub const TTY_MAX_BYTES: usize = 64;

/// The `0x8050` payload: one persisted development-mode transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevelopmentModeRecord {
    /// Key 1: the mode the transition persisted.
    pub mode: NodeMode,
    /// Key 2: the epoch after the transition (SEAM-19 §3.21: +1 at every enable and every disable).
    pub development_epoch: DevelopmentEpoch,
    /// Key 3: the local peer's uid.
    pub actor_uid: u32,
    /// Key 4: the peer's controlling terminal, when known.
    pub actor_tty: Option<String>,
}

/// Why a payload is refused. The journal's readers treat every refusal of this critical record as damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..4.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A rule of the key table is broken; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name the golden vectors use.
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
            RecordError::Malformed(e) => write!(f, "0x8050 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8050 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8050 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x8050 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_MODE: u64 = 1;
const K_EPOCH: u64 = 2;
const K_UID: u64 = 3;
const K_TTY: u64 = 4;
const K_LAST: u64 = K_TTY;

/// Decodes a `0x8050` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..4; otherwise [`RecordError::Rule`]
/// for the first rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<DevelopmentModeRecord, RecordError> {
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
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=K_LAST).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let need = |key: u64, what: &'static str| field(key).ok_or(RecordError::Rule(what));
    // per SEAM-19 §3.21, the mode tag is read unnarrowed, so 256 never reads as 0 (Production)
    let mode = match need(K_MODE, "mode is missing")? {
        DValue::Uint(n) => {
            NodeMode::from_code(*n).ok_or(RecordError::Rule("mode is not a NodeMode code"))?
        }
        _ => return Err(RecordError::Rule("mode is not a uint")),
    };
    let development_epoch = match need(K_EPOCH, "development_epoch is missing")? {
        DValue::Uint(n) => DevelopmentEpoch::new(*n)
            .ok_or(RecordError::Rule("development_epoch is not a uint >= 1"))?,
        _ => return Err(RecordError::Rule("development_epoch is not a uint >= 1")),
    };
    let actor_uid = match need(K_UID, "actor_uid is missing")? {
        DValue::Uint(n) => u32::try_from(*n)
            .map_err(|_| RecordError::Rule("actor_uid is not a uint <= 2^32 - 1"))?,
        _ => return Err(RecordError::Rule("actor_uid is not a uint <= 2^32 - 1")),
    };
    let actor_tty = match field(K_TTY) {
        None => None,
        Some(DValue::Text(t)) => Some(t.clone()),
        Some(_) => return Err(RecordError::Rule("actor_tty is not a tstr")),
    };
    let record = DevelopmentModeRecord {
        mode,
        development_epoch,
        actor_uid,
        actor_tty,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &DevelopmentModeRecord) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses every record decode would refuse
    record.validate()?;
    let mut map = vec![
        (
            DValue::Uint(K_MODE),
            DValue::Uint(u64::from(record.mode.code())),
        ),
        (
            DValue::Uint(K_EPOCH),
            DValue::Uint(record.development_epoch.get()),
        ),
        (
            DValue::Uint(K_UID),
            DValue::Uint(u64::from(record.actor_uid)),
        ),
    ];
    if let Some(tty) = &record.actor_tty {
        map.push((DValue::Uint(K_TTY), DValue::Text(tty.clone())));
    }
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

impl DevelopmentModeRecord {
    /// The rule the types cannot hold: `actor_tty` is 1..=64 bytes of printable ASCII.
    ///
    /// # Errors
    /// [`RecordError::Rule`].
    pub fn validate(&self) -> Result<(), RecordError> {
        if let Some(tty) = &self.actor_tty
            && (tty.is_empty()
                || tty.len() > TTY_MAX_BYTES
                || !tty.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        {
            return Err(RecordError::Rule(
                "actor_tty is not 1..=64 bytes of printable ASCII",
            ));
        }
        Ok(())
    }
}
