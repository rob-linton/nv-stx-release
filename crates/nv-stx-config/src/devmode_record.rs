//! The host-journal `0x8050 DevelopmentModeTransition` payload, versions 1 and 2 (SEAM-19 §3.21; nv-stx3's rulings of
//! 7 November 2026 (v1) and 14 November 2026 (v2), code first, the seam rows in the docs PR).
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
//! | 5 | `requalification` | v2 only, and required there: the map below |
//!
//! Key 5, `requalification` (the record of the one `ProductionIneligible → Production` step, SEAM-19 §3.21):
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 5.1 | `dev_artifacts_removed` | `true` |
//! | 5.2 | `verified_core_restored` | `true` |
//! | 5.3 | `verified_providers_and_config_restored` | `true` |
//! | 5.4 | `state_sanitized_or_reprovisioned` | `true` |
//! | 5.5 | `rotated_key_epoch` | uint ≥ 1: the `key_epoch` of the `0x8013` written in the same batch |
//! | 5.6 | `fresh_admission` | map {1 `admission_id` bstr 16, 2 `issued_at_ms` uint, 3 `decision_sha256` bstr 32} |
//!
//! Every key is required and every other key, at either level, is refused. A `false` flag is refused: the record is
//! written only once requalification is complete, so a stored `false` is damage, never a pending state.
//!
//! Versions (forward-only, no downgrade shim: `0x8050` is critical, so a core that reads v1 only refuses a journal
//! holding v2 and the node stays management-only):
//! - **v1** is every transition but requalification; key 5 in a v1 payload is [`RecordError::UnknownKey`].
//! - **v2** is the requalification alone: `mode` must be `Production` and key 5 present.
//!
//! Which step a record takes (the mode before it), the batch it travels in and its `0x8013` `key_epoch` are the
//! reader's checks (nv-stx-agent's identity-floors fold); the codec sees one payload.
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/devmode_record_ref.py`, never from this
//! codec.

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::generation::{DevelopmentEpoch, KeyEpoch};

use crate::devmode::{FreshAdmission, NodeMode, Requalification};

/// The host-journal record type of this payload (SEAM-19 §3.20 registry; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8050;
/// The payload version of every transition but requalification (SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The payload version of the requalification (`ProductionIneligible → Production`) record, the only one with key 5.
pub const PAYLOAD_VERSION_REQUALIFY: u16 = 2;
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
    /// Key 5 (v2 only): the completed requalification, present exactly on the `ProductionIneligible → Production` step.
    pub requalification: Option<Requalification>,
}

/// Why a payload is refused. The journal's readers treat every refusal of this critical record as damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A key outside the payload version's table, at the top level or inside key 5.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`] and [`PAYLOAD_VERSION_REQUALIFY`].
    UnknownPayloadVersion(u16),
    /// A rule of the key tables is broken; the text names it.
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
const K_REQUALIFICATION: u64 = 5;

const RQ_ARTIFACTS: u64 = 1;
const RQ_CORE: u64 = 2;
const RQ_PROVIDERS: u64 = 3;
const RQ_STATE: u64 = 4;
const RQ_KEY_EPOCH: u64 = 5;
const RQ_ADMISSION: u64 = 6;

const AD_ID: u64 = 1;
const AD_ISSUED: u64 = 2;
const AD_SHA256: u64 = 3;

/// The entries of a map whose keys are all uint `1..=last`; any other key is [`RecordError::UnknownKey`].
fn keyed_map(
    value: &DValue,
    last: u64,
    what: &'static str,
) -> Result<Vec<(u64, DValue)>, RecordError> {
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule(what));
    };
    entries
        .iter()
        .map(|(k, v)| match k {
            DValue::Uint(n) if (1..=last).contains(n) => Ok((*n, v.clone())),
            // SEAM-19 INV-DEP-62: a key outside the table is refused, never skipped
            _ => Err(RecordError::UnknownKey),
        })
        .collect()
}

fn field(entries: &[(u64, DValue)], key: u64) -> Option<&DValue> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn need<'a>(
    entries: &'a [(u64, DValue)],
    key: u64,
    what: &'static str,
) -> Result<&'a DValue, RecordError> {
    field(entries, key).ok_or(RecordError::Rule(what))
}

fn bytes_n<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], RecordError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| RecordError::Rule(what)),
        _ => Err(RecordError::Rule(what)),
    }
}

/// Key 5's flags are stored only as `true` (module doc).
fn flag(entries: &[(u64, DValue)], key: u64) -> Result<bool, RecordError> {
    match need(entries, key, "a requalification flag is missing")? {
        DValue::Bool(true) => Ok(true),
        DValue::Bool(false) => Err(RecordError::Rule("a requalification flag is false")),
        _ => Err(RecordError::Rule("a requalification flag is not a bool")),
    }
}

fn decode_requalification(value: &DValue) -> Result<Requalification, RecordError> {
    let entries = keyed_map(value, RQ_ADMISSION, "requalification is not a map")?;
    let dev_artifacts_removed = flag(&entries, RQ_ARTIFACTS)?;
    let verified_core_restored = flag(&entries, RQ_CORE)?;
    let verified_providers_and_config_restored = flag(&entries, RQ_PROVIDERS)?;
    let state_sanitized_or_reprovisioned = flag(&entries, RQ_STATE)?;
    let rotated_key_epoch = match need(&entries, RQ_KEY_EPOCH, "rotated_key_epoch is missing")? {
        DValue::Uint(n) => {
            KeyEpoch::new(*n).ok_or(RecordError::Rule("rotated_key_epoch is not a uint >= 1"))?
        }
        _ => return Err(RecordError::Rule("rotated_key_epoch is not a uint >= 1")),
    };
    let admission = keyed_map(
        need(&entries, RQ_ADMISSION, "fresh_admission is missing")?,
        AD_SHA256,
        "fresh_admission is not a map",
    )?;
    let admission_id = bytes_n::<16>(
        need(&admission, AD_ID, "admission_id is missing")?,
        "admission_id is not a bstr of 16 bytes",
    )?;
    let issued_at_ms = match need(&admission, AD_ISSUED, "issued_at_ms is missing")? {
        DValue::Uint(n) => *n,
        _ => return Err(RecordError::Rule("issued_at_ms is not a uint")),
    };
    let decision_sha256 = bytes_n::<32>(
        need(&admission, AD_SHA256, "decision_sha256 is missing")?,
        "decision_sha256 is not a bstr of 32 bytes",
    )?;
    Ok(Requalification {
        dev_artifacts_removed,
        verified_core_restored,
        verified_providers_and_config_restored,
        state_sanitized_or_reprovisioned,
        rotated_key_epoch,
        fresh_admission: Some(FreshAdmission {
            admission_id,
            issued_at_ms,
            decision_sha256,
        }),
    })
}

/// Decodes a `0x8050` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any key outside the version's tables; otherwise
/// [`RecordError::Rule`] for the first rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<DevelopmentModeRecord, RecordError> {
    // SEAM-19 INV-DEP-62: an unknown payload_version is a typed refusal, before any byte is parsed
    let last_key = match payload_version {
        PAYLOAD_VERSION => K_TTY,
        PAYLOAD_VERSION_REQUALIFY => K_REQUALIFICATION,
        v => return Err(RecordError::UnknownPayloadVersion(v)),
    };
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let entries = keyed_map(&value, last_key, "the payload is not a map")?;
    // per SEAM-19 §3.21, the mode tag is read unnarrowed, so 256 never reads as 0 (Production)
    let mode = match need(&entries, K_MODE, "mode is missing")? {
        DValue::Uint(n) => {
            NodeMode::from_code(*n).ok_or(RecordError::Rule("mode is not a NodeMode code"))?
        }
        _ => return Err(RecordError::Rule("mode is not a uint")),
    };
    let development_epoch = match need(&entries, K_EPOCH, "development_epoch is missing")? {
        DValue::Uint(n) => DevelopmentEpoch::new(*n)
            .ok_or(RecordError::Rule("development_epoch is not a uint >= 1"))?,
        _ => return Err(RecordError::Rule("development_epoch is not a uint >= 1")),
    };
    let actor_uid = match need(&entries, K_UID, "actor_uid is missing")? {
        DValue::Uint(n) => u32::try_from(*n)
            .map_err(|_| RecordError::Rule("actor_uid is not a uint <= 2^32 - 1"))?,
        _ => return Err(RecordError::Rule("actor_uid is not a uint <= 2^32 - 1")),
    };
    let actor_tty = match field(&entries, K_TTY) {
        None => None,
        Some(DValue::Text(t)) => Some(t.clone()),
        Some(_) => return Err(RecordError::Rule("actor_tty is not a tstr")),
    };
    // per nv-stx3's v2 ruling, a v2 payload is the requalification record and carries key 5; v1 never reaches here
    // with key 5 (keyed_map refused it)
    let requalification = match field(&entries, K_REQUALIFICATION) {
        Some(v) => Some(decode_requalification(v)?),
        None if payload_version == PAYLOAD_VERSION_REQUALIFY => {
            return Err(RecordError::Rule("a v2 payload has no requalification"));
        }
        None => None,
    };
    let record = DevelopmentModeRecord {
        mode,
        development_epoch,
        actor_uid,
        actor_tty,
        requalification,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its [`DevelopmentModeRecord::payload_version`] bytes.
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
    if let Some(r) = &record.requalification {
        // validate() refused a requalification without its admission
        let a = r
            .fresh_admission
            .ok_or(RecordError::Rule("fresh_admission is missing"))?;
        let admission = vec![
            (DValue::Uint(AD_ID), DValue::Bytes(a.admission_id.to_vec())),
            (DValue::Uint(AD_ISSUED), DValue::Uint(a.issued_at_ms)),
            (
                DValue::Uint(AD_SHA256),
                DValue::Bytes(a.decision_sha256.to_vec()),
            ),
        ];
        let rq = vec![
            (
                DValue::Uint(RQ_ARTIFACTS),
                DValue::Bool(r.dev_artifacts_removed),
            ),
            (
                DValue::Uint(RQ_CORE),
                DValue::Bool(r.verified_core_restored),
            ),
            (
                DValue::Uint(RQ_PROVIDERS),
                DValue::Bool(r.verified_providers_and_config_restored),
            ),
            (
                DValue::Uint(RQ_STATE),
                DValue::Bool(r.state_sanitized_or_reprovisioned),
            ),
            (
                DValue::Uint(RQ_KEY_EPOCH),
                DValue::Uint(r.rotated_key_epoch.get()),
            ),
            (DValue::Uint(RQ_ADMISSION), DValue::Map(admission)),
        ];
        map.push((DValue::Uint(K_REQUALIFICATION), DValue::Map(rq)));
    }
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

impl DevelopmentModeRecord {
    /// The payload version this record is written as: [`PAYLOAD_VERSION_REQUALIFY`] exactly when it carries a
    /// requalification, [`PAYLOAD_VERSION`] otherwise (v1 stays the writer of every other transition).
    #[must_use]
    pub fn payload_version(&self) -> u16 {
        if self.requalification.is_some() {
            PAYLOAD_VERSION_REQUALIFY
        } else {
            PAYLOAD_VERSION
        }
    }

    /// The rules the types cannot hold: `actor_tty` is 1..=64 bytes of printable ASCII, and a requalification is
    /// complete (every flag `true`, an admission present) and only on a record whose `mode` is `Production`.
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
        if let Some(r) = &self.requalification {
            // per nv-stx3's v2 ruling, key 5 travels only on the step to Production
            if self.mode != NodeMode::Production {
                return Err(RecordError::Rule(
                    "a requalification is on a record whose mode is not production",
                ));
            }
            if !(r.dev_artifacts_removed
                && r.verified_core_restored
                && r.verified_providers_and_config_restored
                && r.state_sanitized_or_reprovisioned)
            {
                return Err(RecordError::Rule("a requalification flag is false"));
            }
            if r.fresh_admission.is_none() {
                return Err(RecordError::Rule("fresh_admission is missing"));
            }
        }
        Ok(())
    }
}
