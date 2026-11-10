//! The host-journal `0x8032 InstallationRecord` payload, version 1 (SEAM-19 §3.17, §3.20 registry row `0x8032`;
//! INV-DEP-62's strict rules; SEAM-19 owner ruling Q4).
//!
//! The one encoder and decoder of the record. nv-stx-agent's installation store calls [`encode`] and [`decode`] for
//! record type [`RECORD_TYPE`]; nothing else reads the bytes. The payload is an `nvstx-dcbor-v1` map with uint keys
//! (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `installation_id` | bstr, 16 bytes: a SEAM-02 `InstallationId` (kind 0x0042), never all-zero |
//! | 2 | `instance` | tstr, an entry of the closed `HOSTABLE_PROVIDERS` list ([`HostedInstance`]) |
//! | 3 | `artifact` | bstr, 32 bytes: the release's `ArtifactDigest` |
//! | 4 | `generation` | uint in 1..=[`MAX_GENERATION`] |
//! | 5 | `state` | uint, an [`InstallationState`] code: 1..5 in `payload_version` 1, exactly 6 in version 2 |
//! | 6 | `dep_code` | tstr, a registered SEAM-20 code name, present if and only if the state is `failed` |
//! | 7 | `floor` | uint ≥ 1, the revocation floor, present if and only if the state is `revoked` |
//!
//! Two choices are the narrowest fail-closed ones where the owner ruling states no rule: `generation` is bounded by
//! the helper's [`MAX_GENERATION`] (2^53 − 1, the generation `ActivateGeneration` carries) and is never 0, and `floor`
//! is present only in `revoked`. `dep_code` keeps its name but accepts any registered SEAM-20 code (an `EXT_*` package
//! refusal as well as a `DEP_*` helper refusal; SEAM-16 owner ruling on key 6): a name
//! `nv_stx_errors::registry::lookup_name` does not find is refused.
//!
//! **Version 2** (S2.2 task 5b, the installation PATCH; code first, the SEAM-19 rows in the daily docs PR): the CDDL's
//! rule "a new field or state is payload_version 2". Version 2 is version 1's map with exactly one more state, 6
//! `staged` (SEAM-16 §3.7.2 `Active → Staged` on `desired_state = disabled`; `Staged → Active` on `enabled`), and
//! carries only that state, so every record has one encoding: states 1..5 are always written and read as version 1
//! ([`InstallationRecord::payload_version`]), and a journal that never disabled an installation holds no version-2
//! frame. A version-1 frame with state 6, or a version-2 frame with any other state, is refused.
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/installation_record_ref.py`, never from
//! this codec (CT-DEP-76's method).

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::InstallationId;

use crate::helper::{HostedInstance, MAX_GENERATION};

/// The host-journal record type of this payload (SEAM-19 §3.20; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8032;
/// The payload version of states 1..5 (SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The payload version of state 6 `staged`, and only of it (module doc, "Version 2").
pub const PAYLOAD_VERSION_STAGED: u16 = 2;

/// An installation's state with its payload code. The table is append-only and no code is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstallationState {
    /// 1: §3.17 step 1, journalled before `InstallRelease`.
    Activating,
    /// 2: §3.17 step 4, after `ActivateGeneration` switched the link.
    Active,
    /// 3: an explicit failure; carries `dep_code`.
    Failed,
    /// 4: the link is removed.
    Removed,
    /// 5: revoked; carries the revocation `floor` (SEAM-17 §3.13.1).
    Revoked,
    /// 6 (payload version 2 only): disabled. SEAM-16 §3.7.2 `Staged`: the installed release and its generation are
    /// kept, not enabled; `desired_state = enabled` returns it to `active` at the same generation.
    Staged,
}

impl InstallationState {
    /// Every state, in code order.
    pub const ALL: [InstallationState; 6] = [
        InstallationState::Activating,
        InstallationState::Active,
        InstallationState::Failed,
        InstallationState::Removed,
        InstallationState::Revoked,
        InstallationState::Staged,
    ];

    /// The state's code in the payload.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            InstallationState::Activating => 1,
            InstallationState::Active => 2,
            InstallationState::Failed => 3,
            InstallationState::Removed => 4,
            InstallationState::Revoked => 5,
            InstallationState::Staged => 6,
        }
    }

    /// The state for a payload code, or `None` for a code outside the table.
    #[must_use]
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| u64::from(s.code()) == code)
    }

    /// The state's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            InstallationState::Activating => "activating",
            InstallationState::Active => "active",
            InstallationState::Failed => "failed",
            InstallationState::Removed => "removed",
            InstallationState::Revoked => "revoked",
            InstallationState::Staged => "staged",
        }
    }
}

/// The `0x8032` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationRecord {
    /// Key 1: never all-zero (SEAM-02 INV-DM-24).
    pub installation_id: InstallationId,
    /// Key 2: the hosted provider instance the installation is keyed by.
    pub instance: HostedInstance,
    /// Key 3: the release's `ArtifactDigest` bytes.
    pub artifact: [u8; 32],
    /// Key 4: in 1..=[`MAX_GENERATION`].
    pub generation: u64,
    /// Key 5.
    pub state: InstallationState,
    /// Key 6: a registered SEAM-20 code name, present if and only if `state` is [`InstallationState::Failed`].
    pub dep_code: Option<String>,
    /// Key 7: ≥ 1, present if and only if `state` is [`InstallationState::Revoked`].
    pub floor: Option<u64>,
}

/// Why a payload is refused. The journal store treats every refusal of a critical record as `ReadOnly`
/// (SEAM-19 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6), or an encoding would pass `MAX_CAP`.
    Malformed(DcborError),
    /// A top-level key other than uint 1..7.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`] and [`PAYLOAD_VERSION_STAGED`].
    UnknownPayloadVersion(u16),
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name the golden vectors use.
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
            RecordError::Malformed(e) => write!(f, "0x8032 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8032 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8032 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x8032 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_INSTALLATION_ID: u64 = 1;
const K_INSTANCE: u64 = 2;
const K_ARTIFACT: u64 = 3;
const K_GENERATION: u64 = 4;
const K_STATE: u64 = 5;
const K_DEP_CODE: u64 = 6;
const K_FLOOR: u64 = 7;
const K_LAST: u64 = K_FLOOR;

/// Decodes a `0x8032` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..7; otherwise
/// [`RecordError::Rule`] for the first rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<InstallationRecord, RecordError> {
    // SEAM-19 INV-DEP-62: an unknown payload_version is a typed refusal, before any byte is parsed
    if payload_version != PAYLOAD_VERSION && payload_version != PAYLOAD_VERSION_STAGED {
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

    let record = InstallationRecord {
        // SEAM-19 INV-DEP-62: installation_id is an InstallationId, so an all-zero one is refused (SEAM-02 INV-DM-24)
        installation_id: InstallationId::from_bytes(fixed(
            need(K_INSTALLATION_ID, "installation_id is missing")?,
            "installation_id is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("installation_id is all-zero, not an InstallationId"))?,
        instance: match need(K_INSTANCE, "instance is missing")? {
            // SEAM-19 INV-DEP-62: the instance is an entry of the compiled hostable list, never free text or a path
            DValue::Text(t) => t
                .parse::<HostedInstance>()
                .map_err(|_| RecordError::Rule("instance is not a hostable provider"))?,
            _ => return Err(RecordError::Rule("instance is not a tstr")),
        },
        artifact: fixed(
            need(K_ARTIFACT, "artifact is missing")?,
            "artifact is not a 32-byte bstr",
        )?,
        generation: uint(
            need(K_GENERATION, "generation is missing")?,
            "generation is not a uint",
        )?,
        state: InstallationState::from_code(uint(
            need(K_STATE, "state is missing")?,
            "state is not a uint",
        )?)
        .ok_or(RecordError::Rule("state is not a code of the state table"))?,
        dep_code: match field(K_DEP_CODE) {
            None => None,
            Some(DValue::Text(t)) => Some(t.clone()),
            Some(_) => return Err(RecordError::Rule("dep_code is not a tstr")),
        },
        floor: match field(K_FLOOR) {
            None => None,
            Some(v) => Some(uint(v, "floor is not a uint")?),
        },
    };
    record.validate()?;
    // SEAM-19 INV-DEP-62: one encoding per record: state 6 only in version 2, and version 2 only for state 6
    if record.payload_version() != payload_version {
        return Err(RecordError::Rule(
            "state 6 (staged) is payload_version 2, and every other state payload_version 1",
        ));
    }
    Ok(record)
}

/// Encodes a record as the bytes of its [`InstallationRecord::payload_version`] (the frame's `payload_version`).
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a payload rule, so the codec never writes a payload [`decode`]
/// refuses (INV-DEP-62); [`RecordError::Malformed`] when the bytes would pass `MAX_CAP`.
pub fn encode(record: &InstallationRecord) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses every record decode would refuse
    record.validate()?;
    let mut map = vec![
        (
            DValue::Uint(K_INSTALLATION_ID),
            DValue::Bytes(record.installation_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_INSTANCE),
            DValue::Text(record.instance.as_str().to_owned()),
        ),
        (
            DValue::Uint(K_ARTIFACT),
            DValue::Bytes(record.artifact.to_vec()),
        ),
        (DValue::Uint(K_GENERATION), DValue::Uint(record.generation)),
        (
            DValue::Uint(K_STATE),
            DValue::Uint(u64::from(record.state.code())),
        ),
    ];
    if let Some(code) = &record.dep_code {
        map.push((DValue::Uint(K_DEP_CODE), DValue::Text(code.clone())));
    }
    if let Some(floor) = record.floor {
        map.push((DValue::Uint(K_FLOOR), DValue::Uint(floor)));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // SEAM-19 INV-DEP-62: decode caps at MAX_CAP (the journal's payload_len bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

impl InstallationRecord {
    /// The frame `payload_version` this record is written and read under: [`PAYLOAD_VERSION_STAGED`] for
    /// [`InstallationState::Staged`], [`PAYLOAD_VERSION`] for every other state (module doc, "Version 2").
    #[must_use]
    pub fn payload_version(&self) -> u16 {
        if self.state == InstallationState::Staged {
            PAYLOAD_VERSION_STAGED
        } else {
            PAYLOAD_VERSION
        }
    }

    /// The rules the types cannot hold: the generation range, `dep_code` presence and registration, and `floor`
    /// presence and range.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        // SEAM-19 INV-DEP-62: generation is in 1..=2^53-1, the helper's ActivateGeneration bound (narrowest choice)
        if !(1..=MAX_GENERATION).contains(&self.generation) {
            return Err(RecordError::Rule("generation is not in 1..2^53-1"));
        }
        // SEAM-19 INV-DEP-62: dep_code is present iff the state is failed, and names a registered SEAM-20 code
        match (&self.dep_code, self.state == InstallationState::Failed) {
            (None, true) => return Err(RecordError::Rule("a failed state needs a dep_code")),
            (Some(_), false) => {
                return Err(RecordError::Rule(
                    "dep_code is present in a state that is not failed",
                ));
            }
            (Some(code), true) if nv_stx_errors::registry::lookup_name(code).is_none() => {
                return Err(RecordError::Rule(
                    "dep_code is not a registered SEAM-20 code",
                ));
            }
            _ => {}
        }
        // SEAM-19 INV-DEP-62: floor is present iff the state is revoked (narrowest choice), and is >= 1
        match (self.floor, self.state == InstallationState::Revoked) {
            (None, true) => Err(RecordError::Rule("a revoked state needs a floor")),
            (Some(_), false) => Err(RecordError::Rule(
                "floor is present in a state that is not revoked",
            )),
            (Some(0), true) => Err(RecordError::Rule("floor is 0")),
            _ => Ok(()),
        }
    }
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], RecordError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| RecordError::Rule(what)),
        _ => Err(RecordError::Rule(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Result<u64, RecordError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(RecordError::Rule(what)),
    }
}
