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
//! | 5 | `state` | uint, an [`InstallationState`] code 1..5 |
//! | 6 | `dep_code` | tstr, a registered SEAM-20 code name, present if and only if the state is `failed` |
//! | 7 | `floor` | uint ≥ 1, the revocation floor, present if and only if the state is `revoked` |
//! | 8 | `desired` | `payload_version` 2 only, and there required: uint 2, desired state `disabled` |
//!
//! Two choices are the narrowest fail-closed ones where the owner ruling states no rule: `generation` is bounded by
//! the helper's [`MAX_GENERATION`] (2^53 − 1, the generation `ActivateGeneration` carries) and is never 0, and `floor`
//! is present only in `revoked`. `dep_code` keeps its name but accepts any registered SEAM-20 code (an `EXT_*` package
//! refusal as well as a `DEP_*` helper refusal; SEAM-16 owner ruling on key 6): a name
//! `nv_stx_errors::registry::lookup_name` does not find is refused.
//!
//! **Version 2** (S2.2 task 5b, the installation PATCH; code first, the SEAM-19 rows in the daily docs PR): the CDDL's
//! rule "a new field or state is payload_version 2". Key 5 `state` stays the effective state (states 1..5 only, in
//! both versions). Version 2 is version 1's map plus key 8 `desired`, the operator's desired state, and is written
//! only for desired `disabled` (code 2): desired `enabled` is key 8 absent, always version 1. So every record has one
//! encoding, and a journal that never disabled an installation holds no version-2 frame. The SEAM-19 owner pins the
//! two exact-shape rules: a version-1 frame with key 8 is [`RecordError::UnknownKey`] (as on a version-1-only reader),
//! and a version-2 frame without key 8, or with key 8 = 1 (enabled), is [`RecordError::DesiredShape`] (a second
//! encoding of a version-1 record), checked before any field rule. Key 8 with any other value but 2 is a
//! [`RecordError::Rule`] refusal. A version-1-only reader refuses a version-2 frame as [`RecordError::UnknownPayloadVersion`] before reading
//! a byte ([`decode_up_to`] with [`PAYLOAD_VERSION`]); the journal store then opens `ReadOnly`, never unclaimed.
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/installation_record_ref.py`, never from
//! this codec (CT-DEP-76's method).

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::InstallationId;

use crate::helper::{HostedInstance, MAX_GENERATION};

/// The host-journal record type of this payload (SEAM-19 §3.20; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8032;
/// The payload version of a record whose desired state is `enabled` (key 8 absent; SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The payload version of a record whose desired state is `disabled`, and only of it (module doc, "Version 2").
pub const PAYLOAD_VERSION_DESIRED: u16 = 2;

/// The operator's desired state of an installation (SEAM-17 §3.14.3 `desired_state`; key 8). The record's `state` is
/// the effective one, which follows the provider unit; this is only what was asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DesiredState {
    /// 1: enabled, the default: key 8 absent, payload version 1. Code 1 is never written.
    #[default]
    Enabled,
    /// 2: disabled: key 8 = 2, payload version 2.
    Disabled,
}

impl DesiredState {
    /// The state's code (key 8 carries only [`DesiredState::Disabled`]'s).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            DesiredState::Enabled => 1,
            DesiredState::Disabled => 2,
        }
    }

    /// The state's wire name (`enabled`, `disabled`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            DesiredState::Enabled => "enabled",
            DesiredState::Disabled => "disabled",
        }
    }
}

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
}

impl InstallationState {
    /// Every state, in code order.
    pub const ALL: [InstallationState; 5] = [
        InstallationState::Activating,
        InstallationState::Active,
        InstallationState::Failed,
        InstallationState::Removed,
        InstallationState::Revoked,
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
    /// Key 8 (payload version 2 only): the desired state; [`DesiredState::Enabled`] is key 8 absent.
    pub desired: DesiredState,
}

/// Why a payload is refused. The journal store treats every refusal of a critical record as `ReadOnly`
/// (SEAM-19 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6), or an encoding would pass `MAX_CAP`.
    Malformed(DcborError),
    /// A top-level key other than uint 1..7 (version 1) or 1..8 (version 2).
    UnknownKey,
    /// A version-2 frame without key 8, or with key 8 = 1 (enabled): the second encoding of a version-1 record,
    /// refused before any field rule (module doc, "Version 2"). A refusal like every other: the journal store treats
    /// it as it treats [`RecordError::Malformed`].
    DesiredShape,
    /// A `payload_version` the reader does not read: other than [`PAYLOAD_VERSION`] and
    /// [`PAYLOAD_VERSION_DESIRED`], or above the reader's maximum ([`decode_up_to`]).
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
            RecordError::DesiredShape => "DesiredShape",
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
            RecordError::DesiredShape => write!(
                f,
                "0x8032 payload: `desired` (key 8) is valid only in payload_version 2 with value disabled"
            ),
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
const K_DESIRED: u64 = 8;

/// Decodes a `0x8032` payload of the given `payload_version`: [`decode_up_to`] with this build's newest version,
/// [`PAYLOAD_VERSION_DESIRED`].
///
/// # Errors
/// As [`decode_up_to`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<InstallationRecord, RecordError> {
    decode_up_to(bytes, payload_version, PAYLOAD_VERSION_DESIRED)
}

/// Decodes a `0x8032` payload of the given `payload_version` as a reader of versions 1..=`max_version` does: the one
/// codec, with the version gate a build reads at. A reader of version 1 only (`max_version` [`PAYLOAD_VERSION`],
/// an older core) refuses a version-2 frame before reading a byte (module doc, "Version 2").
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside the version's table (1..7, or 1..8 in
/// version 2); [`RecordError::DesiredShape`] for a version-2 frame without key 8 or with key 8 = 1;
/// otherwise [`RecordError::Rule`] for the first rule broken.
pub fn decode_up_to(
    bytes: &[u8],
    payload_version: u16,
    max_version: u16,
) -> Result<InstallationRecord, RecordError> {
    // SEAM-19 INV-DEP-62: an unknown payload_version is a typed refusal, before any byte is parsed
    if !(PAYLOAD_VERSION..=max_version.min(PAYLOAD_VERSION_DESIRED)).contains(&payload_version) {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // SEAM-19 INV-DEP-62: a key outside the version's table is refused, never skipped
    let last = if payload_version == PAYLOAD_VERSION {
        K_FLOOR
    } else {
        K_DESIRED
    };
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=last).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    // SEAM-19 INV-DEP-62: one encoding per record (SEAM-19 owner ruling, S2.2 task 5b): desired enabled is written
    // only as version 1, so a version-2 frame without key 8, or with key 8 = 1 (enabled), is a second encoding of a
    // version-1 record, refused as DesiredShape before any field rule
    if payload_version == PAYLOAD_VERSION_DESIRED
        && matches!(field(K_DESIRED), None | Some(DValue::Uint(1)))
    {
        return Err(RecordError::DesiredShape);
    }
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
        // SEAM-19 INV-DEP-62: one encoding per record: version 2 exactly when desired is disabled (key 8 = 2); a
        // version-1 frame never reaches here with key 8 (refused above as an unknown key), nor a version-2 frame
        // without it (refused above as DesiredShape)
        desired: match field(K_DESIRED) {
            None if payload_version == PAYLOAD_VERSION => DesiredState::Enabled,
            None => return Err(RecordError::DesiredShape),
            Some(DValue::Uint(n)) if *n == u64::from(DesiredState::Disabled.code()) => {
                DesiredState::Disabled
            }
            Some(_) => {
                return Err(RecordError::Rule(
                    "desired is not 2 (disabled), the only value key 8 carries",
                ));
            }
        },
    };
    record.validate()?;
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
    if record.desired == DesiredState::Disabled {
        map.push((
            DValue::Uint(K_DESIRED),
            DValue::Uint(u64::from(DesiredState::Disabled.code())),
        ));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // SEAM-19 INV-DEP-62: decode caps at MAX_CAP (the journal's payload_len bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

impl InstallationRecord {
    /// The frame `payload_version` this record is written and read under: [`PAYLOAD_VERSION_DESIRED`] for desired
    /// [`DesiredState::Disabled`], [`PAYLOAD_VERSION`] otherwise (module doc, "Version 2").
    #[must_use]
    pub fn payload_version(&self) -> u16 {
        match self.desired {
            DesiredState::Disabled => PAYLOAD_VERSION_DESIRED,
            DesiredState::Enabled => PAYLOAD_VERSION,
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
