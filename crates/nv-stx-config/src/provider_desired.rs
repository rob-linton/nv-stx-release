//! The host-journal `0x8082 ProviderDesiredState` payload, version 1 (S1.18 slice 2b; the SEAM-19 owner's ruling
//! "2b ruling: 0x8082" of 8 November 2026; a DEP payload, critical). It is interim until `0x8032 InstallationRecord`
//! carries a provider's desired state, and its §3.20 registry row is owed to the seam owner.
//!
//! The one encoder and decoder of the record. The payload is an `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b,
//! through `nv-stx-dcbor`), decoded strictly, exactly as the `0x8041` codec (`upgrade_record`) does; the
//! `payload_version` travels in the journal frame and is the second argument of [`decode`].
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `instance` | tstr matching `^[a-z0-9][a-z0-9-]{0,31}$` ([`is_instance_name`]) |
//! | 2 | `desired` | uint, a [`Desired`] code: 1 running, 2 stopped (append-only, never 0) |
//! | 3 | `expected_release` | tstr, the release directory name `<d>`: 64 lowercase hex digits, not all zero ([`is_release_dir`]) |
//! | 4 | `generation` | uint ≥ 1 |
//! | 5 | `request_id` | bstr, 16 bytes: a SEAM-02 `OperationId`, never all-zero |
//!
//! Every key is required. An unknown key, a missing key, a wrong type, an unknown `payload_version`, a bad instance or
//! `<d>`, generation 0 and a zero `request_id` are typed refusals, and [`encode`] refuses what [`decode`] refuses. A
//! new field, code or rule is `payload_version` 2.
//!
//! [`fold`] reduces the journal's `0x8082` frames to the last valid record per instance; a generation that goes
//! backwards for an instance is a typed corruption error, never silently taken.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::OperationId;

use crate::bom::is_lower_hex_64;

/// The host-journal record type of this payload (critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8082;
/// The one payload version this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The longest instance name, in bytes.
pub const INSTANCE_MAX_BYTES: usize = 32;

/// What the agent wants the provider instance to be. The codes are append-only and never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Desired {
    /// 1
    Running,
    /// 2
    Stopped,
}

impl Desired {
    /// Every value, in code order.
    pub const ALL: [Desired; 2] = [Desired::Running, Desired::Stopped];

    /// The value's code in the payload.
    pub const fn code(self) -> u8 {
        match self {
            Desired::Running => 1,
            Desired::Stopped => 2,
        }
    }

    /// The value for a payload code, or `None` for a code outside the table.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|d| u64::from(d.code()) == code)
    }

    /// The value's name.
    pub const fn name(self) -> &'static str {
        match self {
            Desired::Running => "running",
            Desired::Stopped => "stopped",
        }
    }
}

/// The `0x8082` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderDesiredState {
    /// Key 1: the provider instance name ([`is_instance_name`]).
    pub instance: String,
    /// Key 2.
    pub desired: Desired,
    /// Key 3: the release directory name `<d>` ([`is_release_dir`]).
    pub expected_release: String,
    /// Key 4: the per-instance generation, from 1.
    pub generation: NonZeroU64,
    /// Key 5: never all-zero (SEAM-02 INV-DM-24).
    pub request_id: OperationId,
}

/// Why a payload is refused. A refused critical record makes the journal store `ReadOnly` (SEAM-19 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..5.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A field rule is broken; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name of the refusal.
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
            RecordError::Malformed(e) => write!(f, "0x8082 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8082 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8082 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x8082 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_INSTANCE: u64 = 1;
const K_DESIRED: u64 = 2;
const K_RELEASE: u64 = 3;
const K_GENERATION: u64 = 4;
const K_REQUEST_ID: u64 = 5;
const K_LAST: u64 = K_REQUEST_ID;

/// Whether `name` is a provider instance name: `^[a-z0-9][a-z0-9-]{0,31}$` (1 to 32 bytes, a lowercase letter or
/// digit first, then lowercase letters, digits and `-`).
#[must_use]
pub fn is_instance_name(name: &str) -> bool {
    let b = name.as_bytes();
    let lower_alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    match b.split_first() {
        Some((first, rest)) => {
            b.len() <= INSTANCE_MAX_BYTES
                && lower_alnum(first)
                && rest.iter().all(|c| lower_alnum(c) || *c == b'-')
        }
        None => false,
    }
}

/// Whether `d` is a release directory name `<d>`: 64 lowercase hex digits, not all zero.
#[must_use]
pub fn is_release_dir(d: &str) -> bool {
    is_lower_hex_64(d) && d.bytes().any(|c| c != b'0')
}

/// Decodes a `0x8082` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..5; otherwise
/// [`RecordError::Rule`] for the first rule broken (a missing key, a wrong type or a bad value).
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<ProviderDesiredState, RecordError> {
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

    let record = ProviderDesiredState {
        instance: text(
            need(K_INSTANCE, "instance is missing")?,
            "instance is not a tstr",
        )?,
        desired: match need(K_DESIRED, "desired is missing")? {
            DValue::Uint(n) => Desired::from_code(*n).ok_or(RecordError::Rule(
                "desired is not 1 (running) or 2 (stopped)",
            ))?,
            _ => return Err(RecordError::Rule("desired is not a uint")),
        },
        expected_release: text(
            need(K_RELEASE, "expected_release is missing")?,
            "expected_release is not a tstr",
        )?,
        generation: match need(K_GENERATION, "generation is missing")? {
            DValue::Uint(n) => NonZeroU64::new(*n).ok_or(RecordError::Rule("generation is 0"))?,
            _ => return Err(RecordError::Rule("generation is not a uint")),
        },
        // SEAM-02 INV-DM-24: request_id is an OperationId, so an all-zero one is refused
        request_id: OperationId::from_bytes(request_id_bytes(need(
            K_REQUEST_ID,
            "request_id is missing",
        )?)?)
        .map_err(|_| RecordError::Rule("request_id is all-zero, not an OperationId"))?,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a field rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &ProviderDesiredState) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses every record decode would refuse
    record.validate()?;
    let map = vec![
        (
            DValue::Uint(K_INSTANCE),
            DValue::Text(record.instance.clone()),
        ),
        (
            DValue::Uint(K_DESIRED),
            DValue::Uint(u64::from(record.desired.code())),
        ),
        (
            DValue::Uint(K_RELEASE),
            DValue::Text(record.expected_release.clone()),
        ),
        (
            DValue::Uint(K_GENERATION),
            DValue::Uint(record.generation.get()),
        ),
        (
            DValue::Uint(K_REQUEST_ID),
            DValue::Bytes(record.request_id.as_bytes().to_vec()),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

impl ProviderDesiredState {
    /// The rules the types cannot hold: the instance name and the release directory name.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        if !is_instance_name(&self.instance) {
            return Err(RecordError::Rule(
                "instance does not match ^[a-z0-9][a-z0-9-]{0,31}$",
            ));
        }
        if !is_release_dir(&self.expected_release) {
            return Err(RecordError::Rule(
                "expected_release is not 64 lowercase hex digits, or is all zero",
            ));
        }
        Ok(())
    }
}

fn text(v: &DValue, what: &'static str) -> Result<String, RecordError> {
    match v {
        DValue::Text(t) => Ok(t.clone()),
        _ => Err(RecordError::Rule(what)),
    }
}

fn request_id_bytes(v: &DValue) -> Result<[u8; 16], RecordError> {
    const BAD: RecordError = RecordError::Rule("request_id is not a 16-byte bstr");
    match v {
        DValue::Bytes(b) => <[u8; 16]>::try_from(b.as_slice()).map_err(|_| BAD),
        _ => Err(BAD),
    }
}

/// One committed host-journal frame as the journal reader yields it, after its CRC and batch checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The frame's record type.
    pub record_type: u16,
    /// The frame's payload version.
    pub payload_version: u16,
    /// The payload bytes.
    pub payload: &'a [u8],
}

/// Why the `0x8082` frames cannot be folded. The agent treats it as corrupt desired state, never as "no desired state".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// The `index`-th frame of the input is a `0x8082` frame whose payload is refused.
    Record {
        /// The frame's position in the input.
        index: usize,
        /// The refusal.
        error: RecordError,
    },
    /// An instance's generation went backwards.
    GenerationBackwards {
        /// The instance.
        instance: String,
        /// The generation folded so far.
        last: u64,
        /// The lower generation of the later frame.
        got: u64,
    },
    /// An instance's generation repeats with a different record (an exact repeat is an idempotent replay).
    GenerationReused {
        /// The instance.
        instance: String,
        /// The repeated generation.
        generation: u64,
    },
}

impl std::fmt::Display for FoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FoldError::Record { index, error } => write!(f, "frame {index}: {error}"),
            FoldError::GenerationBackwards {
                instance,
                last,
                got,
            } => write!(
                f,
                "0x8082 fold: {instance}'s generation goes back from {last} to {got}"
            ),
            FoldError::GenerationReused {
                instance,
                generation,
            } => write!(
                f,
                "0x8082 fold: {instance}'s generation {generation} repeats with a different record"
            ),
        }
    }
}

impl std::error::Error for FoldError {}

/// Folds the journal's frames into each instance's desired state: the last valid `0x8082` record per instance wins.
/// Frames of other record types are skipped (the host journal carries every type).
///
/// # Errors
/// [`FoldError::Record`] for the first `0x8082` frame [`decode`] refuses; [`FoldError::GenerationBackwards`] when a
/// later record of an instance has a lower generation; [`FoldError::GenerationReused`] when it has the same generation
/// but differs. None is ever folded around.
pub fn fold<'a, I>(frames: I) -> Result<BTreeMap<String, ProviderDesiredState>, FoldError>
where
    I: IntoIterator<Item = Frame<'a>>,
{
    let mut out: BTreeMap<String, ProviderDesiredState> = BTreeMap::new();
    for (index, frame) in frames.into_iter().enumerate() {
        if frame.record_type != RECORD_TYPE {
            continue;
        }
        let r = decode(frame.payload, frame.payload_version)
            .map_err(|error| FoldError::Record { index, error })?;
        if let Some(prev) = out.get(&r.instance) {
            let (last, got) = (prev.generation.get(), r.generation.get());
            if got < last {
                return Err(FoldError::GenerationBackwards {
                    instance: r.instance,
                    last,
                    got,
                });
            }
            if got == last && *prev != r {
                return Err(FoldError::GenerationReused {
                    instance: r.instance,
                    generation: got,
                });
            }
        }
        out.insert(r.instance.clone(), r);
    }
    Ok(out)
}
