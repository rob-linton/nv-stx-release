//! The host-journal `0x0031 UploadProgress` payload, version 1 (SEAM-19 §3.20 registry row `0x0031`; WP-D0-07 S1.7
//! PR-2a; the payload text goes to SEAM-19 §3.20 as a seam note, code first under pilot).
//!
//! The one encoder and decoder of the record. nv-stx-agent's packages store writes one record per durable change of
//! an upload session and folds them at start; nothing else reads the bytes. The payload is an `nvstx-dcbor-v1` map with
//! uint keys (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `upload_id` | bstr, 16 bytes: a SEAM-02 `PackageUploadId`, never all-zero |
//! | 2 | `owner` | bstr, 16 bytes: the reserving SEAM-02 `PrincipalId`, never all-zero |
//! | 3 | `artifact_kind` | tstr, one of the nine SEAM-02 §3.7c `ArtifactKind` text forms |
//! | 4 | `package_id` | tstr, 1..=[`MAX_TEXT_BYTES`] bytes |
//! | 5 | `release_id` | tstr, 1..=[`MAX_TEXT_BYTES`] bytes |
//! | 6 | `version` | tstr, 1..=[`MAX_TEXT_BYTES`] bytes |
//! | 7 | `expected_digest` | bstr, 32 bytes |
//! | 8 | `total_size` | uint ≥ 1 |
//! | 9 | `expires_at_ms` | uint, Unix milliseconds on the agent's wall clock |
//! | 10 | `state` | uint, a [`ProgressState`] code (1-6, append-only, never 0) |
//! | 11 | `received` | array of at most [`MAX_RANGES`] `[start, end]` uint pairs: `start < end ≤ total_size`, each `start` ≥ the previous `end` |
//! | 12 | `idempotency_key` | tstr, 1..=[`MAX_TEXT_BYTES`] bytes |
//! | 13 | `request_digest` | bstr, 32 bytes: the SHA-256 of the reservation body, so a replayed reserve is told from a conflicting one |
//!
//! Every key is required. An unknown key, a broken rule or an unknown `payload_version` is a typed refusal, and
//! [`encode`] refuses what [`decode`] refuses. The bounds keep every encodable record under the journal's 64 KiB
//! payload cap. A new field or state is `payload_version` 2.
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/upload_progress_ref.py`, never from this
//! codec.

use std::num::NonZeroU64;
use std::str::FromStr;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{PackageUploadId, PrincipalId};

/// The host-journal record type of this payload (SEAM-19 §3.20; not critical, bit 15 clear).
pub const RECORD_TYPE: u16 = 0x0031;
/// The one payload version this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The most `received` ranges a record holds.
pub const MAX_RANGES: usize = 256;
/// The longest text field, in UTF-8 bytes.
pub const MAX_TEXT_BYTES: usize = 256;

/// An upload session's state, with its payload code. The table is append-only and no code is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProgressState {
    /// 1
    Open,
    /// 2
    Completing,
    /// 3
    Verified,
    /// 4
    Failed,
    /// 5
    Aborted,
    /// 6
    Expired,
}

impl ProgressState {
    /// Every state, in code order.
    pub const ALL: [ProgressState; 6] = [
        ProgressState::Open,
        ProgressState::Completing,
        ProgressState::Verified,
        ProgressState::Failed,
        ProgressState::Aborted,
        ProgressState::Expired,
    ];

    /// The state's code in the payload.
    pub const fn code(self) -> u8 {
        match self {
            ProgressState::Open => 1,
            ProgressState::Completing => 2,
            ProgressState::Verified => 3,
            ProgressState::Failed => 4,
            ProgressState::Aborted => 5,
            ProgressState::Expired => 6,
        }
    }

    /// The state for a payload code, or `None` for a code outside the table.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| u64::from(s.code()) == code)
    }

    /// Whether the session can still take bytes or a completion: `open` and `completing`.
    pub const fn is_live(self) -> bool {
        matches!(self, ProgressState::Open | ProgressState::Completing)
    }
}

/// The `0x0031` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadProgressRecord {
    /// Key 1.
    pub upload_id: PackageUploadId,
    /// Key 2.
    pub owner: PrincipalId,
    /// Key 3.
    pub artifact_kind: ArtifactKind,
    /// Key 4: the manifest `name` the session is bound to.
    pub package_id: String,
    /// Key 5.
    pub release_id: String,
    /// Key 6.
    pub version: String,
    /// Key 7: SEAM-19 `artifact_digest` of the artifact the client will send.
    pub expected_digest: [u8; 32],
    /// Key 8.
    pub total_size: NonZeroU64,
    /// Key 9.
    pub expires_at_ms: u64,
    /// Key 10.
    pub state: ProgressState,
    /// Key 11: `(start, end)`, `end` exclusive.
    pub received: Vec<(u64, u64)>,
    /// Key 12.
    pub idempotency_key: String,
    /// Key 13.
    pub request_digest: [u8; 32],
}

/// Why a payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..13.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A rule of the module table is broken; the text names it.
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
            RecordError::Malformed(e) => write!(f, "0x0031 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x0031 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x0031 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x0031 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_UPLOAD_ID: u64 = 1;
const K_OWNER: u64 = 2;
const K_KIND: u64 = 3;
const K_PACKAGE: u64 = 4;
const K_RELEASE: u64 = 5;
const K_VERSION: u64 = 6;
const K_DIGEST: u64 = 7;
const K_TOTAL: u64 = 8;
const K_EXPIRES: u64 = 9;
const K_STATE: u64 = 10;
const K_RECEIVED: u64 = 11;
const K_KEY: u64 = 12;
const K_REQUEST: u64 = 13;
const K_LAST: u64 = K_REQUEST;

/// Whether `s` is a text field this payload can carry: 1..=[`MAX_TEXT_BYTES`] bytes.
pub fn text_ok(s: &str) -> bool {
    (1..=MAX_TEXT_BYTES).contains(&s.len())
}

/// The upload ID a payload names, read without judging the rest: the bytes are one `nvstx-dcbor-v1` map whose key 1
/// is a 16-byte, non-zero bstr. The packages store uses it to drop exactly the upload an undecodable record belongs
/// to; `None` means the record cannot be attributed to any upload.
pub fn upload_id_hint(bytes: &[u8]) -> Option<PackageUploadId> {
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).ok()?;
    match value.get(&DValue::Uint(K_UPLOAD_ID))? {
        DValue::Bytes(b) => {
            PackageUploadId::from_bytes(<[u8; 16]>::try_from(b.as_slice()).ok()?).ok()
        }
        _ => None,
    }
}

/// Decodes a `0x0031` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..13; otherwise
/// [`RecordError::Rule`] for the first rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<UploadProgressRecord, RecordError> {
    if payload_version != PAYLOAD_VERSION {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // a key outside the v1 table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=K_LAST).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let need = |key: u64, what: &'static str| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
            .ok_or(RecordError::Rule(what))
    };
    let total_size = NonZeroU64::new(uint(
        need(K_TOTAL, "total_size is missing")?,
        "total_size is not a uint",
    )?)
    .ok_or(RecordError::Rule("total_size is 0"))?;
    let record = UploadProgressRecord {
        // SEAM-02 INV-DM-24: an all-zero ID is no ID
        upload_id: PackageUploadId::from_bytes(fixed(
            need(K_UPLOAD_ID, "upload_id is missing")?,
            "upload_id is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("upload_id is all-zero, not a PackageUploadId"))?,
        // SEAM-02 INV-DM-24: an all-zero ID is no ID
        owner: PrincipalId::from_bytes(fixed(
            need(K_OWNER, "owner is missing")?,
            "owner is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("owner is all-zero, not a PrincipalId"))?,
        artifact_kind: ArtifactKind::from_str(text(
            need(K_KIND, "artifact_kind is missing")?,
            "artifact_kind is not a tstr",
        )?)
        .map_err(|_| RecordError::Rule("artifact_kind is not an ArtifactKind text form"))?,
        package_id: text(
            need(K_PACKAGE, "package_id is missing")?,
            "package_id is not a tstr",
        )?
        .to_owned(),
        release_id: text(
            need(K_RELEASE, "release_id is missing")?,
            "release_id is not a tstr",
        )?
        .to_owned(),
        version: text(
            need(K_VERSION, "version is missing")?,
            "version is not a tstr",
        )?
        .to_owned(),
        expected_digest: fixed(
            need(K_DIGEST, "expected_digest is missing")?,
            "expected_digest is not a 32-byte bstr",
        )?,
        total_size,
        expires_at_ms: uint(
            need(K_EXPIRES, "expires_at_ms is missing")?,
            "expires_at_ms is not a uint",
        )?,
        state: ProgressState::from_code(uint(
            need(K_STATE, "state is missing")?,
            "state is not a uint",
        )?)
        .ok_or(RecordError::Rule("state is not a code of the state table"))?,
        received: ranges(need(K_RECEIVED, "received is missing")?)?,
        idempotency_key: text(
            need(K_KEY, "idempotency_key is missing")?,
            "idempotency_key is not a tstr",
        )?
        .to_owned(),
        request_digest: fixed(
            need(K_REQUEST, "request_digest is missing")?,
            "request_digest is not a 32-byte bstr",
        )?,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &UploadProgressRecord) -> Result<Vec<u8>, RecordError> {
    record.validate()?;
    let t = |s: &str| DValue::Text(s.to_owned());
    let map = vec![
        (
            DValue::Uint(K_UPLOAD_ID),
            DValue::Bytes(record.upload_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_OWNER),
            DValue::Bytes(record.owner.as_bytes().to_vec()),
        ),
        (DValue::Uint(K_KIND), t(record.artifact_kind.as_str())),
        (DValue::Uint(K_PACKAGE), t(&record.package_id)),
        (DValue::Uint(K_RELEASE), t(&record.release_id)),
        (DValue::Uint(K_VERSION), t(&record.version)),
        (
            DValue::Uint(K_DIGEST),
            DValue::Bytes(record.expected_digest.to_vec()),
        ),
        (DValue::Uint(K_TOTAL), DValue::Uint(record.total_size.get())),
        (DValue::Uint(K_EXPIRES), DValue::Uint(record.expires_at_ms)),
        (
            DValue::Uint(K_STATE),
            DValue::Uint(u64::from(record.state.code())),
        ),
        (
            DValue::Uint(K_RECEIVED),
            DValue::Array(
                record
                    .received
                    .iter()
                    .map(|(s, e)| DValue::Array(vec![DValue::Uint(*s), DValue::Uint(*e)]))
                    .collect(),
            ),
        ),
        (DValue::Uint(K_KEY), t(&record.idempotency_key)),
        (
            DValue::Uint(K_REQUEST),
            DValue::Bytes(record.request_digest.to_vec()),
        ),
    ];
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // decode caps at MAX_CAP (the journal's payload bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

impl UploadProgressRecord {
    /// The rules the types cannot hold: text lengths and the received ranges.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        for (s, what) in [
            (&self.package_id, "package_id is empty or too long"),
            (&self.release_id, "release_id is empty or too long"),
            (&self.version, "version is empty or too long"),
            (
                &self.idempotency_key,
                "idempotency_key is empty or too long",
            ),
        ] {
            if !text_ok(s) {
                return Err(RecordError::Rule(what));
            }
        }
        if self.received.len() > MAX_RANGES {
            return Err(RecordError::Rule("received holds more than 256 ranges"));
        }
        let mut floor = 0u64;
        for &(start, end) in &self.received {
            if start >= end {
                return Err(RecordError::Rule("a received range is empty or reversed"));
            }
            if start < floor {
                return Err(RecordError::Rule(
                    "received ranges are out of order or overlap",
                ));
            }
            if end > self.total_size.get() {
                return Err(RecordError::Rule("a received range ends past total_size"));
            }
            floor = end;
        }
        Ok(())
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

fn text<'a>(v: &'a DValue, what: &'static str) -> Result<&'a str, RecordError> {
    match v {
        DValue::Text(t) => Ok(t),
        _ => Err(RecordError::Rule(what)),
    }
}

fn ranges(v: &DValue) -> Result<Vec<(u64, u64)>, RecordError> {
    let DValue::Array(items) = v else {
        return Err(RecordError::Rule("received is not an array"));
    };
    if items.len() > MAX_RANGES {
        return Err(RecordError::Rule("received holds more than 256 ranges"));
    }
    items
        .iter()
        .map(|item| match item {
            DValue::Array(pair) => match pair.as_slice() {
                [DValue::Uint(s), DValue::Uint(e)] => Ok((*s, *e)),
                _ => Err(RecordError::Rule("a received range is not [start, end]")),
            },
            _ => Err(RecordError::Rule("a received range is not an array")),
        })
        .collect()
}
