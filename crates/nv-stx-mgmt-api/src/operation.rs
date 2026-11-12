//! The `0x0040` OperationRecord host-journal payload (SEAM-17 operations, §3.7; S1.6 task 3 ruling S6-R13), its fold
//! (S6-R13) and the trimmed v1 wire `Operation` (S6-R14).
//!
//! Pure: no I/O. The payload is one `nvstx-dcbor-v1` map (SEAM-02 §3.16b) whose rule is `operation-record-v1` in
//! `schemas/records/mgmt/host-journal-mgt.v1.cddl`. Golden vectors come from the independent reference
//! `tools/fixture-ref/mgt_operation_ref.py` (written from the CDDL, never from this codec) and live in
//! `tests/vectors/host-journal-mgt-operation-v1.txt`.

use core::fmt;
use std::collections::BTreeMap;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{OperationId, PrincipalId};
use serde::{Deserialize, Serialize};

use crate::meta::{Link, Rfc3339Millis};

/// The host-journal record type of an OperationRecord (SEAM-19 §3.20 registry; SEAM-17 owns the payload).
pub const RECORD_TYPE: u16 = 0x0040;
/// The only payload version this codec reads or writes; a new field is payload_version 2.
pub const PAYLOAD_VERSION: u16 = 1;
/// The largest `target` in bytes.
pub const MAX_TARGET_BYTES: usize = 512;
/// The shortest `idempotency_key` in bytes.
pub const MIN_IDEMPOTENCY_KEY_BYTES: usize = 16;
/// The longest `idempotency_key` in bytes.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

/// What an operation does. Append-only code table, never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// Code 1: verification of a completed package upload (SEAM-17 §3.14.2).
    UploadComplete,
    /// Code 2: a system installation's activation, `POST /v1/system/plugin-installations` (SEAM-17 §3.14.3; S1.7
    /// PR-2, code first, the seam row in the PR body): SEAM-19 §3.17 steps 1-4 through the helper.
    PluginInstallation,
    /// Code 3: a role or provider upgrade, `/v1/system/service-upgrades` (SEAM-17 §3.12; SEAM-19 §3.19), served for
    /// `native-dependency` only (S2.2 task 7b, the SEAM-19 joint ruling of 12 November 2026): the operation is the
    /// upgrade (its ID the `upgrade_id`), and its `target` is the staged artifact it installs.
    ServiceUpgrade,
}

impl OperationKind {
    /// The payload code.
    pub const fn code(self) -> u64 {
        match self {
            OperationKind::UploadComplete => 1,
            OperationKind::PluginInstallation => 2,
            OperationKind::ServiceUpgrade => 3,
        }
    }

    /// The kind of a payload code; `None` outside the table (0 included).
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(OperationKind::UploadComplete),
            2 => Some(OperationKind::PluginInstallation),
            3 => Some(OperationKind::ServiceUpgrade),
            _ => None,
        }
    }
}

/// The state of an operation. Codes 5, 6 and 7 are terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Code 1.
    Queued,
    /// Code 2.
    Running,
    /// Code 3.
    Cancelling,
    /// Code 4: the outcome is unknown after a restart (SEAM-17 §3.7).
    AwaitingReconciliation,
    /// Code 5, terminal.
    Succeeded,
    /// Code 6, terminal; the record carries `error_detail_code`.
    Failed,
    /// Code 7, terminal.
    Cancelled,
}

impl OperationState {
    /// The payload code.
    pub const fn code(self) -> u64 {
        match self {
            OperationState::Queued => 1,
            OperationState::Running => 2,
            OperationState::Cancelling => 3,
            OperationState::AwaitingReconciliation => 4,
            OperationState::Succeeded => 5,
            OperationState::Failed => 6,
            OperationState::Cancelled => 7,
        }
    }

    /// The state of a payload code; `None` outside 1..=7.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(OperationState::Queued),
            2 => Some(OperationState::Running),
            3 => Some(OperationState::Cancelling),
            4 => Some(OperationState::AwaitingReconciliation),
            5 => Some(OperationState::Succeeded),
            6 => Some(OperationState::Failed),
            7 => Some(OperationState::Cancelled),
            _ => None,
        }
    }

    /// Succeeded, failed or cancelled: nothing may follow it.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            OperationState::Succeeded | OperationState::Failed | OperationState::Cancelled
        )
    }
}

/// How the request that started the operation arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Code 1: HTTPS on `agent.mgmt` (node authority).
    HttpNode,
    /// Code 2: HTTPS on `agent.mgmt.cluster` (cluster authority).
    HttpCluster,
    /// Code 3: a local socket (`agent.mgmt.local`, `agent.admin.local`).
    LocalSocket,
    /// Code 4: the console channel.
    ConsoleChannel,
    /// Code 5: the recovery surface.
    Recovery,
}

impl Origin {
    /// The payload code.
    pub const fn code(self) -> u64 {
        match self {
            Origin::HttpNode => 1,
            Origin::HttpCluster => 2,
            Origin::LocalSocket => 3,
            Origin::ConsoleChannel => 4,
            Origin::Recovery => 5,
        }
    }

    /// The origin of a payload code; `None` outside 1..=5.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Origin::HttpNode),
            2 => Some(Origin::HttpCluster),
            3 => Some(Origin::LocalSocket),
            4 => Some(Origin::ConsoleChannel),
            5 => Some(Origin::Recovery),
            _ => None,
        }
    }
}

/// One `0x0040` record: one state of one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRecord {
    /// Key 1.
    pub operation_id: OperationId,
    /// Key 2.
    pub kind: OperationKind,
    /// Key 3.
    pub state: OperationState,
    /// Key 4: the resource path, 1..=512 bytes.
    pub target: String,
    /// Key 5.
    pub initiated_by: PrincipalId,
    /// Key 6.
    pub origin: Origin,
    /// Key 7: 16..=128 bytes when present.
    pub idempotency_key: Option<String>,
    /// Key 8.
    pub development_epoch: DevelopmentEpoch,
    /// Key 9.
    pub accepted_unix_ms: u64,
    /// Key 10: present exactly when `state` is terminal.
    pub finished_unix_ms: Option<u64>,
    /// Key 11: present exactly when `state` is failed; a registered SEAM-20 detail code name.
    pub error_detail_code: Option<String>,
    /// Key 12: >= 1.
    pub rev: u64,
}

/// Why a payload is refused. No variant carries payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationCodecError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b).
    Malformed(DcborError),
    /// A map key outside 1..=12.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A kind outside the code table (0 included).
    UnknownKind,
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
}

impl OperationCodecError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            OperationCodecError::Malformed(_) => "Malformed",
            OperationCodecError::UnknownKey => "UnknownKey",
            OperationCodecError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            OperationCodecError::UnknownKind => "UnknownKind",
            OperationCodecError::Rule(_) => "Rule",
        }
    }
}

impl fmt::Display for OperationCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OperationCodecError::Malformed(e) => write!(f, "0x0040 payload: {e}"),
            OperationCodecError::UnknownKey => write!(f, "0x0040 payload: unknown key"),
            OperationCodecError::UnknownPayloadVersion(v) => {
                write!(f, "0x0040 payload: unknown payload_version {v}")
            }
            OperationCodecError::UnknownKind => write!(f, "0x0040 payload: unknown operation kind"),
            OperationCodecError::Rule(r) => write!(f, "0x0040 payload: {r}"),
        }
    }
}

impl std::error::Error for OperationCodecError {}

type Res<T> = Result<T, OperationCodecError>;

const K_OPERATION_ID: u64 = 1;
const K_KIND: u64 = 2;
const K_STATE: u64 = 3;
const K_TARGET: u64 = 4;
const K_INITIATED_BY: u64 = 5;
const K_ORIGIN: u64 = 6;
const K_IDEMPOTENCY_KEY: u64 = 7;
const K_DEVELOPMENT_EPOCH: u64 = 8;
const K_ACCEPTED: u64 = 9;
const K_FINISHED: u64 = 10;
const K_ERROR: u64 = 11;
const K_REV: u64 = 12;

fn field(entries: &[(DValue, DValue)], key: u64) -> Option<&DValue> {
    entries
        .iter()
        .find(|(k, _)| *k == DValue::Uint(key))
        .map(|(_, v)| v)
}

fn need<'a>(entries: &'a [(DValue, DValue)], key: u64, what: &'static str) -> Res<&'a DValue> {
    field(entries, key).ok_or(OperationCodecError::Rule(what))
}

fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(OperationCodecError::Rule(what)),
    }
}

fn text<'a>(v: &'a DValue, what: &'static str) -> Res<&'a str> {
    match v {
        DValue::Text(t) => Ok(t),
        _ => Err(OperationCodecError::Rule(what)),
    }
}

/// The rules every record obeys, checked by the decoder after parsing and by the encoder before writing, so the
/// encoder never writes what the decoder refuses.
fn check(rec: &OperationRecord) -> Res<()> {
    if rec.target.is_empty() || rec.target.len() > MAX_TARGET_BYTES {
        return Err(OperationCodecError::Rule("target is not 1..=512 bytes"));
    }
    if rec.idempotency_key.as_ref().is_some_and(|k| {
        !(MIN_IDEMPOTENCY_KEY_BYTES..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&k.len())
    }) {
        return Err(OperationCodecError::Rule(
            "idempotency_key is not 16..=128 bytes",
        ));
    }
    if rec.rev == 0 {
        return Err(OperationCodecError::Rule("rev is not a uint >= 1"));
    }
    // S6-R13: finished_unix_ms is present exactly when the state is terminal
    match (rec.state.is_terminal(), rec.finished_unix_ms.is_some()) {
        (true, false) => {
            return Err(OperationCodecError::Rule(
                "finished_unix_ms is missing on a terminal state",
            ));
        }
        (false, true) => {
            return Err(OperationCodecError::Rule(
                "finished_unix_ms is present on a non-terminal state",
            ));
        }
        _ => {}
    }
    // S6-R13: error_detail_code is present exactly when the state is failed, and is a registered SEAM-20 code
    match (rec.state == OperationState::Failed, &rec.error_detail_code) {
        (true, None) => {
            return Err(OperationCodecError::Rule(
                "error_detail_code is missing on a failed state",
            ));
        }
        (false, Some(_)) => {
            return Err(OperationCodecError::Rule(
                "error_detail_code is present on a non-failed state",
            ));
        }
        (true, Some(code)) => {
            if nv_stx_errors::registry::lookup_name(code).is_none() {
                return Err(OperationCodecError::Rule(
                    "error_detail_code is not a registered SEAM-20 code",
                ));
            }
        }
        (false, None) => {}
    }
    Ok(())
}

/// The operation a `0x0040` payload names when the whole record does not decode (S6-R18): key 1 read as a 16-byte
/// bstr from the `nvstx-dcbor-v1` map, whatever the payload version or the other keys; `None` when even that fails.
#[must_use]
pub fn operation_id_of(bytes: &[u8]) -> Option<OperationId> {
    let DValue::Map(m) = nv_stx_dcbor::decode(bytes, MAX_CAP).ok()? else {
        return None;
    };
    let (_, v) = m
        .iter()
        .find(|(k, _)| matches!(k, DValue::Uint(n) if *n == K_OPERATION_ID))?;
    let DValue::Bytes(b) = v else { return None };
    OperationId::from_bytes(<[u8; 16]>::try_from(b.as_slice()).ok()?).ok()
}

/// Decodes a `0x0040` payload of the given `payload_version`.
///
/// # Errors
/// [`OperationCodecError::UnknownPayloadVersion`] before any byte is read; [`OperationCodecError::Malformed`] when
/// the bytes are not `nvstx-dcbor-v1`; [`OperationCodecError::UnknownKey`] for a key outside 1..=12;
/// [`OperationCodecError::UnknownKind`] for a kind outside the table; otherwise [`OperationCodecError::Rule`].
pub fn decode_operation_record(bytes: &[u8], payload_version: u16) -> Res<OperationRecord> {
    if payload_version != PAYLOAD_VERSION {
        return Err(OperationCodecError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(OperationCodecError::Malformed)?;
    let DValue::Map(m) = &value else {
        return Err(OperationCodecError::Rule("the 0x0040 payload is not a map"));
    };
    // SEAM-17 INV-MGT-32: an unknown key is refused, never skipped (a new field is payload_version 2)
    if m.iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_OPERATION_ID..=K_REV).contains(n)))
    {
        return Err(OperationCodecError::UnknownKey);
    }
    let id = match need(m, K_OPERATION_ID, "operation_id is missing")? {
        DValue::Bytes(b) => <[u8; 16]>::try_from(b.as_slice())
            .map_err(|_| OperationCodecError::Rule("operation_id is not a 16-byte bstr"))?,
        _ => {
            return Err(OperationCodecError::Rule(
                "operation_id is not a 16-byte bstr",
            ));
        }
    };
    // SEAM-02 INV-DM-24: an all-zero ID is refused by its constructor
    let operation_id = OperationId::from_bytes(id)
        .map_err(|_| OperationCodecError::Rule("operation_id is all-zero"))?;
    let kind = OperationKind::from_code(uint(
        need(m, K_KIND, "kind is missing")?,
        "kind is not a uint",
    )?)
    .ok_or(OperationCodecError::UnknownKind)?;
    let state = OperationState::from_code(uint(
        need(m, K_STATE, "state is missing")?,
        "state is not a uint",
    )?)
    .ok_or(OperationCodecError::Rule("state is not 1..=7"))?;
    let target = text(
        need(m, K_TARGET, "target is missing")?,
        "target is not a tstr",
    )?
    .to_owned();
    let initiated_by = PrincipalId::parse_text(text(
        need(m, K_INITIATED_BY, "initiated_by is missing")?,
        "initiated_by is not a tstr",
    )?)
    .map_err(|_| OperationCodecError::Rule("initiated_by is not canonical PrincipalId text"))?;
    let origin = Origin::from_code(uint(
        need(m, K_ORIGIN, "origin is missing")?,
        "origin is not a uint",
    )?)
    .ok_or(OperationCodecError::Rule("origin is not 1..=5"))?;
    let idempotency_key = field(m, K_IDEMPOTENCY_KEY)
        .map(|v| text(v, "idempotency_key is not a tstr").map(str::to_owned))
        .transpose()?;
    let development_epoch = DevelopmentEpoch::new(uint(
        need(m, K_DEVELOPMENT_EPOCH, "development_epoch is missing")?,
        "development_epoch is not a uint",
    )?)
    .ok_or(OperationCodecError::Rule(
        "development_epoch is not a uint >= 1",
    ))?;
    let accepted_unix_ms = uint(
        need(m, K_ACCEPTED, "accepted_unix_ms is missing")?,
        "accepted_unix_ms is not a uint",
    )?;
    let finished_unix_ms = field(m, K_FINISHED)
        .map(|v| uint(v, "finished_unix_ms is not a uint"))
        .transpose()?;
    let error_detail_code = field(m, K_ERROR)
        .map(|v| text(v, "error_detail_code is not a tstr").map(str::to_owned))
        .transpose()?;
    let rev = uint(need(m, K_REV, "rev is missing")?, "rev is not a uint")?;
    let rec = OperationRecord {
        operation_id,
        kind,
        state,
        target,
        initiated_by,
        origin,
        idempotency_key,
        development_epoch,
        accepted_unix_ms,
        finished_unix_ms,
        error_detail_code,
        rev,
    };
    check(&rec)?;
    Ok(rec)
}

/// Encodes a record as its `0x0040` `payload_version` 1 bytes.
///
/// # Errors
/// [`OperationCodecError::Rule`] for every record the decoder refuses (lengths, rev 0, the terminal and failed
/// presence rules, an unregistered detail code).
pub fn encode_operation_record(rec: &OperationRecord) -> Res<Vec<u8>> {
    check(rec)?;
    let mut map = vec![
        (
            DValue::Uint(K_OPERATION_ID),
            DValue::Bytes(rec.operation_id.as_bytes().to_vec()),
        ),
        (DValue::Uint(K_KIND), DValue::Uint(rec.kind.code())),
        (DValue::Uint(K_STATE), DValue::Uint(rec.state.code())),
        (DValue::Uint(K_TARGET), DValue::Text(rec.target.clone())),
        (
            DValue::Uint(K_INITIATED_BY),
            DValue::Text(rec.initiated_by.to_text()),
        ),
        (DValue::Uint(K_ORIGIN), DValue::Uint(rec.origin.code())),
        (
            DValue::Uint(K_DEVELOPMENT_EPOCH),
            DValue::Uint(rec.development_epoch.get()),
        ),
        (DValue::Uint(K_ACCEPTED), DValue::Uint(rec.accepted_unix_ms)),
        (DValue::Uint(K_REV), DValue::Uint(rec.rev)),
    ];
    if let Some(k) = &rec.idempotency_key {
        map.push((DValue::Uint(K_IDEMPOTENCY_KEY), DValue::Text(k.clone())));
    }
    if let Some(f) = rec.finished_unix_ms {
        map.push((DValue::Uint(K_FINISHED), DValue::Uint(f)));
    }
    if let Some(c) = &rec.error_detail_code {
        map.push((DValue::Uint(K_ERROR), DValue::Text(c.clone())));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(OperationCodecError::Malformed)?;
    // the decoder caps at MAX_CAP, so the encoder never writes more
    if bytes.len() > MAX_CAP {
        return Err(OperationCodecError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

/// Why a record cannot follow the folded state of its operation: journal corruption, never "latest wins".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// The first record of an operation has a rev other than 1.
    FirstRevNotOne {
        /// The rev found.
        rev: u64,
    },
    /// A rev that is not the previous rev + 1.
    RevNotNext {
        /// The previous rev.
        previous: u64,
        /// The rev found.
        rev: u64,
    },
    /// A field that never changes changed; the text names it.
    ImmutableChanged(&'static str),
    /// A record follows a terminal state.
    AfterTerminal,
}

impl fmt::Display for FoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FoldError::FirstRevNotOne { rev } => {
                write!(f, "0x0040 fold: the first record has rev {rev}, not 1")
            }
            FoldError::RevNotNext { previous, rev } => {
                write!(f, "0x0040 fold: rev {rev} does not follow rev {previous}")
            }
            FoldError::ImmutableChanged(what) => write!(f, "0x0040 fold: {what} changed"),
            FoldError::AfterTerminal => write!(f, "0x0040 fold: a record follows a terminal state"),
        }
    }
}

impl std::error::Error for FoldError {}

/// The current state of every operation, folded from its `0x0040` records in journal order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperationFold {
    ops: BTreeMap<OperationId, OperationRecord>,
}

impl OperationFold {
    /// An empty fold.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies the next record. On an error the fold is unchanged.
    ///
    /// # Errors
    /// [`FoldError`] when the record breaks a fold rule (S6-R13).
    pub fn apply(&mut self, rec: OperationRecord) -> Result<(), FoldError> {
        // SEAM-17 INV-MGT-32: a record that does not follow its operation is corruption, never "latest wins"
        match self.ops.get(&rec.operation_id) {
            None => {
                if rec.rev != 1 {
                    return Err(FoldError::FirstRevNotOne { rev: rec.rev });
                }
            }
            Some(prev) => {
                if prev.state.is_terminal() {
                    return Err(FoldError::AfterTerminal);
                }
                if prev.rev.checked_add(1) != Some(rec.rev) {
                    return Err(FoldError::RevNotNext {
                        previous: prev.rev,
                        rev: rec.rev,
                    });
                }
                let immutable: [(&'static str, bool); 7] = [
                    ("kind", prev.kind == rec.kind),
                    ("target", prev.target == rec.target),
                    ("initiated_by", prev.initiated_by == rec.initiated_by),
                    ("origin", prev.origin == rec.origin),
                    (
                        "idempotency_key",
                        prev.idempotency_key == rec.idempotency_key,
                    ),
                    (
                        "development_epoch",
                        prev.development_epoch == rec.development_epoch,
                    ),
                    (
                        "accepted_unix_ms",
                        prev.accepted_unix_ms == rec.accepted_unix_ms,
                    ),
                ];
                if let Some((what, _)) = immutable.iter().find(|(_, same)| !same) {
                    return Err(FoldError::ImmutableChanged(what));
                }
            }
        }
        self.ops.insert(rec.operation_id, rec);
        Ok(())
    }

    /// The current record of one operation.
    pub fn get(&self, id: &OperationId) -> Option<&OperationRecord> {
        self.ops.get(id)
    }

    /// Every operation's current record, in ID byte order.
    pub fn records(&self) -> impl Iterator<Item = &OperationRecord> {
        self.ops.values()
    }

    /// The number of operations.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Whether no operation has been folded.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// `target` on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationTarget {
    /// The resource path.
    pub href: String,
}

/// `error` on the wire: present only on a failed operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationError {
    /// The registered SEAM-20 detail code.
    pub detail_code: String,
}

/// The wire `Operation`, trimmed v1 (S6-R14).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    /// `op_...`.
    pub id: OperationId,
    /// `upload_complete`.
    pub kind: OperationKind,
    /// snake_case state.
    pub state: OperationState,
    /// The resource the operation acts on.
    pub target: OperationTarget,
    /// Shown only to `node.admin` or the initiator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<PrincipalId>,
    /// How the request arrived.
    pub origin: Origin,
    /// Always `false` in v1.
    pub cancellable: bool,
    /// Decimal string.
    pub development_epoch: DevelopmentEpoch,
    /// RFC 3339 with milliseconds.
    pub accepted_at: Rfc3339Millis,
    /// Present on a terminal operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Rfc3339Millis>,
    /// Present on a failed operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OperationError>,
    /// Empty in v1.
    pub result_links: Vec<Link>,
}

/// `GET /v1/operations` (S6-R15): newest first, at most 100, no cursor in v1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationList {
    /// The operations the caller may see.
    pub operations: Vec<Operation>,
}

impl Operation {
    /// The wire view of a folded record. `show_initiator` is the caller's right to see `initiated_by`
    /// (`node.admin` or the initiator, S6-R14); without it the field is absent.
    ///
    /// # Errors
    /// [`OperationCodecError::Rule`] when a time cannot be written as RFC 3339.
    pub fn from_record(rec: &OperationRecord, show_initiator: bool) -> Res<Self> {
        let accepted_at = Rfc3339Millis::from_unix_millis(rec.accepted_unix_ms).ok_or(
            OperationCodecError::Rule("accepted_unix_ms is outside RFC 3339"),
        )?;
        let finished_at = rec
            .finished_unix_ms
            .map(|ms| {
                Rfc3339Millis::from_unix_millis(ms).ok_or(OperationCodecError::Rule(
                    "finished_unix_ms is outside RFC 3339",
                ))
            })
            .transpose()?;
        Ok(Operation {
            id: rec.operation_id,
            kind: rec.kind,
            state: rec.state,
            target: OperationTarget {
                href: rec.target.clone(),
            },
            initiated_by: show_initiator.then_some(rec.initiated_by),
            origin: rec.origin,
            cancellable: false,
            development_epoch: rec.development_epoch,
            accepted_at,
            finished_at,
            error: rec.error_detail_code.as_ref().map(|c| OperationError {
                detail_code: c.clone(),
            }),
            result_links: Vec::new(),
        })
    }
}
