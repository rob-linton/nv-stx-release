//! The host-journal `0x8041 CoreUpgrade` payload, version 1 (SEAM-19 §3.18.1, INV-DEP-62).
//!
//! The one encoder and decoder of the record. nv-stx-agent's journal store calls [`encode`] and [`decode`] for record
//! type [`RECORD_TYPE`]; nothing else reads the bytes. The payload is an `nvstx-dcbor-v1` map with uint keys
//! (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `upgrade_id` | bstr, 16 bytes: a SEAM-02 `OperationId`, never all-zero |
//! | 2 | `to_digest` | bstr, 32 bytes |
//! | 3 | `from_digest` | bstr, 32 bytes |
//! | 4 | `expected_core_generation` | uint |
//! | 5 | `expected_config_generation` | uint; 0 = no config applied yet (XO ruling on SEAM-17, 9 November 2026) |
//! | 6 | `expected_development_epoch` | uint ≥ 1 |
//! | 7 | `state` | uint, a [`StateCode`] |
//! | 8 | `dep_code` | tstr `DEP_[A-Z0-9_]+`, present if and only if the state is a failed one |
//! | 9 | `drain` | `{1: 1}` or `{1: 2, 2: deadline_s}` with `deadline_s` in 1..2^32−1 |
//! | 10 | `checks` | exactly six `[name_code, result, detail?]`, `name_code` = position |
//! | 11 | `loaded_digest_after_restart` | bstr, 32 bytes, per [`StateCode::loaded_digest`] |
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/core_upgrade_ref.py`, never from this
//! codec (CT-DEP-76).

use std::num::{NonZeroU32, NonZeroU64};

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::OperationId;

/// The host-journal record type of this payload (SEAM-19 §3.20; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8041;
/// The one payload version this codec reads and writes (SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The largest check `detail`, in UTF-8 bytes (SEAM-17 `PlanCheck.detail`).
pub const DETAIL_MAX_BYTES: usize = 1024;
/// The six plan checks in SEAM-17's partition order; a check's `name_code` is its 1-based position here.
pub const CHECK_NAMES: [&str; 6] = [
    "target_identity",
    "cpu_bsp_abi",
    "generations",
    "signature_policy",
    "resources",
    "drain",
];

/// The core-upgrade states with their SEAM-19 §3.18.1 codes. The table is append-only and no code is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StateCode {
    /// 1
    Planned,
    /// 2
    Started,
    /// 3
    Draining,
    /// 4, the unsafe boundary.
    Installing,
    /// 5
    Restarting,
    /// 6
    Committing,
    /// 7
    Completed,
    /// 8
    Cancelled,
    /// 9
    FailedBeforeBoundary,
    /// 10
    ActivationUncertain,
    /// 11
    FailedAfterBoundary,
    /// 12
    RevertedUncommitted,
    /// 13: settled on the loaded core `L` (key 11, required) because `from_digest`'s artifact is gone and `L` verifies
    /// as an accepted signed core (q134, XO 22 November 2026: settled by the product, no operator step).
    SupersededByLoaded,
}

/// Whether `loaded_digest_after_restart` may appear in a state (SEAM-19 §3.18.1 key 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// The field must be present.
    Required,
    /// The field may be present or absent.
    Optional,
    /// The field must be absent.
    Forbidden,
}

impl StateCode {
    /// Every state, in code order.
    pub const ALL: [StateCode; 13] = [
        StateCode::Planned,
        StateCode::Started,
        StateCode::Draining,
        StateCode::Installing,
        StateCode::Restarting,
        StateCode::Committing,
        StateCode::Completed,
        StateCode::Cancelled,
        StateCode::FailedBeforeBoundary,
        StateCode::ActivationUncertain,
        StateCode::FailedAfterBoundary,
        StateCode::RevertedUncommitted,
        StateCode::SupersededByLoaded,
    ];

    /// The state's code in the payload.
    pub const fn code(self) -> u8 {
        match self {
            StateCode::Planned => 1,
            StateCode::Started => 2,
            StateCode::Draining => 3,
            StateCode::Installing => 4,
            StateCode::Restarting => 5,
            StateCode::Committing => 6,
            StateCode::Completed => 7,
            StateCode::Cancelled => 8,
            StateCode::FailedBeforeBoundary => 9,
            StateCode::ActivationUncertain => 10,
            StateCode::FailedAfterBoundary => 11,
            StateCode::RevertedUncommitted => 12,
            StateCode::SupersededByLoaded => 13,
        }
    }

    /// The state for a payload code, or `None` for a code outside the table.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| u64::from(s.code()) == code)
    }

    /// The state's name: SEAM-17's `state` wire value.
    pub const fn name(self) -> &'static str {
        match self {
            StateCode::Planned => "planned",
            StateCode::Started => "started",
            StateCode::Draining => "draining",
            StateCode::Installing => "installing",
            StateCode::Restarting => "restarting",
            StateCode::Committing => "committing",
            StateCode::Completed => "completed",
            StateCode::Cancelled => "cancelled",
            StateCode::FailedBeforeBoundary => "failed_before_boundary",
            StateCode::ActivationUncertain => "activation_uncertain",
            StateCode::FailedAfterBoundary => "failed_after_boundary",
            StateCode::RevertedUncommitted => "reverted_uncommitted",
            StateCode::SupersededByLoaded => "superseded_by_loaded",
        }
    }

    /// The one meaning of "settled" (q134, XO 22 November 2026: settled by the product, no operator step): the
    /// upgrade is over and blocks no other plan, start or staged removal. `activation_uncertain` and
    /// `failed_after_boundary` are NOT settled: they await the agent's self-settle (`nv_stx_mgmt_api::upgrade::
    /// reconcile`); `planned` and the in-flight states are not settled either.
    pub const fn is_settled(self) -> bool {
        matches!(
            self,
            StateCode::Completed
                | StateCode::Cancelled
                | StateCode::FailedBeforeBoundary
                | StateCode::RevertedUncommitted
                | StateCode::SupersededByLoaded
        )
    }

    /// Whether the unsafe boundary has passed in this state. This replaces a stored `unsafe_boundary_passed`.
    pub const fn boundary_passed(self) -> bool {
        matches!(
            self,
            StateCode::Installing
                | StateCode::Restarting
                | StateCode::Committing
                | StateCode::Completed
                | StateCode::ActivationUncertain
                | StateCode::FailedAfterBoundary
                | StateCode::RevertedUncommitted
                | StateCode::SupersededByLoaded
        )
    }

    /// Whether the state carries a `dep_code`: `failed_before_boundary` and `failed_after_boundary` only.
    pub const fn is_failed(self) -> bool {
        matches!(
            self,
            StateCode::FailedBeforeBoundary | StateCode::FailedAfterBoundary
        )
    }

    /// Whether `loaded_digest_after_restart` is required, optional or forbidden in this state. In
    /// `activation_uncertain` a present digest is evidence, never a resolved outcome (SEAM-19 §3.18.1).
    pub const fn loaded_digest(self) -> Presence {
        match self {
            StateCode::Committing | StateCode::Completed | StateCode::SupersededByLoaded => {
                Presence::Required
            }
            StateCode::FailedAfterBoundary
            | StateCode::ActivationUncertain
            | StateCode::RevertedUncommitted => Presence::Optional,
            _ => Presence::Forbidden,
        }
    }
}

/// The plan's drain policy (payload key 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drain {
    /// `{1: 1}`
    NotRequired,
    /// `{1: 2, 2: deadline_s}`
    Required {
        /// The drain deadline in seconds, 1..2^32−1.
        deadline_s: NonZeroU32,
    },
}

/// One plan check's outcome (`result` 1 or 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckResult {
    /// 1
    Pass,
    /// 2
    Fail,
}

/// One plan check. Its name is its position in [`CoreUpgradeRecord::checks`] (see [`CHECK_NAMES`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanCheckRecord {
    /// Pass or fail.
    pub result: CheckResult,
    /// A non-empty detail of at most [`DETAIL_MAX_BYTES`] bytes.
    pub detail: Option<String>,
}

/// The `0x8041` payload. `upgrade_id` is SEAM-02's `OperationId`, decoded through `OperationId::from_bytes`; the
/// digests stay raw 32-byte arrays, which the agent converts to `ArtifactDigest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreUpgradeRecord {
    /// Key 1: never all-zero (SEAM-02 INV-DM-24).
    pub upgrade_id: OperationId,
    /// Key 2: the staged core.
    pub to_digest: [u8; 32],
    /// Key 3: the core loaded when the plan was made.
    pub from_digest: [u8; 32],
    /// Key 4: the journal `core_generation`; 0 is allowed.
    pub expected_core_generation: u64,
    /// Key 5: the node's desired-config generation the plan expects; 0 is "no config applied yet" (XO ruling on
    /// SEAM-17, 9 November 2026), every other value a SEAM-02 `ConfigGeneration`.
    pub expected_config_generation: u64,
    /// Key 6: `DevelopmentEpoch`.
    pub expected_development_epoch: NonZeroU64,
    /// Key 7.
    pub state: StateCode,
    /// Key 8: present if and only if `state.is_failed()`.
    pub dep_code: Option<String>,
    /// Key 9.
    pub drain: Drain,
    /// Key 10, in [`CHECK_NAMES`] order.
    pub checks: [PlanCheckRecord; 6],
    /// Key 11, as [`StateCode::loaded_digest`] allows.
    pub loaded_digest_after_restart: Option<[u8; 32]>,
}

/// Why a payload is refused. The journal store treats every refusal of a critical record as `ReadOnly`
/// (SEAM-19 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..11.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A SEAM-19 §3.18.1 rule is broken; the text names it.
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
            RecordError::Malformed(e) => write!(f, "0x8041 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8041 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8041 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x8041 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_UPGRADE_ID: u64 = 1;
const K_TO: u64 = 2;
const K_FROM: u64 = 3;
const K_CORE_GEN: u64 = 4;
const K_CONFIG_GEN: u64 = 5;
const K_EPOCH: u64 = 6;
const K_STATE: u64 = 7;
const K_DEP_CODE: u64 = 8;
const K_DRAIN: u64 = 9;
const K_CHECKS: u64 = 10;
const K_LOADED: u64 = 11;
const K_LAST: u64 = K_LOADED;

const DRAIN_MODE: u64 = 1;
const DRAIN_DEADLINE: u64 = 2;
const DRAIN_NOT_REQUIRED: u64 = 1;
const DRAIN_REQUIRED: u64 = 2;

const RESULT_PASS: u64 = 1;
const RESULT_FAIL: u64 = 2;

/// Decodes a `0x8041` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..11; otherwise
/// [`RecordError::Rule`] for the first §3.18.1 rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<CoreUpgradeRecord, RecordError> {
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

    let record = CoreUpgradeRecord {
        // SEAM-19 INV-DEP-62: upgrade_id is an OperationId, so an all-zero one is refused (SEAM-02 INV-DM-24)
        upgrade_id: OperationId::from_bytes(fixed(
            need(K_UPGRADE_ID, "upgrade_id is missing")?,
            "upgrade_id is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("upgrade_id is all-zero, not an OperationId"))?,
        to_digest: fixed(
            need(K_TO, "to_digest is missing")?,
            "to_digest is not a 32-byte bstr",
        )?,
        from_digest: fixed(
            need(K_FROM, "from_digest is missing")?,
            "from_digest is not a 32-byte bstr",
        )?,
        expected_core_generation: uint(
            need(K_CORE_GEN, "expected_core_generation is missing")?,
            "expected_core_generation is not a uint",
        )?,
        expected_config_generation: uint(
            need(K_CONFIG_GEN, "expected_config_generation is missing")?,
            "expected_config_generation is not a uint",
        )?,
        expected_development_epoch: nonzero(
            need(K_EPOCH, "expected_development_epoch is missing")?,
            "expected_development_epoch is not a uint >= 1",
        )?,
        state: StateCode::from_code(uint(
            need(K_STATE, "state is missing")?,
            "state is not a uint",
        )?)
        .ok_or(RecordError::Rule("state is not a code of the state table"))?,
        dep_code: match field(K_DEP_CODE) {
            None => None,
            Some(DValue::Text(t)) => Some(t.clone()),
            Some(_) => return Err(RecordError::Rule("dep_code is not a tstr")),
        },
        drain: drain(need(K_DRAIN, "drain is missing")?)?,
        checks: checks(need(K_CHECKS, "checks is missing")?)?,
        loaded_digest_after_restart: match field(K_LOADED) {
            None => None,
            Some(v) => Some(fixed(
                v,
                "loaded_digest_after_restart is not a 32-byte bstr",
            )?),
        },
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a §3.18.1 rule, so the codec never writes a payload [`decode`]
/// refuses (INV-DEP-62).
pub fn encode(record: &CoreUpgradeRecord) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses every record decode would refuse
    record.validate()?;
    let mut map = vec![
        (
            DValue::Uint(K_UPGRADE_ID),
            DValue::Bytes(record.upgrade_id.as_bytes().to_vec()),
        ),
        (DValue::Uint(K_TO), DValue::Bytes(record.to_digest.to_vec())),
        (
            DValue::Uint(K_FROM),
            DValue::Bytes(record.from_digest.to_vec()),
        ),
        (
            DValue::Uint(K_CORE_GEN),
            DValue::Uint(record.expected_core_generation),
        ),
        (
            DValue::Uint(K_CONFIG_GEN),
            DValue::Uint(record.expected_config_generation),
        ),
        (
            DValue::Uint(K_EPOCH),
            DValue::Uint(record.expected_development_epoch.get()),
        ),
        (
            DValue::Uint(K_STATE),
            DValue::Uint(u64::from(record.state.code())),
        ),
        (DValue::Uint(K_DRAIN), drain_value(record.drain)),
        (DValue::Uint(K_CHECKS), checks_value(&record.checks)),
    ];
    if let Some(code) = &record.dep_code {
        map.push((DValue::Uint(K_DEP_CODE), DValue::Text(code.clone())));
    }
    if let Some(d) = &record.loaded_digest_after_restart {
        map.push((DValue::Uint(K_LOADED), DValue::Bytes(d.to_vec())));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // SEAM-19 INV-DEP-62: decode caps at MAX_CAP (the journal's payload_len bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

impl CoreUpgradeRecord {
    /// The cross-field rules the types cannot hold: `dep_code` presence and form, `loaded_digest_after_restart`
    /// presence, and each check's `detail` length.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        // SEAM-19 INV-DEP-62: dep_code is present iff the state is failed_before_boundary or failed_after_boundary
        match (&self.dep_code, self.state.is_failed()) {
            (None, true) => return Err(RecordError::Rule("a failed state needs a dep_code")),
            (Some(_), false) => {
                return Err(RecordError::Rule(
                    "dep_code is present in a state that is not a failed one",
                ));
            }
            (Some(code), true) if !dep_code_ok(code) => {
                return Err(RecordError::Rule("dep_code does not match DEP_[A-Z0-9_]+"));
            }
            _ => {}
        }
        // SEAM-19 INV-DEP-62: loaded_digest_after_restart is required, optional or forbidden by state
        match (
            self.state.loaded_digest(),
            self.loaded_digest_after_restart.is_some(),
        ) {
            (Presence::Required, false) => {
                return Err(RecordError::Rule(
                    "loaded_digest_after_restart is missing in committing or completed",
                ));
            }
            (Presence::Forbidden, true) => {
                return Err(RecordError::Rule(
                    "loaded_digest_after_restart is present in a state that forbids it",
                ));
            }
            _ => {}
        }
        for check in &self.checks {
            if let Some(detail) = &check.detail
                && (detail.is_empty() || detail.len() > DETAIL_MAX_BYTES)
            {
                return Err(RecordError::Rule(
                    "a check detail is empty or longer than 1024 bytes",
                ));
            }
        }
        Ok(())
    }
}

fn dep_code_ok(code: &str) -> bool {
    code.strip_prefix("DEP_").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    })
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

fn nonzero(v: &DValue, what: &'static str) -> Result<NonZeroU64, RecordError> {
    NonZeroU64::new(uint(v, what)?).ok_or(RecordError::Rule(what))
}

fn drain(v: &DValue) -> Result<Drain, RecordError> {
    const BAD: RecordError = RecordError::Rule("drain is not {1: 1} or {1: 2, 2: deadline_s}");
    let DValue::Map(entries) = v else {
        return Err(BAD);
    };
    if entries
        .iter()
        .any(|(k, _)| *k != DValue::Uint(DRAIN_MODE) && *k != DValue::Uint(DRAIN_DEADLINE))
    {
        return Err(BAD);
    }
    match (
        v.get(&DValue::Uint(DRAIN_MODE)),
        v.get(&DValue::Uint(DRAIN_DEADLINE)),
    ) {
        (Some(DValue::Uint(DRAIN_NOT_REQUIRED)), None) => Ok(Drain::NotRequired),
        (Some(DValue::Uint(DRAIN_REQUIRED)), Some(DValue::Uint(d))) => u32::try_from(*d)
            .ok()
            .and_then(NonZeroU32::new)
            .map(|deadline_s| Drain::Required { deadline_s })
            .ok_or(RecordError::Rule("drain deadline_s is not in 1..2^32-1")),
        _ => Err(BAD),
    }
}

fn drain_value(d: Drain) -> DValue {
    match d {
        Drain::NotRequired => DValue::Map(vec![(
            DValue::Uint(DRAIN_MODE),
            DValue::Uint(DRAIN_NOT_REQUIRED),
        )]),
        Drain::Required { deadline_s } => DValue::Map(vec![
            (DValue::Uint(DRAIN_MODE), DValue::Uint(DRAIN_REQUIRED)),
            (
                DValue::Uint(DRAIN_DEADLINE),
                DValue::Uint(u64::from(deadline_s.get())),
            ),
        ]),
    }
}

fn checks(v: &DValue) -> Result<[PlanCheckRecord; 6], RecordError> {
    let DValue::Array(items) = v else {
        return Err(RecordError::Rule("checks is not an array"));
    };
    let mut out = Vec::with_capacity(CHECK_NAMES.len());
    for (item, position) in items.iter().zip(1u64..) {
        let (code, result, detail) = match item {
            DValue::Array(parts) => match parts.as_slice() {
                [DValue::Uint(c), DValue::Uint(r)] => (*c, *r, None),
                [DValue::Uint(c), DValue::Uint(r), DValue::Text(d)] => (*c, *r, Some(d.clone())),
                _ => {
                    return Err(RecordError::Rule(
                        "a check is not [name_code, result] or [name_code, result, detail]",
                    ));
                }
            },
            _ => return Err(RecordError::Rule("a check is not an array")),
        };
        if code != position {
            return Err(RecordError::Rule("a check's name_code is not its position"));
        }
        let result = match result {
            RESULT_PASS => CheckResult::Pass,
            RESULT_FAIL => CheckResult::Fail,
            _ => return Err(RecordError::Rule("a check result is not 1 or 2")),
        };
        out.push(PlanCheckRecord { result, detail });
    }
    <[PlanCheckRecord; 6]>::try_from(out)
        .map_err(|_| RecordError::Rule("checks does not hold exactly six checks"))
}

fn checks_value(checks: &[PlanCheckRecord; 6]) -> DValue {
    DValue::Array(
        checks
            .iter()
            .zip(1u64..)
            .map(|(c, position)| {
                let result = match c.result {
                    CheckResult::Pass => RESULT_PASS,
                    CheckResult::Fail => RESULT_FAIL,
                };
                let mut parts = vec![DValue::Uint(position), DValue::Uint(result)];
                if let Some(d) = &c.detail {
                    parts.push(DValue::Text(d.clone()));
                }
                DValue::Array(parts)
            })
            .collect(),
    )
}
