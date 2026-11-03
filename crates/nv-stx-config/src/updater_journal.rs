//! The core updater's step journal (SEAM-19 §3.18.3, INV-DEP-65): the `0x8042 UpdaterStep` payload, version 1, the
//! fold that turns the journal's frames into the updater's progress for one upgrade, and the trust check of the file.
//!
//! The root updater (`nv-stx-helper core-update`) appends one record per step to [`JOURNAL_PATH`] in the §3.20 NVJ1
//! framing; `installing` is durable before the package manager starts, so it is the unsafe-boundary evidence §3.18.2
//! relies on. The agent reads the file read-only (`O_NOFOLLOW`, [`check_journal_meta`] on the `fstat`), folds it with
//! [`updater_progress`], and feeds [`UpdaterProgress::reached_installed`] to `nv_stx_mgmt_api::upgrade::reconcile`.
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `upgrade_id` | bstr, 16 bytes: a SEAM-02 `OperationId`, never all-zero |
//! | 2 | `request_id` | bstr, 16 bytes: the §3.6 helper request ID, never all-zero |
//! | 3 | `step` | uint, a [`Step`] code |
//! | 4 | `to_digest` | bstr, 32 bytes |
//! | 5 | `dep_code` | tstr `DEP_[A-Z0-9_]+`, present if and only if `step` is `failed` |
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/updater_step_ref.py`, never from this
//! codec (CT-DEP-79).

use std::collections::BTreeSet;

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::OperationId;

/// The record type of this payload (SEAM-19 §3.20; critical). It is written only to the updater step journal, and is
/// unique among host-journal types so a misplaced frame is detectable.
pub const RECORD_TYPE: u16 = 0x8042;
/// The one payload version this codec reads and writes (SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The journal's directory: root:`nvstx-agent` 0750 (SEAM-19 §3.9).
pub const JOURNAL_DIR: &str = "/var/lib/nv-stx/core-updater";
/// The journal file: root:`nvstx-agent` 0640, written only by the root updater.
pub const JOURNAL_PATH: &str = "/var/lib/nv-stx/core-updater/updater.journal";

/// The updater's steps with their SEAM-19 §3.18.3 codes, in order. The table is append-only and no code is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// 1: the request was read and the digest and epoch re-verified.
    Accepted,
    /// 2: the unsafe boundary, durable before the package manager starts.
    Installing,
    /// 3: the package manager returned success.
    Installed,
    /// 4: written before `systemctl restart nv-stx-agent`.
    RestartRequested,
    /// 5: the updater stopped; the record carries a `dep_code`.
    Failed,
}

impl Step {
    /// Every step, in code order.
    pub const ALL: [Step; 5] = [
        Step::Accepted,
        Step::Installing,
        Step::Installed,
        Step::RestartRequested,
        Step::Failed,
    ];

    /// The §3.18.3 code.
    pub const fn code(self) -> u8 {
        match self {
            Step::Accepted => 1,
            Step::Installing => 2,
            Step::Installed => 3,
            Step::RestartRequested => 4,
            Step::Failed => 5,
        }
    }

    /// The §3.18.3 name.
    pub const fn name(self) -> &'static str {
        match self {
            Step::Accepted => "accepted",
            Step::Installing => "installing",
            Step::Installed => "installed",
            Step::RestartRequested => "restart_requested",
            Step::Failed => "failed",
        }
    }

    /// The step of a code; `None` for 0 and every unassigned code.
    pub fn from_code(code: u64) -> Option<Step> {
        Step::ALL.into_iter().find(|s| u64::from(s.code()) == code)
    }
}

/// One `0x8042` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdaterStepRecord {
    /// The core upgrade's `OperationId`.
    pub upgrade_id: OperationId,
    /// The §3.6 helper request ID (idempotency).
    pub request_id: OperationId,
    /// The step.
    pub step: Step,
    /// The core being installed.
    pub to_digest: [u8; 32],
    /// Present if and only if `step` is [`Step::Failed`].
    pub dep_code: Option<String>,
}

/// Why a payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..5.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A SEAM-19 §3.18.3 rule is broken; the text names it.
    Rule(&'static str),
}

impl StepError {
    /// The class name the golden vectors use.
    pub fn class(&self) -> &'static str {
        match self {
            StepError::Malformed(_) => "Malformed",
            StepError::UnknownKey => "UnknownKey",
            StepError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            StepError::Rule(_) => "Rule",
        }
    }
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepError::Malformed(e) => write!(f, "0x8042 payload: {e}"),
            StepError::UnknownKey => write!(f, "0x8042 payload: unknown key"),
            StepError::UnknownPayloadVersion(v) => {
                write!(f, "0x8042 payload: unknown payload_version {v}")
            }
            StepError::Rule(r) => write!(f, "0x8042 payload: {r}"),
        }
    }
}

impl std::error::Error for StepError {}

const K_UPGRADE_ID: u64 = 1;
const K_REQUEST_ID: u64 = 2;
const K_STEP: u64 = 3;
const K_TO: u64 = 4;
const K_DEP_CODE: u64 = 5;
const K_LAST: u64 = K_DEP_CODE;

/// Decodes a `0x8042` payload of the given `payload_version`.
///
/// # Errors
/// [`StepError::UnknownPayloadVersion`] before any byte is read; [`StepError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`StepError::UnknownKey`] for any top-level key outside 1..5; otherwise [`StepError::Rule`] for
/// the first §3.18.3 rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<UpdaterStepRecord, StepError> {
    // SEAM-19 INV-DEP-65: an unknown payload_version is a typed refusal, before any byte is parsed
    if payload_version != PAYLOAD_VERSION {
        return Err(StepError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(StepError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(StepError::Rule("the payload is not a map"));
    };
    // SEAM-19 INV-DEP-65: a key outside the v1 table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=K_LAST).contains(n)))
    {
        return Err(StepError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    let need = |key: u64, what: &'static str| field(key).ok_or(StepError::Rule(what));
    let record = UpdaterStepRecord {
        upgrade_id: OperationId::from_bytes(fixed(
            need(K_UPGRADE_ID, "upgrade_id is missing")?,
            "upgrade_id is not a 16-byte bstr",
        )?)
        .map_err(|_| StepError::Rule("upgrade_id is all-zero, not an OperationId"))?,
        request_id: OperationId::from_bytes(fixed(
            need(K_REQUEST_ID, "request_id is missing")?,
            "request_id is not a 16-byte bstr",
        )?)
        .map_err(|_| StepError::Rule("request_id is all-zero, not an OperationId"))?,
        step: match need(K_STEP, "step is missing")? {
            DValue::Uint(n) => Step::from_code(*n)
                .ok_or(StepError::Rule("step is not a code of the step table"))?,
            _ => return Err(StepError::Rule("step is not a uint")),
        },
        to_digest: fixed(
            need(K_TO, "to_digest is missing")?,
            "to_digest is not a 32-byte bstr",
        )?,
        dep_code: match field(K_DEP_CODE) {
            None => None,
            Some(DValue::Text(t)) => Some(t.clone()),
            Some(_) => return Err(StepError::Rule("dep_code is not a tstr")),
        },
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`StepError::Rule`] when the record breaks a §3.18.3 rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &UpdaterStepRecord) -> Result<Vec<u8>, StepError> {
    // SEAM-19 INV-DEP-65: encode refuses every record decode would refuse
    record.validate()?;
    let mut map = vec![
        (
            DValue::Uint(K_UPGRADE_ID),
            DValue::Bytes(record.upgrade_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_REQUEST_ID),
            DValue::Bytes(record.request_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_STEP),
            DValue::Uint(u64::from(record.step.code())),
        ),
        (DValue::Uint(K_TO), DValue::Bytes(record.to_digest.to_vec())),
    ];
    if let Some(code) = &record.dep_code {
        map.push((DValue::Uint(K_DEP_CODE), DValue::Text(code.clone())));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(StepError::Malformed)?;
    if bytes.len() > MAX_CAP {
        return Err(StepError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

impl UpdaterStepRecord {
    /// The rule the types cannot hold: `dep_code` is present, and well-formed, if and only if the step is `failed`.
    ///
    /// # Errors
    /// [`StepError::Rule`] when it is broken.
    pub fn validate(&self) -> Result<(), StepError> {
        // SEAM-19 INV-DEP-65: dep_code is present iff the step is failed
        match (&self.dep_code, self.step) {
            (Some(code), Step::Failed) if dep_code_ok(code) => Ok(()),
            (Some(_), Step::Failed) => Err(StepError::Rule("dep_code is not DEP_[A-Z0-9_]+")),
            (None, Step::Failed) => Err(StepError::Rule("a failed step has no dep_code")),
            (Some(_), _) => Err(StepError::Rule("dep_code on a step that is not failed")),
            (None, _) => Ok(()),
        }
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

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], StepError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| StepError::Rule(what)),
        _ => Err(StepError::Rule(what)),
    }
}

/// One frame as the NVJ1 reader of the updater step journal yields it (SEAM-19 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A frame whose CRC checked.
    Record {
        /// The frame's record type.
        record_type: u16,
        /// The frame's payload version.
        payload_version: u16,
        /// The payload bytes.
        payload: &'a [u8],
    },
    /// A frame whose CRC failed, with more of the file after it.
    BadCrc,
    /// An incomplete last frame (a crash mid-append); §3.20 truncates it.
    TornTail,
}

/// Why the journal cannot be trusted. The agent treats it as an unknown updater outcome, which §3.18.2 can never
/// complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrupt(pub &'static str);

/// What the journal says about one upgrade.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterProgress {
    /// The last step recorded for the upgrade (`None`: the updater never wrote one).
    pub last_step: Option<Step>,
    /// `installing` was recorded: the unsafe boundary was passed.
    pub boundary_passed: bool,
    /// `installed` (or a later non-failed step) was recorded: §3.18.2's `reached_installed`.
    pub reached_installed: bool,
    /// The `dep_code` of a `failed` record.
    pub failed_code: Option<String>,
}

/// Folds the journal's frames into the progress of `upgrade_id` (SEAM-19 §3.18.3, nv-stx rulings U4).
///
/// Records of other upgrades are ignored, never corrupt. A replayed `(request_id, step)` is ignored. Steps strictly
/// increase; `failed` may follow any step, and nothing but a replay may follow `failed`. A torn last frame is
/// truncated; a bad CRC before the end, a misplaced record type, an undecodable payload, a `to_digest` that changes
/// within the upgrade or any other order is [`Corrupt`].
///
/// # Errors
/// [`Corrupt`] with the reason.
pub fn updater_progress(
    frames: &[Frame<'_>],
    upgrade_id: OperationId,
) -> Result<UpdaterProgress, Corrupt> {
    let mut p = UpdaterProgress::default();
    let mut seen: BTreeSet<([u8; 16], u8)> = BTreeSet::new();
    let mut to: Option<[u8; 32]> = None;
    let mut iter = frames.iter().peekable();
    while let Some(frame) = iter.next() {
        let (record_type, payload_version, payload) = match *frame {
            Frame::Record {
                record_type,
                payload_version,
                payload,
            } => (record_type, payload_version, payload),
            // SEAM-19 INV-DEP-65: a bad CRC mid-file is corrupt; only a torn last frame is truncated (§3.20)
            Frame::BadCrc => return Err(Corrupt("a frame with a bad CRC before the end")),
            Frame::TornTail if iter.peek().is_none() => break,
            Frame::TornTail => return Err(Corrupt("a torn frame before the end")),
        };
        if record_type != RECORD_TYPE {
            return Err(Corrupt("a frame of another record type"));
        }
        let r = decode(payload, payload_version).map_err(|_| Corrupt("an undecodable record"))?;
        if r.upgrade_id != upgrade_id {
            continue; // another upgrade's leftovers never count, and never poison this one
        }
        // before the replay check, so a "replay" that names another core is corrupt, never ignored
        if *to.get_or_insert(r.to_digest) != r.to_digest {
            return Err(Corrupt("to_digest changes within the upgrade"));
        }
        if !seen.insert((*r.request_id.as_bytes(), r.step.code())) {
            continue; // an idempotent replay of the same (request_id, step)
        }
        // SEAM-19 INV-DEP-65: steps only move forward; failed may follow any step, and nothing follows failed
        match (p.last_step, r.step) {
            (Some(Step::Failed), _) => return Err(Corrupt("a step after failed")),
            (_, Step::Failed) => {}
            (Some(last), step) if step <= last => return Err(Corrupt("a step out of order")),
            _ => {}
        }
        match r.step {
            Step::Installing => p.boundary_passed = true,
            Step::Installed | Step::RestartRequested => {
                p.boundary_passed = true;
                p.reached_installed = true;
            }
            Step::Failed => p.failed_code = r.dep_code.clone(),
            Step::Accepted => {}
        }
        p.last_step = Some(r.step);
    }
    Ok(p)
}

/// The `fstat` facts of the opened journal file (or its directory) the agent checks before trusting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalMeta {
    /// `st_uid`.
    pub uid: u32,
    /// `st_mode` (type and permission bits).
    pub mode: u32,
}

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const GROUP_OR_OTHER_WRITE: u32 = 0o022;

/// The trust check of the journal file (`directory = false`) or its directory (`true`): root-owned, the expected type,
/// and not group- or other-writable (nv-stx ruling U1). The agent opens with `O_NOFOLLOW`, so a symlink never gets here.
///
/// # Errors
/// [`Corrupt`]: a wrong owner, type or mode means the updater outcome is unknown.
pub fn check_journal_meta(meta: JournalMeta, directory: bool) -> Result<(), Corrupt> {
    let want = if directory { S_IFDIR } else { S_IFREG };
    // SEAM-19 INV-DEP-65: only a root-owned, not group- or other-writable journal is trusted
    if meta.uid != 0 {
        return Err(Corrupt("the journal is not owned by root"));
    }
    if meta.mode & S_IFMT != want {
        return Err(Corrupt("the journal is not the expected file type"));
    }
    if meta.mode & GROUP_OR_OTHER_WRITE != 0 {
        return Err(Corrupt("the journal is group- or other-writable"));
    }
    Ok(())
}
