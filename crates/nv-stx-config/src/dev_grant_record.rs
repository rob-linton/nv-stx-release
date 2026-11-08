//! The host-journal `0x0051 DevelopmentGrant` payload, version 1 (SEAM-17 §3.18.4 `DebugGrant`; SEAM-19 §3.20
//! registry row `0x0051`, non-critical; SEAM-19 §3.6 `LaunchDebugger` condition 6; XO ruling (A), 8 November 2026,
//! code first, the seam rows in the docs PR).
//!
//! The one encoder and decoder of the record. nv-stx-agent's root-only `POST /local/v1/development/grants` on
//! `agent.admin.local` writes it (one record, in one `LocalOnly` batch with its audit record), and nv-stx-helper's
//! journal reader reads it for `LaunchDebugger`; nothing else reads the bytes. The payload is an `nvstx-dcbor-v1` map
//! with uint keys (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `grant_id` | 16-byte bstr, a SEAM-02 `DebugGrantId` (0x001E) through `from_bytes` (all-zero refused) |
//! | 2 | `development_epoch` | uint ≥ 1, the epoch the grant was issued under |
//! | 3 | `target_kind` | uint: 2 provider, 3 plugin; 1 (core) is reserved and refused (per SEAM-17 §3.18.4, live core stepping is not a channel or grant operation) |
//! | 4 | `build_digest` | 32-byte bstr, the target's `ArtifactDigest` |
//! | 5 | `pid` | uint 1..=2^32 − 1 |
//! | 6 | `start_time_ticks` | uint, `/proc/<pid>/stat` field 22: with the pid, the process instance |
//! | 7 | `capabilities` | array of uint, non-empty, strictly ascending, each a [`DebugCapability`] code (SEAM-17 order) |
//! | 8 | `boot_id` | 16-byte bstr, the kernel's `/proc/sys/kernel/random/boot_id` UUID at issue |
//! | 9 | `issued_boottime_ms` | uint, CLOCK_BOOTTIME at issue, in ms |
//! | 10 | `ttl_ms` | uint, [`TTL_MIN_MS`]..=[`TTL_MAX_MS`]; `issued_boottime_ms + ttl_ms` must not overflow |
//! | 11 | `actor_uid` | uint ≤ 2^32 − 1: the `SO_PEERCRED` uid that created the grant |
//!
//! Every key is required and every other key is refused. **The lifetime is monotonic**: a grant is live only on the
//! boot it was issued on (`boot_id`) and only while CLOCK_BOOTTIME is below `issued_boottime_ms + ttl_ms`, never by
//! wall time (per SEAM-17 §3.18.4, `expires_at` is display only). The ttl bound is [PROPOSED] (1 s to 1 h).
//!
//! The pure readers both ends share live here too, so the writer and the reader can never parse the kernel's text
//! differently: [`parse_boot_id`], [`boottime_ms_from_uptime`] (`/proc/uptime`'s first field is CLOCK_BOOTTIME, at
//! 10 ms resolution) and [`stat_start_time_ticks`].

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::DebugGrantId;

/// The host-journal record type of this payload (SEAM-19 §3.20 registry; non-critical, bit 15 clear).
pub const RECORD_TYPE: u16 = 0x0051;
/// The one payload version this codec reads and writes (SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The shortest grant lifetime, in ms ([PROPOSED]).
pub const TTL_MIN_MS: u64 = 1_000;
/// The longest grant lifetime, in ms ([PROPOSED]).
pub const TTL_MAX_MS: u64 = 3_600_000;

/// What a grant targets (SEAM-17 §3.18.4 `DebugTarget` kind). Core (code 1) is reserved and has no variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// A provider process (`nv-stx-provider@<instance>`).
    Provider,
    /// A plugin worker.
    Plugin,
}

impl TargetKind {
    /// The code of key 3.
    pub const fn code(self) -> u64 {
        match self {
            TargetKind::Provider => 2,
            TargetKind::Plugin => 3,
        }
    }

    /// The kind of a key 3 code; `None` for 1 (core, reserved) and every unknown code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            2 => Some(TargetKind::Provider),
            3 => Some(TargetKind::Plugin),
            _ => None,
        }
    }

    /// The JSON and CLI name.
    pub const fn as_str(self) -> &'static str {
        match self {
            TargetKind::Provider => "provider",
            TargetKind::Plugin => "plugin",
        }
    }

    /// The kind of a JSON or CLI name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "provider" => Some(TargetKind::Provider),
            "plugin" => Some(TargetKind::Plugin),
            _ => None,
        }
    }
}

/// One capability a grant carries (SEAM-17 §3.18.4 `DebugCapability`), in its order; the code is its position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DebugCapability {
    /// 1: attach a debugger (`LaunchDebugger`).
    Attach,
    /// 2: set breakpoints.
    Breakpoints,
    /// 3: step.
    Step,
    /// 4: read memory.
    MemoryRead,
    /// 5: write memory.
    MemoryWrite,
    /// 6: profile.
    Profile,
    /// 7: capture a dump.
    Dump,
    /// 8: pause.
    Pause,
}

/// Every capability, in code order.
pub const CAPABILITIES: [DebugCapability; 8] = [
    DebugCapability::Attach,
    DebugCapability::Breakpoints,
    DebugCapability::Step,
    DebugCapability::MemoryRead,
    DebugCapability::MemoryWrite,
    DebugCapability::Profile,
    DebugCapability::Dump,
    DebugCapability::Pause,
];

impl DebugCapability {
    /// The code of one key 7 item.
    pub const fn code(self) -> u8 {
        match self {
            DebugCapability::Attach => 1,
            DebugCapability::Breakpoints => 2,
            DebugCapability::Step => 3,
            DebugCapability::MemoryRead => 4,
            DebugCapability::MemoryWrite => 5,
            DebugCapability::Profile => 6,
            DebugCapability::Dump => 7,
            DebugCapability::Pause => 8,
        }
    }

    /// The capability of a code, read unnarrowed; `None` for 0 and every unknown code.
    pub fn from_code(code: u64) -> Option<Self> {
        CAPABILITIES
            .into_iter()
            .find(|c| u64::from(c.code()) == code)
    }

    /// The JSON and CLI name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DebugCapability::Attach => "attach",
            DebugCapability::Breakpoints => "breakpoints",
            DebugCapability::Step => "step",
            DebugCapability::MemoryRead => "memory_read",
            DebugCapability::MemoryWrite => "memory_write",
            DebugCapability::Profile => "profile",
            DebugCapability::Dump => "dump",
            DebugCapability::Pause => "pause",
        }
    }

    /// The capability of a JSON or CLI name.
    pub fn from_name(name: &str) -> Option<Self> {
        CAPABILITIES.into_iter().find(|c| c.as_str() == name)
    }
}

/// The `0x0051` payload: one development debug grant for one process instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevelopmentGrantRecord {
    /// Key 1.
    pub grant_id: DebugGrantId,
    /// Key 2: the epoch the grant was issued under; a later epoch makes it stale.
    pub development_epoch: DevelopmentEpoch,
    /// Key 3.
    pub target_kind: TargetKind,
    /// Key 4: the target's build.
    pub build_digest: ArtifactDigest,
    /// Key 5: the target's pid.
    pub pid: u32,
    /// Key 6: the target's `/proc/<pid>/stat` field 22 at issue.
    pub start_time_ticks: u64,
    /// Key 7: non-empty, strictly ascending.
    pub capabilities: Vec<DebugCapability>,
    /// Key 8: the boot the grant was issued on.
    pub boot_id: [u8; 16],
    /// Key 9: CLOCK_BOOTTIME at issue, in ms.
    pub issued_boottime_ms: u64,
    /// Key 10: the lifetime, in ms.
    pub ttl_ms: u64,
    /// Key 11: the local peer's uid.
    pub actor_uid: u32,
}

/// Why a payload is refused. The helper's reader treats every refusal as damage and refuses the whole read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..11.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A rule of the key table is broken; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name.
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
            RecordError::Malformed(e) => write!(f, "0x0051 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x0051 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x0051 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x0051 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_GRANT: u64 = 1;
const K_EPOCH: u64 = 2;
const K_KIND: u64 = 3;
const K_BUILD: u64 = 4;
const K_PID: u64 = 5;
const K_START: u64 = 6;
const K_CAPS: u64 = 7;
const K_BOOT: u64 = 8;
const K_ISSUED: u64 = 9;
const K_TTL: u64 = 10;
const K_UID: u64 = 11;
const K_LAST: u64 = K_UID;

fn bytes_of<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], RecordError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| RecordError::Rule(what)),
        _ => Err(RecordError::Rule(what)),
    }
}

fn uint_of(v: &DValue, what: &'static str) -> Result<u64, RecordError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(RecordError::Rule(what)),
    }
}

/// Decodes a `0x0051` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..11; otherwise [`RecordError::Rule`]
/// for the first rule broken.
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<DevelopmentGrantRecord, RecordError> {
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
    let need = |key: u64, what: &'static str| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
            .ok_or(RecordError::Rule(what))
    };
    let grant_id = DebugGrantId::from_bytes(bytes_of::<16>(
        need(K_GRANT, "grant_id is missing")?,
        "grant_id is not a 16-byte bstr",
    )?)
    .map_err(|_| RecordError::Rule("grant_id is all-zero"))?;
    let development_epoch = DevelopmentEpoch::new(uint_of(
        need(K_EPOCH, "development_epoch is missing")?,
        "development_epoch is not a uint >= 1",
    )?)
    .ok_or(RecordError::Rule("development_epoch is not a uint >= 1"))?;
    // per SEAM-17 §3.18.4, 1 (core) is never a grant's target; the code is read unnarrowed
    let target_kind = TargetKind::from_code(uint_of(
        need(K_KIND, "target_kind is missing")?,
        "target_kind is not a uint",
    )?)
    .ok_or(RecordError::Rule(
        "target_kind is not 2 (provider) or 3 (plugin)",
    ))?;
    let build_digest = ArtifactDigest(bytes_of::<32>(
        need(K_BUILD, "build_digest is missing")?,
        "build_digest is not a 32-byte bstr",
    )?);
    let pid = u32::try_from(uint_of(
        need(K_PID, "pid is missing")?,
        "pid is not a uint",
    )?)
    .map_err(|_| RecordError::Rule("pid is not 1..=2^32 - 1"))?;
    let start_time_ticks = uint_of(
        need(K_START, "start_time_ticks is missing")?,
        "start_time_ticks is not a uint",
    )?;
    let DValue::Array(items) = need(K_CAPS, "capabilities is missing")? else {
        return Err(RecordError::Rule("capabilities is not an array"));
    };
    let capabilities = items
        .iter()
        .map(|i| {
            DebugCapability::from_code(uint_of(i, "a capability is not a uint")?)
                .ok_or(RecordError::Rule("a capability is not a known code"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let boot_id = bytes_of::<16>(
        need(K_BOOT, "boot_id is missing")?,
        "boot_id is not a 16-byte bstr",
    )?;
    let issued_boottime_ms = uint_of(
        need(K_ISSUED, "issued_boottime_ms is missing")?,
        "issued_boottime_ms is not a uint",
    )?;
    let ttl_ms = uint_of(need(K_TTL, "ttl_ms is missing")?, "ttl_ms is not a uint")?;
    let actor_uid = u32::try_from(uint_of(
        need(K_UID, "actor_uid is missing")?,
        "actor_uid is not a uint <= 2^32 - 1",
    )?)
    .map_err(|_| RecordError::Rule("actor_uid is not a uint <= 2^32 - 1"))?;
    let record = DevelopmentGrantRecord {
        grant_id,
        development_epoch,
        target_kind,
        build_digest,
        pid,
        start_time_ticks,
        capabilities,
        boot_id,
        issued_boottime_ms,
        ttl_ms,
        actor_uid,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &DevelopmentGrantRecord) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses every record decode would refuse
    record.validate()?;
    let u = |k: u64, v: u64| (DValue::Uint(k), DValue::Uint(v));
    let map = vec![
        (
            DValue::Uint(K_GRANT),
            DValue::Bytes(record.grant_id.as_bytes().to_vec()),
        ),
        u(K_EPOCH, record.development_epoch.get()),
        u(K_KIND, record.target_kind.code()),
        (
            DValue::Uint(K_BUILD),
            DValue::Bytes(record.build_digest.as_bytes().to_vec()),
        ),
        u(K_PID, u64::from(record.pid)),
        u(K_START, record.start_time_ticks),
        (
            DValue::Uint(K_CAPS),
            DValue::Array(
                record
                    .capabilities
                    .iter()
                    .map(|c| DValue::Uint(u64::from(c.code())))
                    .collect(),
            ),
        ),
        (DValue::Uint(K_BOOT), DValue::Bytes(record.boot_id.to_vec())),
        u(K_ISSUED, record.issued_boottime_ms),
        u(K_TTL, record.ttl_ms),
        u(K_UID, u64::from(record.actor_uid)),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

impl DevelopmentGrantRecord {
    /// The rules the types cannot hold: `pid` ≥ 1; `capabilities` non-empty and strictly ascending; `ttl_ms` within
    /// [`TTL_MIN_MS`]..=[`TTL_MAX_MS`]; the expiry `issued_boottime_ms + ttl_ms` fits a u64.
    ///
    /// # Errors
    /// [`RecordError::Rule`].
    pub fn validate(&self) -> Result<(), RecordError> {
        if self.pid == 0 {
            return Err(RecordError::Rule("pid is not 1..=2^32 - 1"));
        }
        if self.capabilities.is_empty() {
            return Err(RecordError::Rule("capabilities is empty"));
        }
        if !self
            .capabilities
            .windows(2)
            .all(|w| matches!(w, [a, b] if a < b))
        {
            return Err(RecordError::Rule("capabilities is not strictly ascending"));
        }
        if !(TTL_MIN_MS..=TTL_MAX_MS).contains(&self.ttl_ms) {
            return Err(RecordError::Rule("ttl_ms is not 1000..=3600000"));
        }
        if self.expires_boottime_ms().is_none() {
            return Err(RecordError::Rule(
                "issued_boottime_ms + ttl_ms overflows a u64",
            ));
        }
        Ok(())
    }

    /// CLOCK_BOOTTIME at expiry, in ms; `None` on overflow (which [`DevelopmentGrantRecord::validate`] refuses).
    pub fn expires_boottime_ms(&self) -> Option<u64> {
        self.issued_boottime_ms.checked_add(self.ttl_ms)
    }

    /// The remaining lifetime at CLOCK_BOOTTIME `now_boottime_ms` on the boot `boot_id`: `Some(ms > 0)` while the
    /// grant is live, `None` once it is not (another boot, expired, or an expiry that overflows). Monotonic only: no
    /// wall time is read (per SEAM-17 §3.18.4, `expires_at` is display only). A clock before the issue time cannot
    /// happen on one boot (CLOCK_BOOTTIME never runs back), so it fails closed rather than granting the full TTL.
    pub fn remaining_ms(&self, boot_id: &[u8; 16], now_boottime_ms: u64) -> Option<u64> {
        if self.boot_id != *boot_id || now_boottime_ms < self.issued_boottime_ms {
            return None;
        }
        self.expires_boottime_ms()?
            .checked_sub(now_boottime_ms)
            .filter(|ms| *ms > 0)
    }

    /// Whether the grant carries `cap`.
    pub fn carries(&self, cap: DebugCapability) -> bool {
        self.capabilities.contains(&cap)
    }
}

/// The 16 bytes of `/proc/sys/kernel/random/boot_id`'s text: 36 characters of lowercase hex in the 8-4-4-4-12 UUID
/// form, with one optional trailing newline. Anything else is `None`.
pub fn parse_boot_id(text: &str) -> Option<[u8; 16]> {
    let t = text.strip_suffix('\n').unwrap_or(text);
    let b = t.as_bytes();
    if b.len() != 36 {
        return None;
    }
    // walk the text: dashes exactly at 8, 13, 18 and 23, lowercase hex elsewhere
    let mut hexes: Vec<u8> = Vec::with_capacity(32);
    for (i, c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *c != b'-' {
                return None;
            }
            continue;
        }
        let v = match c {
            b'0'..=b'9' => c.checked_sub(b'0')?,
            b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10)?,
            _ => return None,
        };
        hexes.push(v);
    }
    if hexes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let (pairs, rest) = hexes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = hi.checked_mul(16)?.checked_add(*lo)?;
    }
    Some(out)
}

/// CLOCK_BOOTTIME in ms from `/proc/uptime`'s text: its first field, `<seconds>.<two digits>` (the kernel prints the
/// boot-time clock, `ktime_get_boottime`, at 10 ms resolution). Anything else, or an overflow, is `None`.
pub fn boottime_ms_from_uptime(text: &str) -> Option<u64> {
    let first = text.split_ascii_whitespace().next()?;
    let (secs, frac) = first.split_once('.')?;
    if secs.is_empty()
        || frac.len() != 2
        || !secs.bytes().all(|c| c.is_ascii_digit())
        || !frac.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let s: u64 = secs.parse().ok()?;
    let cs: u64 = frac.parse().ok()?;
    s.checked_mul(1000)?.checked_add(cs.checked_mul(10)?)
}

/// `/proc/<pid>/stat` field 22 (`starttime`), parsed after the last `)`, so a `comm` holding spaces or `)` cannot
/// shift the fields.
pub fn stat_start_time_ticks(text: &str) -> Option<u64> {
    let (_, rest) = text.rsplit_once(')')?;
    // the first field after `)` is field 3 (state), so field 22 is the 20th
    rest.split_whitespace().nth(19)?.parse().ok()
}
