//! Controlled development dumps (S2.11 slice 2, WP-D1-11; the operator and XO rulings of 17 November 2026): the
//! shapes three processes share.
//!
//! - **Who dumps what.** `nv-stx-helper drain-queue` takes a `dev_dump` request ([`crate::helper::HelperAction::DevDump`])
//!   in development mode only, resolves the provider unit's `MainPID` and writes a [`DevDumpRequest`] to
//!   [`DEV_DUMP_REQUEST_DIR`]`/<capture>.json` (root, the target account's group, 0640), then starts [`writer_unit`] (`nvstx-dev-dump@<capture>.service`,
//!   in `nvstx-dev.slice`, the only holder of `CAP_SYS_PTRACE`). That unit runs `nv-stx-helper dev-dump <capture>`,
//!   which reads only that file, re-checks the process's cgroup, and writes `<capture>.core` (a minimal ELF core from
//!   `/proc/<pid>/{maps,mem}`; the process keeps running: no signal, no ptrace stop, no kernel or `core_pattern`
//!   change) and `<capture>.label.json` ([`CaptureLabel`]) in [`DEV_DUMPS_DIR`]`/<capture>/`. The helper then reports
//!   [`DumpReport`] as its result's detail.
//! - **What is dumpable** ([`dumpable_unit`]): an allowlist of exactly one form, the service of a hosted provider
//!   instance, `nv-stx-provider@<instance>.service` with `<instance>` in the closed hostable list AND marked
//!   [`DumpPolicy::NoKeyMaterial`] ([`NO_KEY_MATERIAL_PROVIDERS`]; the XO's ruling of 18 November 2026: a provider can
//!   hold key material itself, so the marker is positive and fails closed). The key-holding
//!   units, the ones shipped with `LimitCORE=0` ([`KEY_HOLDING_UNITS`]; a dump would carry key material, CT-DEP-45),
//!   are refused by name as well, before the allowlist, as defence in depth. Both checks run on the unit NAME, before
//!   any `/proc` file of the target is opened.
//! - **Files.** The request file and the label are strict JSON, every object closed (unknown members refused), parsed
//!   here only.

use std::str::FromStr;

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{CaptureId, DevSessionId, InstallationId};
use serde::Deserialize;
use serde_json::Value;

use crate::helper::HostedInstance;

/// The helper's dump request directory (root 0711): the writer's account opens its own request file, never lists.
pub const DEV_DUMP_REQUEST_DIR: &str = "/run/nv-stx/helper/dev-dump";

/// The development directory (SEAM-19 §3.9: exists only in development mode).
pub const DEV_DIR: &str = "/var/lib/nv-stx/dev";

/// The dumps directory: root `nvstx-agent` 0751. Each capture is a directory in it the helper seals root `nvstx-agent`
/// 0750, its core and label root `nvstx-agent` 0440 (the agent reads them for `dev.dumps.list` and `dev.dumps.fetch`).
pub const DEV_DUMPS_DIR: &str = "/var/lib/nv-stx/dev/dumps";

/// The writer unit template's prefix: `nvstx-dev-dump@<capture>.service`.
pub const WRITER_UNIT_PREFIX: &str = "nvstx-dev-dump@";

/// The hard cap on the bytes of memory a core carries; readable bytes past it are left out and counted.
pub const MAX_CORE_BYTES: u64 = 512 << 20;

/// The most bytes of a core's headers (ELF header, program headers, note), page-aligned: the writer's at most 65,001
/// program headers take 3,641,344.
pub const MAX_CORE_HEADER_BYTES: u64 = 4 << 20;

/// The longest core file the writer can write; a longer one grew after it (a handle its account still held).
pub const MAX_CORE_FILE_BYTES: u64 = MAX_CORE_BYTES + MAX_CORE_HEADER_BYTES;

/// The most seconds one development profile samples (XO, 18 November 2026: synchronous, inside the 8.5 s answer).
pub const MAX_PROFILE_SECONDS: u64 = 5;

/// The highest sampling frequency of a development profile.
pub const MAX_PROFILE_HZ: u64 = 999;

/// The cap `perf record --max-size` puts on a profile file.
pub const MAX_PROFILE_BYTES: u64 = 64 << 20;

/// The largest profile file the writer can leave: perf may finish its last buffer and header past `--max-size`.
pub const MAX_PROFILE_FILE_BYTES: u64 = MAX_PROFILE_BYTES + (4 << 20);

/// The profile writer unit's name prefix: `nvstx-dev-profile@<capture>.service`.
pub const PROFILE_UNIT_PREFIX: &str = "nvstx-dev-profile@";

/// The SEAM-18 class of a development profile.
pub const PROFILE_CLASS: &str = "dev-profile";

/// The profile label's schema.
pub const PROFILE_LABEL_SCHEMA: &str = "nv-stx.profile-label.v1";

/// What a development profile holds: perf samples with frame-pointer call chains (no stack memory is copied).
pub const PROFILE_CONTENTS: [&str; 2] = ["samples", "callchains"];

/// The largest request file and label file.
pub const MAX_FILE_BYTES: u64 = 64 << 10;

/// The most threads a label records.
pub const MAX_LABEL_THREADS: usize = 256;

/// The request file's `schema`.
pub const REQUEST_SCHEMA: &str = "nv-stx.dev-dump-request.v1";

/// The label's `schema`.
pub const LABEL_SCHEMA: &str = "nv-stx.capture-label.v1";

/// The label's SEAM-18 capture class.
pub const CAPTURE_CLASS: &str = "dev-capture";

/// The label's `contents`.
pub const CONTENTS: [&str; 2] = ["memory", "stack"];

/// The key-holding units: exactly those shipped with `LimitCORE=0`
/// (`packaging/{console,kms,lb,meta,storage,verifier}/systemd/`; the TiKV and PD members hold the meta-plane keys and
/// the customer metadata, OQ-D0-17 (B) slice 2). A template (`…@.service`) stands for every instance of it.
pub const KEY_HOLDING_UNITS: [&str; 9] = [
    "nv-stx-console.service",
    "nv-stx-kms.service",
    "nv-stx-lb.service",
    "nvstx-lbworker@.service",
    "nv-stx-pd.service",
    "nv-stx-storage.service",
    "nv-stx-tikv.service",
    "nv-stx-verifier.service",
    "nvstx-worker@.service",
];

/// The provider service unit prefix.
const PROVIDER_SERVICE_PREFIX: &str = "nv-stx-provider@";
/// The provider service unit suffix.
const SERVICE_SUFFIX: &str = ".service";

/// The writer unit of `capture`.
#[must_use]
pub fn writer_unit(capture: CaptureId) -> String {
    format!("{WRITER_UNIT_PREFIX}{capture}{SERVICE_SUFFIX}")
}

/// The service unit of hosted provider instance `instance`.
#[must_use]
pub fn provider_service(instance: HostedInstance) -> String {
    format!(
        "{PROVIDER_SERVICE_PREFIX}{}{SERVICE_SUFFIX}",
        instance.as_str()
    )
}

/// The core file's name in [`DEV_DUMPS_DIR`].
#[must_use]
pub fn core_name(capture: CaptureId) -> String {
    format!("{capture}.core")
}

/// The label file's name in [`DEV_DUMPS_DIR`].
#[must_use]
pub fn label_name(capture: CaptureId) -> String {
    format!("{capture}.label.json")
}

/// The request file's name in [`DEV_DUMP_REQUEST_DIR`].
#[must_use]
pub fn request_name(capture: CaptureId) -> String {
    format!("{capture}.json")
}

/// Whether `unit` is a key-holding unit of [`KEY_HOLDING_UNITS`] or an instance of a key-holding template.
#[must_use]
pub fn key_holding(unit: &str) -> bool {
    KEY_HOLDING_UNITS.iter().any(|k| {
        *k == unit
            || k.strip_suffix("@.service").is_some_and(|stem| {
                unit.strip_prefix(stem)
                    .and_then(|r| r.strip_prefix('@'))
                    .and_then(|r| r.strip_suffix(SERVICE_SUFFIX))
                    .is_some_and(|i| !i.is_empty())
            })
    })
}

/// Whether a provider's process may be dumped (the XO's ruling of 18 November 2026: a provider can hold key material
/// itself, so the dump target is a positive marker, never "any provider"). No default: every provider spec states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DumpPolicy {
    /// The provider handles no secret, credential or key material: its process may be dumped in development mode.
    NoKeyMaterial,
    /// The provider may hold key material (credentials, keys, or a key-holding data host): never dumped.
    Refused,
}

/// The provider instances whose `DumpPolicy` is [`DumpPolicy::NoKeyMaterial`]: the closed list the helper (which does
/// not link the agent's provider specs) checks. The agent's `ProviderSpec::dump` values are pinned to it by a test.
/// `cp-023` (admin, billing, limits and role bindings; no secret, credential or key handling) and `nvi-06-dts` (the
/// read-only DTS telemetry adapter).
pub const NO_KEY_MATERIAL_PROVIDERS: [&str; 2] = ["cp-023", "nvi-06-dts"];

/// The [`DumpPolicy`] of hosted provider `instance`: [`DumpPolicy::NoKeyMaterial`] only for an instance of
/// [`NO_KEY_MATERIAL_PROVIDERS`].
#[must_use]
pub fn dump_policy(instance: HostedInstance) -> DumpPolicy {
    if NO_KEY_MATERIAL_PROVIDERS.contains(&instance.as_str()) {
        DumpPolicy::NoKeyMaterial
    } else {
        DumpPolicy::Refused
    }
}

/// The refusal of a key-holding target: a `LimitCORE=0` unit, or a provider that may hold key material.
pub const KEY_HOLDING_REFUSAL: &str = "a key-holding target (a LimitCORE=0 unit, or a provider that may hold key material) is never dumped";

/// The provider instance of a dumpable unit (module doc): the unit-name deny list first, then the allowlist (a hosted
/// provider's service), then the provider's [`DumpPolicy`]. The refusal names the rule, never the unit.
///
/// # Errors
/// The rule `unit` breaks.
pub fn dumpable_unit(unit: &str) -> Result<HostedInstance, &'static str> {
    // CT-DEP-45: a key-holding unit's process carries key material; refused by name before anything else
    if key_holding(unit) {
        return Err(KEY_HOLDING_REFUSAL);
    }
    let instance = unit
        .strip_prefix(PROVIDER_SERVICE_PREFIX)
        .and_then(|r| r.strip_suffix(SERVICE_SUFFIX))
        .and_then(|i| HostedInstance::from_str(i).ok())
        .ok_or("only a hosted provider's service nv-stx-provider@<instance>.service is dumpable")?;
    // fail closed: only a provider marked as holding no key material
    if dump_policy(instance) != DumpPolicy::NoKeyMaterial {
        return Err(KEY_HOLDING_REFUSAL);
    }
    Ok(instance)
}

/// Why a dump file does not read. The message names the rule, never a value from the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInvalid(pub &'static str);

impl std::fmt::Display for FileInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dev dump file: {}", self.0)
    }
}

impl std::error::Error for FileInvalid {}

fn strict(bytes: &[u8]) -> Result<Value, FileInvalid> {
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_FILE_BYTES) {
        return Err(FileInvalid("the file is larger than it can be"));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| FileInvalid("not UTF-8"))?;
    crate::strict_json::parse(s).map_err(|_| FileInvalid("not strict JSON"))
}

fn parsed<T: FromStr>(s: &str, rule: &'static str) -> Result<T, FileInvalid> {
    s.parse().map_err(|_| FileInvalid(rule))
}

fn epoch(n: u64) -> Result<DevelopmentEpoch, FileInvalid> {
    DevelopmentEpoch::new(n).ok_or(FileInvalid("development_epoch is 0"))
}

/// The writer's request file (module doc): what the helper resolved, for one capture. The writer reads nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDumpRequest {
    /// The capture; the file is [`request_name`].
    pub capture_id: CaptureId,
    /// The unit's `MainPID` as the helper read it.
    pub pid: u32,
    /// The provider instance; the unit is [`provider_service`] of it.
    pub instance: HostedInstance,
    /// The installation whose deciding record runs the instance.
    pub installation_id: InstallationId,
    /// The admitted release of that record, if known.
    pub release: Option<ArtifactDigest>,
    /// The development epoch the helper checked.
    pub development_epoch: DevelopmentEpoch,
    /// The development session that asked.
    pub session: DevSessionId,
    /// `Some` for a profile (S2.11 slice 3: `nvstx-dev-profile@<capture>` runs `perf record` with it), `None` for a dump.
    pub profile: Option<ProfileSpec>,
}

/// What one development profile samples (S2.11 slice 3): seconds 1..=[`MAX_PROFILE_SECONDS`] at 1..=[`MAX_PROFILE_HZ`]
/// samples per second, both checked wherever a spec is made or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileSpec {
    seconds: u64,
    hz: u64,
}

impl ProfileSpec {
    /// A spec, or `None` when either value is out of its range.
    #[must_use]
    pub fn new(seconds: u64, hz: u64) -> Option<Self> {
        ((1..=MAX_PROFILE_SECONDS).contains(&seconds) && (1..=MAX_PROFILE_HZ).contains(&hz))
            .then_some(Self { seconds, hz })
    }

    /// The seconds sampled.
    #[must_use]
    pub fn seconds(self) -> u64 {
        self.seconds
    }

    /// The samples per second.
    #[must_use]
    pub fn hz(self) -> u64 {
        self.hz
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    seconds: u64,
    hz: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    schema: String,
    capture_id: String,
    pid: u32,
    unit: String,
    instance: String,
    installation_id: String,
    release: Option<String>,
    development_epoch: u64,
    session: String,
    #[serde(default)]
    profile: Option<RawProfile>,
}

impl DevDumpRequest {
    /// The unit the request names.
    #[must_use]
    pub fn unit(&self) -> String {
        provider_service(self.instance)
    }

    /// The file's JSON bytes.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::json!({
            "schema": REQUEST_SCHEMA,
            "capture_id": self.capture_id.to_string(),
            "pid": self.pid,
            "unit": self.unit(),
            "instance": self.instance.as_str(),
            "installation_id": self.installation_id.to_string(),
            "release": self.release.map(|r| r.to_string()),
            "development_epoch": self.development_epoch.get(),
            "session": self.session.to_string(),
            "profile": self.profile.map(|p| serde_json::json!({"seconds": p.seconds, "hz": p.hz})),
        })
        .to_string()
        .into_bytes()
    }

    /// Reads a request file. The unit must be dumpable ([`dumpable_unit`]) and name the request's instance.
    ///
    /// # Errors
    /// [`FileInvalid`] for anything but one well-formed request.
    pub fn parse(bytes: &[u8]) -> Result<Self, FileInvalid> {
        let raw: RawRequest = serde_json::from_value(strict(bytes)?)
            .map_err(|_| FileInvalid("not the dump request shape"))?;
        if raw.schema != REQUEST_SCHEMA {
            return Err(FileInvalid("unknown schema"));
        }
        let instance = dumpable_unit(&raw.unit).map_err(FileInvalid)?;
        if instance.as_str() != raw.instance {
            return Err(FileInvalid("unit and instance disagree"));
        }
        if raw.pid <= 1 {
            return Err(FileInvalid("pid is not a process of a unit"));
        }
        Ok(Self {
            capture_id: parsed(&raw.capture_id, "capture_id is not a capture ID")?,
            pid: raw.pid,
            instance,
            installation_id: parsed(
                &raw.installation_id,
                "installation_id is not an installation ID",
            )?,
            release: raw
                .release
                .map(|r| parsed(&r, "release is not an artifact digest"))
                .transpose()?,
            development_epoch: epoch(raw.development_epoch)?,
            session: parsed(&raw.session, "session is not a development session ID")?,
            profile: raw
                .profile
                .map(|p| {
                    ProfileSpec::new(p.seconds, p.hz)
                        .ok_or(FileInvalid("profile seconds or hz out of range"))
                })
                .transpose()?,
        })
    }
}

/// One thread's registers as `/proc/<pid>/task/<tid>/syscall` shows them without ptrace: the stack and program counter
/// of a thread blocked in a system call, `None` for a running thread (the file says `running`) or one that is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadRegs {
    /// The thread ID.
    pub tid: u32,
    /// The stack pointer.
    pub sp: Option<u64>,
    /// The program counter.
    pub pc: Option<u64>,
}

/// The profile writer unit of a capture: `nvstx-dev-profile@<capture>.service`.
#[must_use]
pub fn profile_unit(capture: CaptureId) -> String {
    format!("{PROFILE_UNIT_PREFIX}{capture}.service")
}

/// A profile's file name in its capture directory: `<capture>.perf.data`.
#[must_use]
pub fn profile_name(capture: CaptureId) -> String {
    format!("{capture}.perf.data")
}

/// The SEAM-18 label of one development profile (`<capture>.label.json`, written by the helper itself, as root, after
/// the profile writer exits: unlike a dump's, the account never writes it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileLabel {
    /// The capture.
    pub capture_id: CaptureId,
    /// The development session that asked.
    pub session: DevSessionId,
    /// The development epoch the profile was taken in.
    pub development_epoch: DevelopmentEpoch,
    /// The provider instance; the unit is [`provider_service`] of it.
    pub instance: HostedInstance,
    /// The installation.
    pub installation_id: InstallationId,
    /// The admitted release, if known.
    pub release: Option<ArtifactDigest>,
    /// The process sampled.
    pub pid: u32,
    /// What was sampled, as the writer ran it.
    pub spec: ProfileSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfileLabel {
    schema: String,
    capture_id: String,
    class: String,
    session: String,
    development_epoch: u64,
    target: RawProfileTarget,
    contents: Vec<String>,
    may_contain_secrets: bool,
    seconds: u64,
    hz: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfileTarget {
    unit: String,
    instance: String,
    installation_id: String,
    release: Option<String>,
    pid: u32,
}

impl ProfileLabel {
    /// The label's JSON bytes (`class` [`PROFILE_CLASS`], `contents` [`PROFILE_CONTENTS`], `may_contain_secrets` always
    /// true: call chains name the process's mappings and addresses; nv-stx3, 18 November 2026).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::json!({
            "schema": PROFILE_LABEL_SCHEMA,
            "capture_id": self.capture_id.to_string(),
            "class": PROFILE_CLASS,
            "session": self.session.to_string(),
            "development_epoch": self.development_epoch.get(),
            "target": {
                "unit": provider_service(self.instance),
                "instance": self.instance.as_str(),
                "installation_id": self.installation_id.to_string(),
                "release": self.release.map(|r| r.to_string()),
                "pid": self.pid,
            },
            "contents": PROFILE_CONTENTS,
            "may_contain_secrets": true,
            "seconds": self.spec.seconds,
            "hz": self.spec.hz,
        })
        .to_string()
        .into_bytes()
    }

    /// Reads a profile label file.
    ///
    /// # Errors
    /// [`FileInvalid`] for anything but one well-formed profile label.
    pub fn parse(bytes: &[u8]) -> Result<Self, FileInvalid> {
        let raw: RawProfileLabel = serde_json::from_value(strict(bytes)?)
            .map_err(|_| FileInvalid("not the profile label shape"))?;
        if raw.schema != PROFILE_LABEL_SCHEMA {
            return Err(FileInvalid("unknown schema"));
        }
        if raw.class != PROFILE_CLASS
            || raw.contents != PROFILE_CONTENTS
            || !raw.may_contain_secrets
        {
            return Err(FileInvalid(
                "class, contents or may_contain_secrets is not the dev profile's",
            ));
        }
        let instance = dumpable_unit(&raw.target.unit).map_err(FileInvalid)?;
        if instance.as_str() != raw.target.instance {
            return Err(FileInvalid("unit and instance disagree"));
        }
        Ok(Self {
            capture_id: parsed(&raw.capture_id, "capture_id is not a capture ID")?,
            session: parsed(&raw.session, "session is not a development session ID")?,
            development_epoch: epoch(raw.development_epoch)?,
            instance,
            installation_id: parsed(
                &raw.target.installation_id,
                "installation_id is not an installation ID",
            )?,
            release: raw
                .target
                .release
                .map(|r| parsed(&r, "release is not an artifact digest"))
                .transpose()?,
            pid: raw.target.pid,
            spec: ProfileSpec::new(raw.seconds, raw.hz)
                .ok_or(FileInvalid("seconds or hz out of range"))?,
        })
    }
}

/// What the helper reports for an executed `dev_profile`: the capture, the profile file's size and SHA-256 as the helper
/// read the file back, and the spec the writer ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileReport {
    /// The capture.
    pub capture_id: CaptureId,
    /// The profile file's size in bytes.
    pub size: u64,
    /// The profile file's SHA-256.
    pub sha256: [u8; 32],
    /// What was sampled.
    pub spec: ProfileSpec,
}

impl ProfileReport {
    /// The detail text: `dev_profile <cp_…> size=<n> sha256=<64 hex> seconds=<n> hz=<n>`.
    #[must_use]
    pub fn to_detail(&self) -> String {
        let hex: String = self.sha256.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "dev_profile {} size={} sha256={hex} seconds={} hz={}",
            self.capture_id, self.size, self.spec.seconds, self.spec.hz
        )
    }

    /// Reads [`Self::to_detail`]'s form, and nothing else.
    #[must_use]
    pub fn from_detail(detail: &str) -> Option<Self> {
        let mut w = detail.split(' ');
        let (Some("dev_profile"), Some(cp), Some(size), Some(sha), Some(secs), Some(hz), None) = (
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
        ) else {
            return None;
        };
        let num = |s: &str, k: &str| -> Option<u64> {
            let d = s.strip_prefix(k)?;
            (!d.is_empty()
                && (d == "0" || !d.starts_with('0'))
                && d.bytes().all(|b| b.is_ascii_digit()))
            .then(|| d.parse().ok())
            .flatten()
        };
        let hex = sha.strip_prefix("sha256=")?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut sha256 = [0u8; 32];
        for (o, &[h, l]) in sha256.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            let n = |c: u8| (c as char).to_digit(16).and_then(|v| u8::try_from(v).ok());
            *o = n(h)? << 4 | n(l)?;
        }
        Some(Self {
            capture_id: cp.parse().ok()?,
            size: num(size, "size=")?,
            sha256,
            spec: ProfileSpec::new(num(secs, "seconds=")?, num(hz, "hz=")?)?,
        })
    }
}

/// The SEAM-18 capture label of one dump (`<capture>.label.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureLabel {
    /// The capture.
    pub capture_id: CaptureId,
    /// The development session that asked.
    pub session: DevSessionId,
    /// The development epoch the capture was taken in.
    pub development_epoch: DevelopmentEpoch,
    /// The provider instance; the unit is [`provider_service`] of it.
    pub instance: HostedInstance,
    /// The installation.
    pub installation_id: InstallationId,
    /// The admitted release, if known.
    pub release: Option<ArtifactDigest>,
    /// The GNU build ID of `/proc/<pid>/exe`, if readable (lowercase hex).
    pub build_id: Option<String>,
    /// The process dumped.
    pub pid: u32,
    /// The `PT_LOAD` segments of the core (one per mapping chosen).
    pub segments: u64,
    /// Readable bytes the size cap left out.
    pub truncated_bytes: u64,
    /// Mappings whose read failed or came back short (each left empty).
    pub unreadable_segments: u64,
    /// Per thread, its registers (at most [`MAX_LABEL_THREADS`]).
    pub threads: Vec<ThreadRegs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLabel {
    schema: String,
    capture_id: String,
    class: String,
    session: String,
    development_epoch: u64,
    target: RawTarget,
    contents: Vec<String>,
    may_contain_secrets: bool,
    segments: u64,
    truncated_bytes: u64,
    unreadable_segments: u64,
    threads: Vec<RawThread>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    unit: String,
    instance: String,
    installation_id: String,
    release: Option<String>,
    build_id: Option<String>,
    pid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawThread {
    tid: u32,
    sp: Option<String>,
    pc: Option<String>,
}

fn hex_u64(v: Option<u64>) -> Value {
    v.map_or(Value::Null, |n| Value::String(format!("0x{n:x}")))
}

fn read_hex_u64(s: Option<String>) -> Result<Option<u64>, FileInvalid> {
    s.map(|t| {
        t.strip_prefix("0x")
            .filter(|h| !h.is_empty() && h.len() <= 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .ok_or(FileInvalid("a thread register is not 0x-prefixed hex"))
    })
    .transpose()
}

fn build_id_ok(b: &str) -> bool {
    (2..=128).contains(&b.len())
        && b.len().is_multiple_of(2)
        && b.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl CaptureLabel {
    /// The label's JSON bytes: the SEAM-18 capture label fields (`class` [`CAPTURE_CLASS`], `contents` [`CONTENTS`],
    /// `may_contain_secrets` always true), the target, the counts and the threads.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let threads: Vec<Value> = self
            .threads
            .iter()
            .map(|t| serde_json::json!({"tid": t.tid, "sp": hex_u64(t.sp), "pc": hex_u64(t.pc)}))
            .collect();
        serde_json::json!({
            "schema": LABEL_SCHEMA,
            "capture_id": self.capture_id.to_string(),
            "class": CAPTURE_CLASS,
            "session": self.session.to_string(),
            "development_epoch": self.development_epoch.get(),
            "target": {
                "unit": provider_service(self.instance),
                "instance": self.instance.as_str(),
                "installation_id": self.installation_id.to_string(),
                "release": self.release.map(|r| r.to_string()),
                "build_id": self.build_id,
                "pid": self.pid,
            },
            "contents": CONTENTS,
            "may_contain_secrets": true,
            "segments": self.segments,
            "truncated_bytes": self.truncated_bytes,
            "unreadable_segments": self.unreadable_segments,
            "threads": threads,
        })
        .to_string()
        .into_bytes()
    }

    /// Reads a label file.
    ///
    /// # Errors
    /// [`FileInvalid`] for anything but one well-formed label.
    pub fn parse(bytes: &[u8]) -> Result<Self, FileInvalid> {
        let raw: RawLabel = serde_json::from_value(strict(bytes)?)
            .map_err(|_| FileInvalid("not the capture label shape"))?;
        if raw.schema != LABEL_SCHEMA {
            return Err(FileInvalid("unknown schema"));
        }
        if raw.class != CAPTURE_CLASS || raw.contents != CONTENTS || !raw.may_contain_secrets {
            return Err(FileInvalid(
                "class, contents or may_contain_secrets is not the dev capture's",
            ));
        }
        let instance = dumpable_unit(&raw.target.unit).map_err(FileInvalid)?;
        if instance.as_str() != raw.target.instance {
            return Err(FileInvalid("unit and instance disagree"));
        }
        if raw
            .target
            .build_id
            .as_deref()
            .is_some_and(|b| !build_id_ok(b))
        {
            return Err(FileInvalid("build_id is not lowercase hex"));
        }
        if raw.threads.len() > MAX_LABEL_THREADS {
            return Err(FileInvalid("too many threads"));
        }
        let threads = raw
            .threads
            .into_iter()
            .map(|t| {
                Ok(ThreadRegs {
                    tid: t.tid,
                    sp: read_hex_u64(t.sp)?,
                    pc: read_hex_u64(t.pc)?,
                })
            })
            .collect::<Result<Vec<_>, FileInvalid>>()?;
        Ok(Self {
            capture_id: parsed(&raw.capture_id, "capture_id is not a capture ID")?,
            session: parsed(&raw.session, "session is not a development session ID")?,
            development_epoch: epoch(raw.development_epoch)?,
            instance,
            installation_id: parsed(
                &raw.target.installation_id,
                "installation_id is not an installation ID",
            )?,
            release: raw
                .target
                .release
                .map(|r| parsed(&r, "release is not an artifact digest"))
                .transpose()?,
            build_id: raw.target.build_id,
            pid: raw.target.pid,
            segments: raw.segments,
            truncated_bytes: raw.truncated_bytes,
            unreadable_segments: raw.unreadable_segments,
            threads,
        })
    }
}

/// What the helper reports for an executed `dev_dump` (its result's `detail`): the capture, the core file's size and
/// SHA-256 as the helper read the file back, and the label's counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpReport {
    /// The capture.
    pub capture_id: CaptureId,
    /// The core file's size in bytes.
    pub size: u64,
    /// The core file's SHA-256.
    pub sha256: [u8; 32],
    /// Readable bytes the size cap left out.
    pub truncated_bytes: u64,
    /// Mappings left empty.
    pub unreadable_segments: u64,
}

impl DumpReport {
    /// The detail text: `dev_dump <cp_…> size=<n> sha256=<64 hex> truncated_bytes=<n> unreadable_segments=<n>`.
    #[must_use]
    pub fn to_detail(&self) -> String {
        let hex: String = self.sha256.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "dev_dump {} size={} sha256={hex} truncated_bytes={} unreadable_segments={}",
            self.capture_id, self.size, self.truncated_bytes, self.unreadable_segments
        )
    }

    /// Reads [`Self::to_detail`]'s form, and nothing else.
    #[must_use]
    pub fn from_detail(detail: &str) -> Option<Self> {
        let mut w = detail.split(' ');
        let (Some("dev_dump"), Some(cp), Some(size), Some(sha), Some(trunc), Some(unread), None) = (
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
            w.next(),
        ) else {
            return None;
        };
        let num = |s: &str, k: &str| -> Option<u64> {
            let d = s.strip_prefix(k)?;
            // canonical decimal: no sign, no leading zero
            (!d.is_empty()
                && (d == "0" || !d.starts_with('0'))
                && d.bytes().all(|b| b.is_ascii_digit()))
            .then(|| d.parse().ok())
            .flatten()
        };
        let hex = sha.strip_prefix("sha256=")?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return None;
        }
        let mut sha256 = [0u8; 32];
        for (out, pair) in sha256.iter_mut().zip(hex.as_bytes().chunks(2)) {
            *out = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        let capture_id: CaptureId = cp.parse().ok()?;
        // the canonical text only
        if capture_id.to_string() != cp {
            return None;
        }
        Some(Self {
            capture_id,
            size: num(size, "size=")?,
            sha256,
            truncated_bytes: num(trunc, "truncated_bytes=")?,
            unreadable_segments: num(unread, "unreadable_segments=")?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )] // test module; SEAM-01 §3.11
    use super::*;

    fn cp() -> CaptureId {
        CaptureId::from_bytes([0x41; 16]).unwrap()
    }

    fn label() -> CaptureLabel {
        CaptureLabel {
            capture_id: cp(),
            session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
            development_epoch: DevelopmentEpoch::new(3).unwrap(),
            instance: "cp-023".parse().unwrap(),
            installation_id: InstallationId::from_bytes([0x43; 16]).unwrap(),
            release: Some(ArtifactDigest([0xab; 32])),
            build_id: Some("0123abcd".into()),
            pid: 4242,
            segments: 9,
            truncated_bytes: 4096,
            unreadable_segments: 1,
            threads: vec![
                ThreadRegs {
                    tid: 4242,
                    sp: Some(0x7ffd_0000_1000),
                    pc: Some(0x5555_0000_2000),
                },
                ThreadRegs {
                    tid: 4243,
                    sp: None,
                    pc: None,
                },
            ],
        }
    }

    /// DENY: every LimitCORE=0 unit, an instance of a key-holding template, the provider socket, a role unit and
    /// anything outside the closed hostable list. ALLOW: each hostable provider's service.
    #[test]
    fn only_a_hosted_providers_service_is_dumpable() {
        for unit in KEY_HOLDING_UNITS {
            assert!(key_holding(unit), "{unit}");
            assert!(
                dumpable_unit(unit).unwrap_err().contains("key-holding"),
                "{unit}"
            );
        }
        for unit in [
            "nvstx-worker@3.service",
            "nvstx-lbworker@cp-023.service",
            // a provider-shaped name that is also an instance of a key-holding template is still refused by name
        ] {
            assert!(
                dumpable_unit(unit).unwrap_err().contains("key-holding"),
                "{unit}"
            );
        }
        for unit in [
            "nv-stx-provider@cp-023.socket",
            "nv-stx-provider@cp-022.service",
            "nv-stx-provider@.service",
            "nv-stx-provider@cp-023.service.d",
            "nv-stx-agent.service",
            "nv-stx-helper.service",
            "nvstx-dev-dump@cp_00000000000000000000000000.service",
            "",
        ] {
            assert!(
                dumpable_unit(unit)
                    .unwrap_err()
                    .contains("only a hosted provider"),
                "{unit}"
            );
        }
        // the positive marker: only cp-023 and nvi-06-dts; every other hostable provider is refused as key-holding
        for i in crate::bootstrap::HOSTABLE_PROVIDERS {
            let unit = format!("nv-stx-provider@{i}.service");
            if NO_KEY_MATERIAL_PROVIDERS.contains(i) {
                assert_eq!(dumpable_unit(&unit).unwrap().as_str(), *i);
            } else {
                assert_eq!(dumpable_unit(&unit), Err(KEY_HOLDING_REFUSAL), "{unit}");
            }
        }
        for i in ["cp-020", "cp-006", "cp-005", "authn-reference"] {
            assert_eq!(dump_policy(i.parse().unwrap()), DumpPolicy::Refused, "{i}");
        }
        assert_eq!(
            dumpable_unit("nv-stx-provider@cp-005.service"),
            Err(KEY_HOLDING_REFUSAL)
        );
    }

    /// The deny list is exactly the units the repository ships with `LimitCORE=0` (an independent oracle: the unit
    /// files themselves, not this list).
    #[test]
    fn the_deny_list_is_every_shipped_limitcore_0_unit() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging");
        let mut found = Vec::new();
        for pkg in std::fs::read_dir(&root).unwrap() {
            let dir = pkg.unwrap().path().join("systemd");
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in entries {
                let p = e.unwrap().path();
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                if text.lines().any(|l| l.trim() == "LimitCORE=0") {
                    found.push(p.file_name().unwrap().to_string_lossy().into_owned());
                }
            }
        }
        found.sort();
        let mut want: Vec<String> = KEY_HOLDING_UNITS.iter().map(|s| (*s).to_owned()).collect();
        want.sort();
        assert_eq!(found, want);
    }

    #[test]
    fn a_request_round_trips_and_refuses_every_other_shape() {
        let r = DevDumpRequest {
            capture_id: cp(),
            pid: 4242,
            instance: "cp-023".parse().unwrap(),
            installation_id: InstallationId::from_bytes([0x43; 16]).unwrap(),
            release: None,
            development_epoch: DevelopmentEpoch::new(2).unwrap(),
            session: DevSessionId::from_bytes([0x42; 16]).unwrap(),
            profile: None,
        };
        assert_eq!(DevDumpRequest::parse(&r.to_json()).unwrap(), r);
        // a profile's request round trips; a spec out of range does not read
        let pr = DevDumpRequest {
            profile: ProfileSpec::new(5, 999),
            ..r.clone()
        };
        assert_eq!(DevDumpRequest::parse(&pr.to_json()).unwrap(), pr);
        for (sec, hz) in [(0, 99), (6, 99), (1, 0), (1, 1000)] {
            let mut w: Value = serde_json::from_slice(&pr.to_json()).unwrap();
            w["profile"] = serde_json::json!({"seconds": sec, "hz": hz});
            assert!(
                DevDumpRequest::parse(w.to_string().as_bytes()).is_err(),
                "{sec} {hz}"
            );
        }
        let v: Value = serde_json::from_slice(&r.to_json()).unwrap();
        let bad = |f: &dyn Fn(&mut Value)| {
            let mut w = v.clone();
            f(&mut w);
            DevDumpRequest::parse(w.to_string().as_bytes()).unwrap_err()
        };
        bad(&|w| w["extra"] = Value::Bool(true));
        bad(&|w| w["schema"] = "x".into());
        bad(&|w| w["unit"] = "nv-stx-kms.service".into());
        bad(&|w| w["unit"] = "nv-stx-provider@cp-020.service".into());
        bad(&|w| w["pid"] = 1.into());
        bad(&|w| w["development_epoch"] = 0.into());
        bad(&|w| w["capture_id"] = "cp_X".into());
        // a duplicate key is refused (strict JSON)
        let dup = String::from_utf8(r.to_json())
            .unwrap()
            .replacen("{", "{\"pid\":7,", 1);
        assert!(DevDumpRequest::parse(dup.as_bytes()).is_err());
    }

    #[test]
    fn a_label_round_trips_with_the_seam_18_capture_fields() {
        let l = label();
        let bytes = l.to_json();
        assert_eq!(CaptureLabel::parse(&bytes).unwrap(), l);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["class"], "dev-capture");
        assert_eq!(v["may_contain_secrets"], true);
        assert_eq!(v["contents"], serde_json::json!(["memory", "stack"]));
        assert_eq!(v["target"]["unit"], "nv-stx-provider@cp-023.service");
        assert_eq!(v["threads"][0]["pc"], "0x555500002000");
        assert_eq!(v["threads"][1]["sp"], Value::Null);
        let bad = |f: &dyn Fn(&mut Value)| {
            let mut w = v.clone();
            f(&mut w);
            CaptureLabel::parse(w.to_string().as_bytes()).unwrap_err()
        };
        bad(&|w| w["may_contain_secrets"] = false.into());
        bad(&|w| w["class"] = "x".into());
        bad(&|w| w["target"]["unit"] = "nv-stx-storage.service".into());
        bad(&|w| w["target"]["extra"] = 1.into());
        bad(&|w| w["target"]["build_id"] = "XYZ".into());
        bad(&|w| w["threads"][0]["pc"] = "12".into());
    }

    #[test]
    fn a_report_reads_back_only_its_own_form() {
        let r = DumpReport {
            capture_id: cp(),
            size: 123_456,
            sha256: [0x5a; 32],
            truncated_bytes: 0,
            unreadable_segments: 2,
        };
        let d = r.to_detail();
        assert_eq!(DumpReport::from_detail(&d), Some(r));
        for bad in [
            d.replace("size=123456", "size=0123456"),
            d.replace("size=", "sise="),
            d.replace("5a5a", "5A5A"),
            format!("{d} x"),
            d.replacen("dev_dump", "dump", 1),
            String::new(),
        ] {
            assert_eq!(DumpReport::from_detail(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_writer_unit_is_the_template_instance() {
        assert_eq!(
            writer_unit(cp()),
            format!("nvstx-dev-dump@{}.service", cp())
        );
        assert!(!key_holding(&writer_unit(cp())));
    }
}
