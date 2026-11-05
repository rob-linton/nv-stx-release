//! `card-guard` contract and rules (WP-M0-03 tasks 2-3; M0 plan §6.5; operator decision, 1 November 2026 (D25)).
//!
//! Tool-internal types shared by the card-side wrapper (`examples/card-guard`) and the driver-side runner: the run
//! definition the wrapper is started with, one sample per second, and the result it writes. The rules here are pure,
//! so every trigger is unit-tested against fixture values; the example only gathers samples and acts on them.
//!
//! Thermal run control is throttle-only (D25): temperatures are recorded as information and never stop a run; a
//! throttle signal pulls the run back (`PulledBack`, label `throttled`, NoData). The non-thermal aborts of M0 §6.5
//! (NVMe loss or reset, mlx5 fatal, the F32 memory/disk/service triggers, a stale source, a missed heartbeat, the
//! definition's maximum duration) are unchanged.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema ID of a run definition (tool-internal, not a SEAM-01 record).
pub const RUN_DEFINITION: &str = "nv-stx.m0.card-guard.run-definition.v1";
/// Schema ID of a guard result (tool-internal).
pub const GUARD_RESULT: &str = "nv-stx.m0.card-guard.result.v1";

/// Platform units whose restart aborts a run (M0 F32), sampled for `NRestarts` and `ActiveEnterTimestamp`.
pub const PLATFORM_UNITS: &[&str] = &["kubelet", "containerd", "ovs-vswitchd", "dmsd", "ssh"];

/// Default kernel-log throttle patterns: the XO rule's "kernel or mlx5 thermal or throttle messages"
/// (case-insensitive substrings). Read from run start only. Measured on fsp01 at idle on 1 November 2026: no mlx5
/// `temp_warn` in 3 h 35 min since boot (the only matches are boot-time zone registrations, before any run). The
/// rate is re-measured before each counted campaign (M0 WP-M0-03 task 3).
pub const DEFAULT_KLOG_THROTTLE_PATTERNS: &[&str] = &[
    "thermal",
    "throttl",
    "temp_warn",
    "high temperature",
    "overheat",
];

fn default_heartbeat() -> u64 {
    15
}
fn default_grace() -> u64 {
    5
}
fn default_psi_full() -> f64 {
    10.0
}
/// The stated margin above the T2 idle rate [PROPOSED; operator decision, 1 November 2026, 13:28].
pub const DEFAULT_T2_RATE_MARGIN: f64 = 0.10;

fn default_t2_margin() -> f64 {
    DEFAULT_T2_RATE_MARGIN
}

/// Largest accepted T2 idle rate: T2 time cannot grow faster than wall time; 5 % covers the pre-check's ±1 s
/// counter quantisation over 60 s.
pub const MAX_T2_IDLE_RATE: f64 = 1.05;

fn default_patterns() -> Vec<String> {
    DEFAULT_KLOG_THROTTLE_PATTERNS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}
fn default_units() -> Vec<String> {
    PLATFORM_UNITS.iter().map(|s| (*s).to_owned()).collect()
}

/// The definition `card-guard run` is started with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunDefinition {
    /// Always [`RUN_DEFINITION`].
    pub schema: String,
    /// Run identifier (copied into the result and the run record).
    pub run_id: String,
    /// Workload argv; `argv[0]` is a path in the scratch directory or an absolute path.
    pub workload: Vec<String>,
    /// Scratch directory for `samples.jsonl` and `result.json`.
    pub out_dir: String,
    /// Maximum duration in seconds (no fixed cap on fsp01, D25; each definition names its own).
    pub max_duration_s: u64,
    /// Heartbeat timeout in seconds; no stdin line within it (or EOF) kills the run (M0 §11 V05).
    #[serde(default = "default_heartbeat")]
    pub heartbeat_timeout_s: u64,
    /// SIGTERM-to-SIGKILL grace in seconds.
    #[serde(default = "default_grace")]
    pub grace_s: u64,
    /// systemd units to stop after the process group is killed; each must be `nv-stx-*` or in `created_units`.
    #[serde(default)]
    pub stop_units: Vec<String>,
    /// Units the run itself created (and may therefore stop).
    #[serde(default)]
    pub created_units: Vec<String>,
    /// Units and slices whose IP accounting counters the guard reads at the start and the end of the run
    /// (SEAM-19 §3.23, WP-D0-04 task 11): each `nv-stx-*`, `nvstx*.slice` or in `created_units`. Empty (the default,
    /// left out when serialized so an older guard still reads the definition) reads nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_accounting_units: Vec<String>,
    /// The run uses the NVMe-oF data disk; its controller must stay present.
    #[serde(default)]
    pub uses_data_disk: bool,
    /// Subsystem NQN of the NVMe-oF data disk, required when `uses_data_disk`.
    #[serde(default)]
    pub data_nqn: Option<String>,
    /// Mount point of the data disk, for the free-space floor.
    #[serde(default)]
    pub data_mount: Option<String>,
    /// MemAvailable floor in KiB (kubelet `memory.available` plus the preset reserve, WP-M0-04 task 4).
    pub mem_floor_kib: u64,
    /// `/proc/pressure/memory` `full avg10` abort threshold ([PROPOSED] 10 %).
    #[serde(default = "default_psi_full")]
    pub psi_full_avg10_max: f64,
    /// Root free-space floor in percent (kubelet nodefs floor).
    pub root_free_floor_pct: f64,
    /// Data-disk free-space floor in percent (OD-MD-21), when `uses_data_disk`.
    #[serde(default)]
    pub data_free_floor_pct: Option<f64>,
    /// Allowed growth of the boot-NVMe T1 thermal-management time per second of run (the idle baseline; 0 = any
    /// growth is a throttle signal, the XO rule of 1 November 2026).
    #[serde(default)]
    pub nvme_t1_idle_rate: f64,
    /// Pre-window idle growth rate of the boot-NVMe T2 thermal-management time (seconds per second), measured by the
    /// window pre-check (two smart-log reads 60 s apart). `None` keeps the earlier rule: any T2-time growth is a
    /// throttle signal. With a rate, the signal is T2 time growing faster than `rate + nvme_t2_rate_margin` (operator
    /// decision, 1 November 2026, /blockers 13:28 "Relax the guard").
    #[serde(default)]
    pub nvme_t2_idle_rate: Option<f64>,
    /// The stated margin above the T2 idle rate, in seconds per second [PROPOSED 0.10].
    #[serde(default = "default_t2_margin")]
    pub nvme_t2_rate_margin: f64,
    /// What a throttle signal does: `stop` pulls the run back (D25 pull-back; the run is NoData through its guard
    /// probe), `label` keeps going and labels the run `throttled` (a functional CT keeps its outcome and the run is
    /// excluded from statistics only, SEAM-01 §3.20 `labels`; SEAM-01 owner re-review of #47).
    #[serde(default)]
    pub on_throttle: OnThrottle,
    /// Kernel-log throttle patterns (case-insensitive substrings).
    #[serde(default = "default_patterns")]
    pub klog_throttle_patterns: Vec<String>,
    /// Platform units watched for restarts.
    #[serde(default = "default_units")]
    pub platform_units: Vec<String>,
    /// Test only: prefix for every `/sys`, `/proc` and `/dev` path. Recorded in the result, so a fixture run can
    /// never pass as a card run. The driver-side runner never sets it.
    #[serde(default)]
    pub fixture_root: Option<String>,
    /// Guard profile (SEAM-19 §3.28.3). `card` (the default, so every existing definition is unchanged) or `host`.
    #[serde(default)]
    pub guard_profile: GuardProfile,
    /// `host` only: the guard device, the NVMe namespace the run writes to (`/dev/nvmeXnY`). A path, never a serial,
    /// so no serial reaches a record. `card` refuses it: the card profile guards `nvme0`.
    #[serde(default)]
    pub guard_device: Option<String>,
    /// `host` only: the guard device exposes no smart-log, and the run may proceed recording
    /// `nvme-smart-log-not-exposed` (§3.28.3). Without it an unreadable smart-log aborts `source-unreadable`.
    #[serde(default)]
    pub smart_log_not_exposed_ok: bool,
    /// `host` only: the NVMe controller model strings qualified as instance store (§3.28.4, CT-DEP-74). Empty means
    /// no device is eligible. The EBS model is refused even when listed.
    #[serde(default)]
    pub instance_store_models: Vec<String>,
}

/// The guard profile (SEAM-19 §3.28.3; INV-DEP-59).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardProfile {
    /// The BlueField card: `nvme0` boot NVMe, `devlink` and the mlx5 `fw_fatal` abort, the boot-NVMe rules of D25 and
    /// D31-D34.
    #[default]
    Card,
    /// A generic host: a configured guard device, no `devlink` or mlx5 patterns.
    Host,
}

/// The `nvme-smart-log` source value `card-guard` records when a `host` definition allowed a guard device with no
/// smart-log (`smart_log_not_exposed_ok`, §3.28.3): the run proceeded and no NVMe thermal rule applied.
pub const SMART_LOG_NOT_EXPOSED: &str = "nvme-smart-log-not-exposed";

/// The NVMe controller model string of an Amazon EBS volume. Never a data device (INV-DEP-60).
pub const EBS_NVME_MODEL: &str = "Amazon Elastic Block Store";

/// The class of an NVMe data-device candidate (SEAM-19 §3.28.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    /// The model string is on the qualified instance-store list.
    InstanceStore,
    /// An Amazon EBS volume.
    Ebs,
    /// Anything else, including an unreadable model.
    Unknown,
}

impl DeviceClass {
    /// The class's name in a start-failure reason.
    pub fn name(self) -> &'static str {
        match self {
            DeviceClass::InstanceStore => "instance-store",
            DeviceClass::Ebs => "ebs",
            DeviceClass::Unknown => "unknown",
        }
    }
}

/// Splits a guard device path `/dev/nvme<N>n<M>` into its controller (`nvme<N>`) and namespace (`nvme<N>n<M>`)
/// names. Anything else (a partition, another directory, a non-digit) is `None`.
pub fn nvme_namespace(path: &str) -> Option<(String, String)> {
    let ns = path.strip_prefix("/dev/")?;
    let rest = ns.strip_prefix("nvme")?;
    let (ctrl, nsid) = rest.split_once('n')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(ctrl) && digits(nsid)).then(|| (format!("nvme{ctrl}"), ns.to_owned()))
}

/// Classifies a controller model string, failing closed: only an exact (trimmed) entry of `instance_store_models`
/// is instance store, the EBS model is EBS even when listed, and anything else is unknown.
// SEAM-19 INV-DEP-60: a device not positively classified as instance store is never a data device.
pub fn classify_nvme_model(model: Option<&str>, instance_store_models: &[String]) -> DeviceClass {
    let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) else {
        return DeviceClass::Unknown;
    };
    if m == EBS_NVME_MODEL {
        return DeviceClass::Ebs;
    }
    if instance_store_models.iter().any(|a| a.trim() == m) {
        DeviceClass::InstanceStore
    } else {
        DeviceClass::Unknown
    }
}

/// What a throttle signal does to the run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnThrottle {
    /// Pull the run back: stop the workload (performance, fit and footprint runs).
    #[default]
    Stop,
    /// Keep going and label the run `throttled` (functional CTs). Aborts still end the run, the boot NVMe's
    /// critical-temperature time (D32) and its `critical_warning` drive-failure bits (D33) among them.
    Label,
}

/// Validates a definition before anything starts. Errors name the field.
pub fn validate_definition(d: &RunDefinition) -> Result<(), Vec<String>> {
    let mut e = Vec::new();
    if d.schema != RUN_DEFINITION {
        e.push(format!("schema `{}` is not {RUN_DEFINITION}", d.schema));
    }
    if d.run_id.trim().is_empty() {
        e.push("run_id is empty".to_owned());
    }
    if d.workload.is_empty() || d.workload[0].trim().is_empty() {
        e.push("workload is empty".to_owned());
    }
    if d.out_dir.trim().is_empty() {
        e.push("out_dir is empty".to_owned());
    }
    if d.max_duration_s == 0 {
        e.push("max_duration_s is 0: every run names its maximum duration".to_owned());
    }
    if d.heartbeat_timeout_s == 0 {
        e.push("heartbeat_timeout_s is 0".to_owned());
    }
    // M0 §6.4, V09: a run may stop only nv-stx units or units it created; never ovs-vswitchd, kubelet or the NVMe-oF
    // path.
    for u in &d.stop_units {
        let allowed = (u.starts_with("nv-stx-") || d.created_units.contains(u))
            && !u.contains('/')
            && !u.starts_with('-');
        if !allowed {
            e.push(format!(
                "stop_units: `{u}` is neither nv-stx-* nor created by this run"
            ));
        }
    }
    // Allow-list, not deny-list: a unit the run created carries the run's own prefix (the runner starts it with
    // `systemd-run --unit=run-<run_id>-<name>`), so no definition can claim a platform unit as its own.
    let own = format!("run-{}-", d.run_id);
    for u in &d.created_units {
        let named = u.strip_prefix(&own).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        });
        if !named {
            e.push(format!(
                "created_units: `{u}` is not named `{own}<name>` (only units this run started may be stopped)"
            ));
        }
    }
    // SEAM-19 INV-DEP-67: the guard reads IP counters only of nv-stx units and slices, or units this run created; the
    // name reaches `systemctl show` as one argv element, from a closed character set.
    for (i, u) in d.ip_accounting_units.iter().enumerate() {
        let named = ip_unit_is_nv_stx(u) || d.created_units.contains(u);
        if !(named && ip_unit_is_safe(u)) {
            e.push(format!(
                "ip_accounting_units: `{u}` is neither an nv-stx unit or slice nor created by this run"
            ));
        }
        if d.ip_accounting_units[..i].contains(u) {
            e.push(format!("ip_accounting_units: `{u}` is listed twice"));
        }
    }
    // SEAM-19 INV-DEP-59: the profiles stay separate; neither borrows the other's device fields.
    match d.guard_profile {
        GuardProfile::Card => {
            if d.uses_data_disk && d.data_nqn.as_deref().is_none_or(str::is_empty) {
                e.push("uses_data_disk without data_nqn".to_owned());
            }
            if d.guard_device.is_some() {
                e.push(
                    "guard_device is set for the card profile (the card guards nvme0)".to_owned(),
                );
            }
            if d.smart_log_not_exposed_ok || !d.instance_store_models.is_empty() {
                e.push(
                    "smart_log_not_exposed_ok / instance_store_models are host-profile fields"
                        .to_owned(),
                );
            }
        }
        GuardProfile::Host => match d.guard_device.as_deref() {
            None => e.push("the host profile needs guard_device".to_owned()),
            Some(g) if nvme_namespace(g).is_none() => {
                e.push(format!("guard_device `{g}` is not /dev/nvme<N>n<M>"));
            }
            Some(_) => {}
        },
    }
    if d.mem_floor_kib == 0 {
        e.push("mem_floor_kib is 0".to_owned());
    }
    if !(0.0..100.0).contains(&d.root_free_floor_pct) {
        e.push("root_free_floor_pct is not in [0, 100)".to_owned());
    }
    if d.nvme_t1_idle_rate < 0.0 || !d.nvme_t1_idle_rate.is_finite() {
        e.push("nvme_t1_idle_rate is negative or not finite".to_owned());
    }
    if let Some(r) = d.nvme_t2_idle_rate
        && !(r.is_finite() && (0.0..=MAX_T2_IDLE_RATE).contains(&r))
    {
        e.push(format!(
            "nvme_t2_idle_rate {r} is not a rate in [0, {MAX_T2_IDLE_RATE}] seconds per second"
        ));
    }
    if !(d.nvme_t2_rate_margin.is_finite() && d.nvme_t2_rate_margin >= 0.0) {
        e.push("nvme_t2_rate_margin is negative or not finite".to_owned());
    }
    if d.klog_throttle_patterns.iter().any(|p| p.trim().is_empty()) {
        e.push("klog_throttle_patterns has an empty pattern".to_owned());
    }
    if e.is_empty() { Ok(()) } else { Err(e) }
}

/// Boot-NVMe thermal-management counters from `nvme smart-log -o json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeThermal {
    /// Thermal Management T1 transition count.
    pub t1_count: u64,
    /// Thermal Management T2 transition count.
    pub t2_count: u64,
    /// T1 total time (seconds).
    pub t1_time: u64,
    /// T2 total time (seconds).
    pub t2_time: u64,
    /// Warning composite temperature time (minutes).
    pub warning_time: u64,
    /// Critical composite temperature time (minutes).
    pub critical_time: u64,
    /// critical_warning bit field.
    pub critical_warning: u64,
}

/// Parses `nvme smart-log -o json` (nvme-cli field names); `None` when a counter is missing.
pub fn parse_smart_log(json: &str) -> Option<NvmeThermal> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let u = |k: &str| v.get(k).and_then(serde_json::Value::as_u64);
    Some(NvmeThermal {
        t1_count: u("thm_temp1_trans_count")?,
        t2_count: u("thm_temp2_trans_count")?,
        t1_time: u("thm_temp1_total_time")?,
        t2_time: u("thm_temp2_total_time")?,
        warning_time: u("warning_temp_time")?,
        critical_time: u("critical_comp_time")?,
        critical_warning: u("critical_warning")?,
    })
}

/// The T2-time allowance of a run with a measured idle rate: `(idle_rate + margin) × elapsed + 1 s` of growth since
/// the baseline sample. `elapsed_s` is measured from the baseline sample, which the guard reads up to 3 s before
/// the workload starts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct T2Allowance {
    /// Pre-window idle rate (seconds per second).
    pub idle_rate: f64,
    /// Stated margin (seconds per second).
    pub margin: f64,
    /// Seconds since the baseline sample.
    pub elapsed_s: f64,
}

/// Drive protection (operator decision, 1 November 2026 (D32)): growth of the boot-NVMe critical composite
/// temperature time ends the run as an abort in every `on_throttle` mode, `stop` and `label` alike. Trigger
/// `nvme-critical-temperature-time`.
pub fn nvme_critical(start: &NvmeThermal, now: &NvmeThermal) -> bool {
    now.critical_time > start.critical_time
}

/// The trigger (and the start-failure reason prefix) for the boot NVMe's `critical_warning` bit 1 (D34).
pub const BIT1_TRIGGER: &str = "nvme-critical-warning-over-temperature";

/// Operator decision, 1 November 2026 (D34): bit 1 (over-temperature) of the boot NVMe's `critical_warning` is a
/// throttle signal, the boot SSD only: `stop` pulls the run back, `label` labels it, like a kernel `temp_warn`; a
/// run never starts while it is set. Every other temperature reading stays record-only, and the drive-failure bits
/// still abort first ([`nvme_drive_failure`], D33). The window resumes at run granularity: `runner::run_set` waits
/// read-only for the bit to clear and retries the item once.
pub fn nvme_over_temperature(now: &NvmeThermal) -> bool {
    now.critical_warning & 0b10 != 0
}

/// Drive protection (XO decision from standing orders, 1 November 2026 (D33)): the boot NVMe's `critical_warning`
/// bits other than bit 1 end the run as an abort in every `on_throttle` mode, checked on every sample, the baseline
/// included (a drive that is already degraded is not run on). Most severe first: bit 3 (media read-only), bit 2
/// (reliability degraded), bit 0 (available spare below threshold), bit 4 (volatile memory backup failed), bit 5
/// (persistent memory region read-only), then any other set bit (reserved today) as
/// `nvme-critical-warning-unknown-bit` (every other bit aborts, SEAM-19 owner review of #175). Bit 1
/// (over-temperature) is not a drive failure: since D34 it is a throttle signal ([`nvme_over_temperature`]).
/// Returns the trigger.
pub fn nvme_drive_failure(now: &NvmeThermal) -> Option<&'static str> {
    const NAMED: [(u64, &str); 5] = [
        (1 << 3, "nvme-critical-warning-read-only"),
        (1 << 2, "nvme-critical-warning-reliability"),
        (1 << 0, "nvme-critical-warning-spare"),
        (1 << 4, "nvme-critical-warning-volatile-backup"),
        (1 << 5, "nvme-critical-warning-pmr-read-only"),
    ];
    let w = now.critical_warning & !(1 << 1);
    if w == 0 {
        return None;
    }
    Some(
        NAMED
            .iter()
            .find(|(bit, _)| w & bit != 0)
            .map_or("nvme-critical-warning-unknown-bit", |(_, name)| name),
    )
}

/// Boot-NVMe throttle rule (D25 as corrected by D32, 1 November 2026): a new T1 or T2 transition, growth of the T2
/// time, or T1 time growing faster than the idle baseline. With `t2` set (D31, "Relax the guard"), T2-time growth is a
/// signal only above the pre-window idle rate plus the margin. Warning-temperature time is recorded, never a signal,
/// and critical time is the [`nvme_critical`] abort (D32). The `critical_warning` field is never a throttle signal:
/// bit 1 (over-temperature) is recorded only and the drive-failure bits are the [`nvme_drive_failure`] abort (D33).
/// Returns the counter that fired.
pub fn nvme_throttled(
    start: &NvmeThermal,
    now: &NvmeThermal,
    elapsed_s: f64,
    t1_idle_rate: f64,
    t2: Option<T2Allowance>,
) -> Option<&'static str> {
    if now.t1_count > start.t1_count {
        return Some("nvme-t1-transition");
    }
    if now.t2_count > start.t2_count {
        return Some("nvme-t2-transition");
    }
    let t2_grown = now.t2_time.saturating_sub(start.t2_time) as f64;
    match t2 {
        None if now.t2_time > start.t2_time => return Some("nvme-t2-time"),
        // One second of slack for counter granularity, as for T1.
        Some(a) if t2_grown > (a.idle_rate + a.margin) * a.elapsed_s + 1.0 => {
            return Some("nvme-t2-time-above-idle-rate");
        }
        _ => {}
    }
    // Warning composite temperature time is a temperature counter, not a throttle signal, so it is recorded
    // (`GuardResult.nvme_warning`) and never pulls a run back (operator decision, 1 November 2026 (D32), correcting
    // D25: "Don't arbitrarily throttle yourself based on the temperature"). Critical time is not a throttle signal
    // either: it is a drive-protection abort in every mode ([`nvme_critical`]).
    let grown = now.t1_time.saturating_sub(start.t1_time) as f64;
    // One second of slack for counter granularity.
    if grown > t1_idle_rate * elapsed_s + 1.0 {
        return Some("nvme-t1-time-above-idle-baseline");
    }
    None
}

/// Class of one kernel-log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KlogClass {
    /// A thermal or throttle message (pull back, D25).
    Throttle,
    /// An NVMe reset, timeout or removal (abort).
    NvmeReset,
    /// An mlx5 syndrome or fatal error (abort, F10).
    Mlx5Fatal,
    /// An OOM kill (abort, F32).
    Oom,
    /// Anything else.
    Other,
}

/// Classifies a kernel-log line. Abort classes win over throttle when both match.
pub fn klog_class(line: &str, throttle_patterns: &[String]) -> KlogClass {
    let l = line.to_ascii_lowercase();
    let nvme = l.contains("nvme nvme")
        && (l.contains("reset")
            || l.contains("timeout")
            || l.contains("removing")
            || l.contains("controller is down")
            || l.contains("device not ready"));
    if nvme {
        return KlogClass::NvmeReset;
    }
    if l.contains("mlx5")
        && (l.contains("syndrome")
            || l.contains("fatal")
            || l.contains("internal error")
            || l.contains("health compromised"))
    {
        return KlogClass::Mlx5Fatal;
    }
    if l.contains("out of memory") || l.contains("oom-kill") || l.contains("oom_reaper") {
        return KlogClass::Oom;
    }
    if throttle_patterns
        .iter()
        .any(|p| l.contains(&p.to_ascii_lowercase()))
    {
        return KlogClass::Throttle;
    }
    KlogClass::Other
}

/// One cooling device: a device with `max_state == 0` cannot signal and is reported as such, never as a pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cooling {
    /// `cooling_deviceN`.
    pub name: String,
    /// `type`.
    pub kind: String,
    /// `cur_state`.
    pub cur: u64,
    /// `max_state`.
    pub max: u64,
}

/// D25: a cooling device that can signal and is active.
pub fn cooling_signal(c: &[Cooling]) -> Option<&Cooling> {
    c.iter().find(|d| d.max > 0 && d.cur > 0)
}

/// One CPU's cpufreq state with its busy fraction over the last interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuFreq {
    /// `cpuN`.
    pub cpu: String,
    /// `scaling_cur_freq` (kHz).
    pub cur_khz: u64,
    /// `scaling_max_freq` (kHz).
    pub max_khz: u64,
    /// Busy fraction 0..1 over the last interval (`/proc/stat`).
    pub busy: f64,
}

/// D25: a CPU under load (busy over 50 %) running below its maximum frequency.
pub fn cpufreq_signal(c: &[CpuFreq]) -> Option<&CpuFreq> {
    c.iter().find(|f| f.busy > 0.5 && f.cur_khz < f.max_khz)
}

/// F32 memory and disk state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pressure {
    /// MemAvailable (KiB).
    pub mem_available_kib: u64,
    /// PSI memory `full avg10`.
    pub psi_full_avg10: f64,
    /// Root free space (percent).
    pub root_free_pct: f64,
    /// Data-disk free space (percent), when sampled.
    pub data_free_pct: Option<f64>,
}

/// F32 aborts on memory and disk; returns the trigger name.
pub fn f32_abort(d: &RunDefinition, p: &Pressure) -> Option<&'static str> {
    if p.mem_available_kib < d.mem_floor_kib {
        return Some("mem-available-below-floor");
    }
    if p.psi_full_avg10 > d.psi_full_avg10_max {
        return Some("psi-memory-full-above-threshold");
    }
    if p.root_free_pct < d.root_free_floor_pct {
        return Some("root-free-below-floor");
    }
    if let (Some(f), Some(floor)) = (p.data_free_pct, d.data_free_floor_pct)
        && f < floor
    {
        return Some("data-free-below-floor");
    }
    None
}

/// One sample, written once per second to `samples.jsonl`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    /// Seconds since run start (card monotonic clock).
    pub t_s: f64,
    /// Temperatures in milli-degrees C by source (`hwmonN/<name>/<label>`, `thermal_zoneN`): information only (D25).
    pub temps_mc: BTreeMap<String, i64>,
    /// Boot-NVMe counters, when read this second.
    pub nvme: Option<NvmeThermal>,
    /// Cooling devices.
    pub cooling: Vec<Cooling>,
    /// cpufreq, where exposed.
    pub cpufreq: Vec<CpuFreq>,
    /// F32 state.
    pub pressure: Option<Pressure>,
    /// Boot NVMe present.
    pub nvme0_present: bool,
    /// NVMe-oF controller present (when the run uses it).
    pub data_disk_present: Option<bool>,
    /// mlx5 `fw_fatal` error counts by device.
    pub mlx5_fw_fatal: BTreeMap<String, u64>,
    /// `NRestarts`/`ActiveEnterTimestamp` per watched unit.
    pub units: BTreeMap<String, String>,
}

/// Why the run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum EndReason {
    /// The workload exited by itself.
    Completed {
        /// Exit code (`None` when killed by a signal).
        exit_code: Option<i32>,
    },
    /// A D25 throttle signal pulled the run back.
    PulledBack {
        /// The trigger.
        trigger: String,
        /// The source that showed it.
        source: String,
    },
    /// A non-thermal abort (M0 §6.5).
    Aborted {
        /// The trigger.
        trigger: String,
        /// The source that showed it.
        source: String,
    },
    /// No heartbeat within the timeout, or stdin EOF.
    HeartbeatLost {},
    /// The definition's maximum duration was reached.
    MaxDuration {},
    /// The guard could not start (bad definition, workload spawn failure).
    StartFailed {
        /// Why.
        reason: String,
    },
}

/// `result.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardResult {
    /// Always [`GUARD_RESULT`].
    pub schema: String,
    /// From the definition.
    pub run_id: String,
    /// Why the run ended.
    pub end: EndReason,
    /// Run labels for the run record (`throttled` after a pull-back).
    pub labels: Vec<String>,
    /// Seconds from workload start to end (card monotonic clock).
    pub duration_s: f64,
    /// Sources sampled, with their state at start (`ok`, `not-exposed`, `cannot-signal`, `unreadable`).
    pub sources: BTreeMap<String, String>,
    /// Processes left in the workload's process group after the stop sequence (must be empty).
    pub survivors: Vec<u32>,
    /// Units stopped by the stop sequence, with the `systemctl` result.
    pub units_stopped: BTreeMap<String, String>,
    /// Whether `mlockall` succeeded (the guard keeps running if the boot SSD disappears).
    pub memory_locked: bool,
    /// The privileged NVMe sampler loop ended by itself after the guard closed its pipe (`None` when it never
    /// started). The guard runs unprivileged and cannot signal it, so this is the proof it left no root process.
    pub privileged_sampler_exited: Option<bool>,
    /// Throttle signals seen while `on_throttle = label` kept the run going (`trigger@source`, first of each).
    #[serde(default)]
    pub throttle_signals: Vec<String>,
    /// Boot-NVMe T2 time over the run, against the pre-window idle rate (`None` when the smart-log source never ran).
    #[serde(default)]
    pub nvme_t2: Option<NvmeT2Rates>,
    /// Boot-NVMe warning composite temperature time over the run: recorded, never a pull-back (D32; `None` when the
    /// smart-log source never ran).
    #[serde(default)]
    pub nvme_warning: Option<NvmeWarningTime>,
    /// The boot NVMe's `critical_warning` field over the run: recorded in every run (D33; `None` when the smart-log
    /// source never ran). Bit 1 here is information only; every other bit aborts the run ([`nvme_drive_failure`]).
    #[serde(default)]
    pub nvme_critical_warning: Option<NvmeCriticalWarning>,
    /// The fixture root, when the run was a host fixture run (never set on a card run).
    pub fixture_root: Option<String>,
    /// The last samples before the end (at most 5).
    pub last_samples: Vec<Sample>,
    /// IP accounting per unit of the definition's `ip_accounting_units`, read before the workload and after its
    /// process group stopped, before the stop units (SEAM-19 §3.23). Left out when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ip_accounting: BTreeMap<String, IpWindow>,
}

/// The `systemctl show` properties one IP accounting reading takes, in this order (SEAM-19 §3.23).
pub const IP_ACCOUNTING_PROPERTIES: &str = "LoadState,InvocationID,IPAccounting,IPEgressPackets,IPIngressPackets,IPEgressBytes,IPIngressBytes";

/// The four IP accounting counters of one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpCounters {
    /// `IPEgressPackets`.
    pub egress_packets: u64,
    /// `IPIngressPackets`.
    pub ingress_packets: u64,
    /// `IPEgressBytes`.
    pub egress_bytes: u64,
    /// `IPIngressBytes`.
    pub ingress_bytes: u64,
}

/// One unit's IP accounting at one instant: its counters within one invocation, or why there are none. A value that
/// is not a decimal counter is `Unavailable`, never 0 (SEAM-19 INV-DEP-67).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IpSample {
    /// The counters, with the invocation they belong to.
    Read {
        /// The unit's `InvocationID` at the reading (never empty).
        invocation_id: String,
        /// The counters.
        counters: IpCounters,
    },
    /// No reading: `not-loaded`, `accounting-off`, `no-invocation-id`, `unreadable:<property>`, or `not-run` (the
    /// guard ended before the workload ran, so it took no reading).
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// A window's IP traffic of one unit: the end-minus-start delta within one invocation, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IpDelta {
    /// Both readings belong to one invocation and no counter decreased.
    Measured {
        /// `end - start` per counter.
        counters: IpCounters,
    },
    /// `start:<reason>`, `end:<reason>`, `restarted` or `counter-decreased`; never reported as 0.
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// One unit's IP accounting over a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpWindow {
    /// Before the workload.
    pub start: IpSample,
    /// After the workload's process group stopped, before the stop units.
    pub end: IpSample,
    /// The window's traffic.
    pub delta: IpDelta,
}

/// Parses one unit's `systemctl show -p` [`IP_ACCOUNTING_PROPERTIES`] output (`Key=value` lines). A missing property
/// or a value that is not a decimal below `u64::MAX` (systemd's "no value") is `unreadable:<property>`.
pub fn parse_ip_sample(out: &str) -> IpSample {
    let props: BTreeMap<&str, &str> = out
        .lines()
        .filter_map(|l| l.trim_end().split_once('='))
        .collect();
    let unavailable = |reason: String| IpSample::Unavailable { reason };
    match props.get("LoadState") {
        Some(&"loaded") => {}
        Some(_) => return unavailable("not-loaded".into()),
        None => return unavailable("unreadable:LoadState".into()),
    }
    match props.get("IPAccounting") {
        Some(&"yes") => {}
        Some(_) => return unavailable("accounting-off".into()),
        None => return unavailable("unreadable:IPAccounting".into()),
    }
    let invocation_id = match props.get("InvocationID") {
        Some(id) if !id.is_empty() => (*id).to_owned(),
        Some(_) => return unavailable("no-invocation-id".into()),
        None => return unavailable("unreadable:InvocationID".into()),
    };
    let counter = |k: &str| -> Result<u64, String> {
        props
            .get(k)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v != u64::MAX)
            .ok_or_else(|| format!("unreadable:{k}"))
    };
    let counters = (|| {
        Ok::<_, String>(IpCounters {
            egress_packets: counter("IPEgressPackets")?,
            ingress_packets: counter("IPIngressPackets")?,
            egress_bytes: counter("IPEgressBytes")?,
            ingress_bytes: counter("IPIngressBytes")?,
        })
    })();
    match counters {
        Ok(counters) => IpSample::Read {
            invocation_id,
            counters,
        },
        Err(reason) => unavailable(reason),
    }
}

/// The window of two readings: a delta only within one invocation and only when no counter decreased.
pub fn ip_window(start: IpSample, end: IpSample) -> IpWindow {
    let delta = match (&start, &end) {
        (IpSample::Unavailable { reason }, _) => IpDelta::Unavailable {
            reason: format!("start:{reason}"),
        },
        (_, IpSample::Unavailable { reason }) => IpDelta::Unavailable {
            reason: format!("end:{reason}"),
        },
        (
            IpSample::Read {
                invocation_id: a,
                counters: s,
            },
            IpSample::Read {
                invocation_id: b,
                counters: e,
            },
        ) => {
            if a != b {
                IpDelta::Unavailable {
                    reason: "restarted".into(),
                }
            } else {
                match counter_delta(s, e) {
                    Some(counters) => IpDelta::Measured { counters },
                    None => IpDelta::Unavailable {
                        reason: "counter-decreased".into(),
                    },
                }
            }
        }
    };
    IpWindow { start, end, delta }
}

fn counter_delta(s: &IpCounters, e: &IpCounters) -> Option<IpCounters> {
    Some(IpCounters {
        egress_packets: e.egress_packets.checked_sub(s.egress_packets)?,
        ingress_packets: e.ingress_packets.checked_sub(s.ingress_packets)?,
        egress_bytes: e.egress_bytes.checked_sub(s.egress_bytes)?,
        ingress_bytes: e.ingress_bytes.checked_sub(s.ingress_bytes)?,
    })
}

/// An nv-stx unit (`nv-stx-*`) or slice (`nvstx*.slice`) by name.
fn ip_unit_is_nv_stx(u: &str) -> bool {
    u.starts_with("nv-stx-") || (u.starts_with("nvstx") && u.ends_with(".slice"))
}

/// A unit name that reaches `systemctl show` as one argv element: non-empty, no leading `-`, `[A-Za-z0-9-_.@]` only.
fn ip_unit_is_safe(u: &str) -> bool {
    !u.is_empty()
        && !u.starts_with('-')
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

/// Whether a run record of `run_id` may carry an IP window for `unit`: an nv-stx unit or slice, or a unit the run
/// created (`run-<run_id>-<name>`), in the safe character set (SEAM-19 INV-DEP-67; `evidence validate`).
pub fn ip_unit_allowed(unit: &str, run_id: &str) -> bool {
    let own = format!("run-{run_id}-");
    let created = unit.strip_prefix(&own).is_some_and(|rest| !rest.is_empty());
    (ip_unit_is_nv_stx(unit) || created) && ip_unit_is_safe(unit)
}

/// A window whose delta is not the one its readings give (a recorded window is re-derived, never trusted).
pub fn ip_window_errors(unit: &str, w: &IpWindow) -> Vec<String> {
    let mut errors = Vec::new();
    for (side, sample) in [("start", &w.start), ("end", &w.end)] {
        if matches!(sample, IpSample::Read { invocation_id, .. } if invocation_id.is_empty()) {
            errors.push(format!(
                "ip_accounting {unit}: {side} reading has an empty invocation_id"
            ));
        }
        // The schema's `minLength: 1` on `reason`: an unmeasured reading always says why (check-your-work advisory).
        if matches!(sample, IpSample::Unavailable { reason } if reason.is_empty()) {
            errors.push(format!(
                "ip_accounting {unit}: {side} reading is unavailable with an empty reason"
            ));
        }
    }
    let derived = ip_window(w.start.clone(), w.end.clone()).delta;
    if derived != w.delta {
        errors.push(format!(
            "ip_accounting {unit}: delta {:?} is not the one its readings give ({derived:?})",
            w.delta
        ));
    }
    errors
}

/// The T2 thermal-management time of a run, recorded in every result (operator decision, 1 November 2026: the window
/// record states the idle and in-window rates).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeT2Rates {
    /// Pre-window idle rate from the definition (`None`: the any-growth rule applied).
    pub idle_rate: Option<f64>,
    /// Margin from the definition.
    pub margin: f64,
    /// T2 total time at the baseline sample.
    pub baseline_t2_time: u64,
    /// T2 total time at the last sample.
    pub end_t2_time: u64,
    /// Seconds from the baseline sample to the last sample.
    pub elapsed_s: f64,
    /// In-window growth rate (seconds per second), `None` when no time elapsed.
    pub window_rate: Option<f64>,
}

/// The warning composite temperature time of a run (minutes, as the drive counts it): recorded in every result and
/// never a pull-back (operator decision, 1 November 2026 (D32)).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeWarningTime {
    /// Warning-temperature time at the baseline sample (minutes).
    pub baseline: u64,
    /// At the last sample (minutes).
    pub end: u64,
    /// Seconds from the baseline sample to the last sample.
    pub elapsed_s: f64,
    /// Growth in minutes per minute of the run, `None` when no time elapsed (about 1 when the drive stays above its
    /// warning temperature the whole run).
    pub window_rate: Option<f64>,
}

impl NvmeWarningTime {
    /// The warning time between two samples.
    pub fn new(start: &NvmeThermal, end: &NvmeThermal, elapsed_s: f64) -> Self {
        let grown = end.warning_time.saturating_sub(start.warning_time) as f64;
        NvmeWarningTime {
            baseline: start.warning_time,
            end: end.warning_time,
            elapsed_s,
            window_rate: (elapsed_s > 0.0).then(|| grown / (elapsed_s / 60.0)),
        }
    }
}

/// The boot NVMe's `critical_warning` bit field over a run (D33): recorded, so a window record states the drive's own
/// over-temperature flag (bit 1) next to the temperatures; the drive-failure bits abort ([`nvme_drive_failure`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvmeCriticalWarning {
    /// The field at the baseline sample.
    pub baseline: u64,
    /// At the last sample.
    pub end: u64,
    /// Every bit set in any sample (bitwise OR).
    pub seen_bits: u64,
    /// Samples with bit 1 (over-temperature) set.
    pub bit1_samples: u64,
    /// Smart-log samples read.
    pub samples: u64,
}

impl NvmeCriticalWarning {
    /// Adds one sample.
    pub fn add(&mut self, t: &NvmeThermal) {
        if self.samples == 0 {
            self.baseline = t.critical_warning;
        }
        self.end = t.critical_warning;
        self.seen_bits |= t.critical_warning;
        self.bit1_samples = self
            .bit1_samples
            .saturating_add(u64::from(t.critical_warning & 0b10 != 0));
        self.samples = self.samples.saturating_add(1);
    }
}

impl NvmeT2Rates {
    /// The rates between two samples.
    pub fn new(
        idle_rate: Option<f64>,
        margin: f64,
        start: &NvmeThermal,
        end: &NvmeThermal,
        elapsed_s: f64,
    ) -> Self {
        let grown = end.t2_time.saturating_sub(start.t2_time) as f64;
        NvmeT2Rates {
            idle_rate,
            margin,
            baseline_t2_time: start.t2_time,
            end_t2_time: end.t2_time,
            elapsed_s,
            window_rate: (elapsed_s > 0.0).then(|| grown / elapsed_s),
        }
    }
}

impl GuardResult {
    /// Labels implied by an end reason.
    pub fn labels_for(end: &EndReason, throttle_signals: &[String]) -> Vec<String> {
        if matches!(end, EndReason::PulledBack { .. }) || !throttle_signals.is_empty() {
            vec!["throttled".to_owned()]
        } else {
            Vec::new()
        }
    }
}

/// A source that was readable at start and has not produced a fresh sample for more than 2 s aborts the run
/// (M0 F09 rule (e)): a missing sample never counts as below a limit.
pub fn stale(last_ok_s: f64, now_s: f64) -> bool {
    now_s - last_ok_s > 2.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def() -> RunDefinition {
        serde_json::from_value(serde_json::json!({
            "schema": RUN_DEFINITION, "run_id": "r1", "workload": ["/bin/true"], "out_dir": "/tmp/x",
            "max_duration_s": 60, "mem_floor_kib": 1024, "root_free_floor_pct": 10.0
        }))
        .unwrap()
    }

    /// SEAM-19 INV-DEP-59: a definition without the field is `card` (every existing plan); the profile fields are
    /// validated both ways, and an unknown profile is refused at parse time.
    #[test]
    fn guard_profile_defaults_to_card_and_validates_both_ways() {
        let d = def();
        assert_eq!(d.guard_profile, GuardProfile::Card);
        assert!(validate_definition(&d).is_ok());
        // card + guard_device / host-only fields → refused
        let mut c = def();
        c.guard_device = Some("/dev/nvme1n1".into());
        assert!(validate_definition(&c).is_err());
        let mut c = def();
        c.smart_log_not_exposed_ok = true;
        assert!(validate_definition(&c).is_err());
        // host needs a /dev/nvme<N>n<M> guard device
        let mut h = def();
        h.guard_profile = GuardProfile::Host;
        assert!(
            validate_definition(&h).is_err(),
            "host without guard_device"
        );
        for bad in [
            "/dev/nvme1n1p1",
            "/dev/../nvme1n1",
            "/dev/sda",
            "nvme1n1",
            "/dev/nvmen1",
            "/dev/nvme1n1; rm",
        ] {
            h.guard_device = Some(bad.into());
            assert!(validate_definition(&h).is_err(), "{bad}");
        }
        h.guard_device = Some("/dev/nvme1n1".into());
        assert!(validate_definition(&h).is_ok());
        // a host run with a data device and no NQN is fine: the NQN rule is the card's
        h.uses_data_disk = true;
        assert!(validate_definition(&h).is_ok());
        let unknown: Result<RunDefinition, _> = serde_json::from_value(serde_json::json!({
            "schema": RUN_DEFINITION, "run_id": "r1", "workload": ["/bin/true"], "out_dir": "/tmp/x",
            "max_duration_s": 60, "mem_floor_kib": 1024, "root_free_floor_pct": 10.0, "guard_profile": "laptop"
        }));
        assert!(unknown.is_err());
    }

    /// SEAM-19 INV-DEP-60: only a listed model is instance store; EBS is EBS even when listed; anything else is unknown.
    #[test]
    fn classify_nvme_model_fails_closed() {
        let list = vec![
            "Fixture Instance Storage".to_owned(),
            EBS_NVME_MODEL.to_owned(),
        ];
        assert_eq!(
            classify_nvme_model(Some(" Fixture Instance Storage "), &list),
            DeviceClass::InstanceStore
        );
        assert_eq!(
            classify_nvme_model(Some(EBS_NVME_MODEL), &list),
            DeviceClass::Ebs
        );
        assert_eq!(
            classify_nvme_model(Some("Other"), &list),
            DeviceClass::Unknown
        );
        assert_eq!(classify_nvme_model(Some(""), &list), DeviceClass::Unknown);
        assert_eq!(classify_nvme_model(None, &list), DeviceClass::Unknown);
        assert_eq!(
            classify_nvme_model(Some("Fixture Instance Storage"), &[]),
            DeviceClass::Unknown
        );
        assert_eq!(
            nvme_namespace("/dev/nvme12n3"),
            Some(("nvme12".into(), "nvme12n3".into()))
        );
    }

    #[test]
    fn definition_defaults_and_validation() {
        let d = def();
        assert_eq!(d.heartbeat_timeout_s, 15);
        assert_eq!(d.klog_throttle_patterns.len(), 5);
        assert!(validate_definition(&d).is_ok());
        let mut bad = d.clone();
        bad.max_duration_s = 0;
        assert!(
            validate_definition(&bad).is_err(),
            "every run names its maximum duration"
        );
    }

    #[test]
    fn stop_units_only_nv_stx_or_created() {
        let mut d = def();
        d.stop_units = vec!["nv-stx-agent.service".into()];
        assert!(validate_definition(&d).is_ok(), "PRESERVE: an nv-stx unit");
        for u in ["ovs-vswitchd.service", "kubelet.service", "nvmet.service"] {
            let mut d = def();
            d.stop_units = vec![u.into()];
            assert!(validate_definition(&d).is_err(), "DENY: {u}");
        }
        let mut d = def();
        d.created_units = vec!["run-r1-fio.service".into()];
        d.stop_units = vec!["run-r1-fio.service".into()];
        assert!(
            validate_definition(&d).is_ok(),
            "PRESERVE: a unit the run created"
        );
        for u in [
            "kubelet.service",
            "systemd-networkd.service",
            "nvmf-connect@x.service",
            "run-other-fio.service",
            "run-r1-",
            "run-r1-../x",
        ] {
            let mut d = def();
            d.created_units = vec![u.into()];
            d.stop_units = vec![u.into()];
            assert!(
                validate_definition(&d).is_err(),
                "DENY: `{u}` claimed as created by run r1"
            );
        }
    }

    #[test]
    fn unknown_definition_fields_rejected() {
        let mut v = serde_json::to_value(def()).unwrap();
        v["thermal_abort_c"] = serde_json::json!(95);
        assert!(
            serde_json::from_value::<RunDefinition>(v).is_err(),
            "no temperature limit field exists (D25)"
        );
    }

    #[test]
    fn smart_log_parse() {
        let j = r#"{"critical_warning":0,"temperature":347,"warning_temp_time":578,"critical_comp_time":0,
                    "thm_temp1_trans_count":86774,"thm_temp2_trans_count":20922,
                    "thm_temp1_total_time":1056803,"thm_temp2_total_time":292610}"#;
        let t = parse_smart_log(j).unwrap();
        assert_eq!(
            (t.t1_count, t.t2_count, t.warning_time),
            (86774, 20922, 578)
        );
        assert!(
            parse_smart_log(r#"{"critical_warning":0}"#).is_none(),
            "a missing counter is not zero"
        );
    }

    #[test]
    fn nvme_rule_each_counter() {
        let s = NvmeThermal {
            t1_count: 10,
            t2_count: 5,
            t1_time: 100,
            t2_time: 50,
            warning_time: 3,
            ..Default::default()
        };
        assert_eq!(
            nvme_throttled(&s, &s, 30.0, 0.0, None),
            None,
            "unchanged counters are not a signal"
        );
        type Bump = fn(&mut NvmeThermal);
        let cases: [(Bump, &str); 3] = [
            (|t| t.t1_count += 1, "nvme-t1-transition"),
            (|t| t.t2_count += 1, "nvme-t2-transition"),
            (|t| t.t2_time += 1, "nvme-t2-time"),
        ];
        for (bump, name) in cases {
            let mut n = s;
            bump(&mut n);
            assert_eq!(nvme_throttled(&s, &n, 30.0, 0.0, None), Some(name));
        }
        let mut n = s;
        n.t1_time += 10;
        assert_eq!(
            nvme_throttled(&s, &n, 30.0, 0.0, None),
            Some("nvme-t1-time-above-idle-baseline")
        );
        assert_eq!(
            nvme_throttled(&s, &n, 30.0, 0.5, None),
            None,
            "within the idle baseline (0.5 s/s over 30 s)"
        );
    }

    fn allow(idle_rate: f64, elapsed_s: f64) -> Option<T2Allowance> {
        Some(T2Allowance {
            idle_rate,
            margin: DEFAULT_T2_RATE_MARGIN,
            elapsed_s,
        })
    }

    #[test]
    fn t2_time_against_the_pre_window_idle_rate() {
        let s = NvmeThermal {
            t2_time: 293_342,
            t2_count: 20_951,
            ..Default::default()
        };
        // Window 4's series: T2 time grew 1 s per second with the card idle.
        let mut n = s;
        n.t2_time += 30;
        // PRESERVE (old rule): without an idle rate any growth still trips.
        assert_eq!(
            nvme_throttled(&s, &n, 30.0, 0.0, None),
            Some("nvme-t2-time")
        );
        // An idle-rate series (1.0 s/s measured before the window) does not trip.
        assert_eq!(nvme_throttled(&s, &n, 30.0, 0.0, allow(1.0, 30.0)), None);
        // An above-idle series trips: 1 s/s against an idle rate of 0.5 s/s (allowance 0.6 × 30 + 1 = 19 s).
        assert_eq!(
            nvme_throttled(&s, &n, 30.0, 0.0, allow(0.5, 30.0)),
            Some("nvme-t2-time-above-idle-rate")
        );
        // The boundary: (0.5 + 0.1) × 30 + 1 = 19 s passes, 20 s trips.
        let mut b = s;
        b.t2_time += 19;
        assert_eq!(nvme_throttled(&s, &b, 30.0, 0.0, allow(0.5, 30.0)), None);
        b.t2_time += 1;
        assert_eq!(
            nvme_throttled(&s, &b, 30.0, 0.0, allow(0.5, 30.0)),
            Some("nvme-t2-time-above-idle-rate")
        );
        // Every other counter is unchanged by an idle rate: a T2 transition still trips at once.
        let mut t = s;
        t.t2_count += 1;
        assert_eq!(
            nvme_throttled(&s, &t, 30.0, 0.0, allow(1.0, 30.0)),
            Some("nvme-t2-transition")
        );
        let mut c = s;
        c.critical_time += 1;
        assert!(
            nvme_critical(&s, &c),
            "critical time is the drive-protection abort"
        );
    }

    #[test]
    fn d32_warning_time_is_recorded_never_a_signal() {
        // Window 5's series: warning time grew about one minute per minute and T2 time 1 s/s with the card idle.
        let s = NvmeThermal {
            t1_count: 89_052,
            t2_count: 21_519,
            t1_time: 1_067_000,
            t2_time: 302_701,
            warning_time: 637,
            ..Default::default()
        };
        let mut n = s;
        n.warning_time += 3;
        n.t2_time += 180;
        // PRESERVE: warning-time growth alone, with T2 at its idle rate, is not a signal (with or without an idle
        // rate's allowance for T2, it is never the warning counter that fires).
        assert_eq!(nvme_throttled(&s, &n, 180.0, 0.0, allow(1.0, 180.0)), None);
        let mut w = s;
        w.warning_time += 50;
        assert_eq!(nvme_throttled(&s, &w, 30.0, 0.0, None), None);
        assert!(
            !nvme_critical(&s, &n),
            "a warning-only series is not critical"
        );
        // DENY: each throttle signal still fires beside the growing warning time, and critical time is the abort.
        let mut c = n;
        c.critical_time += 1;
        assert!(nvme_critical(&s, &c));
        type Bump = fn(&mut NvmeThermal);
        let still: [(Bump, &str); 3] = [
            (|t| t.t1_count += 1, "nvme-t1-transition"),
            (|t| t.t2_count += 1, "nvme-t2-transition"),
            (|t| t.t2_time += 400, "nvme-t2-time-above-idle-rate"),
        ];
        for (bump, name) in still {
            let mut t = n;
            bump(&mut t);
            assert_eq!(
                nvme_throttled(&s, &t, 180.0, 0.0, allow(1.0, 180.0)),
                Some(name)
            );
        }
    }

    #[test]
    fn d33_critical_warning_bits() {
        // XO decision from standing orders, 1 November 2026 (D33).
        let s = NvmeThermal::default();
        let with = |w: u64| NvmeThermal {
            critical_warning: w,
            ..s
        };
        // Bit 1 (over-temperature, window 5's value under load) is no drive failure and no counter rule; since D34 it
        // is the separate throttle signal `nvme_over_temperature`, and only bit 1 is.
        assert_eq!(nvme_drive_failure(&with(0)), None);
        assert_eq!(nvme_drive_failure(&with(0b10)), None);
        assert_eq!(nvme_throttled(&s, &with(0b10), 60.0, 0.0, None), None);
        assert!(nvme_over_temperature(&with(0b10)) && nvme_over_temperature(&with(0b110)));
        assert!(!nvme_over_temperature(&with(0)) && !nvme_over_temperature(&with(0b1101)));
        // DENY: every bit other than bit 1 aborts: bit 4, bit 5, and a reserved bit (alone, or beside bit 1).
        assert_eq!(
            nvme_drive_failure(&with(1 << 4)),
            Some("nvme-critical-warning-volatile-backup")
        );
        assert_eq!(
            nvme_drive_failure(&with(1 << 5)),
            Some("nvme-critical-warning-pmr-read-only")
        );
        assert_eq!(
            nvme_drive_failure(&with(1 << 6)),
            Some("nvme-critical-warning-unknown-bit")
        );
        assert_eq!(
            nvme_drive_failure(&with((1 << 7) | 0b10)),
            Some("nvme-critical-warning-unknown-bit")
        );
        // Each drive-failure bit aborts; with several set, the most severe names the trigger.
        assert_eq!(
            nvme_drive_failure(&with(0b1)),
            Some("nvme-critical-warning-spare")
        );
        assert_eq!(
            nvme_drive_failure(&with(0b100)),
            Some("nvme-critical-warning-reliability")
        );
        assert_eq!(
            nvme_drive_failure(&with(0b1000)),
            Some("nvme-critical-warning-read-only")
        );
        assert_eq!(
            nvme_drive_failure(&with(0b1110)),
            Some("nvme-critical-warning-read-only")
        );
        // The record: baseline, end, every bit seen, and how often bit 1 was set.
        let mut r = NvmeCriticalWarning::default();
        for w in [0, 2, 2, 0] {
            r.add(&with(w));
        }
        assert_eq!(
            r,
            NvmeCriticalWarning {
                baseline: 0,
                end: 0,
                seen_bits: 2,
                bit1_samples: 2,
                samples: 4
            }
        );
    }

    #[test]
    fn t2_idle_rate_and_margin_validation() {
        let mut d = def();
        assert!(validate_definition(&d).is_ok());
        d.nvme_t2_idle_rate = Some(1.0);
        assert!(validate_definition(&d).is_ok());
        for bad in [-0.1, 1.2, f64::NAN, f64::INFINITY] {
            d.nvme_t2_idle_rate = Some(bad);
            assert!(validate_definition(&d).is_err(), "{bad}");
        }
        d.nvme_t2_idle_rate = Some(0.5);
        d.nvme_t2_rate_margin = -0.01;
        assert!(validate_definition(&d).is_err());
        // The default margin is the stated one.
        let d: RunDefinition =
            serde_json::from_value(serde_json::to_value(def()).unwrap()).unwrap();
        assert_eq!(d.nvme_t2_rate_margin, DEFAULT_T2_RATE_MARGIN);
        assert_eq!(d.nvme_t2_idle_rate, None);
    }

    #[test]
    fn klog_classes() {
        let p = default_patterns();
        assert_eq!(
            klog_class(
                "mlx5_core 0000:03:00.0: temp_warn:165: High temperature on sensors with bit set 0 1",
                &p
            ),
            KlogClass::Throttle
        );
        assert_eq!(
            klog_class("nvme nvme0: I/O 12 QID 3 timeout, reset controller", &p),
            KlogClass::NvmeReset
        );
        assert_eq!(
            klog_class(
                "mlx5_core 0000:03:00.0: print_health_info: syndrome 0x8",
                &p
            ),
            KlogClass::Mlx5Fatal
        );
        assert_eq!(
            klog_class("Out of memory: Killed process 1234 (fio)", &p),
            KlogClass::Oom
        );
        assert_eq!(
            klog_class("EXT4-fs (nvme0n1p2): mounted filesystem", &p),
            KlogClass::Other
        );
        assert_eq!(
            klog_class("mlx5_core: temp_warn", &[]),
            KlogClass::Other,
            "patterns come from the definition"
        );
    }

    #[test]
    fn cooling_and_cpufreq_signals() {
        let none = vec![Cooling {
            name: "cooling_device0".into(),
            kind: "Processor".into(),
            cur: 0,
            max: 0,
        }];
        assert!(
            cooling_signal(&none).is_none(),
            "fsp01's max_state 0 devices cannot signal"
        );
        let on = vec![Cooling {
            name: "cooling_device1".into(),
            kind: "fan".into(),
            cur: 1,
            max: 3,
        }];
        assert!(cooling_signal(&on).is_some());
        let idle_low = vec![CpuFreq {
            cpu: "cpu0".into(),
            cur_khz: 1_000,
            max_khz: 2_000,
            busy: 0.1,
        }];
        assert!(
            cpufreq_signal(&idle_low).is_none(),
            "a low clock at idle is not throttling"
        );
        let loaded_low = vec![CpuFreq {
            cpu: "cpu0".into(),
            cur_khz: 1_000,
            max_khz: 2_000,
            busy: 0.9,
        }];
        assert!(cpufreq_signal(&loaded_low).is_some());
    }

    #[test]
    fn f32_thresholds() {
        let mut d = def();
        d.data_free_floor_pct = Some(5.0);
        let ok = Pressure {
            mem_available_kib: 2048,
            psi_full_avg10: 0.0,
            root_free_pct: 50.0,
            data_free_pct: Some(50.0),
        };
        assert_eq!(f32_abort(&d, &ok), None);
        let mut p = ok;
        p.mem_available_kib = 10;
        assert_eq!(f32_abort(&d, &p), Some("mem-available-below-floor"));
        let mut p = ok;
        p.psi_full_avg10 = 10.5;
        assert_eq!(f32_abort(&d, &p), Some("psi-memory-full-above-threshold"));
        let mut p = ok;
        p.root_free_pct = 5.0;
        assert_eq!(f32_abort(&d, &p), Some("root-free-below-floor"));
        let mut p = ok;
        p.data_free_pct = Some(4.0);
        assert_eq!(f32_abort(&d, &p), Some("data-free-below-floor"));
    }

    #[test]
    fn stale_after_two_seconds() {
        assert!(!stale(10.0, 12.0));
        assert!(stale(10.0, 12.1));
    }

    #[test]
    fn pulled_back_is_labelled_throttled() {
        let e = EndReason::PulledBack {
            trigger: "nvme-t2-transition".into(),
            source: "nvme-smart-log".into(),
        };
        assert_eq!(
            GuardResult::labels_for(&e, &[]),
            vec!["throttled".to_owned()]
        );
        assert!(GuardResult::labels_for(&EndReason::MaxDuration {}, &[]).is_empty());
        let done = EndReason::Completed { exit_code: Some(0) };
        assert_eq!(
            GuardResult::labels_for(&done, &["kernel-thermal-message@kernel-log".to_owned()]),
            vec!["throttled".to_owned()],
            "on_throttle = label: a completed run that saw a signal is labelled"
        );
        assert!(GuardResult::labels_for(&done, &[]).is_empty());
    }

    fn show(invocation: &str, e: &str, i: &str, eb: &str, ib: &str) -> String {
        format!(
            "LoadState=loaded\nInvocationID={invocation}\nIPAccounting=yes\nIPEgressPackets={e}\n\
             IPIngressPackets={i}\nIPEgressBytes={eb}\nIPIngressBytes={ib}\n"
        )
    }

    fn reason(s: &IpSample) -> &str {
        match s {
            IpSample::Unavailable { reason } => reason,
            IpSample::Read { .. } => panic!("expected Unavailable, got {s:?}"),
        }
    }

    /// SEAM-19 INV-DEP-67: a reading is numbers within a named invocation, and every other value is Unavailable, never
    /// 0 (the plan's parser cases; mutant M5 would read `[not set]` as 0).
    #[test]
    fn ip_sample_reads_counters_and_never_turns_a_missing_value_into_zero() {
        // PRESERVE: a loaded, accounted unit reads its four counters.
        assert_eq!(
            parse_ip_sample(&show("ab12", "3", "4", "300", "400")),
            IpSample::Read {
                invocation_id: "ab12".into(),
                counters: IpCounters {
                    egress_packets: 3,
                    ingress_packets: 4,
                    egress_bytes: 300,
                    ingress_bytes: 400
                }
            }
        );
        // DENY: each way a value can be missing.
        let not_set = show("ab12", "[not set]", "4", "300", "400");
        assert_eq!(
            reason(&parse_ip_sample(&not_set)),
            "unreadable:IPEgressPackets"
        );
        // The literal fsp01's systemd printed for an unset counter (dev0-ct-dep-84-02-measure, `pc-before`).
        let no_data = show("ab12", "3", "4", "[no data]", "400");
        assert_eq!(
            reason(&parse_ip_sample(&no_data)),
            "unreadable:IPEgressBytes"
        );
        let empty = show("ab12", "3", "", "300", "400");
        assert_eq!(
            reason(&parse_ip_sample(&empty)),
            "unreadable:IPIngressPackets"
        );
        let max = show("ab12", "3", "4", "18446744073709551615", "400");
        assert_eq!(reason(&parse_ip_sample(&max)), "unreadable:IPEgressBytes");
        let negative = show("ab12", "3", "4", "300", "-1");
        assert_eq!(
            reason(&parse_ip_sample(&negative)),
            "unreadable:IPIngressBytes"
        );
        let missing = show("ab12", "3", "4", "300", "400").replace("IPIngressBytes=400\n", "");
        assert_eq!(
            reason(&parse_ip_sample(&missing)),
            "unreadable:IPIngressBytes"
        );
        let off = show("ab12", "0", "0", "0", "0").replace("IPAccounting=yes", "IPAccounting=no");
        assert_eq!(reason(&parse_ip_sample(&off)), "accounting-off");
        let unloaded = show("", "0", "0", "0", "0").replace("loaded", "not-found");
        assert_eq!(reason(&parse_ip_sample(&unloaded)), "not-loaded");
        // R1: an empty InvocationID (an inactive unit) is never a reading, so two empties cannot pair.
        assert_eq!(
            reason(&parse_ip_sample(&show("", "3", "4", "300", "400"))),
            "no-invocation-id"
        );
        assert_eq!(reason(&parse_ip_sample("")), "unreadable:LoadState");
    }

    /// The window's delta: within one invocation only (mutant M6 skips the comparison), end minus start (M7 computes it
    /// backwards), never across a decrease or a missing side.
    #[test]
    fn ip_window_is_a_delta_within_one_invocation_only() {
        let s = parse_ip_sample(&show("ab12", "3", "4", "300", "400"));
        let e = parse_ip_sample(&show("ab12", "5", "4", "420", "400"));
        let w = ip_window(s.clone(), e.clone());
        assert_eq!(
            w.delta,
            IpDelta::Measured {
                counters: IpCounters {
                    egress_packets: 2,
                    ingress_packets: 0,
                    egress_bytes: 120,
                    ingress_bytes: 0
                }
            }
        );
        assert!(ip_window_errors("u", &w).is_empty());
        let restarted = parse_ip_sample(&show("cd34", "5", "4", "420", "400"));
        let unavailable = |w: IpWindow| match w.delta {
            IpDelta::Unavailable { reason } => reason,
            IpDelta::Measured { .. } => panic!("measured: {w:?}"),
        };
        assert_eq!(unavailable(ip_window(s.clone(), restarted)), "restarted");
        assert_eq!(
            unavailable(ip_window(e.clone(), s.clone())),
            "counter-decreased"
        );
        let gone = IpSample::Unavailable {
            reason: "not-loaded".into(),
        };
        assert_eq!(
            unavailable(ip_window(gone.clone(), e.clone())),
            "start:not-loaded"
        );
        assert_eq!(unavailable(ip_window(s.clone(), gone)), "end:not-loaded");
        // A recorded window whose delta was edited is refused (the runner re-derives every window).
        let mut forged = w;
        forged.delta = IpDelta::Measured {
            counters: IpCounters {
                egress_packets: 0,
                ingress_packets: 0,
                egress_bytes: 0,
                ingress_bytes: 0,
            },
        };
        assert_eq!(ip_window_errors("u", &forged).len(), 1);
        // Two readings with an empty invocation_id would compare equal and give a delta; the validator refuses them
        // (parse_ip_sample never yields one, so only an edited record can hold it).
        let blank = |c: u64| IpSample::Read {
            invocation_id: String::new(),
            counters: IpCounters {
                egress_packets: c,
                ingress_packets: 0,
                egress_bytes: 0,
                ingress_bytes: 0,
            },
        };
        let blanked = ip_window(blank(1), blank(2));
        assert!(matches!(blanked.delta, IpDelta::Measured { .. }));
        assert_eq!(ip_window_errors("u", &blanked).len(), 2);
        // DENY: an unavailable reading with an empty reason (the schema's minLength 1); its derived delta
        // (`start:`) is consistent, so only the reason check can refuse it. PRESERVE: the same window with a reason.
        let mute = IpSample::Unavailable {
            reason: String::new(),
        };
        let muted = ip_window(mute.clone(), e.clone());
        let errs = ip_window_errors("u", &muted);
        assert!(
            errs.len() == 1
                && errs[0].contains("start reading is unavailable with an empty reason"),
            "{errs:?}"
        );
        assert_eq!(ip_window_errors("u", &ip_window(e.clone(), mute)).len(), 1);
        let said = IpSample::Unavailable {
            reason: "not-loaded".into(),
        };
        assert!(ip_window_errors("u", &ip_window(said, e)).is_empty());
    }

    /// The guard reads counters only of nv-stx units and slices, or units this run created (mutant M8 drops the check).
    #[test]
    fn ip_accounting_units_are_nv_stx_units_or_the_runs_own() {
        let with = |units: &[&str], created: &[&str]| {
            let mut d = def();
            d.ip_accounting_units = units.iter().map(|s| (*s).to_owned()).collect();
            d.created_units = created.iter().map(|s| (*s).to_owned()).collect();
            validate_definition(&d)
        };
        // PRESERVE
        assert!(
            with(
                &["nv-stx-agent.service", "nvstx.slice", "nvstx-core.slice"],
                &[]
            )
            .is_ok()
        );
        assert!(with(&["run-r1-pc.service"], &["run-r1-pc.service"]).is_ok());
        // DENY
        for bad in [
            "ovs-vswitchd.service",
            "kubelet.service",
            "../x",
            "-x",
            "nv-stx-a b",
            "nvstx.service",
            "run-r1-pc.service",
            "",
        ] {
            assert!(with(&[bad], &[]).is_err(), "{bad:?} accepted");
        }
        // A unit listed twice is refused (the result map would silently collapse it).
        assert!(with(&["nvstx.slice", "nvstx.slice"], &[]).is_err());
        // The record-side rule: nv-stx units and slices and the run's own units, nothing else.
        assert!(ip_unit_allowed("nvstx.slice", "r1") && ip_unit_allowed("run-r1-pc.service", "r1"));
        for bad in [
            "kubelet.service",
            "run-r2-pc.service",
            "run-r1-",
            "nv-stx-a b",
            "-nvstx.slice",
        ] {
            assert!(!ip_unit_allowed(bad, "r1"), "{bad:?} allowed");
        }
        // An empty list is left out of a serialized definition, so an older guard still parses it.
        let text = serde_json::to_string(&def()).unwrap();
        assert!(!text.contains("ip_accounting_units"), "{text}");
    }
}
