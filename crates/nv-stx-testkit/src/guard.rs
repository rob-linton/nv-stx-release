//! `card-guard` contract and rules (WP-M0-03 tasks 2-3; M0 plan §6.5; operator decision, 1 November 2026 (D25)).
//!
//! Tool-internal types shared by the card-side wrapper (`examples/card-guard`) and the driver-side runner: the run
//! definition the wrapper is started with, one sample per second, and the result it writes. The rules here are pure,
//! so every trigger is unit-tested against fixture values; the example only gathers samples and acts on them.
//!
//! Thermal run control is throttle-only (D25): a throttle signal pulls the run back (`PulledBack`, label `throttled`,
//! NoData). Temperatures are recorded as information and stop a run only at the critical rule (operator decision,
//! 5 November 2026 (D40); SEAM-19 §3.27, INV-DEP-68): on a card every sensor is watched against the device's own
//! critical threshold, and a reading within the definition's `thermal_margin_c` of it, a `crit_alarm` or a stale
//! watched sensor ends the run (`Aborted`, trigger [`THERMAL_ABORT`] or `source-stale`, NoData). The non-thermal aborts
//! of M0 §6.5 (NVMe loss or reset, mlx5 fatal, the F32 memory/disk/service triggers, a stale source, a missed
//! heartbeat, the definition's maximum duration) are unchanged.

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
    /// `card` only, required there (operator decision, 5 November 2026 (D40)): the margin in °C below each sensor's
    /// own critical threshold at which the run is terminated. Missing, negative or not finite is refused.
    #[serde(default)]
    pub thermal_margin_c: Option<f64>,
    /// `card` only: how each sensor is treated, first match wins; a sensor no rule names is watched (fail closed). The
    /// rules are written in every definition, each with its reason (XO ruling, 5 November 2026: the nvme1 exclusion
    /// lives in the run definition); producers emit [`default_thermal_rules`], the XO's rulings. Absent means none, so
    /// on fsp01 the 0 K NVMe-oF controller refuses the start. The applied plan is in the result.
    #[serde(default)]
    pub thermal_rules: Vec<ThermalRule>,
    /// `card` only, required there (#703 review, nv-stx as SEAM-19 owner, 5 November 2026): the sensor classes D40
    /// must watch. Each pattern must match at least one watched sensor with a critical threshold, or the run never
    /// starts (and `thermal-clear` never clears), so no rule set can leave the ASIC, the modules, the boot NVMe or the
    /// ACPI zones unwatched. Producers emit [`default_thermal_required`].
    #[serde(default)]
    pub thermal_required: Vec<ThermalRequired>,
    /// `card` only: seconds every watched sensor must stay below its warning point before `thermal-clear` lifts a
    /// thermal abort (D40: 10 min). Below 600 only in a fixture run.
    #[serde(default = "default_thermal_reentry")]
    pub thermal_reentry_s: u64,
}

/// The `Aborted` trigger of the critical-temperature rule (D40); the run is NoData, with the reading in
/// [`GuardResult::thermal`].
pub const THERMAL_ABORT: &str = "thermal-abort";
/// D40's re-entry time: every watched sensor below its warning point for 10 minutes.
pub const THERMAL_REENTRY_S: u64 = 600;
/// Schema ID of the `card-guard thermal-clear` result (tool-internal).
pub const THERMAL_CLEAR: &str = "nv-stx.m0.card-guard.thermal-clear.v1";
/// A threshold or warning point outside (0, 200 °C] is no threshold (the NVMe sentinel max 65 261.85 °C, a 0 K
/// reading): it is never used, and never turned into one.
pub const THERMAL_PLAUSIBLE_MAX_MC: i64 = 200_000;

fn default_thermal_reentry() -> u64 {
    THERMAL_REENTRY_S
}

/// What the critical rule does with one sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThermalAction {
    /// Watched: it needs a critical threshold, or the run never starts.
    Watch,
    /// Not a thermal sensor of the card (recorded with the reason, never read for the rule).
    Exclude,
    /// Has no threshold of its own and is covered by the watched sensor(s) `covered_by` names.
    CoveredBy,
}

/// One rule of [`RunDefinition::thermal_rules`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalRule {
    /// Sensor key pattern (`<hwmon name>:<device>:<label>` or `thermal_zone<N>`); `*` matches any run of characters.
    pub sensor: String,
    /// What to do with a matching sensor.
    pub action: ThermalAction,
    /// `covered-by` only: the pattern of the watched sensor(s) whose threshold covers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<String>,
    /// Why (recorded in every result).
    pub reason: String,
}

/// The default rules: the XO's rulings of 5 November 2026 on the fsp01 card's sensors, plus the lane's proposal for
/// the ACPI zones' hwmon view (flagged to the XO). Everything else is watched.
pub fn default_thermal_rules() -> Vec<ThermalRule> {
    let r = |sensor: &str, action, covered_by: Option<&str>, reason: &str| ThermalRule {
        sensor: sensor.to_owned(),
        action,
        covered_by: covered_by.map(str::to_owned),
        reason: reason.to_owned(),
    };
    vec![
        r(
            "nvme:nvme1:*",
            ThermalAction::Exclude,
            None,
            "the NVMe-oF data disk's controller over RDMA: reads 0 K, wctemp/cctemp 0, not a thermal sensor; the host \
             Kingston's temperature is not visible from the card (XO ruling, 5 November 2026)",
        ),
        r(
            "nvme:nvme0:Composite",
            ThermalAction::Watch,
            None,
            "boot NVMe composite: crit is the drive's CCTEMP",
        ),
        r(
            "nvme:nvme0:*",
            ThermalAction::CoveredBy,
            Some("nvme:nvme0:Composite"),
            "boot NVMe extra sensor: no crit and a sentinel max; covered by the composite CCTEMP, never a threshold \
             from the sentinel (XO ruling, 5 November 2026)",
        ),
        r(
            "acpitz:*",
            ThermalAction::CoveredBy,
            Some("thermal_zone*"),
            ACPITZ_REASON,
        ),
    ]
}

/// The reason of the `acpitz:*` rule, in the XO's words (ruling of 5 November 2026 on #703), with the capture that
/// met its condition (16 pairs, 1:1, |zone − acpitz| = 0 m°C in three rounds).
pub const ACPITZ_REASON: &str = "ACPI zones' own hwmon view; critical trips are the thresholds; XO ruling 5 November \
     2026, conditional on the pairwise capture evidence/runs/seam19-acpitz-pairwise-fsp01-20261105/README.md";

/// One entry of [`RunDefinition::thermal_required`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalRequired {
    /// Sensor key pattern, as in [`ThermalRule::sensor`].
    pub sensor: String,
    /// Which class of the card it stands for (recorded in every definition).
    pub reason: String,
}

/// The sensor classes D40 must watch on the fsp01 BF3 (#703 review: "at least one watched sensor per required
/// class"), written here independently of the committed `card-guard-thermal.v1.json`, which tests compare with it.
pub fn default_thermal_required() -> Vec<ThermalRequired> {
    let q = |sensor: &str, reason: &str| ThermalRequired {
        sensor: sensor.to_owned(),
        reason: reason.to_owned(),
    };
    vec![
        q(
            "mlx5:*:asic",
            "the BF3 ASIC (crit 91 °C, cut 89 °C at the 2 °C margin, q5)",
        ),
        q(
            "mlx5:*:Module*",
            "the network modules (crit 70 °C, cut 68 °C)",
        ),
        q(
            "nvme:nvme0:Composite",
            "the boot NVMe composite (CCTEMP 85.85 °C, cut 83.85 °C)",
        ),
        q(
            "thermal_zone*",
            "the 16 ACPI thermal zones (critical trips 105/115 °C, cuts 103/113 °C)",
        ),
    ]
}

/// One sensor as read on the card (milli-degrees C; `None` when the file is absent or unreadable).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalReading {
    /// `<hwmon name>:<device>:<label>` (never the hwmon index, which can change across boots) or `thermal_zone<N>`.
    pub key: String,
    /// The current reading.
    pub input_mc: Option<i64>,
    /// The device's own critical threshold: hwmon `temp<n>_crit`, or the zone's lowest `critical` trip point.
    pub crit_mc: Option<i64>,
    /// hwmon `temp<n>_crit_alarm`, where exposed.
    pub crit_alarm: Option<bool>,
    /// The warning point: hwmon `temp<n>_max`, or the zone's lowest `hot`/`passive` trip point.
    pub warn_mc: Option<i64>,
}

/// One sensor's resolved rule, recorded in every card result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalSensorPlan {
    /// The sensor key.
    pub key: String,
    /// The applied action.
    pub action: ThermalAction,
    /// The threshold used (`watch` only).
    pub crit_mc: Option<i64>,
    /// crit − margin: a reading at or above it terminates (`watch` only).
    pub cut_mc: Option<i64>,
    /// The re-entry point: the exposed warning point when plausible and below the cut, else the cut (`watch` only).
    pub warn_mc: Option<i64>,
    /// `max`, `trip` or `cut` (where `warn_mc` came from; `watch` only).
    pub warn_source: Option<String>,
    /// `covered-by` only: the covering pattern.
    pub covered_by: Option<String>,
    /// The rule's reason.
    pub reason: String,
}

/// The reading that terminated a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalTrip {
    /// `thermal-critical-margin` or `thermal-crit-alarm`.
    pub trigger: String,
    /// The sensor key.
    pub sensor: String,
    /// The reading (`None` for an alarm on an unreadable input).
    pub reading_mc: Option<i64>,
    /// Its critical threshold.
    pub crit_mc: i64,
    /// Its cut.
    pub cut_mc: i64,
    /// Seconds since card-guard started (before the start checks, so before the workload): the stale clock's base,
    /// not the base of a [`Sample`]'s `t_s` (the workload start). 0 for a refusal at start.
    pub t_s: f64,
}

/// The critical rule's record in a card result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalRecord {
    /// The definition's margin.
    pub margin_c: f64,
    /// Every sensor with its resolved rule.
    pub sensors: Vec<ThermalSensorPlan>,
    /// The highest watched reading seen over the run.
    pub max_mc: Option<i64>,
    /// The sensor of `max_mc`.
    pub hottest: Option<String>,
    /// The smallest cut − reading seen over the run (negative once a cut was reached).
    pub min_headroom_mc: Option<i64>,
    /// The terminating reading, when the rule fired.
    pub trip: Option<ThermalTrip>,
    /// The longest reader sweep of the run, in seconds (#703 gates: the stale rule's budget is about 0.85 s per
    /// sweep for the first sensor of a sweep, so this is the evidence that the card's sensors fit it). Absent in
    /// results before #703's fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sweep_s: Option<f64>,
}

/// `card-guard thermal-clear`'s answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThermalClearResult {
    /// Always [`THERMAL_CLEAR`].
    pub schema: String,
    /// Every watched sensor stayed below its warning point for `thermal_reentry_s`; the marker was removed.
    pub cleared: bool,
    /// Seconds waited.
    pub waited_s: f64,
    /// Why not, when not cleared.
    pub reason: Option<String>,
    /// The hottest watched sensor at the end, with its reading.
    pub hottest: Option<String>,
}

/// The D40 definition errors of a `card` definition (none for `host`): the margin missing, negative or not finite;
/// a re-entry time below 600 s outside a fixture run; a rule without a pattern or reason, or with a `covered_by` that
/// does not fit its action. Shared by [`validate_definition`] and the runner's plan check.
pub fn thermal_definition_errors(d: &RunDefinition) -> Vec<String> {
    let mut e = Vec::new();
    if d.guard_profile != GuardProfile::Card {
        return e;
    }
    // SEAM-19 INV-DEP-68: the margin is required on a card; it is never defaulted.
    match d.thermal_margin_c {
        None => e.push(
            "thermal_margin_c missing: a card run names its D40 margin below each sensor's critical threshold"
                .to_owned(),
        ),
        Some(m) if !m.is_finite() || m < 0.0 => e.push(format!(
            "thermal_margin_c {m} is not a finite number >= 0"
        )),
        Some(_) => {}
    }
    if d.thermal_reentry_s < THERMAL_REENTRY_S && d.fixture_root.is_none() {
        e.push(format!(
            "thermal_reentry_s {} is below D40's {THERMAL_REENTRY_S} s",
            d.thermal_reentry_s
        ));
    }
    // SEAM-19 INV-DEP-68: the classes D40 must watch are named in every card definition, never defaulted.
    if d.thermal_required.is_empty() {
        e.push(
            "thermal_required missing: a card run names the sensor classes D40 must watch"
                .to_owned(),
        );
    }
    for (i, q) in d.thermal_required.iter().enumerate() {
        if q.sensor.trim().is_empty() || q.reason.trim().is_empty() {
            e.push(format!(
                "thermal_required[{i}]: an entry names its sensor pattern and its reason"
            ));
        }
    }
    // SEAM-19 INV-DEP-68: (#703 gates, CYW A1 / SEC MED-2) a definition may add classes, never drop one of the card's:
    // every class of `default_thermal_required` is listed with its exact pattern, so no definition can widen or drop
    // the ASIC, module, boot NVMe or zone class (a `*` entry would satisfy any rule set).
    if !d.thermal_required.is_empty() {
        for q in default_thermal_required() {
            if !d.thermal_required.iter().any(|x| x.sensor == q.sensor) {
                e.push(format!(
                    "thermal_required lacks the card's class `{}`",
                    q.sensor
                ));
            }
        }
    }
    for (i, r) in d.thermal_rules.iter().enumerate() {
        if r.sensor.trim().is_empty() || r.reason.trim().is_empty() {
            e.push(format!(
                "thermal_rules[{i}]: a rule names its sensor and its reason"
            ));
        }
        let cover = r
            .covered_by
            .as_deref()
            .is_some_and(|c| !c.trim().is_empty());
        match (r.action, cover, r.covered_by.is_some()) {
            (ThermalAction::CoveredBy, true, _)
            | (ThermalAction::Watch | ThermalAction::Exclude, _, false) => {}
            (ThermalAction::CoveredBy, false, _) => e.push(format!(
                "thermal_rules[{i}]: covered-by `{}` names no covering sensor",
                r.sensor
            )),
            _ => e.push(format!(
                "thermal_rules[{i}]: only a covered-by rule carries covered_by (`{}`)",
                r.sensor
            )),
        }
    }
    e
}

/// Plausible as a threshold or warning point (milli-degrees C).
pub fn plausible_mc(v: i64) -> bool {
    v > 0 && v <= THERMAL_PLAUSIBLE_MAX_MC
}

/// `*`-glob match of a whole sensor key (`*` matches any run of characters, colons included; nothing else is special).
pub fn sensor_matches(pattern: &str, key: &str) -> bool {
    let (p, k) = (pattern.as_bytes(), key.as_bytes());
    let (mut pi, mut ki) = (0usize, 0usize);
    // The last `*` seen and the key position it was tried at, for backtracking.
    let mut star: Option<(usize, usize)> = None;
    while ki < k.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ki));
            pi += 1;
        } else if pi < p.len() && p[pi] == k[ki] {
            pi += 1;
            ki += 1;
        } else if let Some((sp, sk)) = star {
            pi = sp + 1;
            ki = sk + 1;
            star = Some((sp, sk + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Resolves every sensor against the rules (D40): the first matching rule applies and a sensor no rule names is
/// watched (fail closed). A watched sensor needs a plausible critical threshold of its own; its cut is crit − margin,
/// and its warning point is the exposed one when plausible and below the cut, else the cut (never derived from an
/// implausible value). Errors name each refusal: a watched sensor without a threshold, a `covered-by` sensor whose
/// cover is not watched, no sensor at all, and (SEAM-19 0.49, nv-stx's ruling (2)) an `exclude` rule on a sensor with
/// a plausible crit of its own (`thermal-exclude-plausible-crit:<key>`) and a reading of a required class with a
/// plausible crit that is neither watched nor covered by a watched sensor (`thermal-required-unwatched:<class>:<key>`).
pub fn resolve_thermal(
    readings: &[ThermalReading],
    rules: &[ThermalRule],
    required: &[ThermalRequired],
    margin_c: f64,
) -> Result<Vec<ThermalSensorPlan>, Vec<String>> {
    if readings.is_empty() {
        return Err(vec!["thermal-no-sensors".to_owned()]);
    }
    let margin_mc = (margin_c * 1000.0).round() as i64;
    let mut errors = Vec::new();
    let mut plan = Vec::with_capacity(readings.len());
    for (i, rd) in readings.iter().enumerate() {
        // SEAM-19 INV-DEP-68: two sensors under one key would let the tick lookup (first key match) read one of
        // them and never the other, so a duplicate key is refused once, never resolved twice.
        if let Some(first) = readings.iter().position(|o| o.key == rd.key)
            && first < i
        {
            let e = format!("thermal-duplicate-key:{}", rd.key);
            if !errors.contains(&e) {
                errors.push(e);
            }
            continue;
        }
        let rule = rules.iter().find(|r| sensor_matches(&r.sensor, &rd.key));
        let action = rule.map_or(ThermalAction::Watch, |r| r.action);
        let reason = rule.map_or_else(
            || "no rule names it: watched (fail closed)".to_owned(),
            |r| r.reason.clone(),
        );
        let mut p = ThermalSensorPlan {
            key: rd.key.clone(),
            action,
            crit_mc: None,
            cut_mc: None,
            warn_mc: None,
            warn_source: None,
            covered_by: None,
            reason,
        };
        match action {
            ThermalAction::Watch => match rd.crit_mc.filter(|c| plausible_mc(*c)) {
                None => errors.push(format!("thermal-threshold-missing:{}", rd.key)),
                Some(crit) => {
                    let cut = crit - margin_mc;
                    let exposed = if rd.key.starts_with("thermal_zone") {
                        "trip"
                    } else {
                        "max"
                    };
                    let (warn, src) = match rd.warn_mc.filter(|w| plausible_mc(*w) && *w < cut) {
                        Some(w) => (w, exposed),
                        None => (cut, "cut"),
                    };
                    p.crit_mc = Some(crit);
                    p.cut_mc = Some(cut);
                    p.warn_mc = Some(warn);
                    p.warn_source = Some(src.to_owned());
                }
            },
            // SEAM-19 INV-DEP-68: (nv-stx's ruling (2), 0.49) `exclude` only for a sensor with no plausible crit of its
            // own (nvme1 at 0 K), for every sensor, in a required class or not.
            ThermalAction::Exclude => {
                if rd.crit_mc.is_some_and(plausible_mc) {
                    errors.push(format!("thermal-exclude-plausible-crit:{}", rd.key));
                }
            }
            ThermalAction::CoveredBy => {
                p.covered_by = rule.and_then(|r| r.covered_by.clone());
            }
        }
        plan.push(p);
    }
    for p in plan.iter().filter(|p| p.action == ThermalAction::CoveredBy) {
        let cover = p.covered_by.as_deref().unwrap_or_default();
        let covered = !cover.is_empty()
            && plan.iter().any(|w| {
                w.action == ThermalAction::Watch
                    && w.cut_mc.is_some()
                    && sensor_matches(cover, &w.key)
            });
        if !covered {
            errors.push(format!(
                "thermal-cover-missing:{} (covered by `{cover}`, which watches nothing)",
                p.key
            ));
        }
    }
    // SEAM-19 INV-DEP-68: (#703 review MED) rules that leave nothing watched, or leave a required class unwatched
    // (for example the ASICs "covered" by the ACPI zones), never start a run that reports `temperatures: ok`.
    let watching = |pat: &str| {
        plan.iter().any(|w| {
            w.action == ThermalAction::Watch && w.cut_mc.is_some() && sensor_matches(pat, &w.key)
        })
    };
    if !plan
        .iter()
        .any(|w| w.action == ThermalAction::Watch && w.cut_mc.is_some())
    {
        errors.push("thermal-no-watched-sensor".to_owned());
    }
    for q in required {
        if !watching(&q.sensor) {
            errors.push(format!("thermal-required-unwatched:{}", q.sensor));
        }
    }
    // SEAM-19 INV-DEP-68: (nv-stx's ruling (2), 0.49) per match, not per class: every reading of a required class with
    // a plausible crit of its own is watched with a cut, or covered by a pattern that watches one. With the exclude
    // rule and the cover check above, every reading this refuses is already refused by one of them (an `exclude` by
    // `thermal-exclude-plausible-crit`, an unwatched cover by `thermal-cover-missing`): defence in depth.
    for p in &plan {
        let Some(rd) = readings.iter().find(|r| r.key == p.key) else {
            continue;
        };
        if !rd.crit_mc.is_some_and(plausible_mc) {
            continue;
        }
        let ok = match p.action {
            ThermalAction::Watch => p.cut_mc.is_some(),
            ThermalAction::CoveredBy => p
                .covered_by
                .as_deref()
                .is_some_and(|c| !c.is_empty() && watching(c)),
            ThermalAction::Exclude => false,
        };
        if ok {
            continue;
        }
        for q in required
            .iter()
            .filter(|q| sensor_matches(&q.sensor, &p.key))
        {
            errors.push(format!("thermal-required-unwatched:{}:{}", q.sensor, p.key));
        }
    }
    if errors.is_empty() {
        Ok(plan)
    } else {
        Err(errors)
    }
}

/// The watched sensors of a plan with their reading (`None` when absent from `readings`).
fn watched<'a>(
    plan: &'a [ThermalSensorPlan],
    readings: &'a [ThermalReading],
) -> impl Iterator<Item = (&'a ThermalSensorPlan, Option<&'a ThermalReading>)> {
    plan.iter()
        .filter(|p| p.action == ThermalAction::Watch)
        .map(move |p| (p, readings.iter().find(|r| r.key == p.key)))
}

/// The critical rule on one set of readings: the first watched sensor whose `crit_alarm` is set or whose reading is at
/// or above its cut.
pub fn thermal_trip(
    plan: &[ThermalSensorPlan],
    readings: &[ThermalReading],
    t_s: f64,
) -> Option<ThermalTrip> {
    watched(plan, readings).find_map(|(p, r)| {
        let r = r?;
        let (crit, cut) = effective_cut(p, r)?;
        let trigger = if r.crit_alarm == Some(true) {
            "thermal-crit-alarm"
        } else if r.input_mc.is_some_and(|v| v >= cut) {
            "thermal-critical-margin"
        } else {
            return None;
        };
        Some(ThermalTrip {
            trigger: trigger.to_owned(),
            sensor: p.key.clone(),
            reading_mc: r.input_mc,
            crit_mc: crit,
            cut_mc: cut,
            t_s,
        })
    })
}

/// A watched sensor's critical threshold and cut for this reading (#703 LOW-6): the start plan's, unless the sensor
/// now reports a lower plausible crit, which then moves the cut by the same margin. A crit that rises, or turns
/// implausible or unreadable, never loosens the start plan.
fn effective_cut(p: &ThermalSensorPlan, r: &ThermalReading) -> Option<(i64, i64)> {
    let (crit, cut) = (p.crit_mc?, p.cut_mc?);
    Some(match r.crit_mc.filter(|c| plausible_mc(*c)) {
        Some(now) if now < crit => (now, now - (crit - cut)),
        _ => (crit, cut),
    })
}

/// The hottest watched reading (the first in plan order on a tie) and the smallest headroom (cut − reading) over the
/// watched sensors that have a reading.
pub fn thermal_headroom(
    plan: &[ThermalSensorPlan],
    readings: &[ThermalReading],
) -> (Option<(String, i64)>, Option<i64>) {
    let mut hot: Option<(String, i64)> = None;
    let mut head: Option<i64> = None;
    for (p, r) in watched(plan, readings) {
        let (Some(r), Some(v)) = (r, r.and_then(|r| r.input_mc)) else {
            continue;
        };
        let Some((_, cut)) = effective_cut(p, r) else {
            continue;
        };
        if hot.as_ref().is_none_or(|h| v > h.1) {
            hot = Some((p.key.clone(), v));
        }
        head = Some(head.map_or(cut - v, |h| h.min(cut - v)));
    }
    (hot, head)
}

/// The watched sensors with no reading in `readings` (absent or unreadable).
pub fn thermal_unread(plan: &[ThermalSensorPlan], readings: &[ThermalReading]) -> Vec<String> {
    watched(plan, readings)
        .filter(|(_, r)| r.and_then(|r| r.input_mc).is_none())
        .map(|(p, _)| p.key.clone())
        .collect()
}

/// Every watched sensor has a reading below its warning point (the re-entry condition); an unread one never is.
pub fn thermal_below_warning(plan: &[ThermalSensorPlan], readings: &[ThermalReading]) -> bool {
    watched(plan, readings).all(|(p, r)| {
        matches!((r.and_then(|r| r.input_mc), p.warn_mc), (Some(v), Some(w)) if v < w)
            && r.and_then(|r| r.crit_alarm) != Some(true)
    })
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
    // SEAM-19 INV-DEP-68: a card run names its critical-temperature margin (D40); the guard refuses it otherwise.
    e.extend(thermal_definition_errors(d));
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
    /// Temperatures in milli-degrees C by source (`hwmonN/<name>/<label>`, `thermal_zoneN`): recorded, never
    /// judged here (D25). The D40 critical rule judges the keyed readings of [`resolve_thermal`]'s plan, not this map.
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
    /// D40 live watch: the hottest watched reading this second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_max_mc: Option<i64>,
    /// D40 live watch: the sensor of `thermal_max_mc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_hottest: Option<String>,
    /// D40 live watch: the smallest cut − reading over the watched sensors this second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_headroom_mc: Option<i64>,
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
    /// The critical-temperature rule (D40; `card` only): the resolved sensors, the run's hottest reading and smallest
    /// headroom, and the terminating reading. Left out when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal: Option<ThermalRecord>,
    /// The longest completed capture per kind (`devlink`, `units`), in seconds, run off the control loop (SEAM-19
    /// INV-DEP-68, #703 re-review): each is stamped at the start of its read and goes stale after 2 s, so a capture over
    /// about 1 s fails closed. Left out when no capture completed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capture_max_s: BTreeMap<String, f64>,
}

// The IP accounting parser lives in `nv-stx-config` (WP-D0-04 task 9, T1), shared with the agent's footprint report.
// Re-exported unchanged, so `guard::IpWindow` and the other paths, and every serialized form, stay as they were.
pub use nv_stx_config::ip_accounting::{
    IP_ACCOUNTING_PROPERTIES, IpCounters, IpDelta, IpSample, IpWindow, ip_window, ip_window_errors,
    parse_ip_sample,
};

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
            "max_duration_s": 60, "mem_floor_kib": 1024, "root_free_floor_pct": 10.0, "thermal_margin_c": 2.0,
            "thermal_rules": default_thermal_rules(), "thermal_required": default_thermal_required()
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

    // The parser's own tests (ip_sample_reads_counters_..., ip_window_is_a_delta_...) moved with it to
    // `nv_stx_config::ip_accounting` (WP-D0-04 task 9, T1).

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

    /// The fsp01 card's sensors with the thresholds read on it on 5 November 2026 (read-only; the coordinator's
    /// `minio-card-thermal-ro.out`): two mlx5 PFs (ASIC crit 91 °C, Module crit 70 °C, no max, no crit_alarm), the boot
    /// NVMe (Composite crit 85.85 °C, max 81.85 °C; Sensor 1 no crit, the sentinel max 65 261.85 °C), the NVMe-oF
    /// controller at 0 K, zones 0-14 critical 115 °C and zone 15 critical 105 °C, and the acpitz hwmon view.
    fn fsp01_readings() -> Vec<ThermalReading> {
        let s = |key: &str, input: i64, crit: Option<i64>, warn: Option<i64>| ThermalReading {
            key: key.to_owned(),
            input_mc: Some(input),
            crit_mc: crit,
            crit_alarm: None,
            warn_mc: warn,
        };
        let mut v = vec![
            s("mlx5:0000:03:00.0:asic", 70_000, Some(91_000), None),
            s("mlx5:0000:03:00.0:Module0", 53_000, Some(70_000), None),
            s("mlx5:0000:03:00.1:asic", 70_000, Some(91_000), None),
            s("mlx5:0000:03:00.1:Module1", 49_000, Some(70_000), None),
            s("nvme:nvme0:Composite", 59_850, Some(85_850), Some(81_850)),
            s("nvme:nvme0:Sensor 1", 59_850, None, Some(65_261_850)),
            s("nvme:nvme1:Composite", -273_150, None, None),
            s("acpitz:thermal_zone0:temp1", 64_400, None, None),
        ];
        for z in 0..16 {
            let crit = if z == 15 { 105_000 } else { 115_000 };
            v.push(s(&format!("thermal_zone{z}"), 65_000, Some(crit), None));
        }
        v
    }

    fn set(v: &mut [ThermalReading], key: &str, mc: i64) {
        v.iter_mut().find(|r| r.key == key).unwrap().input_mc = Some(mc);
    }

    /// D40 (operator decision, 5 November 2026): the margin is a required card field; missing, negative or not
    /// finite is refused, a host definition does not need it.
    #[test]
    fn ct_dep_86_thermal_margin_is_required_on_a_card() {
        assert!(validate_definition(&def()).is_ok(), "PRESERVE: margin 2");
        let mut d = def();
        d.thermal_margin_c = None;
        assert!(validate_definition(&d).is_err(), "DENY: missing margin");
        for bad in [-1.0, -0.1, f64::NAN, f64::INFINITY] {
            d.thermal_margin_c = Some(bad);
            assert!(validate_definition(&d).is_err(), "DENY: margin {bad}");
        }
        d.thermal_margin_c = Some(0.0);
        assert!(validate_definition(&d).is_ok(), "PRESERVE: margin 0");
        // A card definition may not lower the re-entry time below D40's 10 min outside a fixture run.
        let mut d = def();
        d.thermal_reentry_s = 60;
        assert!(validate_definition(&d).is_err(), "DENY: 60 s re-entry");
        d.fixture_root = Some("/tmp/fx".into());
        assert!(validate_definition(&d).is_ok(), "PRESERVE: a fixture run");
        // A covered-by rule names what covers it; no other action carries one.
        let mut d = def();
        d.thermal_rules[0].covered_by = Some("x".into());
        assert!(
            validate_definition(&d).is_err(),
            "DENY: exclude with covered_by"
        );
        let mut d = def();
        d.thermal_rules[2].covered_by = None;
        assert!(
            validate_definition(&d).is_err(),
            "DENY: covered-by without a target"
        );
        // Host profile: the critical rule is the card's; no margin needed.
        let mut h = def();
        h.thermal_margin_c = None;
        h.guard_profile = GuardProfile::Host;
        h.guard_device = Some("/dev/nvme1n1".into());
        assert!(validate_definition(&h).is_ok(), "PRESERVE: host profile");
        // The rules travel with the definition (XO ruling): absent means none, which fails closed on the fsp01
        // sensors (the 0 K NVMe-oF controller and the acpitz view have no threshold); the re-entry time defaults to 600 s.
        let d: RunDefinition = serde_json::from_value(serde_json::json!({
            "schema": RUN_DEFINITION, "run_id": "r1", "workload": ["/bin/true"], "out_dir": "/tmp/x",
            "max_duration_s": 60, "mem_floor_kib": 1024, "root_free_floor_pct": 10.0, "thermal_margin_c": 2.0
        }))
        .unwrap();
        assert!(d.thermal_rules.is_empty());
        assert_eq!(d.thermal_reentry_s, 600);
        let e = resolve_thermal(&fsp01_readings(), &d.thermal_rules, &[], 2.0).unwrap_err();
        assert!(
            e.contains(&"thermal-threshold-missing:nvme:nvme1:Composite".to_owned()),
            "DENY: {e:?}"
        );
        assert!(
            serde_json::to_string(&def())
                .unwrap()
                .contains("nvme:nvme1:*"),
            "PRESERVE: the exclusion and its reason are in the definition"
        );
    }

    /// D40 on the card's own thresholds with the operator's 2 °C margin (q5): crit − 2 terminates, crit − 3 does not;
    /// a different margin moves the cut; the excluded and covered sensors never trip or refuse.
    #[test]
    fn ct_dep_86_critical_rule_on_the_fsp01_thresholds() {
        let rules = default_thermal_rules();
        let plan = resolve_thermal(&fsp01_readings(), &rules, &default_thermal_required(), 2.0)
            .expect("PRESERVE: the card resolves");
        let get = |k: &str| plan.iter().find(|p| p.key == k).unwrap().clone();
        assert_eq!(get("mlx5:0000:03:00.0:asic").cut_mc, Some(89_000));
        assert_eq!(get("mlx5:0000:03:00.1:Module1").cut_mc, Some(68_000));
        assert_eq!(get("nvme:nvme0:Composite").cut_mc, Some(83_850));
        assert_eq!(get("thermal_zone3").cut_mc, Some(113_000));
        assert_eq!(get("thermal_zone15").cut_mc, Some(103_000));
        assert_eq!(get("nvme:nvme1:Composite").action, ThermalAction::Exclude);
        let s1 = get("nvme:nvme0:Sensor 1");
        assert_eq!(s1.action, ThermalAction::CoveredBy);
        assert_eq!(s1.crit_mc, None, "never a threshold from the sentinel max");
        assert_eq!(
            get("acpitz:thermal_zone0:temp1").action,
            ThermalAction::CoveredBy
        );
        // Warning points: the NVMe max 81 850 is plausible and below its cut 83 850, so it is used; the mlx5 sensors
        // expose none, so the cut is.
        assert_eq!(
            (
                get("nvme:nvme0:Composite").warn_mc,
                get("nvme:nvme0:Composite").warn_source.as_deref()
            ),
            (Some(81_850), Some("max"))
        );
        assert_eq!(
            get("mlx5:0000:03:00.0:asic").warn_source.as_deref(),
            Some("cut")
        );
        // With 5 °C the NVMe max (81 850) is above the cut (80 850), so the cut is the warning point.
        let plan5 = resolve_thermal(&fsp01_readings(), &rules, &[], 5.0).unwrap();
        let c5 = plan5
            .iter()
            .find(|p| p.key == "nvme:nvme0:Composite")
            .unwrap();
        assert_eq!(
            (c5.warn_mc, c5.warn_source.as_deref()),
            (Some(80_850), Some("cut"))
        );
        // The idle card is clear.
        assert_eq!(thermal_trip(&plan, &fsp01_readings(), 1.0), None);
        // Hottest: the ASICs at 70 °C (the first in sensor order); headroom: Module0 68 000 − 53 000 = 15 000 is the
        // smallest (ASIC 19 000, Module1 19 000, Composite 24 000, zone 15 38 000, zones 0-14 48 000).
        let (hot, head) = thermal_headroom(&plan, &fsp01_readings());
        assert_eq!(hot, Some(("mlx5:0000:03:00.0:asic".to_owned(), 70_000)));
        assert_eq!(head, Some(15_000));
        for (key, at, below) in [
            ("mlx5:0000:03:00.0:asic", 89_000, 88_000),
            ("mlx5:0000:03:00.1:asic", 89_000, 88_000),
            ("mlx5:0000:03:00.0:Module0", 68_000, 67_000),
            ("nvme:nvme0:Composite", 83_850, 82_850),
            ("thermal_zone3", 113_000, 112_000),
            ("thermal_zone15", 103_000, 102_000),
        ] {
            let mut r = fsp01_readings();
            set(&mut r, key, at);
            let t = thermal_trip(&plan, &r, 7.0).unwrap_or_else(|| panic!("DENY: {key} at {at}"));
            assert_eq!(
                (t.trigger.as_str(), t.sensor.as_str(), t.reading_mc, t.t_s),
                ("thermal-critical-margin", key, Some(at), 7.0)
            );
            let mut r = fsp01_readings();
            set(&mut r, key, below);
            assert_eq!(
                thermal_trip(&plan, &r, 7.0),
                None,
                "PRESERVE: {key} at {below}"
            );
        }
        // A different margin moves the cut: 3 °C → the ASIC terminates at 88, not at 87; 5 °C → at 86, not at 85
        // (the reading 88 that margin 2 lets run).
        let plan3 =
            resolve_thermal(&fsp01_readings(), &rules, &default_thermal_required(), 3.0).unwrap();
        let mut r = fsp01_readings();
        set(&mut r, "mlx5:0000:03:00.0:asic", 87_000);
        assert_eq!(thermal_trip(&plan3, &r, 1.0), None);
        set(&mut r, "mlx5:0000:03:00.0:asic", 88_000);
        assert!(thermal_trip(&plan3, &r, 1.0).is_some());
        assert_eq!(thermal_trip(&plan, &r, 1.0), None, "margin 2 at 88");
        set(&mut r, "mlx5:0000:03:00.0:asic", 85_000);
        assert_eq!(thermal_trip(&plan5, &r, 1.0), None);
        set(&mut r, "mlx5:0000:03:00.0:asic", 86_000);
        assert!(thermal_trip(&plan5, &r, 1.0).is_some());
        // A crit_alarm terminates whatever the reading.
        let mut r = fsp01_readings();
        r[0].crit_alarm = Some(true);
        assert_eq!(
            thermal_trip(&plan, &r, 2.0).map(|t| t.trigger),
            Some("thermal-crit-alarm".to_owned())
        );
        // Excluded and covered sensors never trip, whatever they read.
        let mut r = fsp01_readings();
        set(&mut r, "nvme:nvme1:Composite", 500_000);
        set(&mut r, "nvme:nvme0:Sensor 1", 150_000);
        assert_eq!(thermal_trip(&plan, &r, 1.0), None);
        // Unread watched sensors are named; unread excluded ones are not.
        let mut r = fsp01_readings();
        r.retain(|x| x.key != "thermal_zone7" && x.key != "nvme:nvme1:Composite");
        assert_eq!(thermal_unread(&plan, &r), vec!["thermal_zone7".to_owned()]);
        r = fsp01_readings();
        r[1].input_mc = None;
        assert_eq!(
            thermal_unread(&plan, &r),
            vec!["mlx5:0000:03:00.0:Module0".to_owned()]
        );
        // Re-entry: every watched sensor below its warning point.
        assert!(thermal_below_warning(&plan, &fsp01_readings()));
        let mut r = fsp01_readings();
        set(&mut r, "nvme:nvme0:Composite", 81_850);
        assert!(!thermal_below_warning(&plan, &r), "at the NVMe max");
        set(&mut r, "nvme:nvme0:Composite", 81_800);
        assert!(thermal_below_warning(&plan, &r), "just below it");
        let mut r = fsp01_readings();
        r.retain(|x| x.key != "thermal_zone2");
        assert!(
            !thermal_below_warning(&plan, &r),
            "an unread sensor is never below"
        );
    }

    /// D40 refusals: a watched sensor without a plausible threshold (missing, the sentinel, 0) refuses the start; a
    /// new sensor no rule names is watched (fail closed); a covered-by covering nothing refuses; no sensor refuses.
    #[test]
    fn ct_dep_86_missing_thresholds_refuse_the_start() {
        let rules = default_thermal_rules();
        let mut r = fsp01_readings();
        r[0].crit_mc = None;
        let e = resolve_thermal(&r, &rules, &[], 5.0).unwrap_err();
        assert_eq!(
            e,
            vec!["thermal-threshold-missing:mlx5:0000:03:00.0:asic".to_owned()]
        );
        for bogus in [65_261_850, 0, -273_150] {
            let mut r = fsp01_readings();
            r[4].crit_mc = Some(bogus);
            assert!(
                resolve_thermal(&r, &rules, &[], 5.0).is_err(),
                "DENY: Composite crit {bogus}"
            );
        }
        let mut r = fsp01_readings();
        r.push(ThermalReading {
            key: "k10temp:0000:00:18.3:Tctl".into(),
            input_mc: Some(40_000),
            ..Default::default()
        });
        assert!(
            resolve_thermal(&r, &rules, &[], 5.0).is_err(),
            "DENY: an unknown sensor without crit"
        );
        r.last_mut().unwrap().crit_mc = Some(95_000);
        assert!(
            resolve_thermal(&r, &rules, &[], 5.0).is_ok(),
            "PRESERVE: with its own crit it is watched"
        );
        // nvme0's Sensor 1 is covered only while the Composite is watched.
        let r: Vec<_> = fsp01_readings()
            .into_iter()
            .filter(|x| x.key != "nvme:nvme0:Composite")
            .collect();
        let e = resolve_thermal(&r, &rules, &[], 5.0).unwrap_err();
        assert!(
            e.iter()
                .any(|x| x.starts_with("thermal-cover-missing:nvme:nvme0:Sensor 1")),
            "{e:?}"
        );
        assert_eq!(
            resolve_thermal(&[], &rules, &[], 5.0).unwrap_err(),
            vec!["thermal-no-sensors".to_owned()]
        );
        // The glob.
        assert!(sensor_matches("nvme:nvme1:*", "nvme:nvme1:Composite"));
        assert!(sensor_matches("thermal_zone*", "thermal_zone15"));
        assert!(!sensor_matches("nvme:nvme1:*", "nvme:nvme10:Composite"));
        assert!(!sensor_matches("thermal_zone1", "thermal_zone15"));
        assert!(sensor_matches("*", "anything"));
    }

    /// D40: two sensors under one key refuse the start (named once, however many copies); the same readings with
    /// distinct keys resolve.
    #[test]
    fn ct_dep_86_duplicate_sensor_key_refuses_the_start() {
        let rules = default_thermal_rules();
        let mut r = fsp01_readings();
        assert!(
            resolve_thermal(&r, &rules, &default_thermal_required(), 2.0).is_ok(),
            "PRESERVE: the fsp01 readings resolve"
        );
        let mut hot = r[0].clone();
        hot.input_mc = Some(95_000);
        r.push(hot.clone());
        r.push(hot);
        let e = resolve_thermal(&r, &rules, &default_thermal_required(), 2.0).unwrap_err();
        assert_eq!(
            e,
            vec![format!("thermal-duplicate-key:{}", r[0].key)],
            "DENY: a duplicate key, named once"
        );
    }

    /// #703 review MED (nv-stx; XO, 5 November 2026): rules that leave nothing watched, or a required class unwatched,
    /// refuse; the fsp01 rules and classes resolve (PRESERVE). A card definition names its classes; a host one need not.
    #[test]
    fn ct_dep_86_the_watch_set_must_cover_every_required_class() {
        let req = default_thermal_required();
        assert!(
            resolve_thermal(&fsp01_readings(), &default_thermal_rules(), &req, 2.0).is_ok(),
            "PRESERVE: the fsp01 card"
        );
        let all_out = vec![ThermalRule {
            sensor: "*".into(),
            action: ThermalAction::Exclude,
            covered_by: None,
            reason: "everything".into(),
        }];
        let e = resolve_thermal(&fsp01_readings(), &all_out, &[], 2.0).unwrap_err();
        // SEAM-19 0.49 (nv-stx's ruling (2)): strengthened, never weakened. The exclude rule now also names every
        // fsp01 sensor with a plausible crit of its own (both ASICs, both modules, the Composite, the 16 zones), in
        // reading order, and none without one (nvme1 at 0 K, Sensor 1, the acpitz view); the empty watch set is still
        // refused.
        let mut want: Vec<String> = [
            "mlx5:0000:03:00.0:asic",
            "mlx5:0000:03:00.0:Module0",
            "mlx5:0000:03:00.1:asic",
            "mlx5:0000:03:00.1:Module1",
            "nvme:nvme0:Composite",
        ]
        .iter()
        .map(|k| format!("thermal-exclude-plausible-crit:{k}"))
        .chain((0..16).map(|z| format!("thermal-exclude-plausible-crit:thermal_zone{z}")))
        .collect();
        want.push("thermal-no-watched-sensor".to_owned());
        assert_eq!(
            want.len(),
            22,
            "harness: 21 plausible-crit sensors and the class error"
        );
        assert_eq!(e, want, "DENY");
        for k in [
            "nvme:nvme1:Composite",
            "nvme:nvme0:Sensor 1",
            "acpitz:thermal_zone0:temp1",
        ] {
            assert!(!e.iter().any(|x| x.ends_with(k)), "{k}: {e:?}");
        }
        let mut asic_by_zone = default_thermal_rules();
        asic_by_zone.insert(
            0,
            ThermalRule {
                sensor: "mlx5:*".into(),
                action: ThermalAction::CoveredBy,
                covered_by: Some("thermal_zone*".into()),
                reason: "covered".into(),
            },
        );
        assert!(
            resolve_thermal(&fsp01_readings(), &asic_by_zone, &[], 2.0).is_ok(),
            "the hole without the required classes"
        );
        let e = resolve_thermal(&fsp01_readings(), &asic_by_zone, &req, 2.0).unwrap_err();
        assert_eq!(
            e,
            vec![
                "thermal-required-unwatched:mlx5:*:asic".to_owned(),
                "thermal-required-unwatched:mlx5:*:Module*".to_owned()
            ],
            "DENY"
        );
        // A required class whose only sensor is gone.
        let r: Vec<_> = fsp01_readings()
            .into_iter()
            .filter(|x| !x.key.starts_with("thermal_zone"))
            .collect();
        let e = resolve_thermal(&r, &default_thermal_rules(), &req, 2.0).unwrap_err();
        assert!(
            e.contains(&"thermal-required-unwatched:thermal_zone*".to_owned()),
            "{e:?}"
        );
        // The definition names the classes on a card, each with a reason.
        let mut d = def();
        d.thermal_required.clear();
        assert!(
            thermal_definition_errors(&d)
                .iter()
                .any(|m| m.starts_with("thermal_required missing")),
            "DENY"
        );
        d.thermal_required = vec![ThermalRequired {
            sensor: "mlx5:*:asic".into(),
            reason: " ".into(),
        }];
        assert!(!thermal_definition_errors(&d).is_empty(), "DENY: no reason");
        // #703 gates (CYW A1, SEC MED-2): a definition may add a class, never drop or widen one of the card's.
        for drop in 0..default_thermal_required().len() {
            let mut d = def();
            let gone = d.thermal_required.remove(drop).sensor;
            assert!(
                thermal_definition_errors(&d)
                    .iter()
                    .any(|m| m.contains(&format!("lacks the card's class `{gone}`"))),
                "DENY: {gone} dropped"
            );
        }
        let mut d = def();
        d.thermal_required = vec![ThermalRequired {
            sensor: "*".into(),
            reason: "anything".into(),
        }];
        assert!(
            thermal_definition_errors(&d).len() >= 4,
            "DENY: a `*` class stands for none of the card's"
        );
        let mut d = def();
        d.thermal_required.push(ThermalRequired {
            sensor: "k10temp:*".into(),
            reason: "an extra class".into(),
        });
        assert!(
            thermal_definition_errors(&d).is_empty(),
            "PRESERVE: an extra class"
        );
        // #703 check-gaps 38 (regression, green before the fix): an empty cover and a self-cover never resolve.
        let mut rules = default_thermal_rules();
        rules.insert(
            0,
            ThermalRule {
                sensor: "mlx5:*:asic".into(),
                action: ThermalAction::CoveredBy,
                covered_by: Some("mlx5:*:asic".into()),
                reason: "itself".into(),
            },
        );
        let e = resolve_thermal(&fsp01_readings(), &rules, &[], 2.0).unwrap_err();
        assert!(
            e.iter()
                .any(|x| x.starts_with("thermal-cover-missing:mlx5:0000:03:00.0:asic")),
            "DENY: a self-cover: {e:?}"
        );
        rules[0].covered_by = Some(String::new());
        let mut d = def();
        d.thermal_rules = rules.clone();
        assert!(
            !thermal_definition_errors(&d).is_empty(),
            "DENY: an empty cover in the definition"
        );
        assert!(
            resolve_thermal(&fsp01_readings(), &rules, &[], 2.0).is_err(),
            "DENY: an empty cover at resolve"
        );
        let mut h = def();
        h.thermal_required.clear();
        h.guard_profile = GuardProfile::Host;
        h.guard_device = Some("/dev/nvme1n1".into());
        assert!(thermal_definition_errors(&h).is_empty(), "PRESERVE: host");
        assert!(thermal_definition_errors(&def()).is_empty(), "PRESERVE");
    }

    /// SEAM-19 0.49 §3.27, INV-DEP-68 (nv-stx's ruling (2), 6 November 2026): every reading of a required class with a
    /// plausible crit of its own is watched or covered by a watched sensor, and `exclude` is allowed only for a sensor
    /// with no plausible crit. Every case asserts the exact refusals, so the exclude rule (c03) and the per-match rule
    /// (c04) are each killed by the string their own check emits.
    #[test]
    fn ct_dep_86_every_plausible_match_of_a_required_class_is_watched() {
        let req = default_thermal_required();
        let rule = |sensor: &str, action, covered_by: Option<&str>| ThermalRule {
            sensor: sensor.to_owned(),
            action,
            covered_by: covered_by.map(str::to_owned),
            reason: "a test rule".to_owned(),
        };
        let with = |first: Vec<ThermalRule>| {
            let mut r = first;
            r.extend(default_thermal_rules());
            r
        };
        let cover_missing = |key: &str, cover: &str| {
            format!("thermal-cover-missing:{key} (covered by `{cover}`, which watches nothing)")
        };
        let s = |x: &str| x.to_owned();
        // DENY: a module (crit 70 °C) excluded. The other module keeps the class watched, so only the exclude rule and
        // the per-match rule refuse it.
        let e = resolve_thermal(
            &fsp01_readings(),
            &with(vec![rule("mlx5:*:Module1", ThermalAction::Exclude, None)]),
            &req,
            2.0,
        )
        .unwrap_err();
        assert_eq!(
            e,
            vec![
                s("thermal-exclude-plausible-crit:mlx5:0000:03:00.1:Module1"),
                s("thermal-required-unwatched:mlx5:*:Module*:mlx5:0000:03:00.1:Module1"),
            ],
            "DENY: a module excluded"
        );
        // DENY (kills c03 alone): the acpitz view given a crit of its own and excluded, before the default cover rule.
        // acpitz is in no required class, so no per-match or class error can fire: only the exclude rule refuses it.
        let mut r = fsp01_readings();
        r.iter_mut()
            .find(|x| x.key == "acpitz:thermal_zone0:temp1")
            .unwrap()
            .crit_mc = Some(115_000);
        let e = resolve_thermal(
            &r,
            &with(vec![rule("acpitz:*", ThermalAction::Exclude, None)]),
            &req,
            2.0,
        )
        .unwrap_err();
        assert_eq!(
            e,
            vec![s(
                "thermal-exclude-plausible-crit:acpitz:thermal_zone0:temp1"
            )],
            "DENY: a non-required sensor with a crit excluded"
        );
        // DENY: the second ASIC covered by its module, which is itself only covered (by the zones), so not watched.
        let e = resolve_thermal(
            &fsp01_readings(),
            &with(vec![
                rule(
                    "mlx5:0000:03:00.1:asic",
                    ThermalAction::CoveredBy,
                    Some("mlx5:0000:03:00.1:Module*"),
                ),
                rule(
                    "mlx5:0000:03:00.1:Module1",
                    ThermalAction::CoveredBy,
                    Some("thermal_zone*"),
                ),
            ]),
            &req,
            2.0,
        )
        .unwrap_err();
        assert_eq!(
            e,
            vec![
                cover_missing("mlx5:0000:03:00.1:asic", "mlx5:0000:03:00.1:Module*"),
                s("thermal-required-unwatched:mlx5:*:asic:mlx5:0000:03:00.1:asic"),
            ],
            "DENY: a cover that is not watched"
        );
        // DENY: a zone (critical trip 115 °C) covered by a pattern that matches nothing.
        let e = resolve_thermal(
            &fsp01_readings(),
            &with(vec![rule(
                "thermal_zone3",
                ThermalAction::CoveredBy,
                Some("k10temp:*"),
            )]),
            &req,
            2.0,
        )
        .unwrap_err();
        assert_eq!(
            e,
            vec![
                cover_missing("thermal_zone3", "k10temp:*"),
                s("thermal-required-unwatched:thermal_zone*:thermal_zone3"),
            ],
            "DENY: a cover that watches nothing"
        );
        // DENY (kills c04): the second ASIC excluded while the first is watched. The old per-class rule passes this
        // (the class has a watched sensor); the exclude rule alone also refuses it, so c04 is killed by the second
        // string, never by `is_err()`.
        let e = resolve_thermal(
            &fsp01_readings(),
            &with(vec![rule(
                "mlx5:0000:03:00.1:asic",
                ThermalAction::Exclude,
                None,
            )]),
            &req,
            2.0,
        )
        .unwrap_err();
        assert_eq!(
            e,
            vec![
                s("thermal-exclude-plausible-crit:mlx5:0000:03:00.1:asic"),
                s("thermal-required-unwatched:mlx5:*:asic:mlx5:0000:03:00.1:asic"),
            ],
            "DENY: the second ASIC excluded"
        );
        // PRESERVE: the default fsp01 rules resolve, nvme1 (crit 0 K, not plausible) excluded.
        let plan = resolve_thermal(&fsp01_readings(), &default_thermal_rules(), &req, 2.0)
            .expect("PRESERVE: the fsp01 card");
        assert_eq!(
            plan.iter()
                .find(|p| p.key == "nvme:nvme1:Composite")
                .map(|p| p.action),
            Some(ThermalAction::Exclude)
        );
        // PRESERVE: sensors with no plausible crit of their own may be excluded (the acpitz view and Sensor 1, which
        // has only the sentinel max).
        for (pat, key) in [
            ("acpitz:*", "acpitz:thermal_zone0:temp1"),
            ("nvme:nvme0:Sensor 1", "nvme:nvme0:Sensor 1"),
        ] {
            let plan = resolve_thermal(
                &fsp01_readings(),
                &with(vec![rule(pat, ThermalAction::Exclude, None)]),
                &req,
                2.0,
            )
            .unwrap_or_else(|e| panic!("PRESERVE: {key} excluded: {e:?}"));
            assert_eq!(
                plan.iter().find(|p| p.key == key).map(|p| p.action),
                Some(ThermalAction::Exclude)
            );
        }
    }

    /// #703 LOW-6: a crit lowered mid-run moves the cut by the same margin; a raised or implausible one never loosens
    /// the start plan.
    #[test]
    fn ct_dep_86_a_lowered_crit_moves_the_cut() {
        let plan = resolve_thermal(
            &fsp01_readings(),
            &default_thermal_rules(),
            &default_thermal_required(),
            2.0,
        )
        .unwrap();
        let k = "mlx5:0000:03:00.0:asic";
        let mut r = fsp01_readings();
        set(&mut r, k, 79_000);
        assert!(thermal_trip(&plan, &r, 1.0).is_none(), "PRESERVE: 79 < 89");
        r.iter_mut().find(|x| x.key == k).unwrap().crit_mc = Some(80_000);
        let t = thermal_trip(&plan, &r, 1.0).expect("DENY: the new cut is 78");
        assert_eq!(
            (t.crit_mc, t.cut_mc, t.reading_mc),
            (80_000, 78_000, Some(79_000))
        );
        assert_eq!(thermal_headroom(&plan, &r).1, Some(-1_000));
        for loose in [Some(120_000), Some(65_261_850), Some(0), None] {
            r.iter_mut().find(|x| x.key == k).unwrap().crit_mc = loose;
            assert!(
                thermal_trip(&plan, &r, 1.0).is_none(),
                "PRESERVE: crit {loose:?} keeps the start cut 89"
            );
            set(&mut r, k, 89_000);
            assert!(
                thermal_trip(&plan, &r, 1.0).is_some(),
                "DENY: crit {loose:?} never loosens the start cut"
            );
            set(&mut r, k, 79_000);
        }
    }

    /// The new result and sample fields round-trip, and an old result without them still parses.
    #[test]
    fn thermal_record_round_trips() {
        let plan = resolve_thermal(
            &fsp01_readings(),
            &default_thermal_rules(),
            &default_thermal_required(),
            2.0,
        )
        .unwrap();
        let rec = ThermalRecord {
            margin_c: 2.0,
            sensors: plan,
            max_mc: Some(89_000),
            hottest: Some("mlx5:0000:03:00.0:asic".into()),
            min_headroom_mc: Some(0),
            trip: Some(ThermalTrip {
                trigger: "thermal-critical-margin".into(),
                sensor: "mlx5:0000:03:00.0:asic".into(),
                reading_mc: Some(89_000),
                crit_mc: 91_000,
                cut_mc: 89_000,
                t_s: 3.0,
            }),
            max_sweep_s: Some(0.012),
        };
        let back: ThermalRecord =
            serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        assert_eq!(back, rec);
        let s = Sample {
            thermal_max_mc: Some(70_000),
            thermal_hottest: Some("x".into()),
            thermal_headroom_mc: Some(12_000),
            ..Default::default()
        };
        let back: Sample = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        let old: Sample =
            serde_json::from_str(&serde_json::to_string(&Sample::default()).unwrap()).unwrap();
        assert_eq!(old.thermal_max_mc, None);
    }
}
