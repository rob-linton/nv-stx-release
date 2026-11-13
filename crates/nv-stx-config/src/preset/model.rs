//! The full `ResourcePreset` record (SEAM-19 §3.8; `schemas/config/resource-preset.v1.schema.json`).
//!
//! [`ResourcePreset::from_json`] reads in three steps: strict JSON (a duplicate key at any depth is refused, and so is
//! a `null`, a non-integer number or an integer above 2^53 - 1), then closed `serde` types (`deny_unknown_fields` on
//! every object), then the rules a JSON Schema cannot state (memory_high ≤ memory_max, warm ≤ max workers, unique
//! slice and unit names, valid CPU lists, `evidence` exactly when the status is not `proposed`, the budget block whole
//! or absent). A preset without the budget block (the shipped `empty-core` presets) is unbudgeted: it parses, and
//! `check_fit` reports it as not evaluated, never as a fit.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde_json::Value;

use super::{PresetFileError, SCHEMA};
use crate::bom::is_lower_hex_64;
use crate::placement::parse_cpu_list;

/// The largest integer a preset may hold, 2^53 - 1 (exact in every JSON reader).
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// The most slices one preset budgets.
pub const MAX_SLICES: usize = 16;
/// The most units one slice budgets.
pub const MAX_UNITS_PER_SLICE: usize = 32;
/// The most platform-baseline services recorded (SEAM-26 §3.10, `services` ≤ 64).
pub const MAX_BASELINE_SERVICES: usize = 64;
/// The longest baseline service name, in bytes.
pub const MAX_SERVICE_NAME: usize = 64;
/// The most accelerator budgets one unit declares.
pub const MAX_ACCELERATORS: usize = 16;
/// The longest `evidence`, `method` or `owner_ref` text, in bytes.
pub const MAX_TEXT: usize = 256;
/// The longest preset id, in bytes.
pub const MAX_ID: usize = 128;
/// `cpu_weight` and `io_weight` range (systemd `CPUWeight=`, `IOWeight=`).
pub const MAX_WEIGHT: u16 = 10_000;

/// `status` (§3.8 "Preset status rules"): every number is `proposed` until measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresetStatus {
    /// Starting values, not measured (the default).
    #[default]
    Proposed,
    /// Measured on the BOM; `evidence` names the qualification manifest.
    Measured,
    /// Qualified; `evidence` names the qualification manifest.
    Qualified,
}

/// `profile`: a §3.3 placement profile id (default `empty-core`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlacementProfile {
    /// `empty-core`: the agent only.
    #[default]
    EmptyCore,
    /// `dev-combined`.
    DevCombined,
    /// `dev-combined-kms`.
    DevCombinedKms,
    /// `prod-storage`.
    ProdStorage,
    /// `prod-ingress`.
    ProdIngress,
    /// `prod-combined`.
    ProdCombined,
    /// `prod-embedded-ingress`.
    ProdEmbeddedIngress,
    /// `kms-dedicated`.
    KmsDedicated,
    /// `mgmt-services`.
    MgmtServices,
    /// `prod-frontend`.
    ProdFrontend,
    /// `console-host`.
    ConsoleHost,
}

impl PlacementProfile {
    /// Every profile, in §3.3 column order.
    pub const ALL: [Self; 11] = [
        Self::EmptyCore,
        Self::DevCombined,
        Self::DevCombinedKms,
        Self::ProdStorage,
        Self::ProdIngress,
        Self::ProdCombined,
        Self::ProdEmbeddedIngress,
        Self::KmsDedicated,
        Self::MgmtServices,
        Self::ProdFrontend,
        Self::ConsoleHost,
    ];

    /// The §3.3 profile id.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::EmptyCore => "empty-core",
            Self::DevCombined => "dev-combined",
            Self::DevCombinedKms => "dev-combined-kms",
            Self::ProdStorage => "prod-storage",
            Self::ProdIngress => "prod-ingress",
            Self::ProdCombined => "prod-combined",
            Self::ProdEmbeddedIngress => "prod-embedded-ingress",
            Self::KmsDedicated => "kms-dedicated",
            Self::MgmtServices => "mgmt-services",
            Self::ProdFrontend => "prod-frontend",
            Self::ConsoleHost => "console-host",
        }
    }
}

impl fmt::Display for PlacementProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// A CPU list (`a-b,c`, ascending, no overlap; `placement::parse_cpu_list`), kept as its sorted CPUs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct CpuSet(Vec<usize>);

impl CpuSet {
    /// The CPUs, ascending, each once.
    #[must_use]
    pub fn cpus(&self) -> &[usize] {
        &self.0
    }
}

impl TryFrom<String> for CpuSet {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        parse_cpu_list(&s)
            .map(Self)
            .map_err(|_| format!("{s:?} is not an ascending `a-b,c` CPU list"))
    }
}

/// Renders CPUs as an `a-b,c` list (ascending input).
#[must_use]
pub fn cpu_list<'a>(cpus: impl IntoIterator<Item = &'a usize>) -> String {
    let mut out = String::new();
    let mut run: Option<(usize, usize)> = None;
    let flush = |out: &mut String, (a, b): (usize, usize)| {
        if !out.is_empty() {
            out.push(',');
        }
        if a == b {
            out.push_str(&a.to_string());
        } else {
            out.push_str(&format!("{a}-{b}"));
        }
    };
    for &c in cpus {
        run = match run {
            Some((a, b)) if b.checked_add(1) == Some(c) => Some((a, c)),
            Some(r) => {
                flush(&mut out, r);
                Some((c, c))
            }
            None => Some((c, c)),
        };
    }
    if let Some(r) = run {
        flush(&mut out, r);
    }
    out
}

/// The card totals the budget is checked against (values the preset states for its BOM's card).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardTotals {
    /// The card's CPUs (the BOM's `card.arm_cores`, as a list).
    pub cpus: CpuSet,
    /// Usable RAM in bytes (the BOM's `card.usable_ram_mib` × 2^20).
    pub ram_bytes: u64,
    /// The registered (pinned) memory ceiling all nv-stx units share (§3.8 rule 2).
    pub registered_memory_ceiling_bytes: u64,
    /// The OS memlock limit recorded in the BOM, in bytes (§3.8 rule 2: no unit's `memlock_bytes` exceeds it).
    pub os_memlock_limit_bytes: u64,
    /// 2 MiB hugepages the BOM records (default 0).
    #[serde(default)]
    pub hugepages_2m: u32,
    /// NIC queues the NIC owner allocates to nv-stx; absent means none (rule 3).
    pub nic_queues: Option<u32>,
}

/// A recorded baseline measurement (SEAM-26 §3.10 `BaselineMeasurement`, the parts the preset carries).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineMeasurement {
    /// Idle CPU of the baseline services, millicores.
    pub cpu_millicores_idle: u32,
    /// How it was measured.
    pub method: String,
    /// Where the measurement is recorded.
    pub evidence: String,
}

/// `platform_baseline`: measured non-nv-stx usage, kept untouched (MVP §3 L214).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformBaseline {
    /// Idle use plus headroom of OVS, kubelet/DTS, DMS, the OS.
    pub memory_bytes: u64,
    /// CPUs nv-stx slices never pin to.
    pub reserved_cpus: Option<CpuSet>,
    /// Service names for the coexistence report.
    #[serde(default)]
    pub services: Vec<String>,
    /// The measurement, once there is one.
    pub measurement: Option<BaselineMeasurement>,
}

/// `reserves` (§3.8): outside every data-role budget.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reserves {
    /// Kernel, page cache and XFS buffers.
    pub kernel_and_page_cache_bytes: u64,
    /// Never consumed by data roles (ADMIN §1.2 L54).
    pub management_recovery_bytes: u64,
    /// The audit reserve (MVP §16 L1195).
    pub audit_reserve_bytes: u64,
}

/// An accelerator kind (§3.8 `AcceleratorBudget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorKind {
    /// Crypto engine.
    Crypto,
    /// Compression engine.
    Compress,
    /// Erasure-coding engine.
    Ec,
    /// DMA engine.
    Dma,
    /// RDMA queue pairs.
    RdmaQp,
}

/// An accelerator budget: a budget only, no device allocation (MVP §3 L212).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceleratorBudget {
    /// The kind.
    pub kind: AcceleratorKind,
    /// Units reserved.
    pub units: u32,
    /// The owning resource selector, where one is recorded.
    pub owner_ref: Option<String>,
}

/// `registered`: the unit's registered pool and locked secret arena (§3.8 rule 2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredBudget {
    /// The registered pool ceiling.
    pub pool_bytes: u64,
    /// The locked secret arena.
    pub secret_arena_bytes: u64,
    /// Concurrent transfer windows (with `bytes_per_window`).
    pub concurrent_windows: Option<u32>,
    /// Bytes per window (with `concurrent_windows`).
    pub bytes_per_window: Option<u64>,
    /// Transformation scratch.
    pub transform_scratch_bytes: Option<u64>,
    /// Repair reserve.
    pub repair_reserve_bytes: Option<u64>,
}

/// `per_worker` limits of a worker pool.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerLimits {
    /// Each worker's `MemoryMax`.
    pub memory_max_bytes: u64,
    /// Each worker's `CPUQuota`, thousandths of a core.
    pub cpu_quota_milli: Option<u32>,
    /// Each worker's `TasksMax`.
    pub pids_max: u32,
    /// Each worker's `LimitNOFILE`.
    pub nofile_max: u32,
    /// Output bound.
    pub output_bytes: Option<u64>,
    /// Wall-clock bound.
    pub wall_ms: Option<u64>,
}

/// `worker_pool` (§3.8 `WorkerPoolBudget`; OD-DEP-06, D-9).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerPoolBudget {
    /// The most workers.
    pub max_workers: u16,
    /// The bounded warm pool (MVP §6 L428).
    pub warm_workers: u16,
    /// The aggregate `MemoryMax` of the workers' slice.
    pub aggregate_memory_max_bytes: u64,
    /// Per-worker limits.
    pub per_worker: WorkerLimits,
}

/// One unit's budget, rendered as its `50-nv-stx-preset.conf` drop-in (§3.5).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitBudget {
    /// `nv-stx-<name>[@<instance>].service`, or the slice itself.
    pub unit: String,
    /// `AllowedCPUs`.
    pub allowed_cpus: Option<CpuSet>,
    /// `CPUWeight`, 1-10000.
    pub cpu_weight: u16,
    /// `CPUQuota`, thousandths of one core.
    pub cpu_quota_milli: Option<u32>,
    /// `MemoryHigh`.
    pub memory_high_bytes: u64,
    /// `MemoryMax`.
    pub memory_max_bytes: u64,
    /// `LimitMEMLOCK`.
    pub memlock_bytes: u64,
    /// 2 MiB hugepages (0 unless the profile qualifies hugepages).
    #[serde(default)]
    pub hugepages_2m: u32,
    /// `TasksMax`.
    pub tasks_max: u32,
    /// `LimitNOFILE`.
    pub nofile_max: u32,
    /// `IOWeight`, 1-10000.
    pub io_weight: u16,
    /// State, spool or data directory budget (accounted, not a quota).
    pub disk_budget_bytes: Option<u64>,
    /// IRQ placement the role expects (applied only by the NIC owner).
    pub irq_cpus: Option<CpuSet>,
    /// NIC queues reserved from the owner's allocation.
    pub nic_queues: Option<u16>,
    /// Accelerator budgets.
    #[serde(default)]
    pub accelerators: Vec<AcceleratorBudget>,
    /// The registered pool and secret arena behind `memlock_bytes`.
    pub registered: Option<RegisteredBudget>,
    /// The worker pool this unit hosts.
    pub worker_pool: Option<WorkerPoolBudget>,
}

/// One slice and its units.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceBudget {
    /// `nvstx[-<name>].slice`.
    pub slice: String,
    /// Its units' budgets.
    pub units: Vec<UnitBudget>,
}

/// The budget block: present whole or absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    /// Card totals.
    pub card: CardTotals,
    /// Platform baseline.
    pub platform_baseline: PlatformBaseline,
    /// Reserves.
    pub reserves: Reserves,
    /// Slices (1-16).
    pub slices: Vec<SliceBudget>,
}

impl Budget {
    /// Every unit budget, slice order then unit order.
    pub fn units(&self) -> impl Iterator<Item = &UnitBudget> {
        self.slices.iter().flat_map(|s| s.units.iter())
    }

    /// The budget of `unit`, if the preset has one.
    #[must_use]
    pub fn unit(&self, unit: &str) -> Option<&UnitBudget> {
        self.units().find(|u| u.unit == unit)
    }
}

/// A `nv-stx.resource-preset.v1` record (§3.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourcePreset {
    /// `<name>@<revision>`.
    pub id: String,
    /// The bound BOM's `bom_digest` (§3.27).
    pub bom: String,
    /// `status` (default `proposed`).
    pub status: PresetStatus,
    /// The qualification manifest, exactly when the status is not `proposed`.
    pub evidence: Option<String>,
    /// The §3.3 placement profile (default `empty-core`).
    pub profile: PlacementProfile,
    /// Whether lb/storage completion cores are kept apart from metadata and administration cores (rule 3).
    pub cpu_separation: bool,
    /// The budget; `None` for an unbudgeted preset.
    pub budget: Option<Budget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPreset {
    schema: String,
    id: String,
    bom: String,
    #[serde(default)]
    status: PresetStatus,
    evidence: Option<String>,
    #[serde(default)]
    profile: PlacementProfile,
    #[serde(default)]
    cpu_separation: bool,
    card: Option<CardTotals>,
    platform_baseline: Option<PlatformBaseline>,
    reserves: Option<Reserves>,
    slices: Option<Vec<SliceBudget>>,
}

/// `[a-z0-9]+(-[a-z0-9]+)*`.
fn words(s: &str) -> bool {
    !s.is_empty()
        && s.split('-').all(|w| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// `^nvstx(-[a-z0-9]+)*\.slice$`, at most [`MAX_ID`] bytes.
#[must_use]
pub fn is_slice_name(s: &str) -> bool {
    if s.len() > MAX_ID {
        return false;
    }
    match s.strip_suffix(".slice") {
        Some("nvstx") => true,
        Some(stem) => stem.strip_prefix("nvstx-").is_some_and(words),
        None => false,
    }
}

/// `^(nv-stx(-[a-z0-9]+)+(@[a-z0-9]+(-[a-z0-9]+)*)?\.service|nvstx(-[a-z0-9]+)*\.slice)$`, at most [`MAX_ID`]
/// bytes.
#[must_use]
pub fn is_unit_name(s: &str) -> bool {
    if s.len() > MAX_ID {
        return false;
    }
    if is_slice_name(s) {
        return true;
    }
    let Some(stem) = s.strip_suffix(".service") else {
        return false;
    };
    let (base, instance) = match stem.split_once('@') {
        Some((b, i)) => (b, Some(i)),
        None => (stem, None),
    };
    base.strip_prefix("nv-stx-").is_some_and(words) && instance.is_none_or(words)
}

/// `^[a-z0-9-]+@[1-9][0-9]*$`, at most [`MAX_ID`] bytes.
pub(crate) fn is_preset_id(s: &str) -> bool {
    let Some((name, rev)) = s.split_once('@') else {
        return false;
    };
    s.len() <= MAX_ID
        && !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && rev
            .bytes()
            .next()
            .is_some_and(|b| (b'1'..=b'9').contains(&b))
        && rev.bytes().all(|b| b.is_ascii_digit())
}

/// Printable ASCII without space, 1..=`max` bytes.
fn is_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (b'!'..=b'~').contains(&b))
}

/// Refuses a `null`, a number that is not a non-negative integer, and an integer above [`MAX_SAFE_INTEGER`].
fn integers_safe(v: &Value, path: &str) -> Result<(), String> {
    match v {
        Value::Null => Err(format!("{path}: null is not a value")),
        Value::Number(n) => match n.as_u64() {
            Some(x) if x <= MAX_SAFE_INTEGER => Ok(()),
            _ => Err(format!("{path}: {n} is not an integer in 0..=2^53-1")),
        },
        Value::Array(a) => a
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| integers_safe(x, &format!("{path}/{i}"))),
        Value::Object(o) => o
            .iter()
            .try_for_each(|(k, x)| integers_safe(x, &format!("{path}/{k}"))),
        Value::Bool(_) | Value::String(_) => Ok(()),
    }
}

fn invalid(m: impl Into<String>) -> PresetFileError {
    PresetFileError::Invalid(m.into())
}

impl ResourcePreset {
    /// Reads a preset file: strict JSON, closed types, then the rules the schema cannot state.
    ///
    /// # Errors
    /// [`PresetFileError::Syntax`] (not strict JSON, not an object), [`PresetFileError::Schema`],
    /// [`PresetFileError::Id`], [`PresetFileError::Bom`], or [`PresetFileError::Invalid`] naming the rule broken.
    pub fn from_json(text: &str) -> Result<Self, PresetFileError> {
        let v =
            crate::strict_json::parse(text).map_err(|e| PresetFileError::Syntax(e.to_string()))?;
        let Value::Object(o) = &v else {
            return Err(PresetFileError::Syntax("not an object".into()));
        };
        // the three binding members first, with the same errors as `PresetBinding`
        match o.get("schema") {
            Some(Value::String(s)) if s == SCHEMA => {}
            Some(Value::String(s)) => {
                return Err(PresetFileError::Schema {
                    found: Some(s.clone()),
                });
            }
            _ => return Err(PresetFileError::Schema { found: None }),
        }
        match o.get("id") {
            Some(Value::String(s)) if is_preset_id(s) => {}
            _ => return Err(PresetFileError::Id),
        }
        match o.get("bom") {
            Some(Value::String(s)) if is_lower_hex_64(s) => {}
            _ => return Err(PresetFileError::Bom),
        }
        integers_safe(&v, "").map_err(invalid)?;
        let raw: RawPreset = serde_json::from_value(v).map_err(|e| invalid(e.to_string()))?;
        let budget = match (raw.card, raw.platform_baseline, raw.reserves, raw.slices) {
            (None, None, None, None) => None,
            (Some(card), Some(platform_baseline), Some(reserves), Some(slices)) => Some(Budget {
                card,
                platform_baseline,
                reserves,
                slices,
            }),
            _ => {
                return Err(invalid(
                    "card, platform_baseline, reserves and slices are given together or not at all",
                ));
            }
        };
        let p = Self {
            id: raw.id,
            bom: raw.bom,
            status: raw.status,
            evidence: raw.evidence,
            profile: raw.profile,
            cpu_separation: raw.cpu_separation,
            budget,
        };
        debug_assert_eq!(raw.schema, SCHEMA);
        p.validate()?;
        Ok(p)
    }

    /// Whether the preset carries a budget (`check_fit` evaluates only those).
    #[must_use]
    pub const fn is_budgeted(&self) -> bool {
        self.budget.is_some()
    }

    fn validate(&self) -> Result<(), PresetFileError> {
        match (&self.evidence, self.status) {
            (None, PresetStatus::Proposed) => {}
            (Some(e), PresetStatus::Measured | PresetStatus::Qualified) if is_text(e, MAX_TEXT) => {
            }
            (Some(_), PresetStatus::Measured | PresetStatus::Qualified) => {
                return Err(invalid("`evidence` must be 1-256 printable ASCII bytes"));
            }
            (Some(_), PresetStatus::Proposed) => {
                return Err(invalid("a `proposed` preset carries no `evidence`"));
            }
            (None, _) => {
                return Err(invalid(
                    "a `measured` or `qualified` preset names its `evidence`",
                ));
            }
        }
        let Some(b) = &self.budget else {
            return Ok(());
        };
        if b.card.ram_bytes == 0 {
            return Err(invalid("card.ram_bytes must be at least 1"));
        }
        let pb = &b.platform_baseline;
        if pb.services.len() > MAX_BASELINE_SERVICES {
            return Err(invalid("platform_baseline.services holds at most 64 names"));
        }
        if pb.services.iter().any(|s| !is_text(s, MAX_SERVICE_NAME)) {
            return Err(invalid(
                "a platform_baseline service name is 1-64 printable ASCII bytes",
            ));
        }
        if pb
            .measurement
            .as_ref()
            .is_some_and(|m| !is_text(&m.method, MAX_TEXT) || !is_text(&m.evidence, MAX_TEXT))
        {
            return Err(invalid(
                "platform_baseline.measurement method and evidence are 1-256 printable ASCII bytes",
            ));
        }
        if b.slices.is_empty() || b.slices.len() > MAX_SLICES {
            return Err(invalid("slices holds 1-16 slices"));
        }
        let mut slice_names = BTreeSet::new();
        let mut unit_names = BTreeSet::new();
        for s in &b.slices {
            if !is_slice_name(&s.slice) {
                return Err(invalid(format!(
                    "slice {:?} is not a nvstx slice name",
                    s.slice
                )));
            }
            if !slice_names.insert(s.slice.as_str()) {
                return Err(invalid(format!("slice {:?} is budgeted twice", s.slice)));
            }
            if s.units.is_empty() || s.units.len() > MAX_UNITS_PER_SLICE {
                return Err(invalid(format!("slice {:?} holds 1-32 units", s.slice)));
            }
            for u in &s.units {
                if !is_unit_name(&u.unit) {
                    return Err(invalid(format!(
                        "unit {:?} is not a nv-stx unit name",
                        u.unit
                    )));
                }
                if is_slice_name(&u.unit) && u.unit != s.slice {
                    return Err(invalid(format!(
                        "slice unit {:?} sits in slice {:?}: a slice budget is the slice itself",
                        u.unit, s.slice
                    )));
                }
                if !unit_names.insert(u.unit.as_str()) {
                    return Err(invalid(format!("unit {:?} is budgeted twice", u.unit)));
                }
                validate_unit(u)?;
            }
        }
        Ok(())
    }
}

fn validate_unit(u: &UnitBudget) -> Result<(), PresetFileError> {
    let name = &u.unit;
    if !(1..=MAX_WEIGHT).contains(&u.cpu_weight) || !(1..=MAX_WEIGHT).contains(&u.io_weight) {
        return Err(invalid(format!(
            "{name}: cpu_weight and io_weight are 1-10000"
        )));
    }
    if u.memory_max_bytes == 0 {
        return Err(invalid(format!(
            "{name}: memory_max_bytes must be at least 1"
        )));
    }
    if u.memory_high_bytes > u.memory_max_bytes {
        return Err(invalid(format!(
            "{name}: memory_high_bytes exceeds memory_max_bytes"
        )));
    }
    if u.tasks_max == 0 || u.nofile_max == 0 {
        return Err(invalid(format!(
            "{name}: tasks_max and nofile_max must be at least 1"
        )));
    }
    if u.cpu_quota_milli == Some(0) {
        return Err(invalid(format!(
            "{name}: cpu_quota_milli must be at least 1"
        )));
    }
    if u.accelerators.len() > MAX_ACCELERATORS {
        return Err(invalid(format!("{name}: at most 16 accelerator budgets")));
    }
    if u.accelerators
        .iter()
        .any(|a| a.units == 0 || a.owner_ref.as_ref().is_some_and(|o| !is_text(o, MAX_TEXT)))
    {
        return Err(invalid(format!(
            "{name}: an accelerator budget has 1+ units and a 1-256 byte owner_ref"
        )));
    }
    if let Some(r) = &u.registered
        && r.concurrent_windows.is_some() != r.bytes_per_window.is_some()
    {
        return Err(invalid(format!(
            "{name}: concurrent_windows and bytes_per_window are given together"
        )));
    }
    if let Some(w) = &u.worker_pool {
        if w.max_workers == 0 {
            return Err(invalid(format!(
                "{name}: worker_pool.max_workers must be at least 1"
            )));
        }
        if w.warm_workers > w.max_workers {
            return Err(invalid(format!(
                "{name}: worker_pool.warm_workers exceeds max_workers"
            )));
        }
        let p = &w.per_worker;
        if p.memory_max_bytes == 0
            || p.pids_max == 0
            || p.nofile_max == 0
            || p.cpu_quota_milli == Some(0)
        {
            return Err(invalid(format!(
                "{name}: worker_pool.per_worker limits must be at least 1"
            )));
        }
    }
    Ok(())
}
