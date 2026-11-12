//! `check_fit`: the §3.8 fit check of a budgeted preset, rules 1-7 (SEAM-19 §3.8, INV-DEP-27, CT-DEP-26).
//!
//! Pure: no I/O and no clock. The caller passes what it observed of the node (MemTotal and the online CPUs), or
//! `None` to check the preset against its own card totals only. Every rule is evaluated and every failure reported
//! (rule 8: the refusal names the missing capacity). An unbudgeted preset is [`FitOutcome::Unbudgeted`]: not
//! evaluated, never a fit and never evidence of one; only the `empty-core` profile may be unbudgeted.
//!
//! Sums run in `u128` (saturating), so no input overflows: a sum beyond any capacity simply fails its rule.
//! Not yet summed (deferred): SEAM-26 vendor-service budgets and `NVP_INTEGRATION_UNFIT`, and worker-pool CPU.

use std::collections::BTreeSet;
use std::fmt;

use nv_stx_errors::ErrorCode;

use super::model::{Budget, PlacementProfile, PresetStatus, ResourcePreset, UnitBudget, cpu_list};

/// The nv-stx-lb plus nv-stx-storage registered-pool hard cap (rule 2): 512 MiB, the starting profile's value (a copy
/// of SEAM-09 §8 and SEAM-21 §8). A preset field is the intended home, pending the SEAM-09 owner.
pub const REGISTERED_HARD_CAP_BYTES: u64 = 512 << 20;
/// Rule 6: the agent's `MemoryMax` floor, the §3.8 table's 128 MiB idle cgroup target (proposed floor).
pub const AGENT_MEMORY_FLOOR_BYTES: u64 = 128 << 20;
/// Rule 6: the agent's `TasksMax` floor, the shipped unit's `TasksMax=64` (proposed floor).
pub const AGENT_TASKS_FLOOR: u32 = 64;

/// The unit names the rules refer to (§3.2).
pub mod units {
    /// `nv-stx-agent.service`.
    pub const AGENT: &str = "nv-stx-agent.service";
    /// `nv-stx-lb.service`.
    pub const LB: &str = "nv-stx-lb.service";
    /// `nv-stx-storage.service`.
    pub const STORAGE: &str = "nv-stx-storage.service";
    /// `nv-stx-tikv.service`.
    pub const TIKV: &str = "nv-stx-tikv.service";
    /// `nv-stx-pd.service`.
    pub const PD: &str = "nv-stx-pd.service";
    /// `nv-stx-kms.service`.
    pub const KMS: &str = "nv-stx-kms.service";
    /// `nv-stx-verifier.service`.
    pub const VERIFIER: &str = "nv-stx-verifier.service";
    /// `nv-stx-frontend.service`.
    pub const FRONTEND: &str = "nv-stx-frontend.service";
    /// `nv-stx-console.service`.
    pub const CONSOLE: &str = "nv-stx-console.service";
    /// `nv-stx-provider@cp-020.service`.
    pub const CP020: &str = "nv-stx-provider@cp-020.service";
    /// `nv-stx-provider@cp-023.service`.
    pub const CP023: &str = "nv-stx-provider@cp-023.service";
    /// `nvstx-dev.slice`, the development envelope.
    pub const DEV_SLICE: &str = "nvstx-dev.slice";
}

/// The unit name of a hosted provider instance.
#[must_use]
pub fn provider_unit(instance: &str) -> String {
    format!("nv-stx-provider@{instance}.service")
}

/// The units a profile's ● processes need a budget for (§3.3).
#[must_use]
pub const fn required_units(p: PlacementProfile) -> &'static [&'static str] {
    use units::*;
    match p {
        PlacementProfile::EmptyCore => &[AGENT],
        PlacementProfile::DevCombined => &[AGENT, LB, STORAGE, TIKV, PD, CP020, CP023, DEV_SLICE],
        PlacementProfile::DevCombinedKms => {
            &[AGENT, LB, STORAGE, TIKV, PD, CP020, CP023, DEV_SLICE, KMS]
        }
        PlacementProfile::ProdStorage => &[AGENT, STORAGE],
        PlacementProfile::ProdIngress | PlacementProfile::ProdEmbeddedIngress => {
            &[AGENT, LB, CP020]
        }
        PlacementProfile::ProdCombined => &[AGENT, LB, STORAGE, CP020],
        PlacementProfile::KmsDedicated => &[AGENT, KMS],
        PlacementProfile::MgmtServices => &[AGENT, VERIFIER],
        PlacementProfile::ProdFrontend => &[AGENT, FRONTEND],
        PlacementProfile::ConsoleHost => &[CONSOLE],
    }
}

/// Whether the profile's storage role runs workers (§3.3 "nv-stx-storage + workers" ●).
#[must_use]
pub const fn needs_worker_pool(p: PlacementProfile) -> bool {
    matches!(
        p,
        PlacementProfile::DevCombined
            | PlacementProfile::DevCombinedKms
            | PlacementProfile::ProdStorage
            | PlacementProfile::ProdCombined
    )
}

/// What the node shows at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// `/proc/meminfo` MemTotal, bytes.
    pub ram_bytes: u64,
    /// `/sys/devices/system/cpu/online`, ascending.
    pub online_cpus: Vec<usize>,
}

/// The sums of a fitting preset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitSummary {
    /// Rule 1: Σ memory_max + Σ worker aggregate + baseline + reserves.
    pub memory_need_bytes: u64,
    /// Rule 1: min(card RAM, observed RAM).
    pub memory_have_bytes: u64,
    /// Rule 2: Σ memlock.
    pub memlock_bytes: u64,
    /// Rule 2: the nv-stx-lb and nv-stx-storage registered pools.
    pub registered_pool_bytes: u64,
    /// Rule 3: Σ cpu_quota_milli.
    pub cpu_quota_milli: u64,
    /// Rule 3: 1000 × the usable CPUs outside the platform reservation.
    pub cpu_capacity_milli: u64,
    /// Rule 4: Σ hugepages_2m.
    pub hugepages_2m: u64,
    /// Rule 3: Σ nic_queues.
    pub nic_queues: u64,
}

/// The result of a fit check that refused nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FitOutcome {
    /// No budget block: the fit was not evaluated (never a pass; `empty-core` only).
    Unbudgeted,
    /// Every rule holds.
    Fits(FitSummary),
}

/// The §3.8 rule a failure breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FitRule {
    /// Rule 1: memory.
    R1Memory = 1,
    /// Rule 2: memlock and registered memory.
    R2Memlock,
    /// Rule 3: CPUs and NIC queues.
    R3Cpu,
    /// Rule 4: hugepages.
    R4Hugepages,
    /// Rule 5: management/recovery and audit reserves.
    R5Reserves,
    /// Rule 6: the floors for secure login, durable state and recovery.
    R6Floors,
    /// Rule 7: every process of the profile is budgeted.
    R7Coverage,
}

impl fmt::Display for FitRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::R1Memory => "rule 1 (memory)",
            Self::R2Memlock => "rule 2 (memlock)",
            Self::R3Cpu => "rule 3 (cpu)",
            Self::R4Hugepages => "rule 4 (hugepages)",
            Self::R5Reserves => "rule 5 (reserves)",
            Self::R6Floors => "rule 6 (floors)",
            Self::R7Coverage => "rule 7 (coverage)",
        })
    }
}

/// One broken rule: what, how much is needed and how much there is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitFailure {
    /// The rule.
    pub rule: FitRule,
    /// The unit, set or sum concerned.
    pub subject: String,
    /// What the preset needs, where a number applies.
    pub need: Option<u64>,
    /// What there is, where a number applies.
    pub have: Option<u64>,
    /// Why it fails.
    pub why: &'static str,
}

impl fmt::Display for FitFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}: {}", self.rule, self.subject, self.why)?;
        match (self.need, self.have) {
            (Some(n), Some(h)) => write!(f, " (needs {n}, has {h})"),
            (Some(n), None) => write!(f, " (needs {n})"),
            (None, Some(h)) => write!(f, " (has {h})"),
            (None, None) => Ok(()),
        }
    }
}

/// The preset does not fit (§6 `DEP_PRESET_UNFIT`): every failure, in rule order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetUnfit {
    /// The preset id.
    pub preset: String,
    /// Every failure found (never empty).
    pub failures: Vec<FitFailure>,
}

impl PresetUnfit {
    /// The registered SEAM-20 code: `DEP_PRESET_UNFIT` (DEP 1, `insufficient_capacity`, retry `after_change`).
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        nv_stx_errors::dep::DEP_PRESET_UNFIT
    }

    /// Whether any failure breaks `rule`.
    #[must_use]
    pub fn breaks(&self, rule: FitRule) -> bool {
        self.failures.iter().any(|f| f.rule == rule)
    }
}

impl fmt::Display for PresetUnfit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "preset `{}` does not fit the node:", self.preset)?;
        for x in &self.failures {
            write!(f, " {x};")?;
        }
        Ok(())
    }
}

impl std::error::Error for PresetUnfit {}

fn sum(it: impl Iterator<Item = u64>) -> u128 {
    it.fold(0u128, |a, x| a.saturating_add(u128::from(x)))
}

fn sat(x: u128) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

struct Failures(Vec<FitFailure>);

impl Failures {
    fn push(
        &mut self,
        rule: FitRule,
        subject: impl Into<String>,
        need: Option<u128>,
        have: Option<u128>,
        why: &'static str,
    ) {
        self.0.push(FitFailure {
            rule,
            subject: subject.into(),
            need: need.map(sat),
            have: have.map(sat),
            why,
        });
    }
}

/// Checks `p` against its card totals and, when given, what the node shows; `hosted` is `node.toml`'s
/// `[providers] hosted`.
///
/// # Errors
/// [`PresetUnfit`] with every failure when any rule 1-7 breaks, and for an unbudgeted preset whose profile is not
/// `empty-core` (rule 7).
pub fn check_fit(
    p: &ResourcePreset,
    observed: Option<&Observed>,
    hosted: &[String],
) -> Result<FitOutcome, PresetUnfit> {
    let Some(b) = &p.budget else {
        // §3.8 L1021-L1024: an unmeasured or unbudgeted preset is never presented as passed
        if p.profile == PlacementProfile::EmptyCore {
            return Ok(FitOutcome::Unbudgeted);
        }
        return Err(PresetUnfit {
            preset: p.id.clone(),
            failures: vec![FitFailure {
                rule: FitRule::R7Coverage,
                subject: format!("profile {}", p.profile),
                need: None,
                have: None,
                why: "only the empty-core profile may have no budget (card, platform_baseline, reserves, slices)",
            }],
        });
    };
    let mut f = Failures(Vec::new());
    let memory = r1_memory(b, observed, &mut f);
    let (memlock, pools) = r2_memlock(b, &mut f);
    let (quota, capacity, nic) = r3_cpu(p, b, observed, &mut f);
    let hugepages = r4_hugepages(p, b, &mut f);
    r5_reserves(b, &mut f);
    r6_floors(p, b, &mut f);
    r7_coverage(p, b, hosted, &mut f);
    if f.0.is_empty() {
        Ok(FitOutcome::Fits(FitSummary {
            memory_need_bytes: sat(memory.0),
            memory_have_bytes: memory.1,
            memlock_bytes: sat(memlock),
            registered_pool_bytes: sat(pools),
            cpu_quota_milli: sat(quota),
            cpu_capacity_milli: sat(capacity),
            hugepages_2m: sat(hugepages),
            nic_queues: sat(nic),
        }))
    } else {
        f.0.sort_by_key(|x| x.rule);
        Err(PresetUnfit {
            preset: p.id.clone(),
            failures: f.0,
        })
    }
}

/// Rule 1 (§3.8 L977-L978).
fn r1_memory(b: &Budget, observed: Option<&Observed>, f: &mut Failures) -> (u128, u64) {
    let r = &b.reserves;
    let need = sum(b.units().map(|u| u.memory_max_bytes))
        .saturating_add(sum(b
            .units()
            .filter_map(|u| u.worker_pool.as_ref())
            .map(|w| w.aggregate_memory_max_bytes)))
        .saturating_add(u128::from(b.platform_baseline.memory_bytes))
        .saturating_add(sum([
            r.kernel_and_page_cache_bytes,
            r.management_recovery_bytes,
            r.audit_reserve_bytes,
        ]
        .into_iter()));
    let have = observed.map_or(b.card.ram_bytes, |o| o.ram_bytes.min(b.card.ram_bytes));
    if need > u128::from(have) {
        f.push(
            FitRule::R1Memory,
            "Σ memory_max + worker aggregate + platform baseline + reserves",
            Some(need),
            Some(u128::from(have)),
            "exceeds the RAM (the smaller of the card total and MemTotal)",
        );
    }
    (need, have)
}

fn is_data_role(unit: &str) -> bool {
    unit == units::LB || unit == units::STORAGE
}

/// Rule 2 (§3.8 L979-L985).
fn r2_memlock(b: &Budget, f: &mut Failures) -> (u128, u128) {
    let memlock = sum(b.units().map(|u| u.memlock_bytes));
    if memlock > u128::from(b.card.registered_memory_ceiling_bytes) {
        f.push(
            FitRule::R2Memlock,
            "Σ memlock_bytes",
            Some(memlock),
            Some(u128::from(b.card.registered_memory_ceiling_bytes)),
            "exceeds the card's registered-memory ceiling",
        );
    }
    for u in b.units() {
        if u.memlock_bytes > b.card.os_memlock_limit_bytes {
            f.push(
                FitRule::R2Memlock,
                format!("{} memlock_bytes", u.unit),
                Some(u128::from(u.memlock_bytes)),
                Some(u128::from(b.card.os_memlock_limit_bytes)),
                "exceeds the OS memlock limit the BOM records",
            );
        }
        match &u.registered {
            Some(r) => {
                let declared =
                    u128::from(r.pool_bytes).saturating_add(u128::from(r.secret_arena_bytes));
                if u128::from(u.memlock_bytes) != declared {
                    f.push(
                        FitRule::R2Memlock,
                        format!("{} memlock_bytes", u.unit),
                        Some(declared),
                        Some(u128::from(u.memlock_bytes)),
                        "is not registered pool_bytes + secret_arena_bytes",
                    );
                }
                let windows = u128::from(r.concurrent_windows.unwrap_or(0))
                    .saturating_mul(u128::from(r.bytes_per_window.unwrap_or(0)));
                let pool_need = windows
                    .saturating_add(u128::from(r.transform_scratch_bytes.unwrap_or(0)))
                    .saturating_add(u128::from(r.repair_reserve_bytes.unwrap_or(0)));
                if pool_need > u128::from(r.pool_bytes) {
                    f.push(
                        FitRule::R2Memlock,
                        format!("{} registered pool_bytes", u.unit),
                        Some(pool_need),
                        Some(u128::from(r.pool_bytes)),
                        "is below windows × bytes_per_window + transform scratch + repair reserve",
                    );
                }
            }
            None if is_data_role(&u.unit) && u.memlock_bytes > 0 => f.push(
                FitRule::R2Memlock,
                format!("{} registered", u.unit),
                None,
                None,
                "nv-stx-lb and nv-stx-storage declare the registered pool behind a non-zero memlock_bytes",
            ),
            None => {}
        }
    }
    let pools = sum(b
        .units()
        .filter(|u| is_data_role(&u.unit))
        .filter_map(|u| u.registered.as_ref())
        .map(|r| r.pool_bytes));
    if pools > u128::from(REGISTERED_HARD_CAP_BYTES) {
        f.push(
            FitRule::R2Memlock,
            "nv-stx-lb + nv-stx-storage registered pool_bytes",
            Some(pools),
            Some(u128::from(REGISTERED_HARD_CAP_BYTES)),
            "exceeds the registered hard cap",
        );
    }
    (memlock, pools)
}

fn set_of(u: Option<&super::model::CpuSet>) -> BTreeSet<usize> {
    u.map(|s| s.cpus().iter().copied().collect())
        .unwrap_or_default()
}

/// Rule 3 (§3.8 L986-L993).
fn r3_cpu(
    p: &ResourcePreset,
    b: &Budget,
    observed: Option<&Observed>,
    f: &mut Failures,
) -> (u128, u128, u128) {
    let card: BTreeSet<usize> = b.card.cpus.cpus().iter().copied().collect();
    let usable: BTreeSet<usize> = match observed {
        Some(o) => {
            let online: BTreeSet<usize> = o.online_cpus.iter().copied().collect();
            card.intersection(&online).copied().collect()
        }
        None => card.clone(),
    };
    let reserved = set_of(b.platform_baseline.reserved_cpus.as_ref());
    let off_card: Vec<usize> = reserved.difference(&card).copied().collect();
    if !off_card.is_empty() {
        f.push(
            FitRule::R3Cpu,
            format!("platform_baseline.reserved_cpus {}", cpu_list(&off_card)),
            None,
            None,
            "are not CPUs of the card",
        );
    }
    for u in b.units() {
        let allowed = set_of(u.allowed_cpus.as_ref());
        let inter: Vec<usize> = allowed.intersection(&reserved).copied().collect();
        if !inter.is_empty() {
            f.push(
                FitRule::R3Cpu,
                format!("{} allowed_cpus {}", u.unit, cpu_list(&inter)),
                None,
                None,
                "are reserved for the platform baseline",
            );
        }
        for (field, set) in [
            ("allowed_cpus", &allowed),
            ("irq_cpus", &set_of(u.irq_cpus.as_ref())),
        ] {
            let not_card: Vec<usize> = set.difference(&card).copied().collect();
            if !not_card.is_empty() {
                f.push(
                    FitRule::R3Cpu,
                    format!("{} {field} {}", u.unit, cpu_list(&not_card)),
                    None,
                    None,
                    "are not CPUs of the card",
                );
            }
            let offline: Vec<usize> = set
                .intersection(&card)
                .filter(|c| !usable.contains(c))
                .copied()
                .collect();
            if !offline.is_empty() {
                f.push(
                    FitRule::R3Cpu,
                    format!("{} {field} {}", u.unit, cpu_list(&offline)),
                    None,
                    None,
                    "are offline on this node (/sys/devices/system/cpu/online)",
                );
            }
        }
    }
    // Σ cpu counts each unit's own cpu_quota_milli, never the size of its set (§3.8 rule 3, 9 November 2026)
    let quota = sum(b.units().filter_map(|u| u.cpu_quota_milli).map(u64::from));
    let capacity = u128::from(len64(usable.difference(&reserved).count())).saturating_mul(1000);
    if quota > capacity {
        f.push(
            FitRule::R3Cpu,
            "Σ cpu_quota_milli",
            Some(quota),
            Some(capacity),
            "exceeds 1000 × the online card CPUs outside the platform reservation",
        );
    }
    if p.cpu_separation {
        r3_separation(b, f);
    }
    let nic = sum(b.units().filter_map(|u| u.nic_queues).map(u64::from));
    match b.card.nic_queues {
        Some(have) if nic > u128::from(have) => f.push(
            FitRule::R3Cpu,
            "Σ nic_queues",
            Some(nic),
            Some(u128::from(have)),
            "exceeds the NIC owner's allocation",
        ),
        None if nic > 0 => f.push(
            FitRule::R3Cpu,
            "Σ nic_queues",
            Some(nic),
            None,
            "the card states no NIC queue allocation (card.nic_queues)",
        ),
        _ => {}
    }
    (quota, capacity, nic)
}

/// Rule 3, separation (MVP §18 L1230): lb and storage completion cores stay off metadata and administration cores;
/// lb and storage may share theirs.
fn r3_separation(b: &Budget, f: &mut Failures) {
    let pinned = |u: &UnitBudget| set_of(u.allowed_cpus.as_ref());
    for name in [units::LB, units::STORAGE, units::TIKV, units::PD] {
        if let Some(u) = b.unit(name)
            && u.allowed_cpus.is_none()
        {
            f.push(
                FitRule::R3Cpu,
                format!("{name} allowed_cpus"),
                None,
                None,
                "cpu_separation needs the completion and metadata units pinned",
            );
        }
    }
    for completion in [units::LB, units::STORAGE] {
        let Some(c) = b.unit(completion) else {
            continue;
        };
        let cset = pinned(c);
        for other in [units::TIKV, units::PD, units::AGENT] {
            let Some(o) = b.unit(other) else {
                continue;
            };
            let shared: Vec<usize> = cset.intersection(&pinned(o)).copied().collect();
            if !shared.is_empty() {
                f.push(
                    FitRule::R3Cpu,
                    format!("{completion} and {other} share CPUs {}", cpu_list(&shared)),
                    None,
                    None,
                    "cpu_separation keeps completion cores off metadata and administration cores",
                );
            }
        }
    }
}

/// Rule 4 (§3.8 L994-L995).
fn r4_hugepages(p: &ResourcePreset, b: &Budget, f: &mut Failures) -> u128 {
    let total = sum(b.units().map(|u| u64::from(u.hugepages_2m)));
    if total > 0 && p.profile == PlacementProfile::EmptyCore {
        f.push(
            FitRule::R4Hugepages,
            "Σ hugepages_2m",
            Some(total),
            Some(0),
            "the empty core always has 0 hugepages",
        );
    } else if total > 0 && p.status != PresetStatus::Qualified {
        f.push(
            FitRule::R4Hugepages,
            "Σ hugepages_2m",
            Some(total),
            None,
            "hugepages need a qualified preset whose evidence qualifies them",
        );
    }
    if total > u128::from(b.card.hugepages_2m) {
        f.push(
            FitRule::R4Hugepages,
            "Σ hugepages_2m",
            Some(total),
            Some(u128::from(b.card.hugepages_2m)),
            "exceeds the hugepages the BOM records",
        );
    }
    total
}

/// Rule 5 (§3.8 L996-L997): the reserves are their own members, so they sit outside every unit budget by
/// construction; a budgeted data role needs both to be non-zero (proposed floor).
fn r5_reserves(b: &Budget, f: &mut Failures) {
    if !b.units().any(|u| is_data_role(&u.unit)) {
        return;
    }
    for (name, v) in [
        (
            "reserves.management_recovery_bytes",
            b.reserves.management_recovery_bytes,
        ),
        (
            "reserves.audit_reserve_bytes",
            b.reserves.audit_reserve_bytes,
        ),
    ] {
        if v == 0 {
            f.push(
                FitRule::R5Reserves,
                name,
                Some(1),
                Some(0),
                "a preset with a data role keeps a non-zero management/recovery and audit reserve",
            );
        }
    }
}

/// Rule 6 (§3.8 L998-L999): no budget cuts below what secure login, durable state and recovery need.
fn r6_floors(p: &ResourcePreset, b: &Budget, f: &mut Failures) {
    if !required_units(p.profile).contains(&units::AGENT) {
        return;
    }
    let Some(a) = b.unit(units::AGENT) else {
        f.push(
            FitRule::R6Floors,
            units::AGENT,
            None,
            None,
            "the agent has no budget",
        );
        return;
    };
    if a.memory_max_bytes < AGENT_MEMORY_FLOOR_BYTES {
        f.push(
            FitRule::R6Floors,
            format!("{} memory_max_bytes", units::AGENT),
            Some(u128::from(AGENT_MEMORY_FLOOR_BYTES)),
            Some(u128::from(a.memory_max_bytes)),
            "is below the agent's floor",
        );
    }
    if a.tasks_max < AGENT_TASKS_FLOOR {
        f.push(
            FitRule::R6Floors,
            format!("{} tasks_max", units::AGENT),
            Some(u128::from(AGENT_TASKS_FLOOR)),
            Some(u128::from(a.tasks_max)),
            "is below the agent's floor",
        );
    }
}

/// Rule 7 (§3.8 L1000-L1004, L1009-L1012): every ● process of the profile and every hosted provider has a budget.
fn r7_coverage(p: &ResourcePreset, b: &Budget, hosted: &[String], f: &mut Failures) {
    for name in required_units(p.profile) {
        if b.unit(name).is_none() {
            f.push(
                FitRule::R7Coverage,
                format!("{name} (profile {})", p.profile),
                None,
                None,
                "a required process of the profile has no budget",
            );
        }
    }
    if needs_worker_pool(p.profile)
        && let Some(s) = b.unit(units::STORAGE)
        && s.worker_pool.is_none()
    {
        f.push(
            FitRule::R7Coverage,
            format!("{} worker_pool (profile {})", units::STORAGE, p.profile),
            None,
            None,
            "the profile's storage role runs workers, which have no budget",
        );
    }
    for h in hosted {
        let unit = provider_unit(h);
        // a hosted provider the profile already requires is reported once, above
        if b.unit(&unit).is_none() && !required_units(p.profile).contains(&unit.as_str()) {
            f.push(
                FitRule::R7Coverage,
                unit,
                None,
                None,
                "a hosted provider ([providers] hosted) has no budget",
            );
        }
    }
}
