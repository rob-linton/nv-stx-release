//! SEAM-26 §3.10 platform baseline and coexistence accounting: the coexistence report v1 shape (WP-M0-04 task 7,
//! MASTER_PLAN S0.4; EX-M0-21). The baseline is measured now (`evidence/runs/s04-t4-nvp-baseline-20261108`); the core
//! increment arrives from WP-M0-20 (SEAM-19 FootprintReport).
//!
//! [`assess`] sums the parts per dimension, never netting one against another (SEAM-26 INV-NVP-08: baseline,
//! core-incremental, adapter, vendor and role budgets stay separate), and gives the fit verdict (INV-NVP-09):
//! - `Unfit` when the parts that are measured already exceed the card's capacity in some dimension (a larger unknown
//!   part cannot make it fit: every part is non-negative);
//! - otherwise `Inconclusive` when a dimension has an unmeasured part or no known capacity (never read as 0: a missing
//!   figure must not pass as free headroom);
//! - otherwise `Fits`.
//!
//! Deviations from the §3.10 sketch, recorded for the daily seam-docs PR: every [`PlatformResourceVector`] dimension
//! is optional (`None` = not measured), so `Measured<T>` is the vector itself plus its evidence; `node` is the card's
//! label (the NodeId arrives with enrollment); the report carries the per-dimension `sum` it judged.
#![allow(clippy::module_name_repetitions)]

use serde::{Deserialize, Serialize};

/// `schema` of a report instance (`schemas/records/nvp/coexistence-report.v1.schema.json`).
pub const COEXISTENCE_REPORT_SCHEMA: &str = "nv-stx.platform.coexistence-report/1";
const NAME_MAX: usize = 64;
const TEXT_MAX: usize = 256;
const PARTS_MAX: usize = 32;

/// The NVIDIA platform footprint vector (§3.10; not SEAM-21's admission `ResourceVector`). `None` = not measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformResourceVector {
    pub memory_bytes: Option<u64>,
    pub cpu_millicores: Option<u64>,
    pub hugepages_2m: Option<u64>,
    pub pinned_bytes: Option<u64>,
    pub nic_queues: Option<u64>,
    pub accelerator_slots: Option<u64>,
}

/// The dimension names, in field order.
pub const DIMENSIONS: [&str; 6] = [
    "memory_bytes",
    "cpu_millicores",
    "hugepages_2m",
    "pinned_bytes",
    "nic_queues",
    "accelerator_slots",
];

impl PlatformResourceVector {
    fn get(&self) -> [Option<u64>; 6] {
        [
            self.memory_bytes,
            self.cpu_millicores,
            self.hugepages_2m,
            self.pinned_bytes,
            self.nic_queues,
            self.accelerator_slots,
        ]
    }
}

/// One accounted part: its figures and where they come from (an evidence path, or why it is not measured yet).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub footprint: PlatformResourceVector,
    pub source: String,
}

/// A named part: an adapter or an activated vendor service (`nvi-NN-<name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedPart {
    pub id: String,
    pub footprint: PlatformResourceVector,
    pub source: String,
}

/// What is accounted on one card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoexistenceInput {
    pub node: String,
    /// Pre-existing platform services (OVS, DTS, DMS, kubelet, ...), never disabled to make room.
    pub baseline: Part,
    /// The empty core's increment (SEAM-19 FootprintReport), never netted against the baseline.
    pub core_incremental: Part,
    pub adapters: Vec<NamedPart>,
    pub activated_vendor_services: Vec<NamedPart>,
    pub data_roles: Part,
    /// The card: RAM, cores, hugepages, the memlock ceiling, queues, accelerator slots.
    pub capacity: PlatformResourceVector,
}

/// The fit verdict over the per-dimension sums.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum FitVerdict {
    Fits,
    Unfit { reasons: Vec<String> },
    Inconclusive { reasons: Vec<String> },
}

/// The coexistence report v1: the input as accounted, the sum per dimension (`None` where a part is unmeasured) and
/// the verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoexistenceReport {
    pub schema: String,
    pub input: CoexistenceInput,
    /// The known part of each dimension's sum (what `Unfit` is judged on).
    pub measured_sum: PlatformResourceVector,
    /// The full sum, `None` in a dimension with an unmeasured part.
    pub aggregate: PlatformResourceVector,
    pub verdict: FitVerdict,
}

fn bounded(what: &str, s: &str, max: usize) -> Result<(), String> {
    if s.trim().is_empty() || s.chars().count() > max {
        return Err(format!("{what} must be 1..={max} characters"));
    }
    Ok(())
}

fn check(i: &CoexistenceInput) -> Result<(), String> {
    bounded("node", &i.node, NAME_MAX)?;
    for (what, p) in [
        ("baseline", &i.baseline),
        ("core_incremental", &i.core_incremental),
        ("data_roles", &i.data_roles),
    ] {
        bounded(&format!("{what}.source"), &p.source, TEXT_MAX)?;
    }
    for (what, list) in [
        ("adapters", &i.adapters),
        ("activated_vendor_services", &i.activated_vendor_services),
    ] {
        if list.len() > PARTS_MAX {
            return Err(format!("{what}: more than {PARTS_MAX} parts"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for p in list {
            bounded(&format!("{what} id"), &p.id, NAME_MAX)?;
            bounded(&format!("{what} {} source", p.id), &p.source, TEXT_MAX)?;
            if !seen.insert(p.id.as_str()) {
                return Err(format!("{what}: {} is listed twice", p.id));
            }
        }
    }
    Ok(())
}

fn to_vector(v: [Option<u64>; 6]) -> PlatformResourceVector {
    PlatformResourceVector {
        memory_bytes: v[0],
        cpu_millicores: v[1],
        hugepages_2m: v[2],
        pinned_bytes: v[3],
        nic_queues: v[4],
        accelerator_slots: v[5],
    }
}

/// The report for `input`: sums per dimension, never netted (INV-NVP-08), and the verdict (INV-NVP-09). An invalid
/// input (an empty or oversized name, a duplicate part, an overflowing sum) is an error, never a verdict.
pub fn assess(input: CoexistenceInput) -> Result<CoexistenceReport, String> {
    check(&input)?;
    let mut parts: Vec<(String, PlatformResourceVector)> = vec![
        ("baseline".to_owned(), input.baseline.footprint),
        (
            "core_incremental".to_owned(),
            input.core_incremental.footprint,
        ),
        ("data_roles".to_owned(), input.data_roles.footprint),
    ];
    parts.extend(
        input
            .adapters
            .iter()
            .map(|p| (format!("adapter {}", p.id), p.footprint)),
    );
    parts.extend(
        input
            .activated_vendor_services
            .iter()
            .map(|p| (format!("vendor service {}", p.id), p.footprint)),
    );
    let cap = input.capacity.get();
    let (mut known, mut full) = ([Some(0u64); 6], [Some(0u64); 6]);
    let (mut unfit, mut open) = (Vec::new(), Vec::new());
    for (d, name) in DIMENSIONS.iter().enumerate() {
        let mut missing = Vec::new();
        let mut k = 0u64;
        for (who, v) in &parts {
            match v.get()[d] {
                Some(x) => {
                    k = k
                        .checked_add(x)
                        .ok_or_else(|| format!("{name}: the sum overflows"))?;
                }
                None => missing.push(who.as_str()),
            }
        }
        known[d] = Some(k);
        full[d] = missing.is_empty().then_some(k);
        match cap[d] {
            Some(c) if k > c => unfit.push(format!("{name}: measured parts {k} > capacity {c}")),
            None => open.push(format!("{name}: no known capacity")),
            Some(_) if !missing.is_empty() => {
                open.push(format!("{name}: not measured for {}", missing.join(", ")));
            }
            Some(_) => {}
        }
    }
    let verdict = if !unfit.is_empty() {
        FitVerdict::Unfit { reasons: unfit }
    } else if !open.is_empty() {
        FitVerdict::Inconclusive { reasons: open }
    } else {
        FitVerdict::Fits
    };
    Ok(CoexistenceReport {
        schema: COEXISTENCE_REPORT_SCHEMA.to_owned(),
        input,
        measured_sum: to_vector(known),
        aggregate: to_vector(full),
        verdict,
    })
}
