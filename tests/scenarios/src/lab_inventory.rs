//! `lab-inventory record` (WP-D4-01 task 3; DEV-4 §6.2 step 0; EX-D4-22): turns one card's read-only probe set
//! (`tests/scenarios/top/lab-inventory/probes.sh`) into one `nv-stx.evidence.run.v1` qualification record.
//!
//! Inputs: `card-probe.txt` and `layout-probe.txt` (required) and `host-probe.txt` (optional), each `## <section>`
//! headers followed by the command output, and one `nv-stx.platform-bom.v1` record. Nothing here touches a card: the
//! probes ran before, under the runbook's card-guard step (`tests/scenarios/top/lab-inventory/README.md`).
//!
//! Checks, one positive assertion each:
//! - `bom-preflight`: the probe facts as [`NodeFacts`], compared with the BOM by [`nv_stx_config::bom::preflight`]
//!   (CT-DEP-43's comparison, every dimension);
//! - the D24 storage layout from `layout-probe.txt`: `layout-root-ext4-boot-ssd` (`/` is ext4 on `nvme0n1`),
//!   `layout-data-xfs-nvme1n1` (`/mnt/kingston1tb` is XFS on `nvme1n1`), `layout-emmc-unmounted` (nothing on
//!   `mmcblk0` is mounted) and `layout-no-tikv-pd-on-boot-ssd` (no TiKV or PD directory under `/var/lib`).
//!
//! Each check is `pass`, `fail` or `unknown`. A fact the probes could not read (a missing section, an `UNAVAILABLE`
//! or `NEEDS_SUDO` line, an unreadable listing) is `unknown`, never a value: its assertion is not passed, the pre-run
//! probe `inventory-facts-read` is Unhealthy and names it, and the run is NoData, never Pass. Otherwise a failed check
//! is a ProductFailure. The raw result `lab-inventory.json.raw` holds every fact with its source and every check with
//! its expected and observed values; the probe files are copied beside it and listed in `raw_results` too.
//!
//! Health: `card-reachable` (pre) and `card-layout-reachable` (post) are the card and layout probes' `## date -u`;
//! `host-reachable` (pre) is the host probe's, when there is one. One inventory is one window: a probe dated before
//! the card probe or more than [`MAX_WINDOW_S`] after it is Unhealthy. The driver clock is the probes' first and last
//! date. The record is single-card development evidence, labelled [`DEV_LIMITATIONS`].

use nv_stx_config::bom::{self, BomExpectation, Dimension, NodeFacts};
use nv_stx_testkit::evidence::{
    self, AssertionRecord, BlobRef, FixtureRef, Level, NodeRef, Outcome, Polarity, ProbeRecord,
    ProbeResult, Purpose, RUN_RECORD, RunRecord, TargetProfile, Timestamps,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The card probe's file name in the probe directory.
pub const CARD_PROBE: &str = "card-probe.txt";
/// The layout probe's file name.
pub const LAYOUT_PROBE: &str = "layout-probe.txt";
/// The optional host probe's file name.
pub const HOST_PROBE: &str = "host-probe.txt";
/// The record's file name in the run directory (`nv_stx_testkit::publish`'s name).
pub const RECORD_FILE: &str = "run-record.json";
/// The raw result's file name in the run directory.
pub const RAW_FILE: &str = "lab-inventory.json.raw";
/// What the record qualifies (SEAM-01 §3.20 "Run purpose"); it claims no CT.
pub const QUALIFIES: &str = "WP-D4-01";
/// The card's role in `topology`.
pub const ROLE: &str = "lab-inventory";
/// The record's `dev_limitations`: one card, no BF4, the host-exported data disk, the host-set clock.
pub const DEV_LIMITATIONS: [&str; 4] = [
    "single-card",
    "no-bf4",
    "data-disk-nvme-of-host-exported",
    "clock-set-from-host",
];
/// The longest a probe set may span, from the card probe's date to any other probe's.
pub const MAX_WINDOW_S: i64 = 3600;

// Section names, as `probes.sh` prints them (a test pins that the script has each one).
const S_DATE: &str = "date -u";
const S_UNAME: &str = "uname -r";
const S_LDD: &str = "ldd";
const S_PKGS: &str = "bf-bundle / DOCA";
const S_NIC: &str = "NIC firmware";
const S_PART: &str = "card part number (DMI product_sku)";
const S_HCA: &str = "card generation (hca_type)";
const S_BSP: &str = "BSP (DMI bios_version)";
const S_DOCA: &str = "DOCA release (/opt/mellanox/doca/VERSION)";
const S_MODE: &str = "execution mode";
const S_SYSTEMD: &str = "systemctl --version";
const S_CGROUP: &str = "cgroup (stat -fc %T /sys/fs/cgroup)";
const S_FS: &str = "filesystems (D24 layout)";
const S_TIKV: &str = "boot SSD: any tikv/pd data dir";
const S_EMMC: &str = "eMMC partitions and mounts";
const S_PCI: &str = "card PCIe";

/// `hca_type` to card generation: only what a vendored document states (MT41692 is BlueField-3, BSP 4.16.0's
/// firmware-update page; EX-D0-02). Any other type is unknown, never guessed.
const HCA_GENERATION: &[(&str, &str)] = &[("MT41692", "bf3")];

/// A probe file split into its `## <name>` sections; lines before the first header are dropped.
#[derive(Debug, Clone)]
pub struct Sections<'a> {
    list: Vec<(&'a str, Vec<&'a str>)>,
}

impl<'a> Sections<'a> {
    /// Splits `text` at its `## ` header lines.
    pub fn parse(text: &'a str) -> Self {
        let mut list: Vec<(&'a str, Vec<&'a str>)> = Vec::new();
        for line in text.lines() {
            if let Some(h) = line.strip_prefix("## ") {
                list.push((h.trim_end(), Vec::new()));
            } else if let Some((_, body)) = list.last_mut() {
                body.push(line);
            }
        }
        Self { list }
    }

    /// The first section named `name`, if any.
    pub fn get(&self, name: &str) -> Option<&[&'a str]> {
        self.list
            .iter()
            .find(|(h, _)| *h == name)
            .map(|(_, b)| b.as_slice())
    }

    /// The section's first non-empty line, trimmed.
    fn first(&self, name: &str) -> Option<&'a str> {
        self.get(name)?
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.is_empty())
    }
}

/// One fact as the probes gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Observed {
    /// Read: the value and where it came from.
    Read { value: String, source: String },
    /// Not readable by these probes, and why.
    Unknown { reason: String },
}

impl Observed {
    fn read(value: impl Into<String>, source: impl Into<String>) -> Self {
        Self::Read {
            value: value.into(),
            source: source.into(),
        }
    }

    fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }

    /// The value, when read.
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::Read { value, .. } => Some(value),
            Self::Unknown { .. } => None,
        }
    }
}

/// A check's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The fact was read and is as expected.
    Pass,
    /// The fact was read and differs.
    Fail,
    /// The fact could not be read: never a pass and never a product failure.
    Unknown,
}

/// One check: its assertion ID, result, and the expected and observed values (in the raw result).
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// The assertion ID.
    pub id: &'static str,
    /// Its result.
    pub status: Status,
    /// What the check requires.
    pub expected: Value,
    /// What the probes showed.
    pub observed: Value,
    /// Why it is `fail` or `unknown`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A probe set read from its directory: the text and bytes of each file.
#[derive(Debug, Clone)]
pub struct ProbeSet {
    /// `card-probe.txt`.
    pub card: String,
    /// `layout-probe.txt`.
    pub layout: String,
    /// `host-probe.txt`, when present.
    pub host: Option<String>,
}

impl ProbeSet {
    /// Reads `card-probe.txt`, `layout-probe.txt` and, when present, `host-probe.txt` from `dir`.
    ///
    /// # Errors
    /// A required file is missing or unreadable, or a file is not UTF-8.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let read = |name: &str| -> Result<Option<String>, String> {
            let p = dir.join(name);
            match std::fs::read(&p) {
                Ok(b) => String::from_utf8(b)
                    .map(Some)
                    .map_err(|_| format!("{}: not UTF-8", p.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("{}: {e}", p.display())),
            }
        };
        let need = |name: &str| -> Result<String, String> {
            read(name)?.ok_or_else(|| format!("{}: missing", dir.join(name).display()))
        };
        Ok(Self {
            card: need(CARD_PROBE)?,
            layout: need(LAYOUT_PROBE)?,
            host: read(HOST_PROBE)?,
        })
    }

    /// The files in record order: name and text.
    fn files(&self) -> Vec<(&'static str, &str)> {
        let mut v = vec![
            (CARD_PROBE, self.card.as_str()),
            (LAYOUT_PROBE, self.layout.as_str()),
        ];
        if let Some(h) = &self.host {
            v.push((HOST_PROBE, h.as_str()));
        }
        v
    }
}

/// What [`build`] needs besides the probes.
#[derive(Debug, Clone)]
pub struct Inputs<'a> {
    /// The card's name in `topology` (`fsp01-bf3`).
    pub card: &'a str,
    /// The git commit of the tooling that judged the probes (40 lower-case hex).
    pub source_revision: &'a str,
    /// The `nv-stx.platform-bom.v1` record's text.
    pub bom_text: &'a str,
}

/// A built record with its raw result, before anything is written.
#[derive(Debug, Clone)]
pub struct Built {
    /// The run record (it passed [`evidence::validate`]).
    pub record: RunRecord,
    /// `lab-inventory.json.raw`'s bytes.
    pub raw: Vec<u8>,
    /// The facts, in the BOM's dimension order.
    pub facts: Vec<(Dimension, Observed)>,
    /// The checks, in assertion order.
    pub checks: Vec<Check>,
    /// The BOM paths of the preflight dimensions the probes could not read.
    pub unknown_dimensions: Vec<&'static str>,
    /// The BOM paths of the preflight dimensions that were read and differ from the BOM.
    pub mismatched_dimensions: Vec<&'static str>,
}

impl Built {
    /// The check with assertion ID `id`.
    pub fn check(&self, id: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.id == id)
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` (what `date -u +%Y-%m-%dT%H:%M:%SZ` prints) as seconds since the Unix epoch.
pub fn epoch_s(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let shape = b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<i64>().ok());
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // days-from-civil (H. Hinnant)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// A probe file's `## date -u` line, when it has the `date -u +%FT%TZ` form.
fn probe_date<'a>(s: &Sections<'a>) -> Option<&'a str> {
    s.first(S_DATE).filter(|d| epoch_s(d).is_some())
}

/// A single-token value line, or why there is none (`UNAVAILABLE`, `NEEDS_SUDO`, a refusal, several words).
fn single_value<'a>(s: &Sections<'a>, section: &str) -> Result<&'a str, String> {
    let Some(lines) = s.get(section) else {
        return Err(format!("no `## {section}` section"));
    };
    let Some(v) = lines.iter().map(|l| l.trim()).find(|l| !l.is_empty()) else {
        return Err(format!("`## {section}` is empty"));
    };
    if [
        "UNAVAILABLE",
        "NEEDS_SUDO",
        "Permission denied",
        "No such file",
    ]
    .iter()
    .any(|m| v.contains(m))
        || v.split_whitespace().count() != 1
    {
        return Err(format!("`## {section}` says: {v}"));
    }
    Ok(v)
}

/// The values of one field on every line of `section` shaped `<dev> <key> <value> ...` (`mlx5_0 fw 32.50.1002 board
/// MT_...`): the distinct values in first-seen order.
fn per_device(s: &Sections<'_>, section: &str, key: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for l in s.get(section).unwrap_or_default() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let Some(v) = w.iter().position(|x| *x == key).and_then(|i| w.get(i + 1))
            && !seen.iter().any(|x| x == v)
        {
            seen.push((*v).to_owned());
        }
    }
    seen
}

/// Every function's value agrees: that value; functions that disagree read as `a|b`, which no BOM matches.
fn agreed(values: Vec<String>, section: &str, key: &str) -> Observed {
    match values.len() {
        0 => Observed::unknown(format!("no `<dev> {key} <value>` line in `## {section}`")),
        1 => Observed::read(
            values.join(""),
            format!("`## {section}` {key}, every function"),
        ),
        _ => Observed::read(
            values.join("|"),
            format!("`## {section}` {key}: the functions disagree"),
        ),
    }
}

/// `doca-runtime`'s package version (`1-3.5.0098-1.26.07.0.7.7.bf.4.16.0.14075`) from `## bf-bundle / DOCA`.
fn doca_runtime_version<'a>(c: &Sections<'a>) -> Option<&'a str> {
    c.get(S_PKGS)?.iter().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("doca-runtime"))
            .then(|| w.next())
            .flatten()
    })
}

/// True for a host-PF representor's `phys_port_name`, `c<N>pf<M>`.
fn is_host_pf_port(p: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    p.strip_prefix('c')
        .and_then(|r| r.split_once("pf"))
        .is_some_and(|(n, m)| digits(n) && digits(m))
}

/// Reads one preflight dimension from the card probe (and, for the generation, the host probe).
fn observe(d: Dimension, c: &Sections<'_>, h: Option<&Sections<'_>>) -> Observed {
    match d {
        Dimension::CardPart => match single_value(c, S_PART) {
            Ok(v) => Observed::read(v, "DMI product_sku"),
            Err(why) => Observed::unknown(why),
        },
        Dimension::CardPsid => agreed(per_device(c, S_NIC, "board"), S_NIC, "board"),
        Dimension::Firmware => agreed(per_device(c, S_NIC, "fw"), S_NIC, "fw"),
        Dimension::CardGeneration => {
            let hca = per_device(c, S_HCA, "hca_type");
            match hca.as_slice() {
                [one] => match HCA_GENERATION.iter().find(|(t, _)| *t == one.as_str()) {
                    Some((_, g)) => Observed::read(*g, format!("hca_type {one}, every function")),
                    None => {
                        Observed::unknown(format!("hca_type {one} is not in the generation table"))
                    }
                },
                [] => {
                    // the 9 November 2026 set has no hca_type section: the host's lspci names the card instead
                    let host_names_bf3 = h
                        .and_then(|h| h.get(S_PCI))
                        .is_some_and(|ls| ls.iter().any(|l| l.contains("BlueField-3")));
                    if host_names_bf3 {
                        Observed::read("bf3", "host probe `## card PCIe`: lspci names BlueField-3")
                    } else {
                        Observed::unknown(format!(
                            "no hca_type line in `## {S_HCA}` and no BlueField-3 in the host probe's `## {S_PCI}`"
                        ))
                    }
                }
                many => Observed::read(
                    many.join("|"),
                    format!("`## {S_HCA}`: the functions disagree"),
                ),
            }
        }
        Dimension::Mode => match c.get(S_MODE) {
            None => Observed::unknown(format!("no `## {S_MODE}` section")),
            Some(lines) => {
                let reps: Vec<&str> = lines
                    .iter()
                    .filter(|l| {
                        let w: Vec<&str> = l.split_whitespace().collect();
                        w.len() == 2 && is_host_pf_port(w[1])
                    })
                    .copied()
                    .collect();
                if reps.is_empty() {
                    Observed::unknown(format!(
                        "no host-PF representor in `## {S_MODE}`: {}",
                        lines.join(" ").trim()
                    ))
                } else {
                    Observed::read(
                        "dpu",
                        format!(
                            "host-PF representors (phys_port_name c<N>pf<M>): {}",
                            reps.join(", ")
                        ),
                    )
                }
            }
        },
        Dimension::Bsp => match single_value(c, S_BSP) {
            Ok(v) => Observed::read(v, "DMI bios_version"),
            Err(why) => match doca_runtime_version(c).and_then(|v| v.rsplit_once(".bf.")) {
                Some((_, bsp)) if !bsp.is_empty() => Observed::read(
                    bsp,
                    "derived: the doca-runtime package version's suffix after `.bf.`",
                ),
                _ => Observed::unknown(format!("{why}; no doca-runtime package version")),
            },
        },
        Dimension::Doca => match single_value(c, S_DOCA) {
            Ok(v) => Observed::read(v, "/opt/mellanox/doca/VERSION"),
            Err(why) => {
                let derived = doca_runtime_version(c).and_then(|v| {
                    let p: Vec<&str> = v.split('-').collect();
                    match p.as_slice() {
                        [epoch, release, _, ..]
                            if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) =>
                        {
                            Some(*release)
                        }
                        _ => None,
                    }
                });
                match derived {
                    Some(r) if !r.is_empty() => Observed::read(
                        r,
                        "derived: the doca-runtime package version's second `-` field",
                    ),
                    _ => Observed::unknown(format!("{why}; no doca-runtime package version")),
                }
            }
        },
        Dimension::Kernel => match single_value(c, S_UNAME) {
            Ok(v) => Observed::read(v, "uname -r"),
            Err(why) => Observed::unknown(why),
        },
        Dimension::Glibc => match c.first(S_LDD).and_then(|l| l.split_whitespace().last()) {
            Some(v) if v.bytes().all(|b| b.is_ascii_digit() || b == b'.') => {
                Observed::read(v, "ldd --version, last word")
            }
            _ => Observed::unknown(format!("no glibc version in `## {S_LDD}`")),
        },
        Dimension::Systemd => {
            let line = c.first(S_SYSTEMD);
            let mut w = line.unwrap_or_default().split_whitespace();
            match (w.next(), w.next()) {
                (Some("systemd"), Some(v)) if v.bytes().all(|b| b.is_ascii_digit()) => {
                    Observed::read(v, "systemctl --version, second word")
                }
                _ => Observed::unknown(match line {
                    None => format!("no `## {S_SYSTEMD}` section"),
                    Some(l) => format!("`## {S_SYSTEMD}` says: {l}"),
                }),
            }
        }
        Dimension::CgroupMode => match single_value(c, S_CGROUP) {
            Ok(v) => Observed::read(v, "stat -fc %T /sys/fs/cgroup"),
            Err(why) => Observed::unknown(why),
        },
        // a card has no host class, instance type or CPU model (they are never compared on a card BOM)
        Dimension::HostClass | Dimension::InstanceType | Dimension::CpuModel => {
            Observed::unknown("not a card dimension")
        }
    }
}

/// The value of `d` in `f` (`None`: empty, or no DOCA).
fn dim_value(f: &NodeFacts, d: Dimension) -> Option<String> {
    let s = match d {
        Dimension::CardPart => &f.part_number,
        Dimension::CardPsid => &f.psid,
        Dimension::CardGeneration => &f.generation,
        Dimension::Mode => &f.execution_mode,
        Dimension::Firmware => &f.firmware,
        Dimension::Bsp => &f.bsp,
        Dimension::Doca => return f.doca.clone(),
        Dimension::Kernel => &f.kernel,
        Dimension::Glibc => &f.glibc,
        Dimension::Systemd => &f.systemd,
        Dimension::CgroupMode => &f.cgroup_mode,
        Dimension::HostClass => return f.host_class.clone(),
        Dimension::InstanceType => return f.instance_type.clone(),
        Dimension::CpuModel => return f.cpu_model.clone(),
    };
    (!s.is_empty()).then(|| s.clone())
}

/// The node's facts: each read value, and an empty value (no DOCA for `doca`) where the probes read none. An empty
/// value never matches a BOM (`BomExpectation::from_json` requires non-empty strings), and [`preflight_check`] reports
/// those dimensions as unknown, not as mismatches.
pub fn node_facts(facts: &[(Dimension, Observed)]) -> NodeFacts {
    let v = |d: Dimension| {
        facts
            .iter()
            .find(|(x, _)| *x == d)
            .and_then(|(_, o)| o.value())
            .map(str::to_owned)
    };
    NodeFacts {
        part_number: v(Dimension::CardPart).unwrap_or_default(),
        psid: v(Dimension::CardPsid).unwrap_or_default(),
        generation: v(Dimension::CardGeneration).unwrap_or_default(),
        execution_mode: v(Dimension::Mode).unwrap_or_default(),
        firmware: v(Dimension::Firmware).unwrap_or_default(),
        bsp: v(Dimension::Bsp).unwrap_or_default(),
        doca: v(Dimension::Doca),
        kernel: v(Dimension::Kernel).unwrap_or_default(),
        glibc: v(Dimension::Glibc).unwrap_or_default(),
        systemd: v(Dimension::Systemd).unwrap_or_default(),
        cgroup_mode: v(Dimension::CgroupMode).unwrap_or_default(),
        host_class: None,
        instance_type: None,
        cpu_model: None,
    }
}

/// `bom-preflight`: [`bom::preflight`] over the node's facts. A mismatch on a dimension the probes did not read is
/// not a mismatch but an unknown; any real mismatch fails the check, else any unknown leaves it unknown.
fn preflight_check(
    expect: &BomExpectation,
    facts: &[(Dimension, Observed)],
) -> (Check, Vec<&'static str>, Vec<&'static str>) {
    let node = node_facts(facts);
    let unknown: Vec<&'static str> = facts
        .iter()
        .filter(|(_, o)| matches!(o, Observed::Unknown { .. }))
        .map(|(d, _)| d.bom_path())
        .collect();
    let mismatches = match bom::preflight(expect, &node) {
        Ok(()) => Vec::new(),
        Err(e) => e.mismatches,
    };
    let real: Vec<&bom::Mismatch> = mismatches
        .iter()
        .filter(|m| !unknown.contains(&m.dimension.bom_path()))
        .collect();
    let mismatched: Vec<&'static str> = real.iter().map(|m| m.dimension.bom_path()).collect();
    let (status, detail) = if !real.is_empty() {
        let list: Vec<String> = real
            .iter()
            .map(|m| {
                format!(
                    "{} expected {} found {}",
                    m.dimension.bom_path(),
                    m.expected.as_deref().unwrap_or("none"),
                    m.found.as_deref().unwrap_or("none")
                )
            })
            .collect();
        (Status::Fail, Some(format!("mismatch: {}", list.join("; "))))
    } else if !unknown.is_empty() {
        (
            Status::Unknown,
            Some(format!("not read by the probes: {}", unknown.join(", "))),
        )
    } else {
        (Status::Pass, None)
    };
    let expected: serde_json::Map<String, Value> = bom::DIMENSIONS
        .iter()
        .map(|&d| {
            (
                d.bom_path().to_owned(),
                dim_value(&expect.facts, d).map_or(Value::Null, Value::String),
            )
        })
        .collect();
    let observed: serde_json::Map<String, Value> = facts
        .iter()
        .map(|(d, o)| (d.bom_path().to_owned(), json!(o)))
        .collect();
    let check = Check {
        id: "bom-preflight",
        status,
        expected: Value::Object(expected),
        observed: Value::Object(observed),
        detail,
    };
    (check, unknown, mismatched)
}

/// True when `source` is block device `disk` itself or one of its numbered partitions (`/dev/nvme0n1p2`).
fn on_disk(source: &str, disk: &str) -> bool {
    match source
        .strip_prefix("/dev/")
        .and_then(|s| s.strip_prefix(disk))
    {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('p')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
        None => false,
    }
}

/// A mount check from `## filesystems (D24 layout)`: the line whose target is `target` is on `disk` with `fstype`.
fn mount_check(
    l: &Sections<'_>,
    id: &'static str,
    target: &str,
    disk: &str,
    fstype: &str,
) -> Check {
    let expected = json!({ "target": target, "source": format!("/dev/{disk} or a partition of it"), "fstype": fstype });
    let Some(lines) = l.get(S_FS) else {
        return Check {
            id,
            status: Status::Unknown,
            expected,
            observed: Value::Null,
            detail: Some(format!("no `## {S_FS}` section")),
        };
    };
    let found = lines.iter().find_map(|line| {
        let w: Vec<&str> = line.split_whitespace().collect();
        (w.len() >= 3 && w[1] == target).then(|| (w[0], w[2], line.trim()))
    });
    match found {
        None => Check {
            id,
            status: Status::Fail,
            expected,
            observed: Value::Null,
            detail: Some(format!("{target} is not mounted")),
        },
        Some((src, fs, line)) => {
            let ok = on_disk(src, disk) && fs == fstype;
            Check {
                id,
                status: if ok { Status::Pass } else { Status::Fail },
                expected,
                observed: json!({ "line": line, "source": src, "fstype": fs }),
                detail: (!ok).then(|| format!("{target} is {fs} on {src}")),
            }
        }
    }
}

/// `layout-emmc-unmounted`: no `mmcblk0` line of `## eMMC partitions and mounts` has a mountpoint.
fn emmc_check(l: &Sections<'_>) -> Check {
    let id = "layout-emmc-unmounted";
    let expected = json!({ "device": "mmcblk0", "mountpoints": [] });
    let Some(lines) = l.get(S_EMMC) else {
        return Check {
            id,
            status: Status::Unknown,
            expected,
            observed: Value::Null,
            detail: Some(format!("no `## {S_EMMC}` section")),
        };
    };
    let rows: Vec<Vec<&str>> = lines
        .iter()
        .map(|line| {
            line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
                .split_whitespace()
                .collect::<Vec<&str>>()
        })
        .filter(|w| w.first().is_some_and(|n| n.starts_with("mmcblk0")))
        .collect();
    if rows.is_empty() {
        return Check {
            id,
            status: Status::Unknown,
            expected,
            observed: json!(lines.join("\n")),
            detail: Some("mmcblk0 is not listed".to_owned()),
        };
    }
    let mounted: Vec<String> = rows
        .iter()
        .filter(|w| w.len() > 2)
        .map(|w| format!("{} {}", w[0], w[2..].join(" ")))
        .collect();
    Check {
        id,
        status: if mounted.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        expected,
        observed: json!({ "rows": rows.iter().map(|w| w.join(" ")).collect::<Vec<_>>(), "mounted": mounted }),
        detail: (!mounted.is_empty()).then(|| format!("mounted: {}", mounted.join(", "))),
    }
}

/// `layout-no-tikv-pd-on-boot-ssd`: `ls -d` of the TiKV and PD patterns under `/var/lib` found nothing. A path line is
/// a directory found; a line that is neither a path nor "No such file or directory" leaves it unknown.
fn tikv_check(l: &Sections<'_>) -> Check {
    let id = "layout-no-tikv-pd-on-boot-ssd";
    let expected = json!({ "found": [] });
    let Some(lines) = l.get(S_TIKV) else {
        return Check {
            id,
            status: Status::Unknown,
            expected,
            observed: Value::Null,
            detail: Some(format!("no `## {S_TIKV}` section")),
        };
    };
    let lines: Vec<&str> = lines
        .iter()
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .collect();
    let found: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|x| x.starts_with('/'))
        .collect();
    let other: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|x| !x.starts_with('/') && !x.contains("No such file or directory"))
        .collect();
    let (status, detail) = if !found.is_empty() {
        (Status::Fail, Some(format!("found: {}", found.join(", "))))
    } else if !other.is_empty() || lines.is_empty() {
        (
            Status::Unknown,
            Some(format!("listing not conclusive: {}", other.join("; "))),
        )
    } else {
        (Status::Pass, None)
    };
    Check {
        id,
        status,
        expected,
        observed: json!({ "found": found, "lines": lines }),
        detail,
    }
}

/// The record step's input refusals: a secret, an EC2 instance ID or a MAC in a probe file (redact first, the
/// runbook's redaction step). Returns `file:line: pattern` per hit, never the matched text.
fn leaks(probes: &ProbeSet) -> Vec<String> {
    let mut v = Vec::new();
    for (name, text) in probes.files() {
        let hits = nv_stx_testkit::secrets::scan(text)
            .into_iter()
            .chain(nv_stx_testkit::secrets::scan_identifiers(text))
            .chain(nv_stx_testkit::secrets::scan_hardware_ids(text));
        for (pat, line) in hits {
            v.push(format!("{name}:{line}: {pat}"));
        }
        // the lab's own grep, `(?<![a-z])i-[0-9a-f]{8,}`, which also catches an ID glued to a following word
        for (n, l) in text.lines().enumerate() {
            let b = l.as_bytes();
            let hit = (0..b.len()).any(|i| {
                b[i..].starts_with(b"i-")
                    && (i == 0 || !b[i - 1].is_ascii_lowercase())
                    && b[i + 2..]
                        .iter()
                        .take_while(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                        .count()
                        >= 8
            });
            if hit {
                v.push(format!("{name}:{}: instance-id-grep", n + 1));
            }
        }
    }
    v
}

/// A card name: lower-case letters, digits and `-`, 1 to 40 characters.
fn valid_card(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
}

/// Judges a probe set against a BOM and builds the record and its raw result. Pure: no file, clock or network.
///
/// # Errors
/// A bad card name or source revision, a BOM that is not a `nv-stx.platform-bom.v1` record, a card probe without a
/// `## date -u` line, a probe file carrying a secret or identifier, or (a bug) a record that does not validate.
pub fn build(inp: &Inputs<'_>, probes: &ProbeSet) -> Result<Built, String> {
    if !valid_card(inp.card) {
        return Err(format!(
            "--card `{}` is not a card name ([a-z0-9-], at most 40)",
            inp.card
        ));
    }
    let rev = inp.source_revision;
    if rev.len() != 40
        || !rev
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!("source revision `{rev}` is not a 40-hex git SHA"));
    }
    let leaked = leaks(probes);
    if !leaked.is_empty() {
        return Err(format!(
            "probe files carry identifiers or secrets; redact them first (tests/benchmarks/m0/probe/redact.py): {}",
            leaked.join(", ")
        ));
    }
    let expect = BomExpectation::from_json(inp.bom_text).map_err(|e| format!("--bom: {e}"))?;
    let bom_value: Value = serde_json::from_str(inp.bom_text).map_err(|e| format!("--bom: {e}"))?;
    let bom_digest = bom_value
        .get(bom::BOM_DIGEST)
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_owned();
    let bom_profile = bom_value
        .get("profile")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_owned();

    let c = Sections::parse(&probes.card);
    let l = Sections::parse(&probes.layout);
    let h = probes.host.as_deref().map(Sections::parse);
    let Some(card_date) = probe_date(&c) else {
        return Err(format!(
            "{CARD_PROBE}: no `## date -u` line in YYYY-MM-DDTHH:MM:SSZ form; the run cannot be dated"
        ));
    };
    let card_t = epoch_s(card_date).unwrap_or_default();

    // facts and checks
    let facts: Vec<(Dimension, Observed)> = bom::DIMENSIONS
        .iter()
        .map(|&d| (d, observe(d, &c, h.as_ref())))
        .collect();
    let (pre_check, unknown_dimensions, mismatched_dimensions) = preflight_check(&expect, &facts);
    let checks = vec![
        pre_check,
        mount_check(&l, "layout-root-ext4-boot-ssd", "/", "nvme0n1", "ext4"),
        mount_check(
            &l,
            "layout-data-xfs-nvme1n1",
            "/mnt/kingston1tb",
            "nvme1n1",
            "xfs",
        ),
        emmc_check(&l),
        tikv_check(&l),
    ];

    // health: each probe file's date, inside one window that starts at the card probe
    let in_window = |name: &str, s: &Sections<'_>| -> (ProbeResult, Option<String>) {
        match probe_date(s) {
            None => (
                ProbeResult::Unhealthy {
                    reason: format!("{name}: no `## date -u` line in YYYY-MM-DDTHH:MM:SSZ form"),
                },
                None,
            ),
            Some(d) => {
                let dt = epoch_s(d).unwrap_or_default() - card_t;
                if (0..=MAX_WINDOW_S).contains(&dt) {
                    (ProbeResult::Healthy {}, Some(d.to_owned()))
                } else {
                    (
                        ProbeResult::Unhealthy {
                            reason: format!(
                                "{name} is dated {d}, {dt} s from the card probe ({card_date}); one inventory is \
                                 one window of 0..={MAX_WINDOW_S} s after it"
                            ),
                        },
                        Some(d.to_owned()),
                    )
                }
            }
        }
    };
    let mut dates = vec![card_date.to_owned()];
    let mut health_pre = vec![ProbeRecord {
        name: "card-reachable".to_owned(),
        result: ProbeResult::Healthy {},
    }];
    if let Some(h) = &h {
        let (r, d) = in_window(HOST_PROBE, h);
        dates.extend(d);
        health_pre.push(ProbeRecord {
            name: "host-reachable".to_owned(),
            result: r,
        });
    }
    let mut unread: Vec<String> = unknown_dimensions.iter().map(|d| (*d).to_owned()).collect();
    unread.extend(
        checks
            .iter()
            .skip(1)
            .filter(|c| c.status == Status::Unknown)
            .map(|c| c.id.to_owned()),
    );
    health_pre.push(ProbeRecord {
        name: "inventory-facts-read".to_owned(),
        result: if unread.is_empty() {
            ProbeResult::Healthy {}
        } else {
            ProbeResult::Unhealthy {
                reason: format!("not read by the probes: {}", unread.join(", ")),
            }
        },
    });
    let (post, d) = in_window(LAYOUT_PROBE, &l);
    dates.extend(d);
    let health_post = vec![ProbeRecord {
        name: "card-layout-reachable".to_owned(),
        result: post,
    }];
    dates.sort();

    let healthy = health_pre
        .iter()
        .chain(&health_post)
        .all(|p| matches!(p.result, ProbeResult::Healthy {}));
    let outcome = if !healthy {
        Outcome::NoData
    } else if checks.iter().any(|c| c.status == Status::Fail) {
        Outcome::ProductFailure
    } else {
        Outcome::Pass
    };

    let run_id = format!(
        "lab-inventory-{}-{}",
        inp.card,
        card_date.replace(['-', ':'], "")
    );
    let dir = format!("evidence/runs/{run_id}");
    let probe_blobs: Vec<Value> = probes
        .files()
        .iter()
        .map(|(name, text)| {
            json!({
                "file": name,
                "sha256": nv_stx_testkit::runner::sha256_hex(text.as_bytes()),
                "bytes": text.len(),
                "date_utc": probe_date(&Sections::parse(text)),
            })
        })
        .collect();
    let raw_value = json!({
        "kind": "nv-stx-scenarios.lab-inventory",
        "card": inp.card,
        "bom": { "profile": bom_profile, "bom_digest": bom_digest, "card_slug": expect.card_slug },
        "probes": probe_blobs,
        "facts": facts.iter().map(|(d, o)| (d.bom_path().to_owned(), json!(o))).collect::<serde_json::Map<_, _>>(),
        "checks": checks,
        "unknown_dimensions": unknown_dimensions,
        "mismatched_dimensions": mismatched_dimensions,
        "outcome": outcome,
        "scope": "single-card development evidence of one card's platform facts and D24 storage layout at probe time; \
                  never multi-card, BF4, durability, DPU-owned-disk or independence evidence",
    });
    let mut raw = serde_json::to_vec_pretty(&raw_value).map_err(|e| e.to_string())?;
    raw.push(b'\n');
    let mut raw_results = vec![BlobRef {
        path: format!("{dir}/{RAW_FILE}"),
        sha256: nv_stx_testkit::runner::sha256_hex(&raw),
        bytes: raw.len() as u64,
    }];
    raw_results.extend(probes.files().iter().map(|(name, text)| BlobRef {
        path: format!("{dir}/{name}"),
        sha256: nv_stx_testkit::runner::sha256_hex(text.as_bytes()),
        bytes: text.len() as u64,
    }));
    let fact = |d: Dimension| {
        facts
            .iter()
            .find(|(x, _)| *x == d)
            .and_then(|(_, o)| o.value())
            .map(str::to_owned)
    };
    let record = RunRecord {
        schema: RUN_RECORD.to_owned(),
        run_id,
        ct_ids: Vec::new(),
        purpose: Purpose::Qualification,
        qualifies: vec![QUALIFIES.to_owned()],
        level: Level::RealCard,
        outcome,
        source_revision: rev.to_owned(),
        artifacts: Vec::new(),
        target: Some(TargetProfile {
            part: fact(Dimension::CardPart),
            firmware: fact(Dimension::Firmware),
            bsp: fact(Dimension::Bsp),
            doca: fact(Dimension::Doca),
            kernel: fact(Dimension::Kernel),
            glibc: fact(Dimension::Glibc),
            ..TargetProfile::default()
        }),
        dev_limitations: DEV_LIMITATIONS.iter().map(|s| (*s).to_owned()).collect(),
        labels: Vec::new(),
        topology: vec![NodeRef {
            card: inp.card.to_owned(),
            role: ROLE.to_owned(),
            fabric: None,
        }],
        health_pre,
        health_post,
        fixtures: vec![FixtureRef {
            id: format!("platform-bom:{bom_profile}@{bom_digest}"),
            seed: None,
        }],
        fault_injection: None,
        assertions: checks
            .iter()
            .map(|c| AssertionRecord {
                id: c.id.to_owned(),
                polarity: Polarity::Positive,
                pairing: None,
                paired_positive: None,
                expected_guard: None,
                observed_guard: None,
                falsified_by: None,
                passed: c.status == Status::Pass,
            })
            .collect(),
        raw_results,
        secrets_removed: true,
        driver_clock: Timestamps {
            started_utc: dates.first().cloned().unwrap_or_default(),
            ended_utc: dates.last().cloned().unwrap_or_default(),
        },
        card_clock: None,
        harness_failure: None,
        ip_accounting: Default::default(),
    };
    let verdict = evidence::validate(&record);
    if !verdict.is_valid() {
        return Err(format!(
            "internal: the record does not validate: {}",
            verdict.errors.join("; ")
        ));
    }
    Ok(Built {
        record,
        raw,
        facts,
        checks,
        unknown_dimensions,
        mismatched_dimensions,
    })
}

/// Writes the probe files, the raw result and the record (last) into `<runs>/<run_id>/`, the layout of
/// `evidence/runs/<run_id>/`. Never replaces a file: a record is never rewritten (M0 F76). Returns the record's path.
///
/// # Errors
/// The directory cannot be made, or a file exists or cannot be written.
pub fn write(runs: &Path, b: &Built, probes: &ProbeSet) -> Result<PathBuf, String> {
    let dir = runs.join(&b.record.run_id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut body = serde_json::to_vec_pretty(&b.record).map_err(|e| e.to_string())?;
    body.push(b'\n');
    let record = dir.join(RECORD_FILE);
    let mut files: Vec<(PathBuf, &[u8])> = probes
        .files()
        .into_iter()
        .map(|(n, t)| (dir.join(n), t.as_bytes()))
        .collect();
    files.push((dir.join(RAW_FILE), b.raw.as_slice()));
    files.push((record.clone(), body.as_slice()));
    for (path, bytes) in files {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(record)
}

/// The usage line.
pub const USAGE: &str = "nv-stx-scenarios lab-inventory record --probes <dir> --bom <bom.json.raw> --card <name> \
                         --source-revision <40-hex> --out <runs dir>";

/// `nv-stx-scenarios lab-inventory record ...` (`args` after `lab-inventory`). Writes `<out>/<run_id>/` and prints one
/// summary line. Exit 0 Pass, 1 ProductFailure, 2 usage or refused input (nothing written), 3 NoData or the record
/// could not be written.
pub fn cli(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .filter(|v| !v.starts_with("--"))
    };
    let usage = |err: &mut dyn Write, why: &str| {
        let _ = writeln!(err, "nv-stx-scenarios lab-inventory: {why}\nusage: {USAGE}");
        2
    };
    if args.first().map(String::as_str) != Some("record") {
        return usage(err, "expected `lab-inventory record`");
    }
    let (Some(dir), Some(bom_path), Some(card), Some(rev), Some(runs)) = (
        flag("--probes"),
        flag("--bom"),
        flag("--card"),
        flag("--source-revision"),
        flag("--out"),
    ) else {
        return usage(
            err,
            "--probes, --bom, --card, --source-revision and --out are required",
        );
    };
    let probes = match ProbeSet::load(Path::new(dir)) {
        Ok(p) => p,
        Err(e) => return usage(err, &e),
    };
    let bom_text = match std::fs::read_to_string(bom_path) {
        Ok(t) => t,
        Err(e) => return usage(err, &format!("{bom_path}: {e}")),
    };
    let inp = Inputs {
        card,
        source_revision: rev,
        bom_text: &bom_text,
    };
    let built = match build(&inp, &probes) {
        Ok(b) => b,
        Err(e) => return usage(err, &e),
    };
    let written = match write(Path::new(runs), &built, &probes) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(
                err,
                "nv-stx-scenarios lab-inventory: record not written: {e}"
            );
            return 3;
        }
    };
    let failed: Vec<&str> = built
        .checks
        .iter()
        .filter(|c| c.status == Status::Fail)
        .map(|c| c.id)
        .collect();
    let _ = writeln!(
        out,
        "lab-inventory {card}: {:?}; failed: [{}]; mismatched: [{}]; not read: [{}]; record {}",
        built.record.outcome,
        failed.join(", "),
        built.mismatched_dimensions.join(", "),
        built.unknown_dimensions.join(", "),
        written.display()
    );
    match built.record.outcome {
        Outcome::Pass => 0,
        Outcome::ProductFailure => 1,
        _ => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOV9: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/lab-inventory/fsp01-20261109"
    );
    const FULL: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/lab-inventory/fsp01-full"
    );
    const BOM_R5: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../evidence/bom/bf3-b3220-fsp01-dev-r5/bom.json.raw"
    );
    const PROBES_SH: &str = include_str!("../top/lab-inventory/probes.sh");
    const REV: &str = "0123456789abcdef0123456789abcdef01234567";
    const LAYOUT_IDS: [&str; 4] = [
        "layout-root-ext4-boot-ssd",
        "layout-data-xfs-nvme1n1",
        "layout-emmc-unmounted",
        "layout-no-tikv-pd-on-boot-ssd",
    ];

    fn bom() -> String {
        std::fs::read_to_string(BOM_R5).unwrap()
    }

    fn load(dir: &str) -> ProbeSet {
        ProbeSet::load(Path::new(dir)).unwrap()
    }

    fn run(p: &ProbeSet) -> Built {
        let bom = bom();
        build(
            &Inputs {
                card: "fsp01-bf3",
                source_revision: REV,
                bom_text: &bom,
            },
            p,
        )
        .unwrap()
    }

    /// The record is valid, one card with `single-card`, a qualification of WP-D4-01 with no CT, at real-card level.
    fn assert_valid(b: &Built) -> evidence::Verdict {
        let r = &b.record;
        let v = evidence::validate(r);
        assert!(v.is_valid(), "{:?}", v.errors);
        // round trip through the JSON form `cargo xtask evidence validate` reads
        let json: Value = serde_json::to_value(r).unwrap();
        let back = evidence::parse(&json).unwrap();
        assert!(evidence::validate(&back).is_valid());
        assert_eq!(r.topology.len(), 1);
        assert_eq!(r.topology[0].role, ROLE);
        assert!(
            r.dev_limitations.iter().any(|d| d == "single-card"),
            "a one-card record carries single-card"
        );
        for d in DEV_LIMITATIONS {
            assert!(evidence::DEV_LIMITATIONS.contains(&d), "{d} is registered");
        }
        assert_eq!(r.purpose, Purpose::Qualification);
        assert_eq!(r.qualifies, vec![QUALIFIES.to_owned()]);
        assert!(r.ct_ids.is_empty());
        assert_eq!(r.level, Level::RealCard);
        assert!(r.secrets_removed);
        assert_eq!(r.assertions.len(), 5, "one positive assertion per check");
        assert!(
            r.assertions
                .iter()
                .all(|a| a.polarity == Polarity::Positive)
        );
        assert_eq!(
            r.raw_results[0].sha256,
            nv_stx_testkit::runner::sha256_hex(&b.raw),
            "the raw result is pinned by its digest"
        );
        v
    }

    fn status(b: &Built, id: &str) -> Status {
        b.check(id).unwrap().status
    }

    /// One textual mutation that must change the text (the injection fired).
    fn mutate(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "mutation anchor `{from}` not found");
        let out = text.replace(from, to);
        assert_ne!(out, text);
        out
    }

    #[test]
    fn lab_inventory_nov9_layout_passes_and_preflight_is_nodata_on_exactly_the_four_unread_dimensions()
     {
        let b = run(&load(NOV9));
        let v = assert_valid(&b);
        for id in LAYOUT_IDS {
            assert_eq!(status(&b, id), Status::Pass, "{id}: {:?}", b.check(id));
        }
        assert_eq!(status(&b, "bom-preflight"), Status::Unknown);
        assert_eq!(
            b.unknown_dimensions,
            vec![
                "card.part_number",
                "card.execution_mode",
                "os.systemd",
                "os.cgroup_mode"
            ]
        );
        assert!(
            b.mismatched_dimensions.is_empty(),
            "every dimension it did read matches r5: {:?}",
            b.mismatched_dimensions
        );
        assert_eq!(b.record.outcome, Outcome::NoData);
        let pre = b
            .record
            .assertions
            .iter()
            .find(|a| a.id == "bom-preflight")
            .unwrap();
        assert!(
            !pre.passed,
            "an unread dimension never passes the preflight"
        );
        assert!(
            v.no_data_reasons
                .iter()
                .any(|r| r.contains("inventory-facts-read")),
            "{:?}",
            v.no_data_reasons
        );
        let raw: Value = serde_json::from_slice(&b.raw).unwrap();
        assert_eq!(raw["unknown_dimensions"].as_array().unwrap().len(), 4);
        assert_eq!(raw["facts"]["card.part_number"]["status"], "unknown");
        assert_eq!(raw["facts"]["card.psid"]["value"], "MT_0000000884");
        assert_eq!(raw["facts"]["card.generation"]["value"], "bf3");
        // 9 Nov window: card 13:46:12, layout 13:49:39
        assert_eq!(b.record.driver_clock.started_utc, "2026-11-09T13:46:12Z");
        assert_eq!(b.record.driver_clock.ended_utc, "2026-11-09T13:49:39Z");
        assert_eq!(b.record.run_id, "lab-inventory-fsp01-bf3-20261109T134612Z");
    }

    #[test]
    fn lab_inventory_full_hand_written_set_passes() {
        let b = run(&load(FULL));
        assert_valid(&b);
        assert_eq!(b.record.outcome, Outcome::Pass, "{:#?}", b.checks);
        assert!(b.checks.iter().all(|c| c.status == Status::Pass));
        assert!(b.record.assertions.iter().all(|a| a.passed));
        assert!(b.unknown_dimensions.is_empty() && b.mismatched_dimensions.is_empty());
        // the direct sources, not the 9 November derivations
        let src = |d: Dimension| match &b.facts.iter().find(|(x, _)| *x == d).unwrap().1 {
            Observed::Read { source, .. } => source.clone(),
            Observed::Unknown { reason } => panic!("{reason}"),
        };
        assert_eq!(src(Dimension::Bsp), "DMI bios_version");
        assert_eq!(src(Dimension::Doca), "/opt/mellanox/doca/VERSION");
        assert!(src(Dimension::CardGeneration).starts_with("hca_type MT41692"));
        assert!(src(Dimension::Mode).starts_with("host-PF representors"));
        let t = b.record.target.as_ref().unwrap();
        assert_eq!(t.part.as_deref(), Some("900-9D3B6-00CV-AA0"));
    }

    /// Each deny case: one mutation of the full set; that one check fails, the others pass, and the record is a valid
    /// ProductFailure.
    fn deny(card_or_layout: char, from: &str, to: &str, failing: &str) -> Built {
        let mut p = load(FULL);
        match card_or_layout {
            'c' => p.card = mutate(&p.card, from, to),
            _ => p.layout = mutate(&p.layout, from, to),
        }
        let b = run(&p);
        assert_valid(&b);
        assert_eq!(b.record.outcome, Outcome::ProductFailure);
        for c in &b.checks {
            let want = if c.id == failing {
                Status::Fail
            } else {
                Status::Pass
            };
            assert_eq!(c.status, want, "{}: {:?}", c.id, c.detail);
        }
        let a = b
            .record
            .assertions
            .iter()
            .find(|a| a.id == failing)
            .unwrap();
        assert!(!a.passed);
        b
    }

    #[test]
    fn lab_inventory_deny_kernel_changed() {
        let b = deny(
            'c',
            "## uname -r\n6.8.0-1030-bluefield",
            "## uname -r\n6.8.0-1031-bluefield",
            "bom-preflight",
        );
        assert_eq!(b.mismatched_dimensions, vec!["os.kernel"]);
    }

    #[test]
    fn lab_inventory_deny_psid_changed() {
        let b = deny(
            'c',
            "board MT_0000000884",
            "board MT_0000000999",
            "bom-preflight",
        );
        assert_eq!(b.mismatched_dimensions, vec!["card.psid"]);
    }

    #[test]
    fn lab_inventory_deny_data_disk_ext4() {
        deny(
            'l',
            "/dev/nvme1n1 /mnt/kingston1tb xfs",
            "/dev/nvme1n1 /mnt/kingston1tb ext4",
            "layout-data-xfs-nvme1n1",
        );
    }

    #[test]
    fn lab_inventory_deny_emmc_mounted() {
        deny(
            'l',
            "## eMMC partitions and mounts\nmmcblk0 38.8G",
            "## eMMC partitions and mounts\nmmcblk0 38.8G /mnt/emmc",
            "layout-emmc-unmounted",
        );
    }

    #[test]
    fn lab_inventory_deny_tikv_dir_on_boot_ssd() {
        deny(
            'l',
            "ls: cannot access '/var/lib/tikv*': No such file or directory",
            "/var/lib/tikv",
            "layout-no-tikv-pd-on-boot-ssd",
        );
    }

    #[test]
    fn lab_inventory_deny_root_not_on_boot_ssd() {
        deny(
            'l',
            "/dev/nvme0n1p2 / ext4",
            "/dev/mmcblk0p1 / ext4",
            "layout-root-ext4-boot-ssd",
        );
    }

    /// A mismatch on a set that also has unread facts stays NoData: the unread facts make the run unjudgeable.
    #[test]
    fn lab_inventory_nov9_mismatch_with_unread_facts_is_nodata_not_pass() {
        let mut p = load(NOV9);
        p.card = mutate(
            &p.card,
            "## uname -r\n6.8.0-1030-bluefield",
            "## uname -r\n6.9.0-1-bluefield",
        );
        let b = run(&p);
        assert_valid(&b);
        assert_eq!(b.record.outcome, Outcome::NoData);
        assert_eq!(status(&b, "bom-preflight"), Status::Fail);
        assert_eq!(b.mismatched_dimensions, vec!["os.kernel"]);
    }

    #[test]
    fn lab_inventory_needs_sudo_mode_is_unknown_never_dpu() {
        let mut p = load(FULL);
        p.card = mutate(
            &p.card,
            "pf0hpf c1pf0\npf1hpf c1pf1",
            "NEEDS_SUDO: no host-PF representor visible; INTERNAL_CPU_MODEL needs mlxconfig as root",
        );
        let b = run(&p);
        assert_valid(&b);
        assert_eq!(b.unknown_dimensions, vec!["card.execution_mode"]);
        assert_eq!(b.record.outcome, Outcome::NoData);
        // an UNAVAILABLE part number is unknown too
        let mut p = load(FULL);
        p.card = mutate(
            &p.card,
            "900-9D3B6-00CV-AA0",
            "UNAVAILABLE: /sys/class/dmi/id/product_sku is absent, empty or not readable without root",
        );
        let b = run(&p);
        assert_eq!(b.unknown_dimensions, vec!["card.part_number"]);
        assert_eq!(b.record.outcome, Outcome::NoData);
    }

    #[test]
    fn lab_inventory_layout_probe_outside_the_window_is_nodata() {
        let mut p = load(FULL);
        p.layout = mutate(&p.layout, "2026-11-10T09:02:00Z", "2026-11-10T11:02:00Z");
        let b = run(&p);
        assert_valid(&b);
        assert_eq!(b.record.outcome, Outcome::NoData);
        assert!(matches!(
            b.record.health_post[0].result,
            ProbeResult::Unhealthy { .. }
        ));
    }

    #[test]
    fn lab_inventory_refuses_identifiers_and_bad_inputs() {
        let bom = bom();
        let inp = |card: &'static str, rev: &'static str| -> Inputs<'_> {
            Inputs {
                card,
                source_revision: rev,
                bom_text: bom.as_str(),
            }
        };
        let mut p = load(FULL);
        p.card.push_str("## extra\nlink 0a:1b:2c:3d:4e:5f\n");
        assert!(
            build(&inp("fsp01-bf3", REV), &p)
                .unwrap_err()
                .contains("mac-address")
        );
        let mut p = load(FULL);
        p.layout.push_str("## extra\nbuilder i-0123456789abcdef0\n");
        assert!(build(&inp("fsp01-bf3", REV), &p).is_err());
        // the lab grep's form: an ID glued to a following word, which `\b...\b` misses
        let mut p = load(FULL);
        p.layout
            .push_str("## extra\nbuilder xi-0123456789abcdef0z\n");
        assert!(
            build(&inp("fsp01-bf3", REV), &p).is_ok(),
            "preceded by a letter: not an ID"
        );
        p.layout.push_str("builder i-0123456789abcdef0z\n");
        assert!(
            build(&inp("fsp01-bf3", REV), &p)
                .unwrap_err()
                .contains("instance-id-grep")
        );
        let p = load(FULL);
        assert!(build(&inp("FSP01", REV), &p).is_err());
        assert!(build(&inp("fsp01-bf3", "abc"), &p).is_err());
        let mut p = load(FULL);
        p.card = mutate(&p.card, "## date -u\n2026-11-10T09:00:00Z\n", "");
        assert!(
            build(&inp("fsp01-bf3", REV), &p)
                .unwrap_err()
                .contains("date -u")
        );
        let bad = Inputs {
            card: "fsp01-bf3",
            source_revision: REV,
            bom_text: "{\"schema\": \"other\"}",
        };
        assert!(build(&bad, &load(FULL)).is_err());
    }

    #[test]
    fn lab_inventory_parsers() {
        assert_eq!(epoch_s("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(epoch_s("2026-11-02T00:00:00Z"), Some(1_793_577_600));
        assert_eq!(epoch_s("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        assert_eq!(epoch_s("2026-11-02 00:00:00Z"), None);
        assert_eq!(epoch_s("2026-13-02T00:00:00Z"), None);
        let s = Sections::parse("junk\n## systemctl --version\nsystemd 255 (255.4-1ubuntu8.11)\n");
        assert_eq!(
            observe(Dimension::Systemd, &s, None).value(),
            Some("255"),
            "the package version after the number is ignored"
        );
        assert!(is_host_pf_port("c1pf0") && is_host_pf_port("c12pf3"));
        assert!(!is_host_pf_port("p0") && !is_host_pf_port("pf0vf1") && !is_host_pf_port("c1pf"));
        assert!(on_disk("/dev/nvme0n1p2", "nvme0n1") && on_disk("/dev/nvme1n1", "nvme1n1"));
        assert!(!on_disk("/dev/nvme0n10", "nvme0n1") && !on_disk("/dev/nvme1n1", "nvme0n1"));
        // functions that disagree never read as one value
        let s = Sections::parse("## NIC firmware\nmlx5_0 fw 1 board A\nmlx5_1 fw 1 board B\n");
        assert_eq!(observe(Dimension::CardPsid, &s, None).value(), Some("A|B"));
    }

    /// The parser's section names are the script's: every name it reads is one `probes.sh` prints.
    #[test]
    fn lab_inventory_probes_sh_prints_every_parsed_section() {
        for s in [
            S_DATE, S_UNAME, S_LDD, S_PKGS, S_NIC, S_PART, S_HCA, S_BSP, S_DOCA, S_MODE, S_SYSTEMD,
            S_CGROUP, S_FS, S_TIKV, S_EMMC, S_PCI,
        ] {
            assert!(
                PROBES_SH.contains(&format!("sec '{s}'")),
                "probes.sh prints no `## {s}`"
            );
        }
        assert!(
            !PROBES_SH.contains("sudo "),
            "the probe script never uses sudo"
        );
    }

    fn scratch(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "nvstx-labinv-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn lab_inventory_cli_writes_once_and_exit_codes_follow_the_outcome() {
        let runs = scratch("cli");
        let args = |probes: &str| -> Vec<String> {
            [
                "record",
                "--probes",
                probes,
                "--bom",
                BOM_R5,
                "--card",
                "fsp01-bf3",
                "--source-revision",
                REV,
                "--out",
                runs.to_str().unwrap(),
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            cli(&args(FULL), &mut out, &mut err),
            0,
            "{}",
            String::from_utf8_lossy(&err)
        );
        let dir = runs.join("lab-inventory-fsp01-bf3-20261110T090000Z");
        let rec: Value =
            serde_json::from_slice(&std::fs::read(dir.join(RECORD_FILE)).unwrap()).unwrap();
        let r = evidence::parse(&rec).unwrap();
        assert!(evidence::validate(&r).is_valid());
        assert_eq!(r.outcome, Outcome::Pass);
        // every listed raw file is in the run directory with the listed digest
        for blob in &r.raw_results {
            let name = blob.path.rsplit('/').next().unwrap();
            assert_eq!(blob.path, format!("evidence/runs/{}/{name}", r.run_id));
            let bytes = std::fs::read(dir.join(name)).unwrap();
            assert_eq!(nv_stx_testkit::runner::sha256_hex(&bytes), blob.sha256);
            assert_eq!(bytes.len() as u64, blob.bytes);
        }
        // never overwritten
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(cli(&args(FULL), &mut out, &mut err), 3);
        // the 9 November set: NoData, exit 3
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            cli(&args(NOV9), &mut out, &mut err),
            3,
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert!(String::from_utf8_lossy(&out).contains("NoData"));
        // usage
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(cli(&["record".to_owned()], &mut out, &mut err), 2);
        let _ = std::fs::remove_dir_all(&runs);
    }
}
