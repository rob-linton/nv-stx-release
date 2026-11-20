//! `GET /v1/system/nodes/{node_id}/inventory` and the support bundle's files (SEAM-17 owner rulings G2-R1..R5,
//! nv-stx3, 10 November 2026).
//!
//! - **Facts.** [`InventoryFacts`] holds what the report is built from, all taken once at startup and held for the
//!   process: the one `ProbeSnapshot` (`lifecycle::facts`), the MemTotal and interface-name probes taken beside it
//!   (`lifecycle::probe`), and the host journal's committed head position. Nothing is probed at request time (SEAM-11
//!   INV-TOP-43).
//! - **Report.** Built only by `nv_stx_topology::report::build_report` (bluefield) or `build_generic_report`
//!   (generic-host) and kept only if `validate()` passes; otherwise there is no report and the route answers 503, never
//!   a partial one (as SEAM-17 INV-MGT-04).
//! - **View.** Mapped from the report's own values and claims; `content_digest` is the SHA-256 of
//!   `canonical_body()`. A topology value this build has no wire word for is no view (503), never a guessed word.
//! - **Bundle.** [`bundle`] lays out `SupportBundle` v1 from the bodies the routes themselves build, digesting each
//!   file's emitted bytes, and trims the log records oldest-first to [`MAX_BUNDLE_BYTES`].

use std::fmt::Write as _;
use std::path::Path;

use aws_lc_rs::digest;
use nv_stx_mgmt_api::inventory::{
    self as wire, ClaimView, DebugQualificationView, DpuView, HostClassView, HostView, NicView,
    NodeInventoryView, ObservedAtView,
};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::support_bundle::{
    FILE_INVENTORY, FILE_LOGS, FILE_NODE, FILE_READINESS, MAX_BUNDLE_BYTES, MAX_LOG_RECORDS,
    ManifestEntry, write_bundle,
};
use nv_stx_package::DeploymentProfile;
use nv_stx_topology::report::{
    Claimed, DpuClass, ExecutionMode, InventoryClaimSource, NicKind, NodeInventoryReport,
    ObservedAt, ProbeFacts, build_generic_report, build_report,
};

use crate::lifecycle::facts::ProbeSnapshot;

/// The firmware-configuration text that `ExecutionMode::from_mlxconfig` maps to `Dpu`. The snapshot records DPU mode
/// (`dpu`, a host-PF representor seen) and nothing else; any other snapshot value feeds no text, which maps to
/// `Unknown`, never an invented mode.
const MLXCONFIG_DPU: &str = "INTERNAL_CPU_MODEL=EMBEDDED_CPU";
/// The `import_id` of a generic host's class claim: the class is the node's declared SEAM-19 host class (from its
/// build triple), not an operator inventory import, so no import exists; 0 names none.
const NO_IMPORT: u64 = 0;

/// What the inventory report is built from, all taken at startup (owner ruling G2-R3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InventoryFacts {
    /// The snapshot's facts in the topology builder's form.
    pub(crate) probe: ProbeFacts,
    /// The node's deployment profile.
    pub(crate) profile: DeploymentProfile,
    /// The snapshot's host class (a generic host's; `None` on a card).
    pub(crate) host_class: Option<String>,
    /// The host journal's committed head position at startup.
    pub(crate) report_seq: u64,
    /// The agent's build identity.
    pub(crate) agent_build: String,
    /// When the facts were observed.
    pub(crate) at: ObservedAt,
    /// The debug qualification read at startup ([`debug_qualification`]); all null until one is attached.
    pub(crate) debug: DebugQualificationView,
}

/// The files the debug qualification reads (S2.11, WP-D1-11 task 1), relative to the filesystem root, in
/// [`DebugQualificationView`]'s member order: kernel settings under `/proc` and `/sys` and the agent's own limits,
/// nothing else. Each is opened read-only ([`std::fs::File::open`]) and read to at most [`MAX_QUALIFICATION_BYTES`];
/// nothing here writes, and a change to any setting needs the operator's go.
pub(crate) const DEBUG_QUALIFICATION_FILES: [&str; 5] = [
    "sys/kernel/security/lockdown",
    "proc/sys/kernel/yama/ptrace_scope",
    "proc/sys/kernel/core_pattern",
    "proc/sys/kernel/perf_event_paranoid",
    "proc/self/limits",
];
/// The most bytes read from one qualification file.
const MAX_QUALIFICATION_BYTES: u64 = 8 * 1024;
/// The longest `core_pattern` reported.
const MAX_CORE_PATTERN: usize = 128;

/// One qualification file's text, read-only and bounded; `None` when it is absent or unreadable.
fn read_qualification_file(root: &Path, rel: &str) -> Option<String> {
    use std::io::Read as _;
    let f = std::fs::File::open(root.join(rel)).ok()?;
    let mut text = String::new();
    f.take(MAX_QUALIFICATION_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The selected lockdown mode: the bracketed word of `none [integrity] confidentiality`.
fn lockdown_mode(text: &str) -> Option<String> {
    let w = text
        .split_whitespace()
        .find_map(|w| w.strip_prefix('[')?.strip_suffix(']'))?;
    matches!(w, "none" | "integrity" | "confidentiality").then(|| w.to_owned())
}

/// A sysctl integer, in its canonical decimal form.
fn sysctl_integer(text: &str) -> Option<String> {
    text.trim().parse::<i64>().ok().map(|n| n.to_string())
}

/// `core_pattern` as written, without its newline: 1-128 printable ASCII bytes, else `None` (never other bytes).
fn core_pattern(text: &str) -> Option<String> {
    let t = text.strip_suffix('\n').unwrap_or(text);
    (!t.is_empty() && t.len() <= MAX_CORE_PATTERN && t.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        .then(|| t.to_owned())
}

/// `<soft>/<hard>` of the `Max locked memory` row of a `/proc/<pid>/limits` text.
fn memlock(text: &str) -> Option<String> {
    const ROW: &str = "Max locked memory";
    let row = text.lines().find_map(|l| l.strip_prefix(ROW))?;
    let mut w = row.split_whitespace();
    let (soft, hard) = (w.next()?, w.next()?);
    let ok = |v: &str| v == "unlimited" || v.parse::<u64>().is_ok();
    (ok(soft) && ok(hard)).then(|| format!("{soft}/{hard}"))
}

/// The debug qualification under `root` (`/` on a node; a fixture tree in tests): each value from its file in
/// [`DEBUG_QUALIFICATION_FILES`], or null when the file is absent, unreadable or not of its form.
pub(crate) fn debug_qualification(root: &Path) -> DebugQualificationView {
    let [lockdown, ptrace, core, paranoid, limits] =
        DEBUG_QUALIFICATION_FILES.map(|rel| read_qualification_file(root, rel));
    DebugQualificationView {
        lockdown: lockdown.as_deref().and_then(lockdown_mode),
        ptrace_scope: ptrace.as_deref().and_then(sysctl_integer),
        core_pattern: core.as_deref().and_then(core_pattern),
        perf_event_paranoid: paranoid.as_deref().and_then(sysctl_integer),
        memlock: limits.as_deref().and_then(memlock),
    }
}

/// This agent's build identity: `<version>+<source revision>`.
pub(crate) fn agent_build() -> String {
    format!(
        "{}+{}",
        env!("CARGO_PKG_VERSION"),
        crate::build_info::SOURCE_REVISION
    )
}

impl InventoryFacts {
    /// The facts of snapshot `s`, with the startup MemTotal (`memory_bytes`) and interface names (`nic_names`) and
    /// the journal head `report_seq`, observed at `at`. Every value comes from those; the CPU description is the
    /// snapshot's model name or empty where none was probed (a card), never an invented one.
    pub(crate) fn from_startup(
        s: &ProbeSnapshot,
        memory_bytes: u64,
        nic_names: Vec<String>,
        report_seq: u64,
        at: ObservedAt,
    ) -> Self {
        let machine = s.triple.split('-').next().unwrap_or_default().to_owned();
        Self {
            probe: ProbeFacts {
                part_number: s.card_part_number.clone(),
                psid: s.card_psid.clone(),
                firmware: s.firmware.clone(),
                mlxconfig: if s.execution_mode == "dpu" {
                    MLXCONFIG_DPU.to_owned()
                } else {
                    String::new()
                },
                os: s.os.clone(),
                kernel: s.kernel.clone(),
                bsp_release: s.bsp.clone(),
                cpu: s.cpu_model.clone().unwrap_or_default(),
                memory_bytes,
                nic_names,
                machine,
            },
            profile: s.deployment_profile,
            host_class: s.host_class.clone(),
            report_seq,
            agent_build: agent_build(),
            at,
            debug: DebugQualificationView::default(),
        }
    }

    /// These facts with the startup debug qualification `debug` ([`debug_qualification`]).
    #[must_use]
    pub(crate) fn with_debug(mut self, debug: DebugQualificationView) -> Self {
        self.debug = debug;
        self
    }

    /// The report for node `node_id`, built by the topology crate's builder for the profile, or `None` when a generic
    /// host has no class or the report fails `validate()` (never a partial report).
    pub(crate) fn report(&self, node_id: [u8; 16]) -> Option<NodeInventoryReport> {
        let r = match self.profile {
            DeploymentProfile::Bluefield => build_report(
                &self.probe,
                node_id,
                self.report_seq,
                &self.agent_build,
                self.at,
            ),
            DeploymentProfile::GenericHost => build_generic_report(
                &self.probe,
                self.host_class.as_deref()?,
                NO_IMPORT,
                node_id,
                self.report_seq,
                &self.agent_build,
                self.at,
            )
            .ok()?,
        };
        // SEAM-11 INV-TOP-42: only a report that passes its own bounds is shown; otherwise none (the route's 503)
        match r.validate() {
            Ok(()) => Some(r),
            Err(e) => {
                tracing::warn!(error = ?e, "inventory: the startup report fails validation");
                None
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}

/// The SHA-256 of `bytes`, lowercase hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn observed(at: ObservedAt) -> ObservedAtView {
    ObservedAtView {
        boot_id: hex(&at.boot_id),
        monotonic_ns: at.monotonic_ns.to_string(),
        wall_clock_advisory: at.wall_clock_advisory.map(|w| w.to_string()),
    }
}

/// A claim's view: the class's SEAM-02 text form, the source as `<kind>:<detail>`, the observation. A source this
/// build has no word for is `None`.
fn claim<T>(c: &Claimed<T>) -> Option<ClaimView> {
    let source = match c.source() {
        InventoryClaimSource::AgentProbe { probe } => {
            format!("{}:{probe}", wire::SOURCE_AGENT_PROBE)
        }
        InventoryClaimSource::OperatorInventory { import_id } => {
            format!("{}:{import_id}", wire::SOURCE_OPERATOR_INVENTORY)
        }
        _ => return None,
    };
    Some(ClaimView {
        // SEAM-11 INV-TOP-42: the class the constructor fixed, never re-derived here
        class: c.class().as_str().to_owned(),
        source,
        observed_at: observed(c.observed_at()),
    })
}

fn execution_mode(m: ExecutionMode) -> Option<&'static str> {
    match m {
        ExecutionMode::Dpu => Some(wire::EXECUTION_MODE_DPU),
        ExecutionMode::NicMode => Some(wire::EXECUTION_MODE_NIC_MODE),
        ExecutionMode::Unknown => Some(wire::EXECUTION_MODE_UNKNOWN),
        _ => None,
    }
}

fn dpu_class(c: DpuClass) -> Option<&'static str> {
    match c {
        DpuClass::Bf3Dpu => Some(wire::DPU_CLASS_BF3),
        DpuClass::Bf4Dpu => Some(wire::DPU_CLASS_BF4),
        DpuClass::VeraBf4StxProcessor => Some(wire::DPU_CLASS_VERA_BF4_STX),
        DpuClass::Unknown => Some(wire::DPU_CLASS_UNKNOWN),
        _ => None,
    }
}

fn nic_kind(k: NicKind) -> Option<&'static str> {
    match k {
        NicKind::Uplink => Some(wire::NIC_KIND_UPLINK),
        NicKind::HostPf => Some(wire::NIC_KIND_HOST_PF),
        NicKind::SubFunction => Some(wire::NIC_KIND_SUB_FUNCTION),
        NicKind::Management => Some(wire::NIC_KIND_MANAGEMENT),
        NicKind::RShim => Some(wire::NIC_KIND_RSHIM),
        NicKind::Other => Some(wire::NIC_KIND_OTHER),
        _ => None,
    }
}

/// The view v1 of report `r` for node `node_id` (its ID text) with the startup debug qualification `debug`; `None`
/// when a value has no wire word in this build.
pub(crate) fn view(
    r: &NodeInventoryReport,
    node_id: String,
    debug: &DebugQualificationView,
) -> Option<NodeInventoryView> {
    let dpu = match &r.dpu {
        Some(d) => {
            let v = d.value();
            Some(DpuView {
                part_number: v.part_number.clone(),
                psid: v.psid.clone(),
                firmware: v.firmware.clone(),
                execution_mode: execution_mode(v.execution_mode)?.to_owned(),
                dpu_class: dpu_class(v.dpu_class)?.to_owned(),
                claim: claim(d)?,
            })
        }
        None => None,
    };
    let host_class = match &r.host_class {
        Some(c) => Some(HostClassView {
            value: c.value().as_str().to_owned(),
            claim: claim(c)?,
        }),
        None => None,
    };
    let nics = r
        .nics
        .iter()
        .map(|n| {
            Some(NicView {
                name: n.value().name.clone(),
                kind: nic_kind(n.value().kind)?.to_owned(),
                claim: claim(n)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(NodeInventoryView {
        schema: r.schema.to_owned(),
        node_id,
        report_seq: r.report_seq.to_string(),
        agent_build: r.agent_build.clone(),
        host: HostView {
            os: r.host.os.clone(),
            kernel: r.host.kernel.clone(),
            bsp_release: r.host.bsp_release.clone(),
            cpu: r.host.cpu.clone(),
            memory_bytes: r.host.memory_bytes.to_string(),
            machine: r.host.machine.clone(),
        },
        dpu,
        host_class,
        nics,
        debug_qualification: Some(debug.clone()),
        content_digest: format!(
            "{}{}",
            wire::DIGEST_PREFIX,
            sha256_hex(r.canonical_body().as_bytes())
        ),
    })
}

/// The inventory view of `facts` for node `node` (its bytes and ID text): the report, validated, then its view;
/// `None` is the route's 503.
pub(crate) fn inventory_view(
    facts: Option<&InventoryFacts>,
    node: [u8; 16],
    node_text: String,
) -> Option<NodeInventoryView> {
    let facts = facts?;
    view(&facts.report(node)?, node_text, &facts.debug)
}

/// `logs.json`: the records as a JSON array of their stored bytes, oldest first.
fn logs_file(records: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        records
            .iter()
            .fold(2usize, |n, r| n.saturating_add(r.len()).saturating_add(1)),
    );
    out.push(b'[');
    for (i, r) in records.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(r);
    }
    out.push(b']');
    out
}

/// The `SupportBundle` v1 body (owner ruling G2-R5) of the four files' compact JSON bytes: `inventory` `None` is the
/// absent file with its `unavailable` entry; `records` are the newest stored log records, oldest first, of which at
/// most [`MAX_LOG_RECORDS`] are kept and the oldest dropped until the body fits [`MAX_BUNDLE_BYTES`]. Each entry's
/// `bytes` and `sha256` are over the bytes emitted under `files`. `None` when even no log record fits, or a member
/// does not serialise.
pub(crate) fn bundle(
    node_id: &str,
    created_at: &Rfc3339Millis,
    node: &[u8],
    readiness: &[u8],
    inventory: Option<&[u8]>,
    records: &[&[u8]],
) -> Option<Vec<u8>> {
    let build = |recs: &[&[u8]]| -> Option<Vec<u8>> {
        let logs = logs_file(recs);
        let mut manifest = Vec::with_capacity(4);
        let mut files: Vec<(&str, &[u8])> = Vec::with_capacity(4);
        for (name, bytes) in [
            (FILE_NODE, Some(node)),
            (FILE_READINESS, Some(readiness)),
            (FILE_INVENTORY, inventory),
            (FILE_LOGS, Some(logs.as_slice())),
        ] {
            match bytes {
                Some(b) => {
                    manifest.push(ManifestEntry::present(
                        name,
                        u64::try_from(b.len()).ok()?,
                        sha256_hex(b),
                    ));
                    files.push((name, b));
                }
                None => manifest.push(ManifestEntry::unavailable(name)),
            }
        }
        write_bundle(node_id, created_at, &manifest, &files).ok()
    };
    let newest = records
        .get(records.len().saturating_sub(MAX_LOG_RECORDS)..)
        .unwrap_or_default();
    // the room the records have: the body without them, less the digits `logs.json`'s byte count can still gain
    let base = build(&[])?.len();
    let budget = MAX_BUNDLE_BYTES.checked_sub(base)?.saturating_sub(8);
    let (mut used, mut take) = (0usize, 0usize);
    for r in newest.iter().rev() {
        let add = r.len().saturating_add(usize::from(take > 0));
        if used.saturating_add(add) > budget {
            break;
        }
        used = used.saturating_add(add);
        take = take.saturating_add(1);
    }
    let mut chosen = newest.get(newest.len().saturating_sub(take)..)?;
    // the estimate is checked on the real body: drop the oldest record until it fits
    loop {
        let body = build(chosen)?;
        if body.len() <= MAX_BUNDLE_BYTES {
            return Some(body);
        }
        chosen = chosen.get(1..)?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A fresh fixture root holding `files` (relative path, text).
    fn fixture(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "nvstx-dq-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for (rel, text) in files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// The fsp01 card's form of the five files.
    const CARD: [(&str, &str); 5] = [
        (
            "sys/kernel/security/lockdown",
            "none [integrity] confidentiality\n",
        ),
        ("proc/sys/kernel/yama/ptrace_scope", "1\n"),
        (
            "proc/sys/kernel/core_pattern",
            "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E\n",
        ),
        ("proc/sys/kernel/perf_event_paranoid", "-1\n"),
        (
            "proc/self/limits",
            "Limit                     Soft Limit           Hard Limit           Units     \n\
             Max open files            1024                 524288               files     \n\
             Max locked memory         8388608              unlimited            bytes     \n",
        ),
    ];

    /// S2.11 task 1, ALLOW: each value is its file's, in the view's form.
    #[test]
    fn the_debug_qualification_reads_each_value_from_its_file() {
        let root = fixture("allow", &CARD);
        assert_eq!(
            debug_qualification(&root),
            DebugQualificationView {
                lockdown: Some("integrity".to_owned()),
                ptrace_scope: Some("1".to_owned()),
                core_pattern: Some(
                    "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E".to_owned()
                ),
                perf_event_paranoid: Some("-1".to_owned()),
                memlock: Some("8388608/unlimited".to_owned()),
            }
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An absent or malformed file is null, never a guessed value or other bytes.
    #[test]
    fn a_missing_or_malformed_qualification_file_is_null() {
        let root = fixture("absent", &[]);
        assert_eq!(
            debug_qualification(&root),
            DebugQualificationView::default()
        );
        std::fs::remove_dir_all(&root).unwrap();
        let long = "a".repeat(MAX_CORE_PATTERN + 1);
        let root = fixture(
            "malformed",
            &[
                ("sys/kernel/security/lockdown", "none integrity\n"),
                ("proc/sys/kernel/yama/ptrace_scope", "one\n"),
                ("proc/sys/kernel/core_pattern", "core\u{1}%p\n"),
                ("proc/sys/kernel/perf_event_paranoid", "\n"),
                ("proc/self/limits", "Max open files 1024 4096 files\n"),
            ],
        );
        assert_eq!(
            debug_qualification(&root),
            DebugQualificationView::default()
        );
        std::fs::write(root.join("proc/sys/kernel/core_pattern"), &long).unwrap();
        assert_eq!(debug_qualification(&root).core_pattern, None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// S2.11 task 1, DENY: the qualification has no write path. It names only files under `proc/` and `sys/` (no
    /// `..`), and reading a tree made read-only succeeds and leaves every entry's bytes, mode and mtime, and the set of
    /// entries, exactly as they were.
    #[test]
    fn the_debug_qualification_reads_only_proc_and_sys_and_writes_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        for rel in DEBUG_QUALIFICATION_FILES {
            assert!(
                (rel.starts_with("proc/") || rel.starts_with("sys/")) && !rel.contains(".."),
                "{rel}"
            );
        }
        let root = fixture("readonly", &CARD);
        let entries = |root: &Path| {
            let mut out = Vec::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(d) = stack.pop() {
                for e in std::fs::read_dir(&d).unwrap() {
                    let p = e.unwrap().path();
                    let m = std::fs::symlink_metadata(&p).unwrap();
                    let bytes = if m.is_dir() {
                        stack.push(p.clone());
                        Vec::new()
                    } else {
                        std::fs::read(&p).unwrap()
                    };
                    out.push((p, bytes, m.permissions().mode(), m.modified().unwrap()));
                }
            }
            out.sort();
            out
        };
        let set_mode = |root: &Path, file: u32, dir: u32| {
            let mut all: Vec<_> = entries(root).into_iter().map(|(p, ..)| p).collect();
            all.push(root.to_path_buf());
            // files first, then directories deepest first, so no directory is closed before its children
            all.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
            for p in all {
                let m = if p.is_dir() { dir } else { file };
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
            }
        };
        set_mode(&root, 0o444, 0o555);
        let before = entries(&root);
        let read = debug_qualification(&root);
        assert_eq!(
            read.lockdown.as_deref(),
            Some("integrity"),
            "the read-only tree still reads"
        );
        assert_eq!(debug_qualification(&root), read);
        assert_eq!(entries(&root), before, "the qualification wrote nothing");
        set_mode(&root, 0o644, 0o755);
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn at() -> Rfc3339Millis {
        Rfc3339Millis::from_unix_millis(1_762_400_000_000).unwrap()
    }

    /// The bundle keeps the newest records within 500 and 1 MiB, dropping the oldest; every entry digests the emitted
    /// bytes.
    #[test]
    fn the_bundle_trims_the_oldest_records_to_fit() {
        let rec = |i: usize| {
            format!(
                r#"{{"schema":"nvstx.log.v1","n":{i},"pad":"{}"}}"#,
                "x".repeat(4000)
            )
        };
        let all: Vec<String> = (0..600).map(rec).collect();
        let refs: Vec<&[u8]> = all.iter().map(String::as_bytes).collect();
        let body = bundle("nd_x", &at(), b"{}", b"{}", None, &refs).unwrap();
        assert!(body.len() <= MAX_BUNDLE_BYTES, "{}", body.len());
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let logs = v["files"]["logs.json"].as_array().unwrap();
        // 4 KiB records: about 256 fit, never 500, and they are the newest, in order
        assert!(logs.len() > 200 && logs.len() < 300, "{}", logs.len());
        assert_eq!(logs.last().unwrap()["n"], 599);
        let first = logs[0]["n"].as_u64().unwrap();
        assert_eq!(first, 600 - u64::try_from(logs.len()).unwrap());
        // small records: at most 500, the newest
        let small: Vec<String> = (0..600)
            .map(|i| format!(r#"{{"schema":"nvstx.log.v1","n":{i}}}"#))
            .collect();
        let refs: Vec<&[u8]> = small.iter().map(String::as_bytes).collect();
        let body = bundle("nd_x", &at(), b"{}", b"{}", Some(b"{}"), &refs).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let logs = v["files"]["logs.json"].as_array().unwrap();
        assert_eq!((logs.len(), &logs[0]["n"]), (500, &serde_json::json!(100)));
        // the entry's digest is over the emitted slice
        let text = String::from_utf8(body.clone()).unwrap();
        let start = text.find(r#""logs.json":["#).unwrap() + r#""logs.json":"#.len();
        let emitted = &text[start..text.len() - 2];
        let entry = &v["manifest"][3];
        assert_eq!(entry["bytes"], emitted.len());
        assert_eq!(entry["sha256"], sha256_hex(emitted.as_bytes()));
    }
}
