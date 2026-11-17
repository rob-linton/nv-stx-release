//! Driver-side runner for M0 card runs (WP-M0-03 task 5): copy the prebuilt binaries and `card-guard` to the run's
//! scratch directory, run the workload under `card-guard` with a heartbeat on its stdin, fetch `result.json`,
//! `samples.jsonl` and the workload output, remove the scratch directory, and assemble an `nv-stx.evidence.run.v1`
//! record whose outcome follows SEAM-01 §3.20 (`assemble`). Publication is `crate::publish`.
//!
//! The runner never holds credentials: a `Transport` reaches the card (the SSH one in `nv-stx-scenarios` uses an
//! already-open ControlMaster with BatchMode and no password fallback, LAB-RUNBOOK §2). Every card command is a
//! script on stdin, never argv through two hops (LAB-RUNBOOK §2.4).

use crate::build_record::{BUILD_RECORD, BuildRecord, build_record_errors};
use crate::evidence::{
    ArtifactRef, AssertionRecord, BlobRef, CardClock, Falsification, FixtureRef, Level, NodeRef,
    OBSERVED_ACCEPTED, Outcome, Pairing, Polarity, ProbeRecord, ProbeResult, RUN_RECORD, RunRecord,
    TargetProfile, Timestamps,
};
use crate::guard::{EndReason, GuardProfile, GuardResult, RunDefinition, SMART_LOG_NOT_EXPOSED};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Schema ID of a run plan (tool-internal; `benchmark.v1`, SEAM-01 0.6, will produce these).
pub const RUN_PLAN: &str = "nv-stx.m0.runner.plan.v1";

/// The EC2 generic-host mapping (SEAM-19 §3.28.4), repository-relative. Its `instance_store_model_strings` list is
/// the only source of the host guard's instance-store models; empty means no device is eligible.
pub const EC2_GENERIC_HOST_MAPPING: &str = "schemas/config/presets/ec2-generic-host.v1.toml";

/// Fills a validated `host` plan's guard with the mapping file's instance-store model strings (the driver calls it
/// after [`validate_plan`], which refuses a plan that authored its own). A `card` plan is left unchanged.
pub fn apply_instance_store_models(p: &mut RunPlan, models: Vec<String>) {
    if p.guard.guard_profile == GuardProfile::Host {
        p.guard.instance_store_models = models;
    }
}

/// Card clock offset bound after the lab clock step (LAB-RUNBOOK §5: "re-measure (≤ 2 s)").
pub const CLOCK_BOUND_S: f64 = 2.0;

/// The clock-offset verdict for a card reading `card_s` taken between the driver readings `t0` and `t1`. The card
/// read happened somewhere inside `[t0, t1]`, so the midpoint alone can hide an offset as large as the round trip:
/// it is Healthy only when both `|card - t0|` and `|card - t1|` are within `bound_s`, and Unhealthy otherwise. A
/// round trip longer than the bound (or a driver clock that ran backwards) cannot show the offset is within it, so
/// that is Unreachable (NoData), never Healthy.
pub fn clock_verdict(card_s: f64, t0: f64, t1: f64, bound_s: f64) -> ProbeResult {
    let rtt = t1 - t0;
    if !card_s.is_finite() {
        return ProbeResult::Unhealthy {
            reason: "the card date is unreadable".into(),
        };
    }
    if !(rtt.is_finite() && rtt >= 0.0 && rtt <= bound_s) {
        return ProbeResult::Unreachable {
            transport: format!("clock: the {rtt:.3} s round trip exceeds the {bound_s} s bound"),
        };
    }
    let (a, b) = (card_s - t0, card_s - t1);
    if a.abs() <= bound_s && b.abs() <= bound_s {
        ProbeResult::Healthy {}
    } else {
        ProbeResult::Unhealthy {
            reason: format!(
                "card offset {a:.3} s from t0 and {b:.3} s from t1; the bound is {bound_s} s"
            ),
        }
    }
}

fn default_heartbeat() -> f64 {
    5.0
}

/// A prebuilt artifact to copy to the scratch directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanArtifact {
    /// Local path of the built file (off card, from its build record).
    pub local: String,
    /// File name in the scratch directory (`[A-Za-z0-9._-]+`).
    pub name: String,
    /// GNU build-id, when known.
    #[serde(default)]
    pub build_id: Option<String>,
    /// Card path of a copy already put on the card by [`stage_file`] (large third-party binaries, copied once per
    /// window instead of once per plan): `<data_mount>/…/nv-stx-stage-<x>/<name>`. The runner then copies it on the
    /// card into the scratch directory and checks its SHA-256 against the local file, as for a direct copy.
    #[serde(default)]
    pub staged: Option<String>,
    /// Repository-relative path of the `xtask dist` build record this binary was built by (SEAM-01 INV-WS-49): the
    /// runner binds the binary to it before any card command and lists it in the run record's `raw_results`.
    #[serde(default)]
    pub build_record: Option<String>,
}

/// Whether `dir` is a staging directory the runner may create and remove: an absolute path of `[A-Za-z0-9._-]`
/// components under `data_mount` whose last component starts with `nv-stx-stage-` (the data disk only, D24; never a
/// home, the boot SSD or a system directory).
pub fn is_stage_dir(dir: &str, data_mount: &str) -> bool {
    let comps: Vec<&str> = dir.split('/').skip(1).collect();
    let mount = data_mount.trim_end_matches('/');
    dir.starts_with('/')
        && !mount.is_empty()
        && dir.starts_with(&format!("{mount}/"))
        && comps.len() >= 2
        && comps
            .iter()
            .all(|c| safe_name(c) && *c != "." && *c != "..")
        && comps
            .last()
            .is_some_and(|l| l.starts_with("nv-stx-stage-") && l.len() > "nv-stx-stage-".len())
}

fn staged_path_ok(staged: &str, name: &str, data_mount: Option<&str>) -> bool {
    let Some(mount) = data_mount else {
        return false;
    };
    match staged.rsplit_once('/') {
        Some((dir, last)) => last == name && is_stage_dir(dir, mount),
        None => false,
    }
}

/// A positive check on the guarded workload's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AssertionSpec {
    /// The workload exited by itself with this code.
    ExitCode {
        /// Assertion ID.
        id: String,
        /// Expected exit code.
        equals: i32,
    },
    /// The workload's stdout contains this text.
    StdoutContains {
        /// Assertion ID.
        id: String,
        /// Expected substring.
        text: String,
    },
    /// A negative assertion (WP-D0-03 task 3; SEAM-01 INV-WS-25): the workload attempted a forbidden request and
    /// reports on stdout either `nvstx-guard <id> <CODE>` (refused, CODE being the SEAM-20 name it read from the
    /// response, for S3 the `x-nv-stx-error-code` header) or `nvstx-accepted <id>` (the request succeeded with real
    /// content). No line is an empty response.
    Refused {
        /// Assertion ID.
        id: String,
        /// A positive assertion of the same plan, on the same fixture.
        paired_positive: String,
        /// How the two are paired.
        pairing: Pairing,
        /// The registered, active SEAM-20 code that must refuse.
        expected_guard: String,
        /// How the assertion was shown able to fail.
        falsified_by: Falsification,
    },
}

impl AssertionSpec {
    fn id(&self) -> &str {
        match self {
            AssertionSpec::ExitCode { id, .. }
            | AssertionSpec::StdoutContains { id, .. }
            | AssertionSpec::Refused { id, .. } => id,
        }
    }
    fn is_positive(&self) -> bool {
        !matches!(self, AssertionSpec::Refused { .. })
    }
}

/// What a `Refused` assertion's workload reported: the SEAM-20 name that refused it, [`OBSERVED_ACCEPTED`], or `None`
/// for no report (an empty response). The last report for the ID wins; a malformed line is ignored.
pub fn observed_guard(stdout: &str, id: &str) -> Option<String> {
    let mut seen = None;
    for l in stdout.lines() {
        let mut w = l.split_whitespace();
        match (w.next(), w.next(), w.next(), w.next()) {
            (Some("nvstx-guard"), Some(i), Some(code), None) if i == id && is_code_name(code) => {
                seen = Some(code.to_owned());
            }
            (Some("nvstx-accepted"), Some(i), None, None) if i == id => {
                seen = Some(OBSERVED_ACCEPTED.to_owned());
            }
            _ => {}
        }
    }
    seen
}

/// A SEAM-20 code name's shape (`PREFIX_NAME`, upper case, digits and underscores); the registry decides the rest.
fn is_code_name(s: &str) -> bool {
    s.contains('_')
        && s.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The SEAM-20 check on a negative's expected guard: a registered, active code (WP-D0-03 task 3, "an expected guard
/// taken from the SEAM-20 detail code"). An unregistered or retired name is refused, so a plan can never expect a
/// guard the error registry does not define.
pub fn expected_guard_error(name: &str) -> Option<String> {
    match nv_stx_errors::registry::lookup_name(name) {
        None => Some(format!(
            "expected_guard {name} is not a registered SEAM-20 code"
        )),
        Some(e) if e.status() != nv_stx_errors::registry::CodeStatus::Active => {
            Some(format!("expected_guard {name} is a retired SEAM-20 code"))
        }
        Some(_) => None,
    }
}

/// The most a target observation may print (WP-D0-03 task 1): anything longer is unreadable, never truncated.
pub const OBSERVE_MAX_BYTES: usize = 64 << 10;

/// What a run is pinned to (WP-D0-03 task 1; PDE §6 L133): the runner observes the target before the workload and
/// refuses the run if any pinned field differs, and observes it again afterwards.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPin {
    /// A command run on the target that prints one JSON object ([`ObservedTarget`]); each argument a safe token.
    pub observe: Vec<String>,
    /// The node ID, when pinned.
    #[serde(default)]
    pub node_id: Option<String>,
    /// The mode (`production`, `development`), when pinned.
    #[serde(default)]
    pub mode: Option<String>,
    /// The development (mode) epoch, when pinned.
    #[serde(default)]
    pub mode_epoch: Option<u64>,
    /// Artifacts the target must report loaded, by name and SHA-256.
    #[serde(default)]
    pub loaded: Vec<ArtifactRef>,
    /// The fixtures and seeds this run uses; recorded in the run record.
    #[serde(default)]
    pub fixtures: Vec<FixtureRef>,
}

/// What the target reported. Unknown fields are ignored (the reporter is the product, not this harness); a pinned
/// field that is absent is a mismatch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedTarget {
    /// Node ID.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Mode.
    #[serde(default)]
    pub mode: Option<String>,
    /// Mode epoch.
    #[serde(default)]
    pub mode_epoch: Option<u64>,
    /// Loaded artifacts.
    #[serde(default)]
    pub loaded: Vec<ArtifactRef>,
}

impl TargetPin {
    /// Every way `o` differs from the pin; empty when it matches.
    pub fn mismatches(&self, o: &ObservedTarget) -> Vec<String> {
        let mut m = Vec::new();
        let mut field = |name: &str, pinned: Option<String>, seen: Option<String>| {
            if let Some(p) = pinned
                && seen.as_deref() != Some(p.as_str())
            {
                m.push(format!(
                    "{name}: pinned {p}, observed {}",
                    seen.as_deref().unwrap_or("nothing")
                ));
            }
        };
        field("node_id", self.node_id.clone(), o.node_id.clone());
        field("mode", self.mode.clone(), o.mode.clone());
        field(
            "mode_epoch",
            self.mode_epoch.map(|e| e.to_string()),
            o.mode_epoch.map(|e| e.to_string()),
        );
        for l in &self.loaded {
            if !o
                .loaded
                .iter()
                .any(|x| x.name == l.name && x.sha256 == l.sha256)
            {
                m.push(format!(
                    "loaded {}: pinned sha256 {} not observed",
                    l.name, l.sha256
                ));
            }
        }
        m
    }
}

/// A target-side health probe's name (WP-D0-03 task 2): a closed vocabulary, recorded as the probe's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeName {
    /// The node's management readiness.
    ManagementReadiness,
    /// The console channel state.
    ChannelState,
    /// TiKV and PD health.
    TikvPdHealth,
    /// The clock gate (`host-facts clock-preflight`, WP-D0-01): chrony where chronyc is installed, else ntpsec.
    ClockPreflight,
}

impl ProbeName {
    /// The recorded probe name.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeName::ManagementReadiness => "management-readiness",
            ProbeName::ChannelState => "channel-state",
            ProbeName::TikvPdHealth => "tikv-pd-health",
            ProbeName::ClockPreflight => "clock-preflight",
        }
    }
}

/// A target-side health probe: run before and after the workload; exit 0 is Healthy, any other exit Unhealthy, a
/// transport failure Unreachable. An unhealthy probe before the run means the workload never starts (NoData).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeSpec {
    /// Which probe.
    pub name: ProbeName,
    /// The command, each argument a safe token.
    pub argv: Vec<String>,
}

/// A command argument the runner may interpolate into a target script: printable, no shell metacharacters, never
/// an option where a program is expected (checked by the caller).
fn safe_arg(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._=:,@+-".contains(&b))
}

/// Errors in a command the plan asks the runner to run on the target.
fn argv_errors(what: &str, argv: &[String]) -> Vec<String> {
    let mut e = Vec::new();
    match argv.first() {
        None => e.push(format!("{what}: the command is empty")),
        Some(p) if p.starts_with('-') => {
            e.push(format!("{what}: the program {p} looks like an option"))
        }
        _ => {}
    }
    for a in argv {
        if !safe_arg(a) {
            e.push(format!(
                "{what}: argument {a:?} is not a safe token ([A-Za-z0-9/._=:,@+-])"
            ));
        }
    }
    e
}

/// The script that runs one validated command (every argument passed [`safe_arg`], and is single-quoted anyway).
fn command_script(tag: &str, argv: &[String]) -> String {
    let q: Vec<String> = argv.iter().map(|a| format!("'{a}'")).collect();
    format!("# nvstx-{tag}\n{}\n", q.join(" "))
}

/// A harness-health check the workload reports on its own stdout: an explicit unhealthy marker, for example a tool
/// that found its preconditions unmet and printed `"verdict": "no-data"`. Evaluated only when the workload completed;
/// a marker found is an unhealthy post probe `workload-health:<id>`, so the run is `NoData` (SEAM-01 §3.20).
///
/// Only an explicit unhealthy marker can make a run `NoData`. There is deliberately no "healthy marker required"
/// form: a workload that crashes before printing it would lack the marker too, and a real product failure (a panic, a
/// signal, exit 101) would be relabelled `NoData` (the §3.20 rule that a product failure is never relabelled; review
/// by lane nv-stx2, 1 November 2026). A crash without the unhealthy marker is judged by its assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HealthSpec {
    /// Unhealthy when stdout contains this marker.
    StdoutLacks {
        /// Check ID.
        id: String,
        /// The unhealthy marker.
        text: String,
    },
}

impl HealthSpec {
    fn id(&self) -> &str {
        let HealthSpec::StdoutLacks { id, .. } = self;
        id
    }
    fn text(&self) -> &str {
        let HealthSpec::StdoutLacks { text, .. } = self;
        text
    }
    fn check(&self, stdout: &str) -> ProbeRecord {
        let HealthSpec::StdoutLacks { text, .. } = self;
        probe(
            &format!("workload-health:{}", self.id()),
            !stdout.contains(text.as_str()),
            format!("workload reported `{text}`"),
        )
    }
}

/// What one card run does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPlan {
    /// Always [`RUN_PLAN`].
    pub schema: String,
    /// Run ID (also the guard definition's `run_id`).
    pub run_id: String,
    /// CT IDs the run covers; empty exactly when `purpose` is `Qualification` (SEAM-01 INV-WS-48).
    pub ct_ids: Vec<String>,
    /// What the run is for (absent = `Ct`, the pre-0.6 meaning).
    #[serde(default)]
    pub purpose: crate::evidence::Purpose,
    /// Qualification runs only: what is qualified (`WP-…`, `M0-F…`, `OD-…`, `EX-…`).
    #[serde(default)]
    pub qualifies: Vec<String>,
    /// Test level.
    pub level: Level,
    /// Registered `dev_limitations`.
    pub dev_limitations: Vec<String>,
    /// Cards and roles used.
    pub topology: Vec<NodeRef>,
    /// Git commit of the source under test.
    pub source_revision: String,
    /// Prebuilt files to copy (must include `card-guard`).
    pub artifacts: Vec<PlanArtifact>,
    /// Absolute scratch directory on the card (`[A-Za-z0-9/._-]+`), removed after the run.
    pub scratch_dir: String,
    /// The guard definition; its `out_dir` is set to `<scratch_dir>/out` by the runner.
    pub guard: RunDefinition,
    /// Checks on the workload result.
    pub assertions: Vec<AssertionSpec>,
    /// Harness-health checks the workload reports on stdout; a failed one makes the run `NoData`.
    #[serde(default)]
    pub workload_health: Vec<HealthSpec>,
    /// What the run is pinned to (WP-D0-03 task 1): a differing target is refused before the workload starts.
    #[serde(default)]
    pub pin: Option<TargetPin>,
    /// Target-side health probes before and after the workload (WP-D0-03 task 2).
    #[serde(default)]
    pub probes: Vec<ProbeSpec>,
    /// Heartbeat interval in seconds (well inside the guard's `heartbeat_timeout_s`).
    #[serde(default = "default_heartbeat")]
    pub heartbeat_every_s: f64,
    /// Target profile, when known.
    #[serde(default)]
    pub target: Option<TargetProfile>,
    /// Build provenance of the artifacts. Before SEAM-01 0.6 (`xtask dist --example`) this is the XO's interim
    /// record: binary sha256, builder host, `rustc -V`, git SHA, status `interim-pre-0.5`.
    #[serde(default)]
    pub provenance: Option<BuildProvenance>,
    /// Qualification only (M0 F08): cut the driver's own SSH client this many seconds into the guarded run, never
    /// `sshd`. A plan that sets it is always recorded as a harness failure, so it can never pass as a product run.
    #[serde(default)]
    pub cut_stream_after_s: Option<f64>,
}

/// One built binary's digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryDigest {
    /// Artifact name (matches `PlanArtifact.name`).
    pub name: String,
    /// SHA-256 of the built file.
    pub sha256: String,
}

/// Where and how the artifacts were built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildProvenance {
    /// `interim-pre-0.5` until build records come from `xtask dist --example` (SEAM-01 0.6).
    pub status: String,
    /// Builder host (`uname -n`), for example the native aarch64 builder.
    pub builder_host: String,
    /// `rustc -V` on the builder.
    pub rustc_v: String,
    /// Git commit built (equals the plan's `source_revision`).
    pub git_sha: String,
    /// Built binaries.
    pub binaries: Vec<BinaryDigest>,
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Where a plan is about to run. Every transport is a card unless it declares itself an off-card dry run
/// ([`Transport::target`]), so a missing declaration fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The fsp01 card (any real transport).
    Card,
    /// An off-card dry run through a scripted transport that never reaches a card.
    OffCardDryRun,
    /// A generic host (SEAM-01 §3.22, SEAM-19 §3.28; D35): an EC2 bed reached over one SSH hop. It runs only
    /// generic-level, host-profile plans with build provenance.
    GenericHost,
}

/// The facts a generic-host run observes on the bed before it starts (SEAM-01 §3.22; the #281 runs README
/// "WINDOW values"). Read from the bed, never taken from the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedHostFacts {
    /// The guard device's volatile write cache: `enabled`, `disabled` or `not-exposed` (`evidence::WRITE_CACHE`).
    pub write_cache: String,
    /// The cloud instance type (`/sys/devices/virtual/dmi/id/product_name`), if the bed reports one.
    pub instance_type: Option<String>,
    /// `metal` or `virtual`; anything the bed could not determine is `unknown`, which never matches a plan.
    pub virtualization: String,
}

/// Fills a generic-host plan's observed target fields from the bed (D35 R-F): `write_cache` from the observation.
/// It refuses a plan that authored `write_cache` (observed only), a bed whose instance type or virtualization differs
/// from the plan (a different bed is a plan change, not a silent run), and an unregistered observed value.
// SEAM-19 INV-DEP-60: the facts that classify a generic-host record come from the host it ran on.
pub fn apply_observed_host_facts(
    p: &mut RunPlan,
    f: &ObservedHostFacts,
) -> Result<(), Vec<String>> {
    let mut e = Vec::new();
    let Some(t) = p.target.as_mut() else {
        return Err(vec!["a generic-host plan needs a target block".to_owned()]);
    };
    if t.write_cache.is_some() {
        e.push("target.write_cache is set in the plan; it is observed on the bed only".to_owned());
    }
    if !crate::evidence::WRITE_CACHE.contains(&f.write_cache.as_str()) {
        e.push(format!(
            "observed write_cache `{}` is not a registered value",
            f.write_cache
        ));
    }
    if t.instance_type != f.instance_type {
        e.push(format!(
            "observed instance type {:?} differs from the plan's {:?} (a different bed is a plan change)",
            f.instance_type, t.instance_type
        ));
    }
    if t.virtualization.as_deref() != Some(f.virtualization.as_str()) {
        e.push(format!(
            "observed virtualization `{}` differs from the plan's {:?}",
            f.virtualization, t.virtualization
        ));
    }
    if !e.is_empty() {
        return Err(e);
    }
    t.write_cache = Some(f.write_cache.clone());
    Ok(())
}

/// Errors in a guard's T2 idle rate and margin (the bounds of `guard::validate_definition`).
pub fn t2_rate_errors(idle_rate: Option<f64>, margin: f64) -> Vec<String> {
    let mut e = Vec::new();
    if let Some(r) = idle_rate
        && !(r.is_finite() && (0.0..=crate::guard::MAX_T2_IDLE_RATE).contains(&r))
    {
        e.push(format!(
            "guard.nvme_t2_idle_rate {r} is not a rate in [0, {}] seconds per second",
            crate::guard::MAX_T2_IDLE_RATE
        ));
    }
    if !(margin.is_finite() && margin >= 0.0) {
        e.push("guard.nvme_t2_rate_margin is negative or not finite".to_owned());
    }
    e
}

/// Sets the window's measured T2 idle rate on a plan's guard (the window pre-check's value, passed by the CLI's
/// `--nvme-t2-idle-rate`); refuses a value outside the guard's bounds.
pub fn set_nvme_t2_idle_rate(p: &mut RunPlan, rate: f64) -> Result<(), String> {
    let e = t2_rate_errors(Some(rate), p.guard.nvme_t2_rate_margin);
    if !e.is_empty() {
        return Err(e.join("; "));
    }
    p.guard.nvme_t2_idle_rate = Some(rate);
    Ok(())
}

/// Validates a plan before anything reaches the card. Every value that is interpolated into a card script is
/// restricted to a safe character set, so a plan can never inject shell. A card run must carry build provenance
/// (`interim-pre-0.5` until SEAM-01 0.6 build records; XO decision, 1 November 2026); an off-card dry run may omit it.
pub fn validate_plan(p: &RunPlan, target: Target) -> Result<(), Vec<String>> {
    let mut e = Vec::new();
    // SEAM-01 INV-WS-24: card evidence names the build it ran (binary digests, builder, rustc, commit); a card run
    // without provenance is refused before anything reaches the card. Provenance is a build record per artifact
    // (INV-WS-49) or the interim block for the artifacts without one (OD-WS-21 (a) until the upstream record exists).
    let all_bound = p.artifacts.iter().all(|a| a.build_record.is_some());
    if target != Target::OffCardDryRun && p.provenance.is_none() && !all_bound {
        e.push(
            "a card or generic-host run needs build provenance: a build record for every artifact, or the \
             interim-pre-0.5 block (OD-WS-21); only an off-card dry run may omit it"
                .to_owned(),
        );
    }
    // SEAM-01 INV-WS-54: a generic-host run is its own evidence class (D35.3, R-A). Generic levels run only on the
    // generic-host transport (or a dry run), card levels never run there.
    let generic_level = matches!(p.level, Level::GenericHost | Level::MultiHost);
    match target {
        Target::Card if generic_level => {
            e.push("a generic-host-level plan on the card transport".to_owned());
        }
        // card levels included: a generic host never produces card evidence
        Target::GenericHost if !generic_level => {
            e.push(format!(
                "level {:?} on the generic-host transport (it runs generic-host levels only)",
                p.level
            ));
        }
        Target::Card | Target::GenericHost | Target::OffCardDryRun => {}
    }
    for a in &p.artifacts {
        if let Some(r) = &a.build_record
            && (r.is_empty()
                || r.starts_with('/')
                || r.split('/').any(|c| c == ".." || c.is_empty()))
        {
            e.push(format!(
                "artifact {}: build_record must be a repository-relative path",
                a.name
            ));
        }
    }
    if p.schema != RUN_PLAN {
        e.push(format!("schema `{}` is not {RUN_PLAN}", p.schema));
    }
    if !safe_name(&p.run_id) {
        e.push("run_id must be [A-Za-z0-9._-]+".to_owned());
    }
    if p.guard.run_id != p.run_id {
        e.push("guard.run_id differs from run_id".to_owned());
    }
    // SEAM-19 INV-DEP-68: a card plan names its critical-temperature margin (D40), refused here before anything
    // reaches the card (the guard refuses it too).
    e.extend(
        crate::guard::thermal_definition_errors(&p.guard)
            .into_iter()
            .map(|m| format!("guard.{m}")),
    );
    // SEAM-19 INV-DEP-59: the guard profile matches the target class; a card run never uses the host profile and a
    // generic-host run never the card one (SEAM-01 §3.22 levels).
    match (p.level, p.guard.guard_profile) {
        (Level::RealCard | Level::MultiCard, GuardProfile::Host) => {
            e.push("guard_profile `host` on a card-level run (use `card`)".to_owned());
        }
        (Level::GenericHost | Level::MultiHost, GuardProfile::Card) => {
            e.push("guard_profile `card` on a generic-host run (use `host`)".to_owned());
        }
        _ => {}
    }
    // SEAM-19 INV-DEP-59: the card transport runs card-profile plans only, whatever the plan's level says, so the host
    // profile (no devlink, no mlx5 abort) can never guard a run on the BlueField. The generic-host transport (D35
    // phase 1) runs host-profile plans only, so the card profile never guards a run on a generic host either.
    if target == Target::Card && p.guard.guard_profile == GuardProfile::Host {
        e.push(
            "guard_profile `host` on the card transport (the card runs card-profile plans only)"
                .to_owned(),
        );
    }
    if target == Target::GenericHost && p.guard.guard_profile == GuardProfile::Card {
        e.push(
            "guard_profile `card` on the generic-host transport (a host has no devlink or mlx5 sources)"
                .to_owned(),
        );
    }
    // SEAM-19 INV-DEP-60: the instance-store model strings come only from the EC2 mapping file
    // (`EC2_GENERIC_HOST_MAPPING`), filled in by the driver after validation; a plan never authors them.
    if !p.guard.instance_store_models.is_empty() {
        e.push(format!(
            "guard.instance_store_models is set in the plan; it comes only from {EC2_GENERIC_HOST_MAPPING}"
        ));
    }
    // The runner removes the scratch directory with `rm -rf` after every run, so it must be a dedicated directory:
    // absolute, safe components only, and a last component starting with `nv-stx-run-` (never a home or system dir).
    let comps: Vec<&str> = p.scratch_dir.split('/').skip(1).collect();
    let dir_ok = p.scratch_dir.starts_with('/')
        && comps.len() >= 2
        && comps.iter().all(|c| safe_name(c))
        && comps
            .last()
            .is_some_and(|l| l.starts_with("nv-stx-run-") && l.len() > "nv-stx-run-".len());
    if !dir_ok {
        e.push(
            "scratch_dir must be an absolute path of [A-Za-z0-9._-] components ending in nv-stx-run-<name> \
             (the runner deletes it after the run)"
                .to_owned(),
        );
    }
    for a in &p.artifacts {
        if !safe_name(&a.name) {
            e.push(format!(
                "artifact name `{}` must be [A-Za-z0-9._-]+",
                a.name
            ));
        }
        if let Some(s) = &a.staged
            && !staged_path_ok(s, &a.name, p.guard.data_mount.as_deref())
        {
            e.push(format!(
                "artifact {}: staged path must be <data_mount>/…/nv-stx-stage-<x>/{} on the guard's data disk",
                a.name, a.name
            ));
        }
    }
    if !p.artifacts.iter().any(|a| a.name == "card-guard") {
        e.push("artifacts must include card-guard".to_owned());
    }
    if !(p.heartbeat_every_s > 0.0 && p.heartbeat_every_s < p.guard.heartbeat_timeout_s as f64) {
        e.push(
            "heartbeat_every_s must be > 0 and below the guard's heartbeat_timeout_s".to_owned(),
        );
    }
    if let Some(c) = p.cut_stream_after_s
        && !(c.is_finite() && c > 0.0 && c < p.guard.max_duration_s as f64)
    {
        e.push("cut_stream_after_s must be > 0 and below the guard's max_duration_s".to_owned());
    }
    // After a lost stream the runner sleeps heartbeat_timeout + grace + 5 s (settle_after_lost_stream): keep it short.
    if p.guard.heartbeat_timeout_s > MAX_SETTLE_PART_S || p.guard.grace_s > MAX_SETTLE_PART_S {
        e.push(format!(
            "guard heartbeat_timeout_s and grace_s must each be at most {MAX_SETTLE_PART_S} s"
        ));
    }
    if let Some(pv) = &p.provenance
        && pv.status != PROVENANCE_INTERIM
    {
        e.push(format!(
            "provenance status `{}` is not {PROVENANCE_INTERIM} (SEAM-01 0.6 build records replace it)",
            pv.status
        ));
    }
    // The guard's T2 idle-rate fields (operator decision, 1 November 2026, 13:28) are checked here too, so a bad value
    // is refused before anything is copied to the card, not only by card-guard at start.
    e.extend(t2_rate_errors(
        p.guard.nvme_t2_idle_rate,
        p.guard.nvme_t2_rate_margin,
    ));
    // SEAM-01 INV-WS-48: one purpose per plan, the same rule as the run record's.
    e.extend(crate::evidence::purpose_errors(
        p.purpose,
        &p.ct_ids,
        &p.qualifies,
    ));
    if p.assertions.is_empty() {
        e.push(
            "assertions is empty: a completed run needs a check to be Pass or ProductFailure"
                .to_owned(),
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    for a in &p.assertions {
        if !ids.insert(a.id()) {
            e.push(format!("assertion id `{}` is not unique", a.id()));
        }
    }
    for h in &p.workload_health {
        if !ids.insert(h.id()) {
            e.push(format!(
                "workload_health id `{}` is not unique (assertion and health ids share one namespace)",
                h.id()
            ));
        }
        if h.text().is_empty() {
            e.push(format!(
                "workload_health `{}` has an empty marker (it would match every stdout)",
                h.id()
            ));
        }
    }
    // WP-D0-03 task 3 (SEAM-01 INV-WS-25): a negative names a positive of the same plan and a registered guard.
    for a in &p.assertions {
        if let AssertionSpec::Refused {
            id,
            paired_positive,
            pairing,
            expected_guard,
            ..
        } = a
        {
            if !p
                .assertions
                .iter()
                .any(|x| x.id() == paired_positive && x.is_positive())
            {
                e.push(format!(
                    "refused `{id}`: paired_positive `{paired_positive}` is not a positive assertion of this plan"
                ));
            }
            if *pairing == Pairing::InjectedFailureVsIntactRoundTrip {
                e.push(format!(
                    "refused `{id}`: InjectedFailureVsIntactRoundTrip needs a fault-injection run, which this runner \
                     does not record (SEAM-01 INV-WS-43)"
                ));
            }
            e.extend(expected_guard_error(expected_guard).map(|m| format!("refused `{id}`: {m}")));
        }
    }
    // WP-D0-03 tasks 1 and 2: every command run on the target is a list of safe tokens.
    if let Some(pin) = &p.pin {
        e.extend(argv_errors("pin.observe", &pin.observe));
        if pin.node_id.is_none()
            && pin.mode.is_none()
            && pin.mode_epoch.is_none()
            && pin.loaded.is_empty()
        {
            e.push("pin names nothing to compare (node_id, mode, mode_epoch or loaded)".to_owned());
        }
    }
    let mut probe_names = std::collections::BTreeSet::new();
    for pr in &p.probes {
        if !probe_names.insert(pr.name) {
            e.push(format!("probe {} is listed twice", pr.name.as_str()));
        }
        e.extend(argv_errors(
            &format!("probe {}", pr.name.as_str()),
            &pr.argv,
        ));
    }
    if e.is_empty() { Ok(()) } else { Err(e) }
}

/// Output of one card script.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptOutput {
    /// Exit status (`None` when killed by a signal); 255 is an SSH transport failure.
    pub status: Option<i32>,
    /// Stdout.
    pub stdout: Vec<u8>,
    /// Stderr.
    pub stderr: Vec<u8>,
}

/// A streaming card command: its stdin for heartbeats, its stdout, and a wait for its exit status.
pub struct Session {
    /// Writes reach the guard's stdin.
    pub stdin: Box<dyn Write + Send>,
    /// Lines the guard prints.
    pub stdout: Box<dyn BufRead + Send>,
    /// Waits for the command and returns its exit status.
    pub wait: Box<dyn FnOnce() -> Option<i32> + Send>,
    /// Kills the driver's own transport client (qualification of the M0 F08 SSH cut); never the remote side.
    pub cut: Box<dyn FnOnce() + Send>,
}

/// How the runner reaches the card.
pub trait Transport {
    /// Runs `script` on the card with `bash -s` (script on stdin) and returns its output.
    fn run_script(&mut self, script: &str) -> std::io::Result<ScriptOutput>;
    /// Starts `script` on the card with `bash -s` and keeps its stdin open; the script ends in `exec` of the guard,
    /// so every later stdin line reaches the guard (a piped `bash -s` reads its input byte by byte).
    fn stream(&mut self, script: &str) -> std::io::Result<Session>;
    /// What this transport reaches. The default is the card, so only a transport that explicitly declares itself an
    /// off-card dry run may run a plan without build provenance ([`validate_plan`]).
    fn target(&self) -> Target {
        Target::Card
    }
}

/// The driver clock.
pub trait Clock {
    /// Seconds since the Unix epoch.
    fn epoch_s(&self) -> f64;
    /// Waits `s` seconds (the bit-1 wait of [`run_set`]); a test clock advances instead of sleeping.
    fn sleep_s(&self, s: f64) {
        std::thread::sleep(Duration::from_secs_f64(s.max(0.0)));
    }
}

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn epoch_s(&self) -> f64 {
        // The run record's `driver_clock` is the driver host's wall clock by definition (SEAM-01 §3.20) and is never
        // used to decide anything; trusted time (SEAM-06) is a product runtime concern. Same reasoning as xtask's
        // `today_utc`.
        #[allow(clippy::disallowed_methods)]
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }
}

/// RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.mmmZ`) for an epoch time (civil-from-days, no time zone database).
pub fn rfc3339(epoch_s: f64) -> String {
    let ms = (epoch_s * 1000.0).round() as i64;
    let (secs, milli) = (ms.div_euclid(1000), ms.rem_euclid(1000));
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

/// Standard base64 (RFC 4648, with padding), for copying files inside a stdin script.
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4 + data.len() / 57 + 1);
    for (i, c) in data.chunks(3).enumerate() {
        if i > 0 && i % 19 == 0 {
            out.push('\n'); // 76-column lines
        }
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..4 {
            if k <= c.len() {
                out.push(T[((n >> (18 - 6 * k)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes standard base64, ignoring whitespace; `None` on any other invalid byte.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for q in clean.chunks(4) {
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 {
            return None;
        }
        let mut n = 0u32;
        for &c in &q[..4 - pad] {
            n = (n << 6) | val(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What happened, before outcome classification.
#[derive(Debug, Clone, Default)]
pub struct Execution {
    /// Driver clock at start and end.
    pub started_s: f64,
    /// End.
    pub ended_s: f64,
    /// Probes before the workload (driver and card side).
    pub pre: Vec<ProbeRecord>,
    /// Probes after.
    pub post: Vec<ProbeRecord>,
    /// The guard's result, when it printed one.
    pub guard: Option<GuardResult>,
    /// A transport failure that stopped the run.
    pub transport_error: Option<String>,
    /// Card clock offset (card minus driver midpoint), when measured.
    pub card_offset_s: Option<f64>,
    /// Copied artifacts with their digests.
    pub artifacts: Vec<ArtifactRef>,
    /// Files fetched from the scratch directory (`result.json`, `samples.jsonl`, `workload.stdout`, ...).
    pub files: Vec<(String, Vec<u8>)>,
    /// The workload was started.
    pub workload_started: bool,
    /// Build records the artifacts were bound to (SEAM-01 INV-WS-49), listed in the run record's `raw_results`.
    pub build_records: Vec<BlobRef>,
    /// The target as observed before the workload, when the plan pins it (WP-D0-03 task 1).
    pub observed: Option<ObservedTarget>,
}

/// Observes the target for a pin: one probe record named `target-pin`, and the observation when it was readable.
/// `before` is the pre-run observation when this is the post-run one: the node, mode and epoch must not have moved.
fn observe_pin(
    t: &mut dyn Transport,
    pin: &TargetPin,
    before: Option<&ObservedTarget>,
) -> (ProbeRecord, Option<ObservedTarget>) {
    const NAME: &str = "target-pin";
    let out = match t.run_script(&command_script("pin observe", &pin.observe)) {
        Ok(o) => o,
        Err(e) => {
            return (
                ProbeRecord {
                    name: NAME.into(),
                    result: ProbeResult::Unreachable {
                        transport: e.to_string(),
                    },
                },
                None,
            );
        }
    };
    if out.status != Some(0) {
        return (
            probe(NAME, false, format!("observe exited {:?}", out.status)),
            None,
        );
    }
    if out.stdout.len() > OBSERVE_MAX_BYTES {
        return (
            probe(
                NAME,
                false,
                format!(
                    "observe printed {} bytes (> {OBSERVE_MAX_BYTES})",
                    out.stdout.len()
                ),
            ),
            None,
        );
    }
    let o: ObservedTarget = match serde_json::from_slice(&out.stdout) {
        Ok(o) => o,
        Err(e) => {
            return (
                probe(NAME, false, format!("observe output unreadable: {e}")),
                None,
            );
        }
    };
    let mut m = pin.mismatches(&o);
    if let Some(b) = before {
        for (what, was, now) in [
            ("node_id", b.node_id.clone(), o.node_id.clone()),
            ("mode", b.mode.clone(), o.mode.clone()),
            (
                "mode_epoch",
                b.mode_epoch.map(|e| e.to_string()),
                o.mode_epoch.map(|e| e.to_string()),
            ),
        ] {
            if was != now {
                m.push(format!("{what} changed during the run: {was:?} -> {now:?}"));
            }
        }
    }
    (probe(NAME, m.is_empty(), m.join("; ")), Some(o))
}

/// Runs one target-side health probe.
fn run_probe(t: &mut dyn Transport, p: &ProbeSpec) -> ProbeRecord {
    let name = p.name.as_str();
    match t.run_script(&command_script(&format!("probe {name}"), &p.argv)) {
        Ok(o) if o.status == Some(0) => probe(name, true, String::new()),
        Ok(o) => {
            let tail = String::from_utf8_lossy(&o.stderr);
            let tail: String = tail
                .chars()
                .rev()
                .take(200)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            probe(name, false, format!("exit {:?}: {}", o.status, tail.trim()))
        }
        Err(e) => ProbeRecord {
            name: name.into(),
            result: ProbeResult::Unreachable {
                transport: e.to_string(),
            },
        },
    }
}

/// The build a run's declared host takes (SEAM-01 0.14 §3.22; D35 study C3): its target triple, and whether the
/// records must name the `generic-host` deployment profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBuild {
    /// The target triple the host runs.
    pub target: &'static str,
    /// `generic-host` records (`true`) or BlueField records, whose profile is absent or `bluefield` (`false`).
    pub generic: bool,
}

/// SEAM-01 INV-WS-55 (§3.22, D35 study C3): the build a plan's declared host takes. A card level runs on a BlueField
/// card (aarch64, profile absent or `bluefield`); a generic-host level takes the triple of its `target.host_class` and
/// the `generic-host` profile. A generic plan with no `host_class`, or an unknown one, is refused: its host's build is
/// unknown. The plan's declaration is what binds; no runtime `uname -m` probe exists yet (that comes with the generic
/// runner, C8).
pub fn host_build(p: &RunPlan) -> Result<HostBuild, String> {
    if !p.level.is_generic_host() {
        return Ok(HostBuild {
            target: "aarch64-unknown-linux-gnu",
            generic: false,
        });
    }
    match p.target.as_ref().and_then(|t| t.host_class.as_deref()) {
        Some("generic-x86_64-nvme") => Ok(HostBuild {
            target: "x86_64-unknown-linux-gnu",
            generic: true,
        }),
        Some("generic-aarch64-nvme") => Ok(HostBuild {
            target: "aarch64-unknown-linux-gnu",
            generic: true,
        }),
        Some(other) => Err(format!("unknown target.host_class {other}")),
        None => Err(
            "a generic-host plan declares no target.host_class, so the build its host takes is unknown".to_owned(),
        ),
    }
}

/// SEAM-01 INV-WS-49: checks that `binary` (an artifact named `name`) is the one the build record `record` describes:
/// a valid `nv-stx.workspace.build-record.v1` whose `artifact` is `name`, target and deployment profile the declared
/// host's ([`host_build`]; SEAM-01 INV-WS-55), profile `release`, `source.revision` equal to the plan's and
/// `binary.sha256` equal to the binary's digest.
pub fn bind_build_record(
    name: &str,
    binary: &[u8],
    record: &[u8],
    source_revision: &str,
    host: HostBuild,
) -> Result<(), Vec<String>> {
    let r: BuildRecord = match serde_json::from_slice(record) {
        Ok(r) => r,
        Err(e) => return Err(vec![format!("not a valid {BUILD_RECORD}: {e}")]),
    };
    let mut e = build_record_errors(&r);
    if r.artifact != name {
        e.push(format!("record artifact `{}` is not `{name}`", r.artifact));
    }
    if r.target != host.target {
        e.push(format!(
            "record target {} is not the declared host's {}",
            r.target, host.target
        ));
    }
    // SEAM-01 INV-WS-55: a generic-host run takes `generic-host` records only, a card run BlueField records only
    match (host.generic, r.deployment_profile.as_deref()) {
        (true, Some("generic-host")) | (false, None | Some("bluefield")) => {}
        (true, p) => e.push(format!(
            "record deployment_profile {p:?} is not generic-host, which the declared generic host takes"
        )),
        (false, Some(p)) => e.push(format!(
            "record deployment_profile {p} on a card run, which takes BlueField records only"
        )),
    }
    if r.profile != "release" {
        e.push(format!("record profile {} is not release", r.profile));
    }
    if r.source.revision != source_revision {
        e.push(format!(
            "record source.revision {} differs from the plan's {source_revision}",
            r.source.revision
        ));
    }
    let sha = sha256_hex(binary);
    if r.binary.sha256 != sha {
        e.push(format!(
            "sha256 {sha} is not the record's binary.sha256 {}",
            r.binary.sha256
        ));
    }
    if e.is_empty() { Ok(()) } else { Err(e) }
}

fn probe(name: &str, ok: bool, why: String) -> ProbeRecord {
    ProbeRecord {
        name: name.to_owned(),
        result: if ok {
            ProbeResult::Healthy {}
        } else {
            ProbeResult::Unhealthy { reason: why }
        },
    }
}

fn unreachable(name: &str, why: &str) -> ProbeRecord {
    ProbeRecord {
        name: name.to_owned(),
        result: ProbeResult::Unreachable {
            transport: why.to_owned(),
        },
    }
}

fn ssh_reachable(t: &mut dyn Transport) -> ProbeRecord {
    match t.run_script("echo nv-stx-reachable\n") {
        Ok(o) if o.status == Some(0) && o.stdout.starts_with(b"nv-stx-reachable") => {
            probe("ssh-reachable", true, String::new())
        }
        Ok(o) => unreachable("ssh-reachable", &format!("ssh exit {:?}", o.status)),
        Err(e) => unreachable("ssh-reachable", &format!("ssh: {e}")),
    }
}

fn card_probes(t: &mut dyn Transport, scratch: &str) -> Vec<ProbeRecord> {
    let script = format!("cd {scratch} && ./card-guard probe --def def.json\n");
    match t.run_script(&script) {
        Ok(o) if o.status == Some(0) => {
            match serde_json::from_slice::<Vec<ProbeRecord>>(&o.stdout) {
                Ok(v) if !v.is_empty() => v,
                _ => vec![probe(
                    "card-guard-probe",
                    false,
                    "unparsable probe output".into(),
                )],
            }
        }
        Ok(o) => vec![probe(
            "card-guard-probe",
            false,
            format!("exit {:?}", o.status),
        )],
        Err(e) => vec![unreachable("card-guard-probe", &e.to_string())],
    }
}

/// Copies one file into the scratch directory and checks its digest on the card.
fn copy_file(
    t: &mut dyn Transport,
    scratch: &str,
    name: &str,
    data: &[u8],
    exec: bool,
) -> Result<String, String> {
    let digest = sha256_hex(data);
    let mode = if exec { "chmod 0755" } else { "chmod 0644" };
    let script = format!(
        "set -e\nmkdir -p {scratch}/out\nbase64 -d > {scratch}/{name}.part <<'NVSTX_B64'\n{}\nNVSTX_B64\n{mode} {scratch}/{name}.part\nmv {scratch}/{name}.part {scratch}/{name}\nsha256sum {scratch}/{name}\n",
        base64(data)
    );
    let o = t
        .run_script(&script)
        .map_err(|e| format!("copy {name}: {e}"))?;
    if o.status != Some(0) {
        return Err(format!("copy {name}: exit {:?}", o.status));
    }
    let got = String::from_utf8_lossy(&o.stdout);
    if got.split_whitespace().next() != Some(digest.as_str()) {
        return Err(format!("copy {name}: digest mismatch on the card"));
    }
    Ok(digest)
}

/// Copies an already staged artifact on the card into the scratch directory and checks it against the local file
/// (`data`, provenance-checked before any card command): a staged copy that changed since staging is refused.
fn copy_staged(
    t: &mut dyn Transport,
    scratch: &str,
    name: &str,
    staged: &str,
    data: &[u8],
) -> Result<String, String> {
    let digest = sha256_hex(data);
    let script = format!(
        "set -e\nmkdir -p {scratch}/out\ncp -- {staged} {scratch}/{name}.part\nchmod 0755 {scratch}/{name}.part\n\
         mv {scratch}/{name}.part {scratch}/{name}\nsha256sum {scratch}/{name}\n"
    );
    let o = t
        .run_script(&script)
        .map_err(|e| format!("copy staged {name}: {e}"))?;
    if o.status != Some(0) {
        return Err(format!("copy staged {name}: exit {:?}", o.status));
    }
    let got = String::from_utf8_lossy(&o.stdout);
    if got.split_whitespace().next() != Some(digest.as_str()) {
        return Err(format!(
            "copy staged {name}: digest mismatch on the card (the staged copy is not the recorded build)"
        ));
    }
    Ok(digest)
}

/// Default chunk for [`stage_file`]: 32 MiB of raw bytes (about 43 MiB of base64 per script).
pub const STAGE_CHUNK_BYTES: usize = 32 << 20;

/// Puts `data` on the card as `<stage_dir>/<name>` once, in chunks, so several plans can use it through
/// [`PlanArtifact::staged`] without copying it again. `stage_dir` must satisfy [`is_stage_dir`] for `data_mount`.
/// After each chunk the card reports the file's size, which must equal the bytes sent so far; the finished file is
/// checked by SHA-256. Any failure removes the partial file. Returns the digest.
pub fn stage_file(
    t: &mut dyn Transport,
    stage_dir: &str,
    data_mount: &str,
    name: &str,
    data: &[u8],
    chunk_bytes: usize,
) -> Result<String, String> {
    if !is_stage_dir(stage_dir, data_mount) || !safe_name(name) || chunk_bytes == 0 {
        return Err(format!(
            "stage: {stage_dir}/{name} is not a nv-stx-stage-* directory on {data_mount}, or the chunk is 0"
        ));
    }
    let part = format!("{stage_dir}/{name}.part");
    let cleanup = |t: &mut dyn Transport| {
        let _ = t.run_script(&format!("rm -f -- {part}\n"));
    };
    let o = t
        .run_script(&format!("set -e\nmkdir -p {stage_dir}\n: > {part}\n"))
        .map_err(|e| format!("stage {name}: {e}"))?;
    if o.status != Some(0) {
        return Err(format!("stage {name}: could not create {part}"));
    }
    let mut sent = 0usize;
    for chunk in data.chunks(chunk_bytes) {
        sent += chunk.len();
        let script = format!(
            "set -e\nbase64 -d >> {part} <<'NVSTX_B64'\n{}\nNVSTX_B64\nstat -c %s {part}\n",
            base64(chunk)
        );
        let ok = t
            .run_script(&script)
            .ok()
            .filter(|o| o.status == Some(0))
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == sent.to_string());
        if !ok {
            cleanup(t);
            return Err(format!(
                "stage {name}: chunk ending at byte {sent} did not arrive whole"
            ));
        }
    }
    let digest = sha256_hex(data);
    let o = t.run_script(&format!(
        "set -e\nchmod 0755 {part}\nmv {part} {stage_dir}/{name}\nsha256sum {stage_dir}/{name}\n"
    ));
    let got = o
        .ok()
        .filter(|o| o.status == Some(0))
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    if got.as_deref().and_then(|g| g.split_whitespace().next()) != Some(digest.as_str()) {
        let _ = t.run_script(&format!("rm -f -- {stage_dir}/{name} {part}\n"));
        return Err(format!("stage {name}: digest mismatch on the card"));
    }
    Ok(digest)
}

/// Removes a staging directory made by [`stage_file`] (window close, part of the undo) and confirms it is gone.
pub fn unstage(t: &mut dyn Transport, stage_dir: &str, data_mount: &str) -> Result<(), String> {
    if !is_stage_dir(stage_dir, data_mount) {
        return Err(format!(
            "unstage: {stage_dir} is not a nv-stx-stage-* directory on {data_mount}"
        ));
    }
    let o = t
        .run_script(&format!(
            "rm -rf -- {stage_dir}\n[ -e {stage_dir} ] && echo STAGE-STILL-PRESENT || echo stage-removed\n"
        ))
        .map_err(|e| format!("unstage: {e}"))?;
    if String::from_utf8_lossy(&o.stdout).trim() == "stage-removed" {
        Ok(())
    } else {
        Err(format!("unstage: {stage_dir} is still present"))
    }
}

fn fetch(t: &mut dyn Transport, scratch: &str, name: &str) -> Option<Vec<u8>> {
    let o = t
        .run_script(&format!("base64 -w0 {scratch}/out/{name} && echo\n"))
        .ok()?;
    if o.status != Some(0) {
        return None;
    }
    base64_decode(&String::from_utf8_lossy(&o.stdout))
}

/// Runs one plan. `read_local` reads an artifact's local file (injected for tests).
pub fn execute(
    plan: &RunPlan,
    t: &mut dyn Transport,
    clock: &dyn Clock,
    read_local: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Execution {
    let scratch = plan.scratch_dir.as_str();
    let mut x = Execution {
        started_s: clock.epoch_s(),
        ..Default::default()
    };
    // Every value interpolated into a card script was checked by `validate_plan`; refuse anything else, before any
    // card command (an invalid plan is a harness failure, never a run). The instance-store models are the one field the
    // driver fills after `validate_plan` refused it in the plan file (from `EC2_GENERIC_HOST_MAPPING`, host plans only,
    // `apply_instance_store_models`), so every rule is checked here except that one, which the fill would always trip.
    let mut checked = plan.clone();
    checked.guard.instance_store_models.clear();
    if let Err(e) = validate_plan(&checked, t.target()) {
        x.transport_error = Some(format!("plan: {}", e.join("; ")));
        x.ended_s = clock.epoch_s();
        return x;
    }
    // Read every artifact first and bind it to its provenance, before any card command: a binary whose digest is not
    // the one recorded for the build is never copied.
    let mut locals = Vec::new();
    for a in &plan.artifacts {
        match read_local(&a.local) {
            Ok(d) => locals.push((a, d)),
            Err(e) => {
                x.transport_error = Some(format!("read {}: {e}", a.local));
                x.ended_s = clock.epoch_s();
                return x;
            }
        }
    }
    // SEAM-01 INV-WS-49: an artifact that names its build record is bound to it before any card command, against the
    // build the plan's declared host takes (INV-WS-55, D35 C3).
    let mut bad = Vec::new();
    let mut bound_files = Vec::new();
    let host = match host_build(plan) {
        Ok(h) => Some(h),
        Err(e) => {
            if locals.iter().any(|(a, _)| a.build_record.is_some()) {
                x.transport_error = Some(format!("build record: {e}"));
                x.ended_s = clock.epoch_s();
                return x;
            }
            None
        }
    };
    for (a, d) in &locals {
        let Some(path) = &a.build_record else {
            continue;
        };
        match read_local(path) {
            Ok(bytes) => match host
                .ok_or_else(|| vec!["the declared host's build is unknown".to_owned()])
                .and_then(|h| bind_build_record(&a.name, d, &bytes, &plan.source_revision, h))
            {
                Ok(()) => {
                    x.build_records.push(BlobRef {
                        path: path.clone(),
                        sha256: sha256_hex(&bytes),
                        bytes: bytes.len() as u64,
                    });
                    // Published with the run (`--out`, `--publish`), so the evidence keeps the record its binary
                    // was bound to; `publish` lists it in `raw_results`. Kept only when every binding holds.
                    bound_files.push((format!("build-record-{}.v1.json", a.name), bytes));
                }
                Err(why) => bad.extend(why.into_iter().map(|w| format!("{}: {w}", a.name))),
            },
            Err(e) => bad.push(format!("{}: read build record {path}: {e}", a.name)),
        }
    }
    if !bad.is_empty() {
        x.transport_error = Some(format!("build record: {}", bad.join("; ")));
        x.ended_s = clock.epoch_s();
        return x;
    }
    x.files.extend(bound_files);
    // The interim block covers the artifacts without a build record (OD-WS-21).
    if let Some(p) = &plan.provenance {
        let mut bad = Vec::new();
        if p.git_sha != plan.source_revision {
            bad.push("git_sha differs from source_revision".to_owned());
        }
        for (a, d) in locals.iter().filter(|(a, _)| a.build_record.is_none()) {
            let sha = sha256_hex(d);
            if !p
                .binaries
                .iter()
                .any(|b| b.name == a.name && b.sha256 == sha)
            {
                bad.push(format!(
                    "{}: sha256 {sha} is not the recorded build",
                    a.name
                ));
            }
        }
        if !bad.is_empty() {
            x.transport_error = Some(format!("provenance: {}", bad.join("; ")));
            x.ended_s = clock.epoch_s();
            return x;
        }
    }
    // Driver-side probes.
    let reach = ssh_reachable(t);
    let reached = matches!(reach.result, ProbeResult::Healthy {});
    x.pre.push(reach);
    if !reached {
        x.transport_error = Some("transport: ssh not reachable before the run".into());
        x.ended_s = clock.epoch_s();
        return x;
    }
    let t0 = clock.epoch_s();
    let card = t.run_script("date +%s.%N\n");
    let t1 = clock.epoch_s();
    let card_s = card
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<f64>()
                .ok()
        })
        .filter(|c| c.is_finite());
    x.card_offset_s = card_s.map(|c| c - (t0 + t1) / 2.0);
    x.pre.push(match card_s {
        Some(c) => ProbeRecord {
            name: "clock-offset".into(),
            result: clock_verdict(c, t0, t1, CLOCK_BOUND_S),
        },
        None => probe("clock-offset", false, "card date unreadable".into()),
    });
    // WP-D0-03 tasks 1 and 2: the target must be the pinned one, and its own health probes must pass, before anything
    // is copied; otherwise the workload never starts and the run is NoData (assemble: an unhealthy pre probe).
    let mut refused = false;
    if let Some(pin) = &plan.pin {
        let (rec, obs) = observe_pin(t, pin, None);
        refused |= !matches!(rec.result, ProbeResult::Healthy {});
        x.pre.push(rec);
        x.observed = obs;
    }
    for p in &plan.probes {
        let rec = run_probe(t, p);
        refused |= !matches!(rec.result, ProbeResult::Healthy {});
        x.pre.push(rec);
    }
    if refused {
        x.ended_s = clock.epoch_s();
        return x;
    }
    // Copy the artifacts and the guard definition.
    let mut def = plan.guard.clone();
    def.out_dir = format!("{scratch}/out");
    let mut failed = None;
    for (a, d) in &locals {
        let copied = match &a.staged {
            Some(s) => copy_staged(t, scratch, &a.name, s, d),
            None => copy_file(t, scratch, &a.name, d, true),
        };
        match copied {
            Ok(sha) => x.artifacts.push(ArtifactRef {
                name: a.name.clone(),
                sha256: sha,
                build_id: a.build_id.clone(),
            }),
            Err(e) => {
                failed = Some(e);
                break;
            }
        }
    }
    if failed.is_none() {
        match serde_json::to_vec_pretty(&def) {
            Ok(j) => {
                if let Err(e) = copy_file(t, scratch, "def.json", &j, false) {
                    failed = Some(e);
                }
            }
            Err(e) => failed = Some(format!("definition: {e}")),
        }
    }
    if let Some(e) = failed {
        x.transport_error = Some(format!("transport: {e}"));
        cleanup(t, scratch);
        x.ended_s = clock.epoch_s();
        return x;
    }
    // Card-side pre-run probes; an unhealthy one means no workload.
    x.pre.extend(card_probes(t, scratch));
    if x.pre
        .iter()
        .all(|p| matches!(p.result, ProbeResult::Healthy {}))
    {
        x.workload_started = true;
        x.guard = run_guarded(plan, t, scratch);
        if x.guard.is_none() {
            // The stream ended without a result (SSH lost or cut). The guard on the card may still be running until
            // its heartbeat timeout and grace; touching the scratch directory earlier would race it (and the cleanup
            // would delete its result). Wait it out before the post-run probes, fetch and cleanup.
            std::thread::sleep(settle_after_lost_stream(&plan.guard));
        }
        x.post.extend(card_probes(t, scratch));
        // WP-D0-03: the same target afterwards (no node, mode or epoch change during the run), and its probes again.
        if let Some(pin) = &plan.pin {
            let before = x.observed.clone();
            x.post.push(observe_pin(t, pin, before.as_ref()).0);
        }
        for p in &plan.probes {
            x.post.push(run_probe(t, p));
        }
        for f in [
            "result.json",
            "samples.jsonl",
            "workload.stdout",
            "workload.stderr",
        ] {
            if let Some(b) = fetch(t, scratch, f) {
                x.files.push((f.to_owned(), b));
            }
        }
    }
    x.post.push(ssh_reachable(t));
    cleanup(t, scratch);
    x.ended_s = clock.epoch_s();
    x
}

/// How long the runner waits after a guarded stream ended without a result before it touches the scratch directory:
/// the guard's heartbeat timeout plus its SIGTERM grace plus 5 s of slack, by which time the guard has stopped the
/// workload and written `result.json` (found during the D1 card window, 1 November 2026).
pub fn settle_after_lost_stream(def: &RunDefinition) -> Duration {
    Duration::from_secs(
        def.heartbeat_timeout_s
            .saturating_add(def.grace_s)
            .saturating_add(5),
    )
}

/// Upper bound on each part of [`settle_after_lost_stream`], enforced by [`validate_plan`].
pub const MAX_SETTLE_PART_S: u64 = 600;

/// The only build-provenance status before SEAM-01 0.6 build records exist (XO interim rule, WP-M0-03 part D).
pub const PROVENANCE_INTERIM: &str = "interim-pre-0.5";

fn cleanup(t: &mut dyn Transport, scratch: &str) {
    let _ = t.run_script(&format!("rm -rf -- {scratch}\n"));
}

/// Streams `card-guard run` with heartbeats until it prints its result line.
fn run_guarded(plan: &RunPlan, t: &mut dyn Transport, scratch: &str) -> Option<GuardResult> {
    run_guarded_with(plan, t, scratch, guard_outer(plan))
}

/// SEAM-19 INV-DEP-68 (#703 review HIGH): the runner's outer wall-clock limit on one guarded stream, beyond
/// card-guard's own maximum duration and grace: the pre-workload phase (captures, the 3 s smart-log baseline wait),
/// the post-loop phase (the 4 s sampler wait, the IP readings) and [`RUNNER_STOP_UNIT_S`] for each stop unit, whose
/// `systemctl stop` card-guard runs serially, each bounded at 25 s (its `POST_UNIT_STOP`, #703 re-review).
pub const RUNNER_OUTER_SLACK_S: u64 = 60;
/// The outer limit's allowance per stop unit.
pub const RUNNER_STOP_UNIT_S: u64 = 30;

fn guard_outer(plan: &RunPlan) -> Duration {
    let units = u64::try_from(plan.guard.stop_units.len()).unwrap_or(u64::MAX);
    Duration::from_secs(
        plan.guard
            .max_duration_s
            .saturating_add(plan.guard.grace_s)
            .saturating_add(RUNNER_OUTER_SLACK_S)
            .saturating_add(RUNNER_STOP_UNIT_S.saturating_mul(units)),
    )
}

/// [`run_guarded`] with its outer limit given. At `outer` the driver's own transport client is cut: a stream that
/// has not produced a result line then ends without one (NO DATA through the lost-stream path, never a pass), and a
/// guard process kept alive after its result (a reader wedged in the kernel) can no longer hold the run open. The
/// timer stays armed through `wait()`.
fn run_guarded_with(
    plan: &RunPlan,
    t: &mut dyn Transport,
    scratch: &str,
    outer: Duration,
) -> Option<GuardResult> {
    let script = format!("cd {scratch} && exec ./card-guard run --def def.json\n");
    let s = t.stream(&script).ok()?;
    let Session {
        mut stdin,
        stdout,
        wait,
        cut,
    } = s;
    let ended = Arc::new(AtomicBool::new(false));
    match plan
        .cut_stream_after_s
        .map(|a| Duration::from_secs_f64(a.max(0.0)))
    {
        Some(d) if d <= outer => {
            // Qualification (M0 F08): kill our own SSH client mid-run; the card must end the workload on its own.
            std::thread::spawn(move || {
                std::thread::sleep(d);
                cut();
            });
        }
        _ => {
            let ended = ended.clone();
            std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                while t0.elapsed() < outer {
                    if ended.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                cut();
            });
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_hb = stop.clone();
    let every = Duration::from_secs_f64(plan.heartbeat_every_s);
    let hb = std::thread::spawn(move || {
        while !stop_hb.load(Ordering::SeqCst) {
            if stdin
                .write_all(b"hb\n")
                .and_then(|()| stdin.flush())
                .is_err()
            {
                return;
            }
            let t = std::time::Instant::now();
            while t.elapsed() < every && !stop_hb.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        // Dropping stdin here closes the guard's heartbeat stream after its result.
    });
    let mut result = None;
    for line in stdout.lines() {
        let Ok(l) = line else { break };
        if let Ok(r) = serde_json::from_str::<GuardResult>(l.trim()) {
            result = Some(r);
            break;
        }
    }
    stop.store(true, Ordering::SeqCst);
    let _ = hb.join();
    let _ = wait();
    ended.store(true, Ordering::SeqCst);
    result
}

fn healthy(v: &[ProbeRecord]) -> bool {
    v.iter()
        .all(|p| matches!(p.result, ProbeResult::Healthy {}))
}

/// Why a window's set of runs stops after this run (the window stop rule, XO card-window grants of 1 November 2026:
/// "stop on any pull-back, an error"): a guard pull-back or abort, a guard that could not start, a lost heartbeat, a
/// transport or harness failure, or any pre- or post-run health probe that is not healthy (the next run would start
/// on a card in an unknown state; the runner's guard probe also counts a run cut at its maximum duration as
/// unhealthy). `None` for a run that completed on a healthy card, whatever its outcome: a product failure is a result,
/// not an error.
pub fn stop_reason(x: &Execution, r: &RunRecord) -> Option<String> {
    match x.guard.as_ref().map(|g| &g.end) {
        Some(EndReason::PulledBack { trigger, source }) => {
            return Some(format!("pull-back: {trigger}@{source}"));
        }
        Some(EndReason::Aborted { trigger, source }) => {
            return Some(format!("abort: {trigger}@{source}"));
        }
        Some(EndReason::StartFailed { reason }) => {
            return Some(format!("guard start failed: {reason}"));
        }
        Some(EndReason::HeartbeatLost {}) => return Some("heartbeat lost".to_owned()),
        Some(EndReason::Completed { .. } | EndReason::MaxDuration {}) | None => {}
    }
    if let Some(e) = &x.transport_error {
        return Some(format!("transport: {e}"));
    }
    if let Some(h) = &r.harness_failure {
        return Some(format!("harness: {h}"));
    }
    if let Some(p) = r
        .health_pre
        .iter()
        .chain(&r.health_post)
        .find(|p| !matches!(p.result, ProbeResult::Healthy {}))
    {
        return Some(format!("unhealthy probe: {}", p.name));
    }
    None
}

/// One run of a set.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SetRun {
    /// The plan's run ID.
    pub run_id: String,
    /// The run record's outcome (of the retry, when the item was retried).
    pub outcome: Outcome,
    /// Why the set stopped after this run, if it did.
    pub stop: Option<String>,
    /// The bit-1 waits for this item (D34): at most one, before its single retry.
    pub bit1_waits: Vec<Bit1Wait>,
    /// Whether the item was run a second time after the boot SSD's bit 1 cleared.
    pub retried: bool,
}

/// How long [`run_set`] waits for the boot SSD's over-temperature bit to clear (operator decision, 1 November 2026
/// (D34); XO ruling: bounded at 10 minutes).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bit1WaitPolicy {
    /// The bound, seconds.
    pub max_s: f64,
    /// Seconds between read-only samples.
    pub every_s: f64,
}

impl Default for Bit1WaitPolicy {
    fn default() -> Self {
        Bit1WaitPolicy {
            max_s: 600.0,
            every_s: 10.0,
        }
    }
}

/// One bit-1 wait: when it ran, whether bit 1 cleared within the bound, and every read-only sample.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Bit1Wait {
    /// Driver clock at the start (epoch seconds).
    pub started_s: f64,
    /// Driver clock at the end.
    pub ended_s: f64,
    /// Whether bit 1 read clear within the bound.
    pub cleared: bool,
    /// `(driver epoch seconds, critical_warning)`; `None` when the smart-log was unreadable.
    pub samples: Vec<(f64, Option<u64>)>,
}

/// The read-only sample the bit-1 wait sends to the card (the guard's own privileged read).
pub const BIT1_SAMPLE_SCRIPT: &str =
    "# nv-stx bit-1 wait sample (read-only)\nsudo -n nvme smart-log -o json /dev/nvme0\n";

/// Whether a run ended on the boot SSD's over-temperature bit: pulled back by it, or refused at start (D34).
pub fn bit1_end(x: &Execution) -> bool {
    match x.guard.as_ref().map(|g| &g.end) {
        Some(EndReason::PulledBack { trigger, .. }) => trigger == crate::guard::BIT1_TRIGGER,
        Some(EndReason::StartFailed { reason }) => reason.starts_with(crate::guard::BIT1_TRIGGER),
        _ => false,
    }
}

/// Samples the boot SSD's `critical_warning` read-only until bit 1 reads clear or the bound passes. An unreadable
/// sample does not count as clear. A transport failure ends the wait as not cleared. The bound counts the larger of
/// the clock's elapsed time and the time slept, so a stalled clock cannot make the wait unbounded.
pub fn wait_bit1(t: &mut dyn Transport, clock: &dyn Clock, policy: &Bit1WaitPolicy) -> Bit1Wait {
    let started_s = clock.epoch_s();
    let mut slept_s = 0.0f64;
    let mut w = Bit1Wait {
        started_s,
        ended_s: started_s,
        cleared: false,
        samples: Vec::new(),
    };
    loop {
        let now = clock.epoch_s();
        let out = match t.run_script(BIT1_SAMPLE_SCRIPT) {
            Ok(o) if o.status == Some(0) => o,
            _ => {
                w.ended_s = clock.epoch_s();
                return w;
            }
        };
        let cw = crate::guard::parse_smart_log(&String::from_utf8_lossy(&out.stdout))
            .map(|s| s.critical_warning);
        w.samples.push((now, cw));
        if cw.is_some_and(|c| c & 0b10 == 0) {
            w.cleared = true;
            w.ended_s = clock.epoch_s();
            return w;
        }
        if (now - started_s).max(slept_s) >= policy.max_s {
            w.ended_s = clock.epoch_s();
            return w;
        }
        clock.sleep_s(policy.every_s);
        slept_s += policy.every_s;
    }
}

/// Runs `plans` in order, as a card window does, and stops after the first run with a [`stop_reason`]. `each` sees
/// every run's execution and record with its attempt (1, or 2 for the retry; the CLI writes its `--out` files there).
/// The caller validates every plan before calling, so a bad plan never leaves a set half run.
///
/// Operator decision, 1 November 2026 (D34), XO ruling: a run that ended on the boot SSD's over-temperature bit
/// ([`bit1_end`]: pulled back by it, or refused at start while it was set) does not stop the set at once. The set
/// waits read-only for the bit to clear ([`wait_bit1`], bounded by `policy`), then runs that item once more and goes
/// on; if the bit does not clear within the bound, or the retry ends on it again, the set stops as for any other
/// reason. Every other stop reason stops the set at once, unchanged.
///
/// nv-stx's ruling (1) as SEAM-19 owner, 6 November 2026 (SEAM-19 0.49 §3.27): the wait and the retry happen only
/// when every required guard source of that run's result reads `ok` ([`sources_not_ok`], the `guard-sources`
/// acceptance). The bit-1 trigger leaves `nvme-smart-log` `ok`, so a run with any required source not `ok`
/// (`stale-after-loop`, `unreadable`, absent) stops the set at once, with no wait and no retry, for both bit-1 ends.
pub fn run_set(
    plans: &[RunPlan],
    t: &mut dyn Transport,
    clock: &dyn Clock,
    read_local: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
    policy: &Bit1WaitPolicy,
    each: &mut dyn FnMut(&RunPlan, u32, &Execution, &RunRecord),
) -> Vec<SetRun> {
    let mut out = Vec::new();
    for plan in plans {
        let mut x = execute(plan, t, clock, read_local);
        let mut r = assemble(plan, &x);
        each(plan, 1, &x, &r);
        let mut stop = stop_reason(&x, &r);
        let mut bit1_waits = Vec::new();
        let mut retried = false;
        // SEAM-19 INV-DEP-68: (ruling (1), 0.49) a bit-1 end on a run whose required guard sources are not all `ok`
        // ran without some guard rule; it is never waited on or retried, and the set stops.
        let not_ok = x
            .guard
            .as_ref()
            .map(|g| sources_not_ok(&plan.guard, &g.sources))
            .unwrap_or_default();
        if bit1_end(&x) && !not_ok.is_empty() {
            stop = Some(format!(
                "{} (no bit-1 retry: required guard source(s) not ok: {})",
                stop.unwrap_or_default(),
                not_ok.join(", ")
            ));
        } else if bit1_end(&x) {
            let w = wait_bit1(t, clock, policy);
            let cleared = w.cleared;
            let waited = w.ended_s - w.started_s;
            bit1_waits.push(w);
            if cleared {
                retried = true;
                x = execute(plan, t, clock, read_local);
                r = assemble(plan, &x);
                each(plan, 2, &x, &r);
                stop = stop_reason(&x, &r).map(|s| {
                    if bit1_end(&x) {
                        format!("{s} (again after the bit-1 retry)")
                    } else {
                        s
                    }
                });
            } else {
                stop = Some(format!(
                    "{} (bit 1 did not clear within {:.0} s; waited {waited:.0} s)",
                    stop.unwrap_or_default(),
                    policy.max_s
                ));
            }
        }
        let stopped = stop.is_some();
        out.push(SetRun {
            run_id: plan.run_id.clone(),
            outcome: r.outcome,
            stop,
            bit1_waits,
            retried,
        });
        if stopped {
            break;
        }
    }
    out
}

/// The guard sources whose rules a run needs (D25's aborts, the D31-D34 drive rules and, on a card, D40's critical
/// rule, SEAM-19 INV-DEP-68): each must read `ok`. `cooling` and `cpufreq` may be `not-exposed`/`cannot-signal` on a
/// card that has none (fsp01's B3220).
pub const REQUIRED_GUARD_SOURCES: [&str; 6] = [
    "kernel-log",
    "nvme-smart-log",
    "pressure",
    "devlink",
    "units",
    "temperatures",
];

/// The `host` profile's required sources (SEAM-19 §3.28.3): the card set without `devlink`, which guards nothing on a
/// plain host.
pub const HOST_REQUIRED_GUARD_SOURCES: [&str; 4] =
    ["kernel-log", "nvme-smart-log", "pressure", "units"];

/// The required guard sources of a profile.
// SEAM-19 INV-DEP-59: the card set keeps devlink required; the host set is separate. INV-DEP-68 adds `temperatures`
// to the card set only (D40's critical rule is the card's).
pub fn required_guard_sources(profile: GuardProfile) -> &'static [&'static str] {
    match profile {
        GuardProfile::Card => &REQUIRED_GUARD_SOURCES,
        GuardProfile::Host => &HOST_REQUIRED_GUARD_SOURCES,
    }
}

/// The `guard-sources` probe: healthy only when every required source of the definition's profile reads `ok`. A
/// `host` definition with `smart_log_not_exposed_ok` also accepts [`SMART_LOG_NOT_EXPOSED`] for `nvme-smart-log`. The
/// profile comes from the driver's definition, never from the guard's report.
pub fn guard_sources_probe(
    def: &RunDefinition,
    sources: &std::collections::BTreeMap<String, String>,
) -> ProbeRecord {
    let missing = sources_not_ok(def, sources);
    probe(
        "guard-sources",
        missing.is_empty(),
        format!("required guard source(s) not ok: {}", missing.join(", ")),
    )
}

/// The required guard sources of the definition's profile that do not read `ok`, each as `<source>=<value>` (`absent`
/// when the result has none). A `host` definition with `smart_log_not_exposed_ok` also accepts
/// [`SMART_LOG_NOT_EXPOSED`] for `nvme-smart-log`. Empty when every required source is accepted. Shared by the
/// `guard-sources` probe and [`run_set`]'s bit-1 retry block (ruling (1), SEAM-19 0.49).
pub fn sources_not_ok(
    def: &RunDefinition,
    sources: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    let accepts = |s: &str, v: Option<&str>| {
        v == Some("ok")
            || (def.guard_profile == GuardProfile::Host
                && def.smart_log_not_exposed_ok
                && s == "nvme-smart-log"
                && v == Some(SMART_LOG_NOT_EXPOSED))
    };
    required_guard_sources(def.guard_profile)
        .iter()
        .filter(|s| !accepts(s, sources.get(**s).map(String::as_str)))
        .map(|s| format!("{s}={}", sources.get(*s).map_or("absent", String::as_str)))
        .collect()
}

/// The `units_stopped` values that count as confirmed stopped (nv-stx's L1, SEAM-19 0.49 §3.27): the stop command
/// succeeded, or a `systemctl show` read after it found the unit not loaded or inactive. Written here independently of
/// card-guard's own end turn, so a guard that still reported `Completed` with an unconfirmed stop is never a `Pass`.
pub const UNIT_STOP_CONFIRMED: [&str; 3] = ["stopped", "stopped:not-loaded", "stopped:inactive"];

/// The `guard-units-stopped` probe: healthy only when every stop unit in the guard's result is confirmed stopped
/// ([`UNIT_STOP_CONFIRMED`]); an empty map (no stop units) is healthy.
// SEAM-19 INV-DEP-68: (L1, 0.49) an unconfirmed stop unit leaves load the run created; the run is NoData, never Pass.
pub fn units_stopped_probe(units: &std::collections::BTreeMap<String, String>) -> ProbeRecord {
    let bad: Vec<String> = units
        .iter()
        .filter(|(_, v)| !UNIT_STOP_CONFIRMED.contains(&v.as_str()))
        .map(|(u, v)| format!("{u}={v}"))
        .collect();
    probe(
        "guard-units-stopped",
        bad.is_empty(),
        format!("stop unit(s) not confirmed stopped: {}", bad.join(", ")),
    )
}

/// The record's `dev_limitations`: the plan's, plus `clock-set-from-host` when the record states a card clock, which
/// [`assemble`] writes as `set-from-host` (WP-D3-01 task 6: the validator refuses that clock without its label).
fn dev_limitations(plan: &RunPlan, x: &Execution) -> Vec<String> {
    let mut d = plan.dev_limitations.clone();
    if x.card_offset_s.is_some() && !d.iter().any(|l| l == "clock-set-from-host") {
        d.push("clock-set-from-host".to_owned());
    }
    d
}

/// The record's target: the plan's profile, with the node, mode and epoch replaced by what the pin observed
/// (TargetProfile records observed values only; WP-D0-03 task 1). Without a pin the plan's profile is kept, as before.
fn observed_target(plan: &RunPlan, x: &Execution) -> Option<TargetProfile> {
    let Some(o) = &x.observed else {
        return plan.target.clone();
    };
    let mut t = plan.target.clone().unwrap_or_default();
    t.node_id = o.node_id.clone();
    t.mode = o.mode.clone();
    t.mode_epoch = o.mode_epoch;
    Some(t)
}

/// The plan's `dev_limitations` plus any its observed target makes mandatory (WP-D4-02 task 4,
/// `evidence::required_dev_limitations`), in plan order, each once.
fn with_required_limitations(plan: &[String], target: Option<&TargetProfile>) -> Vec<String> {
    let mut v = plan.to_vec();
    for d in crate::evidence::required_dev_limitations(target) {
        if !v.iter().any(|x| x == d) {
            v.push(d.to_owned());
        }
    }
    v
}

/// SEAM-01 §3.20 outcome for an execution (WP-M0-03 part C plan, table C.2). The record still has
/// `secrets_removed = false`: only `publish` sets it, after its scan.
pub fn assemble(plan: &RunPlan, x: &Execution) -> RunRecord {
    let stdout = x
        .files
        .iter()
        .find(|(n, _)| n == "workload.stdout")
        .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let exit = match x.guard.as_ref().map(|g| &g.end) {
        Some(EndReason::Completed { exit_code }) => *exit_code,
        _ => None,
    };
    let completed = matches!(
        x.guard.as_ref().map(|g| &g.end),
        Some(EndReason::Completed { .. })
    );
    let assertions: Vec<AssertionRecord> = if x.workload_started {
        plan.assertions
            .iter()
            .map(|a| match a {
                AssertionSpec::Refused {
                    id,
                    paired_positive,
                    pairing,
                    expected_guard,
                    falsified_by,
                } => {
                    let observed = if completed {
                        observed_guard(&stdout, id)
                    } else {
                        None
                    };
                    AssertionRecord {
                        id: id.clone(),
                        polarity: Polarity::Negative,
                        pairing: Some(*pairing),
                        paired_positive: Some(paired_positive.clone()),
                        expected_guard: Some(expected_guard.clone()),
                        passed: observed.as_deref() == Some(expected_guard.as_str()),
                        observed_guard: observed,
                        falsified_by: Some(*falsified_by),
                    }
                }
                AssertionSpec::ExitCode { .. } | AssertionSpec::StdoutContains { .. } => {
                    AssertionRecord {
                        id: a.id().to_owned(),
                        polarity: Polarity::Positive,
                        pairing: None,
                        paired_positive: None,
                        expected_guard: None,
                        observed_guard: None,
                        falsified_by: None,
                        passed: completed
                            && match a {
                                AssertionSpec::ExitCode { equals, .. } => exit == Some(*equals),
                                AssertionSpec::StdoutContains { text, .. } => {
                                    stdout.contains(text.as_str())
                                }
                                AssertionSpec::Refused { .. } => false,
                            },
                    }
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut post = x.post.clone();
    // SEAM-01 INV-WS-24: the workload's own harness-health report joins the post probes, so an unhealthy harness is
    // NoData; only a completed workload reports (a stopped or lost run is classified by its end reason below)
    if completed {
        post.extend(plan.workload_health.iter().map(|h| h.check(&stdout)));
        // Fail closed (retro gate of #137/#158/#175): a run whose guard could not read a required source ran without
        // that source's rules, so it is never a Pass; NoData at best.
        if let Some(g) = &x.guard {
            post.push(guard_sources_probe(&plan.guard, &g.sources));
            post.push(units_stopped_probe(&g.units_stopped));
        }
    }
    let mut harness_failure = None;
    let outcome = if let Some(e) = &x.transport_error {
        harness_failure = Some(e.clone());
        Outcome::HarnessFailure
    } else if !healthy(&x.pre) {
        Outcome::NoData
    } else {
        match x.guard.as_ref().map(|g| &g.end) {
            None => {
                post.push(probe(
                    "card-guard",
                    false,
                    "no result line (stream ended)".into(),
                ));
                harness_failure =
                    Some("card-guard stream ended without a result (SSH lost)".into());
                Outcome::HarnessFailure
            }
            Some(EndReason::Completed { .. }) => {
                // SEAM-01 INV-WS-26: (§3.20) a negative refused by another guard, or with no report at all, cannot
                // prove its guard (NoData); one that was ACCEPTED is a failed assertion like any other (WP-D0-03).
                let unproven = assertions.iter().any(|a| {
                    a.polarity == Polarity::Negative
                        && a.observed_guard != a.expected_guard
                        && a.observed_guard.as_deref() != Some(OBSERVED_ACCEPTED)
                });
                if !healthy(&post) || unproven {
                    Outcome::NoData
                } else if assertions.iter().all(|a| a.passed) && !assertions.is_empty() {
                    Outcome::Pass
                } else {
                    Outcome::ProductFailure
                }
            }
            Some(end @ (EndReason::HeartbeatLost {} | EndReason::StartFailed { .. })) => {
                let why = format!("{end:?}");
                post.push(probe("card-guard", false, why.clone()));
                harness_failure = Some(format!("card-guard: {why}"));
                Outcome::HarnessFailure
            }
            Some(end) => {
                // PulledBack, Aborted, MaxDuration: NoData through the guard probe (SEAM-01 §3.20 `labels` row).
                post.push(probe("card-guard", false, format!("{end:?}")));
                Outcome::NoData
            }
        }
    };
    // Qualification runs with a deliberate SSH cut are harness tests, never product evidence: always HarnessFailure,
    // with the cut as an explicit unhealthy post-run probe (the NoData reason) and the cause recorded.
    let outcome = match (plan.cut_stream_after_s, &x.transport_error) {
        (Some(after), None) => {
            post.push(probe(
                "qualification-cut",
                false,
                format!("driver SSH client cut after {after} s (M0 F08)"),
            ));
            harness_failure = Some(format!(
                "qualification: driver SSH client cut after {after} s (M0 F08)"
            ));
            Outcome::HarnessFailure
        }
        _ => outcome,
    };
    // SEAM-19 INV-DEP-67: every unit the plan listed has a window in the guard's result, and each delta is the one its
    // readings give. A missing or inconsistent window is a guard defect, so the run is a harness failure, never a
    // measurement.
    let ip_accounting = x
        .guard
        .as_ref()
        .map(|g| g.ip_accounting.clone())
        .unwrap_or_default();
    let ip_errors: Vec<String> = if x.guard.is_some() {
        plan.guard
            .ip_accounting_units
            .iter()
            .filter(|u| !ip_accounting.contains_key(*u))
            .map(|u| format!("ip_accounting {u}: no window in the guard result"))
            .chain(
                ip_accounting
                    .iter()
                    .filter(|(u, _)| !plan.guard.ip_accounting_units.contains(u))
                    .map(|(u, _)| format!("ip_accounting {u}: not listed in the definition")),
            )
            .chain(
                ip_accounting
                    .iter()
                    .flat_map(|(u, w)| crate::guard::ip_window_errors(u, w)),
            )
            .collect()
    } else {
        Vec::new()
    };
    let outcome = if ip_errors.is_empty() {
        outcome
    } else {
        let why = ip_errors.join("; ");
        post.push(probe("ip-accounting", false, why.clone()));
        harness_failure.get_or_insert(format!("card-guard: {why}"));
        Outcome::HarnessFailure
    };
    RunRecord {
        schema: RUN_RECORD.to_owned(),
        run_id: plan.run_id.clone(),
        ct_ids: plan.ct_ids.clone(),
        purpose: plan.purpose,
        qualifies: plan.qualifies.clone(),
        level: plan.level,
        outcome,
        source_revision: plan.source_revision.clone(),
        artifacts: x.artifacts.clone(),
        target: observed_target(plan, x),
        dev_limitations: with_required_limitations(
            &dev_limitations(plan, x),
            observed_target(plan, x).as_ref(),
        ),
        labels: x
            .guard
            .as_ref()
            .map(|g| g.labels.clone())
            .unwrap_or_default(),
        topology: plan.topology.clone(),
        health_pre: x.pre.clone(),
        health_post: post,
        // WP-D0-03 task 1: the pinned fixture identities and seeds (MVP §18 L1289)
        fixtures: plan
            .pin
            .as_ref()
            .map(|p| p.fixtures.clone())
            .unwrap_or_default(),
        fault_injection: None,
        assertions,
        raw_results: x.build_records.clone(),
        secrets_removed: false,
        driver_clock: Timestamps {
            started_utc: rfc3339(x.started_s),
            ended_utc: rfc3339(x.ended_s.max(x.started_s)),
        },
        card_clock: x.card_offset_s.map(|o| CardClock {
            offset_s: o,
            sync: "set-from-host".into(),
        }),
        harness_failure,
        ip_accounting: if ip_errors.is_empty() {
            ip_accounting
        } else {
            std::collections::BTreeMap::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WP-D4-02 task 4: `assemble` adds the labels the observed target makes mandatory, once each, after the plan's.
    #[test]
    fn assemble_adds_the_labels_the_target_implies() {
        let t = TargetProfile {
            mode: Some("development".into()),
            doca: Some("3.5.0098".into()),
            ..TargetProfile::default()
        };
        let plan = vec!["single-card".to_owned(), "development-mode".to_owned()];
        assert_eq!(
            with_required_limitations(&plan, Some(&t)),
            ["single-card", "development-mode", "doca-3.5.0098-dev-only"]
        );
        assert_eq!(with_required_limitations(&plan, None), plan);
    }
    use crate::evidence::validate;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    // XO-raised HIGH on #1567: the runner's clock-offset probe judged only the midpoint, so a 4 s round trip with the
    // card 3.5 s off t0 read Healthy. Both ends must be within the bound; a round trip over it is NoData.
    #[test]
    fn the_clock_verdict_checks_both_ends_and_refuses_a_long_round_trip() {
        let b = CLOCK_BOUND_S;
        let unreachable = |r: &ProbeResult| matches!(r, ProbeResult::Unreachable { .. });
        let unhealthy = |r: &ProbeResult| matches!(r, ProbeResult::Unhealthy { .. });
        assert!(unreachable(&clock_verdict(1003.5, 1000.0, 1004.0, b)));
        assert!(unreachable(&clock_verdict(1001.0, 1001.0, 1000.0, b)));
        assert!(!matches!(
            clock_verdict(1005.5, 1000.0, 1004.0, b),
            ProbeResult::Healthy {}
        ));
        assert!(unhealthy(&clock_verdict(1002.4, 1000.0, 1001.5, b)));
        assert!(unhealthy(&clock_verdict(f64::NAN, 1000.0, 1000.1, b)));
        assert!(matches!(
            clock_verdict(1001.0, 1000.0, 1001.5, b),
            ProbeResult::Healthy {}
        ));
        assert!(matches!(
            clock_verdict(1000.0, 1000.0, 1000.0, b),
            ProbeResult::Healthy {}
        ));
    }

    pub(crate) fn plan() -> RunPlan {
        serde_json::from_value(serde_json::json!({
            "schema": RUN_PLAN, "run_id": "m0-ws-version-1", "ct_ids": ["CT-WS-09"], "level": "real-card",
            "dev_limitations": ["single-card", "doca-3.5.0098-dev-only"],
            "topology": [{"card": "fsp01-bf3", "role": "combined"}],
            "source_revision": "ec61958444a706acdff8439b87792cfbe792bdf3",
            "artifacts": [{"local": "/x/card-guard", "name": "card-guard"}, {"local": "/x/nv-stx-agent", "name": "nv-stx-agent"}],
            "scratch_dir": "/home/ubuntu/nv-stx-run-m0-ws-version-1",
            "guard": {"schema": crate::guard::RUN_DEFINITION, "run_id": "m0-ws-version-1",
                      "workload": ["./nv-stx-agent", "--version"], "out_dir": "unused", "max_duration_s": 60,
                      "mem_floor_kib": 1048576, "root_free_floor_pct": 10.0, "on_throttle": "label",
                      "heartbeat_timeout_s": 2, "grace_s": 0, "thermal_margin_c": 2.0,
                      "thermal_required": crate::guard::default_thermal_required()},
            "assertions": [{"kind": "exit-code", "id": "a-exit", "equals": 0},
                           {"kind": "stdout-contains", "id": "a-version", "text": "nv-stx-agent"}],
            "heartbeat_every_s": 0.05
        }))
        .unwrap()
    }

    /// A stream whose stdout ends only when the driver cuts its own client (or never yields anything else), with an
    /// optional result line first.
    struct Hung {
        cuts: Arc<Mutex<u32>>,
        line: Option<String>,
    }
    impl Transport for Hung {
        fn run_script(&mut self, _: &str) -> std::io::Result<ScriptOutput> {
            Err(std::io::Error::other("not used"))
        }
        fn stream(&mut self, _: &str) -> std::io::Result<Session> {
            use std::io::Write as _;
            let (r, mut w) = std::io::pipe()?;
            if let Some(l) = &self.line {
                w.write_all(format!("{l}\n").as_bytes())?;
            }
            let cuts = self.cuts.clone();
            let w = Mutex::new(Some(w));
            Ok(Session {
                stdin: Box::new(std::io::sink()),
                stdout: Box::new(std::io::BufReader::new(r)),
                wait: Box::new(|| Some(0)),
                cut: Box::new(move || {
                    *cuts.lock().unwrap() += 1;
                    drop(w.lock().unwrap().take());
                }),
            })
        }
    }

    /// #703 review MED (check-gaps 39): the runner's plan check refuses a card plan without the D40 classes, or with
    /// one of the card's classes dropped, before anything reaches the card; the fsp01 plan passes.
    #[test]
    fn ct_dep_88_a_card_plan_names_its_thermal_classes() {
        assert!(
            validate_plan(&plan(), Target::OffCardDryRun).is_ok(),
            "PRESERVE"
        );
        let mut p = plan();
        p.guard.thermal_required.clear();
        let e = validate_plan(&p, Target::OffCardDryRun).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.starts_with("guard.thermal_required missing")),
            "DENY: {e:?}"
        );
        let mut p = plan();
        p.guard
            .thermal_required
            .retain(|q| q.sensor != "mlx5:*:asic");
        let e = validate_plan(&p, Target::OffCardDryRun).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("`mlx5:*:asic`")),
            "DENY: the ASIC class dropped: {e:?}"
        );
    }

    /// #703 review HIGH (H3): a guarded stream that never yields a result is cut at the runner's outer limit and
    /// ends with no result (the lost-stream NO DATA path), never waiting forever; a stream that yields its result in
    /// time is never cut. The limit covers max duration + grace + slack + a per-stop-unit allowance.
    #[test]
    fn ct_dep_88_the_runner_cuts_a_guard_stream_at_its_outer_limit() {
        let p = plan();
        let cuts = Arc::new(Mutex::new(0));
        let mut t = Hung {
            cuts: cuts.clone(),
            line: None,
        };
        let t0 = std::time::Instant::now();
        let r = run_guarded_with(&p, &mut t, "/s", Duration::from_millis(800));
        assert!(r.is_none(), "DENY: no result: {r:?}");
        assert_eq!(*cuts.lock().unwrap(), 1);
        assert!(
            t0.elapsed() >= Duration::from_millis(800) && t0.elapsed() < Duration::from_secs(3),
            "{:?}",
            t0.elapsed()
        );
        let cuts = Arc::new(Mutex::new(0));
        let mut t = Hung {
            cuts: cuts.clone(),
            line: Some(guard_line(r#"{"kind":"Completed","exit_code":0}"#, &[])),
        };
        let r = run_guarded_with(&p, &mut t, "/s", Duration::from_millis(800));
        assert!(r.is_some(), "PRESERVE: the result arrives");
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(
            *cuts.lock().unwrap(),
            0,
            "PRESERVE: never cut after its end"
        );
        let mut q = plan();
        q.guard.max_duration_s = 100;
        q.guard.grace_s = 7;
        q.guard.stop_units = vec!["nv-stx-a.service".into(), "nv-stx-b.service".into()];
        assert_eq!(
            guard_outer(&q),
            Duration::from_secs(100 + 7 + RUNNER_OUTER_SLACK_S + 2 * RUNNER_STOP_UNIT_S)
        );
    }

    /// D40 (operator decision, 5 November 2026; SEAM-19 INV-DEP-68): a card plan without its critical-temperature
    /// margin, or with a negative one, is refused before anything reaches the card; the watch's source is required.
    #[test]
    fn ct_dep_88_a_card_plan_names_its_thermal_margin() {
        assert!(
            validate_plan(&plan(), Target::OffCardDryRun).is_ok(),
            "PRESERVE"
        );
        let mut p = plan();
        p.guard.thermal_margin_c = None;
        let e = validate_plan(&p, Target::OffCardDryRun).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("thermal_margin_c")),
            "DENY: {e:?}"
        );
        p.guard.thermal_margin_c = Some(-5.0);
        assert!(
            validate_plan(&p, Target::OffCardDryRun).is_err(),
            "DENY: negative"
        );
        // The live watch is a required card source; the host profile's list is unchanged.
        assert!(REQUIRED_GUARD_SOURCES.contains(&"temperatures"));
        assert!(!HOST_REQUIRED_GUARD_SOURCES.contains(&"temperatures"));
        // Behaviour, from literal source maps (not from the constant): a card guard that read the five pre-D40
        // sources but not `temperatures` is unhealthy; with it, healthy; a host guard needs no temperatures.
        let five: std::collections::BTreeMap<String, String> = [
            "kernel-log",
            "nvme-smart-log",
            "pressure",
            "devlink",
            "units",
        ]
        .iter()
        .map(|s| ((*s).to_owned(), "ok".to_owned()))
        .collect();
        let healthy = |d: &RunDefinition, s: &std::collections::BTreeMap<String, String>| {
            matches!(guard_sources_probe(d, s).result, ProbeResult::Healthy {})
        };
        let card = plan().guard;
        assert!(
            !healthy(&card, &five),
            "DENY: a card run without the critical watch"
        );
        let mut six = five.clone();
        six.insert("temperatures".into(), "ok".into());
        assert!(healthy(&card, &six), "PRESERVE: with it");
        six.insert("temperatures".into(), "not-exposed".into());
        assert!(
            !healthy(&card, &six),
            "DENY: not-exposed is not ok on a card"
        );
        let mut host = plan().guard;
        host.guard_profile = GuardProfile::Host;
        let mut h = five.clone();
        h.remove("devlink");
        assert!(
            healthy(&host, &h),
            "PRESERVE: the host set has no temperatures"
        );
    }

    fn healthy_probes() -> Vec<u8> {
        br#"[{"name":"boot-nvme-present","result":{"status":"Healthy"}}]"#.to_vec()
    }

    fn guard_line(end: &str, labels: &[&str]) -> String {
        format!(
            r#"{{"schema":"nv-stx.m0.card-guard.result.v1","run_id":"m0-ws-version-1","end":{end},"labels":{},"duration_s":1.0,"sources":{SOURCES_OK},"survivors":[],"units_stopped":{{}},"memory_locked":true,"privileged_sampler_exited":true,"fixture_root":null,"last_samples":[]}}"#,
            serde_json::to_string(labels).unwrap()
        )
    }

    /// SEAM-01 INV-WS-54, SEAM-19 INV-DEP-59/-60 (D35 phase 1): the generic-host transport runs only generic-level,
    /// host-profile plans with provenance, and the observed bed facts fill `write_cache` and must match the plan.
    #[test]
    fn generic_host_transport_runs_generic_plans_only_and_observes_its_facts() {
        let has = |r: &Result<(), Vec<String>>, s: &str| {
            r.as_ref()
                .err()
                .is_some_and(|e| e.iter().any(|m| m.contains(s)))
        };
        let generic = || {
            let mut g = plan();
            g.level = Level::GenericHost;
            g.guard.guard_profile = GuardProfile::Host;
            g.guard.guard_device = Some("/dev/nvme1n1".into());
            g.target = Some(
                serde_json::from_value(serde_json::json!({"host_class": "generic-aarch64-nvme",
                    "instance_type": "i8g.2xlarge", "virtualization": "virtual"}))
                .unwrap(),
            );
            g
        };
        // PRESERVE: a generic plan passes the pairing rules on the generic-host transport
        let r = validate_plan(&generic(), Target::GenericHost);
        for bad in [
            "on the generic-host transport",
            "on the card transport",
            "guard_profile",
        ] {
            assert!(!has(&r, bad), "{bad}: {r:?}");
        }
        // ... and needs build provenance there, exactly as on the card (the dry run may omit it)
        assert!(has(&r, "needs build provenance"), "{r:?}");
        assert!(!has(
            &validate_plan(&generic(), Target::OffCardDryRun),
            "needs build provenance"
        ));
        // DENY: the generic plan on the card transport
        assert!(has(
            &validate_plan(&generic(), Target::Card),
            "generic-host-level plan on the card transport"
        ));
        // DENY: a card plan (card level, card profile) on the generic-host transport
        let r = validate_plan(&plan(), Target::GenericHost);
        assert!(
            has(
                &r,
                "on the generic-host transport (it runs generic-host levels only)"
            ),
            "{r:?}"
        );
        assert!(
            has(&r, "guard_profile `card` on the generic-host transport"),
            "{r:?}"
        );

        // observed facts: PRESERVE fills write_cache from the bed
        let facts = ObservedHostFacts {
            write_cache: "enabled".into(),
            instance_type: Some("i8g.2xlarge".into()),
            virtualization: "virtual".into(),
        };
        let mut g = generic();
        apply_observed_host_facts(&mut g, &facts).unwrap();
        assert_eq!(
            g.target.as_ref().unwrap().write_cache.as_deref(),
            Some("enabled")
        );
        // DENY: an authored write_cache, an unregistered value, another instance type, unknown virtualization
        let refused = |f: ObservedHostFacts, author: bool| {
            let mut g = generic();
            if author {
                g.target.as_mut().unwrap().write_cache = Some("disabled".into());
            }
            apply_observed_host_facts(&mut g, &f).is_err()
        };
        assert!(refused(facts.clone(), true), "authored write_cache");
        assert!(refused(
            ObservedHostFacts {
                write_cache: "write back".into(),
                ..facts.clone()
            },
            false
        ));
        assert!(refused(
            ObservedHostFacts {
                instance_type: Some("i4i.2xlarge".into()),
                ..facts.clone()
            },
            false
        ));
        assert!(refused(
            ObservedHostFacts {
                instance_type: None,
                ..facts.clone()
            },
            false
        ));
        assert!(refused(
            ObservedHostFacts {
                virtualization: "unknown".into(),
                ..facts.clone()
            },
            false
        ));
        let mut no_target = generic();
        no_target.target = None;
        assert!(apply_observed_host_facts(&mut no_target, &facts).is_err());
    }

    /// The generic-host transport's target, for `execute` (no command is ever answered).
    struct HostOnly;

    impl Transport for HostOnly {
        fn target(&self) -> Target {
            Target::GenericHost
        }
        fn run_script(&mut self, _: &str) -> std::io::Result<ScriptOutput> {
            Err(std::io::Error::other("no bed in a unit test"))
        }
        fn stream(&mut self, _: &str) -> std::io::Result<Session> {
            Err(std::io::Error::other("no bed in a unit test"))
        }
    }

    /// SEAM-19 INV-DEP-60 (D35 phase 1): the models the driver fills from the mapping after `validate_plan` reach the
    /// run; `execute` re-checks every other rule, so a plan it would refuse is still refused before any command.
    #[test]
    fn execute_accepts_mapping_filled_models_and_still_refuses_a_bad_plan() {
        let mut g = with_provenance(b"bin", REV);
        g.level = Level::GenericHost;
        g.guard.guard_profile = GuardProfile::Host;
        g.guard.guard_device = Some("/dev/nvme1n1".into());
        g.target = Some(TargetProfile {
            host_class: Some("generic-aarch64-nvme".into()),
            instance_type: Some("i8g.2xlarge".into()),
            virtualization: Some("virtual".into()),
            ..TargetProfile::default()
        });
        assert_eq!(validate_plan(&g, Target::GenericHost), Ok(()));
        apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
        let no_file =
            |_: &str| -> std::io::Result<Vec<u8>> { Err(std::io::Error::other("no file")) };
        // PRESERVE: validation passes, and the run goes on to read its first artifact (the injected failure)
        let x = execute(&g, &mut HostOnly, &SystemClock, &no_file);
        let err = x.transport_error.unwrap_or_default();
        assert!(err.starts_with("read "), "{err}");
        // DENY: the same filled plan with a card level is still refused as a plan, before any read
        let mut bad = g.clone();
        bad.level = Level::RealCard;
        let err = execute(&bad, &mut HostOnly, &SystemClock, &no_file)
            .transport_error
            .unwrap_or_default();
        assert!(err.starts_with("plan: "), "{err}");
        assert!(err.contains("generic-host levels only"), "{err}");
    }

    /// SEAM-19 INV-DEP-59/-60: the guard profile pairs with the run level, and a plan never authors the instance-store
    /// models (the driver fills them from the EC2 mapping, for `host` plans only).
    #[test]
    fn guard_profile_pairs_with_the_level_and_models_come_from_the_mapping() {
        let base = plan();
        assert_eq!(base.level, Level::RealCard);
        // PRESERVE: a card-level plan with the default card profile validates.
        assert!(validate_plan(&base, Target::OffCardDryRun).is_ok());
        // DENY: host profile on a card-level run.
        let mut p = plan();
        p.guard.guard_profile = GuardProfile::Host;
        p.guard.guard_device = Some("/dev/nvme1n1".into());
        assert!(validate_plan(&p, Target::OffCardDryRun).is_err());
        // DENY: card profile on a generic-host run; PRESERVE: host profile on it.
        let mut g = plan();
        g.level = Level::GenericHost;
        let e = validate_plan(&g, Target::OffCardDryRun).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains("guard_profile `card` on a generic-host")),
            "{e:?}"
        );
        g.guard.guard_profile = GuardProfile::Host;
        g.guard.guard_device = Some("/dev/nvme1n1".into());
        let pairing = |r: Result<(), Vec<String>>| {
            r.err()
                .unwrap_or_default()
                .into_iter()
                .filter(|m| m.contains("guard_profile") || m.contains("instance_store_models"))
                .collect::<Vec<_>>()
        };
        assert!(pairing(validate_plan(&g, Target::OffCardDryRun)).is_empty());
        // DENY: the card transport never runs a host-profile plan, even one labelled generic-host.
        let e = validate_plan(&g, Target::Card).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("host` on the card transport")),
            "{e:?}"
        );
        // DENY: an authored instance-store list.
        let mut a = g.clone();
        a.guard.instance_store_models = vec!["X".into()];
        assert!(!pairing(validate_plan(&a, Target::OffCardDryRun)).is_empty());
        // The fill applies to host plans only.
        apply_instance_store_models(&mut g, vec!["M".into()]);
        assert_eq!(g.guard.instance_store_models, vec!["M".to_owned()]);
        let mut c = plan();
        apply_instance_store_models(&mut c, vec!["M".into()]);
        assert!(c.guard.instance_store_models.is_empty());
    }

    /// The five required guard sources, all readable (fsp01's state in windows 4 and 5).
    const SOURCES_OK: &str = r#"{"kernel-log":"ok","nvme-smart-log":"ok","pressure":"ok","devlink":"ok","units":"ok","cpufreq":"not-exposed","cooling":"cannot-signal","temperatures":"ok"}"#;

    #[test]
    fn a_completed_run_without_a_required_guard_source_is_never_a_pass() {
        // PRESERVE: every required source readable → the run can Pass (the healthy fake).
        let mut f = fake(DONE);
        let x = execute(&plan(), &mut f, &FixedClock, &|_| {
            Ok(b"\x7fELF-binary".to_vec())
        });
        assert_eq!(assemble(&plan(), &x).outcome, Outcome::Pass);
        // DENY: each required source unreadable (or absent) → NoData through the guard-sources probe, never Pass.
        for missing in REQUIRED_GUARD_SOURCES {
            for value in [Some("unreadable"), None] {
                let mut s: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_str(SOURCES_OK).unwrap();
                match value {
                    Some(v) => {
                        s.insert(missing.into(), v.into());
                    }
                    None => {
                        s.remove(missing);
                    }
                }
                let mut f = fake(DONE);
                f.guard_lines = vec![
                    "card-guard: starting".into(),
                    guard_line(DONE, &[])
                        .replace(SOURCES_OK, &serde_json::Value::Object(s).to_string()),
                ];
                let x = execute(&plan(), &mut f, &FixedClock, &|_| {
                    Ok(b"\x7fELF-binary".to_vec())
                });
                let r = assemble(&plan(), &x);
                assert_eq!(r.outcome, Outcome::NoData, "{missing}={value:?}");
                let why = r
                    .health_post
                    .iter()
                    .find(|p| p.name == "guard-sources")
                    .map(|p| format!("{:?}", p.result))
                    .unwrap_or_default();
                assert!(why.contains(missing), "{missing}: {why}");
            }
        }
        // Sources a card may not expose do not block a Pass.
        let only = SOURCES_OK.replace(r#""cooling":"cannot-signal""#, r#""cooling":"not-exposed""#);
        let mut f = fake(DONE);
        f.guard_lines = vec![
            "card-guard: starting".into(),
            guard_line(DONE, &[]).replace(SOURCES_OK, &only),
        ];
        let x = execute(&plan(), &mut f, &FixedClock, &|_| {
            Ok(b"\x7fELF-binary".to_vec())
        });
        assert_eq!(assemble(&plan(), &x).outcome, Outcome::Pass);
    }

    /// SEAM-19 INV-DEP-67, SEAM-01 0.65: the guard's IP windows reach the run record when every listed unit has one
    /// whose delta its readings give; a missing, unlisted or forged window is a harness failure and is not recorded.
    #[test]
    fn ip_accounting_windows_reach_the_record_only_when_complete_and_consistent() {
        let read = |inv: &str, n: u64| {
            format!(
                r#"{{"status":"read","invocation_id":"{inv}","counters":{{"egress_packets":{n},"ingress_packets":{n},"egress_bytes":{n},"ingress_bytes":{n}}}}}"#
            )
        };
        let window = |delta: &str| {
            format!(
                r#"{{"start":{},"end":{},"delta":{delta}}}"#,
                read("i1", 3),
                read("i1", 5)
            )
        };
        let good = r#"{"status":"measured","counters":{"egress_packets":2,"ingress_packets":2,"egress_bytes":2,"ingress_bytes":2}}"#;
        let forged = r#"{"status":"measured","counters":{"egress_packets":0,"ingress_packets":0,"egress_bytes":0,"ingress_bytes":0}}"#;
        let mut p = plan();
        p.guard.ip_accounting_units = vec!["nvstx.slice".into()];
        let run_with = |ip: Option<String>| {
            let mut f = fake(DONE);
            let line = guard_line(DONE, &[]);
            let line = match &ip {
                Some(ip) => line.replace(
                    r#""last_samples":[]}"#,
                    &format!(r#""last_samples":[],"ip_accounting":{ip}}}"#),
                ),
                None => line,
            };
            f.guard_lines = vec!["card-guard: starting".into(), line];
            let x = execute(&p, &mut f, &FixedClock, &|_| Ok(b"\x7fELF-binary".to_vec()));
            assemble(&p, &x)
        };
        // PRESERVE: a consistent window for the listed unit passes and is in the record, which validates.
        let mut r = run_with(Some(format!(r#"{{"nvstx.slice":{}}}"#, window(good))));
        assert_eq!(r.outcome, Outcome::Pass, "{r:?}");
        r.secrets_removed = true; // as publish leaves it
        assert!(validate(&r).is_valid(), "{:?}", validate(&r));
        assert!(matches!(
            r.ip_accounting["nvstx.slice"].delta,
            crate::guard::IpDelta::Measured { .. }
        ));
        // DENY: no window, an unlisted unit, a forged delta.
        for ip in [
            None,
            Some(format!(
                r#"{{"nvstx.slice":{},"kubelet.service":{}}}"#,
                window(good),
                window(good)
            )),
            Some(format!(r#"{{"nvstx.slice":{}}}"#, window(forged))),
        ] {
            let r = run_with(ip.clone());
            assert_eq!(r.outcome, Outcome::HarnessFailure, "{ip:?}: {r:?}");
            assert!(r.ip_accounting.is_empty(), "{ip:?}");
            assert!(
                r.health_post.iter().any(|h| h.name == "ip-accounting"),
                "{ip:?}"
            );
        }
        // PRESERVE: a guard that aborted before the workload answers with `not-run` windows (card-guard's `finish`),
        // and the run keeps the abort's NoData; the IP check never turns it into a harness failure.
        let not_run = r#"{"status":"unavailable","reason":"not-run"}"#;
        let aborted = r#"{"kind":"Aborted","trigger":"nvme0-missing","source":"sysfs"}"#;
        let mut f = fake(aborted);
        f.guard_lines = vec![
            "card-guard: starting".into(),
            guard_line(aborted, &[]).replace(
                r#""last_samples":[]}"#,
                &format!(
                    r#""last_samples":[],"ip_accounting":{{"nvstx.slice":{{"start":{not_run},"end":{not_run},"delta":{{"status":"unavailable","reason":"start:not-run"}}}}}}}}"#
                ),
            ),
        ];
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(b"\x7fELF-binary".to_vec()));
        let r = assemble(&p, &x);
        assert_eq!(r.outcome, Outcome::NoData, "{r:?}");
        assert!(!r.health_post.iter().any(|h| h.name == "ip-accounting"));
        // A recorded window is re-derived by the validator too: a forged one in a record is refused.
        let mut r = run_with(Some(format!(r#"{{"nvstx.slice":{}}}"#, window(good))));
        r.ip_accounting.get_mut("nvstx.slice").unwrap().delta =
            serde_json::from_str(forged).unwrap();
        r.secrets_removed = true;
        let v = validate(&r);
        assert!(
            v.errors.len() == 1 && v.errors[0].starts_with("ip_accounting nvstx.slice"),
            "{v:?}"
        );
        // A plan that lists no unit gets no field: the earlier record shape, byte for byte.
        let x = execute(&plan(), &mut fake(DONE), &FixedClock, &|_| {
            Ok(b"\x7fELF-binary".to_vec())
        });
        let r = assemble(&plan(), &x);
        assert!(!serde_json::to_string(&r).unwrap().contains("ip_accounting"));
    }

    /// Scripted card: answers by matching the script text; records every script it was sent.
    #[derive(Clone, Default)]
    struct Fake {
        log: Arc<Mutex<Vec<String>>>,
        /// Declare the card target (`Transport::target`'s default) instead of an off-card dry run.
        card: bool,
        reachable: bool,
        card_probe: Vec<u8>,
        guard_lines: Vec<String>,
        stdout_file: String,
        corrupt_copy: bool,
        heartbeats: Arc<Mutex<usize>>,
        cuts: Arc<Mutex<usize>>,
        /// Simulated card: the guard keeps running (and owns the scratch directory) until this instant after its
        /// stream was opened, as a real guard does until its heartbeat timeout after an SSH loss.
        guard_alive_for: Option<Duration>,
        guard_alive_until: Arc<Mutex<Option<std::time::Instant>>>,
        touched_live_guard: Arc<Mutex<usize>>,
        /// What the card reports for an on-card copy of a staged artifact (`cp -- <staged> …; sha256sum`).
        staged_digest: Option<String>,
        /// `critical_warning` answers to the bit-1 wait's samples, in order (0 once empty).
        bit1: Arc<Mutex<std::collections::VecDeque<u64>>>,
        /// WP-D0-03: answers for scripts starting with a prefix (`# nvstx-pin observe`, `# nvstx-probe <name>`), in
        /// order; the last answer repeats.
        scripted: Scripted,
    }

    /// Prefix → queued answers (see [`Fake::scripted`]).
    type Scripted = Arc<Mutex<Vec<(String, VecDeque<ScriptOutput>)>>>;

    /// A script answer for [`Fake::scripted`].
    fn answer(status: i32, stdout: &str, stderr: &str) -> ScriptOutput {
        ScriptOutput {
            status: Some(status),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    impl Transport for Fake {
        fn target(&self) -> Target {
            if self.card {
                Target::Card
            } else {
                Target::OffCardDryRun
            }
        }
        fn run_script(&mut self, s: &str) -> std::io::Result<ScriptOutput> {
            self.log.lock().unwrap().push(s.to_owned());
            if let Some(until) = *self.guard_alive_until.lock().unwrap()
                && std::time::Instant::now() < until
                && s.contains("/home/ubuntu/")
            {
                // A probe, fetch or `rm -rf` of the scratch directory while the guard still runs in it.
                *self.touched_live_guard.lock().unwrap() += 1;
            }
            let ok = |out: Vec<u8>| {
                Ok(ScriptOutput {
                    status: Some(0),
                    stdout: out,
                    stderr: vec![],
                })
            };
            if !self.reachable {
                return Ok(ScriptOutput {
                    status: Some(255),
                    ..Default::default()
                });
            }
            for (prefix, q) in self.scripted.lock().unwrap().iter_mut() {
                if s.starts_with(prefix.as_str()) {
                    let o = if q.len() > 1 {
                        q.pop_front()
                    } else {
                        q.front().cloned()
                    };
                    return Ok(o.unwrap_or_default());
                }
            }
            if s.starts_with("echo nv-stx-reachable") {
                return ok(b"nv-stx-reachable\n".to_vec());
            }
            if s == BIT1_SAMPLE_SCRIPT {
                let cw = self.bit1.lock().unwrap().pop_front().unwrap_or(0);
                return ok(format!(
                    "{{\"critical_warning\":{cw},\"warning_temp_time\":0,\"critical_comp_time\":0,\
                     \"thm_temp1_trans_count\":0,\"thm_temp2_trans_count\":0,\"thm_temp1_total_time\":0,\
                     \"thm_temp2_total_time\":0}}"
                )
                .into_bytes());
            }
            if s.starts_with("date +%s.%N") {
                return ok(b"1000.0\n".to_vec());
            }
            if s.contains("base64 -d >") {
                // Return the digest of what was sent (or a wrong one).
                let b64 = s
                    .split("<<'NVSTX_B64'\n")
                    .nth(1)
                    .unwrap()
                    .split("\nNVSTX_B64")
                    .next()
                    .unwrap();
                let d = sha256_hex(&base64_decode(b64).unwrap());
                let d = if self.corrupt_copy { "0".repeat(64) } else { d };
                return ok(format!("{d}  /x\n").into_bytes());
            }
            if s.contains("card-guard probe") {
                return ok(self.card_probe.clone());
            }
            if s.contains("\ncp -- ") {
                let d = self.staged_digest.clone().unwrap_or_default();
                return ok(format!("{d}  /x\n").into_bytes());
            }
            if s.starts_with("base64 -w0") {
                let name = s.split("/out/").nth(1).unwrap().split(' ').next().unwrap();
                let body = match name {
                    "workload.stdout" => self.stdout_file.clone().into_bytes(),
                    "result.json" => self
                        .guard_lines
                        .last()
                        .cloned()
                        .unwrap_or_default()
                        .into_bytes(),
                    _ => b"{}".to_vec(),
                };
                return ok(format!("{}\n", base64(&body).replace('\n', "")).into_bytes());
            }
            ok(Vec::new())
        }
        fn stream(&mut self, s: &str) -> std::io::Result<Session> {
            self.log.lock().unwrap().push(s.to_owned());
            if let Some(d) = self.guard_alive_for {
                *self.guard_alive_until.lock().unwrap() = Some(std::time::Instant::now() + d);
            }
            let hb = self.heartbeats.clone();
            struct Counter(Arc<Mutex<usize>>);
            impl Write for Counter {
                fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                    *self.0.lock().unwrap() += b.iter().filter(|&&c| c == b'\n').count();
                    Ok(b.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            // Let a few heartbeats through before the result line appears.
            let lines: VecDeque<String> = self.guard_lines.iter().cloned().collect();
            struct Slow(VecDeque<String>, Vec<u8>);
            impl std::io::Read for Slow {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    if self.1.is_empty() {
                        match self.0.pop_front() {
                            Some(l) => {
                                std::thread::sleep(Duration::from_millis(200));
                                self.1 = format!("{l}\n").into_bytes();
                            }
                            None => return Ok(0),
                        }
                    }
                    let n = self.1.len().min(buf.len());
                    buf[..n].copy_from_slice(&self.1[..n]);
                    self.1.drain(..n);
                    Ok(n)
                }
            }
            Ok(Session {
                stdin: Box::new(Counter(hb)),
                stdout: Box::new(std::io::BufReader::new(Slow(lines, Vec::new()))),
                wait: Box::new(|| Some(0)),
                cut: {
                    let cuts = self.cuts.clone();
                    Box::new(move || *cuts.lock().unwrap() += 1)
                },
            })
        }
    }

    struct FixedClock;
    impl Clock for FixedClock {
        fn epoch_s(&self) -> f64 {
            1000.0
        }
        fn sleep_s(&self, _: f64) {}
    }

    /// A clock that `sleep_s` advances, so the bit-1 wait's bound is reached without sleeping.
    struct StepClock(std::cell::Cell<f64>);
    impl Clock for StepClock {
        fn epoch_s(&self) -> f64 {
            self.0.get()
        }
        fn sleep_s(&self, s: f64) {
            self.0.set(self.0.get() + s);
        }
    }

    fn fake(end: &str) -> Fake {
        Fake {
            reachable: true,
            card_probe: healthy_probes(),
            guard_lines: vec!["card-guard: starting".into(), guard_line(end, &[])],
            stdout_file: "nv-stx-agent 0.1.0 (build ab12)\n".into(),
            ..Default::default()
        }
    }

    fn go(f: &mut Fake) -> RunRecord {
        let x = execute(&plan(), f, &FixedClock, &|_| Ok(b"\x7fELF-binary".to_vec()));
        let mut r = assemble(&plan(), &x);
        r.secrets_removed = true; // publish sets it after its scan
        let v = validate(&r);
        assert!(v.is_valid(), "assemble output must validate: {v:?} {r:?}");
        r
    }

    // ---- WP-D0-03: target pinning, target-side probes and negative assertions ----

    const AGENT_SHA: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

    fn pinned_plan() -> RunPlan {
        let mut p = plan();
        p.pin = Some(TargetPin {
            observe: vec![
                "/usr/bin/nv-stxctl".into(),
                "node".into(),
                "show".into(),
                "--json".into(),
            ],
            node_id: Some("node-1".into()),
            mode: Some("production".into()),
            mode_epoch: Some(3),
            loaded: vec![ArtifactRef {
                name: "nv-stx-agent".into(),
                sha256: AGENT_SHA.into(),
                build_id: None,
            }],
            fixtures: vec![FixtureRef {
                id: "fx-two-tenants".into(),
                seed: Some("42".into()),
            }],
        });
        p
    }

    fn observation(node: &str, epoch: u64, sha: &str) -> String {
        format!(
            r#"{{"node_id":"{node}","mode":"production","mode_epoch":{epoch},"loaded":[{{"name":"nv-stx-agent","sha256":"{sha}"}}],"extra":"ignored"}}"#
        )
    }

    fn pinned_fake(answers: &[ScriptOutput]) -> Fake {
        let f = fake(DONE);
        f.scripted.lock().unwrap().push((
            "# nvstx-pin observe".into(),
            answers.iter().cloned().collect(),
        ));
        f
    }

    fn run_with(p: &RunPlan, f: &mut Fake) -> (Execution, RunRecord) {
        let x = execute(p, f, &FixedClock, &|_| Ok(b"\x7fELF-binary".to_vec()));
        let mut r = assemble(p, &x);
        r.secrets_removed = true;
        let v = validate(&r);
        assert!(v.is_valid(), "assemble output must validate: {v:?} {r:?}");
        (x, r)
    }

    fn copied(f: &Fake) -> bool {
        f.log
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("base64 -d >"))
    }

    fn probe_reason<'a>(v: &'a [ProbeRecord], name: &str) -> Option<&'a ProbeResult> {
        v.iter().find(|p| p.name == name).map(|p| &p.result)
    }

    /// WP-D0-03 task 1 (PDE §6 L133). PRESERVE: the pinned target runs to Pass and the record carries what was
    /// observed and the pinned fixtures with their seeds. DENY: a different node, epoch or loaded digest, or an
    /// unreadable observation, is refused before anything is copied, and the run is NoData.
    #[test]
    fn wp_d0_03_pin_refuses_a_differing_target_before_any_copy() {
        let p = pinned_plan();
        let mut f = pinned_fake(&[answer(0, &observation("node-1", 3, AGENT_SHA), "")]);
        let (x, r) = run_with(&p, &mut f);
        assert_eq!(r.outcome, Outcome::Pass, "PRESERVE: {r:?}");
        assert!(x.workload_started && copied(&f));
        let t = r.target.as_ref().unwrap();
        assert_eq!(
            (t.node_id.as_deref(), t.mode.as_deref(), t.mode_epoch),
            (Some("node-1"), Some("production"), Some(3))
        );
        assert_eq!(r.fixtures, p.pin.as_ref().unwrap().fixtures);
        assert!(r.health_post.iter().any(|h| h.name == "target-pin"));

        for (obs, why) in [
            (
                answer(0, &observation("node-2", 3, AGENT_SHA), ""),
                "node_id: pinned node-1, observed node-2",
            ),
            (
                answer(0, &observation("node-1", 4, AGENT_SHA), ""),
                "mode_epoch: pinned 3, observed 4",
            ),
            (
                answer(0, &observation("node-1", 3, &"0".repeat(64)), ""),
                "loaded nv-stx-agent",
            ),
            (answer(0, "not json", ""), "unreadable"),
            (answer(2, "", "no such verb"), "observe exited Some(2)"),
            (answer(0, &" ".repeat(OBSERVE_MAX_BYTES + 1), ""), "bytes"),
        ] {
            let mut f = pinned_fake(&[obs]);
            let (x, r) = run_with(&p, &mut f);
            assert_eq!(r.outcome, Outcome::NoData, "DENY {why}: {r:?}");
            assert!(
                !x.workload_started && !copied(&f),
                "DENY {why}: copied or started"
            );
            match probe_reason(&r.health_pre, "target-pin") {
                Some(ProbeResult::Unhealthy { reason }) => {
                    assert!(reason.contains(why), "{reason}")
                }
                other => panic!("DENY {why}: {other:?}"),
            }
        }
    }

    /// WP-D0-03 task 1: a node, mode or epoch that changes during the run makes it NoData (the post-run pin).
    #[test]
    fn wp_d0_03_an_epoch_change_during_the_run_is_nodata() {
        let p = pinned_plan();
        let mut f = pinned_fake(&[
            answer(0, &observation("node-1", 3, AGENT_SHA), ""),
            answer(
                0,
                &observation("node-1", 3, AGENT_SHA)
                    .replace("\"mode_epoch\":3", "\"mode_epoch\":5"),
                "",
            ),
        ]);
        let (x, r) = run_with(&p, &mut f);
        assert!(x.workload_started);
        assert_eq!(r.outcome, Outcome::NoData, "{r:?}");
        match probe_reason(&r.health_post, "target-pin") {
            Some(ProbeResult::Unhealthy { reason }) => {
                assert!(
                    reason.contains("mode_epoch changed during the run"),
                    "{reason}"
                )
            }
            other => panic!("{other:?}"),
        }
    }

    /// WP-D0-03 task 2 (MVP §18 L1283-L1289): an unhealthy target probe before the run means no workload and NoData;
    /// a healthy one is recorded before and after and the run passes.
    #[test]
    fn wp_d0_03_an_unhealthy_probe_yields_nodata_and_no_workload() {
        let mut p = plan();
        p.probes = vec![ProbeSpec {
            name: ProbeName::TikvPdHealth,
            argv: vec![
                "/opt/nv-stx/bin/pd-ctl-health".into(),
                "--pd=127.0.0.1:2379".into(),
            ],
        }];
        let with = |status: i32| {
            let f = fake(DONE);
            f.scripted.lock().unwrap().push((
                "# nvstx-probe tikv-pd-health".into(),
                [answer(status, "", "pd: no leader")].into_iter().collect(),
            ));
            f
        };
        let mut f = with(1);
        let (x, r) = run_with(&p, &mut f);
        assert_eq!(r.outcome, Outcome::NoData, "DENY: {r:?}");
        assert!(!x.workload_started && !copied(&f));
        match probe_reason(&r.health_pre, "tikv-pd-health") {
            Some(ProbeResult::Unhealthy { reason }) => {
                assert!(reason.contains("pd: no leader"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        let mut f = with(0);
        let (_, r) = run_with(&p, &mut f);
        assert_eq!(r.outcome, Outcome::Pass, "PRESERVE: {r:?}");
        assert!(probe_reason(&r.health_pre, "tikv-pd-health").is_some());
        assert!(probe_reason(&r.health_post, "tikv-pd-health").is_some());
    }

    /// WP-D0-03 tasks 1-2: commands the plan asks the runner to run are safe tokens, a probe is listed once, and a
    /// pin compares something.
    #[test]
    fn wp_d0_03_plan_commands_are_safe_tokens() {
        let err = |p: &RunPlan, s: &str| {
            validate_plan(p, Target::OffCardDryRun)
                .err()
                .is_some_and(|e| e.iter().any(|m| m.contains(s)))
        };
        let mut p = pinned_plan();
        assert!(validate_plan(&p, Target::OffCardDryRun).is_ok());
        p.pin.as_mut().unwrap().observe = vec!["nv-stxctl".into(), "node; rm -rf /".into()];
        assert!(err(&p, "not a safe token"));
        p.pin.as_mut().unwrap().observe = vec!["--json".into()];
        assert!(err(&p, "looks like an option"));
        let mut p = pinned_plan();
        let pin = p.pin.as_mut().unwrap();
        (pin.node_id, pin.mode, pin.mode_epoch, pin.loaded) = (None, None, None, vec![]);
        assert!(err(&p, "pin names nothing to compare"));
        let mut p = plan();
        let spec = ProbeSpec {
            name: ProbeName::ChannelState,
            argv: vec!["/bin/true".into()],
        };
        p.probes = vec![spec.clone(), spec];
        assert!(err(&p, "probe channel-state is listed twice"));
    }

    fn refused_plan(expected: &str) -> RunPlan {
        let mut p = plan();
        p.assertions.push(AssertionSpec::Refused {
            id: "n-denied".into(),
            paired_positive: "a-exit".into(),
            pairing: Pairing::DeniedVsPermittedSameFixture,
            expected_guard: expected.into(),
            falsified_by: Falsification::BrokenDouble,
        });
        p
    }

    /// WP-D0-03 task 3 (SEAM-01 INV-WS-25, §3.20). PRESERVE: the expected guard refuses, so the run passes.
    /// A seeded broken double is detected: refusing with the wrong code or giving no report is NoData, and accepting
    /// the forbidden request is ProductFailure. None of them records Pass.
    #[test]
    fn wp_d0_03_a_seeded_broken_double_is_detected() {
        let p = refused_plan("S3_URI_INVALID");
        let base = "nv-stx-agent 0.1.0 (build ab12)\n";
        for (line, want) in [
            ("nvstx-guard n-denied S3_URI_INVALID\n", Outcome::Pass),
            ("nvstx-guard n-denied S3_XML_MALFORMED\n", Outcome::NoData),
            ("", Outcome::NoData),
            ("nvstx-accepted n-denied\n", Outcome::ProductFailure),
        ] {
            let mut f = fake(DONE);
            f.stdout_file = format!("{base}{line}");
            let (_, r) = run_with(&p, &mut f);
            assert_eq!(r.outcome, want, "{line:?}: {r:?}");
            let n = r.assertions.iter().find(|a| a.id == "n-denied").unwrap();
            assert_eq!(n.polarity, Polarity::Negative);
            assert_eq!(n.passed, want == Outcome::Pass, "{line:?}");
            if want == Outcome::ProductFailure {
                assert_eq!(n.observed_guard.as_deref(), Some(OBSERVED_ACCEPTED));
            }
        }
    }

    /// WP-D0-03 task 3: a negative without a real pairing, or expecting a guard the SEAM-20 registry does not define,
    /// is refused before any card command.
    #[test]
    fn wp_d0_03_a_negative_without_a_pairing_or_registered_guard_fails_validation() {
        let err = |p: &RunPlan, s: &str| {
            validate_plan(p, Target::OffCardDryRun)
                .err()
                .is_some_and(|e| e.iter().any(|m| m.contains(s)))
        };
        assert!(validate_plan(&refused_plan("S3_URI_INVALID"), Target::OffCardDryRun).is_ok());
        assert!(err(
            &refused_plan("AUZ_ACCESS_DENIED"),
            "not a registered SEAM-20 code"
        ));
        let mut p = refused_plan("S3_URI_INVALID");
        if let Some(AssertionSpec::Refused {
            paired_positive, ..
        }) = p.assertions.last_mut()
        {
            *paired_positive = "n-denied".into();
        }
        assert!(err(&p, "is not a positive assertion of this plan"));
        let mut p = refused_plan("S3_URI_INVALID");
        if let Some(AssertionSpec::Refused { pairing, .. }) = p.assertions.last_mut() {
            *pairing = Pairing::InjectedFailureVsIntactRoundTrip;
        }
        assert!(err(&p, "needs a fault-injection run"));
        // the plan refused is never run: execute stops before any card command
        let mut f = fake(DONE);
        let x = execute(
            &refused_plan("AUZ_ACCESS_DENIED"),
            &mut f,
            &FixedClock,
            &|_| Ok(vec![]),
        );
        assert!(
            x.transport_error
                .as_deref()
                .is_some_and(|e| e.starts_with("plan:"))
        );
        assert!(f.log.lock().unwrap().is_empty());
    }

    /// SEAM-20 0.15 (the NET fragment, `schemas/errors/net.v1.toml`), both halves. PRESERVE: a negative may now expect
    /// a SEAM-12 code such as `NET_TLS_SNI_UNKNOWN`, which the registry resolves Active. DENY: an unregistered NET name
    /// and the retired-before-first-use `NET_PREAUTH_EXHAUSTED` are still refused before any card command.
    #[test]
    fn wp_d0_03_a_negative_may_expect_a_registered_net_code() {
        assert!(
            validate_plan(&refused_plan("NET_TLS_SNI_UNKNOWN"), Target::OffCardDryRun).is_ok(),
            "a registered NET code is a valid expected guard"
        );
        for name in ["NET_NOT_A_CODE", "NET_PREAUTH_EXHAUSTED"] {
            let refused = validate_plan(&refused_plan(name), Target::OffCardDryRun)
                .err()
                .is_some_and(|e| {
                    e.iter()
                        .any(|m| m.contains("not a registered SEAM-20 code"))
                });
            assert!(refused, "{name} must be refused");
        }
    }

    /// SEAM-20 0.21 (the IO fragment, `schemas/errors/io.v1.toml`), both halves. PRESERVE: a negative may expect a
    /// registered SEAM-05 code such as `IO_PRECONDITION_FAILED`. DENY: an invented IO name, the retired
    /// `IO_PERMIT_MISMATCH` and the held `IO_FENCED` (classified in SEAM-05 §6, not registered) are refused before any
    /// card command.
    #[test]
    fn wp_d0_03_a_negative_may_expect_a_registered_io_code() {
        assert!(
            validate_plan(
                &refused_plan("IO_PRECONDITION_FAILED"),
                Target::OffCardDryRun
            )
            .is_ok(),
            "a registered IO code is a valid expected guard"
        );
        for name in ["IO_NOT_A_CODE", "IO_PERMIT_MISMATCH", "IO_FENCED"] {
            let refused = validate_plan(&refused_plan(name), Target::OffCardDryRun)
                .err()
                .is_some_and(|e| {
                    e.iter()
                        .any(|m| m.contains("not a registered SEAM-20 code"))
                });
            assert!(refused, "{name} must be refused");
        }
    }

    #[test]
    fn wp_d0_03_observed_guard_reads_only_well_formed_reports_for_its_id() {
        let s =
            "nvstx-guard other S3_URI_INVALID\nnvstx-guard n s3_lower\nnvstx-guard n S3_A extra\n";
        assert_eq!(observed_guard(s, "n"), None);
        assert_eq!(
            observed_guard("nvstx-guard n S3_URI_INVALID\n", "n").as_deref(),
            Some("S3_URI_INVALID")
        );
        assert_eq!(
            observed_guard("nvstx-guard n S3_URI_INVALID\nnvstx-accepted n\n", "n").as_deref(),
            Some(OBSERVED_ACCEPTED)
        );
    }

    #[test]
    fn completed_and_asserted_is_pass_paired_with_failed_assertion() {
        let r = go(&mut fake(r#"{"kind":"Completed","exit_code":0}"#));
        assert_eq!(r.outcome, Outcome::Pass, "PRESERVE");
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.stdout_file = "something else\n".into();
        assert_eq!(
            go(&mut f).outcome,
            Outcome::ProductFailure,
            "DENY: a failed assertion is a product failure"
        );
        assert_eq!(
            go(&mut fake(r#"{"kind":"Completed","exit_code":3}"#)).outcome,
            Outcome::ProductFailure
        );
    }

    fn health_plan() -> RunPlan {
        let mut p = plan();
        p.workload_health = vec![
            HealthSpec::StdoutLacks {
                id: "h-no-data".into(),
                text: "\"verdict\": \"no-data\"".into(),
            },
            HealthSpec::StdoutLacks {
                id: "h-harness".into(),
                text: "\"harness\": \"unhealthy\"".into(),
            },
        ];
        p
    }

    fn go_plan(p: &RunPlan, f: &mut Fake) -> RunRecord {
        let x = execute(p, f, &FixedClock, &|_| Ok(b"\x7fELF-binary".to_vec()));
        let mut r = assemble(p, &x);
        r.secrets_removed = true;
        assert!(validate(&r).is_valid(), "{r:?}");
        r
    }

    #[test]
    fn workload_health_makes_an_unhealthy_harness_nodata_not_a_failure() {
        let p = health_plan();
        assert!(validate_plan(&p, Target::OffCardDryRun).is_ok());
        let completed = r#"{"kind":"Completed","exit_code":0}"#;
        // PRESERVE: healthy harness, assertions pass
        let mut f = fake(completed);
        f.stdout_file = "nv-stx-agent 0.1.0\n".into();
        let r = go_plan(&p, &mut f);
        assert_eq!(r.outcome, Outcome::Pass);
        assert!(
            r.health_post
                .iter()
                .any(|h| h.name == "workload-health:h-harness")
        );
        // the workload reports its harness unhealthy: NoData, even though the assertions would pass
        f.stdout_file = "nv-stx-agent 0.1.0\n\"verdict\": \"no-data\"\n".into();
        assert_eq!(go_plan(&p, &mut f).outcome, Outcome::NoData);
        f.stdout_file = "nv-stx-agent 0.1.0\n\"harness\": \"unhealthy\"\n".into();
        assert_eq!(go_plan(&p, &mut f).outcome, Outcome::NoData);
        // a crash with NO output at all (panic, signal, exit 101 before any marker) stays a product failure: the
        // absence of a marker never relabels a product failure as NoData (lane nv-stx2 review)
        let mut c = fake(r#"{"kind":"Completed","exit_code":101}"#);
        c.stdout_file = String::new();
        assert_eq!(go_plan(&p, &mut c).outcome, Outcome::ProductFailure);
        // ... and so does a killed workload (no exit code) with partial output
        let mut k = fake(r#"{"kind":"Completed","exit_code":null}"#);
        k.stdout_file = "nv-stx-agent 0.1.0\n".into();
        assert_eq!(go_plan(&p, &mut k).outcome, Outcome::ProductFailure);
        // a stopped run is classified by its end reason, not by the workload's report
        let mut s = fake(r#"{"kind":"MaxDuration"}"#);
        s.stdout_file = "\"verdict\": \"no-data\"\n".into();
        let r = go_plan(&p, &mut s);
        assert_eq!(r.outcome, Outcome::NoData);
        assert!(
            !r.health_post
                .iter()
                .any(|h| h.name.starts_with("workload-health:"))
        );
    }

    #[test]
    fn workload_health_ids_and_markers_are_checked() {
        let mut p = health_plan();
        p.workload_health.push(HealthSpec::StdoutLacks {
            id: "a-exit".into(),
            text: "x".into(),
        });
        p.workload_health.push(HealthSpec::StdoutLacks {
            id: "h-empty".into(),
            text: String::new(),
        });
        // the "healthy marker required" form does not exist: a plan naming it is rejected at parse time
        let bad = serde_json::json!({"kind": "stdout-contains", "id": "h-x", "text": "ok"});
        assert!(serde_json::from_value::<HealthSpec>(bad).is_err());
        let e = validate_plan(&p, Target::OffCardDryRun)
            .unwrap_err()
            .join("; ");
        assert!(e.contains("`a-exit` is not unique"), "{e}");
        assert!(e.contains("empty marker"), "{e}");
        // plans without the field still parse (serde default) and validate
        assert!(plan().workload_health.is_empty());
        assert!(validate_plan(&plan(), Target::OffCardDryRun).is_ok());
    }

    #[test]
    fn guard_stops_are_nodata_or_harness_failure() {
        for end in [
            r#"{"kind":"PulledBack","trigger":"nvme-t2-transition","source":"nvme-smart-log"}"#,
            r#"{"kind":"Aborted","trigger":"nvme0-missing","source":"sysfs"}"#,
            r#"{"kind":"MaxDuration"}"#,
        ] {
            let r = go(&mut fake(end));
            assert_eq!(r.outcome, Outcome::NoData, "{end}");
            assert!(
                r.health_post.iter().any(|p| p.name == "card-guard"),
                "the guard probe is the reason"
            );
        }
        for end in [
            r#"{"kind":"HeartbeatLost"}"#,
            r#"{"kind":"StartFailed","reason":"x"}"#,
        ] {
            let r = go(&mut fake(end));
            assert_eq!(r.outcome, Outcome::HarnessFailure, "M0 F09 (f): {end}");
            assert!(r.harness_failure.is_some());
        }
        let mut f = fake("{}");
        f.guard_lines = vec!["card-guard: starting".into()]; // the stream ends without a result
        assert_eq!(
            go(&mut f).outcome,
            Outcome::HarnessFailure,
            "never ProductFailure for a lost stream"
        );
    }

    #[test]
    fn throttled_label_keeps_a_functional_pass() {
        let mut f = fake("{}");
        f.guard_lines = vec![guard_line(
            r#"{"kind":"Completed","exit_code":0}"#,
            &["throttled"],
        )];
        let r = go(&mut f);
        assert_eq!(r.outcome, Outcome::Pass);
        assert_eq!(r.labels, vec!["throttled".to_owned()]);
        assert!(
            !crate::evidence::statistics_eligible(&r),
            "but it is excluded from statistics"
        );
    }

    #[test]
    fn unhealthy_pre_probe_never_starts_the_workload() {
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.card_probe =
            br#"[{"name":"boot-nvme-present","result":{"status":"Unhealthy","reason":"gone"}}]"#
                .to_vec();
        let r = go(&mut f);
        assert_eq!(r.outcome, Outcome::NoData);
        let log = f.log.lock().unwrap();
        assert!(
            !log.iter().any(|s| s.contains("card-guard run")),
            "DENY: no workload after an unhealthy probe"
        );
        assert!(
            log.last().unwrap().starts_with("rm -rf -- /home/ubuntu/"),
            "cleanup still runs"
        );
    }

    #[test]
    fn unreachable_card_is_harness_failure_without_card_commands() {
        let mut f = fake("{}");
        f.reachable = false;
        let r = go(&mut f);
        assert_eq!(r.outcome, Outcome::HarnessFailure);
        assert_eq!(
            f.log.lock().unwrap().len(),
            1,
            "only the reachability probe was sent"
        );
    }

    #[test]
    fn copy_digest_mismatch_is_a_transport_failure_and_cleans_up() {
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.corrupt_copy = true;
        let r = go(&mut f);
        assert_eq!(r.outcome, Outcome::HarnessFailure);
        assert!(r.harness_failure.unwrap().contains("digest mismatch"));
        assert!(
            f.log
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .starts_with("rm -rf -- ")
        );
    }

    #[test]
    fn heartbeats_flow_while_streaming_and_every_script_ends_in_cleanup() {
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        go(&mut f);
        assert!(
            *f.heartbeats.lock().unwrap() >= 2,
            "heartbeats were written while the guard ran"
        );
        let log = f.log.lock().unwrap();
        assert!(
            log.iter()
                .any(|s| s.contains("exec ./card-guard run --def def.json")),
            "the guard owns stdin"
        );
        assert!(
            log.last()
                .unwrap()
                .starts_with("rm -rf -- /home/ubuntu/nv-stx-run-m0-ws-version-1")
        );
    }

    #[test]
    fn forged_pass_is_rejected_by_validate() {
        let mut f = fake(r#"{"kind":"PulledBack","trigger":"t","source":"s"}"#);
        let x = execute(&plan(), &mut f, &FixedClock, &|_| Ok(vec![1, 2, 3]));
        let mut r = assemble(&plan(), &x);
        r.secrets_removed = true;
        r.outcome = Outcome::Pass; // what a laundering mapping would produce
        assert!(
            !validate(&r).is_valid(),
            "the guard probe makes a forged Pass invalid"
        );
    }

    #[test]
    fn plan_validation_blocks_shell_injection() {
        assert!(validate_plan(&plan(), Target::OffCardDryRun).is_ok());
        for bad in [
            "/tmp/x; rm -rf /",
            "/home/ubuntu",
            "/",
            "/nv-stx-run-x",
            "/tmp/nv-stx-run-",
            "/tmp/../nv-stx-run-x",
        ] {
            let mut p = plan();
            p.scratch_dir = bad.into();
            assert!(
                validate_plan(&p, Target::OffCardDryRun).is_err(),
                "DENY scratch_dir {bad}: the runner rm -rf's it"
            );
        }
        // execute() refuses an invalid plan before sending any card command.
        let mut p = plan();
        p.scratch_dir = "/home/ubuntu".into();
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(vec![1]));
        assert!(x.transport_error.unwrap().starts_with("plan:"));
        assert!(
            f.log.lock().unwrap().is_empty(),
            "no card command for an invalid plan"
        );
        let mut p = plan();
        p.artifacts[1].name = "a b".into();
        assert!(validate_plan(&p, Target::OffCardDryRun).is_err());
        let mut p = plan();
        p.run_id = "../x".into();
        assert!(validate_plan(&p, Target::OffCardDryRun).is_err());
        let mut p = plan();
        p.artifacts.remove(0);
        assert!(
            validate_plan(&p, Target::OffCardDryRun).is_err(),
            "card-guard is required"
        );
    }

    fn with_provenance(binary: &[u8], git: &str) -> RunPlan {
        let mut p = plan();
        p.provenance = Some(BuildProvenance {
            status: "interim-pre-0.5".into(),
            builder_host: "securedrop3-warm-build".into(),
            rustc_v: "rustc 1.98.1".into(),
            git_sha: git.into(),
            binaries: p
                .artifacts
                .iter()
                .map(|a| BinaryDigest {
                    name: a.name.clone(),
                    sha256: sha256_hex(binary),
                })
                .collect(),
        });
        p
    }

    const REV: &str = "ec61958444a706acdff8439b87792cfbe792bdf3";

    /// A valid build record (the schema fixture) for artifact `name` and `binary` at `rev`.
    fn record_for(name: &str, binary: &[u8], rev: &str) -> serde_json::Value {
        let mut v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/workspace/fixtures/build-record.valid.json"
        ))
        .unwrap();
        v["artifact"] = serde_json::json!(name);
        v["source"]["revision"] = serde_json::json!(rev);
        v["binary"]["sha256"] = serde_json::json!(sha256_hex(binary));
        v
    }

    /// Every artifact of `plan()` bound to a build record at `records/<name>.json`; `read_local` serves those.
    fn bound_plan() -> RunPlan {
        let mut p = plan();
        for a in &mut p.artifacts {
            a.build_record = Some(format!("records/{}.json", a.name));
        }
        p
    }

    fn reader(
        bin: Vec<u8>,
        records: Vec<(String, serde_json::Value)>,
    ) -> impl Fn(&str) -> std::io::Result<Vec<u8>> {
        move |path: &str| {
            for (p, v) in &records {
                if p == path {
                    return Ok(serde_json::to_vec(v).unwrap());
                }
            }
            Ok(bin.clone())
        }
    }

    /// SEAM-01 INV-WS-55 (D35 study C3): the record binds to the build the plan's declared host takes, both ways.
    #[test]
    fn ct_ws_52_build_record_binds_to_the_declared_host() {
        let bin = b"\x7fELF-binary".to_vec();
        let card = HostBuild {
            target: "aarch64-unknown-linux-gnu",
            generic: false,
        };
        let generic_x86 = HostBuild {
            target: "x86_64-unknown-linux-gnu",
            generic: true,
        };
        let rec = |target: &str, profile: Option<&str>| {
            let mut v = record_for("nv-stx-agent", &bin, REV);
            v["target"] = serde_json::json!(target);
            if let Some(p) = profile {
                v["deployment_profile"] = serde_json::json!(p);
            }
            serde_json::to_vec(&v).unwrap()
        };
        let bind = |r: &[u8], h| bind_build_record("nv-stx-agent", &bin, r, REV, h);
        // PRESERVE: a card run takes an aarch64 record with no profile or `bluefield`; a generic x86_64 run takes a
        // `generic-host` x86_64 record
        assert_eq!(bind(&rec("aarch64-unknown-linux-gnu", None), card), Ok(()));
        assert_eq!(
            bind(&rec("aarch64-unknown-linux-gnu", Some("bluefield")), card),
            Ok(())
        );
        assert_eq!(
            bind(
                &rec("x86_64-unknown-linux-gnu", Some("generic-host")),
                generic_x86
            ),
            Ok(())
        );
        // DENY: a generic record on a card run; a BlueField record on a generic run; the other triple
        assert!(
            bind(
                &rec("aarch64-unknown-linux-gnu", Some("generic-host")),
                card
            )
            .is_err()
        );
        assert!(bind(&rec("aarch64-unknown-linux-gnu", None), generic_x86).is_err());
        assert!(
            bind(
                &rec("aarch64-unknown-linux-gnu", Some("generic-host")),
                generic_x86
            )
            .is_err()
        );
        // the declared host from the plan
        let mut p = plan();
        assert_eq!(host_build(&p), Ok(card));
        p.level = Level::GenericHost;
        assert!(host_build(&p).is_err(), "a generic plan without host_class");
        p.target = Some(TargetProfile {
            host_class: Some("generic-x86_64-nvme".into()),
            ..TargetProfile::default()
        });
        assert_eq!(host_build(&p), Ok(generic_x86));
        p.target = Some(TargetProfile {
            host_class: Some("generic-aarch64-nvme".into()),
            ..TargetProfile::default()
        });
        assert_eq!(
            host_build(&p),
            Ok(HostBuild {
                target: "aarch64-unknown-linux-gnu",
                generic: true
            })
        );
        p.target = Some(TargetProfile {
            host_class: Some("generic-riscv".into()),
            ..TargetProfile::default()
        });
        assert!(host_build(&p).is_err());
    }

    #[test]
    fn ct_ws_43_build_record_binding() {
        let bin = b"\x7fELF-binary".to_vec();
        let recs = |f: &dyn Fn(&mut serde_json::Value)| -> Vec<(String, serde_json::Value)> {
            ["card-guard", "nv-stx-agent"]
                .iter()
                .map(|n| {
                    let mut v = record_for(n, &bin, REV);
                    if *n == "nv-stx-agent" {
                        f(&mut v);
                    }
                    (format!("records/{n}.json"), v)
                })
                .collect()
        };
        // A card plan whose every artifact names a build record needs no interim block.
        let p = bound_plan();
        assert!(p.provenance.is_none());
        assert!(validate_plan(&p, Target::Card).is_ok());
        // PRESERVE (positive control): matching records run to Pass and are listed in raw_results.
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &reader(bin.clone(), recs(&|_| {})));
        assert!(x.transport_error.is_none(), "{:?}", x.transport_error);
        // The bound records travel with the run's files (written by --out, published by --publish).
        for n in ["card-guard", "nv-stx-agent"] {
            assert!(
                x.files
                    .iter()
                    .any(|(f, _)| f == &format!("build-record-{n}.v1.json")),
                "{n}: record kept for publication"
            );
        }
        let mut r = assemble(&p, &x);
        r.secrets_removed = true; // as `publish` sets it; the raw_results paths are what is checked here
        assert_eq!(r.outcome, Outcome::Pass);
        assert_eq!(r.raw_results.len(), 2);
        assert!(
            r.raw_results
                .iter()
                .any(|b| b.path == "records/nv-stx-agent.json")
        );
        assert!(validate(&r).is_valid(), "{:?}", validate(&r));
        // DENY: each bound field that differs refuses the plan with no card command.
        type Change<'a> = &'a dyn Fn(&mut serde_json::Value);
        let cases: [(&str, Change<'_>); 6] = [
            ("binary.sha256", &|v| {
                v["binary"]["sha256"] = serde_json::json!("0".repeat(64))
            }),
            ("artifact", &|v| {
                v["artifact"] = serde_json::json!("nv-stx-lb")
            }),
            ("target", &|v| {
                v["target"] = serde_json::json!("x86_64-unknown-linux-gnu")
            }),
            ("profile", &|v| {
                v["profile"] = serde_json::json!("dev");
            }),
            ("source.revision", &|v| {
                v["source"]["revision"] = serde_json::json!("0".repeat(40))
            }),
            ("schema", &|v| {
                v["schema"] = serde_json::json!("nv-stx.workspace.build-record.v9")
            }),
        ];
        for (what, change) in cases {
            let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
            let x = execute(&p, &mut f, &FixedClock, &reader(bin.clone(), recs(change)));
            let err = x.transport_error.unwrap_or_default();
            assert!(err.starts_with("build record:"), "{what}: {err}");
            assert!(f.log.lock().unwrap().is_empty(), "{what}: no card command");
            assert!(
                !x.files.iter().any(|(f, _)| f.starts_with("build-record-")),
                "{what}: no record kept from a refused binding"
            );
        }
        // DENY: a build record path outside the repository is refused by validation.
        let mut p2 = bound_plan();
        p2.artifacts[0].build_record = Some("/etc/passwd".into());
        assert!(validate_plan(&p2, Target::Card).is_err());
        p2.artifacts[0].build_record = Some("../x.json".into());
        assert!(validate_plan(&p2, Target::Card).is_err());
        // PRESERVE until OD-WS-21: a CT plan and a qualification plan with the interim block and no record run.
        let mut q = with_provenance(&bin, REV);
        assert!(validate_plan(&q, Target::Card).is_ok());
        q.purpose = crate::evidence::Purpose::Qualification;
        q.ct_ids.clear();
        q.qualifies = vec!["WP-M0-03".into()];
        assert!(validate_plan(&q, Target::Card).is_ok());
        // Mixed: one bound artifact, the other covered by the interim block.
        let mut m = with_provenance(&bin, REV);
        m.artifacts[0].build_record = Some("records/card-guard.json".into());
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&m, &mut f, &FixedClock, &reader(bin.clone(), recs(&|_| {})));
        assert!(x.transport_error.is_none(), "{:?}", x.transport_error);
        assert_eq!(assemble(&m, &x).raw_results.len(), 1);
    }

    #[test]
    fn t2_idle_rate_is_set_on_the_guard_and_checked_before_the_card() {
        let mut p = plan();
        assert_eq!(
            p.guard.nvme_t2_idle_rate, None,
            "committed plans keep the old rule"
        );
        // PRESERVE: a measured rate is set and the plan stays valid.
        assert!(set_nvme_t2_idle_rate(&mut p, 0.98).is_ok());
        assert_eq!(p.guard.nvme_t2_idle_rate, Some(0.98));
        assert!(validate_plan(&p, Target::OffCardDryRun).is_ok());
        // DENY: an impossible rate is refused by the setter, and by plan validation if written into a plan.
        for bad in [-0.5, 1.5, f64::NAN] {
            assert!(set_nvme_t2_idle_rate(&mut p, bad).is_err(), "{bad}");
        }
        assert_eq!(
            p.guard.nvme_t2_idle_rate,
            Some(0.98),
            "a refused value leaves the plan as it was"
        );
        p.guard.nvme_t2_idle_rate = Some(3.0);
        let e = validate_plan(&p, Target::OffCardDryRun).unwrap_err();
        assert!(e.iter().any(|m| m.contains("nvme_t2_idle_rate")), "{e:?}");
        // DENY: execute refuses it with no card command.
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(b"\x7fELF-binary".to_vec()));
        assert!(x.transport_error.unwrap_or_default().starts_with("plan:"));
        assert!(f.log.lock().unwrap().is_empty());
    }

    /// A card that answers each run of a set with its own fake. `execute` sends the reachability probe before the
    /// run and again after it, so the card moves to the next fake at a run's first probe: after the current fake has
    /// seen both, or at once when it is unreachable (that run ends at its first probe).
    struct PerRun {
        fakes: Vec<Fake>,
        at: Option<usize>,
        probes: usize,
    }

    impl PerRun {
        fn cur(&mut self) -> &mut Fake {
            let i = self.at.unwrap_or(0);
            &mut self.fakes[i]
        }
    }

    impl Transport for PerRun {
        fn target(&self) -> Target {
            self.fakes[self.at.unwrap_or(0)].target()
        }
        fn run_script(&mut self, s: &str) -> std::io::Result<ScriptOutput> {
            if s.starts_with("echo nv-stx-reachable") {
                let next = match self.at {
                    None => true,
                    Some(i) => self.probes >= 2 || !self.fakes[i].reachable,
                };
                if next {
                    self.at = Some(self.at.map_or(0, |i| i + 1));
                    self.probes = 0;
                }
                self.probes += 1;
            }
            self.cur().run_script(s)
        }
        fn stream(&mut self, s: &str) -> std::io::Result<Session> {
            self.cur().stream(s)
        }
    }

    fn set_of(fakes: Vec<Fake>) -> (Vec<RunPlan>, PerRun) {
        let plans = (0..fakes.len())
            .map(|i| {
                let mut p = plan();
                p.run_id = format!("set-run-{i}");
                p.guard.run_id = p.run_id.clone();
                p
            })
            .collect();
        (
            plans,
            PerRun {
                fakes,
                at: None,
                probes: 0,
            },
        )
    }

    fn run_all(plans: &[RunPlan], t: &mut PerRun) -> (Vec<SetRun>, Vec<String>) {
        let mut seen = Vec::new();
        let r = run_set(
            plans,
            t,
            &FixedClock,
            &|_| Ok(b"\x7fELF-binary".to_vec()),
            &Bit1WaitPolicy::default(),
            &mut |p, _, _, _| seen.push(p.run_id.clone()),
        );
        (r, seen)
    }

    /// `n` plans over `fakes` (one fake per execution, a retry included), with a stepping clock and a 30 s bound.
    fn run_bit1(n: usize, fakes: Vec<Fake>) -> (Vec<SetRun>, Vec<(String, u32)>, PerRun) {
        let (all, mut t) = set_of(fakes);
        let plans = &all[..n];
        let mut seen = Vec::new();
        // A fixed clock: the card's `date` and the driver agree, so the retry's clock-offset probe stays healthy; the
        // wait's bound still holds through the time slept.
        let clock = FixedClock;
        let policy = Bit1WaitPolicy {
            max_s: 30.0,
            every_s: 10.0,
        };
        let r = run_set(
            plans,
            &mut t,
            &clock,
            &|_| Ok(b"\x7fELF-binary".to_vec()),
            &policy,
            &mut |p, attempt, _, _| seen.push((p.run_id.clone(), attempt)),
        );
        (r, seen, t)
    }

    fn bit1_fake(end: &str, samples: &[u64]) -> Fake {
        let f = fake(end);
        f.bit1.lock().unwrap().extend(samples.iter().copied());
        f
    }

    /// [`bit1_fake`] whose guard result carries `sources` (a JSON object) instead of [`SOURCES_OK`].
    fn bit1_fake_src(end: &str, samples: &[u64], sources: &str) -> Fake {
        let mut f = bit1_fake(end, samples);
        f.guard_lines = vec![
            "card-guard: starting".into(),
            guard_line(end, &[]).replace(SOURCES_OK, sources),
        ];
        f
    }

    /// SEAM-19 0.49 §3.27 (nv-stx's ruling (1), 6 November 2026): a bit-1 end whose result has a required guard source
    /// that is not `ok` is never waited on or retried, and the set stops naming it; the next plan never runs. Both bit-1
    /// ends. PRESERVE: `d34_a_bit1_pull_back_waits_for_clear_retries_once_and_goes_on` (its fakes carry
    /// [`SOURCES_OK`]).
    #[test]
    fn d34_no_bit1_retry_when_a_required_source_is_not_ok() {
        let with = |k: &str, v: &str| {
            SOURCES_OK.replace(&format!(r#""{k}":"ok""#), &format!(r#""{k}":"{v}""#))
        };
        for (end, src, named) in [
            (
                BIT1_PULLED,
                with("temperatures", "stale-after-loop"),
                "temperatures=stale-after-loop",
            ),
            (
                BIT1_PULLED,
                with("devlink", "unreadable"),
                "devlink=unreadable",
            ),
            (
                BIT1_REFUSED,
                with("units", "unreadable"),
                "units=unreadable",
            ),
        ] {
            assert_ne!(src, SOURCES_OK, "harness: the source was replaced");
            // Bit 1 would read clear at once, so only the block can stop the retry.
            let (r, seen, t) = run_bit1(
                2,
                vec![bit1_fake_src(end, &[0], &src), fake(DONE), fake(DONE)],
            );
            assert_eq!(
                seen,
                vec![("set-run-0".to_owned(), 1)],
                "DENY {named}: {r:?}"
            );
            assert_eq!(r.len(), 1, "{r:?}");
            assert!(
                r[0].bit1_waits.is_empty() && !r[0].retried,
                "DENY {named}: no wait, no retry: {r:?}"
            );
            let why = r[0].stop.clone().unwrap_or_default();
            assert!(
                why.contains("(no bit-1 retry: required guard source(s) not ok: ")
                    && why.contains(named),
                "{why}"
            );
            assert!(
                t.fakes[1].log.lock().unwrap().is_empty(),
                "DENY {named}: nothing more was sent"
            );
            assert_eq!(
                t.fakes[0].bit1.lock().unwrap().len(),
                1,
                "DENY {named}: no bit-1 sample was read"
            );
        }
    }

    /// SEAM-19 0.49 §3.27 (nv-stx's L1): a `Completed` guard result whose stop unit was not confirmed stopped is never a
    /// Pass, whatever card-guard's own end says (an older binary, a regression): NoData through `guard-units-stopped`.
    /// PRESERVE: a confirmed stop (`stopped`, and the two confirmation-read values) passes.
    #[test]
    fn a_completed_run_with_an_unconfirmed_unit_stop_is_never_a_pass() {
        let run = |units: &str| {
            let mut f = fake(DONE);
            f.guard_lines = vec![
                "card-guard: starting".into(),
                guard_line(DONE, &[]).replace(
                    r#""units_stopped":{}"#,
                    &format!(r#""units_stopped":{units}"#),
                ),
            ];
            assert!(
                f.guard_lines[1].contains(units),
                "harness: {:?}",
                f.guard_lines
            );
            let x = execute(&plan(), &mut f, &FixedClock, &|_| {
                Ok(b"\x7fELF-binary".to_vec())
            });
            assert_eq!(
                x.guard.as_ref().map(|g| g.units_stopped.len()),
                Some(1),
                "harness: the guard result parsed"
            );
            assemble(&plan(), &x)
        };
        for bad in [
            "timeout",
            "failed:exit status: 1",
            "not-run",
            "stopped:maybe",
        ] {
            let r = run(&format!(r#"{{"u":"{bad}"}}"#));
            assert_eq!(r.outcome, Outcome::NoData, "DENY {bad}: {r:?}");
            let p = r
                .health_post
                .iter()
                .find(|p| p.name == "guard-units-stopped")
                .unwrap_or_else(|| panic!("the probe: {r:?}"));
            assert!(
                matches!(&p.result, ProbeResult::Unhealthy { reason } if reason.contains(&format!("u={bad}"))),
                "{p:?}"
            );
        }
        for ok in UNIT_STOP_CONFIRMED {
            let r = run(&format!(r#"{{"u":"{ok}"}}"#));
            assert_eq!(r.outcome, Outcome::Pass, "PRESERVE {ok}: {r:?}");
        }
    }

    const BIT1_PULLED: &str = r#"{"kind":"PulledBack","trigger":"nvme-critical-warning-over-temperature","source":"nvme-smart-log"}"#;
    const BIT1_REFUSED: &str =
        r#"{"kind":"StartFailed","reason":"nvme-critical-warning-over-temperature at start"}"#;
    const DONE: &str = r#"{"kind":"Completed","exit_code":0}"#;

    #[test]
    fn d34_a_bit1_pull_back_waits_for_clear_retries_once_and_goes_on() {
        // Run 0 is pulled back on bit 1; bit 1 reads set, set, clear; run 0 is retried (a fresh execution) and passes;
        // the set goes on to run 1.
        let (r, seen, _) = run_bit1(
            2,
            vec![bit1_fake(BIT1_PULLED, &[2, 2, 0]), fake(DONE), fake(DONE)],
        );
        assert_eq!(
            seen,
            vec![
                ("set-run-0".to_owned(), 1),
                ("set-run-0".to_owned(), 2),
                ("set-run-1".to_owned(), 1)
            ],
            "{r:?}"
        );
        assert_eq!(r.len(), 2);
        assert!(
            r[0].retried && r[0].stop.is_none() && r[0].outcome == Outcome::Pass,
            "{r:?}"
        );
        let w = &r[0].bit1_waits[0];
        assert!(w.cleared, "{w:?}");
        assert_eq!(
            w.samples.iter().map(|s| s.1).collect::<Vec<_>>(),
            vec![Some(2), Some(2), Some(0)]
        );
        assert!(r[1].bit1_waits.is_empty() && !r[1].retried);
        // A run refused at start while bit 1 was set waits the same way and runs once it clears.
        let (r, seen, _) = run_bit1(1, vec![bit1_fake(BIT1_REFUSED, &[2, 0]), fake(DONE)]);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(r[0].retried && r[0].stop.is_none(), "{r:?}");
    }

    #[test]
    fn d34_no_clear_within_the_bound_or_a_second_bit1_end_stops_the_set() {
        // Bit 1 never clears within 30 s: no retry, the set stops, naming the bound; run 1 never runs.
        let (r, seen, t) = run_bit1(
            2,
            vec![bit1_fake(BIT1_PULLED, &[2, 2, 2, 2, 2]), fake(DONE)],
        );
        assert_eq!(seen, vec![("set-run-0".to_owned(), 1)]);
        assert!(!r[0].retried && !r[0].bit1_waits[0].cleared, "{r:?}");
        assert_eq!(r[0].bit1_waits[0].samples.len(), 4, "{:?}", r[0].bit1_waits);
        let why = r[0].stop.clone().unwrap_or_default();
        assert!(
            why.contains("pull-back: nvme-critical-warning-over-temperature")
                && why.contains("did not clear within 30 s"),
            "{why}"
        );
        assert!(
            t.fakes[1].log.lock().unwrap().is_empty(),
            "no retry was sent"
        );
        // The retry ends on bit 1 again: the set stops after it (one retry only).
        let (r, seen, _) = run_bit1(
            2,
            vec![bit1_fake(BIT1_PULLED, &[0]), fake(BIT1_PULLED), fake(DONE)],
        );
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(r[0].retried, "{r:?}");
        assert!(
            r[0].stop
                .as_deref()
                .is_some_and(|s| s.ends_with("(again after the bit-1 retry)")),
            "{r:?}"
        );
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn d34_the_wait_records_its_timeline_and_keeps_its_bound() {
        let policy = Bit1WaitPolicy {
            max_s: 30.0,
            every_s: 10.0,
        };
        // A clock that moves: samples at 0, 10, 20 s; clear at the third.
        let mut f = bit1_fake(DONE, &[2, 2, 0, 2]);
        let clock = StepClock(std::cell::Cell::new(1000.0));
        let w = wait_bit1(&mut f, &clock, &policy);
        assert!(w.cleared);
        assert_eq!(
            w.samples,
            vec![(1000.0, Some(2)), (1010.0, Some(2)), (1020.0, Some(0))]
        );
        assert_eq!((w.started_s, w.ended_s), (1000.0, 1020.0));
        // A stalled clock still ends the wait at the bound (by the time slept): 4 samples, not cleared.
        let mut f = bit1_fake(DONE, &[2; 10]);
        let w = wait_bit1(&mut f, &FixedClock, &policy);
        assert!(!w.cleared);
        assert_eq!(w.samples.len(), 4, "{w:?}");
        // An unreadable smart-log never counts as clear.
        let mut f = fake(DONE);
        f.reachable = false;
        let w = wait_bit1(&mut f, &FixedClock, &policy);
        assert!(!w.cleared && w.samples.is_empty(), "{w:?}");
    }

    #[test]
    fn d34_other_stops_are_unchanged() {
        // PRESERVE the old rule: a pull-back on any other signal, and a D33 drive-failure abort, stop at once with
        // no bit-1 wait and no retry.
        for end in [
            r#"{"kind":"PulledBack","trigger":"kernel-thermal-message","source":"kernel-log"}"#,
            r#"{"kind":"Aborted","trigger":"nvme-critical-warning-reliability","source":"nvme-smart-log"}"#,
            r#"{"kind":"StartFailed","reason":"bad definition"}"#,
        ] {
            let (r, seen, _) = run_bit1(2, vec![bit1_fake(end, &[0]), fake(DONE), fake(DONE)]);
            assert_eq!(seen, vec![("set-run-0".to_owned(), 1)], "{end}");
            assert!(
                r[0].bit1_waits.is_empty() && !r[0].retried && r[0].stop.is_some(),
                "{end}: {r:?}"
            );
        }
    }

    #[test]
    fn stop_reason_names_every_stopping_end_and_lets_results_through() {
        let done = r#"{"kind":"Completed","exit_code":0}"#;
        // PRESERVE: a completed run on a healthy card continues, whether it passed or failed its assertions.
        for (end, stdout) in [
            (done, "nv-stx-agent 0.1.0 (build ab12)\n"),
            (done, "something else\n"),
        ] {
            let mut f = fake(end);
            f.stdout_file = stdout.into();
            let x = execute(&plan(), &mut f, &FixedClock, &|_| {
                Ok(b"\x7fELF-binary".to_vec())
            });
            let r = assemble(&plan(), &x);
            assert_eq!(stop_reason(&x, &r), None, "{end} {:?}", r.outcome);
        }
        // DENY: every stopping end reason stops, naming its trigger.
        for (end, want) in [
            (
                r#"{"kind":"PulledBack","trigger":"nvme-warning-temperature-time","source":"nvme-smart-log"}"#,
                "pull-back: nvme-warning-temperature-time@nvme-smart-log",
            ),
            (
                r#"{"kind":"Aborted","trigger":"oom-kill","source":"kernel-log"}"#,
                "abort: oom-kill@kernel-log",
            ),
            (r#"{"kind":"HeartbeatLost"}"#, "heartbeat lost"),
            // The runner's guard probe counts a run cut at its maximum duration as unhealthy, so it stops too.
            (r#"{"kind":"MaxDuration"}"#, "unhealthy probe: card-guard"),
            (
                r#"{"kind":"StartFailed","reason":"bad definition"}"#,
                "guard start failed: bad definition",
            ),
        ] {
            let mut f = fake(end);
            let x = execute(&plan(), &mut f, &FixedClock, &|_| {
                Ok(b"\x7fELF-binary".to_vec())
            });
            let r = assemble(&plan(), &x);
            assert_eq!(stop_reason(&x, &r).as_deref(), Some(want), "{end}");
        }
        // DENY: an unreachable card is a transport stop.
        let mut f = fake(done);
        f.reachable = false;
        let x = execute(&plan(), &mut f, &FixedClock, &|_| {
            Ok(b"\x7fELF-binary".to_vec())
        });
        let r = assemble(&plan(), &x);
        assert!(
            stop_reason(&x, &r).is_some_and(|s| s.starts_with("transport:")),
            "{:?}",
            stop_reason(&x, &r)
        );
        // DENY: a completed run on an unhealthy card stops the set (the next run would start on a dirty card).
        let mut f = fake(done);
        f.card_probe =
            br#"[{"name":"no-stray-processes","result":{"status":"Unhealthy","reason":"pid 42"}}]"#
                .to_vec();
        let x = execute(&plan(), &mut f, &FixedClock, &|_| {
            Ok(b"\x7fELF-binary".to_vec())
        });
        let r = assemble(&plan(), &x);
        let why = stop_reason(&x, &r).unwrap_or_default();
        assert!(
            why.contains("no-stray-processes") || why.starts_with("harness:"),
            "{why}"
        );
    }

    #[test]
    fn run_set_stops_after_the_first_stopping_run() {
        let done = r#"{"kind":"Completed","exit_code":0}"#;
        let pulled = r#"{"kind":"PulledBack","trigger":"nvme-t2-time","source":"nvme-smart-log"}"#;
        // PRESERVE: three completing runs all run, none stops the set.
        let (plans, mut t) = set_of(vec![fake(done), fake(done), fake(done)]);
        let (r, seen) = run_all(&plans, &mut t);
        assert_eq!(seen, vec!["set-run-0", "set-run-1", "set-run-2"]);
        assert!(
            r.iter()
                .all(|s| s.stop.is_none() && s.outcome == Outcome::Pass),
            "{r:?}"
        );
        // DENY: run 1 pulls back; run 2 never reaches the card.
        let (plans, mut t) = set_of(vec![fake(done), fake(pulled), fake(done)]);
        let (r, seen) = run_all(&plans, &mut t);
        assert_eq!(seen, vec!["set-run-0", "set-run-1"]);
        assert_eq!(r.len(), 2);
        assert_eq!(
            r[1].stop.as_deref(),
            Some("pull-back: nvme-t2-time@nvme-smart-log")
        );
        assert!(
            t.fakes[2].log.lock().unwrap().is_empty(),
            "the third run sent no card command"
        );
        // DENY: an unreachable card on run 0 stops the set at once.
        let mut down = fake(done);
        down.reachable = false;
        let (plans, mut t) = set_of(vec![down, fake(done)]);
        let (r, seen) = run_all(&plans, &mut t);
        assert_eq!(seen, vec!["set-run-0"]);
        assert!(
            r[0].stop
                .as_deref()
                .is_some_and(|s| s.starts_with("transport:"))
        );
        assert!(t.fakes[1].log.lock().unwrap().is_empty());
    }

    #[test]
    fn provenance_mismatch_refused_before_any_card_command() {
        let bin = b"\x7fELF-binary".to_vec();
        let rev = "ec61958444a706acdff8439b87792cfbe792bdf3";
        // PRESERVE: matching digests and git SHA proceed to a Pass.
        let p = with_provenance(&bin, rev);
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(bin.clone()));
        assert!(x.transport_error.is_none(), "{:?}", x.transport_error);
        assert_eq!(assemble(&p, &x).outcome, Outcome::Pass);
        // DENY: a binary that is not the recorded build is never copied.
        let p = with_provenance(b"another build", rev);
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(bin.clone()));
        assert!(
            x.transport_error
                .as_deref()
                .unwrap()
                .starts_with("provenance:")
        );
        assert!(f.log.lock().unwrap().is_empty(), "no card command");
        // DENY: provenance for another commit.
        let p = with_provenance(&bin, "0000000000000000000000000000000000000000");
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(bin.clone()));
        assert!(x.transport_error.unwrap().contains("git_sha differs"));
    }

    #[test]
    fn card_plan_without_provenance_refused_off_card_dry_run_accepted() {
        // XO decision, 1 November 2026: every card run carries build provenance; an off-card dry run may omit it.
        let bin = b"\x7fELF-binary".to_vec();
        let needs = |e: &Vec<String>| e.iter().any(|m| m.contains("needs build provenance"));
        // DENY: a card plan without provenance fails validation, and execute sends nothing to the card.
        let p = plan();
        assert!(p.provenance.is_none());
        assert!(needs(&validate_plan(&p, Target::Card).unwrap_err()));
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.card = true;
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(bin.clone()));
        assert!(
            x.transport_error
                .as_deref()
                .unwrap()
                .contains("needs build provenance"),
            "{:?}",
            x.transport_error
        );
        assert!(f.log.lock().unwrap().is_empty(), "DENY: no card command");
        assert_ne!(assemble(&p, &x).outcome, Outcome::Pass);
        // DENY (fail closed): a transport that does not declare its target is a card.
        struct Undeclared;
        impl Transport for Undeclared {
            fn run_script(&mut self, _: &str) -> std::io::Result<ScriptOutput> {
                panic!("must not reach the card")
            }
            fn stream(&mut self, _: &str) -> std::io::Result<Session> {
                panic!("must not reach the card")
            }
        }
        assert_eq!(Undeclared.target(), Target::Card);
        let x = execute(&p, &mut Undeclared, &FixedClock, &|_| Ok(bin.clone()));
        assert!(
            x.transport_error
                .unwrap()
                .contains("needs build provenance")
        );
        // PRESERVE: the same plan as an off-card dry run runs to a Pass without provenance.
        assert!(validate_plan(&p, Target::OffCardDryRun).is_ok());
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(bin.clone()));
        assert!(x.transport_error.is_none(), "{:?}", x.transport_error);
        assert_eq!(assemble(&p, &x).outcome, Outcome::Pass, "PRESERVE");
        // PRESERVE: a card plan with provenance passes validation and runs to a Pass on the card target.
        let p = with_provenance(&bin, &p.source_revision.clone());
        assert!(validate_plan(&p, Target::Card).is_ok());
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.card = true;
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(bin.clone()));
        assert!(x.transport_error.is_none(), "{:?}", x.transport_error);
        assert_eq!(assemble(&p, &x).outcome, Outcome::Pass, "PRESERVE");
    }

    #[test]
    fn lost_stream_waits_for_the_guard_before_touching_the_scratch_dir() {
        // The D1 card-window finding: after an SSH loss the guard keeps running until its heartbeat timeout; probing,
        // fetching or `rm -rf` before then races it and deletes its result.
        let mut p = plan();
        p.guard.heartbeat_timeout_s = 1;
        p.guard.grace_s = 0;
        p.heartbeat_every_s = 0.2;
        let mut f = fake("{}");
        f.guard_lines = vec!["card-guard: starting".into()]; // the stream ends without a result
        f.guard_alive_for = Some(Duration::from_millis(1500)); // the simulated guard lives 1.5 s after the stream opens
        let t = std::time::Instant::now();
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(vec![1, 2]));
        assert_eq!(
            *f.touched_live_guard.lock().unwrap(),
            0,
            "DENY: no probe, fetch or rm -rf of the scratch dir while the guard still runs in it"
        );
        assert!(
            t.elapsed() >= settle_after_lost_stream(&p.guard),
            "the runner waited it out"
        );
        let log = f.log.lock().unwrap();
        assert!(
            log.iter().any(|s| s.contains("card-guard probe"))
                && log.last().unwrap().starts_with("rm -rf -- "),
            "PRESERVE: the post-run probes, fetch and cleanup still run afterwards"
        );
        assert_eq!(assemble(&p, &x).outcome, Outcome::HarnessFailure);
    }

    #[test]
    fn plan_bounds_the_cut_the_settle_wait_and_the_provenance_status() {
        // PRESERVE: the in-range forms the D1 plans use are accepted.
        let mut ok = plan();
        ok.cut_stream_after_s = Some(10.0);
        ok.provenance = Some(BuildProvenance {
            status: PROVENANCE_INTERIM.into(),
            builder_host: "b".into(),
            rustc_v: "r".into(),
            git_sha: ok.source_revision.clone(),
            binaries: vec![],
        });
        ok.guard.heartbeat_timeout_s = MAX_SETTLE_PART_S;
        ok.heartbeat_every_s = 5.0;
        assert!(
            validate_plan(&ok, Target::OffCardDryRun).is_ok(),
            "{:?}",
            validate_plan(&ok, Target::OffCardDryRun)
        );
        // DENY: a cut that would panic Duration::from_secs_f64, never fire, or fire at once.
        for c in [1e300, f64::NAN, 0.0, -1.0, 60.0] {
            let mut p = ok.clone();
            p.cut_stream_after_s = Some(c);
            assert!(
                validate_plan(&p, Target::OffCardDryRun).is_err(),
                "cut {c} accepted"
            );
        }
        // DENY: an unbounded settle wait, and a provenance status other than the interim one.
        let mut p = ok.clone();
        p.guard.grace_s = MAX_SETTLE_PART_S + 1;
        assert!(validate_plan(&p, Target::OffCardDryRun).is_err());
        let mut p = ok.clone();
        p.guard.heartbeat_timeout_s = u64::MAX;
        assert!(validate_plan(&p, Target::OffCardDryRun).is_err());
        assert_eq!(
            settle_after_lost_stream(&p.guard),
            Duration::from_secs(u64::MAX),
            "saturates, never wraps"
        );
        let mut p = ok;
        if let Some(pv) = p.provenance.as_mut() {
            pv.status = "release".into();
        }
        assert!(validate_plan(&p, Target::OffCardDryRun).is_err());
    }

    #[test]
    fn qualification_cut_is_always_harness_failure_never_pass() {
        let mut p = plan();
        p.cut_stream_after_s = Some(0.01);
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(vec![1, 2]));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            *f.cuts.lock().unwrap(),
            1,
            "the driver cut its own client once"
        );
        let mut r = assemble(&p, &x);
        r.secrets_removed = true;
        assert_eq!(
            r.outcome,
            Outcome::HarnessFailure,
            "even though the guard completed"
        );
        assert!(r.harness_failure.unwrap().starts_with("qualification:"));
        assert!(
            validate(&{
                let mut r2 = assemble(&p, &x);
                r2.secrets_removed = true;
                r2
            })
            .is_valid()
        );
        // Without the cut, the same execution is a Pass (paired positive).
        assert_eq!(
            go(&mut fake(r#"{"kind":"Completed","exit_code":0}"#)).outcome,
            Outcome::Pass
        );
    }

    #[test]
    fn base64_roundtrip_and_rfc3339() {
        for n in [0usize, 1, 2, 3, 57, 58, 1000] {
            let d: Vec<u8> = (0..n).map(|i| (i * 31 % 256) as u8).collect();
            assert_eq!(base64_decode(&base64(&d)).unwrap(), d, "{n}");
        }
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert!(base64_decode("TW!u").is_none());
        assert_eq!(rfc3339(0.0), "1970-01-01T00:00:00.000Z");
        // `date -u -d @1793451074` = 2026-10-31T12:51:14Z.
        assert_eq!(rfc3339(1_793_451_074.5), "2026-10-31T12:51:14.500Z");
    }

    /// LocalTransport: `bash -s` on the host, proving that the heartbeat lines reach the program the script
    /// `exec`s (bash reads a piped script byte by byte) and that EOF reaches it after the result.
    #[test]
    fn local_bash_stream_delivers_heartbeats_to_the_execd_program() {
        use std::process::{Command, Stdio};
        let mut child = Command::new("bash")
            .arg("-s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("bash is part of the test harness (V0)");
        let mut stdin = child.stdin.take().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        // The stub guard counts heartbeat lines until EOF, then prints its count.
        stdin
            .write_all(b"exec sh -c 'n=0; while read l; do n=$((n+1)); [ $n -eq 3 ] && echo got3; done; echo eof-after-$n'\n")
            .unwrap();
        for _ in 0..3 {
            stdin.write_all(b"hb\n").unwrap();
        }
        drop(stdin);
        let out: Vec<String> = stdout.lines().map(|l| l.unwrap()).collect();
        assert_eq!(out, vec!["got3".to_owned(), "eof-after-3".to_owned()]);
        assert!(child.wait().unwrap().success());
    }

    /// A card filesystem for the staging scripts: interprets exactly the commands `stage_file` and `unstage` send.
    #[derive(Default)]
    struct CardFs {
        files: std::collections::BTreeMap<String, Vec<u8>>,
        /// Deliver only half of this chunk (0-based), as a broken transfer would.
        short_chunk: Option<usize>,
        chunks_seen: usize,
    }

    impl Transport for CardFs {
        fn run_script(&mut self, s: &str) -> std::io::Result<ScriptOutput> {
            let ok = |out: String| {
                Ok(ScriptOutput {
                    status: Some(0),
                    stdout: out.into_bytes(),
                    stderr: vec![],
                })
            };
            let arg = |prefix: &str| -> String {
                s.lines()
                    .find_map(|l| l.strip_prefix(prefix))
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .to_owned()
            };
            if s.contains(": > ") {
                self.files.insert(arg(": > "), Vec::new());
                return ok(String::new());
            }
            if s.contains("base64 -d >> ") {
                let part = arg("base64 -d >> ");
                let b64 = s
                    .split("<<'NVSTX_B64'\n")
                    .nth(1)
                    .unwrap()
                    .split("\nNVSTX_B64")
                    .next()
                    .unwrap();
                let mut bytes = base64_decode(b64).unwrap();
                if self.short_chunk == Some(self.chunks_seen) {
                    bytes.truncate(bytes.len() / 2);
                }
                self.chunks_seen += 1;
                let f = self.files.get_mut(&part).unwrap();
                f.extend_from_slice(&bytes);
                return ok(format!("{}\n", f.len()));
            }
            if s.contains("\nmv ") || s.starts_with("set -e\nchmod") {
                let mv: Vec<&str> = s
                    .lines()
                    .find(|l| l.starts_with("mv "))
                    .unwrap()
                    .split(' ')
                    .collect();
                let data = self.files.remove(mv[1]).unwrap();
                let d = sha256_hex(&data);
                self.files.insert(mv[2].to_owned(), data);
                return ok(format!("{d}  {}\n", mv[2]));
            }
            if let Some(rest) = s.strip_prefix("rm -f -- ") {
                for p in rest.split_whitespace() {
                    self.files.remove(p);
                }
                return ok(String::new());
            }
            if let Some(rest) = s.strip_prefix("rm -rf -- ") {
                let dir = rest.split_whitespace().next().unwrap().to_owned();
                self.files.retain(|k, _| !k.starts_with(&format!("{dir}/")));
                return ok("stage-removed\n".into());
            }
            panic!("CardFs: unexpected script {s}");
        }
        fn stream(&mut self, _: &str) -> std::io::Result<Session> {
            Err(std::io::Error::other("CardFs has no stream"))
        }
    }

    const STAGE: &str = "/mnt/kingston1tb/nv-stx-stage-w3";
    const MOUNT: &str = "/mnt/kingston1tb";

    #[test]
    fn stage_reassembles_chunks_and_unstage_removes_the_directory() {
        let data: Vec<u8> = (0u8..=250).cycle().take(1000).collect();
        let mut c = CardFs::default();
        // PRESERVE: 7 chunks of 150 bytes arrive in order and reassemble byte-exactly.
        let d = stage_file(&mut c, STAGE, MOUNT, "tikv-server", &data, 150).unwrap();
        assert_eq!(d, sha256_hex(&data));
        assert_eq!(c.chunks_seen, 7);
        assert_eq!(c.files.get(&format!("{STAGE}/tikv-server")), Some(&data));
        unstage(&mut c, STAGE, MOUNT).unwrap();
        assert!(c.files.is_empty(), "the staging directory is gone");
    }

    #[test]
    fn a_short_chunk_fails_staging_and_leaves_no_file() {
        let data = vec![7u8; 1000];
        let mut c = CardFs {
            short_chunk: Some(2),
            ..Default::default()
        };
        // DENY: the size reported after chunk 2 does not match what was sent: staging stops, nothing is left.
        let e = stage_file(&mut c, STAGE, MOUNT, "pd-server", &data, 300).unwrap_err();
        assert!(e.contains("did not arrive whole"), "{e}");
        assert_eq!(c.chunks_seen, 3, "no chunk is sent after the bad one");
        assert!(c.files.is_empty(), "the partial file is removed");
    }

    #[test]
    fn staging_and_unstaging_only_touch_nv_stx_stage_dirs_on_the_data_disk() {
        assert!(is_stage_dir(STAGE, MOUNT), "PRESERVE");
        assert!(is_stage_dir(
            "/mnt/kingston1tb/w3/nv-stx-stage-x",
            "/mnt/kingston1tb/"
        ));
        for bad in [
            "/home/ubuntu/nv-stx-stage-w3",      // boot SSD (D24)
            "/mnt/kingston1tb2/nv-stx-stage-w3", // a prefix, not the mount
            "/mnt/kingston1tb/../etc/nv-stx-stage-w3",
            "/mnt/kingston1tb/nv-stx-stage-",
            "/mnt/kingston1tb/data",
            "/mnt/kingston1tb",
            "mnt/kingston1tb/nv-stx-stage-w3",
            "/mnt/kingston1tb/nv stx/nv-stx-stage-w3",
        ] {
            assert!(!is_stage_dir(bad, MOUNT), "{bad} accepted");
        }
        let mut c = CardFs::default();
        assert!(stage_file(&mut c, "/home/ubuntu/nv-stx-stage-w3", MOUNT, "x", b"x", 10).is_err());
        assert!(unstage(&mut c, "/mnt/kingston1tb", MOUNT).is_err());
        assert!(c.files.is_empty() && c.chunks_seen == 0, "nothing was sent");
    }

    fn staged_plan() -> RunPlan {
        let mut p = plan();
        p.guard.data_mount = Some(MOUNT.into());
        p.artifacts[1].staged = Some(format!("{STAGE}/nv-stx-agent"));
        p
    }

    #[test]
    fn plan_validation_confines_staged_paths_to_the_data_disk() {
        assert!(
            validate_plan(&staged_plan(), Target::OffCardDryRun).is_ok(),
            "PRESERVE"
        );
        let mut p = staged_plan();
        p.guard.data_mount = None;
        assert!(
            validate_plan(&p, Target::OffCardDryRun).is_err(),
            "no data disk: no staging"
        );
        for bad in [
            format!("{STAGE}/other-name"),
            "/home/ubuntu/nv-stx-stage-w3/nv-stx-agent".to_owned(),
            "/mnt/kingston1tb/nv-stx-agent".to_owned(),
            "/mnt/kingston1tb/nv-stx-stage-w3/../nv-stx-agent".to_owned(),
        ] {
            let mut p = staged_plan();
            p.artifacts[1].staged = Some(bad.clone());
            assert!(
                validate_plan(&p, Target::OffCardDryRun).is_err(),
                "{bad} accepted"
            );
        }
    }

    #[test]
    fn a_staged_artifact_is_copied_on_the_card_and_refused_when_it_changed() {
        let local = b"\x7fELF-binary".to_vec();
        // PRESERVE: the staged copy matches the local, provenance-checked file: no base64 copy of it, run passes.
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.staged_digest = Some(sha256_hex(&local));
        let p = staged_plan();
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(local.clone()));
        assert!(x.transport_error.is_none(), "{:?}", x.transport_error);
        let log = f.log.lock().unwrap().clone();
        assert!(
            log.iter()
                .any(|s| s.contains(&format!("cp -- {STAGE}/nv-stx-agent ")))
        );
        assert!(
            !log.iter()
                .any(|s| s.contains("nv-stx-agent.part <<'NVSTX_B64'")),
            "the staged artifact is not copied again"
        );
        assert!(
            x.artifacts
                .iter()
                .any(|a| a.name == "nv-stx-agent" && a.sha256 == sha256_hex(&local))
        );
        // DENY: the staged copy no longer matches: refused before the workload starts.
        let mut f = fake(r#"{"kind":"Completed","exit_code":0}"#);
        f.staged_digest = Some("0".repeat(64));
        let x = execute(&p, &mut f, &FixedClock, &|_| Ok(local.clone()));
        assert!(
            x.transport_error
                .as_deref()
                .is_some_and(|e| e.contains("not the recorded build")),
            "{:?}",
            x.transport_error
        );
        assert!(
            !f.log
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.contains("card-guard run")),
            "no workload command after a bad staged copy"
        );
    }
}
