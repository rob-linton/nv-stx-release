//! Evidence contract: the run record `nv-stx.evidence.run.v1`, the five outcomes and the classification rules of
//! SEAM-01 §3.20 (WP-M0-03 task 1). `schemas/evidence/run-record.v1.schema.json` documents the same shape;
//! [`validate`] is the normative checker that `cargo xtask evidence validate` runs on every committed record.
//!
//! A record states the outcome the harness recorded. [`validate`] rejects a record whose outcome the rules do not
//! permit (for example `Pass` with an unhealthy probe), so a contaminated run can never be committed as evidence.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::future::Future;

/// Schema ID of a run record.
pub const RUN_RECORD: &str = "nv-stx.evidence.run.v1";

/// Registered `dev_limitations` strings (SEAM-01 §3.20 vocabulary; append-only).
pub const DEV_LIMITATIONS: &[&str] = &[
    "single-card",
    "no-bf4",
    "data-disk-nvme-of-host-exported",
    "port-to-port-loopback",
    "clock-set-from-host",
    "thermal-guarded",
    "colocated-processes",
    "unsigned-development",
    "debug-build",
    "doca-3.0.0058-dev-only",
    "doca-3.5.0098-dev-only",
    "host-attached-unqualified-client",
    "emmc-dev-flush-smoke",
    "development-mode",
    "bf3-profile-unqualified",
    "kms-custody-colocated-dev",
    "single-member-tikv",
    // SEAM-01 INV-WS-54: generic-host evidence vocabulary (0.14 §3.22, D35).
    "ephemeral-instance-store",
    "no-encryption-at-rest",
    "crash-consistency-only",
    "virtualized-host",
];

/// Registered generic-host classes (SEAM-01 §3.22; SEAM-19 §3.28.1; append-only).
pub const HOST_CLASSES: &[&str] = &["generic-x86_64-nvme", "generic-aarch64-nvme"];

/// Registered `target.virtualization` values (SEAM-01 §3.22).
pub const VIRTUALIZATION: &[&str] = &["metal", "virtual"];

/// Registered `target.write_cache` values (SEAM-01 §3.22): the data device's volatile write cache as observed.
pub const WRITE_CACHE: &[&str] = &["enabled", "disabled", "not-exposed"];

/// Registered run `labels` (SEAM-01 §3.20 vocabulary; append-only).
pub const LABELS: &[&str] = &["throttled"];

/// The five reported outcome classes (SEAM-01 §3.20; INV-WS-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Outcome {
    /// Every assertion held on a healthy harness.
    Pass,
    /// The system under test violated its contract; never relabelled (MVP §18 L1289).
    ProductFailure,
    /// The driver, a fixture or the harness environment failed; NO DATA weight (OD-WS-17 default (a)).
    HarnessFailure,
    /// The capability or hardware is not present; never a pass.
    Unsupported,
    /// A pre/post health gate failed, or the intended guard or path was not reached.
    NoData,
}

impl Outcome {
    /// True for the two classes with NO DATA weight (SEAM-01 OD-WS-17 default (a)).
    pub fn is_no_data_weight(self) -> bool {
        matches!(self, Outcome::NoData | Outcome::HarnessFailure)
    }
}

/// Test level (brief §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    /// Host unit test.
    Unit,
    /// Byte-level golden fixture.
    GoldenFixture,
    /// One physical card.
    RealCard,
    /// More than one physical card.
    MultiCard,
    /// One generic host (SEAM-01 §3.22, D35.3): its own evidence class, never card evidence.
    GenericHost,
    /// More than one generic host (SEAM-01 §3.22, D35.3).
    MultiHost,
}

impl Level {
    /// True for the generic-host evidence class (SEAM-01 INV-WS-54).
    pub fn is_generic_host(self) -> bool {
        matches!(self, Level::GenericHost | Level::MultiHost)
    }
}

/// What a run is for (SEAM-01 §3.20 "Run purpose", 0.6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// Evidence for the CTs in `ct_ids` (the default, and the meaning of every record written before 0.6).
    #[default]
    Ct,
    /// Qualifies the harness, a tool or a platform fact named in `qualifies`; claims no CT.
    Qualification,
}

/// `WP-…`, `M0-F…`, `OD-…` or `EX-…` followed by upper-case letters, digits and `-` (SEAM-01 §3.20, 0.6).
pub fn is_qualification_ref(s: &str) -> bool {
    ["WP-", "M0-F", "OD-", "EX-"].iter().any(|p| {
        s.strip_prefix(p).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        })
    })
}

/// SEAM-01 INV-WS-48: the purpose rule shared by run records and run plans.
pub fn purpose_errors(purpose: Purpose, ct_ids: &[String], qualifies: &[String]) -> Vec<String> {
    let mut e = Vec::new();
    match purpose {
        Purpose::Ct => {
            if ct_ids.is_empty() {
                e.push("ct_ids is empty: a ct run names the CTs it covers".to_owned());
            }
            if !qualifies.is_empty() {
                e.push(
                    "qualifies is set on a ct run (only qualification runs name what they qualify)"
                        .to_owned(),
                );
            }
        }
        Purpose::Qualification => {
            if !ct_ids.is_empty() {
                e.push("ct_ids is set on a qualification run: it claims no CT".to_owned());
            }
            if qualifies.is_empty() {
                e.push(
                    "qualifies is empty: a qualification run names what it qualifies".to_owned(),
                );
            }
            for q in qualifies {
                if !is_qualification_ref(q) {
                    e.push(format!(
                        "qualifies entry `{q}` is not a WP-, M0-F, OD- or EX- reference"
                    ));
                }
            }
        }
    }
    for id in ct_ids {
        if !is_ct_id(id) {
            e.push(format!("ct_id `{id}` is not CT-<CODE>-<NN>"));
        }
    }
    e
}

/// Assertion polarity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Polarity {
    /// The operation must succeed with real content.
    Positive,
    /// The operation must be refused by its guard.
    Negative,
}

/// Pairing of a negative assertion with its positive (MVP §18 L1286, L1291; INV-WS-43).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pairing {
    /// Denied versus permitted on the same fixture.
    DeniedVsPermittedSameFixture,
    /// Expired or revoked versus valid credential or lease.
    ExpiredOrRevokedVsValid,
    /// Injected corruption or failure versus an intact round trip.
    InjectedFailureVsIntactRoundTrip,
}

/// How a negative assertion was shown able to fail (never by disabling production security).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Falsification {
    /// A deliberately broken test double.
    BrokenDouble,
    /// A deliberate omission of the guarded input.
    DeliberateOmission,
    /// A known-invalid input.
    KnownInvalid,
}

/// Result of one health probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", deny_unknown_fields)]
pub enum ProbeResult {
    /// The probe passed. An empty struct variant, not a unit variant, so `deny_unknown_fields` also rejects
    /// `{"status": "Healthy", "reason": ...}` (serde does not check extra fields on internally tagged unit variants).
    Healthy {},
    /// The probe ran and found a problem.
    Unhealthy {
        /// What was wrong.
        reason: String,
    },
    /// The probe could not reach its target.
    Unreachable {
        /// The transport that failed.
        transport: String,
    },
}

/// A named probe result in `health_pre` / `health_post`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRecord {
    /// Probe name (for example `card-ssh`, `clock-offset`, `boot-nvme-present`).
    pub name: String,
    /// Its result.
    pub result: ProbeResult,
}

/// A health probe run before and after every trusted run (INV-WS-24).
pub trait HealthProbe: Send + Sync {
    /// Stable probe name, recorded in [`ProbeRecord::name`].
    fn name(&self) -> &'static str;
    /// Runs the probe.
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send;
}

/// An artifact the run used, from its build record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    /// Artifact name.
    pub name: String,
    /// SHA-256 of the artifact.
    pub sha256: String,
    /// GNU build-id, when the artifact is an ELF file.
    #[serde(default)]
    pub build_id: Option<String>,
}

/// The target the run executed on; only observed values are recorded.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetProfile {
    /// Card model (for example `BF3 B3220`).
    #[serde(default)]
    pub card_model: Option<String>,
    /// Part number.
    #[serde(default)]
    pub part: Option<String>,
    /// NIC firmware.
    #[serde(default)]
    pub firmware: Option<String>,
    /// BSP version.
    #[serde(default)]
    pub bsp: Option<String>,
    /// DOCA version.
    #[serde(default)]
    pub doca: Option<String>,
    /// Kernel release.
    #[serde(default)]
    pub kernel: Option<String>,
    /// glibc version.
    #[serde(default)]
    pub glibc: Option<String>,
    /// Page size in bytes.
    #[serde(default)]
    pub page_size: Option<u32>,
    /// Node ID, once enrolled.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Mode (`production`, `development`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Mode epoch.
    #[serde(default)]
    pub mode_epoch: Option<u64>,
    /// Generic-host class ([`HOST_CLASSES`]); generic-host levels only (SEAM-01 §3.22).
    #[serde(default)]
    pub host_class: Option<String>,
    /// Cloud instance type, when the host is one (for example an EC2 type).
    #[serde(default)]
    pub instance_type: Option<String>,
    /// `metal` or `virtual` ([`VIRTUALIZATION`]).
    #[serde(default)]
    pub virtualization: Option<String>,
    /// The data device's volatile write cache as observed ([`WRITE_CACHE`]).
    #[serde(default)]
    pub write_cache: Option<String>,
}

/// One card or node actually used (CPD §6 L267).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRef {
    /// Card identity (for example `fsp01-bf3`).
    pub card: String,
    /// Role it played.
    pub role: String,
    /// Fabric or link used, when any.
    #[serde(default)]
    pub fabric: Option<String>,
}

/// A fixture identity and seed (MVP §18 L1289).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRef {
    /// Fixture identity.
    pub id: String,
    /// Seed, when the fixture is generated.
    #[serde(default)]
    pub seed: Option<String>,
}

/// A raw result kept in the repository (Git LFS above 1 MiB, OD-WS-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    /// Repository path.
    pub path: String,
    /// SHA-256 of the file.
    pub sha256: String,
    /// Size in bytes.
    pub bytes: u64,
}

/// Run start and end on the driver host, RFC 3339 UTC (`...Z`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamps {
    /// Start.
    pub started_utc: String,
    /// End.
    pub ended_utc: String,
}

/// The card clock, recorded with its sync state and never trusted for ordering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardClock {
    /// Card minus driver, in seconds.
    pub offset_s: f64,
    /// Sync state (for example `set-from-host`, `ntp`, `unsynchronised`).
    pub sync: String,
}

/// A fault-injection run (MVP §18 L1289; INV-WS-43).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultRecord {
    /// The injected fault.
    pub fault: String,
    /// ID of the passing positive assertion that reached the intended path before the fault.
    pub positive_precheck: String,
}

/// One assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionRecord {
    /// Assertion ID, unique in the record.
    pub id: String,
    /// Positive or negative.
    pub polarity: Polarity,
    /// Required when negative.
    #[serde(default)]
    pub pairing: Option<Pairing>,
    /// ID of the paired positive; required when negative.
    #[serde(default)]
    pub paired_positive: Option<String>,
    /// The guard that must reject (SEAM-20 error detail); required when negative.
    #[serde(default)]
    pub expected_guard: Option<String>,
    /// The guard that actually rejected; `None` for an empty response.
    #[serde(default)]
    pub observed_guard: Option<String>,
    /// Falsification step; required when negative.
    #[serde(default)]
    pub falsified_by: Option<Falsification>,
    /// The assertion held.
    pub passed: bool,
}

/// `nv-stx.evidence.run.v1` (SEAM-01 §3.20).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    /// Schema ID, always [`RUN_RECORD`].
    pub schema: String,
    /// Run identifier.
    pub run_id: String,
    /// CT IDs this run covers; empty exactly when `purpose` is `Qualification`.
    pub ct_ids: Vec<String>,
    /// What the run is for (absent = `Ct`, the pre-0.6 meaning).
    #[serde(default)]
    pub purpose: Purpose,
    /// Qualification runs only: what is qualified (`WP-…`, `M0-F…`, `OD-…`, `EX-…`).
    #[serde(default)]
    pub qualifies: Vec<String>,
    /// Test level.
    pub level: Level,
    /// Recorded outcome.
    pub outcome: Outcome,
    /// Git commit of the source under test (40 lower-case hex).
    pub source_revision: String,
    /// Artifacts used.
    pub artifacts: Vec<ArtifactRef>,
    /// Target profile, for card runs.
    #[serde(default)]
    pub target: Option<TargetProfile>,
    /// Registered development limitations.
    pub dev_limitations: Vec<String>,
    /// Registered run labels (`throttled`).
    #[serde(default)]
    pub labels: Vec<String>,
    /// Cards, roles and fabric actually used.
    pub topology: Vec<NodeRef>,
    /// Probes before the run.
    pub health_pre: Vec<ProbeRecord>,
    /// Probes after the run.
    pub health_post: Vec<ProbeRecord>,
    /// Fixture identities and seeds.
    pub fixtures: Vec<FixtureRef>,
    /// Fault injection, when the run is a fault test.
    #[serde(default)]
    pub fault_injection: Option<FaultRecord>,
    /// Assertions.
    pub assertions: Vec<AssertionRecord>,
    /// Raw results in the repository.
    pub raw_results: Vec<BlobRef>,
    /// The record and its blobs carry no secrets.
    pub secrets_removed: bool,
    /// Start and end on the driver clock.
    pub driver_clock: Timestamps,
    /// Card clock, for card runs.
    #[serde(default)]
    pub card_clock: Option<CardClock>,
    /// The driver or fixture failure behind a `HarnessFailure` outcome (§3.20 "Unavailable test driver or missing
    /// fixture"); required for `HarnessFailure` unless a probe or guard already makes the run NoData.
    #[serde(default)]
    pub harness_failure: Option<String>,
}

/// Result of [`validate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Reasons the record is invalid. Empty means it may be committed.
    pub errors: Vec<String>,
    /// Rules that make the run NO DATA whatever its assertions say.
    pub no_data_reasons: Vec<String>,
}

impl Verdict {
    /// True when the record has no errors.
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Parses a JSON value as a run record; the `schema` ID must be [`RUN_RECORD`].
pub fn parse(v: &serde_json::Value) -> Result<RunRecord, String> {
    match v.get("schema").and_then(|s| s.as_str()) {
        Some(RUN_RECORD) => {}
        Some(other) => return Err(format!("schema `{other}` is not {RUN_RECORD}")),
        None => return Err("no `schema` ID".to_owned()),
    }
    serde_json::from_value::<RunRecord>(v.clone())
        .map_err(|e| format!("not a valid {RUN_RECORD}: {e}"))
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `CT-<CODE>-<NN>`: an upper-case alphanumeric code and at least two digits.
fn is_ct_id(s: &str) -> bool {
    let mut parts = s.split('-');
    let (Some("CT"), Some(code), Some(num), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !code.is_empty()
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && num.len() >= 2
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// RFC 3339 UTC in the form `YYYY-MM-DDTHH:MM:SS[.frac]Z`, so lexical order is time order.
fn is_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || b[b.len() - 1] != b'Z' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let frac_ok = b.len() == 20 || (b[19] == b'.' && b.len() > 21 && digits(20..b.len() - 1));
    digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19)
        && frac_ok
}

/// The generic-host evidence rules (SEAM-01 §3.22; D35.3, D35.4).
///
/// A record at a generic-host level states the host it ran on, and a card record never carries generic-host facts,
/// so the two evidence classes cannot be confused.
pub fn generic_host_errors(r: &RunRecord) -> Vec<String> {
    let mut e = Vec::new();
    let t = r.target.clone().unwrap_or_default();
    let generic_fields = [
        ("host_class", &t.host_class),
        ("instance_type", &t.instance_type),
        ("virtualization", &t.virtualization),
        ("write_cache", &t.write_cache),
    ];
    if !r.level.is_generic_host() {
        // SEAM-01 INV-WS-54: generic-host facts never appear on card, unit or fixture evidence.
        for (k, v) in generic_fields {
            if v.is_some() {
                e.push(format!(
                    "target.{k} is set on a `{:?}` record: generic-host facts belong only to generic-host levels",
                    r.level
                ));
            }
        }
        return e;
    }
    // SEAM-01 INV-WS-54: a generic-host record states its host class, virtualization and write cache.
    let checks: [(&str, &Option<String>, &[&str]); 3] = [
        ("host_class", &t.host_class, HOST_CLASSES),
        ("virtualization", &t.virtualization, VIRTUALIZATION),
        ("write_cache", &t.write_cache, WRITE_CACHE),
    ];
    for (k, v, vocab) in checks {
        match v {
            None => e.push(format!("a generic-host record must state target.{k}")),
            Some(s) if !vocab.contains(&s.as_str()) => e.push(format!(
                "target.{k} `{s}` is not in the registered vocabulary"
            )),
            Some(_) => {}
        }
    }
    if t.card_model.is_some() {
        e.push("a generic-host record names no card (target.card_model is set)".to_owned());
    }
    let has = |d: &str| r.dev_limitations.iter().any(|x| x == d);
    if t.virtualization.as_deref() == Some("virtual") && !has("virtualized-host") {
        e.push("a virtual generic host must carry dev_limitation `virtualized-host`".to_owned());
    }
    // SEAM-01 INV-WS-54: power-loss durability is never proven on a cloud instance (D35.4).
    if t.instance_type.is_some() && !has("crash-consistency-only") {
        e.push(
            "a cloud-instance record must carry dev_limitation `crash-consistency-only` (D35.4)"
                .to_owned(),
        );
    }
    e
}

/// Applies the SEAM-01 §3.20 classification rules to a parsed record.
pub fn validate(r: &RunRecord) -> Verdict {
    let mut v = Verdict::default();
    let mut err = |m: String| v.errors.push(m);
    let mut no_data = Vec::new();

    // Field syntax.
    if r.schema != RUN_RECORD {
        err(format!("schema `{}` is not {RUN_RECORD}", r.schema));
    }
    if r.run_id.trim().is_empty() {
        err("run_id is empty".to_owned());
    }
    // SEAM-01 INV-WS-48: one purpose per record.
    for m in purpose_errors(r.purpose, &r.ct_ids, &r.qualifies) {
        err(m);
    }
    if !is_hex(&r.source_revision, 40) {
        err("source_revision is not a 40-character lower-case git SHA".to_owned());
    }
    for a in &r.artifacts {
        if !is_hex(&a.sha256, 64) {
            err(format!(
                "artifact {}: sha256 is not lower-case SHA-256",
                a.name
            ));
        }
    }
    for b in &r.raw_results {
        if !is_hex(&b.sha256, 64) {
            err(format!(
                "raw_result {}: sha256 is not lower-case SHA-256",
                b.path
            ));
        }
        if b.path.starts_with('/') || b.path.split('/').any(|c| c == "..") {
            err(format!(
                "raw_result {}: not a repository-relative path",
                b.path
            ));
        }
    }
    if !is_utc(&r.driver_clock.started_utc) || !is_utc(&r.driver_clock.ended_utc) {
        err("driver_clock times are not RFC 3339 UTC (YYYY-MM-DDTHH:MM:SS[.frac]Z)".to_owned());
    } else if r.driver_clock.started_utc > r.driver_clock.ended_utc {
        err("driver_clock.started_utc is after ended_utc".to_owned());
    }

    // Vocabularies, exact strings (SEAM-01 §3.20 registered vocabularies).
    for d in &r.dev_limitations {
        if !DEV_LIMITATIONS.contains(&d.as_str()) {
            err(format!(
                "dev_limitation `{d}` is not in the registered vocabulary"
            ));
        }
    }
    for l in &r.labels {
        if !LABELS.contains(&l.as_str()) {
            err(format!("label `{l}` is not in the registered vocabulary"));
        }
    }
    for m in generic_host_errors(r) {
        err(m);
    }

    // A committed record carries no secrets (CPD §6 L267).
    if !r.secrets_removed {
        err("secrets_removed is false: a record with secrets is never evidence".to_owned());
    }

    // SEAM-01 INV-WS-24: health before and after; a missing or unhealthy probe makes the run NoData.
    if r.health_pre.is_empty() {
        no_data.push("no pre-run health probe was recorded".to_owned());
    }
    if r.health_post.is_empty() {
        no_data.push("no post-run health probe was recorded".to_owned());
    }
    for (when, list) in [("pre", &r.health_pre), ("post", &r.health_post)] {
        for p in list {
            if !matches!(p.result, ProbeResult::Healthy {}) {
                no_data.push(format!("{when}-run probe {} is not Healthy", p.name));
            }
        }
    }

    // Assertions.
    let mut ids = BTreeSet::new();
    for a in &r.assertions {
        if !ids.insert(a.id.as_str()) {
            err(format!("assertion id {} is not unique", a.id));
        }
    }
    let find = |id: &str| r.assertions.iter().find(|a| a.id == id);
    for a in r
        .assertions
        .iter()
        .filter(|a| a.polarity == Polarity::Negative)
    {
        // SEAM-01 INV-WS-25: paired positive, expected guard and falsification for every negative.
        match (&a.pairing, &a.paired_positive) {
            (Some(_), Some(p)) => match find(p) {
                Some(pos) if pos.polarity == Polarity::Positive && pos.passed => {}
                Some(pos) if pos.polarity != Polarity::Positive => {
                    err(format!(
                        "negative {}: paired_positive {p} is not a positive assertion",
                        a.id
                    ));
                }
                Some(_) => err(format!(
                    "negative {}: paired positive {p} did not pass",
                    a.id
                )),
                None => err(format!(
                    "negative {}: paired_positive {p} names no assertion",
                    a.id
                )),
            },
            _ => err(format!(
                "negative {}: no pairing or paired_positive (INV-WS-25)",
                a.id
            )),
        }
        // SEAM-01 INV-WS-43: an injected-failure pairing belongs to a fault-injection run.
        if a.pairing == Some(Pairing::InjectedFailureVsIntactRoundTrip)
            && r.fault_injection.is_none()
        {
            err(format!(
                "negative {}: InjectedFailureVsIntactRoundTrip pairing on a run without fault_injection",
                a.id
            ));
        }
        if a.falsified_by.is_none() {
            err(format!(
                "negative {}: no falsified_by step (INV-WS-25)",
                a.id
            ));
        }
        match (&a.expected_guard, &a.observed_guard) {
            (None, _) => no_data.push(format!(
                "negative {}: no expected_guard, so the guard is unproven",
                a.id
            )),
            (Some(_), None) => {
                no_data.push(format!(
                    "negative {}: empty response, the expected guard was not reached",
                    a.id
                ));
            }
            (Some(e), Some(o)) if e != o => {
                no_data.push(format!(
                    "negative {}: rejected by {o}, not by the expected guard {e}",
                    a.id
                ));
            }
            _ => {}
        }
    }

    // SEAM-01 INV-WS-43: a fault run needs a passing positive precheck on the intended path first.
    if let Some(f) = &r.fault_injection {
        match find(&f.positive_precheck) {
            Some(a) if a.polarity == Polarity::Positive && a.passed => {}
            _ => no_data.push(format!(
                "fault run without a passing positive precheck ({} is absent, negative or failed)",
                f.positive_precheck
            )),
        }
    }

    // The `throttled` label is not a NoData reason: a throttled run keeps whatever outcome its assertions give (D25,
    // "otherwise keep going"); it is only excluded from statistics (`statistics_eligible`, M0 F90). A run that a
    // pull-back stopped is NoData through its post-run guard probe, not through the label.
    if let Some(h) = &r.harness_failure {
        if h.trim().is_empty() {
            err("harness_failure is empty: name the driver or fixture failure".to_owned());
        }
        if r.outcome != Outcome::HarnessFailure {
            err(format!(
                "harness_failure is set but the outcome is {:?}, not HarnessFailure",
                r.outcome
            ));
        }
    }

    // SEAM-01 INV-WS-26 OD-WS-17: the recorded outcome must be one the rules permit.
    if !no_data.is_empty() && !r.outcome.is_no_data_weight() {
        err(format!(
            "outcome {:?} is not permitted: the run is NoData because {}",
            r.outcome,
            no_data.join("; ")
        ));
    }
    match r.outcome {
        Outcome::Pass if r.assertions.is_empty() => {
            err("Pass with no assertion is vacuous".to_owned())
        }
        Outcome::Pass if r.assertions.iter().any(|a| !a.passed) => {
            err("Pass with a failed assertion".to_owned());
        }
        Outcome::ProductFailure
            if r.fault_injection.is_none() && r.assertions.iter().all(|a| a.passed) =>
        {
            err("ProductFailure with no failed assertion and no fault injection".to_owned());
        }
        _ => {}
    }
    // SEAM-01 INV-WS-26: a product failure is never relabelled (MVP §18 L1289; CHECK L78). On a healthy run with
    // every guard reached, a failed assertion permits only ProductFailure; NO DATA weight needs a recorded reason.
    let failed = r.assertions.iter().any(|a| !a.passed);
    match r.outcome {
        Outcome::NoData if no_data.is_empty() => err(
            "NoData with no NoData reason: the probes were healthy and every guard was reached, so the run is \
             Pass, ProductFailure, HarnessFailure (with harness_failure) or Unsupported"
                .to_owned(),
        ),
        Outcome::HarnessFailure if no_data.is_empty() && failed => err(
            "HarnessFailure on a healthy run with a failed assertion: a product failure is never relabelled"
                .to_owned(),
        ),
        Outcome::HarnessFailure if no_data.is_empty() && r.harness_failure.is_none() => err(
            "HarnessFailure with no recorded cause: set harness_failure or record the unhealthy probe".to_owned(),
        ),
        Outcome::Unsupported if failed => err(
            "Unsupported with a failed assertion: an absent capability never fails an assertion; this is a \
             ProductFailure"
                .to_owned(),
        ),
        _ => {}
    }
    v.no_data_reasons = no_data;
    v
}

/// SEAM-01 §3.20 rows 7-8: whether a valid record satisfies a CT of `required` level. Only a `Pass` satisfies; a
/// real-card CT needs a real-card or multi-card record, and a multi-card CT needs a multi-card record over at least
/// two distinct cards. A generic-host CT needs a generic-host or multi-host record, and a multi-host CT a multi-host
/// record over at least two distinct hosts; generic-host records never satisfy a card CT (SEAM-01 §3.22, D35.3).
pub fn satisfies(r: &RunRecord, required: Level) -> bool {
    // SEAM-01 INV-WS-48: a qualification record never counts for a CT, whatever its outcome or level.
    if r.purpose == Purpose::Qualification {
        return false;
    }
    if r.outcome != Outcome::Pass || !validate(r).is_valid() {
        return false;
    }
    let cards: BTreeSet<&str> = r.topology.iter().map(|n| n.card.as_str()).collect();
    match required {
        Level::Unit => true,
        Level::GoldenFixture => r.level != Level::Unit,
        Level::RealCard => {
            matches!(r.level, Level::RealCard | Level::MultiCard) && !cards.is_empty()
        }
        Level::MultiCard => r.level == Level::MultiCard && cards.len() >= 2,
        // SEAM-01 INV-WS-54: (D35.3) a generic-host row is satisfied only by generic-host evidence, and a card row
        // never by it (the two arms above already exclude the generic levels). `topology[].card` names the host.
        Level::GenericHost => r.level.is_generic_host() && !cards.is_empty(),
        Level::MultiHost => r.level == Level::MultiHost && cards.len() >= 2,
    }
}

/// SEAM-01 §3.20 `labels` row (M0 F90): whether a record may contribute to a fit, footprint or performance
/// statistic. Only a valid `Pass` without the `throttled` label qualifies. A throttled run keeps its functional
/// outcome (a throttled `Pass` still satisfies its CT) but never enters a statistic. Every statistic producer (the
/// `benchmark.v1` tooling, WP-M0-03 part C) filters through this function.
pub fn statistics_eligible(r: &RunRecord) -> bool {
    r.purpose == Purpose::Ct
        && r.outcome == Outcome::Pass
        && !r.labels.iter().any(|l| l == "throttled")
        && validate(r).is_valid()
}

// ---- the evidence bundle (SEAM-01 0.20 §3.20; WP-D2-11; owner rulings B1-B3 of 2 November 2026)

/// Schema ID of an evidence-bundle manifest.
pub const BUNDLE: &str = "nv-stx.evidence.bundle.v1";

/// A file the bundle carries, bound by its SHA-256 (bundle-relative path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFile {
    pub path: String,
    pub sha256: String,
}

/// A run record the bundle carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleResult {
    /// Bundle-relative path to a `nv-stx.evidence.run.v1` file.
    pub run_record: String,
    pub sha256: String,
}

/// What a bundle claims its runs prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimKind {
    /// A CT at `level`, satisfied by every named run.
    Ct,
    /// Plugin integration evidence (SEAM-16 INV-EXT-68): never from a unit, golden-fixture or generic-host run.
    PluginIntegration,
    /// Multi-card evidence: never from one card.
    MultiCard,
}

/// One claim, checked against the runs it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub kind: ClaimKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    pub runs: Vec<String>,
}

/// `nv-stx.evidence.bundle.v1`: the manifest of a repeatable evidence bundle. It holds only what the records cannot:
/// the card profile and topology are the run records' own (B2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub schema: String,
    pub bundle_id: String,
    pub source_revision: String,
    pub build_records: Vec<BundleFile>,
    pub seeds: std::collections::BTreeMap<String, String>,
    pub secrets_removed: bool,
    pub results: Vec<BundleResult>,
    pub claims: Vec<Claim>,
}

fn bundle_path_ok(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\\')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// SEAM-01 §3.20 bundle rules 1-6 (CT-WS-57; the bundle half of SEAM-16 CT-EXT-72). `read` returns a bundle-relative
/// file's bytes, or `None` when it is absent. Claims are checked with [`satisfies`], so the evidence classes stay
/// exactly the run record's: only a valid `Pass` counts, and `HarnessFailure`/`NoData` never satisfy a claim.
pub fn validate_bundle(v: &serde_json::Value, read: &dyn Fn(&str) -> Option<Vec<u8>>) -> Verdict {
    let mut verdict = Verdict::default();
    let mut err = |m: String| verdict.errors.push(m);
    let b: Bundle = match serde_json::from_value(v.clone()) {
        Ok(b) => b,
        Err(e) => {
            err(format!("not a valid {BUNDLE}: {e}"));
            return verdict;
        }
    };
    if b.schema != BUNDLE {
        err(format!("schema `{}` is not {BUNDLE}", b.schema));
    }
    if b.bundle_id.is_empty() {
        err("bundle_id is empty".to_owned());
    }
    if !is_hex(&b.source_revision, 40) {
        err("source_revision is not a 40-character lower-case git SHA".to_owned());
    }
    // rule 1: a bundle with secrets is never evidence
    if !b.secrets_removed {
        err("secrets_removed is false: a bundle with secrets is never evidence".to_owned());
    }
    for (k, s) in &b.seeds {
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            err(format!("seed {k} is not a decimal string"));
        }
    }
    // rule 1: every carried file is the file its digest names
    let mut fetch = |path: &str, want: &str, what: &str| -> Option<Vec<u8>> {
        if !bundle_path_ok(path) {
            err(format!("{what} {path}: not a bundle-relative path"));
            return None;
        }
        match read(path) {
            None => {
                err(format!("{what} {path}: missing from the bundle"));
                None
            }
            Some(bytes) if crate::runner::sha256_hex(&bytes) != want => {
                err(format!("{what} {path}: sha256 differs from the manifest"));
                None
            }
            Some(bytes) => Some(bytes),
        }
    };
    // rule 2: every result is a valid run record; run IDs are unique
    let mut runs: std::collections::BTreeMap<String, RunRecord> = std::collections::BTreeMap::new();
    let mut parse_errors = Vec::new();
    for r in &b.results {
        let Some(bytes) = fetch(&r.run_record, &r.sha256, "result") else {
            continue;
        };
        let rec = serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|j| parse(&j));
        match rec {
            Ok(rec) if !validate(&rec).is_valid() => {
                parse_errors.push(format!("result {}: not a valid run record", r.run_record));
            }
            Ok(rec) => {
                if runs.insert(rec.run_id.clone(), rec).is_some() {
                    parse_errors.push(format!("result {}: duplicate run_id", r.run_record));
                }
            }
            Err(e) => parse_errors.push(format!("result {}: {e}", r.run_record)),
        }
    }
    // rule 2: build records are the INV-WS-49 files the runs bind (their binary is one of the runs' artifacts)
    let artifacts: BTreeSet<&str> = runs
        .values()
        .flat_map(|r| r.artifacts.iter().map(|a| a.sha256.as_str()))
        .collect();
    let mut build_errors = Vec::new();
    for f in &b.build_records {
        let Some(bytes) = fetch(&f.path, &f.sha256, "build record") else {
            continue;
        };
        match serde_json::from_slice::<crate::build_record::BuildRecord>(&bytes) {
            Ok(br) if !artifacts.contains(br.binary.sha256.as_str()) => build_errors.push(format!(
                "build record {}: binds no artifact of the bundle's runs (INV-WS-49)",
                f.path
            )),
            Ok(_) => {}
            Err(e) => {
                build_errors.push(format!("build record {}: not a build record: {e}", f.path))
            }
        }
    }
    drop(fetch);
    for m in parse_errors.into_iter().chain(build_errors) {
        err(m);
    }
    // rules 3-6: each claim against the runs it names
    for (i, c) in b.claims.iter().enumerate() {
        if c.runs.is_empty() {
            err(format!("claim {i}: names no run"));
        }
        let named: Vec<Option<&RunRecord>> = c.runs.iter().map(|id| runs.get(id)).collect();
        for (id, r) in c.runs.iter().zip(&named) {
            if r.is_none() {
                err(format!("claim {i}: run {id} is not in results"));
            }
        }
        let all = |level: Level| named.iter().all(|r| r.is_some_and(|r| satisfies(r, level)));
        // rule 7 (SEAM-16 CT-EXT-72 "every result records hardware identity"; nv-stx6 as owner, 2 Nov 2026): a run
        // behind an integration or multi-card claim names the hardware it ran on
        if matches!(c.kind, ClaimKind::PluginIntegration | ClaimKind::MultiCard) {
            for r in named.iter().flatten() {
                let t = r.target.as_ref();
                let set = |f: fn(&TargetProfile) -> &Option<String>| {
                    t.is_some_and(|t| f(t).as_deref().is_some_and(|s| !s.is_empty()))
                };
                let identified = if r.level.is_generic_host() {
                    set(|t| &t.host_class) && set(|t| &t.instance_type)
                } else {
                    set(|t| &t.card_model) && set(|t| &t.part) && set(|t| &t.node_id)
                };
                if !identified {
                    err(format!(
                        "claim {i}: run {} does not record its hardware identity (card_model, part and node_id; \
                         host_class and instance_type on a generic host)",
                        r.run_id
                    ));
                }
            }
        }
        match c.kind {
            ClaimKind::Ct => match (&c.ct_id, c.level) {
                (Some(ct), Some(level)) => {
                    if !is_ct_id(ct) {
                        err(format!("claim {i}: ct_id `{ct}` is not CT-<CODE>-<NN>"));
                    }
                    if !all(level) {
                        err(format!(
                            "claim {i}: {ct} at {level:?} is not satisfied by every named run"
                        ));
                    }
                    if !named
                        .iter()
                        .all(|r| r.is_some_and(|r| r.ct_ids.iter().any(|x| x == ct)))
                    {
                        err(format!("claim {i}: a named run does not record {ct}"));
                    }
                }
                _ => err(format!("claim {i}: a ct claim needs ct_id and level")),
            },
            // rule 5 (SEAM-16 INV-EXT-68): plugin integration is real-card evidence; `satisfies` keeps unit,
            // golden-fixture and generic-host records out (SEAM-01 INV-WS-54)
            ClaimKind::PluginIntegration => {
                if !all(Level::RealCard) {
                    err(format!(
                        "claim {i}: plugin-integration needs a real-card or multi-card Pass for every run; a unit, \
                         golden-fixture, host-only or generic-host run is never integration evidence (INV-EXT-68)"
                    ));
                }
            }
            // rule 6: multi-card evidence never comes from one card
            ClaimKind::MultiCard => {
                if !all(Level::MultiCard) {
                    err(format!(
                        "claim {i}: multi-card needs a multi-card Pass over at least two cards for every run"
                    ));
                }
            }
        }
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::path::Path;

    fn fixture(name: &str) -> Value {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/evidence/fixtures")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }
    fn valid() -> Value {
        fixture("run-record.valid.json")
    }
    fn verdict(v: &Value) -> Verdict {
        validate(&parse(v).unwrap())
    }
    fn has(v: &Verdict, needle: &str) -> bool {
        v.errors.iter().any(|e| e.contains(needle))
    }

    #[test]
    fn ct_ws_15_valid_record_is_pass() {
        let v = verdict(&valid());
        assert!(v.is_valid(), "{v:?}");
        assert!(v.no_data_reasons.is_empty(), "{v:?}");
        assert_eq!(parse(&valid()).unwrap().outcome, Outcome::Pass);
    }

    #[test]
    fn ct_ws_15_missing_post_health_is_nodata() {
        let mut r = valid();
        r["health_post"] = json!([]);
        assert!(
            has(&verdict(&r), "no post-run health probe"),
            "Pass without post-health is rejected"
        );
        r["outcome"] = json!("NoData");
        assert!(
            verdict(&r).is_valid(),
            "the same record recorded as NoData is accepted"
        );
    }

    #[test]
    fn ct_ws_15_unhealthy_probe_forces_nodata() {
        let mut r = valid();
        r["health_pre"][0]["result"] = json!({"status": "Unhealthy", "reason": "clock offset 9 s"});
        assert!(has(&verdict(&r), "is not Healthy"));
        for o in ["ProductFailure", "Unsupported"] {
            r["outcome"] = json!(o);
            assert!(
                !verdict(&r).is_valid(),
                "{o} is not permitted on an unhealthy harness"
            );
        }
        for o in ["NoData", "HarnessFailure"] {
            r["outcome"] = json!(o);
            assert!(
                verdict(&r).is_valid(),
                "{o} carries NO DATA weight and is accepted"
            );
        }
        let mut r = valid();
        r["health_post"][0]["result"] = json!({"status": "Unreachable", "transport": "ssh"});
        assert!(has(&verdict(&r), "post-run probe"));
    }

    #[test]
    fn od_ws_17_harness_failure_is_reported_separately_with_no_data_weight() {
        // OD-WS-17 is closed in draft at (a) by SEAM-01 0.12: five classes; HarnessFailure and NoData are separate
        // reported classes (PDE §6 L133) with the same NO DATA weight (MVP §18 L1289).
        let all = [
            Outcome::Pass,
            Outcome::ProductFailure,
            Outcome::HarnessFailure,
            Outcome::Unsupported,
            Outcome::NoData,
        ];
        let names: std::collections::BTreeSet<String> = all
            .iter()
            .map(|o| serde_json::to_string(o).unwrap())
            .collect();
        assert_eq!(names.len(), 5, "five distinct reported classes: {names:?}");
        let weighted: Vec<Outcome> = all.into_iter().filter(|o| o.is_no_data_weight()).collect();
        assert_eq!(weighted, vec![Outcome::HarnessFailure, Outcome::NoData]);
        // PRESERVE: a HarnessFailure with its recorded cause, and a NoData with its reason, are both valid records.
        let mut h = valid();
        h["outcome"] = json!("HarnessFailure");
        h["harness_failure"] = json!("fixture missing: payload generator not built");
        assert!(verdict(&h).is_valid(), "{:?}", verdict(&h));
        let mut n = valid();
        n["health_pre"][0]["result"] = json!({"status": "Unhealthy", "reason": "clock offset 9 s"});
        n["outcome"] = json!("NoData");
        assert!(verdict(&n).is_valid(), "{:?}", verdict(&n));
        // DENY: a product failure on a healthy harness is never relabelled as a harness failure (option (c) and a
        // relabel are both refused), and a HarnessFailure needs its cause.
        let mut p = valid();
        p["assertions"][0]["passed"] = json!(false);
        p["outcome"] = json!("HarnessFailure");
        p["harness_failure"] = json!("blamed the harness");
        assert!(
            has(&verdict(&p), "a product failure is never relabelled"),
            "{:?}",
            verdict(&p)
        );
        let mut c = valid();
        c["outcome"] = json!("HarnessFailure");
        assert!(
            has(&verdict(&c), "HarnessFailure with no recorded cause"),
            "{:?}",
            verdict(&c)
        );
    }

    #[test]
    fn ct_ws_15_negative_without_pair_rejected() {
        for field in ["pairing", "paired_positive"] {
            let mut r = valid();
            r["assertions"][1][field] = Value::Null;
            assert!(
                has(&verdict(&r), "no pairing or paired_positive"),
                "{field}"
            );
        }
        let mut r = valid();
        r["assertions"][1]["paired_positive"] = json!("nope");
        assert!(has(&verdict(&r), "names no assertion"));
        let mut r = valid();
        r["assertions"][0]["passed"] = json!(false);
        r["outcome"] = json!("ProductFailure");
        assert!(
            has(&verdict(&r), "did not pass"),
            "a negative whose positive failed is rejected"
        );
        let mut r = valid();
        r["assertions"][1]["paired_positive"] = json!("a-denied");
        assert!(has(&verdict(&r), "is not a positive assertion"));
    }

    #[test]
    fn ct_ws_15_wrong_guard_is_nodata() {
        let mut r = valid();
        r["assertions"][1]["observed_guard"] = json!("AUZ_TOKEN_EXPIRED");
        assert!(has(&verdict(&r), "not by the expected guard"));
        r["outcome"] = json!("NoData");
        assert!(verdict(&r).is_valid());
        let mut r = valid();
        r["assertions"][1]["observed_guard"] = Value::Null;
        assert!(has(&verdict(&r), "empty response"));
        let mut r = valid();
        r["assertions"][1]["expected_guard"] = Value::Null;
        assert!(has(&verdict(&r), "no expected_guard"));
    }

    #[test]
    fn ct_ws_15_negative_without_falsification_rejected() {
        let mut r = valid();
        r["assertions"][1]["falsified_by"] = Value::Null;
        assert!(has(&verdict(&r), "no falsified_by"));
        r["outcome"] = json!("NoData");
        assert!(
            has(&verdict(&r), "no falsified_by"),
            "invalid whatever the outcome"
        );
    }

    #[test]
    fn ct_ws_15_vacuous_pass_rejected() {
        let mut r = valid();
        r["assertions"] = json!([]);
        assert!(has(&verdict(&r), "vacuous"));
        let mut r = valid();
        r["assertions"][1]["passed"] = json!(false);
        assert!(has(&verdict(&r), "Pass with a failed assertion"));
        r["outcome"] = json!("ProductFailure");
        assert!(
            verdict(&r).is_valid(),
            "a failed assertion is a ProductFailure"
        );
        let mut r = valid();
        r["outcome"] = json!("ProductFailure");
        assert!(has(&verdict(&r), "ProductFailure with no failed assertion"));
    }

    #[test]
    fn ct_ws_15_unknown_dev_limitation_rejected() {
        assert!(
            verdict(&valid()).is_valid(),
            "the registered strings in the fixture are accepted"
        );
        let mut r = valid();
        r["dev_limitations"] = json!(["single-card", "single_card"]);
        assert!(has(
            &verdict(&r),
            "`single_card` is not in the registered vocabulary"
        ));
    }

    #[test]
    fn ct_ws_15_unknown_label_rejected() {
        let mut r = valid();
        r["labels"] = json!(["throttled"]);
        assert!(verdict(&r).is_valid(), "{:?}", verdict(&r));
        r["labels"] = json!(["hot"]);
        assert!(has(&verdict(&r), "label `hot`"));
    }

    #[test]
    fn ct_ws_15_throttled_functional_pass_stays_pass() {
        // PRESERVE: a throttled functional run keeps its Pass and the label (D25 "otherwise keep going"; M0 F90).
        let mut r = valid();
        r["labels"] = json!(["throttled"]);
        let v = verdict(&r);
        assert!(v.is_valid() && v.no_data_reasons.is_empty(), "{v:?}");
        let rec = parse(&r).unwrap();
        assert_eq!(rec.outcome, Outcome::Pass);
        assert_eq!(rec.labels, vec!["throttled".to_owned()]);
        assert!(
            satisfies(&rec, Level::RealCard),
            "a throttled Pass still satisfies its CT"
        );
        // DENY: the label is not a NoData reason, so NoData on this otherwise healthy record is rejected.
        r["outcome"] = json!("NoData");
        assert!(has(&verdict(&r), "NoData with no NoData reason"));
    }

    #[test]
    fn ct_ws_15_throttled_run_excluded_from_statistics() {
        let clean = parse(&valid()).unwrap();
        assert!(
            statistics_eligible(&clean),
            "PRESERVE: an unthrottled Pass enters statistics"
        );
        let mut t = valid();
        t["labels"] = json!(["throttled"]);
        assert!(
            !statistics_eligible(&parse(&t).unwrap()),
            "DENY: a throttled sample is excluded"
        );
        let pf = parse(&healthy_with_failed_assertion("ProductFailure")).unwrap();
        assert!(
            !statistics_eligible(&pf),
            "a ProductFailure is not a sample"
        );
        let mut nd = valid();
        nd["outcome"] = json!("NoData");
        nd["health_post"][0]["result"] = json!({"status": "Unreachable", "transport": "ssh"});
        assert!(
            !statistics_eligible(&parse(&nd).unwrap()),
            "NoData is not a sample"
        );
        let mut bad = valid();
        bad["secrets_removed"] = json!(false);
        assert!(
            !statistics_eligible(&parse(&bad).unwrap()),
            "an invalid record is not a sample"
        );
    }

    /// The valid fixture plus one failed positive assertion: healthy probes, the expected guard reached and the
    /// paired positive still passing, so only the relabelling rule decides (the SEAM-01 owner's reproduction on #47).
    fn healthy_with_failed_assertion(outcome: &str) -> Value {
        let mut r = valid();
        r["assertions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "a-extra", "polarity": "positive", "passed": false}));
        r["outcome"] = json!(outcome);
        r
    }

    #[test]
    fn ct_ws_15_failed_assertion_never_relabelled() {
        // PRESERVE: the product failure is accepted as ProductFailure.
        let v = verdict(&healthy_with_failed_assertion("ProductFailure"));
        assert!(v.is_valid(), "{v:?}");
        // DENY: the same record under any other outcome is rejected.
        assert!(has(
            &verdict(&healthy_with_failed_assertion("HarnessFailure")),
            "never relabelled"
        ));
        assert!(has(
            &verdict(&healthy_with_failed_assertion("Unsupported")),
            "an absent capability never fails an assertion"
        ));
        assert!(has(
            &verdict(&healthy_with_failed_assertion("NoData")),
            "NoData with no NoData reason"
        ));
        assert!(has(
            &verdict(&healthy_with_failed_assertion("Pass")),
            "Pass with a failed assertion"
        ));
        // A harness_failure string does not launder it either.
        let mut r = healthy_with_failed_assertion("HarnessFailure");
        r["harness_failure"] = json!("driver lost its SSH channel");
        assert!(has(&verdict(&r), "never relabelled"));
    }

    #[test]
    fn ct_ws_15_harness_failure_needs_cause() {
        let mut r = valid();
        r["outcome"] = json!("HarnessFailure");
        assert!(has(&verdict(&r), "no recorded cause"), "DENY: no cause");
        r["harness_failure"] = json!("driver lost its SSH channel");
        assert!(verdict(&r).is_valid(), "PRESERVE: named cause");
        r["harness_failure"] = json!("  ");
        assert!(has(&verdict(&r), "harness_failure is empty"));
        let mut r = valid();
        r["outcome"] = json!("HarnessFailure");
        r["health_post"][0]["result"] = json!({"status": "Unreachable", "transport": "ssh"});
        assert!(
            verdict(&r).is_valid(),
            "PRESERVE: the unhealthy probe is the cause"
        );
        let mut r = valid();
        r["harness_failure"] = json!("fixture missing");
        assert!(
            has(&verdict(&r), "not HarnessFailure"),
            "DENY: cause with outcome Pass"
        );
    }

    #[test]
    fn ct_ws_15_nodata_needs_reason() {
        let mut r = valid();
        r["outcome"] = json!("NoData");
        assert!(has(&verdict(&r), "NoData with no NoData reason"), "DENY");
        r["health_post"][0]["result"] =
            json!({"status": "Unhealthy", "reason": "card-guard: PulledBack"});
        assert!(
            verdict(&r).is_valid(),
            "PRESERVE: a run a pull-back stopped is NoData through its post-run guard probe"
        );
    }

    fn fault_run() -> Value {
        let mut r = valid();
        r["fault_injection"] = json!({"fault": "nvme0 write error on segment flush", "positive_precheck": "a-permitted"});
        r["assertions"][1]["pairing"] = json!("InjectedFailureVsIntactRoundTrip");
        r
    }

    #[test]
    fn ct_ws_30_fault_without_precheck_is_nodata() {
        assert!(
            verdict(&fault_run()).is_valid(),
            "{:?}",
            verdict(&fault_run())
        );
        let mut r = fault_run();
        r["fault_injection"]["positive_precheck"] = json!("a-missing");
        assert!(has(&verdict(&r), "positive precheck"));
        r["outcome"] = json!("NoData");
        assert!(verdict(&r).is_valid());
        let mut r = fault_run();
        r["fault_injection"]["positive_precheck"] = json!("a-denied");
        assert!(
            has(&verdict(&r), "positive precheck"),
            "a negative assertion is not a precheck"
        );
    }

    #[test]
    fn ct_ws_30_pairing_kind_required() {
        let mut r = valid();
        r["assertions"][1]["pairing"] = json!("InjectedFailureVsIntactRoundTrip");
        assert!(has(&verdict(&r), "without fault_injection"));
        let mut r = valid();
        r["assertions"][1]["pairing"] = json!("SomethingElse");
        assert!(parse(&r).is_err(), "an unknown pairing kind is rejected");
    }

    #[test]
    fn secrets_removed_required() {
        let mut r = valid();
        r["secrets_removed"] = json!(false);
        assert!(has(&verdict(&r), "secrets_removed"));
    }

    #[test]
    fn field_syntax_rules() {
        for (ptr, bad, needle) in [
            ("/source_revision", json!("abc"), "source_revision"),
            ("/ct_ids", json!(["WS-15"]), "is not CT-"),
            ("/ct_ids", json!([]), "ct_ids is empty"),
            ("/run_id", json!(" "), "run_id is empty"),
            ("/artifacts/0/sha256", json!("ABC"), "sha256"),
            (
                "/raw_results/0/path",
                json!("../outside.json"),
                "repository-relative",
            ),
            (
                "/driver_clock/ended_utc",
                json!("2026-11-01 10:00:00"),
                "RFC 3339",
            ),
            (
                "/driver_clock/ended_utc",
                json!("2026-10-01T00:00:00Z"),
                "after ended_utc",
            ),
        ] {
            let mut r = valid();
            *r.pointer_mut(ptr).unwrap() = bad;
            assert!(has(&verdict(&r), needle), "{ptr}: {:?}", verdict(&r));
        }
    }

    #[test]
    fn ct_ws_42_run_purpose() {
        // PRESERVE: a record without `purpose` is a ct record (every pre-0.6 record), valid, and satisfies its level.
        let r = parse(&valid()).unwrap();
        assert_eq!(r.purpose, Purpose::Ct);
        assert!(validate(&r).is_valid());
        assert!(satisfies(&r, Level::Unit) && statistics_eligible(&r));
        // DENY: the four malformed combinations.
        for (purpose, ct, q, needle) in [
            (
                "qualification",
                json!(["CT-WS-15"]),
                json!(["WP-M0-03"]),
                "claims no CT",
            ),
            ("qualification", json!([]), json!([]), "qualifies is empty"),
            (
                "qualification",
                json!([]),
                json!(["card-guard"]),
                "not a WP-",
            ),
            ("ct", json!([]), json!([]), "ct_ids is empty"),
            (
                "ct",
                json!(["CT-WS-09"]),
                json!(["WP-M0-03"]),
                "qualifies is set on a ct run",
            ),
        ] {
            let mut v = valid();
            v["purpose"] = json!(purpose);
            v["ct_ids"] = ct;
            v["qualifies"] = q;
            assert!(has(&verdict(&v), needle), "{purpose}: {:?}", verdict(&v));
        }
        // A valid qualification Pass counts for nothing: no level, no statistic.
        let mut v = valid();
        v["purpose"] = json!("qualification");
        v["ct_ids"] = json!([]);
        v["qualifies"] = json!(["WP-M0-03", "M0-F08"]);
        let q = parse(&v).unwrap();
        assert!(validate(&q).is_valid(), "{:?}", validate(&q));
        assert_eq!(q.outcome, Outcome::Pass);
        for level in [
            Level::Unit,
            Level::GoldenFixture,
            Level::RealCard,
            Level::MultiCard,
        ] {
            assert!(
                !satisfies(&q, level),
                "a qualification record satisfied {level:?}"
            );
        }
        assert!(!statistics_eligible(&q));
        // An unknown purpose is rejected at parse time.
        let mut v = valid();
        v["purpose"] = json!("benchmark");
        assert!(parse(&v).is_err());
    }

    #[test]
    fn unknown_fields_and_schema_ids_rejected() {
        let mut r = valid();
        r["surprise"] = json!(1);
        assert!(parse(&r).is_err());
        let mut r = valid();
        r["assertions"][0]["surprise"] = json!(1);
        assert!(parse(&r).is_err());
        let mut r = valid();
        r["health_pre"][0]["result"] = json!({"status": "Healthy", "reason": "x"});
        assert!(
            parse(&r).is_err(),
            "a Healthy probe carrying extra fields is rejected"
        );
        let mut r = valid();
        r["health_pre"][0]["result"] = json!({"status": "Unhealthy", "reason": "x", "extra": 1});
        assert!(parse(&r).is_err());
        assert!(
            parse(&fixture("run-record.unknown-schema.json"))
                .unwrap_err()
                .contains("is not")
        );
        assert!(
            parse(&fixture("run-record.missing-schema.json"))
                .unwrap_err()
                .contains("no `schema`")
        );
    }

    #[test]
    fn satisfies_real_and_multi_card_levels() {
        let r = parse(&valid()).unwrap();
        assert!(satisfies(&r, Level::RealCard));
        assert!(
            !satisfies(&r, Level::MultiCard),
            "one card never satisfies a multi-card CT"
        );
        let mut u = r.clone();
        u.level = Level::Unit;
        assert!(
            !satisfies(&u, Level::RealCard),
            "a unit record never satisfies a real-card CT"
        );
        let mut m = r.clone();
        m.level = Level::MultiCard;
        assert!(
            !satisfies(&m, Level::MultiCard),
            "multi-card level on one card is not enough"
        );
        m.topology.push(NodeRef {
            card: "lab-bf3-2".into(),
            role: "storage".into(),
            fabric: None,
        });
        assert!(satisfies(&m, Level::MultiCard));
        let mut n = r;
        n.outcome = Outcome::NoData;
        n.health_post.clear();
        assert!(!satisfies(&n, Level::RealCard), "only Pass satisfies");
    }

    /// Collects every object key path of `v` (arrays descend into every element).
    fn keys(v: &Value, at: &str, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = format!("{at}/{k}");
                    out.insert(p.clone());
                    keys(x, &p, out);
                }
            }
            Value::Array(a) => {
                for x in a {
                    keys(x, &format!("{at}[]"), out);
                }
            }
            _ => {}
        }
    }

    /// Collects every property path the JSON Schema declares, resolving local `$ref`s and the probe-result `oneOf`.
    fn schema_keys(s: &Value, root: &Value, at: &str, out: &mut BTreeSet<String>) {
        if let Some(r) = s.get("$ref").and_then(Value::as_str) {
            let target = root.pointer(r.trim_start_matches('#')).unwrap();
            return schema_keys(target, root, at, out);
        }
        for alt in ["oneOf", "anyOf"] {
            if let Some(a) = s.get(alt).and_then(Value::as_array) {
                for x in a {
                    schema_keys(x, root, at, out);
                }
            }
        }
        if let Some(p) = s.get("properties").and_then(Value::as_object) {
            for (k, x) in p {
                let path = format!("{at}/{k}");
                out.insert(path.clone());
                schema_keys(x, root, &path, out);
            }
        }
        if let Some(i) = s.get("items") {
            schema_keys(i, root, &format!("{at}[]"), out);
        }
    }

    fn full_record() -> RunRecord {
        let mut r = parse(&fault_run()).unwrap();
        r.labels = vec!["throttled".into()];
        r.harness_failure = Some("h".into());
        r.target = Some(TargetProfile {
            card_model: Some("m".into()),
            part: Some("p".into()),
            firmware: Some("f".into()),
            bsp: Some("b".into()),
            doca: Some("d".into()),
            kernel: Some("k".into()),
            glibc: Some("g".into()),
            page_size: Some(4096),
            node_id: Some("n".into()),
            mode: Some("development".into()),
            mode_epoch: Some(1),
            host_class: Some("generic-x86_64-nvme".into()),
            instance_type: Some("i".into()),
            virtualization: Some("metal".into()),
            write_cache: Some("enabled".into()),
        });
        r.card_clock = Some(CardClock {
            offset_s: 0.2,
            sync: "set-from-host".into(),
        });
        r.artifacts[0].build_id = Some("ab".into());
        r.topology[0].fabric = Some("p0-p1".into());
        r.fixtures[0].seed = Some("1".into());
        for list in [&mut r.health_pre, &mut r.health_post] {
            list.push(ProbeRecord {
                name: "x".into(),
                result: ProbeResult::Unhealthy { reason: "r".into() },
            });
            list.push(ProbeRecord {
                name: "y".into(),
                result: ProbeResult::Unreachable {
                    transport: "t".into(),
                },
            });
        }
        r
    }

    #[test]
    fn schema_file_matches_types() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/evidence/run-record.v1.schema.json");
        let schema: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let mut from_types = BTreeSet::new();
        keys(
            &serde_json::to_value(full_record()).unwrap(),
            "",
            &mut from_types,
        );
        let mut from_schema = BTreeSet::new();
        schema_keys(&schema, &schema, "", &mut from_schema);
        assert_eq!(
            from_types, from_schema,
            "the schema's properties equal the serialised record's keys"
        );
        let req: BTreeSet<&str> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let optional = [
            "target",
            "labels",
            "purpose",
            "qualifies",
            "fault_injection",
            "card_clock",
            "harness_failure",
        ];
        let top: BTreeSet<&str> = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let expect: BTreeSet<&str> = top.into_iter().filter(|k| !optional.contains(k)).collect();
        assert_eq!(req, expect, "required = every non-optional top-level field");
        let vocab = |k: &str| -> Vec<String> {
            schema["properties"][k]["items"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(vocab("dev_limitations"), DEV_LIMITATIONS);
        assert_eq!(vocab("labels"), LABELS);
        assert_eq!(schema["properties"]["schema"]["const"], RUN_RECORD);
        // The `level` enum in the schema equals the serialised names of every `Level` variant (SEAM-01 §3.22).
        let levels: Vec<String> = [
            Level::Unit,
            Level::GoldenFixture,
            Level::RealCard,
            Level::MultiCard,
            Level::GenericHost,
            Level::MultiHost,
        ]
        .iter()
        .map(|l| {
            serde_json::to_value(l)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
        let schema_levels: Vec<String> = schema["properties"]["level"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(schema_levels, levels);
        let target_enum = |k: &str| -> Vec<String> {
            schema["properties"]["target"]["properties"][k]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        };
        assert_eq!(target_enum("host_class"), HOST_CLASSES);
        assert_eq!(target_enum("virtualization"), VIRTUALIZATION);
        assert_eq!(target_enum("write_cache"), WRITE_CACHE);
    }

    /// A generic-host record built from the valid card fixture: an x86_64 metal host, no card.
    fn generic(level: &str) -> Value {
        let mut v = valid();
        v["level"] = json!(level);
        v["target"] = json!({
            "kernel": "6.8.0-1030-aws",
            "glibc": "2.35",
            "host_class": "generic-x86_64-nvme",
            "virtualization": "metal",
            "write_cache": "disabled"
        });
        v["dev_limitations"] = json!([]);
        v["topology"] = json!([{ "card": "host-a", "role": "combined", "fabric": null }]);
        v
    }

    #[test]
    fn ct_ws_50_generic_host_records() {
        // PRESERVE: the card fixture is unchanged and valid; a complete generic-host record is valid; a virtual
        // EC2 record with its two limitations is valid.
        assert!(verdict(&valid()).errors.is_empty(), "card record unchanged");
        let g = generic("generic-host");
        assert!(verdict(&g).errors.is_empty(), "{:?}", verdict(&g).errors);
        let mut ec2 = generic("generic-host");
        ec2["target"]["virtualization"] = json!("virtual");
        ec2["target"]["instance_type"] = json!("c7i.4xlarge");
        ec2["dev_limitations"] = json!([
            "virtualized-host",
            "crash-consistency-only",
            "ephemeral-instance-store"
        ]);
        assert!(
            verdict(&ec2).errors.is_empty(),
            "{:?}",
            verdict(&ec2).errors
        );

        // DENY: each missing or wrong field, one at a time.
        for k in ["host_class", "virtualization", "write_cache"] {
            let mut d = generic("generic-host");
            d["target"].as_object_mut().unwrap().remove(k);
            assert!(has(&verdict(&d), &format!("must state target.{k}")), "{k}");
        }
        let mut d = generic("generic-host");
        d["target"]["host_class"] = json!("generic-riscv");
        assert!(has(&verdict(&d), "target.host_class `generic-riscv`"));
        let mut d = ec2.clone();
        d["dev_limitations"] = json!(["crash-consistency-only"]);
        assert!(has(&verdict(&d), "virtualized-host"));
        let mut d = ec2.clone();
        d["dev_limitations"] = json!(["virtualized-host"]);
        assert!(has(&verdict(&d), "crash-consistency-only"));
        let mut d = generic("generic-host");
        d["target"]["card_model"] = json!("BF3 B3220");
        assert!(has(&verdict(&d), "names no card"));
        // DENY: a card record never carries generic-host facts.
        let mut d = valid();
        d["target"]["host_class"] = json!("generic-x86_64-nvme");
        assert!(has(&verdict(&d), "generic-host facts belong only"));
    }

    #[test]
    fn ct_ws_51_generic_levels_never_satisfy_card_rows() {
        let g = parse(&generic("generic-host")).unwrap();
        // PRESERVE: a generic-host record satisfies a generic-host CT.
        assert!(satisfies(&g, Level::GenericHost));
        // DENY: never a card CT, nor a multi-host CT on one host.
        assert!(!satisfies(&g, Level::RealCard));
        assert!(!satisfies(&g, Level::MultiCard));
        assert!(!satisfies(&g, Level::MultiHost));
        // DENY: a card record never satisfies a generic-host CT (R-A: each row only on its own class).
        let c = parse(&valid()).unwrap();
        assert!(satisfies(&c, Level::RealCard), "card PRESERVE");
        assert!(!satisfies(&c, Level::GenericHost));
        assert!(!satisfies(&c, Level::MultiHost));
        // Multi-host needs two distinct hosts, and also satisfies a single generic-host CT.
        let mut m = generic("multi-host");
        assert!(!satisfies(&parse(&m).unwrap(), Level::MultiHost));
        m["topology"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "card": "host-b", "role": "storage", "fabric": null }));
        let m = parse(&m).unwrap();
        assert!(satisfies(&m, Level::MultiHost));
        assert!(satisfies(&m, Level::GenericHost));
        assert!(
            !satisfies(&m, Level::MultiCard),
            "two hosts are not two cards"
        );
    }

    // ---- CT-WS-57: the evidence-bundle linter (SEAM-01 §3.20 rules 1-6; SEAM-16 CT-EXT-72's bundle half)

    /// An in-memory bundle: its files and its manifest.
    struct B {
        files: std::collections::BTreeMap<String, Vec<u8>>,
        manifest: Value,
    }

    impl B {
        fn put(&mut self, path: &str, v: &Value) -> String {
            let bytes = serde_json::to_vec(v).unwrap();
            let sha = crate::runner::sha256_hex(&bytes);
            self.files.insert(path.to_owned(), bytes);
            sha
        }
        fn verdict(&self) -> Verdict {
            validate_bundle(&self.manifest, &|p| self.files.get(p).cloned())
        }
    }

    fn build_record() -> Value {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/workspace/fixtures/build-record.valid.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// A passing bundle: two real-card runs of CT-AUZ-01 bound to one build record, with a `ct` claim at real-card
    /// and a `plugin-integration` claim. `runs` replaces the run records when given.
    fn bundle_with(runs: Vec<Value>) -> B {
        let mut b = B {
            files: Default::default(),
            manifest: Value::Null,
        };
        let br = build_record();
        let bin = br["binary"]["sha256"].clone();
        let br_sha = b.put("build/agent.build-record.json", &br);
        let mut results = Vec::new();
        let mut ids = Vec::new();
        for (i, mut r) in runs.into_iter().enumerate() {
            r["artifacts"][0]["sha256"] = bin.clone();
            // rule 7: the card's hardware identity (the run-record fixture leaves part and node_id unset)
            if r["target"].get("card_model").is_some() {
                r["target"]["part"] = json!("900-9D3B6-00CV-AA0");
                r["target"]["node_id"] = json!("nd_0d6x3k9qv1n4h8t2r7m5w0yb6c");
            }
            let id = format!("bundle-run-{i}");
            r["run_id"] = json!(id);
            let path = format!("runs/{id}.json");
            let sha = b.put(&path, &r);
            results.push(json!({"run_record": path, "sha256": sha}));
            ids.push(json!(id));
        }
        b.manifest = json!({
            "schema": BUNDLE,
            "bundle_id": "bundle-ct-ws-57",
            "source_revision": "0123456789abcdef0123456789abcdef01234567",
            "build_records": [{"path": "build/agent.build-record.json", "sha256": br_sha}],
            "seeds": {"workload": "42"},
            "secrets_removed": true,
            "results": results,
            "claims": [
                {"kind": "ct", "ct_id": "CT-AUZ-01", "level": "real-card", "runs": ids},
                {"kind": "plugin-integration", "runs": ids}
            ]
        });
        b
    }

    fn good() -> B {
        bundle_with(vec![valid(), valid()])
    }

    fn refused(b: &B, needle: &str) {
        let v = b.verdict();
        assert!(
            v.errors.iter().any(|e| e.contains(needle)),
            "expected an error containing {needle:?}, got {:?}",
            v.errors
        );
    }

    #[test]
    fn ct_ws_57_valid_bundle_passes() {
        let v = good().verdict();
        assert!(v.is_valid(), "{:?}", v.errors);
    }

    #[test]
    fn ct_ws_57_integration_never_from_unit_or_generic_host() {
        // rule 5: a unit run behind a plugin-integration claim (the ct claim stays satisfiable at unit level)
        let mut unit = valid();
        unit["level"] = json!("unit");
        let mut b = bundle_with(vec![unit]);
        b.manifest["claims"][0]["level"] = json!("unit");
        assert!(
            parse(&serde_json::from_slice(&b.files["runs/bundle-run-0.json"]).unwrap()).is_ok()
        );
        refused(&b, "plugin-integration needs a real-card");
        // rule 5 through INV-WS-54: a valid generic-host Pass is never integration evidence
        let mut b = bundle_with(vec![generic("generic-host")]);
        b.manifest["claims"][0]["level"] = json!("generic-host");
        refused(&b, "plugin-integration needs a real-card");
        assert!(
            !b.verdict()
                .errors
                .iter()
                .any(|e| e.contains("CT-AUZ-01 at")),
            "the generic-host ct claim itself is satisfied; only the integration claim is refused"
        );
    }

    #[test]
    fn ct_ws_57_multi_card_never_from_one_card() {
        // rule 6: a real-card run behind a multi-card claim
        let mut b = good();
        b.manifest["claims"] = json!([{"kind": "multi-card", "runs": ["bundle-run-0"]}]);
        refused(&b, "multi-card needs a multi-card Pass");
    }

    #[test]
    fn ct_ws_57_integration_runs_record_their_hardware() {
        // rule 7 DENY: an otherwise valid real-card run without node_id behind a plugin-integration claim
        let mut b = good();
        let mut r: Value = serde_json::from_slice(&b.files["runs/bundle-run-1.json"]).unwrap();
        r["target"].as_object_mut().unwrap().remove("node_id");
        let sha = b.put("runs/bundle-run-1.json", &r);
        b.manifest["results"][1]["sha256"] = json!(sha);
        refused(&b, "does not record its hardware identity");
        // PRESERVE: the same run is fine behind a ct claim alone (rule 7 binds integration and multi-card claims)
        b.manifest["claims"] = json!([b.manifest["claims"][0].clone()]);
        assert!(b.verdict().is_valid(), "{:?}", b.verdict().errors);
    }

    #[test]
    fn ct_ws_57_each_rule_refuses_alone() {
        // rule 4: a ct claim at a level its runs do not reach
        let mut b = good();
        b.manifest["claims"][0]["level"] = json!("multi-card");
        refused(&b, "is not satisfied by every named run");
        // rule 3: a claim naming a run not in results, and a claim naming no run
        let mut b = good();
        b.manifest["claims"][1]["runs"] = json!(["bundle-run-9"]);
        refused(&b, "is not in results");
        let mut b = good();
        b.manifest["claims"][1]["runs"] = json!([]);
        refused(&b, "names no run");
        // rule 1: a digest mismatch, a missing file, a bundle with secrets
        let mut b = good();
        b.files
            .get_mut("runs/bundle-run-1.json")
            .unwrap()
            .push(b' ');
        refused(&b, "sha256 differs");
        let mut b = good();
        b.files.remove("build/agent.build-record.json");
        refused(&b, "missing from the bundle");
        let mut b = good();
        b.manifest["secrets_removed"] = json!(false);
        refused(&b, "secrets_removed is false");
        // rule 2: a build record that binds none of the runs' artifacts (INV-WS-49)
        let mut b = good();
        let mut other = build_record();
        other["binary"]["sha256"] = json!("ab".repeat(32));
        let sha = b.put("build/agent.build-record.json", &other);
        b.manifest["build_records"][0]["sha256"] = json!(sha);
        refused(&b, "binds no artifact");
        // paths stay inside the bundle
        let mut b = good();
        b.manifest["results"][0]["run_record"] = json!("../outside.json");
        refused(&b, "not a bundle-relative path");
        // a NoData run satisfies no claim, whatever its level (OD-WS-17: never a pass)
        let mut nd = valid();
        nd["outcome"] = json!("NoData");
        nd["health_post"] = json!([]);
        let b = bundle_with(vec![nd]);
        refused(&b, "plugin-integration needs a real-card");
    }
}
