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

/// The reserved `observed_guard` of a negative assertion whose forbidden request succeeded with real content (SEAM-01
/// §3.20, WP-D0-03). No SEAM-20 name can take it: every registered name carries its domain prefix (`S3_`, `AUZ_`, …).
pub const OBSERVED_ACCEPTED: &str = "ACCEPTED";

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

/// Registered run `labels` (SEAM-01 §3.20 vocabulary; append-only). `fault-dry-run` (WP-D4-02 task 3, XO 17 Nov
/// 2026): a tier-B `scenario run --dry-run-faults` record, whose fault steps were prechecked and never fired, so it
/// shows nothing about fault behaviour whatever its outcome.
pub const LABELS: &[&str] = &["throttled", "fault-dry-run"];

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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRef {
    /// Card identity (for example `fsp01-bf3`).
    pub card: String,
    /// Role it played.
    pub role: String,
    /// Fabric or link used, when any.
    #[serde(default)]
    pub fabric: Option<String>,
    /// This node's target as observed: `node_id`, card SKU (`card_model`, `part`), firmware, BSP, DOCA, `mode` and
    /// `mode_epoch` (its DevelopmentEpoch). Required per node on a `multi-card` record (WP-D4-02 task 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetProfile>,
    /// The node's topology tags (site, rack, server, power domain; SEAM-11) as the run saw them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topology_tags: Vec<String>,
    /// The topology generation those tags were read at (SEAM-11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_generation: Option<u64>,
    /// Where the evidence that this node is independent of the others lives (a record path or ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub independence_ref: Option<String>,
}

/// WP-D4-02 task 1 (§9.8.10): a `multi-card` record states, for every node, what it ran on and how it was
/// connected: a `target` with `node_id`, `card_model`, `firmware`, `bsp`, `doca` and `mode` (and `mode_epoch` when the
/// mode is `development`), its topology tags and generation, the independence-evidence reference and the fabric path
/// actually used. Fail closed: a missing field is an error, never a default.
pub fn multi_node_topology_errors(r: &RunRecord) -> Vec<String> {
    let mut e = Vec::new();
    if r.level != Level::MultiCard {
        return e;
    }
    for n in &r.topology {
        let mut lacks: Vec<&str> = Vec::new();
        match &n.target {
            None => lacks.push("target"),
            Some(t) => {
                for (k, v) in [
                    ("target.node_id", &t.node_id),
                    ("target.card_model", &t.card_model),
                    ("target.firmware", &t.firmware),
                    ("target.bsp", &t.bsp),
                    ("target.doca", &t.doca),
                    ("target.mode", &t.mode),
                ] {
                    if v.as_deref().is_none_or(|s| s.trim().is_empty()) {
                        lacks.push(k);
                    }
                }
                if t.mode.as_deref() == Some("development") && t.mode_epoch.is_none() {
                    lacks.push("target.mode_epoch");
                }
            }
        }
        if n.topology_tags.is_empty() {
            lacks.push("topology_tags");
        }
        if n.topology_generation.is_none() {
            lacks.push("topology_generation");
        }
        if n.independence_ref
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            lacks.push("independence_ref");
        }
        if n.fabric.as_deref().is_none_or(|s| s.trim().is_empty()) {
            lacks.push("fabric");
        }
        if !lacks.is_empty() {
            e.push(format!(
                "level multi-card: topology node `{}` lacks {} (WP-D4-02 task 1)",
                n.card,
                lacks.join(", ")
            ));
        }
    }
    e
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
    /// IP accounting per unit over the run, from the guard's result (SEAM-19 §3.23, INV-DEP-67; SEAM-01 0.65): each
    /// window's two readings and its delta, which [`validate`] re-derives. Optional; absent keeps the earlier meaning
    /// (nothing was read).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub ip_accounting: std::collections::BTreeMap<String, crate::guard::IpWindow>,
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

/// The hardware-label rules of SEAM-11 INV-TOP-48 (CT-TOP-50, WP-D4-01): single-card, VM or host-only evidence is
/// labelled with the hardware it ran on and never reports a multi-card or multi-host verdict.
///
/// - A card-level record (`real-card` or `multi-card`) whose `topology` names exactly one distinct card carries the
///   `single-card` dev limitation.
/// - A `multi-card` record names at least two distinct cards, and a `multi-host` record at least two distinct hosts,
///   whatever its outcome: a one-card or one-host record can never hold a multi-card, quorum-survival or
///   independent-domain verdict ([`satisfies`] already refuses it the credit; this refuses the record itself).
///
/// A VM or host-only record is a generic-host level, labelled by [`generic_host_errors`] (host class and
/// virtualization, SEAM-01 INV-WS-54).
pub fn hardware_label_errors(r: &RunRecord) -> Vec<String> {
    let mut e = Vec::new();
    let nodes: BTreeSet<&str> = r.topology.iter().map(|n| n.card.as_str()).collect();
    let single = r.dev_limitations.iter().any(|d| d == "single-card");
    match r.level {
        Level::RealCard | Level::MultiCard if nodes.len() == 1 && !single => {
            // SEAM-11 INV-TOP-48: a one-card record says so
            e.push(
                "topology names one card but dev_limitations lacks `single-card` (SEAM-11 INV-TOP-48)".to_owned(),
            );
        }
        _ => {}
    }
    match r.level {
        Level::MultiCard if nodes.len() < 2 => {
            // SEAM-11 INV-TOP-48: no multi-card verdict from fewer than two cards
            e.push(format!(
                "level multi-card with {} distinct card(s) in topology (SEAM-11 INV-TOP-48)",
                nodes.len()
            ));
        }
        Level::MultiHost if nodes.len() < 2 => {
            // SEAM-11 INV-TOP-48: no multi-host verdict from fewer than two hosts
            e.push(format!(
                "level multi-host with {} distinct host(s) in topology (SEAM-11 INV-TOP-48)",
                nodes.len()
            ));
        }
        _ => {}
    }
    if r.level == Level::MultiCard && single {
        // SEAM-11 INV-TOP-48: a record cannot be both single-card and multi-card
        e.push(
            "level multi-card with the `single-card` dev limitation (SEAM-11 INV-TOP-48)"
                .to_owned(),
        );
    }
    e
}

/// WP-D4-02 task 4: the `dev_limitations` a record's target makes mandatory. A `development` mode needs
/// `development-mode`, and a development-only DOCA (the version, also inside a package version such as
/// `1-3.5.0098-…`) needs its `doca-…-dev-only` label. `validate` refuses a record that lacks one, and `runner::assemble`
/// adds them, so a runner-built record always carries the labels its own target implies.
pub fn required_dev_limitations(t: Option<&TargetProfile>) -> Vec<&'static str> {
    let mut v = Vec::new();
    let Some(t) = t else { return v };
    if t.mode.as_deref() == Some("development") {
        v.push("development-mode");
    }
    if let Some(d) = t.doca.as_deref() {
        for (ver, label) in [
            ("3.5.0098", "doca-3.5.0098-dev-only"),
            ("3.0.0058", "doca-3.0.0058-dev-only"),
        ] {
            if d.contains(ver) {
                v.push(label);
            }
        }
    }
    v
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
    // SEAM-19 INV-DEP-67: a recorded IP window's delta is the one its readings give (one invocation, end - start, no
    // decrease), never taken on trust.
    for (unit, w) in &r.ip_accounting {
        if !crate::guard::ip_unit_allowed(unit, &r.run_id) {
            err(format!(
                "ip_accounting {unit}: neither an nv-stx unit or slice nor a unit this run created"
            ));
        }
        for m in crate::guard::ip_window_errors(unit, w) {
            err(m);
        }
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
    for m in hardware_label_errors(r) {
        err(m);
    }
    // WP-D3-01 task 6 (SEAM-01 §3.20): a missing label fails validation. A record whose card clock was set from the
    // host carries the `clock-set-from-host` limitation, so a host-set clock is never read as a synchronised one. A
    // card limitation, so it applies to card levels (a generic-host record is labelled by `generic_host_errors`).
    if matches!(r.level, Level::RealCard | Level::MultiCard)
        && r.card_clock
            .as_ref()
            .is_some_and(|c| c.sync == "set-from-host")
        && !r.dev_limitations.iter().any(|d| d == "clock-set-from-host")
    {
        err(
            "card_clock.sync is `set-from-host` but dev_limitations lacks `clock-set-from-host`"
                .to_owned(),
        );
    }
    for m in multi_node_topology_errors(r) {
        err(m);
    }
    // WP-D4-02 task 4: the labels the target makes mandatory
    for d in required_dev_limitations(r.target.as_ref()) {
        if !r.dev_limitations.iter().any(|x| x == d) {
            err(format!(
                "the target makes `{d}` mandatory but dev_limitations lacks it (WP-D4-02)"
            ));
        }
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
            // SEAM-01 INV-WS-26: (§3.20, WP-D0-03) the forbidden request succeeded with real content. That is not "the
            // guard could not be shown", it is the guard failing, so it is a failed assertion (ProductFailure on a
            // healthy run) and never a NoData reason: recording it as NoData would relabel a security failure.
            (Some(_), Some(o)) if o == OBSERVED_ACCEPTED => {
                if a.passed {
                    err(format!(
                        "negative {}: observed {OBSERVED_ACCEPTED} but passed is true",
                        a.id
                    ));
                }
            }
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

/// The registered `dev_limitations` that mark development-only evidence (WP-D4-02 task 4): a development-mode card, an
/// unsigned development or debug build, a development-only DOCA, development KMS custody. A record carrying any of them
/// never stands for a production-gate CT.
pub const DEVELOPMENT_ONLY: &[&str] = &[
    "development-mode",
    "unsigned-development",
    "debug-build",
    "doca-3.0.0058-dev-only",
    "doca-3.5.0098-dev-only",
    "kms-custody-colocated-dev",
];

/// WP-D4-02 task 4 (D24 release gate): why a record may not stand for a production-gate CT; empty when it may. A
/// production-gate CT needs card evidence (`real-card` or `multi-card`, never generic-host, SEAM-01 §3.22) for a CT
/// (never a qualification record, INV-WS-48), from a target recorded in `production` mode, with no development-only
/// dev limitation. A missing mode is unproven, so it is refused (fail closed). This is in addition to `validate` and
/// `satisfies`, which still decide validity, outcome and the card count.
pub fn production_gate_errors(r: &RunRecord) -> Vec<String> {
    let mut e = Vec::new();
    if !matches!(r.level, Level::RealCard | Level::MultiCard) {
        e.push(format!(
            "level {:?}: a production-gate CT needs real-card or multi-card evidence",
            r.level
        ));
    }
    if r.purpose != Purpose::Ct {
        e.push("a qualification record never stands for a CT (INV-WS-48)".to_owned());
    }
    match r.target.as_ref().and_then(|t| t.mode.as_deref()) {
        Some("production") => {}
        Some(m) => e.push(format!("target mode `{m}`, not production")),
        None => e.push("no target mode recorded: production mode is unproven".to_owned()),
    }
    for d in &r.dev_limitations {
        if DEVELOPMENT_ONLY.contains(&d.as_str()) {
            e.push(format!(
                "dev limitation `{d}` marks development-only evidence"
            ));
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WP-D4-02 task 4 DENY: a development-mode target without `development-mode`, and a dev-only DOCA (bare or inside
    /// a package version) without its label, are invalid records.
    #[test]
    fn required_dev_limitations_deny_a_missing_label() {
        let mut m = valid();
        m["dev_limitations"] = json!(["single-card", "doca-3.5.0098-dev-only"]);
        assert!(
            verdict(&m)
                .errors
                .iter()
                .any(|e| e.contains("`development-mode` mandatory")),
            "{:?}",
            verdict(&m).errors
        );
        for doca in ["3.5.0098", "1-3.5.0098-1.26.07.0.7.7.bf.4.16.0.14075"] {
            let mut d = valid();
            d["target"]["doca"] = json!(doca);
            d["dev_limitations"] = json!(["single-card", "development-mode"]);
            assert!(
                verdict(&d)
                    .errors
                    .iter()
                    .any(|e| e.contains("`doca-3.5.0098-dev-only` mandatory")),
                "{doca}: {:?}",
                verdict(&d).errors
            );
        }
        let mut o = valid();
        o["target"]["doca"] = json!("3.0.0058");
        assert!(
            verdict(&o)
                .errors
                .iter()
                .any(|e| e.contains("doca-3.0.0058-dev-only"))
        );
    }

    /// WP-D4-02 task 4 ALLOW: the committed valid fixture carries every label its target implies, and a target
    /// with no mode and no DOCA requires none.
    #[test]
    fn required_dev_limitations_allow_a_labelled_record() {
        assert!(
            verdict(&valid()).is_valid(),
            "{:?}",
            verdict(&valid()).errors
        );
        let p = parse(&valid()).unwrap();
        assert_eq!(
            required_dev_limitations(p.target.as_ref()),
            ["development-mode", "doca-3.5.0098-dev-only"]
        );
        assert!(required_dev_limitations(None).is_empty());
        assert!(required_dev_limitations(Some(&TargetProfile::default())).is_empty());
    }

    /// WP-D4-02 task 4 ALLOW: a production-mode card record without a development-only limitation stands for a
    /// production-gate CT (and the development-only list is registered vocabulary, so no entry is a typo).
    #[test]
    fn production_gate_allow_a_production_card_record() {
        for d in DEVELOPMENT_ONLY {
            assert!(DEV_LIMITATIONS.contains(d), "{d} is not registered");
        }
        let mut r = valid();
        r["target"]["mode"] = json!("production");
        r["target"]["doca"] = json!("3.9.0"); // a release DOCA: no dev-only label applies
        r["card_clock"]["sync"] = json!("ntp"); // a synchronised clock: no clock-set-from-host label (WP-D3-01 task 6)
        r["dev_limitations"] = json!(["single-card"]);
        assert!(verdict(&r).is_valid(), "{:?}", verdict(&r).errors);
        assert_eq!(
            production_gate_errors(&parse(&r).unwrap()),
            Vec::<String>::new()
        );
    }

    /// WP-D4-02 task 4 DENY: a development-mode target, a missing mode, each development-only limitation, a
    /// generic-host record and a qualification record are each refused for a production-gate CT; the committed
    /// valid fixture (a development-mode fsp01 record) is refused too.
    #[test]
    fn production_gate_deny_development_and_unproven_records() {
        let fixture = parse(&valid()).unwrap();
        assert!(
            production_gate_errors(&fixture)
                .iter()
                .any(|e| e.contains("target mode `development`")),
            "{:?}",
            production_gate_errors(&fixture)
        );
        let mut base = valid();
        base["target"]["mode"] = json!("production");
        base["dev_limitations"] = json!(["single-card"]);
        let mut none = base.clone();
        none["target"].as_object_mut().unwrap().remove("mode");
        assert!(production_gate_errors(&parse(&none).unwrap())[0].contains("unproven"));
        for d in DEVELOPMENT_ONLY {
            let mut r = base.clone();
            r["dev_limitations"] = json!(["single-card", d]);
            let e = production_gate_errors(&parse(&r).unwrap());
            assert!(e.len() == 1 && e[0].contains(d), "{d}: {e:?}");
        }
        let mut q = base.clone();
        q["purpose"] = json!("qualification");
        q["qualifies"] = json!(["WP-D4-02"]);
        q["ct_ids"] = json!([]);
        assert!(
            production_gate_errors(&parse(&q).unwrap())
                .iter()
                .any(|e| e.contains("INV-WS-48"))
        );
        let mut g = base.clone();
        g["level"] = json!("generic-host");
        assert!(
            production_gate_errors(&parse(&g).unwrap())
                .iter()
                .any(|e| e.contains("real-card or multi-card"))
        );
    }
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

    /// SEAM-01 §3.20 (WP-D0-03): a negative whose forbidden request was accepted is a product failure, never
    /// NoData. DENY: recording it as NoData (or Pass) is rejected; PRESERVE: the correct refusal stays Pass, and the
    /// wrong-guard and empty-response cases stay NoData (the test above).
    #[test]
    fn ct_ws_15_accepted_negative_is_product_failure_never_nodata() {
        let mut r = valid();
        r["assertions"][1]["observed_guard"] = json!(OBSERVED_ACCEPTED);
        r["assertions"][1]["passed"] = json!(false);
        for wrong in ["NoData", "Pass", "HarnessFailure"] {
            r["outcome"] = json!(wrong);
            assert!(
                !verdict(&r).is_valid(),
                "{wrong} accepted for an ACCEPTED negative"
            );
        }
        r["outcome"] = json!("ProductFailure");
        let v = verdict(&r);
        assert!(v.is_valid(), "{v:?}");
        assert!(v.no_data_reasons.is_empty(), "{v:?}");
        // an ACCEPTED observation can never be a passed negative
        r["assertions"][1]["passed"] = json!(true);
        assert!(has(&verdict(&r), "observed ACCEPTED but passed is true"));
        // PRESERVE: the valid fixture's correct refusal is still Pass
        assert!(verdict(&valid()).is_valid());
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

    /// CT-TOP-50 (SEAM-11 INV-TOP-48) ALLOW: a one-card record labelled `single-card` is valid and satisfies a
    /// real-card CT, never a multi-card one; a multi-card record over two distinct cards without the label, each node
    /// stating its target, tags, generation, independence evidence and fabric (WP-D4-02 task 1), is valid and
    /// satisfies a multi-card CT.
    #[test]
    fn ct_top_50_allow_labelled_single_card_and_two_card_records() {
        let r = valid();
        assert_eq!(r["level"], json!("real-card"));
        assert!(verdict(&r).is_valid());
        let p = parse(&r).unwrap();
        assert!(satisfies(&p, Level::RealCard));
        assert!(!satisfies(&p, Level::MultiCard));

        let m = multi_card_record();
        assert!(verdict(&m).is_valid(), "{:?}", verdict(&m).errors);
        assert!(satisfies(&parse(&m).unwrap(), Level::MultiCard));
    }

    /// CT-TOP-50 (SEAM-11 INV-TOP-48) DENY: a one-card record without the `single-card` label, a multi-card verdict
    /// from one card (as a Pass and as any other outcome), a multi-card record that says single-card, and a
    /// multi-host record over one host are each refused by the validator itself, not only denied the credit.
    #[test]
    fn ct_top_50_deny_unlabelled_or_overclaimed_single_card_records() {
        let mut r = valid();
        r["dev_limitations"] = json!(["doca-3.5.0098-dev-only"]);
        assert!(has(&verdict(&r), "lacks `single-card`"));

        let mut m = valid();
        m["level"] = json!("multi-card");
        assert!(has(
            &verdict(&m),
            "level multi-card with 1 distinct card(s)"
        ));
        assert!(has(
            &verdict(&m),
            "multi-card with the `single-card` dev limitation"
        ));
        m["outcome"] = json!("NoData");
        m["health_post"] = json!([]);
        assert!(
            has(&verdict(&m), "level multi-card with 1 distinct card(s)"),
            "refused whatever the outcome"
        );

        let mut dup = valid();
        dup["level"] = json!("multi-card");
        dup["dev_limitations"] = json!(["doca-3.5.0098-dev-only"]);
        let same = dup["topology"][0].clone();
        dup["topology"].as_array_mut().unwrap().push(same);
        assert!(
            has(&verdict(&dup), "level multi-card with 1 distinct card(s)"),
            "the same card listed twice is one card"
        );
    }

    /// WP-D3-01 task 6 (SEAM-01 §3.20): a missing label fails validation. ALLOW: a host-set clock with the
    /// `clock-set-from-host` limitation, and a synchronised clock or no card clock without it, are valid. DENY: a
    /// host-set clock without the limitation is refused, whatever the outcome.
    #[test]
    fn wp_d3_01_host_set_clock_needs_its_label() {
        let r = valid();
        assert_eq!(r["card_clock"]["sync"], json!("set-from-host"));
        assert!(verdict(&r).is_valid(), "{:?}", verdict(&r).errors);
        let mut ntp = valid();
        ntp["card_clock"]["sync"] = json!("ntp");
        ntp["dev_limitations"] =
            json!(["single-card", "doca-3.5.0098-dev-only", "development-mode"]);
        assert!(verdict(&ntp).is_valid(), "{:?}", verdict(&ntp).errors);
        let mut none = ntp.clone();
        none.as_object_mut().unwrap().remove("card_clock");
        assert!(verdict(&none).is_valid(), "{:?}", verdict(&none).errors);

        let mut bare = valid();
        bare["dev_limitations"] =
            json!(["single-card", "doca-3.5.0098-dev-only", "development-mode"]);
        assert!(has(&verdict(&bare), "lacks `clock-set-from-host`"));
        bare["outcome"] = json!("NoData");
        bare["health_post"] = json!([]);
        assert!(
            has(&verdict(&bare), "lacks `clock-set-from-host`"),
            "refused whatever the outcome"
        );
    }

    /// A two-card record whose every node states what WP-D4-02 task 1 requires (the fixture's target per node, a node
    /// ID and DevelopmentEpoch, tags, generation, independence evidence and fabric).
    fn multi_card_record() -> Value {
        let mut m = valid();
        m["level"] = json!("multi-card");
        // the fixture's development-mode target and dev-only DOCA make both labels mandatory (WP-D4-02 task 4)
        m["dev_limitations"] = json!([
            "doca-3.5.0098-dev-only",
            "development-mode",
            "clock-set-from-host"
        ]);
        let mut node = m["topology"][0].clone();
        let mut t = m["target"].clone();
        t["node_id"] = json!("nd_a");
        t["mode_epoch"] = json!(12);
        node["target"] = t;
        node["topology_tags"] = json!(["site:lab", "rack:r1"]);
        node["topology_generation"] = json!(4);
        node["independence_ref"] = json!("evidence/runs/independence-a");
        node["fabric"] = json!("p0-tor1");
        let mut second = node.clone();
        second["card"] = json!("lab-bf3-2");
        second["target"]["node_id"] = json!("nd_b");
        second["independence_ref"] = json!("evidence/runs/independence-b");
        m["topology"] = json!([node, second]);
        m
    }

    /// WP-D4-02 task 1 DENY: a multi-card record is refused for each node that lacks its target, a target field, the
    /// DevelopmentEpoch of a development-mode node, its tags or generation, its independence evidence or its fabric;
    /// a real-card record (one card, `single-card`) is not asked for them.
    #[test]
    fn wp_d4_02_task_1_multi_card_nodes_state_target_tags_independence_and_fabric() {
        let m = multi_card_record();
        assert!(verdict(&m).is_valid(), "{:?}", verdict(&m).errors);
        let lacks = |f: &dyn Fn(&mut Value), want: &str| {
            let mut x = multi_card_record();
            f(&mut x);
            let v = verdict(&x);
            assert!(
                has(&v, &format!("topology node `lab-bf3-2` lacks {want}")),
                "{want}: {:?}",
                v.errors
            );
        };
        lacks(
            &|x| {
                x["topology"][1].as_object_mut().unwrap().remove("target");
            },
            "target",
        );
        lacks(
            &|x| x["topology"][1]["target"]["node_id"] = Value::Null,
            "target.node_id",
        );
        lacks(
            &|x| x["topology"][1]["target"]["doca"] = json!(" "),
            "target.doca",
        );
        lacks(
            &|x| x["topology"][1]["target"]["mode_epoch"] = Value::Null,
            "target.mode_epoch",
        );
        lacks(
            &|x| x["topology"][1]["topology_tags"] = json!([]),
            "topology_tags",
        );
        lacks(
            &|x| x["topology"][1]["topology_generation"] = Value::Null,
            "topology_generation",
        );
        lacks(
            &|x| x["topology"][1]["independence_ref"] = Value::Null,
            "independence_ref",
        );
        lacks(&|x| x["topology"][1]["fabric"] = Value::Null, "fabric");
        // a production-mode node needs no DevelopmentEpoch
        let mut p = multi_card_record();
        p["topology"][1]["target"]["mode"] = json!("production");
        p["topology"][1]["target"]["mode_epoch"] = Value::Null;
        assert!(multi_node_topology_errors(&parse(&p).unwrap()).is_empty());
        // ALLOW: the single-card fixture states none of them and stays valid
        assert!(multi_node_topology_errors(&parse(&valid()).unwrap()).is_empty());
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
            ..Default::default()
        });
        // CT-TOP-50 (SEAM-11 INV-TOP-48): a two-card record no longer carries the one-card fixture's label
        m.dev_limitations.retain(|d| d != "single-card");
        // WP-D4-02 task 1: two cards whose nodes state no target, tags, independence or fabric are not enough either
        assert!(
            !satisfies(&m, Level::MultiCard),
            "two bare nodes never satisfy a multi-card CT"
        );
        assert!(satisfies(
            &parse(&multi_card_record()).unwrap(),
            Level::MultiCard
        ));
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
                    // A map keyed by unit name: every key is one schema path, `*` (`additionalProperties`).
                    let k = if at == "/ip_accounting" {
                        "*"
                    } else {
                        k.as_str()
                    };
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
        if let Some(a) = s.get("additionalProperties").filter(|a| a.is_object()) {
            let path = format!("{at}/*");
            out.insert(path.clone());
            schema_keys(a, root, &path, out);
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
        r.topology[0].target = r.target.clone();
        r.topology[0].topology_tags = vec!["rack:r1".into()];
        r.topology[0].topology_generation = Some(1);
        r.topology[0].independence_ref = Some("evidence/runs/x".into());
        r.fixtures[0].seed = Some("1".into());
        // Both shapes of every IP sample and delta, each window consistent with its readings.
        let c = |n| crate::guard::IpCounters {
            egress_packets: n,
            ingress_packets: n,
            egress_bytes: n,
            ingress_bytes: n,
        };
        let read = |n| crate::guard::IpSample::Read {
            invocation_id: "i1".into(),
            counters: c(n),
        };
        let gone = || crate::guard::IpSample::Unavailable {
            reason: "not-loaded".into(),
        };
        r.ip_accounting = [
            ("nvstx.slice", crate::guard::ip_window(read(3), read(5))),
            ("nv-stx-x.service", crate::guard::ip_window(gone(), gone())),
        ]
        .into_iter()
        .map(|(u, w)| (u.to_owned(), w))
        .collect();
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
            "ip_accounting",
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

    /// SEAM-19 INV-DEP-67: a record carries IP windows only for nv-stx units and slices or the run's own units.
    #[test]
    fn ip_accounting_keys_are_nv_stx_units_or_the_runs_own() {
        let base = parse(&fault_run()).unwrap();
        assert!(validate(&base).is_valid(), "{:?}", validate(&base));
        let gone = || crate::guard::IpSample::Unavailable {
            reason: "not-loaded".into(),
        };
        let with = |unit: String| {
            let mut r = base.clone();
            r.ip_accounting = [(unit, crate::guard::ip_window(gone(), gone()))].into();
            validate(&r)
        };
        let own = format!("run-{}-pc.service", base.run_id);
        for good in [
            "nvstx.slice".to_owned(),
            "nv-stx-agent.service".to_owned(),
            own,
        ] {
            assert!(
                with(good.clone()).is_valid(),
                "{good}: {:?}",
                with(good.clone())
            );
        }
        let v = with("kubelet.service".into());
        assert!(
            v.errors.len() == 1 && v.errors[0].starts_with("ip_accounting kubelet.service"),
            "{v:?}"
        );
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
        // CT-TOP-50 (SEAM-11 INV-TOP-48) DENY: a multi-host verdict from one host is refused by the validator itself.
        assert!(has(
            &verdict(&m),
            "level multi-host with 1 distinct host(s)"
        ));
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
}
