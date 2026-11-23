//! The privileged helper's request and result (SEAM-19 §3.6 queue protocol): what `nv-stx-agent` writes to
//! `/run/nv-stx/helper/queue/<request_id>.json` and `nv-stx-helper drain-queue` reads, and what the helper records in
//! `/run/nv-stx/helper/results/<request_id>.json`.
//!
//! One envelope, one schema string (`nv-stx.helper-request.v1`), the verb as the internally tagged discriminator of
//! `action`, unknown members refused at every level (`schemas/config/helper-request.v1.schema.json`):
//!
//! ```json
//! {"schema": "nv-stx.helper-request.v1", "request_id": "op_…", "node_id": "nd_…", "journal_seq": 7,
//!  "expected_development_epoch": 1,
//!  "action": {"verb": "unit_control", "unit": "nv-stx-provider@cp-023.socket", "op": "start",
//!             "expected_release": "sha256:…"}}
//! ```
//!
//! The verbs are `unit_control` (S1.18 slice 2a), `install_release` and `activate_generation` (S1.7, SEAM-19 owner
//! rulings Q1-Q3 of 10 November 2026):
//!
//! ```json
//! {"verb": "install_release", "artifact": "sha256:<hex>"}
//! {"verb": "activate_generation", "target": {"installation": "cp-023"}, "artifact": "sha256:<hex>", "generation": 0}
//! {"verb": "activate_generation", "target": {"role": "kms"}, "artifact": "sha256:<hex>", "generation": 0}
//! ```
//!
//! Neither new verb carries a path (no `staged_dir`): the helper derives every path from `artifact` and the closed
//! instance list.
//!
//! `withdraw_release` (SEAM-19 ruling of 20 November 2026, nv-stx3, (i) and amendments A-C) withdraws a removed plugin
//! release node-wide, bound to the plugin installation's `removed` record; no path either:
//!
//! ```json
//! {"verb": "withdraw_release", "artifact": "sha256:<hex>"}
//! ```
//!
//! `install_unit` (S1.4 (a)) is §3.6 `InstallUnit` with only its preset drop-in half: a `.service` unit and the
//! typed values of its `50-nv-stx-preset.conf` ([`PresetDropIn`]), never file text or a path:
//!
//! ```json
//! {"verb": "install_unit", "unit": "nv-stx-provider@cp-023.service",
//!  "dropin": {"preset": "dev-combined-bf3-b3220@2", "allowed_cpus": "5-6", "cpu_weight": 100, "cpu_quota_milli": 1500,
//!             "memory_high_bytes": 1, "memory_max_bytes": 2, "memlock_bytes": 0, "tasks_max": 64, "nofile_max": 1024,
//!             "io_weight": 100}}
//! ```
//!
//! `dev_dump` (S2.11 slice 2, WP-D1-11) asks for a controlled development dump of a hosted provider's running process
//! ([`crate::dev_dump`]); no unit name, pid or path, only the installation, its instance, the capture's ID and the
//! development session:
//!
//! ```json
//! {"verb": "dev_dump", "installation_id": "in_…", "instance": "cp-023", "capture_id": "cp_…", "session": "ds_…"}
//! ```
//!
//! `install_webhook_file` (CP-001 / S4.23 T2 (b) P1) writes one storage webhook file, bound to the host-journal type
//! `0x0045` record at `journal_seq` ([`crate::webhook_file`]); no path and no content, only the service (always
//! `storage`), the destination name, the kind and the content's SHA-256:
//!
//! ```json
//! {"verb": "install_webhook_file", "service": "storage", "name": "hooks", "kind": "key", "sha256": "<64 hex>"}
//! ```
//! The read is strict: a duplicate key at any depth, an unknown member, a non-canonical ID or digest
//! text, a unit name outside `nv-stx-[a-z0-9@-]+\.(service|socket)`, an `instance_token` that is not the §3.7
//! `InstanceToken`'s unit-environment form ([`LaunchToken`]: 64 lowercase hex, not all zero), a target other than a
//! hostable installation or the `kms`, `storage` or `lb` role (every other role is reserved: the SEAM-19 co-owners' Q2
//! lift of 13 November 2026, storage since the XO's q134, lb since S4.22), a `generation` above 2^53 - 1, and a zero `journal_seq` or epoch are refused.
//! Whether a well-formed request is *allowed* is the helper's decision, not this parser's.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{CaptureId, DevSessionId, InstallationId, NodeId, OperationId};
use nv_stx_types::topology::ServiceRole;
use serde::Deserialize;

use crate::instance_token::{InstanceToken, InstanceTokenError};
use crate::preset::{CpuSet, PresetDropIn};

/// The request's `schema` tag: the one schema string of the helper queue.
pub const REQUEST_SCHEMA: &str = "nv-stx.helper-request.v1";

/// The helper's queue directory (SEAM-19 §3.6), root:`nvstx-agent` 0770.
pub const HELPER_QUEUE_DIR: &str = "/run/nv-stx/helper/queue";

/// The helper's results directory, a sibling of the queue (SEAM-19 §3.6 step 2).
pub const HELPER_RESULTS_DIR: &str = "/run/nv-stx/helper/results";

/// The helper's 256-entry completed-ID ring (SEAM-19 §3.6 step 3).
pub const HELPER_DONE_FILE: &str = "/run/nv-stx/helper/done";

/// How many completed request IDs the ring keeps.
pub const DONE_RING_ENTRIES: usize = 256;

/// The largest request file.
pub const MAX_REQUEST_BYTES: u64 = 64 << 10;

/// The longest unit name accepted.
const MAX_UNIT_BYTES: usize = 128;

/// (S5.8 slice 9) The HAProxy frontend unit (SEAM-19 §3.5 `nv-stx-frontend.service`, `ExecReload=`): the helper's
/// `UnitControl` accepts it for [`UnitOp::Reload`] only, with no instance token and an all-zero `expected_release`
/// (a third-party runtime, no admitted nv-stx release); every other op on it is refused.
pub const FRONTEND_UNIT: &str = "nv-stx-frontend.service";

/// (CP-001 / S4.23 T2 (b) P2) The storage release's worker plumbing units (installed, not enabled, by the storage
/// release's `InstallRelease`, S4.23 T2 P3): the worker-slot records oneshot and the worker unit control socket. The
/// helper's `UnitControl` accepts each for [`UnitOp::Start`] only, with no instance token, `expected_release` the
/// storage role's admitted release and a `journal_seq` naming storage's current `active` record; the agent asks for both
/// before every storage launch and relaunch. Every other op on them is refused.
pub const STORAGE_WORKER_UNITS: [&str; 2] = [
    "nv-stx-worker-slots.service",
    "nv-stx-worker-ctl-storage.socket",
];

/// The `UnitControl` operations (SEAM-19 §3.6 `UnitOp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitOp {
    /// `systemctl start`.
    Start,
    /// `systemctl stop`.
    Stop,
    /// `systemctl restart`.
    Restart,
    /// `systemctl reload`.
    Reload,
    /// `systemctl daemon-reload` after a drop-in change.
    ReloadDropins,
}

impl UnitOp {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::ReloadDropins => "reload_dropins",
        }
    }
}

/// A unit name of the nv-stx set: `nv-stx-[a-z0-9@-]+\.(service|socket)` (SEAM-19 §3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitName(String);

impl UnitName {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for UnitName {
    type Err = RequestInvalid;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = RequestInvalid("unit is not an nv-stx unit name");
        if s.len() > MAX_UNIT_BYTES {
            return Err(bad);
        }
        let stem = s
            .strip_suffix(".service")
            .or_else(|| s.strip_suffix(".socket"))
            .ok_or(bad)?;
        let rest = stem.strip_prefix("nv-stx-").ok_or(bad)?;
        if rest.is_empty()
            || !rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'@' || b == b'-')
        {
            return Err(bad);
        }
        Ok(Self(s.to_owned()))
    }
}

/// A `UnitControl` request's `instance_token` (SEAM-19 §3.6, §3.7): a role launch's [`InstanceToken`] in its
/// unit-environment form, exactly 64 lowercase hex characters and not all zero, checked by the token's own parser
/// ([`InstanceToken::from_env_value`]). Like the token, it has no `Display` or serde form and its `Debug` prints no
/// character of it, so a request reaches no log through formatting; equality (request round trips) compares in
/// constant time.
#[derive(Clone)]
pub struct LaunchToken(String);

impl LaunchToken {
    /// The request form of `token`.
    #[must_use]
    pub fn from_token(token: &InstanceToken) -> Self {
        Self(token.env_value())
    }

    /// Reads the request form.
    ///
    /// # Errors
    /// As [`InstanceToken::from_env_value`]: not exactly 64 characters, not lowercase hex, or all zero.
    pub fn parse(text: &str) -> Result<Self, InstanceTokenError> {
        InstanceToken::from_env_value(text).map(|t| Self::from_token(&t))
    }

    /// The 64 lowercase hex characters: only for the request's JSON and the helper's root-only launch environment
    /// file. Never log it.
    #[must_use]
    pub fn env_value(&self) -> &str {
        &self.0
    }
}

impl PartialEq for LaunchToken {
    fn eq(&self, other: &Self) -> bool {
        verify_slices_are_equal(self.0.as_bytes(), other.0.as_bytes()).is_ok()
    }
}

impl Eq for LaunchToken {}

impl fmt::Debug for LaunchToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LaunchToken(<redacted>)")
    }
}

/// The largest `generation` a request may carry: 2^53 - 1, the largest integer every JSON reader holds exactly.
pub const MAX_GENERATION: u64 = (1 << 53) - 1;

/// A provider instance of the closed [`HOSTABLE_PROVIDERS`] list, holding the list's own `&'static str`: an instance
/// is never text taken from a request.
///
/// [`HOSTABLE_PROVIDERS`]: crate::bootstrap::HOSTABLE_PROVIDERS
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedInstance(&'static str);

impl HostedInstance {
    /// The instance name, as the closed list spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl FromStr for HostedInstance {
    type Err = RequestInvalid;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // SEAM-19 INV-DEP-36: the instance is an entry of the compiled list, never the request's text
        crate::bootstrap::HOSTABLE_PROVIDERS
            .iter()
            .copied()
            .find(|i| *i == s)
            .map(Self)
            .ok_or(RequestInvalid(
                "target installation is not a hostable provider",
            ))
    }
}

/// What `ActivateGeneration` activates (SEAM-19 owner ruling Q2 of 10 November 2026): an installation keyed by its
/// instance, or (the co-owners' Q2 lift, 13 November 2026) a role, `{"role": "kms"}` on the wire. The parser builds a
/// `Role` only for a role of [`crate::role_activation::ACTIVATED_ROLES`] (`kms`, `storage`, `lb`, `metadata-tikv`,
/// `metadata-pd`); every other role is reserved and refused, and the helper checks the role again before it acts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationTarget {
    /// `installations/<instance>/`.
    Installation(HostedInstance),
    /// `roles/<role>/` (SEAM-19 §3.9), its name the SEAM-18 `svc` spelling.
    Role(ServiceRole),
}

/// The wire name of a role target: the SEAM-18 `svc` spelling (`kms`).
#[must_use]
pub const fn role_target_name(role: ServiceRole) -> &'static str {
    crate::readiness::role_name(role)
}

/// Reads a role target: a known role name that is activated (`kms`, `storage`, `lb`, `metadata-tikv`, `metadata-pd`);
/// a known role that is not is reserved.
fn role_target(s: &str) -> Result<ServiceRole, RequestInvalid> {
    let role = ServiceRole::ALL
        .into_iter()
        .find(|r| role_target_name(*r) == s)
        .ok_or(RequestInvalid("target role is not a service role name"))?;
    // the co-owners' Q2 lift, the XO's q134, S4.22 and OQ-D0-17 (B): kms, storage, lb, metadata-tikv and metadata-pd,
    // every other role reserved
    if !crate::role_activation::activated(role) {
        return Err(RequestInvalid(
            "target role is reserved: only kms, storage, lb, metadata-tikv and metadata-pd are activated",
        ));
    }
    Ok(role)
}

/// The request's action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperAction {
    /// Start, stop, restart or reload one nv-stx unit. For a provider (S2.2 task 5d-b-1) the helper acts only on
    /// `nv-stx-provider@<instance>.socket` whose `<instance>` is the instance of the `0x8032` record at the request's
    /// `journal_seq`, read by the helper itself (`crate::provider_run`). The request carries no entrypoint or path: the
    /// helper derives the service's `ExecStart=` from the admitted release.
    UnitControl {
        /// The unit.
        unit: UnitName,
        /// The operation.
        op: UnitOp,
        /// The release the agent expects the unit to run.
        expected_release: ArtifactDigest,
        /// The per-launch supervisor-channel token of a role unit's start or restart (§3.7), which the helper places
        /// in that launch's unit environment; absent for every other request, and refused for a provider unit.
        instance_token: Option<LaunchToken>,
    },
    /// Copy the agent's verified staged tree of `artifact` into `releases/<hex>/` (§3.6, §3.17 step 2), or, for a
    /// `native-dependency`, into `releases/native-deps/<name>/<release_id>/` named by its verified manifest (joint
    /// ruling, 12 November 2026). No path: the helper derives `packages/staged/<artifact>/` and
    /// `<artifact>.manifest.json` itself (owner ruling Q1).
    InstallRelease {
        /// The verified artifact.
        artifact: ArtifactDigest,
    },
    /// Withdraw the plugin release `artifact` node-wide (SEAM-19 ruling of 20 November 2026, nv-stx3, (i) and
    /// amendments A-C): the helper writes the empty marker `releases-withdrawn/<hex>` beside `releases/`, never inside
    /// a release tree, and deletes no release byte. Bound to the plugin installation's `removed` record (the request's
    /// `journal_seq`), as `InstallRelease` is bound to the `installed` one; the agent asks it when the removal ends the
    /// last live plugin installation of `artifact`. No path: the helper derives the marker from `artifact`.
    WithdrawRelease {
        /// The removed release.
        artifact: ArtifactDigest,
    },
    /// Point `installations/<instance>/active` at `releases/<hex>` and advance its generation (§3.17 step 3).
    ActivateGeneration {
        /// What to activate.
        target: ActivationTarget,
        /// The installed release.
        artifact: ArtifactDigest,
        /// The generation the agent expects is current (`n`); the helper writes `n + 1`.
        generation: u64,
    },
    /// §3.6 `InstallUnit`, its preset drop-in half only (S1.4 (a)): the helper renders `dropin` itself
    /// ([`PresetDropIn::render`]) into `<unit>.d/50-nv-stx-preset.conf` and reloads systemd. No unit text, artifact,
    /// file text or path: the unit-text half (`artifact`) is not in this revision and is refused as an unknown member.
    InstallUnit {
        /// A `.service` unit of the nv-stx set.
        unit: UnitName,
        /// The unit's budgeted limits.
        dropin: PresetDropIn,
    },
    /// A controlled development dump (S2.11 slice 2, WP-D1-11; [`crate::dev_dump`]) of the running provider process of
    /// `instance`, whose deciding `0x8032` record (at the request's `journal_seq`) is installation `installation_id`'s
    /// and runs. No unit name, pid or path: the helper derives the unit from the closed instance list and reads its
    /// `MainPID` itself. Development mode only.
    DevDump {
        /// The installation.
        installation_id: InstallationId,
        /// Its hosted provider instance.
        instance: HostedInstance,
        /// The capture's ID: the writer unit's instance and the dump files' stem.
        capture_id: CaptureId,
        /// The development session that asked (the capture label's `session`).
        session: DevSessionId,
    },
    /// A development CPU profile (S2.11 slice 3, WP-D1-11; XO, 18 November 2026): `perf record` of the running provider
    /// process of `instance` for `spec`, bound as [`Self::DevDump`] is. Development mode only.
    DevProfile {
        /// The installation.
        installation_id: InstallationId,
        /// Its hosted provider instance.
        instance: HostedInstance,
        /// The capture's ID: the profile writer unit's instance and the profile files' stem.
        capture_id: CaptureId,
        /// The development session that asked (the profile label's `session`).
        session: DevSessionId,
        /// Seconds and samples per second, each in its range.
        spec: crate::dev_dump::ProfileSpec,
    },
    /// Write one storage webhook file (CP-001 / S4.23 T2 (b) P1; XO grant of host-journal type `0x0045`,
    /// [`crate::webhook_file`]): bound to the `0x0045` `WebhookFileDelivery` record at the request's `journal_seq`,
    /// whose name, kind and SHA-256 must equal these. No path and no content: the helper reads the agent's staged copy
    /// `<STAGED_DIR>/<sha256 hex>`, checks its digest, and writes `<name>.key` or `<name>-ca.pem` directly in
    /// `WEBHOOK_DIR`, 0600, owned by the storage role's account.
    InstallWebhookFile {
        /// Always [`crate::webhook_file::SERVICE`] (`storage`), the one service with webhook files.
        service: &'static str,
        /// The destination name, within [`crate::webhook_file::name_ok`].
        name: String,
        /// The file's kind.
        kind: crate::webhook_file::WebhookFileKind,
        /// The content's SHA-256.
        sha256: [u8; 32],
    },
}

impl HelperAction {
    /// The verb, as the wire names it.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::UnitControl { .. } => "unit_control",
            Self::InstallRelease { .. } => "install_release",
            Self::WithdrawRelease { .. } => "withdraw_release",
            Self::ActivateGeneration { .. } => "activate_generation",
            Self::InstallUnit { .. } => "install_unit",
            Self::DevDump { .. } => "dev_dump",
            Self::DevProfile { .. } => "dev_profile",
            Self::InstallWebhookFile { .. } => "install_webhook_file",
        }
    }
}

/// One helper request, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperRequest {
    /// The §3.6 request ID; the queue file is `<request_id>.json`.
    pub request_id: OperationId,
    /// The node the request is for.
    pub node_id: NodeId,
    /// The host-journal record that authorized the action (a provider `UnitControl`: its `0x8032` record, which must
    /// also be that instance's latest when the helper acts).
    pub journal_seq: u64,
    /// The development epoch the agent expects (OD-DEP-12).
    pub expected_development_epoch: DevelopmentEpoch,
    /// What to do.
    pub action: HelperAction,
}

/// Why a request is refused. The message names the rule, never a value from the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestInvalid(pub &'static str);

impl fmt::Display for RequestInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "helper request: {}", self.0)
    }
}

impl std::error::Error for RequestInvalid {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    request_id: String,
    node_id: String,
    journal_seq: u64,
    expected_development_epoch: u64,
    action: RawAction,
}

#[derive(Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
enum RawAction {
    UnitControl {
        unit: String,
        op: UnitOp,
        expected_release: String,
        #[serde(default)]
        instance_token: Option<String>,
    },
    InstallRelease {
        artifact: String,
    },
    WithdrawRelease {
        artifact: String,
    },
    ActivateGeneration {
        /// `{"installation": <instance>}` or `{"role": <role>}`: exactly one member, a string (a map of strings, so
        /// a `null` member is refused rather than read as absent).
        target: std::collections::BTreeMap<String, String>,
        artifact: String,
        generation: u64,
    },
    InstallUnit {
        unit: String,
        dropin: RawDropIn,
    },
    DevDump {
        installation_id: String,
        instance: String,
        capture_id: String,
        session: String,
    },
    DevProfile {
        installation_id: String,
        instance: String,
        capture_id: String,
        session: String,
        seconds: u64,
        hz: u64,
    },
    InstallWebhookFile {
        service: String,
        name: String,
        kind: String,
        sha256: String,
    },
}

/// `install_unit`'s `dropin` ([`PresetDropIn`]); the two optional members are absent, never `null`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDropIn {
    preset: String,
    #[serde(default)]
    allowed_cpus: Option<String>,
    cpu_weight: u16,
    #[serde(default)]
    cpu_quota_milli: Option<u32>,
    memory_high_bytes: u64,
    memory_max_bytes: u64,
    memlock_bytes: u64,
    tasks_max: u32,
    nofile_max: u32,
    io_weight: u16,
}

/// The target object: exactly one member, `installation` or `role`.
fn activation_target(
    t: &std::collections::BTreeMap<String, String>,
) -> Result<ActivationTarget, RequestInvalid> {
    let mut members = t.iter();
    let (Some((k, v)), None) = (members.next(), members.next()) else {
        return Err(RequestInvalid(
            "target is not one member, installation or role",
        ));
    };
    match k.as_str() {
        "installation" => v.parse().map(ActivationTarget::Installation),
        "role" => role_target(v).map(ActivationTarget::Role),
        _ => Err(RequestInvalid(
            "target is not one member, installation or role",
        )),
    }
}

fn text<T: FromStr>(s: &str, rule: &'static str) -> Result<T, RequestInvalid> {
    s.parse().map_err(|_| RequestInvalid(rule))
}

/// 32 bytes from exactly 64 lowercase hex characters; `None` for any other text.
fn sha256_hex(s: &str) -> Option<[u8; 32]> {
    // lowercase only: `from_str_radix` alone would also take upper case and a sign
    if s.len() != 64
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let at = i.checked_mul(2)?;
        *o = u8::from_str_radix(s.get(at..at.checked_add(2)?)?, 16).ok()?;
    }
    Some(out)
}

impl HelperRequest {
    /// Reads a request file's bytes.
    ///
    /// # Errors
    /// [`RequestInvalid`] for anything but one well-formed request.
    pub fn parse(bytes: &[u8]) -> Result<Self, RequestInvalid> {
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_REQUEST_BYTES) {
            return Err(RequestInvalid("the file is larger than a request can be"));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| RequestInvalid("not UTF-8"))?;
        let v = crate::strict_json::parse(s).map_err(|_| RequestInvalid("not strict JSON"))?;
        // an optional drop-in member is absent, never `null` (the schema's integer and string types)
        if v.pointer("/action/dropin")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|o| o.values().any(serde_json::Value::is_null))
        {
            return Err(RequestInvalid("a dropin member is null"));
        }
        let raw: Raw = serde_json::from_value(v)
            .map_err(|_| RequestInvalid("not the helper request shape"))?;
        if raw.schema != REQUEST_SCHEMA {
            return Err(RequestInvalid("unknown schema"));
        }
        if raw.journal_seq == 0 {
            return Err(RequestInvalid("journal_seq 0"));
        }
        let action = match raw.action {
            RawAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token,
            } => {
                // exactly the InstanceToken's unit-environment form (SEAM-19 §3.7); the refusal names the rule only
                let instance_token = instance_token
                    .map(|t| LaunchToken::parse(&t))
                    .transpose()
                    .map_err(|_| {
                        RequestInvalid(
                            "instance_token is not 64 lowercase hex characters, not all zero",
                        )
                    })?;
                HelperAction::UnitControl {
                    unit: unit.parse()?,
                    op,
                    expected_release: text(
                        &expected_release,
                        "expected_release is not an artifact digest",
                    )?,
                    instance_token,
                }
            }
            RawAction::InstallRelease { artifact } => HelperAction::InstallRelease {
                artifact: text(&artifact, "artifact is not an artifact digest")?,
            },
            RawAction::WithdrawRelease { artifact } => HelperAction::WithdrawRelease {
                artifact: text(&artifact, "artifact is not an artifact digest")?,
            },
            RawAction::ActivateGeneration {
                target,
                artifact,
                generation,
            } => {
                if generation > MAX_GENERATION {
                    return Err(RequestInvalid("generation is larger than 2^53 - 1"));
                }
                HelperAction::ActivateGeneration {
                    target: activation_target(&target)?,
                    artifact: text(&artifact, "artifact is not an artifact digest")?,
                    generation,
                }
            }
            RawAction::InstallUnit { unit, dropin } => {
                let unit: UnitName = unit.parse()?;
                if !unit.as_str().ends_with(".service") {
                    return Err(RequestInvalid("install_unit names a .service unit"));
                }
                let allowed_cpus = match dropin.allowed_cpus {
                    Some(c) => Some(
                        CpuSet::try_from(c)
                            .map_err(|_| RequestInvalid("allowed_cpus is not a CPU list"))?,
                    ),
                    None => None,
                };
                let dropin = PresetDropIn {
                    preset: dropin.preset,
                    allowed_cpus,
                    cpu_weight: dropin.cpu_weight,
                    cpu_quota_milli: dropin.cpu_quota_milli,
                    memory_high_bytes: dropin.memory_high_bytes,
                    memory_max_bytes: dropin.memory_max_bytes,
                    memlock_bytes: dropin.memlock_bytes,
                    tasks_max: dropin.tasks_max,
                    nofile_max: dropin.nofile_max,
                    io_weight: dropin.io_weight,
                };
                dropin.check().map_err(RequestInvalid)?;
                HelperAction::InstallUnit { unit, dropin }
            }
            RawAction::DevDump {
                installation_id,
                instance,
                capture_id,
                session,
            } => HelperAction::DevDump {
                installation_id: text(
                    &installation_id,
                    "installation_id is not an installation ID",
                )?,
                instance: instance.parse()?,
                capture_id: text(&capture_id, "capture_id is not a capture ID")?,
                session: text(&session, "session is not a development session ID")?,
            },
            RawAction::DevProfile {
                installation_id,
                instance,
                capture_id,
                session,
                seconds,
                hz,
            } => HelperAction::DevProfile {
                installation_id: text(
                    &installation_id,
                    "installation_id is not an installation ID",
                )?,
                instance: instance.parse()?,
                capture_id: text(&capture_id, "capture_id is not a capture ID")?,
                session: text(&session, "session is not a development session ID")?,
                spec: crate::dev_dump::ProfileSpec::new(seconds, hz)
                    .ok_or(RequestInvalid("seconds or hz is out of range"))?,
            },
            RawAction::InstallWebhookFile {
                service,
                name,
                kind,
                sha256,
            } => {
                use crate::webhook_file as wf;
                if service != wf::SERVICE {
                    return Err(RequestInvalid(
                        "service is not storage, the one service with webhook files",
                    ));
                }
                if !wf::name_ok(&name) {
                    return Err(RequestInvalid(
                        "name is not a webhook destination name ([a-z0-9][a-z0-9._-]{0,63})",
                    ));
                }
                let kind = wf::WebhookFileKind::parse(&kind)
                    .ok_or(RequestInvalid("kind is not key or trust_anchor"))?;
                HelperAction::InstallWebhookFile {
                    service: wf::SERVICE,
                    name,
                    kind,
                    sha256: sha256_hex(&sha256)
                        .ok_or(RequestInvalid("sha256 is not 64 lowercase hex"))?,
                }
            }
        };
        Ok(Self {
            request_id: text(&raw.request_id, "request_id is not an operation ID")?,
            node_id: text(&raw.node_id, "node_id is not a node ID")?,
            journal_seq: raw.journal_seq,
            expected_development_epoch: DevelopmentEpoch::new(raw.expected_development_epoch)
                .ok_or(RequestInvalid("expected_development_epoch is 0"))?,
            action,
        })
    }

    /// The queue file name this request must have: `<request_id>.json`.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.json", self.request_id)
    }

    /// The request's JSON bytes, as [`HelperRequest::parse`] reads them (keys in a fixed order; no `instance_token`
    /// member when absent).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        use serde_json::Value;
        // #1808's body (nv-stx7), with the S1.7 verbs: PR-1 made `HelperAction` three variants, so the `UnitControl`
        // arm is #1808's destructuring and the other two arms are the shapes `parse` reads
        let mut action = serde_json::Map::new();
        match &self.action {
            HelperAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token,
            } => {
                action.insert("verb".into(), Value::String("unit_control".into()));
                action.insert("unit".into(), Value::String(unit.as_str().into()));
                action.insert("op".into(), Value::String(op.as_str().into()));
                action.insert(
                    "expected_release".into(),
                    Value::String(expected_release.to_string()),
                );
                if let Some(t) = instance_token {
                    action.insert(
                        "instance_token".into(),
                        Value::String(t.env_value().to_owned()),
                    );
                }
            }
            HelperAction::InstallRelease { artifact } => {
                action.insert("verb".into(), Value::String("install_release".into()));
                action.insert("artifact".into(), Value::String(artifact.to_string()));
            }
            HelperAction::WithdrawRelease { artifact } => {
                action.insert("verb".into(), Value::String("withdraw_release".into()));
                action.insert("artifact".into(), Value::String(artifact.to_string()));
            }
            HelperAction::ActivateGeneration {
                target: t,
                artifact,
                generation,
            } => {
                let mut target = serde_json::Map::new();
                match t {
                    ActivationTarget::Installation(instance) => target.insert(
                        "installation".into(),
                        Value::String(instance.as_str().into()),
                    ),
                    ActivationTarget::Role(role) => {
                        target.insert("role".into(), Value::String(role_target_name(*role).into()))
                    }
                };
                action.insert("verb".into(), Value::String("activate_generation".into()));
                action.insert("target".into(), Value::Object(target));
                action.insert("artifact".into(), Value::String(artifact.to_string()));
                action.insert("generation".into(), Value::from(*generation));
            }
            HelperAction::InstallUnit { unit, dropin } => {
                let mut d = serde_json::Map::new();
                d.insert("preset".into(), Value::String(dropin.preset.clone()));
                if let Some(c) = &dropin.allowed_cpus {
                    d.insert(
                        "allowed_cpus".into(),
                        Value::String(crate::preset::cpu_list(c.cpus())),
                    );
                }
                d.insert("cpu_weight".into(), Value::from(dropin.cpu_weight));
                if let Some(q) = dropin.cpu_quota_milli {
                    d.insert("cpu_quota_milli".into(), Value::from(q));
                }
                for (k, n) in [
                    ("memory_high_bytes", dropin.memory_high_bytes),
                    ("memory_max_bytes", dropin.memory_max_bytes),
                    ("memlock_bytes", dropin.memlock_bytes),
                ] {
                    d.insert(k.into(), Value::from(n));
                }
                d.insert("tasks_max".into(), Value::from(dropin.tasks_max));
                d.insert("nofile_max".into(), Value::from(dropin.nofile_max));
                d.insert("io_weight".into(), Value::from(dropin.io_weight));
                action.insert("verb".into(), Value::String("install_unit".into()));
                action.insert("unit".into(), Value::String(unit.as_str().into()));
                action.insert("dropin".into(), Value::Object(d));
            }
            HelperAction::DevDump {
                installation_id,
                instance,
                capture_id,
                session,
            } => {
                action.insert("verb".into(), Value::String("dev_dump".into()));
                action.insert(
                    "installation_id".into(),
                    Value::String(installation_id.to_string()),
                );
                action.insert("instance".into(), Value::String(instance.as_str().into()));
                action.insert("capture_id".into(), Value::String(capture_id.to_string()));
                action.insert("session".into(), Value::String(session.to_string()));
            }
            HelperAction::DevProfile {
                installation_id,
                instance,
                capture_id,
                session,
                spec,
            } => {
                action.insert("verb".into(), Value::String("dev_profile".into()));
                action.insert(
                    "installation_id".into(),
                    Value::String(installation_id.to_string()),
                );
                action.insert("instance".into(), Value::String(instance.as_str().into()));
                action.insert("capture_id".into(), Value::String(capture_id.to_string()));
                action.insert("session".into(), Value::String(session.to_string()));
                action.insert("seconds".into(), Value::from(spec.seconds()));
                action.insert("hz".into(), Value::from(spec.hz()));
            }
            HelperAction::InstallWebhookFile {
                service,
                name,
                kind,
                sha256,
            } => {
                action.insert("verb".into(), Value::String("install_webhook_file".into()));
                action.insert("service".into(), Value::String((*service).into()));
                action.insert("name".into(), Value::String(name.clone()));
                action.insert("kind".into(), Value::String(kind.as_str().into()));
                action.insert(
                    "sha256".into(),
                    Value::String(crate::webhook_file::hex(sha256)),
                );
            }
        }
        let mut m = serde_json::Map::new();
        m.insert("schema".into(), Value::String(REQUEST_SCHEMA.into()));
        m.insert(
            "request_id".into(),
            Value::String(self.request_id.to_string()),
        );
        m.insert("node_id".into(), Value::String(self.node_id.to_string()));
        m.insert("journal_seq".into(), Value::from(self.journal_seq));
        m.insert(
            "expected_development_epoch".into(),
            Value::from(self.expected_development_epoch.get()),
        );
        m.insert("action".into(), Value::Object(action));
        Value::Object(m).to_string().into_bytes()
    }
}

/// Puts `req` in the helper queue `queue` (SEAM-19 §3.6 step 1, after the caller persisted the authorizing journal
/// record): `<request_id>.json.tmp` created new with mode 0600, written and `fsync`ed, renamed to `<request_id>.json`,
/// then the directory `fsync`ed. The helper's `nv-stx-helper.path` fires on the rename; a `.json.tmp` is never taken.
///
/// # Errors
/// The I/O error. A failed write, `fsync` or rename removes the `.json.tmp` before returning.
pub fn enqueue(queue: &std::path::Path, req: &HelperRequest) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = req.file_name();
    let tmp = queue.join(format!("{name}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let placed = f
        .write_all(&req.to_json())
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, queue.join(&name))
        });
    if let Err(e) = placed {
        // nv-stx4's SEAM-19 condition on #1808: a stray `.json.tmp` would keep `DirectoryNotEmpty=` firing the
        // helper until the path unit's start limit stops it serving every request, so it is removed on any failure
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::File::open(queue)?.sync_all()
}

/// The `outcome`, `code` and `detail` of a result file's bytes (`HelperResult::to_json`'s form), or `None` for
/// anything else.
#[must_use]
pub fn read_result(bytes: &[u8]) -> Option<(Outcome, Option<String>, String)> {
    read_answer(bytes).map(|a| (a.outcome, a.code, a.detail))
}

/// A result file as read back ([`read_answer`], [`submit_answer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// What happened.
    pub outcome: Outcome,
    /// The `DEP_*` code of a refusal.
    pub code: Option<String>,
    /// The helper's detail.
    pub detail: String,
    /// A refusal the helper marked transient ([`HelperResult::transient`]); false for an executed request and for a
    /// result without the key (fail closed: a refusal is settled unless the helper said otherwise).
    pub transient: bool,
}

/// [`read_result`] with the refusal's `transient` mark: `None` for anything that is not a result.
#[must_use]
pub fn read_answer(bytes: &[u8]) -> Option<Answer> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let outcome = match v.get("outcome")?.as_str()? {
        "executed" => Outcome::Executed,
        "refused" => Outcome::Refused,
        _ => return None,
    };
    let code = v.get("code").and_then(|c| c.as_str()).map(str::to_owned);
    let detail = v.get("detail")?.as_str()?.to_owned();
    let transient = outcome == Outcome::Refused
        && v.get("transient").and_then(serde_json::Value::as_bool) == Some(true);
    Some(Answer {
        outcome,
        code,
        detail,
        transient,
    })
}

/// How often [`submit`] looks for its result file.
const RESULT_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// Queues `req` in `queue` and waits up to `wait` for `results/<request_id>.json`, holding an exclusive `flock` on the
/// queue directory itself from before the queue write until the result is read (S1.7 PR-2; nv-stx7's finding on
/// #1808, the XO's ruling). `nv-stx-helper drain-queue` consumes every entry of the queue and acts on one request per
/// run (nv-stx4's condition on #1808), so a second request queued beside the first would be dropped with no result.
///
/// The lock serialises every submitter that names the same queue directory: threads and processes alike, since each
/// call opens the directory itself and `flock` excludes separate open file descriptions. Submitters with different
/// directories (a test's own temporary queue) never block each other. The lock is the directory, not a file in it:
/// the helper consumes every entry of the queue, and the agent's unit can write nowhere else under
/// `/run/nv-stx/helper`, so no new path or tmpfiles line exists for it. The helper takes no lock.
///
/// It blocks: call it from a plain thread or `spawn_blocking`, never on a runtime worker.
///
/// `Ok(None)` when no result arrived in time: the outcome is unknown. A request still in the queue then is withdrawn
/// before the lock is released, so it can never sit beside the next one (had the helper already taken it, its outcome
/// stays unknown either way).
///
/// # Errors
/// The queue directory cannot be opened or locked (fail closed: nothing is queued); [`enqueue`]'s I/O error;
/// [`std::io::ErrorKind::InvalidData`] for a result file that exists but is not a result (the helper renames a
/// complete file into place, so this is not a partial write).
pub fn submit(
    queue: &std::path::Path,
    results: &std::path::Path,
    req: &HelperRequest,
    wait: std::time::Duration,
) -> std::io::Result<Option<(Outcome, Option<String>, String)>> {
    submit_answer(queue, results, req, wait).map(|a| a.map(|a| (a.outcome, a.code, a.detail)))
}

/// [`submit`], answering the whole [`Answer`] (a refusal's `transient` mark included).
///
/// # Errors
/// As [`submit`].
pub fn submit_answer(
    queue: &std::path::Path,
    results: &std::path::Path,
    req: &HelperRequest,
    wait: std::time::Duration,
) -> std::io::Result<Option<Answer>> {
    Ok(
        match submit_watched(queue, results, req, wait, &mut || None)? {
            Waited::Answered(a) => Some(a),
            Waited::NoResult | Waited::StartRefused(_) => None,
        },
    )
}

/// How a [`submit_watched`] wait ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Waited {
    /// The helper's result.
    Answered(Answer),
    /// No result in time: the outcome is unknown.
    NoResult,
    /// The helper's unit could not start (the reason, e.g. systemd's `start-limit-hit`), and the request, never taken,
    /// was withdrawn: provably never with the helper.
    StartRefused(String),
}

/// How long a request sits untaken before [`submit_watched`] asks whether the helper's unit could start: path
/// activation starts the unit within milliseconds of the queue write, so a request still queued after this is waiting
/// on a start that did not happen.
pub const START_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// How often [`submit_watched`] asks again after [`START_GRACE`].
const START_CHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// [`submit_answer`], and while the request sits untaken in the queue past [`START_GRACE`], about once per second
/// `start_refused` is asked whether the helper's unit could not start (row 43r8c R3: systemd refused the start with
/// `start-limit-hit`, the queue was never drained and the agent waited the whole `wait`). On `Some(reason)` the request
/// is withdrawn; once its unlink succeeds the helper never had it, and the wait ends [`Waited::StartRefused`] at once.
/// A request the helper took meanwhile (the unlink finds nothing) is waited for as before.
///
/// # Errors
/// As [`submit`].
pub fn submit_watched(
    queue: &std::path::Path,
    results: &std::path::Path,
    req: &HelperRequest,
    wait: std::time::Duration,
    start_refused: &mut dyn FnMut() -> Option<String>,
) -> std::io::Result<Waited> {
    let lock = std::fs::File::open(queue)?;
    lock.lock()?;
    enqueue(queue, req)?;
    let path = results.join(req.file_name());
    let queued = queue.join(req.file_name());
    let start = std::time::Instant::now();
    let mut next_check = START_GRACE;
    loop {
        match std::fs::read(&path) {
            Ok(bytes) => {
                return read_answer(&bytes).map(Waited::Answered).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "the helper's result file is not a result",
                    )
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let elapsed = start.elapsed();
        if elapsed >= wait {
            let _ = std::fs::remove_file(&queued);
            return Ok(Waited::NoResult);
        }
        // only a request still untaken is waiting on a start; the helper unlinks a request before acting on it
        if elapsed >= next_check && queued.symlink_metadata().is_ok() {
            next_check = elapsed.saturating_add(START_CHECK);
            if let Some(reason) = start_refused()
                && std::fs::remove_file(&queued).is_ok()
            {
                return Ok(Waited::StartRefused(reason));
            }
        }
        // the flock is held until `lock` closes, at a return above
        std::thread::sleep(RESULT_POLL);
    }
}

/// What the helper did with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The action ran and succeeded.
    Executed,
    /// The action was refused or failed; `code` names why.
    Refused,
}

impl Outcome {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::Refused => "refused",
        }
    }
}

/// The result file `results/<request_id>.json`: `{"request_id", "outcome", "code"?, "detail", "transient"?}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperResult {
    /// The request it answers.
    pub request_id: OperationId,
    /// What happened.
    pub outcome: Outcome,
    /// The `DEP_*` code of a refusal; absent on success.
    pub code: Option<String>,
    /// A detail naming the cause, never a value the request supplied beyond its ID.
    pub detail: String,
    /// A refusal the helper exited 70 for (a transient cause: an I/O error, a journal tail still being written), which
    /// the same request may pass later; written as `"transient": true`, and absent otherwise. A refusal without it is
    /// settled (exit 78): the card's state must change first (fsp01 21 November 2026, `service_user_missing`).
    pub transient: bool,
}

impl HelperResult {
    /// The result's JSON bytes (keys in a fixed order).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut m = serde_json::Map::new();
        m.insert(
            "request_id".into(),
            serde_json::Value::String(self.request_id.to_string()),
        );
        m.insert(
            "outcome".into(),
            serde_json::Value::String(self.outcome.as_str().into()),
        );
        if let Some(c) = &self.code {
            m.insert("code".into(), serde_json::Value::String(c.clone()));
        }
        m.insert(
            "detail".into(),
            serde_json::Value::String(self.detail.clone()),
        );
        if self.transient && self.outcome == Outcome::Refused {
            m.insert("transient".into(), serde_json::Value::Bool(true));
        }
        serde_json::Value::Object(m).to_string().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )] // test module; SEAM-01 §3.11
    use super::*;
    use serde_json::json;

    const OP: &str = "op_01h00000000000000000000000";
    const ND: &str = "nd_01h00000000000000000000000";

    fn doc() -> serde_json::Value {
        json!({"schema": REQUEST_SCHEMA, "request_id": OP, "node_id": ND, "journal_seq": 7,
               "expected_development_epoch": 1,
               "action": {"verb": "unit_control", "unit": "nv-stx-provider@cp-023.socket", "op": "start",
                          "expected_release": format!("sha256:{}", "ab".repeat(32))}})
    }

    fn parse(v: &serde_json::Value) -> Result<HelperRequest, RequestInvalid> {
        HelperRequest::parse(&serde_json::to_vec(v).unwrap())
    }

    /// nv-stx4's SEAM-19 condition on #1808: `enqueue` places exactly `<id>.json`, 0600; when the request cannot be
    /// placed (here the rename fails, `<id>.json` being a directory) it errors and leaves no `.json.tmp` behind.
    #[test]
    fn enqueue_places_the_request_or_leaves_no_tmp() {
        use std::os::unix::fs::PermissionsExt as _;
        let r = parse(&doc()).unwrap();
        let dir = std::env::temp_dir().join(format!("nvstx-enqueue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        enqueue(&dir, &r).unwrap();
        assert_eq!(names(), [r.file_name()]);
        let m = std::fs::metadata(dir.join(r.file_name())).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o600);
        assert_eq!(std::fs::read(dir.join(r.file_name())).unwrap(), r.to_json());
        std::fs::remove_file(dir.join(r.file_name())).unwrap();
        std::fs::create_dir(dir.join(r.file_name())).unwrap();
        assert!(enqueue(&dir, &r).is_err());
        assert_eq!(names(), [r.file_name()]);
        assert!(dir.join(r.file_name()).is_dir());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A fresh `queue/` and `results/` under the temporary directory, for one test.
    fn helper_dirs(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("nvstx-submit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (q, r) = (root.join("queue"), root.join("results"));
        std::fs::create_dir_all(&q).unwrap();
        std::fs::create_dir_all(&r).unwrap();
        (root, q, r)
    }

    /// The template request under request ID `n`.
    fn request(n: u8) -> HelperRequest {
        let mut r = parse(&doc()).unwrap();
        let mut b = [0u8; 16];
        b[0] = 0x40;
        b[15] = n;
        r.request_id = OperationId::from_bytes(b).unwrap();
        r
    }

    /// S1.7 PR-2, nv-stx7's finding on #1808: `drain-queue` consumes the whole queue and acts on one request, so no two
    /// requests may ever be queued at once. DENY: two producer threads (each `submit` opens and locks the queue
    /// directory itself) never put a second request beside the first; the fake helper, which leaves each request in
    /// place while it "runs", counts every entry and fails on two. ALLOW: every submit gets its own result.
    #[test]
    fn submit_never_queues_two_requests_at_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let (root, q, r) = helper_dirs("serial");
        let (stop, two, served) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let fake = {
            let (q, r, stop, two, served) = (
                q.clone(),
                r.clone(),
                Arc::clone(&stop),
                Arc::clone(&two),
                Arc::clone(&served),
            );
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let names: Vec<String> = std::fs::read_dir(&q)
                        .unwrap()
                        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                        .collect();
                    if names.len() > 1 {
                        two.store(true, Ordering::SeqCst);
                    }
                    let Some(name) = names.into_iter().find(|n| n.ends_with(".json")) else {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    };
                    let Ok(bytes) = std::fs::read(q.join(&name)) else {
                        continue;
                    };
                    let req = HelperRequest::parse(&bytes).unwrap();
                    // the request stays queued while it runs, so a second one written now is seen beside it
                    for _ in 0..20 {
                        if std::fs::read_dir(&q).unwrap().count() > 1 {
                            two.store(true, Ordering::SeqCst);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    std::fs::remove_file(q.join(&name)).unwrap();
                    let res = HelperResult {
                        request_id: req.request_id,
                        outcome: Outcome::Executed,
                        code: None,
                        detail: req.request_id.to_string(),
                        transient: false,
                    };
                    let tmp = r.join(format!(".{name}"));
                    std::fs::write(&tmp, res.to_json()).unwrap();
                    std::fs::rename(&tmp, r.join(&name)).unwrap();
                    served.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        let producers: Vec<_> = [0u8, 100]
            .into_iter()
            .map(|base| {
                let (q, r) = (q.clone(), r.clone());
                std::thread::spawn(move || {
                    for n in 1..=4u8 {
                        let req = request(base + n);
                        let got = submit(&q, &r, &req, std::time::Duration::from_secs(10))
                            .unwrap()
                            .expect("a result in time");
                        assert_eq!(got, (Outcome::Executed, None, req.request_id.to_string()));
                    }
                })
            })
            .collect();
        for p in producers {
            p.join().unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        fake.join().unwrap();
        assert_eq!(served.load(Ordering::SeqCst), 8);
        assert!(
            !two.load(Ordering::SeqCst),
            "two requests were in the queue at once"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// `submit` fails closed and is honest about what it knows. DENY: a queue directory it cannot open is an error with
    /// nothing written; a result file that is not a result is `InvalidData`, never a timeout. A wait with no result is
    /// `Ok(None)` and withdraws the untaken request, so it never sits beside the next one.
    #[test]
    fn submit_fails_closed_and_withdraws_an_untaken_request() {
        let (root, q, r) = helper_dirs("closed");
        let missing = root.join("no-queue");
        assert!(submit(&missing, &r, &request(1), std::time::Duration::ZERO).is_err());
        assert!(!missing.exists());
        assert_eq!(std::fs::read_dir(&r).unwrap().count(), 0);
        let req = request(2);
        assert_eq!(
            submit(&q, &r, &req, std::time::Duration::from_millis(120)).unwrap(),
            None
        );
        assert_eq!(std::fs::read_dir(&q).unwrap().count(), 0);
        let req = request(3);
        std::fs::write(r.join(req.file_name()), b"{\"outcome\":\"maybe\"}").unwrap();
        let e = submit(&q, &r, &req, std::time::Duration::from_secs(5)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// WP-D3-07 slice 4d: what the agent writes is what the helper reads, byte for byte after a round trip, and the
    /// result reader reads what the helper writes.
    #[test]
    fn to_json_round_trips_through_parse_and_results_read_back() {
        let r = parse(&doc()).unwrap();
        let again = HelperRequest::parse(&r.to_json()).unwrap();
        assert_eq!(again, r);
        assert_eq!(again.to_json(), r.to_json());
        let res = HelperResult {
            request_id: r.request_id,
            outcome: Outcome::Refused,
            code: Some("DEP_HELPER_REFUSED".into()),
            detail: "why".into(),
            transient: false,
        };
        assert_eq!(
            read_result(&res.to_json()),
            Some((
                Outcome::Refused,
                Some("DEP_HELPER_REFUSED".into()),
                "why".into()
            ))
        );
        assert_eq!(read_result(br#"{"outcome":"maybe","detail":""}"#), None);
        // the transient mark reads back; a settled refusal and a result without the key read as settled
        assert!(!read_answer(&res.to_json()).unwrap().transient);
        let again = HelperResult {
            transient: true,
            ..res
        };
        assert!(read_answer(&again.to_json()).unwrap().transient);
        assert_eq!(
            read_result(&again.to_json()),
            Some((
                Outcome::Refused,
                Some("DEP_HELPER_REFUSED".into()),
                "why".into()
            ))
        );
    }

    /// S1.7 PR-2: the agent's `install_release` and `activate_generation` requests are the bytes `parse` reads back to
    /// the same request, with the wire shapes of the module doc (the oracle is the hand-written JSON, not `to_json`).
    #[test]
    fn s17_install_verbs_round_trip_through_parse() {
        let digest = format!("sha256:{}", "cd".repeat(32));
        for action in [
            json!({"verb": "install_release", "artifact": digest}),
            json!({"verb": "activate_generation", "target": {"installation": "cp-023"},
                   "artifact": digest, "generation": 4}),
        ] {
            let mut d = doc();
            d["action"] = action.clone();
            let r = parse(&d).unwrap();
            let wire: serde_json::Value = serde_json::from_slice(&r.to_json()).unwrap();
            assert_eq!(wire, d, "{action}");
            assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
        }
    }

    /// `withdraw_release` reads, round-trips through `to_json` and refuses a path, a bad digest or no artifact.
    #[test]
    fn s16_withdraw_release_reads_round_trips_and_refuses_other_shapes() {
        let digest = format!("sha256:{}", "cd".repeat(32));
        let mut d = doc();
        d["action"] = json!({"verb": "withdraw_release", "artifact": digest});
        let r = parse(&d).unwrap();
        assert_eq!(r.action.verb(), "withdraw_release");
        assert_eq!(
            r.action,
            HelperAction::WithdrawRelease {
                artifact: ArtifactDigest([0xcd; 32])
            }
        );
        let wire: serde_json::Value = serde_json::from_slice(&r.to_json()).unwrap();
        assert_eq!(wire, d);
        assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
        // DENY: a path, an uppercase digest, a missing artifact; `remove_release` stays an unknown verb
        for bad in [
            json!({"verb": "withdraw_release", "artifact": digest, "path": "/var/lib/nv-stx/releases"}),
            json!({"verb": "withdraw_release", "artifact": format!("sha256:{}", "CD".repeat(32))}),
            json!({"verb": "withdraw_release"}),
            json!({"verb": "remove_release", "artifact": digest}),
        ] {
            let mut d = doc();
            d["action"] = bad.clone();
            assert!(parse(&d).is_err(), "{bad} was accepted");
        }
    }

    /// CP-001 / S4.23 T2 (b) P1: `install_webhook_file` reads and round-trips through `to_json`. DENY: a service other
    /// than storage, a name with `/`, `..`, a NUL or outside the grammar, a kind outside {key, trust_anchor}, a digest
    /// that is not 64 lowercase hex, a path or a content member, a missing member.
    #[test]
    fn p1_install_webhook_file_reads_round_trips_and_refuses_other_shapes() {
        let sha = "ab".repeat(32);
        let mut d = doc();
        d["action"] = json!({"verb": "install_webhook_file", "service": "storage", "name": "hooks",
                             "kind": "trust_anchor", "sha256": sha});
        let r = parse(&d).unwrap();
        assert_eq!(r.action.verb(), "install_webhook_file");
        assert_eq!(
            r.action,
            HelperAction::InstallWebhookFile {
                service: "storage",
                name: "hooks".to_owned(),
                kind: crate::webhook_file::WebhookFileKind::TrustAnchor,
                sha256: [0xab; 32],
            }
        );
        let wire: serde_json::Value = serde_json::from_slice(&r.to_json()).unwrap();
        assert_eq!(wire, d);
        assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
        let act = |service: &str, name: &str, kind: &str, sha: &str| json!({"verb": "install_webhook_file", "service": service, "name": name, "kind": kind, "sha256": sha});
        let mut with_path = act("storage", "hooks", "key", &sha);
        with_path["path"] = json!("/etc/shadow");
        let mut with_content = act("storage", "hooks", "key", &sha);
        with_content["content_b64"] = json!("AAAA");
        let mut no_sha = act("storage", "hooks", "key", &sha);
        no_sha.as_object_mut().unwrap().remove("sha256");
        for bad in [
            act("lb", "hooks", "key", &sha),
            act("kms", "hooks", "key", &sha),
            act("Storage", "hooks", "key", &sha),
            act("storage", "a/b", "key", &sha),
            act("storage", "..", "key", &sha),
            act("storage", "../hooks", "key", &sha),
            act("storage", "a\0b", "key", &sha),
            act("storage", "", "key", &sha),
            act("storage", ".hooks", "key", &sha),
            act("storage", &"a".repeat(65), "key", &sha),
            act("storage", "hooks", "cert", &sha),
            act("storage", "hooks", "ca", &sha),
            act("storage", "hooks", "trust-anchor", &sha),
            act("storage", "hooks", "key", &"AB".repeat(32)),
            act("storage", "hooks", "key", &"ab".repeat(31)),
            act("storage", "hooks", "key", &format!("sha256:{sha}")),
            with_path,
            with_content,
            no_sha,
        ] {
            let mut d = doc();
            d["action"] = bad.clone();
            assert!(parse(&d).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn a_well_formed_request_reads() {
        let r = parse(&doc()).unwrap();
        assert_eq!(r.request_id.to_string(), OP);
        assert_eq!(r.journal_seq, 7);
        assert_eq!(r.expected_development_epoch.get(), 1);
        assert_eq!(r.file_name(), format!("{OP}.json"));
        let HelperAction::UnitControl {
            unit,
            op,
            expected_release,
            instance_token,
        } = r.action
        else {
            panic!("not unit_control");
        };
        assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.socket");
        assert_eq!(op, UnitOp::Start);
        assert_eq!(expected_release.0, [0xab; 32]);
        assert_eq!(instance_token, None);
        // every op name reads, and parses to the variant it names
        for (w, o) in [
            ("start", UnitOp::Start),
            ("stop", UnitOp::Stop),
            ("restart", UnitOp::Restart),
            ("reload", UnitOp::Reload),
            ("reload_dropins", UnitOp::ReloadDropins),
        ] {
            let mut d = doc();
            d["action"]["op"] = json!(w);
            let HelperAction::UnitControl { op, .. } = parse(&d).unwrap().action else {
                panic!("not unit_control");
            };
            assert_eq!((op, op.as_str()), (o, w));
        }
    }

    /// CT-DEP-54 (request half; the role-unit `UnitControl` slice): `instance_token` is exactly the §3.7
    /// `InstanceToken`'s unit-environment form. ALLOW: a generated token reads back equal and round-trips through
    /// `to_json`. DENY: 63 and 65 characters, an uppercase digit, a non-hex character, all zero and the old free-form
    /// text are refused, each refusal naming the rule only; the request's `Debug` holds no character of the token.
    #[test]
    fn ct_dep_54_instance_token_is_the_64_hex_instance_token() {
        let token = InstanceToken::generate().unwrap();
        let hex = token.env_value();
        let mut d = doc();
        d["action"]["instance_token"] = json!(hex);
        let r = parse(&d).unwrap();
        let HelperAction::UnitControl { instance_token, .. } = &r.action else {
            panic!("not unit_control");
        };
        assert_eq!(instance_token.as_ref().unwrap().env_value(), hex);
        assert_eq!(
            instance_token.as_ref(),
            Some(&LaunchToken::from_token(&token))
        );
        assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
        let shown = format!("{r:?}");
        assert!(!shown.contains(&hex), "Debug shows the token: {shown}");
        assert!(!shown.contains(&hex[..16]), "Debug shows part of the token");
        let mut upper = hex.clone();
        upper.replace_range(..1, "A");
        let mut not_hex = hex.clone();
        not_hex.replace_range(..1, "g");
        for bad in [
            hex[..63].to_owned(),
            format!("{hex}0"),
            upper,
            not_hex,
            "0".repeat(64),
            "tok".to_owned(),
        ] {
            let mut d = doc();
            d["action"]["instance_token"] = json!(bad);
            let e = parse(&d).unwrap_err();
            assert_eq!(
                e,
                RequestInvalid("instance_token is not 64 lowercase hex characters, not all zero")
            );
            // the token-length values only: "tok" is a substring of the rule's own word "token"
            assert!(bad.len() < 63 || !e.to_string().contains(&bad));
        }
    }

    #[test]
    fn every_other_shape_is_refused() {
        let mut cases: Vec<serde_json::Value> = Vec::new();
        for (k, bad) in [
            ("schema", json!("nv-stx.helper-request.v2")),
            ("schema", json!("nv-stx.helper-result.v1")),
            ("request_id", json!("op_X")),
            ("node_id", json!(OP)),
            ("journal_seq", json!(0)),
            ("expected_development_epoch", json!(0)),
            ("extra", json!(1)),
        ] {
            let mut d = doc();
            d[k] = bad;
            cases.push(d);
        }
        for (k, bad) in [
            ("verb", json!("core_update")),
            ("verb", json!("remove_release")),
            ("unit", json!("sshd.service")),
            ("unit", json!("nv-stx-agent.timer")),
            ("unit", json!("nv-stx-Provider@cp-023.socket")),
            ("unit", json!("nv-stx-.socket")),
            ("unit", json!("nv-stx-x/../y.service")),
            ("op", json!("kill")),
            ("expected_release", json!("ab".repeat(32))),
            ("instance_token", json!("")),
            ("skip_check", json!(true)),
        ] {
            let mut d = doc();
            d["action"][k] = bad;
            cases.push(d);
        }
        let mut d = doc();
        d.as_object_mut().unwrap().remove("action");
        cases.push(d);
        for (i, c) in cases.iter().enumerate() {
            assert!(parse(c).is_err(), "case {i} was accepted: {c}");
        }
        // a duplicate key is refused even with equal values
        let dup = format!(
            "{{\"schema\":\"{REQUEST_SCHEMA}\",\"schema\":\"{REQUEST_SCHEMA}\",\"request_id\":\"{OP}\",\"node_id\":\"{ND}\",\
             \"journal_seq\":7,\"expected_development_epoch\":1,\"action\":{{\"verb\":\"unit_control\",\
             \"unit\":\"nv-stx-provider@cp-023.socket\",\"op\":\"start\",\"expected_release\":\"sha256:{}\"}}}}",
            "ab".repeat(32)
        );
        assert!(HelperRequest::parse(dup.as_bytes()).is_err());
        // PRESERVE: the same text without the duplicate reads
        let one = dup.replacen(&format!("\"schema\":\"{REQUEST_SCHEMA}\","), "", 1);
        assert!(HelperRequest::parse(one.as_bytes()).is_ok());
    }

    fn with_action(action: serde_json::Value) -> serde_json::Value {
        let mut d = doc();
        d["action"] = action;
        d
    }

    fn install() -> serde_json::Value {
        json!({"verb": "install_release", "artifact": format!("sha256:{}", "ab".repeat(32))})
    }

    fn activate() -> serde_json::Value {
        json!({"verb": "activate_generation", "target": {"installation": "cp-023"},
               "artifact": format!("sha256:{}", "ab".repeat(32)), "generation": 0})
    }

    #[test]
    fn ct_dep_40_install_release_and_activate_generation_read() {
        let r = parse(&with_action(install())).unwrap();
        assert_eq!(r.action.verb(), "install_release");
        assert_eq!(
            r.action,
            HelperAction::InstallRelease {
                artifact: ArtifactDigest([0xab; 32])
            }
        );
        for (inst, gen_) in [("cp-023", 0u64), ("cp-020", 7), ("cp-023", MAX_GENERATION)] {
            let mut a = activate();
            a["target"]["installation"] = json!(inst);
            a["generation"] = json!(gen_);
            let r = parse(&with_action(a)).unwrap();
            assert_eq!(r.action.verb(), "activate_generation");
            let HelperAction::ActivateGeneration {
                target: ActivationTarget::Installation(i),
                artifact,
                generation,
            } = r.action
            else {
                panic!("not activate_generation");
            };
            assert_eq!(
                (i.as_str(), artifact, generation),
                (inst, ArtifactDigest([0xab; 32]), gen_)
            );
            // the instance is a closed-list entry (its `&'static str` is the list's, by type, never the request's)
            assert!(crate::bootstrap::HOSTABLE_PROVIDERS.contains(&i.as_str()));
        }
    }

    #[test]
    fn ct_dep_40_install_and_activate_refuse_every_other_shape() {
        let mut cases: Vec<serde_json::Value> = Vec::new();
        // Q1: no staged_dir (or any path) in v1
        let mut a = install();
        a["staged_dir"] = json!("/var/lib/nv-stx/packages/staged/x");
        cases.push(a);
        let mut a = activate();
        a["staged_dir"] = json!("x");
        cases.push(a);
        for mut a in [install(), activate()] {
            a["artifact"] = json!(format!("sha256:{}", "AB".repeat(32)));
            cases.push(a.clone());
            a["artifact"] = json!("ab".repeat(32));
            cases.push(a.clone());
            a.as_object_mut().unwrap().remove("artifact");
            cases.push(a);
        }
        for bad in [
            json!(-1),
            json!(MAX_GENERATION + 1),
            json!(u64::MAX),
            json!(1.5),
            json!("1"),
        ] {
            let mut a = activate();
            a["generation"] = bad;
            cases.push(a);
        }
        // Q2: an installation off the closed list, a path-like name, the reserved role kind, an extra member
        for t in [
            json!({"installation": "cp-099"}),
            json!({"installation": "../x"}),
            json!({"installation": "cp-023/../cp-020"}),
            json!({"installation": "CP-023"}),
            json!({"role": "nv-stx-lb"}),
            json!({"installation": "cp-023", "role": "nv-stx-lb"}),
            json!({}),
            json!("cp-023"),
        ] {
            let mut a = activate();
            a["target"] = t;
            cases.push(a);
        }
        let mut a = activate();
        a.as_object_mut().unwrap().remove("generation");
        cases.push(a);
        // a unit_control member on the new verbs
        let mut a = install();
        a["unit"] = json!("nv-stx-provider@cp-023.socket");
        cases.push(a);
        for (i, c) in cases.iter().enumerate() {
            assert!(
                parse(&with_action(c.clone())).is_err(),
                "case {i} was accepted: {c}"
            );
        }
        // PRESERVE: the unchanged fixtures still read
        assert!(parse(&with_action(install())).is_ok());
        assert!(parse(&with_action(activate())).is_ok());
    }

    /// The co-owners' Q2 lift (13 November 2026), the XO's q134 (storage), S4.22 (lb) and OQ-D0-17 (B) slice 2 (the
    /// TiKV and PD members). ALLOW: `{"role": "kms"}` reads as `Role(Kms)`, `{"role": "storage"}` as `Role(Storage)`,
    /// `{"role": "lb"}` as `Role(Lb)`, `{"role": "metadata-tikv"}` as `Role(MetadataTikv)` and `{"role":
    /// "metadata-pd"}` as `Role(MetadataPd)`, each round-tripping through `to_json` in the wire shape written out here.
    /// DENY: every other role name is reserved, an unknown name, a `null` member, a role beside an installation and an
    /// extra member are refused.
    #[test]
    fn the_kms_role_target_reads_and_every_other_role_is_reserved() {
        for (name, role) in [
            ("kms", ServiceRole::Kms),
            ("storage", ServiceRole::Storage),
            ("lb", ServiceRole::Lb),
            ("metadata-tikv", ServiceRole::MetadataTikv),
            ("metadata-pd", ServiceRole::MetadataPd),
        ] {
            let mut a = activate();
            a["target"] = json!({ "role": name });
            let r = parse(&with_action(a.clone())).unwrap();
            assert!(
                matches!(
                    r.action,
                    HelperAction::ActivateGeneration {
                        target: ActivationTarget::Role(got),
                        generation: 0,
                        ..
                    } if got == role
                ),
                "{name}"
            );
            let wire: serde_json::Value = serde_json::from_slice(&r.to_json()).unwrap();
            assert_eq!(wire["action"], a);
            assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
        }
        for name in ["agent", "console", "verifier", "plugin-worker", "frontend"] {
            let mut a = activate();
            a["target"] = json!({ "role": name });
            assert_eq!(
                parse(&with_action(a)),
                Err(RequestInvalid(
                    "target role is reserved: only kms, storage, lb, metadata-tikv and metadata-pd are activated"
                )),
                "{name}"
            );
        }
        for t in [
            json!({"role": "KMS"}),
            json!({"role": "nv-stx-kms"}),
            json!({"role": ""}),
            json!({"role": null}),
            json!({"role": 4}),
            json!({"role": "kms", "installation": "cp-023"}),
            json!({"installation": "cp-023", "role": null}),
            json!({"role": "kms", "x": "y"}),
            json!({"kms": "role"}),
        ] {
            let mut a = activate();
            a["target"] = t.clone();
            assert!(parse(&with_action(a)).is_err(), "{t} was accepted");
        }
    }

    fn install_unit() -> serde_json::Value {
        json!({"verb": "install_unit", "unit": "nv-stx-provider@cp-023.service",
               "dropin": {"preset": "dev-combined-bf3-b3220@2", "allowed_cpus": "5-6,8", "cpu_weight": 100,
                          "cpu_quota_milli": 1500, "memory_high_bytes": 3221225472_u64,
                          "memory_max_bytes": 4294967296_u64, "memlock_bytes": 0, "tasks_max": 512,
                          "nofile_max": 65536, "io_weight": 50}})
    }

    /// S1.4 (a): `install_unit` reads to the typed drop-in and writes back the same JSON (the oracle is the
    /// hand-written JSON, not `to_json`); without the optional members it reads too and writes none back.
    #[test]
    fn s14a_install_unit_round_trips_through_parse() {
        let mut bare = install_unit();
        let o = bare["dropin"].as_object_mut().unwrap();
        o.remove("allowed_cpus");
        o.remove("cpu_quota_milli");
        for action in [install_unit(), bare] {
            let d = with_action(action.clone());
            let r = parse(&d).unwrap();
            assert_eq!(r.action.verb(), "install_unit");
            let wire: serde_json::Value = serde_json::from_slice(&r.to_json()).unwrap();
            assert_eq!(wire, d, "{action}");
            assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
        }
        let HelperAction::InstallUnit { unit, dropin } =
            parse(&with_action(install_unit())).unwrap().action
        else {
            panic!("not install_unit");
        };
        assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.service");
        assert_eq!(dropin.allowed_cpus.unwrap().cpus(), [5, 6, 8]);
        assert_eq!(
            (dropin.memory_max_bytes, dropin.cpu_quota_milli),
            (4_294_967_296, Some(1500))
        );
    }

    /// S1.4 (a) DENY: no path or file text, no unit outside the grammar or other than a `.service`, no value a preset
    /// refuses, no `null`, no unit-text half, no unknown member.
    #[test]
    fn s14a_install_unit_refuses_every_other_shape() {
        let mut cases: Vec<serde_json::Value> = Vec::new();
        for (k, bad) in [
            ("unit", json!("nv-stx-provider@cp-023.socket")),
            ("unit", json!("sshd.service")),
            ("unit", json!("nv-stx-x/../y.service")),
            ("unit", json!("nvstx-dev.slice")),
            ("artifact", json!(format!("sha256:{}", "ab".repeat(32)))),
            (
                "path",
                json!("/etc/systemd/system/x.d/50-nv-stx-preset.conf"),
            ),
            ("text", json!("[Service]\nUser=root\n")),
        ] {
            let mut a = install_unit();
            a[k] = bad;
            cases.push(a);
        }
        for (k, bad) in [
            ("preset", json!("dev-combined")),
            ("preset", json!("../x@1")),
            ("allowed_cpus", json!("6-5")),
            ("allowed_cpus", json!("0-4096")),
            ("allowed_cpus", json!("")),
            ("allowed_cpus", json!(null)),
            ("cpu_quota_milli", json!(0)),
            ("cpu_quota_milli", json!(null)),
            ("cpu_weight", json!(0)),
            ("io_weight", json!(10_001)),
            ("memory_max_bytes", json!(0)),
            ("memory_high_bytes", json!(4294967297_u64)),
            ("memory_max_bytes", json!(MAX_GENERATION + 1)),
            ("tasks_max", json!(0)),
            ("nofile_max", json!(0)),
            ("memlock_bytes", json!(-1)),
            ("memlock_bytes", json!("0")),
            ("text", json!("[Service]\nUser=root\n")),
            ("hugepages_2m", json!(0)),
        ] {
            let mut a = install_unit();
            a["dropin"][k] = bad;
            cases.push(a);
        }
        let mut a = install_unit();
        a.as_object_mut().unwrap().remove("dropin");
        cases.push(a);
        let mut a = install_unit();
        a["dropin"]
            .as_object_mut()
            .unwrap()
            .remove("memory_max_bytes");
        cases.push(a);
        for (i, c) in cases.iter().enumerate() {
            assert!(
                parse(&with_action(c.clone())).is_err(),
                "case {i} was accepted: {c}"
            );
        }
        // PRESERVE: the unchanged fixture still reads
        assert!(parse(&with_action(install_unit())).is_ok());
    }

    #[test]
    fn the_entrypoint_table_covers_the_hostable_list_in_order() {
        let names: Vec<&str> = crate::bootstrap::INTERIM_PROVIDER_ENTRYPOINTS
            .iter()
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(names, crate::bootstrap::HOSTABLE_PROVIDERS);
        assert_eq!(
            crate::bootstrap::interim_provider_entrypoint("cp-023"),
            Some("nv-stx-cp-023-admin")
        );
        assert_eq!(
            crate::bootstrap::interim_provider_entrypoint("cp-099"),
            None
        );
    }

    #[test]
    fn a_result_serialises_with_its_code_only_when_refused() {
        let id: OperationId = OP.parse().unwrap();
        let ok = HelperResult {
            request_id: id,
            outcome: Outcome::Executed,
            code: None,
            detail: "started".into(),
            transient: false,
        };
        let v: serde_json::Value = serde_json::from_slice(&ok.to_json()).unwrap();
        assert_eq!(
            v,
            json!({"request_id": OP, "outcome": "executed", "detail": "started"})
        );
        let no = HelperResult {
            outcome: Outcome::Refused,
            code: Some("DEP_HELPER_REFUSED".into()),
            ..ok
        };
        let v: serde_json::Value = serde_json::from_slice(&no.to_json()).unwrap();
        assert_eq!(v["code"], "DEP_HELPER_REFUSED");
        assert_eq!(v["outcome"], "refused");
        // a settled refusal carries no `transient` key; a transient one carries `true`
        assert_eq!(v.get("transient"), None);
        let soft = HelperResult {
            transient: true,
            ..no
        };
        let v: serde_json::Value = serde_json::from_slice(&soft.to_json()).unwrap();
        assert_eq!(v["transient"], true);
    }

    fn dev_dump() -> serde_json::Value {
        json!({"verb": "dev_dump", "installation_id": "in_01h00000000000000000000000",
               "instance": "cp-023", "capture_id": "cp_01h00000000000000000000000",
               "session": "ds_01h00000000000000000000000"})
    }

    /// S2.11 slice 2: `dev_dump` reads strictly and round trips through `to_json`; ALLOW the well-formed request.
    #[test]
    fn s211_dev_dump_round_trips_through_parse() {
        let r = parse(&with_action(dev_dump())).unwrap();
        let HelperAction::DevDump {
            instance,
            capture_id,
            ..
        } = &r.action
        else {
            panic!("not a dev_dump: {r:?}");
        };
        assert_eq!(instance.as_str(), "cp-023");
        assert_eq!(capture_id.to_string(), "cp_01h00000000000000000000000");
        assert_eq!(r.action.verb(), "dev_dump");
        assert_eq!(HelperRequest::parse(&r.to_json()).unwrap(), r);
    }

    /// S2.11 slice 2, DENY: no unit, pid or path member is read; an instance outside the closed list (a key-holding
    /// role's name included) and every non-canonical ID are refused by the parser.
    #[test]
    fn s211_dev_dump_refuses_every_other_shape() {
        let bad = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut a = dev_dump();
            f(&mut a);
            parse(&with_action(a)).unwrap_err()
        };
        bad(&|a| a["unit"] = json!("nv-stx-kms.service"));
        bad(&|a| a["pid"] = json!(1234));
        bad(&|a| a["path"] = json!("/proc/1"));
        bad(&|a| a["instance"] = json!("kms"));
        bad(&|a| a["instance"] = json!("storage"));
        bad(&|a| a["instance"] = json!("cp-022"));
        bad(&|a| a["installation_id"] = json!("IN_01H00000000000000000000000"));
        bad(&|a| a["capture_id"] = json!("op_01h00000000000000000000000"));
        bad(&|a| a["session"] = json!(null));
        bad(&|a| {
            a.as_object_mut().unwrap().remove("capture_id");
        });
    }
}
