//! The standard fsp01 health probes, per SEAM-01 §3.20 (WP-D1-09 task 3): driver host, console channel, authenticated
//! agent readiness, TiKV/PD members, data-disk presence, thermal guard and clock offset.
//!
//! Each probe is a [`HealthProbe`] whose logic is a typed check over an injected source, so the logic is unit-tested
//! off card and the real sources are thin adapters:
//!
//! - [`CommandRunner`]: a command the caller supplies (`argv`, never a shell string). [`LocalCommands`] runs it on
//!   the driver host; a command that reads the card is the caller's `ssh` argv (the dev-session skill's read-only
//!   reads: `findmnt`, `date +%s.%N`, `card-guard probe`, PD's members API through `curl` on the card).
//! - [`MgmtGet`]: an authenticated `GET` on the agent's management API ([`HttpsClient`], session token from a 0600
//!   file).
//!
//! Every probe is bounded by its own timeout. A source that cannot be reached, a timeout, or a probe that is not
//! configured is [`ProbeResult::Unreachable`]; per SEAM-01 §3.20 any probe that is not healthy makes the run `NoData`
//! ([`gate`]), never `Pass`.
//!
//! # Multi-node probes (WP-D4-02 task 2)
//!
//! A config with a `[[member]]` array is a multi-node config ([`run_cluster_config`]). Every member is required, and
//! each records three probes named `<probe>@<member>` ([`MEMBER_PROBE_NAMES`]): `agent-readiness@<m>` (an
//! authenticated `GET /v1/readiness` with the member's own `[member.mgmt]` client), `thermal-guard@<m>` (its
//! `card-guard probe`) and `clock-offset@<m>` (its `date +%s.%N` against the driver clock). In a multi-node config the
//! top-level `[agent_readiness]`, `[thermal_guard]` and `[clock_offset]` are refused (they are per member there) and
//! their records are not written; the other four standard probes are recorded as before. Then come the cluster-wide
//! command probes ([`CLUSTER_PROBE_NAMES`]), each a typed check over a caller command's stdout:
//!
//! - `tikv-pd-quorum` ([`TikvPdQuorum`]): PD's `/pd/api/v1/members` (every configured PD member listed, a leader among
//!   them: [`check_pd_members`]), PD's `/pd/api/v1/health` (a strict majority of the configured PD members `health:
//!   true`: [`check_pd_health`]) and `/pd/api/v1/stores` (a strict majority of the configured TiKV stores `Up`:
//!   [`check_tikv_quorum`]);
//! - `kms-quorum`: one JSON object `{"up": <voters up>, "leader": "<member>" | null}` ([`check_kms_quorum`]);
//! - `verifier-feed`: the feed's age in seconds, one decimal number on stdout, against `max_age_s`
//!   ([`check_feed_age`]);
//! - `haproxy-backends`: HAProxy's `show stat` CSV; every backend the config names has a `BACKEND` row `UP`
//!   ([`check_haproxy_backends`]);
//! - `switch-links`: `ip -br link show` lines (`<port>[@<parent>] <STATE> ...`); every configured port is `UP`
//!   ([`check_switch_links`]).
//!
//! The quorum counts are judged against the count the config states (default: the number of members), never against
//! the count the source reports, and a source that reports more members than configured is unhealthy. A cluster probe
//! whose section is absent is `Unreachable` (not configured), unless the top-level `not_applicable` list names it
//! (for example `switch-links` on fsp01, which has no switch): then it is not recorded and the report says so. A
//! config without `[[member]]` behaves exactly as before, and a cluster section or `not_applicable` without
//! `[[member]]` is a config error. One member is fsp01's single-node topology: development only (D24), never
//! multi-card evidence.

use crate::mgmt::{Endpoint, HttpsClient, Response, read_secret_file};
use nv_stx_testkit::evidence::{HealthProbe, Outcome, ProbeRecord, ProbeResult};
use nv_stx_testkit::runner::{CLOCK_BOUND_S, Clock, ScriptOutput, SystemClock, clock_verdict};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// Probe names (the recorded [`ProbeRecord::name`]), in report order.
pub const PROBE_NAMES: [&str; 7] = [
    DRIVER_HOST,
    CONSOLE_CHANNEL,
    AGENT_READINESS,
    TIKV_PD_MEMBERS,
    DATA_DISK,
    THERMAL_GUARD,
    CLOCK_OFFSET,
];
/// The driver host answers its check command.
pub const DRIVER_HOST: &str = "driver-host";
/// The card's console binding is active and its channel connected.
pub const CONSOLE_CHANNEL: &str = "console-channel";
/// An authenticated `GET /v1/readiness` says management (and, when required, data) is ready.
pub const AGENT_READINESS: &str = "agent-readiness";
/// PD has its members and a leader, and every TiKV store is `Up`.
pub const TIKV_PD_MEMBERS: &str = "tikv-pd-members";
/// The data disk is mounted as XFS at its mount point.
pub const DATA_DISK: &str = "data-disk";
/// `card-guard probe` ran and every one of its probes is healthy.
pub const THERMAL_GUARD: &str = "thermal-guard";
/// The card clock is within the bound of the driver clock.
pub const CLOCK_OFFSET: &str = "clock-offset";

/// The per-member probes of a multi-node config, in report order; each is recorded as `<probe>@<member>`
/// ([`member_probe`]).
pub const MEMBER_PROBE_NAMES: [&str; 3] = [AGENT_READINESS, THERMAL_GUARD, CLOCK_OFFSET];
/// The cluster-wide probes of a multi-node config, in report order (each config section is the name with `_`).
pub const CLUSTER_PROBE_NAMES: [&str; 5] = [
    TIKV_PD_QUORUM,
    KMS_QUORUM,
    VERIFIER_FEED,
    HAPROXY_BACKENDS,
    SWITCH_LINKS,
];
/// PD lists every configured member with a leader among them, a strict majority is healthy, and a strict majority
/// of the configured TiKV stores is `Up`.
pub const TIKV_PD_QUORUM: &str = "tikv-pd-quorum";
/// The KMS reports a leader and a strict majority of its configured voters up.
pub const KMS_QUORUM: &str = "kms-quorum";
/// The verifier's revocation feed is no older than the configured bound.
pub const VERIFIER_FEED: &str = "verifier-feed";
/// Every HAProxy backend the config names is `UP`.
pub const HAPROXY_BACKENDS: &str = "haproxy-backends";
/// Every switch port the config names is `UP`.
pub const SWITCH_LINKS: &str = "switch-links";
/// The most members a config may name.
pub const MAX_MEMBERS: usize = 64;

/// The recorded name of a member's probe: `<probe>@<member>`.
pub fn member_probe(probe: &str, member: &str) -> String {
    format!("{probe}@{member}")
}

/// A member name: lower-case letters, digits and `-`, 1 to 63 bytes, not starting with `-`.
pub fn is_member_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `up` of `expected` configured members is a strict majority.
pub fn has_quorum(up: usize, expected: usize) -> bool {
    expected > 0 && up.saturating_mul(2) > expected
}

/// The limitation every storage-backed record carries when the data disk is fsp01's host-exported NVMe-oF disk
/// (per SEAM-01 §3.20 the disk is labelled development-only: it does not meet MVP §1 constraint 3).
pub const DATA_DISK_LIMITATION: &str = "data-disk-nvme-of-host-exported";

/// The default mount point of the data disk on fsp01 (D24).
pub const DATA_DISK_MOUNT: &str = "/mnt/kingston1tb";

/// The default per-probe timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

fn healthy() -> ProbeResult {
    ProbeResult::Healthy {}
}

fn unhealthy(reason: impl Into<String>) -> ProbeResult {
    ProbeResult::Unhealthy {
        reason: reason.into(),
    }
}

fn unreachable(transport: impl Into<String>) -> ProbeResult {
    ProbeResult::Unreachable {
        transport: transport.into(),
    }
}

/// `Some(Outcome::NoData)` when any record is not healthy (per SEAM-01 §3.20: a failed probe means `NoData`), `None`
/// when every probe is healthy and the run may proceed. An empty list is `NoData` too: no probe ran.
pub fn gate(records: &[ProbeRecord]) -> Option<Outcome> {
    let all = !records.is_empty()
        && records
            .iter()
            .all(|r| matches!(r.result, ProbeResult::Healthy {}));
    if all { None } else { Some(Outcome::NoData) }
}

/// Runs `f` under `timeout`; an elapsed timeout is `Unreachable`.
pub async fn bounded(timeout: Duration, f: impl Future<Output = ProbeResult>) -> ProbeResult {
    match tokio::time::timeout(timeout, f).await {
        Ok(r) => r,
        Err(_) => unreachable(format!("timeout after {} ms", timeout.as_millis())),
    }
}

/// Runs a command: `argv[0]` with the rest as its arguments, no shell, stdin closed.
pub trait CommandRunner: Send + Sync {
    /// Runs `argv` to completion. `Err` when it could not be started or waited for.
    fn run(&self, argv: &[String]) -> impl Future<Output = Result<ScriptOutput, String>> + Send;
}

impl<R: CommandRunner> CommandRunner for Arc<R> {
    fn run(&self, argv: &[String]) -> impl Future<Output = Result<ScriptOutput, String>> + Send {
        (**self).run(argv)
    }
}

/// An authenticated `GET` on the management API.
pub trait MgmtGet: Send + Sync {
    /// `GET path`. `Err` when the endpoint could not be reached or the answer was not HTTP.
    fn get(&self, path: &str) -> impl Future<Output = Result<Response, String>> + Send;
}

impl<G: MgmtGet> MgmtGet for Arc<G> {
    fn get(&self, path: &str) -> impl Future<Output = Result<Response, String>> + Send {
        (**self).get(path)
    }
}

impl MgmtGet for HttpsClient {
    fn get(&self, path: &str) -> impl Future<Output = Result<Response, String>> + Send {
        HttpsClient::get(self, path)
    }
}

/// Runs commands on the driver host (`std::process`, so the crate's tokio feature set is unchanged). A command still
/// running when its future is dropped (the probe's timeout) is killed and reaped.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalCommands;

struct KillOnDrop(Option<Child>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn read_all(r: Option<impl Read>) -> Vec<u8> {
    let mut v = Vec::new();
    if let Some(mut r) = r {
        // at most 1 MiB of a probe's output is kept; the rest is drained so the command never blocks on a full pipe
        let _ = (&mut r).take(1 << 20).read_to_end(&mut v);
        let _ = std::io::copy(&mut r, &mut std::io::sink());
    }
    v
}

impl CommandRunner for LocalCommands {
    fn run(&self, argv: &[String]) -> impl Future<Output = Result<ScriptOutput, String>> + Send {
        let argv = argv.to_vec();
        async move {
            let (prog, rest) = argv.split_first().ok_or("empty command")?;
            let mut child = Command::new(prog)
                .args(rest)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("{prog}: {e}"))?;
            let (o, e) = (child.stdout.take(), child.stderr.take());
            let ro = std::thread::spawn(move || read_all(o));
            let re = std::thread::spawn(move || read_all(e));
            let mut guard = KillOnDrop(Some(child));
            let status = loop {
                let Some(c) = guard.0.as_mut() else {
                    return Err("lost the child".into());
                };
                match c.try_wait() {
                    Ok(Some(s)) => break s,
                    Ok(None) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(e) => return Err(format!("{prog}: wait: {e}")),
                }
            };
            guard.0 = None; // reaped
            // the readers end when the pipes close; poll so a probe's timeout can still fire meanwhile
            while !(ro.is_finished() && re.is_finished()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let stdout = ro.join().map_err(|_| "stdout reader panicked")?;
            let stderr = re.join().map_err(|_| "stderr reader panicked")?;
            Ok(ScriptOutput {
                status: status.code(),
                stdout,
                stderr,
            })
        }
    }
}

/// The exit rule every command probe shares: no exit code (a signal) or 255 (ssh's own failure) is `Unreachable`,
/// another non-zero exit `Unhealthy`, 0 passes on to the typed check.
fn exit_rule(o: &ScriptOutput) -> Result<(), ProbeResult> {
    match o.status {
        Some(0) => Ok(()),
        None => Err(unreachable("the command was killed by a signal")),
        Some(255) => Err(unreachable("exit 255: the transport (ssh) failed")),
        Some(n) => {
            let tail = String::from_utf8_lossy(&o.stderr);
            let tail = tail.trim();
            let tail: String = tail
                .chars()
                .rev()
                .take(200)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            Err(unhealthy(format!("exit {n}: {tail}")))
        }
    }
}

async fn command_probe<R: CommandRunner>(
    runner: &R,
    argv: &[String],
    check: impl FnOnce(&ScriptOutput) -> ProbeResult,
) -> ProbeResult {
    match runner.run(argv).await {
        Err(e) => unreachable(e),
        Ok(o) => match exit_rule(&o) {
            Err(r) => r,
            Ok(()) => check(&o),
        },
    }
}

/// The driver host (the fsp01 host, WP-D1-09 task 1) answers the caller's check command, for example
/// `ssh -F <cfg> -O check fsp01` for the ControlMaster.
pub struct DriverHost<R> {
    /// Runs the check.
    pub runner: R,
    /// The check command.
    pub argv: Vec<String>,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner> HealthProbe for DriverHost<R> {
    fn name(&self) -> &'static str {
        DRIVER_HOST
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(
            self.timeout,
            command_probe(&self.runner, &self.argv, |_| healthy()),
        )
    }
}

fn json(body: &[u8]) -> Result<Value, ProbeResult> {
    serde_json::from_slice(body).map_err(|e| unhealthy(format!("unparsable answer: {e}")))
}

fn http_refusal(status: u16) -> ProbeResult {
    match status {
        401 => unhealthy("401: the session token was refused"),
        403 => unhealthy("403: the session may not read this"),
        404 => unhealthy("404: not found (or concealed)"),
        s => unhealthy(format!("HTTP {s}")),
    }
}

/// The console binding check over `GET /v1/system/console-bindings/{binding_id}` (SEAM-17 §3.17.2's
/// `ConsoleBindingView`): healthy only when `state` is `active` and `channel` is `connected`.
pub fn check_console_binding(r: &Response) -> ProbeResult {
    if r.status != 200 {
        return http_refusal(r.status);
    }
    let v = match json(&r.body) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let state = v.get("state").and_then(Value::as_str);
    let channel = v.get("channel").and_then(Value::as_str);
    match (state, channel) {
        (Some("active"), Some("connected")) => healthy(),
        (Some(s), Some(c)) => unhealthy(format!("binding state {s}, channel {c}")),
        _ => unhealthy("the binding view has no state or channel"),
    }
}

/// A canonical SEAM-02 ID text: lower-case letters, digits and `_`, 1 to 128 bytes (so it is one path segment).
pub fn is_id_text(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The console channel: the binding's state and channel, read through the agent's management API.
pub struct ConsoleChannel<G> {
    /// The authenticated client.
    pub client: G,
    /// The binding to check.
    pub binding_id: String,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<G: MgmtGet> HealthProbe for ConsoleChannel<G> {
    fn name(&self) -> &'static str {
        CONSOLE_CHANNEL
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(self.timeout, async move {
            if !is_id_text(&self.binding_id) {
                return unhealthy("the binding id is not a canonical ID text");
            }
            let path = format!("/v1/system/console-bindings/{}", self.binding_id);
            match self.client.get(&path).await {
                Err(e) => unreachable(e),
                Ok(r) => check_console_binding(&r),
            }
        })
    }
}

/// The readiness check over an authenticated `GET /v1/readiness` (SEAM-17 §3.11 `Readiness`): healthy when
/// `management.ready` is true and, with `require_data`, `data.ready` too. A 401 is unhealthy: the request was
/// authenticated, not only a TCP connect.
pub fn check_readiness(r: &Response, require_data: bool) -> ProbeResult {
    if r.status != 200 {
        return http_refusal(r.status);
    }
    let v = match json(&r.body) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let ready = |k: &str| {
        v.get(k)
            .and_then(|m| m.get("ready"))
            .and_then(Value::as_bool)
    };
    match (ready("management"), ready("data")) {
        (Some(true), Some(true)) => healthy(),
        (Some(true), Some(false)) if !require_data => healthy(),
        (Some(true), Some(false)) => {
            let state = v
                .get("data")
                .and_then(|d| d.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            unhealthy(format!("data not ready (state {state})"))
        }
        (Some(false), _) => unhealthy("management not ready"),
        _ => unhealthy("the readiness answer has no management.ready or data.ready"),
    }
}

/// Authenticated agent readiness.
pub struct AgentReadiness<G> {
    /// The authenticated client.
    pub client: G,
    /// Also require data readiness.
    pub require_data: bool,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<G: MgmtGet> HealthProbe for AgentReadiness<G> {
    fn name(&self) -> &'static str {
        AGENT_READINESS
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(self.timeout, async move {
            match self.client.get("/v1/readiness").await {
                Err(e) => unreachable(e),
                Ok(r) => check_readiness(&r, self.require_data),
            }
        })
    }
}

/// PD's `GET /pd/api/v1/members` answer: at least `min_members` members, and a leader that is one of them.
pub fn check_pd_members(stdout: &[u8], min_members: usize) -> ProbeResult {
    let v = match json(stdout) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(members) = v.get("members").and_then(Value::as_array) else {
        return unhealthy("the PD answer has no members list");
    };
    if members.len() < min_members.max(1) {
        return unhealthy(format!(
            "{} PD member(s), {} required",
            members.len(),
            min_members.max(1)
        ));
    }
    let id = |m: &Value| m.get("member_id").and_then(Value::as_u64);
    let Some(leader) = v.get("leader").and_then(id) else {
        return unhealthy("PD has no leader");
    };
    if members.iter().filter_map(id).any(|m| m == leader) {
        healthy()
    } else {
        unhealthy("the PD leader is not among its members")
    }
}

/// The `state_name` of every TiKV store in PD's `/pd/api/v1/stores` answer that is not a tombstone.
fn store_states(stdout: &[u8]) -> Result<Vec<String>, ProbeResult> {
    let v = json(stdout)?;
    let Some(stores) = v.get("stores").and_then(Value::as_array) else {
        return Err(unhealthy("the PD answer has no stores list"));
    };
    Ok(stores
        .iter()
        .map(|s| {
            s.get("store")
                .and_then(|s| s.get("state_name"))
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_owned()
        })
        .filter(|s| s != "Tombstone")
        .collect())
}

/// PD's `GET /pd/api/v1/stores` answer: at least one TiKV store, and every store that is not a tombstone is `Up`.
pub fn check_tikv_stores(stdout: &[u8]) -> ProbeResult {
    let states = match store_states(stdout) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if states.is_empty() {
        return unhealthy("no TiKV store");
    }
    let down: Vec<&str> = states
        .iter()
        .map(String::as_str)
        .filter(|s| *s != "Up")
        .collect();
    if down.is_empty() {
        healthy()
    } else {
        unhealthy(format!("TiKV store state(s) {}", down.join(", ")))
    }
}

/// TiKV/PD members: PD's members and stores answers, read by two caller commands (PD listens on the card's loopback
/// only, so the commands reach it through the card, for example with `curl` over the caller's ssh). One timeout
/// covers both.
pub struct TikvPdMembers<R> {
    /// Runs both commands.
    pub runner: R,
    /// Prints PD's `/pd/api/v1/members` JSON.
    pub members_argv: Vec<String>,
    /// Prints PD's `/pd/api/v1/stores` JSON.
    pub stores_argv: Vec<String>,
    /// The PD member count required (at least 1).
    pub min_members: usize,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner> HealthProbe for TikvPdMembers<R> {
    fn name(&self) -> &'static str {
        TIKV_PD_MEMBERS
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(self.timeout, async move {
            let m = command_probe(&self.runner, &self.members_argv, |o| {
                check_pd_members(&o.stdout, self.min_members)
            })
            .await;
            if !matches!(m, ProbeResult::Healthy {}) {
                return m;
            }
            command_probe(&self.runner, &self.stores_argv, |o| {
                check_tikv_stores(&o.stdout)
            })
            .await
        })
    }
}

/// `findmnt -n -o SOURCE,FSTYPE,TARGET <mount>` output: some line whose target is `mount` and whose type is `xfs`.
pub fn check_data_disk(stdout: &[u8], mount: &str) -> ProbeResult {
    let text = String::from_utf8_lossy(stdout);
    let mut seen = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let [_, fstype, target] = f[..] {
            if target == mount && fstype == "xfs" {
                return healthy();
            }
            seen.push(format!("{target} {fstype}"));
        }
    }
    if seen.is_empty() {
        unhealthy(format!("{mount} is not mounted"))
    } else {
        unhealthy(format!(
            "{mount} is not an XFS mount (saw {})",
            seen.join("; ")
        ))
    }
}

/// Data-disk presence: the caller's `findmnt` command on the card. A healthy disk carries [`DATA_DISK_LIMITATION`].
pub struct DataDisk<R> {
    /// Runs the command.
    pub runner: R,
    /// Prints `findmnt -n -o SOURCE,FSTYPE,TARGET <mount>`.
    pub argv: Vec<String>,
    /// The mount point.
    pub mount: String,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner> HealthProbe for DataDisk<R> {
    fn name(&self) -> &'static str {
        DATA_DISK
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(self.timeout, async move {
            match self.runner.run(&self.argv).await {
                Err(e) => unreachable(e),
                // findmnt exits 1 when nothing is mounted there: that is the unhealthy answer, not a transport failure
                Ok(o) if o.status == Some(1) => unhealthy(format!("{} is not mounted", self.mount)),
                Ok(o) => match exit_rule(&o) {
                    Err(r) => r,
                    Ok(()) => check_data_disk(&o.stdout, &self.mount),
                },
            }
        })
    }
}

/// `card-guard probe --def <def>` output: a non-empty JSON list of probe records, every one healthy.
pub fn check_card_guard(stdout: &[u8]) -> ProbeResult {
    let v: Vec<ProbeRecord> = match serde_json::from_slice(stdout) {
        Ok(v) => v,
        Err(e) => return unhealthy(format!("unparsable card-guard output: {e}")),
    };
    if v.is_empty() {
        return unhealthy("card-guard reported no probe");
    }
    let bad: Vec<&str> = v
        .iter()
        .filter(|r| !matches!(r.result, ProbeResult::Healthy {}))
        .map(|r| r.name.as_str())
        .collect();
    if bad.is_empty() {
        healthy()
    } else {
        unhealthy(format!(
            "card-guard probe(s) not healthy: {}",
            bad.join(", ")
        ))
    }
}

/// The thermal guard: the caller's `card-guard probe` command on the card (throttle-only run control, D25).
pub struct ThermalGuard<R> {
    /// Runs the command.
    pub runner: R,
    /// Runs `card-guard probe --def <def>`.
    pub argv: Vec<String>,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner> HealthProbe for ThermalGuard<R> {
    fn name(&self) -> &'static str {
        THERMAL_GUARD
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(
            self.timeout,
            command_probe(&self.runner, &self.argv, |o| check_card_guard(&o.stdout)),
        )
    }
}

/// The clock check: `card` is the card's `date +%s.%N`, read between the driver clock readings `t0` and `t1`. The
/// verdict is the runner's [`clock_verdict`] (Healthy only if both `|card - t0|` and `|card - t1|` are within
/// `bound_s`; a round trip over the bound is NoData); the recorded offset is `card - (t0 + t1) / 2`.
pub fn check_clock(card: &[u8], t0: f64, t1: f64, bound_s: f64) -> (ProbeResult, Option<f64>) {
    let parsed = String::from_utf8_lossy(card).trim().parse::<f64>().ok();
    let Some(c) = parsed.filter(|c| c.is_finite()) else {
        return (unhealthy("the card date is unreadable"), None);
    };
    (clock_verdict(c, t0, t1, bound_s), Some(c - (t0 + t1) / 2.0))
}

/// The clock offset: the caller's `date +%s.%N` command on the card against the driver clock (recorded, because the
/// card clock can be far behind after a reboot).
pub struct ClockOffset<R, C> {
    /// Runs the command.
    pub runner: R,
    /// Prints the card's `date +%s.%N`.
    pub argv: Vec<String>,
    /// The driver clock.
    pub clock: C,
    /// The bound (default [`CLOCK_BOUND_S`], the runner's).
    pub bound_s: f64,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner, C: Clock + Send + Sync> ClockOffset<R, C> {
    /// The result and the measured offset in seconds, when the card date was read.
    pub async fn measure(&self) -> (ProbeResult, Option<f64>) {
        let run = async {
            let t0 = self.clock.epoch_s();
            let r = self.runner.run(&self.argv).await;
            let t1 = self.clock.epoch_s();
            match r {
                Err(e) => (unreachable(e), None),
                Ok(o) => match exit_rule(&o) {
                    Err(r) => (r, None),
                    Ok(()) => check_clock(&o.stdout, t0, t1, self.bound_s),
                },
            }
        };
        match tokio::time::timeout(self.timeout, run).await {
            Ok(x) => x,
            Err(_) => (
                unreachable(format!("timeout after {} ms", self.timeout.as_millis())),
                None,
            ),
        }
    }
}

impl<R: CommandRunner, C: Clock + Send + Sync> HealthProbe for ClockOffset<R, C> {
    fn name(&self) -> &'static str {
        CLOCK_OFFSET
    }
    async fn probe(&self) -> ProbeResult {
        self.measure().await.0
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Multi-node probes (WP-D4-02 task 2)

/// The quorum rule every cluster count shares: `seen` members reported against `expected` configured. More reported
/// than configured is unhealthy (the config does not describe this cluster); otherwise healthy only with a strict
/// majority up.
fn quorum_verdict(what: &str, up: usize, seen: usize, expected: usize) -> ProbeResult {
    if seen > expected {
        return unhealthy(format!(
            "{seen} {what} member(s) reported, {expected} configured"
        ));
    }
    if has_quorum(up, expected) {
        healthy()
    } else {
        unhealthy(format!(
            "{up} of {expected} configured {what} member(s) up: no strict majority"
        ))
    }
}

/// PD's `GET /pd/api/v1/health` answer (a list of `{"name", "member_id", "health": bool}`): a strict majority of the
/// `expected` PD members is `health: true`.
pub fn check_pd_health(stdout: &[u8], expected: usize) -> ProbeResult {
    let v = match json(stdout) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(list) = v.as_array() else {
        return unhealthy("the PD health answer is not a list");
    };
    let up = list
        .iter()
        .filter(|m| m.get("health").and_then(Value::as_bool) == Some(true))
        .count();
    quorum_verdict("PD", up, list.len(), expected)
}

/// PD's `GET /pd/api/v1/stores` answer as a quorum: a strict majority of the `expected` TiKV stores is `Up`
/// (tombstones are not counted).
pub fn check_tikv_quorum(stdout: &[u8], expected: usize) -> ProbeResult {
    let states = match store_states(stdout) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let up = states.iter().filter(|s| *s == "Up").count();
    quorum_verdict("TiKV", up, states.len(), expected)
}

/// The `kms-quorum` command's stdout: one JSON object `{"up": <voters up>, "leader": "<member>" | null}`. Healthy
/// only with a non-empty `leader` and a strict majority of the `expected` voters up.
pub fn check_kms_quorum(stdout: &[u8], expected: usize) -> ProbeResult {
    let v = match json(stdout) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(up) = v.get("up").and_then(Value::as_u64) else {
        return unhealthy("the KMS answer has no `up` count");
    };
    let up = usize::try_from(up).unwrap_or(usize::MAX);
    match quorum_verdict("KMS", up, up, expected) {
        ProbeResult::Healthy {} => {
            match v
                .get("leader")
                .and_then(Value::as_str)
                .filter(|l| !l.is_empty())
            {
                Some(_) => healthy(),
                None => unhealthy("the KMS has no leader"),
            }
        }
        r => r,
    }
}

/// The `verifier-feed` command's stdout: the feed's age in seconds, one decimal number. Healthy when it is between
/// 0 and `max_age_s`.
pub fn check_feed_age(stdout: &[u8], max_age_s: f64) -> ProbeResult {
    let text = String::from_utf8_lossy(stdout);
    let Some(age) = text.trim().parse::<f64>().ok().filter(|a| a.is_finite()) else {
        return unhealthy("the feed age is unreadable");
    };
    if age < 0.0 {
        unhealthy(format!("feed age {age} s is negative"))
    } else if age > max_age_s {
        unhealthy(format!(
            "feed age {age:.1} s is over the {max_age_s} s bound"
        ))
    } else {
        healthy()
    }
}

fn not_up(state: &BTreeMap<&str, &str>, wanted: &[String], what: &str) -> ProbeResult {
    let bad: Vec<String> = wanted
        .iter()
        .filter_map(|w| match state.get(w.as_str()) {
            Some(&"UP") => None,
            Some(s) => Some(format!("{w} {s}")),
            None => Some(format!("{w} missing")),
        })
        .collect();
    if bad.is_empty() {
        healthy()
    } else {
        unhealthy(format!("{what} not UP: {}", bad.join(", ")))
    }
}

/// HAProxy's `show stat` CSV (header line `# pxname,svname,...,status,...`): every backend in `backends` has a
/// `BACKEND` row whose `status` is `UP`.
pub fn check_haproxy_backends(stdout: &[u8], backends: &[String]) -> ProbeResult {
    let text = String::from_utf8_lossy(stdout);
    let mut lines = text.lines();
    let Some(head) = lines.next().and_then(|l| l.strip_prefix("# ")) else {
        return unhealthy("not HAProxy `show stat` CSV (no `# ` header)");
    };
    let cols: Vec<&str> = head.split(',').collect();
    let col = |n: &str| cols.iter().position(|c| *c == n);
    let (Some(px), Some(sv), Some(st)) = (col("pxname"), col("svname"), col("status")) else {
        return unhealthy("the `show stat` header has no pxname, svname or status column");
    };
    let mut state = BTreeMap::new();
    for line in lines {
        let f: Vec<&str> = line.split(',').collect();
        if f.get(sv) == Some(&"BACKEND")
            && let (Some(p), Some(s)) = (f.get(px), f.get(st))
        {
            state.insert(*p, *s);
        }
    }
    not_up(&state, backends, "backend(s)")
}

/// `ip -br link show` output, one `<port>[@<parent>] <STATE> ...` line per link: every port in `ports` is `UP`.
pub fn check_switch_links(stdout: &[u8], ports: &[String]) -> ProbeResult {
    let text = String::from_utf8_lossy(stdout);
    let mut state = BTreeMap::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        if let (Some(port), Some(s)) = (f.next(), f.next()) {
            state.insert(port.split('@').next().unwrap_or(port), s);
        }
    }
    not_up(&state, ports, "port(s)")
}

/// A cluster-wide command probe: one caller command, the shared exit rule, then `check` over its output.
pub struct CommandCheck<R, F> {
    /// The recorded name.
    pub name: &'static str,
    /// Runs the command.
    pub runner: R,
    /// The command.
    pub argv: Vec<String>,
    /// The typed check over the command's output.
    pub check: F,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner, F: Fn(&ScriptOutput) -> ProbeResult + Send + Sync> HealthProbe
    for CommandCheck<R, F>
{
    fn name(&self) -> &'static str {
        self.name
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(
            self.timeout,
            command_probe(&self.runner, &self.argv, |o| (self.check)(o)),
        )
    }
}

/// TiKV/PD quorum over three caller commands (PD's members, health and stores answers), against the configured
/// member counts. One timeout covers all three; the first that is not healthy is the result.
pub struct TikvPdQuorum<R> {
    /// Runs the commands.
    pub runner: R,
    /// Prints PD's `/pd/api/v1/members` JSON.
    pub members_argv: Vec<String>,
    /// Prints PD's `/pd/api/v1/health` JSON.
    pub health_argv: Vec<String>,
    /// Prints PD's `/pd/api/v1/stores` JSON.
    pub stores_argv: Vec<String>,
    /// The configured PD member count.
    pub expected_pd: usize,
    /// The configured TiKV store count.
    pub expected_tikv: usize,
    /// This probe's bound.
    pub timeout: Duration,
}

impl<R: CommandRunner> HealthProbe for TikvPdQuorum<R> {
    fn name(&self) -> &'static str {
        TIKV_PD_QUORUM
    }
    fn probe(&self) -> impl Future<Output = ProbeResult> + Send {
        bounded(self.timeout, async move {
            let m = command_probe(&self.runner, &self.members_argv, |o| {
                check_pd_members(&o.stdout, self.expected_pd)
            })
            .await;
            if !matches!(m, ProbeResult::Healthy {}) {
                return m;
            }
            let h = command_probe(&self.runner, &self.health_argv, |o| {
                check_pd_health(&o.stdout, self.expected_pd)
            })
            .await;
            if !matches!(h, ProbeResult::Healthy {}) {
                return h;
            }
            command_probe(&self.runner, &self.stores_argv, |o| {
                check_tikv_quorum(&o.stdout, self.expected_tikv)
            })
            .await
        })
    }
}

/// A borrowed driver clock, so every member's clock probe reads the one clock.
struct ClockRef<'a, C>(&'a C);

impl<C: Clock> Clock for ClockRef<'_, C> {
    fn epoch_s(&self) -> f64 {
        self.0.epoch_s()
    }
    fn sleep_s(&self, s: f64) {
        self.0.sleep_s(s);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// `probes run --config <file>`

/// One probe run's report: the records in [`PROBE_NAMES`] order (in a multi-node config without the three per-member
/// ones, then each member's [`MEMBER_PROBE_NAMES`] and the [`CLUSTER_PROBE_NAMES`]), plus what is recorded beside them.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// One record per probe, configured or not (a cluster probe the config lists as not applicable has none).
    pub records: Vec<ProbeRecord>,
    /// The clock offset in seconds, when the card date was read.
    pub clock_offset_s: Option<f64>,
    /// The `[[member]]` names, in config order; empty for a single-card config.
    pub members: Vec<String>,
    /// Each member's clock offset in seconds, when its card date was read.
    pub member_clock_offsets_s: Vec<(String, f64)>,
    /// The cluster probes the config's `not_applicable` names (not recorded).
    pub not_applicable: Vec<String>,
}

fn record(name: &str, result: ProbeResult) -> ProbeRecord {
    ProbeRecord {
        name: name.to_owned(),
        result,
    }
}

fn not_configured(section: &str) -> ProbeResult {
    unreachable(format!("not configured (no [{section}] section)"))
}

type Table = toml::Table;

fn keys_only(t: &Table, what: &str, allowed: &[&str]) -> Result<(), String> {
    for k in t.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{what}: unknown key {k:?}"));
        }
    }
    Ok(())
}

fn argv_of(t: &Table, what: &str, key: &str) -> Result<Vec<String>, String> {
    let a = t
        .get(key)
        .and_then(toml::Value::as_array)
        .ok_or_else(|| format!("{what}: `{key}` must be a list of strings"))?;
    let v: Option<Vec<String>> = a.iter().map(|x| x.as_str().map(str::to_owned)).collect();
    let v = v.ok_or_else(|| format!("{what}: `{key}` must be a list of strings"))?;
    if v.is_empty() || v[0].is_empty() {
        return Err(format!("{what}: `{key}` is empty"));
    }
    Ok(v)
}

fn timeout_of(t: &Table, what: &str, default: Duration) -> Result<Duration, String> {
    match t.get("timeout_ms") {
        None => Ok(default),
        Some(v) => v
            .as_integer()
            .filter(|ms| (1..=600_000).contains(ms))
            .map(|ms| Duration::from_millis(ms.unsigned_abs()))
            .ok_or_else(|| format!("{what}: `timeout_ms` must be 1..=600000")),
    }
}

fn section<'a>(top: &'a Table, name: &str) -> Result<Option<&'a Table>, String> {
    match top.get(name) {
        None => Ok(None),
        Some(v) => v
            .as_table()
            .map(Some)
            .ok_or_else(|| format!("[{name}] must be a table")),
    }
}

fn bool_of(t: &Table, what: &str, key: &str) -> Result<bool, String> {
    match t.get(key) {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("{what}: `{key}` must be a boolean")),
    }
}

/// `[thermal_guard]`'s parameters: the command and its timeout.
fn thermal_spec(t: &Table, what: &str, default: Duration) -> Result<CmdSpec, String> {
    keys_only(t, what, &["argv", "timeout_ms"])?;
    Ok(CmdSpec {
        argv: argv_of(t, what, "argv")?,
        timeout: timeout_of(t, what, default)?,
    })
}

/// `[clock_offset]`'s parameters: the command, the bound and the timeout.
fn clock_spec(t: &Table, what: &str, default: Duration) -> Result<(CmdSpec, f64), String> {
    keys_only(t, what, &["argv", "bound_s", "timeout_ms"])?;
    let bound_s = match t.get("bound_s") {
        None => CLOCK_BOUND_S,
        Some(v) => {
            positive_of(v).ok_or_else(|| format!("{what}: `bound_s` must be a positive number"))?
        }
    };
    Ok((
        CmdSpec {
            argv: argv_of(t, what, "argv")?,
            timeout: timeout_of(t, what, default)?,
        },
        bound_s,
    ))
}

fn positive_of(v: &toml::Value) -> Option<f64> {
    v.as_float()
        .or_else(|| v.as_integer().map(|i| i as f64))
        .filter(|b| b.is_finite() && *b > 0.0)
}

/// `url`, `ca` and `token_file` of a `[mgmt]` table, every one a string and no other key.
fn mgmt_fields<'a>(m: &'a Table, what: &str) -> Result<[&'a str; 3], String> {
    keys_only(m, what, &["url", "ca", "token_file"])?;
    let s = |k: &str| {
        m.get(k)
            .and_then(toml::Value::as_str)
            .ok_or_else(|| format!("{what}: `{k}` must be a string"))
    };
    Ok([s("url")?, s("ca")?, s("token_file")?])
}

/// A command and its timeout.
struct CmdSpec {
    argv: Vec<String>,
    timeout: Duration,
}

/// A command section of a cluster probe: `argv`, `timeout_ms` and the `extra` keys.
fn cmd_spec(t: &Table, what: &str, extra: &[&str], default: Duration) -> Result<CmdSpec, String> {
    let mut allowed = vec!["argv", "timeout_ms"];
    allowed.extend_from_slice(extra);
    keys_only(t, what, &allowed)?;
    Ok(CmdSpec {
        argv: argv_of(t, what, "argv")?,
        timeout: timeout_of(t, what, default)?,
    })
}

/// A configured member count: 1..=[`MAX_MEMBERS`], `default` when absent.
fn count_of(t: &Table, what: &str, key: &str, default: usize) -> Result<usize, String> {
    match t.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_integer()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=MAX_MEMBERS).contains(n))
            .ok_or_else(|| format!("{what}: `{key}` must be 1..={MAX_MEMBERS}")),
    }
}

/// A non-empty list of distinct names, each non-empty with no whitespace, `,` or `@`.
fn names_of(v: Option<&toml::Value>, what: &str, key: &str) -> Result<Vec<String>, String> {
    let bad = || {
        format!(
            "{what}: `{key}` must be a non-empty list of distinct names (no whitespace, `,` or `@`)"
        )
    };
    let a = v.and_then(toml::Value::as_array).ok_or_else(bad)?;
    let mut out: Vec<String> = Vec::with_capacity(a.len());
    for x in a {
        let n = x
            .as_str()
            .filter(|n| {
                !n.is_empty() && !n.chars().any(|c| c.is_whitespace() || c == ',' || c == '@')
            })
            .ok_or_else(bad)?;
        if out.iter().any(|o| o == n) {
            return Err(bad());
        }
        out.push(n.to_owned());
    }
    if out.is_empty() {
        return Err(bad());
    }
    Ok(out)
}

/// One `[[member]]`'s parameters.
struct MemberSpec {
    name: String,
    require_data: bool,
    timeout: Duration,
    has_mgmt: bool,
    thermal: Option<CmdSpec>,
    clock: Option<(CmdSpec, f64)>,
}

/// A member's `[member.<key>]` subtable, when it has one.
fn member_sub<'a>(t: &'a Table, key: &str, what: &str) -> Result<Option<&'a Table>, String> {
    match t.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_table()
            .map(Some)
            .ok_or_else(|| format!("{what}: [member.{key}] must be a table")),
    }
}

/// The `[[member]]` array, when the config has one: `None` for a single-card config.
fn member_specs(top: &Table, default: Duration) -> Result<Option<Vec<MemberSpec>>, String> {
    let Some(v) = top.get("member") else {
        return Ok(None);
    };
    let arr = v
        .as_array()
        .ok_or("`member` must be an array of tables ([[member]])")?;
    if arr.is_empty() || arr.len() > MAX_MEMBERS {
        return Err(format!("[[member]]: 1..={MAX_MEMBERS} members"));
    }
    let mut out: Vec<MemberSpec> = Vec::with_capacity(arr.len());
    for (i, m) in arr.iter().enumerate() {
        let t = m
            .as_table()
            .ok_or_else(|| format!("[[member]] #{}: must be a table", i + 1))?;
        let name = t
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|n| is_member_name(n))
            .ok_or_else(|| {
                format!(
                    "[[member]] #{}: `name` must be a slug (a-z, 0-9 and -, 1 to 63 bytes)",
                    i + 1
                )
            })?;
        if out.iter().any(|s| s.name == name) {
            return Err(format!("[[member]] {name}: the name is repeated"));
        }
        let what = format!("[[member]] {name}");
        keys_only(
            t,
            &what,
            &[
                "name",
                "require_data",
                "timeout_ms",
                "mgmt",
                "thermal_guard",
                "clock_offset",
            ],
        )?;
        let timeout = timeout_of(t, &what, default)?;
        let sub = |k: &str| member_sub(t, k, &what);
        let has_mgmt = match sub("mgmt")? {
            None => false,
            Some(m) => {
                mgmt_fields(m, &format!("{what} [member.mgmt]"))?;
                true
            }
        };
        let thermal = match sub("thermal_guard")? {
            None => None,
            Some(s) => Some(thermal_spec(
                s,
                &format!("{what} [member.thermal_guard]"),
                timeout,
            )?),
        };
        let clock = match sub("clock_offset")? {
            None => None,
            Some(s) => Some(clock_spec(
                s,
                &format!("{what} [member.clock_offset]"),
                timeout,
            )?),
        };
        out.push(MemberSpec {
            name: name.to_owned(),
            require_data: bool_of(t, &what, "require_data")?,
            timeout,
            has_mgmt,
            thermal,
            clock,
        });
    }
    Ok(Some(out))
}

/// The cluster probes' parameters, every section parsed before the first probe runs.
struct ClusterSpec {
    tikv_pd: Option<(CmdSpec, CmdSpec, CmdSpec, usize, usize)>,
    kms: Option<(CmdSpec, usize)>,
    feed: Option<(CmdSpec, f64)>,
    haproxy: Option<(CmdSpec, Vec<String>)>,
    switch: Option<(CmdSpec, Vec<String>)>,
    not_applicable: Vec<String>,
}

/// The config section of a cluster probe: its name with `_`.
fn cluster_section(probe: &str) -> String {
    probe.replace('-', "_")
}

fn cluster_spec(top: &Table, default: Duration, members: usize) -> Result<ClusterSpec, String> {
    let not_applicable = match top.get("not_applicable") {
        None => Vec::new(),
        v => names_of(v, "config", "not_applicable")?,
    };
    for n in &not_applicable {
        if !CLUSTER_PROBE_NAMES.contains(&n.as_str()) {
            return Err(format!(
                "config: `not_applicable` names {n:?}, not one of {}",
                CLUSTER_PROBE_NAMES.join(", ")
            ));
        }
        if top.contains_key(&cluster_section(n)) {
            return Err(format!("config: {n} is both configured and not_applicable"));
        }
    }
    let tikv_pd = match section(top, "tikv_pd_quorum")? {
        None => None,
        Some(t) => {
            let w = "[tikv_pd_quorum]";
            keys_only(
                t,
                w,
                &[
                    "members_argv",
                    "health_argv",
                    "stores_argv",
                    "expected_pd",
                    "expected_tikv",
                    "timeout_ms",
                ],
            )?;
            let timeout = timeout_of(t, w, default)?;
            let cmd = |k: &str| -> Result<CmdSpec, String> {
                Ok(CmdSpec {
                    argv: argv_of(t, w, k)?,
                    timeout,
                })
            };
            Some((
                cmd("members_argv")?,
                cmd("health_argv")?,
                cmd("stores_argv")?,
                count_of(t, w, "expected_pd", members)?,
                count_of(t, w, "expected_tikv", members)?,
            ))
        }
    };
    let kms = match section(top, "kms_quorum")? {
        None => None,
        Some(t) => Some((
            cmd_spec(t, "[kms_quorum]", &["expected"], default)?,
            count_of(t, "[kms_quorum]", "expected", members)?,
        )),
    };
    let feed = match section(top, "verifier_feed")? {
        None => None,
        Some(t) => {
            let c = cmd_spec(t, "[verifier_feed]", &["max_age_s"], default)?;
            let max = t
                .get("max_age_s")
                .and_then(positive_of)
                .ok_or("[verifier_feed]: `max_age_s` must be a positive number")?;
            Some((c, max))
        }
    };
    let haproxy = match section(top, "haproxy_backends")? {
        None => None,
        Some(t) => Some((
            cmd_spec(t, "[haproxy_backends]", &["backends"], default)?,
            names_of(t.get("backends"), "[haproxy_backends]", "backends")?,
        )),
    };
    let switch = match section(top, "switch_links")? {
        None => None,
        Some(t) => Some((
            cmd_spec(t, "[switch_links]", &["ports"], default)?,
            names_of(t.get("ports"), "[switch_links]", "ports")?,
        )),
    };
    Ok(ClusterSpec {
        tikv_pd,
        kms,
        feed,
        haproxy,
        switch,
        not_applicable,
    })
}

async fn cluster_probe<R: CommandRunner>(
    name: &'static str,
    runner: &R,
    spec: Option<CmdSpec>,
    check: impl Fn(&ScriptOutput) -> ProbeResult + Send + Sync,
) -> ProbeResult {
    match spec {
        None => not_configured(&cluster_section(name)),
        Some(s) => {
            CommandCheck {
                name,
                runner,
                argv: s.argv,
                check,
                timeout: s.timeout,
            }
            .probe()
            .await
        }
    }
}

/// Runs every probe the config names, in [`PROBE_NAMES`] order, with `runner` for the command probes and `mgmt` (when
/// the config has `[mgmt]`) for the management ones. A probe without its section is `Unreachable` (not configured).
/// It is [`run_cluster_config`] with no member clients: a `[[member]]` config run this way records every member's
/// readiness as `Unreachable`.
///
/// # Errors
/// A config that does not parse, an unknown key or section, or a malformed value: nothing ran.
pub async fn run_config<R: CommandRunner, G: MgmtGet, C: Clock + Send + Sync>(
    text: &str,
    runner: &R,
    mgmt: Option<&G>,
    clock: C,
) -> Result<Report, String> {
    run_cluster_config(text, runner, mgmt, &[], clock).await
}

/// [`run_config`] for a config that may have `[[member]]` (WP-D4-02 task 2): `members` holds each member's
/// management client by name (built from its `[member.mgmt]`). A config without `[[member]]` runs exactly as
/// [`run_config`]; with it, see the module doc. A member with `[member.mgmt]` but no client in `members` is
/// `Unreachable`.
///
/// # Errors
/// A config that does not parse, an unknown key or section, or a malformed value: nothing ran.
pub async fn run_cluster_config<R: CommandRunner, G: MgmtGet, C: Clock + Send + Sync>(
    text: &str,
    runner: &R,
    mgmt: Option<&G>,
    members: &[(String, G)],
    clock: C,
) -> Result<Report, String> {
    let top: Table = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
    keys_only(
        &top,
        "config",
        &[
            "timeout_ms",
            "mgmt",
            "driver_host",
            "console_channel",
            "agent_readiness",
            "tikv_pd",
            "data_disk",
            "thermal_guard",
            "clock_offset",
            "member",
            "not_applicable",
            "tikv_pd_quorum",
            "kms_quorum",
            "verifier_feed",
            "haproxy_backends",
            "switch_links",
        ],
    )?;
    let default = timeout_of(&top, "config", DEFAULT_TIMEOUT)?;
    let member_specs = member_specs(&top, default)?;
    let cluster = match &member_specs {
        None => {
            for k in [
                "not_applicable",
                "tikv_pd_quorum",
                "kms_quorum",
                "verifier_feed",
                "haproxy_backends",
                "switch_links",
            ] {
                if top.contains_key(k) {
                    return Err(format!(
                        "config: `{k}` needs [[member]] (a multi-node config)"
                    ));
                }
            }
            None
        }
        Some(ms) => {
            for k in ["agent_readiness", "thermal_guard", "clock_offset"] {
                if top.contains_key(k) {
                    return Err(format!(
                        "[{k}]: with [[member]] it is per member ([member.mgmt], [member.thermal_guard], \
                         [member.clock_offset])"
                    ));
                }
            }
            Some(cluster_spec(&top, default, ms.len())?)
        }
    };
    // Per SEAM-01 §3.20 a config error means nothing ran: every section is parsed into its probe's parameters here,
    // before the first probe starts, so a bad later section can never follow a probe that already ran.
    let dh = section(&top, "driver_host")?;
    let cc = section(&top, "console_channel")?;
    let ar = section(&top, "agent_readiness")?;
    let tp = section(&top, "tikv_pd")?;
    let dd = section(&top, "data_disk")?;
    let tg = section(&top, "thermal_guard")?;
    let co = section(&top, "clock_offset")?;
    let driver_host = match dh {
        None => None,
        Some(t) => {
            keys_only(t, "[driver_host]", &["argv", "timeout_ms"])?;
            Some((
                argv_of(t, "[driver_host]", "argv")?,
                timeout_of(t, "[driver_host]", default)?,
            ))
        }
    };
    let console_channel = match cc {
        None => None,
        Some(t) => {
            keys_only(t, "[console_channel]", &["binding_id", "timeout_ms"])?;
            let id = t
                .get("binding_id")
                .and_then(toml::Value::as_str)
                .unwrap_or("");
            if !is_id_text(id) {
                return Err("[console_channel]: `binding_id` must be a canonical ID text".into());
            }
            Some((id.to_owned(), timeout_of(t, "[console_channel]", default)?))
        }
    };
    let agent_readiness = match ar {
        None => None,
        Some(t) => {
            keys_only(t, "[agent_readiness]", &["require_data", "timeout_ms"])?;
            let require_data = match t.get("require_data") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or("[agent_readiness]: `require_data` must be a boolean")?,
            };
            Some((require_data, timeout_of(t, "[agent_readiness]", default)?))
        }
    };
    let tikv_pd = match tp {
        None => None,
        Some(t) => {
            keys_only(
                t,
                "[tikv_pd]",
                &["members_argv", "stores_argv", "min_members", "timeout_ms"],
            )?;
            let min_members = match t.get("min_members") {
                None => 1,
                Some(v) => v
                    .as_integer()
                    .filter(|n| (1..=7).contains(n))
                    .map(|n| n.unsigned_abs() as usize)
                    .ok_or("[tikv_pd]: `min_members` must be 1..=7")?,
            };
            Some(TikvPdMembers {
                runner,
                members_argv: argv_of(t, "[tikv_pd]", "members_argv")?,
                stores_argv: argv_of(t, "[tikv_pd]", "stores_argv")?,
                min_members,
                timeout: timeout_of(t, "[tikv_pd]", default)?,
            })
        }
    };
    let data_disk = match dd {
        None => None,
        Some(t) => {
            keys_only(t, "[data_disk]", &["argv", "mount", "timeout_ms"])?;
            let mount = match t.get("mount") {
                None => DATA_DISK_MOUNT.to_owned(),
                Some(v) => v
                    .as_str()
                    .filter(|m| m.starts_with('/'))
                    .ok_or("[data_disk]: `mount` must be an absolute path")?
                    .to_owned(),
            };
            Some(DataDisk {
                runner,
                argv: argv_of(t, "[data_disk]", "argv")?,
                mount,
                timeout: timeout_of(t, "[data_disk]", default)?,
            })
        }
    };
    let thermal_guard = match tg {
        None => None,
        Some(t) => {
            let s = thermal_spec(t, "[thermal_guard]", default)?;
            Some(ThermalGuard {
                runner,
                argv: s.argv,
                timeout: s.timeout,
            })
        }
    };
    let clock_offset = match co {
        None => None,
        Some(t) => {
            let (s, bound_s) = clock_spec(t, "[clock_offset]", default)?;
            Some(ClockOffset {
                runner,
                argv: s.argv,
                clock: ClockRef(&clock),
                bound_s,
                timeout: s.timeout,
            })
        }
    };
    let multi = member_specs.is_some();

    let mut records = Vec::with_capacity(PROBE_NAMES.len());
    let mut clock_offset_s = None;
    records.push(record(
        DRIVER_HOST,
        match driver_host {
            None => not_configured("driver_host"),
            Some((argv, timeout)) => {
                DriverHost {
                    runner,
                    argv,
                    timeout,
                }
                .probe()
                .await
            }
        },
    ));
    records.push(record(
        CONSOLE_CHANNEL,
        match (console_channel, mgmt) {
            (None, _) => not_configured("console_channel"),
            (Some(_), None) => not_configured("mgmt"),
            (Some((binding_id, timeout)), Some(g)) => {
                ConsoleChannel {
                    client: g,
                    binding_id,
                    timeout,
                }
                .probe()
                .await
            }
        },
    ));
    // in a multi-node config the readiness, thermal and clock probes are per member (below), never top-level
    if !multi {
        records.push(record(
            AGENT_READINESS,
            match (agent_readiness, mgmt) {
                (None, _) => not_configured("agent_readiness"),
                (Some(_), None) => not_configured("mgmt"),
                (Some((require_data, timeout)), Some(g)) => {
                    AgentReadiness {
                        client: g,
                        require_data,
                        timeout,
                    }
                    .probe()
                    .await
                }
            },
        ));
    }
    records.push(record(
        TIKV_PD_MEMBERS,
        match tikv_pd {
            None => not_configured("tikv_pd"),
            Some(p) => p.probe().await,
        },
    ));
    records.push(record(
        DATA_DISK,
        match data_disk {
            None => not_configured("data_disk"),
            Some(p) => p.probe().await,
        },
    ));
    if !multi {
        records.push(record(
            THERMAL_GUARD,
            match thermal_guard {
                None => not_configured("thermal_guard"),
                Some(p) => p.probe().await,
            },
        ));
        records.push(record(
            CLOCK_OFFSET,
            match clock_offset {
                None => not_configured("clock_offset"),
                Some(p) => {
                    let (r, o) = p.measure().await;
                    clock_offset_s = o;
                    r
                }
            },
        ));
    }

    let mut member_names = Vec::new();
    let mut member_clock_offsets_s = Vec::new();
    for m in member_specs.unwrap_or_default() {
        let client = members.iter().find(|(n, _)| *n == m.name).map(|(_, g)| g);
        let readiness = match (m.has_mgmt, client) {
            (false, _) => not_configured("member.mgmt"),
            (true, None) => unreachable("no management client for this member"),
            (true, Some(g)) => {
                AgentReadiness {
                    client: g,
                    require_data: m.require_data,
                    timeout: m.timeout,
                }
                .probe()
                .await
            }
        };
        records.push(record(&member_probe(AGENT_READINESS, &m.name), readiness));
        let thermal = match m.thermal {
            None => not_configured("member.thermal_guard"),
            Some(s) => {
                ThermalGuard {
                    runner,
                    argv: s.argv,
                    timeout: s.timeout,
                }
                .probe()
                .await
            }
        };
        records.push(record(&member_probe(THERMAL_GUARD, &m.name), thermal));
        let clock_r = match m.clock {
            None => not_configured("member.clock_offset"),
            Some((s, bound_s)) => {
                let (r, o) = ClockOffset {
                    runner,
                    argv: s.argv,
                    clock: ClockRef(&clock),
                    bound_s,
                    timeout: s.timeout,
                }
                .measure()
                .await;
                if let Some(o) = o {
                    member_clock_offsets_s.push((m.name.clone(), o));
                }
                r
            }
        };
        records.push(record(&member_probe(CLOCK_OFFSET, &m.name), clock_r));
        member_names.push(m.name);
    }

    let mut not_applicable = Vec::new();
    if let Some(c) = cluster {
        let na = |n: &str| c.not_applicable.iter().any(|x| x == n);
        if !na(TIKV_PD_QUORUM) {
            let r = match c.tikv_pd {
                None => not_configured(&cluster_section(TIKV_PD_QUORUM)),
                Some((m, h, s, expected_pd, expected_tikv)) => {
                    TikvPdQuorum {
                        runner,
                        members_argv: m.argv,
                        health_argv: h.argv,
                        stores_argv: s.argv,
                        expected_pd,
                        expected_tikv,
                        timeout: m.timeout,
                    }
                    .probe()
                    .await
                }
            };
            records.push(record(TIKV_PD_QUORUM, r));
        }
        if !na(KMS_QUORUM) {
            let (spec, expected) = c.kms.map_or((None, 0), |(s, e)| (Some(s), e));
            let r = cluster_probe(KMS_QUORUM, runner, spec, move |o| {
                check_kms_quorum(&o.stdout, expected)
            })
            .await;
            records.push(record(KMS_QUORUM, r));
        }
        if !na(VERIFIER_FEED) {
            let (spec, max) = c.feed.map_or((None, 0.0), |(s, m)| (Some(s), m));
            let r = cluster_probe(VERIFIER_FEED, runner, spec, move |o| {
                check_feed_age(&o.stdout, max)
            })
            .await;
            records.push(record(VERIFIER_FEED, r));
        }
        if !na(HAPROXY_BACKENDS) {
            let (spec, want) = c.haproxy.map_or((None, Vec::new()), |(s, w)| (Some(s), w));
            let r = cluster_probe(HAPROXY_BACKENDS, runner, spec, move |o| {
                check_haproxy_backends(&o.stdout, &want)
            })
            .await;
            records.push(record(HAPROXY_BACKENDS, r));
        }
        if !na(SWITCH_LINKS) {
            let (spec, want) = c.switch.map_or((None, Vec::new()), |(s, w)| (Some(s), w));
            let r = cluster_probe(SWITCH_LINKS, runner, spec, move |o| {
                check_switch_links(&o.stdout, &want)
            })
            .await;
            records.push(record(SWITCH_LINKS, r));
        }
        not_applicable = c.not_applicable;
    }
    Ok(Report {
        records,
        clock_offset_s,
        members: member_names,
        member_clock_offsets_s,
        not_applicable,
    })
}

impl<R: CommandRunner> CommandRunner for &R {
    fn run(&self, argv: &[String]) -> impl Future<Output = Result<ScriptOutput, String>> + Send {
        (**self).run(argv)
    }
}

impl<G: MgmtGet> MgmtGet for &G {
    fn get(&self, path: &str) -> impl Future<Output = Result<Response, String>> + Send {
        (**self).get(path)
    }
}

/// Writes one line per record, the recorded extras, and the gate's verdict.
///
/// # Errors
/// A failed write.
pub fn print_report(r: &Report, out: &mut dyn Write) -> std::io::Result<()> {
    for rec in &r.records {
        match &rec.result {
            ProbeResult::Healthy {} => {
                write!(out, "{} healthy", rec.name)?;
                if rec.name == DATA_DISK {
                    write!(out, " (label {DATA_DISK_LIMITATION})")?;
                }
                writeln!(out)?;
            }
            ProbeResult::Unhealthy { reason } => writeln!(out, "{} unhealthy: {reason}", rec.name)?,
            ProbeResult::Unreachable { transport } => {
                writeln!(out, "{} unreachable: {transport}", rec.name)?;
            }
        }
    }
    if let Some(o) = r.clock_offset_s {
        writeln!(out, "clock-offset recorded: {o:.3} s")?;
    }
    for (m, o) in &r.member_clock_offsets_s {
        writeln!(out, "{} recorded: {o:.3} s", member_probe(CLOCK_OFFSET, m))?;
    }
    for n in &r.not_applicable {
        writeln!(out, "{n} not applicable (the config's not_applicable)")?;
    }
    if r.members.len() == 1 {
        writeln!(
            out,
            "topology: single member ({}): development only, never multi-card evidence",
            r.members[0]
        )?;
    }
    match gate(&r.records) {
        None => writeln!(out, "probes: all {} healthy", r.records.len()),
        Some(o) => {
            let bad = r
                .records
                .iter()
                .filter(|x| !matches!(x.result, ProbeResult::Healthy {}))
                .count();
            writeln!(out, "probes: {bad} not healthy; the run would be {o:?}")
        }
    }
}

/// The `probes run` usage text.
pub const USAGE: &str = "usage: nv-stx-scenarios probes run --config <file.toml>\n  \
    single card: [mgmt] (url, ca, 0600 token_file) and [driver_host], [console_channel], [agent_readiness], \
    [tikv_pd], [data_disk], [thermal_guard], [clock_offset]\n  \
    multi-node (WP-D4-02): one [[member]] per required card (name, require_data, [member.mgmt], \
    [member.thermal_guard], [member.clock_offset]) instead of [agent_readiness], [thermal_guard] and \
    [clock_offset], plus [tikv_pd_quorum], [kms_quorum], [verifier_feed], [haproxy_backends], [switch_links], \
    or not_applicable = [<those probes' names>]\n  \
    exit 0 every probe healthy, 1 any not (the run would be NoData), 2 usage or config error (nothing ran)";

/// `probes run --config <file>` (`args` after `probes`). The config is TOML; `[mgmt]` holds `url`, `ca` and
/// `token_file` (0600) for the two management probes, and each `[[member]]`'s `[member.mgmt]` the same for that
/// member. Exit 0 when every probe is healthy, 1 when any is not, 2 for a usage or config error (nothing ran).
pub fn cli(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(err, "{USAGE}");
        2
    };
    if args.first().map(String::as_str) != Some("run") {
        return usage(err);
    }
    let Some(path) = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1))
    else {
        return usage(err);
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "nv-stx-scenarios: {path}: {e}");
            return 2;
        }
    };
    let clients = mgmt_client(&text).and_then(|c| member_clients(&text).map(|m| (c, m)));
    let (client, members) = match clients {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "nv-stx-scenarios: {e}");
            return 2;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(err, "nv-stx-scenarios: runtime: {e}");
            return 2;
        }
    };
    let report = rt.block_on(run_cluster_config(
        &text,
        &LocalCommands,
        client.as_ref(),
        members.as_slice(),
        SystemClock,
    ));
    match report {
        Err(e) => {
            let _ = writeln!(err, "nv-stx-scenarios: {e}");
            2
        }
        Ok(r) => {
            if print_report(&r, out).is_err() {
                return 2;
            }
            if gate(&r.records).is_none() { 0 } else { 1 }
        }
    }
}

/// `scenario run --probes <file>` (WP-D3-01 task 5): the probes a `probes run` config names, as the run's
/// [`HostProbes`](crate::scenario::run::HostProbes). Each call is one [`run_cluster_config`] pass with
/// [`LocalCommands`], the config's `[mgmt]` client, each `[[member]]`'s client and the system clock, so a multi-node
/// config's member and cluster probes join the run's records. A probe the config does not configure is `Unreachable`,
/// and a config the pass cannot parse records one `Unreachable` probe (`probes-config`), so the run is NoData, never
/// Pass (SEAM-01 §3.20).
///
/// # Errors
/// The config is not TOML, or a `[mgmt]` or `[member.mgmt]` is malformed or names a token file that is not 0600:
/// nothing ran.
pub fn host_probes(text: String) -> Result<crate::scenario::run::HostProbes, String> {
    let client = mgmt_client(&text)?.map(Arc::new);
    let members = Arc::new(member_clients(&text)?);
    let text: Arc<str> = text.into();
    Ok(crate::scenario::run::HostProbes(Arc::new(move || {
        let text = Arc::clone(&text);
        let client = client.clone();
        let members = Arc::clone(&members);
        Box::pin(async move {
            match run_cluster_config(
                &text,
                &LocalCommands,
                client.as_deref(),
                members.as_slice(),
                SystemClock,
            )
            .await
            {
                Ok(r) => r.records,
                Err(e) => vec![record("probes-config", unreachable(e))],
            }
        })
    })))
}

/// A management client from a `[mgmt]`-shaped table. The token file must be 0600.
fn client_of(m: &Table, what: &str) -> Result<HttpsClient, String> {
    let [url, ca, token_file] = mgmt_fields(m, what)?;
    let in_what = |e: String| format!("{what}: {e}");
    let endpoint = Endpoint::parse(url).map_err(in_what)?;
    let token = read_secret_file(Path::new(token_file)).map_err(in_what)?;
    HttpsClient::from_ca_file(endpoint, Path::new(ca), token).map_err(in_what)
}

/// The `[mgmt]` client of a config, when it has one. The token file must be 0600.
fn mgmt_client(text: &str) -> Result<Option<HttpsClient>, String> {
    let top: Table = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
    let Some(m) = section(&top, "mgmt")? else {
        return Ok(None);
    };
    client_of(m, "[mgmt]").map(Some)
}

/// Each `[[member]]`'s `[member.mgmt]` client, by member name (a member without one has none). A malformed member is
/// left to [`run_cluster_config`], which refuses the config before anything runs.
fn member_clients(text: &str) -> Result<Vec<(String, HttpsClient)>, String> {
    let top: Table = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
    let Some(arr) = top.get("member").and_then(toml::Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for t in arr.iter().filter_map(toml::Value::as_table) {
        let name = t.get("name").and_then(toml::Value::as_str);
        let mgmt = t.get("mgmt").and_then(toml::Value::as_table);
        if let (Some(name), Some(m)) = (name, mgmt)
            && is_member_name(name)
        {
            let c = client_of(m, &format!("[[member]] {name} [member.mgmt]"))?;
            out.push((name.to_owned(), c));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Instant;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn out(status: i32, stdout: &str) -> ScriptOutput {
        ScriptOutput {
            status: Some(status),
            stdout: stdout.as_bytes().to_vec(),
            stderr: b"stderr tail".to_vec(),
        }
    }

    /// A runner answering from a script of canned results, recording what it was asked.
    #[derive(Default)]
    struct FakeRunner {
        answers: Mutex<Vec<Result<ScriptOutput, String>>>,
        asked: Mutex<Vec<Vec<String>>>,
        delay: Option<Duration>,
    }

    impl FakeRunner {
        fn with(a: Vec<Result<ScriptOutput, String>>) -> Self {
            FakeRunner {
                answers: Mutex::new(a.into_iter().rev().collect()),
                ..Default::default()
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(
            &self,
            argv: &[String],
        ) -> impl Future<Output = Result<ScriptOutput, String>> + Send {
            self.asked.lock().unwrap().push(argv.to_vec());
            let a = self
                .answers
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(|| Err("no answer".into()));
            let delay = self.delay;
            async move {
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                a
            }
        }
    }

    struct FakeGet(Result<Response, String>, Mutex<Vec<String>>);

    impl FakeGet {
        fn ok(status: u16, body: &str) -> Self {
            FakeGet(
                Ok(Response {
                    status,
                    body: body.as_bytes().to_vec(),
                }),
                Mutex::new(Vec::new()),
            )
        }
    }

    impl MgmtGet for FakeGet {
        fn get(&self, path: &str) -> impl Future<Output = Result<Response, String>> + Send {
            self.1.lock().unwrap().push(path.to_owned());
            let r = self.0.clone();
            async move { r }
        }
    }

    struct FixedClock(Mutex<f64>);

    impl Clock for FixedClock {
        fn epoch_s(&self) -> f64 {
            let mut t = self.0.lock().unwrap();
            *t += 0.1;
            *t
        }
    }

    fn argv(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    const T: Duration = Duration::from_secs(5);

    fn is_healthy(r: &ProbeResult) -> bool {
        matches!(r, ProbeResult::Healthy {})
    }
    fn is_unhealthy(r: &ProbeResult) -> bool {
        matches!(r, ProbeResult::Unhealthy { .. })
    }
    fn is_unreachable(r: &ProbeResult) -> bool {
        matches!(r, ProbeResult::Unreachable { .. })
    }

    #[test]
    fn driver_host_healthy_unhealthy_and_unreachable() {
        let rt = rt();
        let p = |a| DriverHost {
            runner: FakeRunner::with(vec![a]),
            argv: argv(&["ssh", "-O", "check", "fsp01"]),
            timeout: T,
        };
        assert!(is_healthy(&rt.block_on(p(Ok(out(0, ""))).probe())));
        assert!(is_unhealthy(&rt.block_on(p(Ok(out(1, ""))).probe())));
        assert!(is_unreachable(&rt.block_on(p(Ok(out(255, ""))).probe())));
        assert!(is_unreachable(
            &rt.block_on(p(Err("spawn: no ssh".into())).probe())
        ));
        let killed = ScriptOutput {
            status: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        assert!(is_unreachable(&rt.block_on(p(Ok(killed)).probe())));
    }

    const ACTIVE: &str = r#"{"state":"active","channel":"connected","binding_id":"cb_x"}"#;

    #[test]
    fn console_channel_healthy_only_active_and_connected() {
        let rt = rt();
        let p = |g: FakeGet| ConsoleChannel {
            client: g,
            binding_id: "cb_0123abc".into(),
            timeout: T,
        };
        let ok = p(FakeGet::ok(200, ACTIVE));
        assert!(is_healthy(&rt.block_on(ok.probe())));
        assert_eq!(
            ok.client.1.lock().unwrap().as_slice(),
            ["/v1/system/console-bindings/cb_0123abc"]
        );
        for (s, b) in [
            (200, r#"{"state":"active","channel":"disconnected"}"#),
            (200, r#"{"state":"pending","channel":"disabled"}"#),
            (200, "not json"),
            (401, "{}"),
            (404, "{}"),
        ] {
            assert!(
                is_unhealthy(&rt.block_on(p(FakeGet::ok(s, b)).probe())),
                "{s} {b}"
            );
        }
        let down = p(FakeGet(
            Err("connect: refused".into()),
            Mutex::new(Vec::new()),
        ));
        assert!(is_unreachable(&rt.block_on(down.probe())));
        // a binding id that would leave its path segment is never sent
        let bad = ConsoleChannel {
            client: FakeGet::ok(200, ACTIVE),
            binding_id: "../readiness".into(),
            timeout: T,
        };
        assert!(is_unhealthy(&rt.block_on(bad.probe())));
        assert!(bad.client.1.lock().unwrap().is_empty());
    }

    const READY: &str = r#"{"management":{"ready":true,"listeners":[]},"data":{"ready":false,"state":"unconfigured","reasons":[]}}"#;

    #[test]
    fn agent_readiness_needs_an_authenticated_200() {
        let rt = rt();
        let p = |g: FakeGet, require_data| AgentReadiness {
            client: g,
            require_data,
            timeout: T,
        };
        let ok = p(FakeGet::ok(200, READY), false);
        assert!(is_healthy(&rt.block_on(ok.probe())));
        assert_eq!(ok.client.1.lock().unwrap().as_slice(), ["/v1/readiness"]);
        assert!(is_unhealthy(
            &rt.block_on(p(FakeGet::ok(200, READY), true).probe())
        ));
        let all = READY.replace(r#""ready":false"#, r#""ready":true"#);
        assert!(is_healthy(
            &rt.block_on(p(FakeGet::ok(200, &all), true).probe())
        ));
        let mgmt_down = READY.replace(
            r#""management":{"ready":true"#,
            r#""management":{"ready":false"#,
        );
        assert!(is_unhealthy(
            &rt.block_on(p(FakeGet::ok(200, &mgmt_down), false).probe())
        ));
        // the session refused: the agent answered, so unhealthy, never a pass on a TCP connect
        assert!(is_unhealthy(
            &rt.block_on(p(FakeGet::ok(401, "{}"), false).probe())
        ));
        assert!(is_unhealthy(
            &rt.block_on(p(FakeGet::ok(200, "{}"), false).probe())
        ));
        let down = p(
            FakeGet(Err("TLS: unknown issuer".into()), Mutex::new(Vec::new())),
            false,
        );
        assert!(is_unreachable(&rt.block_on(down.probe())));
    }

    const MEMBERS: &str = r#"{"header":{},"members":[{"name":"pd","member_id":42}],"leader":{"name":"pd","member_id":42}}"#;
    const STORES: &str = r#"{"count":1,"stores":[{"store":{"id":1,"state_name":"Up"}},{"store":{"id":2,"state_name":"Tombstone"}}]}"#;

    #[test]
    fn tikv_pd_members_needs_a_leader_and_up_stores() {
        let rt = rt();
        let p = |a: Vec<Result<ScriptOutput, String>>, min| TikvPdMembers {
            runner: FakeRunner::with(a),
            members_argv: argv(&["ssh", "bf3", "curl", "members"]),
            stores_argv: argv(&["ssh", "bf3", "curl", "stores"]),
            min_members: min,
            timeout: T,
        };
        let ok = p(vec![Ok(out(0, MEMBERS)), Ok(out(0, STORES))], 1);
        assert!(is_healthy(&rt.block_on(ok.probe())));
        assert_eq!(ok.runner.asked.lock().unwrap().len(), 2);
        assert!(is_unhealthy(&rt.block_on(
            p(vec![Ok(out(0, MEMBERS)), Ok(out(0, STORES))], 3).probe()
        )));
        let no_leader = MEMBERS.replace(r#","leader":{"name":"pd","member_id":42}"#, "");
        assert!(is_unhealthy(
            &rt.block_on(p(vec![Ok(out(0, &no_leader))], 1).probe())
        ));
        let foreign = MEMBERS.replace(r#""member_id":42}}"#, r#""member_id":7}}"#);
        assert!(is_unhealthy(
            &rt.block_on(p(vec![Ok(out(0, &foreign))], 1).probe())
        ));
        let down = STORES.replace(r#""state_name":"Up""#, r#""state_name":"Disconnected""#);
        assert!(is_unhealthy(&rt.block_on(
            p(vec![Ok(out(0, MEMBERS)), Ok(out(0, &down))], 1).probe()
        )));
        assert!(is_unhealthy(&rt.block_on(
            p(vec![Ok(out(0, MEMBERS)), Ok(out(0, r#"{"stores":[]}"#))], 1).probe()
        )));
        assert!(is_unreachable(
            &rt.block_on(p(vec![Ok(out(255, ""))], 1).probe())
        ));
        assert!(is_unreachable(&rt.block_on(
            p(vec![Ok(out(0, MEMBERS)), Err("gone".into())], 1).probe()
        )));
        assert!(is_unhealthy(
            &rt.block_on(p(vec![Ok(out(7, ""))], 1).probe())
        ));
    }

    #[test]
    fn data_disk_needs_xfs_at_the_mount() {
        let rt = rt();
        let p = |a| DataDisk {
            runner: FakeRunner::with(vec![a]),
            argv: argv(&[
                "ssh",
                "bf3",
                "findmnt",
                "-n",
                "-o",
                "SOURCE,FSTYPE,TARGET",
                DATA_DISK_MOUNT,
            ]),
            mount: DATA_DISK_MOUNT.into(),
            timeout: T,
        };
        let line = "/dev/nvme1n1 xfs /mnt/kingston1tb\n";
        assert!(is_healthy(&rt.block_on(p(Ok(out(0, line))).probe())));
        assert!(is_unhealthy(&rt.block_on(
            p(Ok(out(0, "/dev/nvme1n1 ext4 /mnt/kingston1tb\n"))).probe()
        )));
        assert!(is_unhealthy(
            &rt.block_on(p(Ok(out(0, "/dev/sda1 xfs /mnt/other\n"))).probe())
        ));
        assert!(is_unhealthy(&rt.block_on(p(Ok(out(1, ""))).probe())));
        assert!(is_unreachable(&rt.block_on(p(Ok(out(255, ""))).probe())));
        assert!(is_unreachable(
            &rt.block_on(p(Err("no ssh".into())).probe())
        ));
    }

    #[test]
    fn thermal_guard_needs_every_card_guard_probe_healthy() {
        let rt = rt();
        let p = |a| ThermalGuard {
            runner: FakeRunner::with(vec![a]),
            argv: argv(&["ssh", "bf3", "./card-guard", "probe", "--def", "def.json"]),
            timeout: T,
        };
        let good = r#"[{"name":"boot-nvme-present","result":{"status":"Healthy"}},{"name":"throttle","result":{"status":"Healthy"}}]"#;
        assert!(is_healthy(&rt.block_on(p(Ok(out(0, good))).probe())));
        let bad =
            r#"[{"name":"throttle","result":{"status":"Unhealthy","reason":"mlx5 temp_warn"}}]"#;
        match rt.block_on(p(Ok(out(0, bad))).probe()) {
            ProbeResult::Unhealthy { reason } => assert!(reason.contains("throttle"), "{reason}"),
            r => panic!("{r:?}"),
        }
        assert!(is_unhealthy(&rt.block_on(p(Ok(out(0, "[]"))).probe())));
        assert!(is_unhealthy(&rt.block_on(p(Ok(out(0, "garbage"))).probe())));
        assert!(is_unhealthy(&rt.block_on(p(Ok(out(1, ""))).probe())));
        assert!(is_unreachable(
            &rt.block_on(p(Err("no ssh".into())).probe())
        ));
    }

    #[test]
    fn clock_offset_is_bounded_and_recorded() {
        let rt = rt();
        // the fixed clock reads 1000.1 then 1000.2: the midpoint is 1000.15
        let p = |a| ClockOffset {
            runner: FakeRunner::with(vec![a]),
            argv: argv(&["ssh", "bf3", "date", "+%s.%N"]),
            clock: FixedClock(Mutex::new(1000.0)),
            bound_s: CLOCK_BOUND_S,
            timeout: T,
        };
        let (r, o) = rt.block_on(p(Ok(out(0, "1001.150000000\n"))).measure());
        assert!(is_healthy(&r));
        assert!((o.unwrap() - 1.0).abs() < 1e-6);
        let (r, o) = rt.block_on(p(Ok(out(0, "900.0\n"))).measure());
        assert!(is_unhealthy(&r));
        assert!((o.unwrap() + 100.15).abs() < 1e-6);
        assert!(is_unhealthy(
            &rt.block_on(p(Ok(out(0, "Mon Nov  9\n"))).probe())
        ));
        assert!(is_unreachable(
            &rt.block_on(p(Err("no ssh".into())).probe())
        ));
    }

    // XO-raised HIGH on #1567: the midpoint hid an offset as large as the round trip. A 4 s round trip with the card
    // 3.5 s off t0 read Healthy (midpoint offset 1.5 s); it is NoData now, and an offset outside the bound at
    // either end is Unhealthy even when the midpoint is inside it.
    #[test]
    fn a_long_round_trip_never_hides_a_clock_offset() {
        let (r, o) = check_clock(b"1003.5\n", 1000.0, 1004.0, CLOCK_BOUND_S);
        assert!(!is_healthy(&r) && is_unreachable(&r), "{r:?}");
        assert!((o.unwrap() - 1.5).abs() < 1e-9);
        let (r, _) = check_clock(b"1005.5\n", 1000.0, 1004.0, CLOCK_BOUND_S);
        assert!(!is_healthy(&r), "{r:?}");
        // a 1.5 s round trip, card 2.4 s past t0: the midpoint offset is 1.65 s, but t0's is over the bound
        let (r, _) = check_clock(b"1002.4\n", 1000.0, 1001.5, CLOCK_BOUND_S);
        assert!(is_unhealthy(&r), "{r:?}");
        // within the bound at both ends
        let (r, _) = check_clock(b"1001.0\n", 1000.0, 1001.5, CLOCK_BOUND_S);
        assert!(is_healthy(&r), "{r:?}");
    }

    // Per SEAM-01 §3.20 an unreachable source is NoData, never Pass: the gate refuses any record that is not healthy.
    #[test]
    fn an_unreachable_source_makes_the_run_no_data() {
        let rt = rt();
        let down = AgentReadiness {
            client: FakeGet(Err("connect: refused".into()), Mutex::new(Vec::new())),
            require_data: false,
            timeout: T,
        };
        let up = DriverHost {
            runner: FakeRunner::with(vec![Ok(out(0, ""))]),
            argv: argv(&["true"]),
            timeout: T,
        };
        let recs = vec![
            record(up.name(), rt.block_on(up.probe())),
            record(down.name(), rt.block_on(down.probe())),
        ];
        assert!(is_unreachable(&recs[1].result));
        assert_eq!(gate(&recs), Some(Outcome::NoData));
        assert_eq!(gate(&recs[..1]), None);
        assert_eq!(gate(&[]), Some(Outcome::NoData));
    }

    #[test]
    fn the_timeout_is_honoured() {
        let rt = rt();
        let slow = DriverHost {
            runner: FakeRunner {
                answers: Mutex::new(vec![Ok(out(0, ""))]),
                delay: Some(Duration::from_secs(30)),
                ..Default::default()
            },
            argv: argv(&["slow"]),
            timeout: Duration::from_millis(50),
        };
        let t = Instant::now();
        match rt.block_on(slow.probe()) {
            ProbeResult::Unreachable { transport } => {
                assert!(transport.contains("timeout after 50 ms"))
            }
            r => panic!("{r:?}"),
        }
        assert!(t.elapsed() < Duration::from_secs(5));
        // the same for the clock probe, which measures around its command
        let slow_clock = ClockOffset {
            runner: FakeRunner {
                answers: Mutex::new(vec![Ok(out(0, "1.0"))]),
                delay: Some(Duration::from_secs(30)),
                ..Default::default()
            },
            argv: argv(&["date"]),
            clock: FixedClock(Mutex::new(0.0)),
            bound_s: CLOCK_BOUND_S,
            timeout: Duration::from_millis(50),
        };
        assert!(is_unreachable(&rt.block_on(slow_clock.probe())));
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn local_commands_run_and_a_timed_out_command_is_killed() {
        let rt = rt();
        let p = |a: &[&str], ms| DriverHost {
            runner: LocalCommands,
            argv: argv(a),
            timeout: Duration::from_millis(ms),
        };
        assert!(is_healthy(&rt.block_on(p(&["true"], 5000).probe())));
        assert!(is_unhealthy(&rt.block_on(p(&["false"], 5000).probe())));
        assert!(is_unreachable(
            &rt.block_on(p(&["/nonexistent/nv-stx-probe"], 5000).probe())
        ));
        let t = Instant::now();
        assert!(is_unreachable(
            &rt.block_on(p(&["sleep", "30"], 100).probe())
        ));
        assert!(t.elapsed() < Duration::from_secs(5));
        let o = rt
            .block_on(LocalCommands.run(&argv(&["sh", "-c", "printf out; printf err >&2; exit 3"])))
            .unwrap();
        assert_eq!(
            (o.status, o.stdout.as_slice(), o.stderr.as_slice()),
            (Some(3), &b"out"[..], &b"err"[..])
        );
    }

    #[test]
    fn a_config_runs_every_probe_and_an_unconfigured_one_is_unreachable() {
        let rt = rt();
        let runner = FakeRunner::with(vec![
            Ok(out(0, "")),
            Ok(out(0, "/dev/nvme1n1 xfs /mnt/kingston1tb")),
        ]);
        let g = FakeGet::ok(200, READY);
        let cfg = r#"
            timeout_ms = 2000
            [driver_host]
            argv = ["ssh", "-O", "check", "fsp01"]
            [agent_readiness]
            [data_disk]
            argv = ["ssh", "bf3", "findmnt", "-n", "-o", "SOURCE,FSTYPE,TARGET", "/mnt/kingston1tb"]
        "#;
        let r = rt
            .block_on(run_config(
                cfg,
                &runner,
                Some(&g),
                FixedClock(Mutex::new(0.0)),
            ))
            .unwrap();
        let names: Vec<&str> = r.records.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, PROBE_NAMES);
        let ok: Vec<bool> = r.records.iter().map(|x| is_healthy(&x.result)).collect();
        assert_eq!(ok, [true, false, true, false, true, false, false]);
        for i in [1, 3, 5, 6] {
            assert!(is_unreachable(&r.records[i].result), "{:?}", r.records[i]);
        }
        assert_eq!(gate(&r.records), Some(Outcome::NoData));
        let mut buf = Vec::new();
        print_report(&r, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(
            text.contains("data-disk healthy (label data-disk-nvme-of-host-exported)"),
            "{text}"
        );
        assert!(
            text.contains("console-channel unreachable: not configured"),
            "{text}"
        );
        // without [mgmt] the management probes are not configured, never healthy
        let r = rt
            .block_on(run_config(
                "[agent_readiness]\n",
                &FakeRunner::default(),
                None::<&FakeGet>,
                FixedClock(Mutex::new(0.0)),
            ))
            .unwrap();
        assert!(is_unreachable(&r.records[2].result));
    }

    #[test]
    fn a_bad_config_runs_nothing() {
        let rt = rt();
        for bad in [
            "nonsense = 1\n",
            "[driver_host]\nargv = \"ssh fsp01\"\n",
            "[driver_host]\nargv = []\n",
            "[driver_host]\nargv = [\"true\"]\ntimeout_ms = 0\n",
            "[console_channel]\nbinding_id = \"../x\"\n",
            "[tikv_pd]\nmembers_argv = [\"a\"]\n",
            "[data_disk]\nargv = [\"a\"]\nmount = \"relative\"\n",
            "[clock_offset]\nargv = [\"a\"]\nbound_s = -1\n",
            "[data_disk]\nargv = [\"a\"]\ntypo = 1\n",
            // a valid first probe never runs ahead of a later section's error
            "[driver_host]\nargv = [\"true\"]\n[tikv_pd]\nmembers_argv = [\"a\"]\n",
            "[driver_host]\nargv = [\"true\"]\n[clock_offset]\nargv = [\"a\"]\nbound_s = -1\n",
            "[driver_host]\nargv = [\"true\"]\n[thermal_guard]\nargv = []\n",
        ] {
            let runner = FakeRunner::default();
            let r = rt.block_on(run_config(
                bad,
                &runner,
                None::<&FakeGet>,
                FixedClock(Mutex::new(0.0)),
            ));
            assert!(r.is_err(), "{bad} accepted");
            assert!(
                runner.asked.lock().unwrap().is_empty(),
                "{bad} ran a command"
            );
        }
    }

    #[test]
    fn the_cli_exits_non_zero_unless_every_probe_is_healthy() {
        let d = std::env::temp_dir().join(format!("nvstx-scn-probes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg = d.join("probes.toml");
        std::fs::write(&cfg, "[driver_host]\nargv = [\"true\"]\n").unwrap();
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let args = argv(&["run", "--config", cfg.to_str().unwrap()]);
        assert_eq!(cli(&args, &mut o, &mut e), 1);
        let text = String::from_utf8(o).unwrap();
        assert!(text.contains("driver-host healthy"), "{text}");
        assert!(
            text.contains("probes: 6 not healthy; the run would be NoData"),
            "{text}"
        );
        let (mut o, mut e) = (Vec::new(), Vec::new());
        assert_eq!(cli(&argv(&["run"]), &mut o, &mut e), 2);
        std::fs::write(&cfg, "[mgmt]\nurl = \"https://127.0.0.1:1\"\nca = \"/nonexistent\"\ntoken_file = \"/nonexistent\"\n").unwrap();
        assert_eq!(cli(&args, &mut o, &mut e), 2);
    }

    // ---- multi-node probes (WP-D4-02 task 2)

    fn names(r: &Report) -> Vec<&str> {
        r.records.iter().map(|x| x.name.as_str()).collect()
    }

    #[test]
    fn quorum_needs_a_strict_majority_of_the_configured_count() {
        assert!(has_quorum(1, 1) && has_quorum(2, 3) && has_quorum(3, 5));
        assert!(!has_quorum(1, 2) && !has_quorum(1, 3) && !has_quorum(2, 4) && !has_quorum(0, 0));
        let h = |up: usize, down: usize| {
            let mut v = vec![r#"{"name":"pd","health":true}"#; up];
            v.extend(vec![r#"{"name":"pd","health":false}"#; down]);
            format!("[{}]", v.join(","))
        };
        assert!(is_healthy(&check_pd_health(h(1, 0).as_bytes(), 1)));
        assert!(is_healthy(&check_pd_health(h(2, 1).as_bytes(), 3)));
        assert!(is_unhealthy(&check_pd_health(h(1, 2).as_bytes(), 3)));
        // the configured count is the oracle: a source missing members, or reporting extra ones, is not healthy
        assert!(is_unhealthy(&check_pd_health(h(1, 0).as_bytes(), 3)));
        assert!(is_unhealthy(&check_pd_health(h(4, 0).as_bytes(), 3)));
        assert!(is_unhealthy(&check_pd_health(b"{}", 1)));
        assert!(is_unhealthy(&check_pd_health(b"garbage", 1)));
    }

    #[test]
    fn tikv_quorum_counts_up_stores_against_the_configured_count() {
        let s = |states: &[&str]| {
            let v: Vec<String> = states
                .iter()
                .map(|x| format!(r#"{{"store":{{"id":1,"state_name":"{x}"}}}}"#))
                .collect();
            format!(r#"{{"stores":[{}]}}"#, v.join(","))
        };
        assert!(is_healthy(&check_tikv_quorum(s(&["Up"]).as_bytes(), 1)));
        assert!(is_healthy(&check_tikv_quorum(
            s(&["Up", "Up", "Disconnected", "Tombstone"]).as_bytes(),
            3
        )));
        assert!(is_unhealthy(&check_tikv_quorum(
            s(&["Up", "Down", "Down"]).as_bytes(),
            3
        )));
        assert!(is_unhealthy(&check_tikv_quorum(s(&[]).as_bytes(), 1)));
        assert!(is_unhealthy(&check_tikv_quorum(
            s(&["Up", "Up"]).as_bytes(),
            1
        )));
        assert!(is_unhealthy(&check_tikv_quorum(b"{}", 1)));
    }

    #[test]
    fn kms_quorum_needs_a_leader_and_a_majority() {
        assert!(is_healthy(&check_kms_quorum(
            br#"{"up":1,"leader":"kms-a"}"#,
            1
        )));
        assert!(is_healthy(&check_kms_quorum(
            br#"{"up":2,"leader":"kms-a"}"#,
            3
        )));
        for (bad, n) in [
            (&br#"{"up":1,"leader":"kms-a"}"#[..], 3),
            (br#"{"up":3,"leader":null}"#, 3),
            (br#"{"up":3,"leader":""}"#, 3),
            (br#"{"up":3}"#, 3),
            (br#"{"up":4,"leader":"kms-a"}"#, 3),
            (br#"{"leader":"kms-a"}"#, 1),
            (br#"{"up":-1,"leader":"kms-a"}"#, 1),
            (b"quorum ok", 1),
        ] {
            assert!(
                is_unhealthy(&check_kms_quorum(bad, n)),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_verifier_feed_age_is_bounded() {
        assert!(is_healthy(&check_feed_age(b"12.5\n", 30.0)));
        assert!(is_healthy(&check_feed_age(b"0", 30.0)));
        for bad in [&b"45"[..], b"-1", b"abc", b"", b"NaN", b"inf"] {
            assert!(
                is_unhealthy(&check_feed_age(bad, 30.0)),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    const STAT: &str = "# pxname,svname,qcur,qmax,scur,smax,slim,stot,bin,bout,dreq,dresp,ereq,econ,eresp,wretr,wredis,status,weight\n\
        s3_front,FRONTEND,,,0,1,2000,1,0,0,0,0,0,,,,,OPEN,\n\
        s3_back,s1,0,0,0,1,,1,0,0,,0,,0,0,0,0,UP,1\n\
        s3_back,BACKEND,0,0,0,1,200,1,0,0,0,0,,0,0,0,0,UP,1\n\
        mgmt_back,s1,0,0,0,1,,1,0,0,,0,,0,0,0,0,DOWN,1\n\
        mgmt_back,BACKEND,0,0,0,1,200,1,0,0,0,0,,0,0,0,0,DOWN,0\n";

    #[test]
    fn haproxy_backends_must_all_be_up() {
        let w = |v: &[&str]| argv(v);
        assert!(is_healthy(&check_haproxy_backends(
            STAT.as_bytes(),
            &w(&["s3_back"])
        )));
        match check_haproxy_backends(STAT.as_bytes(), &w(&["s3_back", "mgmt_back"])) {
            ProbeResult::Unhealthy { reason } => {
                assert!(reason.contains("mgmt_back DOWN"), "{reason}")
            }
            r => panic!("{r:?}"),
        }
        match check_haproxy_backends(STAT.as_bytes(), &w(&["nope"])) {
            ProbeResult::Unhealthy { reason } => {
                assert!(reason.contains("nope missing"), "{reason}")
            }
            r => panic!("{r:?}"),
        }
        // a front end's row never stands in for a backend row
        assert!(is_unhealthy(&check_haproxy_backends(
            STAT.as_bytes(),
            &w(&["s3_front"])
        )));
        let no_header = STAT.split_once('\n').unwrap().1;
        assert!(is_unhealthy(&check_haproxy_backends(
            no_header.as_bytes(),
            &w(&["s3_back"])
        )));
        assert!(is_unhealthy(&check_haproxy_backends(
            b"# pxname,svname\ns3_back,BACKEND\n",
            &w(&["s3_back"])
        )));
    }

    const LINKS: &str = "lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>\n\
        swp1             UP             aa:bb:cc:dd:ee:01 <BROADCAST,MULTICAST,UP,LOWER_UP>\n\
        swp2             DOWN           aa:bb:cc:dd:ee:02 <BROADCAST,MULTICAST>\n\
        vlan10@bridge    UP             aa:bb:cc:dd:ee:03 <BROADCAST,MULTICAST,UP,LOWER_UP>\n";

    #[test]
    fn switch_links_must_all_be_up() {
        let w = |v: &[&str]| argv(v);
        assert!(is_healthy(&check_switch_links(
            LINKS.as_bytes(),
            &w(&["swp1", "vlan10"])
        )));
        match check_switch_links(LINKS.as_bytes(), &w(&["swp1", "swp2", "swp9", "lo"])) {
            ProbeResult::Unhealthy { reason } => {
                assert!(
                    reason.contains("swp2 DOWN")
                        && reason.contains("swp9 missing")
                        && reason.contains("lo UNKNOWN"),
                    "{reason}"
                )
            }
            r => panic!("{r:?}"),
        }
        assert!(is_unhealthy(&check_switch_links(b"", &w(&["swp1"]))));
    }

    #[test]
    fn a_cluster_command_probe_keeps_the_exit_rule() {
        let rt = rt();
        let p = |a| CommandCheck {
            name: KMS_QUORUM,
            runner: FakeRunner::with(vec![a]),
            argv: argv(&["kms-status"]),
            check: |o: &ScriptOutput| check_kms_quorum(&o.stdout, 1),
            timeout: T,
        };
        assert!(is_healthy(
            &rt.block_on(p(Ok(out(0, r#"{"up":1,"leader":"k"}"#))).probe())
        ));
        assert!(is_unhealthy(&rt.block_on(p(Ok(out(1, ""))).probe())));
        assert!(is_unreachable(&rt.block_on(p(Ok(out(255, ""))).probe())));
        assert!(is_unreachable(
            &rt.block_on(p(Err("no ssh".into())).probe())
        ));
    }

    const MEMBERS2: &str = r#"{"members":[{"name":"pd-a","member_id":1},{"name":"pd-b","member_id":2}],"leader":{"name":"pd-a","member_id":1}}"#;
    const HEALTH2: &str = r#"[{"name":"pd-a","health":true},{"name":"pd-b","health":true}]"#;
    const STORES2: &str =
        r#"{"stores":[{"store":{"id":1,"state_name":"Up"}},{"store":{"id":2,"state_name":"Up"}}]}"#;

    #[test]
    fn tikv_pd_quorum_checks_members_health_and_stores() {
        let rt = rt();
        let p = |a: Vec<Result<ScriptOutput, String>>| TikvPdQuorum {
            runner: FakeRunner::with(a),
            members_argv: argv(&["m"]),
            health_argv: argv(&["h"]),
            stores_argv: argv(&["s"]),
            expected_pd: 2,
            expected_tikv: 2,
            timeout: T,
        };
        let ok = p(vec![
            Ok(out(0, MEMBERS2)),
            Ok(out(0, HEALTH2)),
            Ok(out(0, STORES2)),
        ]);
        assert!(is_healthy(&rt.block_on(ok.probe())));
        assert_eq!(
            ok.runner.asked.lock().unwrap().as_slice(),
            [argv(&["m"]), argv(&["h"]), argv(&["s"])]
        );
        // one configured PD member missing from PD's list
        assert!(is_unhealthy(
            &rt.block_on(p(vec![Ok(out(0, MEMBERS))]).probe())
        ));
        let half = HEALTH2.replacen("true", "false", 1);
        assert!(is_unhealthy(&rt.block_on(
            p(vec![Ok(out(0, MEMBERS2)), Ok(out(0, &half))]).probe()
        )));
        let one_down = STORES2.replacen(r#""Up""#, r#""Down""#, 1);
        assert!(is_unhealthy(
            &rt.block_on(
                p(vec![
                    Ok(out(0, MEMBERS2)),
                    Ok(out(0, HEALTH2)),
                    Ok(out(0, &one_down))
                ])
                .probe()
            )
        ));
        assert!(is_unreachable(&rt.block_on(
            p(vec![Ok(out(0, MEMBERS2)), Err("gone".into())]).probe()
        )));
    }

    const GUARD_OK: &str = r#"[{"name":"throttle","result":{"status":"Healthy"}}]"#;

    /// A two-member config with every probe configured; `skip` names member subsections to leave out, as
    /// `<member>.<section>`.
    fn two_member_cfg(skip: &[&str]) -> String {
        let mut c = String::from(
            "[mgmt]\nurl = \"https://x\"\nca = \"c\"\ntoken_file = \"t\"\n\
             [driver_host]\nargv = [\"dh\"]\n\
             [console_channel]\nbinding_id = \"cb_1\"\n\
             [tikv_pd]\nmembers_argv = [\"pm\"]\nstores_argv = [\"ps\"]\n\
             [data_disk]\nargv = [\"dd\"]\n",
        );
        for m in ["card-a", "card-b"] {
            c.push_str(&format!("[[member]]\nname = \"{m}\"\n"));
            if !skip.contains(&format!("{m}.mgmt").as_str()) {
                c.push_str("[member.mgmt]\nurl = \"https://x\"\nca = \"c\"\ntoken_file = \"t\"\n");
            }
            if !skip.contains(&format!("{m}.thermal_guard").as_str()) {
                c.push_str(&format!("[member.thermal_guard]\nargv = [\"tg-{m}\"]\n"));
            }
            if !skip.contains(&format!("{m}.clock_offset").as_str()) {
                c.push_str(&format!("[member.clock_offset]\nargv = [\"date-{m}\"]\n"));
            }
        }
        c.push_str(
            "[tikv_pd_quorum]\nmembers_argv = [\"qm\"]\nhealth_argv = [\"qh\"]\nstores_argv = [\"qs\"]\n\
             [kms_quorum]\nargv = [\"kms\"]\n\
             [verifier_feed]\nargv = [\"feed\"]\nmax_age_s = 30\n\
             [haproxy_backends]\nargv = [\"hap\"]\nbackends = [\"s3_back\"]\n\
             [switch_links]\nargv = [\"ip\"]\nports = [\"swp1\", \"vlan10\"]\n",
        );
        c
    }

    /// Every command of [`two_member_cfg`] answering healthy, in run order, for the members `cards`.
    fn healthy_answers(cards: &[&str]) -> Vec<Result<ScriptOutput, String>> {
        let mut a = vec![
            Ok(out(0, "")),
            Ok(out(0, MEMBERS2)),
            Ok(out(0, STORES2)),
            Ok(out(0, "/dev/nvme1n1 xfs /mnt/kingston1tb")),
        ];
        // the fixed clock advances 0.1 per reading: card i's two readings are 1000.1 + 0.2 i and 1000.2 + 0.2 i
        for (i, _) in cards.iter().enumerate() {
            a.push(Ok(out(0, GUARD_OK)));
            a.push(Ok(out(0, &format!("{:.2}", 1000.15 + 0.2 * i as f64))));
        }
        a.extend([
            Ok(out(0, MEMBERS2)),
            Ok(out(0, HEALTH2)),
            Ok(out(0, STORES2)),
            Ok(out(0, r#"{"up":2,"leader":"kms-a"}"#)),
            Ok(out(0, "3.0")),
            Ok(out(0, STAT)),
            Ok(out(0, LINKS)),
        ]);
        a
    }

    fn member_gets(cards: &[&str]) -> Vec<(String, FakeGet)> {
        cards
            .iter()
            .map(|c| ((*c).to_owned(), FakeGet::ok(200, READY)))
            .collect()
    }

    fn run_multi(
        cfg: &str,
        runner: &FakeRunner,
        members: &[(String, FakeGet)],
    ) -> Result<Report, String> {
        let console = FakeGet::ok(200, ACTIVE);
        rt().block_on(run_cluster_config(
            cfg,
            runner,
            Some(&console),
            members,
            FixedClock(Mutex::new(1000.0)),
        ))
    }

    #[test]
    fn a_multi_node_config_records_member_and_cluster_probes() {
        let cards = ["card-a", "card-b"];
        let runner = FakeRunner::with(healthy_answers(&cards));
        let members = member_gets(&cards);
        let r = run_multi(&two_member_cfg(&[]), &runner, &members).unwrap();
        assert_eq!(
            names(&r),
            [
                "driver-host",
                "console-channel",
                "tikv-pd-members",
                "data-disk",
                "agent-readiness@card-a",
                "thermal-guard@card-a",
                "clock-offset@card-a",
                "agent-readiness@card-b",
                "thermal-guard@card-b",
                "clock-offset@card-b",
                "tikv-pd-quorum",
                "kms-quorum",
                "verifier-feed",
                "haproxy-backends",
                "switch-links",
            ]
        );
        assert!(
            r.records.iter().all(|x| is_healthy(&x.result)),
            "{:?}",
            r.records
        );
        assert_eq!(gate(&r.records), None);
        assert_eq!(r.members, cards);
        assert_eq!(r.clock_offset_s, None);
        assert_eq!(r.member_clock_offsets_s.len(), 2);
        // each member's readiness went to its own client, authenticated, once
        for (_, g) in &members {
            assert_eq!(g.1.lock().unwrap().as_slice(), ["/v1/readiness"]);
        }
        let asked = runner.asked.lock().unwrap();
        assert!(asked.contains(&argv(&["tg-card-b"])) && asked.contains(&argv(&["ip"])));
        let mut buf = Vec::new();
        print_report(&r, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("clock-offset@card-b recorded: "), "{text}");
        assert!(text.contains("probes: all 15 healthy"), "{text}");
        assert!(!text.contains("topology: single member"), "{text}");
    }

    #[test]
    fn a_missing_or_unhealthy_member_makes_the_run_no_data() {
        let cards = ["card-a", "card-b"];
        // card-b's client is missing: its readiness is unreachable, everything else healthy
        let r = run_multi(
            &two_member_cfg(&[]),
            &FakeRunner::with(healthy_answers(&cards)),
            &member_gets(&["card-a"]),
        )
        .unwrap();
        let bad: Vec<&str> = r
            .records
            .iter()
            .filter(|x| !is_healthy(&x.result))
            .map(|x| x.name.as_str())
            .collect();
        assert_eq!(bad, ["agent-readiness@card-b"]);
        assert!(is_unreachable(&r.records[7].result));
        assert_eq!(gate(&r.records), Some(Outcome::NoData));
        // card-b without [member.mgmt], [member.thermal_guard] or [member.clock_offset]: not configured, never healthy
        let mut answers = healthy_answers(&cards);
        answers.drain(6..8);
        let r = run_multi(
            &two_member_cfg(&["card-b.mgmt", "card-b.thermal_guard", "card-b.clock_offset"]),
            &FakeRunner::with(answers),
            &member_gets(&cards),
        )
        .unwrap();
        for rec in &r.records[7..10] {
            match &rec.result {
                ProbeResult::Unreachable { transport } => {
                    assert!(transport.contains("not configured"), "{transport}")
                }
                x => panic!("{} {x:?}", rec.name),
            }
        }
        assert_eq!(gate(&r.records), Some(Outcome::NoData));
        // a member that answers 401: authenticated and refused, unhealthy
        let members = vec![
            ("card-a".to_owned(), FakeGet::ok(200, READY)),
            ("card-b".to_owned(), FakeGet::ok(401, "{}")),
        ];
        let r = run_multi(
            &two_member_cfg(&[]),
            &FakeRunner::with(healthy_answers(&cards)),
            &members,
        )
        .unwrap();
        assert!(is_unhealthy(&r.records[7].result));
        assert_eq!(gate(&r.records), Some(Outcome::NoData));
        // a lost quorum: one of two PD members unhealthy
        let mut answers = healthy_answers(&cards);
        answers[9] = Ok(out(0, &HEALTH2.replacen("true", "false", 1)));
        let r = run_multi(
            &two_member_cfg(&[]),
            &FakeRunner::with(answers),
            &member_gets(&cards),
        )
        .unwrap();
        assert!(is_unhealthy(&r.records[10].result), "{:?}", r.records[10]);
        assert_eq!(gate(&r.records), Some(Outcome::NoData));
    }

    #[test]
    fn an_unconfigured_cluster_probe_is_no_data_unless_not_applicable() {
        let base = "[[member]]\nname = \"m1\"\n";
        let r = run_multi(base, &FakeRunner::default(), &[]).unwrap();
        for n in CLUSTER_PROBE_NAMES {
            let rec = r.records.iter().find(|x| x.name == n).unwrap();
            assert!(is_unreachable(&rec.result), "{rec:?}");
        }
        let cfg = format!("not_applicable = [\"kms-quorum\", \"switch-links\"]\n{base}");
        let r = run_multi(&cfg, &FakeRunner::default(), &[]).unwrap();
        let n = names(&r);
        assert!(
            !n.contains(&KMS_QUORUM) && !n.contains(&SWITCH_LINKS),
            "{n:?}"
        );
        assert!(n.contains(&VERIFIER_FEED));
        assert_eq!(r.not_applicable, ["kms-quorum", "switch-links"]);
        assert_eq!(gate(&r.records), Some(Outcome::NoData));
        let mut buf = Vec::new();
        print_report(&r, &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("switch-links not applicable"), "{text}");
        assert!(
            text.contains("topology: single member (m1): development only"),
            "{text}"
        );
    }

    #[test]
    fn a_config_without_members_is_unchanged() {
        let cfg =
            "[driver_host]\nargv = [\"dh\"]\n[agent_readiness]\n[thermal_guard]\nargv = [\"tg\"]\n";
        let run = |members: &[(String, FakeGet)]| {
            let g = FakeGet::ok(200, READY);
            rt().block_on(run_cluster_config(
                cfg,
                &FakeRunner::with(vec![Ok(out(0, "")), Ok(out(0, GUARD_OK))]),
                Some(&g),
                members,
                FixedClock(Mutex::new(0.0)),
            ))
            .unwrap()
        };
        let plain = rt()
            .block_on(run_config(
                cfg,
                &FakeRunner::with(vec![Ok(out(0, "")), Ok(out(0, GUARD_OK))]),
                Some(&FakeGet::ok(200, READY)),
                FixedClock(Mutex::new(0.0)),
            ))
            .unwrap();
        // member clients without [[member]] change nothing
        let with = run(&member_gets(&["stray"]));
        assert_eq!(plain, with);
        assert_eq!(plain, run(&[]));
        assert_eq!(names(&plain), PROBE_NAMES);
        assert!(plain.members.is_empty() && plain.not_applicable.is_empty());
        assert!(plain.member_clock_offsets_s.is_empty());
    }

    #[test]
    fn a_bad_multi_node_config_runs_nothing() {
        let m = "[[member]]\nname = \"m1\"\n";
        for bad in [
            "member = []\n".to_owned(),
            "member = 1\n".to_owned(),
            "[[member]]\nname = \"M1\"\n".to_owned(),
            "[[member]]\nname = \"-m\"\n".to_owned(),
            "[[member]]\n".to_owned(),
            format!("{m}{m}"),
            format!("{m}typo = 1\n"),
            format!("{m}require_data = \"yes\"\n"),
            format!("{m}[member.mgmt]\nurl = \"https://x\"\n"),
            format!("{m}[member.mgmt]\nurl = \"u\"\nca = \"c\"\ntoken_file = \"t\"\nextra = 1\n"),
            format!("{m}[member.thermal_guard]\nargv = []\n"),
            format!("{m}[member.clock_offset]\nargv = [\"d\"]\nbound_s = 0\n"),
            // the per-card probes are per member in a multi-node config
            format!("[agent_readiness]\n{m}"),
            format!("[thermal_guard]\nargv = [\"tg\"]\n{m}"),
            format!("[clock_offset]\nargv = [\"d\"]\n{m}"),
            // cluster sections need members
            "[kms_quorum]\nargv = [\"k\"]\n".to_owned(),
            "not_applicable = [\"switch-links\"]\n".to_owned(),
            format!("not_applicable = [\"data-disk\"]\n{m}"),
            format!("not_applicable = [\"kms-quorum\", \"kms-quorum\"]\n{m}"),
            format!("not_applicable = [\"kms-quorum\"]\n{m}[kms_quorum]\nargv = [\"k\"]\n"),
            format!("{m}[kms_quorum]\nargv = [\"k\"]\nexpected = 0\n"),
            format!("{m}[tikv_pd_quorum]\nmembers_argv = [\"a\"]\nstores_argv = [\"b\"]\n"),
            format!("{m}[verifier_feed]\nargv = [\"f\"]\n"),
            format!("{m}[verifier_feed]\nargv = [\"f\"]\nmax_age_s = -5\n"),
            format!("{m}[haproxy_backends]\nargv = [\"h\"]\nbackends = []\n"),
            format!("{m}[haproxy_backends]\nargv = [\"h\"]\nbackends = [\"a,b\"]\n"),
            format!("{m}[switch_links]\nargv = [\"i\"]\n"),
            // a valid member never runs ahead of a later section's error
            format!(
                "[driver_host]\nargv = [\"true\"]\n{m}[member.thermal_guard]\nargv = [\"tg\"]\n[switch_links]\nargv = [\"i\"]\nports = []\n"
            ),
        ] {
            let runner = FakeRunner::default();
            let r = run_multi(&bad, &runner, &member_gets(&["m1"]));
            assert!(r.is_err(), "{bad} accepted");
            assert!(
                runner.asked.lock().unwrap().is_empty(),
                "{bad} ran a command"
            );
        }
    }

    #[test]
    fn the_fsp01_example_parses_and_runs() {
        let cfg = include_str!("../fixtures/probes/fsp01-single-member.toml");
        let runner = FakeRunner::with(vec![
            Ok(out(0, "")),
            Ok(out(0, MEMBERS)),
            Ok(out(0, STORES)),
            Ok(out(0, "/dev/nvme1n1 xfs /mnt/kingston1tb")),
            Ok(out(0, GUARD_OK)),
            Ok(out(0, "1000.15")),
            Ok(out(0, MEMBERS)),
            Ok(out(0, r#"[{"name":"pd","member_id":42,"health":true}]"#)),
            Ok(out(0, STORES)),
        ]);
        let r = run_multi(cfg, &runner, &member_gets(&["fsp01-bf3"])).unwrap();
        assert_eq!(
            names(&r),
            [
                "driver-host",
                "console-channel",
                "tikv-pd-members",
                "data-disk",
                "agent-readiness@fsp01-bf3",
                "thermal-guard@fsp01-bf3",
                "clock-offset@fsp01-bf3",
                "tikv-pd-quorum",
            ]
        );
        assert!(
            r.records.iter().all(|x| is_healthy(&x.result)),
            "{:?}",
            r.records
        );
        assert_eq!(gate(&r.records), None);
        assert_eq!(r.members, ["fsp01-bf3"]);
        assert_eq!(r.not_applicable.len(), 4);
    }
}
