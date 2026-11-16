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

use crate::mgmt::{Endpoint, HttpsClient, Response, read_secret_file};
use nv_stx_testkit::evidence::{HealthProbe, Outcome, ProbeRecord, ProbeResult};
use nv_stx_testkit::runner::{CLOCK_BOUND_S, Clock, ScriptOutput, SystemClock, clock_verdict};
use serde_json::Value;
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

/// PD's `GET /pd/api/v1/stores` answer: at least one TiKV store, and every store that is not a tombstone is `Up`.
pub fn check_tikv_stores(stdout: &[u8]) -> ProbeResult {
    let v = match json(stdout) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let Some(stores) = v.get("stores").and_then(Value::as_array) else {
        return unhealthy("the PD answer has no stores list");
    };
    let states: Vec<&str> = stores
        .iter()
        .map(|s| {
            s.get("store")
                .and_then(|s| s.get("state_name"))
                .and_then(Value::as_str)
                .unwrap_or("?")
        })
        .filter(|s| *s != "Tombstone")
        .collect();
    if states.is_empty() {
        return unhealthy("no TiKV store");
    }
    let down: Vec<&str> = states.iter().copied().filter(|s| *s != "Up").collect();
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
// `probes run --config <file>`

/// One probe run's report: the records in [`PROBE_NAMES`] order, plus what is recorded beside them.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// One record per probe, configured or not.
    pub records: Vec<ProbeRecord>,
    /// The clock offset in seconds, when the card date was read.
    pub clock_offset_s: Option<f64>,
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

/// Runs every probe the config names, in [`PROBE_NAMES`] order, with `runner` for the command probes and `mgmt` (when
/// the config has `[mgmt]`) for the management ones. A probe without its section is `Unreachable` (not configured).
///
/// # Errors
/// A config that does not parse, an unknown key or section, or a malformed value: nothing ran.
pub async fn run_config<R: CommandRunner, G: MgmtGet, C: Clock + Send + Sync>(
    text: &str,
    runner: &R,
    mgmt: Option<&G>,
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
        ],
    )?;
    let default = timeout_of(&top, "config", DEFAULT_TIMEOUT)?;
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
            keys_only(t, "[thermal_guard]", &["argv", "timeout_ms"])?;
            Some(ThermalGuard {
                runner,
                argv: argv_of(t, "[thermal_guard]", "argv")?,
                timeout: timeout_of(t, "[thermal_guard]", default)?,
            })
        }
    };
    let clock_offset = match co {
        None => None,
        Some(t) => {
            keys_only(t, "[clock_offset]", &["argv", "bound_s", "timeout_ms"])?;
            let bound_s = match t.get("bound_s") {
                None => CLOCK_BOUND_S,
                Some(v) => v
                    .as_float()
                    .or_else(|| v.as_integer().map(|i| i as f64))
                    .filter(|b| b.is_finite() && *b > 0.0)
                    .ok_or("[clock_offset]: `bound_s` must be a positive number")?,
            };
            Some(ClockOffset {
                runner,
                argv: argv_of(t, "[clock_offset]", "argv")?,
                clock,
                bound_s,
                timeout: timeout_of(t, "[clock_offset]", default)?,
            })
        }
    };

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
    Ok(Report {
        records,
        clock_offset_s,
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

/// `probes run --config <file>` (`args` after `probes`). The config is TOML; `[mgmt]` holds `url`, `ca` and
/// `token_file` (0600) for the two management probes. Exit 0 when every probe is healthy, 1 when any is not, 2 for a
/// usage or config error (nothing ran).
pub fn cli(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let usage = |err: &mut dyn Write| {
        let _ = writeln!(
            err,
            "usage: nv-stx-scenarios probes run --config <file.toml>"
        );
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
    let client = match mgmt_client(&text) {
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
    let report = rt.block_on(run_config(
        &text,
        &LocalCommands,
        client.as_ref(),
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
/// [`HostProbes`](crate::scenario::run::HostProbes). Each call is one [`run_config`] pass with [`LocalCommands`], the
/// config's `[mgmt]` client and the system clock. A probe the config does not configure is `Unreachable`, and a config
/// the pass cannot parse records one `Unreachable` probe (`probes-config`), so the run is NoData, never Pass (SEAM-01
/// §3.20).
///
/// # Errors
/// The config is not TOML, or its `[mgmt]` is malformed or names a token file that is not 0600: nothing ran.
pub fn host_probes(text: String) -> Result<crate::scenario::run::HostProbes, String> {
    let client = mgmt_client(&text)?.map(Arc::new);
    let text: Arc<str> = text.into();
    Ok(crate::scenario::run::HostProbes(Arc::new(move || {
        let text = Arc::clone(&text);
        let client = client.clone();
        Box::pin(async move {
            match run_config(&text, &LocalCommands, client.as_deref(), SystemClock).await {
                Ok(r) => r.records,
                Err(e) => vec![record("probes-config", unreachable(e))],
            }
        })
    })))
}

/// The `[mgmt]` client of a config, when it has one. The token file must be 0600.
fn mgmt_client(text: &str) -> Result<Option<HttpsClient>, String> {
    let top: Table = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
    let Some(m) = section(&top, "mgmt")? else {
        return Ok(None);
    };
    keys_only(m, "[mgmt]", &["url", "ca", "token_file"])?;
    let s = |k: &str| {
        m.get(k)
            .and_then(toml::Value::as_str)
            .ok_or_else(|| format!("[mgmt]: `{k}` must be a string"))
    };
    let endpoint = Endpoint::parse(s("url")?)?;
    let token = read_secret_file(Path::new(s("token_file")?))?;
    HttpsClient::from_ca_file(endpoint, Path::new(s("ca")?), token).map(Some)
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
}
