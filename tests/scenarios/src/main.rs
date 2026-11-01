//! `nv-stx-scenarios`: real-card and multi-card scenario driver (SEAM-01 §3.19), with the WP-M0-03 runner.
//!
//! `nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--publish]` runs one `nv-stx.m0.runner.plan.v1`
//! plan on the fsp01 card through an already-open SSH ControlMaster (LAB-RUNBOOK §2: BatchMode, no password
//! fallback; this tool never reads credentials), prints the run record, and with `--publish` writes it to
//! `evidence/runs/<run_id>/` (`nv_stx_testkit::publish`). `run-set --set <file>` runs a card window's granted plans
//! in order (every plan validated first) and stops after the first pull-back, abort, harness or transport failure, or
//! unhealthy probe (`runner::stop_reason`, the window stop rule). `run-host --plan <p> --ssh-config <cfg>
//! --host-alias <a>` runs one generic-host plan on an EC2 bed over one SSH hop with a pinned host key (D35 phase 1,
//! SEAM-01 §3.22): a read-only preflight observes the bed's write cache, instance type and virtualization first, and a
//! bed that differs from the plan runs nothing. Scenarios are never `#[test]` functions, so
//! `cargo test --workspace` cannot report a vacuous pass for a missing card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_testkit::guard::{GuardProfile, nvme_namespace};
use nv_stx_testkit::publish::{Blob, publish, publish_bundle};
use nv_stx_testkit::runner::{
    Bit1WaitPolicy, EC2_GENERIC_HOST_MAPPING, ObservedHostFacts, RunPlan, STAGE_CHUNK_BYTES,
    ScriptOutput, Session, SystemClock, Target, Transport, apply_instance_store_models,
    apply_observed_host_facts, assemble, execute, run_set, set_nvme_t2_idle_rate, stage_file,
    unstage, validate_plan,
};
use std::io::{BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.17";

/// The fixed two-hop command: the workstation reaches fsp01 through the ControlMaster, fsp01 reaches the card with
/// key auth, and the card runs `bash -s` reading the script from stdin. Nothing variable is ever on argv
/// (LAB-RUNBOOK §2.4: argv through two hops is re-parsed by the fsp01 shell).
fn ssh_args(cfg: &str) -> Vec<String> {
    [
        "-F",
        cfg,
        "-o",
        "ControlMaster=no",
        "-o",
        "BatchMode=yes",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "fsp01",
        "ssh -o BatchMode=yes -o PasswordAuthentication=no bf3 bash -s",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Runs `script` with the ssh client `argv` (script on stdin) and captures its output.
fn ssh_run_script(argv: &[String], script: &str) -> std::io::Result<ScriptOutput> {
    let mut c = Command::new("ssh")
        .args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut i) = c.stdin.take() {
        i.write_all(script.as_bytes())?;
    }
    let o = c.wait_with_output()?;
    Ok(ScriptOutput {
        status: o.status.code(),
        stdout: o.stdout,
        stderr: o.stderr,
    })
}

/// Starts `script` with the ssh client `argv` and keeps its stdin open (the guard's command channel).
fn ssh_stream(argv: &[String], script: &str) -> std::io::Result<Session> {
    let mut c = Command::new("ssh")
        .args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut stdin = c
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("no stdin"))?;
    stdin.write_all(script.as_bytes())?;
    stdin.flush()?;
    local_session(c, stdin, sigterm)
}

struct SshTransport {
    cfg: String,
}

impl Transport for SshTransport {
    fn run_script(&mut self, script: &str) -> std::io::Result<ScriptOutput> {
        ssh_run_script(&ssh_args(&self.cfg), script)
    }

    fn stream(&mut self, script: &str) -> std::io::Result<Session> {
        ssh_stream(&ssh_args(&self.cfg), script)
    }
}

/// A generic-host bed's alias in the operator's SSH config: a plain host name, so it can never carry shell text or
/// an ssh option (no leading `-`).
fn valid_host_alias(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 64
        && !a.starts_with('-')
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The fixed one-hop command for a generic-host bed (D35 phase 1): the bed runs `bash -s` reading the script from
/// stdin, so nothing variable but the validated alias is on argv. `StrictHostKeyChecking=yes` is fixed, never
/// `accept-new`: the bed's host key must already be pinned in the config's `UserKnownHostsFile`, checked against the
/// EC2 console fingerprint at bed setup, so an unknown or changed key refuses the connection and nothing runs. Options
/// on the command line take precedence over the `-F` config.
fn host_ssh_args(cfg: &str, alias: &str) -> Vec<String> {
    [
        "-F",
        cfg,
        "-o",
        "ControlMaster=no",
        "-o",
        "BatchMode=yes",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "StrictHostKeyChecking=yes",
        alias,
        "bash -s",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// The generic-host transport (SEAM-01 §3.22, SEAM-19 §3.28; D35 phase 1): one SSH hop to an EC2 bed.
struct HostSshTransport {
    argv: Vec<String>,
}

impl HostSshTransport {
    /// Refuses an alias that is not a plain host name, before any connection.
    fn new(cfg: &str, alias: &str) -> Result<Self, String> {
        if !valid_host_alias(alias) {
            return Err(format!(
                "--host-alias `{alias}` is not a plain host name ([A-Za-z0-9._-]+, no leading -)"
            ));
        }
        Ok(Self {
            argv: host_ssh_args(cfg, alias),
        })
    }
}

impl Transport for HostSshTransport {
    fn run_script(&mut self, script: &str) -> std::io::Result<ScriptOutput> {
        ssh_run_script(&self.argv, script)
    }

    fn stream(&mut self, script: &str) -> std::io::Result<Session> {
        ssh_stream(&self.argv, script)
    }

    fn target(&self) -> Target {
        Target::GenericHost
    }
}

/// The read-only preflight a generic-host run sends before anything else: the guard namespace's volatile write cache,
/// the DMI product name (the EC2 instance type) and systemd's VM verdict. It writes nothing and reads no serial
/// number. `ns` comes from `guard::nvme_namespace`, so it is `nvme<N>n<M>` and safe to interpolate.
fn host_preflight_script(ns: &str) -> String {
    format!(
        r#"set -u
ns={ns}
if [ ! -d "/sys/block/$ns" ]; then echo device_absent=1; exit 0; fi
f="/sys/block/$ns/queue/write_cache"
if [ -r "$f" ]; then printf 'write_cache=%s\n' "$(cat "$f")"; else echo write_cache_absent=1; fi
p=/sys/devices/virtual/dmi/id/product_name
if [ -r "$p" ]; then printf 'product_name=%s\n' "$(cat "$p")"; fi
if command -v systemd-detect-virt >/dev/null 2>&1; then printf 'virt=%s\n' "$(systemd-detect-virt --vm 2>/dev/null || true)"; else echo virt_absent=1; fi
"#
    )
}

/// Parses the preflight's output into the observed facts, failing closed:
/// - an absent guard device, an unknown or repeated key, or a missing or contradictory write-cache answer is an error;
/// - `write back` is `enabled`, `write through` is `disabled`, an absent file is `not-exposed`, and any other value is
///   passed on as read, so `apply_observed_host_facts` refuses it as unregistered;
/// - `none` is `metal`, another VM name is `virtual`, and an empty or missing verdict is `unknown`, which never
///   matches a plan.
fn parse_host_preflight(out: &str) -> Result<ObservedHostFacts, String> {
    let mut kv = std::collections::BTreeMap::new();
    for l in out.lines().filter(|l| !l.is_empty()) {
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("preflight line `{l}` is not key=value"))?;
        if !matches!(
            k,
            "device_absent"
                | "write_cache"
                | "write_cache_absent"
                | "product_name"
                | "virt"
                | "virt_absent"
        ) {
            return Err(format!("preflight key `{k}` is not one it writes"));
        }
        if kv.insert(k, v.trim()).is_some() {
            return Err(format!("preflight key `{k}` appears twice"));
        }
    }
    if kv.contains_key("device_absent") {
        return Err("the guard device is absent on the bed".to_owned());
    }
    let write_cache = match (kv.get("write_cache"), kv.contains_key("write_cache_absent")) {
        (Some(&"write back"), false) => "enabled".to_owned(),
        (Some(&"write through"), false) => "disabled".to_owned(),
        (Some(v), false) => (*v).to_owned(),
        (None, true) => "not-exposed".to_owned(),
        _ => return Err("preflight write_cache is missing or contradictory".to_owned()),
    };
    let virtualization = match (kv.get("virt"), kv.contains_key("virt_absent")) {
        (Some(&"none"), false) => "metal",
        (Some(v), false) if !v.is_empty() => "virtual",
        _ => "unknown",
    }
    .to_owned();
    Ok(ObservedHostFacts {
        write_cache,
        instance_type: kv
            .get("product_name")
            .filter(|v| !v.is_empty())
            .map(|v| (*v).to_owned()),
        virtualization,
    })
}

/// Sends SIGTERM to `pid` with kill(1) (this crate forbids `unsafe`); true when kill succeeded.
fn sigterm(pid: u32) -> bool {
    Command::new("kill")
        .arg(pid.to_string())
        .status()
        .is_ok_and(|s| s.success())
}

/// Wraps a spawned local client (stdout piped) as a runner [`Session`]; `signal` ends it on a qualification cut.
fn local_session(
    mut c: Child,
    stdin: ChildStdin,
    signal: fn(u32) -> bool,
) -> std::io::Result<Session> {
    let stdout = c
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("no stdout"))?;
    let pid = c.id();
    let child = Arc::new(Mutex::new(c));
    let waiter = Arc::clone(&child);
    Ok(Session {
        stdin: Box::new(stdin),
        stdout: Box::new(BufReader::new(stdout)),
        // Polls instead of blocking in `wait()`, so `cut` can take the lock while the client runs.
        wait: Box::new(move || {
            loop {
                match waiter.lock().map(|mut g| g.try_wait()) {
                    Ok(Ok(Some(s))) => return s.code(),
                    Ok(Ok(None)) => {}
                    _ => return None,
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }),
        // Kills only this local client (the qualification cut, M0 F08), never anything remote, and only while it is
        // unreaped: the lock is held and `try_wait` saw it running, so its pid cannot have been reused by another
        // process. A cut after the session ended does nothing.
        cut: Box::new(move || {
            if let Ok(mut g) = child.lock()
                && matches!(g.try_wait(), Ok(None))
                && !signal(pid)
            {
                eprintln!("nv-stx-scenarios: qualification cut: kill {pid} failed");
            }
        }),
    })
}

/// `--out`: a local, unpublished copy for curation (for example under the gitignored `.nv-stx-dev/`): the record as
/// `run-record.unpublished.json` and every blob under its own name. Blob names are the runner's fixed file names and
/// `build-provenance.json`, never paths.
fn write_out(dir: &std::path::Path, record_json: &str, blobs: &[Blob]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("run-record.unpublished.json"), record_json)?;
    for b in blobs {
        if b.name.contains('/') || b.name.starts_with('.') {
            return Err(std::io::Error::other(format!(
                "blob name `{}` is not a plain file name",
                b.name
            )));
        }
        std::fs::write(dir.join(&b.name), &b.bytes)?;
    }
    Ok(())
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

/// Reads a run plan, applies the window's measured T2 idle rate (operator decision, 1 November 2026, 13:28; the value
/// reaches the run record through the guard result's `nvme_t2`) and validates it for the card. The CLI always reaches
/// the card over SSH, so a plan without build provenance is refused here (XO decision, 1 November 2026); `execute`
/// checks it again through `Transport::target`.
fn load_card_plan(path: &str, idle_rate: Option<&str>) -> Result<RunPlan, String> {
    let mut plan = read_plan(path)?;
    if let Some(r) = idle_rate {
        r.parse::<f64>()
            .map_err(|e| e.to_string())
            .and_then(|v| set_nvme_t2_idle_rate(&mut plan, v))
            .map_err(|e| format!("--nvme-t2-idle-rate {r}: {e}"))?;
    }
    // A host-profile plan is refused here (SEAM-19 INV-DEP-59); it runs only through `run-host`.
    validate_plan(&plan, Target::Card).map_err(|e| format!("plan {path}: {}", e.join("; ")))?;
    Ok(plan)
}

fn read_plan(path: &str) -> Result<RunPlan, String> {
    std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .map_err(|e| format!("plan {path}: {e}"))
}

/// Reads a generic-host plan, validates it for the generic-host transport (generic levels and the host profile only,
/// build provenance required) and fills the instance-store models from the EC2 mapping, after validation, so they can
/// only ever come from the mapping file (SEAM-19 INV-DEP-60). The observed bed facts are applied later, by the
/// preflight.
fn load_host_plan(path: &str) -> Result<RunPlan, String> {
    let mut plan = read_plan(path)?;
    validate_plan(&plan, Target::GenericHost)
        .map_err(|e| format!("plan {path}: {}", e.join("; ")))?;
    if plan.guard.guard_profile == GuardProfile::Host {
        let models = std::fs::read_to_string(mapping_path())
            .map_err(|e| e.to_string())
            .and_then(|t| instance_store_models(&t))
            .map_err(|e| format!("{EC2_GENERIC_HOST_MAPPING}: {e}"))?;
        apply_instance_store_models(&mut plan, models);
    }
    Ok(plan)
}

/// Runs the preflight on the bed and applies its facts to the plan; any failure means the run does not start.
fn host_preflight(plan: &mut RunPlan, t: &mut dyn Transport) -> Result<ObservedHostFacts, String> {
    let dev = plan.guard.guard_device.clone().unwrap_or_default();
    let (_, ns) = nvme_namespace(&dev)
        .ok_or_else(|| format!("guard_device `{dev}` is not /dev/nvme<N>n<M>"))?;
    let o = t
        .run_script(&host_preflight_script(&ns))
        .map_err(|e| format!("preflight: {e}"))?;
    if o.status != Some(0) {
        return Err(format!(
            "preflight exited {:?}: {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    let facts = parse_host_preflight(&String::from_utf8_lossy(&o.stdout))?;
    apply_observed_host_facts(plan, &facts).map_err(|e| e.join("; "))?;
    Ok(facts)
}

/// The EC2 generic-host mapping file in this repository.
fn mapping_path() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(EC2_GENERIC_HOST_MAPPING)
}

/// The mapping's `instance_store_model_strings` (SEAM-19 §3.28.4). A missing key, a non-array or a non-string entry is
/// an error, never an empty list taken as fine; an empty array is valid and makes no device eligible.
fn instance_store_models(text: &str) -> Result<Vec<String>, String> {
    let t: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let arr = t
        .get("instance_store_model_strings")
        .and_then(toml::Value::as_array)
        .ok_or("instance_store_model_strings is missing or not an array")?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "instance_store_model_strings has a non-string entry".to_owned())
        })
        .collect()
}

/// The files a run writes under `--out` and publishes: the fetched card files and the interim provenance block.
fn run_blobs(plan: &RunPlan, x: &nv_stx_testkit::runner::Execution) -> Vec<Blob> {
    let mut blobs: Vec<Blob> = x
        .files
        .iter()
        .map(|(n, b)| Blob {
            name: n.clone(),
            bytes: b.clone(),
        })
        .collect();
    if let Some(p) = &plan.provenance {
        match serde_json::to_vec_pretty(p) {
            Ok(b) => blobs.push(Blob {
                name: "build-provenance.json".into(),
                bytes: b,
            }),
            Err(e) => eprintln!("nv-stx-scenarios: provenance: {e}"),
        }
    }
    blobs
}

/// Plan paths of a set file: one per line; blank lines and `#` comments are skipped.
fn set_entries(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// `run-set`: a card window's granted plans in order, stopping after the first pull-back, abort, harness or transport
/// failure, or unhealthy probe (`runner::stop_reason`). Every plan is read and validated before anything runs, so a
/// bad plan means nothing runs. Exit 0 when every plan ran without a stop, 3 when the set stopped, 2 for a bad set or
/// plan, 1 when an `--out` write failed.
fn run_set_cmd(args: &[String]) -> ExitCode {
    let (Some(set_path), Some(cfg)) = (arg(args, "--set"), arg(args, "--ssh-config")) else {
        eprintln!(
            "usage: nv-stx-scenarios run-set --set <file> --ssh-config <cfg> [--nvme-t2-idle-rate <s/s>] [--out <dir>]"
        );
        return ExitCode::from(2);
    };
    let entries = match std::fs::read_to_string(&set_path) {
        Ok(t) => set_entries(&t),
        Err(e) => {
            eprintln!("nv-stx-scenarios: set {set_path}: {e}");
            return ExitCode::from(2);
        }
    };
    if entries.is_empty() {
        eprintln!("nv-stx-scenarios: set {set_path}: no plans");
        return ExitCode::from(2);
    }
    let rate = arg(args, "--nvme-t2-idle-rate");
    let mut plans = Vec::new();
    for p in &entries {
        match load_card_plan(p, rate.as_deref()) {
            Ok(plan) => plans.push(plan),
            Err(e) => {
                eprintln!("nv-stx-scenarios: run-set: {e}; nothing was run");
                return ExitCode::from(2);
            }
        }
    }
    let out = arg(args, "--out");
    let mut write_errors = Vec::new();
    let mut t = SshTransport { cfg };
    let ran = run_set(
        &plans,
        &mut t,
        &SystemClock,
        &|p| std::fs::read(p),
        &Bit1WaitPolicy::default(),
        &mut |plan, attempt, x, rec| {
            let Some(out) = &out else { return };
            // The bit-1 retry (D34) is written beside the first attempt, never over it.
            let name = if attempt > 1 {
                format!("{}.retry", plan.run_id)
            } else {
                plan.run_id.clone()
            };
            let dir = PathBuf::from(out).join(name);
            let written = serde_json::to_string_pretty(rec)
                .map_err(|e| e.to_string())
                .and_then(|j| write_out(&dir, &j, &run_blobs(plan, x)).map_err(|e| e.to_string()));
            match written {
                Ok(()) => eprintln!("wrote {}", dir.display()),
                Err(e) => write_errors.push(format!("{}: {e}", plan.run_id)),
            }
        },
    );
    for r in &ran {
        for w in &r.bit1_waits {
            println!(
                "run-set: {} bit-1 wait {:.0} s, cleared {}, {} sample(s){}",
                r.run_id,
                w.ended_s - w.started_s,
                w.cleared,
                w.samples.len(),
                if r.retried { ", retried once" } else { "" }
            );
        }
        match &r.stop {
            Some(s) => println!("run-set: {} {:?} stop: {s}", r.run_id, r.outcome),
            None => println!("run-set: {} {:?}", r.run_id, r.outcome),
        }
    }
    // The set's own result (raw driver output, with the bit-1 timeline; published as `run-set.json.raw`).
    if let Some(out) = &out {
        let path = PathBuf::from(out).join("run-set.json");
        if let Err(e) = serde_json::to_string_pretty(&ran)
            .map_err(|e| e.to_string())
            .and_then(|j| std::fs::write(&path, j).map_err(|e| e.to_string()))
        {
            write_errors.push(format!("run-set.json: {e}"));
        }
    }
    let stopped = ran
        .last()
        .and_then(|r| r.stop.as_ref().map(|s| (r.run_id.clone(), s.clone())));
    match &stopped {
        Some((id, why)) => println!(
            "run-set: {}/{} ran, stopped after {id}: {why}",
            ran.len(),
            plans.len()
        ),
        None => println!("run-set: {}/{} ran", ran.len(), plans.len()),
    }
    if !write_errors.is_empty() {
        eprintln!("nv-stx-scenarios: --out: {}", write_errors.join("; "));
        return ExitCode::from(1);
    }
    if stopped.is_some() {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = || {
        eprintln!(
            "usage: nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--nvme-t2-idle-rate <s/s>] [--out <dir>] [--publish]\n       \
             nv-stx-scenarios run-set --set <file> --ssh-config <cfg> [--nvme-t2-idle-rate <s/s>] [--out <dir>]\n       \
             nv-stx-scenarios run-host --plan <plan.json> --ssh-config <cfg> --host-alias <alias> [--out <dir>] [--publish]\n       \
             nv-stx-scenarios publish-bundle --name <bundle> <local-path>=<published-name> ...\n       \
             nv-stx-scenarios stage --ssh-config <cfg> --data-mount <m> --dir <m/.../nv-stx-stage-x> <local>=<name> ...\n       \
             nv-stx-scenarios unstage --ssh-config <cfg> --data-mount <m> --dir <m/.../nv-stx-stage-x>"
        );
        ExitCode::from(2)
    };
    let sub = args.get(1).map(String::as_str);
    if sub == Some("stage") || sub == Some("unstage") {
        let (Some(cfg), Some(mount), Some(dir)) = (
            arg(&args, "--ssh-config"),
            arg(&args, "--data-mount"),
            arg(&args, "--dir"),
        ) else {
            return usage();
        };
        let mut t = SshTransport { cfg };
        if sub == Some("unstage") {
            return match unstage(&mut t, &dir, &mount) {
                Ok(()) => {
                    println!("unstaged {dir}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {e}");
                    ExitCode::from(1)
                }
            };
        }
        // Every `<local>=<name>` argument after the flags is staged once, in order.
        let specs: Vec<&String> = args
            .iter()
            .skip(2)
            .filter(|a| !a.starts_with("--") && a.contains('='))
            .collect();
        if specs.is_empty() {
            return usage();
        }
        for spec in specs {
            let Some((path, name)) = spec.split_once('=') else {
                return usage();
            };
            let data = match std::fs::read(path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {path}: {e}");
                    return ExitCode::from(2);
                }
            };
            match stage_file(&mut t, &dir, &mount, name, &data, STAGE_CHUNK_BYTES) {
                Ok(d) => println!("staged {dir}/{name} sha256={d} bytes={}", data.len()),
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    if args.get(1).map(String::as_str) == Some("publish-bundle") {
        let Some(name) = arg(&args, "--name") else {
            return usage();
        };
        let mut blobs = Vec::new();
        for spec in args.iter().skip(4) {
            let Some((path, as_name)) = spec.split_once('=') else {
                return usage();
            };
            match std::fs::read(path) {
                Ok(bytes) => blobs.push(Blob {
                    name: as_name.to_owned(),
                    bytes,
                }),
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {path}: {e}");
                    return ExitCode::from(2);
                }
            }
        }
        return match publish_bundle(&PathBuf::from("."), &name, &blobs) {
            Ok((dir, refs)) => {
                println!("published {}", dir.display());
                for r in refs {
                    println!("{} {} {}", r.sha256, r.bytes, r.path);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("nv-stx-scenarios: not published: {}", e.join("; "));
                ExitCode::from(1)
            }
        };
    }
    if args.get(1).map(String::as_str) == Some("run-set") {
        return run_set_cmd(&args);
    }
    if args.get(1).map(String::as_str) == Some("run-host") {
        return run_host_cmd(&args);
    }
    if args.get(1).map(String::as_str) != Some("run") {
        return usage();
    }
    let (Some(plan_path), Some(cfg)) = (arg(&args, "--plan"), arg(&args, "--ssh-config")) else {
        return usage();
    };
    let plan = match load_card_plan(&plan_path, arg(&args, "--nvme-t2-idle-rate").as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nv-stx-scenarios: {e}");
            return ExitCode::from(2);
        }
    };
    let mut t = SshTransport { cfg };
    run_and_report(&plan, &mut t, &args)
}

/// `run-host`: one generic-host plan on an EC2 bed (D35 phase 1). The plan and the alias are checked before any
/// connection, the read-only preflight observes the bed's facts, and only then does the run start; its record, `--out`
/// and `--publish` follow the card `run`. Exit 2 for a bad plan, alias or preflight (nothing ran).
fn run_host_cmd(args: &[String]) -> ExitCode {
    let (Some(plan_path), Some(cfg), Some(alias)) = (
        arg(args, "--plan"),
        arg(args, "--ssh-config"),
        arg(args, "--host-alias"),
    ) else {
        eprintln!(
            "usage: nv-stx-scenarios run-host --plan <plan.json> --ssh-config <cfg> --host-alias <alias> [--out <dir>] [--publish]"
        );
        return ExitCode::from(2);
    };
    let mut t = match HostSshTransport::new(&cfg, &alias) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("nv-stx-scenarios: {e}");
            return ExitCode::from(2);
        }
    };
    let mut plan = match load_host_plan(&plan_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nv-stx-scenarios: {e}");
            return ExitCode::from(2);
        }
    };
    match host_preflight(&mut plan, &mut t) {
        Ok(f) => eprintln!(
            "run-host: {alias}: write_cache {}, instance type {:?}, virtualization {}",
            f.write_cache, f.instance_type, f.virtualization
        ),
        Err(e) => {
            eprintln!("nv-stx-scenarios: run-host {alias}: {e}; nothing was run");
            return ExitCode::from(2);
        }
    }
    run_and_report(&plan, &mut t, args)
}

/// Executes a validated plan, prints its record and honours `--out` and `--publish`.
fn run_and_report(plan: &RunPlan, t: &mut dyn Transport, args: &[String]) -> ExitCode {
    let x = execute(plan, t, &SystemClock, &|p| std::fs::read(p));
    let rec = assemble(plan, &x);
    let record_json = match serde_json::to_string_pretty(&rec) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nv-stx-scenarios: record: {e}");
            return ExitCode::from(1);
        }
    };
    println!("{record_json}");
    let blobs = run_blobs(plan, &x);
    if let Some(out) = arg(args, "--out") {
        let dir = PathBuf::from(out).join(&plan.run_id);
        match write_out(&dir, &record_json, &blobs) {
            Ok(()) => eprintln!("wrote {}", dir.display()),
            Err(e) => {
                eprintln!("nv-stx-scenarios: --out: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if args.iter().any(|a| a == "--publish") {
        let root = PathBuf::from(".");
        match publish(&root, rec, &blobs) {
            Ok(dir) => println!("published {}", dir.display()),
            Err(e) => {
                eprintln!("nv-stx-scenarios: not published: {}", e.join("; "));
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEAM-19 INV-DEP-60: the committed EC2 mapping parses to the model string EC2 phase 0 read on i4i.2xlarge and
    /// i8g.2xlarge (evidence/runs/d35-ec2-phase0-0a-20261101/); a malformed mapping is an error, never an empty list
    /// taken as fine.
    #[test]
    fn ec2_mapping_parses_and_fails_closed() {
        let committed = std::fs::read_to_string(mapping_path()).unwrap();
        assert_eq!(
            instance_store_models(&committed),
            Ok(vec!["Amazon EC2 NVMe Instance Storage".to_owned()])
        );
        assert_eq!(
            instance_store_models("instance_store_model_strings = [\"A\", \"B\"]"),
            Ok(vec!["A".to_owned(), "B".to_owned()])
        );
        assert!(instance_store_models("").is_err(), "missing key");
        assert!(instance_store_models("instance_store_model_strings = \"A\"").is_err());
        assert!(instance_store_models("instance_store_model_strings = [1]").is_err());
        assert!(instance_store_models("not toml [").is_err());
    }

    /// D35 phase 1 (plan-check HIGH): the generic-host argv pins host keys strictly, never `accept-new` or `no`, and
    /// carries nothing variable but the alias.
    #[test]
    fn host_argv_pins_the_host_key_and_is_fixed() {
        let a = host_ssh_args("/run/user/1000/w/ssh_config", "d35-arm64-1");
        assert_eq!(a.len(), 14);
        assert_eq!(a[12], "d35-arm64-1");
        assert_eq!(a[13], "bash -s");
        for o in [
            "StrictHostKeyChecking=yes",
            "BatchMode=yes",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "ControlMaster=no",
        ] {
            assert!(a.contains(&o.to_owned()), "{o}");
        }
        assert!(
            !a.iter().any(|s| s.contains("accept-new")
                || s == "StrictHostKeyChecking=no"
                || s.contains("UserKnownHostsFile")),
            "{a:?}"
        );
        let t = HostSshTransport::new("/c", "d35-arm64-1").unwrap();
        assert_eq!(t.target(), Target::GenericHost);
        assert_eq!(
            t.argv,
            a.iter()
                .map(|s| s.replace("/run/user/1000/w/ssh_config", "/c"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn host_alias_is_a_plain_name_only() {
        // PRESERVE
        for ok in ["d35-arm64-1", "i8g.bed_2", "A"] {
            assert!(valid_host_alias(ok), "{ok}");
            assert!(HostSshTransport::new("/c", ok).is_ok(), "{ok}");
        }
        // DENY: an ssh option, shell text, a path, whitespace, empty, too long
        let long = "a".repeat(65);
        for bad in [
            "",
            "-oProxyCommand=sh",
            "-p22",
            "a b",
            "a;id",
            "$(id)",
            "`id`",
            "a/b",
            "u@h",
            "h\n",
            long.as_str(),
        ] {
            assert!(!valid_host_alias(bad), "{bad:?}");
            assert!(HostSshTransport::new("/c", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn host_preflight_parses_both_spellings_and_fails_closed() {
        let p = |s: &str| parse_host_preflight(s);
        let ok = p("write_cache=write back\nproduct_name=i8g.2xlarge\nvirt=amazon\n").unwrap();
        assert_eq!(
            ok,
            ObservedHostFacts {
                write_cache: "enabled".into(),
                instance_type: Some("i8g.2xlarge".into()),
                virtualization: "virtual".into(),
            }
        );
        assert_eq!(
            p("write_cache=write through\nvirt=none\n")
                .unwrap()
                .write_cache,
            "disabled"
        );
        assert_eq!(
            p("write_cache=write through\nvirt=none\n")
                .unwrap()
                .virtualization,
            "metal"
        );
        assert_eq!(
            p("write_cache_absent=1\nvirt=kvm\n").unwrap().write_cache,
            "not-exposed"
        );
        // an unknown value is passed on as read (refused later as unregistered), never mapped to a guess
        assert_eq!(
            p("write_cache=weird\nvirt=kvm\n").unwrap().write_cache,
            "weird"
        );
        // a missing or empty verdict is unknown, never virtual
        assert_eq!(
            p("write_cache_absent=1\nvirt_absent=1\n")
                .unwrap()
                .virtualization,
            "unknown"
        );
        assert_eq!(
            p("write_cache_absent=1\nvirt=\n").unwrap().virtualization,
            "unknown"
        );
        assert_eq!(
            p("write_cache_absent=1\n").unwrap().virtualization,
            "unknown"
        );
        assert_eq!(
            p("write_cache_absent=1\nproduct_name=\n")
                .unwrap()
                .instance_type,
            None
        );
        // DENY
        for bad in [
            "device_absent=1\n",
            "",
            "write_cache=write back\nwrite_cache_absent=1\n",
            "write_cache=write back\nwrite_cache=write through\n",
            "write_cache=write back\nserial=X\n",
            "garbage\n",
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    /// The preflight script itself, run here with bash: a guard namespace that does not exist is reported absent, so
    /// the run never starts. Any NVMe namespace this machine has parses.
    #[test]
    fn host_preflight_script_runs_read_only_and_reports_an_absent_device() {
        let run = |ns: &str| {
            let mut c = Command::new("bash")
                .arg("-s")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin
                .take()
                .unwrap()
                .write_all(host_preflight_script(ns).as_bytes())
                .unwrap();
            let o = c.wait_with_output().unwrap();
            assert_eq!(o.status.code(), Some(0));
            String::from_utf8(o.stdout).unwrap()
        };
        let out = run("nvme987n65");
        assert_eq!(out, "device_absent=1\n");
        assert!(parse_host_preflight(&out).is_err());
        for e in std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
        {
            let n = e.file_name().to_string_lossy().into_owned();
            if nvme_namespace(&format!("/dev/{n}")).is_some() {
                assert!(parse_host_preflight(&run(&n)).is_ok(), "{n}");
            }
        }
    }

    /// A scripted bed that answers the preflight once.
    struct Bed {
        out: &'static str,
        status: Option<i32>,
        calls: usize,
    }

    impl Transport for Bed {
        fn run_script(&mut self, s: &str) -> std::io::Result<ScriptOutput> {
            assert!(s.starts_with("set -u\nns=nvme1n1\n"), "{s}");
            self.calls += 1;
            Ok(ScriptOutput {
                status: self.status,
                stdout: self.out.as_bytes().to_vec(),
                stderr: Vec::new(),
            })
        }
        fn stream(&mut self, _: &str) -> std::io::Result<Session> {
            Err(std::io::Error::other("not in a unit test"))
        }
        fn target(&self) -> Target {
            Target::GenericHost
        }
    }

    fn runs_dir() -> PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/runs")
    }

    fn interim_provenance(plan: &mut RunPlan) {
        let binaries: Vec<_> = plan
            .artifacts
            .iter()
            .map(|a| serde_json::json!({"name": a.name, "sha256": "0".repeat(64)}))
            .collect();
        plan.provenance = Some(
            serde_json::from_value(serde_json::json!({"status": "interim-pre-0.5",
                "builder_host": "securedrop3-warm-build", "rustc_v": "rustc 1.98.1",
                "git_sha": "0".repeat(40), "binaries": binaries}))
            .unwrap(),
        );
    }

    /// `run-host` refuses every committed card-level plan before any connection, and the committed #281 generic plans
    /// fail there only for their missing build provenance (they are definitions). With provenance and a matching bed,
    /// the generic plans are ready for the generic-host transport (positive control).
    #[test]
    fn run_host_takes_only_generic_plans_and_observes_the_bed() {
        let (mut card, mut generic) = (0, 0);
        for e in std::fs::read_dir(runs_dir()).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let path = p.to_str().unwrap();
            let plan = read_plan(path).unwrap();
            let err = load_host_plan(path).unwrap_err();
            if !plan.level.is_generic_host() {
                assert!(err.contains("generic-host levels only"), "{path}: {err}");
                card += 1;
                continue;
            }
            generic += 1;
            assert!(err.contains("needs build provenance"), "{path}: {err}");
            let mut g = plan.clone();
            interim_provenance(&mut g);
            assert_eq!(validate_plan(&g, Target::GenericHost), Ok(()), "{path}");
            let it = g.target.as_ref().unwrap().instance_type.clone().unwrap();
            let out: &'static str = Box::leak(
                format!("write_cache=write back\nproduct_name={it}\nvirt=amazon\n")
                    .into_boxed_str(),
            );
            // PRESERVE: the matching bed fills write_cache and the plan stays valid
            let mut bed = Bed {
                out,
                status: Some(0),
                calls: 0,
            };
            let mut ok = g.clone();
            host_preflight(&mut ok, &mut bed).unwrap();
            assert_eq!(bed.calls, 1);
            assert_eq!(
                ok.target.as_ref().unwrap().write_cache.as_deref(),
                Some("enabled")
            );
            assert_eq!(validate_plan(&ok, Target::GenericHost), Ok(()), "{path}");
            // DENY: another instance type, a metal verdict, a failed preflight, an absent device
            for (out, status) in [
                (
                    "write_cache=write back\nproduct_name=i4i.metal\nvirt=amazon\n",
                    Some(0),
                ),
                (
                    "write_cache=write back\nproduct_name=i8g.2xlarge\nvirt=none\n",
                    Some(0),
                ),
                (
                    "write_cache=write back\nproduct_name=i8g.2xlarge\nvirt=amazon\n",
                    Some(1),
                ),
                ("device_absent=1\n", Some(0)),
            ] {
                let mut bed = Bed {
                    out,
                    status,
                    calls: 0,
                };
                let mut bad = g.clone();
                assert!(
                    host_preflight(&mut bad, &mut bed).is_err(),
                    "{out:?} {status:?}"
                );
                assert_eq!(
                    bad.target.as_ref().unwrap().write_cache,
                    None,
                    "nothing filled"
                );
            }
        }
        assert!(card >= 1 && generic >= 2, "card {card}, generic {generic}");
    }

    /// The committed mapping applied to the raw sysfs values the beds reported (40 bytes, space-padded): PRESERVE, the
    /// instance-store namespace is instance store; DENY, the EBS root stays EBS even with EBS listed, and a model the
    /// mapping does not name is unknown.
    #[test]
    fn ec2_mapping_classifies_the_phase0_model_strings() {
        use nv_stx_testkit::guard::{DeviceClass, classify_nvme_model};
        let models =
            instance_store_models(&std::fs::read_to_string(mapping_path()).unwrap()).unwrap();
        let raw_is = "Amazon EC2 NVMe Instance Storage        ";
        let raw_ebs = "Amazon Elastic Block Store              ";
        assert_eq!((raw_is.len(), raw_ebs.len()), (40, 40));
        assert_eq!(
            classify_nvme_model(Some(raw_is), &models),
            DeviceClass::InstanceStore
        );
        assert_eq!(
            classify_nvme_model(Some(raw_ebs), &models),
            DeviceClass::Ebs
        );
        let mut with_ebs = models.clone();
        with_ebs.push("Amazon Elastic Block Store".to_owned());
        assert_eq!(
            classify_nvme_model(Some(raw_ebs), &with_ebs),
            DeviceClass::Ebs
        );
        assert_eq!(
            classify_nvme_model(Some("Some Other NVMe"), &models),
            DeviceClass::Unknown
        );
        assert_eq!(classify_nvme_model(None, &models), DeviceClass::Unknown);
    }

    #[test]
    fn set_file_lists_plans_in_order_without_comments_or_blank_lines() {
        let t = "# window 6\n\n  a.plan.json  \n#b.plan.json\nc.plan.json\n";
        assert_eq!(set_entries(t), vec!["a.plan.json", "c.plan.json"]);
        assert!(set_entries("# nothing\n\n").is_empty());
    }

    static SIGNALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counting_sigterm(pid: u32) -> bool {
        SIGNALS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        sigterm(pid)
    }

    fn cat_session() -> Session {
        let mut c = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = c.stdin.take().unwrap();
        local_session(c, stdin, counting_sigterm).unwrap()
    }

    #[test]
    fn cut_signals_only_a_running_unreaped_client() {
        use std::sync::atomic::Ordering::SeqCst;
        // PRESERVE: a cut while the client runs signals it once and ends it (SIGTERM: no exit code).
        let s = cat_session();
        let before = SIGNALS.load(SeqCst);
        (s.cut)();
        assert_eq!(SIGNALS.load(SeqCst), before + 1);
        assert_eq!((s.wait)(), None, "the running client was killed");
        // DENY: once the client has exited and been reaped, a late cut sends no signal at all: the pid may already
        // belong to another process. Closing stdin ends `cat` with 0.
        let s = cat_session();
        drop(s.stdin);
        assert_eq!((s.wait)(), Some(0));
        let before = SIGNALS.load(SeqCst);
        (s.cut)();
        assert_eq!(
            SIGNALS.load(SeqCst),
            before,
            "a late cut must not signal a reaped pid"
        );
    }

    #[test]
    fn out_writes_the_record_and_every_blob_and_refuses_paths() {
        let dir = std::env::temp_dir().join(format!("nvstx-scenarios-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blobs = [
            Blob {
                name: "result.json".into(),
                bytes: b"{\"end\":1}".to_vec(),
            },
            Blob {
                name: "build-provenance.json".into(),
                bytes: b"{}".to_vec(),
            },
        ];
        // PRESERVE: the record and each blob land byte-exact.
        write_out(&dir.join("r1"), "{\"rec\":1}", &blobs).unwrap();
        assert_eq!(
            std::fs::read(dir.join("r1/run-record.unpublished.json")).unwrap(),
            b"{\"rec\":1}"
        );
        assert_eq!(
            std::fs::read(dir.join("r1/result.json")).unwrap(),
            blobs[0].bytes
        );
        assert!(dir.join("r1/build-provenance.json").is_file());
        // DENY: a blob name that is a path never writes outside the run directory.
        let bad = [Blob {
            name: "../escape".into(),
            bytes: vec![1],
        }];
        assert!(write_out(&dir.join("r2"), "{}", &bad).is_err());
        assert!(!dir.join("escape").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn committed_qualification_plans_validate() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/runs");
        let mut n = 0;
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "json") {
                let plan: RunPlan =
                    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
                // Every committed plan is a valid definition; one that carries build provenance is also ready
                // for the card. A plan without it is a definition only: the CLI refuses it (Target::Card).
                assert_eq!(
                    validate_plan(&plan, Target::OffCardDryRun),
                    Ok(()),
                    "{}",
                    p.display()
                );
                if plan.provenance.is_some() {
                    assert_eq!(
                        validate_plan(&plan, Target::Card),
                        Ok(()),
                        "{}",
                        p.display()
                    );
                } else {
                    assert!(
                        validate_plan(&plan, Target::Card).is_err(),
                        "{}",
                        p.display()
                    );
                }
                n += 1;
            }
        }
        assert!(n >= 2, "found {n} plans in {}", dir.display());
    }

    #[test]
    fn ssh_argv_is_fixed_and_never_carries_a_script() {
        let a = ssh_args("/run/user/1000/w/ssh_config");
        assert_eq!(a.len(), 12);
        assert_eq!(
            a[11],
            "ssh -o BatchMode=yes -o PasswordAuthentication=no bf3 bash -s"
        );
        assert!(a.contains(&"BatchMode=yes".to_owned()));
        assert!(a.contains(&"PasswordAuthentication=no".to_owned()));
        assert!(
            a.contains(&"ControlMaster=no".to_owned()),
            "a client never becomes a master"
        );
    }
}
