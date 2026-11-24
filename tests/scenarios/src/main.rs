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
//! bed that differs from the plan runs nothing. `publish-out --dir <out>/<run_id>` publishes a run an earlier `--out`
//! wrote, through the same `publish` scan and checks as `--publish`. Scenarios are never `#[test]` functions, so
//! `cargo test --workspace` cannot report a vacuous pass for a missing card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_testkit::guard::{DeviceClass, GuardProfile, classify_nvme_model, nvme_namespace};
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
pub const SEAM_VERSION: &str = "1.0";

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

/// The read-only preflight a generic-host run sends before anything else: the guard namespace's volatile write cache
/// and device model (`/sys/block/<ns>/device/model`, the guard's own source, never a controller by index), every NVMe
/// namespace's model (for the refusal message only), the DMI product name (the EC2 instance type) and systemd's VM
/// verdict. It writes nothing and reads no serial number. `ns` comes from `guard::nvme_namespace`, so it is
/// `nvme<N>n<M>` and safe to interpolate.
fn host_preflight_script(ns: &str) -> String {
    format!(
        r#"set -u
ns={ns}
if [ ! -d "/sys/block/$ns" ]; then echo device_absent=1; exit 0; fi
f="/sys/block/$ns/queue/write_cache"
if [ -r "$f" ]; then printf 'write_cache=%s\n' "$(cat "$f")"; else echo write_cache_absent=1; fi
m="/sys/block/$ns/device/model"
if [ -r "$m" ]; then printf 'model=%s\n' "$(cat "$m")"; else echo model_absent=1; fi
for b in /sys/block/nvme*; do
  n=${{b##*/}}
  [[ "$n" =~ ^nvme[0-9]+n[0-9]+$ ]] || continue
  [ -r "$b/device/model" ] && printf 'ns=%s %s\n' "$n" "$(cat "$b/device/model")"
done
p=/sys/devices/virtual/dmi/id/product_name
if [ -r "$p" ]; then printf 'product_name=%s\n' "$(cat "$p")"; fi
if command -v systemd-detect-virt >/dev/null 2>&1; then printf 'virt=%s\n' "$(systemd-detect-virt --vm 2>/dev/null || true)"; else echo virt_absent=1; fi
"#
    )
}

/// What the preflight observed: the facts that fill the plan, the guard namespace's model (`None` when unreadable)
/// and every NVMe namespace with its model.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Preflight {
    facts: ObservedHostFacts,
    guard_model: Option<String>,
    namespaces: Vec<(String, String)>,
}

/// Parses the preflight's output, failing closed:
/// - an absent guard device, an unknown or repeated key, or a missing or contradictory write-cache or model answer is
///   an error;
/// - `write back` is `enabled`, `write through` is `disabled`, an absent file is `not-exposed`, and any other value is
///   passed on as read, so `apply_observed_host_facts` refuses it as unregistered;
/// - `none` is `metal`, another VM name is `virtual`, and an empty or missing verdict is `unknown`, which never
///   matches a plan;
/// - `ns=` lines (repeatable) are `<name> <model>`, split at the first space; a name that is not `nvme<N>n<M>` is an
///   error.
fn parse_host_preflight(out: &str) -> Result<Preflight, String> {
    let mut kv = std::collections::BTreeMap::new();
    let mut namespaces = Vec::new();
    for l in out.lines().filter(|l| !l.is_empty()) {
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("preflight line `{l}` is not key=value"))?;
        if k == "ns" {
            let (n, m) = v.split_once(' ').unwrap_or((v, ""));
            if nvme_namespace(&format!("/dev/{n}")).is_none() {
                return Err(format!("preflight namespace `{n}` is not nvme<N>n<M>"));
            }
            namespaces.push((n.to_owned(), m.trim().to_owned()));
            continue;
        }
        if !matches!(
            k,
            "device_absent"
                | "write_cache"
                | "write_cache_absent"
                | "model"
                | "model_absent"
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
    let guard_model = match (kv.get("model"), kv.contains_key("model_absent")) {
        (Some(m), false) => Some((*m).to_owned()),
        (None, true) => None,
        _ => return Err("preflight model is missing or contradictory".to_owned()),
    };
    Ok(Preflight {
        facts: ObservedHostFacts {
            write_cache,
            instance_type: kv
                .get("product_name")
                .filter(|v| !v.is_empty())
                .map(|v| (*v).to_owned()),
            virtualization,
        },
        guard_model,
        namespaces,
    })
}

/// `--guard-device`: the bed's guard device, a WINDOW value (phase 0a: the instance-store namespace is `nvme1n1` on
/// i4i.2xlarge but `nvme0n1` on i8g.2xlarge). It replaces `guard.guard_device` and every workload argument that is
/// exactly the plan's device (a whole token, never a substring), so the guard and the workload name one device.
/// Returns the plan's original value.
fn set_guard_device(plan: &mut RunPlan, dev: &str) -> Result<Option<String>, String> {
    if nvme_namespace(dev).is_none() {
        return Err(format!("--guard-device `{dev}` is not /dev/nvme<N>n<M>"));
    }
    let old = plan.guard.guard_device.replace(dev.to_owned());
    if let Some(o) = &old {
        for a in plan.guard.workload.iter_mut().filter(|a| *a == o) {
            *a = dev.to_owned();
        }
    }
    Ok(old)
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
/// `run-record.unpublished.json` and every blob under its own name. Blob names are `blob_name`s of the runner's fixed
/// file names and `build-provenance.json`, never paths, and never a bare `.json`.
fn write_out(dir: &std::path::Path, record_json: &str, blobs: &[Blob]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("run-record.unpublished.json"), record_json)?;
    for b in blobs {
        if b.name.contains('/') || b.name.starts_with('.') || b.name.ends_with(".json") {
            return Err(std::io::Error::other(format!(
                "blob name `{}` is not a plain file name, or ends in .json (raw JSON is .json.raw)",
                b.name
            )));
        }
        std::fs::write(dir.join(&b.name), &b.bytes)?;
    }
    Ok(())
}

/// `publish-out`: publishes, under `root`, a run an earlier `run`/`run-host --out` wrote with `write_out`. The record is
/// `<dir>/run-record.unpublished.json` and its `run_id` must be the directory's name; every other entry is one blob named
/// by its file name, byte-exact. A missing or unparsable record, a name mismatch, or a subdirectory, symlink or other
/// non-regular entry is refused before anything is written; the rest is `publish`'s (scan, `raw_results`,
/// `secrets_removed`, validate, never rewrite).
fn publish_out(root: &std::path::Path, dir: &std::path::Path) -> Result<PathBuf, Vec<String>> {
    const RECORD: &str = "run-record.unpublished.json";
    let rec_path = dir.join(RECORD);
    let text = std::fs::read_to_string(&rec_path)
        .map_err(|e| vec![format!("{}: {e}", rec_path.display())])?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| vec![format!("{}: not JSON: {e}", rec_path.display())])?;
    let rec = nv_stx_testkit::evidence::parse(&value)
        .map_err(|e| vec![format!("{}: {e}", rec_path.display())])?;
    if dir.file_name().and_then(|n| n.to_str()) != Some(rec.run_id.as_str()) {
        return Err(vec![format!(
            "run_id `{}` is not the directory name of {}",
            rec.run_id,
            dir.display()
        )]);
    }
    let entries = std::fs::read_dir(dir).map_err(|e| vec![format!("{}: {e}", dir.display())])?;
    let (mut blobs, mut errs) = (Vec::new(), Vec::new());
    for ent in entries {
        let ent = match ent {
            Ok(x) => x,
            Err(e) => {
                errs.push(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        let path = ent.path();
        // `DirEntry::file_type` does not follow symlinks: a link is refused, never read through.
        match ent.file_type() {
            Ok(ft) if ft.is_file() => {}
            Ok(_) => {
                errs.push(format!(
                    "{}: not a regular file (subdirectory, symlink or special file)",
                    path.display()
                ));
                continue;
            }
            Err(e) => {
                errs.push(format!("{}: {e}", path.display()));
                continue;
            }
        }
        let Some(name) = ent.file_name().to_str().map(str::to_owned) else {
            errs.push(format!("{}: file name is not UTF-8", path.display()));
            continue;
        };
        if name == RECORD {
            continue;
        }
        match std::fs::read(&path) {
            Ok(bytes) => blobs.push(Blob { name, bytes }),
            Err(e) => errs.push(format!("{}: {e}", path.display())),
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    blobs.sort_by(|a, b| a.name.cmp(&b.name));
    publish(root, rec, &blobs)
}

/// The published name of a fetched or bound file: raw JSON becomes `<name>.json.raw` (SEAM-01 0.65), so `cargo xtask
/// evidence validate` never reads a guard result, provenance block or bound build record as a record.
fn blob_name(n: &str) -> String {
    if n.ends_with(".json") {
        format!("{n}.raw")
    } else {
        n.to_owned()
    }
}

/// `scenario run`'s flags that take a value (the next argument).
const SCENARIO_VALUE_FLAGS: &[&str] = &[
    "--endpoint",
    "--host",
    "--ca",
    "--creds",
    "--bucket",
    "--out",
    "--region",
    "--level",
    "--dev-limitation",
    "--source-revision",
    "--step-timeout-s",
    "--actor",
    "--mgmt",
    "--mgmt-actor",
    "--var",
    "--probes",
    "--fault-controller",
    "--nvstxctl",
    "--instance-type",
    "--host-class",
    "--virtualization",
    "--write-cache",
    // taken out with its value before this check (`scenario_cmd`): its value is nv-stxctl's, never this command's
    "--nvstxctl-arg",
];
/// `scenario run`'s flags that take no value.
const SCENARIO_SWITCHES: &[&str] = &["--dry-run-faults"];

/// Why `scenario run`'s arguments after `<scenario.toml>` are refused, if they are: an argument that is not a known
/// flag, a value flag without its value, or a switch given a value. Nothing has run when this refuses.
fn scenario_args_refusal(rest: &[String]) -> Option<String> {
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if SCENARIO_SWITCHES.contains(&a) {
            i += 1;
        } else if SCENARIO_VALUE_FLAGS.contains(&a) {
            if rest.get(i + 1).is_none() {
                return Some(format!("{a} needs a value"));
            }
            i += 2;
        } else if a.starts_with("--") && a.len() <= 64 {
            return Some(format!(
                "unknown flag `{a}`: refused, nothing ran (a fault-injection driver fails closed)"
            ));
        } else {
            // a stray value is not echoed: it could be a credential typed in the wrong place
            return Some(format!(
                "unexpected argument at position {} after <scenario.toml>: refused, nothing ran",
                i + 1
            ));
        }
    }
    None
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
        let models = instance_store_models(EC2_MAPPING_TEXT)
            .map_err(|e| format!("{EC2_GENERIC_HOST_MAPPING}: {e}"))?;
        apply_instance_store_models(&mut plan, models);
    }
    Ok(plan)
}

/// Runs the preflight on the bed and applies its facts to the plan; any failure means the run does not start. The
/// guard device must be instance store on this bed by the mapping-filled models (SEAM-19 INV-DEP-60), checked here
/// before anything starts and again by the guard itself; otherwise the refusal names the bed's instance-store
/// namespaces, the `--guard-device` value to pass.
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
    let pf = parse_host_preflight(&String::from_utf8_lossy(&o.stdout))?;
    let models = &plan.guard.instance_store_models;
    let class = classify_nvme_model(pf.guard_model.as_deref(), models);
    if class != DeviceClass::InstanceStore {
        let stores: Vec<String> = pf
            .namespaces
            .iter()
            .filter(|(_, m)| classify_nvme_model(Some(m), models) == DeviceClass::InstanceStore)
            .map(|(n, _)| format!("/dev/{n}"))
            .collect();
        let hint = match stores.as_slice() {
            [] => "the bed shows no instance-store namespace by the mapping".to_owned(),
            [one] => format!("its instance store is {one}: pass --guard-device {one}"),
            many => format!(
                "its instance-store namespaces are {}: pass one as --guard-device",
                many.join(", ")
            ),
        };
        return Err(format!(
            "guard_device {dev} is {} on this bed (model {:?}); {hint}",
            class.name(),
            pf.guard_model.as_deref().unwrap_or("unreadable")
        ));
    }
    apply_observed_host_facts(plan, &pf.facts).map_err(|e| e.join("; "))?;
    Ok(pf.facts)
}

/// The EC2 generic-host mapping (`EC2_GENERIC_HOST_MAPPING`), embedded at build time. `run-host` runs on a workstation
/// or a session host, never in the build tree, so a path from `CARGO_MANIFEST_DIR` (the builder's checkout) made every
/// off-builder run refuse before it connected (S1.19 stage (B), 16 Nov 2026). The embedded bytes are the committed
/// file of the binary's own source revision; `embedded_mapping_is_the_committed_file` pins that.
const EC2_MAPPING_TEXT: &str =
    include_str!("../../../schemas/config/presets/ec2-generic-host.v1.toml");

/// The EC2 generic-host mapping file in this repository (tests read it from the tree, as the oracle for the embed).
#[cfg(test)]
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
            name: blob_name(n),
            bytes: b.clone(),
        })
        .collect();
    if let Some(p) = &plan.provenance {
        match serde_json::to_vec_pretty(p) {
            Ok(b) => blobs.push(Blob {
                name: blob_name("build-provenance.json"),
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

const SCENARIO_USAGE: &str = "nv-stx-scenarios scenario run <scenario.toml> --endpoint <ip:port> [--host <sni>] \
     --ca <ca.pem> --creds <0600 file> --bucket <b> --out <dir> [--region <r>] [--level real-card|unit|generic-host] \
     [--dev-limitation <registered>]... [--source-revision <40-hex>] [--step-timeout-s <s>]\n       \
     --level generic-host needs --instance-type <t> --host-class <c> --virtualization metal|virtual \
     --write-cache enabled|disabled|not-exposed (the bed's facts, stated) and --dev-limitation crash-consistency-only \
     (D35.4), plus virtualized-host when virtual; these four flags are refused at any other level\n       \
     nv-stx-scenarios scenario run <scenario.toml> --actor <name>=<ip:port>,<sni>,<0600 creds file>,<bucket>... \
     --ca <ca.pem> --out <dir> [same options]  (one --actor per declared [[actor]]; never with --endpoint, --host, \
     --creds or --bucket)\n       \
     nv-stx-scenarios scenario run <scenario.toml> --ca <ca.pem> --out <dir> --mgmt ... [same options]  (a scenario \
     with no S3 step: no --endpoint or --actor binds no S3 endpoint, and --host, --creds, --bucket and --region are \
     then refused as unused; its [health] lists mgmt-endpoint-reachable, never s3-endpoint-reachable)\n       \
     mgmt steps add [--mgmt <https://host[:port]>,<0600 token file>] (no [[actor]]) or \
     [--mgmt-actor <name>=<https://host[:port]>,<0600 token file>]... (with [[actor]]), under the same --ca, and \
     [--var <name>=<value>]...\n       \
     [--probes <probes.toml>] runs the standard health probes (the `probes run` config: thermal guard, clock offset, \
     ...) before and after the scenario; any that is not healthy makes the run NoData\n       \
     fault steps (class = \"tier-b\") need --fault-controller <path>: the external lab fault controller, run as \
     `<path> status|<action> <controller> <target>` (argv, no shell, bounded by --step-timeout-s); \
     [--dry-run-faults] runs every precheck and fires nothing (the run is then HarnessFailure, never Pass, and its \
     record is labelled fault-dry-run)\n       \
     ctl steps (class = \"tier-b\") need --nvstxctl <path> and take [--nvstxctl-arg <arg>]... (nv-stxctl's target \
     and session, e.g. --nvstxctl-arg --profile --nvstxctl-arg <name>), run as `<path> <words> <nvstxctl-args> \
     <step args>` (argv, no shell, stdin closed, bounded by --step-timeout-s; arguments never recorded)\n       \
     any other argument is refused before anything runs (exit 2)";

/// `scenario run` (WP-D1-09 task 1): runs one `scenario.toml` against an S3 endpoint and writes its run record and
/// `steps.json.raw` into `--out`. Exit 0 Pass, 1 ProductFailure, 2 usage, 3 NoData or HarnessFailure, 4 Unsupported;
/// a key the cleanup could not delete is named on stderr (`left behind: <key>`) and never changes the exit code.
/// Credentials come only from the 0600 file (`Credentials::from_file`), never from argv, and are never printed. A
/// scenario with `[[actor]]` binds each actor with `--actor <name>=<ip:port>,<sni>,<creds file>,<bucket>` (WP-D3-01
/// task 3) under the shared `--ca`; the bound set must be exactly the declared one. `mgmt` steps (S2.9 part A) go to
/// the management endpoint of `--mgmt <url>,<token file>` or, per actor, `--mgmt-actor <name>=<url>,<token file>`,
/// under the same `--ca`; the session token comes only from its 0600 file (`mgmt::read_secret_file`) and is never
/// printed. `--var <name>=<value>` seeds a placeholder. A tier-B scenario's `fault` steps (WP-D4-02 task 3) go to the
/// external lab fault controller of `--fault-controller <path>`, required when the scenario has a fault step and
/// refused when it has none; `--dry-run-faults` (only with it) runs the prechecks and fires nothing, and such a run
/// exits 3, never 0 (`scenario::run` module docs). Its `ctl` steps run the nv-stxctl of `--nvstxctl <path>`, required
/// when the scenario has a ctl step and refused when it has none, with every `--nvstxctl-arg <arg>` (only with it):
/// those pairs are taken out of the argv before any other flag is read, so a bound `--endpoint` or `--ca` is never
/// read as this command's own. A scenario with no S3 step (only `mgmt`, `ctl`, `fault` and `wait`) needs no S3
/// binding: given `--endpoint` (or `--actor`) it is bound and probed exactly as for any scenario; given neither, the run
/// has no S3 endpoint (`run::run_mgmt_only`) and `--host`, `--creds`, `--bucket` and `--region` are refused as unused
/// (exit 2). A listed health probe with no endpoint bound for it (`s3-endpoint-reachable` without the S3 binding,
/// `mgmt-endpoint-reachable` without `--mgmt`/`--mgmt-actor`) is a usage error (`run::check_probes`); nothing runs.
fn scenario_cmd(args: &[String]) -> ExitCode {
    use nv_stx_scenarios::mgmt;
    use nv_stx_scenarios::s3load::tls;
    use nv_stx_scenarios::scenario::{Scenario, run};
    use nv_stx_scenarios::sigv4::Credentials;
    use nv_stx_testkit::evidence::{DEV_LIMITATIONS, Level, Outcome};
    let usage = |e: &str| {
        eprintln!("nv-stx-scenarios scenario: {e}\nusage: {SCENARIO_USAGE}");
        ExitCode::from(2)
    };
    // WP-D4-02 task 3: nv-stxctl's bound arguments, out of the argv first (their values may be this command's flags)
    let mut nvstxctl_args = Vec::new();
    let mut rest = Vec::with_capacity(args.len());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--nvstxctl-arg" {
            match it.next() {
                Some(v) => nvstxctl_args.push(v.clone()),
                None => return usage("--nvstxctl-arg needs a value"),
            }
        } else {
            rest.push(a.clone());
        }
    }
    let args = &rest[..];
    let (Some("run"), Some(path)) = (
        args.get(2).map(String::as_str),
        args.get(3).filter(|p| !p.starts_with("--")),
    ) else {
        return usage("expected `scenario run <scenario.toml>`");
    };
    // XO 17 Nov 2026 (#2902 M2, MAJOR): a fault-injection driver fails closed on an argument it does not know (a
    // mistyped `--dry-run-faults` must never let real faults fire); checked before the scenario is read or anything
    // is sent
    if let Some(e) = scenario_args_refusal(&args[4..]) {
        return usage(&e);
    }
    /// The single endpoint, one per declared `[[actor]]`, or none (a scenario with no S3 step, run without
    /// `--endpoint` and `--actor`).
    enum Bound {
        Single(run::Endpoint),
        Actors(Vec<run::ActorEndpoint>),
        None,
    }
    let parsed = (|| -> Result<(Scenario, Bound, run::Options, PathBuf), String> {
        let sc = Scenario::load(&PathBuf::from(path))?;
        // server verification is not optional: there is no plain or no-verify path (per SEAM-01 INV-WS-53)
        let tls = tls::client(tls::certs_pem(&PathBuf::from(
            arg(args, "--ca").ok_or("--ca is required")?,
        ))?)?;
        let region = arg(args, "--region").unwrap_or_else(|| "us-east-1".into());
        let check_bucket = |bucket: &str| {
            if bucket.is_empty()
                || !bucket
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            {
                return Err(format!("bucket `{bucket}` is not an S3 bucket name"));
            }
            Ok(())
        };
        let actor_args: Vec<&String> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--actor")
            .map(|(i, _)| args.get(i + 1).ok_or("--actor needs a value"))
            .collect::<Result<_, _>>()?;
        // WP-D4-02 task 3: a scenario with no S3 step needs no S3 binding; without --endpoint and --actor it runs
        // with none, and the S3 binding's other flags are refused as unused (they would bind nothing)
        let no_s3 =
            !sc.has_s3_step() && actor_args.is_empty() && !args.iter().any(|a| a == "--endpoint");
        let bound = if no_s3 {
            if let Some(f) = ["--host", "--creds", "--bucket", "--region"]
                .into_iter()
                .find(|f| args.iter().any(|a| a == f))
            {
                return Err(format!(
                    "{f} is unused: the scenario has no S3 step and no --endpoint is given (refused, nothing ran)"
                ));
            }
            Bound::None
        } else if actor_args.is_empty() {
            if !sc.actors.is_empty() {
                return Err(
                    "the scenario declares [[actor]]: bind each one with --actor".to_owned(),
                );
            }
            let addr: std::net::SocketAddr = arg(args, "--endpoint")
                .ok_or("--endpoint is required")?
                .parse()
                .map_err(|_| "--endpoint is not ip:port")?;
            let host = arg(args, "--host").unwrap_or_else(|| addr.ip().to_string());
            let creds_file = PathBuf::from(arg(args, "--creds").ok_or("--creds is required")?);
            let creds = Credentials::from_file(&creds_file).map_err(|e| e.to_string())?;
            let bucket = arg(args, "--bucket").ok_or("--bucket is required")?;
            check_bucket(&bucket).map_err(|e| format!("--{e}"))?;
            Bound::Single(run::Endpoint {
                addr,
                host,
                tls: tls.clone(),
                bucket,
                region,
                creds,
                creds_file: Some(creds_file),
            })
        } else {
            if let Some(f) = ["--endpoint", "--host", "--creds", "--bucket"]
                .into_iter()
                .find(|f| args.iter().any(|a| a == f))
            {
                return Err(format!("--actor and {f} do not mix"));
            }
            let mut actors = Vec::new();
            for v in actor_args {
                let (name, rest) = v.split_once('=').ok_or_else(|| {
                    format!("--actor `{v}` is not <name>=<ip:port>,<sni>,<creds>,<bucket>")
                })?;
                let [addr, host, creds, bucket] = rest.split(',').collect::<Vec<_>>()[..] else {
                    return Err(format!(
                        "--actor {name}: expected <ip:port>,<sni>,<creds file>,<bucket>"
                    ));
                };
                let addr: std::net::SocketAddr = addr
                    .parse()
                    .map_err(|_| format!("--actor {name}: `{addr}` is not ip:port"))?;
                let creds_file = PathBuf::from(creds);
                let creds = Credentials::from_file(&creds_file)
                    .map_err(|e| format!("--actor {name}: {e}"))?;
                check_bucket(bucket).map_err(|e| format!("--actor {name}: {e}"))?;
                actors.push(run::ActorEndpoint {
                    name: name.to_owned(),
                    endpoint: run::Endpoint {
                        addr,
                        host: host.to_owned(),
                        tls: tls.clone(),
                        bucket: bucket.to_owned(),
                        region: region.clone(),
                        creds,
                        creds_file: Some(creds_file),
                    },
                });
            }
            run::check_actors(&sc, actors.iter().map(|a| a.name.as_str()))?;
            Bound::Actors(actors)
        };
        let level = match arg(args, "--level").as_deref() {
            None | Some("real-card") => Level::RealCard,
            Some("unit") => Level::Unit,
            Some("generic-host") => Level::GenericHost,
            Some(v) => {
                return Err(format!(
                    "--level `{v}` is not real-card, unit or generic-host"
                ));
            }
        };
        let mut dev_limitations = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if a == "--dev-limitation" {
                let v = args.get(i + 1).ok_or("--dev-limitation needs a value")?;
                if !DEV_LIMITATIONS.contains(&v.as_str()) {
                    return Err(format!("--dev-limitation `{v}` is not registered"));
                }
                dev_limitations.push(v.clone());
            }
        }
        // S1.21 EX-D0-09: the generic-host target and its D35.4 check, before any request is sent
        let target = scenario_generic_target(args, level, &dev_limitations)?;
        let source_revision = arg(args, "--source-revision")
            .or_else(|| option_env!("NV_STX_SOURCE_REVISION").map(str::to_owned))
            .ok_or("--source-revision is required when the binary was not built with NV_STX_SOURCE_REVISION")?;
        if source_revision.len() != 40
            || !source_revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "source revision `{source_revision}` is not a 40-hex git SHA"
            ));
        }
        let step_timeout_s: f64 = arg(args, "--step-timeout-s")
            .map(|v| v.parse().map_err(|_| format!("--step-timeout-s `{v}`")))
            .transpose()?
            .unwrap_or(60.0);
        let step_timeout = Duration::try_from_secs_f64(step_timeout_s)
            .ok()
            .filter(|d| !d.is_zero())
            .ok_or("--step-timeout-s must be positive")?;
        // every value of a repeatable flag
        let all = |flag: &str| -> Result<Vec<&String>, String> {
            args.iter()
                .enumerate()
                .filter(|(_, a)| *a == flag)
                .map(|(i, _)| args.get(i + 1).ok_or(format!("{flag} needs a value")))
                .collect()
        };
        let mgmt_client = |what: &str, v: &str| -> Result<Arc<mgmt::HttpsClient>, String> {
            let (url, token) = v.split_once(',').ok_or_else(|| {
                format!("{what}: expected <https://host[:port]>,<0600 token file>")
            })?;
            let endpoint = mgmt::Endpoint::parse(url).map_err(|e| format!("{what}: {e}"))?;
            let token = mgmt::read_secret_file(std::path::Path::new(token))
                .map_err(|e| format!("{what}: {e}"))?;
            Ok(Arc::new(mgmt::HttpsClient::new(
                endpoint,
                tls.clone(),
                token,
            )))
        };
        let mut mgmt_bound = Vec::new();
        let single = all("--mgmt")?;
        let per_actor = all("--mgmt-actor")?;
        if !single.is_empty() && !per_actor.is_empty() {
            return Err("--mgmt and --mgmt-actor do not mix".to_owned());
        }
        for v in single {
            mgmt_bound.push(run::MgmtBinding {
                actor: None,
                client: mgmt_client("--mgmt", v)?,
            });
        }
        for v in per_actor {
            let (name, rest) = v.split_once('=').ok_or_else(|| {
                format!("--mgmt-actor `{v}` is not <name>=<https://host[:port]>,<token file>")
            })?;
            mgmt_bound.push(run::MgmtBinding {
                actor: Some(name.to_owned()),
                client: mgmt_client(&format!("--mgmt-actor {name}"), rest)?,
            });
        }
        run::check_mgmt(&sc, mgmt_bound.iter().map(|m| m.actor.as_deref()))?;
        // a listed probe with no endpoint bound for it is a usage error: nothing runs
        run::check_probes(&sc, !matches!(bound, Bound::None), &mgmt_bound)?;
        let mut vars = std::collections::BTreeMap::new();
        for v in all("--var")? {
            let (name, value) = v
                .split_once('=')
                .ok_or_else(|| format!("--var `{v}` is not <name>=<value>"))?;
            if !nv_stx_scenarios::scenario::valid_var_name(name) {
                return Err(format!("--var `{name}` is not 1-64 of [a-z0-9_]"));
            }
            if vars.insert(name.to_owned(), value.to_owned()).is_some() {
                return Err(format!("--var `{name}` is given twice"));
            }
        }
        // WP-D3-01 task 5: `--probes <config.toml>` runs the standard health probes before and after the scenario; a
        // config that does not parse, or whose [mgmt] token file is not 0600, refuses the run before anything starts
        let host_probes = match arg(args, "--probes") {
            None => None,
            Some(p) => {
                let text = std::fs::read_to_string(&p).map_err(|e| format!("--probes {p}: {e}"))?;
                Some(nv_stx_scenarios::probes::host_probes(text)?)
            }
        };
        // WP-D4-02 task 3: the external lab fault controller, bound only where the scenario has fault steps
        let has_faults = sc
            .steps
            .iter()
            .any(|s| s.op == nv_stx_scenarios::scenario::Op::Fault);
        let dry_run_faults = args.iter().any(|a| a == "--dry-run-faults");
        let fault_controller = match arg(args, "--fault-controller") {
            None if has_faults => {
                return Err(
                    "the scenario has fault steps: bind the lab fault controller with --fault-controller <path>"
                        .to_owned(),
                );
            }
            None if dry_run_faults => {
                return Err("--dry-run-faults needs --fault-controller <path>".to_owned());
            }
            None => None,
            Some(_) if !has_faults => {
                return Err(
                    "--fault-controller: the scenario has no fault step (class = \"tier-b\" only)"
                        .to_owned(),
                );
            }
            Some(p) => {
                use std::os::unix::fs::PermissionsExt;
                let p = PathBuf::from(p);
                let meta = std::fs::metadata(&p)
                    .map_err(|e| format!("--fault-controller {}: {e}", p.display()))?;
                if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
                    return Err(format!(
                        "--fault-controller {}: not an executable file",
                        p.display()
                    ));
                }
                Some(p)
            }
        };
        // WP-D4-02 task 3: nv-stxctl, bound only where the scenario has ctl steps
        let has_ctl = sc
            .steps
            .iter()
            .any(|s| s.op == nv_stx_scenarios::scenario::Op::Ctl);
        let nvstxctl = match arg(args, "--nvstxctl") {
            None if has_ctl => {
                return Err(
                    "the scenario has ctl steps: bind nv-stxctl with --nvstxctl <path>".to_owned(),
                );
            }
            None if !nvstxctl_args.is_empty() => {
                return Err("--nvstxctl-arg needs --nvstxctl <path>".to_owned());
            }
            None => None,
            Some(_) if !has_ctl => {
                return Err(
                    "--nvstxctl: the scenario has no ctl step (class = \"tier-b\" only)".to_owned(),
                );
            }
            Some(p) => {
                use std::os::unix::fs::PermissionsExt;
                let p = PathBuf::from(p);
                let meta = std::fs::metadata(&p).map_err(|e| format!("--nvstxctl: {e}"))?;
                if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
                    return Err("--nvstxctl: not an executable file".to_owned());
                }
                Some(p)
            }
        };
        let opts = run::Options {
            level,
            target,
            source_revision,
            dev_limitations,
            step_timeout,
            vars,
            mgmt: mgmt_bound,
            host_probes,
            fault_controller,
            dry_run_faults,
            nvstxctl,
            nvstxctl_args: nvstxctl_args.clone(),
            ca_file: arg(args, "--ca").map(PathBuf::from),
        };
        let out = PathBuf::from(arg(args, "--out").ok_or("--out is required")?);
        Ok((sc, bound, opts, out))
    })();
    let (sc, bound, opts, out) = match parsed {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return usage(&format!("runtime: {e}")),
    };
    let o = match &bound {
        Bound::Single(ep) => rt.block_on(run::run(&sc, ep, &opts)),
        Bound::Actors(actors) => match rt.block_on(run::run_actors(&sc, actors, &opts)) {
            Ok(o) => o,
            Err(e) => return usage(&e),
        },
        Bound::None => match rt.block_on(run::run_mgmt_only(&sc, &opts)) {
            Ok(o) => o,
            Err(e) => return usage(&e),
        },
    };
    let written = match run::write(&out, &o) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nv-stx-scenarios scenario: record not written: {e}");
            return ExitCode::from(3);
        }
    };
    let decided = o
        .deciding_step()
        .map(|s| {
            format!(
                " (step {} {} {}: {:?}{})",
                s.step,
                s.op,
                s.key,
                s.result,
                s.detail
                    .as_deref()
                    .map(|d| format!(": {d}"))
                    .unwrap_or_default()
            )
        })
        .unwrap_or_default();
    // cleanup never changes the outcome or the exit code, but a key left behind is always said (run.rs module docs)
    for c in o.left_behind() {
        eprintln!(
            "nv-stx-scenarios scenario: left behind: {} ({})",
            c.key,
            c.detail.as_deref().unwrap_or("not deleted")
        );
    }
    let cleaned = if o.cleanup.is_empty() {
        String::new()
    } else {
        let left = o.left_behind().count();
        format!(
            "; cleanup: {} deleted, {left} left behind",
            o.cleanup.len() - left
        )
    };
    // S5.11: the deny cells by grade, not-available apart from the passes (only a pass shows isolation)
    let cells = if o.cells.is_empty() {
        String::new()
    } else {
        format!("; {}", run::CellCounts::of(&o.cells))
    };
    println!(
        "scenario {}/{}: {:?}{decided}{cleaned}{cells}; record {}",
        sc.code,
        sc.name,
        o.record.outcome,
        written.display()
    );
    match o.record.outcome {
        Outcome::Pass => ExitCode::SUCCESS,
        Outcome::ProductFailure => ExitCode::from(1),
        Outcome::NoData | Outcome::HarnessFailure => ExitCode::from(3),
        Outcome::Unsupported => ExitCode::from(4),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = || {
        eprintln!(
            "usage: nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--nvme-t2-idle-rate <s/s>] [--out <dir>] [--publish]\n       \
             nv-stx-scenarios run-set --set <file> --ssh-config <cfg> [--nvme-t2-idle-rate <s/s>] [--out <dir>]\n       \
             nv-stx-scenarios run-host --plan <plan.json> --ssh-config <cfg> --host-alias <alias> [--out <dir>] [--publish]\n       \
             nv-stx-scenarios publish-out --dir <out-dir>/<run_id>\n       \
             nv-stx-scenarios publish-bundle --name <bundle> <local-path>=<published-name> ...\n       \
             nv-stx-scenarios stage --ssh-config <cfg> --data-mount <m> --dir <m/.../nv-stx-stage-x> <local>=<name> ...\n       \
             nv-stx-scenarios unstage --ssh-config <cfg> --data-mount <m> --dir <m/.../nv-stx-stage-x>\n       \
             {SCENARIO_USAGE}\n       \
             nv-stx-scenarios probes run --config <file.toml>\n       \
             {}",
            nv_stx_scenarios::lab_inventory::USAGE
        );
        ExitCode::from(2)
    };
    let sub = args.get(1).map(String::as_str);
    if sub == Some("scenario") {
        return scenario_cmd(&args);
    }
    // WP-D1-09 task 3: per SEAM-01 §3.20 the probes' results go to stdout; the session token is read from its 0600 file
    if sub == Some("probes") {
        let rest = args.get(2..).unwrap_or_default();
        let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr().lock());
        return ExitCode::from(nv_stx_scenarios::probes::cli(rest, &mut out, &mut err));
    }
    // WP-D4-01 task 3: one card's read-only probe set judged against its platform BOM, written as one run record
    if sub == Some("lab-inventory") {
        let rest = args.get(2..).unwrap_or_default();
        let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr().lock());
        return ExitCode::from(nv_stx_scenarios::lab_inventory::cli(
            rest, &mut out, &mut err,
        ));
    }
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
    if sub == Some("publish-out") {
        let Some(dir) = arg(&args, "--dir") else {
            return usage();
        };
        return match publish_out(std::path::Path::new("."), std::path::Path::new(&dir)) {
            Ok(published) => {
                println!("published {}", published.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("nv-stx-scenarios: not published: {}", e.join("; "));
                ExitCode::from(1)
            }
        };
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
    run_and_report(&plan, &mut t, &args, Vec::new())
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
            "usage: nv-stx-scenarios run-host --plan <plan.json> --ssh-config <cfg> --host-alias <alias> [--guard-device /dev/nvme<N>n<M>] [--out <dir>] [--publish]"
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
    let flag = arg(args, "--guard-device");
    if args.iter().any(|a| a == "--guard-device")
        && flag.as_deref().is_none_or(|v| v.starts_with("--"))
    {
        eprintln!(
            "nv-stx-scenarios: --guard-device needs a /dev/nvme<N>n<M> value; nothing was run"
        );
        return ExitCode::from(2);
    }
    let window = match window_guard_device(&mut plan, &plan_path, flag.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("nv-stx-scenarios: {e}; nothing was run");
            return ExitCode::from(2);
        }
    };
    eprintln!(
        "run-host: {}",
        String::from_utf8_lossy(&window.bytes).trim()
    );
    let facts = match host_preflight(&mut plan, &mut t) {
        Ok(f) => {
            eprintln!(
                "run-host: {alias}: write_cache {}, instance type {:?}, virtualization {}",
                f.write_cache, f.instance_type, f.virtualization
            );
            f
        }
        Err(e) => {
            eprintln!("nv-stx-scenarios: run-host {alias}: {e}; nothing was run");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = cloud_instance_limitation(&plan.dev_limitations, facts.instance_type.as_deref())
    {
        eprintln!("nv-stx-scenarios: run-host {alias}: {e}; nothing was run");
        return ExitCode::from(2);
    }
    run_and_report(&plan, &mut t, args, vec![window])
}

/// The dev limitation every cloud-instance record must carry (D35.4; SEAM-01 INV-WS-54).
const CRASH_CONSISTENCY_ONLY: &str = "crash-consistency-only";

/// D35.4 before any run: on a bed that reports a cloud instance type, the plan must carry `crash-consistency-only`,
/// or its record could never be published. This mirrors `evidence::generic_host_errors` (evidence.rs:722), which keys
/// on the record's `target.instance_type`; the preflight has already refused a bed whose type differs from the plan's,
/// and the runner never adds this label (`evidence::required_dev_limitations`), so the plan's list is the record's.
/// `scenario run --level generic-host` applies the same check to its `--dev-limitation` list.
fn cloud_instance_limitation(
    dev_limitations: &[String],
    instance_type: Option<&str>,
) -> Result<(), String> {
    if instance_type.is_some() && !dev_limitations.iter().any(|d| d == CRASH_CONSISTENCY_ONLY) {
        return Err(format!(
            "plan lacks dev_limitation {CRASH_CONSISTENCY_ONLY} (D35.4: a cloud-instance record must carry it)"
        ));
    }
    Ok(())
}

/// `scenario run`'s generic-host flags, which state the bed's facts: the S3 driver cannot observe them.
const SCENARIO_GENERIC_FLAGS: [&str; 4] = [
    "--instance-type",
    "--host-class",
    "--virtualization",
    "--write-cache",
];

/// `scenario run`'s record target (S1.21 EX-D0-09), checked before any request. At `generic-host` every flag of
/// [`SCENARIO_GENERIC_FLAGS`] is required and in its registered vocabulary, an instance type is a cloud instance so the
/// run must carry `crash-consistency-only` (run-host's D35.4 check, [`cloud_instance_limitation`]), and a virtual host
/// must carry `virtualized-host` (`evidence::generic_host_errors`' rule). At any other level the flags are refused and
/// the target stays `None`, so the real-card and unit records are unchanged and never carry generic-host facts
/// (SEAM-01 INV-WS-54).
fn scenario_generic_target(
    args: &[String],
    level: nv_stx_testkit::evidence::Level,
    dev_limitations: &[String],
) -> Result<Option<nv_stx_testkit::evidence::TargetProfile>, String> {
    use nv_stx_testkit::evidence::{
        HOST_CLASSES, Level, TargetProfile, VIRTUALIZATION, WRITE_CACHE,
    };
    if level != Level::GenericHost {
        if let Some(f) = SCENARIO_GENERIC_FLAGS
            .iter()
            .find(|f| args.iter().any(|a| a == *f))
        {
            return Err(format!(
                "{f} is for --level generic-host only (SEAM-01 INV-WS-54: no generic-host facts on card or unit evidence)"
            ));
        }
        return Ok(None);
    }
    let stated = |flag: &str, vocab: &[&str]| -> Result<String, String> {
        let v = arg(args, flag).ok_or_else(|| format!("--level generic-host needs {flag}"))?;
        if !vocab.is_empty() && !vocab.contains(&v.as_str()) {
            return Err(format!("{flag} `{v}` is not one of {}", vocab.join(", ")));
        }
        Ok(v)
    };
    let instance_type = stated("--instance-type", &[])?;
    if instance_type.is_empty()
        || instance_type.len() > 64
        || !instance_type
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(format!(
            "--instance-type `{instance_type}` is not an instance type (1-64 of [a-z0-9.-])"
        ));
    }
    cloud_instance_limitation(dev_limitations, Some(&instance_type))?;
    let host_class = stated("--host-class", HOST_CLASSES)?;
    let virtualization = stated("--virtualization", VIRTUALIZATION)?;
    let write_cache = stated("--write-cache", WRITE_CACHE)?;
    if virtualization == "virtual" && !dev_limitations.iter().any(|d| d == "virtualized-host") {
        return Err(
            "a virtual generic host must carry dev_limitation `virtualized-host`".to_owned(),
        );
    }
    Ok(Some(TargetProfile {
        host_class: Some(host_class),
        instance_type: Some(instance_type),
        virtualization: Some(virtualization),
        write_cache: Some(write_cache),
        ..TargetProfile::default()
    }))
}

/// Applies `--guard-device` (when given) and re-validates the plan, before any connection. Returns the
/// `window-values.json.raw` blob that records the plan path, the plan's `guard_device` and the device this run uses,
/// so a record whose bytes differ from the committed plan says where.
fn window_guard_device(
    plan: &mut RunPlan,
    plan_path: &str,
    flag: Option<&str>,
) -> Result<Blob, String> {
    let planned = plan.guard.guard_device.clone();
    if let Some(dev) = flag {
        set_guard_device(plan, dev)?;
    }
    // The models were filled from the mapping after `validate_plan`; every other rule is re-checked here, as `execute`
    // does.
    let mut checked = plan.clone();
    checked.guard.instance_store_models.clear();
    validate_plan(&checked, Target::GenericHost)
        .map_err(|e| format!("plan {plan_path} with --guard-device: {}", e.join("; ")))?;
    let v = serde_json::json!({
        "plan": plan_path,
        "plan_guard_device": planned,
        "guard_device": plan.guard.guard_device,
        "source": if flag.is_some() { "--guard-device" } else { "plan" },
    });
    Ok(Blob {
        name: "window-values.json.raw".into(),
        bytes: serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?,
    })
}

/// Executes a validated plan, prints its record and honours `--out` and `--publish`; `extra` blobs are written and
/// published beside the run's own files.
fn run_and_report(
    plan: &RunPlan,
    t: &mut dyn Transport,
    args: &[String],
    extra: Vec<Blob>,
) -> ExitCode {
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
    let mut blobs = run_blobs(plan, &x);
    blobs.extend(extra);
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
    /// The mapping `run-host` uses is embedded, so it works off the build tree; the embed is byte-identical to the
    /// committed file read from the tree, and it yields the instance-store model the beds report.
    #[test]
    fn embedded_mapping_is_the_committed_file() {
        let committed = std::fs::read_to_string(mapping_path()).unwrap();
        assert_eq!(EC2_MAPPING_TEXT, committed);
        assert_eq!(
            instance_store_models(EC2_MAPPING_TEXT),
            Ok(vec!["Amazon EC2 NVMe Instance Storage".to_owned()])
        );
    }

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
        // the facts half; the model half is `host_preflight_reads_the_guard_model_and_lists_namespaces`
        let p = |s: &str| parse_host_preflight(&format!("model_absent=1\n{s}")).map(|x| x.facts);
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

    const IS_RAW: &str = "Amazon EC2 NVMe Instance Storage        ";
    const EBS_RAW: &str = "Amazon Elastic Block Store              ";

    #[test]
    fn host_preflight_reads_the_guard_model_and_lists_namespaces() {
        let out = format!(
            "write_cache=write through\nmodel={IS_RAW}\nns=nvme0n1 {EBS_RAW}\nns=nvme1n1 {IS_RAW}\nvirt=amazon\n"
        );
        let pf = parse_host_preflight(&out).unwrap();
        assert_eq!(
            pf.guard_model.as_deref(),
            Some("Amazon EC2 NVMe Instance Storage")
        );
        assert_eq!(
            pf.namespaces,
            vec![
                (
                    "nvme0n1".to_owned(),
                    "Amazon Elastic Block Store".to_owned()
                ),
                (
                    "nvme1n1".to_owned(),
                    "Amazon EC2 NVMe Instance Storage".to_owned()
                ),
            ]
        );
        assert_eq!(
            parse_host_preflight("write_cache_absent=1\nmodel_absent=1\n")
                .unwrap()
                .guard_model,
            None
        );
        // DENY: no model answer, both answers, a repeated model, a namespace that is not nvme<N>n<M>
        for bad in [
            "write_cache_absent=1\n".to_owned(),
            "write_cache_absent=1\nmodel=A\nmodel_absent=1\n".to_owned(),
            "write_cache_absent=1\nmodel=A\nmodel=B\n".to_owned(),
            format!("write_cache_absent=1\nmodel=A\nns=sda {EBS_RAW}\n"),
            format!("write_cache_absent=1\nmodel=A\nns=../x {EBS_RAW}\n"),
        ] {
            assert!(parse_host_preflight(&bad).is_err(), "{bad:?}");
        }
    }

    /// `--guard-device` replaces the guard device and the workload's exact tokens only, before any connection, and
    /// records where the run differs from the committed plan.
    #[test]
    fn guard_device_window_value_replaces_exact_tokens_and_is_recorded() {
        let path = runs_dir().join("d35-md-tikv-pd-fit-generic-arm64-1.plan.json");
        let path = path.to_str().unwrap();
        let mut g = read_plan(path).unwrap();
        interim_provenance(&mut g);
        assert_eq!(g.guard.guard_device.as_deref(), Some("/dev/nvme1n1"));
        g.guard.workload.push("/dev/nvme1n1p1".into());
        g.guard.workload.push("x/dev/nvme1n1".into());
        let before = g.guard.workload.clone();
        // PRESERVE: the arm64 bed's instance store; the plan stays valid, and the blob records both values
        let mut ok = g.clone();
        let blob = window_guard_device(&mut ok, path, Some("/dev/nvme0n1")).unwrap();
        assert_eq!(ok.guard.guard_device.as_deref(), Some("/dev/nvme0n1"));
        for (b, a) in before.iter().zip(&ok.guard.workload) {
            if b == "/dev/nvme1n1" {
                assert_eq!(a, "/dev/nvme0n1");
            } else {
                assert_eq!(a, b, "only exact tokens change");
            }
        }
        assert!(ok.guard.workload.iter().any(|a| a == "/dev/nvme0n1"));
        assert_eq!(blob.name, "window-values.json.raw");
        let v: serde_json::Value = serde_json::from_slice(&blob.bytes).unwrap();
        assert_eq!(v["plan_guard_device"], "/dev/nvme1n1");
        assert_eq!(v["guard_device"], "/dev/nvme0n1");
        assert_eq!(v["source"], "--guard-device");
        // without the flag: the plan's value, recorded as such
        let mut same = g.clone();
        let blob = window_guard_device(&mut same, path, None).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&blob.bytes).unwrap();
        assert_eq!(
            (v["guard_device"].as_str(), v["source"].as_str()),
            (Some("/dev/nvme1n1"), Some("plan"))
        );
        assert_eq!(same.guard.workload, before);
        // DENY: a partition, another directory, shell text; nothing changes
        for bad in ["/dev/nvme0n1p1", "/dev/sda", "/dev/nvme0n1;id", "nvme0n1"] {
            let mut b = g.clone();
            assert!(
                window_guard_device(&mut b, path, Some(bad)).is_err(),
                "{bad}"
            );
            assert_eq!(b.guard.guard_device.as_deref(), Some("/dev/nvme1n1"));
        }
    }

    /// A scripted bed whose guard namespace has `model` and whose namespaces are `listing`.
    fn model_bed(model: &str, listing: &str) -> Bed {
        let out = format!(
            "write_cache=write through\nmodel={model}\n{listing}product_name=i8g.2xlarge\nvirt=amazon\n"
        );
        Bed {
            out: Box::leak(out.into_boxed_str()),
            status: Some(0),
            calls: 0,
        }
    }

    /// The preflight refuses a guard device that is not instance store on this bed (by the mapping-filled models),
    /// before anything starts, and names the device to pass; the instance-store device passes.
    #[test]
    fn host_preflight_refuses_a_guard_device_that_is_not_instance_store() {
        let path = runs_dir().join("d35-md-tikv-pd-fit-generic-arm64-1.plan.json");
        let mut g = read_plan(path.to_str().unwrap()).unwrap();
        interim_provenance(&mut g);
        apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
        let arm64 = format!("ns=nvme0n1 {IS_RAW}\nns=nvme1n1 {EBS_RAW}\n");
        // DENY: the arm64 plan's nvme1n1 is the EBS root there; the refusal names nvme0n1 and fills nothing
        let mut bad = g.clone();
        let e = host_preflight(&mut bad, &mut model_bed(EBS_RAW, &arm64)).unwrap_err();
        assert!(e.contains("is ebs on this bed"), "{e}");
        assert!(e.contains("pass --guard-device /dev/nvme0n1"), "{e}");
        assert_eq!(bad.target.as_ref().unwrap().write_cache, None);
        // DENY: an unknown or unreadable model; and the instance-store model with an empty mapping
        let e = host_preflight(&mut g.clone(), &mut model_bed("Other NVMe", &arm64)).unwrap_err();
        assert!(e.contains("is unknown on this bed"), "{e}");
        let mut unread = model_bed("", &arm64);
        unread.out = Box::leak(
            unread
                .out
                .replace("model=\n", "model_absent=1\n")
                .into_boxed_str(),
        );
        assert!(
            host_preflight(&mut g.clone(), &mut unread)
                .unwrap_err()
                .contains("unreadable")
        );
        let mut empty = g.clone();
        apply_instance_store_models(&mut empty, Vec::new());
        let e = host_preflight(&mut empty, &mut model_bed(IS_RAW, &arm64)).unwrap_err();
        assert!(e.contains("no instance-store namespace"), "{e}");
        // PRESERVE: the instance-store model passes and fills write_cache
        let mut ok = g.clone();
        host_preflight(&mut ok, &mut model_bed(IS_RAW, &arm64)).unwrap();
        assert_eq!(
            ok.target.as_ref().unwrap().write_cache.as_deref(),
            Some("disabled")
        );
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
            // as `load_host_plan` fills them from the mapping (phase 0a's string)
            apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
            let it = g.target.as_ref().unwrap().instance_type.clone().unwrap();
            let out: &'static str = Box::leak(
                format!("write_cache=write back\nmodel={IS_RAW}\nproduct_name={it}\nvirt=amazon\n")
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
            // every rule but the fill-only models field, as `execute` checks it
            let mut checked = ok.clone();
            checked.guard.instance_store_models.clear();
            assert_eq!(
                validate_plan(&checked, Target::GenericHost),
                Ok(()),
                "{path}"
            );
            // DENY: another instance type, a metal verdict, a failed preflight, an absent device
            for (out, status) in [
                (
                    "write_cache=write back\nmodel=Amazon EC2 NVMe Instance Storage\nproduct_name=i4i.metal\nvirt=amazon\n",
                    Some(0),
                ),
                (
                    "write_cache=write back\nmodel=Amazon EC2 NVMe Instance Storage\nproduct_name=i8g.2xlarge\nvirt=none\n",
                    Some(0),
                ),
                (
                    "write_cache=write back\nmodel=Amazon EC2 NVMe Instance Storage\nproduct_name=i8g.2xlarge\nvirt=amazon\n",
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
                name: "result.json.raw".into(),
                bytes: b"{\"end\":1}".to_vec(),
            },
            Blob {
                name: "build-provenance.json.raw".into(),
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
            std::fs::read(dir.join("r1/result.json.raw")).unwrap(),
            blobs[0].bytes
        );
        assert!(dir.join("r1/build-provenance.json.raw").is_file());
        // DENY: a bare .json blob (it would be read as a record by `evidence validate`).
        let bare = [Blob {
            name: "result.json".into(),
            bytes: b"{}".to_vec(),
        }];
        assert!(write_out(&dir.join("r3"), "{}", &bare).is_err());
        assert!(!dir.join("r3/result.json").exists());
        // DENY: a blob name that is a path never writes outside the run directory.
        let bad = [Blob {
            name: "../escape".into(),
            bytes: vec![1],
        }];
        assert!(write_out(&dir.join("r2"), "{}", &bad).is_err());
        assert!(!dir.join("escape").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The SEAM-01 valid run-record fixture as an unpublished `--out` record named `run_id`.
    fn out_record(run_id: &str) -> String {
        use nv_stx_testkit::evidence::parse;
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/evidence/fixtures/run-record.valid.json");
        let mut r =
            parse(&serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()).unwrap();
        r.run_id = run_id.to_owned();
        r.raw_results.clear();
        r.secrets_removed = false;
        serde_json::to_string_pretty(&r).unwrap()
    }

    fn out_blobs() -> [Blob; 2] {
        [
            Blob {
                name: "samples.jsonl".into(),
                bytes: b"{\"t\":1}\n{\"t\":2}\n".to_vec(),
            },
            Blob {
                name: "result.json.raw".into(),
                bytes: b"{\"end\":1}".to_vec(),
            },
        ]
    }

    fn scratch(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let base =
            std::env::temp_dir().join(format!("nvstx-publish-out-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (out, root) = (base.join("out"), base.join("root"));
        std::fs::create_dir_all(&root).unwrap();
        (out, root)
    }

    /// ALLOW: a run written with `--out` publishes; the record validates, names every blob in `raw_results` with its
    /// digest, and `secrets_removed` is true; the blobs land byte-exact and the source stays as it was.
    #[test]
    fn publish_out_publishes_a_run_written_with_out() {
        use nv_stx_testkit::evidence::{parse, validate};
        let (out, root) = scratch("allow");
        let blobs = out_blobs();
        let src = out.join("fx-publish-out");
        write_out(&src, &out_record("fx-publish-out"), &blobs).unwrap();
        let dir = publish_out(&root, &src).unwrap();
        assert_eq!(dir, root.join("evidence/runs/fx-publish-out"));
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("run-record.json")).unwrap())
                .unwrap();
        let rec = parse(&v).unwrap();
        let verdict = validate(&rec);
        assert!(verdict.is_valid(), "{:?}", verdict.errors);
        assert!(rec.secrets_removed);
        let mut paths: Vec<&str> = rec.raw_results.iter().map(|r| r.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "evidence/runs/fx-publish-out/result.json.raw",
                "evidence/runs/fx-publish-out/samples.jsonl"
            ]
        );
        for b in &blobs {
            assert_eq!(std::fs::read(dir.join(&b.name)).unwrap(), b.bytes);
            let r = rec.raw_results.iter().find(|r| r.path.ends_with(&b.name));
            assert_eq!(r.unwrap().bytes, b.bytes.len() as u64);
        }
        assert!(!dir.join("run-record.unpublished.json").exists());
        assert!(src.join("run-record.unpublished.json").is_file());
        // DENY: a second publish of the same run never rewrites it.
        assert!(publish_out(&root, &src).is_err());
        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }

    /// DENY: a record whose run_id is not the directory's name, a subdirectory, a symlink or a missing record is
    /// refused, and nothing is created under the root.
    #[test]
    fn publish_out_refuses_mismatch_subdir_symlink_and_missing_record() {
        let (out, root) = scratch("deny");
        let mismatch = out.join("other-name");
        write_out(&mismatch, &out_record("fx-publish-out"), &out_blobs()).unwrap();
        let e = publish_out(&root, &mismatch).unwrap_err();
        assert!(e[0].contains("is not the directory name"), "{e:?}");

        let subdir = out.join("fx-subdir");
        write_out(&subdir, &out_record("fx-subdir"), &out_blobs()).unwrap();
        std::fs::create_dir(subdir.join("lfs")).unwrap();
        let e = publish_out(&root, &subdir).unwrap_err();
        assert!(e.iter().any(|m| m.contains("not a regular file")), "{e:?}");

        let link = out.join("fx-link");
        write_out(&link, &out_record("fx-link"), &out_blobs()).unwrap();
        std::os::unix::fs::symlink(link.join("samples.jsonl"), link.join("alias")).unwrap();
        let e = publish_out(&root, &link).unwrap_err();
        assert!(e.iter().any(|m| m.contains("not a regular file")), "{e:?}");

        let missing = out.join("fx-missing");
        std::fs::create_dir_all(&missing).unwrap();
        assert!(publish_out(&root, &missing).is_err());

        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            0,
            "nothing written"
        );
        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }

    /// SEAM-01 0.65: the runner never emits a bare `.json` blob; the guard result, bound build records and the
    /// provenance block are published as `.json.raw`, byte-exact, and other names are unchanged.
    #[test]
    fn run_blobs_publish_raw_json_as_json_raw() {
        let plan = read_plan(
            runs_dir()
                .join("cg-qual-r1-positive.json")
                .to_str()
                .unwrap(),
        )
        .unwrap();
        assert!(
            plan.provenance.is_some(),
            "the fixture plan carries provenance"
        );
        let x = nv_stx_testkit::runner::Execution {
            files: vec![
                ("result.json".into(), b"{\"end\":1}".to_vec()),
                ("samples.jsonl".into(), b"{}\n".to_vec()),
                ("workload.stdout".into(), b"ok\n".to_vec()),
                ("build-record-agent.v1.json".into(), b"{}".to_vec()),
            ],
            ..Default::default()
        };
        let blobs = run_blobs(&plan, &x);
        let names: Vec<&str> = blobs.iter().map(|b| b.name.as_str()).collect();
        assert!(!names.iter().any(|n| n.ends_with(".json")), "{names:?}");
        assert_eq!(
            names,
            [
                "result.json.raw",
                "samples.jsonl",
                "workload.stdout",
                "build-record-agent.v1.json.raw",
                "build-provenance.json.raw"
            ]
        );
        assert_eq!(blobs[0].bytes, b"{\"end\":1}", "byte-exact");
        // And every one of them passes write_out.
        let dir = std::env::temp_dir().join(format!("nvstx-scenarios-raw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(write_out(&dir, "{}", &blobs).is_ok());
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

    /// WP-D0-03's real-target check ("one read-only probe run recorded end to end and validated") runs inside the
    /// T1-37 bed session (XO, 3 November 2026), from the two committed definitions. Each is a WP-D0-03 qualification
    /// plan, read-only (no data disk; the workload is `host-facts facts`), probes the clock before and after, and
    /// targets its architecture's T1-37 storage type as the pre-registration's bed table names it (an independent
    /// source: the table, not the plan). The probe program's staged path is the one the bed README's step stages, so
    /// the plan and the runbook cannot drift apart.
    #[test]
    fn wp_d0_03_probe_plans_are_read_only_and_target_the_t1_37_storage_hosts() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let prereg =
            std::fs::read_to_string(root.join("benchmarks/d36-raw-s3/t1/PREREGISTRATION.md"))
                .unwrap();
        let runbook =
            std::fs::read_to_string(root.join("benchmarks/d36-raw-s3/t1/bed/README.md")).unwrap();
        let storage_type = |arch: &str| -> String {
            let row = prereg
                .lines()
                .find(|l| l.starts_with(&format!("| T1-37 {arch} |")))
                .unwrap_or_else(|| panic!("PREREGISTRATION has no T1-37 {arch} row"));
            row.split('|')
                .nth(2)
                .unwrap()
                .trim()
                .trim_matches('`')
                .to_owned()
        };
        // step 3 of the bed README's WP-D0-03 step: it must stage each pair's own build (nv-stx6's review of #483)
        let step3 = {
            let s = runbook
                .find("3. **Stage the probe program.**")
                .expect("bed README step 3");
            let e = runbook[s..]
                .find("4. **Session plan.**")
                .expect("bed README step 4");
            runbook[s..s + e]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        for (arch, triple, machine, other) in [
            (
                "x86_64",
                "x86_64-unknown-linux-gnu",
                "x86_64",
                "aarch64-unknown-linux-gnu",
            ),
            (
                "arm64",
                "aarch64-unknown-linux-gnu",
                "aarch64",
                "x86_64-unknown-linux-gnu",
            ),
        ] {
            // the pair's own clause (up to its comma) names its own build, never the other pair's (nv-stx6)
            let clause = step3
                .split(&format!("the {arch} pair "))
                .nth(1)
                .and_then(|r| r.split(',').next())
                .unwrap_or_else(|| {
                    panic!("{arch}: bed README step 3 has no `the {arch} pair` clause")
                });
            assert!(
                clause.contains(&format!("`{triple}`")) && !clause.contains(other),
                "{arch}: bed README step 3 does not give the {arch} pair the {triple} build: {clause}"
            );
            assert!(
                step3.contains(&format!("`{machine}` ({arch} pair)")),
                "{arch}: bed README step 3 does not require `uname -m` {machine} for the {arch} pair"
            );
            let path = root.join(format!(
                "benchmarks/dev0/runs/dev0-wp-d0-03-probe-generic-{arch}-1.plan.json"
            ));
            let path = path.to_str().unwrap();
            let plan = read_plan(path).unwrap();
            // a definition: run-host refuses it for its missing build provenance only; with provenance it is a valid
            // generic-host plan, the matching bed's preflight admits it and another instance type is refused
            let err = load_host_plan(path).unwrap_err();
            assert!(err.contains("needs build provenance"), "{arch}: {err}");
            let mut g = plan.clone();
            interim_provenance(&mut g);
            assert_eq!(validate_plan(&g, Target::GenericHost), Ok(()), "{arch}");
            apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
            let it = plan.target.as_ref().unwrap().instance_type.clone().unwrap();
            for (product, admitted) in [(it.as_str(), true), ("i4i.2xlarge", false)] {
                let out: &'static str = Box::leak(
                    format!("write_cache=write back\nmodel={IS_RAW}\nproduct_name={product}\nvirt=amazon\n")
                        .into_boxed_str(),
                );
                let mut bed = Bed {
                    out,
                    status: Some(0),
                    calls: 0,
                };
                let mut p = g.clone();
                assert_eq!(
                    host_preflight(&mut p, &mut bed).is_ok(),
                    admitted,
                    "{arch} on {product}"
                );
            }
            assert_eq!(
                plan.purpose,
                nv_stx_testkit::evidence::Purpose::Qualification
            );
            assert_eq!(plan.qualifies, vec!["WP-D0-03".to_owned()]);
            assert!(plan.ct_ids.is_empty());
            assert!(plan.level.is_generic_host());
            // read-only: no data disk, no unit stopped or created, and the workload only reads host facts
            assert!(!plan.guard.uses_data_disk, "{arch}: uses the data disk");
            assert!(plan.guard.data_mount.is_none());
            assert!(plan.guard.stop_units.is_empty() && plan.guard.created_units.is_empty());
            assert_eq!(plan.guard.workload[..2], ["./host-facts", "facts"]);
            let names: Vec<&str> = plan.artifacts.iter().map(|a| a.name.as_str()).collect();
            assert_eq!(names, ["card-guard", "host-facts"]);
            assert!(
                plan.artifacts.iter().all(|a| a.local.contains(triple)),
                "{arch}: an artifact is not built for {triple}"
            );
            // a definition: the session binds its build records; without them run-host refuses it
            assert!(plan.provenance.is_none());
            assert!(plan.artifacts.iter().all(|a| a.build_record.is_none()));
            // the target's own probe, before and after the workload; no pin until a reporter exists (WP-D0-04/-05)
            assert!(plan.pin.is_none());
            assert_eq!(plan.probes.len(), 1);
            assert_eq!(
                plan.probes[0].name,
                nv_stx_testkit::runner::ProbeName::ClockPreflight
            );
            let probe = &plan.probes[0].argv;
            assert_eq!(probe[1], "clock-preflight");
            assert!(
                !probe[0].starts_with(&plan.scratch_dir),
                "{arch}: the probe runs before the copy, so it cannot live in the scratch directory"
            );
            assert!(
                runbook.contains(probe[0].as_str()),
                "{arch}: the bed README does not stage {}",
                probe[0]
            );
            assert_eq!(
                plan.target.as_ref().unwrap().instance_type.as_deref(),
                Some(storage_type(arch).as_str()),
                "{arch}: not the T1-37 storage type"
            );
        }
    }

    /// D35.4 before any run: the S1.19 `-2` probe plan on its i7ie.2xlarge bed. DENY: without `crash-consistency-only`
    /// the check refuses after the read-only preflight, the only bed call (the run itself never starts). ALLOW: the
    /// committed plan, which carries it, passes; a bed that reports no instance type does not need it.
    #[test]
    fn run_host_refuses_a_cloud_instance_plan_without_crash_consistency_only() {
        assert!(
            nv_stx_testkit::evidence::DEV_LIMITATIONS.contains(&CRASH_CONSISTENCY_ONLY),
            "the label is the registered one"
        );
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../benchmarks/dev0/runs/dev0-wp-d0-03-probe-generic-x86_64-2.plan.json");
        let mut g = read_plan(path.to_str().unwrap()).unwrap();
        interim_provenance(&mut g);
        apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
        let it = g.target.as_ref().unwrap().instance_type.clone().unwrap();
        let out: &'static str = Box::leak(
            format!("write_cache=write back\nmodel={IS_RAW}\nproduct_name={it}\nvirt=amazon\n")
                .into_boxed_str(),
        );
        // DENY
        let mut lacking = g.clone();
        lacking
            .dev_limitations
            .retain(|d| d != CRASH_CONSISTENCY_ONLY);
        let mut bed = Bed {
            out,
            status: Some(0),
            calls: 0,
        };
        let facts = host_preflight(&mut lacking, &mut bed).unwrap();
        assert_eq!(facts.instance_type.as_deref(), Some(it.as_str()));
        let e = cloud_instance_limitation(&lacking.dev_limitations, facts.instance_type.as_deref())
            .unwrap_err();
        assert_eq!(
            e,
            "plan lacks dev_limitation crash-consistency-only (D35.4: a cloud-instance record must carry it)"
        );
        assert_eq!(bed.calls, 1, "only the read-only preflight reached the bed");
        // ALLOW
        let mut carrying = g.clone();
        let mut bed = Bed {
            out,
            status: Some(0),
            calls: 0,
        };
        let facts = host_preflight(&mut carrying, &mut bed).unwrap();
        assert_eq!(
            cloud_instance_limitation(&carrying.dev_limitations, facts.instance_type.as_deref()),
            Ok(())
        );
        assert_eq!(
            cloud_instance_limitation(&lacking.dev_limitations, None),
            Ok(())
        );
    }

    /// S1.21 EX-D0-09: `scenario run --level generic-host`'s target, checked before any request. DENY: no instance
    /// type, a cloud instance type without `crash-consistency-only` (run-host's exact D35.4 wording), a virtual host
    /// without `virtualized-host`, an unregistered host class, and a generic-host flag at a card or unit level.
    /// PRESERVE: the card and unit levels without the flags keep `target: None`.
    #[test]
    fn scenario_generic_target_states_the_bed_and_refuses_a_cloud_run_without_crash_consistency_only()
     {
        use nv_stx_testkit::evidence::Level;
        let argv = |extra: &[&str]| -> Vec<String> {
            ["scenario", "run", "s.toml"]
                .iter()
                .chain(extra)
                .map(|s| (*s).to_owned())
                .collect()
        };
        let full = argv(&[
            "--instance-type",
            "i7ie.2xlarge",
            "--host-class",
            "generic-x86_64-nvme",
            "--virtualization",
            "virtual",
            "--write-cache",
            "not-exposed",
        ]);
        let both: Vec<String> = vec![CRASH_CONSISTENCY_ONLY.into(), "virtualized-host".into()];
        // DENY: no instance type
        let no_type = argv(&[
            "--host-class",
            "generic-x86_64-nvme",
            "--virtualization",
            "metal",
            "--write-cache",
            "enabled",
        ]);
        assert_eq!(
            scenario_generic_target(&no_type, Level::GenericHost, &both).unwrap_err(),
            "--level generic-host needs --instance-type"
        );
        // DENY: a cloud instance without crash-consistency-only, in run-host's words
        assert_eq!(
            scenario_generic_target(&full, Level::GenericHost, &["virtualized-host".into()])
                .unwrap_err(),
            "plan lacks dev_limitation crash-consistency-only (D35.4: a cloud-instance record must carry it)"
        );
        // DENY: virtual without virtualized-host; an unregistered host class
        assert!(
            scenario_generic_target(&full, Level::GenericHost, &[CRASH_CONSISTENCY_ONLY.into()])
                .unwrap_err()
                .contains("virtualized-host")
        );
        let mut riscv = full.clone();
        riscv[6] = "generic-riscv".into();
        assert!(
            scenario_generic_target(&riscv, Level::GenericHost, &both)
                .unwrap_err()
                .contains("--host-class `generic-riscv`")
        );
        // DENY: generic-host facts never go on a card or unit record
        for level in [Level::RealCard, Level::Unit] {
            assert!(
                scenario_generic_target(&full, level, &both)
                    .unwrap_err()
                    .contains("--level generic-host only")
            );
        }
        // ALLOW: the stated facts become the record's target
        let t = scenario_generic_target(&full, Level::GenericHost, &both)
            .unwrap()
            .unwrap();
        assert_eq!(t.instance_type.as_deref(), Some("i7ie.2xlarge"));
        assert_eq!(t.host_class.as_deref(), Some("generic-x86_64-nvme"));
        assert_eq!(t.virtualization.as_deref(), Some("virtual"));
        assert_eq!(t.write_cache.as_deref(), Some("not-exposed"));
        assert_eq!(t.card_model, None);
        // PRESERVE: the card and unit levels, without the flags, are unchanged
        for level in [Level::RealCard, Level::Unit] {
            assert_eq!(scenario_generic_target(&argv(&[]), level, &[]), Ok(None));
        }
    }

    /// D35.4: every committed dev0 generic plan runs on a cloud instance and carries `crash-consistency-only`, so a
    /// new or regenerated plan cannot drop it (S1.19 stage 0's records were unpublishable without it, 18 Nov 2026).
    #[test]
    fn dev0_generic_plans_carry_crash_consistency_only() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0/runs");
        let mut seen = 0;
        for ent in std::fs::read_dir(&dir).unwrap() {
            let name = ent.unwrap().file_name().into_string().unwrap();
            if !(name.contains("generic") && name.ends_with(".plan.json")) {
                continue;
            }
            let plan = read_plan(dir.join(&name).to_str().unwrap()).unwrap();
            assert!(
                plan.target
                    .as_ref()
                    .and_then(|t| t.instance_type.as_ref())
                    .is_some(),
                "{name}: a dev0 generic plan targets a cloud instance type"
            );
            assert!(
                plan.dev_limitations
                    .iter()
                    .any(|d| d == CRASH_CONSISTENCY_ONLY),
                "{name}: lacks dev_limitation crash-consistency-only (D35.4)"
            );
            seen += 1;
        }
        assert!(
            seen >= 4,
            "found {seen} dev0 generic plans, expected at least 4"
        );
    }

    /// WP-D0-03's real-target check on the S1.19 generic EC2 node (lane nv-stx2, 15 November 2026). The T1-37 plans pin
    /// i4i.16xlarge, which no bed in use runs, and the runner refuses any other instance type (`runner.rs`). The `-2`
    /// x86_64 plan is the `-1` definition with only its run id, scratch paths, topology name and target type changed.
    /// Its target is the S1.19 session's node as the approval register's row names it, an independent source.
    #[test]
    fn wp_d0_03_probe_plan_2_targets_the_s119_node_and_is_read_only() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let dir = root.join("benchmarks/dev0/runs");
        let one = read_plan(
            dir.join("dev0-wp-d0-03-probe-generic-x86_64-1.plan.json")
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let path = dir.join("dev0-wp-d0-03-probe-generic-x86_64-2.plan.json");
        let path = path.to_str().unwrap();
        let two = read_plan(path).unwrap();
        // the target: the S1.19 row's "One <type> node"
        let register =
            std::fs::read_to_string(root.join("benchmarks/m0/APPROVAL-REGISTER.md")).unwrap();
        let row = register
            .lines()
            .find(|l| l.contains("PR/register-s119-x86-session"))
            .expect("the S1.19 x86 session row is in the approval register");
        let words: Vec<&str> = row.split_whitespace().collect();
        let node_type = words
            .windows(3)
            .find(|w| w[0] == "One" && w[2] == "node")
            .map(|w| w[1])
            .expect("the S1.19 row names `One <type> node`");
        let it = two.target.as_ref().unwrap().instance_type.clone().unwrap();
        assert_eq!(it, node_type, "the -2 plan does not target the S1.19 node");
        // a definition like -1: refused for missing provenance only; with provenance valid, and the preflight admits
        // the S1.19 node's type and refuses another
        let err = load_host_plan(path).unwrap_err();
        assert!(err.contains("needs build provenance"), "{err}");
        let mut g = two.clone();
        interim_provenance(&mut g);
        assert_eq!(validate_plan(&g, Target::GenericHost), Ok(()));
        apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
        for (product, admitted) in [(it.as_str(), true), ("i4i.16xlarge", false)] {
            let out: &'static str = Box::leak(
                format!(
                    "write_cache=write back\nmodel={IS_RAW}\nproduct_name={product}\nvirt=amazon\n"
                )
                .into_boxed_str(),
            );
            let mut bed = Bed {
                out,
                status: Some(0),
                calls: 0,
            };
            let mut p = g.clone();
            assert_eq!(
                host_preflight(&mut p, &mut bed).is_ok(),
                admitted,
                "-2 on {product}"
            );
        }
        // the same read-only probe as -1: only the run id, scratch paths, topology and target differ
        assert_eq!(two.run_id, "dev0-wp-d0-03-probe-generic-x86_64-2");
        assert_eq!(two.qualifies, one.qualifies);
        assert_eq!(two.purpose, one.purpose);
        assert!(two.level.is_generic_host());
        assert!(!two.guard.uses_data_disk && two.guard.data_mount.is_none());
        assert!(two.guard.stop_units.is_empty() && two.guard.created_units.is_empty());
        assert_eq!(two.guard.workload[..2], ["./host-facts", "facts"]);
        assert_eq!(two.probes.len(), 1);
        assert_eq!(two.probes[0].argv, one.probes[0].argv);
        assert!(two.pin.is_none() && two.provenance.is_none());
        let rename = |s: &str| s.replace("x86_64-1", "x86_64-2");
        assert_eq!(two.scratch_dir, rename(&one.scratch_dir));
        let names = |p: &nv_stx_testkit::runner::RunPlan| {
            p.artifacts
                .iter()
                .map(|a| (a.name.clone(), a.local.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&two), names(&one));
        assert_eq!(
            two.target.as_ref().unwrap().host_class,
            one.target.as_ref().unwrap().host_class
        );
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

    /// WP-D0-01 (S1.1) generic baseline as one guarded plan (lane nv-stx2, 15 November 2026): the EC2 runbook's §3
    /// steps 2-4 and 6 (`tests/benchmarks/m0/EC2-RUNBOOK.md`) in its order, on the S1.19 session's node before any core
    /// is installed. The clock (step 1) is the plan's own probe. Its target is the S1.19 row's node (the register, an
    /// independent source), its inline mapping is main's EC2 mapping, and the workload only reads the host and writes
    /// under its own scratch directory.
    #[test]
    fn wp_d0_01_baseline_plan_follows_the_ec2_runbook_and_is_read_only() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let dir = root.join("benchmarks/dev0/runs");
        let path = dir.join("dev0-wp-d0-01-baseline-generic-x86_64-1.plan.json");
        let path = path.to_str().unwrap();
        let plan = read_plan(path).unwrap();
        let probe_plan = read_plan(
            dir.join("dev0-wp-d0-03-probe-generic-x86_64-1.plan.json")
                .to_str()
                .unwrap(),
        )
        .unwrap();
        // the target: the S1.19 row's "One <type> node"
        let register =
            std::fs::read_to_string(root.join("benchmarks/m0/APPROVAL-REGISTER.md")).unwrap();
        let row = register
            .lines()
            .find(|l| l.contains("PR/register-s119-x86-session"))
            .expect("the S1.19 x86 session row is in the approval register");
        let words: Vec<&str> = row.split_whitespace().collect();
        let node_type = words
            .windows(3)
            .find(|w| w[0] == "One" && w[2] == "node")
            .map(|w| w[1])
            .expect("the S1.19 row names `One <type> node`");
        let it = plan.target.as_ref().unwrap().instance_type.clone().unwrap();
        assert_eq!(
            it, node_type,
            "the baseline plan does not target the S1.19 node"
        );
        // a definition: refused for missing provenance only; with provenance valid, and the preflight admits the
        // node's type and refuses another
        let err = load_host_plan(path).unwrap_err();
        assert!(err.contains("needs build provenance"), "{err}");
        let mut g = plan.clone();
        interim_provenance(&mut g);
        assert_eq!(validate_plan(&g, Target::GenericHost), Ok(()));
        apply_instance_store_models(&mut g, vec!["Amazon EC2 NVMe Instance Storage".into()]);
        for (product, admitted) in [(it.as_str(), true), ("c7i.16xlarge", false)] {
            let out: &'static str = Box::leak(
                format!(
                    "write_cache=write back\nmodel={IS_RAW}\nproduct_name={product}\nvirt=amazon\n"
                )
                .into_boxed_str(),
            );
            let mut bed = Bed {
                out,
                status: Some(0),
                calls: 0,
            };
            let mut p = g.clone();
            assert_eq!(
                host_preflight(&mut p, &mut bed).is_ok(),
                admitted,
                "baseline on {product}"
            );
        }
        assert_eq!(plan.qualifies, vec!["WP-D0-01".to_owned()]);
        assert!(plan.ct_ids.is_empty() && plan.level.is_generic_host());
        assert!(plan.pin.is_none() && plan.provenance.is_none());
        // the clock first (runbook step 1): the same staged clock-preflight probe as WP-D0-03's
        assert_eq!(plan.probes.len(), 1);
        assert_eq!(plan.probes[0].argv, probe_plan.probes[0].argv);
        let names = |p: &nv_stx_testkit::runner::RunPlan| {
            p.artifacts
                .iter()
                .map(|a| (a.name.clone(), a.local.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&plan), names(&probe_plan));
        // read-only: no data disk, no unit, no root, nothing that changes a device or a mount
        let gd = &plan.guard;
        assert!(!gd.uses_data_disk && gd.data_mount.is_none());
        assert!(gd.stop_units.is_empty() && gd.created_units.is_empty());
        assert_eq!(gd.workload.len(), 3);
        assert_eq!(gd.workload[..2], ["/bin/sh", "-c"]);
        let sh = gd.workload[2].as_str();
        for bad in [
            "sudo",
            "mkfs",
            "mount",
            "wipefs",
            "dd ",
            "rm ",
            "systemctl",
            "losetup",
            "parted",
            "nvme ",
            "chown",
            "chmod",
            "tee",
        ] {
            assert!(!sh.contains(bad), "the baseline workload runs `{bad}`");
        }
        let out = format!("{}/out", plan.scratch_dir);
        assert!(sh.starts_with(&format!("set -u; O={out}; ")), "{sh}");
        // every redirect writes under $O (the scratch directory's out/)
        for (i, _) in sh.match_indices('>') {
            let target = sh[i + 1..].trim_start_matches('>').trim_start();
            assert!(
                target.starts_with("$O/") || target.starts_with("$M") || target.starts_with("&1"),
                "a redirect outside the scratch directory: {}",
                &target[..target.len().min(40)]
            );
        }
        // the inline mapping is main's EC2 mapping
        let mapping = std::fs::read_to_string(
            root.join("../schemas/config/presets/ec2-generic-host.v1.toml"),
        )
        .unwrap();
        let line = mapping
            .lines()
            .find(|l| l.starts_with("instance_store_model_strings"))
            .expect("main's EC2 mapping line");
        assert!(
            sh.contains(&format!("'{line}' > $M")),
            "the inline mapping is not main's: {line}"
        );
        // the runbook's order: health pre, facts, classify every namespace, snapshot, idle, snapshot, snapdiff, health post
        let order = [
            "./host-facts health --out $O --phase pre",
            "./host-facts facts --out $O/facts --mapping $M",
            "for d in /dev/nvme*n1; do ./host-facts classify $d --mapping $M",
            "./host-facts snapshot --out $O/before.json",
            "sleep ",
            "./host-facts snapshot --out $O/after.json",
            "./host-facts snapdiff $O/before.json $O/after.json",
            "./host-facts health --out $O --phase post",
        ];
        let at: Vec<usize> = order
            .iter()
            .map(|s| {
                sh.find(s)
                    .unwrap_or_else(|| panic!("the workload lacks `{s}`"))
            })
            .collect();
        assert!(
            at.windows(2).all(|w| w[0] < w[1]),
            "out of the runbook's order: {at:?}"
        );
        // the idle window: at most 30 minutes (runbook step 4), inside the guard's maximum with room for the steps
        let idle: u64 = sh[at[4] + "sleep ".len()..]
            .split(';')
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!((60..=1800).contains(&idle), "idle {idle} s");
        assert!(
            gd.max_duration_s >= idle + 120,
            "max {} s for idle {idle} s",
            gd.max_duration_s
        );
        // the pass marker is the one the script prints only when snapdiff found no gate change
        let done = plan
            .assertions
            .iter()
            .find_map(|a| match a {
                nv_stx_testkit::runner::AssertionSpec::StdoutContains { text, .. } => {
                    Some(text.clone())
                }
                _ => None,
            })
            .expect("a stdout-contains assertion");
        assert_eq!(done, "nv-stx-d0-01-baseline-done snapdiff=0");
        assert!(
            sh.ends_with("echo nv-stx-d0-01-baseline-done snapdiff=$r; exit $r"),
            "{sh}"
        );
        // every step's output reaches the record: the runner fetches only result.json, samples.jsonl and the
        // workload's stdout/stderr from out/, then removes the scratch directory (`runner::execute`), so the
        // workload prints each file it wrote on stdout from an EXIT trap (early exits too); the list is explicit, so
        // card-guard's own files in out/ are never echoed
        let dump_at = sh
            .find("D(){ for f in ")
            .expect("the workload dumps its outputs");
        let dump = &sh[dump_at..sh[dump_at..].find("; do ").unwrap() + dump_at];
        assert!(
            sh.contains("trap D EXIT; ") && sh.find("trap D EXIT").unwrap() < at[0],
            "the dump is not armed before the first step"
        );
        for f in [
            "$O/health-pre.json",
            "$O/facts/host-facts.json",
            "$O/classify/*.txt",
            "$O/before.json",
            "$O/after.json",
            "$O/snapdiff.json",
            "$O/health-post.json",
        ] {
            assert!(dump.contains(f), "the dump misses {f}");
        }
        for (i, _) in sh.match_indices("> $O/") {
            let target: String = sh[i + 2..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != ';')
                .collect();
            let covered = dump.contains(&target)
                || (target.starts_with("$O/classify/") && target.ends_with(".txt"));
            assert!(covered, "{target} is written but never reaches stdout");
        }
        assert!(
            !dump.contains("workload.stdout") && !dump.contains("$O/*"),
            "the dump must name its files"
        );
    }

    /// A scripted bed answering the preflight for `nvme1n1` with that namespace's model, on `product`.
    fn bed_of(model: &str, product: &str) -> Bed {
        Bed {
            out: Box::leak(
                format!(
                    "write_cache=write through\nmodel={model}\nns=nvme0n1 {EBS_RAW}\nns=nvme1n1 {model}\n\
                     product_name={product}\nvirt=amazon\n"
                )
                .into_boxed_str(),
            ),
            status: Some(0),
            calls: 0,
        }
    }

    /// EX-D0-15 generic (S1.3 / WP-D0-03; lane nv-stx; XO rulings (a) and (c) of 24 Nov 2026): the three committed
    /// plans under `tests/benchmarks/dev0/runs/exd015/` are one paired check that differ only where each owed clause
    /// needs it, run on a fresh i7ie.2xlarge with its instance-store NVMe as the guard device (the 19 Nov probe's class;
    /// the fail-closed guard refuses an EBS-only host), and the runner's own `assemble` gives each the outcome its
    /// clause needs, as a valid record:
    /// - pass: the positive and its paired negative (DEP_CONFIG_UNKNOWN_KEY on the same fixture) hold: `Pass`;
    /// - falsify: the seeded broken double accepts the known-invalid input: `ProductFailure`, the negative observed
    ///   ACCEPTED (detected, never a pass);
    /// - nodata: the induced-down readiness probe is unhealthy before the run: `NoData`, the workload never started.
    #[test]
    fn exd015_plans_give_pass_falsification_and_no_data_on_an_instance_store_host() {
        use nv_stx_testkit::evidence::{OBSERVED_ACCEPTED, Outcome, ProbeRecord, ProbeResult};
        use nv_stx_testkit::runner::{Execution, sha256_hex};
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let fixture = std::fs::read(
            root.join("../crates/nv-stx-testkit/examples/exd015-probe/node-bootstrap.toml"),
        )
        .unwrap();
        let sha = sha256_hex(&fixture);
        let plan_path = |k: &str| {
            root.join(format!(
                "benchmarks/dev0/runs/exd015/dev0-exd015-generic-x86_64-{k}-1.plan.json"
            ))
            .to_str()
            .unwrap()
            .to_owned()
        };
        // a real host-profile guard result (the 19 Nov generic probe's), completed, every required source ok
        let guard: nv_stx_testkit::guard::GuardResult = serde_json::from_slice(
            &std::fs::read(
                root.join("../evidence/runs/dev0-wp-d0-03-probe-generic-x86_64-2/result.json.raw"),
            )
            .unwrap(),
        )
        .unwrap();
        let healthy = |n: &str| ProbeRecord {
            name: n.into(),
            result: ProbeResult::Healthy {},
        };
        let mut plans = Vec::new();
        for k in ["pass", "falsify", "nodata"] {
            let path = plan_path(k);
            // a definition: refused for its missing build provenance only, as every committed generic plan
            let err = load_host_plan(&path).unwrap_err();
            assert!(err.contains("needs build provenance"), "{k}: {err}");
            let mut p = read_plan(&path).unwrap();
            interim_provenance(&mut p);
            assert_eq!(validate_plan(&p, Target::GenericHost), Ok(()), "{k}");
            assert!(!p.guard.uses_data_disk, "{k}");
            assert!(
                p.dev_limitations
                    .iter()
                    .any(|d| d == "ephemeral-instance-store")
            );
            apply_instance_store_models(&mut p, vec!["Amazon EC2 NVMe Instance Storage".into()]);
            // DENY: the same plan on an EBS-only host (nvstx-bench-x86-2's class) is refused before anything starts,
            // and on another instance type too
            let e =
                host_preflight(&mut p.clone(), &mut bed_of(EBS_RAW, "i7ie.2xlarge")).unwrap_err();
            assert!(e.contains("is ebs on this bed"), "{k}: {e}");
            assert!(host_preflight(&mut p.clone(), &mut bed_of(IS_RAW, "c7i.16xlarge")).is_err());
            // ALLOW: the i7ie.2xlarge's instance store, which fills the write cache
            host_preflight(&mut p, &mut bed_of(IS_RAW, "i7ie.2xlarge")).unwrap();
            assert_eq!(
                p.target.as_ref().unwrap().write_cache.as_deref(),
                Some("disabled")
            );
            plans.push(p);
        }
        // the three differ only in run ID, scratch directory, the falsify workload's double, the negative's
        // falsification method and the nodata probe
        let norm = |p: &RunPlan| {
            let mut v = serde_json::to_value(p).unwrap();
            for k in ["run_id", "scratch_dir", "probes"] {
                v[k] = serde_json::Value::Null;
            }
            v["guard"]["run_id"] = serde_json::Value::Null;
            v["guard"]["workload"] = serde_json::Value::Null;
            v["assertions"][2]["falsified_by"] = serde_json::Value::Null;
            v
        };
        assert_eq!(norm(&plans[0]), norm(&plans[1]));
        assert_eq!(norm(&plans[0]), norm(&plans[2]));
        assert_eq!(
            plans[1].guard.workload,
            ["./exd015-probe", "guard", "--double", "accept-all"]
        );
        assert_eq!(plans[0].guard.workload, ["./exd015-probe", "guard"]);
        assert_eq!(plans[2].probes.len(), plans[0].probes.len() + 1);
        // the positive pins the committed fixture's bytes
        assert!(
            serde_json::to_string(&plans[0])
                .unwrap()
                .contains(&format!("exd015-accepted p-fixture-parsed sha256={sha}"))
        );
        let ran = |p: &RunPlan, stdout: String| {
            let x = Execution {
                started_s: 1_795_000_000.0,
                ended_s: 1_795_000_010.0,
                pre: vec![healthy("ssh-reachable"), healthy("clock-preflight")],
                post: vec![healthy("clock-preflight"), healthy("ssh-reachable")],
                guard: Some(guard.clone()),
                workload_started: true,
                files: vec![("workload.stdout".into(), stdout.into_bytes())],
                ..Default::default()
            };
            let mut r = assemble(p, &x);
            r.source_revision = "0".repeat(40);
            r.secrets_removed = true;
            r
        };
        let positive = format!("exd015-accepted p-fixture-parsed sha256={sha}\n");
        // pass
        let r = ran(
            &plans[0],
            format!(
                "{positive}nvstx-guard n-unknown-key-refused DEP_CONFIG_UNKNOWN_KEY\nexd015-done\n"
            ),
        );
        assert_eq!(r.outcome, Outcome::Pass, "{r:?}");
        let v = nv_stx_testkit::evidence::validate(&r);
        assert!(v.is_valid(), "{:?}", v.errors);
        let n = r
            .assertions
            .iter()
            .find(|a| a.polarity == nv_stx_testkit::evidence::Polarity::Negative);
        assert_eq!(
            n.and_then(|a| a.paired_positive.as_deref()),
            Some("p-fixture-parsed")
        );
        // falsify: the broken double is detected
        let r = ran(
            &plans[1],
            format!("{positive}nvstx-accepted n-unknown-key-refused\nexd015-done\n"),
        );
        assert_eq!(r.outcome, Outcome::ProductFailure, "{r:?}");
        let v = nv_stx_testkit::evidence::validate(&r);
        assert!(v.is_valid(), "{:?}", v.errors);
        let n = r
            .assertions
            .iter()
            .find(|a| a.id == "n-unknown-key-refused")
            .unwrap();
        assert!(!n.passed);
        assert_eq!(n.observed_guard.as_deref(), Some(OBSERVED_ACCEPTED));
        // ... and the same double on the pass plan is never a Pass either
        let r = ran(
            &plans[0],
            format!("{positive}nvstx-accepted n-unknown-key-refused\nexd015-done\n"),
        );
        assert_eq!(r.outcome, Outcome::ProductFailure);
        // nodata: the readiness probe is down before the run, so nothing is copied and the workload never starts
        let x = Execution {
            started_s: 1_795_000_000.0,
            ended_s: 1_795_000_001.0,
            pre: vec![
                healthy("ssh-reachable"),
                healthy("clock-preflight"),
                ProbeRecord {
                    name: "management-readiness".into(),
                    result: ProbeResult::Unhealthy {
                        reason: "exit Some(1)".into(),
                    },
                },
            ],
            post: vec![healthy("ssh-reachable")],
            ..Default::default()
        };
        let mut r = assemble(&plans[2], &x);
        r.source_revision = "0".repeat(40);
        r.secrets_removed = true;
        assert_eq!(r.outcome, Outcome::NoData, "{r:?}");
        assert!(r.assertions.is_empty());
        let v = nv_stx_testkit::evidence::validate(&r);
        assert!(v.is_valid(), "{:?}", v.errors);
        assert!(
            v.no_data_reasons
                .iter()
                .any(|m| m.contains("management-readiness")),
            "{:?}",
            v.no_data_reasons
        );
    }
}
