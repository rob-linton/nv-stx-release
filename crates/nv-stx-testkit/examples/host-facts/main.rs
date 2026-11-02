//! `host-facts`: D35 EC2 phase-0 host probes (bed plan `/var/tmp/nvstx-nv-stx2/D35-ec2-testbed-plan.md` §5.0, §5.1,
//! §6 phase 0). Test tooling, built off the bed with `xtask dist --example` for x86_64 and aarch64; never a product
//! binary.
//!
//! - `host-facts facts --out <dir> [--mapping <toml>]` writes `<dir>/host-facts.json`: raw generic-host facts (NVMe
//!   model strings and classes, devlink, cpufreq, thermal, pressure, kernel log access, kernel, OS, glibc, clock,
//!   DMI vendor/product). **Raw facts, never a run record, and no CT claim** until the generic-host run-record fields
//!   land (#260).
//! - `host-facts classify <dev> --mapping <toml>` is the data-device gate (§5.1; SEAM-19 §3.28.4, INV-DEP-60): exit 0
//!   only for an `/dev/nvme<N>n<M>` namespace that the shared classifier (`nv_stx_testkit::guard::classify_nvme_model`
//!   with the mapping's `instance_store_model_strings`) calls instance store **and** that is free: not the root disk,
//!   nothing mounted, no holders, no swap. Every other case, including any error, exits 3.
//! - `host-facts health --out <dir> --phase pre|post --outbox <dir> [--mapping <toml>] [--expect-instance-store]` writes
//!   `<dir>/health-<phase>.json` and exits 2 when the harness is unhealthy (a session's results are then NO DATA).
//!
//! Nothing host-identifying is recorded: no serial (never read, see `sys`), hostname, IP, instance ID or MAC.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

// D36 server-side counters: the `counters` and `delta` subcommands
mod counters;
// WP-D0-01 generic-EC2 form: the read-only baseline, its before/after diff and the clock gate
mod snapshot;
mod sys;

use nv_stx_testkit::guard::DeviceClass;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use sys::Root;

const FACTS_KIND: &str = "nv-stx.d35.raw-host-facts";
const HEALTH_KIND: &str = "nv-stx.d35.raw-host-health";
/// Every external tool is killed after this long and recorded as `timeout`.
const TOOL_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes kept of a tool's stdout or stderr.
const TOOL_OUTPUT_MAX: usize = 64 << 10;
const EXIT_UNHEALTHY: u8 = 2;
const EXIT_REFUSED: u8 = 3;
const MIN_MEM_AVAILABLE_KIB: u64 = 1 << 20;
const MIN_ROOT_FREE_PCT: f64 = 5.0;

const USAGE: &str = "usage:
  host-facts facts --out <dir> [--mapping <toml>]
  host-facts classify <dev> --mapping <toml>
  host-facts health --out <dir> --phase pre|post --outbox <dir> [--mapping <toml>] [--expect-instance-store]
  host-facts counters --out <dir> --label <[a-z0-9-]+> [--device <ns>]... [--iface <if>]... [--role <comm>]...
  host-facts delta <before.json> <after.json> [--clk-tck <n>] [--logical-bytes <n> --direction write|read --epsilon <e>]
  host-facts snapshot --out <file>                        (read-only baseline: listeners, addr, route, mounts, units, procs, libs)
  host-facts snapdiff <before.json> <after.json>          (exit 0 identical, 1 changed)
  host-facts clock-preflight [--max-offset-s <s>]         (exit 0 when chrony follows a real source and its worst-case
                                                          error |offset| + dispersion + delay/2 is in bounds, 3 NO DATA;
                                                          default 0.25 s)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = Root(PathBuf::from("/"));
    match args.first().map(String::as_str) {
        Some("facts") => match facts_cmd(&root, &args[1..]) {
            Ok(path) => {
                println!("nv-stx-host-facts-done {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("host-facts: {e}");
                ExitCode::FAILURE
            }
        },
        Some("classify") => {
            let (code, verdict) = classify_cmd(&root, &args[1..]);
            println!("{verdict}");
            ExitCode::from(code)
        }
        Some("health") => match health_cmd(&root, &args[1..]) {
            Ok((true, path)) => {
                println!("nv-stx-host-health-ok {}", path.display());
                ExitCode::SUCCESS
            }
            Ok((false, path)) => {
                println!("nv-stx-host-health-unhealthy {}", path.display());
                ExitCode::from(EXIT_UNHEALTHY)
            }
            Err(e) => {
                eprintln!("host-facts: {e}");
                ExitCode::FAILURE
            }
        },
        Some("counters") => match counters_cmd(&root, &args[1..]) {
            Ok(path) => {
                println!("nv-stx-host-counters-done {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("host-facts: {e}");
                ExitCode::FAILURE
            }
        },
        Some("delta") => match delta_cmd(&args[1..]) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("host-facts: {e}");
                ExitCode::FAILURE
            }
        },
        Some("snapshot") => match snapshot_cmd(&args[1..]) {
            Ok(path) => {
                println!("nv-stx-host-snapshot-done {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("host-facts: {e}");
                ExitCode::FAILURE
            }
        },
        Some("snapdiff") => match snapdiff_cmd(&args[1..]) {
            Ok(d) => {
                println!("{}", serde_json::to_string_pretty(&d).unwrap_or_default());
                if d["changed"].as_u64() == Some(0) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("host-facts: {e}");
                ExitCode::from(EXIT_UNHEALTHY)
            }
        },
        Some("clock-preflight") => {
            let max = match opt(&args[1..], "--max-offset-s") {
                Ok(Some(v)) => match v.parse::<f64>() {
                    Ok(x) if x > 0.0 && x.is_finite() => x,
                    _ => {
                        eprintln!("host-facts: --max-offset-s must be a positive number");
                        return ExitCode::from(EXIT_UNHEALTHY);
                    }
                },
                Ok(None) => 0.25,
                Err(e) => {
                    eprintln!("host-facts: {e}");
                    return ExitCode::from(EXIT_UNHEALTHY);
                }
            };
            let t = run_tool("chronyc", &["-c", "tracking"]);
            let csv = match &t {
                Tool::Ran {
                    code: Some(0),
                    stdout,
                    ..
                } => Some(stdout.as_str()),
                _ => None,
            };
            let v = snapshot::clock_preflight(csv, max);
            println!("{v}");
            if v["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_REFUSED)
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(EXIT_UNHEALTHY)
        }
    }
}

/// `snapshot --out <file>`: the read-only baseline, written to a new file (never over an existing one).
fn snapshot_cmd(args: &[String]) -> Result<PathBuf, String> {
    let out = opt(args, "--out")?.ok_or("snapshot needs --out <file>")?;
    let run = |prog: &str, a: &[&str]| -> Result<String, String> {
        match run_tool(prog, a) {
            Tool::Ran {
                code: Some(0),
                stdout,
                ..
            } => Ok(stdout),
            other => Err(format!("{prog}: {}", tool_json(&other))),
        }
    };
    let v = snapshot::take(&run, Path::new("/proc"));
    let p = PathBuf::from(out);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    f.write_all(
        serde_json::to_string_pretty(&v)
            .unwrap_or_default()
            .as_bytes(),
    )
    .map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(p)
}

/// `snapdiff <before> <after>`: per section, the lines added and removed.
fn snapdiff_cmd(args: &[String]) -> Result<Value, String> {
    let (Some(a), Some(b)) = (args.first(), args.get(1)) else {
        return Err("snapdiff needs <before.json> <after.json>".into());
    };
    let read = |p: &str| -> Result<Value, String> {
        serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?)
            .map_err(|e| format!("{p}: {e}"))
    };
    Ok(snapshot::diff(&read(a)?, &read(b)?))
}

/// Every value of a repeatable `--flag value`; a flag without a value is an error.
fn opts(args: &[String], flag: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == flag {
            let v = args
                .get(i.saturating_add(1))
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} needs a value"))?;
            out.push(v.clone());
        }
    }
    Ok(out)
}

/// D36 server-side counters: one snapshot of the named devices, interfaces and roles, written create-new as
/// `<out>/counters-<label>.json` (the bed driver takes one before and one after each window).
fn counters_cmd(r: &Root, args: &[String]) -> Result<PathBuf, String> {
    let out = opt(args, "--out")?.ok_or(USAGE)?;
    let label = opt(args, "--label")?.ok_or(USAGE)?;
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!("--label {label:?} is not [a-z0-9-]+"));
    }
    let (devices, ifaces, roles) = (
        opts(args, "--device")?,
        opts(args, "--iface")?,
        opts(args, "--role")?,
    );
    if devices.is_empty() && ifaces.is_empty() && roles.is_empty() {
        return Err("name at least one --device, --iface or --role".into());
    }
    counters::check_names(&devices, &ifaces, &roles)?;
    write_new(
        Path::new(out),
        &format!("counters-{label}.json"),
        &counters::snapshot(r, &devices, &ifaces, &roles),
    )
}

/// D36: the delta of two snapshots, with rates and, given the driver's logical bytes, the reconciliation.
fn delta_cmd(args: &[String]) -> Result<Value, String> {
    let (Some(b), Some(a)) = (args.first(), args.get(1)) else {
        return Err(USAGE.into());
    };
    let load = |p: &str| -> Result<Value, String> {
        let t = std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
        serde_json::from_str(&t).map_err(|e| format!("{p}: {e}"))
    };
    let num = |flag: &str| -> Result<Option<u64>, String> {
        opt(args, flag)?
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| format!("{flag} {v:?} is not a number"))
            })
            .transpose()
    };
    let clk = num("--clk-tck")?;
    let logical = match num("--logical-bytes")? {
        None => None,
        Some(n) => {
            let dir = match opt(args, "--direction")? {
                Some("write") => counters::Direction::Write,
                Some("read") => counters::Direction::Read,
                _ => return Err("--logical-bytes needs --direction write|read".into()),
            };
            Some((n, dir))
        }
    };
    let epsilon = match opt(args, "--epsilon")? {
        Some(e) => e
            .parse::<f64>()
            .ok()
            .filter(|e| e.is_finite() && *e >= 0.0)
            .ok_or_else(|| format!("--epsilon {e:?} is not a non-negative number"))?,
        None if logical.is_some() => return Err("--logical-bytes needs --epsilon".into()),
        None => 0.0,
    };
    counters::delta(&load(b)?, &load(a)?, clk, logical, epsilon)
}

/// `--flag value` lookup; a flag given twice or without a value is an error.
fn opt<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let hits: Vec<usize> = args
        .iter()
        .enumerate()
        .filter(|(_, a)| *a == flag)
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [] => Ok(None),
        [i] => args
            .get(i.saturating_add(1))
            .map(|v| Some(v.as_str()))
            .ok_or_else(|| format!("{flag} needs a value")),
        _ => Err(format!("{flag} given more than once")),
    }
}

fn load_models(mapping: Option<&str>) -> Result<Option<Vec<String>>, String> {
    mapping
        .map(|p| {
            let text = std::fs::read_to_string(p).map_err(|e| format!("mapping {p}: {e}"))?;
            sys::instance_store_models(&text)
        })
        .transpose()
}

/// Writes `value` to `dir/name`, never over an existing file (a session directory is fresh).
fn write_new(dir: &Path, name: &str, value: &Value) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let p = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(p)
}

/// Runs an external tool with a bounded wait. `absent` when it cannot be spawned because it is not installed.
#[derive(Debug, PartialEq, Eq)]
enum Tool {
    Absent,
    Timeout,
    Ran {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    },
    SpawnError(String),
}

fn run_tool(prog: &str, args: &[&str]) -> Tool {
    let mut child = match Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Tool::Absent,
        Err(e) => return Tool::SpawnError(e.to_string()),
    };
    // readers drain the pipes on their own threads so a chatty tool cannot block on a full pipe
    let drain = |p: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = p {
                let _ = p
                    .by_ref()
                    .take(TOOL_OUTPUT_MAX as u64)
                    .read_to_end(&mut buf);
                let _ = std::io::copy(&mut p, &mut std::io::sink());
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let t = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if t.elapsed() < TOOL_TIMEOUT => std::thread::sleep(Duration::from_millis(20)),
            _ => break None,
        }
    };
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return Tool::Timeout;
    };
    Tool::Ran {
        code: status.code(),
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    }
}

fn tool_json(t: &Tool) -> Value {
    match t {
        Tool::Absent => json!({"status": "absent"}),
        Tool::Timeout => json!({"status": "timeout", "timeout_s": TOOL_TIMEOUT.as_secs()}),
        Tool::SpawnError(e) => json!({"status": "spawn-error", "error": e}),
        Tool::Ran { code, stderr, .. } => json!({"status": "ran", "exit": code, "stderr": stderr}),
    }
}

fn first_line(t: &Tool) -> Option<String> {
    match t {
        Tool::Ran {
            code: Some(0),
            stdout,
            ..
        } => stdout.lines().next().map(|l| l.trim().to_owned()),
        _ => None,
    }
}

/// R7's question: the tool absent and the tool present with no devices are different facts.
fn devlink_json(t: &Tool) -> Value {
    match t {
        Tool::Ran {
            code: Some(0),
            stdout,
            ..
        } => match sys::devlink_devices(stdout) {
            Some(d) if d.is_empty() => json!({"status": "present-no-devices"}),
            Some(d) => json!({"status": "present-devices", "devices": d}),
            None => json!({"status": "present-unparsed", "stdout_bytes": stdout.len()}),
        },
        Tool::Ran { .. } => {
            let mut v = tool_json(t);
            v["status"] = json!("error");
            v
        }
        other => tool_json(other),
    }
}

/// The host guard's kernel-log source is the journal read as the run user (nv-stx2, R7): whether
/// `journalctl -k -n 1 --no-pager` succeeds and printed a line. The line itself is never kept.
fn journal_json(t: &Tool) -> Value {
    match t {
        Tool::Ran { code, stdout, .. } => json!({
            "status": "ran", "exit": code,
            "printed_line": stdout.lines().any(|l| !l.trim().is_empty() && !l.starts_with("-- ")),
        }),
        other => tool_json(other),
    }
}

/// Only whether the run user is in `adm` or `systemd-journal` (the groups that grant journal reads); no other group.
fn journal_groups_json(t: &Tool) -> Value {
    match t {
        Tool::Ran {
            code: Some(0),
            stdout,
            ..
        } => {
            let has = |g: &str| stdout.split_whitespace().any(|x| x == g);
            json!({"adm": has("adm"), "systemd-journal": has("systemd-journal")})
        }
        other => tool_json(other),
    }
}

fn chrony_json(t: &Tool) -> Value {
    match t {
        Tool::Ran {
            code: Some(0),
            stdout,
            ..
        } => match sys::parse_chrony_tracking(stdout) {
            Some((stratum, offset, leap)) => {
                json!({"status": "ran", "stratum": stratum, "system_time_offset_s": offset, "leap": leap})
            }
            None => json!({"status": "unparsed"}),
        },
        other => tool_json(other),
    }
}

/// One namespace's facts, with its class and in-use reasons under `models` (empty without a mapping).
fn namespace_json(
    ns: &sys::Namespace,
    ms: &[sys::MountLine],
    swap: &[String],
    models: &[String],
) -> Value {
    let (class, why) = sys::eligibility(ns, ms, swap, models);
    json!({
        "name": ns.name,
        "model_raw": ns.model_raw, "model": ns.model(), "model_source": format!("/sys/block/{}/device/model", ns.name),
        "firmware_rev": ns.firmware_rev, "size_bytes": ns.size_bytes,
        "write_cache": ns.write_cache, "rotational": ns.rotational,
        "partitions": ns.partitions.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
        "class": class.name(), "eligible": why.is_empty(), "not_eligible_because": why,
    })
}

fn facts(r: &Root, models: Option<&[String]>) -> Value {
    let ms = sys::mounts(r);
    let swap = sys::swaps(r);
    let nss = sys::namespaces(r);
    let list = models.unwrap_or(&[]);
    let (zones, hwmon) = sys::thermal(r);
    let dmi = sys::dmi(r);
    let cpuinfo = r.read_raw("/proc/cpuinfo").unwrap_or_default();
    let (mem_total, mem_avail) = sys::meminfo(r);
    let pressure: BTreeMap<String, bool> = ["cpu", "memory", "io"]
        .iter()
        .map(|k| {
            (
                (*k).to_owned(),
                r.read(&format!("/proc/pressure/{k}")).is_some(),
            )
        })
        .collect();
    let kmsg = match std::fs::File::open(r.at("/dev/kmsg")) {
        Ok(_) => json!({"open": "ok"}),
        Err(e) => json!({"open": "error", "error": e.to_string()}),
    };
    let uname = run_tool("uname", &["-m"]);
    json!({
        "kind": FACTS_KIND, "not_a_run_record": true, "claims": [],
        "label": "generic-host raw facts (D35 EC2 phase 0); never card evidence",
        "probe": {"binary_arch": std::env::consts::ARCH, "version": env!("CARGO_PKG_VERSION")},
        "mapping": {"given": models.is_some(), "instance_store_model_strings": list},
        "nvme": nss.iter().map(|n| namespace_json(n, &ms, &swap, list)).collect::<Vec<_>>(),
        "root_mount": ms.iter().find(|m| m.mount_point == "/").map(|m| json!({"dev": m.dev, "fstype": m.fstype})),
        "devlink": devlink_json(&run_tool("devlink", &["-j", "dev", "show"])),
        "cpufreq": {"present": !sys::cpufreq(r).is_empty(), "policies": sys::cpufreq(r)},
        "thermal": {"zones": zones.iter().map(|(z, (t, v))| json!({"zone": z, "type": t, "temp_mc": v})).collect::<Vec<_>>(), "hwmon": hwmon},
        "pressure": pressure,
        "kmsg": kmsg, "dmesg_restrict": r.read("/proc/sys/kernel/dmesg_restrict"),
        "kernel": {"osrelease": r.read("/proc/sys/kernel/osrelease"), "version": r.read("/proc/sys/kernel/version"),
                   "uname_m": first_line(&uname), "uname": tool_json(&uname)},
        "os_release": sys::os_release(r),
        "glibc": {"getconf": first_line(&run_tool("getconf", &["GNU_LIBC_VERSION"]))},
        "clocksource": {"current": r.read("/sys/devices/system/clocksource/clocksource0/current_clocksource"),
                        "available": r.read("/sys/devices/system/clocksource/clocksource0/available_clocksource")},
        "chrony": chrony_json(&run_tool("chronyc", &["-c", "tracking"])),
        "journal_kernel_log": journal_json(&run_tool("journalctl", &["-k", "-n", "1", "--no-pager"])),
        "journal_groups": journal_groups_json(&run_tool("id", &["-nG"])),
        "dmi": dmi, "virtualization_hint": sys::virtualization_hint(&dmi, &cpuinfo),
        "memory_kib": {"total": mem_total, "available": mem_avail},
        "cpus_online": r.read("/sys/devices/system/cpu/online"),
        "cpu": sys::cpu_model(&cpuinfo),
        "nics": sys::nics(r).iter().map(|n| json!({"name": n.name, "type": n.arp_type, "speed": n.speed})).collect::<Vec<_>>(),
    })
}

fn facts_cmd(r: &Root, args: &[String]) -> Result<PathBuf, String> {
    let out = opt(args, "--out")?.ok_or(USAGE)?;
    let models = load_models(opt(args, "--mapping")?)?;
    write_new(
        Path::new(out),
        "host-facts.json",
        &facts(r, models.as_deref()),
    )
}

/// The gate. Returns the exit code (0 eligible, 3 refused) and the verdict line; any error refuses (fail closed).
fn classify_cmd(r: &Root, args: &[String]) -> (u8, Value) {
    let refuse = |dev: &str, why: Vec<String>| {
        (
            EXIT_REFUSED,
            json!({"device": dev, "eligible": false, "not_eligible_because": why}),
        )
    };
    let Some(dev) = args.first().filter(|a| !a.starts_with("--")) else {
        return refuse("", vec![format!("usage: {USAGE}")]);
    };
    // SEAM-19 INV-DEP-60: no mapping, a malformed mapping or a non-namespace path is a refusal, never a pass
    let models = match opt(args, "--mapping").and_then(|m| load_models(m)) {
        Ok(Some(m)) => m,
        Ok(None) => return refuse(dev, vec!["no --mapping given".into()]),
        Err(e) => return refuse(dev, vec![e]),
    };
    let Some((_, ns_name)) = nv_stx_testkit::guard::nvme_namespace(dev) else {
        return refuse(dev, vec!["not an /dev/nvme<N>n<M> namespace".into()]);
    };
    let nss = sys::namespaces(r);
    let Some(ns) = nss.iter().find(|n| n.name == ns_name) else {
        return refuse(dev, vec!["no such namespace in /sys/block".into()]);
    };
    let (class, why) = sys::eligibility(ns, &sys::mounts(r), &sys::swaps(r), &models);
    let v = json!({"device": dev, "model_raw": ns.model_raw, "class": class.name(),
                   "eligible": why.is_empty(), "not_eligible_because": why});
    if why.is_empty() && class == DeviceClass::InstanceStore {
        (0, v)
    } else {
        (EXIT_REFUSED, v)
    }
}

/// The verdict half of `health`, from facts already read (so tests can drive it).
#[derive(Debug, Default)]
struct HealthInputs {
    outbox_on_root_disk: bool,
    instance_store_count: usize,
    expect_instance_store: bool,
    leftovers: Vec<String>,
    mem_available_kib: Option<u64>,
    root_free_pct: Option<f64>,
    chrony_leap: Option<String>,
}

fn health_problems(h: &HealthInputs) -> Vec<String> {
    let mut p = Vec::new();
    if !h.outbox_on_root_disk {
        p.push(
            "outbox is not on the root filesystem's disk (instance store is lost on stop)"
                .to_owned(),
        );
    }
    if h.expect_instance_store && h.instance_store_count == 0 {
        p.push("no instance-store namespace (by the mapping)".to_owned());
    }
    if !h.leftovers.is_empty() {
        p.push(format!("leftover processes: {}", h.leftovers.join(", ")));
    }
    match h.mem_available_kib {
        Some(k) if k >= MIN_MEM_AVAILABLE_KIB => {}
        other => p.push(format!(
            "MemAvailable {other:?} KiB below 1 GiB or unreadable"
        )),
    }
    match h.root_free_pct {
        Some(f) if f >= MIN_ROOT_FREE_PCT => {}
        other => p.push(format!(
            "root filesystem free {other:?} % below 5 % or unreadable"
        )),
    }
    if let Some(l) = &h.chrony_leap
        && l != "Normal"
    {
        p.push(format!("chrony leap status {l}"));
    }
    p
}

/// Whether `outbox` sits on the root filesystem's disk: the same mount device as `/`, or a device on the same NVMe
/// namespace.
fn outbox_on_root_disk(ms: &[sys::MountLine], nss: &[sys::Namespace], outbox: &str) -> bool {
    let (Some(root), Some(ob)) = (
        ms.iter().find(|m| m.mount_point == "/"),
        sys::mount_of(ms, outbox),
    ) else {
        return false;
    };
    root.dev == ob.dev
        || matches!(
            (sys::namespace_of_dev(nss, &root.dev), sys::namespace_of_dev(nss, &ob.dev)),
            (Some(a), Some(b)) if a.name == b.name
        )
}

fn root_free_pct(path: &Path) -> Option<f64> {
    let s = rustix::fs::statvfs(path).ok()?;
    let total = s.f_blocks;
    (total > 0).then(|| s.f_bavail as f64 * 100.0 / total as f64)
}

fn health_cmd(r: &Root, args: &[String]) -> Result<(bool, PathBuf), String> {
    let out = opt(args, "--out")?.ok_or(USAGE)?;
    let phase = opt(args, "--phase")?
        .filter(|p| matches!(*p, "pre" | "post"))
        .ok_or(USAGE)?;
    let outbox = opt(args, "--outbox")?.ok_or(USAGE)?;
    let models = load_models(opt(args, "--mapping")?)?.unwrap_or_default();
    let canonical = std::fs::canonicalize(outbox).map_err(|e| format!("outbox {outbox}: {e}"))?;
    let ms = sys::mounts(r);
    let nss = sys::namespaces(r);
    let chrony = run_tool("chronyc", &["-c", "tracking"]);
    let chrony_leap = match &chrony {
        Tool::Ran {
            code: Some(0),
            stdout,
            ..
        } => sys::parse_chrony_tracking(stdout).map(|c| c.2),
        _ => None,
    };
    let instance_store: Vec<&str> = nss
        .iter()
        .filter(|n| {
            nv_stx_testkit::guard::classify_nvme_model(n.model(), &models)
                == DeviceClass::InstanceStore
        })
        .map(|n| n.name.as_str())
        .collect();
    let inputs = HealthInputs {
        outbox_on_root_disk: outbox_on_root_disk(&ms, &nss, &canonical.to_string_lossy()),
        instance_store_count: instance_store.len(),
        expect_instance_store: args.iter().any(|a| a == "--expect-instance-store"),
        leftovers: sys::leftovers(r, std::process::id()),
        mem_available_kib: sys::meminfo(r).1,
        root_free_pct: root_free_pct(Path::new("/")),
        chrony_leap,
    };
    let problems = health_problems(&inputs);
    let v = json!({
        "kind": HEALTH_KIND, "not_a_run_record": true, "phase": phase,
        "healthy": problems.is_empty(), "problems": problems,
        "outbox": {"path": canonical, "on_root_disk": inputs.outbox_on_root_disk,
                   "mount": sys::mount_of(&ms, &canonical.to_string_lossy()).map(|m| json!({"mount_point": m.mount_point, "dev": m.dev, "fstype": m.fstype}))},
        "instance_store_namespaces": instance_store,
        "nvme_models": nss.iter().map(|n| json!({"name": n.name, "model_raw": n.model_raw})).collect::<Vec<_>>(),
        "leftovers": inputs.leftovers, "memory_available_kib": inputs.mem_available_kib,
        "root_free_pct": inputs.root_free_pct, "chrony": chrony_json(&chrony),
    });
    let p = write_new(Path::new(out), &format!("health-{phase}.json"), &v)?;
    Ok((problems.is_empty(), p))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use sys::testtree::{put, tree};

    const IS: &str = "Amazon EC2 NVMe Instance Storage";
    const EBS: &str = "Amazon Elastic Block Store";

    /// A Nitro-like tree: nvme0n1 the EBS root (partition p1 mounted on `/`), nvme1n1 instance store, free.
    fn nitro(r: &Root) {
        put(
            r,
            "/sys/block/nvme0n1/device/model",
            &format!("{EBS}               \n"),
        );
        put(
            r,
            "/sys/block/nvme1n1/device/model",
            &format!("{IS}        \n"),
        );
        put(r, "/sys/block/nvme0n1/device/firmware_rev", "1.0\n");
        put(r, "/sys/block/nvme1n1/device/firmware_rev", "0\n");
        for (ns, dev, size) in [
            ("nvme0n1", "259:0", "16777216"),
            ("nvme1n1", "259:2", "3662109375"),
        ] {
            put(r, &format!("/sys/block/{ns}/dev"), &format!("{dev}\n"));
            put(r, &format!("/sys/block/{ns}/size"), &format!("{size}\n"));
            put(
                r,
                &format!("/sys/block/{ns}/queue/write_cache"),
                "write back\n",
            );
            std::fs::create_dir_all(r.at(&format!("/sys/block/{ns}/holders"))).unwrap();
        }
        put(r, "/sys/block/nvme0n1/nvme0n1p1/dev", "259:1\n");
        std::fs::create_dir_all(r.at("/sys/block/nvme0n1/nvme0n1p1/holders")).unwrap();
        // a hidden multipath path is not a device
        put(r, "/sys/block/nvme1c1n1/dev", "259:9\n");
        put(
            r,
            "/proc/self/mountinfo",
            "22 1 259:1 / / rw - ext4 /dev/root rw\n25 22 0:5 / /proc rw - proc proc rw\n",
        );
        put(r, "/proc/swaps", "Filename Type Size Used Priority\n");
        put(
            r,
            "/proc/meminfo",
            "MemTotal: 65000000 kB\nMemAvailable: 60000000 kB\n",
        );
    }

    fn mapping(dir: &Path, list: &[&str]) -> String {
        let p = dir.join(format!("map-{}.toml", list.len()));
        let items: Vec<String> = list.iter().map(|s| format!("{s:?}")).collect();
        std::fs::write(
            &p,
            format!("instance_store_model_strings = [{}]\n", items.join(", ")),
        )
        .unwrap();
        p.to_string_lossy().into_owned()
    }

    fn classify(r: &Root, dev: &str, map: Option<&str>) -> (u8, Value) {
        let mut a = vec![dev.to_owned()];
        if let Some(m) = map {
            a.extend(["--mapping".to_owned(), m.to_owned()]);
        }
        classify_cmd(r, &a)
    }

    /// SEAM-19 §3.28.4 (CT-DEP-74 shape, bed plan §5.1): PRESERVE the listed, free instance-store namespace; DENY the
    /// EBS root, EBS even when listed, an empty list (phase 0a), a missing or malformed mapping, a partition path.
    #[test]
    fn classify_both_halves() {
        let (r, d) = tree();
        nitro(&r);
        let listed = mapping(&d, &[IS]);
        let (code, v) = classify(&r, "/dev/nvme1n1", Some(&listed));
        assert_eq!(code, 0, "{v}");
        assert_eq!(v["class"], "instance-store");
        assert_eq!(v["eligible"], true);
        // DENY
        let (code, v) = classify(&r, "/dev/nvme0n1", Some(&listed));
        assert_eq!(code, EXIT_REFUSED);
        let why = v["not_eligible_because"].to_string();
        assert!(
            why.contains("class:ebs") && why.contains("root-disk") && why.contains("mounted:/"),
            "{why}"
        );
        let both = mapping(&d, &[IS, EBS]);
        assert_eq!(
            classify(&r, "/dev/nvme0n1", Some(&both)).0,
            EXIT_REFUSED,
            "EBS even when listed"
        );
        let empty = mapping(&d, &[]);
        let (code, v) = classify(&r, "/dev/nvme1n1", Some(&empty));
        assert_eq!(
            (code, v["class"].as_str()),
            (EXIT_REFUSED, Some("unknown")),
            "phase 0a: empty list"
        );
        assert_eq!(
            classify(&r, "/dev/nvme1n1", None).0,
            EXIT_REFUSED,
            "no mapping"
        );
        let bad = d.join("bad.toml");
        std::fs::write(&bad, "instance_store_model_strings = \"x\"\n").unwrap();
        assert_eq!(
            classify(&r, "/dev/nvme1n1", Some(bad.to_str().unwrap())).0,
            EXIT_REFUSED
        );
        assert_eq!(
            classify(&r, "/dev/nvme1n1p1", Some(&listed)).0,
            EXIT_REFUSED
        );
        assert_eq!(
            classify(&r, "/dev/nvme7n1", Some(&listed)).0,
            EXIT_REFUSED,
            "absent namespace"
        );
        assert_eq!(
            classify(&r, "/dev/nvme1c1n1", Some(&listed)).0,
            EXIT_REFUSED,
            "multipath path"
        );
        let _ = std::fs::remove_dir_all(d);
    }

    /// The in-use checks only add refusals on top of the classifier: a listed instance-store namespace that is
    /// mounted, held, swapped on or unreadable is refused.
    #[test]
    fn in_use_instance_store_is_refused() {
        let (r, d) = tree();
        nitro(&r);
        let listed = mapping(&d, &[IS]);
        put(
            &r,
            "/proc/self/mountinfo",
            "22 1 259:1 / / rw - ext4 /dev/root rw\n30 22 259:2 / /mnt/x rw - xfs /dev/nvme1n1 rw\n",
        );
        let v = classify(&r, "/dev/nvme1n1", Some(&listed)).1;
        assert!(
            v["not_eligible_because"]
                .to_string()
                .contains("mounted:/mnt/x"),
            "{v}"
        );
        put(
            &r,
            "/proc/self/mountinfo",
            "22 1 259:1 / / rw - ext4 /dev/root rw\n",
        );
        put(&r, "/sys/block/nvme1n1/holders/dm-0", "");
        assert!(
            classify(&r, "/dev/nvme1n1", Some(&listed)).1["not_eligible_because"]
                .to_string()
                .contains("holders:dm-0")
        );
        std::fs::remove_file(r.at("/sys/block/nvme1n1/holders/dm-0")).unwrap();
        put(
            &r,
            "/proc/swaps",
            "Filename Type Size Used Priority\n/dev/nvme1n1 partition 1 0 -2\n",
        );
        assert!(
            classify(&r, "/dev/nvme1n1", Some(&listed)).1["not_eligible_because"]
                .to_string()
                .contains("swap:")
        );
        put(&r, "/proc/swaps", "Filename Type Size Used Priority\n");
        assert_eq!(
            classify(&r, "/dev/nvme1n1", Some(&listed)).0,
            0,
            "free again: PRESERVE"
        );
        std::fs::remove_file(r.at("/sys/block/nvme1n1/device/model")).unwrap();
        assert_eq!(
            classify(&r, "/dev/nvme1n1", Some(&listed)).0,
            EXIT_REFUSED,
            "unreadable model"
        );
        // and a same-index controller's instance-store model is never a fallback for an unreadable namespace model
        put(&r, "/sys/class/nvme/nvme1/model", &format!("{IS}\n"));
        assert_eq!(
            classify(&r, "/dev/nvme1n1", Some(&listed)).0,
            EXIT_REFUSED,
            "no fallback to the controller path"
        );
        let _ = std::fs::remove_dir_all(d);
    }

    /// Native multipath (#266's review): the N of `nvme<N>n<M>` is the subsystem instance, so the same-index controller
    /// can be another device. DENY: the namespace's own model is EBS while `nvme1` reports instance store. PRESERVE:
    /// the namespace's own instance-store model passes while the same-index controller says EBS.
    #[test]
    fn the_namespaces_own_model_decides_under_multipath() {
        let (r, d) = tree();
        nitro(&r);
        let listed = mapping(&d, &[IS]);
        put(&r, "/sys/block/nvme1n1/device/model", &format!("{EBS}\n"));
        put(&r, "/sys/class/nvme/nvme1/model", &format!("{IS}\n"));
        let (code, v) = classify(&r, "/dev/nvme1n1", Some(&listed));
        assert_eq!(
            (code, v["class"].as_str()),
            (EXIT_REFUSED, Some("ebs")),
            "{v}"
        );
        put(&r, "/sys/block/nvme1n1/device/model", &format!("{IS}\n"));
        put(&r, "/sys/class/nvme/nvme1/model", &format!("{EBS}\n"));
        assert_eq!(classify(&r, "/dev/nvme1n1", Some(&listed)).0, 0);
        let _ = std::fs::remove_dir_all(d);
    }

    /// WP-M0-14 task 5 inputs: NICs are interfaces with a `device` link (PRESERVE `ens5`), software interfaces are not
    /// (DENY `lo`, `docker0`, `veth1`); no MAC or IP ever appears; the CPU model is read on both architectures.
    #[test]
    fn nics_are_devices_only_and_carry_no_address() {
        let (r, d) = tree();
        nitro(&r);
        for (n, dev) in [
            ("ens5", true),
            ("lo", false),
            ("docker0", false),
            ("veth1", false),
        ] {
            put(&r, &format!("/sys/class/net/{n}/type"), "1\n");
            put(
                &r,
                &format!("/sys/class/net/{n}/address"),
                "SENTINELMAC0a:1b:2c:3d:4e:5f\n",
            );
            put(&r, &format!("/sys/class/net/{n}/speed"), "25000\n");
            if dev {
                std::fs::create_dir_all(r.at(&format!("/sys/class/net/{n}/device"))).unwrap();
            }
        }
        put(
            &r,
            "/proc/cpuinfo",
            "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8375C\nflags\t: fpu hypervisor\n",
        );
        let v = facts(&r, None);
        let names: Vec<&str> = v["nics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["ens5"]);
        assert_eq!(v["nics"][0]["speed"], "25000");
        assert_eq!(v["cpu"], "Intel(R) Xeon(R) Platinum 8375C");
        assert!(!v.to_string().contains("SENTINELMAC"), "a MAC leaked");
        assert_eq!(
            sys::cpu_model("processor\t: 0\nCPU implementer\t: 0x41\nCPU part\t: 0xd4f\n")
                .as_deref(),
            Some("implementer 0x41 part 0xd4f")
        );
        assert_eq!(sys::cpu_model("processor\t: 0\n"), None);
        let _ = std::fs::remove_dir_all(d);
    }

    /// No serial ever leaves the probe: sentinels in every serial-bearing file never appear in the facts.
    #[test]
    fn facts_never_carry_serials() {
        let (r, d) = tree();
        nitro(&r);
        const S: &str = "SENTINELSERIALvol0123456789abcdef0";
        for f in [
            "/sys/class/nvme/nvme0/serial",
            "/sys/class/nvme/nvme0/subsysnqn",
            "/sys/block/nvme0n1/wwid",
            "/sys/block/nvme0n1/nguid",
            "/sys/block/nvme0n1/uuid",
            "/sys/block/nvme0n1/eui",
            "/sys/block/nvme0n1/device/serial",
            "/sys/class/dmi/id/product_serial",
            "/sys/class/dmi/id/product_uuid",
            "/sys/class/dmi/id/board_serial",
            "/sys/class/dmi/id/board_asset_tag",
        ] {
            put(&r, f, &format!("{S}\n"));
        }
        put(&r, "/sys/class/dmi/id/sys_vendor", "Amazon EC2\n");
        put(&r, "/sys/class/dmi/id/product_name", "i4i.2xlarge\n");
        let listed = mapping(&d, &[IS]);
        let v = facts(
            &r,
            Some(&sys::instance_store_models(&std::fs::read_to_string(&listed).unwrap()).unwrap()),
        );
        let text = v.to_string();
        assert!(!text.contains("SENTINEL"), "a serial leaked: {text}");
        // and the facts carry what the bed needs: raw (padded) and trimmed models, classes, EC2 product
        assert_eq!(v["nvme"][0]["model_raw"], format!("{EBS}               "));
        assert_eq!(v["nvme"][0]["model"], EBS);
        assert_eq!(v["nvme"][0]["class"], "ebs");
        assert_eq!(v["nvme"][1]["class"], "instance-store");
        assert_eq!(v["nvme"][1]["eligible"], true);
        assert_eq!(
            v["nvme"].as_array().unwrap().len(),
            2,
            "the multipath path is skipped"
        );
        assert_eq!(v["dmi"]["product_name"], "i4i.2xlarge");
        assert_eq!(v["virtualization_hint"], "virtual");
        assert_eq!(v["claims"], json!([]));
        assert_eq!(v["not_a_run_record"], true);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn devlink_absent_and_present_without_devices_differ() {
        assert_eq!(devlink_json(&Tool::Absent)["status"], "absent");
        let ran = |s: &str| Tool::Ran {
            code: Some(0),
            stdout: s.into(),
            stderr: String::new(),
        };
        assert_eq!(
            devlink_json(&ran(r#"{"dev":{}}"#))["status"],
            "present-no-devices"
        );
        assert_eq!(
            devlink_json(&ran(r#"{"dev":{"pci/0000:03:00.0":{}}}"#))["status"],
            "present-devices"
        );
        let failed = Tool::Ran {
            code: Some(1),
            stdout: String::new(),
            stderr: "x".into(),
        };
        assert_eq!(devlink_json(&failed)["status"], "error");
        assert_eq!(devlink_json(&Tool::Timeout)["status"], "timeout");
    }

    /// The journal fact keeps no log text: only the exit code and whether a line was printed; groups only adm and
    /// systemd-journal.
    #[test]
    fn journal_facts_keep_no_text() {
        let ran = |code, s: &str| Tool::Ran {
            code,
            stdout: s.into(),
            stderr: String::new(),
        };
        let v = journal_json(&ran(Some(0), "SECRETKERNELLINE eth0 10.0.0.1\n"));
        assert_eq!(
            (v["exit"].as_i64(), v["printed_line"].as_bool()),
            (Some(0), Some(true))
        );
        assert!(!v.to_string().contains("SECRET"));
        let empty = journal_json(&ran(Some(1), "-- No entries --\n"));
        assert_eq!(
            (empty["exit"].as_i64(), empty["printed_line"].as_bool()),
            (Some(1), Some(false))
        );
        let g = journal_groups_json(&ran(Some(0), "ubuntu adm cdrom sudo lxd"));
        assert_eq!(g, json!({"adm": true, "systemd-journal": false}));
        assert!(!g.to_string().contains("sudo") && !g.to_string().contains("lxd"));
    }

    #[test]
    fn a_missing_tool_is_absent_and_a_hung_one_times_out() {
        assert_eq!(run_tool("nv-stx-no-such-tool-xyz", &[]), Tool::Absent);
        let t = Instant::now();
        assert_eq!(run_tool("sleep", &["30"]), Tool::Timeout);
        assert!(t.elapsed() < Duration::from_secs(15));
        assert!(matches!(
            run_tool("true", &[]),
            Tool::Ran { code: Some(0), .. }
        ));
    }

    /// Health: each condition alone makes it unhealthy (DENY), and all of them met is healthy (PRESERVE).
    #[test]
    fn health_conditions_both_ways() {
        let good = HealthInputs {
            outbox_on_root_disk: true,
            instance_store_count: 1,
            expect_instance_store: true,
            leftovers: vec![],
            mem_available_kib: Some(4 << 20),
            root_free_pct: Some(50.0),
            chrony_leap: Some("Normal".into()),
        };
        assert!(health_problems(&good).is_empty());
        let bad: [fn(&mut HealthInputs); 7] = [
            |h| h.outbox_on_root_disk = false,
            |h| h.instance_store_count = 0,
            |h| h.leftovers = vec!["7:tikv-server".into()],
            |h| h.mem_available_kib = Some(1),
            |h| h.root_free_pct = Some(1.0),
            |h| h.root_free_pct = None,
            |h| h.chrony_leap = Some("Not synchronised".into()),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut h = HealthInputs {
                leftovers: vec![],
                chrony_leap: Some("Normal".into()),
                ..good_clone(&good)
            };
            f(&mut h);
            assert_eq!(health_problems(&h).len(), 1, "case {i}");
        }
        // chrony absent is recorded, not a problem; no expectation means no instance store is fine
        let h = HealthInputs {
            chrony_leap: None,
            expect_instance_store: false,
            instance_store_count: 0,
            ..good_clone(&good)
        };
        assert!(health_problems(&h).is_empty());
    }

    fn good_clone(g: &HealthInputs) -> HealthInputs {
        HealthInputs {
            outbox_on_root_disk: g.outbox_on_root_disk,
            instance_store_count: g.instance_store_count,
            expect_instance_store: g.expect_instance_store,
            leftovers: g.leftovers.clone(),
            mem_available_kib: g.mem_available_kib,
            root_free_pct: g.root_free_pct,
            chrony_leap: g.chrony_leap.clone(),
        }
    }

    /// The outbox must be on the root filesystem's disk: the root partition or another partition of that namespace
    /// passes; the instance-store mount fails.
    #[test]
    fn outbox_location() {
        let (r, d) = tree();
        nitro(&r);
        put(&r, "/sys/block/nvme0n1/nvme0n1p2/dev", "259:3\n");
        put(
            &r,
            "/proc/self/mountinfo",
            "22 1 259:1 / / rw - ext4 /dev/root rw\n\
             23 22 259:3 / /var/lib/nv-stx-d35 rw - ext4 /dev/nvme0n1p2 rw\n\
             30 22 259:2 / /mnt/nv-stx-d35-pool rw - xfs /dev/nvme1n1 rw\n",
        );
        let ms = sys::mounts(&r);
        let nss = sys::namespaces(&r);
        assert!(outbox_on_root_disk(
            &ms,
            &nss,
            "/var/lib/nv-stx-d35/outbox/s"
        ));
        assert!(outbox_on_root_disk(&ms, &nss, "/home/ubuntu/out"));
        assert!(!outbox_on_root_disk(&ms, &nss, "/mnt/nv-stx-d35-pool/out"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn options_are_strict() {
        let a: Vec<String> = ["--out", "x", "--out", "y"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert!(opt(&a, "--out").is_err());
        let b: Vec<String> = ["--out"].iter().map(|s| (*s).to_owned()).collect();
        assert!(opt(&b, "--out").is_err());
        assert_eq!(opt(&b, "--mapping").unwrap(), None);
    }

    #[test]
    fn outputs_are_never_overwritten() {
        let (_r, d) = tree();
        write_new(&d, "a.json", &json!({})).unwrap();
        assert!(write_new(&d, "a.json", &json!({})).is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
