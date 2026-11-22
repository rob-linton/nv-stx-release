//! `tikv-pd-fit`: WP-M0-11 TiKV/PD fit harness (test tooling, never a product binary; MASTER_PLAN §9.2.5).
//! Method: `tests/benchmarks/m0/tikv-pd-METHOD.md` (§2.1 verify, §3 fit and measurement, §4 harness health).
//!
//! Output is a JSON result on stdout, **not** a SEAM-01 `RunRecord` (WP-M0-03 owns that schema); results from a
//! non-card host carry `"offcard": true` and are never card evidence. Card state only on `/mnt/kingston1tb` (D24).
//!
//! D35 (EC2 phase 0b): `--generic-host` keeps the full mount gate (XFS from the expected device, never the root
//! filesystem) on a generic host, labels the result `generic-host` and `ephemeral-instance-store`, and is refused on a
//! card host. The device itself is gated before `mkfs` by `host-facts classify` (nv-stx-testkit), the one gate.
//! `verify` checks the pinned tarball and binaries of this binary's own platform (`linux/arm64` or `linux/amd64`).
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on its own streams

mod clockstep;
mod config;
mod health;
mod pki;
mod probe;
mod scenarios;
mod sys;
mod verify;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const CARD_DATA_MOUNT: &str = "/mnt/kingston1tb";

const USAGE: &str = "usage:
  tikv-pd-fit verify <download-dir> <bin-dir>
  tikv-pd-fit render <data-root> <out-dir>
  tikv-pd-fit check-config <bin-dir> <cfg-dir>
  tikv-pd-fit preflight <data-root> <expected-source> [--allow-offcard-dir | --generic-host]
  tikv-pd-fit fit <bin-dir> <data-root> <expected-source> <idle-seconds> [--allow-offcard-dir | --generic-host]
  tikv-pd-fit tls <bin-dir> <data-root> <expected-source> [--allow-offcard-dir | --generic-host]
                  [--no-cert-allowed-cn] [--tikv-status on]   (default: the SEAM-13 0.10 listener rule;
                  the two flags undo it, for qualification runs only)
  tikv-pd-fit authority <bin-dir> <data-root> <expected-source> [--allow-offcard-dir | --generic-host]
                  (D36 S2-min-a T2: CP-019 TikvAuthority scenarios over run-scoped mTLS)
  tikv-pd-fit clockstep <bin-dir> <data-root> <expected-source> [--allow-offcard-dir | --generic-host]
                  (WP-M0-11 task 4a: PD restarted inside its TSO save window, wall clock behind its saved TSO)";

/// Where the fit runs: the card (the full mount gate), an off-card dry run (no mount gate), or a D35 generic host
/// (the full mount gate, never `/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Card,
    Offcard,
    GenericHost,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Card => "card",
            Mode::Offcard => "offcard",
            Mode::GenericHost => "generic-host",
        }
    }
    fn labels(self) -> Vec<&'static str> {
        match self {
            Mode::Card => vec![
                "single-card",
                "colocated-processes",
                "data-disk-nvme-of-host-exported",
            ],
            Mode::Offcard => vec!["offcard"],
            Mode::GenericHost => vec![
                "generic-host",
                "ephemeral-instance-store",
                "colocated-processes",
            ],
        }
    }
}

fn main() -> ExitCode {
    // SEAM-01 INV-WS-52: this binary links CP-019's TiKV client stack, so its rustls has the ring and aws-lc-rs
    // providers; it installs aws-lc-rs as the process default at startup, before anything could build a TLS client
    if let Err(e) = nv_stx_cp_019_tikv_metadata::client::install_crypto_provider() {
        eprintln!("tikv-pd-fit: {e}");
        return ExitCode::FAILURE;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("verify") if args.len() == 3 => cmd_verify(Path::new(&args[1]), Path::new(&args[2])),
        Some("render") if args.len() == 3 => cmd_render(&args[1], Path::new(&args[2])),
        Some("check-config") if args.len() == 3 => {
            cmd_check_config(Path::new(&args[1]), Path::new(&args[2]))
        }
        Some("preflight") if args.len() >= 3 => {
            mode(&args).and_then(|m| preflight(&args[1], &args[2], m).map(|j| emit(&j)))
        }
        Some("fit") if args.len() >= 5 => match (args[4].parse::<u64>(), mode(&args)) {
            (Ok(secs), Ok(m)) => cmd_fit(Path::new(&args[1]), &args[2], &args[3], secs, m),
            (Err(_), _) => Err(format!("idle-seconds must be an integer\n{USAGE}")),
            (_, Err(e)) => Err(e),
        },
        Some("tls") if args.len() >= 4 => mode(&args).and_then(|m| {
            tls_opts(&args).and_then(|o| cmd_tls(Path::new(&args[1]), &args[2], &args[3], m, o))
        }),
        Some("authority") if args.len() >= 4 => {
            mode(&args).and_then(|m| cmd_authority(Path::new(&args[1]), &args[2], &args[3], m))
        }
        Some("clockstep") if args.len() >= 4 => mode(&args)
            .and_then(|m| clockstep::cmd_clockstep(Path::new(&args[1]), &args[2], &args[3], m)),
        _ => Err(USAGE.to_string()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tikv-pd-fit: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The NO DATA result of `fit`. The run plan's `workload_health` check keys on its `"verdict": "no-data"` line
/// (`tests/benchmarks/m0/runs/`), so the exact pretty-printed form is part of the harness contract.
fn no_data(reason: &str) -> serde_json::Value {
    no_data_in("fit", reason)
}

fn no_data_in(step: &str, reason: &str) -> serde_json::Value {
    serde_json::json!({"tool": "tikv-pd-fit", "step": step, "verdict": "no-data", "reason": reason})
}

fn mode(args: &[String]) -> Result<Mode, String> {
    let off = args.iter().any(|a| a == "--allow-offcard-dir");
    let gen_host = args.iter().any(|a| a == "--generic-host");
    match (off, gen_host) {
        (true, true) => Err("--allow-offcard-dir and --generic-host are exclusive".into()),
        (true, false) => Ok(Mode::Offcard),
        (false, true) => Ok(Mode::GenericHost),
        (false, false) => Ok(Mode::Card),
    }
}

fn emit(v: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    );
}

fn read(p: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn cmd_verify(dl: &Path, bin: &Path) -> Result<(), String> {
    let ts = read(&dl.join("timestamp.json"))?;
    let sn = read(&dl.join("snapshot.json"))?;
    let platform =
        verify::host_platform().ok_or("no pinned TiKV/PD release for this architecture")?;
    let mut out = Vec::new();
    for pin in verify::PINS {
        let pp = pin
            .on(platform)
            .ok_or_else(|| format!("{} has no {} pin", pin.component, platform.key))?;
        let manifest = read(&dl.join(format!("{}.{}.json", pin.manifest_version, pin.component)))?;
        let tar = read(&dl.join(format!(
            "{}-{}-linux-{}.tar.gz",
            pin.component, pin.version, platform.tar_arch
        )))?;
        verify::check_chain(pin, pp, &ts, &sn, &manifest, &tar)?;
        let exe = read(&bin.join(pin.binary))?;
        let facts = verify::elf_facts(&exe)?;
        verify::check_elf(pin, pp, &facts)?;
        out.push(serde_json::json!({
            "component": pin.component, "version": pin.version, "platform": platform.key, "tar_sha256": pp.tar_sha256,
            "binary_sha256": verify::sha256_hex(&exe), "max_glibc": facts.max_glibc.map(|(a, b)| format!("{a}.{b}")),
            "needed": facts.needed, "e_machine": facts.e_machine, "arch": platform.arch,
        }));
    }
    emit(
        &serde_json::json!({"tool": "tikv-pd-fit", "step": "verify", "verdict": "pass", "platform": platform.key,
        "artifacts": out, "note": "ed25519 manifest signatures not verified yet (method §2.1 step 2)"}),
    );
    Ok(())
}

fn write_configs(c: &config::FitConfig, out: &Path) -> Result<(PathBuf, PathBuf), String> {
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let (pd, tikv) = (c.render_pd(), c.render_tikv());
    let mut checks = vec![(&pd, config::PD_REQUIRED), (&tikv, config::TIKV_REQUIRED)];
    if c.tls.is_some() {
        checks.push((&pd, config::PD_TLS_REQUIRED));
        checks.push((&tikv, config::TIKV_TLS_REQUIRED));
    }
    for (text, req) in checks {
        let missing = config::missing_keys(text, req);
        if !missing.is_empty() {
            return Err(format!("rendered config misses {missing:?}"));
        }
    }
    let (pp, tp) = (out.join("pd.toml"), out.join("tikv.toml"));
    std::fs::write(&pp, pd).map_err(|e| e.to_string())?;
    std::fs::write(&tp, tikv).map_err(|e| e.to_string())?;
    Ok((pp, tp))
}

fn cmd_render(root: &str, out: &Path) -> Result<(), String> {
    let c = config::FitConfig::starting(root);
    let (pd, tikv) = write_configs(&c, out)?;
    // S6.28 step 1: the rendered values judged as an operator's would be (one store: the fit is a single member)
    let warnings = config::tuning_warnings(&c.render_tikv(), config::host_cores(), 1);
    emit(&serde_json::json!({"step": "render", "pd": pd, "tikv": tikv, "warnings": warnings}));
    Ok(())
}

fn run_check(bin: &Path, cfg: &Path) -> Result<(), String> {
    let o = Command::new(bin)
        .arg("--config")
        .arg(cfg)
        .arg("--config-check")
        .output()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    config::config_check_ok(o.status.success(), &text)
        .map_err(|e| format!("{}: {e}", bin.display()))
}

fn cmd_check_config(bin: &Path, cfg: &Path) -> Result<(), String> {
    run_check(&bin.join("pd-server"), &cfg.join("pd.toml"))?;
    let tikv = cfg.join("tikv.toml");
    run_check(&bin.join("tikv-server"), &tikv)?;
    // S6.28 step 1: an operator's TiKV values that leave PUTs slow, as warnings beside the pass (never a refusal)
    let text = std::fs::read_to_string(&tikv).map_err(|e| format!("{}: {e}", tikv.display()))?;
    let warnings = config::tuning_warnings(&text, config::host_cores(), 1);
    for w in &warnings {
        eprintln!("tikv-pd-fit: WARNING: {w}");
    }
    emit(&serde_json::json!({"step": "check-config", "verdict": "pass", "warnings": warnings}));
    Ok(())
}

/// The mount gate of each mode (method §3.1 item 4). `Offcard` skips the mount identity check for a builder dry run;
/// `Offcard` and `GenericHost` are refused on any host that has the card's data mount (so neither can place state on
/// the card's boot SSD, D24); `GenericHost` keeps the full check and refuses a data root on the root filesystem
/// (state goes only on the instance-store mount `host-facts classify` admitted, SEAM-19 §3.28.4).
fn mount_gate(
    mountinfo: &str,
    root: &str,
    expected_source: &str,
    mode: Mode,
    card_host: bool,
) -> Result<(), String> {
    if card_host && mode != Mode::Card {
        return Err(format!(
            "--{} is refused on a host with {CARD_DATA_MOUNT}",
            if mode == Mode::Offcard {
                "allow-offcard-dir"
            } else {
                "generic-host"
            }
        ));
    }
    match mode {
        Mode::Offcard => Ok(()),
        Mode::Card => sys::check_mount(mountinfo, root, expected_source).map(|_| ()),
        Mode::GenericHost => {
            let m = sys::check_mount(mountinfo, root, expected_source)?;
            if m.mount_point == "/" {
                return Err(format!(
                    "{root} is on the root filesystem; a generic-host data root needs its own instance-store mount"
                ));
            }
            Ok(())
        }
    }
}

/// Method §3.1 items 4, 5, 8, under the mode's mount gate ([`mount_gate`]); every mode but `Card` stamps the result
/// off-card.
fn preflight(root: &str, expected_source: &str, mode: Mode) -> Result<serde_json::Value, String> {
    // Window 3 (1 November 2026): the mount root is root-owned and runs execute as `ubuntu`, so the data root is the
    // pre-created `/mnt/kingston1tb/nv-stx-dev` (R05). A missing or read-only data root is a precondition: NO DATA,
    // never a start failure that would score as a product failure
    writable_dir(Path::new(root))?;
    let mountinfo = String::from_utf8_lossy(&read(Path::new("/proc/self/mountinfo"))?).into_owned();
    mount_gate(
        &mountinfo,
        root,
        expected_source,
        mode,
        Path::new(CARD_DATA_MOUNT).exists(),
    )?;
    let (total, avail) = sys::space(Path::new(root))?;
    let floor = sys::floor(total, avail);
    if floor == sys::Floor::Refuse {
        return Err(format!(
            "free space {avail} of {total} bytes is below the 5 % floor"
        ));
    }
    let limits = String::from_utf8_lossy(&read(Path::new("/proc/self/limits"))?).into_owned();
    let need = config::FitConfig::starting(root).open_files_needed();
    let soft = sys::open_files_soft(&limits).unwrap_or(0);
    Ok(
        serde_json::json!({"step": "preflight", "offcard": mode != Mode::Card, "host": mode.name(), "data_root": root,
        "fs_total_bytes": total, "fs_available_bytes": avail, "floor": format!("{floor:?}"),
        "open_files_soft": soft, "open_files_needed": need,
        "open_files_note": if soft < need { "unit must set LimitNOFILE (or the harness raises it for its children)" } else { "ok" }}),
    )
}

/// The data root exists, is a directory and accepts a new file: one probe file is created (`create_new`, so nothing
/// is ever overwritten) and removed again. Every failure names the directory.
fn writable_dir(dir: &Path) -> Result<(), String> {
    let md = std::fs::metadata(dir).map_err(|e| format!("data root {}: {e}", dir.display()))?;
    if !md.is_dir() {
        return Err(format!("data root {} is not a directory", dir.display()));
    }
    let probe = dir.join(format!(".nv-stx-write-check-{}", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| format!("data root {} is not writable: {e}", dir.display()))?;
    std::fs::remove_file(&probe)
        .map_err(|e| format!("data root write check {}: {e}", probe.display()))
}

/// Children this run spawned; dropped on every exit path: SIGTERM, a grace period, then SIGKILL. Never touches
/// a process it did not spawn.
struct Spawned(Vec<(&'static str, Child)>);

impl Spawned {
    fn stop(&mut self, grace: Duration) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        while let Some((name, mut c)) = self.0.pop() {
            let t = Instant::now();
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            while t.elapsed() < grace && matches!(c.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(200));
            }
            if matches!(c.try_wait(), Ok(None)) {
                let _ = c.kill();
            }
            let _ = c.wait();
            out.push((name.to_string(), t.elapsed().as_secs_f64()));
        }
        out
    }

    /// SIGKILL every child now, with no grace (a crash, not a stop), and wait for each. `clockstep` only.
    fn kill_now(&mut self) {
        while let Some((_, mut c)) = self.0.pop() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.stop(Duration::from_secs(30));
    }
}

fn foreign_running() -> Option<String> {
    for name in ["pd-server", "tikv-server"] {
        if Command::new("pgrep")
            .arg("-x")
            .arg(name)
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(format!("a {name} process is already running"));
        }
    }
    for port in [2379, 2380, 20160, 20180] {
        if health::http_get(port, "/").is_some()
            || std::net::TcpStream::connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
                .is_ok()
        {
            return Some(format!("something already listens on 127.0.0.1:{port}"));
        }
    }
    None
}

/// One per-second row of the fit's `samples[]`: `t_s`, then `<process>_rss_kib` and `<process>_cpu_ticks` for each
/// spawned process (`pd-server`, `tikv-server`). These are the paths `tests/benchmarks/m0/tikv-pd/benchmark.toml`
/// names; `benchmark_metric_paths_are_what_fit_emits` keeps the two equal.
fn sample_row(t_s: f64, procs: &[(&str, Option<u64>, Option<u64>)]) -> serde_json::Value {
    let mut row = serde_json::json!({ "t_s": t_s });
    for (n, rss, ticks) in procs {
        row[format!("{n}_rss_kib")] = serde_json::json!(rss);
        row[format!("{n}_cpu_ticks")] = serde_json::json!(ticks);
    }
    row
}

fn wait_until(limit: Duration, mut ok: impl FnMut() -> bool) -> Option<f64> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if ok() {
            return Some(t.elapsed().as_secs_f64());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

fn sample(pid: u32) -> (Option<u64>, Option<u64>) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    (sys::rss_kib(&status), sys::cpu_ticks(&stat))
}

fn cmd_fit(bin: &Path, root: &str, source: &str, idle_secs: u64, mode: Mode) -> Result<(), String> {
    // A precondition that is not met (mount identity, free space, a foreign TiKV/PD process or listener) means the
    // harness cannot produce data: NO DATA, reported on stdout with exit 0, never a product failure. Start failures
    // after the preconditions held (PD or TiKV not healthy in time) stay errors (method §3.1, §4).
    let pre = match preflight(root, source, mode) {
        Ok(p) => p,
        Err(why) => {
            emit(&no_data(&format!("precondition: {why}")));
            return Ok(());
        }
    };
    if let Some(why) = foreign_running() {
        emit(&no_data(&format!(
            "refusing to start: {why} (the harness never adopts or stops a foreign process)"
        )));
        return Ok(());
    }
    let c = config::FitConfig::starting(root);
    let cfg_dir = PathBuf::from(format!("{root}/nv-stx-meta/cfg"));
    let (pd_cfg, tikv_cfg) = write_configs(&c, &cfg_dir)?;
    for d in [c.pd_dir(), c.tikv_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| format!("{d}: {e}"))?;
    }
    run_check(&bin.join("pd-server"), &pd_cfg)?;
    run_check(&bin.join("tikv-server"), &tikv_cfg)?;

    // harness-health falsification: with nothing started the probe must report unhealthy, else NO DATA
    if health::probe(c.pd_client_port).is_ok() {
        emit(&no_data("pre-probe healthy with nothing started"));
        return Ok(());
    }
    let mut kids = Spawned(Vec::new());
    let spawn = |name: &str, cfg: &Path| {
        Command::new(bin.join(name))
            .arg("--config")
            .arg(cfg)
            .arg("--log-file")
            .arg(format!("{root}/nv-stx-meta/{name}.log"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {name}: {e}"))
    };
    let t0 = Instant::now();
    kids.0.push(("pd-server", spawn("pd-server", &pd_cfg)?));
    let pd_ready = wait_until(Duration::from_secs(60), || {
        health::pd_healthy(c.pd_client_port)
    });
    let pd_ready_s = pd_ready.ok_or("PD did not become healthy within 60 s")?;
    kids.0
        .push(("tikv-server", spawn("tikv-server", &tikv_cfg)?));
    let tikv_up = wait_until(Duration::from_secs(120), || {
        health::probe(c.pd_client_port).is_ok()
    });
    let tikv_up_s = tikv_up.ok_or("TiKV store did not become Up with a leader within 120 s")?;
    let post_start = health::probe(c.pd_client_port);

    let pids: Vec<(String, u32)> = kids
        .0
        .iter()
        .map(|(n, ch)| (n.to_string(), ch.id()))
        .collect();
    let mut samples = Vec::new();
    let end = Instant::now() + Duration::from_secs(idle_secs);
    while Instant::now() < end {
        // the timestamp is taken before the processes are read, as before the refactor
        let t_s = t0.elapsed().as_secs_f64();
        let procs: Vec<(&str, Option<u64>, Option<u64>)> = pids
            .iter()
            .map(|(n, pid)| {
                let (rss, ticks) = sample(*pid);
                (n.as_str(), rss, ticks)
            })
            .collect();
        samples.push(sample_row(t_s, &procs));
        std::thread::sleep(Duration::from_secs(1));
    }
    let pre_stop = health::probe(c.pd_client_port);
    let stop_s = kids.stop(Duration::from_secs(30));
    let healthy = post_start.is_ok() && pre_stop.is_ok();
    let clk = Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok());
    emit(&serde_json::json!({
        "tool": "tikv-pd-fit", "step": "fit", "pins": verify::PINS.iter().map(|p| format!("{} {}", p.component, p.version)).collect::<Vec<_>>(),
        "verdict": if healthy { "ok" } else { "no-data" },
        "labels": mode.labels(), "host": mode.name(),
        "offcard": mode != Mode::Card, "preflight": pre,
        "probe": {"pre": "unhealthy", "post_start": post_start.err().unwrap_or_else(|| "healthy".into()),
                  "pre_stop": pre_stop.err().unwrap_or_else(|| "healthy".into())},
        "pd_ready_s": pd_ready_s, "tikv_up_after_pd_s": tikv_up_s, "clk_tck": clk.map(|s| s.trim().to_string()),
        "stop_s": stop_s, "samples": samples,
    }));
    Ok(())
}

/// The listener ports every pinned PD/TiKV run must show (method §4 row 2a; `FitConfig::starting`).
const TLS_EXPECTED_PORTS: [u16; 4] = [2379, 2380, 20160, 20180];
/// One window in which every listener must start serving the replacement leaf (OD-ID-16 reload).
const RELOAD_WINDOW: Duration = Duration::from_secs(90);

/// The run verdict with the harness gate applied: an unhealthy harness (PD or the TiKV store not healthy after start
/// or before stop) is NO DATA whatever the matrix showed.
fn tls_final(v: probe::Verdict, harness_healthy: bool) -> probe::Verdict {
    if harness_healthy {
        v
    } else {
        probe::Verdict::NoData("harness unhealthy after start or before stop".into())
    }
}

/// The head of the `tls` result: the fields the run plans key on (`gen.py` `generic_tls`).
fn tls_head(v: &probe::Verdict, harness_healthy: bool, mode: Mode) -> serde_json::Value {
    serde_json::json!({"tool": "tikv-pd-fit", "step": "tls", "verdict": v.name(), "reason": v.reason(),
        "harness": if harness_healthy { "healthy" } else { "unhealthy" },
        "labels": mode.labels(), "host": mode.name(), "offcard": mode != Mode::Card})
}

fn spawn_member(bin: &Path, name: &str, cfg: &Path, root: &str) -> Result<Child, String> {
    Command::new(bin.join(name))
        .arg("--config")
        .arg(cfg)
        .arg("--log-file")
        .arg(format!("{root}/nv-stx-meta/{name}-tls.log"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {name}: {e}"))
}

/// WP-M0-11 task 2a (method §4 row 2a; CT-ID-24, TiKV/PD half): start single-member PD and TiKV with TLS on every
/// listener under a run-scoped `meta` CA, census their listeners, probe each with the four client identities, check
/// certificate reload without restart (OD-ID-16), stop, and remove the keys. Preconditions as `fit`: unmet means NO
/// DATA with exit 0; a start failure after they held is an error.
/// The `tls` run follows SEAM-13 0.10's TiKV/PD listener rule by default (OD-ID-16, #323): TiKV `status-addr = ""`
/// and `cert-allowed-cn` = the meta peer CNs plus `storage/q/cp-019` on PD and TiKV. The two fields undo one part
/// each, only for qualification runs (purpose `qualification`, the #320 baseline), never for CT-ID-24.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TlsOpts {
    /// `--no-cert-allowed-cn`: leave `security.cert-allowed-cn` unset.
    no_cert_allowed_cn: bool,
    /// `--tikv-status on`: keep TiKV's status listener 20180.
    tikv_status_on: bool,
}

/// The verdict of one listener under the SEAM-13 0.10 rule (CT-ID-24): an expected service port gets the full meta
/// rule; the TiKV status port, when the rule removed it, fails by being there; any other listener must be
/// loopback-only and serve nothing.
fn rule_verdict(
    port: u16,
    expected: &[u16],
    status_port: u16,
    loopback_only: bool,
    results: &[(probe::Case, probe::Outcome)],
) -> probe::Verdict {
    if expected.contains(&port) {
        probe::listener_verdict(results)
    } else if port == status_port {
        probe::Verdict::Fail(
            "the TiKV status listener is present; the rule requires it absent".into(),
        )
    } else {
        probe::serves_nothing_verdict(loopback_only, results)
    }
}

fn tls_opts(args: &[String]) -> Result<TlsOpts, String> {
    let mut o = TlsOpts::default();
    let mut i = 4;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "--no-cert-allowed-cn" => o.no_cert_allowed_cn = true,
            "--tikv-status" if args.get(i + 1).map(String::as_str) == Some("on") => {
                o.tikv_status_on = true;
                i += 1;
            }
            "--allow-offcard-dir" | "--generic-host" => {}
            other => return Err(format!("unknown tls option {other}\n{USAGE}")),
        }
        i += 1;
    }
    Ok(o)
}

/// The preconditions of a step that writes a run-scoped key directory (`tls`, `authority`), in order: `preflight`,
/// then a foreign TiKV/PD (`foreign`: `foreign_running` in production; the tests inject it, so the host's processes
/// and listeners never decide a unit test), then `{root}/nv-stx-meta/{key_dir}` left by an earlier run.
/// `Ok(the preflight json)` or `Err(the NO DATA json the step emits)`. It leaves nothing behind (`preflight`'s write
/// check removes its own probe file) and never creates or removes a key directory.
fn key_dir_gate(
    step: &str,
    key_dir: &str,
    root: &str,
    source: &str,
    mode: Mode,
    foreign: impl FnOnce() -> Option<String>,
) -> Result<serde_json::Value, serde_json::Value> {
    let pre = preflight(root, source, mode)
        .map_err(|why| no_data_in(step, &format!("precondition: {why}")))?;
    if let Some(why) = foreign() {
        return Err(no_data_in(
            step,
            &format!(
                "refusing to start: {why} (the harness never adopts or stops a foreign process)"
            ),
        ));
    }
    let key_path = PathBuf::from(format!("{root}/nv-stx-meta/{key_dir}"));
    if key_path.exists() {
        // a key directory this run did not create (an earlier run was killed): a precondition, never reused or
        // removed by this run, and never scored as a product failure
        return Err(no_data_in(
            step,
            &format!(
                "precondition: {} exists from an earlier run",
                key_path.display()
            ),
        ));
    }
    Ok(pre)
}

/// The `tls` preconditions (`key_dir_gate` with the key directory `nv-stx-meta/tls`).
fn tls_gate(
    root: &str,
    source: &str,
    mode: Mode,
    foreign: impl FnOnce() -> Option<String>,
) -> Result<serde_json::Value, serde_json::Value> {
    key_dir_gate("tls", "tls", root, source, mode, foreign)
}

fn cmd_tls(bin: &Path, root: &str, source: &str, mode: Mode, opts: TlsOpts) -> Result<(), String> {
    let pre = match tls_gate(root, source, mode, foreign_running) {
        Ok(p) => p,
        Err(nd) => {
            emit(&nd);
            return Ok(());
        }
    };
    let tls_path = PathBuf::from(format!("{root}/nv-stx-meta/tls"));
    let run_tag = format!("tls-{}", std::process::id());
    let pki = pki::RunPki::generate(&run_tag)?;
    std::fs::create_dir_all(format!("{root}/nv-stx-meta")).map_err(|e| format!("{root}: {e}"))?;
    // declared before the children, so it drops after them: the processes stop before their keys go
    let tls_dir = pki::TlsDir::create(&tls_path)?;
    let files = tls_dir.write(&pki)?;
    let mut c = config::FitConfig::starting(root);
    c.tls = Some(files.clone());
    // SEAM-13 OD-ID-16: the listener rule (status server off, cert-allowed-cn) unless a qualification variant undoes it
    if !opts.no_cert_allowed_cn {
        c.cert_allowed_cn = pki::meta_cns(&run_tag);
    }
    c.tikv_status = opts.tikv_status_on;
    let expected: Vec<u16> = TLS_EXPECTED_PORTS
        .iter()
        .copied()
        .filter(|p| opts.tikv_status_on || *p != c.tikv_status_port)
        .collect();
    let (pd_cfg, tikv_cfg) = write_configs(&c, Path::new(&format!("{root}/nv-stx-meta/cfg-tls")))?;
    for d in [c.pd_dir(), c.tikv_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| format!("{d}: {e}"))?;
    }
    run_check(&bin.join("pd-server"), &pd_cfg)?;
    run_check(&bin.join("tikv-server"), &tikv_cfg)?;

    let clients = probe::Clients::new(&pki)?;
    let pd_addr = std::net::SocketAddr::from(([127, 0, 0, 1], c.pd_client_port));
    let get = |p: &str| probe::tls_http_get(pd_addr, p, std::sync::Arc::clone(&clients.health));
    // harness-health falsification: with nothing started the TLS probe must report unhealthy, else NO DATA
    if health::probe_with(get).is_ok() {
        emit(&no_data_in("tls", "pre-probe healthy with nothing started"));
        return Ok(());
    }
    let mut kids = Spawned(Vec::new());
    let t0 = Instant::now();
    kids.0
        .push(("pd-server", spawn_member(bin, "pd-server", &pd_cfg, root)?));
    let pd_ready_s = wait_until(Duration::from_secs(60), || health::pd_healthy_with(get))
        .ok_or("PD did not become healthy over TLS within 60 s (see pd-server-tls.log)")?;
    kids.0.push((
        "tikv-server",
        spawn_member(bin, "tikv-server", &tikv_cfg, root)?,
    ));
    let tikv_up_s = wait_until(Duration::from_secs(120), || health::probe_with(get).is_ok())
        .ok_or(
            "TiKV store did not become Up with a leader within 120 s (see tikv-server-tls.log)",
        )?;
    let started_s = t0.elapsed().as_secs_f64();
    let post_start = health::probe_with(get);

    let pids: Vec<(String, u32)> = kids
        .0
        .iter()
        .map(|(n, ch)| (n.to_string(), ch.id()))
        .collect();
    let census = probe::census(&pids)?;
    let mut verdicts = Vec::new();
    let mut listeners = Vec::new();
    for l in &census {
        let target = l.target();
        let results: Vec<(probe::Case, probe::Outcome)> = probe::Case::ALL
            .iter()
            .map(|k| (*k, clients.probe(target, *k)))
            .collect();
        // SEAM-13 OD-ID-16: (CT-ID-24) the TiKV/PD service ports get the full meta rule; with the rule, a status
        // listener is a failure by being there; any other listener (PD's proxy.go loopback ports) must be
        // loopback-only and serve nothing
        let v = rule_verdict(
            l.bind.port(),
            &expected,
            c.tikv_status_port,
            l.loopback_only(),
            &results,
        );
        let mut cases = serde_json::Map::new();
        for (k, o) in &results {
            cases.insert(k.name().into(), o.to_json());
        }
        // OD-ID-16 qualification: on a listener that served a client with no certificate, which status endpoints
        // answer it (status line and size only, never a body)
        let anonymous_ok = results
            .iter()
            .any(|(k, o)| *k == probe::Case::NoCert && o.accepted());
        let endpoints: Option<serde_json::Map<String, serde_json::Value>> =
            anonymous_ok.then(|| {
                probe::endpoint_census(target, &clients.anonymous_http1, probe::STATUS_PATHS)
                    .into_iter()
                    .map(|(p, o)| (p, o.to_json()))
                    .collect()
            });
        listeners.push(
            serde_json::json!({"process": l.process, "bind": l.bind.to_string(),
            "loopback_only": l.loopback_only(), "probed": target.to_string(),
            "verdict": v.name(), "reason": v.reason(), "cases": cases,
            "unauthenticated_endpoints": endpoints}),
        );
        verdicts.push((l.bind, v));
    }

    // OD-ID-16: replace the served leaf on disk and watch every listener, in one window, for the new certificate
    let next_sha = pki::sha256_hex(&pki.server_next.cert_der);
    pki::install(&files, &pki.server_next)?;
    let t_reload = Instant::now();
    let mut reloaded: Vec<Option<f64>> = vec![None; census.len()];
    let valid = clients
        .get(probe::Case::ValidMeta)
        .ok_or("no client for case (d)")?;
    while reloaded.iter().any(Option::is_none) && t_reload.elapsed() < RELOAD_WINDOW {
        for (i, l) in census.iter().enumerate() {
            if reloaded.get(i).is_some_and(Option::is_none)
                && let probe::Outcome::Accepted { peer_sha256, .. } =
                    probe::probe(l.target(), std::sync::Arc::clone(&valid))
                && peer_sha256.as_deref() == Some(next_sha.as_str())
            {
                reloaded[i] = Some(t_reload.elapsed().as_secs_f64());
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let reload: Vec<_> = census
        .iter()
        .zip(&reloaded)
        .map(|(l, r)| {
            let after = probe::probe(l.target(), std::sync::Arc::clone(&valid));
            serde_json::json!({"bind": l.bind.to_string(), "process": l.process,
                "reloaded_after_s": r, "not_reloaded_within_s": r.map_or(Some(RELOAD_WINDOW.as_secs()), |_| None),
                "after_reload_d": after.to_json()})
        })
        .collect();

    let pre_stop = health::probe_with(get);
    let stop_s = kids.stop(Duration::from_secs(30));
    let keys_removed = tls_dir.remove();
    let healthy = post_start.is_ok() && pre_stop.is_ok();
    let v = tls_final(probe::run_verdict(&verdicts, &expected), healthy);
    let mut out = tls_head(&v, healthy, mode);
    let extra = serde_json::json!({
        "pins": verify::PINS.iter().map(|p| format!("{} {}", p.component, p.version)).collect::<Vec<_>>(),
        "preflight": pre,
        "probe": {"pre": "unhealthy", "post_start": post_start.err().unwrap_or_else(|| "healthy".into()),
                  "pre_stop": pre_stop.err().unwrap_or_else(|| "healthy".into())},
        "pki": {"ca_alg": pki::CA_ALG, "leaf_alg": pki::LEAF_ALG, "client_tls": "TLSv1_3 and TLSv1_2 offered, aws-lc-rs",
                "meta_ca_sha256": pki::sha256_hex(&pki.meta_ca_der), "svc_ca_sha256": pki::sha256_hex(&pki.svc_ca_der),
                "server_sha256": pki::sha256_hex(&pki.server.cert_der), "server_next_sha256": next_sha},
        "expected_ports": expected, "listeners": listeners, "reload": reload,
        "variant": {"purpose": if opts == TlsOpts::default() { "ct" } else { "qualification" },
                    "cert_allowed_cn": c.cert_allowed_cn, "tikv_status_addr": if c.tikv_status { "127.0.0.1:20180" } else { "" }},
        "pd_ready_s": pd_ready_s, "tikv_up_after_pd_s": tikv_up_s, "started_s": started_s,
        "stop_s": stop_s, "keys_removed": keys_removed,
    });
    if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    emit(&out);
    Ok(())
}

/// Every scenario of one `authority` run completes within this (method §4: a bounded run).
const AUTHORITY_SCENARIO_LIMIT: Duration = Duration::from_secs(300);

/// The head of the `authority` result: the fields the run plan keys on (`gen.py` `generic_authority`).
fn authority_head(
    v: &str,
    reason: &str,
    harness_healthy: bool,
    mode: Mode,
    results: &[scenarios::Outcome],
) -> serde_json::Value {
    let mut cases: serde_json::Map<String, serde_json::Value> = results
        .iter()
        .map(|(n, r)| {
            let s = match r {
                Ok(()) => "pass".to_owned(),
                Err(e) => format!("fail: {e}"),
            };
            ((*n).to_owned(), serde_json::Value::String(s))
        })
        .collect();
    // the LB adapter scenarios a bed or card binary cannot contain (no test-doubles): listed, never pass or fail
    for n in scenarios::not_built() {
        cases.insert(
            (*n).to_owned(),
            serde_json::Value::String(scenarios::NOT_BUILT_REASON.to_owned()),
        );
    }
    // D37: the scenarios that need the server probe, which this mode does not pass
    for n in scenarios::probe_scenarios() {
        cases
            .entry((*n).to_owned())
            .or_insert_with(|| serde_json::Value::String(scenarios::PROBE_REASON.to_owned()));
    }
    serde_json::json!({"tool": "tikv-pd-fit", "step": "authority", "verdict": v, "reason": reason,
        "harness": if harness_healthy { "healthy" } else { "unhealthy" },
        "labels": mode.labels(), "host": mode.name(), "offcard": mode != Mode::Card, "scenarios": cases,
        "not_built": scenarios::not_built()})
}

/// The `authority` preconditions (`key_dir_gate` with the key directory `nv-stx-meta/tls-authority`).
fn authority_gate(
    root: &str,
    source: &str,
    mode: Mode,
    foreign: impl FnOnce() -> Option<String>,
) -> Result<serde_json::Value, serde_json::Value> {
    key_dir_gate("authority", "tls-authority", root, source, mode, foreign)
}

/// D36 WP-D0-14 S2-min-a T2: start single-member PD and TiKV with TLS under a run-scoped `meta` CA and the SEAM-13
/// listener rule (as `tls`, but with its own key directory `nv-stx-meta/tls-authority` and its own config directory,
/// so neither step ever touches the other's keys), connect CP-019's
/// `TikvAuthority` with the run's `storage/q/cp-019` client leaf (mTLS only, INV-MD-01), run the scenarios S1-S5
/// (`scenarios.rs`), stop, and remove the keys. Harness gate: unhealthy with nothing started, healthy after start and
/// before stop; anything else is NO DATA. Preconditions as `fit`: unmet means NO DATA with exit 0.
fn cmd_authority(bin: &Path, root: &str, source: &str, mode: Mode) -> Result<(), String> {
    const STEP: &str = "authority";
    let pre = match authority_gate(root, source, mode, foreign_running) {
        Ok(p) => p,
        Err(nd) => {
            emit(&nd);
            return Ok(());
        }
    };
    let tls_path = PathBuf::from(format!("{root}/nv-stx-meta/tls-authority"));
    let run_tag = format!("authority-{}", std::process::id());
    let pki = pki::RunPki::generate(&run_tag)?;
    std::fs::create_dir_all(format!("{root}/nv-stx-meta")).map_err(|e| format!("{root}: {e}"))?;
    // declared before the children, so it drops after them: the processes stop before their keys go
    let tls_dir = pki::TlsDir::create(&tls_path)?;
    let files = tls_dir.write(&pki)?;
    let (client_cert, client_key) = tls_dir.write_client(&pki.client_meta)?;
    let mut c = config::FitConfig::starting(root);
    c.tls = Some(files.clone());
    // SEAM-13 OD-ID-16: the CT-ID-24 listener rule (status server off, cert-allowed-cn)
    c.cert_allowed_cn = pki::meta_cns(&run_tag);
    c.tikv_status = false;
    let (pd_cfg, tikv_cfg) =
        write_configs(&c, Path::new(&format!("{root}/nv-stx-meta/cfg-authority")))?;
    for d in [c.pd_dir(), c.tikv_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| format!("{d}: {e}"))?;
    }
    run_check(&bin.join("pd-server"), &pd_cfg)?;
    run_check(&bin.join("tikv-server"), &tikv_cfg)?;

    let clients = probe::Clients::new(&pki)?;
    let pd_addr = std::net::SocketAddr::from(([127, 0, 0, 1], c.pd_client_port));
    let get = |p: &str| probe::tls_http_get(pd_addr, p, std::sync::Arc::clone(&clients.health));
    // harness-health falsification: with nothing started the TLS probe must report unhealthy, else NO DATA
    if health::probe_with(get).is_ok() {
        emit(&no_data_in(STEP, "pre-probe healthy with nothing started"));
        return Ok(());
    }
    let mut kids = Spawned(Vec::new());
    let t0 = Instant::now();
    kids.0
        .push(("pd-server", spawn_member(bin, "pd-server", &pd_cfg, root)?));
    wait_until(Duration::from_secs(60), || health::pd_healthy_with(get))
        .ok_or("PD did not become healthy over TLS within 60 s (see pd-server-tls.log)")?;
    kids.0.push((
        "tikv-server",
        spawn_member(bin, "tikv-server", &tikv_cfg, root)?,
    ));
    wait_until(Duration::from_secs(120), || health::probe_with(get).is_ok()).ok_or(
        "TiKV store did not become Up with a leader within 120 s (see tikv-server-tls.log)",
    )?;
    let started_s = t0.elapsed().as_secs_f64();
    let post_start = health::probe_with(get);

    let tls = nv_stx_cp_019_tikv_metadata::client::MetaTls {
        ca: nv_stx_cp_019_tikv_metadata::client::MetaCaBundle::from_meta_plane_pem(PathBuf::from(
            &files.ca,
        )),
        cert: PathBuf::from(client_cert),
        key: PathBuf::from(client_key),
    };
    let t1 = Instant::now();
    // no server probe (PD's HTTP API): S17-S18 are listed as not run
    let results =
        scenarios::connect_and_run(&pd_addr.to_string(), &tls, AUTHORITY_SCENARIO_LIMIT, None);
    let scenarios_s = t1.elapsed().as_secs_f64();

    let pre_stop = health::probe_with(get);
    let stop_s = kids.stop(Duration::from_secs(30));
    let keys_removed = tls_dir.remove();
    let healthy = post_start.is_ok() && pre_stop.is_ok();
    let (v, reason) = scenarios::verdict(&results, healthy);
    let mut out = authority_head(v, &reason, healthy, mode, &results);
    let extra = serde_json::json!({
        "pins": verify::PINS.iter().map(|p| format!("{} {}", p.component, p.version)).collect::<Vec<_>>(),
        "preflight": pre,
        "probe": {"pre": "unhealthy", "post_start": post_start.err().unwrap_or_else(|| "healthy".into()),
                  "pre_stop": pre_stop.err().unwrap_or_else(|| "healthy".into())},
        "client": {"identity": "storage/q/cp-019", "tls": "mTLS, aws-lc-rs process default"},
        "started_s": started_s, "scenarios_s": scenarios_s, "stop_s": stop_s, "keys_removed": keys_removed,
    });
    if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    emit(&out);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The `authority` plan (`gen.py` `generic_authority`) keys on these exact pretty-printed lines.
    #[test]
    fn authority_markers_match_the_run_plan() {
        let gh = Mode::GenericHost;
        let ok: Vec<scenarios::Outcome> = vec![("s1_publication", Ok(()))];
        let (v, r) = scenarios::verdict(&ok, true);
        let pass = serde_json::to_string_pretty(&authority_head(v, &r, true, gh, &ok)).unwrap();
        for m in [
            "\"verdict\": \"pass\"",
            "\"step\": \"authority\"",
            "\"host\": \"generic-host\"",
            "\"offcard\": true",
            "\"harness\": \"healthy\"",
            "\"s1_publication\": \"pass\"",
        ] {
            assert!(pass.contains(m), "{m} not in {pass}");
        }
        // the harness gate: unhealthy turns passing scenarios into NO DATA, never a pass
        let (v, r) = scenarios::verdict(&ok, false);
        let nd = serde_json::to_string_pretty(&authority_head(v, &r, false, gh, &ok)).unwrap();
        assert!(nd.contains("\"verdict\": \"no-data\"") && !nd.contains("\"verdict\": \"pass\""));
        // a failed scenario on a healthy harness is a failure that names it
        let bad: Vec<scenarios::Outcome> = vec![("s3_namespace_isolation", Err("leak".into()))];
        let (v, r) = scenarios::verdict(&bad, true);
        let f = authority_head(v, &r, true, gh, &bad);
        assert_eq!(f["verdict"], "fail");
        assert_eq!(f["scenarios"]["s3_namespace_isolation"], "fail: leak");
    }

    /// GuardStandIns is sealed (the #618 owner follow-up): the LB adapter scenarios exist only with CP-019's
    /// `test-doubles` door. Without it they are listed `not-built`, never `pass` or `fail` and never dropped; with it,
    /// nothing is listed.
    #[test]
    fn lb_adapter_scenarios_are_not_built_without_the_door() {
        let gh = Mode::GenericHost;
        let ok: Vec<scenarios::Outcome> = vec![("s1_publication", Ok(()))];
        let (v, r) = scenarios::verdict(&ok, true);
        let head = authority_head(v, &r, true, gh, &ok);
        let nb = scenarios::not_built();
        if cfg!(feature = "test-doubles") {
            assert!(nb.is_empty(), "{nb:?}");
        } else {
            let mut want = vec!["s9_read_policy_state", "s11_resolve_read"];
            if cfg!(feature = "bed-config-source") {
                want.insert(1, "s10_bed_seed_lookup_credential");
                want.push("s12_bed_seed_bucket_policy_state");
                want.push("s13_exec_reads");
                want.push("s33_bed_rewrite_index_definitions");
            }
            want.push("s34_size_index_search");
            want.push("s23_fenced_read_with_locks");
            want.push("s27_async_commit");
            want.push("s24_mvcc_safe_point");
            // S32 (the bed's replay reads) needs the bed source: a build without it lists it not-built
            if !cfg!(feature = "bed-config-source") {
                want.push("s32_bed_replay_reads");
            }
            // S42 (S6.23 J1) needs both the bed source and the test-doubles door
            if cfg!(feature = "bed-config-source") {
                want.push("s42_listing_vs_delete_bucket");
                want.push("s43_listing_after_delete_bucket_lock");
            }
            // S48 (S4.18 T2-1b) needs the GC test timings (test-doubles)
            want.push("s48_backup_ticket");
            // S58 (S4.32 S6r PR C L1) needs the test ProtectionAudit scope (test-doubles)
            want.push("s58_protection_audit_pairing");
            assert_eq!(nb, want.as_slice());
        }
        assert_eq!(head["not_built"], serde_json::json!(nb));
        for n in nb {
            assert_eq!(head["scenarios"][*n], scenarios::NOT_BUILT_REASON, "{n}");
            assert!(!scenarios::NOT_BUILT_REASON.starts_with("pass"));
            assert!(!scenarios::NOT_BUILT_REASON.starts_with("fail"));
        }
        // a not-built scenario never turns the run's own verdict
        assert_eq!(head["verdict"], "pass");
    }

    /// The run plan keys on these exact pretty-printed lines (tests/benchmarks/m0/runs/README.md).
    #[test]
    fn verdict_markers_match_the_run_plan() {
        let nd = serde_json::to_string_pretty(&no_data("x")).unwrap();
        assert!(nd.contains("\"verdict\": \"no-data\""), "{nd}");
        // WP-M0-11 task 2a generic plans (gen.py `generic_tls`): the head `cmd_tls` emits
        let gh = Mode::GenericHost;
        let pass =
            serde_json::to_string_pretty(&tls_head(&probe::Verdict::Pass, true, gh)).unwrap();
        for m in [
            "\"verdict\": \"pass\"",
            "\"host\": \"generic-host\"",
            "\"offcard\": true",
            "\"harness\": \"healthy\"",
        ] {
            assert!(pass.contains(m), "{m} not in {pass}");
        }
        // the harness gate: an unhealthy harness turns even a passing matrix into NO DATA
        let v = tls_final(probe::Verdict::Pass, false);
        let unhealthy = serde_json::to_string_pretty(&tls_head(&v, false, gh)).unwrap();
        assert!(
            unhealthy.contains("\"verdict\": \"no-data\"") && !unhealthy.contains("\"pass\""),
            "{unhealthy}"
        );
        let early = serde_json::to_string_pretty(&no_data_in("tls", "x")).unwrap();
        assert!(early.contains("\"verdict\": \"no-data\"") && early.contains("\"step\": \"tls\""));
        // a failing matrix stays a failure with a healthy harness
        let f = tls_head(&tls_final(probe::Verdict::Fail("x".into()), true), true, gh);
        assert_eq!(f["verdict"], "fail");
        let ok =
            serde_json::to_string_pretty(&serde_json::json!({"verdict": "ok", "offcard": false}))
                .unwrap();
        assert!(
            ok.contains("\"verdict\": \"ok\"") && ok.contains("\"offcard\": false"),
            "{ok}"
        );
        // D35 generic-host plans (gen.py `generic_fit`): the same expressions `cmd_fit` emits for the mode
        let m = Mode::GenericHost;
        let g = serde_json::to_string_pretty(
            &serde_json::json!({"verdict": "ok", "host": m.name(), "offcard": m != Mode::Card}),
        )
        .unwrap();
        assert!(
            g.contains("\"host\": \"generic-host\"") && g.contains("\"offcard\": true"),
            "{g}"
        );
        // and a card run never prints the generic-host marker
        let c =
            serde_json::to_string_pretty(&serde_json::json!({"host": Mode::Card.name()})).unwrap();
        assert!(!c.contains("\"host\": \"generic-host\""), "{c}");
    }

    /// The idle-fit benchmark definition (`tests/benchmarks/m0/tikv-pd/benchmark.toml`, CT-MD-39) names metrics as
    /// paths in this tool's JSON. Every `samples[].<k>` path must be a key of the row `cmd_fit` builds for its two
    /// processes, and every top-level path must be a key of the fit result `emit`s. The expected names come from the
    /// definition file on disk and the actual ones from the code path, so a change to either alone fails here.
    #[test]
    fn benchmark_metric_paths_are_what_fit_emits() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/benchmarks/m0/tikv-pd/benchmark.toml");
        let text = std::fs::read_to_string(&p).unwrap();
        // the `metrics = [ ... ]` block, one quoted path per line (plain parsing: no toml dependency here)
        let start = text
            .find("\nmetrics = [")
            .expect("benchmark.toml has a metrics list");
        let block = &text[start + 1..]; // from `metrics = [` itself
        let end = block.find("\n]").expect("the metrics list is closed");
        let metrics: Vec<&str> = block[..end]
            .lines()
            .skip(1) // the `metrics = [` line
            .map(|l| l.trim().trim_end_matches(',').trim_matches('"'))
            .filter(|l| !l.is_empty())
            .collect();
        // harness health: the whole list was read, including both kinds of path
        assert!(metrics.len() >= 7, "{metrics:?}");
        assert!(
            metrics.iter().any(|m| m.starts_with("samples[].")),
            "{metrics:?}"
        );
        let row = sample_row(
            0.0,
            &[
                ("pd-server", Some(1), Some(1)),
                ("tikv-server", Some(1), Some(1)),
            ],
        );
        let src = include_str!("main.rs");
        for m in metrics {
            if let Some(k) = m.strip_prefix("samples[].") {
                assert!(
                    row.get(k).is_some(),
                    "benchmark metric `{m}` is not a key of the sample row {row}"
                );
            } else {
                assert!(
                    src.contains(&format!("\"{m}\": ")),
                    "benchmark metric `{m}` is not a key of the fit result"
                );
            }
        }
    }

    /// An unmet precondition is NO DATA (Ok, with the no-data verdict on stdout), never an error exit: here the data
    /// root is a temp directory, which is not XFS from the expected device.
    #[test]
    fn unmet_precondition_is_no_data_not_an_error() {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return; // a card host: the mount gate would see the real disk
        }
        let root = std::env::temp_dir();
        let r = cmd_fit(
            Path::new("/nonexistent-bin"),
            root.to_str().unwrap(),
            "/dev/nvme1n1",
            1,
            Mode::Card,
        );
        assert_eq!(r, Ok(()));
    }

    /// A foreign TiKV/PD probe for the gate tests: injected, so the result never depends on this host's processes or
    /// listeners (another lane's real PD/TiKV on the shared builder used to turn these tests red).
    type Probe = Box<dyn FnOnce() -> Option<String>>;

    fn no_foreign() -> Probe {
        Box::new(|| None)
    }

    /// The cases both key-directory gates share. `gate` is the gate of `step`, whose key directory is `own`; `other`
    /// is the other step's key directory. Every assert prints the NO DATA json, so a red run names the precondition
    /// that fired, and for a foreign TiKV/PD which half (`a pd-server process` or `something already listens on`).
    /// Returns the temp directory; its `leftover` root holds `nv-stx-meta/{own}/marker`.
    fn key_dir_gate_cases(
        step: &str,
        own: &str,
        other: &str,
        gate: &dyn Fn(&str, Probe) -> Result<serde_json::Value, serde_json::Value>,
    ) -> PathBuf {
        let tmp = std::env::temp_dir().join(format!("tikv-pd-{step}-pre-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let fresh = |name: &str| {
            let p = tmp.join(name);
            std::fs::create_dir_all(&p).unwrap();
            p.to_str().unwrap().to_owned()
        };
        // Reached: a key directory left by an earlier run is NO DATA with its exact reason, and is left alone
        let base = fresh("leftover");
        let leftover = tmp.join("leftover/nv-stx-meta").join(own);
        std::fs::create_dir_all(&leftover).unwrap();
        std::fs::write(leftover.join("marker"), b"x").unwrap();
        assert!(
            preflight(&base, "/dev/x", Mode::Offcard).is_ok(),
            "harness: preflight of the temp root"
        );
        let nd = gate(&base, no_foreign()).expect_err("a leftover key directory is NO DATA");
        assert_eq!(nd["step"], step, "{nd}");
        assert_eq!(nd["verdict"], "no-data", "{nd}");
        assert_eq!(
            nd["reason"],
            format!("precondition: {base}/nv-stx-meta/{own} exists from an earlier run"),
            "{nd}"
        );
        assert!(
            leftover.join("marker").exists(),
            "never removed or reused: {nd}"
        );
        // positive control: with no key directory the same gate passes, so the key directory caused the refusal
        let clean = fresh("clean");
        match gate(&clean, no_foreign()) {
            Ok(pre) => assert_eq!(pre["step"], "preflight", "{pre}"),
            Err(nd) => panic!("a clean root passes the {step} gate: {nd}"),
        }
        // each gate refuses only its own key directory
        let beside = fresh("other");
        std::fs::create_dir_all(tmp.join("other/nv-stx-meta").join(other)).unwrap();
        if let Err(nd) = gate(&beside, no_foreign()) {
            panic!("nv-stx-meta/{other} never stops {step}: {nd}");
        }
        // DENY, both halves of the foreign check, which comes before the key directory
        for why in [
            "a pd-server process is already running",
            "something already listens on 127.0.0.1:2379",
        ] {
            let w = why.to_owned();
            let nd =
                gate(&base, Box::new(move || Some(w))).expect_err("a foreign TiKV/PD is NO DATA");
            assert_eq!(nd["step"], step, "{nd}");
            assert_eq!(
                nd["reason"],
                format!(
                    "refusing to start: {why} (the harness never adopts or stops a foreign process)"
                ),
                "{nd}"
            );
            assert!(leftover.join("marker").exists(), "{nd}");
        }
        // a missing data root comes first of all
        let missing = tmp.join("missing");
        let nd =
            gate(missing.to_str().unwrap(), no_foreign()).expect_err("a missing root is NO DATA");
        assert!(
            nd["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with("precondition: data root")),
            "{nd}"
        );
        tmp
    }

    /// The `tls` preconditions are NO DATA (exit 0), never an error: a data root that is not writable, a foreign
    /// TiKV/PD, and a key directory left by an earlier run, which this run neither reuses nor removes.
    #[test]
    fn tls_preconditions_are_no_data_and_a_leftover_key_dir_is_left_alone() {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return; // a card host: off-card mode is refused there
        }
        let tmp = key_dir_gate_cases("tls", "tls", "tls-authority", &|root, probe| {
            tls_gate(root, "/dev/x", Mode::Offcard, probe)
        });
        // end to end, with the real probe: exit 0 whatever this host shows. Only on the leftover root and a missing
        // root, where every precondition outcome is NO DATA and nothing is generated or spawned
        for root in [tmp.join("leftover"), tmp.join("missing")] {
            let r = cmd_tls(
                Path::new("/nonexistent-bin"),
                root.to_str().unwrap(),
                "/dev/x",
                Mode::Offcard,
                TlsOpts::default(),
            );
            assert_eq!(r, Ok(()), "{}", root.display());
        }
        assert!(tmp.join("leftover/nv-stx-meta/tls/marker").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The `authority` preconditions, as `tls`'s, against its own key directory `nv-stx-meta/tls-authority`.
    #[test]
    fn authority_preconditions_are_no_data_and_a_leftover_key_dir_is_left_alone() {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return; // a card host: off-card mode is refused there
        }
        let tmp = key_dir_gate_cases("authority", "tls-authority", "tls", &|root, probe| {
            authority_gate(root, "/dev/x", Mode::Offcard, probe)
        });
        for root in [tmp.join("leftover"), tmp.join("missing")] {
            let r = cmd_authority(
                Path::new("/nonexistent-bin"),
                root.to_str().unwrap(),
                "/dev/x",
                Mode::Offcard,
            );
            assert_eq!(r, Ok(()), "{}", root.display());
        }
        assert!(
            tmp.join("leftover/nv-stx-meta/tls-authority/marker")
                .exists()
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// SEAM-13 0.10 (CT-ID-24) per listener, from synthetic outcomes:
    /// - DENY: under the rule, a status listener on 20180 fails even though its matrix would pass;
    /// - PRESERVE: in the `--tikv-status on` variant (20180 expected) the same matrix passes;
    /// - a service port uses the meta rule, and a proxy port the serve-nothing rule.
    #[test]
    fn rule_verdict_requires_the_status_port_absent() {
        use probe::{Case, Outcome, Verdict};
        let acc = || Outcome::Accepted {
            alpn: None,
            version: String::new(),
            suite: String::new(),
            group: None,
            peer_sha256: None,
            bytes: 1,
            head: None,
        };
        let refused = || Outcome::Refused {
            stage: "handshake",
            alert: None,
            detail: String::new(),
        };
        let meta_ok: Vec<_> = Case::ALL
            .iter()
            .map(|c| {
                (
                    *c,
                    if *c == Case::ValidMeta {
                        acc()
                    } else {
                        refused()
                    },
                )
            })
            .collect();
        let all_refused: Vec<_> = Case::ALL.iter().map(|c| (*c, refused())).collect();
        let rule = [2379, 2380, 20160];
        let variant = [2379, 2380, 20160, 20180];
        assert!(matches!(
            rule_verdict(20180, &rule, 20180, true, &meta_ok),
            Verdict::Fail(r) if r.contains("status listener is present")
        ));
        assert_eq!(
            rule_verdict(20180, &variant, 20180, true, &meta_ok),
            Verdict::Pass
        );
        assert_eq!(
            rule_verdict(2379, &rule, 20180, true, &meta_ok),
            Verdict::Pass
        );
        // a service port that serves nothing has no positive control: NO DATA, never the proxy pass
        assert!(matches!(
            rule_verdict(2380, &rule, 20180, true, &all_refused),
            Verdict::NoData(_)
        ));
        assert_eq!(
            rule_verdict(41000, &rule, 20180, true, &all_refused),
            Verdict::Pass
        );
        assert!(matches!(
            rule_verdict(41000, &rule, 20180, true, &meta_ok),
            Verdict::Fail(_)
        ));
    }

    /// The qualification flags parse; anything else after the three positionals is refused (no silent typo).
    #[test]
    fn tls_options_parse_and_refuse_unknowns() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let base = ["tls", "b", "r", "d"];
        assert_eq!(tls_opts(&a(&base)), Ok(TlsOpts::default()));
        let all = [
            &base[..],
            &[
                "--generic-host",
                "--no-cert-allowed-cn",
                "--tikv-status",
                "on",
            ],
        ]
        .concat();
        assert_eq!(
            tls_opts(&a(&all)),
            Ok(TlsOpts {
                no_cert_allowed_cn: true,
                tikv_status_on: true
            })
        );
        // the default is the SEAM-13 0.10 rule; the old opt-in spellings are refused, never silently ignored
        assert!(tls_opts(&a(&[&base[..], &["--tikv-status", "off"]].concat())).is_err());
        assert!(tls_opts(&a(&[&base[..], &["--cert-allowed-cn"]].concat())).is_err());
        assert!(tls_opts(&a(&[&base[..], &["--cert-allowed"]].concat())).is_err());
    }

    /// Window 3 both halves: a data root that is missing or not writable fails the preflight (so `cmd_fit` reports
    /// NO DATA), and creates nothing; a writable root passes and leaves no probe file behind.
    #[test]
    fn missing_or_read_only_data_root_is_no_data_and_a_writable_one_passes() {
        use std::os::unix::fs::PermissionsExt;
        if Path::new(CARD_DATA_MOUNT).exists() {
            return; // a card host: off-card mode is refused there
        }
        let base = std::env::temp_dir().join(format!("tikv-pd-fit-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // DENY: missing
        let missing = base.join("nv-stx-dev");
        let e = preflight(missing.to_str().unwrap(), "/dev/nvme1n1", Mode::Offcard).unwrap_err();
        assert!(e.contains("data root") && e.contains("nv-stx-dev"), "{e}");
        assert!(
            !missing.exists(),
            "the preflight never creates the data root"
        );
        // DENY: read-only (the window-3 case: a root-owned 0755 mount seen by another user)
        let ro = base.join("ro");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert!(
            std::fs::File::create(ro.join("x")).is_err(),
            "tests run with privileges that ignore 0555: the read-only half cannot be shown here"
        );
        let e = preflight(ro.to_str().unwrap(), "/dev/nvme1n1", Mode::Offcard).unwrap_err();
        assert!(e.contains("not writable"), "{e}");
        // and through cmd_fit it is NO DATA (Ok, exit 0), not an error
        assert_eq!(
            cmd_fit(
                Path::new("/nonexistent-bin"),
                ro.to_str().unwrap(),
                "/dev/nvme1n1",
                1,
                Mode::Offcard
            ),
            Ok(())
        );
        assert!(
            std::fs::read_dir(&ro).unwrap().next().is_none(),
            "nothing created"
        );
        // PRESERVE: a writable data root passes the preflight and keeps no probe file
        let ok = base.join("ok");
        std::fs::create_dir(&ok).unwrap();
        let p = preflight(ok.to_str().unwrap(), "/dev/nvme1n1", Mode::Offcard).unwrap();
        assert_eq!(p["step"], "preflight");
        assert!(
            std::fs::read_dir(&ok).unwrap().next().is_none(),
            "probe file removed"
        );
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    const MOUNTS: &str = "22 1 259:1 / / rw - ext4 /dev/root rw\n\
                          30 22 259:2 / /mnt/nv-stx-d35-pool rw - xfs /dev/nvme1n1 rw\n\
                          31 22 259:3 / /mnt/other rw - ext4 /dev/nvme2n1 rw\n";

    /// D35 generic-host mode: PRESERVE the data root on the XFS mount of the expected device; DENY the root
    /// filesystem, another device, a non-XFS mount and any card host. The card and off-card gates are unchanged.
    #[test]
    fn generic_host_mount_gate_both_halves() {
        let g = Mode::GenericHost;
        let pool = "/mnt/nv-stx-d35-pool/nv-stx-dev";
        assert_eq!(mount_gate(MOUNTS, pool, "/dev/nvme1n1", g, false), Ok(()));
        // DENY
        let e = mount_gate(MOUNTS, "/var/lib/x", "/dev/root", g, false).unwrap_err();
        assert!(
            e.contains("not xfs") || e.contains("root filesystem"),
            "{e}"
        );
        let xfs_root = "22 1 259:1 / / rw - xfs /dev/nvme0n1p1 rw\n";
        let e = mount_gate(xfs_root, "/srv/x", "/dev/nvme0n1p1", g, false).unwrap_err();
        assert!(e.contains("root filesystem"), "{e}");
        assert!(
            mount_gate(MOUNTS, pool, "/dev/nvme0n1", g, false).is_err(),
            "another device"
        );
        assert!(
            mount_gate(MOUNTS, "/mnt/other/x", "/dev/nvme2n1", g, false).is_err(),
            "not xfs"
        );
        let e = mount_gate(MOUNTS, pool, "/dev/nvme1n1", g, true).unwrap_err();
        assert!(e.contains("--generic-host is refused"), "{e}");
        // the other modes keep their behaviour
        assert_eq!(
            mount_gate(MOUNTS, pool, "/dev/nvme1n1", Mode::Card, true),
            Ok(())
        );
        assert!(mount_gate(MOUNTS, "/tmp/x", "/dev/nvme1n1", Mode::Card, false).is_err());
        assert_eq!(
            mount_gate(MOUNTS, "/tmp/x", "/dev/x", Mode::Offcard, false),
            Ok(())
        );
        assert!(mount_gate(MOUNTS, "/tmp/x", "/dev/x", Mode::Offcard, true).is_err());
    }

    #[test]
    fn modes_and_labels() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(mode(&a(&["fit"])), Ok(Mode::Card));
        assert_eq!(mode(&a(&["fit", "--allow-offcard-dir"])), Ok(Mode::Offcard));
        assert_eq!(mode(&a(&["fit", "--generic-host"])), Ok(Mode::GenericHost));
        assert!(mode(&a(&["fit", "--generic-host", "--allow-offcard-dir"])).is_err());
        // a generic-host result never carries a card label
        let g = Mode::GenericHost.labels();
        assert!(g.contains(&"generic-host") && g.contains(&"ephemeral-instance-store"));
        assert!(
            !g.iter()
                .any(|l| l.contains("card") || l.contains("nvme-of"))
        );
        assert!(Mode::Card.labels().contains(&"single-card"));
    }
}
