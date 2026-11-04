//! D36 WP-D0-14 S2-min-a T2 (#423): CP-019's `TikvAuthority` (SEAM-03 §3.7a) against the pinned x86_64 TiKV/PD
//! v8.5.8 over run-scoped mTLS. Real-store evidence, never a mock (INV-MD-46); level generic-host (an x86_64 AWS
//! builder, not a card and not the D35 bed; SEAM-01 §3.22).
//!
//! `tikv_authority_on_pinned_tikv_pd` is `#[ignore]`: it downloads about 490 MB and starts PD and TiKV, so it runs only
//! on request (XO GO, 3 November 2026): `remote-cargo -- cargo test -p nv-stx-cp-019-tikv-metadata --all-features
//! --test tikv_authority -- --ignored --nocapture`. The target requires the `test-doubles` feature (S9-S11 stand in
//! guard values through the sealed `GuardStandIns` door, SEAM-03 OD-MD-29); `--all-features` also builds S10.
//! - **Artifacts.** Both tarballs come from the TiUP mirror. Each is checked against its pinned length and sha256
//!   (`verify::PINS`, `tikv-pd-METHOD.md` §1.1), and each extracted binary against its sha256 recorded in METHOD.md and
//!   its ELF facts. Any mismatch fails before anything executes.
//! - **Isolation of the run.** Everything lives in a fresh 0700 directory under `CARGO_TARGET_TMPDIR` (the lane's
//!   workspace), and every listener is on 127.0.0.1 (`config.rs`). A pd-server or tikv-server already running, or a
//!   busy port, is NO DATA: the test never adopts or stops anything it did not start.
//! - **Harness gate.** The TLS PD health probe must be unhealthy before start and healthy after start and before stop.
//!   Otherwise the result is NO DATA (the panic message starts `NO DATA`), never a pass and never a product failure.
//! - **Scenarios** (`examples/tikv-pd-fit/scenarios.rs`), both halves:
//!   - S3: B's `resolve`/`get` of A's object finds nothing (`ERR_CONCEALED_NOT_FOUND`, `None`), and A still resolves.
//!   - S6: B's record planted at A's key is refused to A (`MD_OWNERSHIP_MISMATCH`), and A's own publication there
//!     resolves.
//!   - S1, S2, S4 and S5: publication, duplicate marker, stale revision, and `commit(None)` refused.
//! - **Teardown.** The children are stopped (SIGTERM, then kill), the run directory is removed, and both facts are
//!   checked and printed in the one JSON evidence line. Drop guards do the same on every panic path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]

#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/probe.rs"]
mod probe;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/scenarios.rs"]
mod scenarios;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/verify.rs"]
mod verify;

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The extracted binaries' sha256 on `linux/amd64`, as recorded in `tikv-pd-METHOD.md` §1.1 (from the D35 phase 0b
/// verify output and a fresh TiUP download on 2 November 2026). `binary_pins_are_the_method_values` ties them to it.
const TIKV_SERVER_SHA256: &str = "e96a21e45487c05a7d5833b3bed5446969038ade8976818a5146597a6a89a94d";
const PD_SERVER_SHA256: &str = "3b75ad40f13f45858a6b5eeb6bef28c8a5503be83ba71d263ec03337b5e664ea";
const METHOD: &str = include_str!("../../../tests/benchmarks/m0/tikv-pd-METHOD.md");
const MIRROR: &str = "https://tiup-mirrors.pingcap.com";
const SCENARIO_LIMIT: Duration = Duration::from_secs(300);

fn binary_sha256(binary: &str) -> Option<&'static str> {
    match binary {
        "tikv-server" => Some(TIKV_SERVER_SHA256),
        "pd-server" => Some(PD_SERVER_SHA256),
        _ => None,
    }
}

/// A downloaded tarball against its pin: exact length and sha256.
fn verify_tarball(pp: &verify::PlatformPin, tar: &[u8]) -> Result<(), String> {
    let got = verify::sha256_hex(tar);
    if tar.len() as u64 != pp.tar_len || got != pp.tar_sha256 {
        return Err(format!(
            "tarball {} B sha256 {got}, pinned {} B {}",
            tar.len(),
            pp.tar_len,
            pp.tar_sha256
        ));
    }
    Ok(())
}

/// An extracted binary's sha256 against the recorded value.
fn verify_digest(name: &str, data: &[u8], want: &str) -> Result<(), String> {
    let got = verify::sha256_hex(data);
    if got != want {
        return Err(format!("{name} sha256 {got}, METHOD.md records {want}"));
    }
    Ok(())
}

/// Panics with the NO DATA marker: the harness, not the product, failed.
fn no_data(why: impl std::fmt::Display) -> ! {
    panic!("NO DATA (harness): {why}")
}

/// The run's private directory, removed on every exit path.
struct RunDir(PathBuf);

impl RunDir {
    fn create(base: &Path, name: &str) -> Self {
        std::fs::create_dir_all(base)
            .unwrap_or_else(|e| no_data(format!("{}: {e}", base.display())));
        let p = base.join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .unwrap_or_else(|e| no_data(format!("{}: {e}", p.display())));
        Self(p)
    }
    /// Removes the directory now; true when it is gone.
    fn remove(&self) -> bool {
        let _ = std::fs::remove_dir_all(&self.0);
        !self.0.exists()
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The children this run spawned. Stopped with SIGTERM, a grace period, then kill, on every exit path.
struct Kids(Vec<(&'static str, Child)>);

impl Kids {
    /// Stops every child; true when each has exited.
    fn stop(&mut self) -> bool {
        let mut all = true;
        while let Some((_, mut c)) = self.0.pop() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(30) && matches!(c.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(200));
            }
            if matches!(c.try_wait(), Ok(None)) {
                let _ = c.kill();
            }
            all &= c.wait().is_ok() && matches!(c.try_wait(), Ok(Some(_)));
        }
        all
    }
}

impl Drop for Kids {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn running(name: &str) -> bool {
    // an unknown answer counts as running: the run is refused, never started next to a foreign process
    Command::new("pgrep")
        .args(["-x", name])
        .stdout(Stdio::null())
        .status()
        .map_or(true, |s| s.success())
}

fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// Raises this process's soft open-file limit to `need` (children inherit it); `Err` when the hard limit is lower.
fn raise_nofile(need: u64) -> Result<u64, String> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let l = getrlimit(Resource::Nofile);
    if l.current.is_none_or(|c| c >= need) {
        return Ok(l.current.unwrap_or(u64::MAX));
    }
    if l.maximum.is_some_and(|m| m < need) {
        return Err(format!(
            "hard NOFILE {:?} below the {need} TiKV needs",
            l.maximum
        ));
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(need),
            maximum: l.maximum,
        },
    )
    .map_err(|e| format!("setrlimit NOFILE {need}: {e}"))?;
    Ok(need)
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

fn log_tail(p: &Path, lines: usize) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(lines)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

#[test]
fn binary_pins_are_the_method_values() {
    // the test's constants and METHOD.md are one record: neither can change alone
    for (bin, sha) in [
        ("tikv-server", TIKV_SERVER_SHA256),
        ("pd-server", PD_SERVER_SHA256),
    ] {
        assert!(
            METHOD.contains(sha),
            "{bin}: {sha} not in tikv-pd-METHOD.md"
        );
        assert_eq!(binary_sha256(bin), Some(sha));
    }
    for pin in verify::PINS {
        let pp = pin.on(&verify::LINUX_AMD64).unwrap();
        assert!(METHOD.contains(pp.tar_sha256), "{}", pin.component);
    }
    assert_eq!(binary_sha256("tikv-ctl"), None);
}

/// F6: the artifact checks refuse a mismatch and pass a match (the run executes nothing that fails them).
#[test]
fn artifact_checks_refuse_a_mismatch() {
    let data = b"nv-stx pinned artifact".to_vec();
    let sha = verify::sha256_hex(&data);
    // PRESERVE
    verify_digest("x", &data, &sha).unwrap();
    let pp = verify::PlatformPin {
        platform: &verify::LINUX_AMD64,
        tar_len: data.len() as u64,
        tar_sha256: Box::leak(sha.clone().into_boxed_str()),
        needed: &[],
    };
    verify_tarball(&pp, &data).unwrap();
    // DENY: one byte changed, a length change, the wrong recorded digest
    let mut bad = data.clone();
    bad[0] ^= 1;
    assert!(verify_digest("x", &bad, &sha).is_err());
    assert!(verify_tarball(&pp, &bad).is_err());
    assert!(verify_tarball(&pp, &data[1..]).is_err());
    assert!(verify_digest("x", &data, TIKV_SERVER_SHA256).is_err());
}

#[test]
#[ignore = "real TiKV/PD: downloads the pinned x86_64 v8.5.8 and starts PD and TiKV; run with --ignored (XO GO 3 Nov 2026)"]
fn tikv_authority_on_pinned_tikv_pd() {
    let platform = verify::host_platform()
        .filter(|p| **p == verify::LINUX_AMD64)
        .unwrap_or_else(|| no_data("the x86_64 pins only: not an x86_64 host"));
    nv_stx_cp_019_tikv_metadata::client::install_crypto_provider()
        .unwrap_or_else(|e| no_data(format!("crypto provider: {e:?}")));
    let mut tagb = [0u8; 4];
    aws_lc_rs::rand::fill(&mut tagb).unwrap_or_else(|_| no_data("random source"));
    let tag = format!(
        "tikv-authority-{}-{}",
        std::process::id(),
        verify::sha256_hex(&tagb).get(..8).unwrap_or("x")
    );
    // declared first, so it drops last: the children stop before their directory goes
    let run = RunDir::create(Path::new(env!("CARGO_TARGET_TMPDIR")), &tag);
    let (dl, bin, data, cfg) = (
        run.0.join("dl"),
        run.0.join("bin"),
        run.0.join("data"),
        run.0.join("cfg"),
    );
    for d in [&dl, &bin, &data, &cfg] {
        std::fs::create_dir_all(d).unwrap_or_else(|e| no_data(format!("{}: {e}", d.display())));
    }

    // 1. the pinned artifacts: nothing runs unless every check holds
    let mut artifacts = Vec::new();
    for pin in verify::PINS {
        let pp = pin.on(platform).expect("an amd64 pin per component");
        let tar_name = format!(
            "{}-{}-linux-{}.tar.gz",
            pin.component, pin.version, platform.tar_arch
        );
        let tar_path = dl.join(&tar_name);
        let ok = Command::new("curl")
            .args([
                "-fsS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--retry",
                "2",
                "-o",
            ])
            .arg(&tar_path)
            .arg(format!("{MIRROR}/{tar_name}"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            no_data(format!("download of {tar_name} failed"));
        }
        let tar = std::fs::read(&tar_path).unwrap_or_else(|e| no_data(e));
        verify_tarball(pp, &tar)
            .unwrap_or_else(|e| panic!("REFUSED: {} {e}; nothing was run", pin.component));
        let ok = Command::new("tar")
            .arg("-xzf")
            .arg(&tar_path)
            .arg("-C")
            .arg(&bin)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            no_data(format!("extracting {tar_name} failed"));
        }
        let exe = std::fs::read(bin.join(pin.binary))
            .unwrap_or_else(|e| panic!("REFUSED: {} not in {tar_name}: {e}", pin.binary));
        let want = binary_sha256(pin.binary).expect("a recorded digest per binary");
        verify_digest(pin.binary, &exe, want)
            .unwrap_or_else(|e| panic!("REFUSED: {e}; nothing was run"));
        let facts = verify::elf_facts(&exe).unwrap_or_else(|e| panic!("REFUSED: {e}"));
        verify::check_elf(pin, pp, &facts).unwrap_or_else(|e| panic!("REFUSED: {e}"));
        artifacts.push(
            serde_json::json!({"component": pin.component, "version": pin.version,
            "tar_sha256": pp.tar_sha256, "binary_sha256": want, "binary_sha256_verified": true}),
        );
        let _ = std::fs::remove_file(&tar_path);
    }

    // 2. preconditions on a shared builder: never adopt or disturb a foreign process
    for name in ["pd-server", "tikv-server"] {
        if running(name) {
            no_data(format!("a {name} is already running on this host"));
        }
    }
    let mut c = config::FitConfig::starting(data.to_str().unwrap());
    for p in [c.pd_client_port, c.pd_peer_port, c.tikv_port] {
        if !port_free(p) {
            no_data(format!("127.0.0.1:{p} is in use"));
        }
    }
    c.reserve_space = "1GiB".into();
    c.reserve_raft_space = "512MiB".into();
    let nofile = raise_nofile(c.open_files_needed()).unwrap_or_else(|e| no_data(e));

    // 3. run-scoped meta-plane PKI and the SEAM-13 listener rule (OD-ID-16): status listener off, cert-allowed-cn
    let pki = pki::RunPki::generate(&tag).unwrap_or_else(|e| no_data(e));
    let tls_dir = pki::TlsDir::create(&run.0.join("tls")).unwrap_or_else(|e| no_data(e));
    let files = tls_dir.write(&pki).unwrap_or_else(|e| no_data(e));
    let (client_cert, client_key) = tls_dir
        .write_client(&pki.client_meta)
        .unwrap_or_else(|e| no_data(e));
    c.tls = Some(files.clone());
    c.cert_allowed_cn = pki::meta_cns(&tag);
    c.tikv_status = false;
    let (pd_cfg, tikv_cfg) = (cfg.join("pd.toml"), cfg.join("tikv.toml"));
    let (pd_text, tikv_text) = (c.render_pd(), c.render_tikv());
    // the evidence names the binds the rendered configuration actually holds, and every one is loopback
    let binds = serde_json::json!({
        "pd_client": format!("127.0.0.1:{}", c.pd_client_port),
        "pd_peer": format!("127.0.0.1:{}", c.pd_peer_port),
        "tikv": format!("127.0.0.1:{}", c.tikv_port),
        "tikv_status": "off (status-addr = \"\", SEAM-13 OD-ID-16 rule)",
    });
    let loopback_only = [&pd_text, &tikv_text].iter().all(|t| {
        t.lines()
            .filter(|l| l.contains("://") || l.starts_with("addr"))
            .all(|l| l.contains("127.0.0.1"))
    }) && tikv_text.contains("status-addr = \"\"");
    if !loopback_only {
        panic!("REFUSED: a rendered listener is not on 127.0.0.1; nothing was run");
    }
    std::fs::write(&pd_cfg, pd_text).unwrap_or_else(|e| no_data(e));
    std::fs::write(&tikv_cfg, tikv_text).unwrap_or_else(|e| no_data(e));
    for d in [c.pd_dir(), c.tikv_dir()] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| no_data(e));
    }

    // 4. start, gated by the TLS health probe (unhealthy before start, healthy after)
    let clients = probe::Clients::new(&pki).unwrap_or_else(|e| no_data(e));
    let pd_addr = std::net::SocketAddr::from(([127, 0, 0, 1], c.pd_client_port));
    let get = |p: &str| probe::tls_http_get(pd_addr, p, std::sync::Arc::clone(&clients.health));
    if health::probe_with(get).is_ok() {
        no_data("the health probe is healthy with nothing started");
    }
    let (pd_log, tikv_log) = (run.0.join("pd-server.log"), run.0.join("tikv-server.log"));
    let spawn = |name: &str, cfg: &Path, log: &Path| -> Child {
        Command::new(bin.join(name))
            .arg("--config")
            .arg(cfg)
            .arg("--log-file")
            .arg(log)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| no_data(format!("spawn {name}: {e}")))
    };
    let mut kids = Kids(Vec::new());
    let t0 = Instant::now();
    kids.0
        .push(("pd-server", spawn("pd-server", &pd_cfg, &pd_log)));
    let pd_ready_s = wait_until(Duration::from_secs(60), || health::pd_healthy_with(get))
        .unwrap_or_else(|| {
            no_data(format!(
                "PD not healthy in 60 s: {:?}",
                log_tail(&pd_log, 5)
            ))
        });
    kids.0
        .push(("tikv-server", spawn("tikv-server", &tikv_cfg, &tikv_log)));
    let tikv_up_s = wait_until(Duration::from_secs(120), || health::probe_with(get).is_ok())
        .unwrap_or_else(|| {
            no_data(format!(
                "TiKV store not Up in 120 s: {:?}",
                log_tail(&tikv_log, 5)
            ))
        });
    let post_start = health::probe_with(get);
    let started_s = t0.elapsed().as_secs_f64();

    // 5. the scenarios, through CP-019 over mTLS with the run's storage/q/cp-019 leaf (INV-MD-01)
    let tls = nv_stx_cp_019_tikv_metadata::client::MetaTls {
        ca: nv_stx_cp_019_tikv_metadata::client::MetaCaBundle::from_meta_plane_pem(PathBuf::from(
            &files.ca,
        )),
        cert: PathBuf::from(client_cert),
        key: PathBuf::from(client_key),
    };
    let t1 = Instant::now();
    let results = scenarios::connect_and_run(&pd_addr.to_string(), &tls, SCENARIO_LIMIT);
    let scenarios_s = t1.elapsed().as_secs_f64();

    // 6. teardown: the harness gate, stop both processes, delete everything
    let pre_stop = health::probe_with(get);
    let failed_logs = results
        .iter()
        .any(|(_, r)| r.is_err())
        .then(|| (log_tail(&pd_log, 10), log_tail(&tikv_log, 10)));
    let stopped = kids.stop();
    drop(tls_dir);
    let data_removed = run.remove();
    let healthy = post_start.is_ok() && pre_stop.is_ok();
    let (v, reason) = scenarios::verdict(&results, healthy);
    let mut cases: serde_json::Map<String, serde_json::Value> = results
        .iter()
        .map(|(n, r)| {
            let s = r
                .as_ref()
                .map_or_else(|e| format!("fail: {e}"), |()| "pass".to_owned());
            ((*n).to_owned(), serde_json::Value::String(s))
        })
        .collect();
    // empty here (this target requires test-doubles); kept so the writer never drops a scenario silently
    for n in scenarios::not_built() {
        cases.insert(
            (*n).to_owned(),
            serde_json::Value::String(scenarios::NOT_BUILT_REASON.to_owned()),
        );
    }
    let evidence = serde_json::json!({
        "tool": "tests/tikv_authority.rs", "verdict": v, "reason": reason,
        "harness": if healthy { "healthy" } else { "unhealthy" },
        "host": "generic-host (x86_64 AWS builder; not a card, not the D35 bed)",
        "artifacts": artifacts, "mirror": MIRROR,
        "binds": binds,
        "client": {"identity": "storage/q/cp-019 (run-scoped meta CA)", "tls": "mTLS, aws-lc-rs"},
        "probe": {"pre": "unhealthy", "post_start": post_start.err().unwrap_or_else(|| "healthy".into()),
                  "pre_stop": pre_stop.err().unwrap_or_else(|| "healthy".into())},
        "scenarios": cases, "not_built": scenarios::not_built(), "nofile_soft": nofile,
        "pd_ready_s": pd_ready_s, "tikv_up_after_pd_s": tikv_up_s, "started_s": started_s,
        "scenarios_s": scenarios_s, "stopped": stopped, "data_removed": data_removed,
        "logs_on_failure": failed_logs,
    });
    println!("TIKV-AUTHORITY-EVIDENCE {evidence}");
    match v {
        "no-data" => no_data(reason),
        "pass" => {
            assert!(stopped, "PD/TiKV did not stop");
            assert!(data_removed, "the run directory was not removed");
        }
        _ => panic!("PRODUCT FAILURE: {reason}"),
    }
}
