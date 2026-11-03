//! WP-D0-20 (MASTER_PLAN S1.20) footprint harness, `tests/benchmarks/dev0-footprint/footprint.py`: SEAM-19 §3.23 as
//! written, on the generic-host profile (ruling A). Lane nv-stx2, 3 November 2026.
//! - **CT-DEP-75** (the core-counter statistic, OD-DEP-33 (a)), with the fixtures of its CT row:
//!   - PRESERVE: a one-sided 95 % upper bound within the budget is `met`, including a fixture that only the two-sided
//!     quantile (2.262 at n = 10) would push over the budget, so the scorer uses the one-sided 1.833.
//!   - DENY: a mean above the budget is `not met`; a mean within it with the upper bound above is `not demonstrated`;
//!     a margin above 50 % of the budget is `inconclusive`; a relative criterion for a core counter is refused; a
//!     window above the background threshold is `NoData` and stays in the record.
//!   - Falsification: the 50 % rule, run as 100 %, turns the inconclusive fixture into `met` (recorded in the manifest).
//! - **CT-DEP-07 scorer** (existing workload): only an interval wholly within ±1 % is met; a half-width over 1 % is
//!   inconclusive; fewer than 10 pairs is inconclusive.
//! - **Task 1** (CT-DEP-41 host half): package bytes plus NEEDED libraries outside the base manifest, against 64 MiB.
//! - **Tasks 3, 8, 9**: a window over a stub process in a fake cgroup tree, with a heartbeat and canaries; a stale
//!   heartbeat or a missing canary is NoData; an unreadable counter is `unavailable`, never 0.
//! - **Task 4**: the paired schedule refuses fewer than 10 pairs and is seeded.
//! - **Harness health:** `python3` must run, and the stub's `/proc/<pid>/smaps_rollup` must be readable; otherwise
//!   the test panics NO DATA, never passes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0-footprint")
}

/// Runs a python snippet with the module importable and returns its stdout as JSON.
fn py(code: &str) -> Value {
    let out = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import sys, json; sys.path.insert(0, {:?}); import footprint as fp; {code}",
            dir().display()
        ))
        .output()
        .expect("NO DATA: python3 does not run");
    assert!(
        out.status.success(),
        "python: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn cli(args: &[&str], env: &[(&str, &str)]) -> (i32, Value, String) {
    let mut c = Command::new("python3");
    c.args(["-I", "-B"])
        .arg(dir().join("footprint.py"))
        .args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().expect("NO DATA: python3 does not run");
    let doc = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (
        out.status.code().unwrap_or(-1),
        doc,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("d0-fp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The CPU verdict of ten (or more) enabled-empty windows with these per-window rates.
fn cpu_verdict(values: &[f64], relative: bool) -> Value {
    let run = json!({"background_thresholds": {"noncore_busy_s_per_s": 0.002, "steal_s_per_s": 0.0005},
                     "core_counter_criterion": if relative { "relative" } else { "absolute" }});
    py(&format!(
        "vals = {values:?}\nws = [{{'state': 'enabled-empty', 'pair': i, 'status': 'ok', \
         'noise': {{'noncore_busy_s_per_s': 0.0, 'steal_s_per_s': 0.0}}, \
         'metrics': {{'cpu_s_per_s': {{'value': v}}}}}} for i, v in enumerate(vals)]\n\
         try:\n    print(json.dumps(fp.score(json.loads({:?}), ws)['core']['cpu_s_per_s']))\n\
         except fp.Usage as e:\n    print(json.dumps({{'refused': str(e)}}))",
        run.to_string()
    ))
}

fn alternate(m: f64, a: f64) -> Vec<f64> {
    (0..10)
        .map(|i| if i % 2 == 0 { m - a } else { m + a })
        .collect()
}

#[test]
fn ct_dep_75_core_counter_verdicts_follow_the_one_sided_bound() {
    // PRESERVE: well inside the budget
    assert_eq!(
        cpu_verdict(&alternate(0.0005, 0.00005), false)["verdict"],
        "met"
    );
    // PRESERVE: m 0.0006, s/sqrt(n) 0.0002: one-sided 0.000967 <= 0.001 < two-sided 0.00105, so `met` proves 1.833
    let v = cpu_verdict(&alternate(0.0006, 0.0006), false);
    assert_eq!(v["verdict"], "met", "{v}");
    assert_eq!(v["t"], 1.833, "the one-sided quantile at n = 10");
    // DENY: the mean itself above the budget
    assert_eq!(
        cpu_verdict(&alternate(0.0015, 0.00001), false)["verdict"],
        "not met"
    );
    // DENY: mean within the budget, upper bound above it
    let v = cpu_verdict(&alternate(0.0009, 0.0003), false);
    assert_eq!(v["verdict"], "not demonstrated", "{v}");
    // DENY: nine zeros and one 0.003: margin 0.00055 > 50 % of the budget, although the upper bound (0.00085) is
    // within it, so the 100 %-rule mutant would score this `met`
    let mut skew = vec![0.0; 9];
    skew.push(0.003);
    let v = cpu_verdict(&skew, false);
    assert_eq!(v["verdict"], "inconclusive", "{v}");
    assert!(v["upper"].as_f64().unwrap() <= 0.001);
    // DENY: a relative criterion for a core counter is refused
    let v = cpu_verdict(&alternate(0.0005, 0.00005), true);
    assert!(
        v["refused"].as_str().unwrap().contains("absolute budgets"),
        "{v}"
    );
    // fewer than 10 windows is inconclusive, never met
    assert_eq!(
        cpu_verdict(&alternate(0.0005, 0.00005)[..9], false)["verdict"],
        "inconclusive"
    );
}

#[test]
fn background_noise_marks_a_window_no_data_and_keeps_it() {
    let doc = py(
        "ws = [{'state': 'enabled-empty', 'pair': i, 'status': 'ok', \
         'noise': {'noncore_busy_s_per_s': 0.01 if i == 0 else 0.0, 'steal_s_per_s': 0.0}, \
         'metrics': {'cpu_s_per_s': {'value': 0.0005}}} for i in range(11)]\n\
         run = {'background_thresholds': {'noncore_busy_s_per_s': 0.002, 'steal_s_per_s': 0.0005}}\n\
         print(json.dumps(fp.score(run, ws)))",
    );
    assert_eq!(doc["windows_total"], 11);
    assert_eq!(doc["windows_nodata"], 1, "the noisy window is NoData, kept");
    assert_eq!(doc["windows"][0]["status"], "NoData");
    assert!(
        doc["windows"][0]["reasons"][0]
            .as_str()
            .unwrap()
            .contains("noncore_busy")
    );
    assert_eq!(doc["core"]["cpu_s_per_s"]["n"], 10);
    assert_eq!(doc["core"]["cpu_s_per_s"]["verdict"], "met");
}

#[test]
fn ct_dep_07_existing_workload_needs_the_whole_interval_within_one_percent() {
    let verdict = |enabled: &str| {
        py(&format!(
            "a = [100.0 + 0.01 * (i % 3) for i in range(10)]\ne = {enabled}\n\
             print(json.dumps(fp.workload_verdict(a, e)))"
        ))
    };
    // PRESERVE: +0.2 % with little spread
    assert_eq!(
        verdict("[x + 0.2 for x in a]")["verdict"],
        "met",
        "within ±1 %"
    );
    // DENY: -2 % with little spread
    assert_eq!(verdict("[x - 2.0 for x in a]")["verdict"], "not met");
    // DENY: a half-width over 1 %
    assert_eq!(
        verdict("[x + (5.0 if i % 2 else -5.0) for i, x in enumerate(a)]")["verdict"],
        "inconclusive"
    );
    assert_eq!(
        py("print(json.dumps(fp.workload_verdict([1.0] * 9, [1.0] * 9)))")["verdict"],
        "inconclusive",
        "fewer than 10 pairs"
    );
}

/// The DT_NEEDED sonames of `p` as binutils' `readelf -d` reports them: an independent reader, so the fixture's base
/// manifest never comes from the tool under test. aarch64's `/bin/true` also lists the dynamic loader, which a
/// libc-only manifest missed (main red on arm64, 3 November 2026).
fn readelf_needed(p: &Path) -> Vec<String> {
    let o = Command::new("readelf")
        .args(["-d", "--wide"])
        .arg(p)
        .env("LC_ALL", "C")
        .output()
        .expect("NO DATA: readelf (binutils) is not installed in this test environment");
    assert!(o.status.success(), "NO DATA: readelf -d failed: {o:?}");
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter(|l| l.contains("(NEEDED)"))
        .filter_map(|l| {
            let s = l.split_once('[')?.1;
            Some(s.split_once(']')?.0.to_owned())
        })
        .collect()
}

#[test]
fn installed_bytes_count_the_package_and_needed_libraries_outside_the_base() {
    let d = scratch("inst");
    std::fs::copy("/bin/true", d.join("true")).unwrap();
    std::fs::write(d.join("files"), "true\n").unwrap();
    // the base manifest is exactly what an independent reader says the binary needs, on any arch
    let needed = readelf_needed(&d.join("true"));
    assert!(
        needed.iter().any(|n| n == "libc.so.6"),
        "harness: readelf found no libc.so.6 in /bin/true: {needed:?}"
    );
    std::fs::write(d.join("base"), needed.join("\n") + "\n").unwrap();
    std::fs::write(d.join("empty-base"), "").unwrap();
    std::fs::create_dir_all(d.join("nolib")).unwrap();
    let run = |files: &str, base: &str, lib: Option<&Path>| {
        let mut a = vec![
            "installed".to_owned(),
            "--root".into(),
            d.display().to_string(),
            "--files".into(),
            d.join(files).display().to_string(),
            "--base-manifest".into(),
            d.join(base).display().to_string(),
        ];
        if let Some(l) = lib {
            a.extend(["--lib-path".into(), l.display().to_string()]);
        }
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        cli(&a, &[]).1
    };
    // PRESERVE: every NEEDED library is in the base manifest, so only the package bytes count
    let doc = run("files", "base", None);
    assert_eq!(doc["verdict"], "met", "{doc}");
    // the tool's ELF reader agrees with readelf, entry for entry
    assert_eq!(doc["files"][0]["needed"], json!(needed), "{doc}");
    let true_len = std::fs::metadata(d.join("true")).unwrap().len();
    assert_eq!(doc["total_bytes"], true_len, "{doc}");
    // NEEDED libraries outside the base manifest are each counted at their size
    let doc = run("files", "empty-base", None);
    let extra = doc["extra_needed"].as_array().unwrap();
    let mut sonames: Vec<&str> = extra
        .iter()
        .map(|e| e["soname"].as_str().unwrap())
        .collect();
    sonames.sort_unstable();
    let mut want: Vec<&str> = needed.iter().map(String::as_str).collect();
    want.sort_unstable();
    assert_eq!(sonames, want, "{doc}");
    let extra_bytes: u64 = extra.iter().map(|e| e["bytes"].as_u64().unwrap()).sum();
    assert!(extra_bytes > 0, "{doc}");
    assert_eq!(doc["total_bytes"], true_len + extra_bytes, "{doc}");
    // DENY: one it cannot find is NO DATA, never counted as 0
    let doc = run("files", "empty-base", Some(&d.join("nolib")));
    assert_eq!(doc["verdict"], "NoData", "{doc}");
    // DENY: a listed file that is missing is NO DATA (exit 3), never skipped
    std::fs::write(d.join("files-missing"), "true\ngone\n").unwrap();
    let (rc, _, err) = cli(
        &[
            "installed",
            "--root",
            d.to_str().unwrap(),
            "--files",
            d.join("files-missing").to_str().unwrap(),
            "--base-manifest",
            d.join("base").to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(rc, 3, "{err}");
    // DENY: over 64 MiB
    let big = std::fs::File::create(d.join("big")).unwrap();
    big.set_len(64 * 1024 * 1024 + 1).unwrap();
    std::fs::write(d.join("files-big"), "true\nbig\n").unwrap();
    assert_eq!(run("files-big", "base", None)["verdict"], "not met");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn the_schedule_needs_ten_pairs_and_is_seeded() {
    let (rc, _, err) = cli(
        &[
            "schedule",
            "--states",
            "absent,dormant,enabled-empty",
            "--pairs",
            "9",
            "--seed",
            "1",
        ],
        &[],
    );
    assert_eq!(rc, 2, "{err}");
    let order = |seed: &str| {
        cli(
            &[
                "schedule",
                "--states",
                "absent,dormant,enabled-empty",
                "--pairs",
                "10",
                "--seed",
                seed,
            ],
            &[],
        )
        .1["order"]
            .clone()
    };
    let o = order("7");
    assert_eq!(o.as_array().unwrap().len(), 30);
    for p in 0..10 {
        let mut states: Vec<&str> = o
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["pair"] == p)
            .map(|x| x["state"].as_str().unwrap())
            .collect();
        states.sort_unstable();
        assert_eq!(states, ["absent", "dormant", "enabled-empty"]);
    }
    assert_eq!(o, order("7"), "the same seed gives the same order");
    assert_ne!(o, order("8"), "another seed gives another order");
}

/// A stub idle process in a fake cgroup tree, a heartbeat toucher and an optional UDP sink that counts datagrams.
struct Window {
    d: PathBuf,
    procs: Vec<Child>,
}

impl Window {
    fn new(name: &str, heartbeat: bool, sink: bool) -> (Window, Option<String>) {
        let d = scratch(name);
        let slice = d.join("cg/test.slice");
        std::fs::create_dir_all(&slice).unwrap();
        let stub = Command::new("sleep").arg("60").spawn().unwrap();
        assert!(
            Path::new(&format!("/proc/{}/smaps_rollup", stub.id())).exists(),
            "NO DATA: no smaps_rollup on this host"
        );
        std::fs::write(slice.join("cpu.stat"), "usage_usec 1000\n").unwrap();
        std::fs::write(slice.join("memory.current"), "5000000\n").unwrap();
        std::fs::write(slice.join("memory.stat"), "anon 1000\nfile 2000\n").unwrap();
        std::fs::write(slice.join("cgroup.procs"), format!("{}\n", stub.id())).unwrap();
        let mut procs = vec![stub];
        if heartbeat {
            procs.push(
                Command::new("bash")
                    .arg("-c")
                    .arg(format!(
                        "while :; do touch {}; sleep 0.3; done",
                        d.join("hb").display()
                    ))
                    .spawn()
                    .unwrap(),
            );
        }
        let mut to = None;
        if sink {
            let port = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let code = format!(
                "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.bind(('127.0.0.1', {port}))\n\
                 n = 0\nopen({c:?}, 'w').write('0')\nwhile True:\n    s.recv(65536)\n    n += 1\n    \
                 open({c:?}, 'w').write(str(n))",
                c = d.join("net").display().to_string()
            );
            procs.push(
                Command::new("python3")
                    .args(["-I", "-c", &code])
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            for _ in 0..50 {
                if d.join("net").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            to = Some(format!("127.0.0.1:{port}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
        (Window { d, procs }, to)
    }

    fn sample(&self, to: Option<&str>, env: &[(&str, &str)]) -> (i32, Value, String) {
        self.sample_with(to, env, &[])
    }

    fn sample_with(
        &self,
        to: Option<&str>,
        env: &[(&str, &str)],
        extra: &[&str],
    ) -> (i32, Value, String) {
        let root = self.d.join("cg").display().to_string();
        let hb = self.d.join("hb").display().to_string();
        let net = self.d.join("net").display().to_string();
        let mut a = vec![
            "sample",
            "--slice",
            "test.slice",
            "--cgroup-root",
            &root,
            "--window-s",
            "2",
            "--interval-s",
            "0.5",
            "--heartbeat",
            &hb,
            "--heartbeat-timeout-s",
            "2",
        ];
        if let Some(t) = to {
            a.extend([
                "--network-counter",
                &net,
                "--network-canary-to",
                t,
                "--network-unit",
                "packets",
            ]);
        }
        a.extend(extra);
        cli(&a, env)
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        for p in &mut self.procs {
            let _ = p.kill();
            let _ = p.wait();
        }
        let _ = std::fs::remove_dir_all(&self.d);
    }
}

#[test]
fn a_window_with_heartbeat_and_canaries_is_measured() {
    let (w, to) = Window::new("ok", true, true);
    let (rc, doc, err) = w.sample(to.as_deref(), &[]);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(doc["status"], "ok", "{doc}");
    assert_eq!(doc["profile"], "generic-host");
    for phase in ["start", "end"] {
        for c in ["process", "listener", "udp"] {
            assert_eq!(doc["canaries"][phase][c], true, "{phase} {c}: {doc}");
        }
    }
    let m = &doc["metrics"];
    assert_eq!(m["cpu_s_per_s"]["value"], 0.0);
    assert!(m["rss_bytes"]["value"].as_u64().unwrap() > 0);
    assert_eq!(m["charge_bytes"]["value"], 5_000_000);
    assert_eq!(
        m["network_packets"]["value"], 0,
        "the canaries fall outside the window's reads"
    );
    assert_eq!(
        m["network_packets"]["unit"], "packets",
        "the window records its counter's unit"
    );
    // an absent counter is `unavailable`, never 0
    assert!(
        m["charge_peak_bytes"]["unavailable"].is_string(),
        "{}",
        m["charge_peak_bytes"]
    );
}

/// #526 review F5 (nv-stx3): the window, not the run definition, carries the card's effective channel heartbeat.
#[test]
fn the_window_records_the_cards_effective_channel_heartbeat() {
    let (w, _) = Window::new("chb", true, false);
    // PRESERVE: the value and where the driver read it are recorded in the window
    let src = "agent effective config channel.heartbeat_s";
    let (rc, doc, err) = w.sample_with(
        None,
        &[],
        &[
            "--channel-heartbeat-s",
            "45",
            "--channel-heartbeat-source",
            src,
        ],
    );
    assert_eq!(rc, 0, "{err}");
    assert_eq!(doc["channel_heartbeat"]["heartbeat_s"], 45, "{doc}");
    assert_eq!(doc["channel_heartbeat"]["source"], src);
    // without the flags the window records none (enrolled.py then calls it unavailable)
    let (_, doc, _) = w.sample(None, &[]);
    assert!(doc.get("channel_heartbeat").is_none(), "{doc}");
    // DENY: a value without its source, a source without a value, or a value outside 10-120 s is refused
    for extra in [
        &["--channel-heartbeat-s", "30"][..],
        &["--channel-heartbeat-source", src][..],
        &[
            "--channel-heartbeat-s",
            "5",
            "--channel-heartbeat-source",
            src,
        ][..],
        &[
            "--channel-heartbeat-s",
            "121",
            "--channel-heartbeat-source",
            src,
        ][..],
    ] {
        let (rc, _, err) = w.sample_with(None, &[], extra);
        assert_eq!(rc, 2, "{extra:?}: {err}");
    }
}

#[test]
fn a_stale_heartbeat_or_a_missing_canary_is_no_data() {
    // no toucher, and the heartbeat file last touched in 2001: stale for the whole window
    let (w, _) = Window::new("hb", false, false);
    let hb = std::fs::File::create(w.d.join("hb")).unwrap();
    hb.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
        .unwrap();
    drop(hb);
    let (_, doc, _) = w.sample(None, &[]);
    assert_eq!(doc["status"], "NoData", "{doc}");
    assert!(doc["reasons"].to_string().contains("heartbeat"));
    drop(w);
    // without a network source the UDP canary is unavailable, never a pass, and the network figure is unavailable
    let (w, _) = Window::new("nonet", true, false);
    let (_, doc, _) = w.sample(None, &[]);
    assert_eq!(doc["status"], "ok");
    assert_eq!(doc["canaries"]["start"]["udp"], "unavailable");
    assert!(doc["metrics"]["network_packets"]["unavailable"].is_string());
    drop(w);
    // each canary, broken by the test-only hook, makes the window NoData
    for broken in ["process", "listener", "udp"] {
        let (w, to) = Window::new(&format!("break-{broken}"), true, true);
        let (_, doc, _) = w.sample(
            to.as_deref(),
            &[("FOOTPRINT_TEST", "1"), ("FOOTPRINT_TEST_BREAK", broken)],
        );
        assert_eq!(doc["status"], "NoData", "{broken}: {doc}");
        assert!(
            doc["reasons"]
                .to_string()
                .contains(&format!("canary {broken}")),
            "{doc}"
        );
    }
    // the hook is inert without FOOTPRINT_TEST=1
    let (w, to) = Window::new("inert", true, true);
    let (_, doc, _) = w.sample(to.as_deref(), &[("FOOTPRINT_TEST_BREAK", "listener")]);
    assert_eq!(doc["status"], "ok", "{doc}");
}
