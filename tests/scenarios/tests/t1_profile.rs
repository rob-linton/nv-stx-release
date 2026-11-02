//! D36 T1 profiling kit (`tests/benchmarks/d36-raw-s3/t1/profile/t1_profile.py`; lane nv-stx3, WP-D0-11; agreed
//! with lane nv-stx2 and pre-registered as T1 Addendum 3 A3.14).
//!
//! The kit runs offline here, with python3 only. The oracles are independent of the kit:
//! - **a live capture on the test host:** an fsync'd file of known size, and a known byte count over a loopback TCP
//!   socket;
//! - **a real ENA `ethtool -S` excerpt** from an EC2 builder;
//! - **a `perf script` text** in the exact `-F` format the kit requests, with hand-counted stacks;
//! - **the stage-meter golden fixtures,** with the Rust parser's refusal table.
//!
//! - **DENY:** usage errors exit 2 and missing state exits 3. A counter reset is NO DATA, never a negative rate.
//!   Harmless ENA counters are not suspects. The kit never calls sudo. A sampler with no `stop` dies at its deadline.
//! - **PRESERVE:** the deltas cover the known loads, ENA allowance counters rank first, and missing tools are recorded
//!   as unavailable with exit 0.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

const MIB: u64 = 1 << 20;

fn kit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/benchmarks/d36-raw-s3/t1/profile")
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// python3 resolved on the test's own PATH, so a test may give the kit a PATH without it.
fn python3() -> PathBuf {
    let path = std::env::var_os("PATH").unwrap();
    std::env::split_paths(&path)
        .map(|d| d.join("python3"))
        .find(|p| p.is_file())
        .expect("python3 on PATH")
}

/// A fresh directory on the target's disk (not tmpfs), unique per test.
fn scratch(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("t1p-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn kit(args: &[&str], path: Option<&Path>) -> Output {
    let mut c = Command::new(python3());
    c.arg("-I").arg(kit_dir().join("t1_profile.py")).args(args);
    if let Some(p) = path {
        c.env("PATH", p);
    }
    c.output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn ok(o: &Output) {
    assert_eq!(
        code(o),
        0,
        "stdout {} stderr {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn profile(out: &Path, label: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(out.join(label).join("profile.json")).unwrap())
        .unwrap()
}

/// A stub `sudo` that records any call: the kit must never invoke it.
fn sudo_stub(dir: &Path) -> (PathBuf, PathBuf) {
    let bin = dir.join("stub-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let marker = dir.join("sudo-was-called");
    let script = bin.join("sudo");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho \"$@\" >> '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    assert!(
        Command::new("chmod")
            .arg("755")
            .arg(&script)
            .status()
            .unwrap()
            .success()
    );
    (bin, marker)
}

/// Every whole block device in /proc/diskstats, so a write lands on one of them whatever the host.
fn block_devices() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/diskstats").unwrap();
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter(|n| {
            let nvme = n.starts_with("nvme") && n.contains('n') && !n.contains('p');
            let sd = ["sd", "vd", "xvd"].iter().any(|p| {
                n.strip_prefix(p)
                    .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_lowercase()))
            });
            nvme || sd
        })
        .map(str::to_owned)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// True while any process's command line carries `needle` (the kit's processes carry their label dir).
fn alive_with(needle: &str) -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit())
            && std::fs::read(e.path().join("cmdline")).is_ok_and(|c| {
                c.windows(needle.len()).any(|w| w == needle.as_bytes())
                    && !String::from_utf8_lossy(&c).contains("cargo")
            })
    })
}

/// Wall-clock unix seconds, the same clock the kit's sampler stamps (`time.time()`), so the window bounds compare.
/// This is a test bracket against another process's wall clock, not a product time decision; SEAM-06's trusted time
/// does not apply.
#[allow(clippy::disallowed_methods)]
fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

/// A label dir built by hand from minimal snapshots, for the offline report paths.
fn handmade(out: &Path, label: &str, arm: &str, pre: Value, post: Value, extra: Value) -> PathBuf {
    let d = out.join(label);
    std::fs::create_dir_all(&d).unwrap();
    let mut state = json!({
        "schema": "nv-stx.t1.profile-state.v1", "label": label, "arm": arm, "role": "storage",
        "ifaces": ["ens5"], "devices": [], "marker": d.display().to_string(), "host": {"ncpu": 16},
        // an offline label: no live sampler, so no pid (a recorded pid is always a positive integer, load_state)
        "root": "/", "sampler": {}, "perf": {"status": "off"}, "stage_lines": null,
        "start_cost_s": 0.0, "stop_cost_s": 0.0
    });
    for (k, v) in extra.as_object().unwrap() {
        state[k] = v.clone();
    }
    std::fs::write(d.join("state.json"), state.to_string()).unwrap();
    std::fs::write(d.join("pre.json"), pre.to_string()).unwrap();
    std::fs::write(d.join("post.json"), post.to_string()).unwrap();
    d
}

fn snap(t_ns: u64, ethtool_text: Option<&str>) -> Value {
    let eth = match ethtool_text {
        Some(t) => json!({"ens5": {"status": "ok", "text": t}}),
        None => json!({"ens5": {"status": "unavailable", "reason": "not captured"}}),
    };
    json!({"t_mono_ns": t_ns, "t_utc": "2026-11-02T00:00:00Z", "root": "/", "stat": "", "softirqs": "",
           "snmp": "", "netstat": "", "diskstats": "", "loadavg": "", "ifaces": {"ens5": {"rx_bytes": 0}},
           "ethtool": eth})
}

#[test]
fn t1p_live_capture_covers_a_known_disk_write_and_loopback_transfer() {
    let dir = scratch("live");
    let out = dir.join("out");
    let devs = block_devices();
    assert!(
        !devs.is_empty(),
        "harness: no whole block device in /proc/diskstats"
    );
    let (bin, sudo) = sudo_stub(&dir);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let mut args = vec![
        "start",
        "--out",
        out.to_str().unwrap(),
        "--label",
        "live",
        "--arm",
        "nv-stx",
        "--role",
        "storage",
        "--iface",
        "lo",
        "--perf",
        "off",
    ];
    for d in &devs {
        args.extend(["--device", d.as_str()]);
    }
    ok(&kit(&args, Some(Path::new(&path))));
    // oracle 1: 64 MiB written and fsync'd to a file on the target's disk
    let written = 64 * MIB;
    {
        let mut f = std::fs::File::create(dir.join("payload")).unwrap();
        let block = vec![0x5au8; MIB as usize];
        for _ in 0..64 {
            f.write_all(&block).unwrap();
        }
        f.sync_all().unwrap();
    }
    // oracle 2: 64 MiB over a loopback TCP socket, counted by the receiver
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let rx = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = vec![0u8; 1 << 16];
        let mut n = 0u64;
        loop {
            let k = s.read(&mut buf).unwrap();
            if k == 0 {
                break n;
            }
            n += k as u64;
        }
    });
    {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        let block = vec![0xa5u8; MIB as usize];
        for _ in 0..64 {
            s.write_all(&block).unwrap();
        }
    }
    let received = rx.join().unwrap();
    assert_eq!(received, 64 * MIB);
    std::thread::sleep(Duration::from_millis(2300));
    ok(&kit(
        &["stop", "--out", out.to_str().unwrap(), "--label", "live"],
        Some(Path::new(&path)),
    ));
    ok(&kit(
        &["report", "--out", out.to_str().unwrap(), "--label", "live"],
        Some(Path::new(&path)),
    ));
    let p = profile(&out, "live");
    assert_eq!(p["schema"], "nv-stx.t1.profile.v1");
    let w: u64 = p["disk"]["devices"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|d| d["w_bytes"].as_u64())
        .sum();
    assert!(
        w >= written,
        "disk Δ written {w} < the fsync'd {written} bytes"
    );
    // read from /proc/self/net/dev, which follows this test's network namespace (`unshare -n` on the builder)
    let lo_rx = p["nic"]["ifaces"]["lo"]["net_dev"]["rx_bytes"]
        .as_u64()
        .unwrap();
    assert!(
        lo_rx >= received,
        "lo rx Δ {lo_rx} < the {received} bytes received"
    );
    assert_eq!(
        p["cpu"]["consistency"]["ok"], true,
        "per-core ticks must sum to the aggregate line"
    );
    assert!(p["sampler"]["ticks"].as_u64().unwrap() >= 2);
    assert_eq!(p["sampler"]["final"]["reason"], "stop");
    let oh = &p["overhead"];
    assert!(oh["sampler_cpu_s"].as_f64().is_some() && oh["pct_of_host_cpu"].as_f64().is_some());
    assert_eq!(p["stage_meters"]["status"], "unavailable");
    assert!(
        !alive_with(out.join("live").to_str().unwrap()),
        "the sampler outlived stop"
    );
    assert!(!sudo.exists(), "the kit called sudo");
}

#[test]
fn t1p_ena_allowance_ranks_first_and_harmless_counters_are_not_suspects() {
    let dir = scratch("ena");
    let out = dir.join("out");
    let real = std::fs::read_to_string(kit_dir().join("fixtures/ena-ethtool-S.txt")).unwrap();
    // Synthetic deltas on the real names: an allowance hit, a real drop, and a busy but harmless interrupt counter.
    let post = real
        .replace(
            "bw_in_allowance_exceeded: 0",
            "bw_in_allowance_exceeded: 12",
        )
        .replace("queue_1_rx_xdp_drop: 0", "queue_1_rx_xdp_drop: 3")
        .replace(
            "queue_0_tx_unmask_interrupt: 92",
            "queue_0_tx_unmask_interrupt: 5092",
        );
    handmade(
        &out,
        "ena",
        "minio",
        snap(0, Some(&real)),
        snap(60_000_000_000, Some(&post)),
        json!({}),
    );
    ok(&kit(
        &["report", "--out", out.to_str().unwrap(), "--label", "ena"],
        None,
    ));
    let p = profile(&out, "ena");
    let eth = &p["nic"]["ifaces"]["ens5"]["ethtool"];
    for k in [
        "bw_in_allowance_exceeded",
        "bw_out_allowance_exceeded",
        "pps_allowance_exceeded",
        "conntrack_allowance_exceeded",
        "linklocal_allowance_exceeded",
    ] {
        assert!(
            eth["ena_allowance"].get(k).is_some(),
            "{k} not read from the real ENA text"
        );
    }
    assert_eq!(eth["ena_allowance"]["bw_in_allowance_exceeded"], 12);
    assert_eq!(eth["changed"]["queue_0_tx_unmask_interrupt"], 5000);
    let suspects: Vec<&str> = p["suspects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert!(
        suspects[0].starts_with("ens5: bw_in_allowance_exceeded +12"),
        "{suspects:?}"
    );
    assert!(
        suspects.contains(&"ens5: queue_1_rx_xdp_drop +3"),
        "{suspects:?}"
    );
    assert!(
        !suspects.iter().any(|s| s.contains("unmask")),
        "a harmless counter was ranked: {suspects:?}"
    );
    assert_eq!(
        p["stage_meters"]["status"], "n/a",
        "MinIO has no stage meters"
    );
}

#[test]
fn t1p_perf_fold_matches_the_hand_counted_stacks() {
    let dir = scratch("perf");
    let out = dir.join("out");
    let perf = json!({"perf": {"status": "stopped", "hz": 49, "seconds": 30, "data_bytes": 1}});
    let d = handmade(
        &out,
        "prof",
        "nv-stx",
        snap(0, None),
        snap(30_000_000_000, None),
        perf,
    );
    std::fs::copy(
        kit_dir().join("fixtures/perf.script.txt"),
        d.join("perf.script.txt"),
    )
    .unwrap();
    // without symbols: the stripped minio frames stay unknown and are counted per DSO
    ok(&kit(
        &["report", "--out", out.to_str().unwrap(), "--label", "prof"],
        None,
    ));
    let p = profile(&out, "prof");
    assert_eq!(p["perf"]["samples"], 10);
    assert_eq!(p["perf"]["unparsed_lines"], 1);
    assert_eq!(
        p["perf"]["top_self"][0],
        json!({"symbol": "crc32c_hw", "samples": 4, "pct": 40.0})
    );
    assert_eq!(p["perf"]["unknown_frames"]["minio"], 4);
    // with a symbol map (what symbolize-go writes from `go tool addr2line`)
    let syms = dir.join("syms.json");
    std::fs::write(
        &syms,
        r#"{"minio": {"4a1b2c": "cmd.(*erasureObjects).putObject", "401000": "runtime.goexit"}}"#,
    )
    .unwrap();
    ok(&kit(
        &[
            "report",
            "--out",
            out.to_str().unwrap(),
            "--label",
            "prof",
            "--symbols",
            syms.to_str().unwrap(),
        ],
        None,
    ));
    let folded = std::fs::read_to_string(d.join("stacks.folded")).unwrap();
    assert_eq!(
        folded,
        "minio;runtime.goexit;cmd.(*erasureObjects).putObject 2\n\
         nv-stx-lb;nv_stx_lb::relay;tcp_sendmsg 1\n\
         nv-stx-storage;main;nv_stx_object_io::durability::run;crc32c_hw 4\n\
         nv-stx-storage;main;nv_stx_object_io::ingest::run;__memmove_avx_unaligned_erms 2\n\
         swapper;default_idle;native_safe_halt 1\n"
    );
    let svg = std::fs::read_to_string(d.join("flame.svg")).unwrap();
    // one rect per tree node: all + 4 comms + 2 + 2 + 5 + 2 frames
    assert_eq!(svg.matches("<rect ").count(), 16, "{svg}");
    assert!(
        svg.trim_end().ends_with("</svg>")
            && svg.matches("<g>").count() == svg.matches("</g>").count()
    );
    assert!(svg.contains("crc32c_hw (4 samples, 40.00 %)"));
    let p = profile(&out, "prof");
    assert!(p["perf"]["unknown_frames"].get("minio").is_none());
    assert!(
        p["suspects"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().contains("crc32c_hw"))
    );
}

#[test]
fn t1p_stage_meters_follow_the_rust_parser_and_delta_rules() {
    let dir = scratch("stage");
    let out = dir.join("out");
    let fx = repo().join("schemas/telemetry/fixtures/stage-meter");
    let read = |f: &str| std::fs::read_to_string(fx.join(f)).unwrap();
    let reset = "{\"schema\":\"nv-stx.stage-meter.v1\",\"run\":\"rst\",\"seq\":1,\"t_ns\":1000,\"dir\":\"write\",\"stage\":\"ingest\",\"concurrency\":1,\"bytes\":100,\"ops\":1,\"busy_ns\":10,\"wait_in_ns\":0,\"blocked_out_ns\":0,\"peak_depth\":1}\n\
                 {\"schema\":\"nv-stx.stage-meter.v1\",\"run\":\"rst\",\"seq\":2,\"t_ns\":2000,\"dir\":\"write\",\"stage\":\"ingest\",\"concurrency\":1,\"bytes\":50,\"ops\":2,\"busy_ns\":20,\"wait_in_ns\":0,\"blocked_out_ns\":0,\"peak_depth\":1}\n";
    let lines = format!(
        "{}{}{}server log line, not a meter\n{reset}",
        read("valid-write.jsonl"),
        read("valid-read.jsonl"),
        read("invalid.jsonl")
    );
    let src = dir.join("server.log");
    std::fs::write(&src, &lines).unwrap();
    let extra = json!({"stage_lines": {"path": src.display().to_string(), "start_offset": 0}});
    let d = handmade(
        &out,
        "stage",
        "nv-stx",
        snap(0, None),
        snap(2_000_000_000, None),
        extra,
    );
    std::fs::write(d.join("stage-lines.jsonl"), &lines).unwrap();
    ok(&kit(
        &["report", "--out", out.to_str().unwrap(), "--label", "stage"],
        None,
    ));
    let s = &profile(&out, "stage")["stage_meters"];
    assert_eq!(s["status"], "ok");
    // the Rust test's table (stage.rs ct_tel_59_invalid_golden_lines_are_refused_for_their_reason), by reason
    let mut want = std::collections::BTreeMap::new();
    for why in read("invalid.expect.txt").lines() {
        let r = match why {
            "unknown-stage" => "unknown-stage",
            "wrong-dir" => "stage-dir-mismatch",
            "missing-key" | "extra-key" => "malformed",
            "negative" | "fractional" => "number",
            "wrong-schema" => "unknown-schema",
            "concurrency-0" => "bad-concurrency",
            "bad-run" => "bad-run",
            other => panic!("no expectation for {other}"),
        };
        *want.entry(r.to_owned()).or_insert(0u64) += 1;
    }
    let got: std::collections::BTreeMap<String, u64> =
        serde_json::from_value(s["refused"].clone()).unwrap();
    assert_eq!(got, want);
    assert_eq!(
        s["lines"],
        4 + 6 + 2,
        "every valid line accepted, the log line ignored"
    );
    let stage = |run: &str, st: &str| {
        s["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["run"] == run && r["stage"] == st)
            .unwrap()
            .clone()
    };
    // valid-write.jsonl by hand from stage.rs's formulas: durability Δbytes 2^31 over 1 s, Δbusy 3.2e9, c 4
    let dur = stage("t1-put-16m", "durability");
    assert_eq!(dur["bytes"], 2_147_483_648u64);
    assert_eq!(dur["utilisation"], 0.8);
    assert_eq!(dur["service_rate_gb_per_s"], 2.68435456);
    assert_eq!(stage("t1-put-16m", "ingest")["utilisation"], 0.45);
    assert_eq!(
        s["narrowest_by_utilisation"]["write"]["stage"],
        "durability"
    );
    // DENY: a counter that goes backwards is NO DATA, never a negative rate
    let r = stage("rst", "ingest");
    assert_eq!(r["status"], "nodata");
    assert_eq!(r["reason"], "reset");
    assert!(r.get("rate_gb_per_s").is_none());
    // a stage seen once in the window has no interval
    assert_eq!(stage("0", "plan")["reason"], "one-line");
}

#[test]
fn t1p_usage_errors_exit_2_and_missing_state_is_no_data() {
    let dir = scratch("usage");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    for args in [
        vec![
            "start",
            "--out",
            o,
            "--label",
            "Bad Label",
            "--arm",
            "nv-stx",
            "--role",
            "storage",
            "--iface",
            "lo",
        ],
        vec![
            "start", "--out", o, "--label", "a", "--arm", "ceph", "--role", "storage", "--iface",
            "lo",
        ],
        vec![
            "start", "--out", o, "--label", "a", "--arm", "nv-stx", "--role", "storage",
        ],
        vec![
            "start", "--out", o, "--label", "a", "--arm", "nv-stx", "--role", "storage", "--iface",
            "lo", "--perf", "pid:x",
        ],
        vec![
            "start", "--out", o, "--label", "a", "--arm", "nv-stx", "--role", "storage", "--iface",
            "lo", "--device", "../sda",
        ],
        vec![
            "start",
            "--out",
            o,
            "--label",
            "a",
            "--arm",
            "nv-stx",
            "--role",
            "storage",
            "--iface",
            "lo",
            "--perf-hz",
            "5000",
        ],
        vec!["frobnicate", "--out", o],
        vec![
            "kit-cpu",
            "--out",
            o,
            "--label",
            "a",
            "--from",
            "yesterday",
            "--to",
            "2",
        ],
        vec!["stop", "--out", o],
    ] {
        assert_eq!(code(&kit(&args, None)), 2, "{args:?}");
    }
    assert!(
        !out.join("a").exists(),
        "a refused start leaves nothing behind"
    );
    assert_eq!(
        code(&kit(&["stop", "--out", o, "--label", "never"], None)),
        3
    );
    assert_eq!(
        code(&kit(&["report", "--out", o, "--label", "never"], None)),
        3
    );
    assert_eq!(
        code(&kit(
            &[
                "kit-cpu", "--out", o, "--label", "never", "--from", "1", "--to", "2"
            ],
            None
        )),
        3
    );
    // PRESERVE paired with the DENYs: the same start, well-formed, succeeds; a second start of the label is refused
    let good = [
        "start", "--out", o, "--label", "a", "--arm", "nv-stx", "--role", "storage", "--iface",
        "lo",
    ];
    ok(&kit(&good, None));
    assert_eq!(code(&kit(&good, None)), 2);
    ok(&kit(&["stop", "--out", o, "--label", "a"], None));
    assert_eq!(
        code(&kit(&["stop", "--out", o, "--label", "a"], None)),
        2,
        "already stopped"
    );
}

#[test]
fn t1p_sampler_dies_at_its_deadline_and_cleanup_kills_a_live_one() {
    let dir = scratch("deadline");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    ok(&kit(
        &[
            "start",
            "--out",
            o,
            "--label",
            "dl",
            "--arm",
            "minio",
            "--role",
            "client",
            "--iface",
            "lo",
            "--max-seconds",
            "2",
        ],
        None,
    ));
    let marker = out.join("dl").display().to_string();
    assert!(alive_with(&marker), "harness: the sampler did not start");
    std::thread::sleep(Duration::from_millis(4000));
    assert!(
        !alive_with(&marker),
        "a sampler with no stop outlived its deadline"
    );
    let samples = std::fs::read_to_string(out.join("dl/samples.jsonl")).unwrap();
    let last: Value = serde_json::from_str(samples.lines().last().unwrap()).unwrap();
    assert_eq!(last["final"], true);
    assert_eq!(last["reason"], "deadline");
    ok(&kit(
        &[
            "start", "--out", o, "--label", "cl", "--arm", "minio", "--role", "client", "--iface",
            "lo",
        ],
        None,
    ));
    let marker = out.join("cl").display().to_string();
    assert!(alive_with(&marker));
    // DENY: a forged state.json naming another process, with a marker that matches its command line, is ignored;
    // the kit derives its marker from the label dir's own path (it may run as root on a bed)
    let mut victim = Command::new("sleep").arg("60").spawn().unwrap();
    let forged = out.join("forged");
    std::fs::create_dir_all(&forged).unwrap();
    std::fs::write(
        forged.join("state.json"),
        json!({"marker": "sleep", "sampler": {"pid": victim.id()},
               "perf": {"pid": victim.id(), "marker": "60"}})
        .to_string(),
    )
    .unwrap();
    ok(&kit(&["cleanup", "--out", o], None));
    assert!(!alive_with(&marker), "cleanup left the sampler running");
    assert!(
        victim.try_wait().unwrap().is_none(),
        "cleanup signalled a process that is not the kit's"
    );
    let _ = victim.kill();
    let _ = victim.wait();
}

#[test]
fn t1p_missing_tools_are_recorded_unavailable_and_never_fatal() {
    let dir = scratch("notools");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    // a PATH with only the sudo stub: no ethtool, no perf
    let (bin, sudo) = sudo_stub(&dir);
    ok(&kit(
        &[
            "start", "--out", o, "--label", "nt", "--arm", "nv-stx", "--role", "storage",
            "--iface", "lo", "--perf", "all",
        ],
        Some(&bin),
    ));
    std::thread::sleep(Duration::from_millis(1200));
    ok(&kit(&["stop", "--out", o, "--label", "nt"], Some(&bin)));
    ok(&kit(&["report", "--out", o, "--label", "nt"], Some(&bin)));
    let p = profile(&out, "nt");
    assert_eq!(p["perf"]["status"], "unavailable");
    assert!(
        p["perf"]["reason"]
            .as_str()
            .unwrap()
            .contains("perf not on PATH")
    );
    assert_eq!(p["nic"]["ifaces"]["lo"]["ethtool"]["status"], "unavailable");
    assert!(
        p["nic"]["ifaces"]["lo"]["ethtool"]["reason"]
            .as_str()
            .unwrap()
            .contains("ethtool not on PATH")
    );
    assert_eq!(p["cpu"]["status"], "ok", "the /proc collectors still ran");
    assert!(!sudo.exists(), "the kit called sudo");
}

#[test]
fn t1p_kit_cpu_reports_the_samplers_cost_over_a_window() {
    let dir = scratch("kitcpu");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    ok(&kit(
        &[
            "start", "--out", o, "--label", "kc", "--arm", "nv-stx", "--role", "client", "--iface",
            "lo",
        ],
        None,
    ));
    std::thread::sleep(Duration::from_millis(1300));
    let from = now_unix();
    std::thread::sleep(Duration::from_millis(2000));
    let to = now_unix();
    std::thread::sleep(Duration::from_millis(1300));
    ok(&kit(&["stop", "--out", o, "--label", "kc"], None));
    let r = kit(
        &[
            "kit-cpu",
            "--out",
            o,
            "--label",
            "kc",
            "--from",
            &from.to_string(),
            "--to",
            &to.to_string(),
        ],
        None,
    );
    ok(&r);
    let v: Value = serde_json::from_slice(&r.stdout).unwrap();
    let rate = v["kit_cpu"].as_f64().unwrap();
    assert!((0.0..0.05).contains(&rate), "kit_cpu {rate} CPU-s/s");
    let b = v["bracket"].as_array().unwrap();
    assert!(
        b[0].as_f64().unwrap() <= from && b[1].as_f64().unwrap() >= to,
        "the samples bracket the window"
    );
    // a window outside the samples is NO DATA, never a guess
    assert_eq!(
        code(&kit(
            &[
                "kit-cpu", "--out", o, "--label", "kc", "--from", "1", "--to", "2"
            ],
            None
        )),
        3
    );
}

#[test]
fn t1p_perf_window_runs_the_pinned_perf_argv_and_stops_it_with_sigint() {
    let dir = scratch("perfrun");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    // a stub perf: `record` logs its argv and runs until SIGINT; `script` prints the fixture; `buildid-cache` logs
    let (bin, sudo) = sudo_stub(&dir);
    let log = dir.join("perf.log");
    let fixture = kit_dir().join("fixtures/perf.script.txt");
    std::fs::write(
        bin.join("perf"),
        format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\ncase \"$1\" in\n  record) prev=; for a; do [ \"$prev\" = -o ] && : > \"$a\"; \
             prev=$a; done; trap 'exit 0' INT; while :; do sleep 0.1; done ;;\n  \
             script) cat '{}'; exit 0 ;;\n  buildid-cache) exit 0 ;;\nesac\nexit 9\n",
            log.display(),
            fixture.display()
        ),
    )
    .unwrap();
    assert!(
        Command::new("chmod")
            .arg("755")
            .arg(bin.join("perf"))
            .status()
            .unwrap()
            .success()
    );
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    // the comm: target resolves live pids from the real /proc
    let mut target = Command::new("sleep").arg("30").spawn().unwrap();
    let r = kit(
        &[
            "start",
            "--out",
            o,
            "--label",
            "pw",
            "--arm",
            "nv-stx",
            "--role",
            "storage",
            "--iface",
            "lo",
            "--perf",
            "comm:sleep",
            "--perf-seconds",
            "30",
        ],
        Some(Path::new(&path)),
    );
    ok(&r);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("pw/state.json")).unwrap()).unwrap();
    assert_eq!(state["perf"]["status"], "running", "{state}");
    std::thread::sleep(Duration::from_millis(1200));
    ok(&kit(
        &["stop", "--out", o, "--label", "pw"],
        Some(Path::new(&path)),
    ));
    let _ = target.kill();
    let _ = target.wait();
    let debug = dir.join("nv-stx-storage.debug");
    std::fs::write(&debug, b"stub").unwrap();
    ok(&kit(
        &[
            "report",
            "--out",
            o,
            "--label",
            "pw",
            "--debug",
            debug.to_str().unwrap(),
        ],
        Some(Path::new(&path)),
    ));
    let calls = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = calls.lines().collect();
    let data = out.join("pw/perf.data").display().to_string();
    let record = lines
        .iter()
        .find(|l| l.starts_with("record "))
        .expect("perf record was run");
    assert!(
        record.starts_with(&format!(
            "record -F 49 -g --call-graph fp --max-size 256M -o {data} -p "
        )) && record.ends_with(" -- sleep 30"),
        "{record}"
    );
    let pids: Vec<&str> = record
        .split(" -p ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .split(',')
        .collect();
    assert!(
        pids.contains(&target.id().to_string().as_str()),
        "comm:sleep missed the target: {record}"
    );
    assert!(
        lines.contains(&format!("buildid-cache --add {}", debug.display()).as_str()),
        "{calls}"
    );
    assert!(
        lines.contains(
            &format!("script -i {data} -F comm,pid,tid,cpu,time,period,event,ip,sym,dso").as_str()
        ),
        "{calls}"
    );
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("pw/state.json")).unwrap()).unwrap();
    assert_eq!(state["perf"]["status"], "stopped");
    assert_eq!(
        state["perf"]["interrupted"], true,
        "stop sends SIGINT so perf writes its data"
    );
    let p = profile(&out, "pw");
    assert_eq!(p["perf"]["status"], "ok");
    assert_eq!(p["perf"]["samples"], 10);
    assert!(
        p["overhead"]["perf_cpu_s"].as_f64().is_some(),
        "perf's own CPU is recorded"
    );
    assert!(!alive_with(&data), "perf outlived stop");
    assert!(!sudo.exists(), "the kit called sudo");
}

/// The pid recorded for a label's sampler.
fn sampler_pid(out: &Path, label: &str) -> u32 {
    let s: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join(label).join("state.json")).unwrap())
            .unwrap();
    u32::try_from(s["sampler"]["pid"].as_u64().unwrap()).unwrap()
}

fn alive(pid: u32) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| !c.is_empty())
}

#[test]
fn t1p_the_last_window_before_stop_gets_a_kit_cpu() {
    // nv-stx2's review of #405, MED 2: a window that ends just before `stop` (the last scored window of every
    // configuration) must be bracketed; before the fix it was NO DATA (rc 3)
    let dir = scratch("lastwin");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    ok(&kit(
        &[
            "start", "--out", o, "--label", "lw", "--arm", "nv-stx", "--role", "client", "--iface",
            "lo",
        ],
        None,
    ));
    std::thread::sleep(Duration::from_millis(3300));
    let end = now_unix();
    std::thread::sleep(Duration::from_millis(200));
    ok(&kit(&["stop", "--out", o, "--label", "lw"], None));
    let r = kit(
        &[
            "kit-cpu",
            "--out",
            o,
            "--label",
            "lw",
            "--from",
            &(end - 2.0).to_string(),
            "--to",
            &end.to_string(),
        ],
        None,
    );
    ok(&r);
    // LOW 6: an unterminated line the sampler was still writing is ignored, never NO DATA
    let samples = out.join("lw/samples.jsonl");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&samples)
        .unwrap();
    f.write_all(b"{\"k\": 99, \"t_unix\": 1").unwrap();
    drop(f);
    ok(&kit(
        &[
            "kit-cpu",
            "--out",
            o,
            "--label",
            "lw",
            "--from",
            &(end - 2.0).to_string(),
            "--to",
            &end.to_string(),
        ],
        None,
    ));
}

#[test]
fn t1p_stop_never_signals_a_process_that_only_mentions_a_longer_label() {
    // MED 3: `<out>/r` is a prefix of `<out>/r-prof`. A bystander whose argv holds `<out>/r-prof/pull-target`, named
    // by a forged `r` state, must not be signalled; the match is on whole argv elements
    let dir = scratch("prefix");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    std::fs::create_dir_all(out.join("r-prof")).unwrap();
    let mut bystander = Command::new(python3())
        .args(["-I", "-c", "import time; time.sleep(60)"])
        .arg(out.join("r-prof/pull-target"))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        alive(bystander.id()),
        "harness: the bystander did not start"
    );
    ok(&kit(
        &[
            "start", "--out", o, "--label", "r", "--arm", "nv-stx", "--role", "client", "--iface",
            "lo",
        ],
        None,
    ));
    let real = sampler_pid(&out, "r");
    let sp = out.join("r/state.json");
    let mut s: Value = serde_json::from_str(&std::fs::read_to_string(&sp).unwrap()).unwrap();
    s["sampler"]["pid"] = json!(bystander.id());
    std::fs::write(&sp, s.to_string()).unwrap();
    ok(&kit(&["stop", "--out", o, "--label", "r"], None));
    assert!(
        bystander.try_wait().unwrap().is_none(),
        "stop signalled a process that only mentions <out>/r-prof"
    );
    let _ = bystander.kill();
    let _ = bystander.wait();
    // PRESERVE: the label's own sampler is still recognised by its exact marker
    assert!(alive(real));
    let mut s: Value = serde_json::from_str(&std::fs::read_to_string(&sp).unwrap()).unwrap();
    s["sampler"]["pid"] = json!(real);
    std::fs::write(&sp, s.to_string()).unwrap();
    ok(&kit(&["cleanup", "--out", o], None));
    assert!(!alive(real), "cleanup missed the label's own sampler");
}

#[test]
fn t1p_a_malformed_state_is_no_data_and_cleanup_still_tears_down_the_rest() {
    // MED 4: a truncated state.json was a traceback with exit 1, and cleanup skipped every later label
    let dir = scratch("badstate");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    ok(&kit(
        &[
            "start", "--out", o, "--label", "zz-good", "--arm", "nv-stx", "--role", "client",
            "--iface", "lo",
        ],
        None,
    ));
    let good = sampler_pid(&out, "zz-good");
    std::fs::create_dir_all(out.join("aa-bad")).unwrap();
    std::fs::write(
        out.join("aa-bad/state.json"),
        "{\"label\": \"aa-bad\", \"sam",
    )
    .unwrap();
    let r = kit(&["stop", "--out", o, "--label", "aa-bad"], None);
    assert_eq!(code(&r), 3);
    assert!(!String::from_utf8_lossy(&r.stderr).contains("Traceback"));
    let r = kit(&["report", "--out", o, "--label", "aa-bad"], None);
    assert_eq!(code(&r), 3);
    // the bad label sorts first; cleanup must still stop the good one, and report the bad one with exit 3
    let r = kit(&["cleanup", "--out", o], None);
    assert_eq!(code(&r), 3);
    assert!(String::from_utf8_lossy(&r.stderr).contains("aa-bad"));
    assert!(!alive(good), "cleanup skipped the labels after a bad one");
}

/// One whole-disk /proc/diskstats line: reads, sectors read, ms reading, writes, sectors written, ms writing,
/// in flight, io ms, weighted ms (the 11 fields the kit reads, then the 4 discard fields).
fn diskstats(wr: u64, wsec: u64, wms: u64, io_ms: u64, wq_ms: u64) -> String {
    format!("   259       0 nvme1n1 0 0 0 0 {wr} 0 {wsec} {wms} 0 {io_ms} {wq_ms} 0 0 0 0\n")
}

fn disk_label(out: &Path, label: &str, post_disk: &str) {
    let mut pre = snap(0, None);
    pre["diskstats"] = json!(diskstats(0, 0, 0, 0, 0));
    let mut post = snap(10_000_000_000, None);
    post["diskstats"] = json!(post_disk);
    handmade(
        out,
        label,
        "nv-stx",
        pre,
        post,
        json!({"devices": ["nvme1n1"]}),
    );
}

#[test]
fn t1p_disks_rank_on_throughput_against_the_stage_a_ceiling_not_on_util() {
    // MED 5: NVMe %util is not a saturation measure; a disk ranks when the devices' MB/s nears the stage-A ceiling
    let dir = scratch("disk");
    let out = dir.join("profile");
    let o = out.to_str().unwrap();
    // the bed session's stage A: 1.0 GB/s write, 2.0 GB/s read (t1_analyse's session.json fields)
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        dir.join("session.json"),
        r#"{"stage_a": {"write_gb_per_s": 1.0, "read_gb_per_s": 2.0}}"#,
    )
    .unwrap();
    // 950 MB/s for 10 s = 9.5e9 bytes = 18,554,688 sectors (950.000 MB/s), at modest util
    disk_label(
        &out,
        "fast",
        &diskstats(9_000, 18_554_688, 20_000, 6_000, 30_000),
    );
    ok(&kit(&["report", "--out", o, "--label", "fast"], None));
    let p = profile(&out, "fast");
    assert_eq!(p["disk"]["ceiling_mb_per_s"]["write"], 1000.0);
    let s: Vec<String> = serde_json::from_value(p["suspects"].clone()).unwrap();
    assert!(
        s.iter()
            .any(|x| x.starts_with("disks: write 950 MB/s is 95 % of the stage-A write ceiling")),
        "{s:?}"
    );
    // DENY: 99 % util at 10 MB/s is busy but not saturated, so it is only a secondary note
    disk_label(
        &out,
        "busy",
        &diskstats(100, 195_313, 900_000, 9_900, 90_000),
    );
    ok(&kit(&["report", "--out", o, "--label", "busy"], None));
    let s: Vec<String> = serde_json::from_value(profile(&out, "busy")["suspects"].clone()).unwrap();
    assert!(!s.iter().any(|x| x.starts_with("disks:")), "{s:?}");
    assert!(
        s.iter()
            .any(|x| x.starts_with("(secondary) nvme1n1: util 99.0 %")),
        "{s:?}"
    );
    // the override wins over session.json: at a 10 MB/s ceiling the 10 MB/s disk ranks
    ok(&kit(
        &[
            "report",
            "--out",
            o,
            "--label",
            "busy",
            "--disk-ceiling-mbps",
            "10",
        ],
        None,
    ));
    let p = profile(&out, "busy");
    assert_eq!(
        p["disk"]["ceiling_mb_per_s"]["source"],
        "--disk-ceiling-mbps"
    );
    let s: Vec<String> = serde_json::from_value(p["suspects"].clone()).unwrap();
    assert!(s.iter().any(|x| x.starts_with("disks: write")), "{s:?}");
    // without a ceiling, disks are not ranked on throughput, and the profile says so
    std::fs::remove_file(dir.join("session.json")).unwrap();
    ok(&kit(&["report", "--out", o, "--label", "fast"], None));
    let p = profile(&out, "fast");
    assert!(p["disk"]["ceiling_mb_per_s"].is_null());
    assert!(
        p["disk"]["ceiling_note"]
            .as_str()
            .unwrap()
            .contains("not ranked")
    );
}

/// D12 (lane nv-stx2's #418 rehearsal): one arm spelling with t1_analyse (`ARMS = ("nvstx", "minio")`). `nvstx` is
/// canonical, `nv-stx` stays an alias stored as `nvstx`, and any other arm is a usage error.
#[test]
fn t1p_arm_nvstx_is_canonical_and_nv_stx_an_alias() {
    let dir = scratch("arm");
    let out = dir.join("out");
    let o = out.to_str().unwrap();
    let state_arm = |label: &str| -> String {
        let s: Value = serde_json::from_str(
            &std::fs::read_to_string(out.join(label).join("state.json")).unwrap(),
        )
        .unwrap();
        s["arm"].as_str().unwrap().to_owned()
    };
    for (label, arm) in [("canon", "nvstx"), ("alias", "nv-stx")] {
        let start = [
            "start", "--out", o, "--label", label, "--arm", arm, "--role", "storage", "--iface",
            "lo",
        ];
        ok(&kit(&start, None));
        assert_eq!(state_arm(label), "nvstx", "--arm {arm} is stored as nvstx");
        ok(&kit(&["stop", "--out", o, "--label", label], None));
    }
    // DENY: another arm is a usage error, and nothing is started
    let bad = [
        "start", "--out", o, "--label", "bad", "--arm", "s3", "--role", "storage", "--iface", "lo",
    ];
    assert_eq!(code(&kit(&bad, None)), 2);
    assert!(!out.join("bad").join("state.json").exists());
    // #430's precheck (lane nv-stx2, t1_bed.py L277-L281 at e0e77b85): a line with `--arm` and the word `nvstx`
    let text = std::fs::read_to_string(kit_dir().join("t1_profile.py")).unwrap();
    let word = |l: &str| {
        l.match_indices("nvstx").any(|(i, _)| {
            let before = l[..i]
                .chars()
                .last()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            let after = l[i + 5..]
                .chars()
                .next()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            before && after
        })
    };
    assert!(
        text.lines()
            .any(|l| l.find("--arm").is_some_and(|p| word(&l[p..]))),
        "the kit's usage line names --arm ... nvstx"
    );
}
