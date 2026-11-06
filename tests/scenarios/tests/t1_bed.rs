//! The T1 bed procedure (`tests/benchmarks/d36-raw-s3/t1/bed/`): the A2.4 schedule and cut order, the fail-closed
//! bed preconditions, §6 background rows from two hosts, the address redaction, the SSH transport's options, and the
//! outbox the procedure writes, read by the real `t1_analyse.py`. Each oracle is independent of the code under test:
//! the pre-registration's own numbers, hand-computed fixtures, or the analysis that consumes the output.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn bed() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/d36-raw-s3/t1/bed")
}

/// Runs a python snippet with the bed module importable and returns its stdout as JSON.
fn py(code: &str) -> Value {
    let out = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import sys, json; sys.path.insert(0, {:?}); {code}",
            bed().display()
        ))
        .output()
        .expect("python3 runs (harness)");
    assert!(
        out.status.success(),
        "python: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new("python3")
        .args(["-I", "-B"])
        .arg(bed().join("t1_bed.py"))
        .args(args)
        .output()
        .expect("python3 runs (harness)");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-t1bed-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The A2.4 schedule against the pre-registration's own figures. A3.14 says the schedule "becomes about 177 of 180
/// minutes" without Tier 4, which A3.9 cuts first; A2.4's Tier 3 needs >= 35 min before the closing reserve, so on
/// the static estimates it runs only with a cap of 186 or more (it runs at 180 when the session is ahead of them).
#[test]
fn the_schedule_follows_a2_4_and_cuts_in_the_pre_registered_order() {
    let p = |cap: f64| {
        py(&format!(
            "from t1_bed import plan; print(json.dumps(plan({cap})))"
        ))
    };
    assert_eq!(p(200.0)["total_min"], 197, "everything, Tier 4 included");
    assert_eq!(p(200.0)["cuts"], json!([]));
    let a = p(186.0);
    assert_eq!(a["total_min"], 177, "A3.14's 177 minutes: Tier 4 cut first");
    assert_eq!(a["cuts"], json!(["tier4"]));
    // the cut order as the cap shrinks: Tier 4, the profile window, Tier 3, Tier 2 to 5 windows, then Tier 2
    let cuts = |cap: f64| {
        p(cap)["cuts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().split(' ').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    // nv-stx6's review of #430: at the real 180 min cap Tier 3's 35-minute rule frees the time Tier 4 was cut for,
    // so Tier 4 (the uncached GET, A3.9 "where the cap allows") is restored. Worked by hand from A2.4's estimates:
    // preflight 20 + stages 15 + Tier 1 46 + profile 4 + Tier 2 46 + Tier 4 20 + probes 4 + closing 20 = 175
    let at180 = p(180.0);
    assert_eq!(at180["total_min"], 175, "{at180}");
    let names: Vec<&str> = at180["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"tier4") && !names.contains(&"tier3"),
        "{names:?}"
    );
    // a cut step comes back, the most important first, whenever a later cut freed its time
    assert_eq!(
        cuts(170.0),
        ["tier4", "tier3"],
        "the profile window is restored"
    );
    assert_eq!(cuts(140.0), ["tier4", "tier2-5w", "tier3"]);
    assert_eq!(cuts(120.0), ["tier4", "tier2", "tier3"]);
    let steps: Vec<String> = p(140.0)["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap().to_owned())
        .collect();
    assert!(steps.contains(&"tier1".to_owned()) && steps.contains(&"closing".to_owned()));
    assert_eq!(
        p(140.0)["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["step"] == "tier2")
            .unwrap()["windows"],
        5
    );
    // Tier 1 is never cut: at 105 min it still runs; at 104 the comparison is NoData (exit 3), never one arm alone
    assert!(p(105.0)["nodata"].is_null());
    let (rc, out, _) = cli(&["plan", "--cap-min", "104"]);
    assert_eq!(rc, 3);
    assert!(out.contains("Tier 1 cannot complete for both arms"));
    // the closing reserve is never spent: every plan that runs ends with the 20 min closing step
    for cap in [105.0, 140.0, 186.0, 200.0] {
        let s = p(cap)["steps"].as_array().unwrap().clone();
        assert_eq!(s.last().unwrap()["step"], "closing");
        assert_eq!(s.last().unwrap()["min"], 20);
    }
}

/// At run time the procedure re-plans from what is left: Tier 3 runs when the session is ahead of the estimates and
/// is cut, with A2.4's reason, when fewer than 35 min remain before the closing reserve.
#[test]
fn tier_3_needs_35_minutes_before_the_closing_reserve_at_run_time() {
    let done = "{'preflight','stages','tier1','profile','tier2'}";
    let ahead = py(&format!(
        "from t1_bed import plan; print(json.dumps(plan(180, 120, {done})))"
    ));
    assert!(
        ahead["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["step"] == "tier3")
    );
    let late = py(&format!(
        "from t1_bed import plan; print(json.dumps(plan(180, 131, {done})))"
    ));
    assert!(
        late["cuts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.as_str().unwrap().contains("fewer than 35 min"))
    );
    // after Tier 1, running out of time is never NoData: the closing steps still run
    let out = py(&format!(
        "from t1_bed import plan; print(json.dumps(plan(180, 175, {done})))"
    ));
    assert!(out["nodata"].is_null());
    assert_eq!(
        out["steps"].as_array().unwrap().last().unwrap()["step"],
        "closing"
    );
}

/// The XO recorded D1, D11 and D12 (nv-stx3) as T1-37 bed preconditions, with the warp pin, the nv-stx launcher and
/// its release build record, the SSH key and the SSM credential. DENY: a bed precheck missing them exits 3 and names
/// each. PRESERVE: with fakes that provide D1, D11 and D12, those three pass, and rehearsal mode proceeds either way.
#[test]
fn bed_preconditions_fail_closed_and_name_what_is_missing() {
    let d = scratch("pre");
    let cfg = |minio: &Path, kit: &Path| {
        let c = d.join("cfg.json");
        std::fs::write(
            &c,
            json!({"hosts": {"storage": {"alias": "s"}, "client": {"alias": "c"}}, "outbox": d,
                   "minio_script": minio, "kit": kit})
            .to_string(),
        )
        .unwrap();
        c
    };
    let (old_m, old_k) = (d.join("old.sh"), d.join("old.py"));
    std::fs::write(&old_m, "case $1 in\n  start) ;;\n  stop) ;;\nesac\n").unwrap();
    std::fs::write(&old_k, "# t1_profile.py start --arm nv-stx|minio\n").unwrap();
    let c = cfg(&old_m, &old_k);
    let (rc, out, err) = cli(&["precheck", "--mode", "bed", "--config", c.to_str().unwrap()]);
    assert_eq!(rc, 3, "{err}");
    let all = [
        "D1",
        "D11",
        "D12",
        "warp",
        "nvstx-launcher",
        "A3.1",
        "A3.1-storage",
        "D9-storage-cli",
        "ssh-key",
        "A2.2",
        "nvstx-local-start",
        "nvstx-local-object",
        "warp-nvstx",
    ];
    for id in all {
        assert!(err.contains(&format!("{id} (")), "{id} not named: {err}");
    }
    // the exact set: every bed row is red in this empty config, and no row is missing or extra
    let doc: Value = serde_json::from_str(&out).unwrap();
    let red: Vec<&str> = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["ok"] == false)
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(red, all, "{out}");
    // rehearsal mode reports the same gaps but proceeds (glue, recorded)
    let (rc, out, _) = cli(&[
        "precheck",
        "--mode",
        "rehearsal",
        "--config",
        c.to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    assert!(out.contains("\"D1\"") && out.contains("false"));
    // PRESERVE: the three subcommand and spelling checks pass once the tools have them
    let (new_m, new_k) = (d.join("new.sh"), d.join("new.py"));
    std::fs::write(&new_m, "case $1 in\n  bucket) ;;\n  empty) ;;\nesac\n").unwrap();
    std::fs::write(&new_k, "# t1_profile.py start --arm nvstx|minio\n").unwrap();
    let c = cfg(&new_m, &new_k);
    let (rc, _, err) = cli(&["precheck", "--mode", "bed", "--config", c.to_str().unwrap()]);
    assert_eq!(rc, 3, "the launcher, warp, key and SSM are still missing");
    for id in ["D1 ", "D11 ", "D12 "] {
        assert!(!err.contains(id), "{id} is present now: {err}");
    }
    // A3.1 is bound to the launched bytes (INV-WS-49): DENY a release record whose binary sha256 is another file's,
    // PRESERVE the record of exactly that binary
    let bin = d.join("nv-stx-storage");
    std::fs::write(&bin, b"the binary the launcher starts").unwrap();
    let sha = py(&format!(
        "import hashlib; print(json.dumps(hashlib.sha256(open({:?}, 'rb').read()).hexdigest()))",
        bin.display()
    ));
    let rec = d.join("record.json");
    let a31 = |sha: &str| {
        std::fs::write(
            &rec,
            // the lb's bed build record (#496: package nv-stx-lb, built with bed-file-identity)
            json!({"profile": "release", "artifact_kind": "bin", "package": "nv-stx-lb",
                   "features": ["generic", "bed-file-identity"], "binary": {"sha256": sha}})
            .to_string(),
        )
        .unwrap();
        let c = d.join("cfg-a31.json");
        std::fs::write(
            &c,
            json!({"hosts": {"storage": {"alias": "s"}, "client": {"alias": "c"}}, "outbox": d,
                   "minio_script": new_m, "kit": new_k, "nvstx_build_record": rec, "nvstx_binary": bin})
            .to_string(),
        )
        .unwrap();
        cli(&["precheck", "--mode", "bed", "--config", c.to_str().unwrap()]).2
    };
    assert!(
        a31(&"0".repeat(64)).contains("A3.1 "),
        "a record of other bytes"
    );
    assert!(
        !a31(sha.as_str().unwrap()).contains("A3.1 "),
        "the launched binary's record"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// §6 holds if it holds on either host (PREREGISTRATION §6): steal is the max over the hosts, other CPU and NIC
/// errors are summed, and kit_cpu is both kits' sum. Hand-computed: 100 ticks/s, a 1 s bracket.
#[test]
fn background_rows_combine_both_hosts_and_fail_closed() {
    let samples = json!({
        // storage: 2 CPU-s/s busy, 1.5 of it the server (pid 7); steal 1 of 1000 ticks; 3 NIC errors
        "storage": [{"t": 10.0, "busy": 1000, "steal": 0, "total": 0, "nic": {"eth0": 0}, "pids": {"7": 500}, "clk_tck": 100},
                    {"t": 11.0, "busy": 1200, "steal": 1, "total": 1000, "nic": {"eth0": 3}, "pids": {"7": 650}, "clk_tck": 100}],
        // client: 1 CPU-s/s busy, 0.9 of it the driver (pid 9); no steal; no NIC errors
        "client": [{"t": 10.0, "busy": 0, "steal": 0, "total": 0, "nic": {"eth0": 0}, "pids": {"9": 0}, "clk_tck": 100},
                   {"t": 11.0, "busy": 100, "steal": 0, "total": 1000, "nic": {"eth0": 0}, "pids": {"9": 90}, "clk_tck": 100}]
    });
    let rows = py(&format!(
        "from t1_bed import bg_rows; s = {samples}; w = [{{'index': 0, 't_start_unix': 10.2, 't_end_unix': 10.8}}, \
         {{'index': 1, 't_start_unix': 10.5, 't_end_unix': 11.5}}]; \
         k = {{('storage', 0): 0.01, ('client', 0): 0.02}}; \
         print(json.dumps([bg_rows(s, w, 'minio', 'f.jsonl', kit_cpu=k), bg_rows(s, w[:1], 'minio', 'f.jsonl', skew_s=0.4)]))"
    ));
    let r0 = &rows[0][0];
    assert!(
        (r0["steal_pct"].as_f64().unwrap() - 0.1).abs() < 1e-9,
        "{r0}"
    );
    assert!(
        (r0["other_cpu"].as_f64().unwrap() - (0.5 + 0.1)).abs() < 1e-9,
        "{r0}"
    );
    assert_eq!(r0["nic_err_delta"], 3);
    assert!((r0["kit_cpu"].as_f64().unwrap() - 0.03).abs() < 1e-9);
    // a window no sample brackets on a host is bg_unavailable, never clean (A3.12)
    assert!(
        rows[0][1]["bg_unavailable"]
            .as_str()
            .unwrap()
            .contains("storage")
    );
    // a kit-cpu figure the kit could not give is listed as absent, never recorded as a measured 0
    assert_eq!(
        rows[0][1]["kit_cpu_unavailable"],
        json!(["client", "storage"])
    );
    assert!(rows[0][0].get("kit_cpu_unavailable").is_none());
    // hosts whose clocks differ by more than one sampler period cannot be bracketed together
    assert!(
        rows[1][0]["bg_unavailable"]
            .as_str()
            .unwrap()
            .contains("clock skew")
    );
}

/// No host address reaches a record: every file under the outbox has the known addresses replaced by role tokens,
/// and the pass fails (exit 3) if any is left (it cannot be, here; the PRESERVE half is loopback, which is kept).
#[test]
fn host_addresses_are_replaced_in_every_pulled_file() {
    let d = scratch("redact");
    std::fs::write(
        d.join("minio-start-1.json"),
        r#"{"listen": "10.0.4.17:9000", "x": "10.0.4.170"}"#,
    )
    .unwrap();
    std::fs::write(
        d.join("s3load.jsonl"),
        "connect 10.0.4.23:19000 and 127.0.0.1\n",
    )
    .unwrap();
    let (rc, out, _) = cli(&[
        "redact",
        "--addr",
        "storage=10.0.4.17,client=10.0.4.23",
        "--dir",
        d.to_str().unwrap(),
    ]);
    assert_eq!(rc, 0, "{out}");
    let a = std::fs::read_to_string(d.join("minio-start-1.json")).unwrap();
    let b = std::fs::read_to_string(d.join("s3load.jsonl")).unwrap();
    assert!(
        !a.contains("10.0.4.17:") && a.contains("<storage-ip>:9000"),
        "{a}"
    );
    assert!(
        !b.contains("10.0.4.23") && b.contains("<client-ip>:19000"),
        "{b}"
    );
    assert!(b.contains("127.0.0.1"), "loopback is not a host address");
    // a different address that shares the prefix is left whole (a substring replace made it "<storage-ip>0")
    assert!(a.contains("\"x\": \"10.0.4.170\""), "{a}");
    std::fs::remove_dir_all(d).unwrap();
}

/// The bed's SSH transport: BatchMode, no password authentication, its own known_hosts, the alias only, and the
/// argv shell-quoted; an environment (where a secret could ride) is refused. A fake `ssh` records what it was given.
#[test]
fn the_ssh_transport_uses_batch_mode_aliases_and_quoting() {
    let d = scratch("ssh");
    let fake = d.join("ssh");
    let log = d.join("argv.json");
    std::fs::write(
        &fake,
        format!(
            "#!/usr/bin/env python3\nimport json, subprocess, sys\nopen({:?}, 'w').write(json.dumps(sys.argv[1:]))\n\
             sys.exit(subprocess.run(['sh', '-c', sys.argv[-1]]).returncode)\n",
            log.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let r = py(&format!(
        "from t1_bed import SshTransport; t = SshTransport('/k', '/kh', ssh={:?}); \
         rc, out, err = t.run('storage-a', ['echo', 'a b', \"it's\"]); \
         refused = False\ntry:\n    t.run('storage-a', ['true'], env={{'X': '1'}})\nexcept ValueError:\n    refused = True\n\
print(json.dumps({{'rc': rc, 'out': out, 'refused': refused}}))",
        fake.display()
    ));
    assert_eq!(r["rc"], 0);
    assert_eq!(
        r["out"], "a b it's\n",
        "the quoted argv survives the remote shell"
    );
    assert_eq!(r["refused"], true);
    let argv: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&log).unwrap()).unwrap();
    let joined = argv.join(" ");
    for o in [
        "-i /k",
        "BatchMode=yes",
        "PasswordAuthentication=no",
        "UserKnownHostsFile=/kh",
    ] {
        assert!(joined.contains(o), "{o} missing: {joined}");
    }
    assert_eq!(
        argv[argv.len() - 2],
        "storage-a",
        "the alias, never an address"
    );
    // the pull at the end of a session: a directory's contents arrive as a tar stream over the same options
    let src = d.join("remote-out");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.jsonl"), "one\n").unwrap();
    std::fs::write(src.join("sub").join("b.json"), "{}").unwrap();
    let dst = d.join("pulled");
    let r = py(&format!(
        "from t1_bed import SshTransport; t = SshTransport('/k', '/kh', ssh={:?}); t.get('client-b', {:?}, {:?}); \
         print(json.dumps(True))",
        fake.display(),
        format!("{}/.", src.display()),
        dst.display()
    ));
    assert_eq!(r, true);
    assert_eq!(
        std::fs::read_to_string(dst.join("a.jsonl")).unwrap(),
        "one\n"
    );
    assert!(dst.join("sub").join("b.json").exists());
    let argv: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&log).unwrap()).unwrap();
    assert!(argv.join(" ").contains("BatchMode=yes") && argv[argv.len() - 2] == "client-b");
    std::fs::remove_dir_all(d).unwrap();
}

/// The §7 oracle's figure is warp 1.3.1's report line, captured from the pinned binary against the pinned MinIO on
/// loopback (3 November 2026): 931.58 MiB/s is 931.58 × 1,048,576 = 976,832,430 B/s = 0.976832 GB/s, and 1871.62 MiB/s
/// is 1,962,535,813 B/s = 1.962536 GB/s (worked by hand).
#[test]
fn the_warp_report_is_read_in_gb_per_s() {
    let report = "\nReport: PUT. Concurrency: 8. Ran: 5s\n * Average: 931.58 MiB/s, 14.56 obj/s\n * Reqs: Avg: 569.0ms\n\
                  \nReport: GET. Concurrency: 8. Ran: 5s\n * Average: 1871.62 MiB/s, 29.24 obj/s\n";
    let r = py(&format!(
        "from t1_bed import parse_warp; t = {report:?}; \
         print(json.dumps([parse_warp(t, 'PUT'), parse_warp(t, 'GET'), parse_warp('no report', 'PUT')]))"
    ));
    assert!((r[0].as_f64().unwrap() - 0.976_832).abs() < 1e-6, "{r}");
    assert!((r[1].as_f64().unwrap() - 1.962_536).abs() < 1e-6, "{r}");
    assert!(
        r[2].is_null(),
        "no report, no figure (A3.12 then fails the arm closed)"
    );
}

/// fetch-warp installs only the pinned bytes. With a test pin and a tarball built here: PRESERVE, the matching pair
/// installs `warp` 0755; DENY, a tarball whose own hash matches but whose binary does not is refused, and so is a
/// tarball with one byte appended. The real pin's three-way match is recorded in `warp/pins.tsv`.
#[test]
fn fetch_warp_installs_only_the_pinned_bytes() {
    let d = scratch("warp");
    let r = py(&format!(
        "import hashlib, io, os, tarfile\nfrom t1_bed import fetch_warp\nd = {d:?}\n\
def tgz(path, data):\n    with tarfile.open(path, 'w:gz') as t:\n        i = tarfile.TarInfo('warp'); i.size = len(data); i.mode = 0o755\n        t.addfile(i, io.BytesIO(data))\n\
def h(b): return hashlib.sha256(b).hexdigest()\n\
good = os.path.join(d, 'good.tgz'); tgz(good, b'binary-v1')\n\
th = h(open(good, 'rb').read())\n\
pin = os.path.join(d, 'pins.tsv')\n\
open(pin, 'w').write('# test\\nwarp\\tamd64\\tv0\\tgood.tgz\\t' + th + '\\t' + h(b'binary-v1') + '\\t2025-01-01T00:00:00Z\\tgithub-release\\n')\n\
ok1 = fetch_warp('amd64', good, os.path.join(d, 'out'), pin)\n\
mode = oct(os.stat(os.path.join(d, 'out', 'warp')).st_mode & 0o777)\n\
open(pin, 'w').write('warp\\tamd64\\tv0\\tgood.tgz\\t' + th + '\\t' + h(b'other') + '\\t2025-01-01T00:00:00Z\\tgithub-release\\n')\n\
ok2 = fetch_warp('amd64', good, os.path.join(d, 'out2'), pin)\n\
bad = os.path.join(d, 'bad.tgz'); open(bad, 'wb').write(open(good, 'rb').read() + b'x')\n\
ok3 = fetch_warp('amd64', bad, os.path.join(d, 'out3'), pin)\n\
print(json.dumps({{'ok1': ok1, 'mode': mode, 'ok2': ok2, 'ok3': ok3, 'out2': os.path.exists(os.path.join(d, 'out2', 'warp'))}}))"
    ));
    assert_eq!(r["ok1"][0], true, "{r}");
    assert_eq!(r["mode"], "0o755");
    assert_eq!(r["ok2"][0], false);
    assert!(r["ok2"][1].as_str().unwrap().contains("extracted binary"));
    assert_eq!(
        r["out2"], false,
        "nothing is installed when the binary does not match"
    );
    assert_eq!(r["ok3"][0], false);
    assert!(r["ok3"][1].as_str().unwrap().contains("tarball"));
    std::fs::remove_dir_all(d).unwrap();
}

/// The cap watchdog (§9, A2.4 step 5): a configuration that would eat into the 20 min closing reserve is never
/// started. DENY: with 15 min left of a 30 min cap, `config` raises CapReached before any host is touched. PRESERVE:
/// with 60 min left it starts (its first remote call is the kit's start). An injected clock and a recording transport.
#[test]
fn the_cap_watchdog_never_spends_the_closing_reserve() {
    let d = scratch("watchdog");
    let r = py(&format!(
        "import os\nimport t1_bed, t1_bed_run\nd = {d:?}\n\
class T:\n    def __init__(self): self.calls = []\n    def run(self, h, argv, timeout=0, env=None):\n        self.calls.append(argv); return 0, '', ''\n    def put(self, *a): pass\n    def get(self, *a): pass\n\
now = [0.0]\n\
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['minio'], 'cap_min': 30}}\n\
out = {{}}\n\
for left, key in ((15, 'deny'), (60, 'preserve')):\n    cfg['cap_min'] = 30 if key == 'deny' else 75\n    now[0] = 0.0\n    t = T()\n    s = t1_bed.Session('rehearsal', cfg, transport=t, clock=lambda: now[0])\n    now[0] = 15 * 60.0\n    r = t1_bed_run.Run(s); r.bg = []; r.cuts = []; r.iface = {{'l': 'lo'}}; r.skew = 0.0\n    try:\n        r.config(1, 'minio', 'put', 64 << 20, 32, 10)\n        out[key] = ('ran', len(t.calls))\n    except t1_bed_run.CapReached:\n        out[key] = ('cap', len(t.calls))\n    except Exception as e:\n        out[key] = ('started', len(t.calls), type(e).__name__)\n\
print(json.dumps(out))"
    ));
    assert_eq!(r["deny"], json!(["cap", 0]), "no host touched: {r}");
    assert_ne!(r["preserve"][0], "cap", "{r}");
    assert!(
        r["preserve"][1].as_u64().unwrap() > 0,
        "the configuration started: {r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// The bed procedure's nv-stx arm after the storage CLI swap (D9-1a): storage's config needs a metadata plane, and the
/// bed's PD/TiKV is a follow-up. DENY: with no `nvstx_meta` block, `arm_start` is NoData ("no bed metadata plane yet")
/// and the launcher is never run. PRESERVE (paired): with the block, the launcher's start is run and the arm.env
/// written carries the PD endpoints and the storage-service, metadata and trust paths, and no credential fixture
/// (XO Q1 (b)); Q8: the trust bundle is the session CA alone and the meta CA travels as its own file
/// (`NVSTX_METADATA_TRUST`, `metadata-trust.pem`), so the two never cross. A recording transport, no host touched.
#[test]
fn the_nvstx_arm_needs_a_metadata_plane_and_carries_no_credential() {
    let d = scratch("nvstx-meta");
    let r = py(&format!(
        "import os\nimport t1_bed, t1_bed_run\nd = {d:?}\n\
class T:\n    def __init__(self): self.calls = []; self.puts = []\n    def run(self, h, argv, timeout=0, env=None):\n        self.calls.append(argv); return 0, '', ''\n    def put(self, h, src, dst): self.puts.append(dst)\n    def get(self, *a): pass\n\
os.makedirs(os.path.join(d, 'pki'))\n\
for n, body in (('pki/ca.crt', 'SESSION-CA\\n'), ('meta-ca.crt', 'META-CA\\n'), ('meta.crt', 'm'), ('meta.key', 'k'), ('lb', 'x'), ('st', 'y')):\n    open(os.path.join(d, n), 'w').write(body)\n\
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['nvstx'], 'drives': ['/x/d1'], \
'nvstx_launcher': '/opt/nvstx-launcher.sh', 'nvstx_binary': os.path.join(d, 'lb'), 'nvstx_storage_binary': os.path.join(d, 'st')}}\n\
out = {{}}\n\
for key, meta in (('deny', None), ('preserve', {{'pd_endpoints': ['127.0.0.1:2379'], 'ca': os.path.join(d, 'meta-ca.crt'), \
'cert': os.path.join(d, 'meta.crt'), 'key': os.path.join(d, 'meta.key')}})):\n    if meta: cfg['nvstx_meta'] = meta\n\
    \x20   t = T(); s = t1_bed.Session('rehearsal', cfg, transport=t); r = t1_bed_run.Run(s)\n\
    \x20   ok, why = r.arm_start('nvstx')\n\
    \x20   env = os.path.join(d, 'nvstx-arm.env')\n\
    \x20   out[key] = {{'ok': ok, 'why': why, 'launcher': any('/opt/nvstx-launcher.sh' in a for a in t.calls), \
'env': open(env).read() if meta else None, 'puts': t.puts, \
'trust': open(os.path.join(d, 'storage-trust.pem')).read() if meta else None}}\n\
print(json.dumps(out))"
    ));
    let deny = &r["deny"];
    assert_eq!(deny["ok"], false, "{r}");
    assert!(
        deny["why"]
            .as_str()
            .unwrap()
            .contains("no bed metadata plane yet"),
        "{r}"
    );
    assert_eq!(deny["launcher"], false, "the launcher ran: {r}");
    let pre = &r["preserve"];
    assert_eq!(pre["launcher"], true, "{r}");
    let env = pre["env"].as_str().unwrap();
    let rem = d.join("rem/pki");
    for want in [
        "NVSTX_PD_ENDPOINTS=127.0.0.1:2379\n".to_owned(),
        format!("NVSTX_METADATA_CERT={}/metadata.crt\n", rem.display()),
        format!("NVSTX_METADATA_KEY={}/metadata.key\n", rem.display()),
        format!("NVSTX_STORAGE_TRUST={}/storage-trust.pem\n", rem.display()),
        format!(
            "NVSTX_METADATA_TRUST={}/metadata-trust.pem\n",
            rem.display()
        ),
        format!(
            "NVSTX_STORAGE_SERVICE_CERT={}/storage-service.crt\n",
            rem.display()
        ),
        format!(
            "NVSTX_STORAGE_SERVICE_KEY={}/storage-service.key\n",
            rem.display()
        ),
    ] {
        assert!(env.contains(&want), "{want:?} not in arm.env: {env}");
    }
    assert!(
        !env.contains("CRED") && !env.contains("creds"),
        "a credential in arm.env: {env}"
    );
    // DENY: the meta-plane CA is no longer in storage's service-plane bundle; PRESERVE: it is put as its own file
    assert_eq!(pre["trust"], "SESSION-CA\n", "{r}");
    let puts: Vec<&str> = pre["puts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(
        puts.iter().any(|p| p.ends_with("pki/metadata.key")),
        "{puts:?}"
    );
    assert!(
        puts.iter().any(|p| p.ends_with("pki/metadata-trust.pem")),
        "{puts:?}"
    );
    assert!(!puts.iter().any(|p| p.contains("creds")), "{puts:?}");
    std::fs::remove_dir_all(d).unwrap();
}

/// The bed procedure's D9-1b inputs (#576): the decision is minted per session for that session's
/// `storage-service.crt`. A recording transport, and a fake `bed-admission-fixtures` that records its argv.
/// - **PRESERVE:** with `nvstx_admission_tool`, the tool's `--decision` names this session's
///   `<run_dir>/pki/storage-service.crt`, its trust domain is `dev-<16 of [a-z0-9]>` and its cluster 32 hex; arm.env
///   carries the two admission files as storage-host paths and the topology; both files are put and chmod 600.
///   Without the key no tool runs and arm.env carries none of them.
/// - **DENY:** a static `nvstx_meta.admission` block is refused (NoData, no launcher run); a failing tool makes the
///   arm NoData naming its stderr, and no launcher runs; `nvstx_admission_roles` naming a role other than storage and
///   lb is NoData, and neither the tool nor the launcher runs.
#[test]
fn the_bed_mints_the_d9_1b_decision_per_session() {
    let d = scratch("d91b");
    let r = py(&format!(
        "import os\nimport t1_bed, t1_bed_run\nd = {d:?}\n\
class T:\n    def __init__(self): self.calls = []; self.puts = []\n    def run(self, h, argv, timeout=0, env=None):\n        self.calls.append(argv); return 0, '', ''\n    def put(self, h, src, dst): self.puts.append(dst)\n    def get(self, *a): pass\n\
os.makedirs(os.path.join(d, 'pki'))\n\
for n, body in (('pki/ca.crt', 'CA\\n'), ('pki/storage-service.crt', 'C'), ('meta-ca.crt', 'M\\n'), ('meta.crt', 'm'), ('meta.key', 'k'), ('lb', 'x'), ('st', 'y')):\n    open(os.path.join(d, n), 'w').write(body)\n\
tool = os.path.join(d, 'fake-tool')\n\
open(tool, 'w').write('#!/bin/sh\\nprintf \"%s\\\\n\" \"$@\" > \"$FAKE_ARGV\"\\np=; for a in \"$@\"; do [ \"$p\" = --member-key ] && : > \"$a\" && : > \"$a.made\"; p=$a; done\\n[ -n \"$FAKE_FAIL\" ] && {{ echo \"bed-admission-fixtures: refused\" >&2; exit 1; }}\\nexit 0\\n')\n\
os.chmod(tool, 0o755)\n\
os.environ['FAKE_ARGV'] = os.path.join(d, 'argv')\n\
meta = {{'pd_endpoints': ['127.0.0.1:2379'], 'ca': os.path.join(d, 'meta-ca.crt'), 'cert': os.path.join(d, 'meta.crt'), 'key': os.path.join(d, 'meta.key')}}\n\
base = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['nvstx'], 'drives': ['/x/d1'], \
'nvstx_launcher': '/opt/nvstx-launcher.sh', 'nvstx_binary': os.path.join(d, 'lb'), 'nvstx_storage_binary': os.path.join(d, 'st'), 'nvstx_meta': meta}}\n\
out = {{}}\n\
for key, extra, fail in (('with', {{'nvstx_admission_tool': tool}}, False), ('without', {{}}, False), \
('both', {{'nvstx_admission_tool': tool, 'nvstx_admission_roles': ['storage', 'lb']}}, False), \
('static', {{'nvstx_meta': dict(meta, admission={{'result': 'x', 'signers': 'y'}})}}, False), ('fail', {{'nvstx_admission_tool': tool}}, True), \
('roles', {{'nvstx_admission_tool': tool, 'nvstx_admission_roles': ['storage', 'kms']}}, False)):\n\
\x20   if os.path.exists(os.environ['FAKE_ARGV']): os.remove(os.environ['FAKE_ARGV'])\n\
\x20   if os.path.exists(os.path.join(d, 'pki', 'member.key.made')): os.remove(os.path.join(d, 'pki', 'member.key.made'))\n\
\x20   if fail: os.environ['FAKE_FAIL'] = '1'\n\
\x20   else: os.environ.pop('FAKE_FAIL', None)\n\
\x20   t = T(); s = t1_bed.Session('rehearsal', dict(base, **extra), transport=t); r = t1_bed_run.Run(s)\n\
\x20   r.d9_1b_inputs(os.path.join(d, 'pki'))\n\
\x20   member = {{'made': os.path.exists(os.path.join(d, 'pki', 'member.key.made')), 'left': os.path.exists(os.path.join(d, 'pki', 'member.key'))}}\n\
\x20   ok, why = r.arm_start('nvstx')\n\
\x20   env = open(os.path.join(d, 'nvstx-arm.env')).read() if ok else ''\n\
\x20   argv = open(os.environ['FAKE_ARGV']).read().split() if os.path.exists(os.environ['FAKE_ARGV']) else []\n\
\x20   out[key] = {{'ok': ok, 'why': why, 'argv': argv, 'launcher': any('/opt/nvstx-launcher.sh' in a for a in t.calls), \
'env': [l for l in env.splitlines() if 'ADMISSION' in l or 'TOPOLOGY' in l], 'puts': t.puts, \
'chmod': [c for c in t.calls if c[:2] == ['chmod', '600']], 'member': member}}\n\
stale = [os.path.join(d, 'pki', n) for n in ('signers.cbor', 'storage-admission.cose', 'lb-admission.cose', 'member.key')]\n\
for p in stale: open(p, 'w').write('a previous session')\n\
r = t1_bed_run.Run(t1_bed.Session('rehearsal', dict(base, nvstx_admission_tool=tool), transport=T()))\n\
os.environ.pop('FAKE_FAIL', None)\n\
r.d9_1b_inputs(os.path.join(d, 'pki'))\n\
out['stale_left'] = [os.path.basename(p) for p in stale if os.path.exists(p)]\n\
print(json.dumps(out))"
    ));
    let w = &r["with"];
    assert_eq!(w["ok"], true, "{r}");
    let a: Vec<&str> = w["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    let arg = |f: &str| a[a.iter().position(|x| *x == f).unwrap() + 1];
    let pki = d.join("pki").display().to_string();
    assert_eq!(
        arg("--decision"),
        format!("storage:{pki}/storage-service.crt:{pki}/storage-admission.cose")
    );
    let td = arg("--trust-domain");
    assert!(
        td.len() == 20
            && td.starts_with("dev-")
            && td[4..]
                .bytes()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()),
        "{td}"
    );
    let cl = arg("--cluster-id");
    assert!(
        cl.len() == 32 && cl.bytes().all(|c| c.is_ascii_hexdigit()),
        "{cl}"
    );
    let rem = d.join("rem/pki").display().to_string();
    assert_eq!(
        w["env"],
        json!([
            format!("NVSTX_STORAGE_ADMISSION_RESULT={rem}/storage-admission.cose"),
            format!("NVSTX_STORAGE_ADMISSION_SIGNERS={rem}/signers.cbor"),
            "NVSTX_STORAGE_TOPOLOGY=bed,bed,storage-0"
        ])
    );
    let puts = w["puts"].to_string();
    assert!(
        puts.contains("pki/storage-admission.cose") && puts.contains("pki/signers.cbor"),
        "{puts}"
    );
    let chmod = w["chmod"].to_string();
    assert!(
        chmod.contains("pki/storage-admission.cose") && chmod.contains("pki/signers.cbor"),
        "{chmod}"
    );
    // both roles: a decision per role for this session's own leaves, one signers file put once
    let both = &r["both"];
    assert_eq!(both["ok"], true, "{r}");
    let decisions: Vec<&str> = both["argv"]
        .as_array()
        .unwrap()
        .windows(2)
        .filter(|w| w[0] == "--decision")
        .map(|w| w[1].as_str().unwrap())
        .collect();
    assert_eq!(
        decisions,
        [
            format!("storage:{pki}/storage-service.crt:{pki}/storage-admission.cose"),
            format!("lb:{pki}/lb-service.crt:{pki}/lb-admission.cose")
        ]
    );
    assert_eq!(
        both["env"],
        json!([
            format!("NVSTX_STORAGE_ADMISSION_RESULT={rem}/storage-admission.cose"),
            format!("NVSTX_STORAGE_ADMISSION_SIGNERS={rem}/signers.cbor"),
            "NVSTX_STORAGE_TOPOLOGY=bed,bed,storage-0",
            format!("NVSTX_LB_ADMISSION_RESULT={rem}/lb-admission.cose"),
            format!("NVSTX_LB_ADMISSION_SIGNERS={rem}/signers.cbor")
        ])
    );
    let signers_puts = both["puts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p.as_str().unwrap().ends_with("pki/signers.cbor"))
        .count();
    assert_eq!(signers_puts, 1, "the shared signers file is put once: {r}");
    // a reused run_dir: the previous session's tool outputs and member key are cleared before minting (the tool never
    // overwrites, so a stale file would otherwise refuse the new session)
    assert_eq!(r["stale_left"], json!([]), "{r}");
    // the fixture member's signing key exists only for the tool's run (nv-stx3's #575 review (f)): the tool made it,
    // and it is gone straight after, on success and on failure
    for case in ["with", "fail"] {
        assert_eq!(
            r[case]["member"],
            json!({"made": true, "left": false}),
            "{case}: {r}"
        );
    }
    let wo = &r["without"];
    assert_eq!(wo["ok"], true, "{r}");
    assert_eq!(wo["argv"], json!([]), "no tool without the key: {r}");
    assert_eq!(wo["env"], json!([]), "{r}");
    for (case, want) in [
        ("static", "nvstx_meta.admission is refused"),
        (
            "fail",
            "the admission tool exited 1: bed-admission-fixtures: refused",
        ),
    ] {
        let c = &r[case];
        assert_eq!(c["ok"], false, "{case}: {r}");
        assert!(c["why"].as_str().unwrap().contains(want), "{case}: {r}");
        assert_eq!(c["launcher"], false, "{case}: the launcher ran: {r}");
    }
    // DENY: roles other than a non-empty subset of storage and lb make the arm NoData before the tool runs
    let roles = &r["roles"];
    assert_eq!(roles["ok"], false, "{r}");
    assert!(
        roles["why"].as_str().unwrap().contains(
            "D9-1b inputs: nvstx_admission_roles ['storage', 'kms'] is not a non-empty list of storage and lb"
        ),
        "{r}"
    );
    assert_eq!(roles["argv"], json!([]), "the tool ran for bad roles: {r}");
    assert_eq!(roles["launcher"], false, "bad roles: the launcher ran: {r}");
    std::fs::remove_dir_all(d).unwrap();
}

/// B3, the in-session object check, and B4, the MinIO performance gate (operator directive, 3 November 2026 22:3x: no
/// MinIO performance test before the object row is green). A recording transport answers objcheck's verdict lines; no
/// host is touched.
/// - **PRESERVE:** with precheck's object row green and both verdicts green, the arm's first tier runs exactly
///   start, health, put, stop, start, health, get, empty, stop, then start and health again before the first timed
///   configuration, whose s3-load runs; Tier 4 and the warp oracle run too. The object check's credential is put and
///   chmod 600, and removed with its state after the get.
/// - **DENY:** with the object row red, the object check still runs (functional), but every MinIO configuration, Tier 4
///   and warp are recorded `withheld` with the operator's note, and no s3-load or warp runs; a red put (no get runs)
///   or a red get makes the arm's configurations NoData, naming the check, and nothing timed runs.
/// - `run_session` sets the gate's first input from the precheck row: true only for a green `nvstx-local-object`.
#[test]
fn the_object_check_runs_before_the_timed_tiers_and_gates_minio() {
    let d = scratch("objcheck");
    let r = py(&format!(
        "import os\nimport t1_bed, t1_bed_run\nd = {d:?}\n\
V = {{}}\n\
class T:\n\
\x20   def __init__(self): self.ops = []; self.pid = 4242\n\
\x20   def run(self, h, argv, timeout=0, env=None):\n\
\x20       a = [str(x) for x in argv]; j = ' '.join(a)\n\
\x20       if 'objcheck.py' in j:\n\
\x20           ph = a[[i for i, x in enumerate(a) if x.endswith('objcheck.py')][0] + 1]\n\
\x20           self.ops.append('objcheck ' + ph)\n\
\x20           return (0 if V[ph] == 'green' else 1), json.dumps({{'verdict': V[ph], 'reason': None if V[ph] == 'green' else 'stub ' + ph}}), ''\n\
\x20       if 'minio-baseline.sh' in j:\n\
\x20           sub = a[[i for i, x in enumerate(a) if x.endswith('minio-baseline.sh')][0] + 1]\n\
\x20           self.ops.append('minio ' + sub)\n\
\x20           if sub == 'start' and not V['same_pid']: self.pid += 1\n\
\x20           if sub == 'stop' and V['stop_fails']: return 1, '', 'minio-baseline: stop failed'\n\
\x20           return 0, '', ''\n\
\x20       if 'minio-info' in j: return 0, json.dumps({{'parity_accepted': 0}}), ''\n\
\x20       if a[:1] == ['cat'] and a[1].endswith('minio.pid'): return 0, f'{{self.pid}}\\n', ''\n\
\x20       if 's3-load' in j: self.ops.append('s3load'); return 0, '', ''\n\
\x20       if 'warp_glue.py' in j: self.ops.append('warp'); return 0, '', ''\n\
\x20       oc = [os.path.basename(x) for x in a if x.startswith(os.path.join(d, 'rem', 'objcheck'))]\n\
\x20       if a[:2] == ['chmod', '600'] and oc: self.ops.append('chmod creds')\n\
\x20       if a[:1] == ['rm'] and oc: self.ops.append('rm ' + ' '.join(oc))\n\
\x20       return 0, '', ''\n\
\x20   def put(self, h, src, dst): self.ops.append('put ' + os.path.basename(dst))\n\
\x20   def get(self, *a): pass\n\
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['minio'], 'drives': ['/x/d1', '/x/d2'], 'cap_min': 600}}\n\
def session(row_ok, put, get, same_pid=False, stop_fails=False):\n\
\x20   V.update(put=put, get=get, same_pid=same_pid, stop_fails=stop_fails)\n\
\x20   t = T(); s = t1_bed.Session('rehearsal', cfg, transport=t); r = t1_bed_run.Run(s)\n\
\x20   r.bg, r.cuts, r.iface, r.skew, r.ram = [], ['profile'], {{'l': 'lo'}}, 0.0, 1 << 30\n\
\x20   r.object_row_ok = row_ok\n\
\x20   r.tier(1, [('put', 64 << 20, 32)], 1)\n\
\x20   r.tier4()\n\
\x20   r.closing()\n\
\x20   return {{'ops': t.ops, 'ledger': [[e['step'], e['decision'], e.get('note')] for e in s.ledger], \
'check': s.session.get('object_check'), 'configs': len(s.session['configs']), 'pf': s.product_failure}}\n\
out = {{'both': session(True, 'green', 'green'), 'row_red': session(False, 'green', 'green'), \
'put_red': session(True, 'red', 'green'), 'get_red': session(True, 'green', 'red'), \
'same_pid': session(True, 'green', 'green', same_pid=True), 'stop_fails': session(True, 'green', 'green', stop_fails=True)}}\n\
cap = {{}}\n\
def pf(self):\n\
\x20   cap[self.s.cfg['tag']] = self.object_row_ok; return False\n\
t1_bed_run.Run.preflight = pf\n\
for tag, rows in (('green', [('nvstx-local-object', True, 'x')]), ('red', [('nvstx-local-object', False, 'x')]), ('absent', [])):\n\
\x20   t1_bed_run.precheck = lambda mode, c, rows=rows: rows\n\
\x20   t1_bed_run.run_session(t1_bed.Session('rehearsal', dict(cfg, tag=tag), transport=T()))\n\
out['row_input'] = cap\n\
print(json.dumps(out))"
    ));
    let timed = |c: &Value| -> Vec<String> {
        c["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap().to_owned())
            .filter(|o| {
                [
                    "minio start",
                    "minio stop",
                    "minio health",
                    "minio empty",
                    "objcheck put",
                    "objcheck get",
                    "s3load",
                    "warp",
                ]
                .contains(&o.as_str())
            })
            .collect()
    };
    let both = timed(&r["both"]);
    let first_load = both
        .iter()
        .position(|o| o == "s3load")
        .expect("a timed run");
    assert_eq!(
        both[..=first_load],
        [
            "minio start",
            "minio health",
            "objcheck put",
            "minio stop",
            "minio start",
            "minio health",
            "objcheck get",
            "minio empty",
            "minio stop",
            "minio start",
            "minio health",
            "s3load"
        ],
        "{r}"
    );
    assert!(both.contains(&"warp".to_owned()), "warp ran: {r}");
    assert_eq!(r["both"]["configs"], 1, "{r}");
    assert_eq!(r["both"]["check"]["minio"]["verdict"], "green", "{r}");
    let ops: Vec<&str> = r["both"]["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap())
        .collect();
    let at = |o: &str| ops.iter().position(|x| *x == o).unwrap_or(usize::MAX);
    assert!(
        at("put objcheck-minio.creds") < at("chmod creds")
            && at("chmod creds") < at("objcheck put"),
        "{ops:?}"
    );
    // the check's own removal names its state directory (minio-<tag>) and the credential file, after its last objcheck
    // call, on the green path and on both red paths; closing removes both credential files and the state root again
    let check_rm_after = |c: &Value, after: &str| -> bool {
        let ops: Vec<&str> = c["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap())
            .collect();
        let from = ops.iter().position(|x| *x == after).unwrap_or(usize::MAX);
        ops.iter().enumerate().any(|(i, x)| {
            i > from && x.starts_with("rm minio-") && x.ends_with(" objcheck-minio.creds")
        })
    };
    assert!(check_rm_after(&r["both"], "objcheck get"), "{ops:?}");
    assert!(check_rm_after(&r["put_red"], "objcheck put"), "{r}");
    assert!(check_rm_after(&r["get_red"], "objcheck get"), "{r}");
    for case in ["both", "row_red", "put_red", "get_red"] {
        let c = r[case]["ops"].to_string();
        assert!(
            c.contains("\"rm objcheck-minio.creds objcheck-nvstx.creds\"")
                && c.contains("\"rm objcheck\""),
            "{case}: closing's removal: {c}"
        );
    }
    // DENY: the object row red withholds every MinIO timed run, with the operator's note; the check itself still runs
    let rr = &r["row_red"];
    let t = timed(rr);
    assert!(
        t.contains(&"objcheck put".to_owned()) && t.contains(&"objcheck get".to_owned()),
        "{r}"
    );
    assert!(
        !t.contains(&"s3load".to_owned()) && !t.contains(&"warp".to_owned()),
        "a timed MinIO run: {r}"
    );
    assert_eq!(rr["configs"], 0, "{r}");
    let withheld: Vec<&str> = rr["ledger"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e[1] == "withheld")
        .map(|e| e[0].as_str().unwrap())
        .collect();
    assert_eq!(
        withheld,
        [
            "tier 1 minio",
            "config minio-t1-put-64m-c32.jsonl",
            "tier 4 minio",
            "oracle warp minio"
        ],
        "{r}"
    );
    assert!(
        rr["ledger"].to_string().contains(
            "operator 3 Nov 22:3x: no MinIO performance test before the object row is green: precheck's \
             nvstx-local-object row is not green"
        ),
        "{r}"
    );
    // DENY: a red put (and no get) or a red get makes the arm NoData, naming the check; nothing timed runs
    for (case, want, get_ran) in [
        (
            "put_red",
            "this session's object check is not green: put: stub put",
            false,
        ),
        (
            "get_red",
            "this session's object check is not green: get: stub get",
            true,
        ),
    ] {
        let c = &r[case];
        let t = timed(c);
        assert_eq!(
            t.contains(&"objcheck get".to_owned()),
            get_ran,
            "{case}: {r}"
        );
        assert!(
            !t.contains(&"s3load".to_owned()) && !t.contains(&"warp".to_owned()),
            "{case}: {r}"
        );
        assert_eq!(c["check"]["minio"]["verdict"], "red", "{case}: {r}");
        let nodata = c["ledger"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e[1] == "NoData" && e[2].as_str().is_some_and(|n| n.contains(want)))
            .count();
        assert!(nodata >= 2, "{case}: the tier and its configuration: {r}");
        assert_eq!(
            c["pf"], false,
            "a MinIO red is the comparator's, not a product failure: {r}"
        );
    }
    // "served back by a new process" (nv-stx3's review of #581, MED-2): the green check recorded a new PID; a start that
    // keeps the old PID (MinIO's "already running", exit 0) or a stop that fails is NO DATA, no get runs, nothing timed
    let pids = &r["both"]["check"]["minio"]["pids"];
    assert_ne!(pids["before"]["minio"], pids["after"]["minio"], "{r}");
    for (case, want) in [
        (
            "same_pid",
            "the arm did not restart: PIDs {'minio': '4242'} before, {'minio': '4242'} after",
        ),
        ("stop_fails", "the arm did not stop for the restart"),
    ] {
        let c = &r[case];
        assert_eq!(c["check"]["minio"]["verdict"], "nodata", "{case}: {r}");
        assert!(
            c["check"]["minio"]["reason"]
                .as_str()
                .unwrap()
                .contains(want),
            "{case}: {r}"
        );
        let t = timed(c);
        assert!(
            !t.contains(&"objcheck get".to_owned()) && !t.contains(&"s3load".to_owned()),
            "{case}: {r}"
        );
    }
    assert_eq!(
        r["row_input"],
        json!({"green": true, "red": false, "absent": false}),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// B3's nv-stx arm: its S3 credential is the seeded `nvstx_s3_creds` (D-3), copied to the storage host only when it
/// is a 0600 file, because the host copy is always chmod 600 and objcheck's own check there would then pass whatever
/// the workstation file was. A recording transport; no host touched.
/// - **DENY:** no `nvstx_s3_creds`, or a 0644 one: NO DATA naming the seeded credential; no file is put and objcheck
///   never runs.
/// - **PRESERVE:** a 0600 one is put as `objcheck-nvstx.creds` and chmod 600 before objcheck's `put`, which names the
///   arm and both PIDs from the launcher (`storage=<pid>,lb=<pid>`); a red put is a product failure (nv-stx did not
///   store the object), and the credential is removed with the check's state.
#[test]
fn the_nvstx_object_check_needs_a_private_seeded_credential() {
    let d = scratch("nvstx-oc");
    let r = py(&format!(
        "import os\nimport t1_bed, t1_bed_run\nd = {d:?}\n\
class T:\n\
\x20   def __init__(self): self.ops = []\n\
\x20   def run(self, h, argv, timeout=0, env=None):\n\
\x20       a = [str(x) for x in argv]; j = ' '.join(a)\n\
\x20       if 'objcheck.py' in j and 'get' in a:\n\
\x20           self.ops.append('objcheck get'); return 0, json.dumps({{'verdict': 'green', 'reason': None}}), ''\n\
\x20       if 'objcheck.py' in j:\n\
\x20           self.ops.append('objcheck ' + ' '.join(a[a.index('--arm'):a.index('--arm') + 2] + a[a.index('--pid'):a.index('--pid') + 2]))\n\
\x20           v = 'green' if CASE == 'onerole' else 'red'\n\
\x20           return (0 if v == 'green' else 1), json.dumps({{'verdict': v, 'reason': None if v == 'green' else 'stub put'}}), ''\n\
\x20       if a[0] == '/opt/nvstx-launcher.sh' and a[1] == 'pid':\n\
\x20           p = PIDS[a[a.index('--role') + 1]]\n\
\x20           return 0, (p.pop(0) if isinstance(p, list) else p), ''\n\
\x20       oc = [os.path.basename(x) for x in a if x.startswith(os.path.join(d, 'rem', 'objcheck'))]\n\
\x20       if a[:2] == ['chmod', '600'] and oc: self.ops.append('chmod creds')\n\
\x20       if a[:1] == ['rm'] and oc: self.ops.append('rm ' + ' '.join(oc))\n\
\x20       return 0, '', ''\n\
\x20   def put(self, h, src, dst):\n\
\x20       if CASE == 'putfails': raise OSError('scp: lost connection')\n\
\x20       self.ops.append('put ' + os.path.basename(dst))\n\
\x20   def get(self, *a): pass\n\
creds = {{}}\n\
for mode in (0o600, 0o644):\n\
\x20   p = os.path.join(d, f'c{{mode:o}}.creds')\n\
\x20   fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, b'access_key_id=NXA\\nsecret_access_key=s\\n'); os.close(fd)\n\
\x20   os.chmod(p, mode); creds[mode] = p\n\
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['nvstx'], 'drives': ['/x/d1'], \
'nvstx_launcher': '/opt/nvstx-launcher.sh'}}\n\
out = {{}}\n\
for case, extra in (('absent', {{}}), ('loose', {{'nvstx_s3_creds': creds[0o644]}}), ('private', {{'nvstx_s3_creds': creds[0o600]}}), ('nopid', {{'nvstx_s3_creds': creds[0o600]}}), \
('putfails', {{'nvstx_s3_creds': creds[0o600]}}), ('onerole', {{'nvstx_s3_creds': creds[0o600]}})):\n\
\x20   CASE = case\n\
\x20   PIDS = {{'storage': '111\\n', 'lb': '' if case == 'nopid' else '222\\n'}}\n\
\x20   if case == 'onerole': PIDS = {{'storage': ['111\\n', '333\\n'], 'lb': ['222\\n', '222\\n']}}  # only storage restarted\n\
\x20   t = T(); s = t1_bed.Session('rehearsal', dict(cfg, **extra), transport=t); r = t1_bed_run.Run(s)\n\
\x20   r.arm_start = lambda arm: (True, None); r.arm_health = lambda arm: True  # the restart itself reports success\n\
\x20   ok, why = r.object_check('nvstx')\n\
\x20   step = [e for e in s.ledger if e['step'] == 'object check nvstx'][0]\n\
\x20   out[case] = {{'ok': ok, 'why': why, 'ops': t.ops, 'pf': s.product_failure, 'verdict': s.session['object_check']['nvstx']['verdict'], \
'step_closed': 'end_s' in step, 'step_verdict': step.get('verdict')}}\n\
print(json.dumps(out))"
    ));
    // DENY also: the launcher names no lb PID (nv-stx3's review of #581, LOW 6): NO DATA before anything is copied
    for (case, want) in [
        (
            "absent",
            "no seeded nv-stx S3 credential (nvstx_s3_creds, a 0600 file; D-3)",
        ),
        (
            "loose",
            "no seeded nv-stx S3 credential (nvstx_s3_creds, a 0600 file; D-3)",
        ),
        ("nopid", "the nvstx arm's PIDs are not known"),
        // nv-stx3's review of #581: a copy that raises is NO DATA with a verdict, never an exception out of the session
        (
            "putfails",
            "the check's credential could not be copied (OSError)",
        ),
        // every role must restart: storage's new PID alone, the lb's unchanged, is NO DATA and no get runs
        ("onerole", "the arm did not restart: PIDs"),
    ] {
        let c = &r[case];
        assert_eq!(c["ok"], false, "{case}: {r}");
        assert_eq!(c["verdict"], "nodata", "{case}: {r}");
        assert!(c["why"].as_str().unwrap().contains(want), "{case}: {r}");
        let ops = c["ops"].to_string();
        if case == "onerole" {
            assert!(
                ops.contains("objcheck --arm nvstx"),
                "{case}: the put ran: {r}"
            );
        } else {
            assert!(
                !ops.contains("put objcheck-nvstx.creds") && !ops.contains("objcheck --arm"),
                "{case}: a credential was put or objcheck ran: {r}"
            );
        }
        if case == "putfails" {
            assert!(
                ops.contains(" objcheck-nvstx.creds\""),
                "{case}: finish() cleaned up: {r}"
            );
        }
        // every NO DATA case closes its ledger step with the verdict (a raising copy included), and none runs a get
        assert_eq!(
            c["step_closed"], true,
            "{case}: the object-check step was left open: {r}"
        );
        assert_eq!(c["step_verdict"], "nodata", "{case}: {r}");
        assert!(!ops.contains("objcheck get"), "{case}: a get ran: {r}");
        assert_eq!(c["pf"], false, "{case}: {r}");
    }
    let p = &r["private"];
    let ops: Vec<&str> = p["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap())
        .collect();
    let at = |o: &str| ops.iter().position(|x| *x == o).unwrap_or(usize::MAX);
    let put = "objcheck --arm nvstx --pid storage=111,lb=222";
    assert!(
        at("put objcheck-nvstx.creds") < at("chmod creds") && at("chmod creds") < at(put),
        "{ops:?}"
    );
    assert!(
        ops.iter()
            .skip(at(put))
            .any(|x| x.starts_with("rm nvstx-") && x.ends_with(" objcheck-nvstx.creds")),
        "{ops:?}"
    );
    assert_eq!(p["verdict"], "red", "{r}");
    assert_eq!(
        p["pf"], true,
        "a red nv-stx object check is a product failure: {r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// The bed session's S3 endpoint name (nv-stx8, 4 November 2026: the lb serves exactly its leaf's DNS SANs, refuses a
/// leaf without one or with a wildcard, and answers a client without that SNI with access_denied). A rehearsal
/// preflight with a recording transport; openssl and Python's `ssl` are the independent readers.
/// - **PRESERVE:** `server.crt`'s SAN is `DNS:<name>, IP Address:<addr>` (the default `t1-s3.nvstx.internal` and a
///   configured one); a strict TLS client trusting only the session CA completes a handshake for that name; `s3-load`
///   connects to the address and sends the name (`--connect <addr>:<port> --host <name>`), and so does objcheck
///   (`--endpoint`, `--name`); precheck's `s3-name` row is green; the session records the name.
/// - **DENY:** the same client refuses another name (hostname mismatch); a wildcard, an underscore, uppercase, a
///   single label, an IP literal, a 64-byte label, a leading hyphen, a trailing dot and a 254-byte name each fail
///   preflight before any certificate is issued (no `ca.crt`, no `server.crt`) and turn the `s3-name` row red, naming
///   the rule; the nv-stx warp oracle is NoData (warp cannot send the name), never a run that reads as measured.
/// - **warp and the client's resolver (XO option (a)):** `getent hosts <name>` on the client must print the storage
///   address and nothing else. PRESERVE: then warp runs by name, and a parsed report closes the step rc 0 with both
///   figures; in bed mode the storage address passes preflight's name gate. DENY: another address, a stale extra line,
///   no answer and an unreachable client each make the rehearsal's nv-stx warp step NoData naming why (no warp run, no
///   foreign address recorded; an unreachable client's `resolves` is unknown, null); another address, a stale line
///   and no answer stop a bed preflight at rc 3 before any certificate; a warp run that prints no figure closes rc 3
///   naming it; a storage address that is not IPv4 is refused at preflight.
#[test]
fn the_bed_certificate_names_the_s3_endpoint_and_clients_send_it() {
    for t in ["openssl", "python3"] {
        let ok = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {t}"))
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(ok, "NO DATA: {t} is not installed in this test environment");
    }
    let d = scratch("s3name");
    let r = py(&format!(
        r##"
import os, socket, ssl, subprocess, threading
import t1_bed, t1_bed_run
D = {d:?}
WARPOUT = False  # True only in the 'figures' case: the stub prints warp's report
class T:
    def __init__(self): self.calls = []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]; self.calls.append(a)
        if a[:2] == ['sh', '-c'] and 'MemTotal' in a[2]: return 0, 'MemTotal: 1048576 kB', ''
        if a[:1] == ['cat'] and a[1].endswith('minio.pid'): return 0, '4242\n', ''
        if a[:2] == ['getent', 'hosts']:  # the client's view of the name: GETENT is this case's answer(s), or none
            if GETENT == 'RC255':  # the client was not reached (ssh)
                return 255, '', ''
            addrs = [GETENT] if isinstance(GETENT, str) else (GETENT or [])
            return (0, ''.join(f'{{x}}       {{a[2]}}\n' for x in addrs), '') if addrs else (2, '', '')
        if any(x.endswith('warp_glue.py') for x in a): self.warp.append(a)
        if WARPOUT and a[:1] == ['cat'] and '/warp-nvstx-' in a[1]:  # warp 1.3.1's report for this op (the M6 positive)
            op = 'PUT' if a[1].endswith('-put.stdout') else 'GET'
            return 0, f'Report: {{op}}. Concurrency: 32\n * Average: 931.58 MiB/s, 14.56 obj/s\n', ''
        return 0, '', ''
    warp = []
    puts = None
    def put(self, h, src, dst):
        if self.puts is not None: self.puts.append([h, os.path.basename(src)])
    def get(self, *a): pass
def cfg(case, **kw):
    rd = os.path.join(D, case)
    os.makedirs(rd)
    return dict({{'hosts': {{'storage': {{'alias': 'l', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'l'}}}},
                 'outbox': os.path.join(rd, 'ob'), 'run_dir': rd, 'remote_dir': os.path.join(rd, 'rem'), 'bindir': rd,
                 'profile': 'rehearsal', 'arms': ['minio', 'nvstx'], 'drives': ['/x/d1']}}, **kw)
def handshake(pki, name, leaf='server'):
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.load_cert_chain(os.path.join(pki, leaf + '.crt'), os.path.join(pki, leaf + '.key'))
    ls = socket.socket(); ls.bind(('127.0.0.1', 0)); ls.listen(1)
    def serve():
        c, _ = ls.accept()
        try:
            srv.wrap_socket(c, server_side=True).close()
        except (ssl.SSLError, OSError):
            c.close()
    th = threading.Thread(target=serve); th.start()
    cli = ssl.create_default_context(cafile=os.path.join(pki, 'ca.crt'))
    try:
        with socket.create_connection(ls.getsockname()) as raw, cli.wrap_socket(raw, server_hostname=name):
            res = 'ok'
    except ssl.SSLCertVerificationError as e:
        res = f'refused {{e.verify_code}}'
    th.join(); ls.close()
    return res
out = {{}}
for case, kw, GETENT in (('default', {{}}, None), ('custom', {{'s3_name': 'objects.t1.internal'}}, '192.0.2.10'),
                         ('other', {{}}, '198.51.100.7'), ('stale', {{}}, ['192.0.2.10', '198.51.100.7']),
                         ('noask', {{}}, 'RC255'), ('figures', {{}}, '192.0.2.10')):
    WARPOUT = case == 'figures'
    c = cfg(case, **kw)
    t = T(); t.warp = []; s = t1_bed.Session('rehearsal', c, transport=t); r = t1_bed_run.Run(s)
    ok = r.preflight()
    pki = os.path.join(c['run_dir'], 'pki')
    san = subprocess.run(['openssl', 'x509', '-in', os.path.join(pki, 'server.crt'), '-noout', '-ext', 'subjectAltName'],
                         capture_output=True, text=True).stdout
    r.s3load('f.jsonl', 'put', 1 << 20, 1, 1)
    load = next(a for a in t.calls if a and a[0].endswith('s3-load'))
    seen = []
    r.objcheck = lambda argv: (seen.append(argv), ('red', {{'verdict': 'red', 'reason': 'stub'}}))[1]
    r.s.session['minio'] = {{'parity': 0}}
    r.object_check('minio')
    oc = seen[0] if seen else []
    r.missing = {{}}
    r.object_ok = {{'nvstx': (True, 'green')}}
    r.arm_start = lambda arm: (True, None); r.arm_health = lambda arm: True  # the arm itself is not under test
    rows = r.oracle()
    warp = [[e['step'], e['decision'], e.get('note')] for e in s.ledger if e['step'] == 'oracle warp nvstx']
    warp_hosts = [w[w.index('--host') + 1] for w in t.warp]
    name = r.s3_name
    out[case] = {{'ok': ok, 'san': san.split('\n', 1)[1].strip() if '\n' in san else san,
                  'hs_ok': handshake(pki, name), 'hs_other': handshake(pki, 'other.t1.internal'),
                  'host': load[load.index('--host') + 1], 'connect': load[load.index('--connect') + 1],
                  'oc_name': oc[oc.index('--name') + 1] if '--name' in oc else None,
                  'oc_endpoint': oc[oc.index('--endpoint') + 1] if '--endpoint' in oc else None,
                  'recorded': s.session.get('s3_name'), 'warp': warp, 'warp_hosts': warp_hosts,
                  'resolution': s.session.get('s3_name_resolution'),
                  # session.json's whole content (what the outbox carries), not only the record
                  'session_leak': '198.51.100.7' in json.dumps(s.session, default=str),
                  'warp_rc': [[e.get('rc'), e.get('note')] for e in s.ledger if e['step'] == 'oracle warp nvstx'],
                  'warp_rows': [[w['mix'], round(w['warp_gb_per_s'], 3)] for w in rows if w['arm'] == 'nvstx'],
                  'row': [x for x in t1_bed.precheck('rehearsal', c) if x[0] == 's3-name'][0][1]}}
WARPOUT = False
# bed mode (the plan check's HIGH-2): a client that cannot resolve the name to the storage host stops preflight at rc 3
# before any certificate or credential; the storage address passes this gate (the certificate is then issued)
stub = os.path.join(D, 'ssm_refuses.py')  # never the real SSM: a stub that refuses, so a bed preflight past the name
with open(stub, 'w') as f:                # gate stops at the credential step (cert issued, then rc 3 on SSM)
    f.write('raise SystemExit(1)\n')
for case, GETENT in (('bed_ok', '192.0.2.10'), ('bed_other', '198.51.100.7'), ('bed_none', None),
                     ('bed_stale', ['192.0.2.10', '198.51.100.7'])):
    c = cfg(case, ssm_tool=stub, minio_creds_ssm_name='t1-test-not-used')
    s = t1_bed.Session('bed', c, transport=T()); r = t1_bed_run.Run(s)
    ok = r.preflight()
    pre = [e for e in s.ledger if e['step'] == 'preflight'][0]
    out[case] = {{'ok': ok, 'rc': pre.get('rc'), 'note': pre.get('note'),
                  'cert': os.path.exists(os.path.join(c['run_dir'], 'pki', 'server.crt')),
                  'resolution': s.session.get('s3_name_resolution')}}
# a storage address that is not IPv4 (nv-stx3's #610 review): refused at preflight, before any certificate
c = cfg('v6addr')
c['hosts'] = {{'storage': {{'alias': 'l', 'addr': '2001:db8::10'}}, 'client': {{'alias': 'l'}}}}
s = t1_bed.Session('rehearsal', c, transport=T()); r = t1_bed_run.Run(s)
ok = r.preflight()
pre = [e for e in s.ledger if e['step'] == 'preflight'][0]
out['v6addr'] = {{'ok': ok, 'rc': pre.get('rc'), 'note': pre.get('note'),
                  'cert': os.path.exists(os.path.join(c['run_dir'], 'pki', 'server.crt'))}}
# the client's loopback sink (stage C, the step-3a falsification; /check-your-work HIGH): a two-host bed preflight
# (SSM stubbed to accept) puts a sink leaf on the client only; stage C starts the sink with it and s3-load verifies
# 127.0.0.1 against it; server.crt (the S3 endpoint and the storage address) would be refused for 127.0.0.1
ok_stub = os.path.join(D, 'ssm_accepts.py')
with open(ok_stub, 'w') as f:
    f.write('raise SystemExit(0)\n')
GETENT = '192.0.2.10'
c = cfg('sink', ssm_tool=ok_stub, minio_creds_ssm_name='t1-test-not-used')
c['hosts'] = {{'storage': {{'alias': 's', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'c'}}}}
t = T(); t.puts = []; s = t1_bed.Session('bed', c, transport=t); r = t1_bed_run.Run(s)
ok = r.preflight()
pki = os.path.join(c['run_dir'], 'pki')
t.calls = []
r.stage_c()
start = [a[2] for a in t.calls if a[:2] == ['sh', '-c'] and 's3-sink' in a[2]]
load = [a for a in t.calls if a and a[0].endswith('s3-load')]
out['sink'] = {{'ok': ok, 'puts': sorted({{tuple(p) for p in t.puts if p[1].split('.')[0] in ('sink', 'server')}}),
                'start': start[0] if start else None,
                'host': load[0][load[0].index('--host') + 1] if load else None,
                'connect': load[0][load[0].index('--connect') + 1] if load else None,
                'san': subprocess.run(['openssl', 'x509', '-in', os.path.join(pki, 'sink.crt'), '-noout', '-ext',
                                       'subjectAltName'], capture_output=True, text=True).stdout.split('\n')[1].strip(),
                'hs_sink': handshake(pki, '127.0.0.1', 'sink'), 'hs_server': handshake(pki, '127.0.0.1')}}
GETENT = None
bad = {{}}
for i, (n, rule) in enumerate((('*.t1.internal', 'wildcard'), ('t1_s3.internal', "label 't1_s3'"),
                               ('T1.internal', "label 'T1'"), ('localhost', 'two labels'), ('10.0.0.1', 'all-digit'),
                               ('a' * 64 + '.internal', "label '" + 'a' * 64), ('-t1.internal', "label '-t1'"),
                               ('t1-.internal', "label 't1-'"), ('t1.internal.', "label ''"),
                               ('t1-s3.internal\n', "label 'internal\\n'"), (('a' * 62 + '.') * 4 + 'internal', '253'))):
    c = cfg(f'bad{{i}}', s3_name=n)
    s = t1_bed.Session('rehearsal', c, transport=T()); r = t1_bed_run.Run(s)
    ok = r.preflight()
    pki = os.path.join(c['run_dir'], 'pki')
    row = [x for x in t1_bed.precheck('rehearsal', c) if x[0] == 's3-name'][0]
    bad[f'{{i}}:{{n[:16]}}'] = {{'ok': ok, 'certs': [f for f in ('ca.crt', 'server.crt') if os.path.exists(os.path.join(pki, f))],
                    'note': s.ledger[-1].get('note'), 'row': row[1], 'what': row[2], 'rule': rule}}
out['bad'] = bad
print(json.dumps(out))
"##
    ));
    for (case, name) in [
        ("default", "t1-s3.nvstx.internal"),
        ("custom", "objects.t1.internal"),
        ("other", "t1-s3.nvstx.internal"),
    ] {
        // a name this rule accepts is one the lb's own parser (rustls, webpki's reference-name rules) accepts too
        assert!(
            rustls::pki_types::DnsName::try_from(name.to_owned()).is_ok(),
            "{name}: rustls refuses a name the rule accepts"
        );
        let c = &r[case];
        assert_eq!(c["ok"], true, "{case}: {r}");
        assert_eq!(
            c["san"],
            format!("DNS:{name}, IP Address:192.0.2.10"),
            "{case}: {r}"
        );
        assert_eq!(c["hs_ok"], "ok", "{case}: {r}");
        assert_eq!(
            c["hs_other"], "refused 62",
            "{case}: hostname mismatch: {r}"
        );
        assert_eq!(c["host"], name, "{case}: s3-load's SNI and Host: {r}");
        assert_eq!(c["connect"], "192.0.2.10:19000", "{case}: {r}");
        assert_eq!(c["oc_name"], name, "{case}: objcheck's SNI and Host: {r}");
        assert_eq!(c["oc_endpoint"], "192.0.2.10:19000", "{case}: {r}");
        assert_eq!(c["recorded"], name, "{case}: {r}");
        assert_eq!(c["row"], true, "{case}: {r}");
    }
    // warp on the nv-stx arm (XO decision of 4 November 2026): it runs, by name, only when the client resolves the
    // name to the storage host; otherwise NoData naming why, with no warp run. The mapping is recorded, never an
    // address other than the bed's own
    let custom = &r["custom"];
    assert_eq!(
        custom["resolution"],
        json!({"name": "objects.t1.internal", "resolves": true, "maps_to_storage": true, "ok": true}),
        "{r}"
    );
    assert_eq!(
        custom["warp_hosts"],
        json!(["objects.t1.internal:19000", "objects.t1.internal:19000"]),
        "warp's PUT and GET send the name: {r}"
    );
    // a warp run that prints no figure closes rc 3 naming it (plan check M6), never a quiet rc 0; the same run with
    // warp's report parsed closes rc 0 with both figures (the paired positive)
    assert_eq!(
        custom["warp_rc"],
        json!([[3, "no warp PUT/GET figure parsed"]]),
        "{r}"
    );
    assert_eq!(custom["warp_rows"], json!([]), "{r}");
    let fig = &r["figures"];
    assert_eq!(fig["warp_rc"], json!([[0, null]]), "{r}");
    assert_eq!(
        fig["warp_rows"],
        json!([["put", 0.977], ["get", 0.977]]),
        "{r}"
    );
    for (case, why, resolves) in [
        (
            "default",
            "t1-s3.nvstx.internal does not resolve on the client (the bed's /etc/hosts line is missing)",
            json!(false),
        ),
        (
            "other",
            "the client resolves t1-s3.nvstx.internal to another address, not (only) the storage host",
            json!(true),
        ),
        (
            "stale",
            "the client resolves t1-s3.nvstx.internal to another address, not (only) the storage host",
            json!(true),
        ),
        (
            "noask",
            "could not ask the client how it resolves t1-s3.nvstx.internal (rc 255)",
            Value::Null, // never asked: unknown, not "does not resolve" (nv-stx3's #610 review)
        ),
    ] {
        let c = &r[case];
        assert_eq!(
            c["warp"],
            json!([["oracle warp nvstx", "NoData", why]]),
            "{case}: {r}"
        );
        assert_eq!(c["warp_hosts"], json!([]), "{case}: warp ran: {r}");
        assert_eq!(c["resolution"]["ok"], false, "{case}: {r}");
        assert_eq!(c["resolution"]["resolves"], resolves, "{case}: {r}");
        assert!(
            !c["resolution"].to_string().contains("198.51.100.7"),
            "{case}: an address leaked: {r}"
        );
        assert_eq!(
            c["session_leak"], false,
            "{case}: an address leaked into session.json: {r}"
        );
    }
    let bad = r["bad"].as_object().unwrap();
    assert_eq!(bad.len(), 11, "{r}");
    for (n, b) in bad {
        assert_eq!(b["ok"], false, "{n}: {r}");
        assert_eq!(b["certs"], json!([]), "{n}: a certificate was issued: {r}");
        assert!(
            b["note"]
                .as_str()
                .unwrap()
                .starts_with("the S3 endpoint name: s3_name"),
            "{n}: {r}"
        );
        assert_eq!(b["row"], false, "{n}: {r}");
        assert!(
            b["what"].as_str().unwrap().contains(": s3_name"),
            "{n}: {r}"
        );
        // the rule that refused it is the one this case is for (a mutant dropping one rule cannot hide behind another)
        let rule = b["rule"].as_str().unwrap();
        assert!(
            b["note"].as_str().unwrap().contains(rule)
                && b["what"].as_str().unwrap().contains(rule),
            "{n}: refused, but not by '{rule}': {r}"
        );
    }
    // the client's loopback sink (/check-your-work HIGH; #430 started it with server.crt, absent from a two-host
    // client and refused by s3-load for --host 127.0.0.1): its own leaf, on the client only, verifies for 127.0.0.1
    let sink = &r["sink"];
    assert_eq!(sink["ok"], true, "{r}");
    assert_eq!(
        sink["puts"],
        json!([
            ["c", "sink.crt"],
            ["c", "sink.p8"],
            ["s", "server.crt"],
            ["s", "server.key"],
            ["s", "server.p8"]
        ]),
        "the sink leaf goes to the client only, the server leaf to storage only: {r}"
    );
    let start = sink["start"].as_str().unwrap();
    assert!(
        start.contains("/pki/sink.crt --key ") && start.contains("/pki/sink.p8 "),
        "{r}"
    );
    assert_eq!(sink["host"], "127.0.0.1", "{r}");
    assert_eq!(sink["connect"], "127.0.0.1:19101", "{r}");
    assert_eq!(sink["san"], "IP Address:127.0.0.1", "{r}");
    assert_eq!(sink["hs_sink"], "ok", "{r}");
    assert_eq!(
        sink["hs_server"], "refused 64",
        "server.crt for 127.0.0.1 (the old pairing) must be refused: {r}"
    );
    let v6 = &r["v6addr"];
    assert!(
        v6["ok"] == false
            && v6["rc"] == 3
            && v6["cert"] == false
            && v6["note"].as_str().unwrap_or("").contains("must be IPv4"),
        "a non-IPv4 storage address: {r}"
    );
    // bed mode (plan check HIGH-2, A3.12): a client that does not resolve the name to the storage host alone stops
    // preflight at rc 3 before any certificate (the nv-stx verdicts would all be NoData); the storage address passes
    // the gate (the certificate is issued, and the run stops later only at the stubbed SSM step)
    let ok = &r["bed_ok"];
    assert_eq!(
        ok["cert"], true,
        "the name gate refused the storage address: {r}"
    );
    assert_eq!(ok["resolution"]["ok"], true, "{r}");
    assert!(
        !ok["note"]
            .as_str()
            .unwrap_or("")
            .starts_with("the S3 endpoint name"),
        "{r}"
    );
    for (case, why) in [
        (
            "bed_other",
            "to another address, not (only) the storage host",
        ),
        ("bed_none", "does not resolve on the client"),
        (
            "bed_stale",
            "to another address, not (only) the storage host",
        ),
    ] {
        let c = &r[case];
        assert_eq!(c["ok"], false, "{case}: {r}");
        assert_eq!(c["rc"], 3, "{case}: {r}");
        assert_eq!(c["cert"], false, "{case}: a certificate was issued: {r}");
        let note = c["note"].as_str().unwrap();
        assert!(
            note.starts_with("the S3 endpoint name: ")
                && note.contains(why)
                && note.contains("A3.12"),
            "{case}: {r}"
        );
        assert!(
            !c.to_string().contains("198.51.100.7"),
            "{case}: an address leaked: {r}"
        );
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// The mc glue names the S3 endpoint (nv-stx8 via the XO, 4 November 2026): mc sends MC_HOST_t1's host as SNI and
/// verifies the certificate against it, so the host is the session's `s3_name`, and mc reaches the storage address
/// through its own `--resolve NAME:PORT=IP`. The glue runs under `-I` from a tools directory holding only the files a
/// bed ships (mc_glue.py and s3name.py), with a stand-in mc that prints its argv and MC_HOST_t1's host part.
/// - **PRESERVE:** MC_HOST_t1's host is `<name>:<port>`; argv carries `--resolve <name>:<port>=<ip>` and never the
///   credential; `Run.mc()` passes the session's name and ships s3name.py with the tools.
/// - **DENY:** no `--name`, a wildcard, an IP literal, an uppercase name, a non-IPv4 `--listen`, and a tools directory
///   without s3name.py each exit 2 before mc runs.
#[test]
fn mc_glue_names_the_endpoint_and_maps_it_with_resolve() {
    let d = scratch("mcglue");
    let r = py(&format!(
        r##"
import os, shutil, subprocess, sys
import t1_bed, t1_bed_run
D = {d:?}
bed = sys.path[0]
tools = os.path.join(D, 'tools'); os.makedirs(tools)
for f in ('mc_glue.py', 's3name.py'):
    shutil.copy(os.path.join(bed, f), tools)
bindir = os.path.join(D, 'bin'); os.makedirs(bindir)
mc = os.path.join(bindir, 'mc')
with open(mc, 'w') as f:
    # the raw argv also goes to a file the glue never filters, so the credential check below can fail
    f.write('#!/bin/sh\necho "ARGV:$*"\necho "HOST:${{MC_HOST_t1#*@}}"\necho "CAFILE:$SSL_CERT_FILE"\n'
            'echo "CADIR:$SSL_CERT_DIR"\necho "$*" > "$(dirname "$0")/raw-argv"\n')
os.chmod(mc, 0o755)
ca = os.path.join(D, 'ca.crt'); open(ca, 'w').write('ca\n')
creds = os.path.join(D, 'creds')
fd = os.open(creds, os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, b'MINIO_ROOT_USER=u1\nMINIO_ROOT_PASSWORD=p4ssw0rd\n'); os.close(fd)
def glue(name='t1-s3.nvstx.internal', listen='192.0.2.10:9000', where=tools):
    argv = [sys.executable, '-I', os.path.join(where, 'mc_glue.py'), '--bin', bindir, '--creds', creds, '--listen', listen,
            '--ca', ca, '--config-dir', os.path.join(D, 'mcconf')]
    if name is not None:
        argv += ['--name', name]
    p = subprocess.run(argv + ['--', 'ls', 't1'], capture_output=True, text=True)
    lines = dict(l.split(':', 1) for l in p.stdout.splitlines() if l.split(':', 1)[0] in ('ARGV', 'HOST', 'CAFILE', 'CADIR'))
    cadir = lines.get('CADIR', '')
    return {{'rc': p.returncode, 'ran': 'ARGV' in lines, 'argv': lines.get('ARGV'), 'host': lines.get('HOST'),
            'cafile_is_session_ca': lines.get('CAFILE') == ca,
            'cadir_empty_private': bool(cadir) and os.path.isdir(cadir) and not os.listdir(cadir)
                                   and oct(os.stat(cadir).st_mode & 0o777) == '0o700'
                                   and cadir.startswith(os.path.join(D, 'mcconf') + os.sep),
            'err': p.stderr.strip()[-160:]}}
out = {{'ok': glue()}}
out['ok']['raw_argv'] = open(os.path.join(bindir, 'raw-argv')).read()  # unfiltered: what mc really received
for k, kw in (('noname', {{'name': None}}), ('wild', {{'name': '*.t1.internal'}}), ('ip', {{'name': '10.0.0.1'}}),
              ('upper', {{'name': 'T1.internal'}}), ('v6', {{'listen': '[::1]:9000'}}), ('wide', {{'listen': '300.0.0.1:9000'}}),
              ('octal', {{'listen': '010.0.0.1:9000'}}), ('zeroport', {{'listen': '192.0.2.10:00443'}})):
    out[k] = glue(**kw)
# a roots directory someone planted a certificate in (mc would read it through SSL_CERT_DIR): refused, mc never runs
open(os.path.join(D, 'mcconf', '.no-system-roots', 'evil.pem'), 'w').write('x\n')
out['planted'] = glue()
bare = os.path.join(D, 'bare'); os.makedirs(bare); shutil.copy(os.path.join(tools, 'mc_glue.py'), bare)
out['no_s3name'] = glue(where=bare)
class T:
    calls = []
    def run(self, h, argv, timeout=0, env=None):
        self.calls.append([str(x) for x in argv]); return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
c = {{'hosts': {{'storage': {{'alias': 'l', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'l'}}}}, 'run_dir': D,
      'remote_dir': os.path.join(D, 'rem'), 'outbox': os.path.join(D, 'ob'), 'bindir': D, 'profile': 'rehearsal',
      's3_name': 'objects.t1.internal'}}
t = T(); r = t1_bed_run.Run(t1_bed.Session('rehearsal', c, transport=t))
r.mc('mb', 't1/d36')
a = t.calls[-1]
out['run'] = {{'name': a[a.index('--name') + 1] if '--name' in a else None, 'shipped': 's3name.py' in r.tools}}
print(json.dumps(out))
"##
    ));
    let ok = &r["ok"];
    assert_eq!(ok["rc"], 0, "{r}");
    assert_eq!(
        ok["host"], "t1-s3.nvstx.internal:9000",
        "mc's SNI host: {r}"
    );
    let argv = ok["argv"].as_str().unwrap();
    assert!(
        argv.contains("--resolve t1-s3.nvstx.internal:9000=192.0.2.10"),
        "{r}"
    );
    // the raw argv mc received (the glue's redaction never touches it): the credential is not on it
    let raw = ok["raw_argv"].as_str().unwrap();
    assert!(
        raw.contains("--resolve") && !raw.contains("p4ssw0rd") && !raw.contains("u1"),
        "the credential on argv: {r}"
    );
    // mc trusts the session CA alone (/check-security MED): its file is the root bundle, and the extra-roots
    // directory is an empty private one, so no system root is read
    assert_eq!(ok["cafile_is_session_ca"], true, "{r}");
    assert_eq!(ok["cadir_empty_private"], true, "{r}");
    for k in [
        "noname",
        "wild",
        "ip",
        "upper",
        "v6",
        "wide",
        "octal",
        "zeroport",
        "planted",
        "no_s3name",
    ] {
        assert_eq!(r[k]["rc"], 2, "{k}: {r}");
        assert_eq!(r[k]["ran"], false, "{k}: mc ran: {r}");
    }
    assert!(
        r["no_s3name"]["err"]
            .as_str()
            .unwrap()
            .contains("s3name.py is not beside"),
        "{r}"
    );
    assert_eq!(
        r["run"],
        json!({"name": "objects.t1.internal", "shipped": true}),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// warp trusts the session CA alone (/check-security LOW on the S3-name change: Go's crypto/x509 reads SSL_CERT_FILE
/// instead of the system bundle but still scans the system certificate directories unless SSL_CERT_DIR names
/// others). A stand-in warp prints the environment it was given.
/// - **PRESERVE:** SSL_CERT_FILE is the `--ca` file; the credential reaches warp only through its environment.
/// - **DENY:** SSL_CERT_DIR names an empty private directory (0700), never a system one, so no system root is read.
#[test]
fn warp_glue_gives_warp_the_session_ca_and_no_system_roots() {
    let d = scratch("warpenv");
    let r = py(&format!(
        r##"
import os, stat, subprocess, sys
D = {d:?}
fake = os.path.join(D, 'warp')
with open(fake, 'w') as f:
    f.write('#!/bin/sh\necho "FILE=$SSL_CERT_FILE"\necho "DIR=$SSL_CERT_DIR"\necho "KEY=$WARP_ACCESS_KEY"\n')
os.chmod(fake, 0o755)
ca = os.path.join(D, 'ca.crt'); open(ca, 'w').write('not a real CA\n')
creds = os.path.join(D, 'creds')
fd = os.open(creds, os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, b'access_key_id=AK1\nsecret_access_key=SK1\n'); os.close(fd)
out = os.path.join(D, 'out', 'w')
os.makedirs(os.path.dirname(out))
rc = subprocess.run([sys.executable, '-I', os.path.join(sys.path[0], 'warp_glue.py'), '--warp', fake, '--creds', creds,
                     '--ca', ca, '--out', out, '--', 'put', '--host', 'x:1', '--tls'], capture_output=True).returncode
txt = open(out + '.stdout').read()
# DENY (nv-stx3's #610 review): a roots directory someone planted a certificate in is refused, warp never runs
out2 = os.path.join(D, 'out2', 'w')
def refused(tag, mode, plant):
    o = os.path.join(D, tag, 'w')
    rd = os.path.join(os.path.dirname(o), '.warp-no-system-roots')
    os.makedirs(rd); os.chmod(rd, mode)
    if plant:
        open(os.path.join(rd, 'evil.pem'), 'w').write('x\n')
    p = subprocess.run([sys.executable, '-I', os.path.join(sys.path[0], 'warp_glue.py'), '--warp', fake, '--creds', creds,
                        '--ca', ca, '--out', o, '--', 'put', '--host', 'x:1', '--tls'], capture_output=True, text=True)
    return {{'rc': p.returncode, 'ran': os.path.exists(o + '.stdout'), 'err': p.stderr.strip()[-120:]}}
# a 0700 directory of ours holding a planted root (only its contents can refuse it), and an empty one open to others
planted = {{'file': refused('out2', 0o700, True), 'open': refused('out3', 0o755, False)}}
kv = dict(l.split('=', 1) for l in txt.splitlines() if '=' in l)
dr = kv.get('DIR', '')
print(json.dumps({{'rc': rc, 'file': kv.get('FILE'), 'dir': dr, 'key': kv.get('KEY'), 'ca': ca,
                  'dir_exists': os.path.isdir(dr), 'dir_entries': os.listdir(dr) if os.path.isdir(dr) else None,
                  'dir_mode': oct(stat.S_IMODE(os.stat(dr).st_mode)) if os.path.isdir(dr) else None,
                  'under_out': dr.startswith(os.path.dirname(out) + os.sep), 'planted': planted}}))
"##
    ));
    assert_eq!(r["rc"], 0, "{r}");
    assert_eq!(
        r["file"], r["ca"],
        "warp's root bundle is the session CA: {r}"
    );
    assert_eq!(
        r["key"], "<user>",
        "the credential reached warp (redacted in the report): {r}"
    );
    assert_eq!(r["dir_exists"], true, "{r}");
    assert_eq!(
        r["dir_entries"],
        json!([]),
        "SSL_CERT_DIR must hold no certificate: {r}"
    );
    assert_eq!(r["dir_mode"], "0o700", "{r}");
    assert_eq!(
        r["under_out"], true,
        "SSL_CERT_DIR is the run's own directory, never a system one: {r}"
    );
    for (case, why) in [
        ("file", "is not empty"),
        ("open", "is not a 0700 directory of ours"),
    ] {
        let p = &r["planted"][case];
        assert!(
            p["rc"] == 2 && p["ran"] == false && p["err"].as_str().unwrap_or("").contains(why),
            "{case}: a roots directory that is not empty, private and ours was used: {r}"
        );
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// The procedure's writer (`Run.write_outbox`, the code the session calls) produces an outbox the real
/// `t1_analyse.py` accepts: the consumer test. A MinIO-only Tier 1 with ten windows per configuration, a background
/// row for each, and warp figures equal to the driver's means; the analysis must score the rows (no NoData from a
/// missing or malformed record) and exit 0.
#[test]
fn the_written_outbox_is_read_by_the_t1_analysis() {
    let d = scratch("writer");
    let r = py(&format!(
        "import os, subprocess\nimport t1_bed, t1_bed_run\nd = {d:?}\n\
rem = os.path.join(d, 'remote'); os.makedirs(os.path.join(rem, 'out'))\n\
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), \
'bed_arch': 't1-37-x86_64', 'bed': 'T1-37', 'run_dir': d, 'remote_dir': rem, 'bindir': rem, 'profile': 'rehearsal', \
'arms': ['minio'], 'session': 'writer-fixture', 'src': 'evidence/runs/x/README.md (fixture)'}}\n\
s = t1_bed.Session('rehearsal', cfg)\nr = t1_bed_run.Run(s); r.bg = []\n\
for mix in ('put', 'get'):\n    f = f'minio-t1-{{mix}}-64m-c32.jsonl'\n    with open(os.path.join(rem, 'out', f), 'w') as o:\n        for i in range(10):\n            o.write(json.dumps({{'kind': 's3load.window', 'index': i, 'gb_per_s': 4.0 + 0.001 * (i % 2), 't_start_unix': i, 't_end_unix': i + 1, 'credited_bytes': 4000000000}}) + '\\n')\n            r.bg.append({{'arm': 'minio', 'file': f, 'index': i, 'steal_pct': 0.0, 'other_cpu': 0.0, 'nic_err_delta': 0, 'kit_cpu': 0.0}})\n        o.write(json.dumps({{'kind': 's3load.summary', 'refused': {{}}, 'product_failure': False, 'content': 'random'}}) + '\\n')\n    disk = f'disk-minio-{{mix}}.jsonl'\n    with open(os.path.join(rem, 'out', disk), 'w') as o:\n        for t, sec in ((-0.5, 0), (10.5, 781250)):\n            o.write(json.dumps({{'t_unix': t, 'disk': {{'nvme1n1': [0, 0, sec, 0, 0, 0, 0, 0, 0, 0, 0]}}}}) + '\\n')\n    s.session['configs'].append({{'arm': 'minio', 'mix': mix, 'size': 64 << 20, 'concurrency': 32, 'tier': 1, 'file': f, 'disk_samples': disk}})\n\
s.session.update(health_pre=True, health_post=True, falsification_ok=True, L_pre_gbit=36.0, L_post_gbit=36.0, \
stage_c_gb_per_s=6.0, minio={{'release': 'fixture', 'parity': 0}}, stage_a={{'write_gb_per_s': 9.0, 'read_gb_per_s': 9.0, 'drives': ['nvme1n1']}}, \
instance_restarted=False)\n\
s.session['tiers'].append({{'tier': 1, 'L_before_gbit': 36.0, 'L_after_gbit': 36.0}})\n\
s.session['drift_probes'].append({{'tier': 1, 'minio_gb_per_s': 5.0, 'nvstx_gb_per_s': None}})\n\
left = r.write_outbox([{{'arm': 'minio', 'mix': m, 'warp_gb_per_s': 4.0005}} for m in ('put', 'get')])\n\
p = subprocess.run([sys.executable, '-I', '-B', os.path.join(t1_bed.T1, 't1_analyse.py'), '--outbox', cfg['outbox'], '--src', cfg['src']], capture_output=True, text=True)\n\
a = json.load(open(os.path.join(cfg['outbox'], 't1-analysis.json'))) if p.returncode == 0 else {{}}\n\
rows = a.get('results', [{{}}])[0].get('configs', [])\n\
print(json.dumps({{'left': left, 'rc': p.returncode, 'err': p.stderr[-300:], 'rows': [[c['mix'], c['valid_windows'], c['nodata'], c.get('line_nodata'), c.get('get_read_path')] for c in rows]}}))"
    ));
    assert_eq!(r["left"], json!([]));
    assert_eq!(r["rc"], 0, "{r}");
    let rows = r["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{r}");
    for row in rows {
        assert_eq!(row[1], 10, "every window has its background row: {row}");
        assert_eq!(
            row[2],
            json!([]),
            "nothing the writer wrote is missing or malformed: {row}"
        );
        // A4.5: the disk record the writer put beside the GET is read (781,250 sectors × 512 = 4e8 bytes against
        // 10 × 4e9 credited: 1 %, so "cached"); PUT carries no read-path label
        assert_eq!(row[3], json!([]), "the A4.5 inputs are complete: {row}");
        let want = if row[0] == "get" {
            json!("cached")
        } else {
            Value::Null
        };
        assert_eq!(row[4], want, "{row}");
    }
    std::fs::remove_dir_all(d).unwrap();
}
