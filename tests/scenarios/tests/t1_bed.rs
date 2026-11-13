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

/// The A2.4 schedule against the pre-registration's own figures, with A6.4's 32 min stage slot and Addendum 11: Tier 4
/// is never cut and runs straight after Tier 1, and Tiers 2 and 3 each carry the 5 min L wait after a pool delete.
/// Every total below is worked by hand from the estimates: preflight 20, stages 32, Tier 1 46, profile 4, Tier 4 20,
/// Tier 2 51 (31 at 5 windows), Tier 3 27, probes 4, closing 20 = 224; A2.4's Tier 3 needs >= 35 min before the
/// closing reserve when it would start (173 min in, so a cap of at least 228).
#[test]
fn the_schedule_follows_a2_4_and_cuts_in_the_pre_registered_order() {
    let p = |cap: f64| {
        py(&format!(
            "from t1_bed import plan; print(json.dumps(plan({cap})))"
        ))
    };
    assert_eq!(p(230.0)["total_min"], 224, "everything");
    assert_eq!(p(230.0)["cuts"], json!([]));
    let cuts = |cap: f64| {
        p(cap)["cuts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().split(' ').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    // 220: Tier 3's own 35 min rule (220 - 173 - 20 = 27) drops it and the rest fits: 224 - 27 = 197
    assert_eq!(p(220.0)["total_min"], 197);
    assert_eq!(cuts(220.0), ["tier3"]);
    // the real 180 min cap: the profile window goes first (193), Tier 3 is already out, Tier 2 at 5 windows fits
    // (173); then every cut that a later one freed comes back, the most important first: the profile window
    // (20 + 32 + 46 + 4 + 20 + 31 + 4 + 20 = 177). Tier 4 runs; Tier 3 stays out by its rule (180 - 153 - 20 = 7)
    let at180 = p(180.0);
    assert_eq!(at180["total_min"], 177, "{at180}");
    let names: Vec<&str> = at180["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "preflight",
            "stages",
            "tier1",
            "profile",
            "tier4",
            "tier2",
            "drift-probes",
            "closing"
        ]
    );
    assert_eq!(cuts(180.0), ["tier2-5w", "tier3"]);
    assert_eq!(at180["steps"][5]["windows"], 5);
    // 170: Tier 2 at 5 windows (177) no longer fits, so Tier 2 goes; the profile window comes back: 146
    assert_eq!(p(170.0)["total_min"], 146);
    assert_eq!(cuts(170.0), ["tier2", "tier3"]);
    // Tier 1 and Tier 4 are never cut: at 142 min (20 + 32 + 46 + 20 + 4 + 20) both still run; at 141 the comparison is
    // NoData (exit 3), never one arm alone
    assert!(p(142.0)["nodata"].is_null());
    assert_eq!(cuts(142.0), ["profile", "tier2", "tier3"]);
    let (rc, out, _) = cli(&["plan", "--cap-min", "141"]);
    assert_eq!(rc, 3);
    assert!(out.contains("Tier 1 cannot complete for both arms"));
    // A6.2's fallback with the steps already run counted (A6.6): 20 min spent in preflight cuts {tier2-5w, tier3}, the
    // set that still runs the full stage-A set (Addendum 11); 29 min spent cuts Tier 2 whole, so the pair only
    let pre = |spent: f64| {
        py(&format!(
            "from t1_bed import plan; print(json.dumps(plan(180, {spent}, {{'preflight'}})))"
        ))["cuts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().split(' ').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(pre(20.0), ["tier2-5w", "tier3"]);
    assert_eq!(pre(29.0), ["tier2", "tier3"]);
    // pilot review HIGH-1: with Tier 4 fixed the re-plan is not monotonic (5 min of preflight, r4's 5.2 at the stage
    // step, cuts the profile window alone), so every preflight of 0-27 min must keep the full stage-A set
    let full = py("import t1_bed_run as m; from t1_bed import plan; \
         print(json.dumps([e / 10 for e in range(0, 400) \
         if ({c.split(' ')[0] for c in plan(180, e / 10, {'preflight'})['cuts']} <= m.STAGE_A_PAIR_CUTS) \
         != (e <= 270)]))");
    assert_eq!(
        full,
        json!([]),
        "the full stage-A set exactly up to 27.0 min"
    );
    assert_eq!(pre(5.0), ["profile", "tier3"]);
    // the closing reserve is never spent: every plan that runs ends with the 20 min closing step
    for cap in [142.0, 170.0, 180.0, 220.0, 230.0] {
        let s = p(cap)["steps"].as_array().unwrap().clone();
        assert_eq!(s.last().unwrap()["step"], "closing");
        assert_eq!(s.last().unwrap()["min"], 20);
    }
}

/// Addendum 11 (c): evict.py, the storage host's page-cache evictor, run for real on a scratch directory. ALLOW: one
/// pass counts every regular file under the directory and fdatasyncs it with --sync. DENY: a symlink inside is never
/// followed (its target outside is not counted), and a --dirs that is a symlink is refused (exit 2). The loop mode stops
/// on its stop file and reports its passes. B17 (#2099): each record names the evicting account's uid and counts the
/// directories it could not list, so an unlistable pool (another account's 0700 tree) is never a clean pass.
#[test]
fn evict_drops_every_regular_file_and_never_follows_a_symlink() {
    let r = py(r#"
import os, subprocess, tempfile, time
t = tempfile.mkdtemp(prefix='t1-evict-')
d, outside = os.path.join(t, 'drive'), os.path.join(t, 'outside')
os.makedirs(os.path.join(d, 'nv-stx', 'seg')); os.makedirs(outside)
for path, n in ((os.path.join(d, 'nv-stx', 'seg', 'a'), 4096), (os.path.join(d, 'b'), 1000), (os.path.join(outside, 'c'), 7)):
    with open(path, 'wb') as f: f.write(b'x' * n)
os.symlink(os.path.join(outside, 'c'), os.path.join(d, 'link'))
os.symlink(d, os.path.join(t, 'drive-link'))
tool = os.path.join(sys.path[0], 'evict.py')
run = lambda *a: subprocess.run([sys.executable, '-I', tool, *a], capture_output=True, text=True)
once = run('--dirs', d, '--once', '--sync')
refused = run('--dirs', os.path.join(t, 'drive-link'), '--once')
stop = os.path.join(t, 'stop')
loop = subprocess.Popen([sys.executable, '-I', tool, '--dirs', d, '--stop-file', stop, '--period-s', '0.2'],
                        stdout=subprocess.PIPE, text=True)
time.sleep(0.7); open(stop, 'w').close()
lo, _ = loop.communicate(timeout=10)
# B17: a directory this account cannot list is counted (root lists every directory, so no case then)
locked = None
if os.geteuid() != 0:
    os.makedirs(os.path.join(t, 'drive2', 'nv-stx'))
    with open(os.path.join(t, 'drive2', 'm'), 'wb') as f: f.write(b'y' * 10)
    os.chmod(os.path.join(t, 'drive2', 'nv-stx'), 0)
    locked = json.loads(run('--dirs', os.path.join(t, 'drive2'), '--once').stdout)
    os.chmod(os.path.join(t, 'drive2', 'nv-stx'), 0o700)
import shutil; shutil.rmtree(t)
print(json.dumps({'once': json.loads(once.stdout), 'refused': refused.returncode, 'loop': json.loads(lo),
                  'loop_rc': loop.returncode, 'uid': os.geteuid(), 'locked': locked}))
"#);
    assert_eq!(
        r["once"],
        json!({"files": 2, "bytes": 5096, "failed": 0, "unreadable_dirs": 0, "sync": true, "uid": r["uid"]}),
        "{r}"
    );
    assert!(r["uid"].is_u64(), "{r}");
    assert_eq!(r["loop"]["uid"], r["uid"], "{r}");
    assert_eq!(r["loop"]["unreadable_dirs"], 0, "{r}");
    if !r["locked"].is_null() {
        // the readable file beside it still counts; the 0-mode pool is counted, never silently skipped
        assert_eq!(r["locked"]["files"], 1, "{r}");
        assert!(r["locked"]["unreadable_dirs"].as_u64().unwrap() >= 1, "{r}");
    }
    assert_eq!(r["refused"], 2, "{r}");
    assert_eq!(r["loop_rc"], 0, "{r}");
    assert_eq!(
        r["loop"]["files"].as_u64().unwrap() % 2,
        0,
        "two files a pass: {r}"
    );
    assert!(r["loop"]["passes"].as_u64().unwrap() >= 1, "{r}");
}

/// At run time the procedure re-plans from what is left: Tier 3 runs when the session is ahead of the estimates and
/// is cut, with A2.4's reason, when fewer than 35 min remain before the closing reserve.
#[test]
fn tier_3_needs_35_minutes_before_the_closing_reserve_at_run_time() {
    // Addendum 11 (c): Tier 4 runs straight after Tier 1, so it is done before Tier 2 and Tier 3
    let done = "{'preflight','stages','tier1','profile','tier4','tier2'}";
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

/// Addendum 12 (A12.1): a bed session names its pair, `instances` {storage, client}, so a substitute pair's figures
/// never show under §1's types. PRESERVE: two EC2 type names. DENY: no `instances`, a missing role, an empty or
/// malformed name.
#[test]
fn the_bed_precheck_needs_the_sessions_pair() {
    let r = py(
        "import t1_bed; ok = t1_bed.instances_ok; print(json.dumps([\
         ok({'storage': 'i4i.32xlarge', 'client': 'c6in.32xlarge'}), ok(None), ok({'storage': 'i4i.32xlarge'}), \
         ok({'storage': '', 'client': 'c6in.32xlarge'}), ok({'storage': 'i4i 32xlarge', 'client': 'c6in.32xlarge'}), \
         ok({'storage': 'i4i.32xlarge', 'client': 7})]))",
    );
    assert_eq!(r, json!([true, false, false, false, false, false]));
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
        "instances",
        "stages-be-kit",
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

/// The generic profile (T1-100, XO ruling of 12 November 2026): a session with `nvstx_profile` generic runs the
/// shipped build, so A3.1 and A3.1-storage need records carrying `generic` and no bed-* feature (the records list the
/// resolved features: the shipped ones carry provider features beside it), and the three arm rows are deferred to the
/// storage host's first step (a generic storage cannot start on the driver's loopback). PRESERVE: the shipped records
/// pass both rows, and the arm rows are green with the deferral marker. DENY: a record without the feature, or with a
/// bed-* feature beside it, is red; and the bed profile still wants bed-file-identity.
#[test]
fn a_generic_session_precheck_takes_the_shipped_records_and_defers_the_arm_rows() {
    let d = scratch("pre-generic");
    let bins: Vec<_> = ["nv-stx-lb", "nv-stx-storage"]
        .iter()
        .map(|p| {
            let b = d.join(p);
            std::fs::write(&b, format!("the shipped {p}")).unwrap();
            b
        })
        .collect();
    let sha = |b: &Path| {
        py(&format!(
            "import hashlib; print(json.dumps(hashlib.sha256(open({:?}, 'rb').read()).hexdigest()))",
            b.display()
        ))
    };
    let run = |profile: &str, features: Value| -> Value {
        let mut recs = vec![];
        for (b, pkg) in bins.iter().zip(["nv-stx-lb", "nv-stx-storage"]) {
            let r = d.join(format!("{pkg}.record.json"));
            std::fs::write(
                &r,
                json!({"profile": "release", "artifact_kind": "bin", "package": pkg,
                       "features": features, "binary": {"sha256": sha(b)}})
                .to_string(),
            )
            .unwrap();
            recs.push(r);
        }
        let c = d.join("cfg-generic.json");
        std::fs::write(
            &c,
            json!({"hosts": {"storage": {"alias": "s"}, "client": {"alias": "c"}}, "outbox": d,
                   "nvstx_profile": profile,
                   "nvstx_build_record": recs[0], "nvstx_binary": bins[0],
                   "nvstx_storage_build_record": recs[1], "nvstx_storage_binary": bins[1]})
            .to_string(),
        )
        .unwrap();
        let (_, out, _) = cli(&["precheck", "--mode", "bed", "--config", c.to_str().unwrap()]);
        let doc: Value = serde_json::from_str(&out).unwrap();
        let mut m = serde_json::Map::new();
        for row in doc["checks"].as_array().unwrap() {
            m.insert(row["id"].as_str().unwrap().into(), row.clone());
        }
        Value::Object(m)
    };
    let ok = |v: &Value, id: &str| v[id]["ok"] == true;
    // PRESERVE: the shipped generic build (a2ce28cac's storage record lists these resolved features)
    let g = run(
        "generic",
        json!([
            "data-path",
            "first-tenant",
            "generic",
            "provider-cp-013",
            "provider-cp-019"
        ]),
    );
    assert!(
        ok(&g, "nvstx-profile") && ok(&g, "A3.1") && ok(&g, "A3.1-storage"),
        "{g}"
    );
    for id in ["nvstx-local-start", "nvstx-local-object", "warp-nvstx"] {
        assert!(ok(&g, id), "{id}: {g}");
        assert!(
            g[id]["what"]
                .as_str()
                .unwrap()
                .starts_with("DEFERRED to the storage host"),
            "{id} is deferred, never run or claimed here: {g}"
        );
    }
    // DENY: the feature missing, or a bed build passed off as the shipped one
    for feats in [
        json!([]),
        json!(["bed-file-identity"]),
        json!(["generic", "bed-file-identity"]),
    ] {
        let v = run("generic", feats.clone());
        assert!(!ok(&v, "A3.1") && !ok(&v, "A3.1-storage"), "{feats}: {v}");
    }
    // DENY: the bed profile still needs bed-file-identity, and still runs its arm rows here (red without a launcher)
    let b = run("bed", json!(["generic"]));
    assert!(!ok(&b, "A3.1") && !ok(&b, "nvstx-local-start"), "{b}");
    // DENY: an unknown profile name is a red row
    assert!(!ok(&run("shipped", json!(["generic"])), "nvstx-profile"));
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

/// The post-populate settle wait (T1-37 r4: MinIO's first GET run lost every window to a transient background, and
/// A3.13 never pairs a re-run's windows). It is quiet only when both hosts bracket the last span and their summed
/// non-arm CPU, computed the §6 way, is at most the bound. A busy host, an unbracketed span and an empty host are not
/// quiet, and a half-written sampler line is skipped, never parsed.
#[test]
fn the_settle_wait_is_quiet_only_on_a_measured_span_under_the_bound() {
    let r = py("from t1_bed import settled, jsonl_lines\n\
         def h(t0, n, busy_per_s, ours_per_s):\n\
         \x20   return [{'t': t0 + i, 'busy': int(i * busy_per_s * 100), 'steal': 0, 'total': 100 * (i + 1), 'nic': {},\n\
         \x20            'pids': {'7': int(i * ours_per_s * 100)}, 'clk_tck': 100} for i in range(n)]\n\
         quiet = {'storage': h(0, 40, 2.3, 2.0), 'client': h(0.5, 40, 0.1, 0.0)}\n\
         busy = {'storage': h(0, 40, 2.9, 2.0), 'client': h(0.5, 40, 0.1, 0.0)}\n\
         short = {'storage': h(0, 10, 0.0, 0.0), 'client': h(0, 10, 0.0, 0.0)}\n\
         text = '\\n'.join(json.dumps(x) for x in h(0, 3, 1, 0)) + '\\n{\"t\": 3, \"bu'\n\
         print(json.dumps({'quiet': settled(quiet, 30, 0.5), 'busy': settled(busy, 30, 0.5),\n\
         \x20   'short': settled(short, 30, 0.5), 'empty': settled({'storage': [], 'client': h(0, 40, 0, 0)}, 30, 0.5),\n\
         \x20   'lines': len(jsonl_lines(text))}))");
    // storage 0.3 + client 0.1 = 0.4 CPU-s/s outside the arm: quiet
    assert_eq!(r["quiet"][0], json!(true), "{r}");
    assert!((r["quiet"][1].as_f64().unwrap() - 0.4).abs() < 0.02, "{r}");
    // storage 0.9 + client 0.1 = 1.0 > 0.5: not quiet, with its figure
    assert_eq!(r["busy"][0], json!(false), "{r}");
    assert!((r["busy"][1].as_f64().unwrap() - 1.0).abs() < 0.02, "{r}");
    // 9 s of samples cannot bracket a 30 s span, and a host with no samples is unmeasured: never quiet
    assert_eq!(r["short"], json!([false, null]));
    assert_eq!(r["empty"], json!([false, null]));
    // the line being written is skipped
    assert_eq!(r["lines"], json!(3));
}

/// The settle wait never takes a GET configuration's place or the closing reserve (review HIGH on d24f5156a). The
/// clock is fake and the transport records calls; MinIO's PID is known, and the sampler file stays empty, so the host
/// is never quiet.
/// - **DENY:** with too little time before the reserve to wait and still run the GET, the wait is cut, and no host
///   is touched.
/// - **BOUND:** when each poll spends the time left, the wait stops early, and the GET and the closing reserve still
///   fit as config()'s watchdog computes them.
/// - **PRESERVE:** with time to spare, the wait runs to its cap and records an unsettled host (rc 1).
#[test]
fn the_settle_wait_never_spends_the_get_or_the_closing_reserve() {
    let d = scratch("settle-cap");
    let r = py(&format!(
        "import os\nimport t1_bed, t1_bed_run\nd = {d:?}\nnow = [0.0]\n\
class T:\n    def __init__(self, tick): self.calls = []; self.tick = tick\n    def run(self, h, argv, timeout=0, env=None):\n        self.calls.append(argv)\n        if argv[:1] == ['cat'] and argv[-1].endswith('minio.pid'): return 0, '4242', ''\n        if argv[:1] == ['cat'] and argv[-1].endswith('.jsonl'): now[0] += self.tick\n        return 0, '', ''\n    def put(self, *a): pass\n    def get(self, *a): pass\n\
need_s = 1 + 10 * 1\n\
def go(budget_s, tick):\n    now[0] = 0.0\n    cap = (t1_bed.CLOSING_RESERVE * 60 + need_s + budget_s + 0.5 + 15) / 60\n    cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['minio'], 'cap_min': cap}}\n    t = T(tick)\n    s = t1_bed.Session('rehearsal', cfg, transport=t, clock=lambda: now[0])\n    r = t1_bed_run.Run(s); r.bg = []; r.cuts = []; r.iface = {{'l': 'lo'}}; r.skew = 0.0\n    r.settle('minio', 64 << 20, 32, 10)\n    e = [x for x in s.ledger if x['step'].startswith('settle')][-1]\n    fits = s.remaining_min() - need_s / 60 >= t1_bed.CLOSING_RESERVE\n    return {{'decision': e['decision'], 'rc': e.get('rc'), 'waited': e.get('waited_s'), 'calls': len(t.calls), 'fits': fits}}\n\
print(json.dumps({{'deny': go(1.0, 0), 'bound': go(10.0, 8.0), 'preserve': go(3600.0, 0)}}))"
    ));
    assert_eq!(r["deny"]["decision"], json!("cut"), "{r}");
    assert_eq!(r["deny"]["calls"], json!(0), "no host touched: {r}");
    assert_eq!(r["bound"]["decision"], json!("run"), "{r}");
    assert!(
        r["bound"]["waited"].as_f64().unwrap() < 3.0,
        "stopped before its cap: {r}"
    );
    assert_eq!(
        r["bound"]["fits"],
        json!(true),
        "the GET and the reserve still fit: {r}"
    );
    assert_eq!(r["preserve"]["decision"], json!("run"), "{r}");
    assert_eq!(
        r["preserve"]["rc"],
        json!(1),
        "an unsettled host is recorded: {r}"
    );
    assert!(r["preserve"]["waited"].as_f64().unwrap() >= 3.0, "{r}");
    std::fs::remove_dir_all(d).unwrap();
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

/// Step P (T1-37 plan §4, `step_p: true`) runs only its configurations, with the stages, the planner and the scored
/// tiers left out. The test replaces the measuring methods with recorders, so no host is touched.
/// - **PRESERVE:** L three times (once plus its two repeats); then one 64 MiB c32 GET on both arms (10 windows); then
///   one 64 MiB c32 PUT on the nv-stx arm alone. The arms are restored afterwards, no profile window runs, and a
///   MinIO-only config runs the GET and no PUT.
/// - **DENY:** when the cap watchdog fires in the GET configuration, the PUT never starts, every arm is stopped and the
///   session jumps to closing. The stages never run in either case.
/// - **Feasibility and `cap_start_unix`:** a cap that leaves less than r4's measured §4 time above the closing reserve
///   runs nothing timed and is NoData; the same cap counted from the driver's start runs; a future cap start is refused.
#[test]
fn step_p_runs_only_its_configurations_and_honours_the_cap_watchdog() {
    let d = scratch("step-p");
    let code = r#"import os
import t1_bed, t1_bed_run
d = D_PATH
class T:
    def run(self, h, argv, timeout=0, env=None): return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
def go(arms, cap_in_get, cap_min=100, cap_start=None):
    cfg = {'hosts': {'storage': {'alias': 'l'}, 'client': {'alias': 'l'}}, 'outbox': os.path.join(d, 'ob'),
           'run_dir': d, 'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': arms,
           'step_p': True, 'cap_min': cap_min}
    if cap_start is not None: cfg['cap_start_unix'] = cap_start
    s = t1_bed.Session('rehearsal', cfg, transport=T(), clock=lambda: 0.0)
    r = t1_bed_run.Run(s); r.bg = []; r.cuts = []
    calls = []
    r.line_rate = lambda tag: calls.append(('L', tag)) or 10.0
    r.line_rate_repeats = lambda tag: calls.append(('L2', tag)) or [10.0, 10.0]
    def stages(): raise AssertionError('stages ran')
    r.stages = stages
    r.arm_stop = lambda arm: calls.append(('stop', arm))
    def tier(n, specs, w):
        calls.append(('tier', n, [list(x) for x in specs], w, list(r.arms)))
        if cap_in_get and specs[0][0] == 'get': raise t1_bed_run.CapReached('get')
    r.tier = tier
    nodata = t1_bed_run.sessions_body(r, s)
    steps = [e['step'] for e in s.ledger]
    return {'calls': calls, 'arms': r.arms, 'nodata': nodata, 'steps': steps, 'step_p': s.session.get('step_p'),
            'cuts': r.cuts, 'L': [s.session.get('L_pre_gbit'), s.session.get('L_pre_repeat_gbit')]}
try:
    go(['minio'], False, cap_start=10.0); future = 'accepted'
except ValueError as e:
    future = str(e)
print(json.dumps({'preserve': go(['minio', 'nvstx'], False), 'minio_only': go(['minio'], False),
                  'deny': go(['minio', 'nvstx'], True),
                  'fits_100': go(['minio', 'nvstx'], False, cap_min=100),
                  'late_100': go(['minio', 'nvstx'], False, cap_min=100, cap_start=-1200.0),
                  'short_90': go(['minio', 'nvstx'], False, cap_min=90), 'future': future}))"#;
    let r = py(&code.replace("D_PATH", &format!("{d:?}")));
    let m = 64 << 20;
    let p = &r["preserve"];
    assert_eq!(
        p["calls"],
        json!([
            ["L", "pre"],
            ["L2", "pre"],
            ["tier", 1, [["get", m, 32]], 10, ["minio", "nvstx"]],
            ["tier", 1, [["put", m, 32]], 10, ["nvstx"]]
        ]),
        "{r}"
    );
    assert_eq!(p["arms"], json!(["minio", "nvstx"]), "arms restored: {r}");
    assert_eq!(p["step_p"], json!(true));
    assert_eq!(p["L"], json!([10.0, [10.0, 10.0]]));
    assert!(p["cuts"].as_array().unwrap().contains(&json!("profile")));
    assert_eq!(p["nodata"], Value::Null);
    let mo = &r["minio_only"]["calls"];
    assert_eq!(mo.as_array().unwrap().len(), 3, "GET only, no PUT: {r}");
    let dn = &r["deny"];
    assert_eq!(
        dn["calls"],
        json!([
            ["L", "pre"],
            ["L2", "pre"],
            ["tier", 1, [["get", m, 32]], 10, ["minio", "nvstx"]],
            ["stop", "minio"],
            ["stop", "nvstx"]
        ]),
        "{r}"
    );
    assert!(
        dn["steps"]
            .as_array()
            .unwrap()
            .contains(&json!("cap watchdog")),
        "{r}"
    );
    // Feasibility: §4's work (L 2 + (an arm's own steps 4.7 + GET 11.6 + a GET re-run 11.6) × 2 + PUT 19.3 = 77.1 min)
    // above the 20 min closing reserve. The re-run and the per-arm steps are budgeted since the Step P session of
    // 7 Nov 2026, whose MinIO GET re-run left no time for the nv-stx PUT.
    // PRESERVE: a 100 min cap counted from the driver's start leaves 80 min, so Step P runs.
    assert_eq!(r["fits_100"]["calls"].as_array().unwrap().len(), 4, "{r}");
    assert_eq!(r["fits_100"]["nodata"], Value::Null, "{r}");
    // DENY: the same cap counted from a launch 20 min earlier (`cap_start_unix`) leaves 60 min, and a 90 min cap from
    // the driver's start leaves 70: nothing timed runs, and the session is NoData with the figures.
    for k in ["late_100", "short_90"] {
        assert_eq!(r[k]["calls"], json!([]), "{k}: {r}");
        let why = r[k]["nodata"].as_str().unwrap_or_default();
        assert!(
            why.starts_with("Step P does not fit the cap") && why.contains("77.1 min needed"),
            "{k}: {r}"
        );
    }
    assert!(
        r["late_100"]["nodata"]
            .as_str()
            .unwrap()
            .contains("60.0 min left"),
        "{r}"
    );
    // A cap start in the future would lengthen the cap: refused.
    assert!(
        r["future"]
            .as_str()
            .unwrap()
            .starts_with("cap_start_unix must be"),
        "{r}"
    );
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

/// The bed session's nv-stx arm is brought up by `bed-meta.py bring-up` on the storage host (the helper the precheck's
/// object row shares, agreed with nv-stx2 on 6 November 2026), then started by the launcher. A recording transport
/// answers bring-up, the digests it recorded and `seed.json`; no host is touched.
/// - **PRESERVE:** bring-up runs on the storage host with the bed directory, `drives[0]` as the pool, this session's
///   server leaf, the bucket `d36`, the default trust domain and no builder marker, and then the launcher's `start`.
///   The client's credential is the seeded access key ID with the session's S3 secret, in a 0600 file. It is put on the
///   client and chmod 600 there. The secret is on no argv.
/// - **DENY:** each of these makes the arm NoData naming why, and the launcher never starts; none leaves a client
///   credential:
///   - bring-up fails;
///   - a recorded digest is not that of the binary the precheck bound (A3.1, against the test's own sha256);
///   - the directory was seeded with another bucket;
///   - preflight could not stage a secret (bring-up does not run).
/// - **warp (the XO lifted T1-37 gap 2):** the nv-stx warp oracle runs from the client host, by name, with the seeded
///   credential, in the seeded bucket `d36` under each op's own prefix. The by-name gate's DENY half (a name that
///   does not resolve is NoData) is `the_bed_certificate_names_the_s3_endpoint_and_clients_send_it`.
#[test]
fn the_nvstx_arm_is_brought_up_by_bed_meta_and_binds_the_precheck_binaries() {
    let d = scratch("nvstx-bringup");
    let r = py(&format!(
        r##"
import hashlib, os, stat
import t1_bed, t1_bed_run
D = {d:?}
class T:
    def __init__(self, case): self.case, self.calls, self.puts = case, [], []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]; self.calls.append([h] + a)
        if any(x.endswith('bed-meta.py') for x in a) and 'bring-up' in a:
            if self.case == 'fails': return 1, '', 'bed-meta: PD + TiKV not healthy within 120 s: no store Up\n'
            return 0, 'bed-meta: up\n{{"arm_env": "x"}}\n', ''
        if a[:1] == ['cat'] and a[1].endswith('.sha256'):
            role = os.path.basename(a[1])[:-len('.sha256')]
            want = hashlib.sha256(open(os.path.join(D, role), 'rb').read()).hexdigest()
            return 0, ('0' * 64 if self.case == 'sha' and role == 'lb' else want) + '\n', ''
        if a[:1] == ['cat'] and a[1].endswith('seed.json'):
            b = 'bed-goal1' if self.case == 'bucket' else 'd36'
            return 0, json.dumps({{'credential': {{'access_key_id': 'NXSEEDED'}}, 'bucket': {{'name': b}}}}), ''
        return 0, '', ''
    def put(self, h, src, dst): self.puts.append([h, dst])
    def get(self, *a): pass
for n, body in (('lb', 'LB-BYTES'), ('storage', 'ST-BYTES')):
    open(os.path.join(D, n), 'w').write(body)
fd = os.open(os.path.join(D, 'nvstx-s3-test-secret-1'), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, b'SESSION-S3-SECRET\n'); os.close(fd)
cfg = {{'hosts': {{'storage': {{'alias': 'st'}}, 'client': {{'alias': 'cl'}}}}, 'outbox': os.path.join(D, 'ob'),
       'run_dir': D, 'remote_dir': os.path.join(D, 'rem'), 'bindir': os.path.join(D, 'bin'), 'profile': 'rehearsal',
       'arms': ['nvstx'], 'drives': ['/x/d1', '/x/d2'], 'nvstx_launcher': '/opt/nvstx-launcher.sh',
       'nvstx_binary': os.path.join(D, 'lb'), 'nvstx_storage_binary': os.path.join(D, 'storage')}}
out = {{}}
creds = os.path.join(D, 'nvstx.creds')
for case in ('ok', 'fails', 'sha', 'bucket', 'secret'):
    if os.path.exists(creds): os.remove(creds)
    t = T(case); s = t1_bed.Session('rehearsal', cfg, transport=t); r = t1_bed_run.Run(s)
    if case == 'secret':
        r.nvstx_error = 'the SSM value /nottracked/nv-stx/bed/dev-t1/cp019-token-root-1 could not be read (rc 1)'
    ok, why = r.arm_start('nvstx')
    bu = [c for c in t.calls if 'bring-up' in c]
    out[case] = {{'ok': ok, 'why': why, 'bringup': bu[0] if bu else None,
                 'start': [c for c in t.calls if c[1:3] == ['/opt/nvstx-launcher.sh', 'start']],
                 'creds': open(creds).read() if os.path.exists(creds) else None,
                 'creds_mode': oct(stat.S_IMODE(os.stat(creds).st_mode)) if os.path.exists(creds) else None,
                 'puts': t.puts, 'chmod_client': [c for c in t.calls if c[0] == 'cl' and c[1:3] == ['chmod', '600']],
                 'secret_on_argv': any('SESSION-S3-SECRET' in x for c in t.calls for x in c)}}
t = T('ok'); s = t1_bed.Session('rehearsal', cfg, transport=t); r = t1_bed_run.Run(s)
r.missing = {{}}; r.object_ok = {{'nvstx': (True, 'green')}}
s.session['s3_name_resolution'] = {{'ok': True}}  # the client resolves the name to the storage host
r.oracle()
warp = [c for c in t.calls if any(x.endswith('warp_glue.py') for x in c)]
pick = lambda c, f: c[c.index(f) + 1] if f in c else None
out['warp'] = [[c[0], pick(c, '--creds'), pick(c, '--host'), pick(c, '--bucket'), pick(c, '--prefix')] for c in warp]
out['warp_step'] = [[e['step'], e['decision']] for e in s.ledger if e['step'].startswith('oracle warp')]
print(json.dumps(out))
"##
    ));
    let rem = d.join("rem").display().to_string();
    let ok = &r["ok"];
    assert_eq!(ok["ok"], true, "{r}");
    let bu: Vec<&str> = ok["bringup"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(bu[0], "st", "bring-up runs on the storage host: {bu:?}");
    assert!(
        bu.iter().any(|x| x.ends_with("tools/bed/bed-meta.py")),
        "{bu:?}"
    );
    let arg = |f: &str| bu[bu.iter().position(|x| *x == f).unwrap() + 1];
    // #808: the session's bring-up waits until TiKV serves a write and read
    assert!(bu.contains(&"--require-serves"), "{bu:?}");
    let dir = d.display().to_string();
    for (flag, want) in [
        ("--dir", format!("{rem}/nvstx-bed")),
        ("--tools", format!("{dir}/bin")),
        ("--lb", format!("{dir}/lb")),
        ("--storage", format!("{dir}/storage")),
        (
            "--admission-tool",
            format!("{dir}/bin/bed-admission-fixtures"),
        ),
        ("--pool-init", format!("{dir}/bin/bed-pool-init")),
        ("--pool-mount", "/x/d1".to_owned()),
        ("--remote-dir", rem.clone()),
        ("--listen", "127.0.0.1:19000".to_owned()),
        ("--s3-name", "t1-s3.nvstx.internal".to_owned()),
        ("--s3-cert", format!("{rem}/pki/server.crt")),
        ("--s3-key", format!("{rem}/pki/server.key")),
        ("--bucket", "d36".to_owned()),
        ("--trust-domain", "dev-t1".to_owned()),
        ("--life-h", "3.0".to_owned()),
        ("--lane", String::new()),
        ("--cache", format!("{rem}/tikv-pd")),
    ] {
        assert_eq!(arg(flag), want, "{flag}: {bu:?}");
    }
    assert_eq!(
        ok["start"],
        json!([[
            "st",
            "/opt/nvstx-launcher.sh",
            "start",
            "--remote-dir",
            rem.as_str()
        ]]),
        "{r}"
    );
    assert_eq!(
        ok["creds"],
        "access_key_id=NXSEEDED\nsecret_access_key=SESSION-S3-SECRET\n"
    );
    assert_eq!(ok["creds_mode"], "0o600", "{r}");
    assert_eq!(
        ok["puts"],
        json!([["cl", format!("{rem}/nvstx.creds")]]),
        "{r}"
    );
    assert_eq!(
        ok["chmod_client"],
        json!([["cl", "chmod", "600", format!("{rem}/nvstx.creds")]]),
        "{r}"
    );
    for (case, want) in [
        (
            "fails",
            "bed-meta bring-up rc 1: bed-meta: PD + TiKV not healthy within 120 s: no store Up; NoData",
        ),
        (
            "sha",
            "A3.1: the lb binary bring-up armed is not the one the precheck bound; NoData",
        ),
        (
            "bucket",
            "the bed directory was seeded with bucket 'bed-goal1', not d36; NoData",
        ),
        (
            "secret",
            "the SSM value /nottracked/nv-stx/bed/dev-t1/cp019-token-root-1 could not be read (rc 1); NoData",
        ),
    ] {
        let c = &r[case];
        assert_eq!(c["ok"], false, "{case}: {r}");
        assert_eq!(c["why"], want, "{case}: {r}");
        assert_eq!(c["start"], json!([]), "{case}: the launcher started: {r}");
        assert_eq!(
            c["creds"],
            Value::Null,
            "{case}: a credential was made: {r}"
        );
        assert_eq!(c["puts"], json!([]), "{case}: a credential was put: {r}");
    }
    assert_eq!(r["secret"]["bringup"], Value::Null, "{r}");
    for case in ["ok", "fails", "sha", "bucket", "secret"] {
        assert_eq!(r[case]["secret_on_argv"], false, "{case}: {r}");
    }
    // warp runs on nv-stx (XO lifted T1-37 gap 2): from the client, by name, with the seeded credential, in the one
    // seeded bucket under each op's own prefix
    let creds = format!("{rem}/nvstx.creds");
    assert_eq!(
        r["warp"],
        json!([
            ["cl", creds, "t1-s3.nvstx.internal:19000", "d36", "d36-put"],
            ["cl", creds, "t1-s3.nvstx.internal:19000", "d36", "d36-get"]
        ]),
        "{r}"
    );
    assert_eq!(r["warp_step"], json!([["oracle warp nvstx", "run"]]), "{r}");
    std::fs::remove_dir_all(d).unwrap();
}

/// The nv-stx arm's three bed secrets (bed-meta's precondition) reach `<remote_dir>/nvstx-bed/secrets/` as 0600 files.
/// A stub `ssm-secrets.py` records its argv, and a recording transport reads what is put.
/// - **PRESERVE (bed):** a previous session's bed directory is cleared first (launcher `stop`, `bed-meta reset`,
///   `down`, remove). Then each secret is read from SSM by name (`get /nottracked/nv-stx/bed/<nvstx_trust_domain>/<name>
///   --out -`), put under `secrets/` and chmod 600 there. No value is on any argv. The seal key and the token root are
///   gone from the run dir; the S3 secret stays there, 0600, for the client's credential.
/// - **PRESERVE (rehearsal):** no SSM read; the values are minted in the seed tool's forms (64 lowercase hex for the two
///   keys; the S3 secret is the 40-character base64 of 30 bytes).
/// - **DENY:** an SSM read that fails, or that prints nothing, returns the reason naming the parameter (the arm is then
///   NoData, `the_nvstx_arm_is_brought_up_by_bed_meta_and_binds_the_precheck_binaries`). Nothing is put, and the
///   keys already read are still removed from the run dir.
#[test]
fn the_nvstx_secrets_are_staged_by_ssm_name_and_never_on_argv() {
    let d = scratch("nvstx-secrets");
    let r = py(&format!(
        r##"
import base64, os, re, stat
import t1_bed, t1_bed_run
D = {d:?}
stub = os.path.join(D, 'ssm_stub.py')
open(stub, 'w').write('import os, sys\n'
    'open(os.environ["SSM_ARGV"], "a").write(" ".join(sys.argv[1:]) + "\\n")\n'
    'name = sys.argv[2].rsplit("/", 1)[-1]\n'
    'if name == os.environ.get("SSM_FAIL"): raise SystemExit(1)\n'
    'if name != os.environ.get("SSM_EMPTY"): sys.stdout.write("VALUE-" + name + "\\n")\n')
class T:
    def __init__(self): self.calls, self.puts = [], []
    def run(self, h, argv, timeout=0, env=None):
        self.calls.append([str(x) for x in argv]); return 0, '', ''
    def put(self, h, src, dst): self.puts.append([dst, open(src).read()])
    def get(self, *a): pass
out = {{}}
for case, mode, env in (('bed', 'bed', {{}}), ('fail', 'bed', {{'SSM_FAIL': 'cp019-token-root-1'}}),
                        ('empty', 'bed', {{'SSM_EMPTY': 's3-credential-seal-1'}}), ('rehearsal', 'rehearsal', {{}})):
    rd = os.path.join(D, case); os.makedirs(rd)
    os.environ['SSM_ARGV'] = os.path.join(rd, 'ssm-argv')
    for k in ('SSM_FAIL', 'SSM_EMPTY'): os.environ.pop(k, None)
    os.environ.update(env)
    cfg = {{'hosts': {{'storage': {{'alias': 'st'}}, 'client': {{'alias': 'cl'}}}}, 'outbox': os.path.join(rd, 'ob'),
           'run_dir': rd, 'remote_dir': os.path.join(rd, 'rem'), 'bindir': rd, 'profile': 'rehearsal',
           'arms': ['nvstx'], 'ssm_tool': stub, **({{'nvstx_trust_domain': 'dev-x9'}} if case == 'bed' else {{}})}}
    t = T(); r = t1_bed_run.Run(t1_bed.Session(mode, cfg, transport=t))
    err = r.nvstx_secrets()
    local = {{n: os.path.join(rd, 'nvstx-' + n) for n in t1_bed_run.NVSTX_SECRETS}}
    sec = local['s3-test-secret-1']
    calls = [' '.join(c) for c in t.calls]
    first = lambda pred: next((i for i, c in enumerate(t.calls) if pred(c)), None)
    out[case] = {{'err': err, 'puts': t.puts, 'calls': t.calls,
                 'ssm': open(os.environ['SSM_ARGV']).read().splitlines() if os.path.exists(os.environ['SSM_ARGV']) else [],
                 'keys_left': [n for n in ('s3-credential-seal-1', 'cp019-token-root-1') if os.path.exists(local[n])],
                 'secret': open(sec).read() if os.path.exists(sec) else None,
                 'secret_mode': oct(stat.S_IMODE(os.stat(sec).st_mode)) if os.path.exists(sec) else None,
                 'on_argv': any('VALUE-' in c for c in calls),
                 'order': [first(lambda c: c[1:2] == ['stop']), first(lambda c: 'reset' in c),
                           first(lambda c: 'down' in c), first(lambda c: c[:2] == ['rm', '-rf']),
                           first(lambda c: c[:1] == ['mkdir'])],
                 'forms': [bool(re.fullmatch('[0-9a-f]{{64}}', v)) if n != 's3-test-secret-1'
                           else len(v) == 40 and len(base64.b64decode(v, validate=True)) == 30
                           for n, v in ((p[0].rsplit('/', 1)[-1], p[1]) for p in t.puts)]}}
print(json.dumps(out))
"##
    ));
    let names = [
        "s3-credential-seal-1",
        "cp019-token-root-1",
        "s3-test-secret-1",
    ];
    let b = &r["bed"];
    assert_eq!(b["err"], Value::Null, "{r}");
    assert_eq!(
        b["ssm"],
        json!(
            names
                .iter()
                .map(|n| format!("get /nottracked/nv-stx/bed/dev-x9/{n} --out -"))
                .collect::<Vec<_>>()
        ),
        "{r}"
    );
    let bed_rem = d.join("bed/rem/nvstx-bed").display().to_string();
    assert_eq!(
        b["puts"],
        json!(
            names
                .iter()
                .map(|n| json!([format!("{bed_rem}/secrets/{n}"), format!("VALUE-{n}\n")]))
                .collect::<Vec<_>>()
        ),
        "{r}"
    );
    let mut chmod = vec![json!("chmod"), json!("600")];
    chmod.extend(
        names
            .iter()
            .map(|n| json!(format!("{bed_rem}/secrets/{n}"))),
    );
    assert!(
        b["calls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.as_array().unwrap() == &chmod),
        "the three secrets chmod 600: {r}"
    );
    // the previous session's directory is cleared (stop, reset, down, remove) before the new one is made
    let order: Vec<u64> = b["order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i.as_u64().expect("every clearing step ran"))
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}: {r}");
    assert!(
        b["calls"].as_array().unwrap().iter().any(|c| c
            .as_array()
            .unwrap()
            .windows(2)
            .any(|w| w[0] == "--dir" && w[1] == bed_rem.as_str())),
        "bed-meta names the bed directory: {r}"
    );
    assert_eq!(b["keys_left"], json!([]), "{r}");
    assert_eq!(b["secret"], "VALUE-s3-test-secret-1\n", "{r}");
    assert_eq!(b["secret_mode"], "0o600", "{r}");
    for (case, param, rc) in [
        ("fail", "cp019-token-root-1", 1),
        ("empty", "s3-credential-seal-1", 0),
    ] {
        let c = &r[case];
        assert_eq!(
            c["err"],
            format!(
                "the SSM value /nottracked/nv-stx/bed/dev-t1/{param} could not be read (rc {rc})"
            ),
            "{case}: {r}"
        );
        assert_eq!(c["puts"], json!([]), "{case}: a secret was put: {r}");
        assert_eq!(
            c["keys_left"],
            json!([]),
            "{case}: a key stayed in the run dir: {r}"
        );
    }
    let h = &r["rehearsal"];
    assert_eq!(h["err"], Value::Null, "{r}");
    assert_eq!(h["ssm"], json!([]), "rehearsal reads no SSM: {r}");
    assert_eq!(h["forms"], json!([true, true, true]), "{r}");
    assert_eq!(h["keys_left"], json!([]), "{r}");
    assert_eq!(h["secret_mode"], "0o600", "{r}");
    for case in ["bed", "fail", "empty", "rehearsal"] {
        assert_eq!(r[case]["on_argv"], false, "{case}: a value on argv: {r}");
    }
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

/// The nv-stx arm's closing removes its pool, which lies on `drives[0]` outside the bed directory (review H1: a pool
/// left behind is inherited by the next session on the host under a new identity, and storage refuses it after
/// READY, a false red). The real `bed-meta.py reset` runs through LocalTransport on a scratch bed; the filesystem is
/// the oracle.
/// - **PRESERVE:** teardown removes `<drive>/nv-stx` (a real directory holding `POOL.desc`) and the bed directory,
///   keeps MinIO's `<drive>/minio` and the mount, and records `reset_rc` 0.
/// - **DENY:** a pool entry that is a symlink is refused by `reset` (`reset_rc` 1), and its target survives; the bed
///   directory is still removed.
#[test]
fn the_nvstx_teardown_resets_the_pool_before_removing_the_bed() {
    let d = scratch("nvstx-teardown");
    let r = py(&format!(
        r##"
import os, stat
import t1_bed, t1_bed_run
D = {d:?}
launcher = os.path.join(D, 'launcher.sh')
open(launcher, 'w').write('#!/bin/sh\nexit 0\n'); os.chmod(launcher, 0o755)
out = {{}}
for case in ('pool', 'symlink'):
    rd = os.path.join(D, case); rem = os.path.join(rd, 'rem'); bed = os.path.join(rem, 'nvstx-bed')
    drive = os.path.join(rd, 'drive')
    os.makedirs(os.path.join(bed, 'secrets')); os.makedirs(os.path.join(drive, 'minio'))
    open(os.path.join(drive, 'minio', 'keep'), 'w').write('minio')
    open(os.path.join(bed, 'secrets', 's3-test-secret-1'), 'w').write('x')
    pool = os.path.join(drive, 'nv-stx')
    if case == 'pool':
        os.makedirs(pool); open(os.path.join(pool, 'POOL.desc'), 'w').write('d'); open(os.path.join(pool, 'seg-0'), 'w').write('s')
        target = None
    else:
        target = os.path.join(rd, 'elsewhere'); os.makedirs(target)
        open(os.path.join(target, 'POOL.desc'), 'w').write('d'); os.symlink(target, pool)
    json.dump({{'pool_mount': drive, 'remote_dir': rem}}, open(os.path.join(bed, 'arm.json'), 'w'))
    cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(rd, 'ob'),
           'run_dir': rd, 'remote_dir': rem, 'bindir': rd, 'profile': 'rehearsal', 'arms': ['nvstx'],
           'drives': [drive], 'nvstx_launcher': launcher}}
    r = t1_bed_run.Run(t1_bed.Session('rehearsal', cfg))  # LocalTransport: the real bed-meta.py runs
    res = r.nvstx_teardown()
    out[case] = {{'reset_rc': res['reset_rc'], 'down_rc': res['down_rc'], 'pool_left': os.path.lexists(pool),
                 'bed_left': os.path.lexists(bed), 'minio_kept': os.path.isfile(os.path.join(drive, 'minio', 'keep')),
                 'target_kept': os.path.isfile(os.path.join(target, 'POOL.desc')) if target else None}}
print(json.dumps(out))
"##
    ));
    assert_eq!(
        r["pool"],
        json!({"reset_rc": 0, "down_rc": 0, "pool_left": false, "bed_left": false, "minio_kept": true,
               "target_kept": null}),
        "{r}"
    );
    let s = &r["symlink"];
    assert_eq!(s["reset_rc"], 1, "a symlinked pool is refused: {r}");
    assert_eq!(s["target_kept"], true, "the symlink's target survives: {r}");
    assert_eq!(s["minio_kept"], true, "{r}");
    assert_eq!(s["bed_left"], false, "{r}");
    std::fs::remove_dir_all(d).unwrap();
}

/// Per-tier pool usage (XO GO, 6 November 2026, with bed-pool-init's RESERVED_TO raise): before the nv-stx arm's
/// pool is reset, the run records `<pool_mount>/nv-stx`'s bytes and `.seg` count in `session["pool_usage"]`.
/// LocalTransport on a scratch drive; the files written here are the oracle.
/// - **PRESERVE:** three segments counted, a non-segment file not counted, and MinIO's 1 MiB beside the pool on the
///   same drive left out of the bytes.
/// - **DENY:** no arm.json gives None for both (never 0), and the MinIO arm records nothing.
#[test]
fn the_nvstx_pool_usage_is_recorded_before_each_reset() {
    let d = scratch("pool-usage");
    let r = py(&format!(
        r##"
import os
import t1_bed, t1_bed_run
D = {d:?}
rem = os.path.join(D, 'rem'); bed = os.path.join(rem, 'nvstx-bed'); drive = os.path.join(D, 'drive')
segs = os.path.join(drive, 'nv-stx', 'a', 'ab', 'cd' * 16, 's', '01')
os.makedirs(segs); os.makedirs(os.path.join(drive, 'minio')); os.makedirs(bed)
for i in range(3):
    open(os.path.join(segs, f'{{i:032x}}.seg'), 'wb').write(b'x' * 1000)
open(os.path.join(drive, 'nv-stx', 'POOL.desc'), 'wb').write(b'd' * 10)
open(os.path.join(drive, 'minio', 'big'), 'wb').write(b'm' * (1 << 20))
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(D, 'ob'),
       'run_dir': D, 'remote_dir': rem, 'bindir': D, 'profile': 'rehearsal', 'arms': ['nvstx'], 'drives': [drive]}}
r = t1_bed_run.Run(t1_bed.Session('rehearsal', cfg))
r.pool_usage('tier 1', 'nvstx')
json.dump({{'pool_mount': drive, 'remote_dir': rem}}, open(os.path.join(bed, 'arm.json'), 'w'))
r.pool_usage('tier 2', 'nvstx')
r.pool_usage('tier 2', 'minio')
print(json.dumps(r.s.session.get('pool_usage')))
"##
    ));
    let u = r.as_array().expect("pool_usage is a list");
    assert_eq!(
        u.len(),
        2,
        "one entry per nv-stx reset, none for minio: {r}"
    );
    assert_eq!(
        u[0],
        json!({"tier": "tier 1", "arm": "nvstx", "pool_bytes": null, "segments": null}),
        "no arm.json is no data, never 0: {r}"
    );
    assert_eq!(u[1]["segments"], 3, "{r}");
    let b = u[1]["pool_bytes"].as_u64().expect("bytes read");
    assert!(
        (3010..(1 << 20)).contains(&b),
        "the pool's files counted, MinIO's 1 MiB beside it not: {b}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// D37 fairness (XO ruling, 6 November 2026, review M1): stopping the nv-stx arm also takes its PD + TiKV down
/// (`bed-meta.py down --dir <bed>`, after the launcher's stop), so they never run during MinIO's tiers; the next start's
/// bring-up runs `up` again. A recording transport; no host touched.
/// - **DENY:** a failing `down` makes the stop fail (A3.6: an arm never left running between arms or tiers).
/// - **PRESERVE:** a good `down` stops the arm; MinIO's stop never calls bed-meta.
#[test]
fn stopping_the_nvstx_arm_takes_its_pd_and_tikv_down() {
    let d = scratch("nvstx-stop-down");
    let r = py(&format!(
        r##"
import os
import t1_bed, t1_bed_run
D = {d:?}
V = {{'down_rc': 0}}
class T:
    def __init__(self): self.ops = []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]
        for tool, tag in (('bed-meta.py', 'bed-meta'), ('minio-baseline.sh', 'minio')):
            if any(x.endswith(tool) for x in a):
                sub = a[[i for i, x in enumerate(a) if x.endswith(tool)][0] + 1]
                if tag == 'bed-meta':
                    self.ops.append([tag, sub, a[a.index('--dir') + 1], timeout])
                    return (V['down_rc'] if sub == 'down' else 0), '', ''
                self.ops.append([tag, sub]); return 0, '', ''
        if a[0].endswith('launcher.sh'): self.ops.append(['launcher', a[1]])
        return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(D, 'ob'), 'run_dir': D,
       'remote_dir': os.path.join(D, 'rem'), 'bindir': D, 'profile': 'rehearsal', 'arms': ['minio', 'nvstx'],
       'drives': [os.path.join(D, 'd1')], 'nvstx_launcher': os.path.join(D, 'launcher.sh')}}
out = {{}}
for case, rc in (('ok', 0), ('down_fails', 1)):
    V['down_rc'] = rc; t = T(); r = t1_bed_run.Run(t1_bed.Session('rehearsal', cfg, transport=t))
    o = {{'bed': r.nvstx_bed, 'nvstx': r.arm_stop('nvstx'), 'ops_nvstx': list(t.ops)}}
    t.ops.clear()
    o['minio'] = r.arm_stop('minio'); o['ops_minio'] = list(t.ops)
    out[case] = o
print(json.dumps(out))
"##
    ));
    for case in ["ok", "down_fails"] {
        let c = &r[case];
        let bed = c["bed"].as_str().unwrap();
        assert_eq!(
            c["ops_nvstx"],
            json!([["launcher", "stop"], ["bed-meta", "down", bed, 120]]),
            "{case}: the launcher's stop, then PD + TiKV down in the arm's own bed: {r}"
        );
        assert_eq!(c["minio"], true, "{case}: {r}");
        assert_eq!(
            c["ops_minio"],
            json!([["minio", "stop"]]),
            "{case}: MinIO's stop never touches bed-meta: {r}"
        );
    }
    assert_eq!(r["ok"]["nvstx"], true, "{r}");
    assert_eq!(
        r["down_fails"]["nvstx"], false,
        "a failed down is a failed stop: {r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// #762's review M1 (XO ruling, 6 November 2026): a failed nv-stx start stops the arm, so a bring-up that got as far as
/// `up` (PD + TiKV running) never leaves them running into MinIO's next tier. A recording transport; no host touched.
/// - **DENY:** a failed bring-up and a failed launcher `start` each end with the launcher's `stop` and `bed-meta down`.
/// - **PRESERVE:** a good start stops nothing; MinIO's failed start never calls bed-meta.
#[test]
fn a_failed_nvstx_start_takes_its_pd_and_tikv_down() {
    let d = scratch("nvstx-start-fails");
    let r = py(&format!(
        r##"
import os
import t1_bed, t1_bed_run
D = {d:?}
V = {{}}
class T:
    def __init__(self): self.ops = []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]
        for tool, tag in (('bed-meta.py', 'bed-meta'), ('minio-baseline.sh', 'minio')):
            if any(x.endswith(tool) for x in a):
                sub = a[[i for i, x in enumerate(a) if x.endswith(tool)][0] + 1]
                self.ops.append(tag + ' ' + sub)
                return (1 if (tag, sub) == ('minio', 'start') else 0), '', ''
        if a[0].endswith('launcher.sh'):
            self.ops.append('launcher ' + a[1])
            return (1 if a[1] == 'start' and V['start_fails'] else 0), '', ''
        return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
for n in ('lb', 'st'): open(os.path.join(D, n), 'w').write(n)
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(D, 'ob'), 'run_dir': D,
       'remote_dir': os.path.join(D, 'rem'), 'bindir': D, 'profile': 'rehearsal', 'arms': ['minio', 'nvstx'],
       'drives': [os.path.join(D, 'd1')], 'nvstx_launcher': os.path.join(D, 'launcher.sh'),
       'nvstx_binary': os.path.join(D, 'lb'), 'nvstx_storage_binary': os.path.join(D, 'st')}}
out = {{}}
for case, up_ok, start_fails in (('bring-up fails', False, False), ('start fails', True, True), ('good', True, False)):
    V['start_fails'] = start_fails
    t1_bed_run.Run.nvstx_bring_up = lambda self, up_ok=up_ok: (up_ok, 'stub bring-up')
    t = T(); r = t1_bed_run.Run(t1_bed.Session('rehearsal', cfg, transport=t))
    ok, why = r.arm_start('nvstx')
    out[case] = {{'ok': ok, 'ops': list(t.ops)}}
t = T(); r = t1_bed_run.Run(t1_bed.Session('rehearsal', cfg, transport=t))
out['minio fails'] = {{'ok': r.arm_start('minio')[0], 'ops': [o for o in t.ops if o.startswith('bed-meta')]}}
print(json.dumps(out))
"##
    ));
    assert_eq!(
        r["bring-up fails"],
        json!({"ok": false, "ops": ["launcher stop", "bed-meta down"]}),
        "a failed bring-up stops the arm and takes PD + TiKV down: {r}"
    );
    assert_eq!(
        r["start fails"],
        json!({"ok": false, "ops": ["launcher start", "launcher stop", "bed-meta down"]}),
        "a failed start stops the arm and takes PD + TiKV down: {r}"
    );
    assert_eq!(
        r["good"],
        json!({"ok": true, "ops": ["launcher start"]}),
        "{r}"
    );
    assert_eq!(r["minio fails"], json!({"ok": false, "ops": []}), "{r}");
    std::fs::remove_dir_all(d).unwrap();
}

/// #762's review M2 (XO ruling, 6 November 2026): a SIGTERM during the session (a runner's timeout, a kill) goes
/// through `finish` like an exception: every arm stopped, closing with the nv-stx teardown, the pull with SHA256SUMS,
/// exit 3 naming it. The handler is the session's only: the previous one is back afterwards. Rehearsal, a recording
/// transport; the signal is the real one, sent to this process from inside the timed part.
/// - **DENY:** the SIGTERM ends the session as NO DATA, never a pass, and nothing timed runs after it.
/// - **PRESERVE:** the teardown and the pull still happen, and the process's SIGTERM handler is restored.
#[test]
fn a_sigterm_during_the_session_still_runs_closing_and_the_pull() {
    let d = scratch("t1-sigterm");
    let r = py(&format!(
        r##"
import os, shutil, signal, time
import t1_bed, t1_bed_run
D = {d:?}
class T:
    def __init__(self): self.ops = []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]; j = ' '.join(a)
        for tool, tag in (('bed-meta.py', 'bed-meta'), ('minio-baseline.sh', 'minio')):
            if any(x.endswith(tool) for x in a):
                self.ops.append(tag + ' ' + a[[i for i, x in enumerate(a) if x.endswith(tool)][0] + 1]); return 0, '', ''
        if a[0].endswith('launcher.sh'): self.ops.append('launcher ' + a[1])
        if 'warp_glue.py' in j or 's3-load' in j: self.ops.append('timed')
        return 0, '', ''
    def put(self, h, src, dst): shutil.copy(src, dst)
    def get(self, *a): pass
def pf(self):
    self.touched = True
    os.makedirs(self.rpath('out'), exist_ok=True)
    open(self.rpath('out', 'client.json'), 'w').write('{{}}')
    return True
def stages(self):
    self.t.ops.append('stages')
    os.kill(os.getpid(), signal.SIGTERM)
    time.sleep(5)  # the handler raises here; reaching the next line means it did not
    self.t.ops.append('after the signal')
t1_bed_run.Run.preflight = pf
t1_bed_run.Run.stages = stages
t1_bed_run.precheck = lambda mode, c: []
before = signal.getsignal(signal.SIGTERM)
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(D, 'ob'), 'run_dir': D,
       'remote_dir': os.path.join(D, 'rem'), 'bindir': D, 'profile': 'rehearsal', 'arms': ['minio', 'nvstx'],
       'drives': [os.path.join(D, 'd1')], 'cap_min': 600, 'nvstx_launcher': os.path.join(D, 'launcher.sh')}}
t = T(); s = t1_bed.Session('rehearsal', cfg, transport=t)
rc = t1_bed_run.run_session(s)
sums = os.path.join(s.out, 'SHA256SUMS')
print(json.dumps({{'rc': rc, 'ops': t.ops, 'steps': [[e['step'], e['decision'], e.get('note')] for e in s.ledger],
                  'sums': sorted(l.split('  ', 1)[1] for l in open(sums).read().splitlines() if l) if os.path.exists(sums) else None,
                  'restored': signal.getsignal(signal.SIGTERM) == before}}))
"##
    ));
    assert_eq!(r["rc"], 3, "a SIGTERM is NO DATA: {r}");
    let ops: Vec<&str> = r["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        !ops.contains(&"after the signal"),
        "the handler raised: {r}"
    );
    assert!(!ops.contains(&"timed"), "nothing timed after it: {r}");
    let at = |op: &str| ops.iter().position(|o| *o == op);
    assert!(at("stages") < at("minio stop"), "every arm stopped: {r}");
    for op in ["launcher stop", "bed-meta reset", "bed-meta down"] {
        assert!(at(op).is_some(), "the nv-stx teardown ran ({op}): {r}");
    }
    let exit = r["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e[0] == "exit")
        .unwrap_or_else(|| panic!("an exit step: {r}"));
    assert_eq!(exit[1], "NoData", "{r}");
    assert!(
        exit[2].as_str().unwrap().contains("Terminated: SIGTERM"),
        "{r}"
    );
    assert!(
        r["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e[0] == "pull" && e[1] == "checksummed"),
        "{r}"
    );
    let sums = r["sums"].as_array().unwrap();
    assert!(sums.contains(&json!("session.json")), "{r}");
    assert!(sums.contains(&json!("client.json")), "{r}");
    assert_eq!(
        r["restored"], true,
        "the previous SIGTERM handler is back: {r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// warp exits 0 and prints an average even when requests failed (nv-stx2's probe on b1, 6 November 2026: "* Average:
/// 29.32 MiB/s, 0.77 obj/s, 4 errors", rc 0). The oracle checks `t1_bed.warp_errors` beside the parse (XO launch
/// requirement). The fixtures are warp 1.3.1's report lines, as captured; a recording transport; no host touched.
/// - **DENY:** a report counting errors, or an `<ERROR>` line, makes that mix NoData with its count in
///   `session.json`'s `warp_errors`, never a score; the step closes rc 3 naming it.
/// - **PRESERVE:** a clean report is scored as before.
#[test]
fn a_warp_run_with_failed_requests_is_no_data_never_a_score() {
    let d = scratch("warp-errors");
    let r = py(&format!(
        r##"
import os
import t1_bed, t1_bed_run
D = {d:?}
OUT = {{}}
WARPS = []
class T:
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]
        if '--obj.size' in a:
            WARPS.append(a)
        if a[:1] == ['cat'] and '/warp-minio-' in a[1]:
            return 0, OUT['put' if a[1].endswith('-put.stdout') else 'get'], ''
        return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
# warp_glue's count line for a --debug run (T1-37 plan §2.3): every response 200
HTTP_OK = 'warp_glue: http {{"codes": {{}}, "status": {{"200": 240}}, "traces": 240}}\n'
HTTP_503 = 'warp_glue: http {{"codes": {{"IO_PUBLISH_CONFLICT": 3}}, "status": {{"200": 240, "503": 3}}, "traces": 243}}\n'
bare = 'Report: {{op}}. Concurrency: 32. Ran: 16s\n * Average: 931.58 MiB/s, 14.56 obj/s\n'
clean = lambda op: HTTP_OK + bare.format(op=op)
cases = {{
    'clean': (clean('PUT'), clean('GET')),
    # warp retried 3 SlowDowns silently: its report is clean, the count is not (DENY)
    'retried 503': (HTTP_503 + bare.format(op='PUT'), clean('GET')),
    # a scored run carries no count (no --debug): scored, its 5xx not measured (PRESERVE)
    'no count': (bare.format(op='PUT'), clean('GET')),
    'report errors': ('Report: PUT. Concurrency: 32. Ran: 16s\n * Average: 29.32 MiB/s, 0.77 obj/s, 4 errors\n',
                      clean('GET')),
    'error lines': (clean('PUT'),
                    'warp: <ERROR> GET d36/d36-get/x: 503 Service Unavailable\n'
                    'warp: <ERROR> GET d36/d36-get/y: 503 Service Unavailable\n' + clean('GET')),
}}
out = {{}}
for case, (put, get) in cases.items():
    OUT.update(put=put, get=get)
    rd = os.path.join(D, case.replace(' ', '-')); os.makedirs(rd)
    cfg = {{'hosts': {{'storage': {{'alias': 'l', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'l'}}}},
           'outbox': os.path.join(rd, 'ob'), 'run_dir': rd, 'remote_dir': os.path.join(rd, 'rem'), 'bindir': rd,
           'profile': 'rehearsal', 'arms': ['minio'], 'drives': ['/x/d1']}}
    s = t1_bed.Session('rehearsal', cfg, transport=T()); r = t1_bed_run.Run(s)
    r.missing, r.object_ok, r.object_row_ok = {{}}, {{'minio': (True, 'green')}}, True
    r.arm_start = lambda arm: (True, None); r.arm_health = lambda arm: True
    r.arm_empty = lambda arm: True; r.arm_stop = lambda arm: True
    rows = r.oracle()
    out[case] = {{'rows': sorted([w['mix'], round(w['warp_gb_per_s'], 3)] for w in rows),
                 'errors': s.session.get('warp_errors'),
                 'step': [[e.get('rc'), e.get('note')] for e in s.ledger if e['step'] == 'oracle warp minio'],
                 'http': [h['counts'] for h in s.session.get('warp_http', [])]}}
out['debug_in_scored_argv'] = [w for w in WARPS if '--debug' in w]
out['scored_runs'] = len(WARPS)
print(json.dumps(out))
"##
    ));
    let clean = &r["clean"];
    assert_eq!(
        clean["rows"].as_array().unwrap().len(),
        2,
        "both mixes scored: {r}"
    );
    assert_eq!(clean["errors"], Value::Null, "{r}");
    assert_eq!(clean["step"], json!([[0, null]]), "{r}");
    let rep = &r["report errors"];
    assert_eq!(
        rep["rows"].as_array().unwrap().len(),
        1,
        "only GET scored: {r}"
    );
    assert_eq!(rep["rows"][0][0], "get", "{r}");
    assert_eq!(rep["errors"][0]["mix"], "put", "{r}");
    assert_eq!(rep["errors"][0]["errors"], 4, "the report's count: {r}");
    assert_eq!(rep["step"][0][0], 3, "{r}");
    assert!(
        rep["step"][0][1]
            .as_str()
            .unwrap()
            .contains("warp PUT (4 failed requests): not scored"),
        "{r}"
    );
    let lines = &r["error lines"];
    assert_eq!(
        lines["rows"].as_array().unwrap().len(),
        1,
        "only PUT scored: {r}"
    );
    assert_eq!(lines["rows"][0][0], "put", "{r}");
    assert_eq!(lines["errors"][0]["mix"], "get", "{r}");
    assert_eq!(lines["errors"][0]["errors"], 2, "two <ERROR> lines: {r}");
    assert!(
        lines["errors"][0]["first"]
            .as_str()
            .unwrap()
            .contains("<ERROR>"),
        "{r}"
    );
    // pilot review HIGH (12 Nov 2026): --debug halves warp's 64 MiB PUT figure, so no scored run carries it
    assert!(r["scored_runs"].as_u64().unwrap() > 0, "{r}");
    assert_eq!(r["debug_in_scored_argv"], json!([]), "{r}");
    // a scored run has no count: both mixes score, the count recorded as None (not measured, never 0)
    let nc = &r["no count"];
    assert_eq!(nc["rows"].as_array().unwrap().len(), 2, "{r}");
    assert_eq!(nc["errors"], Value::Null, "{r}");
    assert_eq!(nc["http"][0], Value::Null, "{r}");
    // T1-37 plan §2.3: where a count is present, the 503s warp retried silently make the mix NoData (WARP_5XX_MAX 0);
    // the other mix still scores (PRESERVE)
    let c = &r["retried 503"];
    assert_eq!(c["rows"], json!([["get", 0.977]]), "only GET scored: {r}");
    assert_eq!(c["errors"][0]["mix"], "put", "{r}");
    assert!(
        c["errors"][0]["first"]
            .as_str()
            .unwrap()
            .contains("3 5xx responses"),
        "{r}"
    );
    assert_eq!(c["step"][0][0], 3, "{r}");
    std::fs::remove_dir_all(d).unwrap();
}

/// Review M3 (XO ruling, 6 November 2026): once preflight has touched a host, every exit runs closing (the nv-stx
/// teardown and the credential removal), the outbox, the analysis and the §9 pull with its SHA256SUMS: a plan that
/// cannot fit (NoData), a harness exception in the timed part, and a preflight refusal after staging. Each exits 3
/// with an `exit` NoData step naming why, and the warp oracle (a timed run) is skipped. A recording transport whose
/// `put` copies, so the pulled outbox is real; the real `t1_analyse.py` runs.
#[test]
fn every_exit_after_preflight_still_tears_down_and_pulls_the_outbox() {
    let d = scratch("t1-finish");
    let r = py(&format!(
        r##"
import os, shutil
import t1_bed, t1_bed_run
D = {d:?}
MODE = {{}}
class T:
    def __init__(self): self.ops = []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]; j = ' '.join(a)
        for tool, tag in (('bed-meta.py', 'bed-meta'), ('minio-baseline.sh', 'minio')):
            if any(x.endswith(tool) for x in a):
                self.ops.append(tag + ' ' + a[[i for i, x in enumerate(a) if x.endswith(tool)][0] + 1]); return 0, '', ''
        if a[0].endswith('launcher.sh'): self.ops.append('launcher ' + a[1])
        if 'warp_glue.py' in j or 's3-load' in j: self.ops.append('timed ' + j[:40])
        return 0, '', ''
    def put(self, h, src, dst): shutil.copy(src, dst)
    def get(self, *a): pass
def pf(self):
    self.touched = True
    os.makedirs(self.rpath('out'), exist_ok=True)
    open(self.rpath('out', 'client.json'), 'w').write('{{}}')
    fd = os.open(os.path.join(self.rd, 'nvstx.creds'), os.O_WRONLY | os.O_CREAT, 0o600); os.close(fd)
    if MODE['m'] == 'preflight-refused':
        self.s.step('preflight', decision='NoData', note='stub refusal after staging')
        return False
    return True
def stages(self):
    if MODE['m'] == 'exception': raise RuntimeError('boom')
t1_bed_run.Run.preflight = pf
t1_bed_run.Run.stages = stages
t1_bed_run.precheck = lambda mode, c: []
body0, oracle0 = t1_bed_run.sessions_body, t1_bed_run.Run.oracle
t1_bed_run.sessions_body = lambda r, s: None if MODE['m'] == 'oracle-interrupted' else body0(r, s)
def oracle(self):
    if MODE['m'] == 'oracle-interrupted': raise KeyboardInterrupt('operator')  # Ctrl-C during closing's warp
    return oracle0(self)
t1_bed_run.Run.oracle = oracle
out = {{}}
for m, cap in (('plan-nodata', 1), ('exception', 600), ('preflight-refused', 600), ('oracle-interrupted', 600)):
    MODE['m'] = m; rd = os.path.join(D, m)
    cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(rd, 'ob'),
           'run_dir': rd, 'remote_dir': os.path.join(rd, 'rem'), 'bindir': rd, 'profile': 'rehearsal',
           'arms': ['minio', 'nvstx'], 'drives': [os.path.join(rd, 'd1')], 'cap_min': cap,
           'nvstx_launcher': os.path.join(rd, 'launcher.sh')}}
    os.makedirs(rd)
    t = T(); s = t1_bed.Session('rehearsal', cfg, transport=t)
    rc = t1_bed_run.run_session(s)
    sums = os.path.join(s.out, 'SHA256SUMS')
    out[m] = {{'rc': rc, 'ops': t.ops, 'steps': [[e['step'], e['decision'], e.get('note')] for e in s.ledger],
              'sums': sorted(l.split('  ', 1)[1] for l in open(sums).read().splitlines() if l) if os.path.exists(sums) else None,
              'creds_left': os.path.exists(os.path.join(rd, 'nvstx.creds'))}}
print(json.dumps(out))
"##
    ));
    for m in [
        "plan-nodata",
        "exception",
        "preflight-refused",
        "oracle-interrupted",
    ] {
        let c = &r[m];
        assert_eq!(c["rc"], 3, "{m}: NO DATA: {r}");
        let steps: Vec<(String, String)> = c["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e[0].as_str().unwrap().to_owned(),
                    e[1].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect();
        let has = |step: &str, dec: &str| steps.iter().any(|(s, d)| s == step && d == dec);
        // an interrupted oracle is recorded as its own NoData step (the exit was not yet known to be NoData)
        let why = if m == "oracle-interrupted" {
            "oracle"
        } else {
            "exit"
        };
        assert!(has(why, "NoData"), "{m}: the exit names why: {r}");
        assert!(
            steps.iter().any(|(s, _)| s == "closing"),
            "{m}: closing ran: {r}"
        );
        assert!(has("pull", "checksummed"), "{m}: the §9 pull ran: {r}");
        let sums: Vec<&str> = c["sums"]
            .as_array()
            .unwrap_or_else(|| panic!("{m}: SHA256SUMS written: {r}"))
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for f in ["client.json", "session.json", "oracle.json"] {
            assert!(sums.contains(&f), "{m}: {f} pulled and summed: {r}");
        }
        let ops: Vec<&str> = c["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for op in ["launcher stop", "bed-meta reset", "bed-meta down"] {
            assert!(
                ops.contains(&op),
                "{m}: the nv-stx teardown ran ({op}): {r}"
            );
        }
        assert!(
            !ops.iter().any(|o| o.starts_with("timed")),
            "{m}: no timed run (warp oracle skipped): {r}"
        );
        assert_eq!(
            c["creds_left"], false,
            "{m}: the local credential is removed: {r}"
        );
    }
    let plan = &r["plan-nodata"]["steps"];
    assert!(
        plan.as_array()
            .unwrap()
            .iter()
            .any(|e| e[0] == "plan" && e[1] == "NoData"),
        "a 1-minute cap cannot hold the plan: {r}"
    );
    let oi: Vec<&str> = r["oracle-interrupted"]["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        oi.contains(&"minio stop"),
        "an interrupted oracle stops every arm (review H1 of this PR): {r}"
    );
    let ex = &r["exception"];
    let note = ex["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e[0] == "exit")
        .unwrap()[2]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(note.contains("RuntimeError: boom"), "{r}");
    let ops: Vec<&str> = ex["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let minio_stop = ops.iter().position(|o| *o == "minio stop");
    let reset = ops.iter().position(|o| *o == "bed-meta reset");
    assert!(
        minio_stop.is_some() && minio_stop < reset,
        "an exception stops every arm before closing: {r}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// B3's nv-stx arm: its S3 credential is `rd/nvstx.creds`, the one arm_start made from its bring-up's seed, copied to
/// the storage host only when it is a 0600 file, because the host copy is always chmod 600 and objcheck's own check
/// there would then pass whatever the workstation file was. A recording transport; no host touched.
/// - **DENY:** no `rd/nvstx.creds`, or a 0644 one: NO DATA naming the seeded credential; no file is put and objcheck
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
def creds(mode):\n\
\x20   p = os.path.join(d, 'nvstx.creds')\n\
\x20   if os.path.exists(p): os.remove(p)\n\
\x20   if mode is None: return\n\
\x20   fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, b'access_key_id=NXA\\nsecret_access_key=s\\n'); os.close(fd)\n\
\x20   os.chmod(p, mode)\n\
cfg = {{'hosts': {{'storage': {{'alias': 'l'}}, 'client': {{'alias': 'l'}}}}, 'outbox': os.path.join(d, 'ob'), 'run_dir': d, \
'remote_dir': os.path.join(d, 'rem'), 'bindir': d, 'profile': 'rehearsal', 'arms': ['nvstx'], 'drives': ['/x/d1'], \
'nvstx_launcher': '/opt/nvstx-launcher.sh'}}\n\
out = {{}}\n\
for case, extra in (('absent', None), ('loose', 0o644), ('private', 0o600), ('nopid', 0o600), \
('putfails', 0o600), ('onerole', 0o600)):\n\
\x20   creds(extra); extra = {{}}\n\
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
            "no seeded nv-stx S3 credential (rd/nvstx.creds, a 0600 file from bring-up)",
        ),
        (
            "loose",
            "no seeded nv-stx S3 credential (rd/nvstx.creds, a 0600 file from bring-up)",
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
import os, re, socket, ssl, subprocess, threading
import t1_bed, t1_bed_run
D = {d:?}
WARPOUT = False  # True only in the 'figures' case: the stub prints warp's report
MOUNT = ''  # findmnt's answer for drives[0] on the storage host ('' = not mounted)
class T:
    def __init__(self): self.calls = []
    def run(self, h, argv, timeout=0, env=None):
        a = [str(x) for x in argv]; self.calls.append(a)
        if a[:2] == ['sh', '-c'] and 'MemTotal' in a[2]: return 0, 'MemTotal: 1048576 kB', ''
        if a[:2] == ['sh', '-c'] and 'nv-stx-d35' in a[2]:  # the D35 idle hold: HOLD_RC != 0 = the dir is not ours
            if HOLD_RC: return HOLD_RC, '', ''
            if 'touch' in a[2]: self.held = True  # written again in the bed user's directory
            return (0 if getattr(self, 'held', True) else 1), '', ''  # cloud-init wrote it at boot
        if a == ['rm', '-f', t1_bed_run.D35_HOLD]: self.held = False; return 0, '', ''  # closing removes it
        if a[:1] == ['findmnt']:  # the data drive's mount: MOUNT is this case's findmnt answer
            return (0, MOUNT + '\n', '') if MOUNT else (1, '', '')
        if a[:1] == ['cat'] and a[1].endswith('minio.pid'): return 0, '4242\n', ''
        if a[:2] == ['getent', 'hosts']:  # the client's view of the name: GETENT is this case's answer(s), or none
            if GETENT == 'RC255':  # the client was not reached (ssh)
                return 255, '', ''
            addrs = [GETENT] if isinstance(GETENT, str) else (GETENT or [])
            return (0, ''.join(f'{{x}}       {{a[2]}}\n' for x in addrs), '') if addrs else (2, '', '')
        if any(x.endswith('warp_glue.py') for x in a): self.warp.append(a)
        if WARPOUT and a[:1] == ['cat'] and '/warp-nvstx-' in a[1]:  # warp 1.3.1's report for this op (the M6 positive)
            op = 'PUT' if a[1].endswith('-put.stdout') else 'GET'
            # with warp_glue's count line for the --debug run (T1-37 plan §2.3): every response 200
            return 0, ('warp_glue: http {{"codes": {{}}, "status": {{"200": 240}}, "traces": 240}}\n'
                       f'Report: {{op}}. Concurrency: 32\n * Average: 931.58 MiB/s, 14.56 obj/s\n'), ''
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
HOLD_RC = 0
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
    load = next(a for a in map(t1_bed_run.status_unwrapped, t.calls) if a and a[0].endswith('s3-load'))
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
    c = cfg(case, ssm_tool=stub, minio_creds_ssm_name='/nottracked/t1-test/not-used/minio-session')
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
with open(ok_stub, 'w') as f:  # accepts, and records how it was called and what file it was given (A2.2)
    f.write('import json, os, sys\na = sys.argv[1:]\nd = a[a.index("--dir") + 1]\np = os.path.join(d, a[1])\n'
            'json.dump({{"argv": a, "mode": oct(os.stat(p).st_mode & 0o777), '
            '"body": open(p).read().startswith("MINIO_ROOT_USER=")}}, '
            'open(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "push.json"), "w"))\n')
GETENT = '192.0.2.10'
c = cfg('sink', ssm_tool=ok_stub, minio_creds_ssm_name='/nottracked/t1-test/sink/minio-session')
c['hosts'] = {{'storage': {{'alias': 's', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'c'}}}}
t = T(); t.puts = []; s = t1_bed.Session('bed', c, transport=t); r = t1_bed_run.Run(s)
ok = r.preflight()
pki = os.path.join(c['run_dir'], 'pki')
hold = [a for a in t.calls if a[:2] == ['sh', '-c'] and 'nv-stx-d35' in a[2]]
sudo = [a for a in t.calls if 'sudo' in a]
t.calls = []
r.stage_c()
start = [a[2] for a in t.calls if a[:2] == ['sh', '-c'] and 's3-sink' in a[2]]
load = [a for a in map(t1_bed_run.status_unwrapped, t.calls) if a and a[0].endswith('s3-load')]
out['sink'] = {{'ok': ok, 'puts': sorted({{tuple(p) for p in t.puts if p[1].split('.')[0] in ('sink', 'server')}}),
                'start': start[0] if start else None,
                'host': load[0][load[0].index('--host') + 1] if load else None,
                'connect': load[0][load[0].index('--connect') + 1] if load else None,
                'san': subprocess.run(['openssl', 'x509', '-in', os.path.join(pki, 'sink.crt'), '-noout', '-ext',
                                       'subjectAltName'], capture_output=True, text=True).stdout.split('\n')[1].strip(),
                'hs_sink': handshake(pki, '127.0.0.1', 'sink'), 'hs_server': handshake(pki, '127.0.0.1')}}
pj = os.path.join(D, 'push.json')
out['sink']['push'] = json.load(open(pj)) if os.path.exists(pj) else None
out['sink']['push_left'] = os.path.exists(os.path.join(c['run_dir'], 'ssm-push'))
out['sink']['hold'] = hold
out['sink']['sudo'] = sudo
# the D35 idle hold DENY (T1-37 r2, 6 November 2026: the storage host powered itself off mid-PUT): a hold that cannot
# be written stops a paid preflight at rc 3, before any tool or binary is copied to a host
HOLD_RC = 1
c = cfg('nohold', ssm_tool=ok_stub, minio_creds_ssm_name='/nottracked/t1-test/nohold/minio-session', profile='bed',
        sg_rule_5201={{'group_id': 'sg-0123456789abcdef0', 'rule_id': 'sgr-0123456789abcdef0',
                       'region': 'ap-southeast-2'}}, aws_action_log=os.path.join(D, 'aws.log'))
c['hosts'] = {{'storage': {{'alias': 's', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'c'}}}}
t = T(); t.puts = []; s = t1_bed.Session('bed', c, transport=t); r = t1_bed_run.Run(s)
ok = r.preflight()
pre = [e for e in s.ledger if e['step'] == 'preflight'][0]
out['nohold'] = {{'ok': ok, 'rc': pre.get('rc'), 'note': pre.get('note'), 'puts': len(t.puts)}}
HOLD_RC = 0
# the data drive (XO ruling, 7 November 2026): cloud-init mounts it, preflight only checks. DENY: not mounted, or mounted
# from another device or filesystem, stops a paid preflight at rc 3 before anything is copied; PRESERVE: `<dev> xfs`
# passes on to the copies
for case, mount in (('nomount', ''), ('wrongfs', '/dev/nvme1n1 ext4'), ('mounted', '/dev/nvme1n1 xfs')):
    MOUNT = mount
    c = cfg(case, ssm_tool=ok_stub, minio_creds_ssm_name=f'/nottracked/t1-test/{{case}}/minio-session', profile='bed',
            sg_rule_5201={{'group_id': 'sg-0123456789abcdef0', 'rule_id': 'sgr-0123456789abcdef0',
                           'region': 'ap-southeast-2'}}, aws_action_log=os.path.join(D, case + '-aws.log'),
            data_devices=['/dev/nvme1n1'])
    c['hosts'] = {{'storage': {{'alias': 's', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'c'}}}}
    t = T(); t.puts = []; s = t1_bed.Session('bed', c, transport=t); r = t1_bed_run.Run(s)
    ok = r.preflight()
    pre = [e for e in s.ledger if e['step'] == 'preflight'][0]
    out[case] = {{'rc': pre.get('rc'), 'note': pre.get('note') or '', 'puts': len(t.puts),
                  'logs': sorted(a[3] for a in t.calls if a[:1] == ['cp'] and 'cloud-init' in a[2] + a[3]
                                 or a[:1] == ['cp'] and 't1-bed-prep' in a[2])}}
    if case == 'mounted':  # a second try on the same instances: closing removed the hold, the next preflight passes
        for h in ('s', 'c'):
            t.run(h, ['rm', '-f', t1_bed_run.D35_HOLD])
        c2 = cfg('retry', ssm_tool=ok_stub, minio_creds_ssm_name='/nottracked/t1-test/retry/minio-session',
                 profile='bed', sg_rule_5201=c['sg_rule_5201'], aws_action_log=os.path.join(D, 'retry-aws.log'),
                 data_devices=['/dev/nvme1n1'])
        c2['hosts'] = c['hosts']
        t.puts = []; s2 = t1_bed.Session('bed', c2, transport=t); r2 = t1_bed_run.Run(s2)
        r2.preflight()
        pre2 = [e for e in s2.ledger if e['step'] == 'preflight'][0]
        out['retry'] = {{'note': pre2.get('note') or '', 'puts': len(t.puts), 'held': t.held}}
MOUNT = ''
# no session runs sudo: no code line of the driver names it, and the README gives no sudo step
src = open(t1_bed_run.__file__).read().splitlines()
out['sudo_lines'] = [l for l in src if 'sudo' in l.split('#')[0]]
# the one README section that may name sudo is the generic launcher's two-account switch on the bed host (S1.23
# blocker 1, XO GO of 10 November 2026); no other part of the procedure gives a sudo step
readme = open(os.path.join(os.path.dirname(t1_bed_run.__file__), 'README.md')).read()
gen = readme.split('**The generic bring-up (S1.23')
out['readme_sudo'] = len(gen) != 2 or 'sudo -n' in gen[0] + gen[1].split('**D9-1b coupling.**', 1)[-1] \
    or 'sudo -n' not in gen[1].split('**D9-1b coupling.**', 1)[0]
# the session id reaches minio-baseline.sh --session unchanged: its rule, and the precheck row (T1-37 r2's `_`)
out['sid'] = {{n: t1_bed.session_id_ok(n) for n in (
    't1', 't1-37-x86-64-20261106-r3', 't1-37-x86_64-20261106-r2', 'T1', '-t1', 'a' * 64, 'a' * 65, '')}}
out['sid_row'] = [x[1] for c2 in (cfg('sidrow', session='t1-37-x86_64-20261106-r2'),
                                  cfg('sidok', session='t1-37-x86-64-20261106-r3'))
                  for x in t1_bed.precheck('rehearsal', c2) if x[0] == 'session-id']
# A2.2 DENY (T1-37 r1, 6 November 2026): a name that is not a full /nottracked/<path>/<name> parameter stops preflight
# at rc 3 before the SSM tool is called (the accepting stub would otherwise record a push)
if os.path.exists(pj):
    os.remove(pj)
c = cfg('badname', ssm_tool=ok_stub, minio_creds_ssm_name='minio.creds')
c['hosts'] = {{'storage': {{'alias': 's', 'addr': '192.0.2.10'}}, 'client': {{'alias': 'c'}}}}
s = t1_bed.Session('bed', c, transport=T()); r = t1_bed_run.Run(s)
ok = r.preflight()
pre = [e for e in s.ledger if e['step'] == 'preflight'][0]
out['badname'] = {{'ok': ok, 'rc': pre.get('rc'), 'note': pre.get('note'), 'pushed': os.path.exists(pj)}}
out['ssm_param'] = {{n: t1_bed.ssm_param(n) for n in (
    '/nottracked/nv-stx/bed/t1-37-x86_64-20261106-r2/minio.creds', '/nottracked/a/b', 'minio.creds', '/nottracked/b',
    '/nottracked//b', '/nottracked/a/../b', '/nottracked/a/', '/other/a/b', '/nottracked/a/b c', '/nottracked/a/.b')}}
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
    // A2.2 PRESERVE: `minio_creds_ssm_name` is the full parameter path (README); preflight pushes a 0600 copy of the
    // credential named by its last segment, under its prefix, and removes the copy afterwards
    let push = &sink["push"];
    let argv: Vec<&str> = push["argv"]
        .as_array()
        .expect("the SSM tool was called")
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(&argv[..2], ["push", "minio-session"], "{r}");
    let at = |k: &str| argv[argv.iter().position(|a| *a == k).unwrap() + 1];
    assert_eq!(at("--prefix"), "/nottracked/t1-test/sink", "{r}");
    assert_eq!(push["mode"], "0o600", "{r}");
    assert_eq!(
        push["body"], true,
        "the pushed file is the MinIO credential: {r}"
    );
    assert_eq!(sink["push_left"], false, "the pushed copy is removed: {r}");
    // A2.2 DENY: a bare name (T1-37 r1's failure in reverse) never reaches the SSM tool
    let bad = &r["badname"];
    assert!(
        bad["ok"] == false
            && bad["rc"] == 3
            && bad["pushed"] == false
            && bad["note"]
                .as_str()
                .unwrap_or("")
                .contains("not a full /nottracked/"),
        "{r}"
    );
    // the D35 idle hold (T1-37 r2's storage host powered itself off mid-PUT): written on both hosts by a bed
    // preflight, and a hold that cannot be written stops a paid preflight before anything is copied to a host
    // the hold directory is cloud-init's (XO ruling, 7 November 2026: no session runs sudo): preflight writes the
    // hold in it on both hosts, without sudo
    let hold =
        "test -O /run/nv-stx-d35 && touch /run/nv-stx-d35/hold && test -f /run/nv-stx-d35/hold";
    assert_eq!(
        sink["hold"],
        json!([["sh", "-c", hold], ["sh", "-c", hold]]),
        "{r}"
    );
    assert_eq!(sink["sudo"], json!([]), "no sudo call: {r}");
    assert_eq!(
        r["sudo_lines"],
        json!([]),
        "no sudo in the driver's code: {r}"
    );
    assert_eq!(r["readme_sudo"], false, "no sudo step in the README");
    for case in ["nomount", "wrongfs"] {
        let m = &r[case];
        assert!(
            m["rc"] == 3
                && m["puts"] == 0
                && m["note"].as_str().unwrap().contains("the data drive"),
            "{case}: {r}"
        );
    }
    let ok = &r["mounted"];
    assert!(
        !ok["note"].as_str().unwrap().contains("the data drive")
            && ok["puts"].as_u64().unwrap() > 0,
        "a mounted drive passes on to the copies: {r}"
    );
    // a second try on the same instances (pilot review HIGH): closing removed the hold, the next preflight writes it
    // again and passes on to the copies
    let retry = &r["retry"];
    assert!(
        !retry["note"].as_str().unwrap().contains("D35 idle hold")
            && retry["puts"].as_u64().unwrap() > 0
            && retry["held"] == true,
        "a second preflight after closing passes: {r}"
    );
    // cloud-init's logs from both hosts into the outbox
    let logs: Vec<String> = ok["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().rsplit('/').next().unwrap().to_owned())
        .collect();
    assert_eq!(
        logs,
        [
            "cloud-init-output-client.log",
            "cloud-init-output-storage.log",
            "t1-bed-prep-client.log",
            "t1-bed-prep-storage.log"
        ],
        "{r}"
    );
    let nh = &r["nohold"];
    assert!(
        nh["ok"] == false
            && nh["rc"] == 3
            && nh["puts"] == 0
            && nh["note"].as_str().unwrap_or("").contains("D35 idle hold"),
        "{r}"
    );
    // the session id reaches minio-baseline.sh --session unchanged: `_` (T1-37 r2's x86_64) is refused, x86-64 passes
    for (sid, want) in [
        ("t1".to_owned(), true),
        ("t1-37-x86-64-20261106-r3".to_owned(), true),
        ("t1-37-x86_64-20261106-r2".to_owned(), false),
        ("T1".to_owned(), false),
        ("-t1".to_owned(), false),
        ("a".repeat(64), true),
        ("a".repeat(65), false),
        (String::new(), false),
    ] {
        assert_eq!(r["sid"][&sid], want, "{sid:?}: {r}");
    }
    assert_eq!(r["sid_row"], json!([false, true]), "{r}");
    assert_eq!(
        r["ssm_param"],
        json!({
            "/nottracked/nv-stx/bed/t1-37-x86_64-20261106-r2/minio.creds":
                ["/nottracked/nv-stx/bed/t1-37-x86_64-20261106-r2", "minio.creds"],
            "/nottracked/a/b": ["/nottracked/a", "b"],
            "minio.creds": null, "/nottracked/b": null, "/nottracked//b": null, "/nottracked/a/../b": null,
            "/nottracked/a/": null, "/other/a/b": null, "/nottracked/a/b c": null, "/nottracked/a/.b": null
        }),
        "{r}"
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

/// The client path is part of every warp figure (XO, 7 November 2026: on b1 a Python CONNECT tunnel in the nv-stx arm
/// alone capped c32 hot GET at 1.8-3.6 GB/s against 5.1 GB/s direct). A stand-in warp reports how the S3 name resolved
/// (`getent hosts`, the host's resolver as warp sees it) and whether it was given a proxy.
/// - **PRESERVE:** the default is direct with the host's resolver; `--resolve NAME=127.0.0.1` makes NAME resolve to
///   loopback for warp alone (the host's /etc/hosts is unchanged), still direct; `--proxy` is used only when given,
///   and every report's first line names its path. Two direct reports pair, with their ratio.
/// - **DENY:** a pair whose arms took different paths, a report with no path line, or one with failed requests is NO
///   DATA (exit 3), never "nv-stx vs MinIO"; `--resolve` to anything but loopback, or with `--proxy`, is refused before
///   warp runs.
#[test]
fn warp_reports_name_their_client_path_and_only_like_paths_pair() {
    let d = scratch("warppath");
    let r = py(&format!(
        r##"
import os, subprocess, sys
D = {d:?}
NAME = 't1-s3.nvstx.internal'
fake = os.path.join(D, 'warp')
with open(fake, 'w') as f:
    f.write('#!/bin/sh\n(getent hosts ' + NAME + ' || echo NORESOLVE) | tr -s " " | head -1\necho "PROXY=$HTTPS_PROXY"\n')
os.chmod(fake, 0o755)
ca = os.path.join(D, 'ca.crt'); open(ca, 'w').write('not a real CA\n')
creds = os.path.join(D, 'creds')
fd = os.open(creds, os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, b'access_key_id=AK1\nsecret_access_key=SK1\n'); os.close(fd)
glue = os.path.join(sys.path[0], 'warp_glue.py')
before = open('/etc/hosts', 'rb').read()
def run(tag, *opt):
    o = os.path.join(D, tag, 'w'); os.makedirs(os.path.dirname(o))
    p = subprocess.run([sys.executable, '-I', glue, '--warp', fake, '--creds', creds, '--ca', ca, '--out', o, *opt,
                        '--', 'get', '--host', NAME + ':1', '--tls'], capture_output=True, text=True)
    txt = open(o + '.stdout').read() if os.path.exists(o + '.stdout') else None
    return {{'rc': p.returncode, 'lines': txt.splitlines() if txt is not None else None, 'err': p.stderr.strip()[-160:]}}
res = {{'system': run('sys'), 'ns': run('ns', '--resolve', NAME + '=127.0.0.1'), 'proxy': run('px', '--proxy', 'http://127.0.0.1:9'),
       'far': run('far', '--resolve', NAME + '=10.0.0.1'), 'both': run('both', '--resolve', NAME + '=127.0.0.1', '--proxy', 'http://127.0.0.1:9')}}
res['hosts_unchanged'] = open('/etc/hosts', 'rb').read() == before
pair = os.path.join(sys.path[0], 'warp_pair.py')
def report(name, path, body):
    p = os.path.join(D, name); open(p, 'w').write((path + '\n' if path else '') + body); return p
ok = ' * Average: 4000.00 MiB/s, 62.50 obj/s\n'
a = report('a', 'warp_glue: path=direct resolver=namespace name=' + NAME, ok)
b = report('b', 'warp_glue: path=direct resolver=system', ' * Average: 2000.00 MiB/s, 31.25 obj/s\n')
c = report('c', 'warp_glue: path=proxy url=http://127.0.0.1:9', ok)
e = report('e', None, ok)
f = report('f', 'warp_glue: path=direct resolver=system', 'put error: connection reset\n' + ok)
def pr(x, y):
    p = subprocess.run([sys.executable, '-I', pair, x, y], capture_output=True, text=True)
    return {{'rc': p.returncode, 'out': p.stdout.strip()}}
res['pair'] = {{'like': pr(a, b), 'unlike': pr(c, b), 'unlabelled': pr(e, b), 'failed': pr(a, f)}}
print(json.dumps(res))
"##
    ));
    let first = |k: &str| r[k]["lines"][0].as_str().unwrap_or("").to_string();
    let body = |k: &str| r[k]["lines"].to_string();
    for k in ["system", "ns", "proxy"] {
        assert_eq!(r[k]["rc"], 0, "{k}: {r}");
    }
    assert_eq!(
        first("system"),
        "warp_glue: path=direct resolver=system",
        "{r}"
    );
    assert!(
        body("system").contains("PROXY=\""),
        "no proxy by default: {r}"
    );
    assert_eq!(
        first("ns"),
        "warp_glue: path=direct resolver=namespace name=t1-s3.nvstx.internal",
        "{r}"
    );
    assert!(
        body("ns").contains("127.0.0.1 t1-s3.nvstx.internal") && body("ns").contains("PROXY=\""),
        "--resolve maps the name to loopback for warp, with no proxy: {r}"
    );
    assert_eq!(
        r["hosts_unchanged"], true,
        "the host's /etc/hosts is never touched: {r}"
    );
    assert!(
        first("proxy").starts_with("warp_glue: path=proxy")
            && body("proxy").contains("PROXY=http://127.0.0.1:9"),
        "{r}"
    );
    for k in ["far", "both"] {
        assert!(
            r[k]["rc"] == 2 && r[k]["lines"].is_null(),
            "{k}: refused before warp runs: {r}"
        );
    }
    let p = &r["pair"];
    assert_eq!(p["like"]["rc"], 0, "{r}");
    assert_eq!(
        p["like"]["out"], "nv-stx vs MinIO (path=direct): 4000.00 vs 2000.00 MiB/s, ratio 2.000",
        "{r}"
    );
    for (k, why) in [
        ("unlike", "different client paths"),
        ("unlabelled", "no warp_glue path line"),
        ("failed", "failed requests"),
    ] {
        assert!(
            p[k]["rc"] == 3
                && p[k]["out"].as_str().unwrap_or("").contains("NO DATA")
                && p[k]["out"].as_str().unwrap_or("").contains(why),
            "{k}: {r}"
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
stage_c_gb_per_s=6.0, stage_c_detail={{'put': [6.0, 6.0, 6.0], 'get': [6.0, 6.0, 6.0]}}, minio={{'release': 'fixture', 'parity': 0}}, stage_a={{'write_gb_per_s': 9.0, 'read_gb_per_s': 9.0, 'drives': ['nvme1n1']}}, \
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

/// The host image carries every tool preflight checks that the base image lacks (the T1-37 dry run: b1 had no iperf3
/// or fio, so a paid launch from a bare image would refuse at preflight). Oracle: Ubuntu 22.04's base-image tools,
/// listed here, not taken from `HOST_TOOLS`; every other tool must be a `packages:` entry of `cloud-init.yaml`.
#[test]
fn the_host_image_installs_every_tool_preflight_needs() {
    const BASE_IMAGE: &[&str] = &[
        "python3",
        "sha256sum",
        "tar",
        "ss",
        "timeout",
        "bash",
        "getent",
    ];
    let ci = std::fs::read_to_string(bed().join("cloud-init.yaml")).unwrap();
    assert!(ci.starts_with("#cloud-config\n"), "cloud-init user data");
    let packages: Vec<&str> = ci
        .split("\npackages:\n")
        .nth(1)
        .unwrap()
        .lines()
        .map_while(|l| l.strip_prefix("  - "))
        .collect();
    let tools = py("import t1_bed_run; print(json.dumps(t1_bed_run.HOST_TOOLS))");
    let mut needed = Vec::new();
    for (_, list) in tools.as_object().unwrap() {
        for t in list.as_array().unwrap() {
            let t = t.as_str().unwrap();
            if !BASE_IMAGE.contains(&t) {
                assert!(
                    packages.contains(&t),
                    "{t} is not installed by cloud-init.yaml ({packages:?})"
                );
                needed.push(t);
            }
        }
    }
    // PRESERVE: the rule is not vacuous; the two tools the dry run found missing are both needed and installed
    assert!(
        needed.contains(&"fio") && needed.contains(&"iperf3"),
        "{needed:?}"
    );
}

/// The session's TCP 5201 rule (XO authorisation, 6 November 2026) is named before any host is touched and revoked
/// explicitly on every exit, with an independent check that it is gone, both recorded in the AWS action log. The AWS
/// CLI is an injected runner whose answers are scripted here (the oracle), never the code under test.
#[test]
fn the_5201_rule_is_named_up_front_and_revoked_with_proof() {
    let d = scratch("sgrule");
    let log = d.join("aws-actions.jsonl");
    let r = py(&format!(
        r#"
import t1_bed_run as m, os, subprocess
ok = {{'group_id': 'sg-0123456789abcdef0', 'rule_id': 'sgr-0fedcba9876543210', 'region': 'ap-southeast-2'}}
probs = [m.sg_rule_problem(c) for c in ({{}}, {{'sg_rule_5201': dict(ok, rule_id='sgr-x; rm -rf /')}},
         {{'sg_rule_5201': ok}}, {{'sg_rule_5201': ok, 'aws_action_log': {log:?}}})]
calls = []
def aws(answers):
    it = iter(answers)
    def run(argv, **kw):
        calls.append(argv[4]); rc, err = next(it)
        return subprocess.CompletedProcess(argv, rc, '', err)
    return run
cfg = {{'sg_rule_5201': ok, 'aws_action_log': {log:?}, 'session': 's1', 'aws_cli': 'aws'}}
nf = (254, 'An error occurred (InvalidSecurityGroupRuleId.NotFound) when calling DescribeSecurityGroupRules')
out = {{'probs': probs}}
out['revoked'] = m.revoke_5201(cfg, 'bed', run=aws([(0, ''), nf]), now=lambda: 1.0)
out['calls'] = list(calls); calls.clear()
out['kept'] = m.revoke_5201(cfg, 'bed', run=aws([(1, 'UnauthorizedOperation'), (0, '')]), now=lambda: 2.0)
calls.clear()
out['dry'] = m.revoke_5201(dict(cfg, profile='rehearsal'), 'bed', run=aws([]), now=lambda: 3.0)
out['dry_calls'] = len(calls)
out['no_rule'] = m.revoke_5201({{}}, 'bed', run=aws([]))
out['log'] = [__import__('json').loads(l) for l in open({log:?})]
out['mode'] = oct(os.stat({log:?}).st_mode & 0o777)
print(json.dumps(out))
"#
    ));
    // named up front: a missing rule, an id that is not an sgr- id, and a missing log are each refused; the full config
    // is accepted
    let probs = r["probs"].as_array().unwrap();
    assert!(probs[0].as_str().unwrap().contains("sg_rule_5201"), "{r}");
    assert!(probs[1].as_str().unwrap().contains("rule_id"), "{r}");
    assert!(probs[2].as_str().unwrap().contains("aws_action_log"), "{r}");
    assert_eq!(probs[3], Value::Null, "{r}");
    // PRESERVE: revoked, then proven gone by the describe's NotFound
    assert_eq!(
        r["calls"],
        json!([
            "revoke-security-group-ingress",
            "describe-security-group-rules"
        ])
    );
    assert_eq!(r["revoked"]["result"], "revoked", "{r}");
    assert_eq!(r["revoked"]["verified_gone"], true, "{r}");
    // DENY: a refused revoke whose rule is still listed is NOT REVOKED, never reported gone
    assert_eq!(r["kept"]["result"], "NOT REVOKED", "{r}");
    assert_eq!(r["kept"]["verified_gone"], false, "{r}");
    assert!(
        r["kept"]["revoke_error"]
            .as_str()
            .unwrap()
            .contains("Unauthorized")
    );
    // a scratch profile makes no AWS call and logs the skip; no rule, nothing to do
    assert_eq!(r["dry_calls"], 0, "{r}");
    assert!(r["dry"]["result"].as_str().unwrap().starts_with("skipped"));
    assert_eq!(r["no_rule"], Value::Null);
    // every outcome is in the action log, which is private
    let results: Vec<&str> = r["log"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["result"].as_str().unwrap())
        .collect();
    assert_eq!(results.len(), 3, "{r}");
    assert_eq!(&results[..2], ["revoked", "NOT REVOKED"]);
    assert_eq!(r["log"][0]["rule_id"], "sgr-0fedcba9876543210");
    assert_eq!(r["mode"], "0o600");
    std::fs::remove_dir_all(d).unwrap();
}

/// Stage A is A6.1's procedure (XO ruling, 6 November 2026: the raw-sibling brief was withdrawn): fio as the bed user
/// on one 8 GiB file per data mount, never t0.sh or a raw device, in A6.1's order, with the all-mounts 1 MiB run as the
/// A3.4 figure, `disk_util` as the placement check and the files gone afterwards; A6.2's fallback runs the pair only.
/// The storage host is a scripted runner whose fio answers are written here (the oracle), never the code under test.
#[test]
fn stage_a_runs_fio_through_the_data_mounts_as_a6_1_registers() {
    let r = py(r#"
import t1_bed_run as m, os, json as J
def world(mounts, devs, bw, util=None, moved=None, before=(), keep=False, layout_rc=0):
    st = {'files': set(before), 'argv': [], 'docs': {}}
    def run(host, argv, timeout=None):
        st['argv'].append(argv)
        if argv[0] == 'sh':
            want = [a.strip("';") for a in argv[2].split() if a.strip("';").endswith(m.STAGE_A_FILE)]
            return 0, '\n'.join(f for f in want if f in st['files']), ''
        if argv[0] == 'rm':
            if not keep:
                st['files'] -= set(argv[3:])
            return 0, '', ''
        if argv[0] == 'cat':
            return 0, J.dumps(st['docs'][argv[1]]), ''
        assert argv[0] == 'fio', argv
        files = [a.split('=', 1)[1] for a in argv if a.startswith('--filename=')]
        if '--create_only=1' in argv:
            st['files'] |= set(files)
            return layout_rc, '', 'layout refused' if layout_rc else ''
        out = [a.split('=', 1)[1] for a in argv if a.startswith('--output=')][0]
        tag = os.path.basename(out)[len('stage-a-'):-len('.json')]
        rw = tag.rsplit('-', 1)[1]
        names = [os.path.basename(os.path.dirname(f)) for f in files]
        st['docs'][out] = {'jobs': [{rw: {'bw_bytes': bw(tag),
                                          'io_bytes': (9 << 30) * len(files) if moved is None else moved}}],
                           'disk_util': [{'name': devs[mounts.index(n)] if util is None else n, f'{rw}_ios': 5}
                                         for n in (names if util is None else util)]}
        return 0, '', ''
    R = m.Run.__new__(m.Run)
    R.cfg = {'drives': [f'/mnt/{n}' for n in mounts], 'data_devices': [f'/dev/{d}' for d in devs]}
    R.st, R.rem, R.run = 'st', '/r', run
    return R, st
fast = lambda tag: {'1M-all-write': 1.5e9, '1M-all-read': 2.5e9, '4M-all-write': 9e9}.get(tag, 1e9)
out = {}
R, st = world(['t1d0'], ['nvme1n1'], fast)
res = R.stage_a(True)
out['one'] = {k: res.get(k) for k in ('write_gb_per_s', 'read_gb_per_s', 'red')}
out['one_tags'] = list(res['runs'])
out['one_files_left'] = sorted(st['files'])
out['one_raw_device'] = any(a.startswith('--filename=/dev/') for c in st['argv'] for a in c)
out['one_t0'] = any('t0.sh' in a for c in st['argv'] for a in c)
out['one_bs'] = [a for c in st['argv'] if c[0] == 'fio' and '--create_only=1' not in c for a in c if a.startswith('--bs=')]
# two mounts, the A6.2 fallback: the all-mounts 1 MiB pair only, as one group
R, st = world(['t1d0', 't1d1'], ['nvme1n1', 'nvme2n1'], fast)
res = R.stage_a(False)
out['pair_tags'] = list(res['runs'])
grp = [c for c in st['argv'] if c[0] == 'fio' and '--create_only=1' not in c][0]
out['pair_group'] = '--group_reporting' in grp and [a for a in grp if a.startswith('--filename=')]
out['pair'] = res['write_gb_per_s']
# DENY: a leftover file before the run: red, no fio at all, no figure
R, st = world(['t1d0'], ['nvme1n1'], fast, before=['/mnt/t1d0/.t1-stage-a'])
res = R.stage_a(True)
out['before'] = [bool(res.get('red')), res['write_gb_per_s'], sum(c[0] == 'fio' for c in st['argv'])]
# DENY: disk_util names only one of two drives: the aggregate is no figure (placement unproven)
R, st = world(['t1d0', 't1d1'], ['nvme1n1', 'nvme2n1'], fast, util=['nvme1n1'])
res = R.stage_a(False)
out['util'] = [res['write_gb_per_s'], res['runs']['1M-all-write'].get('nodata', '')]
# DENY: a write that moved less than its file size
R, st = world(['t1d0'], ['nvme1n1'], fast, moved=1 << 30)
res = R.stage_a(False)
out['moved'] = [res['write_gb_per_s'], res['read_gb_per_s']]
# DENY: the file is still there after the run: red, no figure even though every run measured
R, st = world(['t1d0'], ['nvme1n1'], fast, keep=True)
res = R.stage_a(False)
out['after'] = [bool(res.get('red')), res['write_gb_per_s'], res['runs']['1M-all-write']['gb_per_s']]
# DENY: a refused layout, and mounts that do not match the drives
R, st = world(['t1d0'], ['nvme1n1'], fast, layout_rc=1)
res = R.stage_a(True)
out['layout'] = [bool(res.get('red')), res['write_gb_per_s'], sorted(st['files'])]
R, _ = world(['t1d0', 't1d1'], ['nvme1n1'], fast)
out['mismatch'] = bool(R.stage_a(True).get('red'))
# A6.2's fallback decision on the session clock (the pre-registration's worked 20 and 29 min examples)
class S:
    cap_s, t_start = 180 * 60, 0.0
    def __init__(s, spent): s.spent, s.steps = spent, []
    def clock(s): return s.spent * 60
    def step(s, name, **kw): s.steps.append(dict(kw, name=name))
for spent in (20, 29):
    R.s = S(spent)
    out[f'full{spent}'] = [R.stage_a_full(), R.s.steps[0].get('h2')]
print(json.dumps(out))
"#);
    // the A3.4 figure is the all-mounts 1 MiB run: never the 4 MiB run (9.0 here) or the larger of the two
    assert_eq!(
        r["one"],
        json!({"write_gb_per_s": 1.5, "read_gb_per_s": 2.5, "red": null})
    );
    // A6.1's order: 1 MiB before 4 MiB, per mount then all at once, write then read: 4 x (1 + 1) runs
    assert_eq!(
        r["one_tags"],
        json!([
            "1M-m0-write",
            "1M-m0-read",
            "1M-all-write",
            "1M-all-read",
            "4M-m0-write",
            "4M-m0-read",
            "4M-all-write",
            "4M-all-read"
        ])
    );
    let bs: Vec<&str> = r["one_bs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(bs, [["--bs=1M"; 4], ["--bs=4M"; 4]].concat());
    assert_eq!(r["one_files_left"], json!([]), "the files are removed");
    assert_eq!(r["one_raw_device"], false, "never a raw device");
    assert_eq!(r["one_t0"], false, "never t0.sh");
    assert_eq!(r["pair_tags"], json!(["1M-all-write", "1M-all-read"]));
    assert_eq!(
        r["pair_group"],
        json!([
            "--filename=/mnt/t1d0/.t1-stage-a",
            "--filename=/mnt/t1d1/.t1-stage-a"
        ])
    );
    assert_eq!(r["pair"], 1.5);
    assert_eq!(r["before"], json!([true, null, 0]));
    assert!(r["util"][0].is_null(), "{r}");
    assert!(r["util"][1].as_str().unwrap().contains("nvme2n1"), "{r}");
    assert!(r["moved"][0].is_null(), "{r}");
    assert_eq!(r["moved"][1], 2.5, "a read is not held to the write's size");
    assert_eq!(r["after"], json!([true, null, 1.5]));
    assert_eq!(
        r["layout"],
        json!([true, null, []]),
        "red, and the laid-out file is still removed"
    );
    assert_eq!(r["mismatch"], true);
    assert_eq!(r["full20"], json!([true, null]));
    assert_eq!(r["full29"], json!([false, "not tested on T1: the cap"]));
}

/// A6.4 (XO decision, 4 November 2026): a cut Tier 4 is owed, not dropped. The session body runs against a scripted
/// clock and tiers (the oracle is the clock written here and the 3 h cap): with time to spare Tier 4 runs and nothing
/// is owed; 150 min spent after Tier 1 leaves 30 min, less than Tier 4 alone plus the probes and the closing reserve,
/// so it is cut and owed; the cap reached in Tier 2, or a fault in Tier 1, also leaves it owed.
#[test]
fn a_tier_4_that_did_not_run_is_owed_to_the_next_bed_session() {
    let r = py(r#"
import t1_bed_run as m
class S:
    cap_s, t_start = 180 * 60, 0.0
    def __init__(s): s.t, s.steps, s.session, s.cfg = 0.0, [], {'L_pre_gbit': 30.0}, {}
    def clock(s): return s.t * 60
    def step(s, name, **kw): s.steps.append(dict(kw, name=name))
    def remaining_min(s): return 180 - s.t
class R:
    def __init__(r, s, after_tier1=0.0, raise_in=None):
        r.s, r.after, r.raise_in, r.arms, r.p, r.ran = s, after_tier1, raise_in, [], {'tier2_size': 1 << 30}, []
    def stages(r): pass
    def arm_stop(r, arm): pass
    def tier(r, n, cfgs, windows):
        if r.raise_in == n:
            raise m.CapReached(f'tier{n}') if n == 2 else RuntimeError('fault')
        r.ran.append(n)
        if n == 1:
            r.s.t = r.after
    def tier4(r): r.ran.append(4)
out = {}
for name, after, raise_in in (('fast', 0.0, None), ('slow', 150.0, None), ('cap', 0.0, 2)):
    s = S(); rr = R(s, after, raise_in)
    m.sessions_body(rr, s)
    out[name] = {'ran': rr.ran, 'owed': s.session.get('owed'), 'steps': [x['name'] for x in s.steps]}
s = S(); rr = R(s, 0.0, 1)
try:
    m.sessions_body(rr, s)
    out['fault'] = 'no exception'
except RuntimeError:
    out['fault'] = s.session.get('owed')
print(json.dumps(out))
"#);
    // with time to spare every tier runs, the uncached Tier 4 straight after Tier 1 (Addendum 11 (c)), and nothing is
    // owed
    assert_eq!(r["fast"]["ran"], json!([1, 4, 2, 3]), "{r}");
    assert!(r["fast"]["owed"].is_null(), "{r}");
    // 150 min spent: 30 min left is less than Tier 4 (20) + probes (4) + closing (20), so only the closing steps are
    // left; Tier 4 is not run and is owed with A6.4's reason
    assert_eq!(r["slow"]["ran"], json!([1]), "{r}");
    let owed = &r["slow"]["owed"][0];
    assert_eq!(owed["step"], "tier4");
    assert_eq!(
        owed["owed_to"],
        "the next bed session (T1-100 or a second T1-37)"
    );
    assert_eq!(owed["reason"], "3 h cap, H2 prioritised per A3.9");
    assert!(
        r["slow"]["steps"]
            .as_array()
            .unwrap()
            .contains(&json!("tier4 owed")),
        "{r}"
    );
    // the cap reached in Tier 2: closing is next; Tier 4 ran before Tier 2 (Addendum 11 (c)), so nothing is owed
    assert_eq!(r["cap"]["ran"], json!([1, 4]), "{r}");
    assert!(r["cap"]["owed"].is_null(), "{r}");
    assert!(
        r["cap"]["steps"]
            .as_array()
            .unwrap()
            .contains(&json!("cap watchdog"))
    );
    // a fault on the way to closing still records it before the exception reaches `finish`
    assert_eq!(r["fault"][0]["step"], "tier4", "{r}");
}

/// Tier 4 has the cap watchdog tiers 1-3 have (XO, 6 November 2026): the closing reserve (20 min) is never spent. Its
/// two s3-load steps run under the client host's `timeout`, at a deadline of the minutes left before the reserve; a
/// step that reaches it, or too little time before one, raises CapReached, and the session body then stops the arms and
/// returns to closing. The clock and the client host are scripted here (the oracle), the code under test is the real
/// `tier4` and `s3load`.
#[test]
fn tier_4_is_stopped_at_the_closing_reserve_and_the_session_still_closes() {
    let r = py(r#"
import t1_bed_run as m
class S:
    mode = 'bed'
    def __init__(s, left): s.left, s.steps, s.session, s.stubs = left, [], {}, {}
    def remaining_min(s): return s.left
    def step(s, name, **kw): s.steps.append(dict(kw, name=name)); return name
    def done(s, e, **kw): pass
def world(left, populate_min=5.0, get_min=2.0, overhead_s=0.0):
    s = S(left)
    R = m.Run.__new__(m.Run)
    R.s, R.p, R.ram, R.arms, R.rem, R.bin = s, {'tier4_set': None, 'warmup_s': 30, 'window_s': 60}, 1 << 30, ['minio'], '/r', '/b'
    R.cl, R.st_addr, R.port, R.s3_name = 'cl', '127.0.0.1', 9000, 't1-s3.nvstx.internal'
    R.st, R.cfg, R.py, R.tools = 'st', {'drives': ['/mnt/t1d0']}, 'python3', {'evict.py': '/r/tools/evict.py'}
    R.calls, R.stopped, R.seq = [], [], []
    for name in ('pool_usage', 'arm_empty'):
        setattr(R, name, lambda *a: None)
    R.health = []
    R.arm_cleared, R.bring_up = (lambda a: None), (lambda l, a: True)
    R.arm_health = lambda a: R.health.append(a) or True
    R.arm_stop = lambda a: R.stopped.append(a)
    def run(host, argv, timeout=None):
        # EX-D0-16 (b): s3-load runs under the status wrapper; read the command it wraps. A failed step's client
        # diagnostics (dmesg, free) are not part of the eviction order this world records
        argv = m.status_unwrapped(argv)
        if argv[:2] == ['sh', '-c'] and 'client-diag' in argv[2]:
            return 0, '', ''
        # Addendum 11 (c): the storage host's eviction and evidence commands, in the order they ran
        if '--mode' not in argv:
            text = ' '.join(argv)
            tag = ('evict-once' if '--once' in argv else 'evictor-start' if 'evict.py' in text
                   else 'evictor-stop' if argv[0] == 'touch' else argv[0])
            R.seq.append(tag)
            return 0, ('{"files": 3, "bytes": 3, "failed": 0, "sync": true}' if tag == 'evict-once' else ''), ''
        R.calls.append({'argv': argv, 'timeout': timeout})
        mode = argv[argv.index('--mode') + 1]
        R.seq.append('s3load ' + mode)
        want = populate_min if mode == 'populate' else get_min
        dl = int(argv[3]) / 60 if argv[0] == 'timeout' else None
        # `timeout` stops the driver at its deadline; the transport adds its own overhead after the driver ends
        s.left -= (min(want, dl) if dl is not None else want) + overhead_s / 60
        return (124 if dl is not None and want > dl else 0), '', ''
    R.run = run
    return R, s
out = {}
# plenty of time: both steps run, each bounded by the minutes left before the reserve (100 - 20 = 80 min, then 75)
R, s = world(100.0)
R.tier4()
out['ok'] = {'uncached': s.session.get('uncached_get'), 'pre': [c['argv'][:4] for c in R.calls],
             'timeouts': [c['timeout'] for c in R.calls], 'seq': R.seq,
             'evidence': s.session.get('uncached_evidence')}
# the populate overruns: 30 min wanted with 26 min left = 6 min before the reserve; `timeout` stops it at 360 s,
# CapReached, and the GET never starts
R, s = world(26.0, populate_min=30.0)
try:
    R.tier4(); out['over'] = 'no CapReached'
except m.CapReached as c:
    out['over'] = {'cap': str(c), 'calls': len(R.calls), 'deadline': R.calls[0]['argv'][3],
                   'left': s.left, 'cut': [x['name'] for x in s.steps if x.get('decision') == 'cut']}
# review HIGH-1: a fractional clock (26.395 min: 383.7 s before the reserve) and 0.3 s of transport overhead per call.
# The 5 min populate leaves 83.4 s; the GET wants 30 min and is stopped at `timeout 83`, so the clock still shows
# +0.1 s, but its exit status 124 stops Tier 4 there: no health check, no recorded pass
R, s = world(26.395, populate_min=5.0, get_min=30.0, overhead_s=0.3)
try:
    R.tier4(); out['frac'] = 'no CapReached'
except m.CapReached as c:
    out['frac'] = {'cap': str(c), 'calls': len(R.calls), 'health': R.health, 'left_s': (s.left - 20) * 60,
                   'uncached': s.session.get('uncached_get')}
# under a minute before the reserve: nothing starts
R, s = world(20.5)
try:
    R.tier4(); out['late'] = 'no CapReached'
except m.CapReached:
    out['late'] = len(R.calls)
# the session body: Tier 4's CapReached stops every arm and returns to closing (no exception reaches `finish`)
class SB:
    cap_s, t_start = 180 * 60, 0.0
    def __init__(s): s.steps, s.session, s.cfg = [], {'L_pre_gbit': 30.0}, {}
    def clock(s): return 0.0
    def step(s, name, **kw): s.steps.append(dict(kw, name=name))
    def remaining_min(s): return 180.0
class RB:
    arms, p, stopped = ['minio', 'nvstx'], {'tier2_size': 1 << 30}, []
    def stages(r): pass
    def tier(r, *a): pass
    def tier4(r): raise m.CapReached('tier 4 minio populate')
    def arm_stop(r, a): r.stopped.append(a)
sb, rb = SB(), RB()
out['body'] = [m.sessions_body(rb, sb), rb.stopped, 'cap watchdog' in [x['name'] for x in sb.steps]]
print(json.dumps(out))
"#);
    // with time to spare: both steps under `timeout -k 10 <s>`, at 80 min then 75 min before the reserve
    assert_eq!(
        r["ok"]["pre"],
        json!([
            ["timeout", "-k", "10", "4800"],
            ["timeout", "-k", "10", "4500"]
        ]),
        "{r}"
    );
    assert_eq!(r["ok"]["timeouts"], json!([4860, 4560]));
    assert_eq!(
        r["ok"]["uncached"],
        json!({"minio": "minio-t4-get-uncached.jsonl"})
    );
    // Addendum 11 (c): the set is fdatasynced and evicted after the populate and before the read, an evictor runs
    // through the read and is stopped after it, and the evidence is recorded for the arm
    let seq: Vec<&str> = r["ok"]["seq"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let at = |t: &str| seq.iter().position(|x| *x == t).unwrap_or(usize::MAX);
    assert!(
        at("s3load populate") < at("evict-once")
            && at("evict-once") < at("evictor-start")
            && at("evictor-start") < at("s3load get")
            && at("s3load get") < at("evictor-stop")
            && at("evictor-stop") != usize::MAX,
        "{seq:?}"
    );
    let ev = &r["ok"]["evidence"]["minio"];
    assert_eq!(
        ev["set_bytes"],
        1536 << 20,
        "1.5 x 1 GiB of RAM in 64 MiB objects: {ev}"
    );
    assert_eq!(ev["evict_once"]["sync"], true, "{ev}");
    // the overrun is stopped at the reserve: one call, deadline 360 s, 20 min left (the reserve intact), cut recorded
    let o = &r["over"];
    assert_eq!(o["calls"], 1, "{r}");
    assert_eq!(o["deadline"], "360");
    assert_eq!(o["left"], 20.0, "the closing reserve is intact");
    assert_eq!(o["cut"], json!(["tier 4 minio populate"]));
    let f = &r["frac"];
    assert_eq!(f["cap"], "tier 4 minio get", "{r}");
    assert_eq!(f["calls"], 2);
    assert!(
        f["left_s"].as_f64().unwrap() > 0.0,
        "the clock alone would not have caught it: {r}"
    );
    assert_eq!(f["health"], json!([]), "nothing runs after the stop");
    assert!(f["uncached"].is_null(), "no pass is recorded: {r}");
    assert_eq!(r["late"], 0, "{r}");
    // the body returns (None) to closing with every arm stopped
    assert_eq!(r["body"], json!([null, ["minio", "nvstx"], true]));
}

/// A6.3: stages B and E run on the storage host with T0's tools and flags (t0.sh L139-141), each tool's raw output kept
/// in the outbox and its exit status recorded, reporting only; precheck refuses a bindir without the tools, a tool
/// that is not executable, or one that a well-formed SHA256SUMS line does not list (preflight's `sha256sum --strict -c`
/// checks only what it lists, and refuses a malformed line; the real tool is run here as the oracle).
#[test]
fn stages_b_and_e_run_t0s_tools_from_a_checked_bindir() {
    let d = scratch("stagesbe");
    let r = py(&format!(
        r#"
import t1_bed_run as m, t1_bed, os, hashlib, subprocess
b = {d:?}
out = {{'empty': t1_bed.stages_be_kit_missing(b), 'none': t1_bed.stages_be_kit_missing(None)}}
for n in ('membw', 'crypto-bench'):
    open(os.path.join(b, n), 'w').write('x' + n); os.chmod(os.path.join(b, n), 0o755)
h = {{n: hashlib.sha256(open(os.path.join(b, n), 'rb').read()).hexdigest() for n in ('membw', 'crypto-bench')}}
def case(key, text):
    open(os.path.join(b, 'SHA256SUMS'), 'w').write(text)
    # the independent oracle: what preflight runs on the host, against the same bindir
    rc = subprocess.run(['sha256sum', '--strict', '-c', 'SHA256SUMS'], cwd=b, capture_output=True).returncode
    out[key] = [t1_bed.stages_be_kit_missing(b), rc]
case('full', h['membw'] + '  membw\n' + h['crypto-bench'] + '  crypto-bench\n')
case('unlisted', h['membw'] + '  membw\n')
# a malformed line: plain `sha256sum -c` skips it and passes, --strict refuses the file, and so does precheck
case('malformed', h['membw'] + '  membw\n' + h['crypto-bench'] + '\tcrypto-bench\n')
case('malformed_other', h['membw'] + '  membw\n' + h['crypto-bench'] + '  crypto-bench\nnot a sum line\n')
out['plain_c_passes_malformed'] = subprocess.run(['sha256sum', '-c', 'SHA256SUMS'], cwd=b, capture_output=True).returncode
case('star', h['membw'] + '  membw\n' + h['crypto-bench'] + ' *crypto-bench\n')
os.chmod(os.path.join(b, 'membw'), 0o644)
out['noexec'] = t1_bed.stages_be_kit_missing(b)
# the stage step: the storage host is scripted; the tools exit 0, 0 and 3
calls, rcs = [], iter([0, 0, 3])
R = m.Run.__new__(m.Run)
R.cfg, R.st, R.bin, R.rem = {{'arch': 'x86_64'}}, 'st', '/b', '/r'
R.run = lambda h, a, timeout=None: (calls.append([h, a, timeout]) or (next(rcs), '', ''))
out['be'] = R.stages_be()
out['calls'] = calls
print(json.dumps(out))
"#
    ));
    assert_eq!(r["empty"], json!(["membw", "crypto-bench"]), "{r}");
    assert_eq!(r["none"], json!(["membw", "crypto-bench"]));
    // each case: [precheck's missing list, the real `sha256sum --strict -c` exit status]
    assert_eq!(r["full"], json!([[], 0]));
    assert_eq!(
        r["unlisted"],
        json!([["crypto-bench"], 0]),
        "an unlisted tool is unchecked: the oracle passes, so precheck must refuse"
    );
    assert_eq!(
        r["plain_c_passes_malformed"],
        json!(0),
        "the hazard is real: plain -c skips a malformed line"
    );
    for k in ["malformed", "malformed_other"] {
        assert_eq!(r[k][0], json!(["membw", "crypto-bench"]), "{k}: {r}");
        assert_ne!(r[k][1], json!(0), "{k}: --strict refuses it too");
    }
    assert_eq!(
        r["star"],
        json!([[], 0]),
        "a `*` (binary mode) listing counts"
    );
    assert_eq!(r["noexec"], json!(["membw"]));
    // T0's flags, on the storage host, each redirected into the outbox, with T0's per-step budgets
    let calls = r["calls"].as_array().unwrap();
    let cmd = |i: usize| calls[i][1][2].as_str().unwrap().to_owned();
    assert!(calls.iter().all(|c| c[0] == "st" && c[1][0] == "sh"));
    assert_eq!(
        cmd(0),
        "/b/membw --mib 8192 --threads 1 --reps 5 > /r/out/stage-b-membw-1.txt 2>&1"
    );
    assert_eq!(
        cmd(1),
        "/b/membw --mib 8192 --threads all --reps 5 > /r/out/stage-b-membw-all.txt 2>&1"
    );
    assert_eq!(
        cmd(2),
        "/b/crypto-bench --reps 3 --label d36-t1-x86-64 > /r/out/stage-e-crypto-bench.txt 2>&1"
    );
    assert_eq!(
        calls.iter().map(|c| c[2].clone()).collect::<Vec<_>>(),
        [json!(300), json!(300), json!(1800)]
    );
    // a failing tool is recorded, never a reason to stop: all three ran
    assert_eq!(r["be"]["e-crypto-bench"]["rc"], 3);
    assert_eq!(r["be"]["b-membw-1"]["raw"], "stage-b-membw-1.txt");
    std::fs::remove_dir_all(d).unwrap();
}

/// One cold rule for both arms, and each arm's own server figures (XO, 7 November 2026: on b1 the nv-stx and MinIO
/// cold GET scripts started their evictors at different points, and MinIO's CPU was sampled from its `timeout`
/// wrapper through a stale pid file). The oracles are independent of the glue: `fincore` reads the page cache, the
/// test hashes the binaries itself, and the pair outputs are worked by hand.
/// - **PRESERVE:** `--evict DIR` drops DIR's files from the page cache during the run (resident before, none after)
///   and names its rule on a `warp_glue: cold` line; `--server-pid/--server-exe` adds the server's sha256, disk read
///   bytes and CPU ticks; every report names warp's sha256. A cold pair with one rule and both disk lines pairs, with
///   each arm's disk read and its share of the bytes served; the glue's own reports pair.
/// - **DENY:** a cold pair whose evictor lines differ (cold against warm, or two rules), or a cold arm with no disk
///   line or a lost server, is NO DATA (exit 3); a wrapper pid, `--server-pid` alone and a symlinked `--evict` are
///   refused before warp runs.
#[test]
fn cold_pairs_share_one_evictor_rule_and_carry_each_servers_disk_bytes() {
    let d = scratch("cold");
    // on the target's own disk: tmpfs pages cannot be evicted, so a tmpfs scratch would hide the evictor
    let pool = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nvstx-t1bed-{}-pool", std::process::id()));
    let _ = std::fs::remove_dir_all(&pool);
    std::fs::create_dir_all(&pool).unwrap();
    let r = py(&format!(
        r##"
import hashlib, os, shutil, subprocess, time
D = {d:?}
POOL = {pool:?}
fake = os.path.join(D, 'warp')
with open(fake, 'w') as f:
    f.write('#!/bin/sh\nsleep 2.5\necho "Report: GET. Concurrency: 1. Ran: 2s"\necho " * Average: 100.00 MiB/s, 1.56 obj/s"\n')
os.chmod(fake, 0o755)
ca = os.path.join(D, 'ca.crt'); open(ca, 'w').write('not a real CA\n')
creds = os.path.join(D, 'creds')
fd = os.open(creds, os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, b'access_key_id=AK1\nsecret_access_key=SK1\n'); os.close(fd)
glue = os.path.join(sys.path[0], 'warp_glue.py')
seg = os.path.join(POOL, 'a.seg')
with open(seg, 'wb') as f:
    f.write(os.urandom(4 << 20)); f.flush(); os.fsync(f.fileno())
open(seg, 'rb').read()
def resident():
    p = subprocess.run(['fincore', '--bytes', '--noheadings', '--output', 'RES', seg], capture_output=True, text=True)
    return int(p.stdout.split()[0]) if p.returncode == 0 and p.stdout.split() else -1
def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()
sleep_exe = os.path.realpath(shutil.which('sleep'))
# own process groups and no inherited pipes: the wrapper's child sleep is killed with it and never holds our stdout
quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
srv = subprocess.Popen(['sleep', '60'], **quiet)
wrap = subprocess.Popen(['timeout', '60', 'sleep', '60'], **quiet)
time.sleep(0.3)
def run(tag, *opt):
    o = os.path.join(D, tag, 'w'); os.makedirs(os.path.dirname(o))
    p = subprocess.run([sys.executable, '-I', glue, '--warp', fake, '--creds', creds, '--ca', ca, '--out', o, *opt,
                        '--', 'get', '--host', 'h.example:1', '--tls'], capture_output=True, text=True)
    txt = open(o + '.stdout').read() if os.path.exists(o + '.stdout') else None
    return {{'rc': p.returncode, 'lines': txt.splitlines() if txt is not None else None, 'err': p.stderr.strip()[-200:]}}
res = {{'cached_before': resident()}}
srvopt = ('--server-pid', str(srv.pid), '--server-exe', sleep_exe)
res['cold'] = run('cold', '--evict', POOL, *srvopt)
res['cached_after'] = resident()
res['warm'] = run('warm', *srvopt)
res['wrapper'] = run('wrap', '--server-pid', str(wrap.pid), '--server-exe', sleep_exe)
os.symlink(POOL, os.path.join(D, 'poollink'))
res['evict_link'] = run('link', '--evict', os.path.join(D, 'poollink'))
res['pid_alone'] = run('alone', '--server-pid', str(srv.pid))
for p in (srv, wrap):
    os.killpg(p.pid, 9); p.wait()
res['warp_sha'] = sha(fake); res['sleep_sha'] = sha(sleep_exe)
pair = os.path.join(sys.path[0], 'warp_pair.py')
PATH = 'warp_glue: path=direct resolver=system'
RULE = 'warp_glue: cold evict=run-start period_s=1 dir=x'
def disk(n):
    return 'warp_glue: server exe=s sha256=00 disk_read_bytes=' + str(n) + ' cpu_ticks=5'
def body(avg):
    return 'Report: GET. Concurrency: 32. Ran: 10s\n * Average: ' + avg + ' MiB/s, 1.56 obj/s'
def report(name, *lines):
    p = os.path.join(D, name); open(p, 'w').write('\n'.join(lines) + '\n'); return p
a = report('a', PATH, RULE, disk(500 << 20), body('100.00'))
b = report('b', PATH, RULE, disk(1000 << 20), body('200.00'))
warm = report('wm', PATH, disk(1000 << 20), body('200.00'))
late = report('late', PATH, 'warp_glue: cold evict=after-prepare period_s=1 dir=x', disk(1000 << 20), body('200.00'))
nodisk = report('nodisk', PATH, RULE, body('200.00'))
lost = report('lost', PATH, RULE, 'warp_glue: server exe=s sha256=00 server lost', body('200.00'))
# warp prints a run of a minute or more in Go's duration text (the bed's GET runs 120 s)
long = report('long', PATH, RULE, disk(5000 << 20), 'Report: GET. Concurrency: 32. Ran: 1m40s',
              ' * Average: 100.00 MiB/s, 1.56 obj/s')
def pr(x, y):
    p = subprocess.run([sys.executable, '-I', pair, x, y], capture_output=True, text=True)
    return {{'rc': p.returncode, 'out': p.stdout.strip()}}
c1 = os.path.join(D, 'cold', 'w.stdout'); w1 = os.path.join(D, 'warm', 'w.stdout')
res['pair'] = {{'like': pr(a, b), 'cold_warm': pr(a, warm), 'two_rules': pr(a, late), 'nodisk': pr(a, nodisk),
               'lost': pr(lost, b), 'glue': pr(c1, c1), 'glue_cold_warm': pr(c1, w1), 'long': pr(long, long)}}
print(json.dumps(res))
"##
    ));
    let cold = &r["cold"];
    assert_eq!(cold["rc"], 0, "{r}");
    let line = |i: usize| cold["lines"][i].as_str().unwrap_or("").to_string();
    assert_eq!(line(0), "warp_glue: path=direct resolver=system", "{r}");
    assert_eq!(
        line(1),
        format!("warp_glue: warp sha256={}", r["warp_sha"].as_str().unwrap()),
        "{r}"
    );
    assert_eq!(
        line(2),
        "warp_glue: cold evict=run-start period_s=1 dir=".to_string()
            + pool.file_name().unwrap().to_str().unwrap(),
        "{r}"
    );
    let srv = line(3);
    let want = format!(
        "warp_glue: server exe=sleep sha256={} disk_read_bytes=",
        r["sleep_sha"].as_str().unwrap()
    );
    assert!(
        srv.starts_with(&want) && srv.contains(" cpu_ticks="),
        "the server line names the real server's binary and its disk and CPU figures: {r}"
    );
    // the evictor's effect, read from the page cache by fincore: resident before, gone after
    assert_eq!(r["cached_before"], json!(4 << 20), "{r}");
    assert_eq!(
        r["cached_after"], 0,
        "the evictor dropped the pool file: {r}"
    );
    assert_eq!(r["warm"]["rc"], 0, "{r}");
    assert!(
        !r["warm"]["lines"].to_string().contains("warp_glue: cold"),
        "a warm run carries no evictor line: {r}"
    );
    for (k, why) in [
        ("wrapper", "a wrapper is not the server"),
        ("evict_link", "not a symlink"),
        ("pid_alone", "go together"),
    ] {
        assert!(
            r[k]["rc"] == 2
                && r[k]["lines"].is_null()
                && r[k]["err"].as_str().unwrap_or("").contains(why),
            "{k}: refused before warp runs: {r}"
        );
    }
    let p = &r["pair"];
    assert_eq!(p["like"]["rc"], 0, "{r}");
    assert_eq!(
        p["like"]["out"],
        "nv-stx vs MinIO (path=direct): 100.00 vs 200.00 MiB/s, ratio 0.500; cold evict=run-start period_s=1; \
         disk read nv-stx 500 MiB (0.50 of served), MinIO 1000 MiB (0.50 of served)",
        "{r}"
    );
    assert_eq!(p["glue"]["rc"], 0, "the glue's own cold report pairs: {r}");
    assert_eq!(
        p["long"]["out"],
        "nv-stx vs MinIO (path=direct): 100.00 vs 100.00 MiB/s, ratio 1.000; cold evict=run-start period_s=1; \
         disk read nv-stx 5000 MiB (0.50 of served), MinIO 5000 MiB (0.50 of served)",
        "a 1m40s run is read as 100 s: {r}"
    );
    for (k, why) in [
        ("cold_warm", "evictor start differs"),
        ("two_rules", "evictor start differs"),
        ("glue_cold_warm", "evictor start differs"),
        ("nodisk", "no server disk_read_bytes"),
        ("lost", "no server disk_read_bytes"),
    ] {
        assert!(
            p[k]["rc"] == 3
                && p[k]["out"].as_str().unwrap_or("").contains("NO DATA")
                && p[k]["out"].as_str().unwrap_or("").contains(why),
            "{k}: {r}"
        );
    }
    std::fs::remove_dir_all(d).unwrap();
    std::fs::remove_dir_all(pool).unwrap();
}

/// Record-only attribution (XO-approved plan, 7 November 2026: T1-37 r4's GET windows were excluded on background CPU
/// that no record could name). The oracle is the real `/proc`: a planted busy process with its own command name.
/// - **Named:** sampled with `top`, a window over the burner lists it in `other_top` (by comm, CPU-s/s), with the
///   host's irq/softirq/system/user split; listing the burner's PID (as the arm's) takes it out of `other_top`, while
///   a second, unlisted burner stays named. `other_top` is host-wide by design, so the names are this run's own and
///   `TOP_N` is lifted: a concurrent run of this test on a shared builder plants its own burner (10 November 2026,
///   b38r and the backstop on b2: two `t1burner`s summed to 1.998 CPU-s/s and the foreign one stayed listed).
/// - **ENA:** `parse_ena` reads `ethtool -S`'s allowance counters, and a window's row carries their increments; every
///   L run is recorded with both hosts' increments, and L(pre) gets two record-only repeats.
/// - **page-dir:** precheck refuses a `page_dir` without perf-data.json (r4's analysis exited 1 there) or without
///   perf_page.py (r5's); unset passes.
#[test]
fn a_background_window_names_its_processes_and_the_ena_counters() {
    let r = py(r#"
import bg_sampler, t1_bed, t1_bed_run, os, shutil, subprocess, time, tempfile
out = {}
d = tempfile.mkdtemp()
# other_top is host-wide by design, so a concurrent run of this test on a shared builder (another train's nextest)
# plants a burner of its own: each run's names are its own (comm is at most 15 bytes), a second, unlisted burner
# stands for that sibling in every run, and TOP_N cannot truncate either away on a busy host
t1_bed.TOP_N = 10 ** 6
tag = str(os.getpid())[-6:]
out['names'] = ['t1b' + tag, 't1s' + tag]
burner, sibling = (os.path.join(d, n) for n in out['names'])
shutil.copy('/bin/sh', burner)
shutil.copy('/bin/sh', sibling)
pidf = os.path.join(d, 'pids')
open(pidf, 'w').close()
p = subprocess.Popen([burner, '-c', 'while :; do :; done'], start_new_session=True)
q = subprocess.Popen([sibling, '-c', 'while :; do :; done'], start_new_session=True)
def window(listed):
    with open(pidf, 'w') as f:
        f.write(listed)
    a = bg_sampler.sample(pidf, True, None)
    time.sleep(1.5)
    b = bg_sampler.sample(pidf, True, None)
    a['ena'], b['ena'] = {'bw_in_allowance_exceeded': 3}, {'bw_in_allowance_exceeded': 7}
    w = {'index': 0, 't_start_unix': a['t'] + 0.01, 't_end_unix': b['t'] - 0.01}
    return t1_bed.bg_rows({'st': [a, b]}, [w], 'nvstx', 'f')[0]
out['unlisted'] = window('')
out['listed'] = window(f'{p.pid}\n')
os.killpg(p.pid, 9); p.wait()
os.killpg(q.pid, 9); q.wait()
out['ena'] = bg_sampler.parse_ena('NIC statistics:\n     bw_in_allowance_exceeded: 12\n     pps_allowance_exceeded: 0\n'
                                  '     queue_0_tx_cnt: 99\n     bw_out_allowance_exceeded: x\n')
pre = lambda c: [ok for i, ok, _ in t1_bed.precheck('rehearsal', c) if i == 'page-dir']
pg = os.path.join(d, 'page')
os.makedirs(pg)
out['page'] = [pre({}), pre({'page_dir': os.path.join(d, 'missing')}), pre({'page_dir': pg})]
open(os.path.join(pg, 'perf-data.json'), 'w').write('{}')
out['page'].append(pre({'page_dir': pg}))  # T1-37 r5's page_dir: perf-data.json without perf_page.py
open(os.path.join(pg, 'perf_page.py'), 'w').write('')
out['page'].append(pre({'page_dir': pg}))
class T:
    def __init__(self): self.n = 0
    def run(self, h, argv, timeout=0, env=None):
        if argv[0] == 'ethtool':
            self.n += 1
            return 0, f'     bw_out_allowance_exceeded: {self.n * 10}\n', ''
        if argv[0] == 'sh' and 'iperf3 -c' in argv[2]:
            self.calls.append(argv[2])
            # Addendum 13 (B1): eight client documents, one per port, 35/8 Gbit/s each (the -R run: 40/8)
            g = 5e9 if ' -R ' in argv[2] else 4.375e9
            return 0, '\n'.join(json.dumps({'end': {'sum_received': {'bits_per_second': g},
                                                    'cpu_utilization_percent': {'host_total': 51.0, 'remote_total': 62.0}}},
                                           indent=1) for _ in range(8)) + '\n', ''
        if argv[0] == 'sh' and 'iperf3 -s' in argv[2]:
            self.calls.append(argv[2])
        return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
cfg = {'hosts': {'storage': {'alias': 'st'}, 'client': {'alias': 'cl'}}, 'outbox': d + '/ob', 'run_dir': d,
       'remote_dir': d, 'bindir': d, 'profile': 'bed', 'arms': ['nvstx'], 'cap_min': 180, 'nvstx_launcher': '/bin/true'}
tr = T(); tr.calls = []
s = t1_bed.Session('bed', cfg, transport=tr, clock=lambda: 0.0)
r = t1_bed_run.Run(s)
r.iface = {'st': 'ens5', 'cl': 'ens5'}
out['L'] = [r.line_rate('pre')] + r.line_rate_repeats('pre')
out['L_runs'] = s.session['L_runs']
out['L_reverse_runs'] = s.session.get('L_reverse_runs')
out['calls'] = tr.calls
# DENY (B1): a fan-out with a missing, failed or rate-less process is no L, never a partial sum
doc = lambda g: json.dumps({'end': {'sum_received': {'bits_per_second': g}}})
ports = list(range(5201, 5209))
out['sum_ok'] = t1_bed_run.iperf_sum(''.join(doc(1e9) for _ in ports), ports)[0]
out['sum_short'] = t1_bed_run.iperf_sum(''.join(doc(1e9) for _ in ports[:7]), ports)[0]
out['sum_err'] = t1_bed_run.iperf_sum(''.join(doc(1e9) for _ in ports[:7]) + json.dumps({'error': 'unable to connect'}), ports)
out['sum_junk'] = t1_bed_run.iperf_sum('iperf3: error - unable to connect to server\n', ports)[0]
print(json.dumps(out))
"#);
    let (burner, sibling) = (&r["names"][0], &r["names"][1]);
    // named at all is at least TOP_MIN_CPU (0.05 CPU-s/s): a busy loop's fair share on a saturated builder can be well
    // under one CPU, so no larger floor
    let busy = |top: &[Value], name: &Value| {
        top.iter()
            .any(|e| &e["comm"] == name && e["host"] == "st" && e["cpu"].as_f64().unwrap() > 0.0)
    };
    let top = r["unlisted"]["other_top"].as_array().unwrap();
    assert!(busy(top, burner), "the planted burner is named: {r}");
    assert!(busy(top, sibling), "so is the unlisted sibling: {r}");
    assert!(
        r["unlisted"]["cpu_split"]["st"]["user"].as_f64().unwrap() > 0.3,
        "{r}"
    );
    // DENY: listing the burner's PID takes it, and only it, out of other_top; the sibling (another process on the
    // host, as a concurrent run's burner would be) stays named, so a check by a shared name would go red here
    let listed = r["listed"]["other_top"].as_array().unwrap();
    assert!(
        !listed.iter().any(|e| &e["comm"] == burner),
        "a listed (arm) process is never in other_top: {r}"
    );
    assert!(
        busy(listed, sibling),
        "an unlisted process stays in other_top: {r}"
    );
    assert_eq!(
        r["unlisted"]["ena_delta"],
        json!({"st": {"bw_in_allowance_exceeded": 4}})
    );
    assert_eq!(
        r["ena"],
        json!({"bw_in_allowance_exceeded": 12, "pps_allowance_exceeded": 0})
    );
    assert_eq!(
        r["page"],
        json!([[true], [false], [false], [false], [true]]),
        "{r}"
    );
    assert_eq!(r["L"], json!([35.0, 35.0, 35.0]));
    // Addendum 13 (B1): eight servers on 5201-5208, eight clients of four flows, summed; the reverse direction once,
    // beside L(pre) only, record-only
    let calls: Vec<&str> = r["calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(
        calls.len(),
        8,
        "3 L runs + 1 reverse, each a server and a client call: {r}"
    );
    for p in 5201..=5208 {
        assert!(calls[0].contains(&format!("iperf3 -s -1 -p {p} ")), "{r}");
        assert!(
            calls[1].contains(&format!("-p {p} -t 30 -P 4 --json")),
            "{r}"
        );
    }
    assert!(
        !calls[1].contains("-p 5209") && !calls[1].contains(" -R "),
        "{r}"
    );
    assert!(calls[3].contains(" -R --json"), "the reverse run: {r}");
    let rev = r["L_reverse_runs"].as_array().unwrap();
    assert_eq!(rev.len(), 1, "{r}");
    assert_eq!(rev[0]["label"], "pre");
    assert!((rev[0]["gbit"].as_f64().unwrap() - 40.0).abs() < 1e-9);
    assert_eq!(r["sum_ok"], json!(8.0));
    assert!(r["sum_short"].is_null(), "seven of eight is no L: {r}");
    assert!(r["sum_err"][0].is_null(), "{r}");
    assert_eq!(r["sum_err"][1][7]["error"], "unable to connect");
    assert!(r["sum_junk"].is_null(), "{r}");
    let runs = r["L_runs"].as_array().unwrap();
    assert_eq!(runs.len(), 3, "{r}");
    let procs = runs[0]["procs"].as_array().unwrap();
    assert_eq!(procs.len(), 8, "{r}");
    assert_eq!(procs[0]["port"], 5201);
    assert_eq!(procs[7]["port"], 5208);
    assert_eq!(procs[0]["cpu_client_pct"], 51.0);
    assert_eq!(procs[0]["cpu_server_pct"], 62.0);
    assert_eq!(runs[0]["label"], "pre");
    assert_eq!(runs[2]["label"], "pre repeat 2");
    // two ethtool reads per host before the run and two after: each host's counter moved by 20
    assert_eq!(
        runs[0]["ena_delta"],
        json!({"st": {"bw_out_allowance_exceeded": 20}, "cl": {"bw_out_allowance_exceeded": 20}})
    );
}

/// §6's background CPU is the host's busy time minus the arm's own processes. T1-37 r3 listed only the lb, so the
/// storage, PD and TiKV CPU was scored as background and every window was excluded (XO ruling, 6 November 2026).
/// - **The sampler** counts each listed PID's whole process tree, so a wrapper (`timeout`, `setsid`) counts its server
///   child. Oracles: a hand-built process table, and the real `/proc` for a running `timeout` wrapper whose shell child
///   burns CPU (the wrapper alone reads about 0 ticks; the tree reads the child's).
/// - **The bed** writes every arm process to the storage host's `.pids` file: the lb and storage from the launcher, PD
///   and TiKV from bed-meta's PID files; MinIO's server for MinIO. DENY: a role it cannot find is named, and that
///   config's windows are then marked bg_unavailable instead of being scored on a wrong figure.
#[test]
fn every_co_hosted_arm_process_is_the_arms_and_never_background() {
    let r = py(r#"
import bg_sampler, t1_bed, t1_bed_run, os, subprocess, time, tempfile
out = {}
table = {'10': ('1', 0), '11': ('10', 500), '12': ('11', 300), '20': ('1', 100), '30': ('10', 50)}
out['tree'] = bg_sampler.tree_ticks(['10', '30', '99'], table)
p = subprocess.Popen(['timeout', '60', 'sh', '-c', 'i=0; while [ $i -lt 2000000 ]; do i=$((i+1)); done; sleep 60'],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
time.sleep(1.5)
w = str(p.pid)
out['real'] = [bg_sampler.pid_ticks(w), bg_sampler.tree_ticks([w])[w]]
os.killpg(p.pid, 9); p.wait()
d = tempfile.mkdtemp()
class T:
    def __init__(self, gone=()): self.calls, self.gone = [], gone
    def run(self, h, argv, timeout=0, env=None):
        self.calls.append(argv)
        if 'pid' in argv and '--role' in argv:
            return 0, {'lb': '101\n', 'storage': '102\n'}[argv[argv.index('--role') + 1]], ''
        if argv[0] == 'cat' and argv[1].endswith('.pid'):
            n = os.path.basename(argv[1])[:-4]
            return (1, '', 'gone') if n in self.gone else (0, {'pd': '103\n', 'tikv': '104\n', 'minio': '105\n'}[n], '')
        return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
cfg = {'hosts': {'storage': {'alias': 'st'}, 'client': {'alias': 'cl'}}, 'outbox': d + '/ob', 'run_dir': d,
       'remote_dir': d, 'bindir': d, 'profile': 'rehearsal', 'arms': ['minio', 'nvstx'], 'cap_min': 180,
       'nvstx_launcher': '/bin/true'}
for key, gone in (('all', ()), ('tikv_gone', ('tikv',))):
    t = T(gone)
    r = t1_bed_run.Run(t1_bed.Session('rehearsal', cfg, transport=t, clock=lambda: 0.0))
    r.bg, r.cuts, r.iface, r.skew = [], [], {'st': 'lo', 'cl': 'lo'}, 0.0
    out[key] = {'bg_pids': list(r.arm_bg_pids('nvstx'))}
    r.config(1, 'nvstx', 'put', 64 << 20, 32, 10)
    out[key]['pidfiles'] = [a[2].split(' > ')[0] for a in t.calls
                            if a[:2] == ['sh', '-c'] and 'printf' in a[2] and '-storage.pids' in a[2]]
out['minio'] = list(t1_bed_run.Run(t1_bed.Session('rehearsal', cfg, transport=T(), clock=lambda: 0.0))
                    .arm_bg_pids('minio'))
print(json.dumps(out))
"#);
    // a wrapper's tree holds its children; a listed descendant counts once, under itself; a gone PID is null
    assert_eq!(r["tree"], json!({"10": 800, "30": 50, "99": null}), "{r}");
    let (own, tree) = (
        r["real"][0].as_u64().unwrap(),
        r["real"][1].as_u64().unwrap(),
    );
    assert!(
        own <= 2 && tree >= 5,
        "the wrapper's own ticks miss its child's CPU: {r}"
    );
    assert_eq!(
        r["all"]["bg_pids"],
        json!([{"lb": "101", "storage": "102", "pd": "103", "tikv": "104"}, []])
    );
    assert_eq!(
        r["all"]["pidfiles"],
        json!(["printf '%s\\n' 101 102 103 104"]),
        "every arm process is listed for the storage host: {r}"
    );
    assert_eq!(
        r["tikv_gone"]["bg_pids"],
        json!([{"lb": "101", "storage": "102", "pd": "103"}, ["tikv"]])
    );
    assert_eq!(r["minio"], json!([{"minio": "105"}, []]));
}

/// D37 is mandatory (XO ruling, 6 November 2026, after T1-37 r3 ran unpaired: its MinIO arm never started because the
/// bed lacked `pins.tsv`).
/// - **The kit:** every file `minio-baseline.sh` reads beside itself (`$HERE/<name>`) is shipped to the bed's tools
///   directory. The oracle is the script's own text.
/// - **DENY:** in a two-arm session whose MinIO arm cannot start (minio-baseline's record write fails), or starts but
///   fails its object check (B3 NoData, pilot review HIGH), the tier raises `Unpaired` before any nv-stx call, so the
///   session closes as NoData instead of running the nv-stx arm alone. Tier 4 follows the same rule (XO ruling on
///   #904's M1): no nv-stx Tier 4 step, populate or GET without MinIO's.
/// - **PRESERVE:** a MinIO-only session records MinIO's NoData and goes on; a two-arm session whose MinIO starts and
///   passes its object check goes on to the nv-stx arm.
/// - **analysis-src:** the closing analysis refuses a `src` outside `evidence/` (r3's analysis exited 2), so precheck
///   refuses it first; an `evidence/` path and the default pass.
#[test]
fn a_two_arm_session_never_runs_the_nvstx_arm_unpaired() {
    let r = py(r#"
import t1_bed, t1_bed_run, os, re, tempfile
out = {}
class T:
    def __init__(self, rc=0): self.calls, self.rc = [], rc
    def run(self, h, argv, timeout=0, env=None):
        self.calls.append(argv)
        if any(str(a).endswith('minio-baseline.sh') for a in argv) and 'start' in argv:
            return self.rc, '', 'minio-baseline: could not write the record'
        return 0, '', ''
    def put(self, *a): pass
    def get(self, *a): pass
d = tempfile.mkdtemp()
def cfg(arms, profile='rehearsal'):
    return {'hosts': {'storage': {'alias': 'st'}, 'client': {'alias': 'cl'}}, 'outbox': d + '/ob', 'run_dir': d,
            'remote_dir': d, 'bindir': d, 'profile': profile, 'arms': arms, 'cap_min': 180,
            'nvstx_launcher': '/bin/true', 'drives': ['/x']}
r = t1_bed_run.Run(t1_bed.Session('bed', cfg(['minio', 'nvstx'], 'bed'), transport=T(), clock=lambda: 0.0))
ms = r.local_tools['minio-baseline.sh']
beside = sorted(set(re.findall(r'\$HERE/([A-Za-z0-9_.-]+)', open(ms).read())))
out['beside'] = {n: n in r.local_tools and os.path.isfile(r.local_tools[n]) and r.tool(n) == os.path.join(d, 'tools', n)
                 for n in beside}
for key, arms, rc, check in (('paired_fails', ['minio', 'nvstx'], 3, True),
                             ('minio_only_fails', ['minio'], 3, True),
                             ('paired_check_red', ['minio', 'nvstx'], 0, False),
                             ('paired_starts', ['minio', 'nvstx'], 0, True)):
    t = T(rc)
    s = t1_bed.Session('rehearsal', cfg(arms), transport=t, clock=lambda: 0.0)
    r = t1_bed_run.Run(s)
    r.bg, r.cuts, r.iface, r.skew = [], [], {'st': 'lo', 'cl': 'lo'}, 0.0
    # the object check (B3) is stubbed: green, or red (MinIO up, but no figure it could be paired with)
    r.object_check = lambda arm, r=r, ok=check: r.object_ok.__setitem__(arm, (ok, 'stub'))
    try:
        r.tier(1, [('put', 64 << 20, 32)], 10)
        res = 'returned'
    except t1_bed_run.Unpaired:
        res = 'Unpaired'
    out[key] = [res, any(a == '/bin/true' or str(a).endswith('bed-meta.py') for c in t.calls for a in c),
                [x['step'] for x in s.ledger if x['step'].startswith('tier 1 nvstx')]]
# Tier 4 (XO ruling on #904's M1): the same rule; B4's rehearsal withholding is lifted so MinIO reaches its bring-up
for key, arms, rc, check in (('t4_paired_fails', ['minio', 'nvstx'], 3, True),
                             ('t4_paired_check_red', ['minio', 'nvstx'], 0, False),
                             ('t4_minio_only_fails', ['minio'], 3, True)):
    t = T(rc)
    s = t1_bed.Session('rehearsal', cfg(arms), transport=t, clock=lambda: 0.0)
    r = t1_bed_run.Run(s)
    r.bg, r.cuts, r.iface, r.skew = [], [], {'st': 'lo', 'cl': 'lo'}, 0.0
    r.object_ok = {'minio': (check, 'stub'), 'nvstx': (True, 'stub')}
    r.perf_withheld = lambda arm: None
    try:
        r.tier4()
        res = 'returned'
    except t1_bed_run.Unpaired:
        res = 'Unpaired'
    out[key] = [res, [x['step'] for x in s.ledger if x['step'].startswith('tier 4 nvstx')],
                any('nvstx-t4' in str(a) for c in t.calls for a in c)]
pre = lambda c: [ok for i, ok, _ in t1_bed.precheck('rehearsal', c) if i == 'analysis-src']
out['src'] = [pre({}), pre({'src': 'evidence/runs/t1-37-r4/README.md'}), pre({'src': 'main 59166915d (T1-37 r3)'})]
print(json.dumps(out))
"#);
    assert_eq!(r["beside"], json!({"pins.tsv": true}), "{r}");
    assert_eq!(
        r["paired_fails"],
        json!(["Unpaired", false, []]),
        "no nv-stx call: {r}"
    );
    assert_eq!(r["minio_only_fails"], json!(["returned", false, []]));
    assert_eq!(
        r["paired_check_red"],
        json!(["Unpaired", false, []]),
        "MinIO up but its object check red: still no pair, so no nv-stx arm: {r}"
    );
    assert_eq!(
        r["paired_starts"][0], "returned",
        "MinIO started: the nv-stx arm is next: {r}"
    );
    assert!(
        !r["paired_starts"][2].as_array().unwrap().is_empty(),
        "the nv-stx arm's tier step was reached: {r}"
    );
    assert_eq!(r["src"], json!([[true], [true], [false]]));
    // Tier 4: never nv-stx alone (no nv-stx step, no nv-stx populate or GET); a MinIO-only session goes on
    for k in ["t4_paired_fails", "t4_paired_check_red"] {
        assert_eq!(r[k], json!(["Unpaired", [], false]), "{k}: {r}");
    }
    assert_eq!(r["t4_minio_only_fails"], json!(["returned", [], false]));
}

/// A GET is a media measure only at or below the stage-A read ceiling (XO ruling, 6 November 2026: T1-37 r3's GET ran
/// at 4.64 GB/s against a 2.897 GB/s read ceiling, so the page cache served it). Tier 4's uncached pass (a set of
/// 1.5 x RAM read once, A3.9) is the media GET: above the ceiling it is NoData and not a media measure, and a MinIO
/// pass above it voids the comparison; at or below, it is assessed against min(L, read) as before.
#[test]
fn an_uncached_get_above_the_read_ceiling_is_not_a_media_measure() {
    let r = py(r#"
import os
sys.path.insert(0, os.path.dirname(sys.path[0]))
import t1_analyse
summ = {'content': 'random', 'refused': {}, 'product_failure': False}
out = {}
for key, gbs in (('above', 4.64), ('at', 2.897), ('below', 2.5)):
    t1_analyse.uncached_pass = lambda d_, arm, name, g=gbs: (g, dict(summ))
    a = t1_analyse.uncached_assessment('x', {'nvstx': 'n', 'minio': 'm'}, 4.1, {'read_gb_per_s': 2.897})
    out[key] = [a.get('media_measure'), a['status'], a.get('comparison')]
print(json.dumps(out))
"#);
    assert_eq!(
        r["above"][0],
        json!({"nvstx": false, "minio": false}),
        "{r}"
    );
    assert!(
        r["above"][1]
            .as_str()
            .unwrap()
            .starts_with("NoData: the nv-stx uncached pass (4.640 GB/s) is above"),
        "{r}"
    );
    assert!(r["above"][2].as_str().unwrap().starts_with("void:"), "{r}");
    assert_eq!(
        r["at"],
        json!([{"nvstx": true, "minio": true}, "not demonstrated (single pass, no CI)", null])
    );
    // 2.5 / min(4.1, 2.897) = 86 % < 90 %
    assert_eq!(r["below"][1], "defect candidate (single pass)");
}
