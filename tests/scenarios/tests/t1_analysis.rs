//! The D36 T1 analysis pipeline (`tests/benchmarks/d36-raw-s3/t1/t1_analyse.py`) applies the pre-registered rules
//! (T1 §3, §6-§8, Addendum 1, Addendum 2 A2.2-A2.5) to synthetic outboxes and writes the performance page. Each D37
//! verdict, the first-match order, an A/A failure, a background exclusion, session NoData, a product failure and a MinIO
//! ETag mismatch each have a fixture whose expected outcome is computed by hand from the rule text, not by the tool.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const MIB64: u64 = 64 << 20;
/// Zero-sum jitter pattern: small, symmetric, so a flat arm's A/A passes.
const JIT: [f64; 10] = [0.3, -0.2, 0.1, -0.4, 0.2, -0.1, 0.4, -0.3, 0.0, 0.0];

fn bench() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks")
}

fn flat(mean: f64, j: f64) -> Vec<f64> {
    JIT.iter().map(|k| mean * (1.0 + j * k)).collect()
}

struct Cfg {
    arm: &'static str,
    mix: &'static str,
    windows: Vec<f64>,
    product_failure: bool,
    refused: Value,
    /// A4.5: the stage-A drive's sectors read across the scored span; `None` is 1 % of the credited bytes (cached).
    disk_sectors: Option<u64>,
}

fn cfg(arm: &'static str, mix: &'static str, windows: Vec<f64>) -> Cfg {
    Cfg {
        arm,
        mix,
        windows,
        product_failure: false,
        refused: json!({}),
        disk_sectors: None,
    }
}

/// A4.5 fixture: each window lasts 10 s and credits `gb_per_s × 10 s` bytes.
const WIN_S: f64 = 10.0;
/// The one stage-A drive of the fixture bed.
const DRIVE: &str = "nvme1n1";

/// The bytes a fixture configuration credits (the oracle side of A4.5's denominator, computed here).
fn credited(windows: &[f64]) -> u64 {
    windows
        .iter()
        .map(|g| (g * 1e9 * WIN_S).round() as u64)
        .sum()
}

/// One kit `samples.jsonl` with two samples bracketing `[t0, t1]` and `sectors` read between them. The other ten
/// diskstats counters are arbitrary; only index 2 (sectors read) is A4.5's.
fn disk_samples(t0: f64, t1: f64, sectors: u64) -> String {
    let at = |t: f64, s: u64| json!({"k": 0, "t_unix": t, "cpu_s": 0.0, "disk": {DRIVE: [7, 0, 1000 + s, 0, 9, 0, 0, 0, 0, 0, 0]}});
    format!("{}\n{}\n", at(t0 - 0.5, 0), at(t1 + 0.5, sectors))
}

/// The four Tier 1 configurations (both arms, PUT and GET, 64 MiB, c32); GET arms are flat and equal.
fn base(nv_put: Vec<f64>, mn_put: Vec<f64>) -> Vec<Cfg> {
    vec![
        cfg("nvstx", "put", nv_put),
        cfg("minio", "put", mn_put),
        cfg("nvstx", "get", flat(4.45, 0.01)),
        cfg("minio", "get", flat(4.45, 0.01)),
    ]
}

/// Writes one outbox (bed T1-37, x86_64) and returns its path.
fn outbox(
    name: &str,
    cfgs: &[Cfg],
    session_edit: impl FnOnce(&mut Value),
    bg: &[Value],
) -> PathBuf {
    let root = std::env::temp_dir().join(format!("nvstx-t1ana-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let d = root.join("t1-37-x86_64");
    std::fs::create_dir_all(&d).unwrap();
    let mut configs = Vec::new();
    for (k, c) in cfgs.iter().enumerate() {
        let file = format!("{}--{}-64m-c32.jsonl", c.arm, c.mix);
        let disk = format!("disk-{}-{}.jsonl", c.arm, c.mix);
        let t0 = 1_000_000.0 + 1000.0 * k as f64;
        let mut text = String::new();
        for (i, g) in c.windows.iter().enumerate() {
            let ts = t0 + WIN_S * i as f64;
            text += &format!(
                "{}\n",
                json!({"kind": "s3load.window", "index": i, "gb_per_s": g,
                       "credited_bytes": (g * 1e9 * WIN_S).round() as u64,
                       "t_start_unix": ts, "t_end_unix": ts + WIN_S})
            );
        }
        let sectors = c.disk_sectors.unwrap_or(credited(&c.windows) / 100 / 512);
        std::fs::write(
            d.join(&disk),
            disk_samples(t0, t0 + WIN_S * c.windows.len() as f64, sectors),
        )
        .unwrap();
        text += &format!(
            "{}\n",
            json!({"kind": "s3load.summary", "refused": c.refused, "product_failure": c.product_failure,
                   "content": "random"})
        );
        std::fs::write(d.join(&file), text).unwrap();
        configs.push(
            json!({"arm": c.arm, "mix": c.mix, "size": MIB64, "concurrency": 32, "tier": 1,
                            "file": file, "rerun_file": null, "disk_samples": disk}),
        );
    }
    let mut s = json!({"session": "d36-t1-fixture", "bed": "T1-37", "arch": "x86_64", "health_pre": true,
        "health_post": true, "falsification_ok": true, "L_pre_gbit": 36.94, "L_post_gbit": 36.94,
        "stage_c_gb_per_s": 6.0, "minio": {"release": "fixture", "parity": 0},
        "build_profile": "release", "instance_restarted": false,
        "stage_a": {"write_gb_per_s": 9.0, "read_gb_per_s": 9.2, "drives": [DRIVE]},
        "tiers": [{"tier": 1, "L_before_gbit": 36.94, "L_after_gbit": 36.94}],
        "drift_probes": [{"tier": 1, "minio_gb_per_s": 5.0, "nvstx_gb_per_s": 5.0}], "configs": configs});
    session_edit(&mut s);
    std::fs::write(d.join("session.json"), s.to_string()).unwrap();
    // a clean background row for every window (A3.12 requires one), then the test's own rows, which win per window
    let mut bgt = String::new();
    for c in cfgs {
        let file = format!("{}--{}-64m-c32.jsonl", c.arm, c.mix);
        for i in 0..c.windows.len() {
            bgt += &format!(
                "{}\n",
                json!({"arm": c.arm, "file": file, "index": i, "steal_pct": 0.0, "other_cpu": 0.0,
                       "nic_err_delta": 0, "kit_cpu": 0.0})
            );
        }
    }
    bgt += &bg.iter().map(|b| format!("{b}\n")).collect::<String>();
    std::fs::write(d.join("windows-bg.jsonl"), bgt).unwrap();
    // the warp oracle agrees with the driver: its figure is each config's median window (robust to an outlier)
    let oracle: Vec<Value> = cfgs
        .iter()
        .map(|c| {
            let mut w = c.windows.clone();
            w.sort_by(|a, b| a.partial_cmp(b).unwrap());
            json!({"arm": c.arm, "mix": c.mix, "warp_gb_per_s": w[w.len() / 2]})
        })
        .collect();
    std::fs::write(d.join("oracle.json"), Value::Array(oracle).to_string()).unwrap();
    root
}

/// Runs the pipeline into a scratch copy of the page; returns (rc, analysis JSON, generated Markdown).
fn analyse(ob: &Path) -> (i32, Value, String) {
    let page = ob.join("page");
    std::fs::create_dir_all(&page).unwrap();
    for f in [
        "perf-data.json",
        "perf_page.py",
        "PERFORMANCE.md",
        "performance.html",
    ] {
        std::fs::copy(bench().join("performance").join(f), page.join(f)).unwrap();
    }
    let out = Command::new("python3")
        .arg("-I")
        .arg("-B")
        .arg(bench().join("d36-raw-s3/t1/t1_analyse.py"))
        .arg("--outbox")
        .arg(ob)
        .args([
            "--src",
            "evidence/runs/d36-t1-fixture/README.md (fixture)",
            "--page-dir",
        ])
        .arg(&page)
        .output()
        .expect("python3 runs (harness)");
    let rc = out.status.code().unwrap_or(-1);
    assert!(rc == 0, "{}", String::from_utf8_lossy(&out.stderr));
    let a: Value =
        serde_json::from_str(&std::fs::read_to_string(ob.join("t1-analysis.json")).unwrap())
            .unwrap();
    // the page regenerated from the upserted data is fresh: --check passes on it
    let chk = Command::new("python3")
        .args(["-I", "-B"])
        .arg(page.join("perf_page.py"))
        .arg("--check")
        .arg("--dir")
        .arg(&page)
        .status()
        .unwrap();
    assert!(chk.success(), "perf_page --check on the upserted copy");
    (
        rc,
        a,
        std::fs::read_to_string(page.join("PERFORMANCE.md")).unwrap(),
    )
}

fn conf<'a>(a: &'a Value, arm: &str, mix: &str) -> &'a Value {
    a["results"][0]["configs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["arm"] == arm && c["mix"] == mix)
        .unwrap()
}

fn md_row(md: &str, what: &str) -> String {
    md.lines()
        .find(|l| l.starts_with("| ") && l.contains(what) && l.contains("T1-37"))
        .unwrap()
        .to_owned()
}

fn done(ob: PathBuf) {
    std::fs::remove_dir_all(ob).unwrap();
}

#[test]
fn the_t_quantiles_match_the_published_table() {
    let out = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import importlib.util as u\ns=u.spec_from_file_location('a',{:?});m=u.module_from_spec(s);s.loader.exec_module(m)\n\
             print(' '.join('%.3f'%m.t_ppf(p,d) for p,d in [(0.975,4),(0.975,9),(0.95,9),(0.975,30),(0.95,4)]))",
            bench().join("d36-raw-s3/t1/t1_analyse.py")
        ))
        .output()
        .expect("python3 runs (harness)");
    // the independent oracle: a printed Student-t table
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "2.776 2.262 1.833 2.042 2.132"
    );
}

/// PREREGISTRATION Addendum 11, each rule against hand-worked figures (the oracle is the arithmetic written here).
/// (a) §6: the host's irq + softirq and the sampler are subtracted with the kit. ALLOW: Step P's nv-stx GET window
/// (other 1.60, kit 0.02, sampler 0.05, irq + softirq 1.50) is 0.03, kept. DENY: an unlisted busy process on top
/// (other 2.30) is 0.73, still over 0.5. A record without the new fields subtracts only the kit (1.58).
/// (b) L: the median of the pre runs; a post run 12 s after a pool delete is left out.
/// (c) the uncached read: at least 90 % of the set from the drives, by diskstats.
#[test]
fn addendum_11_background_l_medians_and_the_uncached_read() {
    let out = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import importlib.util as u, json\ns=u.spec_from_file_location('a',{:?});m=u.module_from_spec(s);s.loader.exec_module(m)\n\
             r=lambda x: None if x is None else round(x, 4)\n\
             print(json.dumps({{\n\
             'allow': r(m.bg_excess({{'other_cpu':1.60,'kit_cpu':0.02,'sampler_cpu':0.05,'netstack_cpu':1.50}})),\n\
             'deny': r(m.bg_excess({{'other_cpu':2.30,'kit_cpu':0.02,'sampler_cpu':0.05,'netstack_cpu':1.50}})),\n\
             'old': r(m.bg_excess({{'other_cpu':1.60,'kit_cpu':0.02}})),\n\
             'floor': r(m.bg_excess({{'other_cpu':1.00,'netstack_cpu':1.50}})),\n\
             'step_p': [r(x) for x in m.l_medians({{'L_pre_gbit':34.45,'L_pre_repeat_gbit':[37.22,34.97],\n\
               'L_post_gbit':29.16,'L_post_repeat_gbit':[36.92,36.28],\n\
               'L_runs':[{{'label':'post','since_delete_s':12.0}},{{'label':'post repeat 1','since_delete_s':330.0}}]}})],\n\
             'r4': [r(x) for x in m.l_medians({{'L_pre_gbit':34.87,'L_post_gbit':37.23}})],\n\
             'all_late': [r(x) for x in m.l_medians({{'L_pre_gbit':35.0,'L_post_gbit':36.0,\n\
               'L_runs':[{{'label':'post','since_delete_s':1.0}}]}})],\n\
             'unc_ok': m.uncached_read({{'set_bytes':100,'disk_read_bytes':95}}),\n\
             'unc_cached': m.uncached_read({{'set_bytes':100,'disk_read_bytes':50}}),\n\
             'unc_none': m.uncached_read({{'set_bytes':100,'disk_read_bytes':None}}),\n\
             'unc_absent': m.uncached_read(None)}}))",
            bench().join("d36-raw-s3/t1/t1_analyse.py")
        ))
        .output()
        .expect("python3 runs (harness)");
    let r: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    // (a) 1.60 - 0.02 - 0.05 - 1.50 = 0.03; 2.30 - 1.57 = 0.73 > 0.5; 1.60 - 0.02 = 1.58; never below 0
    assert_eq!(r["allow"], 0.03, "{r}");
    assert_eq!(r["deny"], 0.73, "{r}");
    assert_eq!(r["old"], 1.58, "{r}");
    assert_eq!(r["floor"], 0.0, "{r}");
    // (b) pre: median(34.45, 37.22, 34.97) = 34.97; post: 29.16 is 12 s after a delete, so median(36.92, 36.28) = 36.60
    assert_eq!(r["step_p"], json!([34.97, 36.6]), "{r}");
    // a session with one run each keeps §3's figures: r4's 34.87 / 37.23, 6.5 % apart, stays NoData under the 5 % rule
    assert_eq!(r["r4"], json!([34.87, 37.23]), "{r}");
    // every post run too soon after a delete: no L(post)
    assert_eq!(r["all_late"], json!([35.0, null]), "{r}");
    // (c) 95 % from the drives is uncached; 50 % is not, and says so; no diskstats decides nothing but NoData
    assert!(r["unc_ok"].is_null(), "{r}");
    assert!(r["unc_cached"].as_str().unwrap().contains("50.0 %"), "{r}");
    assert!(
        r["unc_none"].as_str().unwrap().contains("no diskstats"),
        "{r}"
    );
    assert!(r["unc_absent"].is_null(), "{r}");
}

#[test]
fn faster_and_meets() {
    let ob = outbox(
        "faster",
        &base(flat(4.50, 0.01), flat(4.30, 0.01)),
        |_| {},
        &[],
    );
    let (_, a, md) = analyse(&ob);
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "meets",
        "4.50 / 4.6175 = 97.5 %, LB ≥ 95 %"
    );
    let row = md_row(&md, "S3 64 MiB PUT");
    assert!(row.contains("faster") && row.contains("meets"), "{row}");
    done(ob);
}

#[test]
fn equivalent() {
    let ob = outbox(
        "equiv",
        &base(flat(4.40, 0.01), flat(4.40, 0.01)),
        |_| {},
        &[],
    );
    let (_, _, md) = analyse(&ob);
    assert!(md_row(&md, "S3 64 MiB PUT").contains("equivalent"));
    done(ob);
}

#[test]
fn slower_is_a_defect_verdict_and_below_target() {
    let ob = outbox(
        "slower",
        &base(flat(4.20, 0.01), flat(4.50, 0.01)),
        |_| {},
        &[],
    );
    let (_, a, md) = analyse(&ob);
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "below target",
        "4.20 / 4.6175 = 91 %: ≥ 90 %, LB < 95 %"
    );
    assert!(md_row(&md, "S3 64 MiB PUT").contains("SLOWER (defect)"));
    done(ob);
}

#[test]
fn slower_inside_two_percent_is_still_slower_first_match_wins() {
    let ob = outbox(
        "slower-small",
        &base(flat(4.356, 0.001), flat(4.40, 0.001)),
        |_| {},
        &[],
    );
    let (_, a, md) = analyse(&ob);
    let ci = &a["results"][0]["d37"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mix"] == "put")
        .unwrap()["ci"];
    let (lo, hi) = (ci[0].as_f64().unwrap(), ci[1].as_f64().unwrap());
    assert!(
        hi < 0.0 && lo > -0.02,
        "a CI wholly below 0 and inside ±2 %: {lo} {hi}"
    );
    let row = md_row(&md, "S3 64 MiB PUT");
    assert!(
        row.contains("SLOWER (defect)") && !row.contains("equivalent"),
        "{row}"
    );
    done(ob);
}

#[test]
fn a_wide_ci_with_a_passing_a_a_is_not_demonstrated() {
    // a linear ramp of ±6 %: consecutive pairs differ by a constant 1.33 % (the A/A passes), but the Welch spread is
    // wide, so the CI holds 0 and reaches past ±2 %
    let ramp: Vec<f64> = (0..10)
        .map(|i| 4.40 * (0.94 + 0.12 * f64::from(i) / 9.0))
        .collect();
    let ob = outbox("notdem", &base(ramp.clone(), ramp), |_| {}, &[]);
    let (_, a, md) = analyse(&ob);
    assert_eq!(a["results"][0]["aa"]["nvstx-put"]["pass"], true);
    assert!(md_row(&md, "S3 64 MiB PUT").contains("not demonstrated (re-run)"));
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "inconclusive",
        "the per-arm half-width exceeds 2 % (§8)"
    );
    done(ob);
}

#[test]
fn an_a_a_failure_is_inconclusive_and_forces_not_demonstrated() {
    // pairs alternate −2 % / +2 %: every pair differs by 4 % of the mean, so |mean d| + hw > 2 % (Addendum 1)
    let alt: Vec<f64> = (0..10)
        .map(|i| 4.50 * if i % 2 == 0 { 0.98 } else { 1.02 })
        .collect();
    let ob = outbox("aafail", &base(alt, flat(4.30, 0.01)), |_| {}, &[]);
    let (_, a, md) = analyse(&ob);
    assert_eq!(a["results"][0]["aa"]["nvstx-put"]["pass"], false);
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "inconclusive",
        "T1 §6 and #369: inconclusive, never meets"
    );
    let row = md_row(&md, "S3 64 MiB PUT");
    assert!(
        row.contains("not demonstrated (A/A failed)") && !row.contains("faster"),
        "{row}"
    );
    done(ob);
}

#[test]
fn an_excluded_window_leaves_the_mean_and_too_few_windows_is_nodata() {
    // 11 windows, the fourth an outlier the host flagged (steal 2 %): excluded, 10 remain, the mean is the flat one
    let mut w = flat(4.40, 0.01);
    w.insert(3, 1.0);
    let bg = [
        json!({"arm": "nvstx", "file": "nvstx--put-64m-c32.jsonl", "index": 3, "steal_pct": 2.0,
                     "other_cpu": 0.0, "nic_err_delta": 0}),
    ];
    let ob = outbox("excl", &base(w, flat(4.40, 0.01)), |_| {}, &bg);
    let (_, a, _) = analyse(&ob);
    let c = conf(&a, "nvstx", "put");
    assert_eq!(
        (c["valid_windows"].as_u64(), c["verdict"].as_str()),
        (Some(10), Some("meets"))
    );
    assert!(
        (c["mean"].as_f64().unwrap() - 4.40).abs() < 0.01,
        "the outlier is out: {}",
        c["mean"]
    );
    assert!(c["excluded"]["3"].as_str().unwrap().contains("steal"));
    done(ob);
    // only 10 windows with one excluded: 9 valid, below the tier's 10, so NoData (§7)
    let ob = outbox(
        "excl-short",
        &base(flat(4.40, 0.01), flat(4.40, 0.01)),
        |_| {},
        &bg,
    );
    let (_, a, md) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "put")["verdict"], "NoData");
    assert!(md_row(&md, "S3 64 MiB PUT").contains("NoData"));
    done(ob);
}

#[test]
fn session_and_arm_nodata_rules() {
    // L(pre) 36.94 vs L(post) 34.0: 8.3 % apart, the bed changed under the run (§3)
    let ob = outbox(
        "ldrift",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |s| s["L_post_gbit"] = json!(34.0),
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert!(
        a["results"][0]["session_nodata"][0]
            .as_str()
            .unwrap()
            .contains("L(pre)")
    );
    assert!(
        a["results"][0]["configs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["verdict"] == "NoData")
    );
    done(ob);
    // a MinIO ETag that is not MD5 makes the MinIO arm NoData, never "MinIO slower" (A2.2)
    let mut c = base(flat(4.5, 0.01), flat(4.3, 0.01));
    c[1].refused = json!({"etag-mismatch": 3});
    let ob = outbox("etag", &c, |_| {}, &[]);
    let (_, a, md) = analyse(&ob);
    assert_eq!(conf(&a, "minio", "put")["verdict"], "NoData");
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "meets",
        "nv-stx's own verdict is unaffected"
    );
    assert!(md_row(&md, "S3 64 MiB PUT").contains("NoData: an arm is NoData"));
    done(ob);
}

/// XO ruling of 6 November 2026 (nv-stx2's PREREGISTRATION addendum): a tier whose s3-load summary counts any refused
/// request is NoData, with its per-reason counts kept, never scored on the requests that were credited. The same
/// windows without the refusal are scored ("meets", the base case above).
#[test]
fn a_tier_with_a_refused_request_is_nodata() {
    let mut c = base(flat(4.5, 0.01), flat(4.3, 0.01));
    c[0].refused = json!({"status-503": 1});
    let ob = outbox("refused1", &c, |_| {}, &[]);
    let (_, a, _) = analyse(&ob);
    let nv = conf(&a, "nvstx", "put");
    assert_eq!(nv["verdict"], "NoData", "{nv}");
    assert_eq!(
        nv["refused"],
        json!({"status-503": 1}),
        "the counts are kept: {nv}"
    );
    assert!(
        nv["nodata"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("1 refused request(s)")),
        "{nv}"
    );
    done(ob);
    let ob = outbox(
        "refused0",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |_| {},
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "meets",
        "no refusal: scored"
    );
    done(ob);
}

#[test]
fn a_read_back_failure_is_a_defect() {
    let mut c = base(flat(4.5, 0.01), flat(4.3, 0.01));
    c[0].product_failure = true;
    let ob = outbox("pf", &c, |_| {}, &[]);
    let (_, a, _) = analyse(&ob);
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        "defect",
        "§3: a product failure, never a pass"
    );
    done(ob);
}

/// DENY: a session.json naming a file outside its directory, and an all-zero line rate, are an invalid outbox (exit 2),
/// never a traceback or a read outside the outbox. PRESERVE: every fixture above runs with rc 0.
#[test]
fn an_invalid_outbox_is_refused_with_exit_2() {
    let run = |ob: &Path| {
        Command::new("python3")
            .args(["-I", "-B"])
            .arg(bench().join("d36-raw-s3/t1/t1_analyse.py"))
            .arg("--outbox")
            .arg(ob)
            .args(["--src", "evidence/runs/x/README.md"])
            .output()
            .expect("python3 runs (harness)")
    };
    let base_cfgs = base(flat(4.5, 0.01), flat(4.3, 0.01));
    let ob = outbox(
        "escape",
        &base_cfgs,
        |s| s["configs"][0]["file"] = json!("../../etc/passwd"),
        &[],
    );
    let out = run(&ob);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("plain name"));
    done(ob);
    let ob = outbox(
        "zero-l",
        &base_cfgs,
        |s| {
            s["L_pre_gbit"] = json!(0.0);
            s["L_post_gbit"] = json!(0.0);
        },
        &[],
    );
    assert_eq!(run(&ob).status.code(), Some(2));
    done(ob);
}

/// T1 Addendum 3 (EX-D0-16). PRESERVE: at MinIO EC:0 with no SLOWER row the MinIO condition is met, and the media
/// figures are recorded (4.50 / 9.0 = 50 % of the write ceiling; min(L, media) is L). DENY: MinIO at EC:2 makes it
/// NoData; a SLOWER row makes it "not met"; a debug build, an instance restart or a missing record of either makes the
/// session NoData (A3.1, A3.5).
#[test]
fn addendum_3_ex_d0_16_rules() {
    let ob = outbox(
        "a3-met",
        &base(flat(4.50, 0.01), flat(4.30, 0.01)),
        |_| {},
        &[],
    );
    let (_, a, _) = analyse(&ob);
    let r = &a["results"][0];
    assert_eq!(r["ex_d0_16_minio_condition"], "met");
    let c = conf(&a, "nvstx", "put");
    assert!(
        (c["pct_of_media"].as_f64().unwrap() - 50.0).abs() < 0.5,
        "{}",
        c["pct_of_media"]
    );
    assert!(
        (c["pct_of_min_L_media"].as_f64().unwrap() - c["pct_of_L"].as_f64().unwrap()).abs() < 1e-9
    );
    assert_eq!(
        conf(&a, "nvstx", "get")["media_note"],
        "GET read path measured cached (A4.5)"
    );
    // a Tier 1/2 GET reads a set below RAM with the page cache kept: never a media measure (XO ruling, 6 Nov 2026)
    let g = conf(&a, "nvstx", "get");
    assert_eq!(g["media_measure"], false, "{g}");
    assert!(
        g["media_measure_note"]
            .as_str()
            .unwrap()
            .starts_with("cached GET (a set below RAM"),
        "{g}"
    );
    done(ob);
    let ob = outbox(
        "a3-ec2",
        &base(flat(4.50, 0.01), flat(4.30, 0.01)),
        |s| s["minio"]["parity"] = json!(2),
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert!(
        a["results"][0]["ex_d0_16_minio_condition"]
            .as_str()
            .unwrap()
            .starts_with("NoData")
    );
    done(ob);
    let ob = outbox(
        "a3-slower",
        &base(flat(4.20, 0.01), flat(4.50, 0.01)),
        |_| {},
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert!(
        a["results"][0]["ex_d0_16_minio_condition"]
            .as_str()
            .unwrap()
            .starts_with("not met")
    );
    done(ob);
    for (name, edit) in [
        ("a3-debug", json!({"build_profile": "dev"})),
        ("a3-restart", json!({"instance_restarted": true})),
        ("a3-unrecorded", json!({"build_profile": null})),
    ] {
        let ob = outbox(
            name,
            &base(flat(4.5, 0.01), flat(4.3, 0.01)),
            |s| {
                for (k, v) in edit.as_object().unwrap() {
                    s[k] = v.clone();
                }
            },
            &[],
        );
        let (_, a, _) = analyse(&ob);
        assert!(
            a["results"][0]["configs"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["verdict"] == "NoData"),
            "{name}"
        );
        done(ob);
    }
}

/// A3.11: a read-back product failure is a defect even on a row that is also NoData, and the NoData reason stays
/// visible beside it.
#[test]
fn a_product_failure_is_a_defect_even_when_nodata() {
    let mut c = base(flat(4.5, 0.01), flat(4.3, 0.01));
    c[0].product_failure = true;
    let ob = outbox("pf-nodata", &c, |s| s["L_post_gbit"] = json!(34.0), &[]);
    let (_, a, _) = analyse(&ob);
    let r = conf(&a, "nvstx", "put");
    assert_eq!(r["verdict"], "defect");
    assert!(
        r["also"][0].as_str().unwrap().contains("L(pre)"),
        "{}",
        r["also"]
    );
    done(ob);
}

/// A3.12 (fail closed) and A3.7. DENY: no warp figure makes that arm NoData; no tier-L record, no drift probe, or
/// probes more than 5 % apart make the D37 comparison NoData. PRESERVE: the base fixture has all of them and scores.
#[test]
fn missing_records_and_drift_fail_closed() {
    type SessionEdit = fn(&mut Value);
    let cases: [(&str, SessionEdit); 4] = [
        ("no-oracle", |s| s["configs"][0]["arm"] = json!("nvstx")),
        ("no-tier", |s| s["tiers"] = json!([])),
        ("no-probe", |s| s["drift_probes"] = json!([])),
        ("probe-drift", |s| {
            s["drift_probes"][0]["nvstx_gb_per_s"] = json!(4.6)
        }),
    ];
    for (name, edit) in cases {
        let ob = outbox(name, &base(flat(4.5, 0.01), flat(4.3, 0.01)), edit, &[]);
        if name == "no-oracle" {
            std::fs::write(ob.join("t1-37-x86_64/oracle.json"), "[]").unwrap();
        }
        let (_, a, _) = analyse(&ob);
        let put = a["results"][0]["d37"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["mix"] == "put")
            .unwrap()
            .clone();
        assert!(
            put["verdict"].as_str().unwrap().starts_with("NoData"),
            "{name}: {put}"
        );
        if name == "no-oracle" {
            assert!(
                conf(&a, "nvstx", "put")["nodata"][0]
                    .as_str()
                    .unwrap()
                    .contains("oracle")
            );
        }
        done(ob);
    }
}

/// A3.13: A/A pairs are taken by original window index, so an exclusion drops its pair and never re-pairs the rest.
/// The windows are equal within each original pair: pairing by index passes (4 pairs, all differences 0); the old
/// shifted pairing after dropping window 3 would pair across levels and fail.
#[test]
fn a_a_pairs_by_original_index_after_an_exclusion() {
    let w = vec![4.4, 4.4, 4.5, 4.5, 4.3, 4.3, 4.45, 4.45, 4.35, 4.35, 4.4];
    let bg = [
        json!({"arm": "nvstx", "file": "nvstx--put-64m-c32.jsonl", "index": 3, "steal_pct": 2.0,
                     "other_cpu": 0.0, "nic_err_delta": 0}),
    ];
    let ob = outbox("aa-index", &base(w, flat(4.3, 0.01)), |_| {}, &bg);
    let (_, a, _) = analyse(&ob);
    let aa = &a["results"][0]["aa"]["nvstx-put"];
    assert_eq!(
        (aa["pass"].as_bool(), aa["pairs"].as_u64()),
        (Some(true), Some(4)),
        "{aa}"
    );
    done(ob);
}

/// A3.8: a configuration whose lag-1 autocorrelation exceeds 0.3 is scored on block means of 2 windows.
#[test]
fn autocorrelated_windows_use_block_means() {
    let ramp: Vec<f64> = (0..10)
        .map(|i| 4.40 * (0.97 + 0.06 * f64::from(i) / 9.0))
        .collect();
    let ob = outbox("blocked", &base(ramp, flat(4.40, 0.01)), |_| {}, &[]);
    let (_, a, _) = analyse(&ob);
    let c = conf(&a, "nvstx", "put");
    assert!(
        c["lag1"].as_f64().unwrap() > 0.3 && c["blocked"] == true && c["n"] == 5,
        "{c}"
    );
    assert_eq!(conf(&a, "minio", "put")["blocked"], false);
    let put = a["results"][0]["d37"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mix"] == "put")
        .unwrap()
        .clone();
    assert_eq!(
        put["blocked"], true,
        "either arm blocked blocks both (A3.8)"
    );
    done(ob);
}

/// A3.2 under the XO decision: with MinIO above EC:0, EX-D0-16's MinIO half is judged on a matched-protection nv-stx
/// row; without one it is NoData. A3.9: the uncached GET row is recorded with no CI.
#[test]
fn matched_protection_and_the_uncached_get_row() {
    let matched = |s: &mut Value| {
        s["minio"]["parity"] = json!(2);
        s["configs"].as_array_mut().unwrap().push(
            json!({"arm": "nvstx", "mix": "put", "size": MIB64,
            "concurrency": 32, "tier": 1, "file": "nvstx--put-64m-c32.jsonl", "rerun_file": null,
            "protection": "matched"}),
        );
        s["uncached_get"] = json!({"nvstx": "unc-nvstx.jsonl", "minio": "unc-minio.jsonl"});
    };
    let ob = outbox(
        "matched",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        matched,
        &[],
    );
    write_pass(&ob, "unc-nvstx.jsonl", 3.9, json!({}), false);
    write_pass(&ob, "unc-minio.jsonl", 3.8, json!({}), false);
    let (_, a, md) = analyse(&ob);
    assert_eq!(
        a["results"][0]["ex_d0_16_minio_condition"], "met",
        "judged on the matched-protection row"
    );
    assert!(md_row(&md, "uncached").contains("not demonstrated (one uncached pass"));
    assert!(md_row(&md, "S3 64 MiB PUT").contains("MinIO EC:2"));
    done(ob);
    let ob = outbox(
        "unmatched",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |s| s["minio"]["parity"] = json!(2),
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert!(
        a["results"][0]["ex_d0_16_minio_condition"]
            .as_str()
            .unwrap()
            .starts_with("NoData")
    );
    done(ob);
}

/// A3.14: the profiling kit's own CPU is subtracted from the background before the 0.5 CPU-s/s test. PRESERVE: 0.6
/// non-nv-stx CPU of which the kit is 0.2 stays a valid window. DENY: 0.8 of which the kit is 0.2 is excluded.
#[test]
fn the_profiling_kits_cpu_is_not_background() {
    let bg = |other: f64| {
        [
            json!({"arm": "nvstx", "file": "nvstx--put-64m-c32.jsonl", "index": 3, "steal_pct": 0.0,
                "other_cpu": other, "kit_cpu": 0.2, "nic_err_delta": 0}),
        ]
    };
    let ob = outbox(
        "kit-ok",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |_| {},
        &bg(0.6),
    );
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "put")["valid_windows"], 10);
    done(ob);
    let ob = outbox(
        "kit-excl",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |_| {},
        &bg(0.8),
    );
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "put")["valid_windows"], 9);
    done(ob);
}

/// A3.4 (operator ruling B): the bar is min(L, media). Disk-bound bed (write ceiling 3.0 < L 4.62): a 2.9 GB/s PUT
/// meets on the media bar, though it is only 63 % of L. NIC-bound bed (ceiling 9.0 > L): the verdict stays on L. The
/// cached GET is always judged on L. A missing write ceiling makes the PUT verdict NoData and leaves GET alone.
#[test]
fn the_bar_is_min_of_line_rate_and_media() {
    let cfgs = vec![
        cfg("nvstx", "put", flat(2.9, 0.01)),
        cfg("minio", "put", flat(2.85, 0.01)),
        cfg("nvstx", "get", flat(4.45, 0.01)),
        cfg("minio", "get", flat(4.45, 0.01)),
    ];
    let ob = outbox(
        "disk-bound",
        &cfgs,
        |s| s["stage_a"]["write_gb_per_s"] = json!(3.0),
        &[],
    );
    let (_, a, md) = analyse(&ob);
    let put = conf(&a, "nvstx", "put");
    assert_eq!(
        (
            put["verdict"].as_str(),
            put["bar_basis"].as_str().unwrap().starts_with("media")
        ),
        (Some("meets"), true),
        "{put}"
    );
    assert!(
        put["pct_of_L"].as_f64().unwrap() < 70.0,
        "recorded beside it: % of L"
    );
    assert!(md_row(&md, "S3 64 MiB PUT").contains("judged on media"));
    assert_eq!(
        conf(&a, "nvstx", "get")["bar_basis"],
        "L (cached GET, measured: A3.4, A4.5)"
    );
    done(ob);
    let ob = outbox(
        "nic-bound",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |_| {},
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "put")["bar_basis"], "L");
    done(ob);
    let ob = outbox(
        "no-media",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        // no media ceilings; the drive list stays, so the GET's read path is still measured (A4.5)
        |s| s["stage_a"] = json!({"drives": [DRIVE]}),
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "put")["verdict"], "NoData");
    assert_eq!(conf(&a, "nvstx", "get")["verdict"], "meets");
    done(ob);
}

/// The four Tier 1 configurations with flat GETs at 4.0 GB/s whose drives read `sectors` (both arms alike).
fn get_cfgs(sectors: Option<u64>) -> Vec<Cfg> {
    let mut v = base(flat(4.5, 0.01), flat(4.3, 0.01));
    for c in v.iter_mut().filter(|c| c.mix == "get") {
        // 0.1 % jitter keeps a variance for the CIs; each step is a whole 4e6 bytes and they sum to 0, so the credited
        // total stays exactly 4e11 bytes
        c.windows = flat(4.0, 0.001);
        c.disk_sectors = sectors;
    }
    v
}

fn d37<'a>(a: &'a Value, mix: &str) -> &'a Value {
    a["results"][0]["d37"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["mix"] == mix)
        .unwrap()
}

/// T1 Addendum 4 A4.5: each arm's GET read path is measured from the stage-A drives' whole-disk diskstats over the
/// scored span, against the bytes credited in the scored windows. Every expected value is worked by hand here:
/// L = 36.94 / 8 = 4.6175 GB/s; the GET credits 10 windows × 4.0 GB/s × 10 s = 4e11 bytes; the read ceiling is 4.1.
/// - 1 % from the drives (7,812,500 sectors): "cached", bar L, 4.0 / 4.6175 = 86.6 % < 90 % → defect.
/// - 50 % (390,625,000 sectors): "disk-backed GET", bar min(L, 4.1) = 4.1, 4.0 / 4.1 = 97.6 % ≥ 95 % → meets.
/// - exactly 10 % (78,125,000 sectors) stays "cached" (the rule is "more than 10 %"); one sector more is disk-backed.
/// - no record, a partition drive name, an unbracketed span, or a disk-backed GET with no read ceiling: NoData for
///   the line verdict only. The D37 comparison is unchanged (A4.5), and the PUT rows are untouched.
#[test]
fn a4_5_the_get_read_path_is_measured_not_assumed() {
    assert_eq!(credited(&flat(4.0, 0.001)), 400_000_000_000);
    let read = |s: &mut Value| s["stage_a"]["read_gb_per_s"] = json!(4.1);
    let case = |name: &str, sectors: u64| {
        let ob = outbox(name, &get_cfgs(Some(sectors)), read, &[]);
        let (_, a, _) = analyse(&ob);
        done(ob);
        a
    };
    let a = case("a45-cached", 7_812_500);
    let g = conf(&a, "nvstx", "get");
    assert_eq!(
        (g["get_read_path"].as_str(), g["verdict"].as_str()),
        (Some("cached"), Some("defect")),
        "{g}"
    );
    assert!((g["disk_read_ratio"].as_f64().unwrap() - 0.01).abs() < 1e-12);
    assert_eq!(g["bar_basis"], "L (cached GET, measured: A3.4, A4.5)");
    assert!((g["bar_gb_per_s"].as_f64().unwrap() - 4.6175).abs() < 1e-9);
    let put_verdict = conf(&a, "nvstx", "put")["verdict"].clone();

    let a = case("a45-disk", 390_625_000);
    let g = conf(&a, "nvstx", "get");
    assert_eq!(
        (g["get_read_path"].as_str(), g["verdict"].as_str()),
        (Some("disk-backed GET"), Some("meets")),
        "{g}"
    );
    assert!((g["disk_read_ratio"].as_f64().unwrap() - 0.5).abs() < 1e-12);
    assert!((g["bar_gb_per_s"].as_f64().unwrap() - 4.1).abs() < 1e-12);
    assert!(g["hw"].is_number(), "the windows and the CI are kept");
    assert_eq!(
        conf(&a, "nvstx", "put")["verdict"],
        put_verdict,
        "PUT untouched"
    );

    let a = case("a45-edge", 78_125_000);
    assert_eq!(conf(&a, "nvstx", "get")["get_read_path"], "cached");
    let a = case("a45-edge-plus", 78_125_001);
    assert_eq!(conf(&a, "nvstx", "get")["get_read_path"], "disk-backed GET");

    // NoData for the line verdict only; D37 on GET is still computed from both arms
    let nodata = |name: &str, edit: &dyn Fn(&mut Value, &Path), why: &str| {
        let ob = outbox(name, &get_cfgs(Some(390_625_000)), read, &[]);
        let d = ob.join("t1-37-x86_64");
        let mut s: Value =
            serde_json::from_str(&std::fs::read_to_string(d.join("session.json")).unwrap())
                .unwrap();
        edit(&mut s, &d);
        std::fs::write(d.join("session.json"), s.to_string()).unwrap();
        let (_, a, _) = analyse(&ob);
        let g = conf(&a, "nvstx", "get");
        assert_eq!(g["verdict"], "NoData", "{name}: {g}");
        assert!(
            g["line_nodata"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x.as_str().unwrap().contains(why)),
            "{name}: {g}"
        );
        assert!(
            g["nodata"].as_array().unwrap().is_empty(),
            "{name}: line only"
        );
        assert_ne!(
            d37(&a, "get")["forced"],
            json!("NoData: an arm is NoData"),
            "{name}: D37 unchanged"
        );
        done(ob);
    };
    let nv_get = |s: &mut Value| -> usize {
        s["configs"]
            .as_array()
            .unwrap()
            .iter()
            .position(|c| c["arm"] == "nvstx" && c["mix"] == "get")
            .unwrap()
    };
    nodata(
        "a45-no-record",
        &|s, _| {
            let i = nv_get(s);
            s["configs"][i]["disk_samples"] = Value::Null;
        },
        "no disk-counter record",
    );
    nodata(
        "a45-partition",
        &|s, _| s["stage_a"]["drives"] = json!(["nvme1n1p1"]),
        "no whole-disk stage-A drive list",
    );
    nodata(
        "a45-unbracketed",
        &|s, d| {
            let i = nv_get(s);
            let f = s["configs"][i]["disk_samples"].as_str().unwrap().to_owned();
            let first = std::fs::read_to_string(d.join(&f))
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .to_owned();
            std::fs::write(d.join(&f), format!("{first}\n")).unwrap();
        },
        "do not bracket",
    );
    nodata(
        "a45-no-read-ceiling",
        &|s, _| {
            s["stage_a"]
                .as_object_mut()
                .unwrap()
                .remove("read_gb_per_s");
        },
        "no stage-A read ceiling",
    );
    // a GET above the stage-A read ceiling (4.0 > 3.0) is never "meets", whatever its measured read path (XO ruling on
    // #904's M2): disk-backed here (bar min(L, 3.0) = 3.0 would meet), cached below (L = 32 / 8 = 4.0 would meet).
    // PRESERVE: "a45-disk" above (4.0 <= 4.1: meets), and "a45-cached" with a 3.0 ceiling keeps its defect (a slower
    // verdict is a finding whatever served the bytes)
    nodata(
        "a45-above-ceiling-disk",
        &|s, _| s["stage_a"]["read_gb_per_s"] = json!(3.0),
        "above the stage-A read ceiling",
    );
    let ob = outbox(
        "a45-above-ceiling-defect",
        &get_cfgs(Some(7_812_500)),
        |s| s["stage_a"]["read_gb_per_s"] = json!(3.0),
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "get")["verdict"], "defect");
    done(ob);
    let ob = outbox(
        "a45-above-ceiling-cached",
        &get_cfgs(Some(7_812_500)),
        |s| {
            s["stage_a"]["read_gb_per_s"] = json!(3.0);
            s["L_pre_gbit"] = json!(32.0);
            s["L_post_gbit"] = json!(32.0);
            s["tiers"][0]["L_before_gbit"] = json!(32.0);
            s["tiers"][0]["L_after_gbit"] = json!(32.0);
        },
        &[],
    );
    let (_, a, _) = analyse(&ob);
    let g = conf(&a, "nvstx", "get");
    assert_eq!(
        (g["get_read_path"].as_str(), g["verdict"].as_str()),
        (Some("cached"), Some("NoData")),
        "{g}"
    );
    assert_eq!(g["media_measure"], false, "{g}");
    let above = |x: &Value| {
        x.as_str()
            .unwrap()
            .contains("above the stage-A read ceiling")
    };
    assert!(
        g["line_nodata"].as_array().unwrap().iter().any(above),
        "{g}"
    );
    assert_ne!(
        d37(&a, "get")["forced"],
        json!("NoData: an arm is NoData"),
        "D37 unchanged: {g}"
    );
    done(ob);
}

/// T1 Addendum 21 (D37, Rob 3 Nov; XO 16 Nov 2026): in a session whose stage record carries `versioning` (Addendum 20
/// on), a GET row counts only when its drives supplied ≥ 1 % of the bytes it served (else the row is page-cache
/// NoData), and its D37 comparison is a ratio only when EVERY arm's drives supplied ≥ 90 % (XO ruling (c), Rob's "read
/// back from disk"). The GET credits 4e11 bytes (see A4.5's test) = 781,250,000 sectors: 1 % is 7,812,500 and 90 %
/// is 703,125,000. nv-stx reads 100 % unless stated.
/// - DENY: MinIO at 0.5 %: the MinIO GET is NoData, D37 GET is page-cache NoData and never a ratio; nv-stx meets.
/// - DENY: MinIO at exactly 1 % keeps its row (no page-cache mark) but D37 GET is still page-cache NoData; one sector
///   under 90 % is too, and so is nv-stx at 50 % against MinIO at 100 % (every arm).
/// - ALLOW: both arms at exactly 90 % or more: D37 GET is compared (a CI).
/// - PRESERVE: MinIO at 0.5 % in a session without `versioning` keeps the old scoring (D37 GET compared).
#[test]
fn a21_a_page_cache_get_gives_no_d37_ratio() {
    let case = |name: &str, nv_sectors: u64, minio_sectors: u64, versioning: bool| {
        let mut cfgs = get_cfgs(Some(nv_sectors));
        for c in cfgs
            .iter_mut()
            .filter(|c| c.arm == "minio" && c.mix == "get")
        {
            c.disk_sectors = Some(minio_sectors);
        }
        let ob = outbox(
            name,
            &cfgs,
            |s: &mut Value| {
                s["stage_a"]["read_gb_per_s"] = json!(4.1);
                if versioning {
                    s["nvstx_generic_stage"] = json!({"versioning": "off"});
                }
            },
            &[],
        );
        let (rc, a, _) = analyse(&ob);
        assert_eq!(rc, 0, "{name}");
        done(ob);
        a
    };
    let page_cache = |f: &Value| {
        f.as_str()
            .is_some_and(|s| s.starts_with("NoData: page cache (Addendum 21)"))
    };

    const FULL: u64 = 781_250_000;
    const D90: u64 = 703_125_000;
    let a = case("a21-deny", FULL, 3_906_250, true);
    let m = conf(&a, "minio", "get");
    assert_eq!(m["verdict"], "NoData", "{m}");
    assert!(
        m["page_cache_nodata"]
            .as_str()
            .unwrap()
            .contains("0.5000 %"),
        "{m}"
    );
    assert!(page_cache(&d37(&a, "get")["forced"]), "{}", d37(&a, "get"));
    assert!(d37(&a, "get")["ci"].is_null());
    let n = conf(&a, "nvstx", "get");
    assert_eq!(n["verdict"], "meets", "{n}");
    assert!(n.get("page_cache_nodata").is_none(), "{n}");

    let a = case("a21-row-edge", FULL, 7_812_500, true);
    assert!(conf(&a, "minio", "get").get("page_cache_nodata").is_none());
    assert_ne!(conf(&a, "minio", "get")["verdict"], "NoData");
    let f = d37(&a, "get")["forced"].clone();
    assert!(
        page_cache(&f)
            && f.as_str()
                .unwrap()
                .contains("minio: its drives supplied 1.0 %"),
        "{f}"
    );
    let a = case("a21-d37-under", FULL, D90 - 1, true);
    assert!(page_cache(&d37(&a, "get")["forced"]), "{}", d37(&a, "get"));
    let a = case("a21-d37-nvstx", 390_625_000, FULL, true);
    let f = d37(&a, "get")["forced"].clone();
    assert!(
        page_cache(&f)
            && f.as_str()
                .unwrap()
                .contains("nvstx: its drives supplied 50.0 %"),
        "{f}"
    );

    let a = case("a21-allow-edge", D90, D90, true);
    assert!(d37(&a, "get")["forced"].is_null(), "{}", d37(&a, "get"));
    assert!(d37(&a, "get")["ci"].is_array());

    let a = case("a21-preserve", FULL, 3_906_250, false);
    assert!(conf(&a, "minio", "get").get("page_cache_nodata").is_none());
    assert!(!page_cache(&d37(&a, "get")["forced"]), "{}", d37(&a, "get"));
}

/// A4.5's measure called directly (`t1_analyse.get_read_path`) on hand-built samples: prints one JSON line per case.
fn read_path_cases(cases: &str) -> Vec<Value> {
    let d = std::env::temp_dir().join(format!("nvstx-t1ana-{}-a45-unit", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let script = format!(
        "import importlib.util, json, os, sys\n\
spec = importlib.util.spec_from_file_location('a', {:?})\n\
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)\n\
d = {:?}\n\
def disk(name, pairs):\n    with open(os.path.join(d, name), 'w') as f:\n        for t, devs in pairs:\n            f.write(json.dumps({{'t_unix': t, 'disk': {{k: [0, 0, v, 0, 0, 0, 0, 0, 0, 0, 0] for k, v in devs.items()}}}}) + '\\n')\n\
def wins(t0, n, credited=40_000_000_000):\n    return [{{'index': i, 't_start_unix': t0 + 10 * i, 't_end_unix': t0 + 10 * (i + 1), 'credited_bytes': credited}} for i in range(n)]\n\
def out(r):\n    print(json.dumps({{'res': r[0], 'why': r[1]}}))\n\
{cases}",
        bench().join("d36-raw-s3/t1/t1_analyse.py"),
        d
    );
    let o = Command::new("python3")
        .args(["-I", "-B", "-c", &script])
        .output()
        .expect("python3 runs (harness)");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    std::fs::remove_dir_all(&d).unwrap();
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// nv-stx6's review of #458 and the A4.5 clarification (pre-data): the denominator is every window inside the
/// bracketed span, excluded windows included. Worked by hand: ten 4e10-byte windows over 100..200 s, window 4 excluded
/// (not scored); the drives read 71,875,000 sectors × 512 = 3.68e10 bytes = 9.2 % of the 4e11 bytes credited in the
/// span, so "cached". Counting only the nine scored windows gives 3.68e10 / 3.6e11 = 10.2 %, "disk-backed GET": the
/// lenient error this test catches. Also: a re-run segment is summed (main 4e11 + re-run 4e10 bytes credited, 1 % and
/// 50 % of them read: (4e9 + 2e10) / 4.4e11 = 5.45 %); counters going backwards and a missing drive are NoData; a drive
/// listed twice counts once.
#[test]
fn a4_5_the_denominator_is_every_window_in_the_span() {
    let r = read_path_cases(
        "w = wins(100, 10); scored = [x for x in w if x['index'] != 4]\n\
disk('m.jsonl', [(99.5, {'nvme1n1': 0}), (200.5, {'nvme1n1': 71_875_000})])\n\
out(a.get_read_path(d, [('m.jsonl', scored, w)], ['nvme1n1']))\n\
disk('r.jsonl', [(999.5, {'nvme1n1': 0}), (1010.5, {'nvme1n1': 39_062_500})])\n\
disk('m1.jsonl', [(99.5, {'nvme1n1': 0}), (200.5, {'nvme1n1': 7_812_500})])\n\
rr = wins(1000, 1)\n\
out(a.get_read_path(d, [('m1.jsonl', w, w), ('r.jsonl', rr, rr)], ['nvme1n1']))\n\
disk('b.jsonl', [(99.5, {'nvme1n1': 500}), (200.5, {'nvme1n1': 100})])\n\
out(a.get_read_path(d, [('b.jsonl', w, w)], ['nvme1n1']))\n\
out(a.get_read_path(d, [('m.jsonl', w, w)], ['nvme1n1', 'nvme2n1']))\n\
out(a.get_read_path(d, [('m.jsonl', scored, w)], ['nvme1n1', 'nvme1n1']))\n",
    );
    let res = |i: usize| &r[i]["res"];
    assert_eq!(res(0)["label"], "cached", "{}", r[0]);
    assert_eq!(
        res(0)["credited_bytes"],
        400_000_000_000u64,
        "excluded window credited"
    );
    assert!((res(0)["ratio"].as_f64().unwrap() - 0.092).abs() < 1e-12);
    assert_eq!(res(1)["credited_bytes"], 440_000_000_000u64, "{}", r[1]);
    assert!((res(1)["ratio"].as_f64().unwrap() - 24e9 / 440e9).abs() < 1e-12);
    assert!(
        r[2]["why"].as_str().unwrap().contains("went backwards"),
        "{}",
        r[2]
    );
    assert!(
        r[3]["why"]
            .as_str()
            .unwrap()
            .contains("drive nvme2n1 missing"),
        "{}",
        r[3]
    );
    assert_eq!(res(4), res(0), "a duplicated drive counts once");
}

/// One arm's uncached pass as s3-load writes it: one window line and the verification summary.
fn write_pass(ob: &Path, name: &str, gbs: f64, refused: Value, product_failure: bool) {
    let text = format!(
        "{}\n{}\n",
        json!({"kind": "s3load.window", "index": 0, "gb_per_s": gbs}),
        json!({"kind": "s3load.summary", "refused": refused, "product_failure": product_failure,
               "content": "random"})
    );
    std::fs::write(ob.join("t1-37-x86_64").join(name), text).unwrap();
}

/// A3.4 (XO confirmation): the uncached GET reaches the disks, so its bar is min(L, the read ceiling); one pass, no CI,
/// so it is never "meets". Read ceiling 3.0 < L: 2.9 GB/s is 97 % of the media bar (not demonstrated), 2.0 GB/s is
/// 67 % (defect candidate). Read ceiling 9.2 > L: the bar is L. No read ceiling: NoData.
#[test]
fn the_uncached_get_bar_is_min_of_line_rate_and_the_read_ceiling() {
    let run = |name: &str, read: Value, nv: f64| {
        let ob = outbox(
            name,
            &base(flat(4.5, 0.01), flat(4.3, 0.01)),
            |s| {
                s["stage_a"]["read_gb_per_s"] = read;
                s["uncached_get"] = json!({"nvstx": "unc-nvstx.jsonl", "minio": "unc-minio.jsonl"});
            },
            &[],
        );
        write_pass(&ob, "unc-nvstx.jsonl", nv, json!({}), false);
        write_pass(&ob, "unc-minio.jsonl", 2.8, json!({}), false);
        let (_, a, _) = analyse(&ob);
        let asm = a["results"][0]["uncached_get_assessment"].clone();
        done(ob);
        asm
    };
    let ok = run("unc-media", json!(3.0), 2.9);
    assert_eq!(
        (ok["bar_basis"].as_str(), ok["status"].as_str()),
        (Some("media"), Some("not demonstrated (single pass, no CI)")),
        "{ok}"
    );
    let low = run("unc-defect", json!(3.0), 2.0);
    assert_eq!(low["status"], "defect candidate (single pass)");
    let nic = run("unc-nic", json!(9.2), 4.5);
    assert_eq!(nic["bar_basis"], "L");
    let none = run("unc-none", Value::Null, 4.5);
    assert!(none["status"].as_str().unwrap().starts_with("NoData"));
}

/// A3.11 on the uncached pass (nv-stx6's review of #391), per arm. DENY: a digest mismatch or product failure in
/// nv-stx's pass is nv-stx's defect even at a high rate. A MinIO integrity failure or a missing MinIO summary flags
/// MinIO and voids the comparison, while nv-stx's own status is still assessed. A missing nv-stx summary is NoData.
/// PRESERVE: a clean pass keeps its bar status.
#[test]
fn the_uncached_pass_is_verified_like_any_other() {
    // (nv-stx refused, nv-stx product failure, MinIO pass: Some(refused) or None for no summary)
    let run = |name: &str, refused: Value, pf: bool, minio: Option<Value>| {
        let ob = outbox(
            name,
            &base(flat(4.5, 0.01), flat(4.3, 0.01)),
            |s| s["uncached_get"] = json!({"nvstx": "unc-nvstx.jsonl", "minio": "unc-minio.jsonl"}),
            &[],
        );
        write_pass(&ob, "unc-nvstx.jsonl", 4.5, refused, pf);
        match minio {
            Some(r) => write_pass(&ob, "unc-minio.jsonl", 4.3, r, false),
            None => {
                let w = json!({"kind": "s3load.window", "index": 0, "gb_per_s": 4.3});
                std::fs::write(ob.join("t1-37-x86_64/unc-minio.jsonl"), format!("{w}\n")).unwrap();
            }
        }
        let (_, a, _) = analyse(&ob);
        let asm = a["results"][0]["uncached_get_assessment"].clone();
        done(ob);
        asm
    };
    let st = |v: &Value| v["status"].as_str().unwrap().to_owned();
    let clean = Some(json!({}));
    assert!(
        st(&run(
            "unc-digest",
            json!({"digest-mismatch": 1}),
            false,
            clean.clone()
        ))
        .starts_with("defect (product failure")
    );
    assert!(
        st(&run("unc-pf", json!({}), true, clean.clone())).starts_with("defect (product failure")
    );
    // a MinIO-side failure never masks nv-stx's own result
    let m = run(
        "unc-minio-digest",
        json!({}),
        false,
        Some(json!({"digest-mismatch": 2})),
    );
    assert_eq!(st(&m), "not demonstrated (single pass, no CI)", "{m}");
    assert!(
        m["comparison"]
            .as_str()
            .unwrap()
            .starts_with("void: MinIO uncached pass defect"),
        "{m}"
    );
    let n = run("unc-minio-nosum", json!({}), false, None);
    assert_eq!(st(&n), "not demonstrated (single pass, no CI)");
    assert!(n["comparison"].as_str().unwrap().contains("NoData"));
    // PRESERVE: a clean pass on both arms keeps its status and voids nothing
    let c = run("unc-clean", json!({}), false, clean);
    assert_eq!(st(&c), "not demonstrated (single pass, no CI)");
    assert!(c.get("comparison").is_none());
}

/// Found by the local T1 rehearsal (3 November 2026), A3.12 "missing records fail closed". PRESERVE: the complete
/// outbox scores (10 valid windows, no NoData). DENY, each on its own: no windows-bg.jsonl; one window with no
/// background row; one window whose background is unavailable; a summary whose content is not random; and a warp
/// figure with no 64 MiB, concurrency 32 configuration to hold it against.
#[test]
fn missing_background_wrong_content_and_no_oracle_reference_fail_closed() {
    let cfgs = base(flat(4.5, 0.01), flat(4.3, 0.01));
    let nodata = |a: &Value| -> String {
        conf(a, "nvstx", "put")["nodata"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
            .join(" | ")
    };
    // PRESERVE
    let ob = outbox("fc-ok", &cfgs, |_| {}, &[]);
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "put")["valid_windows"], 10);
    assert_eq!(nodata(&a), "");
    done(ob);
    // DENY: no windows-bg.jsonl at all
    let ob = outbox("fc-nobg", &cfgs, |_| {}, &[]);
    std::fs::remove_file(ob.join("t1-37-x86_64/windows-bg.jsonl")).unwrap();
    let (_, a, _) = analyse(&ob);
    assert!(nodata(&a).contains("no windows-bg.jsonl"), "{}", nodata(&a));
    assert_eq!(conf(&a, "nvstx", "put")["verdict"], "NoData");
    done(ob);
    // DENY: one window has no background row, and another's background is unavailable; each is excluded
    for (name, unavailable) in [("fc-gap", false), ("fc-unavail", true)] {
        let ob = outbox(name, &cfgs, |_| {}, &[]);
        let p = ob.join("t1-37-x86_64/windows-bg.jsonl");
        let keep: String = std::fs::read_to_string(&p)
            .unwrap()
            .lines()
            .filter(|l| !(l.contains("nvstx--put-64m-c32.jsonl") && l.contains("\"index\":4")))
            .map(|l| format!("{l}\n"))
            .collect();
        let extra = if unavailable {
            format!(
                "{}\n",
                json!({"arm": "nvstx", "file": "nvstx--put-64m-c32.jsonl", "index": 4,
                       "bg_unavailable": "no sampler bracket"})
            )
        } else {
            String::new()
        };
        std::fs::write(&p, keep + &extra).unwrap();
        let (_, a, _) = analyse(&ob);
        let c = conf(&a, "nvstx", "put");
        assert_eq!(c["valid_windows"], 9, "{name}");
        let why = c["excluded"]["4"].as_str().unwrap();
        assert!(
            why.contains(if unavailable {
                "no background measurement"
            } else {
                "no background record"
            }),
            "{name}: {why}"
        );
        assert_eq!(c["verdict"], "NoData", "{name}: 9 windows, fewer than 10");
        done(ob);
    }
    // DENY: a compressible-content file scored as T1
    let ob = outbox("fc-content", &cfgs, |_| {}, &[]);
    let f = ob.join("t1-37-x86_64/nvstx--put-64m-c32.jsonl");
    let t = std::fs::read_to_string(&f).unwrap().replace(
        "\"content\":\"random\"",
        "\"content\":\"compressible:4.000\"",
    );
    std::fs::write(&f, t).unwrap();
    let (_, a, _) = analyse(&ob);
    assert!(
        nodata(&a).contains("is not T1's random workload"),
        "{}",
        nodata(&a)
    );
    done(ob);
    // a MinIO-only session at EC:0 (the rehearsal's shape): EX-D0-16's MinIO condition is NoData for the right reason
    let minio_only: Vec<Cfg> = base(flat(4.5, 0.01), flat(4.3, 0.01))
        .into_iter()
        .filter(|c| c.arm == "minio")
        .collect();
    let ob = outbox("fc-minio-only", &minio_only, |_| {}, &[]);
    let (_, a, _) = analyse(&ob);
    assert_eq!(
        a["results"][0]["ex_d0_16_minio_condition"],
        "NoData: no nv-stx row was compared with MinIO (A2.5, A3.2)"
    );
    done(ob);
    // DENY: warp figures exist, but no configuration is 64 MiB at concurrency 32
    let ob = outbox(
        "fc-noref",
        &cfgs,
        |s| {
            for c in s["configs"].as_array_mut().unwrap() {
                c["size"] = json!(1 << 20);
            }
        },
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert!(
        nodata(&a).contains("no 64 MiB, concurrency 32 configuration"),
        "{}",
        nodata(&a)
    );
    done(ob);
}

/// Addendum 12 (A12.1): a session that records its pair (`instances`) names it in each page row's note and looks T0
/// up by its own storage type. DENY: the i4i.32xlarge pair never shows as §1's pair alone, and T0 (which measured no
/// i4i.32xlarge) gives it no figure. PRESERVE: a session without `instances` (r1-r5) keeps §1's i4i.16xlarge T0 figure
/// and no pair note.
#[test]
fn a_sessions_pair_labels_its_page_rows_and_its_t0_figure() {
    let run = |name: &str, inst: Option<Value>| -> (Value, String) {
        let ob = outbox(
            name,
            &base(flat(4.5, 0.01), flat(4.3, 0.01)),
            move |s: &mut Value| {
                if let Some(i) = inst {
                    s["instances"] = i;
                }
            },
            &[],
        );
        let (_, a, _) = analyse(&ob);
        let data: Value =
            serde_json::from_str(&std::fs::read_to_string(ob.join("page/perf-data.json")).unwrap())
                .unwrap();
        let note = data["end_to_end"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "t1-37-put-64m")
            .unwrap()["note"]
            .as_str()
            .unwrap()
            .to_owned();
        done(ob);
        (a["results"][0].clone(), note)
    };
    let (r, note) = run(
        "pair-r6",
        Some(json!({"storage": "i4i.32xlarge", "client": "c6in.32xlarge"})),
    );
    assert!(
        note.contains("this session's pair: i4i.32xlarge storage + c6in.32xlarge client"),
        "{note}"
    );
    assert_eq!(r["instances"]["storage"], "i4i.32xlarge");
    assert!(r["media_beside_t0"]["t0"].is_null(), "{r}");
    assert!(
        r["media_beside_t0"]["why"]
            .as_str()
            .unwrap()
            .contains("i4i.32xlarge"),
        "{r}"
    );
    let (r, note) = run("pair-none", None);
    assert!(!note.contains("this session's pair"), "{note}");
    assert!(r["instances"].is_null());
    assert_eq!(r["media_beside_t0"]["t0_instance"], "i4i.16xlarge");
}

/// Found by the local T1 rehearsal (3 November 2026): the uncached GET page row read "not demonstrated" whatever its
/// assessment. PRESERVE: both arms' passes clean → "not demonstrated". DENY: no nv-stx pass → line NoData and a NoData
/// vs-MinIO; an nv-stx digest mismatch → line defect (A3.11) and no comparison; a MinIO failure → comparison NoData.
#[test]
fn the_uncached_page_row_shows_what_its_assessment_found() {
    let row = |name: &str, nv: Option<Value>, mn: Value| -> Value {
        let unc = if nv.is_some() {
            json!({"nvstx": "unc-nvstx.jsonl", "minio": "unc-minio.jsonl"})
        } else {
            json!({"minio": "unc-minio.jsonl"})
        };
        let ob = outbox(
            name,
            &base(flat(4.5, 0.01), flat(4.3, 0.01)),
            |s| s["uncached_get"] = unc,
            &[],
        );
        if let Some(r) = nv {
            write_pass(&ob, "unc-nvstx.jsonl", 3.9, r, false);
        }
        write_pass(&ob, "unc-minio.jsonl", 3.8, mn, false);
        analyse(&ob);
        let data: Value =
            serde_json::from_str(&std::fs::read_to_string(ob.join("page/perf-data.json")).unwrap())
                .unwrap();
        let r = data["end_to_end"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == "t1-37-get-uncached-64m")
            .unwrap()
            .clone();
        done(ob);
        json!({"line": r["verdicts"]["line"], "vs_minio_forced": r["verdicts"]["vs_minio_forced"],
               "minio": r["minio"]["x86_64"], "nvstx": r["x86_64"]})
    };
    let v = row("unc-row-ok", Some(json!({})), json!({}));
    assert!(
        v["vs_minio_forced"]["x86_64"]
            .as_str()
            .unwrap()
            .starts_with("not demonstrated")
    );
    assert!(v["line"]["x86_64"].is_null());
    let v = row("unc-row-nonv", None, json!({}));
    assert_eq!(v["line"]["x86_64"], "NoData");
    assert!(
        v["vs_minio_forced"]["x86_64"]
            .as_str()
            .unwrap()
            .starts_with("NoData")
    );
    let v = row(
        "unc-row-bad",
        Some(json!({"digest-mismatch": 1})),
        json!({}),
    );
    assert_eq!(v["line"]["x86_64"], "defect");
    assert!(
        v["vs_minio_forced"]["x86_64"]
            .as_str()
            .unwrap()
            .starts_with("NoData")
    );
    let v = row(
        "unc-row-mnbad",
        Some(json!({})),
        json!({"digest-mismatch": 1}),
    );
    assert!(v["line"]["x86_64"].is_null(), "nv-stx's own pass is clean");
    assert!(
        v["vs_minio_forced"]["x86_64"]
            .as_str()
            .unwrap()
            .contains("comparison void")
    );
    assert_eq!(v["nvstx"], 3.9, "nv-stx's verified figure is shown");
    assert!(v["minio"].is_null(), "a failed MinIO pass shows no figure");
    // DENY (A3.9 shape): an "uncached" pass run as timed windows re-reads the set from cache, so it is NoData
    let ob = outbox(
        "unc-row-timed",
        &base(flat(4.5, 0.01), flat(4.3, 0.01)),
        |s| s["uncached_get"] = json!({"nvstx": "unc-nvstx.jsonl", "minio": "unc-minio.jsonl"}),
        &[],
    );
    write_pass(&ob, "unc-minio.jsonl", 3.8, json!({}), false);
    let timed = format!(
        "{}\n{}\n{}\n",
        json!({"kind": "s3load.window", "index": 0, "gb_per_s": 3.9}),
        json!({"kind": "s3load.window", "index": 1, "gb_per_s": 9.9}),
        json!({"kind": "s3load.summary", "refused": {}, "product_failure": false, "content": "random"})
    );
    std::fs::write(ob.join("t1-37-x86_64/unc-nvstx.jsonl"), timed).unwrap();
    let (_, a, _) = analyse(&ob);
    let asm = &a["results"][0]["uncached_get_assessment"];
    assert!(
        asm["integrity"]["nvstx"]
            .as_str()
            .unwrap()
            .contains("2 windows, not one untimed read"),
        "{asm}"
    );
    assert!(asm["status"].as_str().unwrap().starts_with("NoData"));
    done(ob);
}

/// A6.2: H2 (§2) per direction on stage A's A6.1 run set, and A6.1's T0 raw figure beside the media figure. Every
/// expected verdict is worked by hand from §2's thresholds on the fixture figures; the T0 table is checked against the
/// raw fio JSON committed in the T0 evidence, an independent source.
#[test]
fn h2_per_direction_and_the_t0_raw_figure_beside_the_media_figure() {
    let code = r#"
import json, glob, os, t1_analyse as m
def media(per, n=2, full=True, drop=()):
    runs = {}
    for (bs, rw), (devs, agg) in per.items():
        for i, v in enumerate(devs[:n]):
            runs[f'{bs}-m{i}-{rw}'] = {'gb_per_s': v}
        runs[f'{bs}-all-{rw}'] = {'gb_per_s': agg}
    for t in drop:
        runs[t] = {'gb_per_s': None, 'nodata': 'fio exit 1'}
    return {'full_set': full, 'runs': runs, 'drives': [f'nvme{i + 1}n1' for i in range(n)],
            'write_gb_per_s': per[('1M', 'write')][1], 'read_gb_per_s': per[('1M', 'read')][1]}
fix = {
    # write: 1M 3.0 / 4.0 = 0.75, 4M 3.2 / 4.005 = 0.799, spread 0.005 / 2.005 = 0.25 %: supported
    ('1M', 'write'): ([2.0, 2.0], 3.0), ('4M', 'write'): ([2.0, 2.005], 3.2),
    # read: 1M 3.9 / 4.0 = 0.975 >= 0.95: refuted at 1M (4M 3.0 / 4.0 = 0.75 does not matter)
    ('1M', 'read'): ([2.0, 2.0], 3.9), ('4M', 'read'): ([2.0, 2.0], 3.0)}
out = {'base': m.h2_verdict(media(fix))}
gap = dict(fix); gap[('1M', 'write')] = ([2.0, 2.0], 3.7)            # 0.925: neither
out['gap'] = m.h2_verdict(media(gap))['write']['verdict']
uneven = dict(fix); uneven[('1M', 'write')] = ([2.0, 1.9], 3.0)      # 3.0 / 3.9 = 0.77, but spread 5 %: neither
out['uneven'] = m.h2_verdict(media(uneven))['write']['verdict']
out['missing'] = m.h2_verdict(media(fix, drop=['4M-m1-read']))['read']['verdict']
out['one'] = m.h2_verdict(media(fix, n=1))
out['pair'] = m.h2_verdict(media(fix, full=False))
out['none'] = m.h2_verdict({})
# a red stage step (a stage-A file left behind) keeps its run figures, but A6.1 leaves it no figure: H2 is NoData
out['red'] = m.h2_verdict(dict(media(fix), red='a stage-A file is still there after the run'))
# T0 beside: the T1-37 x86_64 bed (T1-37 r3 wrote `t1-37-x86_64`) is i4i.16xlarge in §1, T0's x86 storage; one
# drive, 2.07 / 2.3 = 0.9 and 2.61 / 2.899 = 0.9003; aarch64 is T0's arm64 storage, i8g.16xlarge
one = {'drives': ['nvme1n1'], 'write_gb_per_s': 2.07, 'read_gb_per_s': 2.61}
out['t0_x86'] = m.t0_beside(one, 'x86_64', 't1-37-x86_64')
out['t0_two'] = m.t0_beside(dict(one, drives=['nvme1n1', 'nvme2n1']), 'x86_64', 'T1-37')
out['t0_arm'] = m.t0_beside({'drives': ['a', 'b', 'c', 'd'], 'write_gb_per_s': 13.698, 'read_gb_per_s': None},
                            'aarch64', 'T1-37')
# DENY: another storage instance type (T1-100 is i7ie.24xlarge in §1) or a rehearsal has no T0 figure
four = {'drives': ['a', 'b', 'c', 'd'], 'write_gb_per_s': 14.0, 'read_gb_per_s': 20.0}
out['t0_other'] = [m.t0_beside(four, 'x86_64', b)['t0'] is None for b in ('t1-100-x86_64', 'rehearsal', 'T1-370')]
# the table against the committed T0 fio JSON (per namespace: all four identical; all four at once)
ev = os.path.join(os.path.dirname(m.__file__), '..', '..', '..', '..', 'evidence', 'runs', 'd36-t0-20261102')
bw = lambda f, rw: round(json.load(open(f))['jobs'][0][rw]['bw_bytes'] / 1e9, 3)
# T0's storage instance per arch, from its README's bed table (the evidence files are named by arch)
t0inst = {'x86_64': 'i4i.16xlarge', 'arm64': 'i8g.16xlarge'}
out['t0_table_ok'] = all(
    {bw(f, rw) for f in glob.glob(os.path.join(ev, f'storage-{a}--storage--fio-{rw}-nvme*.stdout'))}
    == {m.T0_RAW[t0inst[a]][1][k]}
    and bw(os.path.join(ev, f'storage-{a}--storage--fio-{rw}-all.stdout'), rw) == m.T0_RAW[t0inst[a]][4][k]
    for a in ('x86_64', 'arm64') for k, rw in enumerate(('write', 'read')))
print(json.dumps(out))
"#;
    let o = Command::new("python3")
        .args(["-I", "-B", "-c"])
        .arg(format!(
            "import sys; sys.path.insert(0, {:?}); {code}",
            bench().join("d36-raw-s3/t1").display()
        ))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    let v = |x: &Value| x.as_str().unwrap().to_owned();
    assert!(
        v(&r["base"]["write"]["verdict"]).starts_with("supported"),
        "{r}"
    );
    assert!(
        v(&r["base"]["read"]["verdict"]).starts_with("refuted"),
        "{r}"
    );
    assert!(
        v(&r["base"]["read"]["verdict"]).contains("1M")
            && !v(&r["base"]["read"]["verdict"]).contains("4M")
    );
    assert_eq!(r["base"]["write"]["1M"]["aggregate_over_sum"], 0.75);
    assert!(v(&r["gap"]).starts_with("neither"), "{r}");
    // printed with the measured figures: 1M 3.7 / 4.0 = 92.5 %, spread 0.00 %; 4M 3.2 / 4.005 = 79.9 %, spread 0.25 %
    assert!(
        v(&r["gap"]).contains("1M aggregate 92.5 % of the sum, device spread 0.00 %")
            && v(&r["gap"]).contains("4M aggregate 79.9 % of the sum, device spread 0.25 %"),
        "{r}"
    );
    assert!(v(&r["uneven"]).starts_with("neither"), "{r}");
    // 1M: 3.0 / 3.9 = 76.9 %, spread 0.1 / 2.0 = 5.00 %
    assert!(
        v(&r["uneven"]).contains("1M aggregate 76.9 % of the sum, device spread 5.00 %"),
        "{r}"
    );
    assert!(v(&r["missing"]).starts_with("NoData") && v(&r["missing"]).contains("4M-m1-read"));
    assert!(v(&r["red"]["write"]).contains("red (A6.1)"), "{r}");
    assert_eq!(r["t0_other"], json!([true, true, true]), "{r}");
    for k in ["one", "pair", "none", "red"] {
        for rw in ["write", "read"] {
            assert!(v(&r[k][rw]).starts_with("NoData"), "{k}: {r}");
        }
    }
    assert!(v(&r["pair"]["write"]).contains("the cap"));
    assert!(v(&r["one"]["write"]).contains("needs 2 or more"));
    let x = &r["t0_x86"];
    assert_eq!(x["t0_instance"], "i4i.16xlarge");
    assert_eq!(x["write"]["t0_raw_gb_per_s"], 2.3);
    assert!((x["write"]["ratio"].as_f64().unwrap() - 0.9).abs() < 1e-9);
    assert!((x["read"]["ratio"].as_f64().unwrap() - 2.61 / 2.899).abs() < 1e-9);
    assert_eq!(x["decides"], "nothing (A6.1)");
    assert!(
        r["t0_two"]["t0"].is_null(),
        "T0 has no two-namespace figure: {r}"
    );
    assert_eq!(r["t0_arm"]["t0_instance"], "i8g.16xlarge");
    assert!((r["t0_arm"]["write"]["ratio"].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert!(
        r["t0_arm"]["read"]["ratio"].is_null(),
        "no stage-A read figure, no ratio"
    );
    assert_eq!(
        r["t0_table_ok"], true,
        "the T0 table equals the committed T0 fio JSON"
    );
}

/// T1 Addendum 13 (B2, B4) on a one-drive bed. Hand-worked from the rule text:
/// L = 36.94 / 8 = 4.6175 GB/s, so 1.1 × L = 5.07925; one drive writes 2.3 and reads 2.9 GB/s, so the PUT bar is
/// min(L, 2.3) = 2.3 and 1.1 × 2.3 = 2.53. Both arms PUT 2.25 (2.25 / 2.3 = 97.8 %, meets) and GET 4.45 with 1 % of
/// the bytes from the drive (cached: bar L, 4.45 / 4.6175 = 96.4 %, meets on the numbers).
/// - PRESERVE (r1-r6): a session that does not name Addendum 13 keeps the #904-M2 rule (a GET above the one-drive read
///   ceiling is never "meets": NoData for the line) and §5's one stage-C figure against 1.1 × L for the whole session.
/// - ALLOW (B4): naming Addendum 13, the measured-cached GET is judged on L and meets, labelled cached-on-L.
/// - DENY (B4): a GET A4.5 measures disk-backed (50 % of its bytes from the drive) keeps the M2 rule: NoData.
/// - DENY (B2): GET stage C 5.033 < 5.07925 makes both GET rows and the GET D37 comparison NoData; the PUT rows, whose
///   stage C 7.0 ≥ 2.53, still meet. 5.08 (just above 1.1 × L) passes. No stage-C detail fails closed for both mixes.
#[test]
fn addendum_13_stage_c_per_direction_and_the_cached_get_judged_on_l() {
    let cfgs = || {
        let mut v = base(flat(2.25, 0.01), flat(2.25, 0.01));
        for c in v.iter_mut().filter(|c| c.mix == "get") {
            c.windows = flat(4.45, 0.01);
        }
        v
    };
    let one_drive = |s: &mut Value| {
        s["stage_a"] = json!({"write_gb_per_s": 2.3, "read_gb_per_s": 2.9, "drives": [DRIVE]});
    };
    let a13 = |put: Option<f64>, get: Option<f64>| {
        move |s: &mut Value| {
            s["stage_a"] = json!({"write_gb_per_s": 2.3, "read_gb_per_s": 2.9, "drives": [DRIVE]});
            s["addendum_13"] =
                json!({"L": "8 x 4", "stage_c": "per direction", "cached_get": "on L"});
            if let (Some(p), Some(g)) = (put, get) {
                s["stage_c_detail"] = json!({"put": [p, p, p], "get": [g - 0.05, g, g + 0.05]});
            }
        }
    };
    let nodata_has = |c: &Value, key: &str, what: &str| {
        c[key]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str().unwrap().contains(what))
    };

    // PRESERVE: no Addendum 13 in the session
    let ob = outbox("a13-old", &cfgs(), one_drive, &[]);
    let (_, a, _) = analyse(&ob);
    for arm in ["nvstx", "minio"] {
        let g = conf(&a, arm, "get");
        assert_eq!(g["verdict"], "NoData", "{g}");
        assert!(
            nodata_has(g, "line_nodata", "page cache, not a media measure"),
            "{g}"
        );
        assert!(g.get("cached_on_L").is_none(), "{g}");
        assert_eq!(conf(&a, arm, "put")["verdict"], "meets");
    }
    assert_eq!(a["results"][0]["session_nodata"], json!([]));
    done(ob);
    let ob = outbox(
        "a13-old-c",
        &cfgs(),
        |s| {
            one_drive(s);
            s["stage_c_gb_per_s"] = json!(5.0);
        },
        &[],
    );
    let (_, a, _) = analyse(&ob);
    assert!(
        a["results"][0]["session_nodata"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str().unwrap().contains("stage C below 1.1 × L")),
        "an old session keeps §5's session-wide stage C rule: {a}"
    );
    done(ob);

    // ALLOW: Addendum 13, both directions' stage C above their bars, the GET measured cached
    let ob = outbox("a13-allow", &cfgs(), a13(Some(7.0), Some(15.0)), &[]);
    let (_, a, _) = analyse(&ob);
    for arm in ["nvstx", "minio"] {
        let g = conf(&a, arm, "get");
        assert_eq!(g["verdict"], "meets", "{g}");
        assert_eq!(g["get_read_path"], "cached");
        assert!(
            g["cached_on_L"]
                .as_str()
                .unwrap()
                .contains("Addendum 13 B4")
        );
        assert!((g["bar_gb_per_s"].as_f64().unwrap() - 4.6175).abs() < 1e-9);
        assert!((g["stage_c_gb_per_s"].as_f64().unwrap() - 15.0).abs() < 1e-9);
        let p = conf(&a, arm, "put");
        assert_eq!(p["verdict"], "meets", "{p}");
        assert!((p["bar_gb_per_s"].as_f64().unwrap() - 2.3).abs() < 1e-9);
    }
    assert_eq!(a["results"][0]["session_nodata"], json!([]));
    assert!(d37(&a, "get")["forced"].is_null(), "{a}");
    done(ob);

    // DENY (B4): a disk-backed GET is not judged on L, and above the read ceiling it is still never "meets"
    let mut disk = cfgs();
    for c in disk.iter_mut().filter(|c| c.mix == "get") {
        c.disk_sectors = Some(credited(&c.windows) / 2 / 512);
    }
    let ob = outbox("a13-disk", &disk, a13(Some(7.0), Some(15.0)), &[]);
    let (_, a, _) = analyse(&ob);
    let g = conf(&a, "nvstx", "get");
    assert_eq!(g["get_read_path"], "disk-backed GET", "{g}");
    assert_eq!(g["verdict"], "NoData", "{g}");
    assert!(
        nodata_has(g, "line_nodata", "page cache, not a media measure"),
        "{g}"
    );
    assert!(g.get("cached_on_L").is_none(), "{g}");
    done(ob);

    // DENY (B2): GET stage C 5.033 below 1.1 × L = 5.07925; PUT stage C 7.0 above 1.1 × 2.3
    let ob = outbox("a13-c-get", &cfgs(), a13(Some(7.0), Some(5.0333)), &[]);
    let (_, a, _) = analyse(&ob);
    for arm in ["nvstx", "minio"] {
        let g = conf(&a, arm, "get");
        assert_eq!(g["verdict"], "NoData", "{g}");
        assert!(nodata_has(g, "nodata", "stage C GET 5.033"), "{g}");
        assert_eq!(conf(&a, arm, "put")["verdict"], "meets");
    }
    assert_eq!(d37(&a, "get")["forced"], "NoData: an arm is NoData");
    assert!(d37(&a, "put")["forced"].is_null(), "{a}");
    assert_eq!(a["results"][0]["session_nodata"], json!([]));
    done(ob);
    // the boundary: 5.08 is above 1.1 × L, so the GET is scored
    let ob = outbox("a13-c-edge", &cfgs(), a13(Some(7.0), Some(5.08)), &[]);
    let (_, a, _) = analyse(&ob);
    assert_eq!(conf(&a, "nvstx", "get")["verdict"], "meets");
    done(ob);
    // fail closed: no per-direction stage C figure
    let ob = outbox("a13-c-none", &cfgs(), a13(None, None), &[]);
    let (_, a, _) = analyse(&ob);
    for mix in ["put", "get"] {
        let c = conf(&a, "nvstx", mix);
        assert_eq!(c["verdict"], "NoData", "{c}");
        assert!(nodata_has(c, "nodata", "no stage C figure"), "{c}");
    }
    done(ob);
}

/// EX-D0-16 (T1-100 pass 4): a configuration whose s3-load failed and wrote no output file is NoData for that cell, and
/// the session is still analysed. Before this the whole run failed with "invalid outbox: FileNotFoundError" and no
/// t1-analysis.json (pass 4's four failed t2 PUT 1 GiB c32 cells cost a 7 h run). DENY: the missing cell is never
/// scored; ALLOW: the cells that have their file are.
#[test]
fn a_cell_with_no_s3load_file_is_nodata_and_the_rest_is_scored() {
    let ob = outbox(
        "missing-cell",
        &base(flat(4.6, 0.01), flat(4.4, 0.01)),
        |_| {},
        &[],
    );
    std::fs::remove_file(ob.join("t1-37-x86_64").join("nvstx--put-64m-c32.jsonl")).unwrap();
    let (rc, a, _) = analyse(&ob);
    assert_eq!(rc, 0);
    let gone = conf(&a, "nvstx", "put");
    assert_eq!(gone["verdict"], "NoData", "{gone}");
    assert!(
        gone["nodata"].as_array().unwrap().iter().any(|x| x
            .as_str()
            .unwrap()
            .contains("s3-load wrote no output file nvstx--put-64m-c32.jsonl")),
        "{gone}"
    );
    assert!(
        gone.get("mean").is_none(),
        "a missing cell has no mean: {gone}"
    );
    for (arm, mix) in [("minio", "put"), ("nvstx", "get"), ("minio", "get")] {
        let c = conf(&a, arm, mix);
        assert!(c["mean"].is_number(), "{arm} {mix} is still scored: {c}");
    }
    done(ob);
}
