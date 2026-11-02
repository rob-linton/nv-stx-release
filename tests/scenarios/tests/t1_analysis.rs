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
}

fn cfg(arm: &'static str, mix: &'static str, windows: Vec<f64>) -> Cfg {
    Cfg {
        arm,
        mix,
        windows,
        product_failure: false,
        refused: json!({}),
    }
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
    for c in cfgs {
        let file = format!("{}--{}-64m-c32.jsonl", c.arm, c.mix);
        let mut text = String::new();
        for (i, g) in c.windows.iter().enumerate() {
            text += &format!(
                "{}\n",
                json!({"kind": "s3load.window", "index": i, "gb_per_s": g})
            );
        }
        text += &format!(
            "{}\n",
            json!({"kind": "s3load.summary", "refused": c.refused, "product_failure": c.product_failure})
        );
        std::fs::write(d.join(&file), text).unwrap();
        configs.push(
            json!({"arm": c.arm, "mix": c.mix, "size": MIB64, "concurrency": 32, "tier": 1,
                            "file": file, "rerun_file": null}),
        );
    }
    let mut s = json!({"session": "d36-t1-fixture", "bed": "T1-37", "arch": "x86_64", "health_pre": true,
        "health_post": true, "falsification_ok": true, "L_pre_gbit": 36.94, "L_post_gbit": 36.94,
        "stage_c_gb_per_s": 6.0, "minio": {"release": "fixture", "parity": 0},
        "build_profile": "release", "instance_restarted": false,
        "stage_a": {"write_gb_per_s": 9.0, "read_gb_per_s": 9.2},
        "tiers": [{"tier": 1, "L_before_gbit": 36.94, "L_after_gbit": 36.94}], "configs": configs});
    session_edit(&mut s);
    std::fs::write(d.join("session.json"), s.to_string()).unwrap();
    let bgt: String = bg.iter().map(|b| format!("{b}\n")).collect();
    std::fs::write(d.join("windows-bg.jsonl"), bgt).unwrap();
    std::fs::write(d.join("oracle.json"), "[]").unwrap();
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
        "GET set cached (A2.4)"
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
