//! The D36 T2-delta analysis (`tests/benchmarks/d36-raw-s3/t2/t2_delta_analyse.py`) applies the pre-registered rules
//! (T2 §T2-delta, §MinIO comparator, Addenda 1 and 2, T1's verdicts and NoData rules by citation) to synthetic
//! outboxes. Every expected value is computed by hand from the rule text in the test's comment, never by the tool.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const MIB64: u64 = 64 << 20;
/// L = 37.5 Gbit/s on both sides, so L = 37.5 / 8 = 4.6875 GB/s.
const L_GBIT: f64 = 37.5;

fn bench() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks")
}

/// One provider set: `feature` is the feature side's rate per pair (the base side is 4.0 GB/s every time), and pair
/// `k` runs base first when `k` is even, so the order alternates.
struct Set {
    arm: &'static str,
    provider: &'static str,
    content: &'static str,
    mix: &'static str,
    feature: Vec<f64>,
    /// Pair 0's feature-file summary line (`Value::Null`: the file has no summary line at all).
    integrity: Option<Value>,
    orders: Option<Vec<&'static str>>,
}

fn set(arm: &'static str, content: &'static str, feature: Vec<f64>) -> Set {
    Set {
        arm,
        provider: "cp-010",
        content,
        mix: "put",
        feature,
        integrity: None,
        orders: None,
    }
}

/// 10 feature rates, `mean` ± 0.02 alternating: sample sd = 0.02 × √(10/9) = 0.021082.
fn alt(mean: f64) -> Vec<f64> {
    (0..10)
        .map(|k| if k % 2 == 0 { mean + 0.02 } else { mean - 0.02 })
        .collect()
}

fn session() -> Value {
    json!({
        "session": "s1", "bed": "T1-37", "arch": "x86_64",
        "health_pre": true, "health_post": true, "falsification_ok": true,
        "build_profile": "release", "instance_restarted": false,
        "L_pre_gbit": L_GBIT, "L_post_gbit": L_GBIT,
        "stage_c": {"random": 6.0, "compressible:2": 6.0},
        "aa": {"nvstx-put": true, "minio-put": true, "nvstx-get": true, "minio-get": true},
        "minio": {
            "release": "RELEASE.2025-10-15T17-29-55Z", "parity": 0,
            "compression_readback": "compression extensions= mime_types= allow_encryption=off",
            "compression_check": {"sample_object_bytes": MIB64, "logical_bytes": 1000, "stored_bytes": 504}
        },
        "sets": []
    })
}

fn oracle_ok() -> Value {
    Value::Array(
        ["nvstx", "minio"]
            .iter()
            .flat_map(|a| {
                ["put", "get"].iter().map(move |m| {
                    json!({"arm": a, "mix": m, "driver_gb_per_s": 4.0, "warp_gb_per_s": 4.0})
                })
            })
            .collect(),
    )
}

fn window_file(d: &Path, name: &str, rate: f64, summary: &Value) {
    let mut t = String::new();
    for i in 0..2 {
        t += &format!(
            "{}\n",
            json!({"kind": "s3load.window", "index": i, "gb_per_s": rate})
        );
    }
    if !summary.is_null() {
        t += &format!("{summary}\n");
    }
    std::fs::write(d.join(name), t).unwrap();
}

/// Writes an outbox; `edit` changes the session, `oracle` replaces oracle.json (None: no file), `bg` is windows-bg.
fn outbox(
    name: &str,
    sets: &[Set],
    edit: impl FnOnce(&mut Value),
    oracle: Option<Value>,
    bg: &[Value],
) -> PathBuf {
    let root = std::env::temp_dir().join(format!("nvstx-t2dana-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let d = root.join("t1-37-x86_64");
    std::fs::create_dir_all(&d).unwrap();
    let clean = json!({"kind": "s3load.summary", "product_failure": false, "refused": {}});
    let mut s = session();
    let mut out = Vec::new();
    for st in sets {
        let mut pairs = Vec::new();
        for (k, f) in st.feature.iter().enumerate() {
            let tag = if st.provider == "cp-010" {
                String::new()
            } else {
                format!("{}-", st.provider)
            };
            let b = format!(
                "{tag}{}-{}-{}-{k}-base.jsonl",
                st.arm,
                st.content.replace(':', ""),
                st.mix
            );
            let fe = format!(
                "{tag}{}-{}-{}-{k}-feat.jsonl",
                st.arm,
                st.content.replace(':', ""),
                st.mix
            );
            window_file(&d, &b, 4.0, &clean);
            let summ = if k == 0 {
                st.integrity.clone().unwrap_or_else(|| clean.clone())
            } else {
                clean.clone()
            };
            window_file(&d, &fe, *f, &summ);
            let order = st.orders.as_ref().map_or(
                if k % 2 == 0 {
                    "base-first"
                } else {
                    "feature-first"
                },
                |o| o[k],
            );
            pairs.push(json!({"order": order, "base": b, "feature": fe}));
        }
        out.push(json!({"arm": st.arm, "provider": st.provider, "content": st.content, "mix": st.mix,
            "size": MIB64, "concurrency": 32, "stored_bytes": 50, "logical_bytes": 100, "pairs": pairs}));
    }
    s["sets"] = Value::Array(out);
    edit(&mut s);
    std::fs::write(d.join("session.json"), s.to_string()).unwrap();
    if let Some(o) = oracle {
        std::fs::write(d.join("oracle.json"), o.to_string()).unwrap();
    }
    if !bg.is_empty() {
        let t: String = bg.iter().map(|v| format!("{v}\n")).collect();
        std::fs::write(d.join("windows-bg.jsonl"), t).unwrap();
    }
    root
}

fn run(ob: &Path, src: &str) -> (i32, String) {
    let out = Command::new("python3")
        .args(["-I", "-B"])
        .arg(bench().join("d36-raw-s3/t2/t2_delta_analyse.py"))
        .arg("--outbox")
        .arg(ob)
        .args(["--src", src])
        .output()
        .expect("python3 runs (harness)");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn analyse(ob: &Path) -> Value {
    let (rc, err) = run(ob, "evidence/runs/d36-t2-fixture/README.md (fixture)");
    assert_eq!(rc, 0, "{err}");
    serde_json::from_str(&std::fs::read_to_string(ob.join("t2-delta-analysis.json")).unwrap())
        .unwrap()
}

fn row<'a>(a: &'a Value, arm: &str, content: &str) -> &'a Value {
    a["results"][0]["sets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["arm"] == arm && r["content"] == content)
        .unwrap()
}

fn d37<'a>(a: &'a Value, content: &str) -> &'a Value {
    a["results"][0]["d37"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["content"] == content)
        .unwrap()
}

fn close(x: &Value, want: f64, tol: f64) {
    let v = x.as_f64().unwrap();
    assert!((v - want).abs() <= tol, "{v} != {want} (± {tol})");
}

fn nodata_has(r: &Value, part: &str) -> bool {
    r["nodata"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap().contains(part))
}

fn done(ob: PathBuf) {
    std::fs::remove_dir_all(ob).unwrap();
}

/// R1, R2, R3 by hand. nv-stx feature 4.5 ± 0.02, base 4.0: d_i = (f − 4) / 4, mean 0.125, sd 0.005 × √(10/9) =
/// 0.0052705, half-width t(0.975, 9) = 2.262157 × 0.0052705 / √10 = 0.0037702, so CI [0.12123, 0.12877].
/// Line rate: 4.5 / 4.6875 = 96.0 % of L; lower bound 4.5 − 1.833113 × 0.021082 / √10 = 4.48778 ≥ 0.95 × L = 4.45313:
/// meets. MinIO feature 4.4: 93.87 % of L, lower bound 4.38778 < 4.45313 and point ≥ 90 %: below target.
/// D37: difference 0.1, se = √(2 × 0.021082² / 10) = 0.0094281, df = 18, t = 2.100922, half 0.019808:
/// CI (0.1 ± 0.019808) / 4.4 = [0.018225, 0.027225]: faster.
#[test]
fn paired_delta_line_rate_and_d37_match_the_hand_arithmetic() {
    let ob = outbox(
        "base",
        &[
            set("nvstx", "random", alt(4.5)),
            set("minio", "random", alt(4.4)),
        ],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    let n = row(&a, "nvstx", "random");
    close(&n["delta"]["mean"], 0.125, 1e-9);
    close(&n["delta"]["ci"][0], 0.125 - 0.003_770_2, 2e-7);
    close(&n["delta"]["ci"][1], 0.125 + 0.003_770_2, 2e-7);
    close(&n["pct_of_L"], 96.0, 1e-9);
    assert_eq!(n["verdict"], "meets");
    assert_eq!(row(&a, "minio", "random")["verdict"], "below target");
    let c = d37(&a, "random");
    close(&c["ci"][0], 0.018_225, 5e-6);
    close(&c["ci"][1], 0.027_225, 5e-6);
    assert_eq!(c["verdict"], "faster");
    assert!(
        n["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "compress-attempt cost (B1.2)")
    );
    close(&n["stored_to_logical"], 0.5, 1e-12);
    done(ob);
}

/// R1 floors. DENY: 9 pairs; and a run whose orders are 8 base-first and 2 feature-first. PRESERVE: the base fixture
/// (10 alternating pairs) scores (the test above).
#[test]
fn fewer_than_ten_pairs_or_a_non_alternating_order_is_nodata() {
    let mut nine = set("nvstx", "random", alt(4.5));
    nine.feature.pop();
    let mut skew = set("minio", "random", alt(4.4));
    let mut o = vec!["base-first"; 8];
    o.extend(["feature-first", "feature-first"]);
    skew.orders = Some(o);
    let ob = outbox("floors", &[nine, skew], |_| {}, Some(oracle_ok()), &[]);
    let a = analyse(&ob);
    let n = row(&a, "nvstx", "random");
    assert_eq!(n["verdict"], "NoData");
    assert!(nodata_has(n, "9 valid pairs"), "{n}");
    let m = row(&a, "minio", "random");
    assert_eq!(m["verdict"], "NoData");
    assert!(nodata_has(m, "does not alternate"), "{m}");
    done(ob);
}

/// R2 thresholds by hand. Feature 4.0: 85.33 % of L (< 90 %): defect. Feature 4.6 ± 0.2 alternating: sd 0.21082,
/// half-width 0.15081 > 2 % of 4.6 = 0.092: inconclusive. An A/A recorded false: inconclusive.
#[test]
fn line_rate_defect_inconclusive_and_aa_follow_t1_section_8() {
    let wide: Vec<f64> = (0..10)
        .map(|k| if k % 2 == 0 { 4.8 } else { 4.4 })
        .collect();
    let ob = outbox(
        "lr",
        &[
            set("nvstx", "random", vec![4.0; 10]),
            set("minio", "random", wide),
        ],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    assert_eq!(row(&a, "nvstx", "random")["verdict"], "defect");
    assert_eq!(row(&a, "minio", "random")["verdict"], "inconclusive");
    done(ob);
    let ob = outbox(
        "aa",
        &[
            set("nvstx", "random", alt(4.5)),
            set("minio", "random", alt(4.4)),
        ],
        |s| s["aa"]["nvstx-put"] = json!(false),
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    assert_eq!(row(&a, "nvstx", "random")["verdict"], "inconclusive");
    assert_eq!(
        d37(&a, "random")["verdict"],
        "not demonstrated (A/A missing or failed)"
    );
    done(ob);
}

/// R3 verdicts. SLOWER: nv-stx 4.5 against MinIO 4.7 (CI wholly below 0). Equivalent: equal arms, CI inside ±2 %.
/// A missing MinIO set forces NoData.
#[test]
fn d37_slower_equivalent_and_missing_minio() {
    let ob = outbox(
        "d37",
        &[
            set("nvstx", "random", alt(4.5)),
            set("minio", "random", alt(4.7)),
            set("nvstx", "compressible:2", alt(4.5)),
            set("minio", "compressible:2", alt(4.5)),
        ],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    assert_eq!(d37(&a, "random")["verdict"], "SLOWER (defect)");
    assert_eq!(d37(&a, "compressible:2")["verdict"], "equivalent");
    done(ob);
    let ob = outbox(
        "nominio",
        &[set("nvstx", "random", alt(4.5))],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    assert_eq!(
        d37(&analyse(&ob), "random")["verdict"],
        "NoData: no MinIO arm for this configuration"
    );
    done(ob);
}

/// R4 (T1 A3.11). DENY: a digest mismatch in one feature file is a defect even when the session is NoData (health
/// failed), and the NoData reason stays visible. PRESERVE: the clean arm in the same session is plain NoData.
#[test]
fn a_product_failure_is_a_defect_even_when_the_session_is_nodata() {
    let mut bad = set("nvstx", "random", alt(4.5));
    bad.integrity = Some(
        json!({"kind": "s3load.summary", "product_failure": false, "refused": {"digest-mismatch": 1}}),
    );
    let ob = outbox(
        "pf",
        &[bad, set("minio", "random", alt(4.4))],
        |s| s["health_post"] = json!(false),
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    let n = row(&a, "nvstx", "random");
    assert_eq!(n["verdict"], "defect");
    assert!(
        n["defect_cause"]
            .as_str()
            .unwrap()
            .contains("digest-mismatch")
    );
    assert!(
        n["also"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str().unwrap().contains("harness health"))
    );
    assert_eq!(row(&a, "minio", "random")["verdict"], "NoData");
    done(ob);
}

/// R5 (B2.5). DENY: no oracle file makes both contents NoData; a 6 % driver/warp disagreement on nv-stx put makes
/// nv-stx's rows NoData. PRESERVE: MinIO's rows, whose oracle agrees, still score.
#[test]
fn the_random_oracle_gates_both_contents_and_fails_closed() {
    let sets = || {
        vec![
            set("nvstx", "random", alt(4.5)),
            set("nvstx", "compressible:2", alt(4.5)),
            set("minio", "random", alt(4.4)),
        ]
    };
    let ob = outbox("noor", &sets(), |_| {}, None, &[]);
    let a = analyse(&ob);
    for c in ["random", "compressible:2"] {
        let r = row(&a, "nvstx", c);
        assert_eq!(r["verdict"], "NoData", "{c}");
        assert!(nodata_has(r, "no random-content warp oracle"), "{r}");
    }
    done(ob);
    let mut o = oracle_ok();
    o[0]["driver_gb_per_s"] = json!(4.24); // nvstx put: |4.24 − 4.0| / 4.0 = 6 % > 5 %
    let ob = outbox("disagree", &sets(), |_| {}, Some(o), &[]);
    let a = analyse(&ob);
    assert!(nodata_has(row(&a, "nvstx", "compressible:2"), "disagree"));
    assert_eq!(row(&a, "minio", "random")["verdict"], "below target");
    done(ob);
}

/// R6 (B2.5a). L = 4.6875, so stage C needs ≥ 5.15625. DENY: compressible:2 at 5.1, and missing. PRESERVE: the random
/// rows (stage C 6.0) still score.
#[test]
fn compressible_rows_need_their_own_stage_c() {
    for (name, v) in [("low", json!(5.1)), ("missing", Value::Null)] {
        let ob = outbox(
            name,
            &[
                set("nvstx", "random", alt(4.5)),
                set("nvstx", "compressible:2", alt(4.5)),
            ],
            |s| s["stage_c"]["compressible:2"] = v,
            Some(oracle_ok()),
            &[],
        );
        let a = analyse(&ob);
        let c = row(&a, "nvstx", "compressible:2");
        assert_eq!(c["verdict"], "NoData", "{name}");
        assert!(nodata_has(c, "stage C at compressible:2"), "{c}");
        assert_eq!(row(&a, "nvstx", "random")["verdict"], "meets", "{name}");
        done(ob);
    }
}

/// R7 (B2.5b). DENY, each making EVERY MinIO cp-010 row NoData (random included): enable=off; mime_types not empty;
/// stored/logical 0.80; a sample under 1 MiB. PRESERVE: `enable` omitted (this release's form when on) with ratio
/// 0.504 at 64 MiB scores, and the nv-stx rows are never affected.
/// One session edit, named.
type Case = (&'static str, fn(&mut Value));

#[test]
fn minio_compression_needs_empty_filters_and_stored_bytes_proof() {
    let cases: [Case; 4] = [
        ("off", |s| {
            s["minio"]["compression_readback"] =
                json!("compression enable=off extensions= mime_types=");
        }),
        ("mime", |s| {
            s["minio"]["compression_readback"] =
                json!("compression extensions= mime_types=text/*,application/json");
        }),
        ("ratio", |s| {
            s["minio"]["compression_check"]["stored_bytes"] = json!(800)
        }),
        ("small", |s| {
            s["minio"]["compression_check"]["sample_object_bytes"] = json!(512 * 1024);
        }),
    ];
    for (name, edit) in cases {
        let ob = outbox(
            name,
            &[
                set("nvstx", "random", alt(4.5)),
                set("minio", "random", alt(4.4)),
                set("minio", "compressible:2", alt(4.4)),
            ],
            edit,
            Some(oracle_ok()),
            &[],
        );
        let a = analyse(&ob);
        for c in ["random", "compressible:2"] {
            let r = row(&a, "minio", c);
            assert_eq!(r["verdict"], "NoData", "{name} {c}");
            assert!(nodata_has(r, "MinIO compression not shown"), "{name} {r}");
        }
        assert_eq!(row(&a, "nvstx", "random")["verdict"], "meets", "{name}");
        assert_eq!(a["results"][0]["minio_compression"]["ok"], false);
        done(ob);
    }
    let ob = outbox(
        "ok",
        &[set("minio", "compressible:2", alt(4.4))],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    assert_eq!(
        row(&a, "minio", "compressible:2")["verdict"],
        "below target"
    );
    close(
        &a["results"][0]["minio_compression"]["stored_to_logical"],
        0.504,
        1e-12,
    );
    done(ob);
}

/// R8, R9 and R1b. The compressible rows carry both labels; a content `compressible:4` is not pre-registered; a pair
/// whose feature windows are all background-excluded (T1 §6, steal over 1 %) is dropped, leaving 9 pairs: NoData.
#[test]
fn labels_unregistered_content_and_background_drops() {
    let ob = outbox(
        "labels",
        &[
            set("nvstx", "compressible:2", alt(4.5)),
            set("nvstx", "compressible:4", alt(4.5)),
        ],
        |s| s["stage_c"]["compressible:4"] = json!(6.0),
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    let l = &row(&a, "nvstx", "compressible:2")["labels"];
    assert!(
        l.as_array()
            .unwrap()
            .iter()
            .any(|x| x == "compressible:2 (zero-tail pages)")
    );
    assert!(
        l.as_array()
            .unwrap()
            .iter()
            .any(|x| x == "oracle: random-content warp agreement (no warp compressible mode)")
    );
    assert!(nodata_has(
        row(&a, "nvstx", "compressible:4"),
        "not pre-registered"
    ));
    done(ob);
    let bg: Vec<Value> = (0..2)
        .map(|i| json!({"arm": "nvstx", "file": "nvstx-random-put-0-feat.jsonl", "index": i, "steal_pct": 2.0}))
        .collect();
    let ob = outbox(
        "bg",
        &[set("nvstx", "random", alt(4.5))],
        |_| {},
        Some(oracle_ok()),
        &bg,
    );
    let r = row(&analyse(&ob), "nvstx", "random").clone();
    assert_eq!(r["pairs_dropped"], 1);
    assert!(nodata_has(&r, "9 valid pairs"), "{r}");
    done(ob);
}

/// The other MinIO features and missing records (check-your-work findings). DENY: a MinIO CP-011 (SSE) row with no
/// `sse_applied` is NoData; a feature file without its `s3load.summary` is NoData (T1 A3.12), never clean; a product
/// failure in the nv-stx arm makes D37 "not compared" with the cause named, never a plain NoData. PRESERVE:
/// `sse_applied: true` scores the same row; CP-012 rows carry "geometry differs" unless `ec_geometry` is "matched".
#[test]
fn sse_applied_missing_summaries_and_geometry_fail_closed() {
    let sse = |arm| Set {
        provider: "cp-011",
        ..set(arm, "random", alt(4.4))
    };
    let ob = outbox("sse", &[sse("minio")], |_| {}, Some(oracle_ok()), &[]);
    let r = row(&analyse(&ob), "minio", "random").clone();
    assert_eq!(r["verdict"], "NoData");
    assert!(nodata_has(&r, "MinIO SSE not shown applied"), "{r}");
    done(ob);
    let ob = outbox(
        "sse-ok",
        &[sse("minio")],
        |s| s["minio"]["sse_applied"] = json!(true),
        Some(oracle_ok()),
        &[],
    );
    assert_eq!(
        row(&analyse(&ob), "minio", "random")["verdict"],
        "below target"
    );
    done(ob);

    let mut nosum = set("nvstx", "random", alt(4.5));
    nosum.integrity = Some(Value::Null);
    let ob = outbox("nosum", &[nosum], |_| {}, Some(oracle_ok()), &[]);
    let r = row(&analyse(&ob), "nvstx", "random").clone();
    assert_eq!(r["verdict"], "NoData");
    assert!(nodata_has(&r, "no s3-load verification summary"), "{r}");
    done(ob);

    let mut bad = set("nvstx", "random", alt(4.5));
    bad.integrity = Some(json!({"kind": "s3load.summary", "product_failure": true, "refused": {}}));
    let ec = Set {
        provider: "cp-012",
        ..set("nvstx", "random", alt(4.5))
    };
    let ob = outbox(
        "pfd37",
        &[bad, set("minio", "random", alt(4.4)), ec],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    let a = analyse(&ob);
    assert_eq!(
        d37(&a, "random")["verdict"],
        "not compared: a product failure in the nv-stx arm (T1 A3.11)"
    );
    let ec_row = a["results"][0]["sets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["provider"] == "cp-012")
        .unwrap();
    assert!(
        ec_row["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "geometry differs (§MinIO comparator)")
    );
    done(ob);
}

/// Exit codes: `--src` outside evidence/ and an outbox with no session.json both exit 2, writing nothing.
#[test]
fn invalid_input_exits_2() {
    let ob = outbox(
        "src",
        &[set("nvstx", "random", alt(4.5))],
        |_| {},
        Some(oracle_ok()),
        &[],
    );
    assert_eq!(run(&ob, "/tmp/somewhere").0, 2);
    assert!(!ob.join("t2-delta-analysis.json").exists());
    done(ob);
    let empty = std::env::temp_dir().join(format!("nvstx-t2dana-{}-empty", std::process::id()));
    let _ = std::fs::remove_dir_all(&empty);
    std::fs::create_dir_all(&empty).unwrap();
    assert_eq!(run(&empty, "evidence/x").0, 2);
    done(empty);
}
