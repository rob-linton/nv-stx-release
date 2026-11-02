//! The performance page (`tests/benchmarks/performance/`, operator request of 2 November 2026) is never stale against
//! its data, and the generator refuses invalid data. PRESERVE: `--check` passes on the committed tree. DENY: a copy
//! with one figure changed is stale (exit 1); a row without a tier, a recorded row without its record, a not-measured
//! row with a value, and a stage D that disagrees with the bed's L are refused (exit 2). The narrowest stage is computed,
//! not typed: lowering stage A below D in a copy moves the mark.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/performance")
}

/// Runs the generator on `d`; returns the exit code and stderr.
fn run(d: &Path, check: bool) -> (i32, String) {
    let mut c = Command::new("python3");
    c.arg("-I")
        .arg("-B")
        .arg(dir().join("perf_page.py"))
        .arg("--dir")
        .arg(d);
    if check {
        c.arg("--check");
    }
    let out = c.output().expect("python3 runs (harness)");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A scratch copy of the page directory, with `edit` applied to the parsed data.
fn copy_with(name: &str, edit: impl FnOnce(&mut serde_json::Value)) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-perfpage-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for f in ["perf-data.json", "PERFORMANCE.md", "performance.html"] {
        std::fs::copy(dir().join(f), d.join(f)).unwrap();
    }
    let p = d.join("perf-data.json");
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    edit(&mut v);
    std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    d
}

fn stage<'a>(v: &'a mut serde_json::Value, code: &str, what: &str) -> &'a mut serde_json::Value {
    v["stages"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["stage"] == code && s["what"].as_str().unwrap().contains(what))
        .unwrap()
}

#[test]
fn the_committed_page_is_up_to_date() {
    let (rc, err) = run(&dir(), true);
    assert_eq!(rc, 0, "perf_page --check: {err}");
}

#[test]
fn a_changed_figure_makes_the_page_stale() {
    let d = copy_with("stale", |v| {
        *stage(v, "A", "write").get_mut("x86_64").unwrap() = serde_json::json!(9.5)
    });
    let (rc, err) = run(&d, true);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("PERFORMANCE.md") && err.contains("performance.html"),
        "{err}"
    );
    // and regenerating makes it fresh again (the generator, not a hand edit, is the fix)
    assert_eq!(run(&d, false).0, 0);
    assert_eq!(run(&d, true).0, 0);
    std::fs::remove_dir_all(&d).unwrap();
}

/// One invalid-data case: its name and the edit that breaks the data.
type Case = (&'static str, Box<dyn FnOnce(&mut serde_json::Value)>);

#[test]
fn invalid_data_is_refused() {
    let cases: Vec<Case> = vec![
        (
            "no-tier",
            Box::new(|v| {
                stage(v, "A", "read")
                    .as_object_mut()
                    .unwrap()
                    .remove("tier");
            }),
        ),
        (
            "recorded-without-record",
            Box::new(|v| {
                *stage(v, "B", "DRAM").get_mut("src").unwrap() = serde_json::json!("#351");
            }),
        ),
        (
            "not-measured-with-value",
            Box::new(|v| {
                *stage(v, "C", "Client").get_mut("x86_64").unwrap() = serde_json::json!(5.0);
            }),
        ),
        (
            "omitted-null",
            Box::new(|v| {
                stage(v, "G", "Gateway")
                    .as_object_mut()
                    .unwrap()
                    .remove("arm64");
            }),
        ),
        (
            "d-disagrees-with-l",
            Box::new(|v| {
                *stage(v, "D", "32 flows").get_mut("arm64").unwrap() = serde_json::json!(4.65);
            }),
        ),
    ];
    for (name, edit) in cases {
        let d = copy_with(name, edit);
        let (rc, err) = run(&d, true);
        assert_eq!(rc, 2, "{name}: {err}");
        assert!(err.contains("invalid data"), "{name}: {err}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}

#[test]
fn the_narrowest_stage_is_computed_not_typed() {
    let narrow_row = |md: &str, what: &str| {
        md.lines()
            .find(|l| l.contains(what) && l.starts_with("| "))
            .unwrap()
            .contains("narrowest")
    };
    let md = std::fs::read_to_string(dir().join("PERFORMANCE.md")).unwrap();
    assert!(
        narrow_row(&md, "32 flows (L)"),
        "D is the narrowest on the committed data"
    );
    assert!(!narrow_row(&md, "all 4 drives, write"));
    let d = copy_with("narrow", |v| {
        *stage(v, "A", "write").get_mut("x86_64").unwrap() = serde_json::json!(3.0)
    });
    assert_eq!(run(&d, false).0, 0);
    let md = std::fs::read_to_string(d.join("PERFORMANCE.md")).unwrap();
    assert!(
        narrow_row(&md, "all 4 drives, write"),
        "A below D takes the mark"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// D37: the vs-MinIO verdict is computed from the paired CI of (nv-stx - MinIO) / MinIO. Wholly below 0 is SLOWER (a
/// defect), wholly above 0 is faster, inside ±2 % is equivalent, and anything else is not demonstrated. A CI without
/// both same-session figures is refused.
#[test]
fn the_vs_minio_verdict_follows_the_paired_ci() {
    let measured = |e: &mut serde_json::Value, ci: [[f64; 2]; 2]| {
        e["tier"] = serde_json::json!("recorded");
        e["src"] = serde_json::json!("evidence/runs/d36-t1-fixture/README.md (fixture)");
        e["x86_64"] = serde_json::json!(4.4);
        e["arm64"] = serde_json::json!(4.3);
        e["minio"] = serde_json::json!({"x86_64": 4.5, "arm64": 4.2});
        e["vs_minio_ci"] = serde_json::json!({"x86_64": ci[0], "arm64": ci[1]});
    };
    let d = copy_with("vs-minio", |v| {
        let rows = v["end_to_end"].as_array_mut().unwrap();
        measured(&mut rows[0], [[-0.05, -0.01], [0.01, 0.05]]);
        measured(&mut rows[1], [[-0.01, 0.015], [-0.04, 0.03]]);
    });
    assert_eq!(run(&d, false).0, 0);
    let md = std::fs::read_to_string(d.join("PERFORMANCE.md")).unwrap();
    let line = |what: &str| {
        md.lines()
            .find(|l| l.starts_with("| ") && l.contains(what) && l.contains("T1-37"))
            .unwrap()
            .to_owned()
    };
    let put = line("S3 large-object PUT (acknowledged");
    assert!(
        put.contains("SLOWER (defect)") && put.contains("faster"),
        "{put}"
    );
    assert!(put.contains("95 % of L"), "{put}");
    let get = line("S3 large-object GET (verified");
    assert!(
        get.contains("equivalent") && get.contains("not demonstrated"),
        "{get}"
    );
    std::fs::remove_dir_all(&d).unwrap();
    // DENY: a CI with no MinIO figure from the same session
    let d = copy_with("vs-minio-orphan", |v| {
        let e = &mut v["end_to_end"].as_array_mut().unwrap()[0];
        measured(e, [[0.01, 0.02], [0.01, 0.02]]);
        e["minio"]["arm64"] = serde_json::Value::Null;
    });
    let (rc, err) = run(&d, true);
    assert_eq!(rc, 2, "{err}");
    std::fs::remove_dir_all(&d).unwrap();
}
