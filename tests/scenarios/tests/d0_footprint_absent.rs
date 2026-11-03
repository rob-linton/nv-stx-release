//! WP-D0-20 task 7 (MASTER_PLAN S1.20): the absent-component list, `tests/benchmarks/dev0-footprint/
//! absent-components.v1.json` with `absent.py` (MVP §3 L230; SEAM-19 §3.8 rule 7). Lane nv-stx2, 3 November 2026.
//! - **Oracle:** the in-repo plan text, `PLANS/implementation/DEV-0-REAL-FOUNDATION.md` WP-D0-20 task 7's
//!   parenthesis and task 6's "CP-007 gate and CP-008 job elements" sentence, parsed from the document. Every component
//!   it names is in the list, so neither the list nor the tool is its own source.
//! - **PRESERVE:** `attach` then `check` passes.
//! - **DENY:** a report without the list, with one entry dropped, or with the statement altered fails `check` (3).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn list() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(
            root().join("benchmarks/dev0-footprint/absent-components.v1.json"),
        )
        .unwrap(),
    )
    .unwrap()
}

fn tool(cmd: &str, report: &Value) -> (i32, String, String) {
    let f = std::env::temp_dir().join(format!("d0-ab-{}-{cmd}.json", std::process::id()));
    std::fs::write(&f, report.to_string()).unwrap();
    let o = Command::new("python3")
        .args(["-I", "-B"])
        .arg(root().join("benchmarks/dev0-footprint/absent.py"))
        .arg(cmd)
        .arg(&f)
        .output()
        .expect("NO DATA: python3 does not run");
    std::fs::remove_file(&f).unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn the_list_holds_every_component_the_plan_names() {
    let plan =
        std::fs::read_to_string(root().join("../PLANS/implementation/DEV-0-REAL-FOUNDATION.md"))
            .unwrap();
    let start = plan
        .find("7. List the components absent from the DEV-0 stack (")
        .expect("WP-D0-20 task 7 in the DEV-0 plan");
    let rest = &plan[start..];
    let open = rest.find('(').unwrap() + 1;
    let close = rest[open..].find(')').unwrap() + open;
    let mut named: Vec<String> = rest[open..close]
        .split(", ")
        .map(|s| s.trim().to_owned())
        .collect();
    // harness health: the parenthesis parsed (six components in the plan's task 7)
    assert_eq!(
        named.len(),
        6,
        "NO DATA: task 7's list did not parse: {named:?}"
    );
    assert!(
        plan.contains("CP-007 gate and CP-008 job elements need components absent from DEV-0"),
        "task 6's fit-profile elements"
    );
    named.push("CP-007 gate".into());
    named.push("CP-008 job elements".into());
    let have: Vec<String> = list()["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["component"].as_str().unwrap().to_owned())
        .collect();
    for n in &named {
        assert!(have.contains(n), "the plan names `{n}`, the list lacks it");
    }
    assert_eq!(have.len(), named.len(), "nothing beyond the plan's list");
}

#[test]
fn a_report_must_carry_the_whole_list() {
    let report = json!({"schema": "nv-stx.dev0.footprint-score.v1", "core": {}});
    // DENY: a bare report
    let (rc, _, err) = tool("check", &report);
    assert_eq!(rc, 3, "{err}");
    // PRESERVE: attach, then check
    let (rc, out, err) = tool("attach", &report);
    assert_eq!(rc, 0, "{err}");
    let attached: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(attached["core"], json!({}), "the report itself is kept");
    let (rc, _, err) = tool("check", &attached);
    assert_eq!(rc, 0, "{err}");
    // DENY: one entry dropped
    let mut short = attached.clone();
    short["absent_components"]["components"]
        .as_array_mut()
        .unwrap()
        .remove(2);
    let (rc, _, err) = tool("check", &short);
    assert_eq!(rc, 3);
    assert!(err.contains("AC-03"), "{err}");
    // DENY: the statement altered
    let mut quiet = attached;
    quiet["absent_components"]["statement"] = json!("complete");
    assert_eq!(tool("check", &quiet).0, 3);
}
