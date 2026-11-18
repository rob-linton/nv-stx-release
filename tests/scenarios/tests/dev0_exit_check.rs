//! WP-D0-21 task 2: the DEV-0 exit map check (`tests/benchmarks/dev0/exit/dev0_exit_check.py`), judged on the committed
//! map and on synthetic maps. Each expected result is worked out by hand from the checker's stated rules, never taken
//! from the tool's own output:
//! - a NoData link never counts and is listed separately;
//! - under ruling A a generic-host Pass closes the row, and the card half is then listed as a deferred re-run;
//! - a failure counts as superseded only when the map names a linked Pass;
//! - a record that declares a row the map does not link makes the map stale (NO DATA).
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn script() -> PathBuf {
    repo().join("tests/benchmarks/dev0/exit/dev0_exit_check.py")
}

/// A fresh scratch root for one case (pid and name keep cases and lanes on a shared `/tmp` apart).
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dev0-exit-check-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("evidence/runs")).unwrap();
    d
}

/// Writes `evidence/runs/<dir>/run-record.json` and returns its repository-relative path.
fn record(root: &Path, dir: &str, rec: Value) -> String {
    let rel = format!("evidence/runs/{dir}/run-record.json");
    std::fs::create_dir_all(root.join(format!("evidence/runs/{dir}"))).unwrap();
    std::fs::write(root.join(&rel), serde_json::to_vec(&rec).unwrap()).unwrap();
    rel
}

fn card(outcome: &str) -> Value {
    json!({"outcome": outcome, "level": "real-card", "topology": [{"card": "fsp01-bf3", "role": "combined"}]})
}

fn generic(outcome: &str) -> Value {
    json!({"outcome": outcome, "level": "generic-host", "topology": [{"card": "x86-host", "role": "combined"}]})
}

fn half(name: &str, level: &str, records: &[&str]) -> Value {
    json!({"name": name, "column": "development", "required_level": level, "forbidden": [], "records": records,
           "documents": [], "missing": "", "not_selected": "", "dcr": if name == "card" { json!(["DCR-01"]) } else { json!([]) }})
}

/// 15 rows with no links, EX-D0-03 replaced by (`generic`, `card`, `superseded`).
fn map(root: &Path, g: &[&str], c: &[&str], sup: Value) -> PathBuf {
    let rows: Vec<Value> = (1..=15)
        .map(|i| {
            let (g, c, s) = if i == 3 {
                (g, c, sup.clone())
            } else {
                (&[][..], &[][..], json!([]))
            };
            json!({"id": format!("EX-D0-{i:02}"), "title": "t",
                   "halves": [half("generic", "generic-host", g), half("card", "real-card", c)], "superseded": s})
        })
        .collect();
    let p = root.join("map.json");
    let m = json!({"format": "nv-stx.dev0.exit-map.v1", "rows": rows});
    std::fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
    p
}

/// Runs the checker; returns (exit code, parsed report or Null, stderr).
fn check(args: &[&Path]) -> (i32, Value, String) {
    let mut c = Command::new("python3");
    c.arg("-I").arg(script());
    if let [root, map] = args {
        c.arg("--root").arg(root).arg("--map").arg(map);
    }
    let o = c.output().expect("python3 runs");
    let rep = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
    (
        o.status.code().unwrap_or(-1),
        rep,
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn row<'a>(rep: &'a Value, id: &str) -> &'a Value {
    rep["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap()
}

#[test]
fn the_committed_map_reads_open_and_no_row_passes_before_its_clause_review() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(rep["verdict"], "OPEN");
    let total: u64 = ["Pass", "Partial", "Fail", "Absent"]
        .iter()
        .map(|k| rep["counts"][k].as_u64().unwrap())
        .sum();
    assert_eq!(total, 15);
    // every link is a record's own declaration of one step: Partial until a reviewer confirms the clauses
    assert_eq!(rep["counts"]["Pass"], 0);
    assert_eq!(row(&rep, "EX-D0-02")["result"], "Partial");
    // the EX-D0-02 r1 enable failure is shown as superseded, never dropped
    assert_eq!(
        row(&rep, "EX-D0-02")["superseded"][0]["path"],
        "evidence/runs/dev0-ex-d0-02-05-enable/run-record.json"
    );
}

#[test]
fn a_generic_pass_closes_the_row_and_the_card_half_stays_a_deferred_rerun() {
    let d = scratch("ruling-a");
    let g = record(&d, "b1-generic", generic("Pass"));
    let nd = record(&d, "fsp01-nodata", card("NoData"));
    let m = map(&d, &[&g], &[&nd], json!([]));
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let r = row(&rep, "EX-D0-03");
    assert_eq!(r["result"], "Pass");
    assert_eq!(r["halves"][1]["result"], "Absent"); // NoData never counts
    assert_eq!(rep["no_data"][0]["path"], nd.as_str());
    let def: Vec<&Value> = rep["deferred_card"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["row"] == "EX-D0-03")
        .collect();
    assert_eq!(def.len(), 1);
    assert_eq!(def[0]["dcr"], json!(["DCR-01"]));
    assert_eq!(rep["verdict"], "OPEN"); // the other 14 rows are Absent
    // a card record never satisfies the generic half (INV-WS-54)
    let c = record(&d, "fsp01-pass", card("Pass"));
    let m = map(&d, &[&c], &[], json!([]));
    let r = row(&check(&[&d, &m]).1, "EX-D0-03").clone();
    assert_eq!(r["halves"][0]["result"], "Absent");
    assert_eq!(r["result"], "Absent");
}

#[test]
fn a_failure_is_superseded_only_by_a_named_linked_pass() {
    let d = scratch("supersede");
    let bad = record(&d, "fsp01-r1", card("ProductFailure"));
    let good = record(&d, "fsp01-r2", card("Pass"));
    // not superseded: the failure fails the row
    let m = map(&d, &[], &[&bad, &good], json!([]));
    assert_eq!(row(&check(&[&d, &m]).1, "EX-D0-03")["result"], "Fail");
    // superseded by the linked Pass: the card half Passes and the failure is still shown
    let sup = json!([{"path": bad, "by": good, "why": "r2 reran the step"}]);
    let m = map(&d, &[], &[&bad, &good], sup);
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let r = row(&rep, "EX-D0-03");
    assert_eq!(r["result"], "Pass");
    assert_eq!(r["superseded"][0]["path"], bad.as_str());
    // superseded by another failure, by an unlinked record, or with no reason: NO DATA
    let other = record(&d, "fsp01-r3", card("ProductFailure"));
    for (by, why, links) in [
        (&other, "r3", vec![bad.as_str(), other.as_str()]),
        (&good, "r2", vec![bad.as_str()]),
        (&good, "", vec![bad.as_str(), good.as_str()]),
    ] {
        let sup = json!([{"path": bad, "by": by, "why": why}]);
        let m = map(&d, &[], &links, sup);
        assert_eq!(check(&[&d, &m]).0, 3, "by {by} why {why:?}");
    }
}

#[test]
fn a_clause_list_passes_a_half_only_when_every_clause_is_covered() {
    let d = scratch("clauses");
    let a = record(&d, "fsp01-a", card("Pass"));
    let nd = record(&d, "fsp01-nd", card("NoData"));
    let with = |clauses: Value| {
        let m = map(&d, &[], &[&a, &nd], json!([]));
        let mut v: Value = serde_json::from_slice(&std::fs::read(&m).unwrap()).unwrap();
        v["rows"][2]["halves"][1]["clauses"] = clauses;
        std::fs::write(&m, serde_json::to_vec(&v).unwrap()).unwrap();
        check(&[&d, &m])
    };
    // every clause covered by a counted record: Pass
    let (rc, rep, err) = with(json!([{"clause": "x", "by": [a]}, {"clause": "y", "by": [a]}]));
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(row(&rep, "EX-D0-03")["halves"][1]["result"], "Pass");
    // one clause covered by nothing: Partial, and the owed clause is named
    let (_, rep, _) = with(json!([{"clause": "x", "by": [a]}, {"clause": "y", "by": []}]));
    let h = &row(&rep, "EX-D0-03")["halves"][1];
    assert_eq!(h["result"], "Partial");
    assert_eq!(h["why"], "clauses owed: y");
    // a clause covered only by a NoData record is owed (the counted Pass keeps the half Partial)
    let (_, rep, _) = with(json!([{"clause": "x", "by": [nd]}]));
    assert_eq!(row(&rep, "EX-D0-03")["halves"][1]["result"], "Partial");
    // `by` naming a record the half does not link, or an empty clause: NO DATA
    let other = record(&d, "fsp01-other", card("Pass"));
    assert_eq!(with(json!([{"clause": "x", "by": [other]}])).0, 3);
    assert_eq!(with(json!([{"clause": " ", "by": [a]}])).0, 3);
    assert_eq!(with(json!([])).0, 3);
}

#[test]
fn the_committed_ex_d0_01_card_half_names_its_owed_clauses() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-01")["halves"][1];
    assert_eq!(h["result"], "Partial");
    let covered: Vec<&Value> = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["covered"] == true)
        .collect();
    assert_eq!(covered.len(), 1);
    assert_eq!(
        covered[0]["clause"],
        "one package-manager install on the existing OS"
    );
    assert!(h["why"].as_str().unwrap().starts_with("clauses owed: "));
}

#[test]
fn the_committed_ex_d0_10_card_half_counts_only_ct_pf_11_and_stays_partial() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-10")["halves"][1];
    assert_eq!(h["result"], "Partial");
    let counted = h["counted"].as_array().unwrap();
    assert_eq!(counted.len(), 6);
    assert!(counted.iter().all(|c| {
        c["path"]
            .as_str()
            .unwrap()
            .starts_with("evidence/runs/m0-pf-xfs-")
    }));
    assert!(h["why"].as_str().unwrap().starts_with("clause review owed"));
}

#[test]
fn the_committed_ex_d0_10_generic_half_counts_the_three_s1_19_kills_and_stays_partial() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-10")["halves"][0];
    assert_eq!(h["result"], "Partial");
    let counted: Vec<&str> = h["counted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        counted,
        [
            "evidence/runs/d0b-b5-10-generic-x86_64-1/run-record.json",
            "evidence/runs/d0b-b5-18-generic-x86_64-1/run-record.json",
            "evidence/runs/d0b-b5-23-generic-x86_64-1/run-record.json"
        ]
    );
    assert!(h["why"].as_str().unwrap().starts_with("clause review owed"));
}

#[test]
fn the_committed_ex_d0_06_card_half_names_its_owed_clauses() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-06")["halves"][1];
    assert_eq!(h["result"], "Partial");
    let covered: Vec<&str> = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["covered"] == true)
        .map(|c| c["clause"].as_str().unwrap())
        .collect();
    assert_eq!(
        covered,
        [
            "enable through the local privileged path",
            "epoch persisted across agent restart",
            "disable reaches `ProductionIneligible`"
        ]
    );
    // every other clause stays owed until a counted record shows it
    let owed: Vec<&str> = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["covered"] == false)
        .map(|c| c["clause"].as_str().unwrap())
        .collect();
    assert_eq!(owed.len(), 7);
    assert!(owed.contains(&"preconditions evaluated and passed before enable"));
    let why = h["why"].as_str().unwrap();
    for c in owed {
        assert!(why.contains(c), "{why}");
    }
}

#[test]
fn the_committed_ex_d0_07_card_half_names_its_owed_clauses() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-07")["halves"][1];
    assert_eq!(h["result"], "Partial");
    let owed: Vec<&str> = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["covered"] == false)
        .map(|c| c["clause"].as_str().unwrap())
        .collect();
    assert_eq!(
        owed,
        [
            "digest, layout, target, ABI and quota checks active in both modes",
            "no compiler or build hook on the card"
        ]
    );
    // the stale-epoch clause rests on the r2b pass, never on the superseded r2 complete
    let stale = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clause"] == "stale-epoch staging refused")
        .unwrap();
    assert_eq!(stale["covered"], true);
    assert!(
        !stale["by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b.as_str().unwrap().contains("ex07r2-20261107-10"))
    );
}

#[test]
fn a_record_that_declares_a_row_the_map_does_not_link_makes_the_map_stale() {
    let d = scratch("stale");
    // declared through `qualifies`
    let mut rec = generic("Pass");
    rec["qualifies"] = json!(["EX-D0-05"]);
    let q = record(&d, "b1-run", rec);
    let m = map(&d, &[], &[], json!([]));
    let (rc, _, err) = check(&[&d, &m]);
    assert_eq!(rc, 3);
    assert!(err.contains("stale") && err.contains("EX-D0-05"), "{err}");
    // declared through the directory name, linked under another row: still stale
    std::fs::remove_dir_all(d.join("evidence/runs/b1-run")).unwrap();
    let n = record(&d, "dev0-ex-d0-04-01-step", card("Pass"));
    let m = map(&d, &[], &[&n], json!([])); // linked under EX-D0-03
    let (rc, _, err) = check(&[&d, &m]);
    assert_eq!(rc, 3);
    assert!(err.contains("EX-D0-04"), "{err}");
    let _ = q;
}
