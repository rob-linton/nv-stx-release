//! WP-D0-21 task 2: the DEV-0 exit map check (`tests/benchmarks/dev0/exit/dev0_exit_check.py`), judged on the committed
//! map and on synthetic maps. Each expected result is worked out by hand from the checker's stated rules, never taken
//! from the tool's own output:
//! - a NoData link never counts and is listed separately;
//! - under ruling A a generic-host Pass closes the row, and the card half is then listed as a deferred re-run;
//! - a failure counts as superseded only when the map names a linked Pass;
//! - a record that declares a row the map does not link makes the map stale (NO DATA);
//! - `--manifest` writes a verification manifest valid against the committed schema, one consumer run per link.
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

/// Runs the checker on the committed map with `--manifest <path>`; returns (exit code, stdout, stderr).
fn check_manifest(path: &Path) -> (i32, Vec<u8>, String) {
    let o = Command::new("python3")
        .arg("-I")
        .arg(script())
        .arg("--manifest")
        .arg(path)
        .output()
        .expect("python3 runs");
    (
        o.status.code().unwrap_or(-1),
        o.stdout,
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// The independent oracle: `v` against the committed JSON schema itself, for the keywords that schema uses (type,
/// const, enum, $ref, required, additionalProperties, properties, items, pattern). A keyword or pattern this walker
/// does not know fails the test rather than passing unchecked.
fn schema_valid(v: &Value, s: &Value, root: &Value, at: &str) {
    if let Some(r) = s.get("$ref") {
        let name = r.as_str().unwrap().strip_prefix("#/$defs/").unwrap();
        return schema_valid(v, &root["$defs"][name], root, at);
    }
    let known = [
        "type",
        "const",
        "enum",
        "required",
        "additionalProperties",
        "properties",
        "items",
        "pattern",
        // annotations only; `$defs` is reached through `$ref`
        "description",
        "title",
        "$schema",
        "$id",
        "$defs",
    ];
    for k in s.as_object().unwrap().keys() {
        assert!(
            known.contains(&k.as_str()) || k.starts_with("x-nv-stx-"),
            "{at}: unknown keyword {k}"
        );
    }
    if let Some(c) = s.get("const") {
        assert_eq!(v, c, "{at}: const");
    }
    if let Some(e) = s.get("enum") {
        assert!(e.as_array().unwrap().contains(v), "{at}: {v} not in {e}");
    }
    if let Some(t) = s.get("type") {
        let ok = match t.as_str() {
            Some("object") => v.is_object(),
            Some("array") => v.is_array(),
            Some("string") => v.is_string(),
            Some("boolean") => v.is_boolean(),
            _ => false, // a type this walker does not handle fails too
        };
        assert!(ok, "{at}: {v} is not of type {t}");
    }
    if let Some(p) = s.get("pattern") {
        assert_eq!(p, "^SEAM-[0-9]{2}$", "{at}: pattern not handled");
        let t = v.as_str().unwrap();
        assert!(
            t.len() == 7 && t.starts_with("SEAM-") && t[5..].bytes().all(|b| b.is_ascii_digit()),
            "{at}: {t} does not match {p}"
        );
    }
    if let Some(o) = v.as_object() {
        for k in s["required"].as_array().into_iter().flatten() {
            assert!(o.contains_key(k.as_str().unwrap()), "{at}: required {k}");
        }
        let props = s.get("properties").and_then(Value::as_object);
        for (k, x) in o {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => schema_valid(x, ps, root, &format!("{at}.{k}")),
                None => assert_ne!(
                    s.get("additionalProperties"),
                    Some(&json!(false)),
                    "{at}: key {k} is not in the schema"
                ),
            }
        }
    }
    if let (Some(a), Some(items)) = (v.as_array(), s.get("items")) {
        for (i, x) in a.iter().enumerate() {
            schema_valid(x, items, root, &format!("{at}[{i}]"));
        }
    }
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
    // every link is a record's own declaration of one step: Partial until a reviewer confirms the clauses. The two
    // Passes are EX-D0-02, whose card half every clause covers after nv-stx's non-author review (19 Nov 2026), and
    // EX-D0-07, whose last owed clause is relinked to the DCR-01c r2 05/07 records (DCR-16, XO, 21 Nov 2026)
    assert_eq!(rep["counts"]["Pass"], 2);
    assert_eq!(row(&rep, "EX-D0-07")["result"], "Pass");
    assert_eq!(row(&rep, "EX-D0-02")["result"], "Pass");
    assert_eq!(row(&rep, "EX-D0-02")["halves"][0]["result"], "Partial");
    assert_eq!(row(&rep, "EX-D0-02")["halves"][1]["result"], "Pass");
    // s120-owed-r1 booking 1's fit (s120-fit-x86-2-20261122, #3903, a ProductFailure from a kit defect) is superseded
    // by the re-measure of row s120-owed-r1-bigobj (s120-fit-x86-2-20261122b, booking #259, Pass, XO re-grade of
    // 23 Nov 2026): the generic half reads Partial, its per-unit clause still owed, and the failure stays shown
    assert_eq!(row(&rep, "EX-D0-12")["result"], "Partial");
    assert_eq!(row(&rep, "EX-D0-12")["halves"][0]["result"], "Partial");
    assert_eq!(
        row(&rep, "EX-D0-12")["superseded"][0]["path"],
        "evidence/runs/s120-fit-x86-2-20261122/run-record.json"
    );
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

/// XO DoD-2 ruling (22 November 2026): a card half that waits on a deferred card re-run reads DEFERRED_DCR, counted
/// apart from the evidence results and never as a Pass; the row result and the verdict do not move.
#[test]
fn a_card_half_owed_by_a_dcr_reads_deferred_and_never_counts_as_a_pass() {
    let d = scratch("deferred-dcr");
    let g = record(&d, "b1-generic", generic("Pass"));
    let nd = record(&d, "fsp01-nodata", card("NoData"));
    // every synthetic card half names DCR-01: 14 empty card halves and EX-D0-03's NoData-only one are all deferred
    let m = map(&d, &[&g], &[&nd], json!([]));
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let r = row(&rep, "EX-D0-03");
    assert_eq!(r["halves"][1]["result"], "Absent"); // the evidence result is kept
    assert_eq!(r["halves"][1]["status"], "DEFERRED_DCR");
    assert_eq!(r["result"], "Pass"); // ruling A: the generic Pass still closes the row
    assert_eq!(
        rep["half_counts"]["card"],
        json!({"Pass": 0, "Partial": 0, "Fail": 0, "Absent": 0, "DEFERRED_DCR": 15})
    );
    assert_eq!(
        rep["half_counts"]["generic"],
        json!({"Pass": 1, "Partial": 0, "Fail": 0, "Absent": 14})
    );
    assert_eq!(rep["counts"]["Pass"], 1);
    assert_eq!(rep["verdict"], "OPEN");

    // a card Pass stays a Pass, a card failure stays a Fail: neither is deferred
    let cp = record(&d, "fsp01-pass", card("Pass"));
    let m = map(&d, &[], &[&cp], json!([]));
    let rep = check(&[&d, &m]).1;
    assert_eq!(row(&rep, "EX-D0-03")["halves"][1]["status"], "Pass");
    assert_eq!(rep["half_counts"]["card"]["Pass"], 1);
    assert_eq!(rep["half_counts"]["card"]["DEFERRED_DCR"], 14);
    let cf = record(&d, "fsp01-fail", card("ProductFailure"));
    let m = map(&d, &[], &[&cf], json!([]));
    let rep = check(&[&d, &m]).1;
    assert_eq!(row(&rep, "EX-D0-03")["halves"][1]["status"], "Fail");
    assert_eq!(rep["half_counts"]["card"]["Fail"], 1);

    // a card half that names no deferred re-run keeps its plain result
    let m = map(&d, &[], &[], json!([]));
    let mut v: Value = serde_json::from_slice(&std::fs::read(&m).unwrap()).unwrap();
    v["rows"][2]["halves"][1]["dcr"] = json!([]);
    std::fs::write(&m, serde_json::to_vec(&v).unwrap()).unwrap();
    let rep = check(&[&d, &m]).1;
    assert_eq!(row(&rep, "EX-D0-03")["halves"][1]["status"], "Absent");
    assert_eq!(rep["half_counts"]["card"]["Absent"], 1);
    assert_eq!(rep["half_counts"]["card"]["DEFERRED_DCR"], 14);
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
    // nv-stx's clause review of 22 Nov 2026 (XO DoD-2): the on-card .nvx clause is covered by the dcr-01-fsp01-20261113
    // record published from that run's existing outputs; the off-card one stays owed
    assert_eq!(covered.len(), 2);
    assert_eq!(
        covered[0]["clause"],
        "the signed core-only .nvx verifies under the trust policy on card"
    );
    assert_eq!(
        covered[1]["clause"],
        "one package-manager install on the existing OS"
    );
    assert!(h["why"].as_str().unwrap().starts_with("clauses owed: "));
}

#[test]
fn the_committed_ex_d0_15_generic_half_counts_the_s0g_r2_probe_and_stays_partial() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-15")["halves"][0];
    assert_eq!(h["result"], "Partial");
    let counted = h["counted"].as_array().unwrap();
    assert_eq!(counted.len(), 1);
    assert_eq!(
        counted[0]["path"],
        "evidence/runs/dev0-wp-d0-03-probe-generic-x86_64-2/run-record.json"
    );
    // the clause review of 22 Nov 2026 is done; the owed clauses are named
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
    // the clause review of 22 Nov 2026 is done; the owed clauses are named
    assert!(h["why"].as_str().unwrap().starts_with("clauses owed: "));
}

#[test]
fn the_committed_ex_d0_10_generic_half_fails_on_b5_09_and_lists_the_s1_19_session_3_no_data() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let r = row(&rep, "EX-D0-10");
    let h = &r["halves"][0];
    let paths = |k: &str| -> Vec<String> {
        h[k].as_array()
            .unwrap()
            .iter()
            .map(|c| c["path"].as_str().unwrap().to_owned())
            .collect()
    };
    let rec = |c: &str| format!("evidence/runs/d0b-b5-{c}-generic-x86_64-1/run-record.json");
    // S1.19 session s119-x86-20261122-3 (amendment s119-mb1b-r1): B5-09 is a ProductFailure (the PRODUCT probe's
    // detail_code AUZ_DEPENDENCY_UNAVAILABLE where SEAM-14 §6 wants MD_QUORUM_UNAVAILABLE), and a ProductFailure makes
    // its half Fail, so the row reads Fail; nothing is superseded
    assert_eq!(h["result"], "Fail");
    assert_eq!(r["result"], "Fail");
    assert_eq!(paths("failed"), [rec("09")]);
    // its 8 NoData records are listed apart and never counted
    let no_data: Vec<String> = ["03", "06", "11b", "12", "15", "16", "19", "24"]
        .iter()
        .map(|c| rec(c))
        .collect();
    assert_eq!(paths("no_data"), no_data);
    // the session's 14 publishable Passes plus session 5's B5-10, B5-18 and B5-23 (session 3's copies of those three
    // share their run_id and are not published: a published run is never rewritten)
    let counted: Vec<String> = [
        "01", "02", "04", "05", "07", "08", "10", "11", "11a", "13", "14", "17", "18", "20", "21",
        "22", "23",
    ]
    .iter()
    .map(|c| rec(c))
    .collect();
    assert_eq!(paths("counted"), counted);
    // the clause review of 22 Nov 2026 cites none of the session-3 records: no clause is covered
    assert!(
        h["clauses"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["covered"] == false)
    );
}

#[test]
fn the_committed_ex_d0_03_card_half_counts_the_claim_and_login_and_stays_partial() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-03")["halves"][1];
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
            "evidence/runs/ex07-20261107-02-claim/run-record.json",
            "evidence/runs/ex07r2-20261107-01-upgrade/run-record.json",
            "evidence/runs/ex07r2-20261107-02-login/run-record.json",
            // linked by nv-stx's clause review of 22 Nov 2026: the node token refused at the console
            "evidence/runs/dev0-exd05r-08-negatives/run-record.json"
        ]
    );
    assert!(h["why"].as_str().unwrap().starts_with("clauses owed: "));
}

#[test]
fn the_committed_ex_d0_15_card_half_counts_dcr_14s_probe_and_stays_partial() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-D0-15")["halves"][1];
    assert_eq!(h["result"], "Partial");
    let counted = h["counted"].as_array().unwrap();
    assert_eq!(counted.len(), 1);
    assert_eq!(
        counted[0]["path"],
        "evidence/runs/dev0-wp-d0-03-probe-card-fsp01-3/run-record.json"
    );
    // the clause review of 22 Nov 2026 is done; the owed clauses are named
    assert!(h["why"].as_str().unwrap().starts_with("clauses owed: "));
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
    // DCR-01c r2 step 09 failed on the lab BFB image (a toolchain); s517run attempt 2 reran the no-compiler clause on
    // the reflashed toolchain-free image (XO ruling A, 21 Nov 2026) and supersedes it in the map. Never rounded up:
    // DCR-16 relinked the last owed clause to the DCR-01c r2 05/07 records, so the half and the row read Pass (the
    // generic half stays Absent), and attempt 1 stays listed as a NO DATA run.
    assert_eq!(h["result"], "Pass");
    assert_eq!(row(&rep, "EX-D0-07")["result"], "Pass");
    assert_eq!(h["failed"].as_array().unwrap().len(), 0);
    let sup = row(&rep, "EX-D0-07")["superseded"]
        .as_array()
        .unwrap()
        .clone();
    assert!(sup.iter().any(|s| {
        s["path"] == "evidence/runs/dev0-dcr01c2-09-nocompiler/run-record.json"
            && s["by"] == "evidence/runs/s517run-fsp01-20261121-a2/run-record.json"
    }));
    assert_eq!(h["no_data"].as_array().unwrap().len(), 1);
    assert_eq!(
        h["no_data"][0]["path"],
        "evidence/runs/s517run-fsp01-20261121-a1/run-record.json"
    );
    let owed: Vec<&str> = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["covered"] == false)
        .map(|c| c["clause"].as_str().unwrap())
        .collect();
    assert!(owed.is_empty(), "{owed:?}");
    // the digest, layout, target, ABI and quota clause rests on the development-mode and production_ineligible
    // negative-upload records (DCR-01c r2 steps 05 and 07)
    let neg = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["clause"] == "digest, layout, target, ABI and quota checks active in both modes"
        })
        .unwrap();
    assert_eq!(neg["covered"], true);
    assert_eq!(
        neg["by"],
        serde_json::json!([
            "evidence/runs/dev0-dcr01c2-05-neg-dev/run-record.json",
            "evidence/runs/dev0-dcr01c2-07-neg-prodinelig/run-record.json"
        ])
    );
    // the no-compiler clause rests on attempt 2 alone, never on the NO DATA attempt 1
    let nocomp = h["clauses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clause"] == "no compiler or build hook on the card")
        .unwrap();
    assert_eq!(nocomp["covered"], true);
    assert_eq!(
        nocomp["by"],
        json!(["evidence/runs/s517run-fsp01-20261121-a2/run-record.json"])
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

#[test]
fn the_manifest_of_the_committed_map_is_schema_valid_and_lists_every_linked_run() {
    let d = std::env::temp_dir().join(format!("dev0-exit-manifest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let out = d.join("dev0-exit.json");
    let (rc, stdout, err) = check_manifest(&out);
    assert_eq!(rc, 0, "stderr: {err}");
    // the default output is the same report with or without --manifest
    let (_, rep, _) = check(&[]);
    assert_eq!(serde_json::from_slice::<Value>(&stdout).unwrap(), rep);
    // the committed map reads OPEN: the manifest is written and says so on stderr
    assert_eq!(rep["verdict"], "OPEN");
    assert!(
        err.contains("verdict OPEN: this manifest does not describe a DEV-0 exit"),
        "{err}"
    );
    let man: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let schema: Value = serde_json::from_slice(
        &std::fs::read(repo().join("schemas/evidence/verification-manifest.v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    schema_valid(&man, &schema, &schema, "manifest");
    // the oracle is not vacuous: an outcome outside the schema's enum, an extra key or a bad seam id is refused
    for (ptr, bad) in [
        ("/consumer_runs/0/outcome", json!("Bogus")),
        ("/harness_health/extra", json!("Healthy")),
        ("/seams_touched", json!(["SEAM-1"])),
    ] {
        let mut m = man.clone();
        let (parent, key) = ptr.rsplit_once('/').unwrap();
        m.pointer_mut(parent).unwrap()[key] = bad;
        let r = std::panic::catch_unwind(|| schema_valid(&m, &schema, &schema, "manifest"));
        assert!(r.is_err(), "{ptr} was not refused");
    }
    assert_eq!(man["change_id"], "dev0-exit");
    // every (row, half, record) link of the map, read here from the map and the records themselves
    let map: Value = serde_json::from_slice(
        &std::fs::read(repo().join("tests/benchmarks/dev0/exit/exit-map.v1.json")).unwrap(),
    )
    .unwrap();
    let mut want = Vec::new();
    for r in map["rows"].as_array().unwrap() {
        let sup: Vec<&Value> = r["superseded"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| &s["path"])
            .collect();
        for h in r["halves"].as_array().unwrap() {
            for p in h["records"].as_array().unwrap() {
                let rec: Value = serde_json::from_slice(
                    &std::fs::read(repo().join(p.as_str().unwrap())).unwrap(),
                )
                .unwrap();
                let mut test = format!(
                    "{} {}",
                    r["id"].as_str().unwrap(),
                    h["name"].as_str().unwrap()
                );
                if sup.contains(&p) {
                    test.push_str(" (superseded)");
                }
                want.push(
                    json!({"test": test, "run_id": rec["run_id"], "outcome": rec["outcome"]}),
                );
                assert!(
                    man["modified_files"].as_array().unwrap().contains(p),
                    "{p} not in modified_files"
                );
            }
        }
    }
    assert!(!want.is_empty());
    assert_eq!(man["consumer_runs"], Value::Array(want));
    assert_eq!(
        man["modified_files"][0],
        "tests/benchmarks/dev0/exit/exit-map.v1.json"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A generic-host record with the EX-D0-15 probe's paired check: the positive and the negative `n` (expected guard
/// DEP_CONFIG_UNKNOWN_KEY), the negative observing `observed` and passing as given.
fn paired(outcome: &str, run_id: &str, observed: &str, passed: bool, method: &str) -> Value {
    let mut r = generic(outcome);
    r["run_id"] = json!(run_id);
    r["assertions"] = json!([
        {"id": "p", "polarity": "positive", "passed": true},
        {"id": "n", "polarity": "negative", "paired_positive": "p", "expected_guard": "DEP_CONFIG_UNKNOWN_KEY",
         "observed_guard": observed, "falsified_by": method, "passed": passed}
    ]);
    r
}

/// EX-D0-15 generic (lane nv-stx, 24 Nov 2026), item 5 of the checker's docstring. A falsification run's ProductFailure
/// is the harness detecting the seeded fault: shown, never judged, and `detected` in the manifest. Worked out by hand:
/// - not listed, the linked falsify record makes the generic half Fail (a ProductFailure always does);
/// - listed against the linked honest Pass, the half reads Pass on the honest run and the row lists the falsification;
/// - DENY (NO DATA, exit 3): a Pass listed as falsification, an unlinked `against`, a falsify record whose other
///   assertion also failed, a seeded negative that was refused rather than accepted, a counterpart whose negative
///   expects another guard, or no `why`.
#[test]
fn a_falsification_run_is_shown_not_judged_only_when_it_is_the_seeded_failure() {
    let d = scratch("falsification");
    let ok = record(
        &d,
        "exd015-pass",
        paired("Pass", "ok", "DEP_CONFIG_UNKNOWN_KEY", true, "KnownInvalid"),
    );
    let bad = record(
        &d,
        "exd015-falsify",
        paired("ProductFailure", "bad", "ACCEPTED", false, "BrokenDouble"),
    );
    let with = |links: &[&str], fals: Value| {
        let p = map(&d, links, &[], json!([]));
        let mut m: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        m["rows"][2]["falsification_runs"] = fals;
        std::fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
        p
    };
    let entry = |path: &str, against: &str, why: &str| json!([{"path": path, "assertion": "n", "against": against, "why": why}]);
    // not listed: the falsification fails the half
    let m = with(&[&ok, &bad], json!([]));
    assert_eq!(row(&check(&[&d, &m]).1, "EX-D0-03")["result"], "Fail");
    // ALLOW: listed, it is shown and not judged
    let m = with(&[&ok, &bad], entry(&bad, &ok, "seeded broken double"));
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let r = row(&rep, "EX-D0-03");
    assert_eq!(r["result"], "Pass");
    assert_eq!(r["falsification_runs"][0]["path"], bad.as_str());
    assert_eq!(r["falsification_runs"][0]["detected"], true);
    let counted: Vec<&str> = r["halves"][0]["counted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert_eq!(counted, [ok.as_str()]);
    // ... and in the manifest the seeded assertion reads detected, the honest one too, the run marked (the manifest
    // reads the seam catalogue from the root)
    std::fs::create_dir_all(d.join("schemas/workspace")).unwrap();
    std::fs::copy(
        repo().join("schemas/workspace/seam-catalogue.toml"),
        d.join("schemas/workspace/seam-catalogue.toml"),
    )
    .unwrap();
    let out = d.join("manifest.json");
    let o = Command::new("python3")
        .arg("-I")
        .arg(script())
        .arg("--root")
        .arg(&d)
        .arg("--map")
        .arg(&m)
        .arg("--manifest")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let man: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let f: Vec<(&str, bool)> = man["falsification"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["assertion"].as_str().unwrap(),
                x["detected"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(f, [("bad/n", true), ("ok/n", true)]);
    assert!(
        man["consumer_runs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["test"] == "EX-D0-03 generic (falsification)" && x["run_id"] == "bad")
    );
    // DENY
    let pass_as_fals = record(
        &d,
        "exd015-pass2",
        paired(
            "Pass",
            "ok2",
            "DEP_CONFIG_UNKNOWN_KEY",
            true,
            "BrokenDouble",
        ),
    );
    let mut two_failed = paired("ProductFailure", "bad2", "ACCEPTED", false, "BrokenDouble");
    two_failed["assertions"][0]["passed"] = json!(false);
    let two_failed = record(&d, "exd015-falsify2", two_failed);
    let refused = record(
        &d,
        "exd015-falsify3",
        paired(
            "ProductFailure",
            "bad3",
            "DEP_CONFIG_INVALID",
            false,
            "BrokenDouble",
        ),
    );
    // (pilot HIGH) an honest run that REGRESSED (KnownInvalid, observed ACCEPTED) is never a falsification
    let regressed = record(
        &d,
        "exd015-regressed",
        paired("ProductFailure", "bad4", "ACCEPTED", false, "KnownInvalid"),
    );
    let omitted = record(
        &d,
        "exd015-omitted",
        paired(
            "ProductFailure",
            "bad5",
            "ACCEPTED",
            false,
            "DeliberateOmission",
        ),
    );
    let mut other_guard = paired("Pass", "ok3", "IO_FENCED", true, "KnownInvalid");
    other_guard["assertions"][1]["expected_guard"] = json!("IO_FENCED");
    let other_guard = record(&d, "exd015-pass3", other_guard);
    for (links, fals) in [
        (
            vec![ok.as_str(), pass_as_fals.as_str()],
            entry(&pass_as_fals, &ok, "x"),
        ),
        (vec![bad.as_str()], entry(&bad, &ok, "x")),
        (
            vec![ok.as_str(), two_failed.as_str()],
            entry(&two_failed, &ok, "x"),
        ),
        (
            vec![ok.as_str(), refused.as_str()],
            entry(&refused, &ok, "x"),
        ),
        (
            vec![other_guard.as_str(), bad.as_str()],
            entry(&bad, &other_guard, "x"),
        ),
        (vec![ok.as_str(), bad.as_str()], entry(&bad, &ok, "")),
        (
            vec![ok.as_str(), regressed.as_str()],
            entry(&regressed, &ok, "x"),
        ),
        (
            vec![ok.as_str(), omitted.as_str()],
            entry(&omitted, &ok, "x"),
        ),
    ] {
        let m = with(&links, fals.clone());
        assert_eq!(check(&[&d, &m]).0, 3, "{fals}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unwritable_manifest_path_exits_non_zero_and_writes_nothing() {
    let d = std::env::temp_dir().join(format!("dev0-exit-manifest-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    // a path under a regular file cannot be created, for root too
    std::fs::write(d.join("blocker"), b"x").unwrap();
    let out = d.join("blocker/dev0-exit.json");
    let (rc, stdout, err) = check_manifest(&out);
    assert_ne!(rc, 0, "stderr: {err}");
    assert_eq!(rc, 4, "stderr: {err}");
    assert!(stdout.is_empty(), "no report is printed");
    assert!(!out.exists());
    let left: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["blocker"], "nothing else is written");
    let _ = std::fs::remove_dir_all(&d);
}
