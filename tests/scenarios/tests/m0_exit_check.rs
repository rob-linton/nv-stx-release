//! WP-M0-24's exit-row checker (`tests/benchmarks/m0/exit/m0_exit_check.py`) judged on the committed F02 map and on
//! synthetic maps whose expected results are worked out by hand from M0-HARDWARE-SDK-FEASIBILITY.md §8.2 and the
//! checker's stated rules, never from the tool's own output. The falsification case is the one the WP names: a NoData
//! record and an fsp01 NVMe-oF record linked to EX-M0-08's BF4 half must never make that half Pass.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn script() -> PathBuf {
    repo().join("tests/benchmarks/m0/exit/m0_exit_check.py")
}

/// A fresh scratch root for one case (pid and name keep cases and lanes on a shared `/tmp` apart).
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("m0-exit-check-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("runs")).unwrap();
    std::fs::write(d.join("doc.md"), "a linked document\n").unwrap();
    d
}

fn record(root: &Path, name: &str, rec: Value) -> String {
    let rel = format!("runs/{name}.json");
    std::fs::write(root.join(&rel), serde_json::to_vec(&rec).unwrap()).unwrap();
    rel
}

/// A real-card record on the fsp01 development BF3.
fn card(outcome: &str, limitations: &[&str]) -> Value {
    on_card("fsp01-bf3", outcome, limitations)
}

fn on_card(name: &str, outcome: &str, limitations: &[&str]) -> Value {
    json!({"outcome": outcome, "level": "real-card", "topology": [{"card": name, "role": "combined"}],
           "dev_limitations": limitations})
}

fn doc_half() -> Value {
    json!({"name": "only", "column": "development", "required_level": "document", "forbidden": [], "records": [],
           "documents": ["doc.md"], "missing": "", "not_selected": ""})
}

/// 27 rows that each Pass on a document, with EX-M0-08 replaced by `row8_halves`, and every SG in state `sg`.
fn map(root: &Path, row8_halves: Value, sg: &str) -> PathBuf {
    let rows: Vec<Value> = (1..=27)
        .map(|i| {
            let halves = if i == 8 {
                row8_halves.clone()
            } else {
                json!([doc_half()])
            };
            json!({"id": format!("EX-M0-{i:02}"), "title": "t", "halves": halves})
        })
        .collect();
    let sgs: Vec<Value> = (1..=3)
        .map(|i| json!({"id": format!("SG-{i}"), "state": sg}))
        .collect();
    let m = json!({"format": "nv-stx.m0.exit-map.v1", "stop_go": sgs, "rows": rows});
    let p = root.join("map.json");
    std::fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
    p
}

fn bf4_half(records: Vec<String>, missing: &str) -> Value {
    json!({"name": "bf4", "column": "qualification", "required_level": "real-card",
           "forbidden": ["data-disk-nvme-of-host-exported"], "records": records, "documents": [],
           "missing": missing, "not_selected": ""})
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
fn the_committed_map_reads_and_says_hold_with_the_bf4_storage_half_not_passed() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(rep["verdict"], "HOLD");
    let counts = &rep["counts"];
    let total: u64 = ["Pass", "Partial", "Fail", "Absent", "NOT_SELECTED"]
        .iter()
        .map(|k| counts[k].as_u64().unwrap())
        .sum();
    assert_eq!(total, 27);
    assert_eq!(row(&rep, "EX-M0-25")["result"], "NOT_SELECTED");
    let bf4 = &row(&rep, "EX-M0-08")["halves"][1];
    assert_eq!(bf4["name"], "bf4");
    assert_ne!(bf4["result"], "Pass");
    assert_eq!(rep["stop_go"].as_array().unwrap().len(), 3);
}

#[test]
fn a_clean_card_pass_on_every_row_with_every_sg_passed_is_go() {
    let d = scratch("go");
    let r = record(&d, "clean", on_card("bf4-h3-1", "Pass", &[]));
    let m = map(&d, json!([bf4_half(vec![r], "")]), "pass");
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    assert_eq!(row(&rep, "EX-M0-08")["result"], "Pass");
    assert_eq!(rep["counts"]["Pass"], 27);
    assert_eq!(rep["verdict"], "GO");
}

#[test]
fn an_unlabelled_fsp01_pass_never_counts_for_a_qualification_half() {
    let d = scratch("r14");
    // No forbidden label at all, and nothing named missing: only the card's identity can refuse it (R-14, D24).
    let r = record(&d, "fsp01-clean", card("Pass", &["single-card"]));
    let m = map(&d, json!([bf4_half(vec![r.clone()], "")]), "pass");
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-M0-08")["halves"][0];
    assert_eq!(h["result"], "Absent");
    assert!(h["rejected"][0]["why"].as_str().unwrap().contains("R-14"));
    assert_eq!(rep["verdict"], "HOLD");
    // The same record still counts for a development half.
    let mut dev = bf4_half(vec![r], "");
    dev["column"] = json!("development");
    dev["forbidden"] = json!([]);
    let m = map(&d, json!([dev]), "pass");
    assert_eq!(row(&check(&[&d, &m]).1, "EX-M0-08")["result"], "Pass");
}

#[test]
fn nodata_and_an_nvme_of_record_never_pass_the_bf4_half() {
    let d = scratch("falsify");
    let nd = record(&d, "nodata", card("NoData", &[]));
    let hf = record(&d, "harness", card("HarnessFailure", &[]));
    let of = record(
        &d,
        "fsp01-nvmeof",
        card("Pass", &["single-card", "data-disk-nvme-of-host-exported"]),
    );
    // Without a named missing item the half has nothing that counts: Absent.
    let m = map(
        &d,
        json!([bf4_half(vec![nd.clone(), hf.clone(), of.clone()], "")]),
        "pass",
    );
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-M0-08")["halves"][0];
    assert_eq!(h["result"], "Absent");
    assert_eq!(h["counted"].as_array().unwrap().len(), 0);
    assert_eq!(h["no_data"].as_array().unwrap().len(), 2);
    assert_eq!(h["rejected"].as_array().unwrap().len(), 1);
    assert!(
        h["rejected"][0]["why"]
            .as_str()
            .unwrap()
            .contains("data-disk-nvme-of-host-exported")
    );
    assert_eq!(rep["verdict"], "HOLD");
    // With the hardware named as missing: Partial, still never Pass.
    let m = map(
        &d,
        json!([bf4_half(vec![nd, hf, of], "H3 with H1")]),
        "pass",
    );
    let (_, rep, _) = check(&[&d, &m]);
    assert_eq!(row(&rep, "EX-M0-08")["result"], "Partial");
    assert_eq!(rep["verdict"], "HOLD");
}

#[test]
fn generic_host_evidence_never_satisfies_a_card_half() {
    let d = scratch("generic");
    let r = record(
        &d,
        "ec2",
        json!({"outcome": "Pass", "level": "generic-host",
                                    "topology": [{"card": "x86-host", "role": "combined"}]}),
    );
    let m = map(&d, json!([bf4_half(vec![r], "")]), "pass");
    let (_, rep, _) = check(&[&d, &m]);
    let h = &row(&rep, "EX-M0-08")["halves"][0];
    assert_eq!(h["result"], "Absent");
    assert!(
        h["rejected"][0]["why"]
            .as_str()
            .unwrap()
            .contains("does not satisfy real-card")
    );
}

#[test]
fn a_product_failure_fails_the_row_and_revises() {
    let d = scratch("fail");
    let ok = record(&d, "ok", card("Pass", &[]));
    let bad = record(&d, "bad", card("ProductFailure", &[]));
    let m = map(&d, json!([bf4_half(vec![ok, bad], "")]), "pass");
    let (_, rep, _) = check(&[&d, &m]);
    assert_eq!(row(&rep, "EX-M0-08")["result"], "Fail");
    assert_eq!(rep["verdict"], "REVISE");
}

#[test]
fn a_failed_stop_go_revises_and_a_pending_one_holds() {
    let d = scratch("sg");
    let ok = record(&d, "ok", card("Pass", &[]));
    let m = map(&d, json!([bf4_half(vec![ok.clone()], "")]), "fail");
    assert_eq!(check(&[&d, &m]).1["verdict"], "REVISE");
    let m = map(&d, json!([bf4_half(vec![ok], "")]), "pending");
    assert_eq!(check(&[&d, &m]).1["verdict"], "HOLD");
}

#[test]
fn a_missing_link_is_no_data_never_absent() {
    let d = scratch("missing");
    let m = map(
        &d,
        json!([bf4_half(vec!["runs/not-there.json".into()], "")]),
        "pass",
    );
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 3);
    assert_eq!(rep, Value::Null);
    assert!(err.contains("NO DATA"), "stderr: {err}");
}

/// A SEAM-26 §3.13 matrix row instance with only the fields the checker reads (the codec's full check is
/// `nv-stx-platform`'s `ct_nvp_16_matrix_instances`).
fn matrix_row(root: &Path, slug: &str, id: char, class: &str, status: Value) -> String {
    std::fs::create_dir_all(root.join("rows")).unwrap();
    let rel = format!("rows/{slug}.json");
    let r = json!({"schema": "nv-stx.platform.matrix-row/1", "row_id": id.to_string().repeat(64), "slug": slug,
                   "class": class, "status": status});
    std::fs::write(root.join(&rel), serde_json::to_vec(&r).unwrap()).unwrap();
    rel
}

fn rows_half(column: &str, rows: Vec<String>) -> Value {
    json!({"name": "m", "column": column, "required_level": "document", "forbidden": [], "records": [],
           "documents": [], "matrix_rows": rows, "missing": "", "not_selected": ""})
}

/// The committed EX-M0-06 BF3 half reads both instances: row A (measured) counts, row B (superseded by A) does not.
#[test]
fn the_committed_bf3_half_reads_the_matrix_row_instances() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let rows = row(&rep, "EX-M0-06")["halves"][0]["matrix_rows"]
        .as_array()
        .unwrap()
        .clone();
    let got: Vec<(&str, &str, bool)> = rows
        .iter()
        .map(|r| {
            (
                r["slug"].as_str().unwrap(),
                r["state"].as_str().unwrap(),
                r["counted"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("dev-bf3-b3220-doca3.5", "measured", true),
            ("dev-bf3-b3220-doca3.0", "superseded", false)
        ]
    );
}

/// INV-NVP-10 on the checker: ALLOW a measured development row on a development half and a qualified production row
/// on a qualification half; DENY a draft row, a development row (even qualified) and a measured production row on a
/// qualification half.
#[test]
fn a_matrix_row_counts_only_in_a_counting_state_and_a_development_row_never_on_a_qualification_half()
 {
    let d = scratch("matrix-rows");
    let st = |s: &str| json!({"state": s});
    let dev_measured = matrix_row(&d, "dev-m", 'a', "development", st("measured"));
    let dev_qualified = matrix_row(&d, "dev-q", 'b', "development", st("qualified"));
    let dev_draft = matrix_row(&d, "dev-d", 'c', "development", st("draft"));
    let prod_qualified = matrix_row(&d, "prod-q", 'd', "production", st("qualified"));
    let prod_measured = matrix_row(&d, "prod-m", 'e', "production", st("measured"));
    for (column, rows, want) in [
        ("development", vec![dev_measured.clone()], "Pass"),
        ("qualification", vec![prod_qualified.clone()], "Pass"),
        ("development", vec![dev_draft.clone()], "Absent"),
        (
            "qualification",
            vec![dev_qualified.clone(), dev_measured.clone()],
            "Absent",
        ),
        ("qualification", vec![prod_measured.clone()], "Absent"),
    ] {
        let m = map(&d, json!([rows_half(column, rows.clone())]), "pass");
        let (rc, rep, err) = check(&[&d, &m]);
        assert_eq!(rc, 0, "stderr: {err}");
        assert_eq!(row(&rep, "EX-M0-08")["result"], want, "{column} {rows:?}");
    }
    let m = map(
        &d,
        json!([rows_half("qualification", vec![dev_qualified])]),
        "pass",
    );
    let why = check(&[&d, &m]).1;
    assert!(
        row(&why, "EX-M0-08")["halves"][0]["matrix_rows"][0]["why"]
            .as_str()
            .unwrap()
            .contains("INV-NVP-10")
    );
}

/// A superseded row must name another row the half links, row IDs are unique, and a non-row link is NO DATA.
#[test]
fn a_dangling_supersede_a_repeated_row_id_or_a_non_row_link_is_no_data() {
    let d = scratch("matrix-nodata");
    let a = matrix_row(&d, "a", 'a', "development", json!({"state": "measured"}));
    let b_ok = matrix_row(
        &d,
        "b-ok",
        'b',
        "development",
        json!({"state": "superseded", "by": "a".repeat(64)}),
    );
    let b_dangling = matrix_row(
        &d,
        "b-dangling",
        'c',
        "development",
        json!({"state": "superseded", "by": "f".repeat(64)}),
    );
    let a_again = matrix_row(&d, "a-again", 'a', "development", json!({"state": "draft"}));
    let not_row = record(&d, "not-a-row", json!({"schema": "other", "row_id": "x"}));
    let m = map(
        &d,
        json!([rows_half("development", vec![a.clone(), b_ok])]),
        "pass",
    );
    assert_eq!(row(&check(&[&d, &m]).1, "EX-M0-08")["result"], "Pass");
    for rows in [
        vec![a.clone(), b_dangling],
        vec![a.clone(), a_again],
        vec![a, not_row],
    ] {
        let m = map(&d, json!([rows_half("development", rows.clone())]), "pass");
        let (rc, rep, err) = check(&[&d, &m]);
        assert_eq!(rc, 3, "{rows:?}");
        assert_eq!(rep, Value::Null);
        assert!(err.contains("NO DATA"), "stderr: {err}");
    }
}

/// A scratch seam set: `seams/SEAM-NN-sNN.md` with Version row `doc_v[i]`, and `cat.toml` listing them with
/// version `cat_v[i]`.
fn seam_set(root: &Path, doc_v: &[&str], cat_v: &[&str]) {
    std::fs::create_dir_all(root.join("seams")).unwrap();
    let mut cat = String::new();
    for (i, (d, c)) in doc_v.iter().zip(cat_v).enumerate() {
        let n = i + 1;
        let doc = format!("seams/SEAM-{n:02}-s{n:02}.md");
        std::fs::write(
            root.join(&doc),
            format!("# SEAM-{n:02}\n\n| Field | Value |\n|---|---|\n| Version | {d} (draft) |\n"),
        )
        .unwrap();
        cat.push_str(&format!(
            "[[seam]]\nid = \"SEAM-{n:02}\"\nversion = \"{c}\"\ndoc = \"{doc}\"\n\n"
        ));
    }
    std::fs::write(root.join("cat.toml"), cat).unwrap();
}

fn seam_half(count: u32) -> Value {
    json!({"name": "seams-at-1.0", "column": "development", "required_level": "document", "forbidden": [],
           "records": [], "documents": ["cat.toml"], "missing": "", "not_selected": "",
           "seam_versions": {"catalogue": "cat.toml", "expect": "1.0", "count": count}})
}

fn seam_result(root: &Path, count: u32) -> (String, String) {
    let m = map(root, json!([seam_half(count)]), "pending");
    let (rc, rep, err) = check(&[root, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-M0-08")["halves"][0];
    (
        h["result"].as_str().unwrap().to_owned(),
        h["why"].as_str().unwrap_or("").to_owned(),
    )
}

/// EX-M0-16 seams-at-1.0 (XO, 10 November 2026; #1866 review L1): the half reads every seam's two version sources.
/// ALLOW: three seams at 1.0 in both the documents and the catalogue Pass, and the report lists each pair.
#[test]
fn seams_all_at_1_0_in_documents_and_catalogue_pass() {
    let d = scratch("seams-allow");
    seam_set(&d, &["1.0", "1.0", "1.0"], &["1.0", "1.0", "1.0"]);
    assert_eq!(seam_result(&d, 3), ("Pass".to_owned(), String::new()));
    let m = map(&d, json!([seam_half(3)]), "pending");
    let (_, rep, _) = check(&[&d, &m]);
    let rows = &row(&rep, "EX-M0-08")["halves"][0]["seam_versions"];
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert_eq!(
        rows[1],
        json!({"id": "SEAM-02", "catalogue": "1.0", "document": "1.0"})
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: one seam at 1.1 is Partial, naming it, whichever source says so (a stamp that missed one side): the
/// document alone, the catalogue alone, or both. Also Partial: a seam document the catalogue omits, and a catalogue
/// that is short of `count`. A seam document that is missing is NO DATA, never a Pass.
#[test]
fn one_seam_off_1_0_or_unlisted_is_partial_and_a_missing_document_is_no_data() {
    for (tag, doc_v, cat_v, needle) in [
        (
            "doc",
            ["1.0", "1.1", "1.0"],
            ["1.0", "1.0", "1.0"],
            "SEAM-02: seams/SEAM-02-s02.md has Version row 1.1",
        ),
        (
            "cat",
            ["1.0", "1.0", "1.0"],
            ["1.0", "1.0", "1.1"],
            "SEAM-03: the catalogue's version is '1.1'",
        ),
        (
            "both",
            ["1.1", "1.0", "1.0"],
            ["1.1", "1.0", "1.0"],
            "SEAM-01",
        ),
    ] {
        let d = scratch(&format!("seams-deny-{tag}"));
        seam_set(&d, &doc_v, &cat_v);
        let (result, why) = seam_result(&d, 3);
        assert_eq!(result, "Partial", "{tag}");
        assert!(why.contains(needle), "{tag}: {why}");
        let _ = std::fs::remove_dir_all(d);
    }

    let d = scratch("seams-deny-unlisted");
    seam_set(&d, &["1.0", "1.0"], &["1.0", "1.0"]);
    std::fs::write(d.join("seams/SEAM-03-s03.md"), "| Version | 1.0 |\n").unwrap();
    let (result, why) = seam_result(&d, 2);
    assert_eq!(result, "Partial");
    assert!(
        why.contains("seams/SEAM-03-s03.md is a seam document the catalogue does not list"),
        "{why}"
    );
    let (result, why) = seam_result(&d, 3);
    assert_eq!(result, "Partial");
    assert!(why.contains("not SEAM-01..SEAM-03"), "{why}");
    let _ = std::fs::remove_dir_all(d);

    let d = scratch("seams-deny-gone");
    seam_set(&d, &["1.0", "1.0"], &["1.0", "1.0"]);
    std::fs::remove_file(d.join("seams/SEAM-02-s02.md")).unwrap();
    let m = map(&d, json!([seam_half(2)]), "pending");
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 3, "stderr: {err}");
    assert_eq!(rep, Value::Null);
    assert!(err.contains("NO DATA"), "stderr: {err}");
    let _ = std::fs::remove_dir_all(d);
}

/// The committed map's EX-M0-16 seams-at-1.0 half reads all 26 seams from the tree (it is no longer an existence
/// check), and its result agrees with what it read.
#[test]
fn the_committed_seams_half_reads_26_seams() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-M0-16")["halves"][0];
    assert_eq!(h["name"], "seams-at-1.0");
    let seams = h["seam_versions"].as_array().unwrap();
    assert_eq!(seams.len(), 26);
    let all_1_0 = seams
        .iter()
        .all(|s| s["catalogue"] == "1.0" && s["document"] == "1.0");
    assert_eq!(h["result"] == "Pass", all_1_0, "{h}");
}
