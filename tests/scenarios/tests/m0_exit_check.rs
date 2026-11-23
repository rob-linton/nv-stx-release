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
    // S0.8: the card prototype half (task 8's round trip, task 7's row 36r2 install, discovery and platform snapshots)
    // and the production roots both count; the row stays Partial while its ABI/loading-policy freeze is owed (F78)
    let ex15 = row(&rep, "EX-M0-15");
    assert_eq!(ex15["halves"][0]["result"], "Pass");
    assert_eq!(ex15["halves"][0]["counted"].as_array().unwrap().len(), 8);
    assert_eq!(ex15["halves"][1]["result"], "Pass");
    assert_eq!(ex15["halves"][2]["name"], "abi-loading-policy");
    assert_eq!(ex15["result"], "Partial");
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

/// #2102 review M2 (XO, 13 November 2026): a half whose linked records all count must still not Pass while it names an
/// owed part. DENY: counted Pass records plus a non-empty `missing` give Partial. ALLOW: the same records with nothing
/// owed give Pass.
#[test]
fn a_half_that_names_an_owed_part_is_partial_even_when_every_record_counts() {
    let d = scratch("owed");
    let r = record(&d, "baseline", card("Pass", &[]));
    let half = |missing: &str| {
        json!([{"name": "bf3", "column": "development", "required_level": "real-card", "forbidden": [],
                "records": [r.clone()], "documents": [], "missing": missing, "not_selected": ""}])
    };
    let m = map(&d, half("the inventory and coexistence parts"), "pass");
    let (rc, rep, err) = check(&[&d, &m]);
    assert_eq!(rc, 0, "stderr: {err}");
    let h = &row(&rep, "EX-M0-08")["halves"][0];
    assert_eq!(h["counted"].as_array().unwrap().len(), 1);
    assert_eq!(h["result"], "Partial");
    assert_eq!(rep["verdict"], "HOLD");
    let m = map(&d, half(""), "pass");
    let (_, rep, _) = check(&[&d, &m]);
    assert_eq!(row(&rep, "EX-M0-08")["halves"][0]["result"], "Pass");
}

/// The committed map: no half that names an owed part computes Pass (#2102 review M2), and EX-M0-21's BF3 half, whose
/// baseline records count, stays Partial while its inventory and coexistence parts are owed.
#[test]
fn no_committed_half_with_an_owed_part_computes_pass() {
    let (rc, rep, err) = check(&[]);
    assert_eq!(rc, 0, "stderr: {err}");
    let raw: Value = serde_json::from_slice(
        &std::fs::read(repo().join("tests/benchmarks/m0/exit/exit-map.v1.json")).unwrap(),
    )
    .unwrap();
    for r in raw["rows"].as_array().unwrap() {
        let id = r["id"].as_str().unwrap();
        for (i, h) in r["halves"].as_array().unwrap().iter().enumerate() {
            if !h["missing"].as_str().unwrap_or("").is_empty() {
                let got = &row(&rep, id)["halves"][i];
                assert_eq!(got["name"], h["name"]);
                assert_ne!(
                    got["result"], "Pass",
                    "{id} {} names an owed part",
                    h["name"]
                );
            }
        }
    }
    let bf3 = &row(&rep, "EX-M0-21")["halves"][0];
    assert_eq!(bf3["name"], "bf3");
    assert_eq!(bf3["counted"].as_array().unwrap().len(), 2);
    assert_eq!(bf3["result"], "Partial");
    // #3968 review (nv-stx, 23 November 2026): EX-M0-04's single-card half (CT-MD-39 + CT-ID-24) and EX-M0-13's
    // rehearsal half count their records but stay Partial on a named owed part; an emptied `missing` would read Pass.
    for (id, name, counted, owed) in [
        ("EX-M0-04", "single-card", 2, "exact-range registration"),
        (
            "EX-M0-13",
            "single-card-rehearsal",
            1,
            "restore from the backup bundle",
        ),
    ] {
        let h = &row(&rep, id)["halves"][0];
        assert_eq!(h["name"], name);
        assert_eq!(h["counted"].as_array().unwrap().len(), counted, "{id}");
        assert_eq!(h["result"], "Partial", "{id}");
        assert!(h["why"].as_str().unwrap().contains(owed), "{id}");
    }
}
