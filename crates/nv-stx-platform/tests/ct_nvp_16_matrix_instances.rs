//! SEAM-26 §3.13 (CT-NVP-16): the committed platform matrix row instances, `evidence/bom/matrix/*.json.raw`, through the
//! codec. They are the rows the WP-M0-24 exit checker reads for EX-M0-06 (`tests/benchmarks/m0/exit/exit-map.v1.json`
//! `matrix_rows`), so the checker counts only rows this codec accepts. Oracle for the row IDs: the independent encoder
//! `tools/fixture-ref/nvp_matrix_row.py --row-id <file>` (row B's value below was printed by it, 8 November 2026); row
//! A is also the #1419 golden fixture.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::matrix::{PlatformMatrixRow, QualificationClass, RowStatus};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let p = repo().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} unreadable (NO DATA): {e}", p.display()))
}

/// Every `matrix_rows` link in the exit map, in map order.
fn linked_rows() -> Vec<String> {
    let m: serde_json::Value =
        serde_json::from_str(&read("tests/benchmarks/m0/exit/exit-map.v1.json")).unwrap();
    let mut out = Vec::new();
    for row in m["rows"].as_array().unwrap() {
        for half in row["halves"].as_array().unwrap() {
            for l in half["matrix_rows"].as_array().into_iter().flatten() {
                out.push(l.as_str().unwrap().to_owned());
            }
        }
    }
    out
}

const ROW_A: &str = "71ec35f7320463a6f8d209bd15c341f06e986a6b99da717728bb48e90b02807f";
const ROW_B: &str = "ca42c10ec5cad694cd808ec71bca4a038a343e5815d0821728c68b4645d21e12";

#[test]
fn ct_nvp_16_every_committed_instance_is_linked_and_passes_the_codec() {
    let linked = linked_rows();
    // the map links exactly the committed instances, each once (no orphan row, no dangling link)
    let dir = repo().join("evidence/bom/matrix");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("harness: {} unreadable (NO DATA): {e}", dir.display()))
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != "README.md")
        .map(|n| format!("evidence/bom/matrix/{n}"))
        .collect();
    let linked_set: BTreeSet<String> = linked.iter().cloned().collect();
    assert_eq!(linked_set.len(), linked.len(), "a row is linked twice");
    assert_eq!(linked_set, on_disk);
    assert_eq!(
        on_disk.len(),
        2,
        "rows A and B (BF4 rows C/D have no instance)"
    );

    let rows: Vec<PlatformMatrixRow> = linked
        .iter()
        .map(|rel| {
            let r =
                PlatformMatrixRow::from_json(&read(rel)).unwrap_or_else(|e| panic!("{rel}: {e:?}"));
            // row_id recomputed over the dimensions, status and evidence rules (INV-NVP-10, INV-NVP-11)
            r.check().unwrap_or_else(|e| panic!("{rel}: {e:?}"));
            assert_eq!(rel, &format!("evidence/bom/matrix/{}.json.raw", r.slug));
            // no committed row is advertised as qualified, for either class
            assert!(!r.is_qualified_for(QualificationClass::Development));
            assert!(!r.is_qualified_for(QualificationClass::Production));
            r
        })
        .collect();
    let ids: Vec<&str> = rows.iter().map(|r| r.row_id.as_str()).collect();
    assert_eq!(ids, [ROW_A, ROW_B], "the independent encoder's row IDs");

    // row A is the golden fixture; row B is superseded by row A (rows are superseded, never edited: INV-NVP-11)
    let fixture = PlatformMatrixRow::from_json(&read(
        "schemas/records/nvp/fixtures/platform-matrix-row/v1/dev-bf3-b3220-doca3.5.json",
    ))
    .unwrap();
    assert_eq!(rows[0], fixture);
    assert_eq!(rows[0].status, RowStatus::Measured);
    assert_eq!(
        rows[1].status,
        RowStatus::Superseded {
            by: ROW_A.to_owned()
        }
    );
}
