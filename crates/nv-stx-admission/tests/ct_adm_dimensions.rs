//! SEAM-21 §3.4: the dimension registry in code (`dims::ROWS`) equals its machine-readable form
//! `schemas/records/adm/dimensions.v1.toml`, row by row, and the file's codes agree with the §3.4 table of the seam
//! document (an independent source: the document, not the file the code was written from).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nv_stx_admission::LimitValue;
use nv_stx_admission::dims::{DimensionCode, ROWS};

const FILE: &str = include_str!("../../../schemas/records/adm/dimensions.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-21-admission-quotas.md");

#[test]
fn the_code_rows_equal_the_schema_file() {
    let v: toml::Value = toml::from_str(FILE).unwrap();
    let rows = v["dimension"].as_array().unwrap();
    assert_eq!(rows.len(), ROWS.len(), "row count");
    for (f, r) in rows.iter().zip(ROWS) {
        let code = u16::try_from(f["code"].as_integer().unwrap()).unwrap();
        assert_eq!(DimensionCode(code), r.code);
        assert_eq!(f["name"].as_str().unwrap(), r.name, "{code:#06x}");
        assert_eq!(f["unit"].as_str().unwrap(), r.unit, "{code:#06x}");
        assert_eq!(f["kind"].as_str().unwrap(), r.kind.as_str(), "{code:#06x}");
        let scopes: Vec<&str> = f["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert_eq!(scopes, r.scopes.letters(), "{code:#06x}");
        let default = match r.default_terms().ceiling {
            LimitValue::Disabled => "disabled",
            LimitValue::UnlimitedWithinParent => "unlimited_within_parent",
            LimitValue::Max(_) => "max",
        };
        assert_eq!(f["default"].as_str().unwrap(), default, "{code:#06x}");
    }
}

/// Every §3.4 table row of the seam document (`| \`0x0004\` | \`logical_total_bytes\` | ...`) is a code row with that
/// name, and the code has no row the document lacks.
#[test]
fn the_rows_are_the_seam_documents_table() {
    let start = SEAM.find("### 3.4 Dimension registry").unwrap();
    let end = SEAM[start..].find("### 3.5").unwrap() + start;
    let mut doc = Vec::new();
    for line in SEAM[start..end].lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() > 3 && cells[1].starts_with("`0x") {
            let code = u16::from_str_radix(cells[1].trim_matches('`').trim_start_matches("0x"), 16)
                .unwrap();
            doc.push((code, cells[2].trim_matches('`').to_owned()));
        }
    }
    let ours: Vec<(u16, String)> = ROWS.iter().map(|r| (r.code.0, r.name.to_owned())).collect();
    assert_eq!(ours, doc);
}
