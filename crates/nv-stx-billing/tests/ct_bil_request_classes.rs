//! SEAM-25 §3.7 request classes v1: [`REQUEST_CLASSES_V1`] equals `request-classes.v1.toml` and the seam document's
//! §3.7 table (plus the three bucket-policy codes the table does not list yet), each parsed independently. The
//! "every S3 operation has exactly one class" half of CT-BIL-05 runs in nv-stx-lb, which sees SEAM-07's enum.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_billing::meter::by_ordinal;
use nv_stx_billing::request_class::{OTHER, REQUEST_CLASSES_V1, class_of};

const SCHEMA: &str = include_str!("../../../schemas/records/bil/request-classes.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");

/// The Rust table as code → meter ID.
fn ours() -> BTreeMap<u16, String> {
    REQUEST_CLASSES_V1
        .iter()
        .map(|&(c, m)| (c, by_ordinal(m).unwrap().id.as_str().to_owned()))
        .collect()
}

#[test]
fn the_classes_equal_the_schema_file() {
    let v: toml::Table = SCHEMA.parse().unwrap();
    let file: BTreeMap<u16, String> = v["classes"]
        .as_table()
        .unwrap()
        .iter()
        .map(|(k, m)| (k.parse().unwrap(), m.as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(file, ours());
}

#[test]
fn the_classes_equal_the_seam_table_plus_the_bucket_policy_codes() {
    let mut seam = BTreeMap::new();
    for line in SEAM.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // §3.7: | `requests.<class>` | Op (code), Op (code; note), ... |
        if cells.len() != 4 || !cells[1].starts_with("`requests.") || !cells[2].contains('(') {
            continue;
        }
        let meter = cells[1].trim_matches('`');
        for op in cells[2].split("), ") {
            let code = op.split('(').nth(1).unwrap();
            let code: u16 = code
                .split([')', ';'])
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert!(
                seam.insert(code, meter.to_owned()).is_none(),
                "code {code} listed twice"
            );
        }
    }
    // §3.7 classified SEAM-07 §3.9's 37 operations at its writing; the daily docs PR adds the bucket-policy codes 8,
    // 9 and 13 (40 rows). Either form pins those three to `requests.other`.
    match seam.len() {
        37 => {
            for code in [8, 9, 13] {
                assert!(!seam.contains_key(&code));
                seam.insert(code, "requests.other".to_owned());
            }
        }
        40 => {
            for code in [8, 9, 13] {
                assert_eq!(seam.get(&code).map(String::as_str), Some("requests.other"));
            }
        }
        n => panic!("SEAM-25 §3.7 lists {n} operations, neither 37 nor 40"),
    }
    assert_eq!(seam, ours());
}

#[test]
fn lookups() {
    assert!(REQUEST_CLASSES_V1.windows(2).all(|w| w[0].0 < w[1].0));
    for &(c, m) in REQUEST_CLASSES_V1 {
        assert_eq!(class_of(c), Some(m));
        assert!(by_ordinal(m).unwrap().id.as_str().starts_with("requests."));
    }
    for c in [0, 14, 19, 29, 37, 46, 55, 0x7FFF, u16::MAX] {
        assert_eq!(class_of(c), None, "{c}");
    }
    assert_eq!(class_of(8), Some(OTHER));
}
