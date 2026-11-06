//! SEAM-25 §3.6/§3.27 meter identity: the base meter catalogue v1 in Rust ([`CATALOGUE_V1`]) equals the schema file
//! `meters.v1.toml` and the seam document's §3.6 table, each parsed independently of the Rust table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::meter::{
    CATALOGUE_V1, CatalogueRow, GIB, MONTH_MS, RESERVED_ORDINALS, by_id, by_ordinal, is_meter_id,
};
use nv_stx_billing::{BaseUnit, MeterId, MeterOrdinal};

const SCHEMA: &str = include_str!("../../../schemas/records/bil/meters.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");

/// A row as plain strings, the form both oracles reduce to.
#[derive(Debug, PartialEq, Eq)]
struct Flat {
    ordinal: u16,
    id: String,
    base_unit: String,
    aggregation: String,
    sources: Vec<String>,
    charge_to: String,
    base_units_per_pricing_unit: u128,
    correction: String,
}

fn flat(r: &CatalogueRow) -> Flat {
    Flat {
        ordinal: r.ordinal.0,
        id: r.id.as_str().to_owned(),
        base_unit: format!("{:?}", r.base_unit),
        aggregation: format!("{:?}", r.aggregation),
        sources: r.sources.iter().map(|s| format!("{s:?}")).collect(),
        charge_to: format!("{:?}", r.charge_to),
        base_units_per_pricing_unit: r.pricing_basis.base_units_per_pricing_unit,
        correction: format!("{:?}", r.correction),
    }
}

#[test]
fn the_catalogue_equals_the_schema_file() {
    let v: toml::Table = SCHEMA.parse().unwrap();
    let rows = v["meter"].as_array().unwrap();
    let s = |t: &toml::Table, k: &str| t[k].as_str().unwrap().to_owned();
    let from_file: Vec<(Flat, String, i64)> = rows
        .iter()
        .map(|r| {
            let t = r.as_table().unwrap();
            let f = Flat {
                ordinal: u16::try_from(t["ordinal"].as_integer().unwrap()).unwrap(),
                id: s(t, "id"),
                base_unit: s(t, "base_unit"),
                aggregation: s(t, "aggregation"),
                sources: t["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_owned())
                    .collect(),
                charge_to: s(t, "charge_to"),
                base_units_per_pricing_unit: s(t, "base_units_per_pricing_unit").parse().unwrap(),
                correction: s(t, "correction"),
            };
            (f, s(t, "pricing_unit"), t["version"].as_integer().unwrap())
        })
        .collect();
    assert_eq!(from_file.len(), CATALOGUE_V1.len());
    for ((f, unit, version), r) in from_file.iter().zip(CATALOGUE_V1) {
        assert_eq!(*f, flat(r));
        assert_eq!(unit, r.pricing_basis.unit_name, "{}", f.id);
        assert_eq!(i64::from(r.version), *version, "{}", f.id);
    }
}

/// The value of a §3.6 pricing-unit cell, read from the seam's own words: the text after the last `=` (factors
/// joined by `×`), else `1,000 <unit>`, else the unit named in an earlier row of the table.
fn pricing_value(cell: &str, named: &mut Vec<(String, u128)>) -> u128 {
    let num = |t: &str| -> u128 {
        t.split('×')
            .map(|f| f.trim().replace(',', "").parse::<u128>().unwrap())
            .product()
    };
    let unit = cell.split(['=', '(']).next().unwrap().trim().to_owned();
    if let Some((_, rhs)) = cell.rsplit_once('=') {
        let v = num(rhs);
        named.push((unit, v));
        return v;
    }
    if let Some(rest) = cell.strip_prefix("1,000 ") {
        assert!(!rest.is_empty());
        return 1000;
    }
    named
        .iter()
        .find(|(u, _)| *u == unit)
        .map(|(_, v)| *v)
        .unwrap_or_else(|| panic!("pricing unit {cell:?} not defined earlier in the table"))
}

#[test]
fn the_catalogue_equals_the_seam_table() {
    let mut named = Vec::new();
    let mut last_correction = String::new();
    let mut from_seam = Vec::new();
    let tick = |c: &str| c.trim().trim_matches('`').to_owned();
    for line in SEAM.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // the §3.6 catalogue rows: | `0xNNNN` | `meter.id` | ... (8 columns); the reserved range row has a dash
        if cells.len() != 10 || !cells[1].starts_with("`0x00") || cells[1].contains('-') {
            continue;
        }
        let correction = match cells[8] {
            "as above" => last_correction.clone(),
            c => c.to_owned(),
        };
        last_correction.clone_from(&correction);
        from_seam.push(Flat {
            ordinal: u16::from_str_radix(tick(cells[1]).trim_start_matches("0x"), 16).unwrap(),
            id: tick(cells[2]),
            base_unit: cells[3].to_owned(),
            aggregation: cells[4].to_owned(),
            sources: cells[5]
                .split(',')
                .map(|s| s.split('(').next().unwrap().trim().to_owned())
                .collect(),
            charge_to: cells[6].to_owned(),
            base_units_per_pricing_unit: pricing_value(cells[7], &mut named),
            correction,
        });
    }
    let ours: Vec<Flat> = CATALOGUE_V1.iter().map(flat).collect();
    assert_eq!(from_seam, ours);
    // §3.27: GiB = 2^30, month = 730 h
    assert_eq!(GIB, 1_073_741_824);
    assert_eq!(MONTH_MS, 2_628_000_000);
}

#[test]
fn ids_ordinals_and_lookups() {
    let mut prev = 0u16;
    for r in CATALOGUE_V1 {
        assert!(is_meter_id(r.id.as_str()), "{}", r.id.as_str());
        assert!(r.ordinal.0 > prev, "ordinals ascend and are unique");
        assert!(!RESERVED_ORDINALS.contains(&r.ordinal.0));
        assert!(!r.sources.is_empty() && r.sources.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(by_ordinal(r.ordinal), Some(r));
        assert_eq!(by_id(r.id.as_str()), Some(r));
        prev = r.ordinal.0;
    }
    for o in [0, 0x0004, 0x0040, 0x00FF, u16::MAX] {
        assert_eq!(by_ordinal(MeterOrdinal(o)), None);
    }
    assert_eq!(by_id("storage.physical"), None);

    for ok in ["a.b", "storage.logical_retained", "a1.b_2.c.d", "x.y9"] {
        assert_eq!(MeterId::parse(ok).unwrap().as_str(), ok);
    }
    let long = format!("a.{}", "b".repeat(63));
    for bad in [
        "",
        "storage",
        "a.b.c.d.e",
        "A.b",
        "a.B",
        "1a.b",
        "a._b",
        "a..b",
        ".a.b",
        "a.b.",
        "a-b.c",
        "a.b c",
        long.as_str(),
    ] {
        assert!(MeterId::parse(bad).is_none(), "{bad:?}");
    }
    assert_eq!(
        (BaseUnit::from_code(0), BaseUnit::from_code(7)),
        (None, None)
    );
    assert_eq!(BaseUnit::from_code(2), Some(BaseUnit::ByteMillisecond));
}
