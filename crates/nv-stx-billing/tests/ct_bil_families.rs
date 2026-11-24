//! SEAM-25 §3.24/§3.27 ledger identity: [`FAMILIES_V1`] equals `families.v1.toml` and the seam document's §3.24
//! table, each parsed independently, fills exactly the administrative range SEAM-03 reserves for SEAM-25
//! (`schemas/records/md/key-layout.v1.toml`) and collides with no SEAM-03 administrative family.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::family::{
    Component, FAMILIES_V1, FAMILY_TAGS, Family, FamilyScope, LEDGER_INTERVAL_MS, by_tag,
};

const SCHEMA: &str = include_str!("../../../schemas/records/bil/families.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");
const KEY_LAYOUT: &str = include_str!("../../../schemas/records/md/key-layout.v1.toml");

/// A family as plain strings: (tag, name, scope, ["name:type", ...]).
type Flat = (u8, String, String, Vec<String>);

fn flat(f: &Family) -> Flat {
    let ty = |c: Component| match c {
        Component::U8 => "u8",
        Component::U16 => "u16",
        Component::U32 => "u32",
        Component::U64 => "u64",
        Component::Id128 => "id128",
        Component::Esc => "esc",
    };
    let scope = match f.scope {
        FamilyScope::System => "system",
        FamilyScope::Tenant => "tenant",
    };
    (
        f.tag,
        f.name.to_owned(),
        scope.to_owned(),
        f.tuple
            .iter()
            .map(|(n, c)| format!("{n}:{}", ty(*c)))
            .collect(),
    )
}

fn ours() -> Vec<Flat> {
    FAMILIES_V1.iter().map(flat).collect()
}

#[test]
fn the_families_equal_the_schema_file() {
    let v: toml::Table = SCHEMA.parse().unwrap();
    assert_eq!(
        v["ledger_interval_ms"].as_integer().unwrap(),
        LEDGER_INTERVAL_MS
    );
    let file: Vec<Flat> = v["families"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let t = r.as_table().unwrap();
            (
                u8::try_from(t["tag"].as_integer().unwrap()).unwrap(),
                t["name"].as_str().unwrap().to_owned(),
                t["scope"].as_str().unwrap().to_owned(),
                t["tuple"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(file, ours());
}

/// The §3.24 table: tuple components are the backticked tokens of the cell; an untyped `*_id` is an id128, and the
/// parenthesised notes are not components.
#[test]
fn the_families_equal_the_seam_table() {
    let block = SEAM
        .split("### 3.24 Administrative-domain record families")
        .nth(1)
        .unwrap();
    let block = block.split("\n### ").next().unwrap();
    let mut seam = Vec::new();
    for line in block.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() != 7 || !cells[1].starts_with("`0x1") {
            continue;
        }
        let tag =
            u8::from_str_radix(cells[1].trim_matches('`').trim_start_matches("0x"), 16).unwrap();
        let tuple: Vec<String> = cells[4]
            .split('`')
            .skip(1)
            .step_by(2)
            .map(|tok| {
                if tok.contains(':') {
                    tok.to_owned()
                } else {
                    format!("{tok}:id128")
                }
            })
            .collect();
        seam.push((tag, cells[2].to_owned(), cells[3].to_owned(), tuple));
    }
    assert_eq!(seam.len(), 16, "§3.24 lists 0x10-0x1F");
    assert_eq!(seam, ours());
}

#[test]
fn the_families_fill_seam_03s_reservation_and_nothing_else() {
    let v: toml::Table = KEY_LAYOUT.parse().unwrap();
    let reserved: Vec<_> = v["reserved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_table().unwrap())
        .filter(|t| t["owner"].as_str() == Some("SEAM-25"))
        .collect();
    assert_eq!(reserved.len(), 1);
    let r = reserved[0];
    assert_eq!(r["domain"].as_str(), Some("administrative"));
    assert_eq!(
        (
            r["from"].as_integer().unwrap(),
            r["to"].as_integer().unwrap()
        ),
        (
            i64::from(*FAMILY_TAGS.start()),
            i64::from(*FAMILY_TAGS.end())
        )
    );
    // the metadata seam (SEAM-03) registers inside the range only SEAM-25's own families, by tag and name (S4.20
    // P1b-1, nv-stx5's yes of 18 Nov: 0x14, 0x15, 0x16 and 0x1A as rows of the key layout); none of its own
    let md_admin: Vec<(u8, String)> = v["family"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_table().unwrap())
        .filter(|t| t["domain"].as_str() == Some("administrative"))
        .map(|t| {
            (
                u8::try_from(t["tag"].as_integer().unwrap()).unwrap(),
                t["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(md_admin.iter().any(|(t, _)| !FAMILY_TAGS.contains(t)));
    let in_range: Vec<&(u8, String)> = md_admin
        .iter()
        .filter(|(t, _)| FAMILY_TAGS.contains(t))
        .collect();
    for (tag, name) in &in_range {
        assert_eq!(
            by_tag(*tag).map(|f| f.name),
            Some(name.as_str()),
            "SEAM-03 row {tag:#04x} {name} is not SEAM-25's family"
        );
    }
    assert_eq!(
        in_range.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
        // S4.20 P2-2 (nv-stx5's Q2 yes of 19 Nov): IntervalStatus 0x17 and LevelCarry 0x18; S4.20 P2-5 (nv-stx5's Q4
        // yes): UsageCorrection 0x1B; S4.20 P3 prerequisite (XO ruling of 23 Nov): Invoice 0x1C and BillingSystem 0x1F;
        // S4.20 P4a: BillingDocument 0x1E; S4.20 P4b1: InvoiceInputPage 0x1D
        vec![
            0x14, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
        ],
        "the SEAM-25 families SEAM-03 registers"
    );
    // every reserved tag assigned once, in order
    let tags: Vec<u8> = FAMILIES_V1.iter().map(|f| f.tag).collect();
    assert_eq!(tags, FAMILY_TAGS.collect::<Vec<_>>());
    for f in FAMILIES_V1 {
        assert_eq!(by_tag(f.tag), Some(f));
    }
    assert_eq!((by_tag(0x0F), by_tag(0x20)), (None, None));
}
