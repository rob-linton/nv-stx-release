//! SEAM-25 §6 error codes: the SEAM-20 registry's domain `0x19` (`schemas/errors/bil.v1.toml`, generated into
//! `nv-stx-errors`) equals the seam document's §6 table, parsed independently (name, ordinal = table position, kind,
//! retry), and every `BIL_*` code this crate's errors and CP-023's rating errors raise is registered.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::BilError;
use nv_stx_billing::evidence::EvidenceError;
use nv_stx_billing::producer::ReserveFull;
use nv_stx_errors::registry::{entries, lookup_name};

const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");

/// The §6 table as (name, kind, retry), in table order; a combined `A / B` row is two codes.
fn seam_table() -> Vec<(String, String, String)> {
    let block = SEAM.split("## 6 Failure semantics").nth(1).unwrap();
    let block = block.split("Failure behaviour:").next().unwrap();
    let mut out = Vec::new();
    for line in block.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() != 6 || !cells[1].starts_with("`BIL_") {
            continue;
        }
        let split = |c: &str| -> Vec<String> {
            c.split(" / ")
                .map(|s| {
                    s.trim_matches('`')
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };
        let (names, kinds, retries) = (split(cells[1]), split(cells[2]), split(cells[3]));
        assert_eq!(names.len(), kinds.len(), "{line}");
        for (k, name) in names.iter().enumerate() {
            let retry = retries.get(k).or(retries.first()).unwrap();
            out.push((name.clone(), kinds[k].clone(), retry.clone()));
        }
    }
    out
}

#[test]
fn the_registry_equals_the_seam_table() {
    let seam = seam_table();
    assert_eq!(seam.len(), 31, "SEAM-25 §6 lists {} codes", seam.len());
    let registered: Vec<_> = entries().filter(|e| e.code().domain() == 0x19).collect();
    assert_eq!(registered.len(), seam.len());
    for (pos, (name, kind, retry)) in seam.iter().enumerate() {
        let e = lookup_name(name).unwrap_or_else(|| panic!("{name} is not registered"));
        assert_eq!(
            usize::from(e.code().ordinal()),
            pos + 1,
            "{name}: ordinal = table position"
        );
        assert_eq!(e.kind().public_code(), kind, "{name}");
        assert_eq!(e.retry().name(), retry, "{name}");
    }
}

#[test]
fn every_code_raised_is_registered() {
    let bil = [
        BilError::CurrencyUnknown,
        BilError::CurrencyMismatch,
        BilError::ArithmeticOverflow,
        BilError::NumberForm,
        BilError::PrecisionExceeded,
    ]
    .map(BilError::code);
    let evidence = [
        EvidenceError::Unsupported("x"),
        EvidenceError::Rejected("x"),
    ]
    .map(EvidenceError::code);
    // the producer reserve (§3.22.1 row 2), raised only while metering is enabled
    let reserve = [ReserveFull::Namespace, ReserveFull::Process].map(ReserveFull::code);
    // CP-023 `RatingError::code` (rating/v1.rs), which this crate cannot link
    let rating = [
        "BIL_RATE_VERSION_INVALID",
        "BIL_INTERVAL_NOT_CLOSED",
        "BIL_UNRESOLVED_GAP",
    ];
    for code in bil.iter().chain(&evidence).chain(&reserve).chain(&rating) {
        let e = lookup_name(code).unwrap_or_else(|| panic!("{code} is not registered"));
        assert_eq!(e.code().domain(), 0x19, "{code}");
    }
}
