//! CT-TEL-09, unit precursor (SEAM-18 §3.9; INV-TEL-02, INV-TEL-03): `audit::reserve::tier_of` classifies a reserve's
//! free fraction exactly as the §3.9 tier table says. The real-card CT-TEL-09 (DEV-0 journal on fsp01) is NOT RUN here
//! and is never claimed from this file.
//!
//! Two oracles, neither of them `reserve.rs`'s constants:
//! - the four `Free` cells of §3.9's table, parsed from the seam document (the `ct_dep_82` precedent), from which each
//!   boundary is computed with integers: "exactly at" a threshold is the largest `free` with
//!   `free * 100 <= percent * budget`, one byte more is above it;
//! - hard-coded boundary values per threshold, written down by hand, that do not depend on the document.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::tier_of;

const SIX_MIB: u64 = 6 << 20;

fn seam18() -> String {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-18-telemetry-audit.md",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The `Free` cell of a tier row of §3.9's table: (`>` or `≤`, percent).
fn free_cell(section: &str, tier: &str) -> (char, u64) {
    let row = section
        .lines()
        .find(|l| l.starts_with(&format!("| `{tier}` |")))
        .unwrap_or_else(|| panic!("harness: no §3.9 row for `{tier}`"));
    let cell = row.split('|').nth(2).expect("a Free cell").trim();
    let op = cell.chars().next().expect("an operator");
    let pct: String = cell.chars().filter(char::is_ascii_digit).collect();
    assert!(cell.ends_with('%'), "harness: `{tier}` cell {cell:?}");
    (
        op,
        pct.parse()
            .unwrap_or_else(|_| panic!("harness: `{tier}` cell {cell:?}")),
    )
}

/// The three thresholds, from the document: (tier at or below the threshold, percent).
fn doc_thresholds() -> Vec<(ReserveTier, u64)> {
    let doc = seam18();
    let (_, rest) = doc
        .split_once("### 3.9 Audit reserve tiers")
        .expect("harness: §3.9 heading");
    let (section, _) = rest.split_once("### 3.10").expect("harness: §3.10 heading");
    let normal = free_cell(section, "normal");
    let warn = free_cell(section, "warn");
    let mutation = free_cell(section, "mutation-floor");
    let recovery = free_cell(section, "recovery-floor");
    assert_eq!(normal.0, '>', "`normal` is above the warn threshold");
    assert_eq!(normal.1, warn.1, "`normal` and `warn` share one threshold");
    for (name, (op, _)) in [
        ("warn", warn),
        ("mutation-floor", mutation),
        ("recovery-floor", recovery),
    ] {
        assert_eq!(op, '≤', "`{name}` is inclusive at its threshold");
    }
    assert!(
        warn.1 > mutation.1 && mutation.1 > recovery.1,
        "the floors descend"
    );
    vec![
        (ReserveTier::Warn, warn.1),
        (ReserveTier::MutationFloor, mutation.1),
        (ReserveTier::RecoveryFloor, recovery.1),
    ]
}

#[test]
fn ct_tel_09_reserve_tiers_follow_the_document_table() {
    let thresholds = doc_thresholds();
    assert_eq!(thresholds.len(), 3);
    for budget in [1u64, 100, 10_007, SIX_MIB] {
        for &(tier, pct) in &thresholds {
            // the largest free that is still at or below the threshold
            let free_at = u64::try_from(u128::from(pct) * u128::from(budget) / 100).unwrap();
            assert!(free_at < budget, "harness: budget {budget} pct {pct}");
            let at = tier_of(budget - free_at, budget);
            let above = tier_of(budget - free_at - 1, budget);
            // DENY: exactly at the threshold the tier is this one or worse
            assert!(
                at >= tier,
                "budget {budget}, free {free_at} (≤ {pct} %): {at:?} < {tier:?}"
            );
            // PRESERVE: one byte above it the tier is better
            let up = free_at + 1;
            assert!(
                above < tier,
                "budget {budget}, free {up} (> {pct} %): {above:?} >= {tier:?}"
            );
            if budget >= 100 {
                // the thresholds are whole bytes apart here: the tier is exactly this one
                assert_eq!(at, tier, "budget {budget}, free {free_at}");
            }
        }
    }
}

/// Document-independent boundary values: (used, budget, tier), written by hand from 25 / 10 / 2 %.
#[test]
fn ct_tel_09_reserve_tiers_hard_coded_boundaries() {
    let cases: &[(u64, u64, ReserveTier)] = &[
        // budget 100
        (74, 100, ReserveTier::Normal),
        (75, 100, ReserveTier::Warn),
        (89, 100, ReserveTier::Warn),
        (90, 100, ReserveTier::MutationFloor),
        (97, 100, ReserveTier::MutationFloor),
        (98, 100, ReserveTier::RecoveryFloor),
        // budget 1000
        (749, 1000, ReserveTier::Normal),
        (750, 1000, ReserveTier::Warn),
        (899, 1000, ReserveTier::Warn),
        (900, 1000, ReserveTier::MutationFloor),
        (979, 1000, ReserveTier::MutationFloor),
        (980, 1000, ReserveTier::RecoveryFloor),
        // the host journal's 6 MiB audit share (6,291,456 bytes)
        (4_718_591, SIX_MIB, ReserveTier::Normal),
        (4_718_592, SIX_MIB, ReserveTier::Warn),
        (5_662_310, SIX_MIB, ReserveTier::Warn),
        (5_662_311, SIX_MIB, ReserveTier::MutationFloor),
        (6_165_626, SIX_MIB, ReserveTier::MutationFloor),
        (6_165_627, SIX_MIB, ReserveTier::RecoveryFloor),
        // edges
        (0, 0, ReserveTier::RecoveryFloor),
        (5, 0, ReserveTier::RecoveryFloor),
        (101, 100, ReserveTier::RecoveryFloor),
        (0, 1, ReserveTier::Normal),
        (1, 1, ReserveTier::RecoveryFloor),
        (0, u64::MAX, ReserveTier::Normal),
        (u64::MAX, u64::MAX, ReserveTier::RecoveryFloor),
    ];
    for &(used, budget, want) in cases {
        assert_eq!(tier_of(used, budget), want, "used {used} of {budget}");
    }
}

#[test]
fn ct_tel_09_tier_of_never_returns_unspecified_and_never_improves_as_the_reserve_fills() {
    for budget in [0u64, 1, 3, 100, 1000, 10_007] {
        let mut last = ReserveTier::Normal;
        for used in 0..=budget + 2 {
            let t = tier_of(used, budget);
            assert_ne!(t, ReserveTier::Unspecified, "used {used} of {budget}");
            assert!(t >= last, "used {used} of {budget}: {t:?} after {last:?}");
            last = t;
        }
    }
}
