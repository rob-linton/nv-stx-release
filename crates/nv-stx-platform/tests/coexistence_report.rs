//! SEAM-26 §3.10 coexistence report v1 (WP-M0-04 task 7): the fsp01 golden pair and the verdict rules.
//! `fsp01-baseline.report.json` was written by hand from the input's figures (the sums are the baseline's alone,
//! every other part unmeasured), not printed by `assess`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::baseline::{
    CoexistenceInput, CoexistenceReport, FitVerdict, NamedPart, Part, PlatformResourceVector,
    assess,
};
use std::path::PathBuf;

fn fixture(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/nvp/fixtures/coexistence-report/v1")
        .join(name);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} unreadable (NO DATA): {e}", p.display()))
}

#[test]
fn fsp01_baseline_report_is_the_golden_report() {
    let input: CoexistenceInput =
        serde_json::from_str(&fixture("fsp01-baseline.input.json")).unwrap();
    let want: CoexistenceReport =
        serde_json::from_str(&fixture("fsp01-baseline.report.json")).unwrap();
    let got = assess(input).unwrap();
    assert_eq!(got, want);
    // the JSON form round-trips (the shape of coexistence-report.v1.schema.json)
    let back: CoexistenceReport =
        serde_json::from_str(&serde_json::to_string(&got).unwrap()).unwrap();
    assert_eq!(back, got);
}

fn v(mem: u64, cpu: u64) -> PlatformResourceVector {
    PlatformResourceVector {
        memory_bytes: Some(mem),
        cpu_millicores: Some(cpu),
        hugepages_2m: Some(0),
        pinned_bytes: Some(0),
        nic_queues: Some(0),
        accelerator_slots: Some(0),
    }
}

fn part(f: PlatformResourceVector) -> Part {
    Part {
        footprint: f,
        source: "test".to_owned(),
    }
}

fn input(base: PlatformResourceVector, core: PlatformResourceVector) -> CoexistenceInput {
    CoexistenceInput {
        node: "card".to_owned(),
        baseline: part(base),
        core_incremental: part(core),
        adapters: vec![],
        activated_vendor_services: vec![],
        data_roles: part(v(0, 0)),
        capacity: v(1000, 8000),
    }
}

/// INV-NVP-08/09. Fits at the capacity exactly; the baseline is summed with the core, never netted against it (a
/// core that fits alone is Unfit beside the baseline); a measured part over capacity is Unfit even while another
/// part is unmeasured; an unmeasured part alone is Inconclusive, never Fits.
#[test]
fn the_verdict_sums_every_part_and_never_reads_unknown_as_zero() {
    assert_eq!(
        assess(input(v(600, 100), v(400, 100))).unwrap().verdict,
        FitVerdict::Fits
    );
    let r = assess(input(v(600, 100), v(401, 100))).unwrap();
    assert_eq!(
        r.verdict,
        FitVerdict::Unfit {
            reasons: vec!["memory_bytes: measured parts 1001 > capacity 1000".to_owned()]
        }
    );
    assert_eq!(r.aggregate.memory_bytes, Some(1001));
    let mut i = input(v(1200, 100), PlatformResourceVector::default());
    i.adapters.push(NamedPart {
        id: "nvi-06-dts".to_owned(),
        footprint: v(1, 1),
        source: "test".to_owned(),
    });
    let r = assess(i).unwrap();
    assert!(matches!(r.verdict, FitVerdict::Unfit { .. }), "{r:?}");
    assert_eq!(r.measured_sum.memory_bytes, Some(1201));
    assert_eq!(r.aggregate.memory_bytes, None);
    let r = assess(input(v(10, 10), PlatformResourceVector::default())).unwrap();
    assert!(
        matches!(r.verdict, FitVerdict::Inconclusive { .. }),
        "{r:?}"
    );
}

#[test]
fn invalid_inputs_are_errors_not_verdicts() {
    let mut i = input(v(1, 1), v(1, 1));
    i.node = " ".to_owned();
    assert!(assess(i).is_err());
    let mut i = input(v(1, 1), v(1, 1));
    let a = NamedPart {
        id: "nvi-06-dts".to_owned(),
        footprint: v(1, 1),
        source: "test".to_owned(),
    };
    i.adapters = vec![a.clone(), a];
    assert!(assess(i).is_err(), "a duplicate adapter");
    assert!(assess(input(v(u64::MAX, 1), v(1, 1))).is_err(), "overflow");
    let extra = fixture("fsp01-baseline.input.json").replacen("{\n", "{\n  \"extra\": 1,\n", 1);
    assert!(serde_json::from_str::<CoexistenceInput>(&extra).is_err());
}
