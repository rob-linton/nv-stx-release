//! WP-D1-06 task 2 (owner requirement, nv-stx, 2 Nov 2026): SEAM-17's `RunOutcome`, which `nv-stx-plugin test`
//! reports, maps one-to-one onto SEAM-01's run-outcome taxonomy `nv_stx_testkit::evidence::Outcome`, both ways. The
//! matches are exhaustive with no wildcard, so a sixth variant on either side fails the build.

use nv_stx_mgmt_api::dev::RunOutcome;
use nv_stx_testkit::evidence::Outcome;

fn to_taxonomy(o: RunOutcome) -> Outcome {
    match o {
        RunOutcome::Pass => Outcome::Pass,
        RunOutcome::ProductFailure => Outcome::ProductFailure,
        RunOutcome::HarnessFailure => Outcome::HarnessFailure,
        RunOutcome::Unsupported => Outcome::Unsupported,
        RunOutcome::NoData => Outcome::NoData,
    }
}

fn from_taxonomy(o: Outcome) -> RunOutcome {
    match o {
        Outcome::Pass => RunOutcome::Pass,
        Outcome::ProductFailure => RunOutcome::ProductFailure,
        Outcome::HarnessFailure => RunOutcome::HarnessFailure,
        Outcome::Unsupported => RunOutcome::Unsupported,
        Outcome::NoData => RunOutcome::NoData,
    }
}

#[test]
fn run_outcome_and_the_taxonomy_map_one_to_one_both_ways() {
    let mut seen = Vec::new();
    for o in RunOutcome::ALL {
        let t = to_taxonomy(o);
        assert_eq!(from_taxonomy(t), o, "{o:?}");
        // the names a report prints are the taxonomy's own names
        assert_eq!(o.name(), format!("{t:?}"), "{o:?}");
        assert!(!seen.contains(&t), "{t:?} reached twice");
        seen.push(t);
    }
    assert_eq!(seen.len(), 5);
}
