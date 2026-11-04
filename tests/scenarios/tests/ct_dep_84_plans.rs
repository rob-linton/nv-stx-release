//! The committed SEAM-19 CT-DEP-84 card-run plans (`tests/benchmarks/dev0/runs/ct-dep-84/`, written by its `gen.py`):
//! each validates off card, each card-guard definition validates, each would pass the card target's checks once the
//! window adds provenance, the measure plan reads `nvstx.slice` and owns its two transient units, and every step and
//! output marker a plan relies on exists in `ct84-card.sh`. This is not a card run and is never evidence of one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::guard::{OnThrottle, validate_definition};
use nv_stx_testkit::runner::{
    AssertionSpec, BinaryDigest, BuildProvenance, HealthSpec, RunPlan, Target, validate_plan,
};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0/runs/ct-dep-84")
}

fn plans() -> Vec<(String, RunPlan)> {
    let mut v: Vec<(String, RunPlan)> = std::fs::read_dir(dir())
        .unwrap_or_else(|e| panic!("{}: {e}", dir().display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".plan.json"))
        .map(|p| {
            let t = std::fs::read_to_string(&p).unwrap();
            let plan: RunPlan =
                serde_json::from_str(&t).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p.file_name().unwrap().to_string_lossy().into_owned(), plan)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(v.len(), 3, "plan set changed or missing (gen.py --check)");
    v
}

#[test]
fn ct_dep_84_plans_validate_off_card_and_for_the_card_once_provenance_is_added() {
    for (name, p) in plans() {
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        validate_definition(&p.guard).unwrap_or_else(|e| panic!("{name}: guard {e:?}"));
        assert!(
            p.provenance.is_none(),
            "{name}: provenance is added at the window"
        );
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(e.iter().any(|m| m.contains("provenance")), "{name}: {e:?}");
        let mut ready = p.clone();
        ready.provenance = Some(BuildProvenance {
            status: "interim-pre-0.5".into(),
            builder_host: "aarch64-builder".into(),
            rustc_v: "rustc 1.98.1".into(),
            git_sha: p.source_revision.clone(),
            binaries: p
                .artifacts
                .iter()
                .map(|a| BinaryDigest {
                    name: a.name.clone(),
                    sha256: "0".repeat(64),
                })
                .collect(),
        });
        validate_plan(&ready, Target::Card).unwrap_or_else(|e| panic!("{name}: card {e:?}"));
        assert_eq!(p.guard.on_throttle, OnThrottle::Label, "{name}");
        assert!(
            !p.guard.uses_data_disk,
            "{name}: CT-DEP-84 never touches the data disk"
        );
    }
}

#[test]
fn ct_dep_84_only_the_measure_plan_claims_the_ct_and_it_reads_the_slice() {
    for (name, p) in plans() {
        let step = p.guard.workload[1].as_str();
        if step == "measure" {
            assert_eq!(p.ct_ids, ["CT-DEP-84"], "{name}");
            assert_eq!(p.guard.ip_accounting_units, ["nvstx.slice"], "{name}");
            let own = [
                format!("run-{}-pc.service", p.run_id),
                format!("run-{}-nc.service", p.run_id),
            ];
            assert_eq!(p.guard.created_units, own, "{name}");
            assert_eq!(p.guard.stop_units, own, "{name}");
            // The script names its units from this argument, so it must be the plan's own run id.
            assert_eq!(p.guard.workload[2], p.run_id, "{name}");
        } else {
            assert!(p.ct_ids.is_empty(), "{name}: setup steps claim no CT");
            assert!(p.guard.ip_accounting_units.is_empty(), "{name}");
        }
    }
}

#[test]
fn ct_dep_84_plans_name_steps_and_markers_the_script_prints() {
    let s = std::fs::read_to_string(dir().join("ct84-card.sh")).unwrap();
    assert!(
        s.contains("echo \"CT84 $STEP RESULT $1"),
        "the script's result line changed"
    );
    for (name, p) in plans() {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./ct84-card.sh", "{name}");
        let step = &w[1];
        assert!(
            s.contains(&format!("\n{step})")),
            "{name}: no `{step})` case in ct84-card.sh"
        );
        for a in &p.assertions {
            match a {
                AssertionSpec::StdoutContains { text, .. } => {
                    assert_eq!(text, &format!("CT84 {step} RESULT PASS"), "{name}");
                }
                AssertionSpec::ExitCode { equals, .. } => assert_eq!(*equals, 0, "{name}"),
                AssertionSpec::Refused { .. } => panic!("{name}: no refused assertion here"),
            }
        }
        for h in &p.workload_health {
            let HealthSpec::StdoutLacks { text, .. } = h;
            assert!(
                text == "CT84 HARNESS UNHEALTHY" && s.contains("echo \"CT84 HARNESS UNHEALTHY"),
                "{name}"
            );
        }
    }
}
