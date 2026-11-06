//! The committed EX-D0-02 card-run plans (`tests/benchmarks/dev0/runs/ex-d0-02/`, written by its `gen.py`): each
//! validates off card, each card-guard definition validates, each would pass the card target's checks once the window
//! adds provenance, the window values are placeholders, and every step and output marker a plan relies on exists in
//! `ex02-card.sh`. This is not a card run and is never evidence of one.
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

const STEPS: [&str; 8] = [
    "inventory",
    "install",
    "dormant",
    "stage-preset",
    "enable",
    "enabled-empty",
    "disable",
    "restore",
];

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0/runs/ex-d0-02")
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
    assert_eq!(
        v.len(),
        STEPS.len(),
        "plan set changed or missing (gen.py --check)"
    );
    v
}

#[test]
fn ex_d0_02_plans_validate_off_card_and_for_the_card_once_provenance_is_added() {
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
            "{name}: EX-D0-02 never touches the data disk"
        );
    }
}

#[test]
fn ex_d0_02_steps_run_in_order_and_window_values_are_placeholders() {
    for (i, (name, p)) in plans().into_iter().enumerate() {
        let w = &p.guard.workload;
        assert_eq!(w[1], STEPS[i], "{name}: step order");
        match w[1].as_str() {
            "install" => assert_eq!(w[2], "SOURCE-REVISION-AT-WINDOW", "{name}"),
            "dormant" => {
                assert_eq!(
                    w[2], p.run_id,
                    "{name}: the script names its units from this"
                );
                assert_eq!(
                    w[3..],
                    ["DEST-HOST-AT-WINDOW", "DEST-PORT-AT-WINDOW"],
                    "{name}"
                );
                let own = [
                    format!("run-{}-pc.service", p.run_id),
                    format!("run-{}-nc.service", p.run_id),
                ];
                assert_eq!(p.guard.created_units, own, "{name}");
                assert_eq!(p.guard.stop_units, own, "{name}");
                assert_eq!(p.guard.ip_accounting_units, ["nvstx.slice"], "{name}");
            }
            "stage-preset" => assert!(
                p.artifacts.iter().any(|a| a.name == "bom-r2.json"),
                "{name}: ships the r2 BOM"
            ),
            "enabled-empty" => assert_eq!(w[2], "1800", "{name}: 30 minutes"),
            // the restore deletes accounts and trees: never runnable without the operator's go
            "restore" => assert_eq!(w[2..], ["--go", "GO-AT-WINDOW"], "{name}"),
            _ => assert_eq!(w.len(), 2, "{name}"),
        }
        assert!(p.ct_ids.is_empty(), "{name}: claims no CT");
    }
}

#[test]
fn ex_d0_02_plans_name_steps_and_markers_the_script_prints() {
    let s = std::fs::read_to_string(dir().join("ex02-card.sh")).unwrap();
    assert!(
        s.contains("say \"RESULT PASS"),
        "the script's result line changed"
    );
    assert!(
        s.contains("say() { printf 'EX02 %s %s\\n'"),
        "the script's prefix changed"
    );
    assert!(
        s.contains("printf 'EX02 HARNESS UNHEALTHY %s\\n'"),
        "the unhealthy marker changed"
    );
    for (name, p) in plans() {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./ex02-card.sh", "{name}");
        let step = &w[1];
        assert!(
            s.contains(&format!("\n{step})")),
            "{name}: no `{step})` case in ex02-card.sh"
        );
        for a in &p.assertions {
            match a {
                AssertionSpec::StdoutContains { text, .. } => {
                    assert_eq!(text, &format!("EX02 {step} RESULT PASS"), "{name}");
                }
                AssertionSpec::ExitCode { equals, .. } => assert_eq!(*equals, 0, "{name}"),
                AssertionSpec::Refused { .. } => panic!("{name}: no refused assertion here"),
            }
        }
        for h in &p.workload_health {
            let HealthSpec::StdoutLacks { text, .. } = h;
            assert_eq!(text, "EX02 HARNESS UNHEALTHY", "{name}");
        }
    }
}
