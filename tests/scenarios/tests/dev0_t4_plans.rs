//! The committed WP-D0-04 task 4 plan §9 card-run plans (`tests/benchmarks/dev0/runs/wp-d0-04-t4/`, written by its
//! `gen.py`): each validates off card, each card-guard definition validates, each would pass the card target's checks
//! once the window adds provenance, and every step and output marker a plan relies on exists in `t4-card.sh`.
//! This is not a card run and is never evidence of one.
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
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0/runs/wp-d0-04-t4")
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
    assert_eq!(v.len(), 11, "plan set changed or missing (gen.py --check)");
    v
}

fn script() -> String {
    std::fs::read_to_string(dir().join("t4-card.sh")).unwrap()
}

#[test]
fn every_t4_plan_validates_off_card_and_for_the_card_once_provenance_is_added() {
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
            "{name}: §9 never touches the data disk"
        );
    }
}

#[test]
fn every_t4_plan_names_a_step_and_markers_the_script_prints() {
    let s = script();
    for (name, p) in plans() {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./t4-card.sh", "{name}");
        let step = &w[1];
        assert!(
            s.contains(&format!("\n{step})")),
            "{name}: no `{step})` case in t4-card.sh"
        );
        assert!(
            s.contains("say \"RESULT PASS $*\""),
            "the script's pass line changed"
        );
        for a in &p.assertions {
            match a {
                AssertionSpec::StdoutContains { id, text } if id == "a-pass" => {
                    assert_eq!(text, &format!("T4 {step} RESULT PASS"), "{name}");
                }
                AssertionSpec::StdoutContains { text, .. } => {
                    assert!(
                        s.contains(text.as_str()),
                        "{name}: the script never prints `{text}`"
                    );
                }
                AssertionSpec::Refused { id, .. } => {
                    assert!(
                        s.contains(&format!("nvstx-guard {id} ")),
                        "{name}: no guard line for {id}"
                    );
                    assert!(
                        s.contains(&format!("nvstx-accepted {id}")),
                        "{name}: no accepted line for {id}"
                    );
                }
                AssertionSpec::ExitCode { equals, .. } => assert_eq!(*equals, 0, "{name}"),
            }
        }
        for h in &p.workload_health {
            let HealthSpec::StdoutLacks { text, .. } = h;
            assert!(
                s.contains("T4 HARNESS UNHEALTHY") && text == "T4 HARNESS UNHEALTHY",
                "{name}"
            );
        }
        // steps 4a and 4d carry the placeholder, which the script refuses: they run only with their own go
        if matches!(step.as_str(), "acct-fresh" | "statedir-probe") {
            assert_eq!(w[2..], ["--go", "OPERATOR-GO-REQUIRED"], "{name}");
            assert!(
                s.contains("\"\" | OPERATOR-GO-REQUIRED) fail"),
                "the script accepts the placeholder go"
            );
        } else {
            assert_eq!(w.len(), 2, "{name}");
        }
    }
}
