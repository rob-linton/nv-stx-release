//! WP-M0-14 task 3 run plans (`tests/benchmarks/m0/telemetry/`): each is a valid off-card definition, the card target
//! refuses it until the window operator adds build provenance, its guard definition validates, its file name is its
//! run ID, and every assertion text and health marker it names is one the probe actually prints
//! (`providers/cp-020-rack-telemetry/examples/quic_path_probe.rs`), so no assertion can be unsatisfiable.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::guard::{OnThrottle, validate_definition};
use nv_stx_testkit::runner::{AssertionSpec, HealthSpec, RunPlan, Target, validate_plan};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn plans() -> Vec<(String, RunPlan)> {
    let d = root().join("tests/benchmarks/m0/telemetry");
    let mut v: Vec<(String, RunPlan)> = std::fs::read_dir(&d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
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
        4,
        "plan set changed or missing (gen_tel.py --check)"
    );
    v
}

#[test]
fn ct_tel_32_task3_plans_validate_and_name_only_markers_the_probe_prints() {
    for (name, p) in plans() {
        // the probe this plan ships (its non-guard artifact): every marker must be one *that* probe prints
        let artifact = p
            .artifacts
            .iter()
            .find(|a| a.name != "card-guard")
            .unwrap_or_else(|| panic!("{name}: no probe artifact"));
        let probe = std::fs::read_to_string(root().join(format!(
            "providers/cp-020-rack-telemetry/examples/{}.rs",
            artifact.name
        )))
        .unwrap_or_else(|e| panic!("{name}: probe source {}: {e}", artifact.name));
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(
            p.provenance.is_none(),
            "{name}: provenance is added at the window"
        );
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("needs build provenance")),
            "{name}: {e:?}"
        );
        let mut g = p.guard.clone();
        g.out_dir = format!("{}/out", p.scratch_dir);
        validate_definition(&g).unwrap_or_else(|e| panic!("{name}: guard: {e:?}"));
        assert_eq!(format!("{}.plan.json", p.run_id), name);
        // D25: datagram size and loss are performance numbers
        assert_eq!(p.guard.on_throttle, OnThrottle::Stop, "{name}");
        assert!(p.guard.max_duration_s <= 120, "{name}: bounded duration");
        for a in &p.assertions {
            if let AssertionSpec::StdoutContains { text, .. } = a {
                assert!(
                    probe.contains(text.as_str()),
                    "{name}: the probe never prints {text:?}"
                );
            }
        }
        assert!(
            !p.workload_health.is_empty(),
            "{name}: needs a NO DATA path"
        );
        for h in &p.workload_health {
            let HealthSpec::StdoutLacks { text, .. } = h;
            assert!(
                probe.contains(text.as_str()),
                "{name}: the probe never prints {text:?}"
            );
        }
    }
}

#[test]
fn ct_tel_32_p31_binds_only_the_approved_address() {
    let (_, p) = plans()
        .into_iter()
        .find(|(_, p)| p.run_id == "m0-tel-p31-oob-r1")
        .expect("P-31 plan");
    let w = &p.guard.workload;
    let i = w.iter().position(|a| a == "--bind").expect("--bind");
    // operator approval (P-31): 10.9.1.2:7446/udp on oob_net0 only; never a wildcard (SEAM-12 INV-NET-01)
    assert_eq!(w[i + 1], "10.9.1.2:7446");
    let secs = w
        .iter()
        .position(|a| a == "--max-seconds")
        .expect("--max-seconds");
    let n = w
        .iter()
        .position(|a| a == "--max-datagrams")
        .expect("--max-datagrams");
    assert!(w[secs + 1].parse::<u64>().unwrap() <= 120);
    assert!(w[n + 1].parse::<u64>().unwrap() <= 200_000);
}
