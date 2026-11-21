//! S5.19 (WP-D4-19, DEV-4): every run plan the DEV-4 benchmark definitions under `tests/benchmarks/dev4/` list loads
//! the way `nv-stx-scenarios run-host` loads it (read, then `validate_plan` for the generic-host transport once the
//! session adds build provenance), carries the benchmark's qualification, host class, cap and limitations, and passes
//! only flags the `s3-load` driver parses. A broken copy is refused, so the green result is not vacuous. The definition
//! itself is validated by `cargo xtask evidence validate` (CT-WS-45). This is not a bed run and is never evidence of
//! one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::evidence::Level;
use nv_stx_testkit::guard::{GuardProfile, validate_definition};
use nv_stx_testkit::runner::{BinaryDigest, BuildProvenance, RunPlan, Target, validate_plan};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

const DEV4: &str = "tests/benchmarks/dev4/raw-s3-put-64m/benchmark.toml";

fn strings(v: &toml::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .unwrap_or_else(|| panic!("{key}"))
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

/// What the session adds before a run (`interim-pre-0.5`, as the EX-D0-02 plan test does).
fn with_provenance(p: &RunPlan) -> RunPlan {
    let mut ready = p.clone();
    ready.provenance = Some(BuildProvenance {
        status: "interim-pre-0.5".into(),
        builder_host: "x86_64-builder".into(),
        rustc_v: "rustc 1.98.1".into(),
        git_sha: "0".repeat(40),
        binaries: p
            .artifacts
            .iter()
            .map(|a| BinaryDigest {
                name: a.name.clone(),
                sha256: "0".repeat(64),
            })
            .collect(),
    });
    ready
}

fn load(rel: &str) -> RunPlan {
    let t = std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    serde_json::from_str(&t).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn s5_19_dev4_benchmark_plans_load_for_the_generic_host_runner_and_a_broken_copy_is_refused() {
    let text = std::fs::read_to_string(root().join(DEV4)).unwrap();
    let b: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(b["purpose"].as_str(), Some("qualification"));
    assert_eq!(b["level"].as_str(), Some("generic-host"));
    let qualifies = strings(&b, "qualifies");
    assert_eq!(qualifies, ["WP-D4-19"]);
    let classes = strings(&b, "host_classes");
    let required = strings(&b, "required_dev_limitations");
    let cap = u64::try_from(b["max_duration_s"].as_integer().unwrap()).unwrap();
    let runs = strings(&b, "runs");
    assert!(!runs.is_empty());
    // the flags s3-load parses (`arg(&a, "--x")`, `num(&a, "--x", ..)` and the bare `--no-populate-readback`)
    let driver =
        std::fs::read_to_string(root().join("tests/scenarios/examples/s3-load.rs")).unwrap();
    for rel in &runs {
        let p = load(rel);
        // PRESERVE: off-card dry run, and the generic-host transport once provenance is added
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{rel}: {e:?}"));
        validate_definition(&p.guard).unwrap_or_else(|e| panic!("{rel}: guard {e:?}"));
        let e = validate_plan(&p, Target::GenericHost).unwrap_err();
        assert!(e.iter().any(|m| m.contains("provenance")), "{rel}: {e:?}");
        let ready = with_provenance(&p);
        validate_plan(&ready, Target::GenericHost).unwrap_or_else(|e| panic!("{rel}: {e:?}"));
        // the benchmark's labels hold on the plan
        assert_eq!(p.level, Level::GenericHost, "{rel}");
        assert_eq!(p.guard.guard_profile, GuardProfile::Host, "{rel}");
        assert_eq!(p.qualifies, qualifies, "{rel}");
        let class = p.target.as_ref().and_then(|t| t.host_class.clone());
        assert!(class.is_some_and(|c| classes.contains(&c)), "{rel}");
        assert!(p.guard.max_duration_s <= cap, "{rel}");
        for l in &required {
            assert!(p.dev_limitations.contains(l), "{rel}: {l}");
        }
        // every s3-load flag the workload passes is one the driver parses
        let script = p.guard.workload.join(" ");
        let mut flags = 0;
        for w in script.split_whitespace().skip_while(|w| *w != "./s3-load") {
            if let Some(flag) = w.strip_prefix("--").map(|f| format!("\"--{f}\"")) {
                assert!(
                    driver.contains(&flag),
                    "{rel}: s3-load does not parse {flag}"
                );
                flags += 1;
            }
            if w.ends_with(';') {
                break;
            }
        }
        assert!(flags >= 10, "{rel}: s3-load call not found ({flags} flags)");
        // DENY: a card level, the card guard profile, or no provenance is refused by the generic-host loader
        let mut card = ready.clone();
        card.level = Level::RealCard;
        assert!(validate_plan(&card, Target::GenericHost).is_err(), "{rel}");
        let mut guard = ready.clone();
        guard.guard.guard_profile = GuardProfile::Card;
        assert!(validate_plan(&guard, Target::GenericHost).is_err(), "{rel}");
        assert!(validate_plan(&p, Target::GenericHost).is_err(), "{rel}");
    }
}
