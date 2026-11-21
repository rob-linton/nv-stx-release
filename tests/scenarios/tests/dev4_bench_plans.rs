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

const DEV4_BF3: &str = "tests/benchmarks/dev4/s3-get-64m-bf3/benchmark.toml";

/// The value after `flag` in one whitespace-split s3-load call.
fn flag_value<'a>(call: &[&'a str], flag: &str) -> &'a str {
    let i = call
        .iter()
        .position(|w| *w == flag)
        .unwrap_or_else(|| panic!("{flag} missing"));
    call[i + 1].trim_end_matches(';')
}

/// S5.19 slice 2: the BF3 single-card profile's plan loads the way `nv-stx-scenarios run` loads a card plan (read, then
/// `validate_plan` for the card transport once the session adds build provenance), carries the benchmark's labels,
/// passes only flags `s3-load` parses, and its GET set is larger than the card memory the source summary measured (the
/// stand-in for the source's root-only `drop_caches`). Broken copies are refused.
#[test]
fn s5_19_dev4_bf3_benchmark_plan_loads_for_the_card_runner_and_a_broken_copy_is_refused() {
    let text = std::fs::read_to_string(root().join(DEV4_BF3)).unwrap();
    let b: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(b["purpose"].as_str(), Some("qualification"));
    assert_eq!(b["level"].as_str(), Some("real-card"));
    assert_eq!(strings(&b, "cards"), ["bf3"]);
    let qualifies = strings(&b, "qualifies");
    assert_eq!(qualifies, ["WP-D4-19"]);
    let required = strings(&b, "required_dev_limitations");
    let cap = u64::try_from(b["max_duration_s"].as_integer().unwrap()).unwrap();
    let record = b["thresholds"][0]["record"].as_str().unwrap();
    let summary: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root().join(record)).unwrap()).unwrap();
    let mem_total_kib = summary["windows"][0]["meminfo_kB"]["MemTotal"]
        .as_u64()
        .unwrap();
    let runs = strings(&b, "runs");
    assert_eq!(runs.len(), 1);
    let driver =
        std::fs::read_to_string(root().join("tests/scenarios/examples/s3-load.rs")).unwrap();
    for rel in &runs {
        let p = load(rel);
        // PRESERVE: off-card dry run, and the card transport once provenance is added
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{rel}: {e:?}"));
        validate_definition(&p.guard).unwrap_or_else(|e| panic!("{rel}: guard {e:?}"));
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(e.iter().any(|m| m.contains("provenance")), "{rel}: {e:?}");
        let ready = with_provenance(&p);
        validate_plan(&ready, Target::Card).unwrap_or_else(|e| panic!("{rel}: {e:?}"));
        assert_eq!(p.level, Level::RealCard, "{rel}");
        assert_eq!(p.guard.guard_profile, GuardProfile::Card, "{rel}");
        assert_eq!(p.topology.len(), 1, "{rel}: single card");
        assert_eq!(p.qualifies, qualifies, "{rel}");
        assert!(p.ct_ids.is_empty(), "{rel}");
        assert!(
            p.target.is_none(),
            "{rel}: no generic-host target on a card plan"
        );
        assert!(p.guard.max_duration_s <= cap, "{rel}");
        assert!(p.guard.thermal_margin_c.is_some(), "{rel}: D40 margin");
        assert!(p.guard.uses_data_disk, "{rel}");
        for l in &required {
            assert!(p.dev_limitations.contains(l), "{rel}: {l}");
        }
        assert!(
            p.artifacts
                .iter()
                .all(|a| a.local.contains("aarch64-unknown-linux-gnu")),
            "{rel}: card artifacts are aarch64"
        );
        // every s3-load call: only flags the driver parses; the populate fills exactly the set the GET reads
        let script = p.guard.workload.join(" ");
        let words: Vec<&str> = script.split_whitespace().collect();
        let calls: Vec<Vec<&str>> = words
            .iter()
            .enumerate()
            .filter(|(_, w)| **w == "./s3-load")
            .map(|(i, _)| {
                let rest = &words[i..];
                let end = rest.iter().position(|w| w.ends_with(';')).unwrap();
                rest[..=end].to_vec()
            })
            .collect();
        assert_eq!(calls.len(), 2, "{rel}: populate then get");
        for call in &calls {
            let mut flags = 0;
            for w in call {
                if let Some(flag) = w.strip_prefix("--").map(|f| format!("\"--{f}\"")) {
                    assert!(
                        driver.contains(&flag),
                        "{rel}: s3-load does not parse {flag}"
                    );
                    flags += 1;
                }
            }
            assert!(flags >= 12, "{rel}: {flags} flags");
        }
        let (pop, get) = (&calls[0], &calls[1]);
        assert_eq!(flag_value(pop, "--mode"), "populate");
        assert_eq!(flag_value(get, "--mode"), "get");
        for f in ["--size", "--objects", "--seed", "--content", "--bucket"] {
            assert_eq!(flag_value(pop, f), flag_value(get, f), "{rel}: {f}");
        }
        assert_eq!(flag_value(get, "--size"), "67108864");
        assert_eq!(flag_value(get, "--concurrency"), "1");
        assert_eq!(flag_value(get, "--windows"), "5");
        assert_eq!(flag_value(get, "--window-s"), "60");
        let objects: u64 = flag_value(get, "--objects").parse().unwrap();
        let set_kib = objects * 67_108_864 / 1024;
        assert!(
            set_kib > mem_total_kib,
            "{rel}: GET set {set_kib} KiB fits in the card's {mem_total_kib} KiB"
        );
        // the whole run fits the guard: warm-up plus windows leave the populate at least half the cap
        let timed = 30 + 5 * 60;
        assert!(timed * 2 <= p.guard.max_duration_s, "{rel}");
        // DENY: the host guard profile, a generic-host level, or no provenance is refused by the card loader
        let mut host = ready.clone();
        host.guard.guard_profile = GuardProfile::Host;
        assert!(validate_plan(&host, Target::Card).is_err(), "{rel}");
        let mut generic = ready.clone();
        generic.level = Level::GenericHost;
        assert!(validate_plan(&generic, Target::Card).is_err(), "{rel}");
        assert!(validate_plan(&p, Target::Card).is_err(), "{rel}");
        assert!(validate_plan(&ready, Target::GenericHost).is_err(), "{rel}");
    }
}
