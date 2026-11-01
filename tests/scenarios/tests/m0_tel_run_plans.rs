//! WP-M0-14 task 2, 2a, 3 and 4 run plans (`tests/benchmarks/m0/telemetry/`): each is a valid off-card definition, the card target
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
        16,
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

fn arg(w: &[String], name: &str) -> Option<u64> {
    let i = w.iter().position(|a| a == name)?;
    Some(w[i + 1].parse().unwrap())
}

#[test]
fn ct_tel_35_p23_plans_bounded_and_ship_the_beside_binary() {
    let p23: Vec<RunPlan> = plans()
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| p.run_id.starts_with("m0-tel-p23-"))
        .collect();
    assert_eq!(p23.len(), 2, "P-23 plain and beside runs");
    for p in &p23 {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./baseline_proto", "{}", p.run_id);
        // the probe's own bounds (examples/baseline_proto.rs): 25..=110 s, a 5..=60 s ring, and S >= R + 20 so the
        // expired-cursor step (R + 8 s) runs before the baseline replacement (S - 7.3 s)
        let s = arg(w, "--seconds").unwrap_or(30);
        let r = arg(w, "--ring-seconds").unwrap_or(60);
        assert!((25..=110).contains(&s), "{}: --seconds {s}", p.run_id);
        assert!((5..=60).contains(&r), "{}: --ring-seconds {r}", p.run_id);
        assert!(s >= r + 20, "{}: --seconds must be >= ring + 20", p.run_id);
        assert!(
            s + 30 < p.guard.max_duration_s,
            "{}: the guard outlasts the run and the beside grace",
            p.run_id
        );
        if let Some(i) = w.iter().position(|a| a == "--beside") {
            // the only program the probe will start, and it must be shipped by the same plan
            assert_eq!(w[i + 1], "./rack_publisher_proto", "{}", p.run_id);
            assert!(
                p.artifacts.iter().any(|a| a.name == "rack_publisher_proto"),
                "{}: beside binary not shipped",
                p.run_id
            );
        }
    }
    // the plain run measures the full default ring: 60 s and 4 MiB (SEAM-18 §3.21)
    let plain = p23
        .iter()
        .find(|p| p.run_id == "m0-tel-p23-baseline-r1")
        .unwrap();
    assert_eq!(arg(&plain.guard.workload, "--ring-seconds"), None);
    assert_eq!(arg(&plain.guard.workload, "--ring-bytes"), None);
}

#[test]
fn p40_plans_cover_1_4_16_64_and_a_baseline_only_run() {
    let p40: Vec<RunPlan> = plans()
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| p.run_id.starts_with("m0-tel-p40-"))
        .collect();
    let mut producers = Vec::new();
    let mut baseline_only = 0;
    for p in &p40 {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./platform_cost_probe", "{}", p.run_id);
        // the probe's defaults and bounds (examples/platform_cost_probe.rs): pre/post 10 s, a 30 s child grace
        let pre = arg(w, "--pre-seconds").unwrap_or(10);
        let post = arg(w, "--post-seconds").unwrap_or(10);
        if let Some(i) = w.iter().position(|a| a == "--run") {
            // the only program the probe will start, shipped by the same plan
            assert_eq!(w[i + 1], "./rack_publisher_proto", "{}", p.run_id);
            assert!(
                p.artifacts.iter().any(|a| a.name == "rack_publisher_proto"),
                "{}: prototype not shipped",
                p.run_id
            );
            assert_eq!(arg(w, "--observe-seconds"), None, "{}", p.run_id);
            let k = arg(w, "--producers").expect("--producers");
            assert!((1..=64).contains(&k), "{}: --producers {k}", p.run_id);
            producers.push(k);
            let s = arg(w, "--seconds").unwrap_or(60);
            assert!((10..=60).contains(&s), "{}: --seconds {s}", p.run_id);
            assert!(
                pre + s + 30 + post < p.guard.max_duration_s,
                "{}: the guard outlasts the windows and the child grace",
                p.run_id
            );
        } else {
            let s = arg(w, "--observe-seconds").expect("--observe-seconds");
            assert!((10..=90).contains(&s), "{}", p.run_id);
            assert!(pre + s + post < p.guard.max_duration_s, "{}", p.run_id);
            baseline_only += 1;
        }
        assert_eq!(p.guard.on_throttle, OnThrottle::Stop, "{}", p.run_id);
    }
    producers.sort_unstable();
    // design note task 4: 1, 4, 16 and 64 simulated producers, and the same windows with the prototype stopped
    assert_eq!(producers, [1, 4, 16, 64]);
    assert_eq!(baseline_only, 1, "one baseline-only run");
}

#[test]
fn p43_p44_plans_are_bounded_loopback_runs() {
    let runs: Vec<RunPlan> = plans()
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| p.run_id.starts_with("m0-tel-p43-") || p.run_id.starts_with("m0-tel-p44-"))
        .collect();
    let mut kinds = Vec::new();
    for p in &runs {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./session_ceiling_probe", "{}", p.run_id);
        // one binary in both roles: the driver starts the server itself, so the plan ships only the probe
        assert_eq!(
            p.artifacts
                .iter()
                .filter(|a| a.name != "card-guard")
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            ["session_ceiling_probe"],
            "{}",
            p.run_id
        );
        let i = w.iter().position(|a| a == "--kind").expect("--kind");
        kinds.push(w[i + 1].clone());
        // the driver role only: never the server role, a bind address or a custom program
        assert!(
            !w.iter()
                .any(|a| a == "--serve" || a == "--bind" || a.contains("0.0.0.0")),
            "{}",
            p.run_id
        );
        let max = arg(w, "--max-sessions").unwrap_or(256);
        let hold = arg(w, "--hold-seconds").unwrap_or(4);
        assert!(
            (1..=1024).contains(&max),
            "{}: --max-sessions {max}",
            p.run_id
        );
        assert!(
            (2..=10).contains(&hold),
            "{}: --hold-seconds {hold}",
            p.run_id
        );
        // the probe's default steps: powers of two below max, then max
        let steps = u64::from(64 - (max.saturating_sub(1)).leading_zeros()) + 1;
        assert!(
            steps * (hold + 2) + 10 < p.guard.max_duration_s,
            "{}: {steps} steps x ({hold} s hold + set-up) must fit the guard",
            p.run_id
        );
        assert_eq!(p.guard.on_throttle, OnThrottle::Stop, "{}", p.run_id);
    }
    kinds.sort();
    // design note task 4a: WebTransport (P-43) and SSE (P-44) reported separately
    assert_eq!(kinds, ["sse", "wt"]);
}

#[test]
fn p41_plans_write_only_inside_allowed_scratch() {
    let p41: Vec<RunPlan> = plans()
        .into_iter()
        .map(|(_, p)| p)
        .filter(|p| p.run_id.starts_with("m0-tel-p41-"))
        .collect();
    assert_eq!(p41.len(), 2, "boot NVMe and /mnt/kingston1tb halves");
    for p in &p41 {
        let w = &p.guard.workload;
        let i = w.iter().position(|a| a == "--dir").expect("--dir");
        let dir = &w[i + 1];
        // design note P-41: the run's own scratch directory, or a subdirectory of the pool filesystem; never
        // /var/lib/nv-stx, the pool root itself or an nv-stx-meta tree (the probe also refuses these at run time)
        assert!(
            dir == "." || dir.starts_with("/mnt/kingston1tb/"),
            "{}: --dir {dir}",
            p.run_id
        );
        assert!(!dir.contains("nv-stx-meta") && !dir.starts_with("/var/lib/nv-stx"));
        // D35: the probe has no built-in card path, so the card plans must name fsp01's data-pool root for the
        // probe's run-time pool-root refusal; without it the refusal would guard nothing on the card
        let roots: Vec<&String> = w
            .iter()
            .zip(w.iter().skip(1))
            .filter(|(k, _)| *k == "--pool-root")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(roots, ["/mnt/kingston1tb"], "{}: --pool-root", p.run_id);
        let s = arg(w, "--seconds").unwrap_or(60);
        assert!((10..=60).contains(&s), "{}: --seconds {s}", p.run_id);
        // (S x 5 + 20 control batches) x 256 KiB <= 80 MiB
        assert!(
            (s * 5 + 20) * 256 * 1024 <= 80 * 1024 * 1024,
            "{}",
            p.run_id
        );
        assert_eq!(p.guard.on_throttle, OnThrottle::Stop, "{}", p.run_id);
    }
}
