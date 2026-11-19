//! WP-M0-14 task 2, 2a, 3, 4 and 4a run plans (`tests/benchmarks/m0/telemetry/`): each is a valid off-card definition, the card target
//! refuses it until the window operator adds build provenance, its guard definition validates, its file name is its
//! run ID, and every assertion text and health marker it names is one the probe actually prints
//! (`providers/cp-020-rack-telemetry/examples/quic_path_probe.rs`), so no assertion can be unsatisfiable.
//!
//! D35 (WP-M0-14 task 6 generic-host row, R-A): `telemetry/generic/` holds the generic-host twins of the card plans,
//! one set per host class. The card set and its assertions are unchanged; the per-probe bounds below hold for every
//! set, and the generic tests at the end check the twins against the card plans and, independently, against lane
//! nv-stx5's committed CT-MD-39 generic plans.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::evidence::Level;
use nv_stx_testkit::guard::{GuardProfile, OnThrottle, validate_definition};
use nv_stx_testkit::runner::{AssertionSpec, HealthSpec, RunPlan, Target, validate_plan};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The pool mount of the D35 beds (phase0.sh `POOL`); the generic P-41 pool half writes only below it.
const POOL_MOUNT: &str = "/mnt/nv-stx-d35-pool";
/// The card's data mount (D24): no generic plan names it.
const CARD_DATA_MOUNT: &str = "/mnt/kingston1tb";

fn plans() -> Vec<(String, RunPlan)> {
    let v = load("tests/benchmarks/m0/telemetry");
    assert_eq!(
        v.len(),
        17,
        "plan set changed or missing (gen_tel.py --check)"
    );
    v
}

/// The D35 generic-host twins: the 14 card plans other than task 3's P-30/P-31, once per host class.
fn generic_plans() -> Vec<(String, RunPlan)> {
    let v = load("tests/benchmarks/m0/telemetry/generic");
    assert_eq!(
        v.len(),
        28,
        "generic plan set changed or missing (gen_tel.py --check)"
    );
    v
}

/// The plan sets the per-probe bounds hold for: the card set and one generic set per host class.
fn sets() -> Vec<(&'static str, Vec<RunPlan>)> {
    let g = generic_plans();
    let arch = |a: &str| {
        g.iter()
            .filter(|(n, _)| n.contains(&format!("-generic-{a}-")))
            .map(|(_, p)| p.clone())
            .collect::<Vec<_>>()
    };
    vec![
        ("card", plans().into_iter().map(|(_, p)| p).collect()),
        ("generic-x86_64", arch("x86_64")),
        ("generic-arm64", arch("arm64")),
    ]
}

/// The probe run a plan is (`p23-baseline` for `m0-tel-p23-baseline-r1` and `d35-tel-p23-baseline-generic-x86_64-1`).
fn stem(p: &RunPlan) -> &str {
    let s = p
        .run_id
        .strip_prefix("m0-tel-")
        .or_else(|| p.run_id.strip_prefix("d35-tel-"))
        .unwrap_or(&p.run_id);
    match s.find("-generic-") {
        Some(i) => &s[..i],
        None => s.strip_suffix("-r1").unwrap_or(s),
    }
}

fn load(rel: &str) -> Vec<(String, RunPlan)> {
    let d = root().join(rel);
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
    v
}

/// The checks every plan of every set passes: a valid off-card definition with no provenance yet, a valid guard
/// definition, its file name is its run ID, bounded and stopped on throttle, and every assertion text and health
/// marker is one the probe it ships actually prints.
fn check_definition_and_markers(name: &str, p: &RunPlan) {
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
    validate_plan(p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert!(
        p.provenance.is_none(),
        "{name}: provenance is added at the window"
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

#[test]
fn ct_tel_32_task3_plans_validate_and_name_only_markers_the_probe_prints() {
    for (name, p) in plans() {
        check_definition_and_markers(&name, &p);
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("needs build provenance")),
            "{name}: {e:?}"
        );
    }
}

#[test]
fn ct_tel_32_p31_binds_only_the_approved_address() {
    // r1 (history): operator approval P-31 of 1 Nov 2026, 10.9.1.2:7446/udp on oob_net0, no `--iface`.
    // r2: P-31 re-scoped (address only, 19 Nov 2026): the kit fills `${P31_BIND}` at T+0 with oob_net0's single
    // RFC 1918 IPv4 address and port 7446, and the probe re-checks it against oob_net0's live table. Never a wildcard
    // (SEAM-12 INV-NET-01).
    for (run, bind, iface) in [
        ("m0-tel-p31-oob-r1", "10.9.1.2:7446", None),
        ("m0-tel-p31-oob-r2", "${P31_BIND}", Some("oob_net0")),
    ] {
        p31_bounds(run, bind, iface);
    }
}

fn p31_bounds(run: &str, bind: &str, iface: Option<&str>) {
    let (_, p) = plans()
        .into_iter()
        .find(|(_, p)| p.run_id == run)
        .expect("P-31 plan");
    let w = &p.guard.workload;
    let i = w.iter().position(|a| a == "--bind").expect("--bind");
    assert_eq!(w[i + 1], bind, "{run}");
    let f = w.iter().position(|a| a == "--iface");
    assert_eq!(f.map(|f| w[f + 1].as_str()), iface, "{run}");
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
    for (set, plans) in sets() {
        p23_bounds(set, plans);
    }
}

fn p23_bounds(set: &str, plans: Vec<RunPlan>) {
    let p23: Vec<RunPlan> = plans
        .into_iter()
        .filter(|p| stem(p).starts_with("p23-"))
        .collect();
    assert_eq!(p23.len(), 2, "{set}: P-23 plain and beside runs");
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
    let plain = p23.iter().find(|p| stem(p) == "p23-baseline").unwrap();
    assert_eq!(arg(&plain.guard.workload, "--ring-seconds"), None);
    assert_eq!(arg(&plain.guard.workload, "--ring-bytes"), None);
}

#[test]
fn p40_plans_cover_1_4_16_64_and_a_baseline_only_run() {
    for (set, plans) in sets() {
        p40_bounds(set, plans);
    }
}

fn p40_bounds(set: &str, plans: Vec<RunPlan>) {
    let p40: Vec<RunPlan> = plans
        .into_iter()
        .filter(|p| stem(p).starts_with("p40-"))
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
    assert_eq!(producers, [1, 4, 16, 64], "{set}");
    assert_eq!(baseline_only, 1, "{set}: one baseline-only run");
}

#[test]
fn p43_p44_plans_are_bounded_loopback_runs() {
    for (set, plans) in sets() {
        p43_p44_bounds(set, plans);
    }
}

fn p43_p44_bounds(set: &str, plans: Vec<RunPlan>) {
    let runs: Vec<RunPlan> = plans
        .into_iter()
        .filter(|p| stem(p).starts_with("p43-") || stem(p).starts_with("p44-"))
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
    assert_eq!(kinds, ["sse", "wt"], "{set}");
}

#[test]
fn p41_plans_write_only_inside_allowed_scratch() {
    for (set, plans) in sets() {
        // the card's data disk is /mnt/kingston1tb (D24); a generic bed's is its instance-store pool (D35.4)
        let pool = if set == "card" {
            CARD_DATA_MOUNT
        } else {
            POOL_MOUNT
        };
        p41_bounds(set, plans, pool);
    }
}

fn p41_bounds(set: &str, plans: Vec<RunPlan>, pool: &str) {
    let p41: Vec<RunPlan> = plans
        .into_iter()
        .filter(|p| stem(p).starts_with("p41-"))
        .collect();
    assert_eq!(
        p41.len(),
        2,
        "{set}: root filesystem (boot NVMe on the card) and data-pool halves"
    );
    let mut data_halves = 0;
    for p in &p41 {
        let w = &p.guard.workload;
        let i = w.iter().position(|a| a == "--dir").expect("--dir");
        let dir = &w[i + 1];
        // design note P-41: the run's own scratch directory, or a subdirectory of the pool filesystem; never
        // /var/lib/nv-stx, the pool root itself or an nv-stx-meta tree (the probe also refuses these at run time)
        assert!(
            dir == "." || dir.starts_with(&format!("{pool}/")),
            "{}: --dir {dir}",
            p.run_id
        );
        assert!(!dir.contains("nv-stx-meta") && !dir.starts_with("/var/lib/nv-stx"));
        // D35: never the CT-MD-39 fit's TiKV data root on the bed's pool (runs/gen.py POOL_DATA_DIR)
        assert!(!dir.contains("nv-stx-dev"), "{}: --dir {dir}", p.run_id);
        if dir != "." {
            data_halves += 1;
        }
        // D35: the probe has no built-in card path, so the card plans must name fsp01's data-pool root for the
        // probe's run-time pool-root refusal; without it the refusal would guard nothing on the card
        let roots: Vec<&String> = w
            .iter()
            .zip(w.iter().skip(1))
            .filter(|(k, _)| *k == "--pool-root")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(roots, [pool], "{}: --pool-root", p.run_id);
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
    assert_eq!(data_halves, 1, "{set}: one data-pool half");
}

/// The host class and build triple of a generic plan, from its file name.
fn arch_of(name: &str) -> (&'static str, &'static str, &'static str) {
    if name.contains("-generic-x86_64-") {
        ("x86_64", "generic-x86_64-nvme", "x86_64-unknown-linux-gnu")
    } else {
        assert!(name.contains("-generic-arm64-"), "{name}: unknown arch");
        ("arm64", "generic-aarch64-nvme", "aarch64-unknown-linux-gnu")
    }
}

/// D35 (WP-M0-14 task 6 generic row; MASTER_PLAN §3 intent 1a; R-A, D35.3, D35.4; SEAM-18 §3.34; SEAM-19
/// §3.28.3-§3.28.4): every generic twin is a `generic-host` run under the host guard on the bed's pool device, with
/// the D35.4 limitations and no card limitation, the host class and build triple of its architecture, no observed
/// value guessed (`write_cache`, R-F) and no card path. The card transport and a card level refuse it (DENY); the
/// dry run accepts it (PRESERVE). The card plans keep the card profile at a card level (PRESERVE, R-J).
#[test]
fn d35_generic_plans_are_generic_host_twins_with_no_card_path() {
    for (name, p) in generic_plans() {
        check_definition_and_markers(&name, &p);
        assert_eq!(p.level, Level::GenericHost, "{name}");
        assert_eq!(p.guard.guard_profile, GuardProfile::Host, "{name}");
        assert_eq!(
            p.guard.guard_device.as_deref(),
            Some("/dev/nvme1n1"),
            "{name}"
        );
        for d in [
            "ephemeral-instance-store",
            "crash-consistency-only",
            "virtualized-host",
            "colocated-processes",
        ] {
            assert!(p.dev_limitations.iter().any(|x| x == d), "{name}: {d}");
        }
        for d in [
            "single-card",
            "thermal-guarded",
            "clock-set-from-host",
            "data-disk-nvme-of-host-exported",
        ] {
            assert!(
                !p.dev_limitations
                    .iter()
                    .any(|x| x == d || x.starts_with("doca-")),
                "{name}: card limitation {d}"
            );
        }
        let (_, class, triple) = arch_of(&name);
        let t = p.target.as_ref().expect("generic plans name their host");
        assert_eq!(t.host_class.as_deref(), Some(class), "{name}");
        assert!(t.card_model.is_none(), "{name}");
        assert!(t.write_cache.is_none(), "{name}: observed on the bed");
        for a in &p.artifacts {
            assert!(
                a.local
                    .starts_with(&format!("target/{triple}/release/examples/")),
                "{name}: {} is not a {triple} build",
                a.local
            );
        }
        let all = serde_json::to_string(&p).unwrap();
        for card in [CARD_DATA_MOUNT, "10.9.1.2", "fsp01", "/var/lib/nv-stx"] {
            assert!(!all.contains(card), "{name}: names {card}");
        }
        // only the P-41 pool half uses the data disk, and then the bed's pool mount
        let pool_half = stem(&p) == "p41-spool-pool";
        assert_eq!(p.guard.uses_data_disk, pool_half, "{name}");
        if pool_half {
            assert_eq!(p.guard.data_mount.as_deref(), Some(POOL_MOUNT), "{name}");
        }
        // DENY: the card transport refuses a host plan, and the same plan at a card level is refused (R-A)
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains("guard_profile `host` on the card transport")),
            "{name}: {e:?}"
        );
        let mut card = p.clone();
        card.level = Level::RealCard;
        let e = validate_plan(&card, Target::OffCardDryRun).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("on a card-level run")),
            "{name}: {e:?}"
        );
    }
    // PRESERVE: the card plans keep the card profile at a card level, with no generic-host facts
    for (name, p) in plans() {
        assert_eq!(p.level, Level::RealCard, "{name}");
        assert_eq!(p.guard.guard_profile, GuardProfile::Card, "{name}");
        assert!(p.target.is_none(), "{name}");
    }
}

/// The card plan a generic twin repeats (P-41: the root filesystem stands for the boot NVMe, the pool for the card's
/// data disk).
fn card_stem(generic_stem: &str) -> &str {
    match generic_stem {
        "p41-spool-root" => "p41-spool-boot",
        "p41-spool-pool" => "p41-spool-kingston",
        s => s,
    }
}

/// R-A parity: each generic set is the card set without task 3's path runs (P-30, P-31), and each twin measures what
/// its card plan measures: the same CTs, probe and binaries, workload, assertions, NO DATA markers and bounds. Only
/// P-41's `--dir` and `--pool-root` values differ (the bed's root filesystem and pool).
#[test]
fn d35_generic_sets_repeat_the_card_measurements() {
    let card: std::collections::BTreeMap<String, RunPlan> = plans()
        .into_iter()
        .map(|(_, p)| (stem(&p).to_owned(), p))
        .collect();
    for (set, generic) in sets().into_iter().skip(1) {
        let mut want: Vec<&str> = card
            .keys()
            .map(String::as_str)
            .filter(|s| !s.starts_with("p30-") && !s.starts_with("p31-"))
            .collect();
        let mut have: Vec<&str> = generic.iter().map(|p| card_stem(stem(p))).collect();
        want.sort_unstable();
        have.sort_unstable();
        assert_eq!(have, want, "{set}: the card set less P-30/P-31");
        for g in &generic {
            let c = &card[card_stem(stem(g))];
            let id = &g.run_id;
            assert_eq!(g.ct_ids, c.ct_ids, "{id}");
            assert_eq!(g.assertions, c.assertions, "{id}");
            assert_eq!(g.workload_health, c.workload_health, "{id}");
            assert_eq!(g.heartbeat_every_s, c.heartbeat_every_s, "{id}");
            let names = |p: &RunPlan| {
                p.artifacts
                    .iter()
                    .map(|a| a.name.clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(names(g), names(c), "{id}");
            let (gg, cg) = (&g.guard, &c.guard);
            assert_eq!(gg.max_duration_s, cg.max_duration_s, "{id}");
            assert_eq!(gg.on_throttle, cg.on_throttle, "{id}");
            assert_eq!(gg.mem_floor_kib, cg.mem_floor_kib, "{id}");
            let strip = |w: &[String]| {
                let mut w = w.to_vec();
                for k in ["--dir", "--pool-root"] {
                    if let Some(i) = w.iter().position(|a| a == k) {
                        w[i + 1] = "<bed>".into();
                    }
                }
                w
            };
            assert_eq!(strip(&gg.workload), strip(&cg.workload), "{id}");
        }
    }
}

/// An independent oracle for the bed values: lane nv-stx5's committed CT-MD-39 generic plans
/// (`tests/benchmarks/m0/runs/d35-md-tikv-pd-fit-generic-<arch>-1.plan.json`, generated by a different script) state
/// the same beds. Each telemetry twin must agree with the plan of its architecture on the limitations, host, topology,
/// guard device, account home and pool mount, so neither generator can drift from the bed alone.
#[test]
fn d35_generic_bed_values_match_the_ct_md_39_generic_plans() {
    for (name, p) in generic_plans() {
        let (arch, _, _) = arch_of(&name);
        let f = root().join(format!(
            "tests/benchmarks/m0/runs/d35-md-tikv-pd-fit-generic-{arch}-1.plan.json"
        ));
        let fit: RunPlan = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        assert_eq!(fit.level, Level::GenericHost);
        assert_eq!(p.dev_limitations, fit.dev_limitations, "{name}");
        assert_eq!(p.target, fit.target, "{name}");
        assert_eq!(p.topology, fit.topology, "{name}");
        assert_eq!(p.guard.guard_device, fit.guard.guard_device, "{name}");
        let home = |s: &str| s.rsplit_once('/').map(|(h, _)| h.to_owned());
        assert_eq!(home(&p.scratch_dir), home(&fit.scratch_dir), "{name}");
        assert_eq!(fit.guard.data_mount.as_deref(), Some(POOL_MOUNT));
    }
}
