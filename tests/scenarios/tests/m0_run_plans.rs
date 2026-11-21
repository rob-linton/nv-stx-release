//! Off-card dry run (null mode) of the committed WP-M0-11/12 on-card run plans (`tests/benchmarks/m0/runs/`).
//!
//! A scripted null transport stands in for the card: it never opens a connection, answers the runner's fixed card
//! scripts (reachability, clock, copy digests, `card-guard probe`, the guarded stream, the fetches) and returns a
//! chosen workload outcome. The real `execute` and `assemble` then classify each scenario, and every record must pass
//! the SEAM-01 §3.20 validator. Set `NVSTX_DRY_RUN_OUT=<dir>` to also write one record per plan and scenario for
//! `cargo xtask evidence validate <dir>`. This is not a card run and is never evidence of one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::evidence::{Level, Outcome, RunRecord, validate};
use nv_stx_testkit::guard::{GuardProfile, OnThrottle, validate_definition};
use nv_stx_testkit::runner::{
    AssertionSpec, Clock, HealthSpec, RunPlan, ScriptOutput, Session, Target, Transport, assemble,
    base64, base64_decode, execute, sha256_hex, validate_plan,
};
use std::collections::VecDeque;
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;

/// Markers the tools are tested to print (pretty JSON; the tools' own tests assert each one:
/// `tikv-pd-fit::tests::verdict_markers_match_the_run_plan`, `xfs-durability-probe::tests::
/// self_test_reports_harness_health_both_ways`); the version plan's markers come from its own shell line.
/// The working directory on the data disk (gen.py `DATA_DIR`): lane nv-stx2 creates it, ubuntu:ubuntu 0755, under
/// register row R05 before a window (XO decision after window 3, 1 November 2026).
const DATA_DIR: &str = "/mnt/kingston1tb/nv-stx-dev";

/// The card's data mount (D24): a generic-host plan never names it (D35, no card paths).
const CARD_DATA_MOUNT: &str = "/mnt/kingston1tb";

/// D35 generic-host plans (gen.py `POOL_MOUNT`, `POOL_DATA_DIR`): the instance-store XFS pool phase0.sh 0b formats and
/// mounts after `host-facts classify` admitted the device (SEAM-19 §3.28.4, INV-DEP-60).
const POOL_MOUNT: &str = "/mnt/nv-stx-d35-pool";
const POOL_DATA_DIR: &str = "/mnt/nv-stx-d35-pool/nv-stx-dev";

const KNOWN_MARKERS: &[&str] = &[
    "\"verdict\": \"ok\"",
    "\"verdict\": \"no-data\"",
    "\"offcard\": false",
    // D35 generic-host fit (tikv-pd-fit::tests::verdict_markers_match_the_run_plan)
    "\"offcard\": true",
    "\"host\": \"generic-host\"",
    // WP-M0-11 task 2a listener TLS (`tikv-pd-fit tls`, the same marker test)
    "\"verdict\": \"pass\"",
    "\"harness\": \"healthy\"",
    // D36 WP-D0-14 S2-min-a (`tikv-pd-fit authority`, tikv-pd-fit::tests::authority_markers_match_the_run_plan)
    "\"step\": \"authority\"",
    "\"harness\": \"unhealthy\"",
    "\"durable\": true",
    "\"durable\": false",
    // with the trailing comma, so `1` never matches 10..19 (probe test fault_hook_suppresses_receipts_...)
    "\"poisoned_segments\": 0,",
    "\"poisoned_segments\": 1,",
    "nv-stx-versions-ok",
    "nv-stx-ldd-ok",
    // WP-M0-03 task 7 (profile-cost::tests::a_healthy_run_reports_the_markers_and_the_numbers)
    "\"overflow_checks\": true",
    "\"overflow_checks\": false",
    // WP-M0-03 task 8 (gen.py `m0-ws-agent-version-1`; backtrace-sample::tests::captured_needs_the_panic_...)
    "nv-stx-agent-version-ok",
    "\"backtrace\": \"captured\"",
];

fn plans() -> Vec<(String, RunPlan)> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/runs");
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
    assert_eq!(v.len(), 43, "plan set changed or missing (gen.py --check)");
    v
}

/// The scripted card.
#[derive(Clone)]
struct Null {
    card_probe_healthy: bool,
    guard_end: String,
    stdout: String,
}

fn ok(out: Vec<u8>) -> std::io::Result<ScriptOutput> {
    Ok(ScriptOutput {
        status: Some(0),
        stdout: out,
        stderr: vec![],
    })
}

impl Null {
    fn result_line(&self, run_id: &str) -> String {
        format!(
            // A healthy card's guard reads every required source (runner::REQUIRED_GUARD_SOURCES; fsp01 in windows 4-5;
            // `temperatures` is D40's critical rule, SEAM-19 INV-DEP-68).
            r#"{{"schema":"nv-stx.m0.card-guard.result.v1","run_id":"{run_id}","end":{},"labels":[],"duration_s":1.0,"sources":{{"kernel-log":"ok","nvme-smart-log":"ok","pressure":"ok","devlink":"ok","units":"ok","temperatures":"ok"}},"survivors":[],"units_stopped":{{}},"memory_locked":true,"privileged_sampler_exited":true,"fixture_root":null,"last_samples":[]}}"#,
            self.guard_end
        )
    }
}

struct NullCard {
    s: Null,
    run_id: String,
}

impl Transport for NullCard {
    /// The null card never opens a connection, so it is an off-card dry run and may run a plan without provenance.
    fn target(&self) -> Target {
        Target::OffCardDryRun
    }
    fn run_script(&mut self, s: &str) -> std::io::Result<ScriptOutput> {
        if s.starts_with("echo nv-stx-reachable") {
            return ok(b"nv-stx-reachable\n".to_vec());
        }
        if s.starts_with("date +%s.%N") {
            // the card clock agrees with the driver clock (inside the runner's 2 s bound)
            return ok(format!("{}\n", FixedClock.epoch_s()).into_bytes());
        }
        if s.contains("base64 -d >") {
            let b64 = s
                .split("<<'NVSTX_B64'\n")
                .nth(1)
                .unwrap()
                .split("\nNVSTX_B64")
                .next()
                .unwrap();
            let d = sha256_hex(&base64_decode(b64).unwrap());
            return ok(format!("{d}  /x\n").into_bytes());
        }
        if s.contains("card-guard probe") {
            let p = if self.s.card_probe_healthy {
                r#"[{"name":"data-disk-present","result":{"status":"Healthy"}}]"#
            } else {
                r#"[{"name":"data-disk-present","result":{"status":"Unhealthy","reason":"nvme-of namespace missing"}}]"#
            };
            return ok(p.as_bytes().to_vec());
        }
        if s.starts_with("base64 -w0") {
            let name = s.split("/out/").nth(1).unwrap().split(' ').next().unwrap();
            let body = match name {
                "workload.stdout" => self.s.stdout.clone().into_bytes(),
                "result.json" => self.s.result_line(&self.run_id).into_bytes(),
                _ => b"{}".to_vec(),
            };
            return ok(format!("{}\n", base64(&body).replace('\n', "")).into_bytes());
        }
        ok(Vec::new()) // cleanup and anything else: accepted, nothing touched
    }

    fn stream(&mut self, _s: &str) -> std::io::Result<Session> {
        struct Sink;
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct Lines(VecDeque<u8>);
        impl Read for Lines {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.len().min(buf.len());
                for b in buf.iter_mut().take(n) {
                    *b = self.0.pop_front().unwrap();
                }
                Ok(n)
            }
        }
        let text = format!(
            "card-guard: starting\n{}\n",
            self.s.result_line(&self.run_id)
        );
        Ok(Session {
            stdin: Box::new(Sink),
            stdout: Box::new(BufReader::new(Lines(text.into_bytes().into()))),
            wait: Box::new(|| Some(0)),
            cut: Box::new(|| {}), // nothing to cut: the null card has no connection
        })
    }
}

struct FixedClock;
impl Clock for FixedClock {
    fn epoch_s(&self) -> f64 {
        1_793_520_000.0
    }
}

/// The bed's observed `target.write_cache` (D35 R-F), which the bed operator fills from `host-facts facts` before a
/// generic-host run (runs/README.md, WINDOW); the committed plans never guess it. The dry run models that fill.
const DRY_RUN_WRITE_CACHE: &str = "not-exposed";

fn window_fill(p: &RunPlan) -> RunPlan {
    let mut p = p.clone();
    if p.level == Level::GenericHost
        && let Some(t) = p.target.as_mut()
    {
        t.write_cache = Some(DRY_RUN_WRITE_CACHE.to_owned());
    }
    p
}

fn dry(p: &RunPlan, s: Null) -> RunRecord {
    let p = &window_fill(p);
    let mut t = NullCard {
        s,
        run_id: p.run_id.clone(),
    };
    let x = execute(p, &mut t, &FixedClock, &|_| Ok(b"\x7fELF-dry-run".to_vec()));
    let mut r = assemble(p, &x);
    r.secrets_removed = true; // publish sets it after its scan; nothing here leaves the test
    let v = validate(&r);
    assert!(v.is_valid(), "{}: record must validate: {v:?}", p.run_id);
    r
}

/// The stdout a healthy run prints: every asserted marker, and no unhealthy marker.
fn healthy_stdout(p: &RunPlan) -> String {
    let mut s = String::from("{\n");
    for a in &p.assertions {
        if let AssertionSpec::StdoutContains { text, .. } = a {
            s.push_str(&format!("  {text},\n"));
        }
    }
    s.push_str("}\n");
    s
}

fn unhealthy_markers(p: &RunPlan) -> Vec<String> {
    p.workload_health
        .iter()
        .map(|h| {
            let HealthSpec::StdoutLacks { text, .. } = h;
            text.clone()
        })
        .collect()
}

const DONE_OK: &str = r#"{"kind":"Completed","exit_code":0}"#;

fn write_out(p: &RunPlan, case: &str, r: &RunRecord) {
    if let Ok(dir) = std::env::var("NVSTX_DRY_RUN_OUT") {
        let d = PathBuf::from(dir);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join(format!("{}.{case}.run.json", p.run_id));
        std::fs::write(f, serde_json::to_string_pretty(r).unwrap()).unwrap();
    }
}

#[test]
fn every_plan_validates_and_names_only_tested_markers() {
    for (name, p) in plans() {
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        // Definitions carry no provenance: the window operator adds it (gen.py --provenance), and until then the
        // card target refuses the plan (XO decision, 1 November 2026).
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
        g.out_dir = format!("{}/out", p.scratch_dir); // what the runner sets
        validate_definition(&g).unwrap_or_else(|e| panic!("{name}: guard: {e:?}"));
        assert_eq!(format!("{}.plan.json", p.run_id), name);
        // D24: the data disk is the only place a run writes state; never the boot SSD or the eMMC
        let wl = p.guard.workload.join(" ");
        assert!(!wl.contains("/dev/mmcblk"), "{name}: eMMC");
        assert!(
            !wl.contains("mkfs") && !wl.contains("parted") && !wl.contains("wipefs"),
            "{name}"
        );
        if p.guard.uses_data_disk {
            // D24 for the card (the host-exported data disk) and D35.4 for a generic host (the instance-store pool):
            // each profile has its one data mount and its one working directory under it
            let (mount, dir) = match p.guard.guard_profile {
                GuardProfile::Card => (CARD_DATA_MOUNT, DATA_DIR),
                GuardProfile::Host => (POOL_MOUNT, POOL_DATA_DIR),
            };
            assert_eq!(p.guard.data_mount.as_deref(), Some(mount), "{name}");
            // window 3: the mount root is root-owned and runs execute as `ubuntu`, so every data path is the
            // pre-created working directory (R05), never the mount root itself
            let data_args: Vec<&String> = p
                .guard
                .workload
                .iter()
                .filter(|a| a.starts_with(mount))
                .collect();
            assert!(!data_args.is_empty(), "{name}: data root is the data disk");
            for a in data_args {
                assert!(
                    a == dir || a.starts_with(&format!("{dir}/")),
                    "{name}: `{a}` is outside {dir} (the mount root is not writable for the run user)"
                );
            }
            // a harness that checks preconditions must be able to say NO DATA (else the dry run's NO DATA loop
            // would run zero times and pass vacuously)
            assert!(
                !unhealthy_markers(&p).is_empty(),
                "{name}: a data-disk run needs a workload_health NO DATA marker"
            );
        }
        for a in &p.assertions {
            if let AssertionSpec::StdoutContains { text, .. } = a {
                assert!(
                    KNOWN_MARKERS.contains(&text.as_str()),
                    "{name}: `{text}` is not a tested marker"
                );
            }
        }
        for h in unhealthy_markers(&p) {
            assert!(KNOWN_MARKERS.contains(&h.as_str()), "{name}: `{h}`");
        }
    }
}

#[test]
fn dry_run_expected_outcome_product_failure_and_no_data_paths() {
    let mut cases = 0;
    for (name, p) in plans() {
        // expected outcome: every plan is designed to Pass on a healthy card
        let r = dry(
            &p,
            Null {
                card_probe_healthy: true,
                guard_end: DONE_OK.into(),
                stdout: healthy_stdout(&p),
            },
        );
        assert_eq!(
            r.outcome,
            Outcome::Pass,
            "{name}: expected outcome; post {:?}; assertions {:?}; harness {:?}",
            r.health_post,
            r.assertions,
            r.harness_failure
        );
        write_out(&p, "pass", &r);
        // planted product failure: the workload exits 1 with nothing on stdout (no unhealthy marker)
        let r = dry(
            &p,
            Null {
                card_probe_healthy: true,
                guard_end: r#"{"kind":"Completed","exit_code":1}"#.into(),
                stdout: String::new(),
            },
        );
        assert_eq!(
            r.outcome,
            Outcome::ProductFailure,
            "{name}: planted failure"
        );
        write_out(&p, "product-failure", &r);
        // NO DATA path 1: the workload reports its harness unhealthy (assertions would otherwise pass)
        for m in unhealthy_markers(&p) {
            let r = dry(
                &p,
                Null {
                    card_probe_healthy: true,
                    guard_end: DONE_OK.into(),
                    stdout: format!("{}  {m},\n", healthy_stdout(&p)),
                },
            );
            assert_eq!(r.outcome, Outcome::NoData, "{name}: workload-health `{m}`");
            write_out(&p, "no-data-workload", &r);
        }
        // NO DATA path 2: an unhealthy card probe before the run (the workload never starts)
        let r = dry(
            &p,
            Null {
                card_probe_healthy: false,
                guard_end: DONE_OK.into(),
                stdout: healthy_stdout(&p),
            },
        );
        assert_eq!(r.outcome, Outcome::NoData, "{name}: unhealthy pre probe");
        assert!(r.assertions.is_empty(), "{name}: workload must not start");
        write_out(&p, "no-data-probe", &r);
        // NO DATA path 3: D25 pull-back on a throttle signal (plans with on_throttle = stop; a `label` plan keeps
        // running and is only labelled, which the runner's own tests cover)
        if p.guard.on_throttle != OnThrottle::Stop {
            cases += 1;
            continue;
        }
        let r = dry(
            &p,
            Null {
                card_probe_healthy: true,
                guard_end: r#"{"kind":"PulledBack","trigger":"cpu-freq-below-max","source":"scaling_cur_freq"}"#
                    .into(),
                stdout: healthy_stdout(&p),
            },
        );
        assert_eq!(r.outcome, Outcome::NoData, "{name}: throttle pull-back");
        write_out(&p, "no-data-throttle", &r);
        cases += 1;
    }
    assert_eq!(cases, 43, "every plan exercised in every scenario");
}

/// The D35 generic-host plans (gen.py `generic_fit` and `generic_tls`, one of each per architecture) and the D36
/// `generic_authority` qualification plan (x86_64 bed only).
fn generic_plans() -> Vec<(String, RunPlan)> {
    let g: Vec<_> = plans()
        .into_iter()
        .filter(|(_, p)| p.level == Level::GenericHost)
        .collect();
    let names: Vec<&str> = g.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "d35-md-tikv-pd-fit-generic-arm64-1.plan.json",
            "d35-md-tikv-pd-fit-generic-x86_64-1.plan.json",
            "d35-md-tikv-pd-tls-generic-arm64-1.plan.json",
            "d35-md-tikv-pd-tls-generic-x86_64-1.plan.json",
            "d36-md-tikv-authority-generic-x86_64-1.plan.json"
        ],
        "fit and tls on both architectures, authority on x86_64, nothing else"
    );
    g
}

/// The generic-host plans of one `tikv-pd-fit` subcommand (`fit` or `tls`).
fn generic_plans_of(sub: &str) -> Vec<(String, RunPlan)> {
    let g: Vec<_> = generic_plans()
        .into_iter()
        .filter(|(_, p)| p.guard.workload.get(1).map(String::as_str) == Some(sub))
        .collect();
    assert_eq!(g.len(), 2, "{sub}: one plan per architecture");
    g
}

/// The pool device of a generic plan appears exactly at `guard.guard_device` and once in the workload argv, and
/// nowhere else.
fn pool_device_only_where_filled(p: &RunPlan) -> bool {
    let dev = p.guard.guard_device.clone().unwrap_or_default();
    let text = serde_json::to_string(p).unwrap();
    !dev.is_empty()
        && p.guard.workload.iter().filter(|a| **a == dev).count() == 1
        && text.matches(dev.as_str()).count() == 2
}

/// D35 phase 0a (#317): the instance-store namespace differs by bed (`nvme1n1` on i4i.2xlarge, `nvme0n1` on
/// i8g.2xlarge, where `nvme1n1` is the EBS root), so the pool device is a per-bed, per-session WINDOW value that
/// `gen.py --pool-device` fills. The check is independent of gen.py's own `--check`: the committed device appears only
/// where the fill rewrites it.
/// - PRESERVE: a fill to the arm64 bed's `/dev/nvme0n1` leaves no `nvme1n1` and still validates.
/// - DENY: a stray copy of the device elsewhere in the plan fails the check, so a fill could not be total.
#[test]
fn generic_pool_device_appears_only_where_the_fill_rewrites_it() {
    for (name, p) in generic_plans() {
        assert!(pool_device_only_where_filled(&p), "{name}");
        let old = p.guard.guard_device.clone().unwrap();
        // PRESERVE: the per-bed fill (gen.py fill_pool_device), then the plan names only the new device
        let mut f = p.clone();
        f.guard.guard_device = Some("/dev/nvme0n1".into());
        for a in &mut f.guard.workload {
            if *a == old {
                *a = "/dev/nvme0n1".into();
            }
        }
        assert!(
            !serde_json::to_string(&f).unwrap().contains(&old),
            "{name}: stale {old}"
        );
        assert!(pool_device_only_where_filled(&f), "{name}");
        validate_plan(&f, Target::OffCardDryRun).unwrap();
        // DENY: a stray copy outside guard_device/argv
        let mut stray = p.clone();
        stray.scratch_dir = format!("{}{old}", stray.scratch_dir);
        assert!(!pool_device_only_where_filled(&stray), "{name}");
    }
}

/// WP-M0-11 task 2a, generic-host row (method §4 row 2a; R-A: the card row stays open): each TLS plan is a CT-ID-24 run
/// of `tikv-pd-fit tls` on the same bed, guard, limits and target as the fit plan of its architecture, with the
/// `--generic-host` mode, the pool data root and device, and the pass, harness and host markers asserted. Only the
/// run ID, scratch directory, workload, duration and assertions differ from the fit plan.
#[test]
fn generic_tls_plans_are_the_fit_bed_with_the_tls_workload() {
    let fits = generic_plans_of("fit");
    for (name, p) in generic_plans_of("tls") {
        assert_eq!(p.ct_ids, ["CT-ID-24"], "{name}");
        let arch = if name.contains("-x86_64-") {
            "-x86_64-"
        } else {
            "-arm64-"
        };
        let (_, f) = fits
            .iter()
            .find(|(n, _)| n.contains(arch))
            .expect("a fit plan of the same architecture");
        let wl = &p.guard.workload;
        assert_eq!(
            wl,
            &[
                "./tikv-pd-fit".to_owned(),
                "tls".into(),
                p.scratch_dir.clone(),
                POOL_DATA_DIR.into(),
                p.guard.guard_device.clone().unwrap(),
                "--generic-host".into()
            ],
            "{name}"
        );
        assert_eq!(p.guard.max_duration_s, 900, "{name}");
        assert_eq!(p.guard.run_id, p.run_id, "{name}");
        // the bed is the fit plan's: everything but the run-specific fields is equal
        let strip = |x: &RunPlan| {
            let mut v = serde_json::to_value(x).unwrap();
            for k in [
                "run_id",
                "ct_ids",
                "scratch_dir",
                "assertions",
                "workload_health",
            ] {
                v.as_object_mut().unwrap().remove(k);
            }
            for k in ["run_id", "workload", "max_duration_s"] {
                v["guard"].as_object_mut().unwrap().remove(k);
            }
            v
        };
        assert_eq!(strip(&p), strip(f), "{name}: same bed as the fit plan");
        let markers: Vec<String> = p
            .assertions
            .iter()
            .filter_map(|a| match a {
                AssertionSpec::StdoutContains { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        for m in [
            "\"verdict\": \"pass\"",
            "\"harness\": \"healthy\"",
            "\"host\": \"generic-host\"",
            "\"offcard\": true",
        ] {
            assert!(markers.iter().any(|x| x == m), "{name}: {m}");
        }
        assert_eq!(
            unhealthy_markers(&p),
            ["\"verdict\": \"no-data\""],
            "{name}"
        );
    }
}

/// D35 (MASTER_PLAN §3 intent 1a; R-A, D35.4; SEAM-19 §3.28.3-§3.28.4): each generic-host plan is a CT-MD-39 (`fit`)
/// or CT-ID-24 (`tls`) run at level `generic-host` (never `real-card`), under the host guard on its pool device, with
/// the D35.4 limitations, the architecture's host class and build triple, the `--generic-host` mode, and no card path
/// anywhere. The card transport refuses it; the card plans keep the card profile.
#[test]
fn generic_host_plans_are_generic_host_runs_with_no_card_path() {
    for (name, p) in generic_plans() {
        match p.guard.workload.get(1).map(String::as_str) {
            Some("fit") => assert_eq!(p.ct_ids, ["CT-MD-39"], "{name}"),
            Some("tls") => assert_eq!(p.ct_ids, ["CT-ID-24"], "{name}"),
            // D36 S2-min-a T2: a WP-D0-14 qualification run, no CT (the CT-MD rows are real-card, SEAM-01 §3.22)
            Some("authority") => {
                assert!(p.ct_ids.is_empty(), "{name}");
                assert_eq!(p.qualifies, ["WP-D0-14"], "{name}");
            }
            other => panic!("{name}: unexpected subcommand {other:?}"),
        }
        assert_eq!(p.guard.guard_profile, GuardProfile::Host, "{name}");
        assert_eq!(
            p.guard.guard_device.as_deref(),
            Some("/dev/nvme1n1"),
            "{name}"
        );
        for d in [
            "ephemeral-instance-store",
            "crash-consistency-only",
            "colocated-processes",
            "no-encryption-at-rest",
        ] {
            assert!(p.dev_limitations.iter().any(|x| x == d), "{name}: {d}");
        }
        for d in [
            "single-card",
            "data-disk-nvme-of-host-exported",
            "thermal-guarded",
        ] {
            assert!(
                !p.dev_limitations.iter().any(|x| x == d),
                "{name}: card limitation {d}"
            );
        }
        let (class, triple) = if name.contains("-x86_64-") {
            ("generic-x86_64-nvme", "x86_64-unknown-linux-gnu")
        } else {
            ("generic-aarch64-nvme", "aarch64-unknown-linux-gnu")
        };
        let t = p
            .target
            .as_ref()
            .expect("generic plans name their host class");
        assert_eq!(t.host_class.as_deref(), Some(class), "{name}");
        assert!(t.card_model.is_none(), "{name}");
        for a in p
            .artifacts
            .iter()
            .filter(|a| a.local.starts_with("target/"))
        {
            assert!(
                a.local.contains(triple),
                "{name}: {} is not a {triple} build",
                a.local
            );
        }
        let wl = &p.guard.workload;
        assert_eq!(
            wl.last().map(String::as_str),
            Some("--generic-host"),
            "{name}"
        );
        assert!(!wl.iter().any(|a| a == "--allow-offcard-dir"), "{name}");
        let all = serde_json::to_string(&p).unwrap();
        assert!(
            !all.contains(CARD_DATA_MOUNT),
            "{name}: names the card's data mount"
        );
        assert!(
            !wl.iter()
                .any(|a| a == "/" || a.starts_with("/var/lib/nv-stx")),
            "{name}: state off the pool"
        );
        // DENY: the card transport refuses a host plan whatever its provenance; PRESERVE: the dry run accepts it
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(
            e.iter()
                .any(|m| m.contains("guard_profile `host` on the card transport")),
            "{name}: {e:?}"
        );
        validate_plan(&p, Target::OffCardDryRun).unwrap();
        // DENY: the same plan at a card level is refused (a generic run never claims card evidence, R-A)
        let mut card = p.clone();
        card.level = Level::RealCard;
        let e = validate_plan(&card, Target::OffCardDryRun).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("on a card-level run")),
            "{name}: {e:?}"
        );
    }
    // PRESERVE: every card plan keeps the card profile at a card level
    for (name, p) in plans()
        .into_iter()
        .filter(|(_, p)| p.level != Level::GenericHost)
    {
        assert_eq!(p.guard.guard_profile, GuardProfile::Card, "{name}");
        assert_eq!(p.level, Level::RealCard, "{name}");
    }
}

/// D35 R-F both halves: the committed generic plans carry no `write_cache` (it is observed on the bed, never
/// guessed), so a record assembled without the window fill is refused by the SEAM-01 validator; with the observed
/// value filled in, the same run validates.
#[test]
fn generic_record_needs_the_observed_write_cache() {
    for (name, p) in generic_plans() {
        assert!(
            p.target.as_ref().is_some_and(|t| t.write_cache.is_none()),
            "{name}: the definition must not guess write_cache"
        );
        let null = || Null {
            card_probe_healthy: true,
            guard_end: DONE_OK.into(),
            stdout: healthy_stdout(&p),
        };
        // DENY: unfilled
        let mut t = NullCard {
            s: null(),
            run_id: p.run_id.clone(),
        };
        let x = execute(
            &p,
            &mut t,
            &FixedClock,
            &|_| Ok(b"\x7fELF-dry-run".to_vec()),
        );
        let mut r = assemble(&p, &x);
        r.secrets_removed = true;
        let v = validate(&r);
        assert!(
            v.errors.iter().any(|e| e.contains("write_cache")),
            "{name}: {v:?}"
        );
        // PRESERVE: filled from the bed's observation
        assert_eq!(dry(&p, null()).outcome, Outcome::Pass, "{name}");
    }
}

/// D35 phase 0 runs the fit from `phase0.sh 0b` before the generic-host transport exists (phase 1), so the two must
/// not drift: the script's `fit` line and each generic plan agree on the data root, the pool device (the variable the
/// `classify` step admitted), the idle seconds and `--generic-host`, and the script's pool is the plan's data mount.
/// Only the binary directory differs (the runner copies binaries into `scratch_dir`; phase 0 stages them on the pool).
#[test]
fn generic_plans_match_phase0_fit_line() {
    let sh = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/d35-ec2-phase0/phase0.sh"),
    )
    .unwrap();
    let pool = sh
        .lines()
        .find_map(|l| l.strip_prefix("POOL="))
        .expect("phase0.sh sets POOL");
    assert_eq!(pool, POOL_MOUNT, "phase0.sh pool mount");
    let fit: Vec<&str> = sh
        .lines()
        .find(|l| l.trim_start().starts_with("step fit "))
        .expect("phase0.sh has a `step fit` line")
        .split_whitespace()
        .collect();
    let at = fit
        .iter()
        .position(|w| w.ends_with("/tikv-pd-fit\""))
        .expect("the fit binary");
    // "$BIN/tikv-pd-fit" fit <bin-dir> <data-root> <device> <idle-seconds> --generic-host
    let args = &fit[at + 1..];
    assert_eq!(args.first(), Some(&"fit"));
    let data_root = args[2].replace("\"$POOL", POOL_MOUNT).replace('"', "");
    let device = args[3];
    let idle = args[4];
    let mode = args[5];
    for (name, p) in generic_plans_of("fit") {
        let wl = &p.guard.workload;
        assert_eq!(wl[1], "fit", "{name}");
        assert_eq!(wl[3], data_root, "{name}: data root");
        assert_eq!(
            device, "\"$POOL_DEV\"",
            "phase0.sh passes the device classify admitted"
        );
        assert_eq!(
            wl[4],
            p.guard.guard_device.clone().unwrap(),
            "{name}: device = guard device"
        );
        assert_eq!(wl[5], idle, "{name}: idle seconds");
        assert_eq!(wl[6], mode, "{name}: mode");
        assert_eq!(
            p.guard.data_mount.as_deref(),
            Some(pool),
            "{name}: data mount"
        );
    }
}

/// D40 (operator decision, 5 November 2026; SEAM-19 INV-DEP-68, CT-DEP-88): the generators' shared file holds the XO's
/// rulings exactly as the testkit's `default_thermal_rules` (a second source written independently), and every
/// committed card-guard definition under `tests/benchmarks/` carries that margin and those rules, each with its
/// reason; no host definition carries them. A card definition without them would refuse its start on fsp01.
#[test]
fn every_card_definition_carries_the_d40_rules() {
    use nv_stx_testkit::guard::{
        RunDefinition, ThermalRequired, ThermalRule, default_thermal_required,
        default_thermal_rules,
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks");
    let shared: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("m0/card-guard-thermal.v1.json")).unwrap(),
    )
    .unwrap();
    let rules: Vec<ThermalRule> = serde_json::from_value(shared["thermal_rules"].clone()).unwrap();
    assert_eq!(
        rules,
        default_thermal_rules(),
        "the shared file and the testkit agree"
    );
    // #703 review MED: the classes D40 must watch, from a second source written independently.
    let required: Vec<ThermalRequired> =
        serde_json::from_value(shared["thermal_required"].clone()).unwrap();
    assert_eq!(
        required,
        default_thermal_required(),
        "the shared file's classes and the testkit agree"
    );
    assert_eq!(
        shared["thermal_margin_c"],
        serde_json::json!(2.0),
        "the operator's margin (q5, 2026-11-05 18:33)"
    );
    assert!(
        rules
            .iter()
            .any(|r| r.sensor == "nvme:nvme1:*" && r.reason.contains("NVMe-oF")),
        "the nvme1 exclusion with its reason"
    );
    let mut stack = vec![root];
    let (mut cards, mut hosts) = (0, 0);
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let t = std::fs::read_to_string(&p).unwrap();
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) else {
                continue;
            };
            let g = &v["guard"];
            if g["schema"] != "nv-stx.m0.card-guard.run-definition.v1" {
                continue;
            }
            let def: RunDefinition = serde_json::from_value(g.clone())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            if def.guard_profile == GuardProfile::Card {
                cards += 1;
                assert_eq!(def.thermal_margin_c, Some(2.0), "{}", p.display());
                assert_eq!(def.thermal_rules, rules, "{}", p.display());
                assert_eq!(def.thermal_required, required, "{}", p.display());
            } else {
                hosts += 1;
                assert!(
                    g.get("thermal_margin_c").is_none()
                        && g.get("thermal_rules").is_none()
                        && g.get("thermal_required").is_none(),
                    "{}: the host profile has no card sensors",
                    p.display()
                );
            }
        }
    }
    // The committed set on 5 November 2026: 34 card and 35 host definitions; a smaller count means the walk missed some.
    assert!(cards >= 34 && hosts >= 35, "cards {cards}, hosts {hosts}");
}
