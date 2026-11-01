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

use nv_stx_testkit::evidence::{Outcome, RunRecord, validate};
use nv_stx_testkit::guard::{OnThrottle, validate_definition};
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

const KNOWN_MARKERS: &[&str] = &[
    "\"verdict\": \"ok\"",
    "\"verdict\": \"no-data\"",
    "\"offcard\": false",
    "\"harness\": \"healthy\"",
    "\"harness\": \"unhealthy\"",
    "\"durable\": true",
    "\"durable\": false",
    // with the trailing comma, so `1` never matches 10..19 (probe test fault_hook_suppresses_receipts_...)
    "\"poisoned_segments\": 0,",
    "\"poisoned_segments\": 1,",
    "nv-stx-versions-ok",
    "nv-stx-ldd-ok",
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
    assert_eq!(v.len(), 8, "plan set changed or missing (gen.py --check)");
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
            // A healthy card's guard reads every required source (runner::REQUIRED_GUARD_SOURCES; fsp01 in windows 4-5).
            r#"{{"schema":"nv-stx.m0.card-guard.result.v1","run_id":"{run_id}","end":{},"labels":[],"duration_s":1.0,"sources":{{"kernel-log":"ok","nvme-smart-log":"ok","pressure":"ok","devlink":"ok","units":"ok"}},"survivors":[],"units_stopped":{{}},"memory_locked":true,"privileged_sampler_exited":true,"fixture_root":null,"last_samples":[]}}"#,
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

fn dry(p: &RunPlan, s: Null) -> RunRecord {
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
            assert_eq!(
                p.guard.data_mount.as_deref(),
                Some("/mnt/kingston1tb"),
                "{name}"
            );
            // window 3: the mount root is root-owned and runs execute as `ubuntu`, so every data path is the
            // pre-created working directory (R05), never the mount root itself
            let data_args: Vec<&String> = p
                .guard
                .workload
                .iter()
                .filter(|a| a.starts_with("/mnt/kingston1tb"))
                .collect();
            assert!(!data_args.is_empty(), "{name}: data root is the data disk");
            for a in data_args {
                assert!(
                    a == DATA_DIR || a.starts_with(&format!("{DATA_DIR}/")),
                    "{name}: `{a}` is outside {DATA_DIR} (the mount root is not writable for the run user)"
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
    assert_eq!(cases, 8, "every plan exercised in every scenario");
}
