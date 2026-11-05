//! D37 MinIO G1 session driver (`tests/benchmarks/d36-raw-s3/t1/card/minio_session.py`; lane nv-stx2, 5 November
//! 2026) against the stub world `tests/d37_minio_session/stubworld.py`: the card and fsp01 are stub hosts (`bash -s`
//! with stub tools first on PATH), card-guard, the MinIO wrapper, warp and the SsmSecrets tool are stubs, and every
//! stub records its argv. Nothing here reaches a card, a host, SSM or a network.
//! - **PRESERVE:** a full session gates, stages, runs every guarded run (listener, objcheck, iperf3 L and -R, the
//!   MinIO tier, the post-tier iperf3), keeps both windows on the netdev oracle, writes the summary with the EX-D0-16
//!   label, and tears down completely (scratch, data directory, and under q8 the session's own SSM parameter deleted,
//!   another session's parameter under the same prefix kept; on every stop path too). The credential
//!   reaches no argv, transcript, ledger, raw file or summary. A pending thermal marker is cleared by
//!   `thermal-clear` and the session runs; a pull-back is retried once and counts. `plan`, `rows` and `defs` run
//!   nothing.
//! - **DENY:** each gate stops before any host command (pool hold, register row, q4 ruling, pins, card-guard
//!   record, a public SF address, iperf3's port, a missing margin or one below q5's 2 °C, a capped warp flag, `lo`,
//!   an SSM prefix outside /nottracked/nv-stx, test-only keys without `MINIO_G1_TEST=1`; an SSM parameter that
//!   already has the session's name: never created over, never deleted); a pool hold on the card stops the session
//!   at its first card step.
//!   Each injection stops the session at its named check and the teardown still completes: card thermal abort (the
//!   fsp01 client is killed, the marker stays), an NVMe-oF reset (card-guard's abort, or a data-device reset line
//!   between runs) and an XFS error, during the session or earlier in the card boot (pool hold written here and on
//!   the card), a lost heartbeat, the Kingston at its cut, stale or hot at the start, a wildcard bind, an
//!   open management address, a missing guard source, survivors, a start refusal, a card that does not cool,
//!   `critical_warning`. An oracle mismatch keeps the windows out of the statistics. A teardown that cannot finish
//!   blocks the next `run` until `teardown` completes.
//! - **Oracles from the product types:** every definition the driver wrote deserialises into
//!   `nv_stx_testkit::guard::RunDefinition` and passes `validate_definition` with the operator's margin 2 and the
//!   D40 rules; every stub guard result deserialises into `GuardResult`, so the driver judges the real result shape;
//!   the driver's `REQUIRED_SOURCES` is `runner::REQUIRED_GUARD_SOURCES`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_testkit::guard::{
    GuardResult, RunDefinition, default_thermal_rules, validate_definition,
};
use nv_stx_testkit::runner::REQUIRED_GUARD_SOURCES;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SESSION: &str = "g1-test";
/// q8: the session's own SSM parameter, under /nottracked/nv-stx (the stub store keeps it at `STORE/<name>`).
const OWN_PARAM: &str = "minio-bf3-session-g1-test.txt";
const STORE: &str = "stub/shared/ssm/nottracked/nv-stx";
const LABEL: &str = "MinIO arm only; 8 cores; EX-D0-16 NOT met by this record";

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn driver() -> PathBuf {
    manifest().join("../../tests/benchmarks/d36-raw-s3/t1/card/minio_session.py")
}

fn stubworld() -> PathBuf {
    manifest().join("tests/d37_minio_session/stubworld.py")
}

struct Bed {
    dir: PathBuf,
}

impl Bed {
    fn new(name: &str, opts: Value) -> Bed {
        let dir = std::env::temp_dir().join(format!("d37s-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let st = Command::new("python3")
            .arg("-I")
            .arg(stubworld())
            .arg("build")
            .arg(&dir)
            .arg(opts.to_string())
            .status()
            .expect("HARNESS: python3 runs the stub world");
        assert!(st.success(), "HARNESS: the stub world builds");
        Bed { dir }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn driver(&self, args: &[&str], test_env: bool) -> Output {
        let mut c = Command::new("timeout");
        c.arg("300")
            .arg("python3")
            .arg("-I")
            .arg(driver())
            .args(args)
            .current_dir(&self.dir)
            .env_remove("MINIO_G1_TEST");
        if test_env {
            c.env("MINIO_G1_TEST", "1");
        }
        let out = c.output().expect("HARNESS: the driver runs");
        assert_ne!(
            out.status.code(),
            Some(124),
            "HARNESS: the driver timed out"
        );
        out
    }

    fn run(&self) -> Output {
        let cfg = self.p("config.json");
        let stub = self.p("stub");
        self.driver(
            &[
                "run",
                "--config",
                cfg.to_str().unwrap(),
                "--runner",
                "local",
                "--stub",
                stub.to_str().unwrap(),
            ],
            true,
        )
    }

    fn ledger(&self) -> Value {
        read_json(&self.p(&format!("outbox/{SESSION}/ledger.json")))
    }

    fn stop(&self) -> Option<String> {
        self.ledger()["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "stop")
            .map(|s| s["decision"].as_str().unwrap().to_owned())
    }

    fn stop_detail(&self) -> String {
        self.ledger()["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "stop")
            .map(|s| s["detail"].as_str().unwrap_or_default().to_owned())
            .unwrap_or_default()
    }

    fn calls(&self) -> Vec<Value> {
        let t = std::fs::read_to_string(self.p("stub/shared/argv.jsonl")).unwrap();
        t.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn host_calls(&self) -> usize {
        self.calls().iter().filter(|c| c["host"] != "local").count()
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+rwX")
            .arg(&self.dir)
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn read_json(p: &Path) -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "rc {:?}\nstdout {}\nstderr {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn steps(l: &Value, id: &str) -> Vec<Value> {
    l["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["id"] == id)
        .cloned()
        .collect()
}

fn files_under(d: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(d) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            files_under(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// The definitions the driver handed card-guard are the product's `RunDefinition`, valid, with the operator's margin
/// and the D40 rules; the stub results it judged are the product's `GuardResult`.
fn product_shapes(b: &Bed, ran_a_guard: bool) {
    let mut defs = Vec::new();
    files_under(&b.p("stub/shared/defs"), &mut defs);
    assert_eq!(
        !defs.is_empty(),
        ran_a_guard,
        "HARNESS: the stub card-guard saw definitions exactly when a guarded step ran"
    );
    let rules = serde_json::to_value(default_thermal_rules()).unwrap();
    for p in &defs {
        let d: RunDefinition = serde_json::from_str(&std::fs::read_to_string(p).unwrap())
            .unwrap_or_else(|e| panic!("{}: not a RunDefinition: {e}", p.display()));
        validate_definition(&d).unwrap_or_else(|e| panic!("{}: {e:?}", p.display()));
        assert_eq!(d.thermal_margin_c, Some(2.0), "{}", p.display());
        assert_eq!(serde_json::to_value(&d.thermal_rules).unwrap(), rules);
    }
    let mut res = Vec::new();
    files_under(&b.p("stub/shared/results"), &mut res);
    for p in &res {
        let _: GuardResult = serde_json::from_str(&std::fs::read_to_string(p).unwrap())
            .unwrap_or_else(|e| panic!("{}: not a GuardResult: {e}", p.display()));
    }
}

#[test]
fn preserve_a_full_session_counts_and_tears_down() {
    let b = Bed::new("full", json!({}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "complete", "{l}");
    assert_eq!(l["label"], LABEL);
    for id in [
        "gate", "access", "pre", "stage", "listener", "objcheck", "check", "post",
    ] {
        assert_eq!(steps(&l, id).len(), 1, "step {id}: {l}");
    }
    assert_eq!(steps(&l, "reentry")[0]["decision"], "none-pending");
    // the boot log's benign XFS mount lines and an nvme0 (boot SSD) line are not pool events
    assert_eq!(steps(&l, "pre.pool")[0]["decision"], "clean", "{l}");
    assert_eq!(steps(&l, "pre.kingston")[0]["decision"], "watched");
    assert_eq!(
        steps(&l, "pre.kingston")[0]["cut_mc"],
        77_850,
        "79.85 - 2 °C"
    );
    let tier: Vec<_> = steps(&l, "tier.t1");
    assert_eq!(tier.last().unwrap()["decision"], "ok", "{l}");
    let w = steps(&l, "window");
    assert_eq!(w.len(), 2);
    for x in &w {
        assert_eq!(x["verdict"], "ok", "the netdev oracle agrees: {x}");
        assert!((x["oracle_ratio"].as_f64().unwrap() - 1.0).abs() < 0.01);
    }
    assert!(steps(&l, "stop").is_empty(), "{l}");
    // every guarded run counted or ended by itself as planned
    for g in steps(&l, "guard") {
        assert_eq!(
            g["end"],
            json!({"kind": "Completed", "exit_code": 0}),
            "{g}"
        );
    }
    // heartbeats flowed: the stub guard ends a run that hears none for 2 s, and the tier run lasted longer
    let tr = read_json(&b.p("stub/shared/results/t1-minio-1.json"));
    assert!(tr["duration_s"].as_f64().unwrap() > 2.0, "{tr}");
    // every guarded run has its own run id, so the post-tier iperf3 never reuses (or overwrites) the pre-tier run's
    // definition, out_dir or result (b05; checked on the outputs, whatever the host's `install` does with an existing
    // file)
    for rid in ["t1-iperf", "t1-iperf-r", "t1-iperf-post"] {
        let r = read_json(&b.p(&format!("stub/shared/results/{rid}.json")));
        assert_eq!(r["run_id"], rid, "{r}");
    }
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    assert_eq!(s["label"], LABEL);
    assert_eq!(s["qualifies"], json!(["EX-D0-16"]));
    assert_eq!(
        s["ruling"]["q4"],
        "Operator answers, terminal /blockers, 2026-11-05 18:33"
    );
    assert_eq!(s["rows"].as_array().unwrap().len(), 1);
    assert_eq!(s["rows"][0]["n"], 2);
    // teardown: scratch, data dir and local tmp gone; the mount's known file kept; SSM pushed, then deleted (q8)
    assert!(!b.p("stub/card/home/nv-stx-run-minio-g1-test").exists());
    assert!(!b.p("stub/fsp01/home/nv-stx-run-minio-g1-test").exists());
    assert!(!b.p("mnt/minio").exists());
    assert!(b.p("mnt/.nvmeof-write-test").exists());
    assert!(!b.p("tmp/nv-stx-minio-g1-g1-test").exists());
    // q8: list (the name is new), create, then at teardown delete exactly the session's own parameter and check it is
    // gone; the other session's parameter under the same prefix is left alone
    let ssm: Vec<_> = b
        .calls()
        .into_iter()
        .filter(|c| c["tool"] == "ssm")
        .map(|c| c["argv"].clone())
        .collect();
    let verbs: Vec<_> = ssm.iter().map(|a| a[0].as_str().unwrap()).collect();
    assert_eq!(verbs, ["list", "push", "delete", "list"], "{ssm:?}");
    assert_eq!(ssm[1][1], OWN_PARAM);
    assert_eq!(
        ssm[2],
        json!([
            "delete",
            OWN_PARAM,
            "--prefix",
            "/nottracked/nv-stx",
            "--yes"
        ]),
        "exactly the session's own parameter"
    );
    assert!(!b.p(&format!("{STORE}/{OWN_PARAM}")).exists(), "deleted");
    assert!(
        b.p(&format!("{STORE}/minio-bf3-session-earlier.txt"))
            .exists(),
        "another session's parameter is never deleted"
    );
    assert_eq!(
        steps(&l, "teardown.ssm")[0]["name"],
        format!("/nottracked/nv-stx/{OWN_PARAM}")
    );
    // the credential reached no argv, transcript, ledger, raw file or summary
    let cred =
        std::fs::read_to_string(b.p(&format!("stub/shared/ssm-pushed/{OWN_PARAM}"))).unwrap();
    let pw = cred
        .lines()
        .find_map(|l| l.strip_prefix("MINIO_ROOT_PASSWORD="))
        .unwrap();
    assert_eq!(pw.len(), 40);
    let mut all = Vec::new();
    files_under(&b.p("outbox"), &mut all);
    all.push(b.p("stub/shared/argv.jsonl"));
    for p in &all {
        let t = std::fs::read(p).unwrap();
        assert!(
            !String::from_utf8_lossy(&t).contains(pw),
            "the credential is in {}",
            p.display()
        );
    }
    assert!(!String::from_utf8_lossy(&o.stdout).contains(pw));
    assert!(!String::from_utf8_lossy(&o.stderr).contains(pw));
    product_shapes(&b, true);
}

#[test]
fn the_required_sources_are_the_runners() {
    let src = std::fs::read_to_string(driver()).unwrap();
    let line = src
        .lines()
        .find(|l| l.starts_with("REQUIRED_SOURCES = "))
        .expect("the driver names its required sources");
    let list: Vec<String> =
        serde_json::from_str(line.trim_start_matches("REQUIRED_SOURCES = ")).unwrap();
    assert_eq!(list, REQUIRED_GUARD_SOURCES.to_vec());
}

#[test]
fn plan_rows_and_defs_run_nothing() {
    let b = Bed::new("plan", json!({}));
    let cfg = b.p("config.json");
    for cmd in ["plan", "rows", "defs"] {
        let o = b.driver(&[cmd, "--config", cfg.to_str().unwrap()], true);
        assert_eq!(o.status.code(), Some(0), "{cmd}: {}", text(&o));
        if cmd == "defs" {
            let defs: Vec<RunDefinition> = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(defs.len(), 2);
            for d in &defs {
                validate_definition(d).unwrap();
                assert_eq!(d.thermal_margin_c, Some(2.0));
            }
        }
        if cmd == "rows" {
            let t = String::from_utf8_lossy(&o.stdout);
            assert!(
                t.contains("R07-S1")
                    && t.contains("Operator answers, terminal /blockers, 2026-11-05 18:33")
            );
        }
    }
    assert!(b.calls().is_empty(), "nothing ran: {:?}", b.calls());
    assert!(!b.p("outbox").exists());
}

/// q5's 2 °C is the floor, not a fixed value: 2 and a larger margin are accepted and carried into every definition.
#[test]
fn preserve_the_margin_floor_accepts_2_and_more() {
    for m in [2.0, 5.0] {
        let b = Bed::new(
            &format!("margin-{m}"),
            json!({"config": {"thermal_margin_c": m}}),
        );
        let cfg = b.p("config.json");
        let o = b.driver(&["defs", "--config", cfg.to_str().unwrap()], true);
        assert_eq!(o.status.code(), Some(0), "{m}: {}", text(&o));
        let defs: Vec<RunDefinition> = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(defs.len(), 2);
        for d in &defs {
            validate_definition(d).unwrap();
            assert_eq!(d.thermal_margin_c, Some(m));
        }
        assert!(b.calls().is_empty(), "defs ran nothing");
    }
}

#[test]
fn preserve_a_pending_marker_is_cleared_then_the_session_runs() {
    let b = Bed::new("mark", json!({"marker_pending": true}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(steps(&b.ledger(), "reentry")[0]["decision"], "cleared");
    assert!(
        b.calls()
            .iter()
            .any(|c| c["tool"] == "card-guard" && c["argv"][0] == "thermal-clear")
    );
}

#[test]
fn preserve_one_pull_back_is_retried_and_counts() {
    let b = Bed::new(
        "pulled",
        json!({"modes": {"guard": {"t1-minio-1": "pulled-back:1"}}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let t: Vec<_> = steps(&l, "tier.t1")
        .iter()
        .map(|s| s["decision"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(t, ["pulled-back", "ok"], "{l}");
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    let v: Vec<_> = s["windows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["verdict"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        v.contains(&"throttled".to_owned()) && v.iter().filter(|x| *x == "ok").count() == 2,
        "{v:?}"
    );
}

#[test]
fn deny_the_gates_stop_before_any_host_command() {
    let t = |flags: &[&str]| -> Value {
        json!([{"name": "t1", "op": "put", "sizes": [1048576], "concurrency": [4], "window_s": 1, "windows": 2,
                "warmup_s": 0, "warp_flags": flags}])
    };
    let cases: Vec<(&str, Value, &str)> = vec![
        ("hold", json!({"pool_hold": true}), "gate.pool-hold"),
        ("norow", json!({"register": "no-row"}), "gate.register"),
        ("noq4", json!({"register": "no-q4"}), "gate.ruling"),
        ("pins", json!({"pins_bad": true}), "gate.pin"),
        ("rec", json!({"record_bad": true}), "gate.card-guard"),
    ];
    for (name, opts, want) in cases {
        let b = Bed::new(&format!("gate-{name}"), opts);
        let o = b.run();
        assert_eq!(o.status.code(), Some(3), "{name}: {}", text(&o));
        assert_eq!(b.stop().as_deref(), Some(want), "{name}");
        assert_eq!(b.host_calls(), 0, "{name}: {:?}", b.calls());
        assert_eq!(b.ledger()["teardown"], "complete");
    }
    // the config refusals exit 3 before an outbox exists
    let bad: Vec<(&str, Value, &str)> = vec![
        (
            "public",
            json!({"sf_card_ip": "8.8.8.8"}),
            "sf_card_ip must be a private",
        ),
        ("iperfport", json!({"port": 5201}), "not iperf3's 5201"),
        (
            "nomargin",
            json!({"thermal_margin_c": null}),
            "thermal_margin_c missing",
        ),
        (
            "negmargin",
            json!({"thermal_margin_c": -1}),
            "thermal_margin_c must be a finite number",
        ),
        // q5: the operator's margin is 2 °C; less than that is refused
        (
            "margin0",
            json!({"thermal_margin_c": 0}),
            "thermal_margin_c must be a finite number >= 2.0",
        ),
        (
            "margin1",
            json!({"thermal_margin_c": 1}),
            "thermal_margin_c must be a finite number >= 2.0",
        ),
        (
            "margin19",
            json!({"thermal_margin_c": 1.9}),
            "thermal_margin_c must be a finite number >= 2.0",
        ),
        (
            "lo",
            json!({"sf_iface": "lo"}),
            "sf_iface must be the SF netdev",
        ),
        (
            "ssmprefix",
            json!({"ssm_prefix": "/nottracked/claude-code-session-observer"}),
            "ssm_prefix must be /nottracked/nv-stx",
        ),
        (
            "capped",
            json!({"tiers": t(&["--rps-limit", "10"])}),
            "q4: no cap",
        ),
    ];
    for (name, cfg, want) in bad {
        let b = Bed::new(&format!("cfg-{name}"), json!({"config": cfg}));
        let o = b.run();
        assert_eq!(o.status.code(), Some(3), "{name}: {}", text(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(want),
            "{name}: {}",
            text(&o)
        );
        assert!(b.calls().is_empty() && !b.p("outbox").exists(), "{name}");
    }
    // without MINIO_G1_TEST=1 the test-only keys and the local runner are refused
    let b = Bed::new("notest", json!({}));
    let cfg = b.p("config.json");
    let stub = b.p("stub");
    let o = b.driver(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--runner",
            "local",
            "--stub",
            stub.to_str().unwrap(),
        ],
        false,
    );
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("is a test-only override"),
        "{}",
        text(&o)
    );
    assert!(b.calls().is_empty() && !b.p("outbox").exists());
}

/// Each injection stops the session at its named check, and the teardown still completes.
fn stops_at(name: &str, opts: Value, want: &str) -> Bed {
    let b = Bed::new(name, opts);
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{name}: {}", text(&o));
    assert_eq!(b.stop().as_deref(), Some(want), "{name}: {}", b.ledger());
    assert_eq!(b.ledger()["teardown"], "complete", "{name}: {}", b.ledger());
    assert!(
        !b.p("mnt/minio").exists(),
        "{name}: the data dir is removed"
    );
    assert!(
        !b.p("stub/card/home/nv-stx-run-minio-g1-test").exists(),
        "{name}"
    );
    // q8 on every exit path: the session's own parameter is gone, the other session's one is kept
    assert!(!b.p(&format!("{STORE}/{OWN_PARAM}")).exists(), "{name}");
    assert!(
        b.p(&format!("{STORE}/minio-bf3-session-earlier.txt"))
            .exists(),
        "{name}"
    );
    product_shapes(&b, !want.starts_with("pre."));
    b
}

/// q8: a parameter that already has this session's name belongs to someone else. The driver refuses before creating
/// anything, and the teardown deletes nothing.
#[test]
fn deny_an_existing_parameter_name_is_never_created_over_or_deleted() {
    let b = Bed::new("ssmsame", json!({"ssm_same_exists": true}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(b.stop().as_deref(), Some("local.ssm-exists"), "{l}");
    assert_eq!(l["teardown"], "complete", "{l}");
    let verbs: Vec<_> = b
        .calls()
        .into_iter()
        .filter(|c| c["tool"] == "ssm")
        .map(|c| c["argv"][0].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(verbs, ["list"], "no push, no delete");
    let kept = std::fs::read_to_string(b.p(&format!("{STORE}/{OWN_PARAM}"))).unwrap();
    assert!(
        kept.contains("MINIO_ROOT_USER=earlier"),
        "untouched: {kept}"
    );
    for id in ["access", "pre", "stage"] {
        assert!(
            steps(&l, id).is_empty(),
            "the session stopped before {id}: {l}"
        );
    }
}

/// One 10 s window, so an injection fired 1-2 s into the MinIO run (and the 4 s stale bound after it) lands inside it.
fn long_window() -> Value {
    json!([{"name": "t1", "op": "put", "sizes": [1048576], "concurrency": [4], "window_s": 10, "windows": 1,
            "warmup_s": 0}])
}

#[test]
fn deny_a_card_thermal_abort_kills_the_client_and_keeps_the_marker() {
    let b = stops_at(
        "thermal",
        json!({"modes": {"guard": {"t1-minio-1": "thermal-abort:2"}}, "config": {"tiers": long_window()}}),
        "guard.thermal-abort",
    );
    assert!(
        b.p("stub/shared/client-killed").exists(),
        "the fsp01 warp client was killed"
    );
    assert!(
        b.p("stub/card/home/.local/state/nv-stx-card-guard/thermal-abort.json")
            .exists(),
        "the driver never removes the re-entry marker"
    );
}

/// q4: a pool event writes the hold here and on the card, and every later session waits for the operator. Events:
/// card-guard's NVMe-oF reset abort; an XFS error or an NVMe-oF reset of the data device seen between guarded runs;
/// either one earlier in this card boot (before the session started: the step-2 boot-wide scan, before staging).
#[test]
fn deny_pool_events_write_the_hold_and_the_next_session_waits() {
    for (name, opts, guarded) in [
        (
            "pool",
            json!({"modes": {"guard": {"listener": "pool:0"}}}),
            true,
        ),
        ("xfs", json!({"klog_xfs": true}), true),
        ("reset", json!({"klog_reset": true}), true),
        ("bootxfs", json!({"klog_boot": "xfs"}), false),
        ("bootreset", json!({"klog_boot": "reset"}), false),
    ] {
        let b = if guarded {
            stops_at(name, opts, "pool.hold")
        } else {
            let b = Bed::new(name, opts);
            let o = b.run();
            assert_eq!(o.status.code(), Some(3), "{name}: {}", text(&o));
            let l = b.ledger();
            assert_eq!(b.stop().as_deref(), Some("pool.hold"), "{name}: {l}");
            assert!(steps(&l, "stage").is_empty(), "{name}: nothing staged: {l}");
            assert_eq!(l["teardown"], "complete", "{name}: {l}");
            product_shapes(&b, false);
            b
        };
        let card = read_json(&b.p("stub/card/home/.local/state/nv-stx-d37/pool-hold.json"));
        assert_eq!(card["session_id"], SESSION, "{name}: the card keeps a copy");
        assert!(
            b.stop_detail().contains("tell the XO and the operator"),
            "{name}"
        );
        // the next session (its own id and register row) stops at the hold before any host command
        let mut c = read_json(&b.p("config.json"));
        c["session_id"] = json!("g1-next");
        std::fs::write(b.p("config.json"), c.to_string()).unwrap();
        let mut reg = std::fs::read_to_string(b.p("register.md")).unwrap();
        reg.push_str(
            "| 2026-11-05 | nv-stx2 | R07-S1 (R07, q1) | session g1-next; Operator answers, terminal /blockers, \
             2026-11-05 18:33 | teardown | - |\n",
        );
        std::fs::write(b.p("register.md"), reg).unwrap();
        let n = b.host_calls();
        let o = b.run();
        assert_eq!(o.status.code(), Some(3), "{name}: {}", text(&o));
        let l = read_json(&b.p("outbox/g1-next/ledger.json"));
        assert_eq!(
            steps(&l, "stop")[0]["decision"],
            "gate.pool-hold",
            "{name}: {l}"
        );
        assert_eq!(b.host_calls(), n, "{name}: the held session ran nothing");
        let h = read_json(&b.p("pool-hold.json"));
        assert_eq!(h["session_id"], SESSION, "{name}");
        assert!(
            h["clear"]
                .as_str()
                .unwrap()
                .contains("operator confirms the pool")
        );
    }
}

/// A hold on the card (left by a session from another checkout or account) stops this session at its first card step,
/// with no local hold file: nothing is staged and no guarded run starts.
#[test]
fn deny_a_card_side_pool_hold_without_a_local_one() {
    let b = Bed::new("cardhold", json!({"card_hold": true}));
    assert!(!b.p("pool-hold.json").exists(), "HARNESS: no local hold");
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(b.stop().as_deref(), Some("gate.pool-hold"), "{l}");
    assert!(steps(&l, "stage").is_empty(), "{l}");
    assert!(
        steps(&l, "pre.pool").is_empty(),
        "the boot scan never ran: {l}"
    );
    assert_eq!(l["teardown"], "complete", "{l}");
    product_shapes(&b, false);
    // the driver never removes the card's hold
    assert!(
        b.p("stub/card/home/.local/state/nv-stx-d37/pool-hold.json")
            .exists()
    );
}

#[test]
fn deny_guard_and_listener_injections_stop_at_their_check() {
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "hb",
            json!({"modes": {"health_delay_s": 3}, "config": {"heartbeat_every_s": 3}}),
            "guard.HeartbeatLost",
        ),
        // the guard's stdin breaks while it runs on (it ends Completed): a failed heartbeat write still stops. The
        // MinIO tier run with one 10 s window, so heartbeats are written after the break on any machine
        (
            "hbwrite",
            json!({"modes": {"guard": {"t1-minio-1": "stdin-closed:0"}}, "config": {"tiers": long_window()}}),
            "guard.heartbeat",
        ),
        (
            "wildcard",
            json!({"modes": {"wildcard": true}}),
            "listener.wildcard",
        ),
        (
            "open",
            json!({"modes": {"open": ["10.99.1.2"]}}),
            "listener.open:10.99.1.2",
        ),
        (
            "srcbad",
            json!({"modes": {"guard": {"listener": "sources-bad"}}}),
            "guard.sources",
        ),
        (
            "surv",
            json!({"modes": {"guard": {"objcheck-1": "survivors"}}}),
            "guard.survivors",
        ),
        (
            "startref",
            json!({"modes": {"guard": {"listener": "start-refused"}}}),
            "guard.thermal-abort",
        ),
        (
            "marknot",
            json!({"marker_pending": true, "modes": {"clear": "no"}}),
            "reentry.not-cleared",
        ),
        (
            "cw",
            json!({"modes": {"critical_warning": 4}}),
            "pre.critical-warning",
        ),
    ];
    std::thread::scope(|s| {
        for (name, opts, want) in cases {
            s.spawn(move || {
                stops_at(name, opts, want);
            });
        }
    });
}

#[test]
fn deny_the_host_kingston_watch() {
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "khot",
            json!({"modes": {"guard": {"t1-minio-1": "kingston-hot:1"}}, "config": {"tiers": long_window()}}),
            "guard.host-thermal-abort",
        ),
        (
            "kstale",
            json!({"modes": {"guard": {"t1-minio-1": "kingston-stale:1"}}, "config": {"tiers": long_window()}}),
            "guard.host-thermal-stale",
        ),
        (
            "khotstart",
            json!({"kingston_start_hot": true}),
            "pre.kingston-at-start",
        ),
    ];
    std::thread::scope(|s| {
        for (name, opts, want) in cases {
            s.spawn(move || {
                stops_at(name, opts, want);
            });
        }
    });
}

#[test]
fn deny_an_oracle_mismatch_keeps_the_windows_out_of_the_statistics() {
    let b = Bed::new("oracle", json!({"modes": {"oracle_scale": 0.5}}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let w = steps(&b.ledger(), "window");
    assert_eq!(w.len(), 2);
    for x in &w {
        assert_eq!(x["verdict"], "nodata-oracle", "{x}");
    }
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    assert!(s["rows"].as_array().unwrap().is_empty(), "{s}");
}

#[test]
fn deny_an_incomplete_teardown_blocks_the_next_run() {
    let b = Bed::new("torn", json!({"known_file": false}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "incomplete");
    assert_eq!(l["teardown_problems"], json!(["card-listeners-or-mount"]));
    let n = b.calls().len();
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("has no complete teardown"),
        "{}",
        text(&o)
    );
    assert_eq!(b.calls().len(), n, "the refused run called nothing");
    std::fs::write(b.p("mnt/.nvmeof-write-test"), "known\n").unwrap();
    let cfg = b.p("config.json");
    let stub = b.p("stub");
    let ob = b.p(&format!("outbox/{SESSION}"));
    let o = b.driver(
        &[
            "teardown",
            "--config",
            cfg.to_str().unwrap(),
            "--outbox",
            ob.to_str().unwrap(),
            "--runner",
            "local",
            "--stub",
            stub.to_str().unwrap(),
        ],
        true,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(b.ledger()["teardown"], "complete");
}
