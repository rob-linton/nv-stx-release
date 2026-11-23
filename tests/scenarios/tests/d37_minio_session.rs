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
//!   blocks the next `run` until `teardown` completes. Write-back that does not settle before an iperf3 run makes the
//!   tier NoData (the settle gate, PUT re-run plan 2(a)-(c), 7 November 2026; PRESERVE: it settles on a quiet card
//!   and the 1 Hz samples are kept for every iperf3 run).
//! - **The nv-stx arm (`arm: nvstx`):** PRESERVE a full session with the decided label and comparison note, the bed
//!   secrets read by name, the flat kit, the fsp01 hosts line added and removed, warp by the S3 name, both arm
//!   directories removed, the lb stderr and storage's spool kept in `keep/` (plan 1(b)); DENY a wildcard lb, a storage TCP row and a PD row off loopback at `listener.*`, and a TiKV
//!   binary that is not the pin at the gate.
//! - **The receive-side sampler (`card_netcpu`, XO 8 Nov 2026):** PRESERVE absent = no sampler; `{}` = one per iperf3
//!   reading and measured window, reads only under `$R`, no sudo; the digest on a hand-computed fixture. DENY an
//!   unknown member; unavailable, cut or garbled text gives nulls, never 0 or an exception.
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
        // 600 s: a full stub session runs 71-101 s, but under builder load 6 of 34 saved runs took 125-290 s and one
        // took 302.8 s, past the old 300 s limit (exit 124, a red train run on a harness limit; XO, 17 Nov 2026)
        let mut c = Command::new("timeout");
        c.arg("600")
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

    fn teardown(&self) -> Output {
        let cfg = self.p("config.json");
        let stub = self.p("stub");
        let ob = self.p(&format!("outbox/{SESSION}"));
        self.driver(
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
        )
    }

    /// The Kingston watch's `lost` steps as (run id, mechanism).
    fn kingston_lost(&self) -> Vec<(String, String)> {
        steps(&self.ledger(), "kingston")
            .iter()
            .map(|s| {
                (
                    s["run_id"].as_str().unwrap().to_owned(),
                    s["mechanism"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// Whether a stub tool logged a call whose name is `tool` (an injection's own log line).
    fn logged(&self, tool: &str) -> bool {
        self.calls().iter().any(|c| c["tool"] == tool)
    }

    fn resources(&self) -> Vec<String> {
        self.ledger()["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap().to_owned())
            .collect()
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

/// The definitions the driver handed card-guard are the product's `RunDefinition`, valid, with the bed config's margin
/// (2, q5's, unless the case sets a larger one) and the D40 rules; the stub results it judged are the product's
/// `GuardResult`.
fn product_shapes(b: &Bed, ran_a_guard: bool) {
    let mut defs = Vec::new();
    files_under(&b.p("stub/shared/defs"), &mut defs);
    assert_eq!(
        !defs.is_empty(),
        ran_a_guard,
        "HARNESS: the stub card-guard saw definitions exactly when a guarded step ran"
    );
    let margin = read_json(&b.p("config.json"))["thermal_margin_c"]
        .as_f64()
        .expect("HARNESS: the bed config has a margin");
    let rules = serde_json::to_value(default_thermal_rules()).unwrap();
    for p in &defs {
        let d: RunDefinition = serde_json::from_str(&std::fs::read_to_string(p).unwrap())
            .unwrap_or_else(|e| panic!("{}: not a RunDefinition: {e}", p.display()));
        validate_definition(&d).unwrap_or_else(|e| panic!("{}: {e:?}", p.display()));
        assert_eq!(d.thermal_margin_c, Some(margin), "{}", p.display());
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
    // the card's `sync` (the settle gate's and the drop-caches step's) is the stub card's, never the test host's
    // (u238: under three overlapping gates every settle timed out at its 240 s script bound)
    assert!(b.logged("sync"), "the stub card's sync was not called: {l}");
    assert_eq!(l["label"], LABEL);
    for id in [
        "gate", "access", "pre", "stage", "listener", "objcheck", "check", "post",
    ] {
        assert_eq!(steps(&l, id).len(), 1, "step {id}: {l}");
    }
    assert_eq!(steps(&l, "reentry")[0]["decision"], "none-pending");
    // grub.cfg is root-only in the stub as on the card (0600 root): the 8-core check read it through sudo
    let grubcfg_reads =
        std::fs::read_to_string(b.p("stub/shared/sudo-grubcfg")).unwrap_or_default();
    assert!(
        grubcfg_reads.trim().parse::<u32>().unwrap_or(0) >= 1,
        "grub.cfg was never read through sudo"
    );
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
    // warp's whole output is kept (row 138: the 4000-byte tail could not name the failing call): every warp run's
    // tail file has a `.full.txt` twin holding the head that the tail lost
    let raw = b.p(&format!("outbox/{SESSION}/raw"));
    let tails: Vec<_> = std::fs::read_dir(&raw)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        // a warp run's tail is warp-<tier>-<op>-<size>-c<conc>-<kind>.txt; warp-<verb>-help.txt is the staged --help
        .filter(|n| {
            n.starts_with("warp-")
                && n.ends_with(".txt")
                && !n.ends_with(".full.txt")
                && !n.ends_with("-help.txt")
        })
        .collect();
    assert!(!tails.is_empty(), "no warp run in {raw:?}");
    for t in &tails {
        let tail = std::fs::read_to_string(raw.join(t)).unwrap();
        let full =
            std::fs::read_to_string(raw.join(t.replace(".txt", ".full.txt"))).unwrap_or_default();
        assert!(!tail.contains("STUB-DEBUG-HEAD"), "{t}: the tail is cut");
        assert!(
            full.starts_with("STUB-DEBUG-HEAD") && full.ends_with(&tail),
            "{t}: full output not kept"
        );
    }
    assert!(
        !l["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["id"].as_str().unwrap_or("").ends_with(".full-output")),
        "{l}"
    );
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
    // L pre and post are each the median of 3 readings (XO ruling, 7 Nov 2026), R one reading: seven runs
    for rid in [
        "t1-iperf",
        "t1-iperf-pre-b",
        "t1-iperf-pre-c",
        "t1-iperf-r",
        "t1-iperf-post",
        "t1-iperf-post-b",
        "t1-iperf-post-c",
    ] {
        let r = read_json(&b.p(&format!("stub/shared/results/{rid}.json")));
        assert_eq!(r["run_id"], rid, "{r}");
        // the write-back settle gate ran before each iperf3 run and settled on the quiet stub card; the 1 Hz samples
        // were taken through the run (plan 2(a)-(c))
        let st = std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/{rid}-settle.txt")))
            .unwrap();
        assert!(st.contains("dirty_writeback_kB=120 write_B=0"), "{st}");
        assert!(st.lines().any(|x| x == "settled=yes"), "{st}");
        let wb =
            std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/{rid}-wb.txt"))).unwrap();
        assert!(
            wb.lines().filter(|x| x.starts_with("t=")).count() >= 5,
            "{wb}"
        );
    }
    let settle: Vec<_> = steps(&l, "iperf.settle");
    assert_eq!(settle.len(), 7, "{l}");
    // the tier's L is the median of its 3 readings, and the readings are kept beside it
    let lpre = &steps(&l, "tier.t1.L")[0];
    let samples: Vec<f64> = lpre["L_samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_f64().unwrap())
        .collect();
    let mut sorted = samples.clone();
    sorted.sort_by(f64::total_cmp);
    assert_eq!(
        (samples.len(), lpre["L"].as_f64().unwrap()),
        (3, sorted[1]),
        "{lpre}"
    );
    assert_eq!(steps(&l, "tier.t1.L-post").len(), 1, "{l}");
    assert!(
        settle
            .iter()
            .all(|s| s["decision"] == "ok" && s["samples"] == 10),
        "{settle:?}"
    );
    // Addendum C. The stage list holds s3obj.py beside objcheck.py and the iperf3 launcher, whose PID file is in the
    // ledger before each iperf3 run (C4, C5)
    let stage = &steps(&l, "stage")[0]["card"];
    for f in ["objcheck.py", "s3obj.py", "bin/iperf3-pid"] {
        assert!(
            stage.as_array().unwrap().contains(&json!(f)),
            "{f}: {stage}"
        );
    }
    assert_eq!(
        b.resources().iter().filter(|k| *k == "iperf-pid").count(),
        7,
        "{l}"
    );
    // the step-2 reads (C3): T1 growth at the 1 s boundary passes, both management routes resolve
    let pre = &steps(&l, "pre")[0];
    assert_eq!(pre["t1_growth_s"], 1.0, "{pre}");
    assert_eq!(
        pre["routes"],
        json!({"10.99.100.2": "tmfifo_net0", "10.99.1.2": "eno1"})
    );
    assert!(
        b.p(&format!("outbox/{SESSION}/raw/route-host.txt"))
            .exists()
    );
    // the listener delta (C2, q12): the card's wildcard sshd rows are baseline; the three new rows are MinIO's SF bind
    // and its own 127.0.0.1 and [::1] rows of the port, all by MinIO's pid
    let ls = &steps(&l, "listener")[0];
    assert!(
        ls["baseline"]
            .as_array()
            .unwrap()
            .contains(&json!("0.0.0.0:22")),
        "{ls}"
    );
    let delta: Vec<&str> = ls["delta"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(delta.len(), 3, "{ls}");
    assert_eq!(
        ls["loopback"],
        json!(["127.0.0.1:9000", "[::1]:9000"]),
        "{ls}"
    );
    // the raw read, against the pid the stub MinIO wrote: exactly the three approved rows, each by that pid alone, and
    // no UDP socket of that pid
    let raw =
        std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/listener-ss.txt"))).unwrap();
    let mut parts = raw.split("--\n");
    let pid = parts.next().unwrap().trim().to_owned();
    let tcp = parts.next().unwrap();
    let udp = parts.next().unwrap_or_default();
    for local in ["10.99.98.2:9000 ", "127.0.0.1:9000 ", "[::1]:9000 "] {
        let hits: Vec<&str> = tcp.lines().filter(|ln| ln.contains(local)).collect();
        assert_eq!(hits.len(), 1, "{local}: {raw}");
        assert_eq!(hits[0].matches("pid=").count(), 1, "{local}: {raw}");
        assert!(hits[0].contains(&format!("pid={pid},")), "{local}: {raw}");
        assert!(delta.contains(&hits[0]), "{local}: {ls}");
    }
    assert!(!udp.contains(&format!("pid={pid},")), "{raw}");
    // the two positive loopback probes ran on the card (from the stub's own call log, not the driver's), and the
    // management probes from fsp01
    let probes: Vec<(String, String)> = b
        .calls()
        .iter()
        .filter(|c| c["tool"] == "curl" && c["argv"].as_array().unwrap().contains(&json!("-k")))
        .map(|c| {
            let url = c["argv"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a.as_str().unwrap().starts_with("https://"))
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned();
            (c["host"].as_str().unwrap().to_owned(), url)
        })
        .collect();
    for url in ["https://127.0.0.1:9000/", "https://[::1]:9000/"] {
        assert!(
            probes.contains(&("card".to_owned(), url.to_owned())),
            "{url}: {probes:?}"
        );
    }
    assert!(
        probes.contains(&("fsp01".to_owned(), "https://10.99.1.2:9000/".to_owned())),
        "{probes:?}"
    );
    // the Kingston watch never reported itself lost over seven watched runs that ended normally (C1)
    assert!(b.kingston_lost().is_empty(), "{l}");
    // health after the tier's last window (C7), the mid-session snapshot recorded with its expected reasons and
    // deciding nothing (C4), every MinIO run's wrapper record read and not in test mode (C5)
    assert_eq!(steps(&l, "tier.t1.health")[0]["decision"], "ok");
    let ps = &steps(&l, "post.snapshot")[0];
    assert_eq!(ps["decision"], "recorded");
    assert_eq!(
        ps["reasons"],
        json!(["scratch:1", "mount-root-extra:minio"])
    );
    for rid in ["listener", "objcheck-1", "objcheck-2", "t1-minio-1"] {
        let w = read_json(&b.p(&format!("outbox/{SESSION}/raw/wrapper-{rid}.json.raw")));
        assert_eq!(w["test_mode"], false, "{rid}: {w}");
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
    // Addendum D. X11: with no fio configured, the summary says the media ceiling was not measured
    assert_eq!(
        s["media_ceiling"],
        json!({"measured": false, "why": "no fio configured"}),
        "{s}"
    );
    // X12: warp's put and get help, captured on fsp01 at stage.host into raw/, recorded and deciding nothing
    for verb in ["put", "get"] {
        let h = std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/warp-{verb}-help.txt")))
            .unwrap_or_else(|e| panic!("raw/warp-{verb}-help.txt: {e}"));
        assert!(
            h.contains(&format!("warp {verb} "))
                && h.contains("--obj.size")
                && h.contains("--concurrent"),
            "{verb}: {h}"
        );
        assert!(h.trim_end().ends_with("rc=0"), "{verb}: {h}");
    }
    let wh = &steps(&l, "stage.warp-help")[0];
    assert_eq!(wh["decision"], "recorded", "{wh}");
    assert_eq!(wh["put"]["rc"], 0, "{wh}");
    // X2: the floor and its formula, and both ends' readings (the judged /proc/self/limits value and the `ulimit -Hn`
    // builtin, recorded) in raw/nofile.json
    let nf = read_json(&b.p(&format!("outbox/{SESSION}/raw/nofile.json")));
    assert_eq!(nf["floor"], 1088, "1024 + 16 x 4: {nf}");
    assert_eq!(nf["max_concurrency"], 4, "{nf}");
    assert_eq!(nf["formula"], "1024 + 16 x max concurrency", "{nf}");
    for host in ["card", "fsp01"] {
        assert_eq!(nf[host]["proc_limits_hard"], 1_048_576, "{host}: {nf}");
        let u = nf[host]["ulimit_Hn"].as_str().unwrap_or_default();
        assert!(
            u == "unlimited" || (!u.is_empty() && u.bytes().all(|c| c.is_ascii_digit())),
            "{host}: ulimit -Hn read {u:?}: {nf}"
        );
    }
    // X5: the iperf3 launcher's sha256 (the staged bytes, hashed here by sha256sum: the stub's launcher) and its exec
    // target, the target as found on the card, and the driver's own launcher text
    let il = read_json(&b.p(&format!("outbox/{SESSION}/raw/iperf3-launcher.json")));
    assert_eq!(il["staged_as"], "bin/iperf3-pid", "{il}");
    assert_eq!(
        il["sha256"],
        sha256sum(&b.p("stub/card/stage/iperf3-pid")),
        "{il}"
    );
    assert_eq!(
        il["staged_is_driver_text"], false,
        "the stub's launcher was staged: {il}"
    );
    assert_eq!(il["exec_target"], "/usr/bin/iperf3", "{il}");
    let (text_sha, target, execs) = driver_launcher();
    assert_eq!(il["driver_text_sha256"], text_sha, "{il}");
    assert_eq!(target, "/usr/bin/iperf3");
    assert!(execs, "the driver's launcher execs its recorded target");
    assert_eq!(
        il["target_on_card"]["sha256"],
        sha256sum(&b.p("stub/card/root/usr/bin/iperf3")),
        "{il}"
    );
    assert_eq!(il["target_on_card"]["realpath"], "/usr/bin/iperf3", "{il}");
    product_shapes(&b, true);
}

/// The sha256 of a file by `sha256sum` (an oracle independent of the driver's hashing).
fn sha256sum(p: &Path) -> String {
    let o = Command::new("sha256sum")
        .arg(p)
        .output()
        .expect("HARNESS: sha256sum runs");
    assert!(o.status.success(), "HARNESS: sha256sum {}", p.display());
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

/// The u2296 flake (22 Nov): a stub client SIGTERMed while it updates a counter file (the driver's `kill_clients` after a
/// pull-back) must leave the file's old text, never a truncated file the driver's next read finds empty. The kill is
/// injected deterministically inside the update (after the new text's file is opened, where the old in-place rewrite
/// had already truncated the counter); `netdev_add`, `rdma_add` and `disk_add` all write through this one helper.
#[test]
fn stub_counters_survive_a_kill_mid_update() {
    let dir = std::env::temp_dir().join(format!("d37s-{}-counters", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    let code = format!(
        "import os, sys\nsys.path.insert(0, {sw:?})\nimport stubworld as s\n\
         p = os.path.join(s.shared(), 'c')\nopen(p, 'w').write('1 2\\n')\n\
         def killed(text):\n    raise SystemExit(143)\n\
         try:\n    s.update_counters(p, killed)\nexcept SystemExit:\n    pass\n\
         assert open(p).read() == '1 2\\n', repr(open(p).read())\n\
         s.update_counters(p, lambda text: '3 4\\n')\nassert open(p).read() == '3 4\\n'\nprint('ok')\n",
        sw = stubworld().parent().unwrap().to_str().unwrap()
    );
    let o = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(code)
        .env("MINIO_G1_STUB", dir.join("card"))
        .output()
        .expect("HARNESS: python3 runs");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(o.status.success() && o.stdout == b"ok\n", "{}", text(&o));
}

/// The driver's own iperf3 launcher: (sha256 of its text, `IPERF3_TARGET`, whether the text execs that target).
fn driver_launcher() -> (String, String, bool) {
    let dir = driver().parent().unwrap().to_owned();
    let code = format!(
        "import hashlib, json, sys\nsys.path.insert(0, {dir:?})\nimport minio_session as m\n\
         print(json.dumps([hashlib.sha256(m.IPERF3_LAUNCHER.encode()).hexdigest(), m.IPERF3_TARGET, \
         ('exec ' + m.IPERF3_TARGET + ' ') in m.IPERF3_LAUNCHER]))\n",
        dir = dir.to_str().unwrap()
    );
    let o = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(code)
        .output()
        .expect("HARNESS: python3 runs");
    assert!(o.status.success(), "{}", text(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    (
        v[0].as_str().unwrap().to_owned(),
        v[1].as_str().unwrap().to_owned(),
        v[2].as_bool().unwrap(),
    )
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

fn scored_windows(l: &Value) -> Vec<Value> {
    steps(l, "window")
        .into_iter()
        .filter(|s| s["decision"] != "populate" && s["decision"] != "warmup")
        .collect()
}

fn get_tier() -> serde_json::Value {
    json!([{"name": "g1", "op": "get", "sizes": [1048576], "concurrency": [4], "window_s": 1, "windows": 2,
            "warmup_s": 0, "warp_flags": ["--objects", "8"]}])
}

/// XO order (6 Nov 2026): a GET window reads the disk. The population is one `--noclear` upload, the page cache is
/// dropped before every scored window, each window reads the population with `--list-existing`, and a window whose
/// data device read its bytes counts, with its disk read recorded.
#[test]
fn preserve_a_get_window_that_reads_the_disk_counts() {
    let b = Bed::new("get-disk", json!({"config": {"tiers": get_tier()}}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let scored: Vec<_> = scored_windows(&l);
    assert_eq!(scored.len(), 2, "{l}");
    for s in &scored {
        assert!(s["decision"].as_str().unwrap().starts_with("ok"), "{s}");
        assert_eq!(s["caches_dropped"], true, "{s}");
        assert!(s["disk_read_B"].as_f64().unwrap() > 0.0, "{s}");
    }
    let flags: Vec<_> = b
        .calls()
        .into_iter()
        .filter(|c| c["tool"] == "warp_flags")
        .collect();
    assert!(
        flags
            .iter()
            .any(|c| c["argv"] == json!(["get", "--objects", "--noclear"])),
        "{flags:?}"
    );
    assert_eq!(
        flags
            .iter()
            .filter(|c| c["argv"] == json!(["get", "--list-existing", "--noclear"]))
            .count(),
        2
    );
}

/// The other half: a GET window served from the page cache (the data device read nothing) is NoData, never a result.
#[test]
fn deny_a_get_window_served_from_the_page_cache() {
    let b = Bed::new(
        "get-cached",
        json!({"config": {"tiers": get_tier()}, "modes": {"cached_get": true}}),
    );
    let _ = b.run();
    let l = b.ledger();
    let scored = scored_windows(&l);
    assert_eq!(scored.len(), 2, "{l}");
    for s in &scored {
        assert_eq!(s["decision"], "nodata-cached", "{s}");
    }
}

/// card_sudo has no default: a config without it, or with a value outside all/reads/none, is refused before any host
/// command, so no session uses card-side sudo unless its config says so (operator q17).
#[test]
fn deny_a_missing_or_unknown_card_sudo() {
    for (tag, v) in [("absent", serde_json::Value::Null), ("bad", json!("yes"))] {
        let b = Bed::new(&format!("sudo-{tag}"), json!({"config": {"card_sudo": v}}));
        let cfg = b.p("config.json");
        let o = b.driver(&["defs", "--config", cfg.to_str().unwrap()], true);
        assert_ne!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        assert!(text(&o).contains("card_sudo"), "{tag}: {}", text(&o));
        assert!(b.calls().is_empty(), "{tag}: nothing ran");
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
            json!({"sf_card_ip": "192.0.2.10"}),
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
        // warp --full drops the "Report: PUT." line parse_warp reads (xfscap2, 10 November 2026)
        (
            "full",
            json!({"tiers": t(&["--noclear", "--full"])}),
            "warp_flags carry no --full",
        ),
        (
            "fulleq",
            json!({"tiers": t(&["--full=true"])}),
            "warp_flags carry no --full",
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

/// A starved card-guard, deterministically (the d37 flake's second path, XO ruling (a); u238's own failures were the
/// settle timeouts): a guard loop descheduled until its workload has ended still fires its injection, so the session
/// stops at it; the wall-clock order read the workload's end first and reported Completed (driver rc 0).
#[test]
fn deny_a_guard_descheduled_past_the_workload_end_still_stops_at_its_injection() {
    stops_at(
        "thermal-stalled",
        json!({"modes": {"guard": {"t1-minio-1": "thermal-abort:2"}, "guard_stall": {"t1-minio-1": true}},
               "config": {"tiers": long_window()}}),
        "guard.thermal-abort",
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
        // Heat on both sides of one run (round-2 gates HIGH): the Kingston at its cut stops the host side, then the
        // card pulls back. The host stop wins: the session ends `host-thermal-abort` and never retries the tier
        // with the host watch already spent.
        s.spawn(|| {
            let b = stops_at(
                "khotpb",
                json!({"modes": {"guard": {"t1-minio-1": "kingston-hot-pulled-back:1"}},
                       "config": {"tiers": long_window()}}),
                "guard.host-thermal-abort",
            );
            // The injection fired: the run's guard really ended `PulledBack` (after the host stop's marker).
            let l = b.ledger();
            assert!(
                steps(&l, "guard")
                    .iter()
                    .any(|g| g["run_id"] == "t1-minio-1" && g["decision"] == "PulledBack"),
                "{l}"
            );
            assert!(
                !b.p("stub/shared/defs/t1-minio-2.json").exists(),
                "no retry after a host stop: {l}"
            );
        });
        // A silent watcher is caught inside the window by the stale layer, not only by the end check after
        // the run (mutant b55: the in-run stale check disabled still stops the session, at the end).
        s.spawn(|| {
            let b = stops_at(
                "kstale",
                json!({"modes": {"guard": {"t1-minio-1": "kingston-stale:1"}}, "config": {"tiers": long_window()}}),
                "guard.host-thermal-stale",
            );
            assert_eq!(
                b.kingston_lost(),
                [("t1-minio-1".to_owned(), "stale".to_owned())],
                "{}",
                b.ledger()
            );
            assert!(
                b.p("stub/shared/client-killed").exists(),
                "the stale stop killed the fsp01 client inside the window"
            );
        });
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

/// DENY: write-back that never settles (Dirty+Writeback held over the 64 MiB bar) makes the tier NoData at its
/// first iperf3 run: no iperf3, no tier run, no window, no statistic; the session still tears down.
#[test]
fn deny_unsettled_write_back_makes_the_tier_nodata() {
    let b = Bed::new("wbbusy", json!({"writeback_kb": 70000}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "complete", "{l}");
    let st = steps(&l, "iperf.settle");
    assert_eq!(st[0]["decision"], "nodata", "{l}");
    assert_eq!(st[0]["samples"], 120, "{l}");
    let tier = steps(&l, "tier.t1");
    assert!(
        tier.last().unwrap()["why"]
            .as_str()
            .unwrap()
            .contains("write-back not settled"),
        "{l}"
    );
    assert!(steps(&l, "window").is_empty(), "{l}");
    assert!(!b.p("stub/shared/results/t1-iperf.json").exists());
    assert!(!b.p("stub/shared/results/t1-minio-1.json").exists());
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

// ------------------------------------------------------------------------------------------- Addendum C (5 Nov 2026)

/// HIGH-1 (C1): the host Kingston watch never ends silently while a run is up. Each layer has its own case: the
/// watcher exits after one reading (stdout EOF); it dies mid-window with its pipe held open (no EOF: only the stale
/// bound, whether or not the process exists); it dies at once with the pipe held in a short run (the end check, or
/// the stale bound if that run outlasts it). Each stops as `host-thermal-stale` and names its mechanism.
#[test]
fn deny_the_kingston_watcher_never_stops_silently() {
    std::thread::scope(|s| {
        s.spawn(|| {
            let b = stops_at(
                "kwexit",
                json!({"kingston_watcher": "exit", "config": {"tiers": long_window()}}),
                "guard.host-thermal-stale",
            );
            assert!(b.logged("kingston-watcher-killed"), "the injection fired");
            assert_eq!(
                b.kingston_lost(),
                [("listener".to_owned(), "eof".to_owned())],
                "{}",
                b.ledger()
            );
        });
        s.spawn(|| {
            let b = stops_at(
                "kwheld",
                json!({"modes": {"guard": {"t1-minio-1": "kingston-watcher-held:1"}},
                       "config": {"tiers": long_window()}}),
                "guard.host-thermal-stale",
            );
            assert!(b.logged("kingston-watcher-killed"), "the injection fired");
            assert_eq!(
                b.kingston_lost(),
                [("t1-minio-1".to_owned(), "stale".to_owned())],
                "{}",
                b.ledger()
            );
            assert!(
                b.p("stub/shared/client-killed").exists(),
                "the stale stop killed the fsp01 client inside the window"
            );
        });
        s.spawn(|| {
            let b = stops_at(
                "kwheldstart",
                json!({"kingston_watcher": "held", "config": {"tiers": long_window()}}),
                "guard.host-thermal-stale",
            );
            assert!(b.logged("kingston-watcher-killed"), "the injection fired");
            let lost = b.kingston_lost();
            assert_eq!(lost.len(), 1, "{lost:?}");
            assert_eq!(
                lost[0].0, "listener",
                "the first run never counted: {lost:?}"
            );
            assert!(["end", "stale"].contains(&lost[0].1.as_str()), "{lost:?}");
        });
    });
}

/// HIGH-2 (C2), R07-S1 as widened by the operator (/blockers NOSTROMO-q12, 2026-11-06): against step 2's `ss -ltnpH`
/// baseline, the listener step's delta must be exactly MinIO's SF bind plus its own `127.0.0.1` and `[::1]` rows of the
/// same port, each once and each held by MinIO's pid alone. A second MinIO listener on the SF address (an extra
/// console), a third loopback port, another loopback address, a second copy of an approved row (loopback or card)
/// stops as `listener.extra`; one on a wildcard address, on any port, as `listener.wildcard`. The injected row is
/// fd 8 (the approved rows are fd 7, 9 and 10), so the detail must name it and none of the approved rows. The full
/// session is the PRESERVE (exactly the three rows; wildcard sshd rows in the baseline).
#[test]
fn deny_listener_delta_rows_outside_the_three() {
    let cases: Vec<(&str, &str, &str)> = vec![
        ("xconsole", "10.99.98.2:9001", "listener.extra"),
        ("xwild4", "0.0.0.0:9001", "listener.wildcard"),
        ("xwild6", "[::]:9001", "listener.wildcard"),
        // q12's "another port": a third loopback port
        ("xlo_port", "127.0.0.1:9001", "listener.extra"),
        // another loopback address on the approved port
        ("xlo_addr", "127.0.0.2:9000", "listener.extra"),
        // a second copy of an approved loopback row, and of the card row
        ("xlo_dup", "127.0.0.1:9000", "listener.extra"),
        ("xcard2", "10.99.98.2:9000", "listener.extra"),
    ];
    std::thread::scope(|s| {
        for (name, bind, want) in cases {
            s.spawn(move || {
                let b = stops_at(name, json!({"modes": {"extra_listener": bind}}), want);
                let d = b.stop_detail();
                assert!(
                    d.contains(&format!("{bind} ")),
                    "{name}: the injected row is the one named: {d}"
                );
                if want == "listener.extra" {
                    assert!(d.contains("fd=8)"), "{name}: {d}");
                    for fd in ["fd=7)", "fd=9)", "fd=10)"] {
                        assert!(!d.contains(fd), "{name}: an approved row is not named: {d}");
                    }
                }
            });
        }
    });
}

/// q12 (operator, /blockers NOSTROMO-q12, 2026-11-06): the loopback forms must be MinIO's own, and must answer.
/// - MinIO's loopback rows held by another pid ("another PID"), or a loopback socket shared with a second process,
///   stop at `listener.extra`: such a row is not admitted, so no probe ever connects to it.
/// - The card row held by another pid stops at `listener.extra` too, before any probe.
/// - A missing loopback form stops at `listener.bind` (exactly three rows).
/// - A UDP socket of MinIO's pid stops at `listener.udp`.
/// - Loopback rows that do not answer a connect stop at the positive probe, `listener.loopback:127.0.0.1`, "refused".
#[test]
fn deny_listener_three_rows_and_the_positive_probe() {
    let cases: Vec<(&str, Value, &str, &str)> = vec![
        (
            "xlo_pid",
            json!({"loopback_pid": 1}),
            "listener.extra",
            "pid=1,",
        ),
        (
            "xlo_shared",
            json!({"loopback_shared": true}),
            "listener.extra",
            "(\"x\",pid=1,fd=3)",
        ),
        (
            "xcard_pid",
            json!({"card_pid": 1}),
            "listener.extra",
            "10.99.98.2:9000 ",
        ),
        (
            "xlo_missing",
            json!({"no_loopback": true}),
            "listener.bind",
            "[::1]:9000",
        ),
        ("xudp", json!({"udp_row": true}), "listener.udp", "UNCONN"),
        (
            "xlo_refused",
            json!({"loopback_refuse": true}),
            "listener.loopback:127.0.0.1",
            "refused",
        ),
    ];
    std::thread::scope(|s| {
        for (name, modes, want, named) in cases {
            s.spawn(move || {
                let b = stops_at(name, json!({ "modes": modes }), want);
                let d = b.stop_detail();
                assert!(d.contains(named), "{name}: {d}");
                if want == "listener.loopback:127.0.0.1" {
                    assert_eq!(d, "refused", "{name}");
                }
            });
        }
    });
}

/// P1 (C3): the step-2 checks stop the session before anything is staged, each at its own check, with the stub's
/// injected reading named in the stop.
#[test]
fn deny_the_step_2_prechecks_stop_before_staging() {
    let cases: Vec<(&str, Value, &str, &str)> = vec![
        // M4: T1 time grew 2 s between the two idle reads (1 s is the full session's PRESERVE)
        ("t1grow", json!({"t1_growth": 2}), "pre.t1-time", "grew 2"),
        // M4, fail closed: no T1 reading at all
        (
            "t1unread",
            json!({"t2_broken": true}),
            "pre.t1-time",
            "no T1 time",
        ),
        // L6: fsp01 cannot route to a management address
        (
            "route",
            json!({"modes": {"route_fail": ["10.99.1.2"]}}),
            "pre.route:10.99.1.2",
            "Network is unreachable",
        ),
        // the open-files floor, 1024 + 16 × 4 = 1088, on fsp01 and on the card
        (
            "hnofile",
            json!({"host_nofile_hard": 1024}),
            "pre.host-nofile",
            "nofile_hard=1024",
        ),
        (
            "cnofile",
            json!({"card_nofile_hard": 1024}),
            "pre.nofile",
            "nofile_hard=1024",
        ),
        // the bf3-cpu-limit layer missing
        (
            "limit",
            json!({"modes": {"limit_missing": true}}),
            "pre.limit",
            "limit_enabled=disabled",
        ),
    ];
    std::thread::scope(|s| {
        for (name, opts, want, fired) in cases {
            s.spawn(move || {
                let b = stops_at(name, opts, want);
                assert!(
                    b.stop_detail().contains(fired),
                    "{name}: {}",
                    b.stop_detail()
                );
                assert!(
                    !b.resources().contains(&"card-scratch".to_owned()),
                    "{name}: nothing staged"
                );
            });
        }
    });
}

/// P2: `nproc` 7 stops at `pre.nproc` before staging; the teardown's own 8-core check then reports the card as it is.
#[test]
fn deny_nproc_7_stops_before_staging() {
    let b = Bed::new("nproc7", json!({"modes": {"nproc": 7}}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(b.stop().as_deref(), Some("pre.nproc"), "{l}");
    assert!(b.stop_detail().contains("nproc=7"), "the injection fired");
    assert!(steps(&l, "stage").is_empty(), "{l}");
    assert!(!b.resources().contains(&"card-scratch".to_owned()), "{l}");
    assert_eq!(l["teardown_problems"], json!(["nproc"]), "{l}");
    product_shapes(&b, false);
}

/// The operator's core-count ramp (XO GO, 9 November 2026), ALLOW: `online_cores` 10 on a ramped card (no
/// `nr_cpus`, 16 present, cpu0-9 online, bf3-cpu-limit still at 8) runs the whole session, and its label says the
/// count and that it is not comparable with the 8-core records.
#[test]
fn allow_a_ramp_session_at_10_cores_runs_and_says_so() {
    let b = Bed::new(
        "ramp10",
        json!({"ramp_cores": 10, "modes": {"nproc": 10}, "config": {"online_cores": 10}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "complete", "{l}");
    assert_eq!(
        l["label"],
        "MinIO arm only; 10 cores, not comparable with 8-core records; EX-D0-16 NOT met by this record"
    );
    assert_eq!(steps(&l, "pre").len(), 1, "{l}");
}

/// The ramp, DENY: a ramped card under a plan that does not say so (the default 8) stops at `pre.cmdline`, and a plan
/// for 10 cores on a card with 12 online stops at `pre.nproc`; neither stages anything.
#[test]
fn deny_a_core_count_the_plan_does_not_name_stops_before_staging() {
    let b = Bed::new(
        "ramp-unnamed",
        json!({"ramp_cores": 10, "modes": {"nproc": 10}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(b.stop().as_deref(), Some("pre.cmdline"), "{l}");
    assert!(steps(&l, "stage").is_empty(), "{l}");
    let b = Bed::new(
        "ramp-12-for-10",
        json!({"ramp_cores": 12, "modes": {"nproc": 12}, "config": {"online_cores": 10}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(b.stop().as_deref(), Some("pre.nproc"), "{l}");
    assert!(b.stop_detail().contains("nproc=12"), "the injection fired");
    assert!(steps(&l, "stage").is_empty(), "{l}");
}

/// The ramp's records (XO GO, 9 November 2026: the core-ramp table goes to the operator): an nv-stx session at
/// `online_cores` 10 says 10 cores everywhere it states a count. `plan` and `rows` name 10 cores and the ramp label,
/// the ledger's `pre` records nproc 10, the comparison note keeps MinIO's 8 cores as MinIO's and names this arm's 10,
/// and the summary records 10 and qualifies for nothing (EX-D0-16 is an 8-core comparison).
#[test]
fn preserve_a_ramp_sessions_records_follow_its_online_cores() {
    let b = Bed::new(
        "ramp10-rec",
        json!({"arm": "nvstx", "ramp_cores": 10, "modes": {"nproc": 10}, "config": {"online_cores": 10}}),
    );
    let cfg = b.p("config.json");
    let label = "nv-stx arm; 10 cores, not comparable with 8-core records; PD+TiKV co-located; not an EX-D0-16 pair";
    for cmd in ["plan", "rows"] {
        let o = b.driver(&[cmd, "--config", cfg.to_str().unwrap()], true);
        assert_eq!(o.status.code(), Some(0), "{cmd}: {}", text(&o));
        let t = String::from_utf8_lossy(&o.stdout);
        assert!(t.contains("10 cores"), "{cmd}: {t}");
        assert!(!t.contains("8 cores"), "{cmd} names no 8-core count: {t}");
        if cmd == "rows" {
            assert!(t.contains(label), "{t}");
        }
    }
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "complete", "{l}");
    assert_eq!(l["label"], label, "{l}");
    assert_eq!(steps(&l, "pre")[0]["nproc"], 10, "{l}");
    let note = l["comparison_note"].as_str().unwrap();
    assert!(
        note.starts_with("MinIO (g1-20261106-r1) had the card's 8 cores to itself; this arm ran on 10 online cores")
            && note.ends_with("10 cores, not comparable with 8-core records"),
        "{note}"
    );
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    assert_eq!(s["online_cores"], 10, "{s}");
    assert_eq!(s["qualifies"], json!([]), "{s}");
    assert_eq!(s["label"], label, "{s}");
    assert_eq!(s["comparison_note"], note, "{s}");
}

/// P2: a second pull-back in one tier stops the tier (NO DATA) and the session, for the XO.
#[test]
fn deny_a_second_pull_back_stops_the_tier_and_the_session() {
    let b = stops_at(
        "pulled2",
        json!({"modes": {"guard": {"t1-minio-1": "pulled-back:1", "t1-minio-2": "pulled-back:1"}}}),
        "tier.pulled-back-twice",
    );
    let l = b.ledger();
    let t: Vec<_> = steps(&l, "tier.t1")
        .iter()
        .map(|s| s["decision"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(t, ["pulled-back", "nodata"], "{l}");
    assert!(b.stop_detail().contains("tell the XO"));
    assert!(
        !b.p("stub/shared/defs/t1-minio-3.json").exists(),
        "no third try"
    );
}

/// A pull-back that lands while MinIO is still starting (its wrapper descheduled past the guard's 1 s timer, as under
/// train load on 23 Nov, u2645/u2688: the first try) is the guard's verdict, never `listener.health`: it is retried,
/// and the second pull-back stops the tier and the session.
#[test]
fn deny_a_pull_back_during_the_arm_start_is_never_read_as_listener_health() {
    let b = stops_at(
        "pulled2slow",
        json!({"modes": {"guard": {"t1-minio-1": "pulled-back:1", "t1-minio-2": "pulled-back:1"},
                         "wrapper_rows_delay_s": {"t1-minio-1": 1.5}}}),
        "tier.pulled-back-twice",
    );
    let l = b.ledger();
    let t: Vec<_> = steps(&l, "tier.t1")
        .iter()
        .map(|s| s["decision"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(t, ["pulled-back", "nodata"], "{l}");
    assert!(
        !b.p("stub/shared/defs/t1-minio-3.json").exists(),
        "no third try"
    );
}

/// P2 (C4, C5): the driver SIGKILLed mid-tier (during the tier's first iperf3 run; the stub guard ignores its
/// heartbeat, so the iperf3 server outlives the driver) leaves a ledger that `teardown` finishes: a new `run` before
/// it is refused with no stub call; `teardown` kills the iperf3 server by its recorded PID and removes everything;
/// a second `teardown` is an rc-0 no-op.
#[test]
fn deny_a_sigkilled_driver_is_torn_down_and_a_second_teardown_is_a_no_op() {
    let b = Bed::new(
        "sigkill",
        json!({"modes": {"guard": {"t1-iperf": "deaf"}}, "config": {"iperf_seconds": 20}}),
    );
    let cfg = b.p("config.json");
    let stub = b.p("stub");
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(driver())
        .args([
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--runner",
            "local",
            "--stub",
            stub.to_str().unwrap(),
        ])
        .current_dir(&b.dir)
        .env("MINIO_G1_TEST", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("HARNESS: the driver starts");
    // A harness bound, not a product check. Under the train's parallel load a whole stub session takes 100-160 s
    // (backstop of 9 November 2026 at 61d385cfa), so the tier can start after 120 s. The driver ending first is still
    // caught at once by the check below.
    let t0 = std::time::Instant::now();
    while !b.p("stub/shared/defs/t1-iperf.json").exists() {
        assert!(
            t0.elapsed().as_secs() < 600,
            "HARNESS: the tier never started within 600 s"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "HARNESS: the driver ended before the tier"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    std::thread::sleep(std::time::Duration::from_millis(1500));
    child.kill().unwrap(); // SIGKILL: no finally, no signal handler
    child.wait().unwrap();
    let pids: Vec<String> = std::fs::read_dir(b.p("stub/shared/iperf-server-pids"))
        .expect("HARNESS: the iperf3 server started")
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(pids.len(), 1, "HARNESS: one iperf3 server: {pids:?}");
    let server = PathBuf::from(format!("/proc/{}", pids[0]));
    assert!(server.exists(), "HARNESS: the server outlived the driver");
    assert_eq!(b.ledger()["teardown"], "pending");
    // a new run before the teardown is refused, and calls nothing
    let n = b.calls().len();
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("has no complete teardown"),
        "{}",
        text(&o)
    );
    assert_eq!(b.calls().len(), n, "the refused run called nothing");
    // the teardown from the ledger
    let o = b.teardown();
    assert_eq!(o.status.code(), Some(0), "{}\n{}", text(&o), b.ledger());
    let l = b.ledger();
    assert_eq!(l["teardown"], "complete", "{l}");
    let gone = |p: &Path| {
        // a killed server is gone once its parent (the stub guard, or init) reaps it
        !p.exists()
            || std::fs::read_to_string(p.join("status"))
                .map(|s| {
                    s.lines()
                        .any(|x| x.starts_with("State:") && x.contains('Z'))
                })
                .unwrap_or(true)
    };
    let t0 = std::time::Instant::now();
    while !gone(&server) && t0.elapsed().as_secs() < 5 {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        gone(&server),
        "the iperf3 server was killed by its recorded PID"
    );
    assert!(!b.p("stub/card/home/nv-stx-run-minio-g1-test").exists());
    assert!(!b.p("stub/fsp01/home/nv-stx-run-minio-g1-test").exists());
    assert!(!b.p("mnt/minio").exists());
    assert!(b.p("mnt/.nvmeof-write-test").exists());
    assert!(!b.p("tmp/nv-stx-minio-g1-g1-test").exists());
    assert!(!b.p(&format!("{STORE}/{OWN_PARAM}")).exists());
    assert!(
        b.p(&format!("{STORE}/minio-bf3-session-earlier.txt"))
            .exists()
    );
    // a second teardown is a no-op: rc 0, nothing called
    let n = b.calls().len();
    let o = b.teardown();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("already complete"),
        "{}",
        text(&o)
    );
    assert_eq!(b.calls().len(), n, "the second teardown called nothing");
}

/// C9: a card scratch the teardown cannot remove is a teardown problem (`card-scratch`), never "deleted"; the
/// ledger stays incomplete, so the next `run` is refused until a `teardown` finishes.
#[test]
fn deny_a_scratch_that_cannot_be_removed_leaves_the_teardown_incomplete() {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .expect("HARNESS: id runs");
    assert_ne!(
        String::from_utf8_lossy(&uid.stdout).trim(),
        "0",
        "HARNESS: a 0555 directory stops rm -rf only for a non-root user"
    );
    let b = Bed::new(
        "lockscratch",
        json!({"modes": {"guard": {"listener": "lock-scratch:0"}}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(b.logged("lock-scratch"), "the injection fired");
    let l = b.ledger();
    assert!(steps(&l, "stop").is_empty(), "the session itself ran: {l}");
    assert_eq!(l["teardown"], "incomplete", "{l}");
    assert!(
        l["teardown_problems"]
            .as_array()
            .unwrap()
            .contains(&json!("card-scratch")),
        "{l}"
    );
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("teardown INCOMPLETE"),
        "{}",
        text(&o)
    );
}

/// P2: an `s3obj.py` missing beside `objcheck.py` when the object check starts makes it NO DATA (`objcheck.s3obj`);
/// the full session's stage list is the PRESERVE.
#[test]
fn deny_a_missing_s3obj_makes_objcheck_nodata() {
    let b = stops_at(
        "nos3obj",
        json!({"modes": {"guard": {"listener": "rm-s3obj:0"}}}),
        "objcheck.s3obj",
    );
    assert!(b.logged("rm-s3obj"), "the injection fired");
    assert!(
        !b.p("stub/shared/defs/objcheck-1.json").exists(),
        "no objcheck run started"
    );
}

/// P2 (C4): the Kingston cut is its own `temp1_crit` (79 850) minus the margin. Margin 2 (q5): 77 849 counts,
/// 77 850 stops; margin 5 (§9.4's figures): 73 850 counts, 74 850 stops. Each reading is in the raw series.
#[test]
fn the_kingston_cut_boundary() {
    let cases: Vec<(&str, f64, u32, bool)> = vec![
        ("k77849", 2.0, 77_849, false),
        ("k77850", 2.0, 77_850, true),
        ("k73850", 5.0, 73_850, false),
        ("k74850", 5.0, 74_850, true),
    ];
    std::thread::scope(|s| {
        for (name, margin, v, stops) in cases {
            s.spawn(move || {
                let opts = json!({"modes": {"guard": {"t1-minio-1": format!("kingston-hot:1:{v}")}},
                                  "config": {"thermal_margin_c": margin, "tiers": long_window()}});
                let b = if stops {
                    let b = stops_at(name, opts, "guard.host-thermal-abort");
                    assert!(
                        b.stop_detail().contains(&format!("Kingston {v} ")),
                        "{name}: {}",
                        b.stop_detail()
                    );
                    b
                } else {
                    let b = Bed::new(name, opts);
                    let o = b.run();
                    assert_eq!(o.status.code(), Some(0), "{name}: {}", text(&o));
                    assert!(steps(&b.ledger(), "stop").is_empty(), "{name}");
                    product_shapes(&b, true);
                    b
                };
                let cut = 79_850 - (margin * 1000.0) as i64;
                assert_eq!(steps(&b.ledger(), "pre.kingston")[0]["cut_mc"], cut);
                let series =
                    read_json(&b.p(&format!("outbox/{SESSION}/raw/kingston-t1-minio-1.json")));
                assert!(
                    series.as_array().unwrap().iter().any(|x| x[1] == json!(v)),
                    "{name}: the injected reading was read: {series}"
                );
            });
        }
    });
}

/// P2: a Kingston that is not watchable (no NVMe with the configured model; no plausible `temp1_crit`) is recorded as
/// not watched, no watcher is spawned, and the session runs.
#[test]
fn preserve_an_unwatched_kingston_is_recorded_and_the_session_runs() {
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "kmodel",
            json!({"kingston_model": "SAMSUNG OTHER"}),
            "not watched: no NVMe with the configured model on fsp01",
        ),
        (
            "kcrit",
            json!({"kingston_crit": 65_261_850}),
            "not watched: no readable plausible temp1_crit (refusal recorded)",
        ),
    ];
    std::thread::scope(|s| {
        for (name, opts, want) in cases {
            s.spawn(move || {
                let b = Bed::new(name, opts);
                let o = b.run();
                assert_eq!(o.status.code(), Some(0), "{name}: {}", text(&o));
                let l = b.ledger();
                assert_eq!(steps(&l, "pre.kingston")[0]["decision"], want, "{name}");
                let tr =
                    std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/transcript.jsonl")))
                        .unwrap();
                assert!(
                    !tr.lines()
                        .any(|x| x.contains("\"spawn\"") && x.contains("temp1_input")),
                    "{name}: no Kingston loop"
                );
                assert!(
                    tr.lines()
                        .any(|x| x.contains("\"spawn\"") && x.contains("card-guard")),
                    "HARNESS: {name}: the transcript records spawns"
                );
            });
        }
    });
}

/// P2: the end-of-teardown snapshot decides (DENY: still `dirty` ⇒ the teardown is incomplete), while the mid-session
/// one at step 7 is recorded and never decides (the full session's PRESERVE).
#[test]
fn deny_an_end_snapshot_dirty_fails_the_teardown() {
    let b = Bed::new("snapend", json!({"snapshot_dirty_end": true}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert!(steps(&l, "stop").is_empty(), "the session itself ran: {l}");
    assert_eq!(l["teardown"], "incomplete");
    assert_eq!(l["teardown_problems"], json!(["snapshot-dirty"]), "{l}");
    let end = std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/snapshot-end.json.raw")))
        .unwrap();
    assert!(end.contains("\"dirty\""), "the injection fired: {end}");
}

/// P2: `ci95` and `aa` (Addendum 1: five A/A pairs, t(4) = 2.776, ±2 %) on two hand-computed 10-window fixtures.
/// Fixture A [1.002, 0.998, 1.000, 1.000, 1.001, 0.999, 0.999, 1.001, 1.000, 1.000]: mean 1.0; pair differences 0.004,
/// 0, 0.002, -0.002, 0 (mean 0.0008, squared deviations 20.8e-6, variance 5.2e-6, sd 0.00228035), half-width
/// 2.776 × 0.00228035 / √5 = 0.0028310; 0.0008 + 0.0028310 ≤ 0.02 ⇒ within. Its CI: squared deviations 12e-6 over 9,
/// sd 0.00115470, t(9) = 2.262, half-width 0.00082597 ⇒ [0.99917403, 1.00082597]. Fixture B [1.01, 0.99, 1.00, 1.00,
/// 1.02, 0.98, 0.99, 1.01, 1.00, 1.00]: differences 0.02, 0, 0.04, -0.02, 0 (mean 0.008, sd 0.0228035), half-width
/// 0.028310; 0.036310 > 0.02 ⇒ not within. Nine windows are too few; one window has no CI.
#[test]
fn the_a_a_and_ci_on_a_hand_computed_fixture() {
    let dir = driver().parent().unwrap().to_owned();
    let code = format!(
        "import json, sys\nsys.path.insert(0, {dir:?})\nimport minio_session as m\n\
         a = [1.002, 0.998, 1.000, 1.000, 1.001, 0.999, 0.999, 1.001, 1.000, 1.000]\n\
         b = [1.01, 0.99, 1.00, 1.00, 1.02, 0.98, 0.99, 1.01, 1.00, 1.00]\n\
         print(json.dumps({{'ci': m.ci95(a), 'in': m.aa(a), 'out': m.aa(b), 'few': m.aa(a[:9]), \
         'one': m.ci95([1.0])}}))\n",
        dir = dir.to_str().unwrap()
    );
    let o = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(code)
        .output()
        .expect("HARNESS: python3 runs");
    assert!(o.status.success(), "{}", text(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let near = |x: &Value, want: f64| (x.as_f64().unwrap() - want).abs() < 1e-6;
    assert!(near(&v["ci"][0], 0.999_174_03), "{v}");
    assert!(near(&v["ci"][1], 1.000_825_97), "{v}");
    assert_eq!(v["in"]["pairs"], 5);
    assert!(near(&v["in"]["mean_rel_diff"], 0.0008), "{v}");
    assert!(near(&v["in"]["ci_half"], 0.002_831_0), "{v}");
    assert_eq!(v["in"]["verdict"], "within ±2 %");
    assert!(near(&v["out"]["mean_rel_diff"], 0.008), "{v}");
    assert!(near(&v["out"]["ci_half"], 0.028_310), "{v}");
    assert_eq!(v["out"]["verdict"], "not within ±2 %");
    assert_eq!(v["few"]["verdict"], "too few windows for A/A");
    assert!(v["one"].is_null(), "{v}");
}

/// C5: a local tmpfs directory of the session's name that already exists is refused (`local.tmp-exists`) before the
/// ledger names it, so the teardown never removes what the session did not create; nothing else runs.
#[test]
fn deny_an_existing_local_tmp_is_refused_and_never_removed() {
    let b = Bed::new("tmpx", json!({"local_tmp_exists": true}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(b.stop().as_deref(), Some("local.tmp-exists"), "{l}");
    assert_eq!(l["teardown"], "complete", "{l}");
    assert!(b.resources().is_empty(), "{l}");
    assert!(
        b.p("tmp/nv-stx-minio-g1-g1-test/sentinel").exists(),
        "the existing directory is kept"
    );
    assert!(b.calls().is_empty(), "nothing ran: {:?}", b.calls());
}

/// C5: a MinIO run whose wrapper record says `test_mode` (MINIO_G1_TEST=1 on the card) never counts.
#[test]
fn deny_a_wrapper_record_in_test_mode() {
    let b = stops_at(
        "wtest",
        json!({"modes": {"wrapper_test_mode": true}}),
        "guard.wrapper-test-mode",
    );
    let w = read_json(&b.p(&format!("outbox/{SESSION}/raw/wrapper-listener.json.raw")));
    assert_eq!(w["test_mode"], true, "the injection fired: {w}");
}

fn tier4(df: Value) -> Value {
    json!([{"name": "t1", "op": "get", "sizes": [1048576], "concurrency": [4], "window_s": 1, "windows": 2,
            "warmup_s": 0},
           {"name": "t4", "op": "get", "sizes": [1048576], "concurrency": [4], "duration_from": df, "windows": 1,
            "warmup_s": 0}])
}

/// N1 (C6): Tier 4's window is the time to read `set_bytes` at Tier 1's counted GET mean, rounded up (rehearsal: 1 s
/// steps): the stub's 0.5 GB/s and 1.6 GB give 3.2 s ⇒ 4 s; its summary row is labelled a random read with no CI.
#[test]
fn preserve_tier_4_takes_its_duration_from_the_tier_1_get_mean() {
    let b = Bed::new(
        "tier4",
        json!({"config": {"tiers": tier4(json!({"tier": "t1", "set_bytes": 1_600_000_000_u64}))}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let d = &steps(&l, "tier.t4.duration")[0];
    assert_eq!(d["seconds"], 4, "{d}");
    assert_eq!(d["n"], 2, "{d}");
    assert!((d["mean_GBps"].as_f64().unwrap() - 0.5).abs() < 0.01, "{d}");
    let (pop, t4): (Vec<_>, Vec<_>) = steps(&l, "window")
        .into_iter()
        .filter(|w| w["name"].as_str().unwrap().starts_with("t4-"))
        .partition(|w| w["decision"] == "populate");
    assert_eq!(
        pop.len(),
        1,
        "a GET tier uploads its population once (plan §7.2)"
    );
    assert_eq!(t4.len(), 1);
    assert_eq!(t4[0]["seconds"], 4, "{}", t4[0]);
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    let row = s["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tier"] == "t4")
        .unwrap()
        .clone();
    assert!(row["ci95"].is_null(), "{row}");
    assert!(
        row["label"]
            .as_str()
            .unwrap()
            .contains("not a single pass; no CI"),
        "{row}"
    );
}

/// N1 (C6): a `duration_from` must name an earlier `get` tier with one size and one concurrency, instead of
/// `window_s`; anything else is refused at config, before an outbox exists.
#[test]
fn deny_a_tier_4_reference_that_is_not_an_earlier_single_get_tier() {
    let mut both = tier4(json!({"tier": "t1", "set_bytes": 1_600_000_000_u64}));
    both[1]["window_s"] = json!(1);
    let mut put = tier4(json!({"tier": "t1", "set_bytes": 1_600_000_000_u64}));
    put[0]["op"] = json!("put");
    let mut multi = tier4(json!({"tier": "t1", "set_bytes": 1_600_000_000_u64}));
    multi[0]["concurrency"] = json!([4, 8]);
    let cases: Vec<(&str, Value, &str)> = vec![
        ("both", both, "exactly one of window_s and duration_from"),
        (
            "unknown",
            tier4(json!({"tier": "t9", "set_bytes": 1_600_000_000_u64})),
            "names no earlier tier",
        ),
        (
            "put",
            put,
            "not a get tier with one size and one concurrency",
        ),
        (
            "multi",
            multi,
            "not a get tier with one size and one concurrency",
        ),
        (
            "zero",
            tier4(json!({"tier": "t1", "set_bytes": 0})),
            "duration_from is",
        ),
    ];
    for (name, tiers, want) in cases {
        let b = Bed::new(&format!("t4-{name}"), json!({"config": {"tiers": tiers}}));
        let o = b.run();
        assert_eq!(o.status.code(), Some(3), "{name}: {}", text(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(want),
            "{name}: {}",
            text(&o)
        );
        assert!(b.calls().is_empty() && !b.p("outbox").exists(), "{name}");
    }
}

/// N2 (C7): MinIO must still answer live and cluster after the tier's last window; it does not ⇒ `tier.t1.health`.
#[test]
fn deny_a_failed_health_after_the_last_window() {
    let b = stops_at(
        "hdown",
        json!({"modes": {"health_down_after_glue": 2}}),
        "tier.t1.health",
    );
    assert!(b.logged("health-down"), "the injection fired");
    assert_eq!(
        steps(&b.ledger(), "window").len(),
        2,
        "both windows ran first"
    );
}

// ------------------------------------------------------------------------------- Addendum D (XO ruling, 6 Nov 2026)

/// The stub fio's argv on the card, in call order.
fn fio_calls(b: &Bed) -> Vec<Vec<String>> {
    b.calls()
        .into_iter()
        .filter(|c| c["host"] == "card" && c["tool"] == "fio")
        .map(|c| {
            c["argv"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().to_owned())
                .collect()
        })
        .collect()
}

fn flag<'a>(argv: &'a [String], name: &str) -> Option<&'a str> {
    argv.iter()
        .find_map(|a| a.strip_prefix(&format!("--{name}=")))
}

fn media_ceiling(b: &Bed) -> Value {
    read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")))["media_ceiling"].clone()
}

/// X11 (D1): stage A is a guarded write pass and then a guarded read pass on the same file, each judged on fio's own
/// `disk_util` for the data device with I/O; the media ceilings (write and read) go to the ledger and the summary, the
/// file is gone before the first MinIO run, and the sysfs reads of the data device are recorded (H22).
#[test]
fn preserve_stage_a_measures_write_and_read_on_the_data_device() {
    let b = Bed::new("stagea", json!({"fio": true}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let calls = fio_calls(&b);
    let rws: Vec<_> = calls.iter().map(|a| flag(a, "rw").unwrap_or("?")).collect();
    assert_eq!(rws, ["write", "read"], "{calls:?}");
    let file = flag(&calls[0], "filename").unwrap();
    assert!(file.ends_with("/minio/.g1-stage-a"), "{file}");
    for a in &calls {
        assert_eq!(flag(a, "filename"), Some(file), "the same file: {a:?}");
        for (k, v) in [
            ("direct", "1"),
            ("bs", "1M"),
            ("size", "8G"),
            ("output-format", "json"),
        ] {
            assert_eq!(flag(a, k), Some(v), "{k}: {a:?}");
        }
    }
    for rid in ["stage-a-write", "stage-a-read"] {
        let g: Vec<_> = steps(&l, "guard")
            .into_iter()
            .filter(|g| g["run_id"] == rid)
            .collect();
        assert_eq!(g.len(), 1, "{rid} is a guarded run: {l}");
        assert!(
            b.p(&format!("outbox/{SESSION}/raw/{rid}.json")).exists(),
            "{rid}"
        );
    }
    let a = &steps(&l, "stage-a")[0];
    assert_eq!(a["decision"], "ok", "{a}");
    let mc = media_ceiling(&b);
    assert_eq!(mc["measured"], true, "{mc}");
    assert!(
        (mc["write_GBps"].as_f64().unwrap() - 1.8).abs() < 1e-9,
        "{mc}"
    );
    assert!(
        (mc["read_GBps"].as_f64().unwrap() - 2.4).abs() < 1e-9,
        "{mc}"
    );
    assert_eq!(mc["device"], "nvme1n1", "{mc}");
    assert_eq!(mc["write_ios"], 8192, "{mc}");
    assert_eq!(mc["read_ios"], 8192, "{mc}");
    assert_eq!(
        a["write_GBps"], mc["write_GBps"],
        "ledger and summary agree"
    );
    // the file was removed by stage A itself: the listener's MinIO (the stub wrapper's own view) found an empty
    // data directory
    let entries = b
        .calls()
        .into_iter()
        .find(|c| c["tool"] == "drive-entries")
        .expect("the listener's MinIO started");
    assert_eq!(entries["argv"], json!(["listener"]), "{entries}");
    // H22: the head's iostats, its stat and the path device's stat, before and after each pass
    let sy =
        std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/stage-a-sysfs.txt"))).unwrap();
    for w in ["when=before", "when=after-write", "when=after-read"] {
        assert!(sy.contains(w), "{w}: {sy}");
    }
    assert_eq!(sy.matches("iostats=1").count(), 3, "{sy}");
    assert_eq!(sy.matches("path_nvme1c1n1_stat=").count(), 3, "{sy}");
    product_shapes(&b, true);
}

/// X11 (D1): `disk_util` must name the data device with I/O for the pass (`write_ios` for the write pass, `read_ios`
/// for the read pass); another device, a zero count, or no `disk_util` stops at `stage-a.disk-util`, naming what fio
/// reported and the head's iostats. Nothing counts (`media_ceiling` not measured) and the listener never starts.
#[test]
fn deny_stage_a_without_io_on_the_data_device_stops() {
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "other",
            json!({"fio_disk": "nvme0n1"}),
            vec!["write pass", "nvme0n1"],
        ),
        (
            "zw",
            json!({"fio_zero_ios": "write"}),
            vec!["write pass", "write_ios=0"],
        ),
        (
            "zr",
            json!({"fio_zero_ios": "read"}),
            vec!["read pass", "read_ios=0", "write_ios=3"],
        ),
        (
            "nodu",
            json!({"fio_no_disk_util": true}),
            vec!["write pass", "no disk_util"],
        ),
    ];
    for (name, modes, want) in cases {
        let b = stops_at(
            &format!("sa-{name}"),
            json!({"fio": true, "modes": modes}),
            "stage-a.disk-util",
        );
        let d = b.stop_detail();
        for w in want.iter().chain(["iostats=1"].iter()) {
            assert!(d.contains(w), "{name}: {w}: {d}");
        }
        let mc = media_ceiling(&b);
        assert_eq!(mc["measured"], false, "{name}: {mc}");
        assert!(steps(&b.ledger(), "listener").is_empty(), "{name}");
        assert!(
            steps(&b.ledger(), "stage-a.file-left").is_empty(),
            "{name}: the file was removed"
        );
    }
}

/// X11 (D1, H23): a pass whose fio fails, prints no JSON or reports no bandwidth stops at `stage-a.fio` (naming the
/// pass); a file stage A cannot remove stops at `stage-a.file`. Nothing counts and the teardown completes.
#[test]
fn deny_stage_a_unreadable_fio_or_a_left_file_stops() {
    let cases: Vec<(&str, Value, &str, &str)> = vec![
        // fio exits 1 with its JSON printed (an I/O error): the guard verdict decides, not the JSON
        (
            "rcw",
            json!({"fio_rc": "write"}),
            "stage-a.fio",
            "write pass: the guarded fio run ended workload-failed",
        ),
        (
            "rcr",
            json!({"fio_rc": "read"}),
            "stage-a.fio",
            "read pass: the guarded fio run ended workload-failed",
        ),
        (
            "jsw",
            json!({"fio_bad_json": "write"}),
            "stage-a.fio",
            "write pass",
        ),
        (
            "jsr",
            json!({"fio_bad_json": "read"}),
            "stage-a.fio",
            "read pass",
        ),
        (
            "bww",
            json!({"fio_zero_bw": "write"}),
            "stage-a.fio",
            "write pass",
        ),
        (
            "bwr",
            json!({"fio_zero_bw": "read"}),
            "stage-a.fio",
            "read pass",
        ),
        (
            "keep",
            json!({"fio_keep_file": true}),
            "stage-a.file",
            ".g1-stage-a",
        ),
    ];
    for (name, modes, check, want) in cases {
        let b = stops_at(
            &format!("sb-{name}"),
            json!({"fio": true, "modes": modes}),
            check,
        );
        let d = b.stop_detail();
        assert!(d.contains(want), "{name}: {d}");
        let mc = media_ceiling(&b);
        assert_eq!(mc["measured"], false, "{name}: {mc}");
        assert!(
            mc["why"].as_str().unwrap_or_default().contains(check),
            "{name}: {mc}"
        );
    }
}

/// Reads a committed pin table the way a reader who only knows its header would: `(name arch) -> column`.
fn tsv_column(rel: &str, column: &str) -> Vec<(String, String)> {
    let path = manifest()
        .join("../../tests/benchmarks/d36-raw-s3/t1")
        .join(rel);
    let src = std::fs::read_to_string(&path).unwrap();
    let head: Vec<&str> = src
        .lines()
        .find_map(|l| l.strip_prefix("# name\t"))
        .map(|h| std::iter::once("name").chain(h.split('\t')).collect())
        .expect("the table has a column header");
    let i = head.iter().position(|c| *c == column).unwrap();
    src.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            (format!("{} {}", c[0], c[1]), c[i].to_owned())
        })
        .collect()
}

/// The real gate (no test `pins_file`) pins the extracted binaries the session checks: MinIO's and mc's `sha256` and
/// warp's `binary_sha256`, never warp's `tarball_sha256`. The first card run (g1-20261106-r1) stopped at `gate.pin`
/// because the loader took warp's tarball column.
#[test]
fn preserve_the_committed_pins_name_each_extracted_binary() {
    let dir = driver().parent().unwrap().to_owned();
    let code = format!(
        "import json, sys, types\nsys.path.insert(0, {dir:?})\nimport minio_session as m\n\
         print(json.dumps(m.Session.pins(types.SimpleNamespace(c={{}}))))\n",
        dir = dir.to_str().unwrap()
    );
    let o = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(code)
        .output()
        .expect("HARNESS: python3 runs");
    assert!(o.status.success(), "{}", text(&o));
    let got: Value = serde_json::from_slice(&o.stdout).unwrap();
    let mut want = tsv_column("minio/pins.tsv", "sha256");
    want.extend(tsv_column("warp/pins.tsv", "binary_sha256"));
    // minio, minio-symbols (S4.12 profile kit) and mc per arch, and warp per arch
    assert_eq!(want.len(), 8, "{want:?}");
    for k in ["minio-symbols amd64", "minio-symbols arm64"] {
        assert!(want.iter().any(|(n, _)| n == k), "{k}: {want:?}");
    }
    for (k, v) in &want {
        assert_eq!(got[k].as_str(), Some(v.as_str()), "{k}: {got}");
    }
    for (k, tarball) in tsv_column("warp/pins.tsv", "tarball_sha256") {
        assert_ne!(
            got[&k].as_str(),
            Some(tarball.as_str()),
            "{k} pinned to its tarball"
        );
    }
}

fn host_sudo_reads(b: &Bed) -> u32 {
    std::fs::read_to_string(b.p("stub/shared/sudo-iptables"))
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or(0)
}

/// A non-forwarding fsp01 needs no host read: no sudo runs on the host.
#[test]
fn preserve_a_non_forwarding_fsp01_reads_no_host_rule() {
    let b = Bed::new("fwd-off", json!({}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(host_sudo_reads(&b), 0);
    assert!(steps(&b.ledger(), "pre.host-forward").is_empty());
}

/// fsp01 forwarding IPv4 as docker leaves it (the 6 Nov 2026 shape: FORWARD policy DROP, every ACCEPT bound to
/// docker0 or virbr0, IPv6 forwarding off) runs, with the filter table kept raw.
#[test]
fn preserve_a_forwarding_fsp01_whose_filter_binds_every_accept_to_a_local_bridge() {
    let b = Bed::new("fwd-filtered", json!({"host_ip_forward": "1"}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let s = steps(&l, "pre.host-forward");
    assert_eq!(s.len(), 1, "{l}");
    assert_eq!(s[0]["decision"], "filtered", "{l}");
    assert_eq!(host_sudo_reads(&b), 1);
    let raw = std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/raw/pre-host-forward.txt")))
        .unwrap();
    assert!(raw.contains("-P FORWARD DROP"), "{raw}");
}

/// Any way off-host traffic could be forwarded to the card stops the session: a FORWARD policy other than DROP,
/// IPv6 forwarding on, an ACCEPT bound to no local bridge (directly, in a chain FORWARD jumps to, or with a negated
/// bridge match), an unknown target, or a filter table that cannot be read.
#[test]
fn deny_a_forwarding_fsp01_that_could_forward_off_host_traffic() {
    for (name, extra) in [
        (
            "policy",
            json!({"host_forward_rules": "-P FORWARD ACCEPT\n"}),
        ),
        ("ip6", json!({"host_ip6_forward": "1"})),
        (
            "unbound",
            json!({"host_forward_extra": "-A FORWARD -i wg0 -o enp1s0f0np0 -j ACCEPT\n"}),
        ),
        (
            "jumped",
            json!({"host_forward_extra": "-A DOCKER-USER -j ACCEPT\n"}),
        ),
        (
            "negated",
            json!({"host_forward_extra": "-A LIBVIRT_FWX ! -i docker0 -j ACCEPT\n"}),
        ),
        (
            "unknown",
            json!({"host_forward_extra": "-A FORWARD -j NFQUEUE --queue-num 0\n"}),
        ),
        ("unread", json!({"modes": {"iptables_unread": true}})),
    ] {
        let mut opts = json!({"host_ip_forward": "1"});
        for (k, v) in extra.as_object().unwrap() {
            opts[k] = v.clone();
        }
        let b = Bed::new(&format!("fwd-{name}"), opts);
        let o = b.run();
        assert_ne!(o.status.code(), Some(0), "{name}: {}", text(&o));
        assert_eq!(
            b.stop().as_deref(),
            Some("pre.host-forward"),
            "{name}: {}",
            b.stop_detail()
        );
        assert_eq!(b.ledger()["teardown"], "complete", "{name}");
    }
}

/// A management address fsp01 has no link to (its connect times out, as the card's tmfifo address does from fsp01)
/// is probed from the card, where MinIO's port must refuse; the session runs and records both vantages.
#[test]
fn preserve_a_management_address_fsp01_cannot_reach_is_refused_on_the_card() {
    let b = Bed::new(
        "mgmt-unreach",
        json!({"modes": {"unreachable_from_host": ["10.99.100.2"]}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let s = steps(&l, "listener.open:10.99.100.2");
    assert_eq!(s.len(), 1, "{l}");
    assert_eq!(s[0]["vantage"], "card");
    assert_eq!(s[0]["fsp01"], "timeout");
    assert_eq!(steps(&l, "listener.open:10.99.1.2")[0]["vantage"], "fsp01");
}

/// The card-side probe is a real negative: MinIO reachable on that management address from the card stops the
/// session at `listener.open`, even though fsp01 could not connect.
#[test]
fn deny_a_management_address_open_on_the_card() {
    let b = Bed::new(
        "mgmt-unreach-open",
        json!({"modes": {"unreachable_from_host": ["10.99.100.2"], "open": ["10.99.100.2"]}}),
    );
    let o = b.run();
    assert_ne!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(b.stop().as_deref(), Some("listener.open:10.99.100.2"));
    assert_eq!(b.stop_detail(), "open");
}

/// The nv-stx arm (`arm: nvstx`; XO decisions (a)-(d), 6 November 2026).
const LABEL_NVSTX: &str =
    "nv-stx arm; 8 cores; PD+TiKV co-located; EX-D0-16 pair with g1-20261106-r1";
const NVSTX_NAME: &str = "g1-test.nvstx.internal";
const NVSTX_MARKER: &str = "# nv-stx d37 g1-test";

/// After any nv-stx session: both arm directories (R03, R05) are gone, the fsp01 hosts line is gone, and no bed secret
/// value reached an argv, the transcript, the ledger, a raw file or the summary.
fn nvstx_clean(b: &Bed, name: &str) {
    for d in ["mnt/nvstx-meta", "mnt/nvstx-pool"] {
        assert!(!b.p(d).exists(), "{name}: {d} is removed");
    }
    let hosts = std::fs::read_to_string(b.p("stub/fsp01/root/etc/hosts")).unwrap();
    assert!(!hosts.contains(NVSTX_MARKER), "{name}: {hosts}");
    let mut files = vec![b.p("stub/shared/argv.jsonl")];
    files_under(&b.p("outbox"), &mut files);
    let (seal, root) = ("a1".repeat(32), "b2".repeat(32));
    for secret in [
        "StubS3TestSecretValue0000000000000000000",
        seal.as_str(),
        root.as_str(),
    ] {
        for f in &files {
            let t = std::fs::read_to_string(f).unwrap_or_default();
            assert!(
                !t.contains(secret),
                "{name}: a bed secret in {}",
                f.display()
            );
        }
    }
}

/// PRESERVE: a full nv-stx session gates (warp, PD and TiKV pins, the lb and storage build records, the bed tools),
/// reads the bed secrets by name, stages the flat kit and both arm directories, adds the fsp01 hosts line, runs every
/// guarded run (listener, the two objcheck runs across a full arm restart, the tier), keeps both windows on the netdev
/// oracle with warp reaching the lb by its S3 name, and tears down completely: the arm stopped outside card-guard's
/// group, both directories and the hosts line removed. The record carries the decided label and the comparison note.
#[test]
fn preserve_an_nvstx_session_counts_and_tears_down() {
    let b = Bed::new("nvfull", json!({"arm": "nvstx"}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "complete", "{l}");
    assert_eq!(l["label"], LABEL_NVSTX);
    assert!(
        l["comparison_note"]
            .as_str()
            .unwrap()
            .contains("MinIO (g1-20261106-r1) had the card's 8 cores to itself"),
        "{l}"
    );
    for id in [
        "gate", "access", "pre", "stage", "listener", "objcheck", "check", "post",
    ] {
        assert_eq!(steps(&l, id).len(), 1, "step {id}: {l}");
    }
    assert!(steps(&l, "stop").is_empty(), "{l}");
    assert_eq!(steps(&l, "stage.hosts")[0]["decision"], "added", "{l}");
    assert_eq!(steps(&l, "teardown.hosts")[0]["decision"], "removed", "{l}");
    assert_eq!(steps(&l, "teardown.nvstx")[0]["decision"], "stopped", "{l}");
    assert_eq!(steps(&l, "listener.anon")[0]["decision"], "403", "{l}");
    let ls = &steps(&l, "listener")[0];
    assert_eq!(ls["meta"], json!(["pd", "tikv"]), "{ls}");
    assert_eq!(ls["bind"], "10.99.98.2:9000", "{ls}");
    // the lb's one row and PD's (three) and TiKV's (two) loopback rows: six new rows, no other
    assert_eq!(ls["delta"].as_array().unwrap().len(), 6, "{ls}");
    let w = steps(&l, "window");
    assert_eq!(w.len(), 2);
    for x in &w {
        assert_eq!(x["verdict"], "ok", "the netdev oracle agrees: {x}");
    }
    // every guarded run counted; the tier run is the nv-stx one
    for g in steps(&l, "guard") {
        assert_eq!(
            g["end"],
            json!({"kind": "Completed", "exit_code": 0}),
            "{g}"
        );
    }
    assert!(b.p("stub/shared/results/t1-nvstx-1.json").exists());
    // plan 1(b): the arm's lb stderr and storage's spool were kept (0600, in a 0700 keep/) after the tier's run, before
    // the teardown removed them
    let kept = steps(&l, "keep.nvstx-logs");
    assert_eq!(kept[0]["decision"], "kept", "{l}");
    assert_eq!(kept[0]["tag"], "t1-nvstx-1", "{l}");
    let tgz = b.p(&format!(
        "outbox/{SESSION}/keep/nvstx-logs-t1-nvstx-1.tar.gz"
    ));
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&tgz), 0o600);
        assert_eq!(mode(tgz.parent().unwrap()), 0o700);
    }
    let listing = Command::new("tar").arg("-tzf").arg(&tgz).output().unwrap();
    let names = String::from_utf8_lossy(&listing.stdout).into_owned();
    assert!(
        names.lines().any(|n| n.ends_with("launch/nvstx/lb.stderr")),
        "{names}"
    );
    assert!(
        names
            .lines()
            .any(|n| n.ends_with("nv-stx-spool/storage/log.v1.jsonl")),
        "{names}"
    );
    // the stage list holds the flat kit beside the binaries and the bed tools
    let stage = steps(&l, "stage")[0]["card"].as_array().unwrap().clone();
    for f in [
        "nvstx-guarded.sh",
        "bed-meta.py",
        "local_meta.py",
        "nvstx-launcher.sh",
        "effective_config_ref.py",
        "bin/nv-stx-lb",
        "bin/nv-stx-storage",
        "tikv-pd/pd-server",
        "tikv-pd/tikv-server",
        "tools/bed-pool-init",
        "objcheck.py",
        "s3obj.py",
    ] {
        assert!(stage.contains(&json!(f)), "{f}: {stage:?}");
    }
    // warp reached the lb by its S3 name with the client credential the driver made after the seed, and the arm's
    // T1 flags; mc never ran
    let glue: Vec<Value> = b
        .calls()
        .into_iter()
        .filter(|c| c["tool"] == "warp_glue")
        .collect();
    assert_eq!(glue.len(), 2, "{glue:?}");
    let host = format!("{NVSTX_NAME}:9000");
    for g in &glue {
        let a: Vec<&str> = g["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            a.windows(2).any(|p| p == ["--host", host.as_str()]),
            "{a:?}"
        );
        assert!(
            a.windows(2).any(|p| p == ["--creds", "creds.nvstx"]),
            "{a:?}"
        );
        assert!(a.windows(2).any(|p| p == ["--lookup", "path"]), "{a:?}");
        assert!(a.contains(&"--disable-multipart"), "{a:?}");
    }
    assert!(!b.logged("mc"), "no mc on the nv-stx arm");
    // the hosts line was added once and removed once, both through sudo on fsp01
    for c in ["sudo-hosts-add", "sudo-hosts-del"] {
        let n = std::fs::read_to_string(b.p(&format!("stub/shared/{c}"))).unwrap_or_default();
        assert_eq!(n.trim(), "1", "{c}");
    }
    // the bed secrets were read by name (`get … --out`), no SSM parameter was created or deleted
    let ssm: Vec<String> = b
        .calls()
        .iter()
        .filter(|c| c["tool"] == "ssm")
        .map(|c| c["argv"][0].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ssm, vec!["get", "get", "get"], "{ssm:?}");
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    assert_eq!(s["label"], LABEL_NVSTX);
    assert_eq!(s["arm"], "nvstx");
    assert!(s["comparison_note"].as_str().unwrap().contains("to itself"));
    nvstx_clean(&b, "nvfull");
    product_shapes(&b, true);
}

/// R4 (XO, 8 November 2026): each GET window of the nv-stx arm records `proc_io`, the `/proc/<pid>/io` bytes of the
/// lb, storage, PD and TiKV (by nvstx.pids) between the window's start and end. PRESERVE: storage's read is the bytes
/// the stub client moved, TiKV's its metadata bytes, and the lb's 0 (readable, unchanged). DENY: PD's file is
/// unreadable, so its fields are null, never 0.
#[test]
fn preserve_an_nvstx_get_window_records_proc_io_and_an_unreadable_one_is_null() {
    let b = Bed::new(
        "nvprocio",
        json!({"arm": "nvstx", "config": {"tiers": get_tier()}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let scored = scored_windows(&l);
    assert_eq!(scored.len(), 2, "{l}");
    for s in &scored {
        let io = &s["proc_io"];
        // the stub client's GET: 0.5 GB/s for the 1 s window, read from the drive by storage
        assert_eq!(io["storage"]["read_bytes"], json!(500_000_000), "{s}");
        assert_eq!(io["storage"]["write_bytes"], json!(0), "{s}");
        assert_eq!(
            io["tikv"],
            json!({"read_bytes": 4096, "write_bytes": 512}),
            "{s}"
        );
        assert_eq!(io["lb"], json!({"read_bytes": 0, "write_bytes": 0}), "{s}");
        assert_eq!(
            io["pd"],
            json!({"read_bytes": null, "write_bytes": null}),
            "an unreadable file is null, never 0: {s}"
        );
    }
}

/// DENY: the nv-stx arm's listener rows. A wildcard lb bind, a TCP row of storage (unix sockets only), and a PD row
/// on the SF address stop at `listener.*`; the teardown still completes and removes both directories and the hosts
/// line.
#[test]
fn deny_nvstx_listener_rows_outside_the_arm() {
    let cases: Vec<(&str, Value, &str, &str)> = vec![
        (
            "nvwild",
            json!({"nvstx_wildcard": true}),
            "listener.wildcard",
            "0.0.0.0:9000",
        ),
        (
            "nvsttcp",
            json!({"nvstx_extra": {"bind": "127.0.0.1:9100", "role": "storage"}}),
            "listener.extra",
            "127.0.0.1:9100",
        ),
        (
            "nvpdsf",
            json!({"nvstx_extra": {"bind": "10.99.98.2:2379", "role": "pd"}}),
            "listener.extra",
            "10.99.98.2:2379",
        ),
    ];
    std::thread::scope(|s| {
        for (name, modes, want, named) in cases {
            s.spawn(move || {
                let b = stops_at(name, json!({"arm": "nvstx", "modes": modes}), want);
                assert!(
                    b.stop_detail().contains(named),
                    "{name}: {}",
                    b.stop_detail()
                );
                nvstx_clean(&b, name);
            });
        }
    });
}

/// DENY: a TiKV binary that is not local_meta's arm64 pin stops at the gate, before any host command.
#[test]
fn deny_an_nvstx_meta_binary_that_is_not_the_pin() {
    let b = Bed::new("nvpin", json!({"arm": "nvstx", "nvstx_pin_bad": true}));
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert_eq!(b.stop().as_deref(), Some("gate.pin"));
    assert!(
        b.stop_detail().contains("tikv_arm64"),
        "{}",
        b.stop_detail()
    );
    assert_eq!(b.host_calls(), 0, "{:?}", b.calls());
    assert_eq!(b.ledger()["teardown"], "complete");
}

/// DENY (pilot review H1): a server of the arm that survives every stop, visible only to the independent name check
/// (storage has no TCP socket, so no port check sees it), makes the teardown incomplete, and the card scratch and the
/// meta directory (launcher, bed-meta, PID files) stay so a second `teardown` can still act. PRESERVE: the same full
/// session without the survivor completes its teardown (`preserve_an_nvstx_session_counts_and_tears_down`).
#[test]
fn deny_an_nvstx_survivor_keeps_the_teardown_incomplete() {
    let b = Bed::new(
        "nvsurv",
        json!({"arm": "nvstx", "modes": {"nvstx_survivor": true}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let l = b.ledger();
    assert_eq!(l["teardown"], "incomplete", "{l}");
    let probs: Vec<String> = l["teardown_problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_string())
        .collect();
    assert!(probs.contains(&"nvstx-alive".to_string()), "{probs:?}");
    assert!(steps(&l, "teardown.nvstx").is_empty(), "{l}");
    assert!(
        b.p("stub/card/home/nv-stx-run-minio-g1-test").exists(),
        "the card scratch is kept"
    );
    assert!(b.p("mnt/nvstx-meta").exists(), "the meta directory is kept");
}

/// DENY (pilot review H2): fsp01's /etc/hosts whose last line has no newline is never appended to (our line would
/// join the operator's entry, and the marker delete would then remove it): the session stops at `stage.hosts` with
/// the file byte for byte unchanged and no sudo write. PRESERVE: a file ending in a newline gets the line
/// (`preserve_an_nvstx_session_counts_and_tears_down`).
#[test]
fn deny_a_hosts_file_without_a_final_newline_is_never_appended_to() {
    let b = Bed::new("nveol", json!({"arm": "nvstx", "hosts_no_eol": true}));
    let before = std::fs::read(b.p("stub/fsp01/root/etc/hosts")).unwrap();
    let o = b.run();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert_eq!(b.stop().as_deref(), Some("stage.hosts"), "{}", b.ledger());
    assert!(b.stop_detail().contains("newline"), "{}", b.stop_detail());
    assert_eq!(
        std::fs::read(b.p("stub/fsp01/root/etc/hosts")).unwrap(),
        before
    );
    assert!(!b.p("stub/shared/sudo-hosts-add").exists(), "no sudo write");
    assert_eq!(b.ledger()["teardown"], "complete", "{}", b.ledger());
}

/// RDMA R4 (MASTER_PLAN S6.17): the N-RDMA arm's config, an s3-load client with `host_cuobject` on fsp01 and
/// `lb_cuobject` on the card, all on the nvstx arm.
fn n_rdma_config() -> Value {
    json!({"client": "s3load", "s3load_amd64": "/nonexistent/s3-load", "s3load_sha256": "ab".repeat(32),
           "host_cuobject": "mlx5_0:1:3", "lb_cuobject": "mlx5_2:1:1"})
}

/// PRESERVE: an N-RDMA config is accepted, and the listener definition card-guard gets carries the lb's cuobject
/// table (`--lb-cuobject DEVICE:PORT:GID_INDEX`); without `lb_cuobject` (N-TCP) the argument is absent. Nothing runs.
#[test]
fn preserve_the_n_rdma_arm_passes_the_lb_cuobject_table() {
    for (tag, rdma) in [("n-rdma", true), ("n-tcp", false)] {
        let mut cfg = n_rdma_config();
        if !rdma {
            cfg["host_cuobject"] = Value::Null;
            cfg["lb_cuobject"] = Value::Null;
        }
        let b = Bed::new(tag, json!({"arm": "nvstx", "config": cfg}));
        let p = b.p("config.json");
        let o = b.driver(&["defs", "--config", p.to_str().unwrap()], true);
        assert_eq!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        let defs: Vec<RunDefinition> = serde_json::from_slice(&o.stdout).unwrap();
        validate_definition(&defs[0]).unwrap();
        let w = &defs[0].workload;
        let at = w.iter().position(|a| a == "--lb-cuobject");
        if rdma {
            let i = at.unwrap_or_else(|| panic!("{tag}: {w:?}"));
            assert_eq!(w[i + 1], "mlx5_2:1:1", "{tag}: {w:?}");
        } else {
            assert!(at.is_none(), "{tag}: {w:?}");
        }
        assert!(b.calls().is_empty(), "{tag}: nothing ran");
    }
}

/// DENY: a half or misplaced N-RDMA config stops before any host command, naming the key: host_cuobject without
/// lb_cuobject, a cuobject client on the MinIO arm, warp with cuobject, s3load without its pinned sha, a malformed
/// DEVICE:PORT:GID_INDEX.
#[test]
fn deny_a_half_or_misplaced_n_rdma_config() {
    let cases: [(&str, &str, &str, Value); 5] = [
        ("half", "nvstx", "lb_cuobject", json!({"lb_cuobject": null})),
        ("minio-arm", "minio", "host_cuobject", json!({})),
        ("warp", "nvstx", "host_cuobject", json!({"client": "warp"})),
        (
            "no-sha",
            "nvstx",
            "s3load_sha256",
            json!({"s3load_sha256": null}),
        ),
        (
            "bad-form",
            "nvstx",
            "lb_cuobject",
            json!({"lb_cuobject": "mlx5_2:1"}),
        ),
    ];
    for (tag, arm, key, over) in cases {
        let mut cfg = n_rdma_config();
        for (k, v) in over.as_object().unwrap() {
            cfg[k] = v.clone();
        }
        let opts = if arm == "nvstx" {
            json!({"arm": "nvstx", "config": cfg})
        } else {
            json!({"config": cfg})
        };
        let b = Bed::new(&format!("nrdma-{tag}"), opts);
        let p = b.p("config.json");
        let o = b.driver(&["defs", "--config", p.to_str().unwrap()], true);
        assert_ne!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        assert!(text(&o).contains(key), "{tag}: {}", text(&o));
        assert!(b.calls().is_empty(), "{tag}: nothing ran");
    }
}

/// PRESERVE (RDMA R4 rehearsal, r4reh-20261107-mtcp): on the MinIO arm with the s3load client, every guarded MinIO
/// start (which wipes the drive) is followed by `mc mb` of the session bucket before s3-load runs, since s3-load,
/// unlike warp, never creates its bucket. Without it every PUT is reset and every GET is 404.
#[test]
fn preserve_s3load_on_minio_creates_the_bucket_after_every_start() {
    // a PUT tier and a GET tier: the GET tier populates, then reads
    let tiers = json!([
        {"name": "t1", "op": "put", "sizes": [1048576], "concurrency": [4], "window_s": 1, "windows": 2, "warmup_s": 0},
        {"name": "t2", "op": "get", "sizes": [1048576], "concurrency": [4], "window_s": 1, "windows": 2, "warmup_s": 0}
    ]);
    let b = Bed::new(
        "s3load-mc",
        json!({"s3load": true, "config": {"tiers": tiers}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let (mut need_mb, mut loads, mut starts, mut pops) = (false, 0, 0, 0);
    for c in b.calls() {
        let argv: Vec<String> = c["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap_or_default().to_owned())
            .collect();
        if c["tool"] == "card-guard"
            && argv.first().is_some_and(|a| a == "run")
            && argv.iter().any(|a| a.contains("-minio-"))
        {
            need_mb = true;
            starts += 1;
        } else if c["tool"] == "mc" && argv.iter().any(|a| a == "mb") {
            need_mb = false;
        } else if c["tool"] == "s3load" {
            assert!(
                !need_mb,
                "s3-load ran after a MinIO start with no mc mb: {argv:?}"
            );
            loads += 1;
            // RDMA R4 ruling (c): a population is written at c >= 32 with no read-back; a timed window keeps it
            let val = |f: &str| {
                argv.iter()
                    .position(|a| a == f)
                    .map(|i| argv[i + 1].clone())
            };
            let skip = argv.iter().any(|a| a == "--no-populate-readback");
            if val("--mode").as_deref() == Some("populate") {
                let conc: u32 = val("--concurrency").unwrap().parse().unwrap();
                assert!(skip && conc >= 32, "populate: {argv:?}");
                pops += 1;
            } else {
                assert!(!skip, "a timed window keeps its read-back: {argv:?}");
            }
        }
    }
    assert!(pops > 0, "a GET tier populated: {loads} runs");
    assert!(
        loads > 0 && starts > 1,
        "MinIO starts {starts}, s3-load runs {loads}"
    );
}

/// RDMA R4 crediting by bytes (the XO's GO and ruling, 7 November 2026). The stub's s3-load completes 4 ops in each
/// window, has 5 ops' worth of bytes inside it and verifies 6 (two finish after it), and the link counters carry the
/// 6. PRESERVE: a `credit: bytes` tier's GB/s is the prorated figure, its oracle compares the counters with the
/// verified bytes (ratio 1, bound 0) and decides `ok`, and every window and the summary row carry both figures. DENY:
/// the same run under completion crediting (the default, unchanged) is `nodata-oracle`, since 6 ops on the counters
/// against 4 credited is past its band and bound; and `credit: bytes` with warp, or an unknown `credit`, is refused
/// before anything runs.
#[test]
fn credit_bytes_takes_the_prorated_figure_and_checks_the_counters_against_every_verified_byte() {
    let size: u64 = 1_048_576;
    let tier = |credit: Option<&str>| {
        let mut t = json!({"name": "t1", "op": "put", "sizes": [size], "concurrency": [1], "window_s": 1,
                           "windows": 2, "warmup_s": 0});
        if let Some(c) = credit {
            t["credit"] = json!(c);
        }
        json!([t])
    };
    let mib = size as f64 / 1e9;
    let near = |a: f64, b: f64| (a - b).abs() < 1e-12;
    for (tag, credit) in [("bytes", Some("bytes")), ("completion", None)] {
        let b = Bed::new(
            &format!("credit-{tag}"),
            json!({"s3load": true, "config": {"tiers": tier(credit)}, "modes": {"s3load_bytes": true}}),
        );
        let o = b.run();
        assert_eq!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        let w = steps(&b.ledger(), "window");
        assert_eq!(w.len(), 2, "{tag}: {w:?}");
        for x in &w {
            let f = |k: &str| x[k].as_f64().unwrap_or(f64::NAN);
            assert!(near(f("GBps_completion"), 4.0 * mib), "{tag}: {x}");
            assert!(near(f("GBps_prorated"), 5.0 * mib), "{tag}: {x}");
            if credit.is_some() {
                assert_eq!(x["verdict"], "ok", "{x}");
                assert!(near(f("GBps"), 5.0 * mib), "{x}");
                // the stub's counters are whole bytes of size × overhead
                assert!((f("oracle_ratio") - 1.0).abs() < 1e-6, "{x}");
                assert_eq!(f("oracle_bound"), 0.0, "{x}");
            } else {
                assert_eq!(x["verdict"], "nodata-oracle", "{x}");
                assert!(near(f("GBps"), 4.0 * mib), "{x}");
                assert!((f("oracle_ratio") - 1.5).abs() < 1e-6, "{x}");
            }
        }
        let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
        let rows = s["rows"].as_array().unwrap();
        if credit.is_some() {
            assert_eq!(rows.len(), 1, "{s}");
            let r = &rows[0];
            let g = |k: &str| r[k].as_f64().unwrap_or(f64::NAN);
            assert_eq!(r["credit"], "bytes", "{r}");
            assert!(near(g("mean_GBps"), 5.0 * mib), "{r}");
            assert!(near(g("mean_GBps_prorated"), 5.0 * mib), "{r}");
            assert!(near(g("mean_GBps_completion"), 4.0 * mib), "{r}");
        } else {
            assert!(rows.is_empty(), "{s}");
        }
    }
    // DENY: the prorated figure is checked too (the XO, 8 November 2026): 6 ops verified at c1 leave at most one op's
    // bytes outside the window, so 2 ops prorated (4 outside) or 7 (more inside than verified) is no result
    for prorated in [2, 7] {
        let b = Bed::new(
            &format!("credit-proration-{prorated}"),
            json!({"s3load": true, "config": {"tiers": tier(Some("bytes"))},
                   "modes": {"s3load_bytes": true, "s3load_prorated": prorated}}),
        );
        let o = b.run();
        assert_eq!(o.status.code(), Some(0), "{prorated}: {}", text(&o));
        let w = steps(&b.ledger(), "window");
        assert_eq!(w.len(), 2, "{prorated}: {w:?}");
        for x in &w {
            assert_eq!(x["verdict"], "nodata-proration", "{prorated}: {x}");
        }
    }
    // DENY: crediting by bytes is s3-load's, and `credit` takes two values only
    let warp = json!({"client": "warp"});
    for (tag, credit, extra, key) in [
        ("warp", "bytes", warp, "credit bytes needs client s3load"),
        ("bad", "objects", json!({}), "credit completion|bytes"),
    ] {
        let mut cfg = json!({"tiers": tier(Some(credit))});
        for (k, v) in extra.as_object().unwrap() {
            cfg[k] = v.clone();
        }
        let opts = json!({"s3load": tag != "warp", "config": cfg});
        let b = Bed::new(&format!("credit-deny-{tag}"), opts);
        let p = b.p("config.json");
        let o = b.driver(&["defs", "--config", p.to_str().unwrap()], true);
        assert_ne!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        assert!(text(&o).contains(key), "{tag}: {}", text(&o));
        assert!(b.calls().is_empty(), "{tag}: nothing ran");
    }
}

/// RDMA R4's NVMe-oF control session (the XO's order and ruling (b), 8 November 2026): `session_kind: nvmeof-control`
/// runs a guarded 8 GiB `dd` write (oflag=direct, conv=fsync) and then read (iflag=direct) of one file on the data
/// disk, with the SF's vport_rdma counters read around each pass, and no arm, object, tier or fio.
/// PRESERVE: k is the read pass's rx per disk byte read (the stub's 1.04) and the write pass's tx per disk byte written
/// (1.05); it reaches the ledger and the summary, and a later session's `nvmeof_overhead: {from: <that summary>}`
/// judges with it. Nothing S3 runs: no MinIO start, no client, no window; the control file is removed.
#[test]
fn preserve_a_control_session_measures_the_nvmeof_k_with_no_s3_traffic() {
    let b = Bed::new(
        "nvmeof-ctl",
        json!({"config": {"session_kind": "nvmeof-control", "tiers": []}}),
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    for id in ["listener", "objcheck", "window"] {
        assert!(steps(&l, id).is_empty(), "{id}: {l}");
    }
    for tool in ["drive-entries", "s3load", "mc", "fio"] {
        assert!(!b.logged(tool), "{tool} ran in a control session");
    }
    // warp only answered stage's `put|get --help` capture (X12), never a load
    for c in b.calls().iter().filter(|c| c["tool"] == "warp") {
        assert!(
            c["argv"].as_array().unwrap().contains(&json!("--help")),
            "{c}"
        );
    }
    let dd: Vec<Vec<String>> = b
        .calls()
        .into_iter()
        .filter(|c| c["host"] == "card" && c["tool"] == "dd")
        .map(|c| {
            c["argv"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().to_owned())
                .collect()
        })
        .collect();
    assert_eq!(dd.len(), 2, "{dd:?}");
    let file = b.p("mnt/minio/.g1-nvmeof-control");
    let of = format!("of={}", file.display());
    let iff = format!("if={}", file.display());
    for want in [
        "if=/dev/zero",
        of.as_str(),
        "bs=1M",
        "count=8192",
        "oflag=direct",
        "conv=fsync",
    ] {
        assert!(dd[0].iter().any(|a| a == want), "write pass {want}: {dd:?}");
    }
    for want in [
        iff.as_str(),
        "of=/dev/null",
        "bs=1M",
        "count=8192",
        "iflag=direct",
    ] {
        assert!(dd[1].iter().any(|a| a == want), "read pass {want}: {dd:?}");
    }
    for rid in ["nvmeof-write", "nvmeof-read"] {
        let g: Vec<_> = steps(&l, "guard")
            .into_iter()
            .filter(|g| g["run_id"] == rid)
            .collect();
        assert_eq!(g.len(), 1, "{rid} is a guarded run: {l}");
        assert!(
            b.p(&format!("outbox/{SESSION}/raw/{rid}.txt")).exists(),
            "{rid}"
        );
    }
    assert!(!file.exists(), "the control file is removed");
    let k = &steps(&l, "stage-a.nvmeof")[0];
    assert_eq!(k["decision"], "ok", "{k}");
    let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
    assert_eq!(s["session_kind"], "nvmeof-control", "{s}");
    assert_eq!(s["media_ceiling"]["tool"], "dd", "{s}");
    let m = &s["media_ceiling"]["nvmeof_overhead"];
    for (rw, want) in [("read", 1.04), ("write", 1.05)] {
        let got = m[rw].as_f64().unwrap_or(f64::NAN);
        assert!((got - want).abs() < 1e-6, "{rw}: {m}");
        assert_eq!(k[rw], m[rw], "ledger and summary agree");
    }
    assert_eq!(m["source"], SESSION, "{m}");
    assert_eq!(m["passes"]["read"]["disk_read_B"], 8u64 << 30, "{m}");
    assert_eq!(m["passes"]["write"]["disk_write_B"], 8u64 << 30, "{m}");
    // a later session's windows judged with this k, by its summary path
    let fx = rejudge_fixture(&b);
    let from = json!({"from": b.p(&format!("outbox/{SESSION}/summary.json.raw"))}).to_string();
    let rows = rejudge_rows(&b, &fx, Some(&from));
    assert_eq!(rows[0]["verdict"], "ok", "{:?}", rows[0]);
    assert!(
        rows[0]["oracle_subtraction"]
            .as_str()
            .unwrap()
            .contains(&format!("k = 1.0400 measured by {SESSION}")),
        "{:?}",
        rows[0]
    );
}

/// DENY: a control session whose counters do not carry the disk's bytes (`rdma_flat`: k = 0) stops at
/// `stage-a.nvmeof`, and one whose dd copies short stops at `stage-a.dd`; neither writes a k. A control session with
/// tiers or with fio, and an `nvmeof_overhead` outside [1, 1.5], without a source, or with a relative `from`, are
/// refused before anything runs.
#[test]
fn deny_a_control_session_without_the_disk_on_the_counter_and_bad_k_configs() {
    for (tag, mode, stop, detail) in [
        ("flat", "rdma_flat", "stage-a.nvmeof", "outside [1.0, 1.5]"),
        (
            "short",
            "dd_short",
            "stage-a.dd",
            "write pass: dd copied 8588886016 B",
        ),
    ] {
        let b = Bed::new(
            &format!("nvmeof-{tag}"),
            json!({"config": {"session_kind": "nvmeof-control", "tiers": []}, "modes": {mode: true}}),
        );
        let o = b.run();
        assert_ne!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        assert_eq!(
            b.stop().as_deref(),
            Some(stop),
            "{tag}: {}",
            b.stop_detail()
        );
        assert!(
            b.stop_detail().contains(detail),
            "{tag}: {}",
            b.stop_detail()
        );
        let s = read_json(&b.p(&format!("outbox/{SESSION}/summary.json.raw")));
        assert!(
            s["media_ceiling"].get("nvmeof_overhead").is_none(),
            "{tag}: {s}"
        );
        assert_eq!(s["media_ceiling"]["measured"], false, "{tag}: {s}");
    }
    let k = |r: f64, w: Value, src: Value| json!({"read": r, "write": w, "source": src});
    for (tag, extra, want) in [
        (
            "ctl-tiers",
            json!({"config": {"session_kind": "nvmeof-control"}}),
            "session_kind",
        ),
        (
            "ctl-fio",
            json!({"fio": true, "config": {"session_kind": "nvmeof-control", "tiers": []}}),
            "session_kind",
        ),
        (
            "ctl-kind",
            json!({"config": {"session_kind": "other", "tiers": []}}),
            "session_kind",
        ),
        (
            "k-low",
            json!({"config": {"nvmeof_overhead": k(0.9, json!(1.05), json!("ctl-a"))}}),
            "nvmeof_overhead",
        ),
        (
            "k-high",
            json!({"config": {"nvmeof_overhead": k(1.04, json!(1.6), json!("ctl-a"))}}),
            "nvmeof_overhead",
        ),
        (
            "k-nosrc",
            json!({"config": {"nvmeof_overhead": {"read": 1.04, "write": 1.05}}}),
            "nvmeof_overhead",
        ),
        (
            "k-bool",
            json!({"config": {"nvmeof_overhead": k(1.04, json!(true), json!("ctl-a"))}}),
            "nvmeof_overhead",
        ),
        (
            "k-rel",
            json!({"config": {"nvmeof_overhead": {"from": "out/summary.json.raw"}}}),
            "nvmeof_overhead",
        ),
    ] {
        let b = Bed::new(&format!("nvmeof-deny-{tag}"), extra);
        let p = b.p("config.json");
        let o = b.driver(&["defs", "--config", p.to_str().unwrap()], true);
        assert_ne!(o.status.code(), Some(0), "{tag}: {}", text(&o));
        assert!(text(&o).contains(want), "{tag}: {}", text(&o));
        assert!(b.calls().is_empty(), "{tag}: nothing ran");
    }
}

/// A stored summary for `rejudge`: credited 1e9 B per window (1 GB/s for 1 s), c1 of 10 MB (edge bound 0.01).
/// 0: N-RDMA PUT, rx = the bodies at the RoCE overhead + 1.04 x 1e9 disk bytes read (was nodata-oracle);
/// 1: N-RDMA GET, tx = the bodies + 1.05 x 5e8 disk bytes written, 9e8 read (share 0.9);
/// 2: N-RDMA PUT with no disk stat; 3: an N-TCP window (not N-RDMA); 4: an N-RDMA window that drifted.
fn rejudge_fixture(b: &Bed) -> PathBuf {
    let roce = 19_142_218.0 / 17_781_312.0;
    let body = 1e9 * roce;
    let w = |tier: &str, rx: f64, tx: f64, dr: Value, dw: Value, cuobject: bool, verdict: &str| {
        json!({"tier": tier, "size": 10_000_000u64, "c": 1, "GBps": 1.0, "seconds": 1, "rc": 0, "errors": 0,
               "cuobject": cuobject, "rdma_rx": rx, "rdma_tx": tx, "rx": rx, "tx": tx, "disk_read_B": dr,
               "disk_write_B": dw, "verdict": verdict})
    };
    let s = json!({"session_id": "r4-fixture", "windows": [
        w("r4-put", body + 1.04e9, 1e6, json!(1e9), json!(0), true, "nodata-oracle"),
        w("r4-get", 1e6, body + 1.05 * 5e8, json!(9e8), json!(5e8), true, "nodata-oracle"),
        w("r4-put", body, 1e6, Value::Null, json!(0), true, "ok"),
        w("r4-put", body, 1e6, json!(1e9), json!(0), false, "ok"),
        w("r4-put", body + 1.04e9, 1e6, json!(1e9), json!(0), true, "nodata-drift"),
    ]});
    let p = b.p("fixture-summary.json.raw");
    std::fs::write(&p, s.to_string()).unwrap();
    p
}

fn rejudge_rows(b: &Bed, summary: &Path, nvmeof: Option<&str>) -> Vec<Value> {
    let mut args = vec!["rejudge", "--summary", summary.to_str().unwrap()];
    if let Some(k) = nvmeof {
        args.extend(["--nvmeof", k]);
    }
    let o = b.driver(&args, false);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The NVMe-oF subtraction (the XO's order, 8 November 2026), offline over a stored summary (how windows 11-18 are
/// re-judged). PRESERVE: with no k, the PUT window's ratio is the interval [rx - 1.0765 x disk, rx - 1 x disk] over
/// the bodies, it meets the band and the window is `ok-oracle-bounded-not-decisive`, never `ok`; with the measured k
/// (read 1.04, write 1.05) the PUT and the GET windows are `ok`, and the row states the subtraction. DENY: a wrong k
/// (read 1.2) is `nodata-oracle`; a window with no disk stat is `nodata-no-disk-stat`; an N-TCP window and a drifted
/// one keep their verdicts (`rejudged: false`); a bad `--nvmeof` is refused.
#[test]
fn rejudge_subtracts_the_disk_bytes_from_the_rdma_counter() {
    let b = Bed::new("rejudge", json!({}));
    let fx = rejudge_fixture(&b);
    let near = |v: &Value, want: f64| (v.as_f64().unwrap_or(f64::NAN) - want).abs() < 1e-6;
    let roce = 19_142_218.0 / 17_781_312.0;
    let rows = rejudge_rows(&b, &fx, None);
    assert_eq!(rows.len(), 5, "{rows:?}");
    let put = &rows[0];
    assert_eq!(put["verdict"], "ok-oracle-bounded-not-decisive", "{put:?}");
    assert!(near(&put["oracle_ratio"], 1.0 + 0.04 / roce), "{put:?}");
    assert!(
        near(&put["oracle_ratio_k_max"], 1.0 + (1.04 - roce) / roce),
        "{put:?}"
    );
    assert_eq!(put["oracle_disk_B"], 1e9, "{put:?}");
    assert!(
        put["oracle_subtraction"]
            .as_str()
            .unwrap()
            .starts_with("rdma_rx - k x disk_read_B, k unmeasured"),
        "{put:?}"
    );
    assert_eq!(rows[2]["verdict"], "nodata-no-disk-stat", "{:?}", rows[2]);
    for i in [3, 4] {
        assert_eq!(rows[i]["rejudged"], false, "{:?}", rows[i]);
        assert_eq!(rows[i]["verdict"], rows[i]["verdict_was"], "{:?}", rows[i]);
    }
    let k = r#"{"read": 1.04, "write": 1.05, "source": "ctl-a"}"#;
    let rows = rejudge_rows(&b, &fx, Some(k));
    for i in [0, 1] {
        assert_eq!(rows[i]["verdict"], "ok", "{:?}", rows[i]);
        assert!(near(&rows[i]["oracle_ratio"], 1.0), "{:?}", rows[i]);
    }
    assert!(
        rows[1]["oracle_subtraction"]
            .as_str()
            .unwrap()
            .starts_with("rdma_tx - k x disk_write_B, k = 1.0500 measured by ctl-a"),
        "{:?}",
        rows[1]
    );
    let rows = rejudge_rows(
        &b,
        &fx,
        Some(r#"{"read": 1.2, "write": 1.05, "source": "ctl-a"}"#),
    );
    assert_eq!(rows[0]["verdict"], "nodata-oracle", "{:?}", rows[0]);
    for bad in [
        r#"{"read": 1.04}"#,
        "not json",
        r#"{"from": "/nonexistent/summary.json.raw"}"#,
    ] {
        let o = b.driver(
            &[
                "rejudge",
                "--summary",
                fx.to_str().unwrap(),
                "--nvmeof",
                bad,
            ],
            false,
        );
        assert_ne!(o.status.code(), Some(0), "{bad}: {}", text(&o));
        assert!(text(&o).contains("--nvmeof"), "{bad}: {}", text(&o));
    }
}

/// The first line of the receive-side sampler's card script (`netcpu_script`): how a transcript entry is known to be
/// one (the bed's path is never searched for the word).
const NETCPU_MARK: &str = "# netcpu: the card receive-side sampler";

/// The card scripts of the session's transcript that are the receive-side sampler: since the XO ruling of 12 November
/// 2026 a `spawn` of `bash -c <script>` (its stdin stays open for the session's stop); a `script` text is still read.
fn netcpu_scripts(b: &Bed) -> Vec<String> {
    let t = std::fs::read_to_string(b.p(&format!("outbox/{SESSION}/transcript.jsonl"))).unwrap();
    t.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|c| c["host"] == "card")
        .filter_map(|c| match c["kind"].as_str() {
            Some("script") => c["what"].as_str().map(str::to_owned),
            Some("spawn") if c["what"][0] == "bash" && c["what"][1] == "-c" => {
                c["what"][2].as_str().map(str::to_owned)
            }
            _ => None,
        })
        .filter(|w| w.contains(NETCPU_MARK))
        .collect()
}

fn netcpu_raw(b: &Bed) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(b.p(&format!("outbox/{SESSION}/raw")))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with("-netcpu.txt"))
        .collect();
    v.sort();
    v
}

/// The receive-side sampler (XO order, 8 November 2026), PRESERVE: with `card_netcpu` absent nothing samples. No
/// sampler script runs, no ledger step, window row or raw file carries `netcpu`, and `plan` does not name it.
#[test]
fn preserve_card_netcpu_absent_runs_no_sampler() {
    let b = Bed::new("rxs-off", json!({}));
    let cfg = b.p("config.json");
    let o = b.driver(&["plan", "--config", cfg.to_str().unwrap()], true);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("card_netcpu"),
        "{}",
        text(&o)
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    assert!(netcpu_scripts(&b).is_empty(), "no sampler script ran");
    assert!(steps(&l, "netcpu").is_empty(), "{l}");
    let scored = scored_windows(&l);
    assert_eq!(scored.len(), 2, "{l}");
    for w in &scored {
        assert!(w.get("netcpu").is_none(), "no netcpu key: {w}");
    }
    assert!(netcpu_raw(&b).is_empty(), "{:?}", netcpu_raw(&b));
}

/// PRESERVE: with `card_netcpu: {}` one sampler runs through each iperf3 reading (the three L readings before the tier,
/// -R, the three after) and each measured window: nine, each with ticks = the run's seconds + 5, plus NETCPU_LEAD_S
/// (120) for a window (the load tool's start-up; XO ruling, 12 November 2026). Every script reads only under "$R" and
/// holds no sudo. Each run's raw text is kept and its digest is in the ledger step `netcpu`, and on each window row.
/// The digest read the stub card: the SF's device and PCI parent from its device link, the two mlx5 IRQ lines (not
/// arch_timer) with their affinity, both rx queues' counters from `ethtool -S`, the threads of tikv-server, iperf3 and
/// an nvme kworker by their END processor (not sshd's), and their schedstat in a snapshot every 5 samples. The stub
/// warp reports no window bounds, so each digest is the whole run (`window` null).
#[test]
fn preserve_card_netcpu_samples_every_iperf_reading_and_measured_window() {
    let b = Bed::new("rxs-on", json!({"config": {"card_netcpu": {}}}));
    let cfg = b.p("config.json");
    let o = b.driver(&["plan", "--config", cfg.to_str().unwrap()], true);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("netcpu (card_netcpu)"),
        "{}",
        text(&o)
    );
    let o = b.run();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let l = b.ledger();
    let scripts = netcpu_scripts(&b);
    assert_eq!(scripts.len(), 9, "7 iperf3 readings and 2 windows");
    for s in &scripts {
        assert!(!s.contains("sudo"), "no sudo: {s}");
        let rest = s
            .replace("\"$R\"/proc", "")
            .replace("\"$R/proc", "")
            .replace("\"$R/sys", "");
        assert!(
            !rest.contains("/proc") && !rest.contains("/sys"),
            "every read under $R: {s}"
        );
        // iperf_seconds 1: 6 ticks; window_s 1: 6 + 120 ticks
        assert!(s.contains(" N=6 ") || s.contains(" N=126 "), "{s}");
    }
    assert_eq!(
        scripts.iter().filter(|s| s.contains(" N=126 ")).count(),
        2,
        "the two windows"
    );
    let nc = steps(&l, "netcpu");
    let mut ids: Vec<&str> = nc.iter().map(|s| s["run_id"].as_str().unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "t1-iperf",
            "t1-iperf-post",
            "t1-iperf-post-b",
            "t1-iperf-post-c",
            "t1-iperf-pre-b",
            "t1-iperf-pre-c",
            "t1-iperf-r",
            "t1-minio-1-1048576-c4-w0",
            "t1-minio-1-1048576-c4-w1",
        ],
        "{l}"
    );
    assert!(nc.iter().all(|s| s["decision"] == "ok"), "{l}");
    let mut raw: Vec<String> = ids.iter().map(|i| format!("{i}-netcpu.txt")).collect();
    raw.sort();
    assert_eq!(netcpu_raw(&b), raw);
    let scored = scored_windows(&l);
    assert_eq!(scored.len(), 2, "{l}");
    for s in nc
        .iter()
        .map(|s| &s["netcpu"])
        .chain(scored.iter().map(|w| &w["netcpu"]))
    {
        assert_eq!(s["schema"], "nv-stx.d37.netcpu-digest.v1", "{s}");
        assert_eq!(s["device"], "mlx5_core.sf.2", "{s}");
        assert_eq!(s["pci"], "0000:03:00.0", "{s}");
        // an iperf3 reading: 7 samples, snapshots start, p1..p5, end; a window: 127 samples, start, p1..p125, end
        // (a 1 s period: the storage spool keeps a c8 window's last ~5 s, XO 12 Nov 2026)
        let window = s["samples"] == 127;
        assert!(window || s["samples"] == 7, "{s}");
        assert_eq!(s["thread_snapshots"], if window { 127 } else { 7 }, "{s}");
        assert_eq!(s["thread_period_s"], 1, "{s}");
        assert!(
            s["window"].is_null(),
            "the stub warp has no window bounds: {s}"
        );
        assert_eq!(s["threads_interval"]["from"], "start", "{s}");
        assert_eq!(s["threads_interval"]["to"], "end", "{s}");
        assert_eq!(s["schedstat"], "ok", "{s}");
        let sched = s["sched"].as_array().unwrap();
        let pids: Vec<u64> = sched.iter().map(|r| r["pid"].as_u64().unwrap()).collect();
        assert_eq!(
            pids.len(),
            3,
            "tikv-server, iperf3, the kworker; never sshd: {s}"
        );
        assert!(!pids.contains(&4_194_430), "{s}");
        let tikv = sched.iter().find(|r| r["pid"] == 4_194_401).unwrap();
        assert_eq!(tikv["threads"], 2, "{s}");
        assert_eq!(tikv["runq_ns"], 0, "static schedstat: {s}");
        assert_eq!(
            s["sched_series"].as_array().unwrap().len(),
            if window { 126 } else { 6 },
            "{s}"
        );
        assert_eq!(s["cores"].as_object().unwrap().len(), 8, "{s}");
        assert_eq!(s["net_rx"].as_object().unwrap().len(), 8, "{s}");
        let irqs: Vec<&String> = s["irqs"].as_object().unwrap().keys().collect();
        assert_eq!(irqs, ["45", "46"], "{s}");
        assert_eq!(s["irqs"]["45"]["effective"], "1", "{s}");
        assert_eq!(
            s["irqs"]["46"]["name"], "ITS-MSI 1572865 Edge mlx5_sf3@pci:0000:03:00.0",
            "{s}"
        );
        assert_eq!(s["ethtool"], "ok", "{s}");
        let q: Vec<&String> = s["rx_queues"]["queues"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(q, ["0", "1"], "{s}");
        assert_eq!(
            s["threads"],
            json!({"cpu0": {"nvme": 0}, "cpu1": {"tikv": 0}, "cpu2": {"iperf3": 0}, "cpu3": {"tikv": 0}}),
            "{s}"
        );
        assert_eq!(s["threads_truncated"], false, "{s}");
    }
}

/// The fixed sample the digest test reads: 2 cpus, ticks 3 (4 samples 1 s apart by /proc/uptime), 2 rx queues, 2 IRQs,
/// three tikv-server threads and one iperf3 thread. Hand-computed: cpu0 busy 120 of 300 jiffies (40 %), softirq 24
/// (8 %); cpu1 255 of 300 (85 %), softirq 30 (10 %). NET_RX cpu0 +2000 (25 %; 500, 1000, 500 per s), cpu1 +6000
/// (75 %; 2000, 2500, 1500 per s). Threads by their END cpu: cpu0 iperf3 120 and tikv 5 (thread 302 moved from cpu1),
/// cpu1 tikv 80 + 40. So cpu0 passes the NET_RX bar but its tikv share is 5 / 300; cpu1 (120 / 300 = 40 %) is the
/// overlap. Counting iperf3 as a contender would wrongly add cpu0 (125 / 300).
const NETCPU_FIXTURE: &str = "\
netcpu v1 iface=enp3s0f0s0 ticks=3 device=mlx5_core.sf.2 pci=0000:03:00.0
eth start rx_packets 1000
eth start rx_out_of_buffer 10
eth start rx_discards_phy 3
eth start rx0_packets 500
eth start rx0_bytes 50000
eth start rx0_xdp_drop 0
eth start rx0_buff_alloc_err 1
eth start rx1_packets 500
eth start rx1_bytes 50000
eth start rx1_xdp_drop 0
eth start rx1_buff_alloc_err 0
eth start rx_vport_rdma_unicast_bytes 7
ethdone start
irqhdr start CPU0       CPU1
irq start 45 0-1 0 |   100   0  ITS-MSI 1572864 Edge  mlx5_comp0@pci:0000:03:00.0
irq start 46 0-1 1 |   0   500  ITS-MSI 1572865 Edge  mlx5_comp1@pci:0000:03:00.0
irqdone start
thr start tikv-server 300 300 1 1000 500 tikv-server
thr start tikv-server 300 301 1 200 100 raftstore-0
thr start tikv-server 300 302 1 10 0 grpc-server-0
thr start iperf3 400 400 0 50 50 iperf3
thrdone start 4
softirqhdr CPU0       CPU1
stat 0 500.25 cpu0 100 0 50 800 0 10 40 0 0 0
stat 0 500.25 cpu1 200 0 100 600 0 20 80 0 0 0
softirq 0 500.25 NET_RX:       1000       2000
stat 1 501.25 cpu0 120 0 60 860 0 12 48 0 0 0
stat 1 501.25 cpu1 250 0 120 615 0 25 90 0 0 0
softirq 1 501.25 NET_RX:       1500       4000
stat 2 502.25 cpu0 140 0 70 920 0 14 56 0 0 0
stat 2 502.25 cpu1 300 0 140 630 0 30 100 0 0 0
softirq 2 502.25 NET_RX:       2500       6500
stat 3 503.25 cpu0 160 0 80 980 0 16 64 0 0 0
stat 3 503.25 cpu1 350 0 160 645 0 35 110 0 0 0
softirq 3 503.25 NET_RX:       3000       8000
samplesdone 4
eth end rx_packets 7000
eth end rx_out_of_buffer 790
eth end rx_discards_phy 3
eth end rx0_packets 900
eth end rx0_bytes 90000
eth end rx0_xdp_drop 0
eth end rx0_buff_alloc_err 1
eth end rx1_packets 5500
eth end rx1_bytes 550000
eth end rx1_xdp_drop 2
eth end rx1_buff_alloc_err 7
eth end rx_vport_rdma_unicast_bytes 7
ethdone end
irqhdr end CPU0       CPU1
irq end 45 0-1 0 |   2100   0  ITS-MSI 1572864 Edge  mlx5_comp0@pci:0000:03:00.0
irq end 46 0-1 1 |   0   6500  ITS-MSI 1572865 Edge  mlx5_comp1@pci:0000:03:00.0
irqdone end
thr end tikv-server 300 300 1 1060 520 tikv-server
thr end tikv-server 300 301 1 230 110 raftstore-0
thr end tikv-server 300 302 0 13 2 grpc-server-0
thr end iperf3 400 400 0 140 80 iperf3
thrdone end 4
netcpu done
";

/// `netcpu_digest` over NETCPU_FIXTURE: the exact busy and softirq shares, NET_RX deltas and rates, queue drop deltas,
/// the IRQ affinity map, per-cpu thread ticks and the overlap. DENY: an `ethtool=unavailable` text gives `rx_queues:
/// null` (never 0) and keeps the rest; a text cut before its samples end, one garbled sample, junk and empty text
/// give nulls, never an exception.
#[test]
fn netcpu_digest_on_a_hand_computed_fixture() {
    use std::io::Write as _;
    let dir = driver().parent().unwrap().to_owned();
    let code = format!(
        "import json, re, sys\nsys.path.insert(0, {dir:?})\nimport minio_session as m\n\
         t = sys.stdin.read()\n\
         na = re.sub(r'^eth start .*\\n', '', t, flags=re.M).replace('ethdone start', 'eth start ethtool=unavailable rc=1\\nethdone start')\n\
         cases = {{'full': t, 'unavailable': na, 'cut': t[:t.index('samplesdone')], \
         'garbled': t.replace('stat 2 502.25 cpu0 140', 'stat 2 502.25 cpu0 x40'), \
         'junk': 'junk\\nstat 1\\nirq start a b c d\\nthr start x\\nsamplesdone z\\nirqhdr start CPU0\\n', 'empty': ''}}\n\
         print(json.dumps({{k: m.netcpu_digest(v) for k, v in cases.items()}}))\n",
        dir = dir.to_str().unwrap()
    );
    let mut child = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(code)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("HARNESS: python3 runs");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(NETCPU_FIXTURE.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let d = &v["full"];
    assert_eq!(d["ticks"], 3, "{d}");
    assert_eq!(d["samples"], 4, "{d}");
    assert_eq!(d["rate_basis"], "uptime", "{d}");
    assert_eq!(d["seconds"], json!(3.0), "{d}");
    assert_eq!(
        d["cores"],
        json!({"cpu0": {"busy_pct": 40.0, "softirq_pct": 8.0, "jiffies": 300},
               "cpu1": {"busy_pct": 85.0, "softirq_pct": 10.0, "jiffies": 300}}),
        "{d}"
    );
    assert_eq!(
        d["net_rx"],
        json!({"cpu0": {"delta": 2000, "share_pct": 25.0, "max_per_s": 1000.0, "median_per_s": 500.0},
               "cpu1": {"delta": 6000, "share_pct": 75.0, "max_per_s": 2500.0, "median_per_s": 2000.0}}),
        "{d}"
    );
    assert_eq!(d["ethtool"], "ok", "{d}");
    assert_eq!(
        d["rx_queues"],
        json!({"queues": {"0": {"packets": 400, "drops": {"rx0_buff_alloc_err": 0, "rx0_xdp_drop": 0}},
                          "1": {"packets": 5000, "drops": {"rx1_buff_alloc_err": 7, "rx1_xdp_drop": 2}}},
               "rx_out_of_buffer": 780, "rx_discards_phy": 0}),
        "{d}"
    );
    assert_eq!(
        d["irqs"],
        json!({"45": {"name": "ITS-MSI 1572864 Edge mlx5_comp0@pci:0000:03:00.0", "affinity": "0-1",
                      "effective": "0", "affinity_changed": false, "delta": {"cpu0": 2000, "cpu1": 0}},
               "46": {"name": "ITS-MSI 1572865 Edge mlx5_comp1@pci:0000:03:00.0", "affinity": "0-1",
                      "effective": "1", "affinity_changed": false, "delta": {"cpu0": 0, "cpu1": 6000}}}),
        "{d}"
    );
    assert_eq!(
        d["threads"],
        json!({"cpu0": {"iperf3": 120, "tikv": 5}, "cpu1": {"tikv": 120}}),
        "{d}"
    );
    assert_eq!(d["overlap"], json!(["cpu1"]), "{d}");
    let u = &v["unavailable"];
    assert_eq!(u["ethtool"], "unavailable", "{u}");
    assert!(
        u["rx_queues"].is_null(),
        "unavailable is null, never 0: {u}"
    );
    assert_eq!(u["overlap"], json!(["cpu1"]), "the other parts stand: {u}");
    let c = &v["cut"];
    for k in ["cores", "net_rx", "rx_queues", "irqs", "threads", "overlap"] {
        assert!(c[k].is_null(), "cut: {k}: {c}");
    }
    let g = &v["garbled"];
    for k in ["cores", "net_rx", "overlap"] {
        assert!(g[k].is_null(), "garbled sample: {k}: {g}");
    }
    assert_eq!(g["threads"], d["threads"], "{g}");
    for case in ["junk", "empty"] {
        let j = &v[case];
        for k in ["cores", "net_rx", "rx_queues", "irqs", "threads", "overlap"] {
            assert!(j[k].is_null(), "{case}: {k}: {j}");
        }
    }
}

/// The digests of NETCPU_FIXTURE variants, each made by a Python expression over the fixture text `t`.
fn netcpu_variants(cases: &[(&str, &str)]) -> Value {
    use std::io::Write as _;
    let dir = driver().parent().unwrap().to_owned();
    let body: String = cases.iter().map(|(k, e)| format!("{k:?}: {e}, ")).collect();
    let code = format!(
        "import json, sys\nsys.path.insert(0, {dir:?})\nimport minio_session as m\nt = sys.stdin.read()\n\
         print(json.dumps({{k: m.netcpu_digest(v) for k, v in {{{body}}}.items()}}))\n",
        dir = dir.to_str().unwrap()
    );
    let mut child = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(code)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("HARNESS: python3 runs");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(NETCPU_FIXTURE.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    serde_json::from_slice(&o.stdout).unwrap()
}

/// XO ruling on #1504 (review M1): per-cpu iowait may go backwards (proc(5)). In the fixture, cpu1 takes 75 % of NET_RX
/// with tikv busy on it. When its iowait reads 5 at the start and 0 at the end, the digest still keeps cpu1 (295
/// jiffies) and `overlap` still names it. The old all-fields monotonic check dropped cpu1 and read `[]`, a false
/// "refuted". DENY: when a busy field goes backwards on that NET_RX cpu, the test is undecidable, so `overlap` is
/// null, never `[]`.
#[test]
fn netcpu_iowait_going_backwards_never_reads_a_false_refuted() {
    let v = netcpu_variants(&[
        (
            "iowait",
            "t.replace('stat 0 500.25 cpu1 200 0 100 600 0 20 80', 'stat 0 500.25 cpu1 200 0 100 600 5 20 80')",
        ),
        (
            "busyback",
            "t.replace('stat 3 503.25 cpu1 350 0 160', 'stat 3 503.25 cpu1 150 0 160')",
        ),
    ]);
    let d = &v["iowait"];
    assert_eq!(d["cores"]["cpu1"]["jiffies"], 295, "{d}");
    assert_eq!(d["overlap"], json!(["cpu1"]), "{d}");
    let d = &v["busyback"];
    assert_eq!(d["cores"]["cpu1"]["jiffies"], Value::Null, "{d}");
    assert_eq!(
        d["overlap"],
        Value::Null,
        "undecidable, never [] (refuted): {d}"
    );
}

/// XO ruling on #1504 (review M2): a kworker's comm follows its last workqueue, so a long-lived kworker can match only
/// at the end snapshot. In the fixture variant, `kworker/0:1H-nvme_tcp_wq` on cpu0 with 100000 lifetime ticks and a
/// starttime of 400 s, before the 500 s start snapshot, is skipped (threads_unbaselined 1). It never makes cpu0, with
/// its 25 % of NET_RX, a false overlap. The old "from 0" count put 100000 nvme ticks on cpu0. ALLOW control: a thread
/// that really started after the start snapshot (starttime 501 s) counts its ticks from 0.
#[test]
fn netcpu_a_thread_without_a_baseline_never_makes_a_false_overlap() {
    let v = netcpu_variants(&[(
        "kworker",
        "t.replace('thrdone start 4', 'thrdone start 4\\nclktck 100\\nthrup start 500.0', 1)\
           .replace('thrdone end 4', 'thr end kworker/0:1H-nvme_tcp_wq 900 900 0 90000 10000 st=40000 kworker\\n\
thr end iperf3 401 401 0 20 10 st=50100 iperf3\\nthrdone end 6', 1)",
    )]);
    let d = &v["kworker"];
    assert_eq!(d["threads_unbaselined"], 1, "{d}");
    assert_eq!(d["threads"]["cpu0"].get("nvme"), None, "{d}");
    assert_eq!(d["threads"]["cpu0"]["iperf3"], json!(120 + 30), "{d}");
    assert_eq!(d["overlap"], json!(["cpu1"]), "{d}");
}

/// DENY: `card_netcpu` takes no members, so an unknown one (or a value that is not an object) is refused by the config
/// check before anything runs.
#[test]
fn deny_an_unknown_card_netcpu_member_is_refused() {
    for (tag, v, want) in [
        (
            "member",
            json!({"iface": "enp3s0f0s1"}),
            "card_netcpu takes no members (unknown: iface)",
        ),
        ("bool", json!(true), "card_netcpu not"),
    ] {
        let b = Bed::new(&format!("rxs-{tag}"), json!({"config": {"card_netcpu": v}}));
        let cfg = b.p("config.json");
        let o = b.driver(&["plan", "--config", cfg.to_str().unwrap()], true);
        assert_eq!(o.status.code(), Some(3), "{tag}: {}", text(&o));
        assert!(text(&o).contains(want), "{tag}: {}", text(&o));
        assert!(b.calls().is_empty(), "{tag}: nothing ran");
    }
}
