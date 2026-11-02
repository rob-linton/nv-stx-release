//! The D36 T1 nv-stx arm launcher (`tests/benchmarks/d36-raw-s3/t1/nvstx/nvstx-launcher.sh`; lane nv-stx2, XO orders of
//! 3 November 2026), run with bash against two stub binaries (storage and lb): a small Python program that sends
//! `READY=1` over the launcher's `NOTIFY_SOCKET` and `STOPPING=1` on SIGTERM, and records its argv and the order of
//! starts and stops. It serves nothing: readiness is sd_notify, never a TCP accept (SEAM-12 INV-NET-10).
//! - **PRESERVE:** start runs storage, then lb, each READY before the next; health 0; pid prints the lb's live PID;
//!   empty removes only each data dir's `nvstx/` subtree and the arm is ready again; stop stops lb, then storage; a
//!   second stop is a no-op; health fails once stopped. Precheck accepts this launcher with the lb binary's record.
//! - **DENY:** a wildcard or public listen is a usage error (2) and nothing starts; a binary whose sha256 is not its
//!   recorded one, and a TLS key or credential fixture wider than 0600, are NO DATA (3) and nothing runs; an lb that
//!   never sends READY makes start NO DATA (3) and both processes are stopped; the lb's argv never carries the
//!   credential fixture (SEAM-08 INV-RPC-19: the lb never holds a client secret), only storage's does.
//! - **Harness health:** `python3` and `sha256sum` must exist; a test environment without them is NO DATA, reported as
//!   a panic naming the tool, never a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const STUB: &str = r#"#!/usr/bin/env python3
import os, signal, socket, sys, time
name = os.path.basename(sys.argv[0])
a = sys.argv[1:]
run = a[a.index("--run-dir") + 1]
open(os.path.join(run, name + ".argv"), "w").write("\n".join(a))
def note(line):
    open(os.path.join(run, "order.log"), "a").write(line + "\n")
def notify(msg):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(msg.encode(), os.environ["NOTIFY_SOCKET"])
def stop(*_):
    notify("STOPPING=1")
    note("stop " + name)
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
note("start " + name)
if os.environ.get("STUB_NO_READY") != name:
    notify("READY=1")
while True:
    time.sleep(1)
"#;

fn launcher() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/nvstx/nvstx-launcher.sh")
}

fn need(tool: &str) {
    let ok = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "NO DATA: {tool} is not installed in this test environment"
    );
}

fn chmod(p: &Path, mode: &str) {
    assert!(
        Command::new("chmod")
            .arg(mode)
            .arg(p)
            .status()
            .unwrap()
            .success()
    );
}

fn sha256(p: &Path) -> String {
    let out = Command::new("sha256sum").arg(p).output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

/// A scratch bed: remote dir, two data dirs, bed PKI files, a 0600 credential fixture, the two stubs and their digests.
struct Bed {
    root: PathBuf,
    rem: PathBuf,
}

impl Bed {
    fn new(name: &str, listen: &str) -> Bed {
        for t in ["python3", "sha256sum", "setsid"] {
            need(t);
        }
        let root = std::env::temp_dir().join(format!("t1-nvstx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rem = root.join("rem");
        for d in ["rem/nvstx", "d1", "d2", "pki"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in ["pki/cert.pem", "pki/ca.pem"] {
            std::fs::write(root.join(f), "test certificate").unwrap();
        }
        let key = root.join("pki/key.pem");
        std::fs::write(&key, "test key").unwrap();
        chmod(&key, "600");
        let fixture = root.join("cred-fixture");
        std::fs::write(&fixture, "access_key_id=t1test\n").unwrap();
        chmod(&fixture, "600");
        for role in ["storage", "lb"] {
            let bin = root.join(format!("nv-stx-{role}"));
            std::fs::write(&bin, STUB).unwrap();
            chmod(&bin, "755");
            std::fs::write(
                rem.join(format!("nvstx/{role}.sha256")),
                sha256(&bin) + "\n",
            )
            .unwrap();
        }
        let b = Bed { root, rem };
        b.env(listen);
        b
    }

    fn env(&self, listen: &str) {
        let r = &self.root;
        let body = format!(
            "NVSTX_STORAGE_BIN={}\nNVSTX_LB_BIN={}\nNVSTX_LISTEN={listen}\nNVSTX_DATA_DIRS={},{}\n\
             NVSTX_TLS_CERT={}\nNVSTX_TLS_KEY={}\nNVSTX_CA={}\nNVSTX_CRED_FIXTURE={}\n",
            r.join("nv-stx-storage").display(),
            r.join("nv-stx-lb").display(),
            r.join("d1").display(),
            r.join("d2").display(),
            r.join("pki/cert.pem").display(),
            r.join("pki/key.pem").display(),
            r.join("pki/ca.pem").display(),
            r.join("cred-fixture").display()
        );
        let p = self.rem.join("nvstx/arm.env");
        std::fs::write(&p, body).unwrap();
        chmod(&p, "600");
    }

    fn run(&self, cmd: &str, extra: &[(&str, &str)]) -> Output {
        let mut c = Command::new("bash");
        c.arg(launcher())
            .arg(cmd)
            .arg("--remote-dir")
            .arg(&self.rem)
            .env("NVSTX_START_TIMEOUT_S", "10");
        for (k, v) in extra {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    fn order(&self) -> Vec<String> {
        std::fs::read_to_string(self.rem.join("nvstx/order.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn argv(&self, role: &str) -> String {
        std::fs::read_to_string(self.rem.join(format!("nvstx/nv-stx-{role}.argv")))
            .unwrap_or_default()
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = self.run("stop", &[]);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

#[test]
fn storage_starts_before_the_lb_and_stops_after_it() {
    let b = Bed::new("ok", "127.0.0.1:19443");
    let o = b.run("start", &[]);
    assert_eq!(code(&o), 0, "start: {o:?}");
    assert_eq!(b.order(), ["start nv-stx-storage", "start nv-stx-lb"]);
    assert_eq!(code(&b.run("health", &[])), 0);
    let pid = b.run("pid", &[]);
    assert_eq!(code(&pid), 0);
    let pid: u32 = String::from_utf8_lossy(&pid.stdout).trim().parse().unwrap();
    assert!(
        b.argv("lb").contains("--listen\n127.0.0.1:19443"),
        "{}",
        b.argv("lb")
    );
    assert!(
        Path::new(&format!("/proc/{pid}")).exists(),
        "lb pid {pid} is not alive"
    );
    // SEAM-08 INV-RPC-19: the credential fixture reaches storage (D12 test-doubles input), never the lb
    let fixture = b.root.join("cred-fixture").display().to_string();
    assert!(b.argv("storage").contains(&fixture));
    assert!(
        !b.argv("lb").contains(&fixture),
        "the lb was given the credential: {}",
        b.argv("lb")
    );
    // A3.7: empty removes only each data dir's nvstx/ subtree and brings the arm back ready
    std::fs::write(b.root.join("d1/keep"), "kept").unwrap();
    std::fs::write(b.root.join("d1/nvstx/object"), "arm data").unwrap();
    let o = b.run("empty", &[]);
    assert_eq!(code(&o), 0, "empty: {o:?}");
    assert!(
        b.root.join("d1/keep").exists(),
        "empty removed a file outside nvstx/"
    );
    assert!(
        !b.root.join("d1/nvstx/object").exists(),
        "empty left the arm's data"
    );
    assert_eq!(code(&b.run("health", &[])), 0, "ready again after empty");
    assert_eq!(code(&b.run("stop", &[])), 0);
    let order = b.order();
    assert_eq!(
        order[order.len() - 2..],
        ["stop nv-stx-lb", "stop nv-stx-storage"],
        "{order:?}"
    );
    assert_eq!(code(&b.run("stop", &[])), 0, "a second stop is a no-op");
    assert_ne!(code(&b.run("health", &[])), 0, "health after stop");
}

#[test]
fn the_launcher_refuses_a_wildcard_or_public_listen_and_starts_nothing() {
    for listen in ["0.0.0.0:9443", "8.8.8.8:9443", "*:9443", "[::]:9443"] {
        let b = Bed::new("listen", listen);
        let o = b.run("start", &[]);
        assert_eq!(code(&o), 2, "{listen}: {o:?}");
        assert!(b.order().is_empty(), "{listen}: a binary ran");
    }
}

#[test]
fn only_the_recorded_bytes_run_with_private_key_and_fixture() {
    for (what, prep) in [
        ("storage digest", "storage.sha256"),
        ("lb digest", "lb.sha256"),
        ("tls key", "key"),
        ("credential fixture", "fixture"),
    ] {
        let b = Bed::new("deny", "127.0.0.1:19444");
        match prep {
            "key" => chmod(&b.root.join("pki/key.pem"), "644"),
            "fixture" => chmod(&b.root.join("cred-fixture"), "644"),
            f => std::fs::write(b.rem.join("nvstx").join(f), "0".repeat(64) + "\n").unwrap(),
        }
        let o = b.run("start", &[]);
        assert_eq!(code(&o), 3, "{what}: {o:?}");
        assert!(b.order().is_empty(), "{what}: a binary ran");
    }
    // PRESERVE (paired): the same bed unchanged starts
    let b = Bed::new("pair", "127.0.0.1:19444");
    assert_eq!(code(&b.run("start", &[])), 0);
}

#[test]
fn an_lb_that_never_sends_ready_is_no_data_and_both_stop() {
    let b = Bed::new("noready", "127.0.0.1:19445");
    let o = b.run(
        "start",
        &[
            ("STUB_NO_READY", "nv-stx-lb"),
            ("NVSTX_START_TIMEOUT_S", "2"),
        ],
    );
    assert_eq!(code(&o), 3, "{o:?}");
    let order = b.order();
    assert!(
        order.contains(&"stop nv-stx-lb".to_owned())
            && order.contains(&"stop nv-stx-storage".to_owned()),
        "{order:?}"
    );
    assert!(!b.rem.join("nvstx/lb.pid").exists() && !b.rem.join("nvstx/storage.pid").exists());
}

/// `t1_bed.py precheck --mode bed` stops naming `nvstx-launcher` and `A3.1` once the launcher exists and the record
/// names the lb binary (the moment the real lb binary and its `xtask dist` record land).
#[test]
fn precheck_accepts_this_launcher_with_a_matching_release_record() {
    need("python3");
    let d = std::env::temp_dir().join(format!("t1-nvstx-pre-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let bin = d.join("nv-stx-lb");
    std::fs::write(&bin, STUB).unwrap();
    let rec = d.join("record.json");
    let write_rec = |sha: &str| {
        std::fs::write(
            &rec,
            format!(
                r#"{{"profile": "release", "artifact_kind": "bin", "binary": {{"sha256": "{sha}"}}}}"#
            ),
        )
        .unwrap();
    };
    let cfg = d.join("cfg.json");
    std::fs::write(
        &cfg,
        format!(
            r#"{{"hosts": {{"storage": {{"alias": "s"}}, "client": {{"alias": "c"}}}}, "outbox": "{}",
               "nvstx_launcher": "{}", "nvstx_build_record": "{}", "nvstx_binary": "{}"}}"#,
            d.display(),
            launcher().display(),
            rec.display(),
            bin.display()
        ),
    )
    .unwrap();
    let t1 = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/benchmarks/d36-raw-s3/t1/bed/t1_bed.py");
    let precheck = || {
        let o = Command::new("python3")
            .args(["-I", "-B"])
            .arg(&t1)
            .args(["precheck", "--mode", "bed", "--config"])
            .arg(&cfg)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    // DENY: a record of other bytes still fails A3.1
    write_rec(&"0".repeat(64));
    let err = precheck();
    assert!(err.contains("A3.1 "), "{err}");
    assert!(
        !err.contains("nvstx-launcher "),
        "the launcher is present: {err}"
    );
    // PRESERVE: the record of exactly the launched binary
    write_rec(&sha256(&bin));
    let err = precheck();
    assert!(
        !err.contains("A3.1 ") && !err.contains("nvstx-launcher "),
        "{err}"
    );
    std::fs::remove_dir_all(d).unwrap();
}
