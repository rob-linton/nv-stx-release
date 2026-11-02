//! The D36 T1 nv-stx arm launcher (`tests/benchmarks/d36-raw-s3/t1/nvstx/nvstx-launcher.sh`; lane nv-stx2, XO order of
//! 3 November 2026), run with bash against a stub `serve` binary: a small Python HTTPS server that answers
//! `GET /health/ready` with 200, so every gate is exercised before the real lb binary exists.
//! - **PRESERVE:** start, health, pid, empty (only each data dir's `nvstx/` subtree removed, the server healthy again),
//!   stop and a second stop all succeed, and health fails once stopped. `t1_bed.py precheck --mode bed` names neither
//!   `nvstx-launcher` nor `A3.1` with this launcher, a stub binary and a release `bin` record of that binary.
//! - **DENY:** a wildcard or public listen is a usage error (2) and nothing starts; credentials wider than 0600, and a
//!   binary whose sha256 is not `binary.sha256` (the A3.1 bytes), are NO DATA (3) and the binary never runs; a server
//!   that never becomes healthy makes `start` NO DATA (3) and is stopped.
//! - **Harness health:** `python3`, `openssl` and `curl` must exist, and the stub must answer when run directly; a test
//!   environment without them is NO DATA, reported as a panic naming the tool, never a pass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const STUB: &str = r#"#!/usr/bin/env python3
import http.server, os, ssl, sys
a = sys.argv[1:]
assert a[0] == "serve", a
opt = lambda k: a[a.index(k) + 1]
mark = os.environ.get("STUB_RAN_MARK")
if mark:
    open(mark, "w").write("ran")
host, port = opt("--listen").rsplit(":", 1)
healthy = os.environ.get("STUB_UNHEALTHY") is None
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if healthy and self.path == "/health/ready" else 503)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *x):
        pass
s = http.server.HTTPServer((host, int(port)), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(opt("--tls-cert"), opt("--tls-key"))
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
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

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

/// A scratch bed: remote dir, two data dirs, session PKI, a 0600 credential, the stub binary and its digest.
struct Bed {
    root: PathBuf,
    rem: PathBuf,
    bin: PathBuf,
}

impl Bed {
    fn new(name: &str, listen: &str) -> Bed {
        for t in ["python3", "openssl", "curl", "setsid", "sha256sum"] {
            need(t);
        }
        let root = std::env::temp_dir().join(format!("t1-nvstx-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rem = root.join("rem");
        for d in ["rem/nvstx", "d1", "d2", "pki"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let pki = root.join("pki");
        let o = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
            ])
            .arg("-keyout")
            .arg(pki.join("key.pem"))
            .arg("-out")
            .arg(pki.join("cert.pem"))
            .args([
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ])
            .output()
            .unwrap();
        assert!(o.status.success(), "NO DATA: openssl: {o:?}");
        std::fs::copy(pki.join("cert.pem"), pki.join("ca.pem")).unwrap();
        let bin = root.join("nv-stx-lb");
        std::fs::write(&bin, STUB).unwrap();
        chmod(&bin, "755");
        let creds = root.join("creds");
        std::fs::write(
            &creds,
            "access_key_id=t1test\nsecret_access_key=NOTsecretTEST0042\n",
        )
        .unwrap();
        chmod(&creds, "600");
        let b = Bed { root, rem, bin };
        std::fs::write(b.rem.join("nvstx/binary.sha256"), sha256(&b.bin) + "\n").unwrap();
        b.env(listen);
        b
    }

    fn env(&self, listen: &str) {
        let r = &self.root;
        let body = format!(
            "NVSTX_BIN={}\nNVSTX_LISTEN={listen}\nNVSTX_DATA_DIRS={},{}\nNVSTX_TLS_CERT={}\nNVSTX_TLS_KEY={}\n\
             NVSTX_CA={}\nNVSTX_CREDS={}\n",
            self.bin.display(),
            r.join("d1").display(),
            r.join("d2").display(),
            r.join("pki/cert.pem").display(),
            r.join("pki/key.pem").display(),
            r.join("pki/ca.pem").display(),
            r.join("creds").display()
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
            .env("NVSTX_START_TIMEOUT_S", "15");
        for (k, v) in extra {
            c.env(k, v);
        }
        c.output().unwrap()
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
fn the_launcher_starts_serves_health_empties_and_stops_the_arm() {
    let listen = format!("127.0.0.1:{}", free_port());
    let b = Bed::new("ok", &listen);
    let o = b.run("start", &[]);
    assert_eq!(code(&o), 0, "start: {o:?}");
    assert_eq!(code(&b.run("health", &[])), 0);
    let pid = b.run("pid", &[]);
    assert_eq!(code(&pid), 0);
    let pid: u32 = String::from_utf8_lossy(&pid.stdout).trim().parse().unwrap();
    assert!(
        Path::new(&format!("/proc/{pid}")).exists(),
        "pid {pid} is not alive"
    );
    // A3.7: empty removes only each data dir's nvstx/ subtree and brings the arm back healthy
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
    assert_eq!(code(&b.run("health", &[])), 0, "healthy again after empty");
    assert_eq!(code(&b.run("stop", &[])), 0);
    assert_eq!(code(&b.run("stop", &[])), 0, "a second stop is a no-op");
    assert_ne!(code(&b.run("health", &[])), 0, "health after stop");
    assert_ne!(code(&b.run("pid", &[])), 0, "pid after stop");
}

#[test]
fn the_launcher_refuses_a_wildcard_or_public_listen_and_starts_nothing() {
    for listen in ["0.0.0.0:9443", "8.8.8.8:9443", "*:9443", "[::]:9443"] {
        let b = Bed::new("listen", listen);
        let mark = b.root.join("ran");
        let o = b.run("start", &[("STUB_RAN_MARK", mark.to_str().unwrap())]);
        assert_eq!(code(&o), 2, "{listen}: {o:?}");
        assert!(!mark.exists(), "{listen}: the binary ran");
    }
}

#[test]
fn the_launcher_runs_only_the_a3_1_bytes_with_private_credentials() {
    let listen = format!("127.0.0.1:{}", free_port());
    // a binary whose sha256 is not binary.sha256: NO DATA, never run
    let b = Bed::new("sha", &listen);
    std::fs::write(b.rem.join("nvstx/binary.sha256"), "0".repeat(64) + "\n").unwrap();
    let mark = b.root.join("ran");
    let o = b.run("start", &[("STUB_RAN_MARK", mark.to_str().unwrap())]);
    assert_eq!(code(&o), 3, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("binary-sha256-mismatch"));
    assert!(!mark.exists(), "a binary other than the A3.1 bytes ran");
    drop(b);
    // credentials wider than 0600: NO DATA, never run
    let b = Bed::new("creds", &listen);
    chmod(&b.root.join("creds"), "644");
    let mark = b.root.join("ran");
    let o = b.run("start", &[("STUB_RAN_MARK", mark.to_str().unwrap())]);
    assert_eq!(code(&o), 3, "{o:?}");
    assert!(!mark.exists(), "the binary ran with wide credentials");
    drop(b);
    // PRESERVE (paired): the same bed with the right digest and 0600 credentials starts
    let b = Bed::new("pair", &listen);
    assert_eq!(code(&b.run("start", &[])), 0);
}

#[test]
fn a_server_that_never_becomes_healthy_is_no_data_and_stopped() {
    let listen = format!("127.0.0.1:{}", free_port());
    let b = Bed::new("unhealthy", &listen);
    let o = b.run(
        "start",
        &[("STUB_UNHEALTHY", "1"), ("NVSTX_START_TIMEOUT_S", "3")],
    );
    assert_eq!(code(&o), 3, "{o:?}");
    assert!(
        !b.rem.join("nvstx/nvstx.pid").exists(),
        "the unhealthy server was left running"
    );
}

/// `t1_bed.py precheck --mode bed` stops naming `nvstx-launcher` and `A3.1` once the launcher exists and the record
/// names the binary it starts (the moment the real lb binary and its `xtask dist` record land).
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
