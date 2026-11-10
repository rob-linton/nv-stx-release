//! The console's log (SEAM-18 §3.4; the operator runbook's WP-D1-01 T2/T8 lines): the real `nv-stx-console` binary
//! writes each `tracing` event of `init` and `serve` as one `nvstx.log.v1` line on stderr, `svc` `console`, and
//! nothing of it on stdout. The oracles are independent of the subscriber: the binary's own stdout (`console_id`) and
//! the listen address this test chose.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-console");
const PW: &str = "correct horse battery staple";
/// How long `serve` may take to log that it listens.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);

/// One stderr line as an `nvstx.log.v1` record with `svc` `console` (panics otherwise).
fn record(line: &str) -> serde_json::Value {
    let r: serde_json::Value = serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("not one JSON record per line ({e}): {line}"));
    assert_eq!(r["schema"], "nvstx.log.v1", "{line}");
    assert_eq!(r["svc"], "console", "{line}");
    assert_eq!(r["scope"], "system", "{line}");
    assert_eq!(r["origin"], "core", "{line}");
    assert!(r["ts"].is_string() && r["mono_ns"].is_u64(), "{line}");
    r
}

#[test]
fn init_and_serve_write_their_events_as_nvstx_log_v1_lines_on_stderr() {
    let dir = std::env::temp_dir().join(format!("nvstx-console-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state: PathBuf = dir.join("state");

    // init: the password on stdin; stdout keeps its two lines, stderr has exactly the one event
    let mut child = Command::new(BIN)
        .args(["init", "--state-dir"])
        .arg(&state)
        .args(["--admin", "console-admin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("harness: the console binary runs");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let out = String::from_utf8(o.stdout).unwrap();
    let console_id = out
        .lines()
        .find_map(|l| l.strip_prefix("console_id "))
        .unwrap_or_else(|| panic!("stdout: {out}"));
    assert!(!out.contains("nvstx.log.v1"), "stdout: {out}");
    let err = String::from_utf8(o.stderr).unwrap();
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 1, "stderr: {err}");
    let r = record(lines[0]);
    assert_eq!(r["sev"], "INFO", "{err}");
    assert_eq!(
        r["msg"], "console initialised with its first administrator",
        "{err}"
    );
    // the encoder keeps the event's field names as written (`f.console_id`), under the record's `f` object
    assert_eq!(r["f"]["f.console_id"], console_id, "{err}");
    // the encoder's deny-by-default filter: a principal-named field is written redacted
    assert_eq!(r["f"]["f.principal_id"], "[redacted]", "{err}");
    assert!(!err.contains(PW), "stderr: {err}");

    // serve: the first start issues the anchor (WARN) and then logs that console.api serves on the chosen address
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let listen = format!("127.0.0.1:{port}");
    let mut child = Command::new(BIN)
        .args(["serve", "--state-dir"])
        .arg(&state)
        .args(["--listen", &listen, "--name", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("harness: the console binary runs");
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + SERVE_TIMEOUT;
    let mut seen = Vec::new();
    let serving = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = rx.recv_timeout(left) else {
            let _ = child.kill();
            panic!(
                "no `console.api serving` line within {SERVE_TIMEOUT:?}; stderr so far: {seen:#?}"
            );
        };
        let r = record(&line);
        seen.push(line);
        if r["msg"] == "console.api serving (tls.console)" {
            break r;
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    assert_eq!(serving["sev"], "INFO", "{seen:#?}");
    assert_eq!(serving["f"]["f.listen"], listen.as_str(), "{seen:#?}");
    assert!(
        seen.iter().any(|l| {
            let r = record(l);
            r["sev"] == "WARN"
                && r["msg"]
                    .as_str()
                    .is_some_and(|m| m.starts_with("console.api issued a new TLS anchor"))
        }),
        "{seen:#?}"
    );
    let mut stdout = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut stdout).unwrap();
    assert!(stdout.is_empty(), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}
