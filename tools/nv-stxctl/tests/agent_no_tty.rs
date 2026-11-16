//! S2.19 slice 2 (plan §2 rule 5, §3 "No-TTY"; XO ruling D2): the shipping `nv-stxctl` binary never prompts unless
//! asked to. Each case runs the binary with stdin on `/dev/null`, in a new session with no controlling terminal
//! (`setsid`, where the host has it) and a 5 s watchdog that kills a run that waits for input. It must exit by itself,
//! with exit 2 for a missing secret, exactly one envelope on stdout (the default `--output agent`) and one human line
//! on stderr.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A fresh directory for one case.
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstxctl-notty-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// `setsid`, if the host has it: the run then has no controlling terminal even when the test runner has one.
fn setsid() -> Option<&'static str> {
    ["/usr/bin/setsid", "/bin/setsid"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

/// Runs the binary with `args` under the watchdog: (exit, stdout, stderr). A run still alive after 5 s is killed and
/// the test fails: it waited for input.
fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_nv-stxctl");
    let mut cmd = match setsid() {
        Some(s) => {
            let mut c = Command::new(s);
            c.arg("--wait").arg(bin);
            c
        }
        None => Command::new(bin),
    };
    let mut child = cmd
        .args(args)
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?}: still running after 5 s: it waited for input");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// The one envelope on stdout.
fn envelope(stdout: &str) -> serde_json::Value {
    assert_eq!(stdout.lines().count(), 1, "one envelope: {stdout}");
    let v: serde_json::Value = serde_json::from_str(stdout).unwrap();
    assert!(
        v["schema"].as_str().unwrap().starts_with("nv-stxctl.v1/"),
        "{stdout}"
    );
    v
}

/// DENY (D2): a missing password is exit 2 naming the flags, never a prompt, at node authority (`login`) and on the
/// card (`node claim`); the secret-printing `claim-info` without `--secret-out` is exit 2 with nothing sent.
#[test]
fn a_missing_secret_exits_2_without_a_prompt() {
    let d = tmp("missing");
    let token = d.join("token");
    let token = token.to_str().unwrap();
    let sock = d.join("absent.sock");
    let sock = sock.to_str().unwrap();
    for (args, needle) in [
        (
            vec![
                "--endpoint",
                "https://127.0.0.1:9",
                "--ca-file",
                "/nonexistent-mk.pem",
                "--token-file",
                token,
                "login",
                "--username",
                "admin",
            ],
            "--password-prompt",
        ),
        (
            vec!["node", "claim", "--admin", "admin", "--socket", sock],
            "--password-prompt",
        ),
        (vec!["node", "claim-info", "--socket", sock], "--secret-out"),
    ] {
        let (code, out, err) = run(&d, &args);
        assert_eq!(code, 2, "{args:?}: {err}");
        let v = envelope(&out);
        assert_eq!(v["error"]["kind"], "invalid_argument", "{out}");
        assert!(
            v["error"]["message"].as_str().unwrap().contains(needle),
            "{out}"
        );
        assert_eq!(err.lines().count(), 1, "one human line: {err}");
        assert!(
            !err.contains("Password:") && !err.contains("password: "),
            "{err}"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (D2): `--password-prompt` asks for the terminal, and with no terminal (stdin `/dev/null`, a new session) it is
/// exit 2 at once, never a wait: `node claim` opens `/dev/tty`, which a session with no controlling terminal lacks.
#[test]
fn an_asked_for_prompt_with_no_terminal_exits_2_at_once() {
    // never a skip: without setsid the run could keep a controlling terminal the runner has
    assert!(
        setsid().is_some(),
        "setsid (util-linux) is needed to run with no controlling terminal"
    );
    let d = tmp("prompt");
    let sock = d.join("absent.sock");
    let (code, out, err) = run(
        &d,
        &[
            "node",
            "claim",
            "--admin",
            "admin",
            "--password-prompt",
            "--socket",
            sock.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 2, "{err}");
    let v = envelope(&out);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no terminal"),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(d);
}
