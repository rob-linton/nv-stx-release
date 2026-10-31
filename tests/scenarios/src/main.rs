//! `nv-stx-scenarios`: real-card and multi-card scenario driver (SEAM-01 §3.19), with the WP-M0-03 runner.
//!
//! `nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--publish]` runs one `nv-stx.m0.runner.plan.v1`
//! plan on the fsp01 card through an already-open SSH ControlMaster (LAB-RUNBOOK §2: BatchMode, no password
//! fallback; this tool never reads credentials), prints the run record, and with `--publish` writes it to
//! `evidence/runs/<run_id>/` (`nv_stx_testkit::publish`). Scenarios are never `#[test]` functions, so
//! `cargo test --workspace` cannot report a vacuous pass for a missing card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_testkit::publish::{Blob, publish};
use nv_stx_testkit::runner::{
    RunPlan, ScriptOutput, Session, SystemClock, Transport, assemble, execute, validate_plan,
};
use std::io::{BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.3";

/// The fixed two-hop command: the workstation reaches fsp01 through the ControlMaster, fsp01 reaches the card with
/// key auth, and the card runs `bash -s` reading the script from stdin. Nothing variable is ever on argv
/// (LAB-RUNBOOK §2.4: argv through two hops is re-parsed by the fsp01 shell).
fn ssh_args(cfg: &str) -> Vec<String> {
    [
        "-F",
        cfg,
        "-o",
        "ControlMaster=no",
        "-o",
        "BatchMode=yes",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "fsp01",
        "ssh -o BatchMode=yes -o PasswordAuthentication=no bf3 bash -s",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

struct SshTransport {
    cfg: String,
}

impl Transport for SshTransport {
    fn run_script(&mut self, script: &str) -> std::io::Result<ScriptOutput> {
        let mut c = Command::new("ssh")
            .args(ssh_args(&self.cfg))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut i) = c.stdin.take() {
            i.write_all(script.as_bytes())?;
        }
        let o = c.wait_with_output()?;
        Ok(ScriptOutput {
            status: o.status.code(),
            stdout: o.stdout,
            stderr: o.stderr,
        })
    }

    fn stream(&mut self, script: &str) -> std::io::Result<Session> {
        let mut c = Command::new("ssh")
            .args(ssh_args(&self.cfg))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let mut stdin = c
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("no stdin"))?;
        stdin.write_all(script.as_bytes())?;
        stdin.flush()?;
        let stdout = c
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("no stdout"))?;
        Ok(Session {
            stdin: Box::new(stdin),
            stdout: Box::new(BufReader::new(stdout)),
            wait: Box::new(move || c.wait().ok().and_then(|s| s.code())),
        })
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = || {
        eprintln!("usage: nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--publish]");
        ExitCode::from(2)
    };
    if args.get(1).map(String::as_str) != Some("run") {
        return usage();
    }
    let (Some(plan_path), Some(cfg)) = (arg(&args, "--plan"), arg(&args, "--ssh-config")) else {
        return usage();
    };
    let plan: RunPlan = match std::fs::read_to_string(&plan_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nv-stx-scenarios: plan: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = validate_plan(&plan) {
        eprintln!("nv-stx-scenarios: plan: {}", e.join("; "));
        return ExitCode::from(2);
    }
    let mut t = SshTransport { cfg };
    let x = execute(&plan, &mut t, &SystemClock, &|p| std::fs::read(p));
    let rec = assemble(&plan, &x);
    match serde_json::to_string_pretty(&rec) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("nv-stx-scenarios: record: {e}"),
    }
    if args.iter().any(|a| a == "--publish") {
        let blobs: Vec<Blob> = x
            .files
            .iter()
            .map(|(n, b)| Blob {
                name: n.clone(),
                bytes: b.clone(),
            })
            .collect();
        let root = PathBuf::from(".");
        match publish(&root, rec, &blobs) {
            Ok(dir) => println!("published {}", dir.display()),
            Err(e) => {
                eprintln!("nv-stx-scenarios: not published: {}", e.join("; "));
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_argv_is_fixed_and_never_carries_a_script() {
        let a = ssh_args("/run/user/1000/w/ssh_config");
        assert_eq!(a.len(), 12);
        assert_eq!(
            a[11],
            "ssh -o BatchMode=yes -o PasswordAuthentication=no bf3 bash -s"
        );
        assert!(a.contains(&"BatchMode=yes".to_owned()));
        assert!(a.contains(&"PasswordAuthentication=no".to_owned()));
        assert!(
            a.contains(&"ControlMaster=no".to_owned()),
            "a client never becomes a master"
        );
    }
}
