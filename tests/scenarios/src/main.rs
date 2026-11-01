//! `nv-stx-scenarios`: real-card and multi-card scenario driver (SEAM-01 §3.19), with the WP-M0-03 runner.
//!
//! `nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--publish]` runs one `nv-stx.m0.runner.plan.v1`
//! plan on the fsp01 card through an already-open SSH ControlMaster (LAB-RUNBOOK §2: BatchMode, no password
//! fallback; this tool never reads credentials), prints the run record, and with `--publish` writes it to
//! `evidence/runs/<run_id>/` (`nv_stx_testkit::publish`). Scenarios are never `#[test]` functions, so
//! `cargo test --workspace` cannot report a vacuous pass for a missing card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_testkit::publish::{Blob, publish, publish_bundle};
use nv_stx_testkit::runner::{
    RunPlan, STAGE_CHUNK_BYTES, ScriptOutput, Session, SystemClock, Target, Transport, assemble,
    execute, set_nvme_t2_idle_rate, stage_file, unstage, validate_plan,
};
use std::io::{BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.8";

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
        local_session(c, stdin, sigterm)
    }
}

/// Sends SIGTERM to `pid` with kill(1) (this crate forbids `unsafe`); true when kill succeeded.
fn sigterm(pid: u32) -> bool {
    Command::new("kill")
        .arg(pid.to_string())
        .status()
        .is_ok_and(|s| s.success())
}

/// Wraps a spawned local client (stdout piped) as a runner [`Session`]; `signal` ends it on a qualification cut.
fn local_session(
    mut c: Child,
    stdin: ChildStdin,
    signal: fn(u32) -> bool,
) -> std::io::Result<Session> {
    let stdout = c
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("no stdout"))?;
    let pid = c.id();
    let child = Arc::new(Mutex::new(c));
    let waiter = Arc::clone(&child);
    Ok(Session {
        stdin: Box::new(stdin),
        stdout: Box::new(BufReader::new(stdout)),
        // Polls instead of blocking in `wait()`, so `cut` can take the lock while the client runs.
        wait: Box::new(move || {
            loop {
                match waiter.lock().map(|mut g| g.try_wait()) {
                    Ok(Ok(Some(s))) => return s.code(),
                    Ok(Ok(None)) => {}
                    _ => return None,
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }),
        // Kills only this local client (the qualification cut, M0 F08), never anything remote, and only while it is
        // unreaped: the lock is held and `try_wait` saw it running, so its pid cannot have been reused by another
        // process. A cut after the session ended does nothing.
        cut: Box::new(move || {
            if let Ok(mut g) = child.lock()
                && matches!(g.try_wait(), Ok(None))
                && !signal(pid)
            {
                eprintln!("nv-stx-scenarios: qualification cut: kill {pid} failed");
            }
        }),
    })
}

/// `--out`: a local, unpublished copy for curation (for example under the gitignored `.nv-stx-dev/`): the record as
/// `run-record.unpublished.json` and every blob under its own name. Blob names are the runner's fixed file names and
/// `build-provenance.json`, never paths.
fn write_out(dir: &std::path::Path, record_json: &str, blobs: &[Blob]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("run-record.unpublished.json"), record_json)?;
    for b in blobs {
        if b.name.contains('/') || b.name.starts_with('.') {
            return Err(std::io::Error::other(format!(
                "blob name `{}` is not a plain file name",
                b.name
            )));
        }
        std::fs::write(dir.join(&b.name), &b.bytes)?;
    }
    Ok(())
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = || {
        eprintln!(
            "usage: nv-stx-scenarios run --plan <plan.json> --ssh-config <cfg> [--nvme-t2-idle-rate <s/s>] [--out <dir>] [--publish]\n       \
             nv-stx-scenarios publish-bundle --name <bundle> <local-path>=<published-name> ...\n       \
             nv-stx-scenarios stage --ssh-config <cfg> --data-mount <m> --dir <m/.../nv-stx-stage-x> <local>=<name> ...\n       \
             nv-stx-scenarios unstage --ssh-config <cfg> --data-mount <m> --dir <m/.../nv-stx-stage-x>"
        );
        ExitCode::from(2)
    };
    let sub = args.get(1).map(String::as_str);
    if sub == Some("stage") || sub == Some("unstage") {
        let (Some(cfg), Some(mount), Some(dir)) = (
            arg(&args, "--ssh-config"),
            arg(&args, "--data-mount"),
            arg(&args, "--dir"),
        ) else {
            return usage();
        };
        let mut t = SshTransport { cfg };
        if sub == Some("unstage") {
            return match unstage(&mut t, &dir, &mount) {
                Ok(()) => {
                    println!("unstaged {dir}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {e}");
                    ExitCode::from(1)
                }
            };
        }
        // Every `<local>=<name>` argument after the flags is staged once, in order.
        let specs: Vec<&String> = args
            .iter()
            .skip(2)
            .filter(|a| !a.starts_with("--") && a.contains('='))
            .collect();
        if specs.is_empty() {
            return usage();
        }
        for spec in specs {
            let Some((path, name)) = spec.split_once('=') else {
                return usage();
            };
            let data = match std::fs::read(path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {path}: {e}");
                    return ExitCode::from(2);
                }
            };
            match stage_file(&mut t, &dir, &mount, name, &data, STAGE_CHUNK_BYTES) {
                Ok(d) => println!("staged {dir}/{name} sha256={d} bytes={}", data.len()),
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    if args.get(1).map(String::as_str) == Some("publish-bundle") {
        let Some(name) = arg(&args, "--name") else {
            return usage();
        };
        let mut blobs = Vec::new();
        for spec in args.iter().skip(4) {
            let Some((path, as_name)) = spec.split_once('=') else {
                return usage();
            };
            match std::fs::read(path) {
                Ok(bytes) => blobs.push(Blob {
                    name: as_name.to_owned(),
                    bytes,
                }),
                Err(e) => {
                    eprintln!("nv-stx-scenarios: {path}: {e}");
                    return ExitCode::from(2);
                }
            }
        }
        return match publish_bundle(&PathBuf::from("."), &name, &blobs) {
            Ok((dir, refs)) => {
                println!("published {}", dir.display());
                for r in refs {
                    println!("{} {} {}", r.sha256, r.bytes, r.path);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("nv-stx-scenarios: not published: {}", e.join("; "));
                ExitCode::from(1)
            }
        };
    }
    if args.get(1).map(String::as_str) != Some("run") {
        return usage();
    }
    let (Some(plan_path), Some(cfg)) = (arg(&args, "--plan"), arg(&args, "--ssh-config")) else {
        return usage();
    };
    let mut plan: RunPlan = match std::fs::read_to_string(&plan_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("nv-stx-scenarios: plan: {e}");
            return ExitCode::from(2);
        }
    };
    // The window pre-check's measured boot-NVMe T2 idle rate (operator decision, 1 November 2026, 13:28); the value
    // reaches the run record through the guard result's `nvme_t2`.
    if let Some(r) = arg(&args, "--nvme-t2-idle-rate") {
        let set = r
            .parse::<f64>()
            .map_err(|e| e.to_string())
            .and_then(|v| set_nvme_t2_idle_rate(&mut plan, v));
        if let Err(e) = set {
            eprintln!("nv-stx-scenarios: --nvme-t2-idle-rate {r}: {e}");
            return ExitCode::from(2);
        }
    }
    // The CLI always reaches the card over SSH, so a plan without build provenance is refused here (XO decision,
    // 1 November 2026); `execute` checks it again through `Transport::target`.
    if let Err(e) = validate_plan(&plan, Target::Card) {
        eprintln!("nv-stx-scenarios: plan: {}", e.join("; "));
        return ExitCode::from(2);
    }
    let mut t = SshTransport { cfg };
    let x = execute(&plan, &mut t, &SystemClock, &|p| std::fs::read(p));
    let rec = assemble(&plan, &x);
    let record_json = match serde_json::to_string_pretty(&rec) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nv-stx-scenarios: record: {e}");
            return ExitCode::from(1);
        }
    };
    println!("{record_json}");
    let mut blobs: Vec<Blob> = x
        .files
        .iter()
        .map(|(n, b)| Blob {
            name: n.clone(),
            bytes: b.clone(),
        })
        .collect();
    if let Some(p) = &plan.provenance {
        match serde_json::to_vec_pretty(p) {
            Ok(b) => blobs.push(Blob {
                name: "build-provenance.json".into(),
                bytes: b,
            }),
            Err(e) => eprintln!("nv-stx-scenarios: provenance: {e}"),
        }
    }
    if let Some(out) = arg(&args, "--out") {
        let dir = PathBuf::from(out).join(&plan.run_id);
        match write_out(&dir, &record_json, &blobs) {
            Ok(()) => eprintln!("wrote {}", dir.display()),
            Err(e) => {
                eprintln!("nv-stx-scenarios: --out: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if args.iter().any(|a| a == "--publish") {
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

    static SIGNALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counting_sigterm(pid: u32) -> bool {
        SIGNALS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        sigterm(pid)
    }

    fn cat_session() -> Session {
        let mut c = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = c.stdin.take().unwrap();
        local_session(c, stdin, counting_sigterm).unwrap()
    }

    #[test]
    fn cut_signals_only_a_running_unreaped_client() {
        use std::sync::atomic::Ordering::SeqCst;
        // PRESERVE: a cut while the client runs signals it once and ends it (SIGTERM: no exit code).
        let s = cat_session();
        let before = SIGNALS.load(SeqCst);
        (s.cut)();
        assert_eq!(SIGNALS.load(SeqCst), before + 1);
        assert_eq!((s.wait)(), None, "the running client was killed");
        // DENY: once the client has exited and been reaped, a late cut sends no signal at all: the pid may already
        // belong to another process. Closing stdin ends `cat` with 0.
        let s = cat_session();
        drop(s.stdin);
        assert_eq!((s.wait)(), Some(0));
        let before = SIGNALS.load(SeqCst);
        (s.cut)();
        assert_eq!(
            SIGNALS.load(SeqCst),
            before,
            "a late cut must not signal a reaped pid"
        );
    }

    #[test]
    fn out_writes_the_record_and_every_blob_and_refuses_paths() {
        let dir = std::env::temp_dir().join(format!("nvstx-scenarios-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blobs = [
            Blob {
                name: "result.json".into(),
                bytes: b"{\"end\":1}".to_vec(),
            },
            Blob {
                name: "build-provenance.json".into(),
                bytes: b"{}".to_vec(),
            },
        ];
        // PRESERVE: the record and each blob land byte-exact.
        write_out(&dir.join("r1"), "{\"rec\":1}", &blobs).unwrap();
        assert_eq!(
            std::fs::read(dir.join("r1/run-record.unpublished.json")).unwrap(),
            b"{\"rec\":1}"
        );
        assert_eq!(
            std::fs::read(dir.join("r1/result.json")).unwrap(),
            blobs[0].bytes
        );
        assert!(dir.join("r1/build-provenance.json").is_file());
        // DENY: a blob name that is a path never writes outside the run directory.
        let bad = [Blob {
            name: "../escape".into(),
            bytes: vec![1],
        }];
        assert!(write_out(&dir.join("r2"), "{}", &bad).is_err());
        assert!(!dir.join("escape").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn committed_qualification_plans_validate() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/runs");
        let mut n = 0;
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "json") {
                let plan: RunPlan =
                    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
                // Every committed plan is a valid definition; one that carries build provenance is also ready
                // for the card. A plan without it is a definition only: the CLI refuses it (Target::Card).
                assert_eq!(
                    validate_plan(&plan, Target::OffCardDryRun),
                    Ok(()),
                    "{}",
                    p.display()
                );
                if plan.provenance.is_some() {
                    assert_eq!(
                        validate_plan(&plan, Target::Card),
                        Ok(()),
                        "{}",
                        p.display()
                    );
                } else {
                    assert!(
                        validate_plan(&plan, Target::Card).is_err(),
                        "{}",
                        p.display()
                    );
                }
                n += 1;
            }
        }
        assert!(n >= 2, "found {n} plans in {}", dir.display());
    }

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
