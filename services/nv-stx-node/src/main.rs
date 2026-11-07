//! `nv-stx-node`: the single-process lb + storage deployment profile (B5, phase 1;
//! `PLANS/implementation/notes/B5-single-process-node.md`). Opt-in, never the default; the split binaries stay.
//!
//! `nv-stx-node --lb-config <lb.json> --storage-config <storage.json> --run-dir <dir>` runs storage, then the lb, in
//! this one process. Phase 1 keeps the transport: the lb dials storage's `rpc.sock` exactly as in the split profile, so
//! every storage check (the HELLO and `verify_lb`, the session keys, `exec::admit`, the permit, the CRCs) runs on the
//! same bytes. Each half reports to its own notification socket in `<run-dir>`; the node sends one `READY=1` to the
//! supervisor once both are ready, and exits with the lb's status. On a clean stop (both halves receive the signal) it
//! waits for storage too; on any other lb exit the process exits at once and storage's state is crash-consistent by
//! design (SEAM-04 durability receipts).
#![forbid(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Usage error: never restarted (SEAM-19 INV-DEP-30).
const EXIT_USAGE: u8 = 64;
/// Internal error.
const EXIT_SOFTWARE: u8 = 70;
/// How long storage may take to report READY before the node gives up (its pools open before READY).
const STORAGE_READY_BUDGET: Duration = Duration::from_secs(300);
/// One poll of a half's notification socket.
const POLL: Duration = Duration::from_millis(200);

struct Args {
    lb_config: OsString,
    storage_config: OsString,
    run_dir: PathBuf,
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Args> {
    let (mut lb, mut st, mut run) = (None, None, None);
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        let slot = match flag.to_str() {
            Some("--lb-config") => &mut lb,
            Some("--storage-config") => &mut st,
            Some("--run-dir") => &mut run,
            _ => return None,
        };
        if slot.replace(it.next()?).is_some() {
            return None;
        }
    }
    Some(Args {
        lb_config: lb?,
        storage_config: st?,
        run_dir: PathBuf::from(run?),
    })
}

/// A half's notification socket: bound fresh in the run directory, with a read timeout for polling.
fn notify_socket(dir: &Path, half: &str) -> std::io::Result<(UnixDatagram, &'static OsStr)> {
    let path = dir.join(format!("node-{half}.notify"));
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let sock = UnixDatagram::bind(&path)?;
    sock.set_read_timeout(Some(POLL))?;
    // the half keeps the path for its whole life, which is the process's
    let leaked: &'static OsStr = Box::leak(path.into_os_string().into_boxed_os_str());
    Ok((sock, leaked))
}

/// Whether one datagram from a half reports `field` (`READY=1`, `STOPPING=1`).
fn reports(msg: &[u8], field: &str) -> bool {
    msg.split(|b| *b == b'\n')
        .any(|line| line == field.as_bytes())
}

/// Waits until the half behind `sock` reports `READY=1`, its thread ends, or `budget` passes. `true` when it is ready.
fn wait_ready(sock: &UnixDatagram, half: &JoinHandle<u8>, budget: Option<Duration>) -> bool {
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    loop {
        if let Ok(n) = sock.recv(&mut buf)
            && reports(buf.get(..n).unwrap_or(&[]), "READY=1")
        {
            return true;
        }
        if half.is_finished() || budget.is_some_and(|b| start.elapsed() > b) {
            return false;
        }
    }
}

fn run(args: Args) -> u8 {
    if let Err(e) = std::fs::create_dir_all(&args.run_dir) {
        tracing::error!(error = %e, dir = %args.run_dir.display(), "the node's run directory cannot be created");
        return EXIT_SOFTWARE;
    }
    let (Ok((st_sock, st_path)), Ok((lb_sock, lb_path))) = (
        notify_socket(&args.run_dir, "storage"),
        notify_socket(&args.run_dir, "lb"),
    ) else {
        tracing::error!(dir = %args.run_dir.display(), "the node's notification sockets cannot be bound");
        return EXIT_SOFTWARE;
    };
    let supervisor = match nv_stx_runtime_notify() {
        Some(n) => n,
        None => return EXIT_SOFTWARE,
    };
    // storage first: it installs the process-wide state (the bed log, the aws-lc provider) and binds rpc.sock
    let st_args = vec![OsString::from("--config"), args.storage_config];
    let storage = std::thread::Builder::new()
        .name("node-storage".into())
        .spawn(move || {
            nv_stx_storage::run_main(
                st_args,
                nv_stx_storage::Host {
                    notify_socket: Some(st_path),
                },
            )
        });
    let Ok(storage) = storage else {
        return EXIT_SOFTWARE;
    };
    if !wait_ready(&st_sock, &storage, Some(STORAGE_READY_BUDGET)) {
        tracing::error!("storage did not report READY; the lb is not started");
        return if storage.is_finished() {
            storage.join().unwrap_or(EXIT_SOFTWARE)
        } else {
            EXIT_SOFTWARE
        };
    }
    tracing::info!("node: storage ready; starting the lb");
    let lb_args = vec![OsString::from("--config"), args.lb_config];
    let lb = std::thread::Builder::new()
        .name("node-lb".into())
        .spawn(move || {
            nv_stx_lb::run_main(
                lb_args,
                nv_stx_lb::Host {
                    notify_socket: Some(lb_path),
                    shared_process: true,
                },
            )
        });
    let Ok(lb) = lb else {
        return EXIT_SOFTWARE;
    };
    if wait_ready(&lb_sock, &lb, None) {
        tracing::info!("node: lb ready; READY=1");
        let _ = supervisor.ready();
        // relay the lb's stop report, then wait for it to end
        let mut buf = [0u8; 4096];
        while !lb.is_finished() {
            if let Ok(n) = lb_sock.recv(&mut buf)
                && reports(buf.get(..n).unwrap_or(&[]), "STOPPING=1")
            {
                let _ = supervisor.stopping();
            }
        }
    }
    let code = lb.join().unwrap_or(EXIT_SOFTWARE);
    if code == 0 {
        // a clean stop: storage received the same signal; its exit status reports its own stop
        return storage.join().unwrap_or(EXIT_SOFTWARE);
    }
    code
}

/// The supervisor's notifier (the environment's `NOTIFY_SOCKET`), or `None` after logging why it is unusable.
fn nv_stx_runtime_notify() -> Option<nv_stx_runtime::notify::Notifier> {
    match nv_stx_runtime::notify::Notifier::from_env() {
        Ok(n) => Some(n),
        Err(e) => {
            tracing::error!(rule = "NOTIFY_SOCKET", error = %e, "the notification socket is unusable");
            None
        }
    }
}

fn main() -> ExitCode {
    let Some(args) = parse(std::env::args_os().skip(1)) else {
        tracing::error!(
            rule = "usage",
            "nv-stx-node takes `--lb-config <path> --storage-config <path> --run-dir <dir>`"
        );
        return ExitCode::from(EXIT_USAGE);
    };
    ExitCode::from(run(args))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test module; SEAM-01 §3.11")]
    use super::*;

    fn p(a: &[&str]) -> Option<Args> {
        parse(a.iter().map(OsString::from))
    }

    #[test]
    fn the_three_flags_are_required_once_each() {
        const ALL: [&str; 6] = [
            "--lb-config",
            "a",
            "--storage-config",
            "b",
            "--run-dir",
            "c",
        ];
        const REORDERED: [&str; 6] = [
            "--run-dir",
            "c",
            "--lb-config",
            "a",
            "--storage-config",
            "b",
        ];
        const REPEATED: [&str; 8] = [
            "--lb-config",
            "a",
            "--lb-config",
            "a",
            "--storage-config",
            "b",
            "--run-dir",
            "c",
        ];
        assert!(p(&ALL).is_some());
        // order is free
        assert!(p(&REORDERED).is_some());
        // a missing flag, a repeated flag, an unknown flag and a flag without a value are usage errors
        assert!(p(&["--lb-config", "a", "--storage-config", "b"]).is_none());
        assert!(p(&REPEATED).is_none());
        assert!(p(&["--config", "a"]).is_none());
        assert!(p(&["--lb-config", "a", "--storage-config", "b", "--run-dir"]).is_none());
    }

    #[test]
    fn readiness_lines_are_matched_whole() {
        assert!(reports(b"READY=1", "READY=1"));
        assert!(reports(b"STATUS=x\nREADY=1", "READY=1"));
        assert!(!reports(b"READY=10", "READY=1"));
        assert!(!reports(b"STATUS=READY=1", "READY=1"));
    }
}
