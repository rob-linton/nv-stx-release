//! `nv-stx-node`: the single-process lb + storage deployment profile (B5, phase 1;
//! `PLANS/implementation/notes/B5-single-process-node.md`). Opt-in, never the default; the split binaries stay.
//!
//! It starts only with `--opt-in single-process` (XO ruling closing q31, 7 November 2026): never the default, and never
//! for a confidential or multi-tenant posture, because lb and storage then share one address space.
//!
//! `nv-stx-node --lb-config <lb.json> --storage-config <storage.json> --run-dir <dir> --opt-in single-process` runs
//! storage, then the lb, in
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

/// The one value of `--opt-in`: the operator's explicit choice of this profile (XO ruling closing q31, 7 November
/// 2026). The split profile is the default; this one never starts without it.
const OPT_IN: &str = "single-process";

struct Args {
    lb_config: OsString,
    storage_config: OsString,
    run_dir: PathBuf,
}

/// Why the arguments were refused.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// A missing, repeated, unknown or valueless flag.
    Usage,
    /// The flags are well formed but `--opt-in single-process` is absent or names another value.
    NoOptIn,
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, Refused> {
    let (mut lb, mut st, mut run, mut opt) = (None, None, None, None);
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        let slot = match flag.to_str() {
            Some("--lb-config") => &mut lb,
            Some("--storage-config") => &mut st,
            Some("--run-dir") => &mut run,
            Some("--opt-in") => &mut opt,
            _ => return Err(Refused::Usage),
        };
        if slot.replace(it.next().ok_or(Refused::Usage)?).is_some() {
            return Err(Refused::Usage);
        }
    }
    let (Some(lb), Some(st), Some(run)) = (lb, st, run) else {
        return Err(Refused::Usage);
    };
    // B5 (q31): opt-in only, never the default, never for a confidential or multi-tenant posture
    if opt.as_deref() != Some(OsStr::new(OPT_IN)) {
        return Err(Refused::NoOptIn);
    }
    Ok(Args {
        lb_config: lb,
        storage_config: st,
        run_dir: PathBuf::from(run),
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

/// Relays a storage notification's `STATUS=` lines (the data readiness the launcher and `systemctl status` read) and
/// `WATCHDOG=1` to the supervisor (B5 review MED-1). `READY=1` and `STOPPING=1` stay the node's own: the node is ready
/// once both halves are, and it stops with the lb.
fn relay(msg: &[u8], supervisor: &nv_stx_runtime::notify::Notifier) {
    for line in msg.split(|b| *b == b'\n') {
        if let Some(text) = line.strip_prefix(b"STATUS=") {
            if let Ok(text) = std::str::from_utf8(text) {
                let _ = supervisor.status(text);
            }
        } else if line == b"WATCHDOG=1" {
            let _ = supervisor.watchdog();
        }
    }
}

/// After READY, keeps relaying storage's notifications until its socket fails (the process exits with the lb).
fn relay_storage(sock: UnixDatagram, supervisor: nv_stx_runtime::notify::Notifier) {
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => relay(buf.get(..n).unwrap_or(&[]), &supervisor),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}

/// Waits until the half behind `sock` reports `READY=1`, its thread ends, or `budget` passes. `true` when it is ready.
/// Every datagram read is handed to `seen` first.
fn wait_ready(
    sock: &UnixDatagram,
    half: &JoinHandle<u8>,
    budget: Option<Duration>,
    mut seen: impl FnMut(&[u8]),
) -> bool {
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    loop {
        if let Ok(n) = sock.recv(&mut buf) {
            let msg = buf.get(..n).unwrap_or(&[]);
            seen(msg);
            if reports(msg, "READY=1") {
                return true;
            }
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
    if !wait_ready(&st_sock, &storage, Some(STORAGE_READY_BUDGET), |m| {
        relay(m, &supervisor)
    }) {
        tracing::error!("storage did not report READY; the lb is not started");
        return if storage.is_finished() {
            storage.join().unwrap_or(EXIT_SOFTWARE)
        } else {
            EXIT_SOFTWARE
        };
    }
    tracing::info!("node: storage ready; starting the lb");
    let relay_to = supervisor.clone();
    if std::thread::Builder::new()
        .name("node-storage-notify".into())
        .spawn(move || relay_storage(st_sock, relay_to))
        .is_err()
    {
        return EXIT_SOFTWARE;
    }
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
    if wait_ready(&lb_sock, &lb, None, |_| {}) {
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
    match parse(std::env::args_os().skip(1)) {
        // SEAM-01 INV-WS-52: the process default, in this target's own sources where `xtask dist`'s audit looks
        Ok(_) if !nv_stx_storage::install_crypto_provider() => ExitCode::from(EXIT_SOFTWARE),
        Ok(args) => ExitCode::from(run(args)),
        Err(Refused::Usage) => {
            tracing::error!(
                rule = "usage",
                "nv-stx-node takes `--lb-config <path> --storage-config <path> --run-dir <dir> --opt-in single-process`"
            );
            ExitCode::from(EXIT_USAGE)
        }
        Err(Refused::NoOptIn) => {
            tracing::error!(
                rule = "opt-in",
                "the single-process profile starts only with `--opt-in single-process`: it shares one address space \
                 between lb and storage, so it is never the default and never for a confidential or multi-tenant \
                 posture; run nv-stx-lb and nv-stx-storage for the split profile"
            );
            ExitCode::from(EXIT_USAGE)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test module; SEAM-01 §3.11")]
    use super::*;

    fn p(a: &[&str]) -> Result<Args, Refused> {
        parse(a.iter().map(OsString::from))
    }

    const FLAGS: [&str; 6] = [
        "--lb-config",
        "a",
        "--storage-config",
        "b",
        "--run-dir",
        "c",
    ];

    fn with(extra: &[&'static str]) -> Vec<&'static str> {
        FLAGS.iter().copied().chain(extra.iter().copied()).collect()
    }

    #[test]
    fn the_flags_are_required_once_each() {
        const REORDERED: [&str; 8] = [
            "--opt-in",
            "single-process",
            "--run-dir",
            "c",
            "--lb-config",
            "a",
            "--storage-config",
            "b",
        ];
        assert!(p(&with(&["--opt-in", "single-process"])).is_ok());
        // order is free
        assert!(p(&REORDERED).is_ok());
        // a missing flag, a repeated flag, an unknown flag and a flag without a value are usage errors
        let usage = |a: &[&str]| matches!(p(a), Err(Refused::Usage));
        assert!(usage(&[
            "--lb-config",
            "a",
            "--storage-config",
            "b",
            "--opt-in",
            "single-process"
        ]));
        assert!(usage(&with(&[
            "--lb-config",
            "a",
            "--opt-in",
            "single-process"
        ])));
        assert!(usage(&with(&["--config", "a"])));
        assert!(usage(&with(&["--opt-in"])));
        assert!(usage(&with(&[
            "--opt-in",
            "single-process",
            "--opt-in",
            "single-process"
        ])));
    }

    #[test]
    fn the_profile_does_not_start_without_the_explicit_opt_in() {
        // DENY: the three configuration flags alone, or an opt-in naming anything else, never select the profile
        assert!(matches!(p(&FLAGS), Err(Refused::NoOptIn)));
        for other in [
            "",
            "yes",
            "true",
            "1",
            "Single-Process",
            "single-process ",
            "split",
        ] {
            assert!(
                matches!(p(&with(&["--opt-in", other])), Err(Refused::NoOptIn)),
                "{other:?}"
            );
        }
        // ALLOW: the exact opt-in
        let a = p(&with(&["--opt-in", "single-process"])).unwrap();
        assert_eq!(
            (a.lb_config, a.storage_config, a.run_dir),
            ("a".into(), "b".into(), PathBuf::from("c"))
        );
    }

    #[test]
    fn storage_status_and_watchdog_are_relayed_but_never_its_ready() {
        let dir = std::env::temp_dir().join(format!("nvstx-node-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sup.sock");
        let sup = UnixDatagram::bind(&path).unwrap();
        sup.set_nonblocking(true).unwrap();
        let n = nv_stx_runtime::notify::Notifier::Path(path);
        relay(
            b"STATUS=data=ready; meta=ready\nREADY=1\nWATCHDOG=1\nSTOPPING=1",
            &n,
        );
        let mut got = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(k) = sup.recv(&mut buf) {
            got.push(String::from_utf8_lossy(&buf[..k]).into_owned());
        }
        assert_eq!(got, ["STATUS=data=ready; meta=ready", "WATCHDOG=1"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn readiness_lines_are_matched_whole() {
        assert!(reports(b"READY=1", "READY=1"));
        assert!(reports(b"STATUS=x\nREADY=1", "READY=1"));
        assert!(!reports(b"READY=10", "READY=1"));
        assert!(!reports(b"STATUS=READY=1", "READY=1"));
    }
}
