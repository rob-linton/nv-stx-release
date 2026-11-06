//! The host seams of `nv-stxctl core enable|disable` (SEAM-19 §3.16): the system manager ([`Systemd`]), the
//! process view ([`Proc`]) and the filesystem root ([`Root`]).
//!
//! Production drives systemd by executing `/usr/bin/systemctl` with a cleared environment, a fixed argv, bounded
//! output and a time bound; it checks the effective uid through `nv_stx_identity::keystore` (an existing dependency)
//! and walks the cgroup v2 tree of `nvstx.slice` with std only, so `nv-stxctl` gains no dependency. The test
//! constructors are `#[cfg(test)]` (the same pattern as `nv-stx-helper prepare`'s `Host`, plan §2.6): there is no
//! dry-run flag, no root-prefix flag and no environment input, because any of them would be production argv for a
//! root command.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// The system manager's control binary. Never resolved through `PATH`.
pub(crate) const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Flags every `systemctl` call carries, before the verb: no pager, and never a password prompt.
pub(crate) const SYSTEMCTL_FLAGS: [&str; 2] = ["--no-pager", "--no-ask-password"];

/// The core helper, run directly by `core enable` with the same argv as the agent unit's `ExecStartPre=+`
/// (`packaging/core/systemd/nv-stx-agent.service`).
pub(crate) const HELPER_BIN: &str = "/usr/lib/nv-stx/core/bin/nv-stx-helper";

/// The one argument `prepare` takes (SEAM-19 §3.6 "`prepare` rules").
pub(crate) const HELPER_PREPARE: &str = "prepare";

/// The bound on each `systemctl` call (plan §15.1 R23). A `start` can block for `TimeoutStartSec=` plus restarts.
pub(crate) const SYSTEMCTL_BOUND: Duration = Duration::from_secs(60);

/// The bound on the direct `prepare` run. `prepare` ends itself at its own 20 s overall deadline (plan §15.1 R12) and
/// prints its summary line; this kill bound is later than that, so a healthy `prepare` is never cut before it can
/// report.
pub(crate) const PREPARE_BOUND: Duration = Duration::from_secs(30);

/// The bytes of a child's stderr (and of `prepare`'s stdout) that are kept and relayed.
pub(crate) const STDERR_CAP: usize = 4 << 10;

/// The bytes of `systemctl`'s stdout that are kept. A larger listing is reported as truncated, and a truncated
/// listing is never read as complete (a busy unit could be past the cut).
pub(crate) const SYSTEMCTL_STDOUT_CAP: usize = 1 << 20;

/// How often a running child is polled for exit.
const POLL: Duration = Duration::from_millis(20);

/// How long the output of an exited (or killed) child is waited for. A grandchild that keeps the pipe open past this
/// leaves the output marked truncated instead of hanging the command.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// How a bounded child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// It exited with this status.
    Exited(i32),
    /// It was killed by a signal it did not send itself.
    Signalled,
    /// The time bound expired and it was killed, or its status could not be collected: its outcome is unknown.
    TimedOut,
    /// It could not be started; nothing ran.
    SpawnFailed,
}

/// A bounded child's status and captured output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Output {
    pub(crate) status: Status,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    /// Either stream was longer than its cap, or did not close in time.
    pub(crate) truncated: bool,
}

impl Output {
    /// An output with this status and nothing captured.
    pub(crate) fn bare(status: Status) -> Self {
        Self {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
        }
    }
}

/// Runs `program args` with a cleared environment, stdin from `/dev/null`, stdout and stderr captured up to their
/// caps, and a time bound after which the child is killed.
pub(crate) fn run_bounded<S: AsRef<OsStr>>(
    program: &str,
    args: &[S],
    bound: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
) -> Output {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return Output::bare(Status::SpawnFailed);
    };
    let out_rx = drain(child.stdout.take(), stdout_cap);
    let err_rx = drain(child.stderr.take(), stderr_cap);
    let deadline = Instant::now() + bound;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().map_or(Status::Signalled, Status::Exited),
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            // The bound expired, or the status could not be collected: kill it and report the outcome as unknown.
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break Status::TimedOut;
            }
        }
    };
    // One grace period for both streams together.
    let until = Instant::now() + DRAIN_GRACE;
    let (stdout, t_out) = out_rx
        .recv_timeout(until.saturating_duration_since(Instant::now()))
        .unwrap_or((Vec::new(), true));
    let (stderr, t_err) = err_rx
        .recv_timeout(until.saturating_duration_since(Instant::now()))
        .unwrap_or((Vec::new(), true));
    Output {
        status,
        stdout,
        stderr,
        truncated: t_out || t_err,
    }
}

/// Reads `src` to its end on a thread, keeping at most `cap` bytes (and draining the rest, so the child never
/// blocks on a full pipe). Sends the kept bytes and whether anything was dropped.
fn drain<R: Read + Send + 'static>(src: Option<R>, cap: usize) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    match src {
        Some(mut r) => {
            thread::spawn(move || {
                let mut kept = Vec::new();
                let mut dropped = false;
                let mut buf = [0u8; 4096];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let room = cap.saturating_sub(kept.len());
                            if n > room {
                                dropped = true;
                            }
                            kept.extend_from_slice(&buf[..n.min(room)]);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => {
                            dropped = true;
                            break;
                        }
                    }
                }
                let _ = tx.send((kept, dropped));
            });
        }
        None => {
            let _ = tx.send((Vec::new(), false));
        }
    }
    rx
}

/// The system manager, as `core enable|disable` drive it. Production executes [`SYSTEMCTL`] and [`HELPER_BIN`]; the
/// test fake records every call in order so each test asserts the exact sequence.
pub(crate) trait Systemd {
    /// `systemctl --no-pager --no-ask-password <args>`, bounded by [`SYSTEMCTL_BOUND`].
    fn systemctl(&mut self, args: &[&str]) -> Output;
    /// `nv-stx-helper prepare`, bounded by [`PREPARE_BOUND`], output bounded by [`STDERR_CAP`].
    fn prepare(&mut self) -> Output;
    /// Waits `d` between two state reads while a unit settles (the fake records it and steps its model instead).
    fn pause(&mut self, d: Duration);
}

/// The production [`Systemd`]: executes the real binaries.
pub(crate) struct HostSystemd;

impl Systemd for HostSystemd {
    fn systemctl(&mut self, args: &[&str]) -> Output {
        let argv: Vec<&str> = SYSTEMCTL_FLAGS.iter().chain(args).copied().collect();
        run_bounded(
            SYSTEMCTL,
            &argv,
            SYSTEMCTL_BOUND,
            SYSTEMCTL_STDOUT_CAP,
            STDERR_CAP,
        )
    }

    fn prepare(&mut self) -> Output {
        run_bounded(
            HELPER_BIN,
            &[HELPER_PREPARE],
            PREPARE_BOUND,
            STDERR_CAP,
            STDERR_CAP,
        )
    }

    fn pause(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The filesystem root every path is resolved under, and the uid that counts as root there.
///
/// Production is `/` with uid 0 ([`Root::system`], the only non-test constructor). A test roots a temporary
/// directory and maps its own uid to root, so the type, mode and identity checks run unchanged on an unprivileged
/// builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Root {
    base: PathBuf,
    root_uid: u32,
}

impl Root {
    /// The real root: `/`, uid 0.
    pub(crate) fn system() -> Self {
        Self {
            base: PathBuf::from("/"),
            root_uid: 0,
        }
    }

    /// A temporary root whose files the test uid owns, with that uid counting as root.
    #[cfg(test)]
    pub(crate) fn for_test(base: PathBuf, root_uid: u32) -> Self {
        Self { base, root_uid }
    }

    /// `abs` (an absolute path constant) under this root.
    pub(crate) fn path(&self, abs: &str) -> PathBuf {
        self.base.join(abs.trim_start_matches('/'))
    }

    /// The uid that counts as root.
    pub(crate) fn root_uid(&self) -> u32 {
        self.root_uid
    }

    #[cfg(test)]
    pub(crate) fn base(&self) -> &Path {
        &self.base
    }
}

/// The cgroup v2 node of the nv-stx slice tree (OD-DEP-23 requires cgroup v2).
pub(crate) const NVSTX_SLICE_CGROUP: &str = "/sys/fs/cgroup/nvstx.slice";

/// The core's own slice: the agent and its oneshots live here, and they are not roles.
pub(crate) const CORE_SLICE: &str = "nvstx-core.slice";

/// The most cgroup directories the walk visits before it gives up (fail closed).
pub(crate) const MAX_CGROUP_DIRS: usize = 4096;

/// The caller's credentials and the live processes under `nvstx.slice`.
pub(crate) trait Proc {
    /// `Ok` when this process's effective uid is `uid`; `Err` with the reason otherwise, including when the uid cannot
    /// be read or is unmapped (fail closed).
    fn runs_as(&self, uid: u32) -> Result<(), String>;
    /// The first cgroup under `nvstx.slice`, outside [`CORE_SLICE`], that holds a process, as a path relative to the
    /// slice; `None` if there is none (or the slice does not exist). An error means the tree could not be read in
    /// full, which never counts as idle.
    fn live_slice_process(&self) -> Result<Option<String>, String>;
}

/// The production [`Proc`]: the effective uid from the one reader (`nv_stx_net::proc_ids`, through
/// `nv_stx_identity::keystore`), and `/sys/fs/cgroup/nvstx.slice` under a [`Root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostProc {
    slice: PathBuf,
    /// Tests only: the effective uid the temporary root's process runs as.
    #[cfg(test)]
    euid: Option<u32>,
}

impl HostProc {
    /// The process view under `root`.
    pub(crate) fn new(root: &Root) -> Self {
        Self {
            slice: root.path(NVSTX_SLICE_CGROUP),
            #[cfg(test)]
            euid: None,
        }
    }

    /// Tests only: the process view under `root`, running as `euid`.
    #[cfg(test)]
    pub(crate) fn with_euid(root: &Root, euid: u32) -> Self {
        Self {
            euid: Some(euid),
            ..Self::new(root)
        }
    }

    #[cfg(test)]
    pub(crate) fn slice(&self) -> &Path {
        &self.slice
    }
}

impl Proc for HostProc {
    fn runs_as(&self, uid: u32) -> Result<(), String> {
        #[cfg(test)]
        if let Some(euid) = self.euid {
            return if euid == uid {
                Ok(())
            } else {
                Err(format!("effective uid {euid} is not {uid}"))
            };
        }
        // SEAM-13 INV-ID-58: the uid comes only from the one reader; unreadable or unmapped ids refuse
        nv_stx_identity::keystore::check_uid_is_process(uid).map_err(|e| e.to_string())
    }

    fn live_slice_process(&self) -> Result<Option<String>, String> {
        let found = find_live_cgroup(&self.slice)?;
        Ok(found.map(|p| {
            let rel = p.strip_prefix(&self.slice).unwrap_or(&p);
            format!("nvstx.slice/{}", rel.display())
                .trim_end_matches('/')
                .to_owned()
        }))
    }
}

/// Walks the cgroup tree under `top` (skipping [`CORE_SLICE`]) and returns the first directory whose `cgroup.procs`
/// lists a process. A cgroup removed during the walk is skipped; any other read error, or more than
/// [`MAX_CGROUP_DIRS`] directories, is an error.
pub(crate) fn find_live_cgroup(top: &Path) -> Result<Option<PathBuf>, String> {
    let mut stack = vec![top.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > MAX_CGROUP_DIRS {
            return Err(format!(
                "more than {MAX_CGROUP_DIRS} cgroups under {}",
                top.display()
            ));
        }
        match fs::read(dir.join("cgroup.procs")) {
            Ok(procs) => {
                if procs.iter().any(|b| !b.is_ascii_whitespace()) {
                    return Ok(Some(dir));
                }
            }
            // Not instantiated (the slice has never run anything), or removed during the walk.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot read {}/cgroup.procs: {e}", dir.display())),
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot list {}: {e}", dir.display())),
        };
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
            let file_type = entry
                .file_type()
                .map_err(|e| format!("cannot stat {}: {e}", entry.path().display()))?;
            if file_type.is_dir() && entry.file_name() != CORE_SLICE {
                stack.push(entry.path());
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    //! CT-DEP-81 (unit half): the production seams themselves. The bounded runner is exercised against real
    //! programs, and the production constructors are pinned to the real paths.
    use super::*;

    #[test]
    fn ct_dep_81_root_system_is_slash_with_uid_0() {
        let root = Root::system();
        assert_eq!(root.base(), Path::new("/"));
        assert_eq!(root.root_uid(), 0);
        assert_eq!(
            root.path("/etc/nv-stx/node.toml"),
            Path::new("/etc/nv-stx/node.toml")
        );
        let proc_ = HostProc::new(&root);
        assert_eq!(proc_.slice(), Path::new("/sys/fs/cgroup/nvstx.slice"));
    }

    #[test]
    fn ct_dep_81_production_paths_and_bounds_are_fixed() {
        assert_eq!(SYSTEMCTL, "/usr/bin/systemctl");
        assert_eq!(SYSTEMCTL_FLAGS, ["--no-pager", "--no-ask-password"]);
        assert_eq!(SYSTEMCTL_BOUND, Duration::from_secs(60));
        assert_eq!(PREPARE_BOUND, Duration::from_secs(30));
        // prepare's own overall deadline is 20 s (plan §15.1 R12): the kill bound must leave it room to report.
        assert!(PREPARE_BOUND > Duration::from_secs(20));
    }

    /// The production view reads the real process (no override), against an independent oracle: where a uid map
    /// exists it runs as its own effective uid and not as another; in a user namespace with no uid map (an empty
    /// `/proc/self/uid_map`) ownership cannot be established, so both are refused (fail closed).
    #[test]
    fn ct_dep_81_host_proc_runs_as_its_own_uid_only() {
        let proc_ = HostProc::new(&Root::system());
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        let unmapped = std::fs::read_to_string("/proc/self/uid_map")
            .map(|m| m.trim().is_empty())
            .unwrap_or(false);
        if unmapped {
            assert!(proc_.runs_as(me).is_err());
        } else {
            assert_eq!(proc_.runs_as(me), Ok(()));
        }
        assert!(proc_.runs_as(me.wrapping_add(1)).is_err());
    }

    #[test]
    fn ct_dep_81_a_child_past_its_bound_is_killed() {
        let started = Instant::now();
        let out = run_bounded(
            "/bin/sh",
            &["-c", "sleep 30"],
            Duration::from_millis(200),
            64,
            64,
        );
        assert_eq!(out.status, Status::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10), "not killed");
        // PRESERVE: a child inside its bound reports its own status.
        let out = run_bounded(
            "/bin/sh",
            &["-c", "exit 3"],
            Duration::from_secs(10),
            64,
            64,
        );
        assert_eq!(out.status, Status::Exited(3));
    }

    #[test]
    fn ct_dep_81_child_output_is_bounded_and_flagged() {
        let out = run_bounded(
            "/bin/sh",
            &["-c", "head -c 10000 /dev/zero; head -c 10 /dev/zero >&2"],
            Duration::from_secs(10),
            4096,
            64,
        );
        assert_eq!(out.status, Status::Exited(0));
        assert_eq!(out.stdout.len(), 4096);
        assert_eq!(out.stderr.len(), 10);
        assert!(out.truncated);
        // PRESERVE: output inside the cap is whole and not flagged.
        let out = run_bounded(
            "/bin/sh",
            &["-c", "printf abc"],
            Duration::from_secs(10),
            4096,
            64,
        );
        assert_eq!(out.stdout, b"abc");
        assert!(!out.truncated);
    }

    #[test]
    fn ct_dep_81_child_environment_is_cleared() {
        let out = run_bounded(
            "/usr/bin/env",
            &[] as &[&str],
            Duration::from_secs(10),
            4096,
            64,
        );
        assert_eq!(out.status, Status::Exited(0));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    }

    #[test]
    fn ct_dep_81_a_missing_program_is_spawn_failed() {
        let out = run_bounded(
            "/nonexistent/nv-stx-helper",
            &["prepare"],
            Duration::from_secs(1),
            64,
            64,
        );
        assert_eq!(out.status, Status::SpawnFailed);
    }
}
