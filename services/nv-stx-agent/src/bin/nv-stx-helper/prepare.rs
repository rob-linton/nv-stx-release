//! `nv-stx-helper prepare` (SEAM-19 §3.6 "`prepare` rules", INV-DEP-66, CT-DEP-80): the `ExecStartPre=+` of
//! `nv-stx-agent.service` and `nv-stxctl core enable`'s first run.
//!
//! It applies the core-only package's `sysusers.d` and `tmpfiles.d` fragments, and only after proving that doing so
//! as root cannot be steered: the fragments are root's and parse under a strict grammar, the accounts are what the
//! fragment declares, no process holds the agent's uid or gid, and every listed directory and each of its ancestors
//! is writable only by root or by its declared owner (and, for a leaf, its declared group), with no symlink and no
//! POSIX ACL anywhere. It refuses rather than repairs a foreign owner, and checks the end state exactly afterwards.
//! `prepare`'s own code never writes, chowns or chmods anything: `systemd-sysusers` and `systemd-tmpfiles --create`
//! do the writing.
//!
//! The production path and the test path are the same function, [`prepare`], over a [`Host`]. Production builds the
//! host only through [`Host::system`]: the root descriptor is `/`, root is uid and gid 0, and the root check is on.
//! The tests build one beneath a temporary directory, with an id map and fake children (`#[cfg(test)]` only).

use std::fmt;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nv_stx_config::core_layout::{
    self as layout, AGENT_ACCOUNT, AGENT_GROUPS, DirSpec, MAX_FRAGMENT_BYTES, Principal,
};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::accounts::{self, AgentIds, GroupEntry, PasswdEntry};
use crate::fsview::{self, Kind, Meta};
use crate::{EX_CONFIG, EX_SOFTWARE};

/// The whole run's bound (§15.1 R12): it leaves the agent 10 s of the unit's `TimeoutStartSec=30s` for `READY=1`.
pub(crate) const PREPARE_DEADLINE: Duration = Duration::from_secs(20);

/// Each child's own bound (§14 R8), or the time left of [`PREPARE_DEADLINE`] if that is less.
pub(crate) const CHILD_TIMEOUT: Duration = Duration::from_secs(10);

/// The most of a child's stdout or stderr that is kept; the rest is read and dropped.
pub(crate) const CAPTURE_BYTES: usize = 4096;

/// The most of a child's stderr a log line carries (SEAM-18 §3.4: a field is at most 256 B).
const LOG_FIELD_BYTES: usize = 256;

/// `/etc/passwd` and `/etc/group` larger than this are refused rather than read.
pub(crate) const MAX_ACCOUNT_FILE_BYTES: u64 = 1 << 20;

/// The most of `/proc/<pid>/cgroup` a live-process refusal carries (§15.1 R16).
const CGROUP_BYTES: usize = 512;

/// How often a running child is polled.
const POLL: Duration = Duration::from_millis(5);

/// The account files, relative to the root descriptor.
const PASSWD_FILE: &str = "etc/passwd";
const GROUP_FILE: &str = "etc/group";

// ---------------------------------------------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------------------------------------------

/// Whether a failure can clear on a retry (§2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    /// A child timed out or failed, a transient errno, NSS unavailable, or a live agent process that may exit: 70.
    Transient,
    /// The card's state, which only an operator fixes: 78.
    Refused,
}

impl Class {
    /// `f.class` in the log line.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::Refused => "refused",
        }
    }

    /// The process exit status (SEAM-19 §3.5 codes; §2.7 is the one mapping).
    pub(crate) const fn exit(self) -> u8 {
        match self {
            Self::Transient => EX_SOFTWARE,
            Self::Refused => EX_CONFIG,
        }
    }
}

/// The log fields of a refusal (§2.7); only what applies is set. Never fragment contents, a passwd line or a GECOS
/// field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Fields {
    pub(crate) path: Option<String>,
    pub(crate) expected_uid: Option<u32>,
    pub(crate) actual_uid: Option<u32>,
    pub(crate) expected_gid: Option<u32>,
    pub(crate) actual_gid: Option<u32>,
    pub(crate) expected_mode: Option<u32>,
    pub(crate) actual_mode: Option<u32>,
    pub(crate) tool: Option<&'static str>,
    pub(crate) status: Option<String>,
    pub(crate) pid: Option<u32>,
    pub(crate) errno: Option<i32>,
    pub(crate) line: Option<usize>,
    pub(crate) grammar: Option<&'static str>,
    pub(crate) account: Option<&'static str>,
    pub(crate) cgroup: Option<String>,
    pub(crate) stderr: Option<String>,
}

/// Why `prepare` did not finish: the class decides the exit, the rule names the check (§2.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    class: Class,
    rule: &'static str,
    step: u8,
    fields: Box<Fields>,
}

impl Refusal {
    fn new(class: Class, rule: &'static str, step: u8) -> Self {
        Self {
            class,
            rule,
            step,
            fields: Box::default(),
        }
    }

    fn refused(rule: &'static str, step: u8) -> Self {
        Self::new(Class::Refused, rule, step)
    }

    fn with(mut self, set: impl FnOnce(&mut Fields)) -> Self {
        set(&mut self.fields);
        self
    }

    fn at(self, path: &str) -> Self {
        self.with(|f| f.path = Some(path.to_owned()))
    }

    pub(crate) const fn class(&self) -> Class {
        self.class
    }

    /// `f.rule`.
    pub(crate) const fn rule(&self) -> &'static str {
        self.rule
    }

    /// `f.step`: the §2.2 step that refused (0 before step 1: the root descriptor itself).
    pub(crate) const fn step(&self) -> u8 {
        self.step
    }

    pub(crate) fn fields(&self) -> &Fields {
        &self.fields
    }

    pub(crate) const fn exit(&self) -> u8 {
        self.class.exit()
    }

    /// `err.code`: `DEP_HELPER_REFUSED` on the `refused` class only, never on a `transient` failure, which systemd
    /// restarts (§16.1 R28).
    pub(crate) fn err_code(&self) -> Option<&'static str> {
        match self.class {
            Class::Refused => nv_stx_errors::dep::DEP_HELPER_REFUSED.name(),
            Class::Transient => None,
        }
    }
}

/// An absolute display path for a relative one (`""` is `/`).
fn abs(rel: &str) -> String {
    format!("/{rel}")
}

fn octal(mode: u32) -> String {
    format!("{mode:04o}")
}

impl fmt::Display for Refusal {
    /// The stderr line's `key=value` pairs.
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let f = &self.fields;
        write!(
            out,
            "class={} rule={} step={}",
            self.class.name(),
            self.rule,
            self.step
        )?;
        if let Some(code) = self.err_code() {
            write!(out, " code={code}")?;
        }
        let strs = [
            ("path", f.path.clone()),
            ("account", f.account.map(str::to_owned)),
            ("grammar", f.grammar.map(str::to_owned)),
            ("line", f.line.map(|v| v.to_string())),
            ("expected_uid", f.expected_uid.map(|v| v.to_string())),
            ("actual_uid", f.actual_uid.map(|v| v.to_string())),
            ("expected_gid", f.expected_gid.map(|v| v.to_string())),
            ("actual_gid", f.actual_gid.map(|v| v.to_string())),
            ("expected_mode", f.expected_mode.map(octal)),
            ("actual_mode", f.actual_mode.map(octal)),
            ("tool", f.tool.map(str::to_owned)),
            ("status", f.status.clone()),
            ("pid", f.pid.map(|v| v.to_string())),
            ("errno", f.errno.map(|v| v.to_string())),
            ("cgroup", f.cgroup.clone()),
            ("stderr", f.stderr.clone()),
        ];
        for (key, value) in strs {
            if let Some(v) = value {
                write!(out, " {key}={v:?}")?;
            }
        }
        Ok(())
    }
}

/// The class of an errno (§2.7): `EINTR`, `EAGAIN` and `EIO` can clear; any other errno is the card's state.
pub(crate) fn errno_class(e: Errno) -> Class {
    if matches!(e, Errno::INTR | Errno::AGAIN | Errno::IO) {
        Class::Transient
    } else {
        Class::Refused
    }
}

/// An I/O failure at `path` (rule `io`, classed by errno).
fn io(step: u8, e: Errno, path: Option<&str>) -> Refusal {
    Refusal::new(errno_class(e), "io", step).with(|f| {
        f.errno = Some(e.raw_os_error());
        f.path = path.map(str::to_owned);
    })
}

/// What a finished run reports (§2.2 step 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Summary {
    /// Listed paths the pre-walk found missing.
    pub(crate) created: usize,
    /// Listed paths that existed with another owner (root instead of the declared one), group or mode.
    pub(crate) adjusted: usize,
    /// Listed paths checked.
    pub(crate) checked: usize,
}

// ---------------------------------------------------------------------------------------------------------------
// The host: root descriptor, ids, children and processes
// ---------------------------------------------------------------------------------------------------------------

/// Which on-disk uid and gid stand for root and the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdMap {
    pub(crate) root_uid: u32,
    pub(crate) root_gid: u32,
    /// The agent's on-disk (uid, gid), when it is not the account's own (tests only).
    pub(crate) agent: Option<(u32, u32)>,
}

impl IdMap {
    /// Root is uid 0 and gid 0; the agent is what its account says.
    pub(crate) const fn system() -> Self {
        Self {
            root_uid: 0,
            root_gid: 0,
            agent: None,
        }
    }

    /// Lets an unprivileged test treat its own uid as root, as the updater-journal reader's tests do.
    #[cfg(test)]
    pub(crate) const fn for_test(root_uid: u32, root_gid: u32) -> Self {
        Self {
            root_uid,
            root_gid,
            agent: None,
        }
    }

    /// Maps the agent's account to another on-disk uid and gid (tests only).
    #[cfg(test)]
    pub(crate) const fn with_agent(mut self, uid: u32, gid: u32) -> Self {
        self.agent = Some((uid, gid));
        self
    }

    fn uid(self, p: Principal, agent: AgentIds) -> u32 {
        match p {
            Principal::Root => self.root_uid,
            Principal::Agent => self.agent.map_or(agent.uid, |(uid, _)| uid),
        }
    }

    fn gid(self, p: Principal, agent: AgentIds) -> u32 {
        match p {
            Principal::Root => self.root_gid,
            Principal::Agent => self.agent.map_or(agent.gid, |(_, gid)| gid),
        }
    }
}

/// The four children `prepare` may run, each with an argv fixed in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    Sysusers,
    Tmpfiles,
    GetentPasswd,
    GetentGroup,
}

const SYSUSERS_ARGV: [&str; 2] = [layout::SYSTEMD_SYSUSERS, layout::SYSUSERS_FRAGMENT];
const TMPFILES_ARGV: [&str; 3] = [
    layout::SYSTEMD_TMPFILES,
    "--create",
    layout::TMPFILES_FRAGMENT,
];
const GETENT_PASSWD_ARGV: [&str; 3] = [layout::GETENT, "passwd", AGENT_ACCOUNT];
const GETENT_GROUP_ARGV: [&str; 7] = [
    layout::GETENT,
    "group",
    AGENT_ACCOUNT,
    AGENT_GROUPS[0],
    AGENT_GROUPS[1],
    AGENT_GROUPS[2],
    AGENT_GROUPS[3],
];

impl Call {
    /// The fixed argv, program first. Never `--remove`, `--clean` or `--boot`.
    pub(crate) const fn argv(self) -> &'static [&'static str] {
        match self {
            Self::Sysusers => &SYSUSERS_ARGV,
            Self::Tmpfiles => &TMPFILES_ARGV,
            Self::GetentPasswd => &GETENT_PASSWD_ARGV,
            Self::GetentGroup => &GETENT_GROUP_ARGV,
        }
    }

    /// `f.tool`.
    pub(crate) const fn tool(self) -> &'static str {
        match self {
            Self::Sysusers => "systemd-sysusers",
            Self::Tmpfiles => "systemd-tmpfiles",
            Self::GetentPasswd | Self::GetentGroup => "getent",
        }
    }
}

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildStatus {
    Exited(i32),
    Signaled(i32),
}

/// A finished child: its status and at most [`CAPTURE_BYTES`] of each output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChildOutput {
    pub(crate) status: ChildStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// A child that did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildError {
    /// It could not be started (the errno, if any).
    Spawn(Option<i32>),
    /// It ran past its bound and was killed, or its output did not close in time.
    Timeout,
}

/// Runs the children. Production executes the fixed binaries; tests fake them.
pub(crate) trait Exec {
    fn run(&self, call: Call, timeout: Duration) -> Result<ChildOutput, ChildError>;
}

/// Reads the process table. Production reads `/proc`; tests fake it.
pub(crate) trait ProcScan {
    /// This process's effective uid.
    fn euid(&self) -> Result<u32, Errno>;
    /// Every other process.
    fn scan(&self) -> Result<Vec<ProcEntry>, Errno>;
}

/// One process, as `/proc/<pid>/status` and `/proc/<pid>/cgroup` give it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcEntry {
    pub(crate) pid: u32,
    /// `State:`'s letter (`Z` for a zombie).
    pub(crate) state: char,
    /// `Uid:`: real, effective, saved, filesystem.
    pub(crate) uids: [u32; 4],
    /// `Gid:`: real, effective, saved, filesystem.
    pub(crate) gids: [u32; 4],
    /// `Groups:`.
    pub(crate) groups: Vec<u32>,
    /// `Threads:`, when the status names it. A zombie leader whose other threads still run shows `State: Z` with
    /// their count here.
    pub(crate) threads: Option<u32>,
    /// At most 512 bytes of `/proc/<pid>/cgroup`.
    pub(crate) cgroup: String,
}

/// Everything `prepare` acts through.
pub(crate) struct Host<'a> {
    pub(crate) root: OwnedFd,
    pub(crate) ids: IdMap,
    pub(crate) exec: &'a dyn Exec,
    pub(crate) procs: &'a dyn ProcScan,
    pub(crate) require_root: bool,
    pub(crate) deadline: Duration,
}

static SYSTEM_EXEC: SystemExec = SystemExec;
static SYSTEM_PROCS: SystemProcs = SystemProcs;

impl Host<'static> {
    /// The only production constructor: `/`, root as uid and gid 0, the real children and `/proc`, the root check
    /// on and the 20 s deadline.
    pub(crate) fn system() -> Result<Self, Errno> {
        let root = rustix::fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            root,
            ids: IdMap::system(),
            exec: &SYSTEM_EXEC,
            procs: &SYSTEM_PROCS,
            require_root: true,
            deadline: PREPARE_DEADLINE,
        })
    }
}

#[cfg(test)]
impl<'a> Host<'a> {
    /// A host beneath a test directory.
    pub(crate) fn for_test(
        root: OwnedFd,
        ids: IdMap,
        exec: &'a dyn Exec,
        procs: &'a dyn ProcScan,
    ) -> Self {
        Self {
            root,
            ids,
            exec,
            procs,
            require_root: true,
            deadline: PREPARE_DEADLINE,
        }
    }
}

/// The real children: the fixed argv, a cleared environment, stdin `/dev/null`, bounded capture and a time bound.
pub(crate) struct SystemExec;

impl Exec for SystemExec {
    fn run(&self, call: Call, timeout: Duration) -> Result<ChildOutput, ChildError> {
        run_bounded(call.argv(), timeout)
    }
}

/// Reads up to [`CAPTURE_BYTES`] and drops the rest until end of file, so the child never blocks on a full pipe.
fn drain(mut pipe: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = CAPTURE_BYTES.saturating_sub(kept.len());
                kept.extend_from_slice(buf.get(..n.min(room)).unwrap_or(&[]));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    kept
}

/// Runs `argv` (program first) with `env_clear()`, stdin `/dev/null`, stdout and stderr captured to
/// [`CAPTURE_BYTES`] each, and kills it if it is still running after `timeout`.
pub(crate) fn run_bounded(argv: &[&str], timeout: Duration) -> Result<ChildOutput, ChildError> {
    run_bounded_env(argv, &[], timeout)
}

/// [`run_bounded`] with a fixed environment of `env` only (the core updater's `dpkg` needs a `PATH`).
pub(crate) fn run_bounded_env(
    argv: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<ChildOutput, ChildError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(ChildError::Spawn(None));
    };
    // INV-DEP-66 prepare: a child takes no input from the caller's environment and has a fixed argv
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ChildError::Spawn(e.raw_os_error()))?;
    let (tx, rx) = mpsc::channel();
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || tx.send((true, drain(out))));
    }
    if let Some(err) = child.stderr.take() {
        let tx = tx.clone();
        std::thread::spawn(move || tx.send((false, drain(err))));
    }
    drop(tx);
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(POLL),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ChildError::Timeout);
            }
        }
    };
    let mut stdout = None;
    let mut stderr = None;
    while stdout.is_none() || stderr.is_none() {
        let left = timeout.saturating_sub(start.elapsed()).max(POLL);
        match rx.recv_timeout(left) {
            Ok((true, bytes)) => stdout = Some(bytes),
            Ok((false, bytes)) => stderr = Some(bytes),
            Err(_) => return Err(ChildError::Timeout),
        }
    }
    let status = match (status.code(), status.signal()) {
        (Some(code), _) => ChildStatus::Exited(code),
        (None, Some(signal)) => ChildStatus::Signaled(signal),
        (None, None) => ChildStatus::Signaled(0),
    };
    Ok(ChildOutput {
        status,
        stdout: stdout.unwrap_or_default(),
        stderr: stderr.unwrap_or_default(),
    })
}

/// The real process table.
pub(crate) struct SystemProcs;

/// Parses a `/proc/<pid>/status` text into its state, uids, gids and groups.
pub(crate) fn parse_status(pid: u32, text: &str) -> Option<ProcEntry> {
    let mut entry = ProcEntry {
        pid,
        ..ProcEntry::default()
    };
    let four = |v: &str| -> Option<[u32; 4]> {
        let n: Vec<u32> = v
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        <[u32; 4]>::try_from(n).ok()
    };
    let (mut uid, mut gid) = (false, false);
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            "State" => entry.state = value.trim().chars().next()?,
            "Uid" => {
                entry.uids = four(value)?;
                uid = true;
            }
            "Gid" => {
                entry.gids = four(value)?;
                gid = true;
            }
            "Groups" => {
                entry.groups = value
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .ok()?;
            }
            "Threads" => entry.threads = Some(value.trim().parse().ok()?),
            _ => {}
        }
    }
    (uid && gid && entry.state != '\0').then_some(entry)
}

fn errno_of(e: &std::io::Error) -> Errno {
    e.raw_os_error().map_or(Errno::IO, Errno::from_raw_os_error)
}

impl ProcScan for SystemProcs {
    fn euid(&self) -> Result<u32, Errno> {
        // SEAM-13 INV-ID-58: the process's uids come only from the one reader; an unreadable source refuses
        nv_stx_net::proc_ids::current()
            .map(|ids| ids.euid)
            .map_err(|_| Errno::IO)
    }

    fn scan(&self) -> Result<Vec<ProcEntry>, Errno> {
        let me = std::process::id();
        let mut out = Vec::new();
        for dirent in std::fs::read_dir("/proc").map_err(|e| errno_of(&e))? {
            let dirent = dirent.map_err(|e| errno_of(&e))?;
            let Some(pid) = dirent
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == me {
                continue;
            }
            let status = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(text) => text,
                // the process exited while the scan ran
                Err(e) if matches!(errno_of(&e), Errno::NOENT | Errno::SRCH) => continue,
                Err(e) => return Err(errno_of(&e)),
            };
            let Some(mut entry) = parse_status(pid, &status) else {
                return Err(Errno::IO);
            };
            let mut cgroup = Vec::new();
            if let Ok(f) = std::fs::File::open(format!("/proc/{pid}/cgroup")) {
                let limit = u64::try_from(CGROUP_BYTES).unwrap_or(u64::MAX);
                let _ = f.take(limit).read_to_end(&mut cgroup);
            }
            entry.cgroup = String::from_utf8_lossy(&cgroup).trim_end().to_owned();
            out.push(entry);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The steps
// ---------------------------------------------------------------------------------------------------------------

/// The time left of the run's deadline.
struct Budget {
    start: Instant,
    total: Duration,
}

impl Budget {
    fn left(&self) -> Duration {
        self.total.saturating_sub(self.start.elapsed())
    }
}

fn tool_failed(call: Call, step: u8, status: String) -> Refusal {
    Refusal::new(Class::Transient, "tool_failed", step).with(|f| {
        f.tool = Some(call.tool());
        f.status = Some(status);
    })
}

/// Runs one child under the lesser of its own bound and the time left (§14 R8, §15.1 R12).
fn run_child(
    host: &Host<'_>,
    budget: &Budget,
    call: Call,
    step: u8,
) -> Result<ChildOutput, Refusal> {
    let left = budget.left();
    if left.is_zero() {
        return Err(tool_failed(call, step, "timeout".to_owned()));
    }
    match host.exec.run(call, left.min(CHILD_TIMEOUT)) {
        Ok(out) => Ok(out),
        Err(ChildError::Timeout) => Err(tool_failed(call, step, "timeout".to_owned())),
        Err(ChildError::Spawn(errno)) => {
            Err(tool_failed(call, step, "spawn".to_owned()).with(|f| f.errno = errno))
        }
    }
}

fn status_text(status: ChildStatus) -> String {
    match status {
        ChildStatus::Exited(code) => format!("exit:{code}"),
        ChildStatus::Signaled(signal) => format!("signal:{signal}"),
    }
}

/// sysusers and tmpfiles must exit 0; anything else is `tool_failed` with a bounded part of their stderr.
fn require_success(out: &ChildOutput, call: Call, step: u8) -> Result<(), Refusal> {
    if out.status == ChildStatus::Exited(0) {
        return Ok(());
    }
    let tail = out
        .stderr
        .get(..out.stderr.len().min(LOG_FIELD_BYTES))
        .unwrap_or(&[]);
    let stderr = String::from_utf8_lossy(tail).trim_end().to_owned();
    Err(tool_failed(call, step, status_text(out.status))
        .with(|f| f.stderr = (!stderr.is_empty()).then_some(stderr)))
}

/// Step 2: a fragment is a regular root-owned file, not group- or other-writable, at most 64 KiB, under root-owned
/// ancestors that are not group- or other-writable, all reached with no symlink.
fn read_fragment(host: &Host<'_>, abs_path: &str) -> Result<Vec<u8>, Refusal> {
    const STEP: u8 = 2;
    let rel = abs_path.strip_prefix('/').unwrap_or(abs_path);
    let untrusted = |path: &str| Refusal::refused("fragment_untrusted", STEP).at(path);
    let trusted_dir = |m: Meta| {
        m.kind == Kind::Directory
            && m.uid == host.ids.root_uid
            && !m.group_writable()
            && !m.other_writable()
    };
    let root_meta = fsview::meta(&host.root).map_err(|e| io(STEP, e, Some("/")))?;
    if !trusted_dir(root_meta) {
        return Err(untrusted("/").with(|f| f.actual_uid = Some(root_meta.uid)));
    }
    let parent = rel.rsplit_once('/').map_or("", |(p, _)| p);
    for prefix in fsview::prefixes(parent).filter(|p| !p.is_empty()) {
        let fd = match fsview::open_dir(&host.root, prefix) {
            Ok(fd) => fd,
            Err(Errno::LOOP | Errno::NOTDIR) => return Err(untrusted(&abs(prefix))),
            Err(e) => return Err(io(STEP, e, Some(&abs(prefix)))),
        };
        let m = fsview::meta(&fd).map_err(|e| io(STEP, e, Some(&abs(prefix))))?;
        if !trusted_dir(m) {
            return Err(untrusted(&abs(prefix)).with(|f| {
                f.actual_uid = Some(m.uid);
                f.actual_mode = Some(m.perm);
            }));
        }
    }
    let fd = match fsview::open_file(&host.root, rel) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(untrusted(abs_path)),
        Err(e) => return Err(io(STEP, e, Some(abs_path))),
    };
    let m = fsview::meta(&fd).map_err(|e| io(STEP, e, Some(abs_path)))?;
    if m.kind != Kind::Regular
        || m.uid != host.ids.root_uid
        || m.group_writable()
        || m.other_writable()
        || m.size > MAX_FRAGMENT_BYTES
    {
        return Err(untrusted(abs_path).with(|f| {
            f.actual_uid = Some(m.uid);
            f.actual_mode = Some(m.perm);
        }));
    }
    let bytes =
        fsview::read_bounded(fd, MAX_FRAGMENT_BYTES).map_err(|e| io(STEP, e, Some(abs_path)))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_FRAGMENT_BYTES) {
        return Err(untrusted(abs_path));
    }
    Ok(bytes)
}

fn grammar(abs_path: &'static str) -> impl Fn(layout::FragmentError) -> Refusal {
    move |e| {
        Refusal::refused("fragment_grammar", 3)
            .at(abs_path)
            .with(|f| {
                f.line = Some(e.line);
                f.grammar = Some(e.rule.name());
            })
    }
}

/// Step 5's file read: a regular root-owned file, not group- or other-writable, reached with no symlink.
fn read_account_file(host: &Host<'_>, rel: &str) -> Result<String, Refusal> {
    const STEP: u8 = 5;
    let path = abs(rel);
    let untrusted = || Refusal::refused("account_file_untrusted", STEP).at(&path);
    let fd = match fsview::open_file(&host.root, rel) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(untrusted()),
        Err(e) => return Err(io(STEP, e, Some(&path))),
    };
    let m = fsview::meta(&fd).map_err(|e| io(STEP, e, Some(&path)))?;
    if m.kind != Kind::Regular
        || m.uid != host.ids.root_uid
        || m.group_writable()
        || m.other_writable()
        || m.size > MAX_ACCOUNT_FILE_BYTES
    {
        return Err(untrusted().with(|f| {
            f.actual_uid = Some(m.uid);
            f.actual_mode = Some(m.perm);
        }));
    }
    let bytes =
        fsview::read_bounded(fd, MAX_ACCOUNT_FILE_BYTES).map_err(|e| io(STEP, e, Some(&path)))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_ACCOUNT_FILE_BYTES) {
        return Err(untrusted());
    }
    String::from_utf8(bytes).map_err(|_| Refusal::refused("account_file_malformed", STEP).at(&path))
}

fn account_refusal(e: accounts::AccountError) -> Refusal {
    Refusal::refused(e.rule, 5).with(|f| {
        f.account = Some(e.account);
        f.actual_uid = e.uid;
        f.actual_gid = e.gid;
    })
}

/// Step 5: the files, the checks, then `getent` (exit 2, a key not found, is the accounts' state; any other
/// non-zero status, a signal, a spawn failure or a timeout is `tool_failed`, §16 R26).
fn check_accounts(host: &Host<'_>, budget: &Budget) -> Result<AgentIds, Refusal> {
    const STEP: u8 = 5;
    let passwd: Vec<PasswdEntry> =
        accounts::parse_passwd(&read_account_file(host, PASSWD_FILE)?).map_err(account_refusal)?;
    let group: Vec<GroupEntry> =
        accounts::parse_group(&read_account_file(host, GROUP_FILE)?).map_err(account_refusal)?;
    let ids = accounts::check(&passwd, &group).map_err(account_refusal)?;
    for call in [Call::GetentPasswd, Call::GetentGroup] {
        let out = run_child(host, budget, call, STEP)?;
        match out.status {
            ChildStatus::Exited(0) => {
                let agrees = if call == Call::GetentPasswd {
                    accounts::cross_check_passwd(&passwd, &out.stdout)
                } else {
                    accounts::cross_check_group(&group, &out.stdout)
                };
                agrees.map_err(account_refusal)?;
            }
            ChildStatus::Exited(2) => {
                return Err(Refusal::refused("account_getent_mismatch", STEP).with(|f| {
                    f.account = Some(AGENT_ACCOUNT);
                    f.tool = Some(call.tool());
                    f.status = Some(status_text(out.status));
                }));
            }
            // never the child's output: getent prints whole passwd and group lines
            other => return Err(tool_failed(call, STEP, status_text(other))),
        }
    }
    Ok(ids)
}

/// Step 6: no process other than this one holds the agent's uid or its group's gid. A single-threaded zombie holds
/// nothing; a zombie leader with live threads does.
fn check_no_live_agent(host: &Host<'_>, ids: AgentIds) -> Result<(), Refusal> {
    const STEP: u8 = 6;
    let procs = host.procs.scan().map_err(|e| io(STEP, e, Some("/proc")))?;
    // A zombie holds nothing only when it is the whole process: a leader that exited while other threads still run
    // shows `Z` and keeps the threads' credentials (nv-stx's A2 ruling), and no `Threads:` line is never skipped.
    let dead = |p: &ProcEntry| p.state == 'Z' && p.threads == Some(1);
    for p in procs.iter().filter(|p| !dead(p)) {
        let live = |rule| {
            Refusal::new(Class::Transient, rule, STEP).with(|f| {
                f.pid = Some(p.pid);
                f.cgroup = (!p.cgroup.is_empty()).then(|| p.cgroup.clone());
            })
        };
        // INV-DEP-66 prepare: no one but root may be able to write a listed path while tmpfiles runs
        if p.uids.contains(&ids.uid) {
            return Err(live("agent_uid_live").with(|f| f.actual_uid = Some(ids.uid)));
        }
        if p.gids.contains(&ids.gid) || p.groups.contains(&ids.gid) {
            return Err(live("agent_gid_live").with(|f| f.actual_gid = Some(ids.gid)));
        }
    }
    Ok(())
}

/// The pre-walk and post-walk over the listed directories.
pub(crate) struct Walk<'h, 'a> {
    host: &'h Host<'a>,
    specs: &'h [DirSpec],
    agent: AgentIds,
}

impl<'h, 'a> Walk<'h, 'a> {
    pub(crate) const fn new(host: &'h Host<'a>, specs: &'h [DirSpec], agent: AgentIds) -> Self {
        Self { host, specs, agent }
    }

    fn listed(&self, rel: &str) -> Option<&DirSpec> {
        self.specs.iter().find(|s| s.relative() == rel)
    }

    /// Whether another listed path lies under `rel` (`""` is the root).
    fn has_listed_below(&self, rel: &str) -> bool {
        rel.is_empty()
            || self.specs.iter().any(|s| {
                s.relative()
                    .strip_prefix(rel)
                    .is_some_and(|tail| tail.starts_with('/'))
            })
    }

    fn uid(&self, p: Principal) -> u32 {
        self.host.ids.uid(p, self.agent)
    }

    fn gid(&self, p: Principal) -> u32 {
        self.host.ids.gid(p, self.agent)
    }

    /// The step 7 rules for one node: the root (`""`), an ancestor or the listed path itself.
    pub(crate) fn check_node(&self, rel: &str, fd: &OwnedFd) -> Result<Meta, Refusal> {
        const STEP: u8 = 7;
        let path = abs(rel);
        let m = fsview::meta(fd).map_err(|e| io(STEP, e, Some(&path)))?;
        let refuse = |rule| {
            Refusal::refused(rule, STEP).at(&path).with(|f| {
                f.actual_uid = Some(m.uid);
                f.actual_gid = Some(m.gid);
                f.actual_mode = Some(m.perm);
            })
        };
        if m.kind != Kind::Directory {
            return Err(refuse("not_dir"));
        }
        let listed = self.listed(rel);
        // INV-DEP-66 prepare: a foreign owner is refused, never re-owned: re-owning would launder what it planted
        let declared = listed.map_or(self.host.ids.root_uid, |s| self.uid(s.user));
        if m.uid != self.host.ids.root_uid && m.uid != declared {
            return Err(refuse("foreign_owner").with(|f| f.expected_uid = Some(declared)));
        }
        // INV-DEP-66 prepare: an ACL can grant a writer the mode bits do not show
        if fsview::has_acl(fd).map_err(|e| io(STEP, e, Some(&path)))? {
            return Err(refuse("acl"));
        }
        if m.other_writable() {
            return Err(refuse("foreign_writer"));
        }
        if m.group_writable() {
            // INV-DEP-66 prepare: a group writer of an ancestor could swap a child while tmpfiles runs
            if self.has_listed_below(rel) {
                return Err(refuse("group_writable_ancestor"));
            }
            let declared_gid = listed.map(|s| self.gid(s.group));
            if declared_gid != Some(m.gid) {
                return Err(refuse("foreign_writer").with(|f| f.expected_gid = declared_gid));
            }
        }
        Ok(m)
    }

    /// Step 7: every listed path and its ancestors, from the root. Returns (created, adjusted).
    pub(crate) fn pre_walk(&self) -> Result<(usize, usize), Refusal> {
        const STEP: u8 = 7;
        let root = &self.host.root;
        self.check_node("", root)?;
        let (mut created, mut adjusted) = (0, 0);
        'spec: for spec in self.specs {
            let rel = spec.relative();
            for prefix in fsview::prefixes(rel) {
                let fd = match fsview::open_dir(root, prefix) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        created += 1;
                        continue 'spec;
                    }
                    Err(Errno::LOOP) => {
                        return Err(Refusal::refused("symlink", STEP).at(&abs(prefix)));
                    }
                    // a trailing symlink is ENOTDIR under O_DIRECTORY|O_NOFOLLOW: name it as what it is
                    Err(Errno::NOTDIR) => {
                        let link = fsview::is_symlink(root, prefix)
                            .map_err(|e| io(STEP, e, Some(&abs(prefix))))?;
                        let rule = if link { "symlink" } else { "not_dir" };
                        return Err(Refusal::refused(rule, STEP).at(&abs(prefix)));
                    }
                    Err(e) => return Err(io(STEP, e, Some(&abs(prefix)))),
                };
                let m = self.check_node(prefix, &fd)?;
                if prefix == rel
                    && (m.uid != self.uid(spec.user)
                        || m.gid != self.gid(spec.group)
                        || m.perm != u32::from(spec.mode))
                {
                    adjusted += 1;
                }
            }
        }
        Ok((created, adjusted))
    }

    /// Step 9: every listed path is a real directory, with no symlink and no ACL, of exactly the declared owner,
    /// group and mode.
    fn post_walk(&self) -> Result<(), Refusal> {
        const STEP: u8 = 9;
        for spec in self.specs {
            let rel = spec.relative();
            let path = abs(rel);
            let expected = |f: &mut Fields| {
                f.expected_uid = Some(self.uid(spec.user));
                f.expected_gid = Some(self.gid(spec.group));
                f.expected_mode = Some(u32::from(spec.mode));
            };
            let mismatch = || {
                Refusal::refused("postcheck_mismatch", STEP)
                    .at(&path)
                    .with(expected)
            };
            let fd = match fsview::open_dir(&self.host.root, rel) {
                Ok(fd) => fd,
                Err(e) if errno_class(e) == Class::Transient => {
                    return Err(io(STEP, e, Some(&path)));
                }
                Err(e) => return Err(mismatch().with(|f| f.errno = Some(e.raw_os_error()))),
            };
            let m = fsview::meta(&fd).map_err(|e| io(STEP, e, Some(&path)))?;
            let acl = fsview::has_acl(&fd).map_err(|e| io(STEP, e, Some(&path)))?;
            // INV-DEP-66 prepare: the end state is exact, whatever tmpfiles did
            if m.kind != Kind::Directory
                || acl
                || m.uid != self.uid(spec.user)
                || m.gid != self.gid(spec.group)
                || m.perm != u32::from(spec.mode)
            {
                return Err(mismatch().with(|f| {
                    f.actual_uid = Some(m.uid);
                    f.actual_gid = Some(m.gid);
                    f.actual_mode = Some(m.perm);
                }));
            }
        }
        Ok(())
    }
}

/// `nv-stx-helper prepare`, steps 1-10 of the plan's §2.2 in order.
pub(crate) fn prepare(host: &Host<'_>) -> Result<Summary, Refusal> {
    let budget = Budget {
        start: Instant::now(),
        total: host.deadline,
    };
    // 1. root
    if host.require_root {
        let euid = host
            .procs
            .euid()
            .map_err(|e| io(1, e, Some("nv_stx_net::proc_ids")))?;
        if euid != 0 {
            return Err(Refusal::refused("not_root", 1).with(|f| f.actual_uid = Some(euid)));
        }
    }
    // 2. fragment trust
    let tmpfiles = read_fragment(host, layout::TMPFILES_FRAGMENT)?;
    let sysusers = read_fragment(host, layout::SYSUSERS_FRAGMENT)?;
    // 3. fragment grammar
    let specs = layout::parse_tmpfiles(&tmpfiles).map_err(grammar(layout::TMPFILES_FRAGMENT))?;
    layout::parse_sysusers(&sysusers).map_err(grammar(layout::SYSUSERS_FRAGMENT))?;
    // 4. sysusers
    let out = run_child(host, &budget, Call::Sysusers, 4)?;
    require_success(&out, Call::Sysusers, 4)?;
    // 5. accounts
    let agent = check_accounts(host, &budget)?;
    // 6. no live agent process or group holder
    check_no_live_agent(host, agent)?;
    // 7. pre-walk
    let walk = Walk::new(host, &specs, agent);
    let (created, adjusted) = walk.pre_walk()?;
    // 8. tmpfiles --create
    let out = run_child(host, &budget, Call::Tmpfiles, 8)?;
    require_success(&out, Call::Tmpfiles, 8)?;
    // 9. post-walk
    walk.post_walk()?;
    // 10. done
    Ok(Summary {
        created,
        adjusted,
        checked: specs.len(),
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------------------------------------------

/// Logs a refusal: a `tracing::error!` event with the §2.7 fields (`err.code` on the `refused` class only), and the
/// refusal's stderr line followed by the summary line (no tracing subscriber is installed yet; journald files the
/// `ExecStartPre=` stderr under the unit).
pub(crate) fn report_refusal(r: &Refusal) {
    let f = r.fields();
    let num = |v: Option<u32>| v.map_or_else(String::new, |n| n.to_string());
    let mode = |v: Option<u32>| v.map_or_else(String::new, octal);
    macro_rules! refused_event {
        ($($code:tt)*) => {
            tracing::error!(
                svc = "agent",
                instance = "nv-stx-helper",
                origin = "core",
                $($code)*
                f.class = r.class().name(),
                f.rule = r.rule(),
                f.step = r.step(),
                f.path = f.path.as_deref().unwrap_or(""),
                f.account = f.account.unwrap_or(""),
                f.grammar = f.grammar.unwrap_or(""),
                f.line = %f.line.map_or_else(String::new, |n| n.to_string()),
                f.cgroup = f.cgroup.as_deref().unwrap_or(""),
                f.expected_uid = %num(f.expected_uid),
                f.actual_uid = %num(f.actual_uid),
                f.expected_gid = %num(f.expected_gid),
                f.actual_gid = %num(f.actual_gid),
                f.expected_mode = %mode(f.expected_mode),
                f.actual_mode = %mode(f.actual_mode),
                f.tool = f.tool.unwrap_or(""),
                f.status = f.status.as_deref().unwrap_or(""),
                f.pid = %num(f.pid),
                f.errno = %f.errno.map_or_else(String::new, |e| e.to_string()),
                "prepare refused"
            )
        };
    }
    match r.err_code() {
        Some(code) => refused_event!(err.code = code,),
        None => refused_event!(),
    }
    stderr_line(&format!("nv-stx-helper prepare: refused {r}"));
    stderr_line(&format!(
        "nv-stx-helper prepare: result=refused class={} exit={}",
        r.class().name(),
        r.exit()
    ));
}

/// Logs the success summary (§2.2 step 10).
pub(crate) fn report_summary(s: &Summary) {
    tracing::info!(
        svc = "agent",
        instance = "nv-stx-helper",
        origin = "core",
        f.created = s.created,
        f.adjusted = s.adjusted,
        f.checked = s.checked,
        "prepare complete"
    );
    stderr_line(&format!(
        "nv-stx-helper prepare: result=prepared created={} adjusted={} checked={}",
        s.created, s.adjusted, s.checked
    ));
}

#[allow(
    clippy::print_stderr,
    reason = "the refusal and summary lines journald files under the unit; no subscriber yet"
)]
pub(crate) fn stderr_line(line: &str) {
    eprintln!("{line}");
}

/// Runs `prepare` on the real host and returns the exit status (0, 70 or 78).
pub(crate) fn run_system() -> u8 {
    let result = Host::system()
        .map_err(|e| io(0, e, Some("/")))
        .and_then(|host| prepare(&host));
    match result {
        Ok(summary) => {
            report_summary(&summary);
            0
        }
        Err(refusal) => {
            report_refusal(&refusal);
            refusal.exit()
        }
    }
}
