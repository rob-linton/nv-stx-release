//! Allowlisted `unsafe` module `sandbox::spawn` (schemas/workspace/unsafe-allowlist.toml). Every unsafe block here
//! needs a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime (INV-WS-04).
//!
//! Spawns one worker from a `SpawnPlan` (SEAM-16 0.3 §3.21; design note §3.1). WP-M0-15 slice 3 implements and
//! qualifies the controls of `plan::IMPLEMENTED` off card: rlimits, `PR_SET_PDEATHSIG` with the parent-alive check,
//! `NO_NEW_PRIVS`, Landlock, fd hygiene, seccomp, then `execveat` with an empty environment and a `CLONE_PIDFD`
//! handle. A plan that needs any other control (namespaces, mounts, uid map, cgroup: every production plan) is
//! refused before `clone3`. It is never run with fewer controls than it asks for.
//!
//! The parent builds everything before `clone3`. The child is a copy of one thread of a possibly multi-threaded
//! process, so until `execveat` or `_exit` it makes no allocation, takes no lock and does no std I/O. It reads only
//! pre-built data and makes raw syscalls. Any failing step writes `(stage, errno)` to an `O_CLOEXEC` error pipe and
//! exits; the parent reads EOF (the exec closed the pipe) or the failure.
//!
//! Where rustix 1.1.5 has a safe wrapper, it is used: rlimits, death signal, `NO_NEW_PRIVS`, `getppid`, pidfd
//! wait and signal, `dup2` onto 0-2 (`rustix::stdio`), `fcntl` dup and flags (placing fds 3-5), and `write`.
//! Raw `libc` calls remain only where none exists:
//! - `clone3`, `seccomp`, `landlock_*`;
//! - `close_range`, which rustix 1.1.5 does not have;
//! - `execveat` and `_exit`, whose only rustix forms are `unsafe` or in its hidden, experimental runtime module.
//!
//! The safe `plan` and `seccomp` modules use only `libc` constants.

use std::ffi::{c_char, c_int, c_long};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::process::{
    Pid, Resource, Rlimit, Signal, WaitId, WaitIdOptions, getppid, pidfd_send_signal,
    set_parent_process_death_signal, setrlimit, waitid,
};

use super::landlock::HANDLED_V1;
pub use super::plan::Control;
use super::plan::SpawnPlan;

/// How long `spawn` waits for the child to exec (or report a failed control) before killing it. An implementation
/// bound, not a seam value: it is no longer than the worker's `HELLO` deadline (SEAM-16 §3.30,
/// `rpc::session::HELLO_DEADLINE`), which already bounds spawn-to-`HELLO`.
pub const EXEC_DEADLINE: Duration = Duration::from_secs(2);

/// A step of the child's sequence, reported with its errno when it fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `setrlimit`.
    Rlimit = 1,
    /// `PR_SET_PDEATHSIG` or the parent-alive check.
    ParentDeath = 2,
    /// `PR_SET_NO_NEW_PRIVS`.
    NoNewPrivs = 3,
    /// Landlock rule set creation, rules or `restrict_self`.
    Landlock = 4,
    /// `dup3` to fds 0-5 or `close_range`.
    Fds = 5,
    /// The seccomp filter.
    Seccomp = 6,
    /// `execveat`.
    Exec = 7,
}

impl Stage {
    fn from_u32(v: u32) -> Option<Stage> {
        [
            Stage::Rlimit,
            Stage::ParentDeath,
            Stage::NoNewPrivs,
            Stage::Landlock,
            Stage::Fds,
            Stage::Seccomp,
            Stage::Exec,
        ]
        .into_iter()
        .find(|s| *s as u32 == v)
    }
}

/// Why a worker was not spawned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// The plan needs controls this spawner does not implement yet; nothing was started.
    NotImplemented(Vec<Control>),
    /// Preparing in the parent failed.
    Setup(io::ErrorKind),
    /// `clone3` failed with this errno.
    Clone(i32),
    /// The child neither exec'd nor reported a failure within the plan's exec deadline; it was killed and reaped.
    ExecTimeout {
        /// The killed child's pid (already reaped).
        pid: i32,
    },
    /// A control failed in the child (or in the parent's preparation of it); the child was reaped.
    ControlFailed {
        /// The step.
        stage: Stage,
        /// Its errno.
        errno: i32,
    },
}

/// How a worker ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerExit {
    /// `exit(code)`.
    Exited(i32),
    /// Killed by this signal.
    Signaled(i32),
}

/// A spawned worker. The pidfd is the only handle on it: signals and waits go through it, so a recycled pid is
/// never hit.
#[derive(Debug)]
pub struct SpawnedWorker {
    pid: i32,
    pidfd: OwnedFd,
}

impl SpawnedWorker {
    /// The worker's pid (for the `SCM_CREDENTIALS` check).
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Waits for the worker to end.
    pub fn wait(&self) -> io::Result<WorkerExit> {
        let st = waitid(WaitId::PidFd(self.pidfd.as_fd()), WaitIdOptions::EXITED)
            .map_err(io::Error::from)?
            .ok_or_else(|| io::Error::other("no status"))?;
        if let Some(code) = st.exit_status() {
            return Ok(WorkerExit::Exited(code));
        }
        st.terminating_signal()
            .map(WorkerExit::Signaled)
            .ok_or_else(|| io::Error::other("neither exited nor signalled"))
    }

    /// Sends `SIGKILL`.
    pub fn kill(&self) -> io::Result<()> {
        pidfd_send_signal(self.pidfd.as_fd(), Signal::KILL).map_err(io::Error::from)
    }
}

/// `struct clone_args` (`CLONE_ARGS_SIZE_VER2`).
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

const LANDLOCK_RULE_PATH_BENEATH: c_long = 1;
const SECCOMP_SET_MODE_FILTER: c_long = 1;
/// Source fds are moved at or above this number before `clone3`, so moving them onto 0-5 never clobbers one. It is
/// the lowest such floor, not a high one: the launcher moves them inside its `nvstx-worker@` unit, under the unit's
/// `LimitNOFILE` (64 in the template), and `F_DUPFD_CLOEXEC` refuses a floor at or above the soft limit with EINVAL;
/// a floor of 100 failed every in-unit launch with `Spawn(Setup(InvalidInput))` (S2.6 run 17, 22 Nov 2026).
const HIGH_FD: RawFd = 6;

/// The spawn window: from the creation of a spawn's exec-status pipe until the parent has dropped the child's copies
/// after clone3. A sibling cloned inside another spawn's window inherits that pipe's child end and keeps it until its
/// own exec; if the sibling stalls before exec it keeps it until its deadline kills it, and the other spawn sees no
/// EOF and reports a healthy child as `ExecTimeout` (`a_stalled_sibling_never_delays_a_healthy_spawn`). Every spawn of
/// this process therefore holds this lock across its window. The child never touches it: it diverges into
/// `child_main`. A fork or clone made outside this module is not covered.
static SPAWN_WINDOW: Mutex<()> = Mutex::new(());

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn sys_landlock_create(attr: &RulesetAttr) -> c_long {
    // SAFETY: ownership: the kernel returns a new fd that the caller takes ownership of. bounds: `attr` points to a
    // live `RulesetAttr` and the size argument is exactly its size. aliasing: the kernel only reads it. lifetime:
    // `attr` outlives the call.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    }
}

fn sys_landlock_add(ruleset: BorrowedFd<'_>, attr: &PathBeneathAttr) -> c_long {
    // SAFETY: ownership: `ruleset` and `attr.parent_fd` are borrowed open fds, and the kernel takes no ownership.
    // bounds: `attr` points to a live packed `landlock_path_beneath_attr`. aliasing: read only. lifetime: both
    // outlive the call.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            attr as *const PathBeneathAttr,
            0u32,
        )
    }
}

fn sys_clone3(args: &mut CloneArgs) -> c_long {
    // SAFETY: ownership: no `CLONE_VM`, so the child gets a copy of the address space, and the pidfd the kernel
    // writes through `args.pidfd` is adopted once by the caller. bounds: `args` is a live `clone_args` of the
    // size passed. aliasing: the kernel writes only the pidfd slot, which no other reference reads during the call.
    // lifetime: `args` and the pidfd slot outlive the call. The child continues on a copy of this stack, as after
    // `fork`, and runs only `child_main`.
    unsafe {
        libc::syscall(
            libc::SYS_clone3,
            args as *mut CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    }
}

fn adopt_fd(raw: c_int) -> OwnedFd {
    // SAFETY: ownership: `raw` is the pidfd `clone3` just created for this process, which nothing else holds.
    // bounds: it is a non-negative fd, checked by the caller. aliasing: this is the only `OwnedFd` made from it.
    // lifetime: the `OwnedFd` closes it exactly once.
    unsafe { OwnedFd::from_raw_fd(raw) }
}

// The helpers below are called only in the post-`clone3` child, which never returns into Rust code that owns
// the fds it rearranges: it ends in `execveat` or `_exit`.

fn sys_landlock_restrict(ruleset: RawFd) -> c_long {
    // SAFETY: ownership: `ruleset` is an open Landlock rule-set fd prepared by the parent. bounds: integer
    // arguments only. aliasing: no memory is passed. lifetime: the fd is open for the call.
    unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) }
}

fn sys_close_range(first: u32, last: u32) -> c_long {
    // SAFETY: ownership: closes the child's own copies of the fds `first..=last`. The callers choose ranges that
    // hold no fd a live Rust owner in the child still uses: below `HIGH_FD` before placement, and above 5 or 3 after
    // it. bounds: integer arguments only. aliasing: no memory is passed. lifetime: n/a.
    unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) }
}

fn sys_seccomp(prog: &libc::sock_fprog) -> c_long {
    // SAFETY: ownership: the kernel copies the program; nothing is transferred. bounds: `prog.filter` points to
    // `prog.len` live instructions, built before `clone3`. aliasing: read only. lifetime: the program outlives the
    // call.
    unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0u32,
            prog as *const libc::sock_fprog,
        )
    }
}

fn sys_execveat(fd: RawFd, argv: &[*const c_char], envp: &[*const c_char]) -> c_long {
    // SAFETY: ownership: on success the process image is replaced. bounds: `argv` and `envp` are null-terminated
    // arrays of pointers to NUL-terminated strings, all built before `clone3`, and the path is the empty static
    // C string. aliasing: read only. lifetime: everything outlives the call.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            fd,
            c"".as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    }
}

fn sys_exit(code: c_int) -> ! {
    // SAFETY: ownership: ends the child without running destructors or atexit handlers, which belong to the
    // parent's copied state. bounds: integer argument. aliasing: none. lifetime: the process ends.
    unsafe { libc::_exit(code) }
}

/// Everything the child reads, prepared before `clone3`.
struct ChildCtx<'a> {
    plan: &'a SpawnPlan,
    parent: Option<Pid>,
    devnull: BorrowedFd<'a>,
    worker: BorrowedFd<'a>,
    err: BorrowedFd<'a>,
    exe: BorrowedFd<'a>,
    ruleset: Option<BorrowedFd<'a>>,
    prog: libc::sock_fprog,
    argv: &'a [*const c_char],
    envp: &'a [*const c_char],
}

/// Reports a failed step on `fd` and exits.
fn fail(fd: BorrowedFd<'_>, stage: Stage, err: i32) -> ! {
    let mut msg = [0u8; 8];
    msg[..4].copy_from_slice(&(stage as u32).to_le_bytes());
    msg[4..].copy_from_slice(&err.to_le_bytes());
    // Best effort: if the report cannot be written, the parent sees a short read and refuses the spawn anyway.
    let _ = rustix::io::write(fd, &msg);
    sys_exit(127)
}

/// Duplicates `src` onto exactly `target`; requires every fd in `3..target` to be already placed and every fd
/// from `target` to `HIGH_FD - 1` to be closed, so the lowest free fd at or above `target` is `target` itself.
fn place(src: BorrowedFd<'_>, target: RawFd, err: BorrowedFd<'_>) -> OwnedFd {
    match rustix::io::fcntl_dupfd_cloexec(src, target) {
        Ok(fd) if fd.as_raw_fd() == target => fd,
        Ok(_) => fail(err, Stage::Fds, libc::EBADFD),
        Err(e) => fail(err, Stage::Fds, e.raw_os_error()),
    }
}

#[cfg(test)]
fn faulted(c: &ChildCtx<'_>, s: Stage) -> bool {
    c.plan.fault == Some(s)
}

#[cfg(not(test))]
fn faulted(_: &ChildCtx<'_>, _: Stage) -> bool {
    false
}

/// Test-only fixture for the bounded wait: one sleep before exec, never a loop (safe rustix call, no allocation).
#[cfg(test)]
fn stall(c: &ChildCtx<'_>) {
    if let Some(d) = c.plan.stall {
        let ts = rustix::thread::Timespec {
            tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: rustix::thread::Nsecs::from(d.subsec_nanos()),
        };
        let _ = rustix::thread::nanosleep(&ts);
    }
}

#[cfg(not(test))]
fn stall(_: &ChildCtx<'_>) {}

fn child_main(c: &ChildCtx<'_>) -> ! {
    let r = c.plan.rlimits;
    for (res, v) in [
        (Resource::Nofile, r.nofile),
        (Resource::Memlock, r.memlock),
        (Resource::Core, r.core),
    ] {
        let lim = Rlimit {
            current: Some(v),
            maximum: Some(v),
        };
        if let Err(e) = setrlimit(res, lim) {
            fail(c.err, Stage::Rlimit, e.raw_os_error());
        }
    }
    // The death signal is cleared by a credential change, so it is set after any such change (none in this
    // slice). The parent-alive check closes the race with a parent that died before the signal was armed.
    if let Err(e) = set_parent_process_death_signal(Some(Signal::KILL)) {
        fail(c.err, Stage::ParentDeath, e.raw_os_error());
    }
    if getppid() != c.parent {
        fail(c.err, Stage::ParentDeath, libc::ESRCH);
    }
    stall(c);
    // SEAM-16 INV-EXT-01: no privilege can be gained by exec from here on.
    if let Err(e) = rustix::thread::set_no_new_privs(true) {
        fail(c.err, Stage::NoNewPrivs, e.raw_os_error());
    }
    if let Some(rs) = c.ruleset {
        if faulted(c, Stage::Landlock) {
            fail(c.err, Stage::Landlock, libc::ENOSYS);
        }
        if sys_landlock_restrict(rs.as_raw_fd()) != 0 {
            fail(c.err, Stage::Landlock, errno());
        }
    }
    // SEAM-16 INV-EXT-31: the worker sees only /dev/null on 0-2 and its socket on 3.
    for dup in [
        rustix::stdio::dup2_stdin,
        rustix::stdio::dup2_stdout,
        rustix::stdio::dup2_stderr,
    ] {
        if let Err(e) = dup(c.devnull) {
            fail(c.err, Stage::Fds, e.raw_os_error());
        }
    }
    // Every source sits at HIGH_FD or above, so closing 3..HIGH_FD-1 frees exactly the targets 3, 4 and 5.
    if sys_close_range(3, (HIGH_FD - 1) as u32) != 0 {
        fail(c.err, Stage::Fds, errno());
    }
    // These owners live until exec or exit; they are never dropped, because both ends diverge.
    let _worker3 = place(c.worker, 3, c.err);
    if let Err(e) = rustix::io::fcntl_setfd(&_worker3, rustix::io::FdFlags::empty()) {
        fail(c.err, Stage::Fds, e.raw_os_error()); // fd 3 must survive exec
    }
    let err4 = place(c.err, 4, c.err); // stays CLOEXEC: closes at exec, so EOF means success
    let _exe5 = place(c.exe, 5, err4.as_fd()); // stays CLOEXEC
    if sys_close_range(6, u32::MAX) != 0 {
        fail(err4.as_fd(), Stage::Fds, errno());
    }
    // Installed exactly when the plan needs it; a required filter with no program is refused, never skipped.
    if c.plan.controls.contains(&Control::Seccomp) {
        if c.plan.seccomp.is_empty() {
            fail(err4.as_fd(), Stage::Seccomp, libc::EINVAL);
        }
        if sys_seccomp(&c.prog) != 0 {
            fail(err4.as_fd(), Stage::Seccomp, errno());
        }
    }
    #[cfg(test)]
    if let Some(probe) = c.plan.probe {
        // as exec would: the CLOEXEC error pipe (4) and executable (5) close, so the parent sees EOF now and the
        // probe sees exactly the post-exec fd table
        if sys_close_range(4, u32::MAX) != 0 {
            fail(err4.as_fd(), Stage::Fds, errno());
        }
        sys_exit(probe());
    }
    sys_execveat(5, c.argv, c.envp);
    fail(err4.as_fd(), Stage::Exec, errno())
}

fn dup_high(fd: BorrowedFd<'_>) -> Result<OwnedFd, SpawnError> {
    rustix::io::fcntl_dupfd_cloexec(fd, HIGH_FD)
        .map_err(|e| SpawnError::Setup(io::Error::from(e).kind()))
}

/// Creates the Landlock rule set of `plan` (None when the plan has no Landlock control).
fn landlock_ruleset(plan: &SpawnPlan) -> Result<Option<OwnedFd>, SpawnError> {
    if !plan.controls.contains(&Control::Landlock) {
        return Ok(None);
    }
    let failed = |e: i32| SpawnError::ControlFailed {
        stage: Stage::Landlock,
        errno: e,
    };
    let fd = sys_landlock_create(&RulesetAttr {
        handled_access_fs: HANDLED_V1,
    });
    // A kernel without Landlock answers ENOSYS or EOPNOTSUPP: refuse, never run unconfined.
    let raw = c_int::try_from(fd)
        .ok()
        .filter(|f| *f >= 0)
        .ok_or_else(|| failed(errno()))?;
    let ruleset = adopt_fd(raw);
    for rule in &plan.landlock {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(&rule.path)
            .map_err(|e| SpawnError::Setup(e.kind()))?;
        let attr = PathBeneathAttr {
            allowed_access: rule.access,
            parent_fd: dir.as_raw_fd(),
        };
        if sys_landlock_add(ruleset.as_fd(), &attr) != 0 {
            return Err(failed(errno()));
        }
    }
    Ok(Some(ruleset))
}

/// Spawns one worker: `exe` is the verified executable (opened `O_RDONLY | O_CLOEXEC`), and `worker_end` becomes
/// fd 3 of the worker. The broker sets `SO_PASSCRED` on its own end before calling this (§3.12.1).
pub fn spawn(
    plan: &SpawnPlan,
    exe: &OwnedFd,
    worker_end: OwnedFd,
) -> Result<SpawnedWorker, SpawnError> {
    let missing = plan.unimplemented();
    if !missing.is_empty() {
        return Err(SpawnError::NotImplemented(missing));
    }
    // an in-unit plan leaves namespaces, mounts, the uid and the cgroup to its systemd unit: spawned from a service
    // it would run the worker with none of them, so it is refused here and runs only through `exec_in_place`
    if plan.in_unit {
        return Err(SpawnError::NotImplemented(vec![
            Control::Namespaces,
            Control::Mounts,
            Control::UidMap,
            Control::Cgroup,
        ]));
    }
    let ruleset = landlock_ruleset(plan)?;
    let devnull = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|e| SpawnError::Setup(e.kind()))?;
    // held until the child's copies are dropped below (a poisoned lock still serialises: it guards no data)
    let window = SPAWN_WINDOW.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut err_parent, err_child) =
        UnixStream::pair().map_err(|e| SpawnError::Setup(e.kind()))?;
    let devnull_h = dup_high(devnull.as_fd())?;
    let worker_h = dup_high(worker_end.as_fd())?;
    let err_h = dup_high(err_child.as_fd())?;
    let exe_h = dup_high(exe.as_fd())?;
    let ruleset_h = ruleset.as_ref().map(|r| dup_high(r.as_fd())).transpose()?;
    let mut argv: Vec<*const c_char> = plan.argv.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp: [*const c_char; 1] = [std::ptr::null()];
    let ctx = ChildCtx {
        plan,
        parent: Some(rustix::process::getpid()),
        devnull: devnull_h.as_fd(),
        worker: worker_h.as_fd(),
        err: err_h.as_fd(),
        exe: exe_h.as_fd(),
        ruleset: ruleset_h.as_ref().map(|r| r.as_fd()),
        prog: libc::sock_fprog {
            len: u16::try_from(plan.seccomp.len())
                .map_err(|_| SpawnError::Setup(io::ErrorKind::InvalidInput))?,
            filter: plan.seccomp.as_ptr().cast_mut(),
        },
        argv: &argv,
        envp: &envp,
    };
    let mut pidfd: c_int = -1;
    let mut args = CloneArgs {
        // CLONE_PIDFD always: without it the parent would hold no handle to kill or reap the child
        flags: plan.clone_flags | libc::CLONE_PIDFD as u64,
        pidfd: std::ptr::addr_of_mut!(pidfd) as u64,
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    let pid = sys_clone3(&mut args);
    if pid == 0 {
        child_main(&ctx);
    }
    if pid < 0 {
        return Err(SpawnError::Clone(errno()));
    }
    let pid = i32::try_from(pid).map_err(|_| SpawnError::Clone(libc::EOVERFLOW))?;
    if pidfd < 0 {
        return Err(SpawnError::Setup(io::ErrorKind::Other));
    }
    let worker = SpawnedWorker {
        pid,
        pidfd: adopt_fd(pidfd),
    };
    // The child holds its own copies now; close the parent's, so EOF on the pipe means exec (or exit).
    drop((
        devnull_h, worker_h, err_h, exe_h, ruleset_h, err_child, worker_end, ruleset, devnull,
    ));
    drop(window);
    // Bounded wait (design note §3.5 step 4): a child that stalls before exec must not block the supervisor. At the
    // deadline the child is killed through its pidfd and reaped, and no half-started worker is returned.
    let deadline = Instant::now() + plan.exec_deadline;
    let mut msg = [0u8; 8];
    let mut got = 0;
    while got < msg.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        // a zero timeout is rejected by set_read_timeout (InvalidInput), so it is the timeout itself; a failure to
        // set the timeout is a setup error (still killed and reaped below), never reported as a timeout
        let res = if remaining.is_zero() {
            Err(io::Error::from(io::ErrorKind::TimedOut))
        } else {
            match err_parent.set_read_timeout(Some(remaining)) {
                Ok(()) => err_parent.read(&mut msg[got..]),
                Err(e) => Err(io::Error::other(e)),
            }
        };
        match res {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                // timed out (WouldBlock or TimedOut) or failed: never leave the child running or unreaped
                let _ = worker.kill();
                let _ = worker.wait();
                return Err(match e.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                        SpawnError::ExecTimeout { pid: worker.pid }
                    }
                    kind => SpawnError::Setup(kind),
                });
            }
        }
    }
    match got {
        0 => Ok(worker),
        8 => {
            // The child failed and exits; reap it so no zombie stays behind.
            let _ = worker.wait();
            let stage = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
            let errno = i32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
            Err(SpawnError::ControlFailed {
                stage: Stage::from_u32(stage).unwrap_or(Stage::Exec),
                errno,
            })
        }
        _ => {
            let _ = worker.kill();
            let _ = worker.wait();
            Err(SpawnError::Setup(io::ErrorKind::UnexpectedEof))
        }
    }
}

/// The trusted launcher's in-place exec (SEAM-16 §12.2 R-22): this process applies `plan`'s controls to itself
/// and becomes the worker by `execveat` on `exe`, with `conn` on fd 3. There is no `clone3`: systemd already started
/// the process in its unit, under its slot uid. The steps are `child_main`'s, in its order, plus one Landlock file
/// rule (execute and read) on `exe` itself, so the executable is reached through the broker's fd and no package path.
///
/// Returns only on failure. A failure while preparing (the plan, the rule set, the fd copies) is returned; one in
/// `child_main`'s sequence (rlimits to exec) is written as the 8-byte `(stage, errno)` report on `conn`, which the
/// broker reads in place of `HELLO`, and the process exits 127. Call it only from the launcher, a process that
/// ends here, never from a service.
pub fn exec_in_place(
    plan: &SpawnPlan,
    exe: OwnedFd,
    conn: OwnedFd,
    devnull: OwnedFd,
) -> SpawnError {
    let missing = plan.unimplemented();
    if !missing.is_empty() {
        return SpawnError::NotImplemented(missing);
    }
    // only the in-unit plan: any other would leave out controls that no systemd unit applied
    if !plan.in_unit {
        return SpawnError::Setup(io::ErrorKind::InvalidInput);
    }
    let ruleset = match landlock_ruleset(plan) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Some(rs) = &ruleset {
        // R-12 (SEAM-16 §12.2): the executable is reached only through the passed fd; a file rule grants exactly it
        let attr = PathBeneathAttr {
            allowed_access: super::landlock::EXECUTE | super::landlock::READ_FILE,
            parent_fd: exe.as_raw_fd(),
        };
        if sys_landlock_add(rs.as_fd(), &attr) != 0 {
            return SpawnError::ControlFailed {
                stage: Stage::Landlock,
                errno: errno(),
            };
        }
    }
    let high = (|| -> Result<_, SpawnError> {
        Ok((
            dup_high(devnull.as_fd())?,
            dup_high(conn.as_fd())?,
            dup_high(exe.as_fd())?,
            ruleset.as_ref().map(|r| dup_high(r.as_fd())).transpose()?,
        ))
    })();
    let (devnull_h, conn_h, exe_h, ruleset_h) = match high {
        Ok(h) => h,
        Err(e) => return e,
    };
    let Ok(len) = u16::try_from(plan.seccomp.len()) else {
        return SpawnError::Setup(io::ErrorKind::InvalidInput);
    };
    let mut argv: Vec<*const c_char> = plan.argv.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp: [*const c_char; 1] = [std::ptr::null()];
    let ctx = ChildCtx {
        plan,
        // the parent-alive check holds for the launcher's own parent (systemd), which the death signal follows
        parent: getppid(),
        devnull: devnull_h.as_fd(),
        worker: conn_h.as_fd(),
        err: conn_h.as_fd(),
        exe: exe_h.as_fd(),
        ruleset: ruleset_h.as_ref().map(|r| r.as_fd()),
        prog: libc::sock_fprog {
            len,
            filter: plan.seccomp.as_ptr().cast_mut(),
        },
        argv: &argv,
        envp: &envp,
    };
    // the low copies are closed by child_main's close_range; their owners never drop (it ends in exec or _exit)
    let _keep = (exe, conn, devnull, ruleset);
    child_main(&ctx)
}

#[cfg(test)]
mod tests;
