//! Runs `nv-stxctl` as a child, one per tool call: never through a shell, with a cleared environment, stdin on
//! `/dev/null` (so a login prompt can never fire), a bounded deadline and capped output.
//!
//! The adapter never sees a password or a token: `nv-stxctl` reads its own 0600 token store (per SEAM-17 §3.24.1).
//!
//! Each child leads its own process group (`process_group(0)`). A deadline, a cancel, or a reader still blocked
//! [`READER_GRACE`] after the child exited (a grandchild holding the pipe) kills the whole group with one
//! `kill(-pgid, SIGKILL)` through rustix, so no `unsafe`. The group is always killed while the child is still
//! unreaped: its pid, which is the group id, stays reserved, so the signal can never reach a recycled group. A
//! grandchild that left the group (`setsid`) can still hold a pipe: its reader is then detached and counted in
//! [`Readers`], and the server refuses new calls while [`MAX_DETACHED`] readers are out.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

/// The only environment variables the child receives; everything else is cleared.
pub(crate) const KEPT_ENV: &[&str] = &["HOME", "PATH", "XDG_CONFIG_HOME", "XDG_STATE_HOME"];
/// The cap on each of the child's stdout and stderr.
pub(crate) const OUTPUT_CAP: usize = 64 * 1024;
/// How long a reader may still run after the child is gone, before its group is killed, and again after that kill,
/// before the reader is detached.
pub(crate) const READER_GRACE: Duration = Duration::from_secs(2);
/// The most detached readers at once; at the cap the server refuses new calls until one drains.
pub(crate) const MAX_DETACHED: usize = 16;
/// The pause between two exit checks.
const POLL: Duration = Duration::from_millis(10);

/// What the adapter needs to start the child.
pub(crate) struct ChildConfig {
    /// The `nv-stxctl` program: a path, or a bare name searched on the kept `PATH`.
    pub(crate) program: OsString,
    /// The deadline of one call (a `wait_s` is added to it).
    pub(crate) timeout: Duration,
    /// The environment the kept variables are read from (the process's own, injected for tests).
    pub(crate) env: Vec<(String, OsString)>,
}

/// The count of detached readers: a reader still blocked after its child's group was killed, because a process
/// outside the group holds the pipe. It drops back when that reader's pipe finally ends.
#[derive(Debug, Default)]
pub(crate) struct Readers {
    detached: AtomicUsize,
}

impl Readers {
    /// Readers detached and still blocked now.
    pub(crate) fn detached(&self) -> usize {
        self.detached.load(Ordering::Acquire)
    }

    /// A count that starts at `n` (tests put it at or near the cap).
    #[cfg(test)]
    pub(crate) fn with_detached(n: usize) -> Self {
        Self {
            detached: AtomicUsize::new(n),
        }
    }
}

/// One stream, capped.
#[derive(Debug, Default)]
pub(crate) struct Capped {
    pub(crate) bytes: Vec<u8>,
    /// More bytes arrived than the cap kept, or the stream was abandoned before its end.
    pub(crate) truncated: bool,
}

/// How the child ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// It exited with this code.
    Code(i32),
    /// A signal ended it (no exit code).
    Signal,
    /// The deadline passed; its group was killed.
    TimedOut,
    /// The call was cancelled; its group was killed (or it never started). Never rendered.
    Cancelled,
    /// It could not be started.
    SpawnFailed(std::io::ErrorKind),
}

/// The outcome of one run.
#[derive(Debug)]
pub(crate) struct Outcome {
    pub(crate) end: End,
    pub(crate) stdout: Capped,
    pub(crate) stderr: Capped,
}

impl Outcome {
    fn bare(end: End) -> Self {
        Self {
            end,
            stdout: Capped::default(),
            stderr: Capped::default(),
        }
    }
}

/// 128 bits from the operating system, as 32 lowercase hex digits: the per-call marker of the untrusted wrapper. It
/// never depends on anything the child prints.
///
/// # Errors
/// The OS randomness source could not be read.
pub(crate) fn nonce() -> std::io::Result<String> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Locks `m`, taking the data even if another thread panicked while holding it.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kills the child's whole group, and the child itself in case it left the group. Called only while the child is
/// unreaped, so `pid` cannot have been recycled.
fn kill_group(child: &mut Child, pid: Pid) {
    let _ = kill_process_group(pid, Signal::KILL);
    // the child this call started, by its own handle; never a pattern
    let _ = child.kill();
}

/// Runs the child with `argv`, waiting at most `cfg.timeout` plus `extra`; `cancel` ends it early.
pub(crate) fn run(
    cfg: &ChildConfig,
    argv: &[String],
    extra: Duration,
    cancel: &AtomicBool,
    readers: &Arc<Readers>,
) -> Outcome {
    if cancel.load(Ordering::Acquire) {
        return Outcome::bare(End::Cancelled);
    }
    let mut cmd = Command::new(&cfg.program);
    cmd.args(argv)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (k, v) in &cfg.env {
        if KEPT_ENV.contains(&k.as_str()) {
            cmd.env(OsStr::new(k), v);
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Outcome::bare(End::SpawnFailed(e.kind())),
    };
    let pid = Pid::from_child(&child);
    let out = child
        .stdout
        .take()
        .map(|p| Reader::start(p, "stdout", readers));
    let err = child
        .stderr
        .take()
        .map(|p| Reader::start(p, "stderr", readers));
    let deadline = Instant::now() + cfg.timeout + extra;
    let killed = loop {
        if cancel.load(Ordering::Acquire) {
            kill_group(&mut child, pid);
            break Some(End::Cancelled);
        }
        // NOWAIT: the child stays unreaped (a zombie), so its pid keeps naming its group until the wait below
        let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match waitid(WaitId::Pid(pid), opts) {
            Ok(Some(_)) => break None,
            Ok(None) if Instant::now() >= deadline => {
                kill_group(&mut child, pid);
                break Some(End::TimedOut);
            }
            Ok(None) => std::thread::sleep(POLL),
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => {
                kill_group(&mut child, pid);
                break Some(End::Signal);
            }
        }
    };
    let pipes = [out.as_ref(), err.as_ref()];
    let all_done = |until: Instant| pipes.iter().flatten().all(|r| r.wait_until(until));
    if !all_done(Instant::now() + READER_GRACE) && killed.is_none() {
        // the child exited, but something it started still holds a pipe: end its group (still unreaped)
        kill_group(&mut child, pid);
        let _ = all_done(Instant::now() + READER_GRACE);
    }
    let stdout = out.map_or_else(Capped::default, |r| r.take_or_detach(readers));
    let stderr = err.map_or_else(Capped::default, |r| r.take_or_detach(readers));
    let reaped = child.wait();
    let end = killed.unwrap_or_else(|| match reaped {
        Ok(st) => st.code().map_or(End::Signal, End::Code),
        Err(_) => End::Signal,
    });
    Outcome {
        end,
        stdout,
        stderr,
    }
}

/// A reader's state, shared with its thread.
enum Slot {
    Running,
    Done(Capped),
    /// The collector gave up on it; the thread decrements [`Readers`] when its pipe ends.
    Detached,
}

struct ReaderState {
    slot: Mutex<Slot>,
    done: Condvar,
}

/// One pipe read on its own thread: the first [`OUTPUT_CAP`] bytes are kept, the rest drained and counted, so the
/// child never blocks on a full pipe.
struct Reader {
    state: Arc<ReaderState>,
    stream: &'static str,
}

impl Reader {
    fn start(
        pipe: impl Read + Send + 'static,
        stream: &'static str,
        readers: &Arc<Readers>,
    ) -> Self {
        let state = Arc::new(ReaderState {
            slot: Mutex::new(Slot::Running),
            done: Condvar::new(),
        });
        let (st, rd) = (Arc::clone(&state), Arc::clone(readers));
        let spawned = std::thread::Builder::new()
            .name(format!("pdk-mcp-{stream}"))
            .spawn(move || {
                let c = read_capped(pipe);
                let mut slot = lock(&st.slot);
                if matches!(*slot, Slot::Detached) {
                    let left = rd.detached.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                    let _ = writeln!(
                        std::io::stderr(),
                        "nv-stx-pdk-mcp: a detached {stream} reader drained; {left} still detached"
                    );
                } else {
                    *slot = Slot::Done(c);
                    st.done.notify_all();
                }
            });
        if spawned.is_err() {
            // no reader thread: the pipe was dropped with the closure, so the stream is lost
            *lock(&state.slot) = Slot::Done(Capped {
                bytes: Vec::new(),
                truncated: true,
            });
        }
        Self { state, stream }
    }

    /// Whether the reader finished by `until`.
    fn wait_until(&self, until: Instant) -> bool {
        let mut slot = lock(&self.state.slot);
        loop {
            if !matches!(*slot, Slot::Running) {
                return true;
            }
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                return false;
            };
            slot = self
                .state
                .done
                .wait_timeout(slot, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The stream, or an empty truncated one when the reader is still blocked: it is then detached and counted.
    fn take_or_detach(self, readers: &Readers) -> Capped {
        let mut slot = lock(&self.state.slot);
        match std::mem::replace(&mut *slot, Slot::Detached) {
            Slot::Done(c) => c,
            Slot::Running | Slot::Detached => {
                let n = readers
                    .detached
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                let _ = writeln!(
                    std::io::stderr(),
                    "nv-stx-pdk-mcp: the {} reader is still blocked after the child's group was killed (a process \
                     outside the group holds the pipe); detached, {n} detached now",
                    self.stream
                );
                Capped {
                    bytes: Vec::new(),
                    truncated: true,
                }
            }
        }
    }
}

/// Reads `pipe` to its end, keeping the first [`OUTPUT_CAP`] bytes.
fn read_capped(mut pipe: impl Read) -> Capped {
    let mut c = Capped::default();
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = OUTPUT_CAP.saturating_sub(c.bytes.len());
                c.bytes.extend_from_slice(&buf[..n.min(room)]);
                if n > room {
                    c.truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                c.truncated = true;
                break;
            }
        }
    }
    c
}
