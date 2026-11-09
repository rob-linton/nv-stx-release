//! Runs `nv-stxctl` as a child, one per tool call: never through a shell, with a cleared environment, stdin on
//! `/dev/null` (so a login prompt can never fire), a bounded deadline and capped output.
//!
//! The adapter never sees a password or a token: `nv-stxctl` reads its own 0600 token store (per SEAM-17 §3.24.1).

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The only environment variables the child receives; everything else is cleared.
pub(crate) const KEPT_ENV: &[&str] = &["HOME", "PATH", "XDG_CONFIG_HOME", "XDG_STATE_HOME"];
/// The cap on each of the child's stdout and stderr.
pub(crate) const OUTPUT_CAP: usize = 64 * 1024;
/// How long a reader may still run after the child is gone (a grandchild holding the pipe): then it is abandoned.
const READER_GRACE: Duration = Duration::from_secs(2);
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
    /// The deadline passed; it was killed.
    TimedOut,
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

/// Runs the child with `argv`, waiting at most `cfg.timeout` plus `extra`.
pub(crate) fn run(cfg: &ChildConfig, argv: &[String], extra: Duration) -> Outcome {
    let mut cmd = Command::new(&cfg.program);
    cmd.args(argv)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &cfg.env {
        if KEPT_ENV.contains(&k.as_str()) {
            cmd.env(OsStr::new(k), v);
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Outcome {
                end: End::SpawnFailed(e.kind()),
                stdout: Capped::default(),
                stderr: Capped::default(),
            };
        }
    };
    let out = child.stdout.take().map(reader);
    let err = child.stderr.take().map(reader);
    let deadline = Instant::now() + cfg.timeout + extra;
    let end = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().map_or(End::Signal, End::Code),
            Ok(None) if Instant::now() >= deadline => {
                // the child this call started, by its own handle; never a pattern
                let _ = child.kill();
                let _ = child.wait();
                break End::TimedOut;
            }
            Ok(None) => std::thread::sleep(POLL),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break End::Signal;
            }
        }
    };
    Outcome {
        end,
        stdout: collect(out),
        stderr: collect(err),
    }
}

/// Reads one pipe on its own thread: the first [`OUTPUT_CAP`] bytes are kept, the rest drained and counted, so the
/// child never blocks on a full pipe.
fn reader(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<Capped> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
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
        let _ = tx.send(c);
    });
    rx
}

/// The reader's result, or an empty truncated stream when it did not finish within [`READER_GRACE`].
fn collect(rx: Option<mpsc::Receiver<Capped>>) -> Capped {
    rx.and_then(|rx| rx.recv_timeout(READER_GRACE).ok())
        .unwrap_or(Capped {
            bytes: Vec::new(),
            truncated: true,
        })
}
