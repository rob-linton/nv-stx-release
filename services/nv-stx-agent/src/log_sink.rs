//! The agent's `nvstx.log.v1` log (WP-D0-11 (S1.11) task 1 for the host process; SEAM-18 §3.4, OD-TEL-17): one line
//! per `tracing` event, encoded by `nv_stx_telemetry::log` (its deny-by-default sensitivity filter included), to a
//! bounded file in the agent's own state area, `<state root>/log/log.v1.jsonl` (`/var/lib/nv-stx/agent/log`, the
//! SEAM-19 §2.3 row and the supervision profile's `logs.dir`).
//!
//! - Bounded: rotated once to `log.v1.jsonl.1` at [`LOG_FILE_CAP`], so the log holds at most 4 MiB, the logs share of
//!   the 16 MiB core-state budget (SEAM-19 §3.20: identity/config 1, journal 4, audit 6, logs 4, reserve 1). The
//!   footprint report counts the directory in `state_bytes`.
//! - Until [`LogSink::attach`] names the directory, and after a write error, lines go to stderr (journald files them
//!   under the unit); the launcher's own stderr outcome lines are unchanged.
//! - The directory is the agent's (created 0700 when absent; a symlink or non-directory is refused) and the files are
//!   0600, opened with `O_NOFOLLOW`.
//! - The level is INFO and fixed: the agent reads no logging environment variable (SEAM-19 §3.10 names the only two it
//!   reads).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Instant, SystemTime};

use nv_stx_telemetry::log::{Producer, encode_event};

/// The log directory under the agent's state root.
pub(crate) const LOG_SUBDIR: &str = "log";
/// The `nvstx.log.v1` file in it.
pub(crate) const LOG_FILE: &str = "log.v1.jsonl";
/// The size at which the file is rotated (the log holds at most twice this).
pub(crate) const LOG_FILE_CAP: u64 = 2 << 20;

/// An append-only file rotated once at a size cap.
#[derive(Debug)]
struct Bounded {
    path: PathBuf,
    file: File,
    len: u64,
    cap: u64,
}

fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
}

impl Bounded {
    fn open(dir: &Path, cap: u64) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if !fs::symlink_metadata(dir)?.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the log directory is a symlink or not a directory",
            ));
        }
        let path = dir.join(LOG_FILE);
        let file = open_file(&path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            len,
            cap,
        })
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let n = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.len > 0 && self.len.saturating_add(n) > self.cap {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            fs::rename(&self.path, old)?;
            self.file = open_file(&self.path)?;
            self.len = 0;
        }
        self.file.write_all(bytes)?;
        self.len = self.len.saturating_add(n);
        Ok(())
    }
}

/// Where the agent's lines go: stderr until [`LogSink::attach`], then the bounded file.
#[derive(Debug)]
pub(crate) struct LogSink {
    file: Mutex<Option<Bounded>>,
    cap: u64,
}

impl LogSink {
    pub(crate) const fn new(cap: u64) -> Self {
        Self {
            file: Mutex::new(None),
            cap,
        }
    }

    fn write_line(&self, line: &[u8]) {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = file.as_mut() {
            if f.append(line).is_ok() {
                return;
            }
            *file = None;
        }
        let _ = io::stderr().write_all(line);
    }

    /// Sends the following lines to `<state_root>/log/log.v1.jsonl`.
    ///
    /// # Errors
    /// The directory or file cannot be opened; the lines stay on stderr.
    pub(crate) fn attach(&self, state_root: &Path) -> io::Result<()> {
        let f = Bounded::open(&state_root.join(LOG_SUBDIR), self.cap)?;
        *self.file.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
        Ok(())
    }
}

/// The process's log sink.
pub(crate) static LOG: LogSink = LogSink::new(LOG_FILE_CAP);

/// The agent's `tracing` subscriber: each event at INFO or above becomes one `nvstx.log.v1` line through a [`LogSink`].
/// Spans are not recorded (the log line carries the event only). It is written against `tracing`'s own `Subscriber`
/// trait: `tracing-subscriber` is confined to the bed builds of nv-stx-lb and nv-stx-storage (dependency-policy.toml,
/// INV-WS-57).
pub(crate) struct LogSubscriber {
    sink: &'static LogSink,
    start: Instant,
    svc: &'static str,
}

impl LogSubscriber {
    /// The agent's subscriber over `sink` (the tests' entry; the process installs through [`install`]).
    #[cfg(test)]
    pub(crate) fn new(sink: &'static LogSink) -> Self {
        Self::for_svc(sink, "agent")
    }

    /// The same subscriber for another core process, whose records carry `svc` (the helper's `helper`: the SEAM-18
    /// owner's ruling of 15 November 2026, S1.18 #224).
    pub(crate) fn for_svc(sink: &'static LogSink, svc: &'static str) -> Self {
        Self {
            sink,
            start: Instant::now(),
            svc,
        }
    }
}

impl tracing::Subscriber for LogSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::INFO)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    #[allow(
        clippy::disallowed_methods,
        reason = "SEAM-18 §3.4 `ts` is the producer's wall clock, informational (the record's `clk` says so); SEAM-06 TrustedTime is not wired to the log, as in the bed lb and storage"
    )]
    fn event(&self, event: &tracing::Event<'_>) {
        let mono = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut line = String::with_capacity(512);
        encode_event(
            &mut line,
            event,
            Producer {
                svc: self.svc,
                boot: 0,
            },
            SystemTime::now(),
            mono,
        );
        line.push('\n');
        self.sink.write_line(line.as_bytes());
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Installs the agent's subscriber (INFO and above, through [`LOG`]). A second install is a no-op.
pub(crate) fn install() {
    install_as("agent");
}

/// Installs the subscriber for the process whose records carry `svc` (INFO and above, through [`LOG`]). A second
/// install is a no-op.
pub(crate) fn install_as(svc: &'static str) {
    let _ = tracing::subscriber::set_global_default(LogSubscriber::for_svc(&LOG, svc));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-agent-log-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// An event becomes one `nvstx.log.v1` line with `svc` `agent` in `<root>/log/log.v1.jsonl` (0600 in a 0700
    /// directory), and the file rotates once at the cap without splitting a line.
    #[test]
    fn events_reach_the_bounded_log_file() {
        static SINK: LogSink = LogSink::new(400);
        let root = scratch("lines");
        SINK.attach(&root).unwrap();
        let sub = LogSubscriber::new(&SINK);
        tracing::subscriber::with_default(sub, || {
            for i in 0..20 {
                tracing::info!(f.n = i, "node identity ready");
            }
        });
        let dir = root.join(LOG_SUBDIR);
        let cur = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        let old = fs::read_to_string(dir.join(format!("{LOG_FILE}.1"))).unwrap();
        for text in [&cur, &old] {
            assert!(text.len() <= 400, "{}", text.len());
            for l in text.lines() {
                assert!(l.starts_with("{\"schema\":\"nvstx.log.v1\""), "{l}");
                assert!(l.contains("\"svc\":\"agent\""), "{l}");
                assert!(l.contains("node identity ready"), "{l}");
            }
        }
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(LOG_FILE)), 0o600);
        let _ = fs::remove_dir_all(&root);
    }

    /// DENY: a credential-named field is written redacted (the telemetry encoder's filter), and a symlinked log
    /// directory is refused rather than followed.
    #[test]
    fn a_credential_never_reaches_the_log_and_a_symlink_is_refused() {
        static SINK: LogSink = LogSink::new(LOG_FILE_CAP);
        let root = scratch("deny");
        SINK.attach(&root).unwrap();
        let sub = LogSubscriber::new(&SINK);
        tracing::subscriber::with_default(sub, || {
            tracing::info!(
                f.password = "hunter2-canary",
                f.token = "tok-canary-77",
                "login"
            );
        });
        let text = fs::read_to_string(root.join(LOG_SUBDIR).join(LOG_FILE)).unwrap();
        assert!(text.contains("login"), "{text}");
        assert!(
            !text.contains("hunter2-canary") && !text.contains("tok-canary-77"),
            "{text}"
        );

        let other = scratch("elsewhere");
        let linked = scratch("linked");
        symlink(&other, linked.join(LOG_SUBDIR)).unwrap();
        assert!(LogSink::new(LOG_FILE_CAP).attach(&linked).is_err());
        assert!(!other.join(LOG_FILE).exists());
        for d in [root, other, linked] {
            let _ = fs::remove_dir_all(d);
        }
    }
}
