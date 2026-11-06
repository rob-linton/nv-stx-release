//! The bed lb's log (WP-D0-11 PR-3; bed-file-identity builds only): one `nvstx.log.v1` line per event (SEAM-18 §3.4;
//! the encoder and its sensitivity filter are `nv_stx_telemetry::log`), replacing the stderr fmt subscriber of the XO
//! ruling of 6 November 2026. Lines go to stderr until the admitted stage spool (`identity.files.stage_spool`, PR-2b)
//! is attached, then to its bounded `log.v1.jsonl` (rotated once at [`LOG_FILE_CAP`]). Also the spool's bounded file,
//! which `pipeline::stage` writes its stage lines through. Lb owner: nv-stx8 (WP-D0-16).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Instant, SystemTime};

use nv_stx_telemetry::log::{Producer, encode_event};

/// The `nvstx.log.v1` file in the spool directory.
pub(crate) const LOG_FILE: &str = "log.v1.jsonl";
/// The size at which the log file is rotated (the log holds at most twice this).
pub(crate) const LOG_FILE_CAP: u64 = 2 << 20;

/// The stage lines' file: appended, rotated once at its cap.
#[derive(Debug)]
pub(crate) struct SpoolFile {
    path: PathBuf,
    file: File,
    len: u64,
    cap: u64,
}

impl SpoolFile {
    fn open_file(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(path)
    }

    pub(crate) fn open(dir: &Path, name: &str, cap: u64) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::other(
                "the spool directory is a symlink or not a directory",
            ));
        }
        let path = dir.join(name);
        let file = Self::open_file(&path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            len,
            cap,
        })
    }

    /// Appends `bytes`, first rotating the file to `.1` if they would take it past the cap.
    pub(crate) fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let n = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.len > 0 && self.len.saturating_add(n) > self.cap {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            fs::rename(&self.path, old)?;
            self.file = Self::open_file(&self.path)?;
            self.len = 0;
        }
        self.file.write_all(bytes)?;
        self.len = self.len.saturating_add(n);
        Ok(())
    }
}

/// Where the process's `nvstx.log.v1` lines go (WP-D0-11 PR-3): stderr until [`LogSink::attach`] names the admitted
/// stage spool, then its rotated log file. A write error drops the file and the lines go back to stderr.
#[derive(Debug)]
pub(crate) struct LogSink(Mutex<Option<SpoolFile>>);

impl LogSink {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn write_line(&self, line: &[u8]) {
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = file.as_mut() {
            if f.append(line).is_ok() {
                return;
            }
            *file = None;
        }
        let _ = io::stderr().write_all(line);
    }

    /// Sends the following lines to the log file in `dir` (the admitted stage spool).
    ///
    /// # Errors
    /// The spool cannot be opened; the lines stay on stderr.
    pub(crate) fn attach(&self, dir: &Path) -> io::Result<()> {
        let f = SpoolFile::open(dir, LOG_FILE, LOG_FILE_CAP)?;
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
        Ok(())
    }
}

/// The process's log sink, which the bed build's subscriber writes through.
pub(crate) static LOG: LogSink = LogSink::new();

/// The bed build's subscriber layer: each event as one `nvstx.log.v1` line into a [`LogSink`] (SEAM-18 §3.4; the
/// encoder and its sensitivity filter are `nv_stx_telemetry::log`).
#[derive(Debug)]
pub(crate) struct LogLayer {
    sink: &'static LogSink,
    start: Instant,
}

impl LogLayer {
    pub(crate) fn new(sink: &'static LogSink) -> Self {
        Self {
            sink,
            start: Instant::now(),
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogLayer {
    #[allow(
        clippy::disallowed_methods,
        reason = "SEAM-18 §3.4 `ts` is the producer's wall clock, informational: the bed-only record says `clk` unqualified; SEAM-06 TrustedTime is not wired to the log"
    )]
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let producer = Producer { svc: "lb", boot: 0 };
        let mono = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut line = String::with_capacity(512);
        encode_event(&mut line, event, producer, SystemTime::now(), mono);
        line.push('\n');
        self.sink.write_line(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-lb-log-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// PR-3: events go through the layer as `nvstx.log.v1` lines into the attached spool, a credential only as
    /// `[redacted]`.
    #[test]
    fn log_events_reach_the_lb_spool_as_nvstx_log_v1_lines() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let dir = temp("log");
        let sink: &'static LogSink = Box::leak(Box::new(LogSink::new()));
        sink.attach(&dir).unwrap();
        let sub = tracing_subscriber::registry().with(LogLayer::new(sink));
        tracing::subscriber::with_default(sub, || {
            tracing::error!(
                err.code = "S3_INCOMPLETE_BODY",
                s3_secret_key = "wJalrSECRET",
                "a PUT body ended early"
            );
        });
        let text = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        let line = text.lines().next().unwrap();
        assert!(line.starts_with("{\"schema\":\"nvstx.log.v1\""), "{line}");
        assert!(
            line.contains("\"sev\":\"ERROR\"") && line.contains("\"svc\":\"lb\""),
            "{line}"
        );
        assert!(
            line.contains("\"err.code\":\"S3_INCOMPLETE_BODY\""),
            "{line}"
        );
        assert!(!line.contains("wJalrSECRET"), "{line}");
        let _ = fs::remove_dir_all(&dir);
    }
}
