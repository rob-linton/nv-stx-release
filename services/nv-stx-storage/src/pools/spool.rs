//! WP-D0-11 (S1.11) PR-1, the bed build: storage's stage meters to its spool (SEAM-18 §3.12.1
//! `nv-stx.stage-meter.v1`; SEAM-19 0.46 §3.9 spool rule; operator ruling A: on the generic bed the pool, and with
//! it the spool, is on the bed's local NVMe).
//!
//! Once the GET engine is hosted over the pool at `<mount>`, an exporter thread writes the read path's stage lines
//! (Read, Verify, Decode, Emit) and (PR-2a) the PUT arm's (Stage, Publish), under the run label `storage`, every
//! [`EXPORT_INTERVAL`] to `<mount>/nv-stx-spool/storage/stage-meter.v1.jsonl`.
//! - Bounded: the file is rotated to `<file>.1` (replacing it) before a write that would take it past
//!   [`SPOOL_FILE_CAP`], so the stage spool holds at most twice the cap, inside the 16 MiB state budget's split
//!   (OD-TEL-17). A tick's lines are written in one call, so a rotation never splits a tick.
//! - The lines carry stage names and counters at system scope only (SEAM-18 INV-TEL-09): no namespace, key or
//!   principal reaches the file.
//! - Instrumentation never stops serving: a spool that cannot be opened is logged once and the engine runs without
//!   it; a write error ends the exporter only.
//! - The directory is the service's own (0700) and the files are 0600; a symlink at the directory or the file is
//!   refused, never followed.
//!
//! Read back with `tools/bed/bed-remote.py bed-stage`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use nv_stx_object_io::pipeline::export::{StageLineExporter, StageSource};
use nv_stx_telemetry::log::{Producer, encode_event};
use nv_stx_telemetry::stage::RunLabel;

/// The spool subtree under a pool mount (SEAM-19 0.46 §3.9 spool rule).
pub(crate) const SPOOL_SUBTREE: &str = "nv-stx-spool/storage";
/// The stage-line file in the spool directory.
pub(crate) const STAGE_FILE: &str = "stage-meter.v1.jsonl";
/// The size at which the stage file is rotated.
pub(crate) const SPOOL_FILE_CAP: u64 = 4 << 20;
/// How often the exporter writes a tick.
pub(crate) const EXPORT_INTERVAL: Duration = Duration::from_secs(10);
/// The run label on every line.
const RUN: &str = "storage";

/// WP-D0-11 PR-3: the `nvstx.log.v1` file in the spool directory.
pub(crate) const LOG_FILE: &str = "log.v1.jsonl";
/// The size at which the log file is rotated: the log holds at most twice this, so the spool's two files together stay
/// at most 12 MiB, inside the 16 MiB state budget (OD-TEL-17).
pub(crate) const LOG_FILE_CAP: u64 = 2 << 20;

/// The spool directory of the pool at `mount`.
pub(crate) fn spool_dir(mount: &Path) -> PathBuf {
    mount.join(SPOOL_SUBTREE)
}

/// An append-only file of whole ticks, rotated once at a size cap.
#[derive(Debug)]
pub(crate) struct SpoolFile {
    path: PathBuf,
    rotated: PathBuf,
    cap: u64,
    file: File,
    size: u64,
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nofollow())
        .open(path)
}

/// `O_NOFOLLOW`, from rustix for this target: the spool file is never opened through a symlink.
fn nofollow() -> i32 {
    // the flag is one bit below 2^31 on every Linux target: the same bits as the C `int`
    rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
}

impl SpoolFile {
    /// Opens (creating it 0700, refusing a symlink) `dir` and appends to `dir/name`, rotating at `cap` bytes.
    ///
    /// # Errors
    /// The OS error, or `InvalidInput` when `dir` is a symlink or not a directory.
    pub(crate) fn open(dir: &Path, name: &str, cap: u64) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the spool directory is a symlink or not a directory",
            ));
        }
        let path = dir.join(name);
        let rotated = dir.join(format!("{name}.1"));
        let file = open_append(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path,
            rotated,
            cap,
            file,
            size,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        fs::rename(&self.path, &self.rotated)?;
        self.file = open_append(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

impl Write for SpoolFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.size > 0 && self.size.saturating_add(len) > self.cap {
            self.rotate()?;
        }
        self.file.write_all(buf)?;
        self.size = self.size.saturating_add(len);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Where the process's `nvstx.log.v1` lines go (WP-D0-11 PR-3): stderr until [`attach_log`] names the spool, then the
/// spool's rotated log file. A write error drops the file and the lines go back to stderr: loss stays visible.
#[derive(Debug)]
pub(crate) struct LogSink(Mutex<Option<SpoolFile>>);

impl LogSink {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn write_line(&self, line: &[u8]) {
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = file.as_mut() {
            if f.write_all(line).is_ok() {
                return;
            }
            *file = None;
        }
        let _ = io::stderr().write_all(line);
    }

    /// Sends the following lines to the log file in `dir`.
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

/// Sends the process's log lines to the spool of the pool at `mount`.
///
/// # Errors
/// The spool cannot be opened; the lines stay on stderr.
pub(crate) fn attach_log(mount: &Path) -> io::Result<()> {
    LOG.attach(&spool_dir(mount))
}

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
        let producer = Producer {
            svc: "storage",
            boot: 0,
        };
        let mono = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut line = String::with_capacity(512);
        encode_event(&mut line, event, producer, SystemTime::now(), mono);
        line.push('\n');
        self.sink.write_line(line.as_bytes());
    }
}

/// Starts the stage-line exporter of `sources` into the spool of the pool at `mount`, every `interval`.
///
/// # Errors
/// The spool cannot be opened, or the thread cannot be spawned.
pub(crate) fn start_stage_export(
    mount: &Path,
    sources: Vec<StageSource>,
    interval: Duration,
) -> io::Result<StageLineExporter> {
    let sink = SpoolFile::open(&spool_dir(mount), STAGE_FILE, SPOOL_FILE_CAP)?;
    let run = RunLabel::new(RUN).map_err(|_| io::Error::other("invalid run label"))?;
    StageLineExporter::start(&run, sources, interval, sink)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::num::NonZeroU32;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Arc;

    use nv_stx_telemetry::stage::{Stage, StageMeter, parse_line};

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-spool-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// The exporter writes parseable `nv-stx.stage-meter.v1` lines for each source into the spool file under the
    /// mount, at mode 0600 in a 0700 directory, and a meter's movement shows in the lines.
    #[test]
    fn stage_lines_reach_the_spool_and_show_the_meter() {
        let mount = scratch("lines");
        let read = Arc::new(StageMeter::new());
        let sources = vec![StageSource {
            stage: Stage::Read,
            concurrency: NonZeroU32::MIN,
            meter: Arc::clone(&read),
        }];
        let ex = start_stage_export(&mount, sources, Duration::from_millis(20)).unwrap();
        read.record(4096, Duration::from_micros(5));
        std::thread::sleep(Duration::from_millis(60));
        let report = ex.stop().unwrap();
        assert!(report.ticks >= 2, "{report:?}");
        let dir = spool_dir(&mount);
        let text = fs::read_to_string(dir.join(STAGE_FILE)).unwrap();
        let lines: Vec<_> = text.lines().map(|l| parse_line(l).unwrap()).collect();
        assert!(lines.len() >= 2, "{text}");
        assert!(lines.iter().all(|l| l.stage == Stage::Read));
        assert!(lines.iter().any(|l| l.counters.bytes == 4096), "{text}");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(STAGE_FILE)), 0o600);
        let _ = fs::remove_dir_all(&mount);
    }

    /// The file rotates once at the cap: the current file stays under the cap, the previous one is kept as `.1`,
    /// and no write is split.
    #[test]
    fn the_spool_file_rotates_at_the_cap() {
        let dir = scratch("rotate");
        let mut f = SpoolFile::open(&dir, "s.jsonl", 100).unwrap();
        for i in 0..10u8 {
            f.write_all(&[b'a' + i; 30]).unwrap();
        }
        let cur = fs::read(dir.join("s.jsonl")).unwrap();
        let old = fs::read(dir.join("s.jsonl.1")).unwrap();
        assert!(
            cur.len() <= 100 && old.len() <= 100,
            "{} {}",
            cur.len(),
            old.len()
        );
        assert_eq!(cur.len() % 30, 0);
        assert_eq!(old.len() % 30, 0);
        assert_eq!(cur.last(), Some(&(b'a' + 9)));
        let _ = fs::remove_dir_all(&dir);
    }

    /// PR-3: events go through the layer as `nvstx.log.v1` lines into the attached spool file, and a credential field
    /// reaches it only as `[redacted]`.
    #[test]
    fn log_events_reach_the_spool_as_nvstx_log_v1_lines() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let mount = scratch("log");
        let sink: &'static LogSink = Box::leak(Box::new(LogSink::new()));
        sink.attach(&spool_dir(&mount)).unwrap();
        let sub = tracing_subscriber::registry().with(LogLayer::new(sink));
        tracing::subscriber::with_default(sub, || {
            tracing::warn!(
                error = "disk full",
                credential = "AKIASECRET",
                "the PUT was refused"
            );
        });
        let text = fs::read_to_string(spool_dir(&mount).join(LOG_FILE)).unwrap();
        let line = text.lines().next().unwrap();
        assert!(line.starts_with("{\"schema\":\"nvstx.log.v1\""), "{line}");
        assert!(
            line.contains("\"sev\":\"WARN\"") && line.contains("\"svc\":\"storage\""),
            "{line}"
        );
        assert!(line.contains("\"error\":\"disk full\""), "{line}");
        assert!(!line.contains("AKIASECRET"), "{line}");
        let _ = fs::remove_dir_all(&mount);
    }

    /// A symlink at the spool directory or file is refused, never followed.
    #[test]
    fn a_symlinked_spool_is_refused() {
        let base = scratch("link");
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let dir = base.join("spool");
        symlink(&elsewhere, &dir).unwrap();
        assert!(SpoolFile::open(&dir, "s.jsonl", 100).is_err());
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        symlink(elsewhere.join("t"), real.join("s.jsonl")).unwrap();
        assert!(SpoolFile::open(&real, "s.jsonl", 100).is_err());
        assert!(!elsewhere.join("t").exists());
        let _ = fs::remove_dir_all(&base);
    }
}
