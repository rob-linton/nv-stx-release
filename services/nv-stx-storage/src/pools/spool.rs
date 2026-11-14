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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_object_io::pipeline::export::{StageLineExporter, StageSource};
use nv_stx_telemetry::explain::{SpanLoss, SpanService};
use nv_stx_telemetry::stage::RunLabel;

use crate::log::{LineSink, Stderr};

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

/// The lines one spool writer holds queued; a line past them is dropped and counted, never waited for.
pub(crate) const QUEUE_LINES: usize = 8192;
/// At most this many bytes go into one `write(2)` of a batch (plus the line that crosses it).
const BATCH_BYTES: usize = 64 << 10;
/// After a batch that emptied the queue, the writer waits this long before it drains again. Lines then collect in
/// the queue instead of each waking a parked writer, so a GET's span line costs the serving thread a `try_send` and no
/// futex wake, and the writer makes at most about 100 writes a second instead of one per request (x86 64 KiB GET c1
/// profile, 8 November 2026: the span writer thread was 7.7 % of storage cycles). A line reaches the file at most this
/// much later, except at exit: [`LineWriter::flush`] cuts the wait short. The queue holds [`QUEUE_LINES`], far more
/// than 10 ms of lines at 58,000 GETs a second.
const LINGER: Duration = Duration::from_millis(10);
/// How long an exit (a dropped writer, or `main`'s last flush) waits for the lines queued before it to be written.
pub(crate) const EXIT_FLUSH: Duration = Duration::from_millis(200);

/// What a spool writer carries, for its loss report (SEAM-18 §3.4 and §3.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lines {
    /// `nv-stx.span.v1` lines: a drop counts in `nvstx_tel_spans_dropped_total`, reported as a coverage gap.
    Spans,
    /// `nvstx.log.v1` lines: a drop counts in `nvstx_tel_log_dropped_total{reason}` and a `log.gap` record follows.
    Log,
}

// CT-TEL-20: the two tracing field names in `Lines::gap` are registered metrics; removing either registry row (or
// renaming it) fails this build.
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::TEL_SPANS_DROPPED_TOTAL.name,
    "nvstx_tel_spans_dropped_total"
));
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::TEL_LOG_DROPPED_TOTAL.name,
    "nvstx_tel_log_dropped_total"
));

impl Lines {
    /// The loss report, written once the queue has drained again (so it has room), from the writer thread.
    fn gap(self, dropped: u64, total: u64) {
        match self {
            Self::Spans => tracing::warn!(
                dropped,
                nvstx_tel_spans_dropped_total = total,
                "spans.gap: span lines dropped (queue full); the trace coverage has a gap"
            ),
            Self::Log => tracing::warn!(
                dropped,
                nvstx_tel_log_dropped_total = total,
                reason = "queue_full",
                "log.gap: log lines dropped (queue full)"
            ),
        }
    }
}

/// What [`LineWriter::send`] did with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    /// Queued for the writer thread.
    Queued,
    /// The queue was full: dropped and counted.
    Dropped,
    /// The writer stopped after a write error: nothing more reaches its file.
    Closed,
}

enum Msg {
    Line(Vec<u8>),
    /// Write everything queued before it, then answer (an exit's flush).
    Flush(SyncSender<()>),
    #[cfg(test)]
    Sync(SyncSender<()>),
}

/// Queues a flush on `tx`, wakes the writer `thread` out of its linger, and waits at most `within` for the lines queued
/// before it to be written. A full queue or a stopped writer returns at once. Never on a request path (exit only).
fn flush_via(tx: &SyncSender<Msg>, thread: &std::thread::Thread, within: Duration) {
    let (done, wait) = mpsc::sync_channel(1);
    if tx.try_send(Msg::Flush(done)).is_ok() {
        thread.unpark();
        let _ = wait.recv_timeout(within);
    }
}

/// D36 (XO, 7 November 2026; nv-stx3's SEAM-18 ruling): the spool's span and log lines leave the serving thread through
/// a bounded queue to one writer thread, which writes everything queued in one `write(2)`. A full queue drops the line
/// and counts it, so a request never waits on the spool file, and a write error never reaches a request
/// (SEAM-18 INV-TEL-36). Never used for audit, which stays synchronous and lossless (§3.7).
#[derive(Debug)]
pub(crate) struct LineWriter {
    tx: SyncSender<Msg>,
    dropped: Arc<AtomicU64>,
    /// The writer thread, unparked only by a flush (a sent line never wakes it).
    thread: std::thread::Thread,
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Msg")
    }
}

impl LineWriter {
    /// Starts the writer thread `name` over `sink`, holding at most `queue` lines.
    ///
    /// # Errors
    /// The thread cannot be spawned.
    pub(crate) fn start<W: Write + Send + 'static>(
        name: &str,
        sink: W,
        queue: usize,
        lines: Lines,
    ) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(queue);
        let dropped = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&dropped);
        let handle = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                // the queue is dropped before the warning, so a log writer's own warning goes to stderr
                if let Err(e) = drain(rx, sink, &counter, lines) {
                    tracing::warn!(error = %e, ?lines, "a spool write failed; this spool file is off");
                }
            })?;
        Ok(Self {
            tx,
            dropped,
            thread: handle.thread().clone(),
        })
    }

    /// Waits at most `within` until every line queued before it is written (exit only: the lines of the last linger
    /// would otherwise die with the process).
    pub(crate) fn flush(&self, within: Duration) {
        flush_via(&self.tx, &self.thread, within);
    }

    /// Queues one whole line (with its newline) without waiting.
    pub(crate) fn send(&self, line: Vec<u8>) -> Sent {
        match self.tx.try_send(Msg::Line(line)) {
            Ok(()) => Sent::Queued,
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                Sent::Dropped
            }
            Err(TrySendError::Disconnected(_)) => Sent::Closed,
        }
    }

    /// The lines dropped so far (the writer thread reports them in its gap warning).
    #[cfg(test)]
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Waits until every line queued before it is written (tests only).
    #[cfg(test)]
    pub(crate) fn sync(&self) {
        sync_via(&self.tx);
    }
}

impl Drop for LineWriter {
    /// A writer dropped with its owner (the exec engine's span sink at teardown) writes what it holds first, bounded by
    /// [`EXIT_FLUSH`].
    fn drop(&mut self) {
        self.flush(EXIT_FLUSH);
    }
}

#[cfg(test)]
fn sync_via(tx: &SyncSender<Msg>) {
    let (done, wait) = mpsc::sync_channel(1);
    if tx.send(Msg::Sync(done)).is_ok() {
        let _ = wait.recv();
    }
}

/// The bed system clock in nanoseconds (this module is a bed build's only): a loss marker's window.
#[allow(
    clippy::disallowed_methods,
    reason = "a span loss marker's window is the producer's wall clock, informational like the span lines' start (exec::spans); SEAM-06 TrustedTime is not wired to the spool"
)]
fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// The writer thread: one blocking receive, then whatever else is queued (up to [`BATCH_BYTES`]) in one write.
fn drain<W: Write>(
    rx: Receiver<Msg>,
    mut sink: W,
    dropped: &AtomicU64,
    lines: Lines,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(BATCH_BYTES);
    let mut reported = 0u64;
    // S2.10 b1: the previous check's time, the start of the next loss marker's window
    let mut since = unix_ns();
    while let Ok(first) = rx.recv() {
        #[cfg(test)]
        let mut synced = Vec::new();
        let mut flushed = Vec::new();
        let mut next = Some(first);
        while let Some(m) = next {
            match m {
                Msg::Line(l) => buf.extend_from_slice(&l),
                Msg::Flush(s) => flushed.push(s),
                #[cfg(test)]
                Msg::Sync(s) => synced.push(s),
            }
            next = if buf.len() < BATCH_BYTES {
                rx.try_recv().ok()
            } else {
                None
            };
        }
        // a full batch means more may be queued: write it and drain again at once; otherwise linger
        let full = buf.len() >= BATCH_BYTES;
        if !buf.is_empty() {
            sink.write_all(&buf)?;
            buf.clear();
        }
        for s in flushed {
            let _ = s.send(());
        }
        #[cfg(test)]
        for s in synced {
            let _ = s.send(());
        }
        let total = dropped.load(Ordering::Relaxed);
        let now = unix_ns();
        if total > reported {
            if lines == Lines::Spans {
                // S2.10 b1 (SEAM-18 §3.14): the loss is a line of the file itself, written here (never queued, so never
                // dropped), so an explanation of a request in this window reports a `spans_dropped` gap
                let mut m = SpanLoss {
                    svc: SpanService::Storage,
                    first_unix_ns: since,
                    last_unix_ns: now,
                    dropped: total - reported,
                }
                .line()
                .into_bytes();
                m.push(b'\n');
                sink.write_all(&m)?;
            }
            lines.gap(total - reported, total);
            reported = total;
        }
        since = now;
        if !full {
            // only a flush unparks it early; a spurious wake just drains sooner
            std::thread::park_timeout(LINGER);
        }
    }
    Ok(())
}

/// Where the process's `nvstx.log.v1` lines go (WP-D0-11 PR-3): stderr until [`attach_log`] names the spool, then the
/// spool's rotated log file through its [`LineWriter`]. After a write error the lines go back to stderr: loss stays
/// visible.
#[derive(Debug)]
pub(crate) struct LogSink(Mutex<Option<LineWriter>>);

impl LogSink {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn write_line_or_stderr(&self, line: &[u8]) {
        let mut writer = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(w) = writer.as_ref() {
            match w.send(line.to_vec()) {
                Sent::Queued | Sent::Dropped => return,
                Sent::Closed => *writer = None,
            }
        }
        drop(writer);
        Stderr.write_line(line);
    }

    /// Sends the following lines to the log file in `dir`.
    ///
    /// # Errors
    /// The spool cannot be opened or its writer thread cannot start; the lines stay on stderr.
    pub(crate) fn attach(&self, dir: &Path) -> io::Result<()> {
        let f = SpoolFile::open(dir, LOG_FILE, LOG_FILE_CAP)?;
        let w = LineWriter::start("nvstx-spool-log", f, QUEUE_LINES, Lines::Log)?;
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(w);
        Ok(())
    }

    /// Waits at most `within` until the queued lines are written: `main`'s last act, so the lines of the last linger
    /// (an exit's own reason among them) reach the file. The lock is not held while waiting, since the writer thread
    /// may log through this sink.
    pub(crate) fn flush(&self, within: Duration) {
        let w = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|w| (w.tx.clone(), w.thread.clone()));
        if let Some((tx, thread)) = w {
            flush_via(&tx, &thread, within);
        }
    }

    /// Waits until the queued lines are written (tests only; the lock is not held while waiting, since the writer
    /// thread may log through this sink).
    #[cfg(test)]
    pub(crate) fn sync(&self) {
        let tx = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|w| w.tx.clone());
        if let Some(tx) = tx {
            sync_via(&tx);
        }
    }
}

impl LineSink for LogSink {
    fn write_line(&self, line: &[u8]) {
        self.write_line_or_stderr(line);
    }
}

/// The process's log sink, which the bed build's subscriber (`crate::log::install`) writes through.
pub(crate) static LOG: LogSink = LogSink::new();

/// Sends the process's log lines to the spool of the pool at `mount`.
///
/// # Errors
/// The spool cannot be opened; the lines stay on stderr.
pub(crate) fn attach_log(mount: &Path) -> io::Result<()> {
    LOG.attach(&spool_dir(mount))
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
        let sub = tracing_subscriber::registry().with(crate::log::LogLayer::new(sink));
        tracing::subscriber::with_default(sub, || {
            tracing::warn!(
                error = "disk full",
                credential = "AKIASECRET",
                "the PUT was refused"
            );
        });
        sink.sync();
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

    /// A sink whose writes wait for the test to open a gate, so the writer thread can be held mid-write.
    struct Gated {
        entered: mpsc::Sender<()>,
        gate: mpsc::Receiver<()>,
        out: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Gated {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let _ = self.entered.send(());
            let _ = self.gate.recv(); // the gate's sender dropped: open for good
            self.out.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// D36: with the writer thread held in a write, a full queue drops lines and counts each drop, and `send` never
    /// waits (a blocking send would hang this test). Once the writer moves again, the queued lines are written whole,
    /// in order, in one batch, and no dropped line appears.
    #[test]
    fn a_full_queue_drops_and_counts_and_never_blocks_the_sender() {
        let (entered, inside) = mpsc::channel();
        let (open, gate) = mpsc::channel();
        let out = Arc::new(Mutex::new(Vec::new()));
        let sink = Gated {
            entered,
            gate,
            out: Arc::clone(&out),
        };
        let w = LineWriter::start("nvstx-spool-test", sink, 2, Lines::Spans).unwrap();
        assert_eq!(w.send(b"held\n".to_vec()), Sent::Queued);
        // the writer thread is now inside its write of "held", with the queue empty
        inside.recv_timeout(Duration::from_secs(10)).unwrap();
        let sent: Vec<Sent> = (0..6)
            .map(|i| w.send(format!("line-{i}\n").into_bytes()))
            .collect();
        assert_eq!(
            sent,
            [
                Sent::Queued,
                Sent::Queued,
                Sent::Dropped,
                Sent::Dropped,
                Sent::Dropped,
                Sent::Dropped
            ]
        );
        assert_eq!(w.dropped(), 4);
        drop(open);
        w.sync();
        let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        // S2.10 b1: the four drops are a `span.loss` marker line, written after the batch that saw them and before
        // the queued lines, so a reader finds the gap in the file itself
        let got: Vec<&str> = text.lines().collect();
        assert_eq!(got.len(), 4, "{text}");
        assert_eq!((got[0], got[2], got[3]), ("held", "line-0", "line-1"));
        let m: serde_json::Value = serde_json::from_str(got[1]).unwrap();
        assert_eq!(m["schema"], "nv-stx.span.v1");
        assert_eq!(m["svc"], "storage");
        assert_eq!(m["op"], "span.loss");
        assert_eq!(m["dropped"], 4);
        assert!(m.get("request_id").is_none());
    }

    /// S2.10 b1: a log writer's drops stay a `log.gap` warning; no span marker enters a log file.
    #[test]
    fn a_log_writer_writes_no_span_marker() {
        let (entered, inside) = mpsc::channel();
        let (open, gate) = mpsc::channel();
        let out = Arc::new(Mutex::new(Vec::new()));
        let sink = Gated {
            entered,
            gate,
            out: Arc::clone(&out),
        };
        let w = LineWriter::start("nvstx-spool-test", sink, 1, Lines::Log).unwrap();
        assert_eq!(w.send(b"held\n".to_vec()), Sent::Queued);
        inside.recv_timeout(Duration::from_secs(10)).unwrap();
        for _ in 0..3 {
            let _ = w.send(b"x\n".to_vec());
        }
        assert!(w.dropped() > 0);
        drop(open);
        w.sync();
        let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("span.loss"), "{text}");
    }

    /// A sink that records the size of every `write` call.
    #[derive(Clone, Default)]
    struct Calls(Arc<Mutex<Vec<usize>>>);

    impl Write for Calls {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Lines sent one every millisecond are written in a few lingered batches, not one write each, and every byte
    /// arrives; a burst past one batch is written back to back without lingering between its batches.
    #[test]
    fn steady_lines_are_batched_and_none_is_lost() {
        let calls = Calls::default();
        let w = LineWriter::start("nvstx-spool-test", calls.clone(), QUEUE_LINES, Lines::Spans)
            .unwrap();
        for i in 0..40u8 {
            assert_eq!(w.send(vec![b'a' + i % 26, b'\n']), Sent::Queued);
            std::thread::sleep(Duration::from_millis(1));
        }
        w.sync();
        let steady = calls.0.lock().unwrap().clone();
        assert_eq!(steady.iter().sum::<usize>(), 80, "every byte arrives");
        assert!(steady.len() <= 12, "{} writes for 40 lines", steady.len());
        let mut line = vec![b'x'; 1023];
        line.push(b'\n');
        let n = 3 * BATCH_BYTES / line.len();
        let t = std::time::Instant::now();
        for _ in 0..n {
            assert_eq!(w.send(line.clone()), Sent::Queued);
        }
        w.sync();
        let all = calls.0.lock().unwrap().clone();
        assert_eq!(
            all.iter().sum::<usize>(),
            80 + n * line.len(),
            "every byte arrives"
        );
        assert!(t.elapsed() < LINGER * 5, "{:?}", t.elapsed());
    }

    /// A line queued while the writer lingers (an exit's own reason, say) is written before its writer is gone: a
    /// dropped writer waits for it (bounded) instead of letting it die with the process.
    #[test]
    fn an_exit_flush_writes_the_lines_of_the_last_linger() {
        let calls = Calls::default();
        let w =
            LineWriter::start("nvstx-spool-test", calls.clone(), QUEUE_LINES, Lines::Log).unwrap();
        assert_eq!(w.send(b"first\n".to_vec()), Sent::Queued);
        // written; the writer now lingers
        w.sync();
        assert_eq!(w.send(b"exit reason\n".to_vec()), Sent::Queued);
        drop(w);
        let sum: usize = calls.0.lock().unwrap().iter().sum();
        assert_eq!(
            sum, 18,
            "the lingering line is written before the writer goes"
        );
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
