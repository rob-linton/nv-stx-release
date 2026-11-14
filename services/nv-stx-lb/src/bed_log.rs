//! The bed lb's log spool (WP-D0-11 PR-3; bed-file-identity builds only). Every build's subscriber (`crate::log`,
//! S1.23) writes one `nvstx.log.v1` line per event; in a bed build its sink is [`LOG`]: stderr until the admitted stage
//! spool (`identity.files.stage_spool`, PR-2b) is attached, then the spool's bounded `log.v1.jsonl` (rotated once at
//! [`LOG_FILE_CAP`]). Also the spool's bounded file, which `pipeline::stage` writes its stage lines through. Lb owner:
//! nv-stx8 (WP-D0-16).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_telemetry::explain::{SpanLoss, SpanService};

use crate::log::{LineSink, Stderr};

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

impl Write for SpoolFile {
    /// One whole batch per call, so a rotation never splits a line.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.append(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The lines one spool writer holds queued; a line past them is dropped and counted, never waited for.
pub(crate) const QUEUE_LINES: usize = 8192;
/// At most this many bytes go into one `write(2)` of a batch (plus the line that crosses it).
const BATCH_BYTES: usize = 64 << 10;
/// After a batch that emptied the queue, the writer waits this long before it drains again. Lines then collect in
/// the queue instead of each waking a parked writer, so a GET's span line costs the serving thread a `try_send` and no
/// futex wake, and the writer makes at most about 100 writes a second instead of one per request (x86 64 KiB GET c1
/// profile, 8 November 2026: the span writer thread was 6.6 % of lb cycles). A line reaches the file at most this much
/// later, except at exit: [`LineWriter::flush`] cuts the wait short.
/// The queue holds [`QUEUE_LINES`], far more than 10 ms of lines at 58,000 GETs a second.
const LINGER: std::time::Duration = std::time::Duration::from_millis(10);
/// How long an exit (a dropped writer, or `main`'s last flush) waits for the lines queued before it to be written.
pub(crate) const EXIT_FLUSH: std::time::Duration = std::time::Duration::from_millis(200);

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

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Msg")
    }
}

/// D36 (XO, 7 November 2026; nv-stx3's SEAM-18 ruling): the spool's span and log lines leave the serving task through
/// a bounded queue to one writer thread, which writes everything queued in one `write(2)`. A full queue drops the line
/// and counts it, so a request never waits on the spool file, and a write error never reaches a request
/// (SEAM-18 INV-TEL-36). The same writer as storage's `pools::spool::LineWriter` (no service depends on another).
#[derive(Debug)]
pub(crate) struct LineWriter {
    tx: SyncSender<Msg>,
    dropped: Arc<AtomicU64>,
    /// The writer thread, unparked only by a flush (a sent line never wakes it).
    thread: std::thread::Thread,
}

/// Queues a flush on `tx`, wakes the writer `thread` out of its linger, and waits at most `within` for the lines queued
/// before it to be written. A full queue or a stopped writer returns at once. Never on a request path (exit only).
fn flush_via(tx: &SyncSender<Msg>, thread: &std::thread::Thread, within: std::time::Duration) {
    let (done, wait) = mpsc::sync_channel(1);
    if tx.try_send(Msg::Flush(done)).is_ok() {
        thread.unpark();
        let _ = wait.recv_timeout(within);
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
                if let Err(e) = drain(&rx, sink, &counter, lines) {
                    // the queue goes first, so a log writer's own warning falls back to stderr
                    drop(rx);
                    tracing::warn!(error = %e, ?lines, "lb: a spool write failed; this spool file is off");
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
    pub(crate) fn flush(&self, within: std::time::Duration) {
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

    /// Waits until every line queued before it is written (tests only).
    #[cfg(test)]
    pub(crate) fn sync(&self) {
        sync_via(&self.tx);
    }
}

impl Drop for LineWriter {
    /// A writer dropped with the process (its owner's teardown) writes what it holds first, bounded by [`EXIT_FLUSH`].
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
    reason = "a span loss marker's window is the producer's wall clock, informational like the span lines' start (bed_spans); SEAM-06 TrustedTime is not wired to the bed spool"
)]
fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// The writer thread: one blocking receive, then whatever else is queued (up to [`BATCH_BYTES`]) in one write.
fn drain<W: Write>(
    rx: &Receiver<Msg>,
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
                    svc: SpanService::Lb,
                    first_unix_ns: since,
                    last_unix_ns: now,
                    dropped: total.saturating_sub(reported),
                }
                .line()
                .into_bytes();
                m.push(b'\n');
                sink.write_all(&m)?;
            }
            lines.gap(total.saturating_sub(reported), total);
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

/// Where the process's `nvstx.log.v1` lines go (WP-D0-11 PR-3): stderr until [`LogSink::attach`] names the admitted
/// stage spool, then its rotated log file through its [`LineWriter`]. After a write error the lines go back to stderr.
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

    /// Sends the following lines to the log file in `dir` (the admitted stage spool).
    ///
    /// # Errors
    /// The spool cannot be opened or its writer thread cannot start; the lines stay on stderr.
    pub(crate) fn attach(&self, dir: &Path) -> io::Result<()> {
        let f = SpoolFile::open(dir, LOG_FILE, LOG_FILE_CAP)?;
        let w = LineWriter::start("nvstx-lb-log", f, QUEUE_LINES, Lines::Log)?;
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(w);
        Ok(())
    }

    /// Waits at most `within` until the queued lines are written: `main`'s last act, so the lines of the last linger
    /// (an exit's own reason among them) reach the file. The lock is not held while waiting, since the writer thread
    /// may log through this sink.
    pub(crate) fn flush(&self, within: std::time::Duration) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
        let sub = tracing_subscriber::registry().with(crate::log::LogLayer::new(sink));
        crate::log::hold_a_second_dispatcher();
        tracing::subscriber::with_default(sub, || {
            tracing::error!(
                err.code = "S3_INCOMPLETE_BODY",
                s3_secret_key = "wJalrSECRET",
                "a PUT body ended early"
            );
        });
        sink.sync();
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
        let w =
            LineWriter::start("nvstx-lb-test", calls.clone(), QUEUE_LINES, Lines::Spans).unwrap();
        for i in 0..40u8 {
            assert_eq!(w.send(vec![b'a' + i % 26, b'\n']), Sent::Queued);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        w.sync();
        let steady = calls.0.lock().unwrap().clone();
        assert_eq!(steady.iter().sum::<usize>(), 80, "every byte arrives");
        assert!(steady.len() <= 12, "{} writes for 40 lines", steady.len());
        // a burst of 3 batches' worth: written in full batches, within a few lingers
        let mut line = vec![b'x'; 1023];
        line.push(b'\n');
        let n = 3 * BATCH_BYTES / line.len();
        let t = Instant::now();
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
    /// dropped writer, and a sink's exit flush, wait for it (bounded) instead of letting it die with the process.
    #[test]
    fn an_exit_flush_writes_the_lines_of_the_last_linger() {
        let calls = Calls::default();
        let w = LineWriter::start("nvstx-lb-test", calls.clone(), QUEUE_LINES, Lines::Log).unwrap();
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
        // the process sink's flush (main's last act) does the same
        let dir = temp("flush");
        let sink: &'static LogSink = Box::leak(Box::new(LogSink::new()));
        sink.attach(&dir).unwrap();
        sink.write_line(b"one\n");
        sink.sync();
        sink.write_line(b"two\n");
        sink.flush(EXIT_FLUSH);
        let text = fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert_eq!(text, "one\ntwo\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
