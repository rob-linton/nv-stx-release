//! The bed lb's log (WP-D0-11 PR-3; bed-file-identity builds only): one `nvstx.log.v1` line per event (SEAM-18 §3.4;
//! the encoder and its sensitivity filter are `nv_stx_telemetry::log`), replacing the stderr fmt subscriber of the XO
//! ruling of 6 November 2026. Lines go to stderr until the admitted stage spool (`identity.files.stage_spool`, PR-2b)
//! is attached, then to its bounded `log.v1.jsonl` (rotated once at [`LOG_FILE_CAP`]). Also the spool's bounded file,
//! which `pipeline::stage` writes its stage lines through. Lb owner: nv-stx8 (WP-D0-16).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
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
/// later. The queue holds [`QUEUE_LINES`], far more than 10 ms of lines at 58,000 GETs a second.
const LINGER: std::time::Duration = std::time::Duration::from_millis(10);

/// What a spool writer carries, for its loss report (SEAM-18 §3.4 and §3.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lines {
    /// `nv-stx.span.v1` lines: a drop counts in `nvstx_tel_spans_dropped_total`, reported as a coverage gap.
    Spans,
    /// `nvstx.log.v1` lines: a drop counts in `nvstx_tel_log_dropped_total{reason}` and a `log.gap` record follows.
    Log,
}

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
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                if let Err(e) = drain(&rx, sink, &counter, lines) {
                    // the queue goes first, so a log writer's own warning falls back to stderr
                    drop(rx);
                    tracing::warn!(error = %e, ?lines, "lb: a spool write failed; this spool file is off");
                }
            })?;
        Ok(Self { tx, dropped })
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

#[cfg(test)]
fn sync_via(tx: &SyncSender<Msg>) {
    let (done, wait) = mpsc::sync_channel(1);
    if tx.send(Msg::Sync(done)).is_ok() {
        let _ = wait.recv();
    }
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
    while let Ok(first) = rx.recv() {
        #[cfg(test)]
        let mut synced = Vec::new();
        let mut next = Some(first);
        while let Some(m) = next {
            match m {
                Msg::Line(l) => buf.extend_from_slice(&l),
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
        #[cfg(test)]
        for s in synced {
            let _ = s.send(());
        }
        let total = dropped.load(Ordering::Relaxed);
        if total > reported {
            lines.gap(total.saturating_sub(reported), total);
            reported = total;
        }
        if !full {
            std::thread::sleep(LINGER);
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

    fn write_line(&self, line: &[u8]) {
        let mut writer = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(w) = writer.as_ref() {
            match w.send(line.to_vec()) {
                Sent::Queued | Sent::Dropped => return,
                Sent::Closed => *writer = None,
            }
        }
        drop(writer);
        let _ = io::stderr().write_all(line);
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
}
