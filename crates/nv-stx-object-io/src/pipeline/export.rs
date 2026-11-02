//! The stage-line exporter (SEAM-18 §3.12.1 `nv-stx.stage-meter.v1`; D36 per-stage bottleneck budget): the source the
//! D36 beds and the T1 profiling kit read the engine's stage meters from.
//!
//! A [`StageLineExporter`] owns one OS thread. It writes a tick at start, one every `interval`, and a final one when
//! stopped, so even a short run yields at least two lines per stage for `nv_stx_telemetry::stage::delta`. A tick
//! snapshots every source's meter and writes one canonical line per source, newline-terminated, then flushes the sink.
//! - `seq` increases by one per line over the run, and `t_ns` strictly increases per tick: nanoseconds since the
//!   exporter started, monotonic, which is all `delta` needs. A tick whose time does not exceed the last one's is
//!   refused and counted ([`ExportReport::refused`]), never clamped: a clamped time would invent an interval.
//! - `concurrency` is the source's configured worker count, fixed for the run.
//! - The sink is blocking I/O (a file the bed appends to, or stdout), so the exporter is a thread, never a Tokio task.
//! - A write error ends the exporter, and [`StageLineExporter::stop`] returns it; it is never dropped silently.
//!
//! The lines carry stage names and counters only, at system scope (SEAM-18 INV-TEL-09: a meter aggregates every
//! namespace). No namespace, key or principal reaches the sink. A tick allocates nothing: [`StageLineTicker`] builds
//! its lines and its buffer once and reuses them.

use std::io::{self, Write};
use std::num::NonZeroU32;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_telemetry::stage::{RunLabel, Stage, StageLine, StageMeter};

/// One meter to export: its stage in the closed SEAM-18 set, its configured worker count, and the meter.
#[derive(Clone, Debug)]
pub struct StageSource {
    pub stage: Stage,
    pub concurrency: NonZeroU32,
    pub meter: Arc<StageMeter>,
}

/// Writes one tick of lines for a fixed set of sources. Building it allocates; a tick does not.
#[derive(Debug)]
pub struct StageLineTicker {
    sources: Vec<StageSource>,
    lines: Vec<StageLine>,
    buf: String,
    seq: u64,
    last_t_ns: Option<u64>,
}

impl StageLineTicker {
    /// A ticker for `sources` under the run label `run`.
    pub fn new(run: &RunLabel, sources: Vec<StageSource>) -> Self {
        let lines = sources
            .iter()
            .map(|s| StageLine {
                run: run.clone(),
                seq: 0,
                t_ns: 0,
                stage: s.stage,
                concurrency: s.concurrency,
                counters: s.meter.snapshot(),
            })
            .collect();
        // a canonical line is under 400 bytes; reserve enough that a tick never grows the buffer
        let buf = String::with_capacity(sources.len().saturating_mul(512).max(512));
        Self {
            sources,
            lines,
            buf,
            seq: 0,
            last_t_ns: None,
        }
    }

    /// Writes one line per source at `t_ns`, then flushes `sink`.
    ///
    /// A `t_ns` that does not exceed the previous tick's is refused: nothing is written and `seq` does not move. A
    /// clamped time would invent an interval (Δt of 1 ns over real Δbytes, a fabricated rate spike), and an equal time
    /// carries no measurable information, since a reader treats Δt = 0 as NO DATA (SEAM-18 §3.12.1).
    ///
    /// # Errors
    /// [`TickError::TimeNotIncreasing`] for a refused time; [`TickError::Io`] for the sink's write or flush error.
    pub fn tick(&mut self, t_ns: u64, sink: &mut dyn Write) -> Result<(), TickError> {
        if let Some(last) = self.last_t_ns
            && t_ns <= last
        {
            return Err(TickError::TimeNotIncreasing {
                last_t_ns: last,
                given_t_ns: t_ns,
            });
        }
        self.last_t_ns = Some(t_ns);
        self.buf.clear();
        for (line, source) in self.lines.iter_mut().zip(&self.sources) {
            self.seq = self.seq.saturating_add(1);
            line.seq = self.seq;
            line.t_ns = t_ns;
            line.counters = source.meter.snapshot();
            line.write(&mut self.buf);
            self.buf.push('\n');
        }
        sink.write_all(self.buf.as_bytes()).map_err(TickError::Io)?;
        sink.flush().map_err(TickError::Io)
    }
}

/// Why a tick wrote nothing.
#[derive(Debug)]
pub enum TickError {
    /// `t_ns` did not exceed the previous tick's; the tick was refused, never clamped.
    TimeNotIncreasing { last_t_ns: u64, given_t_ns: u64 },
    /// The sink failed.
    Io(io::Error),
}

impl std::fmt::Display for TickError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimeNotIncreasing {
                last_t_ns,
                given_t_ns,
            } => write!(
                f,
                "stage-line tick refused: t_ns {given_t_ns} does not exceed {last_t_ns}"
            ),
            Self::Io(e) => write!(f, "stage-line sink: {e}"),
        }
    }
}

impl std::error::Error for TickError {}

/// What an exporter did: ticks written and ticks refused for a non-increasing time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub ticks: u64,
    pub refused: u64,
}

/// The stop signal: `true` once a stop is requested.
type Stop = Arc<(Mutex<bool>, Condvar)>;

/// A running exporter. Stop it with [`stop`](Self::stop) to see its outcome; dropping it stops it too.
#[derive(Debug)]
pub struct StageLineExporter {
    stop: Stop,
    handle: Option<JoinHandle<io::Result<ExportReport>>>,
}

impl StageLineExporter {
    /// Starts the exporter thread: a tick now, one every `interval`, and a final one on stop.
    ///
    /// # Errors
    /// The OS error if the thread cannot be spawned.
    pub fn start<W: Write + Send + 'static>(
        run: &RunLabel,
        sources: Vec<StageSource>,
        interval: Duration,
        mut sink: W,
    ) -> io::Result<Self> {
        let mut ticker = StageLineTicker::new(run, sources);
        let stop: Stop = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("nvstx-stage-lines".into())
            .spawn(move || {
                let start = Instant::now();
                let now =
                    |start: Instant| u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                let mut report = ExportReport::default();
                // a tick: written, or refused and counted (never clamped); a sink error ends the exporter
                let mut tick = |report: &mut ExportReport, t_ns: u64| -> io::Result<()> {
                    match ticker.tick(t_ns, &mut sink) {
                        Ok(()) => report.ticks = report.ticks.saturating_add(1),
                        Err(TickError::TimeNotIncreasing { .. }) => {
                            report.refused = report.refused.saturating_add(1);
                        }
                        Err(TickError::Io(e)) => return Err(e),
                    }
                    Ok(())
                };
                tick(&mut report, now(start))?;
                let (lock, cvar) = &*signal;
                loop {
                    let stopping = {
                        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        let (guard, _) = cvar
                            .wait_timeout_while(guard, interval, |stop| !*stop)
                            .unwrap_or_else(PoisonError::into_inner);
                        *guard
                    };
                    // the final tick on stop takes a fresh time; if it equals the last, it is refused, never invented
                    tick(&mut report, now(start))?;
                    if stopping {
                        return Ok(report);
                    }
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    /// Writes the final tick, stops the thread and returns what it did: ticks written and ticks refused.
    ///
    /// # Errors
    /// The sink's error that ended the exporter.
    pub fn stop(mut self) -> io::Result<ExportReport> {
        self.finish()
    }

    fn finish(&mut self) -> io::Result<ExportReport> {
        let (lock, cvar) = &*self.stop;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cvar.notify_all();
        match self.handle.take() {
            Some(h) => match h.join() {
                Ok(outcome) => outcome,
                // the exporter thread panicked: re-raise rather than report a clean stop
                Err(panic) => std::panic::resume_unwind(panic),
            },
            None => Ok(ExportReport::default()),
        }
    }
}

impl Drop for StageLineExporter {
    fn drop(&mut self) {
        if self.handle.is_some() && !std::thread::panicking() {
            // a dropped exporter has nobody to report a sink error to; `stop` is the way to observe it
            let _ = self.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nv_stx_telemetry::stage::{delta, parse_line};

    /// A sink the test can read after the exporter has written to it.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn sources() -> Vec<StageSource> {
        [Stage::Stage, Stage::Durability, Stage::Publish]
            .into_iter()
            .map(|stage| StageSource {
                stage,
                concurrency: NonZeroU32::new(2).unwrap(),
                meter: Arc::new(StageMeter::new()),
            })
            .collect()
    }

    fn lines(s: &Shared) -> Vec<StageLine> {
        let text = String::from_utf8(s.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|l| parse_line(l).expect("a canonical line"))
            .collect()
    }

    /// Every line parses with SEAM-18's own parser, `seq` increases by one per line, each tick has one line per
    /// source, consecutive lines of a stage are a valid `delta`, and the last line carries the meter's final counters.
    #[test]
    fn exports_canonical_lines_that_delta_accepts() {
        let src = sources();
        let run = RunLabel::new("t1-s2b1").unwrap();
        let sink = Shared::default();
        let exporter =
            StageLineExporter::start(&run, src.clone(), Duration::from_millis(5), sink.clone())
                .unwrap();
        for i in 1..=20u64 {
            src[1]
                .meter
                .record_batch(1 << 20, 1, Duration::from_micros(i));
            std::thread::sleep(Duration::from_millis(1));
        }
        let report = exporter.stop().unwrap();
        let out = lines(&sink);
        assert!(
            out.len() >= 6 && out.len().is_multiple_of(3),
            "{} lines",
            out.len()
        );
        assert_eq!(report.ticks * 3, u64::try_from(out.len()).unwrap());
        for (i, l) in out.iter().enumerate() {
            assert_eq!(l.seq, u64::try_from(i).unwrap() + 1, "seq per line");
            assert_eq!(l.run.as_str(), "t1-s2b1");
            assert_eq!(
                l.stage,
                src[i % 3].stage,
                "one line per source per tick, in order"
            );
        }
        for stage in [Stage::Stage, Stage::Durability, Stage::Publish] {
            let per: Vec<_> = out.iter().filter(|l| l.stage == stage).collect();
            for w in per.windows(2) {
                delta(w[0], w[1]).expect("consecutive lines are a valid delta");
            }
        }
        let last_durability = out
            .iter()
            .rev()
            .find(|l| l.stage == Stage::Durability)
            .unwrap();
        assert_eq!(last_durability.counters, src[1].meter.snapshot());
        assert_eq!(last_durability.counters.bytes, 20 << 20);
    }

    /// Stopping writes a final tick, so a run shorter than one interval still has a start and an end line per stage,
    /// and the end line sees what was recorded in between.
    #[test]
    fn stop_writes_a_final_tick() {
        let src = sources();
        let run = RunLabel::new("short").unwrap();
        let sink = Shared::default();
        let exporter =
            StageLineExporter::start(&run, src.clone(), Duration::from_secs(3600), sink.clone())
                .unwrap();
        // wait until the start tick is out, so the record below lands between the two ticks
        while lines(&sink).len() < 3 {
            std::thread::sleep(Duration::from_millis(1));
        }
        src[2].meter.record(4096, Duration::from_micros(3));
        let report = exporter.stop().unwrap();
        let out = lines(&sink);
        assert_eq!(out.len(), 6, "a start tick and a final tick");
        assert_eq!(
            report,
            ExportReport {
                ticks: 2,
                refused: 0
            }
        );
        assert_eq!(out[2].counters.ops, 0);
        assert_eq!((out[5].counters.ops, out[5].counters.bytes), (1, 4096));
        assert!(out[5].t_ns > out[2].t_ns);
    }

    /// A sink that refuses: the exporter ends and `stop` returns the error.
    #[test]
    fn a_failing_sink_ends_the_exporter_with_its_error() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disk full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let run = RunLabel::new("broken").unwrap();
        let exporter =
            StageLineExporter::start(&run, sources(), Duration::from_millis(1), Broken).unwrap();
        let err = exporter.stop().unwrap_err();
        assert_eq!(err.to_string(), "disk full");
    }

    /// DENY: a `t_ns` that does not exceed the last tick's is refused with a typed error, writes nothing and does not
    /// move `seq`; it is never clamped into an invented interval. PRESERVE: the next increasing time is written, with
    /// `seq` continuing where it stopped.
    #[test]
    fn a_non_increasing_time_is_refused_never_clamped() {
        let run = RunLabel::new("clock").unwrap();
        let src = sources();
        let mut ticker = StageLineTicker::new(&run, src.clone());
        let mut out = Vec::new();
        ticker.tick(100, &mut out).unwrap();
        src[1].meter.record(1 << 20, Duration::from_micros(5));
        for given in [100, 50] {
            match ticker.tick(given, &mut out) {
                Err(TickError::TimeNotIncreasing {
                    last_t_ns,
                    given_t_ns,
                }) => assert_eq!((last_t_ns, given_t_ns), (100, given)),
                other => panic!("expected a refusal for t_ns {given}, got {other:?}"),
            }
        }
        ticker.tick(200, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let all: Vec<StageLine> = text.lines().map(|l| parse_line(l).unwrap()).collect();
        assert_eq!(all.len(), 6, "two ticks written, two refused");
        assert_eq!(
            all.iter().map(|l| l.seq).collect::<Vec<_>>(),
            (1..=6).collect::<Vec<u64>>()
        );
        assert_eq!(
            all.iter().map(|l| l.t_ns).collect::<Vec<_>>(),
            vec![100, 100, 100, 200, 200, 200]
        );
        // the bytes recorded across the refused ticks land in the next real interval: 1 MiB over 100 ns
        let d = delta(&all[1], &all[4]).unwrap();
        assert_eq!((d.counters.bytes, d.t_ns), (1 << 20, 100));
    }
}
