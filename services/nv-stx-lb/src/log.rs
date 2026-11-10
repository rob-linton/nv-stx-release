//! The lb's process log, every build (S1.23, the XO ruling of 10 November 2026: a product lb that logs its refusals
//! nowhere is a defect). `main` installs one subscriber first ([`install`]): the env filter `RUST_LOG`, else
//! [`DEFAULT_FILTER`], over a [`LogLayer`] that writes each event as one `nvstx.log.v1` line (SEAM-18 §3.4; the encoder
//! and its sensitivity filter are `nv_stx_telemetry::log`). A product build writes the lines to stderr ([`Stderr`]),
//! which journald captures; a bed build writes them through `bed_log::LOG`, stderr until the admitted stage spool is
//! attached (WP-D0-11 PR-3). A plain stderr subscriber until SEAM-18's `nv-stx-runtime` sink replaces it.

use std::io::Write as _;
use std::time::{Instant, SystemTime};

use nv_stx_telemetry::log::{Producer, encode_event};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt as _;

/// The filter when `RUST_LOG` is unset or unparsable: every refusal (ERROR) and warning, and the start's INFO lines.
pub(crate) const DEFAULT_FILTER: &str = "info";

/// Where the layer's whole lines (each with its newline) go.
pub(crate) trait LineSink: Send + Sync + 'static {
    /// Writes one whole line; never fails the event (a lost line is not a refusal of the work that logged it).
    fn write_line(&self, line: &[u8]);
}

/// The process's stderr: a product build's sink, and the bed's until its spool is attached.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stderr;

impl LineSink for Stderr {
    fn write_line(&self, line: &[u8]) {
        let _ = std::io::stderr().write_all(line);
    }
}

impl<K: LineSink> LineSink for &'static K {
    fn write_line(&self, line: &[u8]) {
        (**self).write_line(line);
    }
}

/// The subscriber layer: each event as one `nvstx.log.v1` line into a [`LineSink`].
#[derive(Debug)]
pub(crate) struct LogLayer<K> {
    sink: K,
    start: Instant,
}

impl<K> LogLayer<K> {
    pub(crate) fn new(sink: K) -> Self {
        Self {
            sink,
            start: Instant::now(),
        }
    }
}

impl<S: tracing::Subscriber, K: LineSink> tracing_subscriber::Layer<S> for LogLayer<K> {
    #[allow(
        clippy::disallowed_methods,
        reason = "SEAM-18 §3.4 `ts` is the producer's wall clock, informational: the record says `clk` unqualified; SEAM-06 TrustedTime is not wired to the log"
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

/// `RUST_LOG`, else [`DEFAULT_FILTER`].
fn env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER))
}

/// The lb's subscriber: `filter` over a [`LogLayer`] into `sink`. `main` installs it over its process sink; the tests
/// run the same one over a buffer.
pub(crate) fn subscriber<K: LineSink>(
    sink: K,
    filter: EnvFilter,
) -> impl tracing::Subscriber + Send + Sync {
    tracing_subscriber::registry()
        .with(filter)
        .with(LogLayer::new(sink))
}

/// Installs [`subscriber`] over `sink` under `RUST_LOG` (else [`DEFAULT_FILTER`]) as the process's subscriber: the first
/// thing `main` does, once. A failed install leaves the events unwritten; the exit status still carries every outcome.
pub(crate) fn install<K: LineSink>(sink: K) {
    let _ = tracing::subscriber::set_global_default(subscriber(sink, env_filter()));
}

/// Test harness (R-FLAKE-1): keeps one process-wide no-op dispatcher registered beside a test's scoped subscriber, so
/// tracing-core never takes its "just one dispatcher" shortcut while a capture runs. With exactly one dispatcher
/// registered, tracing-core 0.1.36 computes a callsite's first interest from the *registering thread's* default only
/// (`Rebuilder::JustOne` → `dispatcher::get_default`): a neighbour test thread, with no subscriber, that hits a
/// callsite first while a capture's dispatcher is the only one registered caches "never" for it, without asking that
/// dispatcher, after the capture's `rebuild_interest_cache` has run, and the capture's own event is then skipped
/// (instrumented: 3 misses in 14 runs, each with the scoped dispatcher current and the level at `info` but never
/// asked about the door's callsite). With two dispatchers registered, every first registration asks each live one.
/// Call it before building the scoped subscriber.
#[cfg(test)]
pub(crate) fn hold_a_second_dispatcher() {
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
}

/// The in-process half of the S1.23 oracle: a refusal path run under the subscriber `main` installs ([`subscriber`],
/// [`DEFAULT_FILTER`]) into a buffer, and the same path with no subscriber. tests/bed_log.rs is the binary half: it
/// proves `main` installs this subscriber. Product builds: the refusals it captures are a product start's.
#[cfg(all(test, not(feature = "bed-file-identity")))]
pub(crate) mod capture {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{DEFAULT_FILTER, LineSink, subscriber};

    /// The lines one capture took.
    #[derive(Clone, Debug, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl LineSink for Buffer {
        fn write_line(&self, line: &[u8]) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(line);
        }
    }

    impl Buffer {
        fn lines(&self) -> Vec<String> {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    /// `f` run on this thread under the lb's subscriber writing into a buffer, at the default filter: its result and
    /// the `nvstx.log.v1` lines it wrote.
    pub(crate) fn logged<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
        super::hold_a_second_dispatcher();
        let buf = Buffer::default();
        let sub = subscriber(
            buf.clone(),
            tracing_subscriber::EnvFilter::new(DEFAULT_FILTER),
        );
        let r = tracing::subscriber::with_default(sub, || {
            // harness: a callsite another test thread hit first, with no subscriber in place, keeps a cached "never"
            // interest; recompute every callsite's interest with this scoped subscriber in place
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        (r, buf.lines())
    }

    /// NEGATIVE: `f` run on this thread with no subscriber (a product lb before S1.23): its result and what the same
    /// buffer took, which must be nothing.
    pub(crate) fn unlogged<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
        let buf = Buffer::default();
        let r = tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), f);
        (r, buf.lines())
    }

    /// The one `nvstx.log.v1` record of `lines` whose message holds `msg`, decoded by the harness's own JSON parser
    /// (not the encoder); a line that is not JSON fails the test.
    #[allow(clippy::panic, clippy::indexing_slicing, reason = "test harness")]
    pub(crate) fn one_record(lines: &[String], msg: &str) -> serde_json::Value {
        let records: Vec<serde_json::Value> = lines
            .iter()
            .map(|l| {
                serde_json::from_str(l).unwrap_or_else(|e| panic!("not a JSON record ({e}): {l}"))
            })
            .collect();
        let hits: Vec<&serde_json::Value> = records
            .iter()
            .filter(|r| r["msg"].as_str().is_some_and(|m| m.contains(msg)))
            .collect();
        assert_eq!(hits.len(), 1, "one line naming `{msg}`; {lines:#?}");
        assert_eq!(hits[0]["schema"], "nvstx.log.v1", "{lines:#?}");
        assert_eq!(hits[0]["svc"], "lb", "{lines:#?}");
        hits[0].clone()
    }
}
