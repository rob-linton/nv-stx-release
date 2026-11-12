//! Storage's process log, every build (the XO's S1.23 e2e finding of 11 November 2026, the lb's ruling of 10 November
//! 2026 applied to storage: a product storage that logs its failures nowhere is a defect). `main` installs one
//! subscriber first ([`install`]): the env filter `RUST_LOG`, else [`DEFAULT_FILTER`], over a [`LogLayer`] that writes
//! each event as one `nvstx.log.v1` line (SEAM-18 §3.4; the encoder and its sensitivity filter are
//! `nv_stx_telemetry::log`). A product build writes the lines to stderr ([`Stderr`]), which journald captures; a bed
//! build writes them through `pools::spool::LOG`, stderr until the pool opens, then the spool's bounded file
//! (WP-D0-11 PR-3). Then `main` writes the one startup line ([`startup`]). A plain stderr subscriber until SEAM-18's
//! `nv-stx-runtime` sink replaces it.

use std::io::Write as _;
use std::time::{Instant, SystemTime};

use nv_stx_telemetry::log::{Producer, encode_event};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt as _;

/// The filter when `RUST_LOG` is unset or unparsable: every refusal (ERROR) and warning, and the start's INFO lines.
pub(crate) const DEFAULT_FILTER: &str = "info";

/// The startup line's message (tests/bed_log.rs finds the line by it).
pub(crate) const STARTUP_MSG: &str = "nv-stx-storage starting";

/// The startup line's `build` field: which configuration surface this binary accepts, `bed` (`bed-config-source`) or
/// `product`.
const BUILD: &str = if cfg!(feature = "bed-config-source") {
    "bed"
} else {
    "product"
};

/// The startup line's `profile` field: the SEAM-19 deployment profile the build serves, `bluefield` when the NVIDIA
/// transport (CP-015, `default`) is linked, else `generic-host` (`generic`, D35).
const PROFILE: &str = if cfg!(feature = "provider-cp-015") {
    "bluefield"
} else {
    "generic-host"
};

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

/// `RUST_LOG`, else [`DEFAULT_FILTER`].
fn env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER))
}

/// Storage's subscriber: `filter` over a [`LogLayer`] into `sink`. `main` installs it over its process sink.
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

/// The one INFO startup line, written right after [`install`]: the service (`svc`, the record's own field), the package
/// version, the build (`bed` or `product`) and the deployment profile. Constants of the build only: no path, address,
/// identity, key or credential, so the line is the same on every card running the same binary (tests/bed_log.rs checks
/// the exact field set).
pub(crate) fn startup() {
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        build = BUILD,
        profile = PROFILE,
        "{STARTUP_MSG}"
    );
}

#[cfg(test)]
mod tests {
    /// No startup field's name is one the encoder treats as secret-bearing, so none is written `[redacted]` (and none
    /// could carry secret material by its name).
    #[test]
    fn the_startup_fields_are_not_secret_bearing_names() {
        for name in ["version", "build", "profile"] {
            assert!(!nv_stx_telemetry::log::is_sensitive(name), "{name}");
        }
    }
}
