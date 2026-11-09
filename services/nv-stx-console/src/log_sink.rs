//! The console's `nvstx.log.v1` log (SEAM-18 §3.4; the operator runbook's WP-D1-01 T2/T8 lines): one line per
//! `tracing` event, encoded by `nv_stx_telemetry::log` (its deny-by-default sensitivity filter included), written to
//! stderr. The console is a user-level program its operator runs in the foreground, in tmux or under
//! `systemd-run --user`, so stderr is where its log goes; there is no log file.
//!
//! The pattern is the agent's (`services/nv-stx-agent/src/log_sink.rs`): a subscriber written against `tracing`'s own
//! `Subscriber` trait, because `tracing-subscriber` is confined to the bed builds of nv-stx-lb and nv-stx-storage
//! (dependency-policy.toml, INV-WS-57). The level is INFO and fixed: the console reads no logging environment
//! variable. `svc` is `console`, the SEAM-18 §3.4 `svc` value for nv-stx-console.

use std::io::{self, Write as _};
use std::time::{Instant, SystemTime};

use nv_stx_telemetry::log::{Producer, encode_event};

/// The console's `svc` value (SEAM-18 §3.4 field table).
pub(crate) const SVC: &str = "console";

/// The console's `tracing` subscriber: each event at INFO or above becomes one `nvstx.log.v1` line on stderr. Spans
/// are not recorded (the line carries the event only).
pub(crate) struct LogSubscriber {
    /// The process start, for `mono_ns`.
    start: Instant,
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
        reason = "SEAM-18 §3.4 `ts` is the producer's wall clock, informational (the record's `clk` says so); SEAM-06 TrustedTime is not wired to the log, as in the agent"
    )]
    fn event(&self, event: &tracing::Event<'_>) {
        let mono = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut line = String::with_capacity(512);
        encode_event(
            &mut line,
            event,
            Producer { svc: SVC, boot: 0 },
            SystemTime::now(),
            mono,
        );
        line.push('\n');
        // one write of the whole line under the stderr lock, so lines of different threads never interleave; a
        // failed write never fails the console (SEAM-18 INV-TEL-36)
        let _ = io::stderr().lock().write_all(line.as_bytes());
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Installs the console's subscriber (INFO and above, to stderr). A second install is a no-op. Called by `main` for
/// `init` and `serve` only, never by a test.
pub(crate) fn install() {
    let _ = tracing::subscriber::set_global_default(LogSubscriber {
        start: Instant::now(),
    });
}
