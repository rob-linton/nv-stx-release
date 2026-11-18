//! The provider process's `nvstx.log.v1` log (SEAM-18 §3.4; S4.22): one line per `tracing` event at INFO or above,
//! encoded by `nv_stx_telemetry::log` (its deny-by-default sensitivity filter included), written to stderr, which the
//! unit's journal captures. Without it the accept loop's and the exporter's `tracing::` warnings go nowhere.
//!
//! The pattern is nv-stx-console's (`services/nv-stx-console/src/log_sink.rs`): a subscriber written against
//! `tracing`'s own `Subscriber` trait, because `tracing-subscriber` is confined to nv-stx-lb and nv-stx-storage
//! (dependency-policy.toml, INV-WS-57). The level is INFO and fixed: the provider reads no logging environment
//! variable. `svc` is `cp-006`, the SEAM-18 §3.4 `svc` form `cp-NNN` of this provider.

use std::io::{self, Write as _};
use std::time::{Instant, SystemTime};

use nv_stx_telemetry::log::{Producer, encode_event};

/// The provider's `svc` value (SEAM-18 §3.4 field table).
pub(crate) const SVC: &str = "cp-006";

/// The provider's `tracing` subscriber: each event at INFO or above becomes one `nvstx.log.v1` line on stderr. Spans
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
        reason = "SEAM-18 §3.4 `ts` is the producer's wall clock, informational (the record's `clk` says so); SEAM-06 TrustedTime is not wired to the log, as in the agent and the console"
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
        // failed write never fails the provider (SEAM-18 INV-TEL-36)
        let _ = io::stderr().lock().write_all(line.as_bytes());
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Installs the provider's subscriber (INFO and above, to stderr), first in `main`. A second install is a no-op.
pub(crate) fn install() {
    let _ = tracing::subscriber::set_global_default(LogSubscriber {
        start: Instant::now(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ALLOW: under the subscriber, a warning (the accept loop's refusals, the exporter's failures) and an INFO event
    /// are enabled; DENY: a DEBUG or TRACE event is not.
    #[test]
    fn warnings_pass_and_debug_does_not() {
        let s = LogSubscriber {
            start: Instant::now(),
        };
        let got = tracing::subscriber::with_default(s, || {
            // harness: these callsites are this test's own; recompute their interest under this subscriber
            tracing::callsite::rebuild_interest_cache();
            [
                tracing::enabled!(tracing::Level::ERROR),
                tracing::enabled!(tracing::Level::WARN),
                tracing::enabled!(tracing::Level::INFO),
                tracing::enabled!(tracing::Level::DEBUG),
                tracing::enabled!(tracing::Level::TRACE),
            ]
        });
        assert_eq!(got, [true, true, true, false, false]);
    }
}
