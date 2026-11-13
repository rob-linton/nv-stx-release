//! The request spans the S3 front end, the META client and the grant cache time their steps into (S1.23 lb ungating).
//!
//! In a `bed-file-identity` build these are the bed's spans (`crate::bed_spans`, written to the admitted stage spool).
//! A product build has no span sink until SEAM-18's `nv-stx-runtime` one exists, and links none of the bed's: here a
//! [`Timer`] reads no clock and records nothing, [`collect`] opens no collector, and [`SpanSink::record_answer`] writes
//! nothing. The root's trace flags are still SEAM-18 §3.14's head draw ([`SpanSink::root`]), decided once per request
//! and carried to storage in every envelope, never forced (no admitted spool).

#[cfg(feature = "bed-file-identity")]
pub(crate) use crate::bed_spans::Timer;
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
pub(crate) use crate::bed_spans::{SPANS, collect};
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) use product::Timer;
#[cfg(all(not(feature = "bed-file-identity"), feature = "provider-cp-021"))]
pub(crate) use product::{SPANS, collect};

#[cfg(not(feature = "bed-file-identity"))]
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "only the S3 front end (CP-021 builds) roots and collects requests"
    )
)]
mod product {
    use std::future::Future;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use nv_stx_telemetry::TraceFlags;
    use nv_stx_telemetry::sampling::Sampler;
    use nv_stx_types::id::RequestId;

    /// One step class of a request: none are recorded without a sink.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Child;

    /// Runs one request's answer `f`; no collector is opened, so nothing is recorded.
    pub(crate) async fn collect<T>(f: impl Future<Output = T>) -> (T, Vec<Child>) {
        (f.await, Vec::new())
    }

    /// Times nothing: no clock is read and [`Timer::end`] records nothing.
    #[derive(Debug)]
    #[must_use = "a step is recorded only by `end`"]
    pub(crate) struct Timer;

    impl Timer {
        pub(crate) fn start() -> Self {
            Self
        }

        /// Records nothing (no sink).
        pub(crate) fn end(self, _op: &'static str, _ok: bool) {}

        /// Records nothing (no sink).
        pub(crate) fn end_with(
            self,
            _op: &'static str,
            _ok: bool,
            _attr: Option<nv_stx_telemetry::explain::SpanAttr>,
        ) {
        }
    }

    /// Whole seconds since the first sampling decision (the sampler caps' clock), as the bed's.
    fn now_s() -> u64 {
        static T0: OnceLock<Instant> = OnceLock::new();
        T0.get_or_init(Instant::now).elapsed().as_secs()
    }

    /// The product's span sink: a sampler and no writer.
    #[derive(Debug)]
    pub(crate) struct SpanSink {
        sampler: Sampler,
    }

    impl SpanSink {
        const fn new() -> Self {
            Self {
                sampler: Sampler::new(),
            }
        }

        /// The root's trace flags (SEAM-18 §3.14): the head draw at 1,000 ppm within 50 sampled roots per second, never
        /// forced.
        pub(crate) fn root(&self, request: &RequestId) -> TraceFlags {
            self.sampler.root(request.as_bytes(), false, now_s())
        }

        /// Writes nothing: a product build has no span sink yet.
        #[allow(
            clippy::unused_self,
            reason = "the bed sink's signature, kept so one call site serves both"
        )]
        pub(crate) fn record_answer<R, O>(
            &self,
            _root: &R,
            _op: Option<O>,
            _took: Duration,
            _http_status: u16,
            _code: Option<&str>,
            _children: &[Child],
        ) {
        }
    }

    /// The process's span sink.
    pub(crate) static SPANS: SpanSink = SpanSink::new();
}
