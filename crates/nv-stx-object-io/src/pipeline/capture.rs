//! Test-only: captures the `tracing` events of one test, so the test can prove that a contained panic is logged (with
//! its stage and its object), not only counted.
//!
//! One process-wide subscriber is installed once, and [`Capture::install`] points the calling thread's events at the
//! test's own sink until its guard drops. A `current_thread` runtime runs the test's tasks, and the drops that run
//! while one of them unwinds, on that thread. (A per-thread `set_default` subscriber is not enough under parallel
//! tests: a callsite first reached on another thread while no such subscriber is alive caches "never", and the test
//! then misses that event.)

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, Once, PoisonError};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// One event: each field's name and its value as text (`?x` fields in their `Debug` form), plus `level`.
pub(crate) type Fields = BTreeMap<String, String>;

type Sink = Arc<Mutex<Vec<Fields>>>;

thread_local! {
    static SINK: RefCell<Option<Sink>> = const { RefCell::new(None) };
}

static GLOBAL: Once = Once::new();

#[derive(Clone, Default)]
pub(crate) struct Capture(Sink);

/// Stops the capture of its thread's events (restoring the one before) when dropped.
pub(crate) struct CaptureGuard(Option<Sink>);

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        let previous = self.0.take();
        let _ = SINK.try_with(|s| {
            if let Ok(mut s) = s.try_borrow_mut() {
                *s = previous;
            }
        });
    }
}

impl Capture {
    /// Captures this thread's events until the guard is dropped.
    pub(crate) fn install() -> (Self, CaptureGuard) {
        GLOBAL.call_once(|| {
            // another global subscriber (none in this crate's tests) would only mean nothing is captured, which every
            // capturing test then reports as a failure
            let _ = tracing::subscriber::set_global_default(Global);
        });
        let capture = Self::default();
        let previous = SINK.with(|s| s.borrow_mut().replace(Arc::clone(&capture.0)));
        (capture, CaptureGuard(previous))
    }

    /// The events captured so far that carry every `(field, value)` of `want`.
    pub(crate) fn matching(&self, want: &[(&str, &str)]) -> Vec<Fields> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|e| {
                want.iter()
                    .all(|(k, v)| e.get(*k).is_some_and(|got| got == v))
            })
            .cloned()
            .collect()
    }
}

struct Visitor<'a>(&'a mut Fields);

impl Visit for Visitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

/// The process-wide subscriber: every event goes to its thread's sink, if a test installed one.
struct Global;

impl Subscriber for Global {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        // runs in drops during an unwind too: never panic (no `with`, no `borrow`)
        let sink = SINK
            .try_with(|s| s.try_borrow().ok().and_then(|s| s.clone()))
            .ok()
            .flatten();
        let Some(sink) = sink else { return };
        let mut fields = Fields::new();
        event.record(&mut Visitor(&mut fields));
        fields.insert("level".to_owned(), event.metadata().level().to_string());
        sink.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(fields);
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}
