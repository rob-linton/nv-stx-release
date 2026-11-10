//! The STATUS line's `time=` part (SEAM-06 §3.15.3): the reporting-mode evaluator's text at start, then whatever
//! the time sampler (`time_sampler`, bed-config-source builds) last reported. Display only (SEAM-19 L547).

use std::sync::{Mutex, PoisonError};

/// The `time=` text and whether it changed since the STATUS writer last sent it.
#[derive(Debug, Default)]
pub(crate) struct TimeStatus {
    text: Mutex<(String, bool)>,
}

impl TimeStatus {
    /// A cell holding `initial`.
    pub(crate) fn new(initial: String) -> Self {
        Self {
            text: Mutex::new((initial, false)),
        }
    }

    /// The current text.
    pub(crate) fn text(&self) -> String {
        self.text
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .clone()
    }

    /// Sets the text; `true` (and a log line) when it changed.
    #[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
    pub(crate) fn set(&self, text: String) -> bool {
        let mut g = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        if g.0 == text {
            return false;
        }
        tracing::info!(time = %text, "storage: trusted time");
        *g = (text, true);
        true
    }

    /// Whether the text changed since the last call (the STATUS writer re-sends the line then).
    pub(crate) fn take_changed(&self) -> bool {
        let mut g = self.text.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut g.1, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A change is reported once, and only when the text changes.
    #[test]
    fn the_status_cell_reports_each_change_once() {
        let c = TimeStatus::new("time=unqualified".into());
        assert!(!c.take_changed());
        assert!(c.set("time=qualifying".into()));
        assert!(!c.set("time=qualifying".into()));
        assert!(c.take_changed());
        assert!(!c.take_changed());
        assert_eq!(c.text(), "time=qualifying");
    }
}
