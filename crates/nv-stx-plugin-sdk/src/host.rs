//! Host calls a handler makes through its context (SEAM-16 §3.12.4, §3.13; WP-D2-02 slice 3): `log` (0x000B).
//!
//! [DESIGN] interim: §3.13 sketches an `async` `Host` trait. The worker is single-threaded with one invocation in
//! flight, so the SDK's facade is a synchronous round trip on the same wire (the design note's gap G5).

use std::fmt;

use nv_stx_plugin_sdk_rt::host as rt;

/// A log record's level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Error.
    Error,
    /// Warning.
    Warn,
    /// Information.
    Info,
    /// Debugging detail.
    Debug,
}

impl Level {
    fn wire(self) -> u32 {
        match self {
            Level::Error => 1,
            Level::Warn => 2,
            Level::Info => 3,
            Level::Debug => 4,
        }
    }
}

/// Why a host call failed.
///
/// `code()` is the host's `EXT_*` answer (`EXT_CAPABILITY_DENIED` when the binding did not grant the call's capability,
/// `EXT_WORKER_RESOURCE_EXCEEDED` for a record over a bound or past the per-invocation rate) or a local code:
/// `no_invocation` (called outside a running handler, for example on a context built with `::new` in a unit test),
/// `session_ended` (the invocation was cancelled or the session ended), or `EXT_WORKER_RESOURCE_EXCEEDED` with a
/// detail naming the bound when the SDK refused the record before sending it. In every local case nothing was sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostError {
    code: String,
    detail: String,
}

impl HostError {
    /// The code: an `EXT_*` code name or a local code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// A short explanation.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    fn from_rt(e: rt::HostError) -> HostError {
        let (code, detail) = match e {
            rt::HostError::NoInvocation => (
                "no_invocation".to_owned(),
                "called outside a running handler; nothing was sent".to_owned(),
            ),
            rt::HostError::Status(s) => (s, "answered by the host".to_owned()),
            rt::HostError::SessionEnded => (
                "session_ended".to_owned(),
                "the invocation was cancelled or the session ended".to_owned(),
            ),
            rt::HostError::Refused(why) => (
                "EXT_WORKER_RESOURCE_EXCEEDED".to_owned(),
                format!("{why}; refused by the SDK, nothing was sent"),
            ),
        };
        HostError { code, detail }
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for HostError {}

/// Sends one log record (the contexts' `log` and `log_fields`). The message and fields are data, never a format
/// string; bounds: message ≤ 1024 bytes, ≤ 16 fields, key `[a-z][a-z0-9_]{0,31}`, value ≤ 256 bytes, no control
/// characters, record ≤ 4 KiB, ≤ 32 calls per invocation.
pub(crate) fn log(level: Level, message: &str, fields: &[(&str, &str)]) -> Result<(), HostError> {
    rt::log(level.wire(), message, fields).map_err(HostError::from_rt)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::{CandidateContext, CommittedEvent, MetadataContext};

    /// A context a unit test builds has no link: `log` is `Err(no_invocation)` and sends nothing; a record the SDK
    /// refuses is `Err` with the bound before any link is needed.
    #[test]
    fn fixture_contexts_have_no_host_link() {
        let m = MetadataContext::new("put.admit", BTreeMap::new(), "text/csv");
        let c = CandidateContext::new("b", "k", 1, BTreeMap::new(), "text/csv");
        let e = CommittedEvent::new("b", "k", 1, BTreeMap::new(), "text/csv");
        for r in [
            m.log(Level::Info, "x"),
            c.log_fields(Level::Warn, "x", &[("rows", "7")]),
            e.log(Level::Debug, "x"),
        ] {
            assert_eq!(r.as_ref().map_err(HostError::code), Err("no_invocation"));
        }
        let refused = m.log(Level::Error, "a\u{1b}[31m");
        assert_eq!(
            refused.as_ref().map_err(HostError::code),
            Err("EXT_WORKER_RESOURCE_EXCEEDED")
        );
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.detail().contains("control character"))
        );
    }
}
