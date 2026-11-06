//! The bed lb's request spans (WP-D0-11 (S1.11) task 4, PR-4b; bed-file-identity builds only): one `nv-stx.span.v1`
//! line per S3 request the lb answers, beside storage's per-Dispatch spans (PR-4a), so the lb and storage halves of
//! one request are read together by the `x-amz-request-id` its client saw: `tools/bed/bed-remote.py bed-spans`.
//!
//! - Fields: the request ID (the canonical `rq_` text, SEAM-07 INV-S3-40), the trace ID (the lb roots every request's
//!   trace at its `RequestId`, SEAM-18 INV-TEL-45, so it is the same 16 bytes in hex), `span_id` (the lb's root span,
//!   `pipeline::root_span_id`, which every envelope to storage carries as its `parent_span_id`, so storage's span
//!   names this one as its parent), `parent_span_id` zero (the root), the S3 operation, the start (unix ns), the duration from the head's first byte to the answer (ns), the
//!   HTTP status and, on an error, the registered code name. No header, path, key, bucket, principal, credential or
//!   body byte is read (SEAM-18 INV-TEL-07, INV-TEL-09).
//! - Bounded: rotated once at [`SPAN_FILE_CAP`], so spans hold at most 4 MiB; with the stage file's 8 MiB and the log
//!   file's 4 MiB the lb's spool stays within the 16 MiB state budget's split (OD-TEL-17).
//! - Nothing is written until the admitted stage spool (`identity.files.stage_spool`, dev trust domain only) is
//!   attached; a write error turns spans off. The answer and its write are never changed. Lb owner: nv-stx8.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nv_stx_types::id::RequestId;

use crate::bed_log::SpoolFile;

/// The span file in the lb's spool directory.
pub(crate) const SPAN_FILE: &str = "span.v1.jsonl";
/// The size at which the span file is rotated.
pub(crate) const SPAN_FILE_CAP: u64 = 2 << 20;

/// One lb span line (no newline). `op` is the S3 operation's variant name; `code` the error's registered name, `None`
/// or `OK` for a success.
pub(crate) fn line(
    request: &RequestId,
    op: &str,
    start_unix_ns: u64,
    duration_ns: u64,
    http_status: u16,
    code: Option<&str>,
) -> String {
    let hex = |b: &[u8]| -> String { b.iter().map(|b| format!("{b:02x}")).collect() };
    let trace = hex(request.as_bytes());
    let span = hex(&crate::pipeline::root_span_id(request));
    let mut s = format!(
        "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"lb\",\"request_id\":\"{}\",\"trace_id\":\"{trace}\",\
         \"span_id\":\"{span}\",\"parent_span_id\":\"0000000000000000\",\"op\":\"{op}\",\"start_unix_ns\":{start_unix_ns},\
         \"duration_ns\":{duration_ns},\"status\":\"{http_status}\"",
        request.to_text()
    );
    if let Some(c) = code.filter(|c| *c != "OK") {
        s.push_str(&format!(",\"code\":\"{c}\""));
    }
    s.push('}');
    s
}

/// The operation's name for a span: its variant name, or `none` before one was resolved.
fn op_name<O: fmt::Debug>(op: Option<O>) -> String {
    let name = op.map_or_else(|| "none".to_owned(), |o| format!("{o:?}"));
    // the variant names are ASCII identifiers; anything else is never written into the JSON
    if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        name
    } else {
        "unknown".to_owned()
    }
}

/// Where the lb's spans go: nowhere until [`SpanSink::attach`] names the admitted stage spool.
#[derive(Debug)]
pub(crate) struct SpanSink(Mutex<Option<SpoolFile>>);

impl SpanSink {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Sends the following spans to the span file in `dir` (the admitted stage spool).
    ///
    /// # Errors
    /// The spool cannot be opened; no span is written.
    pub(crate) fn attach(&self, dir: &Path) -> io::Result<()> {
        let f = SpoolFile::open(dir, SPAN_FILE, SPAN_FILE_CAP)?;
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(f);
        Ok(())
    }

    /// Records one answered request that took `took` from its head's first byte.
    #[allow(
        clippy::disallowed_methods,
        reason = "SEAM-18 span start is the producer's wall clock, informational, as the bed log's `ts`; SEAM-06 TrustedTime is not wired to the bed spool"
    )]
    pub(crate) fn record_answer<O: fmt::Debug>(
        &self,
        request: &RequestId,
        op: Option<O>,
        took: Duration,
        http_status: u16,
        code: Option<&str>,
    ) {
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(f) = file.as_mut() else { return };
        let start = SystemTime::now()
            .checked_sub(took)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        let mut l = line(request, &op_name(op), start, took, http_status, code);
        l.push('\n');
        if f.append(l.as_bytes()).is_err() {
            *file = None;
        }
    }
}

/// The process's span sink.
pub(crate) static SPANS: SpanSink = SpanSink::new();

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn rid() -> RequestId {
        RequestId::from_bytes([9; 16]).unwrap()
    }

    #[derive(Debug)]
    enum Op {
        GetObject,
    }

    /// The lb span names the request by its `rq_` text, its trace ID is the request ID's bytes (the root), and the
    /// spool file holds exactly the line once attached; before that nothing is written.
    #[test]
    fn an_answer_span_carries_the_request_root_trace_op_timing_and_status() {
        let l = line(&rid(), "GetObject", 10, 20, 200, Some("OK"));
        assert_eq!(
            l,
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"lb\",\"request_id\":\"{}\",\"trace_id\":\"{}\",\
                 \"span_id\":\"{}\",\"parent_span_id\":\"0000000000000000\",\"op\":\"GetObject\",\"start_unix_ns\":10,\
                 \"duration_ns\":20,\"status\":\"200\"}}",
                rid().to_text(),
                "09".repeat(16),
                "09".repeat(8)
            )
        );
        let refused = line(&rid(), "PutObject", 1, 2, 403, Some("AUZ_DENIED"));
        assert!(
            refused.ends_with(",\"status\":\"403\",\"code\":\"AUZ_DENIED\"}"),
            "{refused}"
        );

        let dir = std::env::temp_dir().join(format!("nvstx-lb-spans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = SpanSink::new();
        sink.record_answer(
            &rid(),
            Some(Op::GetObject),
            Duration::from_micros(5),
            200,
            Some("OK"),
        );
        assert!(!dir.join(SPAN_FILE).exists(), "nothing before attach");
        sink.attach(&dir).unwrap();
        sink.record_answer(
            &rid(),
            Some(Op::GetObject),
            Duration::from_micros(5),
            200,
            Some("OK"),
        );
        let text = std::fs::read_to_string(dir.join(SPAN_FILE)).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.contains("\"op\":\"GetObject\"") && text.contains("\"duration_ns\":5000,"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// DENY: the span API takes no header, path or body, and an operation name that is not a plain identifier (a
    /// Debug form carrying data) is written as `unknown`, never into the JSON.
    #[test]
    fn nothing_but_an_identifier_op_reaches_a_span() {
        #[derive(Debug)]
        #[allow(dead_code, reason = "only its Debug form is read")]
        struct Carrying(&'static str);
        assert_eq!(op_name(Some(Carrying("secret-key/payroll.csv"))), "unknown");
        assert_eq!(op_name::<Op>(None), "none");
        assert_eq!(op_name(Some(Op::GetObject)), "GetObject");
    }
}
