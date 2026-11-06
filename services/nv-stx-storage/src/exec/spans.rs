//! WP-D0-11 (S1.11) task 4, PR-4a, the bed build: one span per EXEC `Dispatch` to the storage spool.
//!
//! The lb mints the request's `RequestId` and `TraceContext` and carries both on every `Dispatch` envelope (SEAM-08
//! `RequestIds.request_id`, `Envelope.trace`; SEAM-18 §3.13). Storage writes one `nv-stx.span.v1` line per Dispatch it
//! answers to `<mount>/nv-stx-spool/storage/span.v1.jsonl`, so the storage half of one S3 request is found by the
//! `x-amz-request-id` its client saw (the canonical `rq_` text, SEAM-07 INV-S3-40):
//! `tools/bed/bed-remote.py bed-spans --request <id>`.
//!
//! - Fields: the request ID, the trace ID and the lb's span ID (hex), the operation class, the start (unix ns), the
//!   duration (ns), the answer's `RpcStatus` and, on a refusal, its registered error code. Nothing from the target,
//!   the scope, a capability, a permit or a payload is read, so no object key, bucket, namespace, credential or body
//!   byte can reach the line (SEAM-18 INV-TEL-07, INV-TEL-09).
//! - Bounded: the file rotates once at [`SPAN_FILE_CAP`], so spans hold at most 4 MiB of the 16 MiB state budget's
//!   split (OD-TEL-17); with the stage file's 8 MiB and the log file's 4 MiB the spool stays within 16 MiB.
//! - Instrumentation never stops serving: until the spool is attached, and after a write error, no span is written;
//!   the Dispatch's answer is never changed.

use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_telemetry::trace::TraceContext;
use nv_stx_types::id::RequestId;

use crate::pools::spool::{SpoolFile, spool_dir};

/// The span file in the storage spool directory.
pub(crate) const SPAN_FILE: &str = "span.v1.jsonl";
/// The size at which the span file is rotated.
pub(crate) const SPAN_FILE_CAP: u64 = 2 << 20;
/// The line schema.
const SCHEMA: &str = "nv-stx.span.v1";

/// The operation class of a Dispatch, from its target's kind alone (never its fields).
pub(crate) fn op_of(target: Option<&proto::exec::target_identity::Kind>) -> &'static str {
    use proto::exec::target_identity::Kind;
    match target {
        Some(Kind::Read(_)) => "get",
        Some(Kind::Put(_)) => "put",
        Some(Kind::Delete(_)) => "delete",
        Some(Kind::Part(_)) => "upload_part",
        Some(Kind::Upload(_)) => "upload",
        Some(Kind::Complete(_)) => "complete",
        Some(Kind::Bucket(_)) => "bucket",
        None => "unknown",
    }
}

/// One span line (no newline) for the Dispatch on `env`, answered with `answer` after `duration_ns`.
pub(crate) fn line(
    env: &proto::Envelope,
    op: &'static str,
    start_unix_ns: u64,
    duration_ns: u64,
    answer: &proto::ResponseEnvelope,
) -> String {
    let request = env
        .ids
        .as_ref()
        .and_then(|ids| <[u8; 16]>::try_from(ids.request_id.as_slice()).ok())
        .and_then(|b| RequestId::from_bytes(b).ok())
        .map_or_else(|| "invalid".to_owned(), |r| r.to_text());
    let (trace, parent) = TraceContext::decode(&env.trace).map_or_else(
        |_| ("invalid".to_owned(), "invalid".to_owned()),
        |t| (hex(&t.trace_id), hex(&t.parent_span_id)),
    );
    let status = RpcStatus::from_wire(answer.status).map_or("unknown", RpcStatus::name);
    let mut s = format!(
        "{{\"schema\":\"{SCHEMA}\",\"svc\":\"storage\",\"request_id\":\"{request}\",\"trace_id\":\"{trace}\",\
         \"parent_span_id\":\"{parent}\",\"op\":\"{op}\",\"start_unix_ns\":{start_unix_ns},\
         \"duration_ns\":{duration_ns},\"status\":\"{status}\""
    );
    if let Some(code) = answer
        .error
        .as_ref()
        .and_then(|e| nv_stx_errors::ErrorCode::from_wire(e.code))
        .and_then(nv_stx_errors::ErrorCode::name)
    {
        s.push_str(&format!(",\"code\":\"{code}\""));
    }
    s.push('}');
    s
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// The span sink: unattached until the pool is hosted, then a bounded spool file.
#[derive(Debug, Default)]
pub(crate) struct ExecSpans {
    file: OnceLock<Mutex<Option<SpoolFile>>>,
}

impl ExecSpans {
    /// Opens the span file in the spool of the pool at `mount`. A failure is logged and spans stay off.
    pub(crate) fn attach(&self, mount: &Path) {
        match SpoolFile::open(&spool_dir(mount), SPAN_FILE, SPAN_FILE_CAP) {
            Ok(f) => {
                if self.file.set(Mutex::new(Some(f))).is_ok() {
                    tracing::info!(file = ?spool_dir(mount).join(SPAN_FILE), "storage: exec spans to the spool");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "storage: the span spool cannot be opened; Dispatches are served without spans");
            }
        }
    }

    /// Writes one line; a write error turns spans off for the rest of the process.
    pub(crate) fn record(&self, line: &str) {
        let Some(m) = self.file.get() else { return };
        let Ok(mut g) = m.lock() else { return };
        if let Some(f) = g.as_mut()
            && let Err(e) = f.write_all(format!("{line}\n").as_bytes())
        {
            tracing::warn!(error = %e, "storage: a span write failed; spans are off");
            *g = None;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    use nv_stx_telemetry::trace::{TraceFlags, TraceScope};

    fn envelope(request: [u8; 16]) -> proto::Envelope {
        let trace = TraceContext {
            flags: TraceFlags::default(),
            scope: TraceScope::System,
            trace_id: [0xab; 16],
            parent_span_id: [0x12; 8],
            sample_rate_ppm: 0,
        };
        proto::Envelope {
            ids: Some(proto::RequestIds {
                request_id: request.to_vec(),
                ..proto::RequestIds::default()
            }),
            trace: trace.encode().to_vec(),
            ..proto::Envelope::default()
        }
    }

    fn rid() -> RequestId {
        RequestId::from_bytes([7; 16]).unwrap()
    }

    /// A Dispatch's span names its request by the canonical `rq_` text the client's `x-amz-request-id` shows, with the
    /// lb's trace and span IDs, the class, the timing and the status, and the spool file holds exactly that line.
    #[test]
    fn a_dispatch_span_carries_the_request_trace_op_timing_and_status() {
        let env = envelope(*rid().as_bytes());
        let ok = proto::ResponseEnvelope::default();
        let l = line(&env, "get", 1_000, 250, &ok);
        assert!(
            l.contains(&format!("\"request_id\":\"{}\"", rid().to_text())),
            "{l}"
        );
        assert!(
            l.contains(&format!("\"trace_id\":\"{}\"", "ab".repeat(16))),
            "{l}"
        );
        assert!(
            l.contains(&format!("\"parent_span_id\":\"{}\"", "12".repeat(8))),
            "{l}"
        );
        assert!(
            l.contains(
                "\"op\":\"get\",\"start_unix_ns\":1000,\"duration_ns\":250,\"status\":\"OK\""
            ),
            "{l}"
        );
        assert!(
            l.starts_with("{\"schema\":\"nv-stx.span.v1\"") && l.ends_with('}'),
            "{l}"
        );

        let mount = std::env::temp_dir().join(format!("nvstx-spans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&mount);
        let spans = ExecSpans::default();
        spans.record(&l); // not attached yet: dropped, never an error
        spans.attach(&mount);
        spans.record(&l);
        let text = std::fs::read_to_string(spool_dir(&mount).join(SPAN_FILE)).unwrap();
        assert_eq!(text, format!("{l}\n"));
        let _ = std::fs::remove_dir_all(&mount);
    }

    /// DENY: whatever the Dispatch carries (an object key, a bucket, a body window, a capability), the span holds
    /// none of it, because `line` reads only the envelope's IDs and trace, the op class and the answer's status.
    #[test]
    fn no_key_body_or_credential_reaches_a_span() {
        let mut env = envelope(*rid().as_bytes());
        let key = "secret-object-key/payroll.csv";
        let token = "Bearer-canary-9f8e7d6c";
        env.ext = format!("{key}|{token}").into_bytes();
        env.scope = Some(proto::EnvelopeScope {
            tenant: b"tenant-canary-0001".to_vec(),
            namespace: b"namespace-canary-01".to_vec(),
            ..proto::EnvelopeScope::default()
        });
        let refused = proto::ResponseEnvelope {
            status: RpcStatus::NamespaceMismatch as u32,
            ..proto::ResponseEnvelope::default()
        };
        let l = line(&env, "put", 5, 6, &refused);
        for canary in [key, token, "tenant-canary", "namespace-canary", "payroll"] {
            assert!(!l.contains(canary), "{canary} in {l}");
        }
        assert!(l.contains("\"status\":\"NAMESPACE_MISMATCH\""), "{l}");
        // a malformed request ID or trace is named as invalid, never guessed
        let bad = proto::Envelope::default();
        let l = line(&bad, "unknown", 0, 0, &proto::ResponseEnvelope::default());
        assert!(
            l.contains("\"request_id\":\"invalid\",\"trace_id\":\"invalid\""),
            "{l}"
        );
    }
}
