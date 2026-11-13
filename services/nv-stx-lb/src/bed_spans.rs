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
//!
//! Child spans (D37 item C, the XO's order of 7 November 2026: instrument the lb's own share of a PUT before any fix):
//! after a `PutObject` line come one child line per step class the request ran, in storage's child form
//! (`services/nv-stx-storage/src/exec/spans.rs`): `parent_span_id` is the lb's root span, the class's calls fold into
//! one line (`calls`, `failed`, `start_unix_ns` of the first call, `duration_ns` summed over the calls), and no child
//! carries a field the root line lacks beyond the class, the counts and the timing, except `lb.authz`'s
//! `policy_generation` (S2.10 c; SEAM-18 §3.14: the namespace policy generation an allowed decision was made at,
//! written by `nv_stx_telemetry::explain::SpanAttr`; a GET's inline form carries no attribute). The classes, each named by the
//! call site that times it:
//! - `lb.authn`: authentication as a whole (the grant, SigV4 `verify`, a mismatch's one refetch), which holds
//!   `lb.sigv4` (CP-021's `verify` alone, CPU only) and the first grant's `meta.lookup_credential` on a cache miss;
//! - `meta.lookup_credential`, `meta.read_policy_state`: one C2 call on the storage session (SEAM-08 §3.20), queueing
//!   for the session included;
//! - `lb.authz`: the policy read and the decision, which holds `meta.read_policy_state` on a cache miss;
//! - `lb.body_grant`: the PUT's grant fetched again for its body validator (a cache hit or one C2 lookup);
//! - `lb.capability`: the capability minted for the Dispatch;
//! - `exec.slot` (a stream slot on a storage session: the lb's admission), `exec.reserve` (ReserveCredits),
//!   `exec.dispatch` (the Dispatch sent), `exec.accepted` (storage's `Accepted`): SEAM-08 §3.14's stream start;
//! - `lb.body`: the body's intake, read from the client, validated and posted to storage;
//! - `exec.finish`: the permit and `StreamEnd` to storage's `Completed`, which holds storage's write and publication.
//!   Inside it (D36, the XO's order of 7 November 2026: split the PUT's tail before cutting it), `exec.settle` (the
//!   last window confirmed sent, before the permit) and `exec.completed` (the permit sent to storage's `Completed`);
//!   the permit's signing and sends are `exec.finish` less the two.
//!
//! GET child entries (R4 instrumented cell, lane nv-stx4, XO ruling of 8 November 2026: split an uncached 1 MiB GET's
//! time into named parts). A `GetObject` line carries its classes inside the root line, as `"children"`: an object
//! keyed by class name whose value is `[calls, duration_ns]`, or `[calls, duration_ns, failed]` when a call failed,
//! the same fold as a child line (calls counted, time summed) without the per-line IDs. One line per GET, because a
//! child line per class (about 280 bytes each, 13 to 17 classes) would take a c1 window of about 2,800 GETs to about
//! 12 MB, and the span file holds 4 MiB at most (2 MiB right after a rotation); inline, a GET line is about 640 bytes,
//! about 1.8 MB a window. Beside the classes above, a GET records:
//! - `lb.grant.cached` (the grant answered from the 5 s grant cache) or `lb.grant.fetched` (one C2
//!   `meta.lookup_credential` and its checks), timed in `signing::LbSigningKeyProvider::grant_for`, inside `lb.authn`;
//!   a PUT's body grant counts there too;
//! - `lb.policy.cached` (the policy state answered from the 2 s policy cache) or `lb.policy.fetched` (C2
//!   `meta.read_policy_state`, one or two calls), the read alone, inside `lb.authz`;
//! - `meta.resolve_read`: the C2 `ResolveRead` round trip, where it still runs (a resolved GET, a HEAD, a DELETE);
//! - `lb.capability`: the GET's read capability minted;
//! - `exec.slot`, `exec.reserve`, `exec.dispatch` as for a PUT; `exec.accepted`, the Dispatch sent to storage's
//!   `Accepted` (failed when storage answered before `Accepted`); `exec.stream`, `Accepted` to storage's `StreamEnd`;
//!   `exec.tail`, the `StreamEnd` to its `Completed` handled (the last window written and flushed);
//! - `lb.reply_head`: the response head's write (a streamed GET: written with its first window; a cuObject direct GET:
//!   the `200` with `x-amz-rdma-reply` after the last RDMA write);
//! - `rdma.write`: each RDMA write of a cuObject direct GET into the client's region, `calls` the writes and
//!   `duration_ns` their summed submit-to-ready time (`pipeline::direct::DirectSink`). A GET served over TLS has none,
//!   so its count is the oracle that a cuObject GET used RDMA.
//!
//! Placement (`ExecPool::pick`, one atomic step) is not timed. Classes overlap where named above, so the lb's own
//! share is the root less the storage half, never a sum of its children. The collector is per request task and open
//! only while spans are attached ([`collect`]); outside it a [`Timer`] reads no clock and records nothing. At most
//! [`CHILD_OPS`] classes per request.

use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nv_stx_telemetry::TraceFlags;
use nv_stx_telemetry::explain::SpanAttr;
use nv_stx_telemetry::sampling::Sampler;
use nv_stx_types::id::RequestId;

use crate::bed_log::{LineWriter, Lines, QUEUE_LINES, SpoolFile};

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

/// The step classes one request may record (module doc); a further class is not recorded. A GET with both caches
/// missed, a refused cached decision and a cuObject transfer records 17, so 24 leaves room.
pub(crate) const CHILD_OPS: usize = 24;

/// The operations whose answer lines are followed by their child lines (module doc); every other operation's request
/// still collects, but writes its root line only, unless [`INLINE_CHILD_OPS`] names it.
const CHILD_SPAN_OPS: &[&str] = &["PutObject"];

/// The operations whose classes ride inside their own root line as `"children"` (module doc: one line per GET).
const INLINE_CHILD_OPS: &[&str] = &["GetObject"];

/// `line` (one root line, ending in `}`) with `children` inside it as `"children":{"<class>":[calls,duration_ns]}`,
/// `failed` appended to a class's array only when non-zero; `line` unchanged when there is no child.
pub(crate) fn with_children(mut line: String, children: &[Child]) -> String {
    use std::fmt::Write as _;
    if children.is_empty() || !line.ends_with('}') {
        return line;
    }
    line.pop();
    line.push_str(",\"children\":{");
    for (i, c) in children.iter().enumerate() {
        // class names are the call sites' plain lowercase dotted literals: nothing needs JSON escaping
        let ns = u64::try_from(c.duration.as_nanos()).unwrap_or(u64::MAX);
        let sep = if i == 0 { "" } else { "," };
        let _ = if c.failed == 0 {
            write!(line, "{sep}\"{}\":[{},{ns}]", c.op, c.calls)
        } else {
            write!(line, "{sep}\"{}\":[{},{ns},{}]", c.op, c.calls, c.failed)
        };
    }
    line.push_str("}}");
    line
}

/// One step class of a request, its calls folded (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Child {
    pub(crate) op: &'static str,
    /// The first call's start.
    pub(crate) first: Instant,
    /// The calls' time, summed.
    pub(crate) duration: Duration,
    pub(crate) calls: u32,
    pub(crate) failed: u32,
    /// The class's one attribute (S2.10 c, module doc): `lb.authz`'s policy generation. A fold keeps the first call's.
    pub(crate) attr: Option<SpanAttr>,
}

/// [`fold_with`] with no attribute.
#[cfg(test)]
fn fold(v: &mut Vec<Child>, op: &'static str, first: Instant, took: Duration, ok: bool) {
    fold_with(v, op, first, took, ok, None);
}

/// Folds one timed call of class `op` into `v`: into its class's line, or a new line while fewer than [`CHILD_OPS`]
/// classes are held.
fn fold_with(
    v: &mut Vec<Child>,
    op: &'static str,
    first: Instant,
    took: Duration,
    ok: bool,
    attr: Option<SpanAttr>,
) {
    if let Some(have) = v.iter_mut().find(|c| c.op == op) {
        have.calls = have.calls.saturating_add(1);
        have.duration = have.duration.saturating_add(took);
        have.failed = have.failed.saturating_add(u32::from(!ok));
        if have.attr.is_none() {
            have.attr = attr;
        }
    } else if v.len() < CHILD_OPS {
        v.push(Child {
            op,
            first,
            duration: took,
            calls: 1,
            failed: u32::from(!ok),
            attr,
        });
    }
}

tokio::task_local! {
    /// The open request's step classes on this task; unset outside [`collect`].
    static OPEN: RefCell<Vec<Child>>;
}

/// Set once spans are attached: until then no request opens a collector.
static ON: AtomicBool = AtomicBool::new(false);

/// Runs one request's answer `f` with a collector open when spans are attached, and returns what it recorded.
pub(crate) async fn collect<T>(f: impl Future<Output = T>) -> (T, Vec<Child>) {
    if ON.load(Ordering::Relaxed) {
        collect_open(f).await
    } else {
        (f.await, Vec::new())
    }
}

/// [`collect`] with the collector always open.
pub(crate) async fn collect_open<T>(f: impl Future<Output = T>) -> (T, Vec<Child>) {
    OPEN.scope(RefCell::new(Vec::new()), async move {
        let out = f.await;
        let children = OPEN.with(|o| std::mem::take(&mut *o.borrow_mut()));
        (out, children)
    })
    .await
}

/// Times one step; [`Timer::end`] records it in the open request's collector, if any. Outside a collector it reads no
/// clock.
#[derive(Debug)]
#[must_use = "a step is recorded only by `end`"]
pub(crate) struct Timer(Option<Instant>);

impl Timer {
    pub(crate) fn start() -> Self {
        Self(OPEN.try_with(|_| Instant::now()).ok())
    }

    /// Records the step as class `op`, failed unless `ok`.
    pub(crate) fn end(self, op: &'static str, ok: bool) {
        self.end_with(op, ok, None);
    }

    /// [`Timer::end`] with the class's one attribute (S2.10 c; `None` writes none).
    pub(crate) fn end_with(self, op: &'static str, ok: bool, attr: Option<SpanAttr>) {
        let Some(first) = self.0 else { return };
        let took = first.elapsed();
        let _ = OPEN.try_with(|o| fold_with(&mut o.borrow_mut(), op, first, took, ok, attr));
    }
}

/// One child line (no newline): class `c` of `request`, under the lb's root span, starting at `start_unix_ns`.
pub(crate) fn child_line(request: &RequestId, c: &Child, start_unix_ns: u64) -> String {
    let hex = |b: &[u8]| -> String { b.iter().map(|b| format!("{b:02x}")).collect() };
    let mut attr = String::new();
    if let Some(a) = c.attr {
        a.push_json(&mut attr);
    }
    format!(
        "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"lb\",\"request_id\":\"{}\",\"trace_id\":\"{}\",\
         \"parent_span_id\":\"{}\",\"op\":\"{}\",\"start_unix_ns\":{start_unix_ns},\"duration_ns\":{},\"calls\":{},\
         \"failed\":{},\"status\":\"{}\"{attr}}}",
        request.to_text(),
        hex(request.as_bytes()),
        hex(&crate::pipeline::root_span_id(request)),
        c.op,
        u64::try_from(c.duration.as_nanos()).unwrap_or(u64::MAX),
        c.calls,
        c.failed,
        if c.failed == 0 { "OK" } else { "FAILED" }
    )
}

/// Whole seconds since the first sampling decision (the sampler caps' clock).
fn now_s() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_secs()
}

/// Where the lb's spans go: nowhere until [`SpanSink::attach`] names the admitted stage spool, then its span file
/// behind a writer thread (D36: the request only queues its line; a full queue drops it, counted).
#[derive(Debug)]
pub(crate) struct SpanSink {
    writer: OnceLock<LineWriter>,
    sampler: Sampler,
}

impl SpanSink {
    pub(crate) const fn new() -> Self {
        Self {
            writer: OnceLock::new(),
            sampler: Sampler::new(),
        }
    }

    /// Sends the following spans to the span file in `dir` (the admitted stage spool), and opens a collector for every
    /// request from then on ([`collect`]).
    ///
    /// # Errors
    /// The spool cannot be opened or its writer thread cannot start; no span is written.
    pub(crate) fn attach(&self, dir: &Path) -> io::Result<()> {
        let f = SpoolFile::open(dir, SPAN_FILE, SPAN_FILE_CAP)?;
        let w = LineWriter::start("nvstx-lb-span", f, QUEUE_LINES, Lines::Spans)?;
        self.writer
            .set(w)
            .map_err(|_| io::Error::other("the span spool is already attached"))?;
        ON.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// The root's trace flags for a new request (SEAM-18 §3.14), decided once and carried to storage in its envelopes:
    /// with the admitted stage spool attached (the dev trust domain), `dev_forced`, every span recorded; otherwise the
    /// head draw at 1,000 ppm within 50 sampled roots per second.
    pub(crate) fn root(&self, request: &RequestId) -> TraceFlags {
        self.sampler
            .root(request.as_bytes(), self.writer.get().is_some(), now_s())
    }

    /// Records one answered request that took `took` from its head's first byte, and after a [`CHILD_SPAN_OPS`]
    /// operation's line its `children` (inside an [`INLINE_CHILD_OPS`] operation's line), as one queued write, if its trace is kept: the root sampled or forced it
    /// (`root.flags`), or it ended in an error and the second's error cap has room.
    #[allow(
        clippy::disallowed_methods,
        reason = "SEAM-18 span start is the producer's wall clock, informational, as the bed log's `ts`; SEAM-06 TrustedTime is not wired to the bed spool"
    )]
    pub(crate) fn record_answer<O: fmt::Debug>(
        &self,
        root: &crate::pipeline::Root,
        op: Option<O>,
        took: Duration,
        http_status: u16,
        code: Option<&str>,
        children: &[Child],
    ) {
        let Some(w) = self.writer.get() else { return };
        let failed = code.is_some_and(|c| c != "OK");
        if !self.sampler.keep(root.flags, failed, now_s()) {
            return;
        }
        let request = &root.id;
        let began = Instant::now().checked_sub(took);
        let start = SystemTime::now()
            .checked_sub(took)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        let op = op_name(op);
        let mut l = line(request, &op, start, took, http_status, code);
        if INLINE_CHILD_OPS.contains(&op.as_str()) {
            l = with_children(l, children);
        }
        l.push('\n');
        if CHILD_SPAN_OPS.contains(&op.as_str()) {
            for c in children {
                let after = began.map_or(Duration::ZERO, |b| c.first.saturating_duration_since(b));
                let at = start.saturating_add(u64::try_from(after.as_nanos()).unwrap_or(u64::MAX));
                l.push_str(&child_line(request, c, at));
                l.push('\n');
            }
        }
        let _ = w.send(l.into_bytes());
    }

    /// Waits until the queued spans are written (tests only).
    #[cfg(test)]
    pub(crate) fn sync(&self) {
        if let Some(w) = self.writer.get() {
            w.sync();
        }
    }

    /// Waits at most `within` until the queued spans are written (`main`'s last act; a static is never dropped).
    pub(crate) fn flush(&self, within: std::time::Duration) {
        if let Some(w) = self.writer.get() {
            w.flush(within);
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

    /// The request's root with these trace flags.
    fn at(flags: TraceFlags) -> crate::pipeline::Root {
        crate::pipeline::Root { id: rid(), flags }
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
        let before = sink.root(&rid());
        assert!(!before.dev_forced, "no spool: no development forcing");
        sink.record_answer(
            &at(before),
            Some(Op::GetObject),
            Duration::from_micros(5),
            200,
            Some("OK"),
            &[],
        );
        assert!(!dir.join(SPAN_FILE).exists(), "nothing before attach");
        sink.attach(&dir).unwrap();
        let flags = sink.root(&rid());
        assert!(
            flags.dev_forced,
            "the stage spool (dev trust domain) forces every span"
        );
        // a GET's collected classes ride inside its root line: its spool keeps one line per request
        sink.record_answer(
            &at(flags),
            Some(Op::GetObject),
            Duration::from_micros(5),
            200,
            Some("OK"),
            &[child("meta.resolve_read", 1)],
        );
        sink.sync();
        let text = std::fs::read_to_string(dir.join(SPAN_FILE)).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.contains("\"op\":\"GetObject\"") && text.contains("\"duration_ns\":5000,"),
            "{text}"
        );
        assert!(
            text.contains(",\"children\":{\"meta.resolve_read\":[1,1000000]}}"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SEAM-18 §3.14 downstream of the root: an unsampled, unforced success is not written; the same request sampled,
    /// or failed, is.
    #[test]
    fn an_unsampled_success_writes_no_span_and_a_sampled_or_failed_one_does() {
        let dir = std::env::temp_dir().join(format!("nvstx-lb-spans-s-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = SpanSink::new();
        sink.attach(&dir).unwrap();
        let took = Duration::from_micros(5);
        let sampled = TraceFlags {
            sampled: true,
            ..TraceFlags::default()
        };
        sink.record_answer(
            &at(TraceFlags::default()),
            Some(Op::GetObject),
            took,
            200,
            Some("OK"),
            &[],
        );
        sink.record_answer(
            &at(sampled),
            Some(Op::GetObject),
            took,
            200,
            Some("OK"),
            &[],
        );
        sink.record_answer(
            &at(TraceFlags::default()),
            Some(Op::GetObject),
            took,
            403,
            Some("AUZ_DENIED"),
            &[],
        );
        sink.sync();
        let text = std::fs::read_to_string(dir.join(SPAN_FILE)).unwrap();
        let statuses: Vec<&str> = text
            .lines()
            .map(|l| l.split("\"status\":").nth(1).unwrap())
            .collect();
        assert_eq!(
            statuses,
            ["\"200\"}", "\"403\",\"code\":\"AUZ_DENIED\"}"],
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn child(op: &'static str, ms: u64) -> Child {
        Child {
            op,
            first: Instant::now(),
            duration: Duration::from_millis(ms),
            calls: 1,
            failed: 0,
            attr: None,
        }
    }

    /// A child line is storage's child form under the lb's root span: the class, its counts and timing, the request's
    /// IDs, and no other field.
    #[test]
    fn a_child_line_names_the_root_span_as_parent_and_carries_only_class_counts_and_timing() {
        let mut c = child("exec.dispatch", 3);
        c.calls = 2;
        let l = child_line(&rid(), &c, 7);
        assert_eq!(
            l,
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"lb\",\"request_id\":\"{}\",\"trace_id\":\"{}\",\
                 \"parent_span_id\":\"{}\",\"op\":\"exec.dispatch\",\"start_unix_ns\":7,\"duration_ns\":3000000,\
                 \"calls\":2,\"failed\":0,\"status\":\"OK\"}}",
                rid().to_text(),
                "09".repeat(16),
                "09".repeat(8)
            )
        );
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "calls",
                "duration_ns",
                "failed",
                "op",
                "parent_span_id",
                "request_id",
                "schema",
                "start_unix_ns",
                "status",
                "svc",
                "trace_id"
            ]
        );
        c.failed = 1;
        assert!(child_line(&rid(), &c, 7).ends_with(",\"failed\":1,\"status\":\"FAILED\"}"));
    }

    /// S2.10 c: `lb.authz`'s policy generation rides on its line (a fold keeps the first call's), in the form the
    /// explanation reads; a class without one carries no such key.
    #[test]
    fn an_authz_line_carries_its_policy_generation() {
        let t0 = Instant::now();
        let mut v = Vec::new();
        let generation = Some(SpanAttr::PolicyGeneration(5));
        fold_with(
            &mut v,
            "lb.authz",
            t0,
            Duration::from_millis(1),
            true,
            generation,
        );
        fold_with(&mut v, "lb.authz", t0, Duration::from_millis(1), true, None);
        fold(&mut v, "lb.sigv4", t0, Duration::from_millis(1), true);
        let j = |c: &Child| -> serde_json::Value {
            serde_json::from_str(&child_line(&rid(), c, 7)).unwrap()
        };
        assert_eq!(j(&v[0])["policy_generation"], 5);
        assert_eq!(j(&v[0])["calls"], 2);
        assert!(j(&v[1]).get("policy_generation").is_none());
    }

    /// R4: a GET's classes ride inside its root line as `[calls, duration_ns]` (`failed` appended only when non-zero),
    /// and a cache-hit GET's line stays within the spool budget: 2,810 GETs a minute (the R4 w01 c1 rate) at this size
    /// fit in the 2 MiB a span file holds right after its rotation.
    #[test]
    fn a_get_line_carries_its_classes_inline_within_the_spool_budget() {
        let cls = |op: &'static str, calls: u32, ns: u64, failed: u32| Child {
            op,
            first: Instant::now(),
            duration: Duration::from_nanos(ns),
            calls,
            failed,
            attr: None,
        };
        let root = line(
            &rid(),
            "GetObject",
            1_762_600_000_000_000_000,
            21_350_000,
            200,
            None,
        );
        assert_eq!(
            with_children(root.clone(), &[]),
            root,
            "no class: unchanged"
        );
        let l = with_children(
            root.clone(),
            &[
                cls("lb.authn", 1, 812_345, 0),
                cls("exec.accepted", 1, 9_000_000, 1),
            ],
        );
        assert!(
            l.ends_with(",\"status\":\"200\",\"children\":{\"lb.authn\":[1,812345],\"exec.accepted\":[1,9000000,1]}}"),
            "{l}"
        );
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["children"]["lb.authn"], serde_json::json!([1, 812_345]));
        // the classes of a direct GET that hit both caches, at plausible durations
        let typical = [
            cls("lb.grant.cached", 1, 4_100, 0),
            cls("lb.sigv4", 1, 61_000, 0),
            cls("lb.authn", 1, 92_000, 0),
            cls("lb.policy.cached", 1, 3_900, 0),
            cls("lb.authz", 1, 41_000, 0),
            cls("lb.capability", 1, 38_000, 0),
            cls("exec.slot", 1, 2_100, 0),
            cls("exec.reserve", 1, 410_000, 0),
            cls("exec.dispatch", 1, 52_000, 0),
            cls("exec.accepted", 1, 7_712_000, 0),
            cls("lb.reply_head", 1, 31_000, 0),
            cls("exec.stream", 1, 3_120_000, 0),
            cls("exec.tail", 1, 610_000, 0),
            cls("rdma.write", 18, 1_020_000, 0),
        ];
        let l = with_children(root, &typical);
        assert!(serde_json::from_str::<serde_json::Value>(&l).is_ok(), "{l}");
        let per_window = (l.len() + 1) * 2_810;
        assert!(
            per_window < 2 << 20,
            "{} bytes a GET, {per_window} a window: {l}",
            l.len() + 1
        );
    }

    /// A class's calls fold into one line (counts and time summed, the first call's start kept), distinct classes get
    /// their own lines, and past CHILD_OPS classes a new class is dropped while known ones still fold.
    #[test]
    fn calls_fold_per_class_up_to_the_class_bound() {
        let t0 = Instant::now();
        let mut v = Vec::new();
        fold(
            &mut v,
            "meta.lookup_credential",
            t0,
            Duration::from_millis(2),
            true,
        );
        fold(
            &mut v,
            "meta.lookup_credential",
            t0 + Duration::from_millis(5),
            Duration::from_millis(3),
            false,
        );
        fold(&mut v, "lb.sigv4", t0, Duration::from_millis(1), true);
        assert_eq!(v.len(), 2);
        let lookup = v.first().unwrap();
        assert_eq!(
            (lookup.calls, lookup.failed, lookup.duration, lookup.first),
            (2, 1, Duration::from_millis(5), t0)
        );
        // CHILD_OPS more classes than the two held: the last ones go past the bound
        let names: Vec<&'static str> = (0..CHILD_OPS)
            .map(|i| &*Box::leak(format!("c{i}").into_boxed_str()))
            .collect();
        for &n in &names {
            fold(&mut v, n, t0, Duration::from_millis(1), true);
        }
        assert_eq!(v.len(), CHILD_OPS);
        let last = *names.last().unwrap();
        assert!(
            !v.iter().any(|c| c.op == last),
            "a class past the bound is dropped"
        );
        fold(&mut v, "lb.sigv4", t0, Duration::from_millis(1), true);
        assert_eq!(v.iter().find(|c| c.op == "lb.sigv4").unwrap().calls, 2);
    }

    /// PRESERVE: inside a collector a timed step is recorded with its class and outcome; DENY: outside one a timer
    /// reads no clock and records nothing, and a collector holds only its own request's steps.
    #[tokio::test(flavor = "current_thread")]
    async fn a_timer_records_only_inside_its_requests_collector() {
        let outside = Timer::start();
        assert!(outside.0.is_none(), "no clock read outside a collector");
        outside.end("lb.sigv4", true);
        let ((), got) = collect_open(async {
            let t = Timer::start();
            tokio::task::yield_now().await;
            t.end("exec.slot", true);
            Timer::start().end("exec.slot", false);
            Timer::start().end("lb.body", true);
        })
        .await;
        let summary: Vec<(&str, u32, u32)> =
            got.iter().map(|c| (c.op, c.calls, c.failed)).collect();
        assert_eq!(summary, [("exec.slot", 2, 1), ("lb.body", 1, 0)]);
        let ((), other) = collect_open(async { Timer::start().end("lb.authz", true) }).await;
        assert_eq!(other.len(), 1, "a second request starts empty: {other:?}");
    }

    /// A PutObject's line is followed by its children, each starting at the root's start plus its offset, in one
    /// append; its trace and parent are the root's.
    #[test]
    fn a_put_answer_writes_its_children_after_its_root_line() {
        #[derive(Debug)]
        enum Put {
            PutObject,
        }
        let dir = std::env::temp_dir().join(format!("nvstx-lb-spans-put-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = SpanSink::new();
        sink.attach(&dir).unwrap();
        let first = Instant::now();
        let kids = [
            Child {
                op: "lb.authn",
                first,
                duration: Duration::from_millis(1),
                calls: 1,
                failed: 0,
                attr: None,
            },
            Child {
                op: "exec.finish",
                first: first + Duration::from_millis(4),
                duration: Duration::from_millis(2),
                calls: 1,
                failed: 0,
                attr: None,
            },
        ];
        std::thread::sleep(Duration::from_millis(6));
        // the stage spool forces the root (dev trust domain), so its children are written with it
        let flags = sink.root(&rid());
        sink.record_answer(
            &at(flags),
            Some(Put::PutObject),
            first.elapsed(),
            200,
            None,
            &kids,
        );
        sink.sync();
        let text = std::fs::read_to_string(dir.join(SPAN_FILE)).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "{text}");
        let root = lines.first().unwrap();
        assert_eq!(root["op"], "PutObject");
        let start = root["start_unix_ns"].as_u64().unwrap();
        let (a, f) = (lines.get(1).unwrap(), lines.get(2).unwrap());
        assert_eq!(
            (a["op"].as_str(), f["op"].as_str()),
            (Some("lb.authn"), Some("exec.finish"))
        );
        for c in [a, f] {
            assert_eq!(c["parent_span_id"], root["span_id"]);
            assert_eq!(c["trace_id"], root["trace_id"]);
        }
        let off = f["start_unix_ns"].as_u64().unwrap() - start;
        assert!(
            (3_000_000..6_000_000).contains(&off),
            "the finish starts about 4 ms after the root: {off} ns"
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
