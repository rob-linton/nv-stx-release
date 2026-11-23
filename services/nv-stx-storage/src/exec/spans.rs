//! WP-D0-11 (S1.11) task 4, PR-4a, the bed build: one span per EXEC `Dispatch` to the storage spool.
//!
//! P3b-2 S4: the module compiles in every `data-path` build (the exec server's timers name it), but only a
//! `bed-config-source` build has the spool ([`ExecSpans::attach`]) or reads the wall clock for a span's start
//! ([`now_unix_ns`]): a product build writes no span and its timers read only the monotonic clock (SEAM-18's sink for
//! a product is deferred).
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
//!
//! Provider spans (WP-D0-11 (S1.11), EX-D0-11 "trace context storage → CP-019/CP-014"): the Dispatch line carries its
//! own random `span_id`, and after it come one child line per provider call class the Dispatch made, named by the
//! storage call site that enters the provider: `cp019.view` (the exec authority's snapshot read), `cp019.guards` (the
//! carried guard pairs re-read in that snapshot, for an unresolved GET and a PutObject; B3 and #1159), `exec.admit`
//! (admission, SEAM-14 §3.15 steps 1-7; not a provider call, timed for the PUT split of D37 item C), `cp019.resolve` (the
//! GET's version resolve and plan), `cp019.permit_view` (a PUT's fresh view at the permit re-run, before publication),
//! `cp019.publish` (the PUT's publication commit), `cp014.read` (pool reads),
//! `cp014.write` (pool writes), `cp014.release` (the PUT's stream release), `cp019.commit_part` (a part's commit),
//! and for a DELETE `cp019.version_root` (the version's root, read before the DELETE) and `cp019.delete` (the DELETE's
//! transaction; its begin, lock, read and commit split is CP-019's `cp019.phase` debug line).
//! Two PUT phases that are not provider calls are timed too (D36, the XO's order of 7 November 2026: split the tail
//! of a PUT before cutting it): `exec.body` (`Accepted` sent to every window durable and the first other event in
//! hand, so its end is the wall end of the writes `cp014.write` sums) and `exec.permit_wait` (from there to the lb's
//! `FinalValidationPermit` received). A child's `parent_span_id` is the
//! Dispatch's `span_id`, and its trace and request IDs are the Dispatch's. A class's calls fold into one line:
//! `calls`, `failed`, `start_unix_ns` of the first call and `duration_ns` summed over the calls (time inside the
//! provider, not the wall extent), so a 138-window GET writes one `cp014.read` line, never 138. At most
//! [`CHILD_OPS`] classes per Dispatch. The collector is per thread and open only while one Dispatch is served, on the
//! thread serving it; outside a Dispatch a timer records nothing. No child carries a field the Dispatch line lacks
//! beyond the class, the counts and the timing, except one: `ext.hook` (WP-D1-07 task 6, SEAM-18 §3.14), the PUT's
//! `put.admit` answered by a provider, adds an `ext` object of [`HookSpan`]'s catalogue names, the package's release
//! digest and the outcome's code name, never a value taken from the request. The zero-plugin host runs no hook and
//! writes no `ext.hook` line. And S2.10 c (WP-D1-10; SEAM-18 §3.14's required attributes): `exec.admit` adds
//! `policy_generation` (the namespace policy generation the admitted context carries), and `kernel.quota.reserve` (the
//! PUT's whole W1 step: ceiling probe and reservation) adds `quota`, the outcome only (`unlimited`, `reserved`,
//! `admitted_local`, `refused`), never the reservation's ID or the bucket; both are written by
//! `nv_stx_telemetry::explain::SpanAttr`, the form `nv-stxctl development explain` reads.
//!
//! View split (a bed build only; lane nv-stx8 S5.13, the XO's ruling of 12 November 2026: `cp019.view` was 48 % of the
//! lb root's growth from GET c1 to c8 with no thread saturated, so split it into waiting on TiKV and waiting for a
//! wake-up): after a Dispatch's `cp019.view` line ([`ViewSplit`], both `SessionExec::view` and the GET's and PUT's
//! `view_held`) come four lines that partition its `block_on`, from just before `block_on` to the read's last poll,
//! so they sum to at most `cp019.view`: `cp019.view.sched` (to the read's first poll; `calls` 1),
//! `cp019.view.tikv` (each suspension from its `Pending` to the first wake of the runtime's waker: the wait for the
//! CP-019 client's TSO and batch-get replies, the only awaits that suspend a view; `calls` the suspensions),
//! `cp019.view.wake` (each suspension from that wake to the next poll: the serving thread's unpark latency) and
//! `cp019.view.poll` (the time inside the read's polls on the serving thread: decoding and the view's own work;
//! `calls` the polls). The waker is wrapped in storage, so CP-019 is not instrumented, and a suspension the client
//! makes for its own reasons (a lock, a retry backoff) counts as `tikv`. A GET's `cp019.resolve` (its version resolve
//! and plan, the same `block_on` on the same serving thread) is followed by the same four lines, named
//! `cp019.resolve.sched`, `.tikv`, `.wake` and `.poll` (S5.13 v2, the XO's order of 12 November 2026: resolve was 21 %
//! of the c1 → c8 growth). A product build compiles none of it.
//!
//! META spans (R4 instrumented cell, lane nv-stx4, XO ruling of 8 November 2026): each C2 META call storage serves for
//! the lb on a session's concurrent path (`acceptor::MetaInflight`) writes one line in the child form above, `op` its
//! method (`meta.lookup_credential`, `meta.read_policy_state`, `meta.resolve_read`, `meta.list_*`, the lb's own
//! child class names, so the two halves join by `request_id` and `op`), `calls` 1, under the lb's root span (the
//! envelope trace's `parent_span_id`), and `duration_ns` the host's call: from the hand-off to CP-019's `serve_meta`
//! task to its answer. The lb's class less this line is the C2 round trip outside CP-019 (the session, the frames,
//! the queueing). Nothing of the body is read. A META call answered on the session thread (no wake pair, or one that
//! arrives during an EXEC stream) writes none.

use std::cell::RefCell;
#[cfg(feature = "bed-config-source")]
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_telemetry::explain::SpanAttr;
use nv_stx_telemetry::sampling::Sampler;
use nv_stx_telemetry::trace::{TraceContext, TraceFlags};
use nv_stx_types::id::RequestId;

#[cfg(feature = "bed-config-source")]
use crate::pools::spool::{LineWriter, Lines, QUEUE_LINES, SpoolFile, spool_dir};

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
        Some(Kind::Metadata(_)) => "tagging",
        Some(Kind::Bucket(_)) => "bucket",
        Some(Kind::Principal(_)) => "principal",
        Some(Kind::WriterLock(_)) => "writer_lock",
        Some(Kind::IdentityMapping(_)) => "identity_mapping",
        Some(Kind::FolderSecurity(_)) => "folder_security",
        None => "unknown",
    }
}

/// Storage's sampler: it honours the root's decision in the envelope's trace flags and keeps its own failed Dispatches
/// up to the per-second cap (SEAM-18 §3.14).
static SAMPLER: Sampler = Sampler::new();

/// Whole seconds since the first span decision (the caps' clock).
fn now_s() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_secs()
}

/// Whether the Dispatch on `env`, answered with `answer`, is recorded: the root sampled it or development forces it,
/// or it failed and the second's error cap has room. A malformed trace counts as unsampled.
pub(crate) fn keep(env: &proto::Envelope, answer: &proto::ResponseEnvelope) -> bool {
    let flags =
        TraceContext::decode(&env.trace).map_or_else(|_| TraceFlags::default(), |t| t.flags);
    let failed = RpcStatus::from_wire(answer.status) != Some(RpcStatus::Ok);
    SAMPLER.keep(flags, failed, now_s())
}

/// One span line (no newline) for the Dispatch on `env`, answered with `answer` after `duration_ns`.
pub(crate) fn line(
    env: &proto::Envelope,
    op: &'static str,
    start_unix_ns: u64,
    duration_ns: u64,
    span_id: Option<[u8; 8]>,
    answer: &proto::ResponseEnvelope,
) -> String {
    let (request, trace, parent) = ids(env);
    let span = span_id.map_or_else(|| "invalid".to_owned(), |b| hex(&b));
    let status = RpcStatus::from_wire(answer.status).map_or("unknown", RpcStatus::name);
    let mut s = format!(
        "{{\"schema\":\"{SCHEMA}\",\"svc\":\"storage\",\"request_id\":\"{request}\",\"trace_id\":\"{trace}\",\
         \"parent_span_id\":\"{parent}\",\"span_id\":\"{span}\",\"op\":\"{op}\",\"start_unix_ns\":{start_unix_ns},\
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

/// The request ID text, the trace ID and the lb's span ID (hex) of `env`, each `invalid` when malformed.
fn ids(env: &proto::Envelope) -> (String, String, String) {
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
    (request, trace, parent)
}

/// The provider call classes one Dispatch may record (module doc); a further class is not recorded. A committed PUT
/// records ten (view, guards, admit, the W1 quota step, body, the writes, the permit wait, the permit view, publish,
/// and the release on the paths that release), so 13 leaves room, also for a gated PUT's two hook lines (`put.admit`,
/// `object.pre-publish`).
#[cfg(not(feature = "bed-config-source"))]
pub(crate) const CHILD_OPS: usize = 13;
/// A bed build: 13, plus the four [`ViewSplit`] lines of the Dispatch's view and the four of a GET's resolve (a gated
/// PUT then records 16, a GET at most 13), plus the four drive lines of a PUT's writes (D36 #110 follow-up:
/// `drive.admit`, `drive.queue`, `drive.run`, `drive.inline`, from `crate::drives`).
#[cfg(feature = "bed-config-source")]
pub(crate) const CHILD_OPS: usize = 25;

/// One provider call class of a Dispatch, its calls folded (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Child {
    pub(crate) op: &'static str,
    pub(crate) start_unix_ns: u64,
    pub(crate) duration_ns: u64,
    pub(crate) calls: u32,
    pub(crate) failed: u32,
    /// The `ext.hook` attributes (SEAM-18 §3.14), only on that class's line.
    pub(crate) ext: Option<HookSpan>,
    /// The one other attribute a class may carry (S2.10 c, module doc): `exec.admit`'s policy generation,
    /// `kernel.quota.reserve`'s outcome. A fold keeps the first call's.
    pub(crate) attr: Option<SpanAttr>,
}

/// What an `ext.hook` line names besides its timing (WP-D1-07 task 6; SEAM-18 §3.14): the hook, the release digest of
/// the package that answered it, the mode and the outcome (`continue`, or the registered code it refused with). Never
/// the request's metadata, key or bucket (INV-TEL-09, INV-TEL-10). `binding_generation` is the generation of the
/// bucket's own `PluginBinding` the gate ran under (S4.23's bound path; S3.7 gap 1), and `null` only where no binding
/// is known at the call: the development gate's interim list, an unbound bucket, a delivery off any binding.
/// `receipt` and `release` (S3.7, WP-D2-07 task 1: receipt mint and release decision) are `object.pre-publish`'s only:
/// whether the gate's processing receipt was minted by this call or reused, and the kernel's release decision on it
/// (a [`ReleaseState`](nv_stx_types::processing::ReleaseState) name); each is left out of the line when the call took
/// no such step (another hook, no receipt book, a refused or skipped answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HookSpan {
    pub(crate) hook: &'static str,
    pub(crate) package: [u8; 32],
    pub(crate) mode: &'static str,
    pub(crate) outcome: &'static str,
    pub(crate) binding_generation: Option<u64>,
    pub(crate) receipt: Option<&'static str>,
    pub(crate) release: Option<&'static str>,
}

impl HookSpan {
    /// The `binding_generation` member's JSON value: the decimal generation, or `null` when unknown.
    fn generation_json(&self) -> String {
        self.binding_generation
            .map_or_else(|| "null".to_owned(), |g| g.to_string())
    }

    /// The `receipt` and `release` members (`,"receipt":"…","release":"…"`), each only when the call took that step.
    fn processing_json(&self) -> String {
        let mut o = String::new();
        if let Some(r) = self.receipt {
            o.push_str(",\"receipt\":\"");
            o.push_str(r);
            o.push('"');
        }
        if let Some(r) = self.release {
            o.push_str(",\"release\":\"");
            o.push_str(r);
            o.push('"');
        }
        o
    }
}

/// The class of a hook call's line.
pub(crate) const EXT_HOOK: &str = "ext.hook";

/// The job lease a committed-feed delivery ran under (S3.7, WP-D2-07 task 4: audit provenance names the job and the
/// lease): the job's ID, the lease's fence and the attempt it was granted for. IDs and counters only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JobSpan {
    pub(crate) job: nv_stx_types::id::JobId,
    pub(crate) fence: u64,
    pub(crate) attempt: u32,
}

/// What a committed-feed delivery's `ext.hook` line names besides its hook (S3.7): the delivered version (the join to
/// its PUT's publication line, [`SpanAttr::VersionGeneration`]) and, for a delivery run as a job, its lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Delivered {
    pub(crate) version: [u8; 16],
    pub(crate) job: Option<JobSpan>,
}

thread_local! {
    /// The open Dispatch's provider calls on this thread; `None` outside a Dispatch.
    static OPEN: RefCell<Option<Vec<Child>>> = const { RefCell::new(None) };
}

/// What a write's background publication names on its span line (S2.10 b1, WP-D1-10; SEAM-18 §3.14 "publication"): a
/// one-sync PUT, part or Complete is answered after its records are durable and published later on a publisher thread
/// (`bench_ack`), which has no open collector, so its commit used to leave no span and an explanation could not tell
/// `confirmed` from `uncommitted`. The Dispatch's thread captures this at [`super::bench_ack::BenchPut::start`] from
/// [`publish_parent`]; the publisher writes one line under the Dispatch's span. Only raw IDs and the sink are held:
/// nothing is formatted on the request path.
#[derive(Debug, Clone)]
pub(crate) struct PublishSpan {
    sink: Arc<ExecSpans>,
    request: Option<RequestId>,
    trace: Option<[u8; 16]>,
    parent: [u8; 8],
}

thread_local! {
    /// The open write Dispatch's [`PublishSpan`] on this thread; `None` outside one, or when spans are off.
    static PUBLISH: RefCell<Option<PublishSpan>> = const { RefCell::new(None) };
}

impl PublishSpan {
    /// The publication parent of the Dispatch on `env`, whose own span is `parent`, recorded into `sink`.
    pub(crate) fn new(sink: &Arc<ExecSpans>, env: &proto::Envelope, parent: [u8; 8]) -> Self {
        Self {
            sink: Arc::clone(sink),
            request: env
                .ids
                .as_ref()
                .and_then(|ids| <[u8; 16]>::try_from(ids.request_id.as_slice()).ok())
                .and_then(|b| RequestId::from_bytes(b).ok()),
            trace: TraceContext::decode(&env.trace).ok().map(|t| t.trace_id),
            parent,
        }
    }

    /// The line (no newline) of a publication `op` that started at `start_unix_ns` and took `duration_ns`;
    /// `version` is the committed version's InternalGenerationId (S3.7: [`SpanAttr::VersionGeneration`], the join to
    /// its `object.committed` deliveries), `None` for a part's commit.
    pub(crate) fn line(
        &self,
        op: &'static str,
        start_unix_ns: u64,
        duration_ns: u64,
        ok: bool,
        version: Option<[u8; 16]>,
    ) -> String {
        let request = self
            .request
            .map_or_else(|| "invalid".to_owned(), |r| r.to_text());
        let trace = self.trace.map_or_else(|| "invalid".to_owned(), |t| hex(&t));
        let mut attr = String::new();
        if let Some(g) = version {
            SpanAttr::VersionGeneration(g).push_json(&mut attr);
        }
        // every value is a catalogue name, the request ID's text, a number or hex, so none needs JSON escaping
        format!(
            "{{\"schema\":\"{SCHEMA}\",\"svc\":\"storage\",\"request_id\":\"{request}\",\"trace_id\":\"{trace}\",\
             \"parent_span_id\":\"{}\",\"op\":\"{op}\",\"start_unix_ns\":{start_unix_ns},\"duration_ns\":{duration_ns},\
             \"calls\":1,\"failed\":{},\"status\":\"{}\"{attr}}}",
            hex(&self.parent),
            u8::from(!ok),
            if ok { "OK" } else { "FAILED" }
        )
    }

    /// Records the publication `op` (publisher thread): nothing is formatted when spans are off.
    pub(crate) fn record(
        &self,
        op: &'static str,
        start_unix_ns: u64,
        duration_ns: u64,
        ok: bool,
        version: Option<[u8; 16]>,
    ) {
        if self.sink.attached() {
            self.sink
                .record(&self.line(op, start_unix_ns, duration_ns, ok, version));
        }
    }
}

/// Sets (or clears) this thread's open write Dispatch's publication parent.
pub(crate) fn set_publish_parent(p: Option<PublishSpan>) {
    PUBLISH.with(|c| *c.borrow_mut() = p);
}

/// The open write Dispatch's publication parent on this thread, for a publication that runs after the answer.
pub(crate) fn publish_parent() -> Option<PublishSpan> {
    PUBLISH.with(|c| c.borrow().clone())
}

/// Opens this thread's collector for one Dispatch (a collector a panicked Dispatch left open is replaced).
pub(crate) fn open() {
    OPEN.with(|o| *o.borrow_mut() = Some(Vec::new()));
}

/// Closes this thread's collector and returns what the Dispatch recorded.
pub(crate) fn close() -> Vec<Child> {
    OPEN.with(|o| o.borrow_mut().take().unwrap_or_default())
}

/// Runs `op` on this thread (one a Dispatch handed its work to) with its own collector, and returns its result with the
/// provider calls it made, for [`fold_back`] on the Dispatch's thread (WP-D2-02: a Complete's pre-publish gate runs off
/// the session thread, and its `ext.hook` line was lost).
pub(crate) fn collect<T>(op: impl FnOnce() -> T) -> (T, Vec<Child>) {
    open();
    let out = op();
    (out, close())
}

/// Runs `op` on this thread with `held` as its collector in place of the open Dispatch's, swapped back after: the calls
/// `op` makes gather in `held`, for a [`fold_back`] later, as [`collect`]'s do on a thread of their own (S6.28 fix A: a
/// PUT body ingested on the session's thread keeps the ingest thread's collector). `op` must not unwind (its caller
/// catches a panic inside it), or the Dispatch's collector is not swapped back.
pub(crate) fn collect_into<T>(held: &mut Vec<Child>, op: impl FnOnce() -> T) -> T {
    let outer = OPEN.with(|o| o.borrow_mut().replace(std::mem::take(held)));
    let out = op();
    *held = OPEN
        .with(|o| std::mem::replace(&mut *o.borrow_mut(), outer))
        .unwrap_or_default();
    out
}

/// Merges what [`collect`] gathered into this thread's open Dispatch and returns the operation's result.
pub(crate) fn fold_back<T>((out, calls): (T, Vec<Child>)) -> T {
    calls.into_iter().for_each(merge);
    out
}

/// The bed system clock in nanoseconds (a bed build only): every span line's `start_unix_ns`, the
/// Dispatch's and its children's, so the phases of one Dispatch can be ordered and the gaps between them measured (the
/// XO's order of 7 November 2026; a millisecond start hid 1.7 ms of every 64 KiB c1 PUT).
#[cfg(feature = "bed-config-source")]
#[allow(
    clippy::disallowed_methods,
    reason = "the bed span line's start is the producer's wall clock, informational like SEAM-18 §3.4 `ts` (spool.rs); SEAM-06 TrustedTime is not wired to the spans"
)]
pub(crate) fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// A product build (P3b-2 S2/S4): no span is ever written (no spool), so no wall clock is read: always 0.
#[cfg(not(feature = "bed-config-source"))]
pub(crate) fn now_unix_ns() -> u64 {
    0
}

/// Times one provider call; [`Timer::end`] records it in the open Dispatch's collector, if any.
#[derive(Debug)]
pub(crate) struct Timer {
    start_unix_ns: u64,
    started: Instant,
}

impl Timer {
    pub(crate) fn start() -> Self {
        Self {
            start_unix_ns: now_unix_ns(),
            started: Instant::now(),
        }
    }

    pub(crate) fn end(self, op: &'static str, ok: bool) {
        let mut c = Child::new(op);
        c.add(self, ok);
        merge(c);
    }

    /// [`Timer::end`] with the class's one attribute (S2.10 c; `None` writes none).
    pub(crate) fn end_with(self, op: &'static str, ok: bool, attr: Option<SpanAttr>) {
        let mut c = Child::new(op);
        c.add(self, ok);
        c.attr = attr;
        merge(c);
    }

    /// Records one hook call as its hook's `ext.hook` line in the Dispatch; `allowed` is whether the gate let the
    /// request through (`put.admit`'s `continue`, `object.pre-publish`'s `publish`), and a refusal counts as `failed`
    /// with the cause in the outcome.
    pub(crate) fn end_hook(self, hook: HookSpan, allowed: bool) {
        let mut c = Child::new(EXT_HOOK);
        c.add(self, allowed);
        c.ext = Some(hook);
        merge(c);
    }
}

impl Child {
    /// An empty fold of class `op`, for calls made off the Dispatch's thread (the PUT's ingest thread), handed back
    /// with [`merge`] on that thread.
    pub(crate) fn new(op: &'static str) -> Self {
        Self {
            op,
            start_unix_ns: 0,
            duration_ns: 0,
            calls: 0,
            failed: 0,
            ext: None,
            attr: None,
        }
    }

    /// Folds one timed call in.
    pub(crate) fn add(&mut self, t: Timer, ok: bool) {
        let took = u64::try_from(t.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        if self.calls == 0 {
            self.start_unix_ns = t.start_unix_ns;
        }
        self.calls = self.calls.saturating_add(1);
        self.duration_ns = self.duration_ns.saturating_add(took);
        self.failed = self.failed.saturating_add(u32::from(!ok));
    }
}

/// Records one call of class `op` that took `took` on another thread (a drive worker's queue wait or run, D36 #110
/// follow-up), in this thread's open Dispatch like [`Timer::end`]; it started `took` before now. Measurement only.
pub(crate) fn record_elapsed(op: &'static str, took: std::time::Duration, ok: bool) {
    let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
    let mut c = Child::new(op);
    c.start_unix_ns = now_unix_ns().saturating_sub(took);
    c.duration_ns = took;
    c.calls = 1;
    c.failed = u32::from(!ok);
    merge(c);
}

/// Merges a fold into this thread's open Dispatch, if any: into its class's line, or a new line while fewer than
/// [`CHILD_OPS`] classes are held. An empty fold records nothing. Each hook is its own `ext.hook` line (WP-D2-02: a
/// PUT's `object.pre-publish` folded into its `put.admit` line hid the second hook's name and outcome).
pub(crate) fn merge(c: Child) {
    if c.calls == 0 {
        return;
    }
    let hook = c.ext.map(|e| e.hook);
    OPEN.with(|o| {
        let mut g = o.borrow_mut();
        let Some(v) = g.as_mut() else { return };
        if let Some(have) = v
            .iter_mut()
            .find(|h| h.op == c.op && h.ext.map(|e| e.hook) == hook)
        {
            have.calls = have.calls.saturating_add(c.calls);
            have.duration_ns = have.duration_ns.saturating_add(c.duration_ns);
            have.failed = have.failed.saturating_add(c.failed);
            if have.attr.is_none() {
                have.attr = c.attr;
            }
        } else if v.len() < CHILD_OPS {
            v.push(c);
        }
    });
}

/// The view split's classes (module doc, "View split").
#[cfg(feature = "bed-config-source")]
pub(crate) const VIEW_SCHED: &str = "cp019.view.sched";
#[cfg(feature = "bed-config-source")]
pub(crate) const VIEW_TIKV: &str = "cp019.view.tikv";
#[cfg(feature = "bed-config-source")]
pub(crate) const VIEW_WAKE: &str = "cp019.view.wake";
#[cfg(feature = "bed-config-source")]
pub(crate) const VIEW_POLL: &str = "cp019.view.poll";

/// The resolve split's classes (module doc, "View split": the same partition of the GET's `cp019.resolve`).
#[cfg(feature = "bed-config-source")]
pub(crate) const RESOLVE_SCHED: &str = "cp019.resolve.sched";
#[cfg(feature = "bed-config-source")]
pub(crate) const RESOLVE_TIKV: &str = "cp019.resolve.tikv";
#[cfg(feature = "bed-config-source")]
pub(crate) const RESOLVE_WAKE: &str = "cp019.resolve.wake";
#[cfg(feature = "bed-config-source")]
pub(crate) const RESOLVE_POLL: &str = "cp019.resolve.poll";

/// A product build: no split, the view read is `block_on` alone and nothing more is recorded.
#[cfg(not(feature = "bed-config-source"))]
#[derive(Debug)]
pub(crate) struct ViewSplit;

#[cfg(not(feature = "bed-config-source"))]
impl ViewSplit {
    #[inline]
    pub(crate) fn start(_attached: bool) -> Self {
        Self
    }

    #[inline]
    pub(crate) fn start_resolve(_attached: bool) -> Self {
        Self
    }

    #[inline]
    pub(crate) fn block_on<F: std::future::Future>(
        &mut self,
        rt: &tokio::runtime::Handle,
        read: F,
    ) -> F::Output {
        rt.block_on(read)
    }

    #[inline]
    pub(crate) fn end(self, _ok: bool) {}
}

/// The view split (module doc): how one view read's `block_on` divided its time, recorded only when spans are attached.
#[cfg(feature = "bed-config-source")]
#[derive(Debug)]
pub(crate) struct ViewSplit {
    on: bool,
    names: [&'static str; 4],
    split: Option<split::Split>,
}

#[cfg(feature = "bed-config-source")]
impl ViewSplit {
    /// A split of a view (`cp019.view.*`) that measures only when `attached` (a bed with no span sink pays nothing).
    pub(crate) fn start(attached: bool) -> Self {
        Self {
            on: attached,
            names: [VIEW_SCHED, VIEW_TIKV, VIEW_WAKE, VIEW_POLL],
            split: None,
        }
    }

    /// The same split of a GET's resolve (`cp019.resolve.*`; S5.13 v2, the XO's order of 12 November 2026).
    pub(crate) fn start_resolve(attached: bool) -> Self {
        Self {
            on: attached,
            names: [RESOLVE_SCHED, RESOLVE_TIKV, RESOLVE_WAKE, RESOLVE_POLL],
            split: None,
        }
    }

    /// `rt.block_on(read)`, timed: the clock starts here, just before the first `block_on`; a later one (a GET's resolve
    /// continued off the session's thread after its inline slice) adds to the same split.
    pub(crate) fn block_on<F: std::future::Future>(
        &mut self,
        rt: &tokio::runtime::Handle,
        read: F,
    ) -> F::Output {
        if !self.on {
            return rt.block_on(read);
        }
        let names = self.names;
        let s = self.split.get_or_insert_with(|| split::Split::new(names));
        let mut read = std::pin::pin!(read);
        rt.block_on(split::Timed {
            inner: read.as_mut(),
            split: s,
        })
    }

    /// Records the split's lines in the open Dispatch (after the view's own `cp019.view` line); a failed view's lines
    /// say `failed` 1.
    pub(crate) fn end(self, ok: bool) {
        if let Some(s) = self.split {
            s.record(ok);
        }
    }
}

#[cfg(feature = "bed-config-source")]
mod split {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Instant;

    use super::{Child, merge, now_unix_ns};

    fn ns_since(base: Instant) -> u64 {
        u64::try_from(base.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// One class's intervals: the first one's offset from the split's start, their summed length and their count.
    #[derive(Debug, Default)]
    struct Acc {
        first: Option<u64>,
        ns: u64,
        calls: u32,
    }

    impl Acc {
        fn add(&mut self, from: u64, to: u64) {
            self.first.get_or_insert(from);
            self.ns = self.ns.saturating_add(to.saturating_sub(from));
            self.calls = self.calls.saturating_add(1);
        }
    }

    /// The first wake since the last poll began, in ns since `base` plus one (0: none yet).
    #[derive(Debug)]
    struct Clock {
        base: Instant,
        woken: AtomicU64,
    }

    /// The runtime's waker, wrapped to note the first wake on whichever thread calls it.
    struct Noting {
        clock: Arc<Clock>,
        inner: Waker,
    }

    impl Wake for Noting {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let at = ns_since(self.clock.base).saturating_add(1);
            let _ = self
                .clock
                .woken
                .compare_exchange(0, at, Ordering::AcqRel, Ordering::Acquire);
            self.inner.wake_by_ref();
        }
    }

    #[derive(Debug)]
    pub(super) struct Split {
        /// The four classes' names: sched, tikv, wake, poll.
        names: [&'static str; 4],
        start_unix_ns: u64,
        clock: Arc<Clock>,
        /// The runtime's waker and its wrap, rebuilt only when the runtime hands a different one.
        waker: Option<(Waker, Waker)>,
        /// When the last poll returned `Pending`.
        pending_at: Option<u64>,
        sched: Acc,
        tikv: Acc,
        wake: Acc,
        poll: Acc,
    }

    impl Split {
        pub(super) fn new(names: [&'static str; 4]) -> Self {
            Self {
                names,
                start_unix_ns: now_unix_ns(),
                clock: Arc::new(Clock {
                    base: Instant::now(),
                    woken: AtomicU64::new(0),
                }),
                waker: None,
                pending_at: None,
                sched: Acc::default(),
                tikv: Acc::default(),
                wake: Acc::default(),
                poll: Acc::default(),
            }
        }

        fn now(&self) -> u64 {
            ns_since(self.clock.base)
        }

        /// A poll begins at `at`: the first ends `sched`; a later one ends one suspension, split at its first wake into
        /// the wait for it (`tikv`) and the wake-up's latency (`wake`). A wake during the previous poll (before its
        /// `Pending`) waited for nothing; a poll with no wake noted (spurious) counts as still waiting.
        fn polled(&mut self, at: u64) {
            let woke = self.clock.woken.swap(0, Ordering::AcqRel);
            match self.pending_at.take() {
                None if self.poll.calls == 0 => self.sched.add(0, at),
                None => {}
                Some(p) => {
                    let w = woke.checked_sub(1).map_or(at, |w| w.clamp(p, at.max(p)));
                    self.tikv.add(p, w);
                    self.wake.add(w, at);
                }
            }
        }

        fn waker(&mut self, cx: &Waker) -> Waker {
            match &self.waker {
                Some((inner, wrapped)) if inner.will_wake(cx) => wrapped.clone(),
                _ => {
                    let wrapped = Waker::from(Arc::new(Noting {
                        clock: Arc::clone(&self.clock),
                        inner: cx.clone(),
                    }));
                    self.waker = Some((cx.clone(), wrapped.clone()));
                    wrapped
                }
            }
        }

        pub(super) fn record(self, ok: bool) {
            let [sched, tikv, wake, poll] = self.names;
            for (op, acc) in [
                (sched, self.sched),
                (tikv, self.tikv),
                (wake, self.wake),
                (poll, self.poll),
            ] {
                merge(Child {
                    op,
                    start_unix_ns: self.start_unix_ns.saturating_add(acc.first.unwrap_or(0)),
                    duration_ns: acc.ns,
                    calls: acc.calls,
                    failed: u32::from(!ok && acc.calls > 0),
                    ext: None,
                    attr: None,
                });
            }
        }
    }

    /// The view read, polled through the noting waker.
    pub(super) struct Timed<'a, F> {
        pub(super) inner: Pin<&'a mut F>,
        pub(super) split: &'a mut Split,
    }

    impl<F: Future> Future for Timed<'_, F> {
        type Output = F::Output;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
            let this = self.get_mut();
            let at = this.split.now();
            this.split.polled(at);
            let waker = this.split.waker(cx.waker());
            let out = this.inner.as_mut().poll(&mut Context::from_waker(&waker));
            let done = this.split.now();
            this.split.poll.add(at, done);
            if out.is_pending() {
                this.split.pending_at = Some(done);
            }
            out
        }
    }
}

/// A fresh span ID for a Dispatch: 8 random non-zero bytes, `None` when the CSPRNG fails (no child is then written).
pub(crate) fn span_id() -> Option<[u8; 8]> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 8];
    SystemRandom::new().fill(&mut b).ok()?;
    (b != [0u8; 8]).then_some(b)
}

/// One child line (no newline): the provider class `c` of the Dispatch on `env` whose span is `parent`.
pub(crate) fn child_line(env: &proto::Envelope, parent: [u8; 8], c: &Child) -> String {
    let (request, trace, _) = ids(env);
    // every ext value is a catalogue name, a registered code name or hex, so none needs JSON escaping
    let ext = c.ext.map_or(String::new(), |h| {
        format!(
            ",\"ext\":{{\"hook\":\"{}\",\"package_digest\":\"{}\",\"binding_generation\":{},\"mode\":\"{}\",\
             \"outcome\":\"{}\"{}}}",
            h.hook,
            hex(&h.package),
            h.generation_json(),
            h.mode,
            h.outcome,
            h.processing_json()
        )
    });
    let mut attr = String::new();
    if let Some(a) = c.attr {
        a.push_json(&mut attr);
    }
    format!(
        "{{\"schema\":\"{SCHEMA}\",\"svc\":\"storage\",\"request_id\":\"{request}\",\"trace_id\":\"{trace}\",\
         \"parent_span_id\":\"{}\",\"op\":\"{}\",\"start_unix_ns\":{},\"duration_ns\":{},\"calls\":{},\
         \"failed\":{},\"status\":\"{}\"{ext}{attr}}}",
        hex(&parent),
        c.op,
        c.start_unix_ns,
        c.duration_ns,
        c.calls,
        c.failed,
        if c.failed == 0 { "OK" } else { "FAILED" }
    )
}

/// One `ext.hook` root line (no newline) for a hook call made off any Dispatch (WP-D1-07 task 6, slice 2; SEAM-18
/// §3.14): an `object.committed` delivery runs on the feed's own thread after its PUT was answered, so there is no
/// request, trace or parent span to name. It carries its own random `span_id` and the dispatch's `correlation`, the
/// publication's `CommitId` in hex (SEAM-20 `ReconcileRef::Operation`), never a key, bucket or metadata value.
pub(crate) fn hook_line(
    span_id: [u8; 8],
    correlation: u128,
    start_unix_ns: u64,
    duration_ns: u64,
    ok: bool,
    h: &HookSpan,
    delivered: Option<&Delivered>,
) -> String {
    // S3.7: the delivered version's InternalGenerationId, the join `development explain` uses to list a PUT's
    // deliveries (this line names no request or trace), and the job lease it ran under, inside `ext`
    let (mut attr, mut job) = (String::new(), String::new());
    if let Some(d) = delivered {
        SpanAttr::VersionGeneration(d.version).push_json(&mut attr);
        if let Some(j) = d.job {
            // a JobId's text is `jb_` and Crockford base32, so it needs no JSON escaping
            job = format!(
                ",\"job_id\":\"{}\",\"lease_fence\":{},\"attempt\":{}",
                j.job.to_text(),
                j.fence,
                j.attempt
            );
        }
    }
    // every value is a catalogue name, a registered code name, a number or hex, so none needs JSON escaping
    format!(
        "{{\"schema\":\"{SCHEMA}\",\"svc\":\"storage\",\"span_id\":\"{}\",\"op\":\"{EXT_HOOK}\",\
         \"start_unix_ns\":{start_unix_ns},\"duration_ns\":{duration_ns},\"calls\":1,\"failed\":{},\"status\":\"{}\",\
         \"correlation\":\"{correlation:032x}\"{attr},\"ext\":{{\"hook\":\"{}\",\"package_digest\":\"{}\",\
         \"binding_generation\":{},\"mode\":\"{}\",\"outcome\":\"{}\"{job}}}}}",
        hex(&span_id),
        u8::from(!ok),
        if ok { "OK" } else { "FAILED" },
        h.hook,
        hex(&h.package),
        h.generation_json(),
        h.mode,
        h.outcome
    )
}

/// The class prefix of a job lease step's line ([`job_line`]).
pub(crate) const EXT_JOB: &str = "ext.job.";

/// One step a job took under its lease (S3.7, WP-D2-07 task 1: lease, checkpoint and output proposal spans), as
/// [`job_line`] writes it: the step (`lease`, `heartbeat`, `checkpoint`, `output`, `finish`), who asked for it (the
/// feed itself, or the job's worker through its channel lease), and, on a refusal, the registered code name it was
/// refused with. Catalogue names and code names only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JobStepSpan {
    pub(crate) step: &'static str,
    pub(crate) by: &'static str,
    pub(crate) code: Option<&'static str>,
}

/// One job lease step's root line (no newline; S3.7, WP-D2-07 task 1): op `ext.job.<step>`, timed, under no request
/// or trace (the job runs on the committed feed's thread, as its delivery line does), naming the delivered version
/// (the join to the PUT that published it) and, in `job`, the job, the lease's fence and attempt and who asked. IDs,
/// counters and names only: never a key, bucket or metadata value (INV-TEL-09, INV-TEL-10).
#[allow(clippy::too_many_arguments)]
pub(crate) fn job_line(
    span_id: [u8; 8],
    correlation: u128,
    start_unix_ns: u64,
    duration_ns: u64,
    ok: bool,
    s: JobStepSpan,
    version: [u8; 16],
    job: JobSpan,
) -> String {
    let mut attr = String::new();
    SpanAttr::VersionGeneration(version).push_json(&mut attr);
    // a code name matches `[A-Z][A-Z0-9_]*`, so it needs no JSON escaping
    let code = s
        .code
        .map_or(String::new(), |c| format!(",\"code\":\"{c}\""));
    // a JobId's text is `jb_` and Crockford base32: no JSON escaping
    format!(
        "{{\"schema\":\"{SCHEMA}\",\"svc\":\"storage\",\"span_id\":\"{}\",\"op\":\"{EXT_JOB}{}\",\
         \"start_unix_ns\":{start_unix_ns},\"duration_ns\":{duration_ns},\"calls\":1,\"failed\":{},\"status\":\"{}\"\
         {code},\"correlation\":\"{correlation:032x}\"{attr},\"job\":{{\"job_id\":\"{}\",\"lease_fence\":{},\
         \"attempt\":{},\"by\":\"{}\"}}}}",
        hex(&span_id),
        s.step,
        u8::from(!ok),
        if ok { "OK" } else { "FAILED" },
        job.job.to_text(),
        job.fence,
        job.attempt,
        s.by
    )
}

/// The Dispatch's span line followed by its child lines (`children` only under a span ID), newline-separated with no
/// trailing newline, for one [`ExecSpans::record`]: one lock and one write per Dispatch instead of one per line (x86
/// attribution, 7 November 2026: the per-line writes were 1.7 % of storage CPU at 64 KiB PUT c32), and a Dispatch's
/// lines are never interleaved with another's.
pub(crate) fn dispatch_lines(
    env: &proto::Envelope,
    op: &'static str,
    start_unix_ns: u64,
    duration_ns: u64,
    span_id: Option<[u8; 8]>,
    answer: &proto::ResponseEnvelope,
    children: &[Child],
) -> String {
    let mut s = line(env, op, start_unix_ns, duration_ns, span_id, answer);
    if let Some(span) = span_id {
        for c in children {
            s.push('\n');
            s.push_str(&child_line(env, span, c));
        }
    }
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

/// The `op` of a META call's span: the lb's child class name for its method.
pub(crate) fn meta_op(method: u32) -> &'static str {
    use nv_stx_rpc::meta::method;
    match method {
        method::RESOLVE_READ => "meta.resolve_read",
        method::LOOKUP_CREDENTIAL => "meta.lookup_credential",
        method::READ_POLICY_STATE => "meta.read_policy_state",
        method::LIST_OBJECTS => "meta.list_objects",
        method::LIST_BUCKETS => "meta.list_buckets",
        method::LIST_UPLOADS => "meta.list_uploads",
        method::LIST_PARTS => "meta.list_parts",
        method::READ_CLUSTER_MEMBERSHIP => "meta.read_cluster_membership",
        _ => "meta.unknown",
    }
}

/// One META call's span (module doc), from its hand-off to the host to its answer.
#[derive(Debug)]
pub(crate) struct MetaSpan {
    /// The call's envelope IDs and trace only (never its body).
    env: proto::Envelope,
    op: &'static str,
    timer: Timer,
}

impl MetaSpan {
    /// Starts the span of the META call on `env` (taken: its IDs and trace, never its body).
    pub(crate) fn begin(env: &proto::Envelope) -> Self {
        Self {
            env: proto::Envelope {
                ids: env.ids.clone(),
                trace: env.trace.clone(),
                ..proto::Envelope::default()
            },
            op: meta_op(env.method),
            timer: Timer::start(),
        }
    }

    /// Ends the span: queues its line on `sink` if the trace is kept (sampled, forced, or a failure within the error
    /// cap), failed unless `ok`.
    pub(crate) fn end(self, sink: &ExecSpans, ok: bool) {
        if !sink.attached() {
            return;
        }
        let trace = TraceContext::decode(&self.env.trace).ok();
        let flags = trace.map_or_else(TraceFlags::default, |t| t.flags);
        if !SAMPLER.keep(flags, !ok, now_s()) {
            return;
        }
        let mut c = Child::new(self.op);
        c.add(self.timer, ok);
        let parent = trace.map_or([0; 8], |t| t.parent_span_id);
        sink.record(&child_line(&self.env, parent, &c));
    }
}

/// The span sink: unattached until the pool is hosted, then a bounded spool file behind its writer thread (D36: the
/// serving thread only queues the line; a full queue drops it and counts it, SEAM-18 INV-TEL-36).
#[derive(Debug, Default)]
pub(crate) struct ExecSpans {
    #[cfg(feature = "bed-config-source")]
    writer: OnceLock<LineWriter>,
}

/// A product build: never attached, so nothing is formatted or written.
#[cfg(not(feature = "bed-config-source"))]
impl ExecSpans {
    pub(crate) fn attached(&self) -> bool {
        false
    }

    pub(crate) fn record(&self, _line: &str) {}
}

#[cfg(feature = "bed-config-source")]
impl ExecSpans {
    /// Opens the span file in the spool of the pool at `mount`, rotating at `cap` bytes ([`SPAN_FILE_CAP`] unless the
    /// bed's `[metadata] bed_span_spool_mib` sets it). A failure is logged and spans stay off.
    pub(crate) fn attach(&self, mount: &Path, cap: u64) {
        let started = SpoolFile::open(&spool_dir(mount), SPAN_FILE, cap)
            .and_then(|f| LineWriter::start("nvstx-spool-span", f, QUEUE_LINES, Lines::Spans));
        match started {
            Ok(w) => {
                if self.writer.set(w).is_ok() {
                    tracing::info!(file = ?spool_dir(mount).join(SPAN_FILE), "storage: exec spans to the spool");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "storage: the span spool cannot be opened; Dispatches are served without spans");
            }
        }
    }

    /// Whether spans are recorded at all (before attach, or never on a production build, nothing is formatted).
    pub(crate) fn attached(&self) -> bool {
        self.writer.get().is_some()
    }

    /// Queues one line without waiting; a full queue drops it (counted), and after a write error spans are off.
    pub(crate) fn record(&self, line: &str) {
        let Some(w) = self.writer.get() else { return };
        let mut l = Vec::with_capacity(line.len() + 1);
        l.extend_from_slice(line.as_bytes());
        l.push(b'\n');
        let _ = w.send(l);
    }

    /// Waits until the queued lines are written (tests only).
    #[cfg(test)]
    pub(crate) fn sync(&self) {
        if let Some(w) = self.writer.get() {
            w.sync();
        }
    }
}

// the spool and the span clock are the bed's
#[cfg(all(test, feature = "bed-config-source"))]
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

    /// S2.10 b1: a background publication's line names the Dispatch's request and trace and sits under its span (the
    /// parent captured on the Dispatch's thread), and the thread-local is cleared after the Dispatch.
    #[test]
    fn a_publication_line_sits_under_its_dispatch_span() {
        let env = envelope(*rid().as_bytes());
        let sink = Arc::new(ExecSpans::default());
        set_publish_parent(Some(PublishSpan::new(&sink, &env, [0x5a; 8])));
        let p = publish_parent().unwrap();
        set_publish_parent(None);
        assert!(publish_parent().is_none());
        let l = p.line("cp019.publish", 1_000, 20, true, Some([0x3c; 16]));
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["schema"], "nv-stx.span.v1");
        assert_eq!(v["request_id"], rid().to_text());
        assert_eq!(v["trace_id"], "ab".repeat(16));
        assert_eq!(v["parent_span_id"], "5a".repeat(8));
        assert_eq!(v["op"], "cp019.publish");
        assert_eq!(
            (v["calls"].as_u64(), v["failed"].as_u64()),
            (Some(1), Some(0))
        );
        // S3.7: the committed version, the join to its object.committed deliveries; a part's commit names none
        assert_eq!(v["version_generation"], "3c".repeat(16));
        let f: serde_json::Value =
            serde_json::from_str(&p.line("cp019.publish", 1, 1, false, None)).unwrap();
        assert_eq!(
            (f["status"].as_str(), f["failed"].as_u64()),
            (Some("FAILED"), Some(1))
        );
        assert!(f.get("version_generation").is_none());
    }

    /// S3.7 (WP-D2-07 task 1): a job lease step's line names the step, the job, its lease, who asked and the version,
    /// under no request; a refused step names its code, and a granted one none.
    #[test]
    fn a_job_step_line_names_its_lease_and_a_refusal_its_code() {
        let job: nv_stx_types::id::JobId = format!("jb_{}1", "0".repeat(25)).parse().unwrap();
        let line = |ok: bool, code: Option<&'static str>| {
            let l = job_line(
                [0x77; 8],
                0x31,
                5,
                9,
                ok,
                JobStepSpan {
                    step: "checkpoint",
                    by: "worker",
                    code,
                },
                [0x41; 16],
                JobSpan {
                    job,
                    fence: 3,
                    attempt: 2,
                },
            );
            serde_json::from_str::<serde_json::Value>(&l).unwrap_or_else(|e| panic!("{e}: {l}"))
        };
        let v = line(false, Some("EXT_LEASE_FENCED"));
        assert_eq!(v["op"], "ext.job.checkpoint");
        assert_eq!(
            (v["status"].as_str(), v["failed"].as_u64()),
            (Some("FAILED"), Some(1))
        );
        assert_eq!(v["code"], "EXT_LEASE_FENCED");
        assert_eq!(v["version_generation"], "41".repeat(16));
        assert_eq!(v["job"]["job_id"], job.to_text());
        assert_eq!(
            (
                v["job"]["lease_fence"].as_u64(),
                v["job"]["attempt"].as_u64()
            ),
            (Some(3), Some(2))
        );
        assert_eq!(v["job"]["by"], "worker");
        assert!(
            v.get("request_id").is_none() && v.get("trace_id").is_none(),
            "{v}"
        );
        let v = line(true, None);
        assert_eq!(v["status"], "OK");
        assert!(v.get("code").is_none(), "{v}");
    }

    /// S3.7 (WP-D2-07 task 1): an `object.pre-publish` line names its receipt step and the kernel's release decision.
    #[test]
    fn a_pre_publish_line_names_its_receipt_and_release() {
        let env = envelope(*rid().as_bytes());
        let mut c = Child::new(EXT_HOOK);
        c.add(Timer::start(), true);
        c.ext = Some(HookSpan {
            hook: "object.pre-publish",
            package: [0xc3; 32],
            mode: "sync",
            outcome: "publish",
            binding_generation: Some(4),
            receipt: Some("minted"),
            release: Some("released"),
        });
        let l = child_line(&env, [0x34; 8], &c);
        let v: serde_json::Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
        assert_eq!(v["ext"]["hook"], "object.pre-publish");
        assert_eq!(v["ext"]["binding_generation"], 4);
        assert_eq!(v["ext"]["receipt"], "minted");
        assert_eq!(v["ext"]["release"], "released");
    }

    /// WP-D1-07 task 6 (SEAM-18 §3.14): the `ext.hook` line is valid JSON naming the hook, the package's release digest,
    /// a null binding generation, the mode and the outcome, under the Dispatch's span; every other class's line has no
    /// `ext` object.
    #[test]
    fn an_ext_hook_line_names_hook_package_mode_and_outcome_and_other_lines_do_not() {
        let env = envelope(*rid().as_bytes());
        let mut c = Child::new(EXT_HOOK);
        c.add(Timer::start(), false);
        c.ext = Some(HookSpan {
            hook: "put.admit",
            package: [0xc3; 32],
            mode: "sync",
            outcome: "EXT_HOOK_DENIED",
            binding_generation: None,
            receipt: None,
            release: None,
        });
        let l = child_line(&env, [0x34; 8], &c);
        let v: serde_json::Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
        assert_eq!(v["op"], "ext.hook");
        assert_eq!(v["status"], "FAILED");
        assert_eq!(v["parent_span_id"], "34".repeat(8));
        assert_eq!(v["ext"]["hook"], "put.admit");
        assert_eq!(v["ext"]["package_digest"], "c3".repeat(32));
        assert!(v["ext"]["binding_generation"].is_null(), "{l}");
        assert_eq!(v["ext"]["mode"], "sync");
        assert_eq!(v["ext"]["outcome"], "EXT_HOOK_DENIED");
        // S3.7 task 1: a hook that took no receipt or release step names neither
        assert!(v["ext"].get("receipt").is_none(), "{l}");
        assert!(v["ext"].get("release").is_none(), "{l}");
        let mut plain = Child::new("cp019.view");
        plain.add(Timer::start(), true);
        let l = child_line(&env, [0x34; 8], &plain);
        let v: serde_json::Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"));
        assert!(v.get("ext").is_none(), "{l}");
    }

    /// S2.10 c: `exec.admit`'s policy generation and `kernel.quota.reserve`'s outcome are written on their lines (a
    /// fold keeps the first call's), and a class timed without one carries neither key.
    #[test]
    fn admit_and_quota_lines_carry_their_one_attribute() {
        use nv_stx_telemetry::explain::{QuotaOutcome, SpanAttr};
        let env = envelope(*rid().as_bytes());
        let ((), got) = collect(|| {
            Timer::start().end_with("exec.admit", true, Some(SpanAttr::PolicyGeneration(9)));
            Timer::start().end_with(
                "kernel.quota.reserve",
                true,
                Some(SpanAttr::Quota(QuotaOutcome::Reserved)),
            );
            Timer::start().end_with(
                "kernel.quota.reserve",
                true,
                Some(SpanAttr::Quota(QuotaOutcome::Unlimited)),
            );
            Timer::start().end("cp014.write", true);
        });
        let v = |c: &Child| -> serde_json::Value {
            let l = child_line(&env, [0x34; 8], c);
            serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l}"))
        };
        assert_eq!(got.len(), 3);
        assert_eq!(v(&got[0])["policy_generation"], 9);
        assert_eq!(v(&got[1])["quota"], "reserved");
        assert_eq!(v(&got[1])["calls"], 2);
        assert!(v(&got[2]).get("policy_generation").is_none());
        assert!(v(&got[2]).get("quota").is_none());
        // the W1 outcome from its result and the decision it left on the PUT
        use crate::exec::route_put::quota_outcome;
        use nv_stx_kernel::resources::admission::{QuotaCommit, QuotaMode};
        let q = |mode| Some(QuotaCommit { ceiling: 10, mode });
        assert_eq!(quota_outcome(false, None), QuotaOutcome::Refused);
        assert_eq!(quota_outcome(true, None), QuotaOutcome::Unlimited);
        assert_eq!(
            quota_outcome(
                true,
                q(QuotaMode::Reserved {
                    reservation: None,
                    amount: 0
                })
            ),
            QuotaOutcome::Reserved
        );
        assert_eq!(
            quota_outcome(true, q(QuotaMode::AdmittedLocal)),
            QuotaOutcome::AdmittedLocal
        );
    }

    /// A Dispatch's span names its request by the canonical `rq_` text the client's `x-amz-request-id` shows, with the
    /// lb's trace and span IDs, the class, the timing and the status, and the spool file holds exactly that line.
    #[test]
    fn a_dispatch_span_carries_the_request_trace_op_timing_and_status() {
        let env = envelope(*rid().as_bytes());
        let ok = proto::ResponseEnvelope::default();
        let l = line(&env, "get", 1_000, 250, Some([0x34; 8]), &ok);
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
                "\"span_id\":\"3434343434343434\",\"op\":\"get\",\"start_unix_ns\":1000,\"duration_ns\":250,\"status\":\"OK\""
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
        spans.attach(&mount, SPAN_FILE_CAP);
        spans.record(&l);
        spans.sync();
        let text = std::fs::read_to_string(spool_dir(&mount).join(SPAN_FILE)).unwrap();
        assert_eq!(text, format!("{l}\n"));
        let _ = std::fs::remove_dir_all(&mount);
    }

    /// S5.13 spans v2 follow-up: the cap `attach` is given is the one the span file rotates at. Past a small cap the
    /// file has rotated to `.1`; the same lines under the default 2 MiB cap stay in one file.
    #[test]
    fn the_span_file_rotates_at_the_cap_it_is_attached_with() {
        let env = envelope(*rid().as_bytes());
        let l = line(
            &env,
            "get",
            1_000,
            250,
            Some([0x34; 8]),
            &proto::ResponseEnvelope::default(),
        );
        let lines = 4096 / l.len() + 2; // just over 4 KiB of lines
        for (cap, rotated) in [(4096, true), (SPAN_FILE_CAP, false)] {
            let mount =
                std::env::temp_dir().join(format!("nvstx-spans-cap-{}-{cap}", std::process::id()));
            let _ = std::fs::remove_dir_all(&mount);
            let spans = ExecSpans::default();
            spans.attach(&mount, cap);
            // one write per line: the writer may join queued lines into one write, and a first write is never split
            for _ in 0..lines {
                spans.record(&l);
                spans.sync();
            }
            let dir = spool_dir(&mount);
            assert_eq!(
                dir.join(format!("{SPAN_FILE}.1")).exists(),
                rotated,
                "cap {cap}"
            );
            let now = std::fs::metadata(dir.join(SPAN_FILE)).unwrap().len();
            assert!(now <= cap, "cap {cap}: the current file holds {now} bytes");
            let _ = std::fs::remove_dir_all(&mount);
        }
    }

    /// The XO's order of 7 November 2026: span starts are nanoseconds, so a Dispatch's phases order inside one
    /// millisecond and the gaps between them can be measured (assumes no wall-clock step during the test).
    #[test]
    fn span_starts_are_nanoseconds_in_call_order() {
        let before = now_unix_ns();
        open();
        Timer::start().end("cp019.view", true);
        Timer::start().end("cp019.guards", true);
        let children = close();
        let after = now_unix_ns();
        assert_eq!(children.len(), 2);
        let (v, g) = (children[0].start_unix_ns, children[1].start_unix_ns);
        assert!(
            before <= v && v <= g && g <= after,
            "{before} {v} {g} {after}"
        );
        // a millisecond clock gives only multiples of 1e6: ten such reads in a row would be one in 10^60
        assert!((0..10).map(|_| now_unix_ns()).any(|t| t % 1_000_000 != 0));
    }

    /// A Dispatch's span and child lines go to the spool in one write, byte for byte what the per-line writes wrote
    /// (the Dispatch line, then each child line in order, each ending in a newline); without a span ID only the
    /// Dispatch line is written.
    #[test]
    fn a_dispatchs_lines_are_one_write_with_the_per_line_bytes() {
        let env = envelope(*rid().as_bytes());
        let ok = proto::ResponseEnvelope::default();
        open();
        Timer::start().end("cp019.view", true);
        Timer::start().end("cp014.write", false);
        let children = close();
        assert_eq!(children.len(), 2);
        let span = [0x34; 8];
        let all = dispatch_lines(&env, "put", 1_000, 250, Some(span), &ok, &children);
        let per_line = [
            line(&env, "put", 1_000, 250, Some(span), &ok),
            child_line(&env, span, &children[0]),
            child_line(&env, span, &children[1]),
        ];
        assert_eq!(all, per_line.join("\n"));
        assert_eq!(
            dispatch_lines(&env, "put", 1_000, 250, None, &ok, &children),
            line(&env, "put", 1_000, 250, None, &ok)
        );

        let mount = std::env::temp_dir().join(format!("nvstx-spans-one-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&mount);
        let spans = ExecSpans::default();
        spans.attach(&mount, SPAN_FILE_CAP);
        spans.record(&all);
        spans.sync();
        let text = std::fs::read_to_string(spool_dir(&mount).join(SPAN_FILE)).unwrap();
        assert_eq!(text, per_line.map(|l| format!("{l}\n")).concat());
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
        let l = line(&env, "put", 5, 6, None, &refused);
        for canary in [key, token, "tenant-canary", "namespace-canary", "payroll"] {
            assert!(!l.contains(canary), "{canary} in {l}");
        }
        assert!(l.contains("\"status\":\"NAMESPACE_MISMATCH\""), "{l}");
        // a malformed request ID or trace is named as invalid, never guessed
        let bad = proto::Envelope::default();
        let l = line(
            &bad,
            "unknown",
            0,
            0,
            None,
            &proto::ResponseEnvelope::default(),
        );
        assert!(
            l.contains("\"request_id\":\"invalid\",\"trace_id\":\"invalid\""),
            "{l}"
        );
    }

    /// WP-D2-02: a hook answered on the thread a Dispatch handed its work to (a Complete's `serving` thread) reaches the
    /// Dispatch's lines through `collect` and `fold_back`. PRESERVE: without `collect`, that thread records nothing (the
    /// bed's Complete had no `ext.hook` line), and the Dispatch's own calls stay on their lines.
    #[test]
    fn a_hook_answered_on_the_operation_s_thread_folds_back_into_the_dispatch() {
        let hook = HookSpan {
            hook: "object.pre-publish",
            package: [0x5c; 32],
            mode: "sync",
            outcome: "EXT_HOOK_DENIED",
            binding_generation: None,
            receipt: Some("minted"),
            release: None,
        };
        open();
        Timer::start().end("cp019.view", true);
        let lost = std::thread::scope(|s| s.spawn(|| Timer::start().end_hook(hook, false)).join());
        assert!(lost.is_ok());
        let kept = std::thread::scope(|s| {
            s.spawn(|| {
                collect(|| {
                    Timer::start().end_hook(hook, false);
                    7
                })
            })
            .join()
        });
        assert_eq!(kept.as_ref().map(|(n, c)| (*n, c.len())).ok(), Some((7, 1)));
        assert_eq!(fold_back(kept.unwrap()), 7);
        let got: Vec<_> = close()
            .iter()
            .map(|c| (c.op, c.calls, c.failed, c.ext.map(|e| e.hook)))
            .collect();
        assert_eq!(
            got,
            [
                ("cp019.view", 1, 0, None),
                (EXT_HOOK, 1, 1, Some("object.pre-publish")),
            ]
        );
    }

    /// A read that waits `ms` for a reply sent from another thread (a TiKV reply's shape: the runtime's waker called
    /// off the serving thread), then yields once (a wake during its own poll).
    async fn replied_after(ms: u64) -> Result<u8, ()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(ms));
            let _ = tx.send(7u8);
        });
        let v = rx.await.map_err(|_| ())?;
        tokio::task::yield_now().await;
        Ok(v)
    }

    /// S5.13 v2 resolve split: a GET's `cp019.resolve` is followed by the same four lines under its own names, and a
    /// Dispatch holding both splits records all eight (the bed cap, CHILD_OPS 20, leaves room).
    #[test]
    fn a_resolve_s_block_on_splits_under_its_own_names_beside_the_view_s() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        open();
        let t = Timer::start();
        let mut view = ViewSplit::start(true);
        let v = view.block_on(rt.handle(), replied_after(5));
        t.end("cp019.view", v.is_ok());
        view.end(v.is_ok());
        let t = Timer::start();
        let mut resolve = ViewSplit::start_resolve(true);
        let r = resolve.block_on(rt.handle(), replied_after(15));
        t.end("cp019.resolve", r.is_ok());
        resolve.end(r.is_ok());
        let got = close();
        assert_eq!((v, r), (Ok(7), Ok(7)));
        let ops: Vec<_> = got.iter().map(|c| c.op).collect();
        assert_eq!(
            ops,
            [
                "cp019.view",
                VIEW_SCHED,
                VIEW_TIKV,
                VIEW_WAKE,
                VIEW_POLL,
                "cp019.resolve",
                RESOLVE_SCHED,
                RESOLVE_TIKV,
                RESOLVE_WAKE,
                RESOLVE_POLL
            ]
        );
        let (res, sched, tikv, wake, poll) = (&got[5], &got[6], &got[7], &got[8], &got[9]);
        assert_eq!(sched.calls, 1);
        assert!(tikv.calls >= 1 && tikv.calls == wake.calls, "{got:?}");
        assert!(tikv.duration_ns >= 10_000_000, "{got:?}");
        let parts = sched.duration_ns + tikv.duration_ns + wake.duration_ns + poll.duration_ns;
        assert!(
            parts <= res.duration_ns,
            "{parts} > {}: {got:?}",
            res.duration_ns
        );

        // PRESERVE: spans not attached, a resolve records only `cp019.resolve`
        open();
        let t = Timer::start();
        let mut resolve = ViewSplit::start_resolve(false);
        let r = resolve.block_on(rt.handle(), replied_after(1));
        t.end("cp019.resolve", r.is_ok());
        resolve.end(r.is_ok());
        assert_eq!(
            close().iter().map(|c| c.op).collect::<Vec<_>>(),
            ["cp019.resolve"]
        );
    }

    /// S5.13 view split: with spans attached, `cp019.view` is followed by its sched, tikv, wake and poll lines, which
    /// partition the `block_on` (summing to at most `cp019.view`); the reply's wait is in `tikv`, and every suspension
    /// is one more poll. Unattached, only `cp019.view` is recorded.
    #[test]
    fn a_view_s_block_on_splits_into_sched_tikv_wake_and_poll_under_cp019_view() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        open();
        let t = Timer::start();
        let mut split = ViewSplit::start(true);
        let v = split.block_on(rt.handle(), replied_after(20));
        t.end("cp019.view", v.is_ok());
        split.end(v.is_ok());
        let got = close();
        assert_eq!(v, Ok(7));
        let ops: Vec<_> = got.iter().map(|c| c.op).collect();
        assert_eq!(
            ops,
            ["cp019.view", VIEW_SCHED, VIEW_TIKV, VIEW_WAKE, VIEW_POLL]
        );
        let (view, sched, tikv, wake, poll) = (&got[0], &got[1], &got[2], &got[3], &got[4]);
        assert_eq!(sched.calls, 1);
        assert!(tikv.calls >= 1 && tikv.calls == wake.calls, "{got:?}");
        assert_eq!(poll.calls, tikv.calls + 1, "{got:?}");
        assert!(tikv.duration_ns >= 10_000_000, "{got:?}");
        let parts = sched.duration_ns + tikv.duration_ns + wake.duration_ns + poll.duration_ns;
        assert!(
            parts <= view.duration_ns,
            "{parts} > {}: {got:?}",
            view.duration_ns
        );
        assert!(got.iter().all(|c| c.failed == 0 && c.ext.is_none()));
        assert!(
            view.start_unix_ns <= sched.start_unix_ns && sched.start_unix_ns <= tikv.start_unix_ns,
            "{got:?}"
        );

        // a failed view's split says so
        open();
        let mut split = ViewSplit::start(true);
        let v: Result<u8, ()> = split.block_on(rt.handle(), async { Err(()) });
        split.end(v.is_ok());
        let got = close();
        assert_eq!(
            got.iter()
                .map(|c| (c.op, c.calls, c.failed))
                .collect::<Vec<_>>(),
            [(VIEW_SCHED, 1, 1), (VIEW_POLL, 1, 1)],
            "no suspension: no tikv or wake line"
        );

        // PRESERVE: spans not attached, the read is block_on alone and only cp019.view is recorded
        open();
        let t = Timer::start();
        let mut split = ViewSplit::start(false);
        let v = split.block_on(rt.handle(), replied_after(1));
        t.end("cp019.view", v.is_ok());
        split.end(v.is_ok());
        assert_eq!(
            close().iter().map(|c| c.op).collect::<Vec<_>>(),
            ["cp019.view"]
        );
    }

    /// A Dispatch's provider calls fold into one child line per class, under the Dispatch's span, with its trace and
    /// request; calls outside an open Dispatch record nothing, and a class past [`CHILD_OPS`] is dropped.
    #[test]
    fn provider_calls_fold_into_child_spans_under_the_dispatch() {
        Timer::start().end("cp019.view", true); // no Dispatch open: nothing
        assert!(close().is_empty());

        open();
        Timer::start().end("cp019.resolve", true);
        for i in 0..138 {
            Timer::start().end("cp014.read", i != 7);
        }
        let got = close();
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            (got[0].op, got[0].calls, got[0].failed),
            ("cp019.resolve", 1, 0)
        );
        assert_eq!(
            (got[1].op, got[1].calls, got[1].failed),
            ("cp014.read", 138, 1)
        );
        assert!(close().is_empty(), "close empties the collector");

        let env = envelope(*rid().as_bytes());
        let l = child_line(&env, [0x56; 8], &got[1]);
        assert!(
            l.contains(&format!("\"request_id\":\"{}\"", rid().to_text())),
            "{l}"
        );
        assert!(
            l.contains(&format!("\"trace_id\":\"{}\"", "ab".repeat(16))),
            "{l}"
        );
        assert!(
            l.contains("\"parent_span_id\":\"5656565656565656\",\"op\":\"cp014.read\""),
            "{l}"
        );
        assert!(
            l.contains("\"calls\":138,\"failed\":1,\"status\":\"FAILED\"}"),
            "{l}"
        );
        let ok = child_line(&env, [0x56; 8], &got[0]);
        assert!(
            ok.ends_with("\"calls\":1,\"failed\":0,\"status\":\"OK\"}"),
            "{ok}"
        );

        // one class past the bound is dropped
        let ops: Vec<&'static str> = (0..=CHILD_OPS)
            .map(|i| &*Box::leak(format!("op{i}").into_boxed_str()))
            .collect();
        open();
        for &op in &ops {
            Timer::start().end(op, true);
        }
        assert_eq!(close().len(), CHILD_OPS);

        // a fold made on another thread lands in the Dispatch's line of its class
        open();
        Timer::start().end("cp014.write", true);
        let mut off = Child::new("cp014.write");
        std::thread::scope(|sc| {
            sc.spawn(|| {
                for _ in 0..3 {
                    off.add(Timer::start(), true);
                }
            });
        });
        merge(off);
        merge(Child::new("cp014.release")); // empty: nothing
        let got = close();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!((got[0].op, got[0].calls), ("cp014.write", 4));
        assert!(span_id().is_some_and(|b| b != [0; 8]));
    }
}

// a product build: the view split compiles to `block_on` alone
#[cfg(all(test, not(feature = "bed-config-source")))]
mod product_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// S5.13 DENY: without `bed-config-source`, a view read records no split line, even when told spans are attached
    /// (a product build has no sink, and the split's code is not compiled).
    #[test]
    fn a_product_build_records_no_view_split() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        open();
        let mut split = ViewSplit::start(true);
        let v = split.block_on(rt.handle(), async {
            tokio::task::yield_now().await;
            Ok::<u8, ()>(7)
        });
        split.end(v.is_ok());
        assert_eq!(v, Ok(7));
        assert!(close().is_empty());
        assert_eq!(std::mem::size_of::<ViewSplit>(), 0);
    }

    /// S5.13 v2 DENY: without `bed-config-source`, a resolve records no split line either.
    #[test]
    fn a_product_build_records_no_resolve_split() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        open();
        let mut split = ViewSplit::start_resolve(true);
        let v = split.block_on(rt.handle(), async {
            tokio::task::yield_now().await;
            Ok::<u8, ()>(7)
        });
        split.end(v.is_ok());
        assert_eq!(v, Ok(7));
        assert!(close().is_empty());
    }
}
