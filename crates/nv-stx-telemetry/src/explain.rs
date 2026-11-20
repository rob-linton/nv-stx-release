//! Causal explanations of one S3 request from its spans (SEAM-18 §3.14 "Causal explanation"; WP-D1-10 task 4,
//! S2.10 slice a1). Pure: the caller reads the span lines (`nv-stx.span.v1`, written by the lb's and storage's span
//! spools, `services/nv-stx-lb/src/bed_spans.rs` and `services/nv-stx-storage/src/exec/spans.rs`), keeps those of
//! one request, says what it could read of each service's spool, and [`explain`] returns the explanation;
//! [`CausalExplanation::to_json`] renders `nv-stx.causal-explanation.v1`
//! (`schemas/telemetry/causal-explanation.v1.schema.json`).
//!
//! - **Order** follows the causal edges: each root (an lb request span, `parent_span_id` all zeros) is followed by its
//!   children, each child by its own, siblings by start time. A GET root's inline `children` (one line per GET, see
//!   the lb's spans) become steps under it with no start of their own. A span whose parent is not among the lines is
//!   listed after the tree and reported as an `unlinked` gap.
//! - **Coverage** is `complete` only when every service the request reached left spans: a spool that is missing or
//!   unreadable, an lb root that is absent, storage with no span of a request the lb dispatched (`exec.dispatch`) or
//!   whose lb steps were not recorded (only `PutObject` and `GetObject` record them, so any other root expects storage
//!   spans), or a write with no publication span, is a gap naming the service and the reason. Missing evidence is
//!   never reported as success (SEAM-18 §6, COV NO DATA); a false gap is the safe error.
//! - **Publication** (PDE §5 L121): `confirmed` when every publication step (`cp019.publish`, `cp019.publish_group`,
//!   `cp019.complete_ordered`, `cp019.commit_part`, `cp019.delete`) answered OK; `ambiguous` when one failed (a failed
//!   commit call does not prove nothing was written); `uncommitted` only on positive evidence: a write whose lb steps
//!   were recorded without an `exec.dispatch` and of which storage's read spool holds nothing. Any other write with no
//!   publication step is absent with a `publication_unrecorded` gap: one-sync publishes on a pool thread that records no
//!   span. Absent for a read.
//! - **Kinds** come from one closed table ([`step_kind`]) mapping span names to §3.14's `StepKind`s; a span with no
//!   kind is still listed, with `kind` null, so nothing is hidden.
//! - Every string comes from a spool and is escaped on output; the spools carry no object key, bucket, principal,
//!   credential or payload (SEAM-18 INV-TEL-07, INV-TEL-09), and nothing here adds one.

use crate::log::json_str;
use std::fmt::Write as _;

/// The `schema` of a span line.
pub const SPAN_SCHEMA: &str = "nv-stx.span.v1";
/// The `schema` of an explanation.
pub const EXPLANATION_SCHEMA: &str = "nv-stx.causal-explanation.v1";
/// The job explanation's schema name (`schemas/telemetry/job-explanation.v1.schema.json`; S3.7, WP-D2-07 task 2).
pub const JOB_EXPLANATION_SCHEMA: &str = "nv-stx.job-explanation.v1";
/// The `parent_span_id` of a root span.
pub const ROOT_PARENT: &str = "0000000000000000";

/// A service that writes span lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpanService {
    /// `nv-stx-lb`.
    Lb,
    /// `nv-stx-storage`.
    Storage,
}

impl SpanService {
    /// Both, in the order an explanation reports them.
    pub const ALL: [Self; 2] = [Self::Lb, Self::Storage];

    /// The `svc` text.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lb => "lb",
            Self::Storage => "storage",
        }
    }

    /// The service named `s`, if any.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.name() == s)
    }
}

/// A provider hook a span records (`ext`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookRef {
    /// The catalogue hook name.
    pub hook: String,
    /// The package's release digest (hex).
    pub package_digest: String,
    /// The generation of the plugin binding the hook ran under (S3.7, WP-D2-07 task 4: per-hook provenance), when the
    /// span carries one; `None` for an older spool line or a binding whose generation was unknown.
    pub binding_generation: Option<u64>,
    /// The hook mode.
    pub mode: String,
    /// The outcome's code name.
    pub outcome: String,
    /// `object.pre-publish`'s receipt step (S3.7, WP-D2-07 task 1): `minted` or `reused`; `None` for another hook, a
    /// call that recorded no receipt or an older spool line.
    pub receipt: Option<String>,
    /// `object.pre-publish`'s release decision (a kernel `ReleaseState` name: `released`, `denied`, ...); `None` when
    /// no decision was taken or for an older spool line.
    pub release: Option<String>,
    /// The job an asynchronous delivery ran as (its `jb_` text; S3.7, WP-D2-07 task 4), `None` for a synchronous hook
    /// or an older spool line.
    pub job_id: Option<String>,
    /// The fence of the job lease the attempt ran under.
    pub lease_fence: Option<u64>,
    /// The attempt the lease was granted for.
    pub attempt: Option<u64>,
}

/// One class folded inside a GET root line (`children`: `[calls, duration_ns]` or `[calls, duration_ns, failed]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InlineChild {
    /// The class name.
    pub op: String,
    /// The calls folded.
    pub calls: u64,
    /// Their summed duration.
    pub duration_ns: u64,
    /// The calls that failed.
    pub failed: u64,
}

/// One `nv-stx.span.v1` line of the request, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpanLine {
    /// The writer.
    pub svc: SpanService,
    /// The span name (an S3 operation on an lb root, an RPC operation class on a storage Dispatch, else a class).
    pub op: String,
    /// The trace ID (hex).
    pub trace_id: String,
    /// The span's own ID (roots and Dispatch spans; child lines have none).
    pub span_id: Option<String>,
    /// The parent span's ID ([`ROOT_PARENT`] on a root).
    pub parent_span_id: String,
    /// Start (unix ns).
    pub start_unix_ns: u64,
    /// Duration (ns; summed over `calls` on a folded child line).
    pub duration_ns: u64,
    /// The HTTP status (lb root), the `RpcStatus` name (Dispatch) or `OK`/`FAILED` (child).
    pub status: String,
    /// The registered error code name, on a refusal.
    pub code: Option<String>,
    /// The calls folded into a child line.
    pub calls: Option<u64>,
    /// The folded calls that failed.
    pub failed: Option<u64>,
    /// The hook a provider answered (`ext.hook`).
    pub hook: Option<HookRef>,
    /// The namespace policy generation an authorization step decided at ([`SpanAttr::PolicyGeneration`]).
    pub policy_generation: Option<u64>,
    /// The quota reservation's outcome ([`SpanAttr::Quota`]).
    pub quota: Option<String>,
    /// The version a publication committed or a delivery carried ([`SpanAttr::VersionGeneration`], hex).
    pub version_generation: Option<String>,
    /// How many outbox events a committed publication emitted with its version ([`SpanAttr::Published`]; S3.7,
    /// WP-D2-07 task 1), `None` for another line, a failed publication or an older spool line.
    pub outbox_events: Option<u64>,
    /// A GET root's inline classes.
    pub inline: Vec<InlineChild>,
}

/// The W1 quota reservation's outcome a `kernel.quota.reserve` line names (S2.10 c; SEAM-18 §3.14 "reservation ID,
/// outcome": the outcome only, never the reservation's ID or the bucket).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaOutcome {
    /// The bucket is unlimited: nothing was reserved.
    Unlimited,
    /// A durable reservation was taken.
    Reserved,
    /// The PUT was admitted against the in-process gate (one-sync).
    AdmittedLocal,
    /// The reservation was refused (over quota, or the store unavailable).
    Refused,
}

impl QuotaOutcome {
    /// The wire name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unlimited => "unlimited",
            Self::Reserved => "reserved",
            Self::AdmittedLocal => "admitted_local",
            Self::Refused => "refused",
        }
    }
}

/// The one attribute a child span line may carry beyond its class, counts and timing (S2.10 c; SEAM-18 §3.14's
/// required attributes): the writers append [`SpanAttr::push_json`], the reader parses the same keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanAttr {
    /// `"policy_generation":<n>`: the namespace policy generation an authorization step decided at (`lb.authz`,
    /// `exec.admit`).
    PolicyGeneration(u64),
    /// `"quota":"<outcome>"`: the W1 reservation's outcome (`kernel.quota.reserve`).
    Quota(QuotaOutcome),
    /// `"version_generation":"<32 hex>"`: the InternalGenerationId of the version a publication committed
    /// (`cp019.publish`, `cp019.publish_group`, `cp019.complete_ordered`) and of the version an `object.committed`
    /// delivery carried (S3.7, WP-D2-07 tasks 1-2): the one value that joins a PUT to its deliveries, which run on the
    /// feed's own thread under no trace. An internal ID, never a key, bucket or metadata value.
    VersionGeneration([u8; 16]),
    /// A committed publication (`cp019.publish`; S3.7, WP-D2-07 task 1): `version_generation` as
    /// [`Self::VersionGeneration`], and `"outbox_events":<n>`, how many outbox events the commit emitted with the
    /// version (the audit event, and a `gc.handoff`, an `object.committed` or a `metering.evidence` where taken). A
    /// count only, never an event's ID or body.
    Published {
        /// The committed version's InternalGenerationId.
        version: [u8; 16],
        /// The outbox events its transaction emitted.
        outbox_events: u32,
    },
}

impl SpanAttr {
    /// Appends `,"<key>":<value>` to `o` (no value needs JSON escaping).
    pub fn push_json(self, o: &mut String) {
        let _ = match self {
            Self::PolicyGeneration(g) => write!(o, ",\"policy_generation\":{g}"),
            Self::Quota(q) => write!(o, ",\"quota\":\"{}\"", q.name()),
            Self::VersionGeneration(g) => {
                push_version(o, g);
                Ok(())
            }
            Self::Published {
                version,
                outbox_events,
            } => {
                push_version(o, version);
                write!(o, ",\"outbox_events\":{outbox_events}")
            }
        };
    }
}

/// `,"version_generation":"<32 hex>"`.
fn push_version(o: &mut String, g: [u8; 16]) {
    o.push_str(",\"version_generation\":\"");
    for b in g {
        let _ = write!(o, "{b:02x}");
    }
    o.push('"');
}

/// What the caller could read of one service's span spool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceRead {
    /// Read (it may hold no span of this request).
    Read,
    /// No span file exists.
    Missing,
    /// A span file exists and could not be read.
    Unreadable,
}

impl SourceRead {
    const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
        }
    }
}

/// Why a service's part of the request is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapReason {
    /// Its spool has no span file.
    SourceMissing,
    /// Its span file could not be read.
    SourceUnreadable,
    /// It was reached (or is the root's writer) and left no span of the request.
    NoSpans,
    /// One of its spans names a parent that is not among the lines.
    Unlinked,
    /// A write left no publication span (storage's only), so its publication state is unknown.
    PublicationUnrecorded,
    /// Its span writer dropped lines (queue full) within the request's time window ([`SpanLoss`]): some of its spans
    /// may be missing.
    SpansDropped,
}

impl GapReason {
    const fn name(self) -> &'static str {
        match self {
            Self::SourceMissing => "source_missing",
            Self::SourceUnreadable => "source_unreadable",
            Self::NoSpans => "no_spans",
            Self::Unlinked => "unlinked",
            Self::PublicationUnrecorded => "publication_unrecorded",
            Self::SpansDropped => "spans_dropped",
        }
    }
}

/// The `op` of a span writer's loss marker (S2.10 b1; SEAM-18 §3.14 "ring overwrite is counted ... and reported as a
/// coverage gap"): a line with no request, written by the writer thread itself (never queued, so never dropped) once
/// the lines it dropped since its last batch are known.
pub const SPAN_LOSS_OP: &str = "span.loss";

/// One loss marker: `dropped` span lines of `svc` were dropped between `first_unix_ns` and `last_unix_ns` (the writer's
/// previous batch and the one that saw the drops; a line dropped is a line sent, at its request's end, in between).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanLoss {
    /// The writer.
    pub svc: SpanService,
    /// The window's start (unix ns).
    pub first_unix_ns: u64,
    /// The window's end (unix ns).
    pub last_unix_ns: u64,
    /// The lines dropped in it.
    pub dropped: u64,
}

impl SpanLoss {
    /// The marker's `nv-stx.span.v1` line (no newline): `start_unix_ns` the window's start, `duration_ns` its length.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{{\"schema\":\"{SPAN_SCHEMA}\",\"svc\":\"{}\",\"op\":\"{SPAN_LOSS_OP}\",\"start_unix_ns\":{},\
             \"duration_ns\":{},\"dropped\":{},\"status\":\"FAILED\"}}",
            self.svc.name(),
            self.first_unix_ns,
            self.last_unix_ns.saturating_sub(self.first_unix_ns),
            self.dropped
        )
    }
}

/// §3.14's `StepKind`s this builder assigns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// Authentication.
    Authn,
    /// Authorization (policy state and decision, admission).
    Authz,
    /// A provider hook.
    Hook,
    /// Pool reads and writes.
    Persistence,
    /// The publication commit.
    Publication,
    /// A device completion (RDMA writes).
    DeviceCompletion,
    /// The W1 quota reservation (S2.10 c).
    Quota,
}

impl StepKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Authn => "authn",
            Self::Authz => "authz",
            Self::Hook => "hook",
            Self::Persistence => "persistence",
            Self::Publication => "publication",
            Self::DeviceCompletion => "device_completion",
            Self::Quota => "quota",
        }
    }
}

/// The kind of the span named `op` (the one table; `None` for a span §3.14 gives no kind).
#[must_use]
pub fn step_kind(op: &str) -> Option<StepKind> {
    Some(match op {
        "lb.authn"
        | "lb.sigv4"
        | "lb.body_grant"
        | "lb.grant.cached"
        | "lb.grant.fetched"
        | "meta.lookup_credential" => StepKind::Authn,
        "lb.authz"
        | "lb.policy.cached"
        | "lb.policy.fetched"
        | "meta.read_policy_state"
        | "exec.admit" => StepKind::Authz,
        "ext.hook" => StepKind::Hook,
        "cp014.read" | "cp014.write" | "cp014.release" => StepKind::Persistence,
        "cp019.publish"
        | "cp019.publish_group"
        | "cp019.complete_ordered"
        | "cp019.commit_part"
        | "cp019.delete" => StepKind::Publication,
        "rdma.write" => StepKind::DeviceCompletion,
        "kernel.quota.reserve"
        | "cp019.quota_ceiling"
        | "cp019.quota_reserve"
        | "cp019.quota_release" => StepKind::Quota,
        _ => return None,
    })
}

/// The `RpcStatus` name a storage Dispatch line carries when its outcome is not known (SEAM-08 `OutcomeUnknown`).
const OUTCOME_UNKNOWN: &str = "OUTCOME_UNKNOWN";

/// The lb root operations that publish (a write without a publication step is `uncommitted`).
const WRITE_OPS: &[&str] = &[
    "PutObject",
    "CopyObject",
    "UploadPart",
    "UploadPartCopy",
    "CompleteMultipartUpload",
    "DeleteObject",
    "DeleteObjects",
];

/// §3.14's publication states (PDE §5 L121).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publication {
    /// No publication was attempted.
    Uncommitted,
    /// A publication call failed, or a storage Dispatch answered `OUTCOME_UNKNOWN`: its outcome is not known.
    Ambiguous,
    /// Every publication call answered OK.
    Confirmed,
}

impl Publication {
    const fn name(self) -> &'static str {
        match self {
            Self::Uncommitted => "uncommitted",
            Self::Ambiguous => "ambiguous",
            Self::Confirmed => "confirmed",
        }
    }
}

/// One step of an explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainStep {
    /// The writer.
    pub svc: SpanService,
    /// The span name.
    pub op: String,
    /// Its kind, if §3.14 gives it one.
    pub kind: Option<StepKind>,
    /// The span's own ID.
    pub span_id: Option<String>,
    /// Its parent's ID.
    pub parent_span_id: String,
    /// Depth in the causal tree (0 = root; an unlinked span is 0).
    pub depth: u32,
    /// Start (unix ns); none for a GET's inline class.
    pub start_unix_ns: Option<u64>,
    /// Duration (ns).
    pub duration_ns: u64,
    /// Status as the span wrote it.
    pub status: String,
    /// Error code name.
    pub code: Option<String>,
    /// Folded calls.
    pub calls: Option<u64>,
    /// Folded calls that failed.
    pub failed: Option<u64>,
    /// The hook.
    pub hook: Option<HookRef>,
    /// The policy generation an authorization step decided at.
    pub policy_generation: Option<u64>,
    /// The quota reservation's outcome.
    pub quota: Option<String>,
    /// The version a publication committed or a delivery carried (hex).
    pub version_generation: Option<String>,
    /// The outbox events a committed publication emitted with its version.
    pub outbox_events: Option<u64>,
}

impl ExplainStep {
    fn failed_any(&self) -> bool {
        self.failed.is_some_and(|f| f > 0) || !matches!(self.status.as_str(), "OK")
    }
}

/// The S3 response the lb root recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalResponse {
    /// The S3 operation.
    pub op: String,
    /// The HTTP status.
    pub http_status: String,
    /// The error code name.
    pub code: Option<String>,
}

/// A causal explanation of one request (SEAM-18 §3.14 `CausalExplanation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalExplanation {
    /// The request (the canonical `rq_` text).
    pub request_id: String,
    /// The trace ID, when a span named it.
    pub trace_id: Option<String>,
    /// The gaps (empty = `Complete`), sorted by service then reason.
    pub missing: Vec<(SpanService, GapReason)>,
    /// The steps, in causal order.
    pub steps: Vec<ExplainStep>,
    /// The `object.committed` deliveries of the version(s) this request published, by start ([`Self::with_deliveries`];
    /// S3.7, WP-D2-07 tasks 1-2): `ext.hook` lines the committed feed wrote on its own thread, under no request or
    /// trace, joined to the request by [`SpanAttr::VersionGeneration`]. Each retry is its own step. Empty when none was
    /// found: the feed is off, the delivery has not run yet, or the spool rotated past it (never a gap).
    pub deliveries: Vec<ExplainStep>,
    /// The publication state.
    pub publication: Option<Publication>,
    /// The lb root's answer.
    pub final_response: Option<FinalResponse>,
    /// What was read of each spool (the instrumentation the explanation stands on).
    pub sources: Vec<(SpanService, SourceRead)>,
}

impl CausalExplanation {
    /// The versions this request's publication steps committed ([`SpanAttr::VersionGeneration`]), each once.
    #[must_use]
    pub fn published_generations(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self
            .steps
            .iter()
            .filter(|s| s.kind == Some(StepKind::Publication))
            .filter_map(|s| s.version_generation.as_deref())
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Adds, as [`Self::deliveries`], the `object.committed` `ext.hook` lines of `candidates` whose version is one this
    /// request published ([`Self::published_generations`]); any other candidate is ignored. Each delivery is a root of
    /// its own (depth 0): it runs on the feed's thread, under no trace of this request.
    #[must_use]
    pub fn with_deliveries(mut self, candidates: &[SpanLine]) -> Self {
        let gens = self.published_generations();
        let mut d: Vec<&SpanLine> = candidates
            .iter()
            .filter(|l| l.svc == SpanService::Storage && l.op == "ext.hook")
            .filter(|l| {
                l.hook
                    .as_ref()
                    .is_some_and(|h| h.hook == "object.committed")
            })
            .filter(|l| {
                l.version_generation
                    .as_deref()
                    .is_some_and(|g| gens.contains(&g))
            })
            .collect();
        d.sort_by_key(|l| l.start_unix_ns);
        self.deliveries = d.into_iter().map(|l| step_of(l, 0)).collect();
        self
    }

    /// Whether no gap was found.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// The `nv-stx.causal-explanation.v1` JSON (one object, no newline).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut o = String::with_capacity(self.steps.len().saturating_add(1).saturating_mul(256));
        o.push_str("{\"schema\":");
        json_str(&mut o, EXPLANATION_SCHEMA);
        o.push_str(",\"request_id\":");
        json_str(&mut o, &self.request_id);
        o.push_str(",\"trace_id\":");
        opt_str(&mut o, self.trace_id.as_deref());
        let _ = write!(
            o,
            ",\"coverage\":{{\"complete\":{},\"missing\":[",
            self.complete()
        );
        for (i, (svc, why)) in self.missing.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            let _ = write!(
                o,
                "{{\"svc\":\"{}\",\"reason\":\"{}\"}}",
                svc.name(),
                why.name()
            );
        }
        o.push_str("]},\"steps\":[");
        for (i, s) in self.steps.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            step_json(&mut o, s);
        }
        o.push_str("],\"deliveries\":[");
        for (i, s) in self.deliveries.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            step_json(&mut o, s);
        }
        o.push_str("],\"publication\":");
        opt_str(&mut o, self.publication.map(Publication::name));
        o.push_str(",\"final_response\":");
        match &self.final_response {
            None => o.push_str("null"),
            Some(r) => {
                o.push_str("{\"op\":");
                json_str(&mut o, &r.op);
                o.push_str(",\"http_status\":");
                json_str(&mut o, &r.http_status);
                o.push_str(",\"code\":");
                opt_str(&mut o, r.code.as_deref());
                o.push('}');
            }
        }
        o.push_str(",\"instrumentation\":{\"sampling\":\"all\",\"sources\":[");
        for (i, (svc, read)) in self.sources.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            let _ = write!(
                o,
                "{{\"svc\":\"{}\",\"state\":\"{}\"}}",
                svc.name(),
                read.name()
            );
        }
        o.push_str("]}}");
        o
    }
}

fn opt_str(o: &mut String, v: Option<&str>) {
    match v {
        Some(s) => json_str(o, s),
        None => o.push_str("null"),
    }
}

fn opt_u64(o: &mut String, v: Option<u64>) {
    match v {
        Some(n) => {
            let _ = write!(o, "{n}");
        }
        None => o.push_str("null"),
    }
}

fn step_json(o: &mut String, s: &ExplainStep) {
    let _ = write!(o, "{{\"svc\":\"{}\",\"op\":", s.svc.name());
    json_str(o, &s.op);
    o.push_str(",\"kind\":");
    opt_str(o, s.kind.map(StepKind::name));
    o.push_str(",\"span_id\":");
    opt_str(o, s.span_id.as_deref());
    o.push_str(",\"parent_span_id\":");
    json_str(o, &s.parent_span_id);
    let _ = write!(o, ",\"depth\":{},\"start_unix_ns\":", s.depth);
    opt_u64(o, s.start_unix_ns);
    let _ = write!(o, ",\"duration_ns\":{},\"status\":", s.duration_ns);
    json_str(o, &s.status);
    o.push_str(",\"code\":");
    opt_str(o, s.code.as_deref());
    o.push_str(",\"calls\":");
    opt_u64(o, s.calls);
    o.push_str(",\"failed\":");
    opt_u64(o, s.failed);
    o.push_str(",\"hook\":");
    match &s.hook {
        None => o.push_str("null"),
        Some(h) => {
            o.push_str("{\"hook\":");
            json_str(o, &h.hook);
            o.push_str(",\"package_digest\":");
            json_str(o, &h.package_digest);
            o.push_str(",\"binding_generation\":");
            opt_u64(o, h.binding_generation);
            o.push_str(",\"mode\":");
            json_str(o, &h.mode);
            o.push_str(",\"outcome\":");
            json_str(o, &h.outcome);
            o.push_str(",\"receipt\":");
            opt_str(o, h.receipt.as_deref());
            o.push_str(",\"release\":");
            opt_str(o, h.release.as_deref());
            o.push_str(",\"job_id\":");
            opt_str(o, h.job_id.as_deref());
            o.push_str(",\"lease_fence\":");
            opt_u64(o, h.lease_fence);
            o.push_str(",\"attempt\":");
            opt_u64(o, h.attempt);
            o.push('}');
        }
    }
    o.push_str(",\"policy_generation\":");
    opt_u64(o, s.policy_generation);
    o.push_str(",\"quota\":");
    opt_str(o, s.quota.as_deref());
    o.push_str(",\"version_generation\":");
    opt_str(o, s.version_generation.as_deref());
    o.push_str(",\"outbox_events\":");
    opt_u64(o, s.outbox_events);
    o.push('}');
}

/// A processing job's explanation (S3.7, WP-D2-07 task 2, `dev.jobs.explain`'s offline form): every attempt of one
/// `object.committed` delivery job the storage spool holds, the version it delivered, and the request whose
/// publication committed that version (the job's origin, joined by [`SpanAttr::VersionGeneration`]: a delivery runs
/// under no trace of its own).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobExplanation {
    /// The job (its `jb_` text).
    pub job_id: String,
    /// The version the job delivered (hex), when an attempt named one.
    pub version_generation: Option<String>,
    /// The origin request and its trace, when the spool still holds its publication line.
    pub origin: Option<(String, String)>,
    /// The job's attempts, by start.
    pub attempts: Vec<ExplainStep>,
    /// The steps the job took under its leases, by start (S3.7, WP-D2-07 task 1).
    pub lease_steps: Vec<LeaseStep>,
    /// What was read of the storage spool.
    pub source: SourceRead,
}

/// One step a job took under a lease (S3.7, WP-D2-07 task 1), as the storage spool's `ext.job.<step>` line names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseStep {
    /// The job (its `jb_` text).
    pub job_id: String,
    /// The step: `lease`, `heartbeat`, `checkpoint`, `output` or `finish`.
    pub step: String,
    /// Who asked for it: the committed feed (`feed`) or the job's worker (`worker`).
    pub by: String,
    /// Start (unix ns).
    pub start_unix_ns: u64,
    /// Duration (ns).
    pub duration_ns: u64,
    /// `OK` or `FAILED`.
    pub status: String,
    /// The registered code a refused step names.
    pub code: Option<String>,
    /// The lease's fence.
    pub lease_fence: u64,
    /// The attempt the lease was granted for.
    pub attempt: u64,
    /// The version the job delivers (hex), as the line names it.
    pub version_generation: Option<String>,
}

impl JobExplanation {
    /// The explanation of job `job_id` from `deliveries` (the storage spool's `object.committed` delivery lines; those
    /// of another job are ignored), `steps` (its lease step lines, S3.7 task 1; another job's are ignored) and
    /// `publications` (its publication lines that name a version, each with the request it names; the first naming
    /// the job's version is the origin). The version is the deliveries' and, for a job with lease steps but no
    /// delivery line yet (its worker still running, or its first heartbeat refused), its steps'.
    #[must_use]
    pub fn new(
        job_id: &str,
        deliveries: &[SpanLine],
        steps: &[LeaseStep],
        publications: &[(String, SpanLine)],
        source: SourceRead,
    ) -> Self {
        let mut mine: Vec<&SpanLine> = deliveries
            .iter()
            .filter(|l| {
                l.hook
                    .as_ref()
                    .is_some_and(|h| h.job_id.as_deref() == Some(job_id))
            })
            .collect();
        mine.sort_by_key(|l| l.start_unix_ns);
        let mut lease_steps: Vec<LeaseStep> = steps
            .iter()
            .filter(|s| s.job_id == job_id)
            .cloned()
            .collect();
        lease_steps.sort_by_key(|s| s.start_unix_ns);
        let version_generation = mine
            .iter()
            .find_map(|l| l.version_generation.clone())
            .or_else(|| {
                lease_steps
                    .iter()
                    .find_map(|s| s.version_generation.clone())
            });
        let origin = version_generation.as_deref().and_then(|g| {
            publications
                .iter()
                .filter(|(_, p)| step_kind(&p.op) == Some(StepKind::Publication))
                .find(|(_, p)| p.version_generation.as_deref() == Some(g))
                .map(|(rq, p)| (rq.clone(), p.trace_id.clone()))
        });
        Self {
            job_id: job_id.to_owned(),
            version_generation,
            origin,
            attempts: mine.into_iter().map(|l| step_of(l, 0)).collect(),
            lease_steps,
            source,
        }
    }

    /// The `nv-stx.job-explanation.v1` JSON (one object, no newline): the last attempt's outcome is the job's latest.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut o =
            String::with_capacity(self.attempts.len().saturating_add(1).saturating_mul(320));
        o.push_str("{\"schema\":");
        json_str(&mut o, JOB_EXPLANATION_SCHEMA);
        o.push_str(",\"job_id\":");
        json_str(&mut o, &self.job_id);
        o.push_str(",\"version_generation\":");
        opt_str(&mut o, self.version_generation.as_deref());
        o.push_str(",\"origin\":");
        match &self.origin {
            None => o.push_str("null"),
            Some((rq, trace)) => {
                o.push_str("{\"request_id\":");
                json_str(&mut o, rq);
                o.push_str(",\"trace_id\":");
                json_str(&mut o, trace);
                o.push('}');
            }
        }
        o.push_str(",\"latest_outcome\":");
        opt_str(
            &mut o,
            self.attempts
                .last()
                .and_then(|a| a.hook.as_ref())
                .map(|h| h.outcome.as_str()),
        );
        o.push_str(",\"attempts\":[");
        for (i, s) in self.attempts.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            step_json(&mut o, s);
        }
        o.push_str("],\"lease_steps\":[");
        for (i, s) in self.lease_steps.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str("{\"step\":");
            json_str(&mut o, &s.step);
            o.push_str(",\"by\":");
            json_str(&mut o, &s.by);
            let _ = write!(
                o,
                ",\"start_unix_ns\":{},\"duration_ns\":{},\"status\":",
                s.start_unix_ns, s.duration_ns
            );
            json_str(&mut o, &s.status);
            o.push_str(",\"code\":");
            opt_str(&mut o, s.code.as_deref());
            let _ = write!(
                o,
                ",\"lease_fence\":{},\"attempt\":{}}}",
                s.lease_fence, s.attempt
            );
        }
        let _ = write!(
            o,
            "],\"instrumentation\":{{\"sampling\":\"all\",\"sources\":[{{\"svc\":\"storage\",\"state\":\"{}\"}}]}}}}",
            self.source.name()
        );
        o
    }
}

fn step_of(l: &SpanLine, depth: u32) -> ExplainStep {
    ExplainStep {
        svc: l.svc,
        op: l.op.clone(),
        kind: step_kind(&l.op),
        span_id: l.span_id.clone(),
        parent_span_id: l.parent_span_id.clone(),
        depth,
        start_unix_ns: Some(l.start_unix_ns),
        duration_ns: l.duration_ns,
        status: l.status.clone(),
        code: l.code.clone(),
        calls: l.calls,
        failed: l.failed,
        hook: l.hook.clone(),
        policy_generation: l.policy_generation,
        quota: l.quota.clone(),
        version_generation: l.version_generation.clone(),
        outbox_events: l.outbox_events,
    }
}

/// The explanation of request `request_id` from `lines` (the span lines naming it, any order) and `sources` (what
/// was read of each service's spool; a service not listed counts as `Missing`).
#[must_use]
pub fn explain(
    request_id: &str,
    lines: &[SpanLine],
    sources: &[(SpanService, SourceRead)],
) -> CausalExplanation {
    explain_with_losses(request_id, lines, &[], sources)
}

/// [`explain`], also reading the spools' loss markers: a marker of a service whose window overlaps the request's (its
/// lines' earliest start to latest end) is a [`GapReason::SpansDropped`] gap for that service, and rules out
/// `uncommitted` (the dropped line may have been the dispatch or the publication).
#[must_use]
pub fn explain_with_losses(
    request_id: &str,
    lines: &[SpanLine],
    losses: &[SpanLoss],
    sources: &[(SpanService, SourceRead)],
) -> CausalExplanation {
    let read_of = |svc: SpanService| {
        sources
            .iter()
            .find(|(s, _)| *s == svc)
            .map_or(SourceRead::Missing, |(_, r)| *r)
    };
    let mut order: Vec<&SpanLine> = lines.iter().collect();
    order.sort_by(|x, y| (x.start_unix_ns, x.svc, &x.op).cmp(&(y.start_unix_ns, y.svc, &y.op)));
    // `placed[k]` is whether `order[k]` is already a step
    let mut placed = vec![false; order.len()];
    let mut steps = Vec::with_capacity(order.len());
    // depth-first from every root; a span ID is followed at most once, so a cycle in the input cannot loop
    let mut seen_ids: Vec<&str> = Vec::new();
    for k in 0..order.len() {
        let root = order
            .get(k)
            .is_some_and(|l| l.parent_span_id == ROOT_PARENT);
        if root && placed.get(k) == Some(&false) {
            place(&order, k, 0, &mut placed, &mut steps, &mut seen_ids);
        }
    }
    let mut missing: Vec<(SpanService, GapReason)> = Vec::new();
    for (l, p) in order.iter().zip(placed.iter_mut()) {
        if !*p {
            *p = true;
            steps.push(step_of(l, 0));
            missing.push((l.svc, GapReason::Unlinked));
        }
    }
    let has = |svc: SpanService| lines.iter().any(|l| l.svc == svc);
    let root = order
        .iter()
        .copied()
        .find(|l| l.svc == SpanService::Lb && l.parent_span_id == ROOT_PARENT);
    let dispatched = lines.iter().any(|l| {
        l.svc == SpanService::Lb
            && (l.op == "exec.dispatch" || l.inline.iter().any(|c| c.op == "exec.dispatch"))
    });
    // Whether the lb recorded its own steps for the request (child lines for a PutObject, inline classes for a
    // GetObject); without them (DeleteObject, UploadPart, CompleteMultipartUpload, CopyObject, ...) a missing
    // `exec.dispatch` proves nothing, so storage's spans are expected whenever an lb root exists.
    let lb_detail = lines.iter().any(|l| {
        l.svc == SpanService::Lb && (l.parent_span_id != ROOT_PARENT || !l.inline.is_empty())
    });
    for svc in SpanService::ALL {
        match read_of(svc) {
            SourceRead::Missing => missing.push((svc, GapReason::SourceMissing)),
            SourceRead::Unreadable => missing.push((svc, GapReason::SourceUnreadable)),
            SourceRead::Read => {
                let expected = match svc {
                    SpanService::Lb => true,
                    SpanService::Storage => dispatched || (root.is_some() && !lb_detail),
                };
                if expected && !has(svc) {
                    missing.push((svc, GapReason::NoSpans));
                }
            }
        }
    }
    // the request's window: its lines' earliest start to their latest end
    let from = lines.iter().map(|l| l.start_unix_ns).min();
    let to = lines
        .iter()
        .map(|l| l.start_unix_ns.saturating_add(l.duration_ns))
        .max();
    if let (Some(from), Some(to)) = (from, to) {
        for g in losses {
            if g.dropped > 0 && g.first_unix_ns <= to && g.last_unix_ns >= from {
                missing.push((g.svc, GapReason::SpansDropped));
            }
        }
    }
    let lossy = missing.iter().any(|(_, r)| *r == GapReason::SpansDropped);
    let pubs: Vec<&ExplainStep> = steps
        .iter()
        .filter(|s| s.kind == Some(StepKind::Publication))
        .collect();
    let write = root.is_some_and(|r| WRITE_OPS.contains(&r.op.as_str()));
    // S2.10 c: a storage Dispatch answered `OUTCOME_UNKNOWN` (SEAM-08 `RpcStatus`; `IO_COMMIT_AMBIGUOUS` or an inline
    // publication that failed) is ambiguous whatever its publication lines say: a commit can land after its call
    // returned an error, and one that left no line is not thereby uncommitted
    let outcome_unknown = lines.iter().any(|l| {
        l.svc == SpanService::Storage && l.span_id.is_some() && l.status == OUTCOME_UNKNOWN
    });
    let publication = if outcome_unknown {
        Some(Publication::Ambiguous)
    } else if !pubs.is_empty() {
        Some(if pubs.iter().any(|s| s.failed_any()) {
            Publication::Ambiguous
        } else {
            Publication::Confirmed
        })
    } else if write
        && !lossy
        && lb_detail
        && !dispatched
        && !has(SpanService::Storage)
        && read_of(SpanService::Storage) == SourceRead::Read
    {
        // positive evidence only: the lb recorded its steps and never dispatched, and storage holds nothing of it
        Some(Publication::Uncommitted)
    } else {
        if write && !missing.iter().any(|(s, _)| *s == SpanService::Storage) {
            // a write whose publication left no span (one-sync publishes on a pool thread with no span collector):
            // its state is unknown, never `uncommitted`, and the explanation is not complete
            missing.push((SpanService::Storage, GapReason::PublicationUnrecorded));
        }
        None
    };
    missing.sort();
    missing.dedup();
    CausalExplanation {
        request_id: request_id.to_owned(),
        trace_id: root
            .or_else(|| order.first().copied())
            .map(|l| l.trace_id.clone()),
        missing,
        steps,
        deliveries: Vec::new(),
        publication,
        final_response: root.map(|r| FinalResponse {
            op: r.op.clone(),
            http_status: r.status.clone(),
            code: r.code.clone(),
        }),
        sources: SpanService::ALL.iter().map(|&s| (s, read_of(s))).collect(),
    }
}

/// The deepest step [`place`] descends to; a span below it is listed as unlinked (bounded recursion on a spool's
/// lines, whatever their parent chain).
pub const MAX_DEPTH: u32 = 16;

fn place<'a>(
    order: &[&'a SpanLine],
    k: usize,
    depth: u32,
    placed: &mut [bool],
    steps: &mut Vec<ExplainStep>,
    seen_ids: &mut Vec<&'a str>,
) {
    let (Some(l), Some(p)) = (order.get(k).copied(), placed.get_mut(k)) else {
        return;
    };
    *p = true;
    steps.push(step_of(l, depth));
    let below = depth.saturating_add(1);
    for c in &l.inline {
        steps.push(ExplainStep {
            svc: l.svc,
            op: c.op.clone(),
            kind: step_kind(&c.op),
            span_id: None,
            parent_span_id: l.span_id.clone().unwrap_or_default(),
            depth: below,
            start_unix_ns: None,
            duration_ns: c.duration_ns,
            status: if c.failed == 0 { "OK" } else { "FAILED" }.to_owned(),
            code: None,
            calls: Some(c.calls),
            failed: Some(c.failed),
            hook: None,
            policy_generation: None,
            quota: None,
            version_generation: None,
            outbox_events: None,
        });
    }
    let Some(id) = l.span_id.as_deref() else {
        return;
    };
    if below > MAX_DEPTH || seen_ids.contains(&id) {
        return;
    }
    seen_ids.push(id);
    for (c, line) in order.iter().enumerate() {
        if line.parent_span_id == id && placed.get(c) == Some(&false) {
            place(order, c, below, placed, steps, seen_ids);
        }
    }
}
