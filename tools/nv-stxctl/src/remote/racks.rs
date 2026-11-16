//! `racks snapshot` and `racks watch` (S4.21; SEAM-18 §3.21 `racks-snapshot.v1` and `racks-stream.v1`, SEAM-18 L107's
//! `nv-stxctl` row; SEAM-17 §3.20 routes): the namespace's reliable rack view, at cluster authority.
//!
//! - **Authority.** Both routes are served only on `agent.mgmt.cluster` (SEAM-18 L1705; on `agent.mgmt` they are the
//!   421 `MGT_AUTHORITY_MISMATCH`). They are the commands this build serves at `--authority cluster`, with `login`
//!   (`crate::profile` decides that before any connection). The endpoint and its trust are chosen as for every
//!   remote verb: `--endpoint` and `--ca-file`, or a cluster profile; the cluster listener presents the serving
//!   node's own chain until SEAM-13 OD-ID-23's cluster leaf exists, so the node's `MK` file pins it.
//! - **Credentials.** The session token travels only in the `Authorization` header, as every remote verb sends it;
//!   the only path parameter is the namespace, a checked SEAM-02 `ns_…` text, so nothing in a URL is a credential
//!   (SEAM-18 L107).
//! - **`racks snapshot --namespace <ns_…>`**: `GET /v1/namespaces/{namespace_id}/observability/racks/snapshot`. The
//!   table is key/value rows, then the newest view's missing collectors and its edges, one row each. Each edge keeps
//!   its own rate: rates are never added (SEAM-18 L107). Baseline age and the fast channel are separate rows; the age
//!   is `unavailable` while the snapshot carries no `generated_at` (CP-020 holds no qualified wall clock), never 0, and
//!   this command reads no fast channel. A section CP-020 has no source for prints as `unavailable (<reason>)`.
//!   `--output json` prints the body unchanged. A problem document (401, 403, 404, 421, 503) prints and exits by its
//!   kind, as every verb does: a host without CP-020 is an error exit, never an empty table.
//! - **`racks watch --namespace <ns_…> [--count <n>] [--duration <s>]`**: `GET …/observability/racks/stream`, one
//!   line per event as it arrives. It stops after `n` `baseline` events (1..=[`MAX_COUNT`], default
//!   [`DEFAULT_COUNT`]; `hello`, `reset` and other events print but do not count) or after `s` seconds (1..=
//!   [`MAX_DURATION_S`], the server's own stream limit, default [`MAX_DURATION_S`]), whichever comes first: exit 0.
//!   It is never unbounded. `--output json` prints each event's data as one JSON line.
//! - **Stream end.** The server closing the stream, a `reset` event (the cursor is gone: take a new snapshot), a
//!   connection that fails or stays silent past twice the server's keep-alive interval, all before either bound, exit
//!   13 (`transport_failure`; nothing was changed). An event larger than [`MAX_EVENT_BYTES`], or one whose data is
//!   not JSON, is refused: exit 1, an unrecognisable response.
//! - **`racks fast`** (the 30 Hz WebTransport view) is [`fast`].
//! - **Memory.** The stream is read line by line; one event's lines are held only up to [`MAX_EVENT_BYTES`], and a
//!   problem body up to the response cap every verb has.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use nv_stx_mgmt_api::events::SseEvent;
use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::NamespaceId;
use rustls::{ClientConnection, StreamOwned};
use serde_json::Value;

use super::{
    EXIT_INTERNAL, EXIT_TRANSPORT, EXIT_USAGE, Failure, MAX_RESPONSE, Output, Remote, USER_AGENT,
    connect_over, print_body, print_identity, problem_exit, report_failure, request_error,
    response_head,
};

/// `baseline` events `racks watch` prints when `--count` is not given.
pub(crate) const DEFAULT_COUNT: u32 = 10;
/// The largest `--count`.
pub(crate) const MAX_COUNT: u32 = 1000;
/// The longest `--duration`, and its default: the server closes a racks stream after at most 300 s
/// (`RacksTiming::PRODUCTION.max` in the agent's `mgmt/racks_stream.rs`).
pub(crate) const MAX_DURATION_S: u64 = 300;
/// The server's keep-alive interval (`RacksTiming::PRODUCTION.keepalive`, `: ka` after 15 s without an event); a read
/// silent for twice that is a failed connection.
const KEEPALIVE_S: u64 = 15;
/// The most bytes one event may hold, its `id:`, `event:` and `data:` lines and line ends included. Every frame the
/// agent writes carries one CP-020 page member, and a CP-020 page is a `nvpv/1` body within the host's `max_body`,
/// 256 KiB (`DEFAULT_MAX_BODY`, SEAM-16 §3.19.5; CP-020's `REPLY_BUDGET` is 224 KiB under it), so no valid event is
/// larger.
pub(crate) const MAX_EVENT_BYTES: usize = 256 * 1024;
/// The snapshot's `schema`.
const SNAPSHOT_SCHEMA: &str = "nvstx.racks.snapshot.v1";

/// The snapshot route's path for `namespace` (canonical `ns_…` text, checked by [`namespace`]).
pub(crate) fn snapshot_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/observability/racks/snapshot")
}

/// The stream route's path for `namespace` (canonical `ns_…` text, checked by [`namespace`]).
pub(crate) fn stream_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/observability/racks/stream")
}

/// `--namespace`: required, the canonical SEAM-02 `ns_…` text only, so it can never reshape the path.
///
/// # Errors
/// A usage message.
pub(crate) fn namespace(verb: &str, v: Option<&str>) -> Result<String, String> {
    let n = v.ok_or_else(|| format!("racks {verb} needs --namespace <namespace_id>"))?;
    NamespaceId::parse_text(n)
        .map(|_| n.to_owned())
        .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))
}

/// Whole decimal digits in `1..=max`, else `None`.
fn bounded(v: &str, max: u64) -> Option<u64> {
    v.parse::<u64>()
        .ok()
        .filter(|n| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (1..=max).contains(n))
}

/// `--count`: `baseline` events, `1..=`[`MAX_COUNT`], [`DEFAULT_COUNT`] when absent.
///
/// # Errors
/// A usage message.
pub(crate) fn count(v: Option<&str>) -> Result<u32, String> {
    match v {
        None => Ok(DEFAULT_COUNT),
        Some(v) => bounded(v, u64::from(MAX_COUNT))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("--count {v}: whole baseline events, 1..={MAX_COUNT}")),
    }
}

/// `--duration`: whole seconds, `1..=`[`MAX_DURATION_S`], [`MAX_DURATION_S`] when absent.
///
/// # Errors
/// A usage message.
pub(crate) fn duration(v: Option<&str>) -> Result<u64, String> {
    match v {
        None => Ok(MAX_DURATION_S),
        Some(v) => bounded(v, MAX_DURATION_S)
            .ok_or_else(|| format!("--duration {v}: whole seconds, 1..={MAX_DURATION_S}")),
    }
}

/// The milliseconds since the Unix epoch on this host's clock, `None` when it reads before the epoch.
pub(crate) fn wall_now_ms() -> Option<u64> {
    // the baseline age is a display of this host's clock against the snapshot's `generated_at`; it decides nothing,
    // so it is not SEAM-06 trusted time (as `s3.rs`'s SigV4 date), and an age it cannot form is shown unavailable
    #[allow(clippy::disallowed_methods)]
    let now = SystemTime::now();
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

/// A text cell: `-` for absent or empty, a control character as `?`.
fn cell(s: Option<&str>) -> String {
    match s {
        Some(s) if !s.is_empty() => s
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect(),
        _ => "-".to_owned(),
    }
}

/// A JSON member as a cell: a string as itself, a number as its digits, `null` or absent as `-`, anything else compact.
fn value_cell(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "-".to_owned(),
        Some(Value::String(s)) => cell(Some(s)),
        Some(other) => cell(Some(&other.to_string())),
    }
}

/// A section such as `topology`: `<state> (<reason>)` for a `{state, reason}` object, else its compact JSON.
fn section_cell(v: Option<&Value>) -> String {
    let Some(v) = v else {
        return "-".to_owned();
    };
    match (
        v.get("state").and_then(Value::as_str),
        v.get("reason").and_then(Value::as_str),
    ) {
        (Some(state), Some(reason)) => format!("{} ({})", cell(Some(state)), cell(Some(reason))),
        (Some(state), None) => cell(Some(state)),
        _ => value_cell(Some(v)),
    }
}

/// The retained range: `<seconds> s (seq <from>..<to>)`, or `none` when the ring holds nothing.
fn retained_cell(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "none (the ring holds no closed interval)".to_owned(),
        Some(r) => {
            let range = format!(
                "seq {}..{}",
                value_cell(r.get("from_seq")),
                value_cell(r.get("to_seq"))
            );
            match r.get("seconds") {
                Some(s) => format!("{} s ({range})", value_cell(Some(s))),
                None => range,
            }
        }
    }
}

/// The baseline age (SEAM-18 L107, shown apart from the fast channel): now minus `generated_at` on this host's clock,
/// or `unavailable` with why; never 0 for an unknown age.
fn baseline_age(generated_at: Option<&Value>, clock: Option<&str>, now_ms: Option<u64>) -> String {
    let Some(at) = generated_at.and_then(Value::as_str) else {
        return format!("unavailable (clock {})", cell(clock));
    };
    let Some(at_ms) = Rfc3339Millis::parse(at)
        .ok()
        .and_then(|t| t.to_unix_millis())
    else {
        return "unavailable (generated_at is not an RFC 3339 time)".to_owned();
    };
    match now_ms.and_then(|n| n.checked_sub(at_ms)) {
        Some(age) => format!("{}.{:03} s", age / 1000, age % 1000),
        None => "unavailable (generated_at is ahead of this host's clock)".to_owned(),
    }
}

/// A view's one-line summary: `seq <s>: <r> of <e> collectors reporting, <m> missing, <n> edges`.
fn view_summary(v: &Value) -> String {
    let len = |k: &str| v.get(k).and_then(Value::as_array).map_or(0, Vec::len);
    format!(
        "seq {}: {} of {} collectors reporting, {} missing, {} edges",
        value_cell(v.get("seq")),
        value_cell(v.get("reporting")),
        value_cell(v.get("expected")),
        len("missing"),
        len("edges")
    )
}

/// Rows under a header, each column as wide as its widest cell, two spaces apart.
fn columns<const N: usize>(header: [&str; N], rows: Vec<[String; N]>) -> String {
    let all: Vec<[String; N]> = core::iter::once(header.map(str::to_owned))
        .chain(rows)
        .collect();
    let mut w = [0usize; N];
    for r in &all {
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in all {
        let line: Vec<String> = r.iter().zip(w).map(|(c, wi)| format!("{c:<wi$}")).collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    s
}

/// The `racks snapshot` table (module docs); `None` when the body is not a `racks-snapshot.v1` document, and the raw
/// body is printed instead. `now_ms` is this host's wall clock, for the baseline age.
pub(crate) fn snapshot_table(body: &[u8], now_ms: Option<u64>) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    if v.get("schema").and_then(Value::as_str) != Some(SNAPSHOT_SCHEMA) {
        return None;
    }
    let scope = v.get("scope");
    let clock = v
        .get("clock")
        .and_then(|c| c.get("state"))
        .and_then(Value::as_str);
    let view = v.get("view").filter(|x| x.is_object());
    let mut rows: Vec<[String; 2]> = vec![
        [
            "TENANT".into(),
            value_cell(scope.and_then(|s| s.get("tenant_id"))),
        ],
        [
            "NAMESPACE".into(),
            value_cell(scope.and_then(|s| s.get("namespace_id"))),
        ],
        ["BASELINE-EPOCH".into(), value_cell(v.get("baseline_epoch"))],
        ["CURSOR".into(), value_cell(v.get("cursor"))],
        ["GENERATED-AT".into(), value_cell(v.get("generated_at"))],
        ["CLOCK".into(), cell(clock)],
        [
            "BASELINE-AGE".into(),
            baseline_age(v.get("generated_at"), clock, now_ms),
        ],
        // SEAM-18 L107: the fast channel is shown apart from the baseline; this command reads only the reliable view
        [
            "FAST-CHANNEL".into(),
            "not read (racks snapshot reads the reliable 1 Hz baseline only)".into(),
        ],
        ["RETAINED".into(), retained_cell(v.get("retained"))],
        [
            "VIEW".into(),
            view.map_or_else(|| "none (no closed interval yet)".to_owned(), view_summary),
        ],
    ];
    for k in [
        "topology",
        "dictionary",
        "assignment",
        "placement",
        "publishers",
    ] {
        rows.push([k.to_ascii_uppercase(), section_cell(v.get(k))]);
    }
    let mut s = columns(["FIELD", "VALUE"], rows);
    let Some(view) = view else {
        return Some(s);
    };
    let missing: Vec<[String; 1]> = view
        .get("missing")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|m| [value_cell(Some(m))])
        .collect();
    if !missing.is_empty() {
        s.push('\n');
        s.push_str(&columns(["MISSING-COLLECTOR"], missing));
    }
    // SEAM-18 L107: every edge keeps its own rate; nothing here adds rates across edges or channels
    let edges: Vec<[String; 10]> = view
        .get("edges")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|e| {
            let rate = match e.get("r") {
                None | Some(Value::Null) => "unavailable".to_owned(),
                r => value_cell(r),
            };
            [
                value_cell(e.get("p")),
                value_cell(e.get("s")),
                value_cell(e.get("d")),
                value_cell(e.get("c")),
                value_cell(e.get("u")),
                value_cell(e.get("t")),
                value_cell(e.get("b")),
                rate,
                value_cell(e.get("v")),
                value_cell(e.get("q")),
            ]
        })
        .collect();
    if !edges.is_empty() {
        s.push('\n');
        s.push_str(&columns(
            [
                "PRODUCER",
                "SRC",
                "DST",
                "CLASS",
                "PURPOSE",
                "TRANSPORT",
                "BASIS",
                "RATE-B/S",
                "CUMULATIVE",
                "QUALITY",
            ],
            edges,
        ));
    }
    Some(s)
}

/// An event over [`MAX_EVENT_BYTES`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Oversize;

/// A bounded, incremental `text/event-stream` reader: bytes in, complete events out, holding at most `max` bytes of
/// the event being read (its lines, comments and line ends included). Comments and unknown fields are skipped, and a
/// frame with no `data:` line dispatches nothing.
#[derive(Debug)]
pub(crate) struct SseReader {
    line: Vec<u8>,
    id: Option<String>,
    event: Option<String>,
    data: Option<String>,
    held: usize,
    max: usize,
}

impl SseReader {
    /// A reader that refuses an event of more than `max` bytes.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            line: Vec::new(),
            id: None,
            event: None,
            data: None,
            held: 0,
            max,
        }
    }

    /// Adds `bytes`; returns the events they completed, in order, and [`Oversize`] when the event being read passed
    /// the bound (the events before it are still returned; nothing after it is read).
    pub(crate) fn push(&mut self, bytes: &[u8]) -> (Vec<SseEvent>, Option<Oversize>) {
        let mut out = Vec::new();
        for piece in bytes.split_inclusive(|b| *b == b'\n') {
            self.held = self.held.saturating_add(piece.len());
            if self.held > self.max {
                return (out, Some(Oversize));
            }
            self.line.extend_from_slice(piece);
            if !self.line.ends_with(b"\n") {
                continue;
            }
            let raw = std::mem::take(&mut self.line);
            let line = raw.strip_suffix(b"\n").unwrap_or(raw.as_slice());
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                if let Some(data) = self.data.take() {
                    out.push(SseEvent {
                        id: self.id.take(),
                        event: self.event.take().unwrap_or_else(|| "message".to_owned()),
                        data,
                    });
                }
                self.id = None;
                self.event = None;
                self.held = 0;
                continue;
            }
            if line.starts_with(b":") {
                continue;
            }
            let line = String::from_utf8_lossy(line);
            let (field, value) = line.split_once(':').unwrap_or((&line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value).to_owned();
            match field {
                "id" => self.id = Some(value),
                "event" => self.event = Some(value),
                "data" => {
                    self.data = Some(match self.data.take() {
                        Some(d) => format!("{d}\n{value}"),
                        None => value,
                    });
                }
                _ => {}
            }
        }
        (out, None)
    }
}

/// A byte source the watch reads with a deadline: the TLS stream, or a test's canned bytes.
pub(crate) trait TimedRead: Read {
    /// Bounds the next read to `d`.
    ///
    /// # Errors
    /// The socket's.
    fn set_timeout(&mut self, d: Duration) -> io::Result<()>;
}

impl TimedRead for StreamOwned<ClientConnection, std::net::TcpStream> {
    fn set_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.sock.set_read_timeout(Some(d))
    }
}

/// When the watch stops.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Bounds {
    /// `baseline` events to print.
    pub(crate) count: u32,
    /// When `--duration` has passed.
    pub(crate) deadline: Instant,
    /// The longest read with no byte before the connection counts as failed.
    pub(crate) silence: Duration,
}

/// What one event did to the watch.
enum Step {
    Continue,
    /// The watch ends with this exit code.
    Done(u8),
}

/// The state of one watch while its events are printed.
struct Printer {
    output: Output,
    count: u32,
    seen: u32,
}

impl Printer {
    /// Prints `e` and says whether the watch goes on (module docs: the count, a reset, malformed data).
    fn event(&mut self, e: &SseEvent, out: &mut impl Write, err: &mut impl Write) -> Step {
        let Ok(data) = serde_json::from_str::<Value>(&e.data) else {
            let _ = writeln!(
                err,
                "nv-stxctl: racks watch: a `{}` event carries data that is not JSON; refused",
                cell(Some(&e.event))
            );
            return Step::Done(EXIT_INTERNAL);
        };
        match self.output {
            // one JSON line per event: the data as received when it is one line, else its compact form
            Output::Json | Output::Agent | Output::Raw if e.data.contains(['\n', '\r']) => {
                let _ = writeln!(out, "{data}");
            }
            Output::Json | Output::Agent | Output::Raw => {
                let _ = writeln!(out, "{}", e.data);
            }
            Output::Table => {
                let _ = writeln!(out, "{}", event_line(e, &data));
            }
        }
        let _ = out.flush();
        match e.event.as_str() {
            "baseline" => {
                self.seen = self.seen.saturating_add(1);
                if self.seen >= self.count {
                    let _ = writeln!(
                        err,
                        "racks watch: {} baseline event(s): --count reached",
                        self.seen
                    );
                    return Step::Done(0);
                }
                Step::Continue
            }
            // SEAM-18 INV-TEL-26: a reset ends the stream; the cursor is gone and a new snapshot is needed
            "reset" => {
                let _ = writeln!(
                    err,
                    "nv-stxctl: racks watch: the stream was reset ({}) after {} baseline event(s): take a new \
                     `racks snapshot`, then watch again",
                    value_cell(data.get("reason")),
                    self.seen
                );
                Step::Done(EXIT_TRANSPORT)
            }
            _ => Step::Continue,
        }
    }
}

/// One table line for an event.
fn event_line(e: &SseEvent, data: &Value) -> String {
    match e.event.as_str() {
        "hello" => {
            let retained = match data.get("retained") {
                None | Some(Value::Null) => "none".to_owned(),
                Some(r) => format!(
                    "{}..{}",
                    value_cell(r.get("from_seq")),
                    value_cell(r.get("to_seq"))
                ),
            };
            format!(
                "hello schema={} epoch={} retained={retained} period_ms={} fast-channel=not-read",
                value_cell(data.get("schema")),
                value_cell(data.get("baseline_epoch")),
                value_cell(data.get("period_ms"))
            )
        }
        "baseline" => {
            let len = |k: &str| data.get(k).and_then(Value::as_array).map_or(0, Vec::len);
            format!(
                "baseline id={} seq={} reporting={}/{} missing={} edges={}",
                cell(e.id.as_deref()),
                value_cell(data.get("seq")),
                value_cell(data.get("reporting")),
                value_cell(data.get("expected")),
                len("missing"),
                len("edges")
            )
        }
        "reset" => format!(
            "reset reason={} new_baseline_epoch={} snapshot_required={}",
            value_cell(data.get("reason")),
            value_cell(data.get("new_baseline_epoch")),
            value_cell(data.get("snapshot_required"))
        ),
        other => format!(
            "{} id={} {}",
            cell(Some(other)),
            cell(e.id.as_deref()),
            cell(Some(&e.data))
        ),
    }
}

/// Reports a failed watch: a watch changes nothing, so every failure is a transport failure, never "outcome unknown".
fn fail(r: &Remote, msg: String, err: &mut impl Write) -> u8 {
    report_failure(r, &Failure { msg, sent: true }, err);
    EXIT_TRANSPORT
}

/// Feeds stream bytes to `reader` and prints the events they complete; `Some(code)` ends the watch (the count, a reset,
/// malformed data, or an event over [`MAX_EVENT_BYTES`]).
fn feed_events(
    reader: &mut SseReader,
    printer: &mut Printer,
    bytes: &[u8],
    out: &mut impl Write,
    err: &mut impl Write,
) -> Option<u8> {
    let (events, over) = reader.push(bytes);
    for e in &events {
        if let Step::Done(code) = printer.event(e, out, err) {
            return Some(code);
        }
    }
    over.map(|Oversize| {
        let _ = writeln!(
            err,
            "nv-stxctl: racks watch: an event larger than {MAX_EVENT_BYTES} bytes was refused"
        );
        EXIT_INTERNAL
    })
}

/// Reads one racks stream response from `src` (the request already sent) until a bound, the stream's end or a
/// refusal (module docs). `pin`, when given, is printed as the node's identity once the head arrived.
pub(crate) fn watch_over<S: TimedRead>(
    r: &Remote,
    src: &mut S,
    pin: Option<MgmtPin>,
    bounds: Bounds,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let mut resp = Vec::new();
    let mut head: Option<(u16, usize)> = None;
    let mut reader = SseReader::new(MAX_EVENT_BYTES);
    let mut printer = Printer {
        output: r.output,
        count: bounds.count,
        seen: 0,
    };
    let mut chunk = [0u8; 8192];
    let ended_by_bound = loop {
        let left = bounds.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break true;
        }
        if let Err(e) = src.set_timeout(left.min(bounds.silence)) {
            return fail(r, e.to_string(), err);
        }
        let n = match src.read(&mut chunk) {
            Ok(0) => break false,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && head.is_some() => break false,
            // the duration passed while the server was quiet: a clean end
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() >= bounds.deadline =>
            {
                break true;
            }
            Err(e) => return fail(r, e.to_string(), err),
        };
        let bytes = chunk.get(..n).unwrap_or_default();
        match head {
            Some((200, _)) => {
                if let Some(code) = feed_events(&mut reader, &mut printer, bytes, out, err) {
                    return code;
                }
            }
            Some(_) => {
                resp.extend_from_slice(bytes);
                if resp.len() > MAX_RESPONSE {
                    return fail(r, "response larger than 1 MiB".to_owned(), err);
                }
            }
            None => {
                resp.extend_from_slice(bytes);
                match response_head(&resp) {
                    Ok(Some((status, at))) => {
                        head = Some((status, at));
                        if let Some(pin) = pin {
                            print_identity(r, pin, err);
                        }
                        if status == 200 {
                            let rest = resp.split_off(at);
                            if let Some(code) =
                                feed_events(&mut reader, &mut printer, &rest, out, err)
                            {
                                return code;
                            }
                        }
                    }
                    Ok(None) if resp.len() > MAX_RESPONSE => {
                        return fail(r, "no complete HTTP response".to_owned(), err);
                    }
                    Ok(None) => {}
                    Err(f) => return fail(r, f.msg, err),
                }
            }
        }
    };
    match head {
        Some((200, _)) if ended_by_bound => {
            let _ = writeln!(
                err,
                "racks watch: {} baseline event(s): --duration reached",
                printer.seen
            );
            0
        }
        // the server ended the stream before either bound: never a success (its own 300 s limit, CP-020 gone)
        Some((200, _)) => {
            let _ = writeln!(
                err,
                "nv-stxctl: racks watch: the server ended the stream after {} of {} baseline event(s), before \
                 --count or --duration",
                printer.seen, printer.count
            );
            EXIT_TRANSPORT
        }
        Some((status, at)) => {
            let body = resp.get(at..).unwrap_or_default();
            print_body(r, body, out);
            let _ = writeln!(err, "HTTP {status}");
            problem_exit(body)
        }
        None => fail(r, "no complete HTTP response".to_owned(), err),
    }
}

/// `racks watch`: the stream request over one verified connection, then [`watch_over`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn watch(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    namespace: &str,
    count: u32,
    duration_s: u64,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let deadline = Instant::now() + Duration::from_secs(duration_s);
    // SEAM-18 L107: the token goes only in the Authorization header; the path holds the checked namespace alone
    let req = match get_request(&stream_path(namespace), host, token, USER_AGENT) {
        Ok(q) => q,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    let mut cfg = match mgmt_client_config(pin) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_TRANSPORT;
        }
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut tls = match connect_over(&r.host, r.port, cfg) {
        Ok(t) => t,
        Err(f) => {
            report_failure(r, &f, err);
            return EXIT_TRANSPORT;
        }
    };
    if let Err(e) = tls.write_all(req.as_bytes()).and_then(|()| tls.flush()) {
        return fail(r, e.to_string(), err);
    }
    let bounds = Bounds {
        count,
        deadline,
        silence: Duration::from_secs(KEEPALIVE_S.saturating_mul(2)),
    };
    watch_over(r, &mut tls, Some(pin), bounds, out, err)
}

// S4.21 slice B: `racks fast`, the 30 Hz WebTransport client (the Cargo feature `fast`)
pub(crate) mod fast;

#[cfg(test)]
mod tests;
