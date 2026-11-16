//! The agent contract (S2.19 slice 2; plan `PLANS/implementation/notes/S2.19-agent-cli.md` §2 rules 1, 2, 5, 7 and 8;
//! XO rulings D1, D2, D4, D5).
//!
//! - **`--output agent` is always the default** (D1), for every command: remote, local, console, S3 and offline. Nothing
//!   changes it but `--output` or a profile's `output`: no TTY or pipe sniffing. `table` keeps today's human output,
//!   `json` and `raw` today's bytes (the body exactly as received: `tools/pdk-mcp` reads it).
//! - **One envelope.** `main` runs the command as `json` with its stdout and stderr captured, then prints one JSON
//!   document on stdout ([`envelope`]): `schema` (`nv-stxctl.v1/<command-id>`), `ok`, `exit`, `command`,
//!   `authority`, `endpoint`, `node_id`, `operation`, `http_status`, `etag`, `idempotency_key`, `result`,
//!   `next_cursor`, `warnings`, `error` and `messages`. A member is only ever added; a removal or a change of meaning
//!   is `nv-stxctl.v2`.
//! - **`result`** is what the command printed: a JSON answer spliced in byte for byte after a well-formedness check,
//!   never re-serialised (SEAM-17's exact-numeric rule); JSON Lines as an array of the lines, each spliced; other text
//!   as a JSON string; bytes that are not UTF-8 as `{"encoding":"base64url","data":…}`; nothing as `null`. A problem
//!   document is never the result: it is `error.problem`.
//! - **One error object** on failure ([`error_object`]): `kind` (the problem's `code`, an `ErrorKind`, the code a
//!   failed operation or an S3 answer names, or the CLI's own `invalid_argument`, `transport_failure`,
//!   `outcome_unknown`, `accepted` (17) or `partially_succeeded` (15)), `detail_code`, `message`, `exit`, `effect`,
//!   `retry {class, after_ms}`, `retryable`, `reconcile`, `operation_id`, `request_id`, `http_status`,
//!   `idempotency_key`, `replay` (an argv array, never a shell string), `hint` (the CLI's, never the server's), `state`
//!   (an operation's state, D5) and `problem` (the server's problem+json, verbatim). `retryable` is true only when
//!   `effect` is `none` and `retry.class` is `backoff`, `reselect` or `client_restart`: `refresh` re-reads and
//!   re-derives the request first, and `reconcile` resolves the outcome first (SEAM-20 INV-ERR-14).
//! - **Exit codes are SEAM-20 §3.26's table, unchanged** (D4): [`EXIT_TOML`], `schemas/errors/cli-exit-codes.v1.toml`,
//!   with the CLI's agent action per row ([`HINTS`]). nv-stxctl adds no code of its own.
//! - **stderr** carries one human line on failure, and nothing on success; the command's other stderr lines are in
//!   `messages` (they never hold a secret: no command writes one there).
//! - The observations a stdout cannot carry (the endpoint, the node's verified identity, the HTTP status, the `ETag`,
//!   the `Idempotency-Key` sent and an S3 answer's `x-nv-stx-error-code`) are recorded by the three exchanges
//!   (`remote::exchange_over`, `local::exchange`, `s3::exchange`) into a thread-local [`Seen`] while an envelope is
//!   being built, and nowhere else.

use std::cell::{Cell, RefCell};
use std::io::Write;

use nv_stx_errors::map::problem::Problem;
use nv_stx_errors::{Effect, registry};
use serde::Serialize;
use serde_json::Value;

use crate::commands::{self, Command};
use crate::remote::Output;

/// The envelope's schema family: `schema` is `nv-stxctl.v1/<command-id>`.
pub(crate) const ENVELOPE_VERSION: &str = "nv-stxctl.v1";
/// The exit table of SEAM-20 §3.26 in its machine form (read, never restated: [`exit_rows`]).
pub(crate) const EXIT_TOML: &str = include_str!("../../../schemas/errors/cli-exit-codes.v1.toml");

/// The CLI's agent action per exit code (plan §2 rule 7): `hint` in the error object, `action` in `schema`'s exit
/// table. Held to [`EXIT_TOML`] row for row by the tests.
pub(crate) const HINTS: [(u8, &str); 17] = [
    (0, "use result"),
    (1, "stop and report"),
    (
        2,
        "fix the arguments: `nv-stxctl schema` lists every command and its arguments",
    ),
    (3, "log in (`nv-stxctl login`), then retry"),
    (4, "stop: a role is missing"),
    (5, "re-list; never infer existence"),
    (6, "re-read, re-derive the request, retry once"),
    (7, "stop, or free capacity"),
    (8, "read error; it is an operator decision"),
    (
        9,
        "stop; `nv-stxctl capabilities show` names what is installed",
    ),
    (10, "back off per error.retry, then retry"),
    (11, "back off per error.retry, then retry"),
    (
        12,
        "reconcile with `nv-stxctl operations show`, or replay with the same idempotency key (error.replay); never a \
         new key",
    ),
    (13, "nothing was done: safe to retry"),
    (14, "stop and report"),
    (15, "read the per-item result"),
    (
        17,
        "accepted, not complete: `nv-stxctl operations show <op_id> --wait`",
    ),
];

/// What the exchanges saw while one command ran (see the module documentation).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Seen {
    /// The last endpoint reached: `https://<host>:<port>` or `unix:<socket>`.
    pub(crate) endpoint: Option<String>,
    /// The node's ID from its verified `MK` pin.
    pub(crate) node_id: Option<String>,
    /// The last HTTP status.
    pub(crate) http_status: Option<u16>,
    /// The last `ETag`.
    pub(crate) etag: Option<String>,
    /// The last `Idempotency-Key` sent.
    pub(crate) idempotency_key: Option<String>,
    /// The last S3 answer's `x-nv-stx-error-code`.
    pub(crate) error_code: Option<String>,
}

thread_local! {
    /// The observations of the command running under [`run`] in `agent` mode; `None` otherwise.
    static SEEN: RefCell<Option<Seen>> = const { RefCell::new(None) };
    /// The output mode `main` gave a local verb (which has no `--output` of its own); `table` when unset.
    static LOCAL_OUTPUT: Cell<Output> = const { Cell::new(Output::Table) };
}

/// The output mode of the running command: `table` unless `main` set another. A local verb prints by it; a remote verb
/// runs as `json` under `agent`, and only `system observability apply` asks (S2.19 slice 3: declarative under `agent`).
pub(crate) fn local_output() -> Output {
    LOCAL_OUTPUT.with(Cell::get)
}

fn observe(f: impl FnOnce(&mut Seen)) {
    SEEN.with(|s| {
        if let Some(seen) = s.borrow_mut().as_mut() {
            f(seen);
        }
    });
}

/// The header `name`'s value in an HTTP head (`name` lowercase), if it holds one line of visible text. Only the head is
/// read: whatever follows its blank line (a request body, which may hold a password) is never looked at.
pub(crate) fn header(head: &[u8], name: &str) -> Option<String> {
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(head.len());
    let text = std::str::from_utf8(head.get(..end)?).ok()?;
    text.split("\r\n").skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
            .filter(|v| !v.is_empty() && v.bytes().all(|b| (0x20..=0x7e).contains(&b)))
    })
}

/// A request is about to be sent to `endpoint` with `head` (its first part): the endpoint and the key it carries.
pub(crate) fn seen_request(endpoint: impl FnOnce() -> String, head: Option<&[u8]>) {
    observe(|s| {
        s.endpoint = Some(endpoint());
        if let Some(k) = head.and_then(|h| header(h, "idempotency-key")) {
            s.idempotency_key = Some(k);
        }
    });
}

/// An answer arrived: its status and the head's `ETag` and `x-nv-stx-error-code`.
pub(crate) fn seen_response(status: u16, head: &[u8]) {
    observe(|s| {
        s.http_status = Some(status);
        if let Some(e) = header(head, "etag") {
            s.etag = Some(e);
        }
        if let Some(c) = header(head, "x-nv-stx-error-code") {
            s.error_code = Some(c);
        }
    });
}

/// The node's verified identity.
pub(crate) fn seen_node(id: String) {
    observe(|s| s.node_id = Some(id));
}

/// `argv` without its one `--output <mode>`, and that mode. The local verbs take no `--output` of their own, so `main`
/// takes it off for them; the remote and console grammars parse it themselves.
///
/// # Errors
/// A usage message: `--output` twice, without a value or with an unknown one.
pub(crate) fn strip_output<'a>(argv: &[&'a str]) -> Result<(Vec<&'a str>, Option<Output>), String> {
    let mut rest = Vec::with_capacity(argv.len());
    let mut mode = None;
    let mut it = argv.iter();
    while let Some(&a) = it.next() {
        if a != "--output" {
            rest.push(a);
            continue;
        }
        let v = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or("--output needs a value: agent, table, json or raw")?;
        if mode.replace(crate::remote::output(v)?).is_some() {
            return Err("--output given twice".to_owned());
        }
    }
    Ok((rest, mode))
}

/// One exit row of [`EXIT_TOML`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ExitRow {
    /// The exit code.
    pub(crate) code: u8,
    /// The meaning SEAM-20 §3.26 gives it.
    pub(crate) meaning: String,
    /// The kinds the row names (`kinds`, then `effect_kinds`).
    pub(crate) kinds: Vec<String>,
    /// The CLI's agent action ([`HINTS`]).
    pub(crate) action: &'static str,
}

/// The exit table, read from [`EXIT_TOML`] (empty only if the compiled-in file were malformed, which the tests refuse).
pub(crate) fn exit_rows() -> Vec<ExitRow> {
    let Ok(t) = toml::from_str::<toml::Table>(EXIT_TOML) else {
        return Vec::new();
    };
    let strings = |v: Option<&toml::Value>| -> Vec<String> {
        v.and_then(toml::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    t.get("exit")
        .and_then(toml::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| {
                    let code = u8::try_from(r.get("code")?.as_integer()?).ok()?;
                    let mut kinds = strings(r.get("kinds"));
                    kinds.extend(strings(r.get("effect_kinds")));
                    Some(ExitRow {
                        code,
                        meaning: r.get("meaning")?.as_str()?.to_owned(),
                        kinds,
                        action: hint(code),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The CLI's agent action for `code`.
pub(crate) fn hint(code: u8) -> &'static str {
    HINTS
        .iter()
        .find(|(c, _)| *c == code)
        .map_or("stop and report", |(_, h)| h)
}

/// A JSON value's text (the envelope's own members are plain data: serialisation cannot fail).
fn j(v: impl Serialize) -> String {
    serde_json::to_string(&v).unwrap_or_else(|_| "null".to_owned())
}

/// Whether `b` is one well-formed JSON text.
fn well_formed(b: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(b).is_ok()
}

/// `b` without leading and trailing ASCII whitespace.
fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e.saturating_add(1));
    b.get(start..end).unwrap_or_default()
}

/// What a command printed on stdout, as the envelope's `result` (see the module documentation).
pub(crate) fn result_json(stdout: &[u8]) -> String {
    let t = trim(stdout);
    if t.is_empty() {
        return "null".to_owned();
    }
    if well_formed(t) {
        // spliced byte for byte: never re-serialised, so an exact number stays exact
        return String::from_utf8_lossy(t).into_owned();
    }
    let lines: Vec<&[u8]> = t
        .split(|c| *c == b'\n')
        .map(trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() > 1 && lines.iter().all(|l| well_formed(l)) {
        let parts: Vec<String> = lines
            .iter()
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        return format!("[{}]", parts.join(","));
    }
    match std::str::from_utf8(stdout) {
        Ok(text) => j(text),
        Err(_) => format!(
            "{{\"encoding\":\"base64url\",\"data\":{}}}",
            j(nv_stx_mgmt_api::recovery::b64url_encode(stdout))
        ),
    }
}

/// The error object's members, in their printed order.
#[derive(Debug, Default)]
struct ErrorParts {
    kind: String,
    detail_code: Option<String>,
    message: String,
    effect: Option<&'static str>,
    retry: Option<String>,
    retry_class: Option<&'static str>,
    reconcile: Option<String>,
    operation_id: Option<String>,
    request_id: Option<String>,
    http_status: Option<u16>,
    state: Option<String>,
    problem: Option<String>,
}

/// The snake-case name of `e` (SEAM-20 §3.4).
fn effect_name(e: Effect) -> &'static str {
    match e {
        Effect::None => "none",
        Effect::Unknown => "unknown",
        Effect::Partial => "partial",
        Effect::Committed => "committed",
    }
}

/// The CLI's kind for an exit with no problem and no registered code.
fn exit_kind(code: u8) -> String {
    match code {
        2 => "invalid_argument".to_owned(),
        12 => "outcome_unknown".to_owned(),
        13 => "transport_failure".to_owned(),
        15 => "partially_succeeded".to_owned(),
        17 => "accepted".to_owned(),
        c => exit_rows()
            .into_iter()
            .find(|r| r.code == c)
            .and_then(|r| r.kinds.into_iter().next())
            .unwrap_or_else(|| "internal".to_owned()),
    }
}

/// The error parts of a failure: from a problem document when stdout is one, else from a registered code the answer
/// named (a failed operation's `error.detail_code`, an S3 `x-nv-stx-error-code`), else from the exit code alone.
fn error_parts(exit: u8, stdout: &[u8], message: Option<String>, seen: &Seen) -> ErrorParts {
    let fallback = || {
        exit_rows()
            .into_iter()
            .find(|r| r.code == exit)
            .map_or_else(|| "failed".to_owned(), |r| r.meaning)
    };
    if let Ok(p) = serde_json::from_slice::<Problem>(stdout) {
        let class = p.retry.class.name();
        return ErrorParts {
            kind: p.code.clone(),
            detail_code: p.detail_code.clone(),
            message: if p.detail.is_empty() {
                p.title.clone()
            } else {
                p.detail.clone()
            },
            effect: Some(effect_name(p.effect)),
            retry: Some(j(p.retry)),
            retry_class: Some(class),
            reconcile: p.reconcile.as_ref().map(j),
            operation_id: p.operation_id.clone(),
            request_id: Some(p.request_id.clone()),
            http_status: Some(p.status),
            state: None,
            problem: Some(String::from_utf8_lossy(trim(stdout)).into_owned()),
        };
    }
    let body: Option<Value> = serde_json::from_slice(trim(stdout)).ok();
    let member = |k: &str| {
        body.as_ref()
            .and_then(|b| b.get(k))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let detail_code = body
        .as_ref()
        .and_then(|b| b.pointer("/error/detail_code"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| seen.error_code.clone());
    let entry = detail_code.as_deref().and_then(registry::lookup_name);
    let state = member("state");
    let (kind, effect, class) = match (exit, entry) {
        (17, _) => ("accepted".to_owned(), Some("none"), None),
        // S2.19 slice 3: a waited operation that ended cancelled is `cancelled` (retry `no`, kinds.v1.toml), not a
        // transport failure, though both exit 13
        (13, None) if state.as_deref() == Some("cancelled") => {
            ("cancelled".to_owned(), Some("none"), Some("no"))
        }
        (12, e) => (
            e.map_or_else(|| exit_kind(12), |e| e.kind().public_code().to_owned()),
            Some("unknown"),
            Some("reconcile"),
        ),
        (13, None) => (exit_kind(13), Some("none"), Some("backoff")),
        (2, None) => (exit_kind(2), Some("none"), Some("no")),
        // the code's registered defaults: the answer named the code, not a problem with its own effect and retry
        (_, Some(e)) => (
            e.kind().public_code().to_owned(),
            Some(effect_name(e.effect())),
            Some(e.retry().name()),
        ),
        (c, None) => (exit_kind(c), None, None),
    };
    ErrorParts {
        kind,
        detail_code,
        message: message.unwrap_or_else(fallback),
        effect,
        retry: class.map(|c| format!("{{\"class\":{}}}", j(c))),
        retry_class: class,
        reconcile: None,
        operation_id: (exit == 17).then(|| member("id")).flatten(),
        request_id: None,
        http_status: seen.http_status,
        state,
        problem: None,
    }
}

/// Whether a failure may be retried as it is: effect `none` and a class that repeats the same request (plan §2 rule
/// 8 as reviewed: `refresh` re-derives the request first, `reconcile` resolves the outcome first).
pub(crate) fn retryable(effect: Option<&str>, class: Option<&str>) -> bool {
    effect == Some("none") && matches!(class, Some("backoff" | "reselect" | "client_restart"))
}

/// The argv that replays a keyed mutation with the same key (`--idempotency-key` set to `key`).
fn replay_argv(argv: &[&str], key: &str) -> Vec<String> {
    let mut out = vec!["nv-stxctl".to_owned()];
    let mut it = argv.iter();
    while let Some(&a) = it.next() {
        if a == "--idempotency-key" {
            let _ = it.next();
            continue;
        }
        out.push(a.to_owned());
    }
    out.extend(["--idempotency-key".to_owned(), key.to_owned()]);
    out
}

/// The error object of a failed run.
pub(crate) fn error_object(
    exit: u8,
    stdout: &[u8],
    message: Option<String>,
    seen: &Seen,
    argv: &[&str],
    command: Option<&Command>,
) -> String {
    let p = error_parts(exit, stdout, message, seen);
    let keyed = command.is_some_and(|c| c.args.iter().any(|a| a.flag == Some("--idempotency-key")));
    let replay = seen
        .idempotency_key
        .as_deref()
        .filter(|_| keyed)
        .map(|k| replay_argv(argv, k));
    let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "null".to_owned());
    format!(
        "{{\"kind\":{},\"detail_code\":{},\"message\":{},\"exit\":{exit},\"effect\":{},\"retry\":{},\
         \"retryable\":{},\"reconcile\":{},\"operation_id\":{},\"request_id\":{},\"http_status\":{},\
         \"idempotency_key\":{},\"replay\":{},\"hint\":{},\"state\":{},\"problem\":{}}}",
        j(&p.kind),
        j(&p.detail_code),
        j(&p.message),
        j(p.effect),
        opt(&p.retry),
        retryable(p.effect, p.retry_class),
        opt(&p.reconcile),
        j(&p.operation_id),
        j(&p.request_id),
        j(p.http_status.or(seen.http_status)),
        j(&seen.idempotency_key),
        j(&replay),
        j(hint(exit)),
        j(&p.state),
        opt(&p.problem),
    )
}

/// Whether a stderr line is one the envelope carries in its own members (the identity, the status, the cursor).
fn folded(line: &str) -> bool {
    (line.starts_with("node ") && line.contains(" fingerprint ") && line.contains("(verified: "))
        || line.starts_with("HTTP ")
        || line.starts_with("next cursor: ")
}

/// The human message of a failure: the first `nv-stxctl: ` line the command wrote, else its last line.
fn message_of(lines: &[&str]) -> Option<String> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix("nv-stxctl: "))
        .or_else(|| lines.last().copied())
        .map(str::to_owned)
}

/// One run, as the envelope reports it.
pub(crate) struct Ran<'a> {
    /// The argv as given (it never holds a secret: the parsers refuse one).
    pub(crate) argv: &'a [&'a str],
    /// The command the argv names, if any.
    pub(crate) command: Option<&'static Command>,
    /// The exit code.
    pub(crate) exit: u8,
    /// What the command printed on stdout.
    pub(crate) stdout: &'a [u8],
    /// What it printed on stderr.
    pub(crate) stderr: &'a [u8],
    /// What the exchanges saw.
    pub(crate) seen: &'a Seen,
}

/// The envelope, one line of JSON without its newline.
pub(crate) fn envelope(r: &Ran<'_>) -> String {
    let text = String::from_utf8_lossy(r.stderr);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let messages: Vec<&str> = lines.iter().copied().filter(|l| !folded(l)).collect();
    let id = r.command.map_or("unknown", |c| c.id);
    let problem = r.exit != 0 && serde_json::from_slice::<Problem>(r.stdout).is_ok();
    let result = if problem {
        "null".to_owned()
    } else {
        result_json(r.stdout)
    };
    let body: Option<Value> = serde_json::from_str(&result).ok();
    let next_cursor = body
        .as_ref()
        .and_then(|b| b.get("next_cursor"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let warnings = body
        .as_ref()
        .and_then(|b| b.get("warnings"))
        .filter(|w| w.is_array())
        .map_or_else(|| "[]".to_owned(), j);
    let error = if r.exit == 0 {
        "null".to_owned()
    } else {
        error_object(
            r.exit,
            r.stdout,
            message_of(&lines),
            r.seen,
            r.argv,
            r.command,
        )
    };
    format!(
        "{{\"schema\":{},\"ok\":{},\"exit\":{},\"command\":{},\"authority\":{},\"endpoint\":{},\"node_id\":{},\
         \"operation\":{},\"http_status\":{},\"etag\":{},\"idempotency_key\":{},\"result\":{result},\
         \"next_cursor\":{},\"warnings\":{warnings},\"error\":{error},\"messages\":{}}}",
        j(format!("{ENVELOPE_VERSION}/{id}")),
        r.exit == 0,
        r.exit,
        j(r.command.map_or(&[][..], |c| c.words)),
        j(r.command.map(|c| c.authority)),
        j(&r.seen.endpoint),
        j(&r.seen.node_id),
        j(r.command.and_then(|c| c.ops.last()).map(|o| o.id())),
        j(r.seen.http_status),
        j(&r.seen.etag),
        j(&r.seen.idempotency_key),
        j(&next_cursor),
        j(messages),
    )
}

/// A writer that keeps a copy of what it writes and passes it on (`--password-prompt`: the prompt must reach the
/// terminal's user while the envelope is being built).
struct Tee<'a> {
    buf: Vec<u8>,
    inner: &'a mut dyn Write,
}

impl Write for Tee<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        let _ = self.inner.write_all(b);
        let _ = self.inner.flush();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Runs `f` in `mode`: `agent` captures its output and prints the envelope (and one stderr line on failure); any
/// other mode lets it print as it always has. `local` is the mode a local verb reads ([`local_output`]).
pub(crate) fn run(
    mode: Output,
    argv: &[&str],
    command: Option<&'static Command>,
    f: impl FnOnce(&mut dyn Write, &mut dyn Write) -> u8,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let previous = LOCAL_OUTPUT.with(|m| m.replace(mode));
    let code = if mode == Output::Agent {
        SEEN.with(|s| *s.borrow_mut() = Some(Seen::default()));
        let mut stdout = Vec::new();
        let (code, stderr) = if argv.contains(&"--password-prompt") {
            let mut tee = Tee {
                buf: Vec::new(),
                inner: err,
            };
            let code = f(&mut stdout, &mut tee);
            (code, tee.buf)
        } else {
            let mut stderr = Vec::new();
            let code = f(&mut stdout, &mut stderr);
            (code, stderr)
        };
        let seen = SEEN.with(|s| s.borrow_mut().take()).unwrap_or_default();
        finish(
            &Ran {
                argv,
                command,
                exit: code,
                stdout: &stdout,
                stderr: &stderr,
                seen: &seen,
            },
            out,
            err,
        )
    } else {
        f(out, err)
    };
    LOCAL_OUTPUT.with(|m| m.set(previous));
    code
}

/// Prints `r`'s envelope and, on failure, one human line on stderr; returns its exit.
fn finish(r: &Ran<'_>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let _ = writeln!(out, "{}", envelope(r));
    let _ = out.flush();
    if r.exit != 0 {
        let text = String::from_utf8_lossy(r.stderr);
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let message = message_of(&lines).unwrap_or_else(|| "failed".to_owned());
        let _ = writeln!(err, "nv-stxctl: {message} (exit {})", r.exit);
    }
    r.exit
}

/// A usage error found before any command ran: in `agent` mode an envelope whose error is `invalid_argument` (exit 2),
/// otherwise the message and `usage` on stderr, as before.
pub(crate) fn refuse(
    mode: Output,
    argv: &[&str],
    command: Option<&'static Command>,
    message: &str,
    usage: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    // per SEAM-20 §3.26, invalid_argument with nothing done (2)
    let code = crate::core::usage_exit();
    if mode == Output::Agent {
        let stderr = format!("nv-stxctl: {message}\n");
        return finish(
            &Ran {
                argv,
                command,
                exit: code,
                stdout: &[],
                stderr: stderr.as_bytes(),
                seen: &Seen::default(),
            },
            out,
            err,
        );
    }
    let _ = writeln!(err, "nv-stxctl: {message}");
    if !usage.is_empty() {
        let _ = writeln!(err, "{usage}");
    }
    code
}

/// The command `argv` names: the one whose words are the longest prefix of argv's words (the arguments that are not
/// options or their values), at console authority or not, preferring the one most of whose options argv uses (`login`
/// at node authority is the password login or the key-pair one).
pub(crate) fn identify(argv: &[&str], console: bool) -> Option<&'static Command> {
    let valued = |f: &str| {
        commands::NODE_OPTIONS
            .iter()
            .chain(commands::CONSOLE_OPTIONS)
            .chain(commands::COMMANDS.iter().flat_map(|c| c.args))
            .any(|a| a.flag == Some(f) && a.kind == commands::ArgKind::Option)
    };
    let mut words = Vec::new();
    let mut flags = Vec::new();
    let mut it = argv.iter();
    while let Some(&a) = it.next() {
        if a.starts_with("--") {
            flags.push(a);
            if valued(a) {
                let _ = it.next();
            }
        } else {
            words.push(a);
        }
    }
    let cluster = argv.windows(2).any(|w| w == ["--authority", "cluster"])
        || argv.contains(&"--authority=cluster");
    commands::COMMANDS
        .iter()
        .filter(|c| words.starts_with(c.words))
        .filter(|c| match c.transport {
            commands::Transport::Console => console,
            commands::Transport::Mgmt => !console,
            _ => true,
        })
        .max_by_key(|c| {
            let used = c
                .args
                .iter()
                .filter(|a| a.flag.is_some_and(|f| flags.contains(&f)))
                .count();
            // S4.21: a node and a cluster command can share words and options (`login`); the one whose authority
            // the argv names wins a tie.
            let authority = (c.authority == commands::Authority::Cluster) == cluster;
            (c.words.len(), used, authority)
        })
}

/// The `schema` document's agent members (plan §2 rule 4): the output modes, the envelope and error JSON Schemas and
/// the exit table.
pub(crate) fn schema_members() -> Value {
    serde_json::json!({
        "output_modes": {
            "option": "--output",
            "default": "agent",
            "values": {
                "agent": "one nv-stxctl.v1 JSON envelope on stdout (the default for every command; no TTY sniffing)",
                "table": "the human output: tables, or the body and a newline",
                "json": "the body exactly as received (tools/pdk-mcp reads it)",
                "raw": "today's bytes exactly, as json",
            },
            "applies_to": "every command; a profile's output member may select it",
        },
        "envelope_schema": envelope_schema(),
        "error_schema": error_schema(),
        "exit_codes": exit_rows(),
    })
}

/// The envelope's JSON Schema (draft 2020-12).
pub(crate) fn envelope_schema() -> Value {
    let s = |t: Value| serde_json::json!({ "type": t });
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "nv-stxctl.v1/envelope",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "schema", "ok", "exit", "command", "authority", "endpoint", "node_id", "operation", "http_status",
            "etag", "idempotency_key", "result", "next_cursor", "warnings", "error", "messages"
        ],
        "properties": {
            "schema": {"type": "string", "pattern": "^nv-stxctl\\.v1/[a-z0-9.-]+$"},
            "ok": s(Value::from("boolean")),
            "exit": {"type": "integer", "minimum": 0, "maximum": 255},
            "command": {"type": "array", "items": {"type": "string"}},
            // S4.21: `cluster` is the agent.mgmt.cluster authority (SEAM-17 §3.1) the racks verbs and login use
            "authority": {"type": ["string", "null"], "enum": ["node", "cluster", "console", "s3", "none", null]},
            "endpoint": s(serde_json::json!(["string", "null"])),
            "node_id": s(serde_json::json!(["string", "null"])),
            "operation": s(serde_json::json!(["string", "null"])),
            "http_status": s(serde_json::json!(["integer", "null"])),
            "etag": s(serde_json::json!(["string", "null"])),
            "idempotency_key": s(serde_json::json!(["string", "null"])),
            "result": {"description": "the command's answer, spliced byte for byte when it is JSON"},
            "next_cursor": s(serde_json::json!(["string", "null"])),
            "warnings": {"type": "array"},
            "error": {"oneOf": [{"type": "null"}, {"$ref": "nv-stxctl.v1/error"}]},
            "messages": {"type": "array", "items": {"type": "string"}},
        },
    })
}

/// The error object's JSON Schema (draft 2020-12).
pub(crate) fn error_schema() -> Value {
    let s = |t: Value| serde_json::json!({ "type": t });
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "nv-stxctl.v1/error",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "kind", "detail_code", "message", "exit", "effect", "retry", "retryable", "reconcile", "operation_id",
            "request_id", "http_status", "idempotency_key", "replay", "hint", "state", "problem"
        ],
        "properties": {
            "kind": s(Value::from("string")),
            "detail_code": s(serde_json::json!(["string", "null"])),
            "message": s(Value::from("string")),
            "exit": {"type": "integer", "minimum": 1, "maximum": 255},
            "effect": {"type": ["string", "null"], "enum": ["none", "unknown", "partial", "committed", null]},
            "retry": {
                "type": ["object", "null"],
                "required": ["class"],
                "properties": {
                    "class": {"type": "string", "enum": [
                        "no", "after_change", "backoff", "reselect", "refresh", "reconcile", "client_restart"
                    ]},
                    "after_ms": s(Value::from("integer")),
                },
            },
            "retryable": s(Value::from("boolean")),
            "reconcile": s(serde_json::json!(["object", "null"])),
            "operation_id": s(serde_json::json!(["string", "null"])),
            "request_id": s(serde_json::json!(["string", "null"])),
            "http_status": s(serde_json::json!(["integer", "null"])),
            "idempotency_key": s(serde_json::json!(["string", "null"])),
            "replay": {"type": ["array", "null"], "items": {"type": "string"}},
            "hint": s(Value::from("string")),
            "state": s(serde_json::json!(["string", "null"])),
            "problem": s(serde_json::json!(["object", "null"])),
        },
    })
}

#[cfg(test)]
mod tests;
