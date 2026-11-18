//! `nv-stxctl development traces` (WP-D1-10 task 5, S2.10 slice d; SEAM-18 §3.31 bounded queries): one bounded page of
//! the span lines in the lb's and storage's span spools, optionally of one request.
//!
//! ```text
//! sudo nv-stxctl development traces --mount <pool mount> [--request <rq_…>] [--limit <1..=10000>] [--after <n>]
//! ```
//!
//! - Reads `<mount>/nv-stx-spool/{lb,storage}/span.v1.jsonl` as `development explain` does: lb then storage, each
//!   rotated file (`.1`) first. A line is listed when it is a well-formed JSON `nv-stx.span.v1` object (and, with
//!   `--request`, names that request); a malformed line is skipped and counted. Loss markers (`span.loss`, which name no
//!   request) are counted in `loss_markers` whatever the filter, and listed only without `--request`, so a gap in the
//!   spool is never hidden.
//! - The page holds at most `--limit` lines (default 1,000; at most 10,000, SEAM-18 §3.31's page bound) after the first
//!   `--after` matching lines; `next` is the `--after` of the next page, or `null` when this page reached the end. The
//!   position counts matching lines in the order above, so it shifts if a spool rotates between pages.
//! - A page also holds at most 64 MiB of span lines (SEAM-18 §3.31's export bound, [PROPOSED]; counted as each listed
//!   line's JSON text plus one separator byte). A page that reaches it ends early: `next` is then the position of the
//!   first line it did not list, so paging on `next` loses no line. A page always lists its first line, so `next` always
//!   moves forward.
//! - Output (stdout, one JSON object): `{"spans": [<span line objects as written>], "next": <n>|null, "sources":
//!   {"lb": "read"|"missing"|"unreadable", "storage": …}, "skipped": <n>, "loss_markers": <n>}`. The span lines are
//!   passed through as the spools wrote them: the writers put no object key, bucket, principal, credential or payload
//!   in them (SEAM-18 INV-TEL-07, INV-TEL-09), and nothing here adds one.
//! - Local and read-only: no socket, no management route, no write.
//! - Exit codes (SEAM-20 §3.26): 0 with the page (it may be empty past the end); 5 when neither spool could be read,
//!   or `--request` names a request no spool holds a span of (not found: NO DATA, never a pass); 2 usage.

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::PathBuf;

use nv_stx_telemetry::explain::{SPAN_SCHEMA, SpanService};
use serde_json::{Map, Value, json};

use crate::explain::{SPAN_FILE, parse_loss, request_text};
use crate::remote::EXIT_USAGE;

/// The usage line.
pub(crate) const USAGE: &str = "usage: nv-stxctl development traces --mount <pool mount> [--request <rq_…>] \
                                [--limit <1..=10000>] [--after <n>]";
/// SEAM-20 §3.26 exit 5: not found.
const EXIT_NOT_FOUND: u8 = 5;
/// The most lines one page holds (SEAM-18 §3.31, [PROPOSED]).
pub(crate) const MAX_LIMIT: u64 = 10_000;
/// The page size without `--limit`.
const DEFAULT_LIMIT: u64 = 1_000;
/// The most bytes of span lines one page holds (SEAM-18 §3.31's 64 MiB export bound, [PROPOSED]).
pub(crate) const MAX_PAGE_BYTES: u64 = 64 << 20;

/// A parsed `development traces`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Traces {
    /// The pool mount holding `nv-stx-spool/`.
    pub(crate) mount: PathBuf,
    /// Only this request's lines (the canonical `rq_` text), when given.
    pub(crate) request: Option<String>,
    /// The page size, 1..=[`MAX_LIMIT`].
    pub(crate) limit: u64,
    /// The matching lines before the page.
    pub(crate) after: u64,
}

/// Whether `argv` is `development traces …`.
pub(crate) fn is_traces(argv: &[&str]) -> bool {
    matches!(argv, ["development", "traces", ..])
}

/// A decimal of at most 20 digits.
fn decimal(flag: &str, v: &str) -> Result<u64, String> {
    (!v.is_empty() && v.len() <= 20 && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.parse::<u64>().ok())
        .flatten()
        .ok_or_else(|| format!("{flag} {v:?} is not a decimal"))
}

/// Parses `development traces --mount <dir> [--request <id>] [--limit <n>] [--after <n>]`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Traces, String> {
    let ["development", "traces", rest @ ..] = argv else {
        return Err("expected `development traces`".to_owned());
    };
    let (mut mount, mut request, mut limit, mut after) = (None, None, None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let slot = match *flag {
            "--mount" => &mut mount,
            "--request" => &mut request,
            "--limit" => &mut limit,
            "--after" => &mut after,
            f => return Err(format!("unexpected argument {f:?}")),
        };
        let v = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if slot.replace(*v).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    let mount = PathBuf::from(mount.ok_or_else(|| "--mount <pool mount> is required".to_owned())?);
    if let Some(r) = request
        && !request_text(r)
    {
        return Err(format!(
            "--request {r:?} is not a request ID (rq_ and 26 characters)"
        ));
    }
    let limit = limit.map_or(Ok(DEFAULT_LIMIT), |v| decimal("--limit", v))?;
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(format!("--limit is 1-{MAX_LIMIT}"));
    }
    let after = after.map_or(Ok(0), |v| decimal("--after", v))?;
    Ok(Traces {
        mount,
        request: request.map(str::to_owned),
        limit,
        after,
    })
}

/// What one spool contributed.
struct Read {
    source: &'static str,
    skipped: u64,
    losses: u64,
}

/// The page state across both spools.
struct Page<'a> {
    t: &'a Traces,
    /// Matching lines seen so far (before, in and after the page).
    matched: u64,
    spans: Vec<Value>,
    /// Whether a matching line exists after the page.
    more: bool,
    /// Whether the request named by `--request` has any line at all.
    request_seen: bool,
    /// The byte bound ([`MAX_PAGE_BYTES`]; smaller in tests).
    max_bytes: u64,
    /// The bytes listed so far (each line's JSON text plus one separator byte).
    bytes: u64,
    /// The position of the first line the byte bound kept off the page, once it did.
    cut: Option<u64>,
}

impl Page<'_> {
    /// Takes one well-formed span object.
    fn take(&mut self, v: Value) {
        let end = self.t.after.saturating_add(self.t.limit);
        if self.cut.is_some() || self.matched >= end {
            self.more = true;
        } else if self.matched >= self.t.after {
            let n = serde_json::to_string(&v)
                .map_or(0, |t| t.len() as u64)
                .saturating_add(1);
            // the first line is always listed, so a page never stalls on one line larger than the bound
            if !self.spans.is_empty() && self.bytes.saturating_add(n) > self.max_bytes {
                self.cut = Some(self.matched);
                self.more = true;
            } else {
                self.bytes = self.bytes.saturating_add(n);
                self.spans.push(v);
            }
        }
        self.matched = self.matched.saturating_add(1);
    }

    /// The `--after` of the next page, or `None` when this page reached the end.
    fn next(&self) -> Option<u64> {
        self.more.then(|| {
            self.cut
                .unwrap_or_else(|| self.t.after.saturating_add(self.t.limit))
        })
    }
}

/// Reads `svc`'s spool under the mount into `page`.
fn read_spool(svc: SpanService, page: &mut Page<'_>) -> Read {
    let base = page
        .t
        .mount
        .join("nv-stx-spool")
        .join(svc.name())
        .join(SPAN_FILE);
    let rotated = base.with_extension("jsonl.1");
    let (mut found, mut skipped, mut losses) = (false, 0u64, 0u64);
    for p in [rotated, base] {
        let f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                return Read {
                    source: "unreadable",
                    skipped,
                    losses,
                };
            }
        };
        found = true;
        for line in BufReader::new(f).lines() {
            let Ok(line) = line else {
                return Read {
                    source: "unreadable",
                    skipped,
                    losses,
                };
            };
            let loss = parse_loss(&line).is_some_and(|g| g.svc == svc);
            let v = match serde_json::from_str::<Value>(&line) {
                Ok(v @ Value::Object(_))
                    if v.get("schema").and_then(Value::as_str) == Some(SPAN_SCHEMA) =>
                {
                    v
                }
                _ => {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
            };
            if loss {
                losses = losses.saturating_add(1);
                if page.t.request.is_none() {
                    page.take(v);
                }
                continue;
            }
            match &page.t.request {
                Some(r) if v.get("request_id").and_then(Value::as_str) != Some(r.as_str()) => {}
                Some(_) => {
                    page.request_seen = true;
                    page.take(v);
                }
                None => page.take(v),
            }
        }
    }
    Read {
        source: if found { "read" } else { "missing" },
        skipped,
        losses,
    }
}

/// Runs `t`.
pub(crate) fn run(t: &Traces, out: &mut impl Write, err: &mut impl Write) -> u8 {
    run_bounded(t, MAX_PAGE_BYTES, out, err)
}

/// [`run`] with the page's byte bound `max_bytes`.
fn run_bounded(t: &Traces, max_bytes: u64, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let mut page = Page {
        t,
        matched: 0,
        spans: Vec::new(),
        more: false,
        request_seen: false,
        max_bytes,
        bytes: 0,
        cut: None,
    };
    let mut sources = Map::new();
    let (mut skipped, mut losses, mut readable) = (0u64, 0u64, false);
    for svc in SpanService::ALL {
        let r = read_spool(svc, &mut page);
        readable |= r.source == "read";
        skipped = skipped.saturating_add(r.skipped);
        losses = losses.saturating_add(r.losses);
        sources.insert(svc.name().to_owned(), Value::from(r.source));
    }
    let spool = t.mount.join("nv-stx-spool");
    if !readable {
        let _ = writeln!(
            err,
            "nv-stxctl: no span spool readable under {} (NO DATA)",
            spool.display()
        );
        return EXIT_NOT_FOUND;
    }
    if let Some(r) = &t.request
        && !page.request_seen
    {
        let _ = writeln!(
            err,
            "nv-stxctl: no span of {r} under {} (NO DATA)",
            spool.display()
        );
        return EXIT_NOT_FOUND;
    }
    if skipped > 0 {
        let _ = writeln!(err, "nv-stxctl: {skipped} malformed line(s) skipped");
    }
    let next = page.next();
    let doc = json!({
        "spans": page.spans,
        "next": next,
        "sources": sources,
        "skipped": skipped,
        "loss_markers": losses,
    });
    let _ = writeln!(out, "{doc}");
    0
}

/// `development traces` from `argv`, with its usage on a parse error.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    match parse_argv(argv) {
        Ok(t) => run(&t, out, err),
        Err(m) => {
            let _ = writeln!(err, "nv-stxctl: {m}\n{USAGE}");
            EXIT_USAGE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::path::Path;

    /// The spool directory of `svc` under `mount`.
    fn spool_dir(mount: &Path, svc: &str) -> PathBuf {
        mount.join("nv-stx-spool").join(svc)
    }

    const RQ: &str = "rq_0123456789abcdefghijklmnop";
    const RQ2: &str = "rq_zyxwvutsrqponmlkjihgfedcba";

    fn mount(tag: &str) -> PathBuf {
        let m = std::env::temp_dir().join(format!("nvstxctl-traces-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&m);
        m
    }

    fn write(m: &Path, svc: &str, name: &str, lines: &[String]) {
        let d = spool_dir(m, svc);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(name), lines.join("\n") + "\n").unwrap();
    }

    fn span(svc: &str, rq: &str, op: &str, start: u64) -> String {
        format!(
            "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"{svc}\",\"request_id\":\"{rq}\",\"trace_id\":\"{t}\",\
             \"parent_span_id\":\"0000000000000000\",\"op\":\"{op}\",\"start_unix_ns\":{start},\"duration_ns\":5,\
             \"status\":\"OK\"}}",
            t = "ab".repeat(16)
        )
    }

    fn loss(svc: &str) -> String {
        format!(
            "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"{svc}\",\"op\":\"span.loss\",\"start_unix_ns\":50,\
             \"duration_ns\":10,\"dropped\":7}}"
        )
    }

    fn call(argv: &[&str]) -> (u8, Value, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli(argv, &mut out, &mut err);
        let out = String::from_utf8(out).unwrap();
        let v = if out.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&out).unwrap()
        };
        (code, v, String::from_utf8(err).unwrap())
    }

    fn ops(v: &Value) -> Vec<String> {
        v["spans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                format!(
                    "{}:{}",
                    s["svc"].as_str().unwrap(),
                    s["op"].as_str().unwrap()
                )
            })
            .collect()
    }

    /// A spool pair: lb rotated (1 span), lb current (2 spans of RQ, 1 of RQ2, one malformed, one loss marker),
    /// storage current (2 spans of RQ).
    fn bed(tag: &str) -> PathBuf {
        let m = mount(tag);
        write(&m, "lb", "span.v1.jsonl.1", &[span("lb", RQ2, "old", 1)]);
        write(
            &m,
            "lb",
            "span.v1.jsonl",
            &[
                span("lb", RQ, "PutObject", 100),
                "not json".to_owned(),
                loss("lb"),
                span("lb", RQ, "lb.route", 110),
                span("lb", RQ2, "GetObject", 120),
            ],
        );
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &[
                span("storage", RQ, "put", 200),
                span("storage", RQ, "cp019.publish", 210),
            ],
        );
        m
    }

    /// ALLOW: every span line in order (rotated first, lb before storage), loss markers listed and counted, the
    /// malformed line skipped; one request's lines only with `--request`; paging by `--limit` and `--after` with
    /// `next` until the end.
    #[test]
    fn a_bounded_page_lists_the_spool_lines_in_order() {
        let m = bed("all");
        let ms = m.to_str().unwrap();
        let (code, v, err) = call(&["development", "traces", "--mount", ms]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            ops(&v),
            [
                "lb:old",
                "lb:PutObject",
                "lb:span.loss",
                "lb:lb.route",
                "lb:GetObject",
                "storage:put",
                "storage:cp019.publish"
            ]
        );
        assert_eq!(
            (&v["next"], &v["skipped"], &v["loss_markers"]),
            (&Value::Null, &json!(1), &json!(1))
        );
        assert_eq!(v["sources"], json!({"lb": "read", "storage": "read"}));
        assert!(err.contains("1 malformed line(s) skipped"), "{err}");
        // one request: its lines only, the loss marker still counted
        let (code, v, _) = call(&["development", "traces", "--mount", ms, "--request", RQ]);
        assert_eq!(code, 0);
        assert_eq!(
            ops(&v),
            [
                "lb:PutObject",
                "lb:lb.route",
                "storage:put",
                "storage:cp019.publish"
            ]
        );
        assert_eq!(v["loss_markers"], json!(1));
        // pages of 3: [0,3) next 3, [3,6) next 6, [6,7) end, past the end empty
        let page = |after: &str| {
            call(&[
                "development",
                "traces",
                "--mount",
                ms,
                "--limit",
                "3",
                "--after",
                after,
            ])
            .1
        };
        let p1 = page("0");
        assert_eq!((ops(&p1).len(), &p1["next"]), (3, &json!(3)));
        let p2 = page("3");
        assert_eq!(
            (ops(&p2), &p2["next"]),
            (
                vec![
                    "lb:lb.route".to_owned(),
                    "lb:GetObject".to_owned(),
                    "storage:put".to_owned()
                ],
                &json!(6)
            )
        );
        let p3 = page("6");
        assert_eq!(
            (ops(&p3), &p3["next"]),
            (vec!["storage:cp019.publish".to_owned()], &Value::Null)
        );
        let p4 = page("7");
        assert_eq!((ops(&p4).len(), &p4["next"]), (0, &Value::Null));
        // the bound itself is accepted
        assert_eq!(
            call(&["development", "traces", "--mount", ms, "--limit", "10000"]).0,
            0
        );
        let _ = std::fs::remove_dir_all(&m);
    }

    /// DENY: no spool readable is NO DATA (5) with nothing on stdout; a request no spool holds is NO DATA; one missing
    /// spool is reported as missing, never hidden.
    #[test]
    fn missing_spools_and_unknown_requests_are_no_data() {
        let m = mount("none");
        let (code, v, err) = call(&["development", "traces", "--mount", m.to_str().unwrap()]);
        assert_eq!((code, v), (5, Value::Null));
        assert!(err.contains("NO DATA"), "{err}");
        let m = bed("unknown");
        let ms = m.to_str().unwrap();
        let other = "rq_aaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (code, v, err) = call(&["development", "traces", "--mount", ms, "--request", other]);
        assert_eq!((code, v), (5, Value::Null));
        assert!(err.contains(other), "{err}");
        std::fs::remove_dir_all(spool_dir(&m, "storage")).unwrap();
        let (code, v, _) = call(&["development", "traces", "--mount", ms]);
        assert_eq!(code, 0);
        assert_eq!(v["sources"], json!({"lb": "read", "storage": "missing"}));
        let _ = std::fs::remove_dir_all(&m);
    }

    /// DENY: usage errors, nothing read.
    #[test]
    fn parse_refuses_bad_flags_and_bounds() {
        for bad in [
            vec!["development", "traces"],
            vec!["development", "traces", "--mount"],
            vec!["development", "traces", "--mount", ""],
            vec!["development", "traces", "--mount", "/m", "--mount", "/n"],
            vec![
                "development",
                "traces",
                "--mount",
                "/m",
                "--request",
                "rq_x",
            ],
            vec!["development", "traces", "--mount", "/m", "--limit", "0"],
            vec!["development", "traces", "--mount", "/m", "--limit", "10001"],
            vec!["development", "traces", "--mount", "/m", "--limit", "-1"],
            vec!["development", "traces", "--mount", "/m", "--after", "+1"],
            vec![
                "development",
                "traces",
                "--mount",
                "/m",
                "--after",
                "99999999999999999999999",
            ],
            vec!["development", "traces", "--mount", "/m", "--since", "1"],
            vec!["development", "traces", "--mount", "/m", "x"],
        ] {
            assert!(parse_argv(&bad).is_err(), "{bad:?}");
            let (code, v, err) = call(&bad);
            assert_eq!((code, v), (EXIT_USAGE, Value::Null), "{bad:?}");
            assert!(err.contains(USAGE), "{bad:?}");
        }
        assert_eq!(
            parse_argv(&["development", "traces", "--mount", "/m"]).unwrap(),
            Traces {
                mount: PathBuf::from("/m"),
                request: None,
                limit: 1000,
                after: 0
            }
        );
        assert_eq!(
            parse_argv(&[
                "development",
                "traces",
                "--after",
                "5",
                "--request",
                RQ,
                "--limit",
                "1",
                "--mount",
                "/m"
            ])
            .unwrap(),
            Traces {
                mount: PathBuf::from("/m"),
                request: Some(RQ.to_owned()),
                limit: 1,
                after: 5
            }
        );
    }

    /// SEAM-18 §3.31's 64 MiB bound: a page ends early once its listed lines would pass the byte bound, with `next`
    /// at the first line it did not list, so paging on `next` lists every line exactly once; a line larger than the
    /// bound is still listed alone (the page never stalls); and the real bound is 64 MiB.
    #[test]
    fn a_page_ends_at_the_byte_bound_and_next_loses_no_line() {
        assert_eq!(MAX_PAGE_BYTES, 64 * 1024 * 1024);
        let m = mount("bytes");
        let lines: Vec<String> = (0..5)
            .map(|i| span("storage", RQ, &format!("op{i}"), 10 + i))
            .collect();
        write(&m, "storage", "span.v1.jsonl", &lines);
        // each listed line counts its JSON text plus one separator byte
        let size = |l: &str| {
            serde_json::to_string(&serde_json::from_str::<Value>(l).unwrap())
                .unwrap()
                .len() as u64
                + 1
        };
        let one = size(&lines[0]);
        assert!(lines.iter().all(|l| size(l) == one));
        let ms = m.to_str().unwrap();
        let page = |after: u64, cap: u64| {
            let t = parse_argv(&[
                "development",
                "traces",
                "--mount",
                ms,
                "--limit",
                "10",
                "--after",
                &after.to_string(),
            ])
            .unwrap();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(run_bounded(&t, cap, &mut out, &mut err), 0);
            serde_json::from_slice::<Value>(&out).unwrap()
        };
        // a bound of two lines and a byte short of three: pages of 2, 2 and 1, every line once, in order
        let cap = 3 * one - 1;
        let (mut after, mut seen) = (0u64, Vec::new());
        let mut nexts = Vec::new();
        loop {
            let v = page(after, cap);
            seen.extend(ops(&v));
            nexts.push(v["next"].clone());
            match v["next"].as_u64() {
                Some(n) => after = n,
                None => break,
            }
        }
        assert_eq!(nexts, [json!(2), json!(4), Value::Null]);
        assert_eq!(
            seen,
            [
                "storage:op0",
                "storage:op1",
                "storage:op2",
                "storage:op3",
                "storage:op4"
            ]
        );
        // a bound smaller than one line: the first line is still listed alone, and `next` moves on by one
        let v = page(1, one - 1);
        assert_eq!(
            (ops(&v), &v["next"]),
            (vec!["storage:op1".to_owned()], &json!(2))
        );
        // the real bound holds all five
        let v = page(0, MAX_PAGE_BYTES);
        assert_eq!((ops(&v).len(), &v["next"]), (5, &Value::Null));
        let _ = std::fs::remove_dir_all(&m);
    }
}
