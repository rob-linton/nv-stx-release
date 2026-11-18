//! `nv-stxctl development explain` (WP-D1-10 task 4, S2.10 slice a1; SEAM-18 §3.14): the causal explanation of one S3
//! request, built on the card from the lb's and storage's span spools.
//!
//! ```text
//! sudo nv-stxctl development explain --request <rq_…> --mount <pool mount>
//! ```
//!
//! - Reads `<mount>/nv-stx-spool/{lb,storage}/span.v1.jsonl`, each rotated file (`.1`) first, keeps the
//!   `nv-stx.span.v1` lines naming the request (its `x-amz-request-id`, the canonical `rq_` text) and prints
//!   [`nv_stx_telemetry::explain`]'s `nv-stx.causal-explanation.v1` JSON on stdout. A malformed line is skipped and
//!   counted on stderr.
//! - A spool that is missing or unreadable is a coverage gap in the explanation, never an empty success.
//! - Local and read-only: no socket, no management route, no write. The spools are written by bed builds today
//!   (`bed-config-source`, `bed-file-identity`); a product build's development span ring is slice b.
//! - Exit codes (SEAM-20 §3.26): 0 when the request has a span (the explanation may still report gaps); 5 when no
//!   spool holds a span of it (not found: NO DATA, never a pass); 2 usage.

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};

use nv_stx_telemetry::explain::{
    HookRef, InlineChild, SPAN_LOSS_OP, SPAN_SCHEMA, SourceRead, SpanLine, SpanLoss, SpanService,
    explain_with_losses,
};
use serde_json::Value;

use crate::remote::EXIT_USAGE;

/// The usage line.
pub(crate) const USAGE: &str =
    "usage: nv-stxctl development explain --request <rq_…> --mount <pool mount>";
/// SEAM-20 §3.26 exit 5: not found.
const EXIT_NOT_FOUND: u8 = 5;
/// The span file in each service's spool directory.
pub(crate) const SPAN_FILE: &str = "span.v1.jsonl";

/// A parsed `development explain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Explain {
    /// The request (the canonical `rq_` text).
    pub(crate) request: String,
    /// The pool mount holding `nv-stx-spool/`.
    pub(crate) mount: PathBuf,
}

/// Whether `argv` is `development explain …`.
pub(crate) fn is_explain(argv: &[&str]) -> bool {
    matches!(argv, ["development", "explain", ..])
}

/// Whether `s` is a canonical request ID text (`rq_` and 26 base32 characters, SEAM-07 INV-S3-40).
pub(crate) fn request_text(s: &str) -> bool {
    s.strip_prefix("rq_").is_some_and(|t| {
        t.len() == 26
            && t.bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
    })
}

/// Parses `development explain --request <id> --mount <dir>`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Explain, String> {
    let ["development", "explain", rest @ ..] = argv else {
        return Err("expected `development explain`".to_owned());
    };
    let (mut request, mut mount) = (None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let slot = match *flag {
            "--request" => &mut request,
            "--mount" => &mut mount,
            f => return Err(format!("unexpected argument {f:?}")),
        };
        let v = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if slot.replace((*v).to_owned()).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    let request = request.ok_or_else(|| "--request <rq_…> is required".to_owned())?;
    if !request_text(&request) {
        return Err(format!(
            "--request {request:?} is not a request ID (rq_ and 26 characters)"
        ));
    }
    let mount = PathBuf::from(mount.ok_or_else(|| "--mount <pool mount> is required".to_owned())?);
    Ok(Explain { request, mount })
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)?.as_str().map(str::to_owned)
}

fn n(v: &Value, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

/// One span line of `want`, if `line` is a well-formed `nv-stx.span.v1` line naming it. `Err(())` is a malformed
/// line; `Ok(None)` a well-formed line of another request (or none).
pub(crate) fn parse_line(line: &str, want: &str) -> Result<Option<SpanLine>, ()> {
    let v: Value = serde_json::from_str(line).map_err(|_| ())?;
    if v.get("schema").and_then(Value::as_str) != Some(SPAN_SCHEMA) {
        return Err(());
    }
    if v.get("request_id").and_then(Value::as_str) != Some(want) {
        return Ok(None);
    }
    let ext = match v.get("ext") {
        None | Some(Value::Null) => None,
        Some(x) => Some(HookRef {
            hook: s(x, "hook").ok_or(())?,
            package_digest: s(x, "package_digest").ok_or(())?,
            // S3.7 (WP-D2-07 task 4): absent (an older spool) or null is unknown; any other non-u64 is malformed
            binding_generation: match x.get("binding_generation") {
                None | Some(Value::Null) => None,
                Some(g) => Some(g.as_u64().ok_or(())?),
            },
            mode: s(x, "mode").ok_or(())?,
            outcome: s(x, "outcome").ok_or(())?,
        }),
    };
    let mut inline = Vec::new();
    if let Some(c) = v.get("children") {
        for (op, a) in c.as_object().ok_or(())? {
            let a = a.as_array().ok_or(())?;
            let at = |i: usize| a.get(i).and_then(Value::as_u64);
            if !(2..=3).contains(&a.len()) {
                return Err(());
            }
            inline.push(InlineChild {
                op: op.clone(),
                calls: at(0).ok_or(())?,
                duration_ns: at(1).ok_or(())?,
                failed: if a.len() == 3 { at(2).ok_or(())? } else { 0 },
            });
        }
    }
    Ok(Some(SpanLine {
        svc: v
            .get("svc")
            .and_then(Value::as_str)
            .and_then(SpanService::parse)
            .ok_or(())?,
        op: s(&v, "op").ok_or(())?,
        trace_id: s(&v, "trace_id").ok_or(())?,
        span_id: s(&v, "span_id"),
        parent_span_id: s(&v, "parent_span_id").ok_or(())?,
        start_unix_ns: n(&v, "start_unix_ns").ok_or(())?,
        duration_ns: n(&v, "duration_ns").ok_or(())?,
        status: s(&v, "status").ok_or(())?,
        code: s(&v, "code"),
        calls: n(&v, "calls"),
        failed: n(&v, "failed"),
        hook: ext,
        policy_generation: n(&v, "policy_generation"),
        quota: s(&v, "quota"),
        inline,
    }))
}

/// The loss marker `line` is, if it is one (S2.10 b1: a span writer's `span.loss` line, which names no request).
pub(crate) fn parse_loss(line: &str) -> Option<SpanLoss> {
    // cheap test first: a spool holds thousands of span lines and a loss marker is rare
    if !line.contains(SPAN_LOSS_OP) {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    if v.get("schema").and_then(Value::as_str) != Some(SPAN_SCHEMA)
        || v.get("op").and_then(Value::as_str) != Some(SPAN_LOSS_OP)
    {
        return None;
    }
    let first = n(&v, "start_unix_ns")?;
    Some(SpanLoss {
        svc: v
            .get("svc")
            .and_then(Value::as_str)
            .and_then(SpanService::parse)?,
        first_unix_ns: first,
        last_unix_ns: first.saturating_add(n(&v, "duration_ns")?),
        dropped: n(&v, "dropped")?,
    })
}

/// The lines of `want` in `svc`'s spool under `mount` (and the spool's loss markers), what was read of it, and the
/// malformed lines skipped.
fn read_spool(
    mount: &Path,
    svc: SpanService,
    want: &str,
    out: &mut Vec<SpanLine>,
    losses: &mut Vec<SpanLoss>,
) -> (SourceRead, u64) {
    let base = mount.join("nv-stx-spool").join(svc.name()).join(SPAN_FILE);
    let rotated = base.with_extension("jsonl.1");
    let (mut found, mut skipped) = (false, 0u64);
    for p in [rotated, base] {
        let f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return (SourceRead::Unreadable, skipped),
        };
        found = true;
        for line in BufReader::new(f).lines() {
            let Ok(line) = line else {
                return (SourceRead::Unreadable, skipped);
            };
            if let Some(g) = parse_loss(&line) {
                if g.svc == svc {
                    losses.push(g);
                }
                continue;
            }
            match parse_line(&line, want) {
                Ok(Some(l)) if l.svc == svc => out.push(l),
                Ok(_) => {}
                Err(()) => skipped = skipped.saturating_add(1),
            }
        }
    }
    (
        if found {
            SourceRead::Read
        } else {
            SourceRead::Missing
        },
        skipped,
    )
}

/// Runs `e`.
pub(crate) fn run(e: &Explain, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let mut lines = Vec::new();
    let mut losses = Vec::new();
    let mut sources = Vec::new();
    for svc in SpanService::ALL {
        let (read, skipped) = read_spool(&e.mount, svc, &e.request, &mut lines, &mut losses);
        if skipped > 0 {
            let _ = writeln!(
                err,
                "nv-stxctl: {} spool: {skipped} malformed line(s) skipped",
                svc.name()
            );
        }
        sources.push((svc, read));
    }
    if lines.is_empty() {
        let _ = writeln!(
            err,
            "nv-stxctl: no span of {} under {} (NO DATA)",
            e.request,
            e.mount.join("nv-stx-spool").display()
        );
        return EXIT_NOT_FOUND;
    }
    let x = explain_with_losses(&e.request, &lines, &losses, &sources);
    let _ = writeln!(out, "{}", x.to_json());
    0
}

/// `development explain` from `argv`, with its usage on a parse error.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    match parse_argv(argv) {
        Ok(e) => run(&e, out, err),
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

    const RQ: &str = "rq_0123456789abcdefghijklmnop";

    fn mount(tag: &str) -> PathBuf {
        let m = std::env::temp_dir().join(format!("nvstxctl-explain-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&m);
        m
    }

    fn write(m: &Path, svc: &str, name: &str, text: &str) {
        let d = m.join("nv-stx-spool").join(svc);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(name), text).unwrap();
    }

    fn lb_root(op: &str, status: &str) -> String {
        format!(
            "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"lb\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
             \"span_id\":\"aaaaaaaaaaaaaaaa\",\"parent_span_id\":\"0000000000000000\",\"op\":\"{op}\",\
             \"start_unix_ns\":100,\"duration_ns\":900,\"status\":\"{status}\"}}",
            t = "ab".repeat(16)
        )
    }

    fn lb_child(op: &str, start: u64) -> String {
        format!(
            "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"lb\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
             \"parent_span_id\":\"aaaaaaaaaaaaaaaa\",\"op\":\"{op}\",\"start_unix_ns\":{start},\"duration_ns\":5,\
             \"calls\":1,\"failed\":0,\"status\":\"OK\"}}",
            t = "ab".repeat(16)
        )
    }

    fn storage_dispatch() -> String {
        format!(
            "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
             \"parent_span_id\":\"aaaaaaaaaaaaaaaa\",\"span_id\":\"bbbbbbbbbbbbbbbb\",\"op\":\"put\",\
             \"start_unix_ns\":200,\"duration_ns\":600,\"status\":\"OK\"}}",
            t = "ab".repeat(16)
        )
    }

    fn storage_child(op: &str, start: u64, failed: u64) -> String {
        format!(
            "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
             \"parent_span_id\":\"bbbbbbbbbbbbbbbb\",\"op\":\"{op}\",\"start_unix_ns\":{start},\"duration_ns\":7,\
             \"calls\":1,\"failed\":{failed},\"status\":\"{st}\"}}",
            t = "ab".repeat(16),
            st = if failed == 0 { "OK" } else { "FAILED" }
        )
    }

    /// S3.7 (WP-D2-07 task 4): a storage `ext.hook` line's `binding_generation` is read (a value, or null / absent from
    /// an older spool as unknown); any other type makes the line malformed.
    #[test]
    fn a_hook_line_carries_its_binding_generation() {
        let line = |g: &str| {
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
                 \"parent_span_id\":\"bbbbbbbbbbbbbbbb\",\"op\":\"ext.hook\",\"start_unix_ns\":5,\"duration_ns\":1,\
                 \"status\":\"OK\",\"ext\":{{\"hook\":\"put.admit\",\"package_digest\":\"{d}\"{g},\"mode\":\"veto\",\
                 \"outcome\":\"continue\"}}}}",
                t = "ab".repeat(16),
                d = "cd".repeat(32)
            )
        };
        let generation =
            |g: &str| parse_line(&line(g), RQ).map(|l| l.unwrap().hook.unwrap().binding_generation);
        assert_eq!(generation(",\"binding_generation\":7"), Ok(Some(7)));
        assert_eq!(generation(",\"binding_generation\":null"), Ok(None));
        assert_eq!(generation(""), Ok(None));
        assert_eq!(generation(",\"binding_generation\":\"7\""), Err(()));
        assert_eq!(generation(",\"binding_generation\":-1"), Err(()));
    }

    #[test]
    fn parse_refuses_bad_flags_and_ids() {
        assert!(parse_argv(&["development", "explain", "--mount", "/m"]).is_err());
        assert!(
            parse_argv(&[
                "development",
                "explain",
                "--request",
                "rq_short",
                "--mount",
                "/m"
            ])
            .is_err()
        );
        assert!(
            parse_argv(&[
                "development",
                "explain",
                "--request",
                RQ,
                "--request",
                RQ,
                "--mount",
                "/m"
            ])
            .is_err()
        );
        assert!(parse_argv(&["development", "explain", "--request", RQ, "--bogus", "x"]).is_err());
        assert_eq!(
            parse_argv(&["development", "explain", "--request", RQ, "--mount", "/m"]).unwrap(),
            Explain {
                request: RQ.into(),
                mount: "/m".into()
            }
        );
    }

    /// A PUT whose lb and storage spans are all there: complete, in causal order, publication confirmed.
    #[test]
    fn a_put_with_both_spools_is_complete_and_confirmed() {
        let m = mount("put");
        // the rotated file holds the root; an unrelated request's line and a malformed line are skipped or ignored
        write(
            &m,
            "lb",
            "span.v1.jsonl.1",
            &format!("{}\n", lb_root("PutObject", "200")),
        );
        write(
            &m,
            "lb",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n{}\nnot json\n",
                lb_child("exec.dispatch", 150),
                lb_child("lb.authn", 110),
                lb_root("PutObject", "200").replace(RQ, "rq_zzzzzzzzzzzzzzzzzzzzzzzzzz")
            ),
        );
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n{}\n",
                storage_child("cp019.publish", 700, 0),
                storage_dispatch(),
                storage_child("cp014.write", 300, 0)
            ),
        );
        let e = parse_argv(&[
            "development",
            "explain",
            "--request",
            RQ,
            "--mount",
            m.to_str().unwrap(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), 0);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["coverage"]["complete"], true, "{v}");
        assert_eq!(v["publication"], "confirmed");
        assert_eq!(v["final_response"]["http_status"], "200");
        let ops: Vec<&str> = v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["op"].as_str().unwrap())
            .collect();
        assert_eq!(
            ops,
            [
                "PutObject",
                "lb.authn",
                "exec.dispatch",
                "put",
                "cp014.write",
                "cp019.publish"
            ]
        );
        let kinds: Vec<&Value> = v["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| &s["kind"])
            .collect();
        assert_eq!(kinds[1], "authn");
        assert_eq!(kinds[4], "persistence");
        assert_eq!(kinds[5], "publication");
        assert!(String::from_utf8(err).unwrap().contains("1 malformed"));
        let _ = std::fs::remove_dir_all(&m);
    }

    /// The deny half: a request the lb dispatched whose storage spool is missing is never reported complete, and its
    /// publication is unknown, not `uncommitted`.
    #[test]
    fn a_missing_storage_spool_is_a_gap_never_complete() {
        let m = mount("gap");
        write(
            &m,
            "lb",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n",
                lb_root("PutObject", "500"),
                lb_child("exec.dispatch", 150)
            ),
        );
        let e = parse_argv(&[
            "development",
            "explain",
            "--request",
            RQ,
            "--mount",
            m.to_str().unwrap(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), 0);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["coverage"]["complete"], false);
        assert_eq!(v["coverage"]["missing"][0]["svc"], "storage");
        assert_eq!(v["coverage"]["missing"][0]["reason"], "source_missing");
        assert_eq!(v["publication"], Value::Null);
        let _ = std::fs::remove_dir_all(&m);
    }

    /// No span of the request anywhere is exit 5 (NO DATA), never an empty explanation.
    #[test]
    fn no_span_is_not_found() {
        let m = mount("none");
        write(&m, "lb", "span.v1.jsonl", "");
        let e = parse_argv(&[
            "development",
            "explain",
            "--request",
            RQ,
            "--mount",
            m.to_str().unwrap(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), EXIT_NOT_FOUND);
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("NO DATA"));
        let _ = std::fs::remove_dir_all(&m);
    }

    /// A GET root's inline classes are steps under it; a failed publication is `ambiguous`.
    #[test]
    fn inline_children_and_a_failed_publish() {
        let get = lb_root("GetObject", "200").replace(
            "\"status\":\"200\"",
            "\"status\":\"200\",\"children\":{\"lb.authn\":[1,40],\"exec.dispatch\":[1,9],\"rdma.write\":[3,70,1]}",
        );
        let l = parse_line(&get, RQ).unwrap().unwrap();
        assert_eq!(l.inline.len(), 3);
        assert_eq!(
            l.inline
                .iter()
                .find(|c| c.op == "rdma.write")
                .unwrap()
                .failed,
            1
        );
        assert!(parse_line(&get.replace("[1,40]", "[1]"), RQ).is_err());
        let m = mount("amb");
        write(
            &m,
            "lb",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n",
                lb_root("PutObject", "503"),
                lb_child("exec.dispatch", 150)
            ),
        );
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n",
                storage_dispatch(),
                storage_child("cp019.publish", 700, 1)
            ),
        );
        let e = parse_argv(&[
            "development",
            "explain",
            "--request",
            RQ,
            "--mount",
            m.to_str().unwrap(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), 0);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["publication"], "ambiguous");
        assert_eq!(v["coverage"]["complete"], true);
        let _ = std::fs::remove_dir_all(&m);
    }

    /// S2.10 b1: a storage loss marker whose window overlaps the request is a `spans_dropped` gap (never complete),
    /// one outside it is not; a one-sync publication line (after the lb's answer) confirms the publication.
    #[test]
    fn a_loss_marker_in_the_window_is_a_gap_and_a_one_sync_publish_confirms() {
        let marker = |start: u64| {
            SpanLoss {
                svc: SpanService::Storage,
                first_unix_ns: start,
                last_unix_ns: start + 50,
                dropped: 3,
            }
            .line()
        };
        let m = mount("loss");
        write(
            &m,
            "lb",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n",
                lb_root("PutObject", "200"),
                lb_child("exec.dispatch", 150)
            ),
        );
        // the publication starts after the lb's answer (100 + 900): a one-sync commit on the publisher thread
        let storage = format!(
            "{}\n{}\n{}\n",
            storage_dispatch(),
            storage_child("cp014.write", 300, 0),
            storage_child("cp019.publish", 1500, 0)
        );
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!("{storage}{}\n", marker(10_000)),
        );
        let e = parse_argv(&[
            "development",
            "explain",
            "--request",
            RQ,
            "--mount",
            m.to_str().unwrap(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), 0);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["coverage"]["complete"], true, "{v}");
        assert_eq!(v["publication"], "confirmed");
        // the same spool with a marker inside the request's window
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!("{storage}{}\n", marker(400)),
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), 0);
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["coverage"]["complete"], false);
        assert_eq!(v["coverage"]["missing"][0]["svc"], "storage");
        assert_eq!(v["coverage"]["missing"][0]["reason"], "spans_dropped");
        assert!(
            String::from_utf8(err).unwrap().is_empty(),
            "a marker is not a malformed line"
        );
        let _ = std::fs::remove_dir_all(&m);
    }

    /// S2.10 c: the attributes the writers append (`SpanAttr::push_json`, the one form both services use) reach the
    /// explanation, and a Dispatch answered `OUTCOME_UNKNOWN` makes the PUT `ambiguous`.
    #[test]
    fn authz_generation_quota_and_an_outcome_unknown_dispatch() {
        use nv_stx_telemetry::explain::{QuotaOutcome, SpanAttr};
        let with = |line: String, a: SpanAttr| {
            let mut l = line;
            l.pop();
            a.push_json(&mut l);
            l.push('}');
            l
        };
        let m = mount("attrs");
        write(
            &m,
            "lb",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n{}\n",
                lb_root("PutObject", "500"),
                with(lb_child("lb.authz", 120), SpanAttr::PolicyGeneration(42)),
                lb_child("exec.dispatch", 150)
            ),
        );
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n{}\n",
                storage_dispatch().replace("\"status\":\"OK\"", "\"status\":\"OUTCOME_UNKNOWN\""),
                with(
                    storage_child("exec.admit", 210, 0),
                    SpanAttr::PolicyGeneration(42)
                ),
                with(
                    storage_child("kernel.quota.reserve", 220, 0),
                    SpanAttr::Quota(QuotaOutcome::Unlimited)
                )
            ),
        );
        let e = parse_argv(&[
            "development",
            "explain",
            "--request",
            RQ,
            "--mount",
            m.to_str().unwrap(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&e, &mut out, &mut err), 0);
        assert!(String::from_utf8(err).unwrap().is_empty());
        let v: Value = serde_json::from_slice(&out).unwrap();
        let step = |op: &str| {
            v["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["op"] == op)
                .unwrap()
                .clone()
        };
        assert_eq!(step("lb.authz")["policy_generation"], 42);
        assert_eq!(step("exec.admit")["policy_generation"], 42);
        assert_eq!(step("kernel.quota.reserve")["quota"], "unlimited");
        assert_eq!(step("kernel.quota.reserve")["kind"], "quota");
        assert_eq!(v["publication"], "ambiguous", "{v}");
        let _ = std::fs::remove_dir_all(&m);
    }
}
