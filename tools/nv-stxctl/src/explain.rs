//! `nv-stxctl development explain` (WP-D1-10 task 4, S2.10 slice a1; SEAM-18 §3.14): the causal explanation of one S3
//! request, built on the card from the lb's and storage's span spools.
//!
//! ```text
//! sudo nv-stxctl development explain --request <rq_…> --mount <pool mount>
//! sudo nv-stxctl development explain --job <jb_…> --mount <pool mount>
//! ```
//!
//! - S3.7 (WP-D2-07 task 2, `dev.jobs.explain`'s offline form): `--job` prints `nv-stx.job-explanation.v1`, the job's
//!   `object.committed` delivery attempts from the storage spool by start (each naming its lease fence and attempt),
//!   the version it delivered, the origin request whose publication line names that version, and the latest outcome.
//!   No attempt of the job in the spool is NO DATA (exit 5).
//!
//! - Reads `<mount>/nv-stx-spool/{lb,storage}/span.v1.jsonl`, each rotated file (`.1`) first, keeps the
//!   `nv-stx.span.v1` lines naming the request (its `x-amz-request-id`, the canonical `rq_` text) and prints
//!   [`nv_stx_telemetry::explain`]'s `nv-stx.causal-explanation.v1` JSON on stdout. A malformed line is skipped and
//!   counted on stderr.
//! - A spool that is missing or unreadable is a coverage gap in the explanation, never an empty success.
//! - S3.7 (WP-D2-07 tasks 1-2): `deliveries` lists the committed feed's `object.committed` `ext.hook` lines (written
//!   under no request or trace) whose `version_generation` is a version this request's publication committed: the
//!   asynchronous half of a PUT, each retry its own step. None found is an empty list, never a gap.
//! - Local and read-only: no socket, no management route, no write. The spools are written by bed builds today
//!   (`bed-config-source`, `bed-file-identity`); a product build's development span ring is slice b.
//! - Exit codes (SEAM-20 §3.26): 0 when the request has a span (the explanation may still report gaps); 5 when no
//!   spool holds a span of it (not found: NO DATA, never a pass); 2 usage.

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};

use nv_stx_telemetry::explain::{
    HookRef, InlineChild, JobExplanation, LeaseStep, ROOT_PARENT, SPAN_LOSS_OP, SPAN_SCHEMA,
    SourceRead, SpanLine, SpanLoss, SpanService, explain_with_losses,
};
use nv_stx_types::id::JobId;
use serde_json::Value;

use crate::remote::EXIT_USAGE;

/// The usage line.
pub(crate) const USAGE: &str = "usage: nv-stxctl development explain (--request <rq_…> | --job <jb_…>) \
                                 --mount <pool mount>";
/// SEAM-20 §3.26 exit 5: not found.
const EXIT_NOT_FOUND: u8 = 5;
/// The span file in each service's spool directory.
pub(crate) const SPAN_FILE: &str = "span.v1.jsonl";

/// What `development explain` explains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// A request (the canonical `rq_` text): its causal explanation.
    Request(String),
    /// A processing job (the canonical `jb_` text; S3.7, WP-D2-07 task 2): its attempts and origin.
    Job(String),
}

/// A parsed `development explain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Explain {
    /// The request or job.
    pub(crate) target: Target,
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
    let (mut request, mut job, mut mount) = (None, None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let slot = match *flag {
            "--request" => &mut request,
            "--job" => &mut job,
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
    let target = match (request, job) {
        (Some(request), None) => {
            if !request_text(&request) {
                return Err(format!(
                    "--request {request:?} is not a request ID (rq_ and 26 characters)"
                ));
            }
            Target::Request(request)
        }
        (None, Some(job)) => {
            // only the canonical text: the spool is searched by string equality
            if !job.parse::<JobId>().is_ok_and(|id| id.to_text() == job) {
                return Err(format!(
                    "--job {job:?} is not a job ID (jb_ and 26 characters)"
                ));
            }
            Target::Job(job)
        }
        (Some(_), Some(_)) => return Err("--request and --job are exclusive".to_owned()),
        (None, None) => return Err("--request <rq_…> or --job <jb_…> is required".to_owned()),
    };
    let mount = PathBuf::from(mount.ok_or_else(|| "--mount <pool mount> is required".to_owned())?);
    Ok(Explain { target, mount })
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)?.as_str().map(str::to_owned)
}

fn n(v: &Value, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

/// The line's `ext` hook, if any; `Err(())` when it is malformed.
fn hook_of(v: &Value) -> Result<Option<HookRef>, ()> {
    Ok(match v.get("ext") {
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
            // S3.7 (WP-D2-07 task 1): object.pre-publish's receipt step and release decision; absent or null when the
            // call took no such step (or an older spool), and a value outside the writer's names is malformed
            receipt: opt_name(x, "receipt", &["minted", "reused"])?,
            release: opt_name(
                x,
                "release",
                &[
                    "released",
                    "pending",
                    "denied",
                    "indeterminate",
                    "error",
                    "expired",
                ],
            )?,
            // S3.7 (WP-D2-07 task 4): a delivery's job and lease; absent or null on a synchronous hook or an older
            // spool, and a job ID that is not a canonical `jb_` ID, or a non-u64 counter, is malformed
            job_id: match x.get("job_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(j)) if j.parse::<JobId>().is_ok_and(|id| id.to_text() == *j) => {
                    Some(j.clone())
                }
                Some(_) => return Err(()),
            },
            lease_fence: opt_count(x, "lease_fence")?,
            attempt: opt_count(x, "attempt")?,
        }),
    })
}

/// The name at `k` if it is one of `names`, `None` when absent or null; `Err(())` for anything else.
fn opt_name(x: &Value, k: &str, names: &[&str]) -> Result<Option<String>, ()> {
    match x.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(v)) if names.contains(&v.as_str()) => Ok(Some(v.clone())),
        Some(_) => Err(()),
    }
}

/// The u64 at `k`, `None` when absent or null; `Err(())` for any other type.
fn opt_count(x: &Value, k: &str) -> Result<Option<u64>, ()> {
    match x.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => n.as_u64().map(Some).ok_or(()),
    }
}

/// The `version_generation` a line names (S3.7: 32 lowercase hex digits), if any; `Err(())` when it is malformed.
fn version_of(v: &Value) -> Result<Option<String>, ()> {
    match v.get("version_generation") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(g))
            if g.len() == 32 && g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(Some(g.clone()))
        }
        Some(_) => Err(()),
    }
}

/// The `object.committed` delivery `line` is, if it is one (S3.7, WP-D2-07 tasks 1-2): a storage `ext.hook` line the
/// committed feed wrote under no request or trace, naming the delivered version. It is read as a root of its own
/// (no trace, parent [`ROOT_PARENT`]); any other line, or a malformed one, is `None`.
pub(crate) fn parse_delivery(line: &str) -> Option<SpanLine> {
    // cheap test first: a spool holds thousands of span lines and a delivery is rare
    if !line.contains("\"object.committed\"") {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    if v.get("schema").and_then(Value::as_str) != Some(SPAN_SCHEMA)
        || v.get("op").and_then(Value::as_str) != Some("ext.hook")
        || v.get("svc").and_then(Value::as_str) != Some(SpanService::Storage.name())
        || v.get("request_id").is_some()
    {
        return None;
    }
    let hook = hook_of(&v).ok()??;
    if hook.hook != "object.committed" {
        return None;
    }
    Some(SpanLine {
        svc: SpanService::Storage,
        op: s(&v, "op")?,
        trace_id: String::new(),
        span_id: s(&v, "span_id"),
        parent_span_id: ROOT_PARENT.to_owned(),
        start_unix_ns: n(&v, "start_unix_ns")?,
        duration_ns: n(&v, "duration_ns")?,
        status: s(&v, "status")?,
        code: s(&v, "code"),
        calls: n(&v, "calls"),
        failed: n(&v, "failed"),
        hook: Some(hook),
        policy_generation: None,
        quota: None,
        version_generation: Some(version_of(&v).ok()??),
        outbox_events: None,
        inline: Vec::new(),
    })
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
    let ext = hook_of(&v)?;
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
        version_generation: version_of(&v)?,
        // S3.7 (WP-D2-07 task 1): a committed publication's outbox count; absent or null is unknown
        outbox_events: opt_count(&v, "outbox_events")?,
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
    deliveries: &mut Vec<SpanLine>,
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
                Ok(None) if svc == SpanService::Storage => {
                    // S3.7: a delivery names no request; kept for the join after both spools are read, bounded by
                    // the spool's own size (`SPAN_FILE_CAP`, rotated once)
                    deliveries.extend(parse_delivery(&line));
                }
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
    match &e.target {
        Target::Request(r) => run_request(r, &e.mount, out, err),
        Target::Job(j) => run_job(j, &e.mount, out, err),
    }
}

/// The publication line `line` is, with the request it names, if it is a well-formed storage line of a publication
/// class that names a version (S3.7: the origin of a job's version).
fn parse_publication(line: &str) -> Option<(String, SpanLine)> {
    // cheap test first: only publication lines name a version under a request
    if !line.contains("\"version_generation\"") || !line.contains("\"request_id\"") {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    let rq = v.get("request_id")?.as_str()?.to_owned();
    let l = parse_line(line, &rq).ok()??;
    (l.svc == SpanService::Storage
        && nv_stx_telemetry::explain::step_kind(&l.op)
            == Some(nv_stx_telemetry::explain::StepKind::Publication))
    .then_some((rq, l))
}

/// The lease step `line` is, if it is one of job `job`'s (S3.7, WP-D2-07 task 1): a storage `ext.job.<step>` line the
/// committed feed wrote under no request, naming that job. Any other line, or a malformed one, is `None`.
pub(crate) fn parse_lease_step(line: &str, job: &str) -> Option<LeaseStep> {
    // cheap test first: a spool holds thousands of span lines and few name this job
    if !line.contains("\"ext.job.") || !line.contains(job) {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    let step = v.get("op")?.as_str()?.strip_prefix("ext.job.")?;
    if v.get("schema").and_then(Value::as_str) != Some(SPAN_SCHEMA)
        || v.get("svc").and_then(Value::as_str) != Some(SpanService::Storage.name())
        || v.get("request_id").is_some()
        || !matches!(
            step,
            "lease" | "heartbeat" | "checkpoint" | "output" | "finish"
        )
    {
        return None;
    }
    let j = v.get("job")?;
    if j.get("job_id").and_then(Value::as_str) != Some(job) {
        return None;
    }
    let by = s(j, "by")?;
    let status = s(&v, "status")?;
    if !matches!(by.as_str(), "feed" | "worker") || !matches!(status.as_str(), "OK" | "FAILED") {
        return None;
    }
    Some(LeaseStep {
        job_id: job.to_owned(),
        step: step.to_owned(),
        by,
        start_unix_ns: n(&v, "start_unix_ns")?,
        duration_ns: n(&v, "duration_ns")?,
        status,
        code: match v.get("code") {
            None | Some(Value::Null) => None,
            // a registered code name's shape (SEAM-20: `[A-Z][A-Z0-9_]{0,63}`), nothing else
            Some(Value::String(c))
                if c.len() <= 64
                    && c.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
                    && c.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') =>
            {
                Some(c.clone())
            }
            Some(_) => return None,
        },
        lease_fence: n(j, "lease_fence")?,
        attempt: n(j, "attempt")?,
        version_generation: version_of(&v).ok()?,
    })
}

/// `development explain --job`: job `job`'s attempts in the storage spool under `mount`, and its origin request.
fn run_job(job: &str, mount: &Path, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let base = mount
        .join("nv-stx-spool")
        .join(SpanService::Storage.name())
        .join(SPAN_FILE);
    let (mut deliveries, mut publications, mut found) = (Vec::new(), Vec::new(), false);
    let mut lease_steps = Vec::new();
    let mut source = SourceRead::Missing;
    for p in [base.with_extension("jsonl.1"), base] {
        let f = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                source = SourceRead::Unreadable;
                break;
            }
        };
        found = true;
        source = SourceRead::Read;
        for line in BufReader::new(f).lines() {
            let Ok(line) = line else {
                source = SourceRead::Unreadable;
                break;
            };
            // only this job's delivery lines are kept (a spool holds many jobs), and every versioned publication
            match parse_delivery(&line) {
                Some(d) if d.hook.as_ref().and_then(|h| h.job_id.as_deref()) == Some(job) => {
                    deliveries.push(d);
                }
                Some(_) => {}
                None => match parse_lease_step(&line, job) {
                    // S3.7 (WP-D2-07 task 1): the steps this job took under its leases
                    Some(s) => lease_steps.push(s),
                    None => publications.extend(parse_publication(&line)),
                },
            }
        }
    }
    // a job with lease steps but no delivery line yet (its worker still running, or its first heartbeat refused) is
    // explained from its steps: a stuck job is the one these lines are for
    if deliveries.is_empty() && lease_steps.is_empty() {
        let _ = writeln!(
            err,
            "nv-stxctl: no attempt of {job} under {} (NO DATA){}",
            mount.join("nv-stx-spool").display(),
            if found { "" } else { ": no storage spool" }
        );
        return EXIT_NOT_FOUND;
    }
    let x = JobExplanation::new(job, &deliveries, &lease_steps, &publications, source);
    let _ = writeln!(out, "{}", x.to_json());
    0
}

/// `development explain --request`: the causal explanation of `request`.
fn run_request(request: &str, mount: &Path, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let mut lines = Vec::new();
    let mut losses = Vec::new();
    let mut sources = Vec::new();
    let mut deliveries = Vec::new();
    for svc in SpanService::ALL {
        let (read, skipped) = read_spool(
            mount,
            svc,
            request,
            &mut lines,
            &mut losses,
            &mut deliveries,
        );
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
            request,
            mount.join("nv-stx-spool").display()
        );
        return EXIT_NOT_FOUND;
    }
    let x = explain_with_losses(request, &lines, &losses, &sources).with_deliveries(&deliveries);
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

    /// A canonical JobId text (`jb_` and 26 Crockford digits).
    const JOB: &str = "jb_00000000000000000000000001";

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
        // S3.7 task 4: a delivery's job and lease are read; a non-canonical job ID or a non-u64 counter is malformed
        let job = |g: &str| {
            parse_line(&line(g), RQ).map(|l| {
                let h = l.unwrap().hook.unwrap();
                (h.job_id, h.lease_fence, h.attempt)
            })
        };
        assert_eq!(
            job(&format!(
                ",\"job_id\":\"{JOB}\",\"lease_fence\":4,\"attempt\":2"
            )),
            Ok((Some(JOB.to_owned()), Some(4), Some(2)))
        );
        assert_eq!(job(""), Ok((None, None, None)));
        assert_eq!(job(",\"job_id\":\"jb_short\""), Err(()));
        assert_eq!(job(",\"job_id\":7"), Err(()));
        assert_eq!(job(",\"attempt\":\"2\""), Err(()));
    }

    /// S3.7 (WP-D2-07 task 1): an `object.pre-publish` line's receipt step and release decision are read, and a
    /// publication line's outbox count. ALLOW: the writer's names and a count; PRESERVE: absent or null (an older
    /// spool, or a call that took no such step) is unknown; DENY: any other value makes the line malformed.
    #[test]
    fn a_pre_publish_line_carries_its_receipt_release_and_a_publish_line_its_outbox() {
        let hook = |g: &str| {
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
                 \"parent_span_id\":\"bbbbbbbbbbbbbbbb\",\"op\":\"ext.hook\",\"start_unix_ns\":5,\"duration_ns\":1,\
                 \"status\":\"OK\",\"ext\":{{\"hook\":\"object.pre-publish\",\"package_digest\":\"{d}\",\
                 \"binding_generation\":null,\"mode\":\"sync\",\"outcome\":\"publish\"{g}}}}}",
                t = "ab".repeat(16),
                d = "cd".repeat(32)
            )
        };
        let steps = |g: &str| {
            parse_line(&hook(g), RQ).map(|l| {
                let h = l.unwrap().hook.unwrap();
                (h.receipt, h.release)
            })
        };
        assert_eq!(
            steps(",\"receipt\":\"minted\",\"release\":\"released\""),
            Ok((Some("minted".to_owned()), Some("released".to_owned())))
        );
        assert_eq!(
            steps(",\"receipt\":\"reused\",\"release\":\"denied\""),
            Ok((Some("reused".to_owned()), Some("denied".to_owned())))
        );
        assert_eq!(steps(""), Ok((None, None)));
        assert_eq!(
            steps(",\"receipt\":null,\"release\":null"),
            Ok((None, None))
        );
        assert_eq!(steps(",\"receipt\":\"forged\""), Err(()));
        assert_eq!(steps(",\"release\":\"Released\""), Err(()));
        assert_eq!(steps(",\"release\":1"), Err(()));
        let publish = |g: &str| {
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"request_id\":\"{RQ}\",\"trace_id\":\"{t}\",\
                 \"parent_span_id\":\"bbbbbbbbbbbbbbbb\",\"op\":\"cp019.publish\",\"start_unix_ns\":5,\
                 \"duration_ns\":1,\"calls\":1,\"failed\":0,\"status\":\"OK\",\"version_generation\":\"{v}\"{g}}}",
                t = "ab".repeat(16),
                v = "3c".repeat(16)
            )
        };
        let outbox = |g: &str| parse_line(&publish(g), RQ).map(|l| l.unwrap().outbox_events);
        assert_eq!(outbox(",\"outbox_events\":3"), Ok(Some(3)));
        assert_eq!(outbox(""), Ok(None));
        assert_eq!(outbox(",\"outbox_events\":\"3\""), Err(()));
        assert_eq!(outbox(",\"outbox_events\":-1"), Err(()));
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
                target: Target::Request(RQ.into()),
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

    /// S3.7 (WP-D2-07 tasks 1-2): end to end through the spools, a PUT's publication line names its version and the
    /// committed feed's `object.committed` lines (no request, no trace) of that version are listed as its deliveries;
    /// a delivery of another version, or one whose version is malformed, is not. A request line whose version is
    /// malformed is a malformed line.
    #[test]
    fn a_put_lists_its_committed_deliveries_from_the_storage_spool() {
        use nv_stx_telemetry::explain::SpanAttr;
        let with_version = |line: String, g: [u8; 16]| {
            let mut l = line;
            l.pop();
            SpanAttr::VersionGeneration(g).push_json(&mut l);
            l.push('}');
            l
        };
        // the form storage's `hook_line` writes: a root of its own, the commit as correlation, then the version
        let delivery = |start: u64, version: &str, outcome: &str| {
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"span_id\":\"cccccccccccccccc\",\
                 \"op\":\"ext.hook\",\"start_unix_ns\":{start},\"duration_ns\":3,\"calls\":1,\"failed\":0,\
                 \"status\":\"OK\",\"correlation\":\"{c}\",\"version_generation\":\"{version}\",\
                 \"ext\":{{\"hook\":\"object.committed\",\"package_digest\":\"{d}\",\"binding_generation\":null,\
                 \"mode\":\"async\",\"outcome\":\"{outcome}\",\"job_id\":\"{JOB}\",\"lease_fence\":4,\
                 \"attempt\":2}}}}",
                c = "31".repeat(16),
                d = "d7".repeat(32)
            )
        };
        let m = mount("deliveries");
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
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n{}\n{}\n{}\n",
                storage_dispatch(),
                with_version(storage_child("cp019.publish", 230, 0), [0x3c; 16]),
                delivery(900, &"3c".repeat(16), "ack"),
                delivery(901, &"4d".repeat(16), "ack"),
                delivery(902, "3C3C", "ack"),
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
        let d = v["deliveries"].as_array().unwrap();
        assert_eq!(d.len(), 1, "{v}");
        assert_eq!(d[0]["start_unix_ns"], 900);
        assert_eq!(d[0]["hook"]["hook"], "object.committed");
        assert_eq!(d[0]["hook"]["outcome"], "ack");
        assert_eq!(d[0]["version_generation"], "3c".repeat(16));
        assert_eq!(d[0]["parent_span_id"], ROOT_PARENT);
        // S3.7 task 4: the job and the lease the delivery ran under
        assert_eq!(
            (
                &d[0]["hook"]["job_id"],
                &d[0]["hook"]["lease_fence"],
                &d[0]["hook"]["attempt"]
            ),
            (&Value::from(JOB), &Value::from(4), &Value::from(2))
        );
        assert_eq!(v["publication"], "confirmed", "{v}");
        // a request line with a malformed version is a malformed line
        let bad = storage_child("cp019.publish", 1, 0)
            .replace("\"status\"", "\"version_generation\":7,\"status\"");
        assert!(parse_line(&bad, RQ).is_err());
        let _ = std::fs::remove_dir_all(&m);
    }

    /// S3.7 (WP-D2-07 task 2): `--job` parses to a job target; `--request` and `--job` are exclusive, one is required,
    /// and a non-canonical job ID is refused.
    #[test]
    fn parse_takes_a_job_target() {
        assert_eq!(
            parse_argv(&["development", "explain", "--job", JOB, "--mount", "/m"]).unwrap(),
            Explain {
                target: Target::Job(JOB.into()),
                mount: "/m".into()
            }
        );
        for bad in [
            vec![
                "development",
                "explain",
                "--job",
                JOB,
                "--request",
                RQ,
                "--mount",
                "/m",
            ],
            vec!["development", "explain", "--mount", "/m"],
            vec![
                "development",
                "explain",
                "--job",
                "jb_short",
                "--mount",
                "/m",
            ],
            vec![
                "development",
                "explain",
                "--job",
                "dj_00000000000000000000000001",
                "--mount",
                "/m",
            ],
        ] {
            assert!(parse_argv(&bad).is_err(), "{bad:?}");
        }
    }

    /// S3.7 (WP-D2-07 task 2): `explain --job` lists the job's attempts by start (another job's line is not one),
    /// names the version it delivered and the request whose publication committed it, and the latest outcome; a job
    /// with no attempt in the spool is NO DATA (exit 5) with nothing on stdout.
    #[test]
    fn a_job_explanation_names_its_attempts_and_origin_request() {
        use nv_stx_telemetry::explain::SpanAttr;
        let attempt = |start: u64, job: &str, n: u32, outcome: &str| {
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"span_id\":\"cccccccccccccccc\",\
                 \"op\":\"ext.hook\",\"start_unix_ns\":{start},\"duration_ns\":3,\"calls\":1,\"failed\":0,\
                 \"status\":\"OK\",\"correlation\":\"{c}\",\"version_generation\":\"{v}\",\
                 \"ext\":{{\"hook\":\"object.committed\",\"package_digest\":\"{d}\",\"binding_generation\":3,\
                 \"mode\":\"async\",\"outcome\":\"{outcome}\",\"job_id\":\"{job}\",\"lease_fence\":{n},\
                 \"attempt\":{n}}}}}",
                c = "31".repeat(16),
                v = "3c".repeat(16),
                d = "d7".repeat(32)
            )
        };
        let mut publish = storage_child("cp019.publish", 230, 0);
        publish.pop();
        SpanAttr::VersionGeneration([0x3c; 16]).push_json(&mut publish);
        publish.push('}');
        let other = "jb_00000000000000000000000002";
        const STUCK: &str = "jb_00000000000000000000000003";
        // S3.7 (WP-D2-07 task 1): a lease step line (`code` "" for none)
        let step = |start: u64, job: &str, step: &str, by: &str, n: u32, code: &str| {
            format!(
                "{{\"schema\":\"nv-stx.span.v1\",\"svc\":\"storage\",\"span_id\":\"dddddddddddddddd\",\
                 \"op\":\"ext.job.{step}\",\"start_unix_ns\":{start},\"duration_ns\":2,\"calls\":1,\"failed\":0,\
                 \"status\":\"{s}\"{code},\"correlation\":\"{c}\",\"version_generation\":\"{v}\",\
                 \"job\":{{\"job_id\":\"{job}\",\"lease_fence\":{n},\"attempt\":{n},\"by\":\"{by}\"}}}}",
                s = if code.is_empty() { "OK" } else { "FAILED" },
                code = if code.is_empty() {
                    String::new()
                } else {
                    format!(",\"code\":\"{code}\"")
                },
                c = "31".repeat(16),
                v = "3c".repeat(16)
            )
        };
        let m = mount("job");
        write(
            &m,
            "storage",
            "span.v1.jsonl",
            &format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                storage_dispatch(),
                publish,
                // a stuck job: its lease was granted, and no delivery line has been written yet
                step(970, STUCK, "lease", "feed", 1, ""),
                step(951, JOB, "finish", "feed", 2, ""),
                attempt(950, JOB, 2, "ack"),
                step(901, JOB, "lease", "feed", 1, ""),
                step(910, JOB, "checkpoint", "worker", 1, "EXT_LEASE_FENCED"),
                attempt(900, JOB, 1, "EXT_PROVIDER_UNAVAILABLE"),
                attempt(920, other, 1, "ack"),
                // PRESERVE: another job's step is not this job's; DENY: a step naming no known asker is skipped
                step(921, other, "lease", "feed", 1, ""),
                step(930, JOB, "lease", "nobody", 1, ""),
            ),
        );
        let run_job = |job: &str| {
            let e = parse_argv(&[
                "development",
                "explain",
                "--job",
                job,
                "--mount",
                m.to_str().unwrap(),
            ])
            .unwrap();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let rc = run(&e, &mut out, &mut err);
            (
                rc,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };
        let (rc, out, err) = run_job(JOB);
        assert_eq!(rc, 0, "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema"], "nv-stx.job-explanation.v1");
        assert_eq!(v["job_id"], JOB);
        assert_eq!(v["version_generation"], "3c".repeat(16));
        assert_eq!(v["origin"]["request_id"], RQ);
        assert_eq!(v["origin"]["trace_id"], "ab".repeat(16));
        assert_eq!(v["latest_outcome"], "ack");
        let attempts: Vec<_> = v["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["start_unix_ns"].clone(),
                    a["hook"]["attempt"].clone(),
                    a["hook"]["binding_generation"].clone(),
                )
            })
            .collect();
        assert_eq!(
            attempts,
            [
                (Value::from(900), Value::from(1), Value::from(3)),
                (Value::from(950), Value::from(2), Value::from(3))
            ]
        );
        assert_eq!(v["instrumentation"]["sources"][0]["state"], "read");
        // S3.7 (WP-D2-07 task 1): this job's lease steps by start, each naming its lease, asker and refusal code
        let steps: Vec<_> = v["lease_steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["step"].as_str().unwrap().to_owned(),
                    s["by"].as_str().unwrap().to_owned(),
                    s["status"].as_str().unwrap().to_owned(),
                    s["code"].clone(),
                    s["attempt"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            steps,
            [
                ("lease".into(), "feed".into(), "OK".into(), Value::Null, 1),
                (
                    "checkpoint".into(),
                    "worker".into(),
                    "FAILED".into(),
                    Value::from("EXT_LEASE_FENCED"),
                    1
                ),
                ("finish".into(), "feed".into(), "OK".into(), Value::Null, 2),
            ],
            "{out}"
        );
        // S3.7 (review M1): a job with lease steps but no delivery line is explained from its steps: no attempt, no
        // outcome yet, its version and origin request from the step line
        let (rc, out, err) = run_job(STUCK);
        assert_eq!(rc, 0, "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["attempts"], serde_json::json!([]));
        assert!(v["latest_outcome"].is_null(), "{out}");
        assert_eq!(v["lease_steps"].as_array().unwrap().len(), 1, "{out}");
        assert_eq!(v["version_generation"], "3c".repeat(16));
        assert_eq!(v["origin"]["request_id"], RQ);
        // DENY: a job with no attempt in the spool is NO DATA, never an empty success
        let (rc, out, err) = run_job("jb_00000000000000000000000009");
        assert_eq!((rc, out.as_str()), (EXIT_NOT_FOUND, ""));
        assert!(err.contains("NO DATA"), "{err}");
        let _ = std::fs::remove_dir_all(&m);
    }
}
