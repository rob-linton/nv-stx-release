//! `nv-stxctl console devices desired-state get|put` (S2.1 task 5, the CLI half; per SEAM-23 §3.15.2 and §11
//! `S/registered-devices/{device_id}/desired-state`, `console:devices.admin`): a registered card's desired state.
//!
//! - `console devices desired-state get <node_id>`: `GET /v1/system/registered-devices/{node_id}/desired-state`. The
//!   view (`{node_id, revision, source, core?, staged, installations, node_config?, receipt?,
//!   desired_state_revision_seen?}`) goes to stdout as the console sends it, as `devices show` prints its view, and
//!   stderr names its ETag, `etag "r<revision>"`: the value `If-Match` takes. A card no `PUT` has written is at
//!   revision 0.
//! - `console devices desired-state put <node_id> --if-match <rev> --file <json>`: `PUT …/desired-state` with
//!   `If-Match: "r<rev>"` and the file's document, which REPLACES the whole desired state (`core`, `staged`,
//!   `installations`, `node_config`; the console refuses any other member). The 200 view at the next revision is
//!   printed with its new ETag.
//!
//! `--if-match` is required: the console answers a `PUT` without it 428 `ERR_PRECONDITION_REQUIRED`
//! (services/nv-stx-console/src/api/desired.rs, `put`), and no `--force` exists. It is the view's `revision`, as `3`,
//! `r3` or `"r3"`, 0 included (the first `PUT` is made at `"r0"`). A stale one is the console's 412
//! `ERR_REVISION_CONFLICT`, nothing written; the CLI exits by that problem (6) after exactly one request: never a
//! retry, a re-read or a send at another revision. A lost answer to the `PUT` is `outcome_unknown` (12).
//!
//! Checked before any connection (exit 2, nothing sent): `node_id` is a node ID (`nd_…`), so it cannot reshape the
//! path; the revision is a number; the file is a regular file of at most 64 KiB holding one JSON object (as
//! `console sources` reads its document). The console checks the document's members itself.
//!
//! - `console devices desired-state apply <node_id> --file <json> [--dry-run] [--idempotency-key <key>]` (S2.19 slice
//!   13; plan `PLANS/implementation/notes/S2.19-agent-cli.md` §2 rule 9; built on `crate::remote::declarative`'s
//!   pieces): `GET …/desired-state` first, then the file's document is compared, as canonical JSON, with the stored one
//!   the view describes ([`stored_document`]: `core`, `staged`, `installations`, `node_config`, in the console's own
//!   normal form, which [`comparable`] gives the file's: `staged` sorted and deduplicated, `installations` by
//!   `package_id`, absent lists empty, `null` items absent). Equal: `{"changed":false,"generation":"<revision>"}`, exit
//!   0, and no write is sent. Otherwise one `PUT` of the compacted document with `If-Match: "r<revision read>"` and an
//!   `Idempotency-Key` (the caller's, checked by the SEAM-20 §3.14 validator, or one from the OS CSPRNG), echoed in the
//!   result and the envelope; a stale revision is the console's 412, exit 6, after that one write; a lost answer is
//!   12, and re-running `apply` reconciles it (it reads first, so a write that landed reads back equal).
//! - `--dry-run` sends nothing after the read: the console has no desired-state validate route (SEAM-23 §3.22 lists
//!   none), so the result is the RFC 6902 patch with `"validated_by":"none"`, a client diff only.

use std::io::Write;

use nv_stx_types::id::NodeId;
use serde_json::Value;

use super::groups::head;
use super::{ConsoleRemote, REGISTERED_DEVICES_PATH, answer, failed, pin_text, send};
use crate::remote::declarative::{
    VALIDATED_BY_NONE, compare, dry_run_line, patch_text, unchanged_line, write_key, written_line,
};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

/// The route's suffix after `…/registered-devices/{node_id}` (the console's `desired::SUFFIX`).
const SUFFIX: &str = "/desired-state";
/// The largest document file read.
const MAX_DOCUMENT: u64 = 64 * 1024;

/// A `console devices desired-state` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DesiredCommand {
    /// `get <node_id>`.
    Get(String),
    /// `put <node_id> --if-match <rev> --file <json>`.
    Put {
        /// The card's node ID.
        node_id: String,
        /// The view's `revision` the document replaces.
        revision: u64,
        /// The document file.
        file: String,
    },
    /// `apply <node_id> --file <json> [--dry-run] [--idempotency-key <key>]` (S2.19 slice 13): read, compare, and
    /// `PUT` only a change under the revision read.
    Apply {
        /// The card's node ID.
        node_id: String,
        /// The document file.
        file: String,
        /// The caller's key, already validated; `None` sends one the OS CSPRNG makes.
        key: Option<String>,
        /// `--dry-run`: no write, the diff with `validated_by` `none`.
        dry_run: bool,
    },
}

pub(super) const USAGE: &str = "console devices desired-state serves `get <node_id>`, \
                     `put <node_id> --if-match <rev> --file <json>` and \
                     `apply <node_id> --file <json> [--dry-run] [--idempotency-key <key>]`";

fn node_id(s: &str) -> Result<String, String> {
    NodeId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a node ID (nd_…)"))
}

/// `--if-match`: the view's `revision` as `<n>`, `r<n>` or `"r<n>"` (the ETag itself); 0 is a revision here.
fn revision(s: Option<&str>) -> Result<u64, String> {
    let s = s.ok_or("desired-state put needs --if-match <revision> (the view's `revision`)")?;
    let s = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s);
    let digits = s.strip_prefix('r').unwrap_or(s);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .ok_or_else(|| {
            "--if-match is the desired state's revision (a number, r<number> or \"r<number>\")"
                .to_owned()
        })
}

/// Parses the words after `console devices desired-state`, with the `--if-match`, `--file` and `--idempotency-key`
/// values and the `--dry-run` switch if given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    words: &[&str],
    if_match: Option<&str>,
    file: Option<&str>,
    (key, dry_run): (Option<&str>, bool),
) -> Result<DesiredCommand, String> {
    if !matches!(words, ["apply", _]) && (key.is_some() || dry_run) {
        return Err(
            "--idempotency-key and --dry-run belong to `console devices desired-state apply` only"
                .to_owned(),
        );
    }
    Ok(match words {
        ["get", id] => {
            if if_match.is_some() || file.is_some() {
                return Err(
                    "--if-match and --file belong to `console devices desired-state put|apply` only"
                        .to_owned(),
                );
            }
            DesiredCommand::Get(node_id(id)?)
        }
        ["put", id] => DesiredCommand::Put {
            node_id: node_id(id)?,
            revision: revision(if_match)?,
            file: file
                .ok_or("desired-state put needs --file <json>")?
                .to_owned(),
        },
        // S2.19 slice 13: the If-Match is the revision the run reads, never the caller's
        ["apply", id] => {
            if if_match.is_some() {
                return Err(
                    "desired-state apply takes no --if-match: it sends the revision it reads"
                        .to_owned(),
                );
            }
            // the SEAM-20 §3.14 validator, as the node verbs check a key
            let key = key
                .map(|k| {
                    nv_stx_mgmt_api::package::idempotency(k)
                        .map(str::to_owned)
                        .map_err(|_| {
                            "--idempotency-key is not a valid Idempotency-Key (16-128 of [A-Za-z0-9._~-])"
                                .to_owned()
                        })
                })
                .transpose()?;
            DesiredCommand::Apply {
                node_id: node_id(id)?,
                file: file
                    .ok_or("desired-state apply needs --file <json>")?
                    .to_owned(),
                key,
                dry_run,
            }
        }
        _ => return Err(USAGE.to_owned()),
    })
}

/// The document of `path`, compacted: one JSON object of at most [`MAX_DOCUMENT`] bytes.
///
/// # Errors
/// Why it is refused (never the file's contents).
fn document(path: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("--file {path}: {}", e.kind()))?;
    if !meta.is_file() || meta.len() > MAX_DOCUMENT {
        return Err(format!(
            "--file {path}: not a regular file of at most {MAX_DOCUMENT} bytes"
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("--file {path}: {}", e.kind()))?;
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .filter(serde_json::Value::is_object)
        .map(|v| v.to_string())
        .ok_or_else(|| format!("--file {path}: not one JSON object"))
}

/// Names the ETag of a 200 view on stderr: `etag "r<revision>"`, the value `If-Match` takes.
fn etag(status: u16, body: &[u8], err: &mut impl Write) {
    if status != 200 {
        return;
    }
    let rev = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("revision").and_then(serde_json::Value::as_u64));
    if let Some(r) = rev {
        let _ = writeln!(err, "etag \"r{r}\" (put with --if-match {r})");
    }
}

/// Runs `d` against the console of `c` (`host` its `host:port`): one request, never retried (`apply`: one read, then
/// at most one write).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DesiredCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (method, node, revision, body) = match d {
        DesiredCommand::Apply {
            node_id,
            file,
            key,
            dry_run,
        } => {
            return apply(
                c,
                (node_id, file, key.as_deref(), *dry_run),
                host,
                token,
                out,
                err,
            );
        }
        DesiredCommand::Get(node) => ("GET", node, None, None),
        // the document is read and checked here, before any connection
        DesiredCommand::Put {
            node_id,
            revision,
            file,
        } => match document(file) {
            Ok(doc) => ("PUT", node_id, Some(*revision), Some(doc)),
            Err(why) => {
                let _ = writeln!(err, "nv-stxctl: {why}");
                return EXIT_USAGE;
            }
        },
    };
    let path = format!("{REGISTERED_DEVICES_PATH}/{node}{SUFFIX}");
    let Some(h) = head(
        method,
        &path,
        host,
        token,
        revision,
        body.as_ref().map(String::len),
    ) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let payload = body.unwrap_or_default();
    // one request, whatever it answers: never a retry, a re-read or a send at another revision
    match send(c, &[h.as_bytes(), payload.as_bytes()]) {
        Ok((status, b)) => {
            let code = answer(c, host, status, &b, out, err);
            etag(status, &b, err);
            code
        }
        // a PUT whose answer was lost may have changed the console; a GET changed nothing
        Err(f) => failed(host, &f, method == "PUT", err),
    }
}

/// `doc` in the console's normal form for a desired state (services/nv-stx-console/src/api/desired.rs, `checked`):
/// `staged` sorted and deduplicated, `installations` ordered by `package_id`, an absent list empty and a `null` `core`
/// or `node_config` absent. Anything else (an unknown member, a value of another type) is kept as it is, so it differs
/// from every view and is written for the console to judge.
pub(crate) fn comparable(doc: &Value) -> Value {
    let Some(mut o) = doc.as_object().cloned() else {
        return doc.clone();
    };
    for item in ["core", "node_config"] {
        if o.get(item).is_some_and(Value::is_null) {
            o.remove(item);
        }
    }
    for list in ["staged", "installations"] {
        o.entry(list).or_insert_with(|| Value::Array(Vec::new()));
    }
    if let Some(staged) = o.get_mut("staged").and_then(Value::as_array_mut)
        && staged.iter().all(Value::is_string)
    {
        staged.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        staged.dedup();
    }
    if let Some(items) = o.get_mut("installations").and_then(Value::as_array_mut)
        && items
            .iter()
            .all(|i| i.get("package_id").is_some_and(Value::is_string))
    {
        let id = |v: &Value| {
            v.get("package_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        items.sort_by_key(id);
    }
    Value::Object(o)
}

/// The stored desired state a `GET` view describes, in the document's form (the four members a `PUT` takes, normal
/// form), with its revision; `None` when the answer is not a view with a numeric `revision`.
pub(crate) fn stored_document(view: &Value) -> Option<(u64, Value)> {
    let revision = view.get("revision")?.as_u64()?;
    let mut doc = serde_json::Map::new();
    for member in ["core", "staged", "installations", "node_config"] {
        if let Some(v) = view.get(member) {
            doc.insert(member.to_owned(), v.clone());
        }
    }
    Some((revision, comparable(&Value::Object(doc))))
}

/// The `PUT` head `h` (from [`head`]) with the write's `Idempotency-Key` added; `key` passed the SEAM-20 §3.14
/// validator or came from the OS CSPRNG, so it cannot inject a header.
fn keyed(h: &str, key: &str) -> Option<String> {
    h.strip_suffix("Connection: close\r\n\r\n")
        .map(|rest| format!("{rest}Idempotency-Key: {key}\r\nConnection: close\r\n\r\n"))
}

/// `apply` (see the module documentation): one read, then at most one write, never retried.
fn apply(
    c: &ConsoleRemote,
    (node, file, key, dry_run): (&str, &str, Option<&str>, bool),
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    // the document is read and checked here, before any connection
    let doc = match document(file) {
        Ok(d) => d,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why}");
            return EXIT_USAGE;
        }
    };
    let path = format!("{REGISTERED_DEVICES_PATH}/{node}{SUFFIX}");
    let Some(get) = head("GET", &path, host, token, None, None) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let (status, body) = match send(c, &[get.as_bytes()]) {
        Ok(a) => a,
        // a GET: nothing was done
        Err(f) => return failed(host, &f, false, err),
    };
    if !(200..300).contains(&status) {
        // a refused read (a read-only role's 403, an unknown card's concealed 404) exits by its problem
        return answer(c, host, status, &body, out, err);
    }
    let _ = writeln!(
        err,
        "console {host} (verified: console-tls-v1, anchor {})",
        pin_text(&c.anchor)
    );
    let read = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| stored_document(&v));
    let (Some((revision, current)), Ok(wanted)) = (read, serde_json::from_str::<Value>(&doc))
    else {
        let _ = writeln!(
            err,
            "nv-stxctl: HTTP {status} without a desired-state view and its revision"
        );
        return EXIT_INTERNAL;
    };
    let (changed, patch) = compare(&current, &comparable(&wanted), &[]);
    let (generation, tag) = (revision.to_string(), format!("r{revision}"));
    if dry_run {
        // the console has no desired-state validate route: a client diff only, nothing sent after the read
        let _ = writeln!(
            out,
            "{}",
            dry_run_line(
                (changed, &generation, &tag),
                (&patch_text(Some(&patch)), "[]"),
                "none",
                &Value::from(VALIDATED_BY_NONE).to_string(),
            )
        );
        return 0;
    }
    if !changed {
        let _ = writeln!(out, "{}", unchanged_line(&generation));
        return 0;
    }
    // per SEAM-17 §3.24.1: the caller's key, else one from the OS CSPRNG; a failed source sends nothing
    let key = match write_key(key) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let Some(put) = head("PUT", &path, host, token, Some(revision), Some(doc.len()))
        .and_then(|h| keyed(&h, &key))
    else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    // the reconcile: apply reads first, so a write that landed reads back equal and nothing is sent again
    let replay = format!(
        "idempotency key: {key} (replay: nv-stxctl ... console devices desired-state apply {node} --file <same json> \
         --idempotency-key {key}; it reads first)"
    );
    // one write, whatever it answers: never a retry, a re-read or a send at another revision
    match send(c, &[put.as_bytes(), doc.as_bytes()]) {
        Ok((s, b)) if (200..300).contains(&s) => {
            let _ = writeln!(out, "{}", written_line(&tag, "[]", &b));
            etag(s, &b, err);
            0
        }
        Ok((s, b)) => {
            // a stale revision is the console's 412 ERR_REVISION_CONFLICT: exit 6 by the problem
            if !b.is_empty() {
                let _ = out.write_all(&b);
                if c.output == crate::remote::Output::Table {
                    let _ = writeln!(out);
                }
            }
            let _ = writeln!(err, "HTTP {s}");
            let _ = writeln!(err, "{replay}");
            crate::remote::problem_exit(&b)
        }
        Err(f) => {
            // a PUT whose answer was lost may have changed the console (12)
            let code = failed(host, &f, true, err);
            let _ = writeln!(err, "{replay}");
            code
        }
    }
}
