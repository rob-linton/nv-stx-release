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

use std::io::Write;

use nv_stx_types::id::NodeId;

use super::groups::head;
use super::{ConsoleRemote, REGISTERED_DEVICES_PATH, answer, failed, send};
use crate::remote::EXIT_USAGE;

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
}

pub(super) const USAGE: &str = "console devices desired-state serves `get <node_id>` and \
                     `put <node_id> --if-match <rev> --file <json>`";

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

/// Parses the words after `console devices desired-state`, with the `--if-match` and `--file` values if given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    words: &[&str],
    if_match: Option<&str>,
    file: Option<&str>,
) -> Result<DesiredCommand, String> {
    Ok(match words {
        ["get", id] => {
            if if_match.is_some() || file.is_some() {
                return Err(
                    "--if-match and --file belong to `console devices desired-state put` only"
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

/// Runs `d` against the console of `c` (`host` its `host:port`): one request, never retried.
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DesiredCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (method, node, revision, body) = match d {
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
