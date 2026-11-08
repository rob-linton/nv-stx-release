//! `nv-stxctl console devices desired-state …` (WP-D3-29 desired state; nv-stx3's SEAM-23 ruling D329d-R7 of
//! 8 November 2026): a registered device's desired state, through the console client of [`super`].
//!
//! - `console devices desired-state show <node_id>`: `GET /v1/system/registered-devices/{node_id}/desired-state`.
//! - `console devices desired-state set <node_id> --file <json> --if-match <rev>`: `PUT` on the same path with the
//!   file's document and `If-Match: "r<rev>"` (`0` before the first PUT). The one desired-state CLI, in nv-stx4's
//!   `show|set` shape (XO ruling, 8 November 2026).
//!
//! A `node_id` that is not a node ID, a malformed revision, only one of `--file` and `--if-match`, and a file that is
//! not one JSON object of at most 16 KiB (the console's body cap) are refused before any connection. The console
//! validates the document itself. A lost answer to a PUT is `outcome_unknown`.

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::NodeId;

use super::{ConsoleRemote, REGISTERED_DEVICES_PATH, USER_AGENT, answer, failed, send};
use crate::remote::EXIT_USAGE;

/// The largest document file read: the console's own body cap.
const MAX_DOCUMENT: u64 = 16 * 1024;

/// A `console devices desired-state` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DesiredCommand {
    /// Show: `GET`.
    Show(String),
    /// Set: `PUT` the file's document at `revision`.
    Set {
        node_id: String,
        file: String,
        revision: u64,
    },
}

/// `--if-match`: the current revision, a number or `r<number>` (0 before the first PUT).
fn revision(s: &str) -> Result<u64, String> {
    let digits = s.strip_prefix('r').unwrap_or(s);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .ok_or_else(|| {
            "--if-match is the desired state's revision (a number, or r<number>)".to_owned()
        })
}

/// Parses `desired-state show <node_id>` (`set` false: no `--if-match` or `--file`) or `desired-state set <node_id>`
/// (`set` true: both).
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    set: bool,
    node_id: &str,
    if_match: Option<&str>,
    file: Option<&str>,
) -> Result<DesiredCommand, String> {
    let node_id = NodeId::parse_text(node_id)
        .map(|_| node_id.to_owned())
        .map_err(|_| format!("{node_id} is not a node ID (nd_…)"))?;
    match (set, if_match, file) {
        (false, None, None) => Ok(DesiredCommand::Show(node_id)),
        (false, _, _) => Err(
            "`desired-state show` takes no --file or --if-match; use `desired-state set`"
                .to_owned(),
        ),
        (true, Some(m), Some(f)) => Ok(DesiredCommand::Set {
            node_id,
            file: f.to_owned(),
            revision: revision(m)?,
        }),
        (true, _, _) => {
            Err("`desired-state set` needs both --file <json> and --if-match <rev>".to_owned())
        }
    }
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

/// The PUT head: [`get_request`]'s (its host and token checks and header order) with `PUT`, `If-Match` and the JSON
/// body headers.
fn put_head(
    path: &str,
    host: &str,
    token: Option<&str>,
    revision: u64,
    len: usize,
) -> Option<String> {
    let head = get_request(path, host, token, USER_AGENT).ok()?;
    let rest = head
        .strip_prefix("GET ")?
        .strip_suffix("Connection: close\r\n\r\n")?;
    Some(format!(
        "PUT {rest}If-Match: \"r{revision}\"\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\
         Connection: close\r\n\r\n"
    ))
}

/// Runs `s` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    s: &DesiredCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let item = |n: &str| format!("{REGISTERED_DEVICES_PATH}/{n}/desired-state");
    let (head, body, mutation) = match s {
        DesiredCommand::Show(n) => (
            get_request(&item(n), host, token, USER_AGENT).ok(),
            None,
            false,
        ),
        DesiredCommand::Set {
            node_id,
            file,
            revision,
        } => {
            // the document is read and checked here, before any connection
            let d = match document(file) {
                Ok(d) => d,
                Err(why) => {
                    let _ = writeln!(err, "nv-stxctl: {why}");
                    return EXIT_USAGE;
                }
            };
            (
                put_head(&item(node_id), host, token, *revision, d.len()),
                Some(d),
                true,
            )
        }
    };
    let Some(h) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let parts: Vec<&[u8]> = [Some(h.as_bytes()), body.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        // a PUT whose answer was lost may have changed the console
        Err(f) => failed(host, &f, mutation, err),
    }
}
