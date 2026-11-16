//! `nv-stxctl console sources …` (WP-D3-29 task 2 slice 1; nv-stx3's SEAM-23 ruling D329s-R8 of 8 November 2026): the
//! console's package sources, through the console client of [`super`].
//!
//! - `console sources list`: `GET /v1/system/package-sources`.
//! - `console sources show <po>`: `GET /v1/system/package-sources/{po}`.
//! - `console sources create --file <json>`: `POST /v1/system/package-sources` with the file's document.
//! - `console sources update <po> --file <json> --if-match <rev>`: `PATCH /v1/system/package-sources/{po}` with the
//!   file's members and `If-Match: "r<rev>"`.
//! - `console sources delete <po> --if-match <rev>`: `DELETE /v1/system/package-sources/{po}` with `If-Match`.
//!
//! The file holds the document, never a secret: a credential is a `credential_ref` to a file the operator placed on the
//! console host. A document that carries any member named like a secret (`password`, `token`, `secret`, at any depth,
//! any case) is refused before any connection, as are a `po` that is not a package source ID, a malformed revision, a
//! file that is not one JSON object of at most 64 KiB, and a flag on a verb that takes none. A lost answer to a write is
//! `outcome_unknown`.

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::PackageSourceId;

use super::{ConsoleRemote, USER_AGENT, answer, failed, send};
use crate::remote::EXIT_USAGE;

/// The package sources (SEAM-23 §11 `S/package-sources`).
const PACKAGE_SOURCES_PATH: &str = "/v1/system/package-sources";
/// The largest document file read.
const MAX_DOCUMENT: u64 = 64 * 1024;

/// A `console sources` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourcesCommand {
    /// `list`.
    List,
    /// `show <po>`.
    Show(String),
    /// `create --file <json>`.
    Create { file: String },
    /// `update <po> --file <json> --if-match <rev>`.
    Update {
        po: String,
        file: String,
        revision: u64,
    },
    /// `delete <po> --if-match <rev>`.
    Delete { po: String, revision: u64 },
}

pub(super) const USAGE: &str = "console sources serves `list`, `show <po>`, `create --file <json>`, \
                     `update <po> --file <json> --if-match <rev>` and `delete <po> --if-match <rev>`";

fn po(s: &str) -> Result<String, String> {
    PackageSourceId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a package source ID (po_…)"))
}

fn revision(s: Option<&str>) -> Result<u64, String> {
    let s = s.ok_or("update and delete need --if-match <revision>")?;
    let digits = s.strip_prefix('r').unwrap_or(s);
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .filter(|n| *n >= 1)
        .ok_or_else(|| "--if-match is the source's revision (a number, or r<number>)".to_owned())
}

fn file(f: Option<&str>) -> Result<String, String> {
    f.map(str::to_owned)
        .ok_or_else(|| "create and update need --file <json>".to_owned())
}

/// Parses the words after `console sources`, with the `--if-match` and `--file` values if given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    words: &[&str],
    if_match: Option<&str>,
    doc: Option<&str>,
) -> Result<SourcesCommand, String> {
    if if_match.is_some() && !matches!(words, ["update", ..] | ["delete", ..]) {
        return Err("--if-match belongs to `console sources update|delete` only".to_owned());
    }
    if doc.is_some() && !matches!(words, ["create", ..] | ["update", ..]) {
        return Err("--file belongs to `console sources create|update` only".to_owned());
    }
    Ok(match words {
        ["list"] => SourcesCommand::List,
        ["show", p] => SourcesCommand::Show(po(p)?),
        ["create"] => SourcesCommand::Create { file: file(doc)? },
        ["update", p] => SourcesCommand::Update {
            po: po(p)?,
            file: file(doc)?,
            revision: revision(if_match)?,
        },
        ["delete", p] => SourcesCommand::Delete {
            po: po(p)?,
            revision: revision(if_match)?,
        },
        _ => return Err(USAGE.to_owned()),
    })
}

/// Whether a member name looks like a secret's.
fn secret_like(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["password", "token", "secret"]
        .iter()
        .any(|s| n.contains(s))
}

/// The first member, at any depth, whose name looks like a secret's.
fn secret_member(v: &serde_json::Value) -> Option<&str> {
    match v {
        serde_json::Value::Object(m) => m.iter().find_map(|(k, v)| {
            if secret_like(k) {
                Some(k.as_str())
            } else {
                secret_member(v)
            }
        }),
        serde_json::Value::Array(a) => a.iter().find_map(secret_member),
        _ => None,
    }
}

/// The document of `path`, compacted: one JSON object of at most [`MAX_DOCUMENT`] bytes with no secret-like member.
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
    let v: serde_json::Value = serde_json::from_slice(&bytes)
        .ok()
        .filter(serde_json::Value::is_object)
        .ok_or_else(|| format!("--file {path}: not one JSON object"))?;
    // SEAM-17 INV-MGT-37: no secret value travels through nv-stxctl; a credential is a reference to a console-host file
    if let Some(k) = secret_member(&v) {
        return Err(format!(
            "--file {path}: the member `{k}` looks like a secret; a source names a credential file with \
             `credential_ref` and never carries its value"
        ));
    }
    Ok(v.to_string())
}

/// The request head: [`get_request`]'s (its host and token checks and header order) with `method`, an `If-Match` for
/// `revision` and the JSON body headers for `len`.
fn head(
    method: &str,
    path: &str,
    host: &str,
    token: Option<&str>,
    revision: Option<u64>,
    len: Option<usize>,
) -> Option<String> {
    let head = get_request(path, host, token, USER_AGENT).ok()?;
    let rest = head
        .strip_prefix("GET ")?
        .strip_suffix("Connection: close\r\n\r\n")?;
    let if_match = revision.map_or_else(String::new, |r| format!("If-Match: \"r{r}\"\r\n"));
    let body = len.map_or_else(String::new, |n| {
        format!("Content-Type: application/json\r\nContent-Length: {n}\r\n")
    });
    Some(format!(
        "{method} {rest}{if_match}{body}Connection: close\r\n\r\n"
    ))
}

/// Runs `s` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    s: &SourcesCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let item = |po: &str| format!("{PACKAGE_SOURCES_PATH}/{po}");
    // the document is read and checked here, before any connection
    let read = |path: &str| document(path);
    let (method, path, revision, body) = match s {
        SourcesCommand::List => ("GET", PACKAGE_SOURCES_PATH.to_owned(), None, None),
        SourcesCommand::Show(po) => ("GET", item(po), None, None),
        SourcesCommand::Create { file } => match read(file) {
            Ok(d) => ("POST", PACKAGE_SOURCES_PATH.to_owned(), None, Some(d)),
            Err(why) => {
                let _ = writeln!(err, "nv-stxctl: {why}");
                return EXIT_USAGE;
            }
        },
        SourcesCommand::Update { po, file, revision } => {
            let d = match read(file) {
                Ok(d) => d,
                Err(why) => {
                    let _ = writeln!(err, "nv-stxctl: {why}");
                    return EXIT_USAGE;
                }
            };
            ("PATCH", item(po), Some(*revision), Some(d))
        }
        SourcesCommand::Delete { po, revision } => ("DELETE", item(po), Some(*revision), None),
    };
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
    let parts: Vec<&[u8]> = [Some(h.as_bytes()), body.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        // a write whose answer was lost may have changed the console
        Err(f) => failed(host, &f, method != "GET", err),
    }
}
