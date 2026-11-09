//! `console trust show|set` (WP-D3-29 task 4; nv-stx3's SEAM-23/SEAM-17 owner ruling D329t-R7, 8 November 2026): the
//! console's `S/trust` through the console client of [`super`].
//!
//! - `console trust show`: `GET /v1/system/trust`; the view on stdout and its `ETag` on stderr.
//! - `console trust set --file <path> --if-match <generation>`: `PUT /v1/system/trust` with the file's bytes, unchanged,
//!   and `If-Match: "<generation>"`. Only a file: no stdin and no inline JSON. The console has no Idempotency-Key on
//!   this route, so a lost answer is `outcome_unknown` and the next `show` tells which generation is in force.

use std::io::{Read as _, Write};
use std::path::PathBuf;

use nv_stx_mgmt_api::health::get_request;

use super::{ConsoleRemote, USER_AGENT, answer, failed, send};
use crate::remote::EXIT_USAGE;

/// The route.
pub(crate) const TRUST_PATH: &str = "/v1/system/trust";
/// The largest policy file read (the console's own body bound is smaller; a larger body is its 413).
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// A `console trust` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrustCommand {
    /// `console trust show`.
    Show,
    /// `console trust set --file <path> --if-match <generation>`.
    Set {
        /// The policy file.
        file: PathBuf,
        /// The current generation, decimal.
        if_match: String,
    },
}

/// Parses `console trust <rest>` with the `--file` and `--if-match` values given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    rest: &[&str],
    file: Option<&str>,
    if_match: Option<&str>,
) -> Result<TrustCommand, String> {
    match rest {
        ["show"] => {
            if file.is_some() || if_match.is_some() {
                return Err("--file and --if-match belong to `console trust set` only".to_owned());
            }
            Ok(TrustCommand::Show)
        }
        ["set"] => {
            let file = file.ok_or("trust set needs --file <policy.json>")?;
            let g =
                if_match.ok_or("trust set needs --if-match <generation> (0 when none is set)")?;
            // the generation the console's ETag names, in decimal; never a quoted or free-form value
            if g.is_empty() || g.len() > 20 || !g.bytes().all(|b| b.is_ascii_digit()) {
                return Err(
                    "--if-match is the current generation in decimal (`trust show`)".to_owned(),
                );
            }
            Ok(TrustCommand::Set {
                file: PathBuf::from(file),
                if_match: g.to_owned(),
            })
        }
        _ => Err(
            "console trust serves `show` and `set --file <policy.json> --if-match <generation>`"
                .to_owned(),
        ),
    }
}

/// The view's `generation`, as the console's `ETag` (`"<generation>"`).
fn etag(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    v.get("generation")
        .and_then(|g| g.as_str())
        .map(|g| format!("\"{g}\""))
}

/// The `PUT` head for `path` with `If-Match` and a JSON body of `len` bytes: [`get_request`]'s head (its host and token
/// checks, its header order) with the method and the body headers.
fn put_head(
    path: &str,
    host: &str,
    token: Option<&str>,
    if_match: &str,
    len: usize,
) -> Option<String> {
    let head = get_request(path, host, token, USER_AGENT).ok()?;
    let rest = head.strip_prefix("GET ")?;
    let rest = rest.strip_suffix("Connection: close\r\n\r\n")?;
    Some(format!(
        "PUT {rest}If-Match: \"{if_match}\"\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\
         Connection: close\r\n\r\n"
    ))
}

/// Reads the policy file: a regular file of at most [`MAX_FILE_BYTES`].
fn read_file(p: &PathBuf) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("--file: {}", e.kind()))?;
    let meta = f.metadata().map_err(|e| format!("--file: {}", e.kind()))?;
    if !meta.is_file() {
        return Err("--file is not a regular file".to_owned());
    }
    let mut out = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("--file: {}", e.kind()))?;
    if out.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("--file is over {MAX_FILE_BYTES} bytes"));
    }
    Ok(out)
}

/// Runs `t` for `c` against `host` with `token`.
pub(crate) fn run(
    c: &ConsoleRemote,
    t: &TrustCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (parts, mutation) = match t {
        TrustCommand::Show => {
            let Ok(req) = get_request(TRUST_PATH, host, token, USER_AGENT) else {
                let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
                return EXIT_USAGE;
            };
            (vec![req.into_bytes()], false)
        }
        TrustCommand::Set { file, if_match } => {
            let body = match read_file(file) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let Some(head) = put_head(TRUST_PATH, host, token, if_match, body.len()) else {
                let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
                return EXIT_USAGE;
            };
            (vec![head.into_bytes(), body], true)
        }
    };
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    match send(c, &parts) {
        Ok((status, body)) => {
            if (200..300).contains(&status)
                && let Some(tag) = etag(&body)
            {
                let _ = writeln!(err, "etag: {tag}");
            }
            answer(c, host, status, &body, out, err)
        }
        Err(f) => failed(host, &f, mutation, err),
    }
}
