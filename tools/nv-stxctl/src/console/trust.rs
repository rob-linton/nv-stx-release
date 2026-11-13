//! `console trust show|set` (WP-D3-29 task 4; nv-stx3's SEAM-23/SEAM-17 owner ruling D329t-R7, 8 November 2026): the
//! console's `S/trust` through the console client of [`super`].
//!
//! - `console trust show`: `GET /v1/system/trust`; the view on stdout and its `ETag` on stderr.
//! - `console trust set --file <path> --if-match <generation> [--timestamp <path>]`: `PUT /v1/system/trust` with the
//!   file's bytes, unchanged, and `If-Match: "<generation>"`. Only a file: no stdin and no inline JSON. The console has
//!   no Idempotency-Key on this route, so a lost answer is `outcome_unknown` and the next `show` tells which generation
//!   is in force.
//! - `--timestamp` (finding F3 of #2150) names the trust-root-signed timestamp envelope
//!   (`application/vnd.nv-stx.trust-timestamp.v1+json`, as `tools/signing/nvx-sign.py` writes it) the policy's
//!   `freshness` block came from. Its exact bytes travel as unpadded base64url in `X-Nv-Stx-Trust-Timestamp`; the console
//!   verifies it and requires it whenever `freshness` changes. The CLI checks only that it is a regular file.

use std::io::{Read as _, Write};
use std::path::PathBuf;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_mgmt_api::recovery::b64url_encode;

use super::{ConsoleRemote, USER_AGENT, answer, failed, send};
use crate::remote::EXIT_USAGE;

/// The route.
pub(crate) const TRUST_PATH: &str = "/v1/system/trust";
/// The header carrying the trust timestamp envelope.
pub(crate) const TIMESTAMP_HEADER: &str = "X-Nv-Stx-Trust-Timestamp";
/// The largest policy file read (the console's own body bound is smaller; a larger body is its 413).
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The largest timestamp envelope read: its base64url form stays well inside the console's 16 KiB request head.
const MAX_TIMESTAMP_BYTES: u64 = 8 * 1024;

/// A `console trust` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrustCommand {
    /// `console trust show`.
    Show,
    /// `console trust set --file <path> --if-match <generation> [--timestamp <path>]`.
    Set {
        /// The policy file.
        file: PathBuf,
        /// The current generation, decimal.
        if_match: String,
        /// The trust timestamp envelope file, if given.
        timestamp: Option<PathBuf>,
    },
}

/// Parses `console trust <rest>` with the `--file`, `--if-match` and `--timestamp` values given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    rest: &[&str],
    file: Option<&str>,
    if_match: Option<&str>,
    timestamp: Option<&str>,
) -> Result<TrustCommand, String> {
    match rest {
        ["show"] => {
            if file.is_some() || if_match.is_some() || timestamp.is_some() {
                return Err(
                    "--file, --if-match and --timestamp belong to `console trust set` only"
                        .to_owned(),
                );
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
                timestamp: timestamp.map(PathBuf::from),
            })
        }
        _ => Err(
            "console trust serves `show` and `set --file <policy.json> --if-match <generation> [--timestamp \
             <envelope.dsse.json>]`"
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

/// The `PUT` head for `path` with `If-Match`, the timestamp header when `timestamp` (already base64url) is given, and a
/// JSON body of `len` bytes: [`get_request`]'s head (its host and token checks, its header order) with the method and
/// the body headers.
fn put_head(
    path: &str,
    host: &str,
    token: Option<&str>,
    if_match: &str,
    timestamp: Option<&str>,
    len: usize,
) -> Option<String> {
    let head = get_request(path, host, token, USER_AGENT).ok()?;
    let rest = head.strip_prefix("GET ")?;
    let rest = rest.strip_suffix("Connection: close\r\n\r\n")?;
    let ts = timestamp.map_or_else(String::new, |t| format!("{TIMESTAMP_HEADER}: {t}\r\n"));
    Some(format!(
        "PUT {rest}If-Match: \"{if_match}\"\r\n{ts}Content-Type: application/json\r\nContent-Length: {len}\r\n\
         Connection: close\r\n\r\n"
    ))
}

/// Reads the file `p` named by `flag`: a regular file of at most `max` bytes.
fn read_file(flag: &str, p: &PathBuf, max: u64) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("{flag}: {}", e.kind()))?;
    let meta = f.metadata().map_err(|e| format!("{flag}: {}", e.kind()))?;
    if !meta.is_file() {
        return Err(format!("{flag} is not a regular file"));
    }
    let mut out = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{flag}: {}", e.kind()))?;
    if out.len() as u64 > max {
        return Err(format!("{flag} is over {max} bytes"));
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
        TrustCommand::Set {
            file,
            if_match,
            timestamp,
        } => {
            let body = match read_file("--file", file, MAX_FILE_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let ts = match timestamp
                .as_ref()
                .map(|p| read_file("--timestamp", p, MAX_TIMESTAMP_BYTES))
                .transpose()
            {
                Ok(t) => t.map(|b| b64url_encode(&b)),
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            let Some(head) = put_head(TRUST_PATH, host, token, if_match, ts.as_deref(), body.len())
            else {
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
