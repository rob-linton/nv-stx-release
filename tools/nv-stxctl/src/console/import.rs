//! `nv-stxctl console packages import --source <po> --reference <name> --digest sha256:… [--size N]` (WP-D3-29 task 2
//! slice 2; nv-stx3's SEAM-23 ruling D329f-R10 of 8 November 2026): `POST /v1/system/plugin-packages`, the console's
//! import by reference from a registered source, through the console client of [`super`].
//!
//! Every argument is checked before any connection: `--source` must be a package source ID, `--reference` one file name
//! (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, no `..`), `--digest` `sha256:` and 64 lowercase hex digits, and `--size` a
//! decimal of at least 1. The console's answer is printed; an import whose answer was lost exits `outcome_unknown` (12),
//! since the console may have staged it.

use std::io::Write;

use nv_stx_types::id::PackageSourceId;

use super::{ConsoleRemote, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The collection (SEAM-23 §11 `S/plugin-packages`).
const PLUGIN_PACKAGES_PATH: &str = "/v1/system/plugin-packages";

/// A checked `console packages import`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportCommand {
    pub(crate) source: String,
    pub(crate) reference: String,
    pub(crate) digest: String,
    pub(crate) size: Option<u64>,
}

fn reference_ok(r: &str) -> bool {
    let b = r.as_bytes();
    (1..=128).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !r.contains("..")
}

fn digest_ok(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// Checks the import's flags.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    source: Option<&str>,
    reference: Option<&str>,
    digest: Option<&str>,
    size: Option<&str>,
) -> Result<ImportCommand, String> {
    let source = source.ok_or("packages import needs --source <po>")?;
    PackageSourceId::parse_text(source)
        .map_err(|_| format!("--source {source} is not a package source ID (po_…)"))?;
    let reference = reference.ok_or("packages import needs --reference <file name>")?;
    if !reference_ok(reference) {
        return Err(
            "--reference is one file name: 1-128 of [A-Za-z0-9._-], starting with a letter or digit, no `..`"
                .to_owned(),
        );
    }
    let digest = digest.ok_or("packages import needs --digest sha256:<64 hex>")?;
    if !digest_ok(digest) {
        return Err("--digest must be sha256:<64 lowercase hex digits>".to_owned());
    }
    let size = size
        .map(|s| {
            s.bytes()
                .all(|c| c.is_ascii_digit())
                .then(|| s.parse::<u64>().ok())
                .flatten()
                .filter(|n| *n >= 1)
                .ok_or_else(|| "--size is the artifact's size in bytes (at least 1)".to_owned())
        })
        .transpose()?;
    Ok(ImportCommand {
        source: source.to_owned(),
        reference: reference.to_owned(),
        digest: digest.to_owned(),
        size,
    })
}

/// Runs `i` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    i: &ImportCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let mut body = serde_json::json!({
        "source_id": i.source,
        "reference": i.reference,
        "expected_artifact_digest": i.digest,
    });
    if let Some(n) = i.size {
        body["expected_size"] = serde_json::json!(n);
    }
    let body = body.to_string();
    let Some(h) = head_for("POST", PLUGIN_PACKAGES_PATH, host, token, Some(body.len())) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[h.as_bytes(), body.as_bytes()]) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        // an import whose answer was lost may have staged the artifact: outcome_unknown
        Err(f) => failed(host, &f, true, err),
    }
}
