//! `nv-stxctl console dev artifacts …` (WP-D1-04 with WP-D1-14's console authority): the artifact records of a PDK
//! development session (`/dev/v1/sessions/{ds}/artifacts`, per SEAM-17 §3.18.5 `D/artifacts` and SEAM-23 §3.20.1),
//! through the console client of [`super`].
//!
//! - `console dev artifacts record <ds> --artifact-digest sha256:… --package <p> --artifact-target <triple> --abi <abi>
//!   [--source-digest <hex>] [--symbol-digest <hex>] [--build-seq <n>]`: `POST /dev/v1/sessions/{ds}/artifacts` with
//!   exactly the members given (`artifact_digest`, `package`, `target`, `abi`, and `source_digest`, `symbol_digest`,
//!   `build_seq` only when named). A 201 prints the new record; a 200 is a digest the session already holds: the
//!   console answers its first record and writes nothing, and stderr says so. The route only records: it never
//!   reaches a card.
//! - `console dev artifacts list <ds>`: `GET /dev/v1/sessions/{ds}/artifacts`, the session's records.
//! - `console dev artifacts show <ds> <artifact_digest>`: `GET /dev/v1/sessions/{ds}/artifacts/{artifact_digest}`.
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `create_artifact`) before any
//! connection (exit 2, nothing sent): `ds` is a `ds_…` ID, so it cannot reshape the path; an artifact digest is the
//! one canonical `ArtifactDigest` text form, `sha256:` and 64 lowercase hex (its `FromStr`), so `show`'s digest
//! cannot reshape the path either; the source and symbol digests are 64 lowercase hex; the package is the console's
//! `valid_package` (1-64 bytes of `[A-Za-z0-9_-]`, a letter first); the target and the ABI are its `valid_action`
//! (1-64 bytes of `[a-z0-9._-]`); a build seq is a build's sequence number in the console's own `seq` text form
//! (1-10 digits, no leading zero, at most `u32::MAX`), since builds are numbered from 1 and 0 names none. The seven
//! options take a value each, are each given at most once, and belong to `record` only.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's (the router's owner rule), or
//! none, is the concealed 404 (5) on every verb, and so is an expired or stopped one, or a `--build-seq` naming no
//! build of the session, on `record`; a session whose `permitted_operations` lacks `artifacts` refuses `record` with
//! `CON_ACTION_NOT_DELEGATED` (4); a `--build-seq` whose build already carries another digest is
//! `ERR_REVISION_CONFLICT` (6); the session's 256-record cap is `ERR_LIMIT_EXCEEDED` (2). A lost answer to `record`
//! is `outcome_unknown` (12), with a stderr line saying the artifact may have been recorded; a lost `list` or `show`
//! is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::DevSessionId;

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/artifacts` suffix.
const ARTIFACTS_SUFFIX: &str = "/artifacts";
/// The console's bound on a package, a target and an ABI (`valid_package`, `valid_action`).
const MAX_NAME_LEN: usize = 64;

/// The options of `record`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 7] = [
    "--artifact-digest",
    "--package",
    "--artifact-target",
    "--abi",
    "--source-digest",
    "--symbol-digest",
    "--build-seq",
];

pub(super) const USAGE: &str = "console dev artifacts serves `record <ds> --artifact-digest sha256:… --package <p> \
                     --artifact-target <triple> --abi <abi> [--source-digest <hex>] [--symbol-digest <hex>] \
                     [--build-seq <n>]`, `list <ds>` and `show <ds> <artifact_digest>`";

/// A `console dev artifacts` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevArtifactsCommand {
    /// `record <ds> …`.
    Record(Record),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <artifact_digest>`: the session and the canonical digest.
    Show(String, String),
}

/// A checked `record` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The session, canonical `ds_…`.
    ds: String,
    /// `sha256:` and 64 lowercase hex.
    artifact_digest: String,
    /// The Cargo package.
    package: String,
    /// The target triple.
    target: String,
    /// The ABI.
    abi: String,
    /// 64 lowercase hex, when given.
    source_digest: Option<String>,
    /// 64 lowercase hex, when given.
    symbol_digest: Option<String>,
    /// The build this artifact came from, when given.
    build_seq: Option<u32>,
}

/// The console's `valid_package`: 1-64 bytes of `[A-Za-z0-9_-]`, starting with a letter.
fn valid_package(p: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&p.len())
        && p.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// The console's `valid_action` (its rule for `target` and `abi`): 1-64 bytes of `[a-z0-9._-]`.
fn valid_name(a: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&a.len())
        && a.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The console's `valid_digest` (source and symbol): 64 lowercase hex.
fn valid_hex_digest(d: &str) -> bool {
    d.len() == 64
        && d.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A build's sequence number in the console's `seq` text form: 1-10 digits without a leading zero, at most `u32::MAX`.
fn build_seq(s: &str) -> Option<u32> {
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

/// The canonical `ArtifactDigest` text form, or a usage message naming `what`.
fn artifact_digest(what: &str, d: &str) -> Result<String, String> {
    d.parse::<ArtifactDigest>()
        .map(|a| a.to_string())
        .map_err(|_| format!("{what} is sha256: and 64 lowercase hex digits"))
}

fn record(ds: &str, flags: &[(&str, &str)]) -> Result<Record, String> {
    let (mut digest, mut package, mut target, mut abi) = (None, None, None, None);
    let (mut source, mut symbol, mut seq) = (None, None, None);
    for &(f, v) in flags {
        let slot = match f {
            "--artifact-digest" => &mut digest,
            "--package" => &mut package,
            "--artifact-target" => &mut target,
            "--abi" => &mut abi,
            "--source-digest" => &mut source,
            "--symbol-digest" => &mut symbol,
            "--build-seq" => &mut seq,
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev artifacts record`"
                ));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let ds = session_id(ds)?;
    let artifact_digest = artifact_digest(
        "--artifact-digest",
        digest.ok_or("record needs --artifact-digest sha256:…")?,
    )?;
    let package = package.ok_or("record needs --package <p>")?;
    if !valid_package(package) {
        return Err(format!(
            "--package is a Cargo package name: 1-{MAX_NAME_LEN} bytes of [A-Za-z0-9_-], a letter first"
        ));
    }
    let target = target.ok_or("record needs --artifact-target <triple>")?;
    if !valid_name(target) {
        return Err(format!(
            "--artifact-target is 1-{MAX_NAME_LEN} bytes of [a-z0-9._-]"
        ));
    }
    let abi = abi.ok_or("record needs --abi <abi>")?;
    if !valid_name(abi) {
        return Err(format!("--abi is 1-{MAX_NAME_LEN} bytes of [a-z0-9._-]"));
    }
    for (f, d) in [("--source-digest", source), ("--symbol-digest", symbol)] {
        if d.is_some_and(|d| !valid_hex_digest(d)) {
            return Err(format!("{f} is 64 lowercase hex digits (a SHA-256)"));
        }
    }
    let build_seq = seq
        .map(|s| {
            build_seq(s).ok_or_else(|| {
                format!(
                    "--build-seq {s}: a build's sequence number, 1 to {}",
                    u32::MAX
                )
            })
        })
        .transpose()?;
    Ok(Record {
        ds,
        artifact_digest,
        package: package.to_owned(),
        target: target.to_owned(),
        abi: abi.to_owned(),
        source_digest: source.map(str::to_owned),
        symbol_digest: symbol.map(str::to_owned),
        build_seq,
    })
}

/// Parses the words after `console dev artifacts`, with the record options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevArtifactsCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["record", _])) {
        return Err(format!(
            "{f} belongs to `console dev artifacts record` only"
        ));
    }
    Ok(match words {
        ["record", ds] => DevArtifactsCommand::Record(record(ds, flags)?),
        ["list", ds] => DevArtifactsCommand::List(session_id(ds)?),
        ["show", ds, d] => {
            DevArtifactsCommand::Show(session_id(ds)?, artifact_digest("the artifact digest", d)?)
        }
        _ => return Err(USAGE.to_owned()),
    })
}

/// The `record` body: exactly the members given.
fn body(r: &Record) -> String {
    let mut m = serde_json::Map::new();
    let mut put = |k: &str, v: serde_json::Value| {
        m.insert(k.to_owned(), v);
    };
    put("artifact_digest", r.artifact_digest.clone().into());
    put("package", r.package.clone().into());
    put("target", r.target.clone().into());
    put("abi", r.abi.clone().into());
    if let Some(s) = &r.source_digest {
        put("source_digest", s.clone().into());
    }
    if let Some(s) = &r.symbol_digest {
        put("symbol_digest", s.clone().into());
    }
    if let Some(n) = r.build_seq {
        put("build_seq", n.into());
    }
    serde_json::Value::Object(m).to_string()
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevArtifactsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (path, payload) = match d {
        DevArtifactsCommand::List(ds) => {
            (format!("{DEV_SESSIONS_PATH}/{ds}{ARTIFACTS_SUFFIX}"), None)
        }
        DevArtifactsCommand::Show(ds, digest) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{ARTIFACTS_SUFFIX}/{digest}"),
            None,
        ),
        DevArtifactsCommand::Record(r) => (
            format!("{DEV_SESSIONS_PATH}/{}{ARTIFACTS_SUFFIX}", r.ds),
            Some(body(r)),
        ),
    };
    let head = match &payload {
        Some(b) => head_for("POST", &path, host, token, Some(b.len())),
        None => get_request(&path, host, token, USER_AGENT).ok(),
    };
    let Some(head) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let parts: Vec<&[u8]> = [Some(head.as_bytes()), payload.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    let write = payload.is_some();
    match send(c, &parts) {
        Ok((status, b)) => {
            let code = answer(c, host, status, &b, out, err);
            if write && status == 200 {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the session already held this artifact digest: its first record is shown and \
                     nothing was written"
                );
            }
            code
        }
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if let (true, DevArtifactsCommand::Record(r)) = (f.sent, d) {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the console may have recorded the artifact: `console dev artifacts show {} {}` \
                     tells; recording the same digest again answers the first record",
                    r.ds, r.artifact_digest
                );
            }
            failed(host, &f, write, err)
        }
    }
}
