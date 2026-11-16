//! `nv-stxctl console dev core-bootstraps …` (WP-D1-04 with WP-D1-14's console authority): the core-bootstrap records
//! of a PDK development session (`/dev/v1/sessions/{ds}/core-bootstraps`, per SEAM-23 §3.19 "Bootstrap record" and
//! §3.20.3), through the console client of [`super`].
//!
//! - `console dev core-bootstraps record <ds> --host-key SHA256:… --bootstrap-account <a> --bootstrap-artifact
//!   sha256:… --verification verified|not_required_development [--trust-anchor <t>]…`:
//!   `POST /dev/v1/sessions/{ds}/core-bootstraps` `{host_key_fingerprint, account, artifact_digest, verification,
//!   trust_anchors}` (`trust_anchors` always sent, empty for a development core). A 201 prints the new record. The
//!   route only records what `nv-stx-plugin core bootstrap` did over SSH: this command touches no card, performs no
//!   bootstrap, never creates a binding and is never enrollment.
//! - `console dev core-bootstraps list <ds>`: `GET /dev/v1/sessions/{ds}/core-bootstraps`, the session's records.
//! - `console dev core-bootstraps show <ds> <seq>`: `GET /dev/v1/sessions/{ds}/core-bootstraps/{seq}`.
//!
//! The record never holds an SSH credential (per SEAM-23 §3.19 "never stores SSH credentials"): this command has no
//! option that takes a key, a password or a token, and its body has exactly the five members above, which is all the
//! console takes (its `deny_unknown_fields` refuses any other before anything is written).
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `CoreBootstrapRequest::valid`)
//! before any connection (exit 2, nothing sent): `ds` is a `ds_…` ID, so it cannot reshape the path; the host key is
//! OpenSSH's SHA-256 fingerprint, `SHA256:` and 43 unpadded base64 characters of `[A-Za-z0-9+/]`; the account is a
//! login name, 1-32 bytes of `[a-z0-9_-]` starting with a lowercase letter or `_`; the artifact is the one canonical
//! `ArtifactDigest` text form, `sha256:` and 64 lowercase hex (its `FromStr`); the verification is one of the console's
//! `BootstrapVerification` names, `verified` or `not_required_development`; a `verified` core names 1-8 trust anchors,
//! each 1-64 bytes of `[a-z0-9._-]` (the console's `valid_action`) and none twice (the console refuses a repeat), and a
//! development core names none; the body fits the console's 16 KiB request bound; a `seq` is in the console's own
//! `seq` text form (1-10 digits, no leading zero, at most `u32::MAX`), so `show` cannot reshape the path either. The
//! five options take a value each, are unique to this verb and belong to `record` only; `--trust-anchor` is the one
//! that repeats.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's (the router's owner rule), or
//! none, is the concealed 404 (5) on every verb, and so is an expired or stopped one, or an artifact digest the
//! session has not recorded, on `record`, and a `seq` naming no record on `show`; a session whose
//! `permitted_operations` lacks `core_bootstraps` refuses `record` with `CON_ACTION_NOT_DELEGATED` (4); the session's
//! 256-record cap is `ERR_LIMIT_EXCEEDED` (2). A lost answer to `record` is `outcome_unknown` (12), with a stderr line
//! saying the record may have been written; a lost `list` or `show` is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::DevSessionId;

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/core-bootstraps` suffix.
const CORE_BOOTSTRAPS_SUFFIX: &str = "/core-bootstraps";
/// The console's bounds (`nv-stx-console` `api/dev.rs`): the account, a trust anchor, and trust anchors per record.
const MAX_ACCOUNT_LEN: usize = 32;
const MAX_ANCHOR_LEN: usize = 64;
const MAX_TRUST_ANCHORS: usize = 8;
/// The length of the base64 part of an OpenSSH SHA-256 fingerprint (32 bytes, unpadded).
const FINGERPRINT_B64_LEN: usize = 43;
/// The console's request-body bound (`nv-stx-console` `api.rs` `MAX_BODY_BYTES`; a larger body is its 413
/// `ERR_LIMIT_EXCEEDED`). With today's field bounds the largest record body is under 1 KiB, so this cannot bind; it
/// is checked so that a later widening of a bound cannot send a body the console refuses unseen.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// The console's `BootstrapVerification` serde names (`rename_all = "snake_case"`).
const VERIFIED: &str = "verified";
const NOT_REQUIRED_DEVELOPMENT: &str = "not_required_development";

/// The options of `record`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 5] = [
    "--host-key",
    "--bootstrap-account",
    "--bootstrap-artifact",
    "--verification",
    "--trust-anchor",
];

pub(super) const USAGE: &str = "console dev core-bootstraps serves `record <ds> --host-key SHA256:… --bootstrap-account <a> \
                     --bootstrap-artifact sha256:… --verification verified|not_required_development \
                     [--trust-anchor <t>]…`, `list <ds>` and `show <ds> <seq>`";

/// A `console dev core-bootstraps` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevCoreBootstrapsCommand {
    /// `record <ds> …`.
    Record(Record),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <seq>`.
    Show(String, u32),
}

/// A checked `record` request: only these fields, none of them a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The target's OpenSSH SHA-256 host key fingerprint.
    host_key_fingerprint: String,
    /// The login name used.
    account: String,
    /// The installed core package, canonical `sha256:…`.
    artifact_digest: String,
    /// `verified` or `not_required_development`.
    verification: &'static str,
    /// The trust anchors used, in the order given (empty for a development core).
    trust_anchors: Vec<String>,
}

/// The console's `valid_host_key_fingerprint`: `SHA256:` and 43 unpadded base64 characters.
fn valid_host_key(f: &str) -> bool {
    f.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == FINGERPRINT_B64_LEN
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// The console's `valid_account`: 1-32 bytes of `[a-z0-9_-]`, a lowercase letter or `_` first.
fn valid_account(a: &str) -> bool {
    (1..=MAX_ACCOUNT_LEN).contains(&a.len())
        && a.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && a.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The console's `valid_action` (its rule for a trust anchor): 1-64 bytes of `[a-z0-9._-]`.
fn valid_anchor(a: &str) -> bool {
    (1..=MAX_ANCHOR_LEN).contains(&a.len())
        && a.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// A record's sequence number in the console's `seq` text form: 1-10 digits without a leading zero, at most
/// `u32::MAX`.
fn record_seq(s: &str) -> Option<u32> {
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

fn record(ds: &str, flags: &[(&str, &str)]) -> Result<Record, String> {
    let (mut host_key, mut account, mut artifact, mut verification) = (None, None, None, None);
    let mut anchors: Vec<&str> = Vec::new();
    for &(f, v) in flags {
        let slot = match f {
            "--host-key" => &mut host_key,
            "--bootstrap-account" => &mut account,
            "--bootstrap-artifact" => &mut artifact,
            "--verification" => &mut verification,
            "--trust-anchor" => {
                if !valid_anchor(v) {
                    return Err(format!(
                        "--trust-anchor is 1-{MAX_ANCHOR_LEN} bytes of [a-z0-9._-]"
                    ));
                }
                // the console refuses a repeated anchor as a malformed request
                if anchors.contains(&v) {
                    return Err(format!("--trust-anchor {v} given twice"));
                }
                anchors.push(v);
                continue;
            }
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev core-bootstraps record`"
                ));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let ds = session_id(ds)?;
    let host_key = host_key.ok_or("record needs --host-key SHA256:…")?;
    if !valid_host_key(host_key) {
        return Err(format!(
            "--host-key is an OpenSSH SHA-256 host key fingerprint: SHA256: and {FINGERPRINT_B64_LEN} unpadded base64 \
             characters"
        ));
    }
    let account = account.ok_or("record needs --bootstrap-account <a>")?;
    if !valid_account(account) {
        return Err(format!(
            "--bootstrap-account is a login name: 1-{MAX_ACCOUNT_LEN} bytes of [a-z0-9_-], a lowercase letter or _ \
             first"
        ));
    }
    let artifact_digest = artifact
        .ok_or("record needs --bootstrap-artifact sha256:…")?
        .parse::<ArtifactDigest>()
        .map(|a| a.to_string())
        .map_err(|_| "--bootstrap-artifact is sha256: and 64 lowercase hex digits".to_owned())?;
    let verification = match verification
        .ok_or("record needs --verification verified|not_required_development")?
    {
        VERIFIED => VERIFIED,
        NOT_REQUIRED_DEVELOPMENT => NOT_REQUIRED_DEVELOPMENT,
        v => {
            return Err(format!(
                "--verification {v}: `{VERIFIED}` or `{NOT_REQUIRED_DEVELOPMENT}`"
            ));
        }
    };
    // a signed core names the trust anchors it was verified against, a development core none
    if verification == VERIFIED && !(1..=MAX_TRUST_ANCHORS).contains(&anchors.len()) {
        return Err(format!(
            "--verification {VERIFIED} needs 1-{MAX_TRUST_ANCHORS} --trust-anchor"
        ));
    }
    if verification == NOT_REQUIRED_DEVELOPMENT && !anchors.is_empty() {
        return Err(format!(
            "--verification {NOT_REQUIRED_DEVELOPMENT} takes no --trust-anchor"
        ));
    }
    let r = Record {
        ds,
        host_key_fingerprint: host_key.to_owned(),
        account: account.to_owned(),
        artifact_digest,
        verification,
        trust_anchors: anchors.into_iter().map(str::to_owned).collect(),
    };
    let len = body(&r).len();
    if len > MAX_BODY_BYTES {
        return Err(format!(
            "the request body would be {len} bytes and the console takes at most {MAX_BODY_BYTES}"
        ));
    }
    Ok(r)
}

/// Parses the words after `console dev core-bootstraps`, with the record options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    words: &[&str],
    flags: &[(&str, &str)],
) -> Result<DevCoreBootstrapsCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["record", _])) {
        return Err(format!(
            "{f} belongs to `console dev core-bootstraps record` only"
        ));
    }
    Ok(match words {
        ["record", ds] => DevCoreBootstrapsCommand::Record(record(ds, flags)?),
        ["list", ds] => DevCoreBootstrapsCommand::List(session_id(ds)?),
        ["show", ds, n] => DevCoreBootstrapsCommand::Show(
            session_id(ds)?,
            record_seq(n).ok_or_else(|| {
                format!(
                    "{n} is not a core-bootstrap record's sequence number (1 to {})",
                    u32::MAX
                )
            })?,
        ),
        _ => return Err(USAGE.to_owned()),
    })
}

/// The `record` body: exactly the five members the console takes, none of them a credential.
fn body(r: &Record) -> String {
    serde_json::json!({
        "host_key_fingerprint": r.host_key_fingerprint,
        "account": r.account,
        "artifact_digest": r.artifact_digest,
        "verification": r.verification,
        "trust_anchors": r.trust_anchors,
    })
    .to_string()
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevCoreBootstrapsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (path, payload) = match d {
        DevCoreBootstrapsCommand::List(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CORE_BOOTSTRAPS_SUFFIX}"),
            None,
        ),
        DevCoreBootstrapsCommand::Show(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CORE_BOOTSTRAPS_SUFFIX}/{n}"),
            None,
        ),
        DevCoreBootstrapsCommand::Record(r) => (
            format!("{DEV_SESSIONS_PATH}/{}{CORE_BOOTSTRAPS_SUFFIX}", r.ds),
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
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if let (true, DevCoreBootstrapsCommand::Record(r)) = (f.sent, d) {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the console may have written the core-bootstrap record: `console dev core-bootstraps \
                     list {}` tells; recording it again writes a second record",
                    r.ds
                );
            }
            failed(host, &f, write, err)
        }
    }
}
