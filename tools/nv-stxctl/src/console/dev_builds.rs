//! `nv-stxctl console dev builds …` (WP-D1-04 with WP-D1-14's console authority): the build records of a PDK
//! development session (`/dev/v1/sessions/{ds}/builds`, per SEAM-17 §3.18.5 `D/builds`), through the console client of
//! [`super`].
//!
//! - `console dev builds request <ds> --build-package <p> --build-profile dev|release`:
//!   `POST /dev/v1/sessions/{ds}/builds` `{package, profile}`. A 201 prints the new `requested` build. The command
//!   only records the request: the off-card runner (WP-D1-05, `cargo xtask dist`) moves the build on, and nothing here
//!   builds, touches a card or produces an artifact.
//! - `console dev builds list <ds>`: `GET /dev/v1/sessions/{ds}/builds`, the session's builds.
//! - `console dev builds show <ds> <seq>`: `GET /dev/v1/sessions/{ds}/builds/{seq}`.
//! - `console dev builds cancel <ds> <seq>`: `POST /dev/v1/sessions/{ds}/builds/{seq}/cancel` `{}`. A `requested` or
//!   `running` build becomes `cancelled`; a repeat answers the same record. The console reads no cancel body; `{}` is
//!   sent, as `console dev sessions stop` does, so the request is an ordinary JSON `POST`.
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `create_build` and
//! `build_path`) before any connection (exit 2, nothing sent): `ds` is a `ds_…` ID, so it cannot reshape the path; the
//! package is a Cargo package name, 1-64 bytes of `[A-Za-z0-9_-]` starting with a letter (its `valid_package`); the
//! profile is one of the console's `BuildProfile` serde names, `dev` or `release`; a `seq` is in the console's own
//! `seq` text form (1-10 digits, no leading zero, at most `u32::MAX`), so `show` and `cancel` cannot reshape the path
//! either. The two options take a value each, are unique to this verb (`--profile` is the global profile selector and
//! `--package` belongs to `console dev artifacts record`, hence the `--build-` prefix) and belong to `request` only.
//! The body has exactly the two members, the console's `deny_unknown_fields` request; at most 64 + 7 bytes of values,
//! so the console's 16 KiB body bound cannot bind.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's (the router's owner rule), or
//! none, is the concealed 404 (5) on every verb, and so is an expired or stopped one on `request` and `cancel` (`list`
//! and `show` read a session that is no longer live), and a `seq` naming no build on `show` and `cancel`; a session
//! whose `permitted_operations` lacks `builds` refuses `request` with `CON_ACTION_NOT_DELEGATED` (4); the session's
//! 256-build cap is `ERR_LIMIT_EXCEEDED` (2); cancelling a `succeeded` or `failed` build is
//! `ERR_OPERATION_NOT_CANCELLABLE`. A lost answer to `request` or `cancel` is `outcome_unknown` (12), with a stderr
//! line saying the build may have been requested or cancelled; a lost `list` or `show` is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::DevSessionId;

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/builds` suffix.
const BUILDS_SUFFIX: &str = "/builds";
/// The `…/{seq}/cancel` suffix.
const CANCEL_SUFFIX: &str = "/cancel";
/// The console's package-name bound (`nv-stx-console` `api/dev.rs` `valid_package`).
const MAX_PACKAGE_LEN: usize = 64;

/// The console's `BuildProfile` serde names (`rename_all = "snake_case"`).
const PROFILES: [&str; 2] = ["dev", "release"];

/// The options of `request`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 2] = ["--build-package", "--build-profile"];

pub(super) const USAGE: &str = "console dev builds serves `request <ds> --build-package <p> --build-profile dev|release`, \
                     `list <ds>`, `show <ds> <seq>` and `cancel <ds> <seq>`";

/// A `console dev builds` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevBuildsCommand {
    /// `request <ds> …`.
    Request(Request),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <seq>`.
    Show(String, u32),
    /// `cancel <ds> <seq>`.
    Cancel(String, u32),
}

/// A checked `request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The Cargo package to build.
    package: String,
    /// `dev` or `release`.
    profile: &'static str,
}

/// The console's `valid_package`: 1-64 bytes of `[A-Za-z0-9_-]`, a letter first.
fn valid_package(p: &str) -> bool {
    (1..=MAX_PACKAGE_LEN).contains(&p.len())
        && p.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// A build's sequence number in the console's `seq` text form: 1-10 digits without a leading zero, at most
/// `u32::MAX`.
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

fn seq_arg(n: &str) -> Result<u32, String> {
    build_seq(n).ok_or_else(|| format!("{n} is not a build's sequence number (1 to {})", u32::MAX))
}

fn request(ds: &str, flags: &[(&str, &str)]) -> Result<Request, String> {
    let (mut package, mut profile) = (None, None);
    for &(f, v) in flags {
        let slot = match f {
            "--build-package" => &mut package,
            "--build-profile" => &mut profile,
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev builds request`"
                ));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let ds = session_id(ds)?;
    let package = package.ok_or("request needs --build-package <p>")?;
    if !valid_package(package) {
        return Err(format!(
            "--build-package is a Cargo package name: 1-{MAX_PACKAGE_LEN} bytes of [A-Za-z0-9_-], a letter first"
        ));
    }
    let profile = profile.ok_or("request needs --build-profile dev|release")?;
    let profile = PROFILES
        .into_iter()
        .find(|p| *p == profile)
        .ok_or_else(|| format!("--build-profile {profile}: `dev` or `release`"))?;
    Ok(Request {
        ds,
        package: package.to_owned(),
        profile,
    })
}

/// Parses the words after `console dev builds`, with the request options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevBuildsCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["request", _])) {
        return Err(format!("{f} belongs to `console dev builds request` only"));
    }
    Ok(match words {
        ["request", ds] => DevBuildsCommand::Request(request(ds, flags)?),
        ["list", ds] => DevBuildsCommand::List(session_id(ds)?),
        ["show", ds, n] => DevBuildsCommand::Show(session_id(ds)?, seq_arg(n)?),
        ["cancel", ds, n] => DevBuildsCommand::Cancel(session_id(ds)?, seq_arg(n)?),
        _ => return Err(USAGE.to_owned()),
    })
}

/// The `request` body: exactly the two members the console takes.
fn body(r: &Request) -> String {
    serde_json::json!({ "package": r.package, "profile": r.profile }).to_string()
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevBuildsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (path, payload, lost) = match d {
        DevBuildsCommand::List(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{BUILDS_SUFFIX}"),
            None,
            None,
        ),
        DevBuildsCommand::Show(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{BUILDS_SUFFIX}/{n}"),
            None,
            None,
        ),
        DevBuildsCommand::Request(r) => (
            format!("{DEV_SESSIONS_PATH}/{}{BUILDS_SUFFIX}", r.ds),
            Some(body(r)),
            Some(format!(
                "the console may have requested the build: `console dev builds list {}` tells; requesting it again \
                 records a second build",
                r.ds
            )),
        ),
        DevBuildsCommand::Cancel(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{BUILDS_SUFFIX}/{n}{CANCEL_SUFFIX}"),
            Some("{}".to_owned()),
            Some(format!(
                "the console may have cancelled the build: `console dev builds show {ds} {n}` tells; cancelling it \
                 again answers the same record"
            )),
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
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if let (true, Some(what)) = (f.sent, &lost) {
                let _ = writeln!(err, "nv-stxctl: {what}");
            }
            failed(host, &f, lost.is_some(), err)
        }
    }
}
