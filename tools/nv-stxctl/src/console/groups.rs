//! `nv-stxctl console groups …` (WP-D3-29 task 5; nv-stx3's SEAM-23 ruling D329g-R8 of 8 November 2026): the console's
//! device groups, through the console client of [`super`].
//!
//! - `console groups list`: `GET /v1/system/device-groups`.
//! - `console groups show <gp>`: `GET /v1/system/device-groups/{gp}`.
//! - `console groups create <name>`: `POST /v1/system/device-groups` `{name}`.
//! - `console groups rename <gp> <name> --if-match <rev>`: `PATCH /v1/system/device-groups/{gp}` `{name}` with
//!   `If-Match: "r<rev>"`.
//! - `console groups delete <gp> --if-match <rev>`: `DELETE /v1/system/device-groups/{gp}` with `If-Match: "r<rev>"`.
//!
//! A `gp` must be a device group ID and a name the console's rule (`^[a-z0-9][a-z0-9._-]{0,62}$`), so neither can
//! reshape the path or the body; `--if-match` takes the view's `revision` (`3` or `r3`) and belongs to rename and
//! delete only. Each is checked before any connection. A lost answer to a write is `outcome_unknown`.

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::DeviceGroupId;

use super::{ConsoleRemote, USER_AGENT, answer, failed, send};
use crate::remote::EXIT_USAGE;

/// The device groups (SEAM-23 §11 `S/device-groups`).
const DEVICE_GROUPS_PATH: &str = "/v1/system/device-groups";

/// A `console groups` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GroupsCommand {
    /// `list`.
    List,
    /// `show <gp>`.
    Show(String),
    /// `create <name>`.
    Create(String),
    /// `rename <gp> <name> --if-match <rev>`.
    Rename {
        gp: String,
        name: String,
        revision: u64,
    },
    /// `delete <gp> --if-match <rev>`.
    Delete { gp: String, revision: u64 },
}

pub(super) const USAGE: &str = "console groups serves `list`, `show <gp>`, `create <name>`, \
                     `rename <gp> <name> --if-match <rev>` and `delete <gp> --if-match <rev>`";

fn gp(s: &str) -> Result<String, String> {
    DeviceGroupId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a device group ID (gp_…)"))
}

fn name(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    ((1..=63).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        }))
    .then(|| s.to_owned())
    .ok_or_else(|| {
        "a group name is 1-63 of [a-z0-9._-], starting with a letter or digit".to_owned()
    })
}

pub(super) fn revision(s: Option<&str>) -> Result<u64, String> {
    let s = s.ok_or("rename and delete need --if-match <revision>")?;
    let digits = s.strip_prefix('r').unwrap_or(s);
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .filter(|n| *n >= 1)
        .ok_or_else(|| "--if-match is the group's revision (a number, or r<number>)".to_owned())
}

/// Parses the words after `console groups`, with the `--if-match` value if one was given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], if_match: Option<&str>) -> Result<GroupsCommand, String> {
    if if_match.is_some() && !matches!(words, ["rename", ..] | ["delete", ..]) {
        return Err("--if-match belongs to `console groups rename|delete` only".to_owned());
    }
    Ok(match words {
        ["list"] => GroupsCommand::List,
        ["show", g] => GroupsCommand::Show(gp(g)?),
        ["create", n] => GroupsCommand::Create(name(n)?),
        ["rename", g, n] => GroupsCommand::Rename {
            gp: gp(g)?,
            name: name(n)?,
            revision: revision(if_match)?,
        },
        ["delete", g] => GroupsCommand::Delete {
            gp: gp(g)?,
            revision: revision(if_match)?,
        },
        _ => return Err(USAGE.to_owned()),
    })
}

/// The request head: [`get_request`]'s (its host and token checks and header order) with `method`, an `If-Match` for
/// `revision` and the JSON body headers for `len` (also the administrators' writes).
pub(super) fn head(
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

/// Runs `g` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    g: &GroupsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let named = |n: &str| serde_json::json!({ "name": n }).to_string();
    let (method, path, revision, body) = match g {
        GroupsCommand::List => ("GET", DEVICE_GROUPS_PATH.to_owned(), None, None),
        GroupsCommand::Show(gp) => ("GET", format!("{DEVICE_GROUPS_PATH}/{gp}"), None, None),
        GroupsCommand::Create(n) => ("POST", DEVICE_GROUPS_PATH.to_owned(), None, Some(named(n))),
        GroupsCommand::Rename { gp, name, revision } => (
            "PATCH",
            format!("{DEVICE_GROUPS_PATH}/{gp}"),
            Some(*revision),
            Some(named(name)),
        ),
        GroupsCommand::Delete { gp, revision } => (
            "DELETE",
            format!("{DEVICE_GROUPS_PATH}/{gp}"),
            Some(*revision),
            None,
        ),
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
