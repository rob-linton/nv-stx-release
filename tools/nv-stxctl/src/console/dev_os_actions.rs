//! `nv-stxctl console dev os-actions …` (WP-D1-04 with WP-D1-14's console authority): the SSH/OS actions the tooling
//! reports in a PDK development session (`/dev/v1/sessions/{ds}/os-actions`, per SEAM-23 §3.20.4 `OsActionRecord` and
//! SEAM-17 §3.18.5), through the console client of [`super`].
//!
//! - `console dev os-actions report <ds> --card nd_… --action inspect|restart --unit <unit>`:
//!   `POST /dev/v1/sessions/{ds}/os-actions` `{card, action, unit}`. On 201 the recorded view is printed. The route
//!   only records what the tooling did over SSH: it never reaches the card.
//! - `console dev os-actions list <ds>`: `GET /dev/v1/sessions/{ds}/os-actions`, the session's records in order.
//!
//! Every argument is checked to the console's own forms before any connection (exit 2, nothing sent): `ds` is a
//! `ds_…` ID and the card a node ID, so neither can reshape the path or the body; the action is one of the console's
//! names (`inspect`, `restart`); the unit is the console's `valid_unit`, 1-256 bytes of `[A-Za-z0-9:_.@\-]`. The three
//! options take a value each, are each needed once by `report` and belong to `report` only.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's (the router's owner rule), or none,
//! is the concealed 404 (5) on both verbs, and so is an expired or stopped one on `report`; a card the session did not
//! pin is `CON_TARGET_MISMATCH` (4), by target confinement. A lost answer to `report` is `outcome_unknown` (12), with a
//! stderr line saying the action may have been recorded; a lost `list` is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::{DevSessionId, NodeId};

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/os-actions` suffix.
const OS_ACTIONS_SUFFIX: &str = "/os-actions";
/// The console's unit bound (`nv-stx-console` `api/dev.rs` `MAX_UNIT_LEN`).
const MAX_UNIT_LEN: usize = 256;
/// The console's action names (`OsActionKind`, serde `snake_case`).
const ACTIONS: [&str; 2] = ["inspect", "restart"];

/// The options of `report`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 3] = ["--card", "--action", "--unit"];

pub(super) const USAGE: &str = "console dev os-actions serves `report <ds> --card nd_… --action inspect|restart --unit <unit>` \
                     and `list <ds>`";

/// A `console dev os-actions` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevOsActionsCommand {
    /// `report <ds> …`.
    Report(Report),
    /// `list <ds>`.
    List(String),
}

/// A checked `report` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The card, canonical `nd_…`.
    card: String,
    /// `inspect` or `restart`.
    action: &'static str,
    /// The systemd unit.
    unit: String,
}

/// The console's `valid_unit`: 1-256 bytes of `[A-Za-z0-9:_.@\-]`.
fn valid_unit(u: &str) -> bool {
    (1..=MAX_UNIT_LEN).contains(&u.len())
        && u.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

fn report(ds: &str, flags: &[(&str, &str)]) -> Result<Report, String> {
    let (mut card, mut action, mut unit) = (None, None, None);
    for &(f, v) in flags {
        let slot = match f {
            "--card" => &mut card,
            "--action" => &mut action,
            "--unit" => &mut unit,
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev os-actions report`"
                ));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let ds = session_id(ds)?;
    let card = card.ok_or("report needs --card nd_…")?;
    let card = NodeId::parse_text(card)
        .map_err(|_| format!("--card {card} is not a node ID (nd_…)"))?
        .to_text();
    let action = action.ok_or("report needs --action inspect|restart")?;
    let action = ACTIONS
        .into_iter()
        .find(|a| *a == action)
        .ok_or_else(|| format!("--action {action}: use inspect or restart"))?;
    let unit = unit.ok_or("report needs --unit <unit>")?.to_owned();
    if !valid_unit(&unit) {
        return Err(format!(
            "--unit is a systemd unit name: 1-{MAX_UNIT_LEN} bytes of [A-Za-z0-9:_.@\\-]"
        ));
    }
    Ok(Report {
        ds,
        card,
        action,
        unit,
    })
}

/// Parses the words after `console dev os-actions`, with the report options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevOsActionsCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["report", _])) {
        return Err(format!(
            "{f} belongs to `console dev os-actions report` only"
        ));
    }
    Ok(match words {
        ["report", ds] => DevOsActionsCommand::Report(report(ds, flags)?),
        ["list", ds] => DevOsActionsCommand::List(session_id(ds)?),
        _ => return Err(USAGE.to_owned()),
    })
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevOsActionsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (path, body) = match d {
        DevOsActionsCommand::List(ds) => {
            (format!("{DEV_SESSIONS_PATH}/{ds}{OS_ACTIONS_SUFFIX}"), None)
        }
        DevOsActionsCommand::Report(r) => (
            format!("{DEV_SESSIONS_PATH}/{}{OS_ACTIONS_SUFFIX}", r.ds),
            Some(
                serde_json::json!({ "card": r.card, "action": r.action, "unit": r.unit })
                    .to_string(),
            ),
        ),
    };
    let head = match &body {
        Some(b) => head_for("POST", &path, host, token, Some(b.len())),
        None => get_request(&path, host, token, USER_AGENT).ok(),
    };
    let Some(head) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let parts: Vec<&[u8]> = [Some(head.as_bytes()), body.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            let write = body.is_some();
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if write && f.sent {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the console may have recorded the OS action: run `console dev os-actions list` \
                     before reporting it again"
                );
            }
            failed(host, &f, write, err)
        }
    }
}
