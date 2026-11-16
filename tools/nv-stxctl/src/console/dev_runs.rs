//! `nv-stxctl console dev runs …` (WP-D1-04 with WP-D1-09's `D/runs` route and WP-D1-14's console authority): the
//! scenario runs of a PDK development session (`/dev/v1/sessions/{ds}/runs`, per SEAM-17 §3.18.5 `D/runs`), through
//! the console client of [`super`].
//!
//! - `console dev runs submit <ds> --scenario <code/name> --seed <u64> [--run-card <nd_…>]… [--heartbeat
//!   driver|session] [--heartbeat-timeout <1-1800>] [--run-cap <1-1800>]`: `POST /dev/v1/sessions/{ds}/runs`
//!   `{scenario, seed, cards?, heartbeat: {source, timeout_s?}, run_cap_s?}`. A 201 prints the new `requested` run.
//!   The command only records the request: the runner (`nv-stx-scenarios`) moves the run on, and nothing here runs a
//!   scenario or touches a card.
//! - `console dev runs list <ds>`: `GET /dev/v1/sessions/{ds}/runs`, the session's runs.
//! - `console dev runs show <ds> <seq>`: `GET /dev/v1/sessions/{ds}/runs/{seq}`.
//! - `console dev runs cancel <ds> <seq>`: `POST /dev/v1/sessions/{ds}/runs/{seq}/cancel` `{}`. A `requested` or
//!   `running` run becomes `cancelled`; a repeat answers the same record. The console reads no cancel body; `{}` is
//!   sent, as `console dev builds cancel` does.
//!
//! The body: `heartbeat` is always sent, its `source` `driver` when `--heartbeat` is absent; `cards` only with
//! `--run-card`, `timeout_s` only with `--heartbeat-timeout` and `run_cap_s` only with `--run-cap`, so the console's
//! own defaults (15 s and 600 s) apply otherwise.
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `valid_scenario`, the
//! `RunRequest` bounds and `run_path`) before any connection (exit 2, nothing sent): `ds` is a `ds_…` ID, so it cannot
//! reshape the path; the scenario is 1-128 bytes of `[a-z0-9._/-]` with exactly one `/`, neither part empty nor
//! starting with `.` or `-`; the seed is a decimal `u64` with no sign and no leading zero (`0` itself aside); the
//! cards are 1-16 distinct `nd_…` IDs, compared in their canonical form as the console does; both timeouts are
//! decimal seconds 1-1800 in the same digit form; a `seq` is the console's `seq` text form (1-10 digits, no leading
//! zero, at most `u32::MAX`), so `show` and `cancel` cannot reshape the path either. Each option takes one value that
//! does not start with `-` and appears once, except `--run-card`, which repeats; the six options belong to `submit`
//! only, and `submit` refuses every other verb's options.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's, or none, is the concealed 404 (5)
//! on every verb, and so is an expired or stopped one on `submit` and `cancel`, and a `seq` naming no run on `show`
//! and `cancel`; a session whose `permitted_operations` lacks `runs` refuses `submit` with `CON_ACTION_NOT_DELEGATED`
//! (4), and a card the session did not pin with `CON_TARGET_MISMATCH` (4); the session's 256-run cap is
//! `ERR_LIMIT_EXCEEDED` (2); cancelling a finished run is `ERR_OPERATION_NOT_CANCELLABLE` (6). A lost answer to
//! `submit` or `cancel` is `outcome_unknown` (12), with a stderr line saying the run may have been submitted or
//! cancelled; a lost `list` or `show` is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::{DevSessionId, NodeId};
use serde::Serialize;

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/runs` suffix.
const RUNS_SUFFIX: &str = "/runs";
/// The `…/{seq}/cancel` suffix.
const CANCEL_SUFFIX: &str = "/cancel";
/// The console's scenario-path bound (`nv-stx-console` `api/dev.rs` `MAX_SCENARIO_LEN`).
const MAX_SCENARIO_LEN: usize = 128;
/// The console's card bound per run (`MAX_CARDS`).
const MAX_CARDS: usize = 16;
/// The console's bound on the heartbeat timeout and the run cap (`RUN_SECONDS`; D2: no run over 30 minutes).
const RUN_SECONDS: std::ops::RangeInclusive<u32> = 1..=1800;

/// The console's `HeartbeatSource` serde names (`rename_all = "snake_case"`).
const HEARTBEATS: [&str; 2] = ["driver", "session"];
/// The source sent when `--heartbeat` is absent.
const DEFAULT_HEARTBEAT: &str = "driver";

/// The options of `submit`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 6] = [
    "--scenario",
    "--seed",
    "--run-card",
    "--heartbeat",
    "--heartbeat-timeout",
    "--run-cap",
];

pub(super) const USAGE: &str = "console dev runs serves `submit <ds> --scenario <code/name> --seed <u64> [--run-card <nd_…>]… \
                     [--heartbeat driver|session] [--heartbeat-timeout <1-1800>] [--run-cap <1-1800>]`, \
                     `list <ds>`, `show <ds> <seq>` and `cancel <ds> <seq>`";

/// A `console dev runs` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevRunsCommand {
    /// `submit <ds> …`.
    Submit(Submit),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <seq>`.
    Show(String, u32),
    /// `cancel <ds> <seq>`.
    Cancel(String, u32),
}

/// A checked `submit`: the session and the exact body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Submit {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The request body, in the console's `RunRequest` shape.
    body: RunBody,
}

/// The console's `RunRequest` (`deny_unknown_fields`): the optional members are left out when not given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RunBody {
    scenario: String,
    /// The console's one wire form for a seed: the u64 as a decimal string (a JSON number is 422 on `seed`).
    seed: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cards: Option<Vec<String>>,
    heartbeat: HeartbeatBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_cap_s: Option<u32>,
}

/// The console's `HeartbeatRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct HeartbeatBody {
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_s: Option<u32>,
}

/// The console's `valid_scenario`: 1-128 bytes of `[a-z0-9._/-]` with exactly one `/`, neither part empty nor
/// starting with `-` or `.`.
fn valid_scenario(s: &str) -> bool {
    let part = |p: &str| {
        p.bytes().next().is_some_and(|b| !matches!(b, b'-' | b'.'))
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
    };
    (1..=MAX_SCENARIO_LEN).contains(&s.len())
        && s.split_once('/')
            .is_some_and(|(code, name)| part(code) && part(name))
}

/// A decimal number in canonical form: digits only, no sign, no leading zero unless it is `0` itself.
fn canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// A seed: a canonical decimal `u64`.
fn seed(s: &str) -> Option<u64> {
    canonical_decimal(s).then(|| s.parse().ok()).flatten()
}

/// A timeout in seconds: a canonical decimal in `RUN_SECONDS`.
fn seconds(s: &str) -> Option<u32> {
    canonical_decimal(s)
        .then(|| s.parse().ok())
        .flatten()
        .filter(|n| RUN_SECONDS.contains(n))
}

/// A run's sequence number in the console's `seq` text form: 1-10 digits without a leading zero, at most `u32::MAX`.
fn run_seq(s: &str) -> Option<u32> {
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
    run_seq(n).ok_or_else(|| format!("{n} is not a run's sequence number (1 to {})", u32::MAX))
}

fn submit(ds: &str, flags: &[(&str, &str)]) -> Result<Submit, String> {
    let (mut scenario, mut seed_v, mut heartbeat, mut timeout, mut cap) =
        (None, None, None, None, None);
    let mut cards: Vec<String> = Vec::new();
    for &(f, v) in flags {
        if v.starts_with('-') {
            return Err(format!("{f} takes a value that does not start with `-`"));
        }
        let slot = match f {
            "--scenario" => &mut scenario,
            "--seed" => &mut seed_v,
            "--heartbeat" => &mut heartbeat,
            "--heartbeat-timeout" => &mut timeout,
            "--run-cap" => &mut cap,
            "--run-card" => {
                // the console compares canonical IDs (`RunRequest::definition`)
                let n = NodeId::parse_text(v)
                    .map_err(|_| format!("--run-card {v} is not a node ID (nd_…)"))?
                    .to_text();
                if cards.contains(&n) {
                    return Err(format!("--run-card {v} given twice"));
                }
                cards.push(n);
                if cards.len() > MAX_CARDS {
                    return Err(format!("--run-card is given at most {MAX_CARDS} times"));
                }
                continue;
            }
            _ => {
                return Err(format!("{f} does not apply to `console dev runs submit`"));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let ds = session_id(ds)?;
    let scenario = scenario.ok_or("submit needs --scenario <code/name>")?;
    if !valid_scenario(scenario) {
        return Err(format!(
            "--scenario is `<code>/<name>`: 1-{MAX_SCENARIO_LEN} bytes of [a-z0-9._/-], exactly one `/`, neither part \
             empty or starting with `.` or `-`"
        ));
    }
    let seed_v = seed_v.ok_or("submit needs --seed <u64>")?;
    let seed_v = seed(seed_v).ok_or_else(|| {
        "--seed is a decimal u64 with no sign and no leading zero (0 to 18446744073709551615)"
            .to_owned()
    })?;
    let source = match heartbeat {
        None => DEFAULT_HEARTBEAT,
        Some(h) => HEARTBEATS
            .into_iter()
            .find(|s| *s == h)
            .ok_or_else(|| format!("--heartbeat {h}: `driver` or `session`"))?,
    };
    let bound = |f: &str, v: Option<&str>| {
        v.map(|v| {
            seconds(v).ok_or_else(|| {
                format!(
                    "{f} is whole seconds, {} to {}",
                    RUN_SECONDS.start(),
                    RUN_SECONDS.end()
                )
            })
        })
        .transpose()
    };
    let timeout_s = bound("--heartbeat-timeout", timeout)?;
    let run_cap_s = bound("--run-cap", cap)?;
    Ok(Submit {
        ds,
        body: RunBody {
            scenario: scenario.to_owned(),
            seed: seed_v.to_string(),
            cards: (!cards.is_empty()).then_some(cards),
            heartbeat: HeartbeatBody { source, timeout_s },
            run_cap_s,
        },
    })
}

/// Parses the words after `console dev runs`, with the submit options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevRunsCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["submit", _])) {
        return Err(format!("{f} belongs to `console dev runs submit` only"));
    }
    Ok(match words {
        ["submit", ds] => DevRunsCommand::Submit(submit(ds, flags)?),
        ["list", ds] => DevRunsCommand::List(session_id(ds)?),
        ["show", ds, n] => DevRunsCommand::Show(session_id(ds)?, seq_arg(n)?),
        ["cancel", ds, n] => DevRunsCommand::Cancel(session_id(ds)?, seq_arg(n)?),
        _ => return Err(USAGE.to_owned()),
    })
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevRunsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (path, payload, lost) = match d {
        DevRunsCommand::List(ds) => (format!("{DEV_SESSIONS_PATH}/{ds}{RUNS_SUFFIX}"), None, None),
        DevRunsCommand::Show(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{RUNS_SUFFIX}/{n}"),
            None,
            None,
        ),
        DevRunsCommand::Submit(s) => {
            let Ok(body) = serde_json::to_string(&s.body) else {
                let _ = writeln!(err, "nv-stxctl: the run request could not be encoded");
                return EXIT_USAGE;
            };
            (
                format!("{DEV_SESSIONS_PATH}/{}{RUNS_SUFFIX}", s.ds),
                Some(body),
                Some(format!(
                    "the console may have submitted the run: `console dev runs list {}` tells; submitting it again \
                     records a second run",
                    s.ds
                )),
            )
        }
        DevRunsCommand::Cancel(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{RUNS_SUFFIX}/{n}{CANCEL_SUFFIX}"),
            Some("{}".to_owned()),
            Some(format!(
                "the console may have cancelled the run: `console dev runs show {ds} {n}` tells; cancelling it again \
                 answers the same record"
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
