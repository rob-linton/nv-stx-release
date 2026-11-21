//! `nv-stxctl console dev checkpoints|explain|traces|logs|events …` (S2.19 plan slice 7): the `/dev/v1` rows the PDK
//! console has planned but does not serve yet (SEAM-17 §3.18.5 `D/checkpoints`, `D/requests/{id}/explanation`,
//! `D/jobs/{id}/explanation`, `D/traces`, `D/logs`, `D/events`; each marked `x-nv-stx-stage: DEV-1` in
//! `schemas/openapi/nv-stx-dev.v1.openapi.json`), through the console client of [`super`].
//!
//! - `console dev checkpoints create <ds>`: `POST /dev/v1/sessions/{ds}/checkpoints`.
//! - `console dev checkpoints list <ds>`: `GET /dev/v1/sessions/{ds}/checkpoints`.
//! - `console dev checkpoints show|restore|export <ds> <checkpoint>`: `GET …/checkpoints/{checkpoint}`, `POST
//!   …/checkpoints/{checkpoint}/restore`, `POST …/checkpoints/{checkpoint}/export`.
//! - `console dev explain request <ds> <rq_…>` and `explain job <ds> <job>`: `GET …/requests/{rq}/explanation` and
//!   `GET …/jobs/{job}/explanation`.
//! - `console dev traces|logs|events query <ds>`: `GET …/traces`, `GET …/logs`, `GET …/events`.
//!
//! The document freezes no request or response body for these rows yet, so each POST is sent with none and no verb
//! takes an option; a slice that serves a row gives its verb the row's body and options. Every argument is checked
//! before any connection (exit 2, nothing sent), so none can reshape the path: `ds` is a `ds_…` ID, a request is
//! canonical `RequestId` text, and a checkpoint or a job is 1-64 bytes of `[0-9a-z_]` (the SEAM-02 text alphabet).
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): a planned row is `unsupported_feature`
//! (501, `ERR_FEATURE_PLANNED`, exit 9), but only for a caller past the session (401), the action gate and the session's
//! owner check (SEAM-17 INV-MGT-34): a session that is not the caller's, or none, is the concealed 404 (5), and a
//! console that is not `pdk` answers every `/dev/v1` path with it. A lost answer to a POST is `outcome_unknown` (12),
//! as the rows' effects are not frozen; a lost GET is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::DevSessionId;

use super::system::request_id;
use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The longest checkpoint or job ID taken.
const MAX_ID_LEN: usize = 64;

pub(super) const USAGE: &str = "console dev serves `checkpoints create <ds>`, `checkpoints list <ds>`, `checkpoints \
                     show <ds> <checkpoint>`, `checkpoints restore <ds> <checkpoint>`, `checkpoints export <ds> \
                     <checkpoint>`, `explain request <ds> <rq_…>`, `explain job <ds> <job>`, `traces query <ds>`, \
                     `logs query <ds>` and `events query <ds>`";

/// A checked `console dev` command on a planned row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DevPlannedCommand {
    /// `GET` or `POST`.
    method: &'static str,
    /// The request path, every segment checked.
    path: String,
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

/// A checkpoint or job ID that can stand in the path: 1-64 bytes of `[0-9a-z_]`.
fn opaque_id(s: &str, what: &str) -> Result<String, String> {
    if (1..=MAX_ID_LEN).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(s.to_owned())
    } else {
        Err(format!(
            "{s} is not a {what} ID (1-{MAX_ID_LEN} of [0-9a-z_])"
        ))
    }
}

/// Parses the words after `console dev` for the planned families (`checkpoints`, `explain`, `traces`, `logs`,
/// `events`).
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str]) -> Result<DevPlannedCommand, String> {
    let (method, path) = match words {
        ["checkpoints", "create", ds] => ("POST", format!("/{}/checkpoints", session_id(ds)?)),
        ["checkpoints", "list", ds] => ("GET", format!("/{}/checkpoints", session_id(ds)?)),
        [
            "checkpoints",
            verb @ ("show" | "restore" | "export"),
            ds,
            cp,
        ] => {
            let base = format!(
                "/{}/checkpoints/{}",
                session_id(ds)?,
                opaque_id(cp, "checkpoint")?
            );
            match *verb {
                "show" => ("GET", base),
                v => ("POST", format!("{base}/{v}")),
            }
        }
        ["explain", "request", ds, rq] => (
            "GET",
            format!(
                "/{}/requests/{}/explanation",
                session_id(ds)?,
                request_id(rq)?
            ),
        ),
        ["explain", "job", ds, jb] => (
            "GET",
            format!(
                "/{}/jobs/{}/explanation",
                session_id(ds)?,
                opaque_id(jb, "job")?
            ),
        ),
        [family @ ("traces" | "logs" | "events"), "query", ds] => {
            ("GET", format!("/{}/{family}", session_id(ds)?))
        }
        _ => return Err(USAGE.to_owned()),
    };
    Ok(DevPlannedCommand {
        method,
        path: format!("{DEV_SESSIONS_PATH}{path}"),
    })
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevPlannedCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let write = d.method == "POST";
    let head = if write {
        head_for("POST", &d.path, host, token, Some(0))
    } else {
        get_request(&d.path, host, token, USER_AGENT).ok()
    };
    let Some(head) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[head.as_bytes()]) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
        Err(f) => failed(host, &f, write, err),
    }
}

#[cfg(test)]
mod tests {
    use super::{DevPlannedCommand, parse};

    const DS: &str = "ds_00000000000000000000000001";

    fn ok(words: &[&str]) -> (&'static str, String) {
        let DevPlannedCommand { method, path } = parse(words).unwrap();
        (method, path)
    }

    /// Every verb reaches its planned row's method and path.
    #[test]
    fn each_verb_reaches_its_row() {
        let s = format!("/dev/v1/sessions/{DS}");
        let rq = "rq_0123456789abcdefghjkmnpqrs";
        for (words, method, path) in [
            (
                vec!["checkpoints", "create", DS],
                "POST",
                format!("{s}/checkpoints"),
            ),
            (
                vec!["checkpoints", "list", DS],
                "GET",
                format!("{s}/checkpoints"),
            ),
            (
                vec!["checkpoints", "show", DS, "dc_1"],
                "GET",
                format!("{s}/checkpoints/dc_1"),
            ),
            (
                vec!["checkpoints", "restore", DS, "dc_1"],
                "POST",
                format!("{s}/checkpoints/dc_1/restore"),
            ),
            (
                vec!["checkpoints", "export", DS, "dc_1"],
                "POST",
                format!("{s}/checkpoints/dc_1/export"),
            ),
            (
                vec!["explain", "request", DS, rq],
                "GET",
                format!("{s}/requests/{rq}/explanation"),
            ),
            (
                vec!["explain", "job", DS, "dj_1"],
                "GET",
                format!("{s}/jobs/dj_1/explanation"),
            ),
            (vec!["traces", "query", DS], "GET", format!("{s}/traces")),
            (vec!["logs", "query", DS], "GET", format!("{s}/logs")),
            (vec!["events", "query", DS], "GET", format!("{s}/events")),
        ] {
            assert_eq!(ok(&words), (method, path), "{words:?}");
        }
    }

    /// DENY: no argument can reshape the path, and a wrong word count is the usage text.
    #[test]
    fn arguments_that_could_reshape_the_path_are_refused() {
        for words in [
            vec!["checkpoints", "list", "ds_1/../x"],
            vec!["checkpoints", "show", DS, "a/b"],
            vec!["checkpoints", "show", DS, "a?b"],
            vec!["checkpoints", "show", DS, ""],
            vec!["checkpoints", "restore", DS, "A"],
            vec!["explain", "request", DS, "rq_x"],
            vec!["explain", "job", DS, "../sessions"],
            vec!["explain", "job", DS, &"a".repeat(65)],
        ] {
            assert!(parse(&words).is_err(), "{words:?}");
        }
        for words in [
            vec!["checkpoints", "list"],
            vec!["traces", "query", DS, "x"],
            vec!["explain", "bundle", DS, "x"],
        ] {
            assert_eq!(parse(&words).unwrap_err(), super::USAGE, "{words:?}");
        }
    }
}
