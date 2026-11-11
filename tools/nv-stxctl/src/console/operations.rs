//! `nv-stxctl console operations show <op>` and the import's poll (WP-D3-29 task 2 slice 3a; nv-stx3's SEAM-23 ruling
//! D329g-R6 of 8 November 2026): `GET /v1/operations/{op}`, the caller's own console operation.
//!
//! - `show` is one GET; it prints the view. A `staged` view exits 0, a `failed` one by its `failure.code` exactly as a
//!   problem document carrying that code would (the code's registered kind and default effect through SEAM-20 §3.26's
//!   table), any other state 0. A refusal exits by its problem.
//! - [`poll`] is the import's wait after a 202: one GET every second until the state is `staged` or `failed`, bounded
//!   by `--timeout`. It prints the final view and exits as `show`. A timeout or a lost poll is `outcome_unknown` (12),
//!   with the `operation_id` printed so the user can poll again with `show`.

use std::io::Write;
use std::time::{Duration, Instant};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::registry::lookup_name;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::OperationId;

use super::{ConsoleRemote, USER_AGENT, answer, failed, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

/// The operations collection (SEAM-17 §3.6).
const OPERATIONS_PATH: &str = "/v1/operations";
/// The poll period (R6).
const POLL_EVERY: Duration = Duration::from_secs(1);

/// Checks `show`'s operation ID.
///
/// # Errors
/// A usage message.
pub(super) fn parse(op: &str) -> Result<String, String> {
    OperationId::parse_text(op)
        .map(|_| op.to_owned())
        .map_err(|_| format!("{op} is not an operation ID (op_…)"))
}

fn view(body: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice(body).ok()
}

/// The `operation_id` a view names, when it is one.
pub(super) fn operation_id(body: &[u8]) -> Option<String> {
    view(body)?
        .get("operation_id")?
        .as_str()
        .filter(|op| OperationId::parse_text(op).is_ok())
        .map(str::to_owned)
}

/// The exit of a terminal view: `cached` 0 (slice 3b, D329h-R6); `failed` its `failure.code`'s, as a problem document
/// with that code; `None` while the operation runs.
pub(super) fn terminal_exit(body: &[u8]) -> Option<u8> {
    let v = view(body)?;
    match v.get("state")?.as_str()? {
        "cached" => Some(0),
        "failed" => Some(
            v.get("failure")
                .and_then(|f| f.get("code"))
                .and_then(serde_json::Value::as_str)
                .and_then(lookup_name)
                .and_then(|e| exit_code(e.kind(), e.effect()))
                .unwrap_or(EXIT_INTERNAL),
        ),
        _ => None,
    }
}

fn outcome_unknown() -> u8 {
    exit_code(ErrorKind::OutcomeUnknown, Effect::Unknown).unwrap_or(EXIT_INTERNAL)
}

/// `console operations show <op>`.
pub(super) fn show(
    c: &ConsoleRemote,
    op: &str,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Ok(req) = get_request(&format!("{OPERATIONS_PATH}/{op}"), host, token, USER_AGENT) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[req.as_bytes()]) {
        Ok((status, body)) => match answer(c, host, status, &body, out, err) {
            0 => terminal_exit(&body).unwrap_or(0),
            refused => refused,
        },
        // a read: nothing changed whether or not it arrived
        Err(f) => failed(host, &f, false, err),
    }
}

/// Polls `op` every second until it is terminal or `timeout` has passed since `started`.
#[allow(clippy::too_many_arguments)] // the console call's context plus the bound
pub(super) fn poll(
    c: &ConsoleRemote,
    op: &str,
    host: &str,
    token: Option<&str>,
    started: Instant,
    timeout: Duration,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Ok(req) = get_request(&format!("{OPERATIONS_PATH}/{op}"), host, token, USER_AGENT) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let mut last = "pending".to_owned();
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            let _ = writeln!(
                err,
                "nv-stxctl: operation {op} is still {last} after {} s; poll it with `nv-stxctl console operations \
                 show {op}`",
                timeout.as_secs()
            );
            // SEAM-20 INV-ERR-14: an import still running is neither success nor "nothing done"
            return outcome_unknown();
        }
        std::thread::sleep(POLL_EVERY.min(timeout.saturating_sub(elapsed)));
        match send(c, &[req.as_bytes()]) {
            Ok((status, body)) if (200..300).contains(&status) => {
                if let Some(code) = terminal_exit(&body) {
                    let _ = answer(c, host, status, &body, out, err);
                    return code;
                }
                last = view(&body)
                    .and_then(|v| v.get("state")?.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "running".to_owned());
            }
            Ok((status, body)) => {
                let _ = writeln!(err, "nv-stxctl: operation {op}");
                return answer(c, host, status, &body, out, err);
            }
            Err(f) => {
                let _ = failed(host, &f, true, err);
                let _ = writeln!(
                    err,
                    "nv-stxctl: lost the poll of operation {op}; poll it with `nv-stxctl console operations show {op}`"
                );
                return outcome_unknown();
            }
        }
    }
}
