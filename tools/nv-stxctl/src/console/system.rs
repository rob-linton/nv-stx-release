//! `nv-stxctl console audit lookup` and `console metrics` (S2.19 plan slice 14): the console's own `S/audit` lookup
//! and its sys-scope metrics, through the console client of [`super`].
//!
//! - `console audit lookup <request_id>`: `GET /v1/system/audit?request_id=<rq_…>` (SEAM-23 §11 `S/audit`, the console's
//!   `request_id` subset of its C1 audit stream; `console:audit.read`, a read row, so `console.admin` and
//!   `console.read-only` both hold it, and a `must_change` session does not). It answers 200 `{request_id, found,
//!   records: [{kind, time_ms, index}]}`: whether the console's audit holds a record of that request, the question a
//!   client holding a problem document's `reconcile: {kind: request, id}` asks after `outcome_unknown` (SEAM-20). Never
//!   a 404: an unknown request is `found: false`. The route has no other filter and no paging (one request's records
//!   only), and the answer is read under the client's 1 MiB response cap. The ID must be canonical `RequestId` text,
//!   checked before any connection (exit 2), so it can never reshape the query.
//! - `console metrics`: `GET /v1/system/metrics` (SEAM-18 §3.11, scope class sys; `console:administrators.admin`, so
//!   `console.admin` only: a read-only administrator's `AUZ_DENIED` exits 4). A 2xx body is the Prometheus text
//!   exposition, written to stdout exactly as received in either output mode with no newline added, as the node's
//!   `system metrics` does; a refusal prints its problem and exits by its kind.

use std::io::Write;

use nv_stx_types::id::RequestId;

use super::{ConsoleRemote, answer, failed, groups::head, pin_text, send};
use crate::remote::EXIT_USAGE;

/// `S/audit` (SEAM-23 §11).
pub(crate) const AUDIT_PATH: &str = "/v1/system/audit";
/// The console's sys-scope metrics.
pub(crate) const METRICS_PATH: &str = "/v1/system/metrics";

/// `console audit lookup` or `console metrics`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SystemCommand {
    /// `audit lookup <request_id>`, the canonical ID.
    AuditLookup(String),
    /// `metrics`.
    Metrics,
}

/// The two verbs' usage, held to the command table by `crate::commands`'s tests (the parser lives in [`super`]).
#[cfg(test)]
pub(super) const USAGE: &str = "console serves `audit lookup <request_id>` and `metrics`";

/// A request ID argument: canonical `RequestId` text only (`rq_` and 26 of `[0-9a-z]`).
///
/// # Errors
/// A usage message.
pub(crate) fn request_id(s: &str) -> Result<String, String> {
    RequestId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a request ID (rq_ and 26 of [0-9a-z])"))
}

/// The lookup's target for `rq` (already checked by [`request_id`]).
pub(crate) fn audit_target(rq: &str) -> String {
    format!("{AUDIT_PATH}?request_id={rq}")
}

/// Runs `s` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    s: &SystemCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let target = match s {
        SystemCommand::AuditLookup(rq) => audit_target(rq),
        SystemCommand::Metrics => METRICS_PATH.to_owned(),
    };
    let Some(h) = head("GET", &target, host, token, None, None) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let (status, body) = match send(c, &[h.as_bytes()]) {
        Ok(r) => r,
        // a read: nothing changed whether or not it arrived
        Err(f) => return failed(host, &f, false, err),
    };
    // the exposition is not JSON: its bytes go out exactly, in either mode, with no newline added
    if *s == SystemCommand::Metrics && (200..300).contains(&status) {
        let _ = writeln!(
            err,
            "console {host} (verified: console-tls-v1, anchor {})",
            pin_text(&c.anchor)
        );
        let _ = out.write_all(&body);
        return 0;
    }
    answer(c, host, status, &body, out, err)
}
