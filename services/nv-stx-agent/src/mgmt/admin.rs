//! `agent.admin.local` (SEAM-12 0x0006; SEAM-17 §3.18.2; SEAM-19 §3.21, OD-DEP-13): the root-only Unix socket and
//! its two routes, `POST /local/v1/development/enable` and `POST /local/v1/development/disable`. Nothing else is
//! served here, and neither route exists on `agent.mgmt`, `agent.mgmt.local`, the console channel, `/dev/v1` or MCP.
//!
//! - **Socket.** `<runtime_dir>/agent/admin.sock`, mode 0600, the agent's own group, bound through
//!   `nv_stx_net::bind::bind_unix` (SEAM-12 §3.4 order; a live socket is never stolen). The spec is the registry row
//!   0x0006 built by hand (no generated `LISTENERS` table exists yet).
//! - **Peer.** The uid is the sealed `PeerCred` `bind_unix`'s accept returns (SEAM-12 INV-NET-39), never a header or a
//!   body field: only uid 0 reaches a transition (SEAM-19 INV-DEP-15).
//! - **Order** (as CT-MGT-77 on `agent.mgmt.local`): head refusals for every peer (400); then a non-root peer gets 403
//!   `MGT_LOCAL_ONLY_OPERATION` before its body is read, audited `dev.mode.refused` with the route's audit_code (5
//!   enable, 6 disable, 1 `unrouted`); then, for uid 0 only, an unknown route or method is the concealed 404, then the
//!   framing (`Content-Length` only, at most [`MAX_BODY_BYTES`]), the `Idempotency-Key`, and the body (one JSON object,
//!   no unknown member).
//! - **Answers.** A transition answers 202 with the [`crate::devmode::DevelopmentModeView`] after its batch is
//!   durable. A refused entry is 409 `state_conflict` `MGT_MODE_ENTRY_REJECTED` with `params.reasons[]` (SEAM-17
//!   §3.18.2's check names) and `params.mode`; a disable outside development is 409 `MGT_DEV_MODE_REQUIRED`; a
//!   persistence failure is its code (`MGT_LOCAL_PERSIST_FAILED`, `TEL_AUDIT_RESERVE_FULL`, `ERR_OUTCOME_UNKNOWN`).
//! - **Connections.** One at a time on the accepting thread, each bounded by [`REQUEST_DEADLINE`]: the socket is 0600,
//!   so only uid 0 and the agent's own uid can connect at all.
//!
//! Residuals (in the PR body): the 202 carries no `0x0040` operation and the `Idempotency-Key` is required but not
//! replayed (no `0x0042` record yet, as on the claim route); non-root refusals are not folded per uid (the 0600 mode
//! bounds who can reach the socket).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::map::problem::ParamValue;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use serde::Deserialize;

use super::listener::{request_id, request_line};
use super::local::{
    MAX_HEAD_BYTES, parse_headers, problem_body_with, reason, response, valid_idempotency_key,
};
use crate::devmode::audit::{ACTION_DISABLE, ACTION_ENABLE, ACTION_UNROUTED};
use crate::devmode::{DevMode, EnableRequest, Peer, Refused, printable};

/// The socket file under the runtime directory (SEAM-12 0x0006, SEAM-19 §3.9).
pub(crate) const SOCKET: &str = "agent/admin.sock";
/// `development enable`.
pub(crate) const ENABLE_PATH: &str = "/local/v1/development/enable";
/// `development disable`.
pub(crate) const DISABLE_PATH: &str = "/local/v1/development/disable";
/// The request-body cap (two short text members).
pub(crate) const MAX_BODY_BYTES: usize = 4 * 1024;
/// The whole request must arrive within this time of accept.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// SEAM-12 row 0x0006 `agent.admin.local`: `agent/admin.sock`, mode 0600, the binder's own group.
pub(crate) fn spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0006),
        name: "agent.admin.local",
        service: ServiceKind::Agent,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some(SOCKET),
        socket_mode: Some(0o600),
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::HostEnabled,
    }
}

/// Binds `<runtime_dir>/agent/admin.sock` (the `agent/` directory must exist, be this process's and be closed to
/// group and other writes; `agent.mgmt.local`'s bind creates it first).
///
/// # Errors
/// `bind_unix`'s refusal.
pub(crate) fn bind(runtime_dir: &Path) -> Result<UnixListenerHandle, NetError> {
    // SEAM-12 INV-NET-05: the registry row's path and mode, through the binder
    bind_unix(&spec(), &BindPlan::Unix { path: SOCKET }, runtime_dir, None)
}

/// Serves the socket on the calling thread until the process ends.
pub(crate) fn serve(l: &UnixListenerHandle, dev: &Arc<DevMode>) {
    loop {
        match l.accept() {
            Ok((stream, cred)) => {
                // SEAM-12 INV-NET-39: the peer is the kernel's SO_PEERCRED of this connection, sealed at accept
                let peer = Peer {
                    uid: cred.uid(),
                    gid: cred.gid(),
                    pid: u32::try_from(cred.pid()).unwrap_or(0),
                };
                connection(stream, peer, dev);
            }
            Err(e) => {
                tracing::warn!(listener = "agent.admin.local", error = ?e, "accept failed");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Answers one connection from `peer`, then closes it.
pub(crate) fn connection(mut s: UnixStream, peer: Peer, dev: &DevMode) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let _ = s.set_write_timeout(Some(REQUEST_DEADLINE));
    let bytes = respond(&mut DeadlineReader { s: &s, deadline }, peer, dev);
    if let Some(b) = bytes {
        let _ = s.write_all(&b);
    }
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// A reader whose every read is bounded by what is left of the request deadline.
struct DeadlineReader<'a> {
    s: &'a UnixStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request deadline"));
        }
        self.s.set_read_timeout(Some(left))?;
        let mut s = self.s;
        s.read(buf)
    }
}

/// A refusal of this socket.
enum Answer {
    Problem(ErrorCode, Option<&'static str>),
    Status(ErrorCode, u16),
    Entry(Vec<&'static str>, &'static str),
    Close,
}

/// The enable body (SEAM-17 §3.18.2).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableBody {
    #[serde(default)]
    disposable_data_area: Option<String>,
    reason: String,
}

/// The disable body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableBody {
    reason: String,
}

/// The response bytes for one request from `peer` read from `input` (`None`: close, render nothing).
pub(crate) fn respond(input: &mut impl Read, peer: Peer, dev: &DevMode) -> Option<Vec<u8>> {
    let answer = match handle(input, peer, dev) {
        Ok(body) => {
            return Some(response(202, reason(202), "application/json", &body));
        }
        Err(a) => a,
    };
    let rq = request_id()?;
    let (code, status, field, params) = match answer {
        Answer::Close => return None,
        Answer::Problem(c, field) => (c, None, field, None),
        Answer::Status(c, s) => (c, Some(s), None, None),
        Answer::Entry(reasons, mode) => {
            let mut p = BTreeMap::new();
            p.insert(
                "reasons".to_owned(),
                ParamValue::List(
                    reasons
                        .into_iter()
                        .map(|r| ParamValue::Text(r.to_owned()))
                        .collect(),
                ),
            );
            p.insert("mode".to_owned(), ParamValue::Text(mode.to_owned()));
            (mgt::MGT_MODE_ENTRY_REJECTED, None, None, Some(p))
        }
    };
    let (status, body) = problem_body_with(code, status, field, &rq, None, params)?;
    Some(response(
        status,
        reason(status),
        "application/problem+json",
        &body,
    ))
}

fn handle(input: &mut impl Read, peer: Peer, dev: &DevMode) -> Result<Vec<u8>, Answer> {
    // 1. the head, for every peer
    // SEAM-17 INV-MGT-57: bounded HTTP/1.1 only, one request, Content-Length framing, no Transfer-Encoding or Expect
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(Answer::Status(err::ERR_LIMIT_EXCEEDED, 400));
        }
        let n = input.read(&mut chunk).map_err(|_| Answer::Close)?;
        if n == 0 {
            return Err(Answer::Close);
        }
        buf.extend_from_slice(chunk.get(..n).ok_or(Answer::Close)?);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(Answer::Status(err::ERR_LIMIT_EXCEEDED, 400));
    }
    let head = buf.get(..head_end).ok_or(Answer::Close)?;
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let (method, target) = request_line(head).ok_or_else(malformed)?;
    let headers = parse_headers(head).ok_or_else(malformed)?;
    let action = match target {
        ENABLE_PATH => ACTION_ENABLE,
        DISABLE_PATH => ACTION_DISABLE,
        _ => ACTION_UNROUTED,
    };
    // 2. a non-root peer, before its body is read: refused and audited (SEAM-19 INV-DEP-15, SEAM-17 OD-MGT-13)
    if peer.uid != 0 {
        dev.refuse_peer(peer, action);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // 3. uid 0 only from here
    if action == ACTION_UNROUTED || method != "POST" {
        return Err(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
    }
    if headers.has("transfer-encoding") || headers.has("expect") {
        return Err(malformed());
    }
    let declared = match headers.all("content-length").as_slice() {
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse::<usize>()
            .map_err(|_| Answer::Status(err::ERR_LIMIT_EXCEEDED, 413))?,
        _ => return Err(malformed()),
    };
    if declared > MAX_BODY_BYTES {
        return Err(Answer::Status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    match headers.all("idempotency-key").as_slice() {
        [] => return Err(Answer::Problem(err::ERR_IDEMPOTENCY_KEY_REQUIRED, None)),
        [k] if valid_idempotency_key(k) => {}
        _ => return Err(Answer::Problem(err::ERR_IDEMPOTENCY_KEY_INVALID, None)),
    }
    let mut body: Vec<u8> = buf
        .get(head_end.saturating_add(4)..)
        .unwrap_or_default()
        .to_vec();
    while body.len() < declared {
        let n = input.read(&mut chunk).map_err(|_| Answer::Close)?;
        if n == 0 {
            return Err(Answer::Close);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(Answer::Close)?);
    }
    if body.len() != declared {
        return Err(malformed());
    }
    // one JSON object (serde would also take the array form of a struct)
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| malformed())?;
    if !value.is_object() {
        return Err(malformed());
    }
    let outcome = if action == ACTION_ENABLE {
        let b: EnableBody = serde_json::from_value(value).map_err(|_| malformed())?;
        if !printable(&b.reason) {
            return Err(Answer::Problem(mgt::MGT_FIELD_INVALID, Some("reason")));
        }
        // the data area's own rule is a precondition (no_attached_customer_data), evaluated with the other seven
        dev.enable(
            peer,
            &EnableRequest {
                disposable_data_area: b.disposable_data_area,
                reason: b.reason,
            },
        )
    } else {
        let b: DisableBody = serde_json::from_value(value).map_err(|_| malformed())?;
        if !printable(&b.reason) {
            return Err(Answer::Problem(mgt::MGT_FIELD_INVALID, Some("reason")));
        }
        dev.disable(peer, &b.reason)
    };
    match outcome {
        Ok(_) => {
            let view = dev.view().map_err(|c| Answer::Problem(c, None))?;
            serde_json::to_vec(&view).map_err(|_| Answer::Problem(err::ERR_INTERNAL, None))
        }
        Err(Refused::Entry { reasons, mode }) => Err(Answer::Entry(reasons, mode.as_str())),
        Err(Refused::NotInDevelopment) => Err(Answer::Problem(mgt::MGT_DEV_MODE_REQUIRED, None)),
        Err(Refused::Code(c)) => Err(Answer::Problem(c, None)),
    }
}

#[cfg(test)]
mod tests;
