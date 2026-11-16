//! `agent.admin.local` (SEAM-12 0x0006; SEAM-17 §3.18.2; SEAM-19 §3.21, OD-DEP-13): the root-only Unix socket and
//! its two routes, `POST /local/v1/development/enable` and `POST /local/v1/development/disable`. Nothing else is
//! served here, and neither route exists on `agent.mgmt`, `agent.mgmt.local`, the console channel, `/dev/v1` or MCP.
//! An attempt on either path elsewhere, by any method, is refused as an unknown route there and audited
//! `dev.mode.refused` (action 5 or 6): on `agent.mgmt` for a verified session ([`super::session`]), on
//! `agent.mgmt.local` for every peer ([`super::local`]) (WP-D1-04 task 6).
//!
//! - **Socket.** `<runtime_dir>/agent/admin.sock`, mode 0600, the agent's own group, bound through
//!   `nv_stx_net::bind::bind_unix` (SEAM-12 §3.4 order; a live socket is never stolen). The spec is the registry row
//!   0x0006 of nv-stx-net's generated `LISTENERS` table.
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
//! - **Trust reprovision** (S1.6 S6-R27, conditions C1-C6; owner rulings R27-a..e): `POST
//!   /local/v1/trust/reprovision` replaces the node's package-trust policy whatever the latest `0x8011` record says.
//!   It is served here only (never on `agent.mgmt`, `agent.mgmt.local` or the console channel) and stays out of the
//!   route registry, as the development routes do. Order: the head refusals; then, when the agent is not in the
//!   initial pid namespace (or its `/proc/self/ns/pid` inode cannot be read, so the `SO_PEERCRED` uid cannot be
//!   trusted), 403 `MGT_LOCAL_ONLY_OPERATION` for every peer; then a non-root peer gets the same 403 before its body
//!   is read; both refusals are audited `dev.mode.refused` audit_code 1 `unrouted` (the route has no SEAM-17
//!   audit_code yet). For uid 0: a method other than POST is the concealed 404; the framing (at most
//!   [`REPROVISION_MAX_BODY_BYTES`], the `0x8011` record's 61,440-byte key 1 bound); the `Idempotency-Key`; the body, the policy file's exact bytes; the query (only
//!   `over_unreadable=<decimal u64>`); then [`PackageHost::reprovision_trust`], whose answer is 200 with the
//!   `TrustView` and `ETag: "<generation>"`, or its refusal as problem+json with its field and params.
//!
//! - **External evidence** (S2.12, WP-D1-12 task 5): `POST /local/v1/audit/external-evidence` imports SSH/OS evidence
//!   after a core outage, one `0x0043` record and one `dev.os_action.reconciled` event per item ([`evidence`]). Same
//!   order as the reprovision route: the head refusals; outside the initial pid namespace, and for a non-root peer,
//!   403 `MGT_LOCAL_ONLY_OPERATION` before the body is read, audited `dev.mode.refused` with audit_code 110; then for
//!   uid 0: POST only, the framing (at most [`evidence::MAX_REQUEST_BYTES`]), the `Idempotency-Key`, the body; 201.
//!
//! Residuals (in the PR body): the 202 carries no `0x0040` operation and the `Idempotency-Key` is required but not
//! replayed (no `0x0042` record yet, as on the claim route), on the reprovision route too; non-root refusals are not
//! folded per uid (the 0600 mode bounds who can reach the socket).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::map::problem::ParamValue;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix};
use nv_stx_net::error::NetError;
use nv_stx_net::registry::{ListenerId, ListenerSpec, ListenerTransport};
use nv_stx_types::ArtifactDigest;
use serde::{Deserialize, Serialize};

use super::listener::{request_id, request_line};
use super::local::{
    Headers, MAX_HEAD_BYTES, parse_headers, problem_body_with, reason, response, response_with,
    valid_idempotency_key,
};
use super::package::{CoreUpdateRefusal, PackageHost, Reprovision};
use crate::devmode::audit::{
    ACTION_DISABLE, ACTION_ENABLE, ACTION_REQUALIFY, ACTION_ROTATE_MK, ACTION_UNROUTED,
};
use crate::devmode::{DevMode, EnableRequest, Peer, Refused, printable};

pub(crate) mod evidence;

/// SEAM-12 listener 0x0006 `agent.admin.local`; its socket path and mode are the generated registry row's.
pub(crate) const ADMIN_LOCAL: ListenerId = ListenerId(0x0006);
/// `development enable`.
pub(crate) const ENABLE_PATH: &str = "/local/v1/development/enable";
/// `development disable`.
pub(crate) const DISABLE_PATH: &str = "/local/v1/development/disable";
/// `development requalify` (S5.5, WP-D4-05): `ProductionIneligible → Production` once every requirement is met.
pub(crate) const REQUALIFY_PATH: &str = "/local/v1/development/requalify";
/// `identity rotate-mk` (S5.5 slice 2): the SEAM-13 §3.5 `MK` recovery rotation of a `ProductionIneligible` node.
pub(crate) const ROTATE_MK_PATH: &str = "/local/v1/identity/rotate-mk";
/// The SEAM-17 audit_code of `path` when it names a development route of this socket (5 enable, 6 disable, 105
/// requalify, 103 rotate-mk), whatever the method: the one match `agent.mgmt` and `agent.mgmt.local` use to refuse and audit an
/// attempt (WP-D1-04 task 6).
pub(crate) fn development_action(path: &str) -> Option<u32> {
    match path {
        ENABLE_PATH => Some(ACTION_ENABLE),
        DISABLE_PATH => Some(ACTION_DISABLE),
        REQUALIFY_PATH => Some(ACTION_REQUALIFY),
        ROTATE_MK_PATH => Some(ACTION_ROTATE_MK),
        _ => None,
    }
}

/// `core update` (WP-D1-03): plan, journal and queue a core upgrade to a staged core.
pub(crate) const CORE_UPDATE_PATH: &str = "/local/v1/core/update";
/// `trust reprovision` (S1.6 S6-R27).
pub(crate) const REPROVISION_PATH: &str = "/local/v1/trust/reprovision";
/// The request-body cap (two short text members).
pub(crate) const MAX_BODY_BYTES: usize = 4 * 1024;
/// The reprovision body cap (the XO's ruling replacing R27-b): the `0x8011` record's own key 1 bound, so every policy
/// a record can hold can be reprovisioned; the one constant, never a second spelling.
pub(crate) const REPROVISION_MAX_BODY_BYTES: usize = nv_stx_config::trust_record::MAX_POLICY_JSON;
/// The whole request must arrive within this time of accept.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// The nsfs inode of the initial pid namespace, the kernel's `PROC_PID_INIT_INO` (`0xEFFFFFFC`); the rule is
/// `pid_ns_is_initial` in nv-stx-provider-sdk's `nvpv.rs` (SEAM-16 INV-EXT-85), copied: no dependency edge.
const PID_NS_INIT_INO: u64 = 0xEFFF_FFFC;

/// Whether this process is in the initial pid namespace, read once from `/proc/self/ns/pid`'s inode (R27-e). An
/// inode that cannot be read is `false`: the kernel's `SO_PEERCRED` uid is then not trusted.
pub(crate) fn initial_pid_ns() -> bool {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata("/proc/self/ns/pid") {
        Ok(m) => m.ino() == PID_NS_INIT_INO,
        Err(e) => {
            tracing::warn!(error = %e, "agent.admin.local: /proc/self/ns/pid is unreadable");
            false
        }
    }
}

/// What the reprovision route needs besides the development mode: the packages store and whether the peer's uid
/// can be trusted (the agent is in the initial pid namespace, computed once at [`serve`]).
pub(crate) struct TrustRoute<'a> {
    pub(crate) packages: Option<&'a PackageHost>,
    pub(crate) initial_pid_ns: bool,
}

/// SEAM-12 row 0x0006 `agent.admin.local` (`agent/admin.sock`, mode 0600, the binder's own group), read from
/// nv-stx-net's generated `LISTENERS` table (WP-D0-16 P4a-2); `None` only if the registry lost the row.
pub(crate) fn spec() -> Option<&'static ListenerSpec> {
    nv_stx_net::registry::listener(ADMIN_LOCAL)
}

/// Binds `<runtime_dir>/agent/admin.sock` (the `agent/` directory must exist, be this process's and be closed to
/// group and other writes; `agent.mgmt.local`'s bind creates it first).
///
/// # Errors
/// `bind_unix`'s refusal. A registry without the row, or a row that is no Unix stream socket with a path, is
/// `SocketModeInvalid`: §3.3.1 is the one source of the mode, and a socket the registry does not state is never bound.
pub(crate) fn bind(runtime_dir: &Path) -> Result<UnixListenerHandle, NetError> {
    // SEAM-12 INV-NET-05: the registry row's path and mode, through the binder
    let Some((spec, path)) = spec()
        .filter(|s| s.transport == ListenerTransport::UnixStream)
        .and_then(|s| Some((s, s.default_socket?)))
    else {
        tracing::error!(
            listener = "agent.admin.local",
            "the SEAM-12 listener registry has no Unix stream row 0x0006 with a socket path; not bound"
        );
        return Err(NetError::SocketModeInvalid);
    };
    bind_unix(spec, &BindPlan::Unix { path }, runtime_dir, None)
}

/// Serves the socket on the calling thread until the process ends.
pub(crate) fn serve(
    l: &UnixListenerHandle,
    dev: &Arc<DevMode>,
    packages: Option<&Arc<PackageHost>>,
) {
    let initial = initial_pid_ns();
    if !initial {
        tracing::warn!(
            "agent.admin.local: not in the initial pid namespace; every trust reprovision is refused"
        );
    }
    let trust = TrustRoute {
        packages: packages.map(|p| &**p),
        initial_pid_ns: initial,
    };
    loop {
        match l.accept() {
            Ok((stream, cred)) => {
                // SEAM-12 INV-NET-39: the peer is the kernel's SO_PEERCRED of this connection, sealed at accept
                let peer = Peer {
                    uid: cred.uid(),
                    gid: cred.gid(),
                    pid: u32::try_from(cred.pid()).unwrap_or(0),
                };
                connection(stream, peer, dev, &trust);
            }
            Err(e) => {
                tracing::warn!(listener = "agent.admin.local", error = ?e, "accept failed");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Answers one connection from `peer`, then closes it.
pub(crate) fn connection(mut s: UnixStream, peer: Peer, dev: &DevMode, trust: &TrustRoute<'_>) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let _ = s.set_write_timeout(Some(REQUEST_DEADLINE));
    let bytes = respond(&mut DeadlineReader { s: &s, deadline }, peer, dev, trust);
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
    /// A refusal with its field and params (the reprovision route's).
    Params(
        ErrorCode,
        Option<&'static str>,
        Option<BTreeMap<String, ParamValue>>,
    ),
    Close,
}

/// An answered request.
enum Reply {
    /// A transition: 202 with the mode view.
    Accepted(Vec<u8>),
    /// A reprovision: 200 with the `TrustView` and its ETag.
    Tagged(Vec<u8>, String),
    /// An evidence import: 201 with each item's seqs and digest.
    Created(Vec<u8>),
}

/// The enable body (SEAM-17 §3.18.2).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableBody {
    #[serde(default)]
    disposable_data_area: Option<String>,
    reason: String,
}

/// The `core update` body: the staged core's artifact digest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreUpdateBody {
    artifact: String,
}

/// The disable body; the requalify body is the same (a reason only: every requirement is read live, never sent).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableBody {
    reason: String,
}

/// The `identity rotate-mk` answer: the new key epoch and the new `MK`'s `nvfp1:` fingerprint, for the out-of-band
/// approval at the verifier (SEAM-13 §3.5), and that the agent must restart to present the new key.
#[derive(Serialize)]
struct RotatedMk {
    key_epoch: u64,
    mk_fingerprint: String,
    restart_required: bool,
}

/// The response bytes for one request from `peer` read from `input` (`None`: close, render nothing).
pub(crate) fn respond(
    input: &mut impl Read,
    peer: Peer,
    dev: &DevMode,
    trust: &TrustRoute<'_>,
) -> Option<Vec<u8>> {
    let answer = match handle(input, peer, dev, trust) {
        Ok(Reply::Accepted(body)) => {
            return Some(response(202, reason(202), "application/json", &body));
        }
        Ok(Reply::Created(body)) => {
            return Some(response(201, reason(201), "application/json", &body));
        }
        Ok(Reply::Tagged(body, tag)) => {
            return Some(response_with(
                200,
                reason(200),
                "application/json",
                &format!("etag: {tag}\r\n"),
                &body,
            ));
        }
        Err(a) => a,
    };
    let rq = request_id()?;
    let (code, status, field, params) = match answer {
        Answer::Close => return None,
        Answer::Problem(c, field) => (c, None, field, None),
        Answer::Params(c, field, params) => (c, None, field, params),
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

fn handle(
    input: &mut impl Read,
    peer: Peer,
    dev: &DevMode,
    trust: &TrustRoute<'_>,
) -> Result<Reply, Answer> {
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
    // S1.6 S6-R27: the reprovision route, its query apart (R27-a)
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    if path == REPROVISION_PATH {
        let rest = buf.get(head_end.saturating_add(4)..).unwrap_or_default();
        return reprovision(input, rest, method, query, &headers, peer, dev, trust);
    }
    if target == CORE_UPDATE_PATH {
        let rest = buf.get(head_end.saturating_add(4)..).unwrap_or_default();
        return core_update(input, rest, method, &headers, peer, dev, trust);
    }
    if target == evidence::EVIDENCE_PATH {
        let rest = buf.get(head_end.saturating_add(4)..).unwrap_or_default();
        return external_evidence(input, rest, method, &headers, peer, dev, trust);
    }
    let action = development_action(target).unwrap_or(ACTION_UNROUTED);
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
    } else if action == ACTION_DISABLE {
        let b: DisableBody = serde_json::from_value(value).map_err(|_| malformed())?;
        if !printable(&b.reason) {
            return Err(Answer::Problem(mgt::MGT_FIELD_INVALID, Some("reason")));
        }
        dev.disable(peer, &b.reason)
    } else if action == ACTION_REQUALIFY {
        let b: DisableBody = serde_json::from_value(value).map_err(|_| malformed())?;
        if !printable(&b.reason) {
            return Err(Answer::Problem(mgt::MGT_FIELD_INVALID, Some("reason")));
        }
        dev.requalify(peer, &b.reason)
    } else if action == ACTION_ROTATE_MK {
        let b: DisableBody = serde_json::from_value(value).map_err(|_| malformed())?;
        if !printable(&b.reason) {
            return Err(Answer::Problem(mgt::MGT_FIELD_INVALID, Some("reason")));
        }
        return match dev.rotate_mk(peer, &b.reason) {
            Ok(f) => serde_json::to_vec(&RotatedMk {
                key_epoch: f.key_epoch.get(),
                mk_fingerprint: f.mk_fingerprint.display(),
                restart_required: true,
            })
            .map(Reply::Accepted)
            .map_err(|_| Answer::Problem(err::ERR_INTERNAL, None)),
            Err(Refused::Entry { reasons, mode }) => Err(Answer::Entry(reasons, mode.as_str())),
            Err(Refused::NotInDevelopment) => {
                Err(Answer::Problem(mgt::MGT_DEV_MODE_REQUIRED, None))
            }
            Err(Refused::Code(c)) => Err(Answer::Problem(c, None)),
        };
    } else {
        return Err(Answer::Problem(err::ERR_INTERNAL, None));
    };
    match outcome {
        Ok(_) => {
            let view = dev.view().map_err(|c| Answer::Problem(c, None))?;
            serde_json::to_vec(&view)
                .map(Reply::Accepted)
                .map_err(|_| Answer::Problem(err::ERR_INTERNAL, None))
        }
        Err(Refused::Entry { reasons, mode }) => Err(Answer::Entry(reasons, mode.as_str())),
        Err(Refused::NotInDevelopment) => Err(Answer::Problem(mgt::MGT_DEV_MODE_REQUIRED, None)),
        Err(Refused::Code(c)) => Err(Answer::Problem(c, None)),
    }
}

/// `POST /local/v1/trust/reprovision` after the head (S1.6 S6-R27, R27-a..e); `rest` is what arrived after the head.
#[allow(
    clippy::too_many_arguments,
    reason = "the head's parts, the peer and the two hosts"
)]
fn reprovision(
    input: &mut impl Read,
    rest: &[u8],
    method: &str,
    query: Option<&str>,
    headers: &Headers,
    peer: Peer,
    dev: &DevMode,
    trust: &TrustRoute<'_>,
) -> Result<Reply, Answer> {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    // R27-e: outside the initial pid namespace SO_PEERCRED's uid is not this host's; refused for every peer, audited
    if !trust.initial_pid_ns {
        dev.refuse_peer(peer, ACTION_UNROUTED);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // a non-root peer, before its body is read: refused and audited as a development request is (SEAM-17 OD-MGT-13)
    if peer.uid != 0 {
        dev.refuse_peer(peer, ACTION_UNROUTED);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // uid 0 only from here
    if method != "POST" {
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
    // R27-b
    if declared > REPROVISION_MAX_BODY_BYTES {
        return Err(Answer::Status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    match headers.all("idempotency-key").as_slice() {
        [] => return Err(Answer::Problem(err::ERR_IDEMPOTENCY_KEY_REQUIRED, None)),
        [k] if valid_idempotency_key(k) => {}
        _ => return Err(Answer::Problem(err::ERR_IDEMPOTENCY_KEY_INVALID, None)),
    }
    let mut body = rest.to_vec();
    let mut chunk = [0u8; 4096];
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
    // R27-a: the body is the policy file's exact bytes; the count of skipped unreadable records is the only query key
    let over_unreadable = match query {
        None => None,
        Some(q) => Some(over_unreadable(q).ok_or(Answer::Problem(
            mgt::MGT_FIELD_INVALID,
            Some("over_unreadable"),
        ))?),
    };
    let Some(packages) = trust.packages else {
        return Err(Answer::Problem(err::ERR_DEPENDENCY_UNAVAILABLE, None));
    };
    // `reprovision_trust` takes node-root's (gid, pid) for the audit actor; the uid is 0 by the check above (#1249
    // review MED-1: this passed (uid, gid), so the record lost the calling pid)
    match packages.reprovision_trust((peer.gid, peer.pid), &body, over_unreadable) {
        Reprovision::Done { body, tag } => Ok(Reply::Tagged(body, tag)),
        Reprovision::Refused {
            code,
            field,
            params,
        } => Err(Answer::Params(code, field, params)),
    }
}

/// `POST /local/v1/core/update` after the head (WP-D1-03): root only, as the development routes, then the staged
/// core's plan (`PackageHost::start_core_update`). 202 with the upgrade's ID and record seq when the request is queued,
/// after the `started` record and its `dep.upgrade.started` audit record (actor node-root, action 79
/// `local.core.update`, origin `local_socket`) are durable in one batch; a refusal writes no audit record.
fn core_update(
    input: &mut impl Read,
    rest: &[u8],
    method: &str,
    headers: &Headers,
    peer: Peer,
    dev: &DevMode,
    trust: &TrustRoute<'_>,
) -> Result<Reply, Answer> {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    // as R27-e: outside the initial pid namespace SO_PEERCRED's uid is not this host's
    // TODO(SEAM-17): the route's own audit_code; refused peers are audited as `unrouted` (1) until it is registered
    if !trust.initial_pid_ns || peer.uid != 0 {
        dev.refuse_peer(peer, ACTION_UNROUTED);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // uid 0 only from here
    if method != "POST" {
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
    let mut body = rest.to_vec();
    let mut chunk = [0u8; 4096];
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
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| malformed())?;
    if !value.is_object() {
        return Err(malformed());
    }
    let b: CoreUpdateBody = serde_json::from_value(value).map_err(|_| malformed())?;
    let digest = ArtifactDigest::from_str(&b.artifact)
        .map_err(|_| Answer::Problem(mgt::MGT_FIELD_INVALID, Some("artifact")))?;
    let Some(packages) = trust.packages else {
        return Err(Answer::Problem(err::ERR_DEPENDENCY_UNAVAILABLE, None));
    };
    let queue = Path::new(nv_stx_config::core_update::UPDATER_QUEUE_DIR);
    // node-root's (gid, pid) is the audit actor of the started record's batch (`dep.upgrade.started`, action 79
    // `local.core.update`); the uid is 0 by the check above, as `reprovision_trust`'s
    match packages.start_core_update(
        &digest,
        queue,
        (peer.gid, peer.pid),
        packages.upgrade_sources(),
    ) {
        Ok(s) => serde_json::to_vec(&serde_json::json!({
            "upgrade_id": s.upgrade_id.to_text(),
            "journal_seq": s.journal_seq,
            "state": "started",
            "request": s.request.as_deref().and_then(Path::file_name).and_then(|n| n.to_str()),
        }))
        .map(Reply::Accepted)
        .map_err(|_| Answer::Problem(err::ERR_INTERNAL, None)),
        Err(CoreUpdateRefusal::Code(c) | CoreUpdateRefusal::Plan { code: c, .. }) => {
            Err(Answer::Problem(c, None))
        }
    }
}

/// `POST /local/v1/audit/external-evidence` after the head (S2.12; module doc, "External evidence"; per SEAM-17
/// §3.18.7, local-only and `node-root`): the reprovision route's order, then [`evidence::check`] over every item before
/// [`evidence::import`] writes any.
fn external_evidence(
    input: &mut impl Read,
    rest: &[u8],
    method: &str,
    headers: &Headers,
    peer: Peer,
    dev: &DevMode,
    trust: &TrustRoute<'_>,
) -> Result<Reply, Answer> {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    // as R27-e: outside the initial pid namespace SO_PEERCRED's uid is not this host's; then a non-root peer, before
    // its body is read (SEAM-17 OD-MGT-13: uid 0 is node-root); both audited with the route's audit_code
    if !trust.initial_pid_ns || peer.uid != 0 {
        dev.refuse_peer(peer, evidence::ACTION_EXTERNAL_EVIDENCE);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // uid 0 only from here
    if method != "POST" {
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
    if declared > evidence::MAX_REQUEST_BYTES {
        return Err(Answer::Status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    match headers.all("idempotency-key").as_slice() {
        [] => return Err(Answer::Problem(err::ERR_IDEMPOTENCY_KEY_REQUIRED, None)),
        [k] if valid_idempotency_key(k) => {}
        _ => return Err(Answer::Problem(err::ERR_IDEMPOTENCY_KEY_INVALID, None)),
    }
    let mut body = rest.to_vec();
    let mut chunk = [0u8; 4096];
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
    let b: evidence::RequestBody = serde_json::from_value(value).map_err(|_| malformed())?;
    let items = evidence::check(b, dev.node(), dev.now_ms())
        .map_err(|(c, field, params)| Answer::Params(c, field, params))?;
    let done = evidence::import(dev, peer, &items)
        .map_err(|(c, field, params)| Answer::Params(c, field, params))?;
    serde_json::to_vec(&evidence::answer(&done))
        .map(Reply::Created)
        .map_err(|_| Answer::Problem(err::ERR_INTERNAL, None))
}

/// The query `over_unreadable=<decimal u64>` and nothing else (R27-a).
fn over_unreadable(query: &str) -> Option<u64> {
    let n = query.strip_prefix("over_unreadable=")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

#[cfg(test)]
mod tests;
