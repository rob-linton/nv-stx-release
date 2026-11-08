//! `agent.admin.local` (SEAM-12 0x0006; SEAM-17 §3.18.2; SEAM-19 §3.21, OD-DEP-13): the root-only Unix socket and
//! its development routes, `POST /local/v1/development/enable`, `POST /local/v1/development/disable` and `POST
//! /local/v1/development/grants`, plus the trust reprovision route below. Nothing else is served here, and none of
//! them exists on `agent.mgmt`, `agent.mgmt.local`, the console channel, `/dev/v1` or MCP.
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
//! - **Grants** (WP-D1-05 task 5, XO ruling (A); nv-stx-59's amendment): `POST /local/v1/development/grants` issues one
//!   `0x0051 DevelopmentGrant` ([`DevMode::create_grant`]). It stays out of the route registry, as the other
//!   development routes do, and the enable path never writes a grant. Order as enable's: the head refusals; then, when
//!   the agent is not in the initial pid namespace, 403 `MGT_LOCAL_ONLY_OPERATION` for every peer (neither the uid
//!   nor the body's pid would name this host's process); then a non-root peer's 403 before its body; both audited
//!   `dev.mode.refused` audit_code 1 `unrouted` (the route has no SEAM-17 audit_code yet); for uid 0 the framing, the
//!   `Idempotency-Key` and the body, one object with no unknown member: `{"target_build": "sha256:<64 hex>", "pid":
//!   <u32 ≥ 1>, "capabilities": ["attach", …], "ttl_s": <1..=3600>, "target_kind": "provider"|"plugin"}`, each member
//!   refused 422 `MGT_FIELD_INVALID` naming it. The answer is 201 with the [`crate::devmode::GrantView`]; a node not
//!   in development is 409 `MGT_DEV_MODE_REQUIRED`; a pid whose start time cannot be read is 422
//!   `MGT_FIELD_INVALID` `pid` with `params.reason`; a persistence failure is its code, as for enable.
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
//! Residuals (in the PR body): the 202 carries no `0x0040` operation and the `Idempotency-Key` is required but not
//! replayed (no `0x0042` record yet, as on the claim route), on the reprovision route too; non-root refusals are not
//! folded per uid (the 0600 mode bounds who can reach the socket).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_config::dev_grant_record::{DebugCapability, TTL_MAX_MS, TTL_MIN_MS, TargetKind};
use nv_stx_errors::map::problem::ParamValue;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::artifact::ArtifactDigest;
use serde::Deserialize;

use super::listener::{request_id, request_line};
use super::local::{
    Headers, MAX_HEAD_BYTES, parse_headers, problem_body_with, reason, response, response_with,
    valid_idempotency_key,
};
use super::package::{PackageHost, Reprovision};
use crate::devmode::audit::{ACTION_DISABLE, ACTION_ENABLE, ACTION_GRANT, ACTION_UNROUTED};
use crate::devmode::{DevMode, EnableRequest, GrantRequest, Peer, Refused, printable};

/// The socket file under the runtime directory (SEAM-12 0x0006, SEAM-19 §3.9).
pub(crate) const SOCKET: &str = "agent/admin.sock";
/// `development enable`.
pub(crate) const ENABLE_PATH: &str = "/local/v1/development/enable";
/// `development disable`.
pub(crate) const DISABLE_PATH: &str = "/local/v1/development/disable";
/// `development grant create` (WP-D1-05 task 5, XO ruling (A)).
pub(crate) const GRANTS_PATH: &str = "/local/v1/development/grants";
/// `trust reprovision` (S1.6 S6-R27).
pub(crate) const REPROVISION_PATH: &str = "/local/v1/trust/reprovision";
/// The request-body cap (a few short members: the development and grant bodies).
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

/// The development routes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DevRoute {
    Enable,
    Disable,
    Grant,
}

/// An answered request.
enum Reply {
    /// A transition: 202 with the mode view.
    Accepted(Vec<u8>),
    /// A grant: 201 with the grant view.
    Created(Vec<u8>),
    /// A reprovision: 200 with the `TrustView` and its ETag.
    Tagged(Vec<u8>, String),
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
    let route = match target {
        ENABLE_PATH => Some(DevRoute::Enable),
        DISABLE_PATH => Some(DevRoute::Disable),
        GRANTS_PATH => Some(DevRoute::Grant),
        _ => None,
    };
    let action = match route {
        Some(DevRoute::Enable) => ACTION_ENABLE,
        Some(DevRoute::Disable) => ACTION_DISABLE,
        Some(DevRoute::Grant) => ACTION_GRANT,
        None => ACTION_UNROUTED,
    };
    // 2a. the grant route, outside the initial pid namespace: neither the SO_PEERCRED uid nor the body's pid names this
    // host's process, so refused for every peer before the body, audited (nv-stx-59's condition 3; R27-e's rule)
    if route == Some(DevRoute::Grant) && !trust.initial_pid_ns {
        dev.refuse_peer(peer, action);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // 2. a non-root peer, before its body is read: refused and audited (SEAM-19 INV-DEP-15, SEAM-17 OD-MGT-13)
    if peer.uid != 0 {
        dev.refuse_peer(peer, action);
        return Err(Answer::Problem(mgt::MGT_LOCAL_ONLY_OPERATION, None));
    }
    // 3. uid 0 only from here
    let Some(route) = route.filter(|_| method == "POST") else {
        return Err(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
    };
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
    if route == DevRoute::Grant {
        let req = grant_request(value)?;
        return match dev.create_grant(peer, &req) {
            Ok(view) => serde_json::to_vec(&view)
                .map(Reply::Created)
                .map_err(|_| Answer::Problem(err::ERR_INTERNAL, None)),
            Err(r) => Err(refused(r)),
        };
    }
    let outcome = if route == DevRoute::Enable {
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
            serde_json::to_vec(&view)
                .map(Reply::Accepted)
                .map_err(|_| Answer::Problem(err::ERR_INTERNAL, None))
        }
        Err(r) => Err(refused(r)),
    }
}

/// The answer of a refused transition or grant.
fn refused(r: Refused) -> Answer {
    match r {
        Refused::Entry { reasons, mode } => Answer::Entry(reasons, mode.as_str()),
        Refused::NotInDevelopment => Answer::Problem(mgt::MGT_DEV_MODE_REQUIRED, None),
        Refused::Code(c) => Answer::Problem(c, None),
        Refused::Field {
            code,
            field,
            reason,
        } => {
            let mut p = BTreeMap::new();
            p.insert("reason".to_owned(), ParamValue::Text(reason.to_owned()));
            Answer::Params(code, Some(field), Some(p))
        }
    }
}

/// The grant body (WP-D1-05 task 5): one object, every member required, no other member.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    target_build: String,
    pid: u32,
    capabilities: Vec<String>,
    ttl_s: u32,
    target_kind: String,
}

/// The checked grant request of a body: each member's own rule, refused 422 `MGT_FIELD_INVALID` naming it. The
/// capabilities are taken in any order and stored in code order; a repeated or unknown one is refused.
fn grant_request(value: serde_json::Value) -> Result<GrantRequest, Answer> {
    let b: GrantBody = serde_json::from_value(value)
        .map_err(|_| Answer::Problem(err::ERR_MALFORMED_MESSAGE, None))?;
    let field = |f: &'static str| Answer::Problem(mgt::MGT_FIELD_INVALID, Some(f));
    let target_build: ArtifactDigest = b.target_build.parse().map_err(|_| field("target_build"))?;
    if b.pid == 0 {
        return Err(field("pid"));
    }
    let mut capabilities = b
        .capabilities
        .iter()
        .map(|c| DebugCapability::from_name(c).ok_or_else(|| field("capabilities")))
        .collect::<Result<Vec<_>, _>>()?;
    capabilities.sort_unstable();
    if capabilities.is_empty()
        || capabilities
            .windows(2)
            .any(|w| matches!(w, [a, b] if a == b))
    {
        return Err(field("capabilities"));
    }
    let ttl_ms = u64::from(b.ttl_s).saturating_mul(1000);
    if !(TTL_MIN_MS..=TTL_MAX_MS).contains(&ttl_ms) {
        return Err(field("ttl_s"));
    }
    let target_kind = TargetKind::from_name(&b.target_kind).ok_or_else(|| field("target_kind"))?;
    Ok(GrantRequest {
        target_build,
        pid: b.pid,
        capabilities,
        ttl_ms,
        target_kind,
    })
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
