//! `agent.recovery.local` (SEAM-12 0x0003; SEAM-17 §3.19, §3.10.4; WP-D1-18 slice 1b, rulings D118b-R2, R3): the
//! recovery Unix socket `<runtime_dir>/agent/recovery.sock`, mode 0660, group `nvstx-recovery`, bound through
//! `nv_stx_net::bind::bind_unix`. If the group does not resolve or the bind is refused, no socket is bound and the node
//! keeps serving. Readiness lists the listener once bound.
//!
//! - **The peer's uid authorizes nothing** (§3.10.4): it sets the connection caps ([`crate::mgmt::local::Gate`]: 16, 4
//!   per uid, 15 non-root), keys the throttle and the refusal fold, and binds a challenge. Only a recovery session
//!   reaches a recovery operation; node-root alone gets 401.
//! - **Framing** as `agent.mgmt.local`: one request per connection within 10 s, head at most 64 KiB, a body only on the
//!   two login `POST`s, (slice 4) `POST /v1/recovery/providers`, (slice 5) `POST /v1/recovery/bundles` and (S2.18)
//!   `POST /v1/recovery/journal/rebuild`, by `Content-Length`, at most 16 KiB (each row's `max_bytes`).
//! - **Order** (R3): head refusals; the two pre-authentication `POST`s; the bearer (anything but a valid `nvx1v_` for
//!   `Recovery(this node)` is 401); `route::resolve` (no row: concealed 404; a row of another class: 421
//!   `MGT_AUTHORITY_MISMATCH`); a reserved Recovery row: 501 `ERR_FEATURE_PLANNED`; the handler (`GET /v1/recovery`,
//!   `GET /v1/recovery/evidence` since slice 2, the bodiless `POST /v1/recovery/resume` since slice 3, `POST
//!   /v1/recovery/providers` since slice 4, `POST /v1/recovery/bundles` since slice 5, or `POST
//!   /v1/recovery/journal/rebuild` since S2.18), which runs the policy standing
//!   check first. The providers create then runs on the runtime, outside the blocking task (it waits on the blocking
//!   pool itself).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_errors::map::problem::ProblemReconcile;
use nv_stx_errors::{ErrorCode, auz, err, mgt};
use nv_stx_mgmt_api::recovery::{
    RECOVERY_BUNDLES_PATH, RECOVERY_CHALLENGES_PATH, RECOVERY_EVIDENCE_PATH,
    RECOVERY_JOURNAL_REBUILD_PATH, RECOVERY_PATH, RECOVERY_PROVIDERS_PATH, RECOVERY_RESUME_PATH,
    RECOVERY_SESSIONS_PATH,
};
use nv_stx_mgmt_api::route::{self, BodyKind, RouteClass};
use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix, read_group_gid};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_types::id::RequestId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::login::{self, Reply};
use crate::mgmt::listener::{mint_request_id, request_line};
use crate::mgmt::local::{
    ClaimHost, Gate, Headers, MAX_BODY_BYTES, MAX_HEAD_BYTES, REQUEST_DEADLINE, Refusal,
    parse_headers, problem_body, problem_body_reconciled, reason, response, response_with,
};
use crate::mgmt::session_audit::LoginRefusal;

/// The socket file under the runtime directory (SEAM-19 §3.9; SEAM-12 §3.3.1).
pub(crate) const SOCKET: &str = "agent/recovery.sock";
/// The socket's group (SEAM-12 §3.3.1).
pub(crate) const GROUP: &str = "nvstx-recovery";

/// SEAM-12 row 0x0003 `agent.recovery.local`: `agent/recovery.sock`, mode 0660 for the `nvstx-recovery` group.
pub(crate) fn spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0003),
        name: "agent.recovery.local",
        service: ServiceKind::Agent,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some(SOCKET),
        socket_mode: Some(0o660),
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::HostEnabled,
    }
}

/// Binds `<runtime_dir>/agent/recovery.sock` for group `gid` (the `agent/` directory must exist and be this
/// process's; `agent.mgmt.local`'s bind creates it first).
///
/// # Errors
/// `bind_unix`'s refusal.
pub(crate) fn bind(runtime_dir: &Path, gid: u32) -> Result<UnixListenerHandle, NetError> {
    // SEAM-12 INV-NET-05: the registry row's path and mode, through the binder
    bind_unix(
        &spec(),
        &BindPlan::Unix { path: SOCKET },
        runtime_dir,
        Some(gid),
    )
}

/// Binds the socket and serves it on its own thread, its connections on `rt`. Returns the socket's path, or `None`
/// (logged) when the group is missing or the bind or the thread is refused: the node serves on without it.
pub(crate) fn start(
    runtime_dir: &Path,
    host: Arc<ClaimHost>,
    rt: tokio::runtime::Handle,
) -> Option<PathBuf> {
    let gid = match read_group_gid(GROUP) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(error = ?e, "agent.recovery.local: group nvstx-recovery is missing; no recovery socket");
            return None;
        }
    };
    let l = match bind(runtime_dir, gid) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = ?e, "agent.recovery.local cannot bind; no recovery socket");
            return None;
        }
    };
    let path = l.path().to_path_buf();
    let h = Arc::clone(&host);
    match std::thread::Builder::new()
        .name("nvstx-recovery-local".to_owned())
        .spawn(move || serve(&l, &h, &rt))
    {
        Ok(_) => {
            host.recovery.login.set_bound();
            Some(path)
        }
        Err(e) => {
            tracing::warn!(error = %e, "agent.recovery.local: the serving thread did not start");
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

/// A connection's slot in the gate, returned when the connection ends.
struct Slot {
    gate: Arc<Mutex<Gate>>,
    uid: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut g) = self.gate.lock() {
            g.release(self.uid);
        }
    }
}

/// Accepts connections until the process ends; each one is answered on `rt`.
pub(crate) fn serve(l: &UnixListenerHandle, host: &Arc<ClaimHost>, rt: &tokio::runtime::Handle) {
    let gate = Arc::new(Mutex::new(Gate::default()));
    loop {
        match l.accept() {
            Ok((stream, cred)) => {
                // SEAM-12 INV-NET-39: the peer is the kernel's SO_PEERCRED of this connection, sealed at accept; it
                // only caps, throttles and binds, never authorizes (SEAM-17 §3.10.4)
                let uid = cred.uid();
                if !gate.lock().map(|mut g| g.admit(uid)).unwrap_or(false) {
                    // over the cap: closed at accept, nothing rendered
                    continue;
                }
                let slot = Slot {
                    gate: Arc::clone(&gate),
                    uid,
                };
                let host = Arc::clone(host);
                drop(rt.spawn(async move {
                    let _slot = slot;
                    if stream.set_nonblocking(true).is_err() {
                        return;
                    }
                    let Ok(mut s) = tokio::net::UnixStream::from_std(stream) else {
                        return;
                    };
                    respond(&mut s, uid, &host).await;
                }));
            }
            Err(e) => {
                tracing::warn!(listener = "agent.recovery.local", error = ?e, "accept failed");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// A request past its head refusals.
enum Input {
    Challenge(Vec<u8>),
    Session(Vec<u8>),
    /// Any other request: authenticated, then resolved; `body` is empty but for `POST /v1/recovery/providers`, `POST
    /// /v1/recovery/bundles` and `POST /v1/recovery/journal/rebuild`.
    Other {
        method: String,
        target: String,
        headers: Headers,
        body: Vec<u8>,
    },
}

/// The body bound of a session route that takes a JSON body: `POST /v1/recovery/providers`, `POST
/// /v1/recovery/bundles` and `POST /v1/recovery/journal/rebuild` only, its registry row's `max_bytes` (never above the socket's [`MAX_BODY_BYTES`]); `None` for
/// every other request.
fn session_body_bound(method: &str, target: &str) -> Option<usize> {
    if method != "POST"
        || ![
            RECOVERY_PROVIDERS_PATH,
            RECOVERY_BUNDLES_PATH,
            RECOVERY_JOURNAL_REBUILD_PATH,
        ]
        .contains(&target)
    {
        return None;
    }
    match route::resolve(method, target)?.0.body {
        BodyKind::Json { max_bytes } => usize::try_from(max_bytes)
            .ok()
            .map(|m| m.min(MAX_BODY_BYTES)),
        _ => None,
    }
}

/// Reads one request: the head, and the body of the two login `POST`s, `POST /v1/recovery/providers` and `POST
/// /v1/recovery/bundles` only.
async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Result<Input, Refusal> {
    // SEAM-17 INV-MGT-57: bounded HTTP/1.1 only, one request, Content-Length framing, no Transfer-Encoding or Expect
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 400));
        }
        let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        buf.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 400));
    }
    let head = buf.get(..head_end).ok_or(Refusal::Close)?;
    let malformed = || Refusal::problem(err::ERR_MALFORMED_MESSAGE);
    let (method, target) = request_line(head).ok_or_else(malformed)?;
    let (method, target) = (method.to_owned(), target.to_owned());
    let headers = parse_headers(head).ok_or_else(malformed)?;
    if headers.has("transfer-encoding") || headers.has("expect") {
        return Err(malformed());
    }
    let declared = match headers.all("content-length").as_slice() {
        [] => 0,
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse::<usize>()
            .map_err(|_| Refusal::status(err::ERR_LIMIT_EXCEEDED, 413))?,
        _ => return Err(malformed()),
    };
    let mut body: Vec<u8> = buf
        .get(head_end.saturating_add(4)..)
        .unwrap_or_default()
        .to_vec();
    let login = method == "POST"
        && (target == RECOVERY_CHALLENGES_PATH || target == RECOVERY_SESSIONS_PATH);
    let bound = if login {
        Some(MAX_BODY_BYTES)
    } else {
        session_body_bound(&method, &target)
    };
    let Some(bound) = bound else {
        // every other route takes no body
        return if declared == 0 && body.is_empty() {
            Ok(Input::Other {
                method,
                target,
                headers,
                body: Vec::new(),
            })
        } else {
            Err(malformed())
        };
    };
    if declared > bound {
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    while body.len() < declared {
        let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    }
    // a byte received after the declared body (a pipelined request)
    if body.len() != declared {
        return Err(malformed());
    }
    Ok(if login && target == RECOVERY_CHALLENGES_PATH {
        Input::Challenge(body)
    } else if login {
        Input::Session(body)
    } else {
        Input::Other {
            method,
            target,
            headers,
            body,
        }
    })
}

/// What the blocking part of a request decided: its answer, or a providers create the runtime runs next.
enum Routed {
    Done(Reply),
    Install(Box<super::providers::Prepared>),
}

impl From<Reply> for Routed {
    fn from(r: Reply) -> Self {
        Routed::Done(r)
    }
}

/// Steps 3-6 of the order for a request that is not a login `POST`; `rq` is the request's ID and `body` the one
/// `POST /v1/recovery/providers` or `POST /v1/recovery/bundles` carries.
fn authenticated(
    host: &ClaimHost,
    method: &str,
    target: &str,
    headers: &Headers,
    body: Vec<u8>,
    rq: &RequestId,
) -> Routed {
    // 3. SEAM-17 §3.19: node-root alone cannot call a recovery route; only this node's recovery session
    let session = match login::verify(host, headers) {
        Ok(v) => v,
        Err(code) if code == auz::AUZ_DEPENDENCY_UNAVAILABLE => {
            return Reply::Refused(Refusal::problem(code)).into();
        }
        Err(code) => return Reply::Unauthenticated(code).into(),
    };
    // 4. SEAM-17 INV-MGT-05: only a compiled row; a row of another class is another listener's (INV-MGT-03)
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    let Some((row, _)) = route::resolve(method, path) else {
        return Reply::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)).into();
    };
    match row.class {
        RouteClass::Recovery { stage: Some(_) } => {
            // 5. SEAM-17 INV-MGT-34: planned, never a silent no-op
            Reply::Refused(Refusal::problem(err::ERR_FEATURE_PLANNED)).into()
        }
        RouteClass::Recovery { stage: None } if path == RECOVERY_PATH => {
            login::status(host, &session).into()
        }
        RouteClass::Recovery { stage: None } if path == RECOVERY_EVIDENCE_PATH => {
            super::evidence::evidence(host, &session).into()
        }
        RouteClass::Recovery { stage: None } if path == RECOVERY_RESUME_PATH => {
            super::resume::resume(host, &session, rq).into()
        }
        RouteClass::Recovery { stage: None } if path == RECOVERY_PROVIDERS_PATH => {
            match super::providers::prepare(host, &session, headers, body) {
                Ok(a) => Routed::Install(Box::new(a)),
                Err(r) => r.into(),
            }
        }
        RouteClass::Recovery { stage: None } if path == RECOVERY_BUNDLES_PATH => {
            super::bundles::import(host, &session, &body, rq).into()
        }
        RouteClass::Recovery { stage: None } if path == RECOVERY_JOURNAL_REBUILD_PATH => {
            super::journal_rebuild::rebuild(host, &session, &body, rq).into()
        }
        RouteClass::Recovery { stage: None } => {
            Reply::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)).into()
        }
        _ => Reply::Refused(Refusal::problem(mgt::MGT_AUTHORITY_MISMATCH)).into(),
    }
}

fn problem_response(
    code: ErrorCode,
    status: Option<u16>,
    rq: &str,
    extra: &str,
) -> Option<Vec<u8>> {
    problem_body(code, status, None, rq, None)
        .map(|(st, b)| response_with(st, reason(st), "application/problem+json", extra, &b))
}

/// A refusal's problem, naming its `field` when it has one, with the `reconcile` reference its call site chose (SEAM-20
/// INV-ERR-13: an `ERR_OUTCOME_UNKNOWN` renders only with one).
fn refusal_response(
    code: ErrorCode,
    status: Option<u16>,
    field: Option<&str>,
    reconcile: Option<ProblemReconcile>,
    rq: &str,
) -> Option<Vec<u8>> {
    problem_body_reconciled(code, status, field, rq, None, None, reconcile)
        .map(|(st, b)| response_with(st, reason(st), "application/problem+json", "", &b))
}

/// Answers one request from a peer of `uid` on `s`, then closes it; a refused login is audited after the answer.
pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    uid: u32,
    host: &Arc<ClaimHost>,
) {
    let Some(rq) = mint_request_id() else {
        let _ = s.shutdown().await;
        return;
    };
    let reply = match tokio::time::timeout(REQUEST_DEADLINE, read_request(s)).await {
        Ok(Ok(input)) => {
            // the handlers read the journal, take locks and verify a signature: off the async workers
            let h = Arc::clone(host);
            let routed = tokio::task::spawn_blocking(move || match input {
                Input::Challenge(body) => login::challenge(&h, uid, &body).into(),
                Input::Session(body) => login::session(&h, uid, &body, &rq).into(),
                Input::Other {
                    method,
                    target,
                    headers,
                    body,
                } => authenticated(&h, &method, &target, &headers, body, &rq),
            })
            .await
            .unwrap_or(Routed::Done(Reply::Refused(Refusal::problem(
                auz::AUZ_DEPENDENCY_UNAVAILABLE,
            ))));
            match routed {
                Routed::Done(r) => r,
                // the create waits on the blocking pool itself, so it runs here, never inside a blocking task
                Routed::Install(a) => super::providers::install(*a).await,
            }
        }
        Ok(Err(r)) => Reply::Refused(r),
        Err(_) => Reply::Refused(Refusal::Close),
    };
    let text = rq.to_text();
    let mut audit = None;
    let bytes = match reply {
        Reply::Json(status, body) => {
            Some(response(status, reason(status), "application/json", &body))
        }
        Reply::Headed(status, body, extra) => Some(response_with(
            status,
            reason(status),
            "application/json",
            &extra,
            &body,
        )),
        Reply::Refused(Refusal::Close) => None,
        Reply::Refused(Refusal::Problem {
            code,
            status,
            field,
            reconcile,
        }) => refusal_response(code, status, field.as_deref(), reconcile, &text),
        Reply::Throttled { after_s, audited } => {
            if audited {
                audit = Some((LoginRefusal::Throttled, auz::AUZ_RATE_LIMITED));
            }
            problem_body(
                auz::AUZ_RATE_LIMITED,
                None,
                None,
                &text,
                Some(u64::from(after_s).saturating_mul(1000)),
            )
            .map(|(st, b)| {
                response_with(
                    st,
                    reason(st),
                    "application/problem+json",
                    &format!("retry-after: {after_s}\r\n"),
                    &b,
                )
            })
        }
        // a code whose registered kind is not `unauthenticated` (AUZ_PRINCIPAL_INACTIVE is `permission_denied`)
        // renders its own status, without the Bearer challenge, never an empty answer
        Reply::Unauthenticated(code) => {
            problem_response(code, Some(401), &text, "www-authenticate: Bearer\r\n")
                .or_else(|| problem_response(code, None, &text, ""))
        }
        // SEAM-14 INV-AUZ-41: one answer for every refused login, whatever failed
        Reply::LoginFailed { reason: why } => {
            audit = Some((LoginRefusal::Failed, why));
            problem_response(auz::AUZ_LOGIN_FAILED, None, &text, "")
        }
    };
    if let Some(b) = bytes {
        let _ = s.write_all(&b).await;
    }
    let _ = s.shutdown().await;
    // after the answer, so a refused login's answer and timing never wait on the journal (SEAM-18 §3.7)
    if let Some((r, why)) = audit {
        let h = Arc::clone(host);
        let _ = tokio::task::spawn_blocking(move || login::refused(&h, uid, r, why)).await;
    }
}
