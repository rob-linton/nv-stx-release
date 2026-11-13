//! Storage's end of its supervisor channel (SEAM-17 §3.21.1; SEAM-19 §3.7; SEAM-12 `svc.supervisor` 0x0005) for the
//! linked CP-019 metadata handler: `Hello` → `HelloAck` offering `mgmt-handler.v1:metadata`, then `ProductDispatch`
//! (role `metadata`) → `ProductDispatchResult` (§3.2.1; KMS slice 2e (ii-a1), nv-stx5's placement of 13 November 2026).
//! The other SCC messages (`Readiness`, `Drain`, ...) are not served here yet.
//!
//! - **Socket**: `/run/nv-stx/supervisor/storage/supervisor.sock`, `AF_UNIX` `SOCK_SEQPACKET`, bound through the SEAM-12
//!   `Binder` (registry row 0x0005, role `storage`) with group `nvstx-agent`; the release's `tmpfiles.d` creates
//!   `supervisor/storage/` (0750 `nvstx-storage:nvstx-agent`), and the `Binder` re-checks every directory from the
//!   runtime directory down (SEAM-12 INV-NET-05). Nothing here creates a directory.
//! - **Peer**: after `accept`, the `SO_PEERCRED` uid must be the `nvstx-agent` account's (`/etc/passwd`, read once at
//!   start), judged before any byte is read; a refused connection is closed unread. The origin a dispatch carries is
//!   trusted only because this peer is the agent.
//! - **Packets**: one `ScMessage` per packet, at most 64 KiB, refused before decoding when larger (the connection is
//!   closed). At most [`MAX_AGENT_CONNECTIONS`] connections are served at once.
//! - **Session**: it must open with `Hello` (protocol major 1); a second `Hello`, a dispatch before `Hello`, a message
//!   the role does not accept or an undecodable packet closes it unanswered. A dispatch is refused alone, answered with
//!   a SEAM-20 problem document, and the session continues (§3.2.1 rules 1-3): a missing, repeated or out-of-order part,
//!   a part of an unknown or closed request, a header (role, origin) that changes between parts, a total over 1 MiB +
//!   64 KiB, more than 32 open. A part whose own `request_id` is malformed cannot be answered and is dropped (logged).
//! - **Before any handler** (the SEAM-17 owners' ruling, 13 November 2026), in this order: the origin is present and well
//!   formed (`check_origin`); the role is `metadata` (`authorization` is unsupported until its handler exists, never a
//!   silent no-op; anything else a protocol violation); the request decodes and passes every field rule; its
//!   `request_id` is the SCC part's; and the [allowlist](allowed), keyed by origin and deny by default, names its
//!   operation. Each refusal is logged with the origin (code, provider, digest) and the operation, never the body.
//! - **HelloAck**: role `Storage`, this pid, the launch's `NVSTX_INSTANCE_TOKEN` (read once at start, never logged), the
//!   interim loaded-artifact digest (SHA-256 of this executable, as nv-stx-kms does until the SEAM-19 manifest digest
//!   reaches the process), this release's version and `mgmt-handler.v1:metadata`.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRefusal, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{
    self, ARTIFACT_DIGEST_LEN, Assembled, DispatchAssembler, HOST_METHOD_METADATA_DISPATCH,
    HandlerRole, HelloAck, MAX_PACKET_BYTES, Origin, PartRefusal, Refused, Role,
    SCC_PROTOCOL_MAJOR, SCC_PROTOCOL_MINOR, ScBody, split_dispatch_result,
};
use nv_stx_net::bind::{BindPlan, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket};
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_net::registry::{self, ListenerId};
use nv_stx_types::topology::ServiceRole;
use prost::Message as _;

/// The runtime directory the supervisor socket lives under (SEAM-19 §3.7).
pub(crate) const RUNTIME_DIR: &str = "/run/nv-stx";
/// The agent's account and the socket's group (SEAM-19 §3.7, §3.9).
pub(crate) const AGENT_ACCOUNT: &str = "nvstx-agent";
/// SEAM-12 `svc.supervisor`.
const SUPERVISOR_ROW: ListenerId = ListenerId(0x0005);
/// Agent connections served at once.
const MAX_AGENT_CONNECTIONS: usize = 2;
/// Largest executable read for the interim artifact digest.
const EXE_MAX: u64 = 1 << 30;

/// The one operation CP-023 may name through `metadata.dispatch` (KMS slice 2e).
pub(crate) const OP_PROFILE_UPDATE: &str = "metadata.namespace_security_profile.update";
/// The forwarding provider admitted to name it.
const CP_023: &str = "cp-023";

/// CP-019's dispatch allowlist (the SEAM-17 owners' ruling, 13 November 2026): deny by default, keyed by origin, a
/// provider by `(provider_code, provider)` and never by its release digest. Adding an entry is a row here in a reviewed
/// PR. No operation is served to the agent's own (host) dispatches over the SCC yet.
// The owners' ruling: an origin attests who caused the dispatch and grants nothing; this table decides
pub(crate) fn allowed(origin: &Origin, operation: &str) -> bool {
    const PROVIDER: &[(u32, &str, &str)] =
        &[(HOST_METHOD_METADATA_DISPATCH, CP_023, OP_PROFILE_UPDATE)];
    const HOST: &[&str] = &[];
    match origin {
        Origin::Host => HOST.contains(&operation),
        Origin::Provider { code, provider, .. } => PROVIDER
            .iter()
            .any(|(c, p, op)| c == code && p == provider && *op == operation),
    }
}

/// The handler behind the checks: CP-019's answer to one admitted request.
pub(crate) trait MetadataHandler: Send + Sync {
    /// Answers `request`, already checked and allowlisted for `origin`.
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse;
}

/// What this launch says in `HelloAck`.
pub(crate) struct SccLaunch {
    token: InstanceToken,
    digest: [u8; ARTIFACT_DIGEST_LEN],
}

impl std::fmt::Debug for SccLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-17 INV-MGT-13: (SEAM-19 §3.7) the instance token is never printed
        f.debug_struct("SccLaunch").finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the per-launch instance token
impl nv_stx_telemetry::scope::NeverEmit for SccLaunch {}

impl SccLaunch {
    /// The launch from its token and loaded-artifact digest.
    pub(crate) fn new(token: InstanceToken, digest: [u8; ARTIFACT_DIGEST_LEN]) -> Self {
        Self { token, digest }
    }

    /// This process's launch: the token from `NVSTX_INSTANCE_TOKEN` and the interim digest of this executable.
    ///
    /// # Errors
    /// The variable is absent or malformed, or the executable cannot be read.
    pub(crate) fn from_process() -> Result<Self, String> {
        let token = InstanceToken::from_env(std::env::var_os(INSTANCE_TOKEN_ENV).as_deref())
            .map_err(|e| format!("{INSTANCE_TOKEN_ENV}: {e}"))?;
        let exe = std::env::current_exe().map_err(|e| format!("this executable: {e}"))?;
        let mut f = File::open(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
        let mut ctx = Context::new(&SHA256);
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("{}: {e}", exe.display())),
            };
            total = total.saturating_add(n as u64);
            if total > EXE_MAX {
                return Err(format!("{}: larger than {EXE_MAX} bytes", exe.display()));
            }
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        let mut digest = [0u8; ARTIFACT_DIGEST_LEN];
        digest.copy_from_slice(ctx.finish().as_ref());
        Ok(Self { token, digest })
    }

    fn hello_ack(&self) -> HelloAck {
        HelloAck {
            protocol_major: SCC_PROTOCOL_MAJOR,
            protocol_minor: SCC_PROTOCOL_MINOR,
            role: Role::Storage as i32,
            pid: std::process::id(),
            instance_token: self.token.wire_bytes().to_vec(),
            loaded_artifact_digest: self.digest.to_vec(),
            release_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: vec![HandlerRole::Metadata.capability()],
        }
    }
}

/// What a session does after one packet.
#[derive(Debug, PartialEq)]
pub(crate) enum Next {
    /// Send these packets (possibly none) and read on.
    Answer(Vec<ScBody>),
    /// Close the connection unanswered.
    Close(&'static str),
}

/// One agent session's state (module docs "Session"): no I/O, so the tests drive it packet by packet.
pub(crate) struct Session<'a, H: MetadataHandler + ?Sized> {
    launch: &'a SccLaunch,
    handler: &'a H,
    opened: bool,
    parts: DispatchAssembler,
}

impl<'a, H: MetadataHandler + ?Sized> Session<'a, H> {
    pub(crate) fn new(launch: &'a SccLaunch, handler: &'a H) -> Self {
        Self {
            launch,
            handler,
            opened: false,
            parts: DispatchAssembler::new(dispatch::MAX_REQUEST_ENCODED_BYTES),
        }
    }

    /// Takes one received packet.
    pub(crate) fn on_packet(&mut self, packet: &[u8]) -> Next {
        let body = match scc::decode_packet(packet) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(refusal = %e, "SCC packet refused; supervisor connection closed");
                return Next::Close("undecodable packet");
            }
        };
        match (self.opened, body) {
            (false, ScBody::Hello(h)) => match scc::check_hello(&h) {
                Ok(()) => {
                    self.opened = true;
                    Next::Answer(vec![ScBody::HelloAck(self.launch.hello_ack())])
                }
                Err(e) => {
                    tracing::warn!(refusal = %e, "SCC Hello refused");
                    Next::Close("Hello refused")
                }
            },
            (false, _) => Next::Close("an SCC session must open with Hello"),
            (true, ScBody::Hello(_)) => Next::Close("a second Hello"),
            (true, ScBody::ProductDispatch(d)) => {
                // every part repeats part 0's role and origin (§3.2.1 rule 1; the owners' ruling)
                let mut header = d.role.clone().into_bytes();
                header.push(0);
                if let Some(o) = &d.origin {
                    header.extend(o.encode_to_vec());
                }
                match self
                    .parts
                    .push(&d.request_id, &header, d.part, d.last, &d.fragment)
                {
                    Ok(None) => Next::Answer(Vec::new()),
                    Ok(Some(a)) => self.dispatch(&d.role, d.origin.as_ref(), a),
                    Err(Refused {
                        request_id: None,
                        reason,
                    }) => {
                        tracing::warn!(refusal = %reason, "SCC dispatch part dropped: no request to answer");
                        Next::Answer(Vec::new())
                    }
                    Err(Refused {
                        request_id: Some(id),
                        reason,
                    }) => {
                        tracing::warn!(refusal = %reason, "SCC dispatch refused");
                        self.refuse(&id, part_code(reason))
                    }
                }
            }
            (true, _) => Next::Close("a message the role does not accept"),
        }
    }

    /// The checks before the handler (module docs "Before any handler"), then the handler.
    fn dispatch(&self, role: &str, origin: Option<&scc::DispatchOrigin>, a: Assembled) -> Next {
        let origin = match scc::check_origin(origin) {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(refusal = %e, "SCC dispatch refused before any handler");
                return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
            }
        };
        let (code, provider, digest) = shown(&origin);
        match HandlerRole::from_wire(role) {
            Some(HandlerRole::Metadata) => {}
            Some(HandlerRole::Authorization) => {
                tracing::warn!(
                    role,
                    origin_code = code,
                    provider,
                    "SCC dispatch refused: no authorization handler"
                );
                return self.refuse(&a.request_id, err::ERR_UNSUPPORTED);
            }
            _ => {
                tracing::warn!(
                    role,
                    origin_code = code,
                    provider,
                    "SCC dispatch refused: a role storage does not answer"
                );
                return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
            }
        }
        let request = match dispatch::decode_request(&a.encoded) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(refusal = %e, origin_code = code, provider, "SCC dispatch body refused");
                let c = match e {
                    DispatchRefusal::Oversize { .. } | DispatchRefusal::BodyTooLarge => {
                        err::ERR_LIMIT_EXCEEDED
                    }
                    _ => err::ERR_MALFORMED_MESSAGE,
                };
                return self.refuse(&a.request_id, c);
            }
        };
        // the forward keeps the caller's request_id (nv-stx3's condition, the owners' ruling); a mismatch is refused
        if request.request_id.as_slice() != a.request_id.as_slice() {
            tracing::warn!(
                origin_code = code,
                provider,
                "SCC dispatch refused: request_id differs from the part's"
            );
            return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
        }
        if !allowed(&origin, &request.operation) {
            tracing::warn!(
                operation = %request.operation,
                origin_code = code,
                provider,
                release_digest = %digest,
                "SCC dispatch refused: the origin's allowlist does not name the operation"
            );
            return self.refuse(&a.request_id, auz::AUZ_DENIED);
        }
        tracing::info!(
            operation = %request.operation,
            origin_code = code,
            provider,
            release_digest = %digest,
            "SCC dispatch admitted"
        );
        let answer = self.handler.handle(&origin, &request);
        Next::Answer(split_dispatch_result(
            &a.request_id,
            &answer.encode_to_vec(),
        ))
    }

    fn refuse(&self, id: &[u8; 16], code: ErrorCode) -> Next {
        match dispatch::problem_response(code, id) {
            Some(r) => Next::Answer(split_dispatch_result(id, &r.encode_to_vec())),
            None => Next::Close("a refusal that renders no problem document"),
        }
    }
}

/// The registered code answering a refused part (§3.2.1: limits are `limit_exceeded`, too many open
/// `provider_unavailable`, the rest protocol violations).
fn part_code(reason: PartRefusal) -> ErrorCode {
    match reason {
        PartRefusal::TooLarge { .. } => err::ERR_LIMIT_EXCEEDED,
        PartRefusal::TooManyOpen => err::ERR_PROVIDER_UNAVAILABLE,
        _ => err::ERR_MALFORMED_MESSAGE,
    }
}

/// An origin's log fields: code (0 for the host), provider (`host`) and digest (hex; empty for the host).
fn shown(origin: &Origin) -> (u32, &str, String) {
    match origin {
        Origin::Host => (0, "host", String::new()),
        Origin::Provider {
            code,
            provider,
            release_digest,
        } => (
            *code,
            provider.as_str(),
            release_digest.iter().map(|b| format!("{b:02x}")).collect(),
        ),
    }
}

/// The bound supervisor socket, the agent's uid and the connections being served.
pub(crate) struct Endpoint {
    listener: UnixSeqpacketListener,
    agent_uid: u32,
    ids: ProcessIds,
    launch: SccLaunch,
    serving: AtomicUsize,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("path", &self.listener.path())
            .field("agent_uid", &self.agent_uid)
            .finish_non_exhaustive()
    }
}

/// Binds the supervisor socket under `runtime` (module docs "Socket") for `launch`; `agent_uid` and `agent_gid` are
/// the agent account's.
///
/// # Errors
/// The registry row is missing, or the `Binder` refuses (a directory, mode, group or socket refusal: exit 78).
pub(crate) fn bind(
    runtime: &Path,
    agent_uid: u32,
    agent_gid: u32,
    launch: SccLaunch,
) -> Result<Endpoint, String> {
    let ids = proc_ids::current().map_err(|e| format!("uid view: {e:?}"))?;
    let spec = registry::listener(SUPERVISOR_ROW).ok_or("listener 0x0005 is not registered")?;
    let template = spec
        .default_socket
        .ok_or("listener 0x0005 has no socket path")?;
    let listener = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix { path: template },
        runtime,
        Some(agent_gid),
        ServiceRole::Storage,
    )
    .map_err(|e| format!("bind the storage supervisor socket: {e:?}"))?;
    tracing::info!(path = %listener.path().display(), agent_uid, "storage supervisor socket bound (SCC metadata dispatch)");
    Ok(Endpoint {
        listener,
        agent_uid,
        ids,
        launch,
        serving: AtomicUsize::new(0),
    })
}

/// Serves one accepted connection until it closes (module docs "Peer", "Packets").
fn serve_agent<H: MetadataHandler + ?Sized>(
    ep: &Endpoint,
    handler: &H,
    conn: &UnixSeqpacketConn,
    peer_uid: u32,
) -> Result<u32, String> {
    if let Err(why) = proc_ids::peer_uid_allowed(peer_uid, &[ep.agent_uid], ep.ids) {
        tracing::warn!(peer_uid, refusal = %why, "supervisor socket peer refused");
        return Err(format!("peer refused: {why}"));
    }
    let mut session = Session::new(&ep.launch, handler);
    let mut buf = vec![0u8; MAX_PACKET_BYTES];
    let mut packets = 0u32;
    loop {
        let n = match conn.recv(&mut buf) {
            Ok(0) => return Ok(packets),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("recv: {e}")),
        };
        packets = packets.saturating_add(1);
        match session.on_packet(buf.get(..n).unwrap_or_default()) {
            Next::Close(why) => return Err(why.to_owned()),
            Next::Answer(out) => {
                for body in out {
                    let bytes = scc::encode_packet(body).map_err(|e| format!("encode: {e}"))?;
                    conn.send(&bytes).map_err(|e| format!("send: {e}"))?;
                }
            }
        }
    }
}

/// Accepts agent connections for ever, one thread each, at most [`MAX_AGENT_CONNECTIONS`] at once.
pub(crate) fn accept_loop<H: MetadataHandler + 'static>(ep: &Arc<Endpoint>, handler: &Arc<H>) {
    loop {
        let (conn, cred) = match ep.listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, "supervisor accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let peer_uid = cred.uid();
        if ep.serving.fetch_add(1, Ordering::AcqRel) >= MAX_AGENT_CONNECTIONS {
            ep.serving.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!(peer_uid, "supervisor socket busy: connection closed unread");
            continue;
        }
        let (ep2, h) = (Arc::clone(ep), Arc::clone(handler));
        let spawned = std::thread::Builder::new()
            .name("storage-scc".to_owned())
            .spawn(move || {
                match serve_agent(&ep2, &*h, &conn, peer_uid) {
                    Ok(packets) => tracing::debug!(packets, "supervisor connection ended"),
                    Err(e) => tracing::warn!(error = %e, "supervisor connection closed"),
                }
                ep2.serving.fetch_sub(1, Ordering::AcqRel);
            });
        if let Err(e) = spawned {
            ep.serving.fetch_sub(1, Ordering::AcqRel);
            tracing::error!(error = %e, "supervisor connection thread could not start");
        }
    }
}

#[cfg(test)]
mod tests;
