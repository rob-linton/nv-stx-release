//! The `agent.mgmt` listener (WP-D0-05 PR-1; SEAM-12 0x0001 7443, policy `tls.mgmt`; SEAM-17 §3.1, §3.8).
//!
//! - **Bind.** Each configured `[management] bind` address exactly (never a wildcard, port 0 or another address: the
//!   bootstrap parser refuses them); `SO_REUSEADDR` only.
//! - **TLS.** `nv-stx-net`'s `server_config(tls.mgmt, Node)`: TLS 1.3, aws-lc-rs groups, no 0-RTT, no resumption, the
//!   node's `[MTK leaf, MK certificate]` with or without SNI. ALPN is narrowed to `http/1.1` until an h2 server exists:
//!   a client offering only `h2` fails the handshake instead of being answered in the wrong protocol.
//! - **Requests.** No route accepts a request without a session yet, and the only requests SEAM-17 admits without one
//!   are the §3.10.1 authentication entry points (OD-MGT-27 (b)), which arrive with local accounts. So every request
//!   gets the §3.8 `authentication_required` problem: 401, kind `unauthenticated`, `AUZ_TOKEN_INVALID`, with no
//!   pass/fail body (CT-MGT-70), then the connection closes.
//! - **Pre-authentication bound** (interim, agent-local): at most [`MAX_CONNECTIONS`] connections in a handshake or
//!   request at once; over it a connection is reset with nothing rendered. Each handshake and each request head has
//!   its own deadline and the head its byte cap. SEAM-21's per-source budgets and `ADM_PREAUTH_BUDGET` are owed.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::map::problem::{Problem, ProblemRetry, http_status_for};
use nv_stx_errors::{ErrorCode, auz, net, registry};
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, TlsConfigError, TlsPolicyId, server_config};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, RequestKind};
use rustls::ServerConfig;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

/// Connections in a handshake or request at once (interim pre-authentication bound).
pub(crate) const MAX_CONNECTIONS: usize = 32;
/// The TLS handshake deadline.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The request-head deadline, after the handshake.
pub(crate) const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// The request-head byte cap.
pub(crate) const MAX_HEAD_BYTES: usize = 16 * 1024;
/// The listen backlog.
const ACCEPT_BACKLOG: u32 = 64;
/// The one ALPN protocol served.
const HTTP_1_1: &[u8] = b"http/1.1";

/// The node's one certificate, fixed for this process (renewal is later).
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl NodeCertSource for Fixed {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The `tls.mgmt` server configuration for the node's chain.
///
/// # Errors
/// `nv-stx-net`'s [`TlsConfigError`].
pub(crate) fn tls_config(
    certified: Arc<CertifiedKey>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let mut cfg = server_config(
        TlsPolicyId::Mgmt,
        ServerIdentity::Node(Arc::new(Fixed(certified))),
    )?;
    cfg.alpn_protocols = vec![HTTP_1_1.to_vec()];
    Ok(Arc::new(cfg))
}

/// The registered code of a bind failure (SEAM-12 §6), where one applies.
pub(crate) fn bind_code(e: &io::Error) -> Option<ErrorCode> {
    match e.kind() {
        io::ErrorKind::AddrInUse => Some(net::NET_BIND_PORT_IN_USE),
        io::ErrorKind::AddrNotAvailable => Some(net::NET_BIND_ADDRESS_ABSENT),
        _ => None,
    }
}

/// Binds `addr` and listens.
///
/// # Errors
/// The socket call's error.
pub(crate) fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    // SEAM-12 INV-NET-05: interim, as nv-stx-lb's lb.s3: the address is node.toml's explicit bind (never a wildcard or
    // port 0, refused by the bootstrap parser); the P4b Binder adds §3.4 step 5 and the inventory
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    // §3.4 step 7: SO_REUSEADDR for TCP only; no SO_REUSEPORT, no IP_FREEBIND
    sock.set_reuseaddr(true)?;
    sock.bind(addr)?;
    sock.listen(ACCEPT_BACKLOG)
}

/// Serves every listener until the task is dropped.
pub(crate) async fn serve(listeners: Vec<TcpListener>, tls: Arc<ServerConfig>) {
    let acceptor = TlsAcceptor::from(tls);
    let gate = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut loops = tokio::task::JoinSet::new();
    for l in listeners {
        loops.spawn(accept_loop(l, acceptor.clone(), Arc::clone(&gate)));
    }
    while loops.join_next().await.is_some() {}
}

async fn accept_loop(l: TcpListener, acceptor: TlsAcceptor, gate: Arc<Semaphore>) {
    loop {
        let tcp = match l.accept().await {
            Ok((tcp, _)) => tcp,
            Err(e) => {
                tracing::warn!(listener = "agent.mgmt", error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // SEAM-12 INV-NET-18: interim agent-local pre-authentication bound; over it the connection is reset and nothing
        // is rendered (SEAM-21's per-source budgets and ADM_PREAUTH_BUDGET are owed)
        let Ok(permit) = Arc::clone(&gate).try_acquire_owned() else {
            let _ = tcp.set_zero_linger();
            drop(tcp);
            continue;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle(tcp, acceptor).await;
        });
    }
}

async fn handle(tcp: TcpStream, acceptor: TlsAcceptor) {
    let Ok(Ok(mut tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
    else {
        return;
    };
    let Ok(Some(head)) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut tls)).await else {
        return;
    };
    if request_line(&head).is_none() {
        return;
    }
    let reply = match request_id() {
        Some(rq) => unauthenticated(&rq),
        None => return,
    };
    let _ = tls.write_all(&reply).await;
    let _ = tls.shutdown().await;
}

/// The request head up to (not including) the blank line; `None` at EOF, an I/O error or over [`MAX_HEAD_BYTES`].
pub(crate) async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(end);
            return Some(buf);
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return None;
        }
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    }
}

/// The method and target of an HTTP/1.x request line; `None` for anything else.
pub(crate) fn request_line(head: &[u8]) -> Option<(&str, &str)> {
    let line = head.split(|&b| b == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = std::str::from_utf8(line).ok()?;
    let mut parts = text.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let ok = parts.next().is_none()
        && (version == "HTTP/1.1" || version == "HTTP/1.0")
        && !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && target.starts_with('/');
    ok.then_some((method, target))
}

/// The OS CSPRNG as an ID source.
pub(crate) struct OsEntropy(pub(crate) SystemRandom);

impl IdEntropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        // SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID, never zeros
        self.0.fill(out).map_err(|_| DomainError::InvalidId)
    }
}

/// A fresh `rq_` request ID (SEAM-02 0x0016, the kind `[mint.kernel-kinds]` grants the agent), or `None` if the
/// CSPRNG fails, in which case nothing is rendered.
pub(crate) fn request_id() -> Option<String> {
    ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new()))
        .ok()
        .map(|id| id.to_text())
}

/// The complete 401 response: SEAM-17 §3.8 `authentication_required` (SEAM-20 §3.21 document).
pub(crate) fn unauthenticated(request_id: &str) -> Vec<u8> {
    let body = registry::lookup(auz::AUZ_TOKEN_INVALID)
        .and_then(|entry| {
            let kind = entry.kind().public_code();
            let p = Problem {
                type_uri: format!("urn:nv-stx:problem:{kind}"),
                title: entry.kind().title().to_owned(),
                status: http_status_for(entry),
                code: kind.to_owned(),
                detail_code: Some(entry.name().to_owned()),
                detail: entry.message().to_owned(),
                request_id: request_id.to_owned(),
                retry: ProblemRetry {
                    class: entry.retry(),
                    after_ms: None,
                },
                effect: entry.effect(),
                reconcile: None,
                operation_id: None,
                field_errors: Vec::new(),
                params: None,
                guard: None,
                origin: None,
                vendor: None,
            };
            serde_json::to_vec(&p).ok()
        })
        .unwrap_or_default();
    let mut out = format!(
        "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/problem+json\r\ncontent-length: {}\r\n\
         www-authenticate: Bearer\r\ncache-control: no-store\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests;
