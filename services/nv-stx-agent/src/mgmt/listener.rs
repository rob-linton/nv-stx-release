//! The `agent.mgmt` listener (WP-D0-05 PR-1; SEAM-12 0x0001 7443, policy `tls.mgmt`; SEAM-17 §3.1, §3.8).
//!
//! - **Bind.** Each configured `[management] bind` address exactly (never a wildcard, port 0 or another address: the
//!   bootstrap parser refuses them); `SO_REUSEADDR` only.
//! - **TLS.** `nv-stx-net`'s `server_config(tls.mgmt, Node)`: TLS 1.3, aws-lc-rs groups, no 0-RTT, no resumption, the
//!   node's `[MTK leaf, MK certificate]` with or without SNI. ALPN is narrowed to `http/1.1` until an h2 server exists:
//!   a client offering only `h2` fails the handshake instead of being answered in the wrong protocol.
//! - **Requests** go to the node realm's session routes ([`super::session`], S1.5 PR-3). The only request served
//!   without a session is the §3.10.1 login (OD-MGT-27 (b)). Every other request without a valid bearer token gets the
//!   §3.8 `authentication_required` problem: 401, kind `unauthenticated`, `AUZ_TOKEN_INVALID`, with no pass/fail body
//!   (CT-MGT-70). The connection closes after one request.
//! - **`agent.mgmt.cluster`** (SEAM-12 0x0007, 7445; S1.17): the same server on each `[management] cluster_bind`
//!   address, off when the key is absent. The listener fixes [`session::Authority::Cluster`] (SEAM-17 §3.1 rule 1,
//!   OD-MGT-01 (a)). This host has no product realm or cluster session issuer, so a cluster login and every cluster
//!   bearer fail closed with `AUZ_DEPENDENCY_UNAVAILABLE` (SEAM-14 INV-AUZ-04; the CP-023 product realm is
//!   OD-MGT-19's, M1). Its server certificate is the node's own chain until SEAM-13 OD-ID-23's cluster leaf exists.
//! - **Pre-authentication bound** (interim, agent-local): at most [`MAX_CONNECTIONS`] connections in a handshake or
//!   request at once; over it a connection is reset with nothing rendered. Each handshake and each request head has
//!   its own deadline and the head its byte cap. SEAM-21's per-source budgets and `ADM_PREAUTH_BUDGET` are owed.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::{ErrorCode, net};
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, TlsConfigError, TlsPolicyId, server_config};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, RequestKind};
use rustls::ServerConfig;
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use super::local::ClaimHost;
use super::session;

/// Connections in a handshake or request at once (interim pre-authentication bound).
pub(crate) const MAX_CONNECTIONS: usize = 32;
/// The TLS handshake deadline.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The request deadline, after the handshake: the whole request and its answer; also the bound on each write of an
/// event stream (`GET /v1/events`).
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

/// [`tls_config`] with the SEAM-13 §3.13.1 service-client sub-profile: an optional client certificate judged by
/// `clients` (on a KMS card, CP-023's `svc` leaf for the relay route, SEAM-17 §3.21.3).
///
/// # Errors
/// `nv-stx-net`'s [`TlsConfigError`].
pub(crate) fn tls_config_with_clients(
    certified: Arc<CertifiedKey>,
    clients: Arc<dyn rustls::server::danger::ClientCertVerifier>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let mut cfg = nv_stx_net::tls::mgmt_server_config(
        ServerIdentity::Node(Arc::new(Fixed(certified))),
        clients,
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

/// The SEAM-12 listener name of `authority`'s listener.
fn listener_name(authority: session::Authority) -> &'static str {
    match authority {
        session::Authority::Node => "agent.mgmt",
        session::Authority::Cluster => "agent.mgmt.cluster",
    }
}

/// Serves every listener until the task is dropped; requests go to `authority`'s session routes on `host`. The
/// authority is the listener's, never the request's (SEAM-17 §3.1 rule 1).
pub(crate) async fn serve(
    listeners: Vec<TcpListener>,
    tls: Arc<ServerConfig>,
    host: Arc<ClaimHost>,
    authority: session::Authority,
) {
    let acceptor = TlsAcceptor::from(tls);
    let gate = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut loops = tokio::task::JoinSet::new();
    for l in listeners {
        loops.spawn(accept_loop(
            l,
            acceptor.clone(),
            Arc::clone(&gate),
            Arc::clone(&host),
            authority,
        ));
    }
    while loops.join_next().await.is_some() {}
}

async fn accept_loop(
    l: TcpListener,
    acceptor: TlsAcceptor,
    gate: Arc<Semaphore>,
    host: Arc<ClaimHost>,
    authority: session::Authority,
) {
    loop {
        let (tcp, peer) = match l.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::warn!(listener = listener_name(authority), error = %e, "accept failed");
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
        let host = Arc::clone(&host);
        tokio::spawn(async move {
            let _permit = permit;
            handle(tcp, peer, acceptor, host, authority).await;
        });
    }
}

async fn handle(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    host: Arc<ClaimHost>,
    authority: session::Authority,
) {
    let Ok(Ok(mut tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
    else {
        return;
    };
    // a service caller's chain, verified at the handshake (SEAM-13 §3.13.1; only a KMS card's agent.mgmt asks for one)
    let chain = tls
        .get_ref()
        .1
        .peer_certificates()
        .map(|c| c.iter().map(|d| d.clone().into_owned()).collect());
    // the request deadline (HEAD_TIMEOUT) covers the whole request and the handler inside `respond`, as it did here
    // before; an accepted event stream then runs to its own bounds (SEAM-17 owner ruling G1-R9)
    session::respond_peer(&mut tls, session::source_key(peer), &host, authority, chain).await;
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
    mint_request_id().map(|id| id.to_text())
}

/// [`request_id`] as the typed ID, for a route that also writes it into its batch's audit record (field 12), so the
/// answer and the record carry the same 16 bytes.
pub(crate) fn mint_request_id() -> Option<nv_stx_types::id::RequestId> {
    ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new())).ok()
}

#[cfg(test)]
mod tests;
