//! S5.6-3a slice 1a: the TCP `storage.rpc` listener (SEAM-12 §3.3 row 0x0020, port 7450, Control plane) serving
//! SEAM-08 nvrpc/1 over SEAM-12 `tls.service` (`svc-mtls-v1`). The listener is bound to the planned Control-plane
//! address only (`plan_bind`, never a wildcard), and each connection is:
//!
//! 1. admitted by the `service-mtls` pre-auth row of SEAM-12 §3.7 as written (4,096 connections, 256 per source,
//!    128 handshakes in flight, 16 per source, 5 s to the first byte, 10 s to the end of the handshake; a source is
//!    an IPv4 address or an IPv6 /64), and by the accept-level session cap like `rpc.sock` (S5.6-3a-R1: the lb pool
//!    plus the C4 peer budget, [`super::session_budget`]; the per-source gate applies to both roles unchanged);
//! 2. a TLS 1.3 server handshake under nv-stx-identity's `service_peer_server_config`: the client's svc leaf chains to
//!    storage's service anchors with clientAuth, names storage's trust domain and cluster, carries one admission URI,
//!    and is role `lb` or `storage` (SEAM-12 §3.3 row 0x0020); no 0-RTT, no resumption. A refused peer is closed with
//!    no byte after the refusal (no alert is flushed);
//! 3. the same nvrpc/1 handshake and session as `rpc.sock` ([`super::serve_session`], generic over [`super::Wire`]),
//!    with the mTLS rules of SEAM-08 §3.6 and SEAM-13 §3.14: no chain or key share in the HELLOs, the transport
//!    binding the TLS exporter `EXPORTER-nv-stx-peer-binding-v1` (empty context), the capability key the exporter
//!    `EXPORTER-nv-stx-capability-v1` over both nonces, and never feature bit 19.
//!
//! Payload rides inline in nvrpc frames: the declared compat profile [`COMPAT_PROFILE`] (XO ruling Q1). It is
//! declared in the storage config (`transport.fallback_profile`, SEAM-08 §3.15) and logged at Ready; a storage that
//! has not declared it refuses the session ([`TlsWire::facts`]'s `profile_declared`), never a silent fallback.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_auth::capability::{TLS_EXPORTER_LABEL, tls_exporter_context};
use nv_stx_identity::cert::CertificateDer;
use nv_stx_identity::peer_binding;
use nv_stx_identity::service_peer::{
    DEFAULT_MAX_STALENESS_MS, NVRPC_ALPN, ServicePeerPolicy, ServicePeerVerifier,
    service_peer_server_config,
};
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_rpc::frame::{DecodeLimits, HARD_MAX_FRAME_BODY, HEADER_LEN, StreamDecoder};
use nv_stx_rpc::machine::Session;
use nv_stx_rpc::session::Side;
use nv_stx_transport::local_ipc::seqpacket::SeqpacketError;
use nv_stx_types::id::ClusterId;
use nv_stx_types::topology::ServiceRole;
use rustix::event::{PollFd, PollFlags, Timespec};
use rustls::ServerConnection;
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use super::{
    Channel, Conn, Identity, IdentityRefused, KEY_NAME, POLL_SLICE_MS, PacketSend, ProcessCtx,
    SEND_IDLE, SessionSlot, Wire, poll_either, poll_in, refused, serve_session,
};

/// The SEAM-09 profile id a TCP session's payload runs under (inline nvrpc frames, no relay, no RDMA): the one value
/// `transport.fallback_profile` may name (SEAM-08 §3.15, "explicit named profile only").
pub(crate) const COMPAT_PROFILE: &str = "compat-only";

/// SEAM-12 §3.7 `service-mtls`: the listen backlog.
pub(crate) const BACKLOG: i32 = 512;
/// SEAM-12 §3.7 `service-mtls`: open connections, in all and per source.
const MAX_CONNS: usize = 4_096;
const MAX_CONNS_PER_SOURCE: usize = 256;
/// SEAM-12 §3.7 `service-mtls`: handshakes in flight, in all and per source.
const MAX_HANDSHAKES: usize = 128;
const MAX_HANDSHAKES_PER_SOURCE: usize = 16;
/// SEAM-12 §3.7 `service-mtls`: the first byte, then the whole handshake.
const FIRST_BYTE: Duration = Duration::from_secs(5);
const HANDSHAKE: Duration = Duration::from_secs(10);

impl Identity {
    /// The `storage.rpc` server configuration (SEAM-12 `tls.service`): storage's own svc leaf and key-store key, the
    /// client judged by nv-stx-identity's `ServicePeerVerifier` under storage's service anchors, trust domain,
    /// cluster and admission members, roles `lb` and `storage` only (SEAM-12 §3.3 row 0x0020).
    ///
    /// # Errors
    /// [`IdentityRefused`] for a key the store cannot serve or a policy or configuration the builders refuse.
    pub(crate) fn rpc_tls_config(&self) -> Result<Arc<rustls::ServerConfig>, IdentityRefused> {
        let key = KeyStoreTlsKey::new(Arc::clone(&self.keystore), KEY_NAME)
            .map_err(|e| refused("storage.rpc key", e))?;
        let certs = self
            .chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let leaf = Arc::new(CertifiedKey::new(certs, Arc::new(key)));
        let cluster = ClusterId::from_bytes(self.peers.cluster_id)
            .map_err(|_| refused("storage.rpc", "the cluster id is not a ClusterId"))?;
        let anchors = self
            .service_anchors
            .0
            .iter()
            .map(|a| CertificateDer::from(a.clone()))
            .collect();
        let members = self.peers.member_keys();
        let policy = ServicePeerPolicy::new(
            &self.peers.trust_domain,
            cluster,
            cluster,
            anchors,
            &members,
            vec![(ServiceRole::Lb, None), (ServiceRole::Storage, None)],
            DEFAULT_MAX_STALENESS_MS,
        )
        .map_err(|e| refused("storage.rpc peer policy", e))?;
        let cfg = service_peer_server_config(
            leaf,
            Arc::new(ServicePeerVerifier::new(Arc::new(policy))),
            NVRPC_ALPN,
        )
        .map_err(|e| refused("storage.rpc tls.service", e))?;
        Ok(Arc::new(cfg))
    }
}

impl Identity {
    /// (S4.32 S5 part 3) The C4 coordinator's `tls.service` CLIENT configuration (SEAM-12 E-08, storage to a peer's
    /// `storage.rpc`): storage's own svc leaf and key-store key, as [`Self::rpc_tls_config`] presents it, the server
    /// judged by nv-stx-identity's `ServicePeerServerVerifier` under the same anchors, trust domain, cluster and admission
    /// members, role `storage` only.
    ///
    /// # Errors
    /// [`IdentityRefused`] for a key the store cannot serve or a policy or configuration the builders refuse.
    #[cfg(feature = "data-path")]
    pub(crate) fn rpc_client_config(&self) -> Result<Arc<rustls::ClientConfig>, IdentityRefused> {
        let key = KeyStoreTlsKey::new(Arc::clone(&self.keystore), KEY_NAME)
            .map_err(|e| refused("storage.rpc client key", e))?;
        let certs = self
            .chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let leaf = Arc::new(CertifiedKey::new(certs, Arc::new(key)));
        let cluster = ClusterId::from_bytes(self.peers.cluster_id)
            .map_err(|_| refused("storage.rpc client", "the cluster id is not a ClusterId"))?;
        let anchors = self
            .service_anchors
            .0
            .iter()
            .map(|a| CertificateDer::from(a.clone()))
            .collect();
        let members = self.peers.member_keys();
        let policy = ServicePeerPolicy::new(
            &self.peers.trust_domain,
            cluster,
            cluster,
            anchors,
            &members,
            vec![(ServiceRole::Storage, None)],
            DEFAULT_MAX_STALENESS_MS,
        )
        .map_err(|e| refused("storage.rpc client peer policy", e))?;
        let cfg = nv_stx_identity::service_peer::service_peer_client_config(
            leaf,
            Arc::new(
                nv_stx_identity::service_peer::ServicePeerServerVerifier::new(Arc::new(policy)),
            ),
            NVRPC_ALPN,
        )
        .map_err(|e| refused("storage.rpc client tls.service", e))?;
        Ok(Arc::new(cfg))
    }
}

/// What an mTLS session's handshake reads from its TLS session, never from a HELLO field.
pub(crate) struct TlsFacts {
    /// The client's chain, leaf first, as the TLS handshake proved it.
    pub(crate) peer_chain: Vec<Vec<u8>>,
    /// SEAM-13 §3.14 `transport_binding`: [`peer_binding::mtls_transport_binding`] of this session.
    pub(crate) binding: [u8; 32],
    /// Whether this storage declared [`COMPAT_PROFILE`].
    pub(crate) profile_declared: bool,
}

/// One `storage.rpc` connection after its TLS handshake: the rustls server session over a non-blocking TCP socket,
/// with the stream cut into whole frames by nv-stx-rpc's [`StreamDecoder`]. One session thread owns it.
pub(crate) struct TlsWire {
    tcp: TcpStream,
    tls: RefCell<ServerConnection>,
    dec: RefCell<StreamDecoder>,
    profile_declared: bool,
}

impl TlsWire {
    /// The TLS session's facts for the nvrpc/1 handshake; `None` while TLS would export nothing (never after a
    /// completed handshake) or without a client chain.
    pub(crate) fn facts(&self) -> Option<TlsFacts> {
        let tls = self.tls.borrow();
        let peer_chain = tls
            .peer_certificates()?
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        let binding = peer_binding::mtls_transport_binding(&**tls).ok()?;
        Some(TlsFacts {
            peer_chain,
            binding,
            profile_declared: self.profile_declared,
        })
    }

    /// SEAM-14 §3.15: the session capability key's input, the TLS exporter under `EXPORTER-nv-stx-capability-v1` with
    /// context `initiator_nonce ‖ acceptor_nonce`, 32 bytes.
    pub(crate) fn capability_exporter(
        &self,
        initiator_nonce: &[u8; 32],
        acceptor_nonce: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let ctx = tls_exporter_context(initiator_nonce, acceptor_nonce);
        self.tls
            .borrow()
            .export_keying_material([0u8; 32], TLS_EXPORTER_LABEL, Some(&ctx))
            .ok()
    }

    /// Moves plaintext into the decoder until a frame is whole; reads the socket too when `read_socket`. `Ok(true)`:
    /// a whole frame waits; `Ok(false)`: more bytes are needed.
    fn advance(&self, read_socket: bool) -> Result<bool, SeqpacketError> {
        let mut dec = self.dec.borrow_mut();
        let mut tls = self.tls.borrow_mut();
        loop {
            if dec.failure().is_some() {
                // a header the decoder refused (magic, version, flags or a body over the hard cap): the session
                // answers it as a frame over the agreed bound, PROTOCOL_VIOLATION (SEAM-08 INV-RPC-28)
                return Err(SeqpacketError::Truncated { len: 0 });
            }
            if dec.frame().is_some() {
                return Ok(true);
            }
            match tls.reader().read(dec.spare()) {
                Ok(0) => return Err(eof()),
                Ok(n) => {
                    // a refusal is sticky and reported at the top of the loop
                    let _ = dec.commit(n);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(SeqpacketError::Io(e)),
            }
            if !read_socket {
                return Ok(false);
            }
            match tls.read_tls(&mut &self.tcp) {
                Ok(0) => return Err(eof()),
                Ok(_) => {
                    tls.process_new_packets().map_err(|e| {
                        SeqpacketError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(SeqpacketError::Io(e)),
            }
        }
    }

    /// Writes `parts` as one frame and flushes it, waiting at most [`SEND_IDLE`] for the peer to read.
    fn write_frame(&self, parts: &[IoSlice<'_>]) -> std::io::Result<()> {
        let mut tls = self.tls.borrow_mut();
        for p in parts {
            let mut rest: &[u8] = p;
            while !rest.is_empty() {
                let n = tls.writer().write(rest)?;
                rest = rest.get(n..).unwrap_or_default();
                if !rest.is_empty() {
                    // rustls holds a bounded amount of plaintext: send what it holds, then the rest
                    flush(&self.tcp, &mut tls, SEND_IDLE)?;
                }
            }
        }
        flush(&self.tcp, &mut tls, SEND_IDLE)
    }
}

fn eof() -> SeqpacketError {
    SeqpacketError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
}

/// Writes every TLS record rustls holds to `tcp`, waiting for room at most `idle` in all.
fn flush(tcp: &TcpStream, tls: &mut ServerConnection, idle: Duration) -> std::io::Result<()> {
    let start = Instant::now();
    while tls.wants_write() {
        match tls.write_tls(&mut &*tcp) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let left = idle.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
                }
                let ms = i64::try_from(left.as_millis())
                    .unwrap_or(POLL_SLICE_MS)
                    .clamp(1, POLL_SLICE_MS);
                poll_out(tcp.as_fd(), ms).map_err(std::io::Error::from)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn poll_out(fd: BorrowedFd<'_>, ms: i64) -> Result<bool, rustix::io::Errno> {
    let t = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    let mut fds = [PollFd::new(&fd, PollFlags::OUT)];
    match rustix::event::poll(&mut fds, Some(&t)) {
        Ok(0) => Ok(false),
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) => Err(e),
    }
}

impl PacketSend for TlsWire {
    /// A stream send is never "full": the frame is written and flushed within [`SEND_IDLE`], or fails.
    fn try_send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<bool, SeqpacketError> {
        self.write_frame(parts)
            .map(|()| true)
            .map_err(SeqpacketError::Io)
    }
    fn send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<(), SeqpacketError> {
        self.write_frame(parts).map_err(SeqpacketError::Io)
    }
}

impl Wire for TlsWire {
    fn ready(&self, ms: i64) -> Result<bool, rustix::io::Errno> {
        match self.advance(false) {
            // a whole frame, or a refusal the receive reports
            Ok(true) | Err(_) => Ok(true),
            Ok(false) => poll_in(self.tcp.as_fd(), ms),
        }
    }
    fn ready_either(
        &self,
        wake: Option<BorrowedFd<'_>>,
        ms: i64,
    ) -> Result<(bool, bool), rustix::io::Errno> {
        match self.advance(false) {
            Ok(true) | Err(_) => Ok((true, false)),
            Ok(false) => poll_either(self.tcp.as_fd(), wake, ms),
        }
    }
    fn recv_frame(&self, buf: &mut [u8]) -> Result<usize, SeqpacketError> {
        if !self.advance(true)? {
            return Err(SeqpacketError::Io(std::io::Error::from(
                std::io::ErrorKind::WouldBlock,
            )));
        }
        let mut dec = self.dec.borrow_mut();
        let (h, body) = dec.frame().ok_or_else(eof)?;
        let n = HEADER_LEN.saturating_add(body.len());
        let copied = match buf.get_mut(..n) {
            Some(dst) => {
                let (head, rest) = dst.split_at_mut(HEADER_LEN);
                head.copy_from_slice(&h.encode());
                rest.copy_from_slice(body);
                true
            }
            None => false,
        };
        dec.consume();
        if copied {
            Ok(n)
        } else {
            Err(SeqpacketError::Truncated { len: n })
        }
    }
    fn recv_frame_with_fd(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, Option<std::os::fd::OwnedFd>), SeqpacketError> {
        // a TCP session never negotiates bit 19, so no descriptor ever rides it
        self.recv_frame(buf).map(|n| (n, None))
    }
    fn peek_len(&self) -> Option<usize> {
        None
    }
    fn close(&self, scratch: &mut [u8]) {
        let mut tls = self.tls.borrow_mut();
        tls.send_close_notify();
        let _ = flush(&self.tcp, &mut tls, Duration::from_millis(200));
        let _ = self.tcp.shutdown(std::net::Shutdown::Write);
        for _ in 0..64 {
            match (&self.tcp).read(scratch) {
                Ok(n) if n > 0 => {}
                _ => break,
            }
        }
    }
    fn mtls(&self) -> Option<&TlsWire> {
        Some(self)
    }
}

/// A source of SEAM-12 §3.7 (SEAM-21's encoding): an IPv4 address, or an IPv6 /64.
fn source_key(ip: IpAddr) -> [u8; 17] {
    let mut k = [0u8; 17];
    match ip {
        IpAddr::V4(a) => {
            k[0] = 4;
            k[1..5].copy_from_slice(&a.octets());
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => {
                k[0] = 4;
                k[1..5].copy_from_slice(&v4.octets());
            }
            None => {
                k[0] = 6;
                k[1..9].copy_from_slice(&a.octets()[..8]);
            }
        },
    }
    k
}

#[derive(Default)]
struct GateState {
    conns: usize,
    handshakes: usize,
    /// (connections, handshakes) per source.
    per: HashMap<[u8; 17], (usize, usize)>,
}

/// The `service-mtls` pre-auth budgets (SEAM-12 §3.7), shared by the accept thread and the session threads.
#[derive(Default)]
pub(crate) struct Gate(Mutex<GateState>);

impl Gate {
    /// One connection from `ip`, or `None` over a budget.
    fn connection(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let key = source_key(ip);
        let mut s = self.0.lock().ok()?;
        let per = s.per.get(&key).map_or(0, |e| e.0);
        if s.conns >= MAX_CONNS || per >= MAX_CONNS_PER_SOURCE {
            return None;
        }
        s.conns += 1;
        s.per.entry(key).or_default().0 += 1;
        Some(ConnGuard {
            gate: Arc::clone(self),
            key,
            handshaking: false,
        })
    }
}

/// One admitted connection; its handshake slot while [`ConnGuard::handshake`] holds; both given back on drop.
struct ConnGuard {
    gate: Arc<Gate>,
    key: [u8; 17],
    handshaking: bool,
}

impl ConnGuard {
    fn handshake(&mut self) -> bool {
        let Ok(mut s) = self.gate.0.lock() else {
            return false;
        };
        let per = s.per.get(&self.key).map_or(0, |e| e.1);
        if s.handshakes >= MAX_HANDSHAKES || per >= MAX_HANDSHAKES_PER_SOURCE {
            return false;
        }
        s.handshakes += 1;
        s.per.entry(self.key).or_default().1 += 1;
        self.handshaking = true;
        true
    }

    fn handshake_done(&mut self) {
        if !std::mem::take(&mut self.handshaking) {
            return;
        }
        if let Ok(mut s) = self.gate.0.lock() {
            s.handshakes = s.handshakes.saturating_sub(1);
            if let Some(e) = s.per.get_mut(&self.key) {
                e.1 = e.1.saturating_sub(1);
            }
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.handshake_done();
        if let Ok(mut s) = self.gate.0.lock() {
            s.conns = s.conns.saturating_sub(1);
            let empty = match s.per.get_mut(&self.key) {
                Some(e) => {
                    e.0 = e.0.saturating_sub(1);
                    *e == (0, 0)
                }
                None => false,
            };
            if empty {
                s.per.remove(&self.key);
            }
        }
    }
}

/// The TLS 1.3 server handshake on `tcp` under `cfg`, within [`FIRST_BYTE`] and [`HANDSHAKE`]. `None` (logged) when it
/// fails; no alert is flushed, so a refused peer is closed with no byte after the refusal.
fn tls_handshake(
    tcp: &TcpStream,
    cfg: Arc<rustls::ServerConfig>,
    stop: &AtomicBool,
) -> Option<ServerConnection> {
    let mut tls = ServerConnection::new(cfg).ok()?;
    let start = Instant::now();
    let mut heard = false;
    while tls.is_handshaking() {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        while tls.wants_write() {
            match tls.write_tls(&mut &*tcp) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        let limit = if heard { HANDSHAKE } else { FIRST_BYTE };
        let left = limit.saturating_sub(start.elapsed());
        if left.is_zero() {
            tracing::warn!(
                first_byte = heard,
                "storage.rpc connection closed: TLS handshake timed out"
            );
            return None;
        }
        let ms = i64::try_from(left.as_millis())
            .unwrap_or(POLL_SLICE_MS)
            .clamp(1, POLL_SLICE_MS);
        if !matches!(poll_in(tcp.as_fd(), ms), Ok(true)) {
            continue;
        }
        match tls.read_tls(&mut &*tcp) {
            Ok(0) => return None,
            Ok(_) => {
                heard = true;
                if let Err(e) = tls.process_new_packets() {
                    // SEAM-13 INV-ID-31: a peer the svc check refused (or any other TLS failure) is closed here
                    tracing::warn!(error = %e, "storage.rpc connection closed: TLS handshake refused");
                    return None;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return None,
        }
    }
    let left = HANDSHAKE.saturating_sub(start.elapsed());
    flush(tcp, &mut tls, left).ok()?;
    Some(tls)
}

/// One accepted `storage.rpc` connection: the TLS handshake under its handshake slot, then the nvrpc/1 session.
fn serve_tcp(
    tcp: TcpStream,
    mut guard: ConnGuard,
    cfg: Arc<rustls::ServerConfig>,
    profile_declared: bool,
    ctx: &ProcessCtx,
    stop: &AtomicBool,
) {
    if tcp.set_nonblocking(true).is_err() || tcp.set_nodelay(true).is_err() {
        return;
    }
    if !guard.handshake() {
        tracing::warn!("storage.rpc connection closed: handshake budget (service-mtls)");
        return;
    }
    let tls = tls_handshake(&tcp, cfg, stop);
    guard.handshake_done();
    let Some(tls) = tls else {
        return;
    };
    let wire = TlsWire {
        tcp,
        tls: RefCell::new(tls),
        dec: RefCell::new(StreamDecoder::new(DecodeLimits {
            max_body: HARD_MAX_FRAME_BODY,
            inline_payload: true,
        })),
        profile_declared,
    };
    let mut conn = Conn {
        sock: wire,
        session: Session::new(Side::Acceptor, ctx.session_config, 0),
        started: Instant::now(),
        buf: Zeroizing::new(Vec::new()),
        reading_since: std::cell::Cell::new(None),
        send_short: std::cell::Cell::new(false),
        send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
        // a stream carries any frame up to the hard cap in one send
        send_cap: usize::try_from(HARD_MAX_FRAME_BODY).unwrap_or(usize::MAX),
        relay: None,
        relay_slots: None,
        take_fd: false,
        passed_fd: None,
    };
    serve_session(&mut conn, ctx, Channel::Mtls, stop);
}

/// Binds the `storage.rpc` socket at `addr` (the planned Control-plane address; [`BACKLOG`]), `SO_REUSEADDR` only.
///
/// # Errors
/// The socket call's error.
pub(crate) fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, bind as rbind, listen, socket_with};
    let family = match addr {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let fd = socket_with(family, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    // SO_REUSEADDR for TCP only; no SO_REUSEPORT, no IP_FREEBIND (SEAM-12 §3.4 step 7)
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true)?;
    rbind(&fd, &addr)?;
    listen(&fd, BACKLOG)?;
    Ok(TcpListener::from(fd))
}

/// The class of the Control-plane interface for SEAM-12 §3.4 step 4: interim, by name, as nv-stx-lb judges `lb.s3`'s
/// (`serve::interface_class`) until the SEAM-26 inventory supplies it: RShim/tmfifo is `Platform` (never bound), the
/// out-of-band port `Management`, anything else `Ordinary`.
fn interface_class(i: &nv_stx_net::plane::IfName) -> nv_stx_net::plane::InterfaceClass {
    use nv_stx_net::plane::InterfaceClass;
    if i.as_str().starts_with("tmfifo_net") {
        InterfaceClass::Platform
    } else if i.as_str().starts_with("oob_net") {
        InterfaceClass::Management
    } else {
        InterfaceClass::Ordinary
    }
}

/// SEAM-12 §3.4 steps 2-4 and 6 for `storage.rpc` (row 0x0020, `plan_bind`) on the node configuration `rpc` describes:
/// the Control-plane address, never a wildcard, never on a Platform interface; the port the override or 7450.
///
/// # Errors
/// The refusal, as text naming the rule.
pub(crate) fn plan(
    rpc: &crate::config::RpcTcp,
    node: nv_stx_types::id::NodeId,
    profile: nv_stx_net::plane::NetProfile,
) -> Result<SocketAddr, String> {
    use nv_stx_net::bind::{BindPlan, plan_bind};
    use nv_stx_net::plane::{ListenerOverride, NetworkPlane, NodeNetworkConfig, PlaneBinding};
    let spec = nv_stx_net::registry::listener(nv_stx_net::registry::ListenerId(0x0020))
        .ok_or("storage.rpc (0x0020) is not in the SEAM-12 listener registry")?;
    let generation =
        nv_stx_types::generation::ConfigGeneration::new(1).ok_or("config generation")?;
    let node_cfg = NodeNetworkConfig {
        schema: 1,
        node_id: node,
        // plan_bind reads only the planes and overrides; the generation is the effective config's own concern
        config_generation: generation,
        profile,
        planes: vec![PlaneBinding {
            plane: NetworkPlane::Control,
            interface: rpc.interface.clone(),
            addresses: vec![rpc.address],
            link_layer: None,
            expected_mtu: None,
        }],
        collapses: Vec::new(),
        listener_overrides: vec![ListenerOverride {
            listener: spec.id,
            instance: 0,
            address: None,
            port: rpc.port,
            disabled: false,
        }],
    };
    match plan_bind(spec, &node_cfg, interface_class(&rpc.interface), 0) {
        Ok(BindPlan::Inet { addr, .. }) => Ok(addr),
        Ok(_) => Err("storage.rpc has no TCP bind plan".to_owned()),
        Err(e) => Err(e.code().name().unwrap_or("NET_BIND_REFUSED").to_owned()),
    }
}

/// Starts the `storage.rpc` listener beside `rpc.sock`, sharing its context `ctx`: the plan, the bind and the
/// `tls.service` configuration from storage's identity.
///
/// # Errors
/// The refusal, as text naming what failed.
pub(crate) fn start(
    rpc: &crate::config::RpcTcp,
    profile_declared: bool,
    profile: nv_stx_net::plane::NetProfile,
    ctx: &Arc<ProcessCtx>,
) -> Result<TcpAcceptor, String> {
    let node = nv_stx_types::id::NodeId::from_bytes(ctx.ident.node_id)
        .map_err(|_| "storage's node id".to_owned())?;
    let addr = plan(rpc, node, profile)?;
    let cfg = ctx.ident.rpc_tls_config().map_err(|e| e.to_string())?;
    let listener = bind(addr).map_err(|e| format!("storage.rpc bind {addr}: {e}"))?;
    tracing::info!(
        listener = "storage.rpc",
        %addr,
        payload_profile = COMPAT_PROFILE,
        "storage.rpc listening (tls.service, nvrpc/1)"
    );
    TcpAcceptor::spawn(listener, Arc::clone(ctx), cfg, profile_declared)
        .map_err(|e| format!("storage.rpc accept thread: {e}"))
}

/// The `storage.rpc` accept thread and its sessions.
pub(crate) struct TcpAcceptor {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TcpAcceptor {
    /// Starts accepting on `listener` (made non-blocking, so the thread can watch `stop`), serving each admitted
    /// connection with `ctx` (shared with `rpc.sock`, so both count toward [`super::max_sessions`]) under `cfg`.
    /// `profile_declared`: whether this storage declared [`COMPAT_PROFILE`]; without it every session is refused.
    ///
    /// # Errors
    /// The socket or thread error.
    pub(crate) fn spawn(
        listener: TcpListener,
        ctx: Arc<ProcessCtx>,
        cfg: Arc<rustls::ServerConfig>,
        profile_declared: bool,
    ) -> std::io::Result<Self> {
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("storage-rpc-tcp-accept".into())
            .spawn(move || accept_loop(&listener, &ctx, &cfg, profile_declared, &flag))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for TcpAcceptor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn accept_loop(
    listener: &TcpListener,
    ctx: &Arc<ProcessCtx>,
    cfg: &Arc<rustls::ServerConfig>,
    profile_declared: bool,
    stop: &Arc<AtomicBool>,
) {
    let gate = Arc::new(Gate::default());
    let mut sessions: Vec<std::thread::JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        sessions.retain(|h| !h.is_finished());
        match poll_in(listener.as_fd(), POLL_SLICE_MS) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) => {
                tracing::warn!(error = %e, "storage.rpc poll failed");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        }
        let (tcp, peer) = match listener.accept() {
            Ok(a) => a,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "storage.rpc accept failed");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // over a service-mtls budget (SEAM-12 §3.7): closed at once with no byte
        let Some(guard) = gate.connection(peer.ip()) else {
            drop(tcp);
            tracing::warn!("storage.rpc connection closed: connection budget (service-mtls)");
            continue;
        };
        let Some(slot) = SessionSlot::claim(&ctx.active, ctx.budget.accept_cap()) else {
            drop(tcp);
            tracing::warn!(
                limit = ctx.budget.accept_cap(),
                "storage.rpc connection closed: session limit"
            );
            continue;
        };
        let (c, s, t) = (Arc::clone(ctx), Arc::clone(stop), Arc::clone(cfg));
        match std::thread::Builder::new()
            .name("storage-rpc-tcp-session".into())
            .spawn(move || {
                let _slot = slot;
                serve_tcp(tcp, guard, t, profile_declared, &c, &s);
            }) {
            Ok(h) => sessions.push(h),
            Err(e) => tracing::warn!(error = %e, "storage.rpc session thread not started"),
        }
    }
    for h in sessions {
        let _ = h.join();
    }
}
