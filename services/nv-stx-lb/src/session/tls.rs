//! S5.6-3a slice 1a: the lb's client side of `storage.rpc` (SEAM-12 §3.3 row 0x0020): nvrpc/1 over a TLS 1.3 stream
//! on TCP, under SEAM-12 `tls.service` (`svc-mtls-v1`).
//!
//! * **Dial.** Through nv-stx-net's egress funnel (SEAM-12 E-07: owner nv-stx-lb, Control plane), never an ad-hoc
//!   `TcpStream::connect`: the grant names the configured address and nothing else, and the policy judges every
//!   resolved address (production: no loopback, link-local or metadata; a private address only by literal).
//! * **TLS.** nv-stx-identity's `service_peer_client_config`: the lb presents its admitted `svc` leaf; storage's chain is
//!   judged by `ServicePeerServerVerifier` (the bundle's svc anchors, serverAuth, the lb's trust domain and cluster, role
//!   `storage`, one admission URI); TLS 1.3 only, the service groups, no 0-RTT, no resumption. No address or name is an
//!   identity: which node storage must be is the node of the admission decision it proves at HELLO_ACK.
//! * **Frames.** The stream is cut into frames by nv-stx-rpc's [`StreamDecoder`] on a reader task, which hands each
//!   frame to the session as one [`Rx::Packet`], exactly as the `rpc.sock` reader hands a packet: the session above is
//!   the same. A send encrypts one frame and writes it while holding the write lock, so records leave in order.
//!
//! The rustls session sits behind a `std::sync::Mutex` that no task holds across an await: the reader takes it to feed
//! received bytes and drain plaintext, a sender to encrypt one frame, the handshake to read the two exporters.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_identity::peer_binding;
use nv_stx_net::egress::{
    self, Destination, EgressGrant, EgressOwner, EgressPolicy, EgressPurpose, ServerIdentity,
    SystemResolver, Target,
};
use nv_stx_net::plane::NetworkPlane;
use nv_stx_rpc::frame::{DecodeLimits, HARD_MAX_FRAME_BODY, HEADER_LEN, StreamDecoder};
use nv_stx_transport::local_ipc::seqpacket::SeqpacketError;
use nv_stx_types::generation::ConfigGeneration;
use rustls::ClientConnection;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use zeroize::Zeroizing;

use super::{CONNECT_RETRY, Outgoing, RecvPool, Rx, SEND_IDLE, SessionError};
use crate::config::TcpHost;

/// Frames the reader task may hold for the session before it waits (its receive buffer, as `rpc.sock`'s queue).
const RX_DEPTH: usize = 64;
/// The most bytes one read from the socket takes.
const READ_CHUNK: usize = 64 * 1024;

/// A `tcp://` target's dial: its address, the generation that enabled it, and the egress policy that judges it.
#[derive(Clone)]
pub(crate) struct TcpTarget {
    pub(crate) host: TcpHost,
    pub(crate) port: u16,
    pub(crate) enabled_by: ConfigGeneration,
    pub(crate) policy: Arc<dyn EgressPolicy + Send + Sync>,
}

impl core::fmt::Debug for TcpTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl TcpTarget {
    /// The E-07 grant for this one address (SEAM-12 §3.5): owner nv-stx-lb, Control plane, no redirect, one
    /// connection at a time. The server identity is the svc check's, never the name dialled.
    fn grant(&self) -> (EgressGrant, Target) {
        let (dest, target) = match &self.host {
            TcpHost::Ip(ip) => {
                let a = std::net::SocketAddr::new(*ip, self.port);
                (Destination::Addr(a), Target::Addr(a))
            }
            TcpHost::Name(n) => (
                Destination::Host {
                    name: n.clone(),
                    port: self.port,
                },
                Target::Host {
                    name: n.clone(),
                    port: self.port,
                },
            ),
        };
        let grant = EgressGrant::new(
            None,
            EgressOwner::Lb,
            EgressPurpose::E07,
            NetworkPlane::Control,
            dest,
            ServerIdentity {
                dns_name: self.host.to_string(),
                trust_anchor: "svc-plane".to_owned(),
            },
            self.enabled_by,
        );
        (grant, target)
    }
}

/// S5.6-3a slice 1b: the egress policy every `tcp://` target is dialled under. A product build: SEAM-12's
/// [`egress::ProductionPolicy`] alone (no loopback, ever).
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn storage_egress_policy() -> Arc<dyn EgressPolicy + Send + Sync> {
    Arc::new(egress::ProductionPolicy)
}

/// S5.6-3a slice 1b: the egress policy every `tcp://` target is dialled under. A `bed-file-identity` build (a bed lb on
/// its `dev-*` identity files, never a `default` or `generic` feature, SEAM-12 INV-NET-37): [`BedLoopbackPolicy`], so the
/// loopback-TCP bed reaches its storage nodes on 127.0.0.1.
#[cfg(feature = "bed-file-identity")]
pub(crate) fn storage_egress_policy() -> Arc<dyn EgressPolicy + Send + Sync> {
    Arc::new(BedLoopbackPolicy)
}

/// The bed's `storage.rpc` egress policy: a loopback address (127.0.0.0/8, ::1) is admitted, and every other address
/// is judged by [`egress::ProductionPolicy`] unchanged. Bed builds only: production refuses loopback.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct BedLoopbackPolicy;

#[cfg(feature = "bed-file-identity")]
impl EgressPolicy for BedLoopbackPolicy {
    fn authorize(
        &self,
        owner: &egress::EgressOwner,
        dest: &egress::ResolvedDestination,
    ) -> Result<egress::EgressPermit, nv_stx_net::error::NetError> {
        if dest.addr().ip().is_loopback() {
            // SEAM-12 INV-NET-28: the loopback allowance exists in a bed-file-identity build only (the loopback-TCP bed)
            return Ok(egress::EgressPermit::for_resolved(dest));
        }
        egress::ProductionPolicy.authorize(owner, dest)
    }
}

/// One `storage.rpc` connection after its TLS handshake.
pub(crate) struct TlsSock {
    tls: Arc<Mutex<ClientConnection>>,
    wr: tokio::sync::Mutex<OwnedWriteHalf>,
    rx: tokio::sync::mpsc::Receiver<Rx>,
    want: Arc<AtomicUsize>,
    progress: Arc<AtomicU64>,
    pool: Arc<RecvPool>,
    reader: tokio::task::JoinHandle<()>,
    binding: [u8; 32],
    peer_chain: Vec<Vec<u8>>,
    /// measurement-only (P5): this session's send profile.
    prof: crate::prof::SessionProf,
}

impl Drop for TlsSock {
    fn drop(&mut self) {
        // the write half's drop shuts the socket's write side; the reader ends with it
        self.reader.abort();
    }
}

fn io(e: std::io::Error) -> SeqpacketError {
    SeqpacketError::Io(e)
}

impl TlsSock {
    /// SEAM-13 §3.14 `transport_binding` of this TLS session (`EXPORTER-nv-stx-peer-binding-v1`, empty context).
    pub(crate) fn binding(&self) -> [u8; 32] {
        self.binding
    }

    /// Storage's chain, leaf first, as the TLS handshake proved it.
    pub(crate) fn peer_chain(&self) -> &[Vec<u8>] {
        &self.peer_chain
    }

    /// SEAM-14 §3.15: the capability key's input, the exporter `EXPORTER-nv-stx-capability-v1` over
    /// `initiator_nonce ‖ acceptor_nonce`, 32 bytes.
    pub(crate) fn capability_exporter(
        &self,
        initiator: &[u8; 32],
        acceptor: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let ctx = nv_stx_auth::capability::tls_exporter_context(initiator, acceptor);
        self.tls
            .lock()
            .ok()?
            .export_keying_material(
                [0u8; 32],
                nv_stx_auth::capability::TLS_EXPORTER_LABEL,
                Some(&ctx),
            )
            .ok()
    }

    /// The next frame from the reader task; after `Closed` or `Failed`, `Failed`. Cancel-safe.
    pub(super) async fn recv(&mut self) -> Rx {
        self.rx.recv().await.unwrap_or(Rx::Failed)
    }

    /// Sends one frame, waiting at most [`SEND_IDLE`] for storage to read.
    pub(super) async fn send(&self, packet: impl Into<Outgoing>) -> Result<(), SeqpacketError> {
        let packet = packet.into();
        // measurement-only (P5): one relaxed load when off; on, the lock wait, the hold and its three parts
        let prof = self.prof.enter();
        let t0 = prof.as_ref().map(|_| std::time::Instant::now());
        // the write lock first: records are encrypted and written in one order
        let mut wr = self.wr.lock().await;
        let t1 = prof.as_ref().map(|_| std::time::Instant::now());
        let out = {
            let mut tls = self
                .tls
                .lock()
                .map_err(|_| io(std::io::Error::other("tls state")))?;
            std::io::Write::write_all(&mut tls.writer(), packet.as_slice()).map_err(io)?;
            let mut out = Zeroizing::new(Vec::with_capacity(
                packet.as_slice().len().saturating_add(64),
            ));
            while tls.wants_write() {
                tls.write_tls(&mut *out).map_err(io)?;
            }
            out
        };
        let t2 = prof.as_ref().map(|_| std::time::Instant::now());
        let sent = match tokio::time::timeout(SEND_IDLE, wr.write_all(&out)).await {
            Ok(r) => r.map_err(io),
            Err(_) => Err(io(std::io::Error::from(std::io::ErrorKind::TimedOut))),
        };
        let t3 = prof.as_ref().map(|_| std::time::Instant::now());
        // the ciphertext's wipe, then the lock's release: the order the scope's end gave them before (P5: timed)
        drop(out);
        let t4 = prof.as_ref().map(|_| std::time::Instant::now());
        drop(wr);
        if let (Some(t0), Some(t1), Some(t2), Some(t3), Some(t4)) = (t0, t1, t2, t3, t4) {
            let p = &crate::prof::LB;
            let ns = |a: std::time::Instant, b: std::time::Instant| {
                crate::prof::nanos(b.saturating_duration_since(a))
            };
            p.send_wait.record(ns(t0, t1));
            p.send_enc.record(ns(t1, t2));
            p.send_write.record(ns(t2, t3));
            p.send_wipe.record(ns(t3, t4));
            p.send_hold.record(ns(t1, t4));
            p.send_bytes.fetch_add(
                u64::try_from(packet.as_slice().len()).unwrap_or(u64::MAX),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        drop(prof);
        sent
    }

    /// The next receive takes frames up to `n` bytes, header included; a larger one is `Truncated`.
    pub(crate) fn set_buf_len(&self, n: usize) {
        self.want.store(n, Ordering::Relaxed);
    }

    /// Storage's progress as the lb sees it: the frames received from it.
    pub(crate) fn progress(&self) -> u64 {
        self.progress.load(Ordering::Relaxed)
    }

    /// The received frames' buffers.
    pub(crate) fn pool(&self) -> &Arc<RecvPool> {
        &self.pool
    }
}

/// Dials `target` until `deadline` (storage may not be listening yet), then runs the TLS handshake under `cfg`.
///
/// # Errors
/// [`SessionError::Connect`] when no connection was made in time or the egress policy refused every address,
/// [`SessionError::Transport`] when the TLS handshake failed.
pub(crate) async fn connect(
    target: &TcpTarget,
    cfg: Arc<rustls::ClientConfig>,
    deadline: tokio::time::Instant,
    buf_len: usize,
) -> Result<TlsSock, SessionError> {
    let tcp = loop {
        let (grant, dest) = target.grant();
        let policy = Arc::clone(&target.policy);
        // SEAM-12 INV-NET-28: through the egress funnel only; the grant never expires, so its clock is not read
        let attempt = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || {
                egress::connect(&grant, &dest, &*policy, &SystemResolver, 0)
            }),
        )
        .await;
        match attempt {
            Err(_) => return Err(SessionError::Connect),
            Ok(Ok(Ok((s, _permit)))) => break s,
            Ok(Ok(Err(e))) => {
                if !matches!(e, nv_stx_net::error::NetError::EgressUnreachable) {
                    tracing::warn!(
                        code = e.code().name().unwrap_or("NET_EGRESS_DENIED"),
                        "storage.rpc dial refused by the egress policy"
                    );
                    return Err(SessionError::Connect);
                }
            }
            Ok(Err(_)) => {}
        }
        if tokio::time::timeout_at(deadline, tokio::time::sleep(CONNECT_RETRY))
            .await
            .is_err()
        {
            return Err(SessionError::Connect);
        }
    };
    let peer = tcp
        .peer_addr()
        .map_err(|_| SessionError::Transport("storage.rpc peer address"))?;
    tcp.set_nodelay(true)
        .and_then(|()| tcp.set_nonblocking(true))
        .map_err(|_| SessionError::Transport("storage.rpc socket"))?;
    let tcp = tokio::net::TcpStream::from_std(tcp)
        .map_err(|_| SessionError::Transport("storage.rpc socket"))?;
    // the name is not an identity here: ServicePeerServerVerifier judges storage's svc leaf, never the name
    let name = rustls::pki_types::ServerName::IpAddress(peer.ip().into());
    let mut conn =
        ClientConnection::new(cfg, name).map_err(|_| SessionError::Transport("storage.rpc TLS"))?;
    let mut tcp = tcp;
    tokio::time::timeout_at(deadline, handshake(&mut conn, &mut tcp))
        .await
        .map_err(|_| SessionError::Timeout)??;
    let binding = peer_binding::mtls_transport_binding(&*conn)
        .map_err(|_| SessionError::Transport("storage.rpc exporter"))?;
    let peer_chain = conn
        .peer_certificates()
        .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
        .unwrap_or_default();
    // a frame is drained to the socket at each send, so the plaintext buffer never holds more than one
    conn.set_buffer_limit(None);
    let (rd, wr) = tcp.into_split();
    let tls = Arc::new(Mutex::new(conn));
    let (tx, rx) = tokio::sync::mpsc::channel(RX_DEPTH);
    let want = Arc::new(AtomicUsize::new(buf_len));
    let progress = Arc::new(AtomicU64::new(0));
    let pool = Arc::new(RecvPool::new());
    let reader = tokio::spawn(read_loop(
        rd,
        Arc::clone(&tls),
        tx,
        Arc::clone(&want),
        Arc::clone(&progress),
        Arc::clone(&pool),
    ));
    Ok(TlsSock {
        tls,
        wr: tokio::sync::Mutex::new(wr),
        rx,
        want,
        progress,
        pool,
        reader,
        binding,
        peer_chain,
        prof: crate::prof::SessionProf::new(),
    })
}

/// The client handshake: flights out and in until rustls reports it complete.
async fn handshake(
    conn: &mut ClientConnection,
    tcp: &mut tokio::net::TcpStream,
) -> Result<(), SessionError> {
    let refused = SessionError::Transport("storage.rpc TLS handshake");
    let mut buf = vec![0u8; READ_CHUNK];
    loop {
        while conn.wants_write() {
            let mut out = Vec::new();
            conn.write_tls(&mut out).map_err(|_| refused.clone())?;
            tcp.write_all(&out).await.map_err(|_| refused.clone())?;
        }
        if !conn.is_handshaking() {
            return Ok(());
        }
        let n = tcp.read(&mut buf).await.map_err(|_| refused.clone())?;
        if n == 0 {
            return Err(refused);
        }
        let mut rest = buf.get(..n).unwrap_or_default();
        while !rest.is_empty() {
            conn.read_tls(&mut rest).map_err(|_| refused.clone())?;
            if let Err(e) = conn.process_new_packets() {
                // SEAM-13 INV-ID-31: storage's chain, identity or role refused, or any other TLS failure
                tracing::warn!(error = %e, "storage.rpc TLS handshake refused");
                // the alert rustls queued goes out, so storage logs why
                let mut out = Vec::new();
                while conn.wants_write() && conn.write_tls(&mut out).is_ok() {}
                let _ = tcp.write_all(&out).await;
                return Err(refused);
            }
        }
    }
}

/// The reader task: TLS records in, frames out, each a [`Rx::Packet`] in a [`RecvPool`] buffer of exactly its length.
async fn read_loop(
    mut rd: OwnedReadHalf,
    tls: Arc<Mutex<ClientConnection>>,
    tx: tokio::sync::mpsc::Sender<Rx>,
    want: Arc<AtomicUsize>,
    progress: Arc<AtomicU64>,
    pool: Arc<RecvPool>,
) {
    let mut dec = StreamDecoder::new(DecodeLimits {
        max_body: HARD_MAX_FRAME_BODY,
        inline_payload: true,
    });
    let mut net = vec![0u8; READ_CHUNK];
    // the bytes of `net` rustls has not taken yet
    let (mut lo, mut hi) = (0usize, 0usize);
    loop {
        // every whole frame the plaintext already holds
        loop {
            let step = drain(&tls, &mut dec);
            let ev = match step {
                Step::Frame => {
                    let Some((h, body)) = dec.frame() else {
                        let _ = tx.send(Rx::Failed).await;
                        return;
                    };
                    let n = HEADER_LEN.saturating_add(body.len());
                    let ev = if n > want.load(Ordering::Relaxed).max(1) {
                        Rx::Truncated(n)
                    } else {
                        let mut v = pool.take(n);
                        v.extend_from_slice(&h.encode());
                        v.extend_from_slice(body);
                        Rx::Packet(Zeroizing::new(v))
                    };
                    dec.consume();
                    progress.fetch_add(1, Ordering::Relaxed);
                    ev
                }
                Step::More => break,
                Step::Closed => Rx::Closed,
                Step::Failed => Rx::Failed,
            };
            let last = matches!(ev, Rx::Closed | Rx::Failed);
            if tx.send(ev).await.is_err() || last {
                return;
            }
        }
        if lo == hi {
            hi = match rd.read(&mut net).await {
                Ok(0) => {
                    let _ = tx.send(Rx::Closed).await;
                    return;
                }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    let _ = tx.send(Rx::Reset).await;
                    return;
                }
                Err(_) => {
                    let _ = tx.send(Rx::Failed).await;
                    return;
                }
            };
            lo = 0;
        }
        // one read_tls per pass, its plaintext drained into frames above before the next: rustls refuses a read_tls
        // while its received-plaintext buffer is over its limit (16 KiB), which one 64 KiB read fed whole would reach
        let fed = match tls.lock() {
            Ok(mut c) => {
                let mut rest = net.get(lo..hi).unwrap_or_default();
                let before = rest.len();
                let ok = c.read_tls(&mut rest).is_ok() && c.process_new_packets().is_ok();
                lo = lo.saturating_add(before.saturating_sub(rest.len()));
                ok
            }
            Err(_) => false,
        };
        if !fed {
            let _ = tx.send(Rx::Failed).await;
            return;
        }
    }
}

enum Step {
    Frame,
    More,
    Closed,
    Failed,
}

/// Moves plaintext from rustls into `dec` until a frame is whole or none is left.
fn drain(tls: &Mutex<ClientConnection>, dec: &mut StreamDecoder) -> Step {
    let Ok(mut c) = tls.lock() else {
        return Step::Failed;
    };
    loop {
        if dec.failure().is_some() {
            return Step::Failed;
        }
        if dec.frame().is_some() {
            return Step::Frame;
        }
        match std::io::Read::read(&mut c.reader(), dec.spare()) {
            Ok(0) => return Step::Closed,
            Ok(n) => {
                // a refusal is sticky and reported at the top of the loop
                let _ = dec.commit(n);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Step::More,
            Err(_) => return Step::Failed,
        }
    }
}

/// S5.6-3a slice 1b: the `storage.rpc` egress policy through nv-stx-net's real [`egress::connect`], per build.
/// DENY: a product build never dials loopback; a bed build still refuses every non-loopback address production refuses
/// (link-local, the metadata address). ALLOW: a bed build dials its loopback storage node.
#[cfg(test)]
mod policy_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::net::{IpAddr, Ipv4Addr, TcpListener};

    use nv_stx_net::egress::{self, SystemResolver};
    use nv_stx_net::error::{EgressDenial, NetError};
    use nv_stx_types::generation::ConfigGeneration;

    use super::{TcpTarget, storage_egress_policy};
    use crate::config::TcpHost;

    fn dial(ip: IpAddr, port: u16) -> Result<(), NetError> {
        let t = TcpTarget {
            host: TcpHost::Ip(ip),
            port,
            enabled_by: ConfigGeneration::new(1).expect("generation"),
            policy: storage_egress_policy(),
        };
        let (grant, dest) = t.grant();
        egress::connect(&grant, &dest, &*t.policy, &SystemResolver, 0).map(|_| ())
    }

    fn denied(r: Result<(), NetError>) -> EgressDenial {
        match r {
            Err(NetError::EgressDenied { reason }) => reason,
            other => panic!("expected EgressDenied, got {other:?}"),
        }
    }

    /// DENY (product build): a loopback `tcp://` target is refused by the policy before any socket is opened.
    #[cfg(not(feature = "bed-file-identity"))]
    #[test]
    fn a_product_build_never_dials_loopback() {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("harness: listener");
        let port = l.local_addr().expect("harness: addr").port();
        assert_eq!(
            denied(dial(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
            EgressDenial::Forbidden
        );
    }

    /// ALLOW (bed build): the loopback storage node of the loopback-TCP bed is dialled.
    #[cfg(feature = "bed-file-identity")]
    #[test]
    fn a_bed_build_dials_its_loopback_storage_node() {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("harness: listener");
        let port = l.local_addr().expect("harness: addr").port();
        dial(IpAddr::V4(Ipv4Addr::LOCALHOST), port).expect("loopback admitted in a bed build");
    }

    /// DENY (bed build): the allowance is loopback only; link-local and the metadata address stay refused.
    #[cfg(feature = "bed-file-identity")]
    #[test]
    fn a_bed_build_still_refuses_link_local_and_metadata() {
        for ip in [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 1, 1),
        ] {
            assert_eq!(
                denied(dial(IpAddr::V4(ip), 7450)),
                EgressDenial::Forbidden,
                "{ip}"
            );
        }
    }
}
