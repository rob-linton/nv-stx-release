//! The collectors' network intake: the `cp020.telemetry.checkpoint` listener (SEAM-12 0x0004; SEAM-18 §3.20), NVTC
//! checkpoints over TCP with TLS 1.3 mTLS and ALPN `nvtel-ckpt/1` into the provider's one baseline (WP-D3-21 slice 4,
//! the SEAM-18 owner's rulings K1-K8). Blocking TLS over std sockets, one thread per connection, no async runtime,
//! under the `baseline` feature.
//!
//! It fails closed. On every connection, in this order:
//! 1. The accept takes at most [`MAX_CONNECTIONS`] connections at once; one more is closed before any handshake.
//! 2. The TLS 1.3 handshake, under the caller's [`ServerConfig`] and client-certificate verifier. The connection is
//!    closed unless it negotiated TLS 1.3, presented a client chain and negotiated exactly [`ALPN`].
//! 3. Record 1 is `PEER_ADMISSION`: `u32` BE length, then [`PREAMBLE_MAGIC`] and the peer's admission decision. A
//!    length over [`MAX_PREAMBLE`] closes the connection before the body is read. The wrong magic (an NVTC frame
//!    included), a short read or the [`PREAMBLE_DEADLINE`] (counted from the accept, handshake included) closes it.
//! 4. [`PeerAdmitter::admit`] gets the TLS connection (it reads the verified peer chain from it) and the decision. A
//!    refusal closes the connection, and so does an admitted peer whose qualifier is not [`QUALIFIER`].
//! 5. Then every record is one NVTC frame of at most [`MAX_RECORD`] bytes, taken by the provider's method 1
//!    `checkpoint` ([`ProviderState::handle`], under the shared state's lock, at the process's monotonic instant) and
//!    acknowledged with NVTA (SEAM-18 §3.20). A record the intake refuses closes the connection; the records accepted
//!    before it stay. A connection idle for [`IDLE_DEADLINE`] is closed.
//!
//! No NVTC byte is parsed before step 4 succeeds. Refusals are logged at warn with the reason class only (and the
//! admitter's or intake's registered code name), never decision, certificate or frame bytes.
//!
//! Owed, not faked (see the PR rows):
//! - the role inside cp-020: whether the admitted node is this baseline's collector comes from the SEAM-18 §3.19
//!   assignment by `node_id`, and no assignment record exists yet;
//! - binding an NVTC frame to the admitted node: the frame carries a `collector_id` (a `ProducerId`, SEAM-18 §3.20)
//!   and no node id, so there is nothing to compare with `node_id` until the assignment maps producers to nodes;
//! - SEAM-06 trusted time for the admitter's `now_ms` (the system wall clock today, [`wall_ms`]);
//! - the main.rs wiring: binding 0x0004 through the SEAM-12 `Binder`, the real `svc` identity and the S4.17 admitter.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_telemetry::live::frames::{NvtaFrame, NvtcFrame};
use nv_stx_types::id::NodeId;
use rustls::{ProtocolVersion, ServerConfig, ServerConnection, StreamOwned};

use crate::provider::{METHOD_CHECKPOINT, SharedState};

/// The SEAM-12 listener this intake serves (0x0004).
pub const LISTENER: &str = "cp020.telemetry.checkpoint";

/// The one ALPN protocol of the listener (SEAM-12 0x0004, SEAM-18 §3.20).
pub const ALPN: &[u8] = b"nvtel-ckpt/1";

/// The service qualifier of the only peers whose checkpoints are taken: the CP-020 provider identity
/// `plugin-worker/q/cp-020` (SEAM-13 §2).
pub const QUALIFIER: &str = "cp-020";

/// The magic that opens record 1, `PEER_ADMISSION`.
pub const PREAMBLE_MAGIC: [u8; 4] = *b"NVPA";

/// The largest admission decision record 1 may carry: 16 KiB.
pub const MAX_DECISION: usize = 16 * 1024;

/// The largest record-1 body: the magic and [`MAX_DECISION`].
pub const MAX_PREAMBLE: usize = PREAMBLE_MAGIC.len() + MAX_DECISION;

/// The largest NVTC record after admission: 1 MiB, the frame bound of the baseline prototype.
pub const MAX_RECORD: usize = 1 << 20;

/// Connections served at once; one more is closed at the accept.
pub const MAX_CONNECTIONS: usize = 64;

/// From the accept to a complete record 1, TLS handshake included.
pub const PREAMBLE_DEADLINE: Duration = Duration::from_secs(10);

/// The longest wait for the next record once admitted.
pub const IDLE_DEADLINE: Duration = Duration::from_secs(30);

/// The longest an NVTA write may block.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the accept loop looks at the stop flag when nothing arrives.
const ACCEPT_POLL: Duration = Duration::from_millis(20);

/// Admits a checkpoint peer from its TLS connection and its admission decision. S4.17's service-peer admission
/// (`admit_service_peer(&conn, decision, now_ms, ..)`) maps onto this trait; the intake holds no admission logic of
/// its own beyond the qualifier check.
pub trait PeerAdmitter: Send + Sync {
    /// `conn` is this connection after a completed TLS 1.3 handshake that negotiated [`ALPN`] and carries a client
    /// chain; the admitter reads the verified peer chain (and anything else it binds to) from it, never from a
    /// record. `decision` is record 1's body after the magic; `now_ms` is the intake's wall clock in Unix
    /// milliseconds.
    ///
    /// # Errors
    /// [`AdmitRefusal`] for any peer that is not admitted now.
    fn admit(
        &self,
        conn: &ServerConnection,
        decision: &[u8],
        now_ms: u64,
    ) -> Result<AdmittedPeer, AdmitRefusal>;
}

/// An admitted peer: its node and its service qualifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPeer {
    /// The peer's node.
    pub node_id: NodeId,
    /// The qualifier of its `svc` identity (`plugin-worker/q/<qualifier>`).
    pub qualifier: String,
}

/// A refused admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitRefusal {
    /// The registered code name of the refusal (SEAM-13 `ID_*`), logged as the reason class.
    pub code: &'static str,
}

/// A TLS configuration the intake will not serve with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartRefused {
    /// The ALPN list is not exactly `["nvtel-ckpt/1"]`.
    Alpn,
    /// Early data is enabled (`max_early_data_size` is not 0).
    EarlyData,
    /// The listener could not be made non-blocking.
    Listener(ErrorKind),
}

impl fmt::Display for StartRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Alpn => write!(
                f,
                "{LISTENER}: the ALPN list must be exactly [\"nvtel-ckpt/1\"]"
            ),
            Self::EarlyData => write!(f, "{LISTENER}: max_early_data_size must be 0"),
            Self::Listener(k) => write!(
                f,
                "{LISTENER}: the listener could not be set non-blocking: {k}"
            ),
        }
    }
}

impl std::error::Error for StartRefused {}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    /// The TLS handshake failed (the caller's verifier refused the client, no common ALPN, a timeout).
    Handshake,
    /// The connection negotiated a version other than TLS 1.3.
    NotTls13,
    /// The peer presented no client certificate.
    NoClientCert,
    /// The connection negotiated no ALPN protocol, or another one.
    Alpn,
    /// Record 1's length is under the magic or over [`MAX_PREAMBLE`]; its body was not read.
    PreambleLength,
    /// Record 1 does not start with [`PREAMBLE_MAGIC`].
    PreambleMagic,
    /// Record 1 ended early, failed or missed [`PREAMBLE_DEADLINE`].
    PreambleRead,
    /// The admitter refused the peer.
    AdmissionRefused,
    /// The admitter admitted a peer whose qualifier is not [`QUALIFIER`].
    Qualifier,
    /// A record's length is 0 or over [`MAX_RECORD`]; its body was not read.
    RecordLength,
    /// A record ended early or failed.
    RecordRead,
    /// No record began within [`IDLE_DEADLINE`].
    Idle,
    /// The baseline intake refused a record.
    RecordRefused,
    /// The NVTA acknowledgement could not be written.
    AckWrite,
    /// The admitted peer closed between records.
    PeerEnd,
    /// The intake stopped.
    Stopped,
}

impl Close {
    /// Every reason, in [`Close::index`] order.
    pub const ALL: [Self; 16] = [
        Self::Handshake,
        Self::NotTls13,
        Self::NoClientCert,
        Self::Alpn,
        Self::PreambleLength,
        Self::PreambleMagic,
        Self::PreambleRead,
        Self::AdmissionRefused,
        Self::Qualifier,
        Self::RecordLength,
        Self::RecordRead,
        Self::Idle,
        Self::RecordRefused,
        Self::AckWrite,
        Self::PeerEnd,
        Self::Stopped,
    ];

    /// The reason class logged and counted.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Handshake => "tls_handshake",
            Self::NotTls13 => "tls_version",
            Self::NoClientCert => "no_client_certificate",
            Self::Alpn => "alpn",
            Self::PreambleLength => "preamble_length",
            Self::PreambleMagic => "preamble_magic",
            Self::PreambleRead => "preamble_read",
            Self::AdmissionRefused => "admission_refused",
            Self::Qualifier => "qualifier",
            Self::RecordLength => "record_length",
            Self::RecordRead => "record_read",
            Self::Idle => "idle",
            Self::RecordRefused => "record_refused",
            Self::AckWrite => "ack_write",
            Self::PeerEnd => "peer_end",
            Self::Stopped => "stopped",
        }
    }

    /// This reason's slot in [`IntakeCounts::closes`].
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }

    /// Whether this end is a refusal (logged at warn) rather than an ordinary end.
    #[must_use]
    pub fn is_refusal(self) -> bool {
        !matches!(self, Self::PeerEnd | Self::Stopped)
    }
}

/// The intake's limits. [`Limits::default`] is the K6 set; tests shorten or lengthen the deadlines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Connections at once ([`MAX_CONNECTIONS`]).
    pub max_connections: usize,
    /// Accept to complete record 1 ([`PREAMBLE_DEADLINE`]).
    pub preamble_deadline: Duration,
    /// Wait for the next record ([`IDLE_DEADLINE`]).
    pub idle_deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
            preamble_deadline: PREAMBLE_DEADLINE,
            idle_deadline: IDLE_DEADLINE,
        }
    }
}

/// What the intake has done so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntakeCounts {
    /// Connections being served now.
    pub active: usize,
    /// Connections taken under the cap.
    pub accepted: u64,
    /// Connections closed at the accept because [`Limits::max_connections`] were being served.
    pub refused_over_cap: u64,
    /// Calls to [`PeerAdmitter::admit`].
    pub admit_calls: u64,
    /// Peers admitted with the right qualifier.
    pub admitted: u64,
    /// NVTC records handed to the baseline intake: every NVTC parse attempt of this intake.
    pub nvtc_fed: u64,
    /// Of those, records the baseline accepted.
    pub nvtc_accepted: u64,
    /// Connections ended, by [`Close::index`].
    pub closes: [u64; Close::ALL.len()],
    /// Connections whose thread has finished.
    pub ended: u64,
}

impl IntakeCounts {
    /// Connections that ended for `reason`.
    #[must_use]
    pub fn closed(&self, reason: Close) -> u64 {
        self.closes.get(reason.index()).copied().unwrap_or(0)
    }
}

/// The intake's counts behind a lock, with a condition variable so a reader can wait for a state.
#[derive(Debug, Default)]
pub struct IntakeStats {
    counts: Mutex<IntakeCounts>,
    changed: Condvar,
}

impl IntakeStats {
    /// The counts now.
    #[must_use]
    pub fn counts(&self) -> IntakeCounts {
        *lock(&self.counts)
    }

    /// Waits until `pred` holds, at most `within`; returns the counts that satisfied it, or `None` on timeout.
    #[must_use]
    pub fn wait_for(
        &self,
        within: Duration,
        pred: impl Fn(&IntakeCounts) -> bool,
    ) -> Option<IntakeCounts> {
        let deadline = Instant::now() + within;
        let mut g = lock(&self.counts);
        loop {
            if pred(&g) {
                return Some(*g);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            g = self
                .changed
                .wait_timeout(g, left)
                .map_or_else(|e| e.into_inner().0, |(g, _)| g);
        }
    }

    fn update(&self, f: impl FnOnce(&mut IntakeCounts)) {
        f(&mut lock(&self.counts));
        self.changed.notify_all();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serves `cp020.telemetry.checkpoint` on `listener` with the [`Limits::default`] set until `stop` is set; see
/// [`serve_checkpoint_with`].
///
/// # Errors
/// [`StartRefused`] before anything is accepted.
pub fn serve_checkpoint(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    admitter: Arc<dyn PeerAdmitter>,
    baseline: SharedState,
    stop: Arc<AtomicBool>,
) -> Result<(), StartRefused> {
    serve_checkpoint_with(
        listener,
        tls,
        admitter,
        baseline,
        stop,
        Limits::default(),
        Arc::new(IntakeStats::default()),
    )
}

/// Serves `cp020.telemetry.checkpoint` on `listener` until `stop` is set, one thread per connection, every record
/// into `baseline` (the provider's shared state). The caller builds `tls` (TLS 1.3, a mandatory client-certificate
/// verifier, ALPN [`ALPN`], no early data) and binds the listener. When `stop` is seen it shuts down every open
/// connection, joins their threads and returns.
///
/// # Errors
/// [`StartRefused`] for a `tls` whose ALPN list or early-data size the listener forbids, or a listener that cannot
/// be made non-blocking. rustls keeps a config's versions and verifier private, so those two are checked on every
/// connection instead (step 2 of the module docs): a config that breaks them serves no record.
pub fn serve_checkpoint_with(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    admitter: Arc<dyn PeerAdmitter>,
    baseline: SharedState,
    stop: Arc<AtomicBool>,
    limits: Limits,
    stats: Arc<IntakeStats>,
) -> Result<(), StartRefused> {
    check_config(&tls)?;
    listener
        .set_nonblocking(true)
        .map_err(|e| StartRefused::Listener(e.kind()))?;
    let open: Arc<Mutex<HashMap<u64, TcpStream>>> = Arc::default();
    let mut threads: Vec<JoinHandle<()>> = Vec::new();
    let mut next = 0u64;
    while !stop.load(Ordering::SeqCst) {
        threads.retain(|h| !h.is_finished());
        let tcp = match listener.accept() {
            Ok((tcp, _)) => tcp,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
                continue;
            }
            Err(e) => {
                tracing::warn!(listener = LISTENER, error = %e.kind(), "accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // SEAM-12 INV-NET-18: the connection budget is checked at the accept, before any handshake or thread
        let mut taken = false;
        stats.update(|c| {
            if c.active < limits.max_connections {
                c.active += 1;
                c.accepted = c.accepted.saturating_add(1);
                taken = true;
            } else {
                c.refused_over_cap = c.refused_over_cap.saturating_add(1);
            }
        });
        if !taken {
            tracing::warn!(
                listener = LISTENER,
                reason = "over_cap",
                "checkpoint connection refused"
            );
            drop(tcp);
            continue;
        }
        next = next.wrapping_add(1);
        let id = next;
        if let Ok(clone) = tcp.try_clone() {
            lock(&open).insert(id, clone);
        }
        let conn = Conn {
            tls: Arc::clone(&tls),
            admitter: Arc::clone(&admitter),
            baseline: Arc::clone(&baseline),
            stop: Arc::clone(&stop),
            stats: Arc::clone(&stats),
            limits,
        };
        let open_t = Arc::clone(&open);
        let spawned = std::thread::Builder::new()
            .name(format!("cp020-ckpt-{id}"))
            .spawn(move || {
                conn.run(tcp);
                lock(&open_t).remove(&id);
                conn.stats.update(|c| {
                    c.active = c.active.saturating_sub(1);
                    c.ended = c.ended.saturating_add(1);
                });
            });
        match spawned {
            Ok(h) => threads.push(h),
            Err(e) => {
                tracing::warn!(listener = LISTENER, error = %e.kind(), "connection thread not started");
                if let Some(t) = lock(&open).remove(&id) {
                    let _ = t.shutdown(Shutdown::Both);
                }
                stats.update(|c| {
                    c.active = c.active.saturating_sub(1);
                    c.ended = c.ended.saturating_add(1);
                });
            }
        }
    }
    // a blocked read ends when its socket is shut down; then every thread is joined
    for t in lock(&open).values() {
        let _ = t.shutdown(Shutdown::Both);
    }
    for h in threads {
        let _ = h.join();
    }
    Ok(())
}

/// The static half of K3: exactly the one ALPN protocol, and no early data.
fn check_config(tls: &ServerConfig) -> Result<(), StartRefused> {
    if tls.alpn_protocols.len() != 1 || tls.alpn_protocols.first().map(Vec::as_slice) != Some(ALPN)
    {
        return Err(StartRefused::Alpn);
    }
    // SEAM-12 INV-NET-06: no 0-RTT on any listener; a config that would accept early data is refused at start
    if tls.max_early_data_size != 0 {
        return Err(StartRefused::EarlyData);
    }
    Ok(())
}

/// The system wall clock in Unix milliseconds, for [`PeerAdmitter::admit`].
#[expect(
    clippy::disallowed_methods,
    reason = "WP-D3-21 slice 4: the admitter's now_ms; no SEAM-06 trusted time in CP-020 yet (owed, with the S4.17 admitter)"
)]
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A socket whose reads end at a deadline: each read gets the time left, so a peer that trickles bytes cannot
/// stretch a deadline.
struct Timed {
    tcp: TcpStream,
    deadline: Instant,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.tcp.set_read_timeout(Some(left))?;
        self.tcp.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

type Stream = StreamOwned<ServerConnection, Timed>;

/// One connection's shared handles.
struct Conn {
    tls: Arc<ServerConfig>,
    admitter: Arc<dyn PeerAdmitter>,
    baseline: SharedState,
    stop: Arc<AtomicBool>,
    stats: Arc<IntakeStats>,
    limits: Limits,
}

/// How a step ended: the reason, with an optional registered code name for the log.
struct Ended {
    close: Close,
    code: Option<&'static str>,
}

impl From<Close> for Ended {
    fn from(close: Close) -> Self {
        Self { close, code: None }
    }
}

impl Conn {
    /// Serves one accepted connection to its end, then counts and logs the reason and closes the socket.
    fn run(&self, tcp: TcpStream) {
        let started = Instant::now();
        let (ended, stream) = match self.handshake(tcp, started) {
            Ok(mut s) => (self.serve(&mut s), Some(s)),
            Err(e) => (e, None),
        };
        let close = ended.close;
        self.stats.update(|c| {
            if let Some(n) = c.closes.get_mut(close.index()) {
                *n = n.saturating_add(1);
            }
        });
        if close.is_refusal() {
            // SEAM-18 INV-TEL-51: the reason class and a code name only; no decision, certificate or frame bytes
            tracing::warn!(
                listener = LISTENER,
                reason = close.as_str(),
                code = ended.code.unwrap_or(""),
                "checkpoint connection refused"
            );
        } else {
            tracing::debug!(
                listener = LISTENER,
                reason = close.as_str(),
                "checkpoint connection ended"
            );
        }
        if let Some(mut s) = stream {
            s.conn.send_close_notify();
            let _ = s.flush();
            let _ = s.sock.tcp.shutdown(Shutdown::Both);
        }
    }

    /// Step 2: the handshake under the caller's config, then TLS 1.3, a client chain and exactly [`ALPN`].
    fn handshake(&self, tcp: TcpStream, started: Instant) -> Result<Stream, Ended> {
        let setup = tcp
            .set_nonblocking(false)
            .and_then(|()| tcp.set_write_timeout(Some(WRITE_TIMEOUT)))
            .and_then(|()| tcp.set_nodelay(true));
        if setup.is_err() {
            return Err(Close::Handshake.into());
        }
        let mut sock = Timed {
            tcp,
            deadline: started + self.limits.preamble_deadline,
        };
        let Ok(mut conn) = ServerConnection::new(Arc::clone(&self.tls)) else {
            return Err(Close::Handshake.into());
        };
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                // send the alert rustls queued, if it can be sent at once
                while conn.wants_write() && conn.write_tls(&mut sock).is_ok_and(|n| n > 0) {}
                return Err(Close::Handshake.into());
            }
        }
        // SEAM-13 INV-ID-30: a weaker profile than TLS 1.3 is refused, never served (rustls keeps a config's
        // versions private, so this is checked on the connection)
        if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(Close::NotTls13.into());
        }
        // SEAM-13 INV-ID-08: the peer proved possession of its leaf in this handshake; without a chain there is
        // nothing to admit, whatever the caller's verifier allowed
        if conn.peer_certificates().is_none_or(<[_]>::is_empty) {
            return Err(Close::NoClientCert.into());
        }
        if conn.alpn_protocol() != Some(ALPN) {
            return Err(Close::Alpn.into());
        }
        Ok(StreamOwned::new(conn, sock))
    }

    /// Steps 3 to 5.
    fn serve(&self, s: &mut Stream) -> Ended {
        if let Err(e) = self.admit(s) {
            return e;
        }
        // SEAM-13 INV-ID-31: admission runs once, at session establishment; records are not re-admitted
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return Close::Stopped.into();
            }
            s.sock.deadline = Instant::now() + self.limits.idle_deadline;
            let n = match read_len(s) {
                Ok(Some(n)) => n,
                Ok(None) => return Close::PeerEnd.into(),
                Err(e) if is_timeout(&e) => {
                    return if self.stop.load(Ordering::SeqCst) {
                        Close::Stopped
                    } else {
                        Close::Idle
                    }
                    .into();
                }
                Err(_) => {
                    return if self.stop.load(Ordering::SeqCst) {
                        Close::Stopped
                    } else {
                        Close::RecordRead
                    }
                    .into();
                }
            };
            // SEAM-18 INV-TEL-26: the record bound is checked before the body is read or buffered
            if n == 0 || n > MAX_RECORD {
                return Close::RecordLength.into();
            }
            let mut body = vec![0u8; n];
            if s.read_exact(&mut body).is_err() {
                return Close::RecordRead.into();
            }
            if let Err(e) = self.feed(&body) {
                return e;
            }
            if let Err(e) = ack(s, &body) {
                return e;
            }
        }
    }

    /// Steps 3 and 4: record 1 and the admission. Nothing after record 1 is read before this returns `Ok`.
    fn admit(&self, s: &mut Stream) -> Result<(), Ended> {
        // the preamble deadline set at the accept still runs: the handshake and record 1 share it
        let n = match read_len(s) {
            Ok(Some(n)) => n,
            Ok(None) | Err(_) => return Err(Close::PreambleRead.into()),
        };
        // SEAM-18 INV-TEL-26: an oversized length closes the connection without reading the body
        if n < PREAMBLE_MAGIC.len() || n > MAX_PREAMBLE {
            return Err(Close::PreambleLength.into());
        }
        let mut magic = [0u8; 4];
        if s.read_exact(&mut magic).is_err() {
            return Err(Close::PreambleRead.into());
        }
        // SEAM-18 INV-TEL-51: record 1 must be PEER_ADMISSION; an NVTC frame (or anything else) first is never
        // parsed, only its magic is compared
        if magic != PREAMBLE_MAGIC {
            return Err(Close::PreambleMagic.into());
        }
        let mut decision = vec![0u8; n - PREAMBLE_MAGIC.len()];
        if s.read_exact(&mut decision).is_err() {
            return Err(Close::PreambleRead.into());
        }
        // SEAM-13 INV-ID-08: the admitter reads the chain from this connection's handshake, never from a record
        self.stats
            .update(|c| c.admit_calls = c.admit_calls.saturating_add(1));
        let peer = match self.admitter.admit(&s.conn, &decision, wall_ms()) {
            Ok(p) => p,
            Err(r) => {
                return Err(Ended {
                    close: Close::AdmissionRefused,
                    code: Some(r.code),
                });
            }
        };
        // SEAM-18 INV-TEL-51: only CP-020 peers write checkpoints, even when an admitter admits another role. Which
        // node of cp-020 is this baseline's collector is the SEAM-18 §3.19 assignment by node_id: owed, no
        // assignment records exist yet
        if peer.qualifier != QUALIFIER {
            return Err(Close::Qualifier.into());
        }
        self.stats
            .update(|c| c.admitted = c.admitted.saturating_add(1));
        tracing::debug!(listener = LISTENER, node = %peer.node_id.to_text(), "checkpoint peer admitted");
        Ok(())
    }

    /// Step 5: one NVTC record through the provider's method 1, under the shared state's lock.
    fn feed(&self, body: &[u8]) -> Result<(), Ended> {
        // K5 (owed): an NVTC frame carries a collector_id (a ProducerId) and no node id, so a frame cannot yet be
        // bound to the admitted node; that binding comes with the §3.19 assignment
        let mut st = lock(&self.baseline);
        self.stats
            .update(|c| c.nvtc_fed = c.nvtc_fed.saturating_add(1));
        // SEAM-18 INV-TEL-23: the same checkpoint-only intake as nvpv/1 method 1, at the process's monotonic instant
        match st.handle(0, METHOD_CHECKPOINT, body, Instant::now()) {
            Ok(_) => {
                drop(st);
                self.stats
                    .update(|c| c.nvtc_accepted = c.nvtc_accepted.saturating_add(1));
                Ok(())
            }
            Err(code) => Err(Ended {
                close: Close::RecordRefused,
                code: Some(code),
            }),
        }
    }
}

/// The NVTA acknowledgement of an accepted record (SEAM-18 §3.20), in one write.
fn ack(s: &mut Stream, body: &[u8]) -> Result<(), Ended> {
    let Ok(f) = NvtcFrame::decode(body) else {
        return Err(Close::RecordRefused.into());
    };
    let nvta = NvtaFrame {
        collector_id: f.collector_id,
        boot_seq: f.boot_seq,
        boot_nonce: f.boot_nonce,
        acked_checkpoint_seq: f.checkpoint_seq,
    }
    .encode();
    let Ok(len) = u32::try_from(nvta.len()) else {
        return Err(Close::AckWrite.into());
    };
    let mut rec = Vec::with_capacity(4 + nvta.len());
    rec.extend_from_slice(&len.to_be_bytes());
    rec.extend_from_slice(&nvta);
    if s.write_all(&rec).and_then(|()| s.flush()).is_err() {
        return Err(Close::AckWrite.into());
    }
    Ok(())
}

/// A record's `u32` BE length; `None` when the peer closed cleanly before the first byte.
fn read_len(s: &mut Stream) -> io::Result<Option<usize>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < len.len() {
        let Some(rest) = len.get_mut(got..) else {
            break;
        };
        match s.read(rest) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(k) => got += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(
        usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX),
    ))
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

#[cfg(test)]
mod tests;
